"""guests-recover (core/ocfs2_datapath.py) on a cluster PegaProx reaches through an API token.

In the lab the stop of a paused guest went out and Proxmox VE answered with the task id
UPID:<node>:...:qmstop:<vmid>:root@pam!<token>:. The job checked task ids with a pattern of
its own that had no room for the "!" of a token user, took the answer for none, read the
guest's state at once - a second before the stop had run - and ended with "VM ... is not
confirmed stopped ... it stays there" and "left: ... (not stopped)", while the guest sat
stopped on its node. Every recovery on a token-connected cluster ended that way.

Now a task id is checked as everywhere else in PegaProx, so the token's task is followed
and the guest moves and starts. A stop whose answer names no task the job can follow may
still run: the guest's own state decides, read until it reads stopped or the stop's time
is up. A refused stop is read once. Whatever the job says of a guest it has read: a guest
that stopped goes on to the target, one that still runs stays and the text says how it
reads. The fast clone's task ids take the same check, which also takes the longer process
start field of a node up for more than 497 days.

MK Dec 2026
"""
import types
from urllib.parse import unquote

import pytest

import _ocfs2_fake_clone as FC
import _ocfs2_node as N
from _ocfs2_fake_clone import CID, QemuPve, _resp
from _ocfs2_pve import seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_flows as FL
from pegaprox.core import ocfs2_jobs, ocfs2_state, ocfs2_subclusters
from pegaprox.globals import cluster_managers

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native,size=8G'
TOKEN_UPID = 'UPID:{node}:0000AAAA:0000BBBB:6789ABCD:{kind}:{vmid}:root@pam!pegaprox_690134:'


def guest(v, node='node1', status='running'):
    return {'node': node, 'status': status, 'config': {'name': f'g{v}', 'scsi0': DISK.format(v=v)}}


@pytest.fixture
def world(db, monkeypatch):
    seed_domain()
    ocfs2_state.save_switch('ocfs2_enabled', True)
    pve = QemuPve({101: guest(101), 102: guest(102)}, storages=N.STORAGES)
    mgr = pve.manager()
    monkeypatch.setitem(cluster_managers, CID, mgr)
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {
        # a fresh look that saw the datastore mounted on every node
        'checked_at': H._now(), 'datastores': [{'storeid': 'ocfsdata', 'mounted_on': ['node1', 'node2', 'node3']}],
        'items': [{'code': 'paths_failed', 'node': 'node1', 'wwid': N.DATA, 'severity': 'critical'}],
        'views': {}}})
    clock = [1000.0]
    monkeypatch.setattr(D, '_mono', lambda: clock[0])
    monkeypatch.setattr(D, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    return types.SimpleNamespace(pve=pve, mgr=mgr, clock=clock)


def run(w, guests, target='node2'):
    p = FL.make_plan('guests-recover', CID, w.mgr, {'guests': guests, 'target': target})
    assert p.ok, p.public()['refusals']
    r = ocfs2_jobs.Run(CID, 'guests-recover', domain=N.CLUSTER, digest=p.digest(), user='root')
    r.start()
    FL.runners()['guests-recover'](r, p)
    return r.row()


def message(row, step):
    return next(s['message'] for s in row['steps'] if s['step'] == step and s['state'] != 'running')


def late_stop(w, answer, after_reads=2):
    """The stop answers `answer` and takes the guest down only after `after_reads` more reads
    of its state, the way the lab's stop ran on after its answer."""
    real_get, real_write = w.pve.get, w.pve.write
    seen = []

    def write(method, url, **kw):
        got = real_write(method, url, **kw)
        if url.endswith('/qemu/101/status/stop'):
            w.pve.guests[101]['status'] = 'running'
            seen.append('stop')
            return answer
        return got

    def get(url, timeout=None, **kw):
        if seen and url.endswith('/nodes/node1/qemu/101/status/current'):
            seen.append('read')
            if after_reads is not None and seen.count('read') > after_reads:
                w.pve.guests[101]['status'] = 'stopped'
        return real_get(url, timeout=timeout, **kw)

    w.mgr._api_get.side_effect = get
    w.mgr._api_post.side_effect = lambda url, **kw: write('POST', url, **kw)
    return seen


def test_the_task_of_a_token_user_is_followed_and_the_guest_starts_on_the_target(world, monkeypatch):
    monkeypatch.setattr(FC, 'UPID', TOKEN_UPID)
    row = run(world, [101])
    assert row['state'] == 'done', row
    g = world.pve.guests[101]
    assert g['node'] == 'node2' and g['status'] == 'running'
    assert message(row, 'stop-101') == 'VM 101 reads stopped on node1'
    # every task the job followed was the token's
    followed = [unquote(p) for _m, p, _d in world.pve.calls if '/tasks/' in p]
    assert followed and all('root@pam!pegaprox_690134' in p for p in followed)


def test_a_stop_that_names_no_task_goes_by_the_guests_state_once_it_reads_stopped(world):
    seen = late_stop(world, _resp(200, 'something else'))
    row = run(world, [101])
    assert row['state'] == 'done', row
    assert seen.count('read') >= 3
    assert world.pve.guests[101]['node'] == 'node2' and world.pve.guests[101]['status'] == 'running'


def test_a_guest_that_still_runs_after_such_a_stop_stays_and_the_text_says_how_it_reads(world):
    late_stop(world, _resp(200, None), after_reads=None)
    start = world.clock[0]
    row = run(world, [101])
    assert row['state'] == 'failed'
    said = message(row, 'stop-101')
    assert said == ('VM 101 is not confirmed stopped on node1 (Proxmox VE answered without a task; it reads running): '
                    'it stays there and is not started on node2')
    assert '101 (not stopped)' in row['error']
    # it waited the stop's time for it, no more
    assert D.STOP_WAIT <= world.clock[0] - start <= D.STOP_WAIT + 2 * D.TASK_EVERY
    assert world.pve.guests[101]['node'] == 'node1'
    assert not [p for _m, p, _d in world.pve.wrote() if p.endswith('/migrate') or p.endswith('/status/start')]


def test_a_refused_stop_reads_the_guest_once_and_moves_a_guest_that_is_stopped_already(world):
    world.pve.guests[101]['status'] = 'stopped'
    world.pve.fail.add(('POST', '/nodes/node1/qemu/101/status/stop'))
    start = world.clock[0]
    row = run(world, [101])
    assert row['state'] == 'done', row
    assert world.clock[0] - start < D.STOP_WAIT
    assert world.pve.guests[101]['node'] == 'node2'


def test_a_refused_stop_of_a_running_guest_names_the_refusal_and_its_state(world):
    world.pve.fail.add(('POST', '/nodes/node1/qemu/101/status/stop'))
    row = run(world, [101])
    said = message(row, 'stop-101')
    assert said.startswith('VM 101 is not confirmed stopped on node1 (refused by the test; it reads running)')
    assert world.pve.guests[101]['node'] == 'node1'


@pytest.mark.parametrize('upid', [
    'UPID:node1:00009524:00018B37:6B171940:qmstop:9985:root@pam!pegaprox_690134:',
    'UPID:node1:00009524:1A0018B37:6B171940:qmcreate:9985:root@pam:',
])
def test_the_clone_takes_the_same_task_ids(upid):
    assert ocfs2_subclusters._upid(_resp(200, upid)) == upid


@pytest.mark.parametrize('bad', [None, '', 'UPID', 'UPID:node1/../x:', 'UPID:node1 x:', 42])
def test_no_task_id_stays_none(bad):
    assert ocfs2_subclusters._upid(_resp(200, bad)) is None
