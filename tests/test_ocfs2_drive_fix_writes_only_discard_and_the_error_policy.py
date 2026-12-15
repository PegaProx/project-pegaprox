"""The drive fix (background/ocfs2_drive_fix.py): discard=on and werror/rerror=stop on the
guest disks the status lists for them.

Only the keys a drive does not name are added, every other part stays byte for byte; an
explicit discard=ignore or an error policy of the admin's stays. A stopped VM gets it at
once, a running one as pending. A drive with a change of its own pending, or a stopped VM
with other changes pending (a write would apply them), is left and named. Only what the last
look lists, at most 100 VMs at a time, one audit entry per drive; the route is cluster.admin.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_fake_clone import CID, QemuPve
from _ocfs2_pve import seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_drive_fix as DF
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs, ocfs2_state
from pegaprox.globals import cluster_managers

DRIVE = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native,iothread=1,size=8G'


def test_only_the_missing_keys_are_added_and_nothing_else_moves():
    assert DF.with_discard('ocfsdata:1/vm-1-disk-0.qcow2,cache=none,size=8G') == \
        'ocfsdata:1/vm-1-disk-0.qcow2,cache=none,size=8G,discard=on'
    assert DF.with_discard('ocfsdata:1/vm-1-disk-0.qcow2,discard=ignore') is None
    assert DF.with_error_policy('x:1/vm-1-disk-0.qcow2,rerror=report') == 'x:1/vm-1-disk-0.qcow2,rerror=report,werror=stop'
    assert DF.with_error_policy('x:1/vm-1-disk-0.qcow2,werror=stop,rerror=stop') is None
    assert DF.changed('x:1/d.qcow2', ['error_policy', 'discard']) == \
        ('x:1/d.qcow2,discard=on,werror=stop,rerror=stop', ['discard', 'error_policy'])
    with pytest.raises(A.DriveUnreadable):
        DF.with_discard('x:1/d.qcow2,"quoted"')


@pytest.fixture
def world(db, monkeypatch):
    seed_domain()
    ocfs2_state.save_switch('ocfs2_enabled', True)
    # the datastore and the domain ask for both, as when the look listed the drives: the job
    # holds each drive against them again before it writes
    ocfs2_state.update_datastore(CID, 'ocfsdata', guest_trim=True)
    ocfs2_state.update_domain(N.CLUSTER, CID, pause_on_error=True)
    pve = QemuPve({101: {'node': 'node1', 'status': 'stopped', 'config': {'scsi0': DRIVE.format(v=101)}},
                   102: {'node': 'node2', 'status': 'running', 'config': {'scsi0': DRIVE.format(v=102)}},
                   103: {'node': 'node1', 'status': 'stopped', 'config': {'scsi0': DRIVE.format(v=103)},
                         'pending': {'memory': '8192'}},
                   104: {'node': 'node1', 'status': 'running', 'config': {'scsi0': DRIVE.format(v=104)},
                         'pending': {'scsi0': DRIVE.format(v=104) + ',cache=none'}}})
    mgr = pve.manager()
    monkeypatch.setitem(cluster_managers, CID, mgr)
    fix = {'discard': {101: ['scsi0'], 102: ['scsi0'], 103: ['scsi0'], 104: ['scsi0']},
           'error_policy': {101: ['scsi0']}}
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {'items': [], 'datastores': [],
                                                         'views': {'ocfs2_datapath': {'fixable': fix}}}})
    board = nodejobs.Board('ocfs2-drive-fix')
    monkeypatch.setattr(DF, '_board', board)
    monkeypatch.setattr(board, 'launch', lambda job, fn, *a: (fn(job, *a), board.release(job)))
    audit = []
    import pegaprox.utils.audit as AU
    monkeypatch.setattr(AU, 'log_audit', lambda user, action, text, **kw: audit.append((action, text)))
    return type('W', (), {'pve': pve, 'mgr': mgr, 'audit': audit})


def steps(job):
    return {s['step']: (s['state'], s['message']) for s in ocfs2_state.get_job(job['id'])['steps']}


def test_a_stopped_vm_gets_it_at_once_and_a_running_one_as_pending(world):
    job = DF.start_fix(CID, [{'vmid': 101}, {'vmid': 102}], user='root')
    assert world.pve.guests[101]['config']['scsi0'] == DRIVE.format(v=101) + ',discard=on,werror=stop,rerror=stop'
    assert world.pve.guests[102]['config']['scsi0'] == DRIVE.format(v=102)
    assert world.pve.guests[102]['pending']['scsi0'] == DRIVE.format(v=102) + ',discard=on'
    s = steps(job)
    assert s['VM 101'][0] == 'ok' and 'applied' in s['VM 101'][1]
    assert s['VM 102'][0] == 'ok' and 'next stop and start' in s['VM 102'][1]
    assert ocfs2_state.get_job(job['id'])['state'] == 'done'
    assert sorted(a for a, _t in world.audit) == ['ocfs2.drive.fix', 'ocfs2.drive.fix']


def test_what_is_pending_already_is_left_and_named(world):
    job = DF.start_fix(CID, [{'vmid': 103}, {'vmid': 104}], what=['discard'], user='root')
    s = steps(job)
    assert s['VM 103'][0] == 'failed' and 'other changes of this VM are pending (memory)' in s['VM 103'][1]
    assert s['VM 104'][0] == 'failed' and 'another change of this drive is pending' in s['VM 104'][1]
    assert world.pve.wrote('PUT') == [] and ocfs2_state.get_job(job['id'])['state'] == 'failed'


def test_only_what_the_status_lists_is_changed(world):
    for guests, what in (([{'vmid': 999}], None), ([{'vmid': 101, 'drives': ['scsi5']}], None),
                         ([{'vmid': 102}], ['error_policy'])):
        with pytest.raises(A.FixRefused) as e:
            DF.start_fix(CID, guests, what=what)
        assert e.value.status == 400
    for bad in ('discard', ['discard', 'discard'], ['aio']):
        with pytest.raises(A.FixRefused):
            DF.start_fix(CID, None, what=bad)
    assert world.pve.wrote() == []


def test_without_guests_every_listed_vm_is_taken_up_to_the_limit(world, monkeypatch):
    monkeypatch.setattr(DF, 'FIX_MAX', 2)
    job = DF.start_fix(CID, None, user='root')
    s = steps(job)
    assert '2 more stay listed' in s['plan'][1] and set(s) >= {'VM 101', 'VM 102'} and 'VM 103' not in s


def test_the_switch_and_nothing_listed_refuse(world, monkeypatch):
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {'items': [], 'datastores': [], 'views': {}}})
    with pytest.raises(A.FixRefused) as e:
        DF.start_fix(CID)
    assert e.value.status == 409
    ocfs2_state.save_switch('ocfs2_enabled', False)
    with pytest.raises(A.FixRefused) as e:
        DF.start_fix(CID)
    assert (e.value.status, e.value.code) == (403, 'switched_off')


def test_the_route_is_cluster_admin_and_reads_its_body_strictly(api, seed, world):
    api.set_manager(CID, world.mgr)
    seed.tenant('acme', clusters=[CID])
    admin = api.as_user(seed.user('root', role='admin'))
    viewer = api.as_user(seed.user('viewer', role='viewer', tenant_id='acme'))
    url = f'/api/clusters/{CID}/ocfs2/drive-fix'
    assert viewer.post(url, json={}).status_code == 403
    assert admin.post(url, json={'guests': [], 'force': True}).status_code == 400
    r = admin.post(url, json={'guests': [{'vmid': 101}], 'what': ['discard']})
    assert r.status_code == 202, r.get_json()
    assert world.pve.guests[101]['config']['scsi0'] == DRIVE.format(v=101) + ',discard=on'
