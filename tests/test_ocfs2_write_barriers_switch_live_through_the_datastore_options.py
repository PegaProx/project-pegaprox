"""The write barriers of a datastore through PUT .../ocfs2/datastores/<storeid>/options, the job
behind it (core/ocfs2_datapath.py) and the remount it runs on a node (the mount step's barrier
action, core/ocfs2_steps.py), through the real app with the nodes faked by _ocfs2_flows and
the step through a real bash.

The lab (18.12.2026) switched a live mount with `mount -o remount,barrier=1`
and back: rc 0, the same mount, no kernel line, and the remount read the fstab options again.
So the line goes first for on, the row first for off (a stop in between leaves barrier=1 on
the line), then a remount of each node that has it mounted, one after the other, and never an
unmount:

  * on: every node gets the line with barrier=1, each mounted node remounts; a node where it is
    not mounted takes it at its next mount. On again where the last look saw a node without
    them remounts that node; with nothing to do nothing runs
  * off only with the admin's word (barrier_ack): the same job the other way, and off again
    where the last look saw a node still with them. On a datastore without them the word alone
    is kept, nothing on the nodes changes, and the status says a note instead of the warning
  * a node that does not remount is named, the job ends partial, the line and the row stay; a
    node that does not take the line puts it back everywhere and remounts nothing; a remount
    that may still run holds the nodes after it back
  * refused while the last look shows the datastore hanging or read-only, held offline, or
    another job on the domain, "nothing to do" included; a datastore made again under the
    same id is not the one asked for; the switch off refuses it
  * the step remounts only what is the datastore, leaves a read-only mount and another
    filesystem at the mountpoint alone, checks what the kernel runs afterwards, waits a little
    longer for a slow remount and never starts a second one while the first holds its lock

MK Dec 2026
"""
import fcntl
import os
import re
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
from _ocfs2_scripts import STOREID, ScriptNode
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath, ocfs2_files as F, ocfs2_jobs, ocfs2_state, ocfs2_steps as T

URL = f'/api/clusters/{CID}/ocfs2/datastores/ocfsdata/options'


def _line(on):
    return F.fstab_line('ocfsdata', N.DATA, 4096, barrier=on)


def _cache(nodes=None, items=()):
    """The last look as the status loop keeps it: the barrier view of ocfsdata per node."""
    bar = None if nodes is None else {'want': False, 'ack': False,
                                      'nodes': {n: {'barrier': b, 'write_cache': 'write back', 'fua': 1}
                                                for n, b in nodes.items()}}
    views = {'ocfs2_datapath': {'datastores': {'ocfsdata': {'barrier': bar}}}} if bar else {}
    return {(CID, N.CLUSTER): {'datastores': [{'storeid': 'ocfsdata', 'offline': None}], 'items': list(items),
                               'views': views}}


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(H, '_cache', _cache({'node1': False, 'node2': False, 'node3': False}))
    seed.tenant('acme', clusters=[CID])
    both = ['cluster.admin', 'storage.view', 'storage.config']
    c = Cluster(domain=True)
    for node in c.nodes.values():
        node.write_cache = 'write back'
    env = make_env(monkeypatch, c, storages=WITH_DATASTORE)
    api.set_manager(CID, env.mgr)
    db_domain()
    audit = []
    monkeypatch.setattr(R, 'log_audit', lambda user, action, text, **kw: audit.append((user, action, text)))
    w = type('W', (), {})()
    w.as_ = api.as_user(seed.user('sanop', role='user', tenant_id='acme', permissions=both))
    w.env, w.c, w.audit = env, c, audit
    return w


def row():
    return next(s for s in ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'] if s['storeid'] == 'ocfsdata')


def _wait(job_id, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        r = ocfs2_state.get_job(job_id)
        if r and r['state'] != 'running':
            return r
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


def _put(w, body, status=202):
    r = w.as_.put(URL, json=body)
    assert r.status_code == status, r.get_json()
    return r.get_json()


# --- on -------------------------------------------------------------------------------------

def test_on_writes_the_line_everywhere_then_remounts_each_mounted_node_and_unmounts_nothing(world):
    world.c.nodes['node3'].mounts.pop('ocfsdata')
    got = _put(world, {'write_barrier': True})
    job = _wait(got['job_id'])
    assert job['state'] == 'done', job
    for n, node in world.c.nodes.items():
        assert node.fstab['ocfsdata'] == _line(True), n
    assert world.c.nodes['node1'].barriers['ocfsdata'] is True and world.c.nodes['node2'].barriers['ocfsdata'] is True
    calls = [c[:2] for c in world.c.calls]
    # the line on every node before the first remount, one node after the other
    last_install = max(i for i, c in enumerate(calls) if c[1] == 'install')
    remounts = [i for i, c in enumerate(calls) if c[1] == 'barrier:ocfsdata']
    assert remounts and min(remounts) > last_install
    assert [calls[i][0] for i in remounts] == ['node1', 'node2', 'node3']
    assert not world.c.called('unmount') and not world.c.called('mount')
    assert (row()['write_barrier'], row()['barrier_ack']) == (True, False)
    logs = ' '.join(s['message'] for s in job['steps'] if s['step'] == 'remount')
    assert 'node3: ocfsdata is not mounted; its next mount takes barrier=1' in logs
    assert 'node1: remounted with barrier=1, still mounted' in logs


def _held_job(monkeypatch):
    """The options job held at its start until the Event is set: the answer of the route is
    then read before the job writes anything."""
    go = threading.Event()
    real = ocfs2_datapath.run_datastore_options

    def held(*a, **kw):
        assert go.wait(30)
        return real(*a, **kw)
    monkeypatch.setattr(ocfs2_datapath, 'run_datastore_options', held)
    return go


def test_the_answer_names_what_the_job_sets_apart_from_the_row_it_read(world, monkeypatch):
    # MK Dec 2026 - the lab read write_barrier false in the 202 of "on": the row is read right
    # after the job started, before or after it writes, so what is coming stands apart
    go = _held_job(monkeypatch)
    got = _put(world, {'write_barrier': True})
    assert got['datastore']['write_barrier'] is False
    assert got['pending'] == {'write_barrier': True}
    go.set()
    assert _wait(got['job_id'])['state'] == 'done'
    got = _put(world, {'write_barrier': False, 'barrier_ack': True})
    assert got['pending'] == {'write_barrier': False}
    assert _wait(got['job_id'])['state'] == 'done'


def test_the_job_says_what_it_did_in_the_audit(world, monkeypatch):
    seen = []
    from pegaprox.core import ocfs2_flows
    monkeypatch.setattr(ocfs2_flows, '_audit', lambda run, action, text: seen.append((action, text)))
    _wait(_put(world, {'write_barrier': True})['job_id'])
    assert seen == [('ocfs2.datastore.options', 'OCFS2 datastore ocfsdata: write barriers on')]


def test_on_again_remounts_where_the_last_look_saw_a_node_without_them(world, monkeypatch):
    ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
    for node in world.c.nodes.values():
        node.install(F.manifest(fstab_set={'ocfsdata': _line(True)})[0])
        node.barriers['ocfsdata'] = True
    world.c.nodes['node2'].barriers['ocfsdata'] = False
    monkeypatch.setattr(H, '_cache', _cache({'node1': True, 'node2': False, 'node3': True}))
    job = _wait(_put(world, {'write_barrier': True})['job_id'])
    assert job['state'] == 'done', job
    assert all(node.barriers['ocfsdata'] for node in world.c.nodes.values())
    logs = ' '.join(s['message'] for s in job['steps'] if s['step'] == 'remount')
    assert 'node1: mounted with barrier=1 already' in logs and 'node2: remounted with barrier=1' in logs


def test_with_nothing_to_do_nothing_runs(world, monkeypatch):
    ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
    monkeypatch.setattr(H, '_cache', _cache({'node1': True, 'node2': True, 'node3': True}))
    got = _put(world, {'write_barrier': True}, 200)
    assert 'job_id' not in got and got['datastore']['write_barrier'] is True
    # before a look nothing tells of a node without them either
    monkeypatch.setattr(H, '_cache', _cache(None))
    assert 'job_id' not in _put(world, {'write_barrier': True}, 200)
    assert world.c.called('install') == [] and world.c.called('barrier') == []


def test_a_node_that_does_not_remount_is_named_and_the_line_and_row_stay(world):
    world.c.fail[('node2', 'barrier:ocfsdata')] = 'mount: /mnt/pve/ocfsdata: mount point not mounted or bad option'
    job = _wait(_put(world, {'write_barrier': True})['job_id'])
    assert job['state'] == 'partial', job
    assert 'not switched on the mount of node2' in job['error'] and 'it runs without them there' in job['error']
    assert all(node.fstab['ocfsdata'] == _line(True) for node in world.c.nodes.values())
    assert row()['write_barrier'] is True
    assert world.c.nodes['node1'].barriers['ocfsdata'] and world.c.nodes['node3'].barriers['ocfsdata']
    assert world.c.nodes['node2'].barriers['ocfsdata'] is False
    # the other nodes went on after the failure
    assert [c[0] for c in world.c.called('barrier')] == ['node1', 'node2', 'node3']


def test_a_remount_that_may_still_run_holds_the_nodes_after_it_back(world):
    # MK Dec 2026 - one remount at a time across the nodes: one the step gave up waiting for,
    # or one whose answer got lost, may still write out what its node holds
    world.c.fail[('node1', 'barrier:ocfsdata')] = 'still runs after 90 s; it is left to finish'
    job = _wait(_put(world, {'write_barrier': True})['job_id'])
    assert job['state'] == 'partial', job
    assert [c[0] for c in world.c.called('barrier')] == ['node1']
    assert 'not switched on the mount of node1, node2, node3' in job['error']
    assert 'the remount on node1 may still run, so no node after it was remounted' in job['error']
    logs = ' '.join(s['message'] for s in job['steps'] if s['step'] == 'remount')
    assert 'node2, node3: not remounted while the remount on node1 may still run' in logs
    assert all(node.fstab['ocfsdata'] == _line(True) for node in world.c.nodes.values())
    # no answer to tell that it ended holds the rest back the same way
    world.c.fail.clear()
    world.c.calls.clear()
    world.c.answer_lost = {('node2', 'barrier:ocfsdata')}
    job = _wait(_put(world, {'write_barrier': True})['job_id'])
    assert job['state'] == 'partial', job
    assert [c[0] for c in world.c.called('barrier')] == ['node1', 'node2']
    assert 'the remount on node2 may still run' in job['error']


def test_a_node_that_does_not_take_the_line_puts_it_back_and_nothing_is_remounted(world):
    world.c.fail[('node3', 'install')] = ['disk full']
    job = _wait(_put(world, {'write_barrier': True})['job_id'])
    assert job['state'] == 'failed', job
    for n, node in world.c.nodes.items():
        assert node.fstab['ocfsdata'] == _line(False), n
        assert node.barriers['ocfsdata'] is False, n
    assert world.c.called('barrier') == [] and row()['write_barrier'] is False


# --- off ------------------------------------------------------------------------------------

def test_off_needs_the_admins_word_and_then_runs_the_same_job_the_other_way(world, monkeypatch):
    ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
    for node in world.c.nodes.values():
        node.install(F.manifest(fstab_set={'ocfsdata': _line(True)})[0])
        node.barriers['ocfsdata'] = True
    got = _put(world, {'write_barrier': False}, 409)
    assert got['code'] == 'write_barrier_off_needs_ack' and 'power loss of the array' in got['error']
    assert world.c.called('install') == [] and row()['write_barrier'] is True
    job = _wait(_put(world, {'write_barrier': False, 'barrier_ack': True})['job_id'])
    assert job['state'] == 'done', job
    for n, node in world.c.nodes.items():
        assert node.fstab['ocfsdata'] == _line(False) and node.barriers['ocfsdata'] is False, n
    assert (row()['write_barrier'], row()['barrier_ack']) == (False, True)


def test_a_datastore_without_them_takes_the_word_alone_and_nothing_on_the_nodes(world):
    got = _put(world, {'write_barrier': False, 'barrier_ack': True}, 200)
    assert got['datastore']['barrier_ack'] is True and got['datastore']['write_barrier'] is False
    assert (row()['write_barrier'], row()['barrier_ack']) == (False, True)
    assert world.c.called('install') == [] and world.c.called('barrier') == []
    assert world.audit[-1][1:] == ('ocfs2.datastore.options', 'OCFS2 datastore ocfsdata: write barriers off, '
                                                              'acknowledged')
    # a client that sends what is stored without the word changes nothing
    assert 'job_id' not in _put(world, {'write_barrier': False}, 200)


def test_off_once_more_remounts_a_node_an_off_job_left_with_them(world, monkeypatch):
    # MK Dec 2026 - the row is off already, the look sees a node that still runs with them:
    # the same request with the word starts the job again, and nothing without the word
    ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
    for node in world.c.nodes.values():
        node.install(F.manifest(fstab_set={'ocfsdata': _line(True)})[0])
        node.barriers['ocfsdata'] = True
    world.c.fail[('node2', 'barrier:ocfsdata')] = ['mount: /mnt/pve/ocfsdata: mount point is busy']
    job = _wait(_put(world, {'write_barrier': False, 'barrier_ack': True})['job_id'])
    assert job['state'] == 'partial' and world.c.nodes['node2'].barriers['ocfsdata'] is True, job
    assert (row()['write_barrier'], row()['barrier_ack']) == (False, True)
    monkeypatch.setattr(H, '_cache', _cache({'node1': False, 'node2': True, 'node3': False}))
    assert _put(world, {'write_barrier': False}, 409)['code'] == 'write_barrier_off_needs_ack'
    job = _wait(_put(world, {'write_barrier': False, 'barrier_ack': True})['job_id'])
    assert job['state'] == 'done', job
    assert not any(node.barriers['ocfsdata'] for node in world.c.nodes.values())
    logs = ' '.join(s['message'] for s in job['steps'] if s['step'] == 'remount')
    assert 'node2: remounted with barrier=0' in logs and 'node1: mounted with barrier=0 already' in logs
    # once the look sees none with them, the same request has nothing to do
    monkeypatch.setattr(H, '_cache', _cache({'node1': False, 'node2': False, 'node3': False}))
    assert 'job_id' not in _put(world, {'write_barrier': False, 'barrier_ack': True}, 200)


def test_nothing_to_do_is_told_only_while_no_job_works_on_the_domain(world, monkeypatch):
    # MK Dec 2026 - an off job that has not written the row yet leaves it on: "on, nothing to
    # do" would be told while that job turns them off
    ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
    monkeypatch.setattr(H, '_cache', _cache({'node1': True, 'node2': True, 'node3': True}))
    assert 'job_id' not in _put(world, {'write_barrier': True}, 200)
    ocfs2_state.start_job(CID, 'datastore-options', ocfs2_jobs.claim_of(CID, N.CLUSTER), 'elsewhere:1', 300,
                          domain=N.CLUSTER)
    got = _put(world, {'write_barrier': True}, 409)
    assert got['code'] == 'domain_job_running' and 'wait until it is done' in got['error']
    # nor the word alone for a datastore without them
    ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=False)
    monkeypatch.setattr(H, '_cache', _cache({'node1': False, 'node2': False, 'node3': False}))
    assert _put(world, {'write_barrier': False, 'barrier_ack': True}, 409)['code'] == 'domain_job_running'
    assert row()['barrier_ack'] is False and world.c.called('install') == []


def test_a_job_that_turns_them_on_between_the_check_and_the_word_is_a_409(world, monkeypatch):
    """The word alone is written after the check that no job works on the domain. A job that
    starts in between and turns the barriers on makes the write refuse the word, which goes
    with barriers off only: the answer is that the datastore changed, not a 500, and the row
    keeps what the job wrote. Found by the daily scan, 23.12.2026."""
    real = R._domain_job

    def checked_then_a_job_writes(cid, domain):
        busy = real(cid, domain)
        ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
        return busy
    monkeypatch.setattr(R, '_domain_job', checked_then_a_job_writes)
    got = _put(world, {'write_barrier': False, 'barrier_ack': True}, 409)
    assert got['code'] == 'datastore_changed' and 'read it again' in got['error'], got
    assert (row()['write_barrier'], row()['barrier_ack']) == (True, False)
    assert world.c.called('install') == [] and world.c.called('barrier') == []


def test_a_datastore_made_again_under_the_same_id_is_not_the_one_the_request_was_for(world):
    # MK Dec 2026 - removed and made again before the job took the claim: the word for barriers
    # off was given for the datastore the route read
    d = ocfs2_state.get_domain(N.CLUSTER, CID)
    with pytest.raises(ocfs2_jobs.Refused) as e:
        ocfs2_datapath.start_datastore_options(CID, d, 'ocfsdata', None, barrier=True,
                                               expect=dict(row(), fs_uuid='0' * 32))
    assert e.value.code == 'datastore_changed' and e.value.status == 409
    assert world.c.called('install') == [] and row()['write_barrier'] is False
    view = ocfs2_datapath.start_datastore_options(CID, d, 'ocfsdata', None, barrier=True, expect=row())
    assert _wait(view['id'])['state'] == 'done'


class _Stop(BaseException):
    """PegaProx stops: nothing after it runs, no undo either."""


@pytest.mark.parametrize('on', [True, False])
def test_a_stop_between_the_lines_and_the_row_leaves_the_line_with_them(world, monkeypatch, on):
    # MK Dec 2026 - on writes the lines first, off the row first: whichever of the two is
    # written when PegaProx stops, the next mount runs with barriers where either still has them
    from pegaprox.core import ocfs2_flows
    if not on:
        ocfs2_state.update_datastore(CID, 'ocfsdata', write_barrier=True)
        for node in world.c.nodes.values():
            node.install(F.manifest(fstab_set={'ocfsdata': _line(True)})[0])
            node.barriers['ocfsdata'] = True
    first = []
    real_install, real_update = ocfs2_flows._install, ocfs2_state.update_datastore

    def install(run, step, *a, **kw):
        got = real_install(run, step, *a, **kw)
        if step == 'fstab':
            first.append('lines')
            raise _Stop()
        return got

    def update(*a, **kw):
        got = real_update(*a, **kw)
        first.append('row')
        raise _Stop()
    monkeypatch.setattr(ocfs2_flows, '_install', install)
    monkeypatch.setattr(ocfs2_state, 'update_datastore', update)
    d = ocfs2_state.get_domain(N.CLUSTER, CID)
    run = ocfs2_jobs.Run(CID, 'datastore-options', domain=N.CLUSTER, user='root')
    run.start()
    with pytest.raises(_Stop):
        ocfs2_datapath.run_datastore_options(run, d, 'ocfsdata', None, on)
    monkeypatch.setattr(ocfs2_state, 'update_datastore', real_update)
    # what the recovery of a stopped job does: the claim goes, nothing is taken back
    run.finish('failed', 'PegaProx stopped')
    # the line has them, the row says what it said before (on) or the new off (off)
    assert all(node.fstab['ocfsdata'] == _line(True) for node in world.c.nodes.values())
    assert row()['write_barrier'] is False
    assert first == (['lines'] if on else ['row'])
    # and the same request once more finds what to put right
    monkeypatch.setattr(ocfs2_flows, '_install', real_install)
    monkeypatch.setattr(H, '_cache', _cache({n: not on for n in world.c.nodes}))
    body = {'write_barrier': True} if on else {'write_barrier': False, 'barrier_ack': True}
    assert _wait(_put(world, body)['job_id'])['state'] == 'done'
    assert all(node.fstab['ocfsdata'] == _line(on) and node.barriers['ocfsdata'] is on
               for node in world.c.nodes.values())


def test_on_after_the_word_takes_the_word_back(world):
    _put(world, {'write_barrier': False, 'barrier_ack': True}, 200)
    _wait(_put(world, {'write_barrier': True})['job_id'])
    assert (row()['write_barrier'], row()['barrier_ack']) == (True, False)


@pytest.mark.parametrize('body', [{'barrier_ack': True}, {'write_barrier': True, 'barrier_ack': True},
                                  {'write_barrier': 1}, {'write_barrier': False, 'barrier_ack': 'yes'},
                                  {'fill_limit': 85, 'barrier_ack': True}])
def test_a_word_without_its_choice_or_a_value_that_is_no_flag_is_400(world, body):
    assert world.as_.put(URL, json=body).status_code == 400
    assert world.c.called('install') == [] and row()['barrier_ack'] is False


# --- what holds it back --------------------------------------------------------------------------

@pytest.mark.parametrize('code', ['datastore_hanging', 'datastore_read_only'])
def test_a_datastore_that_hangs_or_is_read_only_is_not_remounted(world, monkeypatch, code):
    item = {'code': code, 'severity': 'critical', 'node': 'node2', 'storage': 'ocfsdata',
            'message': f'ocfsdata is in trouble on node2 ({code}).'}
    monkeypatch.setattr(H, '_cache', _cache({'node1': False, 'node2': False, 'node3': False}, items=[item]))
    got = _put(world, {'write_barrier': True}, 409)
    assert got['code'] == code and 'once that is put right' in got['error']
    assert world.c.called('install') == [] and row()['write_barrier'] is False


def test_a_datastore_held_offline_or_a_job_on_the_domain_holds_it_back(world, monkeypatch):
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {
        'datastores': [{'storeid': 'ocfsdata', 'offline': {'reason': 'fsck', 'running': True, 'rc': None}}],
        'items': [], 'views': {}}})
    assert _put(world, {'write_barrier': True}, 409)['code'] == 'fsck_running'
    monkeypatch.setattr(H, '_cache', _cache({'node1': False, 'node2': False, 'node3': False}))
    ocfs2_state.start_job(CID, 'scripts-update', ocfs2_jobs.claim_of(CID, N.CLUSTER), 'elsewhere:1', 300,
                          domain=N.CLUSTER)
    assert _put(world, {'write_barrier': True}, 409)['code'] in ('claim_held', 'domain_job_running')
    assert world.c.called('install') == [] and row()['write_barrier'] is False


def test_the_switch_off_refuses_it(world):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    for body in ({'write_barrier': True}, {'write_barrier': False, 'barrier_ack': True}):
        assert _put(world, body, 403)['code'] == 'switched_off'


def test_the_status_reads_the_option_and_the_word_from_the_row(world, monkeypatch):
    _put(world, {'write_barrier': False, 'barrier_ack': True}, 200)
    d = ocfs2_state.get_domain(N.CLUSTER, CID)
    t = H._managed_target(dict(d, cluster_id=CID), fence=True, guard=True)
    assert {k: t['domain']['datastores'][0][k] for k in ('write_barrier', 'barrier_ack')} == \
        {'write_barrier': False, 'barrier_ack': True}
    # what the status route adds to the look of each datastore, from the row
    views = [{'domain': N.CLUSTER, 'datastores': [{'storeid': 'ocfsdata'}], 'views': {}}]
    R._status_more(CID, views, None)
    opts = views[0]['datastores'][0]['options']
    assert (opts['write_barrier'], opts['barrier_ack']) == (False, True)


def test_what_the_job_lacks_a_look_for_is_read_from_the_cache_only(world, monkeypatch):
    assert ocfs2_datapath.barrier_differs(CID, N.CLUSTER, 'ocfsdata', True) == ['node1', 'node2', 'node3']
    assert ocfs2_datapath.barrier_differs(CID, N.CLUSTER, 'ocfsdata', False) == []
    monkeypatch.setattr(H, '_cache', {})
    assert ocfs2_datapath.barrier_differs(CID, N.CLUSTER, 'ocfsdata', True) is None
    assert ocfs2_datapath.barrier_refusals(CID, N.CLUSTER, 'ocfsdata') == []


# --- the remount on a node, through a real bash ------------------------------------------------

@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


MP = f'/mnt/pve/{STOREID}'


def test_the_step_remounts_with_the_option_and_reads_back_what_the_kernel_runs(node):
    res = _run(node, T.barrier(STOREID, True))
    assert res['ok'] and res['barrier'] is True and not res['already'], res
    assert node.called('mount') == [f'-o remount,barrier=1 {MP}']
    assert node.called('umount') == []
    res = _run(node, T.barrier(STOREID, True))
    assert res['ok'] and res['already'] and len(node.called('mount')) == 1
    res = _run(node, T.barrier(STOREID, False))
    assert res['ok'] and res['barrier'] is False and node.called('mount')[-1] == f'-o remount,barrier=0 {MP}'


def test_a_remount_the_kernel_did_not_take_fails_the_step(node):
    node.flag('remount-noop')
    res = _run(node, T.barrier(STOREID, True))
    assert not res['ok'] and 'runs with barrier=0 after mount -o remount,barrier=1' in res['error']


def test_a_datastore_that_is_not_mounted_is_left_to_its_next_mount(node):
    node.set_mounts([('/etc/pve', 'fuse')])
    res = _run(node, T.barrier(STOREID, True))
    assert res['ok'] and res['mounted'] is False and node.called('mount') == []


def test_a_read_only_mount_and_another_filesystem_are_left_alone(node):
    node.set_mounts([(MP, 'ocfs2', node.devnum(N.DATA), 'ro,noatime,errors=remount-ro')])
    res = _run(node, T.barrier(STOREID, True))
    assert not res['ok'] and 'read-only' in res['error'] and node.called('mount') == []
    node.set_mounts([(MP, 'ocfs2', node.devnum(N.FREE))])
    res = _run(node, T.barrier(STOREID, True))
    assert not res['ok'] and 'not on the LUN of' in res['error'] and node.called('mount') == []


def test_another_filesystem_at_the_mountpoint_fails_the_step(node):
    # MK Dec 2026 - only a mountpoint with nothing on it is "not mounted, its next mount takes the
    # line": another filesystem there keeps the datastore from mounting at all
    node.set_mounts([(MP, 'ext4', '8:1')])
    res = _run(node, T.barrier(STOREID, True))
    assert not res['ok'] and 'holds another filesystem (ext4), not ocfsdata' in res['error'], res
    assert res['mounted'] is None and node.called('mount') == []


def _slow(node, wait, late, takes):
    """The barrier step with its waits cut down to `wait` and `late` seconds, on a remount that
    takes `takes` seconds."""
    with open(os.path.join(node.state, 'remount-sleep'), 'w') as fh:
        fh.write(f'{takes}\n')
    text = T.script('mount')
    assert text.count('REMOUNT_WAIT=60\n') == 1 and text.count('REMOUNT_LATE=30\n') == 1
    text = text.replace('REMOUNT_WAIT=60\n', f'REMOUNT_WAIT={wait}\n').replace('REMOUNT_LATE=30\n',
                                                                               f'REMOUNT_LATE={late}\n')
    call = T.barrier(STOREID, True)
    out = node.run_text(text, data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_a_remount_past_the_wait_is_waited_for_a_little_longer(node):
    res = _slow(node, 1, 10, 2)
    assert res['ok'] and res['barrier'] is True and not res['remounting'], res


def test_a_remount_that_still_runs_is_told_apart_and_never_killed(node):
    # MK Dec 2026 - the remount writes out what the node holds first; a slow array draws that
    # out past the step, and the job must not start the next node meanwhile
    res = _slow(node, 1, 1, 4)
    assert not res['ok'] and res['remounting'] is True, res
    assert 'still runs after 2 s; it is left to finish' in res['error']
    assert node.called('mount') == [f'-o remount,barrier=1 {MP}']
    # the remount the reader gave up on keeps the step's stderr until its end, so the bash
    # here comes back once it has run to its end, which it did
    res = _run(node, T.barrier(STOREID, True))
    assert res['ok'] and res['already'] and len(node.called('mount')) == 1, res


def test_no_remount_starts_while_one_from_before_holds_the_lock(node):
    lock = node.path(f'/run/pegaprox-ocfs2/remount-{STOREID}.lock')
    os.makedirs(os.path.dirname(lock), exist_ok=True)
    with open(lock, 'a') as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        res = _run(node, T.barrier(STOREID, True))
        assert not res['ok'] and res['remounting'] is True, res
        assert 'that an earlier step started still runs' in res['error'] and node.called('mount') == []
    res = _run(node, T.barrier(STOREID, True))
    assert res['ok'] and res['barrier'] is True and len(node.called('mount')) == 1, res
    # the options say barrier=1 now, but a remount still held may turn them off yet: no "already"
    with open(lock, 'a') as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        res = _run(node, T.barrier(STOREID, True))
        assert not res['ok'] and res['remounting'] is True and not res.get('already'), res
    assert len(node.called('mount')) == 1


def test_the_step_gets_the_time_of_both_waits():
    text = T.script('mount')
    wait = int(re.search(r'^REMOUNT_WAIT=([0-9]+)$', text, re.M).group(1))
    late = int(re.search(r'^REMOUNT_LATE=([0-9]+)$', text, re.M).group(1))
    assert '_bounded "$REMOUNT_WAIT" _remount "$want"' in text
    assert T.barrier(STOREID, True).timeout >= wait + late + 20


def test_the_answer_is_read_strictly():
    call = T.barrier('ocfsdata', True)
    def p(lines, status='ok'):
        rc = 0 if status == 'ok' else 1
        out = '\n'.join(['~~pp-ocfs2-step mount 1'] + lines + [f'~~end pp-ocfs2-step mount {status}']) + '\n'
        return T.parse(call, rc, out)
    assert p(['barrier ocfsdata 1'])['ok']
    assert not p(['barrier ocfsdata 0'])['ok']
    assert not p(['barrier other 1'])['ok']
    assert not p(['barrier ocfsdata 1', 'barrier ocfsdata 1'])['ok']
    assert p(['unmounted ocfsdata already'])['ok']
    # a remount that still runs is told only with a failure
    got = p(['remounting ocfsdata', 'failed it still runs'], 'failed')
    assert not got['ok'] and got['remounting'] is True and got['error'] == 'it still runs'
    assert 'does not add up' in p(['remounting ocfsdata', 'barrier ocfsdata 1'])['error']
    assert not p(['remounting other', 'failed it still runs'], 'failed')['remounting']

    def m(lines):
        out = '\n'.join(['~~pp-ocfs2-step mount 1'] + lines + ['~~end pp-ocfs2-step mount ok']) + '\n'
        return T.parse(T.mount('ocfsdata'), 0, out)
    # a mount in place says how it runs, a new one does not
    got = m(['barrier ocfsdata 1 already', 'mounted ocfsdata already'])
    assert got['ok'] and got['barrier'] is True and got['already']
    assert m(['mounted ocfsdata already'])['ok'] and m(['mounted ocfsdata already'])['barrier'] is None
    assert not m(['barrier ocfsdata 1', 'mounted ocfsdata already'])['ok']
    assert not m(['barrier ocfsdata 0 already', 'mounted ocfsdata'])['ok']
    assert not m(['barrier ocfsdata 1 already'])['ok']
    assert not m(['remounting ocfsdata', 'mounted ocfsdata already'])['ok']
    with pytest.raises(T.StepError):
        T.barrier('ocfsdata', 1)
