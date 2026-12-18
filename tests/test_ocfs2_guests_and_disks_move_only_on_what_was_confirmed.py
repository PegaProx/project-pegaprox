"""Guests and disks the OCFS2 jobs stop, move and make, by what was confirmed on the way.

  * a paused guest is offered Resume only where its node was seen to use the datastore
  * guests-recover stops a guest only for a target a fresh look saw ready, and a failure
    between its steps names where each guest stands as the job last read it
  * the mount PegaProx starts after a clean check is bound to the hold that asked for it
  * a rollback starts again a guest whose shutdown Proxmox VE had taken, once that shutdown
    ended
  * a grow writes the fstab line on a retry too, says it does not know where the tunefs
    answer was lost, and an evacuation starts no move while the one before may still run
  * a subcluster image whose answer was lost is taken where the storage shows it
  * pegaprox-snippets is offered with the digest of the read it was worked out from, and a
    domain the status has not looked at yet counts every node as unread

MK Dec 2026
"""
import types

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, Cluster, WITH_DATASTORE, db_domain, make_env, plan as fplan, run_job
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_datapath as D, ocfs2_flows as FL, ocfs2_grow as GR, ocfs2_jobs
from pegaprox.core import ocfs2_offline as OFF, ocfs2_subclusters as SC, ocfs2_vmguard as VG
from test_ocfs2_guests_start_elsewhere_only_after_a_confirmed_stop import (  # noqa: F401
    plan as rplan, refusals, run as rrun, world)

SID = 'ocfsdata'
STORES = {SID: {'storeid': SID, 'wwid': N.DATA}}


# --- paused guests -------------------------------------------------------------------------------

def _paused(node_probe):
    g = {'vmid': 101, 'node': 'node1', 'status': 'io-error', 'type': 'qemu',
         'config': {'scsi0': f'{SID}:101/vm-101-disk-0.qcow2,werror=stop,rerror=stop'}}
    lk = types.SimpleNamespace(guests=[g], readable={'node1': node_probe})
    return {i['code'] for i in D.paused_items(lk, STORES)}


def test_resume_is_offered_only_where_the_node_was_seen_to_use_the_datastore():
    unread = {'mounts': {'state': 'unknown'}, 'multipath': {'state': 'unknown'}}
    assert _paused(unread) == {'guests_paused_on_error'}
    seen = {'mounts': {'state': 'ok', 'mounts': [{'target': f'/mnt/pve/{SID}', 'check': 'ok',
                                                  'options': {'read_only': False}}]},
            'multipath': {'state': 'ok', 'devices': [{'wwid': N.DATA, 'active_paths': 2}]}}
    assert _paused(seen) == {'guests_paused_on_error_back'}
    seen['multipath'] = {'state': 'unknown'}
    assert _paused(seen) == {'guests_paused_on_error'}


# --- guests-recover ------------------------------------------------------------------------------

def test_a_look_too_old_or_without_the_targets_mount_does_not_pass_the_target(world):
    entry = H._cache[(CID, N.CLUSTER)]
    entry['checked_at'] = H._now() - H.STALE_AFTER - 5
    assert 'target_unhealthy' in refusals(rplan(world, [101]))
    entry['checked_at'] = H._now()
    entry['datastores'][0]['mounted_on'] = ['node1', 'node3']
    p = rplan(world, [101])
    assert 'target_unhealthy' in refusals(p)
    assert 'did not see ocfsdata mounted there' in next(i['message'] for i in p.refusals
                                                         if i['code'] == 'target_unhealthy')


def test_a_heartbeat_lun_that_is_the_datastores_lun_keeps_the_target_out_too(world):
    H._cache[(CID, N.CLUSTER)]['items'].append(
        {'code': 'heartbeat_lun_paths_failed', 'node': 'node2', 'wwid': N.DATA, 'severity': 'critical'})
    assert 'target_unhealthy' in refusals(rplan(world, [101]))


def test_the_target_is_held_against_the_look_again_before_each_stop(world):
    p = rplan(world, [101, 102])
    assert p.ok
    r = ocfs2_jobs.Run(CID, 'guests-recover', domain=N.CLUSTER, digest=p.digest(), user='root')
    r.start()
    real = D._post

    def post(mgr, path, data):
        got = real(mgr, path, data)
        if path.endswith('/qemu/101/status/start'):
            # the look after the first guest lost node2's mount
            H._cache[(CID, N.CLUSTER)]['datastores'][0]['mounted_on'] = ['node1', 'node3']
        return got
    D._post = post
    try:
        FL.runners()['guests-recover'](r, p)
    finally:
        D._post = real
    row = r.row()
    assert world.pve.guests[101]['node'] == 'node2' and world.pve.guests[102]['node'] == 'node1'
    assert world.pve.guests[102]['status'] == 'running'
    assert '102 (not touched' in row['error']


def test_a_failure_after_the_stop_names_the_guest_stopped_where_it_is(world, monkeypatch):
    real = ocfs2_jobs.Run.check

    def check(self, step):
        if step == 'move-101':
            raise ocfs2_jobs.nodejobs.StepFailed(step, 'the lease went')
        return real(self, step)
    monkeypatch.setattr(ocfs2_jobs.Run, 'check', check)
    row = rrun_raw(world, [101])
    assert '101 (stopped on node1)' in row['error'] and 'not touched' not in row['error'], row


def rrun_raw(w, guests, target='node2'):
    p = rplan(w, guests, target)
    assert p.ok, p.public()['refusals']
    r = ocfs2_jobs.Run(CID, 'guests-recover', domain=N.CLUSTER, digest=p.digest(), user='root')
    r.start()
    FL.runners()['guests-recover'](r, p)
    return r.row()


def test_a_move_whose_answer_got_lost_reports_where_the_guest_reads(world):
    real = world.mgr._api_post.side_effect

    def post(url, **kw):
        got = real(url, **kw)
        if url.endswith('/qemu/101/migrate'):
            raise ConnectionError('reset by peer')
        return got
    world.mgr._api_post.side_effect = post
    row = rrun_raw(world, [101])
    # it did move: the job says where it reads, and starts nothing
    assert world.pve.guests[101]['node'] == 'node2' and world.pve.guests[101]['status'] == 'stopped'
    assert '101 (stopped on node2)' in row['error'], row


# --- the mount after a clean check ---------------------------------------------------------------------

def test_the_mount_after_a_clean_check_names_the_hold_that_asked_for_it(monkeypatch):
    asked = []
    monkeypatch.setattr(FL, 'start_unattended', lambda op, cid, params, user='system': asked.append(params) or {})
    monkeypatch.setattr(ocfs2_jobs, 'running', lambda cid, domain=None: None)
    entry = {'managed': True, 'domain': N.CLUSTER, 'checked_at': 1000.0,
             'datastores': [{'storeid': SID, 'offline': {'reason': 'fsck', 'id': '0123456789abcdef', 'running': False,
                                                         'mixed': False, 'clean': True, 'remount': True}}]}
    asked_for, _view = OFF.follow(CID, entry, now=1001.0)
    assert asked_for and asked == [{'storeid': SID, 'expect_hold': '0123456789abcdef'}]


@pytest.fixture
def plain(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return e


def test_a_mount_bound_to_a_hold_that_is_gone_mounts_nothing(plain):
    p = fplan(plain, 'datastore-mount', {'storeid': SID, 'expect_hold': '0123456789abcdef'})
    assert 'hold_changed' in {i['code'] for i in p.refusals}
    assert 'hold_changed' not in {i['code'] for i in fplan(plain, 'datastore-mount', {'storeid': SID}).refusals}


# --- a rollback after a shutdown ----------------------------------------------------------------------

def test_a_guest_whose_shutdown_was_taken_is_started_again_once_it_ended(monkeypatch):
    state = {101: 'running'}
    polls = {'n': 0}
    posted = []

    class Resp:
        def __init__(self, code, data=None):
            self.status_code, self._data, self.text = code, data, '{"message": "refused"}'

        def json(self):
            return {'data': self._data}

    class Mgr:
        host, api_port = 'pve', 8006

        def _api_put(self, url, data=None, timeout=None):
            return Resp(200)

        _api_delete = _api_put

        def _api_post(self, url, data=None, timeout=None):
            path = url.split('/api2/json', 1)[1]
            posted.append(path)
            if path.endswith('/102/status/shutdown'):
                return Resp(500)
            if path.endswith('/status/start'):
                state[101] = 'running'
            return Resp(200, 'UPID:node1:00000001:00000002:6789ABCD:qmshutdown:101:root@pam:')

    def read(mgr, path, timeout=None):
        if '/tasks/' in path:
            polls['n'] += 1
            if polls['n'] >= 3:
                # the shutdown task ends, and the guest with it
                state[101] = 'stopped'
                return 200, {'status': 'stopped', 'exitstatus': 'OK'}
            return 200, {'status': 'running'}
        if path.endswith('/101/status/current'):
            return 200, {'status': state[101]}
        return 200, {'status': 'running'}
    monkeypatch.setattr(H, 'pve_read', read)
    clock = [0.0]
    monkeypatch.setattr(FL, '_mono', lambda: clock[0])
    monkeypatch.setattr(FL, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    monkeypatch.setattr(ha, 'confirm_step', lambda what: True)

    class Run:
        lost, id = False, 'f' * 16

        def check(self, step):
            pass

        def log(self, *a):
            pass
    run = Run()
    trail = FL._Trail(run)
    guests = [{'vmid': 101, 'node': 'node1', 'type': 'qemu'}, {'vmid': 102, 'node': 'node1', 'type': 'qemu'}]
    with pytest.raises(ocfs2_jobs.nodejobs.StepFailed):
        OFF._stop_guests(run, trail, Mgr(), guests)
    assert trail.roll_back() is True
    assert '/nodes/node1/qemu/101/status/start' in posted and state[101] == 'running'


# --- grow ------------------------------------------------------------------------------------------------

def test_a_files_only_grow_writes_the_fstab_line_too(monkeypatch):
    got = {}
    monkeypatch.setattr(FL, '_install', lambda run, step, shells, nodes, **kw: got.update(kw) or {})

    class Run:
        def log(self, *a):
            pass
    ds = {'storeid': SID, 'wwid': N.DATA}
    row = dict(ds, fs_uuid=N.DATA_UUID, size_bytes=200 * 1024 ** 3, localalloc_mb=8192)
    assert GR._grow_files(Run(), {}, {'name': N.CLUSTER}, ds, row, False) == []
    assert SID in got['fstab_set'] and 'localalloc=8192' in got['fstab_set'][SID]


def test_an_evacuation_starts_no_move_while_the_one_before_was_not_seen_to_end(monkeypatch):
    from pegaprox.background import ocfs2_aio
    from pegaprox.core import ocfs2_fill
    posts = []
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    monkeypatch.setattr(GR, '_post', lambda mgr, path, form: posts.append(path) or (f'UPID:{len(posts)}', None))
    monkeypatch.setattr(ocfs2_aio, 'follow', lambda *a, **kw: None)
    monkeypatch.setattr(GR, '_wait_task', lambda mgr, node, upid: (None, 'the move was not seen to end within 6 h'))
    monkeypatch.setattr(FL, '_audit', lambda *a, **kw: None)
    ended = {}

    class Run:
        cluster_id = CID

        def check(self, step):
            pass

        def log(self, *a):
            pass

        def finish(self, state, message=''):
            ended.update(state=state, message=message)
    moves = [{'disk': 'scsi0', 'vmid': 101, 'node': 'node1', 'type': 'qemu', 'to': 'ocfsdata2', 'size': 1},
             {'disk': 'scsi0', 'vmid': 102, 'node': 'node1', 'type': 'qemu', 'to': 'ocfsdata2', 'size': 1}]
    p = types.SimpleNamespace(ctx={'mgr': object(), 'domain': {'name': N.CLUSTER}, 'datastore': {'storeid': SID},
                                   'moves': moves})
    GR.run_evacuate(Run(), p)
    assert len(posts) == 1 and ended['state'] == 'failed' and 'UPID:1' in ended['message']


@pytest.fixture
def grow(db, monkeypatch):
    import _ocfs2_fake_grow as G
    from pegaprox.core import ocfs2_state
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_grow', True)
    gib = 1024 ** 3
    monkeypatch.setitem(N.SIZES, N.DATA, 100 * gib)
    st = G.state(e.c)
    st['lun'] = 200 * gib
    for g in st['nodes'].values():
        g['map'] = 200 * gib
        for p in g['paths']:
            p['bytes'] = 200 * gib
    return e


def test_a_tunefs_whose_answer_got_lost_says_it_does_not_know_whether_it_grew(grow):
    grow.c.answer_lost = {('node1', 'grow:tunefs')}
    row = run_job(grow, 'datastore-grow', {'storeid': SID})
    assert row['state'] == 'failed' and 'is not known' in row['error'], row
    assert 'nothing grew' not in row['error']


# --- subcluster images --------------------------------------------------------------------------------

def test_an_image_whose_answer_got_lost_is_taken_where_the_storage_shows_it(monkeypatch):
    from pegaprox.core import ocfs2_fill, ocfs2_state
    monkeypatch.setattr(ocfs2_state, 'datastores_enabled', lambda: True)
    monkeypatch.setattr(ocfs2_fill, 'config_refusal', lambda *a, **kw: None)
    listings = [set(), {0}]
    monkeypatch.setattr(SC, '_used_names', lambda mgr, node, sid, vmid: listings.pop(0))
    monkeypatch.setattr(SC, '_run_step', lambda mgr, node, call: {
        'ok': False, 'status': None, 'error': 'the SSH login broke off during the step'})
    place = SC.Placement(object(), CID, 'node1', 101, {'scsi1': f'{SID}:8,format=qcow2'})
    d = {'nodes': [{'node': 'node1'}]}
    ds = {'storeid': SID, 'wwid': N.DATA, 'preallocation': 'metadata'}
    storages = {SID: {'type': 'dir', 'path': f'/mnt/pve/{SID}', 'format': 'qcow2'}}
    got = SC._make(place, 'scsi1', SID, '8', [('format', 'format=qcow2')], d, ds, storages, {})
    assert got == f'{SID}:101/vm-101-disk-0.qcow2'
    # not there either: Proxmox VE's own allocation, and the text says what may show up
    listings[:] = [set(), set()]
    with pytest.raises(SC._Fallback) as fell:
        SC._make(place, 'scsi1', SID, '8', [('format', 'format=qcow2')], d, ds, storages, {})
    assert 'shows up later' in fell.value.why


# --- the VM start guard ---------------------------------------------------------------------------------

def test_a_domain_without_a_look_counts_every_node_as_unread(monkeypatch):
    monkeypatch.setattr(H, 'cached', lambda cid, name: None)
    assert VG._old_nodes(CID, {'name': N.CLUSTER}, ['node1', 'node2']) == ['node1', 'node2']


def test_the_snippet_storage_is_offered_from_a_read_and_read_again_when_it_changed(monkeypatch):
    lists = [[{'storage': VG.STORAGE, 'type': 'dir', 'path': VG.ocfs2_files.SNIPPET_DIR, 'content': 'snippets',
               'nodes': 'node1', 'digest': 'd1'}],
             [{'storage': VG.STORAGE, 'type': 'dir', 'path': VG.ocfs2_files.SNIPPET_DIR, 'content': 'snippets',
               'nodes': 'node1,node7', 'digest': 'd2'}]]
    monkeypatch.setattr(H, 'pve_list', lambda mgr, path, timeout=None: lists.pop(0) if len(lists) > 1 else lists[0])
    sent = []

    def write(mgr, method, path, data=None, **kw):
        sent.append(dict(data))
        # the first write comes too late: another domain's run changed the list meanwhile
        return (len(sent) > 1), 'detected modified configuration'
    monkeypatch.setattr(FL, '_pve_write', write)
    change, ok, why = VG.offer_storage(object(), ['node2', 'node3'])
    assert ok and change == ('nodes', ['node1', 'node2', 'node3', 'node7'])
    assert sent == [{'nodes': 'node1,node2,node3', 'digest': 'd1'}, {'nodes': 'node1,node2,node3,node7', 'digest': 'd2'}]
