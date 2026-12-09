"""The OCFS2 status loop (background/ocfs2_health.py): one probe per node and cycle, the PVE
API for the storages and guest disks, the evaluation into the cache - and whatever it could
not read is unknown, never ok.

The nodes answer through the Logins stand-in of _ocfs2_pve, the API through Pve; the
domain is the made-up one of _ocfs2_node. The starts are not staggered here (STEP_MAX 0),
test_ocfs2_status_cycle_of_200_nodes_stays_inside_its_interval.py times a whole cycle.

MK Nov 2026
"""
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, GUEST, Logins, Pve, health_answers, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_state
from pegaprox.globals import cluster_managers

DISK = 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'


@pytest.fixture
def loop(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_domain_clusters', [None])
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_active_since', [None])
    monkeypatch.setattr(H, '_last_prune', [0.0])
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    monkeypatch.setattr(H, '_stop', threading.Event())
    monkeypatch.setattr(H, 'STEP_MAX', 0)
    logins = Logins(health_answers(pve='9.2.25', fw=N.cluster_fw()))
    monkeypatch.setattr(H, '_opener', logins)
    yield logins
    cluster_managers.pop(CID, None)


def _pve(**kw):
    pve = Pve(**kw)
    cluster_managers[CID] = pve.manager()
    return pve


def _one():
    st = H.status(CID)
    assert len(st['domains']) == 1, st['domains']
    return st['domains'][0]


def _whats(view):
    return {(u['node'], u['what']) for u in view['unknown']}


def _codes(view, severity=None):
    return {i['code'] for i in view['items'] if severity is None or i['severity'] == severity}


# --- a look ----------------------------------------------------------------------------------

def test_a_look_logs_in_to_each_node_once_and_keeps_what_it_found(loop):
    seed_domain()
    pve = _pve()
    assert H.run_cycle() is True
    v = _one()
    assert (v['domain'], v['managed'], v['display_name'], v['state']) == (N.CLUSTER, True, 'san one', 'ok')
    assert v['unknown'] == [] and v['age_s'] == 0
    assert loop.count == {'node1': 1, 'node2': 1, 'node3': 1}
    assert all(s.closed for s in loop.shells)
    assert v['nodes'] == {n: {'readable': True, 'error': None, 'online': True} for n in N.NODES}
    assert [d['storeid'] for d in v['datastores']] == ['ocfsdata']
    # the health probe, never the full one with its reads of every LUN
    assert all(s.scripts[0][0] == H.ocfs2_probe.HEALTH_SCRIPT for s in loop.shells)
    assert '/storage' in pve.asked and '/cluster/config/nodes' in pve.asked


def test_what_the_nodes_show_becomes_the_state(loop):
    seed_domain()
    _pve()
    loop.answers = health_answers(pve='9.2.25', fw=N.cluster_fw(), per_node={2: {'mounted': False},
                                                                             3: {'failed': '1'}})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'critical'
    assert {'datastore_not_mounted', 'heartbeat_region_failed'} <= _codes(v, 'critical')


def test_a_node_that_does_not_answer_makes_the_domain_unknown(loop):
    seed_domain()
    _pve()
    loop.answers['node2'] = None
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown'
    assert ('node2', 'probe') in _whats(v)
    assert v['nodes']['node2']['readable'] is False and v['nodes']['node2']['error']


def test_a_known_critical_is_not_hidden_behind_an_unread_node(loop):
    seed_domain()
    _pve()
    loop.answers = health_answers(pve='9.2.25', fw=N.cluster_fw(), per_node={1: {'mounted': False}})
    loop.answers['node3'] = None
    H.run_cycle()
    assert _one()['state'] == 'critical'


def test_a_node_offline_in_proxmox_is_not_logged_in_to(loop):
    seed_domain()
    _pve(offline=('node3',))
    H.run_cycle()
    v = _one()
    assert 'node3' not in loop.count and loop.count == {'node1': 1, 'node2': 1}
    assert v['state'] == 'unknown'
    assert 'not online' in v['nodes']['node3']['error']


def test_a_node_whose_stats_stopped_coming_is_read_all_the_same(loop):
    # the lab: a datastore hung on two nodes, their pvestatd stood still on it, Proxmox VE listed
    # them as unknown, and the status read neither of them from the second look on
    seed_domain()
    pve = _pve()
    pve.data['/nodes'] = [{'node': 'node1', 'status': 'online'}, {'node': 'node2', 'status': 'unknown'},
                          {'node': 'node3', 'status': 'unknown'}]
    H.run_cycle()
    v = _one()
    assert loop.count == {'node1': 1, 'node2': 1, 'node3': 1}
    assert v['nodes']['node2']['readable'] is True and v['nodes']['node2']['online'] is False
    assert not [u for u in v['unknown'] if u['what'] == 'probe']


def test_a_cluster_that_is_no_proxmox_cluster_is_unknown_without_a_login(loop):
    seed_domain()
    pve = _pve()
    cluster_managers[CID].cluster_type = 'xcpng'
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown' and loop.count == {} and pve.asked == []
    assert (None, 'cluster') in _whats(v)


def test_a_cluster_that_is_not_connected_is_unknown_without_a_login(loop):
    seed_domain()
    cluster_managers[CID] = Pve().manager(connected=False)
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown' and loop.count == {}
    assert (None, 'cluster') in _whats(v)


def test_a_domain_without_nodes_is_never_ok(loop):
    seed_domain(nodes={})
    _pve()
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown' and loop.count == {}
    assert (None, 'nodes') in _whats(v)


def test_an_unreadable_storage_list_is_unknown(loop):
    seed_domain()
    _pve(fail={'/storage'})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown'
    assert (None, 'storages') in _whats(v)


# --- the guest disks, through the PVE API only -------------------------------------------------

def test_an_io_uring_disk_found_through_the_storage_content_is_critical(loop):
    seed_domain()
    pve = _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK}, None)})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'critical'
    disk = [i for i in v['items'] if i['code'] == 'disk_io_uring']
    assert [(i['vmid'], i['disk'], i['storage']) for i in disk] == [(GUEST, 'scsi0', 'ocfsdata')]
    assert f'/nodes/node2/qemu/{GUEST}/pending' in pve.asked
    # one content list per storage on the mount, through the first node that answers
    assert pve.asked.count('/nodes/node1/storage/ocfsdata/content') == 1
    assert '/nodes/node1/storage/ocfschain/content' in pve.asked


def test_aio_native_is_fine_and_a_pending_fix_is_not_yet(loop):
    seed_domain()
    _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK + ',aio=native'}, None)})
    H.run_cycle()
    assert _one()['state'] == 'ok'
    _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK}, {'scsi0': DISK + ',aio=native'})})
    H.run_cycle()
    it = next(i for i in _one()['items'] if i['code'] == 'disk_io_uring')
    assert it['severity'] == 'critical' and it['pending_fix'] is True


def test_a_storage_content_one_node_cannot_list_is_read_through_the_next(loop):
    seed_domain()
    pve = _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK + ',aio=native'}, None)},
               fail={'/nodes/node1/storage/ocfsdata/content'})
    H.run_cycle()
    assert _one()['state'] == 'ok'
    assert '/nodes/node2/storage/ocfsdata/content' in pve.asked


def test_a_storage_content_no_node_lists_leaves_the_disks_unknown(loop):
    seed_domain()
    _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK}, None)},
         fail={f'/nodes/node{i}/storage/ocfsdata/content' for i in (1, 2, 3)})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown' and (None, 'guest disks') in _whats(v)
    assert 'disk_io_uring' not in _codes(v)


def test_a_guest_list_that_cannot_be_read_leaves_the_disks_unknown(loop):
    seed_domain()
    _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK}, None)}, fail={'/cluster/resources?type=vm'})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown'
    assert [u['why'] for u in v['unknown'] if u['what'] == 'guest disks'] == ['the guest list could not be read']


def test_a_guest_config_that_cannot_be_read_leaves_the_disks_unknown(loop):
    seed_domain()
    _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK + ',aio=native'}, None),
                 102: ('node3', 'qemu', {'scsi0': 'ocfsdata:102/vm-102-disk-0.qcow2,aio=native'}, None)},
         fail={'/nodes/node3/qemu/102/pending'})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown'
    assert any(u['what'] == 'guest disks' and '1 guest' in u['why'] for u in v['unknown'])


def test_a_volume_whose_guest_is_gone_is_noted_and_leaves_nothing_unknown(loop):
    """The guest list holds every guest config of the cluster: an image whose owner is not in
    it belongs to no guest, and would otherwise keep the domain unknown for good."""
    seed_domain()
    pve = _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK + ',aio=native'}, None)})
    for n in N.NODES:
        pve.data[f'/nodes/{n}/storage/ocfsdata/content'].append(
            {'volid': 'ocfsdata:555/vm-555-disk-0.qcow2', 'vmid': 555, 'content': 'images', 'format': 'qcow2'})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'ok' and v['unknown'] == []
    it = next(i for i in v['items'] if i['code'] == 'volumes_without_guest')
    assert it['severity'] == 'info' and it['vmids'] == [555]
    assert not [p for p in pve.asked if '/555/' in p]


def test_a_guest_listed_without_a_node_name_it_could_be_asked_on_is_unknown(loop):
    seed_domain()
    pve = _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK + ',aio=native'}, None)})
    pve.data['/cluster/resources?type=vm'][0]['node'] = 'node2; id'
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown'
    assert [u['why'] for u in v['unknown'] if u['what'] == 'guest disks'] == \
        ['1 guest(s) with a volume here are listed without a node']
    # it is there, only not where it could be asked: no volume without a guest
    assert 'volumes_without_guest' not in _codes(v)
    assert not [p for p in pve.asked if 'id/' in p or '%20' in p]


def test_a_disabled_storage_is_not_listed_and_says_its_disks_wait(loop):
    """Proxmox VE refuses the content of a disabled storage; that is no gap to stay unknown on."""
    seed_domain()
    storages = [dict(e, disable=1) if e['storage'] == 'ocfschain' else e for e in N.STORAGES]
    pve = _pve(storages=storages, fail={f'/nodes/node{i}/storage/ocfschain/content' for i in (1, 2, 3)})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'ok' and v['unknown'] == []
    it = next(i for i in v['items'] if i['code'] == 'storage_disabled')
    assert it['storage'] == 'ocfschain' and 'enabled again' in it['message']
    assert not [p for p in pve.asked if '/storage/ocfschain/content' in p]


def test_a_storage_is_listed_through_a_node_it_is_offered_on_first(loop):
    seed_domain()
    storages = [dict(e, nodes='node3') if e['storage'] == 'ocfsdata' else e for e in N.STORAGES]
    pve = _pve(storages=storages)
    H.run_cycle()
    assert _one()['state'] == 'ok'
    asked = [p for p in pve.asked if p.endswith('/storage/ocfsdata/content')]
    assert asked == ['/nodes/node3/storage/ocfsdata/content']


def test_no_time_left_for_the_storage_contents_is_unknown_and_asks_nothing(loop):
    pve = _pve()
    seen = H._Seen(CID, cluster_managers[CID])
    on = H.ocfs2_eval.storages_on_mounts(N.STORAGES, ['/mnt/pve/ocfsdata'])
    asked = len(pve.asked)
    assert H._contents(seen, ['node1', 'node2'], on, H._mono() - 1) == (None, 'no time left for the storage contents')
    assert len(pve.asked) == asked


def test_no_time_left_for_the_guest_configs_is_unknown_and_reads_none(loop, monkeypatch):
    pve = _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK}, None)})
    seen = H._Seen(CID, cluster_managers[CID])
    on = H.ocfs2_eval.storages_on_mounts(N.STORAGES, ['/mnt/pve/ocfsdata'])
    # the contents fit in, the configs no more
    clock = iter([0.0, 0.0, 10.0, 10.0, 10.0])
    monkeypatch.setattr(H, '_mono', lambda: next(clock))
    guests, unknown, _notes, held = H.guests_on(seen, ['node1'], on, 5.0)
    assert guests == [] and [u['why'] for u in unknown] == ['no time left for the configs of 1 guest(s)']
    # the guest still has its volume there, read or not
    assert held == {GUEST}
    assert not [p for p in pve.asked if p.endswith('/pending')]


def test_a_pending_row_with_an_overlong_key_is_dropped(loop):
    pve = _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK}, None)})
    pve.data[f'/nodes/node2/qemu/{GUEST}/pending'].append({'key': 'k' * 65, 'value': 'x'})
    g = H._guest(H._Seen(CID, cluster_managers[CID]), ('node2', 'qemu'), GUEST)
    assert set(g['config']) == {'scsi0'}


def test_only_node_names_proxmox_could_have_count_as_nodes():
    listed = [{'node': 'node1', 'status': 'online'}, {'node': 'node2 x', 'status': 'online'},
              {'node': '-node3', 'status': 'online'}, {'node': 7, 'status': 'online'},
              {'node': 'node4', 'status': 'offline'}]
    assert H.online_nodes(listed) == {'node1': True, 'node4': False}


def test_more_guests_than_one_look_reads_leave_the_rest_unknown(loop, monkeypatch):
    monkeypatch.setattr(H, 'GUESTS_MAX', 1)
    seed_domain()
    _pve(guests={GUEST: ('node2', 'qemu', {'scsi0': DISK + ',aio=native'}, None),
                 102: ('node3', 'qemu', {'scsi0': 'ocfsdata:102/vm-102-disk-0.qcow2,aio=native'}, None)})
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown'
    assert any('1 of 2 guests' in (u['why'] or '') for u in v['unknown'])


# --- what the cache answers ----------------------------------------------------------------------

def test_a_managed_domain_not_looked_at_yet_is_pending(loop):
    seed_domain()
    v = _one()
    assert v['state'] == 'pending' and v['checked_at'] is None
    assert (None, 'status') in _whats(v)


def test_a_look_older_than_stale_after_is_unknown(loop):
    seed_domain()
    _pve()
    H.run_cycle()
    later = time.time() + H.STALE_AFTER + 61
    v = H.status(CID, now=later)['domains'][0]
    assert v['state'] == 'unknown' and v.get('stale') is True
    assert (None, 'status') in _whats(v)


def test_an_unreadable_domain_table_starts_no_cycle_and_fails_the_status(loop, monkeypatch):
    seed_domain()
    _pve()

    def broken(cluster_id=None):
        raise RuntimeError('no such table: ocfs2_domains')
    monkeypatch.setattr(ocfs2_state, 'list_domains', broken)
    assert H.run_cycle() is False
    assert loop.count == {}
    with pytest.raises(RuntimeError):
        H.status(CID)
    assert H.alert_view(CID) is None


def test_a_look_that_fails_leaves_the_domain_unknown(loop, monkeypatch):
    seed_domain()
    _pve()
    H.run_cycle()
    assert _one()['state'] == 'ok'

    def broken(*a, **kw):
        raise KeyError('mounts')
    monkeypatch.setattr(H.ocfs2_eval, 'health', broken)
    H.run_cycle()
    v = _one()
    assert v['state'] == 'unknown' and (None, 'look') in _whats(v)


def test_the_local_alloc_moves_are_compared_with_the_last_look(loop):
    seed_domain()
    _pve()
    # a window the mount set below the recommendation, so the moves are a warning
    loop.answers = health_answers(pve='9.2.25', fw=N.cluster_fw(), la_moves=3, la_bits=256)
    H.run_cycle()
    assert 'localalloc_window_moves' not in _codes(_one())
    loop.answers = health_answers(pve='9.2.25', fw=N.cluster_fw(), la_moves=5, la_bits=256)
    H.run_cycle()
    assert 'localalloc_window_moves' in _codes(_one(), 'warning')


# --- no overlap, the active only ----------------------------------------------------------------

def test_a_cycle_does_not_start_while_the_last_one_runs(loop):
    seed_domain()
    _pve()
    assert H._run_lock.acquire(blocking=False)
    try:
        assert H.run_cycle() is False
    finally:
        H._run_lock.release()
    assert loop.count == {}


def test_a_cluster_whose_last_look_still_runs_is_skipped(loop):
    seed_domain()
    _pve()
    H._inflight.add(CID)
    assert H.run_cycle() is True
    assert loop.count == {} and H._cycle['skipped'] == 1
    assert _one()['state'] == 'pending'


def test_a_standby_looks_at_nothing(loop, monkeypatch):
    seed_domain()
    _pve()
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    H.run_cycle()
    assert loop.count == {}


def test_the_loop_runs_cycles_on_the_active_only_and_stops(loop, monkeypatch):
    ran = []
    active = {'now': False}
    monkeypatch.setattr(H, 'run_cycle', lambda: ran.append(1) or True)
    monkeypatch.setattr(H, '_prune', lambda: None)
    monkeypatch.setattr(ha, 'is_active', lambda: active['now'])
    monkeypatch.setattr(H, 'INTERVAL', 0.05)
    monkeypatch.setattr(H, 'TICK', 0.01)
    monkeypatch.setattr(H, '_thread', None)
    H.start_ocfs2_health_thread()
    try:
        time.sleep(0.2)
        assert ran == [] and H._active_since[0] is None
        active['now'] = True
        time.sleep(0.2)
        assert len(ran) >= 2 and H._active_since[0] is not None
    finally:
        H.stop_ocfs2_health_thread()
        H._thread.join(1)
    assert not H._thread.is_alive()
    seen = len(ran)
    time.sleep(0.1)
    assert len(ran) == seen


def test_old_job_logs_are_pruned_once_in_a_while(loop, monkeypatch):
    calls = []
    monkeypatch.setattr(ocfs2_state, 'prune_jobs', lambda: calls.append(1) or 0)
    H._prune()
    H._prune()
    assert calls == [1]


# --- domains PegaProx does not manage -----------------------------------------------------------

def _discover(answers):
    from pegaprox.core import ocfs2_probe
    probes = {n: ocfs2_probe.parse_probe(t, False, n) for n, t in answers.items()}
    return H.note_discovery(CID, probes, N.STORAGES, list(N.NODES))


def test_a_discovered_domain_is_looked_at_with_the_others(loop):
    _pve()
    found = _discover(health_answers())
    assert [d['cluster_name'] for d in found] == [N.CLUSTER]
    H.run_cycle()
    v = _one()
    assert (v['domain'], v['managed']) == (N.CLUSTER, False)
    assert v['state'] in ('ok', 'warning') and loop.count == {'node1': 1, 'node2': 1, 'node3': 1}
    # the storage that is the mountpoint names it, not the one below it
    assert [(d['storeid'], d['storages']) for d in v['datastores']] == [('ocfsdata', ['ocfschain', 'ocfsdata'])]


def test_a_cluster_without_any_ocfs2_is_not_looked_at(loop):
    _pve()
    bare = {n: N.frame(N.bodies(i, **dict(N.FRESH, pkgs={'ocfs2-tools': None})), full=False)
            for i, n in ((1, 'node1'), (2, 'node2'), (3, 'node3'))}
    assert _discover(bare) == []
    assert H._discovered == {}
    H.run_cycle()
    assert loop.count == {} and H.status(CID)['domains'] == []


def test_a_rediscovery_forgets_a_domain_only_once_every_node_answered(loop):
    _pve()
    _discover(health_answers())
    bare = {n: N.frame(N.bodies(i, **dict(N.FRESH, pkgs={'ocfs2-tools': None})), full=False)
            for i, n in ((1, 'node1'), (2, 'node2'), (3, 'node3'))}
    # node3 does not answer: it may still run the domain
    _discover({'node1': bare['node1'], 'node2': bare['node2'], 'node3': 'garbage'})
    assert N.CLUSTER in H._discovered[CID]['domains']
    _discover(bare)
    assert CID not in H._discovered


def test_a_discovery_keeps_at_most_so_many_domains_of_a_cluster(loop, monkeypatch):
    monkeypatch.setattr(H, 'DISCOVERED_MAX', 1)
    _pve()
    found = _discover(health_answers(configfs_clusters=[N.CLUSTER, 'ppother00001']))
    assert {d['cluster_name'] for d in found} == {N.CLUSTER, 'ppother00001'}
    assert len(H._discovered[CID]['domains']) == 1


def test_a_discovered_datastore_is_named_only_by_what_passes_for_a_storage_id(loop):
    rec = H._record({'cluster_name': N.CLUSTER, 'nodes': {}, 'datastores': [
        {'mountpoint': '/srv/a b\x07', 'label': '<b>x</b>', 'uuid': N.DATA_UUID, 'wwid': None, 'storages': []},
        {'mountpoint': '/srv/data', 'label': 'bad label!', 'uuid': None, 'wwid': None, 'storages': ['bad id!']},
        {'mountpoint': '/srv/x', 'label': 'san-a', 'uuid': None, 'wwid': None, 'storages': []},
    ]}, {})
    # nothing usable: a neutral name, never the UUID (it reaches callers without cluster.admin)
    assert [d['storeid'] for d in rec['datastores']] == ['(unnamed 1)', 'data', 'san-a']
    assert rec['datastores'][0]['uuid'] == N.DATA_UUID
    assert rec['datastores'][1]['storages'] == []


def test_a_discovered_domain_that_left_every_node_is_dropped(loop):
    _pve()
    _discover(health_answers())
    loop.answers = {n: N.frame(N.bodies(i, **N.FRESH), full=False)
                    for i, n in ((1, 'node1'), (2, 'node2'), (3, 'node3'))}
    H.run_cycle()
    assert H.status(CID)['domains'] == []
    assert CID not in H._discovered


def test_a_discovered_domain_is_kept_while_a_node_does_not_answer(loop):
    _pve()
    _discover(health_answers())
    loop.answers = {n: N.frame(N.bodies(i, **N.FRESH), full=False)
                    for i, n in ((1, 'node1'), (2, 'node2'))}
    H.run_cycle()
    v = _one()
    # node1 and node2 no longer run it, which is critical; node3 may still
    assert v['managed'] is False and v['state'] == 'critical'
    assert ('node3', 'probe') in _whats(v)
    assert N.CLUSTER in H._discovered[CID]['domains']


def test_a_discovered_domain_that_is_managed_now_is_looked_at_once(loop):
    _pve()
    _discover(health_answers())
    seed_domain()
    H.run_cycle()
    assert H._cycle['domains'] == 1
    assert loop.count == {'node1': 1, 'node2': 1, 'node3': 1}
    v = _one()
    assert v['managed'] is True
    assert CID not in H._discovered


def test_a_node_in_two_domains_is_probed_once_per_cycle(loop):
    """A stray cluster.conf can put a node into a discovered domain as well."""
    seed_domain()
    _pve()
    H._discovered[CID] = {'at': time.time(), 'domains': {'otherdomain1': {
        'nodes': ['node1'], 'numbers': {'node1': 1}, 'dead_threshold': 31, 'hb_wwids': [], 'datastores': []}}}
    H.run_cycle()
    assert H._cycle['domains'] == 2
    assert loop.count == {'node1': 1, 'node2': 1, 'node3': 1}
    # and node1 runs no such domain: gone again
    assert {d['domain'] for d in H.status(CID)['domains']} == {N.CLUSTER}
