"""The OCFS2 read routes (api/ocfs2.py) through the real app.

The status is storage.view on the whole cluster and comes from the cache; WWIDs, UUIDs,
paths, errors and kernel lines only reach a caller with cluster.admin. A caller confined to
a pool or a guest of the cluster reads none of it: that is a claim on guests, not on the
SAN. Discovery, the LUN list, the deep check of one LUN and the preflight log in to the
nodes: cluster.admin and the whole cluster, one of them per cluster at a time, and nothing
reaches a node before the request was checked. Other clusters of this PegaProx are named
in the LUN list only to a caller who reaches them.

Four callers: the admin, a caller confined to a pool of the cluster who holds storage.view
and cluster.admin, an operator of the owning tenant with storage.view only, and one with
cluster.admin. Then a portal_only account.

MK Nov 2026
"""
import json
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Logins, Pve, health_answers, seed_domain
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_probe
from pegaprox.globals import cluster_managers

BASE = f'/api/clusters/{CID}/ocfs2'
STATUS = f'{BASE}/status'
LIVE = {
    'discover': f'{BASE}/discover',
    'luns': f'{BASE}/luns',
    'check': f'{BASE}/luns/{N.FREE}/check',
    'preflight': f'{BASE}/preflight?nodes=node1,node2,node3',
}
WHOLE = 'affects the whole cluster'
SECRETS = (N.DATA, N.HB[0], N.DATA_UUID, '/mnt/pve', 'dio_end_io', 'stat hung')


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(R, '_busy', set())
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    seed.pool(CID, 'pool1', 'pooled', ['vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    users = {
        'admin': seed.user('root', role='admin'),
        'confined': seed.user('pooled', role='user', tenant_id='t_pool',
                              permissions=['storage.view', 'cluster.admin']),
        'operator': seed.user('storeop', role='user', tenant_id='acme'),
        'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']),
        'portal': seed.user('portaluser', role='user', tenant_id='acme', portal_only=True),
        'outsider': seed.user('elsewhere', role='user', tenant_id='t_pool'),
        'blind': seed.user('nostore', role='user', tenant_id='acme', denied=['storage.view']),
        'noguests': seed.user('noguests', role='user', tenant_id='acme', denied=['vm.view']),
    }
    pve = Pve()
    api.set_manager(CID, pve.manager())
    logins = Logins(health_answers(full=True, pve='9.2.25', fw=N.cluster_fw()))
    monkeypatch.setattr(R, '_opener', logins)
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.pve, w.logins, w.api = pve, logins, api
    return w


def _status_entry(items=(), unknown=()):
    seed_domain()
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'display_name': 'san one', 'state': 'critical',
        'items': list(items), 'unknown': list(unknown),
        'nodes': {'node2': {'readable': False, 'error': 'stat hung on /mnt/pve/ocfsdata'}},
        'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID,
                        'mountpoint': '/mnt/pve/ocfsdata', 'storages': ['ocfsdata']}],
        'checked_at': time.time(), 'duration_s': 1.0, 'deadline_s': 185, 'lawinmoves': {}}


ITEMS = [
    {'code': 'kmsg_direct_io_failed', 'severity': 'critical', 'node': 'node1',
     'message': f'node1 logged 1. Last: {N.DIO_FAILED}'},
    {'code': 'paths_degraded', 'severity': 'warning', 'node': 'node2', 'wwid': N.DATA,
     'message': f'{N.DATA} runs on 1 of 2 path(s) on node2.'},
    {'code': 'disk_io_uring', 'severity': 'critical', 'node': 'node1', 'storage': 'ocfsdata', 'vmid': 100,
     'disk': 'scsi0', 'message': 'VM 100 scsi0 on ocfsdata uses io_uring'},
    {'code': 'disk_io_uring', 'severity': 'critical', 'node': 'node1', 'storage': 'ocfsdata', 'vmid': 101,
     'disk': 'scsi0', 'message': 'VM 101 scsi0 on ocfsdata uses io_uring'},
]
UNKNOWN = [{'node': 'node2', 'what': 'mount of ocfsdata', 'why': 'stat hung on /mnt/pve/ocfsdata'}]


# --- the status -----------------------------------------------------------------------------

@pytest.mark.parametrize('kind', ['admin', 'cluster_admin'])
def test_the_admin_and_a_cluster_admin_read_the_whole_status(world, kind):
    _status_entry(ITEMS, UNKNOWN)
    r = world.as_[kind].get(STATUS)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_json()
    assert body['full'] is True and body['switches'] == {'enabled': False, 'online_grow': False,
                                                         'online_regions': False, 'fast_clone': False}
    d = body['domains'][0]
    assert d['datastores'][0]['wwid'] == N.DATA and d['unknown'][0]['why'].startswith('stat hung')
    assert world.logins.count == {}


def test_a_cluster_admin_reads_the_array_region_and_preference_of_each_datastore_lun(world):
    """The datastore entries carry the LUN's array, its place among the heartbeat regions and
    whether it may carry one (the region badge and the heartbeat select of the panel)."""
    from pegaprox.core import ocfs2_state
    _status_entry(ITEMS, UNKNOWN)
    ds = world.as_['cluster_admin'].get(STATUS).get_json()['domains'][0]['datastores'][0]
    assert (ds['array'], ds['region'], ds['region_pref']) == (None, None, 'auto')
    ocfs2_state.set_lun(CID, N.DATA, array_key='array-b', region_pref='prefer')
    ds = world.as_['cluster_admin'].get(STATUS).get_json()['domains'][0]['datastores'][0]
    assert (ds['array'], ds['region'], ds['region_pref']) == ('array-b', None, 'prefer')


def test_a_cluster_admin_reads_the_heartbeat_regions_the_domain_has_and_had(world):
    """known_regions as the database row has it: every heartbeat region with its LUN and the
    N of its label, read only here."""
    from pegaprox.core import ocfs2_state
    _status_entry(ITEMS, UNKNOWN)
    known = [{'uuid': N.REGIONS[0], 'wwid': N.HB[0], 'n': 1}, {'uuid': 'C0000000000000000000000000000016',
                                                              'wwid': N.FREE, 'n': None}]
    conn = ocfs2_state.get_db().conn
    conn.execute('UPDATE ocfs2_domains SET known_regions = ?', (json.dumps(known),))
    conn.commit()
    for kind in ('cluster_admin', 'admin'):
        assert world.as_[kind].get(STATUS).get_json()['domains'][0]['known_regions'] == known
    assert 'known_regions' not in world.as_['operator'].get(STATUS).get_json()['domains'][0]


def test_a_datastore_lun_that_carries_no_region_has_the_array_the_look_found(world):
    """A LUN without a region keeps no array in its row: the entry says what the look found,
    as the regions view lists it among the candidates. An admin's name is meant at once."""
    from pegaprox.core import ocfs2_state
    _status_entry(ITEMS, UNKNOWN)
    found = 'iqn:iqn.2005-10.org.example:san'
    H._cache[(CID, N.CLUSTER)]['views'] = {'ocfs2_regions': {'list': [], 'candidates': [
        {'wwid': N.DATA, 'storeid': 'ocfsdata', 'array': found, 'array_source': 'probe'}]}}
    ds = world.as_['cluster_admin'].get(STATUS).get_json()['domains'][0]['datastores'][0]
    assert (ds['array'], ds['region']) == (found, None)
    ocfs2_state.set_lun(CID, N.DATA, array_key='array-b')
    ds = world.as_['cluster_admin'].get(STATUS).get_json()['domains'][0]['datastores'][0]
    assert ds['array'] == 'array-b'


def test_without_cluster_admin_the_status_carries_no_san_detail(world):
    _status_entry(ITEMS, UNKNOWN)
    r = world.as_['operator'].get(STATUS)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_json()
    assert body['full'] is False and 'cycle' not in body
    text = json.dumps(body)
    for s in SECRETS:
        assert s not in text, s
    d = body['domains'][0]
    assert d['state'] == 'critical' and {i['code'] for i in d['items']} == \
        {'kmsg_direct_io_failed', 'paths_degraded', 'disk_io_uring'}
    assert d['unknown'] == [{'node': 'node2', 'what': 'mount of ocfsdata'}]
    # the size from the database row until a look read it with df
    assert d['datastores'] == [{'storeid': 'ocfsdata', 'storages': ['ocfsdata'], 'mounted_on': None,
                                'mounts_unread': [], 'size_bytes': 100 * N.GIB, 'used_bytes': None,
                                'snapshot_mode': 'internal', 'offline': None,
                                'options': {'preallocation': 'metadata', 'guest_trim': False, 'space_reclaim': 'daily',
                                            'fill_limit': 90, 'subclusters': False, 'overcommit_warn': None,
                                            'write_barrier': False, 'barrier_ack': False},
                                # no figure the lock could go by yet, and no look at the LUN
                                'fill_limit': 90, 'effective_pct': None, 'locked': None, 'reserve_bytes': None,
                                'lun_size_bytes': None, 'can_grow': False,
                                # nor at the volumes on it: not known, never 0
                                'provisioned_bytes': None, 'allocated_bytes': None, 'volume_count': None,
                                'provisioned_pct': None, 'provisioned_at': None, 'provisioned_stale': False,
                                'provisioned_why': 'not read yet'}]
    assert d['nodes'] == {'node2': {'readable': False}}


def test_a_caller_confined_to_a_pool_reads_no_status_whatever_it_holds(world):
    _status_entry(ITEMS, UNKNOWN)
    r = world.as_['confined'].get(STATUS)
    assert r.status_code == 403 and WHOLE in r.get_json()['error']
    assert 'domains' not in r.get_json()


def test_a_guest_is_named_in_the_status_only_to_who_may_see_it(world):
    _status_entry(ITEMS)
    def vmids(kind):
        d = world.as_[kind].get(STATUS).get_json()['domains'][0]
        return sorted(i.get('vmid') or 0 for i in d['items'] if i['code'] == 'disk_io_uring')
    # the items stay, without naming the guests
    assert vmids('noguests') == [0, 0]
    assert vmids('operator') == [100, 101]


def test_a_caller_outside_the_cluster_reads_no_status(world):
    _status_entry(ITEMS)
    r = world.as_['outsider'].get(STATUS)
    assert r.status_code == 403 and r.get_json()['error'] == 'Access denied to this cluster'


def test_a_caller_without_storage_view_reads_no_status(world):
    _status_entry(ITEMS)
    r = world.as_['blind'].get(STATUS)
    assert r.status_code == 403 and r.get_json()['required'] == 'storage.view'


def test_a_status_before_the_first_look_is_pending_never_empty(world):
    seed_domain()
    d = world.as_['admin'].get(STATUS).get_json()['domains']
    assert [(x['domain'], x['state']) for x in d] == [(N.CLUSTER, 'pending')]


def test_an_unreadable_domain_table_is_an_error_not_an_empty_status(world, monkeypatch):
    def broken(cluster_id=None):
        raise RuntimeError('no such table: ocfs2_domains')
    monkeypatch.setattr(H.ocfs2_state, 'list_domains', broken)
    r = world.as_['admin'].get(STATUS)
    assert r.status_code == 500 and 'domains' not in r.get_json()


def test_a_standby_that_does_not_hand_it_on_answers_no_status_of_its_own(world, monkeypatch):
    _status_entry(ITEMS)
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'forwards_read', lambda rule, view_args=None: False)
    r = world.as_['admin'].get(STATUS)
    assert r.status_code == 503 and 'standby' in r.get_json()['error']
    for path in LIVE.values():
        r = world.as_['admin'].get(path)
        assert r.status_code == 503, path
    assert world.logins.count == {}


# --- the reads that log in to the nodes ------------------------------------------------------

@pytest.mark.parametrize('route', sorted(LIVE))
def test_an_operator_without_cluster_admin_is_refused_before_any_login(world, route):
    r = world.as_['operator'].get(LIVE[route])
    assert r.status_code == 403
    assert r.get_json()['code'] == 'MISSING_PERMISSION' and r.get_json()['required'] == 'cluster.admin'
    assert world.logins.count == {} and world.pve.asked == []


@pytest.mark.parametrize('route', sorted(LIVE))
def test_a_confined_caller_is_refused_whatever_it_holds(world, route):
    r = world.as_['confined'].get(LIVE[route])
    assert r.status_code == 403 and WHOLE in r.get_json()['error']
    assert world.logins.count == {} and world.pve.asked == []


@pytest.mark.parametrize('route', sorted(LIVE) + ['status'])
def test_a_portal_only_account_reaches_none_of_them(world, route):
    r = world.as_['portal'].get(LIVE.get(route, STATUS))
    assert r.status_code == 403 and r.get_json()['code'] == 'PORTAL_ONLY'
    assert world.logins.count == {}


@pytest.mark.parametrize('route', sorted(LIVE))
def test_one_read_per_cluster_at_a_time(world, route):
    R._busy.add(CID)
    r = world.as_['admin'].get(LIVE[route])
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_READ_BUSY'
    assert world.logins.count == {}
    R._busy.discard(CID)


@pytest.mark.parametrize('kind', ['admin', 'cluster_admin'])
def test_a_discovery_finds_the_domain_pegaprox_does_not_manage(world, kind):
    r = world.as_[kind].get(LIVE['discover'])
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_json()
    assert [d['cluster_name'] for d in body['domains']] == [N.CLUSTER]
    assert body['ocfs2_nodes'] == ['node1', 'node2', 'node3'] and body['unknown'] == []
    assert world.logins.count == {'node1': 1, 'node2': 1, 'node3': 1}
    assert not R._busy
    # the background looks take it from here; the status shows it until then as pending
    st = world.as_['admin'].get(STATUS).get_json()['domains']
    assert [(d['domain'], d['managed'], d['state']) for d in st] == [(N.CLUSTER, False, 'pending')]
    assert st[0]['unknown'] == [{'node': None, 'what': 'status', 'why': 'found, not checked yet'}]


def test_a_node_offline_in_proxmox_is_not_logged_in_to(world):
    world.pve.data['/nodes'][2]['status'] = 'offline'
    body = world.as_['admin'].get(LIVE['discover']).get_json()
    assert 'node3' not in world.logins.count and body['nodes']['node3']['readable'] is False


def test_the_lun_list_reads_full_probes_and_refuses_what_is_in_use(world):
    seed_domain()
    r = world.as_['admin'].get(LIVE['luns'] + '?nodes=node1,node2,node3')
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    luns = {x['wwid']: x for x in r.get_json()['luns']}
    assert luns[N.FREE]['eligible'] is True
    assert luns[N.DATA]['eligible'] is False
    hb = {i['code'] for i in luns[N.HB[0]]['refusals']}
    assert 'lun_used_elsewhere' in hb
    assert all(s.scripts[0][0] == ocfs2_probe.FULL_SCRIPT for s in world.logins.shells)


def test_the_lun_list_names_a_heartbeat_lun_the_domain_had_before(world, monkeypatch):
    from pegaprox.core import ocfs2_regions
    seed_domain()
    seen = []

    def former(d, probes, wwid):
        seen.append((d['name'], sorted(probes), wwid))
        return {'uuid': 'C' * 32, 'label': f'{N.CLUSTER}-hb4'} if wwid == N.FREE else None
    monkeypatch.setattr(ocfs2_regions, 'former_region', former)
    luns = {x['wwid']: x for x in world.as_['admin'].get(LIVE['luns'] + '?nodes=node1,node2,node3').get_json()['luns']}
    assert luns[N.FREE]['former_region'] == {'uuid': 'C' * 32, 'label': f'{N.CLUSTER}-hb4', 'domain': N.CLUSTER}
    assert luns[N.DATA]['former_region'] is None
    assert (N.CLUSTER, ['node1', 'node2', 'node3'], N.FREE) in seen


def test_a_lun_named_in_the_storages_of_another_cluster_is_refused(world):
    other = Pve(storages=[{'storage': 'veeam', 'type': 'lvm', 'vgname': 'veeamvg',
                           'base': f'iscsi0:0.0.4.scsi-{N.FREE}', 'content': 'images'}])
    cluster_managers['cluster_2'] = other.manager('cluster_2', name='Backup')
    luns = {x['wwid']: x for x in world.as_['admin'].get(LIVE['luns']).get_json()['luns']}
    it = next(i for i in luns[N.FREE]['refusals'] if i['code'] == 'lun_used_elsewhere')
    assert 'Backup' in it['message'] and luns[N.FREE]['eligible'] is False


def test_another_cluster_whose_storages_cannot_be_read_refuses_every_lun(world):
    cluster_managers['cluster_2'] = Pve().manager('cluster_2', connected=False, name='Backup')
    body = world.as_['admin'].get(LIVE['luns']).get_json()
    assert body['unread_clusters'] == ['Backup']
    assert body['luns'] and all(x['eligible'] is False and 'lun_other_cluster_unreadable' in
                                {i['code'] for i in x['refusals']} for x in body['luns'])


def _another_tenants_cluster(world, connected=True):
    """cluster_2 of nobody's tenant: the admin reaches it, the cluster admin of acme does not."""
    other = Pve(storages=[{'storage': 'veeam', 'type': 'lvm', 'vgname': 'veeamvg',
                           'base': f'iscsi0:0.0.4.scsi-{N.FREE}', 'content': 'images'}])
    cluster_managers['cluster_2'] = other.manager('cluster_2', connected=connected, name='OtherTenantCluster')
    seed_domain(cid='cluster_2', name='ppother00001')


def test_another_tenants_cluster_refuses_its_luns_without_being_named(world):
    _another_tenants_cluster(world)
    body = world.as_['cluster_admin'].get(LIVE['luns']).get_json()
    luns = {x['wwid']: x for x in body['luns']}
    assert luns[N.FREE]['eligible'] is False and luns[N.DATA]['eligible'] is False
    assert luns[N.HB[0]]['eligible'] is False
    text = json.dumps(body)
    for s in ('OtherTenantCluster', 'veeam', 'ppother00001', 'cluster_2', 'datastore ocfsdata'):
        assert s not in text, s
    # the admin reaches it and is told where
    text = json.dumps(world.as_['admin'].get(LIVE['luns']).get_json())
    assert 'OtherTenantCluster' in text and 'veeam' in text and 'ppother00001' in text


def test_a_cluster_whose_reach_cannot_be_told_is_not_named(world, monkeypatch):
    _another_tenants_cluster(world)

    def broken(user, cluster_id):
        raise RuntimeError('the ACL store is away')
    monkeypatch.setattr(R, 'caller_is_scoped', broken)
    body = world.as_['admin'].get(LIVE['luns']).get_json()
    assert {x['wwid']: x for x in body['luns']}[N.FREE]['eligible'] is False
    text = json.dumps(body)
    for s in ('OtherTenantCluster', 'veeam', 'ppother00001'):
        assert s not in text, s


def test_another_tenants_cluster_that_cannot_be_read_refuses_every_lun_unnamed(world):
    _another_tenants_cluster(world, connected=False)
    body = world.as_['cluster_admin'].get(LIVE['luns']).get_json()
    assert body['unread_clusters'] == [] and body['unread_other_clusters'] == 1
    assert body['luns'] and all(x['eligible'] is False and 'lun_other_cluster_unreadable' in
                                {i['code'] for i in x['refusals']} for x in body['luns'])
    assert 'OtherTenantCluster' not in json.dumps(body)
    body = world.as_['admin'].get(LIVE['luns']).get_json()
    assert body['unread_clusters'] == ['OtherTenantCluster'] and body['unread_other_clusters'] == 0


@pytest.mark.parametrize('route', ['luns', 'check'])
def test_with_every_node_offline_a_read_of_the_online_ones_is_refused_not_empty(world, route):
    for e in world.pve.data['/nodes']:
        e['status'] = 'offline'
    r = world.as_['admin'].get(LIVE[route])
    assert r.status_code == 502 and 'online' in r.get_json()['error']
    assert world.logins.count == {}


@pytest.mark.parametrize('route', sorted(LIVE))
def test_without_the_node_list_of_proxmox_nothing_is_read(world, route):
    world.pve.fail.add('/nodes')
    r = world.as_['admin'].get(LIVE[route])
    assert r.status_code == 502 and 'did not list the nodes' in r.get_json()['error']
    assert world.logins.count == {}


def test_a_discovery_of_more_nodes_than_it_reads_is_refused(world, monkeypatch):
    monkeypatch.setattr(R, 'NODES_MAX', 1)
    r = world.as_['admin'].get(LIVE['discover'])
    assert r.status_code == 400 and 'more than 2 nodes' in r.get_json()['error']
    assert world.logins.count == {}


def test_more_online_nodes_than_a_read_takes_need_naming(world, monkeypatch):
    monkeypatch.setattr(R, 'NODES_MAX', 2)
    for route in ('luns', 'check'):
        r = world.as_['admin'].get(LIVE[route])
        assert r.status_code == 400 and 'more than 2 online nodes' in r.get_json()['error'], route
    assert world.logins.count == {}


@pytest.mark.parametrize('route', sorted(LIVE))
def test_a_cluster_that_is_no_proxmox_cluster_is_refused(world, route):
    cluster_managers[CID].cluster_type = 'xcpng'
    r = world.as_['admin'].get(LIVE[route])
    assert r.status_code == 400 and 'Proxmox VE' in r.get_json()['error']
    assert world.logins.count == {} and world.pve.asked == []


def test_a_cluster_conf_o2cb_would_not_take_is_named_in_the_discovery(world):
    odd = N.cluster_conf()
    odd[1] = '\tname = <b>x</b> $(reboot)'
    world.logins.answers['node2'] = N.frame(N.bodies(2, pve='9.2.25', fw=N.cluster_fw(),
                                                     override={'cluster_conf': [f'present {N.CLUSTER_CONF_SHA}'] + odd}),
                                            full=False)
    body = world.as_['admin'].get(LIVE['discover']).get_json()
    assert 'cluster.conf of node2' in body['unknown']
    assert '<b>' not in json.dumps(body)
    assert [d['cluster_name'] for d in body['domains']] == [N.CLUSTER]


def test_a_lun_list_without_the_storage_list_is_refused(world):
    world.pve.fail.add('/storage')
    r = world.as_['admin'].get(LIVE['luns'])
    assert r.status_code == 502 and 'luns' not in r.get_json()


def test_the_preflight_of_the_named_nodes(world):
    r = world.as_['cluster_admin'].get(LIVE['preflight'] + f'&wwids={N.HB[0]},{N.DATA}')
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_json()
    # the nodes run an o2cb cluster already: a new domain is refused on them
    assert body['ok'] is False and 'o2cb_cluster_active' in {i['code'] for i in body['items']}
    assert set(body['nodes']) == {'node1', 'node2', 'node3'}
    assert all(s.scripts[0][0] == ocfs2_probe.HEALTH_SCRIPT for s in world.logins.shells)


def test_a_preflight_without_the_corosync_nodes_is_refused(world):
    world.pve.fail.add('/cluster/config/nodes')
    r = world.as_['admin'].get(LIVE['preflight'])
    assert r.status_code == 502 and 'items' not in r.get_json()


def test_the_deep_check_runs_on_each_node_with_the_wwid_and_nothing_else(world, monkeypatch):
    got = []

    def deep(shell, wwid):
        got.append((shell.node, wwid))
        res = ocfs2_probe.deep_unreadable(None, wwid)
        res.update(readable=True, dm='dm-12', size_bytes=100 * N.GIB, sector_size=512,
                   head={'offset': 0, 'bytes': ocfs2_probe.EDGE_BYTES, 'nonzero': 0},
                   tail={'offset': 1, 'bytes': ocfs2_probe.EDGE_BYTES, 'nonzero': 0},
                   samples={'count': 256, 'read': 256, 'nonzero': [], 'failed': []},
                   pr={'state': 'ok', 'keys': [], 'reservation': None},
                   signatures={'state': 'ok', 'rows': [], 'blkid': {}})
        return res
    monkeypatch.setattr(ocfs2_probe, 'run_deep_check', deep)
    r = world.as_['admin'].get(LIVE['check'] + '?nodes=node1,node3')
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    body = r.get_json()
    assert body['ok'] is True and sorted(got) == [('node1', N.FREE), ('node3', N.FREE)]
    assert world.logins.count == {'node1': 1, 'node3': 1} and all(s.closed for s in world.logins.shells)
    assert set(body['nodes']) == {'node1', 'node3'}


def test_a_deep_check_a_node_did_not_answer_refuses(world, monkeypatch):
    world.logins.refuse.add('node2')
    monkeypatch.setattr(ocfs2_probe, 'run_deep_check', lambda shell, wwid: ocfs2_probe.deep_unreadable(None, wwid))
    body = world.as_['admin'].get(LIVE['check'] + '?nodes=node2').get_json()
    assert body['ok'] is False and 'deep_unreadable' in {i['code'] for i in body['items']}


@pytest.mark.parametrize('wwid', ['ab', '-3600140500000000', 'a' * 97, '3600~14050000'])
def test_a_wwid_that_is_none_is_refused_before_anything(world, wwid):
    r = world.as_['admin'].get(f'{BASE}/luns/{wwid}/check')
    assert r.status_code == 400
    assert world.logins.count == {} and world.pve.asked == []


@pytest.mark.parametrize('query,why', [
    ('nodes=node1,node1', 'twice'),
    ('nodes=node1;id', 'is not one'),
    ('nodes=-node1', 'is not one'),
    ('nodes=', 'none given'),
    ('nodes=' + ','.join(f'n{i}' for i in range(R.NODES_MAX + 1)), f'at most {R.NODES_MAX}'),
    ('nodes=node1,node9', 'Not nodes of this cluster: node9'),
])
def test_the_node_list_is_checked_before_any_login(world, query, why):
    for path in (f'{BASE}/preflight?{query}', f'{BASE}/luns?{query}', f'{BASE}/luns/{N.FREE}/check?{query}'):
        r = world.as_['admin'].get(path)
        assert r.status_code == 400 and why in r.get_json()['error'], (path, r.get_json())
    assert world.logins.count == {}


def test_an_endless_node_list_is_refused_before_it_is_split(world):
    r = world.as_['admin'].get(f'{BASE}/preflight?nodes=' + 'n' * (R.NODES_MAX * 64 + 1))
    assert r.status_code == 400 and 'too long' in r.get_json()['error']
    assert world.logins.count == {}


def test_a_preflight_names_its_nodes(world):
    r = world.as_['admin'].get(f'{BASE}/preflight')
    assert r.status_code == 400 and 'nodes' in r.get_json()['error']
    assert world.logins.count == {}


@pytest.mark.parametrize('wwids', ['x', f'{N.DATA},{N.DATA}', 'a$b'])
def test_the_lun_list_of_a_preflight_is_checked(world, wwids):
    r = world.as_['admin'].get(LIVE['preflight'] + f'&wwids={wwids}')
    assert r.status_code == 400 and r.get_json()['error'].startswith('wwids')
    assert world.logins.count == {}


# --- the HA layer -------------------------------------------------------------------------------

READ_RULES = {'/api/clusters/<cluster_id>/ocfs2/status', '/api/clusters/<cluster_id>/ocfs2/discover',
              '/api/clusters/<cluster_id>/ocfs2/luns', '/api/clusters/<cluster_id>/ocfs2/luns/<wwid>/check',
              '/api/clusters/<cluster_id>/ocfs2/preflight'}


def test_the_status_is_the_actives_and_the_reads_go_there(world):
    # these five; every OCFS2 route with its methods is held in the tests of the changes
    # (test_ocfs2_write_routes_check_the_caller_the_switch_and_the_plan.py)
    rules = {r.rule for r in world.api.app.url_map.iter_rules() if r.rule in READ_RULES}
    assert rules == READ_RULES
    assert '/api/clusters/<cluster_id>/ocfs2/status' in ha.LEADER_ONLY_READS
    assert rules <= ha.FORWARDED_READS
    served = {r.rule: r.endpoint for r in world.api.app.url_map.iter_rules() if r.rule in READ_RULES}
    assert served == {
        '/api/clusters/<cluster_id>/ocfs2/status': 'ocfs2.ocfs2_status',
        '/api/clusters/<cluster_id>/ocfs2/discover': 'ocfs2.ocfs2_discover',
        '/api/clusters/<cluster_id>/ocfs2/luns': 'ocfs2.ocfs2_luns',
        '/api/clusters/<cluster_id>/ocfs2/luns/<wwid>/check': 'ocfs2.ocfs2_lun_check',
        '/api/clusters/<cluster_id>/ocfs2/preflight': 'ocfs2.ocfs2_preflight'}
    assert not rules & (ha.LEADER_ONLY_READS - {'/api/clusters/<cluster_id>/ocfs2/status'})
    from pegaprox.utils.auth import PORTAL_ONLY_ENDPOINTS
    assert not {e for e in PORTAL_ONLY_ENDPOINTS if 'ocfs2' in str(e)}
    for r in world.api.app.url_map.iter_rules():
        if r.rule in READ_RULES:
            assert r.methods - {'HEAD', 'OPTIONS'} == {'GET'}, r.rule
