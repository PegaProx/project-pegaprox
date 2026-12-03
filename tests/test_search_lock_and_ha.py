"""lock: and ha: in the global search and the text filter of the All Guests table.

lock:<value> finds guests by the config lock Proxmox VE reports (backup, migrate, snapshot,
clone, suspended, ...), ha:<value> by the HA state of the guest (started, stopped, error,
fence, ...). A value is matched from its start, as status: does; lock:any and lock:* take
any lock, ha:managed (or any, *) every HA resource. Both read the lock and hastate of the
guest list row (cluster/resources), which the search reads anyway: no call to PVE per
search. Nodes are not listed for them, and the guest table rows carry lock and ha_state.
"""
import pytest

from test_search_query import _admin, _found, _get, _page_ids

C1_VMS = [
    {'vmid': 100, 'name': 'web01', 'node': 'pve1', 'type': 'qemu', 'status': 'running', 'lock': 'backup',
     'hastate': 'started', 'tags': 'web'},
    {'vmid': 101, 'name': 'db01', 'node': 'pve1', 'type': 'qemu', 'status': 'stopped', 'hastate': 'error'},
    {'vmid': 102, 'name': 'snap01', 'node': 'pve2', 'type': 'qemu', 'status': 'running', 'lock': 'snapshot-delete'},
    {'vmid': 103, 'name': 'mig01', 'node': 'pve2', 'type': 'qemu', 'status': 'running', 'lock': 'migrate',
     'hastate': 'migrate'},
    {'vmid': 104, 'name': 'sleepy', 'node': 'pve1', 'type': 'qemu', 'status': 'paused', 'lock': 'suspended',
     'hastate': 'ignored'},
    {'vmid': 900, 'name': 'cache', 'node': 'pve2', 'type': 'lxc', 'status': 'running', 'lock': 'mounted',
     'hastate': 'fence'},
    {'vmid': 901, 'name': 'plain', 'node': 'pve2', 'type': 'lxc', 'status': 'running', 'lock': '', 'hastate': ''},
    {'vmid': 902, 'name': 'stopper', 'node': 'pve2', 'type': 'lxc', 'status': 'running', 'hastate': 'request_stop'},
]
C2_VMS = [
    {'vmid': 200, 'name': 'lab-web', 'node': 'lab1', 'type': 'qemu', 'status': 'stopped', 'hastate': 'stopped'},
    {'vmid': 201, 'name': 'lab-db', 'node': 'lab1', 'type': 'lxc', 'status': 'stopped', 'lock': 'clone'},
    # an XCP-ng row carries neither
    {'vmid': 202, 'name': 'lab-x', 'node': 'lab1', 'type': 'qemu', 'status': 'running'},
]
LOCKED = [('c1', 100), ('c1', 102), ('c1', 103), ('c1', 104), ('c1', 900), ('c2', 201)]
HA = [('c1', 100), ('c1', 101), ('c1', 103), ('c1', 104), ('c1', 900), ('c1', 902), ('c2', 200)]
EVERY = sorted([('c1', v['vmid']) for v in C1_VMS] + [('c2', v['vmid']) for v in C2_VMS])


@pytest.fixture
def estate(api, seed):
    for cid, name, vms in (('c1', 'Testi', C1_VMS), ('c2', 'Lab', C2_VMS)):
        m = api.make_fake_manager(cluster_id=cid, get_vm_resources=[dict(v) for v in vms])
        m.is_connected = True
        m.config.name = name
        m.nodes = {'pve1': {'status': 'online'}} if cid == 'c1' else {'lab1': {'status': 'online'}}
        api.set_manager(cid, m)
    return api


def test_lock_by_its_value(estate, seed):
    admin = _admin(estate, seed)
    assert _found(admin, 'lock:backup') == [('c1', 100)]
    assert _found(admin, 'lock:migrate') == [('c1', 103)]
    assert _found(admin, 'lock:suspended') == [('c1', 104)]
    assert _found(admin, 'lock:clone') == [('c2', 201)]
    # from the start of the lock, as status: reads its value
    assert _found(admin, 'lock:snap') == [('c1', 102)]
    assert _found(admin, 'lock:delete') == []
    assert _found(admin, 'LOCK:Backup') == [('c1', 100)]
    # managed is a word of ha: only
    assert _found(admin, 'lock:managed') == []


def test_lock_any_and_the_star_take_every_lock(estate, seed):
    admin = _admin(estate, seed)
    assert _found(admin, 'lock:any') == LOCKED
    assert _found(admin, 'lock:*') == LOCKED
    assert _found(admin, '-lock:any') == sorted(set(EVERY) - set(LOCKED))
    assert _found(admin, 'lock:any type:ct') == [('c1', 900), ('c2', 201)]


def test_ha_by_its_state(estate, seed):
    admin = _admin(estate, seed)
    assert _found(admin, 'ha:error') == [('c1', 101)]
    assert _found(admin, 'ha:fence') == [('c1', 900)]
    assert _found(admin, 'ha:started') == [('c1', 100)]
    # from the start: stopped, not request_stop
    assert _found(admin, 'ha:stop') == [('c2', 200)]
    assert _found(admin, 'ha:request') == [('c1', 902)]
    assert _found(admin, 'ha:ignored') == [('c1', 104)]


@pytest.mark.parametrize('q', ['ha:managed', 'ha:any', 'ha:*', 'HA:Managed'])
def test_ha_managed_is_every_ha_resource(estate, seed, q):
    admin = _admin(estate, seed)
    assert _found(admin, q) == HA


def test_both_in_expressions(estate, seed):
    admin = _admin(estate, seed)
    assert _found(admin, 'lock:migrate ha:migrate') == [('c1', 103)]
    assert _found(admin, '-ha:managed type:vm') == [('c1', 102), ('c2', 202)]
    assert _found(admin, 'ha:error OR lock:clone') == [('c1', 101), ('c2', 201)]
    assert _found(admin, '(lock:backup OR lock:mounted) -ha:fence') == [('c1', 100)]
    assert _found(admin, 'ha:managed -lock:any cluster:testi') == [('c1', 101), ('c1', 902)]


def test_a_query_of_them_alone_is_read_as_an_expression_and_lists_no_node(estate, seed):
    admin = _admin(estate, seed)
    code, body = _get(admin, 'lock:backup')
    assert code == 200 and body['syntax'] == 'expression'
    assert [(x['type'], x['vmid'], x['match_field']) for x in body['results']] == [('vm', 100, 'lock')]
    _, body = _get(admin, 'ha:managed')
    assert all(x['type'] != 'node' for x in body['results']) and body['count'] == len(HA)
    # the free text says why a row is there, the lock only narrows the list
    _, body = _get(admin, 'lock:any web')
    assert [(x['vmid'], x['match_field']) for x in body['results']] == [(100, 'name')]
    # an empty value is refused as for every prefix
    code, body = _get(admin, 'web lock: db')
    assert code == 400 and body['reason'] == 'empty_value'


def test_the_guest_table_filters_by_them_and_its_rows_carry_both(estate, seed):
    admin = _admin(estate, seed)
    assert sorted(_page_ids(admin, 'lock:any')) == LOCKED
    assert sorted(_page_ids(admin, 'ha:managed')) == HA
    assert _page_ids(admin, 'ha:error') == [('c1', 101)]
    assert _page_ids(admin, 'lock:snapshot -ha:any') == [('c1', 102)]
    r = admin.get('/api/inventory/guests/page', query_string={'q': 'lock:migrate'})
    row = r.get_json()['guests'][0]
    assert (row['vmid'], row['lock'], row['ha_state']) == (103, 'migrate', 'migrate')
    r = admin.get('/api/inventory/guests/page', query_string={'q': 'id:202'})
    row = r.get_json()['guests'][0]
    assert (row['lock'], row['ha_state']) == ('', '')


def test_a_pool_user_finds_only_their_guest(estate, seed):
    import time
    import pegaprox.utils.rbac as rbac
    seed.tenant('tenant_x', clusters=['c1'])
    user = seed.user('mallory', role='viewer', tenant_id='tenant_x')
    seed.pool('c1', 'pool_1', 'mallory', ['pool.view', 'vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache['c1'] = {'data': {'103:qemu': 'pool_1'}, 'timestamp': time.time(),
                                             'refreshing': False}
    mallory = estate.as_user(user)
    for q in ('lock:any', 'ha:managed', 'lock:* OR ha:*', '-lock:backup'):
        assert [x for x in _found(mallory, q) if isinstance(x[1], int)] == [('c1', 103)], q
    assert _page_ids(mallory, 'lock:any OR ha:managed') == [('c1', 103)]
