"""A VM ACL row grants its VM to a directory group as well as to accounts (#635).

Since 1.3.0 a pool grant can name an LDAP or OIDC group. A single VM outside a pool could
only be granted account by account. A row now carries `groups` beside `users`: every member
gets the VM with what the row hands out, in the main UI and in the Client Portal. The
membership is what the account's last sign-in stored, matched as the pool grants match it
(case does not count, a bare name matches a DN or a Keycloak path).

Pinned here, through the real sign-in and the real routes where it matters:

  * a member sees the VM and may do what the row grants, and nothing else on the cluster;
    a member of another group gets nothing;
  * the portal lists it with the rights of the row;
  * a member the directory dropped loses it at the next sign-in, open sessions included,
    and deleting an account leaves the group's row to its other members;
  * a denial on the account and the role of an API token still hold;
  * tenants: a group grant, and any change to a row naming a group, needs a global admin,
    and a member from another tenant reaches the granted VM and nothing else there;
  * the names written are checked, a write without `groups` keeps them, the audit names them;
  * the groups are read once per request, and a standby refuses a sign-in that dropped a
    group a row names.

MK Dec 2026
"""
import json
import os
import time

import pytest

import pegaprox.utils.rbac as rbac
from test_directory_groups_940 import _Directory, _initialised, _ldap_result, _sign_in

CID = 'cluster_1'
DN = 'CN=Team-Web,OU=Groups,DC=corp,DC=local'
OTHER_DN = 'CN=Team-Db,OU=Groups,DC=corp,DC=local'
VMS = [
    {'vmid': 100, 'name': 'web-1', 'node': 'pve1', 'type': 'qemu', 'status': 'running'},
    {'vmid': 101, 'name': 'db-1', 'node': 'pve1', 'type': 'qemu', 'status': 'running'},
    {'vmid': 102, 'name': 'ct-1', 'node': 'pve1', 'type': 'lxc', 'status': 'stopped'},
]
RESOURCES = f'/api/clusters/{CID}/resources'
ACL = f'/api/clusters/{CID}/vm-acls'
MY_VMS = '/api/plugins/client_portal/api/my-vms'
# what the inheriting row hands out, and the base role of the directory accounts: the
# cluster and the portal, no guest of its own
BASE_PERMS = ['cluster.view', 'plugins.view']


def _start(vmid, vm_type='qemu'):
    return f'/api/clusters/{CID}/vms/pve1/{vm_type}/{vmid}/start'


def _vmids(resp):
    assert resp.status_code == 200, resp.data
    return sorted(v['vmid'] for v in resp.get_json())


def _cluster(api, cid=CID, vms=VMS):
    m = api.make_fake_manager(cid, get_vm_resources=list(vms),
                              vm_action={'success': True, 'data': 'UPID:pve1:start:'},
                              get_pools=[], get_pool_members={'members': []})
    m.is_connected = True
    m.config.name = cid
    api.set_manager(cid, m)
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[cid] = {'data': {}, 'timestamp': time.time(), 'refreshing': False}
    return m


def _roles(**tenant_roles):
    from pegaprox.utils.rbac import save_custom_roles
    assert save_custom_roles({'global': {'grp_base': {'name': 'Group base', 'permissions': BASE_PERMS}},
                              'tenants': tenant_roles})
    rbac._custom_roles_cache = None


def _admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def _grant(api, seed, vmid=100, groups=('Team-Web',), users=(), inherit_role=True, permissions=()):
    r = _admin(api, seed).put(f'{ACL}/{vmid}', json={'users': list(users), 'groups': list(groups),
                                                     'inherit_role': inherit_role,
                                                     'permissions': list(permissions)})
    assert r.status_code == 200, r.data
    return r


@pytest.fixture
def lab(api, seed, tmp_path, monkeypatch):
    _initialised(tmp_path, monkeypatch)
    _roles()
    directory = _Directory(monkeypatch)
    mgr = _cluster(api)
    return directory, mgr


@pytest.fixture
def portal(api, monkeypatch):
    """The client_portal plugin, loaded into the app for this test only."""
    import pegaprox.api.plugins as plugins
    monkeypatch.setattr(plugins, '_loaded_plugins', dict(plugins._loaded_plugins))
    monkeypatch.setattr(plugins, '_plugin_routes', dict(plugins._plugin_routes))
    ok, err = plugins.load_plugin(api.app, 'client_portal')
    assert ok, err
    mod = plugins._loaded_plugins['client_portal']
    monkeypatch.setattr(mod, '_load_config', lambda: {
        'allowed_actions': ['vm.view', 'vm.start', 'vm.stop', 'vm.console'],
        'show_resource_usage': False, 'show_ip_addresses': False})
    return mod


def _portal_list(client):
    r = client.get(MY_VMS)
    assert r.status_code == 200, r.data
    return {v['vmid']: v['actions'] for v in r.get_json()['vms']}


# --- the members, and who is not one ----------------------------------------------------------

def test_a_member_sees_the_vm_and_runs_it_and_nothing_else_on_the_cluster(api, seed, lab):
    directory, mgr = lab
    _grant(api, seed)
    directory.people['jdoe'] = _ldap_result('jdoe', [DN], role='grp_base')

    jdoe = _sign_in(api, 'jdoe')
    assert _vmids(jdoe.get(RESOURCES)) == [100]
    assert jdoe.post(_start(100), json={}).status_code == 200
    assert jdoe.post(_start(101), json={}).status_code == 403
    assert jdoe.post(_start(102, 'lxc'), json={}).status_code == 403
    assert [c.args[1] for c in mgr.vm_action.call_args_list] == [100]
    # the per-guest answer the web UI reads for its buttons
    perms = jdoe.get(f'/api/clusters/{CID}/guest-permissions?vmid=100&type=qemu').get_json()
    assert 'vm.start' in perms['permissions'] and 'vm.delete' not in perms['permissions']


def test_a_member_of_another_group_gets_nothing(api, seed, lab):
    directory, mgr = lab
    _grant(api, seed)
    directory.people['jsmith'] = _ldap_result('jsmith', [OTHER_DN], role='grp_base')

    jsmith = _sign_in(api, 'jsmith')
    assert _vmids(jsmith.get(RESOURCES)) == []
    assert jsmith.post(_start(100), json={}).status_code == 403
    assert not mgr.vm_action.called


def test_a_viewer_in_the_group_is_confined_to_the_row(api, seed, lab):
    """vm.view in the role does not widen a member: the row confines them as a row naming
    the account does. A viewer outside the group keeps the cluster."""
    directory, _ = lab
    _grant(api, seed)
    directory.people['jdoe'] = _ldap_result('jdoe', [DN], role='viewer')
    directory.people['vic'] = _ldap_result('vic', [OTHER_DN], role='viewer')

    assert _vmids(_sign_in(api, 'jdoe').get(RESOURCES)) == [100]
    assert _vmids(_sign_in(api, 'vic').get(RESOURCES)) == [100, 101, 102]


def test_the_portal_lists_it_with_the_rights_of_the_row(api, seed, lab, portal):
    directory, _ = lab
    _grant(api, seed, vmid=100)
    _grant(api, seed, vmid=101, inherit_role=False, permissions=['vm.view', 'vm.console'])
    directory.people['jdoe'] = _ldap_result('jdoe', [DN], role='grp_base')
    directory.people['jsmith'] = _ldap_result('jsmith', [OTHER_DN], role='grp_base')

    got = _portal_list(_sign_in(api, 'jdoe'))
    assert sorted(got) == [100, 101]
    assert {'vm.start', 'vm.stop', 'vm.console'} <= set(got[100])
    assert got[101] == ['vm.console']
    assert _portal_list(_sign_in(api, 'jsmith')) == {}


# --- leaving the group, leaving the instance ---------------------------------------------------

def test_a_member_the_directory_dropped_loses_it_at_the_next_sign_in(api, seed, lab, portal):
    """Grants read the stored groups on every request: until the user signs in again an open
    session keeps the VM; the sign-in that brings the group no more takes it from every
    session of that user."""
    directory, _ = lab
    _grant(api, seed)
    directory.people['jdoe'] = _ldap_result('jdoe', [DN], role='grp_base')
    first = _sign_in(api, 'jdoe')
    assert _vmids(first.get(RESOURCES)) == [100]

    directory.people['jdoe'] = _ldap_result('jdoe', [OTHER_DN], role='grp_base')
    assert _vmids(first.get(RESOURCES)) == [100], 'nothing asked the directory yet'
    _sign_in(api, 'jdoe')

    assert _vmids(first.get(RESOURCES)) == []
    assert first.post(_start(100), json={}).status_code == 403
    assert _portal_list(first) == {}


def test_deleting_an_account_leaves_the_row_of_its_group(api, seed, lab, db):
    directory, _ = lab
    _grant(api, seed, users=['jdoe'])
    directory.people['jdoe'] = _ldap_result('jdoe', [DN], role='grp_base')
    directory.people['jane'] = _ldap_result('jane', [DN], role='grp_base')
    _sign_in(api, 'jdoe')
    jane = _sign_in(api, 'jane')

    assert _admin(api, seed).delete('/api/users/jdoe').status_code == 200

    row = db.get_all_vm_acls()[CID]['100']
    assert (row['users'], row['groups']) == ([], ['Team-Web'])
    assert _vmids(jane.get(RESOURCES)) == [100]


def test_the_purge_drops_a_row_only_when_it_names_nobody(db, seed):
    seed.vm_acl(CID, 100, users=['gone'], groups=['Team-Web'])
    seed.vm_acl(CID, 101, users=['gone'])
    db.purge_user_grants('gone')
    acls = db.get_all_vm_acls()[CID]
    assert acls['100']['groups'] == ['Team-Web'] and acls['100']['users'] == []
    assert '101' not in acls


# --- what the account itself carries ------------------------------------------------------------

def test_a_denial_on_the_account_wins_over_the_group_row(api, seed, lab):
    _grant(api, seed)
    u = seed.user('jdoe', role='grp_base', denied=['vm.start'], directory_groups=[DN])
    jdoe = api.as_user(u)

    assert _vmids(jdoe.get(RESOURCES)) == [100]
    assert jdoe.post(_start(100), json={}).status_code == 403
    assert rbac.vm_grant_carries(u, CID, 100, 'vm.start') is False
    assert rbac.vm_grant_carries(u, CID, 100, 'vm.console') is True


def test_an_api_token_of_a_member_stays_inside_its_role(api, seed, lab):
    """The account reaches the VM through the group's row alone (its role has no guest); a
    viewer token of it may look and not start."""
    _grant(api, seed)
    u = seed.user('jdoe', role='grp_base', directory_groups=[DN])
    token = dict(u, effective_role='viewer')

    assert rbac.user_can_access_vm(u, CID, 100, 'vm.start') is True
    assert rbac.user_can_access_vm(token, CID, 100, 'vm.view') is True
    assert rbac.user_can_access_vm(token, CID, 100, 'vm.start') is False
    assert rbac.user_vm_access(token, CID, 'vm.start')(100) is False


def test_a_portal_only_member_gets_the_row_and_no_role_wide_grant(api, seed, lab):
    _grant(api, seed)
    u = seed.user('cust', role='user', portal_only=True, directory_groups=[DN])
    assert rbac.user_can_access_vm(u, CID, 100, 'vm.start') is True
    assert rbac.user_can_access_vm(u, CID, 101, 'vm.view') is False


# --- tenants ----------------------------------------------------------------------------------

DELEGATE_PERMS = ['admin.users', 'cluster.view'] + list(rbac.ACL_INHERITED_VM_PERMISSIONS)


@pytest.fixture
def acme(api, seed, lab):
    """acme owns the cluster; dora administers acme's users and guests, not the instance."""
    _roles(acme={'tadmin': {'name': 'Tenant admin', 'permissions': DELEGATE_PERMS}})
    seed.tenant('acme', [CID])
    seed.tenant('globex', ['c_home'])
    seed.user('ann', role='user', tenant_id='acme')
    return api.as_user(seed.user('dora', role='tadmin', tenant_id='acme'))


def test_a_tenant_admin_cannot_grant_to_a_group(acme, db):
    r = acme.put(f'{ACL}/100', json={'users': [], 'groups': ['Team-Web'], 'inherit_role': True,
                                     'permissions': []})
    assert r.status_code == 403, r.data
    assert 'global admin' in r.get_json()['error']
    assert '100' not in (db.get_all_vm_acls().get(CID) or {})


def test_a_tenant_admin_cannot_revoke_or_rewrite_a_group_row(acme, seed, db):
    """A group carries no tenant: dropping its row, or writing over it, revokes across every
    tenant its members are in. Leaving `groups` out keeps them, and is refused all the same."""
    seed.vm_acl(CID, 101, users=['ann'], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    before = db.get_all_vm_acls()[CID]['101']

    assert acme.delete(f'{ACL}/101').status_code == 403
    assert acme.put(f'{ACL}/101', json={'users': ['ann'], 'inherit_role': True}).status_code == 403
    assert acme.put(f'{ACL}/101', json={'users': ['ann'], 'groups': [],
                                        'inherit_role': True}).status_code == 403
    assert db.get_all_vm_acls()[CID]['101'] == before


def test_a_tenant_admin_still_grants_to_an_account_of_their_tenant(acme, db):
    """The counterproof: rows without a group stay theirs to write."""
    r = acme.put(f'{ACL}/102', json={'users': ['ann'], 'inherit_role': True, 'permissions': []})
    assert r.status_code == 200, r.data
    assert db.get_all_vm_acls()[CID]['102']['users'] == ['ann']
    assert acme.delete(f'{ACL}/102').status_code == 200


def test_a_tenant_admin_cannot_rewrite_a_row_of_another_tenants_account(acme, seed, db):
    """Replacing a row takes the VM from the accounts it names: weighed as the delete is."""
    seed.user('gus', role='user', tenant_id='globex')
    seed.vm_acl(CID, 102, users=['gus'])
    rbac.invalidate_vm_acls_cache()
    r = acme.put(f'{ACL}/102', json={'users': ['ann'], 'inherit_role': True, 'permissions': []})
    assert r.status_code == 403, r.data
    assert db.get_all_vm_acls()[CID]['102']['users'] == ['gus']


def test_a_member_from_another_tenant_reaches_the_granted_vm_and_nothing_else(api, seed, acme):
    """globex does not own the cluster: its member reaches it through the group's row, and the
    role's vm.view and vm.start stop at that VM. A globex account outside the group does not
    reach the cluster at all."""
    _cluster(api, 'c_home', [])
    _grant(api, seed)
    gail = api.as_user(seed.user('gail', role='user', tenant_id='globex', directory_groups=[DN]))
    gus = api.as_user(seed.user('gus', role='user', tenant_id='globex', directory_groups=[OTHER_DN]))

    assert _vmids(gail.get(RESOURCES)) == [100]
    assert gail.post(_start(100), json={}).status_code == 200
    assert gail.post(_start(101), json={}).status_code == 403
    assert gus.get(RESOURCES).status_code == 403
    assert gus.post(_start(100), json={}).status_code == 403


def test_the_console_gate_reaches_the_cluster_through_the_group_row(api, seed, acme):
    from pegaprox.api.vms import _console_authz
    _grant(api, seed)
    gail = seed.user('gail', role='user', tenant_id='globex', directory_groups=[DN])
    gus = seed.user('gus', role='user', tenant_id='globex', directory_groups=[OTHER_DN])
    assert _console_authz(gail, CID, 100) == (True, None)
    assert _console_authz(gail, CID, 101) == (False, 'no VM access')
    assert _console_authz(gus, CID, 100) == (False, 'no cluster access')


def test_a_member_counts_as_confined(api, seed, acme):
    from pegaprox.api.helpers import caller_is_scoped
    _grant(api, seed)
    member = seed.user('ali', role='user', tenant_id='acme', directory_groups=[DN])
    other = seed.user('bob', role='user', tenant_id='acme', directory_groups=[OTHER_DN])
    assert caller_is_scoped(member, CID) is True
    assert caller_is_scoped(other, CID) is False


# --- the write ---------------------------------------------------------------------------------

def test_the_row_round_trips_and_the_audit_names_the_groups(api, seed, lab, db):
    admin = _admin(api, seed)
    r = admin.put(f'{ACL}/100', json={'users': [], 'groups': ['Team-Web', 'team-web', '  ops  '],
                                      'inherit_role': True, 'permissions': []})
    assert r.status_code == 200, r.data
    assert admin.get(f'{ACL}/100').get_json()['groups'] == ['Team-Web', 'ops']
    assert [row['groups'] for row in admin.get(ACL).get_json()] == [['Team-Web', 'ops']]
    line = db.query("SELECT details FROM audit_log WHERE action = 'vm.acl_updated' "
                    "ORDER BY id DESC LIMIT 1")[0]['details']
    assert 'groups: Team-Web, ops' in line

    # a write that leaves `groups` out keeps them; an empty list takes them away
    assert admin.put(f'{ACL}/100', json={'users': ['jdoe'], 'inherit_role': True}).status_code == 200
    assert db.get_all_vm_acls()[CID]['100']['groups'] == ['Team-Web', 'ops']
    assert admin.put(f'{ACL}/100', json={'users': ['jdoe'], 'groups': [],
                                         'inherit_role': True}).status_code == 200
    assert db.get_all_vm_acls()[CID]['100']['groups'] == []


@pytest.mark.parametrize('groups', [
    'Team-Web', [1], [''], ['   '], ['*'], ['Team\nWeb'], ['x' * 1025],
    [f'g{i}' for i in range(51)],
], ids=['string', 'number', 'empty', 'blank', 'wildcard', 'newline', 'too-long', 'too-many'])
def test_a_bad_group_list_is_refused(api, seed, lab, db, groups):
    r = _admin(api, seed).put(f'{ACL}/100', json={'users': [], 'groups': groups, 'inherit_role': True})
    assert r.status_code == 400, r.data
    assert '100' not in (db.get_all_vm_acls().get(CID) or {})


def test_the_list_of_an_accounts_vms_says_the_group(api, seed, lab):
    _grant(api, seed, vmid=100)
    _grant(api, seed, vmid=101, users=['jdoe'], groups=())
    seed.user('jdoe', role='grp_base', directory_groups=[DN])
    got = {e['vmid']: e for e in _admin(api, seed).get('/api/users/jdoe/vm-access').get_json()}
    assert (got[100]['via'], got[100]['groups']) == ('group', ['Team-Web'])
    assert got[101]['via'] == 'user'


# --- matching -----------------------------------------------------------------------------------

@pytest.mark.parametrize('stored,named,expected', [
    ([DN], 'Team-Web', True),                 # a bare name matches the DN's leaf
    ([DN], 'team-web', True),                 # case does not count
    ([DN], DN, True),
    (['CN=Team-Web,OU=Other,DC=corp,DC=local'], DN, False),   # a DN matches only itself
    (['/org/Team-Web'], 'Team-Web', True),    # a Keycloak group path
    ([OTHER_DN], 'Team-Web', False),
    ([], 'Team-Web', False),
])
def test_a_row_matches_a_group_as_a_pool_grant_does(db, seed, stored, named, expected):
    seed.user('jdoe', role='user', directory_groups=stored)
    assert rbac.acl_grants_user({'users': [], 'groups': [named]}, 'jdoe') is expected


def test_a_local_account_carries_no_groups(db, seed):
    """Groups come from a directory sign-in alone; a local row never holds any."""
    db.save_user('local1', {'password_salt': 'x', 'password_hash': 'x', 'role': 'user',
                            'auth_source': 'local', 'groups': ['Team-Web']})
    assert rbac.acl_grants_user({'users': [], 'groups': ['Team-Web']}, 'local1') is False


# --- cost, and the standby ----------------------------------------------------------------------

def test_the_groups_are_read_once_per_request_however_many_rows(api, seed, db):
    seed.user('jdoe', role='user', directory_groups=[DN])
    rows = [{'users': [], 'groups': [f'g{i}']} for i in range(500)] + [{'users': [], 'groups': ['Team-Web']}]
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        with api.app.test_request_context('/'):
            hits = sum(rbac.acl_grants_user(r, 'jdoe') for r in rows)
    finally:
        db.conn.set_trace_callback(None)
    assert hits == 1
    assert sum('directory_groups' in s for s in seen) == 1, seen


def test_nothing_is_read_while_no_row_names_a_group(api, seed, db):
    seed.user('jdoe', role='user', directory_groups=[DN])
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        keys = rbac.acl_group_keys_for([{'users': ['x']}, {'users': ['*']}], 'jdoe')
    finally:
        db.conn.set_trace_callback(None)
    assert keys == frozenset() and not seen


def test_a_standby_refuses_a_sign_in_that_dropped_a_group_a_vm_row_names(db, seed):
    """A standby of a PegaProx HA group lets a directory user in on the synced row only when
    the sign-in keeps every group a grant names. A VM row is such a grant now."""
    assert db.group_grants_lost([DN, OTHER_DN], [OTHER_DN]) is False
    seed.vm_acl(CID, 100, users=[], groups=['team-web'])
    assert db.group_grants_lost([DN, OTHER_DN], [OTHER_DN]) is True
    # a dropped group no row names changes nothing
    assert db.group_grants_lost([DN, OTHER_DN], [DN]) is False


def test_the_column_comes_to_an_existing_database(db):
    """An install from before the column: the next start adds it, and its rows name no group."""
    db.conn.execute('ALTER TABLE vm_acls DROP COLUMN member_groups')
    db.conn.execute("INSERT INTO vm_acls (cluster_id, vmid, users) VALUES (?, '100', ?)",
                    (CID, json.dumps(['ann'])))
    db.conn.commit()

    db._init_db()

    cols = [r[1] for r in db.conn.execute('PRAGMA table_info(vm_acls)').fetchall()]
    assert 'member_groups' in cols
    assert db.get_all_vm_acls()[CID]['100'] == {'users': ['ann'], 'permissions': [],
                                                'inherit_role': True, 'groups': []}
    # a value nobody wrote through the app names no group, and breaks no load
    db.conn.execute("UPDATE vm_acls SET member_groups = '{bad' WHERE vmid = '100'")
    assert db.get_all_vm_acls()[CID]['100']['groups'] == []


# --- the per-guest gate at 10k rows ---------------------------------------------------------------

class _CountedRows(dict):
    """The ACL rows of a cluster, counting each look through all of them."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.looks = 0

    def items(self):
        self.looks += 1
        return super().items()

    def values(self):
        self.looks += 1
        return super().values()


def _pool_cache(cid=CID):
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[cid] = {'data': {}, 'timestamp': time.time(), 'refreshing': False}


@pytest.mark.parametrize('group_rows', [False, True], ids=['no-row-names-a-group', 'rows-name-groups'])
def test_the_per_guest_gate_looks_through_the_rows_once_per_request(api, seed, monkeypatch, group_rows):
    """10k rows, the account confined by one of them, by name or through its group, and asked
    guest by guest as a list does. The gate looked through every row twice per guest (~8 ms a
    guest); now once per request, and where the load found no group on the cluster it looks at
    no row for one and reads no group."""
    user = seed.user('jdoe', role='viewer', directory_groups=[DN])
    rows = _CountedRows({str(i): {'users': [f'u{i}'], 'groups': [f'g{i}'] if group_rows and i % 10 == 0 else [],
                                  'permissions': [], 'inherit_role': True} for i in range(1, 10001)})
    rows['100'] = {'users': [] if group_rows else ['jdoe'], 'groups': ['Team-Web'] if group_rows else [],
                   'permissions': [], 'inherit_role': True}
    snap = rbac._AclSnapshot({CID: rows})
    assert snap.group_clusters == (frozenset([CID]) if group_rows else frozenset())
    rows.looks = 0
    monkeypatch.setattr(rbac, 'get_vm_acls', lambda: snap)
    group_looks = []
    real = rbac.acl_row_groups
    monkeypatch.setattr(rbac, 'acl_row_groups', lambda a: group_looks.append(1) or real(a))
    reads = []
    db = rbac.get_db()
    real_keys = db.directory_group_keys
    monkeypatch.setattr(db, 'directory_group_keys', lambda *a, **kw: reads.append(1) or real_keys(*a, **kw))
    _pool_cache()

    with api.app.test_request_context('/'):
        others = [rbac.user_can_access_vm(user, CID, vmid, 'vm.view') for vmid in range(20001, 20301)]
        own = rbac.user_can_access_vm(user, CID, 100, 'vm.view')

    assert own is True and not any(others), 'the row confines the account'
    assert rows.looks == 1
    if group_rows:
        assert len(reads) == 1
        assert len(group_looks) < 2 * len(rows), len(group_looks)
    else:
        assert reads == [] and group_looks == []


def test_the_load_marks_the_clusters_whose_rows_name_a_group(db, seed):
    seed.vm_acl(CID, 100, users=['ann'], groups=['Team-Web'])
    seed.vm_acl('c_other', 100, users=['ann'])
    assert rbac.load_vm_acls().group_clusters == frozenset([CID])


def test_a_write_in_the_request_counts_for_its_next_check(api, seed, db):
    """The scope is kept for the request and held to the rows it was worked out from: a grant
    and a revoke written in the same request count for the check after them."""
    u = seed.user('jdoe', role='viewer', directory_groups=[DN])
    seed.vm_acl(CID, 100, users=[], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    _pool_cache()
    with api.app.test_request_context('/'):
        assert rbac.user_can_access_vm(u, CID, 100, 'vm.view') is True
        assert rbac.user_can_access_vm(u, CID, 101, 'vm.view') is False
        acls = rbac.get_vm_acls()
        acls[CID]['101'] = {'users': [], 'groups': ['Team-Web'], 'permissions': [], 'inherit_role': True}
        assert rbac.save_vm_acls(acls)
        assert rbac.user_can_access_vm(u, CID, 101, 'vm.view') is True
        assert db.delete_vm_acl(CID, 100)
        rbac.invalidate_vm_acls_cache()
        assert rbac.user_can_access_vm(u, CID, 100, 'vm.view') is False


def test_the_kept_scope_answers_each_account_for_itself(api, seed):
    member = seed.user('jdoe', role='viewer', directory_groups=[DN])
    other = seed.user('vic', role='viewer', directory_groups=[OTHER_DN])
    seed.vm_acl(CID, 100, users=[], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    _pool_cache()
    with api.app.test_request_context('/'):
        assert rbac.user_can_access_vm(member, CID, 101, 'vm.view') is False
        assert rbac.user_can_access_vm(other, CID, 101, 'vm.view') is True
        assert rbac.user_can_access_vm(member, CID, 101, 'vm.view') is False
        assert rbac.user_vm_access(other, CID, 'vm.view')(101) is True
        assert rbac.user_vm_access(member, CID, 'vm.view')(101) is False


# --- the delete, a restore, the portal list ----------------------------------------------------

def test_removing_a_row_audits_whom_it_took_the_vm_from(api, seed, lab, db):
    _grant(api, seed, users=['ann'], groups=('Team-Web', 'Ops'))
    assert _admin(api, seed).delete(f'{ACL}/100').status_code == 200
    line = db.query("SELECT details FROM audit_log WHERE action = 'vm.acl_deleted' "
                    "ORDER BY id DESC LIMIT 1")[0]['details']
    assert 'VM 100 ACL removed (users: ann; groups: Team-Web, Ops)' in line


def test_the_audit_names_of_a_long_row_go_by_count():
    from pegaprox.api.users import _acl_audit_names
    got = _acl_audit_names({'users': [f'u{i}' for i in range(25)], 'groups': []})
    assert got.startswith(' (users: u0, u1,') and got.endswith('u19 and 5 more)'), got
    assert _acl_audit_names({'users': [], 'groups': []}) == ''


def test_a_merge_restore_of_a_backup_from_before_groups_keeps_the_groups_of_a_row(api, seed, db):
    """Its rows have no `groups`: they keep what the VM has here, a new one names none, and a
    backup that says groups=[] takes them away."""
    import io
    import pegaprox.api.settings as settings_api
    from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password
    seed.vm_acl(CID, 100, users=['ann'], groups=['Team-Web'])
    admin = _admin_with_password(api, seed)

    def restore(rows):
        backup = {'version': '1.5.1', 'export_date': '2026-11-30T10:00:00', 'vm_acls': {CID: rows}}
        blob = settings_api._encrypt_backup(json.dumps(backup), _BACKUP_PW)
        r = admin.post('/api/config/restore', content_type='multipart/form-data',
                       data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW, 'mode': 'merge',
                             'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
        assert r.status_code == 200, r.get_data(as_text=True)
        assert not r.get_json().get('errors'), r.get_json()
        return db.get_all_vm_acls()[CID]

    old = {'users': ['bob'], 'permissions': ['vm.view'], 'inherit_role': False}
    rows = restore({'100': old, '101': dict(old)})
    assert rows['100'] == dict(old, groups=['Team-Web'])
    assert rows['101']['groups'] == []

    rows = restore({'100': dict(old, groups=[])})
    assert rows['100']['groups'] == []


def test_the_portal_lists_the_guests_granted_by_name_when_the_groups_do_not_read(
        api, seed, lab, portal, monkeypatch):
    """It raised, and the customer got an error instead of their list. The guests named by the
    account stay listed, the ones a group's row gives go, and the answer says it is partial."""
    _grant(api, seed, vmid=100)
    _grant(api, seed, vmid=101, users=['jdoe'], groups=())
    jdoe = api.as_user(seed.user('jdoe', role='grp_base', directory_groups=[DN]))
    r = jdoe.get(MY_VMS)
    assert r.status_code == 200 and sorted(v['vmid'] for v in r.get_json()['vms']) == [100, 101]
    assert 'partial' not in r.get_json()

    def unread(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(rbac.get_db(), 'directory_group_keys', unread)
    r = jdoe.get(MY_VMS)

    assert r.status_code == 200, r.data
    body = r.get_json()
    assert [v['vmid'] for v in body['vms']] == [101]
    assert (body['partial'], body['partial_code']) == (True, 'GROUPS_UNREAD')


# --- the review of the first version ----------------------------------------------------------
# MK Dec 2026 - what the review of the first version found, each red without its fix.

def _unread_groups(monkeypatch, calls=None):
    """The account rows do not read: every read of the directory groups raises."""
    def unread(*a, **kw):
        if calls is not None:
            calls.append(a[0] if a else None)
        raise RuntimeError('database is locked')
    monkeypatch.setattr(rbac.get_db(), 'directory_group_keys', unread)


def test_a_tenant_admins_save_does_not_write_over_a_group_put_on_the_row_meanwhile(acme, seed, db, monkeypatch):
    """dora's save was weighed against the row without a group. A global admin's group landing
    before her write was written over (her `groups: []` cleared it); the write goes through
    only while the row is the one she was weighed against."""
    seed.vm_acl(CID, 102, users=['ann'])
    rbac.invalidate_vm_acls_cache()
    real = rbac.user_can_access_vm
    landed = []

    def meanwhile(u, cid, vmid, permission='vm.view', vm_type=None):
        if permission == 'vm.config' and not landed:
            landed.append(1)
            db.save_vm_acl(CID, '102', {'users': ['ann'], 'groups': ['Team-Web'], 'inherit_role': True,
                                        'permissions': []})
            rbac.invalidate_vm_acls_cache()
        return real(u, cid, vmid, permission, vm_type)
    monkeypatch.setattr(rbac, 'user_can_access_vm', meanwhile)

    r = acme.put(f'{ACL}/102', json={'users': ['ann'], 'groups': [], 'inherit_role': True, 'permissions': []})

    assert landed and r.status_code == 409, r.data
    assert r.get_json()['code'] == 'ACL_CHANGED'
    assert db.get_all_vm_acls()[CID]['102']['groups'] == ['Team-Web']


def test_a_tenant_admins_delete_does_not_take_a_group_put_on_the_row_meanwhile(acme, seed, db, monkeypatch):
    import pegaprox.api.users as users_api
    seed.vm_acl(CID, 102, users=['ann'])
    rbac.invalidate_vm_acls_cache()
    real = users_api._authz_object_write

    def meanwhile(*a, **kw):
        out = real(*a, **kw)
        db.save_vm_acl(CID, '102', {'users': ['ann'], 'groups': ['Team-Web'], 'inherit_role': True,
                                    'permissions': []})
        rbac.invalidate_vm_acls_cache()
        return out
    monkeypatch.setattr(users_api, '_authz_object_write', meanwhile)

    r = acme.delete(f'{ACL}/102')

    assert r.status_code == 409, r.data
    assert db.get_all_vm_acls()[CID]['102']['groups'] == ['Team-Web']


def test_a_save_writes_its_own_row_and_no_other(api, seed, lab, db):
    """The route wrote the whole cached table back: a row changed in the database after the
    cache was filled came back as the cache had it."""
    seed.vm_acl(CID, 101, users=['ann'], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    assert rbac.get_vm_acls()[CID]['101']['groups'] == ['Team-Web']
    # revoked by a write the cache has not seen yet
    db.save_vm_acl(CID, '101', {'users': ['ann'], 'groups': [], 'inherit_role': True, 'permissions': []})

    _grant(api, seed, vmid=100, users=['ann'], groups=())

    assert db.get_all_vm_acls()[CID]['101']['groups'] == []


def test_the_vm_access_list_shows_a_tenant_admin_the_guests_of_their_tenant_only(acme, api, seed, db):
    """alma is acme's and in Team-Web; a row on globex's cluster names the group. dora (acme's
    admin) was shown that row with globex's cluster, guest and rights."""
    seed.user('alma', role='user', tenant_id='acme', directory_groups=[DN])
    seed.vm_acl(CID, 100, users=[], groups=['Team-Web'])
    seed.vm_acl('c_home', 200, users=[], groups=['Team-Web'])
    seed.vm_acl('c_home', 201, users=['alma'])
    rbac.invalidate_vm_acls_cache()

    r = acme.get('/api/users/alma/vm-access')
    assert r.status_code == 200, r.data
    assert [(e['cluster_id'], e['vmid']) for e in r.get_json()] == [(CID, 100)]
    every = _admin(api, seed).get('/api/users/alma/vm-access').get_json()
    assert sorted((e['cluster_id'], e['vmid']) for e in every) == [('c_home', 200), ('c_home', 201), (CID, 100)]


def test_the_audit_log_shows_a_member_the_guests_they_may_view(api, seed, lab):
    """The row of VM 100 grants its group vm.start alone: its members do not see the guest,
    and its audit entries (who, from where) were theirs to read all the same."""
    from pegaprox.utils.audit import log_audit
    _grant(api, seed, vmid=100, inherit_role=False, permissions=['vm.start'])
    _grant(api, seed, vmid=101)
    jdoe = api.as_user(seed.user('jdoe', role='grp_base', directory_groups=[DN]))
    log_audit('op', 'vm.start', 'Started VM 100', cluster=CID)
    log_audit('op', 'vm.start', 'Started VM 101', cluster=CID)

    r = jdoe.get(f'/api/clusters/{CID}/audit')
    assert r.status_code == 200, r.data
    details = ' | '.join(e.get('details', '') for e in r.get_json())
    assert 'VM 101' in details
    assert 'VM 100' not in details


def test_a_denied_view_hides_the_audit_of_a_group_guest(api, seed, lab):
    from pegaprox.utils.audit import log_audit
    _grant(api, seed, vmid=101)
    jdoe = api.as_user(seed.user('jdoe', role='grp_base', denied=['vm.view'], directory_groups=[DN]))
    log_audit('op', 'vm.start', 'Started VM 101', cluster=CID)
    details = ' | '.join(e.get('details', '') for e in jdoe.get(f'/api/clusters/{CID}/audit').get_json())
    assert 'VM 101' not in details


def test_a_vmware_group_row_holds_a_denial_and_the_role_of_a_token(db, seed):
    """A row naming the group inherits, so it carries vmware.vm.manage. A token minted as a
    viewer, or an account with vmware.vm.power denied, got it from the row all the same; a
    migration's "remove the source" asks vmware.vm.manage."""
    seed.vm_acl('vmware:vw1', 'vm-42', users=[], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    u = seed.user('jdoe', role='grp_base', directory_groups=[DN])
    token = dict(u, effective_role='viewer')
    held = seed.user('jane', role='grp_base', denied=['vmware.vm.power'], directory_groups=[DN])

    assert rbac.user_can_access_vmware_vm(u, 'vw1', 'vm-42', 'vmware.vm.manage') is True
    assert rbac.user_can_access_vmware_vm(token, 'vw1', 'vm-42', 'vmware.vm.view') is True
    assert rbac.user_can_access_vmware_vm(token, 'vw1', 'vm-42', 'vmware.vm.manage') is False
    assert rbac.user_can_access_vmware_vm(held, 'vw1', 'vm-42', 'vmware.vm.power') is False
    assert rbac.user_can_access_vmware_vm(held, 'vw1', 'vm-42', 'vmware.vm.view') is True


def test_the_grants_by_name_hold_when_the_groups_do_not_read(db, seed, monkeypatch):
    """A row naming the account (and a group as well) needs no group to answer. The backup
    gate, the VM list and the ESXi gate read the groups first and said no to it."""
    seed.vm_acl(CID, 100, users=['jdoe'], groups=['Team-Db'])
    seed.vm_acl(CID, 101, users=[], groups=['Team-Web'])
    seed.vm_acl('vmware:vw1', 'vm-1', users=['jdoe'])
    seed.vm_acl('vmware:vw1', 'vm-2', users=[], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    u = seed.user('jdoe', role='user', directory_groups=[DN])
    _unread_groups(monkeypatch)

    assert rbac.vm_grant_carries(u, CID, 100, 'vm.backup') is True
    assert rbac.vm_grant_carries(u, CID, 101, 'vm.backup') is False
    assert rbac.get_user_vms(u, CID) == [100]
    assert rbac.user_can_access_vmware_vm(u, 'vw1', 'vm-1', 'vmware.vm.view') is True
    # a group's row decides no, and the account is confined to the rows naming it
    assert rbac.user_can_access_vmware_vm(u, 'vw1', 'vm-2', 'vmware.vm.view') is False
    assert rbac.user_can_access_vmware_vm(u, 'vw1', 'vm-3', 'vmware.vm.view') is False


def test_the_groups_list_never_reads_as_no_restriction_when_unread(db, seed, monkeypatch):
    seed.vm_acl(CID, 101, users=[], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    u = seed.user('jdoe', role='user', directory_groups=[DN])
    _unread_groups(monkeypatch)
    assert rbac.get_user_vms(u, CID) == []


def test_a_failed_read_of_the_groups_is_tried_once_per_request(api, seed, db, monkeypatch):
    for vmid in (100, 101, 102):
        seed.vm_acl(CID, vmid, users=[], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    u = seed.user('jdoe', role='user', directory_groups=[DN])
    calls = []
    _unread_groups(monkeypatch, calls)

    with api.app.test_request_context('/'):
        assert [rbac.vm_grant_carries(u, CID, v, 'vm.backup') for v in (100, 101, 102)] == [False] * 3
        # the kept failure answers, not another read
        with pytest.raises(LookupError):
            rbac.acl_group_keys('jdoe')
    assert len(calls) == 1
    # the next request reads again, and its first read raises what the read raised
    with api.app.test_request_context('/'):
        with pytest.raises(RuntimeError):
            rbac.acl_group_keys('jdoe')
        assert rbac.vm_grant_carries(u, CID, 100, 'vm.backup') is False
    assert len(calls) == 2


def test_an_open_console_ends_when_the_directory_drops_the_group(api, seed, acme, db):
    """The socket is one request for as long as it is open, and its first check kept the
    groups the account had. The check every 30 s read them from that memo, so the member the
    directory dropped kept the console of the group's VM."""
    from pegaprox.api.vms import _RecheckedConsole, _console_authz
    _grant(api, seed)
    seed.user('gail', role='user', tenant_id='globex', directory_groups=[DN])
    refused = []

    class _Socket:
        def receive(self, timeout=None):
            return None

    with api.app.test_request_context('/'):
        console = _RecheckedConsole(_Socket(), {'user': 'gail'},
                                    lambda u: _console_authz(u, CID, 100), refused.append)
        assert console._still_allowed() is True
        # her next sign-in brought another group
        seed.user('gail', role='user', tenant_id='globex', directory_groups=[OTHER_DN])
        assert console._still_allowed() is False


def test_a_vmware_list_looks_through_the_rows_of_its_server_once(seed, monkeypatch):
    """The ESXi inventory frame asked the gate guest by guest, and each call looked through
    every row of the server twice: quadratic in its guests."""
    import pegaprox.utils.realtime as rt
    seed.user('jdoe', role='user', directory_groups=[DN])
    rows = _CountedRows({f'vm-{i}': {'users': [f'u{i}'], 'groups': [], 'permissions': [],
                                     'inherit_role': True} for i in range(2000)})
    rows['vm-7'] = {'users': [], 'groups': ['Team-Web'], 'permissions': [], 'inherit_role': True}
    snap = rbac._AclSnapshot({'vmware:vw1': rows})
    rows.looks = 0
    monkeypatch.setattr(rbac, 'get_vm_acls', lambda: snap)
    data = {'vmware_id': 'vw1', 'vms': [{'vm': f'vm-{i}', 'name': f'g{i}'} for i in range(300)]}

    frame = rt._filtered_vmware_vms_frame(data, 'jdoe', time.time())

    assert [v['vm'] for v in json.loads(frame)['data']['vms']] == ['vm-7']
    assert rows.looks == 1


def test_a_group_list_over_the_cap_is_refused_at_the_first_name_over_it():
    from pegaprox.api.users import _acl_group_names, _ACL_GROUPS_PER_ROW

    class _Read(list):
        read = 0

        def __iter__(self):
            for name in super().__iter__():
                self.read += 1
                yield name
    names = _Read(f'g{i}' for i in range(10000))
    groups, err = _acl_group_names(names)
    assert groups is None and 'At most' in err
    assert names.read == _ACL_GROUPS_PER_ROW + 1


# --- the review of the second version ---------------------------------------------------------

def test_a_broken_stored_group_list_confines_as_an_unread_one(db, seed):
    """A directory account whose stored groups are no JSON read as one with no groups at all.
    The row naming its group then no longer confined it, and its role gave it every other
    guest of the cluster. It counts as unread now, as a read that raised does."""
    seed.vm_acl(CID, 100, users=[], groups=['Team-Web'])
    rbac.invalidate_vm_acls_cache()
    jdoe = seed.user('jdoe', role='viewer', directory_groups=[DN])
    vic = seed.user('vic', role='viewer', directory_groups=[])
    db.conn.execute("UPDATE users SET directory_groups = '{broken' WHERE username = 'jdoe'")
    db.conn.commit()

    assert rbac.user_can_access_vm(jdoe, CID, 101, 'vm.view') is False
    assert rbac.user_vm_access(jdoe, CID, 'vm.view')(101) is False
    # a stored empty list is a read: no group, and the group's row confines nobody
    assert rbac.user_can_access_vm(vic, CID, 101, 'vm.view') is True
    assert rbac.user_vm_access(vic, CID, 'vm.view')(101) is True


def test_groups_null_is_refused_and_the_row_keeps_its_groups(api, seed, lab, db):
    """users: null and permissions: null are refused; groups: null cleared the row's groups."""
    _grant(api, seed, vmid=100)
    r = _admin(api, seed).put(f'{ACL}/100', json={'users': [], 'groups': None, 'inherit_role': True})
    assert r.status_code == 400, r.data
    assert db.get_all_vm_acls()[CID]['100']['groups'] == ['Team-Web']


def test_an_acl_line_counts_for_its_own_guest_and_not_for_a_group_named_in_it(api, seed, lab):
    """The lines of a VM's row name its groups, and a group may be spelt like a guest. A member
    who may view guest 101 read the row changes of guest 100, actor and address included."""
    _grant(api, seed, vmid=101)
    _grant(api, seed, vmid=100, groups=('VM 101 admins',))
    _grant(api, seed, vmid=100, groups=('/projects/101',))
    assert _admin(api, seed).delete(f'{ACL}/100').status_code == 200
    jdoe = api.as_user(seed.user('jdoe', role='grp_base', directory_groups=[DN]))

    r = jdoe.get(f'/api/clusters/{CID}/audit')
    assert r.status_code == 200, r.data
    details = [e.get('details', '') for e in r.get_json()]
    assert any(d.startswith('VM 101 ACL updated') for d in details), details
    assert not [d for d in details if d.startswith('VM 100 ')], details


def test_the_audit_limit_counts_the_entries_the_caller_may_read(api, seed, lab):
    """The limit was taken before the guest scope: the newest entry, of a guest the caller may
    not view, filled limit=1 and was dropped, and the answer was empty."""
    from pegaprox.utils.audit import log_audit
    _grant(api, seed, vmid=101)
    jdoe = api.as_user(seed.user('jdoe', role='grp_base', directory_groups=[DN]))
    log_audit('op', 'vm.start', 'Started VM 101', cluster=CID)
    log_audit('op', 'vm.start', 'Started VM 100', cluster=CID)

    r = jdoe.get(f'/api/clusters/{CID}/audit?limit=1')
    assert r.status_code == 200, r.data
    details = [e.get('details', '') for e in r.get_json()]
    assert len(details) == 1 and 'VM 101' in details[0], details


def test_the_legacy_acl_file_fills_missing_rows_and_leaves_the_others(db, seed):
    """The import of vm_acls.json runs again on a start without clusters. It wrote the file's
    row over the stored one, and the groups of that row (no column of the file) went with it."""
    import pegaprox.core.db as dbmod
    seed.vm_acl(CID, 100, users=['ann'], groups=['Team-Web'])
    # the db fixture's own throwaway config dir: a monkeypatch of CONFIG_DIR is undone after
    # the fixture put it back, and left the next tests on this worker in a removed dir
    with open(os.path.join(dbmod.CONFIG_DIR, 'vm_acls.json'), 'w', encoding='utf-8') as fh:
        json.dump({CID: {
            '100': {'users': ['old'], 'permissions': [], 'inherit_role': True},
            '101': {'users': ['bob'], 'permissions': [], 'inherit_role': True}}}, fh)

    assert db._migrate_vm_acls() is True

    rows = db.get_all_vm_acls()[CID]
    assert (rows['100']['users'], rows['100']['groups']) == (['ann'], ['Team-Web'])
    assert (rows['101']['users'], rows['101']['groups']) == (['bob'], [])


# --- the review of the third version ----------------------------------------------------------
# MK Dec 2026 - each red without its fix.

def test_a_save_from_an_editor_opened_before_a_revocation_is_refused(api, seed, lab, db):
    """An admin opened the row with Team-Web on it, another took the group off, and the first
    saved an unrelated change: the route weighed the save against the row as it found it, the
    stored one went through, and Team-Web was back. `expected` is the row the editor opened
    with; a save whose row is no longer that one writes nothing."""
    _grant(api, seed, vmid=100, users=['ann'])
    opened = {'users': ['ann'], 'groups': ['Team-Web'], 'permissions': [], 'inherit_role': True}
    _grant(api, seed, vmid=100, users=['ann'], groups=())

    r = _admin(api, seed).put(f'{ACL}/100', json=dict(opened, users=['ann', 'bob'], expected=opened))

    assert r.status_code == 409, r.data
    assert r.get_json()['code'] == 'ACL_CHANGED'
    row = db.get_all_vm_acls()[CID]['100']
    assert (row['users'], row['groups']) == (['ann'], [])


def test_a_save_from_an_editor_that_saw_the_row_as_it_is_goes_through(api, seed, lab, db):
    """The counterproof: the row as the editor read it, names in another order, is the row."""
    _grant(api, seed, vmid=100, users=['ann', 'bob'], groups=('Team-Web', 'Ops'))
    seen = api.as_user(seed.user('root', role='admin')).get(f'{ACL}/100').get_json()
    seen = {'users': seen['users'][::-1], 'groups': seen['groups'][::-1],
            'permissions': seen['permissions'], 'inherit_role': seen['inherit_role']}

    r = _admin(api, seed).put(f'{ACL}/100', json={'users': ['ann'], 'groups': ['Ops'], 'inherit_role': True,
                                                  'permissions': [], 'expected': seen})

    assert r.status_code == 200, r.data
    assert db.get_all_vm_acls()[CID]['100']['groups'] == ['Ops']
    # no row seen: one there now is another admin's
    r = _admin(api, seed).put(f'{ACL}/100', json={'users': ['ann'], 'inherit_role': True,
                                                  'permissions': [], 'expected': None})
    assert r.status_code == 409, r.data
    r = _admin(api, seed).put(f'{ACL}/101', json={'users': ['ann'], 'inherit_role': True,
                                                  'permissions': [], 'expected': None})
    assert r.status_code == 200, r.data
    assert _admin(api, seed).put(f'{ACL}/101', json={'users': ['ann'], 'expected': 'yes'}).status_code == 400


def test_the_portal_names_no_guest_of_a_policy_beyond_the_callers(api, seed, lab, portal, db):
    """A member of another tenant with one guest by a group's row read the whole policy that
    named it: every VMID it snapshots, the hoster's other customers' among them."""
    _grant(api, seed, vmid=100)
    db.conn.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, schedule, "
                    "enabled, created_at) VALUES ('polX', ?, 'nightly', 'vm', '102, 100,101', 'daily', 1, '')",
                    (CID,))
    db.conn.commit()
    jdoe = api.as_user(seed.user('jdoe', role='grp_base', directory_groups=[DN]))

    r = jdoe.get('/api/plugins/client_portal/api/snapshot-policies')

    assert r.status_code == 200, r.data
    assert [(p['id'], p['target_value']) for p in r.get_json()['policies']] == [('polX', '100')]
