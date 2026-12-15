"""A blueprint deploy changes what the blueprint leaves open, puts the VM into HA and hands
it to accounts (#1220).

The deploy dialog took the blueprint as it was: CPU, memory, disks, NICs and Cloud-Init could
only be changed on the VM afterwards, HA was a second step, and so were the permissions of the
new VM. Now a deploy may send any of the blueprint's settings for its one VM; a setting the
blueprint locks may come as the blueprint has it, never changed. A blueprint keeps HA on/off,
max restart, max relocate and an HA group, which the job applies once the VM is configured.
A deploy can name a resource pool (the clone goes into it, and the pool's grants, groups among
them, reach the VM) and a VM ACL row for accounts, written when the VM is there.

What the create route asks of a start (vm.start), HA (ha.config) and a pool (pool.assign), and
the VM ACL route of a grant (admin.users, never more than the caller holds, accounts of its own
tenant only), a deploy asks as well.

MK Dec 2026
"""
import json
import types

import pytest

import pegaprox.api.blueprints as bpmod
from tests.test_vm_blueprints_1220 import GOOD, _Resp, _built, _job_mgr, _mgr, _template


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


@pytest.fixture
def no_thread(monkeypatch):
    started = []

    class _T:
        def __init__(self, target=None, args=(), **kw):
            self.args = args

        def start(self):
            started.append(self.args)
    monkeypatch.setattr(bpmod.threading, 'Thread', _T)
    return started


def _create(client, **over):
    return client.post('/api/blueprints', json=dict(GOOD, **over))


def _deploy(client, bid, **over):
    body = dict({'cluster_id': 'c1', 'node': 'pve1', 'storage': 'local-lvm', 'name': 'web-01', 'vmid': 150}, **over)
    return client.post(f'/api/blueprints/{bid}/deploy', json=body)


def _ha_cluster(groups=None, rules=False):
    """The lab cluster, which also answers the HA group list: `groups`, or PVE 9's refusal
    of it once groups became rules"""
    m = _mgr([_template(9002, 'pve1')])
    plain = m._api_get.side_effect
    m.get_pools_strict.return_value = [{'poolid': 'team'}, {'poolid': 'dept/web'}]

    def get(url, **kw):
        if url.endswith('/cluster/ha/groups'):
            if rules:
                return _Resp(500, text='ha groups have been migrated to rules')
            return _Resp(data=[{'group': g} for g in (groups or [])])
        return plain(url, **kw)
    m._api_get.side_effect = get
    return m


@pytest.fixture
def lab(api, admin, db):
    m = api.set_manager('c1', _ha_cluster(groups=['prod']))
    _built(db, 9002, 'pve1', 'local-lvm')
    bid = _create(admin, locked=['cores', 'sshkeys']).get_json()['blueprint']['id']
    return types.SimpleNamespace(mgr=m, bid=bid, admin=admin)


# --- what a blueprint keeps -------------------------------------------------------------

def test_a_blueprint_keeps_its_ha_settings_and_locks(admin):
    r = _create(admin, ha_enabled=True, ha_max_restart=3, ha_max_relocate=0, ha_group='prod',
                locked=['tags', 'cores', 'ha'])
    assert r.status_code == 201, r.get_json()
    got = r.get_json()['blueprint']
    assert (got['ha_enabled'], got['ha_max_restart'], got['ha_max_relocate'], got['ha_group']) == (True, 3, 0, 'prod')
    # in the order a deploy dialog lists them
    assert got['locked'] == ['cores', 'tags', 'ha']
    bid = got['id']
    again = admin.put(f'/api/blueprints/{bid}', json=dict(GOOD, ha_max_restart=5)).get_json()['blueprint']
    # PUT replaces the whole object: what it leaves out goes back to the defaults
    assert (again['ha_enabled'], again['ha_max_restart'], again['ha_group'], again['locked']) == (False, 5, '', [])


def test_a_blueprint_without_ha_or_locks_reads_with_the_defaults(admin):
    got = _create(admin).get_json()['blueprint']
    assert (got['ha_enabled'], got['ha_max_restart'], got['ha_max_relocate'], got['ha_group'], got['locked']) == \
        (False, 1, 1, '', [])


@pytest.mark.parametrize('over,field', [
    ({'ha_max_restart': 11}, 'ha_max_restart'),
    ({'ha_max_relocate': -1}, 'ha_max_relocate'),
    ({'ha_enabled': 'yes'}, 'ha_enabled'),
    ({'ha_group': 'prod group'}, 'ha_group'),
    ({'ha_group': '1prod'}, 'ha_group'),
    ({'locked': ['name']}, 'locked'),
    ({'locked': 'cores'}, 'locked'),
])
def test_ha_settings_and_locks_the_server_would_not_take_are_refused_at_their_field(admin, over, field):
    r = _create(admin, **over)
    assert r.status_code == 400 and r.get_json()['field'] == field, r.get_json()


def test_a_windows_blueprint_locks_nothing_that_windows_does_not_read(admin):
    r = _create(admin, source_kind='template', os='windows', template_id='', nics=[],
                locked=['ciuser', 'sshkeys', 'searchdomain', 'ciupgrade', 'memory'])
    assert r.status_code == 201, r.get_json()
    assert r.get_json()['blueprint']['locked'] == ['memory']


# --- what a deploy changes --------------------------------------------------------------

def test_a_deploy_changes_what_the_blueprint_leaves_open(lab, no_thread):
    nics = [{'bridge': 'vmbr1', 'vlan': 30, 'model': 'virtio', 'firewall': False}]
    r = _deploy(lab.admin, lab.bid, memory=8192, cpu='host', disk_gb=64, nics=nics, ciuser='admin',
                tags=['web', 'blue'], ciupgrade=True, nameserver='10.0.0.53')
    assert r.status_code == 202, r.get_json()
    assert sorted(r.get_json()['changed']) == ['ciupgrade', 'ciuser', 'cpu', 'disk_gb', 'memory', 'nameserver',
                                               'nics', 'tags']
    settings = no_thread[0][2]
    cfg = bpmod.vm_config(settings)
    assert (cfg['memory'], cfg['cpu'], cfg['ciuser'], cfg['tags'], cfg['nameserver']) == \
        (8192, 'host', 'admin', 'web;blue', '10.0.0.53')
    assert cfg['net0'] == 'virtio,bridge=vmbr1,tag=30' and 'net1' not in cfg and 'ciupgrade' not in cfg
    assert int(settings['disk_gb']) == 64 and settings['cores'] == 2
    # the blueprint itself stays as it was
    bp = lab.admin.get('/api/blueprints').get_json()['blueprints'][0]
    assert (bp['memory'], bp['cpu'], bp['tags']) == (GOOD['memory'], GOOD['cpu'], GOOD['tags'])


def test_a_deploy_that_sends_the_blueprint_as_it_is_changes_nothing(lab, no_thread):
    r = _deploy(lab.admin, lab.bid, cores=GOOD['cores'], memory=GOOD['memory'], nics=GOOD['nics'], tags=GOOD['tags'],
                sshkeys=GOOD['sshkeys'], ha_enabled=False)
    assert r.status_code == 202 and r.get_json()['changed'] == [], r.get_json()


@pytest.mark.parametrize('key,value', [('cores', 4), ('sshkeys', '')])
def test_a_locked_setting_cannot_be_changed_at_deploy(lab, no_thread, key, value):
    r = _deploy(lab.admin, lab.bid, **{key: value})
    assert r.status_code == 400 and r.get_json()['field'] == key, r.get_json()
    assert 'locks' in r.get_json()['error'] and no_thread == []


def test_the_ha_lock_keeps_all_four_ha_settings(api, admin, lab, no_thread):
    bid = _create(admin, ha_enabled=True, ha_max_restart=2, locked=['ha']).get_json()['blueprint']['id']
    for over in ({'ha_enabled': False}, {'ha_max_restart': 3}, {'ha_max_relocate': 4}, {'ha_group': 'prod'}):
        r = _deploy(admin, bid, **over)
        assert r.status_code == 400 and r.get_json()['field'] == list(over)[0], (over, r.get_json())
    assert _deploy(admin, bid, ha_enabled=True, ha_max_restart=2).status_code == 202


@pytest.mark.parametrize('over,field', [
    ({'memory': 1}, 'memory'),
    ({'nics': [{'bridge': 'vmbr0; reboot'}]}, 'nics'),
    ({'nics': []}, 'nics'),
    ({'ciuser': '-root'}, 'ciuser'),
    ({'ip_mode': 'auto'}, 'ip_mode'),
    ({'tags': ['Not A Tag']}, 'tags'),
    ({'ha_max_relocate': 99}, 'ha_max_relocate'),
])
def test_a_changed_setting_is_checked_as_the_blueprint_checks_it(lab, no_thread, over, field):
    r = _deploy(lab.admin, lab.bid, **over)
    assert r.status_code == 400 and r.get_json()['field'] == field, r.get_json()
    assert no_thread == []


def test_a_deploy_that_switches_to_a_static_address_needs_one(lab, no_thread):
    r = _deploy(lab.admin, lab.bid, ip_mode='static')
    assert r.status_code == 400 and r.get_json()['field'] == 'ipconfig0'
    r = _deploy(lab.admin, lab.bid, ip_mode='static', ipconfig0='ip=10.0.0.5/24,gw=10.0.0.1')
    assert r.status_code == 202, r.get_json()
    cfg = bpmod.vm_config(no_thread[0][2], no_thread[0][9])
    assert cfg['ipconfig0'] == 'ip=10.0.0.5/24,gw=10.0.0.1' and 'ipconfig1' not in cfg


def test_the_quota_counts_the_vm_as_the_deploy_changed_it(lab, no_thread, monkeypatch):
    seen = []

    def gate(caller, what, adds, **kw):
        seen.append(adds)
        return None, None
    import pegaprox.api.helpers as helpers
    monkeypatch.setattr(helpers, 'tenant_quota_gate', gate)
    assert _deploy(lab.admin, lab.bid, memory=16384, disk_gb=100).status_code == 202
    assert seen[0]['memory_gb'] == 16 and seen[0]['disk_gb'] == 100


def test_a_bridge_a_deploy_names_is_checked_on_the_node(lab, no_thread):
    r = _deploy(lab.admin, lab.bid, nics=[{'bridge': 'vmbr9'}])
    assert r.status_code == 400 and r.get_json()['field'] == 'nics' and 'vmbr9' in r.get_json()['error']


# --- start and HA -----------------------------------------------------------------------

def test_a_start_asked_for_needs_vm_start(api, seed, lab, no_thread):
    vic = api.as_user(seed.user('vic', role='viewer', permissions=['vm.create']))
    r = _deploy(vic, lab.bid, start=True)
    assert r.status_code == 403 and r.get_json()['required'] == 'vm.start' and no_thread == []
    r = _deploy(vic, lab.bid, start=False)
    assert r.status_code == 202 and r.get_json()['start'] is False
    assert not any('vm.start' in w for w in r.get_json()['warnings'])


def test_a_deploy_that_sends_no_start_leaves_the_vm_stopped_for_an_account_without_vm_start(
        api, seed, db, lab, no_thread):
    # a client from before the check sends no start, the blueprint's own is on
    vic = api.as_user(seed.user('vic', role='viewer', permissions=['vm.create']))
    r = _deploy(vic, lab.bid)
    assert r.status_code == 202, r.get_json()
    got = r.get_json()
    assert got['start'] is False and any('vm.start' in w and 'stopped' in w for w in got['warnings'])
    # the job gets no start, and the deploy log says why
    assert no_thread[0][11] is False
    assert 'vm.start' in db.conn.execute('SELECT log FROM blueprint_deployments').fetchone()['log']


def test_a_deploy_that_sends_no_start_starts_the_vm_for_an_account_with_vm_start(lab, no_thread):
    r = _deploy(lab.admin, lab.bid)
    assert r.status_code == 202 and r.get_json()['start'] is True
    assert not any('vm.start' in w for w in r.get_json()['warnings'])
    assert no_thread[0][11] is True


def test_ha_at_deploy_needs_ha_config(api, seed, admin, lab, no_thread):
    bid = _create(admin, ha_enabled=True).get_json()['blueprint']['id']
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    r = _deploy(ann, bid)
    assert r.status_code == 403 and r.get_json()['required'] == 'ha.config' and no_thread == []
    # the way out is named
    assert 'ha_enabled false' in r.get_json()['error']
    # nor switched on at deploy
    r = _deploy(ann, lab.bid, ha_enabled=True)
    assert r.status_code == 403 and r.get_json()['required'] == 'ha.config'
    # a blueprint that leaves HA open deploys without it
    r = _deploy(ann, bid, ha_enabled=False)
    assert r.status_code == 202 and r.get_json()['ha'] is False
    hal = api.as_user(seed.user('hal', permissions=['vm.create', 'ha.config']))
    r = _deploy(hal, bid, vmid=151)
    assert r.status_code == 202 and r.get_json()['ha'] is True
    assert no_thread[-1][13]['ha'] == {'group': '', 'max_restart': 1, 'max_relocate': 1}


def test_a_blueprint_that_locks_ha_on_names_ha_config_to_an_account_without_it(api, seed, admin, lab, no_thread):
    bid = _create(admin, ha_enabled=True, locked=['ha']).get_json()['blueprint']['id']
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    # left as the blueprint has it, or switched off against the lock: either way the missing
    # right is the answer, not the lock, and nothing is changed behind the account's back
    for over in ({}, {'ha_enabled': False}, {'ha_enabled': True}):
        r = _deploy(ann, bid, **over)
        assert r.status_code == 403, (over, r.get_json())
        got = r.get_json()
        assert got['required'] == 'ha.config' and got['code'] == 'MISSING_PERMISSION'
        assert 'ha.config' in got['error'] and 'locks HA' in got['error']
    assert no_thread == []
    hal = api.as_user(seed.user('hal', permissions=['vm.create', 'ha.config']))
    r = _deploy(hal, bid)
    assert r.status_code == 202 and r.get_json()['ha'] is True


def test_a_blueprint_that_locks_ha_off_asks_no_ha_config(api, seed, admin, lab, no_thread):
    bid = _create(admin, ha_enabled=False, locked=['ha']).get_json()['blueprint']['id']
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    r = _deploy(ann, bid)
    assert r.status_code == 202 and r.get_json()['ha'] is False, r.get_json()


def test_an_ha_group_the_cluster_does_not_have_is_refused(api, admin, lab, no_thread):
    bid = _create(admin, ha_enabled=True, ha_group='prod').get_json()['blueprint']['id']
    assert _deploy(admin, bid).status_code == 202
    r = _deploy(admin, bid, vmid=151, ha_group='nightly')
    assert r.status_code == 400 and r.get_json()['field'] == 'ha_group' and 'nightly' in r.get_json()['error']
    # a cluster that keeps HA placement in rules takes no group
    api.set_manager('c1', _ha_cluster(rules=True))
    r = _deploy(admin, bid, vmid=152)
    assert r.status_code == 400 and r.get_json()['field'] == 'ha_group' and 'rules' in r.get_json()['error']
    assert _deploy(admin, bid, vmid=152, ha_group='').status_code == 202


def _job(api, db, start=True, extra=None, mgr=None, ha_answer=None):
    m = api.set_manager('c1', mgr or _job_mgr())
    m.add_vm_to_proxmox_ha.return_value = ha_answer or {'success': True}
    db.conn.execute("INSERT INTO blueprint_deployments (id, blueprint_id, cluster_id, node, status) "
                    "VALUES ('d1', 'b1', 'c1', 'pve1', 'queued')")
    db.conn.commit()
    row = {'name': 'web', 'cores': 2, 'memory': 2048, 'cpu': '', 'nics': '[]', 'ip_mode': 'dhcp', 'ciuser': '',
           'sshkeys': '', 'nameserver': '', 'searchdomain': '', 'ciupgrade': 1, 'tags': '', 'disk_gb': 0,
           'template_id': 'debian-12', 'start': 1}
    bpmod.run_deploy('d1', 'c1', row, 'pve1', 'local-lvm', 150, 'web-01',
                     {'vmid': 9002, 'node': 'pve1', 'storage': 'local-lvm', 'shared': False}, None,
                     '', '', start, 'root', extra)
    return m, dict(db.conn.execute("SELECT * FROM blueprint_deployments WHERE id = 'd1'").fetchone())


def test_the_job_puts_the_vm_into_ha_and_lets_ha_start_it(api, db):
    ha = {'group': 'prod', 'max_restart': 3, 'max_relocate': 2}
    m, row = _job(api, db, extra={'ha': ha})
    assert row['status'] == 'completed', row['log']
    m.add_vm_to_proxmox_ha.assert_called_once_with(150, 'vm', 'prod', 3, 2, 'started')
    assert not m.vm_action.called and 'HA starts it' in row['log']


def test_a_vm_not_started_goes_into_ha_stopped(api, db):
    m, row = _job(api, db, start=False, extra={'ha': {'group': '', 'max_restart': 1, 'max_relocate': 1}})
    m.add_vm_to_proxmox_ha.assert_called_once_with(150, 'vm', None, 1, 1, 'stopped')
    assert not m.vm_action.called and row['status'] == 'completed'


def test_ha_refused_by_pve_fails_the_deploy_at_its_step(api, db):
    m, row = _job(api, db, extra={'ha': {'group': '', 'max_restart': 1, 'max_relocate': 1}},
                  ha_answer={'success': False, 'error': 'resource already defined'})
    assert row['status'] == 'failed' and row['step'] == 'ha' and 'already defined' in row['error']
    assert not m.vm_action.called


def test_without_ha_the_job_starts_the_vm_itself(api, db):
    m, row = _job(api, db)
    assert not m.add_vm_to_proxmox_ha.called
    m.vm_action.assert_called_once_with('pve1', 150, 'qemu', 'start')


# --- pool and access --------------------------------------------------------------------

def test_the_clone_goes_into_the_pool_asked_for(api, db):
    m, row = _job(api, db, extra={'pool': 'team'})
    assert m.clone_vm.call_args.kwargs['pool'] == 'team' and row['status'] == 'completed'


def test_a_clone_without_a_pool_names_none(api, db):
    m, row = _job(api, db)
    assert 'pool' not in m.clone_vm.call_args.kwargs


def test_a_pool_needs_pool_assign_and_a_pool_of_the_cluster(api, seed, lab, no_thread):
    vic = api.as_user(seed.user('vic', role='viewer', permissions=['vm.create']))
    r = _deploy(vic, lab.bid, start=False, pool='team')
    assert r.status_code == 403 and r.get_json()['required'] == 'pool.assign'
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    r = _deploy(ann, lab.bid, pool='elsewhere')
    assert r.status_code == 400 and r.get_json()['field'] == 'pool'
    r = _deploy(ann, lab.bid, pool='bad pool')
    assert r.status_code == 400 and r.get_json()['field'] == 'pool'
    assert no_thread == []
    r = _deploy(ann, lab.bid, pool='dept/web')
    assert r.status_code == 202 and r.get_json()['pool'] == 'dept/web' and no_thread[0][13]['pool'] == 'dept/web'


def _acl(db, vmid=150):
    r = db.conn.execute("SELECT * FROM vm_acls WHERE cluster_id = 'c1' AND vmid = ?", (str(vmid),)).fetchone()
    return dict(r) if r else None


def test_the_job_hands_the_vm_to_the_accounts_once_it_is_there(api, seed, db):
    seed.user('ann')
    access = {'users': ['ann'], 'permissions': ['vm.view', 'vm.console'], 'inherit_role': False}
    m, row = _job(api, db, extra={'access': access, 'cluster_name': 'lab'})
    assert row['status'] == 'completed', row['log']
    acl = _acl(db)
    assert json.loads(acl['users']) == ['ann'] and json.loads(acl['permissions']) == ['vm.view', 'vm.console']
    assert not acl['inherit_role']
    from pegaprox.utils.rbac import user_can_access_vm
    ann = seed.user('ann')
    assert user_can_access_vm(ann, 'c1', 150, 'vm.console') and not user_can_access_vm(ann, 'c1', 150, 'vm.stop')
    audit = db.conn.execute("SELECT * FROM audit_log WHERE action = 'vm.acl_updated'").fetchall()
    assert len(audit) == 1 and 'ann' in audit[0]['details']


def test_a_deploy_that_fails_before_the_vm_is_there_hands_out_nothing(api, seed, db):
    seed.user('ann')
    m = _job_mgr()
    m.clone_vm.return_value = {'success': False, 'error': 'storage full'}
    _, row = _job(api, db, extra={'access': {'users': ['ann'], 'permissions': ['vm.view'], 'inherit_role': False}},
                  mgr=m)
    assert row['status'] == 'failed' and _acl(db) is None


def test_the_route_writes_no_access_row_itself(lab, seed, db, no_thread):
    seed.user('ann')
    r = _deploy(lab.admin, lab.bid, access={'users': ['ann'], 'inherit_role': True})
    assert r.status_code == 202 and r.get_json()['access'] is True, r.get_json()
    assert no_thread[0][13]['access'] == {'users': ['ann'], 'permissions': [], 'inherit_role': True}
    # the VM is not there yet: a row now would be a grant on whatever takes the VMID
    assert _acl(db) is None


def test_handing_the_vm_to_accounts_needs_admin_users(api, seed, lab, no_thread):
    seed.user('bob')
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    r = _deploy(ann, lab.bid, access={'users': ['bob'], 'permissions': ['vm.view']})
    assert r.status_code == 403 and r.get_json()['required'] == 'admin.users' and no_thread == []


@pytest.mark.parametrize('access', [
    {'users': [], 'permissions': ['vm.view']},
    {'users': ['nobody-here'], 'permissions': ['vm.view']},
    {'users': ['bob'], 'permissions': ['vm.fly']},
    {'users': ['bob'], 'permissions': []},
    {'users': ['bob'], 'permissions': ['vm.view'], 'inherit_role': 'yes'},
    {'users': 'bob', 'permissions': ['vm.view']},
    'bob',
])
def test_access_names_accounts_there_are_and_permissions_there_are(lab, seed, no_thread, access):
    seed.user('bob')
    r = _deploy(lab.admin, lab.bid, access=access)
    assert r.status_code == 400 and r.get_json()['field'] == 'access', r.get_json()
    assert no_thread == []


@pytest.fixture
def tenants(seed):
    import pegaprox.utils.rbac as rbac
    seed.tenant('t_a', ['c1'])
    seed.tenant('t_b', ['c1'])
    rbac.invalidate_tenants_cache()
    yield
    rbac.invalidate_tenants_cache()


def test_a_tenant_admin_hands_out_no_more_than_it_holds(api, seed, lab, tenants, no_thread):
    seed.user('tess', tenant_id='t_a')
    # admin.users and the plain user role, which has vm.config but not vm.backup
    tim = api.as_user(seed.user('tim', tenant_id='t_a', permissions=['vm.create', 'admin.users'], denied=['vm.backup']))
    r = _deploy(tim, lab.bid, access={'users': ['tess'], 'inherit_role': True})
    # inherit_role grants the fixed set, vm.backup among it
    assert r.status_code == 403 and 'vm.backup' in r.get_json()['error'], r.get_json()
    r = _deploy(tim, lab.bid, access={'users': ['tess'], 'permissions': ['vm.view', 'vm.backup']})
    assert r.status_code == 403
    assert no_thread == []
    r = _deploy(tim, lab.bid, access={'users': ['tess'], 'permissions': ['vm.view', 'vm.start']})
    assert r.status_code == 202, r.get_json()


def test_a_tenant_admin_hands_nothing_to_another_tenants_account(api, seed, lab, tenants, no_thread):
    seed.user('uma', tenant_id='t_b')
    tim = api.as_user(seed.user('tim', tenant_id='t_a', permissions=['vm.create', 'admin.users']))
    r = _deploy(tim, lab.bid, access={'users': ['uma'], 'permissions': ['vm.view']})
    assert r.status_code == 403 and 'tenant' in r.get_json()['error'] and no_thread == []


def test_a_confined_caller_hands_out_nothing(api, seed, lab, no_thread):
    seed.user('bob')
    ann = seed.user('ann', permissions=['vm.create', 'admin.users'])
    seed.vm_acl('c1', 100, ['ann'], permissions=['vm.view'])
    r = _deploy(api.as_user(ann), lab.bid, access={'users': ['bob'], 'permissions': ['vm.view']})
    assert r.status_code == 403 and no_thread == []


def test_the_deploy_says_what_it_changed_in_the_audit_and_the_log(lab, seed, db, no_thread):
    seed.user('ann')
    r = _deploy(lab.admin, lab.bid, memory=4096 * 2, pool='team', access={'users': ['ann'], 'permissions': ['vm.view']})
    assert r.status_code == 202
    entry = db.conn.execute("SELECT details FROM audit_log WHERE action = 'blueprint.deploy'").fetchone()['details']
    assert 'changed: memory' in entry and 'into pool team' in entry and 'for ann' in entry
    log = db.conn.execute('SELECT log FROM blueprint_deployments').fetchone()['log']
    assert 'changed for this VM: memory' in log
