"""A blueprint deploy changes what the blueprint leaves open, puts the VM into HA and hands
it to accounts (#1220).

The deploy dialog took the blueprint as it was: CPU, memory, disks, NICs and Cloud-Init could
only be changed on the VM afterwards, HA was a second step, and so were the permissions of the
new VM. Now a deploy may send any of the blueprint's settings for its one VM; a setting the
blueprint locks may come as the blueprint has it, never changed. A blueprint keeps HA on/off,
max restart, max relocate and an HA group, which the job applies once the VM is configured.
A deploy can name a resource pool (the pool's grants, groups among them, reach the VM) and a VM
ACL row for accounts; both are written once the VM is configured, and the grant is weighed again
right before it is written. A setting a deploy empties is removed from the VM rather than left as
the template has it.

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


def _job(api, db, start=True, extra=None, mgr=None, ha_answer=None, user='root', row=None):
    m = api.set_manager('c1', mgr or _job_mgr())
    m.add_vm_to_proxmox_ha.return_value = ha_answer or {'success': True}
    db.conn.execute("INSERT INTO blueprint_deployments (id, blueprint_id, cluster_id, node, status) "
                    "VALUES ('d1', 'b1', 'c1', 'pve1', 'queued')")
    db.conn.commit()
    row = dict({'name': 'web', 'cores': 2, 'memory': 2048, 'cpu': '', 'nics': '[]', 'ip_mode': 'dhcp', 'ciuser': '',
                'sshkeys': '', 'nameserver': '', 'searchdomain': '', 'ciupgrade': 1, 'tags': '', 'disk_gb': 0,
                'template_id': 'debian-12', 'start': 1}, **(row or {}))
    bpmod.run_deploy('d1', 'c1', row, 'pve1', 'local-lvm', 150, 'web-01',
                     {'vmid': 9002, 'node': 'pve1', 'storage': 'local-lvm', 'shared': False}, None,
                     '', '', start, user, extra)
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


def _versioned(ver):
    m = _job_mgr()
    m.get_pve_version_tuple.return_value = ver
    return m


def test_an_ha_group_on_a_cluster_that_keeps_placement_in_rules_fails_the_job_before_the_clone(api, db):
    # MK Dec 2026 - add_vm_to_proxmox_ha drops the group there: the VM would be in HA, the log
    # would name the group, and the placement would be nobody's (#1220)
    m, row = _job(api, db, extra={'ha': {'group': 'prod', 'max_restart': 1, 'max_relocate': 1}}, mgr=_versioned((9, 2)))
    assert row['status'] == 'failed' and 'prod' in row['error'] and 'rules' in row['error'], row
    assert not m.clone_vm.called and not m.add_vm_to_proxmox_ha.called and not m.vm_action.called


@pytest.mark.parametrize('ver,group', [((9, 1), 'prod'), ((9, 2), ''), (None, 'prod')])
def test_an_ha_group_pve_still_takes_and_ha_without_a_group_go_through(api, db, ver, group):
    m, row = _job(api, db, extra={'ha': {'group': group, 'max_restart': 1, 'max_relocate': 1}}, mgr=_versioned(ver))
    assert row['status'] == 'completed', row['log']
    m.add_vm_to_proxmox_ha.assert_called_once_with(150, 'vm', group or None, 1, 1, 'started')


# --- pool and access --------------------------------------------------------------------

def _pool_puts(m):
    return [c for c in m._api_put.call_args_list if '/api2/json/pools' in str(c.args[0])]


def _pooled(seed, db, pool, user='root', **who):
    """The extra a route hands the job for a pool: the pool and what pool.assign is weighed
    against again (the deploying account's session)"""
    seed.user(user, **(who or {'role': 'admin'}))
    return {'pool': pool, 'grant': bpmod.grant_basis({}, {}, db.get_user(user))}


def test_the_vm_goes_into_the_pool_once_it_is_configured(api, seed, db):
    m = _job_mgr()
    m._api_put.return_value = _Resp()
    m, row = _job(api, db, extra=_pooled(seed, db, 'team'), mgr=m)
    assert row['status'] == 'completed', row['log']
    # not with the clone: a member of the pool could start the VM as the template left it
    assert 'pool' not in m.clone_vm.call_args.kwargs
    puts = _pool_puts(m)
    assert len(puts) == 1 and puts[0].args[0].endswith('/pools/team') and puts[0].kwargs['data'] == {'vms': '150'}
    names = [c[0] for c in m.mock_calls]
    assert names.index('_api_post') < names.index('_api_put'), names
    assert 'in pool team' in row['log']


def test_a_nested_pool_is_named_as_a_parameter(api, seed, db):
    m = _job_mgr()
    m._api_put.return_value = _Resp()
    m, row = _job(api, db, extra=_pooled(seed, db, 'dept/web'), mgr=m)
    puts = _pool_puts(m)
    assert puts[0].args[0].endswith('/api2/json/pools') and puts[0].kwargs['data'] == {'poolid': 'dept/web', 'vms': '150'}


def test_a_vm_whose_configuration_fails_goes_into_no_pool(api, seed, db):
    m = _job_mgr()
    m._api_post.return_value = _Resp(400, text='bad net0')
    m, row = _job(api, db, extra=_pooled(seed, db, 'team'), mgr=m)
    assert row['status'] == 'failed' and _pool_puts(m) == []


def test_a_pool_pve_refuses_fails_the_deploy_at_its_step(api, seed, db):
    m = _job_mgr()
    m._api_put.return_value = _Resp(403, text='Permission check failed')
    m, row = _job(api, db, extra=_pooled(seed, db, 'team'), mgr=m)
    assert row['status'] == 'failed' and row['step'] == 'access' and 'pool team' in row['error']
    assert not m.vm_action.called


def test_the_pool_membership_cache_is_dropped_after_the_vm_is_in_the_pool(api, seed, db, monkeypatch):
    import pegaprox.utils.rbac as rbac
    seen = []
    m = _job_mgr()
    m._api_put.side_effect = lambda *a, **kw: seen.append('put') or _Resp()
    monkeypatch.setattr(rbac, 'invalidate_pool_cache', lambda cid=None: seen.append(('drop', cid)))
    _job(api, db, extra=_pooled(seed, db, 'team'), mgr=m)
    assert seen == ['put', ('drop', 'c1')]


def test_an_account_that_lost_pool_assign_while_the_vm_was_built_puts_it_into_no_pool(api, seed, db):
    # MK Dec 2026 - the pool's grants would hand the VM to its members: asked again (#1220)
    extra = _pooled(seed, db, 'team', user='tim', permissions=['vm.create', 'pool.assign'])
    seed.user('tim', permissions=['vm.create'], denied=['pool.assign'])
    m = _job_mgr()
    m._api_put.return_value = _Resp()
    m, row = _job(api, db, extra=extra, mgr=m, user='tim')
    assert row['status'] == 'failed' and row['step'] == 'access' and 'pool.assign' in row['error'], row
    assert _pool_puts(m) == [] and not m.vm_action.called


def test_an_account_gone_while_the_vm_was_built_puts_it_into_no_pool(api, seed, db):
    extra = _pooled(seed, db, 'team', user='tim', permissions=['vm.create', 'pool.assign'])
    db.conn.execute("DELETE FROM users WHERE username = 'tim'")
    db.conn.commit()
    m = _job_mgr()
    m._api_put.return_value = _Resp()
    m, row = _job(api, db, extra=extra, mgr=m, user='tim')
    assert row['status'] == 'failed' and 'tim' in row['error'] and _pool_puts(m) == []


def _tim_pools(api, seed, db, change):
    """A deploy of tim, who may put a VM into a pool when he asks; `change` is what happens
    to his account while the VM is built"""
    extra = _pooled(seed, db, 'team', user='tim', permissions=['vm.create', 'pool.assign'])
    change()
    m = _job_mgr()
    m._api_put.return_value = _Resp()
    return _job(api, db, extra=extra, mgr=m, user='tim')


def test_an_account_that_still_may_put_the_vm_into_the_pool_does(api, seed, db):
    m, row = _tim_pools(api, seed, db, lambda: None)
    assert row['status'] == 'completed', row['log']
    assert len(_pool_puts(m)) == 1


def test_an_account_made_again_under_the_deployers_name_puts_the_vm_into_no_pool(api, seed, db):
    # MK Dec 2026 - the new tim holds pool.assign as well, but he did not ask for the deploy (#1220)
    def again():
        db.conn.execute("DELETE FROM users WHERE username = 'tim'")
        db.conn.commit()
        seed.user('tim', permissions=['vm.create', 'pool.assign'])
    m, row = _tim_pools(api, seed, db, again)
    assert row['status'] == 'failed' and row['step'] == 'access' and 'started the deploy' in row['error'], row
    assert _pool_puts(m) == [] and not m.vm_action.called


def test_an_account_disabled_while_the_vm_was_built_puts_it_into_no_pool(api, seed, db):
    m, row = _tim_pools(api, seed, db, lambda: seed.user('tim', enabled=False, permissions=['vm.create', 'pool.assign']))
    assert row['status'] == 'failed' and row['step'] == 'access' and 'disabled' in row['error'], row
    assert _pool_puts(m) == [] and not m.vm_action.called


def test_an_account_held_to_the_client_portal_while_the_vm_was_built_puts_it_into_no_pool(api, seed, db):
    # require_auth turns such an account away from every route but the portal's
    m, row = _tim_pools(api, seed, db,
                        lambda: seed.user('tim', portal_only=True, permissions=['vm.create', 'pool.assign']))
    assert row['status'] == 'failed' and row['step'] == 'access' and 'Client Portal' in row['error'], row
    assert _pool_puts(m) == [] and not m.vm_action.called


def _token_basis(db, *names, token_id=7):
    """The basis of a deploy root asked for with API token `token_id`"""
    return bpmod.grant_basis({n: db.get_user(n) for n in names},
                             {'api_token': True, 'role': 'admin', 'token_id': token_id}, db.get_user('root'))


@pytest.mark.parametrize('alive,done', [(True, True), (False, False), (None, False)])
def test_a_pool_asked_for_with_an_api_token_is_written_only_while_the_token_stands(api, seed, db, monkeypatch,
                                                                                    alive, done):
    # a token revoked or expired during the build acts no more; a token table that does not
    # answer is no yes either
    import pegaprox.utils.auth as auth
    seed.user('root', role='admin')
    asked = []
    monkeypatch.setattr(auth, 'api_token_alive', lambda tid: asked.append(tid) or alive)
    m = _job_mgr()
    m._api_put.return_value = _Resp()
    m, row = _job(api, db, extra={'pool': 'team', 'grant': _token_basis(db)}, mgr=m)
    assert asked == [7]
    if done:
        assert row['status'] == 'completed' and len(_pool_puts(m)) == 1, row['log']
    else:
        assert row['status'] == 'failed' and row['step'] == 'access' and 'revoked or expired' in row['error'], row
        assert _pool_puts(m) == [] and not m.vm_action.called


def test_an_account_confined_on_the_cluster_while_the_vm_was_built_puts_it_into_no_pool(api, seed, db):
    # the route refuses a caller with a VM ACL row on the cluster: the job asks it again
    m, row = _tim_pools(api, seed, db, lambda: seed.vm_acl('c1', 100, ['tim'], permissions=['vm.view']))
    assert row['status'] == 'failed' and row['step'] == 'access' and 'confined' in row['error'], row
    assert _pool_puts(m) == [] and not m.vm_action.called


def test_a_job_with_nothing_to_weigh_the_pool_against_puts_it_into_no_pool(api, seed, db):
    seed.user('root', role='admin')
    m = _job_mgr()
    m._api_put.return_value = _Resp()
    m, row = _job(api, db, extra={'pool': 'team'}, mgr=m)
    assert row['status'] == 'failed' and _pool_puts(m) == []


def test_the_route_hands_the_job_what_the_pool_is_weighed_against(api, seed, db, lab, no_thread):
    r = _deploy(lab.admin, lab.bid, start=False, pool='team')
    assert r.status_code == 202, r.get_json()
    extra = no_thread[0][13]
    assert extra['pool'] == 'team' and extra['grant']['session']['api_token'] is False
    # who deployed: the job asks whether it is still that account
    assert extra['grant']['by'] == db.get_user('root')['created_at'] != ''


def test_a_vm_without_a_pool_goes_into_none(api, db):
    m, row = _job(api, db)
    assert 'pool' not in m.clone_vm.call_args.kwargs and _pool_puts(m) == []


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


def _basis(db, *names, by='root'):
    """The grant basis the route hands the job of `by` for `names`"""
    users = {n: db.get_user(n) for n in names}
    return bpmod.grant_basis(users, {}, db.get_user(by))


def test_the_job_hands_the_vm_to_the_accounts_once_it_is_there(api, seed, db):
    seed.user('root', role='admin')
    seed.user('ann')
    access = {'users': ['ann'], 'permissions': ['vm.view', 'vm.console'], 'inherit_role': False}
    m, row = _job(api, db, extra={'access': access, 'cluster_name': 'lab', 'grant': _basis(db, 'ann')})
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
    other = r.get_json()
    assert r.status_code == 400 and other['field'] == 'access' and no_thread == []
    # and answers as for a name no tenant has: the deploy tells nobody which names another tenant uses
    r = _deploy(tim, lab.bid, access={'users': ['nobody-here'], 'permissions': ['vm.view']})
    assert (r.status_code, r.get_json()) == (400, dict(other, error=other['error'].replace('uma', 'nobody-here')))


def test_an_account_that_may_grant_nothing_learns_nothing_of_the_names(api, seed, lab, no_thread):
    seed.user('bob')
    ann = api.as_user(seed.user('ann', permissions=['vm.create']))
    for name in ('bob', 'nobody-here'):
        r = _deploy(ann, lab.bid, access={'users': [name], 'permissions': ['vm.view']})
        assert r.status_code == 403 and r.get_json()['required'] == 'admin.users', (name, r.get_json())
    assert no_thread == []


def test_the_route_hands_the_job_what_the_grant_is_weighed_against(api, seed, db, lab, tenants, no_thread):
    seed.user('tess', tenant_id='t_a')
    tim = api.as_user(seed.user('tim', tenant_id='t_a', permissions=['vm.create', 'admin.users']))
    r = _deploy(tim, lab.bid, access={'users': ['tess'], 'permissions': ['vm.view']})
    assert r.status_code == 202, r.get_json()
    grant = no_thread[0][13]['grant']
    assert grant['accounts'] == {'tess': db.get_user('tess')['created_at']} and grant['session']['api_token'] is False
    assert grant['by'] == db.get_user('tim')['created_at'] != ''


# --- the grant, weighed again when the job writes it -------------------------------------

def _granting_job(api, seed, db, tenants=False):
    seed.user('tess', tenant_id='t_a' if tenants else 'default')
    seed.user('tim', tenant_id='t_a' if tenants else 'default', permissions=['vm.create', 'admin.users'])
    access = {'users': ['tess'], 'permissions': ['vm.view'], 'inherit_role': False}
    return access, _basis(db, 'tess', by='tim')


def test_a_grant_still_allowed_when_the_job_writes_it_is_written(api, seed, db, tenants):
    access, basis = _granting_job(api, seed, db, tenants=True)
    _, row = _job(api, db, extra={'access': access, 'grant': basis}, user='tim')
    assert row['status'] == 'completed', row['log']
    assert json.loads(_acl(db)['users']) == ['tess']


def test_an_account_that_lost_admin_users_while_the_vm_was_built_grants_nothing(api, seed, db, tenants):
    access, basis = _granting_job(api, seed, db, tenants=True)
    seed.user('tim', tenant_id='t_a', permissions=['vm.create'])
    m, row = _job(api, db, extra={'access': access, 'grant': basis}, user='tim')
    assert row['status'] == 'failed' and row['step'] == 'access' and 'admin.users' in row['error']
    assert _acl(db) is None and not m.vm_action.called


def test_an_account_made_again_under_the_name_while_the_vm_was_built_gets_nothing(api, seed, db, tenants):
    access, basis = _granting_job(api, seed, db, tenants=True)
    db.conn.execute("DELETE FROM users WHERE username = 'tess'")
    db.conn.commit()
    seed.user('tess', tenant_id='t_a')
    _, row = _job(api, db, extra={'access': access, 'grant': basis}, user='tim')
    assert row['status'] == 'failed' and 'tess' in row['error'] and _acl(db) is None


def test_an_account_moved_to_another_tenant_while_the_vm_was_built_gets_nothing(api, seed, db, tenants):
    access, basis = _granting_job(api, seed, db, tenants=True)
    seed.user('tess', tenant_id='t_b')
    _, row = _job(api, db, extra={'access': access, 'grant': basis}, user='tim')
    assert row['status'] == 'failed' and 'tenant' in row['error'] and _acl(db) is None


def test_an_account_disabled_while_the_vm_was_built_grants_nothing(api, seed, db, tenants):
    access, basis = _granting_job(api, seed, db, tenants=True)
    seed.user('tim', tenant_id='t_a', enabled=False, permissions=['vm.create', 'admin.users'])
    m, row = _job(api, db, extra={'access': access, 'grant': basis}, user='tim')
    assert row['status'] == 'failed' and row['step'] == 'access' and 'disabled' in row['error'], row
    assert _acl(db) is None and not m.vm_action.called


def test_an_account_held_to_the_client_portal_while_the_vm_was_built_grants_nothing(api, seed, db, tenants):
    access, basis = _granting_job(api, seed, db, tenants=True)
    seed.user('tim', tenant_id='t_a', portal_only=True, permissions=['vm.create', 'admin.users'])
    m, row = _job(api, db, extra={'access': access, 'grant': basis}, user='tim')
    assert row['status'] == 'failed' and row['step'] == 'access' and 'Client Portal' in row['error'], row
    assert _acl(db) is None and not m.vm_action.called


def test_a_token_revoked_while_the_vm_was_built_grants_nothing(api, seed, db, lab, no_thread):
    # MK Dec 2026 - the route weighed the grant with the token; the job asks whether that token
    # still stands, as require_auth asks on every request (#1220)
    from pegaprox.utils.auth import create_api_token, revoke_api_token
    seed.user('ann')
    res = create_api_token('root', 'ci', role='admin')
    hdr = {'Authorization': f"Bearer {res['token']}"}
    body = {'cluster_id': 'c1', 'node': 'pve1', 'storage': 'local-lvm', 'name': 'web-01', 'vmid': 150, 'start': False,
            'access': {'users': ['ann'], 'permissions': ['vm.view']}}
    r = api.anon().post(f'/api/blueprints/{lab.bid}/deploy', json=body, headers=hdr)
    assert r.status_code == 202, r.get_json()
    extra = dict(no_thread[0][13])
    assert extra['grant']['session']['api_token'] is True and extra['grant']['session']['token_id'] == res['token_id']
    # the job's check of its sender stops it before the clone already
    # (test_a_deploy_job_asks_its_sender_again); without that the grant still asks
    extra.pop('sender')
    assert revoke_api_token(res['token_id'], 'root')
    m, row = _job(api, db, start=False, extra=extra)
    assert row['status'] == 'failed' and row['step'] == 'access' and 'revoked or expired' in row['error'], row
    assert _acl(db) is None


def test_a_token_that_still_stands_when_the_job_writes_the_grant_gets_it_written(api, seed, db, monkeypatch):
    import pegaprox.utils.auth as auth
    seed.user('root', role='admin')
    seed.user('ann')
    monkeypatch.setattr(auth, 'api_token_alive', lambda tid: tid == 7)
    access = {'users': ['ann'], 'permissions': ['vm.view'], 'inherit_role': False}
    _, row = _job(api, db, extra={'access': access, 'grant': _token_basis(db, 'ann')})
    assert row['status'] == 'completed', row['log']
    assert json.loads(_acl(db)['users']) == ['ann']
    # a session sign-in carries no token to ask about
    assert bpmod.grant_basis({}, {'role': 'admin', 'token_id': 9}, db.get_user('root'))['session']['token_id'] is None


def test_a_deployer_made_again_under_the_name_while_the_vm_was_built_grants_nothing(api, seed, db, tenants):
    access, basis = _granting_job(api, seed, db, tenants=True)
    db.conn.execute("DELETE FROM users WHERE username = 'tim'")
    db.conn.commit()
    seed.user('tim', tenant_id='t_a', permissions=['vm.create', 'admin.users'])
    _, row = _job(api, db, extra={'access': access, 'grant': basis}, user='tim')
    assert row['status'] == 'failed' and 'started the deploy' in row['error'] and _acl(db) is None, row


def test_a_job_with_nothing_to_weigh_the_grant_against_grants_nothing(api, seed, db):
    seed.user('root', role='admin')
    seed.user('ann')
    _, row = _job(api, db, extra={'access': {'users': ['ann'], 'permissions': ['vm.view'], 'inherit_role': False}})
    assert row['status'] == 'failed' and _acl(db) is None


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


# --- a setting the deploy empties ---------------------------------------------------------

def _config_post(m):
    return next(c.kwargs['data'] for c in m._api_post.call_args_list if str(c.args[0]).endswith('/config'))


def test_a_setting_the_deploy_emptied_is_removed_from_the_vm(api, db):
    # the template brings keys, tags and an address of its own; the deploy emptied the blueprint's
    m = _job_mgr()
    m.get_vm_config.return_value = {'success': True, 'config': {'raw': {
        'scsi0': 'local-lvm:vm-150-disk-0,size=3584M', 'sshkeys': 'ssh-ed25519%20AAAA', 'tags': 'tpl',
        'ipconfig0': 'ip=dhcp', 'ipconfig1': 'ip=10.0.0.9/24', 'net0': 'virtio,bridge=vmbr0', 'net1': 'virtio,bridge=vmbr1'}}}
    m, row = _job(api, db, mgr=m, row={'ip_mode': 'none', 'ciupgrade': 1},
                  extra={'changed': ['sshkeys', 'tags', 'nameserver', 'ip_mode', 'ciupgrade']})
    assert row['status'] == 'completed', row['log']
    cfg = _config_post(m)
    assert cfg['delete'].split(',') == ['sshkeys', 'nameserver', 'tags', 'ipconfig0', 'ipconfig1']
    # an upgrade switched on is written out: left out, the template's 0 would stay
    assert cfg['ciupgrade'] == 1 and 'removed as this deploy emptied them' in row['log']


def test_a_setting_the_blueprint_leaves_empty_keeps_the_templates(api, db):
    m, row = _job(api, db, row={'ip_mode': 'none'}, extra={'changed': ['memory']})
    cfg = _config_post(m)
    assert 'delete' not in cfg and 'ciupgrade' not in cfg


def test_the_deploy_hands_the_job_what_it_changed(lab, no_thread):
    assert _deploy(lab.admin, lab.bid, tags=[], ciupgrade=True).status_code == 202
    assert sorted(no_thread[0][13]['changed']) == ['ciupgrade', 'tags']


# --- the quota of a template there already, and the image a build takes --------------------

def test_the_quota_counts_the_disk_of_the_template_the_deploy_clones(api, admin, db, no_thread, monkeypatch):
    # the library's image says 8 GB; a template built from an image before an edit can have more
    m = api.set_manager('c1', _ha_cluster())
    m.get_vm_resources.return_value = [dict(_template(9002, 'pve1'), maxdisk=80 * 1073741824)]
    _built(db, 9002, 'pve1', 'local-lvm')
    bid = _create(admin, disk_gb=0).get_json()['blueprint']['id']
    seen = []
    import pegaprox.api.helpers as helpers
    monkeypatch.setattr(helpers, 'tenant_quota_gate', lambda caller, what, adds, **kw: seen.append(adds) or (None, None))
    assert _deploy(admin, bid).status_code == 202
    assert seen[0]['disk_gb'] == 80
    # a list that does not say keeps the image's own size
    m.get_vm_resources.return_value = [_template(9002, 'pve1')]
    assert _deploy(admin, bid, vmid=151).status_code == 202
    assert seen[1]['disk_gb'] == 8


def test_a_build_takes_the_image_as_the_deploy_read_it(api, admin, db, no_thread, monkeypatch):
    api.set_manager('c1', _ha_cluster())
    bid = _create(admin).get_json()['blueprint']['id']
    r = _deploy(admin, bid)
    assert r.status_code == 202 and r.get_json()['build_needed'] is True, r.get_json()
    build = no_thread[0][8]
    assert build['image']['id'] == 'debian-12' and build['image']['cores'] >= 1
    # and the job hands it on, rather than read the image again after an edit in between
    import pegaprox.api.templates_lib as tpl
    got = []

    def built(dep_id, cluster_id, node, template_id, storage, vmid, name, tpl=None):
        got.append(tpl)
        db.conn.execute("UPDATE cloud_init_deployments SET status = 'completed' WHERE id = ?", (dep_id,))
    monkeypatch.setattr(tpl, '_run_deploy', built)
    m = api.set_manager('c1', _job_mgr())
    snap = dict(build['image'], image_url='https://mirror.example.org/as-read.img')
    bpmod.run_deploy('d9', 'c1', dict(no_thread[0][2]), 'pve1', 'local-lvm', 150, 'web-01', None,
                     dict(build, image=snap), '', '', False, 'root', {})
    assert got == [snap]
