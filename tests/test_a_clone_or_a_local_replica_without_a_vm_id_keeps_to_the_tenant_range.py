"""A clone without newid takes a VM ID inside the caller's tenant range, and a replication job
inside one cluster needs a target_vmid there.

Both checked the range only for an ID the body named. Without one the clone took Proxmox VE's
next ID and the local replication job asked /cluster/nextid at each run, wherever the
tenant's range was. Now a clone for a tenant with a range gets the lowest ID of it that no
guest has and Proxmox VE takes, the pick of nextid and of a create without an ID. A full range
is a 409, guests that cannot be read a 503, a tenant table that cannot be read a 403, all with
code TENANT_VMID_RANGE and the field of the ID. XCP-ng picks its own ID, so its clone keeps
the next ID as before. A local job is not given a picked ID: nothing would hold it for the
job, a second job or a create would take it and the job would fail at every run. A tenant
with a range names the target ID (400 without one). Without a range, and for an admin,
nothing changes.

A pinned job removes the replica of its last run before it clones into the ID again. That
replica carries the source's name since its identity is restored (#646): the job's own tag is
enough now, where only the old repl-<vmid>-<node> name was.

MK Dec 2026
"""
import types

import pytest

import pegaprox.api.vms as vms
import pegaprox.utils.rbac as rbac
from pegaprox.core import target_vmid
from test_confined_guest_placement import CID, _clone, _clone_manager, _manager

RANGE = {'vmid_range_start': 1000, 'vmid_range_end': 1009}


@pytest.fixture(autouse=True)
def _fresh():
    target_vmid.reset_for_tests()
    yield
    target_vmid.reset_for_tests()


def _answer(status, errors=None):
    return types.SimpleNamespace(status_code=status, text='', reason='',
                                 json=lambda: {'data': None, 'errors': errors or {}})


def _guests(m, rows, pve_taken=()):
    """The guests the cluster lists (None: the list cannot be read) and the IDs Proxmox VE
    refuses as used before"""
    m.get_vm_resources = lambda max_age=0: None if rows is None else [
        {'vmid': v, 'node': 'pve1', 'type': 'qemu'} for v in rows]
    real = m._api_get

    def get(url, *a, **kw):
        if '/cluster/nextid?vmid=' in url:
            vmid = int(url.rsplit('=', 1)[1])
            return _answer(400, {'vmid': f'VM {vmid} already exists'}) if vmid in pve_taken else _answer(200)
        return real(url, *a, **kw)
    m._api_get = get
    return m


def _ranged(seed, **more):
    seed.db.save_tenant('ranged', dict({'name': 'ranged', 'clusters': [CID, 'cluster_2']}, **RANGE, **more))
    rbac.invalidate_tenants_cache()


# --- clone ----------------------------------------------------------------------------------------

@pytest.mark.parametrize('body', [{}, {'newid': None}, {'newid': ''}, {'newid': 0}], ids=repr)
def test_a_clone_without_newid_takes_the_lowest_free_id_of_the_range(api, seed, body):
    _ranged(seed)
    u = api.as_user(seed.user('ranged_op', role='user', tenant_id='ranged'))
    m = _guests(_clone_manager(api), [100, 1000, 1001], pve_taken={1002})
    r = _clone(u, **body)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.clone_vm.call_args[1]['newid'] == 1003
    m.get_next_vmid.assert_not_called()


@pytest.mark.parametrize('rows, status', [(list(range(1000, 1010)), 409), (None, 503)], ids=['full', 'unread'])
def test_a_clone_without_a_pick_is_refused(api, seed, rows, status):
    _ranged(seed)
    u = api.as_user(seed.user('ranged_op', role='user', tenant_id='ranged'))
    m = _guests(_clone_manager(api), rows)
    r = _clone(u)
    assert r.status_code == status, r.get_data(as_text=True)
    got = r.get_json()
    assert got['code'] == 'TENANT_VMID_RANGE' and got['field'] == 'newid' and got['range'] == [1000, 1009]
    assert '1000-1009' in got['error']
    m.clone_vm.assert_not_called()
    m.get_next_vmid.assert_not_called()


def test_a_clone_refused_after_its_pick_gives_the_id_back(api, seed, monkeypatch):
    """MK Dec 2026 - the quota refused the clone after the range pick held 1003 for two
    minutes: a tenant with one free ID saw a full range in that time."""
    from flask import jsonify
    _ranged(seed)
    u = api.as_user(seed.user('ranged_op', role='user', tenant_id='ranged'))
    m = _guests(_clone_manager(api), [100, 1000, 1001], pve_taken={1002})
    monkeypatch.setattr(vms, 'tenant_quota_gate', lambda *a, **kw: ((jsonify({'error': 'quota'}), 403), None))
    r = _clone(u)
    assert r.status_code == 403, r.get_data(as_text=True)
    m.clone_vm.assert_not_called()
    assert target_vmid.claimed(CID) == set()


def test_a_clone_proxmox_ve_refused_gives_the_id_back_and_an_accepted_one_keeps_it(api, seed):
    _ranged(seed)
    u = api.as_user(seed.user('ranged_op', role='user', tenant_id='ranged'))
    m = _guests(_clone_manager(api), [100, 1000, 1001], pve_taken={1002})
    real = m.clone_vm.return_value
    m.clone_vm.return_value = {'success': False, 'error': 'storage full'}
    assert _clone(u).status_code >= 400
    assert target_vmid.claimed(CID) == set()
    m.clone_vm.return_value = real
    assert _clone(u).status_code == 200
    assert target_vmid.claimed(CID) == {1003}


def test_a_clone_refuses_when_the_tenant_table_cannot_be_read(api, seed, monkeypatch):
    _ranged(seed)
    u = api.as_user(seed.user('ranged_op', role='user', tenant_id='ranged'))
    m = _guests(_clone_manager(api), [100])

    def unread(tenant_id):
        raise rbac.TenantRangeUnknown('db gone')
    monkeypatch.setattr(rbac, 'tenant_vmid_range', unread)
    r = _clone(u)
    assert r.status_code == 403 and r.get_json()['code'] == 'TENANT_VMID_RANGE', r.get_data(as_text=True)
    m.clone_vm.assert_not_called()


def test_without_a_range_and_for_an_admin_the_clone_takes_the_next_id_as_before(api, seed):
    _ranged(seed)
    seed.tenant('ops', [CID])
    plain = api.as_user(seed.user('op', role='user', tenant_id='ops'))
    admin = api.as_user(seed.user('root', role='admin'))
    m = _guests(_clone_manager(api), [100])
    for who in (plain, admin):
        r = _clone(who)
        assert r.status_code == 200, r.get_data(as_text=True)
        assert m.clone_vm.call_args[1]['newid'] == 777
    assert m.get_next_vmid.call_count == 2


def test_an_xcpng_clone_without_newid_keeps_the_next_id_its_hold_names(api, seed):
    _ranged(seed)
    u = api.as_user(seed.user('ranged_op', role='user', tenant_id='ranged'))
    m = _guests(_clone_manager(api), [100, 1000])
    m.cluster_type = 'xcpng'
    r = _clone(u)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.get_next_vmid.called
    assert m.clone_vm.call_args[1]['newid'] == 777


# --- a replication job inside one cluster ---------------------------------------------------------

LOCAL = {'source_cluster': CID, 'target_cluster': CID, 'vmid': 100, 'target_node': 'pve2'}


def _target_vmid(seed, job_id):
    row = seed.db.conn.execute('SELECT target_vmid FROM cross_cluster_replications WHERE id = ?',
                               (job_id,)).fetchone()
    return row[0]


def _jobs(seed):
    return seed.db.conn.execute('SELECT COUNT(*) FROM cross_cluster_replications').fetchone()[0]


def _repl_op(api, seed, tenant='ranged'):
    # vm.delete: a local job with a target ID replaces the guest on it at each run
    return api.as_user(seed.user('repl_op', role='user', tenant_id=tenant,
                                 permissions=['cluster.config', 'vm.delete']))


@pytest.mark.parametrize('extra', [{}, {'target_vmid': None}, {'target_vmid': ''}, {'target_vmid': 0}], ids=repr)
def test_a_local_job_of_a_ranged_tenant_without_target_vmid_is_refused(api, seed, extra):
    _ranged(seed)
    _guests(_manager(api, CID), [100, 1000])
    r = _repl_op(api, seed).post('/api/cross-cluster-replications', json=dict(LOCAL, **extra))
    assert r.status_code == 400, r.get_data(as_text=True)
    got = r.get_json()
    assert got['code'] == 'TENANT_VMID_RANGE' and got['field'] == 'target_vmid' and got['range'] == [1000, 1009]
    assert '1000-1009' in got['error']
    assert _jobs(seed) == 0


def test_two_local_jobs_of_a_ranged_tenant_each_keep_the_id_they_name(api, seed):
    _ranged(seed)
    _guests(_manager(api, CID), [100])
    c = _repl_op(api, seed)
    ids = []
    for tgt in (1003, 1004):
        r = c.post('/api/cross-cluster-replications', json=dict(LOCAL, target_vmid=tgt))
        assert r.status_code == 200, r.get_data(as_text=True)
        ids.append(_target_vmid(seed, r.get_json()['id']))
    assert ids == [1003, 1004]


def test_a_local_job_refuses_when_the_tenant_table_cannot_be_read(api, seed, monkeypatch):
    _ranged(seed)
    _guests(_manager(api, CID), [100])
    c = _repl_op(api, seed)

    def unread(tenant_id):
        raise rbac.TenantRangeUnknown('db gone')
    monkeypatch.setattr(rbac, 'tenant_vmid_range', unread)
    r = c.post('/api/cross-cluster-replications', json=LOCAL)
    assert r.status_code == 403 and r.get_json()['code'] == 'TENANT_VMID_RANGE', r.get_data(as_text=True)
    assert _jobs(seed) == 0


def test_without_a_range_and_for_an_admin_a_local_job_picks_at_each_run_as_before(api, seed):
    _ranged(seed)
    seed.tenant('ops', [CID])
    _guests(_manager(api, CID), [100])
    admin = api.as_user(seed.user('root', role='admin'))
    for who in (_repl_op(api, seed, tenant='ops'), admin):
        r = who.post('/api/cross-cluster-replications', json=LOCAL)
        assert r.status_code == 200, r.get_data(as_text=True)
        assert _target_vmid(seed, r.get_json()['id']) is None


def test_a_job_given_an_id_or_going_to_another_cluster_is_judged_as_before(api, seed):
    _ranged(seed)
    _guests(_manager(api, CID), [100])
    _guests(_manager(api, 'cluster_2'), [])
    c = _repl_op(api, seed)
    r = c.post('/api/cross-cluster-replications', json=dict(LOCAL, target_vmid=1005))
    assert r.status_code == 200 and _target_vmid(seed, r.get_json()['id']) == 1005
    r = c.post('/api/cross-cluster-replications', json=dict(LOCAL, target_vmid=555))
    assert r.status_code == 403 and '1000-1009' in r.get_json()['error']
    # the replica keeps the source's VMID on another cluster, and 100 is outside the range
    r = c.post('/api/cross-cluster-replications', json=dict(LOCAL, target_cluster='cluster_2'))
    assert r.status_code == 403 and '1000-1009' in r.get_json()['error']


# --- the next run of a pinned job -----------------------------------------------------------------

class _R:
    def __init__(self, status, data=None):
        self.status_code, self._data, self.text = status, data, ''

    def json(self):
        return {'data': self._data}


class _Cluster:
    """One cluster with guest 1002 on n2: the replica of the last run, named `name`, with `tags`"""

    def __init__(self, name, tags=''):
        self.host, self.api_port = 'pve.example', 8006
        self.config = type('C', (), {'name': 'main'})()
        self.name, self.tags, self.deletes = name, tags, []

    def _api_get(self, url, **kw):
        path = url.split('/api2/json', 1)[1]
        if path == '/nodes':
            return _R(200, [{'node': 'n1'}, {'node': 'n2'}])
        if path == '/nodes/n2/qemu/1002/status/current':
            return _R(200, {'name': self.name, 'status': 'stopped'})
        if path == '/nodes/n2/qemu/1002/config':
            return _R(200, {'name': self.name, 'tags': self.tags})
        if path == '/cluster/options':
            return _R(200, {})
        return _R(500)

    def _api_post(self, url, data=None, **kw):
        return _R(200, 'UPID:post')

    def _api_delete(self, url, params=None, **kw):
        self.deletes.append(url.split('/api2/json', 1)[1])
        return _R(200, 'UPID:delete')


@pytest.mark.parametrize('name, tags, freed', [
    ('web', 'pegaprox-replica;xcrepl-job-j1', True),          # the source's name, this job's tag
    ('repl-100-n2', '', True),                                # a replica of an older build
    ('web', 'pegaprox-replica;xcrepl-job-j2', False),         # another job's replica
    ('web', 'prod', False),                                   # a guest of its own
], ids=['this job', 'old name', 'other job', 'foreign'])
def test_a_pinned_run_replaces_only_its_own_replica(monkeypatch, name, tags, freed):
    monkeypatch.setattr(vms, '_wait_for_task', lambda *a, **k: (True, 'OK'))
    mgr = _Cluster(name, tags)
    # the job cloned its last replica to 1002 (test_a_pinned_local_replica_is_the_one_the_job_cloned)
    ok, why = vms._free_local_target_vmid(mgr, 1002, 100, 'qemu', 'n2', 'j1', 1002)
    assert ok is freed, why
    assert mgr.deletes == (['/nodes/n2/qemu/1002'] if freed else [])
    if not freed:
        assert 'is not a replica of VM 100' in why
