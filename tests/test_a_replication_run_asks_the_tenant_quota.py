"""Every run of a replication job asks the tenant quota, for the guest as large as it is then.

Only the request that made the job asked, for the guest as it was that day and measured on
the source_node the request named, which nothing else uses. The runs that followed, by
schedule or by hand, copied the guest at whatever size it had reached: a tenant made the job
while the guest was small, grew the guest inside its quota and had the next run put a
replica of the grown size beside it, past a blocking quota a clone of that guest was refused
by. A replica renamed between runs was one guest more each run, and a made-up source_node
had the create count the boot disk alone. Now each run asks, for whoever it acts for, with
the job's own replica that the run replaces credited, and the create measures the guest
where the cluster lists it.
"""
import threading
import types

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.api import vms

CL, CL2 = 'cluster_1', 'cluster_2'
GB = 1024 ** 3


def _ok(data=None):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


def _tenant(db, clusters, **quota):
    db.save_tenant('acme', dict({'id': 'acme', 'name': 'Acme', 'clusters': clusters, 'quota_enforcement': 'block',
                                 'quota_max_vms': 10, 'quota_max_cores': 100, 'quota_max_memory_gb': 100,
                                 'quota_max_disk_gb': 30}, **quota))
    rbac.invalidate_tenants_cache()


@pytest.fixture
def lab(api, seed):
    """Tenant acme with a 30 GB disk quota; guest 100 and 101, the replica job J1 made of it, at 10 GB each"""
    rbac._quota_holds.clear()
    seed.tenant('default', [])
    _tenant(seed.db, [CL])
    disks = {100: 10, 101: 10}
    m = api.make_fake_manager(CL)
    m.is_connected = True
    m.config.name = CL
    m.host, m.api_port = '10.0.0.1', 8006
    m.get_vm_resources = lambda max_age=0: [
        {'vmid': v, 'node': 'pve1', 'type': 'qemu', 'name': 'db', 'status': 'stopped', 'maxcpu': 1,
         'maxmem': GB, 'maxdisk': disks[v] * GB} for v in disks]
    m.get_vm_config.side_effect = lambda node, vmid, kind='qemu': {'success': True, 'config': {'raw': {
        'cores': '1', 'memory': '1024', 'scsi0': f'local-lvm:vm-{vmid}-disk-0,size={disks[int(vmid)]}G'}}}

    def _get(url, **kw):
        if 'cluster/resources' in url:
            return _ok(m.get_vm_resources())
        if url.endswith('/config'):
            return _ok({'name': 'db', 'tags': 'xcrepl-job-J1' if url.endswith('/101/config') else '',
                        'scsi0': f'ceph:vm-100-disk-0,size={disks[100]}G'})
        if url.endswith('/storage'):
            return _ok([{'storage': 'ceph', 'type': 'rbd'}])
        if url.endswith('/cluster/nextid'):
            return _ok('102')
        return _ok(None)
    m._api_get.side_effect = _get
    api.set_manager(CL, m)
    tina = seed.user('tina', role='admin', tenant_id='acme')
    job = {'id': 'J1', 'vmid': 100, 'vm_type': 'qemu', 'source_cluster': CL, 'target_cluster': CL,
           'target_node': 'pve1', 'created_by': 'tina'}
    yield types.SimpleNamespace(m=m, disks=disks, job=job, tina=tina, root=seed.user('root', role='admin'))
    rbac._quota_holds.clear()


def _pending():
    return rbac.check_tenant_quota('acme', add_vms=0).get('pending') or {}


# ---- the question ---------------------------------------------------------------------------

def test_a_replica_that_fits_is_held_until_the_run_went_through(lab, db):
    assert vms._replica_quota_refusal(lab.job, lab.m, 'pve1') == ('', None)
    assert _pending()['disk_gb'] == 10 and _pending()['vms'] == 1
    # a second question does not find the job's own hold in the way of its replica
    assert vms._replica_quota_refusal(lab.job, lab.m, 'pve1')[0] == ''
    assert _pending()['disk_gb'] == 10
    vms._update_repl_status(db, 'J1', 'ok')
    assert not _pending()


def test_a_guest_that_outgrew_the_quota_is_not_replicated(lab):
    lab.disks[100] = 25
    why, _ = vms._replica_quota_refusal(lab.job, lab.m, 'pve1')
    assert 'quota exceeded (disk)' in why
    # in the place of its replica it does not fit either: 25 + 10 + (25 - 10) of 30
    why, _ = vms._replica_quota_refusal(lab.job, lab.m, 'pve1', [101])
    assert why.startswith('Replica not made: Tenant quota exceeded (disk)')
    assert not _pending()


def test_the_replica_a_run_replaces_gives_back_what_the_quota_counts_for_it(lab):
    lab.disks[100] = 15
    assert vms._replica_quota_refusal(lab.job, lab.m, 'pve1')[0]            # 15 + 10 + 15 of 30
    why, gone = vms._replica_quota_refusal(lab.job, lab.m, 'pve1', lambda: [101])
    assert why == '' and gone                                              # 15 + 10 + (15 - 10)
    assert _pending() == {'vms': 0, 'cores': 0, 'memory_gb': 0.0, 'disk_gb': 5.0}
    # once the old replica left ahead of the new one, the job holds the whole new one
    lab.disks.pop(101)
    gone()
    assert _pending()['disk_gb'] == 15 and _pending()['vms'] == 1


def test_with_room_beside_the_old_replica_the_old_one_is_not_looked_up(lab):
    asked = []
    why, gone = vms._replica_quota_refusal(lab.job, lab.m, 'pve1', lambda: asked.append(1) or [101])
    assert (why, gone) == ('', None)                                       # 10 + 10 + 10 of 30
    assert not asked


def test_only_a_guest_the_quota_counted_gives_anything_back(lab):
    lab.disks[100] = 15
    why, gone = vms._replica_quota_refusal(lab.job, lab.m, 'pve1', [999])
    assert 'quota exceeded (disk)' in why and gone is None


def test_a_replica_no_run_finds_again_is_one_guest_more(lab, db):
    _tenant(db, [CL], quota_max_vms=2)
    # a renamed replica is none the run replaces: the run would add a third guest
    assert 'quota exceeded (vms)' in vms._replica_quota_refusal(lab.job, lab.m, 'pve1', [])[0]
    assert vms._replica_quota_refusal(lab.job, lab.m, 'pve1', [101])[0] == ''


def test_a_quota_that_only_warns_lets_the_run_through_and_says_so(lab, db):
    _tenant(db, [CL], quota_enforcement='warn')
    lab.disks[100] = 25
    assert vms._replica_quota_refusal(lab.job, lab.m, 'pve1', [101])[0] == ''
    warned = [dict(r)['details'] for r in db.query(
        "SELECT details FROM audit_log WHERE action = 'tenant.quota_warning'")]
    assert len(warned) == 1 and 'job J1' in warned[0]


def test_a_run_by_hand_is_asked_for_its_caller(lab):
    lab.disks[100] = 25
    assert vms._replica_quota_refusal(dict(lab.job, run_by=lab.tina), lab.m, 'pve1')[0]
    # the tenant of an administrator carries no quota, as for a clone they make
    assert vms._replica_quota_refusal(dict(lab.job, run_by=lab.root), lab.m, 'pve1') == ('', None)
    # a job of no account leaves no tenant to ask
    assert vms._replica_quota_refusal(dict(lab.job, created_by=''), lab.m, 'pve1') == ('', None)


def test_the_run_route_hands_its_caller_to_the_run(lab, api, db, monkeypatch):
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, enabled, "
               "schedule, last_run, created_by, created_at) VALUES ('J1', ?, ?, 100, 1, '0 */6 * * *', '', "
               "'root', '2026-11-01')", (CL, CL))
    ran, jobs = threading.Event(), []
    monkeypatch.setattr(vms, '_execute_local_replication', lambda job: (jobs.append(job), ran.set()))
    r = api.as_user(lab.tina).post('/api/cross-cluster-replications/J1/run', json={})
    assert r.status_code == 200, r.get_json()
    assert ran.wait(10)
    assert jobs[0]['created_by'] == 'root' and jobs[0]['run_by']['username'] == 'tina'
    assert rbac.quota_tenant(jobs[0]['run_by']) == 'acme'


# ---- a local run ----------------------------------------------------------------------------

def _run_local(lab, monkeypatch):
    """One run of J1 on the fake cluster: (the status lines written for the job, the writes the cluster got)"""
    said, calls = [], []
    monkeypatch.setattr(vms, '_update_repl_status', lambda db, job_id, status, error='': said.append((status, error)))
    monkeypatch.setattr(vms, '_wait_for_task', lambda *a, **k: (True, 'OK'))
    monkeypatch.setattr(vms, '_cleanup_snapshot', lambda *a, **k: None)
    monkeypatch.setattr(vms, '_tag_as_replica', lambda *a, **k: (True, ''))
    lab.m._api_post.side_effect = lambda url, **kw: calls.append('post ' + url.rsplit('/', 1)[1]) or _ok('UPID:p')
    lab.m._api_delete.side_effect = lambda url, **kw: calls.append('delete ' + url.rsplit('/', 1)[1]) or _ok('UPID:d')
    vms._execute_local_replication(lab.job)
    return said, calls


def test_a_local_run_of_a_guest_grown_past_the_quota_makes_nothing_and_keeps_the_replica(lab, monkeypatch):
    lab.disks[100] = 25
    said, calls = _run_local(lab, monkeypatch)
    assert len(said) == 1 and said[0][0] == 'error' and 'quota exceeded (disk)' in said[0][1]
    assert calls == []


def test_a_local_run_of_an_unchanged_guest_near_the_quota_still_replicates(lab, monkeypatch):
    # 15 + 10 + 15 does not fit 30, in the place of the old replica it does: it runs as it always
    # did, the old replica removed once the new one is there
    lab.disks[100] = 15
    said, calls = _run_local(lab, monkeypatch)
    assert said == [('ok', '')]
    assert calls[:2] == ['post snapshot', 'post clone'] and calls[-1] == 'delete 101', calls


def test_a_local_run_after_the_replica_was_renamed_adds_no_guest_past_the_quota(lab, db, monkeypatch):
    _tenant(db, [CL], quota_max_vms=2)
    real = lab.m._api_get.side_effect
    # renamed: neither the source's name nor the legacy one, the run does not find it again
    lab.m.get_vm_resources = (lambda rows: lambda max_age=0: [dict(r, name='kept') if r['vmid'] == 101 else r
                                                               for r in rows(0)])(lab.m.get_vm_resources)
    lab.m._api_get.side_effect = lambda url, **kw: _ok(lab.m.get_vm_resources()) if 'cluster/resources' in url \
        else real(url, **kw)
    said, calls = _run_local(lab, monkeypatch)
    assert len(said) == 1 and 'quota exceeded (vms)' in said[0][1], said
    assert calls == []


# ---- a run across clusters ------------------------------------------------------------------

def _own(incremental):
    """Wraps the delta path and records the jobs it claimed for itself"""
    _own.took = []

    def run(job):
        took = incremental(job)
        if took:
            _own.took.append(job['id'])
        return took
    return run


def _run_across(lab, api, seed, monkeypatch, replica_gb, mode='full'):
    """One run of a job that copies guest 100 to CL2, which has its replica 100 at replica_gb GB.
    Both clusters are the tenant's. (the status lines written for the job, the writes the source got)"""
    _tenant(seed.db, [CL, CL2])
    lab.disks.pop(101)
    far = api.make_fake_manager(CL2)
    far.is_connected = True
    far.config.name = CL2
    far.host, far.api_port = '10.0.0.2', 8006
    rows = [{'vmid': 100, 'node': 'far1', 'type': 'qemu', 'name': 'db', 'status': 'stopped', 'maxcpu': 1,
             'maxmem': GB, 'maxdisk': replica_gb * GB}]
    far.get_vm_resources = lambda max_age=0: rows
    far.get_vm_config.return_value = {'success': True, 'config': {'raw': {
        'cores': '1', 'memory': '1024', 'scsi0': f'far:vm-100-disk-0,size={replica_gb}G'}}}
    far._api_get.side_effect = lambda url, **kw: _ok(rows if 'cluster/resources' in url else
                                                     {'tags': 'xcrepl-job-J1'} if url.endswith('/config') else
                                                     [{'storage': 'ceph', 'type': 'rbd'}] if url.endswith('/storage')
                                                     else None)
    api.set_manager(CL2, far)
    said, calls = [], []
    monkeypatch.setattr(vms, '_update_repl_status', lambda db, job_id, status, error='': said.append((status, error)))
    monkeypatch.setattr(vms.migration_tunnel, 'refusal', lambda *a, **k: None)
    monkeypatch.setattr(vms, '_replace_refusal', lambda *a, **k: None)

    class _Stop(Exception):
        pass

    def post(url, **kw):
        calls.append('post ' + url.rsplit('/', 1)[1])
        raise _Stop()           # far enough: the run reached its first write
    lab.m._api_post.side_effect = post
    monkeypatch.setattr(vms, '_cleanup_clone_and_snap', lambda *a, **k: None)
    # the delta path opens SSH to a node on each side ahead of the quota question
    monkeypatch.setattr(vms, '_xcincr_node_ip', lambda mgr, node: '10.0.0.9')
    monkeypatch.setattr(vms, '_xcincr_ssh', lambda *a, **k: types.SimpleNamespace(close=lambda: None))
    monkeypatch.setattr(vms, '_execute_replication_incremental', _own(vms._execute_replication_incremental))
    vms._execute_replication(dict(lab.job, target_cluster=CL2, target_node='far1', target_storage='ceph',
                                  mode=mode))
    assert (mode == 'incremental') == bool(_own.took)
    return said, calls


BOTH_WAYS = pytest.mark.parametrize('mode', ['full', 'incremental'])


@BOTH_WAYS
def test_a_run_across_clusters_past_the_quota_writes_nothing(lab, api, seed, monkeypatch, mode):
    lab.disks[100] = 25                         # 25 + 10 + (25 - 10) of 30
    said, calls = _run_across(lab, api, seed, monkeypatch, replica_gb=10, mode=mode)
    assert len(said) == 1 and said[0][0] == 'error' and 'quota exceeded (disk)' in said[0][1]
    assert calls == []


@BOTH_WAYS
def test_a_run_across_clusters_goes_on_in_the_place_of_its_replica(lab, api, seed, monkeypatch, mode):
    lab.disks[100] = 15                         # 15 + 15 + (15 - 15) of 30
    said, calls = _run_across(lab, api, seed, monkeypatch, replica_gb=15, mode=mode)
    assert calls == ['post snapshot']
    assert all('quota' not in error for _status, error in said)


# ---- the create -----------------------------------------------------------------------------

def test_a_create_measures_the_guest_where_the_cluster_lists_it(api, seed):
    from test_trustfix_attack_quota import _mgr, _real_get_vm_config, _tina
    u = _tina(seed)
    _tenant(seed.db, [CL, CL2], quota_max_disk_gb=400)
    # a 10 GB boot disk (the row's maxdisk) and a 500 GB data disk, read from the node it is on
    m = _mgr(api, raw={'cores': 2, 'sockets': 1, 'memory': '2048', 'digest': 'x',
                       'scsi0': 'local-lvm:vm-100-disk-0,size=10G', 'scsi1': 'local-lvm:vm-100-disk-1,size=500G'})
    real = m.get_vm_config.side_effect
    m.get_vm_config.side_effect = lambda node, vmid, vm_type: (real(node, vmid, vm_type) if node == 'pve1'
                                                               else {'success': False, 'error': 'no such node'})
    _mgr(api, CL2, rows=[])
    body = {'source_cluster': CL, 'target_cluster': CL2, 'vmid': 100}
    for node in ('pve1', '', 'nowhere'):
        r = api.as_user(u).post('/api/cross-cluster-replications', json=dict(body, source_node=node))
        assert r.status_code == 403 and 'quota' in r.get_json()['error'].lower(), (node, r.get_data(as_text=True))
