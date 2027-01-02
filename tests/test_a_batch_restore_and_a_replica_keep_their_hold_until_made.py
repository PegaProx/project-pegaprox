"""A batch restore and a replication job hold the quota of their guests until they make them.

Both are let through by the tenant quota in the request and make their guests later: the
rows of a batch restore one after another, maybe hours apart, and a replication job makes
its replica at its first run, maybe days later. The hold kept on what they add named every
target VMID at once, and a hold goes for good once the cluster lists each VMID it names
(rbac._pending_usage), whatever guest sits there. A guest put on a later row's number, or
on the replica's, ended that share of the hold; gone again, it left the row or the replica
to be made past a blocking quota.

The batch's hold names a row's VMID once a node took its restore, and counts the rows not
started in full. The replication hold names none: it goes with the job's first run that went
through, the job's delete or its time.

NS Jan 2027
"""
import pytest

import pegaprox.utils.rbac as rbac
from test_batch_restore import _Pve, _start, _vol, _wait, fast  # noqa: F401 (fast is a fixture)
from test_tenant_quota_beyond_create import CL, CL2, ROWS, _mgr, _tenant, _users

TID = 'ranged'


def _check(tid=TID):
    """A check as the next create of the tenant makes it: under its lock, so a hold that is
    done is dropped."""
    with rbac.quota_tenant_lock(tid):
        return rbac.check_tenant_quota(tid, add_vms=0)


# --- the hold itself ------------------------------------------------------------------------

def test_a_hold_that_names_some_of_its_guests_counts_the_rest_in_full():
    tok = rbac.quota_hold('t', 'c', {'vms': 2, 'cores': 4}, vmids=())
    try:
        rbac.quota_hold_update(tok, vmids=[500], of=2)
        assert rbac._pending_usage('t', {'c': {}}, retire=False)['vms'] == 2
        assert rbac._pending_usage('t', {'c': {500: {}}}, retire=False)['vms'] == 1
        rbac.quota_hold_update(tok, vmids=[500, 501], of=2)
        assert rbac._pending_usage('t', {'c': {500: {}}}, retire=False)['vms'] == 1
        assert rbac._pending_usage('t', {'c': {500: {}, 501: {}}})['vms'] == 0
        assert tok not in rbac._quota_holds
    finally:
        rbac.quota_release(tok)


def test_a_hold_that_names_all_its_guests_is_as_before():
    tok = rbac.quota_hold('t', 'c', {'vms': 2}, vmids=(600, 601))
    try:
        assert rbac._pending_usage('t', {'c': {600: {}}}, retire=False)['vms'] == 1
        assert rbac._pending_usage('t', {'c': {600: {}, 601: {}}})['vms'] == 0
    finally:
        rbac.quota_release(tok)


# --- batch restore --------------------------------------------------------------------------

def test_a_guest_on_a_later_rows_vmid_does_not_end_the_batchs_hold(api, seed):
    """Four guests on the cluster, a quota of six: a batch of two fits. While the first row
    restores, a guest shows on the second row's number and goes again. The second row is
    still held, the tenant stays at six and its next create is refused."""
    guests = [{'vmid': 100, 'node': 'pve1', 'type': 'qemu'}, {'vmid': 101, 'node': 'pve2', 'type': 'qemu'},
              {'vmid': 200, 'node': 'pve1', 'type': 'lxc'}, {'vmid': 1000, 'node': 'pve1', 'type': 'qemu'}]
    pve = _Pve(api, guests=guests)
    seed.db.save_tenant(TID, {'name': TID, 'clusters': ['cluster_1'], 'vmid_range_start': 1500,
                              'vmid_range_end': 1999, 'quota_enforcement': 'block', 'quota_max_vms': 6,
                              'quota_max_cores': 0, 'quota_max_memory_gb': 0, 'quota_max_disk_gb': 0})
    rbac.invalidate_tenants_cache()
    ops = api.as_user(seed.user('ranged_op', role='user', tenant_id=TID))
    run = _start(ops, [_vol(100), _vol(101)], first_vmid=1500)
    assert [x['target_vmid'] for x in run['rows']] == [1500, 1501]
    _wait(lambda: pve.running() == [1500], what='the first restore')
    guests.append({'vmid': 1500, 'node': 'pve1', 'type': 'qemu'})
    # a guest on 1501, the second row's, before that row started: not the batch's
    guests.append({'vmid': 1501, 'node': 'pve1', 'type': 'qemu'})
    assert _check()['usage']['vms'] == 7, "a guest on a later row's number ended the batch's hold"
    guests.pop()
    q = _check()
    assert q['usage']['vms'] == 6, "the second row of the batch was no longer held"
    assert q['pending']['vms'] == 1
    # the hold names the row a node took, the other counts in full
    assert [h['vmids'] for h in rbac._quota_holds.values()] == [{1500}]
    pve.finish(1500)
    _wait(lambda: pve.running() == [1501], what='the second restore')
    guests.append({'vmid': 1501, 'node': 'pve1', 'type': 'qemu'})
    q = _check()
    assert q['usage']['vms'] == 6 and 'pending' not in q
    assert rbac._quota_holds == {}
    pve.finish(1501)


def test_a_batch_over_the_guests_names_nothing(api, seed):
    pve = _Pve(api)
    seed.db.save_tenant(TID, {'name': TID, 'clusters': ['cluster_1'], 'quota_enforcement': 'block',
                              'quota_max_vms': 50, 'quota_max_cores': 0, 'quota_max_memory_gb': 0,
                              'quota_max_disk_gb': 0})
    rbac.invalidate_tenants_cache()
    seed.vm_acl('cluster_1', 100, ['ranged_op'])
    ops = api.as_user(seed.user('ranged_op', role='user', tenant_id=TID))
    _start(ops, [_vol(100)], mode='overwrite', confirm=True)
    _wait(lambda: pve.running() == [100], what='the restore')
    assert all(not h['vmids'] for h in rbac._quota_holds.values())
    pve.finish_all()


# --- replication ----------------------------------------------------------------------------

@pytest.mark.parametrize('pinned', [300, None])
def test_a_guest_on_the_replicas_vmid_does_not_end_the_jobs_hold(api, seed, pinned):
    """The tenant has guest 300 (or 100, the source's number) on the target cluster already.
    A job replicating onto that number is let through at three of four; the guest there is
    not the replica, so the hold stays until the job's first good run."""
    us = _users(seed)
    _tenant(seed.db, clusters=(CL, CL2), quota_max_vms=4, quota_max_cores=100,
            quota_max_memory_gb=100, quota_max_disk_gb=1000)
    on = pinned or 100
    _mgr(api), _mgr(api, CL2, rows=[dict(ROWS[0], vmid=on)])
    body = {'source_cluster': CL, 'target_cluster': CL2, 'vmid': 100, 'source_node': 'pve1',
            **({'target_vmid': pinned} if pinned else {})}
    r = api.as_user(us['tenant']).post('/api/cross-cluster-replications', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)
    q = _check('acme')
    assert q['usage']['vms'] == 4, "a guest on the replica's number ended the job's hold"
    assert q['pending']['vms'] == 1
    assert [h['vmids'] for h in rbac._quota_holds.values()] == [set()]
    from pegaprox.api import vms
    vms._update_repl_status(seed.db, r.get_json()['id'], 'ok')
    assert 'pending' not in _check('acme')
