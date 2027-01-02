"""A restore test that keeps its copy holds the tenant quota for that copy until the test ends.

backup-verify with auto_cleanup false and backup-restore with mode test both leave a new
guest behind. The quota gate weighed it right, but filed the hold under the VMID of the
guest tested, which the cluster lists already; the copy gets its own VMID later, from
nextid in the test's thread. The next quota check threw the hold away, and a kept test of
a second guest, sent while the first copy was still restoring (listed locked and nearly
empty), went through past a blocking quota. The hold names no VMID now and lasts as long
as the test runs.

MK Jan 2027
"""
import pytest

import pegaprox.utils.rbac as rbac
from test_tenant_quota_beyond_create import CL, VOLID, _mgr, _tenant, _users


@pytest.fixture
def tests_stay_running(monkeypatch):
    """The run is registered but no thread works on it, so it reads 'running' until a test
    sets it otherwise."""
    from pegaprox.core import backup_verify
    monkeypatch.setattr(backup_verify, '_active_verifications', {})
    monkeypatch.setattr(backup_verify, 'start_verification',
                        lambda mgr, params: backup_verify._register(params)['id'])
    return backup_verify._active_verifications


def _kept_test(api, user, route, vmid):
    volid = VOLID.replace('-100-', f'-{vmid}-')
    if route == 'backup-verify':
        body = {'node': 'pve1', 'vmid': vmid, 'backup_volid': volid, 'auto_cleanup': False}
    else:
        body = {'volid': volid, 'target_node': 'pve1', 'target_vmid': vmid, 'mode': 'test'}
    return api.as_user(user).post(f'/api/clusters/{CL}/{route}', json=body)


@pytest.mark.parametrize('route', ['backup-verify', 'backup-restore'])
def test_a_second_kept_test_is_weighed_with_the_first_copy_on_its_way(api, seed, tests_stay_running, route):
    us = _users(seed)
    _tenant(seed.db, quota_max_vms=3, quota_max_cores=100, quota_max_memory_gb=100, quota_max_disk_gb=1000)
    _mgr(api, backup_cfg='cores: 1\nmemory: 512\n')

    first = _kept_test(api, us['tenant'], route, 100)
    assert first.status_code == 200, first.get_data(as_text=True)
    # the two guests listed and the copy of 100 on its way
    assert rbac.check_tenant_quota('acme', add_vms=0)['usage']['vms'] == 3

    second = _kept_test(api, us['tenant'], route, 101)
    assert second.status_code == 403, second.get_data(as_text=True)
    assert second.get_json()['quota']['violations'] == ['vms']
    # one hold, under no VMID: the copy's is not known yet
    assert [h['vmids'] for h in rbac._quota_holds.values()] == [set()]

    # the test is over: its copy is a guest the cluster lists, or it was removed
    tests_stay_running[first.get_json()['task_id']]['status'] = 'passed'
    q = rbac.check_tenant_quota('acme', add_vms=0)
    assert q['usage']['vms'] == 2 and 'pending' not in q
    again = _kept_test(api, us['tenant'], route, 101)
    assert again.status_code == 200, again.get_data(as_text=True)
    assert len(rbac._quota_holds) == 1


def test_a_restore_into_a_new_guest_still_names_its_vmid(api, seed):
    us = _users(seed)
    _tenant(seed.db, quota_max_vms=3, quota_max_cores=100, quota_max_memory_gb=100, quota_max_disk_gb=1000)
    _mgr(api, backup_cfg='cores: 1\nmemory: 512\n')
    r = api.as_user(us['tenant']).post(f'/api/clusters/{CL}/backup-restore', json={
        'volid': VOLID, 'target_node': 'pve1', 'target_vmid': 150, 'mode': 'new'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [h['vmids'] for h in rbac._quota_holds.values()] == [{150}]
