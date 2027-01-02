"""A local replica that fits the tenant quota only in the place of the job's earlier replicas is made once they are gone.

A run within one cluster credited every earlier replica of its job, on the word that the run
removes them, and removed them only after the new one was there, without looking at what the
delete answered. PVE refuses to destroy a guest with protection set (vm.config), and the
manager answers that refusal, it does not raise. The run said it had deleted the replica, the
next run found the old one and the new one and credited both, and so on: past a blocking quota
one guest more with every run. Now a replica that gets past the quota only with the credit
comes after the earlier ones, as it does on a run across clusters: they are removed first, and
one that stays (refused, a destroy task that failed, a replica that runs) ends the run before
anything is made. A run with room beside the old replica goes as before, and says when a
delete after it did not go through.
"""
import logging
import types

import pytest

from pegaprox.api import vms
from test_a_replication_run_asks_the_tenant_quota import CL, GB, _ok, _pending, _tenant, lab  # noqa: F401

_PROTECTED = "can't remove VM {vid} - protection mode enabled"


@pytest.fixture
def pve(lab, monkeypatch):
    """lab's cluster as a run changes it: a clone adds the job's replica, as large as the
    guest, a delete takes a guest away. refuse: the guests whose delete PVE answers with a 500
    (protected), failing: those whose destroy task fails, running: the guests that run.
    run(job) makes one run of J1 and gives the status lines it wrote."""
    st = types.SimpleNamespace(refuse=set(), failing=set(), running=set(), calls=[], at_clone=[])
    m = lab.m
    m.get_vm_resources = lambda max_age=0: [
        {'vmid': v, 'node': 'pve1', 'type': 'qemu', 'name': 'db',
         'status': 'running' if v in st.running else 'stopped', 'maxcpu': 1, 'maxmem': GB,
         'maxdisk': lab.disks[v] * GB} for v in sorted(lab.disks)]

    def get(url, **kw):
        if 'cluster/resources' in url:
            return _ok(m.get_vm_resources())
        if url.endswith('/cluster/nextid'):
            return _ok(str(max(lab.disks) + 1))
        if url.endswith('/nodes'):
            return _ok([{'node': 'pve1'}])
        if url.endswith('/status/current'):
            vid = int(url.rsplit('/', 3)[1])
            if vid not in lab.disks:
                return types.SimpleNamespace(status_code=500, text='no such VM', json=lambda: {'data': None})
            return _ok({'status': 'running' if vid in st.running else 'stopped', 'name': 'db'})
        if url.endswith('/config'):
            vid = int(url.rsplit('/', 2)[1])
            return _ok({'name': 'db', 'tags': '' if vid == 100 else 'xcrepl-job-J1',
                        'scsi0': f'ceph:vm-{vid}-disk-0,size={lab.disks.get(vid, 0)}G'})
        if url.endswith('/storage'):
            return _ok([{'storage': 'ceph', 'type': 'rbd'}])
        if url.endswith('/cluster/options'):
            return _ok({})
        return _ok(None)

    def post(url, data=None, **kw):
        what = url.rsplit('/', 1)[1]
        st.calls.append('post ' + what)
        if what == 'clone':
            st.at_clone.append(_pending())
            lab.disks[int(data['newid'])] = lab.disks[100]
        return _ok('UPID:' + what)

    def delete(url, **kw):
        vid = int(url.rsplit('/', 1)[1])
        st.calls.append(f'delete {vid}')
        if vid in st.refuse:
            return types.SimpleNamespace(status_code=500, text=_PROTECTED.format(vid=vid),
                                         json=lambda: {'data': None})
        if vid not in st.failing:
            lab.disks.pop(vid, None)
        return _ok(f'UPID:destroy:{vid}')
    m._api_get.side_effect = get
    m._api_post.side_effect = post
    m._api_delete.side_effect = delete

    def wait(mgr, upid, **kw):
        if str(upid).startswith('UPID:destroy:') and int(str(upid).rsplit(':', 1)[1]) in st.failing:
            return False, 'TASK ERROR: VM is locked (backup)'
        return True, 'OK'
    monkeypatch.setattr(vms, '_wait_for_task', wait)
    monkeypatch.setattr(vms, '_cleanup_snapshot', lambda *a, **k: None)
    monkeypatch.setattr(vms, '_tag_as_replica', lambda *a, **k: (True, ''))
    real = vms._update_repl_status

    def run(job=None):
        said = []
        monkeypatch.setattr(vms, '_update_repl_status', lambda db, job_id, status, error='': (
            said.append((status, error)), real(db, job_id, status, error)))
        vms._execute_local_replication(job or lab.job)
        return said
    st.run = run
    return st


def test_a_replica_whose_old_one_pve_will_not_remove_is_not_made_run_after_run(lab, pve, db):
    _tenant(db, [CL], quota_max_vms=2)          # the guest and one replica
    pve.refuse.add(101)
    for _ in range(2):
        said = pve.run()
        assert len(said) == 1 and said[0][0] == 'error', said
        assert 'VM 101, which could not be removed' in said[0][1] and 'protection' in said[0][1]
    # nothing was made, in the first run or the second: no snapshot, no clone
    assert pve.calls == ['delete 101', 'delete 101']
    assert sorted(lab.disks) == [100, 101]


def test_a_destroy_task_that_fails_ends_the_run_as_well(lab, pve, db):
    _tenant(db, [CL], quota_max_vms=2)
    pve.failing.add(101)
    said = pve.run()
    assert said[0][0] == 'error' and 'whose removal failed: TASK ERROR: VM is locked' in said[0][1]
    assert pve.calls == ['delete 101'] and sorted(lab.disks) == [100, 101]


def test_an_old_replica_that_runs_is_left_as_it_is(lab, pve, db):
    _tenant(db, [CL], quota_max_vms=2)
    pve.running.add(101)
    said = pve.run()
    assert said[0][0] == 'error' and 'is running' in said[0][1]
    # neither stopped nor removed, and nothing made beside it
    assert pve.calls == []


def test_in_the_old_ones_place_the_new_replica_comes_after_them_and_is_held_whole(lab, pve, db):
    _tenant(db, [CL], quota_max_vms=2)
    said = pve.run()
    assert said == [('ok', '')]
    assert pve.calls[:3] == ['delete 101', 'post snapshot', 'post clone'], pve.calls
    # one replica, the new one on the VMID the old one left
    assert sorted(lab.disks) == [100, 101]
    # between the old replica gone and the new one there, the room is the job's
    assert pve.at_clone[0]['vms'] == 1 and pve.at_clone[0]['disk_gb'] == 10
    assert not _pending()


def test_a_pinned_replica_is_still_removed_where_the_pinned_id_is_freed(lab, pve, db):
    _tenant(db, [CL], quota_max_vms=2)
    said = pve.run(dict(lab.job, target_vmid=101, replica_vmid=101))
    assert said == [('ok', '')], said
    # once, by the step that frees the pinned VMID, and the clone takes it
    assert pve.calls[:3] == ['post snapshot', 'delete 101', 'post clone'], pve.calls
    assert sorted(lab.disks) == [100, 101]


def test_a_quota_that_only_warns_keeps_the_old_replica_until_the_new_one_is_there(lab, pve, db):
    _tenant(db, [CL], quota_max_vms=2, quota_enforcement='warn')
    said = pve.run()
    assert said == [('ok', '')]
    assert pve.calls[:2] == ['post snapshot', 'post clone'] and pve.calls[-1] == 'delete 101', pve.calls


def test_with_room_beside_it_a_refused_delete_is_said_and_the_next_run_does_not_pile_up(lab, pve, db, caplog):
    _tenant(db, [CL], quota_max_vms=3)          # room for the new replica beside the old one
    pve.refuse.add(101)
    caplog.set_level(logging.INFO)
    assert pve.run() == [('ok', '')]
    assert pve.calls[:2] == ['post snapshot', 'post clone'] and pve.calls[-1] == 'delete 101'
    assert 'Could not delete old replica 101: HTTP 500' in caplog.text
    assert 'Deleted old replica VM 101' not in caplog.text
    assert sorted(lab.disks) == [100, 101, 102]
    # three guests of three: the next replica fits only in the place of both, and 101 stays
    pve.calls.clear()
    said = pve.run()
    assert said[0][0] == 'error' and 'VM 101, which could not be removed' in said[0][1]
    assert 'post clone' not in pve.calls and sorted(lab.disks) == [100, 101, 102]
