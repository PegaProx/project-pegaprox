"""A restore that makes a guest holds the tenant quota until the guest has its size.

Proxmox VE lists the guest of a restore as soon as the restore starts, locked and with an
empty config (1 core and 512 MiB, its defaults), and gives it the backup's config at the
end. The quota hold of a restore into a new VMID ended once the VMID was listed, so a
second restore sent while the first one ran was weighed against that empty guest and got
past a blocking quota. An overwrite of a guest that is gone makes a guest as well, and its
hold, one for growing a guest, ended at the next check because the guest was not there.
The hold keeps what the listed guest does not show yet now, on POST /backup-restore, the
batch restore and the restore of the Backups tab, and ends with the restore task.

MK Jan 2027
"""
import pytest

import pegaprox.api.pbs as pbs_api
import pegaprox.utils.rbac as rbac
from test_tenant_quota_beyond_create import CL, ROWS, VOLID, _mgr, _ok, _tenant, _users

UPID = 'UPID:pve1:0000A1B2:00C0FFEE:6770A000:qmrestore:150:root@pam:'
# the backup brings back 6 cores and 1 GB: on top of the 4 cores of ROWS one restore fits
# into 11 cores, two do not
BACKUP = 'cores: 6\nmemory: 1024\n'
PBS_VOLID = 'pbs:backup/vm/100/2026-10-01T00:00:00Z'


def _listed(vmid, cores=1, memory_mb=512, lock='create'):
    row = {'vmid': vmid, 'node': 'pve1', 'type': 'qemu', 'maxcpu': cores,
           'maxmem': memory_mb * 1024 ** 2, 'maxdisk': 0}
    if lock:
        row['lock'] = lock
    return row


class _Estate:
    def __init__(self, api, seed, monkeypatch):
        self.api = api
        self.tina = _users(seed)['tenant']
        _tenant(seed.db, quota_max_vms=10, quota_max_cores=11, quota_max_memory_gb=100, quota_max_disk_gb=0)
        self.m = _mgr(api, backup_cfg=BACKUP)
        self.m._api_post.return_value = _ok(UPID)
        self.m._create_session.return_value.post.return_value = _ok(UPID)
        self.m.get_task_status.return_value = {'status': 'running', 'type': 'qmrestore'}
        self.rows = list(ROWS)
        self.m.get_vm_resources = lambda max_age=0: list(self.rows)
        monkeypatch.setattr(pbs_api, 'RESTORE_HOLD_READ', 0, raising=False)

    def restore(self, target, mode='new'):
        return self.api.as_user(self.tina).post(f'/api/clusters/{CL}/backup-restore', json={
            'volid': PBS_VOLID, 'target_node': 'pve1', 'target_vmid': target, 'mode': mode})

    def vzrestore(self, target):
        return self.api.as_user(self.tina).post(f'/api/clusters/{CL}/vms/pve1/qemu/100/backups/restore',
                                                json={'volid': VOLID, 'target_vmid': target})

    def batch(self, first):
        return self.api.as_user(self.tina).post(f'/api/clusters/{CL}/backup-restore/batch', json={
            'items': [{'volid': PBS_VOLID}], 'mode': 'new', 'target_node': 'pve1', 'first_vmid': first})

    def cores(self):
        return rbac.check_tenant_quota('acme', add_vms=0)['usage']['cores']


@pytest.fixture
def estate(api, seed, monkeypatch):
    return _Estate(api, seed, monkeypatch)


def _refused_on_cores(r):
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['quota']['violations'] == ['cores']


@pytest.mark.parametrize('route', ['backup-restore', 'overwrite of a guest that is gone', 'backups tab'])
def test_a_second_restore_is_weighed_with_the_first_guest_still_empty(estate, route):
    first = estate.vzrestore(150) if route == 'backups tab' else \
        estate.restore(150, 'overwrite' if route.startswith('overwrite') else 'new')
    assert first.status_code == 200, first.get_data(as_text=True)
    # a check before the live view has it: the 6 cores on their way
    with rbac.quota_tenant_lock('acme'):
        assert estate.cores() == 10
    # Proxmox VE lists it at once, locked and empty: 4 + its 1 core + the 5 still to come
    estate.rows.append(_listed(150))
    assert estate.cores() == 10
    with rbac.quota_tenant_lock('acme'):
        rbac.check_tenant_quota('acme', add_vms=0)
    assert len(rbac._quota_holds) == 1, 'a check under the lock ended the hold on the empty guest'
    _refused_on_cores(estate.vzrestore(151) if route == 'backups tab' else estate.restore(151))
    # the guest has the backup's config: counted as itself, the hold is gone
    estate.rows[-1] = _listed(150, cores=6, memory_mb=1024, lock=None)
    with rbac.quota_tenant_lock('acme'):
        assert estate.cores() == 10
    assert rbac._quota_holds == {}


def test_a_batch_keeps_the_guest_it_restores_counted(estate, monkeypatch):
    from pegaprox.core import batch_restore
    monkeypatch.setattr(batch_restore, 'launch', lambda run: None)
    r = estate.batch(200)
    assert r.status_code == 202, r.get_data(as_text=True)
    # the node took the restore of the row, as _begin has it: from here 200 is the batch's guest
    batch_restore._name_in_holds(batch_restore.get(r.get_json()['run']['id']), 200)
    estate.rows.append(_listed(200))
    assert estate.cores() == 10
    _refused_on_cores(estate.batch(201))
    _refused_on_cores(estate.restore(201))


def test_the_hold_ends_with_the_restore_task(estate):
    """A guest that came out smaller than its backup said is not held on, nor one a failed
    restore took away again."""
    assert estate.restore(150).status_code == 200
    estate.rows.append(_listed(150))
    assert estate.cores() == 10
    # done, with 4 of the 6 cores the backup config read
    estate.rows[-1] = _listed(150, cores=4, memory_mb=1024, lock=None)
    assert estate.cores() == 10
    estate.m.get_task_status.return_value = {'status': 'stopped', 'exitstatus': 'OK'}
    assert estate.cores() == 8
    with rbac.quota_tenant_lock('acme'):
        rbac.check_tenant_quota('acme', add_vms=0)
    assert rbac._quota_holds == {}

    estate.rows.pop()
    estate.m.get_task_status.return_value = {'status': 'running'}
    assert estate.restore(160).status_code == 200
    assert estate.cores() == 10
    estate.m.get_task_status.return_value = {'status': 'stopped', 'exitstatus': 'unable to restore: no space'}
    assert estate.cores() == 4


def test_a_task_that_cannot_be_read_keeps_the_hold(estate):
    assert estate.restore(150).status_code == 200
    estate.rows.append(_listed(150))
    estate.m.get_task_status.return_value = None
    assert estate.cores() == 10
    estate.m.get_task_status.side_effect = RuntimeError('node unreachable')
    assert estate.cores() == 10


def test_the_task_is_read_only_so_often(estate, monkeypatch):
    monkeypatch.setattr(pbs_api, 'RESTORE_HOLD_READ', 3600)
    assert estate.restore(150).status_code == 200
    for _ in range(5):
        estate.cores()
    assert estate.m.get_task_status.call_count == 1


def test_an_overwrite_of_a_guest_that_is_there_still_counts_the_growth(estate):
    """Over guest 100 (2 cores) the backup adds 4: held as the growth of that guest."""
    r = estate.restore(100, 'overwrite')
    assert r.status_code == 200, r.get_data(as_text=True)
    hold, = rbac._quota_holds.values()
    assert hold['grow'] is True and hold['fill'] is False and hold['adds']['cores'] == 4
    assert estate.cores() == 8


def test_a_fill_hold_counts_each_listed_guest_with_what_it_shows(db):
    tok = rbac.quota_hold('acme', CL, {'vms': 2, 'cores': 8, 'memory_gb': 4, 'disk_gb': 20},
                          vmids=[150, 151], fill=True)
    one_empty = {CL: {150: {'cores': 1, 'memory_gb': 0.5, 'disk_gb': 0.0}}}
    assert rbac._pending_usage('acme', one_empty) == {'vms': 1, 'cores': 7.0, 'memory_gb': 3.5, 'disk_gb': 20.0}
    both_done = {CL: {150: {'cores': 4, 'memory_gb': 2, 'disk_gb': 10}, 151: {'cores': 4, 'memory_gb': 2,
                                                                              'disk_gb': 10}}}
    assert rbac._pending_usage('acme', both_done) == {'vms': 0, 'cores': 0, 'memory_gb': 0, 'disk_gb': 0}
    assert tok not in rbac._quota_holds
    # without fill a listed guest is there, as for a clone or a create
    rbac.quota_hold('acme', CL, {'vms': 1, 'cores': 4}, vmids=[150])
    assert rbac._pending_usage('acme', one_empty)['cores'] == 0


def test_a_fill_hold_counts_the_guests_it_names_no_vmid_of_yet_in_full(db):
    """A batch restore names a row's VMID once a node took its restore (batch_restore._begin):
    the rows not started yet count in full beside the one listed empty."""
    tok = rbac.quota_hold('acme', CL, {'vms': 2, 'cores': 8, 'memory_gb': 4, 'disk_gb': 20}, fill=True)
    one_empty = {CL: {150: {'cores': 1, 'memory_gb': 0.5, 'disk_gb': 0.0}}}
    assert rbac._pending_usage('acme', one_empty, retire=False) == \
        {'vms': 2, 'cores': 8.0, 'memory_gb': 4.0, 'disk_gb': 20.0}
    rbac.quota_hold_update(tok, vmids=[150], of=2)
    assert rbac._pending_usage('acme', one_empty, retire=False) == \
        {'vms': 1, 'cores': 7.0, 'memory_gb': 3.5, 'disk_gb': 20.0}
    rbac.quota_release(tok)


def test_a_grow_hold_is_never_a_fill_hold(db):
    tok = rbac.quota_hold('acme', CL, {'cores': 2}, vmids=[100], grow=True, fill=True,
                          base={'cores': 2, 'memory_gb': 2, 'disk_gb': 10})
    assert rbac._quota_holds[tok]['fill'] is False
