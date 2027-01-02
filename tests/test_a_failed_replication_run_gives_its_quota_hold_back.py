"""A replication run that failed gives back what the tenant quota held for its replica.

The room a run's quota check let in was held under the job's key until a run went through,
the job was deleted or its next run asked again, for up to eight days. No error after the
check (the snapshot, the VMID, the clone, the token, a running replica, the migration) gave
it back, so one failed nightly run left the tenant counted with a replica that was never made,
and its clones, creates and resizes were refused meanwhile. Now the end of a run gives the
hold back, good or failed: a replica that was made is counted as it is. Only a clone the run
stopped waiting for, which may still come, is held until it shows, as any clone is.
"""
import types

from pegaprox.api import vms
import pegaprox.utils.rbac as rbac
from test_a_replication_run_asks_the_tenant_quota import CL, GB, _ok, _pending, _tenant, lab  # noqa: F401


def _cluster(lab, monkeypatch, clone_wait=(True, 'OK'), snapshot=200):
    """J1's cluster of lab, with a snapshot answered `snapshot` and a clone task that ends
    with clone_wait; a clone puts its guest on the cluster only when clone_wait is ok"""
    m = lab.m

    def post(url, data=None, **kw):
        what = url.rsplit('/', 1)[1]
        if what == 'snapshot' and snapshot != 200:
            return types.SimpleNamespace(status_code=snapshot, text='snapshot feature is not available',
                                         json=lambda: {'data': None})
        if what == 'clone' and clone_wait[0]:
            lab.disks[int(data['newid'])] = lab.disks[100]
        return _ok('UPID:' + what)
    m._api_post.side_effect = post
    m._api_delete.side_effect = lambda url, **kw: lab.disks.pop(int(url.rsplit('/', 1)[1]), None) or _ok('UPID:d')
    monkeypatch.setattr(vms, '_wait_for_task',
                        lambda mgr, upid, **kw: clone_wait if upid == 'UPID:clone' else (True, 'OK'))
    monkeypatch.setattr(vms, '_cleanup_snapshot', lambda *a, **k: None)
    monkeypatch.setattr(vms, '_tag_as_replica', lambda *a, **k: (True, ''))


def test_a_run_whose_snapshot_fails_leaves_no_hold(lab, db, monkeypatch):
    _cluster(lab, monkeypatch, snapshot=500)
    vms._execute_local_replication(lab.job)
    row = db.query_one("SELECT details FROM audit_log WHERE action = 'replication.failed'")
    assert row and 'Snapshot failed' in dict(row)['details']
    assert not _pending()
    # the room is there for the tenant's next clone: 10 + 10 + 10 of 30
    assert rbac.quota_verdict('acme', add_vms=1, add_disk_gb=10) is None


def test_a_run_that_failed_to_clone_leaves_no_hold(lab, monkeypatch):
    _cluster(lab, monkeypatch, clone_wait=(False, 'TASK ERROR: storage full'))
    vms._execute_local_replication(lab.job)
    assert not _pending()


def test_a_clone_the_run_stopped_waiting_for_is_held_until_it_shows(lab, db, monkeypatch):
    _cluster(lab, monkeypatch, clone_wait=(False, 'timed out after 1800s'))
    vms._execute_local_replication(lab.job)
    assert _pending()['vms'] == 1 and _pending()['disk_gb'] == 10
    # the job's next run, and its delete, give back what the job holds; the clone stays held
    rbac.quota_release_key(('xcrepl', 'J1'))
    assert _pending()['vms'] == 1
    # once PVE finished it, the cluster shows it and the quota counts it there
    lab.disks[102] = 10
    assert not _pending()


def test_the_end_of_any_run_gives_the_hold_back(lab, db):
    for status in ('error', 'ok'):
        assert vms._replica_quota_refusal(lab.job, lab.m, 'pve1')[0] == ''
        assert _pending()['vms'] == 1
        vms._update_repl_status(db, 'J1', status, 'x' if status == 'error' else '')
        assert not _pending(), status
