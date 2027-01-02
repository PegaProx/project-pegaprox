"""A run of a confined author's snapshot policy says how many guests it no longer reaches.

A confined author's policy matches only the guests the author may see or snapshot, so once
their grant on a guest went, the run left it out without a word: "0 created, 0 failed,
0 targets", and the run log no longer showed why the guest stopped being snapshotted. The
run now counts them. The count comes from what the author named or last ran on, never from
the guests of other customers: a vmid of such a guest counts as one that nobody has, and a
tag another customer's guest carries adds nothing.
"""
import re

import pytest

import pegaprox.api.snapshots as snaps
import pegaprox.utils.rbac as rbac
from pegaprox.core import ha

from test_guest_paths_low_oct2026 import _policy_cluster, _vm


@pytest.fixture(autouse=True)
def _lease(monkeypatch):
    monkeypatch.setattr(ha, 'confirm_step', lambda what: True)


def _mallory(seed):
    # a hosting customer with VM ACL rows on guests 100 and 101; 200 is another customer's
    seed.tenant('customers', clusters=[])
    seed.user('mallory', role='user', tenant_id='customers')
    seed.vm_acl('cluster_1', 100, ['mallory'])
    seed.vm_acl('cluster_1', 101, ['mallory'])
    rbac.invalidate_vm_acls_cache()


def _policy(db, pid, target_type, target_value, created_by='mallory'):
    db.conn.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
                    "schedule, created_by, created_at) VALUES (?, 'cluster_1', 'nightly', ?, ?, "
                    "'daily', ?, '2026-10-01')", (pid, target_type, target_value, created_by))
    db.conn.commit()
    return pid


def _last(db, pid):
    r = db.conn.execute('SELECT log, summary, status FROM snapshot_runs WHERE policy_id=? '
                        'ORDER BY id DESC', (pid,)).fetchone()
    # the snapshot names carry the policy id and the time, nothing a comparison is after
    return re.sub(r'pegaprox-\S+', 'pegaprox-<name>', r['log']), r['summary'], r['status']


def _lose_101(db):
    db.delete_vm_acl('cluster_1', 101)
    rbac.invalidate_vm_acls_cache()


def test_a_named_guest_she_lost_is_counted(api, seed, db):
    _mallory(seed)
    m = _policy_cluster(api, [_vm(100), _vm(101)])
    pid = _policy(db, 'vm0000000001', 'vm', '100,101')
    snaps._execute_policy(pid, True)
    log, summary, _s = _last(db, pid)
    assert 'not reached' not in summary and "author's reach" not in log
    _lose_101(db)
    m.create_snapshot.reset_mock()
    snaps._execute_policy(pid, True)
    log, summary, status = _last(db, pid)
    assert [c.args[1] for c in m.create_snapshot.call_args_list] == [100]
    assert "1 of the guests it names are not on the cluster or out of the author's reach" in log
    assert summary.endswith('1 targets · 1 not reached') and status == 'completed'
    assert 'qemu/101' not in log


def test_a_named_guest_of_another_customer_counts_as_one_nobody_has(api, seed, db):
    _mallory(seed)
    _policy_cluster(api, [_vm(100), _vm(200)])
    foreign = _policy(db, 'vm0000000002', 'vm', '100,200')
    unused = _policy(db, 'vm0000000003', 'vm', '100,300')
    snaps._execute_policy(foreign, True)
    snaps._execute_policy(unused, True)
    assert _last(db, foreign) == _last(db, unused)
    assert _last(db, foreign)[1].endswith('1 not reached')
    assert 'qemu/200' not in _last(db, foreign)[0]


def test_a_guest_of_her_last_tag_run_she_lost_is_counted(api, seed, db):
    _mallory(seed)
    m = _policy_cluster(api, [_vm(100, 'nightly'), _vm(101, 'nightly')])
    pid = _policy(db, 'tag000000001', 'tag', 'nightly')
    snaps._execute_policy(pid, True)
    assert 'not reached' not in _last(db, pid)[1]
    _lose_101(db)
    snaps._execute_policy(pid, True)
    log, summary, _s = _last(db, pid)
    assert ("1 of the guests of its last run with any are not in this one: untagged, gone or out "
            "of the author's reach") in log
    assert summary.endswith('1 targets · 1 not reached')
    # she lost 100 as well: the last run with guests is still the measure
    db.delete_vm_acl('cluster_1', 100)
    seed.vm_acl('cluster_1', 102, ['mallory'])
    rbac.invalidate_vm_acls_cache()
    snaps._execute_policy(pid, True)
    snaps._execute_policy(pid, True)
    assert _last(db, pid)[1].endswith('0 targets · 1 not reached')
    assert m.create_snapshot.call_count == 3


def test_another_customers_guest_with_her_tag_adds_nothing(api, seed, db):
    _mallory(seed)
    m = _policy_cluster(api, [_vm(100, 'nightly'), _vm(101, 'nightly'), _vm(200, 'nightly')])
    with_it = _policy(db, 'tag000000002', 'tag', 'nightly')
    snaps._execute_policy(with_it, True)
    _lose_101(db)
    snaps._execute_policy(with_it, True)
    seen = _last(db, with_it)

    m.get_vm_resources.return_value = [_vm(100, 'nightly'), _vm(101, 'nightly')]
    seed.vm_acl('cluster_1', 101, ['mallory'])
    rbac.invalidate_vm_acls_cache()
    without = _policy(db, 'tag000000003', 'tag', 'nightly')
    snaps._execute_policy(without, True)
    _lose_101(db)
    snaps._execute_policy(without, True)
    assert _last(db, without) == seen
    assert seen[1].endswith('1 not reached') and 'qemu/200' not in seen[0]


def test_an_author_who_is_not_confined_gets_no_count(api, seed, db):
    seed.user('boss', role='admin')
    _policy_cluster(api, [_vm(100)])
    pid = _policy(db, 'vm0000000004', 'vm', '100,300', created_by='boss')
    snaps._execute_policy(pid, True)
    log, summary, _s = _last(db, pid)
    assert 'not reached' not in summary and "author's reach" not in log


def test_an_acl_store_that_could_not_be_read_leaves_every_named_guest_counted(api, seed, db, monkeypatch):
    _mallory(seed)
    m = _policy_cluster(api, [_vm(100), _vm(101)])
    pid = _policy(db, 'vm0000000005', 'vm', '100,101')
    monkeypatch.setattr(rbac, 'get_vm_acls', lambda: rbac._Snapshot(unavailable=True))
    snaps._execute_policy(pid, True)
    log, summary, _s = _last(db, pid)
    assert m.create_snapshot.call_args_list == []
    assert summary.endswith('0 targets · 2 not reached'), summary
    assert "2 of the guests it names are not on the cluster or out of the author's reach" in log
