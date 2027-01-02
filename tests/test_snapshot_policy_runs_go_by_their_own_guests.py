"""Who may read a run of a snapshot policy goes by the guests that run had.

The run log route judged a confined caller by the guests the policy matches when the request
comes in, and then handed out the stored runs. Each run names the guests the policy had when
it ran. After a policy was pointed from another customer's guest to the caller's, or after
another customer's guest left the caller's own tag policy, the caller read that guest's
vmid, node, snapshot names and errors, while the guest's own routes refused them. A run now
keeps its guests, and a confined caller gets the runs whose guests they all reach. A run
that kept no record cannot be judged, and they do not get it either.
"""
import json

import pytest

import pegaprox.api.snapshots as snaps
import pegaprox.utils.rbac as rbac
from pegaprox.core import ha

from test_guest_paths_low_oct2026 import _policy_cluster, _scoped, _vm

URL = '/api/clusters/cluster_1/snapshot-policies'


@pytest.fixture(autouse=True)
def _lease(monkeypatch):
    monkeypatch.setattr(ha, 'confirm_step', lambda what: True)


def _pool_mallory(seed):
    # her pool holds guest 100 and nothing else
    return _scoped(seed, 'mallory', ['vm.snapshot'], pool_perms=('pool.view', 'vm.view', 'vm.snapshot'))


def _acl_mallory(seed):
    # a hosting customer: role user, a tenant owning no cluster, a VM ACL row on guest 100
    seed.tenant('customers', clusters=[])
    u = seed.user('mallory', role='user', tenant_id='customers')
    seed.vm_acl('cluster_1', 100, ['mallory'])
    rbac.invalidate_vm_acls_cache()
    return u


CONFINED = [_pool_mallory, _acl_mallory]


def _policy(db, pid, target_type, target_value, created_by):
    db.conn.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
                    "schedule, created_by, created_at) VALUES (?, 'cluster_1', 'nightly', ?, ?, "
                    "'daily', ?, '2026-10-01')", (pid, target_type, target_value, created_by))
    db.conn.commit()
    return pid


def _old_run(db, pid, started='2026-10-02', log='  \u2713 qemu/200@n1 \u2192 pegaprox-x'):
    # a row as an older version wrote it: nothing says which guests it had
    db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, summary) VALUES "
                    "(?, ?, 'completed', ?, '1 created')", (pid, started, log))
    db.conn.commit()


def _runs(client, pid):
    r = client.get(f'{URL}/{pid}/runs')
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()['runs']


@pytest.mark.parametrize('confine', CONFINED)
def test_a_run_of_the_guest_a_policy_pointed_at_before_stays_closed(api, seed, db, confine):
    mal = api.as_user(confine(seed))
    boss = api.as_user(seed.user('boss', role='admin'))
    _policy_cluster(api, [_vm(100), _vm(200)])
    pid = _policy(db, 'pol200000001', 'vm', '200', 'boss')
    snaps._execute_policy(pid, True)
    assert mal.get(f'{URL}/{pid}/runs').status_code == 403
    # the administrator points the policy at her guest: the policy is hers to read now
    assert boss.put(f'{URL}/{pid}', json={'target_value': '100'}).status_code == 200
    assert _runs(mal, pid) == []
    # a run of her guest alone is hers
    snaps._execute_policy(pid, True)
    hers = _runs(mal, pid)
    assert len(hers) == 1 and 'qemu/100@n1' in hers[0]['log'], hers
    assert 'qemu/200' not in json.dumps(hers)
    # the administrator gets both runs, neither with the stored guests in it
    both = _runs(boss, pid)
    assert len(both) == 2 and sum('qemu/200@n1' in r['log'] for r in both) == 1
    assert all('targets' not in r for r in both)


def test_her_own_tag_policy_does_not_open_a_run_that_named_a_guest_she_no_longer_sees(api, seed, db):
    """Guest 200 was hers to look at, not to snapshot, when her policy ran: the run names it
    as skipped. Once she no longer sees it, the policy matches her guest only, and that run
    is not hers to read."""
    mal = api.as_user(_acl_mallory(seed))
    seed.vm_acl('cluster_1', 200, ['mallory'], inherit_role=False, permissions=['vm.view'])
    rbac.invalidate_vm_acls_cache()
    _policy_cluster(api, [_vm(100, 'nightly'), _vm(200, 'nightly')])
    pid = _policy(db, 'hers00000001', 'tag', 'nightly', 'mallory')
    snaps._execute_policy(pid, True)
    log = db.conn.execute('SELECT log FROM snapshot_runs WHERE policy_id=?', (pid,)).fetchone()['log']
    assert 'qemu/100@n1' in log and 'qemu/200@n1: skipped' in log
    # while she sees guest 200 and may not snapshot it, the policy is not hers to read
    assert mal.get(f'{URL}/{pid}/runs').status_code == 403
    db.delete_vm_acl('cluster_1', 200)
    rbac.invalidate_vm_acls_cache()
    assert _runs(mal, pid) == []
    snaps._execute_policy(pid, True)
    hers = _runs(mal, pid)
    assert len(hers) == 1 and 'qemu/200' not in json.dumps(hers)


def test_a_run_that_recorded_no_guests_is_closed_to_her_and_open_to_an_admin(api, seed, db):
    mal = api.as_user(_pool_mallory(seed))
    boss = api.as_user(seed.user('boss', role='admin'))
    _policy_cluster(api, [_vm(100, 'nightly')])
    pid = _policy(db, 'mine00000001', 'tag', 'nightly', 'mallory')
    _old_run(db, pid)
    assert _runs(mal, pid) == []
    assert len(_runs(boss, pid)) == 1


def test_she_gets_the_newest_runs_she_may_read_not_fewer(api, seed, db):
    """Fifty newer runs of another guest ahead of hers do not leave her with none."""
    mal = api.as_user(_pool_mallory(seed))
    _policy_cluster(api, [_vm(100)])
    pid = _policy(db, 'pol100000001', 'vm', '100', 'boss')
    for i in range(10):
        db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, targets) VALUES "
                        "(?, ?, 'completed', '  ok qemu/100@n1', ?)",
                        (pid, f'2026-10-01T00:{i:02d}', json.dumps([['qemu', 100]])))
    for i in range(55):
        db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, targets) VALUES "
                        "(?, ?, 'completed', '  ok qemu/200@n1', ?)",
                        (pid, f'2026-10-02T00:{i:02d}', json.dumps([['qemu', 200]])))
    db.conn.commit()
    hers = _runs(mal, pid)
    assert len(hers) == 10 and all('qemu/100@n1' in r['log'] for r in hers)
    assert [r['started_at'] for r in hers] == sorted((r['started_at'] for r in hers), reverse=True)
    assert len(_runs(api.as_user(seed.user('root', role='admin')), pid)) == 50


def test_a_run_table_from_before_the_column_gains_it_and_keeps_its_rows(api, seed, db):
    mal = api.as_user(_pool_mallory(seed))
    boss = api.as_user(seed.user('boss', role='admin'))
    _policy_cluster(api, [_vm(100, 'nightly')])
    pid = _policy(db, 'mine00000002', 'tag', 'nightly', 'mallory')
    cur = db.conn.cursor()
    cur.execute('DROP TABLE snapshot_runs')
    cur.execute("CREATE TABLE snapshot_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, policy_id TEXT NOT NULL, "
                "started_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL DEFAULT 'running', "
                "summary TEXT DEFAULT '', log TEXT DEFAULT '', snapshots_created INTEGER DEFAULT 0, "
                "snapshots_failed INTEGER DEFAULT 0, snapshots_pruned INTEGER DEFAULT 0)")
    db.conn.commit()
    _old_run(db, pid)

    db._init_db()   # the first start on the new version

    assert 'targets' in {c[1] for c in db.conn.execute('PRAGMA table_info(snapshot_runs)')}
    assert _runs(mal, pid) == [] and len(_runs(boss, pid)) == 1
    snaps._execute_policy(pid, True)
    newest = db.conn.execute('SELECT targets FROM snapshot_runs ORDER BY id DESC').fetchone()['targets']
    assert json.loads(newest) == [['qemu', 100]]
    assert len(_runs(mal, pid)) == 1 and len(_runs(boss, pid)) == 2
