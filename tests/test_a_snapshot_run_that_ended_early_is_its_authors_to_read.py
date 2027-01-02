"""A snapshot policy run that ended before it reached a guest stays in its author's run log.

A confined caller reads the runs whose recorded guests they all reach, and a row without a
record is one of an older version and stays closed. The runs that ended early (no cluster
manager, a cluster that could not be read, a creator that is gone or could not be loaded)
recorded nothing either, so a confined author pressed "run now" against an unreachable
cluster and their run log stayed empty while the policy said 'failed'. Such a run records
no guests now and is theirs to read; what they are told of it is its fixed summary, not the
error of the cluster read or the name of the account it was written by.
"""
import pytest

import pegaprox.api.snapshots as snaps
import pegaprox.globals as ppglobals
import pegaprox.utils.rbac as rbac

from test_guest_paths_low_oct2026 import _policy_cluster, _vm

URL = '/api/clusters/cluster_1/snapshot-policies'


@pytest.fixture
def people(api, seed):
    seed.tenant('customers', clusters=[])
    mal = api.as_user(seed.user('mallory', role='user', tenant_id='customers'))
    seed.vm_acl('cluster_1', 100, ['mallory'])
    rbac.invalidate_vm_acls_cache()
    return mal, api.as_user(seed.user('boss', role='admin'))


def _policy(db, created_by='mallory', pid='vm0000000001'):
    db.conn.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
                    "schedule, created_by, created_at) VALUES (?, 'cluster_1', 'nightly', 'vm', '100', "
                    "'daily', ?, '2026-10-01')", (pid, created_by))
    db.conn.commit()
    return pid


def _runs(client, pid):
    r = client.get(f'{URL}/{pid}/runs')
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()['runs']


def test_a_run_without_a_cluster_manager(api, db, people):
    mal, boss = people
    pid = _policy(db)
    ppglobals.cluster_managers.pop('cluster_1', None)
    snaps._execute_policy(pid, True)
    hers = _runs(mal, pid)
    assert [(r['status'], r['log']) for r in hers] == [('failed', 'no manager')]
    assert _runs(boss, pid)[0]['log'] == 'cluster manager not found'


def test_a_run_on_a_cluster_that_could_not_be_read(api, db, people):
    mal, boss = people
    m = _policy_cluster(api, [_vm(100)])
    m.get_vm_resources.side_effect = RuntimeError('https://192.0.2.10:8006 refused the connection')
    pid = _policy(db)
    snaps._execute_policy(pid, True)
    m.get_vm_resources.side_effect = None
    hers = _runs(mal, pid)
    assert [(r['status'], r['log']) for r in hers] == [('failed', 'target resolution failed')]
    assert '192.0.2.10' in _runs(boss, pid)[0]['log']
    # the next run is an ordinary one, and both are hers
    snaps._execute_policy(pid, True)
    assert [r['status'] for r in _runs(mal, pid)] == ['completed', 'failed']


def test_a_run_of_a_policy_whose_author_is_gone(api, db, people):
    """The policy names her guest, so it is hers to read; whose it was is not."""
    mal, boss = people
    _policy_cluster(api, [_vm(100)])
    pid = _policy(db, created_by='ghost')
    snaps._execute_policy(pid, True)
    hers = _runs(mal, pid)
    assert [(r['status'], r['log']) for r in hers] == [('failed', 'policy creator no longer exists or is disabled')]
    assert 'ghost' in _runs(boss, pid)[0]['log']


def test_an_early_run_records_no_guests_and_an_old_row_none_at_all(api, db, people):
    mal, _boss = people
    pid = _policy(db)
    ppglobals.cluster_managers.pop('cluster_1', None)
    snaps._execute_policy(pid, True)
    db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, summary) VALUES "
                    "(?, '2026-10-02', 'failed', 'cluster manager not found', 'no manager')", (pid,))
    db.conn.commit()
    stored = [r['targets'] for r in db.conn.execute(
        'SELECT targets FROM snapshot_runs WHERE policy_id=? ORDER BY id', (pid,))]
    assert stored == ['[]', None]
    assert len(_runs(mal, pid)) == 1
