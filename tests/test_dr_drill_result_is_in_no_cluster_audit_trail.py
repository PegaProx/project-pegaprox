"""A finished DR drill leaves its audit row in no cluster's trail.

Only a caller who reaches BOTH clusters of a recovery plan may read the plan
(_require_plan_access). dr.drill_completed gives the plan's name and the result of the drill,
and it was filed under the target cluster alone. A viewer of another tenant that shares
nothing but that cluster was refused the plan, its drills and the plan list, and read the
plan's name and how the drill ended in GET /api/clusters/<target>/audit and in the timeline of
that cluster all the same. The row is written without a cluster now, as dr.drill_started and
the site_recovery.* rows are. MK Jan 2027
"""
from datetime import datetime

import pytest

import pegaprox.api.dr_drill as drill

PLAN_NAME = 'Payroll ERP, insolvency of Initech'


def _mgr(api, cid, name):
    m = api.make_fake_manager(cluster_id=cid)
    m.config.name = name
    m.is_connected = False      # no check of the drill gets an answer from a cluster
    return api.set_manager(cid, m)


@pytest.fixture
def drilled(api, seed):
    """cluster_a is tenant A's, cluster_b is tenant B's, and cluster_r is on both lists.
    alice of tenant A has run a drill of her plan, which goes from cluster_a to cluster_r."""
    seed.tenant('tenant_a', clusters=['cluster_a', 'cluster_r'])
    seed.tenant('tenant_b', clusters=['cluster_b', 'cluster_r'])
    _mgr(api, 'cluster_a', 'Alpha')
    _mgr(api, 'cluster_b', 'Beta')
    _mgr(api, 'cluster_r', 'Recovery')
    seed.db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster) "
                    "VALUES ('p1', 'g1', ?, 'cluster_a', 'cluster_r')", (PLAN_NAME,))
    seed.db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, boot_group) "
                    "VALUES ('p1-100', 'p1', 100, 'erp', 0)")
    seed.db.execute("INSERT INTO dr_drills (id, plan_id, plan_name, started_at, status, started_by) "
                    "VALUES ('d1', 'p1', ?, ?, 'running', 'alice')", (PLAN_NAME, datetime.now().isoformat()))
    drill._execute_drill('d1')
    return api


def _details(resp):
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return ' | '.join(e.get('details') or '' for e in resp.get_json())


def test_the_row_is_written_and_belongs_to_no_cluster(drilled, seed):
    rows = seed.db.query("SELECT user, details, cluster, cluster_id FROM audit_log "
                         "WHERE action = 'dr.drill_completed'")
    assert len(rows) == 1, [dict(r) for r in rows]
    row = dict(rows[0])
    assert row['user'] == 'alice' and PLAN_NAME in row['details'], row
    assert (row['cluster'], row['cluster_id']) == ('', ''), row


def test_the_other_tenant_does_not_read_it_in_the_shared_clusters_trail(drilled, seed):
    dave = seed.user('dave', role='viewer', tenant_id='tenant_b')
    got = _details(drilled.as_user(dave).get('/api/clusters/cluster_r/audit'))
    assert PLAN_NAME not in got and 'dr.drill_completed' not in got, got


def test_the_other_tenant_does_not_read_it_in_the_shared_clusters_timeline(drilled, seed):
    dave = seed.user('dave', role='viewer', tenant_id='tenant_b')
    r = drilled.as_user(dave).get('/api/timeline?cluster=cluster_r')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert PLAN_NAME not in r.get_data(as_text=True)


def test_the_other_tenants_auditor_does_not_read_it_either(drilled, seed):
    aud = seed.user('aud_b', role='viewer', tenant_id='tenant_b', permissions=['admin.audit'])
    assert PLAN_NAME not in _details(drilled.as_user(aud).get('/api/audit'))


def test_who_ran_the_drill_and_an_admin_still_read_it(drilled, seed):
    alice = seed.user('alice', role='user', tenant_id='tenant_a', permissions=['admin.audit'])
    root = seed.user('root', role='admin')
    for who in (alice, root):
        assert PLAN_NAME in _details(drilled.as_user(who).get('/api/audit')), who['username']
