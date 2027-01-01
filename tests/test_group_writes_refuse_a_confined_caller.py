"""A write to a cluster group that acts on its clusters is refused to a caller confined in
one of them.

The group routes settled whose group it is (_group_denied_as_missing) and never asked
what the caller may touch inside its clusters. Yet balance-now live-migrates any guest of
the busiest member to another cluster, the balancer settings of the PUT make the
scheduler do so, and the DELETE ungroups every member. An account a VM ACL or a pool
grant holds to a guest or two of one member did all three, although the routes for one
cluster (its balance-now, its group assignment) turned it away through
require_unconfined. Next to each refusal, an operator of the owning tenant and the admin
still get through.
MK Jan 2027
"""
import time

import gevent
import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.background import cross_cluster_lb

GROUP = 'g_acme'
BALANCE = f'/api/cluster-groups/{GROUP}/balance-now'
PERMS = ['cluster.config', 'admin.groups', 'cluster.view', 'vm.migrate', 'vm.delete']
CONFINED = ('acl_user', 'pool_user')
WHOLE = ('operator', 'admin')
ARMED = {'cross_cluster_interval': 900, 'cross_cluster_threshold': 20}


@pytest.fixture
def estate(api, seed):
    """Tenant acme with cluster_b and cluster_c in a group of its own, balancer on, no dry run."""
    db = seed.db
    seed.tenant('acme', clusters=['cluster_b', 'cluster_c'])
    for cid in ('cluster_b', 'cluster_c'):
        api.set_manager(cid, api.make_fake_manager(cid))
        db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted, group_id)
                      VALUES (?, ?, '10.0.0.1', 'root@pam', 'x', ?)''', (cid, cid, GROUP))
    db.execute('''INSERT INTO cluster_groups (id, name, description, color, tenant_id, sort_order,
                  created_at, updated_at, cross_cluster_lb_enabled, cross_cluster_dry_run)
                  VALUES (?, 'Acme', '', '#fff', 'acme', 0, '2026-01-01', '2026-01-01', 1, 0)''',
               (GROUP,))
    # one confinement in each member: carol by the VM ACL of guest 299 on cluster_b, paul by
    # a grant on pool_1 of cluster_c
    seed.vm_acl('cluster_b', 299, users=['carol'])
    seed.pool('cluster_c', 'pool_1', 'paul', ['pool.view', 'vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache['cluster_c'] = {'data': {'100:qemu': 'pool_1'},
                                                    'timestamp': time.time(), 'refreshing': False}
    users = {
        'acl_user': seed.user('carol', role='viewer', tenant_id='acme', permissions=PERMS),
        'pool_user': seed.user('paul', role='viewer', tenant_id='acme', permissions=PERMS),
        'operator': seed.user('ops', role='user', tenant_id='acme', permissions=PERMS),
        'admin': seed.user('root', role='admin'),
    }
    return {k: api.as_user(u) for k, u in users.items()}


@pytest.fixture
def runs(monkeypatch):
    """Stands in for the balance run and lists the groups it was started for."""
    started = []
    monkeypatch.setattr(cross_cluster_lb, 'run_cross_cluster_balance_check',
                        lambda group: started.append(group['id']))
    return started


def _balance(client):
    r = client.post(BALANCE, json={})
    gevent.sleep(0.05)      # the run is only spawned by the route: let it get its turn
    return r


def _group(db):
    return dict(db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (GROUP,)))


def _members(db):
    return sorted(r['id'] for r in db.query('SELECT id FROM clusters WHERE group_id = ?', (GROUP,)))


@pytest.mark.parametrize('who', CONFINED)
def test_a_confined_caller_does_not_start_a_group_balance(estate, runs, who):
    r = _balance(estate[who])
    assert runs == [], 'a cross-cluster balance run was started for the confined caller'
    assert r.status_code == 403, r.get_data(as_text=True)


@pytest.mark.parametrize('who', CONFINED)
def test_it_is_the_answer_of_the_single_cluster_trigger(estate, runs, who):
    cid = 'cluster_b' if who == 'acl_user' else 'cluster_c'
    single = estate[who].post(f'/api/clusters/{cid}/balance-now', json={})
    whole = _balance(estate[who])
    assert (whole.status_code, whole.get_json()) == (single.status_code, single.get_json())


def test_the_refusal_is_audited(estate, runs, seed):
    _balance(estate['acl_user'])
    rows = seed.db.query("SELECT details FROM audit_log WHERE action = 'xclb.manual_denied'")
    assert rows and 'confined' in rows[0]['details']


def test_a_confined_caller_is_refused_with_the_balancer_off_as_well(estate, runs, seed):
    seed.db.execute('UPDATE cluster_groups SET cross_cluster_lb_enabled = 0 WHERE id = ?', (GROUP,))
    assert _balance(estate['acl_user']).status_code == 403


@pytest.mark.parametrize('who', WHOLE)
def test_an_unconfined_caller_still_starts_it(estate, runs, who):
    r = _balance(estate[who])
    assert r.status_code == 200, r.get_data(as_text=True)
    assert runs == [GROUP]


def test_a_grant_on_a_cluster_outside_the_group_confines_nobody_here(api, seed, estate, runs):
    seed.vm_acl('cluster_z', 100, users=['ops'])
    r = _balance(estate['operator'])
    assert r.status_code == 200, r.get_data(as_text=True)
    assert runs == [GROUP]


@pytest.mark.parametrize('who', CONFINED)
def test_a_confined_caller_does_not_set_the_balancer(estate, seed, who):
    before = _group(seed.db)
    r = estate[who].put(f'/api/cluster-groups/{GROUP}', json=ARMED)
    assert _group(seed.db) == before, 'the settings were written'
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['error'] == 'Access denied: this action affects the whole cluster'
    assert seed.db.query("SELECT id FROM audit_log WHERE action = 'cluster_group.update_denied'")


@pytest.mark.parametrize('who', CONFINED)
def test_a_confined_caller_still_names_the_folder_and_switches_the_balancer_off(estate, seed, who):
    assert estate[who].put(f'/api/cluster-groups/{GROUP}', json={'name': 'Acme 2'}).status_code == 200
    assert _group(seed.db)['name'] == 'Acme 2'
    assert estate[who].put(f'/api/cluster-groups/{GROUP}',
                           json={'cross_cluster_lb_enabled': False}).status_code == 200
    assert _group(seed.db)['cross_cluster_lb_enabled'] == 0


@pytest.mark.parametrize('who', WHOLE)
def test_an_unconfined_caller_still_sets_the_balancer(estate, seed, who):
    r = estate[who].put(f'/api/cluster-groups/{GROUP}', json={'cross_cluster_interval': 1200})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _group(seed.db)['cross_cluster_interval'] == 1200


@pytest.mark.parametrize('who', CONFINED)
def test_a_confined_caller_does_not_delete_the_group(estate, seed, who):
    r = estate[who].delete(f'/api/cluster-groups/{GROUP}')
    assert seed.db.query_one('SELECT id FROM cluster_groups WHERE id = ?', (GROUP,)) is not None
    assert _members(seed.db) == ['cluster_b', 'cluster_c'], 'the members left the group'
    assert r.status_code == 403, r.get_data(as_text=True)
    assert seed.db.query("SELECT id FROM audit_log WHERE action = 'cluster_group.delete_denied'")


@pytest.mark.parametrize('who', WHOLE)
def test_an_unconfined_caller_still_deletes_the_group(estate, seed, who):
    r = estate[who].delete(f'/api/cluster-groups/{GROUP}')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert seed.db.query_one('SELECT id FROM cluster_groups WHERE id = ?', (GROUP,)) is None
    assert _members(seed.db) == []


def test_a_group_without_members_confines_nobody(estate, seed):
    """With no member there is no cluster to act on, and the tenant check decides alone."""
    seed.db.execute('UPDATE clusters SET group_id = NULL WHERE group_id = ?', (GROUP,))
    r = estate['acl_user'].put(f'/api/cluster-groups/{GROUP}', json=ARMED)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _group(seed.db)['cross_cluster_interval'] == 900

