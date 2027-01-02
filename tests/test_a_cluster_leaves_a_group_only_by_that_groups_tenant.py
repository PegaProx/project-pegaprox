"""Only who manages a group may take a cluster out of it.

The group a cluster sits in is an access grant: _role_clusters gives the cluster to the
group's tenant. assign_cluster_to_group checked that the caller's tenant owns the cluster
and that the target group is the caller's, but looked at the group the cluster was in only
to word the audit line, and then overwrote it. With a cluster shared by two tenants, a
group delegate of one tenant moved it out of the other tenant's group, into its own or into
none: the other tenant was cut off on the spot and could not move it back. Leaving a global
group is admin-only for a tenant-scoped caller, as entering one is (#986).
"""
import pytest

from pegaprox.utils.rbac import get_user_clusters
from tests.conftest import make_fake_manager


@pytest.fixture
def estate(api, seed):
    seed.tenant('tenant_a', clusters=['cluster_1'])
    seed.tenant('tenant_b', clusters=[])
    api.set_manager('cluster_1', make_fake_manager('cluster_1'))
    db = seed.db
    db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                  VALUES ('cluster_1', 'cluster_1', '10.0.0.1', 'root@pam', 'x')''')
    for gid, name, tid in (('g_a', 'Tenant A', 'tenant_a'),
                           ('g_a2', 'Tenant A too', 'tenant_a'),
                           ('g_b', 'Tenant B', 'tenant_b'),
                           ('g_glob', 'Global', None)):
        db.execute('''INSERT INTO cluster_groups (id, name, description, color, tenant_id,
                      sort_order, created_at, updated_at)
                      VALUES (?, ?, '', '#fff', ?, 0, '2026-01-01', '2026-01-01')''',
                   (gid, name, tid))
    return db


def _put_in(db, gid):
    db.execute("UPDATE clusters SET group_id = ? WHERE id = 'cluster_1'", (gid,))


def _group_of(db):
    return db.query_one("SELECT group_id FROM clusters WHERE id = 'cluster_1'")['group_id']


def _assign(api, user, gid):
    return api.as_user(user).put('/api/clusters/cluster_1/group', json={'group_id': gid})


def _tenant_admin(seed):
    return seed.user('tom', role='user', tenant_id='tenant_a', permissions=['admin.groups'])


@pytest.mark.parametrize('target', ['g_a', None])
def test_a_tenant_cannot_take_a_shared_cluster_out_of_another_tenants_group(api, seed, estate, target):
    _put_in(estate, 'g_b')
    bea = seed.user('bea', role='user', tenant_id='tenant_b')

    r = _assign(api, _tenant_admin(seed), target)

    assert _group_of(estate) == 'g_b', 'the cluster is no longer in the other tenant\'s group'
    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'cluster_1' in get_user_clusters(bea), 'the other tenant no longer has the cluster'


@pytest.mark.parametrize('target', ['g_a', None])
def test_a_tenant_cannot_take_its_cluster_out_of_a_global_group(api, seed, estate, target):
    _put_in(estate, 'g_glob')
    r = _assign(api, _tenant_admin(seed), target)
    assert _group_of(estate) == 'g_glob'
    assert r.status_code == 403, r.get_data(as_text=True)


def test_the_refusal_is_audited_by_the_groups_id(api, seed, estate):
    _put_in(estate, 'g_b')
    _assign(api, _tenant_admin(seed), 'g_a')
    rows = [r['details'] for r in
            estate.query("SELECT details FROM audit_log WHERE action = 'cluster.group_assign_denied'")]
    assert len(rows) == 1 and 'g_b' in rows[0], rows
    assert 'Tenant B' not in rows[0], 'the row names a group the caller is not shown'


def test_a_tenant_still_moves_a_cluster_between_its_own_groups(api, seed, estate):
    tom = _tenant_admin(seed)
    assert _assign(api, tom, 'g_a').status_code == 200
    assert _assign(api, tom, 'g_a2').status_code == 200
    assert _group_of(estate) == 'g_a2'
    assert _assign(api, tom, None).status_code == 200
    assert _group_of(estate) is None


def test_an_admin_takes_a_cluster_out_of_any_group(api, seed, estate):
    root = seed.user('root', role='admin')
    for gid in ('g_b', 'g_glob'):
        _put_in(estate, gid)
        assert _assign(api, root, 'g_a').status_code == 200
        assert _group_of(estate) == 'g_a'


def test_the_default_tenant_stays_out_of_a_tenants_group_on_this_side_too(api, seed, estate):
    """Unscoped is no free pass: out of a global group, never out of a tenant's."""
    dora = seed.user('dora', role='user', permissions=['admin.groups'])
    _put_in(estate, 'g_b')
    assert _assign(api, dora, None).status_code == 403
    assert _assign(api, dora, 'g_glob').status_code == 403
    assert _group_of(estate) == 'g_b'
    _put_in(estate, 'g_glob')
    assert _assign(api, dora, None).status_code == 200
    assert _group_of(estate) is None
