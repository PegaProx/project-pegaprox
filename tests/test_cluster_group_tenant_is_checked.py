"""An admin gives a group a tenant that exists, and never the default tenant.

Create and update stored the tenant_id an admin sent as it came. The default tenant is the
one that sees every cluster: its accounts without clusters of their own get all of them
only while no group names it (rbac._role_clusters), and one group of its own cuts them down
to that group's clusters. An id that names no tenant went to the database as well, where
only the foreign key on cluster_groups.tenant_id stopped it, with a 500.

Both routes now refuse the default tenant and an unknown one, and a tenant table that
cannot be read refuses the write instead of letting it through. Empty or null is a global
group, as before. A group that has the default tenant from before keeps it through an
edit, so nobody's clusters change with an upgrade; the start of the server names such
groups in the log. MK
"""
import logging

import pytest

ACME = 'acme'


@pytest.fixture
def estate(api, seed):
    # every install has the default tenant row (rbac.load_tenants makes it on the first start)
    seed.tenant('default', clusters=[])
    seed.tenant(ACME, clusters=[])
    db = seed.db
    for cid in ('c1', 'c2'):
        db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                      VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (cid, cid))
    db.execute('''INSERT INTO cluster_groups (id, name, description, color, tenant_id,
                  sort_order, created_at, updated_at)
                  VALUES ('g1', 'Lab', '', '#fff', NULL, 0, '2026-01-01', '2026-01-01')''')
    db.execute("UPDATE clusters SET group_id = 'g1' WHERE id = 'c1'")
    db.conn.commit()
    return db


@pytest.fixture
def admin(api, seed, estate):
    return api.as_user(seed.user('root', role='admin'))


def _tenant_of(db, gid):
    row = db.query_one('SELECT tenant_id FROM cluster_groups WHERE id = ?', (gid,))
    return row['tenant_id'] if row else 'missing'


def _names(db):
    return sorted(r['name'] for r in db.query('SELECT name FROM cluster_groups'))


def _tenants_unreadable(monkeypatch):
    from pegaprox.core.db import PegaProxDB

    def boom(self):
        raise RuntimeError('tenants table unreadable')
    monkeypatch.setattr(PegaProxDB, 'get_all_tenants', boom)


def _clusters_of_a_default_tenant_user(seed):
    import pegaprox.utils.rbac as rbac
    rbac.tenants_db = {}
    return rbac.get_user_clusters(seed.user('dora', role='user'))


# -- create ----------------------------------------------------------------------------------

def test_a_new_group_cannot_have_the_default_tenant(admin, estate):
    r = admin.post('/api/cluster-groups', json={'name': 'Dflt', 'tenant_id': 'default'})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert 'every cluster' in r.get_json()['error']
    assert _names(estate) == ['Lab']


def test_a_new_group_cannot_have_a_tenant_that_does_not_exist(admin, estate):
    r = admin.post('/api/cluster-groups', json={'name': 'Ghost', 'tenant_id': 'no_such_tenant'})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert _names(estate) == ['Lab']


@pytest.mark.parametrize('value', [['acme'], 7, {'id': 'acme'}], ids=['list', 'number', 'dict'])
def test_a_tenant_that_is_no_id_is_refused(admin, estate, value):
    r = admin.post('/api/cluster-groups', json={'name': 'Odd', 'tenant_id': value})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert _names(estate) == ['Lab']


def test_unreadable_tenants_refuse_a_new_group(admin, estate, monkeypatch):
    _tenants_unreadable(monkeypatch)

    r = admin.post('/api/cluster-groups', json={'name': 'Acme', 'tenant_id': ACME})

    assert r.status_code == 503, r.get_data(as_text=True)
    assert _names(estate) == ['Lab']


def test_a_new_group_of_a_real_tenant_is_made(admin, estate):
    r = admin.post('/api/cluster-groups', json={'name': 'Acme', 'tenant_id': ACME})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _tenant_of(estate, r.get_json()['id']) == ACME


@pytest.mark.parametrize('body', [{}, {'tenant_id': None}, {'tenant_id': ''}], ids=['absent', 'null', 'empty'])
def test_no_tenant_is_a_global_group(admin, estate, body):
    r = admin.post('/api/cluster-groups', json={'name': 'Everyone', **body})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _tenant_of(estate, r.get_json()['id']) is None


def test_no_tenant_needs_no_tenant_table(admin, estate, monkeypatch):
    """A global group asks nothing of the tenants, an unreadable table does not stop it."""
    _tenants_unreadable(monkeypatch)

    r = admin.post('/api/cluster-groups', json={'name': 'Everyone', 'tenant_id': None})

    assert r.status_code == 200, r.get_data(as_text=True)


# -- update ----------------------------------------------------------------------------------

def test_a_group_cannot_be_given_the_default_tenant(admin, estate):
    r = admin.put('/api/cluster-groups/g1', json={'name': 'Lab', 'tenant_id': 'default'})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert 'every cluster' in r.get_json()['error']
    assert _tenant_of(estate, 'g1') is None


def test_the_default_tenant_keeps_every_cluster(admin, estate, seed):
    """What the refusal is for: without it this account is left with c1, the group's one."""
    admin.put('/api/cluster-groups/g1', json={'name': 'Lab', 'tenant_id': 'default'})

    assert _clusters_of_a_default_tenant_user(seed) is None


def test_a_group_cannot_be_given_a_tenant_that_does_not_exist(admin, estate):
    r = admin.put('/api/cluster-groups/g1', json={'name': 'Lab', 'tenant_id': 'no_such_tenant'})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert _tenant_of(estate, 'g1') is None


def test_unreadable_tenants_refuse_a_new_tenant_for_a_group(admin, estate, monkeypatch):
    _tenants_unreadable(monkeypatch)

    r = admin.put('/api/cluster-groups/g1', json={'name': 'Lab', 'tenant_id': ACME})

    assert r.status_code == 503, r.get_data(as_text=True)
    assert _tenant_of(estate, 'g1') is None


def test_a_group_is_given_a_real_tenant_and_taken_back(admin, estate):
    assert admin.put('/api/cluster-groups/g1', json={'name': 'Lab', 'tenant_id': ACME}).status_code == 200
    assert _tenant_of(estate, 'g1') == ACME

    assert admin.put('/api/cluster-groups/g1', json={'name': 'Lab', 'tenant_id': None}).status_code == 200
    assert _tenant_of(estate, 'g1') is None


# -- a group that has the default tenant from before -------------------------------------------

@pytest.fixture
def old_default_group(estate):
    estate.execute("UPDATE cluster_groups SET tenant_id = 'default' WHERE id = 'g1'")
    estate.conn.commit()
    return estate


@pytest.mark.parametrize('body', [{'name': 'Lab 2', 'tenant_id': 'default'}, {'name': 'Lab 2'}],
                         ids=['sent-back', 'left-out'])
def test_an_old_default_group_keeps_its_tenant_through_an_edit(admin, old_default_group, seed, body):
    """The settings dialog sends the whole group back, its tenant included."""
    r = admin.put('/api/cluster-groups/g1', json=body)

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _tenant_of(old_default_group, 'g1') == 'default'
    # who sees what is as it was before the edit
    assert _clusters_of_a_default_tenant_user(seed) == ['c1']


def test_an_old_default_group_can_be_made_global(admin, old_default_group, seed):
    r = admin.put('/api/cluster-groups/g1', json={'name': 'Lab', 'tenant_id': None})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _tenant_of(old_default_group, 'g1') is None
    assert _clusters_of_a_default_tenant_user(seed) is None


def test_the_start_names_the_old_default_groups(old_default_group, caplog):
    with caplog.at_level(logging.WARNING):
        old_default_group._init_db()

    said = [r.getMessage() for r in caplog.records if 'default tenant' in r.getMessage()]
    assert len(said) == 1 and "'Lab'" in said[0], said


def test_the_start_says_nothing_without_one(estate, caplog):
    with caplog.at_level(logging.WARNING):
        estate._init_db()

    assert not [r for r in caplog.records if 'default tenant' in r.getMessage()]
