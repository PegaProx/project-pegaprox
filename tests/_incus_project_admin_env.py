"""What the tests of the project writes of an Incus cluster share (phase 4b): the lab
fake, a manager on it stored and in the registry, the routes of phase 4b opened in the gate
as the gate lists them, an admin, a tenant, the audit rows, and a fault
that strikes a read only once a write went out.

    from _incus_project_admin_env import CID, app_lab, lab, listed  # noqa: F401

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity
from pegaprox.core import incus_projects as pj
from pegaprox.core import incus_routes, incus_storage

CID = 'inc0b3pa'
# the endpoints of the project writes
PROJECT_ENDPOINTS = frozenset((
    'incus_projects.get_project', 'incus_projects.create_project', 'incus_projects.update_project',
    'incus_projects.rename_project', 'incus_projects.delete_project', 'incus_projects.set_project_limits',
))
BASE = f'/api/clusters/{CID}/incus/projects'


@pytest.fixture
def lab():
    """The lab fake with all three members online, and tenant-c: empty, made with the preset."""
    with lab_fake(incus3='Online') as fake:
        fake.add_project('tenant-c', config=dict(pj.CREATE_PRESET), description='made by PegaProx')
        yield fake


@pytest.fixture
def listed(monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | PROJECT_ENDPOINTS)


def connect(db, fake, cid=CID, **ident):
    store(db, cid, fake, trusted_identity(fake, **ident))
    m = manager_from_db(db, cid)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    return m


@pytest.fixture
def app_lab(api, seed, db, lab, listed):
    """(api, manager, fake) with the manager stored and in the registry."""
    m = connect(db, lab)
    api.set_manager(CID, m)
    from pegaprox.core.config import save_config
    save_config()
    yield api, m, lab
    stop_incus_managers(ppglobals.cluster_managers)


@pytest.fixture(autouse=True)
def _no_claims_left():
    yield
    with incus_storage._claims_lock:
        incus_storage._claims.clear()


def admin(api, seed, name='root'):
    return api.as_user(seed.user(name, role='admin'))


def etag_of(client, project):
    """The ETag of a project as the editor reads it."""
    r = client.get(f'{BASE}/{project}')
    assert r.status_code == 200, r.get_json()
    return r.get_json()['etag']


def grants_unread(monkeypatch):
    """The pool grants of the database cannot be read from now on."""
    from pegaprox.core import db as dbmod

    def broken(*_a, **_kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(dbmod.get_db(), 'get_pool_permissions', broken)


def tenant(api, seed, name, grants, cid=CID, **kw):
    """A client signed in as `name`, a user holding the pool grants {project: [permissions]}
    on cluster `cid`: confined in it."""
    from pegaprox.utils import rbac
    user = seed.user(name, role=kw.pop('role', 'user'), permissions=kw.pop('permissions', []), **kw)
    for project, perms in grants.items():
        seed.pool(cid, project, name, perms)
    rbac.invalidate_pool_cache(cid)
    return api.as_user(user)


def audit(db, action):
    """(user, details) of the audit rows of `action`, oldest first."""
    return [(r[0], r[1]) for r in db.conn.execute(
        'SELECT user, details FROM audit_log WHERE action = ? ORDER BY id', (action,)).fetchall()]


def audit_like(db, prefix):
    return [r[0] for r in db.conn.execute(
        'SELECT action FROM audit_log WHERE action LIKE ? ORDER BY id', (prefix + '%',)).fetchall()]


def writes(fake, path=None):
    return [c for c in fake.calls if c.method != 'GET' and (path is None or c.path == path)]


def fail_after(fake, path, after, method='GET', status=500, message='database is locked'):
    """Every `method` of `path` fails with `status` once a call `after` ((method, path)) went
    out: the read-back of a write whose answer was lost, and every read after it until the
    fault is cleared."""
    f = fake.fail(path, kind='status', status=status, message=message, method=method, exact=True, times=None)
    plain = f.matches

    def matches(call):
        return any((c.method, c.path) == after for c in list(fake.calls)) and plain(call)
    f.matches = matches
    return f


def held(name, cid=CID):
    """Whether the project claim of `name` holds (asks its alive() as the next claim would)."""
    return incus_storage._held((cid, pj.PROJECT_CLAIM, name))
