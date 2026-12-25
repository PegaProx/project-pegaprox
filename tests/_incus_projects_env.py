"""What the tests of the projects of an Incus cluster as pools share (phase 3b, B2): the lab
fake, a manager on it stored and in the registry as a start builds it, the routes of the
projects opened in the gate as the integrator lists them (routes-B2.txt), and tenants with
a grant on a project.

    from _incus_projects_env import CID, app_lab, lab, listed, tenant, vmid  # noqa: F401

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity
from pegaprox.core import incus_routes

CID = 'inc0b2pj'
# the endpoints of B2 (routes-B2.txt)
B2_ENDPOINTS = frozenset((
    'users.get_cluster_pools', 'users.get_pool_details', 'users.get_pool_permissions_api',
    'users.add_pool_permission_api', 'users.delete_pool_permission_api', 'users.get_all_pool_permissions_api',
    'users.refresh_pool_cache_api', 'incus_projects.get_project_limits', 'incus_projects.get_create_projects',
))


@pytest.fixture
def lab():
    """The lab fake with all three members online."""
    with lab_fake(incus3='Online') as fake:
        yield fake


@pytest.fixture
def listed(monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | B2_ENDPOINTS)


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


def vmid(mgr, name, project='default'):
    return mgr._cache['guest_keys'][(project, name)]


def tenant(api, seed, name, grants, cid=CID, **kw):
    """A client signed in as `name`, a user with vm.create beside its role, holding the pool
    grants {project: [permissions]} on cluster `cid`."""
    from pegaprox.utils import rbac
    user = seed.user(name, role=kw.pop('role', 'user'), permissions=kw.pop('permissions', ['vm.create']), **kw)
    for project, perms in grants.items():
        seed.pool(cid, project, name, perms)
    rbac.invalidate_pool_cache(cid)
    return api.as_user(user)


def posts(fake, path='/1.0/instances'):
    return [c for c in fake.calls if c.method == 'POST' and c.path == path]
