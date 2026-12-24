"""What the tests of the Incus storage, ISO, network and check parts share: a manager on the
lab fake, connected and read once, callers of each kind, and the route gate opened for the
routes these parts answer (as the integrator lists them in core/incus_routes.py).

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity
from pegaprox.core import incus_routes, incus_storage
from pegaprox.core.incus import IncusManager
from pegaprox.core.incus_policy import Caller
from pegaprox.models.tasks import PegaProxConfig

CID = 'inc0s5'
# the endpoints this part answers (routes-S5.txt)
S5_ENDPOINTS = frozenset((
    'vms.get_storage_list_api', 'vms.get_storage_list', 'vms.get_datastores', 'vms.get_datastore_content',
    'vms.delete_datastore_content', 'vms.upload_to_datastore', 'vms.get_iso_list_api', 'vms.get_network_list_api',
    'nodes.get_cluster_networks_api', 'datacenter.get_node_disks_api',
    'incus_infra.pool_options', 'incus_infra.create_pool', 'incus_infra.delete_pool',
    'incus_infra.create_network', 'incus_infra.delete_network', 'incus_infra.connection_check',
))

ADMIN = Caller('admin', 'root', CID)
USER = Caller('user', 'ursula', CID)
CONFINED = Caller('confined', 'carol', CID)
PORTAL = Caller('portal', 'pat', CID)
ELSEWHERE = Caller('admin', 'root', 'inc0other')


def manager(fake, cid=CID, ident=None, **cfg):
    """An IncusManager on `fake`, connected and read once (the db fixture must be active)."""
    config = PegaProxConfig(dict({'name': 'lab', 'host': fake.host, 'api_port': fake.port, 'user': 'pegaprox',
                                  'cluster_type': 'incus'}, **cfg))
    mgr = IncusManager(cid, config, identity=ident or trusted_identity(fake))
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    return mgr


@pytest.fixture
def lab():
    """The lab fake with all three members online."""
    with lab_fake(incus3='Online') as fake:
        yield fake


@pytest.fixture
def mgr(db, lab):
    m = manager(lab)
    yield m
    m.stop()


@pytest.fixture
def listed(monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | S5_ENDPOINTS)


@pytest.fixture
def app_lab(api, seed, db, lab, listed):
    """(api, manager, fake) with the manager stored and in the registry, as a start builds it."""
    store(db, CID, lab, trusted_identity(lab))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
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


def writes(fake):
    """The calls to the fake that are no GET."""
    return [c for c in fake.calls if c.method != 'GET']
