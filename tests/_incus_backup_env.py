"""What the tests of the Incus backups share (core/incus_backups.py, api/incus_backups_api.py
and the backup arms of api/vms.py): a manager on the lab fake, connected and read once, the
callers of each kind and the routes let through the gate as the integrator lists them.

MK Dec 2026 (#542, phase 3a)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity, wait_for  # noqa: F401
from pegaprox.core import incus_backups, incus_routes, incus_storage
from pegaprox.core.incus import IncusManager
from pegaprox.core.incus_policy import Caller
from pegaprox.models.tasks import PegaProxConfig

CID = 'inc0bak5'
MIB = 1 << 20
# routes-A5.txt, and the backup arms of api/vms.py (routes-A2.txt)
A5_ENDPOINTS = frozenset(('incus_backups.export_backup', 'incus_backups.import_backup'))
VMS_ENDPOINTS = frozenset(('vms.get_vm_backups', 'vms.create_vm_backup', 'vms.delete_vm_backup'))
IMPORT_ENDPOINT = 'incus_backups.import_backup'

ADMIN = Caller('admin', 'root', CID)
OTHER_ADMIN = Caller('admin', 'alice', CID)
USER = Caller('user', 'ursula', CID)
CONFINED = Caller('confined', 'carol', CID)
PORTAL = Caller('portal', 'pat', CID)
ELSEWHERE = Caller('admin', 'root', 'inc0other')
SCHEDULER = Caller('admin', 'scheduler', CID)


def manager(fake, cid=CID, ident=None, **cfg):
    """An IncusManager on `fake`, connected and read once (the db fixture must be active)."""
    config = PegaProxConfig(dict({'name': 'lab', 'host': fake.host, 'api_port': fake.port, 'user': 'pegaprox',
                                  'cluster_type': 'incus'}, **cfg))
    mgr = IncusManager(cid, config, identity=ident or trusted_identity(fake))
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    return mgr


def vmid_of(mgr, name, project='default'):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r.get('project', 'default') == project)


def writes(fake):
    return [c for c in fake.calls if c.method != 'GET']


@pytest.fixture
def lab():
    """The lab fake with all three members online."""
    with lab_fake(incus3='Online') as fake:
        # MK Dec 2026 - phase 4a: an import reads the room where Incus spools it (import_space);
        # here each member's backups volume on the pool, read over REST, as these tests have no SSH
        for member in fake.members:
            fake.set_spool(member, backups_volume='local/backups')
        yield fake


@pytest.fixture
def mgr(db, lab):
    m = manager(lab)
    yield m
    m.stop()


@pytest.fixture
def listed(monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | A5_ENDPOINTS | VMS_ENDPOINTS)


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
def _go_like_sockets(monkeypatch):
    """The fake's connections with TCP_NODELAY, as Go sets it on every connection of incusd.
    Without it a tarball of the fake goes out in records of 16 KiB that Nagle holds until
    the delayed ACK of the one before: some connections then carry 16 KiB per 0.14 s, and
    a test of a large export or import waits for that, not for PegaProx."""
    import socket

    import _incus_fake
    real = _incus_fake._Handler.setup

    def setup(self):
        try:
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        real(self)
    monkeypatch.setattr(_incus_fake._Handler, 'setup', setup)


@pytest.fixture(autouse=True)
def _nothing_held_after():
    yield
    with incus_storage._claims_lock:
        incus_storage._claims.clear()
    with incus_backups._exports_lock:
        incus_backups._exports.clear()
