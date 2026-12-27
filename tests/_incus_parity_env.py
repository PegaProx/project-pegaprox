"""What the tests of the parity routes of Incus phase 4b share: the lab fake, a
manager on it stored and in the registry as a start builds it, the routes of phase 4b opened
in the gate as it lists them, an admin, a tenant with a grant on a
project, the audit rows, a full /1.0/resources document, and two answers the protocol fake
does not give yet.

    from _incus_parity_env import CID, app_lab, lab, listed  # noqa: F401

Fake pieces of this file (until tests/_incus_fake.py has them):
  serve_resources(fake, docs)   GET /1.0/resources?target=<m> answers docs[m], the whole
                                api.Resources document (shared/api/resource.go of 7.0.2)
  used_by_with_profiles(fake)   a network's used_by names a guest whose NIC comes from a
                                profile, as Incus does (internal/server/network/
                                network_utils.go:126, ExpandInstanceDevices); the fake counts
                                the local devices only

MK Dec 2026 (#542)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake_ws import _inst_url, _sync
from pegaprox.core import incus_routes, incus_storage

CID = 'inc0b5pr'
# the endpoints of the parity routes
PARITY_ENDPOINTS = frozenset((
    'costs.cluster_summary', 'costs.per_vm', 'history.get_vm_migration_history', 'topology.topology',
    'clusters.repin_cluster_host_keys', 'incus_cluster.rotate_identity', 'incus_cluster.clear_old_certificate',
    'incus_cluster.member_hardware',
))


@pytest.fixture
def lab():
    """The lab fake with all three members online."""
    with lab_fake(incus3='Online') as fake:
        yield fake


@pytest.fixture
def listed(monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | PARITY_ENDPOINTS)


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


def tenant(api, seed, name, grants, cid=CID, **kw):
    """A client signed in as `name`, a user holding the pool grants {project: [permissions]}
    on cluster `cid`: confined in it."""
    from pegaprox.utils import rbac
    user = seed.user(name, role=kw.pop('role', 'user'), permissions=kw.pop('permissions', []), **kw)
    for project, perms in grants.items():
        seed.pool(cid, project, name, perms)
    rbac.invalidate_pool_cache(cid)
    return api.as_user(user)


def vmid(mgr, name, project='default'):
    return mgr._cache['guest_keys'][(project, name)]


def audit(db, action):
    """(user, details) of the audit rows of `action`, oldest first."""
    return [(r[0], r[1]) for r in db.conn.execute(
        'SELECT user, details FROM audit_log WHERE action = ? ORDER BY id', (action,)).fetchall()]


def writes(fake):
    return [c for c in fake.calls if c.method != 'GET']


# -- /1.0/resources, whole -----------------------------------------------------------------

def full_resources(member, gpus=1, nics=1, ports=2, disks=1, usb=1, pci=1, text=None):
    """An api.Resources document of one member (field names of shared/api/resource.go,
    Incus 7.0.2). text: a long string put into the names, to see them cut."""
    name = text or f'Fake CPU of {member}'
    return {
        'cpu': {'architecture': 'x86_64', 'total': 8, 'sockets': [{
            'socket': 0, 'name': name, 'vendor': 'AuthenticAMD', 'frequency': 3000, 'frequency_minimum': 400,
            'frequency_turbo': 4500, 'cache': [{'level': 1, 'type': 'Data', 'size': 32768}],
            'cores': [{'core': c, 'die': 0, 'frequency': 3000, 'flags': ['sse4_2'],
                       'threads': [{'id': 2 * c + t, 'numa_node': 0, 'thread': t, 'online': True, 'isolated': False}
                                   for t in range(2)]} for c in range(4)]}]},
        'memory': {'nodes': [{'numa_node': 0, 'hugepages_used': 0, 'hugepages_total': 0, 'used': 4 << 30,
                              'total': 16 << 30}],
                   'hugepages_total': 4, 'hugepages_used': 1, 'hugepages_size': 2 << 20,
                   'used': 4 << 30, 'total': 16 << 30},
        'gpu': {'total': gpus, 'cards': [{
            'driver': 'nvidia', 'driver_version': '550.1', 'numa_node': 0, 'pci_address': f'0000:0{i % 10}:00.0',
            'vendor': 'NVIDIA Corporation', 'vendor_id': '10de', 'product': 'GA102', 'product_id': '2204',
            'nvidia': {'uuid': 'GPU-secret-uuid', 'brand': 'GeForce', 'model': 'RTX'}} for i in range(gpus)]},
        'network': {'total': nics, 'cards': [{
            'driver': 'virtio_net', 'driver_version': '1.0.0', 'numa_node': 0, 'pci_address': f'0000:00:1{i % 10}.0',
            'vendor': 'Red Hat, Inc.', 'vendor_id': '1af4', 'product': 'Virtio network device', 'product_id': '1000',
            'firmware_version': '',
            'ports': [{'id': f'enp{i}s{p}', 'address': f'bc:24:11:00:{i % 256:02x}:{p % 256:02x}', 'port': p,
                       'protocol': 'ethernet', 'auto_negotiation': False, 'link_detected': p == 0,
                       'link_speed': 10000, 'link_duplex': 'full'} for p in range(ports)]} for i in range(nics)]},
        'storage': {'total': disks, 'disks': [{
            'id': f'sd{i}', 'device': f'8:{i}', 'model': 'QEMU HARDDISK', 'type': 'scsi', 'read_only': False,
            'size': 24 << 30, 'removable': False, 'wwn': f'0x5000{i:04d}', 'numa_node': 0, 'device_path': 'pci-x',
            'block_size': 512, 'firmware_version': '2.5+', 'rpm': 0, 'serial': f'drive-scsi{i}',
            'device_id': f'scsi-{i}', 'partitions': []} for i in range(disks)]},
        'usb': {'total': usb, 'devices': [{
            'bus_address': 1, 'device_address': i + 2, 'serial': 'usb-serial', 'vendor': 'QEMU', 'vendor_id': '0627',
            'product': 'QEMU USB Tablet', 'product_id': '0001', 'speed': 480.0,
            'interfaces': [{'class': 'HID', 'class_id': 3, 'driver': 'usbhid', 'driver_version': '6.12',
                            'number': 0, 'subclass': 'None', 'subclass_id': 0}]} for i in range(usb)]},
        'pci': {'total': pci, 'devices': [{
            'driver': 'virtio-pci', 'driver_version': '', 'numa_node': 0, 'pci_address': f'0000:00:{i % 32:02x}.0',
            'vendor': 'Red Hat, Inc.', 'vendor_id': '1af4', 'product': 'Virtio block device', 'product_id': '1001',
            'iommu_group': i, 'vpd': {}} for i in range(pci)]},
        'system': {'uuid': '4c4c4544-0000-1010-8000-b4c04f000000', 'vendor': 'QEMU', 'product': 'Standard PC',
                   'family': 'pc', 'version': 'pc-q35-9.0', 'sku': 'sku-1', 'serial': 'system-serial',
                   'type': 'virtual-machine',
                   'firmware': {'vendor': 'SeaBIOS', 'date': '04/01/2014', 'version': '1.16.3'},
                   'chassis': {'vendor': 'QEMU', 'type': 'Other', 'serial': 'chassis-serial', 'version': '9.0'},
                   'motherboard': {'vendor': 'QEMU', 'product': 'Q35', 'serial': 'board-serial', 'version': '1'}},
        'load': {'processes': 200, 'average_1min': 0.1, 'average_5min': 0.2, 'average_10min': 0.3},
        'serial': {'total': 0, 'devices': []},
    }


def serve_resources(fake, docs):
    """GET /1.0/resources?target=<member> answers docs[member] (the fake keeps its own answer,
    and its refusals, for any other member)."""
    own = fake._resources

    def resources(call, caller, rest):
        target = call.query.get('target')
        if not rest and call.method == 'GET' and target in docs:
            return _sync(docs[target])
        return own(call, caller, rest)
    fake._resources = resources
    return docs


def used_by_with_profiles(fake):
    """A network's used_by names the guests whose NIC on it comes from one of their
    profiles too, as Incus expands the devices of an instance with its profiles there."""
    own = fake._net_used_by

    def used_by(name):
        out = list(own(name))
        for inst in list(fake.instances.values()):
            url = _inst_url(inst)
            if url in out:
                continue
            devices = {}
            for pname in inst.get('profiles') or ():
                prof = fake.profiles.get((fake._profile_project(inst['project']), pname))
                devices.update((prof or {}).get('devices') or {})
            devices.update(inst.get('devices') or {})
            if any(d.get('type') == 'nic' and (d.get('network') == name or d.get('parent') == name)
                   for d in devices.values()):
                out.append(url)
        return out
    fake._net_used_by = used_by
