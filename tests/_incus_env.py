"""What the Incus wiring tests share: an identity the protocol fake trusts, stored the way
the add route stores it, and a manager built from the stored row as a start builds it.

    ident = trusted_identity(fake)
    store(db, 'inc0a1b2', fake, ident)
    mgr = manager_from_db(db, 'inc0a1b2')     # build_manager, as app._start_managers does

    with lab_fake() as fake:                  # the lab of 22.12.2026, see seed_lab
        ...

    key = make_ssh_key()                      # phase 3a: the SSH side of the members
    with lab_fake(incus3='Online') as fake, lab_ssh(fake, key) as ssh:
        store(db, 'inc0a1b2', fake, ident, **ssh_row(ssh, key))

    with two_clusters(tmp_path) as two:       # phase 4a: the lab cluster and incus-4, peers
        store(db, 'inc0a1b2', two.a, two.ident_a); store(db, 'inc4c5d6', two.b, two.ident_b)
"""
import contextlib
import time
import types

import gevent

from _incus_fake import GIB, IncusFake
from _incus_fake_xhm import PeerRegistry
from _incus_ssh_fake import IncusSshFake, make_ssh_key  # noqa: F401 (make_ssh_key is for the tests)
from pegaprox.core import incus_identity as idn
from pegaprox.core.managers import build_manager
from pegaprox.models.tasks import PegaProxConfig

# the fingerprints the lab's local images have (incus image list, 23.12.2026)
LAB_IMAGES = {
    'debian/13': ('container', '7b10b4f2124a45e9e7095af5a0b7e39b04ac47bac30d337e1f413237005bb2dc', 105624224,
                  {'architecture': 'amd64', 'description': 'Debian trixie amd64 (20261218_05:24)', 'os': 'Debian',
                   'release': 'trixie', 'serial': '20261218_05:24', 'type': 'squashfs', 'variant': 'default'}),
    'alpine/3.22': ('virtual-machine', '91d756cadf7b6cdc88913f8d8792496a901e2f69e01890546414a9c807eae260', 71697272,
                    {'architecture': 'amd64', 'description': 'Alpine 3.22 amd64 (20261218_13:00)', 'os': 'Alpine',
                     'release': '3.22', 'requirements.secureboot': 'false', 'serial': '20261218_13:00',
                     'type': 'disk-kvm.img', 'variant': 'default'}),
    'alpine-3.22': ('container', '6007fb953443545cc3fa4504b06ac0836a1c74e7a96590da6a061704ed859a48', 3507064,
                    {'architecture': 'amd64', 'description': 'Alpine 3.22 amd64 (20261218_13:00)', 'os': 'Alpine',
                     'release': '3.22', 'requirements.secureboot': 'false', 'serial': '20261218_13:00',
                     'type': 'squashfs', 'variant': 'default'}),
}
LAB_REMOTE = 'https://images.linuxcontainers.org'


def seed_lab(fake, incus3='Offline'):
    """The Incus lab of the phase 2 probes in a fake made with server_name
    'incus-1': members incus-1, incus-2 and incus-3 (no internet; status `incus3`, offline
    by default), projects tenant-a and tenant-b (features.images, profiles and
    storage.volumes off), the dir pool local, incusbr0 (NAT) and incusbr1, the profiles
    default and extra-nic, the local images debian/13 (CT), alpine/3.22 (VM) and alpine-3.22
    (CT), what images.linuxcontainers.org offers, one free 10 GiB disk per member, and the
    instances web1 in default (incus-1) and in tenant-a (incus-2), vm1 (VM with its agent,
    incus-2) and alp1 (incus-3, default + extra-nic). Returns the instances by (project, name)."""
    if fake.server_name != 'incus-1':
        raise ValueError("seed_lab wants IncusFake(server_name='incus-1')")
    fake.version = '7.0.2'
    fake.add_member('incus-2', roles=['database-leader', 'database'])
    fake.set_member('incus-1', roles=['database'])
    fake.add_member('incus-3', status=incus3, internet=False)
    lean = {'features.images': 'false', 'features.profiles': 'false', 'features.storage.volumes': 'false',
            'features.storage.buckets': 'true', 'features.networks': 'false', 'features.networks.zones': 'false'}
    fake.add_project('tenant-a', config=dict(lean))
    fake.add_project('tenant-b', config=dict(lean))
    fake.pools.pop('local', None)
    fake.add_pool('local', driver='dir', config={'source': '/var/lib/incus/storage-pools/local'})
    for m in fake.members.values():
        m['_pools'] = {'local': (3 * GIB, 22 * GIB)}
    fake.networks.clear()
    fake.add_network('eth0', type='physical', managed=False)
    fake.add_network('incusbr0', config={'ipv4.address': '10.61.0.1/24', 'ipv4.nat': 'true', 'ipv6.address': 'none'})
    fake.add_network('incusbr1', config={'ipv4.address': '10.62.0.1/24', 'ipv4.nat': 'false', 'ipv6.address': 'none'})
    fake.add_network('lo', type='loopback', managed=False)
    fake.add_profile('extra-nic', devices={'eth1': {'name': 'eth1', 'network': 'incusbr1', 'type': 'nic'}},
                     description='A second NIC on incusbr1')
    holders = ['incus-1', 'incus-2', 'incus-3']
    for alias, (itype, fp, size, props) in LAB_IMAGES.items():
        img = fake.add_image(alias, itype, fingerprint=fp, size=size, properties=props, members=holders,
                             cached=alias != 'alpine-3.22', auto_update=alias != 'alpine-3.22',
                             update_source={'alias': alias.replace('-', '/'), 'certificate': '',
                                            'protocol': 'simplestreams', 'server': LAB_REMOTE, 'image_type': ''})
        img['profiles'] = ['default']
    for alias in ('debian/13', 'debian/13/cloud', 'alpine/3.22', 'alpine/3.22/cloud'):
        for itype in ('container', 'virtual-machine'):
            fake.add_remote_image(alias, itype, server=LAB_REMOTE, size=(110 if 'debian' in alias else 70) << 20)
    for name in holders:
        fake.add_disk(name, 'sdb', size=10 * GIB)
    deb = {f'image.{k}': v for k, v in LAB_IMAGES['debian/13'][3].items()}
    alp_vm = {f'image.{k}': v for k, v in LAB_IMAGES['alpine/3.22'][3].items()}
    alp_ct = {f'image.{k}': v for k, v in LAB_IMAGES['alpine-3.22'][3].items()}
    out = {}
    out[('default', 'web1')] = fake.add_instance('web1', location='incus-1', config=dict(
        deb, **{'limits.memory': '256MiB', 'volatile.base_image': LAB_IMAGES['debian/13'][1]}))
    out[('tenant-a', 'web1')] = fake.add_instance('web1', project='tenant-a', location='incus-2', config=dict(
        deb, **{'volatile.base_image': LAB_IMAGES['debian/13'][1]}))
    out[('default', 'vm1')] = fake.add_instance('vm1', itype='virtual-machine', location='incus-2', agent=True,
                                                config=dict(alp_vm, **{
                                                    'limits.memory': '384MiB', 'security.secureboot': 'false',
                                                    'volatile.base_image': LAB_IMAGES['alpine/3.22'][1]}))
    out[('default', 'alp1')] = fake.add_instance('alp1', location='incus-3', profiles=('default', 'extra-nic'),
                                                 config=dict(alp_ct, **{
                                                     'volatile.base_image': LAB_IMAGES['alpine-3.22'][1]}))
    return out


def lab_fake(incus3='Offline', **kw):
    """An IncusFake seeded with seed_lab (not started: use it as a context manager)."""
    fake = IncusFake(server_name='incus-1', version='7.0.2', **kw)
    seed_lab(fake, incus3=incus3)
    return fake


LAB_ADDRESSES = {'incus-1': '192.168.1.61:8443', 'incus-2': '192.168.1.62:8443', 'incus-3': '192.168.1.63:8443',
                 'incus-4': '192.168.1.64:8443'}


def seed_incus4(fake):
    """The standalone incus-4 of phase 4 (VM 9204, 26.12.2026) in a fake made with
    server_name='incus-4', clustered=False: Incus 7.0.2, the dir pool local, incusbr0
    10.64.0.1/24 with NAT, the default profile (root on local, eth0 on incusbr0), no guests."""
    fake.version = '7.0.2'
    fake.pools.pop('local', None)
    fake.add_pool('local', driver='dir', config={'source': '/var/lib/incus/storage-pools/local'})
    fake.networks.clear()
    fake.add_network('eth0', type='physical', managed=False)
    fake.add_network('incusbr0', config={'ipv4.address': '10.64.0.1/24', 'ipv4.nat': 'true', 'ipv6.address': 'none'})
    fake.add_network('lo', type='loopback', managed=False)
    return fake


@contextlib.contextmanager
def two_clusters(workdir=None, incus3='Online'):
    """Two Incus servers that are peers for a move (MK Dec 2026, phase 4a): .a the lab cluster
    (seed_lab, incus-3 `incus3`), .b the standalone incus-4 (seed_incus4), both started, both
    writing real backup tarballs (into workdir/a and workdir/b when given), and .peers, the
    registry their dials go through: the lab addresses (LAB_ADDRESSES) and each fake's own
    address land on that fake. .ident_a and .ident_b are identities each trusts (unrestricted),
    for store(). A test blocks a dial with two.peers.block('192.168.1.64:8443')."""
    a = lab_fake(incus3=incus3)
    b = seed_incus4(IncusFake(server_name='incus-4', clustered=False, version='7.0.2'))
    for fake, sub in ((a, 'a'), (b, 'b')):
        fake.real_backups = True
        if workdir is not None:
            fake.workdir = str(workdir) + '/' + sub
    with a, b:
        peers = PeerRegistry()
        peers.add(a)
        peers.add(b)
        for member in ('incus-1', 'incus-2', 'incus-3'):
            peers.add(a, LAB_ADDRESSES[member])
        peers.add(b, LAB_ADDRESSES['incus-4'])
        yield types.SimpleNamespace(a=a, b=b, peers=peers, ident_a=trusted_identity(a), ident_b=trusted_identity(b))


def lab_ssh(fake, key, **kw):
    """The SSH side of the lab's members (MK Dec 2026, phase 3a): the user debian with `key`
    (make_ssh_key()) and sudo without password, as the genericcloud images have it; incus-3
    has no internet. Linked to `fake`: a reboot takes the member Offline there. Not started:
    use it as a context manager."""
    ssh = IncusSshFake(incus=fake, user='debian', authorized=[key.public], **kw)
    for name, m in ssh.members.items():
        m.internet = bool((fake.members.get(name) or {}).get('_internet', True))
    return ssh


def ssh_row(ssh, key, user='debian'):
    """The SSH fields of a cluster row (store(..., **ssh_row(ssh, key))): the stored key and
    login, and node_endpoints that send each member's SSH to its port on the SSH fake."""
    return {'ssh_user': user, 'ssh_key': key.private, 'ssh_port': 22, 'node_endpoints': ssh.node_endpoints()}


def trusted_identity(fake, name='pegaprox', restricted=False, projects=()):
    """A fresh key and certificate the fake trusts, as db.incus_get_identity returns one."""
    ident = idn.generate_identity(name)
    fake.trust(ident.cert_pem, name=name, restricted=restricted, projects=projects)
    return {'cert_name': name, 'client_cert_pem': ident.cert_pem, 'client_key_pem': ident.key_pem,
            'server_cert_pem': fake.cert_pem, 'server_fingerprint': fake.fingerprint,
            'restricted': restricted, 'projects': list(projects)}


def store(db, cid, fake, ident, name='lab', **row):
    db.incus_save_identity(cid, ident['client_cert_pem'], ident['client_key_pem'], ident['server_cert_pem'],
                           ident['server_fingerprint'], cert_name=ident['cert_name'],
                           restricted=ident['restricted'], projects=ident['projects'])
    db.save_cluster(cid, dict({'name': name, 'host': fake.host, 'api_port': fake.port,
                               'user': ident['cert_name'], 'pass': '', 'cluster_type': 'incus',
                               'ssl_verification': True}, **row))


def manager_from_db(db, cid):
    row = db.get_cluster(cid)
    return build_manager(cid, PegaProxConfig(row), row['cluster_type'])


def wait_for(cond, timeout=10.0):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            return False
        gevent.sleep(0.02)
    return True


def stop_incus_managers(registry):
    for mgr in list(registry.values()):
        if getattr(mgr, 'cluster_type', None) == 'incus' and hasattr(mgr, 'stop_event'):
            mgr.stop()
