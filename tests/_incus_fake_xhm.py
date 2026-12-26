"""The moves of phase 4a for the Incus protocol fake (tests/_incus_fake.py): two fakes as
peers for a pull, the pool move, the custom volume move, real backup tarballs and the place
an import spools to; and the Proxmox VE side a move talks to (a node over SSH, the qm and pct
REST calls). Import IncusFake from _incus_fake, not this module's mixin.

    peers = PeerRegistry()
    with IncusFake('incus-1', version='7.0.2') as a, IncusFake('incus-4', clustered=False) as b:
        peers.add(a); peers.add(b, '192.168.1.64:8443')       # b answers there for a dial
        a.set_rootfs('web1', [entry('etc', 'dir'), ...])     # what a guest holds
        a.real_backups = True                                # backups are tarballs as 7.0.2 writes
        a.set_spool('incus-1', free=1 << 30)                 # room where an import spools
        peers.block('192.168.1.64:8443')                     # 8443 closed for a dial

    pve = PveCluster(['pve2', 'pve3'], workdir=tmp_path)    # REST of a PVE cluster, a node stub each
    pve.add_vm(100, node='pve2', disk=Block(1 << 20), bios='seabios')
    pve.patch(monkeypatch, xhm)                              # _connect_ssh, _pve_node_exec, ...

Records: pulls (one per target create from a migration source), pool_moves, volume_moves,
spools (one per import body: member, bytes, place, refused), migrations (the source halves);
PveCluster.calls (REST), PveCluster.runs (every node command, argv as bash splits it, with the
stdin bytes it got).

What it speaks, read in lxc/incus v7.0.2 (cmd/incusd/instance_post.go, instances_post.go
createFromMigration and createFromBackup, migrate_instance.go, migration_connection.go,
storage_volumes.go storagePoolVolumePost) and probed on the lab (Incus 7.0.2, 26.12.2026,
the texts verbatim), MK Dec 2026:
  * the source half of a pull: POST /1.0/instances/<n> {migration: true, live, instance_only}
    without target, pool or project: a websocket operation "Migrating instance", may_cancel,
    its control and fs secrets only in the 202 (a GET shows metadata {}); a backup does not
    refuse it, a running guest neither (live false); a running container with live and no
    CRIU 500 (CRIU_TEXT). Nobody dials in within pull_wait seconds (30 in Incus): Failure 400
    PULL_WAIT_TEXT. DELETE cancels it (Cancelled 401), the guest stays as it was
  * its websocket GET /1.0/operations/<id>/websocket?secret= needs no trusted certificate:
    the secret is the key. None 400 "Missing migration source secret", a wrong one 403
    "Invalid migration source secret", one that connected 409 (Connection already
    established); the operation ended 500 "Only running operations can be connected"
  * the target half: POST /1.0/instances {source: {type: migration, mode: pull, operation:
    <url of the source operation>, certificate: <the source server's PEM>, secrets: {control,
    fs}, instance_only}}: mode other than pull and push 501 'Mode "x" not implemented', an
    architecture that is none 400 "Architecture isn't supported: x", no name check up front:
    a taken one 500 'Failed creating instance record: Instance "x" already exists', a missing
    secret 500 'Expected "control" connection secret missing from migration sink target
    request', a certificate that is no PEM 500 "Failed setting up websocket dialer for
    migration sink connections: Failed PEM decoding certificate". A root pool the target lacks
    is quietly replaced by the pool of a profile, else the only pool, else 400 "Can't find a
    storage pool for the instance to use". Then a task "Creating instance" whose record exists
    at once and goes on a failure; the target dials the source (TLS pinned to the certificate,
    no client certificate): a dial that fails ends it 'Error transferring instance data: Failed
    waiting for migration control connection on target: <why>' with Go's why: "dial tcp
    <address>: connect: connection refused", "... i/o timeout", "tls: failed to verify
    certificate: x509: certificate signed by unknown authority", "websocket: bad handshake"
    (read in the source, not probed). The new guest has the config, devices and profiles of
    the request (a new volatile.uuid unless it names one), the snapshots unless instance_only,
    the content of the source; stopped unless start
  * the pool move: POST /1.0/instances/<n> {migration: true, pool: p} (pool alone implies
    migration). Running: a container 400 POOL_LIVE_CT, a VM on a standalone server 400
    POOL_LIVE_STANDALONE, on a cluster without target 400 POOL_LIVE_NO_TARGET, with a target
    and no live 400 "Instance must be stopped for a stateless move to another cluster member".
    Stopped: a task "Migrating instance" (not cancellable) that ends with the metadata
    {create_instance_from_image_unpack_progress: "Unpacking image", progress: {...}}; the
    same pool fails it "Requested storage pool is the same as current pool", an unknown one
    "Can't find a storage pool 'p' for the instance to use". Backups do not refuse it, and
    the move DELETES them (lab); volatile.uuid, the snapshots and the stopped state stay, the
    root device is local with the new pool. With ?target the member move rules come first
    (backups refuse that: "Instances with backups cannot be moved")
  * the custom volume move: POST /1.0/storage-pools/<p>/volumes/custom/<v>[?target=m] {name,
    pool}: a target pool that has the name 409 "Volume by that name already exists", a volume
    the pool lacks 404 "Storage pool volume not found" ("Storage volume not found on this
    cluster member" with ?target on a cluster), one a running guest has 500 VOLUME_IN_USE (500,
    not 409: lab). A task "Moving storage volume"; a stopped guest that has it gets its device
    pointed at the new pool. The same pool (or none) is a rename: 201, sync
  * backups: compression_algorithm in the POST, none and gzip written (backups.compression_
    algorithm of the server, gzip when unset); an unknown one 400 'Compression algorithm "x"
    isn't currently supported'. With real_backups the backup is a tarball as 7.0.2 writes it
    (_incus_fake_tar), made when the operation ends, its metadata create_backup_progress
    "<bytes> (<rate>)" (bytes written, compressed for gzip: no percentage); the export sends it
    with its exact Content-Length (the cut and stall knobs apply)
  * the import spools the whole body first (lab), to the backups volume of the member
    (storage.backups_volume "pool/volume") or its root file system: more than the room there
    500 "write /var/lib/incus/backups/incus_backup_<n>: no space left on device"; with
    limits.disk on the project more than the budget (the limit less what the project counts)
    500 "reached <n> bytes, exceeding quota of <q>" (n as the fake counts its writes). The
    spool counts in df until the restore ends (lab). Then a real tarball is read as 7.0.2
    reads it (_incus_fake_tar.read_info and unpack); the fake's own tarballs of phase 3a take
    the old path. ?target is not read: the guest lands on the member that got the body
Not in the fake: push and relay mode, a live pull, the migration protocol itself (the two
fakes speak their own over the websockets), a project move, snapshot contents in a tarball.
"""
import base64
import hashlib
import json
import os
import re
import secrets as _secrets
import shlex
import shutil
import socket
import ssl
import struct
import tempfile
import threading
import time
import types
import uuid
from urllib.parse import quote, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

import _incus_fake_tar as tarlib
from _incus_fake_tar import Block, Refused, default_rootfs, entry, tree_digest
from _incus_fake_ws import WS_GUID, _Reply, _async, _body, _byte_size, _error, _inst_url, _sync, upgrade

# the texts of the lab (Incus 7.0.2, 26.12.2026), verbatim
PULL_WAIT_TEXT = 'Failed waiting for migration control connection on source: context deadline exceeded'
CRIU_TEXT = ("Unable to perform live container migration. CRIU isn't installed on the source server. To migrate "
             "the container, stop the container before migration or install CRIU on the source server")
POOL_LIVE_CT = "Live storage pool changes aren't supported for containers"
POOL_LIVE_STANDALONE = "Live storage pool changes aren't supported on standalone systems"
POOL_LIVE_NO_TARGET = 'Live storage pool changes require the VM be moved to another cluster member'
STATELESS_MEMBER_MOVE = 'Instance must be stopped for a stateless move to another cluster member'
BACKUPS_BLOCK_MOVE = 'Instances with backups cannot be moved'
SAME_TARGET = 'Requested target server is the same as current server'
VOLUME_IN_USE = 'Volume is still in use by running instances'
VOLUME_EXISTS = 'Volume by that name already exists'
VOLUME_NOT_IN_POOL = 'Storage pool volume not found'
POOL_MOVE_DONE = {'create_instance_from_image_unpack_progress': 'Unpacking image',
                  'progress': {'speed': '0', 'stage': 'create_instance_from_image_unpack'}}
# read in v7.0.2, not probed
SAME_POOL = 'Requested storage pool is the same as current pool'
SINK_DIAL = 'Error transferring instance data: Failed waiting for migration control connection on target: {why}'
TLS_UNKNOWN = 'tls: failed to verify certificate: x509: certificate signed by unknown authority'
BAD_HANDSHAKE = 'websocket: bad handshake'
SPOOL_FULL = 'write /var/lib/incus/backups/incus_backup_{n}: no space left on device'
QUOTA = 'reached {n} bytes, exceeding quota of {q}'

SPOOL_DIR = '/var/lib/incus/backups'
DEFAULT_ROOTFS = (25149710336, 2944364544)       # total, used: incus-3's root fs (lab)
_PIECE = 64 << 10


# ---------------------------------------------------------------------------
# peers: where a dial of one fake lands
# ---------------------------------------------------------------------------

class DialError(Exception):
    pass


class PeerRegistry:
    """The addresses two (or more) fakes reach each other at. add(fake, address) makes a dial
    of `address` land on that fake's port; block(address) closes it for a dial (refused or
    timeout). A dial of an address not listed goes where the URL says."""

    def __init__(self):
        self.addresses = {}         # 'host:port' -> fake
        self.blocked = {}           # 'host:port' -> 'refused' | 'timeout'
        self.dials = []             # (address, outcome)
        self.lock = threading.Lock()

    def add(self, fake, address=None):
        address = address or f'{fake.host}:{fake.port}'
        with self.lock:
            self.addresses[address] = fake
        fake.peers = self
        return address

    def block(self, address, how='refused'):
        with self.lock:
            self.blocked[address] = how

    def unblock(self, address):
        with self.lock:
            self.blocked.pop(address, None)

    def resolve(self, address):
        with self.lock:
            how = self.blocked.get(address)
            fake = self.addresses.get(address)
        if how == 'timeout':
            self.dials.append((address, 'timeout'))
            raise DialError(f'dial tcp {address}: i/o timeout')
        if how:
            self.dials.append((address, 'refused'))
            raise DialError(f'dial tcp {address}: connect: connection refused')
        self.dials.append((address, 'ok'))
        if fake is not None:
            return fake.host, fake.port
        host, _, port = address.rpartition(':')
        return host.strip('[]'), int(port)


class WsClient:
    """The client side of RFC 6455 over a socket the fake dialled: frames out masked."""

    def __init__(self, sock, leftover=b''):
        self.sock = sock
        self._buf = bytearray(leftover)
        self._lock = threading.Lock()
        self.closed = False

    def _read(self, n):
        while len(self._buf) < n:
            data = self.sock.recv(65536)
            if not data:
                raise DialError('websocket: close 1006 (abnormal closure): unexpected EOF')
            self._buf += data
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def send(self, data, opcode=None):
        if isinstance(data, str):
            data, opcode = data.encode(), opcode or 1
        payload = bytes(data)
        opcode = opcode or 2
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack('!H', n)
        else:
            head += bytes([0x80 | 127]) + struct.pack('!Q', n)
        key = os.urandom(4)
        k = (key * (n // 4 + 1))[:n]
        masked = (int.from_bytes(payload, 'big') ^ int.from_bytes(k, 'big')).to_bytes(n, 'big') if n else b''
        with self._lock:
            self.sock.sendall(head + key + masked)

    def recv(self):
        """(opcode, payload) of the next message, None at a close."""
        parts, first = [], None
        while True:
            b0, b1 = self._read(2)
            op, n = b0 & 0x0F, b1 & 0x7F
            if n == 126:
                n = struct.unpack('!H', self._read(2))[0]
            elif n == 127:
                n = struct.unpack('!Q', self._read(8))[0]
            payload = self._read(n)
            if op == 8:
                self.close()
                return None
            if op == 9:
                self.send(payload, opcode=10)
                continue
            if op == 10:
                continue
            first = op if first is None else first
            parts.append(payload)
            if b0 & 0x80:
                return first, b''.join(parts)

    def close(self):
        if self.closed:
            return
        self.closed = True
        try:
            self.send(struct.pack('!H', 1000), opcode=8)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


def ws_dial(url, secret, certificate, peers=None, timeout=5.0):
    """Dial <url>/websocket?secret= as the migration sink does: TLS pinned to `certificate`
    (the source's PEM), no client certificate. Returns a WsClient; DialError with Go's text."""
    u = urlsplit(url)
    address = u.netloc
    try:
        host, port = peers.resolve(address) if peers is not None else (u.hostname, u.port or 8443)
    except DialError:
        raise
    pinned = x509.load_pem_x509_certificate(certificate.encode()).public_bytes(serialization.Encoding.DER) \
        if certificate else None
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
    except socket.timeout:
        raise DialError(f'dial tcp {address}: i/o timeout')
    except OSError:
        raise DialError(f'dial tcp {address}: connect: connection refused')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        sock = ctx.wrap_socket(raw, server_hostname=u.hostname)
        got = sock.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        raw.close()
        raise DialError(f'tls: {e}')
    if pinned is None or got != pinned:
        sock.close()
        raise DialError(TLS_UNKNOWN)
    key = base64.b64encode(os.urandom(16)).decode()
    path = f'{u.path.rstrip("/")}/websocket?secret={quote(secret, safe="")}'
    sock.sendall((f'GET {path} HTTP/1.1\r\nHost: {address}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
                  f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n').encode())
    head = b''
    while b'\r\n\r\n' not in head:
        data = sock.recv(4096)
        if not data:
            sock.close()
            raise DialError(BAD_HANDSHAKE)
        head += data
    raw_head, _, rest = head.partition(b'\r\n\r\n')
    lines = raw_head.decode('latin-1').split('\r\n')
    want = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
    accept = next((ln.split(':', 1)[1].strip() for ln in lines[1:] if ln.lower().startswith('sec-websocket-accept:')),
                  '')
    if ' 101 ' not in lines[0] + ' ' or accept != want:
        sock.close()
        raise DialError(BAD_HANDSHAKE)
    sock.settimeout(30.0)
    return WsClient(sock, rest)


# ---------------------------------------------------------------------------
# the source half of a pull
# ---------------------------------------------------------------------------

class MigrationSource:
    """The control and fs sockets of one source operation and what is sent once both are in."""

    def __init__(self, fake, op, inst, instance_only, live):
        self.fake = fake
        self.op = op
        self.inst = inst
        self.instance_only = bool(instance_only)
        self.live = bool(live)
        names = ('control', 'fs', 'criu') if live else ('control', 'fs')
        self.secrets = {n: _secrets.token_hex(32) for n in names}
        self.conns = {n: None for n in names}
        self.lock = threading.Lock()
        self.started = False
        self.ended = False
        self.sent = 0
        self.cut_after = fake._pull_cut
        fake._pull_cut = None
        fake.issued_secrets.extend(self.secrets.values())

    def fd_for(self, secret):
        return next((n for n, s in self.secrets.items() if _secrets.compare_digest(s, secret)), None)

    def attach(self, name, conn):
        with self.lock:
            if self.ended:
                return False
            if self.conns.get(name) is not None:
                return False
            self.conns[name] = conn
            if name == 'control':
                self.op.due = None      # connected in time: the 30 s are over
            ready = not self.started and all(self.conns[n] is not None for n in ('control', 'fs'))
            if ready:
                self.started = True
        if ready:
            threading.Thread(target=self._send, daemon=True).start()
        return True

    def serve(self, name, conn):
        """The handler thread of one socket: control carries the sink's answer."""
        while True:
            msg = conn.recv()
            if msg is None:
                break
            if name != 'control':
                continue
            try:
                doc = json.loads(msg[1])
            except ValueError:
                continue
            if doc.get('success'):
                self.end('success')
            else:
                self.end('failure', f'Failed migration on source: {doc.get("message") or "the target failed"}')
        if name == 'control' and not self.ended and self.started:
            self.end('failure', 'Failed migration on source: websocket: close 1006 (abnormal closure): '
                                'unexpected EOF')

    def _send(self):
        fs = self.conns['fs']
        fake, inst = self.fake, self.inst
        with fake.lock:
            content = fake.content_of(inst)
            snaps = [] if self.instance_only else sorted(inst['_snapshots'])
        head = {'type': inst['type'], 'architecture': inst['architecture'], 'snapshots': snaps}
        if isinstance(content, Block):
            head.update(kind='block', size=content.size, sha256=content.sha256())
        else:
            head.update(kind='tree', entries=len(content), digest=tree_digest(content))
        if not fs.send(json.dumps(head)):
            return self.end('failure', 'Failed migration on source: io: read/write on closed pipe')
        pieces = content.chunks(_PIECE) if isinstance(content, Block) else (
            json.dumps(dict(e, data=base64.b64encode(e['data']).decode())).encode() for e in content)
        for piece in pieces:
            if self.ended:
                return
            if self.cut_after is not None and self.sent + len(piece) > self.cut_after:
                fs.drop()
                return
            if not fs.send(piece if isinstance(content, Block) else piece.decode()):
                return self.end('failure', 'Failed migration on source: io: read/write on closed pipe')
            self.sent += len(piece)
        fs.close()

    def end(self, outcome, err=''):
        with self.lock:
            if self.ended:
                return
            self.ended = True
            conns = [c for c in self.conns.values() if c is not None]
        with self.fake.lock:
            self.op.finish(outcome, err)
        for c in conns:
            c.close()

    def deleted(self):
        self.end('cancelled')


# ---------------------------------------------------------------------------
# the mixin
# ---------------------------------------------------------------------------

class XhmMixin:
    real_backups = False
    pull_wait = 30.0
    rootfs_size = DEFAULT_ROOTFS

    def _xhm_init(self):
        self.peers = None
        self.workdir = None
        self._own_workdir = None
        self.pulls = []
        self.pool_moves = []
        self.volume_moves = []
        self.spools = []
        self.migrations = []
        self._spool_held = {}           # member -> bytes of spools whose restore still runs
        self._compressions = {}         # (project, instance, backup) -> what its POST asked for
        self._pull_cut = None
        self._xhm_threads = []

    def _xhm_stop(self):
        for s in list(self.migrations):
            s.end('failure', 'the fake stopped')
        if self._own_workdir:
            shutil.rmtree(self._own_workdir, ignore_errors=True)
            self._own_workdir = None

    def _work(self):
        """The directory tarballs, spools and imported disks go to (workdir, else one of the
        fake's own that goes with stop())."""
        if self.workdir:
            os.makedirs(self.workdir, exist_ok=True)
            return str(self.workdir)
        if not self._own_workdir:
            self._own_workdir = tempfile.mkdtemp(prefix='incus-fake-')
        return self._own_workdir

    # -- seeding and knobs -----------------------------------------------------------

    def set_disk(self, name, size=None, seed=None, path=None, project='default'):
        """The root disk of a VM: size bytes made from seed, or the file at path."""
        inst = self.instance(name, project)
        size = os.path.getsize(path) if path and size is None else int(size or 0)
        inst['_content'] = Block(size, seed=seed if seed is not None else f'{project}/{name}'.encode(), path=path)
        return inst['_content']

    def set_rootfs(self, name, entries, project='default'):
        """The rootfs of a CT as entries (_incus_fake_tar.entry)."""
        inst = self.instance(name, project)
        inst['_content'] = [dict(e) for e in entries]
        return inst['_content']

    def content_of(self, inst):
        """What the guest holds: a Block for a VM (its root size, 64 MiB when unset), entries
        for a CT (a small Debian-shaped rootfs) unless set_disk or set_rootfs said."""
        if inst.get('_content') is None:
            if inst['type'] == 'virtual-machine':
                root = next((d for d in self._expanded(inst)[1].values()
                             if d.get('type') == 'disk' and d.get('path') == '/'), {})
                from _incus_fake_ws import _bytes
                inst['_content'] = Block(_bytes(root.get('size')) or 64 << 20,
                                         seed=f'{inst["project"]}/{inst["name"]}'.encode())
            else:
                inst['_content'] = default_rootfs(inst['name'])
        return inst['_content']

    def set_spool(self, member, free=None, total=None, backups_volume=None):
        """The room where an import spools on member. backups_volume 'pool/volume' sets
        storage.backups_volume of the member ('' unsets it, None leaves it): the spool is then
        on that pool, and free and total set the pool's numbers there (what GET
        /1.0/storage-pools/<pool>/resources?target= answers too). Without one free and total
        are the member's root file system (df of /var/lib/incus/backups)."""
        m = self.members.get(member) if self.clustered else None
        rec = m if m is not None else self.__dict__.setdefault('_standalone_spool', {})
        if backups_volume is not None:
            if m is not None:
                node = m.setdefault('_node', dict(self._node_config(member)))
            else:
                self._standalone_node = dict(self._standalone_node or self._node_config())
                node = self._standalone_node
            if backups_volume:
                node['storage.backups_volume'] = backups_volume
            else:
                node.pop('storage.backups_volume', None)
        vol = self._node_config(member if self.clustered else None).get('storage.backups_volume') or ''
        if vol and m is None and (free is not None or total is not None):
            # MK Dec 2026 - the numbers went to the root file system, which is no spool then: refused
            raise ValueError('the fake keeps the numbers of a pool per member, a standalone server has none (fake)')
        if vol and m is not None:
            pool = vol.split('/', 1)[0]
            used, tot = m['_pools'].get(pool, (0, 100 << 30))
            tot = int(total) if total is not None else tot
            used = tot - int(free) if free is not None else min(used, tot)
            m['_pools'][pool] = (used, tot)
            return {'free': tot - used, 'total': tot}
        tot = int(total if total is not None else (rec.get('_spool') or {}).get('total', self.rootfs_size[0]))
        rec['_spool'] = {'free': int(free) if free is not None else
                         (rec.get('_spool') or {}).get('free', tot - self.rootfs_size[1]), 'total': tot}
        return rec['_spool']

    def spool_place(self, member):
        """(mount, device, total, free) of the file system the import spools to on member:
        the pool of storage.backups_volume, else the root file system; free counts the spools
        whose restore still runs."""
        m = self.members.get(member) if self.clustered else None
        rec = m if m is not None else self.__dict__.get('_standalone_spool', {})
        vol = self._node_config(member if self.clustered else None).get('storage.backups_volume') or ''
        held = self._spool_held.get(member, 0)
        if vol:
            pool = vol.split('/', 1)[0]
            used, total = ((m or {}).get('_pools') or {}).get(pool, (0, 100 << 30))
            return f'/var/lib/incus/storage-pools/{pool}', '/dev/sdb1', total, max(0, total - used - held)
        spool = rec.get('_spool') or {'total': self.rootfs_size[0], 'free': self.rootfs_size[0] - self.rootfs_size[1]}
        return '/', '/dev/sda1', spool['total'], max(0, spool['free'] - held)

    def spool_df(self, member, path=SPOOL_DIR):
        """`df -B1 <path>` on member: (device, total, used, available, mount). The backups
        directory is the spool place; any other path the root file system (which is the
        spool place too unless storage.backups_volume is set)."""
        mount, dev, total, free = self.spool_place(member)
        if not str(path).startswith(SPOOL_DIR) and mount != '/':
            total, used = self.rootfs_size
            return '/dev/sda1', total, used, total - used, '/'
        return dev, total, total - free, free, mount

    def cut_next_pull(self, after):
        """The next source half drops its fs socket after `after` bytes."""
        self._pull_cut = int(after)

    # -- POST /1.0/instances/<n>: the pool move and the source half ----------------------

    def xhm_instance_post(self, call, inst, body):
        """The answer of a POST on an instance this module speaks, None for the others."""
        target = str(call.query.get('target') or '')
        if body.get('project'):
            return None
        if body.get('pool'):
            return self._pool_move(call, inst, body, target)
        if body.get('migration') and not target:
            return self._source_half(call, inst, body)
        return None

    def _source_half(self, call, inst, body):
        src = self.members.get(inst['location']) if self.clustered else None
        if self._is_down(src):
            raise _Reply(400, "Can't perform action as server is currently offline")
        live, refresh = bool(body.get('live')), bool(body.get('refresh'))
        if refresh and live:
            raise _Reply(400, "Refresh migration can't be used with a stateful migration")
        running = inst['status'] in ('Running', 'Frozen')
        live = live and running
        if live and inst['type'] == 'container' and not self.criu:
            raise _Reply(500, CRIU_TEXT)
        op = self._new_op(inst['project'], 'Migrating instance', {'instances': [_inst_url(inst)]},
                          inst['location'], None, may_cancel=True, cls='websocket', hold=True,
                          requestor=call.fingerprint)
        session = MigrationSource(self, op, inst, body.get('instance_only'), live)
        with self.lock:
            op.ws = session
            op.metadata = dict(session.secrets)
            op.plan.outcome, op.plan.err = 'failure', PULL_WAIT_TEXT
            op.due = op.started + float(self.pull_wait)
            self.migrations.append(session)
        if live:
            session.end('failure', 'the fake does not speak a live pull (fake)')
        return _async(op)

    def _pool_move(self, call, inst, body, target):
        pool = str(body['pool'])
        running = inst['status'] in ('Running', 'Frozen')
        live = bool(body.get('live'))
        if running:
            if target and target != inst['location'] and not live:
                raise _Reply(400, STATELESS_MEMBER_MOVE)
            if inst['type'] != 'virtual-machine':
                raise _Reply(400, POOL_LIVE_CT)
            if not self.clustered:
                raise _Reply(400, POOL_LIVE_STANDALONE)
            if not target:
                raise _Reply(400, POOL_LIVE_NO_TARGET)
        else:
            live = False
        member_move = bool(target) and target != inst['location']
        if target:
            with self.lock:
                problem = self._move_refusal(inst, target, live, caller=self._caller(call))
            if problem:
                raise _Reply(*problem)

        def moved():
            with self.lock:
                planned = self._move_failures.get((inst['project'], inst['name']))
                if planned:
                    planned[1] -= 1
                    if planned[1] <= 0:
                        self._move_failures.pop((inst['project'], inst['name']), None)
                    raise ValueError(planned[0])
                _, devs = self._expanded(inst)
                key = next((k for k, d in sorted(devs.items()) if d.get('type') == 'disk' and d.get('path') == '/'),
                           None)
                if key is None:
                    raise ValueError('No root device could be found')
                old = devs[key].get('pool', '')
                if pool == old:
                    raise ValueError(SAME_POOL)
                if pool not in self.pools:
                    raise ValueError(f"Can't find a storage pool '{pool}' for the instance to use")
                if member_move:
                    self._move_now(inst, target, live=live, caller_fp=call.fingerprint)
                root = dict(devs[key], pool=pool)
                inst['devices'][key] = root
                dropped = sorted(inst['_backups'])
                inst['_backups'] = {}           # the copy has none, the original goes (lab)
                self.pool_moves.append({'project': inst['project'], 'name': inst['name'], 'from': old, 'to': pool,
                                        'member': inst['location'], 'backups_dropped': dropped,
                                        'uuid': inst['config'].get('volatile.uuid')})
            # by its effect: one that ends at once (no duration) runs this before _new_op returns
            with self.lock:
                mine = next(o for o in self.operations.values() if o.effect is moved)
            mine.metadata = dict(POOL_MOVE_DONE)

        op = self._new_op(inst['project'], 'Migrating instance', {'instances': [_inst_url(inst)]},
                          inst['location'], moved)
        return _async(op)

    # -- POST /1.0/instances {source: migration}: the target half -------------------------

    def _migration_create(self, call, caller, project, body, target):
        src = body.get('source') if isinstance(body.get('source'), dict) else {}
        mode = str(src.get('mode') or '')
        if mode not in ('pull', 'push'):
            raise _Reply(501, f'Mode "{mode}" not implemented')
        if mode == 'push':
            raise _Reply(400, 'the fake does not speak a push migration (fake)')
        arch = str(body.get('architecture') or '')
        if arch not in ('x86_64', 'i686', 'aarch64', 'armv7l', 'ppc64le', 's390x', 'riscv64', 'amd64', 'arm64'):
            raise _Reply(400, f"Architecture isn't supported: {arch}")
        itype = str(body.get('type') or '')
        if itype not in ('', 'container', 'virtual-machine'):
            raise _Reply(400, 'Invalid instance type')
        itype = itype or 'container'
        with self.lock:
            profiles = ['default'] if body.get('profiles') is None else list(body['profiles'])
            for p in profiles:
                if (self._profile_project(project), p) not in self.profiles:
                    raise _Reply(500, f'Requested profile "{p}" doesn\'t exist')
            name = str(body.get('name') or '') or self._petname(project)
            member = target or self._place(itype)
            if member is None:
                raise _Reply(500, 'No cluster member available')
            devices = {str(k): {str(a): str(b) for a, b in v.items()}
                       for k, v in (body.get('devices') or {}).items() if isinstance(v, dict)}
            config = {str(k): str(v) for k, v in (body.get('config') or {}).items() if v not in ('', None)}
            asked_pool, pool, replaced = self._sink_pool(project, profiles, devices)
            if not pool:
                raise _Reply(400, "Can't find a storage pool for the instance to use")
            limit = self._limit_problem(project, new={'name': name, 'project': project, 'type': itype,
                                                      'config': config, 'devices': devices, 'profiles': profiles})
            if limit:
                raise _Reply(500, limit)
            if (project, name) in self.instances:
                raise _Reply(500, f'Failed creating instance record: Instance "{name}" already exists')
            secrets = src.get('secrets') if isinstance(src.get('secrets'), dict) else {}
            for n in ('control', 'fs'):
                if not secrets.get(n):
                    raise _Reply(500, f'Expected "{n}" connection secret missing from migration sink target request')
            cert = str(src.get('certificate') or '')
            if cert:
                try:
                    x509.load_pem_x509_certificate(cert.encode())
                except ValueError:
                    raise _Reply(500, 'Failed setting up websocket dialer for migration sink connections: Failed PEM '
                                      'decoding certificate')
            inst = self.add_instance(name, project=project, itype=itype, status='Stopped', location=member,
                                     config=config, devices=devices, profiles=profiles,
                                     description=str(body.get('description') or ''), uuid_=config.get('volatile.uuid'),
                                     agent=itype == 'virtual-machine')
            for k in [k for k in inst['config'] if (k.startswith('image.') or k == 'volatile.base_image')
                      and k not in config]:
                inst['config'].pop(k)
            inst['architecture'] = 'x86_64' if arch == 'amd64' else 'aarch64' if arch == 'arm64' else arch
            inst['_creating'] = True
            row = {'project': project, 'name': name, 'member': member, 'operation': str(src.get('operation') or ''),
                   'pool': pool, 'pool_asked': asked_pool, 'pool_replaced': replaced, 'outcome': None, 'err': '',
                   'instance_only': bool(src.get('instance_only')), 'bytes': 0}
            self.pulls.append(row)
            plan = self._create_plans.pop(0) if self._create_plans else None
        url = _inst_url(inst)
        start = bool(body.get('start'))

        def undo():
            with self.lock:
                if inst.get('_creating') and self.instances.get((project, inst['name'])) is inst:
                    self.instances.pop((project, inst['name']), None)

        op = self._new_op(project, 'Creating instance', {'instances': [url]}, member, None, hold=True, rollback=undo)
        t = threading.Thread(target=self._sink_run, daemon=True,
                             args=(op, inst, row, str(src.get('operation') or ''), secrets, cert, plan, start,
                                   call.fingerprint))
        self._xhm_threads.append(t)
        t.start()
        return _async(op)

    def _sink_pool(self, project, profiles, devices):
        """instanceFindStoragePool: (asked, used, replaced). A root pool that is none is
        replaced by the last profile root pool, else the only pool."""
        key = next((k for k, d in devices.items() if d.get('type') == 'disk' and d.get('path') == '/'), None)
        asked = devices[key].get('pool', '') if key else ''
        pool = asked if asked in self.pools else ''
        if not pool:
            for p in profiles:
                prof = self.profiles.get((self._profile_project(project), p)) or {}
                root = next((d for d in (prof.get('devices') or {}).values()
                             if d.get('type') == 'disk' and d.get('path') == '/' and d.get('pool')), None)
                if root:
                    pool = root['pool']
        if not pool and len(self.pools) == 1:
            pool = next(iter(self.pools))
        if key and pool:
            devices[key]['pool'] = pool
        return asked, pool, bool(asked) and asked != pool

    def _sink_run(self, op, inst, row, url, secrets, cert, plan, start, caller_fp):
        conns = []

        def fail(err):
            row['outcome'], row['err'] = 'failure', err
            for c in conns:
                c.close()
            with self.lock:
                op.finish('failure', err)
        try:
            for n in ('control', 'fs'):
                conns.append(ws_dial(url, secrets[n], cert, peers=self.peers))
        except DialError as e:
            return fail(SINK_DIAL.format(why=e))
        control, fs = conns
        try:
            msg = fs.recv()
            head = json.loads(msg[1]) if msg else None
            if not isinstance(head, dict):
                raise DialError('websocket: close 1006 (abnormal closure): unexpected EOF')
            if head.get('type') != inst['type']:
                raise DialError(f'the source is a {head.get("type")}, the target was asked for a {inst["type"]} (fake)')
            if head['kind'] == 'block':
                path = os.path.join(self._work(), f'pull-{uuid.uuid4().hex[:12]}.img')
                h, got = hashlib.sha256(), 0
                with open(path, 'wb') as out:
                    while got < head['size']:
                        msg = fs.recv()
                        if msg is None:
                            raise DialError('websocket: close 1006 (abnormal closure): unexpected EOF')
                        out.write(msg[1])
                        h.update(msg[1])
                        got += len(msg[1])
                        row['bytes'] = got
                if h.hexdigest() != head['sha256']:
                    raise DialError('the disk arrived damaged (fake)')
                content = Block(got, path=path)
            else:
                content = []
                while len(content) < head['entries']:
                    msg = fs.recv()
                    if msg is None:
                        raise DialError('websocket: close 1006 (abnormal closure): unexpected EOF')
                    e = json.loads(msg[1])
                    e['data'] = base64.b64decode(e['data'])
                    content.append(e)
                    row['bytes'] += len(msg[1])
                if tree_digest(content) != head['digest']:
                    raise DialError('the rootfs arrived damaged (fake)')
        except (DialError, OSError, ValueError, KeyError) as e:
            try:
                control.send(json.dumps({'success': False, 'message': str(e)}))
            except OSError:
                pass
            return fail(f'Error transferring instance data: Failed migration on target: {e}')
        try:
            control.send(json.dumps({'success': True}))
        except OSError:
            pass
        for c in conns:
            c.close()
        if plan is not None and plan.outcome != 'success':
            return fail(plan.err)
        with self.lock:
            inst['_content'] = content
            for snap in head.get('snapshots') or ():
                inst['_snapshots'][snap] = self._snapshot_of(inst, snap)
            inst.pop('_creating', None)
            if start:
                problem = self._start_problem(inst)
                if problem:
                    row['outcome'], row['err'] = 'failure', problem
                    op.finish('failure', problem)
                    return
                from _incus_fake import _set_status
                _set_status(inst, 'Running', self.now())
            row['outcome'] = 'success'
            op.finish('success')
        self.lifecycle('instance-created', _inst_url(inst), inst['project'], inst['name'], caller_fp=caller_fp,
                       context={'location': inst['location'], 'type': inst['type']}, location=inst['location'])

    # -- the websocket of a source half: no trusted certificate, the secret is the key ----

    def ws_serve(self, handler, call):
        mt = re.match(r'^/1\.0/operations/([^/]+)/websocket$', call.path)
        with self.lock:
            op = self.operations.get(mt.group(1)) if mt else None
        if op is None or not isinstance(op.ws, MigrationSource):
            return super().ws_serve(handler, call)
        secret = call.query.get('secret') or ''
        session = op.ws
        if op.status_code != 103:
            return handler._write(*_error(500, 'Only running operations can be connected'))
        if not secret:
            return handler._write(*_error(400, 'Missing migration source secret'))
        name = session.fd_for(secret)
        if name is None:
            return handler._write(*_error(403, 'Invalid migration source secret'))
        if session.conns.get(name) is not None:
            return handler._write(*_error(409, f'Failed accepting incoming migration source "{name}" connection: '
                                               f'Connection already established'))
        conn = upgrade(handler)
        if conn is None:
            return None
        if not session.attach(name, conn):
            conn.drop()
            return None
        session.serve(name, conn)
        return None

    # -- the custom volume move --------------------------------------------------------

    def _volumes(self, call, caller, pool_name, rest):
        if not (call.method == 'POST' and len(rest) == 2 and rest[0] == 'custom'):
            return super()._volumes(call, caller, pool_name, rest)
        project = self._project(call, caller)
        if project is None:
            raise _Reply(400, 'all-projects is only for listing')
        body = _body(call)
        if body.get('migration') or body.get('project'):
            raise _Reply(400, 'the fake does not speak a volume migration or project move (fake)')
        name, new = rest[1], str(body.get('name') or rest[1])
        target_pool = str(body.get('pool') or pool_name)
        store = self._volume_project(project)
        where = call.query.get('target') or None
        with self.lock:
            if pool_name not in self.pools:
                raise _Reply(404, 'Storage pool not found')
            if target_pool not in self.pools:
                raise _Reply(404, 'Storage pool not found')
            hits = [v for (p, proj, n, loc), v in self.volumes.items()
                    if p == pool_name and proj == store and n == name and (not where or loc in (where, ''))]
            loc = hits[0]['location'] if hits else self._volume_location(pool_name, where)
            # the name on the target pool is looked at before the volume itself (lab: 409 first)
            if any(p == target_pool and proj == store and n == new and lc in (loc, '')
                   for (p, proj, n, lc) in self.volumes):
                raise _Reply(409, VOLUME_EXISTS)
            if not hits:
                if self.clustered and where:
                    raise _Reply(404, 'Storage volume not found on this cluster member')
                raise _Reply(404, VOLUME_NOT_IN_POOL)
            vol = hits[0]
            users = [i for i in self.instances.values() if _inst_url(i) in self._volume_used_by(vol)]
            if any(i['status'] in ('Running', 'Frozen') for i in users):
                raise _Reply(500, VOLUME_IN_USE)

        def relink():
            old_key = (pool_name, vol['project'], vol['name'], vol['location'])
            self.volumes.pop(old_key, None)
            vol['name'], vol['_pool'] = new, target_pool
            self.volumes[(target_pool, vol['project'], new, vol['location'])] = vol
            for i in users:
                for d in i['devices'].values():
                    if d.get('type') == 'disk' and d.get('pool') == pool_name and d.get('source') == name:
                        d['pool'], d['source'] = target_pool, new
                for k, d in self._expanded(i)[1].items():
                    if k not in i['devices'] and d.get('type') == 'disk' and d.get('pool') == pool_name \
                            and d.get('source') == name:
                        i['devices'][k] = dict(d, pool=target_pool, source=new)
            self.volume_moves.append({'project': vol['project'], 'from': (pool_name, name), 'to': (target_pool, new),
                                      'location': vol['location'], 'users': [u['name'] for u in users]})
        if target_pool == pool_name:
            with self.lock:
                relink()
            self.lifecycle('storage-volume-renamed', f'/1.0/storage-pools/{pool_name}/volumes/custom/{new}',
                           project=store, context={'old_name': name}, caller_fp=call.fingerprint)
            return _sync({}, status=201)

        def moved():
            with self.lock:
                if any(i['status'] in ('Running', 'Frozen') for i in users):
                    raise ValueError(VOLUME_IN_USE)
                relink()
        # lab: the operation lists no resources
        op = self._new_op(store, 'Moving storage volume', {}, vol['location'] or self.self_member, moved)
        return _async(op)

    # -- backups: compression, real tarballs, the export of one -------------------------

    def _backups(self, call, caller, inst, rest):
        if rest or call.method != 'POST' or call.headers.get('Accept') == 'application/octet-stream':
            return super()._backups(call, caller, inst, rest)
        body = _body(call)
        algo = str(body.get('compression_algorithm') or '')
        if algo and algo not in tarlib.COMPRESSIONS:
            raise _Reply(400, tarlib.BAD_COMPRESSION.format(algo=algo))
        with self.lock:
            name = str(body.get('name') or '') or self._next_backup_name(inst)
            self._compressions[(inst['project'], inst['name'], name)] = algo
        answer = super()._backups(call, caller, inst, rest)
        try:
            op_id = json.loads(answer[2])['metadata']['id']
        except (ValueError, KeyError, TypeError, IndexError):
            return answer
        with self.lock:
            op = self.operations.get(op_id)
        if op is not None and op.effect is not None:
            made = op.effect

            def with_progress():
                made()
                rec = inst['_backups'].get(name) or {}
                size = rec.get('_tar_size', rec.get('_size', 0))
                op.metadata = {'create_backup_progress': f'{_byte_size(size)} ({_byte_size(max(1, size) * 4)}/s)'}
            op.effect = with_progress
        return answer

    def _backup_record(self, inst, name, expires_at=None, instance_only=False, optimized=False, size=None):
        rec = super()._backup_record(inst, name, expires_at, instance_only, optimized, size)
        asked = self._compressions.pop((inst['project'], inst['name'], name), '')
        algo = asked or self.server_config.get('backups.compression_algorithm') or 'gzip'
        rec['_compression'] = algo
        if not self.real_backups or name == 'direct':
            return rec
        if algo not in ('none', 'gzip'):
            raise ValueError(f'the fake writes none and gzip backups, not {algo} (fake)')
        path = os.path.join(self._work(), f'backup-{uuid.uuid4().hex[:12]}.tar' + ('.gz' if algo == 'gzip' else ''))
        rec['_tar'] = path
        rec['_tar_size'] = tarlib.write_backup(path, self.backup_index(inst, instance_only), self.content_of(inst),
                                               algo)
        return rec

    def backup_index(self, inst, instance_only=True):
        """The index.yaml the backup of inst carries (7.0.2)."""
        doc = self._inst_json(inst, 1)
        _, devs = self._expanded(inst)
        pool_name = (devs.get('root') or next((d for d in devs.values() if d.get('path') == '/'), {})).get('pool', '')
        pool = self.pools.get(pool_name) or {'name': pool_name, 'driver': 'dir'}
        pool_doc = self._pool_json(pool) if pool_name in self.pools else dict(pool)
        profiles = []
        for p in inst['profiles']:
            prof = self.profiles.get((self._profile_project(inst['project']), p))
            if prof:
                profiles.append({'config': dict(prof['config']), 'description': prof.get('description', ''),
                                 'devices': {k: dict(v) for k, v in prof['devices'].items()}, 'name': p,
                                 'used_by': [], 'project': self._profile_project(inst['project'])})
        snaps = [] if instance_only else sorted(inst['_snapshots'])
        return tarlib.index_doc(doc, pool_doc, profiles, volume_location=inst['location'], snapshots=snaps)

    def backup_stream(self, name, backup, project='default'):
        rec = self.instance(name, project)['_backups'][backup]
        if rec.get('_tar'):
            return _FileSource(rec['_tar'])
        return super().backup_stream(name, backup, project)

    def stream(self, handler, call):
        if call.method == 'GET':
            mt = re.match(r'^/1\.0/instances/([^/]+)/backups/([^/]+)/export$', call.raw_path)
            project = call.query.get('project') or 'default'
            with self.lock:
                inst = self.instances.get((project, unquote(mt.group(1)))) if mt else None
                rec = inst['_backups'].get(unquote(mt.group(2))) if inst is not None else None
            if rec is not None and rec.get('_tar') and self._caller(call) is not None:
                try:
                    self._stream_instance(call)
                    if rec['_member'] != inst['location']:
                        raise _Reply(404, 'not found')
                except _Reply as r:
                    return handler._write(*_error(r.status, r.message))
                return self._export(handler, call, inst, rec, _FileSource(rec['_tar']))
        return super().stream(handler, call)

    # -- the import: the spool place, the budget, a real tarball ------------------------

    def backup_import(self, handler, call):
        fault = self._fault_for(call)
        project = call.query.get('project') or 'default'
        if fault is None or fault.kind == 'lost':
            try:
                caller = self._need_trust(call)
                project = self._project(call, caller)
                if project is None:
                    raise _Reply(400, 'all-projects is only for listing')
                from _incus_fake_ops import MAINTENANCE
                if self.clustered and (self.members.get(self.self_member) or {}).get('status') in MAINTENANCE:
                    raise _Reply(403, 'Cluster member is evacuated')
                budget = self._space_budget(project)
            except _Reply as r:
                handler.close_connection = True
                handler._write(*_error(r.status, r.message))
                return _drain(handler, int(call.headers.get('Content-Length') or 0))
        else:
            budget = -1
        member = self.self_member
        length = int(call.headers.get('Content-Length') or 0)
        rec = {'project': project, 'member': member, 'content_length': length, 'bytes': 0, 'sha256': None,
               'complete': False, 'cut': False, 'name': call.headers.get('X-Incus-name') or ''}
        self.backup_uploads.append(rec)
        mount, _, _, room = self.spool_place(member)
        n = _secrets.randbelow(10 ** 10)
        spool = {'member': member, 'place': mount, 'bytes': 0, 'room': room, 'refused': '', 'path': None}
        self.spools.append(spool)
        cut, self._cut_after = self._cut_after, None
        digest, kept = hashlib.sha256(), bytearray()
        out = None
        left = length
        try:
            while left > 0:
                piece = handler.rfile.read(min(_PIECE, left))
                if not piece:
                    break
                if out is None and not bytes(kept[:20] + piece[:20]).startswith(b'INCUS-FAKE-BACKUP'):
                    spool['path'] = os.path.join(self._work(), f'incus_backup_{n}')
                    out = open(spool['path'], 'wb')
                    out.write(bytes(kept))
                digest.update(piece)
                if len(kept) < self.upload_keep:
                    kept += piece[:self.upload_keep - len(kept)]
                rec['bytes'] += len(piece)
                spool['bytes'] = rec['bytes']
                left -= len(piece)
                if 0 <= budget < rec['bytes']:
                    spool['refused'] = QUOTA.format(n=rec['bytes'], q=budget)
                elif rec['bytes'] > room:
                    spool['refused'] = SPOOL_FULL.format(n=n)
                if spool['refused']:
                    call.body = bytes(kept)
                    handler.close_connection = True
                    handler._write(*_error(500, spool['refused']))
                    return _drain(handler, left)
                if out is not None:
                    out.write(piece)
                if cut is not None and rec['bytes'] >= cut:
                    rec['cut'] = True
                    call.body = bytes(kept)
                    return handler._reset()
            call.body = bytes(kept)
            if left > 0:
                handler.close_connection = True
                return None
            rec['sha256'] = digest.hexdigest()
            rec['complete'] = True
            if fault is not None and fault.kind != 'lost':
                return self._apply_fault(handler, fault)
            if out is not None:
                out.close()
                out = None
            try:
                if spool['path'] and tarlib.is_tarball(spool['path']):
                    op = self._import_tar(call, project, member, spool, rec['bytes'])
                    spool['path'] = None            # the restore owns it now
                else:
                    op = self._import_op(call, project, member, bytes(kept), rec['bytes'])
            except _Reply as r:
                return handler._write(*_error(r.status, r.message))
            except Exception as e:
                return handler._write(*_error(500, f'the fake failed: {e!r}'))
            if fault is not None:
                return handler._reset()
            handler._write(*_async(op))
            return None
        finally:
            if out is not None:
                out.close()
            if spool['path']:
                try:
                    os.unlink(spool['path'])        # the deferred os.Remove of createFromBackup
                except OSError:
                    pass

    def _space_budget(self, project):
        """project.GetSpaceBudget: -1 without limits.disk, else the limit less the project's
        count (0 when over)."""
        cfg = (self.projects.get(project) or {}).get('config') or {}
        if not cfg.get('limits.disk'):
            return -1
        from _incus_fake import _limit_value
        quota = _limit_value('limits.disk', cfg['limits.disk'])
        with self.lock:
            instances = [i for i in self.instances.values() if i['project'] == project]
            volumes = [v for v in self.volumes.values() if v['project'] == project]
            try:
                used = self._project_totals(project, ['limits.disk'], instances, volumes,
                                            skip_unset=False)['limits.disk']
            except ValueError as e:
                raise _Reply(500, str(e))
        return max(0, quota - used)

    def _import_tar(self, call, project, member, spool, size):
        path = spool['path']
        try:
            index = tarlib.read_info(path)
        except Refused as r:
            raise _Reply(r.status, r.text)
        container = index['config']['container']
        name = call.headers.get('X-Incus-name') or str(index.get('name') or '')
        from _incus_fake_ops import hostname_problem
        problem = hostname_problem(name)
        if problem:
            raise _Reply(400, f'Invalid instance name: {problem}')
        pool = call.headers.get('X-Incus-pool') or str(index.get('pool') or '')
        if pool not in self.pools:
            if call.headers.get('X-Incus-pool'):
                raise _Reply(500, 'Storage pool not found: Storage pool not found')
            prof = self.profiles.get((self._profile_project(project), 'default')) or {}
            pool = ((prof.get('devices') or {}).get('root') or {}).get('pool', '')
        itype = index.get('type') or container.get('type') or 'container'
        cfg0 = {str(k): str(v) for k, v in (container.get('config') or {}).items()}
        devs0 = {k: dict(v) for k, v in (container.get('devices') or {}).items()}
        profiles = list(container.get('profiles') or [])
        with self.lock:
            limit = self._limit_problem(project, new={'name': name, 'project': project, 'type': itype, 'config': cfg0,
                                                      'devices': devs0, 'profiles': profiles})
        if limit:
            raise _Reply(500, limit)
        self._spool_held[member] = self._spool_held.get(member, 0) + size
        url = f'/1.0/instances/{quote(name, safe="")}' + (f'?project={quote(project, safe="")}'
                                                          if project != 'default' else '')
        done = {}

        def restored():
            got = tarlib.unpack(path, index, pool, name, project, workdir=self._work())
            done.update(got)
            if got['fail']:
                raise ValueError(got['fail'])
            with self.lock:
                taken = self.instances.get((project, name))
                if taken is not None:
                    if taken['location'] == member:
                        raise ValueError('Create instance from backup: Cannot restore volume, already exists on '
                                         'target')
                    raise ValueError(f'Failed importing backup: Entry for instance "{name}" already exists in the '
                                     f'database')
                need = got['disk']['size'] if got['disk'] else sum(len(e['data']) for e in got['entries'])
                used, total = ((self.members.get(member) or {}).get('_pools') or {}).get(pool, (0, 1 << 62))
                if need > total - used:
                    raise ValueError('Create instance from backup: no space left on device (fake)')
                missing = [p for p in profiles if (self._profile_project(project), p) not in self.profiles]
                if missing:
                    raise ValueError(f'Failed importing backup: Failed loading profiles ({", ".join(profiles)}) for '
                                     f'instance: Profile not found')
                cfg = dict(cfg0)
                # no uuid in the index: a new one; one there is kept, a twin's too (lab)
                uid = cfg.get('volatile.uuid') or str(uuid.uuid4())
                if self.import_uuid == 'new':
                    uid = str(uuid.uuid4())
                    cfg['volatile.uuid.generation'] = uid
                elif self.import_uuid == 'refuse' and any(i['config'].get('volatile.uuid') == uid
                                                          for i in self.instances.values()):
                    raise ValueError(self.import_uuid_error.format(uuid=uid))
                cfg['volatile.uuid'] = uid
                cfg.setdefault('volatile.uuid.generation', uid)
                inst = self.add_instance(name, project=project, itype=itype, status='Stopped', location=member,
                                         config=cfg, devices=devs0, profiles=(), uuid_=uid,
                                         description=str(container.get('description') or ''))
                inst['profiles'] = profiles             # [] stays [] (lab)
                for k in [k for k in inst['config'] if (k.startswith('image.') or k == 'volatile.base_image')
                          and k not in cfg]:
                    inst['config'].pop(k)
                inst['architecture'] = container.get('architecture') or 'x86_64'
                inst['_content'] = Block(got['disk']['size'], path=got['disk']['path']) if got['disk'] \
                    else got['entries']
                inst['_import'] = {'warnings': got['warnings'], 'size': size}
                for snap in index.get('snapshots') or ():
                    inst['_snapshots'][snap] = self._snapshot_of(inst, snap)
            self.lifecycle('instance-created', _inst_url(inst), project, name, caller_fp=call.fingerprint,
                           context={'location': member, 'storage-pool': pool, 'type': itype}, location=member)

        released = []

        def release():
            # the spool counts in df until the restore ends (lab), then it is gone
            if released:
                return
            released.append(True)
            self._spool_held[member] = max(0, self._spool_held.get(member, 0) - size)
            try:
                os.unlink(path)
            except OSError:
                pass

        def effect():
            try:
                restored()
            finally:
                release()
        op = self._new_op(project, 'Restoring backup', {'instances': [url]}, member, effect, rollback=release)
        return op


class _FileSource:
    """A tarball file as the export sends it (size, chunk_at), never read whole."""

    def __init__(self, path):
        self.path = path
        self.size = os.path.getsize(path)

    def __len__(self):
        return self.size

    def chunk_at(self, pos, n):
        with open(self.path, 'rb') as f:
            f.seek(pos)
            return f.read(n)

    def sha256(self):
        h = hashlib.sha256()
        with open(self.path, 'rb') as f:
            for piece in iter(lambda: f.read(1 << 20), b''):
                h.update(piece)
        return h.hexdigest()


def _drain(handler, left):
    try:
        while left > 0:
            piece = handler.rfile.read(min(_PIECE, left))
            if not piece:
                return
            left -= len(piece)
    except (OSError, ValueError):
        pass


# ---------------------------------------------------------------------------
# the Proxmox VE side of a move: a node over SSH, the qm and pct REST calls
# ---------------------------------------------------------------------------

class PveRun:
    """One command a node got: argv as bash splits it, the bytes on stdin and stdout, rc."""

    def __init__(self, node, cmd, argv, timeout):
        self.node = node
        self.cmd = cmd
        self.argv = argv
        self.timeout = timeout
        self.stdin = 0
        self.stdout = 0
        self.rc = None
        self.stderr = ''

    def __repr__(self):
        return f'PveRun({self.node}, {self.argv}, rc={self.rc})'


def shell_problem(cmd):
    """Why a command line is more than one program and its words: an operator or an
    expansion outside single quotes (bash would run it). None when it is plain."""
    quote_ = None
    for i, c in enumerate(cmd):
        if quote_ == "'":
            if c == "'":
                quote_ = None
            continue
        if c == '\\' and quote_ is None:
            continue
        if c in ('$', '`'):
            return f'an expansion at {i}'
        if quote_ == '"':
            if c == '"':
                quote_ = None
            continue
        if c in ("'", '"'):
            quote_ = c
        elif c in ';|&<>\n(){}':
            return f'the operator {c!r} at {i}'
    return None


class _Chan:
    def __init__(self):
        self._done = threading.Event()
        self.rc = None
        self.on_eof = None

    def finish(self, rc):
        if self.rc is None:
            self.rc = rc
        self._done.set()

    def exit_status_ready(self):
        return self._done.is_set()

    def recv_exit_status(self):
        if not self._done.wait(30):
            raise AssertionError('the command waits for its stdin: shutdown_write() or close() it first')
        return self.rc

    def shutdown_write(self):
        if self.on_eof is not None:
            fn, self.on_eof = self.on_eof, None
            fn()

    def settimeout(self, t):
        pass


class _Out:
    def __init__(self, chan, chunks=(), run=None):
        self.channel = chan
        self._it = iter(chunks)
        self._buf = b''
        self._run = run

    def read(self, n=-1):
        out = bytearray(self._buf)
        self._buf = b''
        while n is None or n < 0 or len(out) < n:
            try:
                piece = next(self._it)
            except StopIteration:
                break
            out += piece
        if n is not None and n >= 0 and len(out) > n:
            self._buf = bytes(out[n:])
            out = out[:n]
        if self._run is not None:
            self._run.stdout += len(out)
        return bytes(out)

    def readline(self):
        return self.read()

    def __iter__(self):
        return iter(self.read().decode().splitlines(True))


class _In:
    def __init__(self, chan, sink=None, run=None):
        self.channel = chan
        self._sink = sink
        self._run = run
        self.closed = False

    def write(self, data):
        if self.closed:
            raise OSError('Socket is closed')
        if self._run is not None:
            self._run.stdin += len(data)
        if self._sink is not None:
            self._sink(bytes(data))

    def flush(self):
        pass

    def close(self):
        self.closed = True
        self.channel.shutdown_write()


class PveSsh:
    """The SSH client of one node (what _connect_ssh returns): exec_command and close."""

    def __init__(self, cluster, node):
        self.cluster = cluster
        self.node = node
        self.closed = False

    def exec_command(self, cmd, timeout=None, **kw):
        if self.closed:
            raise OSError('SSH session not active')
        return self.cluster._run(self.node, cmd, timeout)

    def get_transport(self):
        return types.SimpleNamespace(is_active=lambda: not self.closed)

    def close(self):
        self.closed = True


class _Resp:
    def __init__(self, status, data=None, message=''):
        self.status_code = status
        self.ok = status < 400
        self._doc = {'data': data} if status < 400 else {'data': None, 'message': message}
        self.text = json.dumps(self._doc)

    def json(self):
        return json.loads(self.text)


_STORAGE_PATHS = {'dir': '/var/lib/vz', 'nfs': '/mnt/pve/{s}', 'cifs': '/mnt/pve/{s}'}
_BLOCK_TYPES = ('lvm', 'lvmthin', 'zfspool', 'rbd', 'iscsidirect')


class PveCluster:
    """A Proxmox VE cluster as a move uses it: the manager (host, api_port, config, nodes,
    _api_get/_post/_put/_delete, _wait_for_task, get_vm_config) and one node stub per node
    behind SSH. Volumes are files under workdir, written and read as they stream.

    Per node: storages local (dir: vztmpl, iso, backup, images) and local-lvm (lvmthin:
    images, rootdir), bridge vmbr0. Seeding: add_storage, add_vm, add_ct, add_template.
    Knobs: fail(path_regex, status, message, method, times) for a REST call, fail_run(pattern,
    rc, stderr, times) for a node command, task_fails(upid_regex) for _wait_for_task,
    vzdump_shifted (a vzdump of an unprivileged CT writes host ids, 100000 up, instead of the
    guest's own: the shape a reader must catch), start_fails (a start task fails)."""

    def __init__(self, nodes=('pve2', 'pve3'), workdir=None, cluster_id='pve-lab', name='pve-lab'):
        self.id = cluster_id
        self.cluster_type = 'proxmox'
        self.is_connected = True
        self.host = '127.0.0.1'
        self.api_port = 8006
        self.config = types.SimpleNamespace(name=name, user='root@pam', ssh_user='root', ssh_key='', ssh_port=22,
                                            pass_='pw', ssl_verification=False, ssh_disabled=False, paused=False)
        self.nodes = {n: {'ip': f'10.0.9.{i + 2}', 'status': 'online', 'node': n} for i, n in enumerate(nodes)}
        self.workdir = str(workdir) if workdir else tempfile.mkdtemp(prefix='pve-stub-')
        self.storages = {}
        self.volumes = {}           # (node, volid) -> {'path', 'file', 'size', 'storage', 'format'}
        self.files = {}             # (node, path) -> real file (templates, scratch)
        self.guests = {}            # vmid -> {'type', 'node', 'config', 'status', 'rootfs'}
        self.calls = []
        self.runs = []
        self.faults = []
        self.run_faults = []
        self.failing_tasks = []
        self.vzdump_shifted = False
        self.start_fails = False
        self.tasks = {}
        self._next = 100
        self.lock = threading.RLock()
        for n in nodes:
            self.add_storage(n, 'local', 'dir', 'vztmpl,iso,backup,images')
            self.add_storage(n, 'local-lvm', 'lvmthin', 'images,rootdir')

    # -- seeding --------------------------------------------------------------------

    def add_storage(self, node, name, type='lvmthin', content='images,rootdir', free=64 << 30):
        self.storages.setdefault(node, {})[name] = {'storage': name, 'type': type, 'content': content,
                                                    'active': 1, 'enabled': 1, 'avail': int(free),
                                                    'total': int(free) * 2, 'shared': 0}
        return self.storages[node][name]

    def _volume_path(self, node, storage, name, vmid):
        st = self.storages[node][storage]
        if st['type'] in ('lvm', 'lvmthin'):
            return f'{storage}:{name}', f'/dev/pve/{name}'
        if st['type'] == 'zfspool':
            return f'{storage}:{name}', f'/dev/zvol/rpool/data/{name}'
        if st['type'] == 'rbd':
            return f'{storage}:{name}', f'/dev/rbd-pve/fsid/{storage}/{name}'
        base = _STORAGE_PATHS.get(st['type'], '/mnt/pve/{s}').format(s=storage)
        return f'{storage}:{vmid}/{name}.raw', f'{base}/images/{vmid}/{name}.raw'

    def alloc(self, node, storage, vmid, size, data=None, fmt='raw'):
        """A volume of size bytes on node (data: a Block or bytes to fill it with)."""
        with self.lock:
            st = self.storages[node][storage]
            n = 0
            while any(v['storage'] == storage and f'vm-{vmid}-disk-{n}' in k for (nd, k), v in self.volumes.items()
                      if nd == node):
                n += 1
            name = f'vm-{vmid}-disk-{n}'
            volid, path = self._volume_path(node, storage, name, vmid)
            if fmt == 'qcow2':
                volid, path = volid.replace('.raw', '.qcow2'), path.replace('.raw', '.qcow2')
            real = os.path.join(self.workdir, node, re.sub(r'[^A-Za-z0-9_.-]', '_', volid))
            os.makedirs(os.path.dirname(real), exist_ok=True)
            with open(real, 'wb') as f:
                if isinstance(data, Block):
                    for piece in data.chunks():
                        f.write(piece)
                elif data:
                    f.write(bytes(data))
                f.truncate(int(size))
            st['avail'] -= int(size)
            self.volumes[(node, volid)] = {'path': path, 'file': real, 'size': int(size), 'storage': storage,
                                           'format': fmt}
            self.files[(node, path)] = real
            return volid

    def add_vm(self, vmid, node='pve2', name=None, disk=None, size=None, storage='local-lvm', bios='seabios',
               status='stopped', memory=512, cores=1, ostype='l26', net0='virtio=BC:24:11:00:00:01,bridge=vmbr0',
               extra=None, fmt='raw'):
        """A qemu guest whose scsi0 holds disk (a Block, or size zero bytes)."""
        size = disk.size if isinstance(disk, Block) else int(size or (1 << 20))
        volid = self.alloc(node, storage, vmid, size, data=disk, fmt=fmt)
        cfg = {'name': name or f'vm{vmid}', 'memory': str(memory), 'cores': str(cores), 'sockets': '1',
               'ostype': ostype, 'bios': bios, 'scsihw': 'virtio-scsi-single', 'boot': 'order=scsi0',
               'scsi0': f'{volid},size={_pve_size(size)}', 'net0': net0,
               'smbios1': f'uuid={uuid.uuid4()}', 'vmgenid': str(uuid.uuid4()),
               'meta': f'creation-qemu=9.2.0,ctime={int(time.time())}'}
        if bios == 'ovmf':
            efi = self.alloc(node, storage, vmid, 4 << 20)
            cfg['efidisk0'] = f'{efi},efitype=4m,pre-enrolled-keys=0,size=4M'
        cfg.update(extra or {})
        with self.lock:
            self.guests[int(vmid)] = {'type': 'qemu', 'node': node, 'config': cfg, 'status': status}
            self._next = max(self._next, int(vmid) + 1)
        return cfg

    def add_ct(self, vmid, node='pve2', hostname=None, rootfs=None, storage='local-lvm', size_gb=1,
               unprivileged=True, status='stopped', memory=512, cores=1,
               net0='name=eth0,bridge=vmbr0,hwaddr=BC:24:11:00:00:02,ip=dhcp,type=veth', extra=None):
        """An lxc guest with rootfs entries (_incus_fake_tar.entry), the guest's own ids."""
        volid = self.alloc(node, storage, vmid, int(size_gb) << 30)
        cfg = {'hostname': hostname or f'ct{vmid}', 'memory': str(memory), 'swap': '512', 'cores': str(cores),
               'ostype': 'debian', 'arch': 'amd64', 'rootfs': f'{volid},size={size_gb}G', 'net0': net0}
        if unprivileged:
            cfg['unprivileged'] = '1'
        cfg.update(extra or {})
        with self.lock:
            self.guests[int(vmid)] = {'type': 'lxc', 'node': node, 'config': cfg, 'status': status,
                                      'rootfs': [dict(e) for e in (rootfs if rootfs is not None
                                                                   else default_rootfs(cfg['hostname']))]}
            self._next = max(self._next, int(vmid) + 1)
        return cfg

    def add_template(self, node, filename, data, storage='local'):
        """A file in the vztmpl content of storage (the template a pct create reads)."""
        path = f'/var/lib/vz/template/cache/{filename}'
        real = os.path.join(self.workdir, node, 'vztmpl', filename)
        os.makedirs(os.path.dirname(real), exist_ok=True)
        with open(real, 'wb') as f:
            f.write(data)
        self.files[(node, path)] = real
        return f'{storage}:vztmpl/{filename}'

    def file_of(self, node, path):
        """The real file behind a node path, None when the node has none there."""
        return self.files.get((node, path))

    # -- knobs ------------------------------------------------------------------------

    def fail(self, path, status=500, message='the stub was told to fail', method=None, times=1):
        self.faults.append({'re': re.compile(path), 'status': status, 'message': message, 'method': method,
                            'times': times})

    def fail_run(self, pattern, rc=1, stderr='the stub was told to fail\n', times=1):
        self.run_faults.append({'re': re.compile(pattern), 'rc': rc, 'stderr': stderr, 'times': times})

    def task_fails(self, pattern='.'):
        self.failing_tasks.append(re.compile(pattern))

    # -- the manager side -------------------------------------------------------------

    def ssh_blocked_reason(self, host=None):
        return None

    def ssh_password_to_offer(self, host=None, node=None):
        return 'pw'

    def configured_host(self, node):
        return (self.nodes.get(node) or {}).get('ip')

    def member_node_ip(self, node):
        return (self.nodes.get(node) or {}).get('ip')

    def node_for_address(self, host):
        return next((n for n, m in self.nodes.items() if m['ip'] == host), None)

    def _api(self):
        return True

    def connect_ssh(self, host, user=None, password=None, key_path=None, port=22, cluster_id=None, **kw):
        """xhm._connect_ssh: the node stub at host."""
        node = self.node_for_address(host)
        if node is None:
            raise OSError(f'[Errno 113] No route to host: {host}')
        return PveSsh(self, node)

    def node_exec(self, mgr, node, cmd, timeout=600, stdin_data=None, **kw):
        """utils.ssh._pve_node_exec: (rc, stdout, stderr) as text."""
        stdin, out, err = self._run(node, cmd, timeout)
        if stdin_data:
            stdin.write(stdin_data.encode() if isinstance(stdin_data, str) else stdin_data)
        stdin.close()
        text = out.read().decode('utf-8', 'replace')
        return out.channel.recv_exit_status(), text, err.read().decode('utf-8', 'replace')

    def patch(self, monkeypatch, *modules):
        """Point the SSH seams of each module (that has them) at this stub."""
        names = {'_connect_ssh': self.connect_ssh, '_pve_node_exec': self.node_exec,
                 '_resolve_pve_node_ip': lambda m, n: self.configured_host(n)}
        for mod in modules:
            for k, v in names.items():
                if hasattr(mod, k):
                    monkeypatch.setattr(mod, k, v)

    def _wait_for_task(self, node, upid, timeout=300, **kw):
        return not any(r.search(str(upid)) for r in self.failing_tasks) and self.tasks.get(upid, 'OK') == 'OK'

    def get_vm_config(self, node, vmid, vm_type='qemu'):
        g = self.guests.get(int(vmid))
        if g is None or g['node'] != node or g['type'] != vm_type:
            return {'success': False, 'error': f'Configuration file \'nodes/{node}/{vm_type}-server/{vmid}.conf\' '
                                                f'does not exist'}
        return {'success': True, 'config': {'raw': dict(g['config'])}}

    def _upid(self, node, kind, vmid, ok=True):
        upid = f'UPID:{node}:{os.getpid():08X}:{len(self.tasks):08X}:{int(time.time()):08X}:{kind}:{vmid}:root@pam:'
        self.tasks[upid] = 'OK' if ok else 'failed (stub)'
        return upid

    def _api_get(self, url, **kw):
        return self._request('GET', url, kw.get('params'))

    def _api_post(self, url, data=None, json=None, **kw):
        return self._request('POST', url, data if data is not None else json)

    def _api_put(self, url, data=None, json=None, **kw):
        return self._request('PUT', url, data if data is not None else json)

    def _api_delete(self, url, **kw):
        return self._request('DELETE', url, kw.get('params'))

    def _request(self, method, url, data):
        u = urlsplit(url)
        path = u.path.split('/api2/json', 1)[-1]
        q = dict(p.split('=', 1) for p in u.query.split('&') if '=' in p)
        q.update({str(k): str(v) for k, v in (data or {}).items()} if isinstance(data, dict) else {})
        self.calls.append((method, path, dict(q)))
        for f in self.faults:
            if f['times'] and f['re'].search(path) and (f['method'] in (None, method)):
                f['times'] -= 1
                return _Resp(f['status'], message=f['message'])
        try:
            with self.lock:
                return self._route(method, path, q)
        except KeyError as e:
            return _Resp(500, message=f'{e.args[0] if e.args else e}')

    def _route(self, method, path, q):
        segs = [unquote(s) for s in path.strip('/').split('/')]
        if segs == ['cluster', 'nextid']:
            return _Resp(200, str(self._next if self._next not in self.guests else max(self.guests) + 1))
        if segs == ['cluster', 'resources']:
            return _Resp(200, [{'vmid': v, 'type': g['type'], 'node': g['node'], 'status': g['status'],
                                'name': g['config'].get('name') or g['config'].get('hostname')}
                               for v, g in self.guests.items()])
        if segs == ['nodes']:
            return _Resp(200, [{'node': n, 'status': m['status']} for n, m in self.nodes.items()])
        if len(segs) == 2 and segs[0] == 'storage':
            st = next((s[segs[1]] for s in self.storages.values() if segs[1] in s), None)
            return _Resp(200, dict(st)) if st else _Resp(500, message=f"storage '{segs[1]}' does not exist")
        if len(segs) < 3 or segs[0] != 'nodes' or segs[1] not in self.nodes:
            return _Resp(501, message=f'Method \'{method} /{path.strip("/")}\' not implemented')
        node, rest = segs[1], segs[2:]
        if rest == ['storage']:
            return _Resp(200, [dict(s) for s in self.storages[node].values()])
        if rest == ['network']:
            return _Resp(200, [{'iface': 'vmbr0', 'type': 'bridge', 'active': 1, 'address': self.nodes[node]['ip']}])
        if rest[0] in ('qemu', 'lxc'):
            return self._guest_route(method, node, rest[0], rest[1:], q)
        if rest[0] == 'tasks' and len(rest) >= 3 and rest[2] == 'status':
            state = self.tasks.get(rest[1], 'OK')
            return _Resp(200, {'status': 'stopped', 'exitstatus': state, 'upid': rest[1]})
        return _Resp(501, message=f'Method \'{method} /{path.strip("/")}\' not implemented')

    def _guest_route(self, method, node, kind, rest, q):
        if not rest:
            if method == 'GET':
                return _Resp(200, [{'vmid': v, 'status': g['status'], 'name': g['config'].get('name')}
                                   for v, g in self.guests.items() if g['node'] == node and g['type'] == kind])
            if method == 'POST':
                return self._create(node, kind, q)
            return _Resp(501, message='not implemented')
        vmid = int(rest[0])
        g = self.guests.get(vmid)
        if g is None or g['node'] != node or g['type'] != kind:
            return _Resp(500, message=f"Configuration file 'nodes/{node}/{kind}-server/{vmid}.conf' does not exist")
        sub = rest[1:]
        if not sub and method == 'DELETE':
            if g['status'] == 'running':
                return _Resp(500, message=f'VM {vmid} is running - destroy failed')
            for k, v in list(g['config'].items()):
                if re.match(r'^(scsi|virtio|sata|ide|efidisk|tpmstate|rootfs|mp)\d*$', k) and ':' in str(v):
                    self._free_volume(node, str(v).split(',')[0])
            del self.guests[vmid]
            return _Resp(200, self._upid(node, f'{kind}destroy', vmid))
        if sub == ['config']:
            if method == 'GET':
                return _Resp(200, dict(g['config']))
            for k, v in q.items():
                if k == 'delete':
                    for d in v.split(','):
                        g['config'].pop(d.strip(), None)
                    continue
                if k in ('digest', 'node', 'vmid'):
                    continue
                if re.match(r'^(scsi|virtio|sata|ide)\d+$', k):
                    vol = v.split(',')[0]
                    if (node, vol) not in self.volumes:
                        return _Resp(500, message=f"volume '{vol}' does not exist")
                    v = f'{v},size={_pve_size(self.volumes[(node, vol)]["size"])}' if 'size=' not in v else v
                g['config'][k] = v
            return _Resp(200, None if method == 'PUT' else self._upid(node, f'{kind}config', vmid))
        if sub == ['status', 'current'] and method == 'GET':
            return _Resp(200, {'status': g['status'], 'vmid': vmid, 'name': g['config'].get('name') or
                               g['config'].get('hostname'), 'qmpstatus': g['status']})
        if len(sub) == 2 and sub[0] == 'status' and method == 'POST':
            action = sub[1]
            if action == 'start':
                if self.start_fails:
                    return _Resp(200, self._upid(node, f'{kind}start', vmid, ok=False))
                g['status'] = 'running'
            elif action in ('stop', 'shutdown'):
                g['status'] = 'stopped'
            return _Resp(200, self._upid(node, f'{kind}{action}', vmid))
        return _Resp(501, message='not implemented')

    def _create(self, node, kind, q):
        try:
            vmid = int(q.get('vmid') or 0)
        except ValueError:
            return _Resp(400, message="vmid: type check ('integer') failed")
        if not vmid:
            return _Resp(400, message='vmid: property is missing and it is not optional')
        if vmid in self.guests:
            return _Resp(500, message=f"unable to create {'VM' if kind == 'qemu' else 'CT'} {vmid} - "
                                       f"{'VM' if kind == 'qemu' else 'CT'} {vmid} already exists on node "
                                       f"'{self.guests[vmid]['node']}'")
        cfg = {k: v for k, v in q.items() if k not in ('vmid', 'node', 'ostemplate', 'restore', 'force', 'start',
                                                       'password', 'ssh-public-keys', 'storage')}
        guest = {'type': kind, 'node': node, 'config': cfg, 'status': 'stopped'}
        if kind == 'qemu':
            for k, v in list(cfg.items()):
                if not re.match(r'^(scsi|virtio|sata|ide|efidisk)\d+$', k):
                    continue
                vol = str(v).split(',')[0]
                m = re.match(r'^([\w.-]+):(\d+(?:\.\d+)?)$', vol)
                if m and not str(v).startswith('none'):
                    size = int(float(m.group(2)) * (1 << 30)) if not k.startswith('efidisk') else 4 << 20
                    vol = self.alloc(node, m.group(1), vmid, size)
                    cfg[k] = f'{vol}{str(v)[len(m.group(0)):]},size={_pve_size(size)}'
                elif ':' in vol and (node, vol) not in self.volumes and 'media=cdrom' not in str(v):
                    return _Resp(500, message=f"volume '{vol}' does not exist")
            cfg.setdefault('smbios1', f'uuid={uuid.uuid4()}')
            cfg.setdefault('vmgenid', str(uuid.uuid4()))
            cfg.setdefault('meta', f'creation-qemu=9.2.0,ctime={int(time.time())}')
        else:
            tmpl = q.get('ostemplate') or ''
            m = re.match(r'^([\w.-]+):vztmpl/(.+)$', tmpl)
            real = self.files.get((node, f'/var/lib/vz/template/cache/{m.group(2)}')) if m else None
            if real is None:
                return _Resp(500, message=f"unable to create CT {vmid} - volume '{tmpl}' does not exist")
            rootfs = str(cfg.get('rootfs') or '')
            mr = re.match(r'^([\w.-]+):(\d+(?:\.\d+)?)', rootfs)
            if not mr:
                return _Resp(400, message='rootfs: invalid format')
            vol = self.alloc(node, mr.group(1), vmid, int(float(mr.group(2)) * (1 << 30)))
            cfg['rootfs'] = f'{vol},size={mr.group(2)}G'
            entries, outside = _read_template(real, unprivileged=cfg.get('unprivileged') in ('1', 1, True))
            if cfg.get('ostype') != 'unmanaged' and not q.get('password'):
                # PVE::LXC::Setup's post-create hook of a managed CT: no password given, root's is '*'
                for e in entries:
                    if e['name'] == 'etc/shadow':
                        e['data'] = re.sub(rb'(?m)^root:[^:]*:', b'root:*:', e['data'])
            guest['rootfs'] = entries
            guest['ids_out_of_range'] = outside
            guest['template'] = tmpl
        self.guests[vmid] = guest
        self._next = max(self._next, vmid + 1)
        return _Resp(200, self._upid(node, f'{kind}create', vmid))

    def _free_volume(self, node, volid):
        v = self.volumes.pop((node, volid), None)
        if v is None:
            return False
        self.storages[node][v['storage']]['avail'] += v['size']
        self.files.pop((node, v['path']), None)
        try:
            os.unlink(v['file'])
        except OSError:
            pass
        return True

    # -- the node side ------------------------------------------------------------------

    def _run(self, node, cmd, timeout):
        chan = _Chan()
        run = PveRun(node, cmd, None, timeout)
        self.runs.append(run)
        err_chan = chan

        def done(rc, out=b'', err=''):
            run.rc, run.stderr = rc, err
            chan.finish(rc)
            return _In(chan, run=run), _Out(chan, [out] if isinstance(out, bytes) else out, run), \
                _Out(err_chan, [err.encode()])
        problem = shell_problem(cmd)
        if problem:
            return done(2, err=f'the node stub runs one program and its words, not a shell line ({problem})\n')
        try:
            argv = shlex.split(cmd)
        except ValueError as e:
            return done(2, err=f'bash: {e}\n')
        run.argv = argv
        for f in self.run_faults:
            if f['times'] and f['re'].search(cmd):
                f['times'] -= 1
                return done(f['rc'], err=f['stderr'])
        if not argv:
            return done(0)
        prog = argv[0].rsplit('/', 1)[-1]
        handler = getattr(self, '_cmd_' + prog.replace('-', '_'), None)
        if handler is None:
            return done(127, err=f'bash: line 1: {argv[0]}: command not found\n')
        with self.lock:
            return handler(node, argv[1:], chan, run, done)

    def _vol_of_path(self, node, path):
        return next((v for (nd, k), v in self.volumes.items() if nd == node and v['path'] == path), None)

    def _cmd_pvesm(self, node, args, chan, run, done):
        if not args:
            return done(255, err='ERROR: no command specified\n')
        sub, rest = args[0], args[1:]
        if sub == 'path' and len(rest) == 1:
            v = self.volumes.get((node, rest[0]))
            if v is None:
                m = re.match(r'^([\w.-]+):vztmpl/(.+)$', rest[0])
                if m and m.group(1) in self.storages[node]:
                    return done(0, f'/var/lib/vz/template/cache/{m.group(2)}\n'.encode())
                if not re.match(r'^[\w.-]+:\S+$', rest[0]):
                    return done(255, err=f"unable to parse volume ID '{rest[0]}'\n")
                return done(255, err=f"no such volume '{rest[0]}'\n")
            return done(0, (v['path'] + '\n').encode())
        if sub == 'alloc' and len(rest) >= 4:
            storage, vmid, name, kb = rest[:4]
            fmt = rest[rest.index('--format') + 1] if '--format' in rest[:-1] else 'raw'
            st = self.storages[node].get(storage)
            if st is None:
                return done(255, err=f"storage '{storage}' does not exist\n")
            if name:
                return done(255, err='the node stub allocates unnamed volumes only (fake)\n')
            if st['type'] in _BLOCK_TYPES and fmt != 'raw':
                return done(255, err=f"unsupported format '{fmt}'\n")
            size = int(kb) * 1024
            if size > st['avail']:
                return done(255, err=f"lvcreate 'pve/vm-{vmid}-disk-0' error:   Volume group \"pve\" has "
                                     f"insufficient free space\n")
            volid = self.alloc(node, storage, vmid, size, fmt=fmt)
            return done(0, f"successfully created '{volid}'\n".encode())
        if sub == 'free' and len(rest) == 1:
            m = re.match(r'^([\w.-]+):vztmpl/(.+)$', rest[0])
            if m and (node, f'/var/lib/vz/template/cache/{m.group(2)}') in self.files:
                real = self.files.pop((node, f'/var/lib/vz/template/cache/{m.group(2)}'))
                try:
                    os.unlink(real)
                except OSError:
                    pass
                return done(0)
            if not self._free_volume(node, rest[0]):
                return done(255, err=f"no such volume '{rest[0]}'\n")
            return done(0)
        return done(255, err=f'the node stub knows pvesm path, alloc and free (fake): {sub}\n')

    @staticmethod
    def _dd_args(args):
        opts = {}
        for a in args:
            k, sep, v = a.partition('=')
            if not sep:
                return None
            opts[k] = v
        return opts

    def _cmd_dd(self, node, args, chan, run, done):
        opts = self._dd_args(args)
        if opts is None or ('if' in opts) == ('of' in opts):
            return done(1, err='dd: the node stub reads if= or writes of=, one of them (fake)\n')
        bs = opts.get('bs', '512')
        if 'if' in opts:
            real = self.files.get((node, opts['if']))
            if real is None:
                return done(1, err=f"dd: failed to open '{opts['if']}': No such file or directory\n")

            def chunks():
                with open(real, 'rb') as f:
                    while True:
                        piece = f.read(CHUNK_PVE)
                        if not piece:
                            return
                        yield piece
            run.rc = 0
            chan.finish(0)
            return _In(chan, run=run), _Out(chan, chunks(), run), _Out(chan, [b''])
        path = opts['of']
        real = self.files.get((node, path))
        vol = self._vol_of_path(node, path)
        if real is None:
            if not path.startswith('/var/lib/vz/template/cache/'):
                return done(1, err=f"dd: failed to open '{path}': No such file or directory\n")
            real = os.path.join(self.workdir, node, 'vztmpl', path.rsplit('/', 1)[-1])
            os.makedirs(os.path.dirname(real), exist_ok=True)
            self.files[(node, path)] = real
        seek = int(opts.get('seek', '0') or 0)
        if seek and 'seek_bytes' not in opts.get('oflag', ''):
            seek *= _bs(bs)
        mode = 'r+b' if os.path.exists(real) and 'notrunc' in opts.get('conv', '') else 'wb'
        f = open(real, mode)
        f.seek(seek)
        state = {'pos': seek, 'err': ''}
        cap = vol['size'] if vol is not None else None

        def sink(data):
            if state['err']:
                return
            if cap is not None and state['pos'] + len(data) > cap:
                f.write(data[:max(0, cap - state['pos'])])
                state['err'] = f"dd: error writing '{path}': No space left on device\n"
                state['pos'] = cap
                return
            f.write(data)
            state['pos'] += len(data)
        err_out = _Out(chan, [])

        def eof():
            f.close()
            rc = 1 if state['err'] else 0
            run.rc, run.stderr = rc, state['err']
            err_out._it = iter([state['err'].encode()])
            chan.finish(rc)
        chan.on_eof = eof
        return _In(chan, sink, run), _Out(chan, [], run), err_out

    def _cmd_vzdump(self, node, args, chan, run, done):
        if not args or not args[0].isdigit():
            return done(255, err='vzdump: missing guest id (fake)\n')
        vmid = int(args[0])
        g = self.guests.get(vmid)
        if g is None or g['node'] != node:
            return done(255, err=f"unable to find VM '{vmid}' on node '{node}'\n")
        if '--stdout' not in args:
            return done(255, err='the node stub dumps to --stdout only (fake)\n')
        if g['type'] != 'lxc':
            return done(255, err='the node stub dumps containers only (fake)\n')
        mode = args[args.index('--mode') + 1] if '--mode' in args[:-1] else 'snapshot'
        was = g['status']
        if mode == 'stop' and was == 'running':
            g['status'] = 'stopped'
        conf = ''.join(f'{k}: {v}\n' for k, v in g['config'].items())
        shifted = self.vzdump_shifted and g['config'].get('unprivileged') in ('1', 1, True)
        path = os.path.join(self.workdir, node, f'vzdump-{vmid}-{uuid.uuid4().hex[:8]}.tar')
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as f:
            tarlib.vzdump_tar(f, g['rootfs'], conf, shifted=shifted)
        if mode == 'stop' and was == 'running':
            g['status'] = 'running'
        g.setdefault('dumps', []).append({'mode': mode, 'shifted': shifted})

        def chunks():
            try:
                with open(path, 'rb') as f:
                    while True:
                        piece = f.read(CHUNK_PVE)
                        if not piece:
                            return
                        yield piece
            finally:
                os.unlink(path)
        info = '' if '--quiet' in args else (f'INFO: starting new backup job: vzdump {" ".join(args)}\n'
                                             f'INFO: Starting Backup of VM {vmid} (lxc)\n'
                                             f'INFO: Backup job finished successfully\n')
        run.rc = 0
        chan.finish(0)
        return _In(chan, run=run), _Out(chan, chunks(), run), _Out(chan, [info.encode()])

    def _cmd_lvchange(self, node, args, chan, run, done):
        return done(0)

    def _cmd_test(self, node, args, chan, run, done):
        if len(args) != 2 or args[0] not in ('-b', '-f', '-e'):
            return done(2, err='test: the node stub knows -b -f -e (fake)\n')
        vol = self._vol_of_path(node, args[1])
        if args[0] == '-b':
            ok = vol is not None and self.storages[node][vol['storage']]['type'] in _BLOCK_TYPES
        else:
            ok = (node, args[1]) in self.files
        return done(0 if ok else 1)

    def _cmd_rm(self, node, args, chan, run, done):
        paths = [a for a in args if not a.startswith('-')]
        for p in paths:
            if self._vol_of_path(node, p) is not None:
                return done(1, err=f"rm: cannot remove '{p}': a volume of the stub, use pvesm free (fake)\n")
            real = self.files.pop((node, p), None)
            if real:
                try:
                    os.unlink(real)
                except OSError:
                    pass
        return done(0)

    def _cmd_stat(self, node, args, chan, run, done):
        real = self.files.get((node, args[-1])) if args else None
        if real is None:
            return done(1, err=f"stat: cannot statx '{args[-1] if args else ''}': No such file or directory\n")
        return done(0, f'{os.path.getsize(real)}\n'.encode())

    def _cmd_blockdev(self, node, args, chan, run, done):
        vol = self._vol_of_path(node, args[-1]) if args else None
        if vol is None or '--getsize64' not in args:
            return done(1, err='blockdev: cannot open (fake)\n')
        return done(0, f'{vol["size"]}\n'.encode())

    def _cmd_sha256sum(self, node, args, chan, run, done):
        real = self.files.get((node, args[-1])) if args else None
        if real is None:
            return done(1, err='sha256sum: No such file or directory\n')
        with open(real, 'rb') as f:
            h = hashlib.sha256()
            for piece in iter(lambda: f.read(CHUNK_PVE), b''):
                h.update(piece)
        return done(0, f'{h.hexdigest()}  {args[-1]}\n'.encode())


CHUNK_PVE = 4 << 20


def _bs(text):
    m = re.match(r'^(\d+)([KMG]?)$', str(text))
    if not m:
        return 512
    return int(m.group(1)) << {'': 0, 'K': 10, 'M': 20, 'G': 30}[m.group(2)]


def _pve_size(n):
    n = int(n)
    for unit, shift in (('T', 40), ('G', 30), ('M', 20), ('K', 10)):
        if n >= 1 << shift and n % (1 << shift) == 0:
            return f'{n >> shift}{unit}'
    return f'{n}'


def _read_template(real, unprivileged=True):
    """The rootfs a pct create unpacks from a template tarball: entries with the ids of the
    archive; for an unprivileged CT the ids at or above 65536 are outside the CT's map and
    show as nobody (65534) inside. Returns (entries, names whose ids were outside)."""
    import tarfile
    entries, outside = [], []
    with tarfile.open(real, mode='r|*') as tar:
        for ti in tar:
            name = ti.name[2:] if ti.name.startswith('./') else ti.name.lstrip('/')
            if not name or name == '.':
                continue
            kind = 'dir' if ti.isdir() else 'symlink' if ti.issym() else 'hardlink' if ti.islnk() else \
                'file' if ti.isfile() else None
            if kind is None:
                continue
            uid, gid = ti.uid, ti.gid
            if unprivileged and (uid >= 65536 or gid >= 65536):
                outside.append(name)
                uid, gid = (65534 if uid >= 65536 else uid), (65534 if gid >= 65536 else gid)
            data = b''
            if kind == 'file':
                f = tar.extractfile(ti)
                data = f.read() if f is not None else b''
            link = ti.linkname[2:] if kind == 'hardlink' and ti.linkname.startswith('./') else ti.linkname
            entries.append(entry(name, kind, data=data, mode=ti.mode, uid=uid, gid=gid, link=link))
    return entries, outside
