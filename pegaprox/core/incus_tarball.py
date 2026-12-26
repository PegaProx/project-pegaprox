# -*- coding: utf-8 -*-
"""
Incus backup tarball - Layer 5
The instance backup tarball of Incus, written by PegaProx for a guest that comes from
another hypervisor and read for one that leaves. It is the one form in which Incus takes a
raw disk: a VM image must be qcow2, and there is no conversion source.

MK Dec 2026 - Incus support, phase 4a (#542). Functions, no manager state. The layout is
the one of Incus 7.0.2, probed on the lab (26.12.2026):

  index_for(name, vm_type, pool, spec, arch, project='default')
                 backup/index.yaml as a dict: name, backend, pool, optimized false, type
                 container or virtual-machine, config.container (the guest of spec: limits,
                 firmware, the root disk and the NICs) and config.volume (config {}, name,
                 type, content_type filesystem or block, project). Incus fails an import
                 without the volume struct. No volatile key: without volatile.uuid Incus
                 makes a new one, with one it keeps it even when another guest has it.
                 TarballError for a spec that is not moved (a disk besides the root disk,
                 a privileged CT, a BIOS guest with secure boot on)
  vm_stream(index, size, reader) -> (chunks, length)
                 a VM tarball in pieces: backup/index.yaml, the directory entry
                 backup/virtual-machine (the unpack fails without it) and
                 backup/virtual-machine.img, `size` raw bytes from reader. chunks has
                 read(n) for IncusClient.upload, whose body is never chunked: length is
                 exact before the first byte. A reader that ends early or breaks, and a
                 cancel, cut the upload (INCUS_UPLOAD_SHORT): Incus never takes a short
                 body for the whole one
  vm_spool(index, size, reader, path) -> length
                 the same tarball gzip compressed into a scratch file: raw, a disk spools
                 at its full size on the member, compressed at what it holds
  ct_spool(index, entries, path, cap) -> length
                 a CT tarball gzip compressed into a scratch file, since its length is not
                 known up front: backup/index.yaml, backup/container and the entries under
                 backup/container/rootfs, their owners as they come (a 7.0.2 tarball holds
                 the ids of the guest's namespace, 0-based). Refused past cap bytes of tar;
                 the room left on the file system is read again as it grows
  write_tree(entries, write)
                 the same entries as a plain tarball (./etc/...) into any writer
  tree(stream)   the entries of any tarball read as a stream (a vzdump of a CT), checked
  read(stream)   an Incus backup tarball read as a stream (r|*, never seeked): .index
                 (its top-level fields; index.yaml at most 1 MiB, as Incus reads it), then
                 .disk() of a VM or .rootfs() of a CT
  layout_refusal(version)
                 why a server is no peer of these tarballs: the layout is Incus' own, a
                 server below 7.0 is refused

  make_scratch(path), drop_scratch(path), sweep_scratch(parent)
                 the scratch directory of a move on the PegaProx host (task.scratch): made
                 0700 and marked with a lock file this process holds while the move runs,
                 removed with what is in it on every exit of the run. A directory whose mark
                 no process holds any more (PegaProx was killed or restarted mid-move, its
                 finally never ran) is removed by the next move that makes one

Incus refuses a bad tarball only once the whole upload is spooled on its member, so every
tarball of PegaProx is checked against this layout (check_index) before its first byte
goes out. Both ways a name is refused that is absolute, holds '..' or lies behind a
symlink, and so is a hardlink to what the tree does not hold before it, a symlink whose
own target climbs out of the tree (an absolute one points into the guest's own root; a
chain of links is resolved by the guest in its own root, and nothing is written behind a
link), a block device, a character device other than those a container is given anyway
(null, zero, full, random, urandom, tty, console, ptmx, tun, fuse and the 0:0 whiteout), a
tree of more than TREE_MAX files and links (the hardlink check keeps each of them), a
global pax header and a header record past 64 KiB (tarfile reads one whole into memory).
Nothing here holds more than a piece of a disk in memory, and the writes, reads and the
fsync of a spool run in gevent's threadpool, never on the hub.
"""

import errno
import os
import re
import shutil
import stat
import tarfile
import time
import zlib

try:
    import fcntl
except ImportError:         # no flock: scratch directories are not marked, none is swept
    fcntl = None

from pegaprox.core.incus_client import IncusError, valid_instance_name, valid_name, valid_network_name, valid_project

BLOCK = tarfile.BLOCKSIZE
RECORD = tarfile.RECORDSIZE
FORMAT = tarfile.PAX_FORMAT
INDEX = 'backup/index.yaml'
INDEX_MAX = 1 << 20                     # what Incus reads of it (backup_info.go, MaxBytesReader)
VM_DIR = 'backup/virtual-machine'
VM_IMG = 'backup/virtual-machine.img'
CT_DIR = 'backup/container'
ROOTFS = 'backup/container/rootfs'
PIECE = 1 << 20
HEADER_MAX = 64 << 10                   # a pax record or a GNU long name, read whole by tarfile
SPARSE_MAX = 1 << 16                    # GNU sparse map entries of one member
LAYOUT_MIN = (7, 0)
ARCHES = ('x86_64', 'aarch64', 'i686', 'armv7l', 'ppc64le', 's390x', 'riscv64')
GZIP_LEVEL = 1                          # zeros shrink as well as at 6, at a fraction of the CPU
ROOM_EVERY = 64 << 20                   # the free space of a spool is read again after this much
ROOM_RESERVE = 1 << 30                  # and this much stays free on its file system
ID_MAX = (1 << 32) - 2
TREE_MAX = 4 << 20                      # files and links of a tree, each kept (as its hash) for the checks
SCRATCH_MARK = '.pegaprox-move'

REFUSED = 'INCUS_TARBALL_REFUSED'
TOO_LARGE = 'INCUS_IMPORT_TOO_LARGE'
NO_SPACE = 'INCUS_NO_SPACE'
CUT = 'INCUS_UPLOAD_SHORT'
SHORT = 'INCUS_STREAM_SHORT'
CANCELLED = 'XHM_CANCELLED'

_VOLATILE = 'volatile.'
_KEY_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,127}\Z')
_MAC_RE = re.compile(r'^[0-9a-f]{2}(?::[0-9a-f]{2}){5}\Z')
_DEVICE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,31}\Z')
_TOP_RE = re.compile(r'^(["\']?)([a-z_]{1,32})\1:(?:[ \t]+(.*?))?[ \t]*\Z')
_PRINTABLE = re.compile(r'^[\x20-\x7e]*\Z')
_TOP_KEYS = ('name', 'backend', 'pool', 'optimized', 'optimized_header', 'type')
_KEEP_PAX = ('SCHILY.xattr.',)
# MK Dec 2026 - a rootfs holds files, directories, links, character devices and fifos. No guest
# needs a block device node of its own, and one in a tarball is a way to the host's disks
_KINDS = {tarfile.REGTYPE: 'file', tarfile.AREGTYPE: 'file', tarfile.GNUTYPE_SPARSE: 'file',
          tarfile.DIRTYPE: 'dir', tarfile.SYMTYPE: 'symlink', tarfile.LNKTYPE: 'hardlink',
          tarfile.CHRTYPE: 'char', tarfile.FIFOTYPE: 'fifo'}
# MK Dec 2026 - and of the character devices only those LXC gives every container anyway: a node
# of another (1:1 /dev/mem, a console of the host) would reach a device of the member's host
_CHAR_OK = frozenset({(1, 3), (1, 5), (1, 7), (1, 8), (1, 9), (5, 0), (5, 1), (5, 2), (10, 200), (10, 229),
                      (0, 0)})
_SCRATCH_RE = re.compile(r'^xhm-[0-9a-f]{8}-[0-9a-f]{32}\Z')


class TarballError(ValueError):
    """A tarball refused, or one that could not be written: the text says what of it (never
    a path of the PegaProx host), code and status are those of the answer."""

    def __init__(self, text, code=REFUSED, status=400):
        super().__init__(text)
        self.text, self.code, self.status = text, code, status

    def failure(self):
        return {'success': False, 'error': self.text, 'code': self.code, 'http_status': self.status}


def _itype(vm_type):
    if vm_type in ('qemu', 'virtual-machine'):
        return 'virtual-machine'
    if vm_type in ('lxc', 'container'):
        return 'container'
    raise TarballError(f'{str(vm_type)[:20]} is no guest type of a move (qemu or lxc)')


def layout_refusal(version):
    """None when a server of `version` ((major, minor, patch) as incus_identity.server_version
    reads it) takes and gives the tarballs of this module, else the text why not."""
    if not isinstance(version, tuple) or len(version) < 2 or not all(isinstance(v, int) for v in version[:2]):
        return 'The version of this Incus server could not be read: a move needs Incus 7.0 or later'
    if tuple(version[:2]) < LAYOUT_MIN:
        shown = '.'.join(str(v) for v in version[:3])
        return (f'Incus {shown} is older than 7.0: the backup tarball of a move is written in the layout of '
                f'Incus 7.0, which an older server may not read')
    return None


def _too_large(cap, what='The guest'):
    return TarballError(f'{what} is larger than {cap / (1 << 30):g} GB, what PEGAPROX_INCUS_XHM_MAX_GB allows',
                        code=TOO_LARGE, status=413)


# -- index.yaml --------------------------------------------------------------------------

def _plain(text, limit=200):
    """Printable ASCII of a text of the guest (its description): what the index takes."""
    return ''.join(c for c in str(text or '') if ' ' <= c <= '~')[:limit]


def _whole(value, what, low, high):
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise TarballError(f'{what} is a whole number from {low} to {high}')
    return value


def _root_of(spec):
    """The root disk of a spec, refused when the guest has more disks (D9: the root disk only)."""
    disks = spec.get('disks') if isinstance(spec.get('disks'), list) else []
    roots = [d for d in disks if isinstance(d, dict) and d.get('root')]
    more = [str(d.get('id') or '?')[:32] for d in disks if not isinstance(d, dict) or not d.get('root')]
    if more:
        raise TarballError(f'Only the root disk moves in this release; the guest has more: {", ".join(more)}',
                           code='XHM_DISKS_REFUSED')
    if len(roots) > 1:
        raise TarballError('The guest names more than one root disk')
    return roots[0] if roots else {}


def _nic_devices(spec, itype):
    out = {}
    nics = spec.get('nics') if isinstance(spec.get('nics'), list) else []
    for i, nic in enumerate(nics):
        if not isinstance(nic, dict):
            raise TarballError('A NIC of the guest is no object')
        dev = str(nic.get('id') or f'eth{i}')
        net = nic.get('network')
        if not _DEVICE_RE.match(dev) or dev == 'root' or dev in out:
            raise TarballError(f'{dev[:32]} is no NIC name Incus takes')
        if not valid_network_name(net):
            raise TarballError(f'NIC {dev} has no network of the target: map every NIC to one')
        row = {'type': 'nic', 'network': net}
        name = nic.get('name') or (dev if itype == 'container' else '')
        if name:
            if not _DEVICE_RE.match(str(name)):
                raise TarballError(f'{str(name)[:32]} is no interface name')
            row['name'] = str(name)
        mac = str(nic.get('hwaddr') or '').lower()
        if mac:
            if not _MAC_RE.match(mac):
                raise TarballError(f'{mac[:32]} is no MAC address')
            row['hwaddr'] = mac
        out[dev] = row
    return out


def index_for(name, vm_type, pool, spec, arch, project='default'):
    """backup/index.yaml of a new guest `name` from `spec` (the shape of xhm_guest_spec), as a
    dict for vm_stream, vm_spool and ct_spool (see the module docstring). TarballError for a
    spec that is not moved as it is."""
    itype = _itype(vm_type)
    if not valid_instance_name(name):
        raise TarballError('The name of a guest is a host name: letters, digits and dashes')
    if not valid_name(pool):
        raise TarballError('Invalid storage pool name')
    if not valid_project(project):
        raise TarballError('Invalid project name')
    if arch not in ARCHES:
        raise TarballError(f'{str(arch)[:20]} is no architecture Incus runs')
    if not isinstance(spec, dict) or getattr(spec, 'unavailable', False):
        raise TarballError('There is no guest to move')
    vm = itype == 'virtual-machine'
    cfg = {}
    if spec.get('cpus') is not None:
        cfg['limits.cpu'] = str(_whole(spec['cpus'], 'cpus', 1, 512))
    if spec.get('memory_mib') is not None:
        cfg['limits.memory'] = f"{_whole(spec['memory_mib'], 'memory_mib', 16, 1 << 24)}MiB"
    if vm:
        csm, secure = spec.get('csm') is True, spec.get('secureboot') is True
        if csm and secure:
            # MK Dec 2026 - Incus boots a BIOS guest only with both (driver_qemu.go:1389)
            raise TarballError('A BIOS guest boots on Incus with security.csm and without secure boot: '
                               'secureboot must be off', code='XHM_FIRMWARE_REFUSED')
        cfg['security.secureboot'] = 'true' if secure else 'false'
        if csm:
            cfg['security.csm'] = 'true'
    else:
        if spec.get('privileged'):
            raise TarballError('A privileged container is not moved: only unprivileged ones are',
                               code='XHM_PRIVILEGED_REFUSED')
        if spec.get('nesting'):
            cfg['security.nesting'] = 'true'
    for key, field in (('image.os', 'os'), ('image.release', 'release')):
        if spec.get(field):
            cfg[key] = _plain(spec[field], 64)
    root = {'type': 'disk', 'path': '/', 'pool': pool}
    disk = _root_of(spec)
    size = disk.get('size_bytes', disk.get('size'))
    if size is not None:
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            raise TarballError('The size of the root disk is a whole number of bytes')
        root['size'] = str(size)
    devices = {'root': root}
    devices.update(_nic_devices(spec, itype))
    profiles = spec.get('profiles') or []
    if not isinstance(profiles, list) or not all(valid_name(p) for p in profiles) or len(set(profiles)) != len(profiles):
        raise TarballError('Profiles are a list of profile names, each once')
    container = {'architecture': arch, 'config': cfg, 'devices': devices, 'ephemeral': False,
                 'profiles': list(profiles), 'stateful': False,
                 'description': _plain(spec.get('description')),
                 'expanded_config': dict(cfg), 'expanded_devices': {k: dict(v) for k, v in devices.items()},
                 'name': name, 'type': itype}
    volume = {'config': {}, 'description': '', 'name': name, 'type': itype, 'used_by': [],
              'content_type': 'block' if vm else 'filesystem', 'project': project}
    index = {'name': name, 'backend': 'dir', 'pool': pool, 'optimized': False, 'optimized_header': False,
             'type': itype, 'config': {'container': container, 'volume': volume}}
    check_index(index, itype)
    return index


def _strings(d, what):
    if not isinstance(d, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in d.items()):
        raise TarballError(f'{what} is a map of texts')


def check_index(index, vm_type, size=None):
    """None when `index` has the shape Incus 7.0.2 imported on the lab (and the root disk of
    a VM the size of the disk that follows), else TarballError: nothing of a tarball that
    Incus would refuse after its whole upload goes out."""
    itype = _itype(vm_type)
    if not isinstance(index, dict) or set(index) != {'name', 'backend', 'pool', 'optimized', 'optimized_header',
                                                     'type', 'config'}:
        raise TarballError('The index of the tarball is not the one of Incus 7.0')
    name, pool = index['name'], index['pool']
    if not valid_instance_name(name) or not valid_name(pool) or index['type'] != itype \
            or index['optimized'] is not False or index['optimized_header'] is not False \
            or not isinstance(index['backend'], str):
        raise TarballError('The index of the tarball names no plain backup of this guest')
    conf = index['config']
    if not isinstance(conf, dict) or set(conf) != {'container', 'volume'}:
        raise TarballError('The index of the tarball needs config.container and config.volume')
    c, v = conf['container'], conf['volume']
    if not isinstance(c, dict) or c.get('name') != name or c.get('type') != itype or c.get('architecture') not in ARCHES:
        raise TarballError('config.container of the index is not this guest')
    _strings(c.get('config'), 'config.container.config')
    if any(k.startswith(_VOLATILE) or not _KEY_RE.match(k) for k in c['config']):
        raise TarballError("config.container.config holds a key that is not moved (volatile keys are Incus' own)")
    devs = c.get('devices')
    if not isinstance(devs, dict) or not devs:
        raise TarballError('config.container.devices is empty')
    for dev, row in devs.items():
        _strings(row, f'device {str(dev)[:32]}')
    roots = [d for d, row in devs.items() if row.get('type') == 'disk' and row.get('path') == '/']
    if roots != ['root'] or devs['root'].get('pool') != pool \
            or any(row.get('type') == 'disk' for d, row in devs.items() if d != 'root'):
        raise TarballError('The guest of the index has to have its root disk on the pool, and no other disk')
    if itype == 'virtual-machine' and size is not None and devs['root'].get('size') not in (None, str(size)):
        raise TarballError('The root disk of the index is not the size of the disk in the tarball')
    if c.get('expanded_config') != c['config'] or c.get('expanded_devices') != devs:
        raise TarballError('config.container of the index has to expand to itself')
    if c.get('ephemeral') is not False or c.get('stateful') is not False \
            or not isinstance(c.get('description'), str) or not isinstance(c.get('profiles'), list):
        raise TarballError('config.container of the index is not a plain guest')
    if not isinstance(v, dict) or v.get('config') != {} or v.get('name') != name or v.get('type') != itype \
            or v.get('content_type') != ('block' if itype == 'virtual-machine' else 'filesystem') \
            or not valid_project(v.get('project')) or v.get('used_by') != [] or not isinstance(v.get('description'), str):
        raise TarballError('config.volume of the index is not the volume of this guest')
    return None


def _yaml_scalar(v):
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        if not _PRINTABLE.match(v):
            raise TarballError('The index holds a text that is not printable ASCII')
        return '"' + v.replace('\\', '\\\\').replace('"', '\\"') + '"'
    raise TarballError('The index holds a value of no kind it is written in')


def _yaml_lines(node, indent, out):
    pad = ' ' * indent
    for k, v in node.items():
        key = _yaml_scalar(str(k))
        if isinstance(v, dict):
            if not v:
                out.append(f'{pad}{key}: {{}}')
                continue
            out.append(f'{pad}{key}:')
            _yaml_lines(v, indent + 2, out)
        elif isinstance(v, list):
            if not v:
                out.append(f'{pad}{key}: []')
                continue
            out.append(f'{pad}{key}:')
            for item in v:
                if isinstance(item, (dict, list)):
                    raise TarballError('The index holds a list of lists or maps')
                out.append(f'{pad}  - {_yaml_scalar(item)}')
        else:
            out.append(f'{pad}{key}: {_yaml_scalar(v)}')


def dump_index(index):
    """index.yaml of an index: block YAML, every text double quoted, ASCII only."""
    out = []
    _yaml_lines(index, 0, out)
    doc = ('\n'.join(out) + '\n').encode('ascii')
    if len(doc) > INDEX_MAX:
        raise TarballError('The index of the tarball is larger than 1 MiB, what Incus reads of it')
    return doc


def index_fields(doc):
    """The top-level fields of an index.yaml Incus wrote (name, backend, pool, type,
    optimized, optimized_header), read line by line: no YAML parser reads the rest, which
    holds the guest's config with all it carries. A field twice is refused."""
    out = {}
    try:
        text = doc.decode('utf-8')
    except UnicodeDecodeError:
        raise TarballError('The index of the tarball is not UTF-8') from None
    for line in text.splitlines():
        m = _TOP_RE.match(line)
        if not m or m.group(2) not in _TOP_KEYS:
            continue
        key, raw = m.group(2), (m.group(3) or '')
        if key in out:
            raise TarballError(f'The index of the tarball names {key} twice')
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in '"\'':
            value = raw[1:-1].replace("''", "'") if raw[0] == "'" else raw[1:-1]
        elif raw in ('true', 'false'):
            value = raw == 'true'
        else:
            value = raw
        out[key] = value
    return out


# -- writing ------------------------------------------------------------------------------

def _pad(n):
    return b'\0' * ((BLOCK - n % BLOCK) % BLOCK)


def _end(n):
    """The end of a tarball of n bytes so far: two zero blocks, then up to a whole record."""
    return b'\0' * (2 * BLOCK + (RECORD - (n + 2 * BLOCK) % RECORD) % RECORD)


def _header(info):
    return info.tobuf(FORMAT, 'utf-8', 'surrogateescape')


def _info(name, kind=tarfile.REGTYPE, size=0, mode=0o644, mtime=None):
    ti = tarfile.TarInfo(name)
    ti.type, ti.size, ti.mode = kind, size, mode
    ti.mtime = int(time.time() if mtime is None else mtime)
    ti.uid = ti.gid = 0
    ti.uname = ti.gname = ''
    return ti


def vm_length_bound(size):
    """At most the length of the VM tarball of a disk of `size` bytes (an index under 1 MiB)."""
    return size + 8 * BLOCK + INDEX_MAX + 2 * BLOCK + RECORD


def gzip_bound(n):
    """At most what gzip makes of n bytes that do not shrink."""
    return n + n // 1000 + (1 << 20)


def _off_hub(fn, *args):
    """fn(*args) in gevent's threadpool when the process runs on gevent (zlib on a disk would
    hold the hub), inline otherwise. fn takes no lock and logs nothing."""
    try:
        from gevent import get_hub
        from gevent.monkey import is_module_patched
    except ImportError:
        return fn(*args)
    if not is_module_patched('threading'):
        return fn(*args)
    return get_hub().threadpool.apply(fn, args)


def _cut(text):
    return IncusError(text, code=CUT)


class _Part:
    """`n` bytes of a reader inside a tarball."""

    def __init__(self, reader, n, what):
        self.reader, self.n, self.what, self.got = reader, n, what, 0


class TarStream:
    """A tarball made as it is read: read(n), the body of IncusClient.upload, or iterated in
    pieces. length is exact before the first byte, sent counts what went out. Data from a
    reader that ends early or raises, and a cancel, raise IncusError INCUS_UPLOAD_SHORT: the
    upload is cut there."""

    def __init__(self, parts, length, cancel=None, progress=None):
        self._parts = list(parts)
        self._at = 0
        self._head = b''
        self.length, self.sent = length, 0
        self._cancel, self._progress = cancel, progress

    @property
    def got(self):
        return self.sent

    def __iter__(self):
        return self

    def __next__(self):
        piece = self.read(PIECE)
        if not piece:
            raise StopIteration
        return piece

    def read(self, n=-1):
        n = PIECE if n is None or n < 0 else max(1, min(n, PIECE))
        if self._cancel is not None and self._cancel.is_set():
            raise _cut('The move was cancelled')
        while not self._head and self._at < len(self._parts):
            part = self._parts[self._at]
            if isinstance(part, bytes):
                self._head, self._at = part, self._at + 1
                break
            left = part.n - part.got
            if left <= 0:
                self._at += 1
                continue
            try:
                piece = part.reader.read(min(n, left))
            except IncusError as e:
                raise _cut(f'{part.what} stopped coming after {part.got} of {part.n} bytes: {e.message}') from None
            except Exception as e:
                raise _cut(f'{part.what} stopped coming after {part.got} of {part.n} bytes ({type(e).__name__})') \
                    from None
            if not piece:
                raise _cut(f'{part.what} ended after {part.got} of {part.n} bytes')
            if isinstance(piece, str):
                piece = piece.encode('utf-8')
            piece = bytes(piece[:left])
            part.got += len(piece)
            self._head = piece
        out, self._head = self._head[:n], self._head[n:]
        self.sent += len(out)
        if out and self._progress is not None:
            try:
                self._progress(self.sent, self.length)
            except Exception:
                pass
        return out


def _vm_head(index, size, reader, mtime=None):
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        raise TarballError('The size of the disk is a whole number of bytes')
    if not callable(getattr(reader, 'read', None)):
        raise TarballError('There is no disk to read')
    check_index(index, 'virtual-machine', size)
    doc = dump_index(index)
    now = int(time.time() if mtime is None else mtime)
    return (_header(_info(INDEX, size=len(doc), mtime=now)) + doc + _pad(len(doc))
            + _header(_info(VM_DIR, tarfile.DIRTYPE, mode=0o755, mtime=now))
            + _header(_info(VM_IMG, size=size, mode=0o600, mtime=now)))


def vm_stream(index, size, reader, *, cancel=None, progress=None):
    """(chunks, length) of the VM tarball of `index` with `size` bytes of disk from reader
    (module docstring). TarballError before any byte for an index Incus would refuse.
    progress(sent, length) after each piece."""
    head = _vm_head(index, size, reader)
    tail = _pad(size)
    body = len(head) + size + len(tail)
    end = _end(body)
    return TarStream([head, _Part(reader, size, 'The disk'), tail + end], body + len(end),
                     cancel=cancel, progress=progress), body + len(end)


# -- spools ---------------------------------------------------------------------------------

def free_bytes(path):
    """What the file system of `path` has free for this process (statvfs), None when not read."""
    try:
        st = os.statvfs(path)
    except OSError:
        return None
    return st.f_bavail * st.f_frsize


class Spooled(int):
    """The length of a spooled tarball, with what it holds: raw (the bytes of tar before the
    compression, what Incus unpacks), entries, compressed."""

    def __new__(cls, length, raw, entries=0, compressed=True):
        self = super().__new__(cls, length)
        self.raw, self.entries, self.compressed = raw, entries, compressed
        return self


class _Sink:
    """The bytes of a tarball on their way: raw counts them, past `cap` they are refused, a
    cancel stops them. out(data) takes them."""

    def __init__(self, out, cap=None, cancel=None, progress=None, total=None):
        self._to, self.cap, self.cancel, self.progress, self.total = out, cap, cancel, progress, total
        self.raw = 0

    def _out(self, data):
        self._to(data)

    def write(self, data):
        if not data:
            return
        if self.cancel is not None and self.cancel.is_set():
            raise TarballError('The move was cancelled', code=CANCELLED, status=409)
        self.raw += len(data)
        if self.cap is not None and self.raw > self.cap:
            raise _too_large(self.cap)
        self._out(data)
        if self.progress is not None:
            try:
                self.progress(self.raw, self.total)
            except Exception:
                pass


class _Spool(_Sink):
    """A tarball written to a new file of its own (0600, never through a link), gzip
    compressed when asked: written counts the file. Refused when its file system would keep
    less than ROOM_RESERVE free."""

    def __init__(self, path, cap=None, compress=True, cancel=None, progress=None, total=None):
        super().__init__(None, cap, cancel, progress, total)
        self.path, self.written, self._room_at, self._held = path, 0, 0, bytearray()
        self._z = zlib.compressobj(GZIP_LEVEL, zlib.DEFLATED, 31) if compress else None
        try:
            self._fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
                               | getattr(os, 'O_CLOEXEC', 0), 0o600)
        except OSError as e:
            raise TarballError(f'The spool file could not be made ({errno.errorcode.get(e.errno, "error")})',
                               code='XHM_SPOOL_FAILED', status=500) from None
        try:
            self._room()
        except BaseException:
            self.drop()
            raise

    def _room(self):
        free = free_bytes(os.path.dirname(self.path) or '.')
        if free is None or free < ROOM_RESERVE:
            raise TarballError(f'The PegaProx host has {0 if free is None else free >> 20} MiB free where the move '
                               f'spools, and {ROOM_RESERVE >> 20} MiB stay free', code=NO_SPACE, status=507)
        self._room_at = self.written + ROOM_EVERY

    def _file(self, data):
        view = memoryview(data)
        while view:
            try:
                n = os.write(self._fd, view)
            except OSError as e:
                raise TarballError(f'The spool file could not be written ({errno.errorcode.get(e.errno, "error")})',
                                   code=NO_SPACE if e.errno == errno.ENOSPC else 'XHM_SPOOL_FAILED',
                                   status=507 if e.errno == errno.ENOSPC else 500) from None
            view = view[n:]
        self.written += len(data)
        if self.written >= self._room_at:
            self._room()

    def _put(self, data):
        self._file(self._z.compress(data) if self._z is not None else data)

    def _seal(self):
        if self._z is not None:
            self._file(self._z.flush())
        os.fsync(self._fd)

    # MK Dec 2026 - the zlib, the write (which waits once the page cache is full) and the fsync
    # of a spool of many GB go to gevent's threadpool: on the hub they would hold every request
    def _out(self, data):
        # MK Dec 2026 - gathered up to a PIECE: a header, a pad or a small file went alone
        self._held += data
        if len(self._held) >= PIECE:
            held, self._held = bytes(self._held), bytearray()
            _off_hub(self._put, held)

    def finish(self):
        self.write(_end(self.raw))
        if self._held:
            held, self._held = bytes(self._held), bytearray()
            _off_hub(self._put, held)
        _off_hub(self._seal)
        self.close()
        return Spooled(self.written, self.raw, 0, self._z is not None)

    def close(self):
        fd, self._fd = getattr(self, '_fd', None), None
        if fd is not None:
            os.close(fd)

    def drop(self):
        self.close()
        unlink_spool(self.path)


def unlink_spool(path):
    """Remove a spool file (off the hub: the unlink of a large file frees its extents first)."""
    try:
        _off_hub(os.unlink, path)
    except OSError:
        pass


def _copy(sink, reader, n, what):
    got = 0
    while got < n:
        try:
            piece = reader.read(min(PIECE, n - got))
        except IncusError as e:
            raise TarballError(f'{what} stopped coming after {got} of {n} bytes: {e.message}', code=SHORT,
                               status=502) from None
        except TarballError:
            raise
        except Exception as e:
            raise TarballError(f'{what} stopped coming after {got} of {n} bytes ({type(e).__name__})', code=SHORT,
                               status=502) from None
        if not piece:
            raise TarballError(f'{what} ended after {got} of {n} bytes', code=SHORT, status=502)
        piece = bytes(piece[:n - got])
        sink.write(piece)
        got += len(piece)
    sink.write(_pad(n))


def vm_spool(index, size, reader, path, *, cancel=None, progress=None):
    """The VM tarball of vm_stream, gzip compressed into the new file `path`: its length, a
    Spooled. The file is gone again when it could not be written whole; the size of the
    disk is the caller's to cap."""
    head = _vm_head(index, size, reader)
    spool = _Spool(path, cancel=cancel, progress=progress, total=size)
    try:
        spool.write(head)
        _copy(spool, reader, size, 'The disk')
        out = spool.finish()
        out.entries = 3
        return out
    except BaseException:
        spool.drop()
        raise


# -- the checks of a tree -------------------------------------------------------------------

def _rel(name):
    """A member name relative to the root of its tree ('' for the root itself), or None when
    it is absolute or climbs with '..'."""
    if not isinstance(name, str) or not name or '\0' in name or name.startswith('/'):
        return None
    parts = [p for p in name.split('/') if p not in ('', '.')]
    if any(p == '..' for p in parts):
        return None
    return '/'.join(parts)


_ROLL = 1000003
_KEY_MASK = (1 << 61) - 1


def _keys(parts):
    """A key for each leading run of parts (parts[:1], parts[:2], ...), in one pass: a rolling
    hash over the hashes of the names. MK Dec 2026 - each prefix was joined and hashed again,
    quadratic in the depth of a path, for every entry; a collision only refuses more."""
    key, out = 0, []
    for p in parts:
        key = (key * _ROLL + hash(p)) & _KEY_MASK
        out.append(key)
    return out


class _Tree:
    """What a tree has shown so far, to check each next entry: no name behind a symlink, no
    hardlink to what it does not hold before it, no symlink whose own target climbs out of it
    (an absolute one points into the guest's own root, a chain of links is the guest's to
    resolve), no device but those of _CHAR_OK, owners up to id_limit, at most TREE_MAX files
    and links. The names are kept as their hashes: a collision only refuses more."""

    def __init__(self, what, id_limit=None):
        self.what, self.id_limit = what, id_limit
        self.links, self.files = set(), set()

    def refuse(self, text):
        raise TarballError(f'{self.what}: {text}')

    def _behind(self, parts):
        return any(k in self.links for k in _keys(parts)[:-1])

    def check(self, rel, info):
        shown = (rel or '.')[:200]
        kind = _KINDS.get(info.type)
        if kind is None:
            self.refuse(f'{shown} is a {"block device" if info.type == tarfile.BLKTYPE else "kind of entry"} '
                        f'that is not moved')
        if info.size < 0:
            self.refuse(f'{shown} has a size below zero')
        parts = rel.split('/') if rel else []
        if self._behind(parts):
            self.refuse(f'{shown} lies behind a symlink')
        if not (0 <= info.uid <= ID_MAX and 0 <= info.gid <= ID_MAX):
            self.refuse(f'{shown} has an owner no file system takes')
        if self.id_limit is not None and (info.uid > self.id_limit or info.gid > self.id_limit):
            self.refuse(f'{shown} is owned by {info.uid}:{info.gid}, past {self.id_limit}: a root file system with '
                        f'the ids of a host, not of the guest')
        if kind == 'symlink':
            target = info.linkname
            if not rel:
                self.refuse('the root of the tree is a symlink')
            if not target or '\0' in target:
                self.refuse(f'{shown} is a symlink to nothing')
            if not target.startswith('/'):
                depth = len(parts) - 1
                for seg in target.split('/'):
                    if seg == '..':
                        depth -= 1
                        if depth < 0:
                            self.refuse(f'{shown} is a symlink out of the tree')
                    elif seg not in ('', '.'):
                        depth += 1
            self.links.add(_keys(parts)[-1])
        elif kind == 'hardlink':
            target = _rel(info.linkname)
            if target is None or hash(target) not in self.files or self._behind(target.split('/')):
                self.refuse(f'{shown} is a hardlink to what the tree does not hold before it')
        elif kind == 'char' and (info.devmajor, info.devminor) not in _CHAR_OK:
            self.refuse(f'{shown} is the character device {info.devmajor}:{info.devminor}, which is not moved: only '
                        f'null, zero, full, random, urandom, tty, console, ptmx, tun and fuse are')
        if kind in ('file', 'char', 'fifo', 'hardlink'):
            if not rel:
                self.refuse('the root of the tree is no directory')
            self.files.add(hash(rel))
        if len(self.files) + len(self.links) > TREE_MAX:
            self.refuse(f'it holds more than {TREE_MAX} files and links, more than a move takes')
        return kind


class _SafeInfo(tarfile.TarInfo):
    """A TarInfo that refuses a pax record, a GNU long name and a sparse map past their caps
    before tarfile reads them whole into memory, and a global pax header (whose keys would
    pile up for the rest of the stream)."""

    def _proc_gnulong(self, tarfile_):
        if self.size > HEADER_MAX:
            raise TarballError('The tarball holds a long name record past 64 KiB')
        return super()._proc_gnulong(tarfile_)

    def _proc_pax(self, tarfile_):
        if self.type == tarfile.XGLTYPE:
            raise TarballError('The tarball holds a global pax header, which is not read')
        if self.size > HEADER_MAX:
            raise TarballError('The tarball holds a pax record past 64 KiB')
        return super()._proc_pax(tarfile_)

    def _proc_sparse(self, tarfile_):
        # tarfile's own (3.12), with a cap on the map
        structs, isextended, origsize = self._sparse_structs
        del self._sparse_structs
        while isextended:
            if len(structs) > SPARSE_MAX:
                raise TarballError('The tarball holds a sparse map past its cap')
            buf = tarfile_.fileobj.read(BLOCK)
            if len(buf) != BLOCK:
                raise TarballError('The tarball ends inside a sparse map')
            pos = 0
            for _i in range(21):
                try:
                    offset = tarfile.nti(buf[pos:pos + 12])
                    numbytes = tarfile.nti(buf[pos + 12:pos + 24])
                except (ValueError, tarfile.TarError):
                    break
                if offset and numbytes:
                    structs.append((offset, numbytes))
                pos += 24
            isextended = bool(buf[504])
        self.sparse = structs
        self.offset_data = tarfile_.fileobj.tell()
        tarfile_.offset = self.offset_data + self._block(self.size)
        self.size = origsize
        return self

    def _proc_gnusparse_10(self, next_, pax_headers, tarfile_):
        raise TarballError('The tarball holds a sparse map of GNU format 1.0, which is not read')


class _Data:
    """The data of the member just read, `n` bytes: read(n) of it, IncusError
    INCUS_STREAM_SHORT when the tarball ends before; got counts what came."""

    def __init__(self, tar, info):
        self._f = tar.extractfile(info) if info.isreg() else None
        self.n, self.got = (info.size if self._f is not None else 0), 0

    def read(self, n=-1):
        left = self.n - self.got
        if left <= 0:
            return b''
        n = min(left, PIECE) if n is None or n < 0 else min(n, left, PIECE)
        try:
            piece = self._f.read(n)
        except IncusError:
            raise
        except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
            raise IncusError(f'The tarball broke off after {self.got} of {self.n} bytes of a member '
                             f'({type(e).__name__})', code=SHORT) from None
        if not piece:
            raise IncusError(f'The tarball ended after {self.got} of {self.n} bytes of a member', code=SHORT)
        self.got += len(piece)
        return piece


def _open(stream):
    if not callable(getattr(stream, 'read', None)):
        raise TarballError('There is no tarball to read')
    try:
        return tarfile.open(fileobj=stream, mode='r|*', tarinfo=_SafeInfo, encoding='utf-8',
                            errors='surrogateescape')
    except (IncusError, TarballError):
        raise
    except (tarfile.TarError, EOFError, zlib.error) as e:
        raise TarballError(f'This is no tarball ({str(e)[:120] or type(e).__name__})') from None


def _members(tar):
    """Each TarInfo of a tarball as it comes, tarfile's own errors as TarballError."""
    while True:
        try:
            info = tar.next()
        except (IncusError, TarballError):
            raise
        except (tarfile.TarError, EOFError, zlib.error) as e:
            raise TarballError(f'The tarball could not be read on ({str(e)[:120] or type(e).__name__})') from None
        # MK Dec 2026 - TarFile keeps each header it read, of a stream too: a tree of millions of
        # entries (a directory is none of TREE_MAX) held them all until the end
        tar.members.clear()
        if info is None:
            return
        yield info


def tree(stream, *, under=None, what='The tarball', cap=None, id_limit=None):
    """(info, data) of each entry of the tarball `stream` (any tar, compressed or not, read as
    it comes), checked as a tree (module docstring); info.name relative to its root ('' for
    the root), data the reader of a file's bytes (read it before the next entry, or not at
    all). under: only what lies below that name, the rest is checked for its name and passed
    by. cap: TarballError past that many bytes of files."""
    tar = _open(stream)
    base = _rel(under) if under else ''
    t = _Tree(what, id_limit)
    total = 0
    try:
        for info in _members(tar):
            rel = _rel(info.name)
            if rel is None:
                raise TarballError(f'{what}: {info.name[:200]!r} is absolute or climbs with ..')
            if base:
                if rel != base and not rel.startswith(base + '/'):
                    continue
                rel = rel[len(base) + 1:] if rel != base else ''
            if info.type == tarfile.LNKTYPE:
                target = _rel(info.linkname)
                if base and target is not None:
                    target = target[len(base) + 1:] if target.startswith(base + '/') else None
                info.linkname = target if target is not None else '/'
            kind = t.check(rel, info)
            if kind == 'file':
                total += info.size
                if cap is not None and total > cap:
                    raise _too_large(cap)
            info.name = rel
            yield info, _Data(tar, info)
    finally:
        tar.close()


class BackupTarball:
    """An Incus backup tarball read as a stream (module docstring): index (the top-level
    fields), index_yaml (its bytes, at most 1 MiB), then disk() or rootfs(), once."""

    def __init__(self, stream, *, cap=None):
        self._tar = _open(stream)
        try:
            self._it = _members(self._tar)
            self.cap = cap
            first = next(self._it, None)
            if first is None or first.name != INDEX or not first.isreg():
                raise TarballError(f'The backup tarball does not begin with {INDEX}')
            if first.size > INDEX_MAX:
                raise TarballError(f'{INDEX} is larger than 1 MiB, what Incus reads of it')
            data = _Data(self._tar, first)
            buf = bytearray()
            while data.got < data.n:
                buf += data.read(data.n - data.got)
            self.index_yaml = bytes(buf)
            self.index = index_fields(self.index_yaml)
            if self.index.get('type') not in ('container', 'virtual-machine'):
                raise TarballError('The backup tarball names no guest type')
            if self.index.get('optimized') is not False:
                raise TarballError('This is an optimized backup, which only a pool of its driver reads')
        except BaseException:
            self.close()
            raise
        self._t = _Tree('The backup tarball')
        self._used = False

    def _next(self):
        for info in self._it:
            rel = _rel(info.name)
            if rel is None:
                raise TarballError(f'The backup tarball: {info.name[:200]!r} is absolute or climbs with ..')
            if rel != 'backup' and not rel.startswith('backup/'):
                raise TarballError(f'The backup tarball holds {info.name[:200]!r} outside backup/')
            yield rel, info

    def disk(self):
        """(size, reader) of backup/virtual-machine.img, the root disk of a VM, raw."""
        if self.index['type'] != 'virtual-machine' or self._used:
            raise TarballError('There is no disk of a VM to read in this tarball')
        self._used = True
        for rel, info in self._next():
            if rel == VM_IMG:
                if not info.isreg():
                    raise TarballError(f'{VM_IMG} is no file')
                if self.cap is not None and info.size > self.cap:
                    raise _too_large(self.cap, 'The disk')
                return info.size, _Data(self._tar, info)
            if rel != VM_DIR and not rel.startswith(VM_DIR + '/') and rel != 'backup':
                raise TarballError(f'The backup tarball of a VM holds {rel[:200]!r}')
            self._t.check(rel, info)
        raise TarballError(f'The backup tarball holds no {VM_IMG}')

    def rootfs(self):
        """(info, data) of each entry under backup/container/rootfs, the root file system of
        a CT, info.name relative to it ('' for its root), checked as a tree; what else lies
        under backup/container is passed by (backup.yaml, the templates)."""
        if self.index['type'] != 'container' or self._used:
            raise TarballError('There is no root file system of a CT to read in this tarball')
        self._used = True
        t = _Tree('The root file system')
        total = 0
        for rel, info in self._next():
            if rel != CT_DIR and not rel.startswith(CT_DIR + '/') and rel != 'backup':
                raise TarballError(f'The backup tarball of a CT holds {rel[:200]!r}')
            if rel != ROOTFS and not rel.startswith(ROOTFS + '/'):
                self._t.check(rel, info)
                continue
            sub = rel[len(ROOTFS) + 1:] if rel != ROOTFS else ''
            if info.type == tarfile.LNKTYPE:
                target = _rel(info.linkname)
                info.linkname = target[len(ROOTFS) + 1:] if target and target.startswith(ROOTFS + '/') else '/'
            kind = t.check(sub, info)
            if kind == 'file':
                total += info.size
                if self.cap is not None and total > self.cap:
                    raise _too_large(self.cap)
            info.name = sub
            yield info, _Data(self._tar, info)

    def close(self):
        try:
            self._tar.close()
        except Exception:
            pass


def read(stream, *, cap=None):
    """The BackupTarball of an export stream (anything with read(n)). TarballError for one
    that is not an Incus backup tarball this module reads."""
    return BackupTarball(stream, cap=cap)


# -- a tree written -------------------------------------------------------------------------

def _entry_info(name, info, kind, prefix):
    out = tarfile.TarInfo(name)
    out.type = tarfile.REGTYPE if kind == 'file' else info.type
    out.mode = stat.S_IMODE(info.mode) & 0o7777
    out.uid, out.gid = info.uid, info.gid
    out.uname = out.gname = ''
    out.mtime = int(info.mtime) if isinstance(info.mtime, (int, float)) and 0 <= info.mtime < 1 << 33 else 0
    out.size = info.size if kind == 'file' else 0
    if kind == 'symlink':
        out.linkname = info.linkname
    elif kind == 'hardlink':
        out.linkname = f'{prefix}/{info.linkname}'
    elif kind == 'char':
        out.devmajor, out.devminor = info.devmajor, info.devminor
    out.pax_headers = {k: v for k, v in (info.pax_headers or {}).items()
                       if isinstance(k, str) and isinstance(v, str) and k.startswith(_KEEP_PAX)}
    return out


def _write_tree(sink, entries, prefix, id_limit, now):
    """Each checked entry under `prefix`, the root first (its own entry, else a plain one)."""
    t = _Tree('The root file system', id_limit)
    count, root_done = 0, False
    for info, data in entries:
        rel = '' if info.name in ('', '.', './') else _rel(info.name)
        if rel is None:
            raise TarballError(f'The root file system: {str(info.name)[:200]!r} is absolute or climbs with ..')
        if info.type == tarfile.LNKTYPE:
            target = _rel(info.linkname)
            info.linkname = target if target is not None else '/'
        kind = t.check(rel, info)
        if not rel:
            if kind != 'dir':
                raise TarballError('The root file system: its root is no directory')
            if not root_done:
                sink.write(_header(_entry_info(prefix, info, kind, prefix)))
                root_done = True
                count += 1
            continue
        if not root_done:
            sink.write(_header(_info(prefix, tarfile.DIRTYPE, mode=0o755, mtime=now)))
            root_done = True
        out = _entry_info(f'{prefix}/{rel}', info, kind, prefix)
        sink.write(_header(out))
        if kind == 'file' and out.size:
            _copy(sink, data, out.size, f'The file {rel[:200]}')
        count += 1
    if not root_done:
        sink.write(_header(_info(prefix, tarfile.DIRTYPE, mode=0o755, mtime=now)))
    return count


def ct_spool(index, entries, path, cap, *, compress=True, cancel=None, progress=None, id_limit=None):
    """The CT tarball of `index` with `entries` ((info, reader) pairs as tree() and
    BackupTarball.rootfs() give them, names relative to the root file system) into the new
    file `path`, gzip compressed unless compress=False: its length, a Spooled whose raw is
    the tar it holds. Checked as a tree on the way; refused past `cap` bytes of tar and when
    the PegaProx host runs out of room. The file is gone again when it could not be written
    whole. id_limit: owners past it are refused (a root file system with the ids of a host)."""
    check_index(index, 'container')
    doc = dump_index(index)
    now = int(time.time())
    spool = _Spool(path, cap, compress=compress, cancel=cancel, progress=progress)
    try:
        spool.write(_header(_info(INDEX, size=len(doc), mtime=now)) + doc + _pad(len(doc)))
        spool.write(_header(_info(CT_DIR, tarfile.DIRTYPE, mode=0o755, mtime=now)))
        count = _write_tree(spool, entries, ROOTFS, id_limit, now)
        out = spool.finish()
        out.entries = count
        return out
    except BaseException:
        spool.drop()
        raise


def write_tree(entries, write, *, cap=None, cancel=None, id_limit=None):
    """The entries of a root file system as a plain tarball (./, ./etc, ...), the form a
    Proxmox VE template has, into write(bytes): its length, a Spooled (not compressed).
    Checked as ct_spool checks them."""
    sink = _Sink(write, cap, cancel)
    count = _write_tree(sink, entries, '.', id_limit, int(time.time()))
    sink.write(_end(sink.raw))
    return Spooled(sink.raw, sink.raw, count, False)


# -- the scratch directory of a move ---------------------------------------------------------

_marks = {}         # scratch path -> fd of its mark, locked while the move of this process runs


def _own_dir(path):
    """TarballError unless `path` is a directory of this user, 0700 or tighter, not a link."""
    try:
        st = os.lstat(path)
    except OSError as e:
        raise TarballError(f'The scratch directory of the move could not be read ({type(e).__name__})',
                           code='XHM_SPOOL_FAILED', status=500) from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
        raise TarballError('The scratch directory of the move is not its own', code='XHM_SPOOL_FAILED', status=500)


def _mark(path):
    """The locked mark of a scratch directory (made under another name, locked, then renamed:
    a sweep never sees it unlocked), its fd; None without flock."""
    if fcntl is None:
        return None
    tmp = os.path.join(path, SCRATCH_MARK + '.new')
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0),
                 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.rename(tmp, os.path.join(path, SCRATCH_MARK))
    except BaseException:
        os.close(fd)
        raise
    return fd


def make_scratch(path):
    """The scratch directory `path` of a move (task.scratch, absolute): made now, 0700 and
    marked, or the one this process made for it already; the bytes free there (None when not
    read). Scratch directories that their PegaProx left behind are swept first. TarballError
    for a name that is taken or a directory that is not its own."""
    if not isinstance(path, str) or not os.path.isabs(path) or '..' in path.split('/'):
        raise TarballError('The move has no scratch directory of its own', code='XHM_SPOOL_FAILED', status=500)
    if path in _marks:
        _own_dir(path)
        return free_bytes(path)
    sweep_scratch(os.path.dirname(path))
    try:
        os.mkdir(path, 0o700)
    except OSError as e:
        raise TarballError(f'The scratch directory of the move could not be made ({type(e).__name__})',
                           code='XHM_SPOOL_FAILED', status=500) from None
    try:
        _own_dir(path)
        fd = _mark(path)
    except OSError as e:
        _off_hub(shutil.rmtree, path, True)
        raise TarballError(f'The scratch directory of the move could not be marked ({type(e).__name__})',
                           code='XHM_SPOOL_FAILED', status=500) from None
    except BaseException:
        _off_hub(shutil.rmtree, path, True)
        raise
    _marks[path] = fd
    return free_bytes(path)


def drop_scratch(path):
    """Remove the scratch directory `path` that make_scratch made with what is in it (never
    through a link), and let its mark go: None once it is gone or was never made here, else
    the text why it stays. A directory of that name this process did not make stays."""
    if not isinstance(path, str) or not path or path not in _marks:
        return None
    fd = _marks.pop(path)
    try:
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            return None
        except OSError as e:
            return f'the scratch directory was not read ({type(e).__name__})'
        if not stat.S_ISDIR(st.st_mode):
            return 'the scratch path is no directory, left alone'
        try:
            _off_hub(shutil.rmtree, path)
        except OSError as e:
            return f'the scratch directory was not removed ({type(e).__name__})'
        return None
    finally:
        if fd is not None:
            os.close(fd)


def sweep_scratch(parent):
    """Remove the scratch directories under `parent` that a PegaProx made with make_scratch
    and that no process holds any more (it was killed or restarted mid-move, its finally never
    ran). Never one whose mark is locked (a move that runs, here or in another PegaProx of this
    host), one without the mark (the directions without an Incus side make their own), one of
    another user or a link. The names removed."""
    out = []
    if fcntl is None:
        return out
    try:
        names = [e.name for e in os.scandir(parent) if _SCRATCH_RE.match(e.name)]
    except OSError:
        return out
    for name in names:
        path = os.path.join(parent, name)
        if path in _marks:
            continue
        try:
            st = os.lstat(path)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                continue
            fd = os.open(os.path.join(path, SCRATCH_MARK),
                         os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
        except OSError:
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _off_hub(shutil.rmtree, path)
            out.append(name)
        except OSError:
            continue            # held: its move runs (or the remove failed, the next sweep tries again)
        finally:
            os.close(fd)
    return out
