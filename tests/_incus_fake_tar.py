"""Instance backup tarballs as Incus 7.0.2 writes and reads them, for the protocol fake
(tests/_incus_fake.py) and the tests that hold a tarball against that shape. Phase 4a.

    index = index_doc(inst_json, pool_json, profiles, volume_location='incus-1')
    size = write_backup(path, index, Block(64 << 20, seed=b'vm1'), 'gzip')
    head = read_info(path)              # GetInfo: raises Refused with the sync answer
    done = unpack(path, head, pool='local', name='vm2', project='default', workdir=d)
    done['fail']                        # the text the restore operation fails with, or None

No PyYAML here (CI has none): yaml_dump writes block YAML as go-yaml does, yaml_load reads
that, JSON (which is YAML) and the anchors PyYAML writes.

The layout, from the lab (Incus 7.0.2, 26.12.2026; listings in tests/data/incus_backup_7_0_2):
  * VM: backup/index.yaml (0/0 0644, first), backup/virtual-machine (65534/0 d--x------) with
    the config volume (backup.yaml, metadata.yaml, OVMF_VARS_4M.fd, templates, agent files),
    and last backup/virtual-machine.img (0/0 0600), the whole volume, not sparse
  * CT: backup/index.yaml, backup/container (1000000/0 d--x------), backup.yaml (0400),
    credentials (1000000/1000000), metadata.yaml, rootfs/ with the guest's own ids (0-based:
    the writer unshifts them), templates/. A hard link names its target with the full archive
    path (backup/container/rootfs/usr/bin/perl)
  * index.yaml: name, backend, pool, [snapshots], optimized, optimized_header, type, config
    {container, pool, profiles, volume}; the volume struct is {config, description, name, type,
    used_by, location, content_type (filesystem|block), project, created_at}
  * gzip unless asked (backups.compression_algorithm unset), none on request

What the 7.0.2 import answers (createFromBackup, backup.GetInfo, the unpack), each only after
the whole body is spooled (lab):
  * no backup/index.yaml: 400 'Backup is missing at "backup/index.yaml"' (sync)
  * an index without config (or config.container): 400 "Backup file is missing required
    information" (sync)
  * an index.yaml over 1 MiB: 400 "input data too large" (MaxBytesReader; read in the source,
    not probed)
  * a member the unpack takes (backup/container or backup/virtual-machine and below) with a
    '..' in its name, or no such member at all: the 202, then the operation fails with GNU
    tar's lines (TAR_FAIL); a name with a leading '/' loses it and is unpacked inside (GNU
    tar's rule, not probed)
  * an index without config.volume: the 202, then NO_VOLUME_STRUCT (after the unpack)
"""
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
import time

INDEX = 'backup/index.yaml'
INDEX_MAX = 1 << 20
VM_DIR = 'backup/virtual-machine'
VM_IMG = 'backup/virtual-machine.img'
CT_DIR = 'backup/container'
CT_ROOTFS = 'backup/container/rootfs'
CHUNK = 1 << 20

# the texts of the lab (Incus 7.0.2, 26.12.2026), verbatim
MISSING_INDEX = 'Backup is missing at "backup/index.yaml"'
MISSING_INFO = 'Backup file is missing required information'
NO_VOLUME_STRUCT = ('Failed importing backup: No storage volume struct in the backup file found. The storage volume '
                    'needs to be recovered manually')
INDEX_TOO_LARGE = 'input data too large'
UNSUPPORTED = 'Unsupported compression'
TAR_FAIL = ('Create instance from backup: Error starting unpack: Failed to run: tar -xf - --xattrs-include=* '
            '--restrict --force-local --numeric-owner -C /var/lib/incus/storage-pools/{pool}/{kind}/{volume} '
            '--strip-components=2 {prefix}: exit status 2 ({lines}\ntar: Exiting with failure status due to previous '
            'errors)')
BAD_COMPRESSION = 'Compression algorithm "{algo}" isn\'t currently supported'
# validate.IsCompressionAlgorithm takes these; the fake writes none and gzip only
COMPRESSIONS = ('none', 'gzip', 'bzip2', 'xz', 'lzma', 'zstd', 'lz4', 'squashfs')

# ids of what lies outside the rootfs (lab listings)
VM_DIR_IDS = (65534, 0)
CT_DIR_IDS = (1000000, 0)
CT_CRED_IDS = (1000000, 1000000)
OVMF_VARS_SIZE = 540672


class Refused(Exception):
    """A sync answer of the import: status and the text."""

    def __init__(self, status, text):
        super().__init__(text)
        self.status = status
        self.text = text


# ---------------------------------------------------------------------------
# YAML, the part index.yaml needs
# ---------------------------------------------------------------------------

_PLAIN = re.compile(r'^[A-Za-z_/][A-Za-z0-9_./@+-]*( [A-Za-z0-9_./@+()-]+)*$')
_RESERVED = {'true', 'false', 'yes', 'no', 'on', 'off', 'null', 'y', 'n', '~'}


def _scalar(v):
    if v is None:
        return 'null'
    if v is True or v is False:
        return 'true' if v else 'false'
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    if not s:
        return '""'
    if _PLAIN.match(s) and s.lower() not in _RESERVED:
        return s
    return json.dumps(s)


def _inline(v):
    if isinstance(v, dict):
        return '{}'
    if isinstance(v, list):
        return '[]'
    return _scalar(v)


def _emit(v, ind):
    pad = ' ' * ind
    out = []
    if isinstance(v, dict):
        for k, x in v.items():
            key = _scalar(str(k))
            if isinstance(x, (dict, list)) and x:
                out.append(f'{pad}{key}:')
                out += _emit(x, ind + 2)
            else:
                out.append(f'{pad}{key}: {_inline(x)}')
    else:
        for x in v:
            if isinstance(x, dict) and x:
                sub = _emit(x, ind + 2)
                sub[0] = f'{pad}- {sub[0][ind + 2:]}'
                out += sub
            elif isinstance(x, list) and x:
                out.append(f'{pad}-')
                out += _emit(x, ind + 2)
            else:
                out.append(f'{pad}- {_inline(x)}')
    return out


def yaml_dump(doc):
    """Block YAML of dicts, lists and scalars (go-yaml's layout, quoted where needed)."""
    return '\n'.join(_emit(doc, 0)) + '\n'


def _value(text, anchors):
    t = text.strip()
    if t.startswith('*'):
        return anchors[t[1:]]
    if t.startswith(('{', '[')):
        return json.loads(t)
    if t.startswith('"'):
        return json.loads(t)
    if t.startswith("'"):
        if not t.endswith("'") or len(t) < 2:
            raise ValueError(f'unterminated scalar: {t[:40]}')
        return t[1:-1].replace("''", "'")
    if t in ('null', '~', ''):
        return None
    if t in ('true', 'false'):
        return t == 'true'
    return t


def _split_key(content):
    if content.startswith(('"', "'")):
        q = content[0]
        end = content.index(q, 1)
        key = json.loads(content[:end + 1]) if q == '"' else content[1:end]
        rest = content[end + 1:]
    else:
        m = re.match(r'^([^:]+?):(\s|$)', content)
        if not m:
            raise ValueError(f'not a mapping line: {content[:60]}')
        key, rest = m.group(1), content[m.end(1):]
    if not rest.startswith(':'):
        raise ValueError(f'not a mapping line: {content[:60]}')
    return key, rest[1:].strip()


def yaml_load(text):
    """What yaml_dump writes, JSON, and PyYAML's block output with &anchors and *aliases."""
    if isinstance(text, bytes):
        text = text.decode('utf-8')
    t = text.strip()
    if t.startswith(('{', '[')):
        return json.loads(t)
    lines = []
    for raw in text.split('\n'):
        s = raw.rstrip()
        if not s.strip() or s.lstrip().startswith('#') or s.strip() == '---':
            continue
        if '\t' in s[:len(s) - len(s.lstrip())]:
            raise ValueError('tab in indentation')
        lines.append([len(s) - len(s.lstrip()), s.strip()])
    anchors = {}
    if not lines:
        return None
    doc, i = _block(lines, 0, lines[0][0], anchors)
    if i != len(lines):
        raise ValueError(f'unexpected indentation at: {lines[i][1][:60]}')
    return doc


def _block(lines, i, ind, anchors):
    if lines[i][1] == '-' or lines[i][1].startswith('- '):
        out = []
        while i < len(lines) and lines[i][0] == ind and (lines[i][1] == '-' or lines[i][1].startswith('- ')):
            rest = lines[i][1][1:].strip()
            if not rest:
                if i + 1 < len(lines) and lines[i + 1][0] > ind:
                    v, i = _block(lines, i + 1, lines[i + 1][0], anchors)
                else:
                    v, i = None, i + 1
            elif re.match(r'^("[^"]*"|\'[^\']*\'|[^:{\["\'*&]+?):(\s|$)', rest):
                # a mapping that starts on the dash line
                lines[i] = [ind + 2, rest]
                v, i = _block(lines, i, ind + 2, anchors)
            else:
                v, i = _value(rest, anchors), i + 1
            out.append(v)
        return out, i
    out = {}
    while i < len(lines) and lines[i][0] == ind:
        content = lines[i][1]
        if content == '-' or content.startswith('- '):
            break
        key, rest = _split_key(content)
        anchor = None
        if rest.startswith('&'):
            anchor, _, rest = rest[1:].partition(' ')
            rest = rest.strip()
        i += 1
        if rest:
            v = _value(rest, anchors)
        elif i < len(lines) and (lines[i][0] > ind or (lines[i][0] == ind and (
                lines[i][1] == '-' or lines[i][1].startswith('- ')))):
            v, i = _block(lines, i, lines[i][0], anchors)
        else:
            v = None
        if anchor:
            anchors[anchor] = v
        out[key] = v
    return out, i


# ---------------------------------------------------------------------------
# what a guest holds
# ---------------------------------------------------------------------------

def filler(seed, pos, n):
    """n bytes of the deterministic content `seed` names, from offset pos."""
    block = hashlib.sha256(bytes(seed) or b'incus-fake').digest() * 2048       # 64 KiB
    out = bytearray()
    while n > 0:
        off = pos % len(block)
        piece = block[off:off + n]
        out += piece
        pos += len(piece)
        n -= len(piece)
    return bytes(out)


class Block:
    """The root disk of a VM: size bytes, from a file or made from seed as they are read
    (never held whole)."""

    def __init__(self, size, seed=b'', path=None):
        self.size = int(size)
        self.seed = bytes(seed)
        self.path = path

    def chunks(self, n=CHUNK):
        if self.path:
            with open(self.path, 'rb') as f:
                while True:
                    piece = f.read(n)
                    if not piece:
                        return
                    yield piece
        pos = 0
        while pos < self.size:
            piece = filler(self.seed, pos, min(n, self.size - pos))
            pos += len(piece)
            yield piece

    def reader(self):
        return _ChunkReader(self.chunks())

    def sha256(self):
        h = hashlib.sha256()
        for piece in self.chunks():
            h.update(piece)
        return h.hexdigest()


class _ChunkReader(io.RawIOBase):
    def __init__(self, chunks):
        self._it = iter(chunks)
        self._buf = b''

    def readable(self):
        return True

    def readinto(self, b):
        while not self._buf:
            try:
                self._buf = next(self._it)
            except StopIteration:
                return 0
        n = min(len(b), len(self._buf))
        b[:n] = self._buf[:n]
        self._buf = self._buf[n:]
        return n


def entry(name, kind='file', data=b'', mode=None, uid=0, gid=0, link=''):
    """One rootfs entry: kind file, dir, symlink or hardlink (link: the target; for a hard
    link a path inside the rootfs)."""
    if mode is None:
        mode = {'dir': 0o755, 'symlink': 0o777}.get(kind, 0o644)
    return {'name': name.strip('/'), 'type': kind, 'data': bytes(data), 'mode': mode, 'uid': uid, 'gid': gid,
            'link': link}


def default_rootfs(hostname='ct'):
    """A small Debian-shaped rootfs with the id shapes of the lab's web1: 0/0, 0/42, 998/998,
    an absolute symlink and a hard link."""
    return [
        entry('bin', 'symlink', link='usr/bin'),
        entry('etc', 'dir'),
        entry('etc/hostname', data=f'{hostname}\n'.encode()),
        entry('etc/shadow', data=b'root:*:20000:0:99999:7:::\n', mode=0o640, gid=42),
        entry('etc/alternatives', 'dir'),
        entry('etc/alternatives/awk', 'symlink', link='/usr/bin/mawk'),
        entry('usr', 'dir'),
        entry('usr/bin', 'dir'),
        entry('usr/bin/perl', data=b'\x7fELF perl', mode=0o755),
        entry('usr/bin/perl5.40.1', 'hardlink', link='usr/bin/perl', mode=0o755),
        entry('var', 'dir'),
        entry('var/lib', 'dir'),
        entry('var/lib/systemd', 'dir'),
        entry('var/lib/systemd/network', 'dir', uid=998, gid=998),
    ]


def tree_digest(entries):
    """A digest of a rootfs: names, kinds, modes, ids, links and data, in name order."""
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda e: e['name']):
        h.update(json.dumps([e['name'], e['type'], e['mode'] & 0o7777, e['uid'], e['gid'], e['link'],
                             hashlib.sha256(e['data']).hexdigest()]).encode())
    return h.hexdigest()


# ---------------------------------------------------------------------------
# index.yaml and the writer
# ---------------------------------------------------------------------------

_CONTAINER_KEYS = ('architecture', 'config', 'devices', 'ephemeral', 'profiles', 'stateful', 'description',
                   'created_at', 'expanded_config', 'expanded_devices', 'name', 'status', 'status_code',
                   'last_used_at', 'location', 'type', 'project')


def index_doc(inst, pool, profiles, volume_location='', snapshots=(), backend=None):
    """The index.yaml Incus 7.0.2 writes for inst (an instance as GET answers it, with its
    expanded config and devices), pool (a pool as GET answers it) and profiles (the
    profiles it names)."""
    itype = inst['type']
    container = {k: inst[k] for k in _CONTAINER_KEYS if k in inst}
    pool_doc = {'config': dict(pool.get('config') or {}), 'description': pool.get('description', ''),
                'name': pool['name'], 'driver': pool.get('driver', 'dir'), 'used_by': [],
                'status': pool.get('status', 'Created'), 'locations': list(pool.get('locations') or [])}
    volume = {'config': {}, 'description': '', 'name': inst['name'], 'type': itype, 'used_by': [],
              'location': volume_location, 'content_type': 'block' if itype == 'virtual-machine' else 'filesystem',
              'project': inst.get('project', 'default'), 'created_at': inst.get('created_at', '')}
    doc = {'name': inst['name'], 'backend': backend or pool_doc['driver'], 'pool': pool['name']}
    if snapshots:
        doc['snapshots'] = list(snapshots)
    doc.update({'optimized': False, 'optimized_header': False, 'type': itype,
                'config': {'container': container, 'pool': pool_doc, 'profiles': [dict(p) for p in profiles],
                           'volume': volume}})
    return doc


def _info(name, kind, size=0, mode=None, uid=0, gid=0, link='', mtime=None):
    if mode is None:
        mode = {'dir': 0o755, 'symlink': 0o777}.get(kind, 0o644)
    ti = tarfile.TarInfo(name)
    ti.type = {'file': tarfile.REGTYPE, 'dir': tarfile.DIRTYPE, 'symlink': tarfile.SYMTYPE,
               'hardlink': tarfile.LNKTYPE}[kind]
    ti.size = size if kind == 'file' else 0
    ti.mode = mode
    ti.uid, ti.gid = uid, gid
    ti.uname = ti.gname = ''
    ti.linkname = link
    ti.mtime = int(time.time() if mtime is None else mtime)
    return ti


def _add(tar, name, kind='file', data=b'', **kw):
    ti = _info(name, kind, len(data), **kw)
    tar.addfile(ti, io.BytesIO(data) if kind == 'file' else None)


def _metadata(itype):
    return yaml_dump({'architecture': 'x86_64', 'creation_date': int(time.time()),
                      'properties': {'description': 'Debian trixie amd64 (fake)', 'os': 'Debian',
                                     'release': 'trixie', 'type': 'disk-kvm.img' if itype == 'virtual-machine'
                                     else 'squashfs'},
                      'templates': {'/etc/hostname': {'when': ['create', 'copy'],
                                                      'template': 'hostname.tpl'}}}).encode()


def write_backup(path, index, content, compression='gzip'):
    """Write the tarball of a backup to path in the 7.0.2 layout: content is a Block for a VM,
    a list of rootfs entries for a CT. Returns its size."""
    if compression not in ('none', 'gzip'):
        raise ValueError(f'the fake writes none and gzip, not {compression}')
    itype = index.get('type') or 'container'
    with open(path, 'wb') as raw:
        out = gzip.GzipFile(fileobj=raw, mode='wb', compresslevel=1, mtime=0) if compression == 'gzip' else raw
        with tarfile.open(fileobj=out, mode='w|', format=tarfile.PAX_FORMAT) as tar:
            _add(tar, INDEX, data=yaml_dump(index).encode())
            backup_yaml = yaml_dump({k: index['config'][k] for k in ('container', 'pool', 'profiles', 'volume')
                                     if k in (index.get('config') or {})}).encode()
            if itype == 'virtual-machine':
                _add(tar, VM_DIR, 'dir', mode=0o100, uid=VM_DIR_IDS[0], gid=VM_DIR_IDS[1])
                _add(tar, f'{VM_DIR}/OVMF_VARS_4M.fd', data=b'\0' * OVMF_VARS_SIZE, mode=0o600)
                _add(tar, f'{VM_DIR}/backup.yaml', data=backup_yaml, mode=0o400)
                _add(tar, f'{VM_DIR}/metadata.yaml', data=_metadata(itype))
                _add(tar, f'{VM_DIR}/templates', 'dir')
                _add(tar, f'{VM_DIR}/templates/hostname.tpl', data=b'{{ container.name }}\n')
                ti = _info(VM_IMG, 'file', content.size, mode=0o600)
                tar.addfile(ti, content.reader())
            else:
                _add(tar, CT_DIR, 'dir', mode=0o100, uid=CT_DIR_IDS[0], gid=CT_DIR_IDS[1])
                _add(tar, f'{CT_DIR}/backup.yaml', data=backup_yaml, mode=0o400)
                _add(tar, f'{CT_DIR}/credentials', 'dir', mode=0o100, uid=CT_CRED_IDS[0], gid=CT_CRED_IDS[1])
                _add(tar, f'{CT_DIR}/metadata.yaml', data=_metadata(itype))
                _add(tar, CT_ROOTFS, 'dir')
                for e in content:
                    link = f'{CT_ROOTFS}/{e["link"]}' if e['type'] == 'hardlink' else e['link']
                    _add(tar, f'{CT_ROOTFS}/{e["name"]}', e['type'], data=e['data'], mode=e['mode'], uid=e['uid'],
                         gid=e['gid'], link=link)
                _add(tar, f'{CT_DIR}/templates', 'dir')
                _add(tar, f'{CT_DIR}/templates/hostname.tpl', data=b'{{ container.name }}\n')
                _add(tar, f'{CT_DIR}/templates/hosts.tpl', data=b'127.0.1.1\t{{ container.name }}\n')
        if compression == 'gzip':
            out.close()
    return os.path.getsize(path)


# ---------------------------------------------------------------------------
# the reader of the import
# ---------------------------------------------------------------------------

def sniff(head):
    """What the first bytes of an upload are: 'gzip', 'tar', another archive magic, or None."""
    head = bytes(head or b'')
    if head.startswith(b'\x1f\x8b'):
        return 'gzip'
    for magic, name in ((b'BZh', 'bzip2'), (b'\xfd7zXZ', 'xz'), (b'\x28\xb5\x2f\xfd', 'zstd'), (b'hsqs', 'squashfs')):
        if head.startswith(magic):
            return name
    if head[257:262] == b'ustar':
        return 'tar'
    return None


def is_tarball(path):
    """True when path holds a tar (plain or gzip) with at least one valid member."""
    try:
        with tarfile.open(path, mode='r|*') as tar:
            return tar.next() is not None
    except (tarfile.TarError, OSError, EOFError, ValueError):
        return False


def read_info(path):
    """backup.GetInfo: the index of the tarball at path. Raises Refused as 7.0.2 answers."""
    try:
        with open(path, 'rb') as f:
            kind = sniff(f.read(512))
    except OSError:
        kind = None
    if kind not in ('gzip', 'tar'):
        raise Refused(500, UNSUPPORTED)
    index = None
    try:
        with tarfile.open(path, mode='r|*') as tar:
            for ti in tar:
                if ti.name != INDEX:
                    continue
                f = tar.extractfile(ti)
                data = f.read(INDEX_MAX + 1) if f is not None else b''
                if len(data) > INDEX_MAX:
                    raise Refused(400, INDEX_TOO_LARGE)
                try:
                    index = yaml_load(data) or {}
                except (ValueError, KeyError, IndexError) as e:
                    raise Refused(400, f'yaml: {e}')
                break
    except tarfile.TarError as e:
        raise Refused(400, f'Error reading backup file info: {e}')
    if index is None:
        raise Refused(400, MISSING_INDEX)
    if not isinstance(index, dict) or not isinstance(index.get('config'), dict) \
            or not isinstance(index['config'].get('container'), dict):
        raise Refused(400, MISSING_INFO)
    return index


def _strip_dotdot(name):
    """GNU tar's safer_name_suffix: (the prefix it removes, or '', whether a '..' was there)."""
    parts = name.split('/')
    if '..' not in parts:
        return '', False
    last = max(i for i, p in enumerate(parts) if p == '..')
    return '/'.join(parts[:last + 1]) + '/', True


def unpack(path, index, pool, name, project='default', workdir=None):
    """The restore of createFromBackup on the tarball at path: what lands, and the text the
    operation fails with ('fail', None when it passes). A VM's disk is copied to workdir as
    it is read; a CT's rootfs comes back as entries with the ids of the archive."""
    itype = index.get('type') or 'container'
    vm = itype == 'virtual-machine'
    prefix = VM_DIR if vm else CT_DIR
    kind = 'virtual-machines' if vm else 'containers'
    volume = name if project == 'default' else f'{project}_{name}'
    lines, warnings, entries, matched = [], [], [], False
    disk = None
    removed = set()
    with tarfile.open(path, mode='r|*') as tar:
        for ti in tar:
            member = ti.name
            if member.startswith('/'):
                if '/' not in removed:
                    removed.add('/')
                    warnings.append("tar: Removing leading `/' from member names")
                member = member.lstrip('/')
            if vm and member == VM_IMG:
                if workdir is not None:
                    disk_path = os.path.join(workdir, f'disk-{hashlib.sha256(path.encode()).hexdigest()[:12]}.img')
                    h = hashlib.sha256()
                    src = tar.extractfile(ti)
                    with open(disk_path, 'wb') as dst:
                        while True:
                            piece = src.read(CHUNK)
                            if not piece:
                                break
                            h.update(piece)
                            dst.write(piece)
                    disk = {'size': ti.size, 'sha256': h.hexdigest(), 'path': disk_path}
                else:
                    disk = {'size': ti.size, 'sha256': None, 'path': None}
                continue
            if member != prefix and not member.startswith(prefix + '/'):
                continue
            matched = True
            cut, bad = _strip_dotdot(member)
            if bad:
                if cut not in removed:
                    removed.add(cut)
                    lines.append(f"tar: Removing leading `{cut}' from member names")
                lines.append(f"tar: {member}: Member name contains '..'")
                continue
            if vm or not member.startswith(CT_ROOTFS + '/'):
                continue
            rel = member[len(CT_ROOTFS) + 1:]
            if ti.isdir():
                kind_ = 'dir'
            elif ti.issym():
                kind_ = 'symlink'
            elif ti.islnk():
                kind_ = 'hardlink'
            elif ti.isfile():
                kind_ = 'file'
            else:
                continue
            link = ti.linkname
            if kind_ == 'hardlink':
                target = link.lstrip('/')
                if not target.startswith(CT_ROOTFS + '/') or _strip_dotdot(target)[1]:
                    lines.append(f"tar: {member}: Cannot hard link to '{target}': No such file or directory")
                    continue
                link = target[len(CT_ROOTFS) + 1:]
            data = b''
            if kind_ == 'file':
                f = tar.extractfile(ti)
                data = f.read() if f is not None else b''
            entries.append(entry(rel, kind_, data=data, mode=ti.mode, uid=ti.uid, gid=ti.gid, link=link))
    if not matched:
        lines.append(f'tar: {prefix}: Not found in archive')
    fail = None
    if lines:
        fail = TAR_FAIL.format(pool=pool, kind=kind, volume=volume, prefix=prefix, lines='\n'.join(warnings + lines))
    elif vm and disk is None:
        fail = f'Create instance from backup: Error starting unpack: {VM_IMG}: Not found in archive (fake)'
    elif not isinstance(index['config'].get('volume'), dict):
        fail = NO_VOLUME_STRUCT
    return {'fail': fail, 'entries': entries, 'disk': disk, 'warnings': warnings, 'type': itype}


def listing(path):
    """`tar --numeric-owner -tvf` of a tarball as (mode string, uid/gid, size, name) rows."""
    rows = []
    with tarfile.open(path, mode='r|*') as tar:
        for ti in tar:
            kind = 'd' if ti.isdir() else 'l' if ti.issym() else 'h' if ti.islnk() else '-'
            perm = ''.join(c if ti.mode & (1 << (8 - i)) else '-' for i, c in enumerate('rwxrwxrwx'))
            rows.append((kind + perm, f'{ti.uid}/{ti.gid}', ti.size, ti.name))
    return rows


def vzdump_tar(out, entries, conf='', shifted=False, base=100000):
    """What `vzdump <ct> --mode stop --compress 0 --stdout` writes for an unprivileged CT into
    out: ./etc/vzdump/pct.conf, then ./ and the rootfs as ./<path>. The ids are the guest's own
    (0-based); shifted=True writes host ids (base + id) instead, the shape a reader must catch."""
    def ids(e):
        return (e['uid'] + base, e['gid'] + base) if shifted else (e['uid'], e['gid'])
    with tarfile.open(fileobj=out, mode='w|', format=tarfile.GNU_FORMAT) as tar:
        _add(tar, './etc/vzdump/pct.conf', data=conf.encode())
        _add(tar, '.', 'dir', uid=base if shifted else 0, gid=base if shifted else 0)
        for e in entries:
            uid, gid = ids(e)
            link = f'./{e["link"]}' if e['type'] == 'hardlink' else e['link']
            _add(tar, f'./{e["name"]}', e['type'], data=e['data'], mode=e['mode'], uid=uid, gid=gid, link=link)
