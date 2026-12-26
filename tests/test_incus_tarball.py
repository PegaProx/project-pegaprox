"""The backup tarball of Incus 7.0.2 as PegaProx writes and reads it for a move across
hypervisors (core/incus_tarball.py): the index Incus imported on the lab, a VM stream whose
length is exact before its first byte, a CT spool, and the reader of an export that refuses
what would leave the tree.

What Incus would refuse after the whole upload (no volume struct, a VM without its
backup/virtual-machine entry) is held against the protocol fake's reader of 7.0.2
(tests/_incus_fake_tar.py, the lab's texts) and against the index files the lab exported and
imported (tests/data/incus_backup_7_0_2). MK Dec 2026 (#542, phase 4a)
"""
import io
import os
import subprocess
import tarfile

import pytest

import _incus_fake_tar as tarlib
from pegaprox.core import incus_tarball as tb
from pegaprox.core.incus_client import IncusError

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data', 'incus_backup_7_0_2')
MIB = 1 << 20


def _spec(**kw):
    spec = {'cpus': 2, 'memory_mib': 512, 'secureboot': False, 'csm': True,
            'disks': [{'id': 'root', 'root': True, 'size_bytes': 3 * MIB}],
            'nics': [{'id': 'eth0', 'network': 'incusbr0'}]}
    spec.update(kw)
    return spec


def _ct_spec(**kw):
    spec = {'memory_mib': 256, 'nics': [{'id': 'eth0', 'network': 'incusbr0'}]}
    spec.update(kw)
    return spec


def _drain(stream):
    out = bytearray()
    while True:
        piece = stream.read(1 << 16)
        if not piece:
            return bytes(out)
        out += piece


class _Zeros:
    def read(self, n):
        return bytes(n)


class _Short:
    """A disk that ends after `n` bytes, or raises there."""

    def __init__(self, n, boom=None):
        self.n, self.boom = n, boom

    def read(self, k):
        if self.n <= 0:
            if self.boom:
                raise self.boom
            return b''
        k = min(k, self.n)
        self.n -= k
        return b'\x5a' * k


def _tar(members, fmt=tarfile.GNU_FORMAT, gz=False):
    """A tarball of (name, kind, data or link, extra) members, for the reader's tests."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w:gz' if gz else 'w', format=fmt) as tw:
        for m in members:
            name, kind, data = m[:3]
            extra = m[3] if len(m) > 3 else {}
            ti = tarfile.TarInfo(name)
            ti.mode = extra.get('mode', 0o755 if kind == 'dir' else 0o644)
            ti.uid, ti.gid = extra.get('uid', 0), extra.get('gid', 0)
            ti.pax_headers = extra.get('pax', {})
            if kind == 'dir':
                ti.type = tarfile.DIRTYPE
                tw.addfile(ti)
            elif kind in ('symlink', 'hardlink'):
                ti.type = tarfile.SYMTYPE if kind == 'symlink' else tarfile.LNKTYPE
                ti.linkname = data
                tw.addfile(ti)
            elif kind == 'block':
                ti.type, ti.devmajor, ti.devminor = tarfile.BLKTYPE, 8, 0
                tw.addfile(ti)
            elif kind == 'char':
                ti.type, (ti.devmajor, ti.devminor) = tarfile.CHRTYPE, extra.get('dev', (1, 3))
                tw.addfile(ti)
            else:
                ti.size = len(data)
                tw.addfile(ti, io.BytesIO(data))
    buf.seek(0)
    return buf


def _index_yaml(name='vm1', itype='virtual-machine'):
    return (f'name: {name}\nbackend: dir\npool: local\noptimized: false\noptimized_header: false\n'
            f'type: {itype}\nconfig:\n  container:\n    name: {name}\n').encode()


# -- index.yaml ----------------------------------------------------------------------------

def _shape(node):
    """The keys of a document down to the level the import reads (the guest's own config and
    devices are its own)."""
    if not isinstance(node, dict):
        return type(node).__name__
    return {k: (_shape(v) if k not in ('config', 'devices', 'expanded_config', 'expanded_devices') or
                not isinstance(v, dict) or 'container' in v else 'map') for k, v in node.items()}


def test_the_index_of_a_ct_has_the_shape_incus_imported_on_the_lab():
    with open(os.path.join(DATA, 'crafted-ct-index-accepted.yaml')) as f:
        accepted = tarlib.yaml_load(f.read())
    ours = tarlib.yaml_load(tb.dump_index(tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')).decode())
    assert _shape(ours) == _shape(accepted)
    vol = ours['config']['volume']
    assert vol == {'config': {}, 'description': '', 'name': 'ct2', 'type': 'container', 'used_by': [],
                   'content_type': 'filesystem', 'project': 'default'}
    c = ours['config']['container']
    assert c['devices'] == c['expanded_devices'] == {'root': {'type': 'disk', 'path': '/', 'pool': 'local'},
                                                     'eth0': {'type': 'nic', 'network': 'incusbr0', 'name': 'eth0'}}
    assert c['profiles'] == [] and c['ephemeral'] is False and c['stateful'] is False


def test_the_index_holds_no_volatile_key_so_incus_gives_the_guest_a_uuid_of_its_own():
    # with one Incus keeps it, even when another guest has it (lab)
    spec = _spec()
    spec['description'] = 'volatile.uuid: 861c4801-13b0-4dda-9cfb-fad93e1df916'
    doc = tb.dump_index(tb.index_for('vm2', 'qemu', 'local', spec, 'x86_64')).decode()
    index = tarlib.yaml_load(doc)
    for part in (index['config']['container']['config'], index['config']['container']['expanded_config']):
        assert not [k for k in part if k.startswith('volatile.')]
    bad = tb.index_for('vm2', 'qemu', 'local', _spec(), 'x86_64')
    bad['config']['container']['config']['volatile.uuid'] = '861c4801-13b0-4dda-9cfb-fad93e1df916'
    bad['config']['container']['expanded_config'] = dict(bad['config']['container']['config'])
    with pytest.raises(tb.TarballError, match='volatile'):
        tb.check_index(bad, 'qemu')


def test_the_index_reads_back_as_written_with_the_fake_and_with_a_yaml_parser_where_there_is_one():
    index = tb.index_for('vm2', 'qemu', 'local', _spec(description='a "quoted" \\ text'), 'x86_64')
    doc = tb.dump_index(index)
    assert tarlib.yaml_load(doc.decode()) == index
    try:
        import yaml
    except ImportError:
        yaml = None
    if yaml is not None:
        assert yaml.safe_load(doc) == index


def test_a_vm_index_is_a_block_volume_with_the_size_of_its_disk_and_its_firmware():
    index = tb.index_for('vm2', 'qemu', 'local', _spec(), 'x86_64')
    c = index['config']['container']
    assert index['config']['volume']['content_type'] == 'block' and index['type'] == 'virtual-machine'
    assert c['devices']['root'] == {'type': 'disk', 'path': '/', 'pool': 'local', 'size': str(3 * MIB)}
    # a BIOS guest boots with both, or not at all (driver_qemu.go)
    assert c['config'] == {'limits.cpu': '2', 'limits.memory': '512MiB', 'security.secureboot': 'false',
                           'security.csm': 'true'}
    with pytest.raises(tb.TarballError) as e:
        tb.index_for('vm2', 'qemu', 'local', _spec(secureboot=True), 'x86_64')
    assert e.value.code == 'XHM_FIRMWARE_REFUSED'
    uefi = tb.index_for('vm2', 'qemu', 'local', _spec(csm=False, secureboot=True), 'x86_64')
    assert uefi['config']['container']['config']['security.secureboot'] == 'true'
    assert 'security.csm' not in uefi['config']['container']['config']
    with pytest.raises(tb.TarballError, match='size of the disk'):
        tb.check_index(index, 'qemu', size=4 * MIB)


@pytest.mark.parametrize('spec,code', [
    (_spec(disks=[{'id': 'root', 'root': True}, {'id': 'scsi1', 'root': False}]), 'XHM_DISKS_REFUSED'),
    (_ct_spec(privileged=True), 'XHM_PRIVILEGED_REFUSED'),
    (_spec(nics=[{'id': 'eth0', 'network': None}]), tb.REFUSED),
    (_spec(nics=[{'id': 'eth0', 'network': 'incusbr0', 'hwaddr': 'not a mac'}]), tb.REFUSED),
    (_spec(cpus=0), tb.REFUSED),
])
def test_a_guest_that_is_not_moved_as_it_is_gets_no_index(spec, code):
    with pytest.raises(tb.TarballError) as e:
        tb.index_for('g2', 'lxc' if 'privileged' in spec else 'qemu', 'local', spec, 'x86_64')
    assert e.value.code == code
    if code == 'XHM_DISKS_REFUSED':
        assert 'scsi1' in e.value.text


def test_an_index_without_its_volume_struct_is_refused_before_a_byte_goes_out():
    # Incus fails it only after the whole upload: "No storage volume struct ..." (lab)
    index = tb.index_for('vm2', 'qemu', 'local', _spec(), 'x86_64')
    del index['config']['volume']
    reader = _Short(3 * MIB)
    with pytest.raises(tb.TarballError, match='config.volume'):
        tb.vm_stream(index, 3 * MIB, reader)
    assert reader.n == 3 * MIB


@pytest.mark.parametrize('version,ok', [((7, 0, 2), True), ((7, 0, 0), True), ((7, 8, 0), True), ((6, 21, 0), False),
                                        (None, False), ('7.0', False)])
def test_below_incus_7_0_the_layout_is_refused(version, ok):
    assert (tb.layout_refusal(version) is None) is ok


# -- the VM stream -------------------------------------------------------------------------

@pytest.mark.parametrize('size', [1, 511, 512, 513, 3 * MIB + 7])
def test_the_length_of_a_vm_stream_is_exact_and_the_fake_of_7_0_2_unpacks_it(tmp_path, size):
    data = bytes((i * 7) % 251 for i in range(size))
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True, 'size_bytes': size}]),
                         'x86_64')
    chunks, length = tb.vm_stream(index, size, io.BytesIO(data))
    body = _drain(chunks)
    assert len(body) == length == chunks.sent and length % tarfile.RECORDSIZE == 0
    path = tmp_path / 'vm.tar'
    path.write_bytes(body)
    listing = subprocess.run(['tar', '--numeric-owner', '-tvf', str(path)], capture_output=True, text=True,
                             check=True).stdout.splitlines()
    assert [ln.split()[-1] for ln in listing] == ['backup/index.yaml', 'backup/virtual-machine/',
                                                  'backup/virtual-machine.img']
    info = tarlib.read_info(str(path))
    done = tarlib.unpack(str(path), info, pool='local', name='vm2', workdir=str(tmp_path))
    assert done['fail'] is None and done['disk']['size'] == size
    with open(done['disk']['path'], 'rb') as f:
        assert f.read() == data


def test_without_the_backup_virtual_machine_entry_the_unpack_of_7_0_2_fails(tmp_path, monkeypatch):
    """What vm_stream writes the directory entry for: without it the lab lost a 10 GiB upload."""
    real = tb._header

    def no_dir(info):
        return b'' if info.name == tb.VM_DIR else real(info)
    monkeypatch.setattr(tb, '_header', no_dir)
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True, 'size_bytes': 4096}]),
                         'x86_64')
    chunks, _length = tb.vm_stream(index, 4096, io.BytesIO(bytes(4096)))
    path = tmp_path / 'vm.tar'
    path.write_bytes(_drain(chunks))
    done = tarlib.unpack(str(path), tarlib.read_info(str(path)), pool='local', name='vm2', workdir=str(tmp_path))
    assert 'backup/virtual-machine: Not found in archive' in done['fail']


def test_a_disk_past_8_gib_gets_its_size_in_a_pax_record_and_the_length_still_holds():
    size = 9 << 30
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True, 'size_bytes': size}]),
                         'x86_64')
    chunks, length = tb.vm_stream(index, size, _Zeros())
    head = chunks.read(1 << 20)
    tar = tarfile.open(fileobj=io.BytesIO(head + bytes(4096)), mode='r|')
    names = [(tar.next(), None)[0] for _ in range(3)]
    assert [n.name for n in names] == ['backup/index.yaml', 'backup/virtual-machine', 'backup/virtual-machine.img']
    assert names[2].size == size and names[2].pax_headers.get('size') == str(size)
    pad = (512 - size % 512) % 512
    body = len(head) + size + pad
    assert length == body + 1024 + (tarfile.RECORDSIZE - (body + 1024) % tarfile.RECORDSIZE) % tarfile.RECORDSIZE


@pytest.mark.parametrize('reader,said', [(_Short(1000), 'ended after 1000'),
                                         (_Short(1000, boom=OSError('channel closed')), 'OSError')])
def test_a_disk_that_ends_early_cuts_the_upload_and_never_passes_as_whole(reader, said):
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True, 'size_bytes': MIB}]),
                         'x86_64')
    chunks, length = tb.vm_stream(index, MIB, reader)
    with pytest.raises(IncusError) as e:
        _drain(chunks)
    assert e.value.code == 'INCUS_UPLOAD_SHORT' and said in e.value.message
    assert chunks.sent < length


def test_a_cancel_cuts_the_stream_at_the_next_piece():
    import threading
    cancel = threading.Event()
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True, 'size_bytes': 8 * MIB}]),
                         'x86_64')
    chunks, _length = tb.vm_stream(index, 8 * MIB, _Zeros(), cancel=cancel)
    chunks.read(1 << 20)
    cancel.set()
    with pytest.raises(IncusError, match='cancelled') as e:
        chunks.read(1 << 20)
    assert e.value.code == 'INCUS_UPLOAD_SHORT'


def test_a_vm_spool_is_gzip_and_holds_the_same_tarball(tmp_path):
    data = bytes(2 * MIB) + b'\x01' * 4096
    index = tb.index_for('vm2', 'qemu', 'local',
                         _spec(disks=[{'id': 'root', 'root': True, 'size_bytes': len(data)}]), 'x86_64')
    path = tmp_path / 'vm.tar.gz'
    length = tb.vm_spool(index, len(data), io.BytesIO(data), str(path))
    raw_chunks, raw_length = tb.vm_stream(index, len(data), io.BytesIO(data))
    assert int(length) == path.stat().st_size < raw_length // 10 and length.raw == raw_length
    assert path.read_bytes()[:2] == b'\x1f\x8b' and oct(path.stat().st_mode & 0o777) == '0o600'
    done = tarlib.unpack(str(path), tarlib.read_info(str(path)), pool='local', name='vm2', workdir=str(tmp_path))
    with open(done['disk']['path'], 'rb') as f:
        assert f.read() == data


def test_a_spool_that_cannot_be_written_whole_is_gone(tmp_path):
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True, 'size_bytes': MIB}]),
                         'x86_64')
    path = tmp_path / 'vm.tar.gz'
    with pytest.raises(tb.TarballError, match='ended after'):
        tb.vm_spool(index, MIB, _Short(1000), str(path))
    assert not path.exists()
    path.write_bytes(b'someone else')
    with pytest.raises(tb.TarballError, match='could not be made'):
        tb.vm_spool(index, MIB, io.BytesIO(bytes(MIB)), str(path))
    assert path.read_bytes() == b'someone else'


def test_a_spool_stops_where_the_pegaprox_host_runs_out_of_room(tmp_path, monkeypatch):
    left = [tb.ROOM_RESERVE + 2 * tb.ROOM_EVERY]
    monkeypatch.setattr(tb, 'free_bytes', lambda path: left[0])
    monkeypatch.setattr(tb, 'GZIP_LEVEL', 0)

    class Filling:
        def read(self, n):
            left[0] -= n
            return os.urandom(n)
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True,
                                                               'size_bytes': 512 * MIB}]), 'x86_64')
    path = tmp_path / 'vm.tar.gz'
    with pytest.raises(tb.TarballError) as e:
        tb.vm_spool(index, 512 * MIB, Filling(), str(path))
    assert e.value.code == 'INCUS_NO_SPACE' and e.value.status == 507
    assert not path.exists()


# -- a CT ----------------------------------------------------------------------------------

def _vzdump(names_too_long=False, shifted=False):
    """A tar of a CT's root file system as vzdump writes it (./ names, GNU format)."""
    base = 100000 if shifted else 0
    members = [('./', 'dir', None), ('./etc', 'dir', None),
               ('./etc/hostname', 'file', b'ct1\n'),
               ('./etc/shadow', 'file', b'root:*:1::::::\n', {'gid': base + 42, 'uid': base, 'mode': 0o640}),
               ('./bin', 'symlink', 'usr/bin'), ('./etc/awk', 'symlink', '/usr/bin/mawk'),
               ('./etc/hn', 'hardlink', './etc/hostname'),
               ('./usr', 'dir', None), ('./usr/bin', 'dir', None),
               ('./usr/bin/ping', 'file', b'\x7fELF', {'pax': {'SCHILY.xattr.security.capability': 'cap'},
                                                       'mode': 0o4755})]
    if names_too_long:
        deep = './' + '/'.join(['d' * 60] * 5)
        members += [('./' + 'n' * 150, 'file', b'long'), (deep, 'dir', None), (deep + '/f', 'file', b'deep')]
    return _tar(members, fmt=tarfile.PAX_FORMAT if names_too_long else tarfile.GNU_FORMAT)


def test_a_ct_spool_keeps_names_owners_links_and_xattrs_and_7_0_2_unpacks_it(tmp_path):
    index = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    path = tmp_path / 'ct.tar.gz'
    length = tb.ct_spool(index, tb.tree(_vzdump(names_too_long=True)), str(path), 1 << 30)
    assert int(length) == path.stat().st_size and length.raw > int(length) and length.entries == 13
    listing = subprocess.run(['tar', '--numeric-owner', '-tvzf', str(path)], capture_output=True, text=True,
                             check=True).stdout
    assert 'backup/container/rootfs/' + 'n' * 150 in listing
    assert 'backup/container/rootfs/' + '/'.join(['d' * 60] * 5) + '/f' in listing
    done = tarlib.unpack(str(path), tarlib.read_info(str(path)), pool='local', name='ct2', workdir=str(tmp_path))
    assert done['fail'] is None
    got = {e['name']: e for e in done['entries']}
    assert (got['etc/shadow']['uid'], got['etc/shadow']['gid'], got['etc/shadow']['mode']) == (0, 42, 0o640)
    assert got['etc/awk']['link'] == '/usr/bin/mawk' and got['bin']['link'] == 'usr/bin'
    assert got['etc/hn']['type'] == 'hardlink' and got['etc/hn']['link'] == 'etc/hostname'
    assert got['usr/bin/ping']['mode'] == 0o4755
    with tarfile.open(str(path)) as t:
        ping = t.getmember('backup/container/rootfs/usr/bin/ping')
        assert ping.pax_headers.get('SCHILY.xattr.security.capability') == 'cap'


def test_the_owners_of_a_ct_go_as_they_come_and_a_shifted_tree_is_refused_where_asked(tmp_path):
    index = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    # 0-based ids, the shape a 7.0.2 tarball has, pass the check
    tb.ct_spool(index, tb.tree(_vzdump()), str(tmp_path / 'a.tar.gz'), 1 << 30, id_limit=65535)
    # ids of a host (100000 up) go as they are without a check, and are refused with one
    as_is = tb.ct_spool(index, tb.tree(_vzdump(shifted=True)), str(tmp_path / 'b.tar.gz'), 1 << 30)
    with tarfile.open(str(tmp_path / 'b.tar.gz')) as t:
        assert t.getmember('backup/container/rootfs/etc/shadow').gid == 100042
    assert as_is.entries == 10
    with pytest.raises(tb.TarballError, match='past 65535'):
        tb.ct_spool(index, tb.tree(_vzdump(shifted=True)), str(tmp_path / 'c.tar.gz'), 1 << 30, id_limit=65535)
    assert not (tmp_path / 'c.tar.gz').exists()


def test_a_ct_past_the_cap_is_refused_and_its_spool_is_gone(tmp_path):
    index = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    big = _tar([('./', 'dir', None), ('./blob', 'file', os.urandom(3 * MIB))])
    with pytest.raises(tb.TarballError) as e:
        tb.ct_spool(index, tb.tree(big), str(tmp_path / 'ct.tar.gz'), 2 * MIB)
    assert (e.value.code, e.value.status) == ('INCUS_IMPORT_TOO_LARGE', 413)
    assert not (tmp_path / 'ct.tar.gz').exists()


def test_write_tree_makes_a_plain_template_tarball():
    out = io.BytesIO()
    length = tb.write_tree(tb.tree(_vzdump()), out.write)
    assert int(length) == len(out.getvalue())
    out.seek(0)
    with tarfile.open(fileobj=out) as t:
        names = t.getnames()
        assert names[0] == '.' and './etc/shadow' in names and t.getmember('./etc/hn').linkname == './etc/hostname'


# -- what is refused both ways ---------------------------------------------------------------

HOSTILE = [
    ('absolute', [('/etc/passwd', 'file', b'x')], 'absolute'),
    ('dotdot', [('./etc', 'dir', None), ('./etc/../../escape', 'file', b'x')], 'climbs'),
    ('symlink out', [('./etc', 'dir', None), ('./etc/x', 'symlink', '../../../etc/shadow')], 'out of the tree'),
    ('behind a symlink', [('./etc', 'symlink', '/etc'), ('./etc/passwd', 'file', b'x')], 'behind a symlink'),
    ('hardlink out', [('./x', 'hardlink', '/etc/shadow')], 'hardlink'),
    ('hardlink to nothing', [('./x', 'hardlink', './y')], 'hardlink'),
    ('block device', [('./dev', 'dir', None), ('./dev/sda', 'block', None)], 'block device'),
    # a node of the host's memory or of its console, wherever it lies in the tree
    ('host memory', [('./tmp', 'dir', None), ('./tmp/m', 'char', None, {'dev': (1, 1)})], 'character device 1:1'),
    ('host console', [('./dev', 'dir', None), ('./dev/tty1', 'char', None, {'dev': (4, 1)})], 'character device 4:1'),
    # a directory that turns into a symlink: a hardlink to what lay in it would be made through the link
    ('hardlink through a link', [('./a', 'dir', None), ('./a/f', 'file', b'x'), ('./a', 'symlink', '/etc'),
                                 ('./h', 'hardlink', './a/f')], 'hardlink'),
]


@pytest.mark.parametrize('members,said', [h[1:] for h in HOSTILE], ids=[h[0] for h in HOSTILE])
def test_a_tree_that_leaves_itself_is_refused_on_the_way_in(tmp_path, members, said):
    index = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    with pytest.raises(tb.TarballError, match=said):
        tb.ct_spool(index, tb.tree(_tar(members)), str(tmp_path / 'ct.tar.gz'), 1 << 30)
    assert not (tmp_path / 'ct.tar.gz').exists()


def _backup(rootfs_members, itype='container'):
    members = [('backup/index.yaml', 'file', _index_yaml('web1', itype)),
               ('backup/container', 'dir', None, {'uid': 1000000, 'mode': 0o100}),
               ('backup/container/rootfs', 'dir', None)]
    members += [(f'backup/container/rootfs/{n[2:]}' if n.startswith('./') else n, k, d, *rest)
                for n, k, d, *rest in rootfs_members]
    return _tar(members, fmt=tarfile.PAX_FORMAT)


@pytest.mark.parametrize('members,said', [h[1:] for h in HOSTILE if h[0] not in ('absolute',)],
                         ids=[h[0] for h in HOSTILE if h[0] not in ('absolute',)])
def test_an_export_whose_rootfs_leaves_itself_is_refused_on_the_way_out(members, said):
    fixed = []
    for n, k, d, *rest in members:
        if k == 'hardlink' and d.startswith('./'):
            d = 'backup/container/rootfs/' + d[2:]
        fixed.append((n, k, d, *rest))
    tar = tb.read(_backup(fixed))
    with pytest.raises(tb.TarballError, match=said):
        for _info, data in tar.rootfs():
            data.read()


@pytest.mark.parametrize('first,said', [
    ([('backup/container', 'dir', None)], 'begin with backup/index.yaml'),
    ([('backup/index.yaml', 'file', b'x' * (tb.INDEX_MAX + 1))], 'larger than 1 MiB'),
    ([('backup/index.yaml', 'file', _index_yaml().replace(b'optimized: false', b'optimized: true'))], 'optimized'),
    ([('backup/index.yaml', 'file', _index_yaml() + b'name: other\n')], 'twice'),
    ([('backup/index.yaml', 'file', _index_yaml()), ('/etc/passwd', 'file', b'x')], 'absolute'),
    ([('backup/index.yaml', 'file', _index_yaml()), ('etc/passwd', 'file', b'x')], 'outside backup/'),
])
def test_an_export_that_is_no_incus_backup_tarball_is_refused(first, said):
    with pytest.raises(tb.TarballError, match=said):
        tar = tb.read(_tar(first, fmt=tarfile.PAX_FORMAT))
        tar.disk()


def test_a_header_record_past_its_cap_is_refused_before_tarfile_reads_it_whole():
    # a pax record is read whole into memory by tarfile: a hostile one could be gigabytes
    huge = _tar([('backup/index.yaml', 'file', _index_yaml()),
                 ('backup/virtual-machine/x', 'file', b'x', {'pax': {'comment': 'c' * (tb.HEADER_MAX + 10)}})],
                fmt=tarfile.PAX_FORMAT)
    tar = tb.read(huge)
    with pytest.raises(tb.TarballError, match='pax record past 64 KiB'):
        tar.disk()
    longname = _tar([('backup/index.yaml', 'file', _index_yaml()),
                     ('backup/virtual-machine/' + 'n' * (tb.HEADER_MAX + 10), 'file', b'x')], fmt=tarfile.GNU_FORMAT)
    tar = tb.read(longname)
    with pytest.raises(tb.TarballError, match='long name record past 64 KiB'):
        tar.disk()


def test_a_global_pax_header_is_refused():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.PAX_FORMAT, pax_headers={'comment': 'global'}) as tw:
        ti = tarfile.TarInfo('backup/index.yaml')
        data = _index_yaml()
        ti.size = len(data)
        tw.addfile(ti, io.BytesIO(data))
    buf.seek(0)
    with pytest.raises(tb.TarballError, match='global pax header'):
        tb.read(buf)


def test_the_export_of_the_fake_reads_back_its_disk_and_its_rootfs_with_namespace_ids(tmp_path):
    vm_index = tarlib.index_doc({'name': 'vm1', 'type': 'virtual-machine', 'config': {}, 'devices': {}},
                                {'name': 'local', 'driver': 'dir'}, [])
    block = tarlib.Block(3 * MIB + 5, seed=b'vm1')
    tarlib.write_backup(str(tmp_path / 'vm.tar.gz'), vm_index, block, 'gzip')
    with open(tmp_path / 'vm.tar.gz', 'rb') as f:
        tar = tb.read(f)
        assert tar.index['type'] == 'virtual-machine' and tar.index['name'] == 'vm1'
        size, data = tar.disk()
        import hashlib
        h = hashlib.sha256()
        while True:
            piece = data.read(1 << 16)
            if not piece:
                break
            h.update(piece)
        assert size == block.size and h.hexdigest() == block.sha256()
    ct_index = tarlib.index_doc({'name': 'web1', 'type': 'container', 'config': {}, 'devices': {}},
                                {'name': 'local', 'driver': 'dir'}, [])
    tarlib.write_backup(str(tmp_path / 'ct.tar'), ct_index, tarlib.default_rootfs('web1'), 'none')
    with open(tmp_path / 'ct.tar', 'rb') as f:
        got = {info.name: (info.uid, info.gid, info.linkname) for info, _d in tb.read(f).rootfs()}
    assert got['etc/shadow'][:2] == (0, 42) and got['var/lib/systemd/network'][:2] == (998, 998)
    assert got['etc/alternatives/awk'][2] == '/usr/bin/mawk' and got['usr/bin/perl5.40.1'][2] == 'usr/bin/perl'
    assert got[''] == (0, 0, '')


# -- fix round: devices, the size of a tree, off the hub, the scratch directory ---------------

def test_the_devices_a_container_is_given_anyway_go_through_both_ways(tmp_path):
    members = [('./', 'dir', None), ('./dev', 'dir', None)]
    members += [(f'./dev/n{a}-{b}', 'char', None, {'dev': (a, b)}) for a, b in sorted(tb._CHAR_OK)]
    index = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    tb.ct_spool(index, tb.tree(_tar(members)), str(tmp_path / 'ct.tar.gz'), 1 << 30)
    with tarfile.open(str(tmp_path / 'ct.tar.gz')) as t:
        got = {m.name: (m.devmajor, m.devminor) for m in t.getmembers() if m.ischr()}
    assert got == {f'backup/container/rootfs/dev/n{a}-{b}': (a, b) for a, b in tb._CHAR_OK}
    out = io.BytesIO()
    tb.write_tree(tb.tree(_tar(members)), out.write)
    out.seek(0)
    with tarfile.open(fileobj=out) as t:
        assert sorted((m.devmajor, m.devminor) for m in t.getmembers() if m.ischr()) == sorted(tb._CHAR_OK)


def test_a_tree_of_more_files_and_links_than_a_move_takes_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(tb, 'TREE_MAX', 5)
    index = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    five = [('./', 'dir', None), ('./d', 'dir', None)] + [(f'./f{i}', 'file', b'x') for i in range(3)] + \
        [('./l', 'symlink', 'f0'), ('./h', 'hardlink', './f1')]
    tb.ct_spool(index, tb.tree(_tar(five)), str(tmp_path / 'a.tar.gz'), 1 << 30)
    with pytest.raises(tb.TarballError, match='more than 5 files and links'):
        tb.ct_spool(index, tb.tree(_tar(five + [('./g', 'file', b'y')])), str(tmp_path / 'b.tar.gz'), 1 << 30)
    assert not (tmp_path / 'b.tar.gz').exists()


def _on_threads(monkeypatch, tmp_path, module):
    """_off_hub of `module` run in a thread of its own, and which of os.write, os.read and
    os.fsync on a file below tmp_path ran on the calling thread."""
    import threading
    main, seen = threading.get_ident(), []

    def off(fn, *args):
        out = {}

        def run():
            try:
                out['v'] = fn(*args)
            except BaseException as e:
                out['e'] = e
        t = threading.Thread(target=run)
        t.start()
        t.join()
        if 'e' in out:
            raise out['e']
        return out.get('v')
    monkeypatch.setattr(module, '_off_hub', off)

    def mine(fd):
        try:
            return os.readlink(f'/proc/self/fd/{fd}').startswith(str(tmp_path))
        except OSError:
            return False
    for name in ('write', 'read', 'fsync'):
        real = getattr(os, name)

        def rec(fd, *a, _real=real, _name=name):
            if mine(fd):
                seen.append((_name, threading.get_ident() == main))
            return _real(fd, *a)
        monkeypatch.setattr(os, name, rec)
    return seen


def test_the_writes_and_the_sync_of_a_spool_never_run_on_the_hub(tmp_path, monkeypatch):
    seen = _on_threads(monkeypatch, tmp_path, tb)
    data = bytes(3 * MIB) + b'\x01' * 4096
    index = tb.index_for('vm2', 'qemu', 'local', _spec(disks=[{'id': 'root', 'root': True,
                                                               'size_bytes': len(data)}]), 'x86_64')
    tb.vm_spool(index, len(data), io.BytesIO(data), str(tmp_path / 'vm.tar.gz'))
    ct = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    tb.ct_spool(ct, tb.tree(_vzdump()), str(tmp_path / 'ct.tar.gz'), 1 << 30, compress=False)
    assert {n for n, _ in seen} == {'write', 'fsync'}, seen
    assert [s for s in seen if s[1]] == [], 'a spool wrote or synced on the calling thread'


def test_a_ct_spool_of_many_small_entries_goes_to_the_threadpool_in_pieces(tmp_path, monkeypatch):
    """Each header, pad and small file went to the threadpool alone: a round trip per 512 bytes."""
    calls, real = [], tb._off_hub

    def counted(fn, *args):
        calls.append(getattr(fn, '__name__', ''))
        return real(fn, *args)
    monkeypatch.setattr(tb, '_off_hub', counted)
    members = [('./', 'dir', None)] + [(f'./f{i}', 'file', b'x' * 100) for i in range(300)]
    index = tb.index_for('ct2', 'lxc', 'local', _ct_spec(), 'x86_64')
    tb.ct_spool(index, tb.tree(_tar(members)), str(tmp_path / 'ct.tar.gz'), 1 << 30)
    assert calls.count('_put') <= 2 and calls.count('_seal') == 1, calls[:10]
    with tarfile.open(str(tmp_path / 'ct.tar.gz')) as t:
        got = {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile() and '/rootfs/' in m.name}
    assert len(got) == 300 and set(got.values()) == {b'x' * 100}


def test_a_tree_read_as_a_stream_keeps_no_header_it_passed(monkeypatch):
    """TarFile keeps each header it read, of a stream too: a tree of millions of directories (none
    of them counts for TREE_MAX) held them all in memory."""
    opened, real = [], tb._open

    def kept(stream):
        tar = real(stream)
        opened.append(tar)
        return tar
    monkeypatch.setattr(tb, '_open', kept)
    members = [('./', 'dir', None)] + [(f'./d{i}', 'dir', None) for i in range(3000)]
    n = sum(1 for _ in tb.tree(_tar(members)))
    assert n == 3001 and len(opened[0].members) <= 1, len(opened[0].members)


def test_the_symlink_check_of_a_deep_tree_is_linear_in_its_depth(monkeypatch):
    """Each prefix of a name was joined and hashed again for every entry: a guest tree hundreds of
    names deep with files at the bottom cost the square of its depth, read and written."""
    hashed, real = [0], hash

    def counted(v):
        hashed[0] += len(v) if isinstance(v, str) else 1
        return real(v)
    monkeypatch.setattr(tb, 'hash', counted, raising=False)
    depth, chars = 400, 0
    members = [('./', 'dir', None)]
    for i in range(1, depth + 1):
        members.append(('./' + '/'.join(['d'] * i), 'dir', None))
    bottom = '/'.join(['d'] * depth)
    members += [(f'./{bottom}/f{i}', 'file', b'x') for i in range(50)] + [('./l', 'symlink', 'd')]
    chars = sum(len(m[0]) for m in members)
    n = sum(1 for _ in tb.tree(_tar(members)))
    assert n == len(members)
    # one pass over each name: a small factor of what the names hold, not their square
    assert hashed[0] < 4 * chars, (hashed[0], chars)


def test_the_upload_of_a_spool_reads_it_off_the_hub(tmp_path, monkeypatch):
    from pegaprox.core import incus_transfer as tr
    path = tmp_path / 'spool'
    path.write_bytes(os.urandom(3 * MIB + 11))
    seen = _on_threads(monkeypatch, tmp_path, tb)
    body = tr._SpoolFile(str(path), 3 * MIB + 11)
    try:
        got = _drain(body)
    finally:
        body.close()
    assert got == path.read_bytes()
    assert seen and {n for n, _ in seen} == {'read'} and [s for s in seen if s[1]] == [], seen


def _scratch_name(i):
    return f'xhm-0a1b2c3{i}-' + f'{i:x}' * 32


def test_a_scratch_directory_is_its_own_and_marked_while_its_move_runs(tmp_path):
    import fcntl
    path = str(tmp_path / _scratch_name(1))
    assert tb.make_scratch(path) is not None
    st = os.lstat(path)
    assert oct(st.st_mode & 0o777) == '0o700' and st.st_uid == os.geteuid()
    assert os.listdir(path) == [tb.SCRATCH_MARK]
    # the mark is locked: another holder cannot take it
    fd = os.open(os.path.join(path, tb.SCRATCH_MARK), os.O_RDONLY)
    try:
        with pytest.raises(OSError):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(fd)
    # made again by the same move: the one it has; a name somebody else made is refused
    assert tb.make_scratch(path) is not None
    other = tmp_path / _scratch_name(2)
    other.mkdir(mode=0o755)
    with pytest.raises(tb.TarballError, match='could not be made'):
        tb.make_scratch(str(other))
    # and the end of that move takes nothing of what it did not make
    (other / 'theirs').write_bytes(b'x')
    assert tb.drop_scratch(str(other)) is None and (other / 'theirs').exists()
    assert tb.drop_scratch(path) is None and not os.path.exists(path) and path not in tb._marks
    assert tb.drop_scratch(path) is None


def test_the_next_move_sweeps_the_scratch_of_a_pegaprox_that_is_gone_and_nothing_else(tmp_path):
    import fcntl
    names = {k: _scratch_name(i) for i, k in enumerate(('dead', 'live', 'unmarked', 'link', 'new'), start=3)}

    def marked(name):
        d = tmp_path / name
        d.mkdir(mode=0o700)
        (d / tb.SCRATCH_MARK).write_bytes(b'')
        (d / 'incus-x.tar.gz').write_bytes(b'spool')
        return d
    marked(names['dead'])            # its PegaProx was killed: nobody holds the mark
    live = marked(names['live'])     # a move of another PegaProx on this host: it holds the mark
    held = os.open(str(live / tb.SCRATCH_MARK), os.O_RDONLY)
    fcntl.flock(held, fcntl.LOCK_EX)
    (tmp_path / names['unmarked']).mkdir(mode=0o700)      # a direction without an Incus side
    target = marked('elsewhere')
    os.symlink(str(target), str(tmp_path / names['link']))
    try:
        tb.make_scratch(str(tmp_path / names['new']))
        left = sorted(os.listdir(tmp_path))
    finally:
        os.close(held)
        tb.drop_scratch(str(tmp_path / names['new']))
    assert names['dead'] not in left
    assert {names['live'], names['unmarked'], names['link'], 'elsewhere', names['new']} <= set(left)
    assert (target / 'incus-x.tar.gz').exists() and (live / 'incus-x.tar.gz').exists()
