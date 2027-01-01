"""The image of a template is imported for its own bytes, never for a file it names.

A template deploy fetched the image onto the node and gave it to qm importdisk in the root
SSH session without a look at it. qm and qemu-img open every file an image names, so a
VMDK descriptor with the extent FLAT "/etc/pve/priv/authkey.key", or a qcow2 with that
path as its backing file, had the node's key copied into a disk of the new template. A
custom image takes vm.create and nothing on the node, and its author read the copy back
from a clone.

The deploy reads the first sector of the download itself now, before a qemu tool gets the
file. A qcow2 goes on while its header names no backing file and no external data file, a
raw disk is converted to a qcow2 with raw stated as its format, and anything else ends the
deploy before qm create with the download removed. qm is always handed a .qcow2 file,
whatever the URL called the image. MK Jan 2027
"""
import shlex
import struct

import pytest

import pegaprox.api.templates_lib as tpl
import pegaprox.utils.url_security as us
from tests.conftest import QCOW2_HEAD_OD, make_fake_manager

NODE_FILE = '/etc/pve/priv/authkey.key'
MAGIC = b'QFI\xfb'
DATA_FILE_BIT = 1 << 2


def _qcow2(backing=b'', version=3, features=0):
    """The start of a qcow2 as the format lays it out: the header, the end of the header
    extensions, the name of the backing file."""
    length = 104 if version >= 3 else 72
    at = length + 8 if backing else 0
    head = struct.pack('>4sIQIIQIIQQIIQ', MAGIC, version, at, len(backing), 16, 1 << 20,
                       0, 1, 0x30000, 0x10000, 1, 0, 0)
    if version >= 3:
        head += struct.pack('>QQQII', features, 0, 0, 4, length)
    return (head + b'\0' * 8 + backing).ljust(4096, b'\0')


def _raw(first=b'\xeb\x63\x90'):
    return first.ljust(510, b'\0') + b'\x55\xaa' + b'\0' * 1536


DESCRIPTOR = (b'# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\n'
              b'createType="monolithicFlat"\n\n# Extent description\n'
              b'RW 2048 FLAT "' + NODE_FILE.encode() + b'" 0\n')


class _Chan:
    def recv_exit_status(self):
        return 0


class _Out:
    channel = _Chan()

    def __init__(self, text=''):
        self.text = text


class _Node:
    """The files on a node, and the commands a deploy sends it."""

    def __init__(self, served):
        self.served, self.files, self.cmds, self.imported = served, {}, [], []

    def exec_command(self, cmd, **kw):
        self.cmds.append(cmd)
        toks = shlex.split(cmd)
        out = ''
        if toks[0] == 'wget' and '-O' in toks:
            self.files[toks[toks.index('-O') + 1]] = self.served
        elif toks[0] == 'od':
            head = self.files.get(toks[-1], b'')[:int(toks[toks.index('-N') + 1])]
            out = ''.join(' ' + head[i:i + 16].hex(' ') + '\n' for i in range(0, len(head), 16))
        elif toks[:2] == ['qemu-img', 'convert']:
            self.files[toks[-1]] = _qcow2() + self.files[toks[-2]]
        elif toks[0] == 'mv':
            self.files[toks[-1]] = self.files.pop(toks[-2])
        elif toks[0] == 'rm':
            self.files.clear()
        elif toks[:2] == ['qm', 'importdisk']:
            self.imported.append((toks[3], self.files.get(toks[3])))
        return None, _Out(out), _Out()

    def close(self):
        pass

    def sent(self, *words):
        return [c for c in self.cmds if c.split()[0] in words]


@pytest.fixture
def deploy(monkeypatch):
    monkeypatch.setattr(us, 'sanitize_outbound_url', lambda url, **kw: url)
    monkeypatch.setattr(tpl, '_final_image_url', lambda url, probe, check: url)
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)

    def go(served, name='debian-13.qcow2'):
        node = _Node(served)
        mgr = make_fake_manager('cl_img')
        mgr._ssh_connect.return_value = node
        mgr._get_node_ip.return_value = '10.0.0.5'
        monkeypatch.setitem(tpl.cluster_managers, 'cl_img', mgr)
        logged = []
        monkeypatch.setattr(tpl, '_update_dep', lambda dep_id, **kw: logged.append(kw))
        tpl._run_deploy('d1', 'cl_img', 'pve1', 'custom-x', 'local-lvm', 9000, 'debian-13', tpl={
            'id': 'custom-x', 'name': 'x', 'image_url': f'http://203.0.113.7:8000/{name}',
            'cores': 2, 'memory': 2048})
        return node, logged
    return go


REFUSED = {
    'a descriptor': (DESCRIPTOR, 'neither a qcow2 nor a raw disk image'),
    'a long descriptor': (DESCRIPTOR.ljust(4096, b'\n'), 'neither a qcow2 nor a raw disk image'),
    'a sparse vmdk': (b'KDMV\x01\x00\x00\x00\x03\x00\x00\x00'.ljust(1024, b'\0'), 'neither a qcow2 nor'),
    'a vhdx': (b'vhdxfile'.ljust(1024, b'\0'), 'neither a qcow2 nor a raw disk image'),
    'an xz archive': (b'\xfd7zXZ\x00'.ljust(1024, b'\x11'), 'neither a qcow2 nor a raw disk image'),
    'an error page': (b'<html><body>404 Not Found</body></html>\n', 'neither a qcow2 nor a raw disk image'),
    'nothing': (b'', 'neither a qcow2 nor a raw disk image'),
    'a qcow2 on a node file': (_qcow2(NODE_FILE.encode()), 'names a backing file'),
    'a version 2 qcow2 on a node file': (_qcow2(NODE_FILE.encode(), version=2), 'names a backing file'),
    'a qcow2 with its data elsewhere': (_qcow2(features=DATA_FILE_BIT), 'names an external data file'),
    'an old qcow': (_qcow2(NODE_FILE.encode(), version=1), 'qcow2 of version 1'),
}


@pytest.mark.parametrize('kind', REFUSED)
@pytest.mark.parametrize('name', ['debian-13.vmdk', 'debian-13.qcow2', 'debian-13.img'])
def test_an_image_that_names_another_file_stops_before_the_vm_exists(deploy, kind, name):
    served, why = REFUSED[kind]
    node, logged = deploy(served, name)

    assert logged[-1]['status'] == 'failed', logged[-1]
    assert why in logged[-1]['error']
    assert node.sent('qm', 'qemu-img') == [], 'a qemu tool was given the image'
    assert node.imported == []
    assert node.cmds[-1].startswith('rm -rf /tmp/pegaprox-ci-'), 'the download was left on the node'


@pytest.mark.parametrize('name', ['debian-13.qcow2', 'noble-server-cloudimg-amd64.img', 'disk.vmdk'])
@pytest.mark.parametrize('image', [_qcow2(), _qcow2(version=2), _qcow2(features=0b11011)],
                         ids=['version 3', 'version 2', 'other features'])
def test_a_qcow2_that_stands_alone_is_imported_as_qcow2_whatever_the_url_calls_it(deploy, image, name):
    node, logged = deploy(image, name)

    assert logged[-1]['status'] == 'completed', logged[-1]
    (path, content), = node.imported
    assert path.endswith('.qcow2') and content == image
    assert node.sent('qemu-img') == []
    # the look at the file comes before the VM shell
    assert [c.split()[0] for c in node.sent('od', 'qm')][:2] == ['od', 'qm']


@pytest.mark.parametrize('first', [b'\xeb\x63\x90', DESCRIPTOR], ids=['a boot sector', 'a descriptor in it'])
def test_a_raw_disk_is_read_as_raw_only_and_imported_as_the_qcow2_made_of_it(deploy, first):
    # whoever serves a raw disk writes its sector 0, and a descriptor fits in front of 55 aa
    image = _raw(first)
    node, logged = deploy(image, 'debian-13.vmdk')

    assert logged[-1]['status'] == 'completed', logged[-1]
    convert, = [shlex.split(c) for c in node.sent('qemu-img')]
    assert convert[:6] == ['qemu-img', 'convert', '-f', 'raw', '-O', 'qcow2']
    (path, content), = node.imported
    assert path.endswith('.qcow2') and content.startswith(MAGIC) and content.endswith(image)


def test_the_format_comes_from_the_first_sector():
    assert tpl._image_format(_qcow2()[:512]) == 'qcow2'
    assert tpl._image_format(bytes.fromhex(QCOW2_HEAD_OD)) == 'qcow2'
    assert tpl._image_format(_raw()[:512]) == 'raw'
    # 55 aa at the end of a qcow2 header does not make it raw: the header still counts
    with pytest.raises(RuntimeError, match='backing file'):
        tpl._image_format(_qcow2(b'/etc/shadow')[:510] + b'\x55\xaa')
    # a version 2 header ends at byte 72, what follows is no feature bit
    v2 = bytearray(_qcow2(version=2)[:512])
    v2[72:80] = struct.pack('>Q', DATA_FILE_BIT)
    assert tpl._image_format(bytes(v2)) == 'qcow2'
    for head in (b'', b'\0' * 512, DESCRIPTOR, b'\0' * 100 + b'\x55\xaa', MAGIC + b'\0' * 100):
        with pytest.raises(RuntimeError, match='neither a qcow2 nor a raw disk image'):
            tpl._image_format(head)
