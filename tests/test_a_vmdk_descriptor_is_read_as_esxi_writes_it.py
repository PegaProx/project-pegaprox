"""A VMDK descriptor an ESXi datastore serves is used only as ESXi writes it, and what
qemu-img and qm read is the node's copy of what was checked.

The Live Mirror falls back to the descriptor when the flat file is not there, and qemu-img
convert or qm importdisk read it as root on the node. The check (#1106) matched extent lines
with a regex and skipped every line it did not match, while QEMU reads them with sscanf:
'RW +8 FLAT "/etc/pve/priv/authkey.key" 0', '8FLAT', fields split over a newline or by a form
feed and a parentFileNameHint all name a node file to QEMU and passed. And the check read the
descriptor, qemu-img read it again: the host serving it could answer the second read with
another one. The copy the node reads now is written from the checked extents.
MK Jan 2027
"""
import ast
import inspect
import pathlib
import shutil
import subprocess
import textwrap

import pytest

import pegaprox.core.v2p as v2p

_HEAD = ('# Disk DescriptorFile\nversion=1\nCID=fffffffe\nparentCID=ffffffff\ncreateType="vmfs"\n\n'
         '# Extent description\n')
_GOOD = _HEAD + 'RW 20971520 VMFS "MyVM-flat.vmdk"\n\nddb.virtualHWVersion = "11"\n'
_TWO = (_HEAD.replace('"vmfs"', '"twoGbMaxExtentFlat"') + 'RW 4192256 FLAT "MyVM-f001.vmdk" 0\n'
        'RW 4192256 FLAT "MyVM-f002.vmdk" 0\n')


@pytest.mark.parametrize('extra', [
    'RW +8 FLAT "/etc/pve/priv/authkey.key" 0',
    'RW 8FLAT "/etc/x" 0',
    'RW 8\nFLAT "/dev/pve/vm-200-disk-0" 0',
    'RW 8 FLAT\f"/etc/shadow" 0',
    'parentFileNameHint="/etc/shadow"',
    'RW 8 FLAT "a\x01b" 0',
    'RW 8 FLAT "a"b" 0',
    'RDONLY 8 FLAT "/etc/shadow" 0',
    'rw 8 flat "/etc/shadow" 0',
    'RW 8 FLAT "MyVM-flat.vmdk" 0 RW 8 FLAT "/etc/shadow" 0',
    'RW 8 SPARSE "MyVM-s001.vmdk"',
    'RW 8 VMFS "/etc/shadow"',
    'RW 8 FLAT ".hidden" 0',
    'RW 0 FLAT "MyVM-flat.vmdk" 0',
], ids=repr)
def test_anything_esxi_does_not_write_is_refused(extra, monkeypatch):
    text = _GOOD + extra + '\n'
    monkeypatch.setattr(v2p, '_pve_node_exec', lambda *a, **k: (0, text, '') if a[2].startswith('cat ') else (0, '', ''))
    assert v2p._descriptor_extents_are_local(object(), 'node', '/mnt/x/MyVM/MyVM.vmdk') is False
    assert v2p._descriptor_extents(text) is None


@pytest.mark.parametrize('text', ['', '# Disk DescriptorFile\nversion=1\n', None])
def test_a_descriptor_without_an_extent_is_refused(text):
    assert v2p._descriptor_extents(text) is None


def test_what_esxi_writes_is_read():
    assert v2p._descriptor_extents(_GOOD) == [(20971520, 'VMFS', 'MyVM-flat.vmdk', None)]
    assert v2p._descriptor_extents(_GOOD.replace('\n', '\r\n')) == [(20971520, 'VMFS', 'MyVM-flat.vmdk', None)]
    assert v2p._descriptor_extents(_TWO) == [(4192256, 'FLAT', 'MyVM-f001.vmdk', 0),
                                             (4192256, 'FLAT', 'MyVM-f002.vmdk', 0)]
    assert v2p._descriptor_extents(_GOOD.replace('MyVM-flat', 'My VM (2)-flat')) == \
        [(20971520, 'VMFS', 'My VM (2)-flat.vmdk', None)]


@pytest.fixture
def node(tmp_path, monkeypatch):
    """The node as far as the copy goes: cat answers `served`, the copy lands in tmp_path."""
    state = {'served': _GOOD, 'cats': 0}

    def exec_(mgr, node, cmd, timeout=600, **kw):
        if cmd.startswith('cat '):
            state['cats'] += 1
            return 0, state['served'], ''
        return 0, '', ''

    def write(mgr, node, data, tag, timeout=60):
        p = tmp_path / f'v2p-{tag}-copy'
        p.write_text(data)
        return str(p)
    monkeypatch.setattr(v2p, '_pve_node_exec', exec_)
    monkeypatch.setattr(v2p, '_write_node_file', write)
    return state


def test_the_copy_names_the_checked_extents_by_their_full_path(node):
    path = v2p._descriptor_copy(object(), 'pve1', '/mnt/v2p-esxi-1/MyVM/MyVM.vmdk')

    text = pathlib.Path(path).read_text()
    assert 'RW 20971520 VMFS "/mnt/v2p-esxi-1/MyVM/MyVM-flat.vmdk"' in text
    assert 'ddb.' not in text and 'parent' not in text.lower().replace('parentcid=ffffffff', '')
    assert node['cats'] == 1


@pytest.mark.parametrize('where', ['/mnt/x/a"b/MyVM.vmdk', '/mnt/x/a\nb/MyVM.vmdk', 'MyVM.vmdk',
                                   '/mnt/' + 'x' * 520 + '/MyVM.vmdk'])
def test_a_folder_qemu_cannot_take_gets_no_copy(node, where):
    assert v2p._descriptor_copy(object(), 'pve1', where) is None


def test_a_refused_descriptor_gets_no_copy(node):
    node['served'] = _GOOD + 'RW +8 FLAT "/etc/pve/priv/authkey.key" 0\n'
    assert v2p._descriptor_copy(object(), 'pve1', '/mnt/x/MyVM/MyVM.vmdk') is None


@pytest.mark.skipif(not shutil.which('qemu-img'), reason='needs qemu-img')
def test_qemu_img_reads_the_copy_as_the_disk(node, tmp_path):
    folder = tmp_path / 'mnt' / 'My VM'
    folder.mkdir(parents=True)
    parts = [bytes([i]) * (512 * 8) for i in (1, 2)]
    (folder / 'MyVM-f001.vmdk').write_bytes(parts[0])
    (folder / 'MyVM-f002.vmdk').write_bytes(parts[1])
    node['served'] = _HEAD + 'RW 8 FLAT "MyVM-f001.vmdk" 0\nRW 8 FLAT "MyVM-f002.vmdk" 0\n'

    copy = v2p._descriptor_copy(object(), 'pve1', f'{folder}/MyVM.vmdk')
    out = tmp_path / 'disk.raw'
    subprocess.run(['qemu-img', 'convert', '-f', 'vmdk', '-O', 'raw', copy, str(out)], check=True,
                   capture_output=True, timeout=60)
    assert out.read_bytes() == b''.join(parts)


def test_both_fallbacks_hand_the_copy_on_and_remove_it():
    src = textwrap.dedent(inspect.getsource(v2p._do_sshfs_boot_migration))
    tree = ast.parse(src)
    calls = [ast.unparse(n.func) for n in ast.walk(tree) if isinstance(n, ast.Call)]
    assert calls.count('_descriptor_copy') == 2
    assert '_descriptor_extents_are_local' not in calls
    assigned = {(ast.unparse(t), ast.unparse(n.value)) for n in ast.walk(tree) if isinstance(n, ast.Assign)
                for t in n.targets}
    assert ('sshfs_src', 'desc_path') not in assigned and ('import_path', 'desc_path') not in assigned
    assert ('sshfs_src', 'desc_copy') in assigned and ('import_path', 'desc_copy') in assigned
    # qemu-img's script removes it once it is through, the importdisk call after it
    assert 'f"rm -f {shlex.quote(sshfs_src)}\\n"' in src
    assert 'f"rm -f {shlex.quote(desc_copy)}"' in src
