"""The node step that makes a new qcow2 image with subclusters (ocfs2_steps 'subdisk') through a
real bash on a made-up node.

Only where the datastore's LUN is what is mounted at its place, read-write, and qemu-img is
there. The image goes to a temporary name with 128 KiB clusters, subclusters and the
preallocation asked for, is read back (cluster size, subclusters, the size asked for) and is
linked into place, which never replaces a file of that name, with the modes Proxmox VE gives
its own images and folders (0640, 0740). Each refusal names its code and
leaves nothing behind: no temporary file, no image, and no directory of the VM that this run
made. qemu-img is a stub that writes the size into the file and reads it back as qemu-img info
prints it.

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import DATA
from _ocfs2_scripts import STOREID, ScriptNode

MP = f'mnt/pve/{STOREID}'
GIB = 1024 ** 3


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.f(f'{MP}/images/101/vm-101-disk-0.qcow2', 'an image there before\n')
    st = n.state
    n.rec('qemu-img', f'''\
        verb=$1; shift
        for a; do last2=$prev; prev=$a; done
        if [ "$verb" = create ]; then
          [ -e "{st}/create_fail" ] && {{ echo "qemu-img: Could not create: No space left on device"; exit 1; }}
          printf '%s\\n' "$prev" > "$last2"
          exit 0
        fi
        f=$prev
        [ -e "{st}/info_fail" ] && exit 1
        size=$(cat "$f")
        cs=131072; l2=true
        [ -e "{st}/clusters_64k" ] && cs=65536
        [ -e "{st}/no_l2" ] && l2=false
        [ -e "{st}/size_off" ] && size=$((size + 512))
        printf 'image: %s\\nfile format: qcow2\\nvirtual size: 8 GiB (%s bytes)\\ndisk size: 196 KiB\\n' "$f" "$size"
        printf 'cluster_size: %s\\nFormat specific information:\\n    compat: 1.1\\n    extended l2: %s\\n' "$cs" "$l2"
        printf "Child node '/file':\\n    filename: %s\\n    protocol type: file\\n    virtual size: 1 (1 bytes)\\n" "$f"
    ''')
    return n


def call(**kw):
    args = dict(storeid=STOREID, wwid=DATA, vmid=101, file='vm-101-disk-1.qcow2', size_bytes=8 * GIB,
                preallocation='off', tag='0123456789abcdef')
    args.update(kw)
    return T.subdisk(**args)


def run(n, c):
    out = n.run_text(T.script('subdisk'), data=c.data, timeout=60)
    return T.parse(c, out.returncode, out.stdout, out.stderr)


def code(res):
    return str(res['error'] or '').split(' ', 1)[0]


def files(n, vmid=101):
    d = n.path(f'{MP}/images/{vmid}')
    return sorted(os.listdir(d)) if os.path.isdir(d) else None


def test_the_image_is_made_with_subclusters_read_back_and_linked_into_place(node):
    res = run(node, call())
    assert res['ok'], res
    assert res['made']['file'] == 'vm-101-disk-1.qcow2' and res['made']['size'] == 8 * GIB
    assert files(node) == ['vm-101-disk-0.qcow2', 'vm-101-disk-1.qcow2']
    assert res['made']['inode'] == os.stat(node.path(f'{MP}/images/101/vm-101-disk-1.qcow2')).st_ino
    create, info = node.called('qemu-img')
    assert create.startswith('create -q -f qcow2 -o cluster_size=131072,extended_l2=on,preallocation=off ')
    assert create.endswith(f'/.pp-subdisk-0123456789abcdef-vm-101-disk-1.qcow2 {8 * GIB}')
    assert info.startswith('info -U -- ')
    # the image there before is as it was
    assert node.read(f'{MP}/images/101/vm-101-disk-0.qcow2') == 'an image there before\n'


def test_the_image_and_a_folder_it_makes_get_the_modes_proxmox_gives_its_own(node):
    # vdisk_alloc runs under umask | 0037: images 0640, a new images/<vmid> 0740. The lab
    # found a subcluster disk at 0644 next to Proxmox VE's own at 0640
    old = os.umask(0o022)
    try:
        assert run(node, call())['ok']
        assert run(node, call(vmid=102, file='vm-102-disk-0.qcow2'))['ok']
    finally:
        os.umask(old)
    mode = lambda rel: os.stat(node.path(f'{MP}/images/{rel}')).st_mode & 0o7777
    assert mode('101/vm-101-disk-1.qcow2') == 0o640 and mode('102/vm-102-disk-0.qcow2') == 0o640
    assert mode('102') == 0o740
    assert 'umask 0037; qemu-img create' in T.script('subdisk')


@pytest.mark.parametrize('mode', ['metadata', 'falloc', 'full'])
def test_the_preallocation_asked_for_is_what_qemu_img_gets(node, mode):
    assert run(node, call(preallocation=mode))['ok']
    assert f'preallocation={mode} ' in node.called('qemu-img')[0]


def test_an_image_of_that_name_is_never_replaced(node):
    node.f(f'{MP}/images/101/vm-101-disk-1.qcow2', 'somebody else made it\n')
    res = run(node, call())
    assert res['ok'] is False and code(res) == 'exists'
    assert node.read(f'{MP}/images/101/vm-101-disk-1.qcow2') == 'somebody else made it\n'
    assert node.called('qemu-img') == []


def test_a_name_made_while_the_image_was_written_stays_and_ours_goes(node):
    # qemu-img writes, and meanwhile another writer takes the name
    node.rec('qemu-img', f'''\
        verb=$1; shift
        for a; do last2=$prev; prev=$a; done
        if [ "$verb" = create ]; then
          printf '%s\\n' "$prev" > "$last2"
          echo theirs > "{node.path(MP)}/images/101/vm-101-disk-1.qcow2"
          exit 0
        fi
        printf 'virtual size: 8 GiB (%s bytes)\\ncluster_size: 131072\\n    extended l2: true\\n' "$(cat "$prev")"
    ''')
    res = run(node, call())
    assert res['ok'] is False and code(res) == 'exists'
    assert node.read(f'{MP}/images/101/vm-101-disk-1.qcow2') == 'theirs\n'
    assert files(node) == ['vm-101-disk-0.qcow2', 'vm-101-disk-1.qcow2']


@pytest.mark.parametrize('what,setup,expect', [
    ('nothing mounted', lambda n: n.set_mounts([('/etc/pve', 'fuse')]), 'not_mounted'),
    ('another filesystem mounted there', lambda n: n.set_mounts([(f'/{MP}', 'ocfs2', '252:99')]), 'not_ours'),
    ('mounted read-only', lambda n: n.set_mounts([(f'/{MP}', 'ocfs2', n.devnum(DATA), 'ro,noatime')]), 'read_only'),
])
def test_a_datastore_not_mounted_here_as_itself_read_write_is_refused(node, what, setup, expect):
    setup(node)
    res = run(node, call())
    assert res['ok'] is False and code(res) == expect, (what, res)
    assert node.called('qemu-img') == [] and files(node) == ['vm-101-disk-0.qcow2']


@pytest.mark.parametrize('flag,expect', [('create_fail', 'qemu-img'), ('info_fail', 'qemu-img'),
                                         ('clusters_64k', 'layout_differs'), ('no_l2', 'layout_differs'),
                                         ('size_off', 'layout_differs')])
def test_an_image_that_did_not_come_out_as_asked_leaves_nothing(node, flag, expect):
    node.flag(flag)
    res = run(node, call(vmid=102, file='vm-102-disk-0.qcow2'))
    assert res['ok'] is False and res['status'] == 'failed' and code(res) == expect, res
    # the directory of the VM was made by this run: it goes with the image
    assert files(node, 102) is None
    res = run(node, call())
    assert res['ok'] is False and files(node) == ['vm-101-disk-0.qcow2']


def test_a_document_for_another_vm_or_with_a_bad_value_runs_nothing(node):
    bad = T._call('subdisk', [('STOREID', STOREID), ('WWID', DATA), ('VMID', 101), ('FILE', 'vm-102-disk-0.qcow2'),
                              ('SIZE', 8 * GIB), ('PREALLOC', 'off'), ('WAIT', 60), ('TAG', '0123456789abcdef')],
                  60, {'file': 'vm-102-disk-0.qcow2', 'size': 8 * GIB})
    res = run(node, bad)
    assert res['ok'] is False and code(res) == 'bad_name'
    for key, value in (('FILE', '../../etc/passwd'), ('PREALLOC', 'full;reboot'), ('SIZE', '0'), ('WAIT', '99999')):
        pairs = [('STOREID', STOREID), ('WWID', DATA), ('VMID', 101), ('FILE', 'vm-101-disk-1.qcow2'),
                 ('SIZE', 8 * GIB), ('PREALLOC', 'off'), ('WAIT', 60), ('TAG', '0123456789abcdef')]
        pairs = [(k, value if k == key else v) for k, v in pairs]
        res = run(node, T._call('subdisk', pairs, 60, {'file': 'vm-101-disk-1.qcow2', 'size': 8 * GIB}))
        assert res['ok'] is False and res['status'] == 'refused', key
    assert node.called('qemu-img') == []


@pytest.mark.parametrize('kw', [dict(vmid=0), dict(vmid='101'), dict(file='vm-102-disk-1.qcow2'),
                                dict(file='vm-101-disk-1.raw'), dict(size_bytes=8 * GIB + 1), dict(size_bytes=0),
                                dict(preallocation='thick'), dict(preallocation='full', size_bytes=65 * GIB),
                                dict(tag='x'), dict(storeid='a b')])
def test_a_call_the_step_would_refuse_is_never_made(kw):
    with pytest.raises(T.StepError):
        call(**kw)


def test_the_answer_is_read_strictly():
    c = call()
    ok = '~~pp-ocfs2-step subdisk 1\nmade vm-101-disk-1.qcow2 8589934592 77\n~~end pp-ocfs2-step subdisk ok\n'
    assert T.parse(c, 0, ok)['ok']
    for bad in (ok.replace('disk-1', 'disk-2'), ok.replace('8589934592', '1024'),
                ok.replace('made vm-101-disk-1.qcow2 8589934592 77\n', ''),
                ok.replace('77\n', '77\nmade vm-101-disk-1.qcow2 8589934592 77\n')):
        res = T.parse(c, 0, bad)
        assert res['ok'] is False and res['error'], bad
    refused = '~~pp-ocfs2-step subdisk 1\nrefused exists vm-101-disk-1.qcow2 is there already\n' \
              '~~end pp-ocfs2-step subdisk refused\n'
    assert T.parse(c, 3, refused)['error'].startswith('exists ')
