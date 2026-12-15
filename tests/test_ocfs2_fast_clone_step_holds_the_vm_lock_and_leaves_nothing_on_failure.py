"""The node step of a fast clone (ocfs2_steps 'clone') through a real bash on a made-up node.

Under Proxmox VE's config lock of the source, and only after the lock: the source config
still has the sha1 PegaProx read, the empty new VM still has its own, the VM is stopped.
Every image is a regular file without a backing file, of the format its name says, which
qemu-img is told instead of guessing it from what the guest wrote; the copy goes to a
temporary name and is linked into place. Each refusal names its code and leaves
nothing behind: a failure after the first image removes what this run made, and the
directory of the new VM when this run made it. What stood there before stays.

cp itself is a stand-in here (a plain copy, or a refusal), since the test filesystem has no
refcount tree; qm and qemu-img are stubs.

MK Dec 2026
"""
import json
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import DATA_UUID
from _ocfs2_scripts import STOREID, ScriptNode, tool_path

MP = f'/mnt/pve/{STOREID}'
SRC_CONF = 'boot: order=scsi0\nscsi0: ocfsdata:100/base-100-disk-0.qcow2,size=1G\ntemplate: 1\n'
NEW_CONF = 'name: copy\nmemory: 2048\n'
TAG = '0123456789abcdef'
PAIRS = [('base-100-disk-0.qcow2', 'vm-101-disk-0.qcow2'), ('base-100-disk-1.raw', 'vm-101-disk-1.raw')]


def sha1(text):
    import hashlib
    return hashlib.sha1(text.encode()).hexdigest()


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    for t in ('sha1sum',):
        os.symlink(tool_path(t), os.path.join(n.real, t))
    order = os.path.join(n.state, 'order')
    n.f(f'sys/kernel/debug/ocfs2/{DATA_UUID}/fs_state',
        f'    Device => Id: 252,7  Uuid: {DATA_UUID}  Gen: 0x1  Label: {STOREID}\n'
        '  Features => Compat: 0x3  Incompat: 0xF750  ROcompat: 0x1\n')
    n.f('etc/pve/local/qemu-server/100.conf', SRC_CONF)
    n.f('etc/pve/nodes/node1/qemu-server/101.conf', NEW_CONF)
    n.f(f'mnt/pve/{STOREID}/images/100/base-100-disk-0.qcow2', 'QFI\xfb qcow2 image of the template\n')
    n.f(f'mnt/pve/{STOREID}/images/100/base-100-disk-1.raw', 'raw efi vars\n')
    n.f('var/lock/qemu-server/.keep', '')
    # who comes first: the lock, then the checks under it
    n.rec('flock', f'echo flock >> "{order}"; [ ! -e "{n.state}/lock_held" ]\n')
    n.rec('qm', f'echo qm >> "{order}"; cat "{n.state}/qm_status" 2>/dev/null || echo "status: stopped"\n')
    stub_sha = f'echo sha1sum >> "{order}"; exec "{n.real}/sha1sum" "$@"\n'
    n.rec('sha1sum', stub_sha)
    # what the file holds: what its name says, or raw (fmt_raw), or a qcow2 header with a
    # backing file a guest wrote into its raw disk (guest_qcow2). Without -f qemu-img goes by
    # what it finds; with -f it reads that format or fails, and raw reads anything
    n.rec('qemu-img', f'''\
        fmt=
        while [ $# -gt 0 ]; do case $1 in -f) fmt=$2; shift ;; *) f=$1 ;; esac; shift; done
        case $f in *.qcow2) is=qcow2 ;; *) is=raw ;; esac
        [ -e "{n.state}/fmt_raw" ] && is=raw
        [ -e "{n.state}/guest_qcow2" ] && touch "{n.state}/backing" && is=qcow2
        if [ -n "$fmt" ] && [ "$fmt" != raw ] && [ "$fmt" != "$is" ]; then
          echo "qemu-img: Could not open '$f': Image is not in $fmt format" >&2; exit 1
        fi
        fmt=${{fmt:-$is}}
        if [ -e "{n.state}/backing" ] && [ "$fmt" = qcow2 ]; then
          printf '{{"filename": "%s", "format": "%s", "backing-filename": "base.qcow2"}}\\n' "$f" "$fmt"
        else
          printf '{{"filename": "%s", "format": "%s", "children": [{{"info": {{"format": "file"}}}}]}}\\n' "$f" "$fmt"
        fi
    ''')
    n.rec('cp', f'''\
        for a; do last2=$prev; prev=$a; done
        src=$last2; dst=$prev
        if [ -e "{n.state}/cp_unsupported" ]; then echo "cp: failed to clone '$dst' from '$src': Operation not supported"; exit 1; fi
        case $src in *disk-1*) [ -e "{n.state}/cp_fail_second" ] && {{ echo "cp: write error: No space left"; exit 1; }} ;; esac
        exec "{n.real}/cp" -- "$src" "$dst"
    ''')
    n.order = order
    return n


def img(n, vmid, name=''):
    return n.path(f'mnt/pve/{STOREID}/images/{vmid}/{name}'.rstrip('/'))


def call(**kw):
    args = dict(vmid=100, newid=101, storeid=STOREID, uuid=DATA_UUID, conf_sha1=sha1(SRC_CONF), new_node='node1',
                new_sha1=sha1(NEW_CONF), pairs=PAIRS, tag=TAG)
    args.update(kw)
    return T.clone_copy(**args)


def run(n, c):
    out = n.run_text(T.script('clone'), data=c.data, timeout=60)
    return T.parse(c, out.returncode, out.stdout, out.stderr)


def code(res):
    return str(res['error'] or '').split(' ', 1)[0]


def leftovers(n):
    d = img(n, 101)
    return sorted(os.listdir(d)) if os.path.isdir(d) else None


def test_the_images_are_copied_under_the_lock_and_linked_into_place(node):
    res = run(node, call())
    assert res['ok'], res
    assert [c['file'] for c in res['cloned']] == ['vm-101-disk-0.qcow2', 'vm-101-disk-1.raw']
    assert leftovers(node) == ['vm-101-disk-0.qcow2', 'vm-101-disk-1.raw']
    with open(img(node, 101, 'vm-101-disk-0.qcow2')) as fh:
        assert 'image of the template' in fh.read()
    assert res['cloned'][0]['inode'] == os.stat(img(node, 101, 'vm-101-disk-0.qcow2')).st_ino
    with open(node.order) as fh:
        seq = fh.read().split()
    # the lock first, both configs and the state read under it
    assert seq[:4] == ['flock', 'sha1sum', 'sha1sum', 'qm']
    assert node.called('qm') == ['status 100']
    assert '--reflink=always --preserve=mode --' in node.called('cp')[0]
    # each image read in the format its name says
    assert node.called('qemu-img') == [f'info -U -f {s.rsplit(".", 1)[1]} --output=json -- {img(node, 100, s)}'
                                       for s, _d in PAIRS]
    # the folder of the new VM as Proxmox VE's vdisk_alloc makes one
    assert os.stat(img(node, 101)).st_mode & 0o7777 == 0o740


@pytest.mark.parametrize('what,setup,expect', [
    ('the source config changed', lambda n: n.f('etc/pve/local/qemu-server/100.conf', SRC_CONF + 'lock: backup\n'),
     'config_changed'),
    ('the new VM changed', lambda n: n.f('etc/pve/nodes/node1/qemu-server/101.conf', NEW_CONF + 'scsi0: x\n'),
     'new_vm_changed'),
    ('the new VM is gone', lambda n: os.unlink(n.path('etc/pve/nodes/node1/qemu-server/101.conf')), 'new_vm_changed'),
    ('the VM runs', lambda n: n.f('../state/qm_status', 'status: running\n'), 'vm_not_stopped'),
    ('another task holds the lock', lambda n: n.flag('lock_held'), 'vm_busy'),
    ('the source is on another node', lambda n: os.unlink(n.path('etc/pve/local/qemu-server/100.conf')),
     'not_on_this_node'),
    ('no refcount', lambda n: n.f(f'sys/kernel/debug/ocfs2/{DATA_UUID}/fs_state',
                                  '  Features => Compat: 0x3  Incompat: 0xE750  ROcompat: 0x1\n'), 'no_refcount'),
    ('the features cannot be read', lambda n: os.unlink(n.path(f'sys/kernel/debug/ocfs2/{DATA_UUID}/fs_state')),
     'features_unknown'),
    ('a backing file', lambda n: n.flag('backing'), 'backing_file'),
    ('a qcow2 that is raw', lambda n: n.flag('fmt_raw'), 'image_unreadable'),
    ('no reflink here', lambda n: n.flag('cp_unsupported'), 'reflink_unsupported'),
    ('mounted read-only', lambda n: n.set_mounts([(MP, 'ocfs2', n.devnum('3600140500000000000000000000d0001'),
                                                   'ro,noatime')]), 'read_only'),
    ('not mounted', lambda n: n.set_mounts([]), 'not_mounted'),
])
def test_each_refusal_names_its_code_and_leaves_nothing(node, what, setup, expect):
    setup(node)
    res = run(node, call())
    assert res['status'] == 'refused' and code(res) == expect, (what, res)
    assert leftovers(node) is None, what


def test_a_raw_disk_holding_a_qcow2_header_is_read_as_raw(node):
    # the guest wrote a qcow2 header with a backing file into its raw disk; Proxmox VE opens
    # that disk as raw, and so does the step: guessing the format would open the backing file
    node.flag('guest_qcow2')
    res = run(node, call(pairs=[PAIRS[1]]))
    assert res['ok'], res
    assert node.called('qemu-img') == [f'info -U -f raw --output=json -- {img(node, 100, PAIRS[1][0])}']


def test_the_lock_is_taken_before_anything_is_read_under_it(node):
    node.flag('lock_held')
    res = run(node, call())
    assert code(res) == 'vm_busy'
    with open(node.order) as fh:
        assert fh.read().split() == ['flock']


def test_a_failure_after_the_first_image_takes_back_what_this_run_made(node):
    node.flag('cp_fail_second')
    res = run(node, call())
    assert res['status'] == 'failed' and 'No space left' in res['error']
    assert leftovers(node) is None


def test_what_stood_in_the_directory_before_stays(node):
    # Proxmox VE made the cloud-init drive of the new VM there already
    node.f(f'mnt/pve/{STOREID}/images/101/vm-101-cloudinit.qcow2', 'ci\n')
    node.f(f'mnt/pve/{STOREID}/images/101/vm-101-disk-1.raw', 'somebody else\n')
    res = run(node, call())
    assert code(res) == 'exists'
    assert leftovers(node) == ['vm-101-cloudinit.qcow2', 'vm-101-disk-1.raw']
    with open(img(node, 101, 'vm-101-disk-1.raw')) as fh:
        assert fh.read() == 'somebody else\n'


@pytest.mark.parametrize('files', ['base-100-disk-0.qcow2/vm-102-disk-0.qcow2', 'vm-200-disk-0.qcow2/vm-101-disk-0.qcow2',
                                   'base-100-disk-0.qcow2/vm-101-disk-0.raw',
                                   'base-100-disk-0.qcow2/vm-101-disk-0.qcow2,base-100-disk-1.qcow2/vm-101-disk-0.qcow2'])
def test_the_step_checks_the_names_itself(node, files):
    data = T._doc('clone', [('VMID', 100), ('NEWID', 101), ('STOREID', STOREID), ('UUID', DATA_UUID),
                            ('CONF_SHA1', sha1(SRC_CONF)), ('NEW_NODE', 'node1'), ('NEW_SHA1', sha1(NEW_CONF)),
                            ('FILES', files), ('TAG', TAG)])
    out = node.run_text(T.script('clone'), data=data, timeout=60)
    assert out.returncode == 3 and 'refused bad_name' in out.stdout, out.stdout
    assert leftovers(node) is None


def test_the_call_refuses_what_the_step_would(node):
    for kw in ({'newid': 100}, {'pairs': []}, {'pairs': [('vm-100-disk-0.qcow2', 'vm-102-disk-0.qcow2')]},
               {'pairs': [('../x', 'vm-101-disk-0.qcow2')]}, {'conf_sha1': 'x'}, {'tag': 'zz'},
               {'new_node': 'a b'}, {'pairs': PAIRS + [PAIRS[0]]}):
        with pytest.raises(T.StepError):
            call(**kw)
    assert json.loads(json.dumps(call().values))['files'] == ['vm-101-disk-0.qcow2', 'vm-101-disk-1.raw']
