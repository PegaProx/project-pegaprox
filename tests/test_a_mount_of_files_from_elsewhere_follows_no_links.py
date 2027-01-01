"""No symbolic link is followed below a mount of files another party controls on the node.

Both ESXi engines mount the source datastore on the target node with sshfs, and root opens
the disk files below it (dd, qemu-img, qemu-nbd, kvm). sshfs shows a link the way the ESXi
host lists it, and the node's kernel resolved it against the node's own files: a
web_1-flat.vmdk that was a link to /etc/pve/priv/authkey.key came out as the second disk of
the new VM. The VirtIO injection copies from an ISO the caller names into the guest's
Windows volume and the Windows preparation uploads from the same ISO, so a link on either
read or wrote a node file. Each of these mounts counts now only once it is remounted
nosymfollow, and a node that cannot do that gets no mount.

The runs are those of tests/test_v2p_esxi_password_never_on_a_command_line.py,
tests/test_xhm_esxi_mount_password_on_stdin.py, tests/test_v2p_virtio_rbd_1245.py and
tests/test_v2p_windows_volume_left_clean.py; the kernel tests run in a mount namespace of
their own. MK Jan 2027
"""
import os
import shlex
import shutil
import subprocess
import textwrap
from types import SimpleNamespace

import pytest

import pegaprox.core.v2p as v2p
import pegaprox.core.v2p_guestprep as gp
import pegaprox.core.xhm as xhm
import test_v2p_esxi_password_never_on_a_command_line as v2p_runs
import test_v2p_virtio_rbd_1245 as rbd_case
import test_xhm_esxi_mount_password_on_stdin as xhm_case
from pegaprox.utils.ssh import NOLINKS_SH, mount_without_links_cmd
from test_v2p_windows_volume_left_clean import node  # noqa: F401 - fixture by name


# --------------------------------------------------------------------------- what is sent

@pytest.mark.parametrize('mode,key,boot', [
    ('offline', None, None),
    ('sshfs_boot', None, None),
    ('sshfs_boot', '/tmp/v2p-key-fixed', 'gone'),     # the Live Mirror mounts a second time
], ids=['offline', 'live_mirror', 'live_mirror_remount'])
def test_every_datastore_mount_of_a_v2p_run_is_remounted_without_links(monkeypatch, mode, key, boot):
    r, rec, _ = v2p_runs._run(monkeypatch, mode, key, boot)
    mnt = f'/tmp/v2p-{r.task.id}'
    mounts = [c for c, _ in rec.sent if 'sshfs -o password_stdin' in c]
    assert mounts
    for cmd in mounts:
        assert f' {mnt} && {mount_without_links_cmd(mnt)}; _rc=$?' in cmd, cmd
    # nor does a run put a link of its own below the mount
    assert not [c for c, _ in rec.sent if c.startswith('ln ') and shlex.split(c)[-1].startswith(mnt + '/')]


def test_the_xhm_mount_is_remounted_without_links(monkeypatch):
    calls = _xhm_run(monkeypatch, xhm_case._RecordingNode(b'vm.vmdk\n'))
    mounts = [cmd for cmd, _ in calls if cmd.startswith('sshfs ')]
    assert len(mounts) == 1
    mount_dir = shlex.split(mounts[0].split(' && ')[0])[-1]
    assert mount_dir.startswith('/tmp/xhm-deadbeef-')
    assert mounts[0].endswith(f' && {mount_without_links_cmd(mount_dir)}'), mounts[0]


class _MountRefused(xhm_case._RecordingNode):
    """The node's sshfs command fails (or the remount behind it did), while ls of the mount
    point still shows files."""

    def exec_command(self, cmd, timeout=None, **kw):
        stdin, out, err = super().exec_command(cmd, timeout, **kw)
        if cmd.startswith('sshfs '):
            out.channel.recv_exit_status = lambda: 1
        return stdin, out, err


def _xhm_run(monkeypatch, node):
    monkeypatch.setitem(xhm.cluster_managers, 'esxi1', xhm_case._Mgr())
    monkeypatch.setitem(xhm.cluster_managers, 'pve1', xhm_case._Mgr())
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda mgr, n: '10.0.0.9')
    monkeypatch.setattr(xhm, '_next_pve_vmid', lambda mgr: 900, raising=False)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **kw: node)
    task = xhm.XHMigrationTask(
        mid='deadbeef', direction='esxi_to_pve', source_cluster='esxi1', source_node='esx-a',
        source_vmid=42, target_cluster='pve1', target_node='pve-a', target_storage='local')
    xhm._run_esxi_to_pve(task)
    return node.calls


def test_an_xhm_mount_that_failed_goes_to_scp_whatever_the_mount_point_shows(monkeypatch):
    calls = [c for c, _ in _xhm_run(monkeypatch, _MountRefused(b'vm.vmdk\n'))]
    mount_dir = shlex.split(next(c for c in calls if c.startswith('sshfs ')).split(' && ')[0])[-1]
    assert f'fusermount -u {mount_dir} ' in '\n'.join(calls) + ' ', calls
    assert any('sshpass -e scp ' in c for c in calls), calls
    # nothing is read from the mount point
    assert not [c for c in calls if c.startswith('qemu-img ') and mount_dir + '/' in c], calls


# --------------------------------------------------------------------------- on a real kernel

def _can_mount():
    if not shutil.which('unshare') or not shutil.which('findmnt'):
        return False
    probe = ('d=$(mktemp -d) && mount -t tmpfs t "$d" && mount -i -o remount,bind,nosymfollow "$d" '
             '&& findmnt -n -o VFS-OPTIONS -M "$d" | grep -qw nosymfollow')
    try:
        return subprocess.run(['unshare', '-rm', 'sh', '-c', probe], capture_output=True,
                              timeout=20).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


needs_mounts = pytest.mark.skipif(not _can_mount(), reason='needs user and mount namespaces and Linux 5.10')

# stands in for the node's sshfs: a mount filled by the far end, its links shown as links
FAKE_SSHFS = r'''#!/bin/sh
for mnt in "$@"; do :; done
mount -t tmpfs sshfs "$mnt" || exit 1
mkdir "$mnt/web"
echo 'first disk' > "$mnt/web/web-flat.vmdk"
ln -s "$NODE/authkey.key" "$mnt/web/web_1-flat.vmdk"
ln -s "$NODE" "$mnt/dir"
'''
# a mount(8) older than the option: it passes the word on and reports success
OLD_MOUNT = '#!/bin/sh\ncase "$*" in *remount*) exit 0 ;; esac\nexec %s "$@"\n'


def _namespace(tmp_path, script, tools=None):
    """bash -c `script` in a user and mount namespace of its own, with `tools` ahead on PATH,
    NODE a folder of node files (authkey.key, authorized_keys)."""
    bin_dir, node_dir = tmp_path / 'bin', tmp_path / 'node'
    bin_dir.mkdir()
    node_dir.mkdir()
    (node_dir / 'authkey.key').write_text('the node secret\n')
    (node_dir / 'authorized_keys').write_text('ssh-ed25519 the-cluster-key\n')
    for name, body in (tools or {}).items():
        (bin_dir / name).write_text(body)
        (bin_dir / name).chmod(0o755)
    env = dict(os.environ, LC_ALL='C', NODE=str(node_dir), T=str(tmp_path),
               PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    p = subprocess.run(['unshare', '-rm', 'bash', '-c', script], capture_output=True, text=True,
                       timeout=60, env=env)
    return p.stdout, p.stderr, node_dir


def _mount_then(tmp_path, then, tools=None):
    mnt = tmp_path / 'mnt'
    cmd = v2p._sshfs_mount_cmd(str(mnt), 'cache=yes', 'root@esx1.lab:/vmfs/volumes/ds1').replace(
        'mktemp /tmp/', f'mktemp {tmp_path}/')
    tools = dict({'sshfs': FAKE_SSHFS,
                  'fusermount': '#!/bin/sh\nfor m in "$@"; do :; done\numount -l "$m"\n'}, **(tools or {}))
    return _namespace(tmp_path, f"( {cmd} ) </dev/null; echo MOUNT_RC=$?; {then.format(mnt=mnt)}", tools)


@needs_mounts
def test_a_link_on_the_mounted_datastore_is_not_followed(tmp_path):
    out, err, _ = _mount_then(
        tmp_path,
        "cat {mnt}/web/web-flat.vmdk; "
        "dd if={mnt}/web/web_1-flat.vmdk 2>/dev/null; echo LINK_RC=$?; "
        "cat {mnt}/dir/authkey.key 2>/dev/null; echo DIR_RC=$?; "
        # the link the importdisk fallback makes beside the mount still reads the disk
        "ln -sfT {mnt}/web/web-flat.vmdk {mnt}-disk0.raw && cat {mnt}-disk0.raw")
    assert 'the node secret' not in out, out
    assert out.split() == ['MOUNT_RC=0', 'first', 'disk', 'LINK_RC=1', 'DIR_RC=1', 'first', 'disk'], (out, err)


@needs_mounts
def test_a_node_that_cannot_switch_links_off_is_left_without_the_mount(tmp_path):
    out, err, _ = _mount_then(tmp_path, "mountpoint -q {mnt} && echo STILL_MOUNTED; cat {mnt}/web/web-flat.vmdk",
                              tools={'mount': OLD_MOUNT % shutil.which('mount')})
    assert out.split()[0] == 'MOUNT_RC=1' and 'STILL_MOUNTED' not in out and 'first' not in out, (out, err)
    assert 'without following symbolic links' in v2p._mount_said(err, ''), err
    assert not list(tmp_path.glob('v2p-sshfs-*'))


@needs_mounts
def test_the_injection_copies_neither_out_of_nor_through_a_link(tmp_path):
    # the ISO the caller named and the guest's volume, as the script has them once mounted
    out, err, node_dir = _namespace(tmp_path, NOLINKS_SH + textwrap.dedent('''
        ISO_MNT="$T/iso"; WIN_MNT="$T/win"; mkdir -p "$ISO_MNT" "$WIN_MNT"
        mount -t tmpfs iso "$ISO_MNT"; S="$ISO_MNT/viostor/w11/amd64"; mkdir -p "$S"
        echo driver > "$S/viostor.sys"; ln -s "$NODE/authkey.key" "$S/stolen.sys"
        mount -t tmpfs win "$WIN_MNT"; D="$WIN_MNT/Windows/System32/drivers"; mkdir -p "$D"
        ln -s "$NODE/authorized_keys" "$D/viostor.sys"
        nolinks "$ISO_MNT" ro || exit 90
        nolinks "$WIN_MNT" rw || exit 91
        cp -f "$S"/*.sys "$D/"; echo CP_RC=$?
        cat "$D/stolen.sys" 2>/dev/null
        echo; touch "$ISO_MNT/x" 2>/dev/null && echo ISO_WRITABLE
        '''))
    assert 'CP_RC=' in out, (out, err)
    assert 'the node secret' not in out
    assert (node_dir / 'authorized_keys').read_text() == 'ssh-ed25519 the-cluster-key\n'
    assert 'ISO_WRITABLE' not in out


# --------------------------------------------------------------------------- the node scripts

def _inject(tmp_path, monkeypatch, findmnt_says):
    """_inject_virtio_drivers against the node of test_v2p_virtio_rbd_1245, whose mount table
    gives the ISO mount the options `findmnt_says`."""
    n = rbd_case._Node(tmp_path, rbd_case.MANAGED, images=['vm-rbd//vm-100-disk-0'])
    n._fake('findmnt', f'#!/bin/sh\necho {findmnt_says}\n')
    monkeypatch.setattr(v2p, '_pve_node_exec', n)
    monkeypatch.setattr(v2p, 'broadcast_sse', lambda kind, data: None)
    priv = tmp_path / 'priv-ceph'
    priv.mkdir()
    monkeypatch.setattr(v2p, '_CEPH_PRIV_DIR', str(priv))
    iso = tmp_path / 'virtio-win.iso'
    iso.write_bytes(b'')
    task = v2p.V2PMigrationTask('m1245', 'vw1', 'vm-7', 'pve-cl', 'pve1', 'vm-rbd',
                                config={'install_virtio_drivers': True, 'virtio_iso_path': str(iso)})
    task.proxmox_vmid = 100
    task.record_disk_volume(0, 'vm-rbd:vm-100-disk-0')
    mgr = SimpleNamespace(host='pve1', api_port=8006, _api_get=lambda *a, **k: SimpleNamespace(status_code=500))
    ok = v2p._inject_virtio_drivers(mgr, task)
    return ok, n, task


def test_an_iso_mount_that_would_follow_links_stops_the_injection_before_the_disk(tmp_path, monkeypatch):
    ok, n, task = _inject(tmp_path, monkeypatch, 'ro,relatime')
    assert ok is False
    remounts = [c for c in n.cmds('mount') if 'remount' in c]
    assert remounts and 'remount,bind,nosuid,nodev,nosymfollow,ro' in remounts[0] and '/iso' in remounts[0]
    # nothing of the guest's disk was touched
    assert n.rbd('map') == [] and n.cmds('losetup') == []
    assert any('NOSYMFOLLOW_FAILED' in w for w in task.warnings), task.warnings


@rbd_case.needs_dev
def test_an_iso_mount_without_links_goes_on_to_the_disk(tmp_path, monkeypatch):
    _ok, n, _task = _inject(tmp_path, monkeypatch, 'ro,nosuid,nodev,relatime,nosymfollow')
    assert len(n.rbd('map')) == 1


def test_a_guest_volume_that_would_follow_links_is_left_before_anything_is_written(node):  # noqa: F811
    for kw in ({}, {'MOUNT_RC1': 14}):       # as it was, and after ntfsfix
        rc, out, calls = node(FINDMNT_OPTS='rw,relatime', **kw)
        assert rc == 6 and 'NOSYMFOLLOW_FAILED' in out and 'REACHED_WINDOWS_DIR' not in out, out
        assert not [c for c in calls if c.startswith('touch')], calls


def test_the_guest_volume_is_remounted_before_the_write_test(node):  # noqa: F811
    rc, out, calls = node()
    assert rc == 0 and 'REACHED_WINDOWS_DIR' in out
    seq = [c.split()[0] for c in calls]
    assert seq.index('remount') < seq.index('touch'), calls
    assert 'remount,bind,nosuid,nodev,nosymfollow,rw' in calls[seq.index('remount')]


def _guestprep_list(tmp_path, findmnt_says):
    tmp_path = tmp_path / findmnt_says
    bin_dir = tmp_path / 'bin'
    bin_dir.mkdir(parents=True)
    for name, body in (('mount', 'echo "mount $*" >> "$LOG"'), ('umount', ':'),
                       ('findmnt', f'echo {findmnt_says}')):
        (bin_dir / name).write_text(f'#!/bin/sh\n{body}\n')
        (bin_dir / name).chmod(0o755)
    script = tmp_path / 'gp.sh'
    script.write_text(gp._node_script('/var/lib/vz/template/iso/virtio-win.iso').replace('/run/', f'{tmp_path}/'))
    log = tmp_path / 'mounts.log'
    p = subprocess.run(['bash', str(script), 'list', 'w11/amd64'], capture_output=True, text=True, timeout=30,
                       env=dict(os.environ, PATH=f"{bin_dir}:{os.environ['PATH']}", LOG=str(log)))
    return p.returncode, p.stdout, log.read_text() if log.exists() else ''


def test_the_windows_preparation_lists_nothing_from_an_iso_that_would_follow_links(tmp_path):
    rc, out, mounts = _guestprep_list(tmp_path, 'ro,relatime')
    assert rc == 3 and 'NOSYMFOLLOW_FAILED' in out and 'V2P_GP_LIST_END' not in out, out
    assert 'remount,bind,nosuid,nodev,nosymfollow,ro' in mounts
    rc, out, _ = _guestprep_list(tmp_path, 'ro,nosuid,nodev,relatime,nosymfollow')
    assert rc == 0 and 'V2P_GP_LIST_END' in out, out
