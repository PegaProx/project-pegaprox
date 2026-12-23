"""ocfs2-jfence (packaging/ocfs2/ocfs2-jfence) through a real bash, on node1 of the made-up
domain, with a dmesg that plays kernel lines and a plain file for /proc/sysrq-trigger.

The lab: a node lost the paths of a datastore without a heartbeat region while it wrote
metadata there. JBD2 aborted its journal in the commit thread ("Aborting journal on device
dm-9-553."), the mount stayed rw, the node kept every cluster lock it held there and did not
fence, as its heartbeat ran on other LUNs; the others stood still for 1001 s until it was
rebooted.

  * an abort on an ocfs2 mount with heartbeat=global (or local) fences the node as o2cb would:
    SysRq b, or c where fence_method is panic, after a line in the journal and one in the
    kernel log and the marker in /var/lib/pegaprox-ocfs2, in that order
  * ext4, a local OCFS2 mount (heartbeat=none) and a device that is not mounted any more are
    left alone, so is an abort of the ring buffer that a mount or unmount of its device follows
  * an abort before the start counts while its device is mounted so; one after it is acted on
    while the kernel log is still followed
  * FENCE=0 in /etc/pegaprox/ocfs2/jfence switches it off, once logged per abort; a missing
    or unreadable file leaves it on
  * "check" says what it would do and touches nothing
  * the unit can write the trigger, the kernel log and the marker

MK Dec 2026
"""
import os
import re
import stat
import subprocess
import time

import pytest

from _ocfs2_node import CLUSTER, DATA, dirs, dm_of
from _ocfs2_scripts import PKG, ScriptNode

BOOT = '5d6f0a1e-2b3c-4d5e-8f90-a1b2c3d4e5f6'
MARKER = 'var/lib/pegaprox-ocfs2/ocfs2-jfence.marker'
SYSRQ = 'proc/sysrq-trigger'
OPTS = ('_netdev,heartbeat=global,nointr,data=ordered,errors=remount-ro,atime_quantum=60,localalloc=4096,'
        'cluster_stack=o2cb,coherency=full,user_xattr,acl')


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    dm = dm_of(1, DATA)
    n.dm, n.mm = dm, n.devnum(DATA)
    n.f(f'sys/class/block/{dm}/dev', n.mm + '\n')
    n.f(f'sys/class/block/{dm}/dm/uuid', f'mpath-{DATA}\n')
    n.f('sys/class/block/sda3/dev', '8:3\n')
    n.f('proc/sys/kernel/random/boot_id', BOOT + '\n')
    n.f(SYSRQ, '')
    n.f('dev/kmsg', '')
    dirs(n.path('var/lib/pegaprox-ocfs2'))
    _mountinfo(n)
    _play(n, [])
    return n


def _mountinfo(node, ocfs2_opts=OPTS, ocfs2=True):
    rows = ['22 1 0:22 / /sys rw,nosuid,nodev,noexec,relatime shared:7 - sysfs sysfs rw',
            '25 1 8:3 / / rw,relatime shared:1 - ext4 /dev/mapper/pve-root rw,errors=remount-ro']
    if ocfs2:
        rows.append(f'90 25 {node.mm} / /mnt/pve/ocfsdata rw,noatime shared:40 - ocfs2 /dev/mapper/{DATA} '
                    f'rw,{ocfs2_opts}')
    node.f('proc/self/mountinfo', '\n'.join(rows) + '\n')


def _play(node, lines, later=(), wait=1):
    """dmesg prints `lines`, and with -w `later` after `wait` s; then it ends. Each call is noted."""
    with open(os.path.join(node.state, 'kmsg'), 'w') as fh:
        fh.write(''.join(ln + '\n' for ln in lines))
    with open(os.path.join(node.state, 'kmsg-later'), 'w') as fh:
        fh.write(''.join(ln + '\n' for ln in later))
    st = node.state
    node.rec('dmesg', f'''\
        cat "{st}/kmsg"
        case " $* " in *" -w "*) ;; *) exit 0 ;; esac
        [ -s "{st}/kmsg-later" ] || exit 0
        sleep {wait}
        cat "{st}/kmsg-later"
        # the stream stays open: what happens now happens while the log is still followed
        sleep 2
        if [ -s "{node.path(SYSRQ)}" ]; then echo yes > "{st}/fenced-while-following"; fi
    ''')


def _abort(dev, ino=553, t='5000.123460'):
    return [f'[{t[:-1]}6] JBD2: I/O error when updating journal superblock for {dev}-{ino}.',
            f'[{t}] Aborting journal on device {dev}-{ino}.',
            '[ 5001.130000] (ocfs2cmt-D00000,4510,2):ocfs2_commit_cache:332 ERROR: status = -5']


def _mounted(node):
    major, minor = node.mm.split(':')
    return f'[  100.000000] ocfs2: Mounting device ({major},{minor}) on (node 1, slot 0) with ordered data mode.'


def _run(node, *args, timeout=60):
    return subprocess.run([os.path.join(node.real, 'bash'), os.path.join(PKG, 'ocfs2-jfence'), *args],
                          capture_output=True, text=True, env=node.env(), timeout=timeout)


def _marker(node):
    with open(node.path(MARKER)) as fh:
        return dict(ln.split('=', 1) for ln in fh.read().splitlines())


def _fenced(node):
    return node.read(SYSRQ)


def test_an_abort_of_an_ocfs2_cluster_mount_logs_marks_and_resets_the_node_in_that_order(node):
    _play(node, [_mounted(node)] + _abort(node.dm))
    os.unlink(node.path(SYSRQ))
    os.mkfifo(node.path(SYSRQ))
    # the kernel, a process of its own (the tests run under gevent): what it finds once the key arrives
    seen = os.path.join(node.state, 'seen')
    kernel = subprocess.Popen(['sh', '-c', f'cat "$1" > "$2.key"; [ -e "$3" ] && echo yes > "$2.marker"; '
                                            f'cp "$4" "$2.kmsg"', 'kernel', node.path(SYSRQ), seen, node.path(MARKER),
                               node.path('dev/kmsg')])
    started = int(time.time())
    try:
        out = _run(node)
        kernel.wait(10)
    finally:
        if kernel.poll() is None:
            kernel.kill()
    assert out.returncode == 0, out.stderr
    assert node.called('dmesg') == ['-w -k']

    def got(what):
        with open(f'{seen}.{what}') as fh:
            return fh.read()
    assert got('key') == 'b\n' and got('marker') == 'yes\n'
    assert got('kmsg') == (f'<2>pegaprox-ocfs2-jfence: the journal of {node.dm} (inode 553) on /mnt/pve/ocfsdata '
                           'aborted; fencing this node by reset\n')
    log = out.stdout.splitlines()
    assert log[0] == (f'pegaprox-ocfs2-jfence: the journal of {node.dm} (inode 553) aborted at 5000.123460 s after '
                      'the boot; this node keeps its cluster locks on /mnt/pve/ocfsdata, where it cannot checkpoint: '
                      'fencing it by reset as o2cb would')
    m = _marker(node)
    assert int(m.pop('AT')) >= started
    assert m == {'FORMAT': '1', 'BOOT': BOOT, 'DEVICE': node.dm, 'JOURNAL': '553', 'MOUNTPOINT': '/mnt/pve/ocfsdata',
                 'STOREID': 'ocfsdata', 'WWID': DATA, 'METHOD': 'reset'}
    assert stat.S_IMODE(os.stat(node.path(MARKER)).st_mode) == 0o644
    # whole or not at all: no temporary file stays behind
    assert sorted(os.listdir(node.path('var/lib/pegaprox-ocfs2'))) == ['ocfs2-jfence.marker']


def test_fence_method_panic_crashes_the_node_as_o2cb_would(node):
    node.f(f'sys/kernel/config/cluster/{CLUSTER}/fence_method', 'panic\n')
    _play(node, _abort(node.dm))
    out = _run(node)
    assert _fenced(node) == 'c\n', out.stdout
    assert _marker(node)['METHOD'] == 'panic'
    assert 'fencing it by panic as o2cb would' in out.stdout


def test_heartbeat_local_is_a_cluster_mount_too(node):
    _mountinfo(node, OPTS.replace('heartbeat=global', 'heartbeat=local'))
    _play(node, _abort(node.dm))
    _run(node)
    assert _fenced(node) == 'b\n'


@pytest.mark.parametrize('lines, setup, words', [
    # ext4 prints the same JBD2 line
    (['[ 812.5] Aborting journal on device sda3-8.'], None, 'that is ext4 on /, no OCFS2: nothing to do'),
    # a local mount (mkfs -M local) shows heartbeat=none and holds no cluster lock
    (None, lambda n: _mountinfo(n, OPTS.replace('_netdev,heartbeat=global', 'heartbeat=none')),
     'is a local OCFS2 mount, which holds no cluster lock: nothing to do'),
    # unmounted since
    (None, lambda n: _mountinfo(n, ocfs2=False), 'is not mounted any more, nothing to do'),
    # a device that is gone
    (['[ 812.5] Aborting journal on device dm-77-553.'], None, 'dm-77 is gone, nothing to do'),
])
def test_what_holds_no_cluster_lock_is_left_alone(node, lines, setup, words):
    if setup:
        setup(node)
    _play(node, lines or _abort(node.dm))
    out = _run(node)
    assert out.returncode == 0, out.stderr
    assert _fenced(node) == '' and not os.path.exists(node.path(MARKER)), out.stdout
    assert node.read('dev/kmsg') == ''
    assert [ln for ln in out.stdout.splitlines() if words in ln], out.stdout


@pytest.mark.parametrize('after', ['Unmounting device ({}) on (node 1)',
                                   'Mounting device ({}) on (node 1, slot 2) with ordered data mode.'])
def test_an_abort_of_this_boot_a_mount_or_unmount_of_its_device_followed_is_over(node, after):
    # the journal that aborted went with that mount; the device is mounted anew now
    _play(node, [_mounted(node)] + _abort(node.dm, t='300.000001')
          + [f"[  400.000000] ocfs2: {after.format(node.mm.replace(':', ','))}"])
    out = _run(node)
    assert out.returncode == 0, out.stderr
    assert _fenced(node) == '' and out.stdout.splitlines()[:-1] == [], out.stdout


def test_a_mount_of_another_device_does_not_take_the_abort_back(node):
    _play(node, _abort(node.dm) + ['[ 5002.0] ocfs2: Unmounting device (252,99) on (node 1)'])
    _run(node)
    assert _fenced(node) == 'b\n'


def test_an_abort_after_the_start_is_fenced_while_the_log_is_still_followed(node):
    _play(node, [_mounted(node)], later=_abort(node.dm))
    out = _run(node)
    assert out.returncode == 0, out.stderr
    assert _fenced(node) == 'b\n'
    with open(os.path.join(node.state, 'fenced-while-following')) as fh:
        assert fh.read() == 'yes\n'


@pytest.mark.parametrize('text', [None, 'FORMAT=1\nFENCE=1\n', 'FORMAT=1\nFENCE=no\n', 'FENCE=0\n',
                                  'FORMAT=2\nFENCE=0\n', 'FORMAT=1\nFENCE=0\nSOMETHING=1\n',
                                  'FORMAT=1\nFENCE=0\nFENCE=0\n', 'FORMAT=1\nFENCE=0\r\n'])
def test_without_a_switch_file_saying_off_the_fence_stays_on(node, text):
    if text is not None:
        node.f('etc/pegaprox/ocfs2/jfence', text)
    _play(node, _abort(node.dm))
    out = _run(node)
    assert _fenced(node) == 'b\n', out.stdout
    if text not in (None, 'FORMAT=1\nFENCE=1\n'):
        assert 'is not as PegaProx writes it; the fence stays on' in out.stdout


def test_a_switch_file_that_is_a_link_leaves_it_on(node):
    node.f('elsewhere', '# Managed by PegaProx\nFORMAT=1\nFENCE=0\n')
    os.symlink(node.path('elsewhere'), node.path('etc/pegaprox/ocfs2/jfence'))
    _play(node, _abort(node.dm))
    out = _run(node)
    assert _fenced(node) == 'b\n' and 'cannot be read; the fence stays on' in out.stdout


def test_switched_off_it_says_so_once_per_abort_and_leaves_the_node_to_the_admin(node):
    from pegaprox.core import ocfs2_files as F
    node.f('etc/pegaprox/ocfs2/jfence', F.jfence_conf(False))
    # the same line twice is one abort
    _play(node, [_mounted(node)] + _abort(node.dm) + _abort(node.dm))
    out = _run(node)
    assert out.returncode == 0, out.stderr
    assert _fenced(node) == '' and not os.path.exists(node.path(MARKER)) and node.read('dev/kmsg') == ''
    assert out.stdout.splitlines()[:-1] == [
        f'pegaprox-ocfs2-jfence: the journal of {node.dm} (inode 553) aborted at 5000.123460 s after the boot; this '
        'node keeps its cluster locks on /mnt/pve/ocfsdata, and the other nodes wait on them until it reboots. The '
        'fence is off (FENCE=0 in /etc/pegaprox/ocfs2/jfence): reboot this node']


@pytest.mark.parametrize('text', ['FORMAT=1\nFENCE=0\n', 'FORMAT=1\nFENCE=0', '# x\n\nFENCE=0\nFORMAT=1\n',
                                  'FORMAT=1\nFENCE=1\n', 'FORMAT=1\nFENCE=0\r\n', 'FORMAT=1\nFENCE=0\n\n' * 11,
                                  'FORMAT=1\nFENCE=0\nFENCE=0\n', ' FORMAT=1\nFENCE=0\n', 'FORMAT=1\nFENCE=0\nX\n'])
def test_the_probe_reads_the_switch_file_as_the_fence_does(node, text):
    from pegaprox.core import ocfs2_probe as P
    node.f('etc/pegaprox/ocfs2/jfence', text)
    _play(node, _abort(node.dm))
    on = 'the fence would reset it now' in _run(node, 'check').stdout
    # the lines as the probe hands them over: split at newlines, anything unprintable a ?
    lines = text.split('\n')[:-1] if text.endswith('\n') else text.split('\n')
    assert P.jfence_switch([re.sub(r'[^\x20-\x7e]', '?', ln) for ln in lines][:P.JFENCE_LINES + 1]) is on


def test_a_root_filesystem_that_does_not_flush_does_not_hold_the_fence_up(node):
    node.rec('sync', 'exec sleep 30\n')
    _play(node, _abort(node.dm))
    t0 = time.monotonic()
    out = _run(node)
    assert _fenced(node) == 'b\n' and time.monotonic() - t0 < 20
    assert not os.path.exists(node.path(MARKER))
    assert 'does not end; the fence goes on' in out.stdout and 'could not be written' in out.stdout


def test_without_a_state_directory_root_alone_can_change_it_the_node_is_fenced_without_marker(node):
    os.chmod(node.path('var/lib/pegaprox-ocfs2'), 0o777)
    _play(node, _abort(node.dm))
    out = _run(node)
    assert _fenced(node) == 'b\n'
    assert os.listdir(node.path('var/lib/pegaprox-ocfs2')) == []
    assert 'another user than root can change it; no marker' in out.stdout


def test_check_says_what_it_would_do_and_touches_nothing(node):
    _play(node, [_mounted(node)] + _abort(node.dm))
    out = _run(node, 'check')
    assert out.returncode == 0, out.stderr
    assert node.called('dmesg') == ['-k']
    assert _fenced(node) == '' and not os.path.exists(node.path(MARKER)) and node.read('dev/kmsg') == ''
    assert out.stdout == (f'pegaprox-ocfs2-jfence: the journal of {node.dm} (inode 553) aborted at 5000.123460 s '
                          'after the boot; this node keeps its cluster locks on /mnt/pve/ocfsdata: the fence would '
                          'reset it now\n')
    _play(node, [_mounted(node)])
    assert _run(node, 'check').stdout == 'pegaprox-ocfs2-jfence: no journal aborted in the kernel log of this boot\n'
    assert _run(node, 'now').returncode == 2


def test_a_dmesg_that_fails_ends_the_run_with_an_error(node):
    node.rec('dmesg', 'echo "dmesg: read kernel buffer failed: Operation not permitted" >&2\nexit 1\n')
    out = _run(node)
    assert out.returncode == 1
    assert out.stdout == ('pegaprox-ocfs2-jfence: the kernel log ended (dmesg exit 1); nothing follows it until the '
                          'unit starts again\n')


def _unit(name):
    with open(os.path.join(PKG, name)) as fh:
        out = {}
        for ln in fh.read().splitlines():
            if '=' in ln and not ln.startswith('#'):
                k, v = ln.split('=', 1)
                out.setdefault(k, []).append(v)
        return out


def test_the_unit_can_write_the_trigger_the_kernel_log_and_its_marker():
    u = _unit('pegaprox-ocfs2-jfence.service')
    assert u['ExecStart'] == ['/usr/lib/pegaprox/ocfs2-jfence'] and u['Type'] == ['simple']
    assert u['Restart'] == ['always'] and u['After'] == ['o2cb.service'] and u['WantedBy'] == ['multi-user.target']
    assert not {'Requires', 'BindsTo', 'Requisite', 'PartOf'} & set(u)
    # ProtectKernelTunables makes /proc/sysrq-trigger read-only; the other two take /dev/kmsg
    for k in ('ProtectKernelTunables', 'ProtectKernelLogs', 'PrivateDevices', 'CapabilityBoundingSet',
              'ReadOnlyPaths', 'InaccessiblePaths', 'DevicePolicy', 'ProtectProc', 'ProcSubset'):
        assert k not in u, k
    # strict leaves the API filesystems alone; the state directory is opened for the marker
    assert u['ProtectSystem'] == ['strict'] and u['ReadWritePaths'] == ['-/var/lib/pegaprox-ocfs2']
    for k, v in (('NoNewPrivileges', 'yes'), ('ProtectHome', 'yes'), ('PrivateTmp', 'yes'), ('MemoryMax', '64M'),
                 ('TasksMax', '16')):
        assert u[k] == [v], k


def test_an_old_abort_waits_for_the_replay_to_reach_the_unmount_of_its_device(node):
    # MK Dec 2026 - the service starts again after the datastore was unmounted and mounted anew;
    # reading the ring buffer takes longer than the time an abort waits once the log is live.
    # The node booted 120 s ago: every line stamped before that is the replay.
    # The script runs with QUIET 3 s and HOLD 6 s here (0.5 and 2 shipped): the replay of 7 s
    # in steps of 0.1 s is longer than HOLD, and no gap of a busy CI runner comes near QUIET.
    with open(os.path.join(PKG, 'ocfs2-jfence')) as fh:
        script = fh.read()
    assert script.count('\nQUIET=0.5\n') == 1 and script.count('\nHOLD=2\n') == 1
    slow = os.path.join(node.state, 'ocfs2-jfence-slow')
    with open(slow, 'w') as fh:
        fh.write(script.replace('\nQUIET=0.5\n', '\nQUIET=3\n').replace('\nHOLD=2\n', '\nHOLD=6\n'))
    major, minor = node.mm.split(':')
    fill = '\n'.join(f'sleep 0.1; echo "[{51 + k // 4:5d}.{(k % 4) * 250000:06d}] tg3 0000:01:00.0: link up"'
                      for k in range(70))
    node.rec('dmesg', f'''\
        echo "[   50.000000] Aborting journal on device {node.dm}-553."
        {fill}
        echo "[   70.000000] ocfs2: Unmounting device ({major},{minor}) on (node 1)"
        echo "[   71.000000] ocfs2: Mounting device ({major},{minor}) on (node 1, slot 0) with ordered data mode."
        sleep 1
    ''')
    out = subprocess.run([os.path.join(node.real, 'bash'), slow], capture_output=True, text=True, env=node.env(),
                         timeout=90)
    assert out.returncode == 0, (out.stdout, out.stderr)
    assert _fenced(node) == '' and not os.path.exists(node.path(MARKER)), out.stdout


def test_a_marker_whose_writes_failed_is_not_put_in_place(node):
    # MK Dec 2026 - a write that fails (here: no byte may be written) before a mode change that
    # works left an empty marker in place; the fence itself still goes on
    _play(node, _abort(node.dm))
    out = subprocess.run([os.path.join(node.real, 'bash'), '-c', 'trap "" XFSZ; ulimit -f 0; exec "$0" "$1"',
                          os.path.join(node.real, 'bash'), os.path.join(PKG, 'ocfs2-jfence')],
                         capture_output=True, text=True, env=node.env(), timeout=60)
    assert 'could not be written' in out.stdout and 'SysRq b' in out.stdout, out.stdout
    assert os.listdir(node.path('var/lib/pegaprox-ocfs2')) == []
