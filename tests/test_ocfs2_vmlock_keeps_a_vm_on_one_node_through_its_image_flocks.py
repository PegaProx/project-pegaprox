"""ocfs2-vmlock (packaging/ocfs2/ocfs2-vmlock), the VM start guard, through a real bash on two
nodes of the made-up domain.

QEMU locks its images with fcntl, which o2cb keeps on the node: another node starts the same VM
on the same images and never sees the lock. flock(2) goes through the DLM on o2cb and is
cluster-wide, with the same semantics as on one host, so two holder processes on this machine
stand in for two nodes. The images of node2 are hard links to those of node1: one inode, one
file, as a datastore is for every node. systemd-run, systemd-notify and systemctl are stand-ins
that start a holder in the background, wait for its READY like a start job, and stop it.

  * a holder that takes the images of a VM makes a start on another node wait, then refuse it
    with the images named; the snippet turns that refusal into the 1 that stops Proxmox VE
  * the target of a live migration follows: its hook returns at once, and it takes the images
    once the config is there and the source let go of them
  * a holder lets go once the QEMU of its VM is gone, or never came up; post-stop stops it
  * the reconcile adopts a VM that runs without a holder; where another node holds an image it
    writes the conflict down and logs it, and stops or kills nothing
  * only the VM's own images on a PegaProx datastore count
  * the snippet starts a VM where the guard is missing or fails; GUARD=0 makes all of it nothing
  * the reconcile keeps the snippet on the node, in /var/lib/pegaprox-ocfs2/hookscripts/snippets
    (the storage pegaprox-snippets), and writes it again wherever it is not the one of the node
    scripts, only where root alone can change the directory; never on a datastore. The copy
    node bundle 15 put on a datastore goes once no VM config names it, a foreign file stays

MK Dec 2026
"""
import fcntl
import os
import shutil
import signal
import stat
import subprocess
import time

import pytest

from _ocfs2_node import dirs, stub
from _ocfs2_scripts import PKG, ScriptNode
from pegaprox.core import ocfs2_files as F

DS = 'mnt/pve/ocfsdata'
IMAGES = [f'/{DS}/images/100/vm-100-disk-0.qcow2', f'/{DS}/images/100/vm-100-disk-1.raw']
CONF = f'''boot: order=scsi0
cores: 2
efidisk0: ocfsdata:100/vm-100-disk-1.raw,efitype=4m,size=528K
ide2: local:iso/debian-13.iso,media=cdrom,size=700M
scsi0: ocfsdata:100/vm-100-disk-0.qcow2,aio=native,discard=on,iothread=1,size=32G
scsi1: ocfsdata:101/vm-101-disk-0.qcow2,size=4G
scsi2: local:100/vm-100-disk-5.qcow2,size=4G
scsi3: ocfsbase:9000/base-9000-disk-0.qcow2/100/vm-100-disk-3.qcow2,size=8G
unused0: ocfsdata:100/vm-100-disk-7.qcow2
vmgenid: 6c3c0b4e-0f3e-4b7e-9a1c-2b8d5e1f3a70

[before-upgrade]
scsi4: ocfsdata:100/vm-100-disk-9.qcow2,size=4G
'''
STORAGE_CFG = '''dir: local
\tpath /var/lib/vz
\tcontent iso,vztmpl,backup

dir: ocfsdata
\tpath /mnt/pve/ocfsdata
\tcontent images
\tis_mountpoint yes
\tshared 1

dir: ocfsbase
\tpath /mnt/pve/ocfsbase
\tcontent images
\tshared 1
'''
SNIPPET_AT = F.SNIPPET_PATH.lstrip('/')
# where node bundle 15 kept it
OLD_AT = f'{DS}/snippets/{F.SNIPPET}'


class Node(ScriptNode):
    """One node with the guard installed under its root and the stand-ins for systemd."""

    def __init__(self, base, i=1):
        super().__init__(base, i)
        self.name = f'node{i}'
        self.f('etc/pve/storage.cfg', STORAGE_CFG)
        dirs(self.path('etc/pve/local/qemu-server'))
        dirs(self.path('run/qemu-server'))
        dirs(self.path('usr/lib/pegaprox'))
        shutil.copy(os.path.join(PKG, F.SNIPPET), self.path(f'usr/lib/pegaprox/{F.SNIPPET}'))
        self.f('usr/lib/pegaprox/ocfs2-vmlock', f'#!/bin/bash\nexec bash "{PKG}/ocfs2-vmlock" "$@"\n', 0o755)
        self.run_dir = os.path.join(self.state, 'run')
        os.makedirs(self.run_dir)
        self._systemd()

    def _systemd(self):
        st, run, real = self.state, self.run_dir, self.real
        # starts the command in the background as its unit; waits for READY=1 like a start job
        self.rec('systemd-run', f'''\
            unit=; notify=; block=1
            while [ $# -gt 0 ]; do
              case $1 in
                --unit=*) unit=${{1#--unit=}} ;;
                --no-block) block= ;;
                --quiet|--collect|--description=*) ;;
                -p) case $2 in Type=notify) notify=1 ;; esac; shift ;;
                *) break ;;
              esac
              shift
            done
            [ "$1" = /usr/lib/pegaprox/ocfs2-vmlock ] && shift
            if [ -f "{run}/$unit.pid" ] && kill -0 "$(cat "{run}/$unit.pid")" 2>/dev/null; then
              echo "Failed to start transient service unit: Unit $unit.service was already loaded" >&2; exit 1
            fi
            rm -f "{run}/$unit.ready"
            NOTIFY_FILE="{run}/$unit.ready" setsid "{real}/bash" "{PKG}/ocfs2-vmlock" "$@" \\
                < /dev/null >> "{st}/journal-$unit" 2>&1 &
            echo $! > "{run}/$unit.pid"
            [ -n "$notify" ] && [ -n "$block" ] || exit 0
            pid=$!
            for _ in $(seq 1 600); do
              [ -s "{run}/$unit.ready" ] && exit 0
              kill -0 "$pid" 2>/dev/null || {{ echo "Job for $unit.service failed" >&2; exit 1; }}
              sleep 0.05
            done
            exit 1
        ''')
        stub(self.bin, 'systemd-notify', f'''\
            [ -n "$NOTIFY_FILE" ] || exit 1
            echo "$*" > "$NOTIFY_FILE"
        ''')
        self.rec('systemctl', f'''\
            v=$1; shift
            q=
            for a; do case $a in --quiet) q=1 ;; --) ;; *) u=${{a%.service}} ;; esac; done
            p=
            [ -f "{run}/$u.pid" ] && p=$(cat "{run}/$u.pid")
            case $v in
              is-active)
                if [ -n "$p" ] && kill -0 "$p" 2>/dev/null; then [ -n "$q" ] || echo active; exit 0; fi
                [ -n "$q" ] || echo inactive; exit 3 ;;
              stop)
                [ -n "$p" ] || exit 0
                kill -TERM "$p" 2>/dev/null || exit 0
                for _ in $(seq 1 100); do kill -0 "$p" 2>/dev/null || exit 0; sleep 0.05; done
                exit 1 ;;
            esac
            exit 0
        ''')

    # --- the VM -----------------------------------------------------------------------------

    def config(self, text=CONF, vmid=100):
        self.f(f'etc/pve/local/qemu-server/{vmid}.conf', text)

    def no_config(self, vmid=100):
        os.unlink(self.path(f'etc/pve/local/qemu-server/{vmid}.conf'))

    def qemu(self, vmid=100, pid=None):
        """The QEMU of the VM runs: its pid file, and a command line with -id <vmid>"""
        pid = pid or 400000 + self.i * 1000 + vmid
        self.f(f'run/qemu-server/{vmid}.pid', f'{pid}\n')
        self.f(f'proc/{pid}/cmdline', '\0'.join(['/usr/bin/kvm', '-id', str(vmid), '-name', f'vm{vmid}']) + '\0')

    def qemu_gone(self, vmid=100):
        os.unlink(self.path(f'run/qemu-server/{vmid}.pid'))

    # --- running ----------------------------------------------------------------------------

    def vmlock(self, *args, wait=1, env=None, timeout=60):
        return self.run_file('ocfs2-vmlock', *args, wait=wait, env=env, timeout=timeout)

    def hook(self, phase, vmid=100, wait=1, env=None):
        return self.vmlock('hook', str(vmid), phase, wait=wait, env=env)

    def holder(self, vmid=100):
        p = os.path.join(self.run_dir, f'pegaprox-ocfs2-vmlock-{vmid}.pid')
        if not os.path.exists(p):
            return None
        with open(p) as fh:
            pid = int(fh.read())
        try:
            os.kill(pid, 0)
        except OSError:
            return None
        return pid

    def held_state(self, vmid=100):
        p = self.path(f'run/pegaprox-ocfs2/vmlock/{vmid}.state')
        if not os.path.exists(p):
            return None
        with open(p) as fh:
            return dict(ln.split('=', 1) for ln in fh.read().splitlines())

    def journal(self, vmid=100):
        p = os.path.join(self.state, f'journal-pegaprox-ocfs2-vmlock-{vmid}')
        if not os.path.exists(p):
            return ''
        with open(p) as fh:
            return fh.read()

    def stop_all(self):
        for name in os.listdir(self.run_dir):
            if name.endswith('.pid'):
                with open(os.path.join(self.run_dir, name)) as fh:
                    pid = int(fh.read())
                try:
                    os.killpg(pid, signal.SIGKILL)
                except OSError:
                    pass


def _images(node):
    for p in IMAGES + [f'/{DS}/images/101/vm-101-disk-0.qcow2', f'/{DS}/images/100/vm-100-disk-7.qcow2',
                       f'/{DS}/images/100/vm-100-disk-9.qcow2', '/mnt/pve/ocfsbase/images/100/vm-100-disk-3.qcow2']:
        node.f(p.lstrip('/'), 'QFI\xfb')


@pytest.fixture
def nodes(tmp_path):
    base = os.path.realpath(tmp_path)
    a, b = Node(os.path.join(base, 'n1'), 1), Node(os.path.join(base, 'n2'), 2)
    _images(a)
    # the datastore is one filesystem for both: node2's images are node1's inodes
    for rel in IMAGES + [f'/{DS}/images/101/vm-101-disk-0.qcow2']:
        dirs(os.path.dirname(b.path(rel)))
        os.link(a.path(rel), b.path(rel))
    a.config()
    try:
        yield a, b
    finally:
        a.stop_all()
        b.stop_all()


def _until(cond, timeout=15, every=0.1):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        got = cond()
        if got:
            return got
        time.sleep(every)
    return cond()


def _free(path):
    """whether this process gets flock -x on the file now, as another node would"""
    with open(path, 'rb') as fh:
        try:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        fcntl.flock(fh, fcntl.LOCK_UN)
        return True


def test_a_start_holds_the_images_and_a_start_on_another_node_is_refused_with_them_named(nodes):
    a, b = nodes
    out = a.hook('pre-start')
    assert out.returncode == 0, out.stderr
    assert out.stdout == 'pegaprox-ocfs2-vmlock: VM 100 holds its 2 image(s) on the datastores on this node\n'
    assert a.holder() is not None
    st = a.held_state()
    assert {k: st[k] for k in ('VMID', 'MODE', 'STATE', 'IMAGES', 'BUSY', 'BUSY_COUNT')} == \
        {'VMID': '100', 'MODE': 'take', 'STATE': 'holding', 'IMAGES': '2', 'BUSY': '', 'BUSY_COUNT': '0'}
    assert all(not _free(a.path(p)) for p in IMAGES)
    # the unit: notify, stopped before the mount of its datastore at a shutdown
    (call,) = a.called('systemd-run')
    assert call.startswith('--quiet --collect --unit=pegaprox-ocfs2-vmlock-100 ')
    assert '-p Type=notify -p NotifyAccess=all -p TimeoutStartSec=32 -p NoNewPrivileges=yes ' \
           '-p After=pegaprox-ocfs2@ocfsdata.service /usr/lib/pegaprox/ocfs2-vmlock hold 100 take' in call
    a.qemu()

    # node2 starts the same VM: it waits for each image, then refuses with them named
    b.config()
    t0 = time.monotonic()
    out = b.hook('pre-start', wait=2)
    assert out.returncode == 3
    assert time.monotonic() - t0 >= 4
    assert out.stderr == (f'pegaprox-ocfs2-vmlock: VM 100 was not started: another node holds {IMAGES[0]}, {IMAGES[1]} '
                          f'(waited 2 s each). It runs there, or a node that failed still holds it until o2cb evicted '
                          f'that node; HA tries the start again.\n')
    assert b.holder() is None and b.held_state() is None
    assert not os.path.exists(b.path('run/pegaprox-ocfs2/vmlock/100.refused'))
    # the snippet makes that the 1 that stops the start
    out = b.run_file(F.SNIPPET, '100', 'pre-start', wait=1)
    assert out.returncode == 1 and 'another node holds' in out.stderr
    # node1 keeps them all along
    assert a.holder() is not None and all(not _free(a.path(p)) for p in IMAGES)


def test_only_the_vms_own_images_on_a_pegaprox_datastore_count(nodes):
    a, _b = nodes
    # ocfsbase is a directory storage on /mnt/pve, but no datastore of PegaProx
    a.hook('pre-start')
    assert _until(lambda: a.held_state())['IMAGES'] == '2'
    assert all(not _free(a.path(p)) for p in IMAGES)
    # another VM's disk, an unused disk, one of a snapshot, a linked clone's image on another storage
    for rel in (f'/{DS}/images/101/vm-101-disk-0.qcow2', f'/{DS}/images/100/vm-100-disk-7.qcow2',
                f'/{DS}/images/100/vm-100-disk-9.qcow2', '/mnt/pve/ocfsbase/images/100/vm-100-disk-3.qcow2'):
        assert _free(a.path(rel)), rel
    # a VM without disks on a datastore is left alone, as are the other phases
    a.config('scsi0: local:102/vm-102-disk-0.qcow2,size=4G\n', vmid=102)
    for phase, vmid in (('pre-start', 102), ('post-start', 100), ('pre-stop', 100), ('pre-start', 'abc')):
        out = a.hook(phase, vmid=vmid)
        assert (out.returncode, out.stdout, out.stderr) == (0, '', ''), (phase, vmid)
    assert len(a.called('systemd-run')) == 1


def test_a_holder_lets_go_once_the_qemu_is_gone_or_never_came_up(nodes):
    a, b = nodes
    a.hook('pre-start')
    a.qemu()
    time.sleep(2.5)
    assert a.holder() is not None
    a.qemu_gone()
    assert _until(lambda: a.holder() is None, timeout=6)
    assert all(_free(a.path(p)) for p in IMAGES)
    assert a.held_state() is None
    assert 'VM 100 no longer runs here: its images are let go' in a.journal()
    # the other node starts it now without waiting
    b.config()
    t0 = time.monotonic()
    assert b.hook('pre-start', wait=2).returncode == 0
    assert time.monotonic() - t0 < 3
    # a QEMU that never comes up: let go after six times the wait
    b.hook('post-stop')
    assert _until(lambda: b.holder() is None, timeout=5)
    a.hook('pre-start')
    assert a.holder() is not None
    assert _until(lambda: a.holder() is None, timeout=12)
    assert all(_free(a.path(p)) for p in IMAGES)


def test_post_stop_stops_the_holder_and_a_new_start_replaces_one_left_behind(nodes):
    a, _b = nodes
    a.hook('pre-start')
    a.qemu()
    first = a.holder()
    # a crash that left the holder: the next start here takes its place
    out = a.hook('pre-start')
    assert out.returncode == 0, out.stderr
    assert a.holder() not in (None, first)
    assert 'systemctl stop -- pegaprox-ocfs2-vmlock-100.service' in ['systemctl ' + c for c in a.called('systemctl')]
    assert a.hook('post-stop').returncode == 0
    assert _until(lambda: a.holder() is None, timeout=5)
    assert all(_free(a.path(p)) for p in IMAGES)


def test_the_target_of_a_live_migration_follows_and_takes_over_once_the_source_let_go(nodes):
    a, b = nodes
    a.hook('pre-start')
    a.qemu()
    # the target starts while the config is still the source's, and reads it there
    b.f('etc/pve/nodes/node1/qemu-server/100.conf', CONF)
    t0 = time.monotonic()
    out = b.hook('pre-start', wait=2, env={'PVE_MIGRATED_FROM': 'node1'})
    assert out.returncode == 0, out.stderr
    # it never holds the migration up
    assert time.monotonic() - t0 < 2
    assert out.stdout == ('pegaprox-ocfs2-vmlock: VM 100 comes from node1: its images are taken over once that node '
                          'lets go of them\n')
    assert '/usr/lib/pegaprox/ocfs2-vmlock hold 100 follow' in b.called('systemd-run')[0]
    b.qemu()
    time.sleep(1.5)
    st = b.held_state()
    assert st['MODE'] == 'follow' and st['STATE'] == 'waiting' and st['HELD'] == st['HERE'] == ''
    # the config moves; node1 still runs the VM until the last of its memory is over
    os.unlink(b.path('etc/pve/nodes/node1/qemu-server/100.conf'))
    b.config()
    a.no_config()
    st = _until(lambda: (b.held_state() or {}).get('HERE') and b.held_state())
    assert st['STATE'] == 'waiting' and st['BUSY_COUNT'] == '2'
    time.sleep(1.5)
    assert b.held_state()['STATE'] == 'waiting' and a.holder() is not None
    # node1's QEMU quits and its holder lets go
    a.qemu_gone()
    st = _until(lambda: (b.held_state() or {}).get('STATE') == 'holding' and b.held_state(), timeout=8)
    assert st and st['IMAGES'] == '2' and st['BUSY'] == '' and int(st['HELD']) >= int(st['HERE'])
    assert a.holder() is None
    assert all(not _free(b.path(p)) for p in IMAGES)
    assert 'VM 100: 2 image(s) held on this node after its migration' in b.journal()


def test_the_reconcile_adopts_a_vm_without_holder_and_writes_down_one_that_runs_twice(nodes):
    a, b = nodes
    # node1 runs the VM with its guard; node2 runs it too, started without the hookscript
    a.hook('pre-start')
    a.qemu()
    b.config()
    b.qemu()
    out = b.vmlock('reconcile')
    assert out.returncode == 0, out.stderr
    assert 'VM 100 runs here without a holder: one adopts its 2 image(s)' in out.stdout
    (call,) = b.called('systemd-run')
    assert '--no-block' in call and call.endswith('/usr/lib/pegaprox/ocfs2-vmlock hold 100 adopt')
    st = _until(lambda: b.held_state())
    assert st['MODE'] == 'adopt' and st['STATE'] == 'holding' and st['BUSY_COUNT'] == '2'
    assert st['BUSY'] == ','.join(sorted(IMAGES)) or set(st['BUSY'].split(',')) == set(IMAGES)
    log = _until(lambda: b.journal().count('it runs twice') == 2 and b.journal())
    assert log and log.startswith('<2>pegaprox-ocfs2-vmlock: VM 100 runs on this node, and another node holds its image')
    # nothing was stopped or killed: both QEMUs, both holders
    assert os.path.exists(a.path('run/qemu-server/100.pid')) and os.path.exists(b.path('run/qemu-server/100.pid'))
    assert a.holder() is not None and b.holder() is not None
    assert all('stop' not in c for c in b.called('systemctl'))
    # a second reconcile leaves a VM with a holder be
    b.vmlock('reconcile')
    assert len(b.called('systemd-run')) == 1
    # node1 stops its copy: the adopter takes the images over, and says it once only
    a.hook('post-stop')
    a.qemu_gone()
    st = _until(lambda: (b.held_state() or {}).get('BUSY_COUNT') == '0' and b.held_state(), timeout=8)
    assert st and st['IMAGES'] == '2'
    assert b.journal().count('it runs twice') == 2


def test_a_holder_takes_a_disk_plugged_in_later_and_lets_go_of_one_unplugged(nodes):
    a, _b = nodes
    a.hook('pre-start')
    a.qemu()
    new = f'/{DS}/images/100/vm-100-disk-4.qcow2'
    a.f(new.lstrip('/'), 'QFI\xfb')
    # disk-4 comes in, disk-1 (the EFI disk) goes
    a.config(CONF.replace('efidisk0: ocfsdata:100/vm-100-disk-1.raw,efitype=4m,size=528K\n', '')
             .replace('scsi1: ocfsdata:101', 'scsi5: ocfsdata:100/vm-100-disk-4.qcow2,size=4G\nscsi1: ocfsdata:101'))
    assert _until(lambda: not _free(a.path(new)) and _free(a.path(IMAGES[1])), timeout=8)
    assert not _free(a.path(IMAGES[0]))
    assert a.held_state()['IMAGES'] == '2'


@pytest.mark.parametrize('text', [F.vmlock_conf(False), 'FORMAT=1\nGUARD=0'])
def test_guard_0_makes_the_hook_the_holders_and_the_reconcile_nothing(nodes, text):
    a, b = nodes
    a.hook('pre-start')
    a.qemu()
    assert a.holder() is not None
    a.f('etc/pegaprox/ocfs2/vmlock', text)
    # the holder that runs lets go at its next look
    assert _until(lambda: a.holder() is None, timeout=8)
    assert 'the guard was switched off, its images are let go' in a.journal()
    assert all(_free(a.path(p)) for p in IMAGES)
    b.f('etc/pegaprox/ocfs2/vmlock', text)
    b.config()
    b.qemu()
    for out in (b.hook('pre-start'), b.hook('post-stop'), b.vmlock('reconcile')):
        assert (out.returncode, out.stdout, out.stderr) == (0, '', '')
    assert b.called('systemd-run') == [] and b.called('systemctl') == []
    assert not os.path.exists(b.path(SNIPPET_AT))


@pytest.mark.parametrize('text', ['FORMAT=1\nGUARD=1\n', 'FORMAT=2\nGUARD=0\n', 'GUARD=0\n', 'FORMAT=1\nGUARD=no\n',
                                  'FORMAT=1\nGUARD=0\nGUARD=0\n', 'FORMAT=1\nGUARD=0\nOTHER=1\n',
                                  'FORMAT=1\nGUARD=0\r\n', 'FORMAT=1\nGUARD=0\n' + '\n' * 20])
def test_a_switch_file_that_does_not_say_off_as_pegaprox_writes_it_leaves_the_guard_on(nodes, text):
    a, _b = nodes
    a.f('etc/pegaprox/ocfs2/vmlock', text)
    assert a.hook('pre-start').returncode == 0
    assert a.holder() is not None


def test_a_switch_file_that_is_a_link_leaves_it_on(nodes):
    a, _b = nodes
    a.f('elsewhere', F.vmlock_conf(False))
    os.symlink(a.path('elsewhere'), a.path('etc/pegaprox/ocfs2/vmlock'))
    a.hook('pre-start')
    assert a.holder() is not None


def test_the_snippet_starts_the_vm_where_the_guard_is_missing_or_fails(nodes):
    a, _b = nodes
    snip = os.path.join(PKG, F.SNIPPET)
    with open(snip) as fh:
        head = fh.read().split('\n')[:3]
    assert head[:2] == ['#!/bin/bash', '# PegaProx OCFS2 node bundle 19']
    # an older node bundle: no guard at all
    os.unlink(a.path('usr/lib/pegaprox/ocfs2-vmlock'))
    out = a.run_file(F.SNIPPET, '100', 'pre-start')
    assert (out.returncode, out.stdout, out.stderr) == (0, '', '')
    # a guard that breaks, or one that does not know the hook: anything but its refusal starts the VM
    for rc in (1, 2, 127):
        a.f('usr/lib/pegaprox/ocfs2-vmlock', f'#!/bin/bash\necho "$@" > "{a.state}/guard-args"\nexit {rc}\n', 0o755)
        assert a.run_file(F.SNIPPET, '100', 'pre-start').returncode == 0, rc
    with open(os.path.join(a.state, 'guard-args')) as fh:
        assert fh.read() == 'hook 100 pre-start\n'
    a.f('usr/lib/pegaprox/ocfs2-vmlock', '#!/bin/bash\nexit 3\n', 0o755)
    assert a.run_file(F.SNIPPET, '100', 'pre-start').returncode == 1


def test_a_holder_that_cannot_start_lets_the_vm_start_and_says_so(nodes):
    a, _b = nodes
    a.rec('systemd-run', 'echo "Failed to connect to bus: No such file or directory" >&2\nexit 1\n')
    out = a.hook('pre-start')
    assert out.returncode == 0
    assert out.stderr == ('pegaprox-ocfs2-vmlock: the start guard of VM 100 could not start its holder (exit 1: '
                          'Failed to connect to bus: No such file or directory): the VM starts without it, and the '
                          'next reconcile adopts it within a minute\n')


def test_the_reconcile_keeps_the_snippet_on_the_node_and_never_on_a_datastore(nodes):
    a, _b = nodes
    out = a.vmlock('reconcile')
    assert out.returncode == 0, out.stderr
    assert out.stdout == ('pegaprox-ocfs2-vmlock: the hookscript snippet is in place in '
                          '/var/lib/pegaprox-ocfs2/hookscripts/snippets now\n')
    with open(os.path.join(PKG, F.SNIPPET), 'rb') as src:
        text = src.read()
    assert open(a.path(SNIPPET_AT), 'rb').read() == text
    assert stat.S_IMODE(os.stat(a.path(SNIPPET_AT)).st_mode) == 0o755
    for d in ('var/lib/pegaprox-ocfs2', 'var/lib/pegaprox-ocfs2/hookscripts', os.path.dirname(SNIPPET_AT)):
        assert stat.S_IMODE(os.stat(a.path(d)).st_mode) == 0o755, d
    assert os.listdir(a.path(os.path.dirname(SNIPPET_AT))) == [F.SNIPPET]
    # nothing on the datastore, which a host outside the cluster can write
    assert not os.path.exists(a.path(f'{DS}/snippets'))
    # the same once more says nothing
    assert a.vmlock('reconcile').stdout == ''
    assert a.vmlock('snippet').returncode == 0


@pytest.mark.parametrize('how', ['changed', 'mode', 'link', 'newer'])
def test_a_snippet_that_is_not_the_one_of_the_node_scripts_is_written_again(nodes, how):
    a, _b = nodes
    assert a.vmlock('snippet').returncode == 0
    with open(os.path.join(PKG, F.SNIPPET)) as fh:
        text = fh.read()
    a.f('etc/keep', 'keep\n')
    if how == 'changed':
        a.f(SNIPPET_AT, text.replace('exit 0\n', 'touch /tmp/x; exit 0\n'), 0o755)
    elif how == 'mode':
        os.chmod(a.path(SNIPPET_AT), 0o777)
    elif how == 'link':
        os.unlink(a.path(SNIPPET_AT))
        os.symlink(a.path('etc/keep'), a.path(SNIPPET_AT))
    else:
        # a newer bundle line is no reason to keep it: the node scripts say what runs
        a.f(SNIPPET_AT, text.replace('node bundle 19', 'node bundle 20'), 0o755)
    out = a.vmlock('snippet')
    assert out.returncode == 0 and 'is in place' in out.stdout
    assert not os.path.islink(a.path(SNIPPET_AT)) and a.read(SNIPPET_AT) == text
    assert stat.S_IMODE(os.stat(a.path(SNIPPET_AT)).st_mode) == 0o755 and a.read('etc/keep') == 'keep\n'


def test_no_snippet_into_a_directory_another_user_can_change(nodes):
    a, _b = nodes
    hooks = os.path.dirname(os.path.dirname(SNIPPET_AT))
    dirs(a.path(hooks))
    os.chmod(a.path(hooks), 0o777)
    out = a.vmlock('snippet')
    assert out.returncode == 1 and ('/var/lib/pegaprox-ocfs2/hookscripts/snippets or a directory above it can be '
                                    'changed by another user than root') in out.stdout
    assert not os.path.exists(a.path(SNIPPET_AT))


def test_the_copy_of_bundle_15_on_a_datastore_goes_once_no_vm_names_it(nodes):
    a, _b = nodes
    with open(os.path.join(PKG, F.SNIPPET)) as fh:
        old = fh.read().replace('node bundle 19', 'node bundle 15')
    a.f(OLD_AT, old, 0o755)
    conf = 'etc/pve/nodes/node2/qemu-server/100.conf'
    a.f(conf, f'cores: 2\nhookscript: ocfsdata:snippets/{F.SNIPPET}\nscsi0: ocfsdata:100/vm-100-disk-0.qcow2\n')
    out = a.vmlock('reconcile')
    assert out.returncode == 0 and a.read(OLD_AT) == old, out.stdout
    # a snapshot that still names it keeps it too: a rollback brings the line back
    a.f(conf, f'cores: 2\n\n[before]\nhookscript: ocfsdata:snippets/{F.SNIPPET}\n')
    a.vmlock('reconcile')
    assert os.path.exists(a.path(OLD_AT))
    a.f(conf, f'cores: 2\nhookscript: {F.HOOKSCRIPT}\n')
    out = a.vmlock('reconcile')
    assert out.stdout == ('pegaprox-ocfs2-vmlock: the hookscript snippet an older node bundle wrote onto ocfsdata is '
                          'gone, no VM names it any more\n')
    assert not os.path.exists(a.path(f'{DS}/snippets'))
    # a file of that name without the bundle line is not PegaProx's
    a.f(OLD_AT, '#!/bin/sh\nexit 0\n', 0o755)
    a.vmlock('reconcile')
    assert a.read(OLD_AT) == '#!/bin/sh\nexit 0\n'
    # without /etc/pve nothing tells who names it
    a.f(OLD_AT, old, 0o755)
    shutil.rmtree(a.path('etc/pve/nodes'))
    a.vmlock('reconcile')
    assert a.read(OLD_AT) == old


def _unit(name):
    with open(os.path.join(PKG, name)) as fh:
        out = {}
        for ln in fh.read().splitlines():
            if '=' in ln and not ln.startswith('#'):
                k, v = ln.split('=', 1)
                out.setdefault(k, []).append(v)
        return out


def test_the_reconcile_runs_at_boot_and_every_minute_and_outlives_nothing_it_starts():
    u = _unit('pegaprox-ocfs2-vmlock.service')
    assert u['ExecStart'] == ['/usr/lib/pegaprox/ocfs2-vmlock reconcile'] and u['Type'] == ['oneshot']
    assert u['ConditionPathExists'] == ['/etc/pegaprox/ocfs2/domain.conf'] and 'WantedBy' not in u
    # it writes the snippet in /var/lib/pegaprox-ocfs2, takes the old copy off a datastore and
    # writes the state in /run: no strict
    assert u['ProtectSystem'] == ['full'] and u['NoNewPrivileges'] == ['yes']
    t = _unit('pegaprox-ocfs2-vmlock.timer')
    assert t['OnBootSec'] == ['1min'] and t['OnUnitActiveSec'] == ['1min'] and t['WantedBy'] == ['timers.target']
    with open(os.path.join(PKG, 'ocfs2-vmlock')) as fh:
        text = fh.read()
    assert '\nWAIT=${PEGAPROX_OCFS2_WAIT:-10}\n' in text and 'START_GRACE=$((WAIT * 6))' in text
    assert subprocess.run(['bash', '-n', os.path.join(PKG, 'ocfs2-vmlock')]).returncode == 0


@pytest.mark.skipif(os.geteuid() == 0, reason='root opens an image of mode 000 all the same')
def test_an_image_that_does_not_open_is_no_image_held(nodes):
    # MK Dec 2026 - the holder skipped an image it could not open and said it held them all:
    # the VM then ran with one image no other node could see taken
    a, _b = nodes
    os.chmod(a.path(IMAGES[1]), 0)
    try:
        out = a.hook('pre-start')
    finally:
        os.chmod(a.path(IMAGES[1]), 0o644)
    assert out.returncode == 3, (out.stdout, out.stderr)
    assert f'its image(s) {IMAGES[1]} cannot be opened on this node' in out.stderr
    assert a.holder() is None and all(_free(a.path(p)) for p in IMAGES)


def test_a_refusal_stays_one_when_the_other_node_lets_go_right_after_it(nodes):
    # MK Dec 2026 - the hook looked at the images after the holder refused; an image let go of in
    # between read as free, and the VM started with nothing held
    a, b = nodes
    a.hook('pre-start')
    a.qemu()
    b.config()
    run = os.path.join(b.bin, 'systemd-run.stub')
    os.rename(os.path.join(b.bin, 'systemd-run'), run)
    with open(os.path.join(b.bin, 'systemd-run'), 'w') as fh:
        fh.write(f'''#!/bin/sh
"{run}" "$@"; rc=$?
[ "$rc" = 0 ] || kill -KILL "$(cat "{a.run_dir}/pegaprox-ocfs2-vmlock-100.pid")"
sleep 0.5
exit "$rc"
''')
    os.chmod(os.path.join(b.bin, 'systemd-run'), 0o755)
    out = b.hook('pre-start')
    assert out.returncode == 3 and 'another node holds' in out.stderr, (out.stdout, out.stderr)
    assert all(_free(b.path(p)) for p in IMAGES)


def test_images_that_do_not_answer_after_a_holder_failed_refuse_the_start_in_time(nodes):
    # MK Dec 2026 - the look at the images after a failed holder waited in the start of Proxmox
    # VE for as long as the lock recovery of a dead node took, and then let the VM start
    a, _b = nodes
    a.rec('systemd-run', 'exit 1\n')
    stub(a.bin, 'flock', 'exec sleep 30\n')
    t0 = time.monotonic()
    out = a.hook('pre-start')
    assert time.monotonic() - t0 < 12
    assert out.returncode == 3, (out.stdout, out.stderr)
    assert 'its images did not answer within 5 s; HA tries the start again' in out.stderr


def test_a_holder_that_waited_long_for_its_images_still_waits_for_the_qemu(nodes):
    # MK Dec 2026 - the grace for the QEMU counted from the start of the holder: one that took
    # longer for its images than the grace let go of them right after it let the start go on
    a, _b = nodes
    real = shutil.which('flock')
    stub(a.bin, 'flock', f'''\
        case " $* " in *" -w "*) sleep 4 ;; esac
        exec "{real}" "$@"
    ''')
    out = a.hook('pre-start')
    assert out.returncode == 0, (out.stdout, out.stderr)
    time.sleep(1.5)
    a.qemu()
    time.sleep(1.5)
    assert a.holder() is not None and all(not _free(a.path(p)) for p in IMAGES)
