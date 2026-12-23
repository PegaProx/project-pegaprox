"""A Live Mirror whose switch to the local copies went through for some disks only touches no volume.

The pause of the pivot asks QEMU to switch every disk to its local copy. When QEMU takes it for
one disk and not for another, the guest resumes with the first disk on its local copy and the
second still on ESXi, and writes to both. The run then took the mirror for failed and went on as
if no disk had moved: the SSHFS copy and the dd copy wrote ESXi over the local volumes, importdisk
freed them first, the catch-up replayed ESXi blocks onto them. What the guest had written to the
disk that switched was gone.

Now the pivot notes where each disk is (local, still on ESXi, or unknown while a switch was under
way or its answer was lost). Once a disk is or may be on its local copy and the switch did not go
through for all, the run stops the VM, copies, catches up and frees nothing, and says for each
disk where its newest data is and what to do next. A switch of every disk, and a pause in which no
disk switched, go on as before.

MK Dec 2026
"""
import re
import shlex
import time

import gevent
import pytest

import pegaprox.core.v2p as v2p

import test_v2p_tpm_and_folder_copy as farm

VMID = farm.VMID
GiB = 1024 ** 3


class Monitor:
    """The QEMU monitor of the guest, in HMP wording; every mirror job sits at 100%. `pivot` says
    what QEMU does with complete, per drive: 'take' (the job is gone half a second later and the
    guest runs on the copy), 'refuse' (QEMU turns it down), 'hang' (taken, the switch never
    finishes), 'mute' (taken, the answer never arrives)."""

    def __init__(self, clock, pivot, says_ready=False, garbled_while_paused=False):
        self.clock = clock
        self.pivot = dict(pivot)
        self.gone = {d: None for d in pivot}     # when the job leaves the list
        self.says_ready = says_ready             # an HMP that prints a ready job as such
        self.garbled_while_paused = garbled_while_paused
        self.status = 'running'
        self.cmds = []

    def listed(self):
        return [d for d, at in self.gone.items() if at is None or self.clock.now < at]

    def hmp(self, cmd):
        """QEMU's reply, None for one that never arrives"""
        self.cmds.append(cmd)
        verb, _, arg = cmd.partition(' ')
        if cmd == 'info block-jobs':
            if self.garbled_while_paused and self.status == 'paused':
                return f"ERROR: VM {VMID} qmp command 'human-monitor-command' failed - got timeout"
            rows = [f"Type mirror, device {d}: Completed {GiB} of {GiB} bytes, speed limit 0 bytes/s"
                    + (', ready' if self.says_ready else '') for d in self.listed()]
            return '\n'.join(rows) or 'No active jobs'
        if cmd in ('stop', 'cont'):
            self.status = 'paused' if cmd == 'stop' else 'running'
            return ''
        if cmd == 'info status':
            return f'VM status: {self.status}'
        if verb in ('block_job_complete', 'block_job_cancel'):
            if arg not in self.listed():
                return f"Error: Block job '{arg}' not found"
            if verb == 'block_job_cancel':
                self.gone[arg] = self.clock.now
                return ''
            how = self.pivot[arg]
            if how == 'refuse':
                return f"Error: Job '{arg}' in state 'running' cannot accept command verb 'complete'"
            if self.gone[arg] is None:
                self.gone[arg] = self.clock.now + (10 ** 6 if how == 'hang' else 0.5)
            return None if how == 'mute' else ''
        return ''

    def answer(self, cmd):
        """what `echo <hmp> | qm monitor` gives back on the node"""
        hmp = shlex.split(cmd.split('|')[0])[1]
        out = self.hmp(hmp)
        if out is None:
            return 255, '', ''
        return 0, f"qm> {hmp}\n{out}\n", ''

    def sent(self, verb):
        return [c for c in self.cmds if c.split(' ')[0] == verb]


# --------------------------------------------------------------------------- where the pivot leaves each disk

class Clock:
    def __init__(self):
        self.now = 1000.0

    def time(self):
        return self.now

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.now += s
        gevent.sleep(0)


class Task:
    def __init__(self):
        self.lines = []
        self.warnings = []

    def log(self, msg):
        self.lines.append(msg)

    def update_progress(self, *a):
        pass


def _poll(monkeypatch, pivot, **kw):
    clock = Clock()
    mon = Monitor(clock, pivot, **kw)
    monkeypatch.setattr(time, 'sleep', clock.sleep)
    monkeypatch.setattr(time, 'time', clock.time)
    monkeypatch.setattr(time, 'monotonic', clock.monotonic)

    def node_exec(mgr, node, cmd, timeout=30, **k):
        clock.sleep(1)                       # the SSH round trip
        if not cmd.endswith(f'| qm monitor {VMID} 2>&1'):
            return 0, '', ''
        return mon.answer(cmd)
    monkeypatch.setattr(v2p, '_pve_node_exec', node_exec)
    task = Task()
    mirrors = [(d, GiB, i) for i, d in enumerate(pivot)]
    ok = v2p._poll_drive_mirrors(object(), task, 'pve1', VMID, mirrors, timeout=600)
    return ok, task, mon


def test_a_switch_of_every_disk_puts_each_on_its_local_copy(monkeypatch):
    ok, task, mon = _poll(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': 'take'})
    assert ok is True, task.lines
    assert task._pivot_backing == {0: 'local', 1: 'local'}


def test_a_switch_qemu_refused_for_one_disk_leaves_that_one_on_esxi(monkeypatch):
    ok, task, mon = _poll(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': 'refuse'})
    assert ok is False
    assert task._pivot_backing == {0: 'local', 1: 'source'}
    assert v2p._pivot_moved(task) == {0: 'local', 1: 'source'}
    assert not any(ln.endswith('falling back') for ln in task.lines), task.lines


def test_a_switch_still_under_way_when_the_guest_resumes_is_unknown(monkeypatch):
    ok, task, mon = _poll(monkeypatch, {'sshfs-disk0': 'hang'})
    assert ok is False
    assert task._pivot_backing == {0: 'unknown'}


def test_a_complete_whose_answer_was_lost_is_no_proof_the_disk_stayed_on_esxi(monkeypatch):
    # QEMU took it and switched; the next ask finds the job gone, which read as "ended without a pivot"
    ok, task, mon = _poll(monkeypatch, {'sshfs-disk0': 'mute', 'sshfs-disk1': 'take'})
    assert ok is False
    assert task._pivot_backing == {0: 'unknown', 1: 'local'}
    assert not any('sshfs-disk0: the mirror job ended without a pivot' in ln for ln in task.lines), task.lines


def test_an_error_text_in_place_of_the_job_list_is_no_finished_switch(monkeypatch):
    # qm's own error listed no job, and a switch still under way was reported as done
    ok, task, mon = _poll(monkeypatch, {'sshfs-disk0': 'hang'}, garbled_while_paused=True)
    assert ok is False
    assert not any('Pause-pivot-resume complete' in ln for ln in task.lines), task.lines
    assert task._pivot_backing == {0: 'unknown'}


def test_a_pause_in_which_no_disk_switched_moves_no_disk(monkeypatch):
    ok, task, mon = _poll(monkeypatch, {'sshfs-disk0': 'refuse', 'sshfs-disk1': 'refuse'})
    assert ok is False
    assert task._pivot_backing == {0: 'source', 1: 'source'}
    assert v2p._pivot_moved(task) is None
    assert any(ln.endswith('falling back') for ln in task.lines), task.lines


@pytest.mark.parametrize('second,ok_want,backing', [('take', True, {0: 'local', 1: 'local'}),
                                                     ('refuse', False, {0: 'local', 1: 'source'})])
def test_jobs_reported_ready_are_only_switched_when_every_one_went_through(monkeypatch, second, ok_want, backing):
    # a refused or pending switch of a job the monitor called ready was a warning, and the run
    # went on as if every disk was on its local copy
    ok, task, mon = _poll(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': second}, says_ready=True)
    assert mon.sent('stop') == [], 'jobs that are ready are switched without the pause'
    assert ok is ok_want, task.lines
    assert task._pivot_backing == backing


# --------------------------------------------------------------------------- a whole Live Mirror run

class MirrorNode(farm.Node):
    """The target node of the farm with the guest's QEMU behind `qm monitor`. `boot` is the way
    the guest boots from ESXi: 'https' (the QEMU of this node has no ssh driver) or 'sshfs' (no
    HTTPS either). After an HTTPS boot the run mounts SSHFS again; `remount_finds` says whether
    the disk files are there then (they are for importdisk, they are not for the dd copy)."""

    def __init__(self, log, vols, monitor, boot, remount_finds):
        super().__init__(log, vols)
        self.monitor, self.boot, self.remount_finds = monitor, boot, remount_finds

    def __call__(self, mgr, node, cmd, timeout=600, **kw):
        if cmd.endswith(f'| qm monitor {VMID} 2>&1'):
            self.log.append(('node', node, cmd))
            return self.monitor.answer(cmd)
        if 'qemu-img info' in cmd and '"file.driver": "ssh"' in cmd:
            self.log.append(('node', node, cmd))
            return 1, "qemu-img: Could not open 'json:{...}': Unknown driver 'ssh'\n", ''
        if self.boot == 'https' and not self.remount_finds and re.fullmatch(r'test -f \S+', cmd):
            self.log.append(('node', node, cmd))
            return 1, '', ''
        if self.boot == 'sshfs':
            if 'qemu-img info' in cmd and '"file.driver":"https"' in cmd:
                self.log.append(('node', node, cmd))
                return 1, 'qemu-img: Could not open: HTTP 503\n', ''
            if cmd.startswith('for i in 1 2 3'):
                # the flat file on the SSHFS mount and its size
                self.log.append(('node', node, cmd))
                path = shlex.split(re.search(r'test -f (\S+) &&', cmd).group(1))[0]
                return 0, f"{farm.FLATS.get(path.rsplit('/', 1)[-1], GiB)}\n", ''
            if cmd.startswith('pgrep'):
                # the SSHFS copy of a disk is done at once
                self.log.append(('node', node, cmd))
                return 1, '', ''
            if cmd.startswith('tail -c') and '/tmp/v2p-import-' in cmd:
                self.log.append(('node', node, cmd))
                return 0, 'EXIT_CODE=0\n', ''
        return super().__call__(mgr, node, cmd, timeout, **kw)


def _live(monkeypatch, pivot, boot='https', remount_finds=False, hold_running=False):
    r = farm.Run(monkeypatch, mode='sshfs_boot', ssh_key='/tmp/v2p-key-fixed')
    r.monitor = Monitor(r.clock, pivot)
    r.node = MirrorNode(r.log, r.vols, r.monitor, boot, remount_finds)
    monkeypatch.setattr(v2p, '_pve_node_exec', r.node)
    monkeypatch.setattr(time, 'time', lambda: r.clock.now)
    monkeypatch.setattr(v2p, '_drive_mirror_to_local', lambda *a, **k: True)
    r.synced, r.deleted = [], []
    monkeypatch.setattr(v2p, '_delta_sync_blocks', lambda *a, **k: r.synced.append(a[8]) or True)
    r.pve._api_delete = lambda *a, **k: r.deleted.append(a) or farm._Resp('UPID:pve1:1:2:qmdestroy')
    r.pve.hold_running = hold_running
    r.go()
    return r


def _posted(r, action):
    return [p for p in r.posts() if p[1].endswith(f'/status/{action}')]


def _attaches(r):
    return [c for c in r.nodecmds() if re.match(rf'qm set {VMID} --(scsi|sata)\d', c)
            or re.match(r"echo '(scsi|sata)\d+: ", c)]


def _copy_scripts(r):
    return [p for p in r.node.scripts if p.startswith(('/tmp/v2p-copy-', '/tmp/v2p-bgssh-'))]


def _touched_nothing(r):
    assert r.node.copied_from == {}, 'a copy from ESXi went onto the local volumes'
    assert _copy_scripts(r) == [], _copy_scripts(r)
    assert r.synced == [], 'ESXi blocks were replayed onto the local volumes'
    assert r.node.freed == [] and not any('qm importdisk' in c for c in r.nodecmds())
    assert _attaches(r) == [], _attaches(r)
    assert r.deleted == []


def test_after_a_partial_switch_no_disk_is_copied_again_or_caught_up_from_esxi(monkeypatch):
    # an HTTPS boot without the SSHFS files: the dd copy from ESXi, then the catch-up after the restart
    r = _live(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': 'refuse'})
    assert any('QEMU HTTPS driver: connection OK' in ln for ln in r.task.log_lines)
    assert any('SSHFS remounted - 0 disks found' in ln for ln in r.task.log_lines)
    assert r.node.copied_from == {} and r.synced == [], (r.node.copied_from, r.synced)
    _touched_nothing(r)
    assert r.task.status == 'failed' and 'went through for some of them only' in r.task.error, r.task.error
    # stopped where it ran, never started again
    assert r.pve.running is False and _posted(r, 'shutdown') and len(_posted(r, 'start')) == 1
    said = ' '.join(r.task.warnings)
    assert 'disk 0: newest data on local-lvm:vm-120-disk-1 on Proxmox VE' in said, said
    assert 'disk 1: newest data on ESXi in [ds1] app01/app01_1.vmdk' in said, said
    assert 'do not start it like that' in said and 'source VM stays off on ESXi' in said
    assert any(ln.endswith('  disk 1: newest data on ESXi in [ds1] app01/app01_1.vmdk, the guest never left it '
                           '(local-lvm:vm-120-disk-2 holds an older copy)') for ln in r.task.log_lines), r.task.log_lines[-12:]


def test_after_a_partial_switch_the_sshfs_copy_does_not_write_over_the_local_disks(monkeypatch):
    # the SSHFS boot: dd from the SSHFS files onto the volumes, then its own catch-up
    r = _live(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': 'refuse'}, boot='sshfs')
    assert any('SSHFS QEMU test: OK' in ln for ln in r.task.log_lines)
    assert _copy_scripts(r) == [] and r.synced == [], (_copy_scripts(r), r.synced)
    _touched_nothing(r)
    assert r.task.status == 'failed' and r.pve.running is False


def test_after_a_partial_switch_importdisk_does_not_free_the_local_disks(monkeypatch):
    # an HTTPS boot that finds the files on SSHFS again: importdisk freed every volume first
    r = _live(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': 'refuse'}, remount_finds=True)
    assert any('SSHFS remounted - 2 disks found' in ln for ln in r.task.log_lines)
    assert r.node.freed == [], r.node.freed
    _touched_nothing(r)
    assert r.task.status == 'failed' and r.pve.running is False


def test_a_switch_under_way_when_the_run_lost_sight_of_it_stops_the_run_too(monkeypatch):
    r = _live(monkeypatch, {'sshfs-disk0': 'hang', 'sshfs-disk1': 'take'})
    _touched_nothing(r)
    assert r.task.status == 'failed' and r.pve.running is False
    said = ' '.join(r.task.warnings)
    assert 'disk 0: newest data on local-lvm:vm-120-disk-1 or on ESXi in [ds1] app01/app01.vmdk' in said, said
    assert 'compare the two before you use either' in said
    assert 'disk 1: newest data on local-lvm:vm-120-disk-2 on Proxmox VE' in said


def test_a_vm_that_is_never_seen_stopped_keeps_the_key_and_is_said_to_maybe_run(monkeypatch):
    r = _live(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': 'refuse'}, hold_running=True)
    _touched_nothing(r)
    assert _posted(r, 'shutdown') and _posted(r, 'stop')
    assert 'could not be seen stopped' in r.task.error, r.task.error
    assert any('may still run with its disks in both places' in w for w in r.task.warnings)
    assert not any(c.startswith('rm -f /tmp/v2p-key-fixed') for c in r.nodecmds())


def test_a_switch_of_every_disk_goes_on_as_before(monkeypatch):
    r = _live(monkeypatch, {'sshfs-disk0': 'take', 'sshfs-disk1': 'take'})
    assert r.task.status == 'completed', r.task.error
    assert any('LIVE PIVOT COMPLETE' in ln for ln in r.task.log_lines)
    assert r.pve.running is True and not _posted(r, 'shutdown') and not _posted(r, 'stop')
    assert r.node.copied_from == {} and r.synced == [] and r.node.freed == []
    assert any(c.startswith("echo 'scsi0: local-lvm:vm-120-disk-1,") for c in r.nodecmds())
    assert any(c.startswith("echo 'scsi1: local-lvm:vm-120-disk-2,") for c in r.nodecmds())
    assert r.task.warnings == [], r.task.warnings


def test_a_pause_in_which_no_disk_switched_falls_back_to_the_copy_as_before(monkeypatch):
    r = _live(monkeypatch, {'sshfs-disk0': 'refuse', 'sshfs-disk1': 'refuse'})
    assert r.task.status == 'completed', r.task.error
    assert sorted(r.monitor.sent('block_job_cancel')) == ['block_job_cancel sshfs-disk0',
                                                           'block_job_cancel sshfs-disk1']
    assert r.node.copied_from == {'/dev/local-lvm/vm-120-disk-1': 'app01-flat.vmdk',
                                  '/dev/local-lvm/vm-120-disk-2': 'app01_1-flat.vmdk'}, r.node.copied_from
    assert r.synced == [0, 1]
    assert any('RESTARTED on local storage' in ln for ln in r.task.log_lines)
