"""The error policy of a running guest's disks (core/ocfs2_datapath.py, the qemu part of
core/ocfs2_probe.py).

In the lab the drive fix set werror=stop and rerror=stop on the three disks of a running VM.
Proxmox VE wrote them into its config at once, with no pending change, so the next look no
longer listed the disks (disk_error_policy). QEMU ran on with werror and rerror at auto - no
werror on its command line, "auto" through QOM - until the VM was stopped and started. An
admin who trusted the status would have had I/O errors in the guest at the next path loss,
not a pause.

Now the probe reads the werror and rerror each QEMU was started with from its command line
(on the -device of Proxmox VE 9, on the -drive before it), and a disk whose config names them
but whose QEMU runs without them stays listed as disk_error_policy_restart, until the VM is
stopped and started. It is nothing the drive fix can change. Where it cannot be told - the
node not read, the VM not running there, a drive plugged in after the start - nothing is
claimed.

MK Dec 2026
"""
import re

import pytest

import _ocfs2_node as N
from _ocfs2_node import NodeRoot
from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe as P

ON = E.storages_on_mounts(N.STORAGES, ['/mnt/pve/ocfsdata'])
FIXED = {f'scsi{k}': f'ocfsdata:9985/vm-9985-disk-{k}.qcow2,aio=native,iothread=1,size=1G,werror=stop,rerror=stop'
         for k in range(3)}


def guests(cfg=None, status='running', node='node1'):
    return [{'node': node, 'vmid': 9985, 'type': 'qemu', 'status': status, 'config': dict(cfg or FIXED)}]


def stores():
    return {sid: {'storeid': 'ocfsdata', 'guest_trim': False} for sid in ON}


def qemu(drives, state='ok', vmid=9985):
    return {'node1': {'state': state, 'error': None, 'vms': {vmid: drives}, 'more': False}}


AUTO = {f'scsi{k}': {'werror': None, 'rerror': None} for k in range(3)}
STOP = {f'scsi{k}': {'werror': 'stop', 'rerror': 'stop'} for k in range(3)}


def test_disks_whose_qemu_runs_without_the_policy_of_their_config_stay_listed():
    items, fix = D.disk_option_items(guests(), stores(), True, qemu(AUTO))
    (it,) = items
    assert (it['code'], it['severity'], it['storage'], it['count'], it['vmids']) == \
        ('disk_error_policy_restart', 'info', 'ocfsdata', 3, [9985])
    assert 'stopped and started' in it['message'] and 'reboot inside the guest applies nothing' in it['message']
    # nothing for the drive fix to change in its config
    assert fix == {'discard': {}, 'error_policy': {}}


def test_once_the_vm_was_stopped_and_started_nothing_is_listed():
    assert D.disk_option_items(guests(), stores(), True, qemu(STOP)) == ([], {'discard': {}, 'error_policy': {}})


def test_one_value_that_differs_is_enough():
    run = dict(STOP, scsi1={'werror': 'stop', 'rerror': None})
    (it,), _fix = D.disk_option_items(guests(), stores(), True, qemu(run))
    assert it['count'] == 1


@pytest.mark.parametrize('running', [
    None,                                        # no probe at all
    qemu(AUTO, state='unknown'),                 # its node not read
    qemu(AUTO, vmid=7),                          # the VM does not run there
    qemu({'scsi9': {'werror': None, 'rerror': None}}),   # its drives plugged in after the start
], ids=['none', 'unread', 'not-running', 'plugged-later'])
def test_where_it_cannot_be_told_nothing_is_claimed(running):
    assert D.disk_option_items(guests(), stores(), True, running)[0] == []


def test_without_pause_on_error_nothing_is_listed():
    assert D.disk_option_items(guests(), stores(), False, qemu(AUTO))[0] == []


def test_a_disk_without_a_policy_in_its_config_is_the_drive_fixs_as_before():
    cfg = dict(FIXED, scsi0='ocfsdata:9985/vm-9985-disk-0.qcow2,aio=native,size=1G')
    items, fix = D.disk_option_items(guests(cfg), stores(), True, qemu(AUTO))
    assert {i['code']: i['count'] for i in items} == {'disk_error_policy': 1, 'disk_error_policy_restart': 2}
    assert fix['error_policy'] == {9985: ['scsi0']}


def test_the_status_reads_it_from_the_probe_of_the_guests_node():
    probes = N.domain(pve='9.3.1', fw=N.cluster_fw())
    probes['node1']['qemu'] = qemu(AUTO)['node1']
    dom = dict(N.DOMAIN, managed=True, pause_on_error=True)
    res = E.health(dom, probes, storages=N.STORAGES, guests=guests())
    (it,) = [i for i in res['items'] if i['code'] == 'disk_error_policy_restart']
    assert it['vmids'] == [9985] and it['count'] == 3
    assert not [i for i in res['items'] if i['code'] == 'disk_error_policy']
    from pegaprox.background import ocfs2_health as H
    assert H.info_titles()['disk_error_policy_restart'] == 'guest disks run without the error policy of their config'


# --- the probe --------------------------------------------------------------------------------

def _cmdline(*args):
    return '\0'.join(args) + '\0'


# Proxmox VE 9: the policy on the device; the lab's VM before its stop and start had none
PVE9 = _cmdline('/usr/bin/kvm', '-id', '9985', '-name', 'g9985,debug-threads=on',
                '-blockdev', '{"driver":"qcow2","node-name":"drive-scsi2"}',
                '-device', 'scsi-hd,bus=virtioscsi2.0,channel=0,scsi-id=0,lun=2,drive=drive-scsi2,id=scsi2,'
                           'device_id=drive-scsi2,write-cache=on',
                '-device', 'scsi-hd,bus=virtioscsi0.0,channel=0,scsi-id=0,lun=0,drive=drive-scsi0,id=scsi0,'
                           'device_id=drive-scsi0,write-cache=on,rerror=stop,werror=stop')
# before Proxmox VE 9: the policy on the drive
PVE8 = _cmdline('/usr/bin/kvm', '-id', '101', '-drive',
                'file=/mnt/pve/ocfsdata/images/101/vm-101-disk-0.qcow2,if=none,id=drive-virtio0,aio=native,'
                'format=qcow2,cache=none,detect-zeroes=on,werror=stop,rerror=stop',
                '-device', 'virtio-blk-pci,drive=drive-virtio0,id=virtio0,bus=pci.0,addr=0xa')


def test_the_probe_reads_what_each_qemu_was_started_with(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    for vmid, pid, cmd in ((9985, 4242, PVE9), (101, 4243, PVE8), (102, 4244, _cmdline('/usr/bin/kvm', '-id', '7'))):
        node.f(f'run/qemu-server/{vmid}.pid', f'{pid}\n')
        node.f(f'proc/{pid}/cmdline', cmd)
    # a pid file whose process is gone
    node.f('run/qemu-server/103.pid', '4245\n')
    out = node.run(node.rooted(P.HEALTH_SCRIPT), timeout=120)
    q = P.parse_probe(out.stdout)['qemu']
    assert q['state'] == 'ok', q
    assert q['vms'] == {9985: {'scsi2': {'werror': None, 'rerror': None}, 'scsi0': {'werror': 'stop', 'rerror': 'stop'}},
                        101: {'virtio0': {'werror': 'stop', 'rerror': 'stop'}}}


def test_a_node_without_running_vms_lists_none(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    q = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT), timeout=120).stdout)['qemu']
    assert q['state'] == 'ok' and q['vms'] == {}


@pytest.mark.parametrize('line', ['drive 9985 scsi0 stop', 'drive 0 scsi0 stop stop', 'drive 1 efidisk0 - -',
                                  'drive 1 scsi0 STOP -', 'vm 1'])
def test_a_line_it_does_not_print_makes_the_part_unknown(line):
    assert P.parse_qemu({'state': 'ok', 'rc': 0, 'lines': [line]})['state'] == 'unknown'


def test_its_awk_is_posix_and_fits_into_the_quotes_of_the_script():
    # mawk before 20200717 reads {n,m} as the braces themselves
    assert not re.search(r'\{[0-9]+(,[0-9]*)?\}', P.QEMU_AWK)
    assert "'" not in P.QEMU_AWK
