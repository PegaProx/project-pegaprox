"""The node script of the cetrafs datastores (core/cetrafs.NODE_SCRIPT) on a made-up node,
through a real bash: the check says what the node has of the device without touching it, up
writes the conf byte for byte and starts the unit, a stop that leaves the mount busy says who
holds it, and drop refuses while the datastore is mounted. What reaches the node is the request
on stdin; the script itself carries no value of the caller.

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import cetrafs
from _cetrafs_fakes import DEV, SID, UUID, FakeNode, have_bash

pytestmark = pytest.mark.skipif(not have_bash(), reason='no bash')

MP = f'/mnt/pve/{SID}'
CONF = f'/etc/pegaprox/cetrafs/{SID}.conf'
UNIT = f'pegaprox-cetrafs@{SID}.service'


@pytest.fixture
def node(tmp_path):
    n = FakeNode(tmp_path)
    os.unlink(n.path(CONF))
    # the node scripts are in place
    n.write(cetrafs.MOUNT_SCRIPT, '#!/bin/bash\n', 0o755)
    return n


def run(node, action, payload=''):
    r = node.script(cetrafs.NODE_SCRIPT, cetrafs.node_request(action, SID, payload))
    return cetrafs.node_result(r.returncode, r.stdout), r


def test_the_check_reads_the_device_its_volume_and_the_node_without_changing_anything(node):
    res, r = run(node, 'check', DEV)
    assert res['ok'], r.stdout + r.stderr
    assert res['facts'] == {'device': 'yes', 'kname': 'sdo', 'fstype': 'cetrafs', 'uuid': UUID, 'link': 'same',
                            'used_at': '-', 'mp': '-', 'conf': 'no', 'unit': 'inactive'}
    assert node.called('mount') == [] and node.called('modprobe') == [] and node.called('udevadm') == \
        ['info --query=property --name=/dev/sdo']
    assert not os.path.exists(node.path(CONF))


def test_the_check_tells_a_uuid_link_that_points_at_a_copy_of_the_lun(node):
    node.link(f'/dev/disk/by-uuid/{UUID}', '../../sdp')
    assert run(node, 'check', DEV)[0]['facts']['link'] == 'other'


def test_a_device_udev_knows_nothing_of_gets_one_more_look(node):
    os.unlink(node.path(f'/dev/disk/by-uuid/{UUID}'))
    node.set('udev-props', 'DEVNAME=/dev/sdo\n')
    node.set('udev-names', UUID)
    res, _r = run(node, 'check', DEV)
    assert [c.split()[0] for c in node.called('udevadm')] == ['info', 'trigger', 'settle', 'info']
    assert res['facts']['fstype'] == 'cetrafs' and res['facts']['link'] == 'same'


def test_the_check_says_a_missing_device_and_a_device_in_use(node):
    os.unlink(node.path(DEV))
    assert run(node, 'check', DEV)[0]['facts']['device'] == 'no'
    node.link(DEV, '../../sdo')
    node.set('mounts', '/mnt/pve/old1 cetrafs /dev/sdo\n')
    assert run(node, 'check', DEV)[0]['facts']['used_at'] == '/mnt/pve/old1'


def test_a_device_mounted_under_its_mapper_name_is_in_use_as_well(node):
    # the mount table lists a multipath map by its /dev/mapper name, not by dm-N
    node.link('/dev/mapper/mpatha', '../sdo')
    node.set('mounts', '/mnt/pve/old1 cetrafs /dev/mapper/mpatha\n/mnt/pve/other ext4 /dev/sdp\n')
    assert run(node, 'check', DEV)[0]['facts']['used_at'] == '/mnt/pve/old1'


@pytest.mark.parametrize('dev', ['/dev/sdb', '/dev/mapper/control', '/dev/disk/by-id/wwn-0x1/../../sdb',
                                 '/dev/disk/by-id/wwn-0x1;reboot'])
def test_the_node_refuses_a_device_path_once_more(node, dev):
    r = node.script(cetrafs.NODE_SCRIPT, f'check {SID}\n{dev}\n')
    assert cetrafs.node_result(r.returncode, r.stdout)['error_code'] == 'device-path'


def test_up_writes_the_conf_as_pegaprox_renders_it_and_starts_the_unit(node):
    conf = cetrafs.datastore_conf(SID, DEV, UUID)
    res, r = run(node, 'up', conf)
    assert res['ok'] and res['result'] == 'mounted', r.stdout + r.stderr
    assert node.read(CONF) == conf
    assert os.stat(node.path(CONF)).st_mode & 0o777 == 0o644
    assert node.called('systemctl') == [f'enable {UNIT}', f'start {UNIT}', ]
    assert [MP, 'cetrafs', '/dev/sdo'] in node.mounts()


@pytest.mark.parametrize('conf', [
    cetrafs.datastore_conf(SID, DEV, UUID).replace(f'STORAGE={SID}', 'STORAGE=other1'),
    cetrafs.datastore_conf(SID, DEV, UUID).replace(f'MOUNTPOINT={MP}', 'MOUNTPOINT=/'),
    cetrafs.datastore_conf(SID, DEV, UUID) + 'OPTIONS=ro\n',
    cetrafs.datastore_conf(SID, DEV, UUID).replace(f'UUID={UUID}\n', ''),
    cetrafs.datastore_conf(SID, DEV, UUID).replace(DEV, '/dev/sdb'),
    cetrafs.datastore_conf(SID, DEV, UUID) + f'DEVICE={DEV}\n',
])
def test_up_writes_no_conf_that_is_not_the_datastores(node, conf):
    res, _r = run(node, 'up', conf)
    assert res['error_code'] == 'conf-invalid'
    assert not os.path.exists(node.path(CONF)) and node.called('systemctl') == []


def test_up_without_the_node_scripts_writes_nothing(node):
    os.unlink(node.path(cetrafs.MOUNT_SCRIPT))
    res, _r = run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    assert res['error_code'] == 'bundle-missing' and not os.path.exists(node.path(CONF))


def test_a_unit_that_does_not_mount_says_so_with_its_journal(node):
    node.flag('start-fail')
    res, _r = run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    assert res['error_code'] == 'start-failed'
    assert res['log'] and 'not mounted' in res['log'][0]


def test_a_stop_that_leaves_the_mount_busy_names_who_holds_it(node):
    run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    node.flag('busy')
    res, _r = run(node, 'stop')
    assert res['error_code'] == 'still-mounted'
    assert any('qemu-system-x86' in h for h in res['holders'])
    assert [MP, 'cetrafs', '/dev/sdo'] in node.mounts()
    assert all(not c.startswith('kill') for c in node.called('systemctl'))
    assert node.called('fuser') == [f'-vm {MP}']


def test_a_busy_stop_of_an_active_unit_leaves_the_unmount_to_its_execstop(node):
    # the unit's ExecStop waits 90 s for a busy mount; a second unmount from the node script
    # waited as long again and the step ran past its deadline on a real node
    node.write(cetrafs.MOUNT_SCRIPT, '#!/bin/bash\n[ "$1" = stop ] && exec umount "/mnt/pve/$2"\n', 0o755)
    run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    node.flag('busy')
    res, _r = run(node, 'stop')
    assert res['error_code'] == 'still-mounted' and res['holders']
    assert node.called('umount') == []
    assert f'stop {UNIT}' in node.called('systemctl')


def test_a_stop_after_a_busy_one_unmounts_once_nothing_holds_the_mount(node):
    # the busy stop left the unit failed, and systemd runs no ExecStop for it again
    node.write(cetrafs.MOUNT_SCRIPT, '#!/bin/bash\n[ "$1" = stop ] && exec umount "/mnt/pve/$2"\n', 0o755)
    run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    node.flag('busy')
    assert run(node, 'stop')[0]['error_code'] == 'still-mounted'
    node.flag('busy', on=False)
    res, _r = run(node, 'stop')
    assert res['result'] == 'stopped' and node.mounts() == []
    assert f'reset-failed {UNIT}' in node.called('systemctl')
    assert all(not ({'-l', '-f', '--lazy', '--force'} & set(c.split())) for c in node.called('umount'))
    assert run(node, 'drop')[0]['result'] == 'dropped'


def test_a_stop_then_a_drop_take_the_datastore_off_the_node(node):
    run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    assert run(node, 'stop')[0]['result'] == 'stopped'
    assert run(node, 'drop')[0]['result'] == 'dropped'
    assert not os.path.exists(node.path(CONF))
    assert f'disable {UNIT}' in node.called('systemctl')
    assert node.mounts() == []


def test_drop_refuses_while_the_datastore_is_mounted(node):
    run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    res, _r = run(node, 'drop')
    assert res['error_code'] == 'mounted'
    assert os.path.exists(node.path(CONF)) and f'disable {UNIT}' not in node.called('systemctl')


@pytest.mark.parametrize('first', ['up bundle', 'check ../x', 'stop a', 'drop san1 extra', 'reboot san1', '',
                                   'stop san1;id'])
def test_a_request_the_script_does_not_know_does_nothing(node, first):
    r = node.script(cetrafs.NODE_SCRIPT, first + '\n')
    res = cetrafs.node_result(r.returncode, r.stdout)
    assert res['error_code'] in ('bad-id', 'no-request'), r.stdout
    assert node.called('systemctl') == []


def test_the_request_is_checked_before_it_goes_out():
    for action, sid, payload in (('reboot', SID, ''), ('stop', 'bundle', ''), ('check', SID, '/dev/sdb'),
                                 ('stop', '../x', '')):
        with pytest.raises(ValueError):
            cetrafs.node_request(action, sid, payload)
    assert SID not in cetrafs.NODE_SCRIPT and DEV not in cetrafs.NODE_SCRIPT


OTHER = '0f0f0f0f-1111-2222-3333-444444444444'


def test_a_failed_start_with_another_volume_at_the_mount_point_is_no_mount(node):
    # the mount helper refused it (another volume sits there): that refusal must not read as done
    node.write(CONF, cetrafs.datastore_conf(SID, DEV, UUID))
    node.flag('start-fail')
    node.set('mounts', f'{MP} cetrafs /dev/sdp\n')
    node.set('udev-props', f'ID_FS_TYPE=cetrafs\nID_FS_UUID={OTHER}\n')
    res, r = run(node, 'start')
    assert res['error_code'] == 'start-failed', r.stdout + r.stderr


def test_a_failed_start_with_the_volume_of_the_conf_mounted_is_a_mount(node):
    # systemctl said no, but the volume of the conf is there (a start that timed out after mounting)
    node.write(CONF, cetrafs.datastore_conf(SID, DEV, UUID))
    node.flag('start-fail')
    node.set('mounts', f'{MP} cetrafs /dev/sdo\n')
    node.set('udev-props', f'ID_FS_TYPE=cetrafs\nID_FS_UUID={UUID.upper()}\n')
    res, r = run(node, 'start')
    assert res['ok'] and res['result'] == 'mounted', r.stdout + r.stderr


@pytest.mark.parametrize('state', ['deactivating', 'activating'])
def test_a_busy_stop_of_a_unit_on_its_way_leaves_the_unmount_to_systemd(node, state):
    # systemctl stop ran or finished the ExecStop of such a unit itself: a second unmount from
    # here waited its 90 s again, past the deadline of the step
    node.write(cetrafs.MOUNT_SCRIPT, '#!/bin/bash\n[ "$1" = stop ] && exec umount "/mnt/pve/$2"\n', 0o755)
    run(node, 'up', cetrafs.datastore_conf(SID, DEV, UUID))
    node.set(f'units/{UNIT}.active', state)
    node.flag('busy')
    res, _r = run(node, 'stop')
    assert res['error_code'] == 'still-mounted' and node.called('umount') == []


def test_a_start_that_did_nothing_with_another_volume_mounted_is_no_mount(node):
    # the unit ran already, mounted from an earlier conf of this id: systemctl start does nothing
    # and says yes, while another volume than the conf's sits at the mount point
    node.write(CONF, cetrafs.datastore_conf(SID, DEV, UUID))
    node.set('mounts', f'{MP} cetrafs /dev/sdp\n')
    node.set('udev-props', f'ID_FS_TYPE=cetrafs\nID_FS_UUID={OTHER}\n')
    res, r = run(node, 'start')
    assert res['error_code'] == 'start-failed' and not res['ok'], r.stdout + r.stderr
    assert 'another cetrafs volume than the one of the conf is mounted' in r.stdout


def test_a_start_systemd_said_yes_to_counts_when_no_uuid_can_be_compared(node):
    # udev names no UUID of the source (yet): nothing says another volume is there
    node.write(CONF, cetrafs.datastore_conf(SID, DEV, UUID))
    node.set('udev-props', 'ID_FS_TYPE=cetrafs\n')
    res, r = run(node, 'start')
    assert res['ok'] and res['result'] == 'mounted', r.stdout + r.stderr
    # a failed start without a UUID to compare is no mount
    node.flag('start-fail')
    node.set('mounts', f'{MP} cetrafs /dev/sdo\n')
    res, r = run(node, 'start')
    assert res['error_code'] == 'start-failed', r.stdout + r.stderr
