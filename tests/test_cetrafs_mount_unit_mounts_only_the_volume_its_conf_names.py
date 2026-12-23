"""pegaprox-cetrafs@<storeid> (packaging/cetrafs/cetrafs-mount) on a made-up node, through a
real bash: the start mounts only the volume its conf names, on the device the conf names,
always with nofilelock, and a mount that is there already is done; the stop unmounts without
-l or -f, never kills, and leaves a busy mount mounted with its holders listed.

The node is a directory with stub commands (tests/_cetrafs_fakes.py); the script takes its
root and its commands from PEGAPROX_CETRAFS_ROOT and PEGAPROX_CETRAFS_PATH, which no unit
sets, and PEGAPROX_CETRAFS_WAIT=0 so a missing device gives up at once.

MK Dec 2026
"""
import os
import re

import pytest

from pegaprox.core import cetrafs
from _cetrafs_fakes import DEV, MOUNT_SCRIPT, SID, UUID, FakeNode, have_bash

pytestmark = pytest.mark.skipif(not have_bash(), reason='no bash')

MP = f'/mnt/pve/{SID}'
CONF = f'etc/pegaprox/cetrafs/{SID}.conf'


@pytest.fixture
def node(tmp_path):
    return FakeNode(tmp_path)


def test_a_start_mounts_the_device_of_the_conf_with_nofilelock_and_loads_the_module(node):
    r = node.mount_script('start')
    assert r.returncode == 0, r.stdout + r.stderr
    assert node.called('mount') == [f'-t cetrafs -o nofilelock -- {DEV} {MP}']
    assert node.called('modprobe') == ['cetrafs']
    assert [MP, 'cetrafs', DEV] in node.mounts()
    assert f'mounted {DEV} on {MP}' in r.stdout


def test_a_loaded_module_is_not_loaded_again(node):
    node.write('sys/module/cetrafs/version', '0.11.1\n')
    assert node.mount_script('start').returncode == 0
    assert node.called('modprobe') == []


def test_a_mount_that_is_there_already_is_done_and_not_mounted_twice(node):
    node.set('mounts', f'{MP} cetrafs /dev/sdo\n')
    r = node.mount_script('start')
    assert r.returncode == 0, r.stdout
    assert 'mounted already' in r.stdout
    assert node.called('mount') == [] and node.called('modprobe') == []


@pytest.mark.parametrize('row', [f'{MP} ext4 /dev/sdb', f'{MP} cetrafs /dev/sdp'])
def test_something_else_on_the_mountpoint_is_left_alone_and_refused(node, row):
    node.set('mounts', row + '\n')
    r = node.mount_script('start')
    assert r.returncode == 1
    assert 'stays as it is' in r.stdout
    assert node.called('mount') == [] and node.called('umount') == []


def test_a_volume_whose_uuid_is_on_another_device_is_not_mounted(node):
    # a copy of the LUN (an array snapshot) carries the same volume UUID
    node.link(f'/dev/disk/by-uuid/{UUID}', '../../sdp')
    r = node.mount_script('start')
    assert r.returncode == 1
    assert 'is on /dev/sdp, not on' in r.stdout
    assert node.called('mount') == [] and node.called('modprobe') == []


def test_a_device_udev_names_no_volume_for_gets_one_more_look_and_is_refused_without_it(node):
    import os
    os.unlink(node.path(f'/dev/disk/by-uuid/{UUID}'))
    r = node.mount_script('start')
    assert r.returncode == 1
    assert 'udev names none with that UUID' in r.stdout and 'mkfs.cetra' in r.stdout
    assert [c.split()[0] for c in node.called('udevadm')] == ['trigger', 'settle']
    assert node.called('mount') == []


def test_a_volume_udev_names_after_its_look_is_mounted(node):
    import os
    os.unlink(node.path(f'/dev/disk/by-uuid/{UUID}'))
    node.set('udev-names', UUID)
    r = node.mount_script('start')
    assert r.returncode == 0, r.stdout
    assert node.called('mount') == [f'-t cetrafs -o nofilelock -- {DEV} {MP}']


def test_a_device_that_does_not_show_up_gives_up_and_mounts_nothing(node):
    import os
    os.unlink(node.path(DEV))
    r = node.mount_script('start')
    assert r.returncode == 1
    assert f'{DEV} did not show up within 0s' in r.stdout
    assert node.called('mount') == [] and node.called('modprobe') == []


def test_a_module_that_does_not_load_stops_the_start(node):
    node.flag('modprobe-fail')
    r = node.mount_script('start')
    assert r.returncode == 1 and 'module could not be loaded' in r.stdout
    assert node.called('mount') == []


def test_a_failed_mount_says_why(node):
    node.flag('mount-fail')
    r = node.mount_script('start')
    assert r.returncode == 1 and 'failed (exit 32)' in r.stdout and 'bad superblock' in r.stdout


def _conf(**over):
    lines = {'FORMAT': '1', 'STORAGE': SID, 'DEVICE': DEV, 'UUID': UUID, 'MOUNTPOINT': MP}
    lines.update(over)
    return ''.join(f'{k}={v}\n' for k, v in lines.items() if v is not None)


@pytest.mark.parametrize('text,why', [
    (_conf(STORAGE='other1'), 'another datastore'),
    (_conf(MOUNTPOINT='/mnt/pve/other1'), 'mountpoint other than'),
    (_conf(DEVICE='/dev/sdb'), 'not one'),
    (_conf(DEVICE='/dev/disk/by-id/wwn-0x1/../../sdb'), 'not one'),
    (_conf(DEVICE='/dev/mapper/control'), 'none'),
    (_conf(UUID='42a939d3'), 'not one'),
    (_conf(FORMAT='2'), 'not one'),
    (_conf(UUID=None), 'has no UUID'),
    (_conf() + 'OPTIONS=nofilelock,ro\n', 'which this version does not know'),
    (_conf() + f'UUID={UUID}\n', 'twice'),
    (_conf() + 'no key here\n', 'no KEY=value'),
    (_conf(DEVICE=DEV + ' ; reboot'), 'not one'),
])
def test_a_conf_that_is_not_what_pegaprox_writes_mounts_nothing(node, text, why):
    node.write(CONF, text)
    r = node.mount_script('start')
    assert r.returncode == 1, r.stdout
    assert why in r.stdout, r.stdout
    assert node.called('mount') == [] and node.called('modprobe') == [] and node.called('udevadm') == []


def test_the_conf_pegaprox_renders_is_one_the_script_takes(node):
    assert node.read(CONF) == cetrafs.datastore_conf(SID, DEV, UUID)
    assert node.mount_script('start').returncode == 0


def test_a_missing_or_linked_conf_mounts_nothing(node):
    import os
    os.unlink(node.path(CONF))
    assert node.mount_script('start').returncode == 1
    node.write('tmp/elsewhere.conf', _conf())
    os.symlink(node.path('tmp/elsewhere.conf'), node.path(CONF))
    r = node.mount_script('start')
    assert r.returncode == 1 and 'is missing' in r.stdout
    assert node.called('mount') == []


@pytest.mark.parametrize('sid', ['bundle', 'a', '../x', '-rf', 'san 1', 'x' * 70, '', 'San1'])
def test_an_id_that_is_no_datastore_id_is_refused_before_anything(node, sid):
    r = node.mount_script('start', sid)
    assert r.returncode == 2
    assert node.called('mount') == [] and node.called('findmnt') == []


# --- the stop --------------------------------------------------------------------------------

def test_a_stop_unmounts_without_lazy_or_force(node):
    node.set('mounts', f'{MP} cetrafs /dev/sdo\n')
    r = node.mount_script('stop')
    assert r.returncode == 0, r.stdout
    assert node.called('umount') == [f'-- {MP}']
    assert node.mounts() == []


def test_a_busy_mount_stays_mounted_its_holders_are_listed_and_nothing_is_killed(node):
    node.set('mounts', f'{MP} cetrafs /dev/sdo\n')
    node.flag('busy')
    r = node.mount_script('stop')
    assert r.returncode == 1
    assert 'still busy, it stays mounted' in r.stdout and 'qemu-system-x86' in r.stdout
    assert node.mounts() == [[MP, 'cetrafs', '/dev/sdo']]
    assert node.called('fuser') == [f'-vm {MP}']
    for args in node.called('umount'):
        assert not re.search(r'(^| )(-l|-f|--lazy|--force|-lf|-fl)( |$)', args), args


def _timed(node):
    """A timeout that writes when it was called and with what, then runs the real one."""
    path = f'{node.bin}/timeout'
    with open(path, 'w') as fh:
        fh.write('#!/bin/bash\necho "$(date +%s.%N) $*" >> "$CALLS/timeout"\nexec /usr/bin/timeout "$@"\n')
    os.chmod(path, 0o755)


def _limit(args):
    """(seconds, kill grace) of a timeout call: timeout -k K N cmd..."""
    w = args.split()
    return int(w[2]), int(w[1])


def test_a_busy_stop_with_its_holders_listed_ends_before_systemd_gives_up_on_it(node):
    # the unit kills ExecStop after TimeoutStopSec: an unmount that hangs late in the stop must
    # not run past it, or the holders of the busy mount are never listed. Every try may only
    # take what is left of the stop's time (a few seconds at the end), and the stop's own time,
    # its last try and the listing together stay inside TimeoutStopSec
    _timed(node)
    node.set('mounts', f'{MP} cetrafs /dev/sdo\n')
    node.flag('busy')
    wait = 4
    r = node.mount_script('stop', PEGAPROX_CETRAFS_WAIT=str(wait))
    assert r.returncode == 1 and 'still busy, it stays mounted' in r.stdout, r.stdout
    calls = [ln.split(' ', 1) for ln in node.called('timeout')]
    tries = [(float(t), _limit(a)) for t, a in calls if ' umount ' in f' {a} ']
    listing = [_limit(a) for _t, a in calls if ' fuser ' in f' {a} ']
    assert len(tries) >= 2 and len(listing) == 1, calls
    start = tries[0][0]
    # how far past its own time the stop's last try can reach, measured on this run
    over = max(t - start + n + k for t, (n, k) in tries) - wait
    assert over <= 11, tries
    with open(MOUNT_SCRIPT) as fh:
        stop_for = int(re.search(r'^STOP_FOR=(\d+)$', fh.read(), re.M).group(1))
    unit = os.path.join(os.path.dirname(MOUNT_SCRIPT), 'pegaprox-cetrafs@.service')
    with open(unit) as fh:
        stop_sec = int(re.search(r'^TimeoutStopSec=(\d+)$', fh.read(), re.M).group(1))
    n, k = listing[0]
    # the default stop: its time, the last try past it, the pause between tries, the listing
    assert stop_for + over + 3 + n + k < stop_sec, (stop_for, over, n, k, stop_sec)


def test_a_stop_without_a_cetrafs_mount_unmounts_nothing(node):
    node.set('mounts', f'{MP} ext4 /dev/sdb\n')
    r = node.mount_script('stop')
    assert r.returncode == 0 and 'is not mounted' in r.stdout
    assert node.called('umount') == []


def test_the_script_never_forces_an_unmount_or_kills_a_process():
    with open(MOUNT_SCRIPT) as fh:
        code = '\n'.join(ln for ln in fh.read().splitlines() if not ln.lstrip().startswith('#'))
    assert 'umount -l' not in code and 'umount -f' not in code and '--lazy' not in code
    assert not re.search(r'\b(kill|pkill|killall)\b', code)
    assert 'fuser -k' not in code and '-o nofilelock' in code
