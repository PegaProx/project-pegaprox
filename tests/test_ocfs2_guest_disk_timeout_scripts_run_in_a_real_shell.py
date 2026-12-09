"""The two shell scripts PegaProx hands a Linux guest through its agent
(core/ocfs2_guest_timeouts.py), run by a real POSIX sh on a made-up /sys and /etc.

The read script lists each SCSI disk with its timeout, the driver of its controller (the SCSI
host two levels up, as sysfs links it) and its model, and each virtio-blk disk, and ends with
its end line; it writes nothing. The write script takes two arguments, the timeout
and the udev match of the numbers below it, refuses anything but a number and such a match,
writes the udev rule for the virtual disks below the number in one go (no temporary file
stays) and raises the timeout of the virtual disks there now that are below it; a longer one
stays, and a disk passed through keeps its own. Without udevadm it still does its part.
shellcheck has nothing to say about either.

MK Dec 2026
"""
import os
import shutil
import subprocess

import pytest

from pegaprox.core import ocfs2_guest_timeouts as G

SH = shutil.which('dash') or shutil.which('sh')


def _disk(root, name, timeout=None, model=None, host=None, driver=None):
    """A disk in /sys/block; with a host, its device links into .../hostN/targetN:0:0/N:0:0:L
    as on a real kernel, and hostN/scsi_host/hostN/proc_name names the driver."""
    d = os.path.join(root, 'sys/block', name)
    if timeout is None:
        os.makedirs(d, exist_ok=True)
        return
    if host is None:
        dev = os.path.join(d, 'device')
        os.makedirs(dev, exist_ok=True)
    else:
        top = os.path.join(root, 'sys/devices', f'host{host}')
        dev = os.path.join(top, f'target{host}:0:0', f'{host}:0:0:{ord(name[-1]) - 97}')
        os.makedirs(dev, exist_ok=True)
        os.makedirs(os.path.join(top, 'scsi_host', f'host{host}'), exist_ok=True)
        with open(os.path.join(top, 'scsi_host', f'host{host}', 'proc_name'), 'w') as fh:
            fh.write(f'{driver}\n')
        os.makedirs(d, exist_ok=True)
        os.symlink(os.path.relpath(dev, d), os.path.join(d, 'device'))
    with open(os.path.join(dev, 'timeout'), 'w') as fh:
        fh.write(f'{timeout}\n')
    with open(os.path.join(dev, 'model'), 'w') as fh:
        fh.write(f'{model}\n')


@pytest.fixture
def guest(tmp_path):
    root = str(tmp_path / 'guest')
    _disk(root, 'sda', 30, 'QEMU HARDDISK   ', 2, 'virtio_scsi')
    _disk(root, 'sdb', 30, 'QEMU HARDDISK   ', 0, 'ahci')
    _disk(root, 'sdc', 60, 'ST4000NM0035    ')
    _disk(root, 'sdd', 600, 'QEMU HARDDISK   ', 2, 'virtio_scsi')
    _disk(root, 'vda')
    os.makedirs(os.path.join(root, 'etc'), exist_ok=True)
    binpath = str(tmp_path / 'bin')
    os.makedirs(binpath)
    for tool in ('cat', 'mkdir', 'mv', 'rm', 'printf'):
        src = shutil.which(tool)
        if src:
            os.symlink(src, os.path.join(binpath, tool))
    return root, binpath


def _here(script, root):
    return script.replace('/sys/block', f'{root}/sys/block').replace('/etc/udev/rules.d', f'{root}/etc/udev/rules.d')


def _sh(script, root, binpath, *args):
    return subprocess.run([SH, '-c', _here(script, root), 'pegaprox', *args], capture_output=True, text=True,
                          env={'PATH': binpath, 'LANG': 'C'}, timeout=30)


def _timeout(root, dev):
    with open(os.path.join(root, 'sys/block', dev, 'device/timeout')) as fh:
        return fh.read().strip()


def test_the_read_script_lists_the_disks_and_writes_nothing(guest):
    root, binpath = guest
    before = {p: os.stat(os.path.join(dp, p)).st_mtime_ns for dp, _d, fs in os.walk(root) for p in fs}
    out = _sh(G.READ_LINUX, root, binpath)
    assert out.returncode == 0, out.stderr
    assert out.stdout.splitlines() == ['scsi sda 30 virtio_scsi QEMU HARDDISK   ', 'scsi sdb 30 ahci QEMU HARDDISK   ',
                                       'scsi sdc 60 - ST4000NM0035    ', 'scsi sdd 600 virtio_scsi QEMU HARDDISK   ',
                                       'virtio vda', 'end']
    assert [(d['dev'], d['seconds'], d['kind'], d['driver']) for d in G.parse_linux(out.stdout)] == [
        ('sda', 30, 'virtio-scsi', 'virtio_scsi'), ('sdb', 30, 'scsi', 'ahci'), ('sdc', 60, 'other', None),
        ('sdd', 600, 'virtio-scsi', 'virtio_scsi'), ('vda', None, 'virtio', 'virtio_blk')]
    # only the SATA disk is judged: the VirtIO SCSI ones wait whatever their timeout
    assert G._verdict('linux', G.parse_linux(out.stdout), 180) == (False, '1 of 1 disk(s) give up after 30 s, below 180 s',
                                                                   30)
    after = {p: os.stat(os.path.join(dp, p)).st_mtime_ns for dp, _d, fs in os.walk(root) for p in fs}
    assert before == after


def test_a_disk_whose_timeout_cannot_be_read_says_so(guest):
    root, binpath = guest
    os.unlink(os.path.join(root, 'sys/block/sdb/device/timeout'))
    out = _sh(G.READ_LINUX, root, binpath)
    assert 'scsi sdb - ahci QEMU HARDDISK   ' in out.stdout.splitlines()
    disks = G.parse_linux(out.stdout)
    assert G._verdict('linux', disks, 180)[0] is False


def _write(root, binpath, n):
    return _sh(G.WRITE_LINUX, root, binpath, str(n), G.udev_below(n))


def test_the_write_script_writes_the_rule_and_raises_the_virtual_disks_below_only(guest):
    root, binpath = guest
    out = _write(root, binpath, 300)
    assert out.returncode == 0 and out.stdout.splitlines() == ['written'], (out.stdout, out.stderr)
    # sdd waits longer already and keeps it; sdc is a disk passed through
    assert [_timeout(root, d) for d in ('sda', 'sdb', 'sdc', 'sdd')] == ['300', '300', '60', '600']
    rules = os.path.join(root, 'etc/udev/rules.d')
    assert os.listdir(rules) == [os.path.basename(G.RULE_FILE)]
    with open(os.path.join(rules, os.path.basename(G.RULE_FILE))) as fh:
        text = fh.read().splitlines()
    assert text[0].startswith('# PegaProx')
    assert text[1] == ('ACTION=="add|change", SUBSYSTEM=="scsi", ATTR{type}=="0", ATTR{model}=="QEMU HARDDISK*", '
                       'ATTR{timeout}=="[0-9]|[1-9][0-9]|[1-2][0-9][0-9]", ATTR{timeout}="300"')
    # once more with another number: the same file, replaced whole
    assert _write(root, binpath, 240).returncode == 0
    with open(os.path.join(rules, os.path.basename(G.RULE_FILE))) as fh:
        assert fh.read().count('ATTR{timeout}="240"') == 1
    assert [_timeout(root, d) for d in ('sda', 'sdd')] == ['300', '600']


@pytest.mark.parametrize('arg', ['', '300; reboot', '-1', '3e2', '$(id)'])
def test_the_write_script_takes_a_number_and_nothing_else(guest, arg):
    root, binpath = guest
    out = _sh(G.WRITE_LINUX, root, binpath, arg, G.udev_below(300))
    assert out.returncode == 2 and out.stdout.startswith('refused')
    assert not os.path.exists(os.path.join(root, 'etc/udev'))
    assert _timeout(root, 'sda') == '30'


@pytest.mark.parametrize('match', ['', '*', '[0-9]"', '[0-9]", RUN+="/bin/sh', '$(id)', '1 2', '[0-9]\\', 'a|b'])
def test_the_write_script_takes_a_match_of_numbers_and_nothing_else(guest, match):
    root, binpath = guest
    out = _sh(G.WRITE_LINUX, root, binpath, '300', match)
    assert out.returncode == 2 and out.stdout.startswith('refused'), out.stdout
    assert not os.path.exists(os.path.join(root, 'etc/udev'))
    assert _timeout(root, 'sda') == '30'


def test_a_disk_that_takes_no_new_timeout_is_named(guest):
    root, binpath = guest
    os.chmod(os.path.join(root, 'sys/block/sdb/device/timeout'), 0o444)
    if os.access(os.path.join(root, 'sys/block/sdb/device/timeout'), os.W_OK):
        pytest.skip('running as root: a read-only file takes writes anyway')
    out = _write(root, binpath, 300)
    # a timeout file it cannot write is passed over by the -w test, and the read back names it
    assert out.returncode == 0
    assert G._verdict('linux', G.parse_linux(_sh(G.READ_LINUX, root, binpath).stdout), 300)[0] is False


def _shellcheck():
    return os.environ.get('SHELLCHECK') or shutil.which('shellcheck')


@pytest.mark.skipif(not _shellcheck(), reason='shellcheck is not installed')
def test_shellcheck_has_nothing_to_say(tmp_path):
    for name, text in (('read', G.READ_LINUX), ('write', G.WRITE_LINUX)):
        p = tmp_path / f'{name}.sh'
        p.write_text('#!/bin/sh\n' + text)
        out = subprocess.run([_shellcheck(), '-s', 'sh', str(p)], capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, (name, out.stdout)
