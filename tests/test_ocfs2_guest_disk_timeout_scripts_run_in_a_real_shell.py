"""The two shell scripts PegaProx hands a Linux guest through its agent
(core/ocfs2_guest_timeouts.py), run by a real POSIX sh on a made-up /sys and /etc.

The read script lists each SCSI disk with its timeout and model and each virtio-blk disk, and
ends with its end line; it writes nothing. The write script takes two arguments, the timeout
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


def _disk(root, name, timeout=None, model=None):
    d = os.path.join(root, 'sys/block', name)
    os.makedirs(os.path.join(d, 'device') if timeout is not None else d, exist_ok=True)
    if timeout is not None:
        with open(os.path.join(d, 'device/timeout'), 'w') as fh:
            fh.write(f'{timeout}\n')
        with open(os.path.join(d, 'device/model'), 'w') as fh:
            fh.write(f'{model}\n')


@pytest.fixture
def guest(tmp_path):
    root = str(tmp_path / 'guest')
    _disk(root, 'sda', 30, 'QEMU HARDDISK   ')
    _disk(root, 'sdb', 30, 'QEMU HARDDISK   ')
    _disk(root, 'sdc', 60, 'ST4000NM0035    ')
    _disk(root, 'sdd', 600, 'QEMU HARDDISK   ')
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
    assert out.stdout.splitlines() == ['scsi sda 30 QEMU HARDDISK   ', 'scsi sdb 30 QEMU HARDDISK   ',
                                       'scsi sdc 60 ST4000NM0035    ', 'scsi sdd 600 QEMU HARDDISK   ',
                                       'virtio vda', 'end']
    assert [(d['dev'], d['seconds'], d['kind']) for d in G.parse_linux(out.stdout)] == [
        ('sda', 30, 'scsi'), ('sdb', 30, 'scsi'), ('sdc', 60, 'other'), ('sdd', 600, 'scsi'), ('vda', None, 'virtio')]
    after = {p: os.stat(os.path.join(dp, p)).st_mtime_ns for dp, _d, fs in os.walk(root) for p in fs}
    assert before == after


def test_a_disk_whose_timeout_cannot_be_read_says_so(guest):
    root, binpath = guest
    os.unlink(os.path.join(root, 'sys/block/sdb/device/timeout'))
    out = _sh(G.READ_LINUX, root, binpath)
    assert 'scsi sdb - QEMU HARDDISK   ' in out.stdout.splitlines()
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
