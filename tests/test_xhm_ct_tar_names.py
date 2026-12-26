"""The names in a container's tarball on a move between Proxmox VE and Incus (core/xhm_incus_ct.py
over core/incus_tarball.py), both ways: a name that is absolute or climbs with '..', one that
lies behind a symlink, a symlink or a hard link out of the tree and a block device are
refused before anything of the guest is made, and the move leaves nothing behind (no spool,
no import, no template, no temporary backup). The tarballs here are hostile on purpose.

MK Dec 2026 (#542, phase 4a)
"""
import io
import os
import tarfile

import pytest

import _incus_fake_tar
from _incus_fake_tar import default_rootfs, entry
from _xhm_ct_env import (imports, incus, lab, make_task, pve, quick, run, stopped, tar_of,  # noqa: F401
                         vzdump_gives)
from pegaprox.core.incus_backups import exports_running

HEAD = [('./etc/vzdump/pct.conf', 'file', 0, 0, b'arch: amd64\n'), ('.', 'dir', 0, 0, b''),
        ('./etc', 'dir', 0, 0, b'')]
TEMPLATES = '/var/lib/vz/template/cache/'


@pytest.mark.parametrize('rows,said', [
    ([('./../escape', 'file', 0, 0, b'x')], 'climbs with ..'),
    ([('./etc/../../escape', 'file', 0, 0, b'x')], 'climbs with ..'),
    ([('/etc/cron.d/evil', 'file', 0, 0, b'* * * * * root id')], 'absolute'),
    ([('./bin', 'symlink', 0, 0, '../../../../usr/bin')], 'symlink out of the tree'),
    ([('./etc/alt', 'symlink', 0, 0, '/etc'), ('./etc/alt/passwd', 'file', 0, 0, b'x')], 'behind a symlink'),
    ([('./shadow', 'hardlink', 0, 0, '../../etc/shadow')], 'hardlink to what the tree does not hold'),
    ([('./shadow', 'hardlink', 0, 0, '/etc/shadow')], 'hardlink to what the tree does not hold'),
    ([('./dev/sda', 'block', 0, 0, b'')], 'block device'),
])
def test_a_hostile_vzdump_is_refused_and_nothing_reaches_incus(incus, lab, pve, quick, tmp_path, rows, said):
    pve.add_ct(200, node='pve2', hostname='web9')
    vzdump_gives(pve, tar_of(HEAD + rows))
    t = run(make_task(tmp_path, 'pve_to_incus', 200, source_node='pve2', target_member='incus-2',
                      network_map={'vmbr0': 'incusbr0'}))
    assert t.status == 'failed' and said in t.error, t.error
    assert imports(lab) == [] and ('default', 'web9') not in lab.instances
    assert not os.path.exists(t.scratch) and 200 in pve.guests


def test_a_file_before_the_root_of_the_dump_is_refused(incus, lab, pve, quick, tmp_path):
    pve.add_ct(200, node='pve2', hostname='web9')
    vzdump_gives(pve, tar_of([('./etc/vzdump/pct.conf', 'file', 0, 0, b''), ('./etc/passwd', 'file', 0, 0, b'x'),
                              ('.', 'dir', 0, 0, b'')]))
    t = run(make_task(tmp_path, 'pve_to_incus', 200, source_node='pve2', target_member='incus-2',
                      network_map={'vmbr0': 'incusbr0'}))
    assert t.status == 'failed' and "'etc/passwd' comes before the root" in t.error, t.error
    assert imports(lab) == []


def test_what_vzdump_puts_in_front_of_the_root_is_not_the_guests(incus, lab, pve, quick, tmp_path):
    pve.add_ct(200, node='pve2', hostname='web9', rootfs=[entry('etc', 'dir'), entry('etc/hostname', data=b'w\n')])
    t = run(make_task(tmp_path, 'pve_to_incus', 200, source_node='pve2', target_member='incus-2',
                      network_map={'vmbr0': 'incusbr0'}))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert sorted(e['name'] for e in lab.instance('web9')['_content']) == ['etc', 'etc/hostname']


def _hostile_backup(monkeypatch, members):
    """Backups the fake writes get `members` (TarInfo, data) appended, uncompressed."""
    real = _incus_fake_tar.write_backup

    def write(path, index, content, compression='gzip'):
        real(path, index, content, 'none')
        with tarfile.open(path, 'a', format=tarfile.PAX_FORMAT) as tar:
            for ti, data in members:
                tar.addfile(ti, io.BytesIO(data) if data else None)
        return os.path.getsize(path)
    monkeypatch.setattr(_incus_fake_tar, 'write_backup', write)


def _member(name, kind=tarfile.REGTYPE, data=b'', link=''):
    ti = tarfile.TarInfo(name)
    ti.type, ti.size, ti.linkname = kind, len(data), link
    return ti, data


@pytest.mark.parametrize('extra,appended,said', [
    ([entry('../../escape', data=b'x')], [], 'climbs with ..'),
    ([entry('evil', 'symlink', link='../../../../etc')], [], 'symlink out of the tree'),
    ([entry('alt', 'symlink', link='/etc'), entry('alt/passwd', data=b'x')], [], 'behind a symlink'),
    ([entry('h', 'hardlink', link='../../../etc/shadow')], [], 'hardlink to what the tree does not hold'),
    ([], [_member('/etc/cron.d/evil', data=b'* * * * * root id')], 'absolute'),
    ([], [_member('backup/container/rootfs/dev/sda', tarfile.BLKTYPE)], 'block device'),
    ([], [_member('etc/evil', data=b'x')], 'outside backup/'),
])
def test_a_hostile_incus_export_is_refused_and_nothing_reaches_pve(incus, lab, pve, quick, tmp_path, monkeypatch,
                                                                   extra, appended, said):
    vmid = stopped(lab, incus, 'web1')
    lab.set_rootfs('web1', default_rootfs('web1') + extra)
    if appended:
        _hostile_backup(monkeypatch, appended)
    t = run(make_task(tmp_path, 'incus_to_pve', vmid, target_node='pve3', storage='local-lvm',
                      network_map={'incusbr0': 'vmbr0'}))
    assert t.status == 'failed' and said in t.error, t.error
    assert not [g for g in pve.guests.values() if g['type'] == 'lxc']
    assert not [p for (_n, p) in pve.files if p.startswith(TEMPLATES)]
    assert lab.instance('web1')['_backups'] == {} and exports_running() == 0
