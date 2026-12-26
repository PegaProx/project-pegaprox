"""The owners of a container's files on a move between Proxmox VE and Incus (core/xhm_incus_ct.py).

An Incus 7.0.2 tarball holds the guest's own ids, 0-based (lab: web1's rootfs 0/0, 0/42,
998/998; the writer takes them back from the disk's id map). An unprivileged PVE CT keeps its
files under host ids (guest id + 100000) and PVE maps them on the way in and out: vzdump runs
tar inside the CT's user namespace, so its dump holds the guest's ids too, and pct create
maps a template's ids to the host's. A dump that holds the host ids instead (the other shape)
has them taken back to the guest's; a rootfs with ids past 65535 passed as it is would give
the files to nobody inside, on either side, and is refused.

MK Dec 2026 (#542, phase 4a)
"""
import os

import pytest

from _incus_fake_tar import default_rootfs, entry
from _xhm_ct_env import (imports, incus, lab, make_task, owners, pve, quick, run, stopped,  # noqa: F401
                         tar_of, vzdump_gives)

NET = {'vmbr0': 'incusbr0'}
ROOTFS = [entry('etc', 'dir'), entry('etc/hostname', data=b'web9\n'),
          entry('etc/shadow', data=b'root:*:20000::::::\n', mode=0o640, gid=42),
          entry('srv', 'dir', uid=998, gid=998), entry('srv/www', data=b'<html/>', uid=33, gid=33),
          entry('home', 'dir'), entry('home/u', 'dir', uid=1000, gid=1000),
          entry('home/u/.profile', data=b'x', uid=1000, gid=1000)]


def _to_incus(pve, tmp_path, **kw):
    pve.add_ct(200, node='pve2', hostname='web9', rootfs=kw.pop('rootfs', ROOTFS))
    return run(make_task(tmp_path, 'pve_to_incus', 200, source_node='pve2', target_member='incus-2',
                         network_map=NET))


def _ids(entries):
    return {name: (uid, gid) for name, (_k, uid, gid, _l, _d) in owners(entries).items()}


@pytest.mark.parametrize('shifted', [False, True])
def test_the_guests_ids_reach_incus_from_either_shape_of_a_vzdump(incus, lab, pve, quick, tmp_path, shifted):
    pve.vzdump_shifted = shifted
    t = _to_incus(pve, tmp_path)
    assert t.status == 'completed', (t.error, t.log_lines)
    assert pve.guests[200]['dumps'] == [{'mode': 'stop', 'shifted': shifted}]
    assert _ids(lab.instance('web9')['_content']) == _ids(ROOTFS)
    assert any('holds the ids of the host' in line for line in t.log_lines) is shifted


def test_a_host_id_inside_a_dump_of_guest_ids_is_refused_not_passed_on(incus, lab, pve, quick, tmp_path):
    rows = [('./etc/vzdump/pct.conf', 'file', 0, 0, b'arch: amd64\n'), ('.', 'dir', 0, 0, b''),
            ('./etc', 'dir', 0, 0, b''), ('./etc/shadow', 'file', 100000, 100042, b's')]
    pve.add_ct(200, node='pve2', hostname='web9')
    vzdump_gives(pve, tar_of(rows))
    t = run(make_task(tmp_path, 'pve_to_incus', 200, source_node='pve2', target_member='incus-2', network_map=NET))
    assert t.status == 'failed' and 'etc/shadow is owned by 100000:100042, past 65535' in t.error, t.error
    assert imports(lab) == [] and ('default', 'web9') not in lab.instances and not os.path.exists(t.scratch)


def test_an_id_outside_the_map_of_a_host_id_dump_is_the_nobody_the_guest_sees(incus, lab, pve, quick, tmp_path):
    rows = [('./etc/vzdump/pct.conf', 'file', 0, 0, b'arch: amd64\n'), ('.', 'dir', 100000, 100000, b''),
            ('./etc', 'dir', 100000, 100000, b''), ('./etc/shadow', 'file', 100000, 100042, b's'),
            ('./lost', 'file', 0, 5, b'a host file the CT cannot map')]
    pve.add_ct(200, node='pve2', hostname='web9')
    vzdump_gives(pve, tar_of(rows))
    t = run(make_task(tmp_path, 'pve_to_incus', 200, source_node='pve2', target_member='incus-2', network_map=NET))
    assert t.status == 'completed', (t.error, t.log_lines)
    got = _ids(lab.instance('web9')['_content'])
    assert got['etc/shadow'] == (0, 42) and got['lost'] == (65534, 65534)
    assert any('2 owner id(s) outside the id map' in line for line in t.log_lines)


@pytest.mark.parametrize('root', [(1000, 1000), (0, 100000), (165536, 165536)])
def test_a_dump_whose_root_is_of_neither_shape_is_refused(incus, lab, pve, quick, tmp_path, root):
    rows = [('.', 'dir', root[0], root[1], b''), ('./etc', 'dir', 0, 0, b'')]
    pve.add_ct(200, node='pve2', hostname='web9')
    vzdump_gives(pve, tar_of(rows))
    t = run(make_task(tmp_path, 'pve_to_incus', 200, source_node='pve2', target_member='incus-2', network_map=NET))
    assert t.status == 'failed' and f'its root is owned by {root[0]}:{root[1]}' in t.error, t.error
    assert imports(lab) == []


def test_the_ids_of_an_incus_tarball_reach_pve_as_they_are(incus, lab, pve, quick, tmp_path):
    vmid = stopped(lab, incus, 'web1')
    lab.set_rootfs('web1', ROOTFS)
    t = run(make_task(tmp_path, 'incus_to_pve', vmid, target_node='pve3', storage='local-lvm',
                      network_map={'incusbr0': 'vmbr0'}))
    assert t.status == 'completed', (t.error, t.log_lines)
    g = pve.guests[t.target_vmid]
    assert _ids(g['rootfs']) == _ids(ROOTFS) and g['ids_out_of_range'] == []
    assert g['config']['unprivileged'] == '1'


@pytest.mark.parametrize('uid', [65536, 1000000])
def test_an_incus_rootfs_with_ids_past_the_pve_map_is_refused_before_any_ct(incus, lab, pve, quick, tmp_path, uid):
    vmid = stopped(lab, incus, 'web1')
    lab.set_rootfs('web1', default_rootfs('web1') + [entry('opt/big', data=b'x', uid=uid, gid=uid)])
    t = run(make_task(tmp_path, 'incus_to_pve', vmid, target_node='pve3', storage='local-lvm',
                      network_map={'incusbr0': 'vmbr0'}))
    assert t.status == 'failed' and f'opt/big is owned by {uid}:{uid}, past 65535' in t.error, t.error
    assert not [g for g in pve.guests.values() if g['type'] == 'lxc']
    assert not [p for (_n, p) in pve.files if p.startswith('/var/lib/vz/template/cache/')]
    assert lab.instance('web1')['_backups'] == {}
