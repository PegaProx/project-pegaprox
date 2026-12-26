"""The firmware of a VM that moves between Proxmox VE and Incus (core/xhm_incus_vm.py, D7, #542).

Incus boots a BIOS guest only with security.csm=true and security.secureboot=false together
(driver_qemu.go), and turns secure boot on unless told otherwise. So a seabios guest of PVE
gets both keys, an OVMF one UEFI with secure boot only where its EFI disk has the keys
pre-enrolled. The other way, security.csm is seabios, anything else OVMF with an EFI disk
whose keys are pre-enrolled where secure boot was on. Checked on the config the guest has
after the move, not only on the mapping.

MK Dec 2026
"""
import pytest

import pegaprox.core.xhm as xhm
from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager  # noqa: F401
from _incus_env import lab_fake
from _incus_fake import _set_status
from _incus_fake_tar import Block
from _incus_fake_xhm import PveCluster
from pegaprox.core import incus_tarball as tb
from pegaprox.core import xhm_incus_vm as xvm
from pegaprox.core.incus_policy import Caller
from pegaprox.core.xhm import XHMigrationTask
from pegaprox.globals import cluster_managers

INC = 'inc0a4fw'
ADMIN = Caller('admin', 'root', INC)
MIB = 1 << 20


@pytest.mark.parametrize('raw,want', [
    ({'bios': 'seabios'}, {'csm': True, 'secureboot': False}),
    ({}, {'csm': True, 'secureboot': False}),
    ({'bios': 'ovmf', 'efidisk0': 'local-lvm:vm-1-disk-1,efitype=4m,pre-enrolled-keys=1,size=4M'},
     {'csm': False, 'secureboot': True}),
    ({'bios': 'ovmf', 'efidisk0': 'local-lvm:vm-1-disk-1,efitype=4m,pre-enrolled-keys=0,size=4M'},
     {'csm': False, 'secureboot': False}),
    ({'bios': 'ovmf', 'efidisk0': 'local-lvm:vm-1-disk-1,efitype=4m,size=4M'}, {'csm': False, 'secureboot': False}),
    ({'bios': 'ovmf'}, {'csm': False, 'secureboot': False}),
])
def test_the_firmware_incus_gets_for_a_pve_vm(raw, want):
    assert xvm.pve_firmware(raw) == want


@pytest.mark.parametrize('spec,want', [
    ({'csm': True, 'secureboot': False}, {'bios': 'seabios', 'keys': None}),
    ({'csm': False, 'secureboot': True}, {'bios': 'ovmf', 'keys': '1'}),
    ({'csm': False, 'secureboot': False}, {'bios': 'ovmf', 'keys': '0'}),
])
def test_the_firmware_pve_gets_for_an_incus_vm(spec, want):
    assert xvm.incus_firmware(spec) == want


@pytest.fixture
def lab(tmp_path):
    with lab_fake(incus3='Online') as fake:
        fake.workdir = str(tmp_path / 'fake')
        fake.real_backups = True
        for member in fake.members:
            fake.set_spool(member, backups_volume='local/backups')
        yield fake


@pytest.fixture
def inc(db, lab, monkeypatch):
    lab.listen_as('incus-2')
    m = manager(lab, cid=INC)
    monkeypatch.setitem(cluster_managers, INC, m)
    yield m
    m.stop()


@pytest.fixture
def pve(tmp_path, monkeypatch):
    p = PveCluster(workdir=tmp_path / 'pve')
    p.get_storage_list = lambda node, strict=False, **kw: [dict(s) for s in p.storages[node].values()]
    p.patch(monkeypatch, xhm)
    monkeypatch.setitem(cluster_managers, p.id, p)
    monkeypatch.setattr(xvm, 'POLL', 0.02)
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 64 << 30)
    return p


def _to_incus(pve, tmp_path):
    t = XHMigrationTask('e4e4e4e4', 'pve_to_incus', pve.id, 'pve2', '100', INC, 'incus-2', 'local',
                        config={'network_map': {'vmbr0': 'incusbr0'}, 'start_after': False}, vm_type='qemu',
                        user='root', target_project='default', target_member='incus-2', target_caller=ADMIN)
    t.scratch = str(tmp_path / 'scratch')
    return t


@pytest.mark.parametrize('bios,keys,want', [
    ('seabios', None, {'security.csm': 'true', 'security.secureboot': 'false'}),
    ('ovmf', '1', {'security.secureboot': 'true'}),
    ('ovmf', '0', {'security.secureboot': 'false'}),
])
def test_a_pve_vm_lands_on_incus_with_the_firmware_it_boots_with(inc, lab, pve, tmp_path, bios, keys, want):
    pve.add_vm(100, disk=Block(2 * MIB, seed=b'fw'), bios=bios)
    if keys is not None:
        cfg = pve.guests[100]['config']
        cfg['efidisk0'] = cfg['efidisk0'].replace('pre-enrolled-keys=0', f'pre-enrolled-keys={keys}')
    plan = xvm.plan_pve_to_incus(pve.id, 'pve2', '100', INC, target_caller=ADMIN)
    assert plan['firmware']['security.csm'] is (bios == 'seabios')
    task = _to_incus(pve, tmp_path)
    xvm.run_pve_to_incus(task)
    assert task.status == 'completed', task.log_lines
    cfg = lab.instance('vm100')['config']
    assert {k: v for k, v in cfg.items() if k.startswith('security.')} == want


def _to_pve(inc, vmid):
    return XHMigrationTask('f4f4f4f4', 'incus_to_pve', INC, '', str(vmid), 'pve-lab', 'pve3', 'local-lvm',
                           config={'network_map': {'incusbr0': 'vmbr0'}, 'start_after': False}, vm_type='qemu',
                           user='root', caller=ADMIN)


@pytest.mark.parametrize('config,bios,keys', [
    ({'security.csm': 'true', 'security.secureboot': 'false'}, 'seabios', None),
    ({'security.secureboot': 'true'}, 'ovmf', '1'),
    ({'security.secureboot': 'false'}, 'ovmf', '0'),
])
def test_an_incus_vm_lands_on_pve_with_the_firmware_it_boots_with(inc, lab, pve, config, bios, keys):
    inst = lab.instance('vm1')
    for k in ('security.csm', 'security.secureboot'):
        inst['config'].pop(k, None)
    inst['config'].update(config)
    lab.set_disk('vm1', size=2 * MIB, seed=b'fw')
    _set_status(inst, 'Stopped', lab.now())
    assert inc.refresh_cache(force=True)
    vmid = next(r['vmid'] for r in inc.get_vm_resources() if r['name'] == 'vm1')
    task = _to_pve(inc, vmid)
    xvm.run_incus_to_pve(task)
    assert task.status == 'completed', task.log_lines
    [cfg] = [g['config'] for g in pve.guests.values() if g['node'] == 'pve3']
    assert cfg['bios'] == bios
    if keys is None:
        assert 'efidisk0' not in cfg
    else:
        assert f'pre-enrolled-keys={keys}' in cfg['efidisk0'] and 'efitype=4m' in cfg['efidisk0']
