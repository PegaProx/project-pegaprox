"""A failed disk of a cross-hypervisor copy takes away what it made on the way, or names it.

ESXi to XCP-ng: an scp or qemu-img that exited non-zero returned at once, with the new VDI on
the SR and the scratch files on the PegaProx host; the VDIs of the disks before it stayed as
well. Every way out of a disk now takes the one cleanup the exceptions took, and the run's
VDIs go with it. ESXi to Proxmox VE: an scp that failed half way returned past the cleanup of
its partial copy on the node.

MK Dec 2026
"""
import os
import subprocess
import types

import pytest

import pegaprox.core.xhm as xhm_core
import pegaprox.globals as ppglobals
from test_xhm_esxi_to_xcpng_attaches_disks import _Xapi, DISKS, ESXI, TGT
from test_xhm_partial_volume_named import _Node, esxi_to_pve  # noqa: F401 (fixture)


def _run(monkeypatch, tmp_path, fail_on, destroy_fails=()):
    calls = []

    def _proc(argv, **kw):
        calls.append(argv)
        with open(argv[-1], 'wb') as fh:
            fh.write(b'\0' * 16)
        n = sum(1 for a in calls if a[0] == argv[0])
        rc = 1 if (argv[0], n) == fail_on else 0
        return types.SimpleNamespace(returncode=rc, stderr=b'no route to host' if rc else b'', stdout=b'')
    monkeypatch.setattr(subprocess, 'run', _proc)
    monkeypatch.setattr(xhm_core.ha_transport, 'http', lambda *a, **k: types.SimpleNamespace(status_code=200))
    xapi = _Xapi()
    destroyed = []

    def destroy(ref):
        if ref in destroy_fails:
            raise RuntimeError('VDI_IN_USE')
        destroyed.append(ref)
    xapi.VDI.destroy = destroy
    monkeypatch.setitem(ppglobals.cluster_managers, ESXI, types.SimpleNamespace(
        is_connected=True, host='10.0.0.5', config=types.SimpleNamespace(ssh_user='root', pass_='pw'),
        get_vm_disks_for_export=lambda vmid: DISKS))
    monkeypatch.setitem(ppglobals.cluster_managers, TGT, types.SimpleNamespace(
        is_connected=True, host='xcp', _api=lambda: xapi, _session=types.SimpleNamespace(_session='s'),
        config=types.SimpleNamespace(ssl_verification=False)))
    task = xhm_core.XHMigrationTask('t-fail', 'esxi_to_xcpng', ESXI, '', '5', TGT, '', 'sr1')
    task.scratch = str(tmp_path / 'scratch')
    task.network_map = {}
    xhm_core._run_esxi_to_xcpng(task)
    return task, destroyed


@pytest.mark.parametrize('fail_on', [('sshpass', 2), ('qemu-img', 2)], ids=['scp', 'qemu-img'])
def test_a_non_zero_exit_of_the_second_disk_destroys_both_vdis_and_the_scratch(monkeypatch, tmp_path, fail_on):
    task, destroyed = _run(monkeypatch, tmp_path, fail_on)
    assert task.phase == 'failed' and 'no route to host' in task.error
    assert sorted(destroyed) == ['vdi-a', 'vdi-b'], destroyed
    assert not os.path.exists(tmp_path / 'scratch'), os.listdir(tmp_path / 'scratch')


def test_a_vdi_that_cannot_be_destroyed_is_named(monkeypatch, tmp_path):
    task, destroyed = _run(monkeypatch, tmp_path, ('sshpass', 2), destroy_fails=('vdi-a',))
    assert destroyed == ['vdi-b']
    assert 'uuid-vdi-a' in task.error and 'destroy them in XCP-ng' in task.error, task.error


def test_an_scp_that_failed_half_way_removes_its_partial_copy_on_the_node(esxi_to_pve):
    node = _Node(b'', answers=(('IFS= read -r SSHPASS', 1, b'lost connection'),))
    task = esxi_to_pve(node)
    assert task.phase == 'failed' and 'SCP failed: lost connection' in task.error
    assert [c for c in node.calls if c.startswith('rm -f') and 'disk0.vmdk' in c], node.calls
    assert node.closed == 1


def test_a_partial_copy_that_stays_is_named(esxi_to_pve):
    node = _Node(b'', answers=(('IFS= read -r SSHPASS', 1, b'lost connection'), ('rm -f', 1, b'')))
    task = esxi_to_pve(node)
    assert 'the partial copy' in task.error and 'disk0.vmdk stays on node' in task.error, task.error
