"""The XCP-ng to Proxmox plan keeps a UEFI boot policy when the boot parameters cannot be read.

Both fields were read in one try: a read of HVM_boot_params that timed out threw away the
policy that already said UEFI, and the plan said seabios. Each is read on its own now; UEFI
from the parameters alone is still found.

MK Dec 2026
"""
import types

import pytest

import pegaprox.core.xhm as xhm_core

XCP, PVE = 'xcp1', 'pve1'


def _plan(monkeypatch, policy, params):
    cfg = {'name': 'web01', 'power_state': 'Halted', 'platform': {'device_model': 'qemu-upstream'},
           'boot_params': '', 'vcpus': 2, 'memory': 2 << 30, 'disks': [], 'networks': []}

    def read(value):
        def call(ref):
            if isinstance(value, Exception):
                raise value
            return value
        return call
    vm = types.SimpleNamespace(get_HVM_boot_policy=read(policy), get_HVM_boot_params=read(params))
    src = types.SimpleNamespace(cluster_type='xcpng', is_connected=True,
                                get_vm_config=lambda node, vmid: {'success': True, 'config': cfg},
                                _api=lambda: types.SimpleNamespace(VM=vm), _resolve_vm=lambda vmid: 'OpaqueRef:x')
    monkeypatch.setitem(xhm_core.cluster_managers, XCP, src)
    monkeypatch.setitem(xhm_core.cluster_managers, PVE, types.SimpleNamespace(is_connected=True))
    monkeypatch.setattr(xhm_core, '_get_pve_targets', lambda mgr: [])
    res = xhm_core.plan_xcpng_to_pve(XCP, '1', PVE)
    assert 'error' not in res, res
    return res


def _bios(res):
    return res['source']['bios']


@pytest.mark.parametrize('policy,params,want', [
    ('UEFI', TimeoutError('timed out'), 'ovmf'),
    ('BIOS order', {'firmware': 'uefi'}, 'ovmf'),
    (TimeoutError('timed out'), {'firmware': 'uefi'}, 'ovmf'),
    ('BIOS order', TimeoutError('timed out'), 'seabios'),
])
def test_each_boot_field_counts_on_its_own(monkeypatch, policy, params, want):
    assert _bios(_plan(monkeypatch, policy, params)) == want
