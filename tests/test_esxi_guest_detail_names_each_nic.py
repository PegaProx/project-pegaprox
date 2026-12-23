"""The SOAP detail of an ESXi guest names each NIC by its device key.

A network change names the NIC by that key (PUT .../vms/<id>/network, nic_key), and 0 means the
first one. The detail listed the NICs without it, so the guest panel of Corporate Redesigned could
only ever send 0: a change meant for the second adapter would have moved the first. MK Dec 2026
"""
from unittest.mock import MagicMock

from pegaprox.core.vmware import VMwareManager


def _nic(kind, key, network):
    from pyVmomi import vim
    dev = kind(key=key, macAddress=f'00:50:56:aa:bb:{key % 100:02d}')
    dev.backing = vim.vm.device.VirtualEthernetCard.NetworkBackingInfo(deviceName=network)
    dev.deviceInfo = vim.Description(label=f'Network adapter {key - 3999}', summary=network)
    return dev


def _guest():
    from pyVmomi import vim
    vm = MagicMock()
    vm._moId = 'vm-42'
    nics = [_nic(vim.vm.device.VirtualVmxnet3, 4000, 'VM Network'), _nic(vim.vm.device.VirtualE1000e, 4001, 'Backup')]
    vm.config = vim.vm.ConfigInfo(
        name='app01', guestFullName='Ubuntu Linux (64-bit)', guestId='ubuntu64Guest', version='vmx-19', firmware='bios',
        hardware=vim.vm.VirtualHardware(numCPU=2, numCoresPerSocket=1, memoryMB=2048, device=nics))
    vm.runtime.powerState = 'poweredOn'
    vm.guest = None
    return vm


def _mgr(vm):
    mgr = VMwareManager('v1', {'name': 'lab', 'host': '10.0.0.9', 'server_type': 'esxi'})
    mgr._connection_type = 'soap'
    mgr._soap_get_managed_object = lambda kind, vm_id: vm
    return mgr


def test_each_nic_of_the_detail_carries_its_device_key():
    got = _mgr(_guest()).get_vm('vm-42')
    assert 'error' not in got, got
    nics = got['data']['nics']
    assert [(n['key'], n['network'], n['pve_model']) for n in nics] == [(4000, 'VM Network', 'vmxnet3'), (4001, 'Backup', 'e1000e')]


def test_the_key_of_the_detail_changes_that_nic_and_no_other():
    from pyVmomi import vim

    class _Dmz(vim.Network):
        name = 'DMZ'
    vm = _guest()
    mgr = _mgr(vm)
    mgr._soap_get_container = lambda kind: [_Dmz('network-3')]
    vm.ReconfigVM_Task.return_value.info.state = 'success'
    key = mgr.get_vm('vm-42')['data']['nics'][1]['key']
    assert mgr.update_vm_network('vm-42', key, 'DMZ') == {'data': 'ok'}
    spec = vm.ReconfigVM_Task.call_args.kwargs['spec']
    changed = spec.deviceChange[0].device
    assert changed.key == 4001 and changed.backing.deviceName == 'DMZ'
    # counterproof: the first NIC kept its network
    assert vm.config.hardware.device[0].backing.deviceName == 'VM Network'
