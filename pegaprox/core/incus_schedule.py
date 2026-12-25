# -*- coding: utf-8 -*-
"""
Incus scheduled actions - Layer 5
What the scheduler of PegaProx asks of a manager to run its tasks on an Incus cluster.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager. start_vm, stop_vm,
restart_vm and shutdown_vm, the names background/scheduler.py looks up with hasattr(), over
vm_action (core/incus_guests.py): the uuid check, the state check and the operation as the
task, as a power button has them. Each answers what vm_action answers, a dict the scheduler
reads by its 'success' (scheduler._failure). The guest type of a stored task is the PVE
one ('qemu' or 'lxc'); one that says another ('vm', nothing) is looked up by its vmid.

A scheduled stop is the hard one, as XcpngManager.stop_vm is; shutdown asks the guest and
waits, restart is a clean reboot. Snapshots and backups are not here: create_snapshot is the
snapshots' (incus_snapshots), backup_vm the backups' (incus_backups), which the scheduler
calls as Caller(ADMIN, 'scheduler', cid) with a three-day expiry (phase 3a).
"""


class IncusScheduleMixin:
    """The power methods of the scheduler (see the module docstring)."""

    def start_vm(self, node, vmid, vm_type='qemu'):
        return self._scheduled_power(node, vmid, vm_type, 'start')

    def stop_vm(self, node, vmid, vm_type='qemu'):
        return self._scheduled_power(node, vmid, vm_type, 'stop')

    def shutdown_vm(self, node, vmid, vm_type='qemu'):
        return self._scheduled_power(node, vmid, vm_type, 'shutdown')

    def restart_vm(self, node, vmid, vm_type='qemu'):
        return self._scheduled_power(node, vmid, vm_type, 'reboot')

    def _scheduled_power(self, node, vmid, vm_type, action):
        if vm_type not in ('qemu', 'lxc'):
            ref, why = self.resolve_guest(vmid)
            if why:
                return {'success': False, 'error': why[0], 'http_status': why[1]}
            from pegaprox.core.incus import PVE_TYPE
            vm_type = PVE_TYPE.get(ref['itype'], vm_type)
        result = self.vm_action(node, vmid, vm_type, action)
        if result.get('success'):
            self.logger.info(f'Scheduled {action} of {vm_type}/{vmid} -> operation {result.get("data") or "done"}')
        return result
