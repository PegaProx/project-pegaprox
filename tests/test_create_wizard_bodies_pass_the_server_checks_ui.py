"""What the create wizard sends is what the server's own checks take, and becomes PVE's wizard result.

The bodies the wizard posts, as the browser builds them, go through the functions the create
routes build the Proxmox VE parameters with (vm_create_params, ct_create_params). Nothing the
wizard offers by default, or picks for a preset, may be refused there, and the parameters must
be the ones PVE's own wizard gives: the x86-64-v2-AES CPU type, qcow2 on a storage that has it,
raw on LVM-thin, the SCSI controller with IO threads, the empty CD drive; for a container 512
MiB and 1 core, unprivileged with nesting, IPv4 by DHCP and no IPv6 configured, a mount point
in the backups.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (TEMPLATE, VIRTIO_ISO, browser, card, open_app, open_wizard, select_of, sent,  # noqa: F401
                                step)
from pegaprox.core.manager import ct_create_params, vm_create_params


KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKeyTestKeyTestKeyTestKeyTest0 ops@example'


def test_runtime_a_default_vm_becomes_pves_wizard_result(open_app):
    app = open_app('modern')
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page, times=3)
    select_of(card(page, r'Disk 0 \('), 'nfs-vm').select_option('nfs-vm')
    page.locator('button', has_text='Add Disk').last.click()
    step(page, times=2)
    page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app)
    params = vm_create_params(body, 105)
    assert params['scsi0'] == 'nfs-vm:32,format=qcow2,discard=on,iothread=1', params
    assert params['scsi1'] == 'nfs-vm:32,format=qcow2,discard=on,iothread=1', params
    assert params['scsihw'] == 'virtio-scsi-single' and params['memory'] == 2048, params
    assert params['ide2'] == 'none,media=cdrom' and params['boot'] == 'order=scsi0;ide2;net0', params
    assert 'balloon' not in params and 'shares' not in params, params
    assert params['cpu'] == 'x86-64-v2-AES', params
    assert not app.errors, app.errors


def test_runtime_the_windows_11_preset_becomes_a_vm_windows_setup_takes(open_app):
    # classic Corporate: Corporate Redesigned creates a VM in a wizard of its own (cr_create.js)
    app = open_app('modern')
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('win-new')
    page.locator('button', has_text='Windows 11').first.click()
    step(page, times=5)
    page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app)
    params = vm_create_params(body, 105)
    assert params['tpmstate0'] == 'local-lvm:1,version=v2.0,format=raw', params
    assert params['efidisk0'].startswith('local-lvm:1,efitype=4m,pre-enrolled-keys=1,format=raw'), params
    assert params['ide3'] == f'{VIRTIO_ISO},media=cdrom' and params['machine'] == 'q35', params
    assert params['scsi0'] == 'local-lvm:64,format=raw,discard=on,iothread=1', params
    assert params['cpu'] == 'x86-64-v2-AES', params


def test_runtime_a_default_container_becomes_pves_wizard_result(open_app):
    app = open_app('modern')
    page = open_wizard(app, 'modern', 'Container')
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    step(page)
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    page.locator('textarea[placeholder^="ssh-rsa"]').fill(KEY)
    step(page, times=2)
    page.locator('button', has_text='Add Mount Point').last.click()
    step(page, times=2)
    page.locator('button', has_text=re.compile(r'^\s*Create new Container\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app, 'lxc')
    params = ct_create_params(body, 105)
    assert (params['memory'], params['cores'], params['swap']) == (512, 1, 512), params
    assert params['rootfs'] == 'local-lvm:8' and params['mp0'] == 'local-lvm:8,mp=/mnt/data0,backup=1', params
    assert params['net0'] == 'name=eth0,bridge=vmbr0,ip=dhcp,firewall=1', params    # no IPv6 configured
    assert params['unprivileged'] == '1' and params['features'] == 'nesting=1', params
    assert not app.errors, app.errors
