"""A Proxmox VE disk goes to XCP-ng as the bytes of the disk, whatever image format it is kept in.

import_raw_vdi takes raw bytes (format=raw). The leg from Proxmox VE converted qcow2 images and
read everything else with dd, so a .vmdk image on a dir, NFS or CIFS storage went up as its
VMDK container: header, grain tables and all, and the VDI did not boot. A qcow2 or vmdk image
is converted to raw on the way out now; a raw one, on a block storage or as a file, still goes
out with dd.
"""
import types
from unittest.mock import MagicMock

import gevent

import pegaprox.core.xhm as xhm
from test_xhm_xapi_calls_follow_the_pools_current_session import MIB, _TARGET, _pool_manager

PATHS = {
    'local:100/vm-100-disk-0.vmdk': '/var/lib/vz/images/100/vm-100-disk-0.vmdk',
    'nas:100/vm-100-disk-1.qcow2': '/mnt/pve/nas/images/100/vm-100-disk-1.qcow2',
    'local-lvm:vm-100-disk-2': '/dev/pve/vm-100-disk-2',
    'nas:100/vm-100-disk-3.raw': '/mnt/pve/nas/images/100/vm-100-disk-3.raw',
    'nas:100/vm-100-disk-4.vmdk.raw': '/mnt/pve/nas/images/100/vm-100-disk-4.vmdk.raw',
}


class _Export:
    def __init__(self):
        self.channel = types.SimpleNamespace(exit_status_ready=lambda: False, recv_exit_status=lambda: 0)
        self._left = [b'\0' * 64]

    def read(self, n=-1):
        return self._left.pop() if self._left else b''


def test_every_disk_goes_up_raw(db, monkeypatch):
    made = iter(f'OpaqueRef:vdi-{n}' for n in range(len(PATHS)))
    pool, mgr = _pool_manager(monkeypatch, dict(_TARGET, **{'VDI.create': lambda rec: next(made)}))
    raw = {'name': 'db01', 'memory': '2048', 'cores': '2', 'sockets': '1', 'ostype': 'l26',
           'net0': 'virtio=AA:BB:CC:00:00:01,bridge=vmbr0'}
    for n, vol in enumerate(PATHS):
        raw[f'scsi{n}'] = f'{vol},size=1G'
    src = types.SimpleNamespace(
        is_connected=True, id='pve-c1',
        config=types.SimpleNamespace(ssh_user='root', ssh_key='', ssh_port=22, pass_='pw'),
        get_vm_config=lambda node, vmid, kind: {'success': True, 'config': {'raw': dict(raw)}})
    monkeypatch.setitem(xhm.cluster_managers, 'pve-c1', src)
    monkeypatch.setattr(xhm, '_pve_node_exec',
                        lambda m, n, cmd, timeout=600, **kw: (0, PATHS[cmd.split()[-1]] + '\n', ''))
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda m, n: '10.0.0.9')
    monkeypatch.setattr(xhm, 'ssh_password_to', lambda m, h: 'pw')
    sent = []
    shell = types.SimpleNamespace(
        exec_command=lambda cmd, timeout=None: sent.append(cmd) or (
            MagicMock(), _Export(), types.SimpleNamespace(read=lambda: b'')),
        close=lambda: None)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **k: shell)
    # time is the process-wide module: a stub that never yields starves every loop of the hub
    monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))
    urls = []

    def put(method, url, data=None, **kw):
        while data.read(MIB):
            pass
        urls.append(url)
        return types.SimpleNamespace(status_code=200)
    monkeypatch.setattr(xhm.ha_transport, 'http', put)
    task = xhm.XHMigrationTask('f0e1d2c3', 'pve_to_xcpng', 'pve-c1', 'pve-a', '100', 'xcp1', '', 'sr1',
                               config={'network_map': {'vmbr0': 'net-uuid-0'}})
    pool.task = task
    xhm._run_pve_to_xcpng(task)
    assert task.phase == 'completed', (task.error, task.log_lines[-6:])
    exports = [c for c in sent if c.startswith(('dd ', 'qemu-img'))]
    assert exports == [
        'qemu-img convert -f vmdk -O raw /var/lib/vz/images/100/vm-100-disk-0.vmdk -',
        'qemu-img convert -f qcow2 -O raw /mnt/pve/nas/images/100/vm-100-disk-1.qcow2 -',
        'dd if=/dev/pve/vm-100-disk-2 bs=4M status=none',
        'dd if=/mnt/pve/nas/images/100/vm-100-disk-3.raw bs=4M status=none',
        # only the suffix counts, a name that merely holds .vmdk is a raw image
        'dd if=/mnt/pve/nas/images/100/vm-100-disk-4.vmdk.raw bs=4M status=none',
    ], exports
    assert len(urls) == len(PATHS) and all(u.endswith('&format=raw') for u in urls), urls
    said = ' '.join(str(line) for line in task.log_lines)
    assert '(vmdk)' in said and '(qcow2)' in said
