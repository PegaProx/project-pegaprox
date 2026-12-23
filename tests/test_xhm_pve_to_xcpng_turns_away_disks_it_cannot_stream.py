"""The copy from Proxmox VE to XCP-ng takes raw images only, and says so before it makes anything.

import_raw_vdi takes the raw bytes of a disk, and the leg streams them off the node over SSH.
A qcow2 or vmdk image went out with `qemu-img convert -O raw IMG -`, and qemu-img does not
write to stdout there: it wrote a file named "-" the size of the disk into the working
directory of the SSH session, root's home on the node, until that file system was full. An
rbd image went out with `qemu-img dd ... of=/dev/stdout`, which stops at "Could not resize
file". Such a disk is named in the plan now, so the dialog shows it before anything starts,
and the run asks again before the first VDI (the disk can be moved or converted in between).
A raw image, on a block storage or as a file, still goes out with dd.
"""
import types
from unittest.mock import MagicMock

import gevent

import pytest

import pegaprox.core.xhm as xhm
from test_xhm_xapi_calls_follow_the_pools_current_session import MIB, _TARGET, _pool_manager

PVE, XCP = 'pve-c1', 'xcp1'
STORES = [{'storage': 'local-lvm', 'type': 'lvmthin'}, {'storage': 'local', 'type': 'dir'},
          {'storage': 'nas', 'type': 'nfs'}, {'storage': 'ceph', 'type': 'rbd'},
          {'storage': 'ceph-krbd', 'type': 'rbd'}, {'storage': 'tank', 'type': 'zfspool'}]
RAW = {
    'local-lvm:vm-100-disk-2': '/dev/pve/vm-100-disk-2',
    'nas:100/vm-100-disk-3.raw': '/mnt/pve/nas/images/100/vm-100-disk-3.raw',
    # only the suffix counts, a name that merely holds .vmdk is a raw image
    'nas:100/vm-100-disk-4.vmdk.raw': '/mnt/pve/nas/images/100/vm-100-disk-4.vmdk.raw',
    'tank:vm-100-disk-5': '/dev/zvol/tank/vm-100-disk-5',
}
TURNED_AWAY = [
    ('local:100/vm-100-disk-1.vmdk', '/var/lib/vz/images/100/vm-100-disk-1.vmdk', 'a vmdk image'),
    ('nas:100/vm-100-disk-1.qcow2', '/mnt/pve/nas/images/100/vm-100-disk-1.qcow2', 'a qcow2 image'),
    ('ceph:vm-100-disk-1', 'rbd:rbd/vm-100-disk-1:mon_host=10.0.0.1:id=admin', 'an rbd image'),
    ('ceph-krbd:vm-100-disk-1', '/dev/rbd-pve/f00d/rbd/vm-100-disk-1', 'an rbd image'),
]
_IDS = ['vmdk', 'qcow2', 'librbd', 'krbd']


def _guest(vols):
    raw = {'name': 'db01', 'memory': '2048', 'cores': '2', 'sockets': '1', 'ostype': 'l26',
           'net0': 'virtio=AA:BB:CC:00:00:01,bridge=vmbr0'}
    for n, vol in enumerate(vols):
        raw[f'scsi{n}'] = f'{vol},size=1G'
    return raw


# --- the plan ------------------------------------------------------------------------------------

def _plan(monkeypatch, vols, stores=STORES):
    raw = _guest(vols)
    stopped = types.SimpleNamespace(status_code=200, json=lambda: {'data': {'status': 'stopped'}})
    src = types.SimpleNamespace(
        is_connected=True, id=PVE, host='10.0.0.7', api_port=8006,
        get_vm_config=lambda node, vmid, kind: {'success': True, 'config': {'raw': dict(raw)}},
        _api_get=lambda url, **kw: stopped,
        get_storage_list=lambda node, content=None, formats=False, strict=False: (
            stores if stores is not None else (None if strict else [])))
    monkeypatch.setitem(xhm.cluster_managers, PVE, src)
    monkeypatch.setitem(xhm.cluster_managers, XCP, types.SimpleNamespace(cluster_type='xcpng', is_connected=True))
    monkeypatch.setattr(xhm, '_get_xcpng_targets', lambda mgr: [{'cluster_id': XCP, 'type': 'xcpng'}])
    return xhm.plan_pve_to_xcpng(PVE, 'pve-a', '100', XCP)


@pytest.mark.parametrize('vol,path,what', TURNED_AWAY, ids=_IDS)
def test_the_plan_names_a_disk_the_copy_cannot_stream(monkeypatch, vol, path, what):
    res = _plan(monkeypatch, ['local-lvm:vm-100-disk-0', vol])
    said = res.get('error', '')
    assert said.startswith(f'Disk scsi1 ({vol}) is {what}, '), res
    assert 'convert the disk to raw' in said and 'move it another way' in said, said
    assert ('other than RBD' in said) == ('rbd' in what), said
    assert 'scsi0' not in said and 'targets' not in res, res


def test_the_plan_names_every_such_disk_at_once(monkeypatch):
    res = _plan(monkeypatch, ['nas:100/vm-100-disk-1.qcow2', 'local-lvm:vm-100-disk-0', 'ceph:vm-100-disk-1'])
    assert res == {'error': 'Disk scsi0 (nas:100/vm-100-disk-1.qcow2) is a qcow2 image, disk scsi2 '
                            '(ceph:vm-100-disk-1) is an rbd image, and the copy to XCP-ng streams raw '
                            'images only, none from Ceph RBD: convert the disks to raw on a storage '
                            'other than RBD first (qm disk move with --format raw, or Move Disk onto '
                            'an LVM or ZFS storage), or move them another way'}, res


def test_the_plan_does_not_take_disks_it_could_not_look_at(monkeypatch):
    res = _plan(monkeypatch, ['ceph:vm-100-disk-1'], stores=None)
    assert res == {'error': 'The storages of node pve-a could not be read to check the disk formats'}, res


def test_the_plan_still_takes_raw_disks(monkeypatch):
    res = _plan(monkeypatch, list(RAW))
    assert res.get('direction') == 'pve_to_xcpng' and res['targets'], res
    assert [d['volume'] for d in res['source']['disks']] == list(RAW)


def test_the_dialog_gets_the_reason_from_the_plan_route(api, seed, monkeypatch):
    _plan(monkeypatch, ['local-lvm:vm-100-disk-0', 'nas:100/vm-100-disk-1.qcow2'])
    admin = api.as_user(seed.user('root_admin', role='admin'))
    r = admin.get('/api/xhm/plan', query_string={'source_cluster': PVE, 'source_vmid': 100,
                                                 'target_cluster': XCP, 'source_node': 'pve-a'})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['error'].startswith('Disk scsi1 (nas:100/vm-100-disk-1.qcow2) is a qcow2 image'), r.get_json()


# --- the run -------------------------------------------------------------------------------------

class _Export:
    def __init__(self):
        self.channel = types.SimpleNamespace(exit_status_ready=lambda: False, recv_exit_status=lambda: 0)
        self._left = [b'\0' * 64]

    def read(self, n=-1):
        return self._left.pop() if self._left else b''


def _run(monkeypatch, paths, codes=()):
    """The guest with these {volume: path} disks copied to XCP-ng: the task, the pool, what the
    node got through pvesm and over SSH, and the upload urls. codes: what the uploads answer, in
    turn, 200 after them"""
    codes = list(codes)
    made = iter(f'OpaqueRef:vdi-{n}' for n in range(len(paths)))
    pool, _mgr = _pool_manager(monkeypatch, dict(_TARGET, **{'VDI.create': lambda rec: next(made)}))
    raw = _guest(paths)
    src = types.SimpleNamespace(
        is_connected=True, id=PVE,
        config=types.SimpleNamespace(ssh_user='root', ssh_key='', ssh_port=22, pass_='pw'),
        get_vm_config=lambda node, vmid, kind: {'success': True, 'config': {'raw': dict(raw)}})
    monkeypatch.setitem(xhm.cluster_managers, PVE, src)
    node, sent, urls = [], [], []

    def node_exec(m, n, cmd, timeout=600, **kw):
        node.append(cmd)
        return 0, paths[cmd.split()[-1]] + '\n', ''
    monkeypatch.setattr(xhm, '_pve_node_exec', node_exec)
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda m, n: '10.0.0.9')
    monkeypatch.setattr(xhm, 'ssh_password_to', lambda m, h, node=None: 'pw')
    shell = types.SimpleNamespace(
        exec_command=lambda cmd, timeout=None: sent.append(cmd) or (
            MagicMock(), _Export(), types.SimpleNamespace(read=lambda: b'')),
        close=lambda: None)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **k: shell)
    # time is the process-wide module: a stub that never yields starves every loop of the hub
    monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))

    def put(method, url, data=None, **kw):
        while data.read(MIB):
            pass
        urls.append(url)
        return types.SimpleNamespace(status_code=codes.pop(0) if codes else 200)
    monkeypatch.setattr(xhm.ha_transport, 'http', put)
    task = xhm.XHMigrationTask('f0e1d2c3', 'pve_to_xcpng', PVE, 'pve-a', '100', XCP, '', 'sr1',
                               config={'network_map': {'vmbr0': 'net-uuid-0'}})
    pool.task = task
    xhm._run_pve_to_xcpng(task)
    return types.SimpleNamespace(task=task, pool=pool, node=node, sent=sent, urls=urls)


@pytest.mark.parametrize('vol,path,what', TURNED_AWAY, ids=_IDS)
def test_the_run_turns_the_disk_away_before_the_first_vdi(db, monkeypatch, vol, path, what):
    # a raw disk ahead of it gets no VDI either: nothing is left on the pool or the node
    run = _run(monkeypatch, {'local-lvm:vm-100-disk-0': '/dev/pve/vm-100-disk-0', vol: path})
    assert run.task.phase == 'failed', (run.task.error, run.task.log_lines[-6:])
    assert run.task.error.startswith(f'Disk scsi1 ({vol}) is {what}, '), run.task.error
    assert 'convert the disk to raw' in run.task.error, run.task.error
    called = [name for _phase, name, _params in run.pool.sent]
    assert not [n for n in called if n.startswith(('VDI.', 'VM.clone', 'VBD.'))], called
    assert run.sent == [] and run.urls == [], (run.sent, run.urls)
    assert all(c.startswith('pvesm path ') for c in run.node), run.node


def test_raw_disks_still_go_up_with_dd(db, monkeypatch):
    run = _run(monkeypatch, RAW)
    assert run.task.phase == 'completed', (run.task.error, run.task.log_lines[-6:])
    exports = [c for c in run.sent if not c.startswith('lvchange ')]
    assert exports == [f'dd if={path} bs=4M status=none' for path in RAW.values()], exports
    assert not any('qemu-img' in c for c in run.sent + run.node), run.sent
    assert len(run.urls) == len(RAW) and all(u.endswith('&format=raw') for u in run.urls), run.urls
