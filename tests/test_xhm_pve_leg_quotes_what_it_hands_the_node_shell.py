"""What the copy from Proxmox VE to XCP-ng runs in a root shell on the node takes each value as one word.

The volume id of a disk, read from the guest config, went into `pvesm path` unquoted, and the
path pvesm printed went into lvchange, dd and qemu-img dd inside single quotes, which a ' in it
closes. A config with a crafted volume id ran commands of its own as root on the node. Each
line is run here through bash with the programs swapped for a function that prints its
arguments and an empty PATH: the program gets the value as one argument, and nothing else runs.
"""
import shutil
import subprocess
import types
from unittest.mock import MagicMock

import gevent

import pytest

import pegaprox.core.xhm as xhm
from test_xhm_xapi_calls_follow_the_pools_current_session import MIB, _TARGET, _pool_manager

RUNS = '${IFS}INJECTED'
BLOCK_VOL = f'local-lvm:vm-100-disk-0;printf{RUNS}'
BLOCK_PATH = f"/dev/pve/vm-100-disk-0';printf{RUNS};'x"
RBD_VOL = f'ceph:vm-100-disk-1$(printf{RUNS})'
RBD_PATH = f"rbd:pool/vm-100-disk-1';printf{RUNS};'x"
PATHS = {BLOCK_VOL: BLOCK_PATH, RBD_VOL: RBD_PATH}
_PROGRAMS = ('pvesm', 'dd', 'qemu-img', 'lvchange', 'rm')
BASH = shutil.which('bash')
pytestmark = pytest.mark.skipif(not BASH, reason='needs bash to run the lines as the node does')


def _argv(cmd):
    """What a shell runs for `cmd`: each call of a program as [program, *args], one list per line"""
    fakes = ''.join(f'{p}() {{ printf "%s\\0" {p} "$@"; printf "\\n"; }}; ' for p in _PROGRAMS)
    out = subprocess.run([BASH, '--norc', '--noprofile', '-c', fakes + cmd], capture_output=True,
                         text=True, env={'PATH': '/nonexistent'}, timeout=30).stdout
    return [line.rstrip('\0').split('\0') for line in out.split('\n') if line]


class _Export:
    def __init__(self):
        self.channel = types.SimpleNamespace(exit_status_ready=lambda: False, recv_exit_status=lambda: 0)
        self._left = [b'\0' * 64]

    def read(self, n=-1):
        return self._left.pop() if self._left else b''


@pytest.fixture
def copied(db, monkeypatch):
    """A PVE guest with the two crafted disks copied to XCP-ng: the lines the node got"""
    made = iter(f'OpaqueRef:vdi-{n}' for n in range(len(PATHS)))
    pool, _mgr = _pool_manager(monkeypatch, dict(_TARGET, **{'VDI.create': lambda rec: next(made)}))
    raw = {'name': 'db01', 'memory': '2048', 'cores': '2', 'sockets': '1', 'ostype': 'l26',
           'net0': 'virtio=AA:BB:CC:00:00:01,bridge=vmbr0',
           'scsi0': f'{BLOCK_VOL},size=1G', 'scsi1': f'{RBD_VOL},size=1G'}
    src = types.SimpleNamespace(
        is_connected=True, id='pve-c1',
        config=types.SimpleNamespace(ssh_user='root', ssh_key='', ssh_port=22, pass_='pw'),
        get_vm_config=lambda node, vmid, kind: {'success': True, 'config': {'raw': dict(raw)}})
    monkeypatch.setitem(xhm.cluster_managers, 'pve-c1', src)
    node = []

    def node_exec(m, n, cmd, timeout=600, **kw):
        node.append(cmd)
        hit = [path for vol, path in PATHS.items() if vol in cmd]
        return (0, hit[0] + '\n', '') if hit else (1, '', 'no such volume')
    monkeypatch.setattr(xhm, '_pve_node_exec', node_exec)
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda m, n: '10.0.0.9')
    monkeypatch.setattr(xhm, 'ssh_password_to', lambda m, h: 'pw')
    shell = types.SimpleNamespace(
        exec_command=lambda cmd, timeout=None: node.append(cmd) or (
            MagicMock(), _Export(), types.SimpleNamespace(read=lambda: b'')),
        close=lambda: None)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **k: shell)
    # time is the process-wide module: a stub that never yields starves every loop of the hub
    monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))

    def put(method, url, data=None, **kw):
        while data.read(MIB):
            pass
        return types.SimpleNamespace(status_code=200)
    monkeypatch.setattr(xhm.ha_transport, 'http', put)
    task = xhm.XHMigrationTask('a1b2c3d4', 'pve_to_xcpng', 'pve-c1', 'pve-a', '100', 'xcp1', '', 'sr1',
                               config={'network_map': {'vmbr0': 'net-uuid-0'}})
    pool.task = task
    xhm._run_pve_to_xcpng(task)
    assert task.phase == 'completed', (task.error, task.log_lines[-6:])
    return node


def test_pvesm_path_gets_the_volume_id_as_one_argument(copied):
    asked = [_argv(c) for c in copied if c.startswith('pvesm path')]
    assert sorted(asked) == sorted([[['pvesm', 'path', vol]] for vol in PATHS]), asked


def test_the_path_pvesm_printed_is_one_argument_of_lvchange_dd_and_qemu_img(copied):
    ran = [_argv(c) for c in copied if not c.startswith('pvesm path')]
    assert ran == [
        [['lvchange', '-ay', BLOCK_PATH]],
        [['dd', f'if={BLOCK_PATH}', 'bs=4M', 'status=none']],
        [['qemu-img', 'dd', '-f', 'raw', '-O', 'raw', 'bs=4M', f'if={RBD_PATH}', 'of=/dev/stdout']],
    ], ran


def test_a_temp_file_and_a_new_volume_are_one_argument_too():
    sent = []
    xhm._ssh_cleanup(types.SimpleNamespace(exec_command=lambda cmd, timeout=None: sent.append(cmd)), BLOCK_PATH)
    assert [_argv(c) for c in sent] == [[['rm', '-f', BLOCK_PATH]]]
    vmid = f'100;printf{RUNS}'
    assert _argv(xhm._raw_alloc_cmd('local-lvm', vmid, 2048)) == [
        ['pvesm', 'alloc', 'local-lvm', vmid, '', '2', '--format', 'raw']]
