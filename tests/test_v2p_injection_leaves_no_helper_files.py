"""The driver injection takes its helper files off the node on every way out.

The node helper and the first boot file of the Windows preparation go to the node before the
injection script. When that script could not be written, the early return left both in /tmp;
a node command that raised left all three.

MK Dec 2026
"""
import types

import pytest

import pegaprox.core.v2p as v2p
from test_v2p_vioscsi_first_boot_1248 import OUT


def _task():
    return types.SimpleNamespace(
        install_virtio_drivers=True, target_node='pve1', proxmox_vmid=120, target_storage='local-lvm',
        virtio_iso_path=None, ostype='win11', log=lambda m: None, result_warnings=[],
        boot_volume=lambda: 'local-lvm:vm-120-disk-0')


@pytest.fixture
def node(monkeypatch):
    st = types.SimpleNamespace(cmds=[], raise_on_run=False, main_written=True)

    def node_exec(mgr, n, cmd, timeout=30, **kw):
        st.cmds.append(cmd)
        if 'bash /tmp/inject.sh' in cmd:
            if st.raise_on_run:
                raise OSError('ssh: connection reset')
            return 0, OUT, ''
        if 'pvesm path' in cmd:
            return 0, '/dev/pve/vm-120-disk-0\n', ''
        if 'echo PRESENT' in cmd:
            return 0, 'PRESENT\n', ''
        return 0, '', ''

    def write(mgr, n, body, tag, timeout=15):
        if tag.startswith('virtio-inject') and not st.main_written:
            return None
        return f'/tmp/{tag}.sh' if tag.startswith('virtio-inject') is False else '/tmp/inject.sh'
    monkeypatch.setattr(v2p, '_pve_node_exec', node_exec)
    monkeypatch.setattr(v2p, '_write_node_script', write)
    monkeypatch.setattr(v2p, '_pve_storage_type', lambda *a, **k: 'lvmthin')
    monkeypatch.setattr(v2p, '_find_virtio_iso', lambda *a, **k: ('/var/lib/vz/template/iso/virtio-win.iso', []))
    return st


def _removed(st):
    return [c for c in st.cmds if c.startswith('rm -f ')]


def test_a_main_script_that_could_not_be_written_takes_the_helpers_along(node):
    node.main_written = False
    v2p._inject_virtio_drivers(types.SimpleNamespace(host='pve1'), _task())
    gone = _removed(node)
    assert gone and '/tmp/winprep.sh' in gone[-1] and '/tmp/firstboot.sh' in gone[-1], node.cmds


def test_a_run_that_raised_takes_all_three_along(node):
    node.raise_on_run = True
    with pytest.raises(OSError):
        v2p._inject_virtio_drivers(types.SimpleNamespace(host='pve1'), _task())
    gone = _removed(node)
    assert gone and all(f in gone[-1] for f in ('/tmp/inject.sh', '/tmp/winprep.sh', '/tmp/firstboot.sh')), node.cmds
