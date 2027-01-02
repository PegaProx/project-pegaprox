"""The 1 MB probe before an ESXi disk copy keeps no piece of the guest's disk on the node.

_ssh_pipe_transfer let the target node's curl fetch the first MiB of the flat disk into
/tmp/v2p-<task>-test-<n>, as root under the default umask: mode 0644, readable by every local
account on the node until a later, separate rm -f (never, when that call did not happen). Only
the size of the download was ever used, so the body now goes to /dev/null and curl prints the
size itself. A size counts only when curl exited 0, as the old '&& echo FSIZE=' had it.
"""
import re
from types import SimpleNamespace

import pytest

import pegaprox.core.v2p as v2p

GB = 1024 ** 3
SIZE = 10 * GB
MiB = 1024 * 1024


def _probe_answer(cmd, curl_rc, got):
    """What the node prints for a probe command, worked out as the shell would: the old form
    printed FSIZE= only after curl exited 0, the new one has curl print it in any case."""
    if '&& echo' in cmd:
        out = f'HTTP=206 DL={got}' + (f' FSIZE={got}' if curl_rc == 0 else '')
        return curl_rc, out, ''
    return curl_rc, f'HTTP=206 FSIZE={got}', ''


class _Node:
    def __init__(self, monkeypatch, probe):
        # probe: (curl exit status, bytes) per probe call, in order; past the list: nothing
        self.sent, self.logs, self.probe = [], [], list(probe)

        def on_esxi(host, user, password, cmd, timeout=None):
            if cmd.startswith('stat'):
                return 0, str(SIZE), ''
            return 1, '', ''

        def on_node(mgr, node, cmd, timeout=None, **kw):
            self.sent.append(cmd)
            if '-r 0-1048575' in cmd:
                rc, got = self.probe.pop(0) if self.probe else (7, 0)
                return _probe_answer(cmd, rc, got)
            if cmd.startswith('command -v sshpass'):
                return 0, '', ''
            if 'sshpass -f ' in cmd:
                return 0, f'PIPE=0/0\n{SIZE} bytes (10 GB, 10 GiB) copied, 60 s, 170 MB/s', ''
            return 0, '', ''

        monkeypatch.setattr(v2p, '_ssh_exec', on_esxi)
        monkeypatch.setattr(v2p, '_pve_node_exec', on_node)
        monkeypatch.setattr(v2p, '_pvesm_alloc_disk',
                            lambda *a, **k: ('store:vm-100-disk-0', '/dev/store/vm-100-disk-0'))
        monkeypatch.setattr(v2p, '_monitor_disk_write', lambda *a, **k: None)
        monkeypatch.setattr(v2p, '_rbd_map_sink', lambda task: [])
        monkeypatch.setattr(v2p, '_setup_temp_ssh_key', lambda *a, **k: None)
        monkeypatch.setitem(v2p.vmware_managers, 'vw1', SimpleNamespace(ssl_verify=False))

    def copy(self):
        task = SimpleNamespace(id='t1', vmware_id='vw1', target_node='pve1', target_storage='store',
                               proxmox_vmid=100, vm_id='vm-1', log=self.logs.append, config={},
                               record_disk_volume=lambda i, v: None, disk_target=lambda i: 'store')
        return v2p._ssh_pipe_transfer(SimpleNamespace(), task, 'esxi', 'root', 'x', 'ds1',
                                      'web01', 'web01.vmdk', 0)

    def probes(self):
        return [c for c in self.sent if '-r 0-1048575' in c]


@pytest.mark.parametrize('probe', [[(0, MiB)], [(7, 0), (0, MiB)], [(7, 0), (7, 0)]],
                         ids=['first-probe-reads', 'cookie-only-reads', 'nothing-reads'])
def test_no_probe_writes_the_disk_anywhere_on_the_node(monkeypatch, probe):
    node = _Node(monkeypatch, probe)
    node.copy()
    assert node.probes(), node.sent
    for cmd in node.probes():
        out = re.findall(r'(?:^|\s)-o\s+(\S+)', cmd)
        assert out == ['/dev/null'], cmd
        assert 'stat -c%s' not in cmd, cmd
    assert not [c for c in node.sent if re.search(r'/tmp/v2p-\S*-test-', c)], node.sent


def test_a_probe_that_read_the_mib_needs_no_retry_and_the_pipe_goes_first(monkeypatch):
    node = _Node(monkeypatch, [(0, MiB)])
    assert node.copy()[0] == 'store:vm-100-disk-0'
    assert len(node.probes()) == 1
    assert not any('curl -vsk' in c for c in node.sent)
    assert any('sshpass -f ' in c for c in node.sent)


@pytest.mark.parametrize('got', [0, MiB // 2, MiB])
def test_a_probe_whose_curl_failed_counts_as_no_data(monkeypatch, got):
    """curl cut off halfway (or failing after the body) still prints a size now: it counts as 0,
    so the cookie-only retry and then the verbose diagnostic run, as they did."""
    node = _Node(monkeypatch, [(18, got), (18, got)])
    node.copy()
    probes = node.probes()
    assert len(probes) == 2, node.sent
    assert ' -K ' in probes[0] and ' -K ' not in probes[1]
    assert any('curl -vsk' in c for c in node.sent), node.sent
    assert any('0 bytes - running verbose curl diagnostic' in line for line in node.logs), node.logs
