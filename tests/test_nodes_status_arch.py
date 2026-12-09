"""The node rows of the create dialog name the node's architecture, memory and CPU count.

A container template is built for one architecture, and an arm64 node runs no amd64 template.
The create dialog picks templates for the node, so /nodes-status names the architecture of the
node's running kernel (current-kernel.machine of its status, as Debian names it: x86_64 is
amd64, aarch64 arm64), null where PVE names none. It also gives the node's memory and CPU
threads, for the dialog's hints.
"""
import threading
import types
from unittest.mock import MagicMock

import pytest

from pegaprox.core import manager as core_manager
from pegaprox.core.manager import PegaProxManager

CID = 'cluster_1'


@pytest.mark.parametrize('status, arch', [
    ({'current-kernel': {'machine': 'x86_64', 'release': '6.14.8-2-pve'}}, 'amd64'),
    ({'current-kernel': {'machine': 'aarch64'}}, 'arm64'),
    ({'current-kernel': {'machine': 'riscv64'}}, 'riscv64'),
    ({'current-kernel': {}}, None),
    ({'kversion': 'Linux 6.8.12-4-pve'}, None),
    ({'current-kernel': 'x86_64'}, None),
    (None, None),
])
def test_the_architecture_of_the_running_kernel(status, arch):
    assert core_manager.node_arch(status) == arch


def _ok(data):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


class _Manager(PegaProxManager):
    host, api_port = 'pve', 8006


def test_the_manager_keeps_it_with_the_node_status():
    m = _Manager.__new__(_Manager)
    m.id, m.is_connected, m.session, m._node_status_ttl, m.per_node_timeout = CID, True, object(), 0, 5
    m.logger = MagicMock()
    m.config = types.SimpleNamespace(name=CID, balance_cpu_weight=1.0, balance_mem_weight=1.0,
                                     balance_io_weight=0.0)
    m.nodes_in_maintenance, m.nodes_updating, m.ha_node_status = {}, {}, {}
    m.maintenance_lock, m._metrics_history_lock, m._node_lock = threading.Lock(), threading.Lock(), threading.Lock()
    m._node_metrics_history, m._node_blocked_until, m._node_failures = {}, {}, {}
    m._api_get = lambda url, **kw: _ok([{'node': 'n1', 'status': 'online'}, {'node': 'n2', 'status': 'online'}])
    status = {'n1': {'current-kernel': {'machine': 'aarch64'}, 'cpuinfo': {'cpus': 8},
                     'memory': {'total': 8 << 30, 'used': 1 << 30}},
              'n2': {'cpuinfo': {'cpus': 4}, 'memory': {'total': 4 << 30, 'used': 1 << 30}}}
    sess = MagicMock()
    sess.get.side_effect = lambda url, **kw: (_ok(status[url.split('/nodes/')[1].split('/')[0]])
                                              if url.endswith('/status') else _ok([]))
    m._create_session = lambda: sess
    m._get_live_node_net_rates = lambda: {}
    m._get_native_ha_maintenance_nodes = lambda: set()
    got = m.get_node_status()
    assert got['n1']['arch'] == 'arm64' and got['n2']['arch'] is None, got


def test_the_rows_carry_arch_memory_and_cpus(api, seed):
    m = api.make_fake_manager(CID, get_node_status={
        'n1': {'status': 'online', 'cpu_percent': 3, 'mem_percent': 40, 'mem_total': 8 << 30,
               'cpuinfo': {'cpus': 16}, 'arch': 'arm64'},
        'n2': {'status': 'offline', 'mem_total': 0, 'cpuinfo': {}},
    })
    api.set_manager(CID, m)
    viewer = api.as_user(seed.user('op', role='viewer', permissions=['node.view']))
    r = viewer.get(f'/api/clusters/{CID}/nodes-status')
    assert r.status_code == 200, r.get_data(as_text=True)
    rows = {row['node']: row for row in r.get_json()}
    assert rows['n1'] == {'node': 'n1', 'status': 'online', 'cpu_percent': 3, 'mem_percent': 40,
                          'mem_total': 8 << 30, 'cpus': 16, 'arch': 'arm64'}
    assert rows['n2']['arch'] is None and rows['n2']['cpus'] is None
