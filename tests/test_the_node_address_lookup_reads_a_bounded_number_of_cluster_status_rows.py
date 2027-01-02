"""The node address lookup reads /cluster/status, and every row listed there went into the
address book of the cluster (#1136): one note under the lock of node_creds each, on the
loop every request shares, with no yield between them. The node writes that answer, and
nothing bounded its rows: one address repeated over 3,000,000 of them held the loop for
18 s with the book itself bounded.

Now the lookup goes through the first CLUSTER_STATUS_ROWS rows, one per node and one for
the cluster, far past any cluster. A cluster of 200 nodes is read whole, as before.
"""
import logging
import types

import pytest

from pegaprox.core import node_creds
from pegaprox.core.manager import PegaProxManager

ROWS = 4096      # manager.CLUSTER_STATUS_ROWS
CONNECTED = '192.168.1.2'


class _Answer:
    def __init__(self, code, data=None):
        self.status_code = code
        self._data = data

    def json(self):
        return {'data': self._data}


def _manager(rows):
    def api_get(url, **kw):
        if url.endswith('/cluster/status'):
            return _Answer(200, rows)
        return _Answer(595)
    return types.SimpleNamespace(
        id='lab', is_connected=True, host=CONNECTED, raw_host=CONNECTED, api_port=8006,
        logger=logging.getLogger('test'),
        config=types.SimpleNamespace(host=CONNECTED, ssh_port=22, ssh_disabled=False),
        _api_get=api_get)


@pytest.fixture
def notes(monkeypatch):
    noted = []

    def note(cluster_id, node, address, primary=False):
        noted.append((node, address))
    monkeypatch.setattr(node_creds, 'note_address', note)
    return noted


def _local(name='pve1'):
    return {'type': 'node', 'name': name, 'ip': CONNECTED, 'local': 1, 'online': 1}


def test_a_flood_of_rows_is_read_up_to_the_bound(notes):
    rows = [_local()] + [{'type': 'node', 'name': f'n{i}', 'ip': '10.100.100.100', 'local': 0, 'online': 1}
                         for i in range(200000)]

    assert PegaProxManager._get_node_ip_impl(_manager(rows), 'pve1') == CONNECTED

    # the local row is noted twice: at the address listed and at the API host
    assert len(notes) <= ROWS + 1, len(notes)
    assert notes[:2] == [('pve1', CONNECTED), ('pve1', CONNECTED)]


def test_a_cluster_of_200_nodes_is_read_whole(notes):
    rows = [{'type': 'cluster', 'name': 'lab', 'nodes': 200, 'quorate': 1}, _local()]
    rows += [{'type': 'node', 'name': f'pve{i}', 'ip': f'192.168.2.{i}', 'local': 0, 'online': 1}
             for i in range(2, 201)]

    assert PegaProxManager._get_node_ip_impl(_manager(rows), 'pve1') == CONNECTED

    assert sorted(set(notes)) == sorted({('pve1', CONNECTED)} | {(f'pve{i}', f'192.168.2.{i}') for i in range(2, 201)})
    assert len(notes) == 201

