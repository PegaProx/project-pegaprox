"""The guest search index hands out a list of volumes only for the guest it was read from.

A list is tied to the node its config was read on: a guest that moved within the uptime
slack of the read, or one made anew on the id on another node, passes the uptime check,
so a list read on another node than the one the guest list shows is read again before it
is handed out. And a 200 without a config (data null) is no read of a guest without
volumes: the list the entry had stays, as after a read that failed.

MK Dec 2026
"""
import types

import pytest

from pegaprox.background import guest_index

WEB = {'name': 'web01', 'scsi0': 'local-lvm:vm-101-disk-0,size=32G'}
ROW = {'vmid': 101, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'running',
       'uptime': 100000}


@pytest.fixture(autouse=True)
def empty_index():
    guest_index.clear()
    yield
    guest_index.clear()


class _Reply:
    def __init__(self, data):
        self.status_code = 200
        self._data = data

    def json(self):
        return {'data': self._data}


def _mgr(data):
    asked = []

    def get(url, timeout=None):
        asked.append(url)
        return _Reply(data)
    return types.SimpleNamespace(host='127.0.0.1', api_port=8006, _api_get=get, asked=asked)


def test_a_list_read_on_another_node_is_not_handed_out():
    guest_index.ingest('c1', 'qemu', 101, dict(WEB), 'running', 'pve1')
    entry = guest_index.snapshot('c1')[('qemu', 101)]
    assert entry['node'] == 'pve1'

    assert guest_index.stands_for(entry, ROW)
    moved = dict(ROW, node='pve2')
    assert not guest_index.stands_for(entry, moved)
    # and it is read again at once, on the node the list shows now
    assert guest_index.due_disks('c1', [moved]) == [(('qemu', 101), 'pve2', 'web01')]


def test_a_list_that_does_not_know_its_node_is_judged_as_before():
    guest_index.ingest('c1', 'qemu', 101, dict(WEB), 'running')
    entry = guest_index.snapshot('c1')[('qemu', 101)]
    assert 'node' not in entry
    assert guest_index.stands_for(entry, dict(ROW, node='pve2'))


def test_a_config_read_by_the_index_keeps_the_node_it_was_read_on():
    mgr = _mgr(dict(WEB))
    assert guest_index._read_config(mgr, 'c1', ('qemu', 101), 'pve1', status='running') is True
    assert mgr.asked == ['https://127.0.0.1:8006/api2/json/nodes/pve1/qemu/101/config']
    assert guest_index.snapshot('c1')[('qemu', 101)]['node'] == 'pve1'


@pytest.mark.parametrize('data', [None, [], 'x'])
def test_a_200_without_a_config_keeps_the_list_the_entry_had(data):
    guest_index.ingest('c1', 'qemu', 101, dict(WEB), 'running', 'pve1')
    before = guest_index.snapshot('c1')[('qemu', 101)]['disks']
    assert before

    got = guest_index._read_config(_mgr(data), 'c1', ('qemu', 101), 'pve1', status='running')

    # answered, so the node is not taken for one that hangs, but nothing was read
    assert got is True
    entry = guest_index.snapshot('c1')[('qemu', 101)]
    assert entry['disks'] == before and entry['name'] == 'web01'


def test_a_200_without_a_config_is_no_empty_list_for_a_guest_never_read():
    unnamed = dict(ROW, name='VM 101')
    guest_index._read_config(_mgr(None), 'c1', ('qemu', 101), 'pve1', status='running')
    entry = guest_index.snapshot('c1')[('qemu', 101)]
    assert entry['disks'] is None
    assert not (entry.get('disks') is not None and guest_index.stands_for(entry, unnamed))


def test_an_empty_config_is_still_a_config():
    assert guest_index._read_config(_mgr({}), 'c1', ('qemu', 101), 'pve1') is True
    assert guest_index.snapshot('c1')[('qemu', 101)]['disks'] == []
