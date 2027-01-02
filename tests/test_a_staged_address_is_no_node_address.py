"""An interface address that is only saved, never applied, is no address of the node.

PVE lists /nodes/<node>/network from interfaces.new when there is one, edits saved and not
applied included, and names them in 'changes'. A node.network holder (a Tenant
Administrator) can save such an edit through PegaProx. The cross-hypervisor engine took the
first bridge address of that list for the node, and the manager's resolver scored a staged
address on the management bridge highest: either way the next SSH login, with the cluster's
stored root password, went to the machine the edit named, while the node kept running on
its own address. The engine asks the manager now, and the manager reads the list without
what only the diff adds.

pve1 (10.0.0.11) is the node PegaProx is connected to, pve2 runs on 10.0.0.12, and
10.66.0.66/24 is staged on its vmbr0. Every SSH port answers the probe, the one at
10.66.0.66 too. MK Jan 2027
"""
import logging
import socket
import types

import pytest

from pegaprox.core import node_creds, xhm
from pegaprox.core.manager import PegaProxManager

HEAD = ("--- /etc/network/interfaces\t2027-01-01 10:00:00.000000000 +0100\n"
        "+++ /etc/network/interfaces.new\t2027-01-01 10:05:00.000000000 +0100\n"
        "@@ -5,7 +5,7 @@\n auto vmbr0\n iface vmbr0 inet static\n")
STAGED = {
    'data': [{'iface': 'vmbr0', 'type': 'bridge', 'active': 1, 'address': '10.66.0.66',
              'cidr': '10.66.0.66/24', 'netmask': '24', 'gateway': '10.0.0.1'}],
    'changes': HEAD + "-\taddress 10.0.0.12/24\n+\taddress 10.66.0.66/24\n \tgateway 10.0.0.1\n",
}
# any edit of the file: PVE writes it anew, and an address with a netmask line comes back as
# address/prefix. Nothing about the address changed
REWRITTEN = {
    'data': [{'iface': 'vmbr0', 'type': 'bridge', 'active': 1, 'address': '10.0.0.12',
              'cidr': '10.0.0.12/24', 'netmask': '24', 'gateway': '10.0.0.1'}],
    'changes': HEAD + "-\taddress 10.0.0.12\n-\tnetmask 255.255.255.0\n+\taddress 10.0.0.12/24\n"
                      " \tgateway 10.0.0.1\n-\tbridge-stp off\n+\tbridge-stp on\n",
}
PVE1 = {'data': [{'iface': 'vmbr0', 'type': 'bridge', 'active': 1, 'address': '10.0.0.11',
                  'cidr': '10.0.0.11/24', 'netmask': '24'}]}


class _Answer:
    def __init__(self, code, body):
        self.status_code, self._body = code, body

    def json(self):
        return self._body


def _cluster(pve2_net=STAGED, corosync_apart=False):
    """A manager of pve1 and pve2. corosync_apart: /cluster/status gives pve2 its ring
    address on a network of its own, which the resolver does not take for SSH."""
    status = [{'type': 'node', 'name': 'pve1', 'ip': '10.0.0.11', 'local': 1},
              {'type': 'node', 'name': 'pve2', 'ip': '172.16.0.12' if corosync_apart else '10.0.0.12', 'local': 0}]

    def api_get(url, **kw):
        if url.endswith('/cluster/status'):
            return _Answer(200, {'data': status})
        if url.endswith('/nodes/pve1/network'):
            return _Answer(200, PVE1)
        if url.endswith('/nodes/pve2/network'):
            return _Answer(200, pve2_net)
        return _Answer(404, {'data': []})
    m = types.SimpleNamespace(
        id='lab', is_connected=True, host='10.0.0.11', raw_host='10.0.0.11', api_port=8006,
        logger=logging.getLogger('test'), ha_config={}, withhold_node_passwords=frozenset(),
        config=types.SimpleNamespace(host='10.0.0.11', ssh_port=22, ssh_disabled=False),
        nodes={'pve1': {'node': 'pve1'}, 'pve2': {'node': 'pve2'}},
        _api_get=api_get, _create_session=lambda: types.SimpleNamespace(get=lambda url, **kw: api_get(url)))
    m.configured_host = lambda name: None
    m.connect_to_proxmox = lambda: True
    m._is_node_blocked = lambda name: (False, 0)
    m._reset_node_failures = m._register_node_failure = lambda name: None
    for name in ('_get_node_ip', '_get_node_ip_impl', 'member_node_ip'):
        setattr(m, name, getattr(PegaProxManager, name).__get__(m))
    return m


@pytest.fixture
def world(monkeypatch):
    """Every SSH port answers, DNS knows no name; which addresses were knocked on and which
    went into the address book of node passwords."""
    seen = types.SimpleNamespace(knocked=[], noted=[])

    class _Socket:
        def __init__(self, *a, **kw):
            pass

        def settimeout(self, t):
            pass

        def connect_ex(self, addr):
            seen.knocked.append(addr[0])
            return 0

        def close(self):
            pass

    def _no_dns(name, *a, **kw):
        raise socket.gaierror('no such name')
    monkeypatch.setattr(socket, 'socket', _Socket)
    monkeypatch.setattr(socket, 'getaddrinfo', _no_dns)
    monkeypatch.setattr(node_creds, 'note_address', lambda cid, node, addr, **kw: seen.noted.append(addr))
    return seen


def test_the_migration_engine_dials_the_node_where_it_runs_not_the_staged_address(world):
    assert xhm._resolve_pve_node_ip(_cluster(), 'pve2') == '10.0.0.12'
    assert '10.66.0.66' not in world.knocked and '10.66.0.66' not in world.noted


def test_the_manager_takes_no_staged_address_with_corosync_on_a_network_of_its_own(world):
    m = _cluster(corosync_apart=True)
    assert m._get_node_ip('pve2') is None
    assert xhm._resolve_pve_node_ip(m, 'pve2') is None
    assert '10.66.0.66' not in world.knocked and '10.66.0.66' not in world.noted


def test_the_split_brain_check_lists_no_staged_address(world):
    ips = PegaProxManager._ha_get_all_node_ips(_cluster(), 'pve2')
    assert '10.0.0.12' in ips and '10.66.0.66' not in ips, ips
    assert '10.66.0.66' not in world.noted


def test_an_address_the_diff_only_rewrites_stays_the_nodes(world):
    # counterproof: the resolver still reads the list, STEP 2 places pve2 from it
    assert _cluster(REWRITTEN, corosync_apart=True)._get_node_ip('pve2') == '10.0.0.12'
    assert '10.0.0.12' in PegaProxManager._ha_get_all_node_ips(_cluster(REWRITTEN, corosync_apart=True), 'pve2')


# --------------------------------------------------------------------------- the list

def _rows(answer):
    return PegaProxManager._applied_interfaces(answer)


def test_without_a_pending_change_the_list_is_as_pve_sent_it():
    rows = [{'iface': 'vmbr0', 'address': '10.0.0.12', 'cidr': '10.0.0.12/24'}]
    assert _rows({'data': rows}) == rows
    assert _rows({'data': rows, 'changes': ''}) == rows
    assert _rows({}) == [] and _rows(None) == []


def test_a_staged_address_leaves_its_row_without_an_address():
    row, = _rows(STAGED)
    assert row['iface'] == 'vmbr0' and row['gateway'] == '10.0.0.1'
    assert not {'address', 'cidr', 'netmask'} & set(row)


def test_a_new_bridge_that_is_only_staged_has_no_address_either():
    answer = {'data': PVE1['data'] + [{'iface': 'vmbr9', 'type': 'bridge', 'address': '10.66.0.66',
                                       'cidr': '10.66.0.66/24'}],
              'changes': HEAD.replace(' auto vmbr0\n iface vmbr0 inet static\n', '') +
              "+auto vmbr9\n+iface vmbr9 inet static\n+\taddress 10.66.0.66/24\n+\tbridge-ports none\n"}
    rows = _rows(answer)
    assert rows[0] == PVE1['data'][0]
    assert rows[1] == {'iface': 'vmbr9', 'type': 'bridge'}


def test_ipv4_and_ipv6_are_dropped_each_on_their_own():
    answer = {'data': [{'iface': 'vmbr0', 'address': '10.0.0.12', 'cidr': '10.0.0.12/24',
                        'address6': 'fd00::66', 'cidr6': 'fd00::66/64', 'netmask6': '64'}],
              'changes': HEAD + "+iface vmbr0 inet6 static\n+\taddress fd00::66/64\n"}
    row, = _rows(answer)
    assert row == {'iface': 'vmbr0', 'address': '10.0.0.12', 'cidr': '10.0.0.12/24'}
