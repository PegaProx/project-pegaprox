"""One address, one listener, however the address and the port in the map are written.

The node's own port goes with the address its entry names, and only there: at another
address of that node it answers on the cluster's port. That decision rests on telling
whether the address about to be dialled is the entry's. 2001:db8::10 and 2001:DB8:0::10
are one address; read as two, the node's address was dialled on the cluster's port, and
behind a forward that is the forward's own sshd, offered the node's login.
MK Dec 2026 (#1333 review)
"""
import pytest

from pegaprox.models.tasks import (PegaProxConfig, api_port_of, endpoint_nodes_at, is_endpoint_host,
                                   same_host, ssh_port_of)

V6 = '2001:db8::10'
ROW = {'name': 'lab', 'host': '10.40.0.1', 'user': 'root@pam', 'pass': 'p', 'ssh_port': 22,
       'api_port': 8006}


def _cfg(endpoints):
    return PegaProxConfig(dict(ROW, node_endpoints=endpoints))


@pytest.mark.parametrize('a, b', [
    (V6, '2001:DB8:0:0::10'),
    (V6, '2001:0db8:0000:0000:0000:0000:0000:0010'),
    (V6, f'[{V6}]'),
    ('pve2.example.net', 'PVE2.example.net.'),
    ('10.40.0.12', '10.40.0.12'),
])
def test_two_spellings_of_one_address_are_one(a, b):
    assert same_host(a, b) and same_host(b, a)


@pytest.mark.parametrize('a, b', [
    (V6, '2001:db8::11'),
    ('10.40.0.12', '10.40.0.13'),
    ('pve2.example.net', 'pve3.example.net'),
    ('', ''), (None, None), ('.', '.'),
])
def test_two_addresses_stay_two(a, b):
    assert not same_host(a, b)


def test_the_node_keeps_its_ports_at_its_address_written_another_way():
    cfg = _cfg({'node02': {'host': V6, 'ssh_port': 2202, 'api_port': 8007}})
    for spelling in ('2001:DB8:0:0::10', '2001:0db8::0010', f'[{V6}]'):
        assert ssh_port_of(cfg, 'node02', spelling) == 2202, spelling
        assert api_port_of(cfg, 'node02', spelling) == 8007, spelling
    # its other address is still the cluster's port
    assert ssh_port_of(cfg, 'node02', '2001:db8::12') == 22


def test_the_forward_is_known_as_one_whatever_the_spelling():
    cfg = _cfg({'node01': {'host': V6, 'ssh_port': 2201},
                'node02': {'host': V6, 'ssh_port': 2202}})
    assert is_endpoint_host(cfg, '2001:DB8:0::10')
    assert endpoint_nodes_at(cfg, '2001:DB8:0::10', 2202) == {'node02'}
