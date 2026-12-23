"""One address, one listener, however the address and the port in the map are written.

The node's own port goes with the address its entry names, and only there: at another
address of that node it answers on the cluster's port. That decision rests on telling
whether the address about to be dialled is the entry's. 2001:db8::10 and 2001:DB8:0::10
are one address; read as two, the node's address was dialled on the cluster's port, and
behind a forward that is the forward's own sshd, offered the node's login.

The ports in the map are judged as the save judges them. A map reaches a running config
without normalize_node_endpoints as well (a standby hands the synced row over field by
field), and int() of what it held made True into port 1, kept 70000 and raised on a word.
MK Dec 2026 (#1333 review)
"""
import json
import types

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


# --- a port of the map, judged as the save judges it ------------------------------------

@pytest.mark.parametrize('port', [True, 70000, 0, -22, 2201.5, 'ssh', '2202x', [2202]])
def test_a_port_the_save_would_refuse_is_the_clusters(port):
    cfg = _cfg({})
    cfg.node_endpoints = {'node02': {'host': V6, 'ssh_port': port, 'api_port': port}}
    assert ssh_port_of(cfg, 'node02', V6) == 22
    assert api_port_of(cfg, 'node02', V6) == 8006


def test_a_port_written_as_text_is_that_port():
    cfg = _cfg({})
    cfg.node_endpoints = {'node02': {'host': V6, 'ssh_port': '2202'}}
    assert ssh_port_of(cfg, 'node02', V6) == 2202


def test_a_synced_row_reaches_the_manager_as_a_manager_is_built_from_it(db, monkeypatch):
    """The standby's refresh handed the map over as the row reads, and nothing on the way
    to a dial judged it again."""
    from pegaprox.core import ha
    import pegaprox.globals as g
    cid = 'cluster_1'
    db.save_cluster(cid, dict(ROW))
    raw = {'node02': {'host': f'[{V6}]', 'ssh_port': True},
           'node03': {'host': 'https://pve3.example.net/', 'ssh_port': '2203'},
           'node04': {'api_port': 70000}}
    db.execute("UPDATE clusters SET node_endpoints = ? WHERE id = ?", (json.dumps(raw), cid))
    cfg = PegaProxConfig(dict(ROW))
    monkeypatch.setitem(g.cluster_managers, cid, types.SimpleNamespace(config=cfg))
    ha._refresh_managers()
    want = {'node02': {'host': V6}, 'node03': {'ssh_port': 2203}}
    assert cfg.node_endpoints == want
    assert PegaProxConfig(db.get_all_clusters()[cid]).node_endpoints == want
