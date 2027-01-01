"""The transfer network check dials each target address from a node of the source cluster
through an inner `bash -c`. The address comes from the target cluster's own answer to
/nodes/<n>/network, and ipaddress keeps any text after a '%' as an IPv6 zone, `$(id)` as
well. So a zoned address is no transfer address, the probe refuses one, and the inner bash
gets a fixed script with address and port as its arguments.
MK Jan 2027
"""
import shutil
import socket
import subprocess

import pytest

import pegaprox.core.transfer_net as xn
from test_transfer_network import (CHECK, CID, _Pve, _fresh_caches, _iface, _manager,  # noqa: F401
                                   chk, view)

ZONED = 'fd00::1%$(id >written-by-the-target)'


@pytest.mark.parametrize('addr', [ZONED, 'fd00::1%eth0', 'fd00::1%0', 'fd00::1%`id`'])
def test_a_zoned_address_is_no_node_address(addr):
    entries = [{'iface': 'vmbr1', 'address6': addr, 'active': 1},
               {'iface': 'vmbr2', 'cidr6': addr + '/64', 'active': 1}]
    assert xn.addresses_of(entries) == []
    # the plain twin next to it is still read
    assert xn.addresses_of([{'iface': 'vmbr1', 'address6': 'fd00::1'}]) == [('vmbr1', 'fd00::1', False)]


@pytest.mark.parametrize('addr', [ZONED, 'fd00::1%eth0'])
def test_the_probe_refuses_a_zoned_address(addr):
    with pytest.raises(ValueError):
        xn.probe_command([addr])


def test_the_inner_script_is_the_same_for_every_address():
    cmd = xn.probe_command(['10.20.0.11', 'fd00:20::11'], port=8006)
    inner = "bash -c 'exec 3<>\"/dev/tcp/$1/$2\"' "
    assert cmd.count(inner + "_ 10.20.0.11 8006 ") == 1
    assert cmd.count(inner + "_ fd00:20::11 8006 ") == 1
    assert '/dev/tcp/10.20.0.11' not in cmd and '/dev/tcp/fd00' not in cmd


def _listener(family, host):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.bind((host, 0))
    s.listen(4)
    return s


@pytest.mark.skipif(not shutil.which('bash') or not shutil.which('timeout'), reason='needs bash and timeout')
def test_the_probe_still_reaches_a_listening_address_over_both_families(tmp_path):
    cwd = tmp_path / 'node'
    cwd.mkdir()
    v4 = _listener(socket.AF_INET, '127.0.0.1')
    try:
        v6 = _listener(socket.AF_INET6, '::1')
    except OSError:
        v6 = None
    closed = _listener(socket.AF_INET, '127.0.0.1')
    closed_port = closed.getsockname()[1]
    closed.close()
    try:
        cases = [('127.0.0.1', v4.getsockname()[1], True), ('127.0.0.1', closed_port, False)]
        if v6:
            cases.append(('::1', v6.getsockname()[1], True))
        for addr, port, ok in cases:
            out = subprocess.run(['bash', '-c', xn.probe_command([addr], port=port, timeout=3)],
                                 capture_output=True, text=True, timeout=20, cwd=cwd).stdout
            assert xn.parse_probe(out, 1)[0][0] is ok, (addr, port, out)
    finally:
        v4.close()
        if v6:
            v6.close()
    assert list(cwd.iterdir()) == []


def test_a_target_node_reporting_a_zoned_address_gets_no_probe(chk):
    chk.mgr.config.transfer_network = 'fd00::/64'
    chk.mgr.pve = _Pve(nets={'pve1': [_iface('vmbr0', '10.0.0.11/24'),
                                      {'iface': 'vmbr1', 'type': 'bridge', 'address6': ZONED, 'active': 1}],
                             'pve2': [_iface('vmbr0', '10.0.0.12/24')], 'pve3': [_iface('vmbr0', '10.0.0.13/24')]})
    chk.mgr._api_get = chk.mgr.pve.get
    r = chk.admin.post(CHECK, json={'source_cluster': CID, 'source_node': 'a1'})
    assert r.status_code == 200, r.get_data(as_text=True)
    rows = {n['node']: n for n in r.get_json()['nodes']}
    assert rows['pve1'] == {'node': 'pve1', 'address': None, 'status': 'none'}
    assert chk.src.ran == []
