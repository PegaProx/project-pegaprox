"""The HA address fallback takes a DNS answer only where a host key is pinned for it.

When the cluster reported no address for a node, _ha_get_all_node_ips resolved the node's
name and its .local, .lan and .cluster variants with this box's resolver and listed every
answer. The split-brain check logs in with the cluster's credentials at each address on
that list, and _ha_get_node_ip handed the first one out even when nothing answered there,
to the quorum, fencing and agent steps that SSH to it. This resolver is not the cluster's:
in a mesh VPN or behind a search domain a name like pve2 can answer with another machine.

A DNS answer is listed now only as the DNS step of _get_node_ip_impl takes one: a host key
pinned for it on the port the connect dials, an answer on the probe (the pin read first,
so a stranger gets no knock), and never the connected host or a loopback address. It is
marked as a DNS answer, and _ha_get_node_ip does not hand one out as its unanswered last
resort. What the cluster and the HA settings report is handled as before.

No name is resolved anywhere real (getaddrinfo is a fake that knows pve2 and its
variants only), no socket opens (the probe's socket is a fake), and known_hosts is a file
in the test's tmp dir.

MK Dec 2026
"""
import logging
import socket
import types

import paramiko
import pytest

import pegaprox.utils.ssh_security as sec
from pegaprox.core.manager import NodeIpList, PegaProxManager

CONNECTED = '10.0.0.10'
REPORTED = '10.0.0.12'        # where cluster/status puts pve2, when a test says it does
ELSEWHERE = '198.51.100.7'    # what this box's resolver says pve2 is


class _Answer:
    def __init__(self, code, data=None):
        self.status_code = code
        self._data = data

    def json(self):
        return {'data': self._data}


def _manager(reported=False, override=None, ssh_port=22, endpoints=None):
    """A cluster that reports nothing about pve2 unless `reported` (cluster/status then
    lists it at REPORTED); `override` is an address typed into the HA settings."""
    def get(url, **kw):
        if reported and url.endswith('/cluster/status'):
            return _Answer(200, [{'type': 'node', 'name': 'pve1', 'ip': CONNECTED, 'local': 1},
                                 {'type': 'node', 'name': 'pve2', 'ip': REPORTED, 'local': 0}])
        return _Answer(595)
    m = types.SimpleNamespace(
        id=None, host=CONNECTED, api_port=8006, logger=logging.getLogger('test'),
        ha_config={'node_ips': {'pve2': override}} if override else {},
        config=types.SimpleNamespace(host=CONNECTED, ssh_port=ssh_port, ssh_disabled=False,
                                     node_endpoints=endpoints or {}),
        _get_node_ip=lambda n: None,
        _create_session=lambda: types.SimpleNamespace(get=get))
    m._ha_get_all_node_ips = lambda n: PegaProxManager._ha_get_all_node_ips(m, n)
    return m


@pytest.fixture
def net(monkeypatch):
    """The DNS knows the names in `answers` ({name: [addresses]}); the probe's socket
    connects where `up` holds (address, port). Every name asked and every knock is kept."""
    seen = types.SimpleNamespace(answers={}, up=set(), names=[], knocks=[])

    class _Socket:
        def __init__(self, *a, **kw):
            pass

        def settimeout(self, t):
            pass

        def connect_ex(self, addr):
            seen.knocks.append(addr[:2])
            return 0 if addr[:2] in seen.up else 111

        def close(self):
            pass

    def _dns(name, port=None, *a, **kw):
        seen.names.append(name)
        if name not in seen.answers:
            raise socket.gaierror('no such name')
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, '', (a, port or 0, 0, 0)) if ':' in a
                else (socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port or 0))
                for a in seen.answers[name]]

    monkeypatch.setattr(socket, 'socket', _Socket)
    monkeypatch.setattr(socket, 'getaddrinfo', _dns)
    return seen


@pytest.fixture
def known_hosts(tmp_path, monkeypatch):
    path = str(tmp_path / 'ssh_known_hosts')
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', path)
    return path


def _pin(path, *names):
    pins = paramiko.hostkeys.HostKeys()
    try:
        pins.load(path)
    except FileNotFoundError:
        pass
    for name in names:
        key = paramiko.ECDSAKey.generate()
        pins.add(name, key.get_name(), key)
    pins.save(path)


def _all_ips(m, node='pve2'):
    return PegaProxManager._ha_get_all_node_ips(m, node)


def _knocked_at(net, address):
    return [k for k in net.knocks if k[0] == address]


# --- _ha_get_all_node_ips ---------------------------------------------------------------

def test_a_pinned_answer_that_answers_is_listed_as_a_dns_answer(net, known_hosts):
    net.answers, net.up = {'pve2': [ELSEWHERE]}, {(ELSEWHERE, 22)}
    _pin(known_hosts, ELSEWHERE)
    ips = _all_ips(_manager())
    assert ips == [ELSEWHERE]
    assert getattr(ips, 'from_dns', None) == {ELSEWHERE}
    assert _knocked_at(net, ELSEWHERE) == [(ELSEWHERE, 22)]


@pytest.mark.parametrize('pinned', [None, '198.51.100.8', '[198.51.100.7]:2222'],
                         ids=['nothing-pinned', 'another-address', 'another-port'])
def test_an_answer_without_a_pinned_key_is_not_listed(net, known_hosts, pinned):
    """The machine the name resolves to answers on port 22, and PegaProx never logged in
    there: not listed, so the split-brain check does not log in there either, and no
    knock."""
    net.answers, net.up = {'pve2': [ELSEWHERE]}, {(ELSEWHERE, 22)}
    if pinned:
        _pin(known_hosts, pinned)
    assert _all_ips(_manager()) == []
    assert _knocked_at(net, ELSEWHERE) == []


def test_a_pinned_answer_that_does_not_answer_is_not_listed(net, known_hosts):
    net.answers, net.up = {'pve2': [ELSEWHERE]}, set()
    _pin(known_hosts, ELSEWHERE)
    assert _all_ips(_manager()) == []
    assert _knocked_at(net, ELSEWHERE) == [(ELSEWHERE, 22)]


def test_the_name_variants_follow_the_same_rule(net, known_hosts):
    """.local is pinned and answers, .lan answers and is no host PegaProx knows, .cluster
    is pinned and silent: one of the three is listed."""
    net.answers = {'pve2.local': ['198.51.100.7'], 'pve2.lan': ['198.51.100.8'],
                   'pve2.cluster': ['198.51.100.9']}
    net.up = {('198.51.100.7', 22), ('198.51.100.8', 22)}
    _pin(known_hosts, '198.51.100.7', '198.51.100.9')
    assert _all_ips(_manager()) == ['198.51.100.7']
    assert net.names == ['pve2', 'pve2.local', 'pve2.lan', 'pve2.cluster']
    assert _knocked_at(net, '198.51.100.8') == []


@pytest.mark.parametrize('answer', [CONNECTED, '127.0.1.1', '::1'])
def test_the_connected_host_and_loopback_are_no_dns_answer(net, known_hosts, answer):
    """The connected host's key is the one pinned for sure: a node whose name resolves to
    it would get that node's login (and its own root password) there."""
    net.answers, net.up = {'pve2': [answer]}, {(answer, 22)}
    _pin(known_hosts, answer)
    assert _all_ips(_manager()) == []


@pytest.mark.parametrize('pinned, ssh_port, endpoints, port', [
    ('[198.51.100.7]:2222', 2222, None, 2222),
    ('198.51.100.7', 2222, None, None),
    ('[198.51.100.7]:2202', 22, {'pve2': {'ssh_port': 2202}}, 2202),
    ('198.51.100.7', 22, {'pve2': {'ssh_port': 2202}}, None),
], ids=['cluster-port', 'cluster-port-pin-on-22', 'node-port', 'node-port-pin-on-22'])
def test_the_pin_is_read_for_the_port_the_connect_dials(net, known_hosts, pinned, ssh_port,
                                                        endpoints, port):
    """[address]:port off port 22, the node's own port where its entry has one; `port`
    None: not listed."""
    net.answers = {'pve2': [ELSEWHERE]}
    net.up = {(ELSEWHERE, 22), (ELSEWHERE, 2222), (ELSEWHERE, 2202)}
    _pin(known_hosts, pinned)
    ips = _all_ips(_manager(ssh_port=ssh_port, endpoints=endpoints))
    assert ips == ([ELSEWHERE] if port else [])
    assert _knocked_at(net, ELSEWHERE) == ([(ELSEWHERE, port)] if port else [])


@pytest.mark.parametrize('kind', ['cluster', 'override'])
def test_what_the_cluster_or_the_settings_report_is_handled_as_before(net, known_hosts, kind):
    """No pin, no probe and no DNS for those, and nothing of it is a DNS answer."""
    net.answers, net.up = {'pve2': [ELSEWHERE]}, set()
    if kind == 'cluster':
        ips, expected = _all_ips(_manager(reported=True)), [REPORTED]
    else:
        ips, expected = _all_ips(_manager(override='10.0.0.99')), ['10.0.0.99']
    assert ips == expected
    assert getattr(ips, 'from_dns', frozenset()) == frozenset()
    assert net.names == [] and net.knocks == []


# --- _ha_get_node_ip ---------------------------------------------------------------------

def test_a_dns_answer_is_never_the_unanswered_last_resort(net, known_hosts):
    """Pinned and answering on SSH, so it is listed, but silent on 8006: it used to be
    handed out all the same."""
    net.answers, net.up = {'pve2': [ELSEWHERE]}, {(ELSEWHERE, 22)}
    _pin(known_hosts, ELSEWHERE)
    assert PegaProxManager._ha_get_node_ip(_manager(), 'pve2') is None
    assert (ELSEWHERE, 8006) in net.knocks


def test_a_dns_answer_that_answers_there_is_taken(net, known_hosts):
    net.answers, net.up = {'pve2': [ELSEWHERE]}, {(ELSEWHERE, 22), (ELSEWHERE, 8006)}
    _pin(known_hosts, ELSEWHERE)
    assert PegaProxManager._ha_get_node_ip(_manager(), 'pve2') == ELSEWHERE


@pytest.mark.parametrize('kind', ['cluster', 'override', 'plain-list', 'mixed'])
def test_an_address_the_cluster_or_the_settings_gave_is_still_the_last_resort(net, known_hosts,
                                                                              kind):
    """Nothing answers anywhere: the first address that is not a DNS answer comes back as
    it did, for the fencing steps that try it. A plain list (a manager that does not mark
    its answers) reads as the cluster's."""
    net.up = set()
    if kind == 'cluster':
        m, expected = _manager(reported=True), REPORTED
    elif kind == 'override':
        m, expected = _manager(override='[2001:db8::99]'), '2001:db8::99'
    else:
        m = _manager()
        listed = ([REPORTED] if kind == 'plain-list'
                  else NodeIpList([REPORTED, ELSEWHERE], from_dns=[ELSEWHERE]))
        m._ha_get_all_node_ips = lambda n: listed
        expected = REPORTED
    assert PegaProxManager._ha_get_node_ip(m, 'pve2') == expected


def test_only_dns_answers_and_none_answers_is_no_address(net, known_hosts):
    m = _manager()
    m._ha_get_all_node_ips = lambda n: NodeIpList([ELSEWHERE, '198.51.100.8'],
                                                  from_dns=[ELSEWHERE, '198.51.100.8'])
    assert PegaProxManager._ha_get_node_ip(m, 'pve2') is None
    assert [k for k in net.knocks if k[1] == 8006] == [(ELSEWHERE, 8006), ('198.51.100.8', 8006)]
