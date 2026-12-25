"""A node's name in DNS gives its address only where a host key is pinned for that address.

When none of the addresses the cluster reports for a node answered, _get_node_ip_impl
looked the node's name up with this box's resolver and took the first answer that passed
a quick probe, and if none passed, the first answer anyway. That resolver is not
the cluster's: in a mesh VPN, behind a search domain or for a name as common as pve1 it
can answer with an unrelated machine, and an SSH host key nobody pinned is taken on first
use, so the cluster's login could go there. In a test rig a fake node named pve1 resolved
through a mesh VPN to a real machine and PegaProx dialled it.

An answer is taken now only when a host key is pinned for it on the port the connect dials
(so that connect checks the key instead of taking a new one) and it answers the probe.
The second half holds the pin check against the connects themselves: paramiko's SSHClient
with PegaProx's policy, the check of a Transport built by hand, and OpenSSH's own lookup.

No name is resolved anywhere real (getaddrinfo is a fake that knows pve2 only), no socket
opens (the probe's socket is a fake), and known_hosts is a file in the test's tmp dir.

MK Dec 2026
"""
import logging
import shutil
import socket
import subprocess
import types

import paramiko
import pytest

import pegaprox.utils.ssh_security as sec
from pegaprox.core.manager import PegaProxManager

CONNECTED = '10.0.0.10'
REPORTED = '10.0.0.12'        # where cluster/status puts pve2; nothing answers there
ELSEWHERE = '198.51.100.7'    # what this box's resolver says pve2 is


class _Answer:
    def __init__(self, code, data=None):
        self.status_code = code
        self._data = data

    def json(self):
        return {'data': self._data}


def _manager(ssh_port=22, endpoints=None):
    """Connected through pve1; pve2 is listed at an address that does not answer and every
    other read of it fails, so the lookup gets as far as the DNS step."""
    def api_get(url, **kw):
        if url.endswith('/cluster/status'):
            return _Answer(200, [{'type': 'node', 'name': 'pve1', 'ip': CONNECTED, 'local': 1},
                                 {'type': 'node', 'name': 'pve2', 'ip': REPORTED, 'local': 0}])
        return _Answer(595)
    return types.SimpleNamespace(
        id=None, is_connected=True, host=CONNECTED, api_port=8006,
        logger=logging.getLogger('test'), nodes={'pve1': {}, 'pve2': {}},
        config=types.SimpleNamespace(host=CONNECTED, ssh_port=ssh_port, ssh_disabled=False,
                                     node_endpoints=endpoints or {}),
        _api_get=api_get)


def _lookup(m, node='pve2'):
    return PegaProxManager._get_node_ip_impl(m, node)


@pytest.fixture
def net(monkeypatch):
    """The DNS knows pve2 only, at `answers`; the probe's socket connects where `up` says.
    Every name asked and every knock is kept."""
    seen = types.SimpleNamespace(answers=[], up=set(), names=[], knocks=[])

    class _Socket:
        def __init__(self, *a, **kw):
            pass

        def settimeout(self, t):
            pass

        def connect_ex(self, addr):
            seen.knocks.append(addr[:2])
            return 0 if addr[0] in seen.up else 111

        def close(self):
            pass

    def _dns(name, port=None, *a, **kw):
        seen.names.append(name)
        if name != 'pve2' or not seen.answers:
            raise socket.gaierror('no such name')
        return [(socket.AF_INET6, socket.SOCK_STREAM, 6, '', (a, port, 0, 0)) if ':' in a
                else (socket.AF_INET, socket.SOCK_STREAM, 6, '', (a, port))
                for a in seen.answers]

    monkeypatch.setattr(socket, 'socket', _Socket)
    monkeypatch.setattr(socket, 'getaddrinfo', _dns)
    return seen


@pytest.fixture
def known_hosts(tmp_path, monkeypatch):
    path = str(tmp_path / 'ssh_known_hosts')
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', path)
    monkeypatch.delenv('PEGAPROX_SSH_STRICT_HOST_KEYS', raising=False)
    return path


def _pin(path, name, hashed=False):
    """A pin as persist_host_keys writes one; `hashed` as OpenSSH's HashKnownHosts does."""
    pins = paramiko.hostkeys.HostKeys()
    try:
        pins.load(path)
    except FileNotFoundError:
        pass
    key = paramiko.ECDSAKey.generate()
    pins.add(paramiko.hostkeys.HostKeys.hash_host(name) if hashed else name, key.get_name(), key)
    pins.save(path)


def _knocked_at(net, address):
    return [k for k in net.knocks if k[0] == address]


# --- the DNS step -----------------------------------------------------------------------

@pytest.mark.parametrize('hashed', [False, True], ids=['plain', 'hashed'])
def test_an_answer_with_a_pinned_key_that_answers_is_taken(net, known_hosts, hashed):
    net.answers, net.up = [ELSEWHERE], {ELSEWHERE}
    _pin(known_hosts, ELSEWHERE, hashed=hashed)
    assert _lookup(_manager()) == ELSEWHERE
    assert _knocked_at(net, ELSEWHERE) == [(ELSEWHERE, 22)]
    assert net.names == ['pve2']


@pytest.mark.parametrize('pinned', [None, '198.51.100.8', '[198.51.100.7]:2222'],
                         ids=['nothing-pinned', 'another-address', 'another-port'])
def test_an_answer_that_answers_but_has_no_pinned_key_gives_no_address(net, known_hosts, pinned):
    """The mesh VPN case: pve2 resolves to a machine that answers on port 22 and that
    PegaProx never logged in to. It gets no address, and no knock either: the pin is
    read first."""
    net.answers, net.up = [ELSEWHERE], {ELSEWHERE}
    if pinned:
        _pin(known_hosts, pinned)
    assert _lookup(_manager()) is None
    assert _knocked_at(net, ELSEWHERE) == []
    assert net.names == ['pve2']


def test_a_pinned_answer_that_does_not_answer_gives_no_address(net, known_hosts):
    """It used to come back unprobed as the last resort."""
    net.answers, net.up = [ELSEWHERE], set()
    _pin(known_hosts, ELSEWHERE)
    assert _lookup(_manager()) is None
    assert _knocked_at(net, ELSEWHERE) == [(ELSEWHERE, 22)]


def test_no_answer_is_taken_without_a_probe(net, known_hosts):
    """Every answer pinned, none answers: each is knocked on once and none is taken, the
    first one is no stand-in any more."""
    net.answers, net.up = ['198.51.100.7', '198.51.100.8', '2001:db8::7'], set()
    for a in net.answers:
        _pin(known_hosts, a)
    assert _lookup(_manager()) is None
    assert [k for k in net.knocks if k[0] in net.answers] == [(a, 22) for a in net.answers]


def test_the_answer_taken_is_the_first_one_both_pinned_and_answering(net, known_hosts):
    """.7 is pinned and silent, .8 answers and is no host PegaProx knows, .9 has both."""
    net.answers = ['198.51.100.7', '198.51.100.8', '198.51.100.9']
    net.up = {'198.51.100.8', '198.51.100.9'}
    _pin(known_hosts, '198.51.100.7')
    _pin(known_hosts, '198.51.100.9')
    assert _lookup(_manager()) == '198.51.100.9'
    assert _knocked_at(net, '198.51.100.8') == []


@pytest.mark.parametrize('pinned, ssh_port, endpoints, taken', [
    ('[198.51.100.7]:2222', 2222, None, True),
    ('198.51.100.7', 2222, None, False),
    ('[198.51.100.7]:2202', 22, {'pve2': {'ssh_port': 2202}}, True),
    ('198.51.100.7', 22, {'pve2': {'ssh_port': 2202}}, False),
], ids=['cluster-port', 'cluster-port-pin-on-22', 'node-port', 'node-port-pin-on-22'])
def test_the_pin_is_read_for_the_port_the_connect_dials(net, known_hosts, pinned, ssh_port,
                                                        endpoints, taken):
    """The connect looks a key up as [address]:port off port 22, and the port is the
    node's own where its entry has one: a pin for the address on port 22 is another
    listener's."""
    net.answers, net.up = [ELSEWHERE], {ELSEWHERE}
    _pin(known_hosts, pinned)
    got = _lookup(_manager(ssh_port=ssh_port, endpoints=endpoints))
    assert got == (ELSEWHERE if taken else None)
    port = 2202 if endpoints else ssh_port
    assert _knocked_at(net, ELSEWHERE) == ([(ELSEWHERE, port)] if taken else [])


def test_a_declined_answer_ends_where_the_lookup_ended_before(net, known_hosts):
    """After the DNS step comes only what was there: the node is literally the host
    connected to, or there is no address. No new guess."""
    net.answers, net.up = [ELSEWHERE], {ELSEWHERE}
    m = _manager()
    m.host = m.config.host = 'pve2.lab'
    assert _lookup(m) == 'pve2.lab'
    m.host = m.config.host = 'pve3.lab'
    assert _lookup(m) is None
    assert _knocked_at(net, ELSEWHERE) == []


# --- the pin check is the connect's ----------------------------------------------------

CASES = [
    # (what is pinned, the address, the port), and whether that is a pin for it
    ('198.51.100.7', '198.51.100.7', 22, True),
    ('[198.51.100.7]:2222', '198.51.100.7', 2222, True),
    ('198.51.100.7', '198.51.100.7', 2222, False),
    ('[198.51.100.7]:2222', '198.51.100.7', 22, False),
    ('198.51.100.8', '198.51.100.7', 22, False),
    ('2001:db8::7', '2001:db8::7', 22, True),
    ('[2001:db8::7]:2222', '2001:db8::7', 2222, True),
    ('hashed 198.51.100.7', '198.51.100.7', 22, True),
    ('hashed [198.51.100.7]:2222', '198.51.100.7', 2222, True),
    ('hashed 198.51.100.8', '198.51.100.7', 22, False),
]
IDS = [f'{p}@{a}:{port}' for p, a, port, _ in CASES]


def _pin_case(path, pinned):
    hashed = pinned.startswith('hashed ')
    _pin(path, pinned.split(' ', 1)[-1], hashed=hashed)


class _LoggedIn(Exception):
    """The connect got past the host key and went on to the login."""


class _Transport:
    """What SSHClient.connect asks of its transport up to the host key. The key it shows
    is a stranger's, one nobody pinned."""
    gss_kex_used = False
    gss_host = None

    def __init__(self, sock, **kw):
        self._opts = types.SimpleNamespace(key_types=['ecdsa-sha2-nistp256', 'ssh-ed25519'])

    def use_compression(self, compress=False):
        pass

    def set_gss_host(self, **kw):
        pass

    def get_security_options(self):
        return self._opts

    def start_client(self, timeout=None):
        pass

    def get_remote_server_key(self):
        return STRANGER

    def close(self):
        pass


STRANGER = paramiko.ECDSAKey.generate()


def _connect_with_a_strangers_key(address, port=22):
    """What paramiko's SSHClient under apply_host_key_policy, as _ssh_connect builds it,
    does with a stranger's key there: 'pin' (refused, the key is not the pinned one),
    'refused' (for another reason) or 'taken' (on first use, and the login starts)."""
    client = paramiko.SSHClient()
    sec.apply_host_key_policy(client, paramiko)

    def _auth(*a, **kw):
        raise _LoggedIn()
    client._auth = _auth
    try:
        client.connect(address, port=port, username='root', password='x', sock=object(),
                       transport_factory=_Transport, allow_agent=False, look_for_keys=False)
    except _LoggedIn:
        return 'taken'
    except paramiko.BadHostKeyException:
        return 'pin'
    except paramiko.SSHException:
        return 'refused'
    return 'no login'


@pytest.mark.parametrize('pinned, address, port, expected', CASES, ids=IDS)
def test_a_pin_is_what_stops_the_ssh_client_taking_a_key(known_hosts, pinned, address, port,
                                                         expected):
    """The SSHClient of _ssh_connect: where host_key_pinned says pinned, a stranger's key
    is refused against the pin, everywhere else it is taken on first use."""
    _pin_case(known_hosts, pinned)
    said = sec.host_key_pinned(address, port)
    assert _connect_with_a_strangers_key(address, port) == ('pin' if said else 'taken')
    assert said is expected


@pytest.mark.parametrize('pinned, address, port, expected', CASES, ids=IDS)
def test_a_pin_is_what_stops_the_transport_check_taking_a_key(known_hosts, pinned, address,
                                                              port, expected):
    """verify_transport_host_key, the check of the keyboard-interactive login and the SSH
    pool: the same answer."""
    _pin_case(known_hosts, pinned)
    said = sec.host_key_pinned(address, port)
    try:
        sec.verify_transport_host_key(types.SimpleNamespace(get_remote_server_key=lambda: STRANGER),
                                      address, paramiko, port=port)
        outcome = 'taken'
    except paramiko.BadHostKeyException:
        outcome = 'pin'
    assert outcome == ('pin' if said else 'taken')
    assert said is expected


@pytest.mark.skipif(not shutil.which('ssh-keygen'), reason='no OpenSSH ssh-keygen here')
@pytest.mark.parametrize('pinned, address, port, expected', CASES, ids=IDS)
def test_openssh_finds_the_same_pins(known_hosts, pinned, address, port, expected):
    """The subprocess ssh and scp of the node paths read the same file (cli_hostkey_opts)
    and look a host up under the same name: ssh-keygen -F is that lookup, run on the file
    and nothing else."""
    _pin_case(known_hosts, pinned)
    name = address if port == 22 else f'[{address}]:{port}'
    found = subprocess.run(['ssh-keygen', '-F', name, '-f', known_hosts],
                           capture_output=True, timeout=30).returncode == 0
    assert found is sec.host_key_pinned(address, port)
    assert found is expected


def test_pins_before_a_damaged_line_still_count(known_hosts):
    """paramiko's load() stops at a truncated entry and keeps what it read before it, for
    the connect as here. A pin behind the damage is no pin (that connect refuses any key
    there until the file is repaired)."""
    _pin(known_hosts, '198.51.100.7')
    key = paramiko.ECDSAKey.generate()
    with open(known_hosts, 'a') as f:
        f.write('198.51.100.8 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n')
        f.write(f'198.51.100.9 {key.get_name()} {key.get_base64()}\n')
    assert sec.host_key_pinned('198.51.100.7', 22) is True
    assert _connect_with_a_strangers_key('198.51.100.7') == 'pin'
    assert sec.host_key_pinned('198.51.100.9', 22) is False
    assert _connect_with_a_strangers_key('198.51.100.9') == 'refused'
