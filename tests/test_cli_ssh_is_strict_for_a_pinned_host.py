"""The command-line ssh, scp and sshpass take no new host key where a key is pinned.

cli_hostkey_opts gave every subprocess ssh accept-new (trust on first use) unless strict
mode was on or the instance a standby, whatever the host. The paramiko paths take no new
key for a host they hold a pin for (BadHostKeyException, the type check of
verify_transport_host_key). A command that names its host and port now gets
StrictHostKeyChecking=yes where the file it reads (UserKnownHostsFile) pins a key there,
looked up as host_key_pinned does; an unknown host keeps trust on first use.

OpenSSH refuses a key that is not the pinned one by itself, one of another type too
(REMOTE HOST IDENTIFICATION HAS CHANGED, under accept-new as well: the last test runs the
real client). The value matters where OpenSSH does not find the pin under the name it looks
up. It lowercases the host, so a hashed entry of a mixed-case name is none to it, and
under accept-new it took a stranger's key there next to the pin.

ssh, scp and sshpass are captured, never run, except the one real ssh of the last test: it
talks over its ProxyCommand to a paramiko server in a child process, no socket to anything.
known_hosts is a file in the test's tmp dir.

MK Dec 2026
"""
import logging
import os
import shlex
import shutil
import subprocess
import sys
import types
from unittest.mock import MagicMock

import paramiko
import pytest

import pegaprox.core.manager as mgrmod
import pegaprox.utils.ssh as ssh_mod
import pegaprox.utils.ssh_security as sec
from pegaprox.core import ha_transport
from pegaprox.models.tasks import PegaProxConfig

NODE_IP = '10.0.0.7'
FENCED = '10.0.0.12'


@pytest.fixture(autouse=True)
def known_hosts(tmp_path, monkeypatch):
    path = str(tmp_path / 'ssh_known_hosts')
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', path)
    monkeypatch.delenv('PEGAPROX_SSH_STRICT_HOST_KEYS', raising=False)
    monkeypatch.setattr(sec, 'pins_host_keys_here', lambda: True)
    return path


def _pin(path, name, hashed=False, key=None):
    """A pin as persist_host_keys writes one; `hashed` as HashKnownHosts does."""
    pins = paramiko.hostkeys.HostKeys()
    if os.path.exists(path):
        pins.load(path)
    key = key or paramiko.ECDSAKey.generate()
    pins.add(paramiko.hostkeys.HostKeys.hash_host(name) if hashed else name, key.get_name(), key)
    pins.save(path)


def _strictness(argv):
    return [a.split('=', 1)[1] for a in argv if a.startswith('StrictHostKeyChecking=')]


# --- the helper ------------------------------------------------------------------------

CASES = [
    # (what is pinned, the host the command dials, its port), and whether that is a pin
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
    ('pve7.lab', 'pve7.lab', 22, True),
]


@pytest.mark.parametrize('pinned, host, port, expected', CASES,
                         ids=[f'{p}@{h}:{port}' for p, h, port, _ in CASES])
def test_a_host_with_a_pin_gets_yes_and_one_without_accept_new(known_hosts, pinned, host,
                                                               port, expected):
    hashed = pinned.startswith('hashed ')
    _pin(known_hosts, pinned.split(' ', 1)[-1], hashed=hashed)

    assert sec.cli_hostkey_opts(host, port) == ('yes' if expected else 'accept-new', known_hosts)
    assert sec.host_key_pinned(host, port) is expected


def test_without_a_host_it_answers_as_it_always_did(known_hosts, monkeypatch):
    """The callers that cannot name the host (a command another machine runs against its
    own known_hosts) keep trust on first use, strict mode turns it into yes."""
    _pin(known_hosts, NODE_IP)
    assert sec.cli_hostkey_opts() == ('accept-new', known_hosts)
    monkeypatch.setenv('PEGAPROX_SSH_STRICT_HOST_KEYS', '1')
    assert sec.cli_hostkey_opts() == ('yes', known_hosts)


def test_strict_mode_and_a_standby_say_yes_for_a_host_nobody_pinned(known_hosts, monkeypatch):
    assert sec.cli_hostkey_opts('198.51.100.9', 22) == ('accept-new', known_hosts)
    monkeypatch.setenv('PEGAPROX_SSH_STRICT_HOST_KEYS', '1')
    assert sec.cli_hostkey_opts('198.51.100.9', 22) == ('yes', known_hosts)
    monkeypatch.delenv('PEGAPROX_SSH_STRICT_HOST_KEYS')
    monkeypatch.setattr(sec, 'pins_host_keys_here', lambda: False)
    assert sec.cli_hostkey_opts('198.51.100.9', 22) == ('yes', known_hosts)


def test_the_pin_is_looked_up_in_the_file_the_command_reads(known_hosts, tmp_path):
    other = str(tmp_path / 'other_known_hosts')
    _pin(other, '198.51.100.20')
    _pin(known_hosts, '198.51.100.21')

    assert sec.cli_hostkey_opts('198.51.100.20', 22, known_hosts=other) == ('yes', other)
    assert sec.cli_hostkey_opts('198.51.100.20', 22) == ('accept-new', known_hosts)
    assert sec.cli_hostkey_opts('198.51.100.21', 22, known_hosts=other) == ('accept-new', other)
    assert sec.cli_hostkey_opts('198.51.100.21', 22) == ('yes', known_hosts)


@pytest.fixture
def loads(monkeypatch):
    """How often paramiko parsed a known_hosts file."""
    count = []
    real = paramiko.hostkeys.HostKeys.load

    def load(self, filename):
        count.append(filename)
        return real(self, filename)
    monkeypatch.setattr(paramiko.hostkeys.HostKeys, 'load', load)
    return count


def test_the_file_is_parsed_again_only_when_its_content_changed(known_hosts, loads):
    """Parsing builds every key, about 120 ms for the 600 lines of 200 nodes, and the HA
    checks and node reads ask for every command. A rewrite of the same size in place,
    as fast as a timestamp tick, is read again all the same."""
    key = paramiko.ECDSAKey.generate()
    _pin(known_hosts, '198.51.100.7', key=key)
    loads.clear()
    for _ in range(3):
        assert sec.cli_hostkey_opts('198.51.100.7', 22)[0] == 'yes'
        assert sec.cli_hostkey_opts('198.51.100.8', 22)[0] == 'accept-new'
    assert len(loads) == 1

    with open(known_hosts) as f:
        text = f.read()
    with open(known_hosts, 'w') as f:
        f.write(text.replace('198.51.100.7', '198.51.100.8'))
    assert sec.cli_hostkey_opts('198.51.100.7', 22)[0] == 'accept-new'
    assert sec.cli_hostkey_opts('198.51.100.8', 22)[0] == 'yes'
    assert len(loads) == 2

    assert sec.remove_host_keys(['198.51.100.8']) == 1
    assert sec.cli_hostkey_opts('198.51.100.8', 22)[0] == 'accept-new'


def test_a_damaged_file_keeps_the_pins_before_the_damage_and_says_so_once(known_hosts, caplog):
    _pin(known_hosts, '198.51.100.7')
    key = paramiko.ECDSAKey.generate()
    with open(known_hosts, 'a') as f:
        f.write('198.51.100.8 ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ\n')
        f.write(f'198.51.100.9 {key.get_name()} {key.get_base64()}\n')
    with caplog.at_level(logging.WARNING, logger='pegaprox.ssh'):
        for _ in range(3):
            assert sec.cli_hostkey_opts('198.51.100.7', 22)[0] == 'yes'
            assert sec.cli_hostkey_opts('198.51.100.9', 22)[0] == 'accept-new'
    said = [r for r in caplog.records if 'only the pins before the damage' in r.getMessage()]
    assert len(said) == 1, [r.getMessage() for r in caplog.records]


# --- the manager's command-line ssh family ---------------------------------------------

KEY = '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n'

FAMILY = [
    ('_ssh_run_command_output', lambda m: m._ssh_run_command_output(NODE_IP, 'root', 'uptime')),
    ('_ssh_run_command_with_key_output',
     lambda m: m._ssh_run_command_with_key_output(NODE_IP, 'root', 'uptime', KEY)),
    ('_ssh_run_command_with_password_output',
     lambda m: m._ssh_run_command_with_password_output(NODE_IP, 'root', 'uptime', 'pw')),
    ('_ssh_run_command', lambda m: m._ssh_run_command(NODE_IP, 'root', 'uptime')),
    ('_ssh_run_command_with_key', lambda m: m._ssh_run_command_with_key(NODE_IP, 'root', 'uptime', KEY)),
    ('_ssh_run_command_with_password',
     lambda m: m._ssh_run_command_with_password(NODE_IP, 'root', 'uptime', 'pw')),
]

# (the cluster's ssh_port, what is pinned) and what the command gets
PINS = [
    (None, NODE_IP, 'yes'),
    (None, None, 'accept-new'),
    (None, f'[{NODE_IP}]:2222', 'accept-new'),
    (2222, f'[{NODE_IP}]:2222', 'yes'),
    (2222, NODE_IP, 'accept-new'),
    (2222, None, 'accept-new'),
]
PIN_IDS = [f'port{p or 22}-pin-{n}' for p, n, _ in PINS]


def _mgr(ssh_port, ha_config=None):
    data = {'name': 'lab', 'host': NODE_IP, 'user': 'root@pam', 'pass': 'pw'}
    if ssh_port is not None:
        data['ssh_port'] = ssh_port
    m = mgrmod.PegaProxManager.__new__(mgrmod.PegaProxManager)
    m.id = 'c1'
    m.config = PegaProxConfig(data)
    m.ha_config = ha_config or {}
    m.logger = MagicMock()
    return m


@pytest.fixture
def recorded(monkeypatch):
    calls = []

    def fake_node_cmd(argv, **kw):
        calls.append(list(argv))
        return types.SimpleNamespace(returncode=0, stdout='ok', stderr='')
    monkeypatch.setattr(mgrmod, 'node_cmd', fake_node_cmd)
    real_run = mgrmod.subprocess.run
    monkeypatch.setattr(mgrmod.subprocess, 'run',
                        lambda argv, *a, **k: types.SimpleNamespace(returncode=0)
                        if argv[:1] == ['which'] else real_run(argv, *a, **k))
    return calls


@pytest.mark.parametrize('ssh_port, pinned, want', PINS, ids=PIN_IDS)
@pytest.mark.parametrize('name, call', FAMILY, ids=[f[0] for f in FAMILY])
def test_the_manager_family_is_strict_where_the_node_has_a_pin(recorded, known_hosts, name, call,
                                                               ssh_port, pinned, want):
    """The port is the command's: a pin under the other port's name is no pin for it."""
    if pinned:
        _pin(known_hosts, pinned)
    assert call(_mgr(ssh_port))
    argv = recorded[-1]

    assert _strictness(argv) == [want], argv
    assert f'UserKnownHostsFile={known_hosts}' in argv


@pytest.fixture
def fence(monkeypatch, recorded):
    class _Time:
        def __getattr__(self, name):
            import time
            return getattr(time, name)

        @staticmethod
        def sleep(_s):
            pass
    monkeypatch.setattr(mgrmod, 'time', _Time())

    def run(ssh_port):
        cfg = {'fencing': {'pve2': {'type': 'ssh', 'host': FENCED, 'user': 'root'}}}
        assert _mgr(ssh_port, ha_config=cfg)._ha_fence_node('pve2') is True
        assert len(recorded) == 1
        return recorded[0]
    return run


@pytest.mark.parametrize('ssh_port, pinned, want', [
    (None, FENCED, 'yes'), (None, None, 'accept-new'),
    (2222, f'[{FENCED}]:2222', 'yes'), (2222, FENCED, 'accept-new'),
], ids=['22-pinned', '22-unknown', '2222-pinned', '2222-pinned-on-22-only'])
def test_the_ssh_fence_is_strict_where_the_node_has_a_pin(fence, known_hosts, ssh_port, pinned,
                                                          want):
    if pinned:
        _pin(known_hosts, pinned)
    argv = fence(ssh_port)

    assert _strictness(argv) == [want], argv
    assert f'UserKnownHostsFile={known_hosts}' in argv
    assert argv[-2:] == [f'root@{FENCED}', 'poweroff']


# --- the sshpass fallback of _ssh_exec ---------------------------------------------------

@pytest.fixture
def fallback(monkeypatch):
    """The sockets and paramiko's connect fail, so a call runs down to the sshpass leg."""
    import socket
    seen = []

    def no_network(*a, **kw):
        raise OSError('no network in a test')

    class _Client:
        def load_host_keys(self, *a):
            pass

        def set_missing_host_key_policy(self, *a):
            pass

        def connect(self, *a, **kw):
            raise OSError('no network in a test')

    def node_cmd(argv, **kw):
        seen.append(list(argv))
        return types.SimpleNamespace(returncode=0, stdout='ok', stderr='')

    monkeypatch.setattr(socket, 'create_connection', no_network)
    monkeypatch.setattr(paramiko, 'SSHClient', _Client)
    monkeypatch.setattr(ha_transport, 'guard_ssh', lambda *a, **k: None)
    monkeypatch.setattr(ha_transport, 'node_cmd', node_cmd)
    return seen


@pytest.mark.parametrize('port, pinned, want', [
    (22, '198.51.100.7', 'yes'), (22, None, 'accept-new'),
    (2222, '[198.51.100.7]:2222', 'yes'), (2222, '198.51.100.7', 'accept-new'),
], ids=['22-pinned', '22-unknown', '2222-pinned', '2222-pinned-on-22-only'])
def test_the_sshpass_fallback_is_strict_where_the_host_has_a_pin(fallback, known_hosts, port,
                                                                 pinned, want):
    if pinned:
        _pin(known_hosts, pinned)
    rc, out, _ = ssh_mod._ssh_exec('198.51.100.7', 'root', 'pw', 'true', port=port)

    assert (rc, out) == (0, 'ok')
    argv = fallback[-1]
    assert argv[:3] == ['sshpass', '-e', 'ssh']
    assert _strictness(argv) == [want], argv
    assert f'UserKnownHostsFile={known_hosts}' in argv


# --- the ESXi commands and copies on this host -------------------------------------------

@pytest.mark.parametrize('pinned, want', [('198.51.100.30', 'yes'), (None, 'accept-new'),
                                          ('[198.51.100.30]:2222', 'accept-new')],
                         ids=['pinned', 'unknown', 'pinned-on-another-port'])
def test_the_esxi_commands_of_a_migration_are_strict_where_the_host_has_a_pin(
        known_hosts, monkeypatch, pinned, want):
    import pegaprox.core.v2p as v2p
    import pegaprox.utils.ssh_pool as ssh_pool
    seen = []

    def node_cmd(argv, **kw):
        seen.append(list(argv))
        return types.SimpleNamespace(returncode=0, stdout='ok', stderr='')
    monkeypatch.setattr(ha_transport, 'node_cmd', node_cmd)
    monkeypatch.setattr(ssh_pool, 'controlmaster_args', lambda *a, **k: [])
    if pinned:
        _pin(known_hosts, pinned)

    assert v2p._ssh_esxi_exec('198.51.100.30', 'root', 'pw-30', 'vim-cmd vmsvc/getallvms') == (0, 'ok', '')
    argv = seen[-1]
    assert argv[:3] == ['sshpass', '-e', 'ssh'] and argv[-2:] == ['198.51.100.30', 'vim-cmd vmsvc/getallvms']
    assert _strictness(argv) == [want], argv
    assert f'UserKnownHostsFile={known_hosts}' in argv


@pytest.mark.parametrize('pinned, want', [('10.0.0.5', 'yes'), (None, 'accept-new')],
                         ids=['pinned', 'unknown'])
def test_the_esxi_to_xcpng_copy_is_strict_where_the_host_has_a_pin(db, monkeypatch, tmp_path,
                                                                   known_hosts, pinned, want):
    """The copy of each disk from ESXi to this host, in the runner of ESXi -> XCP-ng (the
    harness of test_xhm_esxi_to_xcpng_attaches_disks, ESXi at 10.0.0.5)."""
    import pegaprox.core.xhm as xhm_core
    import pegaprox.globals as ppglobals
    from test_xhm_esxi_to_xcpng_attaches_disks import DISKS, ESXI, TGT, _Xapi
    scps = []

    def _proc(argv, **kw):
        if argv[:3] == ['sshpass', '-e', 'scp']:
            scps.append(list(argv))
        with open(argv[-1], 'wb') as fh:
            fh.write(b'\0' * 16)
        return types.SimpleNamespace(returncode=0, stderr=b'', stdout=b'')

    monkeypatch.setattr(subprocess, 'run', _proc)
    monkeypatch.setattr(xhm_core.ha_transport, 'http',
                        lambda *a, **k: types.SimpleNamespace(status_code=200))
    xapi = _Xapi()
    monkeypatch.setitem(ppglobals.cluster_managers, ESXI, types.SimpleNamespace(
        is_connected=True, host='10.0.0.5', config=types.SimpleNamespace(ssh_user='root', pass_='pw'),
        get_vm_disks_for_export=lambda vmid: DISKS))
    monkeypatch.setitem(ppglobals.cluster_managers, TGT, types.SimpleNamespace(
        is_connected=True, host='xcp', _api=lambda: xapi, _session=types.SimpleNamespace(_session='s'),
        config=types.SimpleNamespace(ssl_verification=False)))
    if pinned:
        _pin(known_hosts, pinned)
    task = xhm_core.XHMigrationTask('t-hostkey', 'esxi_to_xcpng', ESXI, '', '5', TGT, '', 'sr1')
    task.scratch = str(tmp_path / 'scratch')
    task.network_map = {}
    xhm_core._run_esxi_to_xcpng(task)

    assert len(scps) == 2, (task.phase, task.log_lines[-4:])
    for argv in scps:
        assert _strictness(argv) == [want], argv
        assert f'UserKnownHostsFile={known_hosts}' in argv
        assert argv[argv.index('--') + 1].startswith('root@10.0.0.5:')


# --- what the real OpenSSH client does with the value -------------------------------------

_SERVER = '''
import os, socket, sys, threading
import paramiko


class _Nobody(paramiko.ServerInterface):
    def get_allowed_auths(self, username):
        return 'password'

    def check_auth_password(self, username, password):
        return paramiko.AUTH_FAILED


def _copy(read, write):
    try:
        while True:
            b = read()
            if not b:
                break
            write(b)
    except Exception:
        pass


ours, theirs = socket.socketpair()
threading.Thread(target=_copy, args=(lambda: os.read(0, 65536), ours.sendall), daemon=True).start()
threading.Thread(target=_copy, args=(lambda: ours.recv(65536), lambda b: os.write(1, b)),
                 daemon=True).start()
t = paramiko.Transport(theirs)
t.add_server_key(paramiko.ECDSAKey.from_private_key_file(sys.argv[1]))
t.start_server(server=_Nobody())
t.join(30)
'''


def _openssh(tmp_path, strictness, host, known_hosts):
    """The real ssh against a paramiko server on its ProxyCommand, which shows an ECDSA key
    nobody pinned and refuses every login: 'taken' (past the host key, at the login) or
    'refused' (at the host key)."""
    key_file = tmp_path / 'server_key'
    if not key_file.exists():
        paramiko.ECDSAKey.generate().write_private_key_file(str(key_file))
        (tmp_path / 'server.py').write_text(_SERVER)
    proxy = ' '.join(shlex.quote(p) for p in (sys.executable, str(tmp_path / 'server.py'), str(key_file)))
    env = {k: v for k, v in os.environ.items() if k != 'SSH_AUTH_SOCK'}
    r = subprocess.run(
        ['ssh', '-F', '/dev/null', '-o', f'UserKnownHostsFile={known_hosts}',
         '-o', 'GlobalKnownHostsFile=/dev/null', '-o', f'StrictHostKeyChecking={strictness}',
         '-o', 'BatchMode=yes', '-o', 'UpdateHostKeys=no', '-o', 'CheckHostIP=no',
         '-o', 'PubkeyAuthentication=no', '-o', 'ControlMaster=no', '-o', 'ControlPath=none',
         '-o', f'ProxyCommand={proxy}', '-l', 'root', '--', host, 'true'],
        capture_output=True, text=True, timeout=90, env=env)
    if 'Permission denied' in r.stderr:
        return 'taken'
    assert 'Host key verification failed' in r.stderr, r.stderr
    return 'refused'


def _ed25519():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import base64
    blob = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).split()[1]
    return paramiko.PKey.from_type_string('ssh-ed25519', base64.b64decode(blob))


def _lines(path):
    return sum(1 for ln in open(path) if ln.strip()) if os.path.exists(path) else 0


@pytest.mark.skipif(not shutil.which('ssh'), reason='no OpenSSH client here')
def test_openssh_takes_no_key_where_the_helper_says_yes(known_hosts, tmp_path):
    """A host pinned with an Ed25519 key shows an ECDSA one. Where OpenSSH finds the pin it
    refuses that under accept-new too. Under a hashed mixed-case name it does not find
    it: there accept-new took the key next to the pin, and yes refuses it."""
    _pin(known_hosts, '198.51.100.7', key=_ed25519())
    for value in ('yes', 'accept-new'):
        assert _openssh(tmp_path, value, '198.51.100.7', known_hosts) == 'refused', value
    assert _lines(known_hosts) == 1

    _pin(known_hosts, 'Node1.Lab', hashed=True, key=_ed25519())
    value = sec.cli_hostkey_opts('Node1.Lab', 22)[0]
    assert _openssh(tmp_path, value, 'Node1.Lab', known_hosts) == 'refused', value
    assert _lines(known_hosts) == 2
    # what the old value did there: one more pin, the stranger's
    old = str(tmp_path / 'old_known_hosts')
    shutil.copy(known_hosts, old)
    assert _openssh(tmp_path, 'accept-new', 'Node1.Lab', old) == 'taken'
    assert _lines(old) == 3

    # and a host nobody pinned is still taken on first use, so the refusals are the pins
    assert sec.cli_hostkey_opts('198.51.100.9', 22)[0] == 'accept-new'
    assert _openssh(tmp_path, 'accept-new', '198.51.100.9', known_hosts) == 'taken'
    assert sec.host_key_pinned('198.51.100.9', 22) is True
