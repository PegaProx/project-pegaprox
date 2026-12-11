"""The link speed of the interfaces of a node, in the answer of the counters.

get_node_netstats (pegaprox/core/manager.py) reads /proc/net/dev over SSH for the error and drop
counters of every interface. The link speed of each interface, which an operator wants to see
next to the configuration of a node, is in no answer of the API of Proxmox VE; the kernel keeps it
in /sys/class/net/<interface>/speed, world-readable, in Mbit/s. The one command now prints the
counters, a marker line and one "<interface> <speed>" line per interface: one login reads both.
Every row of the answer (GET .../netstats, pegaprox/api/nodes.py, handed out as it is) has
speed_mbps: the number where the kernel gave one; None where it gave -1 (a virtual interface), no
number at all (lo, a bridge: the file cannot be read) or a text; and None in every row of an
answer without the marker (the command before this change). Nothing is added up: a bond shows
what the kernel says of the bond.

The command is run by the /bin/sh and by the bash of the machine the tests run on, as it is sent
and as the sudo wrapper hands it over (read from a pipe), and the answer of the parser is compared
with what that machine's own sysfs says.
"""
import os
import shlex
import shutil
import subprocess
import types
from unittest.mock import MagicMock

import pytest

import pegaprox.core.manager as mgrmod
from pegaprox.models.tasks import PegaProxConfig

HOST = '192.0.2.11'
MARKER = '__pegaprox_link__'
HEAD = ('Inter-|   Receive                                                |  Transmit\n'
        ' face |bytes    packets errs drop fifo frame compressed multicast|'
        'bytes    packets errs drop fifo colls carrier compressed\n')
ROW = '  {}: 1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n'
COLS = ['rx_bytes', 'rx_packets', 'rx_errs', 'rx_drop', 'rx_fifo', 'rx_frame', 'rx_compressed',
        'rx_multicast', 'tx_bytes', 'tx_packets', 'tx_errs', 'tx_drop', 'tx_fifo', 'tx_colls',
        'tx_carrier', 'tx_compressed']


def answer(*speeds, counters=('eno1', 'vmbr0'), marker=True):
    """The output of the command: the counters of `counters`, then the marker and one line per
    speed."""
    out = HEAD + ''.join(ROW.format(n) for n in counters)
    if marker:
        out += '\n' + MARKER + '\n' + ''.join(f'{line}\n' for line in speeds)
    return out


def speeds_of(res):
    """{interface: speed_mbps} of an answer. A row without the key says so: it is not None."""
    assert 'error' not in res, res
    return {row['iface']: row.get('speed_mbps', 'NO KEY IN THIS ROW') for row in res['interfaces']}


class _Node:
    """The node: every login is answered with `answer`; every try is kept."""

    def __init__(self):
        self.answer = answer('eno1 1000')
        self.tries = []
        self.code = 0     # what the login answers with: 0, or the code of a failed read

    @property
    def sent(self):
        assert len(self.tries) == 1, self.tries
        return self.tries[0][-1]

    def ssh(self, argv, **kw):
        self.tries.append(list(argv))
        return types.SimpleNamespace(returncode=self.code, stdout=self.answer, stderr='')


@pytest.fixture
def node(monkeypatch):
    node = _Node()
    monkeypatch.setattr(mgrmod, 'node_cmd', node.ssh)
    monkeypatch.setattr(mgrmod.node_creds, 'secrets_of', lambda cid: {})
    return node


def _mgr():
    data = {'name': 'lab', 'host': HOST, 'user': 'root@pam', 'pass': 'account-pw'}
    m = mgrmod.PegaProxManager.__new__(mgrmod.PegaProxManager)
    m.id = 'c1'
    m.config = PegaProxConfig(data)
    m.ha_config = {}
    m.logger = MagicMock()
    m._last_ssh_block_logged = None
    m.is_connected = True
    m.connect_to_proxmox = lambda: True
    m._get_node_ip = lambda name: HOST
    return m


def _read(node):
    return _mgr().get_node_netstats('pve01')


# --- what the answer says ------------------------------------------------------------------------

def test_the_speed_of_an_interface_is_in_its_row(node):
    node.answer = answer('eno1 1000', 'vmbr0 -1')
    assert speeds_of(_read(node)) == {'eno1': 1000, 'vmbr0': None}


@pytest.mark.parametrize('line', ['eno1 -1', 'eno1 -', 'eno1 unknown', 'eno1 0', 'eno1 fast',
                                  'eno1 -1000'])
def test_what_is_no_link_speed_is_none(node, line):
    """-1 is a virtual interface, - an interface whose speed cannot be read (lo, a bridge); a
    text, a negative number and a 0 are no link speed either."""
    node.answer = answer(line)
    assert speeds_of(_read(node)) == {'eno1': None, 'vmbr0': None}


def test_an_interface_without_a_line_has_no_speed(node):
    node.answer = answer('eno1 1000')
    assert speeds_of(_read(node)) == {'eno1': 1000, 'vmbr0': None}


def test_an_interface_of_the_speeds_without_a_row_of_counters_is_dropped(node):
    node.answer = answer('eno1 1000', 'lo 0', 'eno9 1000')
    assert speeds_of(_read(node)) == {'eno1': 1000, 'vmbr0': None}


def test_an_answer_without_the_marker_keeps_its_counters_and_has_no_speeds(node):
    node.answer = answer(marker=False)
    assert speeds_of(_read(node)) == {'eno1': None, 'vmbr0': None}


def test_a_line_like_a_speed_before_the_marker_is_not_one(node):
    node.answer = HEAD + 'eno1 1000\n' + ROW.format('eno1') + ROW.format('vmbr0')
    assert speeds_of(_read(node)) == {'eno1': None, 'vmbr0': None}


def test_the_marker_is_a_whole_line(node):
    node.answer = answer(marker=False).replace('vmbr0', f'vmbr0_{MARKER}')
    assert speeds_of(_read(node)) == {'eno1': None, f'vmbr0_{MARKER}': None}


def test_the_counters_are_read_as_before(node):
    node.answer = answer('eno1 1000', 'vmbr0 -')
    res = _read(node)
    row = res['interfaces'][0]
    assert (row['iface'], row['rx_bytes'], row['rx_packets'], row['rx_errs'],
            row['tx_bytes'], row['tx_carrier']) == ('eno1', 1000, 10, 0, 2000, 0)
    assert res['count'] == 2
    # one key more than before, and the sixteen of the counters as before
    assert set(row) == {'iface', 'speed_mbps', *COLS}
    assert set(res['interfaces'][1]) == set(row)


# --- the command ---------------------------------------------------------------------------------

def test_the_counters_and_the_speeds_are_read_in_one_login(node):
    _read(node)
    command = node.sent
    # the first words stay: the other tests of this read answer on them
    assert command.startswith('cat /proc/net/dev'), command
    assert command.count(MARKER) == 1 and '/sys/class/net/' in command, command


def _sysfs_speed(name):
    try:
        text = open(f'/sys/class/net/{name}/speed').read().strip()
    except OSError:
        return None
    try:
        value = int(text)
    except ValueError:
        return None
    return value if value > 0 else None


_SHELLS = [s for s in ('/bin/sh', '/bin/bash') if os.path.exists(s)]
_on_sysfs = pytest.mark.skipif(not _SHELLS or not os.path.isdir('/sys/class/net')
                               or not os.listdir('/sys/class/net'),
                               reason='no sysfs interfaces here')


@_on_sysfs
@pytest.mark.parametrize('shell', _SHELLS or ['/bin/sh'])
def test_the_command_as_sent_gives_what_sysfs_says(node, shell):
    """Run by a real shell of this machine, as it is sent and as the sudo wrapper hands it over
    (read from a pipe, the way a user that is not root gets it): the exit code 0, nothing on
    stderr, the marker once on a line of its own, two words per line after it, and each row what
    sysfs says of that machine."""
    _read(node)
    sent = node.sent
    wrapped = mgrmod._wrap_with_sudo(sent)
    assert wrapped.endswith('| sudo -n bash'), wrapped
    for how in (sent, wrapped[:-len('sudo -n bash')] + 'bash'):
        done = subprocess.run([shell, '-c', how], capture_output=True, text=True, timeout=30)
        assert (done.returncode, done.stderr) == (0, ''), (done.returncode, done.stderr)
        lines = done.stdout.splitlines()
        assert lines.count(MARKER) == 1, done.stdout
        tail = lines[lines.index(MARKER) + 1:]
        assert tail and all(len(l.split()) == 2 for l in tail), tail
        node.answer = done.stdout
        res = _read(node)
        got = speeds_of(res)
        names = sorted(set(got) & set(os.listdir('/sys/class/net')))
        assert names, got
        assert {n: got[n] for n in names} == {n: _sysfs_speed(n) for n in names}


@pytest.mark.skipif(not _SHELLS, reason='no /bin/sh here')
@pytest.mark.parametrize('shell', _SHELLS or ['/bin/sh'])
def test_the_command_names_the_interface_and_then_its_speed(node, tmp_path, shell):
    """The command as it is sent, with its two paths pointed at files of this test and run by a
    real shell: the counters from the one and, after the marker, one line per directory of the
    other, the name of the interface first and then what its speed file says, "-" where there is
    none. No machine a test runs on has an interface with a link speed one can count on; this
    tree has one."""
    net = tmp_path / 'net'
    for name, speed in (('eno1', '1000\n'), ('eno2', '-1\n'), ('vmbr0', None)):
        (net / name).mkdir(parents=True)
        if speed is not None:
            (net / name / 'speed').write_text(speed)
    dev = tmp_path / 'dev'
    dev.write_text(HEAD + ''.join(ROW.format(n) for n in ('eno1', 'eno2', 'vmbr0', 'lo')))
    _read(node)
    pointed = _pointed(node, net, dev)
    done = subprocess.run([shell, '-c', pointed], capture_output=True, text=True, timeout=30)
    assert (done.returncode, done.stderr) == (0, ''), (done.returncode, done.stderr)
    lines = done.stdout.splitlines()
    assert MARKER in lines and lines.count(MARKER) == 1, done.stdout
    said = sorted(lines[lines.index(MARKER) + 1:])
    assert said == ['eno1 1000', 'eno2 -1', 'vmbr0 -'], done.stdout
    node.answer = done.stdout
    assert speeds_of(_read(node)) == {'eno1': 1000, 'eno2': None, 'vmbr0': None, 'lo': None}


def _pointed(node, net, dev):
    """The command as it is sent, with its two paths pointed at `dev` and at `net`. Quoted: a
    path of the machine the tests run on may hold spaces."""
    sent = node.sent
    assert sent.count('/sys/class/net/') == 1 and sent.count('/proc/net/dev') == 1, sent
    return sent.replace('/sys/class/net', shlex.quote(str(net))).replace('/proc/net/dev', shlex.quote(str(dev)))


def _net_of(tmp_path, **speeds):
    """A tree in the shape of /sys/class/net: a directory per name, with a speed file where
    one is given."""
    net = tmp_path / 'net'
    for name, speed in speeds.items():
        (net / name).mkdir(parents=True)
        if speed is not None:
            (net / name / 'speed').write_text(speed)
    return net


@pytest.mark.skipif(not _SHELLS, reason='no /bin/sh here')
@pytest.mark.parametrize('shell', _SHELLS or ['/bin/sh'])
def test_a_read_of_the_counters_that_fails_ends_the_command_as_it_did(node, tmp_path, shell):
    """Before the speeds were read in the same login the command was the cat of the counters
    alone, and a cat that failed made the read fail (the route answers 502). That stays: the
    command ends where the counters end, with the exit code of the cat, and prints no marker,
    sent as it is and handed over as the sudo wrapper hands it (read from a pipe)."""
    net = _net_of(tmp_path, eno1='1000\n')
    _read(node)
    pointed = _pointed(node, net, tmp_path / 'dev')        # no such file
    for argv, given in (([shell, '-c', pointed], None), ([shell], pointed)):
        done = subprocess.run(argv, input=given, capture_output=True, text=True, timeout=30)
        assert done.returncode != 0, (argv, done.returncode)
        assert done.stdout.strip() == '' and MARKER not in done.stdout, (argv, done.stdout)
    # and the read is a failed read, as before: an error and no list
    node.tries.clear()
    node.code, node.answer = 1, ''
    got = _read(node)
    assert got.get('error') and 'interfaces' not in got, got


@pytest.mark.skipif(not _SHELLS or not shutil.which('cat'), reason='no /bin/sh or no cat here')
@pytest.mark.parametrize('shell', _SHELLS or ['/bin/sh'])
def test_the_command_starts_one_process_for_the_counters_and_none_for_the_speeds(node, tmp_path, shell):
    """The speeds are read with the builtin read of the shell: a node has thousands of guest
    interfaces, and a process for each of them costs the ten seconds the read has. The cat of
    this run is counted, by one of this test that stands in for it on the PATH."""
    real = shutil.which('cat')
    net = _net_of(tmp_path, eno1='1000\n', eno2='-1\n', eno3='1000\n', vmbr0=None)
    dev = tmp_path / 'dev'
    dev.write_text(HEAD + ''.join(ROW.format(n) for n in ('eno1', 'eno2', 'eno3', 'vmbr0')))
    _read(node)
    pointed = _pointed(node, net, dev)
    binaries, log = tmp_path / 'bin', tmp_path / 'cat.log'
    binaries.mkdir()
    (binaries / 'cat').write_text(f'#!/bin/sh\necho "$@" >> {shlex.quote(str(log))}\n'
                                  f'exec {shlex.quote(real)} "$@"\n')
    (binaries / 'cat').chmod(0o755)
    env = dict(os.environ, PATH=str(binaries) + os.pathsep + os.environ.get('PATH', ''))
    done = subprocess.run([shell, '-c', pointed], capture_output=True, text=True, timeout=30, env=env)
    assert (done.returncode, done.stderr) == (0, ''), (done.returncode, done.stderr)
    assert log.read_text().splitlines() == [str(dev)], log.read_text()
    lines = done.stdout.splitlines()
    assert sorted(lines[lines.index(MARKER) + 1:]) == ['eno1 1000', 'eno2 -1', 'eno3 1000', 'vmbr0 -'], done.stdout


@pytest.mark.parametrize('name', ['Inter-1', 'faceabcdefghij', 'eno1'])
def test_an_interface_whose_name_looks_like_the_head_of_the_counters_is_a_row(node, name):
    """The head of /proc/net/dev starts with "Inter-|" and with "face |". An interface may be
    called Inter-1, or begin with face: its row is a row, with its speed."""
    node.answer = answer(f'{name} 1000', counters=(name, 'vmbr0'))
    assert speeds_of(_read(node)) == {name: 1000, 'vmbr0': None}
