"""node_cmd runs ssh, sshpass and ipmitool toward a node or a BMC. Its `timeout` bounds how
long a command runs, not how much it prints, and subprocess.PIPE kept every byte: root on
one managed node answered the temperature probe of the metrics collector with 48 MB, the
process grew by more than a gigabyte and the parse of it held the hub for 13 s, every
5-minute cycle. The paramiko reads stop at read_capped's cap (PEGAPROX_SSH_OUTPUT_MB);
this path did not.

A captured stream of a node command keeps that cap now, outside an automatic group and in
one, with read_capped's note where it cut. Past ten times the cap the pipe is shut and the
command ends. The reads the hub parses line by line (_ssh_read_output: the sensors, the
NIC counters, the corosync state) hand at most 1 MB on.
"""
import os
import subprocess
import sys
import time
import types

import pytest

from pegaprox.core import ha_transport as hx
from pegaprox.utils import ssh as ssh_utils
from _ha_lease_harness import T, auto  # noqa: F401
from test_ha_members import IDS, group  # noqa: F401

CAP = 64 * 1024
LINE = 'temp1: +40.0 C\n'
TALKS = 'import sys\nfor _ in range(%d): sys.stdout.write("temp1: +40.0 C\\n" * 4096)'


@pytest.fixture
def small_cap(monkeypatch):
    monkeypatch.setattr(ssh_utils, '_SSH_OUTPUT_CAP', CAP)
    return CAP


def _py(script):
    return [sys.executable, '-c', script]


def test_a_command_that_says_more_than_the_cap_is_cut_there(small_cap):
    r = hx.node_cmd(_py(TALKS % 4), capture_output=True, text=True, timeout=20)

    body, _, note = r.stdout.partition('\n[...')
    assert r.returncode == 0, r
    assert len(body) == CAP and body.startswith(LINE)
    assert note == f' output truncated at {CAP} of {4 * 4096 * len(LINE)}+ bytes ...]'
    assert r.stderr == ''


def test_the_cut_drops_half_a_character_and_raises_nothing(small_cap):
    script = 'import sys; sys.stdout.buffer.write(b"x" + "\\u00e9".encode() * 65536)'
    r = hx.node_cmd(_py(script), capture_output=True, encoding='utf-8', timeout=20)

    assert r.stdout.partition('\n[...')[0] == 'x' + '\u00e9' * (CAP // 2 - 1)


@pytest.mark.parametrize('stream', ['stdout', 'stderr'])
def test_a_command_that_never_stops_talking_ends_well_before_its_timeout(small_cap, stream):
    t0 = time.monotonic()
    r = hx.node_cmd(_py(f'import sys\nwhile True: sys.{stream}.write("x" * 65536)'),
                    capture_output=True, timeout=30)

    assert time.monotonic() - t0 < 15
    assert r.returncode != 0
    said = getattr(r, stream)
    assert said.startswith(b'x' * CAP + b'\n[... output truncated at ') and len(said) < CAP + 100


def test_what_a_command_says_comes_back_as_subprocess_run_gave_it():
    script = ('import sys; sys.stdout.write(sys.stdin.read().upper() + "h\\u00e9\\r\\n"); '
              'sys.stderr.write("warn\\n"); sys.exit(3)')
    r = hx.node_cmd(_py(script), capture_output=True, text=True, timeout=20, input='in\n',
                    env={**os.environ, 'PYTHONIOENCODING': 'utf-8'})
    assert (r.returncode, r.stdout, r.stderr) == (3, 'IN\nh\u00e9\n', 'warn\n')

    r = hx.node_cmd(_py('print("off")'), capture_output=True, timeout=20)
    assert (r.returncode, r.stdout, r.stderr) == (0, b'off\n', b'')

    # stderr into stdout, as a caller may ask
    r = hx.node_cmd(_py('import sys; print("a"); sys.stderr.write("b\\n")'), stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, text=True, timeout=20)
    assert sorted(r.stdout.split()) == ['a', 'b'] and r.stderr is None

    with pytest.raises(subprocess.TimeoutExpired) as late:
        hx.node_cmd(_py('import time; print("so far", flush=True); time.sleep(30)'),
                    capture_output=True, text=True, timeout=1)
    assert late.value.output == 'so far\n'


def test_the_cap_holds_in_an_automatic_group_as_well(auto, seed, small_cap):
    auto.form(seed)
    with auto.at('a'):
        r = hx.node_cmd(_py(TALKS % 4), timeout=20, read=True, capture_output=True, text=True)
        assert r.returncode == 0 and len(r.stdout.partition('\n[...')[0]) == CAP
        assert 'output truncated at' in r.stdout
        r = hx.node_cmd(_py('print("ok")'), timeout=20, read=True, capture_output=True, text=True)
        assert (r.returncode, r.stdout, r.stderr) == (0, 'ok\n', '')


def test_a_pipe_that_cannot_be_had_leaves_the_other_closed_and_runs_nothing(monkeypatch):
    made, real = [], hx._CappedPipe

    def pipe():
        if made:
            raise OSError(24, 'Too many open files')
        made.append(real())
        return made[0]
    monkeypatch.setattr(hx, '_CappedPipe', pipe)
    monkeypatch.setattr(subprocess, 'run', lambda *a, **kw: pytest.fail('ran'))

    with pytest.raises(OSError):
        hx.node_cmd(['ssh', 'root@10.0.0.11', 'qm list'], capture_output=True, timeout=20)

    made[0].reader.join(3)
    assert made[0].w.closed and made[0].r.closed and not made[0].reader.is_alive()


def test_a_read_the_hub_parses_hands_on_one_megabyte(monkeypatch):
    import pegaprox.core.manager as mgrmod
    from pegaprox.models.tasks import PegaProxConfig
    m = mgrmod.PegaProxManager.__new__(mgrmod.PegaProxManager)
    m.id, m.logger, m.ha_config = 'c1', types.SimpleNamespace(debug=print, info=print, warning=print), {}
    m._last_ssh_block_logged = None
    m.config = PegaProxConfig({'name': 'lab', 'host': '192.0.2.11', 'user': 'root@pam', 'pass': 'pw',
                               'ssh_key': 'KEY'})
    monkeypatch.setattr(mgrmod.node_creds, 'secrets_of', lambda cid: {})
    big = LINE * 200000                             # 3 MB, under the 8 MB output cap
    for way in ('key', 'own', 'password'):
        monkeypatch.setattr(m, '_ssh_run_command_with_key_output',
                            lambda *a, **k: big if way == 'key' else None, raising=False)
        monkeypatch.setattr(m, '_ssh_run_command_output',
                            lambda *a, **k: big if way == 'own' else None, raising=False)
        monkeypatch.setattr(m, '_ssh_run_command_with_password_output',
                            lambda *a, **k: big if way == 'password' else None, raising=False)
        monkeypatch.setattr(m, 'ssh_password_to_offer', lambda *a, **k: 'pw', raising=False)

        out = m._ssh_read_output('192.0.2.11', 'root', 'sensors 2>/dev/null')

        assert out == big[:1024 * 1024], way
    # an honest answer comes through whole
    monkeypatch.setattr(m, '_ssh_run_command_with_key_output', lambda *a, **k: LINE * 10, raising=False)
    assert m._ssh_read_output('192.0.2.11', 'root', 'sensors 2>/dev/null') == LINE * 10


def test_the_sensors_of_a_node_that_floods_the_probe_are_parsed_in_a_blink(monkeypatch):
    import pegaprox.core.manager as mgrmod
    from pegaprox.models.tasks import PegaProxConfig
    m = mgrmod.PegaProxManager.__new__(mgrmod.PegaProxManager)
    m.id, m.logger, m.ha_config = 'c1', types.SimpleNamespace(debug=print, info=print, warning=print), {}
    m._last_ssh_block_logged = None
    m.config = PegaProxConfig({'name': 'lab', 'host': '192.0.2.11', 'user': 'root@pam', 'pass': 'pw'})
    m.is_connected = True
    m._get_node_ip = lambda node: '192.0.2.11'
    monkeypatch.setattr(mgrmod.node_creds, 'secrets_of', lambda cid: {})
    flood = (LINE * (8 * 1024 * 1024 // len(LINE)))[:8 * 1024 * 1024]      # what the output cap lets by
    monkeypatch.setattr(m, '_ssh_run_command_output',
                        lambda host, user, cmd, **k: '' if 'sensors -j' in cmd else flood, raising=False)
    monkeypatch.setattr(m, 'ssh_password_to_offer', lambda *a, **k: None, raising=False)

    t0 = time.monotonic()
    res = m.get_node_sensors('pve1')

    assert time.monotonic() - t0 < 1.0
    assert res.get('source') == 'text' and 0 < res['count'] <= 1024 * 1024 // len(LINE) + 1
