"""ocfs2-hbwatch (packaging/ocfs2/ocfs2-hbwatch) through a real bash, on a made-up debugfs and
configfs tree, with a clock the test turns (date and sleep are stubs):

  * every 2 s it reads elapsed_time_in_ms of each live region; a region that is not live yet
    is not looked at, however large its value
  * per region: the last value, the worst of the last hour and of the last day, the time and
    the count of samples at 25 % and 50 % of the dead time, which comes from the node's own
    dead_threshold ((t - 1) x 2 s)
  * crossing 25 % or 50 % is logged once per episode; the episode ends below 10 %
  * the state is written whole (a temporary file renamed over it) every 10 s, at once on a
    crossing, and with the last sample; nothing is written anywhere else
  * without o2hb it says so and goes on; a failed region is noted with its time
  * a stop takes the state file with it

MK Dec 2026
"""
import os
import re
import signal
import subprocess
import time

import pytest

from _ocfs2_node import CLUSTER, REGIONS, dirs, stub
from _ocfs2_racer import Racer, untouched, victim
from _ocfs2_scripts import PKG, ScriptNode

T0 = 1764547200
O2HB = 'sys/kernel/debug/o2hb'
STATE = 'run/pegaprox-ocfs2/hbwatch'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    with open(os.path.join(n.state, 'clock'), 'w') as fh:
        fh.write(f'{T0}\n')
    os.makedirs(os.path.join(n.state, 'at'))
    st = n.state
    stub(n.bin, 'date', f'cat "{st}/clock"\n')
    # every sleep moves the clock on and then plays what the test set for that moment
    stub(n.bin, 'sleep', f'''\
        k=0; [ ! -f "{st}/tick" ] || k=$(cat "{st}/tick")
        k=$((k + 1)); echo "$k" > "{st}/tick"
        c=$(cat "{st}/clock"); echo $((c + $1)) > "{st}/clock"
        [ ! -f "{st}/at/$k" ] || sh "{st}/at/$k"
    ''')
    real_mv = os.path.join(n.real, 'mv')
    n.rec('mv', f'exec "{real_mv}" "$@"\n')
    return n


def _ms(node, region, value):
    node.f(f'{O2HB}/{region}/elapsed_time_in_ms', f'{value}\n')


def _plan(node, region, values):
    """elapsed_time_in_ms of `region` for sample 1, 2, ...: sample k+1 is set by the k-th sleep"""
    _ms(node, region, values[0])
    for k, v in enumerate(values[1:], start=1):
        with open(os.path.join(node.state, 'at', str(k)), 'a') as fh:
            fh.write(f'echo {v} > "{node.path(f"{O2HB}/{region}/elapsed_time_in_ms")}"\n')


def _at(node, k, line):
    with open(os.path.join(node.state, 'at', str(k)), 'a') as fh:
        fh.write(line + '\n')


def _run(node, samples):
    return subprocess.run([os.path.join(node.real, 'bash'), os.path.join(PKG, 'ocfs2-hbwatch'), str(samples)],
                          capture_output=True, text=True, env=node.env(), timeout=60)


def _state(node):
    out = {'regions': {}}
    with open(node.path(STATE)) as fh:
        lines = fh.read().splitlines()
    assert lines[0] == 'hbwatch 1' and lines[-1] == 'end', lines
    for ln in lines[1:-1]:
        f = ln.split()
        if f[0] == 'region':
            assert re.fullmatch(r'[0-9A-F]{32}', f[1]) and len(f) == 18, ln
            out['regions'][f[1]] = {f[i]: f[i + 1] for i in range(2, 18, 2)}
        elif f[0] == 'failed':
            out['failed'] = (int(f[1]), int(f[2]))
        else:
            assert len(f) == 2, ln
            out[f[0]] = f[1]
    return out


def test_it_keeps_the_worst_value_and_when_it_crossed_a_quarter_and_half_the_dead_time(node):
    # dead_threshold 61: the dead time is 120 s, a quarter 30 s, half 60 s
    _plan(node, REGIONS[1], [1000, 31000, 62000, 40000, 2000, 1000])
    out = _run(node, 6)
    assert out.returncode == 0, out.stderr
    st = _state(node)
    assert st['dead_ms'] == '120000' and st['o2hb'] == '1' and st['step'] == '2'
    assert st['started'] == str(T0) and st['now'] == str(T0 + 10)
    r = st['regions'][REGIONS[1]]
    assert r['num'] == '1' and r['cur'] == '1000' and r['p1h'] == '62000' and r['p24h'] == '62000'
    # 31 s, 62 s and 40 s were at a quarter or more, only 62 s at half
    assert r['t25'] == str(T0 + 6) and r['n25'] == '3'
    assert r['t50'] == str(T0 + 4) and r['n50'] == '1'
    calm = st['regions'][REGIONS[0]]
    assert calm['p1h'] == '1004' and calm['t25'] == '0' and calm['n25'] == '0'
    assert st['failed'] == (0, 0)


def test_each_crossing_is_logged_once_until_the_episode_ends(node):
    _plan(node, REGIONS[2], [31000, 33000, 35000, 1000, 32000])
    out = _run(node, 5)
    assert out.returncode == 0, out.stderr
    lines = [ln for ln in out.stdout.splitlines() if REGIONS[2] in ln]
    # the first crossing, then nothing while it stays up, then again after it fell below 10 %
    assert lines == [f'pegaprox-ocfs2-hbwatch: region {REGIONS[2]} on node1: heartbeat write pending 31 s '
                     '(25 % of the dead time)'] * 1 + [
        f'pegaprox-ocfs2-hbwatch: region {REGIONS[2]} on node1: heartbeat write pending 32 s (26 % of the dead time)']


def test_the_thresholds_follow_the_nodes_own_dead_threshold(node):
    # the same 31 s are half of a 60 s dead time
    node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/dead_threshold', '31\n')
    _plan(node, REGIONS[0], [31000])
    out = _run(node, 1)
    st = _state(node)
    assert st['dead_ms'] == '60000'
    r = st['regions'][REGIONS[0]]
    assert r['t50'] == str(T0) and r['n50'] == '1'
    assert 'the kernel negotiates its timeout now' in out.stdout


@pytest.mark.parametrize('setup', [
    lambda n: os.unlink(n.path(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/dead_threshold')),
    lambda n: n.f('sys/kernel/config/cluster/ppother000000/heartbeat/dead_threshold', '61\n'),
])
def test_without_one_dead_time_it_keeps_values_but_judges_nothing(node, setup):
    setup(node)
    _plan(node, REGIONS[0], [90000])
    out = _run(node, 1)
    st = _state(node)
    assert st['dead_ms'] == '-' and st['regions'][REGIONS[0]]['cur'] == '90000'
    assert st['regions'][REGIONS[0]]['n25'] == '0' and 'pending' not in out.stdout


def test_a_region_that_is_not_live_is_not_looked_at(node):
    # region 2 has a directory and a huge value, but it has not armed yet
    node.f(f'{O2HB}/live_regions', '0 1 \n')
    _ms(node, REGIONS[2], 999999)
    out = _run(node, 2)
    st = _state(node)
    assert set(st['regions']) == {REGIONS[0], REGIONS[1]}
    assert REGIONS[2] not in out.stdout


def test_the_hour_forgets_what_the_day_keeps(node):
    _plan(node, REGIONS[0], [45000, 1000, 1000])
    # between the second and the third sample more than an hour goes by
    _at(node, 2, f'c=$(cat "{node.state}/clock"); echo $((c + 3700)) > "{node.state}/clock"')
    _run(node, 3)
    r = _state(node)['regions'][REGIONS[0]]
    assert r['p1h'] == '1000' and r['p24h'] == '45000' and r['t25'] == str(T0)


def test_a_failed_region_is_noted_with_its_time(node):
    _at(node, 2, f'echo "1 " > "{node.path(f"{O2HB}/failed_regions")}"')
    _at(node, 3, f'echo "" > "{node.path(f"{O2HB}/failed_regions")}"')
    _run(node, 4)
    assert _state(node)['failed'] == (T0 + 4, 1)


def test_without_o2hb_it_says_so_and_goes_on(node):
    import shutil
    shutil.rmtree(node.path(O2HB))
    out = _run(node, 2)
    assert out.returncode == 0
    st = _state(node)
    assert st['o2hb'] == '0' and st['regions'] == {}


def test_the_state_goes_in_whole_every_ten_seconds_and_nothing_else_is_written(node):
    def tree():
        out = {}
        for d, _dirs, files in os.walk(node.root):
            for name in files:
                p = os.path.join(d, name)
                out[p] = os.stat(p).st_mtime_ns
        return out
    _at(node, 1, 'true')
    before = tree()
    _run(node, 11)
    after = tree()
    changed = {p for p in set(before) | set(after) if before.get(p) != after.get(p)}
    assert changed == {node.path(STATE)}
    # 0 s, 10 s and 20 s, the last also being the last sample: three renames over the state
    moves = node.called('mv')
    assert len(moves) == 3, moves
    for m in moves:
        f = m.split()
        assert f[:2] == ['-f', '--'] and f[3] == node.path(STATE)
        assert os.path.dirname(f[2]) == os.path.dirname(node.path(STATE)) and f[2] != f[3]
    # a crossing does not wait for the ten seconds
    os.unlink(os.path.join(node.calls, 'mv'))
    os.unlink(os.path.join(node.state, 'tick'))
    _plan(node, REGIONS[0], [1000, 31000, 1000])
    _run(node, 3)
    assert len(node.called('mv')) == 3


def test_a_stop_takes_the_state_along(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    p = subprocess.Popen([os.path.join(n.real, 'bash'), os.path.join(PKG, 'ocfs2-hbwatch')], env=n.env(),
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.time() + 20
        while not os.path.exists(n.path(STATE)) and time.time() < deadline:
            time.sleep(0.1)
        assert os.path.exists(n.path(STATE))
        p.send_signal(signal.SIGTERM)
        assert p.wait(timeout=20) == 0
    finally:
        if p.poll() is None:
            p.terminate()
    assert not os.path.exists(n.path(STATE)) and os.path.isdir(n.path('run/pegaprox-ocfs2'))


def test_it_reads_and_never_writes_debugfs_or_configfs():
    with open(os.path.join(PKG, 'ocfs2-hbwatch')) as fh:
        code = '\n'.join(ln for ln in fh.read().splitlines() if not ln.lstrip().startswith('#'))
    for rx in (r'>\s*"?\$(O2HB|CFG)', r'>\s*"?\$ROOT/sys', r'\becho\b[^\n]*>\s*/sys'):
        assert not re.search(rx, code), rx


def test_a_state_directory_another_user_can_change_takes_no_state_and_no_link_is_followed(node, tmp_path):
    victim = tmp_path / 'victim'
    victim.write_text('secret\n')
    victim.chmod(0o600)
    stub(node.bin, 'mktemp', f'''\
        t=$("{node.real}/mktemp" "$@") || exit 1
        rm -f -- "$t"
        ln -s "{victim}" "$t"
        echo "$t"
    ''')
    if os.path.exists(node.path(STATE)):
        os.unlink(node.path(STATE))
    dirs(os.path.dirname(node.path(STATE)))
    os.chmod(os.path.dirname(node.path(STATE)), 0o777)
    out = _run(node, 1)
    assert victim.read_text() == 'secret\n' and victim.stat().st_mode & 0o777 == 0o600
    assert not os.path.exists(node.path(STATE))
    assert ('/run/pegaprox-ocfs2 or a directory above it can be changed by another user than root; the state is '
            'not written there') in out.stdout


def test_a_racer_in_a_state_directory_another_user_can_change_gets_nowhere(node, tmp_path):
    # the real mktemp this time, and a racer that swaps what turns up for a link the moment it is there
    v = victim(tmp_path / 'racer-victim')
    if os.path.exists(node.path(STATE)):
        os.unlink(node.path(STATE))
    d = os.path.dirname(node.path(STATE))
    dirs(d)
    os.chmod(d, 0o777)
    with Racer(d, v):
        out = _run(node, 3)
    assert untouched(v) and not os.path.lexists(node.path(STATE))
    assert 'can be changed by another user than root; the state is not written there' in out.stdout


def test_a_clock_set_back_writes_the_state_at_once(node):
    # MK Dec 2026 - an hour back right after a write: waiting for ten seconds past the last write
    # would leave a file from the node's future, which PegaProx reads as stale, for that hour
    _at(node, 1, f'echo {T0 - 3600} > "{node.state}/clock"')
    _at(node, 2, f'cp "{node.path(STATE)}" "{node.state}/seen"')
    out = _run(node, 4)
    assert out.returncode == 0, out.stderr
    with open(os.path.join(node.state, 'seen')) as fh:
        assert f'now {T0 - 3600}\n' in fh.read()
