"""The OCFS2 steps (pegaprox/core/ocfs2_steps.py) on a made-up node, where the node does not
tell all of it:

  * a list a step reads as the whole of it (apt-get -s, apt-mark showhold, apt-cache
    depends) that is longer than the step keeps is a failure: a removal past the cut would
    go unseen
  * a unit whose state systemd does not tell is not stopped: o2cb then gets its drop-in back
  * putting the o2cb drop-in back reloads systemd also where an earlier try moved the file
    but its reload failed
  * a baseline of the panic settings that cannot be written whole stops the sysctl action
    before anything is applied, and leaves nothing that reads as kept
  * the probe writes files of its own and leaves alone what it finds under its names
  * every step gives the node the time its own waits add up to

MK Nov 2026
"""
import os
import re

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, dirs, stub
from _ocfs2_scripts import STOREID, ScriptNode

MP = f'/mnt/pve/{STOREID}'
DROPIN = 'etc/systemd/system/o2cb.service.d/50-pegaprox.conf'
HELD = 'run/pegaprox-ocfs2/o2cb-50-pegaprox.conf'
STOPPABLE = 'run/systemd/system/o2cb.service.d/90-pegaprox-stop.conf'
KEPT = 'var/lib/pegaprox-ocfs2/ocfs2-sysctl-before'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call, script=None):
    out = node.run_text(script or T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


# --- lists read as a whole --------------------------------------------------------------

def test_a_simulation_longer_than_the_step_reads_never_ends_in_an_install(node):
    # the removal comes after 100 KiB of new packages
    node.rec('apt-get', '''\
        case "$*" in *-s*)
          i=0
          while [ $i -lt 2000 ]; do echo "Inst libfiller$i (1.0-1 Debian:13.2/stable [amd64])"; i=$((i + 1)); done
          echo "Remv pve-manager [9.2.25]" ;;
        esac
    ''')
    res = _run(node, T.apt('install', ['ocfs2-tools']))
    assert not res['ok'] and 'printed more than this step reads' in res['error'], res
    assert [c for c in node.called('apt-get') if c.startswith('install -y')] == []


def test_a_showhold_longer_than_the_step_reads_is_no_proof_of_a_release(node):
    node.rec('apt-mark', '''\
        case $1 in showhold)
          i=0
          while [ $i -lt 6000 ]; do echo "libfiller-held-package$i"; i=$((i + 1)); done
          echo ocfs2-tools ;;
        esac
    ''')
    res = _run(node, T.apt('unhold', ['ocfs2-tools']))
    assert not res['ok'] and 'printed more than this step reads' in res['error'], res


def test_dependencies_longer_than_the_step_reads_are_no_whole_list_to_hold(node):
    node.rec('apt-cache', '''\
        echo "ocfs2-tools"
        i=0
        while [ $i -lt 4000 ]; do echo "  Depends: <libfiller-virtual$i>"; i=$((i + 1)); done
        echo "  Depends: libc6"
    ''')
    res = _run(node, T.apt('depends', ['ocfs2-tools']))
    assert not res['ok'] and 'printed more than this step reads' in res['error'], res


# --- unit states systemd did not tell ---------------------------------------------------

def _silent_systemd(node):
    # the actions go through, the questions get no answer (the bus is gone)
    node.rec('systemctl', 'case $1 in is-active|is-enabled) exit 1 ;; esac\n')


def test_o2cb_whose_state_is_not_told_is_not_stopped_and_its_stop_is_refused_again(node):
    node.f('proc/self/mounts', 'ocfs2_dlmfs /dlm ocfs2_dlmfs rw 0 0\n')
    _silent_systemd(node)
    res = _run(node, T.units(['o2cb-stop']))
    assert not res['ok'] and 'did not stop (it is unknown)' in res['error'], res
    assert os.path.exists(node.path(DROPIN)) and not os.path.exists(node.path(STOPPABLE))


def test_a_unit_whose_state_is_not_told_did_not_stop(node):
    _silent_systemd(node)
    res = _run(node, T.units([('stop', 'pegaprox-ocfs2-gate.service')]))
    assert not res['ok'] and 'is unknown after systemctl stop' in res['error'], res


def test_a_drop_in_already_in_place_is_reloaded_all_the_same(node):
    assert os.path.exists(node.path(DROPIN)) and not os.path.exists(node.path(HELD))
    res = _run(node, T.units(['o2cb-dropin-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'in place', res
    assert node.called('systemctl') == ['daemon-reload']
    node.rec('systemctl', 'case $1 in daemon-reload) exit 1 ;; esac\n')
    res = _run(node, T.units(['o2cb-dropin-restore']))
    assert not res['ok'] and 'daemon-reload ended with exit 1' in res['error'], res


# --- the sysctl baseline ----------------------------------------------------------------

def test_a_baseline_that_cannot_be_written_whole_stops_the_sysctl_action(node):
    node.f('etc/sysctl.d/90-pegaprox-ocfs2.conf', 'kernel.panic_on_oops = 1\nkernel.panic = 30\n')
    node.f('proc/sys/kernel/panic_on_oops', '0\n')
    dirs(node.path('var/lib/pegaprox-ocfs2'))
    # a stub that notes its call without writing a byte
    stub(node.bin, 'sysctl', f'mkdir "{node.state}/sysctl-ran"\n')
    # a disk that takes no more data: files can be made, nothing written into them
    script = "trap '' XFSZ\nulimit -f 0\n" + T.script('units')
    res = _run(node, T.units(['sysctl']), script=script)
    assert not res['ok'] and 'could not be written' in res['error'], res
    assert os.listdir(node.path('var/lib/pegaprox-ocfs2')) == []
    assert not os.path.exists(os.path.join(node.state, 'sysctl-ran'))


# --- the probe's own files --------------------------------------------------------------

def test_the_probe_leaves_files_under_its_names_alone(node):
    # what the gate's probe of the same mount may hold right now
    for name in ('.pegaprox-probe-node1', '.pegaprox-uring-node1', '.pegaprox-uring-node1.qcow2'):
        node.f(f'{MP.lstrip("/")}/{name}', 'not this probe\n')
    res = _run(node, T.probe(STOREID))
    assert res['ok'] and res['odirect'] == 'ok', res
    assert sorted(os.listdir(node.path(MP))) == ['.pegaprox-probe-node1', '.pegaprox-uring-node1',
                                                 '.pegaprox-uring-node1.qcow2']
    for name in os.listdir(node.path(MP)):
        assert node.read(f'{MP}/{name}') == 'not this probe\n'
    made = re.findall(r'qcow2 (\S+) 256M', node.called('qemu-img')[0])
    assert made and re.fullmatch(r'\.pegaprox-uring-node1\.\w{6}', os.path.basename(made[0]))


# --- time -------------------------------------------------------------------------------

def _waits(text):
    return [int(x) for x in re.findall(r'_bounded (\d+) ', text)]


def test_the_region_step_waits_longer_than_its_commands_may_take():
    text = T.script('region')
    sb, = _waits(text.split('_sb() {', 1)[1].split('\n}\n', 1)[0])
    add, = _waits(text.split('o2cb add-heartbeat "$CLUSTER" "$BYID$w"', 1)[0].rsplit('\n', 1)[1] + ' ')
    mode, = _waits(text.split('o2cb heartbeat-mode', 1)[0].rsplit('\n', 1)[1] + ' ')
    scan = int(re.search(r'_bounded (\d+) mounted\.ocfs2 -d\n', text).group(1))
    drop, = _waits(text.split('o2cb remove-heartbeat', 1)[0].rsplit('\n', 1)[1] + ' ')
    # the online gets 60 s and 20 per region, then up to 20 tries a second apart
    online = re.search(r'_bounded \$\(\((\d+) \+ (\d+) \* \$\{#items\[@\]\}\)\) o2cb.init online', text)
    base, per = int(online.group(1)), int(online.group(2))
    for n in range(1, T.REGION_CALL_MAX + 1):
        wwids = [f'36001405000000000000000000000{i:04d}' for i in range(n)]
        assert T.region_add(CLUSTER, wwids, online=False, mode_global=True).timeout > n * (sb + add) + mode, n
        assert T.region_add(CLUSTER, wwids, online=True).timeout > n * (sb + add) + scan + base + per * n + 20, n
        uuids = [f'{i:032X}' for i in range(1, n + 1)]
        # a removal may put each region back by its UUID as well
        assert T.region_remove(CLUSTER, uuids).timeout > n * drop + scan + base + per * n + 20 + n * add, n


def _shell_fn(name):
    """The body of a shell function of the units step."""
    return T.script('units').split(f'{name}() {{\n', 1)[1].split('\n}\n', 1)[0]


def _branch(action):
    return T.script('units').split(f'    {action})\n', 1)[1].split(';;', 1)[0]


def test_o2cb_stop_gets_the_time_of_both_reloads_and_the_stop():
    assert '_o2cb_stop' in _branch('o2cb-stop')
    need = sum(_waits(_shell_fn('_o2cb_stop')))
    assert need >= 420
    assert T.units(['o2cb-stop']).timeout > need
    assert T.units(['daemon-reload', 'o2cb-stop']).timeout > need + 60


def test_o2cb_start_gets_the_time_of_a_stop_and_the_start():
    # o2cb taken offline by hand is stopped first, then started
    branch = _branch('o2cb-start')
    assert '_o2cb_stop' in branch
    need = sum(_waits(_shell_fn('_o2cb_stop'))) + sum(_waits(branch))
    assert need >= 720
    assert T.units(['o2cb-start']).timeout > need
    assert T.units(['start:pegaprox-ocfs2-san.service', 'o2cb-start']).timeout > need + 300


def test_the_san_start_gets_the_time_of_an_o2cb_stop_and_the_run():
    # o2cb taken offline by hand is stopped first, then the SAN unit runs, a restart as well
    branch = _branch('san-start')
    assert '_o2cb_stop' in branch and 'restart' in branch
    need = sum(_waits(_shell_fn('_o2cb_stop'))) + sum(_waits(branch))
    assert need >= 720
    assert T.units(['san-start']).timeout > need
    assert T.units(['san-start', 'o2cb-start']).timeout > 2 * need
