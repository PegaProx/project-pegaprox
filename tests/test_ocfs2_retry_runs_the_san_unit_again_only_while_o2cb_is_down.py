"""pegaprox-ocfs2-retry (packaging/ocfs2/ocfs2-retry) and the SAN unit of a node that was away:

  * with o2cb inactive or failed and the SAN unit still active from the boot, the SAN unit
    runs again first, so it checks the LUNs against the domain.conf PegaProx wrote meanwhile;
    then o2cb starts through systemd
  * never while o2cb is active, activating or stopping: a restart of the SAN unit restarts a
    running o2cb with it, under the mounts. o2cb is asked again right before the restart
  * a SAN unit that fails on its new run is not started a second time, and o2cb not at all
  * nothing here calls o2cb or o2cb.init itself

MK Dec 2026
"""
import os

import pytest

from _ocfs2_node import stub
from _ocfs2_scripts import STOREID, ScriptNode

MP = f'/mnt/pve/{STOREID}'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    return n


def _retry(node):
    return node.run_file('ocfs2-retry')


def _starts(node):
    return [c for c in node.called('systemctl') if c.split()[0] in ('start', 'restart', 'stop')
            and 'pegaprox-ocfs2@' not in c and 'gate' not in c]


@pytest.mark.parametrize('state', ['failed', 'inactive'])
def test_the_san_unit_runs_again_while_o2cb_is_down(node, state):
    node.set_unit('o2cb.service', 'enabled', state)
    out = _retry(node)
    assert out.returncode == 0, out.stdout
    assert _starts(node) == ['restart pegaprox-ocfs2-san.service', 'start pegaprox-ocfs2-san.service o2cb.service']
    assert f'restart pegaprox-ocfs2@{STOREID}.service' in node.called('systemctl')
    assert (MP, 'ocfs2') in node.mounts()


def test_a_san_unit_that_did_not_run_through_is_started_once_with_o2cb(node):
    node.set_unit('o2cb.service', 'enabled', 'failed')
    node.set_unit('pegaprox-ocfs2-san.service', 'enabled', 'failed')
    out = _retry(node)
    assert out.returncode == 0, out.stdout
    assert _starts(node) == ['start pegaprox-ocfs2-san.service o2cb.service']


@pytest.mark.parametrize('state', ['active', 'activating', 'deactivating', 'reloading'])
def test_never_while_o2cb_runs_or_is_on_its_way(node, state):
    node.set_unit('o2cb.service', 'enabled', state)
    out = _retry(node)
    assert _starts(node) == [], out.stdout
    if state != 'active':
        assert f'o2cb is {state} right now' in out.stdout


def test_o2cb_is_asked_again_right_before_the_restart(node):
    # a domain job starts o2cb between the retry's first look and the restart
    real = os.path.join(node.bin, 'systemctl')
    os.rename(real, real + '.inner')
    stub(node.bin, 'systemctl', f'''\
        if [ "$*" = "is-active o2cb.service" ]; then
          n=0; [ ! -f "{node.state}/asked" ] || n=$(cat "{node.state}/asked")
          echo $((n + 1)) > "{node.state}/asked"
          [ "$n" = 0 ] || echo "enabled activating" > "{node.state}/units/o2cb.service"
        fi
        exec "{real}.inner" "$@"
    ''')
    node.set_unit('o2cb.service', 'enabled', 'failed')
    out = _retry(node)
    assert out.returncode == 1, out.stdout
    assert 'the SAN unit is not run again' in out.stdout
    assert _starts(node) == []


def test_a_san_unit_that_fails_its_new_run_is_not_run_twice(node):
    node.set_unit('o2cb.service', 'enabled', 'failed')
    node.flag('fail-pegaprox-ocfs2-san.service')
    out = _retry(node)
    assert out.returncode == 1 and 'the SAN unit failed on its new run' in out.stdout, out.stdout
    assert _starts(node) == ['restart pegaprox-ocfs2-san.service']
    # the gate runs all the same, and sets the HA maintenance for what is missing
    assert node.called('systemctl')[-1] == 'restart pegaprox-ocfs2-gate.service'


def test_a_disabled_unit_is_still_left_alone(node):
    node.set_unit('o2cb.service', 'enabled', 'failed')
    node.set_unit('pegaprox-ocfs2-san.service', 'disabled', 'active')
    out = _retry(node)
    assert out.returncode == 1 and 'the SAN unit is not enabled' in out.stdout
    assert _starts(node) == []
    node.set_unit('pegaprox-ocfs2-san.service', 'enabled', 'active')
    node.set_unit('o2cb.service', 'disabled', 'failed')
    out = _retry(node)
    assert out.returncode == 1 and 'o2cb is not enabled' in out.stdout
    assert _starts(node) == []


@pytest.mark.parametrize('state', ['failed', 'inactive', 'activating', 'active'])
def test_o2cb_is_only_ever_started_through_systemd(node, state):
    node.rec('o2cb.init')
    node.set_unit('o2cb.service', 'enabled', state)
    _retry(node)
    assert node.called('o2cb') == [] and node.called('o2cb.init') == []
    assert all(c.split()[0] in ('is-active', 'is-enabled', 'start', 'restart') for c in node.called('systemctl'))
