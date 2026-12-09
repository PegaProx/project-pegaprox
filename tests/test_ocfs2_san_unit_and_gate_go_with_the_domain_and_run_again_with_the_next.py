"""The SAN unit and the gate go with a domain and run again with the next one
(core/ocfs2_flows.py, core/ocfs2_members.py, the units step of core/ocfs2_steps.py):

  * both are oneshot units that stay active after their run, and the disable of a teardown
    leaves them so: systemd keeps a unit it holds active loaded once its file is gone, until
    the node reboots. Remove domain stops them right after o2cb, Remove node and the cleanup
    of a node that is no member in their teardown; where o2cb still runs there the stop is
    left to the admin and nothing fails
  * a start runs nothing for a unit systemd holds active, so a create on such a node would
    not run the new SAN script. The jobs that bring the SAN unit up for a domain send
    san-start: restarted while o2cb is down, started where it is not active, left where o2cb
    runs on it, and an o2cb that is active with no cluster online is stopped first; on the
    node through a real bash

MK Dec 2026
"""
import glob
import os
import shutil

import pytest

import _ocfs2_fake_members as M
import _ocfs2_fake_regions as FR
import _ocfs2_node as N
from _ocfs2_flows import Cluster, db_domain, make_env, run_job
from _ocfs2_scripts import ScriptNode
from pegaprox.core import ocfs2_eval, ocfs2_flows as FL, ocfs2_steps as T

SAN, GATE = 'pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service'
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])
SET = ocfs2_eval.ipset_name(N.CLUSTER)


# --- on the node ------------------------------------------------------------------------

@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _unit(node, unit):
    with open(os.path.join(node.state, 'units', unit)) as fh:
        return fh.read().split()


def _no_cluster(node):
    shutil.rmtree(node.path(f'sys/kernel/config/cluster/{N.CLUSTER}'))


def _changes(calls):
    return [c for c in calls if c.split(' ', 1)[0] in ('start', 'restart', 'stop')]


def test_a_san_unit_systemd_still_holds_active_runs_again_while_o2cb_is_down(node):
    # what a teardown left until now: o2cb stopped, the SAN unit active from its last run
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    _no_cluster(node)
    res = _run(node, T.units(['san-start']))
    assert res['ok'] and res['actions'][0]['detail'] == 'run again (active from an earlier run)', res
    assert _changes(node.called('systemctl')) == [f'restart -- {SAN}']
    assert _unit(node, 'o2cb.service') == ['disabled', 'inactive']


def test_a_san_unit_that_is_not_active_is_started(node):
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    node.set_unit(SAN, 'enabled', 'inactive')
    _no_cluster(node)
    res = _run(node, T.units(['san-start']))
    assert res['ok'] and res['actions'][0]['detail'] == 'started', res
    assert _changes(node.called('systemctl')) == [f'start -- {SAN}'] and _unit(node, SAN) == ['enabled', 'active']


def test_where_o2cb_runs_on_it_the_san_unit_stays_as_it_is(node):
    # o2cb online in its cluster: a restart would take o2cb and every mount down with it
    res = _run(node, T.units(['san-start']))
    assert res['ok'] and res['actions'][0]['detail'] == 'active, o2cb runs on that run', res
    assert _changes(node.called('systemctl')) == [f'start -- {SAN}']
    assert _unit(node, 'o2cb.service') == ['enabled', 'active']


def test_o2cb_taken_offline_by_hand_is_stopped_before_the_san_unit_runs_again(node):
    node.f('proc/self/mounts', 'ocfs2_dlmfs /dlm ocfs2_dlmfs rw 0 0\n')
    _no_cluster(node)
    res = _run(node, T.units(['san-start']))
    assert res['ok'], res
    assert res['actions'][0]['detail'] == ('o2cb stopped first (active with no cluster online), run again (active '
                                           'from an earlier run)')
    assert _changes(node.called('systemctl')) == ['stop -- o2cb.service', f'restart -- {SAN}']
    assert _unit(node, 'o2cb.service') == ['enabled', 'inactive']
    # never while an OCFS2 is mounted: nothing stops, nothing runs
    node.set_unit('o2cb.service', 'enabled', 'active')
    node.f('proc/self/mounts', '/dev/mapper/x /mnt/pve/ocfsdata ocfs2 rw 0 0\n')
    before = len(node.called('systemctl'))
    res = _run(node, T.units(['san-start']))
    assert not res['ok'] and 'mounted at' in res['error'], res
    assert _changes(node.called('systemctl')[before:]) == []


def test_the_stop_of_a_teardown_takes_both_also_without_their_files(node):
    acts = FL.units_after_o2cb()
    assert acts == [f'stop:{GATE}', f'stop:{SAN}']
    # o2cb still runs: the SAN unit's stop would take it down, and is refused
    res = _run(node, T.units(acts))
    assert not res['ok'] and 'take o2cb down' in res['error'], res
    assert f'stop -- {SAN}' not in node.called('systemctl')
    # o2cb down and their files removed: loaded as not-found, still active
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    for u in (GATE, SAN):
        node.set_unit(u, 'disabled', 'active')
        node.flag(f'gone-{u}')
    res = _run(node, T.units(acts))
    assert res['ok'] and [a['detail'] for a in res['actions']] == ['inactive', 'inactive'], res
    assert _unit(node, GATE) == _unit(node, SAN) == ['disabled', 'inactive']
    # a node a teardown cleaned already has nothing of them left: that passes as well
    res = _run(node, T.units(acts))
    assert res['ok'] and [a['detail'] for a in res['actions']] == ['no unit file', 'no unit file'], res


# --- the jobs ---------------------------------------------------------------------------

def _left_over(node):
    """What a teardown of an earlier domain left: both units active, nothing enables them."""
    node.units[SAN] = ['disabled', 'active']
    node.units[GATE] = ['disabled', 'active']


def test_no_job_brings_the_san_unit_up_with_a_plain_start():
    # a plain start runs nothing for a unit systemd still holds active
    for name in sorted(glob.glob(os.path.join(ROOT, 'pegaprox', 'core', 'ocfs2_*.py'))):
        with open(name) as fh:
            assert f"'start:{SAN}'" not in fh.read(), name


def test_a_create_runs_the_san_unit_an_earlier_domain_left_active(db, monkeypatch):
    env = make_env(monkeypatch)
    for node in env.c.nodes.values():
        _left_over(node)
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'done', row
    for n, node in env.c.nodes.items():
        # its runs against the new domain.conf, not the old one's: on the regions, and once more
        # on the domain.conf o2cb then starts with
        assert node.san_runs == 2 and (n, 'units:san-start', None) in env.c.calls, n
        assert node.units[SAN] == ['enabled', 'active'] and node.online, n


def test_a_create_that_fails_stops_both_again(db, monkeypatch):
    env = make_env(monkeypatch)
    for node in env.c.nodes.values():
        _left_over(node)
    env.c.fail[('node3', 'units:enable-now:o2cb.service')] = 'o2cb did not come online'
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    for n, node in env.c.nodes.items():
        assert node.units[SAN][1] == node.units[GATE][1] == 'inactive', (n, node.units)


@pytest.fixture
def standing(db, monkeypatch):
    c = Cluster()
    c.seed_domain(datastore=False)
    env = make_env(monkeypatch, c)
    db_domain(datastore=False)
    env.pve.ipsets[SET] = {'comment': 'x', 'cidrs': ['192.0.2.11', '192.0.2.12', '192.0.2.13']}
    env.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{SET}', 'proto': 'tcp', 'dport': '7777',
                          'enable': 1})
    for node in c.nodes.values():
        # the gate ran at the last boot
        node.units[GATE] = ['enabled', 'active']
    return env


def test_remove_domain_stops_the_gate_and_the_san_unit_once_o2cb_is_down(standing):
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    for n, node in standing.c.nodes.items():
        assert node.units[SAN] == node.units[GATE] == ['disabled', 'inactive'], n
        mine = [c[1] for c in standing.c.calls if c[0] == n]
        assert mine.index('units:o2cb-stop') < mine.index(f'units:stop:{GATE}') < mine.index(f'units:stop:{SAN}')
    said = [s['message'] for s in row['steps'] if s['step'] == 'o2cb']
    assert said == ['o2cb stopped and disabled, gate and SAN units stopped: node1, node2, node3']


@pytest.fixture
def four(db, monkeypatch):
    e = M.env(monkeypatch, members=('node1', 'node2', 'node3', 'node4'), outside=())
    e.pve.ipsets[SET] = {'comment': 'o2net', 'cidrs': [N.NODES[n][0] for n in ('node1', 'node2', 'node3', 'node4')]}
    e.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{SET}', 'proto': 'tcp', 'dport': '7777',
                        'enable': 1})
    return e


def test_remove_node_stops_them_on_the_node_once_o2cb_is_down_there(four):
    fourth = four.c.nodes['node4']
    fourth.units[GATE] = ['enabled', 'active']
    row = M.run(four, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'done', row
    assert fourth.units[SAN][1] == fourth.units[GATE][1] == 'inactive'
    mine = [c[1] for c in four.c.calls if c[0] == 'node4']
    assert mine.index('units:o2cb-stop') < mine.index(f'units:stop:{SAN}') < mine.index('install')
    assert any('Gate and SAN units stopped on node4' in s['message'] for s in row['steps'] if s['step'] == 'teardown')
    for n in ('node1', 'node2', 'node3'):
        assert four.c.nodes[n].units[SAN] == ['enabled', 'active'], n


def test_node_add_runs_the_san_unit_an_earlier_domain_left_active(db, monkeypatch):
    e = M.env(monkeypatch)
    fourth = e.c.nodes['node4']
    _left_over(fourth)
    row = M.run(e, 'node-add', {'node': 'node4', 'packages': False})
    assert row['state'] == 'done', row
    assert fourth.san_runs == 1 and ('node4', 'units:san-start', None) in e.c.calls
    assert fourth.units[SAN] == ['enabled', 'active'] and fourth.online


def _dead_and_back(e):
    """node3 removed as dead, then up again with its files; its o2cb is not online."""
    M.down(e, 'node3')
    assert M.run(e, 'node-dead', {'node': 'node3'})['state'] == 'done'
    e.c.fail.pop(('node3', 'login'))
    e.pve.data['/nodes'] = [dict(x, status='online') for x in e.pve.data['/nodes']]
    return e.c.nodes['node3']


def test_a_cleanup_stops_them_once_o2cb_is_down(db, monkeypatch):
    e = M.env(monkeypatch)
    back = _dead_and_back(e)
    back.units['o2cb.service'][1] = 'inactive'
    row = M.run(e, 'node-remove', {'node': 'node3'})
    assert row['state'] == 'done', row
    assert back.units[SAN][1] == back.units[GATE][1] == 'inactive'


def test_a_cleanup_where_o2cb_still_runs_leaves_their_stop_to_the_admin(db, monkeypatch):
    e = M.env(monkeypatch)
    back = _dead_and_back(e)
    # o2cb.service active with no cluster online, as o2cb.init offline by hand leaves it
    assert back.units['o2cb.service'][1] == 'active' and not back.online
    row = M.run(e, 'node-remove', {'node': 'node3'})
    assert row['state'] == 'partial', row
    assert 'Stop the gate and SAN units on node3 once o2cb is down there, or reboot it (stop:pegaprox-ocfs2-san.service: ' \
           'o2cb is active: a stop of the SAN unit would take o2cb down with it)' in row['error'], row['error']
    # the rest of the teardown went on
    assert not M.FF.pegaprox_files(back) and back.units[SAN][1] == 'active'
