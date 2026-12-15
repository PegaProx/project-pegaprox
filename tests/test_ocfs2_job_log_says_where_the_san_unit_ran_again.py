"""What san-start did on each node reaches the job log (core/ocfs2_flows.py _san_said and
_require_san, and the jobs that send it: the create, the undo of a Remove domain, Mount
missing and its bring back, node add, the undo of a node removal, the rejoin of maintenance).

The node answers san-start with what it did: "started", "run again (active from an earlier
run)" where systemd still held the SAN unit active while o2cb was down, "active, o2cb runs on
that run" where it left the unit as it was, and "o2cb stopped first (active with no cluster
online), ..." before either. The step's own line names the nodes only, so a log could not
tell a restart from a first start. So:

  * a plain start everywhere keeps the step's line alone
  * anything else adds a line that names it, by node, grouped where nodes did the same
  * where the call failed on a node, the nodes it ran on are named all the same

MK Dec 2026
"""
import pytest

import _ocfs2_fake_members as M
import _ocfs2_fake_regions as FR
import _ocfs2_node as N
from _ocfs2_flows import WITH_DATASTORE, Cluster, db_domain, make_env, run_job
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_maint
from test_ocfs2_mount_brings_back_an_offline_datastore_and_releases_it_only_with_care import _hold

SAN = 'pegaprox-ocfs2-san.service'
SID = 'ocfsdata'
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])
SET = ocfs2_eval.ipset_name(N.CLUSTER)
AGAIN = 'run again (active from an earlier run)'
KEPT = 'active, o2cb runs on that run'
FIRST = 'o2cb stopped first (active with no cluster online), '


def _said(row, step):
    return [s['message'] for s in row['steps'] if s['step'] == step]


def _left_over(node):
    """What a teardown of an earlier domain left: the SAN unit active, nothing enables it."""
    node.units[SAN] = ['disabled', 'active']


# --- the create -------------------------------------------------------------------------------

def test_a_create_on_fresh_nodes_keeps_the_plain_line(db, monkeypatch):
    env = make_env(monkeypatch)
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'done', row
    assert _said(row, 'san') == ['SAN unit run, every region LUN there: node1, node2, node3']


def test_a_create_names_the_nodes_whose_san_unit_ran_again(db, monkeypatch):
    env = make_env(monkeypatch)
    for n in ('node1', 'node3'):
        _left_over(env.c.nodes[n])
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'done', row
    assert _said(row, 'san') == ['SAN unit run, every region LUN there: node1, node2, node3',
                                 f'SAN unit on node1, node3: {AGAIN}']


def test_a_create_whose_san_step_fails_on_a_node_names_where_it_ran_again(db, monkeypatch):
    env = make_env(monkeypatch)
    for node in env.c.nodes.values():
        _left_over(node)
    env.c.fail[('node3', 'units:san-start')] = 'pegaprox-ocfs2-san.service is failed after systemctl restart'
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed', row
    said = _said(row, 'san')
    assert f'SAN unit on node1, node2: {AGAIN}' in said, said
    assert any('failed on node3' in m for m in said), said


# --- Remove domain taken back -------------------------------------------------------------------

@pytest.fixture
def standing(db, monkeypatch):
    c = Cluster()
    c.seed_domain(datastore=False)
    env = make_env(monkeypatch, c)
    db_domain(datastore=False)
    env.pve.ipsets[SET] = {'comment': 'x', 'cidrs': ['192.0.2.11', '192.0.2.12', '192.0.2.13']}
    env.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{SET}', 'proto': 'tcp', 'dport': '7777',
                          'enable': 1})
    return env


def test_a_removal_taken_back_after_its_files_went_names_a_san_unit_it_ran_again(standing):
    # the files of node3 cannot be removed, so the whole domain is written back; node2's SAN
    # unit was started again meanwhile (the stop of o2cb stopped it on every node)
    standing.c.fail[('node3', 'install')] = ['read-only file system']

    def started(node, script):
        if node == 'node3' and script == F.installer_script():
            standing.c.nodes['node2'].units[SAN] = ['disabled', 'active']
    standing.c.on_call = started
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    said = _said(row, 'rollback')
    assert [m for m in said if m.startswith('SAN unit')] == [f'SAN unit on node2: {AGAIN}'], said
    assert said.index(f'SAN unit on node2: {AGAIN}') < said.index('domain written back to the nodes')


def test_a_removal_taken_back_with_a_plain_start_names_none(standing):
    standing.c.fail[('node3', 'install')] = ['read-only file system']
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed', row
    assert 'domain written back to the nodes' in _said(row, 'rollback')
    assert not any(m.startswith('SAN unit') for m in _said(row, 'rollback')), _said(row, 'rollback')


# --- Mount missing and the bring back ----------------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    return e


@pytest.mark.parametrize('o2cb,said', [('active', FIRST + AGAIN), ('inactive', AGAIN)], ids=['offline', 'stopped'])
def test_mount_missing_names_how_the_san_unit_ran(env, o2cb, said):
    n2 = env.c.nodes['node2']
    del n2.mounts[SID]
    n2.online = False
    n2.units['o2cb.service'][1] = o2cb
    row = run_job(env, 'datastore-mount', {'storeid': SID})
    assert row['state'] == 'done', row
    assert _said(row, 'start') == [f'SAN unit on node2: {said}']


def test_mount_missing_on_a_node_whose_san_unit_was_not_active_says_nothing_more(env):
    n2 = env.c.nodes['node2']
    del n2.mounts[SID]
    n2.online = False
    n2.units['o2cb.service'][1] = 'inactive'
    n2.units[SAN] = ['enabled', 'inactive']
    row = run_job(env, 'datastore-mount', {'storeid': SID})
    assert row['state'] == 'done', row
    assert _said(row, 'start') == []


def test_a_bring_back_names_the_san_unit_o2cb_runs_on(env):
    _hold(env)
    row = run_job(env, 'datastore-mount', {'storeid': SID})
    assert row['state'] == 'done', row
    assert _said(row, 'start') == ['SAN unit and o2cb running: node1, node2, node3',
                                   f'SAN unit on node1, node2, node3: {KEPT}']


# --- node add, node removal taken back --------------------------------------------------------

def test_node_add_names_a_san_unit_it_ran_again(db, monkeypatch):
    e = M.env(monkeypatch)
    e.c.nodes['node4'].units[SAN] = ['disabled', 'active']
    row = M.run(e, 'node-add', {'node': 'node4', 'packages': False})
    assert row['state'] == 'done', row
    assert _said(row, 'start') == ['SAN unit and o2cb running on node4: node4', f'SAN unit on node4: {AGAIN}']


def test_node_add_that_fails_to_start_o2cb_names_it_all_the_same(db, monkeypatch):
    e = M.env(monkeypatch)
    e.c.nodes['node4'].units[SAN] = ['disabled', 'active']
    e.c.fail[('node4', 'units:enable-now:o2cb.service')] = 'a dependency failed'
    row = M.run(e, 'node-add', {'node': 'node4', 'packages': False})
    assert row['state'] == 'failed', row
    assert f'SAN unit on node4: {AGAIN}' in _said(row, 'start'), _said(row, 'start')


def test_node_add_on_a_fresh_node_keeps_the_plain_line(db, monkeypatch):
    e = M.env(monkeypatch)
    row = M.run(e, 'node-add', {'node': 'node4', 'packages': False})
    assert row['state'] == 'done', row
    assert _said(row, 'start') == ['SAN unit and o2cb running on node4: node4']


def test_a_node_removal_taken_back_names_the_san_unit_it_ran_again(db, monkeypatch):
    four = ('node1', 'node2', 'node3', 'node4')
    e = M.env(monkeypatch, members=four, outside=())
    e.pve.ipsets[SET] = {'comment': 'o2net', 'cidrs': [N.NODES[n][0] for n in four]}
    e.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{SET}', 'proto': 'tcp', 'dport': '7777',
                        'enable': 1})
    e.c.fail[('node1', 'member')] = ['o2cb register-cluster ended with exit 1']
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    said = _said(row, 'rollback')
    # o2cb was down on node4 and its SAN unit still active from the run o2cb came up with
    assert f'SAN unit on node4: {AGAIN}' in said, said
    assert said.index(f'SAN unit on node4: {AGAIN}') < said.index('o2cb online again on node4')


# --- the rejoin of maintenance ----------------------------------------------------------------

@pytest.fixture
def maint(env):
    env.pve.data['/cluster/resources?type=vm'] = []
    env.mgr.nodes_in_maintenance = {}
    env.mgr._maint_exit_held = {}
    assert ocfs2_maint.leave(env.mgr, 'node2')['state'] == 'left'
    return env


def test_the_rejoin_names_the_san_unit_o2cb_still_runs_on(maint):
    row = run_job(maint, 'maint-rejoin', {'node': 'node2'})
    assert row['state'] == 'done', row
    assert _said(row, 'start') == ['SAN unit and o2cb running: node2', f'SAN unit on node2: {KEPT}']


def test_the_rejoin_names_an_o2cb_it_stopped_first(maint):
    maint.c.nodes['node2'].online = False
    row = run_job(maint, 'maint-rejoin', {'node': 'node2'})
    assert row['state'] == 'done', row
    assert _said(row, 'start')[1:] == [f'SAN unit on node2: {FIRST}{AGAIN}'], _said(row, 'start')
