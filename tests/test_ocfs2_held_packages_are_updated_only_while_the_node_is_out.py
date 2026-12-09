"""The held OCFS2 packages of a node, updated during a rolling update that asks for it
(core/ocfs2_maint.py, op maint-packages).

Only while the node is out of its domain (the marker, nothing of the domain mounted): the hold
released, the newer version installed, the hold back on, then /etc/default/o2cb, the o2cb
drop-in and the mask of ocfs2.service as PegaProx wrote them. A node that runs the newest
version is left alone; an update that would change other packages is refused; a failing
install holds the packages again.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_flows import WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_maint as M

SID = 'ocfsdata'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    e.pve.data['/cluster/resources?type=vm'] = []
    e.mgr.nodes_in_maintenance = {}
    n = e.c.nodes['node2']
    n.maint_marker = 1764590000
    n.mounts.pop(SID)
    e.c.simulate['node2'] = ['upgrade ocfs2-tools 1.8.8-3 1.8.8-4']
    return e


def _apt(env):
    return [c[1] for c in env.c.calls if c[0] == 'node2' and c[1].startswith('apt:')]


def test_a_node_still_in_its_domain_gets_no_package_update(env):
    n = env.c.nodes['node2']
    n.maint_marker = None
    n.mounts[SID] = N.DATA
    p = plan(env, 'maint-packages', {'node': 'node2'})
    assert 'node_not_left' in {i['code'] for i in p.refusals}
    assert _apt(env) == []


def test_the_newest_version_is_left_alone(env):
    env.c.simulate['node2'] = []
    p = plan(env, 'maint-packages', {'node': 'node2'})
    assert p.ok and p.steps == [] and 'packages_current' in {i['code'] for i in p.items}


def test_an_update_that_would_change_other_packages_is_refused(env):
    env.c.simulate['node2'] = ['upgrade ocfs2-tools 1.8.8-3 1.8.8-4', 'upgrade libc6 2.41-1 2.41-2']
    assert 'packages_pull_others' in {i['code'] for i in plan(env, 'maint-packages', {'node': 'node2'}).refusals}


def test_the_update_releases_installs_and_holds_again_then_checks_the_o2cb_files(env):
    row = run_job(env, 'maint-packages', {'node': 'node2'})
    assert row['state'] == 'done', row
    assert _apt(env) == ['apt:simulate', 'apt:unhold', 'apt:install', 'apt:hold']
    assert 'ocfs2-tools' in env.c.nodes['node2'].held


def test_a_failing_install_holds_the_packages_again(env):
    env.c.fail[('node2', 'apt:install')] = 'dpkg was interrupted'
    row = run_job(env, 'maint-packages', {'node': 'node2'})
    assert row['state'] == 'failed'
    assert _apt(env)[-1] == 'apt:hold' and 'ocfs2-tools' in env.c.nodes['node2'].held


def test_o2cb_defaults_the_update_rewrote_are_named(env):
    files = env.c.nodes['node2'].files
    files[F.O2CB_DEFAULTS] = files[F.O2CB_DEFAULTS] + '# from the package\n'
    row = run_job(env, 'maint-packages', {'node': 'node2'})
    assert row['state'] == 'failed' and '/etc/default/o2cb' in row['error']


def test_the_rolling_side_gets_none_for_a_node_in_no_domain(env):
    assert M.update_packages(env.mgr, 'node9') is None
