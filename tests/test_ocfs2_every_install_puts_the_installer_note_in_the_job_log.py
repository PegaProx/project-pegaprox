"""Every install puts what the installer said beside its answer into the job log (core/ocfs2_flows.py
_install): above all the note of what node bundles before 13 left in a /var/lib/pegaprox another
user than root can change (packaging/ocfs2/ocfs2-install), which an admin has to look at by hand.

Only the steps that read the answer with _require, and Update node scripts, logged it. A member
change, the settle of domain.conf, the release of a leaving node's files, the rewrite before a
mount and every rollback that installs said nothing, while docs/ocfs2.md promises the job log.

  * each of those paths logs the note once for each install, under its own step, with the
    nodes that said it
  * a step that reads the answer with _require logs it once, not twice
  * every call of _install in PegaProx hands it the job and the step

MK Dec 2026
"""
import ast
import pathlib
from types import SimpleNamespace

import pytest

from pegaprox.core import nodejobs, ocfs2_files as F, ocfs2_flows as FL, ocfs2_members as M, ocfs2_steps as T
from pegaprox.core import ocfs2_grow, ocfs2_offline, ocfs2_state

ROOT = pathlib.Path(__file__).resolve().parents[1]
NOTE = ('/var/lib/pegaprox can be changed by another user than root, who can rename the files in it: what an '
        'older PegaProx noted there stays where it is and is not read: ocfs2-ha-maint')
SID = 'ocfs2-data'
DOMAIN = {'name': 'pp0123456789', 'datastores': [{'storeid': SID}], 'targets': [], 'held': [], 'nodes': []}


class _Run:
    id = 'job1'
    cluster_id = 'c1'
    lost = False

    def __init__(self):
        self.lines = []
        self.finished = None

    def log(self, step, state, message=''):
        self.lines.append((step, state, message))

    def check(self, step):
        pass

    def finish(self, state, error=''):
        self.finished = (state, error)


class _Shell:
    def close(self):
        pass


@pytest.fixture
def nodes(monkeypatch):
    """Two nodes whose installer answers ok with the note, and whose steps answer ok as a domain
    node that runs the domain would; every installer run is counted."""
    ran = []

    def run_install(shell, text, keys=None, timeout=None):
        ran.append(shell)
        return {'ok': True, 'status': 'ok', 'changed': 0, 'error': None, 'entries': [], 'notes': [NOTE]}

    monkeypatch.setattr(F, 'run_install', run_install)
    monkeypatch.setattr(F, 'manifest', lambda **kw: ('', None))
    monkeypatch.setattr(T, 'run', lambda shell, call: {'step': call.step, 'ok': True, 'status': 'ok', 'error': None,
                                                       'log': [], 'actions': [], 'cluster_conf': 'gen',
                                                       'configfs': 'cfs'})
    return SimpleNamespace(shells={'node1': _Shell(), 'node2': _Shell()}, ran=ran)


def _member_change(run, n, monkeypatch):
    monkeypatch.setattr(M, '_member_state', lambda res, d_from, d_to: ('new', None))
    monkeypatch.setattr(M, '_files_for', lambda d_from, d_to: {})
    M._switch_member(run, FL._Trail(run), n.shells, 'node1', DOMAIN, DOMAIN, None, None, [])
    return 'member-node1', 'node1'


def _member_change_rollback(run, n, monkeypatch):
    monkeypatch.setattr(M, '_files_for', lambda d_from, d_to: {})
    monkeypatch.setattr(M, '_member_call', lambda d_from, d_to, gone: T.units(['daemon-reload']))
    M._undo_member(run, n.shells, 'node1', DOMAIN, DOMAIN, None, [])()
    return 'rollback', 'node1'


def _settle(run, n, monkeypatch):
    monkeypatch.setattr(ocfs2_state, 'get_domain', lambda name, cluster_id: DOMAIN)
    monkeypatch.setattr(M, '_files_for', lambda d_from, d_to: {F.DOMAIN_CONF: 'FORMAT=2\n'})
    assert M._settle(run, n.shells, ['node1', 'node2'], DOMAIN) == ''
    return 'settle', 'node1, node2'


def _leaving_node_release(run, n, monkeypatch):
    monkeypatch.setattr(F, 'bundle_files', lambda b: {})
    M._strip_node(run, n.shells, 'node2', DOMAIN, {})
    return 'teardown', 'node2'


def _release_rollback(run, n, monkeypatch):
    M._undo_release(run, n.shells, 'node2', ['/etc/pegaprox/ocfs2/domain.conf'])()
    return 'rollback', 'node2'


def _domain_rollback(run, n, monkeypatch):
    monkeypatch.setattr(F, 'bundle_files', lambda b: {})
    monkeypatch.setattr(F, 'domain_files', lambda *a, **kw: {})
    FL._domain_reinstall(run, n.shells, ['node1', 'node2'], DOMAIN, {})()
    return 'rollback', 'node1, node2'


def _datastore_files_rollback(run, n, monkeypatch):
    # one install for the nodes with the same files to take back
    made = {'conf': ['node1', 'node2'], 'fstab': ['node1', 'node2'], 'unit': [], 'mount': []}
    FL._undo_datastore_files(run, n.shells, made, SID, F.datastore_conf_path(SID))()
    return 'rollback', 'node1, node2'


def _mount_rewrite(run, n, monkeypatch):
    monkeypatch.setattr(nodejobs, 'open_shells', lambda mgr, todo, opener=None: (dict(n.shells), {}))
    monkeypatch.setattr(FL, '_leased', lambda run, shells: shells)
    monkeypatch.setattr(FL, '_expected', lambda d: ('gen', 'o2', 'cfs'))
    monkeypatch.setattr(FL, '_audit', lambda run, action, text: None)
    monkeypatch.setattr(F, 'domain_files', lambda *a, **kw: {F.CLUSTER_CONF: 'a', F.DOMAIN_CONF: 'b'})
    plan = SimpleNamespace(ctx={'mgr': None, 'domain': DOMAIN, 'datastore': {'storeid': SID},
                                'todo': ['node1', 'node2'], 'rewrite': ['node1'], 'rewrite_fmt': 2})
    FL.run_datastore_mount(run, plan)
    assert run.finished == ('done', ''), run.lines
    return 'conf', 'node1'


def _undo_install(run, n, monkeypatch):
    FL._undo_install(run, n.shells, ['node1', 'node2'], 'reclaim file', files={})()
    return 'rollback', 'node1, node2'


def _undo_removal(run, n, monkeypatch):
    FL._undo_removal(run, n.shells, ['node1'], ['/etc/pegaprox/ocfs2/reclaim'])()
    return 'rollback', 'node1'


def _offline_rollback(run, n, monkeypatch):
    ocfs2_offline._undo_offline(run, n.shells, ['node1', 'node2'], SID, {}, {'units': [], 'unmounted': []})()
    return 'rollback', 'node1, node2'


def _grow_files(run, n, monkeypatch):
    monkeypatch.setattr(F, 'datastore_files', lambda name, row: ({}, 'line'))
    assert ocfs2_grow._grow_files(run, n.shells, DOMAIN, {'storeid': SID}, {'size_bytes': 1 << 40}, False) == []
    return 'files', 'node1, node2'


def _targets_step(run, n, monkeypatch):
    # a step that reads the answer with _require as well
    monkeypatch.setattr(FL, '_domain_conf_files', lambda d, targets: {})
    FL._targets_step(run, FL._Trail(run), n.shells, ['node1', 'node2'], DOMAIN, ['10.0.0.9:3260'])
    return 'targets', 'node1, node2'


PATHS = {
    'member-change': _member_change,
    'member-change-rollback': _member_change_rollback,
    'settle': _settle,
    'leaving-node-release': _leaving_node_release,
    'leaving-node-release-rollback': _release_rollback,
    'domain-delete-rollback': _domain_rollback,
    'datastore-files-rollback': _datastore_files_rollback,
    'mount-rewrite': _mount_rewrite,
    'undo-install': _undo_install,
    'undo-removal': _undo_removal,
    'offline-rollback': _offline_rollback,
    'grow-files': _grow_files,
    'step-with-require': _targets_step,
}


@pytest.mark.parametrize('path', sorted(PATHS))
def test_each_path_that_installs_logs_the_note_once_under_its_step(nodes, monkeypatch, path):
    run = _Run()
    step, said_by = PATHS[path](run, nodes, monkeypatch)
    assert nodes.ran, 'the path never installed'
    assert [ln for ln in run.lines if NOTE in ln[2]] == [(step, 'ok', f'{said_by}: {NOTE}')], run.lines


def _install_calls():
    for p in sorted((ROOT / 'pegaprox').rglob('*.py')):
        for node in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
            if isinstance(node, ast.Call) and getattr(node.func, 'id', getattr(node.func, 'attr', None)) == '_install':
                yield f'{p.relative_to(ROOT)}:{node.lineno}', node


def test_every_install_gets_the_job_and_the_step():
    calls = list(_install_calls())
    assert len(calls) > 20
    off = [where for where, node in calls
           if len(node.args) < 4 or ast.unparse(node.args[0]) != 'run' or isinstance(node.args[1], ast.Starred)]
    assert off == []
