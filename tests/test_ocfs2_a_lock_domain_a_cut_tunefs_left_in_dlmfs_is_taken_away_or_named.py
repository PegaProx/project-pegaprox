"""The lock domain a cut-off tunefs.ocfs2 leaves in dlmfs (core/ocfs2_steps.py, ocfs2_grow.py,
ocfs2_probe.py, ocfs2_watch.py).

In the lab tunefs.ocfs2 was killed during an online grow. On its node dlmfs kept the lock
domain of the volume, /dlm/<UUID> with the online resize lock, the superblock lock and the
hidden lock of the tool's own context, so that node stayed in the DLM domain after the
unmount. The next filesystem check failed at its free check with "this node is still in the
DLM domain" and no hint; neither the grow job nor the status had named it. The next grow
that ran to its end took it away, as tunefs.ocfs2 does at its end.

Now the grow step takes it away itself after a tunefs.ocfs2 that ended with an error, the
way ocfs2-tools do at their end and o2cb does when it goes offline - only while no OCFS2
tool runs there, and the kernel keeps a lock a process still holds - and the job says what
became of it. The free check and the slot change name the lock domain and the way out, and
the status names one that no tool holds (dlmfs_domain_left).

MK Dec 2026
"""
import os

import pytest

import _ocfs2_node as N
import _ocfs2_fake_grow as G
from _ocfs2_fake_watch import look, of, watch
from _ocfs2_flows import WITH_DATASTORE, Cluster, db_domain, make_env, run_job
from _ocfs2_node import DATA, DATA_UUID, NodeRoot
from _ocfs2_scripts import STOREID, ScriptNode
from pegaprox.core import ocfs2_probe as P, ocfs2_state, ocfs2_steps as T
from test_ocfs2_grow_step_finds_its_map_by_wwid_under_friendly_names import GrowNode, _tunefs_ready

GIB = 1024 ** 3
# what the lab node kept: the online resize lock, the superblock lock and the lock of the
# tool's own context
LEFT = ('tunefs-online-resize-lock', 'S000000000000000000000200000000', '.25a50d1ba69e70e2')


def _left_behind(node):
    for name in LEFT:
        node.f(f'dlm/{DATA_UUID}/{name}', '')


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


@pytest.fixture
def grow_node(tmp_path):
    return GrowNode(os.path.realpath(tmp_path))


# --- the grow step ------------------------------------------------------------------------------

def test_a_killed_tunefs_has_its_lock_domain_taken_away(grow_node):
    _tunefs_ready(grow_node)
    _left_behind(grow_node)
    grow_node.set('tunefs-rc', '137')
    res = _run(grow_node, T.grow_tunefs(DATA, STOREID, DATA_UUID, 150 * GIB // 4096, 300))
    assert not res['ok'] and res['tunefs']['rc'] == 137 and res['dlmfs'] == 'removed', res
    assert not os.path.exists(grow_node.path(f'dlm/{DATA_UUID}'))


def test_while_an_ocfs2_tool_runs_it_stays_and_the_step_says_why(grow_node):
    _tunefs_ready(grow_node)
    _left_behind(grow_node)
    # another tool starts while tunefs.ocfs2 ends
    grow_node.rec('tunefs.ocfs2', f'touch "{grow_node.state}/tunefs-running"; exit 137\n')
    res = _run(grow_node, T.grow_tunefs(DATA, STOREID, DATA_UUID, 150 * GIB // 4096, 300))
    assert res['dlmfs'] == 'kept', res
    assert sorted(os.listdir(grow_node.path(f'dlm/{DATA_UUID}'))) == sorted(LEFT)
    assert any(f'rm -r /dlm/{DATA_UUID}' in ln and '(3 lock file(s))' in ln for ln in res['log']), res['log']


def test_a_tunefs_that_ends_well_or_left_nothing_touches_nothing(grow_node):
    _tunefs_ready(grow_node)
    _left_behind(grow_node)
    grow_node.set('clusters', str(150 * 1024))
    res = _run(grow_node, T.grow_tunefs(DATA, STOREID, DATA_UUID, 150 * GIB // 4096, 300))
    assert res['ok'] and res['dlmfs'] is None
    # a domain a tool holds while it ends well is its own to take away
    assert sorted(os.listdir(grow_node.path(f'dlm/{DATA_UUID}'))) == sorted(LEFT)
    grow_node.set('tunefs-rc', '1')
    for name in LEFT:
        os.unlink(grow_node.path(f'dlm/{DATA_UUID}/{name}'))
    os.rmdir(grow_node.path(f'dlm/{DATA_UUID}'))
    res = _run(grow_node, T.grow_tunefs(DATA, STOREID, DATA_UUID, 150 * GIB // 4096, 300))
    assert res['dlmfs'] == 'none'


def test_an_answer_of_another_grow_action_that_tells_of_it_is_odd():
    head = '~~pp-ocfs2-step grow 1'
    facts = ['clock 1764547200', f'map {DATA} dm-7 {100 * GIB}', f'path sdc active ready {100 * GIB}',
             f'path sdh active ready {100 * GIB}', 'mount rw 252:7', f'fs {DATA_UUID}', 'recovery none',
             f'df {100 * GIB} 1000', 'tunefsproc none', 'kmsg 0', 'kernel 7.0.14-26-pve']
    out = '\n'.join([head, 'dlmfs removed'] + facts + ['~~end pp-ocfs2-step grow ok']) + '\n'
    res = T.parse(T.grow_measure(DATA, STOREID, DATA_UUID), 0, out, '')
    assert not res['ok']


# --- the free check and the slot change ---------------------------------------------------------

@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse'), ('/dlm', 'ocfs2_dlmfs')])
    path = n.path('proc/self/mountinfo')
    with open(path) as fh:
        kept = [ln for ln in fh.read().splitlines(True) if '/mnt/pve/ocfsdata' not in ln]
    with open(path, 'w') as fh:
        fh.write(''.join(kept))
    n.f('../state/fnodes', 'Not mounted')
    n.f(f'sys/kernel/debug/o2dlm/{DATA_UUID}/dlm_state', 'Domain: x\n')
    return n


def test_the_free_check_names_the_lock_domain_and_the_way_out(node):
    _left_behind(node)
    res = _run(node, T.fsck('free', STOREID, wwid=DATA, uuid=DATA_UUID, slotmap=True))
    assert not res['ok']
    assert res['error'] == (f'this node is still in the DLM domain of {STOREID}: dlmfs still holds its lock domain '
                            f'/dlm/{DATA_UUID} (3 lock file(s)), which a tunefs.ocfs2 or another OCFS2 tool left that '
                            f'did not end. With no OCFS2 tool running here, rm -r /dlm/{DATA_UUID} takes it away, as '
                            f'o2cb does when it goes offline; or reboot the node')
    # the free check only reads: it stays
    assert sorted(os.listdir(node.path(f'dlm/{DATA_UUID}'))) == sorted(LEFT)


def test_a_dlm_domain_without_a_dlmfs_one_says_what_it_said(node):
    res = _run(node, T.fsck('free', STOREID, wwid=DATA, uuid=DATA_UUID, slotmap=True))
    assert not res['ok'] and res['error'] == f'this node is still in the DLM domain of {STOREID}'


def test_the_slot_change_names_it_too(node):
    _left_behind(node)
    res = _run(node, T.slots_set(STOREID, DATA, DATA_UUID, N.CLUSTER, 8))
    assert not res['ok'] and res['status'] == 'refused'
    assert f'rm -r /dlm/{DATA_UUID}' in res['error']


# --- the grow job -------------------------------------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_grow', True)
    monkeypatch.setitem(N.SIZES, N.DATA, 100 * GIB)
    st = G.state(e.c)
    st['lun'] = 150 * GIB
    for g in st['nodes'].values():
        g['map'] = 150 * GIB
        for p in g['paths']:
            p['bytes'] = 150 * GIB
    return e


@pytest.mark.parametrize('did,said', [
    ('removed', 'The lock domain it left in dlmfs on node1 was taken away.'),
    ('kept', 'It left its lock domain in dlmfs on node1, which keeps node1 in the DLM domain of ocfsdata after an '
             'unmount, so a filesystem check or a slot change stops at it: the status names it with the way out.'),
])
def test_the_job_says_what_became_of_it(env, did, said):
    st = G.state(env.c)
    st['tunefs_rc'], st['clusters_left'], st['dlmfs'] = 137, 120 * 1024, did
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and said in row['error'], row['error']


# --- the status ---------------------------------------------------------------------------------

def _with_dlmfs(lines, node=2):
    probes = N.domain(full=False)
    lk = probes[f'node{node}']['locks']
    got = P.parse_locks({'state': 'ok', 'rc': 0, 'lines': ['debugfs 1', 'fs_stats 1', 'now 1', 'ocfs2 0'] + lines})
    lk.update(dlmfs=got['dlmfs'], ocfs2_tool=got['ocfs2_tool'])
    return probes


def test_a_lock_domain_no_tool_holds_is_named_with_the_way_out():
    its, _u, _v, _c = watch(look(_with_dlmfs([f'dlmfs {DATA_UUID} 3', 'ocfs2tool 0'])))
    (it,) = of(its, 'dlmfs_domain_left')
    assert (it['severity'], it['node'], it['storage'], it['files']) == ('warning', 'node2', 'ocfsdata', 3)
    for words in (f'(/dlm/{DATA_UUID}, 3 lock file(s))', 'node2 stays in the DLM domain of ocfsdata after an unmount',
                  f'rm -r /dlm/{DATA_UUID} on node2', 'or reboot node2', 'Runbooks: A lock domain left in dlmfs'):
        assert words in it['message'], words


@pytest.mark.parametrize('lines', [
    [f'dlmfs {DATA_UUID} 3', 'ocfs2tool 1'],          # a tool runs: it is its own
    ['dlmfs ' + 'E' * 32 + ' 2', 'ocfs2tool 0'],     # no datastore of this domain
    [f'dlmfs {DATA_UUID} 3'],                         # whether a tool runs is not known
    ['ocfs2tool 0'],
])
def test_a_domain_a_tool_may_hold_or_of_another_volume_says_nothing(lines):
    assert of(watch(look(_with_dlmfs(lines)))[0], 'dlmfs_domain_left') == []


def test_the_probe_lists_the_lock_domains_in_dlmfs_and_whether_a_tool_runs(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    for name in LEFT:
        node.f(f'dlm/{DATA_UUID}/{name}', '')
    node.f('dlm/not-a-domain/x', '')
    N.stub(node.bin, 'pgrep', 'exit 1\n')
    out = node.run(node.rooted(P.HEALTH_SCRIPT), timeout=120)
    lk = P.parse_probe(out.stdout)['locks']
    assert lk['state'] == 'ok' and lk['dlmfs'] == {DATA_UUID: 3} and lk['ocfs2_tool'] is False
    N.stub(node.bin, 'pgrep', 'exit 0\n')
    lk = P.parse_probe(node.run(node.rooted(P.HEALTH_SCRIPT), timeout=120).stdout)['locks']
    assert lk['ocfs2_tool'] is True
