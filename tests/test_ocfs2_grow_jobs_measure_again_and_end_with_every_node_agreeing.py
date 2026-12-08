"""The rescan and grow jobs of a datastore (core/ocfs2_grow.py) on the made-up cluster.

Rescan: every path of every node reads its size again, at once; the maps follow one node
after the other in o2cb number order, never two at a time, and a node whose paths disagree
or are not all ready is skipped and named. Nothing goes into the database.

Grow: everything the plan rested on is measured again under the claim; any change - a path
lost, the size moved, the mount read-only, a recovery - stops the job before tunefs.ocfs2,
and so does the switch turned off. tunefs gets the floored block count on the node with the
lowest o2cb number. Then df and the superblock of every node and their kernel lines; one
node that still shows the old size fails the job by name, but the row takes the new size
(it is the truth on disk) and MIN_SIZE goes out. A failing tunefs says whether anything grew.

The superblock is a read of the device, which can lag the kernel for a while after tunefs:
in the lab the step's read right after a grow that went through gave 1323 GiB where every
node had 1424, and the job named both. The job names the size verify measured, never that
read, and verify reads the superblock again with df until its wait is over.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_grow as G
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state

GIB = 1024 ** 3
MIB = 1024 ** 2


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_grow', True)
    monkeypatch.setitem(N.SIZES, N.DATA, 100 * GIB)
    G.state(e.c)
    return e


def _lun(env, size):
    G.state(env.c)['lun'] = size


def _grown(env, size):
    _lun(env, size)
    for g in G.state(env.c)['nodes'].values():
        g['map'] = size
        for p in g['paths']:
            p['bytes'] = size


def _row():
    return ocfs2_state.list_domains(CID)[0]['datastores'][0]


def _conf_min(env, node):
    text = env.c.nodes[node].files[F.datastore_conf_path('ocfsdata')]
    return int(next(ln.split('=', 1)[1] for ln in text.splitlines() if ln.startswith('MIN_SIZE=')))


# --- rescan ------------------------------------------------------------------------------

def test_rescan_reads_every_path_and_resizes_one_node_after_the_other(env):
    _lun(env, 150 * GIB)
    row = run_job(env, 'datastore-rescan', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    st = G.state(env.c)
    assert st['order'] == ['node1', 'node2', 'node3']
    assert all(g['map'] == 150 * GIB for g in st['nodes'].values())
    # every rescan before the first resize: they go out at once, the resizes one by one
    kinds = [c[1] for c in env.c.calls if c[1].startswith('grow:') and c[1] != 'grow:measure']
    assert kinds[:3] == ['grow:rescan'] * 3 and kinds[3:] == ['grow:resize'] * 3
    assert _row()['size_bytes'] == 100 * GIB
    # never an iSCSI session rescan: the step touches only the sysfs of its map's paths
    assert not [c for c in env.c.calls if c[1].startswith('apt') or c[1] == 'region']


def test_a_node_with_a_failed_path_is_skipped_and_named(env):
    _lun(env, 150 * GIB)
    # a path that fails after the plan; with it failed already the plan refuses
    row = run_job(env, 'datastore-rescan', {'storeid': 'ocfsdata'}, before=lambda p: G.state(env.c)['nodes']['node2'][
        'paths'][1].update(state='failed', checker='faulty'))
    assert row['state'] == 'partial' and 'node2' in row['error']
    assert G.state(env.c)['order'] == ['node1', 'node3']


def test_rescan_is_refused_before_the_first_write_once_the_switch_is_off(env):
    _lun(env, 150 * GIB)
    row = run_job(env, 'datastore-rescan', {'storeid': 'ocfsdata'},
                  before=lambda p: ocfs2_state.save_switch('ocfs2_online_grow', False))
    assert row['state'] == 'failed'
    assert not [c for c in env.c.calls if c[1] in ('grow:rescan', 'grow:resize')]


# --- grow --------------------------------------------------------------------------------

def test_grow_runs_tunefs_with_the_floored_block_count_and_keeps_the_new_size(env):
    _grown(env, 150 * GIB + 5 * MIB + 3)
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    tune = [c for c in env.c.calls if c[1] == 'grow:tunefs']
    assert len(tune) == 1 and tune[0][0] == 'node1'
    assert int(tune[0][2]['BLOCKS']) == (150 * GIB + 5 * MIB) // 4096
    assert _row()['size_bytes'] == 150 * GIB + 5 * MIB
    assert all(_conf_min(env, n) == 150 * GIB + 5 * MIB for n in ('node1', 'node2', 'node3'))
    steps = [s['step'] for s in J.job(CID, row['id'])['steps']]
    assert steps.index('recheck') < steps.index('tunefs') < steps.index('verify') < steps.index('files')


@pytest.mark.parametrize('change', [
    lambda env: G.state(env.c)['nodes']['node3']['paths'][0].update(state='failed', checker='faulty'),
    lambda env: G.state(env.c)['nodes']['node2'].update(map=160 * GIB),
    lambda env: G.state(env.c)['nodes']['node2'].update(ro=True),
    lambda env: G.state(env.c)['nodes']['node1'].update(recovery=[2]),
])
def test_what_changed_after_the_plan_stops_the_job_before_tunefs(env, change):
    _grown(env, 150 * GIB)
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'}, before=lambda p: change(env))
    assert row['state'] == 'failed' and 'nothing was changed' in row['error']
    assert not [c for c in env.c.calls if c[1] == 'grow:tunefs']
    assert _row()['size_bytes'] == 100 * GIB


def test_the_switch_is_read_again_right_before_tunefs(env, monkeypatch):
    _grown(env, 150 * GIB)
    real_on = FL._on

    def on(shells, nodes, call):
        got = real_on(shells, nodes, call)
        if call.step == 'verify':
            # the heartbeat look of the recheck: the switch goes off right after it
            ocfs2_state.save_switch('ocfs2_online_grow', False)
        return got
    monkeypatch.setattr(FL, '_on', on)
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'ocfs2_online_grow' in row['error']
    assert not [c for c in env.c.calls if c[1] == 'grow:tunefs']


def test_one_node_that_still_shows_the_old_size_fails_by_name_but_the_row_moves(env):
    _grown(env, 150 * GIB)
    G.state(env.c)['nodes']['node3']['df'] = 100 * GIB
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'node3' in row['error'] and 'grew to 150.0 GiB' in row['error']
    assert _row()['size_bytes'] == 150 * GIB
    assert _conf_min(env, 'node1') == 150 * GIB


def _steps(row):
    return [(s['step'], s['state'], s['message']) for s in row['steps']]


def test_a_grow_that_went_through_names_what_every_node_shows_not_the_device_read(env):
    _grown(env, 150 * GIB)
    # what debugfs.ocfs2 read of the device right after tunefs: one group behind
    G.state(env.c)['clusters_read'] = 140 * 1024
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    steps = _steps(row)
    assert ('tunefs', 'ok', 'tunefs.ocfs2 ended with exit 0 on node1') in steps, steps
    assert ('verify', 'ok', 'Every node shows 150.0 GiB') in steps
    said = ' '.join(m for _s, _st, m in steps)
    assert str(140 * 1024) not in said and '140.0 GiB' not in said and 'clusters' not in said, said


@pytest.mark.parametrize('reads, state', [(2, 'done'), (99, 'failed')])
def test_a_superblock_that_lags_is_read_again_with_df(env, monkeypatch, reads, state):
    _grown(env, 150 * GIB)
    real_on = FL._on
    lag = {'node2': reads}

    def on(shells, nodes, call):
        got = real_on(shells, nodes, call)
        # only the reads after tunefs: the plan and the recheck read it too
        if call.step == 'superblock' and any(c[1] == 'grow:tunefs' for c in env.c.calls):
            for n in nodes:
                if lag.get(n):
                    lag[n] -= 1
                    got[n] = dict(got[n], fs_size_bytes=140 * GIB)
        return got
    monkeypatch.setattr(FL, '_on', on)
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == state, row
    if state == 'done':
        assert lag == {'node2': 0} and ('verify', 'ok', 'Every node shows 150.0 GiB') in _steps(row)
    else:
        assert 'node2 still shows otherwise (its superblock reads 140.0 GiB)' in row['error'], row['error']
    assert _row()['size_bytes'] == 150 * GIB


def test_a_kernel_line_about_the_device_since_the_measure_fails_the_node(env):
    _grown(env, 150 * GIB)
    g = G.state(env.c)['nodes']['node2']
    g['kmsg'] = [(g['clock'] + 1, 'dm-25: attempt to access beyond end of device')]
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'node2' in row['error']
    since = [c[2].get('SINCE') for c in env.c.calls if c[0] == 'node2' and c[1] == 'grow:measure' and c[2].get('SINCE')]
    assert since and all(s == str(g['clock']) for s in since)


def test_an_old_kernel_line_before_the_measure_counts_for_nothing(env):
    _grown(env, 150 * GIB)
    g = G.state(env.c)['nodes']['node2']
    g['kmsg'] = [(g['clock'] - 600, 'dm-25: attempt to access beyond end of device')]
    assert run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})['state'] == 'done'


def test_refused_reads_of_a_deleted_inode_since_the_measure_are_a_note(env):
    _grown(env, 150 * GIB)
    g = G.state(env.c)['nodes']['node2']
    g['orphans'] = [g['clock'] + 1]
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    assert any(s['step'] == 'verify' and s['state'] == 'ok' and 'deleted inode' in s['message'] and 'node2 1'
               in s['message'] for s in row['steps'])


def test_a_conf_that_cannot_be_written_leaves_the_job_partial(env):
    _grown(env, 150 * GIB)
    env.c.fail[('node2', 'install')] = 'disk full'
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'partial' and 'node2' in row['error']
    assert _row()['size_bytes'] == 150 * GIB


@pytest.mark.parametrize('left,said,kept', [(None, 'nothing grew', 100 * GIB),
                                             (120 * 1024, 'grew partly, to 120.0 GiB', 120 * GIB)])
def test_a_failing_tunefs_says_whether_anything_grew(env, left, said, kept):
    _grown(env, 150 * GIB)
    st = G.state(env.c)
    st['tunefs_rc'], st['clusters_left'] = 1, left
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and said in row['error']
    # what grew is the size of the datastore now
    assert _row()['size_bytes'] == kept


def test_the_files_only_path_writes_no_tunefs(env):
    ocfs2_state.update_datastore(CID, 'ocfsdata', size_bytes=90 * GIB)
    _grown(env, 100 * GIB)
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done'
    assert not [c for c in env.c.calls if c[1] == 'grow:tunefs']
    assert _row()['size_bytes'] == 100 * GIB and _conf_min(env, 'node2') == 100 * GIB
