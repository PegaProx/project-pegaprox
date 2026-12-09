"""A grow whose tunefs.ocfs2 was cut off half way (core/ocfs2_grow.py).

In the lab tunefs.ocfs2 was killed two seconds into a grow from 1224 GiB to 1424 GiB. Every
node then had 1260 GiB in df and in the superblock, consistent and equal; the job said "it
grew partly, to 1228.5 GiB" and ended with "(nothing changed)". Its number came from
debugfs.ocfs2 on the device right after the kill, where the last group tunefs added still
sat in the journal, one group (31.5 GiB) behind the kernel. The row kept 1224 GiB, so the
status said the LUN had 200 GiB more than its filesystem, where 164 GiB were left.

Now the size is the one df gives on every node. What grew is said, kept as the size of the
datastore in the row and in MIN_SIZE on the nodes, and the job no longer says that nothing
changed; nor does a grow whose tunefs.ocfs2 went through and a later step failed. Where df
does not answer alike on every node, it says so and keeps nothing; a tunefs that grew
nothing still says nothing grew.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_grow as G
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_state

GIB = 1024 ** 3


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_grow', True)
    monkeypatch.setitem(N.SIZES, N.DATA, 100 * GIB)
    st = G.state(e.c)
    st['lun'] = 200 * GIB
    for g in st['nodes'].values():
        g['map'] = 200 * GIB
        for p in g['paths']:
            p['bytes'] = 200 * GIB
    return e


def _row():
    return ocfs2_state.list_domains(CID)[0]['datastores'][0]


def _conf_min(env, node):
    text = env.c.nodes[node].files[F.datastore_conf_path('ocfsdata')]
    return int(next(ln.split('=', 1)[1] for ln in text.splitlines() if ln.startswith('MIN_SIZE=')))


def _killed(env, df_gib, read_gib):
    st = G.state(env.c)
    st['tunefs_rc'] = 137
    st['clusters_left'], st['clusters_read'] = int(df_gib * 1024), int(read_gib * 1024)
    return run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})


def test_the_size_df_shows_on_every_node_is_reported_and_kept(env):
    # the lab: one group of 31.5 GiB between what the device read gave and what every node had
    row = _killed(env, 163, 131.5)
    assert row['state'] == 'failed'
    assert row['error'].startswith('tunefs.ocfs2 ended with exit 137 on node1: it grew partly, to 163.0 GiB on '
                                   'every node.')
    assert '131.5' not in row['error'] and 'nothing changed' not in row['error']
    assert row['error'].endswith('(ocfsdata is 163.0 GiB now, kept as its size).')
    assert _row()['size_bytes'] == 163 * GIB
    assert {_conf_min(env, n) for n in ('node1', 'node2', 'node3')} == {163 * GIB}
    steps = [(s['step'], s['state'], s['message']) for s in row['steps']]
    assert ('database', 'ok', '163.0 GiB kept as the size of ocfsdata') in steps


def test_where_df_does_not_answer_alike_nothing_is_kept_and_the_job_says_so(env):
    G.state(env.c)['nodes']['node2']['df'] = 150 * GIB
    row = _killed(env, 163, 131.5)
    assert 'it grew partly, to 131.5 GiB or more (the device read; df did not answer alike on every node)' \
        in row['error']
    assert row['error'].endswith('(its size shows at the next look).')
    assert _row()['size_bytes'] == 100 * GIB


def test_one_cut_off_after_its_last_group_grew_whole(env):
    row = _killed(env, 200, 168.5)
    assert 'it grew to the size asked for on every node.' in row['error']
    assert _row()['size_bytes'] == 200 * GIB


def test_a_later_step_that_fails_does_not_say_that_nothing_changed(env, monkeypatch):
    from pegaprox.core import nodejobs, ocfs2_jobs
    real = ocfs2_jobs.Run.check

    def check(self, step):
        if step == 'files':
            raise nodejobs.StepFailed(step, 'the lease of this job was lost')
        return real(self, step)
    monkeypatch.setattr(ocfs2_jobs.Run, 'check', check)
    row = run_job(env, 'datastore-grow', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'nothing changed' not in row['error']
    assert row['error'].endswith('(ocfsdata grew to 200.0 GiB on disk).')


def test_a_tunefs_that_grew_nothing_still_says_so(env):
    row = _killed(env, 100, 100)
    assert 'nothing grew' in row['error'] and row['error'].endswith('(nothing changed).')
    assert _row()['size_bytes'] == 100 * GIB
