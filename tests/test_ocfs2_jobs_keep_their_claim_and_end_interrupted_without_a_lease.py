"""The OCFS2 job layer (core/ocfs2_jobs.py) and the rows under it (core/ocfs2_state.py).

A job holds its claim in the database for as long as its row says running: a second job on
the same claim is refused, here and on any instance that shares the table. Its lease is
pushed out while it runs; once it ran out (the process is gone, another instance took
over) the sweep marks the job interrupted, which lets go of the claim, and nothing resumes
it. The status loop sweeps on its first pass, right after a start. A job checks before a
write that its lease is still its own, that this instance acts, and that ocfs2_enabled is
on. A job that breaks off or returns without an end is failed, never done.

MK Nov 2026
"""
import threading
import time

import pytest

from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, nodejobs, ocfs2_jobs as J, ocfs2_state as S

CID = 'cluster_1'


@pytest.fixture
def on(db, monkeypatch):
    """The switch on; every job a test starts is ended afterwards, so no lease keeper
    outlives its test and renews against the next one's database."""
    S.save_switch('ocfs2_enabled', True)
    started = []
    start = J.Run.start

    def tracked(self):
        job = start(self)
        started.append(self)
        return job
    monkeypatch.setattr(J.Run, 'start', tracked)
    yield db
    for run in started:
        run.finish('failed')
    for run in started:
        run._keeper.join(5)
        assert not run._keeper.is_alive(), run.id


def test_a_second_job_on_a_held_claim_is_refused(on):
    first = J.Run(CID, 'datastore-create', domain='ppaaaaaaaaaa', user='root')
    first.start()
    second = J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa', user='root')
    with pytest.raises(J.Refused) as e:
        second.start()
    assert e.value.status == 409 and e.value.code == 'claim_held' and first.id in e.value.message
    # another domain, or the cluster before it has one, is a claim of its own
    J.Run(CID, 'scripts-update', domain='ppbbbbbbbbbb').start()
    J.Run(CID, 'domain-create').start()
    first.finish('done')
    J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa').start()


def test_the_lease_is_pushed_out_while_the_job_runs(on, monkeypatch):
    monkeypatch.setattr(J, 'RENEW_EVERY', 0.05)
    run = J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa')
    run.start()
    first = run.row()['lease_until']
    # shorter than the lease it got, still running: the keeper pushes it out again
    S.get_db().conn.execute('UPDATE ocfs2_jobs SET lease_until = ? WHERE id = ?', (int(time.time()) + 20, run.id))
    S.get_db().conn.commit()
    end = time.time() + 5
    while time.time() < end and run.row()['lease_until'] < first:
        time.sleep(0.02)
    assert run.row()['lease_until'] >= first and not run.lost
    # another holder pushes nothing out
    assert S.renew_lease(run.id, 'elsewhere:1', 600) is False
    run.finish('done')


def test_a_job_whose_row_was_taken_from_it_stops_before_its_next_write(on, monkeypatch):
    monkeypatch.setattr(J, 'RENEW_EVERY', 0.05)
    run = J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa')
    run.start()
    S.interrupt_expired(now=time.time() + 10 ** 6)
    end = time.time() + 5
    while time.time() < end and not run.lost:
        time.sleep(0.02)
    assert run.lost
    with pytest.raises(nodejobs.StepFailed) as e:
        run.check('files')
    assert e.value.message == J.LEASE_LOST


def test_a_lapsed_lease_reads_interrupted_and_frees_the_claim(on):
    jid = S.start_job(CID, 'datastore-create', 'domain:ppaaaaaaaaaa', 'gone:4711', 10, domain='ppaaaaaaaaaa')
    assert J.sweep(now=time.time()) == []
    assert J.sweep(now=time.time() + 11) == [jid]
    row = S.get_job(jid)
    assert row['state'] == 'interrupted' and row['holder'] == '' and row['lease_until'] == 0
    assert row['steps'][-1]['step'] == 'interrupted' and 'Nothing resumes it' in row['error']
    assert row['finished_at']
    J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa').start()
    # an end is written once
    assert S.finish_job(jid, 'failed') is False and S.get_job(jid)['state'] == 'interrupted'


def test_a_sweep_has_the_domain_of_each_job_it_ended_looked_at_soon(on, monkeypatch):
    # the last look still says the change of such a job is under way
    monkeypatch.setattr(H, '_due', {})
    mine = S.start_job(CID, 'node-add', 'domain:ppaaaaaaaaaa', 'gone:4711', 10, domain='ppaaaaaaaaaa')
    bare = S.start_job(CID, 'domain-create', f'cluster:{CID}', 'gone:4712', 10)
    assert J.sweep(now=time.time()) == [] and H._due == {}
    assert sorted(J.sweep(now=time.time() + 11)) == sorted([mine, bare])
    assert list(H._due) == [(CID, 'ppaaaaaaaaaa')]


def test_the_start_that_sweeps_a_lapsed_claim_asks_for_that_look(on, monkeypatch):
    monkeypatch.setattr(H, '_due', {})
    gone = S.start_job(CID, 'node-add', 'domain:ppaaaaaaaaaa', 'gone:4711', 10, domain='ppaaaaaaaaaa')
    S.get_db().conn.execute('UPDATE ocfs2_jobs SET lease_until = ? WHERE id = ?', (int(time.time()) - 1, gone))
    S.get_db().conn.commit()
    J.Run(CID, 'scripts-update', domain='ppbbbbbbbbbb').start()
    assert S.get_job(gone)['state'] == 'interrupted' and list(H._due) == [(CID, 'ppaaaaaaaaaa')]


def test_a_sweep_that_cannot_reach_the_database_says_so_and_raises_nothing(on, monkeypatch):
    def broken(now=None):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(S, 'interrupt_expired', broken)
    assert J.sweep() == []


def test_the_status_loop_sweeps_on_its_first_pass(on, monkeypatch):
    swept = []
    monkeypatch.setattr(J, 'sweep', lambda now=None: swept.append(1) or [])
    monkeypatch.setattr(ha, 'is_active', lambda: True)

    def once():
        H._stop.set()
        return True
    monkeypatch.setattr(H, 'run_cycle', once)
    monkeypatch.setattr(H, '_prune', lambda: None)
    H._stop.clear()
    try:
        H._loop()
    finally:
        H._stop.clear()
    assert swept == [1]


def test_a_write_waits_for_the_switch_and_the_role(on, monkeypatch):
    run = J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa')
    run.start()
    run.check('files')
    S.save_switch('ocfs2_enabled', False)
    with pytest.raises(nodejobs.StepFailed) as e:
        run.check('files')
    assert 'switched off' in e.value.message
    S.save_switch('ocfs2_enabled', True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    with pytest.raises(nodejobs.StepFailed) as e:
        run.check('files')
    assert 'standby' in e.value.message
    r = J.write_refusal()
    assert r.status == 503
    S.save_switch('ocfs2_enabled', False)
    assert J.write_refusal().status == 403 and J.write_refusal().code == 'switched_off'


@pytest.mark.parametrize('body,state', [
    (lambda run: 1 / 0, 'failed'),
    (lambda run: None, 'failed'),
    (lambda run: run.finish('done'), 'done'),
])
def test_a_job_that_breaks_off_or_says_nothing_is_failed(on, body, state):
    run = J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa', user='root')
    run.start()
    done = threading.Event()

    def fn(r):
        try:
            body(r)
        finally:
            done.set()
    J.launch(run, fn)
    assert done.wait(10)
    end = time.time() + 5
    while time.time() < end and run.row()['state'] == 'running':
        time.sleep(0.02)
    assert run.row()['state'] == state
    # the claim goes with the end
    J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa').start()


def test_the_view_of_a_job_has_the_documented_keys(on):
    run = J.Run(CID, 'scripts-update', domain='ppaaaaaaaaaa', user='root')
    run.start()
    run.log('files', 'ok', 'written')
    v = J.job(CID, run.id)
    assert set(v) == {'id', 'kind', 'state', 'error', 'created_at', 'finished_at', 'started_by', 'steps'}
    assert v['steps'][0]['step'] == 'files' and set(v['steps'][0]) == {'at', 'step', 'state', 'message'}
    assert J.job('cluster_2', run.id) is None
    assert J.running(CID, 'ppaaaaaaaaaa') == run.id and J.running(CID) is None


# --- the rows -------------------------------------------------------------------------------

def _domain(name='ppaaaaaaaaaa', **kw):
    S.insert_domain(CID, name, threshold=31, luns=[{'wwid': '36001405' + '0' * 24 + 'e1', 'uuid': 'A' * 32,
                                                     'role': 'heartbeat', 'array_key': 'a', 'array_source': 'admin'}],
                    nodes=[{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'},
                           {'node': 'node2', 'number': 2, 'ip': '192.0.2.12'}], **kw)


def test_a_domain_comes_with_its_nodes_or_not_at_all(db):
    with pytest.raises(S.Ocfs2StateError):
        S.insert_domain(CID, 'ppaaaaaaaaaa', threshold=31,
                        luns=[{'wwid': '3600140500', 'uuid': 'A' * 32, 'role': 'heartbeat'}],
                        nodes=[{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'},
                               {'node': 'node2', 'number': 1, 'ip': '192.0.2.12'}])
    assert S.list_domains(CID) == []
    _domain(targets=['iqn.2005-10.org.example:san@192.0.2.50:3260'], held=['ocfs2-tools'], ha_maintenance=False)
    d = S.list_domains(CID)[0]
    assert [n['node'] for n in d['nodes']] == ['node1', 'node2'] and d['ha_maintenance'] is False
    assert d['targets'] == ['iqn.2005-10.org.example:san@192.0.2.50:3260'] and d['held'] == ['ocfs2-tools']


@pytest.mark.parametrize('field,value', [('targets', ['iqn.2005-10.org.example:san@192.0.2.50']),
                                         ('targets', ['nope@192.0.2.50:3260']), ('held', ['Bad Name']),
                                         ('ha_maintenance', 1), ('targets', ['x'] * 17), ('ha_expected', 0),
                                         ('pause_on_error', 'on')])
def test_what_domain_conf_carries_is_checked_like_the_rest(db, field, value):
    _domain()
    with pytest.raises(S.Ocfs2StateError):
        S.update_domain('ppaaaaaaaaaa', CID, **{field: value})


def test_a_domain_changes_only_what_a_job_or_an_option_may_and_goes_only_without_datastores(db):
    _domain()
    assert S.update_domain('ppaaaaaaaaaa', CID, aio_autofix=False, held=['ocfs2-tools']) is True
    assert S.update_domain('ppnone000000', CID, aio_autofix=False) is False
    with pytest.raises(S.Ocfs2StateError):
        S.update_domain('ppaaaaaaaaaa', CID, threshold=40)
    # the generation follows the nodes and regions, nothing sets it on its own
    with pytest.raises(S.Ocfs2StateError):
        S.update_domain('ppaaaaaaaaaa', CID, generation='0' * 64)
    assert S.update_domain('ppaaaaaaaaaa', CID, ha_expected=False, pause_on_error=True) is True
    d = S.get_domain('ppaaaaaaaaaa', CID)
    assert d['ha_expected'] is False and d['pause_on_error'] is True
    S.insert_datastore('ppaaaaaaaaaa', storeid='ds1', wwid='3600140500000000000000000000d0009', fs_uuid='B' * 32,
                       slots=4, cluster_size=1048576, size_bytes=10 ** 11, localalloc_mb=1024,
                       snapshot_mode='internal')
    with pytest.raises(S.Ocfs2StateError):
        S.delete_domain('ppaaaaaaaaaa', CID)
    assert S.delete_datastore(CID, 'ds1') is True and S.delete_datastore(CID, 'ds1') is False
    assert S.delete_domain('ppaaaaaaaaaa', CID) is True
    assert S.list_domains(CID) == [] and S.get_db().conn.execute('SELECT COUNT(*) FROM ocfs2_domain_nodes').fetchone()[0] == 0
    assert S.get_db().conn.execute('SELECT COUNT(*) FROM ocfs2_luns').fetchone()[0] == 0


def test_an_older_table_gets_the_new_columns(db):
    conn = db.conn
    conn.execute('DROP TABLE ocfs2_datastores')
    conn.execute('DROP TABLE ocfs2_domain_nodes')
    conn.execute('DROP TABLE ocfs2_domains')
    conn.execute("CREATE TABLE ocfs2_domains (name TEXT PRIMARY KEY, cluster_id TEXT NOT NULL, display_name TEXT "
                 "NOT NULL DEFAULT '', heartbeat_mode TEXT NOT NULL DEFAULT 'global', threshold INTEGER NOT NULL, "
                 "hb_luns TEXT NOT NULL DEFAULT '[]', generation TEXT NOT NULL DEFAULT '', aio_autofix INTEGER NOT "
                 "NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, updated_at TEXT "
                 "NOT NULL, UNIQUE (name, cluster_id))")
    conn.execute("INSERT INTO ocfs2_domains (name, cluster_id, threshold, created_at, updated_at) "
                 "VALUES ('ppold0000001', 'c1', 31, 't', 't')")
    conn.commit()
    db._init_db()
    cols = {r[1] for r in conn.execute('PRAGMA table_info(ocfs2_domains)')}
    assert {'ha_maintenance', 'targets', 'held'} <= cols
    r = conn.execute("SELECT ha_maintenance, targets, held FROM ocfs2_domains WHERE name = 'ppold0000001'").fetchone()
    assert tuple(r) == (1, '[]', '[]')
    r = conn.execute("SELECT region_target, primary_array, placement_ack, retired, pending, ha_expected, "
                     "pause_on_error FROM ocfs2_domains WHERE name = 'ppold0000001'").fetchone()
    assert tuple(r) == (4, '', '', '[]', '', 1, 0)
