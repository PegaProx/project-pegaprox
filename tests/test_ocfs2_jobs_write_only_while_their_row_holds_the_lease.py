"""A job writes only while its row in ocfs2_jobs says so (core/ocfs2_jobs.py, core/ocfs2_state.py).

Before each write the job reads its row: still running, still held by this process, the
lease not run out. What the lease keeper saw is not enough on its own: it looks once a
minute, and a renewal that keeps failing tells it nothing. A lease that ran out is never
pushed out again, so the sweep and the job agree on when a claim is gone. A keeper that
cannot renew for most of a lease gives up on its own. A job that ends tries its end again
when the database refused the first write, and reads the row before it does: a job that is
over must not hold its claim until the lease runs out and then read interrupted.

The rows a domain is kept in: one cluster's delete takes only that cluster's rows, a
domain's nodes go in with it or not at all, and its iSCSI targets are only portals the
node files can carry.

MK Nov 2026
"""
import time

import pytest

from pegaprox.core import nodejobs, ocfs2_files as F, ocfs2_jobs as J, ocfs2_state as S

CID = 'cluster_1'
NAME = 'ppaaaaaaaaaa'
HB = '36001405' + '0' * 24 + 'e1'


@pytest.fixture
def on(db, monkeypatch):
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
        run._keeper.join(5)


def _run():
    run = J.Run(CID, 'scripts-update', domain=NAME, user='root')
    run.start()
    return run


def _set(run, **cols):
    conn = S.get_db().conn
    for k, v in cols.items():
        conn.execute(f'UPDATE ocfs2_jobs SET {k} = ? WHERE id = ?', (v, run.id))
    conn.commit()


# --- the check before a write ----------------------------------------------------------------

def test_a_job_the_sweep_ended_stops_before_the_keeper_noticed(on):
    run = _run()
    run.check('files')
    S.interrupt_expired(now=time.time() + 10 ** 6)
    # the keeper looks once a minute: it has not seen it yet
    assert run.lost is False
    with pytest.raises(nodejobs.StepFailed) as e:
        run.check('mkfs')
    assert e.value.message == J.LEASE_LOST and run.lost


@pytest.mark.parametrize('cols', [{'lease_until': 1000}, {'holder': 'elsewhere:4711'}],
                         ids=['lease ran out', 'another holder'])
def test_a_row_this_job_no_longer_holds_stops_the_next_write(on, cols):
    run = _run()
    _set(run, **cols)
    with pytest.raises(nodejobs.StepFailed) as e:
        run.check('mkfs')
    assert e.value.message == J.LEASE_LOST and run.lost


def test_a_row_that_cannot_be_read_stops_the_write_without_calling_the_lease_lost(on, monkeypatch):
    run = _run()

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(S, 'get_job', broken)
    with pytest.raises(nodejobs.StepFailed) as e:
        run.check('mkfs')
    # nothing more is written; whether the job takes back what it did is for a lease it
    # positively lost to decide, not for a read that failed
    assert e.value.message == J.LEASE_UNREAD and run.lost is False


def test_a_job_that_holds_its_row_writes(on):
    run = _run()
    run.check('files')
    run.check('mkfs')
    assert run.lost is False


# --- the lease ---------------------------------------------------------------------------------

def test_a_lease_that_ran_out_is_never_pushed_out_again(on):
    jid = S.start_job(CID, 'datastore-create', f'domain:{NAME}', 'me:1', 10, domain=NAME)
    lease = S.get_job(jid)['lease_until']
    assert S.renew_lease(jid, 'me:1', 300, now=lease) is True
    lease = S.get_job(jid)['lease_until']
    assert S.renew_lease(jid, 'me:1', 300, now=lease + 1) is False
    assert S.get_job(jid)['lease_until'] == lease
    # the sweep sees it the same way and lets go of the claim
    assert J.sweep(now=lease + 1) == [jid]


def test_a_keeper_that_cannot_renew_for_most_of_the_lease_gives_up(on, monkeypatch):
    clock = [0.0]
    monkeypatch.setattr(J, 'RENEW_EVERY', 0.01)
    monkeypatch.setattr(J, '_mono', lambda: clock[0])
    run = _run()

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(S, 'renew_lease', broken)
    time.sleep(0.2)
    assert run.lost is False
    clock[0] = J.LEASE - J.RENEW_EVERY
    end = time.time() + 5
    while time.time() < end and not run.lost:
        time.sleep(0.01)
    assert run.lost
    run._keeper.join(5)
    assert not run._keeper.is_alive()


# --- the end ---------------------------------------------------------------------------------

def test_an_end_the_database_refused_once_is_written_on_the_next_try(on, monkeypatch):
    run = _run()
    real, calls = S.finish_job, []

    def flaky(*a, **kw):
        calls.append(a)
        if len(calls) == 1:
            raise RuntimeError('database is locked')
        return real(*a, **kw)
    monkeypatch.setattr(S, 'finish_job', flaky)
    monkeypatch.setattr(J, '_sleep', lambda s: None)
    assert run.finish('done') is True
    assert run.row()['state'] == 'done' and len(calls) == 2
    # the claim went with it
    J.Run(CID, 'scripts-update', domain=NAME).start()


def test_an_end_that_went_through_without_saying_so_is_not_written_twice(on, monkeypatch):
    run = _run()
    real, calls = S.finish_job, []

    def committed_then_raised(*a, **kw):
        calls.append(a)
        real(*a, **kw)
        raise RuntimeError('the connection dropped after the commit')
    monkeypatch.setattr(S, 'finish_job', committed_then_raised)
    monkeypatch.setattr(J, '_sleep', lambda s: None)
    assert run.finish('partial', 'node3 unreachable') is True
    assert len(calls) == 1 and run.row()['state'] == 'partial'


def test_an_end_the_database_never_takes_gives_up_after_a_few_tries(on, monkeypatch):
    run = _run()
    calls, pauses = [], []

    def broken(*a, **kw):
        calls.append(a)
        raise RuntimeError('database is locked')
    monkeypatch.setattr(S, 'finish_job', broken)
    monkeypatch.setattr(J, '_sleep', pauses.append)
    assert run.finish('done') is False
    assert len(calls) == J.FINISH_TRIES and len(pauses) == J.FINISH_TRIES - 1
    assert run.row()['state'] == 'running'


# --- the rows of a domain ----------------------------------------------------------------------

def _domain(name=NAME, cid=CID, nodes=None, **kw):
    S.insert_domain(cid, name, threshold=31, luns=[{'wwid': HB if name == NAME else HB[:-2] + 'e2',
                                                    'uuid': 'A' * 32 if name == NAME else 'B' * 32, 'role': 'heartbeat',
                                                    'array_key': 'a', 'array_source': 'admin'}],
                    nodes=nodes if nodes is not None else [{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'},
                                                           {'node': 'node2', 'number': 2, 'ip': '192.0.2.12'}], **kw)


def test_a_domain_delete_takes_only_the_rows_of_its_own_cluster(db):
    _domain()
    # a node row that names the domain under another cluster; the schema keeps such rows
    # out, so it goes in with the keys off
    conn = S.get_db().conn
    conn.commit()
    conn.execute('PRAGMA foreign_keys = OFF')
    try:
        conn.execute("INSERT INTO ocfs2_domain_nodes (domain, cluster_id, node, number, ip, added_at) "
                     "VALUES (?, 'cluster_2', 'node9', 9, '192.0.2.19', '2026-11-29T00:00:00+00:00')", (NAME,))
        conn.commit()
    finally:
        conn.execute('PRAGMA foreign_keys = ON')
    assert S.delete_domain(NAME, 'cluster_2') is False
    assert S.delete_domain(NAME, CID) is True
    left = conn.execute('SELECT cluster_id, node FROM ocfs2_domain_nodes WHERE domain = ?', (NAME,)).fetchall()
    assert [tuple(r) for r in left] == [('cluster_2', 'node9')]
    assert S.list_domains(CID) == []


def test_a_node_the_database_refuses_takes_its_new_domain_back_with_it(db):
    _domain()
    # node2 sits in the first domain: the second one's node insert fails at the database,
    # after its own row went in
    with pytest.raises(S.Ocfs2StateError):
        _domain('ppbbbbbbbbbb', nodes=[{'node': 'node3', 'number': 3, 'ip': '192.0.2.13'},
                                       {'node': 'node2', 'number': 4, 'ip': '192.0.2.14'}])
    assert S.get_domain('ppbbbbbbbbbb') is None
    assert [n['node'] for n in S.get_domain(NAME, CID)['nodes']] == ['node1', 'node2']
    assert S.get_db().conn.execute("SELECT COUNT(*) FROM ocfs2_domain_nodes WHERE node = 'node3'").fetchone()[0] == 0


GOOD = ['iqn.2005-10.org.example:san@192.0.2.50:3260', 'iqn.2005-10.org.example:san@[2001:db8::50]:3260',
        'naa.6001405000000000000000000000e100@192.0.2.50:1', 'eui.0123456789abcdef@192.0.2.50:65535']
BAD = ['iqn.2005-10.org.example:san@192.0.2.999:3260', 'iqn.2005-10.org.example:san@192.0.2.50:65536',
       'iqn.2005-10.org.example:san@192.0.2.50:0', 'iqn.2005-10.org.example:san@192.0.2.50:03260',
       'iqn.2005-10.org.example:san@[2001:db8:::50]:3260', 'iqn.2005-10.org.example:san@[12345::1]:3260']


@pytest.mark.parametrize('target', BAD)
def test_a_portal_the_node_files_cannot_carry_is_no_target_of_a_domain(db, target):
    assert S.valid_target(target) is False
    with pytest.raises(S.Ocfs2StateError):
        _domain(targets=[target])
    _domain()
    with pytest.raises(S.Ocfs2StateError):
        S.update_domain(NAME, CID, targets=[target])
    assert S.get_domain(NAME, CID)['targets'] == []


@pytest.mark.parametrize('target', GOOD)
def test_every_target_the_rows_take_is_one_the_node_files_render(db, target):
    assert S.valid_target(target) is True
    F.check_target(target)
    _domain(targets=[target])
    assert S.get_domain(NAME, CID)['targets'] == [target]


def test_targets_and_packages_are_checked_as_given_not_as_a_list_made_of_them(db):
    with pytest.raises(S.Ocfs2StateError):
        _domain(targets={GOOD[0]: 'the key would pass for a list entry'})
    with pytest.raises(S.Ocfs2StateError):
        _domain(held={'ocfs2-tools': 1})
    assert S.list_domains(CID) == []
    _domain(targets=(GOOD[0],), held=('ocfs2-tools',))
    d = S.get_domain(NAME, CID)
    assert d['targets'] == [GOOD[0]] and d['held'] == ['ocfs2-tools']


DATASTORE = dict(storeid='ds1', wwid='3600140500000000000000000000d0009', fs_uuid='C' * 32, slots=4,
                 cluster_size=1048576, size_bytes=10 ** 11, localalloc_mb=1024, snapshot_mode='internal')


def test_a_datastore_and_the_targets_its_lun_needs_are_kept_together_or_not_at_all(db):
    _domain(targets=[GOOD[0]])
    conn = S.get_db().conn
    conn.execute("CREATE TRIGGER no_targets BEFORE UPDATE OF targets ON ocfs2_domains "
                 "BEGIN SELECT RAISE(ABORT, 'refused by the test'); END")
    conn.commit()
    try:
        with pytest.raises(S.Ocfs2StateError):
            S.insert_datastore(NAME, targets=[GOOD[0], GOOD[1]], **DATASTORE)
    finally:
        conn.execute('DROP TRIGGER no_targets')
        conn.commit()
    d = S.get_domain(NAME, CID)
    assert d['datastores'] == [] and d['targets'] == [GOOD[0]]
    S.insert_datastore(NAME, targets=[GOOD[0], GOOD[1]], **DATASTORE)
    d = S.get_domain(NAME, CID)
    assert [s['storeid'] for s in d['datastores']] == ['ds1'] and d['targets'] == [GOOD[0], GOOD[1]]
    with pytest.raises(S.Ocfs2StateError):
        S.insert_datastore(NAME, targets=[BAD[0]], **dict(DATASTORE, storeid='ds2', wwid=DATASTORE['wwid'][:-1] + 'a',
                                                         fs_uuid='D' * 32))
    assert [s['storeid'] for s in S.get_domain(NAME, CID)['datastores']] == ['ds1']
