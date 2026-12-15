"""A job of this host whose PegaProx process is gone (a restart) lets go of its claim at the
next sweep, which the status loop runs first thing after a start (core/ocfs2_jobs.py sweep,
core/ocfs2_state.py interrupt_orphans), not only when its lease runs out:

  * every command a job sends to a node keeps its deadline in cover_until as well, until it
    is over: then cover_until falls back to the commands still out, 0 with none; a job
    whose last command is over or past its deadline ends interrupted at once
  * one whose command may still run on a node keeps its claim until that deadline, no
    longer: its lease is cut to it, and the status loop sweeps again once it is past
  * a job of another host (a failover), of a process that is still there, or of this process
    is left to its lease as before
  * the look a sweep asks for is followed by the mount after a clean check right away, but a
    mount the status loop started less than an interval ago is not started again so soon
  * a table made before gets the column

MK Dec 2026
"""
import time

import pytest

from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_jobs as J, ocfs2_state as S

CID = 'cluster_1'


@pytest.fixture
def on(db):
    S.save_switch('ocfs2_enabled', True)
    return db


def _host():
    return J.holder().rsplit(':', 1)[0]


def _job(holder, domain='ppaaaaaaaaaa', lease=300):
    return S.start_job(CID, 'datastore-fsck', f'domain:{domain}', holder, lease, domain=domain)


def _gone(pids):
    return lambda pid: pid in pids


def test_a_job_of_a_process_that_is_gone_ends_at_once_when_no_command_may_run(on, monkeypatch):
    jid = _job(f'{_host()}:4242')
    now = time.time()
    assert S.renew_lease(jid, f'{_host()}:4242', 105, now=now - 200, cover=True)
    assert S.get_job(jid)['cover_until'] == int(now - 200) + 105
    monkeypatch.setattr(J, '_pid_gone', _gone({4242}))
    asked = []
    monkeypatch.setattr(H, 'look_soon', lambda cid, d: asked.append((cid, d)))
    assert J.sweep() == [jid]
    row = S.get_job(jid)
    assert row['state'] == 'interrupted' and row['holder'] == '' and row['cover_until'] == 0
    assert row['steps'][-1]['step'] == 'interrupted'
    assert asked == [(CID, 'ppaaaaaaaaaa')]
    # the claim is free for the next job
    assert _job(J.holder())


def test_a_command_that_may_still_run_keeps_the_claim_until_its_deadline_no_longer(on, monkeypatch):
    jid = _job(f'{_host()}:4242')
    now = time.time()
    S.renew_lease(jid, f'{_host()}:4242', 105, now=now, cover=True)
    monkeypatch.setattr(J, '_pid_gone', _gone({4242}))
    assert J.sweep(now) == []
    row = S.get_job(jid)
    assert row['state'] == 'running' and row['lease_until'] == int(now) + 105 == row['cover_until']
    assert J.orphan_due(now) is False and J.orphan_due(now + 106) is True
    assert J.sweep(now + 106) == [jid] and S.get_job(jid)['state'] == 'interrupted'
    assert J.orphan_due(now + 200) is False


def test_a_command_that_is_over_leaves_only_the_ones_still_out_in_cover_until(on, monkeypatch):
    # the lab: a 300 s unmount, then a fsck wait of short looks, then a restart; the old job
    # waited out the unmount's deadline (5 min 35 s) instead of ending at once
    run = J.Run(CID, 'datastore-fsck', domain='ppaaaaaaaaaa')
    run.start()
    try:
        assert run.cover(300) is None
        long_one = run.take_cover()
        assert S.get_job(run.id)['cover_until'] >= int(time.time()) + 300
        assert run.cover(20) is None
        short_one = run.take_cover()
        assert run.take_cover() is None
        run.uncover(long_one)
        # the short one is still out: its deadline, not the long one's
        assert S.get_job(run.id)['cover_until'] <= int(time.time()) + 20 + J.COVER_MARGIN
        run.uncover(short_one)
        run.uncover(short_one)
        assert S.get_job(run.id)['cover_until'] == 0
        # its process gone now, the sweep ends it at once
        pid = int(run.holder.rsplit(':', 1)[1])
        monkeypatch.setattr(J, '_pid_gone', _gone({pid}))
        monkeypatch.setattr(H, 'look_soon', lambda cid, d: None)
        assert run.id in J.sweep()
    finally:
        run._stop.set()


def test_a_leased_login_hands_the_end_of_each_command_back(on):
    from pegaprox.core import ocfs2_flows as FL
    run = J.Run(CID, 'datastore-fsck', domain='ppaaaaaaaaaa')
    run.start()
    seen = []

    class Shell:
        node = 'node1'

        def run(self, script, data=None, timeout=0, limit=0):
            seen.append(S.get_job(run.id)['cover_until'])
            return 0, 'ok', ''

        def close(self):
            pass
    try:
        FL._Leased(run, Shell()).run('true', timeout=300)
        assert seen[0] >= int(time.time()) + 300
        assert S.get_job(run.id)['cover_until'] == 0
    finally:
        run._stop.set()


def test_the_keepers_renewal_does_not_count_as_a_command(on):
    jid = _job(J.holder())
    now = time.time()
    S.renew_lease(jid, J.holder(), 300, now=now)
    assert S.get_job(jid)['cover_until'] == 0
    S.renew_lease(jid, J.holder(), 120, now=now, cover=True)
    S.renew_lease(jid, J.holder(), 60, now=now, cover=True)
    assert S.get_job(jid)['cover_until'] == int(now) + 120


@pytest.mark.parametrize('who', ['another host', 'alive', 'this process', 'no pid'])
def test_jobs_this_host_cannot_tell_are_gone_wait_for_their_lease(on, monkeypatch, who):
    holder = {'another host': 'otherhost:4242', 'alive': f'{_host()}:4242', 'this process': J.holder(),
              'no pid': f'{_host()}:'}[who]
    jid = _job(holder)
    monkeypatch.setattr(J, '_pid_gone', _gone(set() if who == 'alive' else {4242}))
    assert J.sweep() == []
    assert S.get_job(jid)['state'] == 'running'


def test_a_pid_is_gone_only_when_no_process_has_it(monkeypatch):
    import os
    assert J._pid_gone(os.getpid()) is False

    def kill(pid, sig):
        raise {1: ProcessLookupError, 2: PermissionError}.get(pid, OSError)()
    monkeypatch.setattr(J.os, 'kill', kill)
    assert (J._pid_gone(1), J._pid_gone(2), J._pid_gone(3)) == (True, False, False)


def test_the_status_loop_follows_a_look_a_job_asked_for_once_per_interval(monkeypatch):
    started = []
    monkeypatch.setattr(H, '_cache', {(CID, 'ppaaaaaaaaaa'): {'managed': True, 'domain': 'ppaaaaaaaaaa'}})
    monkeypatch.setattr(H, '_followed', {})
    monkeypatch.setattr(H.ocfs2_state, 'datastores_enabled', lambda: True)
    monkeypatch.setattr(H.ha, 'is_active', lambda: True)
    clock = [1000.0]
    monkeypatch.setattr(H, '_now', lambda: clock[0])
    from pegaprox.core import ocfs2_offline

    def follow(cid, entry, now=None):
        started.append(now)
        return True, {'id': 'a' * 16}
    monkeypatch.setattr(ocfs2_offline, 'follow', follow)
    H._follow(soon=True)
    assert started == [1000.0]
    clock[0] += 60
    H._follow(soon=True)
    assert started == [1000.0]
    # the cycle itself is not held back, and an interval later the look of a job is followed again
    H._follow()
    assert started == [1000.0, 1060.0]
    clock[0] += H.INTERVAL
    H._follow(soon=True)
    assert started == [1000.0, 1060.0, 1060.0 + H.INTERVAL]


def test_an_older_table_gets_the_column(db):
    conn = db.conn
    conn.execute('DROP TABLE ocfs2_jobs')
    conn.execute("CREATE TABLE ocfs2_jobs (id TEXT PRIMARY KEY, cluster_id TEXT NOT NULL, domain TEXT NOT NULL "
                 "DEFAULT '', kind TEXT NOT NULL, claim TEXT NOT NULL, state TEXT NOT NULL, holder TEXT NOT NULL "
                 "DEFAULT '', lease_until INTEGER NOT NULL DEFAULT 0, digest TEXT NOT NULL DEFAULT '', started_by "
                 "TEXT NOT NULL DEFAULT '', steps TEXT NOT NULL DEFAULT '[]', error TEXT NOT NULL DEFAULT '', "
                 "created_at TEXT NOT NULL, updated_at TEXT NOT NULL, finished_at TEXT)")
    conn.execute("INSERT INTO ocfs2_jobs (id, cluster_id, kind, claim, state, created_at, updated_at) VALUES "
                 "('0123456789abcdef', 'c1', 'domain-create', 'cluster:c1', 'done', 't', 't')")
    conn.commit()
    db._init_db()
    cols = {r[1] for r in conn.execute('PRAGMA table_info(ocfs2_jobs)')}
    assert 'cover_until' in cols
    assert conn.execute("SELECT cover_until FROM ocfs2_jobs WHERE id = '0123456789abcdef'").fetchone()[0] == 0


def test_a_command_a_job_sends_keeps_its_deadline(on):
    run = J.Run(CID, 'datastore-fsck', domain='ppaaaaaaaaaa')
    run.id = _job(run.holder)
    before = int(time.time())
    assert run.cover(45) is None
    row = S.get_job(run.id)
    assert before + 45 + J.COVER_MARGIN <= row['cover_until'] <= int(time.time()) + 45 + J.COVER_MARGIN
    assert row['lease_until'] >= row['cover_until']
