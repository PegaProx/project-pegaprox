"""A site that comes back, and a flag that says it is away when it is not (#806).

PegaProx's is_connected for a cluster is what it last saw: three failed calls of anybody set
it, a login clears it, and without a browser open nothing logged in again for up to the
manager's check interval. Two things went by that flag alone:

- the fence loop waited for it, while PVE on the returned site started the copies the
  failover left there, network up, beside the ones on the DR site: it logs in to a source
  with copies owed itself now, and a copy found running with its network up counts as one
  that took writes, however long it ran;
- the auto-failover heartbeat took the flag for an outage and started every replica after
  a short blip: it asks the hosts of the cluster now, and only a cluster that does not
  answer at all is away. The check that this instance is not the one cut off asks the
  other clusters the same way. A run that failed by the outage itself (the source gone in
  the middle of it) no longer holds the auto-failover for as long as the outage lasts.
MK Dec 2026
"""
import socket
import threading
import types
from datetime import datetime, timedelta

import gevent
import pytest

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence
import pegaprox.globals as ppglobals

from _sr_two_sites import Site, audit, done, job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


def _guest(db, a, b, status='stopped'):
    g = a.add(100, status=status, onboot=1)
    plan(db, [(100, 'qemu', 'j100')])
    job(db, 'j100', 100, target_vmid=9100, onboot=1)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    return g, rep


# --- the fence loop logs in to a source that is back --------------------------------------------

def test_the_fence_loop_logs_in_to_a_source_that_is_back_and_fences_at_once(two):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    a.lose_quorum()
    a.go_dark()
    srw.execute_failover('p1', 'emergency')
    assert done(db, 'emergency')['status'] == 'completed'
    assert rep.status == 'running' and row(db, 100)['fence_state'] == 'owed'

    # while it is away the loop tries once per pass, no more often
    for _ in range(5):
        sr_fence.tick()
        gevent.sleep(0)
        clock.pause(2)
    assert a.logins == 1 and a.is_connected is False
    clock.pause(sr_fence.TICK)
    sr_fence.tick()
    gevent.sleep(0)
    assert a.logins == 2

    # back with quorum: PVE starts the stale copy, network up. PegaProx still has it away
    clock.pause(600)
    a.dark = False
    a.set_quorum(True)
    assert g.status == 'running' and g.link_up() == ['net0'] and a.is_connected is False
    clock.pause(5)
    sr_fence.tick()                 # asks for the login, which runs in the background
    gevent.sleep(0)
    assert a.logins == 3 and a.is_connected
    sr_fence.tick()                 # the pass the login kicked
    r = row(db, 100)
    assert r['fence_state'] == 'fenced' and g.status == 'stopped' and g.link_up() == []
    # it served clients beside the copy on the DR site: diverged, the way back asks
    assert r['source_diverged'] == 1 and 'started after the failover and ran 5 s with its network up' in r['fence_note']
    said = audit(db, 'site_recovery.source_diverged')
    assert len(said) == 1 and 'copies of 100' in said[0]


def test_a_copy_started_again_with_its_network_still_cut_is_no_divergence(two):
    """The fence's own link_down still on the NICs: a start in PVE ran it without network."""
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    srw.execute_failover('p1', 'emergency')
    assert row(db, 100)['fence_state'] == 'fenced' and g.link_up() == []
    clock.pause(1)
    a.pve_start(100)
    clock.pause(sr_fence.VERIFY_EVERY)
    sr_fence.tick()
    r = row(db, 100)
    assert g.status == 'stopped' and r['fence_state'] == 'fenced' and r['source_diverged'] == 0


def test_a_paused_or_missing_source_is_not_logged_in_to(two, monkeypatch):
    db, a, b, clock = two
    g, rep = _guest(db, a, b)
    a.lose_quorum()
    a.go_dark()
    srw.execute_failover('p1', 'emergency')
    a.config.paused = True
    sr_fence.tick()
    gevent.sleep(0)
    assert a.logins == 0
    a.config.paused = False
    monkeypatch.delitem(ppglobals.cluster_managers, 'site_a')
    sr_fence.tick()
    gevent.sleep(0)
    assert a.logins == 0 and 'not configured' in row(db, 100)['fence_note']


# --- the heartbeat asks the source, not the flag -----------------------------------------------

@pytest.fixture
def heart(two, monkeypatch):
    db, a, b, clock = two
    g = a.add(100, status='running', onboot=1)
    plan(db, [(100, 'qemu', 'j100')], auto_failover=1, failover_timeout=0)
    job(db, 'j100', 100, target_vmid=9100)
    rep = b.replica_of(a, 100, 'j100', at=9100)
    for cid in [c for c in list(ppglobals.cluster_managers) if c not in ('site_a', 'site_b')]:
        monkeypatch.delitem(ppglobals.cluster_managers, cid)
    monkeypatch.setattr(srw, '_cooldowns', {})
    monkeypatch.setattr(srw, '_last_fail_times', {})
    return db, a, b, clock, g, rep


def _events(db, kind='emergency'):
    return db.query("SELECT * FROM site_recovery_events WHERE event_type = ?", (kind,)) or []


def test_a_stale_flag_is_no_outage_and_is_cleared_by_a_login(heart):
    db, a, b, clock, g, rep = heart
    a.is_connected = False            # three failed calls; the site itself is up
    for _ in range(3):
        srw._heartbeat_check()
        gevent.sleep(0)
    assert _events(db) == [] and g.status == 'running' and rep.status == 'stopped'
    assert 'p1' not in srw._last_fail_times
    assert a.logins == 1 and a.is_connected


def test_a_source_that_does_not_answer_still_fails_over(heart):
    db, a, b, clock, g, rep = heart
    a.go_dark()
    srw._heartbeat_check()
    assert 'p1' in srw._last_fail_times and _events(db) == []
    srw._heartbeat_check()
    assert done(db, 'emergency')['status'] == 'completed' and rep.status == 'running'


def test_the_isolation_check_asks_the_other_clusters_and_not_their_flags(heart, monkeypatch):
    """This instance cut off from everything: a third cluster still reads connected (nobody
    called it since), but it does not answer either. That is no outage of the source."""
    db, a, b, clock, g, rep = heart
    c = Site('site_c', clock)
    monkeypatch.setitem(ppglobals.cluster_managers, 'site_c', c)
    a.go_dark()
    c.dark = True                     # flag still True
    srw._heartbeat_check()
    srw._heartbeat_check()
    assert _events(db) == [] and rep.status == 'stopped'
    assert any('isolated' in d for d in audit(db, 'site_recovery.auto_failover_blocked'))
    # the third one answers (its flag says away): this instance is not the one cut off
    c.dark, c.is_connected = False, False
    srw._cooldowns.clear()
    srw._heartbeat_check()
    srw._heartbeat_check()
    assert done(db, 'emergency')['status'] == 'completed'


def test_an_emergency_run_logs_in_to_a_source_that_answers_and_sees_its_guest_running(two):
    """By hand on the same stale flag: the run logs in once, sees the guest running and
    refuses it instead of starting its twin."""
    db, a, b, clock = two
    g, rep = _guest(db, a, b, status='running')
    a.is_connected = False
    srw.execute_failover('p1', 'emergency')
    ev = done(db, 'emergency')
    assert ev['status'] == 'failed' and 'still running' in ev['details']['100']['error']
    assert a.logins == 1 and rep.status == 'stopped' and row(db, 100)['failed_over'] == ''


# --- runs the outage failed do not hold the auto-failover --------------------------------------

def _stamp(t):
    return datetime.fromtimestamp(t).isoformat()


def test_a_replication_run_the_outage_failed_does_not_block_the_failover(heart):
    db, a, b, clock, g, rep = heart
    import time
    now = time.time()
    db.execute("UPDATE cross_cluster_replications SET schedule = '*/5 * * * *', last_status = 'error', "
               "last_error = 'Cluster not connected', last_run = ?, last_ok_at = ? WHERE id = 'j100'",
               (_stamp(now - 30), _stamp(now - 200)))
    a.go_dark()
    srw._last_fail_times['p1'] = now - 60
    srw._heartbeat_check()
    assert done(db, 'emergency')['status'] == 'completed' and rep.status == 'running'


@pytest.mark.parametrize('last_run_ago,last_ok_ago,why', [
    (30, 3 * 3600, 'its last good run is older than its schedule allows'),
    (900, 200, 'it failed before the outage began'),
])
def test_a_replication_that_was_unhealthy_before_the_outage_still_blocks(heart, last_run_ago, last_ok_ago, why):
    db, a, b, clock, g, rep = heart
    import time
    now = time.time()
    db.execute("UPDATE cross_cluster_replications SET schedule = '*/5 * * * *', last_status = 'error', "
               "last_run = ?, last_ok_at = ? WHERE id = 'j100'", (_stamp(now - last_run_ago), _stamp(now - last_ok_ago)))
    a.go_dark()
    srw._last_fail_times['p1'] = now - 60
    srw._heartbeat_check()
    assert _events(db) == [], why
    assert any('replication status=error' in d for d in audit(db, 'site_recovery.auto_failover_blocked'))


# --- the probe itself -------------------------------------------------------------------------

def _listener():
    """A port that takes connections and answers in plain HTTP: something is up there, if
    not a PVE proxy (the TLS handshake fails)."""
    srv = socket.socket()
    srv.bind(('127.0.0.1', 0))
    srv.listen(8)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.recv(1024)
                conn.sendall(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n')
            except OSError:
                pass
            finally:
                conn.close()
    threading.Thread(target=serve, daemon=True).start()
    return srv


def _mgr(host, port):
    return types.SimpleNamespace(config=types.SimpleNamespace(host=host, fallback_hosts=[]), api_port=port,
                                 current_host=None)


def test_a_host_that_takes_the_connection_answers_and_a_closed_port_does_not():
    srv = _listener()
    try:
        assert sr_fence.answers(_mgr('127.0.0.1', srv.getsockname()[1]), timeout=2) is True
    finally:
        srv.close()
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    port = closed.getsockname()[1]
    closed.close()
    assert sr_fence.answers(_mgr('127.0.0.1', port), timeout=2) is False
    # a manager without a host (a stand-in) is never sent anywhere
    assert sr_fence.answers(types.SimpleNamespace(config=None)) is False
