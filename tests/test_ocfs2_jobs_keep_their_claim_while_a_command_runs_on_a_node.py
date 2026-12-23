"""A command an OCFS2 job sent to a node runs on after the job stops renewing its lease: to
its deadline while the process lives, and on the node until the script ends there. So the
job pushes its lease out over each command's deadline before the command goes out
(Run.cover in core/ocfs2_jobs.py, used by the job's node logins in core/ocfs2_flows.py),
and the sweep cannot hand the claim to the next job while the command may still run.

  * a sweep long after the normal lease, but inside a command's deadline, leaves the job
    running and its claim held; after the deadline it lets go as before
  * the keeper's own renewal never cuts such a lease short
  * a command that no lease could cover, a row that cannot be written and a row the job
    no longer holds each keep the command from going out
  * a job swept during one command of a step sends no further command of that step
  * a command whose lease took longer than a few seconds to push out stays back: the
    fan-out may have stopped waiting for its node by then; and the longest step still ends,
    lease push included, while its fan-out waits
  * a hold another command left on a login does not turn a mkfs without an answer into one
    that was never sent

MK Nov 2026
"""
import time

import pytest

from _ocfs2_flows import Cluster, WITH_DATASTORE, db_domain, make_env, run_job
from pegaprox.core import nodejobs, ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state as S, ocfs2_steps

CID = 'cluster_1'
NAME = 'ppaaaaaaaaaa'


@pytest.fixture
def on(db, monkeypatch):
    """The switch on; every job a test starts is ended afterwards, so no lease keeper
    outlives its test."""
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


class Shell:
    """A node login: each command runs `during` (what happens while it runs), then answers."""

    def __init__(self, during=None):
        self.calls, self.during = [], during

    def run(self, script, data=None, timeout=None, limit=None):
        self.calls.append(timeout)
        if self.during:
            self.during()
        return 0, 'answer\n', ''

    def close(self):
        pass


def _run():
    run = J.Run(CID, 'scripts-update', domain=NAME, user='root')
    run.start()
    return run


def test_the_claim_stays_with_a_job_while_a_command_it_sent_may_still_run(on):
    run = _run()
    # the keeper stops right after the command goes out: the process died, or the database
    # refused every renewal until the keeper gave up
    run._stop.set()
    run._keeper.join(5)
    seen = {}

    def meanwhile():
        # long past the job's normal lease, still inside the command's deadline
        seen['swept'] = J.sweep(now=time.time() + J.LEASE + 2 * J.RENEW_EVERY)
        try:
            J.Run(CID, 'datastore-mount', domain=NAME, user='root').start()
            seen['next'] = 'started'
        except J.Refused as e:
            seen['next'] = e.code
    assert FL._Leased(run, Shell(meanwhile)).run('true', timeout=1800) == (0, 'answer\n', '')
    assert seen == {'swept': [], 'next': 'claim_held'}
    assert S.get_job(run.id)['state'] == 'running'
    # once the deadline and the margin are over, the sweep lets go as it always did
    assert J.sweep(now=time.time() + 1800 + J.COVER_MARGIN + 2) == [run.id]


def test_the_keepers_renewal_never_cuts_a_lease_that_covers_a_command(on):
    run = _run()
    before = int(time.time())
    assert run.cover(1800) is None
    covered = S.get_job(run.id)['lease_until']
    assert covered >= before + 1800 + J.COVER_MARGIN
    assert S.renew_lease(run.id, run.holder, J.LEASE) is True
    assert S.get_job(run.id)['lease_until'] == covered


def test_a_command_no_lease_could_cover_is_not_sent(on):
    run = _run()
    inner = Shell()
    rc, out, err = FL._Leased(run, inner).run('true', timeout=S.LEASE_MAX)
    assert (rc, out) == (1, '') and 'outlasts any lease' in err
    assert inner.calls == [] and run.lost is False
    for bad in (0, -5, float('nan'), True, None):
        assert run.cover(bad) and inner.calls == []


def test_a_row_that_cannot_be_written_keeps_the_command_back_without_calling_the_lease_lost(on, monkeypatch):
    run = _run()
    inner = Shell()

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(S, 'renew_lease', broken)
    assert FL._Leased(run, inner).run('true', timeout=60) == (1, '', J.LEASE_NOT_PUSHED)
    assert inner.calls == [] and run.lost is False


def test_a_row_the_job_no_longer_holds_keeps_the_command_back(on):
    run = _run()
    inner = Shell()
    S.interrupt_expired(now=time.time() + 10 ** 6)
    shell = FL._Leased(run, inner)
    assert shell.run('true', timeout=60) == (1, '', J.LEASE_LOST)
    assert inner.calls == [] and run.lost is True
    # a step reads it as one that never started, with the reason
    res = ocfs2_steps.run(shell, ocfs2_steps.verify('pp' + 'a' * 10))
    assert res['ok'] is False and J.LEASE_LOST in res['error'] and inner.calls == []


def test_a_job_swept_during_one_command_sends_no_further_command_of_that_step(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    for node in env.c.nodes.values():
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')

    def sweep_during_the_install(node, script):
        if script == F.installer_script():
            S.interrupt_expired(now=time.time() + 10 ** 6)
    env.c.on_call = sweep_during_the_install
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'interrupted', row
    # the install and the reload are one step with no check between them
    assert env.c.called('install') and env.c.called('units') == []


def test_a_command_whose_lease_took_too_long_to_push_out_is_not_sent(on, monkeypatch):
    # the fan-out stops waiting for a node 30 s over the deadline and leaves the worker
    # running: a command that leaves after the database kept the lease write waiting could
    # still run when the job has gone on, a rollback included
    run = _run()
    inner = Shell()
    clock = [1000.0]
    monkeypatch.setattr(FL, '_monotonic', lambda: clock[0])
    cover = run.cover

    def slow(seconds):
        clock[0] += FL.COVER_LATE + 1
        return cover(seconds)
    monkeypatch.setattr(run, 'cover', slow)
    shell = FL._Leased(run, inner)
    rc, out, err = shell.run('true', timeout=60)
    assert (rc, out) == (1, '') and 'too late' in err and shell.held == err
    assert inner.calls == [] and run.lost is False
    # a step reads it as one that never started
    res = ocfs2_steps.run(shell, ocfs2_steps.verify('pp' + 'a' * 10))
    assert res['ok'] is False and 'too late' in res['error'] and inner.calls == []


def test_a_lease_pushed_out_in_time_lets_the_command_go(on, monkeypatch):
    run = _run()
    inner = Shell()
    clock = [1000.0]
    monkeypatch.setattr(FL, '_monotonic', lambda: clock[0])
    cover = run.cover

    def quick(seconds):
        clock[0] += FL.COVER_LATE
        return cover(seconds)
    monkeypatch.setattr(run, 'cover', quick)
    assert FL._Leased(run, inner).run('true', timeout=60) == (0, 'answer\n', '')
    assert inner.calls == [60]


@pytest.mark.parametrize('make', [
    lambda: ocfs2_steps.units([f'start:pegaprox-ocfs2@store{i}.service' for i in range(32)]),
    lambda: ocfs2_steps.apt('depends', [f'pkg{i}' for i in range(64)]),
], ids=['units', 'apt-depends'])
def test_the_longest_step_ends_while_its_fan_out_still_waits(make):
    call = make()
    # the most a node login spends: the lease push, then the command to its deadline
    worst = FL.COVER_LATE + call.timeout
    assert nodejobs.budget(1, call.timeout + 30) - worst >= 20


class _Covered:
    def cover(self, seconds):
        return None


def test_a_hold_left_on_the_login_meanwhile_does_not_unsay_a_mkfs():
    class Stuck:
        node = 'node1'

        def run(self, script, data=None, timeout=None, limit=None):
            # a worker an earlier fan-out gave up on finds its lease push too slow now
            login.held = 'held back by a command an earlier fan-out gave up on'
            return 124, '', ''

        def close(self):
            pass
    login = FL._Leased(_Covered(), Stuck())
    call = ocfs2_steps.mkfs_heartbeat('3600140500000000000000000000e0001', NAME, 1, 2 * 1024 ** 3)
    r = FL._mkfs_on({'node1': login}, 'node1', call)
    assert r['ok'] is False and r.get('formatted') is not False
    assert 'not sent' not in (r.get('error') or '')
