# -*- coding: utf-8 -*-
"""The jobs that write to OCFS2 nodes: claim, lease and step log - MK Nov 2026

A job is a row of ocfs2_jobs (core/ocfs2_state.py) first and a thread second. The row holds
the claim, one per domain (or per cluster while it has no domain yet): a second job on the
same claim is refused for as long as the row says running, on this instance and on any
other that shares the table. The row's lease is pushed out every RENEW_EVERY seconds while
the job runs; a job whose lease ran out (the process died, the instance failed over) is
marked interrupted by sweep() and never picked up again. What it left on the nodes is what
the next plan reads.

A job checks before each write that it may still write: its lease is its own, this
instance is the active one, and ocfs2_enabled is on. The switch is read three times in
all - for the plan, at the POST, and here before the first writing step.

The thread itself runs on a nodejobs.Board, so it goes through ha.as_job like the QDevice
setup; the board's claim is a copy of the row's and only keeps this process from starting
the thread twice.
"""

import logging
import os
import socket
import threading

from pegaprox.core import ha, nodejobs, ocfs2_state

log = logging.getLogger(__name__)

LEASE = 300
RENEW_EVERY = 60
VIEW_KEYS = ('id', 'kind', 'state', 'error', 'created_at', 'finished_at', 'started_by', 'steps')
LIST_MAX = 50

SWITCHED_OFF = ('Creating and changing OCFS2 datastores is switched off on this server '
                '(Settings, OCFS2 datastores)')
STANDBY = 'This is a standby instance: the active one changes the OCFS2 domains'
LEASE_LOST = 'This job no longer holds its lease (another instance took over or marked it interrupted)'

_board = nodejobs.Board('ocfs2')


class Refused(Exception):
    """A job that does not start, with the status and code of the route's answer."""

    def __init__(self, message, status=409, code=None):
        super().__init__(message)
        self.message, self.status, self.code = message, status, code


def holder():
    return f"{(socket.gethostname() or 'pegaprox')[:40]}:{os.getpid()}"


def claim_of(cluster_id, domain=None):
    """The claim a job of `domain` holds, or of the cluster while it has none."""
    return f'domain:{domain}' if domain else f'cluster:{cluster_id}'


def sweep(now=None):
    """Mark every running job whose lease ran out interrupted. Never raises."""
    try:
        gone = ocfs2_state.interrupt_expired(now)
    except Exception as e:
        log.warning(f"[OCFS2] jobs with a lapsed lease could not be marked: {e}")
        return []
    for jid in gone:
        log.warning(f"[OCFS2] job {jid} lost its lease and is interrupted; nothing resumes it")
    return gone


def write_refusal():
    """Refused for a write that may not happen now: the switch, then the role."""
    if not ocfs2_state.datastores_enabled():
        return Refused(SWITCHED_OFF, 403, 'switched_off')
    if not ha.is_active():
        return Refused(STANDBY, 503)
    return None


def view(row):
    """A job row as the routes show it."""
    if row is None:
        return None
    return {k: row.get(k) for k in VIEW_KEYS}


def jobs(cluster_id, limit=LIST_MAX):
    return [view(r) for r in ocfs2_state.list_jobs(cluster_id, limit)]


def job(cluster_id, job_id):
    return view(ocfs2_state.get_job(job_id, cluster_id))


def running(cluster_id, domain=None):
    """The id of the job running on the domain (or, without one, the cluster), else None."""
    want = claim_of(cluster_id, domain)
    for r in ocfs2_state.running_jobs(cluster_id):
        if r['claim'] == want:
            return r['id']
    return None


class Run:
    """One job: its row, the lease that keeps it, the log both share."""

    def __init__(self, cluster_id, kind, *, domain='', digest='', user='', ip=None):
        self.cluster_id, self.kind, self.domain = cluster_id, kind, domain or ''
        self.claim = claim_of(cluster_id, domain or None)
        self.digest, self.user, self.ip = digest or '', user or '', ip
        self.id = None
        self.holder = holder()
        self.lost = False
        self.ended = None
        self._stop = threading.Event()
        self._keeper = None

    def start(self):
        """Take the claim and write the row. Refused 409 when a running job holds it."""
        sweep()
        try:
            self.id = ocfs2_state.start_job(self.cluster_id, self.kind, self.claim, self.holder, LEASE,
                                            domain=self.domain, digest=self.digest, started_by=self.user)
        except ocfs2_state.ClaimHeld as e:
            raise Refused(f'Another OCFS2 job runs on this {"domain" if self.domain else "cluster"} '
                          f'(job {e.job_id}); wait until it is done', 409, 'claim_held')
        self._keeper = threading.Thread(target=self._keep, daemon=True, name=f'ocfs2-lease-{self.id}')
        self._keeper.start()
        return self.id

    def _keep(self):
        while not self._stop.wait(RENEW_EVERY):
            try:
                ok = ocfs2_state.renew_lease(self.id, self.holder, LEASE)
            except Exception as e:
                log.warning(f"[OCFS2] lease of job {self.id} not renewed: {e}")
                continue
            if not ok:
                self.lost = True
                return

    def log(self, step, state, message=''):
        try:
            ocfs2_state.log_job_step(self.id, step, state, message)
        except Exception as e:
            log.warning(f"[OCFS2] job {self.id}: step {step} not logged: {e}")

    def check(self, step):
        """Raise StepFailed unless this job may write now."""
        if self.lost:
            raise nodejobs.StepFailed(step, LEASE_LOST)
        refused = write_refusal()
        if refused:
            raise nodejobs.StepFailed(step, refused.message)

    def finish(self, state, error=''):
        self._stop.set()
        if self.ended is not None:
            return False
        self.ended = state
        try:
            return ocfs2_state.finish_job(self.id, state, error)
        except Exception as e:
            log.error(f"[OCFS2] job {self.id} could not be ended ({state}): {e}")
            return False

    def row(self):
        return ocfs2_state.get_job(self.id, self.cluster_id)


def launch(run, fn, *args):
    """fn(run, *args) on a thread of its own through ha.as_job. The row ends however fn
    ends; a job that broke off is failed, never done."""
    def body(_job):
        try:
            fn(run, *args)
        except Exception as e:
            log.error(f"[OCFS2] job {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
            run.log('job', 'failed', 'The job broke off - see the PegaProx log')
            run.finish('failed', 'The job broke off - see the PegaProx log')
        finally:
            if run.ended is None:
                run.finish('failed', 'The job ended without saying how')

    job = nodejobs.Job(_board, run.kind, run.user, run.ip)
    try:
        _board.register(job, [('ocfs2', run.claim)], lambda *_c: 'An OCFS2 job of this claim runs here already')
    except nodejobs.Busy as e:
        run.finish('failed', str(e))
        raise Refused(str(e), 409, 'claim_held')
    try:
        _board.launch(job, body)
    except Exception:
        run.finish('failed', 'The job could not be started')
        raise Refused('The job could not be started', 503)
