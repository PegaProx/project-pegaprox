# -*- coding: utf-8 -*-
"""The jobs that write to OCFS2 nodes: claim, lease and step log - MK Nov 2026

A job is a row of ocfs2_jobs (core/ocfs2_state.py) first and a thread second. The row holds
the claim, one per domain (or per cluster while it has no domain yet): a second job on the
same claim is refused for as long as the row says running, on this instance and on any
other that shares the table. The row's lease is pushed out every RENEW_EVERY seconds while
the job runs; a job whose lease ran out (the process died, the instance failed over) is
marked interrupted by sweep() and never picked up again. What it left on the nodes is what
the next plan reads.

A job checks before each write that it may still write: its row still says running, held
by this process and within its lease (read from the table, not taken from memory), this
instance is the active one, and ocfs2_enabled is on. The switch is read three times in
all - for the plan, at the POST, and here before the first writing step.

A command on a node runs on after the keeper stops: to its deadline while this process
lives, and on the node until it ends there. So before each command a step sends through the
job's node logins the lease is pushed out to cover that deadline (Run.cover; the read-only
looks of a recheck go without it); a job whose keeper gave up, or whose process died,
keeps its claim until whatever it sent is over, and the sweep only hands the claim on
after that.

The thread itself runs on a nodejobs.Board, so it goes through ha.as_job like the QDevice
setup; the board's claim is a copy of the row's and only keeps this process from starting
the thread twice.
"""

import logging
import math
import os
import socket
import threading
import time

from pegaprox.core import ha, nodejobs, ocfs2_state

log = logging.getLogger(__name__)

LEASE = 300
RENEW_EVERY = 60
# on top of a command's deadline: the login and the start of the script on the node, and
# the whole seconds the lease is counted in
COVER_MARGIN = 60
FINISH_TRIES = 3
FINISH_PAUSE = 1
VIEW_KEYS = ('id', 'kind', 'state', 'error', 'created_at', 'finished_at', 'started_by', 'steps')
LIST_MAX = 50

SWITCHED_OFF = ('Creating and changing OCFS2 datastores is switched off on this server '
                '(Settings, OCFS2 datastores)')
STANDBY = 'This is a standby instance: the active one changes the OCFS2 domains'
LEASE_LOST = 'This job no longer holds its lease (another instance took over or marked it interrupted)'
LEASE_UNREAD = 'Whether this job still holds its lease could not be read; it writes nothing more'
# one command held back: the job goes on where its steps allow it, the next command tries again
LEASE_NOT_PUSHED = "The job's lease could not be pushed out over the command's deadline"

# the jobs that change the heartbeat regions of a domain on running nodes or in the rows
REGION_KINDS = frozenset(('domain-create', 'datastore-create', 'datastore-import', 'datastore-delete',
                          'heartbeat-add', 'heartbeat-release', 'regions-apply'))

_board = nodejobs.Board('ocfs2')
# the deadline of a command a job of a process that is gone may still run (sweep()); the
# status loop sweeps again once it is past
_orphan_due = [None]

# the clocks of the keeper and of finish(); the tests set them
_mono = time.monotonic
_sleep = time.sleep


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


def _pid_gone(pid):
    """Whether no process has the id `pid` on this host; one this process cannot signal is
    there. A pid a new process took over reads as there, and its job waits for its lease."""
    if pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except (PermissionError, OSError):
        return False
    return False


def sweep(now=None, cluster_id=None):
    """Mark every running job whose lease ran out interrupted, and have the status loop look
    at its domain at its next tick: the last look still says its change is under way, and
    from now on it is unfinished. A job this host ran in a process that is gone (PegaProx
    restarted) ends at once, unless a command it sent may still run on a node: then at that
    command's deadline. cluster_id: the jobs of that cluster only (a route of one cluster).
    Never raises."""
    host = holder().rsplit(':', 1)[0]
    try:
        orphans, due = ocfs2_state.interrupt_orphans(host, _pid_gone, now, cluster_id=cluster_id)
        # the deadline the ticks wait for is the one of every cluster: a sweep of one cluster
        # only brings it forward
        if cluster_id is None:
            _orphan_due[0] = due
        elif due is not None and (_orphan_due[0] is None or due < _orphan_due[0]):
            _orphan_due[0] = due
    except Exception as e:
        log.warning(f"[OCFS2] jobs of a process that is gone could not be marked: {e}")
        orphans = []
    for jid in orphans:
        log.warning(f"[OCFS2] job {jid} ran in a PegaProx process that is gone and is interrupted; nothing resumes it")
    try:
        gone = ocfs2_state.interrupt_expired(now, cluster_id=cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] jobs with a lapsed lease could not be marked: {e}")
        gone = []
    for jid in gone:
        log.warning(f"[OCFS2] job {jid} lost its lease and is interrupted; nothing resumes it")
    gone = orphans + gone
    for jid in gone:
        try:
            row = ocfs2_state.get_job(jid)
            if row and row.get('domain'):
                from pegaprox.background import ocfs2_health
                ocfs2_health.look_soon(row['cluster_id'], row['domain'])
        except Exception as e:
            log.warning(f"[OCFS2] job {jid}: no look asked for after it was interrupted: {e}")
    return gone


def orphan_due(now=None):
    """Whether a job of a process that is gone waits for a command deadline that is past now:
    the status loop then sweeps at its next tick, not at its next cycle."""
    due = _orphan_due[0]
    return due is not None and due < int(time.time() if now is None else now)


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
        # the deadlines of the commands out on nodes now, so that cover_until says when the
        # last of them is over and not the longest one the job ever sent
        self._out, self._out_lock, self._out_seq = {}, threading.Lock(), 0
        # the tokens whose command gave no answer: kept until their deadline (keep_cover)
        self._kept = set()
        self._cover_lock = threading.RLock()
        # the command a thread let out last: a fan-out covers each node on its own thread
        self._mine = threading.local()

    def start(self):
        """Take the claim and write the row. Refused 409 when a running job holds it."""
        sweep()
        try:
            self.id = ocfs2_state.start_job(self.cluster_id, self.kind, self.claim, self.holder, LEASE,
                                            domain=self.domain, digest=self.digest, started_by=self.user)
        except ocfs2_state.ClaimHeld as e:
            raise Refused(f'Another OCFS2 job runs on this {"domain" if self.domain else "cluster"} '
                          f'(job {e.job_id}); wait until it is done', 409, 'claim_held')
        try:
            self._keeper = threading.Thread(target=self._keep, daemon=True, name=f'ocfs2-lease-{self.id}')
            self._keeper.start()
        except Exception as e:
            # MK Dec 2026 - no keeper, no runner: the row would sit on its claim until its
            # lease ran out, as launch() would not let it
            log.error(f"[OCFS2] job {self.id}: its lease keeper did not start: {type(e).__name__}: {e}")
            self._end_row('failed', 'The job could not be started')
            self.ended = 'failed'
            raise Refused('The job could not be started', 503) from e
        return self.id

    def _keep(self):
        renewed = _mono()
        while not self._stop.wait(RENEW_EVERY):
            try:
                ok = ocfs2_state.renew_lease(self.id, self.holder, LEASE)
            except Exception as e:
                log.warning(f"[OCFS2] lease of job {self.id} not renewed: {e}")
                # by the next try the lease may have run out and the claim gone to another job
                if _mono() - renewed >= LEASE - RENEW_EVERY:
                    log.warning(f"[OCFS2] job {self.id} could not renew its lease for too long; it stops writing")
                    self.lost = True
                    return
                continue
            if not ok:
                self.lost = True
                return
            renewed = _mono()

    def log(self, step, state, message=''):
        try:
            ocfs2_state.log_job_step(self.id, step, state, message)
        except Exception as e:
            log.warning(f"[OCFS2] job {self.id}: step {step} not logged: {e}")

    def check(self, step):
        """Raise StepFailed unless this job may write now: its row is running, held by this
        process and within its lease, then the switch and the role."""
        if not self.lost:
            try:
                row = ocfs2_state.get_job(self.id, self.cluster_id)
            except Exception as e:
                log.warning(f"[OCFS2] job {self.id}: its row could not be read before {step}: {e}")
                raise nodejobs.StepFailed(step, LEASE_UNREAD)
            # the keeper may not have noticed yet: a sweep, another holder, a lease run out
            if row is None or row.get('state') != 'running' or row.get('holder') != self.holder \
                    or not (row.get('lease_until') or 0) > time.time():
                self.lost = True
        if self.lost:
            raise nodejobs.StepFailed(step, LEASE_LOST)
        refused = write_refusal()
        if refused:
            raise nodejobs.StepFailed(step, refused.message)

    def cover(self, seconds):
        """None when a command that may run `seconds` on a node can go out now, else why not.
        The lease is pushed out first to run at least that long plus COVER_MARGIN. A row this
        job positively lost marks it lost, as check() does; one that could not be written to
        stops the command and decides nothing more."""
        if self.lost:
            return LEASE_LOST
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) \
                or seconds <= 0:
            return 'A command without a deadline is never sent'
        need = math.ceil(seconds) + COVER_MARGIN
        if need > ocfs2_state.LEASE_MAX:
            return f'A command that may run {math.ceil(seconds)} s outlasts any lease of a job; it is not sent'
        # MK Dec 2026 - the token and its write under one lock with uncover(): an uncover that
        # worked out "nothing out" could otherwise write its 0 over this command's deadline
        with self._cover_lock:
            with self._out_lock:
                self._out_seq += 1
                token = self._out_seq
                self._out[token] = int(time.time()) + need
            try:
                ok = ocfs2_state.renew_lease(self.id, self.holder, need, cover=True)
            except Exception as e:
                log.warning(f"[OCFS2] job {self.id}: lease not pushed out before a command: {e}")
                self.uncover(token)
                return LEASE_NOT_PUSHED
            if not ok:
                self.lost = True
                self.uncover(token)
                return LEASE_LOST
        self._mine.token = token
        return None

    def take_cover(self):
        """The token of the command this thread's last cover() let out, once; None for none."""
        token = getattr(self._mine, 'token', None)
        self._mine.token = None
        return token

    def uncover(self, token):
        """A command cover() let out is over on its node: cover_until falls back to the deadline
        of the ones still out, 0 with none, so that a restart in between lets the job go at once
        (interrupt_orphans). A write that fails leaves the later deadline; the sweep waits for it."""
        with self._cover_lock:
            with self._out_lock:
                if self._out.pop(token, None) is None:
                    return
                left = max(self._out.values(), default=0)
            if self.lost or self.id is None:
                return
            try:
                ocfs2_state.set_cover(self.id, self.holder, left)
            except Exception as e:
                log.warning(f"[OCFS2] job {self.id}: the end of a command not written: {e}")

    def keep_cover(self, token):
        """A command cover() let out whose end on the node is not known (no answer in time, a
        login that broke): its deadline stays in cover_until, and the claim stays with this job
        until then, also once the job has ended (finish)."""
        with self._out_lock:
            if token in self._out:
                self._kept.add(token)

    def _still_out(self):
        """The deadline of the last command this job let out that may still run on a node, 0
        when none may."""
        now = int(time.time())
        with self._out_lock:
            last = max(self._out.values(), default=0)
        return last if last > now else 0

    def finish(self, state, error=''):
        """End the row in `state`, once. A write that fails is tried again a few times: a job
        that is over must not sit on its claim until the lease runs out and then read
        interrupted. Then the status loop looks at the domain again."""
        self._stop.set()
        if self.ended is not None:
            return False
        self.ended = state
        try:
            # MK Dec 2026 - a command the job got no answer to may run on to its deadline: the
            # job ends now, its claim only then, so the next job's commands cannot overlap it
            hold = 0 if self.lost or self.id is None else self._still_out()
            if hold:
                self.log('end', 'running', f'A command on a node gave no answer and may still run: the claim stays '
                                           f'with this job until its deadline, {hold - int(time.time())} s from now')
            return self._end_row(state, error, hold)
        finally:
            if self.domain:
                # the status of the domain is the look from before the job
                try:
                    from pegaprox.background import ocfs2_health
                    ocfs2_health.look_soon(self.cluster_id, self.domain)
                except Exception as e:
                    log.warning(f"[OCFS2] job {self.id}: no look asked for after it: {e}")

    def _end_row(self, state, error, hold=0):
        for attempt in range(1, FINISH_TRIES + 1):
            try:
                return ocfs2_state.finish_job(self.id, state, error, cover_until=hold)
            except Exception as e:
                log.error(f"[OCFS2] job {self.id} could not be ended ({state}), try {attempt}: {e}")
            # a write that raised may have gone through all the same
            try:
                row = self.row()
            except Exception:
                row = None
            if row is not None and row.get('state') != 'running':
                return row.get('state') == state
            if attempt < FINISH_TRIES:
                _sleep(FINISH_PAUSE * attempt)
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


def run_inline(run, fn, *args):
    """fn(run, *args) on the calling thread, for a caller that waits for the job anyway (the
    leave inside an evacuation). The row ends the way launch() ends it; returns the state it
    ended in."""
    try:
        fn(run, *args)
    except Exception as e:
        log.error(f"[OCFS2] job {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        run.log('job', 'failed', 'The job broke off - see the PegaProx log')
        run.finish('failed', 'The job broke off - see the PegaProx log')
    finally:
        if run.ended is None:
            run.finish('failed', 'The job ended without saying how')
    return run.ended
