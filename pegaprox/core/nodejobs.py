# -*- coding: utf-8 -*-
"""Commands on the nodes of a cluster, and the background jobs that run them - MK Nov 2026

What a feature needs that changes nodes one step at a time, so that it does not have to
reach into another feature's module for it (the QDevice setup, core/qnetd.py, uses all
of it):

  NodeShell   one SSH login to a node through the manager's own connection code. Every
              command runs as root, directly or through `sudo -n` (never with a
              password), and has one deadline for the whole of it. Past the deadline
              the answer is rc 124: a failure like any other exit that is not 0.
  per_node    the same call on many shells, FANOUT at a time (run_per_node of
              utils/concurrent.py), within a budget for all of them.
  Job, Board  a job with its step log, and the claims it holds while it runs. A claim
              is (scope, key), a cluster or a host; a job takes all of its claims or
              none, under the board's one lock, so two jobs never hold the same one.
  digest      the sha256 of a plan in one canonical JSON form: the run is held to the
              digest of the plan the admin read and agreed to.

Jobs and claims live in this process only; a restart forgets them.
"""

import hashlib
import hmac
import json
import logging
import math
import re
import shlex
import socket
import threading
import time
import uuid
from datetime import datetime, timezone

from pegaprox.utils.ssh import login_uid, read_capped

log = logging.getLogger(__name__)

FANOUT = 8                         # logins and commands at the same time, per cluster
NODE_TIMEOUT = 60
NODE_OUT_MAX = 256 * 1024
NODE_ERR_MAX = 16 * 1024
# what `id -u` of a login may print, a banner of its ~/.bashrc in front: one cut short
# ends in read_capped's marker, never in the uid
UID_OUT_MAX = 16 * 1024
BUDGET_MAX = 1800                  # one fan-out, however many nodes
KEEP_SECONDS = 6 * 3600
KEEP_FINISHED = 50
LOG_MAX = 3000
MESSAGE_MAX = 500
JOB_ID_RE = re.compile(r'^[0-9a-f]{16}\Z')
DIGEST_RE = re.compile(r'^[0-9a-f]{64}\Z')


class NodeError(Exception):
    """A node PegaProx cannot run a command on, or a command that failed there."""


class Busy(Exception):
    pass


class StepFailed(Exception):
    def __init__(self, step, message):
        super().__init__(message)
        self.step, self.message = step, message


def short(text, limit=300):
    """One line of remote text for a log or an answer."""
    text = ' '.join(str(text or '').split())
    return text[:limit]


# ---------------------------------------------------------------------------
# what never goes into a step log
# ---------------------------------------------------------------------------

HIDDEN = '***'
_PEM_KEY_RE = re.compile(r'-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----.*?'
                         r'(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----|\Z)', re.S)
# base64, also wrapped into lines: a key or a bundle a command printed. Not what a reader
# needs and only looks alike: hex (a hash, a WWID) and paths, where every few letters
# come with a slash and base64 has one in 64
_BLOB_RE = re.compile(r'[A-Za-z0-9+/]{40,}(?:\s+[A-Za-z0-9+/]{40,})*={0,2}')
_HEX_RE = re.compile(r'[0-9A-Fa-f]*')
BLOB_MIN = 200


def _blob(m):
    text = m.group(0)
    chars = ''.join(text.split()).rstrip('=')
    if len(chars) < BLOB_MIN or _HEX_RE.fullmatch(chars) or chars.count('/') * 10 > len(chars) \
            or not (re.search('[A-Z]', chars) and re.search('[a-z]', chars)):
        return text
    return '[blob]'


def scrub(text, secrets=()):
    """`text` with every one of `secrets`, a PEM private key and a long run of base64
    taken out."""
    text = str(text or '')
    for s in sorted({s for s in secrets if s}, key=len, reverse=True):
        text = text.replace(s, HIDDEN)
    text = _PEM_KEY_RE.sub('[private key]', text)
    return _BLOB_RE.sub(_blob, text)


def _folded(secrets):
    # a secret with a space or a line break in it, as short() hands it on: one space
    return set(secrets) | {' '.join(s.split()) for s in secrets}


def _log_text(message, secrets, limit):
    # once more after the whitespace is folded, as the log line has it: a secret with a
    # space in it may have come as two lines
    return scrub(short(scrub(message, secrets), 1 << 30), _folded(secrets))[:limit]


def _hide_in(value, secrets):
    """`value` with every one of `secrets` replaced in the texts it holds, also inside
    dicts and lists. The values themselves only, not the key and blob patterns of
    scrub(): a certificate a kind of job shows besides its log stays readable."""
    if isinstance(value, str):
        for s in sorted({s for s in secrets if s}, key=len, reverse=True):
            value = value.replace(s, HIDDEN)
        return value
    if isinstance(value, dict):
        return {k: _hide_in(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_hide_in(v, secrets) for v in value]
    return value


# ---------------------------------------------------------------------------
# commands on a node
# ---------------------------------------------------------------------------

def _deadline(timeout):
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) \
            or not math.isfinite(timeout) or timeout <= 0:
        raise ValueError('a command needs a deadline in seconds above 0')
    return float(timeout)


def exec_bounded(client, cmd, data, timeout, limit):
    """(rc, out, err) of one command over SSH, with a deadline for the whole of it. The
    channel timeout only bounds each read: a host that drips its answer a byte at a time
    would hold the caller (a job and its claims, the status lock of a host) as long as it
    liked. At the deadline the channel is closed and socket.timeout raised.

    The deadline starts before the exec request: paramiko waits for the server's answer
    to it without any timeout, so a server that never gives one is only stopped by
    closing the login itself, and with it anything else that runs on that login. A read
    that broke off is no answer either, whatever exit status follows it."""
    deadline = _deadline(timeout)
    fired = threading.Event()
    held = {'chan': None}

    def cut():
        fired.set()
        target = held['chan'] if held['chan'] is not None else client
        try:
            target.close()
        except Exception:
            pass
    timer = threading.Timer(max(1.0, deadline), cut)
    timer.daemon = True
    timer.start()
    broke, fed = [], []
    try:
        try:
            stdin, stdout, stderr = client.exec_command(cmd, timeout=timeout)
        except Exception:
            if fired.is_set():
                raise socket.timeout(f'no answer within {timeout} s')
            raise
        held['chan'] = stdout.channel
        try:
            if data:
                stdin.write(data)
                stdin.flush()
        except (OSError, EOFError) as e:
            # MK Dec 2026 - a script that got half its input may still exit 0: that is no
            # answer to what was sent
            fed.append(e)
        try:
            stdin.channel.shutdown_write()
        except Exception:
            pass
        # stderr drained beside stdout: both share the channel's window, and a command that
        # fills it with stderr first would wait for a reader of stderr while this one waits
        # for the end of stdout, until the deadline
        box = {}
        drain = threading.Thread(target=lambda: box.setdefault('err', read_capped(stderr, NODE_ERR_MAX,
                                                                                  cut=broke)),
                                 daemon=True, name='node-stderr')
        drain.start()
        out = read_capped(stdout, limit, cut=broke)
        # the deadline closes the channel, which ends this read as well
        drain.join(max(1.0, deadline) + 5)
        err = box.get('err', '')
        rc = stdout.channel.recv_exit_status()
    finally:
        timer.cancel()
    if fired.is_set() or (broke and isinstance(broke[0], socket.timeout)):
        raise socket.timeout(f'no answer within {timeout} s')
    if broke:
        raise ConnectionError(f'the answer broke off ({type(broke[0]).__name__})')
    if fed:
        raise ConnectionError(f'the input did not reach the command ({type(fed[0]).__name__})')
    return rc, out, err


class NodeShell:
    """One SSH login to a node through the manager's own connection code (its credentials,
    the pinned host key, the IPv6 address handling and the HA transport guard), with
    stdin. Commands run as root: directly, or with `sudo -n` for a non-root login."""

    def __init__(self, mgr, node):
        self.node = node
        ip = mgr.member_node_ip(node)
        if not ip:
            raise NodeError(f'node {node}: no address of it answers')
        failure = {}
        # the node goes along: where one address of node_endpoints stands for several
        # nodes, it picks the port and the password of this one
        client = mgr._ssh_connect(ip, retries=2, retry_delay=1.0, connect_timeout=15, failure=failure,
                                  node=node)
        if client is None:
            raise NodeError(f"node {node}: PegaProx cannot log in over SSH "
                            f"({failure.get('kind') or 'failed'})")
        self._client = client
        # whether commands go through sudo -n hangs on this answer: one that cannot be
        # read is no reason to guess either way
        try:
            rc, out, _e = self._exec('id -u', None, 15, UID_OUT_MAX)
        except Exception as e:
            self.close()
            why = 'no answer within 15 s' if isinstance(e, socket.timeout) else type(e).__name__
            raise NodeError(f'node {node}: the SSH login runs no command ({why})')
        except BaseException:
            # a gevent Timeout of the caller is no Exception: nobody holds this shell yet,
            # so the login would stay open behind the caller's back
            self.close()
            raise
        # a banner of ~/.bashrc may come first: login_uid reads past it
        uid = login_uid(out)
        if rc != 0 or uid is None:
            self.close()
            raise NodeError(f'node {node}: which user the SSH login is cannot be told (id -u)')
        self._prefix = '' if int(uid) == 0 else 'sudo -n '

    def _exec(self, cmd, data, timeout, limit):
        return exec_bounded(self._client, cmd, data, timeout, limit)

    def run(self, script, data=None, timeout=NODE_TIMEOUT, limit=NODE_OUT_MAX):
        """(rc, out, err) of a bash script as root. The script carries no secret: whatever
        is secret comes as `data` on stdin. rc 124 when the deadline passed, 255 when the
        login broke; output past `limit` ends in read_capped's truncation marker."""
        try:
            return self._exec(f"{self._prefix}bash -c {shlex.quote(script)}", data, timeout, limit)
        except socket.timeout:
            return 124, '', f'no answer within {timeout} s'
        except Exception as e:
            return 255, '', f'{type(e).__name__}'

    def close(self):
        try:
            self._client.close()
        except Exception:
            pass


def open_shell(mgr, node):
    return NodeShell(mgr, node)


def budget(count, each):
    """Seconds for `count` calls of up to `each` seconds, FANOUT at a time."""
    return min(BUDGET_MAX, max(1, math.ceil(count / FANOUT)) * (each + 5))


def per_node(shells, fn, each=NODE_TIMEOUT):
    """{node: result or None} of fn(shell) on every shell, FANOUT at a time. None is a
    node that gave no answer within the budget: a failure, though not proof that nothing
    happened there, since its command runs on to its own deadline."""
    from pegaprox.utils.concurrent import run_per_node
    if not shells:
        return {}
    return run_per_node({n: (lambda _n, s=s: fn(s)) for n, s in shells.items()},
                        max_concurrent=FANOUT, timeout=budget(len(shells), each))


def open_shells(mgr, nodes, opener=None):
    """({node: shell}, {node: error}) for the nodes, opened FANOUT at a time. `opener`
    (mgr, node) -> shell, open_shell by default."""
    from pegaprox.utils.concurrent import run_per_node
    opener = opener or open_shell
    lock = threading.Lock()
    kept, fan = {}, {'over': False}

    def one(node):
        try:
            shell = opener(mgr, node)
        except NodeError as e:
            return str(e)
        except Exception as e:
            return f'node {node}: {type(e).__name__}'
        if shell is None:
            return f'node {node}: no SSH login'
        with lock:
            if not fan['over']:
                kept[node] = shell
                return shell
        # the fan-out gave up on this node already: nobody would ever close this login
        close_all({node: shell})
        return None
    got = run_per_node({n: one for n in nodes}, max_concurrent=FANOUT, timeout=budget(len(nodes), 60))
    with lock:
        fan['over'] = True
        shells = dict(kept)
    errors = {}
    for n in nodes:
        if n not in shells:
            r = got.get(n)
            errors[n] = r if isinstance(r, str) and r else f'node {n}: no SSH login in time'
    return shells, errors


def close_all(shells):
    for s in (shells or {}).values():
        try:
            s.close()
        except Exception:
            pass


def _answered(r):
    return isinstance(r, (tuple, list)) and len(r) == 3 and type(r[0]) is int


def all_ok(job, cid, step, results, nodes, what):
    """Log `what` for every one of `nodes`, or raise StepFailed unless each of them
    answered rc 0. No answer (the deadline, the budget, a broken login) fails like an
    exit that is not 0, and so does a step with no node at all."""
    if not nodes:
        raise StepFailed(step, f'{what}: no node to run it on')
    bad = []
    for n in nodes:
        r = results.get(n) if isinstance(results, dict) else None
        if r is None:
            bad.append(f'{n}: no answer in time')
        elif not _answered(r):
            bad.append(f'{n}: no usable answer')
        elif r[0] != 0:
            bad.append(f'{n}: {short(r[2] or r[1], 200) or f"exit {r[0]}"}')
    if bad:
        raise StepFailed(step, f"{what} failed on " + '; '.join(bad))
    job.log(cid, step, 'ok', f"{what}: {len(nodes)} node(s)")


# ---------------------------------------------------------------------------
# the plan an admin agrees to
# ---------------------------------------------------------------------------

def digest(body):
    """sha256 hex of `body` in one canonical JSON form."""
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(',', ':')).encode('utf-8')).hexdigest()


def same_digest(current, agreed):
    """Whether `agreed` is a digest at all and the one of the plan as it reads now."""
    return isinstance(agreed, str) and bool(DIGEST_RE.match(agreed)) and isinstance(current, str) \
        and hmac.compare_digest(current, agreed)


# ---------------------------------------------------------------------------
# jobs
# ---------------------------------------------------------------------------

class Job:
    """One job of a board: its step log and what it claimed. Its fields change under the
    board's lock, which log() and view() take as well."""

    def __init__(self, board, kind, user, ip):
        self.id = uuid.uuid4().hex[:16]
        self.kind = kind
        self.user, self.ip = user, ip
        self.state = 'running'                # running | done | failed | partial
        self.error = ''
        self.created, self.finished = time.time(), None
        self.steps = []
        self.claims = ()
        self._lock = board.lock
        self._secrets = set()

    def hide(self, *values):
        """Texts that never show in the view of this job, whatever message carries them
        (a password, a CHAP secret). Hide a value before anything can log it: the lines
        already in the log are gone over again, but one cut at MESSAGE_MAX may hold a
        part of it that no longer matches."""
        with self._lock:
            self._secrets.update(v for v in values if isinstance(v, str) and v)
            for s in self.steps:
                s['message'] = _log_text(s['message'], self._secrets, MESSAGE_MAX)

    def log(self, cid, step, state, message=''):
        with self._lock:
            if len(self.steps) < LOG_MAX:
                self.steps.append({'at': datetime.now(timezone.utc).isoformat(timespec='seconds'),
                                   'cluster_id': cid, 'step': step, 'state': state,
                                   'message': _log_text(message, self._secrets, MESSAGE_MAX)})

    def _more(self):
        """What a kind of job adds to its view (a copy); called under the lock. The hidden
        values are taken out of its texts afterwards, nothing else is."""
        return {}

    def view(self):
        with self._lock:
            hidden = _folded(self._secrets)
            out = {'id': self.id, 'kind': self.kind, 'user': self.user, 'state': self.state,
                   'error': scrub(self.error, hidden) if self.error else self.error,
                   'created_at': datetime.fromtimestamp(self.created, timezone.utc).isoformat(timespec='seconds'),
                   'finished_at': datetime.fromtimestamp(self.finished, timezone.utc).isoformat(
                       timespec='seconds') if self.finished else None,
                   'steps': [dict(s) for s in self.steps]}
            more = self._more()
            out.update(_hide_in(more, hidden) if hidden else more)
            return out


def _claim(c):
    if not (isinstance(c, tuple) and len(c) == 2 and isinstance(c[0], str) and c[0]
            and c[1] not in (None, '')):
        raise ValueError(f'a claim is (scope, key), not {c!r}')
    return c


class Board:
    """The jobs of one feature on this instance, and the claims they hold."""

    def __init__(self, name):
        self.name = name                     # for the log, the thread and ha.as_job
        self.lock = threading.Lock()
        self._jobs = {}
        self._claims = {}                    # (scope, key) -> job id

    def _prune_locked(self, now):
        over = sorted((j for j in self._jobs.values() if j.state != 'running'),
                      key=lambda j: j.finished or j.created)
        for j in over[:max(0, len(over) - KEEP_FINISHED)]:
            self._jobs.pop(j.id, None)
        for j in list(self._jobs.values()):
            if j.state != 'running' and now - (j.finished or j.created) > KEEP_SECONDS:
                self._jobs.pop(j.id, None)

    def register(self, job, claims, refuse):
        """Take the job in with its claims, all of them or none: Busy(refuse(scope, key))
        for the first one another job holds. A job that claims nothing is refused, it
        would run alongside anything."""
        claims = [_claim(c) for c in claims]
        if not claims:
            raise ValueError('a job claims at least one thing')
        with self.lock:
            self._prune_locked(time.time())
            for c in claims:
                if c in self._claims:
                    raise Busy(refuse(*c))
            for c in claims:
                self._claims[c] = job.id
            job.claims = tuple(claims)
            self._jobs[job.id] = job
        return job

    def release(self, job):
        with self.lock:
            for c in job.claims:
                if self._claims.get(c) == job.id:
                    self._claims.pop(c, None)

    def holder(self, *claims):
        """The job holding the first of `claims` that is held, or None."""
        with self.lock:
            for c in claims:
                jid = self._claims.get(c)
                if jid:
                    return self._jobs.get(jid)
            return None

    def get(self, job_id):
        with self.lock:
            return self._jobs.get(job_id) if isinstance(job_id, str) else None

    def jobs(self):
        with self.lock:
            self._prune_locked(time.time())
            return sorted(self._jobs.values(), key=lambda j: j.created, reverse=True)

    def launch(self, job, fn, *args):
        """fn(job, *args) on a thread of its own, through ha.as_job. The claims go when it
        ends, however it ends; a job that did not come back from fn is not done."""
        from pegaprox.core import ha

        def run():
            returned = False
            try:
                fn(job, *args)
                returned = True
            except Exception as e:
                log.error(f"[{self.name}] job {job.id} broke off: {type(e).__name__}: {e}", exc_info=True)
                with self.lock:
                    job.state, job.error = 'failed', 'The job broke off - see the PegaProx log'
            finally:
                with self.lock:
                    if job.state == 'running':
                        job.state = 'done' if returned else 'failed'
                        if not returned:
                            job.error = job.error or 'The job was cut off'
                    job.finished = time.time()
                self.release(job)
        try:
            threading.Thread(target=ha.as_job(run, f'{self.name} {job.kind} {job.id}'), daemon=True,
                             name=f'{self.name}-{job.kind}-{job.id}').start()
        except Exception:
            # no thread, no job: its claims would hold the cluster until the next restart
            with self.lock:
                job.state, job.error = 'failed', 'The job could not be started'
                job.finished = time.time()
            self.release(job)
            raise

    def clear(self):
        with self.lock:
            self._jobs.clear()
            self._claims.clear()
