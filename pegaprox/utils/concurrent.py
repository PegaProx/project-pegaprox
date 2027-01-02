# -*- coding: utf-8 -*-
"""
PegaProx Concurrency Helpers - Layer 2
"""

import os
import time
import logging
import contextlib
from typing import Dict

GEVENT_AVAILABLE = False
GEVENT_PATCHED = False
GEVENT_POOL = None

# NS 2026-06-05 — env-tunable (was hard 50). Default raised to 100 now that
# managers reuse keep-alive sessions (#528): the fd pressure that forced 100→50
# on the old fresh-session-per-call model is gone since connections are pooled.
_NODE_POOL_SIZE = int(os.environ.get('PEGAPROX_NODE_POOL_SIZE', '100'))
try:
    from gevent.pool import Pool as GeventPool
    GEVENT_POOL = GeventPool(size=_NODE_POOL_SIZE)
    GEVENT_AVAILABLE = True
    # Check if gevent has actually monkey-patched the socket module
    import gevent.monkey
    GEVENT_PATCHED = gevent.monkey.is_module_patched('socket')
except ImportError:
    pass

def get_paramiko():
    """lazy import for paramiko, its optional"""
    # MK: paramiko takes forever to import so we only do it when needed
    try:
        import paramiko
        return paramiko
    except ImportError:
        return None


# ============================================
# Concurrent API Helpers - added late 2025
# Use gevent pool for parallel requests when available
# MK: This made the dashboard like 5x faster, totally worth it
# ============================================

def _carried(tasks):
    """The tasks of a fan-out with what the caller may send to a cluster (#625): in an
    automatic group a step confirmed here goes on in each task. The tasks themselves
    anywhere else."""
    from pegaprox.core import ha   # here: this layer is imported before core
    if not ha.guard_on():
        return tasks
    return [ha.carry(task) for task in tasks]


def yield_to_hub():
    """Let the other greenlets of this thread run. MK Oct 2026 - for a long loop of plain
    Python in a request: on the hub it holds every other request, event stream and console
    of the process until it is through (and the HA lease renewal with them), so it lets
    them in between its steps. Nothing where this thread has no hub (a pool thread).

    A millisecond, not sleep(0) or idle(): sleep(0) comes straight back before the loop looks
    at its timers and sockets (a ranking that yielded that way still held them almost a
    second), and idle() waits for a loop with nothing pending, which a busy one never is.
    A timer makes the loop go round once and always comes back."""
    try:
        from gevent import getcurrent, sleep
        from gevent._hub_local import get_hub_if_exists
    except ImportError:
        return
    hub = get_hub_if_exists()
    if hub is not None and getcurrent() is not hub:
        sleep(0.001)


def clock_now():
    """Bring the loop's clock up to now before a wait with a timeout. MK Dec 2026 - gevent
    times a timer from when its loop last read the clock, and a greenlet that ran plain
    Python for a while never let it read again: a fan-out after such a stretch got a timeout
    that had already run out by that much and came back empty (seen on a busy CI runner,
    where the stretch was a few seconds of test setup)."""
    try:
        from gevent._hub_local import get_hub_if_exists
    except ImportError:
        return
    hub = get_hub_if_exists()
    if hub is not None:
        try:
            hub.loop.update_now()
        except Exception:
            pass


# MK Jan 2027 - bodies sent as they are read (a file, MultipartEncoder, a generator): an upload
# takes as long as its size does, so it keeps the per-read timeout alone
_SENT_WHOLE = (str, bytes, bytearray, dict, list, tuple)


def _whole_answer_seconds(call):
    """connect plus read timeout of a requests call with the keyword arguments `call`, None
    where the call keeps its per-read timeout alone (see whole_answer_deadline)"""
    limit = call.get('timeout')
    parts = limit if isinstance(limit, tuple) else (limit, limit)
    body = call.get('data')
    if (not GEVENT_PATCHED or call.get('stream') or len(parts) != 2
            or not all(isinstance(t, (int, float)) and not isinstance(t, bool) and t > 0 for t in parts)
            or (body is not None and not isinstance(body, _SENT_WHOLE))):
        return None
    return float(sum(parts))


@contextlib.contextmanager
def whole_answer(url, **call):
    """The one requests call in the block, to `url` with the keyword arguments `call` (its
    timeout= at least), under the deadline whole_answer_deadline gives a session's calls:
    for a call of the module (requests.post) or of a session made for it alone, which has
    no request() to wrap. Left as they were: the same calls as there."""
    total = _whole_answer_seconds(call)
    if total is None:
        yield
        return
    import gevent
    import requests
    clock_now()
    whole = gevent.Timeout(total)
    whole.start()
    try:
        yield
    except gevent.Timeout as fired:
        if fired is not whole:
            raise
        from urllib.parse import urlsplit
        raise requests.exceptions.ReadTimeout(
            f'{urlsplit(str(url)).hostname} sent no complete answer within {total:g} s') from None
    finally:
        whole.close()


def whole_answer_deadline(request):
    """`request` (a Session.request) with one deadline for the complete answer of a call: its
    connect plus its read timeout. requests counts the timeout anew for each read from the
    socket, so a peer that let one byte out every few seconds never ran out of it and held
    its caller, a background loop of every tenant or a request slot, for as long as it liked.
    Past the deadline the call ends as a ReadTimeout, as one to a peer that says nothing.
    Left as it was: a stream (its reader sets the pace), an upload read from a file or an
    iterator, a call without a numeric timeout, and a process without gevent, where no timer
    stops a blocked read. A timer of the caller's own passes through."""
    def bounded(method, url, *args, **kwargs):
        if args:
            return request(method, url, *args, **kwargs)
        with whole_answer(url, **kwargs):
            return request(method, url, **kwargs)
    return bounded


def bound_whole_answers(session):
    """whole_answer_deadline on every call of `session`. A stand-in without request() is
    left as it is, as _refuse_redirects leaves it."""
    request = getattr(session, 'request', None)
    if request is not None:
        session.request = whole_answer_deadline(request)
    return session


class _LoopRound:
    """When the loop of one hub last came back from polling its sockets and timers: a
    check watcher notes it once a round, whichever greenlets ran in between."""

    def __init__(self, loop):
        self.at = time.monotonic()
        self._watcher = loop.check(ref=False)
        self._watcher.start(self._note)

    def _note(self):
        self.at = time.monotonic()


def hub_held():
    """Seconds since the loop of this thread's hub last went round: how long all of its
    greenlets together have kept it, not the caller alone. MK Jan 2027 - for a caller that
    reads from a client who can keep data waiting (queued requests, a chunked body, the
    frames of a websocket): a read finds it there and never waits, and no other greenlet
    runs until the client stops. One clock for all of them, so many such clients cannot
    add up their shares. 0.0 where the thread has no hub; the first call on a hub starts
    the watcher.

    Under libev a round is noted before the greenlets it woke run, under libuv after
    them, so there a first read after a quiet spell looks held: a turn that was not
    needed, never one skipped that was."""
    try:
        from gevent._hub_local import get_hub_if_exists
    except ImportError:
        return 0.0
    hub = get_hub_if_exists()
    if hub is None:
        return 0.0
    noted = getattr(hub, '_pegaprox_round', None)
    if noted is None:
        noted = hub._pegaprox_round = _LoopRound(hub.loop)
    return time.monotonic() - noted.at


class HubTurns:
    """yield_to_hub() from a loop at most every `every` seconds: a step costs a clock read,
    a turn a millisecond, so a loop of a thousand quick steps does not pay a second for it
    and none holds the hub much longer than `every` plus one step."""

    def __init__(self, every=0.02):
        import time
        self._clock = time.monotonic
        self.every, self.last = every, self._clock()

    def take(self):
        if self._clock() - self.last >= self.every:
            yield_to_hub()
            self.last = self._clock()


def run_concurrent(tasks: list, timeout: float = 30.0) -> list:
    """Run tasks concurrently with gevent pool"""
    # NS: chatgpt helped with this one, i was mass confused about greenlets
    # TODO: maybe add retry logic? - MK
    #
    # MK 2026-05-31 — CRITICAL FIX. The original check `if GEVENT_POOL and
    # GEVENT_AVAILABLE` was always-False on entry: gevent.pool.Pool overrides
    # __bool__ to len() == 0. So every call silently fell through to the
    # sequential branch from day one. The "5x faster" comment above was
    # aspiration, not reality. Switching to `is not None` actually wires up
    # the parallel path the helper was designed for.
    if not tasks:
        return []
    tasks = _carried(tasks)

    if GEVENT_POOL is not None and GEVENT_AVAILABLE:
        # Use gevent pool for concurrent execution
        try:
            greenlets = [GEVENT_POOL.spawn(task) for task in tasks]
            # Wait for all with timeout
            from gevent import joinall
            clock_now()
            joinall(greenlets, timeout=timeout)

            # Capture whatever finished within `timeout` (an unfinished greenlet isn't
            # successful() → None) BEFORE reaping, so the result never depends on kill timing.
            results = []
            for g in greenlets:
                try:
                    results.append(g.value if g.successful() else None)
                except Exception as e:
                    logging.error(f"Concurrent task failed: {e}")
                    results.append(None)

            # #777 (Frisch12) — reap stragglers. joinall returns at `timeout` but leaves any
            # unfinished greenlets RUNNING in the shared GEVENT_POOL; their results are already
            # discarded above, yet each keeps holding a pool slot, so every later fan-out through
            # this pool (including ones issued from request handlers) queues behind work nobody will
            # read — until the pool is full and the whole instance stalls. The caller has given up at
            # `timeout`, so kill the unfinished ones and hand their slots back.
            for g in greenlets:
                if not g.ready():
                    g.kill(block=False)
            return results
        except Exception as e:
            logging.error(f"Concurrent execution failed: {e}")
            # Fall through to sequential execution
    
    # Fallback: sequential execution (when gevent not available)
    results = []
    for task in tasks:
        try:
            results.append(task())
        except Exception as e:
            logging.error(f"Task failed: {e}")
            results.append(None)
    return results


def run_concurrent_dict(tasks: dict, timeout: float = 30.0) -> dict:
    """same as run_concurrent but takes/returns a dict of {key: callable} -> {key: result}"""
    if not tasks:
        return {}
    
    keys = list(tasks.keys())
    callables = [tasks[k] for k in keys]
    results = run_concurrent(callables, timeout)
    
    return dict(zip(keys, results))


# MK: exponential backoff helper for retryable SSH/API ops
# used by predictive analysis engine and cross-cluster sync
def retry_with_backoff(fn, max_retries=3, base_delay=0.5, jitter=True):
    """Retry a callable with exponential backoff. Returns (success, result)."""
    import time, random
    last_err = None
    for attempt in range(max_retries):
        try:
            result = fn()
            return True, result
        except Exception as e:
            last_err = e
            delay = base_delay * (2 ** attempt)
            if jitter:
                delay += random.uniform(0, delay * 0.3)
            # NS: don't log first attempt failure, its noisy
            if attempt > 0:
                logging.debug(f"retry_with_backoff attempt {attempt+1}/{max_retries}: {e}")
            time.sleep(delay)
    return False, last_err


# NS Apr 2026 — SSH-aware multi-node fanout for big clusters (15+ nodes).
# Bounded concurrency so we don't open 30 simultaneous SSH connections (which
# triggers AccountLockFailures on hardened nodes — we hit this on ESXi already).
#
# CRITICAL: This helper is for NEW multi-node fanouts only (custom-scripts on
# many nodes, hardening-multi, compliance-dashboard backend aggregation).
# HA SSH paths (HA monitor, fence operations, evacuation) MUST NOT go through
# this — they have their own latency requirements and bypass any throttle.
# That's why it lives next to run_concurrent and not in ssh.py.
#
# Uses gevent pool (size-bounded) when gevent is available, otherwise falls
# back to a thread pool with a Semaphore.
def run_per_node(node_callables, max_concurrent=8, timeout=120, whole=False):
    """Fan out per-node callables with bounded concurrency.

    Args:
        node_callables: dict {node_name: callable(node_name) -> any}
        max_concurrent: hard ceiling on parallel SSH workers (default 8).
            Tuned conservatively — going higher than 8 risks per-host SSH
            rate-limits on busier nodes. Per-cluster, NOT global.
        timeout: per-task wall-clock timeout in seconds.
        whole: the timeout bounds the whole fan-out instead (a read with a
            deadline). A job whose slot comes after it is not started (None).

    Returns:
        dict {node_name: result_or_None}. Failed/timed-out tasks return None,
        the exception is logged at debug level.
    """
    if not node_callables:
        return {}
    node_callables = dict(zip(node_callables, _carried(list(node_callables.values()))))
    # Cap concurrency at the lesser of node count and max_concurrent
    n = len(node_callables)
    workers = max(1, min(int(max_concurrent), n))
    end = time.monotonic() + timeout if whole else None

    # Path 1: gevent pool — preferred since pegaprox is gevent-monkey-patched
    if GEVENT_AVAILABLE:
        try:
            from gevent.pool import Pool as GP
            jobs = {}
            if whole:
                # MK Nov 2026 - Pool.spawn blocks while every slot is busy, so the join below only
                # began once the last job had a slot and the timeout cut off the final wave alone.
                # Here they all start at once and queue for a slot; one that gets it too late
                # does nothing
                from gevent import spawn
                from gevent.lock import Semaphore
                gate = Semaphore(workers)

                def _slot(node, fn):
                    with gate:
                        return None if time.monotonic() >= end else _run_node_safe(node, fn)
                for node, fn in node_callables.items():
                    jobs[node] = spawn(_slot, node, fn)
            else:
                pool = GP(size=workers)
                for node, fn in node_callables.items():
                    # bind node name into the closure so the callable receives it
                    jobs[node] = pool.spawn(_run_node_safe, node, fn)
            from gevent import joinall
            clock_now()
            joinall(list(jobs.values()), timeout=max(end - time.monotonic(), 0) if whole else timeout)
            # #777 — NB: deliberately NOT reaping stragglers here. run_per_node uses a LOCAL,
            # bounded pool (not the shared GEVENT_POOL that caused the outage), so a straggler
            # can't exhaust the request pool; and some callers (multi_sdn writes) do remote
            # mutations under this fan-out where a GreenletExit mid-write could orphan objects
            # the atomic rollback can't see. A straggler here just completes or times out on its
            # own SSH/TCP deadline. The shared-pool reap lives in run_concurrent above.
            results = {}
            for node, g in jobs.items():
                try:
                    results[node] = g.value if g.successful() else None
                except Exception as e:
                    logging.debug(f"run_per_node[{node}] failed: {e}")
                    results[node] = None
            return results
        except Exception as e:
            logging.warning(f"run_per_node gevent path failed, falling back: {e}")

    # Path 2: stdlib threading + Semaphore — fallback when gevent isn't available
    import threading
    sem = threading.BoundedSemaphore(workers)
    results = {}
    threads = []
    lock = threading.Lock()

    def _worker(node, fn):
        with sem:
            r = None if whole and time.monotonic() >= end else _run_node_safe(node, fn)
        with lock:
            results[node] = r

    for node, fn in node_callables.items():
        t = threading.Thread(target=_worker, args=(node, fn), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=max(end - time.monotonic(), 0) if whole else timeout)
    # Any thread still alive after timeout → that node is None. With a deadline the answer is
    # a copy: a straggler writes into results, the caller's dict stays as it was handed out
    with lock:
        out = dict(results) if whole else results
    for node in node_callables:
        out.setdefault(node, None)
    return out


def _run_node_safe(node, fn):
    """Internal wrapper: invoke fn(node), swallow exceptions, return result or None."""
    try:
        return fn(node)
    except Exception as e:
        logging.debug(f"_run_node_safe[{node}] exception: {e}")
        return None
