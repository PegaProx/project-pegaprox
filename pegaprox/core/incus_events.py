# -*- coding: utf-8 -*-
"""
Incus events - Layer 5
The event stream of an Incus cluster, so a change shows before the next poll.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager: _start_events and
_stop_events are the hooks IncusCore.start() and stop() call. One socket per cluster to
GET /1.0/events?type=lifecycle,operation&all-projects=true, opened on the host the manager
talks to, or on the next of its fallback hosts when that one does not answer (rotating).
A backoff of 1 to 60 s between two tries. An event only makes the refresh steps it
concerns run sooner: polling stays the truth, and a step the loop paces (the instance list
of a large cluster) runs no more often for events than the loop lets it.

Checked against lxc/incus main (cmd/incusd/events.go, internal/server/events) and the
lab (Incus 7.0.2, 23.12.2026):

  * all-projects works for a restricted certificate too: Incus leaves out the events of
    projects it may not see. logging and network-acl are refused to it (403), so only
    lifecycle and operation are asked for
  * every event is a text message (gorilla WriteJSON, more than one frame for a large
    one) with type, timestamp, metadata, location and project
  * Incus pings every 10 s and drops a listener that leaves more than two pings unanswered;
    each write to a listener has 5 s, so the reader never waits for a refresh pass
  * an operation event carries the operation, the fds of a console or exec included on a
    server that leaks them

Only what an event says about a refresh step is kept of it (Event): the type, the
lifecycle action, the project, the operation id, class and status, and the member of a
cluster-member-* event (a cluster-member-healed one goes to the healing status, incus_ha).
The metadata of an operation is dropped on parse, websocket and token ones alike, and no
frame is logged.

PEGAPROX_INCUS_EVENTS=0 turns the listener off.
"""

import json
import os
import random
import re
import socket
import ssl
import struct
import threading
import time
from typing import NamedTuple

from pegaprox.core.incus_client import IncusCertChanged, IncusError, scrub, valid_member, valid_operation_id
from pegaprox.core.incus_console import socket_readable

EVENTS_ON = str(os.environ.get('PEGAPROX_INCUS_EVENTS', '1')).strip().lower() not in ('0', 'false', 'off', 'no')
EVENT_TYPES = 'lifecycle,operation'
OPEN_TIMEOUT = 5.0
IDLE_MAX = 30.0                 # no whole frame for this long (Incus pings every 10 s): opened again
MESSAGE_MAX = 1 << 20           # an event larger than this is none of ours: opened again
READ_PIECE = 65536
BACKOFF_MIN, BACKOFF_MAX = 1.0, 60.0
STABLE_AFTER = 60.0             # a stream that lasted this long starts the backoff over
MAX_HOSTS = 8                   # hosts one try goes through
KICK_DELAY = 0.25               # events coalesce this long before a pass
KICK_ROUND = 0.5
KICK_GIVE_UP = 10.0             # an event whose step did not run by then is left to the loop
KICK_TRIES = 3                  # passes asked for one batch of steps
EVENT_MIN_GAP = 1.0             # a step runs at most once a second for events
YIELD_EVERY = 200               # frames read before the hub gets a turn

_ACTION_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,63}\Z')
_MEMBER_SOURCE = '/1.0/cluster/members/'
_OP_CLASSES = ('task', 'websocket', 'token')
# lifecycle actions of an instance that change nothing its row shows
_QUIET_PREFIXES = ('instance-console', 'instance-exec', 'instance-file-', 'instance-log-',
                   'instance-metadata-', 'instance-snapshot-', 'instance-backup-', 'instance-agent-')
_STEPS = (('instance-', ('instances',)), ('image-', ('images',)), ('storage-pool-', ('storage',)),
          ('storage-volume-', ('storage',)), ('network-', ('storage',)), ('project-', ('storage',)),
          ('cluster-member-', ('members', 'member_state')))

_state_lock = threading.Lock()


class Event(NamedTuple):
    """What PegaProx keeps of one event: nothing of its metadata but these."""
    type: str
    action: str = ''
    project: str = ''
    op_id: str = ''
    op_class: str = ''
    status_code: int = 0
    member: str = ''                # the member a cluster-member-* event names (its source)


def parse_event(raw):
    """The Event of one message of the stream, None for one that is no event of ours
    (no JSON, another type, a bad shape)."""
    if not isinstance(raw, str) or len(raw) > MESSAGE_MAX:
        return None
    try:
        doc = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    md = doc.get('metadata') if isinstance(doc.get('metadata'), dict) else {}
    project = doc.get('project') if isinstance(doc.get('project'), str) else ''
    project = project[:64]
    etype = doc.get('type')
    if etype == 'lifecycle':
        action = md.get('action')
        if not isinstance(action, str) or not _ACTION_RE.match(action):
            return None
        # MK Dec 2026 - the source of a member event is /1.0/cluster/members/<name>; a name
        # PegaProx would not take from the member list (or one sent quoted) is none (#542)
        member = ''
        src = md.get('source')
        if action.startswith('cluster-member-') and isinstance(src, str) and src.startswith(_MEMBER_SOURCE):
            name = src[len(_MEMBER_SOURCE):]
            member = name if valid_member(name) else ''
        return Event('lifecycle', action=action, project=project, member=member)
    if etype == 'operation':
        op_id = md.get('id') if valid_operation_id(md.get('id')) else ''
        cls = md.get('class') if md.get('class') in _OP_CLASSES else ''
        code = md.get('status_code')
        code = code if isinstance(code, int) and not isinstance(code, bool) else 0
        return Event('operation', project=project, op_id=op_id, op_class=cls, status_code=code)
    return None


def steps_of(event):
    """The refresh steps an event concerns (an operation's: see _event_steps)."""
    if event.type != 'lifecycle':
        return ()
    action = event.action
    if action.startswith(_QUIET_PREFIXES):
        return ()
    for prefix, steps in _STEPS:
        if action.startswith(prefix):
            return steps
    return ()


class _StreamEnded(Exception):
    pass


class _Frames:
    """The messages of an event stream, read off its TLS socket: frames of the server are
    not masked, a ping is answered with its pong, a message holds at most MESSAGE_MAX
    bytes and a frame comes whole within IDLE_MAX. Not websocket-client's reader: that one
    takes any length a frame announces into memory."""

    def __init__(self, ws, live):
        self._ws = ws
        self._sock = ws.sock
        self._live = live
        self._buf = bytearray()
        self._due = time.monotonic() + IDLE_MAX
        try:
            self._sock.settimeout(1.0)
        except Exception:
            pass

    def _read(self, n):
        while len(self._buf) < n:
            if not self._live():
                raise _StreamEnded('stopped')
            left = self._due - time.monotonic()
            if left <= 0:
                raise _StreamEnded(f'no frame for {IDLE_MAX:.0f} s')
            try:
                if not socket_readable(self._sock, min(left, 1.0)):
                    continue
                piece = self._sock.recv(READ_PIECE)
            except (socket.timeout, ssl.SSLWantReadError):
                continue
            except (OSError, ValueError) as e:
                raise _StreamEnded(f'the connection failed ({type(e).__name__})') from None
            if not piece:
                raise _StreamEnded('the connection closed')
            self._buf += piece
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _frame(self, held):
        b0, b1 = self._read(2)
        if b0 & 0x70 or b1 & 0x80:
            raise _StreamEnded('a frame Incus does not send (reserved bits or a mask)')
        op, n = b0 & 0x0F, b1 & 0x7F
        if n == 126:
            n = struct.unpack('!H', self._read(2))[0]
        elif n == 127:
            n = struct.unpack('!Q', self._read(8))[0]
        if op >= 8 and (n > 125 or not b0 & 0x80):
            raise _StreamEnded('a control frame Incus does not send')
        if op < 8 and held + n > MESSAGE_MAX:
            raise _StreamEnded(f'a message of more than {MESSAGE_MAX} bytes')
        payload = self._read(n)
        self._due = time.monotonic() + IDLE_MAX
        return bool(b0 & 0x80), op, payload

    def message(self):
        """The next text message; None for a binary one, which Incus does not send."""
        parts, held, first = [], 0, None
        while True:
            fin, op, payload = self._frame(held)
            if op == 0x9:
                try:
                    self._ws.pong(payload)
                except Exception as e:
                    raise _StreamEnded(f'the pong failed ({type(e).__name__})') from None
                continue
            if op == 0xA:
                continue
            if op == 0x8:
                raise _StreamEnded('Incus closed the stream')
            if op not in (0x0, 0x1, 0x2) or (op == 0x0) != (first is not None):
                raise _StreamEnded('a frame out of order')
            first = op if first is None else first
            parts.append(payload)
            held += len(payload)
            if fin:
                return b''.join(parts).decode('utf-8', 'replace') if first == 0x1 else None


class _Listener:
    """The state of the events listener of one manager."""

    def __init__(self):
        self.halt = threading.Event()
        self.wake = threading.Event()
        self.lock = threading.Lock()
        self.pending = {}           # step -> [first seen, asked at or None, passes asked]
        self.connected = False
        self.host = None
        self.since = None
        self.events = 0
        self.skipped = 0
        self.opens = 0
        self.error = None           # why the last try to open failed
        self.ended = None           # why the last stream ended
        self.threads = ()

    def alive(self):
        return any(t.is_alive() for t in self.threads)


class IncusEventsMixin:
    """The events listener of an Incus cluster (see the module docstring)."""

    def _start_events(self):
        if not EVENTS_ON:
            return
        with _state_lock:
            old = getattr(self, '_events_st', None)
            if old is not None and not old.halt.is_set() and old.alive():
                return
            st = _Listener()
            self._events_st = st
        st.threads = (threading.Thread(target=self._events_run, args=(st,), daemon=True, name=f'incus-events-{self.id}'),
                      threading.Thread(target=self._events_kick, args=(st,), daemon=True,
                                       name=f'incus-events-kick-{self.id}'))
        for t in st.threads:
            t.start()

    def _stop_events(self):
        st = getattr(self, '_events_st', None)
        if st is None:
            return
        st.halt.set()
        st.wake.set()

    def events_state(self):
        """{'enabled', 'running', 'connected', 'host', 'since', 'events', 'skipped', 'opens',
        'error', 'ended'} of the listener: error why the last try to open failed, ended why the
        last stream ended."""
        st = getattr(self, '_events_st', None)
        if st is None:
            return {'enabled': EVENTS_ON, 'running': False, 'connected': False, 'host': None, 'since': None,
                    'events': 0, 'skipped': 0, 'opens': 0, 'error': None, 'ended': None}
        return {'enabled': EVENTS_ON, 'running': not st.halt.is_set() and st.alive(), 'connected': st.connected,
                'host': st.host, 'since': st.since, 'events': st.events, 'skipped': st.skipped,
                'opens': st.opens, 'error': st.error, 'ended': st.ended}

    def _events_live(self, st):
        return not st.halt.is_set() and not self.stop_event.is_set()

    # -- the stream ------------------------------------------------------------------------

    def _events_run(self, st):
        backoff, turn, first = BACKOFF_MIN, 0, True
        while self._events_live(st):
            if not (self.is_connected and self._client is not None) or self._paused():
                # the loop connects; the stream follows the manager's connection
                st.halt.wait(1.0)
                continue
            try:
                got = self._events_open(st, turn)
            except Exception as e:
                got, st.error = None, scrub(f'{type(e).__name__}: {e}')[:200]
            if got is None:
                turn += 1
                st.halt.wait(_jitter(backoff))
                backoff = min(backoff * 2, BACKOFF_MAX)
                continue
            ws, client, host, own = got
            opened = time.monotonic()
            st.connected, st.host, st.since, st.error = True, host, time.time(), None
            st.opens += 1
            if st.opens == 1:
                self.logger.info(f'Event stream open on {host}')
            if not first:
                # what happened while it was gone shows at the next pass anyway; sooner this way
                self._events_note(st, ('instances', 'operations'))
            first = False
            try:
                why = self._events_read(st, ws)
            except Exception as e:
                why = scrub(f'{type(e).__name__}: {e}')[:200]
            st.connected = False
            _close_quietly(ws)
            if own:
                client.close()
            if not self._events_live(st):
                break
            st.ended = why
            if time.monotonic() - opened >= STABLE_AFTER:
                backoff = BACKOFF_MIN
            (self.logger.info if st.opens <= 3 else self.logger.debug)(
                f'Event stream on {host} ended: {why}; opened again in about {backoff:.0f} s')
            st.halt.wait(_jitter(backoff))
            backoff = min(backoff * 2, BACKOFF_MAX)
        st.connected = False

    def _events_hosts(self, turn):
        """(client or None, host, port) to try: the manager's own client first, then the
        other hosts, from another one on each failed try."""
        client = self._client
        out = [(client, client.host, client.port)] if client is not None else []
        others = [hp for hp in self._candidates() if client is None or hp != (client.host, client.port)]
        if others:
            k = turn % len(others)
            others = others[k:] + others[:k]
        out += [(None, h, p) for h, p in others]
        return out[:MAX_HOSTS]

    def _events_open(self, st, turn):
        """(websocket, client, host, own) of a stream that opened, None when no host gave one."""
        ident = self._identity
        params = {'type': EVENT_TYPES, 'all-projects': True}
        for client, host, port in self._events_hosts(turn):
            if not self._events_live(st):
                return None
            own = client is None
            try:
                if own:
                    if not ident:
                        continue
                    client = self._client_for(ident, host, port)
                ws = client.open_events_socket(params, timeout=OPEN_TIMEOUT)
                return ws, client, host, own
            except IncusCertChanged:
                st.error = f'{host} presents another certificate'
            except IncusError as e:
                st.error = e.message
            except Exception as e:
                st.error = scrub(f'{type(e).__name__}: {e}')[:300]
            if own and client is not None:
                client.close()
        if st.error:
            self.logger.debug(f'No event stream: {st.error}')
        return None

    def _events_read(self, st, ws):
        """Read the stream until it ends; why it did."""
        frames = _Frames(ws, lambda: self._events_live(st))
        n = 0
        while True:
            try:
                raw = frames.message()
            except _StreamEnded as e:
                return str(e)
            n += 1
            if n % YIELD_EVERY == 0:
                time.sleep(0)
            event = parse_event(raw) if raw is not None else None
            raw = None
            if event is None:
                st.skipped += 1
                continue
            st.events += 1
            steps = self._event_steps(event)
            if steps:
                self._events_note(st, steps)

    def _event_steps(self, event):
        if event.type == 'lifecycle':
            if event.action == 'cluster-member-healed' and event.member:
                self._ha_note_healed(event.member)
            return steps_of(event)
        if event.op_class == 'token':
            return ()
        if event.op_id:
            with self._task_lock:
                kept = self._ops.get(event.op_id)
                followed = bool(kept and kept.get('_followed'))
            if followed:
                # its follower waits on it and sees the end at once
                return ()
        return ('operations',)

    def _events_note(self, st, steps):
        now = time.monotonic()
        with st.lock:
            for step in steps:
                if step not in st.pending and hasattr(self, f'_refresh_{step}'):
                    st.pending[step] = [now, None, 0]
        st.wake.set()

    # -- the steps they concern --------------------------------------------------------

    def _events_gap(self, step):
        """Seconds between two runs of a step for events: the loop's pace of a paced step."""
        from pegaprox.core.incus import STEP_DUTY
        gap = EVENT_MIN_GAP
        if step in self.PACED_STEPS:
            gap = max(gap, STEP_DUTY * self._step_cost.get(step, 0.0))
        return gap

    def _events_kick(self, st):
        delay = None
        while self._events_live(st):
            st.wake.wait(KICK_ROUND if delay is None else delay)
            st.wake.clear()
            if not self._events_live(st):
                break
            if not st.pending:
                delay = None
                continue
            time.sleep(KICK_DELAY)
            try:
                delay = self._events_round(st)
            except Exception as e:
                delay = None
                self.logger.debug(f'An event pass failed: {scrub(f"{type(e).__name__}: {e}")[:200]}')

    def _events_round(self, st):
        """Run what the pending steps need: a step that may run again is made due and a pass
        asked for; one that ran since, or waited too long, is done. Returns the seconds until
        the next round is wanted, None when nothing is left."""
        now = time.monotonic()
        want, next_at = False, None
        with st.lock:
            for step, entry in list(st.pending.items()):
                since, asked, tries = entry
                last = self._refreshed.get(step)
                if (asked is not None and last is not None and last >= asked) or now - since > KICK_GIVE_UP \
                        or tries >= KICK_TRIES:
                    del st.pending[step]
                    continue
                if asked is None:
                    ready = None if last is None else last + self._events_gap(step)
                    if ready is not None and ready > now:
                        # the loop's pace: not before then, or not at all for events
                        if ready - since <= KICK_GIVE_UP:
                            next_at = ready if next_at is None else min(next_at, ready)
                        else:
                            del st.pending[step]
                        continue
                    self.invalidate(step)
                    entry[1] = now
                entry[2] += 1
                want = True
        if want and self.is_connected:
            self.refresh_cache()
        if want:
            return KICK_ROUND
        return None if next_at is None else max(0.05, next_at - time.monotonic())


def _jitter(seconds):
    return seconds * random.uniform(0.8, 1.2)


def _close_quietly(ws):
    try:
        ws.send_close()
    except Exception:
        pass
    try:
        ws.shutdown()
    except Exception:
        pass
