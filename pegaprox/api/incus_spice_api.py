# -*- coding: utf-8 -*-
"""The SPICE console of an Incus VM - MK Dec 2026

Incus support, phase 3b (#542). Under /api/clusters/<cluster_id>:

  open_session          POST .../incus/vms/<vmid>/spice-session {"force": true|false}: a
                        session id of PegaProx (32 random bytes), bound to the account, the
                        session or API token it signed in with, the cluster and the VM. The
                        page connects its first channel within SESSION_FIRST_CONNECT (60 s).
                        Never a secret of Incus
  incus_spice_channel   the socket .../incus/spice/<sid>/ws on the sock of api/realtime.py,
                        one per SPICE channel. It answers the subprotocol binary:
                        spice-html5 opens new WebSocket(uri, 'binary'), and Chrome drops a
                        socket whose answer lacks it

The channels of one session:
  * the first is the main channel (its SPICE link message says which). It takes the
    session's one console hold (utils/realtime.hold_console) and SPICE_CHANNELS of the
    INCUS_RELAYS_MAX relays the terminals count as well (api/incus_console_api.py): a
    SPICE console is that many relays, 12 by default, so 64 leave room for five. Then the
    manager opens the vga console (core/incus_spice.py open_spice: the POST, control) and
    the channel's socket to fd 0. Incus is asked nothing before the main channel came
  * any other comes once the main channel is up, a second main channel never, and
    SPICE_CHANNELS at most in all (QEMU listed 10 for the lab's VM, inputs last)
  * each relays binary messages both ways, FRAME_MAX (1 MiB) each
  * the main channel ends the session: when the page closes it, when Incus ends the console,
    on a failed re-check (every 30 s, _RecheckedConsole of api/vms.py), after SPICE_IDLE
    seconds without a byte on any channel, when the session or token it was opened under
    ends (end_session_channels, the re-check) and when the instance shuts down. Control
    goes first (a control left open holds the console lock, the text console's as well),
    then every channel, then each page socket with the close code of why (CLOSE_*)

In this order on every channel: a standby that serves no users refuses first; the session
id; the account read anew from its own row, its session or token alive, _console_authz
(cluster and vm.console on the VM) and the caller of the policy; then the link message.
force (take over a console another client holds, the text console as well) is an admin's.
The page's URL holds the session id and nothing else (spice-html5 prints it on errors), no
secret of the Incus operation reaches a page, a log, the audit or a task.

Each route lives under /api/clusters/<cluster_id>, so the route gate of
core/incus_routes.py refuses it on an Incus cluster until it is listed there.
"""

import logging
import secrets
import threading
import time

from flask import Blueprint, has_request_context, jsonify, request

from pegaprox.api import incus_console_api as relays
from pegaprox.api.realtime import sock
from pegaprox.core import ha
from pegaprox.core.incus_console import BUSY
from pegaprox.core.incus_spice import FRAME_MAX, SPICE_MAIN, SpiceClosed, link_message
from pegaprox.utils.auth import require_auth
from pegaprox.utils.realtime import _env_count
from pegaprox.utils.sanitization import sanitize_log_message as _sl

bp = Blueprint('incus_spice', __name__)

ONLY_ON_INCUS = {'error': 'Only available on an Incus cluster', 'code': 'ONLY_ON_INCUS'}
SOCKET_ENDPOINT = '__flask_sock.incus_spice_channel'
SUBPROTOCOL = 'binary'

# channels of one session, and as many of INCUS_RELAYS_MAX it takes: the lab's VM linked 10,
# and a cap of 8 left its keyboard (inputs links last) dead
SPICE_CHANNELS = _env_count('PEGAPROX_INCUS_SPICE_CHANNELS', 12)
# seconds without a byte on any channel of a session; Incus has no idle limit of its own
SPICE_IDLE = _env_count('PEGAPROX_INCUS_SPICE_IDLE', 1800)
SESSION_FIRST_CONNECT = 60.0
LINK_WAIT = 10.0                # the link message comes as the page's socket opens
LINK_MAX = 4096
SESSIONS_PER_USER = 8           # waiting or open, per account
SESSIONS_MAX = 256
PAGES_SETTLE = 3.0              # the main channel waits this long for the others to go

# how a page socket is closed, for the page to tell the cases apart
CLOSE_ENDED = 1000              # the console ended: the page closed it, or Incus did
CLOSE_NOT_SPICE = 1003          # text, or a first message that is no SPICE link
CLOSE_REFUSED = 1008            # no such session, no right, a channel out of order
CLOSE_TOO_BIG = 1009
CLOSE_FAILED = 1011             # Incus failed or refused the console
CLOSE_TRY_LATER = 1013          # the relays or the consoles of this instance are taken
CLOSE_IDLE = 4408
CLOSE_BUSY = 4409               # another client holds the console: an admin may take it over

UNKNOWN_SESSION = 'This console session is unknown or has expired - open the console again'
# a close reason holds 123 bytes: every text a page socket is closed with stays below 120
RELAYS_FULL_ERROR = ('No room for a SPICE console: it takes {need} of the {max} Incus relays, {free} are free '
                     '(PEGAPROX_INCUS_RELAYS_MAX)')
NOT_SPICE = 'Not a SPICE channel'
NO_SPICE = 'Incus closed the display at once - SPICE may not be available on the host of VM {vmid}'
HUNG_UP = 'The console was hung up: its session ended or opened too many consoles'

_sessions = {}
_sessions_lock = threading.Lock()


class _SpiceSubprotocols:
    """What simple-websocket answers among the subprotocols a client asks for (the
    subprotocols of SOCK_SERVER_OPTIONS): binary on the SPICE socket only, and on every
    other socket what was there before, none by default. Asked with the request of the
    handshake in context."""

    def __init__(self, others=None):
        self._others = [others] if isinstance(others, str) else list(others or ())

    def __bool__(self):
        return True

    def __iter__(self):
        return iter(self._others)

    def __contains__(self, name):
        if has_request_context() and request.endpoint == SOCKET_ENDPOINT:
            return name == SUBPROTOCOL
        return name in self._others


def _answer_binary(state):
    # MK Dec 2026 - when sock.init_app registers the sockets, after api/__init__.py set the
    # options of every socket: the SPICE socket's subprotocol goes in, nothing else changes
    opts = state.app.config.setdefault('SOCK_SERVER_OPTIONS', {})
    if isinstance(opts, dict) and not isinstance(opts.get('subprotocols'), _SpiceSubprotocols):
        opts['subprotocols'] = _SpiceSubprotocols(opts.get('subprotocols'))


class SpiceSession:
    """One console of one page: what the session id stands for, the channels that came,
    the console Incus opened for the main one, and why it ended."""

    def __init__(self, sid, *, auth, bound, username, cluster_id, vmid, force):
        self.sid = sid
        self.auth = auth            # who, as resolve_authz_user and _RecheckedConsole read it
        self.bound = bound          # {'sid', 'token_id'}: what it was opened under
        self.username = username
        self.cluster_id = cluster_id
        self.vmid = vmid
        self.force = force
        self.created = time.monotonic()
        self.last = self.created    # the last byte either way on any channel
        self.lock = threading.Lock()
        self.main = False           # the main channel came
        self.console = None         # core/incus_spice.py SpiceConsole, once it opened
        self.ended = None           # (close code, why) once it ended
        self.pages = []             # the page sockets of its channels
        self.channels = 0           # channels let in, the main one included
        self.hold = None            # key of its console hold
        self.reserved = 0           # relays it holds

    def __repr__(self):
        return (f'SpiceSession({self.cluster_id}/{self.vmid} of {self.username}, {self.channels} channels, '
                f'{"ended" if self.ended else "open"})')

    def end(self, code, why):
        """End it, the first call wins: the console closes (control first), and each
        channel closes its page with (code, why) once its relay sees it. True for the call
        that ended it."""
        with self.lock:
            if self.ended is not None:
                return False
            self.ended = (code, why)
            console = self.console
        if console is not None:
            console.close(why)
        return True

    def hang_up(self):
        """End it from outside, without blocking (utils/realtime holds its lock): the end of
        the session it was opened under, or a console over the cap of that session."""
        from pegaprox.utils.realtime import _hang_up
        with self.lock:
            if self.ended is None:
                self.ended = (CLOSE_ENDED, HUNG_UP)
            console, pages = self.console, list(self.pages)
        if console is not None:
            console.hang_up()
        for ws in pages:
            _hang_up(ws)


def sessions_open():
    with _sessions_lock:
        return len(_sessions)


def _prune(now):
    """Drop the sessions that ended and those whose page never came. With _sessions_lock."""
    for sid in [k for k, s in _sessions.items()
                if s.ended is not None or (not s.main and now - s.created > SESSION_FIRST_CONNECT)]:
        del _sessions[sid]


def _sessions_full(username, locked=False):
    """The answer for one more session of `username` where there is no room, else None.
    locked: _sessions_lock is held."""
    if not locked:
        with _sessions_lock:
            return _sessions_full(username, locked=True)
    _prune(time.monotonic())
    mine = sum(1 for s in _sessions.values() if s.username == username)
    if mine >= SESSIONS_PER_USER:
        return jsonify({'error': f'This account has {mine} SPICE consoles open or opening - close one of them first',
                        'code': 'INCUS_SPICE_SESSIONS'}), 429
    if len(_sessions) >= SESSIONS_MAX:
        return jsonify({'error': 'Too many SPICE consoles are opening on this instance - try again in a moment',
                        'code': 'INCUS_SPICE_SESSIONS'}), 503
    return None


def _session_for(sid, cluster_id):
    with _sessions_lock:
        s = _sessions.get(sid) if isinstance(sid, str) else None
    if s is None or s.cluster_id != cluster_id or s.ended is not None:
        return None
    if not s.main and time.monotonic() - s.created > SESSION_FIRST_CONNECT:
        return None
    return s


def _forget(session):
    with _sessions_lock:
        if _sessions.get(session.sid) is session:
            del _sessions[session.sid]


def _reserve_relays(n):
    """n of INCUS_RELAYS_MAX at once, or none."""
    got = 0
    while got < n and relays._claim_relay():
        got += 1
    if got == n:
        return True
    for _ in range(got):
        relays._release_relay()
    return False


def _relays_full():
    free = max(0, relays.INCUS_RELAYS_MAX - relays.relays_open())
    return RELAYS_FULL_ERROR.format(need=SPICE_CHANNELS, max=relays.INCUS_RELAYS_MAX, free=free)


def _decide(session):
    """What a channel asks of the account before it opens, and the main channel every 30 s:
    (True, None), (False, why), or (None, why) when it cannot be told right now (twice in a
    row is a no for the re-check, at once for a new channel)."""
    from pegaprox.api.realtime import _credential_alive
    from pegaprox.api.vms import _console_authz
    from pegaprox.core.incus_policy import caller_of, caller_refusal

    def decide(user):
        if not user:
            return None, 'account not readable'
        alive = _credential_alive(session.bound)
        if alive is None:
            return None, 'its session or API token could not be read'
        if not alive:
            return False, 'its session or API token ended'
        ok, why = _console_authz(user, session.cluster_id, session.vmid, 'qemu', by_session=True)
        if not ok:
            return False, why
        if caller_refusal(caller_of(user, session.cluster_id), session.cluster_id) is not None:
            return False, 'no caller'
        if not ha.consoles_here():
            return False, 'consoles are not served here any more'
        return True, None
    return decide


def _refuse(ws, code, why):
    try:
        ws.close(reason=code, message=str(why)[:120])
    except Exception:
        pass


def _audit(session, cluster_name):
    from pegaprox.utils.audit import get_client_ip, log_audit
    try:
        log_audit(session.username, 'vm.console',
                  f'SPICE console opened: qemu/{session.vmid}{" (taken over)" if session.force else ""}',
                  ip_address=get_client_ip(), cluster=cluster_name or session.cluster_id,
                  cluster_id=session.cluster_id)
    except Exception as e:
        logging.warning(f'[INCUS-SPICE] the console of {_sl(session.cluster_id)}/{session.vmid} was not audited: '
                        f'{type(e).__name__}')


# -- the session ---------------------------------------------------------------------------

@bp.route('/api/clusters/<cluster_id>/incus/vms/<int:vmid>/spice-session', methods=['POST'])
@require_auth()
def open_session(cluster_id, vmid):
    """Open the graphical (SPICE) console of an Incus VM: the session its channels connect to

    Body (optional): {"force": true} takes over the console another client holds, the
    text console included; an admin's only (403 INCUS_ADMIN_ONLY). Asked before anything
    is opened: vm.console on the VM (403), a VM that runs (409 INCUS_NOT_RUNNING; 400 for a
    container), room for one SPICE console among the relays of this instance (503
    INCUS_RELAYS_FULL: one takes PEGAPROX_INCUS_SPICE_CHANNELS of
    PEGAPROX_INCUS_RELAYS_MAX), at most 8 sessions waiting or open per account (429). 409
    HA_STANDBY on a standby that serves no users.

    The answer: {"session": the session id, "path": the socket of its channels
    (/api/clusters/<id>/incus/spice/<session>/ws, subprotocol binary), "expires_in": the
    seconds within which the first (main) channel has to connect, "channels": how many
    channels it takes}. The console itself opens on Incus once the main channel connects;
    a console another client holds closes that channel with 4409.
    """
    from pegaprox.api.ha import standby_console_refusal
    from pegaprox.api.helpers import check_cluster_access, get_connected_manager, incus_failed, \
        incus_missing, is_incus
    from pegaprox.api.vms import _console_authz
    from pegaprox.core.incus_policy import caller_of
    from pegaprox.globals import cluster_managers
    from pegaprox.utils.auth import request_credential, resolve_authz_user

    # #625 - keyboard and mouse of a guest open where consoles do, before anything is asked
    refused = standby_console_refusal()
    if refused:
        return refused
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    mgr = cluster_managers.get(cluster_id)
    if mgr is None:
        return jsonify({'error': 'Cluster not found'}), 404
    if not is_incus(mgr):
        return jsonify(ONLY_ON_INCUS), 400
    _mgr, err = get_connected_manager(cluster_id)
    if err:
        return err
    check = getattr(mgr, 'spice_check', None)
    if not callable(check) or not callable(getattr(mgr, 'open_spice', None)):
        return incus_missing()
    session = getattr(request, 'session', None) or {}
    user = resolve_authz_user(session)
    if not user:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401
    allowed, _why = _console_authz(user, cluster_id, vmid, 'qemu')
    if not allowed:
        return jsonify({'error': 'Permission denied: no access to this VM', 'code': 'INSUFFICIENT_PERMISSIONS'}), 403
    body = request.get_json(silent=True)
    if body is None:
        body = {}
    if not isinstance(body, dict) or not isinstance(body.get('force', False), bool):
        return jsonify({'error': 'The body is {"force": true|false} or nothing', 'code': 'INVALID_BODY'}), 400
    force = body.get('force', False)
    username = user.get('username') or session.get('user') or ''
    full = _sessions_full(username)
    if full:
        return full
    caller = caller_of(user, cluster_id)
    no = check(vmid, caller=caller, force=force)
    if no:
        return incus_failed(no)
    if relays.relays_open() + SPICE_CHANNELS > relays.INCUS_RELAYS_MAX:
        return jsonify({'error': _relays_full(), 'code': 'INCUS_RELAYS_FULL'}), 503
    sid_of, token_id = request_credential()
    spice = SpiceSession(secrets.token_urlsafe(32),
                         auth={'user': username, 'role': session.get('role'),
                               'api_token': bool(session.get('api_token')), 'sid': sid_of},
                         bound={'sid': sid_of, 'token_id': token_id},
                         username=username, cluster_id=cluster_id, vmid=vmid, force=force)
    with _sessions_lock:
        full = _sessions_full(username, locked=True)
        if not full:
            _sessions[spice.sid] = spice
    if full:
        return full
    return jsonify({'success': True, 'session': spice.sid,
                    'path': f'/api/clusters/{cluster_id}/incus/spice/{spice.sid}/ws',
                    'expires_in': int(SESSION_FIRST_CONNECT), 'channels': SPICE_CHANNELS})


# -- the channels --------------------------------------------------------------------------

@sock.route('/api/clusters/<cluster_id>/incus/spice/<sid>/ws')
def incus_spice_channel(ws, cluster_id, sid):
    """One SPICE channel of the console of an Incus VM, relayed to Incus

    The socket of a session open_session made (its "path"), subprotocol binary, one per
    channel: the main one first, then those its server lists. Binary messages only. The
    close code says why it ended: 1000 ended, 1003 not SPICE, 1008 refused, 1009 a message
    over 1 MiB, 1011 Incus failed, 1013 no room on this instance, 4408 idle, 4409 another
    client holds the console, 4429 the account holds too many consoles.
    """
    from pegaprox.api.helpers import is_incus
    from pegaprox.api.vms import STANDBY_CONSOLE_ERROR
    from pegaprox.globals import cluster_managers
    from pegaprox.utils.auth import resolve_authz_user

    # #625 - before the session is looked at, and long before anything goes to Incus
    if not ha.consoles_here():
        return _refuse(ws, CLOSE_REFUSED, STANDBY_CONSOLE_ERROR)
    session = _session_for(sid, cluster_id)
    if session is None:
        return _refuse(ws, CLOSE_REFUSED, UNKNOWN_SESSION)
    ok, why = _decide(session)(resolve_authz_user(session.auth))
    if not ok:
        logging.info(f"[INCUS-SPICE] a channel of {_sl(cluster_id)}/{session.vmid} refused for "
                     f"'{_sl(session.username)}': {why}")
        return _refuse(ws, CLOSE_REFUSED, 'Permission denied')
    mgr = cluster_managers.get(cluster_id)
    if mgr is None or not is_incus(mgr) or not callable(getattr(mgr, 'open_spice', None)):
        return _refuse(ws, CLOSE_REFUSED, 'Cluster not found')
    first, kind = _link(ws)
    if kind is None:
        return _refuse(ws, CLOSE_NOT_SPICE, NOT_SPICE)
    main, no = _admit(session, ws, kind)
    if no:
        return _refuse(ws, *no)
    chan = None
    try:
        if main:
            no = _open_main(session, mgr)
            if no:
                session.end(*no)
                return _refuse(ws, *no)
        try:
            chan = session.console.add_channel()
        except SpiceClosed:
            if main:
                session.end(CLOSE_FAILED, 'Incus did not open the display channel')
            return _refuse(ws, *(session.ended or (CLOSE_FAILED, 'Incus did not open the channel')))
        _relay(session, ws, chan, first, main)
    finally:
        _leave(session, ws, chan, main)


def _link(ws):
    """(the bytes, channel type) of the link message the page sends first, within
    LINK_WAIT; (None, None) for anything else."""
    end = time.monotonic() + LINK_WAIT
    buf = b''
    while len(buf) < 22:
        left = end - time.monotonic()
        if left <= 0:
            return None, None
        try:
            msg = ws.receive(timeout=left)
        except Exception:
            return None, None
        if msg is None:
            if getattr(ws, 'connected', False):
                continue
            return None, None
        if not isinstance(msg, (bytes, bytearray)) or len(buf) + len(msg) > LINK_MAX:
            return None, None
        buf += bytes(msg)
    got = link_message(buf)
    return (buf, got[0]) if got else (None, None)


def _admit(session, ws, kind):
    """(True for the main channel, None) of a channel the session takes, or (None, (close
    code, why))."""
    with session.lock:
        if session.ended is not None:
            return None, (CLOSE_REFUSED, UNKNOWN_SESSION)
        if kind == SPICE_MAIN:
            if session.main:
                return None, (CLOSE_REFUSED, 'This console has its main channel already')
            if time.monotonic() - session.created > SESSION_FIRST_CONNECT:
                return None, (CLOSE_REFUSED, UNKNOWN_SESSION)
            session.main = True
        elif not session.main or session.console is None:
            return None, (CLOSE_REFUSED, 'The main channel of this console is not open')
        if session.channels >= SPICE_CHANNELS:
            return None, (CLOSE_REFUSED, f'A SPICE console takes {SPICE_CHANNELS} channels at most '
                                         f'(PEGAPROX_INCUS_SPICE_CHANNELS)')
        session.channels += 1
        session.pages.append(ws)
    return kind == SPICE_MAIN, None


def _open_main(session, mgr):
    """The main channel came: the session's console hold, its relays, then the console on
    Incus. None, or the (close code, why) it was refused with; what it took is given back
    where the session unwinds (_leave)."""
    from pegaprox.api.vms import _console_full
    from pegaprox.core.federation import LeaseRefused
    from pegaprox.core.incus_policy import caller_of
    from pegaprox.utils.auth import resolve_authz_user
    from pegaprox.utils.realtime import hold_console

    key, room = hold_console(session.username, session.hang_up, sid=session.bound.get('sid'),
                             token_id=session.bound.get('token_id'))
    if key is None:
        why, code = _console_full(room)
        return code, why
    session.hold = key
    if not _reserve_relays(SPICE_CHANNELS):
        logging.warning(f'[INCUS-SPICE] refused a console - {relays.relays_open()} of '
                        f'{relays.INCUS_RELAYS_MAX} Incus relays are open (PEGAPROX_INCUS_RELAYS_MAX)')
        return CLOSE_TRY_LATER, _relays_full()
    session.reserved = SPICE_CHANNELS
    caller = caller_of(resolve_authz_user(session.auth), session.cluster_id)
    try:
        console, err = mgr.open_spice(session.vmid, caller=caller, force=session.force)
    except (ha.NoLease, LeaseRefused):
        return CLOSE_TRY_LATER, 'This instance may not reach the cluster right now (no lease), try again in a moment'
    except Exception as e:
        console, err = None, {'error': f'Could not open the console ({type(e).__name__})', 'http_status': 500}
    if err:
        logging.info(f"[INCUS-SPICE] the console of {_sl(session.cluster_id)}/{session.vmid} for "
                     f"'{_sl(session.username)}' did not open: {_sl(str(err.get('error'))[:200])}")
        if err.get('code') == BUSY:
            return CLOSE_BUSY, err.get('error') or 'Another client holds this console'
        status = err.get('http_status') or 500
        return (CLOSE_FAILED if status >= 500 else CLOSE_REFUSED), err.get('error') or 'Could not open the console'
    with session.lock:
        gone = session.ended is not None
        if not gone:
            session.console = console
    if gone:
        console.close('hung up')
        return session.ended
    _audit(session, getattr(getattr(mgr, 'config', None), 'name', None))
    logging.info(f"[INCUS-SPICE] console of {_sl(session.cluster_id)}/{session.vmid} opened for "
                 f"'{_sl(session.username)}'{' (taken over)' if session.force else ''}")
    return None


def _relay(session, ws, chan, first, main):
    """Move the channel both ways until either side or the session ends, then close the
    page's socket with why. The main channel watches the session as well: the re-check,
    the idle limit and the console Incus ends."""
    from pegaprox.api.vms import _RecheckedConsole
    from pegaprox.core.db import get_db
    from pegaprox.utils.realtime import _leave_request_pool

    # a console leaves the request pool once it is signed in (#777), on the budgets above
    _leave_request_pool()
    # the relay reads nothing from the database, see _vnc_relay
    get_db().release_connection()
    page = ws
    if main:
        page = _RecheckedConsole(ws, session.auth, _decide(session),
                                 lambda _w: session.end(CLOSE_REFUSED, 'Permission denied'))
    try:
        chan.send(first)
        why = _pump(session, page, chan, main)
    except SpiceClosed as e:
        why = ('incus', str(e))
    if main:
        side, text = why
        if side == 'page':
            session.end(CLOSE_ENDED, 'The page closed the console')
        elif side == 'incus' and chan.received == 0:
            # the main channel never had an answer: no SPICE behind it
            session.end(CLOSE_FAILED, NO_SPICE.format(vmid=session.vmid))
        elif side == 'incus':
            session.end(CLOSE_ENDED, 'The console ended')
        else:
            session.end(*text)
    code, text = session.ended or _own_end(why)
    _refuse(ws, code, text)


def _own_end(why):
    side, text = why
    if side in ('incus', 'page'):
        return CLOSE_ENDED, 'The channel ended'
    return text


def _pump(session, page, chan, main):
    """Relay until something ends: ('page', why), ('incus', why), or ('close', (code,
    why)) for an end of its own (text, a message too big, idle, the console gone)."""
    import gevent
    state = {'on': True, 'why': None}

    def stop(why):
        if state['why'] is None:
            state['why'] = why
        state['on'] = False

    def incus_to_page():
        try:
            while state['on'] and session.ended is None:
                try:
                    data = chan.recv(1.0)
                except SpiceClosed as e:
                    return stop(('incus', str(e)))
                if data:
                    session.last = time.monotonic()
                    page.send(data)
        except Exception as e:
            stop(('page', type(e).__name__))
        finally:
            state['on'] = False

    reader = gevent.spawn(incus_to_page)
    try:
        while state['on'] and session.ended is None:
            if main:
                ended = _main_ends(session)
                if ended:
                    stop(('close', ended))
                    break
            try:
                msg = page.receive(timeout=1)
            except ConnectionAbortedError:
                # the re-check said no: the session ended with it
                stop(('close', session.ended or (CLOSE_REFUSED, 'Permission denied')))
                break
            except Exception as e:
                stop(('page', type(e).__name__))
                break
            if msg is None:
                if getattr(page, 'connected', False):
                    continue
                stop(('page', 'the page closed it'))
                break
            if not isinstance(msg, (bytes, bytearray)):
                stop(('close', (CLOSE_NOT_SPICE, NOT_SPICE)))
                break
            if len(msg) > FRAME_MAX:
                stop(('close', (CLOSE_TOO_BIG, f'A message of more than {FRAME_MAX >> 20} MiB')))
                break
            session.last = time.monotonic()
            try:
                chan.send(msg)
            except SpiceClosed as e:
                stop(('incus', str(e)))
                break
    finally:
        state['on'] = False
        try:
            reader.kill(block=True, timeout=2)
        except Exception:
            pass
    return state['why'] or ('close', session.ended or (CLOSE_ENDED, 'The console ended'))


def _main_ends(session):
    """(close code, why) when the session has to end now, else None."""
    console = session.console
    if console is not None and console.ended is not None:
        return CLOSE_ENDED, 'The console ended'
    idle = time.monotonic() - session.last
    if idle >= SPICE_IDLE:
        minutes = max(1, SPICE_IDLE // 60)
        return CLOSE_IDLE, f'The console was idle for {minutes} minute{"s" if minutes != 1 else ""}'
    return None


def _leave(session, ws, chan, main):
    """A channel is done: its socket to Incus closes and it leaves the session. The main
    channel ends the session, waits PAGES_SETTLE for the others, then gives back the console
    hold and the relays."""
    import gevent
    if chan is not None:
        chan.close()
    with session.lock:
        if ws in session.pages:
            session.pages.remove(ws)
    if not main:
        return
    session.end(CLOSE_ENDED, 'The console ended')
    if session.console is not None:
        # a session that was hung up has its sockets shut down, not closed yet
        session.console.close()
    # MK Dec 2026 - a main channel killed in its relay (shutdown) never reached the close of
    # _relay: its page got no close frame. Closed here as well, a second close is a no-op
    _refuse(ws, *(session.ended or (CLOSE_ENDED, 'The console ended')))
    end = time.monotonic() + PAGES_SETTLE
    while session.pages and time.monotonic() < end:
        gevent.sleep(0.05)
    if session.hold is not None:
        from pegaprox.utils.realtime import release_websocket
        release_websocket(session.hold)
        session.hold = None
    for _ in range(session.reserved):
        relays._release_relay()
    session.reserved = 0
    _forget(session)
    logging.info(f"[INCUS-SPICE] console of {_sl(session.cluster_id)}/{session.vmid} of "
                 f"'{_sl(session.username)}' ended: {(session.ended or (0, '?'))[1]}")


# MK Dec 2026 - sock.bp is there once a socket route is; its setup runs in sock.init_app
sock.bp.record(_answer_binary)
