# -*- coding: utf-8 -*-
"""
PegaProx Realtime API Routes - Layer 6
WebSocket, SSE, and email test endpoints.
"""

import json
import logging
import threading
import time
import uuid
import queue as queue_module
from datetime import datetime
from flask import Blueprint, jsonify, request, Response, has_request_context

from flask_sock import Sock
# MK 2026-06-04 (CWE-117 log-injection scanner findings): strip CR/LF/U+2028/9
# from anything user-controlled before f-stringing into a logger.
from pegaprox.utils.sanitization import sanitize_log_message as _sl
from pegaprox.constants import *
from pegaprox.globals import (
    cluster_managers, vmware_managers,
    ws_clients, ws_clients_lock,
    sse_clients, sse_clients_lock,
)
from pegaprox.utils.auth import (require_auth, validate_session, session_alive,
                                 api_token_alive, request_credential, PORTAL_ONLY_ERROR)
from pegaprox.utils.rbac import get_user_clusters, acts_as_admin, portal_only_holds
from pegaprox.utils.realtime import (
    broadcast_update, broadcast_sse, broadcast_action,
    create_sse_token, validate_sse_token,
    create_ws_token, validate_ws_token,
    push_immediate_update,
    hold_websocket,
    fd_budget, _env_count, _leave_request_pool,
    drop_stream, stream_ended, dropped_streams, STREAM_DROPPED,
)
from pegaprox.utils.audit import get_client_ip
from pegaprox.utils.email import send_email
from pegaprox.api.helpers import load_server_settings, get_connected_manager
from pegaprox.models.permissions import ROLE_ADMIN

bp = Blueprint('realtime', __name__)
sock = Sock()


_MAX_SUBSCRIBED_CLUSTERS = 1000


def _cluster_id_list(value):
    """A client's requested cluster list as sent in the body: None, or a list of cluster id
    strings. Anything else (nested objects, a bare string, numbers) comes back as False so the
    caller can reject it. The value lands in the registry the broadcaster aggregates with
    set.update(), so one unhashable entry would stall live updates for every client."""
    if value is None:
        return None
    if not isinstance(value, list) or len(value) > _MAX_SUBSCRIBED_CLUSTERS:
        return False
    if not all(isinstance(c, str) and 0 < len(c) <= 128 for c in value):
        return False
    return value


def _scope_ws_clusters(allowed, requested):
    """NS Aug 2026 (audit) — clamp a WebSocket client's cluster subscription to what RBAC permits.
    `allowed` is get_user_clusters(user) — None means admin (no restriction). A scoped user that
    names nothing gets THEIR clusters (never all); naming foreign clusters yields only the
    intersection (falling back to their own set if the intersection is empty). Mirrors the SSE
    subscription filter so the WS channel can't leak another tenant's live action events."""
    if allowed is None:
        return requested  # admin: honor request (None = all)
    if not requested:
        return list(allowed)  # default to the user's own clusters, never all
    scoped = [c for c in requested if c in allowed]
    return scoped if scoped else list(allowed)


@sock.route('/api/ws/updates')
def ws_live_updates(ws):
    """WebSocket endpoint for live updates"""
    client_id = str(uuid.uuid4())
    client_lock = threading.Lock()

    # Authenticate via first message
    try:
        # MK Jan 2027 - until it comes nobody is signed in on this socket, and it holds a slot
        # of the request pool: a wait for the client like a silent handshake. It gives its
        # slot back when one is wanted, and then ends as if no message had come
        from pegaprox.app import waiting_for_the_client
        peer = request.environ.get('REMOTE_ADDR') if has_request_context() else None
        auth_msg = waiting_for_the_client(peer, lambda: ws.receive(timeout=3),
                                          sock=getattr(ws, 'sock', None))
        auth_data = json.loads(auth_msg)
        session_id = auth_data.get('session_id')

        session = validate_session(session_id)
        if not session:
            ws.send(json.dumps({'type': 'error', 'message': 'Authentication required'}))
            return

        username = session['user']
        # #988 - a request slot for as long as it is open, counted against the account, and
        # hung up with the session it was opened under (#1038)
        hold_websocket(username, ws, sid=session_id)
        # NS Aug 2026 (audit) — scope the WS cluster subscription to what RBAC allows, mirroring the
        # SSE path (/api/sse/updates). Without this a client could omit "clusters" (→ None = all) or
        # name a foreign cluster and receive another tenant's live action events.
        # use the indexed get_user() (not whole-table load_users(), which can transiently degrade to
        # {} under gevent/WAL contention — that would silently drop an admin to a scoped view, or a
        # scoped user onto the default tenant's clusters).
        # NS Oct 2026 - and no whole-table fallback either: when the row read failed it fell back
        # to load_users().get(name, {}), the {} the comment above warns about (#1037)
        _user_data = _stream_identity(username)
        if _user_data is None:
            ws.send(json.dumps({'type': 'error', 'message': 'Authentication required'}))
            return
        # MK Oct 2026 - the session comes in this message, where hold_portal_only_accounts
        # (app.py) does not look: a portal_only account gets no live stream
        if portal_only_holds(_user_data):
            ws.send(json.dumps({'type': 'error', 'message': PORTAL_ONLY_ERROR['error'],
                                'code': PORTAL_ONLY_ERROR['code']}))
            return
        _allowed = get_user_clusters(_user_data)  # None = admin (all clusters)
        # MK Oct 2026 - the connect message is checked like the subscribe message below: an
        # unrestricted caller's list went into the registry as sent, and one unhashable entry
        # stalls the broadcaster for every client
        _requested = _cluster_id_list(auth_data.get('clusters', None))
        if _requested is False:
            ws.send(json.dumps({'type': 'error', 'message': 'clusters must be a list of cluster ids'}))
            return
        subscribed_clusters = _scope_ws_clusters(_allowed, _requested)

        # sec (audit): the delivery loop now filters per-VM 'action' frames for non-admins, and
        # `subscribed is None` does NOT mean admin (get_user_clusters returns None for a
        # default-tenant scoped user too) — capture the real role once, like the SSE path does.
        # Fail closed: an unresolvable identity is treated as non-admin and gets filtered.
        # NS Oct 2026 (#1028) - and an admin a tenant override lowers is no admin here either
        _is_admin = acts_as_admin(_user_data or {})

        with ws_clients_lock:
            ws_clients[client_id] = {
                'ws': ws,
                'lock': client_lock,
                'user': username,
                'clusters': subscribed_clusters,
                'is_admin': _is_admin,
                # the stored record carries no effective_role — a WebSocket can only be
                # session-authenticated (validate_api_token never writes to active_sessions),
                # so the account's own role IS the effective one. Named explicitly rather than
                # left None, so the per-frame filters get a definite answer and a custom role
                # resolves as itself instead of falling back to the stored-role default.
                'effective_role': (_user_data or {}).get('effective_role')
                                  or (_user_data or {}).get('role'),
                'connected_at': datetime.now().isoformat()
            }

        logging.info(f"WebSocket client connected: {_sl(username)} ({client_id})")
        ws.send(json.dumps({'type': 'connected', 'client_id': client_id}))

        # Keep connection alive
        _next_authz = time.monotonic() + SSE_REAUTHZ_INTERVAL
        while True:
            # sec (audit): identity, cluster scope and is_admin were all resolved during the
            # handshake and then frozen for the life of the socket, with no re-check anywhere —
            # not even a dead one. Disabling, deleting or demoting an account left it receiving
            # live frames until the client hung up. Same interval and same fail-closed rule as
            # the SSE twin; ws.receive below wakes us at least that often.
            if time.monotonic() >= _next_authz:
                _next_authz = time.monotonic() + SSE_REAUTHZ_INTERVAL
                _acct = _stream_identity(username)
                if _acct is None or not _acct.get('enabled', True):
                    logging.info(f"[WS] closing stream for '{_sl(username)}' — account gone or disabled")
                    break
                if portal_only_holds(_acct):
                    logging.info(f"[WS] closing stream for '{_sl(username)}' - portal_only now")
                    break
                # the session it was opened under, signed out or revoked since (#1038)
                if not session_alive(session_id):
                    logging.info(f"[WS] closing stream for '{_sl(username)}' - its session ended")
                    break
                _allowed = get_user_clusters(_acct)
                with ws_clients_lock:
                    _ci = ws_clients.get(client_id)
                    if _ci is not None:
                        _acct_role = _acct.get('effective_role') or _acct.get('role')
                        _ci['is_admin'] = acts_as_admin(_acct)
                        _ci['effective_role'] = _acct_role
                        # a demotion has to narrow the LIVE subscription too, not just future ones
                        _ci['clusters'] = _scope_ws_clusters(_allowed, _ci.get('clusters'))

            try:
                # Wait for incoming messages with timeout
                msg = ws.receive(timeout=30)
                if msg is None:
                    break

                data = json.loads(msg)
                msg_type = data.get('type')

                if msg_type == 'ping':
                    with client_lock:
                        ws.send(json.dumps({'type': 'pong'}))
                elif msg_type == 'pong':
                    pass
                elif msg_type == 'subscribe':
                    _req = _cluster_id_list(data.get('clusters'))
                    if _req is False:
                        continue  # malformed list, keep the current subscription
                    with ws_clients_lock:
                        if client_id in ws_clients:
                            ws_clients[client_id]['clusters'] = _scope_ws_clusters(_allowed, _req)

            except Exception as e:
                err_str = str(e).lower()
                if 'timed out' in err_str:
                    # Send ping on timeout
                    try:
                        with client_lock:
                            ws.send(json.dumps({'type': 'ping'}))
                    except:
                        break
                else:
                    logging.debug(f"WebSocket error for {client_id}: {e}")
                    break

    except Exception as e:
        logging.error(f"WebSocket connection error: {e}")
    finally:
        with ws_clients_lock:
            if client_id in ws_clients:
                del ws_clients[client_id]
        logging.info(f"WebSocket client disconnected: {client_id}")


def _credential_alive(bound):
    """Whether the session or API token a stream was opened under still stands: True,
    False, or None when it cannot be told right now. A stream bound to neither (minted
    before tokens carried it) answers True."""
    if bound.get('sid'):
        return session_alive(bound['sid'])
    if bound.get('token_id') is not None:
        return api_token_alive(bound['token_id'])
    return True


def narrow_stream_scope(previous, fresh_allowed):
    """What an open stream may still see, given what it saw before and what its owner
    is allowed now. Pure, so the rule can be tested without a live stream.

      previous       what this stream subscribed to. None = no restriction was expressed.
      fresh_allowed  get_user_clusters() for the identity as it stands. None = admin,
                     [] = we could not tell, and could-not-tell is not permission.

    Narrows only. The client chose its subset and keeping it is theirs; widening a
    stream because its owner gained a cluster is not this loop's business. MK Sep 2026
    """
    if fresh_allowed is None:
        return previous                       # unrestricted now: leave the subset alone
    if previous is None:
        return list(fresh_allowed)            # was unrestricted, now is not
    return [c for c in previous if c in fresh_allowed]


def _floor_by_token_role(user, token_role):
    """Cap a stored user record at the role its ws/API token was issued with, so a token can
    never out-rank itself through its owner's account. Mirrors build_authz_user / the inline
    floor in api/helpers.check_cluster_access; a non-builtin (custom) role name is kept as-is,
    exactly like build_authz_user does, so the tenant remap still resolves."""
    from pegaprox.models.permissions import ROLE_ADMIN, ROLE_USER, ROLE_VIEWER
    if not isinstance(user, dict) or not token_role:
        return user
    _h = {ROLE_ADMIN: 3, ROLE_USER: 2, ROLE_VIEWER: 1}
    if token_role not in _h:
        return {**user, 'effective_role': token_role}
    _eff = min(_h[token_role], _h.get(user.get('role'), 1))
    return {**user, 'effective_role': next((r for r, lvl in _h.items() if lvl == _eff), ROLE_VIEWER)}


# how often an open SSE stream re-reads its own account. One indexed read per client.
SSE_REAUTHZ_INTERVAL = 30
# a stream's selection of other sites' clusters and its feeds change together
_fed_watch_lock = threading.Lock()

# sec (audit): an SSE stream is an open response, so it holds a request-pool slot for as long
# as it lives — the #777 idle-connection reaper cannot touch it, because it is not idle. There
# was no bound at all, so any authenticated account could open streams until the pool was gone
# and the whole UI stopped answering. Generous enough for a wall of browser tabs; the oldest
# stream of the same session is superseded rather than the new one refused, so a reconnect
# (which the frontend does on its own watchdog) never locks the user out of their own session.
MAX_SSE_STREAMS_PER_SESSION = 20
# MK Nov 2026 - per session, it was per account: one account may be several people (a shared
# admin), and the account's oldest stream was a colleague's, whose dashboard reconnected a
# second later and superseded the next one. The account has a cap of its own over all its
# sessions, past which a session without a stream is refused (429, the dashboard retries
# with its backoff) rather than somebody else's stream dropped.
MAX_SSE_STREAMS_PER_USER = _env_count('PEGAPROX_MAX_SSE_STREAMS_PER_USER', 100)
# MK Nov 2026 - and the instance's. A stream leaves the request pool once it starts, as a
# console does (utils/realtime.py), so the pool no longer bounds how many are open: one
# descriptor each, an eighth of the limit by default. Past it a new stream is refused with
# a 503, which the dashboard's EventSource retries with its backoff; nobody else's stream
# is dropped for it. A session that holds one replaces its own oldest instead, as with
# consoles: the dashboard reconnects every five minutes with a fresh token, and the stream
# it just closed is still registered until its next frame finds the socket gone.
MAX_SSE_STREAMS = _env_count('PEGAPROX_MAX_SSE_STREAMS', fd_budget(8))


def _streams_full(username):
    """'account' when `username` holds MAX_SSE_STREAMS_PER_USER browser streams, 'instance'
    when the instance holds MAX_SSE_STREAMS streams, else None. Call with sse_clients_lock
    held."""
    mine = sum(1 for c in sse_clients.values()
               if c.get('user') == username and not c.get('fed_stream'))
    if mine >= MAX_SSE_STREAMS_PER_USER:
        return 'account'
    if len(sse_clients) >= MAX_SSE_STREAMS:
        return 'instance'
    return None


def _no_room_for_stream(username, sid):
    """What refuses a new stream of this session (_streams_full), or None. Nothing does
    while the session holds a browser stream of its own: it replaces that one. Call with
    sse_clients_lock held."""
    # MK Nov 2026 - the one it replaces keeps its connection until its generator is done
    # (utils/realtime.py drop_stream), so replacing is no way past the caps: those dropped
    # and not ended yet count, and a session's worth of them over the cap refuses even
    # a reconnect
    lingering = dropped_streams(username)
    if lingering:
        mine = sum(1 for c in sse_clients.values()
                   if c.get('user') == username and not c.get('fed_stream'))
        if mine + lingering >= MAX_SSE_STREAMS_PER_USER + MAX_SSE_STREAMS_PER_SESSION:
            return 'account'
    if dropped_streams() and \
            len(sse_clients) + dropped_streams() >= MAX_SSE_STREAMS + MAX_SSE_STREAMS_PER_SESSION:
        return 'instance'
    if any(c.get('user') == username and c.get('sid') == sid and not c.get('fed_stream')
           for c in sse_clients.values()):
        return None
    return _streams_full(username)


def _supersede_oldest_streams(username, sid=None, make_room=False):
    """Drop this session's oldest streams once they are over the cap, never another
    session's. make_room: the account or the instance is full, so the oldest of the
    session's browser streams goes in any case. Call with sse_clients_lock held; the
    generators notice they were dropped and close on their next frame."""
    mine = sorted(((c.get('connected_at', ''), cid) for cid, c in sse_clients.items()
                   if c.get('user') == username and c.get('sid') == sid))
    going = mine[:max(0, len(mine) - MAX_SSE_STREAMS_PER_SESSION + 1)]
    if make_room and not going:
        # never a feed of another site (core/federation_stream.py), which no cap here refuses
        going = [m for m in mine if not sse_clients[m[1]].get('fed_stream')][:1]
    for _, cid in going:
        drop_stream(cid)
        logging.info(f"[SSE] superseded stream {cid} - a session of '{_sl(username)}' over its "
                     "cap, or the account or the instance full")


def _release_db():
    """Close this greenlet's database connection, a stream's between two of its reads."""
    from pegaprox.core.db import get_db
    try:
        get_db().release_connection()
    except Exception:
        logging.debug("[SSE] could not release the database connection", exc_info=True)


def _stream_identity(username):
    """Identity for SSE cluster scoping. Two reasons not to use load_users() here, both already
    learned on the WebSocket twins in this file: it can transiently degrade to {} under gevent/WAL
    contention, and an EMPTY dict resolves to "all clusters" in get_user_clusters (default tenant,
    no cluster list) — i.e. it fails OPEN. It also skips the API-token role floor, so an
    admin-owned viewer-scoped token inherited its owner's reach. Single-user read + the floored
    role require_auth published. Returns None when the account is gone: caller must fail closed."""
    from pegaprox.core.db import get_db
    try:
        stored = get_db().get_user(username)
    except Exception:
        stored = None
    from pegaprox.utils.auth import mirror_switched_off
    if not stored or mirror_switched_off(stored):
        # a federation mirror with the federation off here signs in nowhere: the stream
        # closes as it does for an account that is gone
        return None
    u = dict(stored)
    u['username'] = username
    # the open stream re-checks itself from inside the response generator, which the WSGI
    # server iterates after the request context is gone. `request` is a LocalProxy there and
    # raises RuntimeError, which getattr's default does NOT swallow — so ask first.
    _eff = None
    if has_request_context():
        _sess = getattr(request, 'session', None)
        if _sess:
            _eff = _sess.get('effective_role')
    if _eff:
        u['effective_role'] = _eff
    return u


@bp.route('/api/sse/token', methods=['POST'])
@require_auth()
def get_sse_token():
    """Get SSE token for URL param auth"""
    user = request.session.get('user', 'unknown')
    user_data = _stream_identity(user)
    if user_data is None:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401
    allowed_clusters = get_user_clusters(user_data)

    # bound to the session or API token it is minted under, so it ends with it (#1038)
    _sid, _tok = request_credential()
    token = create_sse_token(user, allowed_clusters,
                             user_data.get('effective_role', user_data.get('role')),
                             sid=_sid, token_id=_tok)

    return jsonify({
        'token': token,
        'expires_in': SSE_TOKEN_TTL,
        'hint': 'Use this token in /api/sse/updates?token=...'
    })


# NS: Mar 2026 - WebSocket auth tokens (single-use, 60s TTL)
# VNC/SSH WebSocket servers call /api/ws/token/validate instead of trusting session in URL
@bp.route('/api/ws/token', methods=['POST'])
@require_auth()
def get_ws_token():
    """Get a single-use WebSocket auth token - avoids session_id in URLs"""
    user = request.session.get('user', 'unknown')
    role = request.session.get('role', 'viewer')
    # MK Jan 2027 - the API token too, not only the session: a console it opens ends with it
    _sid, _tok = request_credential()
    token = create_ws_token(user, role, api_token=bool(request.session.get('api_token')),
                            sid=_sid, token_id=_tok)
    return jsonify({'token': token, 'expires_in': 60})


@bp.route('/api/ws/token/validate')
def validate_ws_token_api():
    """Validate a WS token. MK: consumes the token (single-use). It was the console
    servers' check on port+1/+2; MK Nov 2026 those are gone, the console sockets check
    their tokens in this process, and nothing in PegaProx calls this any more.

    MK May 2026 (CodeAnt CWE-285) - if the caller passes ?cluster_id=<id>, also
    verify the token's user has access to that cluster. Closes the cross-cluster
    BOLA case where someone with cluster-A access could open a WS for cluster-B
    and trust the token alone to gate it. cluster_id is OPTIONAL for back-compat
    (the VNC paths in vms.py / VM-level shells call without it today).
    """
    # #625 - a console token on a standby opens no console, whatever it says
    from pegaprox.api.ha import standby_console_refusal
    refused = standby_console_refusal()
    if refused:
        return refused
    token = request.args.get('token')
    if not token:
        return jsonify({'error': 'Token required', 'code': 'INVALID_TOKEN'}), 401

    data = validate_ws_token(token)
    if not data:
        return jsonify({'error': 'Invalid or expired token', 'code': 'INVALID_TOKEN'}), 401

    # NS Aug 2026 (audit + CodeAnt) — reject a disabled account for EVERY ws_token consume, not only
    # the ?cluster_id= path below: the DEFAULT VM-console/shell path passes no cluster_id, so the
    # enabled recheck inside `if requested_cluster:` would never run. Belt-and-suspenders with the
    # ws_token purge on disable. Tolerant of a transient lookup miss (the purge covers deletion).
    try:
        from pegaprox.core.db import get_db as _gdb
        _acct = _gdb().get_user(data.get('user'))
    except Exception:
        _acct = None
    from pegaprox.utils.auth import mirror_switched_off
    if _acct is not None and (not _acct.get('enabled', True) or mirror_switched_off(_acct)):
        logging.warning(f"[WS-TOKEN] user '{_sl(data.get('user'))}' is disabled")
        return jsonify({'error': 'Account disabled', 'code': 'ACCOUNT_DISABLED'}), 401

    requested_cluster = (request.args.get('cluster_id') or '').strip()
    if requested_cluster:
        try:
            from pegaprox.utils.auth import resolve_authz_user
            from pegaprox.utils.rbac import get_user_clusters, load_vm_acls, acl_grants_user
            from pegaprox.core.db import get_db
            # MK Aug 2026 — resolve the token's user by its indexed row, not a whole-table
            # load_users() reload. That read decrypts every user's TOTP; on a transient
            # failure (SQLite/WAL contention under gevent, a bad TOTP row) it degrades to {},
            # which get_user_clusters() then reads as a default-tenant viewer — silently
            # dropping admin/all-access and 403-ing a valid node console ("No access to
            # cluster", intermittent). An unresolvable identity is a retryable auth failure
            # (401), not a cluster denial; a genuinely unauthorized user still resolves + 403s.
            #
            # NS Oct 2026 (#1116) - and floored by the role of the API token behind the ws
            # token, through the same helper the VNC handlers use, so the two cannot drift.
            # The old local floor also missed the owner ceiling for a custom-role token.
            user = resolve_authz_user(data)
            if not user:
                return jsonify({'error': 'Invalid or expired token', 'code': 'INVALID_TOKEN'}), 401
            # NS Aug 2026 (audit re-verify) — a ws_token minted while enabled must not keep opening a
            # console/shell after the account is disabled (this validate path is the ws_token
            # chokepoint and never rechecked account state).
            if not user.get('enabled', True):
                logging.warning(f"[WS-TOKEN] user '{_sl(data['user'])}' is disabled")
                return jsonify({'error': 'Account disabled', 'code': 'ACCOUNT_DISABLED'}), 401
            allowed = get_user_clusters(user)
            access_ok = allowed is None or requested_cluster in allowed
            if not access_ok:
                # VM-ACL fallback (mirrors api/helpers.py check_cluster_access), the rows naming
                # one of the account's directory groups included
                from pegaprox.utils.rbac import acl_group_keys_for
                cluster_acls = load_vm_acls().get(requested_cluster, {}) or {}
                try:
                    _gkeys = acl_group_keys_for(cluster_acls.values(), data['user'], user.get('groups', []))
                except Exception as _ge:
                    logging.error(f"[WS-TOKEN] directory groups of '{_sl(data['user'])}' unread: {_ge}")
                    _gkeys = frozenset()
                for _vmid, acl in cluster_acls.items():
                    if acl_grants_user(acl, data['user'], _gkeys):
                        access_ok = True
                        break
            if not access_ok:
                # #555: pool fallback — a pool grant in this cluster lets the WS token open
                # (cluster-level reach only; the proxy + user_can_access_vm gate the VM)
                try:
                    from pegaprox.core.db import get_db
                    # sec-review: ignore empty {pool: []} grants (truthy dict, no perm)
                    _pp = get_db().get_user_pool_permissions(requested_cluster, data['user'], user.get('groups', []))
                    if any(p for p in _pp.values()):
                        access_ok = True
                except Exception:
                    pass
            if not access_ok:
                logging.warning(f"[WS-TOKEN] user '{_sl(data['user'])}' has no access to cluster '{_sl(requested_cluster)}'")
                return jsonify({'error': 'Access denied to this cluster'}), 403

            # NS Aug 2026 (Aikido pentest) - &shell=node asks for a node shell: node.shell,
            # as the node shell socket (vms.py node_shell_websocket_proxy) asks it.
            if (request.args.get('shell') or '') == 'node':
                from pegaprox.utils.rbac import has_permission
                if not has_permission(user, 'node.shell'):
                    logging.warning(f"[WS-TOKEN] user '{_sl(data['user'])}' lacks node.shell for a node shell on '{_sl(requested_cluster)}'")
                    return jsonify({'error': 'node.shell permission required'}), 403
                # a root shell on a node is as whole-cluster as it gets: a caller who
                # reaches this cluster only through a VM ACL or a pool grant gets none,
                # the same answer the node shell socket gives
                from pegaprox.api.helpers import caller_is_scoped
                if caller_is_scoped({**user, 'username': data['user']}, requested_cluster):
                    logging.warning(f"[WS-TOKEN] user '{_sl(data['user'])}' is confined on '{_sl(requested_cluster)}', no node shell")
                    return jsonify({'error': 'Access denied: this action affects the whole cluster'}), 403
                # MK Nov 2026 - and none on a cluster with SSH switched off
                from pegaprox.api.helpers import node_shell_refusal
                from pegaprox.globals import cluster_managers
                why = node_shell_refusal(cluster_managers.get(requested_cluster))
                if why:
                    return jsonify({'code': 'SSH_DISABLED', 'error': why}), 409

        except Exception as e:
            logging.error(f"[WS-TOKEN] cluster-access check failed: {e}")
            # fail closed
            return jsonify({'error': 'Authorization check failed'}), 500

    from pegaprox.core import ha
    # #625 - a standby holds the leader's known_hosts and pins no new host key (ssh_security)
    resp = {'valid': True, 'user': data['user'], 'role': data['role'],
            'known_hosts_only': ha.is_standby()}
    return jsonify(resp)


@bp.route('/api/sse/updates')
def sse_updates():
    """SSE endpoint for live updates

    NS: accepts ?token= (preferred) or ?session= (legacy)
    MK: token is better because session IDs in URLs can leak to logs
    """
    # token auth first (preferred)
    sse_token = request.args.get('token')
    session_id = request.args.get('session')

    user = None
    allowed_clusters = None
    auth_method = None
    _token_role = None
    _bound = {}

    if sse_token:
        # Validate SSE token
        token_data = validate_sse_token(sse_token)
        if token_data:
            user = token_data['user']
            allowed_clusters = token_data['allowed_clusters']
            _token_role = token_data.get('effective_role')
            _bound = {'sid': token_data.get('sid'), 'token_id': token_data.get('token_id')}
            auth_method = 'token'

    # MK Dec 2026 - the token is reused for its whole TTL, and revoking the API token it was
    # minted with dropped none of them: streams kept opening on it, each one fed until its
    # first re-check below. The API token has to stand when a stream opens too. A session's
    # SSE tokens go with the session (end_session_channels).
    if user and _bound.get('token_id') is not None and not _bound.get('sid') \
            and _credential_alive(_bound) is not True:
        logging.info(f"[SSE] refused a stream of '{_sl(user)}' - the API token its token was "
                     "minted with is revoked, expired or cannot be read")
        user = None
    # NS Mar 2026 - removed session_id fallback, token-only auth for SSE
    if not user:
        return jsonify({'error': 'Authentication required. Provide a valid SSE token.',
                        'code': 'INVALID_TOKEN'}), 401

    # MK Nov 2026 - Flask answers HEAD on this route too, and Werkzeug sends no body for one:
    # generate() never ran, so the stream registered below was never let go of and kept one
    # of MAX_SSE_STREAMS until a restart. A HEAD gets the headers and no stream.
    if request.method == 'HEAD':
        return Response(mimetype='text/event-stream', headers={'Cache-Control': 'no-cache'})

    client_id = str(uuid.uuid4())
    message_queue = queue_module.Queue(maxsize=100)

    # Get cluster subscription from query params
    clusters_param = request.args.get('clusters')
    requested_clusters = clusters_param.split(',') if clusters_param else None
    # MK Nov 2026 - linked mode: the clusters of another site stream from there
    # (core/federation_stream.py), and the scope below is this instance's own
    from pegaprox.core import federation as _fed, federation_stream
    requested_clusters, remote_clusters = (federation_stream.split_wanted(requested_clusters)
                                           if _fed.enabled() else (requested_clusters, []))

    # MK: only let users subscribe to clusters they have access to
    if requested_clusters:
        if allowed_clusters is None:
            # admin - all clusters allowed
            subscribed_clusters = requested_clusters
        else:
            # filter to allowed only
            subscribed_clusters = [c for c in requested_clusters if c in allowed_clusters]
            if not subscribed_clusters:
                logging.warning(f"[SSE] User {user} tried to subscribe to unauthorized clusters")
                subscribed_clusters = allowed_clusters
    elif remote_clusters:
        # only other sites' clusters: none of this instance's
        subscribed_clusters = []
    else:
        subscribed_clusters = allowed_clusters

    # #736 security fix — the SSE 'resources' per-VM ACL filter must run for every NON-admin, but
    # `subscribed is None` does NOT mean admin: get_user_clusters() returns None for a default-tenant
    # scoped user too (rbac.py:347). Capture the real admin role ONCE here so the broadcast loop
    # filters those users' frames instead of leaking the full inventory. Fail-closed (unknown → filter).
    # sec (audit): this read the STORED role, so an admin-owned but viewer-scoped API token was
    # flagged is_admin and every per-VM filter in the broadcast loop was skipped for it —
    # unfiltered 'resources', 'vm_config' (full guest configs incl. cloud-init) and 'tasks'.
    # _stream_identity carries the floored role require_auth published.
    _ident = None
    try:
        _ident = _stream_identity(user)
        # the token's minted role wins — this route has no session, so the stored role would
        # hand an admin-owned scoped token the admin flag again
        _eff = _token_role or (_ident or {}).get('effective_role') or (_ident or {}).get('role')
        _is_admin = bool(_ident) and _eff == ROLE_ADMIN and acts_as_admin(_ident)
    except Exception:
        _eff = _token_role
        _is_admin = False

    # NS Oct 2026 - an SSE token can be reused for its whole TTL and carries what its holder
    # was when it was minted, so every stream it opened started on that until the re-check
    # in generate() 30s later: an owner moved off the role of their API token (#1049), or an
    # admin demoted since, kept reopening streams onto the old scope. Same rule as that check.
    try:
        _fresh = (get_user_clusters(_floor_by_token_role(dict(_ident), _token_role))
                  if _ident else [])
    except Exception as _ce:
        logging.error(f"[SSE] cannot resolve the cluster scope of '{_sl(user)}': {_ce}")
        _fresh = []
    subscribed_clusters = narrow_stream_scope(subscribed_clusters, _fresh)
    if not acts_as_admin(_ident or {}):
        _is_admin = False

    _client_ip = get_client_ip()
    with sse_clients_lock:
        full = _no_room_for_stream(user, _bound.get('sid'))
        if full == 'account':
            logging.warning(f"[SSE] refused a stream of '{_sl(user)}' - the account holds "
                            f"{MAX_SSE_STREAMS_PER_USER} (PEGAPROX_MAX_SSE_STREAMS_PER_USER)")
            return jsonify({'error': 'This account holds as many live streams as it may, '
                                     'the dashboard tries again shortly',
                            'code': 'SSE_ACCOUNT_FULL'}), 429, {'Retry-After': '30'}
        if full:
            logging.warning(f"[SSE] refused a stream of '{_sl(user)}' - {MAX_SSE_STREAMS} are "
                            "open on this instance (PEGAPROX_MAX_SSE_STREAMS)")
            return jsonify({'error': 'This instance holds as many live streams as it takes, '
                                     'the dashboard tries again shortly',
                            'code': 'SSE_FULL'}), 503, {'Retry-After': '10'}
        _supersede_oldest_streams(user, _bound.get('sid'), make_room=bool(_streams_full(user)))
        sse_clients[client_id] = {
            'queue': message_queue,
            'user': user,
            'clusters': subscribed_clusters,
            'is_admin': _is_admin,
            # sec (audit): the boolean alone was not enough. The per-frame filters re-read the
            # account from the DB, where the role is still the token OWNER's, so each of them
            # admin-fast-returned and the floor above was thrown away one level down. Carry the
            # role itself so every filter decides as this stream, not as its owner.
            'effective_role': _eff,
            'connected_at': datetime.now().isoformat(),
            'auth_method': auth_method,
            # what it was opened under: ending that ends this stream (end_session_channels)
            'sid': _bound.get('sid'),
            'remote': list(remote_clusters),
            # what the feeds of other sites run as, also after a change of selection
            'fed_cred': {'sid': _bound.get('sid'), 'token_id': _bound.get('token_id'),
                         'token_role': _token_role, 'ip': _client_ip},
        }
    if _fed.enabled() and remote_clusters:
        _fed_principal = federation_stream.principal_for(
            user, _bound.get('sid'), _bound.get('token_id'), _token_role, _client_ip)
        if _fed_principal:
            # MK Nov 2026 - under the lock of the subscription update and with the selection
            # as it stands now: a change sent while the principal was looked up must not
            # get the feeds of this older selection back
            with _fed_watch_lock:
                with sse_clients_lock:
                    _now_remote = list((sse_clients.get(client_id) or {}).get('remote') or [])
                if _now_remote:
                    federation_stream.watch(client_id, _now_remote, _fed_principal)
                else:
                    federation_stream.unwatch(client_id)

    logging.info(f"[SSE] Client connected: {client_id} (user: {user}, auth: {auth_method}) - Total: {len(sse_clients)}")

    # once, from generate()'s finally or from the response's close, whichever comes first: a
    # generator closed before it started skips its finally, and the stream stayed registered
    _registered = [True]

    def _let_go():
        if not _registered:
            return
        _registered.clear()
        with sse_clients_lock:
            stream_ended(client_id)
        federation_stream.unwatch(client_id)
        logging.info(f"[SSE] Client disconnected: {client_id} - Remaining clients: {len(sse_clients)}")

    def generate():
        _next_authz = time.monotonic() + SSE_REAUTHZ_INTERVAL
        _authz_misses = 0
        # MK Nov 2026 - out of the request pool from the first frame on: the stream holds its
        # connection for hours. Here and not in the view, so only an answer that really
        # streams leaves, the one that says Connection: close below.
        _leave_request_pool()
        # and the database connection the view opened: two descriptors and a page cache
        # for as long as the stream lives, which reads the database every 30 s
        _release_db()
        try:
            # Send initial connected message
            yield f"data: {json.dumps({'type': 'connected', 'client_id': client_id})}\n\n"

            while True:
                try:
                    # Wait for message with timeout
                    message = message_queue.get(timeout=30)
                    if message is not STREAM_DROPPED:
                        # a frame of the broadcast brings the bytes every stream writes for
                        # it (utils/realtime.py SSEFrame), what another site's feed hands
                        # in does not
                        wire = getattr(message, 'wire', None)
                        yield wire if wire is not None else f"data: {message}\n\n"
                except queue_module.Empty:
                    # Send keepalive
                    yield f": keepalive\n\n"

                # sec (audit): an SSE stream lives for hours and its identity was captured
                # once, at connect. Revoking the TOKEN (added earlier this campaign) does
                # nothing for a stream that is already open, so disabling, deleting or
                # demoting an account left it receiving frames until the client hung up.
                # Also refresh is_admin, so a demotion starts filtering.
                # This hung off the queue timeout at first, which reads like the idle tick but
                # isn't one: broadcast.py sends a heartbeat to every client once a second, so
                # the queue is never Empty and the whole re-check never ran. Own clock instead,
                # evaluated whether or not frames are flowing.
                # a stream superseded by the per-user cap is no longer in the registry, so
                # it will never be fed again — let go of the connection instead of holding a
                # pool slot open sending keepalives to nobody
                if client_id not in sse_clients:
                    logging.info(f"[SSE] closing superseded stream {client_id}")
                    return

                if time.monotonic() >= _next_authz:
                    _next_authz = time.monotonic() + SSE_REAUTHZ_INTERVAL
                    _acct = _stream_identity(user)
                    # NS Oct 2026 (#1038) - and the session or API token the stream was
                    # opened under: signed out, revoked or expired since ends it
                    _alive = _credential_alive(_bound)
                    if _alive is False:
                        logging.info(f"[SSE] closing stream for '{_sl(user)}' - signed out")
                        return
                    if _alive is None:
                        _acct = None
                    if _acct is None:
                        # _stream_identity folds "row missing" and "the read failed" into the
                        # same None, and this now runs for every client every 30s — so one
                        # WAL-contention blip would drop every stream at once and stampede
                        # them all back in. A deleted account still goes within two ticks.
                        _authz_misses += 1
                        if _authz_misses < 2:
                            yield ": keepalive\n\n"
                            continue
                    if _acct is None or not _acct.get('enabled', True):
                        logging.info(f"[SSE] closing stream for '{_sl(user)}' — account gone or disabled")
                        return
                    if portal_only_holds(_acct):
                        logging.info(f"[SSE] closing stream for '{_sl(user)}' - portal_only now")
                        return
                    _authz_misses = 0
                    # Both constraints have to hold, and each is authoritative in one
                    # direction: a scoped token must not widen because its owner was promoted,
                    # and the stream must not stay wide because the owner was demoted. So the
                    # token decides when it carries a restriction, the live account decides
                    # otherwise, and neither alone can make the stream an admin.
                    # effective_role has to be refreshed as well as the boolean — is_admin only
                    # gates whether the filters RUN; effective_role is what they decide with.
                    _acct_role = _acct.get('effective_role') or _acct.get('role')
                    _token_restricts = _token_role not in (None, ROLE_ADMIN)

                    # MK Sep 2026 - and the CLUSTER set, which this block did not touch.
                    # allowed_clusters was resolved once when the token was minted and the
                    # stream copied it at connect, so taking a cluster away from a tenant
                    # did nothing at all to an open dashboard: the frames kept arriving
                    # until the user reconnected. The role was already being refreshed here
                    # every 30s; the list belongs in the same tick.
                    #
                    # Re-intersect rather than replace: the client subscribed to a subset
                    # and that choice is theirs to keep. Widening a stream because its
                    # owner gained a cluster is not this loop's job.
                    try:
                        _fresh_allowed = get_user_clusters(
                            _floor_by_token_role(dict(_acct), _token_role))
                    except Exception as _ce:
                        logging.error(f"[SSE] cannot refresh cluster scope for "
                                      f"'{_sl(user)}': {_ce}")
                        _fresh_allowed = []          # unknown -> narrow, never widen
                    _remote_left, _here_empty = False, False
                    with sse_clients_lock:
                        _ci = sse_clients.get(client_id)
                        if _ci is not None:
                            _ci['effective_role'] = _token_role if _token_restricts else _acct_role
                            _ci['is_admin'] = acts_as_admin(_acct) and not _token_restricts
                            _prev = _ci.get('clusters')
                            _now_allowed = narrow_stream_scope(_prev, _fresh_allowed)
                            if _now_allowed != _prev:
                                _lost = [c for c in (_prev or []) if c not in (_now_allowed or [])]
                                logging.info(f"[SSE] '{_sl(user)}' lost access to "
                                             f"{len(_lost)} cluster(s) - stream narrowed")
                                _ci['clusters'] = _now_allowed
                            if _now_allowed is not None and not _now_allowed \
                                    and not _ci.get('remote'):
                                logging.info(f"[SSE] closing stream for '{_sl(user)}' - "
                                             f"no cluster left in scope")
                                return
                            _remote_left = bool(_ci.get('remote'))
                            _here_empty = _now_allowed is not None and not _now_allowed
                    # MK Nov 2026 - the other sites' feeds: a relayed call asks for its
                    # principal each time, a feed only when it connects. Asked again on this
                    # tick, so a session whose home took its assertion back stops getting
                    # their frames now, not when the leading site sees the assertion run out
                    if _remote_left and _fed.enabled() and federation_stream.principal_for(
                            user, _bound.get('sid'), _bound.get('token_id'), _token_role,
                            _client_ip) is None:
                        logging.info(f"[SSE] '{_sl(user)}' may no longer work on other "
                                     f"sites' clusters - their feeds stopped")
                        # MK Nov 2026 - selection and feeds go under the subscription lock
                        # here too, and what is left of this site is read under it: an
                        # update landing between the unwatch and the cleared selection
                        # left its feeds running for a stream that showed no remote id
                        with _fed_watch_lock:
                            with sse_clients_lock:
                                _ci = sse_clients.get(client_id)
                                if _ci is not None:
                                    _ci['remote'] = []
                                    _here_empty = (_ci.get('clusters') is not None
                                                   and not _ci.get('clusters'))
                            federation_stream.unwatch(client_id)
                        if _here_empty:
                            return
                    _release_db()
        except GeneratorExit:
            pass
        finally:
            _let_go()

    response = Response(generate(), mimetype='text/event-stream')
    response.call_on_close(_let_go)
    response.headers['Cache-Control'] = 'no-cache'
    response.headers['X-Accel-Buffering'] = 'no'
    # the greenlet that left the pool serves no further request on this connection
    response.headers['Connection'] = 'close'
    return response


@bp.route('/api/sse/subscribe', methods=['POST'])
@require_auth()
def update_sse_subscription():
    """Update cluster subscription for an active SSE client without reconnecting.
    NS: Mar 2026 - avoids 200-500ms data gap on sidebar toggle
    """
    data = request.json or {}
    client_id = data.get('client_id')
    requested = _cluster_id_list(data.get('clusters'))  # list of cluster IDs or None for all

    if not client_id or not isinstance(client_id, str):
        return jsonify({'error': 'client_id required'}), 400
    if requested is False:
        return jsonify({'error': 'clusters must be a list of cluster ids'}), 400

    username = request.session.get('user', 'unknown')

    # RBAC: what clusters is this user allowed to see?
    user_data = _stream_identity(username)
    if user_data is None:
        return jsonify({'error': 'Unauthorized', 'code': 'AUTH_REQUIRED'}), 401
    allowed = get_user_clusters(user_data)  # None = admin
    # linked mode: another site's clusters stream from there
    from pegaprox.core import federation as _fed, federation_stream
    requested, remote = (federation_stream.split_wanted(requested) if _fed.enabled()
                         else (requested, []))

    # filter requested against allowed
    if requested and len(requested) > 0:
        if allowed is not None:
            filtered = [c for c in requested if c in allowed]
            new_sub = filtered if filtered else allowed
        else:
            new_sub = requested  # admin sees all
    elif remote:
        new_sub = []
    else:
        new_sub = allowed  # None = everything user can see

    with sse_clients_lock:
        client = sse_clients.get(client_id)
        if not client:
            # NS: return 200 not 404 — client may have reconnected with a new ID
            # (token refresh cycle), frontend treats subscribe as best-effort anyway
            return jsonify({'ok': False, 'reason': 'client_not_found'})
        if client.get('user') != username:
            return jsonify({'error': 'Unauthorized'}), 403
        old_sub = client.get('clusters')
        client['clusters'] = new_sub
        client['remote'] = list(remote)
        cred = dict(client.get('fed_cred') or {})
    # MK Nov 2026 - the feeds run as the credential the stream was opened with, not as
    # whichever credential of the same account sent this
    _fed_principal = None
    if _fed.enabled() and remote and cred:
        _fed_principal = federation_stream.principal_for(
            username, cred.get('sid'), cred.get('token_id'), cred.get('token_role'),
            cred.get('ip'))
    # the selection as it stands and its feeds in one step: of two of these at once, the
    # older must not bring its feeds back after the newer
    with _fed_watch_lock:
        with sse_clients_lock:
            now = list((sse_clients.get(client_id) or {}).get('remote') or [])
        if _fed.enabled() and _fed_principal and now:
            federation_stream.watch(client_id, now, _fed_principal)
        else:
            federation_stream.unwatch(client_id)

    # R2 (regression fix): the IP/disk refresh loop is gated on watched-clusters
    # and only re-runs ~every 40s, so a freshly-selected cluster would show stale
    # guest IPs/disk for that window. Kick a one-shot refresh for clusters that
    # just became watched (explicit→explicit transition only; all-access already
    # refreshes everything).
    if old_sub is not None and new_sub is not None:
        newly = set(new_sub) - set(old_sub)
        for cid in newly:
            mgr = cluster_managers.get(cid)
            if mgr and getattr(mgr, 'is_connected', False) and hasattr(mgr, 'refresh_ip_cache'):
                try:
                    import gevent
                    gevent.spawn(mgr.refresh_ip_cache)
                except Exception:
                    pass

    logging.debug(f"[SSE] Subscription updated for {client_id}: {new_sub}")
    return jsonify({'ok': True, 'clusters': new_sub})


@bp.route('/api/settings/smtp/test', methods=['POST'])
@require_auth(perms=['admin.settings'])
def test_smtp():
    """Send a test email to verify SMTP settings

    NS: Uses the same send_email function for consistency
    """
    # MK Dec 2026 - the mail server of the whole installation, as the settings form is
    from pegaprox.api.settings import _refuse_confined_settings
    refused = _refuse_confined_settings()
    if refused:
        return refused
    data = request.json or {}
    test_email = data.get('email', '')

    logging.info(f"[SMTP Test] Received data: {list(data.keys())}")

    if not test_email:
        return jsonify({'error': 'Email address required'}), 400

    # Load saved settings first (we might need the real password)
    saved_settings = load_server_settings()

    # Build SMTP settings from request or use saved
    # MK Nov 2026 - read as text, a null as no host (a number or a list had no .strip())
    smtp_host = str(data.get('smtp_host') or '')

    if smtp_host:
        # Use provided settings for testing (before save)
        # But if password is masked (********), use the saved password
        provided_password = data.get('smtp_password', '')
        if provided_password == '********' or not provided_password:
            # NS Aug 2026 (Aikido pentest) — only reuse the saved SMTP password when the test host
            # matches the saved host; otherwise a settings admin could point the stored credential
            # at an attacker-controlled MX = credential exfil. A different host needs its own password.
            # MK Nov 2026 - and its port, like the save does
            from pegaprox.api.settings import _port_of
            if smtp_host.strip().lower().rstrip('.') != str(saved_settings.get('smtp_host') or '').strip().lower().rstrip('.') \
                    or _port_of(data.get('smtp_port'), 587) != _port_of(saved_settings.get('smtp_port'), 587):
                return jsonify({'error': 'A password is required to test a host other than the saved one',
                                'code': 'CREDENTIAL_REQUIRED'}), 400
            # Use saved password - NS: Feb 2026: now encrypted in DB, must decrypt
            raw_password = saved_settings.get('smtp_password', '')
            try:
                from pegaprox.core.db import get_db
                real_password = get_db()._decrypt(raw_password) if raw_password else ''
            except Exception:
                real_password = raw_password  # Fallback for unencrypted legacy values
            logging.info("[SMTP Test] Using saved password (frontend sent masked value)")
        else:
            real_password = provided_password

        smtp_settings = {
            'smtp_host': smtp_host,
            'smtp_port': data.get('smtp_port', 587),
            'smtp_user': data.get('smtp_user', ''),
            'smtp_password': real_password,
            'smtp_from_email': data.get('smtp_from_email', ''),
            'smtp_from_name': data.get('smtp_from_name', 'PegaProx'),
            'smtp_tls': data.get('smtp_tls', True),
            'smtp_ssl': data.get('smtp_ssl', False),
            # without the field, test the way the saved setting sends
            'smtp_verify_tls': bool(data.get('smtp_verify_tls', saved_settings.get('smtp_verify_tls', True))),
        }

        if not smtp_settings['smtp_from_email']:
            return jsonify({'error': 'From email address is required'}), 400

        logging.info(f"[SMTP Test] Using settings: host={smtp_host}, user={smtp_settings['smtp_user']}, has_password={bool(real_password)}")
    else:
        # Use saved settings
        smtp_settings = None  # send_email will load from database
        if not saved_settings.get('smtp_enabled'):
            return jsonify({'error': 'SMTP not enabled'}), 400

    # Send test email using the same function as alerts
    success, error = send_email(
        to_addresses=[test_email],
        subject='PegaProx Test Email',
        body='This is a test email from PegaProx to verify your SMTP settings are working correctly.',
        html_body='<h2>PegaProx Test Email</h2><p>This is a test email to verify your SMTP settings.</p><p style="color: green;">Your SMTP configuration is working!</p>',
        smtp_settings=smtp_settings
    )

    # MK Dec 2026 - it sends mail with the stored login to an address of the caller's choice
    from pegaprox.utils.audit import log_audit
    log_audit(getattr(request, 'session', {}).get('user', 'system'), 'settings.smtp_test',
              f"Test email to {test_email} via {smtp_host or 'the saved server'}: "
              f"{'sent' if success else 'failed'}", ip_address=get_client_ip())
    if success:
        return jsonify({'success': True, 'message': f'Test email sent to {test_email}'})
    else:
        return jsonify({'error': error or 'Failed to send test email'}), 400
