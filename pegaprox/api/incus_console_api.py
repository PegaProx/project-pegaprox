# -*- coding: utf-8 -*-
"""The terminal of an Incus guest on the page's socket - MK Dec 2026

Incus support, phase 2 (#542). vm_terminal_websocket_proxy (api/vms.py) hands an Incus
guest to relay() once the socket is signed in, _console_authz has passed and the manager
was looked up, before anything of the termproxy path of Proxmox VE. The page speaks the
same xterm.js framing as there (_terminal_relay): {"status": "connected"} first, then the
tty as text; from the page text to type and {"type": "resize", "cols", "rows"}.

The query of the socket: token (or session) as for every console, mode=console (the
default) or mode=shell (an exec shell, `su -l` as root), cols and rows of the first window,
force=1 to take over a console another client holds (an admin only).

In this order: a standby that serves no users refuses first; then the caller of the
policy (core/incus_policy.py), vm.exec on the guest for a shell, the console budgets of
hold_websocket and INCUS_RELAYS_MAX; then the manager opens the session (uuid, stub and
running checked there). vm.exec is asked again whenever the console is re-checked
(_RecheckedConsole, every 30 s): a shell whose right was taken away is hung up. No secret
of the Incus operation reaches the page, and the audit has the mode and the guest only.
"""

import codecs
import json
import logging
import threading

from flask import request

from pegaprox.core import ha
from pegaprox.core.incus_console import CONSOLE, EXEC, TerminalClosed, terminal_size, DEFAULT_COLS, DEFAULT_ROWS
from pegaprox.utils.realtime import _env_count
from pegaprox.utils.sanitization import sanitize_log_message as _sl

# Incus terminals this instance relays at once, on top of the console budgets
INCUS_RELAYS_MAX = _env_count('PEGAPROX_INCUS_RELAYS_MAX', 64)
RELAYS_FULL_ERROR = 'Too many Incus terminals are open on this instance - try again in a moment'
FORCE_REFUSED = 'Only an admin may take over a console another client holds'
_MODES = {None: CONSOLE, '': CONSOLE, 'console': CONSOLE, 'shell': EXEC, 'exec': EXEC}

_relays_lock = threading.Lock()
_relays = 0


def terminal_mode(value):
    """'console' or 'exec' of the mode the page asked for, None for one there is not."""
    return _MODES.get(value) if value is None or isinstance(value, str) else None


def relays_open():
    return _relays


def _claim_relay():
    global _relays
    with _relays_lock:
        if _relays >= INCUS_RELAYS_MAX:
            return False
        _relays += 1
        return True


def _release_relay():
    global _relays
    with _relays_lock:
        _relays = max(0, _relays - 1)


def may_exec(user, cluster_id, vmid, vm_type=None):
    """vm.exec on this guest (D3): an admin, or the VM ACL row of the guest naming the
    account and listing vm.exec itself. A role that carries it is not enough (a custom role
    made with every box ticked would hand out a root shell in every guest it reaches), nor
    a row that inherits the role (vm.exec is not in ACL_INHERITED_VM_PERMISSIONS), nor a
    pool grant. A denial and the role of an API token cap it, as every right."""
    from pegaprox.utils import rbac
    try:
        vmid = int(vmid)
        if not (user and rbac.user_can_access_vm(user, cluster_id, vmid, 'vm.exec', vm_type)):
            return False
        if rbac.acts_as_admin(user):
            return True
        acls = rbac.get_vm_acls()
        if rbac.acls_unavailable(acls):
            return False
        row = (acls.get(cluster_id) or {}).get(str(vmid))
        if not isinstance(row, dict) or row.get('inherit_role', True) \
                or 'vm.exec' not in (row.get('permissions') or []):
            return False
        name = user.get('username', '')
        # the account named in the row first: that answer needs no group, and a failed read
        # of the groups took it away (vm_grant_carries asks it the same way)
        if not rbac.acl_grants_user(row, name, frozenset()) and \
                not rbac.acl_grants_user(row, name, rbac.acl_group_keys_for([row], name, user.get('groups'))):
            return False
        return rbac.vm_grant_carries(user, cluster_id, vmid, 'vm.exec', vm_type)
    except Exception as e:
        logging.error(f"[INCUS-TERM] vm.exec of '{_sl((user or {}).get('username'))}' unread: {type(e).__name__}")
        return False


def _decide(mode, cluster_id, vmid, vm_type, by_session):
    """What the re-check of an open terminal asks of the account, read anew."""
    from pegaprox.api.vms import _console_authz

    def decide(user):
        ok, why = _console_authz(user, cluster_id, vmid, vm_type, by_session=by_session)
        if not ok:
            return ok, why
        if mode == EXEC and not may_exec(user, cluster_id, vmid, vm_type):
            return False, 'vm.exec taken away'
        return True, None
    return decide


def _refuse(ws, message, close=1008, code=None):
    """End the page's socket with {'status': 'error'}, as _text_console_refusal; `code`
    goes with it for the page (INCUS_CONSOLE_BUSY: an admin may take it over)."""
    frame = {'status': 'error', 'message': message}
    if code:
        frame['code'] = code
    try:
        ws.send(json.dumps(frame))
        ws.close(reason=close, message=str(message)[:120])
    except Exception:
        pass


def relay(ws, mgr, *, auth, user, by_session, cluster_id, node, vm_type, vmid):
    """Relay the console or exec shell of the Incus guest `vmid` to the page's socket `ws`.
    `node` is the one of the URL: the guest is found by its vmid."""
    from pegaprox.api.helpers import is_incus
    from pegaprox.api.vms import (STANDBY_CONSOLE_ERROR, _RecheckedConsole, _console_bound, _console_full,
                                  _text_console_refusal)
    from pegaprox.core.incus_policy import caller_of, caller_refusal
    from pegaprox.utils.realtime import hold_websocket

    # #625 - before any Incus call, as the route did already
    if not ha.consoles_here():
        return _refuse(ws, STANDBY_CONSOLE_ERROR)
    args = request.args
    mode = terminal_mode(args.get('mode'))
    if mode is None:
        return _refuse(ws, 'Unknown terminal mode')
    username = (user or {}).get('username') or ''
    caller = caller_of(user, cluster_id)
    if caller_refusal(caller, cluster_id) is not None:
        logging.info(f"[INCUS-TERM] {mode} of {_sl(cluster_id)}/{vmid} refused for '{_sl(username)}': no caller")
        return _refuse(ws, 'Permission denied')
    if mode == EXEC and not may_exec(user, cluster_id, vmid, vm_type):
        logging.info(f"[INCUS-TERM] shell of {_sl(cluster_id)}/{vmid} refused for '{_sl(username)}': no vm.exec")
        return _refuse(ws, 'Permission denied')
    force = args.get('force') in ('1', 'true')
    if force and not caller.is_admin:
        return _refuse(ws, FORCE_REFUSED)
    if mgr is None or not is_incus(mgr) or not callable(getattr(mgr, 'open_terminal', None)):
        return _refuse(ws, 'Cluster not found')
    bound = _console_bound(auth, by_session, args.get('session'))
    held = hold_websocket(username, ws, sid=bound['sid'], console=True, token_id=bound['token_id'])
    if not held:
        return _refuse(ws, *_console_full(held))
    if not _claim_relay():
        logging.warning(f'[INCUS-TERM] refused a terminal - {INCUS_RELAYS_MAX} are open '
                        f'(PEGAPROX_INCUS_RELAYS_MAX)')
        return _refuse(ws, RELAYS_FULL_ERROR, 1013)
    session = None
    try:
        try:
            session, err = mgr.open_terminal(vmid, vm_type, mode, terminal_size(args.get('cols'), DEFAULT_COLS),
                                             terminal_size(args.get('rows'), DEFAULT_ROWS), caller=caller,
                                             force=force)
        except Exception as e:
            session, err = None, {'error': f'Could not open the terminal ({type(e).__name__})', 'http_status': 500}
        if err:
            logging.info(f"[INCUS-TERM] {mode} of {_sl(cluster_id)}/{vmid} for '{_sl(username)}' did not open: "
                         f"{_sl(str(err.get('error'))[:200])}")
            return _refuse(ws, err.get('error') or 'Could not open the terminal',
                           1011 if (err.get('http_status') or 500) >= 500 else 1008, err.get('code'))
        _audit(mgr, username, cluster_id, mode, vm_type, vmid, force)
        page = _RecheckedConsole(ws, auth, _decide(mode, cluster_id, vmid, vm_type, by_session),
                                 lambda w: _text_console_refusal(w, 'Permission denied'), bound=bound)
        guest_ended = _pump(page, session)
        session.close()
        if guest_ended:
            _say_end(ws, session, mode)
        logging.info(f'[INCUS-TERM] {mode} of {session.what} ended: '
                     f'{session.ended if guest_ended else "the page went away"}')
    finally:
        if session is not None:
            session.close()
        _release_relay()


def _audit(mgr, username, cluster_id, mode, vm_type, vmid, force):
    from pegaprox.utils.audit import log_audit
    what = 'Shell' if mode == EXEC else 'Console'
    try:
        log_audit(username, 'vm.exec' if mode == EXEC else 'vm.terminal',
                  f'{what} opened: {vm_type}/{vmid}{" (taken over)" if force else ""}',
                  cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cluster_id, cluster_id=cluster_id)
    except Exception as e:
        logging.warning(f'[INCUS-TERM] the {mode} of {_sl(cluster_id)}/{vmid} was not audited: {type(e).__name__}')


def _pump(page, session):
    """Move the tty both ways until either side ends. True when the guest side ended."""
    import gevent
    from pegaprox.core.db import get_db
    decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
    state = {'on': True, 'guest': False}
    try:
        page.send('{"status":"connected"}')
    except Exception:
        return False

    def guest_to_page():
        try:
            while state['on']:
                try:
                    data = session.recv(1.0)
                except TerminalClosed:
                    state['guest'] = True
                    return
                text = decoder.decode(data) if data else ''
                if text:
                    page.send(text)
        except Exception:
            pass
        finally:
            state['on'] = False

    # the relay reads nothing from the database, see _vnc_relay
    get_db().release_connection()
    reader = gevent.spawn(guest_to_page)
    try:
        while state['on']:
            try:
                msg = page.receive(timeout=1)
            except Exception:
                break
            if msg is None:
                if getattr(page, 'connected', False):
                    continue
                break
            if isinstance(msg, str):
                if msg.startswith('{'):
                    try:
                        j = json.loads(msg)
                    except ValueError:
                        j = None
                    if isinstance(j, dict) and j.get('type') == 'resize':
                        session.resize(j.get('cols'), j.get('rows'))
                        continue
                msg = msg.encode('utf-8')
            session.send(msg)
    except TerminalClosed:
        state['guest'] = True
    except Exception:
        pass
    finally:
        state['on'] = False
        try:
            reader.kill(block=True, timeout=2)
        except Exception:
            pass
    return state['guest']


def _say_end(ws, session, mode):
    """The guest side ended: why, when Incus says the operation failed (an ISO VM has no
    agent for a shell), else the close with how it ended."""
    out = session.outcome()
    try:
        if out is not None and not out['ok']:
            ws.send(json.dumps({'status': 'error', 'message': out['error']}))
            ws.close(reason=1011, message=str(out['error'])[:120])
            return
        if mode == EXEC:
            rc = out.get('return') if out else None
            ws.close(reason=1000, message='The shell ended' + (f' (exit {rc})' if rc is not None else ''))
        else:
            ws.close(reason=1000, message='The console ended')
    except Exception:
        pass
