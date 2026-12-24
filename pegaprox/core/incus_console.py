# -*- coding: utf-8 -*-
"""
Incus text console and exec shell - Layer 5
The sockets behind the terminal of an Incus guest.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager. open_terminal starts
the console (of a container, or the serial console of a VM) or an exec shell (vm.exec) on
Incus and connects to the websockets of that operation. The session it hands out reads,
writes, resizes and closes. The secrets of the operation are used for the two connects and
kept nowhere, so they never reach a page, a log, the audit or a task row. The page's side
of it is api/incus_console_api.py.

Checked against lxc/incus main (cmd/incusd/instance_console.go, instance_exec.go,
shared/ws) and the lab (Incus 7.0.2, 23.12.2026):

  * POST /1.0/instances/<name>/console {type: console, width, height, force} and
    POST .../exec {command, interactive, wait-for-websocket, width, height, environment}
    answer 202 with the fds in the operation's metadata, "0" and "control". Only that
    answer carries them
  * the data socket (fd 0) carries the tty as binary messages. Incus ends its output with
    an empty text message (the barrier of shared/ws) and reads a text message from us as
    the end of the input: the console then ignores what comes after it (lab). Input goes as
    binary only
  * the control socket takes {"command": "window-resize", "args": {"width": "80",
    "height": "24"}}. When it closes Incus ends the console, and the command of an exec
    gets SIGKILL (return 137 in the lab; what the shell put in the background stays)
  * a shell that exits: its last output and the barrier on fd 0, Incus closes control,
    and the operation ends (return 0) only once the client closes fd 0 too. So the session
    reads fd 0 to its end after control went, then close() closes both
  * Incus waits 10 s for the fds ("Timed out waiting for websockets to connect") and pings
    each socket every 10 s
  * a console another client holds: 500 "This console is already connected. Force is
    required to take it over."; force cancels the other one. Only an admin may force
  * exec on a VM without its agent: the 202 comes, then the operation fails "VM agent
    isn't currently running" once the fds are connected; outcome() reads that text
"""

import json
import socket
import threading
import time

from pegaprox.core import ha
from pegaprox.core.incus_client import IncusError, instance_path, operation_path
from pegaprox.core.incus_guests import _failure, _text
from pegaprox.core.incus_policy import ADMIN_ONLY, Refusal, caller_refusal

CONSOLE, EXEC = 'console', 'exec'
MODES = (CONSOLE, EXEC)
# the shell of an exec session: a login shell of root, as `incus exec <x> -- su -l`
EXEC_COMMAND = ('su', '-l')
EXEC_ENVIRONMENT = {'TERM': 'xterm-256color'}
FDS_TIMEOUT = 10.0              # both sockets connect within this, as Incus waits for them
SIZE_MIN, SIZE_MAX = 2, 1000
DEFAULT_COLS, DEFAULT_ROWS = 80, 24
SEND_PIECE = 64 * 1024
OUTCOME_WAIT = 2.0
CONTROL_GRACE = 2.0             # fd 0 is read this long for the rest after control went
BUSY = 'INCUS_CONSOLE_BUSY'
NOT_RUNNING = 'INCUS_NOT_RUNNING'
STANDBY_TEXT = 'Consoles are only available on the active instance.'

_STOPPED_TEXT = ('instance is not running', 'instance is frozen')


class TerminalClosed(Exception):
    """The session ended: the guest side went away, or it was closed."""


def terminal_size(value, default):
    """A column or row count of the page as Incus takes it, `default` for anything else."""
    if isinstance(value, bool):
        return default
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return max(SIZE_MIN, min(SIZE_MAX, n))


def socket_readable(sock, timeout):
    """True once the socket under an Incus websocket has something to read, False after
    `timeout`. OpenSSL may hold a decrypted record the socket no longer shows (pending).
    gevent's watcher, as _pve_socket_readable of the PVE consoles (api/vms.py), not
    select(): it refuses a descriptor above 1023, and a busy instance holds more."""
    from gevent.socket import wait_read
    try:
        if sock.pending():
            return True
    except AttributeError:
        pass
    try:
        wait_read(sock.fileno(), timeout=timeout)
    except socket.timeout:
        return False
    return True


def _write(ws, fn, *args):
    from pegaprox.utils.vnc_polling import write_with_deadline
    return write_with_deadline(ws, fn, *args)


class TerminalSession:
    """The two websockets of one console or exec operation. recv() hands out what the
    guest's tty wrote, send() types, resize() sets the window, close() ends it, control
    socket first. Each socket is one SSL object: every read and write on it holds its lock,
    a read at most one slice (#713). A greenlet answers the pings Incus sends on the
    control socket and sees it close; fd 0 is read to its end after that, CONTROL_GRACE
    at most."""

    def __init__(self, client, op_id, data, control, *, mode, what):
        from pegaprox.constants import VNC_PVE_RECV_SLICE
        self.mode = mode
        self.what = what
        self._client = client
        self._op_id = op_id
        self._data, self._control = data, control
        self._data_lock, self._control_lock = threading.Lock(), threading.Lock()
        self.ended = None           # why it ended, None while it runs
        self._closed = False
        self._control_gone = None   # time.monotonic() when the control socket ended
        for ws in (data, control):
            try:
                ws.settimeout(VNC_PVE_RECV_SLICE)
            except Exception:
                pass
        import gevent
        self._watcher = gevent.spawn(self._watch_control)

    def __repr__(self):
        return f'TerminalSession({self.mode} {self.what}, {"ended" if self.ended else "open"})'

    def _end(self, why):
        if self.ended is None:
            self.ended = why

    # -- the guest's side --------------------------------------------------------------

    def recv(self, timeout=1.0):
        """What the tty wrote, b'' when nothing came within `timeout`. Raises TerminalClosed
        once the guest side ended."""
        import websocket
        if self.ended:
            raise TerminalClosed(self.ended)
        s = self._data.sock
        if s is None:
            self._end('the data socket is closed')
            raise TerminalClosed(self.ended)
        try:
            ready = socket_readable(s, timeout)
        except Exception as e:
            self._end(f'the data socket failed ({type(e).__name__})')
            raise TerminalClosed(self.ended) from None
        if not ready:
            return self._nothing_came()
        try:
            with self._data_lock:
                opcode, payload = self._data.recv_data()
        except websocket.WebSocketTimeoutException:
            # a frame still arriving: websocket-client keeps its start for the next read
            return self._nothing_came()
        except Exception as e:
            self._end(f'the data socket failed ({type(e).__name__})')
            raise TerminalClosed(self.ended) from None
        if opcode in (websocket.ABNF.OPCODE_BINARY, websocket.ABNF.OPCODE_CONT):
            return bytes(payload or b'')
        # a close, or the text barrier Incus ends the stream with
        self._end('the guest side ended')
        raise TerminalClosed(self.ended)

    def _nothing_came(self):
        if self.ended:
            raise TerminalClosed(self.ended)
        gone = self._control_gone
        if gone is not None and time.monotonic() - gone >= CONTROL_GRACE:
            self._end('the guest side ended')
            raise TerminalClosed(self.ended)
        return b''

    def send(self, data):
        """Type `data` (bytes or text) into the tty, as binary messages."""
        if self.ended:
            raise TerminalClosed(self.ended)
        if isinstance(data, str):
            data = data.encode('utf-8')
        data = bytes(data or b'')
        try:
            for at in range(0, len(data), SEND_PIECE):
                with self._data_lock:
                    _write(self._data, self._data.send_binary, data[at:at + SEND_PIECE])
        except Exception as e:
            # a write that failed halfway leaves garbage behind it (#713): nothing more goes
            self._end(f'the data socket failed ({type(e).__name__})')
            raise TerminalClosed(self.ended) from None

    def resize(self, cols, rows):
        """The window of the tty, on the control socket."""
        if self.ended:
            raise TerminalClosed(self.ended)
        if self._control_gone is not None:
            # the command ended; its last output is still being read
            return
        msg = json.dumps({'command': 'window-resize',
                          'args': {'width': str(terminal_size(cols, DEFAULT_COLS)),
                                   'height': str(terminal_size(rows, DEFAULT_ROWS))}})
        try:
            with self._control_lock:
                _write(self._control, self._control.send, msg)
        except Exception as e:
            self._end(f'the control socket failed ({type(e).__name__})')
            raise TerminalClosed(self.ended) from None

    def _watch_control(self):
        import websocket
        ws = self._control
        while self.ended is None and not self._closed:
            s = ws.sock
            if s is None:
                break
            try:
                if not socket_readable(s, 1.0):
                    continue
                with self._control_lock:
                    opcode, _payload = ws.recv_data()
            except websocket.WebSocketTimeoutException:
                continue
            except Exception:
                break
            # recv_data answered a ping already; anything but a close is nothing to us
            if opcode == websocket.ABNF.OPCODE_CLOSE:
                break
        if self._control_gone is None:
            self._control_gone = time.monotonic()

    # -- the end -----------------------------------------------------------------------

    def close(self):
        """End the session: control first (Incus ends the console with it and kills the
        command of an exec), then the data socket. Never raises; a second call does nothing."""
        if self._closed:
            return
        self._closed = True
        self._end('closed')
        import gevent
        try:
            self._watcher.kill(block=True, timeout=2)
        except Exception:
            pass
        for ws, lock in ((self._control, self._control_lock), (self._data, self._data_lock)):
            try:
                with gevent.Timeout(3):
                    with lock:
                        ws.close(timeout=1)
            except BaseException:
                try:
                    ws.shutdown()
                except Exception:
                    pass

    def outcome(self, timeout=OUTCOME_WAIT):
        """How the operation ended, once the session did: {'ok', 'error', 'return'}, None
        when Incus did not say within `timeout`. Of the operation's metadata only the exit
        status is read. MK Dec 2026 - one /wait, its socket and its total within the timeout:
        client.wait gave the request 10 s and 30 s more than that, and the page waited on it"""
        try:
            step = max(1, int(float(timeout) + 0.999))
            op = self._client.get(operation_path(self._op_id, 'wait'), params={'timeout': step},
                                  timeout=(min(5.0, step + 1.0), step + 1.0), total=step + 1.0)
        except Exception:
            return None
        code = op.get('status_code') if isinstance(op, dict) else None
        if not isinstance(code, int) or code < 200:
            return None
        md = op.get('metadata') if isinstance(op.get('metadata'), dict) else {}
        rc = md.get('return')
        return {'ok': code == 200,
                'error': None if code == 200 else (_text(self._client.scrub(op.get('err')), 300) or 'Failed'),
                'return': rc if isinstance(rc, int) and not isinstance(rc, bool) else None}


class IncusConsoleMixin:
    """Console and exec sessions of Incus guests (see the module docstring)."""

    def open_terminal(self, vmid, vm_type, mode, cols=DEFAULT_COLS, rows=DEFAULT_ROWS, *, caller=None,
                      force=False):
        """(TerminalSession, None) of the console (mode 'console') or an exec shell (mode
        'exec') of the guest `vmid`; or (None, {'success': False, 'error', 'http_status'
        [, 'code']}). Fail closed: no valid caller is a 403 before anything goes out. force
        takes over a console another client holds, for an admin only. Whether the caller
        may open a shell (vm.exec on the guest) the route asks, as it asks every right."""
        no = caller_refusal(caller, self.id)
        if no is not None:
            return None, no.result()
        if mode not in MODES:
            return None, _failure('Unknown terminal mode', 400)
        if vm_type not in ('qemu', 'lxc'):
            return None, _failure(f'Unknown guest type: {_text(vm_type, 40)}', 400)
        if force and not caller.is_admin:
            return None, Refusal('Only an admin may take over a console another client holds',
                                 ADMIN_ONLY).result()
        if not ha.consoles_here():
            return None, _failure(STANDBY_TEXT, 503)
        g = (self._cache.get('guests') or {}).get(vmid)
        if g is not None and g.stub:
            return None, _failure(f'The member of VM {vmid} does not answer, its console cannot be opened', 503)
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return None, err
        kind = 'VM' if vm_type == 'qemu' else 'CT'
        status = inst.get('status')
        if status == 'Frozen':
            return None, dict(_failure(f'{kind} {vmid} is paused, resume it first', 409), code=NOT_RUNNING)
        if status not in ('Running', 'Ready'):
            return None, dict(_failure(f'{kind} {vmid} is not running', 409), code=NOT_RUNNING)
        client = self._client
        if client is None or not self.is_connected:
            return None, _failure('The Incus cluster is not connected', 503)
        cols, rows = terminal_size(cols, DEFAULT_COLS), terminal_size(rows, DEFAULT_ROWS)
        if mode == CONSOLE:
            body = {'type': 'console', 'width': cols, 'height': rows}
            if force:
                body['force'] = True
        else:
            body = {'command': list(EXEC_COMMAND), 'interactive': True, 'wait-for-websocket': True,
                    'width': cols, 'height': rows, 'environment': dict(EXEC_ENVIRONMENT)}
        what = f"{vm_type}/{ref['vmid']} ({ref['project']}/{ref['name']})"
        try:
            resp = client.post(instance_path(ref['name'], mode), body, project=ref['project'])
        except IncusError as e:
            return None, _refused(e, kind, ref['vmid'])
        except Exception as e:
            # the HA guard or the federation lease of the cluster
            return None, _failure(_text(client.scrub(f'{type(e).__name__}: {e}'), 300), 503)
        op = resp.metadata if isinstance(resp.metadata, dict) else {}
        md = op.get('metadata') if isinstance(op.get('metadata'), dict) else {}
        fds = md.get('fds') if isinstance(md.get('fds'), dict) else {}
        op_id = resp.operation
        if resp.kind != 'async' or not all(isinstance(fds.get(k), str) and fds.get(k) for k in ('0', 'control')):
            return None, _failure('Incus answered the terminal request without its sockets', 502)
        end = time.monotonic() + FDS_TIMEOUT
        control = data = None
        try:
            # control first, as the incus client does it: a resize may come before the first byte
            control = client.open_operation_socket(op_id, fds['control'], timeout=max(0.5, end - time.monotonic()))
            data = client.open_operation_socket(op_id, fds['0'], timeout=max(0.5, end - time.monotonic()))
        except IncusError as e:
            self.logger.warning(f'The {mode} of {what} did not connect: {e.message}')
            return None, _failure(e.message, 502)
        finally:
            # the secrets go with the answer that brought them; a socket of a session that
            # did not come together is closed (Incus ends the operation with it)
            resp = op = md = fds = None
            if data is None and control is not None:
                try:
                    control.close(timeout=1)
                except Exception:
                    pass
        self.logger.info(f'{"Console" if mode == CONSOLE else "Shell"} of {what} opened for '
                         f'{caller.username}{" (taken over)" if force else ""}')
        return TerminalSession(client, op_id, data, control, mode=mode, what=what), None


def _refused(e, kind, vmid):
    """The answer of a console or exec request Incus refused."""
    text = (e.message or '').lower()
    if 'force is required' in text or 'already connected' in text:
        return {'success': False, 'error': f'Another client holds the console of {kind} {vmid}',
                'http_status': 409, 'code': BUSY}
    if any(t in text for t in _STOPPED_TEXT):
        return {'success': False, 'error': e.message, 'http_status': 409, 'code': NOT_RUNNING}
    return _failure(e.message, e.status if e.status in (400, 403, 404) else 502)
