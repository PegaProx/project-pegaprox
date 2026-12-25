# -*- coding: utf-8 -*-
"""
Incus SPICE - Layer 5
The graphical console of an Incus VM: the vga console of Incus, relayed channel by channel
to spice-html5 in the page.

MK Dec 2026 - Incus support, phase 3b (#542). Mixed into IncusManager. open_spice starts the
vga console of a VM on Incus and holds its control socket; the SpiceConsole it hands out
opens one socket to fd 0 for each SPICE channel the page links (add_channel), and close()
ends them all, control first. spice_check asks everything open_spice asks before it sends.
The page's side of it (the session id, the budgets, the re-check, the relay) is
api/incus_spice_api.py.

Checked against lxc/incus (cmd/incusd/instance_console.go, connectVGA and doVGA of v7.0.2)
and the S0 spike on the lab (Incus 7.0.2, 24.12.2026):

  * POST /1.0/instances/<name>/console {type: vga} answers 202 (an operation of class
    websocket, its location the member of the VM) with two secrets in the operation's
    metadata, fds "0" (data) and "control". Only that answer carries them, and both sockets
    need the trusted client certificate as well as the secret. A POST through another
    member is forwarded
  * every websocket to fd 0 is a new connection to the SPICE socket of QEMU, one SPICE
    channel; one operation serves all of them for as long as it lives. The lab's VM linked
    10 (main, display, cursor, record, playback, usbredir x3, webdav, inputs last)
  * control carries nothing. It has to connect within 10 s or the operation fails; closing
    it (or a DELETE of the operation) ends every channel, and fd 0 answers 500 after that.
    Incus sends no ping and has no idle limit: both are the relay's
  * QEMU runs disable-ticketing=on, so there is no SPICE password
  * the console lock of an instance is shared with the text console: a second POST of
    either type gets 500 "This console is already connected. Force is required to take it
    over."; force cancels the holder (its operation Cancelled, its sockets closed). Only an
    admin may force
  * frames from Incus are 32 KiB at most, frames of spice-html5 132 bytes: FRAME_MAX
    (1 MiB) ends a channel that sends more

A POST whose answer is lost is not sent again: its console lock goes with the operation,
which fails by itself once its control socket did not come within 10 s.

The secret of fd 0 stays in the SpiceConsole for as long as it lives, the one of control
goes with the connect: never in a frame, a repr, a log, a task, the audit or an error text.
"""

import logging
import socket
import threading

from pegaprox.core import ha
from pegaprox.core.incus_client import IncusError, instance_path
from pegaprox.core.incus_console import FDS_TIMEOUT, NOT_RUNNING, STANDBY_TEXT, _refused, socket_readable
from pegaprox.core.incus_guests import _failure, _text
from pegaprox.core.incus_policy import ADMIN_ONLY, Refusal, caller_refusal

FRAME_MAX = 1 << 20             # a frame either way; QEMU sends 32 KiB at most
CHANNEL_OPEN_TIMEOUT = 10.0     # the connect of one fd 0 socket, TLS and upgrade together
CLOSE_WAIT = 3.0                # the close of one socket, its close frame included
FORCE_REFUSED = 'Only an admin may take over a console another client holds'
NOT_A_VM = 'SPICE is the console of a VM; a container has its text console'


class SpiceClosed(Exception):
    """A channel or the whole console ended. The text says why, never with a secret."""


def _write(ws, fn, *args):
    from pegaprox.utils.vnc_polling import write_with_deadline
    return write_with_deadline(ws, fn, *args)


def _shut(ws):
    """Shut the socket under a websocket-client socket down from outside the greenlet that
    reads it, on a dup of its descriptor: no close frame and no TLS write, so it never
    blocks (utils/realtime.py _hang_up does the same for the page's sockets). Its reads end
    with EOF."""
    sock = getattr(ws, 'sock', None)
    try:
        raw = socket.fromfd(sock.fileno(), sock.family, sock.type)
    except (AttributeError, OSError, ValueError):
        return False
    try:
        raw.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    finally:
        raw.close()
    return True


def _close_ws(ws, lock):
    """Close a websocket-client socket under its lock, at most CLOSE_WAIT; shut it down when
    the close does not come through. Never raises."""
    import gevent
    try:
        with gevent.Timeout(CLOSE_WAIT):
            with lock:
                ws.close(timeout=1)
    except BaseException:
        try:
            ws.shutdown()
        except Exception:
            pass


class _FrameTooBig(Exception):
    pass


def _bounded_frames(ws):
    """Put a frame reader on a websocket-client socket that refuses a frame, or a message of
    several, longer than FRAME_MAX from its header, before its payload is read. MK Dec 2026 -
    recv_data reads a whole message first (up to the 2^63 bytes a header may say) and the
    check of recv came after it. False when the socket has no reader of that shape."""
    try:
        from websocket import ABNF
        from websocket._abnf import frame_buffer
    except ImportError:
        return False
    held = getattr(ws, 'frame_buffer', None)
    if not isinstance(held, frame_buffer):
        return False
    data = (ABNF.OPCODE_TEXT, ABNF.OPCODE_BINARY, ABNF.OPCODE_CONT)

    class Bounded(frame_buffer):
        message = 0             # bytes of the message so far, while it has more frames

        def recv_length(self):
            super().recv_length()
            fin, opcode = self.header[0], self.header[4]
            total = self.length + (self.message if opcode == ABNF.OPCODE_CONT else 0)
            if total > FRAME_MAX:
                raise _FrameTooBig()
            if opcode in data:
                self.message = 0 if fin else total

    bounded = Bounded(held.recv, held.skip_utf8_validation)
    bounded.recv_buffer = held.recv_buffer
    ws.frame_buffer = bounded
    return True


class SpiceChannel:
    """The socket to fd 0 of one SPICE channel. recv() hands out what QEMU sent, send() what
    the page sent, close() ends it. One SSL object: every read and write holds its lock, a
    read at most one slice (#713)."""

    def __init__(self, ws):
        from pegaprox.constants import VNC_PVE_RECV_SLICE
        self._ws = ws
        self._lock = threading.Lock()
        self.ended = None           # why it ended, None while it runs
        self.received = 0           # bytes QEMU sent on it
        _bounded_frames(ws)
        try:
            ws.settimeout(VNC_PVE_RECV_SLICE)
        except Exception:
            pass

    def __repr__(self):
        return f'SpiceChannel({"ended" if self.ended else "open"})'

    def _gone(self, why):
        if self.ended is None:
            self.ended = why
        raise SpiceClosed(self.ended)

    def recv(self, timeout=1.0):
        """What QEMU sent, b'' when nothing came within `timeout`. Raises SpiceClosed once
        the channel ended."""
        import websocket
        if self.ended:
            raise SpiceClosed(self.ended)
        s = self._ws.sock
        if s is None:
            self._gone('the channel socket is closed')
        try:
            ready = socket_readable(s, timeout)
        except Exception as e:
            self._gone(f'the channel socket failed ({type(e).__name__})')
        if not ready:
            return b''
        try:
            with self._lock:
                opcode, payload = self._ws.recv_data()
        except websocket.WebSocketTimeoutException:
            # a frame still arriving: websocket-client keeps its start for the next read
            return b''
        except _FrameTooBig:
            self._gone(f'Incus sent a frame of more than {FRAME_MAX >> 20} MiB')
        except Exception as e:
            self._gone(f'the channel socket failed ({type(e).__name__})')
        if opcode not in (websocket.ABNF.OPCODE_BINARY, websocket.ABNF.OPCODE_CONT):
            # a close; Incus drops a channel without one as well
            self._gone('Incus ended the channel')
        data = bytes(payload or b'')
        if len(data) > FRAME_MAX:
            self._gone(f'Incus sent a frame of more than {FRAME_MAX >> 20} MiB')
        self.received += len(data)
        return data

    def send(self, data):
        """Send what the page sent, as one binary message. Raises SpiceClosed."""
        if self.ended:
            raise SpiceClosed(self.ended)
        try:
            with self._lock:
                _write(self._ws, self._ws.send_binary, bytes(data))
        except Exception as e:
            # a write that failed halfway leaves garbage behind it (#713): nothing more goes
            self._gone(f'the channel socket failed ({type(e).__name__})')

    def hang_up(self):
        """End it from outside without blocking (a shutdown, no close frame)."""
        if self.ended is None:
            self.ended = 'hung up'
        _shut(self._ws)

    def close(self):
        if self.ended is None:
            self.ended = 'closed'
        _close_ws(self._ws, self._lock)


class SpiceConsole:
    """The vga console of one VM on Incus: the operation, its control socket for as long as
    the console lives, and a socket to fd 0 for each channel (add_channel). A greenlet sees
    control end: `ended` says why from then on, and every channel goes with it on Incus'
    side. close() ends it all, control first (Incus ends the operation with it)."""

    def __init__(self, client, op_id, data_secret, control, *, what, logger=None):
        from pegaprox.constants import VNC_PVE_RECV_SLICE
        self.what = what
        self._logger = logger or logging.getLogger('Incus')
        self._client = client
        self._op_id = op_id
        self._secret = data_secret
        self._control = control
        self._control_lock = threading.Lock()
        self._lock = threading.Lock()
        self._channels = []
        self.ended = None           # why it ended, None while it runs
        self._closed = False
        try:
            control.settimeout(VNC_PVE_RECV_SLICE)
        except Exception:
            pass
        import gevent
        self._watcher = gevent.spawn(self._watch_control)

    def __repr__(self):
        return f'SpiceConsole({self.what}, {"ended" if self.ended else "open"})'

    def _end(self, why):
        if self.ended is None:
            self.ended = why

    def add_channel(self, timeout=CHANNEL_OPEN_TIMEOUT):
        """A SpiceChannel: a new socket to fd 0, which QEMU takes as one more SPICE channel.
        Raises SpiceClosed when the console ended or Incus did not open it; the text says no
        more than that, what Incus said goes to the log (scrubbed)."""
        if self.ended or self._closed:
            raise SpiceClosed(self.ended or 'closed')
        try:
            ws = self._client.open_operation_socket(self._op_id, self._secret, timeout=timeout)
        except IncusError as e:
            self._logger.warning(f'A SPICE channel of {self.what} did not open: {e.message}')
            raise SpiceClosed('Incus did not open the channel') from None
        ch = SpiceChannel(ws)
        with self._lock:
            late = self._closed
            if not late:
                self._channels.append(ch)
        if late:
            ch.close()
            raise SpiceClosed(self.ended or 'closed')
        return ch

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
            # control carries nothing; recv_data answered a ping already
            if opcode == websocket.ABNF.OPCODE_CLOSE:
                break
        self._end('Incus ended the console')

    def hang_up(self):
        """End it from outside without blocking: control and every channel shut down, no
        close frame. Incus ends the operation once control is gone; close() still runs where
        the session unwinds."""
        self._end('hung up')
        _shut(self._control)
        with self._lock:
            channels = list(self._channels)
        for ch in channels:
            ch.hang_up()

    def close(self, why='closed'):
        """End the console: control first, then every channel. Never raises; a second call
        does nothing."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            channels = list(self._channels)
        self._end(why)
        try:
            self._watcher.kill(block=True, timeout=2)
        except Exception:
            pass
        _close_ws(self._control, self._control_lock)
        for ch in channels:
            ch.close()
        self._secret = None


class IncusSpiceMixin:
    """The SPICE console of a VM (see the module docstring)."""

    def _spice_ref(self, vmid, caller, force):
        """(ref, None) of the VM `vmid` whose vga console the caller may open now, after
        every check that needs nothing sent; or (None, error dict)."""
        no = caller_refusal(caller, self.id)
        if no is not None:
            return None, no.result()
        if force and not caller.is_admin:
            return None, Refusal(FORCE_REFUSED, ADMIN_ONLY).result()
        if not ha.consoles_here():
            return None, _failure(STANDBY_TEXT, 503)
        g = (self._cache.get('guests') or {}).get(vmid)
        if g is not None and g.stub:
            return None, _failure(f'The member of VM {vmid} does not answer, its console cannot be opened', 503)
        if g is not None and g.itype == 'container':
            return None, _failure(NOT_A_VM, 400)
        inst, _etag, ref, err = self._fetch_guest(vmid, 'qemu')
        if err:
            if err.get('http_status') == 400:
                err = _failure(NOT_A_VM, 400)
            return None, err
        status = inst.get('status')
        if status == 'Frozen':
            return None, dict(_failure(f'VM {vmid} is paused, resume it first', 409), code=NOT_RUNNING)
        if status not in ('Running', 'Ready'):
            return None, dict(_failure(f'VM {vmid} is not running', 409), code=NOT_RUNNING)
        if self._client is None or not self.is_connected:
            return None, _failure('The Incus cluster is not connected', 503)
        return ref, None

    def spice_check(self, vmid, *, caller=None, force=False):
        """None when the caller may open the vga console of the VM `vmid` now (asked again
        by open_spice); else {'success': False, 'error', 'http_status'[, 'code']}. One GET
        of the instance, nothing sent. Fail closed: no valid caller is a 403."""
        _ref, err = self._spice_ref(vmid, caller, force)
        return err

    def open_spice(self, vmid, *, caller=None, force=False):
        """(SpiceConsole, None) of the vga console of the VM `vmid`, its control socket
        connected; or (None, {'success': False, 'error', 'http_status'[, 'code']}): 403 for
        no valid caller (before anything goes out) and for force without admin, 400 for a
        container, 409 INCUS_NOT_RUNNING, 409 INCUS_CONSOLE_BUSY for a console another
        client holds (the text console as well), 503 on a standby that serves no users.
        Whether the caller may open it (vm.console on the guest) the route asks, as it asks
        every right. A refusal of the HA guard or the federation's lease is raised."""
        from pegaprox.core.federation import LeaseRefused
        ref, err = self._spice_ref(vmid, caller, force)
        if err:
            return None, err
        client = self._client
        body = {'type': 'vga'}
        if force:
            body['force'] = True
        what = f"qemu/{ref['vmid']} ({ref['project']}/{ref['name']})"
        try:
            resp = client.post(instance_path(ref['name'], 'console'), body, project=ref['project'])
        except IncusError as e:
            return None, _refused(e, 'VM', ref['vmid'])
        except (ha.NoLease, LeaseRefused):
            raise
        except Exception as e:
            return None, _failure(_text(client.scrub(f'{type(e).__name__}: {e}'), 300), 503)
        op = resp.metadata if isinstance(resp.metadata, dict) else {}
        md = op.get('metadata') if isinstance(op.get('metadata'), dict) else {}
        fds = md.get('fds') if isinstance(md.get('fds'), dict) else {}
        op_id = resp.operation
        if resp.kind != 'async' or not all(isinstance(fds.get(k), str) and fds.get(k) for k in ('0', 'control')):
            self._spice_drop(client, op_id, what)
            return None, _failure('Incus answered the console request without its sockets', 502)
        data_secret = fds['0']
        control = None
        try:
            control = client.open_operation_socket(op_id, fds['control'], timeout=FDS_TIMEOUT)
        except IncusError as e:
            self.logger.warning(f'The SPICE console of {what} did not connect: {e.message}')
            self._spice_drop(client, op_id, what)
            return None, _failure(e.message, 502)
        finally:
            # the secret of control goes with the answer that brought it; fd 0's is kept
            resp = op = md = fds = None
        self.logger.info(f'SPICE console of {what} opened for {caller.username}'
                         f'{" (taken over)" if force else ""}')
        return SpiceConsole(client, op_id, data_secret, control, what=what, logger=self.logger), None

    def _spice_drop(self, client, op_id, what):
        """End the operation of a vga console whose control socket did not connect. It holds
        the console lock of the instance (the text console's as well) until Incus fails it
        10 s on, and a click again within those would find the console in use. A DELETE in a
        greenlet of its own, so a cluster that does not answer holds no request; a failure is
        only logged, the operation still fails by itself."""
        if not isinstance(op_id, str) or not op_id:
            return
        import gevent
        logger = self.logger

        def drop():
            try:
                client.cancel(op_id)
            except Exception as e:
                logger.debug(f'The console operation of {what} was not ended: '
                             f'{e.message if isinstance(e, IncusError) else type(e).__name__}')
        gevent.spawn(ha.as_job(drop, f'end of the SPICE console of {what} that did not connect'))


def link_message(data):
    """(channel type, channel id) of the first message of a SPICE channel, the client's
    SpiceLinkHeader ("REDQ", major 2, minor, size) and SpiceLinkMess (connection id, type,
    id, caps), spice-html5 sends both in one; None for anything else."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 22 or bytes(data[:4]) != b'REDQ':
        return None
    major = int.from_bytes(data[4:8], 'little')
    size = int.from_bytes(data[12:16], 'little')
    if major != 2 or not 18 <= size <= 4096:
        return None
    kind, cid = data[20], data[21]
    if not 1 <= kind <= 11:
        return None
    return kind, cid


SPICE_MAIN = 1
CHANNEL_NAMES = {1: 'main', 2: 'display', 3: 'inputs', 4: 'cursor', 5: 'playback', 6: 'record',
                 7: 'tunnel', 8: 'smartcard', 9: 'usbredir', 10: 'port', 11: 'webdav'}
