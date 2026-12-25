"""The websocket side of the Incus protocol fake (tests/_incus_fake.py), and the wire helpers
all parts of the fake share. Import IncusFake from _incus_fake, not this module's mixin.

    r = client.post(instance_path('web1', 'console'), {'type': 'console', 'width': 80, 'height': 24})
    fds = r.metadata['metadata']['fds']           # only the create answer carries them
    ws = client.open_operation_socket(r.operation, fds['0'])
    ws.send_binary(b'stty size\\r')                # the scripted tty answers '24 80'

The upgrade happens inside the fake's _Handler on the same pinned TLS port. The codec is a
small RFC 6455 server: frames in must be masked, frames out are not, a ping gets its pong,
a message holds at most WS_MESSAGE_MAX bytes.

Checked against lxc/incus main, stable-7.0 and stable-6.0 and probed on the lab (Incus 7.0.2,
23.12.2026), MK Dec 2026:
  * GET /1.0/operations/<id>/websocket: unknown operation without secret 400 "Missing
    websocket secret", with one 404; a task operation 500 "Only websocket operations can be
    connected", one that ended 500 "Only running operations can be connected"; another
    client certificate 403 "Requestor mismatch"; no secret 500 "missing secret", a wrong
    one 403 "Forbidden" (os.ErrPermission through SmartError)
  * the secrets of a websocket operation (fds) are in the 202 of its POST only: GET of the
    operation, the list, /wait and the event stream leave them out (operations.go render).
    leak_op_secrets=True puts them back everywhere, as a server that leaks them would
  * every required fd connects within ws_connect_timeout (10 s in Incus), else the
    operation fails "Timed out waiting for websockets to connect"
  * console (type console): fds 0 and control, 0 is required; a second socket for 0 replaces the
    first. The vga console is below (phase 3b)
  * exec interactive: fds 0 and control, both required; not interactive: 0, 1, 2 and control,
    control not required; a second socket for a connected fd is refused after the 101
  * exec and console data are binary messages, control messages JSON text ({"command":
    "window-resize", "args": {"width": "80", "height": "24"}}, {"command": "signal",
    "signal": 15}); every socket gets a ping "keepalive" right away and every 10 s
  * a VM without its agent: the 202 comes, the operation fails "VM agent isn't currently
    running" once the fds are connected (driver_qemu.go errQemuAgentOffline)
  * GET /1.0/events: project and all-projects together 400 "Cannot specify a project when
    requesting all projects", an unknown type 400 '"x" isn't a supported event type',
    logging and network-acl for a restricted certificate 403 "Forbidden", a GET without
    upgrade 400 "Bad Request" (gorilla, plain text); frames are text JSON {type, timestamp,
    metadata, location, project}; ping "keepalive" every 10 s, more than two pongs missing
    closes the stream

Knobs: ws_connect_timeout, ws_ping_interval, leak_op_secrets, exec_env_in_metadata (Incus
7.0.2 puts the exec environment into the operation, newer ones do not), exec_handler,
events_pause()/events_resume(), events_drop(), events_burst(n), events_garbage(), emit().
Records: issued_secrets (every websocket and token secret handed out), event_log, sessions.

Phase 3b, the vga console (MK Dec 2026, instance_console.go connectVGA/doVGA of v7.0.2 and the
S0 spike on the lab, Incus 7.0.2, 24.12.2026), a VgaSession:
  * fds 0 and control. Every websocket to fd 0 is a SPICE channel of its own (a new
    connection to the SPICE socket of QEMU), before control or after it; closing one leaves
    the others and the operation alone. Only control is waited for: 10 s, then the operation
    fails "Timed out waiting for control websocket to connect". Closing control (or DELETE
    of the operation: it ends as Success, lab) ends the operation and drops every channel
    without a close frame (gorilla's Close); fd 0 then answers 500 "Only running operations
    can be connected". No ping from Incus, no idle limit. instance-console {type: vga} once
    control is in
  * the console lock is shared with the text console (the 500 of _console_post); force
    cancels the holder: Cancelled, its sockets dropped
  * a channel speaks the SPICE link as QEMU (disable-ticketing=on): the client's
    SpiceLinkHeader ("REDQ", 2.2) and SpiceLinkMess, the SpiceLinkReply (186 bytes: error, a
    1024-bit RSA public key, common caps auth selection, auth spice and mini header), the
    132-byte ticket (any), the link result 0; then mini-header messages. The main channel
    gets SPICE_MSG_MAIN_INIT and answers ATTACH_CHANNELS with the 9 channels the lab's vm1
    lists (SPICE_CHANNELS), so spice-html5 links 10 in all. Frames to the client are 32 KiB
    at most. A wrong magic gets the link error INVALID_MAGIC, a channel with a connection id
    no main channel of the session gave BAD_CONNECTION_ID (fake), then the socket goes
Knobs: spice_supported (False: every fd 0 socket is upgraded and dropped at once, the text
"SPICE is not supported by the host" goes to vga_refusals, as Incus logs it), spice_handler
(channel, msg_type, payload) -> bytes to send or None, for a message after the link;
vga_raw(channel, payload) -> bytes or None takes every fd 0 message instead of the SPICE
model (a plain relay test). Records: VgaSession.channels (VgaChannel: type, id, link_error,
linked, up, down, frames_in, frames_out, messages, closed_by), vga_refusals.
"""
import base64
import datetime
import hashlib
import json
import re
import secrets as _secrets
import socket
import struct
import threading
import time
from collections import deque
from urllib.parse import quote

GIB = 1 << 30
WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
WS_MESSAGE_MAX = 1 << 20
OP_CONT, OP_TEXT, OP_BIN, OP_CLOSE, OP_PING, OP_PONG = 0, 1, 2, 8, 9, 10
EVENT_TYPES = ('logging', 'operation', 'lifecycle', 'network-acl')
PRIVILEGED_EVENT_TYPES = ('logging', 'network-acl')
CONNECT_SECRET_KEYS = ('control', 'fs', 'criu', 'fds')
EVENT_BACKLOG = 1000

# SPICE (spice-protocol enums.h, spice-html5 enums.js; what QEMU answered in the S0 spike)
SPICE_MAGIC = b'REDQ'
SPICE_LINK_HEADER = struct.Struct('<4sIII')           # magic, major, minor, size
SPICE_LINK_MESS = struct.Struct('<IBBIII')            # connection_id, type, id, common caps, channel caps, offset
SPICE_MINI_HEADER = struct.Struct('<HI')              # type, size
SPICE_PUBKEY_BYTES = 162
SPICE_TICKET_BYTES = 132                              # auth mechanism u32 + 128 bytes RSA
SPICE_LINK_ERR_OK, SPICE_LINK_ERR_INVALID_MAGIC, SPICE_LINK_ERR_VERSION_MISMATCH = 0, 2, 4
SPICE_LINK_ERR_BAD_CONNECTION_ID = 8
SPICE_COMMON_CAPS = (1 << 0) | (1 << 1) | (1 << 3)    # auth selection, auth spice, mini header
SPICE_MSG_MAIN_INIT, SPICE_MSG_MAIN_CHANNELS_LIST, SPICE_MSGC_MAIN_ATTACH_CHANNELS = 103, 104, 104
SPICE_CHANNEL_NAMES = {1: 'main', 2: 'display', 3: 'inputs', 4: 'cursor', 5: 'playback', 6: 'record',
                       9: 'usbredir', 10: 'port', 11: 'webdav'}
# what QEMU listed to the main channel of the lab's vm1, in that order (S0): with main, 10
SPICE_CHANNELS = ((2, 0), (4, 0), (6, 0), (5, 0), (9, 2), (9, 1), (9, 0), (11, 0), (3, 0))
VGA_FRAME_MAX = 32 << 10
_SPICE_KEY = []


# ---------------------------------------------------------------------------
# wire helpers (here and not in _incus_fake, so the store and this module need no import of it)
# ---------------------------------------------------------------------------

def _rfc3339(ts=None):
    dt = datetime.datetime.now(datetime.timezone.utc) if ts is None else ts
    return dt.strftime('%Y-%m-%dT%H:%M:%S.%fZ')


class _Reply(Exception):
    """Raised by a route to answer with an error envelope."""

    def __init__(self, status, message):
        self.status = status
        self.message = message
        super().__init__(message)


def _envelope(doc, status, headers=None):
    h = {'Content-Type': 'application/json'}
    h.update(headers or {})
    return status, h, json.dumps(doc).encode()


def _sync(metadata, status=200, headers=None):
    return _envelope({'type': 'sync', 'status': 'Success', 'status_code': 200, 'operation': '',
                      'error_code': 0, 'error': '', 'metadata': metadata}, status, headers)


def _async(op):
    # the create answer is the one render that carries the secrets of a websocket operation
    return _envelope({'type': 'async', 'status': 'Operation created', 'status_code': 100,
                      'operation': f'/1.0/operations/{op.id}', 'error_code': 0, 'error': '',
                      'metadata': op.render(secrets=True)}, 202, {'Location': f'/1.0/operations/{op.id}'})


def _error(status, message):
    return _envelope({'type': 'error', 'status': '', 'status_code': 0, 'operation': '',
                      'error_code': status, 'error': message, 'metadata': None}, status)


def _recursion(call):
    try:
        return int(call.query.get('recursion') or 0)
    except ValueError:
        return 0


def _public(d):
    return {k: v for k, v in d.items() if not k.startswith('_')}


def _inst_url(inst, *rest):
    url = f'/1.0/instances/{quote(inst["name"], safe="")}' + ''.join('/' + quote(r, safe='') for r in rest)
    return url + (f'?project={quote(inst["project"], safe="")}' if inst['project'] != 'default' else '')


def _bytes(text):
    m = re.match(r'^\s*(\d+(?:\.\d+)?)\s*([KMGTP]i?B|B)?\s*$', str(text or ''))
    if not m:
        return 0
    n = float(m.group(1))
    unit = (m.group(2) or 'B').upper()
    mult = {'B': 1, 'KB': 1000, 'MB': 1000 ** 2, 'GB': 1000 ** 3, 'TB': 1000 ** 4, 'PB': 1000 ** 5,
            'KIB': 1 << 10, 'MIB': 1 << 20, 'GIB': 1 << 30, 'TIB': 1 << 40, 'PIB': 1 << 50}[unit]
    return int(n * mult)


def _int(text, default=0):
    try:
        return int(str(text))
    except (TypeError, ValueError):
        return default


def _body(call):
    return call.json if isinstance(call.json, dict) else {}


def _byte_size(n):
    # units.GetByteSizeString(n, 2): decimal units, two places
    n = float(n)
    for unit in ('B', 'kB', 'MB', 'GB', 'TB'):
        if n < 1000 or unit == 'TB':
            return f'{int(n)}{unit}' if unit == 'B' else f'{n:.2f}{unit}'
        n /= 1000.0


# ---------------------------------------------------------------------------
# RFC 6455, the server side
# ---------------------------------------------------------------------------

class WsClosed(Exception):
    pass


def _unmask(data, key):
    n = len(data)
    if not n:
        return b''
    k = (key * (n // 4 + 1))[:n]
    return (int.from_bytes(data, 'big') ^ int.from_bytes(k, 'big')).to_bytes(n, 'big')


def accept_key(key):
    return base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()


def is_upgrade(headers):
    return (str(headers.get('Upgrade') or '').lower() == 'websocket'
            and 'upgrade' in str(headers.get('Connection') or '').lower())


class WsConn:
    """One server websocket over the TLS stream of a _Handler (after upgrade())."""

    def __init__(self, handler, close_grace=1.0):
        self._r = handler.rfile
        self._w = handler.wfile
        self._sock = handler.connection
        self._lock = threading.Lock()
        self._grace = close_grace
        self.peer_fp = handler.peer_fp
        self.closed = False
        self.close_code = None       # what the peer sent in its close frame
        self.pongs = 0
        self.pings_sent = 0

    def _read(self, n):
        data = self._r.read(n) if n else b''
        if data is None or len(data) < n:
            raise WsClosed()
        return data

    def recv(self):
        """(opcode, payload) of the next text or binary message, None once the socket is gone.
        Pings are answered, pongs counted, fragments joined."""
        parts, first, size = [], None, 0
        try:
            while True:
                b0, b1 = self._read(2)
                fin, op = b0 & 0x80, b0 & 0x0F
                n = b1 & 0x7F
                if n == 126:
                    n = struct.unpack('!H', self._read(2))[0]
                elif n == 127:
                    n = struct.unpack('!Q', self._read(8))[0]
                if b0 & 0x70 or not b1 & 0x80:
                    self.close(1002)       # reserved bits, or a client frame without a mask
                    return None
                if n > WS_MESSAGE_MAX or size + n > WS_MESSAGE_MAX:
                    self.close(1009)
                    return None
                key = self._read(4)
                payload = _unmask(self._read(n), key)
                if op == OP_CLOSE:
                    self.close_code = struct.unpack('!H', payload[:2])[0] if len(payload) >= 2 else 1005
                    self.close(self.close_code if self.close_code != 1005 else 1000)
                    return None
                if op == OP_PING:
                    self._send(OP_PONG, payload)
                    continue
                if op == OP_PONG:
                    self.pongs += 1
                    continue
                if op not in (OP_CONT, OP_TEXT, OP_BIN) or (op == OP_CONT) == (first is None):
                    self.close(1002)
                    return None
                first = first if first is not None else op
                parts.append(payload)
                size += n
                if fin:
                    return first, b''.join(parts)
        except Exception:
            self.closed = True
            return None

    def _send(self, opcode, payload):
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([n])
        elif n < 65536:
            head += bytes([126]) + struct.pack('!H', n)
        else:
            head += bytes([127]) + struct.pack('!Q', n)
        with self._lock:
            if self.closed and opcode != OP_CLOSE:
                raise WsClosed()
            self._w.write(head + payload)

    def send(self, data):
        """str as a text message, bytes as a binary one. False once closed."""
        try:
            if isinstance(data, str):
                self._send(OP_TEXT, data.encode())
            else:
                self._send(OP_BIN, bytes(data))
            return True
        except Exception:
            self.closed = True
            return False

    def ping(self, payload=b'keepalive'):
        try:
            self._send(OP_PING, payload)
            self.pings_sent += 1
            return True
        except Exception:
            self.closed = True
            return False

    def close(self, code=1000, reason=''):
        """The close frame, then the socket goes after a grace for the peer's answer."""
        if self.closed:
            return
        try:
            self._send(OP_CLOSE, struct.pack('!H', code) + reason.encode()[:120])
        except Exception:
            pass
        self.closed = True
        threading.Thread(target=self._shut_later, daemon=True).start()

    def _shut_later(self):
        time.sleep(self._grace)
        self.drop()

    def drop(self):
        """Gone without a close frame, as a broken connection."""
        self.closed = True
        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def upgrade(handler):
    """Answer the upgrade of handler's request with 101 and return the WsConn. None (and a 400
    as gorilla writes it) for a request that asks for no websocket."""
    h = handler.headers
    key = h.get('Sec-WebSocket-Key')
    if not is_upgrade(h) or h.get('Sec-WebSocket-Version') != '13' or not key:
        handler._write(400, {'Content-Type': 'text/plain; charset=utf-8',
                             'X-Content-Type-Options': 'nosniff'}, b'Bad Request\n')
        return None
    handler.send_response(101, 'Switching Protocols')
    handler.send_header('Upgrade', 'websocket')
    handler.send_header('Connection', 'Upgrade')
    handler.send_header('Sec-WebSocket-Accept', accept_key(key))
    handler.end_headers()
    handler.close_connection = True
    try:
        handler.connection.settimeout(None)
    except OSError:
        pass
    return WsConn(handler)


# ---------------------------------------------------------------------------
# operation sockets: console and exec
# ---------------------------------------------------------------------------

class OpSession:
    """The fds of one websocket operation and what runs once they are connected."""

    def __init__(self, fake, op, kind, inst, *, interactive=True, width=0, height=0, command=None,
                 fds=('0', 'control'), required=('0',)):
        self.fake = fake
        self.op = op
        self.kind = kind                  # 'console' or 'exec'
        self.inst = inst
        self.vga = kind == 'console' and tuple(required) == ('control',)
        self.interactive = interactive
        self.command = list(command or [])
        self.size = (int(width or 0), int(height or 0))   # cols, rows
        self.secrets = {fd: _secrets.token_hex(32) for fd in fds}
        self.required = tuple(required)
        self.conns = {fd: None for fd in fds}
        self.lock = threading.Lock()
        self.started = False
        self.ended = False
        self.input = bytearray()          # every byte the client sent on fd 0
        self.resizes = []                 # (cols, rows) of each window-resize
        self.signals = []
        self._line = bytearray()
        self._early = bytearray()         # what came on fd 0 before every fd was in
        fake.issued_secrets.extend(self.secrets.values())
        self.timer = threading.Timer(fake.ws_connect_timeout, self._connect_timeout)
        self.timer.daemon = True
        self.timer.start()

    def fds_metadata(self):
        return dict(self.secrets)

    def fd_for(self, secret):
        for fd, s in self.secrets.items():
            if secret == s:
                return fd
        return None

    def _connect_timeout(self):
        with self.lock:
            if self.started or self.ended:
                return
        self.end('failure', 'Timed out waiting for websockets to connect')

    def attach(self, fd, conn):
        """A socket for fd: False when it may not take one (exec: already connected)."""
        with self.lock:
            if self.ended:
                return False
            old = self.conns.get(fd)
            if old is not None and not old.closed and self.kind == 'exec':
                return False
            self.conns[fd] = conn
            ready = not self.started and all(self.conns[f] is not None for f in self.required)
            if ready:
                self.started = True
        conn.ping()
        if old is not None and self.kind == 'console':
            old.drop()
        if ready:
            self._start()
        return True

    def serve(self, fd, conn):
        """Read the socket of fd until it closes (the _Handler thread of that socket)."""
        while True:
            msg = conn.recv()
            if msg is None:
                break
            opcode, payload = msg
            if fd == 'control':
                self._control(payload)
            elif fd == '0' and self.started:
                self._data(payload)
            elif fd == '0':
                self._early.extend(payload)
        if self.ended or self.conns.get(fd) is not conn:
            return
        if fd == '0' and not self.vga:
            # the mirror of the console ends with its socket; an exec shell gets a hangup
            if self.kind == 'console':
                self.end('success')
            else:
                self.end('success', metadata={'return': 129})
        elif fd == 'control' and self.vga:
            self.end('success')
        elif fd == 'control' and self.kind == 'exec' and self.interactive and self.started:
            # Incus kills the command when the control socket goes
            self.end('success', metadata={'return': 137})

    def _start(self):
        if self.kind == 'exec' and self.inst['type'] == 'virtual-machine' and not self.inst.get('_agent'):
            self.end('failure', "VM agent isn't currently running")
            return
        if self.kind == 'exec' and not self.interactive:
            rc, out, err = self.fake.exec_handler(self.inst, self.command)
            self._write('1', out)
            self._write('2', err)
            self.end('success', metadata={'return': rc})
            return
        if self.vga:
            return
        if self.kind == 'console':
            self._write('0', self.inst.get('_tty_banner') or f'\r\n{self.inst["name"]} login: '.encode())
        else:
            self._write('0', self._prompt())
        if self._early:
            early, self._early = bytes(self._early), bytearray()
            self._data(early)

    def _prompt(self):
        return f'root@{self.inst["name"]}:~# '.encode()

    def _write(self, fd, data):
        conn = self.conns.get(fd)
        if data and conn is not None:
            conn.send(bytes(data))

    def _data(self, payload):
        self.input.extend(payload)
        out = bytearray()
        for ch in payload:
            if ch in (13, 10):
                out += b'\r\n'
                line = self._line.decode('utf-8', 'replace').strip()
                self._line.clear()
                reply = self._line_reply(line)
                if reply is None:
                    self._write('0', bytes(out))
                    self.end('success', metadata={'return': 0})
                    return
                out += reply
            elif ch in (8, 127):
                if self._line:
                    self._line.pop()
                    out += b'\x08 \x08'
            else:
                self._line.append(ch)
                out.append(ch)
        self._write('0', bytes(out))

    def _line_reply(self, line):
        """What the scripted tty prints for a line; None ends an exec shell."""
        custom = self.inst.get('_shell')
        if callable(custom):
            got = custom(line, self)
            if got is not None:
                return got if isinstance(got, bytes) else str(got).encode()
        if line in ('exit', 'logout') and self.kind == 'exec':
            return None
        text = ''
        if line == 'stty size':
            cols, rows = self.size
            text = f'{rows} {cols}\r\n'
        elif line == 'hostname':
            text = self.inst['name'] + '\r\n'
        tail = self._prompt() if self.kind == 'exec' else (b'' if line else f'{self.inst["name"]} login: '.encode())
        return text.encode() + tail

    def _control(self, payload):
        try:
            doc = json.loads(payload)
        except ValueError:
            return
        if not isinstance(doc, dict):
            return
        cmd = doc.get('command')
        args = doc.get('args') if isinstance(doc.get('args'), dict) else {}
        if cmd == 'window-resize' and (self.kind == 'console' or self.interactive):
            w, h = _int(args.get('width'), -1), _int(args.get('height'), -1)
            if w >= 0 and h >= 0:
                self.size = (w, h)
                self.resizes.append((w, h))
                self.inst.setdefault('_resizes', []).append((w, h))
        elif cmd == 'signal' and self.kind == 'exec':
            self.signals.append(doc.get('signal'))

    def end(self, outcome, err='', metadata=None):
        with self.lock:
            if self.ended:
                return
            self.ended = True
            conns = [c for c in self.conns.values() if c is not None]
        if metadata:
            self.op.metadata.update(metadata)
        with self.fake.lock:
            self.op.finish(outcome, err)
        for c in conns:
            c.close()

    def deleted(self):
        """DELETE of the operation."""
        self.end('cancelled')


def _spice_pubkey():
    # one RSA key per process: QEMU sends its public key in every link reply
    if not _SPICE_KEY:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        key = rsa.generate_private_key(65537, 1024)
        _SPICE_KEY.append(key.public_key().public_bytes(serialization.Encoding.DER,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo))
    return _SPICE_KEY[0]


def spice_link(channel_type, channel_id=0, connection_id=0):
    """The bytes a SPICE client sends first: SpiceLinkHeader and SpiceLinkMess with the common
    caps of spice-html5 (auth selection, mini header) and no channel caps."""
    caps = struct.pack('<I', (1 << 0) | (1 << 3))
    mess = SPICE_LINK_MESS.pack(connection_id, channel_type, channel_id, 1, 0, SPICE_LINK_MESS.size) + caps
    return SPICE_LINK_HEADER.pack(SPICE_MAGIC, 2, 2, len(mess)) + mess


def spice_message(msg_type, payload=b''):
    """One message after the link, with the mini header."""
    return SPICE_MINI_HEADER.pack(msg_type, len(payload)) + bytes(payload)


class VgaChannel:
    """One websocket to fd 0 of a vga console: one SPICE channel (see the module docstring)."""

    def __init__(self, session, conn, index):
        self.session = session
        self.conn = conn
        self.index = index
        self.type = None
        self.id = None
        self.connection_id = None
        self.session_id = None            # what MAIN_INIT gave, on the main channel
        self.link_error = None
        self.linked = False               # the link result 0 went out
        self.state = 'header'
        self.up = 0                       # bytes from the client
        self.down = 0                     # bytes to the client
        self.frames_in = []
        self.frames_out = []
        self.messages = []                # (type, size) of each message after the link
        self.closed_by = None             # 'client' or 'incus'
        self._buf = bytearray()
        self._need = SPICE_LINK_HEADER.size

    @property
    def name(self):
        return SPICE_CHANNEL_NAMES.get(self.type, str(self.type))

    def push(self, data):
        """Bytes to the client, in frames of VGA_FRAME_MAX at most. False once gone."""
        data = bytes(data)
        for i in range(0, len(data), VGA_FRAME_MAX):
            piece = data[i:i + VGA_FRAME_MAX]
            if not self.conn.send(piece):
                return False
            self.down += len(piece)
            self.frames_out.append(len(piece))
        return True

    def send_message(self, msg_type, payload=b''):
        return self.push(spice_message(msg_type, payload))

    def run(self):
        while True:
            msg = self.conn.recv()
            if msg is None:
                break
            payload = msg[1]
            self.up += len(payload)
            self.frames_in.append(len(payload))
            raw = self.session.fake.vga_raw
            if callable(raw):
                out = raw(self, payload)
                if out:
                    self.push(out)
                continue
            if not self._feed(payload):
                self.closed_by = 'incus'
                self.conn.drop()
                break
        if self.closed_by is None:
            self.closed_by = 'incus' if self.session.ended else 'client'
        if self.type == 1 and self.closed_by == 'client' and self.session_id is not None:
            # spice-server drops the client with its main channel: every channel of that session
            for c in self.session.channels:
                if c is not self and c.connection_id == self.session_id and c.closed_by is None:
                    c.closed_by = 'incus'
                    c.conn.drop()

    def _feed(self, data):
        """Parse what came; False when the channel goes (a link error)."""
        self._buf.extend(data)
        while len(self._buf) >= self._need:
            chunk = bytes(self._buf[:self._need])
            del self._buf[:self._need]
            if not self._step(chunk):
                return False
        return True

    def _link_reply(self, error):
        caps = struct.pack('<II', SPICE_COMMON_CAPS, 0)
        body = struct.pack('<I', error) + _spice_pubkey() + struct.pack('<III', 1, 1, 4 + SPICE_PUBKEY_BYTES + 12) + caps
        self.push(SPICE_LINK_HEADER.pack(SPICE_MAGIC, 2, 2, len(body)) + body)

    def _step(self, chunk):
        if self.state == 'header':
            magic, major, _minor, size = SPICE_LINK_HEADER.unpack(chunk)
            if magic != SPICE_MAGIC or major != 2:
                self.link_error = SPICE_LINK_ERR_INVALID_MAGIC if magic != SPICE_MAGIC else SPICE_LINK_ERR_VERSION_MISMATCH
                self._link_reply(self.link_error)
                return False
            self.state, self._need = 'link', max(SPICE_LINK_MESS.size, size)
            return True
        if self.state == 'link':
            self.connection_id, self.type, self.id = SPICE_LINK_MESS.unpack(chunk[:SPICE_LINK_MESS.size])[:3]
            self.link_error = SPICE_LINK_ERR_OK
            self._link_reply(SPICE_LINK_ERR_OK)
            self.state, self._need = 'ticket', SPICE_TICKET_BYTES
            return True
        if self.state == 'ticket':
            # disable-ticketing=on: any ticket goes; another channel needs a live main one (fake)
            known = {c.session_id for c in self.session.channels if c.session_id is not None and c.closed_by is None}
            if self.type != 1 and self.connection_id not in known:
                self.link_error = SPICE_LINK_ERR_BAD_CONNECTION_ID
                self.push(struct.pack('<I', SPICE_LINK_ERR_BAD_CONNECTION_ID))
                return False
            self.push(struct.pack('<I', SPICE_LINK_ERR_OK))
            self.linked = True
            self.state, self._need = 'head', SPICE_MINI_HEADER.size
            if self.type == 1:
                self.session_id = _secrets.randbits(31) + 1
                # session_id, display channels hint, mouse modes (server|client), current (server),
                # agent connected, agent tokens, multi media time, ram hint
                self.send_message(SPICE_MSG_MAIN_INIT, struct.pack('<8I', self.session_id, 1, 3, 1, 0, 0, 0, 0))
            return True
        if self.state == 'head':
            self._type, size = SPICE_MINI_HEADER.unpack(chunk)
            if size:
                self.state, self._need = 'body', size
                return True
            chunk = b''
        self.state, self._need = 'head', SPICE_MINI_HEADER.size
        msg_type = self._type
        self.messages.append((msg_type, len(chunk)))
        handler = self.session.fake.spice_handler
        out = handler(self, msg_type, chunk) if callable(handler) else None
        if out:
            self.push(out)
        elif self.type == 1 and msg_type == SPICE_MSGC_MAIN_ATTACH_CHANNELS:
            listed = struct.pack('<I', len(SPICE_CHANNELS)) + b''.join(struct.pack('<BB', t, i) for t, i in SPICE_CHANNELS)
            self.send_message(SPICE_MSG_MAIN_CHANNELS_LIST, listed)
        return True


class VgaSession(OpSession):
    """The vga console of a VM (see the module docstring): fd 0 takes any number of sockets,
    each its own SPICE channel; control alone is waited for and ends them all."""

    def __init__(self, fake, op, inst):
        super().__init__(fake, op, 'console', inst, fds=('0', 'control'), required=('control',))
        self.channels = []
        self.controls = []

    def _connect_timeout(self):
        with self.lock:
            if self.started or self.ended:
                return
        self.end('failure', 'Timed out waiting for control websocket to connect')

    def attach(self, fd, conn):
        first = False
        with self.lock:
            if self.ended:
                return False
            if fd == 'control':
                self.controls.append(conn)
                if self.conns['control'] is None:
                    self.conns['control'] = conn
                    self.started = first = True
            else:
                self.channels.append(VgaChannel(self, conn, len(self.channels)))
        if first:
            self.fake.lifecycle('instance-console', _inst_url(self.inst), self.inst['project'], self.inst['name'],
                                context={'type': 'vga'}, caller_fp=conn.peer_fp, location=self.inst['location'])
        return True

    def serve(self, fd, conn):
        if fd == 'control':
            while conn.recv() is not None:
                pass        # control carries nothing
            if conn is self.conns.get('control'):
                self.end('success')
            return
        with self.lock:
            ch = next(c for c in self.channels if c.conn is conn)
        if not self.fake.spice_supported:
            self.fake.vga_refusals.append('SPICE is not supported by the host')
            ch.closed_by = 'incus'
            conn.drop()
            return
        ch.run()

    def end(self, outcome, err='', metadata=None):
        with self.lock:
            if self.ended:
                return
            self.ended = True
            conns = list(self.controls) + [c.conn for c in self.channels]
            for c in self.channels:
                if c.closed_by is None:
                    c.closed_by = 'incus'
        self.timer.cancel()
        with self.fake.lock:
            self.op.finish(outcome, err)
        for c in conns:
            c.drop()

    def deleted(self):
        # lab (S0): a DELETE ends doVGA as control closing does, the operation is a Success
        self.end('success')

    def linked(self):
        """The channels that finished their link, in the order they came."""
        with self.lock:
            return [c for c in self.channels if c.linked]


# ---------------------------------------------------------------------------
# event listeners
# ---------------------------------------------------------------------------

class EventListener:
    def __init__(self, fake, conn, types, project, projects):
        self.fake = fake
        self.conn = conn
        self.types = tuple(types)
        self.project = project            # None: all projects
        self.projects = projects          # a restricted certificate's projects, else None
        self.queue = deque(maxlen=EVENT_BACKLOG)
        self.cond = threading.Condition()
        self.sent = 0

    def wants(self, event):
        if event['type'] not in self.types:
            return False
        proj = event.get('project') or 'default'
        if self.project is not None:
            return proj == self.project
        return self.projects is None or proj in self.projects

    def push(self, raw):
        with self.cond:
            self.queue.append(raw)
            self.cond.notify()

    def writer(self):
        while not self.conn.closed:
            with self.cond:
                while (not self.queue or self.fake._events_paused) and not self.conn.closed:
                    self.cond.wait(0.05)
                batch = [] if self.fake._events_paused else list(self.queue)
                if batch:
                    self.queue.clear()
            for raw in batch:
                if not self.conn.send(raw):
                    return
                self.sent += 1

    def pinger(self):
        interval = self.fake.ws_ping_interval
        while not self.conn.closed:
            if self.conn.pings_sent - self.conn.pongs > 2:
                self.conn.drop()
                return
            self.conn.ping()
            end = time.monotonic() + interval
            while time.monotonic() < end and not self.conn.closed:
                time.sleep(min(0.05, interval))


# ---------------------------------------------------------------------------
# the mixin: what IncusFake gets from this module
# ---------------------------------------------------------------------------

class WsMixin:
    ws_connect_timeout = 10.0
    ws_ping_interval = 10.0
    leak_op_secrets = False
    exec_env_in_metadata = True
    spice_supported = True
    spice_handler = None
    vga_raw = None

    def _ws_init(self):
        self.issued_secrets = []
        self.sessions = []
        self.vga_refusals = []
        self.listeners = []
        self.event_log = deque(maxlen=5000)
        self._events_paused = False
        self.exec_handler = lambda inst, command: (0, b'', b'')

    def _ws_stop(self):
        for session in list(self.sessions):
            session.timer.cancel()
        with self.lock:
            listeners = list(self.listeners)
        for li in listeners:
            li.conn.drop()

    # -- events ----------------------------------------------------------------

    def emit(self, etype, metadata, project='default', location=None):
        """One event to every listener that wants it (and to event_log)."""
        event = {'type': etype, 'timestamp': _rfc3339(), 'metadata': metadata,
                 'location': location or (self.self_member if self.clustered else 'none'),
                 'project': project or 'default'}
        raw = json.dumps(event)
        with self.lock:
            self.event_log.append(event)
            listeners = list(self.listeners)
        for li in listeners:
            if li.wants(event):
                li.push(raw)
        return event

    def lifecycle(self, action, source, project='default', name=None, context=None, caller_fp=None,
                  location=None):
        md = {'action': action, 'source': source}
        if context:
            md['context'] = context
        md['requestor'] = {'username': caller_fp or 'fake', 'protocol': 'tls',
                           'address': f'{self.host}:{self.port}'}
        if name:
            md['name'] = name
            md['project'] = project
        return self.emit('lifecycle', md, project=project, location=location)

    def _op_event(self, op, status=None):
        md = op.render(secrets=self.leak_op_secrets)
        if status is not None:
            md['status'], md['status_code'] = status
        self.emit('operation', md, project=op.project, location=op.location)

    def events_pause(self):
        self._events_paused = True

    def events_resume(self):
        self._events_paused = False

    def events_drop(self):
        """Every event stream breaks off, no close frame."""
        with self.lock:
            listeners = list(self.listeners)
        for li in listeners:
            li.conn.drop()

    def events_burst(self, n, project='default'):
        for i in range(int(n)):
            self.lifecycle('instance-updated', f'/1.0/instances/burst{i}', project=project, name=f'burst{i}')

    def events_garbage(self):
        """A text frame that is no JSON on every stream."""
        with self.lock:
            listeners = list(self.listeners)
        for li in listeners:
            li.push('{"type": "lifecycle", "metadata": ')

    def event_listener_count(self):
        with self.lock:
            return len([li for li in self.listeners if not li.conn.closed])

    # -- upgrades --------------------------------------------------------------

    _OP_WS_RE = re.compile(r'^/1\.0/operations/([^/]+)/websocket$')

    def is_ws_path(self, path):
        return path == '/1.0/events' or bool(self._OP_WS_RE.match(path))

    def ws_serve(self, handler, call):
        """A GET of an upgrade path: refusals as Incus answers them, else 101 and the session."""
        try:
            caller = self._need_trust(call)
            if call.path == '/1.0/events':
                return self._events_ws(handler, call, caller)
            return self._op_ws(handler, call, caller, self._OP_WS_RE.match(call.path).group(1))
        except _Reply as r:
            status, headers, out = _error(r.status, r.message)
            handler._write(status, headers, out)

    def _op_ws(self, handler, call, caller, op_id):
        secret = call.query.get('secret') or ''
        with self.lock:
            op = self.operations.get(op_id)
        if op is None:
            if not secret:
                raise _Reply(400, 'Missing websocket secret')
            raise _Reply(404, 'Operation not found')
        self._check_project(op.project, caller)
        if op.cls != 'websocket':
            raise _Reply(500, 'Only websocket operations can be connected')
        if op.status_code != 103:
            raise _Reply(500, 'Only running operations can be connected')
        if op.requestor != call.fingerprint:
            raise _Reply(403, 'Requestor mismatch')
        if not secret:
            raise _Reply(500, 'missing secret')
        session = op.ws
        fd = session.fd_for(secret) if session is not None else None
        if fd is None:
            raise _Reply(403, 'Forbidden')
        conn = upgrade(handler)
        if conn is None:
            return
        if not session.attach(fd, conn):
            conn.drop()
            return
        session.serve(fd, conn)

    def _events_ws(self, handler, call, caller):
        project = call.query.get('project') or ''
        everywhere = call.query.get('all-projects') in ('true', '1')
        if everywhere and project:
            raise _Reply(400, 'Cannot specify a project when requesting all projects')
        if not everywhere:
            project = project or 'default'
            self._check_project(project, caller)
        raw = call.query.get('type') or ''
        types = [t for t in raw.split(',')] if raw else [
            t for t in EVENT_TYPES if not (caller['restricted'] and t in PRIVILEGED_EVENT_TYPES)]
        for t in types:
            if t not in EVENT_TYPES:
                raise _Reply(400, f'"{t}" isn\'t a supported event type')
        if caller['restricted'] and any(t in PRIVILEGED_EVENT_TYPES for t in types):
            raise _Reply(403, 'Forbidden')
        conn = upgrade(handler)
        if conn is None:
            return
        li = EventListener(self, conn, dict.fromkeys(types), None if everywhere else project,
                           list(caller['projects']) if caller['restricted'] else None)
        with self.lock:
            self.listeners.append(li)
        threading.Thread(target=li.writer, daemon=True).start()
        threading.Thread(target=li.pinger, daemon=True).start()
        try:
            while conn.recv() is not None:
                pass        # Incus reads nothing from a listener but the close
        finally:
            conn.closed = True
            with li.cond:
                li.cond.notify_all()
            with self.lock:
                if li in self.listeners:
                    self.listeners.remove(li)

    # -- console and exec --------------------------------------------------------

    def _console_post(self, call, caller, inst):
        body = _body(call)
        ctype = body.get('type') or 'console'
        if ctype not in ('console', 'vga'):
            raise _Reply(400, f'Unknown console type "{ctype}"')
        if ctype == 'vga' and inst['type'] != 'virtual-machine':
            raise _Reply(400, 'VGA console is only supported by virtual machines')
        self._running_or_refuse(inst)
        with self.lock:
            running = [o for o in self.operations.values()
                       if o.cls == 'websocket' and o.description == 'Showing console' and o.status_code == 103
                       and o.project == inst['project'] and o.ws is not None and o.ws.inst is inst]
        if running and not body.get('force'):
            raise _Reply(500, 'This console is already connected. Force is required to take it over.')
        for o in running:
            o.ws.end('cancelled')
        op = self._ws_op(inst, 'Showing console', call)
        if ctype == 'vga':
            op.ws = VgaSession(self, op, inst)
        else:
            op.ws = OpSession(self, op, 'console', inst, width=body.get('width'), height=body.get('height'),
                              fds=('0', 'control'), required=('0',))
        op.metadata = {'fds': op.ws.fds_metadata()}
        self.sessions.append(op.ws)
        self._op_event(op, ('Pending', 105))
        self._op_event(op)
        return _async(op)

    def _exec_post(self, call, caller, inst):
        body = _body(call)
        if body.get('record-output') and body.get('wait-for-websocket'):
            raise _Reply(400, 'Cannot use "record-output" in combination with "wait-for-websocket"')
        if body.get('interactive') and body.get('record-output'):
            raise _Reply(400, 'Cannot use "interactive" in combination with "record-output"')
        self._running_or_refuse(inst)
        command = body.get('command') if isinstance(body.get('command'), list) else []
        env = {}
        for k, v in self._expanded(inst)[0].items():
            if k.startswith('environment.'):
                env[k[len('environment.'):]] = v
        env.update({str(k): str(v) for k, v in (body.get('environment') or {}).items()})
        env.setdefault('PATH', '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin')
        if not _int(body.get('user')):
            env.setdefault('HOME', '/root')
            env.setdefault('USER', 'root')
        env.setdefault('LANG', 'C.UTF-8')
        inst.setdefault('_execs', []).append({'command': list(command), 'environment': dict(env),
                                              'interactive': bool(body.get('interactive')),
                                              'wait-for-websocket': bool(body.get('wait-for-websocket'))})
        if not body.get('wait-for-websocket'):
            rc, _, _ = self.exec_handler(inst, command)

            def ran():
                op.metadata['return'] = rc
            op = self._new_op(inst['project'], 'Executing command', {'instances': [_inst_url(inst)]},
                              inst['location'], ran)
            return _async(op)
        interactive = bool(body.get('interactive'))
        fds = ('0', 'control') if interactive else ('0', '1', '2', 'control')
        required = ('0', 'control') if interactive else ('0', '1', '2')
        op = self._ws_op(inst, 'Executing command', call)
        op.ws = OpSession(self, op, 'exec', inst, interactive=interactive, width=body.get('width'),
                          height=body.get('height'), command=command, fds=fds, required=required)
        op.metadata = {'fds': op.ws.fds_metadata(), 'command': list(command), 'interactive': interactive}
        if self.exec_env_in_metadata:
            op.metadata['environment'] = env
        self.sessions.append(op.ws)
        self._op_event(op, ('Pending', 105))
        self._op_event(op)
        return _async(op)

    def _ws_op(self, inst, description, call):
        return self._new_op(inst['project'], description, {'instances': [_inst_url(inst)]}, inst['location'],
                            None, may_cancel=True, cls='websocket', hold=True, requestor=call.fingerprint,
                            emit=False)

    def _running_or_refuse(self, inst):
        if inst['status'] not in ('Running', 'Frozen'):
            raise _Reply(400, 'Instance is not running')
        if inst['status'] == 'Frozen':
            raise _Reply(400, 'Instance is frozen')
