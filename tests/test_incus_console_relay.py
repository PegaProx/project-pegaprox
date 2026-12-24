"""The console of an Incus guest on the page's socket (api/incus_console_api.py relay, core/
incus_console.py open_terminal and TerminalSession), against the protocol fake.

The page speaks the framing of the PVE terminal: {"status": "connected"}, then the tty as
text; it types text and sends {"type": "resize"}. On the Incus side the console is a
websocket operation with two sockets, data (fd 0, binary: a text message ends the stream)
and control (the window). Here: the session as the page and Incus see it, the budgets
(hold_websocket, INCUS_RELAYS_MAX), a descriptor past 1023, the standby, the 30 s re-check,
a console another client holds (force for an admin only), and every refusal before anything
goes out to the cluster.

MK Dec 2026 (#542)
"""
import os
import re
import socket

import gevent
import pytest

import _incus_fake_ws as fws
import pegaprox.utils.realtime as rtu
from _incus_env import trusted_identity
from _incus_term_env import (CID, TERMINAL, Page, env, fake, held, posts, refusal, run_page,  # noqa: F401
                             session_of, terminal_path, token, wait_until)
from pegaprox.api import incus_console_api as relay_mod
from pegaprox.api import vms
from pegaprox.core import ha, incus_console, incus_routes
from pegaprox.core.incus_client import IncusClient, instance_path
from pegaprox.core.incus_policy import ADMIN, CONFINED, PORTAL, USER, Caller
from pegaprox.utils import rbac


def _leave_after(needle):
    def script(p):
        p.wait_for(needle)
        p.leave()
    return script


def _audit_rows(db, action):
    rows = db.conn.execute('SELECT action, details FROM audit_log WHERE action = ? ORDER BY id', (action,)).fetchall()
    return [(r['action'], r['details']) for r in rows]


def _no_terminal_post(fake):
    return not posts(fake, 'console') and not posts(fake, 'exec')


# -- the session ----------------------------------------------------------------------------

def test_the_console_of_a_container_opens_types_resizes_and_ends_with_the_page(env, fake, db):
    api, mgr, ids = env

    def script(p):
        p.wait_for('web1 login: ')
        p.resize(120, 40)
        p.type('hostname\r')
        p.wait_for('hostname\r\nweb1\r\n')
        p.leave()
    page = run_page(api, Page(), ids['web1'], token=token('root'), script=script)
    assert page.sent[0] == '{"status":"connected"}'
    # one console request, the window of the query (none given: 80x24), no force
    (call,) = posts(fake, 'console')
    assert call.json == {'type': 'console', 'width': 80, 'height': 24}
    s = session_of(fake, 'console')
    assert s.resizes == [(120, 40)] and bytes(s.input) == b'hostname\r'
    # the page went: both sockets of the operation closed, the operation over
    assert wait_until(lambda: s.ended and all(c is None or c.closed for c in s.conns.values()))
    assert s.op.status == 'Success'
    assert relay_mod.relays_open() == 0
    assert _audit_rows(db, 'vm.terminal') == [('vm.terminal', f"Console opened: lxc/{ids['web1']} [lab]")]


def test_input_goes_as_binary_messages_and_the_window_as_text(env, fake, monkeypatch):
    """A text message on the data socket is the end of the stream for Incus (shared/ws
    wrapper): typed input must never go as one."""
    api, mgr, ids = env
    seen = []
    real = fws.WsConn.recv

    def recv(self):
        msg = real(self)
        if msg is not None:
            seen.append((self, msg[0]))
        return msg
    monkeypatch.setattr(fws.WsConn, 'recv', recv)

    def script(p):
        p.wait_for('login: ')
        p.type('root\r')
        p.type('{"not": "a resize"}')
        p.resize(90, 30)
        p.wait_for('{"not": "a resize"}')
        p.leave()
    run_page(api, Page(), ids['web1'], token=token('root'), script=script)
    s = session_of(fake, 'console')
    data = [op for conn, op in seen if conn is s.conns['0']]
    control = [op for conn, op in seen if conn is s.conns['control']]
    assert data and set(data) == {fws.OP_BIN}, data
    assert control == [fws.OP_TEXT] and s.resizes == [(90, 30)]
    # JSON that is no resize is typed as it is
    assert b'{"not": "a resize"}' in bytes(s.input)


@pytest.mark.parametrize('query, want', [
    ({'cols': '132', 'rows': '50'}, (132, 50)),
    ({'cols': '99999', 'rows': '1'}, (incus_console.SIZE_MAX, incus_console.SIZE_MIN)),
    ({'cols': 'wide', 'rows': ''}, (80, 24)),
], ids=['given', 'bounded', 'garbage'])
def test_the_first_window_comes_from_the_query_within_bounds(env, fake, query, want):
    api, mgr, ids = env
    run_page(api, Page(), ids['web1'], token=token('root'), script=_leave_after('login: '), **query)
    (call,) = posts(fake, 'console')
    assert (call.json['width'], call.json['height']) == want


def test_the_serial_console_of_a_vm_needs_no_agent(env, fake):
    api, mgr, ids = env
    page = run_page(api, Page(), ids['iso1'], vm_type='qemu', token=token('root'),
                    script=_leave_after('iso1 login: '))
    assert page.frames()[0] == {'status': 'connected'}


def test_a_console_the_guest_side_ends_closes_the_page_with_why(env, fake):
    api, mgr, ids = env

    def script(p):
        p.wait_for('login: ')
        session_of(fake, 'console').end('success')
        p.wait_closed()
    page = run_page(api, Page(), ids['web1'], token=token('root'), script=script)
    assert page.closed == (1000, 'The console ended') and relay_mod.relays_open() == 0


# -- refused before anything goes out ---------------------------------------------------------

def test_a_stopped_or_paused_guest_is_refused_before_anything_goes_out(env, fake):
    api, mgr, ids = env
    said, code = refusal(run_page(api, Page(), ids['off1'], token=token('root')))
    assert said == f"CT {ids['off1']} is not running" and code == 1008
    fake.instance('web1')['status'] = 'Frozen'
    said, _ = refusal(run_page(api, Page(), ids['web1'], token=token('root')))
    assert said == f"CT {ids['web1']} is paused, resume it first"
    assert _no_terminal_post(fake) and relay_mod.relays_open() == 0


def test_a_guest_made_again_under_its_name_is_not_reached(env, fake):
    api, mgr, ids = env
    fake.instance('web1')['config']['volatile.uuid'] = '00000000-0000-4000-8000-00000000beef'
    said, _ = refusal(run_page(api, Page(), ids['web1'], token=token('root')))
    assert said == f"VM {ids['web1']} not found"
    assert _no_terminal_post(fake)


def test_a_guest_whose_member_does_not_answer_is_refused(env, fake):
    api, mgr, ids = env
    mgr._cache['guests'][ids['web1']].stub = True
    fake.clear_calls()
    said, code = refusal(run_page(api, Page(), ids['web1'], token=token('root')))
    assert 'does not answer' in said and code == 1011
    assert fake.calls == []


def test_an_unknown_mode_is_refused(env, fake):
    api, mgr, ids = env
    said, _ = refusal(run_page(api, Page(), ids['web1'], token=token('root'), mode='vga'))
    assert said == 'Unknown terminal mode' and _no_terminal_post(fake)


@pytest.mark.parametrize('caller', [
    None, 'admin', Caller(PORTAL, 'p', CID), Caller(ADMIN, 'root', 'inc0other'), Caller('root', 'root', CID),
], ids=['none', 'a-string', 'portal', 'other-cluster', 'odd-kind'])
def test_a_terminal_without_a_caller_is_refused_with_a_403_and_nothing_sent(env, fake, caller):
    api, mgr, ids = env
    fake.clear_calls()
    session, err = mgr.open_terminal(ids['web1'], 'lxc', 'console', caller=caller)
    assert session is None and err['http_status'] == 403 and err['code'] == 'INCUS_NO_CALLER'
    assert fake.calls == []


def test_the_manager_refuses_odd_modes_and_types_before_it_reads(env, fake):
    api, mgr, ids = env
    admin = Caller(ADMIN, 'root', CID)
    fake.clear_calls()
    for mode, vm_type in (('vga', 'lxc'), ('console', 'openvz')):
        session, err = mgr.open_terminal(ids['web1'], vm_type, mode, caller=admin)
        assert session is None and err['http_status'] == 400, (mode, vm_type)
    assert fake.calls == []


# -- a console another client holds -----------------------------------------------------------

def _cli_console(fake, name='web1'):
    """The console of `name` held by another client of the cluster (the incus CLI)."""
    ident = trusted_identity(fake, name='cli')
    cli = IncusClient(fake.host, fake.port, ident['client_cert_pem'], ident['client_key_pem'], fake.cert_pem)
    r = cli.post(instance_path(name, 'console'), {'type': 'console', 'width': 80, 'height': 24})
    ws = cli.open_operation_socket(r.operation, r.metadata['metadata']['fds']['0'])
    assert wait_until(lambda: session_of(fake, 'console') is not None and session_of(fake, 'console').started)
    return cli, ws, session_of(fake, 'console')


def test_a_console_another_client_holds_is_busy_and_only_an_admin_takes_it_over(env, fake, seed, db):
    api, mgr, ids = env
    seed.user('ursula', role='user')
    cli, cli_ws, theirs = _cli_console(fake)
    try:
        page = run_page(api, Page(), ids['web1'], token=token('root'))
        said, code = refusal(page)
        assert code == 1008 and said == f"Another client holds the console of CT {ids['web1']}"
        assert page.frames()[0]['code'] == incus_console.BUSY
        assert not theirs.ended

        # force from someone who is no admin: refused here, before the console budgets and
        # before anything goes to Incus
        before, held_before = len(posts(fake, 'console')), set(rtu._held_consoles)
        said, _ = refusal(run_page(api, Page(), ids['web1'], token=token('ursula', 'user'), force='1'))
        assert said == relay_mod.FORCE_REFUSED and len(posts(fake, 'console')) == before
        assert rtu._held_consoles == held_before and not theirs.ended

        # an admin takes it over: the other client's console ends
        run_page(api, Page(), ids['web1'], token=token('root'), force='1', script=_leave_after('login: '))
        assert posts(fake, 'console')[-1].json.get('force') is True
        assert wait_until(lambda: theirs.ended) and theirs.op.status == 'Cancelled'
        assert _audit_rows(db, 'vm.terminal')[-1][1] == f"Console opened: lxc/{ids['web1']} (taken over) [lab]"
    finally:
        cli_ws.close()
        cli.close()


def test_the_manager_refuses_force_for_anyone_but_an_admin(env, fake):
    api, mgr, ids = env
    fake.clear_calls()
    for kind in (USER, CONFINED):
        session, err = mgr.open_terminal(ids['web1'], 'lxc', 'console', caller=Caller(kind, 'u', CID), force=True)
        assert session is None and err['http_status'] == 403 and err['code'] == 'INCUS_ADMIN_ONLY'
    assert fake.calls == []


# -- the budgets ----------------------------------------------------------------------------

def test_the_relay_budget_refuses_past_its_cap_before_anything_goes_out(env, fake, monkeypatch):
    api, mgr, ids = env
    monkeypatch.setattr(relay_mod, 'INCUS_RELAYS_MAX', 1)
    monkeypatch.setattr(relay_mod, '_relays', 1)
    said, code = refusal(run_page(api, Page(), ids['web1'], token=token('root')))
    assert said == relay_mod.RELAYS_FULL_ERROR and code == 1013
    assert _no_terminal_post(fake) and relay_mod.relays_open() == 1, 'a refusal gives back nothing it took'


def test_the_relay_budget_is_given_back_however_the_terminal_ends(env, fake, monkeypatch):
    api, mgr, ids = env
    monkeypatch.setattr(relay_mod, 'INCUS_RELAYS_MAX', 1)
    for _ in range(3):
        # refused on the cluster's side (not running), and opened and left
        refusal(run_page(api, Page(), ids['off1'], token=token('root')))
        assert relay_mod.relays_open() == 0
        run_page(api, Page(), ids['web1'], token=token('root'), script=_leave_after('login: '))
        assert relay_mod.relays_open() == 0
    # its sockets do not connect
    fake.fail(re.compile(r'^/1\.0/operations/[^/]+/websocket$'), kind='status', status=500, message='boom')
    said, _ = refusal(run_page(api, Page(), ids['web1'], token=token('root')))
    assert 'boom' in said and relay_mod.relays_open() == 0


def test_a_session_that_does_not_come_together_closes_the_socket_it_opened(env, fake, monkeypatch):
    from pegaprox.core.incus_client import IncusError
    api, mgr, ids = env
    real = mgr._client.open_operation_socket
    opened = []

    def second_fails(op_id, secret, timeout=5.0):
        opened.append(secret)
        if len(opened) == 2:
            raise IncusError('the second socket did not open', code='INCUS_UNREACHABLE')
        return real(op_id, secret, timeout=timeout)
    monkeypatch.setattr(mgr._client, 'open_operation_socket', second_fails)
    session, err = mgr.open_terminal(ids['web1'], 'lxc', 'console', caller=Caller(ADMIN, 'root', CID))
    assert session is None and err['http_status'] == 502 and len(opened) == 2
    s = session_of(fake, 'console')
    # closed at once, not left until Incus gives up on the fds (10 s)
    assert wait_until(lambda: s.conns['control'] is not None and s.conns['control'].closed, 3)
    assert not s.started


def test_the_relay_budget_is_claimed_in_one_step(monkeypatch):
    monkeypatch.setattr(relay_mod, 'INCUS_RELAYS_MAX', 3)
    monkeypatch.setattr(relay_mod, '_relays', 0)
    got = [gevent.spawn(relay_mod._claim_relay) for _ in range(20)]
    gevent.joinall(got)
    assert sum(1 for g in got if g.value) == 3 and relay_mod.relays_open() == 3


def test_a_full_console_budget_refuses_before_the_relay_budget_or_incus(env, fake, monkeypatch):
    api, mgr, ids = env
    monkeypatch.setattr(rtu, 'MAX_CONSOLES', 0)
    said, code = refusal(run_page(api, Page(), ids['web1'], token=token('root')))
    assert said == vms.CONSOLES_FULL_ERROR and code == 1013
    assert _no_terminal_post(fake) and relay_mod.relays_open() == 0


@pytest.fixture
def descriptors_past_1023():
    """Hold descriptors until the next ones are numbered above 1023 (test_vnc_relay_713)."""
    resource = pytest.importorskip('resource')
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    want = 1400
    if hard != resource.RLIM_INFINITY and hard < want:
        pytest.skip(f'hard descriptor limit {hard}')
    resource.setrlimit(resource.RLIMIT_NOFILE, (max(soft, want), hard))
    held_fds = []
    try:
        while True:
            fd = os.open(os.devnull, os.O_RDONLY)
            held_fds.append(fd)
            if fd >= 1100:
                break
        yield
    finally:
        for fd in held_fds:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))


def test_a_console_opened_past_descriptor_1023_gets_its_screen(env, fake, descriptors_past_1023, monkeypatch):
    """select() refuses a descriptor above 1023; the session waits through gevent's watcher."""
    api, mgr, ids = env
    numbers = []
    real = incus_console.socket_readable

    def readable(sock, timeout):
        numbers.append(sock.fileno())
        return real(sock, timeout)
    monkeypatch.setattr(incus_console, 'socket_readable', readable)

    def script(p):
        p.wait_for('login: ')
        p.type('hostname\r')
        p.wait_for('web1\r\n')
        p.leave()
    page = run_page(api, Page(), ids['web1'], token=token('root'), script=script)
    assert page.frames() == [{'status': 'connected'}]
    assert numbers and min(numbers) > 1023, numbers[:5]


def test_the_wait_of_the_session_takes_a_descriptor_past_1023(descriptors_past_1023):
    idle, idle_peer = socket.socketpair()
    ready, ready_peer = socket.socketpair()
    try:
        ready_peer.send(b'x')
        assert min(idle.fileno(), ready.fileno()) > 1023
        assert incus_console.socket_readable(idle, 0.05) is False
        assert incus_console.socket_readable(ready, 0.05) is True
    finally:
        for s in (idle, idle_peer, ready, ready_peer):
            s.close()


# -- the standby -----------------------------------------------------------------------------

def test_a_standby_refuses_before_any_incus_call_and_any_budget(env, fake, monkeypatch):
    """#625 - the route asks first (test_console_one_port); the relay and the manager ask
    again, before the console budgets and before anything reaches the cluster."""
    api, mgr, ids = env
    root = {'username': 'root', 'role': 'admin', 'enabled': True}
    monkeypatch.setattr(ha, 'consoles_here', lambda: False)
    fake.clear_calls()
    ws = Page()
    with api.app.test_request_context(terminal_path(ids['web1'])):
        relay_mod.relay(ws, mgr, auth={'user': 'root', 'sid': None}, user=root, by_session=False,
                        cluster_id=CID, node='incus1', vm_type='lxc', vmid=ids['web1'])
    said, _ = refusal(ws)
    assert said == vms.STANDBY_CONSOLE_ERROR
    assert fake.calls == [] and rtu._held_consoles == set() and relay_mod.relays_open() == 0
    session, err = mgr.open_terminal(ids['web1'], 'lxc', 'console', caller=Caller(ADMIN, 'root', CID))
    assert session is None and err['http_status'] == 503 and fake.calls == []

    # through the route: the token is not spent either
    tok = token('root')
    said, _ = refusal(run_page(api, Page(), ids['web1'], token=tok))
    assert said == vms.STANDBY_CONSOLE_ERROR and tok in rtu.ws_tokens and fake.calls == []


# -- the re-check ----------------------------------------------------------------------------

def test_a_console_whose_right_went_is_hung_up_at_the_next_check(env, fake, seed, monkeypatch):
    api, mgr, ids = env
    monkeypatch.setattr(vms, 'CONSOLE_REAUTHZ_INTERVAL', 0.3)
    seed.tenant('t-else', clusters=['pve-else'])
    seed.user('alice', role='user', tenant_id='t-else')
    seed.vm_acl(CID, ids['web1'], ['alice'], inherit_role=False, permissions=['vm.view', 'vm.console'])
    rbac.invalidate_vm_acls_cache()

    def script(p):
        p.wait_for('login: ')
        seed.db.delete_vm_acl(CID, ids['web1'])
        rbac.invalidate_vm_acls_cache()
        p.wait_closed(5)
    page = run_page(api, Page(), ids['web1'], token=token('alice', 'user'), script=script)
    assert page.frames()[-1] == {'status': 'error', 'message': 'Permission denied'}
    s = session_of(fake, 'console')
    assert wait_until(lambda: s.ended, 3) and relay_mod.relays_open() == 0


# -- the gate --------------------------------------------------------------------------------

def test_the_gate_refuses_the_terminal_until_it_is_listed(env, fake, seed, monkeypatch):
    """Listed (the integrator's core/incus_routes.py), the upgrade gets past the gate to
    flask-sock, which the test client cannot hand a socket: that is as far as it goes here,
    the view itself is driven by the tests above."""
    from test_ha_api import _admin
    from test_incus_route_gate import _UPGRADE
    api, mgr, ids = env
    admin = _admin(api, seed)
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {TERMINAL})
    fake.clear_calls()
    r = admin.get(terminal_path(ids['web1']), headers=dict(_UPGRADE))
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS' and fake.calls == []
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {TERMINAL})
    with pytest.raises(RuntimeError, match='Cannot obtain socket'):
        admin.get(terminal_path(ids['web1']), headers=dict(_UPGRADE))
    assert fake.calls == []


# -- the session on its own ------------------------------------------------------------------

class _StubWs:
    """A websocket-client WebSocket that hands out `frames` and writes down what is sent."""

    def __init__(self, frames=()):
        import websocket
        self.frames = list(frames)
        self.sent, self.closed = [], False
        self.sock, self._peer = socket.socketpair()
        self._peer.send(b'x')          # the wait sees it readable
        self._timeout_exc = websocket.WebSocketTimeoutException

    def settimeout(self, t):
        pass

    def recv_data(self):
        if self.frames:
            return self.frames.pop(0)
        gevent.sleep(0.01)
        raise self._timeout_exc('slice')

    def send_binary(self, data):
        self.sent.append(('binary', data))

    def send(self, data):
        self.sent.append(('text', data))

    def close(self, timeout=None):
        self.closed = True

    def shutdown(self):
        self.closed = True

    def dispose(self):
        for s in (self.sock, self._peer):
            s.close()


def _session(data_frames=(), control_frames=()):
    data, control = _StubWs(data_frames), _StubWs(control_frames)
    s = incus_console.TerminalSession(None, '00000000-0000-4000-8000-000000000001', data, control,
                                      mode='console', what='lxc/100 (default/web1)')
    return s, data, control


def test_a_text_message_on_the_data_socket_ends_the_session():
    """The barrier of shared/ws: Incus ends a stream with an empty text message."""
    import websocket
    s, data, control = _session([(websocket.ABNF.OPCODE_BINARY, b'login: '), (websocket.ABNF.OPCODE_TEXT, b'')])
    try:
        assert s.recv(1.0) == b'login: '
        with pytest.raises(incus_console.TerminalClosed):
            s.recv(1.0)
        assert s.ended == 'the guest side ended'
    finally:
        s.close()
        data.dispose()
        control.dispose()


def _recv_until_closed(s, timeout=5.0):
    import time
    got, end = b'', time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            got += s.recv(0.1)
        except incus_console.TerminalClosed:
            return got
    raise AssertionError('the session never ended')


def test_the_control_socket_closing_ends_the_session_and_close_goes_control_first(monkeypatch):
    import websocket
    monkeypatch.setattr(incus_console, 'CONTROL_GRACE', 0.3)
    s, data, control = _session(control_frames=[(websocket.ABNF.OPCODE_CLOSE, b'')])
    data.sock.recv(1)              # fd 0 has nothing to say: the grace ends it
    order = []
    control.close = lambda timeout=None: order.append('control')
    data.close = lambda timeout=None: order.append('data')
    try:
        assert _recv_until_closed(s) == b'' and s.ended == 'the guest side ended'
        with pytest.raises(incus_console.TerminalClosed):
            s.send(b'x')
    finally:
        s.close()
        s.close()
        data.dispose()
        control.dispose()
    assert order == ['control', 'data']


def test_the_last_output_after_control_closed_still_reaches_the_page():
    """Incus 7.0.2 (lab): a shell that exits gets its control socket closed by Incus, and
    its last output and the barrier come on fd 0 after that."""
    import websocket
    s, data, control = _session([(websocket.ABNF.OPCODE_BINARY, b'logout\r\n'), (websocket.ABNF.OPCODE_TEXT, b'')],
                                control_frames=[(websocket.ABNF.OPCODE_CLOSE, b'')])
    try:
        assert wait_until(lambda: s._control_gone is not None, 3)
        assert _recv_until_closed(s) == b'logout\r\n'
        # a resize once the command is gone is nothing to send, and no failure
        s2, d2, c2 = _session(control_frames=[(websocket.ABNF.OPCODE_CLOSE, b'')])
        try:
            assert wait_until(lambda: s2._control_gone is not None, 3)
            s2.resize(100, 30)
            assert c2.sent == [] and s2.ended is None
        finally:
            s2.close()
            d2.dispose()
            c2.dispose()
    finally:
        s.close()
        data.dispose()
        control.dispose()


def test_typing_goes_in_pieces_and_a_resize_is_a_window_resize():
    s, data, control = _session()
    try:
        s.send('x' * (incus_console.SEND_PIECE + 10))
        assert [kind for kind, _ in data.sent] == ['binary', 'binary']
        assert sum(len(d) for _, d in data.sent) == incus_console.SEND_PIECE + 10
        s.resize(132, 'tall')
        assert control.sent == [('text', '{"command": "window-resize", "args": {"width": "132", "height": "24"}}')]
    finally:
        s.close()
        data.dispose()
        control.dispose()
