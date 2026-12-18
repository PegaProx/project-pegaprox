"""An open console ends when the right it was opened with is taken away.

The node shell, the VM terminal and the VNC console checked the account once, when they
opened. A demotion through PUT /api/users/<name> ends no session by design, and neither
does a role edited, an ACL removed or a tenant moved, so a root shell on a node opened as
admin kept running what the page typed for as long as the browser kept it open. The live
streams ask again every 30 s and narrow or end themselves.

The consoles now ask again on the same clock (vms.CONSOLE_REAUTHZ_INTERVAL): the account
is read from its own row, the check it opened with runs again, and on a no the page is
told and the relay ends before what came with that read reaches the node or the guest.
An account row that cannot be read once is no reason to drop a working console, twice in
a row is, as for the streams.

The rights change through the admin routes while the console is open; the clock of the
console code is then moved ten minutes on. The node shell runs as flask-sock calls it with
the SSH side a stand-in, the VM terminal through its relay with PVE a stand-in, and the
VNC console up to its relay, which a loop stands in for that keeps what would go to PVE.
"""
import json
import time as _time
import types

import pytest

import pegaprox.api.vms as vms
import pegaprox.utils.realtime as rt
from test_node_shell_login_and_output import _Page, node  # noqa: F401
from test_node_shell_target_1143 import _cluster, _token, _let_go  # noqa: F401
import test_vm_terminal_main_port as term
from test_vm_terminal_main_port import pve  # noqa: F401

LOGIN = json.dumps({'username': 'root', 'password': 'pw'})
LATER = 600      # ten minutes, far past the 30 s the streams and consoles ask again after


class _Clock(types.SimpleNamespace):
    """time as the console code sees it, moved on by `offset` seconds."""

    def __init__(self):
        super().__init__(offset=0.0)

    def time(self):
        return _time.time() + self.offset

    def monotonic(self):
        return _time.monotonic() + self.offset

    def __getattr__(self, name):
        return getattr(_time, name)


@pytest.fixture
def clock(monkeypatch):
    c = _Clock()
    monkeypatch.setattr(vms, 'time', c)
    monkeypatch.setattr(rt, 'time', c)
    return c


def _later(clock, change=None):
    """A step of a script: the change (if any), then the clock ten minutes on."""
    def step():
        if change is not None:
            change()
        clock.offset += LATER
    return step


class _Script(_Page):
    """The shell's browser end: the login, then once the shell is up, `steps` in turn. A
    callable is run, anything else is what the page types."""

    def __init__(self, login, *steps):
        super().__init__(login)
        self.steps = list(steps)

    def receive(self, timeout=None):
        if self.incoming:
            return self.incoming.pop(0)
        while self.steps and '{"status":"connected"}' in self.sent:
            step = self.steps.pop(0)
            if not callable(step):
                return step
            step()
        return super().receive(timeout)


def _open_shell(api, page, user):
    _cluster(api)
    tok = _token(api, user)
    view = api.app.view_functions['__flask_sock.node_shell_websocket_proxy'].__wrapped__
    with api.app.test_request_context(f'/api/clusters/cluster_1/nodes/pve2/shellws?token={tok}'):
        view(page, 'cluster_1', 'pve2')
    return page


def _typed(node, marker):
    return [d for d in node.channel.got if marker in d]


# --- the node shell -----------------------------------------------------------------------

def test_a_demoted_admin_types_nothing_more_into_the_root_shell(api, seed, node, clock):
    boss = api.as_user(seed.user('root', role='admin'))
    ops = seed.user('ops', role='admin')

    def demote():
        assert boss.put('/api/users/ops', json={'role': 'viewer'}).status_code == 200

    page = _open_shell(api, _Script(LOGIN, 'uptime\n', _later(clock, demote),
                                    'id; cat /etc/shadow\n'), ops)

    assert _typed(node, b'uptime'), 'the shell took input while the account was an admin'
    assert _typed(node, b'/etc/shadow') == [], (
        'ten minutes after the account lost node.shell the open root shell still ran what it typed')
    assert page.errors() == ['Permission denied'], page.sent

    # and a shell opened now is refused as before
    again = _open_shell(api, _Page(LOGIN), ops)
    assert again.errors() == ['Permission denied'], again.sent


def test_an_admin_who_keeps_the_role_keeps_typing(api, seed, node, clock):
    """Control: the same ten minutes without a change leave the shell as it was."""
    ops = seed.user('ops', role='admin')
    page = _open_shell(api, _Script(LOGIN, _later(clock), 'id\n', _later(clock), 'uptime\n'), ops)

    assert _typed(node, b'id\n') and _typed(node, b'uptime'), page.sent
    assert page.errors() == []


def _shell_role(boss, perms):
    r = boss.post('/api/roles', json={'id': 'shellops', 'name': 'Shell ops', 'permissions': perms})
    assert r.status_code == 200, r.get_json()


def test_a_role_edited_to_drop_node_shell_ends_the_open_shell(api, seed, node, clock):
    """An unconfined non-admin whose custom role carries node.shell. Editing the role ends
    no session of anyone holding it; the open shell still notices."""
    boss = api.as_user(seed.user('root', role='admin'))
    _shell_role(boss, ['node.shell', 'cluster.view'])
    ops = seed.user('ops', role='shellops')

    def edit():
        r = boss.put('/api/roles/shellops', json={'permissions': ['cluster.view']})
        assert r.status_code == 200, r.get_json()

    page = _open_shell(api, _Script(LOGIN, _later(clock, edit), 'cat /etc/shadow\n'), ops)

    assert len(node.logins) == 1, page.sent
    assert _typed(node, b'/etc/shadow') == []
    assert page.errors() == ['Permission denied'], page.sent


def test_a_role_that_keeps_node_shell_keeps_the_shell_open(api, seed, node, clock):
    """Control: the same unconfined non-admin, the role left as it is."""
    boss = api.as_user(seed.user('root', role='admin'))
    _shell_role(boss, ['node.shell', 'cluster.view'])
    ops = seed.user('ops', role='shellops')

    page = _open_shell(api, _Script(LOGIN, _later(clock), 'uptime\n'), ops)

    assert _typed(node, b'uptime'), page.sent
    assert page.errors() == []


def test_an_account_that_cannot_be_read_once_keeps_its_shell_twice_does_not(api, seed, node, clock,
                                                                              monkeypatch):
    ops = seed.user('ops', role='admin')

    def unreadable():
        monkeypatch.setattr(vms, 'resolve_authz_user', lambda auth: None)

    page = _open_shell(api, _Script(LOGIN, _later(clock, unreadable), 'first\n',
                                    _later(clock), 'second\n'), ops)

    assert _typed(node, b'first'), 'one failed read of the account dropped a working shell'
    assert _typed(node, b'second') == [], 'the shell ran on with an account nobody could read'
    assert page.errors() == ['Permission denied'], page.sent


# --- the VM terminal and the VNC console ------------------------------------------------------

def _confined(seed):
    """A viewer whose tenant owns another cluster and who holds a VM ACL on guest 100."""
    seed.tenant('t1', clusters=['other'])
    user = seed.user('ops', role='viewer', tenant_id='t1')
    seed.vm_acl('cluster_1', 100, ['ops'])
    return user


class _TermPage(term._Page):
    """The terminal's browser end, run by `steps` as _Script runs the shell's."""

    def __init__(self, *steps):
        super().__init__()
        self.steps = list(steps)

    def receive(self, timeout=None):
        while self.steps:
            step = self.steps.pop(0)
            if not callable(step):
                return step
            step()
        return super().receive(timeout)


def _terminal(api, query, page):
    view = api.app.view_functions['__flask_sock.vm_terminal_websocket_proxy'].__wrapped__
    with api.app.test_request_context(f'{term.TERM}?{query}'):
        view(page, 'cluster_1', 'pve2', 'qemu', 100)
    return page


def _drop_acl(boss):
    def change():
        r = boss.delete('/api/clusters/cluster_1/vm-acls/100')
        assert r.status_code == 200 and r.get_json()['deleted'], r.get_json()
    return change


@pytest.mark.parametrize('acl_removed', [True, False], ids=['acl-removed', 'acl-kept'])
def test_the_vm_terminal_ends_when_the_acl_it_opened_with_is_removed(api, seed, clock, pve, acl_removed):
    boss = api.as_user(seed.user('root', role='admin'))
    ops = _confined(seed)
    term._cluster(api)
    page = _terminal(api, term._query(f'token={term._token(api, ops)}'),
                     _TermPage('ls\n', _later(clock, _drop_acl(boss) if acl_removed else None),
                               'cat /etc/shadow\n'))

    sent = pve.sockets[0].sent[1:]
    assert '0:3:ls\n' in sent, sent
    if acl_removed:
        assert not any('shadow' in m for m in sent), (
            f'ten minutes after the ACL was removed the terminal still took input: {sent}')
        assert term._errors(page) == ['Permission denied'], page.sent
        assert page.closed and page.closed[0] == 1008
    else:
        assert '0:16:cat /etc/shadow\n' in sent, sent
        assert term._errors(page) == []


def _relay_to_pve(forwarded):
    """What _vnc_relay does with the browser's side: read it and hand it on."""
    def relay(ws, *a, **kw):
        while True:
            try:
                data = ws.receive(timeout=1)
            except Exception:
                return
            if data is None:
                if getattr(ws, 'connected', False):
                    continue
                return
            forwarded.append(data)
    return relay


@pytest.mark.parametrize('acl_removed', [True, False], ids=['acl-removed', 'acl-kept'])
def test_the_vnc_console_ends_when_the_acl_it_opened_with_is_removed(api, seed, clock, monkeypatch,
                                                                      acl_removed):
    boss = api.as_user(seed.user('root', role='admin'))
    ops = _confined(seed)
    term._cluster(api)
    forwarded = []
    monkeypatch.setattr(vms, '_vnc_relay', _relay_to_pve(forwarded))
    page = _TermPage(b'key-down', _later(clock, _drop_acl(boss) if acl_removed else None),
                     b'key-after')

    view = api.app.view_functions['__flask_sock.vnc_websocket_proxy'].__wrapped__
    path = '/api/clusters/cluster_1/vms/pve2/qemu/100/vncwebsocket'
    with api.app.test_request_context(f'{path}?token={term._token(api, ops)}'):
        view(page, 'cluster_1', 'pve2', 'qemu', 100)

    assert b'key-down' in forwarded, forwarded
    if acl_removed:
        assert b'key-after' not in forwarded, 'the VNC console took input after its ACL was removed'
        assert page.closed == (1008, 'Permission denied'), page.closed
    else:
        assert b'key-after' in forwarded, forwarded


# --- a long wait for the page (MK Dec 2026) --------------------------------------------------

class _QuietPage:
    """A page that sends nothing: each read waits its timeout out and answers None."""

    def __init__(self):
        self.waits, self.refused = [], False

    def receive(self, timeout=None):
        import gevent
        self.waits.append(timeout)
        gevent.sleep(timeout if timeout is not None else 3600)
        return None


def test_a_long_wait_for_the_page_is_hung_up_once_the_account_lost_the_console(db, monkeypatch):
    """The SSH login dialog waits five minutes for its credentials in one read. The check
    ran only after a read came back, so an account that lost node.shell kept the console
    for those five minutes; it is hung up on the usual cadence now."""
    monkeypatch.setattr(vms, 'CONSOLE_REAUTHZ_INTERVAL', 0.05)
    monkeypatch.setattr(vms, 'resolve_authz_user', lambda auth: {'username': 'ops'})
    page = _QuietPage()

    def refuse(ws):
        ws.refused = True
    console = vms._RecheckedConsole(page, {'user': 'ops'}, lambda u: (False, 'no node.shell'), refuse)
    started = _time.monotonic()
    with pytest.raises(ConnectionAbortedError):
        console.receive(timeout=300)
    assert _time.monotonic() - started < 5, page.waits
    assert page.refused and max(page.waits) <= 0.06


def test_a_long_wait_of_an_account_that_keeps_the_console_lasts_its_timeout(db, monkeypatch):
    monkeypatch.setattr(vms, 'CONSOLE_REAUTHZ_INTERVAL', 0.05)
    monkeypatch.setattr(vms, 'resolve_authz_user', lambda auth: {'username': 'ops'})
    page = _QuietPage()
    console = vms._RecheckedConsole(page, {'user': 'ops'}, lambda u: (True, None), lambda ws: None)
    started = _time.monotonic()
    assert console.receive(timeout=0.3) is None
    took = _time.monotonic() - started
    assert 0.25 <= took < 3 and len(page.waits) > 2
