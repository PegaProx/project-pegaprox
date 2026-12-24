"""What the Incus terminal tests share: a real IncusManager on the protocol fake, the page's
socket as a scripted stand-in, and the terminal route called as flask-sock calls it.

    api, mgr, ids = env                         # web1 CT, vm1 VM with agent, iso1 VM without
    page = Page()
    run_page(api, page, ids['web1'], token=token('root'), script=lambda p: (p.wait_for('login:'), p.leave()))

The route (vm_terminal_websocket_proxy) is let through the gate as the integrator lists it.
MK Dec 2026 (#542)
"""
import json
import time
from urllib.parse import urlencode

import gevent
import gevent.event
import gevent.queue
import pytest

import pegaprox.globals as ppglobals
import pegaprox.utils.realtime as rtu
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from pegaprox.utils.realtime import create_ws_token

CID = 'inc0term'
TERMINAL = '__flask_sock.vm_terminal_websocket_proxy'


def make_fake():
    f = IncusFake().start()
    f.add_instance('web1')
    f.add_instance('vm1', itype='virtual-machine', agent=True)
    f.add_instance('iso1', itype='virtual-machine', agent=False, os_info=False)
    f.add_instance('off1', status='Stopped')
    return f


@pytest.fixture
def fake():
    f = make_fake()
    yield f
    f.stop()


@pytest.fixture
def held(monkeypatch):
    """The socket registries of utils/realtime.py are process state (test_console_one_port)."""
    monkeypatch.setattr(rtu, '_held_ws', {})
    monkeypatch.setattr(rtu, '_held_ws_sid', {})
    monkeypatch.setattr(rtu, '_held_consoles', set())
    monkeypatch.setattr(rtu, '_held_bodies', {})
    monkeypatch.setattr(rtu, '_request_pools', [])


@pytest.fixture
def env(api, seed, db, fake, held, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {TERMINAL})
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    seed.user('root', role='admin')
    ids = {r['name']: r['vmid'] for r in mgr.get_vm_resources()}
    yield api, mgr, ids
    stop_incus_managers(ppglobals.cluster_managers)


def token(user, role='admin', **kw):
    return create_ws_token(user, role, **kw)


class Page:
    """The page's flask-sock socket. What the relay sends is in `sent`; `script(page)` runs
    beside the relay and types (type, resize), waits (wait_for) and leaves (leave)."""

    def __init__(self, stay=15.0):
        self.sent = []
        self.inbox = gevent.queue.Queue()
        self.connected = True
        self.closed = None
        self.changed = gevent.event.Event()
        # a page nobody scripts goes away after `stay` s, so a relay that should have
        # refused fails a test instead of holding it
        self.leave_at = time.monotonic() + stay

    # -- the relay's side
    def send(self, data):
        if not self.connected:
            raise ConnectionError('the page is gone')
        self.sent.append(data)
        self.changed.set()

    def receive(self, timeout=None):
        if time.monotonic() > self.leave_at:
            self.connected = False
        if not self.connected:
            return None
        try:
            return self.inbox.get(timeout=timeout)
        except gevent.queue.Empty:
            return None

    def close(self, reason=None, message=None):
        self.closed = (reason, message)
        self.connected = False
        self.changed.set()

    # -- the script's side
    def type(self, text):
        self.inbox.put(text)

    def resize(self, cols, rows):
        self.inbox.put(json.dumps({'type': 'resize', 'cols': cols, 'rows': rows}))

    def leave(self):
        self.connected = False

    def frames(self):
        """The JSON status frames the relay sent."""
        out = []
        for s in self.sent:
            if isinstance(s, str) and s.startswith('{"status'):
                out.append(json.loads(s))
        return out

    def text(self):
        return ''.join(s for s in self.sent if isinstance(s, str) and not s.startswith('{"status'))

    def wait_for(self, needle, timeout=8.0):
        end = time.monotonic() + timeout
        while needle not in self.text():
            if time.monotonic() > end or self.closed:
                raise AssertionError(f'{needle!r} never came: {self.sent!r} closed={self.closed!r}')
            self.changed.clear()
            self.changed.wait(0.05)
        return self.text()

    def wait_closed(self, timeout=8.0):
        end = time.monotonic() + timeout
        while self.closed is None:
            if time.monotonic() > end:
                raise AssertionError(f'the page was never closed: {self.sent!r}')
            gevent.sleep(0.02)
        return self.closed


def terminal_path(vmid, vm_type='lxc', cid=CID):
    return f'/api/clusters/{cid}/vms/incus1/{vm_type}/{vmid}/termwebsocket'


def run_page(api, page, vmid, *, vm_type='lxc', script=None, cid=CID, **query):
    """The terminal route for `vmid` with `query` (token, mode, force, ...), `script(page)`
    beside it. Returns once the relay returned; raises what the script raised."""
    view = api.app.view_functions[TERMINAL].__wrapped__
    job = gevent.spawn(script, page) if script is not None else None
    q = {k: v for k, v in query.items() if v is not None}
    try:
        with api.app.test_request_context(f'{terminal_path(vmid, vm_type, cid)}?{urlencode(q)}'):
            view(page, cid, 'incus1', vm_type, vmid)
    finally:
        if job is not None:
            job.join(timeout=10)
            if not job.ready():
                job.kill()
    if job is not None and job.exception is not None:
        raise job.exception
    return page


def refusal(page):
    """(message, close code) of a terminal that was refused."""
    frames = page.frames()
    assert frames and frames[0]['status'] == 'error', page.sent
    return frames[0]['message'], (page.closed or (None,))[0]


def posts(fake, leaf):
    return [c for c in fake.calls if c.method == 'POST' and c.path.endswith('/' + leaf)]


def session_of(fake, kind, n=-1):
    found = [s for s in fake.sessions if s.kind == kind]
    return found[n] if found else None


def wait_until(cond, timeout=8.0):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            return False
        gevent.sleep(0.02)
    return True
