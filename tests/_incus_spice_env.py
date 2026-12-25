"""What the SPICE console tests share: a real IncusManager on the protocol fake (its vga
console speaks the SPICE link as QEMU does), the session route through the test client, and
each channel socket of the page as a scripted stand-in that speaks SPICE as spice-html5 does.

    api, mgr, ids, client = env                         # client: root, an admin
    sid = new_session(client, ids['vm1'])['session']
    page = Spice(api, sid)                              # the main channel, as spice-html5
    page.link_main()                                    # links, MAIN_INIT, CHANNELS_LIST
    pages = page.link_listed()                          # every channel QEMU listed
    page.leave()

Both routes are let through the gate as the integrator lists them (core/incus_routes.py).
MK Dec 2026 (#542)
"""
import struct
import time

import gevent
import gevent.event
import gevent.queue
import pytest

import _incus_fake_ws as fws
import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_term_env import CID, held, make_fake  # noqa: F401 (held is a fixture)
from pegaprox.api import incus_console_api as relay_mod
from pegaprox.api import incus_spice_api as spice_api
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config

OPEN = 'incus_spice.open_session'
SOCKET = '__flask_sock.incus_spice_channel'
LISTED = len(fws.SPICE_CHANNELS)        # what QEMU lists to the main channel: 9, 10 with it


@pytest.fixture
def fake():
    f = make_fake()
    yield f
    f.stop()


@pytest.fixture
def spice_state(monkeypatch):
    """The sessions and the relay count are process state."""
    monkeypatch.setattr(spice_api, '_sessions', {})
    monkeypatch.setattr(relay_mod, '_relays', 0)


@pytest.fixture
def env(api, seed, db, fake, held, spice_state, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {OPEN, SOCKET})
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    root = seed.user('root', role='admin')
    ids = {r['name']: r['vmid'] for r in mgr.get_vm_resources()}
    yield api, mgr, ids, api.as_user(root)
    stop_incus_managers(ppglobals.cluster_managers)


def session_path(vmid, cid=CID):
    return f'/api/clusters/{cid}/incus/vms/{vmid}/spice-session'


def new_session(client, vmid, cid=CID, **body):
    r = client.post(session_path(vmid, cid), json=body)
    assert r.status_code == 200, (r.status_code, r.get_data(as_text=True)[:300])
    return r.get_json()


def socket_path(sid, cid=CID):
    return f'/api/clusters/{cid}/incus/spice/{sid}/ws'


class Page:
    """One channel socket of the page (flask-sock's, as the relay sees it). What the relay
    sends is in `got`; put() is what the page sends."""

    def __init__(self, stay=20.0):
        self.got = bytearray()
        self.frames = []
        self.texts = []
        self.read = 0
        self.inbox = gevent.queue.Queue()
        self.connected = True
        self.closed = None
        self.changed = gevent.event.Event()
        self.leave_at = time.monotonic() + stay

    # -- the relay's side
    def send(self, data):
        if not self.connected:
            raise ConnectionError('the page is gone')
        if isinstance(data, str):
            self.texts.append(data)
        else:
            self.got += data
            self.frames.append(len(data))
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
        if self.closed is None:
            self.closed = (reason, message)
        self.connected = False
        self.changed.set()

    # -- the page's side
    def put(self, data):
        self.inbox.put(data)

    def leave(self):
        self.connected = False

    def take(self, n, timeout=8.0):
        end = time.monotonic() + timeout
        while len(self.got) - self.read < n:
            if time.monotonic() > end or (self.closed and len(self.got) - self.read < n):
                raise AssertionError(f'{n} bytes never came (have {len(self.got) - self.read}), closed={self.closed}')
            self.changed.clear()
            self.changed.wait(0.05)
        out = bytes(self.got[self.read:self.read + n])
        self.read += n
        return out

    def wait_closed(self, timeout=8.0):
        end = time.monotonic() + timeout
        while self.closed is None:
            if time.monotonic() > end:
                raise AssertionError('the page socket was never closed')
            gevent.sleep(0.02)
        return self.closed


def run_channel(api, page, sid, cid=CID):
    """The channel route for `sid`, as flask-sock calls it, in a greenlet of its own."""
    view = api.app.view_functions[SOCKET].__wrapped__

    def go():
        with api.app.test_request_context(socket_path(sid, cid)):
            view(page, cid, sid)
    return gevent.spawn(go)


class Spice:
    """The page's SPICE client: the main channel and then every channel its server lists,
    each a Page with the route running behind it, linked the way spice-html5 links."""

    def __init__(self, api, sid, cid=CID):
        self.api, self.sid, self.cid = api, sid, cid
        self.main = Page()
        self.jobs = [run_channel(api, self.main, sid, cid)]
        self.pages = [self.main]
        self.session_id = None
        self.listed = []

    @staticmethod
    def link(page, kind, cid=0, connection_id=0):
        """The link of one channel: 0, or the link error the server answered."""
        page.put(fws.spice_link(kind, cid, connection_id))
        _magic, _major, _minor, size = fws.SPICE_LINK_HEADER.unpack(page.take(fws.SPICE_LINK_HEADER.size))
        body = page.take(size)
        error = struct.unpack('<I', body[:4])[0]
        if error:
            return error
        page.put(b'\0' * fws.SPICE_TICKET_BYTES)
        return struct.unpack('<I', page.take(4))[0]

    @staticmethod
    def message(page):
        kind, size = fws.SPICE_MINI_HEADER.unpack(page.take(fws.SPICE_MINI_HEADER.size))
        return kind, page.take(size) if size else b''

    def link_main(self):
        assert self.link(self.main, 1) == 0
        kind, init = self.message(self.main)
        assert kind == fws.SPICE_MSG_MAIN_INIT, kind
        self.session_id = struct.unpack('<I', init[:4])[0]
        self.main.put(fws.spice_message(fws.SPICE_MSGC_MAIN_ATTACH_CHANNELS))
        kind, listed = self.message(self.main)
        assert kind == fws.SPICE_MSG_MAIN_CHANNELS_LIST, kind
        count = struct.unpack('<I', listed[:4])[0]
        self.listed = [struct.unpack('<BB', listed[4 + 2 * i:6 + 2 * i]) for i in range(count)]
        return self.listed

    def open(self, kind, cid=0, connection_id=None):
        """One more channel socket that sends its link message and nothing else."""
        page = Page()
        self.pages.append(page)
        self.jobs.append(run_channel(self.api, page, self.sid, self.cid))
        page.put(fws.spice_link(kind, cid, self.session_id if connection_id is None else connection_id))
        return page

    def channel(self, kind, cid=0, connection_id=None):
        """One more channel: (page, its link result)."""
        page = Page()
        self.pages.append(page)
        self.jobs.append(run_channel(self.api, page, self.sid, self.cid))
        return page, self.link(page, kind, cid, self.session_id if connection_id is None else connection_id)

    def link_listed(self):
        out = []
        for kind, cid in self.listed:
            page, result = self.channel(kind, cid)
            assert result == 0, (kind, cid, result, page.closed)
            out.append(page)
        return out

    def leave(self):
        self.main.leave()

    def join(self, timeout=10):
        gevent.joinall(self.jobs, timeout=timeout)
        return all(j.ready() for j in self.jobs)


def vga_session(fake):
    found = [s for s in fake.sessions if getattr(s, 'vga', False)]
    return found[-1] if found else None


def console_posts(fake):
    return [c for c in fake.calls if c.method == 'POST' and c.path.endswith('/console')]


def wait_until(cond, timeout=8.0):
    end = time.monotonic() + timeout
    while not cond():
        if time.monotonic() > end:
            return False
        gevent.sleep(0.02)
    return True


def nothing_held():
    import pegaprox.utils.realtime as rtu
    return relay_mod.relays_open() == 0 and not rtu._held_consoles and spice_api.sessions_open() == 0
