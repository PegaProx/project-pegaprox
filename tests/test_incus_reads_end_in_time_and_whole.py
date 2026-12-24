"""Reads of the Incus manager that end when they say and hand out a whole answer (#542,
phase 2 review): the image catalogue without gevent ends at its deadline however a remote
drips, and a reader at its first fetch never sees rows without their age; the exit status of
a console or exec session is asked within its timeout; a refresh_now reads its steps after a
pass that held the lock; and an image list of one project that is no list keeps what the
cache has.

MK Dec 2026
"""
import threading
import time
import uuid

import gevent
import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity
from pegaprox.core import incus_catalog as cat
from pegaprox.core.incus_client import IncusError

CID = 'inc0time'
URL = 'https://images.example/streams/v1/index.json'


# -- the catalogue -----------------------------------------------------------------------------

class _Drip:
    """A body that comes 1 KiB a second on a clock of its own: read1 hands out what one read
    of the socket got, iter_content what requests collects for a chunk of n bytes."""

    def __init__(self, clock):
        self.clock = clock
        self.headers = {}
        self.raw = self

    def read1(self, n, decode_content=True):
        self.clock[0] += 1.0
        return b'x' * min(n, 1024)

    def iter_content(self, n):
        while True:
            buf = b''
            while len(buf) < n:
                buf += self.read1(n - len(buf))
            yield buf


def test_without_gevent_a_dripping_catalogue_ends_at_its_deadline(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(cat, '_clock', lambda: clock[0])
    monkeypatch.setattr(cat, '_sockets_yield', lambda: False)
    with pytest.raises(cat._FetchFailed, match='took too long'):
        cat._read_capped(_Drip(clock), 1 << 30, 1005.0, URL)
    # the piece past the deadline, not a chunk of 64 pieces
    assert clock[0] <= 1006.0, clock


def test_without_gevent_a_hop_gets_the_time_that_is_left(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(cat, '_clock', lambda: clock[0])
    monkeypatch.setattr(cat, '_sockets_yield', lambda: False)
    monkeypatch.setattr(cat, 'host_refusal', lambda *a, **kw: '')
    asked = []

    class Session:
        def get(self, url, **kw):
            asked.append(kw['timeout'])
            clock[0] += 10.0
            return type('R', (), {'status_code': 302, 'headers': {'Location': '/streams/v1/next.json'},
                                  'close': lambda self: None})()
    with pytest.raises(cat._FetchFailed, match='took too long'):
        cat._get_in_time(Session(), [], URL, 1 << 20, 1012.0, False)
    # 12 s left, then 2: the socket timeouts of each hop, and no hop after the deadline
    assert asked == [(cat.CONNECT_TIMEOUT, 12.0), (2.0, 2.0)], asked


def test_a_reader_at_the_first_fetch_gets_the_rows_with_their_age(monkeypatch):
    cat.forget_catalogues()
    remote = {'name': 'test', 'url': 'https://images.example', 'allow_private': False}
    rows = [{'type': 'container', 'alias': 'debian/13', 'aliases': ['debian/13'], 'arch': 'amd64'}]
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda r: list(rows))
    seen = {}
    real_wall = cat._wall

    def other():
        try:
            seen['snap'] = cat.read_catalogue(remote)
        except Exception as e:
            seen['error'] = e

    def wall():
        # the first fetch publishes what it read: another reader comes in right then
        if 'reader' not in seen:
            seen['reader'] = threading.Thread(target=other)
            seen['reader'].start()
            seen['reader'].join(0.3)
        return real_wall()
    monkeypatch.setattr(cat, '_wall', wall)
    try:
        first = cat.read_catalogue(remote)
        seen['reader'].join(5)
        assert 'error' not in seen, seen
        assert first['rows'] == rows and seen['snap']['rows'] == rows and seen['snap']['age'] >= 0
    finally:
        cat.forget_catalogues()


# -- a manager on the lab ----------------------------------------------------------------------

@pytest.fixture
def fake():
    f = lab_fake().start()
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def test_the_outcome_of_a_session_is_asked_within_its_timeout(mgr, fake):
    """Incus that does not answer the /wait of an ended exec: the browser socket closes after
    the timeout, not after the 10 s and 30 s more client.wait gives its request."""
    from pegaprox.core.incus_console import TerminalSession
    op_id = str(uuid.uuid4())
    fake.fail(f'/1.0/operations/{op_id}/wait', kind='timeout', delay=6, times=None)
    session = object.__new__(TerminalSession)
    session._client, session._op_id = mgr._client, op_id
    began = time.monotonic()
    assert session.outcome(timeout=0.5) is None
    took = time.monotonic() - began
    assert took < 3.0, f'the outcome took {took:.1f} s for a timeout of 0.5 s'


def test_the_outcome_of_a_session_that_ended_is_read(mgr, fake):
    from pegaprox.core.incus_console import TerminalSession
    resp = mgr._client.put('/1.0/instances/web1/state', {'action': 'restart', 'force': True})
    session = object.__new__(TerminalSession)
    session._client, session._op_id = mgr._client, resp.operation
    assert session.outcome(timeout=5) == {'ok': True, 'error': None, 'return': None}


def test_a_refresh_now_reads_its_steps_after_a_pass_that_held_the_lock(mgr, monkeypatch):
    ran = []
    real = mgr._refresh_storage
    monkeypatch.setattr(mgr, '_refresh_storage', lambda client: (ran.append(1), real(client))[1])
    assert mgr._refresh_lock.acquire()
    waiting = gevent.spawn(mgr.refresh_now, 'storage')
    gevent.sleep(0.1)
    # the pass that held the lock read the pools before the write, and marks them fresh as it ends
    mgr._refreshed['storage'] = time.monotonic()
    mgr._refresh_lock.release()
    assert waiting.get(timeout=10) is True
    assert ran == [1]


def test_an_image_list_of_a_project_that_is_no_list_keeps_the_images_kept(mgr, monkeypatch):
    kept = list(mgr._cache['images'])
    assert kept
    monkeypatch.setattr(mgr, '_img_extension', lambda name: False)
    client = mgr._client
    real = client.get

    def get(path, **kw):
        if path == '/1.0/images' and kw.get('project') == 'tenant-a':
            return {'error': 'not a list'}
        return real(path, **kw)
    monkeypatch.setattr(client, 'get', get)
    with pytest.raises(IncusError) as e:
        mgr._refresh_images(client)
    assert e.value.code == 'INCUS_BAD_RESPONSE' and 'tenant-a' in e.value.message
    assert mgr._cache['images'] == kept
