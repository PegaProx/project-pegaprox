"""A polling console counts on the same console budgets as a console socket.

The HTTP polling fallback of the VNC console (vnc_poll, action open) made a PVE console
without asking the budgets the sockets go by (utils/realtime.py hold_websocket): an account
at MAX_CONSOLES_PER_USER, or an instance at MAX_CONSOLES, opened as many as it liked this
way, each one holding a PVE console until it was closed or reaped. Now it takes its place
before PVE is asked for anything, is refused with the reason a socket gets, and lets go
when it is closed, reaped or ended from outside (its session ended, or the session's next
console needs the place).

The handler runs against PVE faked at websocket-client, as in test_console_token_cluster_955.
MK Dec 2026
"""
import gevent
import pytest

from pegaprox.api import vms
from pegaprox.utils import realtime as rt
from pegaprox.utils import vnc_polling
from test_console_token_cluster_955 import cluster, pve  # noqa: F401  (fixtures)

URL = '/api/clusters/c1/vms/pve1/qemu/100/vnc-poll'
ROOT = {'username': 'root', 'role': 'admin'}


@pytest.fixture(autouse=True)
def _no_session_left():
    yield
    for pid in list(vnc_polling._pool):
        vnc_polling.drop(pid)


def _open(client):
    return client.post(URL, json={'action': 'open'})


def _settle():
    for _ in range(5):
        gevent.sleep(0)


def test_an_account_at_its_console_limit_opens_no_polling_console(api, cluster, pve, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rt, 'MAX_CONSOLES_PER_USER', 2)
    one = api.as_user(ROOT)
    assert [_open(one).status_code for _ in range(2)] == [200, 200]
    assert rt.consoles_open() == 2
    dialled = len(pve.upgrades)
    # another session of the account, as a colleague on a shared admin account
    r = _open(api.as_user(ROOT))
    assert r.status_code == 429, r.get_json()
    body = r.get_json()
    assert (body['error'], body['code'], body['close_code']) == (
        vms.ACCOUNT_CONSOLES_ERROR, 'ACCOUNT_CONSOLES_FULL', vms.ACCOUNT_CONSOLES_CLOSE)
    assert len(pve.upgrades) == dialled, 'PVE was asked for a console that was refused'
    assert rt.consoles_open() == 2


def test_a_full_instance_opens_no_polling_console(api, seed, cluster, pve, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rt, 'MAX_CONSOLES', 1)
    assert _open(api.as_user(ROOT)).status_code == 200
    seed.user('ops', role='admin')
    r = _open(api.as_user({'username': 'ops', 'role': 'admin'}))
    assert r.status_code == 503 and r.get_json()['error'] == vms.CONSOLES_FULL_ERROR, r.get_json()
    assert r.get_json()['close_code'] == 1013


def test_a_close_and_the_reaper_let_go_of_the_place(api, cluster, pve, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rt, 'MAX_CONSOLES_PER_USER', 1)
    one, other = api.as_user(ROOT), api.as_user(ROOT)
    first = _open(one).get_json()['poll_id']
    assert _open(other).status_code == 429
    assert one.post(URL, json={'action': 'close', 'poll_id': first}).status_code == 200
    assert rt.consoles_open() == 0
    second = _open(other).get_json()['poll_id']
    assert rt.consoles_open() == 1
    # the reaper ends an idle session the way a close does
    vnc_polling._pool[second].stop()
    assert rt.consoles_open() == 0


def test_a_refused_or_failed_open_holds_no_place(api, cluster, pve, monkeypatch):  # noqa: F811
    def refused(url, **k):
        raise ConnectionRefusedError('pveproxy is down')
    monkeypatch.setattr('websocket.create_connection', refused)
    r = _open(api.as_user(ROOT))
    assert r.status_code == 502 and 'pve ws connect failed' in r.get_json()['error']
    assert rt.consoles_open() == 0


def test_the_session_s_oldest_console_makes_room_for_its_next(api, cluster, pve, monkeypatch):  # noqa: F811
    monkeypatch.setattr(rt, 'MAX_CONSOLES_PER_SESSION', 1)
    client = api.as_user(ROOT)
    first = _open(client).get_json()['poll_id']
    second = _open(client).get_json()['poll_id']
    _settle()
    assert first not in vnc_polling._pool and second in vnc_polling._pool
    assert client.post(URL, json={'action': 'recv', 'poll_id': first, 'max_wait': 0}).status_code == 404
    assert rt.consoles_open() == 1


def test_a_polling_console_ends_with_its_session(api, cluster, pve):  # noqa: F811
    client = api.as_user(ROOT)
    pid = _open(client).get_json()['poll_id']
    rt.end_session_channels('root', sids={client.session_id})
    _settle()
    assert pid not in vnc_polling._pool and rt.consoles_open() == 0
