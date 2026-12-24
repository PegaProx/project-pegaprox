"""How the HA and federation guards class the calls of the Incus client (core/ha_transport.py).

The console and the exec of an instance hand out a session, as a PVE termproxy ticket does:
'console', which passes in every role (the relay refuses on a standby before it asks). The
PVE words of the console class are names on the Incus API: an instance named 'vncproxy' is
written to, deleted and renamed like any other, and a DELETE of the console clears its log.
The upload goes out on a socket of its own and asks the guards as a session would.

MK Dec 2026 (#542)
"""
import pytest

from pegaprox.core import ha, ha_transport
from pegaprox.core.ha_transport import http_action

BASE = 'https://10.0.0.61:8443'


@pytest.mark.parametrize('url', [
    f'{BASE}/1.0/instances/web1/console?project=tenant-a',
    f'{BASE}/1.0/instances/web1/console',
    f'{BASE}/1.0/instances/vm1/exec?project=default',
    '/1.0/instances/vm1/exec/',
])
def test_the_console_and_exec_of_an_instance_are_console(url):
    assert http_action('POST', url)[1] == 'console'


@pytest.mark.parametrize('method,url', [
    ('DELETE', f'{BASE}/1.0/instances/web1/console'),           # clears the console log
    ('PUT', f'{BASE}/1.0/instances/vncproxy'),                  # a config write of 'vncproxy'
    ('DELETE', f'{BASE}/1.0/instances/termproxy'),
    ('POST', f'{BASE}/1.0/instances/spiceproxy'),               # a rename
    ('PATCH', f'{BASE}/1.0/instances/vncshell?project=a'),
    ('PUT', f'{BASE}/1.0/instances/web1/state'),
    ('POST', f'{BASE}/1.0/instances/web1/snapshots/console'),
    ('POST', f'{BASE}/1.0/instances/console'),
    ('POST', f'{BASE}/1.0/storage-pools/local/volumes/custom'),
    ('POST', f'{BASE}/1.0/instances/web1/console/extra'),
])
def test_everything_else_of_the_incus_api_is_a_write(method, url):
    action, kind = http_action(method, url)
    assert action and kind is None, (method, url, kind)


def test_the_pve_and_esxi_console_calls_stay_console():
    assert http_action('POST', 'https://pve1:8006/api2/json/nodes/pve1/qemu/100/vncproxy')[1] == 'console'
    assert http_action('POST', 'https://pve1:8006/api2/json/nodes/pve1/lxc/101/termproxy')[1] == 'console'
    assert http_action('POST', '/api/vcenter/vm/vm-12/console/tickets')[1] == 'console'
    assert http_action('PUT', 'https://pve1:8006/api2/json/nodes/pve1/qemu/100/config')[1] is None


def test_the_websockets_are_reads():
    assert http_action('GET', f'{BASE}/1.0/operations/0b0c0d0e-0000-4000-8000-000000000001/websocket'
                              f'?secret=abc') == (None, None)
    assert http_action('GET', f'{BASE}/1.0/events?all-projects=true') == (None, None)


def test_a_console_passes_the_guard_where_a_write_is_asked(monkeypatch):
    seen = []
    monkeypatch.setattr(ha, 'guard_on', lambda: True)
    monkeypatch.setattr(ha, 'guard', lambda action, kind=None, need=None, again=False: seen.append((action, kind)))
    ha_transport.guard_http('POST', f'{BASE}/1.0/instances/web1/exec')
    ha_transport.guard_http('DELETE', f'{BASE}/1.0/instances/vncproxy')
    assert seen == [('POST /1.0/instances/web1/exec', 'console'), ('DELETE /1.0/instances/vncproxy', None)]


def test_a_socket_of_its_own_asks_both_guards(monkeypatch):
    fed, local = [], []
    monkeypatch.setattr(ha_transport, '_fed_on', lambda cid: cid == 'c1')
    monkeypatch.setattr(ha_transport, '_fed_guard', lambda cid, action, kind: fed.append((cid, action, kind)))
    monkeypatch.setattr(ha_transport, 'guard_http', lambda m, u, again=False: local.append((m, again)))
    url = f'{BASE}/1.0/storage-pools/local/volumes/custom?target=incus1'
    ha_transport.guard_request('POST', url, cluster_id='c1')
    ha_transport.guard_request('POST', url, cluster_id='c1', again=True)
    assert fed == [('c1', 'POST /1.0/storage-pools/local/volumes/custom', None)] * 2
    assert local == [('POST', False), ('POST', True)]
    # a read asks neither
    ha_transport.guard_request('GET', url, cluster_id='c1')
    assert len(fed) == 2 and len(local) == 2


class _Refused(Exception):
    pass


def test_a_refusal_of_either_guard_reaches_the_caller(monkeypatch):
    """The upload sends nothing on a refusal: guard_request lets it through to the caller, and a
    federation refusal comes before the HA guard is asked at all."""
    local = []
    url = f'{BASE}/1.0/storage-pools/local/volumes/custom?target=incus1'

    def fed_no(cid, action, kind):
        raise _Refused('no federation lease')

    monkeypatch.setattr(ha_transport, '_fed_on', lambda cid: True)
    monkeypatch.setattr(ha_transport, '_fed_guard', fed_no)
    monkeypatch.setattr(ha_transport, 'guard_http', lambda m, u, again=False: local.append(m))
    with pytest.raises(_Refused, match='no federation lease'):
        ha_transport.guard_request('POST', url, cluster_id='c1')
    assert local == []

    def ha_no(m, u, again=False):
        local.append(m)
        raise ha.GuardRefused('POST /1.0/storage-pools', 'a standby writes nothing')

    monkeypatch.setattr(ha_transport, '_fed_guard', lambda cid, action, kind: None)
    monkeypatch.setattr(ha_transport, 'guard_http', ha_no)
    with pytest.raises(ha.GuardRefused):
        ha_transport.guard_request('POST', url, cluster_id='c1', again=True)
    assert local == ['POST']
