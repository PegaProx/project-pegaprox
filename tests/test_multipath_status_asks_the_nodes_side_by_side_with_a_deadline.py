"""The cluster multipath status asks at most 8 nodes at once, each within its own deadline,
and a node that does not answer is unknown, never healthy.

It asked one node after the other, so a cluster of many nodes waited for each in turn and
one node that hung held the read of all others. A node offline in Proxmox VE was left out
of the answer, a node list Proxmox VE did not give read as a cluster without multipath.

MK Nov 2026
"""
import time

import pytest

from pegaprox.api import datacenter as dc
from _multipath_node import BASE, FakeNode, Concurrency, cluster

LUN = '36589cfc000000000001'


def _healthy(**kw):
    return FakeNode(maps=[f'mpatha {LUN} dm-0 2'],
                    paths=['mpatha sda active ready X', 'mpatha sdb active ready X'],
                    sizes=['dm-0 2048'], **kw)


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def _status(admin):
    r = admin.get(f'{BASE}/datacenter/multipath/status')
    assert r.status_code == 200, r.get_data(as_text=True)[:400]
    return r.get_json()


def test_a_hanging_node_is_unknown_and_the_others_are_read(api, admin, monkeypatch):
    monkeypatch.setattr(dc, '_MP_NODE_DEADLINE', 0.5)
    nodes = {f'pve{i}': _healthy() for i in range(1, 7)}
    nodes['pve3'] = _healthy(hang=6)
    cluster(api, nodes)

    started = time.monotonic()
    body = _status(admin)
    assert time.monotonic() - started < 3
    hung = body['nodes']['pve3']
    assert hung['state'] == 'unknown' and 'did not answer within 0.5 s' in hung['error']
    assert hung['running'] is None and hung['installed'] is None and hung['devices'] == []
    for n in ('pve1', 'pve2', 'pve4', 'pve5', 'pve6'):
        assert body['nodes'][n]['state'] == 'ok'
        assert body['nodes'][n]['devices'][0]['status'] == 'healthy'
    assert body['summary']['nodes_unknown'] == 1 and body['summary']['healthy_devices'] == 5
    assert body['summary']['nodes_with_multipath'] == 5
    # its login is closed once the deadline is over
    assert nodes['pve3'].closed


def test_eight_nodes_at_a_time(api, admin):
    gauge = Concurrency()
    nodes = {f'pve{i}': _healthy(delay=0.05, gauge=gauge) for i in range(1, 21)}
    cluster(api, nodes)

    started = time.monotonic()
    body = _status(admin)
    assert all(body['nodes'][n]['state'] == 'ok' for n in nodes)
    assert gauge.peak == 8
    # 20 probes of 0.05 s, 8 at once: three waves, far from twenty
    assert time.monotonic() - started < 0.05 * 20


def test_the_read_ends_by_one_deadline_and_what_it_did_not_reach_is_unknown(api, admin, monkeypatch):
    monkeypatch.setattr(dc, '_MP_STATUS_DEADLINE', 0.6)
    nodes = {f'pve{i:02d}': _healthy(delay=0.4) for i in range(1, 13)}
    cluster(api, nodes)

    started = time.monotonic()
    body = _status(admin)
    assert time.monotonic() - started < 2.5
    states = [body['nodes'][n]['state'] for n in sorted(nodes)]
    assert states.count('ok') == 8 and states.count('unknown') == 4
    late = [d for d in body['nodes'].values() if d['state'] == 'unknown']
    assert all('was not read within 0.6 s' in d['error'] and not d['devices'] for d in late)


def test_an_offline_node_is_in_the_answer_as_unknown(api, admin):
    pve1 = _healthy()
    m = cluster(api, {'pve1': pve1}, offline=('pve2',))
    body = _status(admin)
    assert body['nodes']['pve2']['state'] == 'unknown'
    assert 'not online' in body['nodes']['pve2']['error']
    assert body['summary']['total_nodes'] == 2 and body['summary']['nodes_unknown'] == 1
    # nobody tried to log in to it
    assert [c.args[0] for c in m._ssh_connect.call_args_list] == ['10.0.0.1']


def test_a_node_that_refuses_sudo_is_an_error_with_the_reason(api, admin):
    cluster(api, {'pve1': _healthy(), 'pve2': _healthy(uid=1000, sudo=False)})
    body = _status(admin)
    bad = body['nodes']['pve2']
    assert bad['state'] == 'error' and bad['code'] == 'sudo_refused'
    assert 'sudo -n refused' in bad['error'] and 'a password is required' in bad['error']
    assert bad['running'] is None
    assert body['nodes']['pve1']['state'] == 'ok' and body['summary']['nodes_error'] == 1


def test_a_node_without_a_login_is_an_error(api, admin):
    m = cluster(api, {'pve1': _healthy()})
    m._ssh_connect.side_effect = lambda ip, **k: None
    got = _status(admin)['nodes']['pve1']
    assert got['state'] == 'error' and got['code'] == 'unreachable'
    assert 'cannot log in over SSH' in got['error']


ROWS = [{'node': 'pve1', 'status': 'online'}]


# a refusal carries rows too, which must not be read as a node list
@pytest.mark.parametrize('status,rows,code', [
    (500, ROWS, 502),
    (403, ROWS, 502),
    (200, [], 502),
])
def test_a_node_list_proxmox_ve_did_not_give_is_no_status(api, admin, status, rows, code):
    m = cluster(api, {}, listing_status=status, listed=rows)
    r = admin.get(f'{BASE}/datacenter/multipath/status')
    assert r.status_code == code, r.get_data(as_text=True)[:300]
    assert 'nodes' not in r.get_json() and r.get_json()['error']
    assert not m._ssh_connect.called


def test_the_node_route_has_the_deadline_too(api, admin, monkeypatch):
    monkeypatch.setattr(dc, '_MP_NODE_DEADLINE', 0.3)
    cluster(api, {'pve1': _healthy(hang=5)})
    started = time.monotonic()
    r = admin.get(f'{BASE}/nodes/pve1/multipath')
    assert time.monotonic() - started < 2
    assert r.status_code == 200 and r.get_json()['state'] == 'unknown'
