"""GET /api/vmware/migrations?vmware_id=<id> lists the runs of one ESXi host.

The Tasks & Events tab of an ESXi host showed the migrations of every ESXi host, without a
word of where each came from. With vmware_id the route answers the live and the stored runs
of that host only, and the page of stored runs is cut after the filter: a host with a few old
runs is not pushed off its first page by the newer runs of another host. Who may see a run is
asked as before. Without the parameter nothing changes.

MK Dec 2026
"""
import pytest

from pegaprox.core import v2p_history as hist
from test_v2p_migration_history_1278 import _ids, _stored, _task, estate  # noqa: F401 (estate: a fixture)


def _live(estate, mid, vmware_id='esx-a', vm_id='vm-1', cluster='cluster_a'):
    t = _task(mid, vmware_id, vm_id, cluster)
    estate.reg[mid] = t
    hist.track(t)
    return t


def test_only_the_runs_of_the_host_asked_for_live_and_stored(estate):
    admin = estate.api.as_user(estate.users['admin'])
    _stored('a-old', 'esx-a', ago=50)
    _stored('b-old', 'esx-b', 'vm-7', 'cluster_b', ago=40)
    _live(estate, 'a-live')
    _live(estate, 'b-live', 'esx-b', 'vm-7', 'cluster_b')
    assert _ids(admin.get('/api/vmware/migrations?vmware_id=esx-a')) == ['a-live', 'a-old']
    assert _ids(admin.get('/api/vmware/migrations?limit=50&vmware_id=esx-b')) == ['b-live', 'b-old']
    # without it, every host as before
    assert set(_ids(admin.get('/api/vmware/migrations'))) == {'a-live', 'b-live', 'a-old', 'b-old'}
    assert _ids(admin.get('/api/vmware/migrations?vmware_id=esx-nowhere')) == []


def test_the_page_is_cut_after_the_filter(estate):
    admin = estate.api.as_user(estate.users['admin'])
    for i in range(2):
        _stored(f'a{i}', 'esx-a', ago=500 - i)
    for i in range(5):
        _stored(f'b{i}', 'esx-b', 'vm-7', 'cluster_b', ago=100 - i)
    # the newest two of all are esx-b's: a filter on the page alone would leave esx-a with nothing
    r = admin.get('/api/vmware/migrations?limit=2')
    assert _ids(r) == ['b4', 'b3'] and r.headers['X-History-More'] == '1'
    r = admin.get('/api/vmware/migrations?limit=2&vmware_id=esx-a')
    assert _ids(r) == ['a1', 'a0'] and r.headers['X-History-More'] == '0'
    r = admin.get('/api/vmware/migrations?limit=2&offset=2&vmware_id=esx-b')
    assert _ids(r) == ['b2', 'b1'] and r.headers['X-History-More'] == '1'


def test_a_live_run_of_the_host_still_takes_its_place_in_the_count(estate):
    admin = estate.api.as_user(estate.users['admin'])
    for i in range(3):
        _stored(f'a{i}', 'esx-a', ago=100 - i)
    ended = _stored('a-ended', 'esx-a')
    estate.reg['a-ended'] = ended
    _live(estate, 'b-live', 'esx-b', 'vm-7', 'cluster_b')
    got = _ids(admin.get('/api/vmware/migrations?limit=1&vmware_id=esx-a'))
    assert got == ['a-ended']
    for off in (1, 2, 3):
        got += [m for m in _ids(admin.get(f'/api/vmware/migrations?limit=1&offset={off}&vmware_id=esx-a'))
                if m != 'a-ended']
    assert got == ['a-ended', 'a2', 'a1', 'a0']


@pytest.mark.parametrize('who, host, expect', [
    ('alice', 'esx-a', ['run-a']),
    ('alice', 'esx-b', []),
    ('bob', 'esx-a', []),
    ('mallory', 'esx-b', []),
])
def test_the_filter_does_not_widen_who_sees_a_run(estate, who, host, expect):
    _stored('run-a', 'esx-a', 'vm-1', 'cluster_a')
    _stored('run-b', 'esx-b', 'vm-7', 'cluster_b')
    _stored('run-x', 'esx-b', 'vm-7', 'cluster_a')
    c = estate.api.as_user(estate.users[who])
    assert _ids(c.get(f'/api/vmware/migrations?vmware_id={host}')) == expect
