"""The fill level of an OCFS2 datastore and the status items it gives (core/ocfs2_fill.py,
ocfs2_eval._datastore_health).

The figure is df's used space plus the local alloc windows the nodes may still claim, over
df's size. A node that holds a window on the volume (LAWinMoves of 1 or more) has it in df's
used space already and is not counted twice; one whose look did not tell counts as still to
claim. At the datastore's limit it is locked (critical fill_locked), from 80 % or 5 points
below the limit a warning, from 95 % critical. A domain nobody gave limits locks at 95 %.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E, ocfs2_fill as FI
from _ocfs2_node import CLUSTER_NODES, DOMAIN, STORAGES, cluster_fw, domain

GIB = 1024 ** 3
MIB = 1024 ** 2
NODES = ('node1', 'node2', 'node3')
GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}


def test_the_windows_of_unclaimed_nodes_count_as_used():
    st = FI.fill_state(100 * GIB, 50 * GIB, 4096, NODES)
    assert st['reserve'] == 3 * 4 * GIB and st['effective_pct'] == 62.0
    assert not st['locked']


def test_a_node_with_its_window_claimed_is_not_counted_twice():
    st = FI.fill_state(100 * GIB, 50 * GIB, 4096, NODES, claimed={'node1', 'node2'})
    assert st['reserve'] == 4 * GIB and st['effective_pct'] == 54.0


def test_without_the_windows_in_df_every_node_is_held_back(monkeypatch):
    monkeypatch.setattr(FI, 'WINDOWS_IN_DF', False)
    st = FI.fill_state(100 * GIB, 50 * GIB, 4096, NODES, claimed=set(NODES))
    assert st['reserve'] == 12 * GIB


@pytest.mark.parametrize('used,locked', [(78 * GIB - 1, False), (78 * GIB, True)])
def test_the_lock_comes_at_the_limit_exactly(used, locked):
    # 12 GiB of windows on 100 GiB: 89.99.. % stays open, 90.0 % locks
    st = FI.fill_state(100 * GIB, used, 4096, NODES, fill_limit=90)
    assert st['locked'] is locked
    assert st['effective_pct'] == (90.0 if locked else 89.9)


@pytest.mark.parametrize('limit', [80, 95])
def test_the_limit_of_the_datastore_counts(limit):
    used = (limit - 12) * GIB
    assert FI.fill_state(100 * GIB, used, 4096, NODES, fill_limit=limit)['locked']
    assert not FI.fill_state(100 * GIB, used - 1, 4096, NODES, fill_limit=limit)['locked']


def test_a_copy_is_held_to_the_level_it_would_leave():
    st = FI.fill_state(100 * GIB, 70 * GIB, 4096, NODES, adds=7 * GIB)
    assert not st['locked'] and not st['would_lock'] and st['projected_pct'] == 89.0
    st = FI.fill_state(100 * GIB, 70 * GIB, 4096, NODES, adds=8 * GIB)
    assert not st['locked'] and st['would_lock'] and st['projected_pct'] == 90.0


@pytest.mark.parametrize('size,used', [(0, 0), (None, 1), (100, -1), (100, None), (True, 1)])
def test_no_figure_is_no_state(size, used):
    assert FI.fill_state(size, used, 4096, NODES) is None


@pytest.mark.parametrize('pct,limit,want', [
    (79.9, 90, None), (80.0, 90, ('fill_level', 'warning')), (84.9, 90, ('fill_level', 'warning')),
    (74.9, 80, None), (75.0, 80, ('fill_level', 'warning')), (90.0, 90, ('fill_locked', 'critical')),
    (94.9, 95, ('fill_level', 'warning')), (95.0, 95, ('fill_locked', 'critical')),
])
def test_the_status_says_warning_near_the_limit_and_critical_at_it(pct, limit, want):
    st = FI.fill_state(1000 * GIB, int(pct * 10 * GIB), 0, (), fill_limit=limit)
    assert FI.severity(st) == want


@pytest.mark.parametrize('value,size', [('ocfsdata:100/vm-100-disk-0.qcow2,size=32G', 32 * GIB),
                                        ('x:1,size=512M,ssd=1', 512 * MIB), ('x:1,size=2T', 2 * 1024 * GIB),
                                        ('x:1,size=1048576', 1048576), ('x:1,discard=on', None),
                                        ('x:1,size=1.5G', int(1.5 * GIB))])
def test_the_size_of_a_drive(value, size):
    assert FI.size_of(value) == size


# --- in the status ------------------------------------------------------------------------

def check(probes, dom=None):
    return E.health(dom or DOMAIN, probes, storages=STORAGES, cluster_nodes=CLUSTER_NODES)


def _df(probes, used, size=100 * GIB):
    for p in probes.values():
        p['mounts']['mounts'][0].update(used_bytes=used, size_bytes=size)


def _fill(res):
    return [i for i in res['items'] if i['code'] in ('fill_level', 'fill_locked')]


def test_the_status_counts_the_windows_and_locks_at_the_limit():
    probes = domain(**GOOD)
    _df(probes, 78 * GIB)
    got = _fill(check(probes))
    assert [(i['code'], i['severity']) for i in got] == [('fill_locked', 'critical')]
    assert got[0]['percent'] == 90.0 and got[0]['reserve_bytes'] == 12 * GIB and got[0]['limit'] == 90
    assert 'local alloc windows' in got[0]['message'] and 'does not know this limit' in got[0]['message']


def test_a_claimed_window_on_a_node_lowers_the_figure():
    # node1 and node2 moved their windows: in df already
    probes = domain(per_node={1: {'la_moves': 3}, 2: {'la_moves': 1}}, **GOOD)
    _df(probes, 78 * GIB)
    got = _fill(check(probes))
    assert [(i['code'], i['severity'], i['percent']) for i in got] == [('fill_level', 'warning', 82.0)]


def test_below_eighty_and_far_from_the_limit_there_is_no_item():
    probes = domain(**GOOD)
    _df(probes, 67 * GIB)
    assert _fill(check(probes)) == []


def test_a_domain_nobody_gave_limits_locks_at_ninety_five():
    dom = dict(DOMAIN, datastores=[{k: v for k, v in DOMAIN['datastores'][0].items() if k != 'fill_limit_pct'}])
    probes = domain(**GOOD)
    _df(probes, 80 * GIB)
    got = _fill(check(probes, dom))
    assert [(i['code'], i['limit']) for i in got] == [('fill_level', 95)]
    _df(probes, 83 * GIB)
    assert [i['code'] for i in _fill(check(probes, dom))] == ['fill_locked']


def test_a_managed_domain_without_a_limit_takes_the_default():
    dom = dict(DOMAIN, managed=True,
               datastores=[{k: v for k, v in DOMAIN['datastores'][0].items() if k != 'fill_limit_pct'}])
    probes = domain(**GOOD)
    _df(probes, 78 * GIB)
    assert [(i['code'], i['limit']) for i in _fill(check(probes, dom))] == [('fill_locked', 90)]


def test_the_fill_item_is_titled():
    from pegaprox.background import ocfs2_health as H
    assert 'fill_locked' in H.titles() and 'fill_level' in H.titles()
