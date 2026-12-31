"""A guest is costed for the part of the window it existed, not for all of it (#1487).

The running share of a guest was its running samples over its own samples. A guest deleted
on day 3 of a 30 day window, running until then, had a share of 1.0 and cost as much as one
that ran the whole month, as did a guest created yesterday. The share is now taken over the
snapshots of the window: the ones that read the guest list in full, plus the others the guest
was in. A snapshot whose list did not answer, or a filled one with points for only some
guests, says nothing about a guest it does not have, so it costs that guest nothing.
"""
from datetime import datetime, timedelta

import pytest

from pegaprox.api import costs
from pegaprox.background import metrics_store as ms

import metrics_history_fixture as mhf

GIB = 1024 ** 3
CID = 'c1'
RATES = {'cpu_per_core_h': 0.012, 'mem_per_gb_h': 0.0035, 'storage_per_gb_month': 0.10}
HOURS = 30 * 24


def _guest(run=True):
    return {'t': 'qemu', 'r': run, 'cpu': 40.0 if run else None, 'mem': 50.0 if run else None,
            'maxmem': 8 * GIB, 'maxcpu': 4, 'n': 'pve1'}


def _snap(vms, read=True):
    totals = {'cpu_used': 1, 'cpu_total': 8}
    if read:
        totals['vms_running'] = sum(1 for v in vms.values() if v['r'])
    return {'name': 'Testi', 'nodes': {'pve1': {'status': 'online'}}, 'totals': totals, 'vms': vms}


def _window_of(snaps):
    """(ts, cluster) as the dict engine reads them."""
    return [(1_700_000_000 + 300 * i, cd) for i, cd in enumerate(snaps)]


def _rows(stats, live=()):
    return {r['vmid']: r for r in costs._cost_rows(stats, list(live), RATES, HOURS)}


def _live(*vids, disk=0):
    return [{'vmid': int(v), 'name': f'vm-{v}', 'node': 'pve1', 'maxdisk': disk} for v in vids]


def test_a_guest_deleted_after_a_tenth_of_the_window_costs_a_tenth():
    snaps = []
    for i in range(100):
        vms = {'200': _guest()}
        if i < 10:
            vms['100'] = _guest()
        snaps.append(_snap(vms))
    rows = _rows(costs._cost_stats(_window_of(snaps)), _live(200))
    gone, kept = rows['100'], rows['200']
    assert kept['running_ratio'] == 1.0
    assert gone['running_ratio'] == 0.1
    assert gone['cost_cpu'] == pytest.approx(kept['cost_cpu'] / 10, abs=0.01)
    assert gone['cost_memory'] == pytest.approx(kept['cost_memory'] / 10, abs=0.01)
    assert gone['cost_total'] < kept['cost_total'] / 5


def test_a_guest_created_late_pays_its_disk_for_the_time_it_existed():
    snaps = []
    for i in range(100):
        vms = {'200': _guest()}
        if i >= 75:
            vms['300'] = _guest()
        snaps.append(_snap(vms))
    rows = _rows(costs._cost_stats(_window_of(snaps)), _live(200, 300, disk=100 * GIB))
    assert rows['300']['running_ratio'] == 0.25
    assert rows['200']['cost_storage'] == pytest.approx(10.0)
    assert rows['300']['cost_storage'] == pytest.approx(2.5)


def test_a_stopped_guest_that_was_there_all_window_keeps_its_share():
    snaps = [_snap({'200': _guest(run=i % 2 == 0)}) for i in range(40)]
    row = _rows(costs._cost_stats(_window_of(snaps)), _live(200, disk=10 * GIB))['200']
    assert row['running_ratio'] == 0.5
    assert row['cost_storage'] == pytest.approx(1.0)


def test_a_snapshot_whose_guest_list_did_not_answer_costs_no_guest_anything():
    # 20 snapshots read in full, 20 whose list did not answer (no guests, no counts) and
    # 20 filled ones that have a point for 200 only: 100 was there in all it could be seen in
    snaps = ([_snap({'100': _guest(), '200': _guest()}) for _ in range(20)]
             + [_snap({}, read=False) for _ in range(20)]
             + [_snap({'200': _guest()}, read=False) for _ in range(20)])
    stats = costs._cost_stats(_window_of(snaps))
    assert stats['100']['window'] == 20 and stats['200']['window'] == 40
    rows = _rows(stats, _live(100, 200))
    assert rows['100']['running_ratio'] == 1.0
    assert rows['200']['running_ratio'] == 1.0


def test_a_window_without_one_snapshot_read_in_full_falls_back_to_the_guests_own_samples():
    snaps = [_snap({'100': _guest(run=i < 3)}, read=False) for i in range(4)]
    stats = costs._cost_stats(_window_of(snaps))
    assert stats['100']['window'] == 4
    assert _rows(stats)['100']['running_ratio'] == 0.75


def _write(snaps):
    start = datetime.now() - timedelta(minutes=5 * len(snaps) + 2)
    rows = [((start + timedelta(minutes=5 * i)).isoformat(), {'clusters': {CID: cd}})
            for i, cd in enumerate(snaps)]
    mhf.History().write(rows)


def test_the_columns_count_the_window_as_the_dicts_do(db):
    # churn across read, unread and filled snapshots, written through the real writer
    snaps = []
    for i in range(90):
        vms = {}
        if i < 30:
            vms['100'] = _guest(run=i % 3 != 0)
        if i >= 20:
            vms['200'] = _guest()
        if 40 <= i < 70:
            vms['300'] = _guest(run=i % 2 == 0)
        snaps.append(_snap(vms, read=not (50 <= i < 60 or i % 17 == 0)))
    _write(snaps)
    window = ms.cluster_window(CID, 'WHERE timestamp >= ?', ('2000-01-01',))
    cols = ms.guest_columns(window)
    assert cols is not None and cols.S == len(snaps)
    got = costs._cost_stats_cols(cols)
    want = costs._cost_stats(_window_of(snaps))
    assert got == want
    assert ms._same(got, want)
    assert got['100']['window'] < len(snaps) and got['200']['window'] < len(snaps)
