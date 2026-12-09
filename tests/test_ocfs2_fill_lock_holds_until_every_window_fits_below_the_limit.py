"""A locked OCFS2 datastore stays locked while window moves alone move its fill level
(core/ocfs2_fill.py fill_state, levels; ocfs2_eval._fill_items).

df holds only what is left of the local alloc window a node claimed. A node that used its
window up takes a whole new one, and df jumps by a window at once; under creates and deletes
that goes back and forth by a window per node. A 100 GiB datastore with three nodes and 4 GiB
windows moved between 76.6 and 89.6 % in the lab, so a lock at its limit came and went. Now a
managed datastore that locked stays locked until df plus the whole window of every node is
below the limit, and the status item says when it opens again. The lock and the status item
hold it as one, whichever read it first. Another limit or a new filesystem under the same id
starts over; a domain PegaProx only found is not held.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_guests import GuestApi, _resp, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_fill as FI, ocfs2_state

GIB = 1024 ** 3
SIZE = 100 * GIB
NODES = ('node1', 'node2', 'node3')
WINDOWS = 3 * 4 * GIB
UUID = N.DATA_UUID.replace('-', '').upper()

# df used of a 100 GiB datastore with three nodes, every window claimed: what the lab read at
# 80-87 % fill, then the moves it measured one node at a time (a window's rest given back, a
# new window of 4 GiB, a rest given back by deletes)
AT_FILL = [86907027456, 82266030080, 93566533632, 93055877120]
MOVES = [-4877975552, 4294967296, -615514112, 4294967296, -3059744768, -4800380928, 4294967296]


def _measured():
    out, used = list(AT_FILL), AT_FILL[-1]
    for step in MOVES:
        used += step
        out.append(used)
    return out


def _flips(seq):
    return sum(1 for a, b in zip(seq, seq[1:]) if a != b)


def _walk(seq, limit=85):
    """locked of every figure of seq, each figure knowing what the one before it decided."""
    out, was = [], False
    for used in seq:
        st = FI.fill_state(SIZE, used, 4096, NODES, claimed=set(NODES), fill_limit=limit, was_locked=was)
        out.append(st['locked'])
        was = st['locked']
    return out


def test_the_measured_moves_lock_once_and_stay_locked():
    seq = _measured()
    # without the hold the lock came and went five times
    assert _flips([FI.fill_state(SIZE, u, 4096, NODES, claimed=set(NODES), fill_limit=85)['locked']
                   for u in seq]) == 5
    got = _walk(seq)
    assert got == [False, False] + [True] * (len(seq) - 2)
    assert _flips(got) == 1


def test_it_opens_once_every_window_fits_below_the_limit():
    edge = SIZE * 85 // 100 - WINDOWS          # 73.0 % plus 12 GiB of windows is 85.0 %
    st = FI.fill_state(SIZE, edge, 4096, NODES, claimed=set(NODES), fill_limit=85, was_locked=True)
    assert st['locked'] and st['held'] and st['release_pct'] == 73.0 and st['swing'] == WINDOWS
    st = FI.fill_state(SIZE, edge - 1, 4096, NODES, claimed=set(NODES), fill_limit=85, was_locked=True)
    assert not st['locked'] and not st['held']
    # open again, a new window does not lock it
    assert _walk([93566533632, edge - 1, edge - 1 + 4 * GIB]) == [True, False, False]


def test_a_node_without_a_window_is_counted_in_full_and_moves_nothing():
    st = FI.fill_state(SIZE, 74 * GIB, 4096, NODES, claimed={'node1'}, fill_limit=85, was_locked=True)
    assert st['reserve'] == 8 * GIB and st['swing'] == 4 * GIB and st['release_pct'] == 81.0
    assert st['effective_pct'] == 82.0 and st['locked'] and st['held']
    # nothing claimed: nothing can jump, nothing is held below the limit
    st = FI.fill_state(SIZE, 70 * GIB, 4096, NODES, fill_limit=85, was_locked=True)
    assert st['swing'] == 0 and not st['locked']


def test_counting_every_window_in_full_holds_nothing_back(monkeypatch):
    monkeypatch.setattr(FI, 'WINDOWS_IN_DF', False)
    st = FI.fill_state(SIZE, 70 * GIB, 4096, NODES, claimed=set(NODES), fill_limit=85, was_locked=True)
    assert st['swing'] == 0 and st['effective_pct'] == 82.0 and not st['locked']


def test_the_refusal_says_when_it_opens_again():
    st = FI.fill_state(SIZE, 88177901568, 4096, NODES, claimed=set(NODES), fill_limit=85, was_locked=True)
    why = FI.locked_text('ocfsdata', st)
    assert 'ocfsdata is 82.1 % full' in why and 'limit 85 %; it reached the limit and opens again below 73.0 %' in why
    assert 'move df by up to 12.0 GiB' in why
    st = FI.fill_state(SIZE, 93566533632, 4096, NODES, claimed=set(NODES), fill_limit=85)
    assert 'opens again' not in FI.locked_text('ocfsdata', st) and '(limit 85 %)' in FI.locked_text('ocfsdata', st)


def test_the_hold_belongs_to_one_limit_and_one_filesystem():
    st = FI.fill_state(SIZE, 93566533632, 4096, NODES, claimed=set(NODES), fill_limit=85)
    FI.note(CID, 'ocfsdata', 85, N.DATA_UUID, st)
    assert FI.was_locked(CID, 'ocfsdata', 85, N.dashed(N.DATA_UUID))
    assert not FI.was_locked(CID, 'ocfsdata', 90, N.DATA_UUID)
    assert not FI.was_locked(CID, 'ocfsdata', 85, 'E' * 32)
    assert not FI.was_locked('cluster_2', 'ocfsdata', 85, N.DATA_UUID)
    assert not FI.was_locked(None, 'ocfsdata', 85, N.DATA_UUID)
    FI.note(CID, 'ocfsdata', 85, N.DATA_UUID, FI.fill_state(SIZE, 50 * GIB, 4096, NODES, fill_limit=85))
    assert not FI.was_locked(CID, 'ocfsdata', 85, N.DATA_UUID)


# --- the live figure ----------------------------------------------------------------------------

class Rows(GuestApi):
    """GuestApi with the storage rows of /cluster/resources for ocfsdata on every node."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.used = 50 * GIB

    def get(self, url, timeout=None, **kw):
        if url.split('/api2/json', 1)[1] == '/cluster/resources?type=storage':
            return _resp(200, [{'type': 'storage', 'storage': 'ocfsdata', 'node': n, 'status': 'available',
                                'shared': 1, 'maxdisk': SIZE, 'disk': self.used} for n in NODES])
        return super().get(url, timeout=timeout, **kw)


@pytest.fixture
def rig(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(FI, '_rows', {})
    monkeypatch.setattr(FI, '_levels', {})
    seed_domain()
    ocfs2_state.update_datastore(CID, 'ocfsdata', fill_limit=85)
    api = Rows()
    # the last look read every node with its window claimed
    cache_domain(api)['lawinmoves'] = {n: {UUID: 3} for n in NODES}
    return api


def test_the_live_lock_holds_through_the_measured_moves(rig):
    mgr = rig.manager()
    got = []
    for used in _measured():
        rig.used = used
        got.append(FI.levels(mgr, CID, force=True)['ocfsdata']['locked'])
    assert got == [False, False] + [True] * (len(got) - 2)
    st = FI.levels(mgr, CID)['ocfsdata']
    assert st['effective_pct'] == 86.2 and st['locked'] and not st['held']
    rig.used = 88177901568
    st = FI.levels(mgr, CID, force=True)['ocfsdata']
    assert st['locked'] and st['held'] and st['effective_pct'] == 82.1
    why = FI.refusal(mgr, CID, ['ocfsdata'])
    assert why and 'opens again below 73.0 %' in why


def test_a_found_domain_is_not_held(rig):
    FI.note(CID, 'ocfsdata', 85, N.DATA_UUID, {'locked': True})
    stores = [{'storeid': 'ocfsdata', 'domain': N.CLUSTER, 'managed': False, 'mountpoint': '/mnt/pve/ocfsdata',
               'nodes': list(NODES), 'localalloc_mb': 4096, 'limit': 85, 'preallocation': 'off',
               'uuid': N.DATA_UUID, 'storages': ['ocfsdata']}]
    rows = [{'storage': 'ocfsdata', 'node': n, 'status': 'available', 'maxdisk': SIZE, 'disk': 88177901568}
            for n in NODES]
    st = FI._levels_of(CID, stores, rows)['ocfsdata']
    assert st['effective_pct'] == 82.1 and not st['locked']


# --- the status item ----------------------------------------------------------------------------

def _health(used, dom=None):
    probes = N.domain(per_node={i: {'la_moves': 2} for i in (1, 2, 3)}, pve='9.3.1', fw=N.cluster_fw())
    for p in probes.values():
        p['mounts']['mounts'][0].update(used_bytes=used, size_bytes=SIZE)
    dom = dom or dict(N.DOMAIN, managed=True, cluster_id=CID,
                      datastores=[dict(N.DOMAIN['datastores'][0], fill_limit_pct=85)])
    res = E.health(dom, probes, storages=N.STORAGES, cluster_nodes=N.CLUSTER_NODES)
    return [i for i in res['items'] if i['code'] in ('fill_level', 'fill_locked')]


def test_the_status_item_holds_through_the_measured_moves():
    got = [[i['code'] for i in _health(used)] for used in _measured()]
    assert got[:2] == [['fill_level'], []] and all(c == ['fill_locked'] for c in got[2:]), got
    item = _health(88177901568)[0]
    assert item['code'] == 'fill_locked' and item['percent'] == 82.1 and item['release_pct'] == 73.0
    assert 'opens again below 73.0 %' in item['message']


def test_the_lock_and_the_status_item_hold_as_one(rig):
    mgr = rig.manager()
    rig.used = 93566533632
    assert FI.levels(mgr, CID, force=True)['ocfsdata']['locked']
    # the next look reads df after a rest went back: still locked, as the lock says
    assert [i['code'] for i in _health(88177901568)] == ['fill_locked']
    FI.forget()
    assert [i['code'] for i in _health(88177901568)] == ['fill_level']
    # and the other way round
    assert [i['code'] for i in _health(93566533632)] == ['fill_locked']
    rig.used = 88177901568
    assert FI.levels(mgr, CID, force=True)['ocfsdata']['locked']


def test_a_found_domain_in_the_status_is_not_held():
    dom = dict(N.DOMAIN, cluster_id=CID, datastores=[dict(N.DOMAIN['datastores'][0], fill_limit_pct=85)])
    assert [i['code'] for i in _health(93566533632, dom)] == ['fill_locked']
    assert [i['code'] for i in _health(88177901568, dom)] == ['fill_level']
