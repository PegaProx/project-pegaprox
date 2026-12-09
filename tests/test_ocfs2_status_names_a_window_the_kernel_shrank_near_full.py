"""What the OCFS2 status says about a datastore that runs full (ocfs2_eval.localalloc_items,
_fill_items).

Near full the kernel shrinks each node's local alloc window (fs/ocfs2/localalloc.c halves
it on every new window that finds too little free space and switches it off at 1 MB). The
lab saw 4096 MB, then 512 and 256 at 84 %, 16 to 32 MB on every node at 88 % and the window
off at 99 %; a node kept a 512 MB window from a mount at 87 % into an empty datastore, since
the size comes back only at the next window move. /proc/mounts shows the current size, so
the status called that the size the datastore "mounts with" and the moves a window "too
small for this load". The window the mount set is fs_state's Default; a smaller Size is the
kernel's doing, and only free space brings it back. A whole window moves once for every
window of new space a node takes: at the size PegaProx sets (min(4096 MB, ...)) the lab saw
it move with every disk move, restore and clone of more than that, and called it too small
each time. Only a window the mount set below the recommendation is that.

fill_locked says where it opens again while it is still at its limit, not only once the hold
keeps it. The guest write the lab lost at 98 % had nothing to do with the fill level: it was
the kernel issue of growing images, which the image items tell
(test_ocfs2_status_names_thin_storages_and_disk_images_that_still_grow.py).

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID
from pegaprox.core import ocfs2_eval as E, ocfs2_fill as FI

GIB = 1024 ** 3
SIZE = 100 * GIB
GOOD = {'pve': '9.3.1', 'fw': N.cluster_fw()}
OPTS = N.DATA_OPTS.replace(',localalloc=4096', '')


def _opts(mb):
    # the kernel prints localalloc= only where the size is not its own default of 256 MB
    return OPTS if mb == 256 else OPTS.replace('atime_quantum=60,', f'atime_quantum=60,localalloc={mb},')


def _probes(used, node1=None, moves=3):
    per = {i: {'la_moves': moves} for i in (1, 2, 3)}
    per[1].update(node1 or {})
    probes = N.domain(per_node=per, **GOOD)
    for p in probes.values():
        p['mounts']['mounts'][0].update(used_bytes=used, size_bytes=SIZE, avail_bytes=SIZE - used)
    return probes


def _health(probes, guests=None, dom=None, **kw):
    dom = dom or dict(N.DOMAIN, managed=True)
    return E.health(dom, probes, storages=N.STORAGES, cluster_nodes=N.CLUSTER_NODES, guests=guests, **kw)


def _of(res, code, node=None):
    return [i for i in res['items'] if i['code'] == code and (node is None or i.get('node') == node)]


def _shrunk(state, mb, moves=3):
    return {'la_state': state, 'la_bits': mb, 'la_default': 4096, 'mount_opts': _opts(mb), 'la_moves': moves}


# --- the local alloc window near full -----------------------------------------------------------

# (df %, state, MB) as the lab read pve1 on e2edata2 while the fill went on
MEASURED = [(84.0, 2, 512), (84.6, 2, 256), (88.4, 2, 32), (88.4, 2, 16), (99.0, 3, 2)]


@pytest.mark.parametrize('pct,state,mb', MEASURED)
def test_a_window_the_kernel_shrank_near_full_names_the_fill_and_free_space(pct, state, mb):
    used = int(SIZE * pct / 100)
    first = _health(_probes(used, _shrunk(state, mb, moves=311)))
    res = _health(_probes(used, _shrunk(state, mb, moves=1147)), previous=first['lawinmoves'])
    fill = (_of(res, 'fill_level') + _of(res, 'fill_locked'))[0]
    # the mount set 4096 MB, the recommendation for 100 GiB on three nodes: nothing to raise
    assert not _of(res, 'localalloc_below_recommendation')
    (item,) = _of(res, 'localalloc_throttled', 'node1')
    assert item['severity'] == 'warning' and item['mounted_mb'] == 4096 and item['localalloc_mb'] == mb
    assert f"is {fill['percent']:.1f} % full" in item['message']
    assert 'Freeing space brings the window back' in item['message']
    assert 'a larger localalloc does not' in item['message']
    assert ('switched the local alloc window of ocfsdata on node1 off' in item['message']) == (state == 3)
    (moved,) = _of(res, 'localalloc_window_moves', 'node1')
    assert moved['moves'] == 836 and moved['severity'] == 'info'
    assert 'too small for this load' not in moved['message'] and 'free space' in moved['message']
    # the other nodes run their whole window: their moves are what they always were
    assert all('too small for this load' in i['message'] for i in _of(res, 'localalloc_window_moves')
               if i['node'] != 'node1')


@pytest.mark.parametrize('pct,mb', [(11.0, 512), (5.0, 256)])
def test_a_window_left_small_from_before_is_a_note_that_it_comes_back(pct, mb):
    # pve2 kept 512 MB from a mount at 87 % into an empty datastore, pve1 256 MB at the end:
    # the kernel lifted the throttle (state 1), the size follows at the next window move
    res = _health(_probes(int(SIZE * pct / 100), _shrunk(1, mb)))
    assert not _of(res, 'fill_level') and not _of(res, 'localalloc_below_recommendation')
    (item,) = _of(res, 'localalloc_throttled', 'node1')
    assert item['severity'] == 'info' and f'to {mb} MB of the 4096 MB it mounts with' in item['message']
    assert 'no free run of its size' in item['message'] and 'comes back at its next move' in item['message']
    assert 'a larger localalloc does not' in item['message']


def test_a_window_the_mount_really_set_small_is_still_below_the_recommendation():
    res = _health(_probes(14600372224, {'la_bits': 256, 'mount_opts': _opts(256)}))
    (item,) = _of(res, 'localalloc_below_recommendation', 'node1')
    assert item['localalloc_mb'] == 256 and item['recommended_mb'] == 4096
    assert not _of(res, 'localalloc_throttled')


def _moved(node1=None, before=1, after=9):
    nodes = ['node1', 'node2', 'node3']
    _i, first = E.localalloc_items(N.DOMAIN['datastores'], _probes(14600372224, node1, moves=before), nodes)
    items, _m = E.localalloc_items(N.DOMAIN['datastores'], _probes(14600372224, node1, moves=after), nodes,
                                   previous=first)
    return items


def test_moves_of_a_whole_window_are_bulk_allocation_and_no_warning():
    # the lab: 17 moves of a 4096 MB window on pve2 while 4 x 16 GiB were allocated, the
    # largest window PegaProx sets; nothing could be enlarged
    items = _moved(after=18)
    assert {(i['code'], i['severity']) for i in items} == {('localalloc_window_moves', 'info')}
    for i in items:
        assert i['moves'] == 17 and i['localalloc_mb'] == 4096 and i['recommended_mb'] == 4096
        assert 'too small for this load' not in i['message'] and 'bulk allocation' in i['message']
        assert 'at its full size of 4096 MB, about 68 GiB of new space' in i['message']
        assert 'A larger localalloc would not change it' in i['message']


def test_a_window_larger_than_the_recommendation_is_never_asked_to_grow():
    items = _moved({'la_bits': 8192, 'mount_opts': _opts(8192)})
    (one,) = [i for i in items if i['node'] == 'node1']
    assert one['severity'] == 'info' and one['localalloc_mb'] == 8192 and 'too small' not in one['message']


def test_moves_of_a_window_the_mount_set_small_are_a_window_too_small_for_the_load():
    items = _moved({'la_bits': 256, 'mount_opts': _opts(256)})
    (one,) = [i for i in items if i['code'] == 'localalloc_window_moves' and i['node'] == 'node1']
    assert one['severity'] == 'warning' and one['localalloc_mb'] == 256 and one['recommended_mb'] == 4096
    assert 'too small for this load' in one['message'] and '4096 MB recommended' in one['message']
    assert [i for i in items if i['code'] == 'localalloc_below_recommendation' and i['node'] == 'node1']
    # the other two run their whole window
    assert {i['severity'] for i in items if i['code'] == 'localalloc_window_moves' and i['node'] != 'node1'} == \
        {'info'}


def test_a_window_the_mount_left_out_is_a_warning_of_its_own():
    probes = _probes(14600372224, {'la_state': 0, 'la_bits': 0, 'la_default': 0})
    items, _m = E.localalloc_items(N.DOMAIN['datastores'], probes, ['node1', 'node2', 'node3'])
    (item,) = [i for i in items if i['code'] == 'localalloc_throttled']
    assert item['severity'] == 'warning' and 'without a local alloc window' in item['message']


# --- fill_locked says where it opens ------------------------------------------------------------

@pytest.fixture
def held():
    FI.forget()
    yield
    FI.forget()


def test_fill_locked_names_where_it_opens_while_still_at_the_limit(held):
    dom = dict(N.DOMAIN, managed=True, cluster_id=CID,
               datastores=[dict(N.DOMAIN['datastores'][0], fill_limit_pct=90)])
    # 91.0 % with every window claimed: 12 GiB of windows, so it opens below 78.0 %, as in the lab
    (item,) = _of(_health(_probes(int(SIZE * 0.9105)), dom=dom), 'fill_locked')
    assert item['release_pct'] == 78.0 and 'limit 90 %; it opens again below 78.0 %' in item['message']
    assert 'move df by up to 12.0 GiB' in item['message']
    # and once the hold keeps it below the limit, the same level
    (item,) = _of(_health(_probes(int(SIZE * 0.86)), dom=dom), 'fill_locked')
    assert 'it reached the limit and opens again below 78.0 %' in item['message']


def test_a_found_domain_opens_at_its_limit_and_names_no_other_level(held):
    dom = dict(N.DOMAIN, managed=False, cluster_id=CID)
    dom['datastores'] = [dict(dom['datastores'][0], fill_limit_pct=None)]
    (item,) = _of(_health(_probes(int(SIZE * 0.96)), dom=dom), 'fill_locked')
    assert 'opens again' not in item['message'] and 'limit 95 %)' in item['message']
