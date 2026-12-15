"""Where the fill level of an OCFS2 datastore comes from, and what PegaProx does when it cannot
tell (core/ocfs2_fill.py levels, refusal, attention).

One /cluster/resources?type=storage per cluster every 15 s, the largest 'disk' of the rows of
the datastore's storages on domain nodes; the status cache stands in while it is fresh. A
failed read with a stale cache is unknown, and unknown refuses like locked. A storage below
the datastore's mountpoint is the datastore. A cluster without OCFS2 reads nothing at all.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_guests import MP, GuestApi, _resp, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_fill as FI, ocfs2_state

GIB = 1024 ** 3


class FillApi(GuestApi):
    """GuestApi with the storage rows of /cluster/resources: one per node and storage."""

    def __init__(self, used=50 * GIB, size=100 * GIB, **kw):
        super().__init__(**kw)
        self.used, self.size, self.rows_fail = used, size, False
        self.status = 'available'

    def get(self, url, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if path == '/cluster/resources?type=storage':
            with self._lock:
                self.gets.append(path)
            if self.rows_fail:
                return _resp(500)
            rows = []
            for n in ('node1', 'node2', 'node3'):
                for sid in ('ocfsdata', 'ocfschain'):
                    rows.append({'type': 'storage', 'storage': sid, 'node': n, 'status': self.status, 'shared': 1,
                                 'maxdisk': self.size, 'disk': self.used})
                rows.append({'type': 'storage', 'storage': 'local-lvm', 'node': n, 'status': 'available',
                             'maxdisk': 500 * GIB, 'disk': 490 * GIB})
            return _resp(200, rows)
        return super().get(url, timeout=timeout, **kw)


@pytest.fixture
def rig(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(FI, '_rows', {})
    clock = [1000.0]
    monkeypatch.setattr(FI, '_mono', lambda: clock[0])
    seed_domain()
    api = FillApi()
    api.clock = clock
    return api


def _reads(api):
    return api.gets.count('/cluster/resources?type=storage')


def test_the_level_comes_from_one_storage_list_and_counts_the_windows(rig):
    mgr = rig.manager()
    lv = FI.levels(mgr, CID)
    st = lv['ocfsdata']
    assert st['source'] == 'live' and st['used'] == 50 * GIB and st['reserve'] == 12 * GIB
    assert st['effective_pct'] == 62.0 and not st['locked'] and not st['unknown']


def test_one_read_serves_fifteen_seconds(rig):
    mgr = rig.manager()
    for _ in range(50):
        FI.levels(mgr, CID)
        FI.refusal(mgr, CID, ['ocfsdata'])
    assert _reads(rig) == 1
    rig.clock[0] += FI.CACHE_S
    FI.levels(mgr, CID)
    assert _reads(rig) == 2


def test_the_largest_figure_of_the_nodes_counts(rig):
    mgr = rig.manager()
    real = rig.get

    def get(url, timeout=None, **kw):
        r = real(url, timeout=timeout, **kw)
        if url.endswith('/cluster/resources?type=storage'):
            data = r.json()['data']
            next(x for x in data if x['storage'] == 'ocfsdata' and x['node'] == 'node2')['disk'] = 79 * GIB
            return _resp(200, data)
        return r
    mgr._api_get.side_effect = get
    st = FI.levels(mgr, CID)['ocfsdata']
    assert st['used'] == 79 * GIB and st['locked']


def test_a_locked_datastore_refuses_with_its_figure_and_the_gui_remark(rig):
    rig.used = 78 * GIB
    why = FI.refusal(rig.manager(), CID, ['ocfsdata'])
    assert why and 'ocfsdata is 90.0 % full' in why and 'limit 90 %' in why and 'GUI does not know' in why


def test_a_storage_below_the_mountpoint_is_the_datastore(rig):
    rig.used = 78 * GIB
    cache_domain(rig)
    assert FI.refusal(rig.manager(), CID, ['ocfschain'])


def test_a_storage_made_below_the_mount_since_the_last_look_counts_through_the_storage_list(rig):
    rig.used = 78 * GIB
    rig.storages = list(N.STORAGES) + [{'storage': 'ocfsnew', 'type': 'dir', 'path': MP + '/new'}]
    assert FI.refusal(rig.manager(), CID, ['ocfsnew'])


def test_a_copy_that_crosses_the_limit_is_refused_by_what_it_would_leave(rig):
    rig.used = 70 * GIB
    mgr = rig.manager()
    assert FI.refusal(mgr, CID, ['ocfsdata'], adds={'ocfsdata': 7 * GIB}) is None
    why = FI.refusal(mgr, CID, ['ocfsdata'], adds={'ocfsdata': 8 * GIB})
    assert why and 'would be 90.0 % full after copying 8.0 GiB' in why


def test_a_new_disk_counts_its_size_only_where_the_datastore_preallocates(rig):
    rig.used = 70 * GIB
    mgr = rig.manager()
    cfg = {'scsi1': 'ocfsdata:20,iothread=1'}
    assert FI.config_refusal(mgr, CID, cfg) is None
    ocfs2_state.update_datastore(CID, 'ocfsdata', preallocation='full')
    assert 'would be' in (FI.config_refusal(mgr, CID, cfg) or '')
    ocfs2_state.update_datastore(CID, 'ocfsdata', preallocation='off')
    rig.used = 78 * GIB
    rig.clock[0] += FI.CACHE_S
    assert 'is 90.0 % full' in (FI.config_refusal(mgr, CID, cfg) or '')


def test_a_fresh_status_stands_in_when_the_list_cannot_be_read(rig):
    rig.rows_fail = True
    e = cache_domain(rig)
    e['datastores'][0].update(size_bytes=100 * GIB, used_bytes=80 * GIB)
    st = FI.levels(rig.manager(), CID)['ocfsdata']
    assert st['source'] == 'cache' and st['locked']


def test_a_stale_status_and_no_list_refuse(rig):
    rig.rows_fail = True
    e = cache_domain(rig, checked_at=time.time() - H.STALE_AFTER - 5)
    e['datastores'][0].update(size_bytes=100 * GIB, used_bytes=10 * GIB)
    st = FI.levels(rig.manager(), CID)['ocfsdata']
    assert st['unknown'] and st['source'] is None
    why = FI.refusal(rig.manager(), CID, ['ocfsdata'])
    assert why == FI.unknown_text('ocfsdata')


def test_a_row_of_a_node_without_the_mount_tells_nothing(rig):
    rig.status = 'unknown'
    st = FI.levels(rig.manager(), CID)['ocfsdata']
    assert st['unknown']
    assert FI.refusal(rig.manager(), CID, ['ocfsdata'])


def test_a_storage_on_no_ocfs2_reads_no_level_and_no_guest(rig):
    assert FI.refusal(rig.manager(), CID, ['local-lvm']) is None
    # only the storage list, for a dir storage made below a mount since the last look
    assert rig.gets == ['/storage']


def test_a_cluster_without_ocfs2_reads_nothing(rig):
    assert FI.refusal(rig.manager('other'), 'other', ['local-lvm', 'ocfsdata']) is None
    assert FI.attention(rig.manager('other'), 'other') is False
    assert rig.gets == []


def test_attention_says_whether_any_datastore_is_locked_or_unknown(rig):
    mgr = rig.manager()
    assert FI.attention(mgr, CID) is False
    rig.used = 78 * GIB
    rig.clock[0] += FI.CACHE_S
    assert FI.attention(mgr, CID) is True
    rig.rows_fail = True
    rig.clock[0] += FI.CACHE_S
    assert FI.attention(mgr, CID) is True


def test_a_discovered_domain_locks_at_ninety_five(rig):
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_datastores')
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    e = cache_domain(rig, managed=False)
    e['nodes'] = {n: {'readable': True, 'error': None} for n in ('node1', 'node2', 'node3')}
    mgr = rig.manager()
    rig.used = 80 * GIB
    st = FI.levels(mgr, CID)['ocfsdata']
    # nobody chose a limit: 95, with the kernel's own window of 256 MB per node
    assert st['limit'] == 95 and st['reserve'] == 3 * 256 * 1024 ** 2 and not st['locked']
    rig.used = 95 * GIB
    rig.clock[0] += FI.CACHE_S
    assert FI.levels(mgr, CID)['ocfsdata']['locked']


def test_a_restore_without_a_storage_is_refused_while_a_datastore_needs_attention(rig):
    mgr = rig.manager()
    assert FI.restore_refusal(mgr, CID, '') is None
    rig.used = 78 * GIB
    rig.clock[0] += FI.CACHE_S
    assert 'Name the target storage' in FI.restore_refusal(mgr, CID, '')
    assert FI.restore_refusal(mgr, CID, 'local-lvm') is None
    assert FI.restore_refusal(mgr, CID, 'ocfsdata')


def test_a_look_without_a_manager_takes_a_fresh_list_and_never_stands_in_for_one(rig):
    # the status route and the storage groups read without a manager: no list of their own,
    # and their empty look must not keep the next lock check from reading one
    assert FI.levels(None, CID)['ocfsdata']['unknown'] and _reads(rig) == 0
    assert FI.levels(rig.manager(), CID)['ocfsdata']['source'] == 'live' and _reads(rig) == 1
    assert FI.levels(None, CID)['ocfsdata']['source'] == 'live' and _reads(rig) == 1


def test_the_status_shows_the_figure_the_lock_goes_by(rig):
    from pegaprox.core import ocfs2_grow
    rig.used = 78 * GIB
    FI.levels(rig.manager(), CID)
    views = [{'domain': N.CLUSTER, 'datastores': [{'storeid': 'ocfsdata'}],
              'views': {'ocfs2_grow': {'ocfsdata': {'lun_size_bytes': 150 * GIB, 'can_grow': True}}}}]
    ocfs2_grow.status_fields(CID, views)
    ds = views[0]['datastores'][0]
    assert (ds['fill_limit'], ds['effective_pct'], ds['locked'], ds['reserve_bytes']) == (90, 90.0, True, 12 * GIB)
    assert ds['lun_size_bytes'] == 150 * GIB and ds['can_grow'] is True
    # nothing read lately and no status: the level is not known, and the status does not read it
    rig.clock[0] += FI.CACHE_S
    views = [{'domain': N.CLUSTER, 'datastores': [{'storeid': 'ocfsdata'}]}]
    ocfs2_grow.status_fields(CID, views)
    ds = views[0]['datastores'][0]
    assert (ds['effective_pct'], ds['locked'], ds['reserve_bytes']) == (None, None, None)
    assert ds['fill_limit'] == 90 and ds['lun_size_bytes'] is None and ds['can_grow'] is False
    assert _reads(rig) == 1


def test_a_datastore_newer_than_the_figures_is_worked_out_again_not_called_unknown(rig, monkeypatch):
    from pegaprox.background import ocfs2_aio
    mgr = rig.manager()
    assert 'ocfschain' not in FI.levels(mgr, CID)
    # a discovery found another domain since: its storage is on OCFS2, the figures of the
    # list do not have it yet
    found = {'storeid': 'ocfschain', 'domain': 'other', 'managed': False, 'mountpoint': '/mnt/pve/ocfschain',
             'nodes': ['node1', 'node2', 'node3'], 'localalloc_mb': 256, 'limit': 95, 'preallocation': 'off',
             'uuid': None, 'storages': ['ocfschain']}
    monkeypatch.setattr(FI, '_found', lambda cid, names: [dict(found)])
    monkeypatch.setattr(ocfs2_aio, 'ocfs2_storages', lambda cid, storages=None: {'ocfsdata', 'ocfschain'})
    assert FI.refusal(mgr, CID, ['ocfschain']) is None
    assert _reads(rig) == 1
