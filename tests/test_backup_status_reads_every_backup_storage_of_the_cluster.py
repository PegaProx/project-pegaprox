"""The backup row of a guest's health and the pill on the guest list read every backup storage
of the cluster, as the guest's Backups tab does (#1402).

The scan read PBS only through the servers added under PBS here, and of those only the root
namespace of each datastore. It skipped every pbs storage on the PVE side, so a PBS that only
PVE knows, or a storage that writes to a namespace, never showed up: "No backup found" on every
guest while the Backups tab listed last night's backups.

Now PVE lists whatever the direct read does not cover. One backup run counts once, however
many places list it, and a shared storage is read on one node, not on all of them. MK
"""
import time

import pytest

import pegaprox.api.pbs as pbs_mod


NOW = int(time.time())
H = 3600


class _Resp:
    def __init__(self, code, data):
        self.status_code = code
        self._data = data

    def json(self):
        return {'data': self._data}


class _Pve:
    host, api_port, cluster_type = 'pve.example', 8006, 'proxmox'

    def __init__(self, paths):
        self.is_connected = True
        self.paths = dict(paths)
        self.calls = []

    def _api_get(self, url, timeout=10, **_kw):
        path = url.split('/api2/json', 1)[1]
        self.calls.append(path)
        code, data = self.paths.get(path, (404, None))
        return _Resp(code, data)

    def reads_of(self, storage):
        return [c for c in self.calls if f'/storage/{storage}/content' in c]


class _Pbs:
    host, port, fingerprint = 'backup01.example', 8007, ''
    connected = True

    def __init__(self, linked, stores):
        self.linked_clusters = linked
        self.stores = stores                     # datastore -> snapshots in its root
        self.reads = []

    def get_datastores(self):
        return {'data': [{'store': n} for n in self.stores]}

    def get_snapshots(self, store, ns=None, **_kw):
        self.reads.append((store, ns))
        return {'data': [dict(x) for x in self.stores.get(store, [])]}


NODES = ['node1', 'node2']


def _verify_upid(at):
    """The task id of a verification on PBS that started at `at`"""
    return f'UPID:backup01:00000F2A:0000C2E3:00000004:{int(at):08X}:verificationjob:store1\\x3av-1:root@pam:'


def _content(node, storage):
    return f'/nodes/{node}/storage/{storage}/content?content=backup'


def _pbs_item(vmid, ts, **more):
    return dict({'volid': f'x:backup/vm/{vmid}/{ts}', 'vmid': vmid, 'ctime': ts,
                 'format': 'pbs-vm', 'subtype': 'qemu'}, **more)


def _cluster(node_storages, contents, storage_cfg=None):
    paths = {'/nodes': (200, [{'node': n, 'status': 'online'} for n in NODES])}
    for n in NODES:
        paths[f'/nodes/{n}/storage'] = (200, [dict(s) for s in node_storages])
    if storage_cfg is not None:
        paths['/storage'] = (200, storage_cfg)
    paths.update(contents)
    return _Pve(paths)


@pytest.fixture(autouse=True)
def _alone(monkeypatch):
    # the scan reads the wall clock: start it at NOW, so the ages below hold however long
    # after the import this file runs
    start = time.monotonic()
    monkeypatch.setattr(time, 'time', lambda: NOW + (time.monotonic() - start))
    monkeypatch.setattr(pbs_mod, '_backup_status_cache', {})
    monkeypatch.setattr(pbs_mod, '_pbs_storages_seen', {})
    monkeypatch.setattr(pbs_mod, 'pbs_managers', {})
    monkeypatch.setattr(pbs_mod, 'cluster_managers', {})


def _scan(cm, pbs=None):
    pbs_mod.cluster_managers['c1'] = cm
    if pbs is not None:
        pbs_mod.pbs_managers['pbs1'] = pbs
    return {r['vmid']: r for r in pbs_mod.scan_backup_status('c1', cm)}


# -- a PBS only PVE knows ---------------------------------------------------------------

ONLY_PVE = [
    {'storage': 'local', 'type': 'dir', 'content': 'iso,backup', 'shared': 0},
    {'storage': 'pbs-offsite', 'type': 'pbs', 'content': 'backup', 'shared': 1},
    {'storage': 'pbs-store4', 'type': 'pbs', 'content': 'backup', 'shared': 1},
    {'storage': 'nfs-dumps', 'type': 'nfs', 'content': 'backup', 'shared': 1},
    {'storage': 'local-lvm', 'type': 'lvmthin', 'content': 'images', 'shared': 0},
]


def _only_pve(**over):
    contents = {
        # the same run in both datastores (a sync job), and an older one in one of them
        _content('node1', 'pbs-offsite'): (200, [
            _pbs_item(101, NOW - 7 * H, encrypted='aa:bb', verification={'state': 'ok', 'upid': _verify_upid(NOW - 7 * H)}),
            _pbs_item(102, NOW - 30 * H, subtype='lxc')]),
        _content('node1', 'pbs-store4'): (200, [
            _pbs_item(101, NOW - 7 * H), _pbs_item(101, NOW - 31 * H)]),
        _content('node1', 'nfs-dumps'): (200, [{'volid': 'n:backup/a.vma.zst', 'vmid': 103, 'ctime': NOW - 48 * H}]),
        _content('node1', 'local'): (200, [{'volid': 'l:backup/b.vma.zst', 'vmid': 104, 'ctime': NOW - 3 * H}]),
        _content('node2', 'local'): (200, [{'volid': 'l:backup/c.vma.zst', 'vmid': 105, 'ctime': NOW - H}]),
    }
    contents.update(over)
    return _cluster(ONLY_PVE, contents)


def test_backups_on_a_pbs_only_pve_knows_count():
    cm = _only_pve()
    rows = _scan(cm)

    assert sorted(rows) == [101, 102, 103, 104, 105], rows
    web = rows[101]
    assert web['status'] == 'ok'
    assert web['last_backup_ts'] == NOW - 7 * H
    assert web['encrypted'] is True
    assert web['last_verify_age_hours'] is not None and 6.9 <= web['last_verify_age_hours'] <= 7.1
    # two runs: the copy the sync job made is not a third
    assert web['count_30d'] == 2
    assert rows[102]['encrypted'] is False and rows[102]['last_verify_age_hours'] is None


def test_a_shared_storage_is_read_on_one_node_and_counted_once():
    cm = _only_pve()
    rows = _scan(cm)

    for shared in ('pbs-offsite', 'pbs-store4', 'nfs-dumps'):
        assert len(cm.reads_of(shared)) == 1, (shared, cm.calls)
    # each node's own storage is its own
    assert cm.reads_of('local') == [_content('node1', 'local'), _content('node2', 'local')]
    assert rows[103]['count_30d'] == 1
    assert cm.reads_of('local-lvm') == []
    assert pbs_mod._backup_status_cache['c1'][2] == pbs_mod._BACKUP_STATUS_TTL


def test_a_shared_storage_one_node_cannot_read_is_read_on_the_next():
    cm = _only_pve(**{_content('node1', 'nfs-dumps'): (500, None),
                      _content('node2', 'nfs-dumps'): (200, [
                          {'volid': 'n:backup/a.vma.zst', 'vmid': 103, 'ctime': NOW - 48 * H}])})
    rows = _scan(cm)

    assert cm.reads_of('nfs-dumps') == [_content('node1', 'nfs-dumps'), _content('node2', 'nfs-dumps')]
    assert rows[103]['last_backup_ts'] == NOW - 48 * H
    assert pbs_mod._backup_status_cache['c1'][2] == pbs_mod._BACKUP_STATUS_TTL


def test_a_shared_storage_no_node_can_read_makes_the_scan_partial():
    cm = _only_pve(**{_content('node1', 'nfs-dumps'): (500, None)})
    rows = _scan(cm)

    assert 103 not in rows
    assert len(cm.reads_of('nfs-dumps')) == 2
    # kept for the short time only, so the next poll asks again
    assert pbs_mod._backup_status_cache['c1'][2] == pbs_mod._BACKUP_STATUS_TTL_PARTIAL


# -- a PBS added here --------------------------------------------------------------------

ADDED = [
    {'storage': 'pbs-root', 'type': 'pbs', 'content': 'backup', 'shared': 1},
    {'storage': 'pbs-tenant', 'type': 'pbs', 'content': 'backup', 'shared': 1},
    {'storage': 'pbs-second', 'type': 'pbs', 'content': 'backup', 'shared': 1},
]
ADDED_CFG = [
    {'storage': 'pbs-root', 'type': 'pbs', 'server': 'backup01.example', 'datastore': 'ds1'},
    {'storage': 'pbs-tenant', 'type': 'pbs', 'server': 'backup01.example', 'datastore': 'ds1',
     'namespace': 'tenant-x'},
    {'storage': 'pbs-second', 'type': 'pbs', 'server': 'backup02.example', 'datastore': 'ds1'},
]


def _added(storage_cfg):
    cm = _cluster(ADDED, {
        _content('node1', 'pbs-root'): (200, [_pbs_item(101, NOW - 7 * H)]),
        _content('node1', 'pbs-tenant'): (200, [_pbs_item(201, NOW - 5 * H)]),
        # a copy of 101's run on a second PBS
        _content('node1', 'pbs-second'): (200, [_pbs_item(101, NOW - 7 * H)]),
    }, storage_cfg=storage_cfg)
    pbs = _Pbs(['c1'], {'ds1': [{'backup-type': 'vm', 'backup-id': '101', 'backup-time': NOW - 7 * H}]})
    return cm, pbs


def test_the_root_of_a_pbs_added_here_is_read_once_and_the_rest_through_pve():
    cm, pbs = _added(ADDED_CFG)
    rows = _scan(cm, pbs)

    assert pbs.reads == [('ds1', None)]
    assert cm.reads_of('pbs-root') == []
    # a namespace the direct read leaves out, and a PBS not added here
    assert len(cm.reads_of('pbs-tenant')) == 1
    assert len(cm.reads_of('pbs-second')) == 1
    assert rows[201]['last_backup_ts'] == NOW - 5 * H
    assert rows[101]['count_30d'] == 1


def test_without_storage_cfg_pve_lists_the_pbs_storages_too():
    cm, pbs = _added(None)
    rows = _scan(cm, pbs)

    assert pbs.reads == [('ds1', None)]
    assert len(cm.reads_of('pbs-root')) == 1
    assert rows[101]['count_30d'] == 1
    assert sorted(rows) == [101, 201]


# -- when a backup was verified, and a shared storage a node passed (MK Dec 2026) -------------

def test_the_verify_age_is_that_of_the_verification_not_of_the_backup():
    """A backup made ten days ago and verified two hours ago was said verified ten days ago."""
    cm = _only_pve(**{_content('node1', 'nfs-dumps'): (200, [
        {'volid': 'n:backup/a.vma.zst', 'vmid': 103, 'ctime': NOW - 240 * H,
         'verification': {'state': 'ok', 'upid': _verify_upid(NOW - 2 * H)}}])})
    rows = _scan(cm)
    assert 1.9 <= rows[103]['last_verify_age_hours'] <= 2.1
    assert rows[103]['last_backup_age_hours'] >= 239


@pytest.mark.parametrize('verification', [{'state': 'ok'}, {'state': 'ok', 'upid': 'x'},
                                          {'state': 'ok', 'upid': 'UPID:a:b:c:d'}])
def test_a_verification_without_a_time_leaves_the_verify_age_unknown(verification):
    cm = _only_pve(**{_content('node1', 'nfs-dumps'): (200, [
        {'volid': 'n:backup/a.vma.zst', 'vmid': 103, 'ctime': NOW - 240 * H,
         'verification': verification}])})
    assert _scan(cm)[103]['last_verify_age_hours'] is None


def test_a_pve_task_id_says_its_start_as_well():
    upid = f'UPID:pve1:0000A1B2:00003C4D:{NOW - H:08X}:verify:x:root@pam:'
    assert pbs_mod._verified_at({'state': 'ok', 'upid': upid}) == NOW - H


def test_a_shared_storage_a_node_passed_is_read_there_when_the_read_it_waited_for_fails():
    """node1 takes nfs-dumps and waits for its answer, node2 passes it meanwhile, then node1
    gets a 500: node2 reads it after the fan-out, and the scan is whole."""
    import gevent
    cm = _only_pve(**{_content('node2', 'nfs-dumps'): (200, [
        {'volid': 'n:backup/a.vma.zst', 'vmid': 103, 'ctime': NOW - 48 * H}])})
    real = cm._api_get

    def slow(url, timeout=10, **kw):
        if url.endswith(_content('node1', 'nfs-dumps')):
            gevent.sleep(0.3)
            cm.calls.append(url.split('/api2/json', 1)[1])
            return _Resp(500, None)
        return real(url, timeout=timeout, **kw)
    cm._api_get = slow

    rows = _scan(cm)

    assert cm.reads_of('nfs-dumps') == [_content('node1', 'nfs-dumps'), _content('node2', 'nfs-dumps')], cm.calls
    assert rows[103]['last_backup_ts'] == NOW - 48 * H
    assert pbs_mod._backup_status_cache['c1'][2] == pbs_mod._BACKUP_STATUS_TTL
