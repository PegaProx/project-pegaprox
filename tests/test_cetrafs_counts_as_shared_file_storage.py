"""A cetrafs datastore of PegaProx is a shared directory storage, which PegaProx takes as shared
file storage already. A storage of the upstream plugin type cetrafs, made outside PegaProx, is
shared file storage too wherever PegaProx tells storage types apart, as NFS and CephFS are: the
HA classification of a guest's volumes, the shared filesystems the storage heartbeat may use
(cetrafs last, it is experimental), the snapshots an offline migration takes along, the backup
listings read once for the cluster, and the ESXi migration's naming of file volumes.

MK Dec 2026
"""
import threading
import types
from unittest.mock import MagicMock

from pegaprox.core import preflight, recovery, v2p
from pegaprox.core.manager import PegaProxManager


def test_ha_takes_a_cetrafs_storage_as_shared_without_a_flag():
    assert PegaProxManager._ha_storage_shared({'type': 'cetrafs'})
    storages = {'san1': {'storage': 'san1', 'type': 'cetrafs', 'content': 'images'},
                'local-lvm': {'storage': 'local-lvm', 'type': 'lvmthin', 'content': 'images'}}
    assert PegaProxManager._ha_volume_class({'scsi0': 'san1:100/vm-100-disk-0.qcow2,size=32G'}, 'qemu',
                                            storages) == 'shared'
    assert PegaProxManager._ha_volume_class({'scsi0': 'san1:100/vm-100-disk-0.qcow2',
                                             'scsi1': 'local-lvm:vm-100-disk-1'}, 'qemu', storages) == 'local'


def _mgr():
    m = PegaProxManager.__new__(PegaProxManager)
    m.id = 'c1'
    m.config = types.SimpleNamespace(name='lab', user='root@pam', pass_='pw', ssh_key='', host='10.9.0.1',
                                     ha_settings={}, fallback_hosts=[])
    m.current_host = '10.9.0.1'
    m.ha_config = {}
    m.ha_lock = threading.Lock()
    m.logger = MagicMock()
    return m


def _storages(m, listed):
    session = MagicMock()
    session.get.return_value = MagicMock(status_code=200, json=lambda: {'data': listed})
    m._create_session = lambda: session
    return m._ha_discover_shared_storages(force_refresh=True)


def test_the_heartbeat_finds_a_cetrafs_filesystem_at_its_path():
    m = _mgr()
    found = _storages(m, [{'storage': 'san1', 'type': 'cetrafs', 'shared': 1},
                          {'storage': 'san2', 'type': 'cetrafs', 'shared': 1, 'path': '/srv/cetra2'}])
    assert [(s['name'], s['path'], s['is_filesystem']) for s in found] == [
        ('san1', '/mnt/pve/san1', True), ('san2', '/srv/cetra2', True)]


def test_the_heartbeat_takes_cetrafs_only_when_nothing_else_is_there():
    m = _mgr()
    _storages(m, [{'storage': 'san1', 'type': 'cetrafs', 'shared': 1},
                  {'storage': 'nas', 'type': 'nfs', 'shared': 1, 'path': '/mnt/pve/nas'},
                  {'storage': 'share', 'type': 'dir', 'shared': 1, 'path': '/srv/share'}])
    assert m._ha_get_best_shared_storage_path() == '/mnt/pve/nas'
    m = _mgr()
    _storages(m, [{'storage': 'share', 'type': 'dir', 'shared': 1, 'path': '/srv/share'},
                  {'storage': 'san1', 'type': 'cetrafs', 'shared': 1}])
    assert m._ha_get_best_shared_storage_path() == '/srv/share'
    m = _mgr()
    _storages(m, [{'storage': 'san1', 'type': 'cetrafs', 'shared': 1}])
    assert m._ha_get_best_shared_storage_path() == '/mnt/pve/san1'


def test_a_cetrafs_path_of_another_shape_is_not_a_heartbeat_path():
    m = _mgr()
    found = _storages(m, [{'storage': 'san1', 'type': 'cetrafs', 'shared': 1, 'path': '/mnt/pve/x"; id; "'}])
    assert found == []


def test_an_offline_migration_takes_the_snapshots_of_a_qcow2_on_cetrafs_along():
    assert preflight.snapshot_family('cetrafs', 'qcow2', 'qemu') == 'qcow2'
    assert preflight.snapshot_family('cetrafs', 'raw', 'qemu') is None


def test_the_backups_on_a_cetrafs_storage_are_listed_once_for_the_cluster(monkeypatch):
    asked = []

    def get(url, **kw):
        path = url.split('/api2/json', 1)[1]
        asked.append(path)
        data = {'/nodes': [{'node': 'n1', 'status': 'online'}, {'node': 'n2', 'status': 'online'}],
                '/storage': [{'storage': 'san1', 'type': 'cetrafs', 'content': 'images,backup'}]}.get(path, [])
        r = MagicMock(status_code=200)
        r.json.return_value = {'data': data}
        return r
    m = MagicMock(host='192.0.2.10', api_port=8006)
    m._api_get.side_effect = get
    monkeypatch.setattr(recovery, 'run_concurrent', lambda fns, timeout=None: [f() for f in fns])
    recovery._read_backups(m)
    reads = [p for p in asked if p.endswith('/content')]
    assert reads == ['/nodes/n1/storage/san1/content']


def test_the_esxi_migration_names_cetrafs_volumes_as_files():
    assert 'cetrafs' in v2p._FILE_STORAGE_TYPES


def test_a_datastore_of_pegaprox_is_a_shared_directory_storage_ha_and_migrations_take_as_shared():
    from _cetrafs_fakes import STORAGE
    from pegaprox.core import cetrafs
    body = cetrafs.storage_body('san1', ['n1', 'n2'], 'qcow2', 'metadata')
    assert body['type'] == 'dir' and body['shared'] == 1
    assert PegaProxManager._ha_storage_shared(dict(STORAGE))
    storages = {'san1': dict(STORAGE)}
    assert PegaProxManager._ha_volume_class({'scsi0': 'san1:100/vm-100-disk-0.qcow2,size=32G'}, 'qemu',
                                            storages) == 'shared'
    assert preflight.snapshot_family('dir', 'qcow2', 'qemu') == 'qcow2'
