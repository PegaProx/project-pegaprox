"""A cetrafs datastore of PegaProx is a shared directory storage, which PegaProx takes as shared
file storage already. A storage of the upstream plugin type cetrafs, made outside PegaProx, is
shared file storage too wherever PegaProx tells storage types apart, as NFS and CephFS are: the
HA classification of a guest's volumes, the snapshots an offline migration takes along, the
backup listings read once for the cluster, and the ESXi migration's naming of file volumes. The
storage heartbeat never takes it: an experimental filesystem is no source of recovery evidence.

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


def test_the_heartbeat_never_takes_a_storage_of_the_cetrafs_plugin_type():
    # an experimental filesystem made outside PegaProx is no source of recovery evidence for the
    # whole HA cluster, not even when nothing else is there (bot round of PR 1451)
    m = _mgr()
    found = _storages(m, [{'storage': 'san1', 'type': 'cetrafs', 'shared': 1},
                          {'storage': 'san2', 'type': 'cetrafs', 'shared': 1, 'path': '/srv/cetra2'}])
    assert found == [] and m._ha_get_best_shared_storage_path() == ''
    m = _mgr()
    _storages(m, [{'storage': 'san1', 'type': 'cetrafs', 'shared': 1},
                  {'storage': 'nas', 'type': 'nfs', 'shared': 1, 'path': '/mnt/pve/nas'}])
    assert m._ha_get_best_shared_storage_path() == '/mnt/pve/nas'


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


def _alloc_with_an_unresolved_path(monkeypatch, storage_type):
    # pvesm alloc answers clean, pvesm path does not resolve, and a file is there at the guessed path
    calls = []

    def fake(_mgr, _node, cmd, timeout=None):
        calls.append(cmd)
        if cmd.startswith('pvesm alloc'):
            return 0, "successfully created 'san1:100/vm-100-disk-0.raw'", ''
        if cmd.startswith('pvesm path'):
            return 0, 'storage plugin said nothing useful', ''
        if cmd.startswith('test '):
            return 0, 'present', ''
        return 0, '', ''
    monkeypatch.setattr(v2p, '_pve_node_exec', fake)
    got = v2p._pvesm_alloc_named(MagicMock(), 'n1', 'san1', storage_type, 100, 0, 1024 ** 3)
    return got, calls


def test_the_esxi_migration_guesses_no_path_for_a_cetrafs_plugin_volume(monkeypatch):
    # a plugin storage may mount elsewhere than /mnt/pve: a guess could name another file
    got, calls = _alloc_with_an_unresolved_path(monkeypatch, 'cetrafs')
    assert got == (None, None) and not [c for c in calls if c.startswith('test ')]
    assert [c for c in calls if c.startswith('pvesm free')]
    # a directory storage still gets the guess, when a file is there
    got, _calls = _alloc_with_an_unresolved_path(monkeypatch, 'dir')
    assert got == ('san1:100/vm-100-disk-0.raw', '/mnt/pve/san1/images/100/vm-100-disk-0.raw')


def test_a_datastore_pegaprox_added_is_never_the_heartbeat(monkeypatch):
    from pegaprox.core import cetrafs_state
    m = _mgr()
    cetrafs_state.record('c1', 'cetra9')
    try:
        found = _storages(m, [{'storage': 'cetra9', 'type': 'dir', 'shared': 1, 'path': '/mnt/pve/cetra9'},
                              {'storage': 'share', 'type': 'dir', 'shared': 1, 'path': '/srv/share'}])
        assert [s['name'] for s in found] == ['share']
        # rows that cannot be read: every directory storage of the datastore shape stays out
        monkeypatch.setattr(cetrafs_state, 'managed', lambda cid: (_ for _ in ()).throw(RuntimeError('locked')))
        found = _storages(_mgr(), [{'storage': 'any1', 'type': 'dir', 'shared': 1, 'path': '/mnt/pve/any1'},
                                   {'storage': 'share', 'type': 'dir', 'shared': 1, 'path': '/srv/share'}])
        assert [s['name'] for s in found] == ['share']
    finally:
        monkeypatch.undo()
        cetrafs_state.forget('c1', 'cetra9')
