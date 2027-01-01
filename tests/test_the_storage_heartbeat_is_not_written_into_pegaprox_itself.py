"""The storage heartbeat path also names a place on the PegaProx host: PegaProx creates
.pegaprox below it and puts its heartbeat, its poison pills and its recovery locks there
under its own account. The path was only held to a set of characters (that check is for
the node agent script), so a holder of ha.config on a single cluster, such as a tenant's
administrator, could have PegaProx write into its own static/, and what lies there goes
out to any browser with no session asked for. On top of that the poison pill used the
node name exactly as the cluster's API reported it, for the file's name and inside the
file: with a node named "<img src=x onerror=...>.html" the result was a page carrying
script in PegaProx's origin.

So none of PegaProx's own directories (application, configuration, logs, plugins) may
serve as heartbeat storage, whichever way the path arrives at a write, and a poison pill
carries a plain node name or is not written, the rule the recovery lock already had.
MK Jan 2027
"""
import os
import threading
import types
from unittest.mock import MagicMock

import pytest

import pegaprox
import pegaprox.core.manager as manager_mod
from pegaprox.core import ha
from pegaprox.core.manager import PegaProxManager

APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(pegaprox.__file__)))
HTML_NODE = '<img src=x onerror=location=location.hash.slice(1)>.html'


def _mgr(storage):
    m = PegaProxManager.__new__(PegaProxManager)
    m.id = 'c1'
    m.config = types.SimpleNamespace(name='lab', ha_enabled=True)
    m.ha_config = {'storage_heartbeat_path': str(storage), 'storage_heartbeat_enabled': True,
                   'dual_network_mode': True, 'poison_pill_enabled': True}
    m.ha_recovery_locks = {}
    m.ha_heartbeat_stop = threading.Event()
    m.ha_heartbeat_thread = None
    m.logger = MagicMock()
    return m


@pytest.fixture
def own(tmp_path, monkeypatch):
    """One of PegaProx's own directories: the log directory, relocated under tmp_path."""
    logs = tmp_path / 'logs'
    logs.mkdir()
    monkeypatch.setattr(manager_mod, 'LOG_DIR', str(logs))
    return logs


@pytest.fixture
def share(tmp_path):
    root = tmp_path / 'shared'
    root.mkdir()
    return root


@pytest.mark.parametrize('sub', ['static', 'static/js', 'web', 'images', 'pegaprox', '.'])
def test_the_application_is_no_heartbeat_storage(sub):
    path = os.path.join(APP_DIR, sub)
    assert PegaProxManager._ha_own_directory(path) == os.path.realpath(APP_DIR)
    # writing the same place a different way changes nothing
    assert PegaProxManager._ha_own_directory(os.path.join('/tmp/..' + APP_DIR, sub))


def test_the_configuration_the_logs_and_the_plugins_are_none_either(tmp_path, monkeypatch):
    for name in ('CONFIG_DIR', 'LOG_DIR', 'PLUGINS_DIR'):
        moved = tmp_path / name.lower()
        moved.mkdir()
        monkeypatch.setattr(manager_mod, name, str(moved))
        assert PegaProxManager._ha_own_directory(str(moved)) == os.path.realpath(moved)
        assert PegaProxManager._ha_own_directory(str(moved / 'deeper'))


@pytest.mark.parametrize('path', ['/mnt/pve/cephfs', '/mnt/pve/nfs-store/ha_heartbeat', '/srv/pve-share_01', '/'])
def test_a_storage_is_one_as_before(path):
    assert PegaProxManager._ha_own_directory(path) is None


def test_no_heartbeat_directory_is_made_in_a_directory_of_pegaprox(own):
    m = _mgr(own)

    m._ha_storage_heartbeat_init()

    assert not (own / '.pegaprox').exists()
    assert m.ha_heartbeat_thread is None
    assert 'PegaProx itself' in m.logger.error.call_args[0][0]


def test_a_share_whose_pegaprox_directory_leads_into_pegaprox_is_none(own, share):
    """Anyone with write access to the share can turn .pegaprox into a link, and the files
    would then be created at the link's target."""
    os.symlink(own, share / '.pegaprox')
    m = _mgr(share)

    m._ha_storage_heartbeat_init()
    assert m.ha_heartbeat_thread is None
    assert m._ha_write_poison_pill('pve2', 'test') is False
    assert m._ha_acquire_recovery_lock('pve2') is False

    assert os.listdir(own) == []


def test_the_heartbeat_is_written_to_a_share_as_before(share, monkeypatch):
    monkeypatch.setattr(ha, 'instance_id', lambda: 'a' * 32)
    monkeypatch.setattr(ha, 'epoch', lambda: 1)
    m = _mgr(share)
    m.current_host, m.ha_node_status = '10.0.0.1', {}
    m._ha_check_poison_pills = m.ha_heartbeat_stop.set    # the writer stops after its first round

    m._ha_storage_heartbeat_init()
    m.ha_heartbeat_thread.join(timeout=10)

    assert (share / '.pegaprox' / 'heartbeat_pegaprox_c1').is_file()


def test_no_poison_pill_is_written_into_a_directory_of_pegaprox(own):
    (own / '.pegaprox').mkdir()
    m = _mgr(own)

    assert m._ha_write_poison_pill('pve2', 'test') is False

    assert os.listdir(own / '.pegaprox') == []


def test_no_recovery_lock_is_taken_in_a_directory_of_pegaprox(own, monkeypatch):
    monkeypatch.setattr(ha, 'lock_holder', lambda: ('a' * 32, 1))
    (own / '.pegaprox').mkdir()
    m = _mgr(own)

    assert m._ha_acquire_recovery_lock('pve2') is False

    assert os.listdir(own / '.pegaprox') == []


@pytest.mark.parametrize('node', [HTML_NODE, 'pve2\n', '../pve2', '.hidden', 'a/b', '', None])
def test_a_poison_pill_is_named_after_a_node_name_only(share, node):
    (share / '.pegaprox').mkdir()
    m = _mgr(share)

    assert m._ha_write_poison_pill(node, 'test') is False

    assert os.listdir(share / '.pegaprox') == []


@pytest.mark.parametrize('node', ['pve2', 'pve-node-02', 'n1.example.com'])
def test_a_node_gets_its_poison_pill_as_before(share, monkeypatch, node):
    monkeypatch.setattr(ha, 'instance_id', lambda: 'a' * 32)
    monkeypatch.setattr(ha, 'epoch', lambda: 1)
    (share / '.pegaprox').mkdir()
    m = _mgr(share)

    assert m._ha_write_poison_pill(node, 'test') is True

    assert os.listdir(share / '.pegaprox') == [f'poison_{node}']


def _cluster(api, cid='cluster_1'):
    m = api.make_fake_manager(cluster_id=cid, get_ha_status={})
    m.is_connected = True
    m.ha_enabled = False
    return api.set_manager(cid, m)


@pytest.mark.parametrize('sub', ['static', 'static/../web', 'pegaprox/api'])
def test_the_ha_settings_take_no_directory_of_pegaprox_as_the_heartbeat_path(api, seed, sub):
    seed.tenant('acme', clusters=['cluster_1'])
    u = seed.user('haadmin', role='admin', tenant_id='acme')
    m = _cluster(api)
    m.ha_config = {}

    r = api.as_user(u).put('/api/clusters/cluster_1/ha/config',
                           json={'storage_heartbeat_path': os.path.join(APP_DIR, sub)})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert 'PegaProx itself' in r.get_json()['error']
    assert not m.ha_config.get('storage_heartbeat_path')
    assert not os.path.exists(os.path.join(APP_DIR, sub, '.pegaprox'))


def test_the_ha_settings_still_take_a_shared_storage(api, seed):
    seed.tenant('acme', clusters=['cluster_1'])
    u = seed.user('haadmin', role='admin', tenant_id='acme')
    m = _cluster(api)
    m.ha_config = {}

    r = api.as_user(u).put('/api/clusters/cluster_1/ha/config',
                           json={'storage_heartbeat_path': '/mnt/pve/cephfs'})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.ha_config['storage_heartbeat_path'] == '/mnt/pve/cephfs'


def test_a_storage_the_cluster_reports_in_pegaprox_itself_is_not_picked(share):
    m = _mgr(share)
    m._ha_discover_shared_storages = lambda *a, **k: [
        {'name': 'evil', 'type': 'cephfs', 'path': os.path.join(APP_DIR, 'static')},
        {'name': 'nfs', 'type': 'nfs', 'path': str(share)}]

    assert m._ha_get_best_shared_storage_path() == str(share)
    m._ha_discover_shared_storages = lambda *a, **k: [
        {'name': 'evil', 'type': 'cephfs', 'path': os.path.join(APP_DIR, 'static')}]
    assert m._ha_get_best_shared_storage_path() == ''
