"""An ESXi storage is changed or removed by cluster.admin only, as it is registered.

connect_esxi_host and create_storage with type=esxi ask for cluster.admin. The generic
PUT and DELETE of /datacenter/storage/<id> write the same PVE storage definition and asked
for storage.config / storage.delete only. PVE keeps the stored ESXi password when server,
username or skip-cert-verification change, so a storage.config holder could point the
storage at a host of their own, and the next content listing had the node log in there
with the root password an admin had entered.

The type is read from PVE for a caller without cluster.admin; a read that fails refuses.
MK Jan 2027
"""
from unittest.mock import MagicMock

from test_storage_routes_confine_and_ask_the_right_permission import OWNER, cluster  # noqa: F401


def _pve(status=200, data=None, text=''):
    resp = MagicMock(name='PveResponse')
    resp.status_code = status
    resp.json.return_value = {'data': data}
    resp.text = text
    return resp


def _session(api, cluster, stored):
    """The PVE session of the storage routes; a read of the storage answers `stored`."""
    mgr = api.make_fake_manager(cluster)
    mgr.host, mgr.api_port, mgr.config.name = 'pve.example', 8006, cluster
    session = mgr._create_session.return_value
    if isinstance(stored, Exception):
        session.get.side_effect = stored
    else:
        session.get.return_value = stored
    session.put.return_value = _pve()
    session.delete.return_value = _pve()
    api.set_manager(cluster, mgr)
    return session


def _storage_admin(api, seed, *extra):
    return api.as_user(seed.user('storageadmin', role='user', tenant_id=OWNER,
                                 permissions=['storage.view', 'storage.config', 'storage.delete',
                                              'cluster.view', *extra]))


ESXI = {'type': 'esxi', 'storage': 'esx-store', 'server': '10.0.0.5', 'username': 'root'}
URL = '/api/clusters/{}/datacenter/storage/{}'


def test_repointing_an_esxi_storage_needs_cluster_admin(api, seed, cluster):
    pve = _session(api, cluster, _pve(data=ESXI))
    r = _storage_admin(api, seed).put(URL.format(cluster, 'esx-store'),
                                      json={'server': '203.0.113.7', 'skip-cert-verification': True})
    assert r.status_code == 403, r.data
    assert r.get_json()['required'] == 'cluster.admin'
    pve.put.assert_not_called()
    # the body's type says nothing about the stored one
    r = _storage_admin(api, seed).put(URL.format(cluster, 'esx-store'),
                                      json={'server': '203.0.113.7', 'type': 'nfs'})
    assert r.status_code == 403, r.data
    pve.put.assert_not_called()


def test_removing_an_esxi_storage_needs_cluster_admin(api, seed, cluster):
    pve = _session(api, cluster, _pve(data=ESXI))
    r = _storage_admin(api, seed).delete(URL.format(cluster, 'esx-store'))
    assert r.status_code == 403, r.data
    pve.delete.assert_not_called()


def test_a_storage_whose_type_cannot_be_read_is_neither_changed_nor_removed(api, seed, cluster):
    who = _storage_admin(api, seed)
    for stored in (_pve(status=500, text='{"message": "cfs-lock timeout"}'), OSError('no route')):
        pve = _session(api, cluster, stored)
        assert who.put(URL.format(cluster, 'esx-store'), json={'server': '203.0.113.7'}).status_code == 500
        assert who.delete(URL.format(cluster, 'esx-store')).status_code == 500
        pve.put.assert_not_called()
        pve.delete.assert_not_called()


def test_a_cluster_admin_still_changes_and_removes_an_esxi_storage(api, seed, cluster):
    pve = _session(api, cluster, _pve(data=ESXI))
    who = _storage_admin(api, seed, 'cluster.admin')
    assert who.put(URL.format(cluster, 'esx-store'), json={'server': '10.0.0.6'}).status_code == 200
    assert who.delete(URL.format(cluster, 'esx-store')).status_code == 200
    pve.put.assert_called_once()
    pve.delete.assert_called_once()


def test_other_storages_are_still_changed_and_removed_without_cluster_admin(api, seed, cluster):
    pve = _session(api, cluster, _pve(data={'type': 'nfs', 'storage': 'nfs1'}))
    who = _storage_admin(api, seed)
    assert who.put(URL.format(cluster, 'nfs1'), json={'content': 'images,iso'}).status_code == 200
    assert who.delete(URL.format(cluster, 'nfs1')).status_code == 200
    pve.put.assert_called_once()
    pve.delete.assert_called_once()
    rows = seed.db.conn.execute("SELECT details FROM audit_log WHERE action = 'storage.updated'").fetchall()
    assert [dict(r)['details'] for r in rows] == [f"Updated storage 'nfs1' (content) [{cluster}]"]
