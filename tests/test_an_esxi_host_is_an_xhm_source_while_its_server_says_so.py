"""A standalone ESXi host is a cross-hypervisor migration source for as long as its server says so.

A start registers each enabled ESXi host twice: its VMwareManager in vmware_managers, and
that manager wrapped in an ESXiClusterManager in cluster_managers, where /api/xhm/* looks
for its source. PUT and DELETE /api/vmware/<id> wrote the first alone, so until the next
restart a deleted host was still migrated from, over the session and with the root password
of the dropped manager, and its access check read "no server, no links" as a host linked to
no cluster, which every tenant passes. An edited host was read through its former manager
(address, password, links), and switching it off did not stop it.

Through the real app; connect() is patched out, no socket is opened.
"""
import pytest

import pegaprox.api.xhm as xhm
import pegaprox.globals as ppglobals
from pegaprox.core.esxi_cluster import ESXiClusterManager
from pegaprox.core.vmware import VMwareManager, save_vmware_server

SID = 'esx-lab'
PVE = 'cluster_1'
STORED = {'name': 'lab esxi', 'host': '10.0.0.5', 'port': 443, 'username': 'root',
          'password': 'stored-pw', 'server_type': 'esxi', 'ssl_verify': True,
          'notes': '', 'linked_clusters': []}


@pytest.fixture
def admin(api, seed, monkeypatch):
    def connect(self):
        self.connected = True
        return True
    monkeypatch.setattr(VMwareManager, 'connect', connect)
    yield api.as_user(seed.user('root_adm', role='admin'))
    ppglobals.vmware_managers.pop(SID, None)
    ppglobals.cluster_managers.pop(SID, None)


def _stored(**kw):
    """What a start makes of a server: its row, its manager, and the adapter XHM reads"""
    config = dict(STORED, **kw)
    save_vmware_server(SID, config)
    mgr = ppglobals.vmware_managers[SID] = VMwareManager(SID, config)
    mgr.connected = True
    ppglobals.cluster_managers[SID] = ESXiClusterManager(SID, mgr)
    return mgr


def _source():
    return ppglobals.cluster_managers.get(SID)


def test_a_deleted_host_is_no_migration_source(api, seed, admin):
    _stored()
    api.set_manager(PVE, api.make_fake_manager(PVE))
    judy = api.as_user(seed.user('judy', role='user'))
    plan = f'/api/xhm/plan?source_cluster={SID}&source_vmid=12&target_cluster={PVE}'

    assert admin.delete(f'/api/vmware/{SID}').status_code == 200

    assert _source() is None, 'the adapter is still registered, session and password included'
    for client in (judy, admin):
        r = client.get(plan)
        assert r.status_code in (403, 404), r.get_data(as_text=True)
    r = judy.post('/api/xhm/migrate', json={
        'source_cluster': SID, 'source_vmid': 12, 'target_cluster': PVE, 'target_node': 'pve1',
        'target_storage': 'local'})
    assert r.status_code in (403, 404), r.get_json()
    assert PVE in ppglobals.cluster_managers


def test_an_update_puts_the_new_manager_behind_the_source(admin):
    old = _stored()
    r = admin.put(f'/api/vmware/{SID}', json={'host': '10.0.0.6', 'password': 'fresh-pw',
                                              'linked_clusters': [PVE]})
    assert r.status_code == 200, r.get_json()
    mgr = ppglobals.vmware_managers[SID]
    assert mgr is not old
    src = _source()
    assert src._vmware is mgr
    # the adapter copies these when it is built, and the runner hands them to sshfs and scp
    assert (src.host, src.config.host, src.config.pass_) == ('10.0.0.6', '10.0.0.6', 'fresh-pw')
    assert src._vmware.linked_clusters == [PVE]


def test_a_disabled_host_is_no_source_and_is_one_again_when_switched_back_on(admin):
    _stored()
    assert admin.put(f'/api/vmware/{SID}', json={'enabled': False}).status_code == 200
    assert _source() is None
    assert admin.put(f'/api/vmware/{SID}', json={'enabled': True}).status_code == 200
    assert _source()._vmware is ppglobals.vmware_managers[SID]


def test_a_server_that_is_no_esxi_host_any_more_is_no_source(admin):
    _stored()
    assert admin.put(f'/api/vmware/{SID}', json={'server_type': 'other'}).status_code == 200
    assert _source() is None


def test_a_cluster_under_the_same_id_is_left_alone(api, admin):
    _stored()
    pve = api.make_fake_manager(SID)
    api.set_manager(SID, pve)
    assert admin.put(f'/api/vmware/{SID}', json={'notes': 'x'}).status_code == 200
    assert _source() is pve
    assert admin.delete(f'/api/vmware/{SID}').status_code == 200
    assert _source() is pve


def test_the_gate_refuses_an_adapter_whose_server_is_gone(seed, admin):
    # who may reach an ESXi host is read from the manager of its server: an adapter that lost its
    # manager does not pass for a host linked to no cluster
    _stored()
    judy = dict(seed.user('judy', role='user'), username='judy')
    assert xhm._may_migrate_source(judy, SID, 12) is True
    del ppglobals.vmware_managers[SID]
    assert xhm._may_migrate_source(judy, SID, 12) is False
