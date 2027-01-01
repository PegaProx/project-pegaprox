"""A cluster added twice names the entry that has it only to someone the cluster list shows it to.

The 409 cluster_already_added of POST /api/clusters and of a re-configure named whichever entry
had the same Proxmox VE cluster id, one of another tenant as well: its id and name went to a
caller who never sees that entry. The add is refused for them all the same, with a message that
names neither, and the API token the connect made goes again. Someone who sees the entry gets
it named as before, as also_added_as in the list does.

MK Dec 2026
"""
import json

import pytest

import pegaprox.globals as ppglobals
from pegaprox.core.manager import PegaProxManager
from tests.test_a_token_makes_no_migration_token_1389 import (  # noqa: F401 - fixtures by name
    PASSWORD, _handler_passes_headers, pve)
from tests.test_cluster_clients_follow_no_redirects import tls  # noqa: F401 - fixture by name
from tests.test_a_cluster_added_twice_is_told_by_its_id import CLUSTER_93, ID, _existing, _Pve
from test_ha_api import _admin, ADMIN_PW

DIALOG = {'current_password': ADMIN_PW, 'name': 'lab', 'host': '10.9.0.1', 'user': 'root@pam',
          'pass': 'new-pw', 'ssl_verification': False}


@pytest.fixture
def clusters(monkeypatch):
    ppglobals.cluster_managers.clear()
    # the stand-in node listens on this host's loopback, which only a global admin may name as
    # a cluster host; what is checked here is the 409, not the address
    import pegaprox.api.clusters as clusters_api
    monkeypatch.setattr(clusters_api, 'infra_target_refusal', lambda host, **kw: '')
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: None)
    import pegaprox.core.node_creds as node_creds
    monkeypatch.setattr(node_creds, 'check_in_background', lambda cid: None)
    # another tenant's entry of the cluster, and the caller's own of something else
    _existing('c1', name='prod-of-acme')
    _existing('c9', pve_id='someotherclusterxyz', name='ours')
    yield
    ppglobals.cluster_managers.clear()


def _adds(api, pve, user):  # noqa: F811
    fake = _Pve(CLUSTER_93)
    srv = pve(fake)
    r = api.as_user(user).post('/api/clusters', json={
        'name': 'again', 'host': '127.0.0.1', 'api_port': srv.port, 'user': 'root@pam', 'pass': PASSWORD,
        'ssl_verification': False})
    return r, fake


def _operator(seed, sees):
    seed.tenant('t1', ['c9'] + (['c1'] if sees else []))
    return seed.user('ops', role='user', tenant_id='t1', permissions=['cluster.add', 'cluster.config'])


def test_an_entry_of_another_tenant_is_refused_without_its_id_or_name(api, seed, pve, clusters):  # noqa: F811
    user = _operator(seed, sees=False)
    assert [c['id'] for c in api.as_user(user).get('/api/clusters').get_json()] == ['c9']

    r, fake = _adds(api, pve, user)

    assert r.status_code == 409, r.get_data(as_text=True)
    body = r.get_json()
    assert body['code'] == 'cluster_already_added'
    said = json.dumps(body)
    assert 'c1' not in said and 'prod-of-acme' not in said, said
    assert 'existing_cluster' not in body
    # refused all the same: nothing added, and the token the login made is gone again
    assert sorted(ppglobals.cluster_managers) == ['c1', 'c9']
    assert fake.tokens == {}


def test_an_entry_the_caller_sees_is_named(api, seed, pve, clusters):  # noqa: F811
    user = _operator(seed, sees=True)
    r, _fake = _adds(api, pve, user)
    assert r.status_code == 409, r.get_data(as_text=True)
    assert r.get_json()['existing_cluster'] == {'id': 'c1', 'name': 'prod-of-acme'}


@pytest.mark.parametrize('sees', [False, True], ids=['unseen', 'seen'])
def test_a_re_configure_onto_it_says_the_same(api, seed, monkeypatch, clusters, sees):
    def connect(self):
        self.config.pve_cluster_id = ID
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)
    seed.tenant('t1', ['c9'] + (['c1'] if sees else []))
    client = _admin(api, seed, name='ops', role='user', tenant_id='t1', permissions=['cluster.config'])

    r = client.post('/api/clusters/c9/reconfigure', json=DIALOG)

    assert r.status_code == 409, r.get_data(as_text=True)
    body = r.get_json()
    assert body['code'] == 'cluster_already_added'
    if sees:
        assert body['existing_cluster'] == {'id': 'c1', 'name': 'prod-of-acme'}
    else:
        said = json.dumps(body)
        assert 'c1' not in said and 'prod-of-acme' not in said, said


def test_a_vm_acl_on_another_tenants_entry_names_nothing_to_a_caller_with_cluster_view(api, seed, pve, clusters):  # noqa: F811
    """MK Dec 2026 - with cluster.view the cluster list goes by the tenant alone and does not
    show an entry the caller holds a VM ACL on in another tenant; the 409 named it all the same."""
    seed.tenant('t1', ['c9'])
    user = seed.user('ops', role='user', tenant_id='t1',
                     permissions=['cluster.add', 'cluster.config', 'cluster.view'])
    seed.vm_acl('c1', 100, ['ops'], permissions=['vm.view'])
    import pegaprox.utils.rbac as rbac
    rbac.invalidate_vm_acls_cache()
    assert [c['id'] for c in api.as_user(user).get('/api/clusters').get_json()] == ['c9']

    r, _fake = _adds(api, pve, user)

    assert r.status_code == 409, r.get_data(as_text=True)
    said = json.dumps(r.get_json())
    assert 'existing_cluster' not in r.get_json() and 'c1' not in said and 'prod-of-acme' not in said, said
