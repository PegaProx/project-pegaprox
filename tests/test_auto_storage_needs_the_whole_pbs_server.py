"""auto-storage hands a PBS server's own login to one cluster, so it needs the whole server.

The route writes the server's stored login (often root@pam) and the first datastore the
server lists into the storage config of the target cluster. Its checks asked only about
that cluster: is it linked, may the caller use it, does the caller's tenant own it. On a
server two tenants share, one of them attached it to its own cluster and listed and
restored the other's backups from there. It now passes require_pbs_wide first, the gate
GC, prune and the datastore routes already use. A caller who holds every linked cluster
(the single-tenant install) keeps the route, and so does an admin. MK Jan 2027
"""
import socket
import ssl
from unittest.mock import MagicMock

import pytest

import pegaprox.globals as ppglobals


@pytest.fixture
def clean_pbs():
    ppglobals.pbs_managers.clear()
    yield ppglobals.pbs_managers
    ppglobals.pbs_managers.clear()


@pytest.fixture
def users(api, seed):
    seed.tenant('tenant_a', clusters=['cluster_1', 'cluster_2'])
    seed.tenant('tenant_b', clusters=['cluster_9'])
    return {
        'admin': api.as_user(seed.user('root_adm', role='admin')),
        'tenant': api.as_user(seed.user('a_ops', role='user', tenant_id='tenant_a',
                                        permissions=['pbs.config', 'storage.config'])),
        'unconfined': api.as_user(seed.user('ops', role='user', permissions=['pbs.config'])),
    }


@pytest.fixture
def tls(monkeypatch):
    class _Tls:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def getpeercert(self, binary_form=False):
            return b'the certificate the PBS presents'

    class _Ctx:
        def wrap_socket(self, sock, server_hostname=None):
            return _Tls()

    monkeypatch.setattr(socket, 'create_connection', lambda *a, **kw: _Tls())
    monkeypatch.setattr(ssl, '_create_unverified_context', lambda: _Ctx())


def _stored_pbs(linked):
    m = MagicMock(linked_clusters=linked, host='10.0.0.5', port=8007, user='root@pam', password='stored-pw',
                  fingerprint='')
    m.name = 'pbs1'
    m.get_datastores.return_value = {'data': [{'store': 'globex'}]}
    return m


def _cluster(api, cid):
    cm = api.make_fake_manager(cid)
    cm.is_connected = True
    cm.host, cm.api_port = '10.0.1.1', 8006
    session = MagicMock()
    session.post.return_value = MagicMock(status_code=200)
    cm._create_session.return_value = session
    api.set_manager(cid, cm)
    return session


def test_a_tenant_sharing_the_server_does_not_get_its_login(api, users, clean_pbs, tls):
    clean_pbs['pbs1'] = _stored_pbs(['cluster_1', 'cluster_9'])   # cluster_9 is tenant_b's
    pve = _cluster(api, 'cluster_1')
    _cluster(api, 'cluster_9')

    r = users['tenant'].post('/api/pbs/pbs1/auto-storage', json={'clusters': ['cluster_1']})

    assert r.status_code == 403, r.get_json()
    assert 'outside your scope' in r.get_json()['error']
    assert not pve.post.called, 'the stored login was posted to the caller cluster'


def test_a_server_linked_to_nothing_is_not_open_to_a_tenant(api, users, clean_pbs, tls):
    """With no links every known cluster counts, and cluster_9 is somebody else's."""
    clean_pbs['pbs1'] = _stored_pbs([])
    pve = _cluster(api, 'cluster_1')
    _cluster(api, 'cluster_9')

    r = users['tenant'].post('/api/pbs/pbs1/auto-storage', json={'clusters': ['cluster_1']})

    assert r.status_code == 403, r.get_json()
    assert not pve.post.called


def test_an_unconfined_operator_attaches_a_server_linked_to_nothing(api, users, clean_pbs, tls):
    clean_pbs['pbs1'] = _stored_pbs([])
    pve = _cluster(api, 'cluster_1')
    _cluster(api, 'cluster_9')

    r = users['unconfined'].post('/api/pbs/pbs1/auto-storage', json={'clusters': ['cluster_1']})

    assert r.status_code == 200, r.get_json()
    assert r.get_json()['results'][0]['ok'] is True
    assert pve.post.call_args.kwargs['data']['password'] == 'stored-pw'


def test_a_tenant_holding_every_linked_cluster_keeps_the_route(api, users, clean_pbs, tls):
    clean_pbs['pbs1'] = _stored_pbs(['cluster_1', 'cluster_2'])
    pve = _cluster(api, 'cluster_1')
    _cluster(api, 'cluster_9')

    r = users['tenant'].post('/api/pbs/pbs1/auto-storage', json={'clusters': ['cluster_1']})

    assert r.status_code == 200, r.get_json()
    assert pve.post.call_args.kwargs['data']['username'] == 'root@pam'


def test_an_admin_still_attaches_a_shared_server(api, users, clean_pbs, tls):
    clean_pbs['pbs1'] = _stored_pbs(['cluster_1', 'cluster_9'])
    pve = _cluster(api, 'cluster_1')

    r = users['admin'].post('/api/pbs/pbs1/auto-storage', json={'clusters': ['cluster_1']})

    assert r.status_code == 200, r.get_json()
    assert pve.post.called
