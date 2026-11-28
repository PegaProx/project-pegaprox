"""The multipath Easy Setup asks for cluster.admin as well as storage.config; the
reconfigure of one node stays at storage.config.

The Easy Setup installs a package and rewrites a file in /etc on every node it is pointed
at: host administration, not storage configuration, and storage.config alone was enough.
Reconfigure re-reads the configuration a node already has and installs and writes nothing.

Four callers: the admin, a caller confined to a pool of the cluster who holds both
permissions, an operator of the owning tenant with storage.config only, and one with
cluster.admin and storage.config.

MK Nov 2026
"""
import time

import pytest

import pegaprox.utils.rbac as rbac
from _multipath_node import BASE, CID, FakeNode, cluster

SETUP = f'{BASE}/datacenter/multipath/setup'
RECONFIGURE = f'{BASE}/nodes/pve1/multipath/reconfigure'
WHOLE = 'affects the whole cluster'


@pytest.fixture
def who(api, seed):
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    seed.pool(CID, 'pool1', 'pooled', ['vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    users = {
        'admin': seed.user('root', role='admin'),
        'confined': seed.user('pooled', role='user', tenant_id='t_pool',
                              permissions=['storage.config', 'cluster.admin']),
        'storage_only': seed.user('storeop', role='user', tenant_id='acme',
                                  permissions=['storage.config']),
        'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme',
                                   permissions=['storage.config', 'cluster.admin']),
        'admin_without_storage': seed.user('nodeop', role='user', tenant_id='acme',
                                           permissions=['cluster.admin']),
    }
    return {k: api.as_user(u) for k, u in users.items()}


@pytest.fixture
def node(api):
    n = FakeNode()
    m = cluster(api, {'pve1': n})
    m.get_vm_resources.return_value = [{'vmid': 100, 'node': 'pve1', 'type': 'qemu', 'name': 'web'}]
    n.manager = m
    return n


@pytest.mark.parametrize('kind', ['admin', 'cluster_admin'])
def test_the_admin_and_a_cluster_admin_with_storage_config_run_it(who, node, kind):
    r = who[kind].post(SETUP, json={})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert r.get_json()['success'] is True
    assert node.sent('systemctl enable multipathd')


def test_storage_config_alone_is_not_enough(who, node):
    r = who['storage_only'].post(SETUP, json={})
    assert r.status_code == 403
    assert r.get_json()['code'] == 'MISSING_PERMISSION' and r.get_json()['required'] == 'cluster.admin'
    assert not node.manager._ssh_connect.called and node.cmds == []


def test_cluster_admin_alone_is_not_enough_either(who, node):
    r = who['admin_without_storage'].post(SETUP, json={})
    assert r.status_code == 403 and r.get_json()['required'] == 'storage.config'
    assert node.cmds == []


def test_a_confined_caller_is_refused_whatever_it_holds(who, node):
    r = who['confined'].post(SETUP, json={'allow_package_install': True})
    assert r.status_code == 403 and WHOLE in r.get_json()['error']
    assert not node.manager._ssh_connect.called and node.cmds == []


def test_reconfigure_stays_at_storage_config(who, node):
    for kind in ('storage_only', 'admin', 'cluster_admin'):
        r = who[kind].post(RECONFIGURE, json={})
        assert r.status_code == 200 and r.get_json()['success'] is True, (kind, r.get_data(as_text=True)[:200])
    r = who['confined'].post(RECONFIGURE, json={})
    assert r.status_code == 403 and WHOLE in r.get_json()['error']


def test_reconfigure_names_a_refused_sudo(api, who):
    n = FakeNode(uid=1000, sudo=False)
    cluster(api, {'pve1': n})
    body = who['admin'].post(RECONFIGURE, json={}).get_json()
    assert body['success'] is False and body['code'] == 'sudo_refused'
    assert 'sudo -n refused' in body['error']
    assert n.cmds[1].startswith('sudo -n bash -c ')
