"""The migration plan of an ESXi guest names no cluster in which the caller is confined.

One granted guest (a VM ACL row) or one pool grant is enough for check_cluster_access to
let a caller into a cluster. As a migration target the migrate routes refuse that caller
the cluster, yet the plan offered it with every node and the image storages of each,
names the cluster's own node and storage reads keep from the same caller. That held for
a cluster of another tenant as well.

The real route and the real access rules run here; the managers alone are stand-ins.
"""
import inspect
import re

import pytest

import pegaprox.globals as ppglobals
from pegaprox.utils import rbac

from test_esxi_plan_targets_are_proxmox_only import _pve, _vmware

PLAN = '/api/vmware/esx/vms/vm-1/migration-plan'


@pytest.fixture
def bob(api, seed):
    """bob of tenant globex may migrate the guests of the ESXi host (role user, a server linked to
    no cluster); `own` is globex's, `hosting` acme's"""
    seed.tenant('acme', ['hosting'])
    seed.tenant('globex', ['own'])
    user = seed.user('bob', role='user', tenant_id='globex')
    for cid in ('hosting', 'own'):
        api.set_manager(cid, _pve(api, cid))
    ppglobals.vmware_managers['esx'] = _vmware()
    rbac.invalidate_vm_acls_cache()
    yield api.as_user(user)
    rbac.invalidate_vm_acls_cache()


def _targets(client):
    r = client.get(PLAN)
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()['targets']


def test_another_tenants_cluster_reached_through_one_granted_guest_is_no_target(seed, bob):
    seed.vm_acl('hosting', 100, ['bob'])
    rbac.invalidate_vm_acls_cache()
    assert [t['cluster_id'] for t in _targets(bob)] == ['own']
    # not a node's storage was asked for it
    ppglobals.cluster_managers['hosting']._api_get.assert_not_called()


def test_another_tenants_cluster_reached_through_a_pool_grant_is_no_target(seed, bob):
    seed.pool('hosting', 'customers', 'bob', ['pool.view'])
    assert [t['cluster_id'] for t in _targets(bob)] == ['own']
    ppglobals.cluster_managers['hosting']._api_get.assert_not_called()


def test_a_granted_guest_on_the_own_cluster_confines_there_too(seed, bob):
    seed.vm_acl('own', 100, ['bob'])
    rbac.invalidate_vm_acls_cache()
    assert _targets(bob) == []
    ppglobals.cluster_managers['own']._api_get.assert_not_called()


def test_an_unconfined_caller_keeps_the_own_cluster_with_its_nodes_and_storages(bob):
    assert _targets(bob) == [{'cluster_id': 'own', 'cluster_name': 'Lab', 'nodes': ['pve1'],
                              'storages': {'pve1': ['local-lvm']}}]


_WALKS_CLUSTERS = re.compile(r'for\s+[^\n]+\bin\s+[^\n]*\bcluster_managers\b')


def test_every_vmware_read_that_walks_the_clusters_asks_about_confinement(api):
    # a read that goes over all clusters picks its own; check_cluster_access alone lets a
    # caller held to one guest or pool in, so the route has to ask caller_is_scoped as well
    walking, missing = [], []
    for rule in api.app.url_map.iter_rules():
        if 'GET' not in rule.methods or not rule.rule.startswith('/api/vmware'):
            continue
        src = inspect.getsource(inspect.unwrap(api.app.view_functions[rule.endpoint]))
        if not _WALKS_CLUSTERS.search(src):
            continue
        walking.append(rule.endpoint)
        if 'caller_is_scoped' not in src:
            missing.append(f'{rule.rule} ({rule.endpoint})')
    assert any(e.endswith('.get_vmware_migration_plan') for e in walking), walking
    assert not missing, '\n'.join(sorted(missing))
