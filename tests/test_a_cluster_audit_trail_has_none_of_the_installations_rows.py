"""A cluster's audit trail has that cluster's rows, and the installation's only for admin.audit.

GET /api/clusters/<id>/audit asks cluster.view, which the built-in viewer and user roles have.
A row with no cluster in it (a sign-in, a failed one with its address, an account, tenant or
API token made, a setting changed) is the installation's, and /api/audit asks admin.audit
before it hands one out. A viewer of the default tenant, while that tenant has no cluster
list, got them from this route all the same:

  * on a one-cluster install, where a row of no cluster counted as the only cluster's;
  * with an id no cluster has, on an install of any size: there was no name to match the
    rows against, and a VM ACL under the real id confined nobody under the made-up one.

An id of no cluster is now not found, and a row with no cluster in it stays in the only
cluster's trail for a caller who holds admin.audit.
"""
import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.utils.audit import log_audit

OF_NO_CLUSTER = ('Created user: bob (role: user, tenant: acme)',
                 'Created tenant: acme (id=acme)',
                 "API token 'ci-deploy' created",
                 "Failed login from 10.0.0.9 for user 'root1'")
OF_PROD = 'Started VM 100 [prod]'


def _mgr(api, cid, name):
    m = api.make_fake_manager(cluster_id=cid)
    m.config.name = name
    return api.set_manager(cid, m)


@pytest.fixture
def one_cluster(api, seed):
    _mgr(api, 'cluster_1', 'prod')
    log_audit('root1', 'user.created', OF_NO_CLUSTER[0])
    log_audit('root1', 'tenant.created', OF_NO_CLUSTER[1])
    log_audit('root1', 'token.created', OF_NO_CLUSTER[2])
    log_audit('root1', 'auth.login_failed', OF_NO_CLUSTER[3])
    log_audit('opsuser', 'vm.start', 'Started VM 100', cluster='prod')
    return api


@pytest.fixture
def two_clusters(one_cluster):
    _mgr(one_cluster, 'cluster_2', 'lab')
    return one_cluster


def _details(resp):
    assert resp.status_code == 200, resp.get_data(as_text=True)
    return [e.get('details') or '' for e in resp.get_json()]


@pytest.mark.parametrize('role', ['viewer', 'user'])
def test_the_only_clusters_trail_has_none_of_the_installations_rows(one_cluster, seed, role):
    vic = one_cluster.as_user(seed.user('vic', role=role))
    assert vic.get('/api/audit').status_code == 403

    assert _details(vic.get('/api/clusters/cluster_1/audit')) == [OF_PROD]


def test_nor_the_history_of_a_guest(one_cluster, seed):
    log_audit('root1', 'user.deleted', 'Deleted the account that owned VM 100')
    vic = one_cluster.as_user(seed.user('vic', role='viewer'))
    assert _details(vic.get('/api/clusters/cluster_1/audit?vmid=100')) == [OF_PROD]


def test_who_reads_the_audit_log_keeps_them(one_cluster, seed):
    for caller in (seed.user('root', role='admin'),
                   seed.user('aud', role='viewer', permissions=['admin.audit'])):
        got = _details(one_cluster.as_user(caller).get('/api/clusters/cluster_1/audit'))
        for row in OF_NO_CLUSTER + (OF_PROD,):
            assert row in got, (caller['username'], row)


def test_an_older_row_that_names_the_cluster_in_its_text_stays(one_cluster, seed, db):
    db.add_audit_entry('carol', 'vm.start', 'Started VM 150 [prod]', '10.0.0.9')
    vic = one_cluster.as_user(seed.user('vic', role='viewer'))
    assert 'Started VM 150 [prod]' in _details(vic.get('/api/clusters/cluster_1/audit'))


@pytest.mark.parametrize('role', ['viewer', 'user', 'admin'])
def test_an_id_of_no_cluster_is_not_found(two_clusters, seed, role):
    caller = two_clusters.as_user(seed.user('vic', role=role))
    r = caller.get('/api/clusters/no-such-cluster/audit')
    assert r.status_code == 404, r.get_data(as_text=True)
    assert r.get_json() == {'error': 'Cluster not found'}


def test_nor_on_a_one_cluster_install(one_cluster, seed):
    vic = one_cluster.as_user(seed.user('vic', role='viewer'))
    assert vic.get('/api/clusters/no-such-cluster/audit').status_code == 404


def test_a_caller_confined_to_a_guest_gets_no_further_with_a_made_up_id(two_clusters, seed):
    seed.vm_acl('cluster_1', 100, ['vic'], inherit_role=False, permissions=['vm.view'])
    rbac.invalidate_vm_acls_cache()
    vic = two_clusters.as_user(seed.user('vic', role='viewer'))

    assert _details(vic.get('/api/clusters/cluster_1/audit')) == [OF_PROD]
    assert vic.get('/api/clusters/no-such-cluster/audit').status_code == 404


def test_a_tenant_with_a_cluster_list_is_refused_as_before(two_clusters, seed):
    seed.tenant('tenant_a', clusters=['cluster_1'])
    tom = two_clusters.as_user(seed.user('tom', role='viewer', tenant_id='tenant_a'))
    assert tom.get('/api/clusters/no-such-cluster/audit').status_code == 403


def test_a_cluster_with_an_empty_name_still_matches_rows_by_name(two_clusters, seed, db):
    """A cluster.config holder may clear the name. The name match was skipped then, and the
    older rows of the other cluster, the installation's with them, came through."""
    _mgr(two_clusters, 'cluster_1', '')
    db.add_audit_entry('carol', 'vm.start', 'Started VM 200 [lab]', '10.0.0.9', cluster='lab')
    vic = two_clusters.as_user(seed.user('vic', role='viewer'))

    got = _details(vic.get('/api/clusters/cluster_1/audit'))
    assert 'Started VM 200 [lab]' not in got
    assert not any(row in got for row in OF_NO_CLUSTER), got
    assert OF_PROD in got


def test_two_clusters_keep_their_rows_apart(two_clusters, seed):
    log_audit('opsuser', 'vm.stop', 'Stopped VM 200', cluster='lab')
    root = two_clusters.as_user(seed.user('root', role='admin'))
    assert _details(root.get('/api/clusters/cluster_1/audit')) == [OF_PROD]
    assert _details(root.get('/api/clusters/cluster_2/audit')) == ['Stopped VM 200 [lab]']
