"""GET /api/status and the example plugin count the clusters the caller sees, not every tenant's.

/api/status is not behind require_auth: it looks the session up itself and, for a valid
one, adds a block of details. In it stood len(cluster_managers), the registry of every
cluster of the installation, so a viewer of a tenant that owns one cluster read how many the
other tenants own and saw each one come and go, while /api/clusters listed only their own.
Beside it went the SSH counters of every cluster's nodes. The hello_world plugin, the one new
plugins are copied from, counted the same registry. Both count as the cluster list does now,
and the SSH counters go only to who sees every cluster.

NS Jan 2027
"""
import importlib

import pytest


@pytest.fixture
def estate(api, seed):
    seed.tenant('tenant_a', clusters=['cluster_a'])
    seed.tenant('tenant_b', clusters=['cluster_b'])
    for cid in ('cluster_a', 'cluster_b'):
        m = api.make_fake_manager(cid)
        m.is_connected = True
        api.set_manager(cid, m)
    return api


def _status(client):
    r = client.get('/api/status')
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def test_a_tenant_viewer_counts_its_own_cluster_and_gets_no_ssh_counters(estate, seed):
    got = _status(estate.as_user(seed.user('mallory', role='viewer', tenant_id='tenant_a')))
    assert got['clusters_count'] == 1, 'another tenant\'s cluster was counted'
    assert 'ssh' not in got, 'the SSH counters of every cluster went to a tenant member'


def test_a_tenant_without_a_cluster_counts_none(estate, seed):
    seed.tenant('tenant_c', clusters=[])
    got = _status(estate.as_user(seed.user('ivan', role='viewer', tenant_id='tenant_c')))
    assert got['clusters_count'] == 0 and 'ssh' not in got


def test_an_account_without_cluster_view_counts_none(estate, seed):
    got = _status(estate.as_user(seed.user('nobody', role='viewer', denied=['cluster.view'])))
    assert got['clusters_count'] == 0 and 'ssh' not in got


def test_who_sees_every_cluster_reads_as_before(estate, seed):
    for user in (seed.user('root', role='admin'), seed.user('plain', role='viewer')):
        got = _status(estate.as_user(user))
        assert got['clusters_count'] == 2
        assert set(got['ssh']) == {'max_concurrent', 'active_normal', 'active_ha', 'total_active'}


def test_no_session_and_the_session_of_a_deleted_account_get_the_public_answer(estate, seed):
    public = {'version', 'build', 'totp_available'}
    assert set(_status(estate.anon())) == public
    gone = estate.as_user(seed.user('gone', role='viewer'))
    seed.db.delete_user('gone')
    assert set(_status(gone)) == public


def _plugin_status(api, session):
    hello = importlib.import_module('plugins.hello_world')
    from flask import request
    with api.app.test_request_context('/'):
        request.session = session
        return hello._get_status()['clusters']


def test_the_example_plugin_counts_the_callers_clusters(estate, seed):
    seed.user('mallory', role='viewer', tenant_id='tenant_a')
    seed.user('root', role='admin')
    seed.user('nobody', role='viewer', tenant_id='tenant_a', denied=['cluster.view'])
    assert _plugin_status(estate, {'user': 'mallory', 'role': 'viewer'}) == {'connected': 1, 'total': 1}
    assert _plugin_status(estate, {'user': 'root', 'role': 'admin'}) == {'connected': 2, 'total': 2}
    assert _plugin_status(estate, {'user': 'nobody', 'role': 'viewer'}) == {'connected': 0, 'total': 0}
