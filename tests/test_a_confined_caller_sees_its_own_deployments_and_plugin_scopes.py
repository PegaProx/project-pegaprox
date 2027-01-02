"""Two reads that answered a confined caller beyond what it may see.

* GET /api/templates/deployments/<id> asked check_cluster_access only, which admits a caller
  who reaches the cluster through a guest ACL or a pool grant. The list of a cluster's
  deployments scopes its rows to the caller's guests, the detail with the log tail did not:
  such a caller read the deployment of any guest on the cluster. It takes the rule of the
  blueprint deployments now, and a guest the caller may not see is a 404.
* GET /api/plugins named, for each plugin, the clusters it is limited to, other tenants'
  cluster ids among them. A caller limited to a tenant or to some clusters gets its own
  clusters of that list now, and a plugin limited to none of them is left out: an empty list
  means every cluster to the page (pluginAppliesToCluster), so cutting it to [] would put
  the plugin's tab on all of the caller's clusters.

A global admin, and a caller who sees the cluster whole, read both as before.

MK Dec 2026
"""
import json

import pytest

import pegaprox.api.plugins as plugins_api
from tests.test_a_tenant_limited_admin_changes_no_server_settings import tadmin  # noqa: F401


# --- the deployment of a template ----------------------------------------------------------------

@pytest.fixture
def deployments(api, seed, db):
    # 'completed' is what a deploy that made its guest ends with (templates_lib._update_dep)
    db.conn.execute("""INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, template_name,
                       vmid, storage, status, progress, log, started_by, started_at)
                       VALUES (?, 'cluster_1', 'pve1', 'ubuntu', 'Ubuntu', ?, 'local', 'completed', 100, ?,
                       'root', '2026-12-01T10:00:00')""", ('dep-mine', 100, 'log of 100'))
    db.conn.execute("""INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, template_name,
                       vmid, storage, status, progress, log, started_by, started_at)
                       VALUES (?, 'cluster_1', 'pve1', 'ubuntu', 'Ubuntu', ?, 'local', 'completed', 100, ?,
                       'root', '2026-12-01T11:00:00')""", ('dep-theirs', 200, 'cloud-init password of 200'))
    db.conn.commit()
    api.set_manager('cluster_1', api.make_fake_manager(cluster_id='cluster_1'))
    seed.tenant('other', ['cluster_9'])
    acl = seed.user('erin', role='viewer', tenant_id='other')
    seed.vm_acl('cluster_1', 100, ['erin'])
    return acl


def test_a_guest_acl_reads_the_deployment_of_its_guest_only(api, deployments):
    c = api.as_user(deployments)
    mine = c.get('/api/templates/deployments/dep-mine')
    assert mine.status_code == 200 and mine.get_json()['vmid'] == 100, mine.get_data(as_text=True)
    theirs = c.get('/api/templates/deployments/dep-theirs')
    assert theirs.status_code == 404, (f'a guest ACL read the deployment of another guest: '
                                       f'{theirs.status_code} {theirs.get_data(as_text=True)[:160]}')
    assert 'password of 200' not in theirs.get_data(as_text=True)


def test_the_list_and_the_detail_agree(api, deployments):
    listed = api.as_user(deployments).get('/api/clusters/cluster_1/templates/deployments').get_json()
    assert [d['id'] for d in listed['deployments']] == ['dep-mine']


@pytest.mark.parametrize('who', ['admin', 'operator'])
def test_who_sees_the_cluster_whole_reads_every_deployment(api, seed, deployments, who):
    user = (seed.user('root', role='admin') if who == 'admin' else seed.user('op', role='viewer'))
    r = api.as_user(user).get('/api/templates/deployments/dep-theirs')
    assert r.status_code == 200 and r.get_json()['log'] == 'cloud-init password of 200', r.get_data(as_text=True)


# --- the clusters a plugin is limited to -----------------------------------------------------------

@pytest.fixture
def scoped_plugins(api, seed, db, tmp_path, monkeypatch):
    monkeypatch.setattr(plugins_api, 'PLUGINS_DIR', str(tmp_path))
    for pid, clusters in (('theirs', 'cluster_1'), ('both', 'cluster_1,cluster_2'), ('everywhere', '')):
        (tmp_path / pid).mkdir()
        (tmp_path / pid / 'manifest.json').write_text(json.dumps({'name': pid, 'version': '1.0'}))
        db.execute('INSERT INTO plugin_state (plugin_id, enabled, clusters) VALUES (?, 1, ?)', (pid, clusters))


def _scopes(client):
    r = client.get('/api/plugins')
    assert r.status_code == 200, r.get_data(as_text=True)
    return {p['id']: p['clusters'] for p in r.get_json()}


def test_a_tenant_limited_admin_sees_its_own_clusters_of_a_plugin_scope(api, tadmin, scoped_plugins):
    got = _scopes(api.as_user(tadmin))
    assert 'cluster_1' not in json.dumps(got), f'the cluster ids of another tenant were listed: {got}'
    assert got == {'both': ['cluster_2'], 'everywhere': []}


@pytest.mark.parametrize('who', ['admin', 'unconfined'])
def test_who_sees_every_cluster_sees_the_whole_scope(api, seed, scoped_plugins, who):
    user = (seed.user('root', role='admin') if who == 'admin'
            else seed.user('ops', role='user', permissions=['plugins.view']))
    assert _scopes(api.as_user(user)) == {'theirs': ['cluster_1'], 'both': ['cluster_1', 'cluster_2'],
                                          'everywhere': []}
