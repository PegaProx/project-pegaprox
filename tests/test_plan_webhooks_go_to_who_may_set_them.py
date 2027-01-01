"""A recovery plan's webhook URLs go only to who may set them.

The plan list strips pre_failover_webhook and post_failover_webhook, those URLs carry
bearer secrets, and setting them takes site_recovery.manage. The detail route checked only
that the caller may open the plan and returned the row as stored, so a viewer of the plan
read both URLs. It now keeps them for a holder of site_recovery.manage, asked of the same
identity the PUT asks it of: an admin's viewer token is a viewer here too. MK Jan 2027
"""
from pegaprox.utils.auth import create_api_token

PRE = 'https://chat.example/hooks/T024/B051/secret-pre'
POST = 'https://automation.example/move-dns?token=secret-post'


def _cluster(api, cid):
    m = api.make_fake_manager(cluster_id=cid)
    m.is_connected = True
    return api.set_manager(cid, m)


def _plan(db):
    db.conn.execute(
        "INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, "
        "pre_failover_webhook, post_failover_webhook, created_at) "
        "VALUES ('p1', '', 'erp-dr', 'cluster_1', 'cluster_2', ?, ?, '2026-12-01')", (PRE, POST))
    db.conn.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type) "
                    "VALUES ('v1', 'p1', 100, 'erp', 'qemu')")
    db.conn.commit()


def _site(api, seed, db):
    seed.tenant('acme', clusters=['cluster_1', 'cluster_2'])
    _cluster(api, 'cluster_1')
    _cluster(api, 'cluster_2')
    _plan(db)


def _detail(client, **kw):
    r = client.get('/api/site-recovery/plans/p1', **kw)
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body['id'] == 'p1' and [v['vmid'] for v in body['vms']] == [100]
    return body


def test_a_viewer_of_the_plan_gets_it_without_the_webhooks(api, seed, db):
    _site(api, seed, db)
    vic = seed.user('vic', role='viewer', tenant_id='acme')
    body = _detail(api.as_user(vic))
    assert 'pre_failover_webhook' not in body and 'post_failover_webhook' not in body, body


def test_a_user_with_view_alone_gets_no_webhooks_and_with_manage_gets_them(api, seed, db):
    _site(api, seed, db)
    reader = seed.user('reader', role='viewer', tenant_id='acme',
                       permissions=['cluster.view', 'site_recovery.view'])
    body = _detail(api.as_user(reader))
    assert 'pre_failover_webhook' not in body and 'post_failover_webhook' not in body

    manager = seed.user('manager', role='viewer', tenant_id='acme',
                        permissions=['cluster.view', 'site_recovery.view', 'site_recovery.manage'])
    body = _detail(api.as_user(manager))
    assert body['pre_failover_webhook'] == PRE and body['post_failover_webhook'] == POST


def test_an_admins_viewer_token_is_a_viewer_here_too(api, seed, db):
    _site(api, seed, db)
    root = seed.user('root', role='admin', tenant_id='acme')
    res = create_api_token('root', 'ci-viewer', role='viewer')
    assert 'token' in res, res

    body = _detail(api.anon(), headers={'Authorization': f"Bearer {res['token']}"})
    assert 'pre_failover_webhook' not in body and 'post_failover_webhook' not in body, body

    body = _detail(api.as_user(root))
    assert body['pre_failover_webhook'] == PRE and body['post_failover_webhook'] == POST


def test_the_list_still_strips_them_for_everybody(api, seed, db):
    _site(api, seed, db)
    root = seed.user('root', role='admin', tenant_id='acme')
    body = api.as_user(root).get('/api/site-recovery/plans').get_json()
    assert [p['id'] for p in body] == ['p1']
    assert 'pre_failover_webhook' not in body[0] and 'post_failover_webhook' not in body[0]
