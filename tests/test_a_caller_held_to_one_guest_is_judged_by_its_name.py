"""Who a VM ACL or a pool grant holds to some guests of a cluster is judged by its name.

Both are stored under the username. The account record as the database holds it, which is
what g.current_user and helpers.acting_user() hand out, carries no username, and
caller_is_scoped asked about that record found no grant and answered "not confined" for
every non-admin of the owning tenant. The replication list (and the cross-site migration,
tested in test_federation_migrate / test_federation_relay) asked it about just that record.

Now a nameless non-admin record counts as confined, and the routes pass the caller with its
name (helpers._request_caller).

MK Jan 2027
"""
from pegaprox.api.helpers import caller_is_scoped


def test_an_identity_without_a_username_fails_closed(api, seed, db):
    seed.tenant('acme', clusters=['cluster_1'])
    named = seed.user('uma', role='user', tenant_id='acme')
    seed.vm_acl('cluster_1', 300, ['uma'])
    seed.user('ops', role='user', tenant_id='acme')
    with api.app.test_request_context('/'):
        from flask import request
        request.session = {'user': 'uma', 'role': 'user'}
        assert caller_is_scoped(named, 'cluster_1') is True
        assert caller_is_scoped(db.get_user('uma'), 'cluster_1') is True
        # the same record of an account nothing confines says no more: the name of the
        # session is not taken for it
        assert caller_is_scoped(db.get_user('ops'), 'cluster_1') is True
        # with the name, the operator of the whole cluster stays one
        assert caller_is_scoped(dict(db.get_user('ops'), username='ops'), 'cluster_1') is False


def test_an_admin_without_a_username_is_still_not_confined(api, seed, db):
    seed.user('root5', role='admin')
    with api.app.test_request_context('/'):
        from flask import request
        request.session = {'user': 'root5', 'role': 'admin'}
        assert caller_is_scoped(db.get_user('root5'), 'cluster_1') is False


def _cluster(api, cid):
    m = api.make_fake_manager(cluster_id=cid)
    m.is_connected = True
    m.config.name = cid
    return api.set_manager(cid, m)


def _jobs(api, seed, db, name, held=True):
    seed.tenant('acme', clusters=['src', 'tgt'])
    u = seed.user(name, role='user', tenant_id='acme')
    if held:
        seed.vm_acl('src', 300, [name])
    for cid in ('src', 'tgt'):
        _cluster(api, cid)
    for job, vmid in (('j100', 100), ('j300', 300)):
        db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, "
                   "vmid, created_at) VALUES (?, 'src', 'tgt', ?, '2026-11-01')", (job, vmid))
    r = api.as_user(u).get('/api/cross-cluster-replications')
    assert r.status_code == 200, r.get_data(as_text=True)
    return sorted(row['id'] for row in r.get_json())


def test_a_caller_held_to_one_guest_lists_the_replication_job_of_that_guest(api, seed, db):
    assert _jobs(api, seed, db, 'uma') == ['j300']


def test_an_operator_of_the_cluster_lists_every_replication_job(api, seed, db):
    assert _jobs(api, seed, db, 'otto', held=False) == ['j100', 'j300']
