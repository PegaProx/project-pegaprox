"""The update check of a cluster names only the backup servers the caller may see.

POST /api/clusters/<id>/updates/check needs node.update on the cluster. It also lists every
connected PBS linked to that cluster, or to none, with its pending packages, channel and
subscription, and asked nothing about the caller's right to see a backup server: a tenant
operator without pbs.view read what GET /api/pbs/<id>/apt/updates refuses it, and a cached
answer went on naming a server that was removed or linked elsewhere. A server stays in the
answer now only where that route would list its packages to the caller, asked as the answer
leaves; the stored check stays whole for the overview. The overview of all clusters keeps
the same rule for its backup server rows: their counts, channel and subscription are what
those routes refuse a caller confined on the server.

MK Jan 2027
"""
import time

import pegaprox.api.settings as settings_mod
from test_overviews_updates_ceph import _admin, _clean, _host, _hosts, _pkg, _updates, estate  # noqa: F401


def test_without_pbs_view_the_check_names_no_backup_server(estate):
    estate.seed.tenant('acme', ['c1'])
    op = estate.api.as_user(estate.seed.user('op', role='user', tenant_id='acme',
                                             permissions=['node.update'], denied=['pbs.view']))
    for sent, cached in (({'force': True}, False), ({}, True)):
        r = op.post('/api/clusters/c1/updates/check', json=sent)
        assert r.status_code == 200, r.data
        body = r.get_json()
        assert body['cached'] is cached and sorted(body['nodes']) == ['pve1', 'pve2']
        assert body['pbs'] == {}
        assert 'backup-' not in r.get_data(as_text=True)
        summary = body['summary']
        assert (summary['total_updates'], summary['total_pbs'], summary['pbs_with_updates']) == (0, 0, 0)
    # what is stored keeps them, for whoever may see them
    body = _admin(estate).post('/api/clusters/c1/updates/check', json={}).get_json()
    assert body['cached'] is True and sorted(body['pbs']) == ['backup-a', 'backup-shared']
    summary = body['summary']
    assert (summary['total_updates'], summary['total_pbs'], summary['pbs_with_updates']) == (2, 2, 2)


def _stored_check_of_c2():
    settings_mod._update_check_cache['c2'] = {'at': time.time() - 60, 'payload': {
        'success': True, 'nodes': {'b1': _host([])}, 'summary': {'total_nodes': 1},
        'pbs': {'backup-a': dict(_host([_pkg('zstd')]), pbs_id='p1'),
                'backup-shared': dict(_host([_pkg('zstd')]), pbs_id='p2'),
                'backup-gone': dict(_host([_pkg('zstd')]), pbs_id='p9')}}}


def test_a_cached_check_leaves_out_a_server_linked_elsewhere_since_or_removed(estate):
    """c2's check is a minute old and still holds p1, linked to c1 alone by now, and p9,
    which is gone. p2 backs up c2 only here, so its row stays."""
    estate.seed.tenant('initech', ['c2'])
    estate.p2.linked_clusters = ['c2']
    _stored_check_of_c2()
    c = estate.api.as_user(estate.seed.user('milton', role='user', tenant_id='initech',
                                            permissions=['node.update']))
    r = c.post('/api/clusters/c2/updates/check', json={})
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert sorted(body['pbs']) == ['backup-shared'] and body['pbs']['backup-shared']['count'] == 1
    assert body['summary'] == {'total_nodes': 1, 'total_updates': 1, 'total_pbs': 1, 'pbs_with_updates': 1}
    # the stored check is as it was
    assert sorted(settings_mod._update_check_cache['c2']['payload']['pbs']) == [
        'backup-a', 'backup-gone', 'backup-shared']


def test_a_tenant_operator_gets_no_packages_of_a_server_other_tenants_share(estate):
    """p2 is linked to no cluster, so every tenant's clusters back up to it. Its package list
    is refused to a tenant operator at /api/pbs/p2/apt/updates, and in the check as well."""
    estate.seed.tenant('initech', ['c2'])
    _stored_check_of_c2()
    c = estate.api.as_user(estate.seed.user('milton', role='user', tenant_id='initech',
                                            permissions=['node.update']))
    assert c.get('/api/pbs/p2/apt/updates').status_code == 403
    r = c.post('/api/clusters/c2/updates/check', json={})
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['pbs'] == {} and 'zstd' not in r.get_data(as_text=True)
    assert body['summary'] == {'total_nodes': 1, 'total_updates': 0, 'total_pbs': 0, 'pbs_with_updates': 0}
    # nor the overview its counts, channel and subscription, which the admin's still has
    assert not [h for h in _updates(c)[1]['hosts'] if h['kind'] == 'pbs']
    assert [h['count'] for h in _updates(_admin(estate))[1]['hosts'] if h['pbs_id'] == 'p2'] == [1]
