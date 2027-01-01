"""An auditor held to some guests by a VM ACL or a pool grant gets the audit rows of the
clusters they see whole and their own, whether or not a tenant limits them as well.

For an account of the default tenant without a cluster list get_user_clusters answers None.
/api/audit, /api/audit/search and /api/audit/facets took that for "every row" and never asked
whether an ACL or a pool confines the account. The guest list, the cluster's trail and the
evidence export did ask, so the same account read here who did what to all the other guests.

Both scopes now come from helpers.clusters_seen_whole, which puts every cluster to
caller_is_scoped for such a caller. An administrator and an account no cluster confines
still read the whole trail. MK Jan 2027
"""
import pytest

from pegaprox.utils.audit import log_audit


@pytest.fixture
def estate(api, seed):
    """Two clusters and no tenant cluster list. A VM ACL on guest 101 of "Lab" names casey."""
    for cid, name in (('cluster_lab', 'Lab'), ('cluster_other', 'Other')):
        m = api.make_fake_manager(cluster_id=cid)
        m.config.name = name
        api.set_manager(cid, m)
    seed.vm_acl('cluster_lab', 101, users=['casey'])
    log_audit('globex', 'vm.stopped', 'QEMU 200 on pve1 - stop', cluster='Lab')
    log_audit('globex', 'vm.started', 'QEMU 300 on pve2 - start', cluster='Other')
    log_audit('root', 'settings.server_updated', 'Settings updated by root')
    return api


def _auditor(seed, name):
    return seed.user(name, role='viewer', permissions=['admin.audit', 'vm.view'])


def _rows(client, path):
    r = client.get(path)
    assert r.status_code == 200, (r.status_code, r.get_data(as_text=True))
    body = r.get_json()
    return ' | '.join(e.get('details') or '' for e in (body['entries'] if isinstance(body, dict) else body))


@pytest.mark.parametrize('path', ['/api/audit', '/api/audit/search'])
def test_the_confined_auditor_reads_only_the_clusters_seen_whole(estate, seed, path):
    got = _rows(estate.as_user(_auditor(seed, 'casey')), path)
    assert 'QEMU 200' not in got, 'the ACL names guest 101 only, yet rows of guest 200 came back'
    assert 'Settings updated by root' not in got, 'installation rows went to a confined auditor'
    assert 'QEMU 300' in got, 'a cluster the auditor sees whole lost its rows'


def test_the_facets_of_the_confined_auditor_name_nobody_of_the_cluster(estate, seed):
    r = estate.as_user(_auditor(seed, 'casey')).get('/api/audit/facets')
    assert r.status_code == 200, (r.status_code, r.get_data(as_text=True))
    body = r.get_json()
    assert {f['cluster'] for f in body['clusters']} == {'Other'}, body
    assert 'root' not in {f['user'] for f in body['users']}, body


@pytest.mark.parametrize('path', ['/api/audit', '/api/audit/search'])
def test_an_auditor_nothing_confines_keeps_the_whole_trail(estate, seed, path):
    got = _rows(estate.as_user(_auditor(seed, 'dana')), path)
    for row in ('QEMU 200', 'QEMU 300', 'Settings updated by root'):
        assert row in got, row


@pytest.mark.parametrize('path', ['/api/audit', '/api/audit/search'])
def test_an_admin_keeps_the_whole_trail(estate, seed, path):
    got = _rows(estate.as_user(seed.user('root', role='admin')), path)
    for row in ('QEMU 200', 'QEMU 300', 'Settings updated by root'):
        assert row in got, row


@pytest.mark.parametrize('path', ['/api/audit', '/api/audit/search'])
def test_a_pool_grant_confines_the_auditor_as_a_vm_acl_does(estate, seed, path):
    seed.pool('cluster_lab', 'web', 'pat', ['vm.view'])
    got = _rows(estate.as_user(_auditor(seed, 'pat')), path)
    assert 'QEMU 200' not in got, 'the grant is for one pool, yet rows of guest 200 came back'
    assert 'Settings updated by root' not in got, 'installation rows went to a confined auditor'
    assert 'QEMU 300' in got, 'a cluster the auditor sees whole lost its rows'


def test_the_confined_auditor_keeps_their_own_rows(estate, seed):
    log_audit('casey', 'user.login', 'Login of the auditor')
    got = _rows(estate.as_user(_auditor(seed, 'casey')), '/api/audit/search')
    assert 'Login of the auditor' in got, got


def test_a_row_on_an_esxi_guest_confines_the_auditor_too(estate, seed, monkeypatch):
    """An ESXi host is no cluster manager, its rows are in the ACL table all the same."""
    import types
    import pegaprox.globals as ppglobals
    monkeypatch.setitem(ppglobals.vmware_managers, 'esxi1', types.SimpleNamespace(linked_clusters=[]))
    seed.vm_acl('vmware:esxi1', 12, users=['erin'])
    got = _rows(estate.as_user(_auditor(seed, 'erin')), '/api/audit/search')
    assert 'Settings updated by root' not in got, 'installation rows went to a confined auditor'
    assert 'QEMU 200' in got and 'QEMU 300' in got, 'the clusters the auditor sees whole lost their rows'


def test_the_rows_of_a_cluster_that_is_gone_confine_nobody(estate, seed):
    seed.vm_acl('cluster_removed', 7, users=['dana'])
    got = _rows(estate.as_user(_auditor(seed, 'dana')), '/api/audit/search')
    assert 'Settings updated by root' in got, got
