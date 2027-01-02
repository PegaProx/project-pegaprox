"""/api/syslog/events hands an auditor the node syslog of the clusters they see whole.

A node's syslog is the whole node's: the timeline's syslog refuses a caller a VM ACL row or
a pool grant confines in the cluster. /api/syslog/events confined by the tenant's cluster
list only, and an account of the default tenant has none, so get_user_clusters answered
None and no host filter went in. An auditor held to one guest by an ACL row read every line
every node of every cluster logged, and the lines of senders no cluster claims.

The route asks helpers.clusters_seen_whole now, as the audit log does. An administrator and
an account nothing confines read every line as before. MK Jan 2027
"""
import pytest

import pegaprox.api.reports as reports
from test_syslog_scope_has_no_wildcards import _cluster, _hosts, syslog_rows  # noqa: F401 (fixture)

EVERY_LINE = ['pve9', 'pve9.b.example', 'pvea', 'pvea.a.example', 'stray.example']


@pytest.fixture
def estate(api, syslog_rows):
    """Two clusters, no tenant cluster list, and a sender neither cluster claims."""
    _cluster(api, 'cluster_a', 'Alpha', 'pvea.a.example', 'pvea')
    _cluster(api, 'cluster_b', 'Beta', 'pve9.b.example', 'pve9')
    syslog_rows(*EVERY_LINE)
    return api


def _auditor(seed, name, **kw):
    return seed.user(name, role='viewer', permissions=['admin.audit', 'vm.view'], **kw)


def test_an_acl_row_on_one_guest_reads_no_node_of_that_cluster(estate, seed):
    seed.vm_acl('cluster_a', 101, users=['casey'])
    got = _hosts(estate.as_user(_auditor(seed, 'casey')))
    assert 'pvea' not in got and 'pvea.a.example' not in got, \
        "an ACL row on guest 101 handed over the syslog of every node of cluster_a"
    assert 'stray.example' not in got, 'a confined auditor read a sender no cluster claims'
    assert got == ['pve9', 'pve9.b.example'], 'the cluster the auditor sees whole lost its lines'


def test_a_pool_grant_confines_the_auditor_as_an_acl_row_does(estate, seed):
    seed.pool('cluster_a', 'web', 'pat', ['vm.view'])
    assert _hosts(estate.as_user(_auditor(seed, 'pat'))) == ['pve9', 'pve9.b.example']


def test_asking_for_the_confined_cluster_by_id_reads_nothing_of_it(estate, seed, monkeypatch):
    """check_cluster_access admits the ACL holder to cluster_a; the node lines stay out."""
    monkeypatch.setattr(reports, 'load_server_settings', lambda: {'syslog_filter_by_selected_cluster': True})
    seed.vm_acl('cluster_a', 101, users=['casey'])
    r = estate.as_user(_auditor(seed, 'casey')).get('/api/syslog/events?cluster_id=cluster_a')
    assert r.status_code in (200, 403), r.get_data(as_text=True)
    if r.status_code == 200:
        assert r.get_json()['items'] == []


def test_a_tenant_auditor_held_to_a_guest_of_its_own_cluster_reads_the_others(estate, seed, syslog_rows):
    """The tenant owns cluster_a, the ACL row on one of its guests confines the auditor there."""
    _cluster(estate, 'cluster_c', 'Gamma', 'pvec.a.example', 'pvec')
    syslog_rows('pvec', 'pvec.a.example')
    seed.tenant('tenant_a', clusters=['cluster_a', 'cluster_c'])
    seed.vm_acl('cluster_a', 101, users=['tara'])
    got = _hosts(estate.as_user(_auditor(seed, 'tara', tenant_id='tenant_a')))
    assert got == ['pvec', 'pvec.a.example'], got


def test_an_auditor_nothing_confines_and_an_admin_read_every_line(estate, seed):
    assert _hosts(estate.as_user(_auditor(seed, 'dana'))) == EVERY_LINE
    assert _hosts(estate.as_user(seed.user('root', role='admin'))) == EVERY_LINE


def test_a_pool_grant_in_the_own_tenants_cluster_confines_as_an_acl_row_does(estate, seed, syslog_rows):
    """The tenant owns both clusters; the pool grant holds the auditor in one of them, and a
    co-tenant auditor nothing holds keeps reading both."""
    _cluster(estate, 'cluster_c', 'Gamma', 'pvec.a.example', 'pvec')
    syslog_rows('pvec', 'pvec.a.example')
    seed.tenant('tenant_a', clusters=['cluster_a', 'cluster_c'])
    seed.pool('cluster_a', 'shop', 'pia', ['vm.view', 'vm.start'])
    got = _hosts(estate.as_user(_auditor(seed, 'pia', tenant_id='tenant_a')))
    assert got == ['pvec', 'pvec.a.example'], got
    whole = _hosts(estate.as_user(_auditor(seed, 'otto', tenant_id='tenant_a')))
    assert whole == ['pvea', 'pvea.a.example', 'pvec', 'pvec.a.example'], whole
