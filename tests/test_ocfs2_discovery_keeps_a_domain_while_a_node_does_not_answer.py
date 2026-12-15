"""A discovery run while some nodes do not answer keeps the domains it found before.

A domain PegaProx does not manage is watched while the cluster shows OCFS2. A second
discovery replaced the whole list with what it found this time, so a domain that runs only
on nodes that did not answer was gone from the status, and its open alert with it, just
when those nodes hang. It goes once every node has answered without it, as after a look
of the status loop.

MK Nov 2026
"""
import pytest

from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import CLUSTER, FRESH, STORAGES, domain

CID = 'c1'


@pytest.fixture
def found(monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H.ocfs2_state, 'managed_names', lambda: set())
    monkeypatch.setattr(H.ocfs2_state, 'list_domains', lambda cid: [])
    assert [d['cluster_name'] for d in H.note_discovery(CID, domain(full=False), STORAGES)] == [CLUSTER]
    # the last look of the loop found it critical
    t = H._discovered_target(CID, CLUSTER, H._discovered[CID]['domains'][CLUSTER])
    H._store(H._entry(t, 'critical', [{'code': 'node_unreadable', 'severity': 'critical', 'node': 'node1'}],
                      [], {}, H._mono(), 0))
    return H._now()


def _hung_but_one():
    """node1 and node2 give no answer, node3 has the tools and no domain of its own."""
    probes = {'node1': P.unreadable('no answer', node='node1'),
              'node2': P.unreadable('no answer', node='node2'),
              'node3': domain(full=False, **FRESH)['node3']}
    # the discovery has to see OCFS2 in the cluster, or it keeps the list for that reason alone
    assert H.has_ocfs2(probes['node3'])
    return probes


def test_a_domain_on_nodes_that_did_not_answer_stays_with_its_alert(found):
    assert H.note_discovery(CID, _hung_but_one(), STORAGES) == []
    assert [d['domain'] for d in H.status(CID, now=found)['domains']] == [CLUSTER]
    rows = H.alert_view(CID, now=found)
    assert [(r['domain'], r['state']) for r in rows] == [(CLUSTER, 'critical')]


def test_it_goes_once_every_node_answered_without_it(found):
    H.note_discovery(CID, domain(full=False, **FRESH), STORAGES)
    assert H.status(CID, now=found)['domains'] == []
    assert H.alert_view(CID, now=found) == [] and (CID, CLUSTER) not in H._cache


def test_a_domain_that_is_managed_now_is_not_kept(found, monkeypatch):
    monkeypatch.setattr(H.ocfs2_state, 'managed_names', lambda: {CLUSTER})
    H.note_discovery(CID, _hung_but_one(), STORAGES)
    assert CLUSTER not in (H._discovered.get(CID) or {}).get('domains', {})
