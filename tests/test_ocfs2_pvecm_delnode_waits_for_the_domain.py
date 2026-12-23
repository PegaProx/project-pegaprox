"""PegaProx's own pvecm delnode (DELETE .../nodes/<node>/cluster-membership, api/vms.py) waits
for an OCFS2 domain the node belongs to (ocfs2_members.membership_refusal):

  * a node of a domain, or the node of an unfinished change, is refused 409 with code
    OCFS2_DOMAIN_MEMBER and the domain named: taken out of Proxmox VE alone, every member's
    o2cb still counts it and its slot stays taken
  * a node outside every domain passes on to the removal as before
  * a database that cannot tell refuses 503, nothing changed

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID
from pegaprox.core import ocfs2_files as F, ocfs2_state

URL = f'/api/clusters/{CID}/nodes/{{node}}/cluster-membership'


@pytest.fixture
def admin(api, seed, monkeypatch):
    import pegaprox.api.vms as vms
    seed.user('root', role='admin')
    mgr = api.make_fake_manager(CID)
    mgr.nodes_in_maintenance = {}
    api.set_manager(CID, mgr)
    reached = []
    monkeypatch.setattr(vms, 'get_paramiko', lambda: MagicMock(name='paramiko'))
    # past the guard the removal would log in to a node: stop it right there
    monkeypatch.setattr(vms, 'ssh_blocked_for', lambda m: reached.append(m) or 'ssh_not_allowed')
    client = api.as_user({'username': 'root', 'role': 'admin'})
    client.reached = reached
    return client


def _domain(pending=None):
    rows = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in N.NODES.items()]
    ocfs2_state.insert_domain(CID, N.CLUSTER, threshold=61, display_name='san one', nodes=rows,
                              luns=[{'wwid': w, 'uuid': r, 'role': 'heartbeat'} for w, r in zip(N.HB, N.REGIONS)])
    if pending:
        d = ocfs2_state.get_domain(N.CLUSTER, CID)
        after = F.with_nodes(d, rows + [{'node': 'node4', 'number': 4, 'ip': '192.0.2.14'}])
        assert ocfs2_state.set_pending(N.CLUSTER, CID, {
            'kind': 'add', 'node': 'node4', 'number': 4, 'ip': '192.0.2.14', 'old_generation': F.generation(d),
            'new_generation': F.generation(after), 'job_id': 'c' * 16, 'at': '2026-12-01T10:00:00+00:00'})


def test_a_node_of_the_domain_is_refused_with_the_domain_named(admin):
    _domain()
    r = admin.delete(URL.format(node='node2'), json={'confirm': True})
    body = r.get_json()
    assert r.status_code == 409 and body['code'] == 'OCFS2_DOMAIN_MEMBER', body
    assert 'san one' in body['error'] and N.CLUSTER in body['error'] and 'Remove node' in body['error']
    assert admin.reached == []


def test_the_node_of_an_unfinished_add_is_refused_too(admin):
    _domain(pending=True)
    r = admin.delete(URL.format(node='node4'), json={'confirm': True})
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_DOMAIN_MEMBER'
    assert admin.reached == []


def test_a_node_outside_every_domain_goes_on_to_the_removal(admin):
    _domain()
    r = admin.delete(URL.format(node='node7'), json={'confirm': True})
    assert r.get_json().get('code') == 'ssh_not_allowed' and len(admin.reached) == 1, r.get_json()


def test_without_any_domain_nothing_changes_for_the_route(admin):
    r = admin.delete(URL.format(node='node2'), json={'confirm': True})
    assert r.get_json().get('code') == 'ssh_not_allowed' and len(admin.reached) == 1


def test_a_database_that_cannot_tell_refuses_503(admin, monkeypatch):
    def broken(*_a, **_k):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(ocfs2_state, 'list_domains', broken)
    r = admin.delete(URL.format(node='node2'), json={'confirm': True})
    assert r.status_code == 503 and r.get_json()['code'] == 'OCFS2_DOMAIN_MEMBER'
    assert admin.reached == []
