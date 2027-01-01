"""The test login of a re-configure that moves a cluster is offered no node's own root
password (#1136), and what it noted from the new place does not outlive a refusal.

The login runs under the live cluster's id, before the passwords are dropped, where the
address book holds whatever a host of some request reported for the nodes - one that
failed past its login, or one still in flight. A fallback host or a node_endpoints entry
of the body was sent the stored password of the node noted there.
MK Jan 2027
"""
import types
from unittest.mock import MagicMock

import pytest
import requests

import pegaprox.api.clusters as clusters_api
import pegaprox.core.manager as manager_mod
from pegaprox.core import node_creds
from pegaprox.core.manager import PegaProxManager as _RealManager

from test_node_credentials_1136 import (A, B, CID, PW_B, _OldMgr, _fresh, _mgr, _placed,  # noqa: F401
                                        reconfigure, stored)

X = '192.0.2.51'
DOWN = '192.0.2.50'


def test_a_manager_told_to_withhold_offers_no_node_password(stored):
    m = _mgr()
    _placed()
    assert m.api_password_for(B) == PW_B and m.ssh_password_to_offer(B) == PW_B
    m.withhold_node_passwords = True
    assert m.api_password_for(B) == 'cluster-pw' and m.ssh_password_to_offer(B) == 'cluster-pw'
    assert m._step_password(B, 'cluster-pw') == 'cluster-pw'
    m.withhold_node_passwords = frozenset({'pve2'})
    assert m.api_password_for(B) == 'cluster-pw'
    m.withhold_node_passwords = frozenset({'pve1'})
    assert m.api_password_for(B) == PW_B


def test_a_manager_told_to_withhold_keeps_no_address_for_those_nodes(stored):
    """The address kept with a node's password finds the node after a restart. One that
    the test login of a re-configure resolved is the word of the place it tests."""
    m = _mgr()
    m._is_node_blocked = lambda n: (False, 0)
    m._reset_node_failures = m._register_node_failure = lambda n: None
    m._get_node_ip_impl = lambda n: {'pve2': X, 'pve3': DOWN}[n]

    m.withhold_node_passwords = frozenset({'pve2'})
    assert m._get_node_ip('pve2') == X
    m.withhold_node_passwords = True
    assert m._get_node_ip('pve3') == DOWN
    rows = {r['node']: r for r in stored.list_node_credentials(CID)}
    assert rows['pve2']['address'] in ('', None) and rows['pve3']['address'] in ('', None)
    # a node it does not withhold keeps its address, as on any resolution
    m.withhold_node_passwords = frozenset({'pve2'})
    assert m._get_node_ip('pve3') == DOWN
    assert {r['node']: r for r in stored.list_node_credentials(CID)}['pve3']['address'] == DOWN


@pytest.fixture
def logins(monkeypatch):
    """The route runs the production manager. Every login it makes is noted as (host,
    password) in .posts; nobody answers at the addresses in .down."""
    seen = types.SimpleNamespace(posts=[], down={DOWN})

    class _Session:
        def __init__(self):
            self.verify, self.headers, self.cookies = False, {}, MagicMock()

        def mount(self, *a, **k):
            pass

        def close(self):
            pass

        def get(self, url, **kw):
            return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': []})

        def post(self, url, data=None, **kw):
            host = url.split('//')[1].split(':')[0]
            seen.posts.append((host, data['password']))
            if host in seen.down:
                raise requests.exceptions.ConnectionError('down')
            return types.SimpleNamespace(status_code=200, text='', json=lambda: {
                'data': {'ticket': 'PVE:t', 'CSRFPreventionToken': 'c'}})

    monkeypatch.setattr(manager_mod.requests, 'Session', _Session)
    monkeypatch.setattr(_RealManager, '_try_create_api_token', lambda self, *a, **k: None)
    monkeypatch.setattr(_RealManager, '_auto_discover_fallback_hosts', lambda self, *a, **k: None)
    monkeypatch.setattr(_RealManager, 'start', lambda self: None)
    monkeypatch.setattr(manager_mod, 'PegaProxManager', _RealManager)
    return seen


def test_a_fallback_host_of_a_move_is_sent_the_typed_password(reconfigure, logins, db):
    node_creds.note_address(CID, 'pve2', X)

    r = reconfigure(host=DOWN, fallback_hosts=[X])
    assert r.status_code == 200, r.data
    assert logins.posts == [(DOWN, 'new-cluster-pw'), (X, 'new-cluster-pw')]
    assert r.get_json()['node_passwords_cleared'] == ['pve2']
    assert db.node_credential_secrets(CID) == {}
    # the cluster's manager from now on offers a node password entered after the move
    assert clusters_api.cluster_managers[CID].withhold_node_passwords == frozenset()


def test_a_node_endpoint_of_a_move_is_sent_the_typed_password(reconfigure, logins, db):
    r = reconfigure(host=DOWN, fallback_hosts=[], node_endpoints={'pve2': {'host': X}})
    assert r.status_code == 200, r.data
    assert (X, PW_B) not in logins.posts and (X, 'new-cluster-pw') in logins.posts
    assert db.node_credential_secrets(CID) == {}


def test_at_the_same_endpoint_a_fallback_node_still_gets_its_own(reconfigure, logins, db):
    """The other side: nothing moves, the fallback host is one of the cluster's nodes and
    is logged in to with its own password, like on any other connect."""
    logins.down = {A}
    _placed()

    r = reconfigure()
    assert r.status_code == 200, r.data
    assert logins.posts == [(A, 'new-cluster-pw'), (B, PW_B)]
    assert db.node_credential_secrets(CID) == {'pve2': PW_B}
    assert clusters_api.cluster_managers[CID].api_password_for(B) == PW_B


def test_a_move_that_fails_its_login_leaves_nothing_noted(reconfigure, logins, db, monkeypatch):
    def fails(self):
        node_creds.note_address(CID, 'pve2', X)
        return False
    monkeypatch.setattr(_RealManager, 'connect_to_proxmox', fails)

    r = reconfigure(host=X, fallback_hosts=[])
    assert r.status_code == 400, r.data
    assert node_creds.nodes_at(CID, X) == set()
    assert db.node_credential_secrets(CID) == {'pve2': PW_B}


def test_a_move_refused_after_its_login_leaves_nothing_noted(reconfigure, logins, db, monkeypatch):
    def changed_meanwhile(self):
        node_creds.note_address(CID, 'pve2', X)
        clusters_api.cluster_managers[CID] = _OldMgr()
        return True
    monkeypatch.setattr(_RealManager, 'connect_to_proxmox', changed_meanwhile)

    r = reconfigure(host=X, fallback_hosts=[])
    assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED'
    assert node_creds.nodes_at(CID, X) == set()
    assert db.node_credential_secrets(CID) == {'pve2': PW_B}


@pytest.mark.parametrize('key', ['ssh_port', 'api_port'])
@pytest.mark.parametrize('value', [float('inf'), 0, 70000, 'x'])
def test_a_port_that_is_none_is_a_400_before_any_login(reconfigure, logins, db, key, value):
    r = reconfigure(host=X, fallback_hosts=[], **{key: value})
    assert r.status_code == 400, r.data
    assert 'port' in r.get_json()['error']
    assert logins.posts == []
    assert db.node_credential_secrets(CID) == {'pve2': PW_B}
