"""The IP allow list of a site and the signed calls of the other members of its federation.

A member's calls to /api/federation/peer/ (the relay, uploads, live updates, the identity
pulls, the sign-ins at the home) carry a signature over the whole call, as the calls of an HA
group do: the allow list lets them through as it lets those through, and a block list entry
still refuses them. Listing a member's address instead opened the whole UI and API to it.
The join has no member credential yet and stays behind the list; a call whose signature
does not check out is refused as before.

MK Dec 2026
"""
import pytest

from pegaprox.api import settings as settings_api
from pegaprox.core import federation
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _defaults_out_of_the_config_dir, _fresh_budgets,
    Side, _code, _join, _wire, at, iid)

LISTED = '10.9.9.9'


@pytest.fixture
def allow_list(monkeypatch):
    monkeypatch.setattr(settings_api, '_ip_whitelist_enabled', True)
    monkeypatch.setattr(settings_api, '_ip_whitelist', {LISTED})
    monkeypatch.setattr(settings_api, '_ip_blacklist', set())
    return settings_api


@pytest.mark.parametrize('path', ['/api/federation/peer/relay', '/api/federation/peer/relay/upload',
                                  '/api/federation/peer/relay/stream',
                                  '/api/federation/peer/identities',
                                  '/api/federation/peer/sign-in',
                                  '/api/federation/peer/status'])
def test_a_signed_member_call_passes_the_allow_list(allow_list, path):
    assert settings_api.ip_lists_pass('192.0.2.5', path, lambda: True)[0] is True
    # a call that is no member's stays out
    assert settings_api.ip_lists_pass('192.0.2.5', path, lambda: False)[0] is False


def test_the_join_stays_behind_the_list(allow_list):
    assert settings_api.ip_lists_pass('192.0.2.5', '/api/federation/peer/join',
                                      lambda: True)[0] is False


def test_a_block_list_entry_still_refuses_a_member(allow_list, monkeypatch):
    monkeypatch.setattr(settings_api, '_ip_blacklist', {'192.0.2.5'})
    assert settings_api.ip_lists_pass('192.0.2.5', '/api/federation/peer/relay',
                                      lambda: True)[0] is False


def test_the_ui_and_the_api_stay_behind_the_list(allow_list):
    for path in ('/api/federation/status', '/api/federation/linked', '/api/clusters'):
        assert settings_api.ip_lists_pass('192.0.2.5', path, lambda: True)[0] is False


def test_a_member_reaches_a_site_whose_allow_list_does_not_name_it(tmp_path, monkeypatch):
    """End to end: b's signed call reaches a although a lists another address only; an
    unsigned call from the same address is refused by the list, before the route."""
    a, b = Side(tmp_path, 'a'), Side(tmp_path, 'b')
    a.app.before_request(settings_api.check_ip_whitelist)
    _wire([a, b])
    _join(b, _code(a))
    monkeypatch.setattr(settings_api, '_ip_whitelist_enabled', True)
    monkeypatch.setattr(settings_api, '_ip_whitelist', {LISTED})
    monkeypatch.setattr(settings_api, '_ip_blacklist', set())
    with at(b):
        status, body, _h = federation.call_peer(iid(a), 'GET', federation.STATUS_PATH)
    assert status == 200 and body['instance_id'] == iid(a)
    with at(a):
        resp = a.client.get(federation.STATUS_PATH)
    assert resp.status_code == 403 and resp.get_json()['error'] == 'Access denied'
