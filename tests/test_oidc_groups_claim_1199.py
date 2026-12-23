# The ID-token claim that carries OIDC groups (#1199).
#
# An IdP may reserve the standard `groups` claim (Okta does), so an install issues
# PegaProx memberships under another name and patched the source after every update.
# Settings > OIDC now has a "Groups claim" field, default `groups`:
#
#   a) the configured name is exact and case-sensitive; with a custom name there is no
#      fallback to `groups`
#   b) it drives role mappings, the stored directory groups, the authoritative check and
#      the overage (_claim_names) handling alike
#   c) blank keeps the old behaviour, and Entra Graph group fetching is unchanged
#
# Harness note: oidc_map_groups_to_role() is pure (no DB, no network), so no fixtures;
# the settings round-trip uses the same admin fixture as test_oidc_username_claim_1149.py.

import pytest

from pegaprox.utils import oidc
from pegaprox.utils.oidc import oidc_map_groups_to_role
from tests.conftest import _seed_user


def _cfg(**over):
    cfg = {
        'default_role': 'viewer',
        'admin_group_id': '',
        'user_group_id': '',
        'viewer_group_id': '',
        'group_mappings': [],
    }
    cfg.update(over)
    return cfg


# --- a) which claim is read ---------------------------------------------------------------

def test_the_standard_groups_claim_is_read_by_default():
    m = oidc_map_groups_to_role(_cfg(), [], {'groups': ['lab']})
    assert m['groups'] == ['lab']
    assert m['_authoritative'] is True


def test_a_configured_claim_replaces_the_standard_one():
    m = oidc_map_groups_to_role(_cfg(groups_claim='groups_proxmox'), [],
                                {'groups': ['reserved'], 'groups_proxmox': ['lab']})
    assert m['groups'] == ['lab']
    assert m['_authoritative'] is True


def test_no_fallback_when_the_configured_claim_is_absent():
    m = oidc_map_groups_to_role(_cfg(groups_claim='groups_proxmox'), [], {'groups': ['lab']})
    assert m['groups'] == []
    assert m['_authoritative'] is False      # nothing may be revoked from it


def test_the_claim_name_is_case_sensitive():
    m = oidc_map_groups_to_role(_cfg(groups_claim='Groups'), [], {'groups': ['lab']})
    assert m['groups'] == []
    assert m['_authoritative'] is False


# --- b) completeness follows the configured name; any overage marker blocks revocation ---

def test_a_claim_value_that_yields_no_groups_is_not_authoritative():
    # A dict/int/null claim value is dropped by the group loop, so it must never decide a
    # revocation: authoritative with an empty list would wipe role, perms and groups.
    for value in ({'a': 1}, 5, None):
        claims = {'groups_proxmox': value}
        m = oidc_map_groups_to_role(_cfg(groups_claim='groups_proxmox'), [], claims)
        assert m['_authoritative'] is False, value


def test_an_empty_configured_claim_is_authoritative():
    m = oidc_map_groups_to_role(_cfg(groups_claim='groups_proxmox'), [], {'groups_proxmox': []})
    assert m['_authoritative'] is True       # an explicit empty list means no groups


def test_the_overage_marker_follows_the_configured_claim():
    claims = {'groups_proxmox': ['lab'], '_claim_names': {'groups_proxmox': 'src1'}}
    m = oidc_map_groups_to_role(_cfg(groups_claim='groups_proxmox'), [], claims)
    assert m['_authoritative'] is False      # truncated: grant, never revoke
    assert m['groups'] == ['lab']


def test_any_overage_marker_makes_the_login_non_authoritative():
    # Entra keys _claim_names by the claim it truncated, which need not be the configured
    # one: a marker under the standard name must also block a revocation.
    claims = {'groups_proxmox': ['lab'], '_claim_names': {'groups': 'src1'}}
    m = oidc_map_groups_to_role(_cfg(groups_claim='groups_proxmox'), [], claims)
    assert m['_authoritative'] is False
    assert m['groups'] == ['lab']           # still grants


def test_the_configured_claim_maps_a_group_to_its_role():
    cfg = _cfg(groups_claim='groups_proxmox', admin_group_id='admins')
    m = oidc_map_groups_to_role(cfg, [], {'groups_proxmox': ['admins']})
    assert m['role'] == 'admin'


def test_a_string_claim_counts_as_one_group():
    m = oidc_map_groups_to_role(_cfg(groups_claim='groups_proxmox'), [],
                                {'groups_proxmox': 'lab'})
    assert m['groups'] == ['lab']


# --- c) the setting round-trip -------------------------------------------------------------

@pytest.fixture
def admin(api, db):
    return api.as_user(_seed_user(db, 'root', role='admin'))


def test_the_claim_is_saved_and_read_back(admin):
    r = admin.post('/api/settings/server', json={'oidc_groups_claim': 'groups_proxmox'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert admin.get('/api/settings/server').get_json()['oidc_groups_claim'] == 'groups_proxmox'
    assert oidc.get_oidc_settings()['groups_claim'] == 'groups_proxmox'


def test_blank_restores_the_standard_claim(admin):
    admin.post('/api/settings/server', json={'oidc_groups_claim': 'groups_proxmox'})
    r = admin.post('/api/settings/server', json={'oidc_groups_claim': '  '})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert admin.get('/api/settings/server').get_json()['oidc_groups_claim'] == ''
    assert oidc.get_oidc_settings()['groups_claim'] == 'groups'


# --- review round: which name may be the groups claim, and which marker is an overage ------

@pytest.mark.parametrize('name', ['name', 'preferred_username', 'email', 'Email', 'nickname', 'sub',
                                  'upn', '_claim_names', 'with space', 'x' * 257, 'grp;rm'])
def test_a_claim_that_names_the_person_or_the_token_is_refused(admin, name):
    # a user who sets their own display name at the provider would hold any group's role
    before = admin.get('/api/settings/server').get_json().get('oidc_groups_claim')
    r = admin.post('/api/settings/server', json={'oidc_groups_claim': name})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert admin.get('/api/settings/server').get_json().get('oidc_groups_claim') == before


@pytest.mark.parametrize('name', ['groups_proxmox', 'https://example.org/claims/groups', 'roles', 'groups'])
def test_a_claim_of_groups_is_taken(admin, name):
    r = admin.post('/api/settings/server', json={'oidc_groups_claim': name})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert oidc.get_oidc_settings()['groups_claim'] == name


def test_a_stored_name_a_save_refuses_is_not_read(admin, db):
    # an older version or a restored backup may hold one
    db.save_server_setting('oidc_groups_claim', 'preferred_username')
    assert oidc.get_oidc_settings()['groups_claim'] == 'groups'


def test_a_marker_of_another_claim_is_no_groups_overage():
    # with any marker counting, a provider that keeps an address elsewhere would never
    # let a login take a group away again
    claims = {'groups': ['lab'], '_claim_names': {'address': 'src1'}}
    m = oidc_map_groups_to_role(_cfg(), [], claims)
    assert m['_authoritative'] is True and m['groups'] == ['lab']


def test_the_change_of_the_claim_is_in_the_audit_line(admin, db):
    admin.post('/api/settings/server', json={'oidc_groups_claim': 'groups_proxmox'})
    rows = db.conn.execute("SELECT details FROM audit_log WHERE action = 'settings.oidc' "
                           "ORDER BY rowid DESC LIMIT 1").fetchall()
    assert rows and 'groups_claim=groups->groups_proxmox' in rows[0][0], rows


def test_a_marker_that_is_no_object_is_an_overage_too():
    for marker in (['groups'], 'groups', 1):
        m = oidc_map_groups_to_role(_cfg(), [], {'groups': ['lab'], '_claim_names': marker})
        assert m['_authoritative'] is False, marker
        assert m['groups'] == ['lab']


def test_the_members_of_the_claim_are_read_one_way_for_the_match_and_the_stored_groups():
    # a bool, null or float is no group: as text ('true', 'none', '5.0') it met a mapping
    # of that name without being stored; an object counts by its id for both
    claims = {'groups': [True, None, 5.0, {'id': 'ops'}, 7, ' lab ']}
    m = oidc_map_groups_to_role(_cfg(admin_group_id='true', user_group_id='ops'), [], claims)
    assert m['groups'] == ['ops', '7', 'lab']
    assert m['role'] == 'user'
    for name in ('true', 'none', '5.0'):
        m = oidc_map_groups_to_role(_cfg(admin_group_id=name), [], claims)
        assert m['role'] == 'viewer', name
