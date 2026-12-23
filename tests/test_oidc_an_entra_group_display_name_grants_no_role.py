"""The display name of an Entra group grants no role.

Graph lists a user's groups with their object id and their display name, and the OIDC
role mapping (oidc_admin_group_id, oidc_user_group_id, oidc_viewer_group_id and the group
mappings by group_id or group_dn) matched either. A display name is not unique: in plenty
of Entra tenants any user may create a security group, and one named like a mapping got
that mapping's role, admin included. That match only logged a warning. Now:

  * a group that comes with an object id is matched by that id alone, for the built-in
    groups and the mappings, its role, tenant and permissions alike
  * a mapping that would have matched by display name only is said once per sign-in, as
    one warning that it granted nothing and that the mapping has to name the object id

What still holds:
  * a mapping that names the object id maps, from Graph or from the ID token's groups claim
  * a generic provider's groups come as plain strings, the name is the identifier there,
    and they map by it as before
  * LDAP is not touched: a group DN still maps there

MK Dec 2026
"""
import logging

import pytest

from pegaprox.models.permissions import ROLE_ADMIN, ROLE_USER, ROLE_VIEWER
from pegaprox.utils.oidc import oidc_map_groups_to_role
from tests.test_ldap_ca_certificate import ADMINS, directory, ldap_settings, pki  # noqa: F401

REAL = '0f8fad5b-d9cb-469f-a165-70867728950e'      # the group the admin meant
SQUAT = '9a1c4c1e-3b7a-4a55-9d3e-2c5b1f0e7d11'     # one a user made with the same name
NAME = 'Infra Admins'
SAID = 'granted nothing'


def _cfg(**over):
    cfg = {'provider': 'entra', 'default_role': ROLE_VIEWER, 'admin_group_id': '',
           'user_group_id': '', 'viewer_group_id': '', 'group_mappings': []}
    cfg.update(over)
    return cfg


def _squat(name=NAME):
    return [{'id': SQUAT, 'name': name}]


def _said(caplog):
    return [r.getMessage() for r in caplog.records
            if r.levelno == logging.WARNING and SAID in r.getMessage()]


# --- the display name maps nothing ----------------------------------------------------------

@pytest.mark.parametrize('key,role', [('admin_group_id', ROLE_ADMIN), ('user_group_id', ROLE_USER)])
def test_a_built_in_group_named_by_display_name_grants_nothing(caplog, key, role):
    with caplog.at_level(logging.WARNING):
        out = oidc_map_groups_to_role(_cfg(default_role='guest', **{key: NAME}), _squat(),
                                      groups_complete=True)
    assert out['role'] == 'guest', f'a group named {NAME!r} by anyone got {out["role"]}'
    said = _said(caplog)
    assert len(said) == 1 and f'oidc_{key}' in said[0] and 'object id' in said[0], caplog.text


@pytest.mark.parametrize('field', ['group_id', 'group_dn'])
def test_a_mapping_named_by_display_name_grants_nothing(caplog, field):
    cfg = _cfg(group_mappings=[{field: NAME, 'role': ROLE_ADMIN, 'tenant': 'lab',
                                'tenant_role': 'admin', 'permissions': ['vm.create']}])
    with caplog.at_level(logging.WARNING):
        out = oidc_map_groups_to_role(cfg, _squat(), groups_complete=True)
    assert (out['role'], out['tenant'], out['permissions'], out['tenant_permissions']) == \
        (ROLE_VIEWER, '', [], {}), out
    said = _said(caplog)
    assert len(said) == 1 and 'infra admins' in said[0] and 'role admin' in said[0], caplog.text
    assert 'object id' in said[0]


def test_the_name_is_matched_in_any_case_and_still_grants_nothing():
    cfg = _cfg(group_mappings=[{'group_id': 'INFRA admins', 'role': ROLE_ADMIN}])
    assert oidc_map_groups_to_role(cfg, _squat('  infra ADMINS '))['role'] == ROLE_VIEWER


def test_several_name_only_mappings_are_said_in_one_line(caplog):
    cfg = _cfg(admin_group_id=NAME, group_mappings=[{'group_id': 'Ops', 'role': ROLE_USER},
                                                     {'group_dn': 'Lab', 'role': 'lab-operator'}])
    groups = _squat() + [{'id': 'a1111111-1111-1111-1111-111111111111', 'name': 'Ops'},
                         {'id': 'b2222222-2222-2222-2222-222222222222', 'name': 'Lab'}]
    with caplog.at_level(logging.WARNING):
        out = oidc_map_groups_to_role(cfg, groups)
    assert out['role'] == ROLE_VIEWER
    said = _said(caplog)
    assert len(said) == 1, said
    for part in ("oidc_admin_group_id 'infra admins'", "'ops' (role user)", "'lab' (role lab-operator)"):
        assert part in said[0], said[0]


def test_a_squatted_name_does_not_beat_a_real_lower_match():
    """The user is in a real group mapped to user by id and in a squatted one named like
    the admin mapping: the id match decides, the name adds nothing on top."""
    cfg = _cfg(group_mappings=[{'group_id': NAME, 'role': ROLE_ADMIN},
                               {'group_id': REAL, 'role': ROLE_USER}])
    out = oidc_map_groups_to_role(cfg, _squat() + [{'id': REAL, 'name': 'Staff'}])
    assert out['role'] == ROLE_USER


# --- what still maps ------------------------------------------------------------------------

@pytest.mark.parametrize('cfg', [
    _cfg(admin_group_id=REAL),
    _cfg(group_mappings=[{'group_id': REAL, 'role': ROLE_ADMIN}]),
    _cfg(group_mappings=[{'group_dn': REAL.upper(), 'role': ROLE_ADMIN}]),
], ids=['built-in', 'mapping', 'mapping-by-group_dn'])
def test_an_entra_group_named_by_its_object_id_still_maps(caplog, cfg):
    with caplog.at_level(logging.WARNING):
        out = oidc_map_groups_to_role(cfg, [{'id': REAL, 'name': NAME}], groups_complete=True)
    assert out['role'] == ROLE_ADMIN and out['_authoritative'] is True
    assert not _said(caplog), caplog.text


def test_an_object_id_from_the_id_token_still_maps():
    out = oidc_map_groups_to_role(_cfg(group_mappings=[{'group_id': REAL, 'role': ROLE_USER}]),
                                  [], {'groups': [REAL]})
    assert out['role'] == ROLE_USER


def test_a_generic_providers_group_name_still_maps(caplog):
    """No Graph and no ids: the signed token's groups claim names the groups, and that
    name is what the admin maps."""
    cfg = _cfg(provider='generic', admin_group_id='pp-admins',
               group_mappings=[{'group_id': '/ops/lab', 'role': 'lab-operator', 'tenant': 'lab'}])
    with caplog.at_level(logging.WARNING):
        out = oidc_map_groups_to_role(cfg, [], {'groups': ['pp-admins', '/ops/lab']})
    assert (out['role'], out['tenant']) == (ROLE_ADMIN, 'lab')
    assert not _said(caplog), caplog.text


def test_a_group_handed_in_as_a_string_still_maps_by_it():
    cfg = _cfg(provider='generic', group_mappings=[{'group_id': 'Operators', 'role': ROLE_USER}])
    assert oidc_map_groups_to_role(cfg, ['operators'])['role'] == ROLE_USER


def test_an_ldap_group_dn_still_maps(db, directory, pki):
    """LDAP has a mapping of its own (utils/ldap.py), by the DN the directory answers."""
    from pegaprox.utils.ldap import ldap_authenticate
    d = directory(False)
    ldap_settings(db, d, ca=pki['ca'])
    db.save_server_setting('ldap_admin_group', '')
    db.save_server_setting('ldap_group_mappings', [{'group_dn': ADMINS.lower(), 'role': ROLE_ADMIN}])
    res = ldap_authenticate('jdoe', 'user-pw')
    assert res.get('success') and res['role'] == ROLE_ADMIN, res
