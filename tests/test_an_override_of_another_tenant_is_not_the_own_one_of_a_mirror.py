"""Federation: where two tenants of a home are mapped onto one here, an account's override for
the other tenant does not become the override of its own tenant.

The override keyed by an account's own tenant is its role wherever no tenant is named
(rbac.get_user_permissions), so every route gate reads it. At the home, a viewer of hq with
admin in lab stays a viewer of hq. Here, with hq and lab both mapped onto one tenant, the
lab override landed under the account's own tenant and it acted as admin there.

MK Jan 2027
"""
import json

from pegaprox.core import federation
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _add_local_user, _db_of, _defaults_out_of_the_config_dir, _fresh_budgets, _live_sessions,
    _map, _pair_with_identities, _pull, _row, _session_of, at, identity_sides, iid, sessions)


def _held(side, name, tenant=None):
    from pegaprox.utils.rbac import get_user_permissions
    with at(side):
        return set(get_user_permissions(_db_of(side).get_user(name), tenant))


def _accounts(a, b):
    for tenant in ('berliners', 'lab-b'):
        _db_of(b).save_tenant(tenant, {'name': tenant, 'clusters': []})
    _add_local_user(a, 'carol', role='viewer', tenant='hq',
                    tenant_permissions=json.dumps({'lab': {'role': 'admin'}}))
    _add_local_user(a, 'vera', role='viewer', tenant='hq')
    # the home states the same for both tenants: merging them here changes nothing for dora
    _add_local_user(a, 'dora', role='viewer', tenant='hq',
                    tenant_permissions=json.dumps({'lab': {'role': 'user'},
                                                   'hq': {'role': 'user'}}))
    _pair_with_identities(a, b)
    _map(b, a, 'tenant', 'hq', 'berliners')


def test_two_tenants_mapped_onto_one_quarantine_the_override_of_the_other(identity_sides, sessions):
    a, b = identity_sides
    _accounts(a, b)
    _map(b, a, 'tenant', 'lab', 'lab-b')
    assert _row(b, 'carol')['enabled'] == 1
    _session_of(b, 'carol', sessions)
    _map(b, a, 'tenant', 'lab', 'berliners')
    row = _row(b, 'carol')
    assert (row['tenant'], row['role'], row['enabled']) == (federation.QUARANTINE,
                                                             federation.QUARANTINE, 0)
    assert row['tenant_permissions'] == '{}'
    assert _live_sessions(sessions, 'carol') == []
    assert 'vm.delete' not in _held(b, 'carol')
    # an account without an override, and one whose home said the same for both, stay
    row = _row(b, 'vera')
    assert (row['tenant'], row['role'], row['enabled']) == ('berliners', 'viewer', 1)
    row = _row(b, 'dora')
    assert (row['tenant'], row['role'], row['enabled']) == ('berliners', 'viewer', 1)
    assert json.loads(row['tenant_permissions']) == {'berliners': {'role': 'user'}}


def test_mapped_apart_the_override_stays_with_the_other_tenant(identity_sides):
    """Counterproof: lab onto a tenant of its own, the override travels and keeps away
    from carol's own tenant."""
    a, b = identity_sides
    _accounts(a, b)
    _map(b, a, 'tenant', 'lab', 'lab-b')
    row = _row(b, 'carol')
    assert (row['tenant'], row['role'], row['enabled']) == ('berliners', 'viewer', 1)
    assert json.loads(row['tenant_permissions']) == {'lab-b': {'role': 'admin'}}
    assert 'vm.delete' not in _held(b, 'carol')
    assert 'vm.delete' in _held(b, 'carol', 'lab-b')


def test_at_the_home_the_override_of_the_other_tenant_leaves_the_role_alone(identity_sides):
    a, b = identity_sides
    _accounts(a, b)
    assert 'vm.delete' not in _held(a, 'carol')
    assert 'vm.delete' in _held(a, 'carol', 'lab')
    assert _pull(b, a) is not None


def test_a_mirror_raised_before_is_quarantined_at_the_next_pull(identity_sides, sessions):
    """A mirror an older release stored with the other tenant's override as its own keeps
    it while its home stays unchanged, unless the etag noted then is no shortcut."""
    a, b = identity_sides
    _accounts(a, b)
    _map(b, a, 'tenant', 'lab', 'lab-b')
    home = iid(a)
    # what an older release left: lab mapped onto berliners as well, carol raised there,
    # and the pull noted by the bare etag of the home
    conn = _db_of(b).conn
    conn.execute("UPDATE federation_identity_map SET local_value = 'berliners' WHERE home = ? "
                 "AND kind = 'tenant' AND home_value = 'lab'", (home,))
    conn.execute('UPDATE users SET tenant_permissions = ? WHERE username = ?',
                 (json.dumps({'berliners': {'role': 'admin'}}), 'carol'))
    with at(b):
        etag = federation.sync_state()[home]['etag']
    conn.execute('UPDATE federation_sync_state SET etag = ? WHERE peer = ?',
                 (etag[len(federation.RESOLVE_MARK):], home))
    conn.commit()
    _session_of(b, 'carol', sessions)
    _pull(b, a)
    row = _row(b, 'carol')
    assert (row['tenant'], row['enabled']) == (federation.QUARANTINE, 0)
    assert _live_sessions(sessions, 'carol') == []
