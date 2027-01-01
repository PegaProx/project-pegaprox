"""A mirrored account acts at the other site in the tenant mapped from the one it acts in
at its home, not from the one it is stored in.

A custom role one tenant defines confines its holder to that tenant at the home, also
when the account is stored in the default tenant (rbac._tenant_defining_role). The home
sent the stored tenant, and the member mapped tenant and role apart: such an account, and
an administrator's token drawn with such a role, sat in the member's default tenant with
a role that names no tenant there, and held every tenant's clusters. Custom roles stay at
home, so the home says which tenant each account and token acts in.
MK Jan 2027
"""
import json

from pegaprox.core import federation
from test_federation import (_add_local_user, _add_role, _add_token, _db_of,  # noqa: F401
                             _defaults_out_of_the_config_dir, _fresh_budgets, _map, _map_rows,
                             _paired_and_mapped, _row, _set, _sync, _token_row, identity_sides)


def test_an_account_comes_in_the_tenant_it_acts_in_at_its_home(identity_sides):
    """A custom role that one tenant defines confines its holder to that tenant at the
    home, also when the account is stored in the default tenant
    (rbac._tenant_defining_role). Such an account is mirrored as one of that tenant. Taken
    as one of the default tenant, with a mapped role that names no tenant here, it would
    hold the clusters of all tenants of this instance."""
    a, b = identity_sides
    _db_of(b).save_tenant('acme-b', {'name': 'acme-b', 'clusters': ['c-acme']})
    _add_role(a, 'operator', tenant='acme')
    _add_role(a, 'support')
    _add_local_user(a, 'otto', role='operator', tenant='acme')
    _add_local_user(a, 'olga', role='operator')
    _add_local_user(a, 'uwe', role='user', tenant_permissions=json.dumps(
        {'default': {'role': 'operator', 'denied': ['vm.stop']}}))
    _add_local_user(a, 'sam', role='support')
    _add_local_user(a, 'root', role='admin')
    _add_token(a, 'pgx_olga', 'olga', role='operator')
    _add_token(a, 'pgx_root_acme', 'root', role='operator')
    _add_token(a, 'pgx_root_plain', 'root', role='viewer')
    _paired_and_mapped(a, b)
    _map(b, a, 'tenant', 'acme', 'acme-b')
    rows = _map_rows(b, a)
    assert rows[('tenant', 'default')] == ('default', 2)
    assert rows[('tenant', 'acme')] == ('acme-b', 3)
    report = _map(b, a, 'role', 'operator', 'user')['report']
    for name in ('otto', 'olga'):
        row = _row(b, name)
        assert (row['tenant'], row['role'], row['enabled']) == ('acme-b', 'user', 1), name
    # an account moved by an override keeps it: keyed by the stored tenant at the home, it
    # is the one in force where the account acts
    row = _row(b, 'uwe')
    assert (row['tenant'], row['role'], row['enabled']) == ('acme-b', 'user', 1)
    assert json.loads(row['tenant_permissions']) == {
        'acme-b': {'role': 'user', 'denied': ['vm.stop']}}
    # a token is held in its owner's tenant here, so an administrator's token that the
    # home confines to a tenant not the owner's by its role stays at the home
    assert _token_row(b, 'pgx_olga')['role'] == 'user'
    assert _token_row(b, 'pgx_root_acme') is None
    assert any('another tenant' in c for c in report['conflicts'])
    assert _token_row(b, 'pgx_root_plain')['role'] == 'viewer'
    # counterproof: the holder of a global role is not moved, it stays in the default tenant
    _map(b, a, 'role', 'support', 'viewer')
    row = _row(b, 'sam')
    assert (row['tenant'], row['role'], row['enabled']) == ('default', 'viewer', 1)
    # an override keyed by the tenant the role puts an account in is dormant at the home,
    # and must not become the account's own override here
    _set(a, 'olga', tenant_permissions=json.dumps({'acme': {'role': 'admin'}}))
    _sync(b)
    row = _row(b, 'olga')
    assert (row['tenant'], row['enabled']) == (federation.QUARANTINE, 0)
    _set(a, 'olga', tenant_permissions='{}')
    _sync(b)
    assert (_row(b, 'olga')['tenant'], _row(b, 'olga')['enabled']) == ('acme-b', 1)
    # once two tenants define a role of that name its holder has nothing at the home: it
    # is quarantined, and the quarantine is not a tenant anybody can map
    _add_role(a, 'operator', tenant='beta')
    _sync(b)
    for name in ('olga', 'uwe'):
        row = _row(b, name)
        assert (row['tenant'], row['enabled']) == (federation.QUARANTINE, 0), name
    assert not [value for _kind, value in _map_rows(b, a) if federation.QUARANTINE in value]
    row = _row(b, 'otto')
    assert (row['tenant'], row['role'], row['enabled']) == ('acme-b', 'user', 1)
