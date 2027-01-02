"""Federation: a mirrored account holds here what the tenant and role it is mapped onto give,
and none of the extra permissions of its home.

The receiving site maps a home's tenants and custom roles, and its admin decides what
those become here. An extra permission went past that: the account's own list and the
extra of a tenant override were stored as the home sent them and added to the mapped role,
and a delegate of the home with admin.users may grant them. The denials of the home only
take away and still come along.

MK Jan 2027
"""
import json

from pegaprox.core import federation
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _add_local_user, _db_of, _defaults_out_of_the_config_dir, _fresh_budgets, _map,
    _paired_and_mapped, _pull, _row, _set, at, audits, identity_sides, iid)


def _held(side, name, tenant):
    from pegaprox.utils.rbac import get_user_permissions
    with at(side):
        return set(get_user_permissions(_db_of(side).get_user(name), tenant))


def test_the_extra_permissions_of_the_home_stay_there(identity_sides, audits):
    a, b = identity_sides
    _db_of(b).save_tenant('globex-b', {'name': 'g', 'clusters': ['cg']})
    _add_local_user(a, 'sam', role='viewer', permissions=json.dumps(['vm.delete']),
                    denied_permissions=json.dumps(['vm.console']),
                    tenant_permissions=json.dumps({'globex': {
                        'role': 'viewer', 'extra': ['node.shell'], 'denied': ['vm.start']}}))
    _add_local_user(a, 'puppet', role='viewer', permissions=json.dumps(['vm.delete']))
    _paired_and_mapped(a, b)
    _map(b, a, 'tenant', 'globex', 'globex-b')
    for name in ('sam', 'puppet'):
        row = _row(b, name)
        assert (row['role'], row['enabled'], row['permissions']) == ('viewer', 1, '[]'), name
    row = _row(b, 'sam')
    assert json.loads(row['denied_permissions']) == ['vm.console']
    assert json.loads(row['tenant_permissions']) == {
        'globex-b': {'role': 'viewer', 'denied': ['vm.start']}}
    for tenant in ('default', 'globex-b'):
        held = _held(b, 'sam', tenant)
        assert 'vm.view' in held and not {'vm.delete', 'node.shell'} & held, tenant
    assert 'vm.delete' not in _held(b, 'puppet', 'default')
    # no grant of the home to flag, and none written
    assert not [x for x in audits if x[0] == 'federation.identity_escalated']
    # at its home the account keeps them
    assert json.loads(_row(a, 'sam')['permissions']) == ['vm.delete']
    assert 'vm.delete' in _held(a, 'puppet', 'default')


def test_an_extra_granted_later_at_the_home_does_not_come_along(identity_sides):
    a, b = identity_sides
    _paired_and_mapped(a, b, 'pia')
    _set(a, 'pia', permissions=json.dumps(['node.reboot']),
         tenant_permissions=json.dumps({'default': {'role': 'user', 'extra': ['vm.delete']}}))
    _pull(b, a)
    row = _row(b, 'pia')
    assert row['permissions'] == '[]' and row['enabled'] == 1
    assert json.loads(row['tenant_permissions']) == {'default': {'role': 'user'}}
    assert not {'node.reboot', 'vm.delete'} & _held(b, 'pia', 'default')


def _as_noted_before(side, home):
    """The pull of `home` as a release before the resolve mark noted it: the bare etag."""
    with at(side):
        etag = federation.sync_state()[iid(home)]['etag']
        assert etag.startswith(federation.RESOLVE_MARK)
        conn = _db_of(side).conn
        conn.execute('UPDATE federation_sync_state SET etag = ? WHERE peer = ?',
                     (etag[len(federation.RESOLVE_MARK):], iid(home)))
        conn.commit()


def test_a_mirror_stored_with_extras_loses_them_although_its_home_is_unchanged(identity_sides):
    """A mirror stored while extras still crossed keeps them in its row, and an unchanged
    home answers the etag with 'nothing new': an etag noted under the older rules is no
    shortcut, so the next pull resolves the rows once more."""
    a, b = identity_sides
    _paired_and_mapped(a, b, 'old', 'ok')
    assert _pull(b, a)['unchanged'] is True
    # what an older release left in the row
    _set(b, 'old', permissions=json.dumps(['vm.delete']),
         tenant_permissions=json.dumps({'default': {'role': 'user', 'extra': ['node.shell']}}))
    _as_noted_before(b, a)
    report = _pull(b, a)
    assert report.get('unchanged') is not True and report.get('updated') == 1, report
    row = _row(b, 'old')
    assert row['permissions'] == '[]' and 'extra' not in row['tenant_permissions']
    assert not {'vm.delete', 'node.shell'} & _held(b, 'old', 'default')
    # counterproof: noted under the rules of now, the etag is a shortcut again
    assert _pull(b, a)['unchanged'] is True
