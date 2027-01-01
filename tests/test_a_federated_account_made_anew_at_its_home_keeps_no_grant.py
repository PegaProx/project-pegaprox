"""An account its home deletes and creates anew under the same name between two pulls
keeps nothing that was granted to its predecessor at the mirror site.

A snapshot says what the home holds now, not what happened there, and the mirror was
matched by username alone: the new account was updated in place and walked into the old
one's VM ACLs, pool grants and sessions. Only created_at, written once and kept by every
save, tells the two apart.
MK Jan 2027
"""
from test_federation import (_add_local_user, _defaults_out_of_the_config_dir,  # noqa: F401
                             _fresh_budgets, _live_sessions, _paired_and_mapped, _pull, _row,
                             _session_of, _set, identity_sides, iid, sessions)


def _granted(side, name):
    return any(name in acl['users'] for acl in side.db.get_all_vm_acls().get('c1', {}).values())


def test_an_account_made_anew_comes_in_as_new_and_an_edited_one_keeps_its_grants(identity_sides,
                                                                                  sessions):
    a, b = identity_sides
    _add_local_user(a, 'pat', role='user', created_at='2026-11-02T09:00:00.000001')
    _add_local_user(a, 'kim', role='user', created_at='2026-11-02T09:00:00.000002')
    _paired_and_mapped(a, b)
    b.db.save_vm_acl('c1', '100', {'users': ['pat'], 'inherit_role': True, 'permissions': []})
    b.db.save_vm_acl('c1', '101', {'users': ['kim'], 'inherit_role': True, 'permissions': []})
    b.db.save_pool_permission('c1', 'pool1', 'user', 'pat', ['vm.view'])
    for name in ('pat', 'kim'):
        _session_of(b, name, sessions)

    _add_local_user(a, 'pat', hash_='h2', role='user', created_at='2026-11-02T09:05:00.000003')
    _set(a, 'kim', email='kim@example.org')
    report = _pull(b, a)

    assert (report['deleted'], report['applied'], report['updated']) == (1, 1, 1), report
    row = _row(b, 'pat')
    assert row['password_hash'] == 'h2' and row['fed_home'] == iid(a)
    assert row['created_at'] == '2026-11-02T09:05:00.000003'
    assert not _granted(b, 'pat') and b.db.get_user_pool_clusters('pat', []) == []
    assert _live_sessions(sessions, 'pat') == []
    assert _granted(b, 'kim') and len(_live_sessions(sessions, 'kim')) == 1


def test_from_then_on_it_is_one_account(identity_sides, sessions):
    a, b = identity_sides
    _add_local_user(a, 'pat', role='user', created_at='2026-11-02T09:00:00.000001')
    _paired_and_mapped(a, b)
    _add_local_user(a, 'pat', hash_='h2', role='user', created_at='2026-11-02T09:05:00.000003')
    assert _pull(b, a)['deleted'] == 1

    b.db.save_vm_acl('c1', '100', {'users': ['pat'], 'inherit_role': True, 'permissions': []})
    _set(a, 'pat', email='pat@example.org')
    report = _pull(b, a)
    assert (report['deleted'], report['updated']) == (0, 1), report
    assert _granted(b, 'pat')


def test_a_local_account_of_the_same_name_is_not_touched(identity_sides):
    """Only a mirror of that same home is dropped; a name held locally stays a conflict."""
    a, b = identity_sides
    _add_local_user(a, 'lou', role='user', created_at='2026-11-02T09:00:00.000001')
    _add_local_user(b, 'lou', hash_='local', role='user', created_at='2026-10-01T08:00:00.000000')
    _paired_and_mapped(a, b, 'kim')
    b.db.save_vm_acl('c1', '100', {'users': ['lou'], 'inherit_role': True, 'permissions': []})

    report = _pull(b, a)
    assert report['deleted'] == 0
    assert _row(b, 'lou')['password_hash'] == 'local' and _row(b, 'lou')['fed_home'] == ''
    assert _granted(b, 'lou')
