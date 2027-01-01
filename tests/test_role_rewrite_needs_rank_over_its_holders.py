"""A new permission list for a custom role re-roles every account that holds it.

PUT /api/roles/<id> compared the list the role was to get with what the caller holds,
and looked neither at the list it had nor at the accounts on it. A tenant delegate with
admin.roles could swap the list of a role well above its own for one it covers: every
holder was demoted at once, _caller_can_manage_user (which weighs what the target holds)
then let the delegate reset their passwords, and _caller_can_grant_role let it put an
account of its own on the role until an administrator restored the list.

update_user asks whether the caller outranks the account as it stands. A role is asked
the same twice now: the role as it stands has to be one the caller could hand out, and
every account holding it one the caller may manage, however it holds it (its own tenant,
an override from another tenant with or without a role, a default-tenant account on the
role's name). DELETE asks the first, since deleting a role and creating it again is the
same rewrite. The mirrors at the end: a role inside the delegate's set, held by nobody
above it, stays the delegate's to edit, and a global admin keeps full delegation.
"""
import pytest

from pegaprox.utils.rbac import save_custom_roles, load_custom_roles, invalidate_roles_cache

LEAD = ['vm.view', 'cluster.view', 'vm.stop', 'vm.delete', 'node.shell']
HELPDESK = ['vm.view', 'cluster.view', 'admin.users', 'admin.roles']


@pytest.fixture
def acme(seed):
    seed.tenant('acme', ['cluster_1'])
    seed.tenant('beta', ['cluster_2'])
    save_custom_roles({'global': {}, 'tenants': {'acme': {
        'lead': {'name': 'Lead', 'permissions': list(LEAD)},
        'helpdesk': {'name': 'Helpdesk', 'permissions': list(HELPDESK)},
        'junior': {'name': 'Junior', 'permissions': ['vm.view']},
    }}})
    invalidate_roles_cache()
    yield
    invalidate_roles_cache()


@pytest.fixture
def hank(api, seed, acme):
    return api.as_user(seed.user('hank', role='helpdesk', tenant_id='acme'))


def _perms(role):
    invalidate_roles_cache()
    return load_custom_roles()['tenants']['acme'][role]['permissions']


def _refused(r, role='lead', still=LEAD, why='beyond your own'):
    assert r.status_code == 403, f'the role was rewritten ({r.status_code}): {r.data}'
    assert why in r.get_json().get('error', '')
    assert _perms(role) == still, 'the list was replaced anyway'


def _refused_for_its_holder(r):
    """hank covers all junior grants, so the refusal can only come from who holds it."""
    _refused(r, role='junior', still=['vm.view'], why='held by an account')


# --- the chain from the report --------------------------------------------------------

def test_a_delegate_cannot_strip_a_role_held_above_it(hank, seed):
    seed.user('lara', role='lead', tenant_id='acme')

    _refused(hank.put('/api/roles/lead', json={'permissions': ['vm.view']}))
    # which leaves the two follow-up requests with nothing to build on
    r = hank.put('/api/users/lara/password', json={'password': 'Chosen-By-Hank!2026'})
    assert r.status_code == 403, r.data
    r = hank.post('/api/users', json={'username': 'hank2', 'password': 'Chosen-By-Hank!2026',
                                      'role': 'lead', 'tenant_id': 'acme'})
    assert r.status_code == 403, r.data


def test_an_empty_list_is_a_rewrite_too(hank, seed):
    seed.user('lara', role='lead', tenant_id='acme')
    _refused(hank.put('/api/roles/lead', json={'permissions': []}))


def test_a_holder_above_the_delegate_by_a_direct_grant_counts(hank, seed):
    """It is the holder that is weighed: the role junior is within hank's set, lara is not."""
    seed.user('lara', role='junior', tenant_id='acme', permissions=['node.shell'])
    _refused_for_its_holder(hank.put('/api/roles/junior', json={'permissions': []}))


# --- the other ways to hold a tenant role ---------------------------------------------

def test_a_holder_by_override_from_another_tenant_counts(hank, seed):
    """The tenant an account sits in does not tell what it holds in acme."""
    seed.user('guest', role='junior', tenant_id='beta',
              tenant_permissions={'acme': {'role': 'junior', 'extra': ['node.shell']}})
    _refused_for_its_holder(hank.put('/api/roles/junior', json={'permissions': []}))


def test_an_override_without_a_role_keeps_the_accounts(hank, seed):
    """get_user_effective_role answers with the account's own role then, and seen from
    acme that name is acme's role."""
    seed.user('guest', role='junior', tenant_id='beta',
              tenant_permissions={'acme': {'extra': ['node.shell']}})
    _refused_for_its_holder(hank.put('/api/roles/junior', json={'permissions': []}))


def test_a_holder_lowered_by_an_override_of_its_own_tenant_counts(hank, seed):
    """One DELETE removes the override (#998), so _account_reach weighs the account as if
    it were gone: lara would be inside hank's set the moment lead is."""
    seed.user('lara', role='lead', tenant_id='acme',
              tenant_permissions={'acme': {'role': 'junior'}})
    r = hank.put('/api/users/lara/password', json={'password': 'Chosen-By-Hank!2026'})
    assert r.status_code == 403, r.data

    _refused(hank.put('/api/roles/lead', json={'permissions': ['vm.view']}))
    r = hank.put('/api/users/lara/password', json={'password': 'Chosen-By-Hank!2026'})
    assert r.status_code == 403, r.data


def test_a_holder_sitting_in_the_default_tenant_counts(hank, seed):
    """An account of the default tenant reaches a tenant role by its name
    (rbac._tenant_defining_role)."""
    seed.user('legacy', role='junior', tenant_id='default', permissions=['node.shell'])
    _refused_for_its_holder(hank.put('/api/roles/junior', json={'permissions': []}))


# --- the role itself, whoever holds it ------------------------------------------------

def test_a_role_above_the_delegate_is_not_its_to_empty_even_unheld(hank, seed):
    """No account loses anything, yet _caller_can_grant_role reads the list that remains:
    the delegate would sit an account of its own on the role until the list returns."""
    _refused(hank.put('/api/roles/lead', json={'permissions': ['vm.view']}))
    r = hank.post('/api/users', json={'username': 'hank2', 'password': 'Chosen-By-Hank!2026',
                                      'role': 'lead', 'tenant_id': 'acme'})
    assert r.status_code == 403, r.data


def test_deleting_and_creating_it_again_is_the_same_rewrite(hank):
    r = hank.delete('/api/roles/lead')
    assert r.status_code == 403, r.data
    assert 'beyond your own' in r.get_json().get('error', '')
    assert _perms('lead') == LEAD


def test_a_holder_only_the_resolver_knows_is_covered_on_delete(hank, seed):
    """DELETE's 409 scan does not find an account that sits in the default tenant."""
    seed.user('legacy', role='lead', tenant_id='default')
    assert hank.delete('/api/roles/lead').status_code == 403
    assert _perms('lead') == LEAD


# --- the mirrors ----------------------------------------------------------------------

def test_a_role_inside_the_delegates_set_that_nobody_holds_stays_editable(hank):
    r = hank.put('/api/roles/junior', json={'permissions': ['vm.view', 'cluster.view']})
    assert r.status_code == 200, r.data
    assert _perms('junior') == ['vm.view', 'cluster.view']


def test_a_role_inside_the_delegates_set_that_nobody_holds_can_be_deleted(hank):
    r = hank.delete('/api/roles/junior')
    assert r.status_code == 200, r.data
    invalidate_roles_cache()
    assert 'junior' not in load_custom_roles()['tenants']['acme']


def test_a_role_held_by_accounts_the_delegate_outranks_stays_editable(hank, seed):
    seed.user('newbie', role='junior', tenant_id='acme')
    r = hank.put('/api/roles/junior', json={'permissions': ['vm.view', 'cluster.view']})
    assert r.status_code == 200, r.data
    assert _perms('junior') == ['vm.view', 'cluster.view']


def test_a_delegate_may_still_narrow_its_own_role(hank, seed):
    """A peer holds exactly what the delegate holds, so the edit demotes nobody above it."""
    seed.user('peer', role='helpdesk', tenant_id='acme')
    r = hank.put('/api/roles/helpdesk', json={'permissions': ['vm.view', 'admin.users', 'admin.roles']})
    assert r.status_code == 200, r.data
    assert _perms('helpdesk') == ['vm.view', 'admin.users', 'admin.roles']


def test_a_rename_asks_nothing_of_the_holders(hank, seed):
    seed.user('lara', role='lead', tenant_id='acme')
    r = hank.put('/api/roles/lead', json={'name': 'Team lead'})
    assert r.status_code == 200, r.data
    assert _perms('lead') == LEAD


def test_a_same_named_role_held_in_another_tenant_is_not_this_one(hank, seed):
    """Whoever holds a 'junior' that belongs to beta does not hold acme's."""
    seed.user('stranger', role='junior', tenant_id='beta', permissions=['node.shell'])
    r = hank.put('/api/roles/junior', json={'permissions': []})
    assert r.status_code == 200, r.data


def test_a_global_admin_keeps_full_delegation(api, seed, acme):
    seed.user('lara', role='lead', tenant_id='acme')
    boss = api.as_user(seed.user('boss', role='admin'))
    r = boss.put('/api/roles/lead', json={'tenant_id': 'acme', 'permissions': ['vm.view']})
    assert r.status_code == 200, r.data
    assert _perms('lead') == ['vm.view']
    r = boss.delete('/api/roles/helpdesk?tenant_id=acme')
    assert r.status_code == 200, r.data
