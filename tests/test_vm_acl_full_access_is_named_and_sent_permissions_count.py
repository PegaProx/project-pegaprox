"""A VM ACL row hands out what it says.

A row with inherit_role hands out a fixed set (view, start, stop, restart, console, snapshot,
migrate, clone, config, backup) whatever the account's role; only a row without it hands out
its own permissions. Three things said otherwise:

  * PUT /api/clusters/<id>/vm-acls/<vmid> took inherit_role as true when the body left it
    out, also when the body sent permissions. A script that sent {'users': [...],
    'permissions': ['vm.view']} wrote a row that let a viewer reconfigure and migrate the VM,
    and a delegate holding only vm.view was refused for it (the ceiling weighed the fixed set).
  * The list of rows in Settings > Permissions > VM Permissions called such a row "Inherits
    role permissions", hard-coded in English, and the audit line counted the unused list.
  * docs/client-portal.md said a row that inherits the role carries vm.view with Viewer and User.

The ceiling of the fixed set itself is tested in test_delegated_grant_ceiling.py. MK Dec 2026
"""
import json

import pytest

import pegaprox.utils.rbac as rbac
from test_ha_ui import _read, browser, open_app  # noqa: F401  (browser and open_app are fixtures)
from test_vm_acl_group_grants_ui import _open

ACL = '/api/clusters/cluster_1/vm-acls'


def _row(db, vmid=100):
    cur = db.conn.cursor()
    cur.execute('SELECT permissions, inherit_role FROM vm_acls WHERE cluster_id=? AND vmid=?',
                ('cluster_1', str(vmid)))
    got = cur.fetchone()
    return None if got is None else (json.loads(got[0]), got[1])


def _audit(db):
    return db.query("SELECT details FROM audit_log WHERE action = 'vm.acl_updated' "
                    "ORDER BY id DESC LIMIT 1")[0]['details']


def _admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


# -- the route ---------------------------------------------------------------------------------

def test_permissions_sent_without_inherit_role_are_the_rows_permissions(api, db, seed):
    rbac.invalidate_vm_acls_cache()
    bob = seed.user('bob', role='viewer')
    r = _admin(api, seed).put(f'{ACL}/100', json={'users': ['bob'], 'permissions': ['vm.view']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _row(db) == (['vm.view'], 0)
    rbac.invalidate_vm_acls_cache()
    assert rbac.user_can_access_vm(bob, 'cluster_1', 100, 'vm.view') is True
    for right in ('vm.config', 'vm.migrate', 'vm.stop'):
        assert rbac.user_can_access_vm(bob, 'cluster_1', 100, right) is False, right
    assert ', 1 perms' in _audit(db) and 'full VM access' not in _audit(db), _audit(db)


def test_a_delegate_holding_view_may_grant_view_without_naming_inherit_role(api, db, seed):
    """viewer + admin.users + vm.config, below the fixed set: the list sent is what is weighed."""
    rbac.invalidate_vm_acls_cache()
    seed.tenant('tenant_x', ['cluster_1'])
    d = seed.user('delegate', role='viewer', tenant_id='tenant_x',
                  permissions=['admin.users', 'cluster.view', 'vm.config'])
    seed.user('bob', role='viewer', tenant_id='tenant_x')
    r = api.as_user(d).put(f'{ACL}/100', json={'users': ['bob'], 'permissions': ['vm.view']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _row(db) == (['vm.view'], 0)


def test_a_row_sent_without_permissions_still_hands_out_the_fixed_set(api, db, seed):
    rbac.invalidate_vm_acls_cache()
    bob = seed.user('bob', role='viewer')
    r = _admin(api, seed).put(f'{ACL}/100', json={'users': ['bob']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _row(db) == ([], 1)
    rbac.invalidate_vm_acls_cache()
    assert rbac.user_can_access_vm(bob, 'cluster_1', 100, 'vm.config') is True
    assert 'full VM access (the fixed set)' in _audit(db)
    assert 'perms' not in _audit(db)


def test_an_inherit_role_named_wins_over_a_list_sent_beside_it(api, db, seed):
    """The settings dialog always sends both; a ticked box keeps meaning full access."""
    rbac.invalidate_vm_acls_cache()
    seed.user('bob', role='viewer')
    r = _admin(api, seed).put(f'{ACL}/100', json={'users': ['bob'], 'permissions': ['vm.view'],
                                                 'inherit_role': True})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _row(db) == (['vm.view'], 1)
    assert 'full VM access (the fixed set)' in _audit(db)


@pytest.mark.parametrize('body', [{'permissions': 'vm.view'}, {'permissions': None},
                                  {'permissions': ['vm.view'], 'inherit_role': 'false'}])
def test_a_body_of_the_wrong_shape_is_still_refused(api, db, seed, body):
    rbac.invalidate_vm_acls_cache()
    seed.user('bob', role='viewer')
    r = _admin(api, seed).put(f'{ACL}/100', json={'users': ['bob'], **body})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert _row(db) is None


def test_the_route_description_says_what_the_default_is():
    spec = json.loads(_read('docs', 'openapi.json'))
    text = spec['paths']['/api/clusters/{cluster_id}/vm-acls/{vmid}']['put']['description']
    assert 'whatever the account\'s role' in text
    assert 'true only when\nno permissions are sent' in text or 'true only when no permissions are sent' in \
        ' '.join(text.split())


# -- what it says ------------------------------------------------------------------------------

def test_no_page_and_no_guide_says_the_row_inherits_the_role():
    modal = _read('web', 'src', 'settings_modal.js')
    assert 'Inherits role permissions' not in modal
    assert 'Use role-based permissions' not in modal
    assert 'Inherits role permissions' not in _read('web', 'index.html')
    assert "inherits the account's role" not in _read('docs', 'client-portal.md')
    assert 'whatever the account\'s role' in _read('docs', 'client-portal.md')
    assert "role permissions" not in _read('pegaprox', 'utils', 'rbac.py').split('def load_vm_acls')[1][:900]


@pytest.mark.parametrize('layout', ['corporate-redesigned', 'modern'])
def test_runtime_the_row_list_names_full_access(open_app, layout):
    app, page = _open(open_app, layout)
    full = page.locator('[data-vm-acl-row-full="100"]')
    assert full.inner_text().strip() == 'Full VM access (start, stop, console, etc.)'
    assert page.locator('[data-vm-acl-row-full="101"]').count() == 0
    assert 'Inherits role' not in page.locator('body').inner_text()
    assert not app.errors, app.errors


def test_runtime_the_row_list_names_full_access_in_german(open_app):
    app = open_app(role='standalone', layout='corporate-redesigned', language='de',
                   clusters=[dict(__import__('test_ha_ui').CLUSTER)],
                   extra={('GET', '/api/clusters/c1/vm-acls'): (200, [
                       {'vmid': 100, 'users': ['ann'], 'groups': [], 'permissions': [], 'inherit_role': True}]),
                       ('GET', '/api/users'): (200, [{'username': 'ann', 'display_name': 'Ann', 'role': 'user'}])})
    page = app.page
    page.locator('body').click(position={'x': 5, 'y': 400})
    page.keyboard.press('g')
    page.keyboard.press(',')
    page.get_by_role('button', name='Berechtigungen', exact=True).first.click()
    page.get_by_role('button', name='VM-Berechtigungen').first.click()
    page.locator('select').filter(has=page.locator('option', has_text='Testi')).first.select_option('c1')
    full = page.locator('[data-vm-acl-row-full="100"]')
    full.wait_for(timeout=5000)
    assert full.inner_text().strip() == 'Voller VM-Zugriff (Start, Stop, Console, etc.)'
    assert not app.errors, app.errors
