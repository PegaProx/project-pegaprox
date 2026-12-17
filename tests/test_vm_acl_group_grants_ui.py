"""Settings > Permissions > VM Permissions takes directory groups (#635).

The dialog of a VM's row had a list of accounts and nothing else. It has a field for group
names now: Enter or Add puts a name in once (case does not count, as on the server), each
one can be taken out again, and a name typed and not added yet is saved with the rest. A row
with groups alone can be saved. The list of rows says how many groups a row names. A refused
save says why (a group needs a global admin); it said nothing before.

The routes are tested in test_vm_acl_group_grants_635.py. The runtime tests drive the built
bundle in headless Chromium against the fake server of test_ha_ui.py, in Corporate Redesigned
and Modern, which share the settings dialog. They skip where Playwright is not installed.
MK Dec 2026
"""
import re

import pytest

from test_ha_ui import (  # noqa: F401  (browser and open_app are fixtures)
    CLUSTER, _blocks, _classes, _read, _toasts, _wait_for_toast, browser, open_app)

EM_DASH = chr(0x2014)
KEYS = ('vmAclGroups', 'vmAclGroupAdd', 'vmAclGroupRemove', 'vmAclGroupsHint', 'vmAclRowGroups',
        'vmAclSaveFailed', 'vmAclDeleteFailed', 'directoryGroupExample')
ACLS = [{'vmid': 100, 'users': ['ann'], 'groups': ['Team-Web', 'CN=Ops,OU=Groups,DC=corp'],
         'permissions': [], 'inherit_role': True},
        {'vmid': 101, 'users': ['ann'], 'groups': [], 'permissions': ['vm.view'], 'inherit_role': False}]
# what a save says it saw: the row the editor opened with
SEEN_100 = {k: ACLS[0][k] for k in ('users', 'groups', 'permissions', 'inherit_role')}
PUT_100 = ('PUT', '/api/clusters/c1/vm-acls/100')
PUT_101 = ('PUT', '/api/clusters/c1/vm-acls/101')
REFUSED = 'Access denied: group-based grants require a global admin'


@pytest.fixture(scope='module')
def editor():
    modal = _read('web', 'src', 'settings_modal.js')
    start = modal.index('// VM ACL state - NS: Dec 2025')
    return modal[start:modal.index('// Pool Permissions functions - MK Jan 2026')] + \
        modal[modal.index('{/* VM Permissions Sub-Tab */}'):modal.index('{/* Pool Permissions Sub-Tab - MK Jan 2026 */}')]


# -- source ------------------------------------------------------------------------------------

def test_every_key_is_in_every_language_once():
    blocks = _blocks()
    assert len(blocks) == 10, sorted(blocks)
    for lang, block in blocks.items():
        for key in KEYS:
            assert len(re.findall(r'^ +%s: ' % key, block, re.M)) == 1, (lang, key)


def test_placeholders_survive_and_no_em_dash(editor):
    blocks = _blocks()
    for key in KEYS:
        en = re.search(r'^ +%s: (.*),$' % key, blocks['en'], re.M).group(1)
        for lang, block in blocks.items():
            value = re.search(r'^ +%s: (.*),$' % key, block, re.M).group(1)
            assert sorted(re.findall(r'\{\w+\}', value)) == sorted(re.findall(r'\{\w+\}', en)), (lang, key)
            assert EM_DASH not in value, (lang, key)
    assert EM_DASH not in editor


def test_every_key_is_used(editor):
    for key in KEYS:
        assert f"t('{key}')" in editor, key


def test_the_group_fields_have_no_untranslated_example():
    """The example in the group name fields (the VM row's and the pool grant's) was the English
    word in every language."""
    modal = _read('web', 'src', 'settings_modal.js')
    assert 'placeholder="developers"' not in modal
    assert modal.count("placeholder={t('directoryGroupExample')}") == 2


def test_every_icon_exists(editor):
    icons = _read('web', 'src', 'icons.js')
    used = set(re.findall(r'<Icons\.(\w+)', editor))
    missing = sorted(i for i in used if not re.search(r'^\s+%s: ' % i, icons, re.M))
    assert not missing, missing


def test_the_new_classes_are_in_the_static_tailwind_build(editor):
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    block = editor[editor.index('{/* LW Dec 2026 - directory groups with access'):]
    block = block[:block.index('{/* Inherit role permissions */}')]
    missing = sorted(n for n in _classes(block) if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    for needle in ('data-vm-acl-groups', 'data-vm-acl-group', 'data-vm-acl-row-groups', "t('vmAclGroupsHint')",
                   'vm-acl-group-input', 'data-vm-acl-group-list', "t('vmAclDeleteFailed')"):
        assert needle in bundle, needle


# -- runtime -----------------------------------------------------------------------------------

def _open(open_app, layout, put=(200, {'success': True}), acls=None, delete=(200, {'success': True, 'deleted': True}),
          clusters=None, more=None):
    users = [{'username': 'ann', 'display_name': 'Ann', 'role': 'user'},
             {'username': 'bob', 'display_name': 'Bob', 'role': 'viewer'}]
    perms = [{'permission': p, 'description': p} for p in ('vm.view', 'vm.start', 'vm.console')]
    vms = {'vms': [{'vmid': 100, 'name': 'web-1', 'status': 'running'},
                   {'vmid': 101, 'name': 'db-1', 'status': 'stopped'}]}
    app = open_app(role='standalone', layout=layout, clusters=clusters or [dict(CLUSTER)], extra={
        ('GET', '/api/users'): (200, users),
        ('GET', '/api/permissions'): (200, perms),
        ('GET', '/api/clusters/c1/vm-acls'): (200, ACLS if acls is None else acls),
        ('GET', '/api/clusters/c1/vms'): (200, vms),
        PUT_100: put, PUT_101: put,
        ('DELETE', '/api/clusters/c1/vm-acls/100'): delete,
        **(more or {}),
    })
    page = app.page
    app.open_settings()
    page.get_by_role('button', name='Permissions', exact=True).first.click()
    page.get_by_role('button', name='VM Permissions').first.click()
    page.locator('select').filter(has=page.locator('option', has_text='Testi')).first.select_option('c1')
    page.locator('[data-vm-acl-row-groups="100"]').wait_for(timeout=5000)
    return app, page


def _edit(page, name, label='Edit'):
    row = page.locator('div.flex.items-center.justify-between', has_text=name).last
    row.get_by_role('button', name=label).click()
    page.locator('[data-vm-acl-groups]').wait_for(timeout=3000)


def _chips(page):
    return [c.get_attribute('data-vm-acl-group') for c in page.locator('[data-vm-acl-group]').all()]


@pytest.mark.parametrize('layout', ['corporate-redesigned', 'modern'])
def test_runtime_a_rows_groups_are_listed_edited_and_saved(open_app, layout):
    app, page = _open(open_app, layout)
    summary = page.locator('[data-vm-acl-row-groups="100"]')
    assert '2 groups' in summary.inner_text()
    assert summary.get_attribute('title') == 'Team-Web, CN=Ops,OU=Groups,DC=corp'
    assert page.locator('[data-vm-acl-row-groups="101"]').count() == 0

    _edit(page, 'web-1')
    assert _chips(page) == ['Team-Web', 'CN=Ops,OU=Groups,DC=corp']
    box = page.locator('#vm-acl-group-input')
    assert box.get_attribute('placeholder') == 'e.g. developers'
    # Enter adds, a name in another case is the same group, Add adds as well
    box.fill('  db-admins ')
    box.press('Enter')
    box.fill('TEAM-WEB')
    box.press('Enter')
    assert _chips(page) == ['Team-Web', 'CN=Ops,OU=Groups,DC=corp', 'db-admins']
    assert box.input_value() == ''
    page.get_by_role('button', name='Remove group CN=Ops,OU=Groups,DC=corp').click()
    assert _chips(page) == ['Team-Web', 'db-admins']
    # typed and not added: saved with the rest
    box.fill('auditors')
    page.get_by_role('button', name='Save', exact=True).last.click()
    assert _wait_for_toast(page, 'VM permissions saved')
    assert app.server.bodies['/api/clusters/c1/vm-acls/100'][-1] == {
        'users': ['ann'], 'groups': ['Team-Web', 'db-admins', 'auditors'], 'permissions': [],
        'inherit_role': True, 'expected': SEEN_100}
    assert page.locator('[data-vm-acl-groups]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_row_with_groups_alone_can_be_saved(open_app):
    app, page = _open(open_app, 'corporate-redesigned')
    _edit(page, 'db-1')
    save = page.get_by_role('button', name='Save', exact=True).last
    assert _chips(page) == []
    page.locator('label', has_text='Ann').locator('input[type=checkbox]').uncheck()
    assert save.is_disabled(), 'a row naming nobody'
    page.locator('#vm-acl-group-input').fill('Team-Db')
    assert save.is_enabled()
    page.get_by_role('button', name='Add group').click()
    assert save.is_enabled()
    save.click()
    assert _wait_for_toast(page, 'VM permissions saved')
    body = app.server.bodies['/api/clusters/c1/vm-acls/101'][-1]
    assert (body['users'], body['groups']) == ([], ['Team-Db'])
    assert not app.errors, app.errors


def test_runtime_a_refused_save_says_why_and_keeps_the_dialog(open_app):
    app, page = _open(open_app, 'corporate-redesigned', put=(403, {'error': REFUSED}))
    _edit(page, 'web-1')
    page.locator('#vm-acl-group-input').fill('Team-Db')
    page.get_by_role('button', name='Save', exact=True).last.click()
    assert _wait_for_toast(page, REFUSED)
    assert not any('VM permissions saved' in t for t in _toasts(page))
    assert page.locator('[data-vm-acl-groups]').count() == 1
    assert not app.errors, app.errors


def test_runtime_the_dialog_speaks_german(open_app):
    app = open_app(role='standalone', layout='corporate-redesigned', language='de', clusters=[dict(CLUSTER)],
                   extra={('GET', '/api/clusters/c1/vm-acls'): (200, ACLS),
                          ('GET', '/api/users'): (200, [{'username': 'ann', 'display_name': 'Ann', 'role': 'user'}])})
    page = app.page
    page.locator('body').click(position={'x': 5, 'y': 400})
    page.keyboard.press('g')
    page.keyboard.press(',')
    page.get_by_role('button', name='Berechtigungen', exact=True).first.click()
    page.get_by_role('button', name='VM-Berechtigungen').first.click()
    page.locator('select').filter(has=page.locator('option', has_text='Testi')).first.select_option('c1')
    page.locator('[data-vm-acl-row-groups="100"]').wait_for(timeout=5000)
    assert '2 Gruppen' in page.locator('[data-vm-acl-row-groups="100"]').inner_text()
    _edit(page, 'VM 100', 'Bearbeiten')
    groups = page.locator('[data-vm-acl-groups]')
    assert 'Gruppen mit Zugriff' in groups.inner_text()
    assert 'Verzeichnisgruppen aus LDAP oder OIDC' in groups.inner_text()
    assert page.locator('#vm-acl-group-input').get_attribute('placeholder') == 'z. B. Entwickler'
    assert groups.get_by_role('button', name='Gruppe Team-Web entfernen').count() == 1
    assert not app.errors, app.errors


# -- what the review of the first version found (MK Dec 2026) ----------------------------------

def test_runtime_a_vm_picked_under_add_opens_with_the_row_it_has(open_app):
    """Add VM Permission lists every VM, the ones with a row as well. Picking one opened a blank
    row, and its save took the VM from the row's accounts and groups."""
    app, page = _open(open_app, 'corporate-redesigned')
    page.get_by_role('button', name='Add VM Permission').first.click()
    page.locator('[data-vm-acl-groups]').wait_for(timeout=3000)
    assert _chips(page) == []
    page.locator('[data-vm-acl-dialog] select').select_option('100')
    assert _chips(page) == ['Team-Web', 'CN=Ops,OU=Groups,DC=corp']
    assert page.locator('label', has_text='Ann').locator('input[type=checkbox]').is_checked()
    page.get_by_role('button', name='Save', exact=True).last.click()
    assert _wait_for_toast(page, 'VM permissions saved')
    assert app.server.bodies['/api/clusters/c1/vm-acls/100'][-1] == {
        'users': ['ann'], 'groups': ['Team-Web', 'CN=Ops,OU=Groups,DC=corp'], 'permissions': [],
        'inherit_role': True, 'expected': SEEN_100}
    assert not app.errors, app.errors


def test_runtime_an_edit_right_after_a_save_opens_the_saved_row(open_app):
    """The list was reloaded after a save, and an Edit before that reload came back opened the
    row as it was: its save took the groups just added away again."""
    app, page = _open(open_app, 'corporate-redesigned')
    _edit(page, 'web-1')
    page.get_by_role('button', name='Remove group CN=Ops,OU=Groups,DC=corp').click()
    page.locator('#vm-acl-group-input').fill('db-admins')
    held = []
    page.route('**/api/clusters/c1/vm-acls', lambda route: held.append(route))
    page.get_by_role('button', name='Save', exact=True).last.click()
    assert _wait_for_toast(page, 'VM permissions saved')
    assert held, 'the reload after the save is on its way'
    _edit(page, 'web-1')
    assert _chips(page) == ['Team-Web', 'db-admins']
    assert '2 groups' in page.locator('[data-vm-acl-row-groups="100"]').inner_text()
    assert not app.errors, app.errors


def test_runtime_a_refused_delete_says_why_and_keeps_the_row(open_app):
    app, page = _open(open_app, 'corporate-redesigned', delete=(403, {'error': REFUSED}))
    page.on('dialog', lambda d: d.accept())
    row = page.locator('div.flex.items-center.justify-between', has_text='web-1').last
    row.get_by_role('button', name='Delete').click()
    assert _wait_for_toast(page, REFUSED)
    assert ('DELETE', '/api/clusters/c1/vm-acls/100') in app.server.calls
    assert not any('VM permissions removed' in t for t in _toasts(page))
    assert page.locator('[data-vm-acl-row-groups="100"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_fifty_long_groups_keep_save_in_the_window(open_app):
    """A row may name 50 groups, and a DN runs long: the names wrapped without end and pushed
    Save and Cancel out of the window."""
    names = [f'CN=Department-{i:02d}-with-a-long-group-name,OU=Departments,OU=Groups,DC=corp,DC=example,DC=com'
             for i in range(50)]
    acls = [dict(ACLS[0], groups=names), ACLS[1]]
    app, page = _open(open_app, 'corporate-redesigned', acls=acls)
    _edit(page, 'web-1')
    assert len(_chips(page)) == 50
    height = page.evaluate('() => window.innerHeight')
    for name in ('Save', 'Cancel'):
        box = page.get_by_role('button', name=name, exact=True).last.bounding_box()
        assert box and 0 <= box['y'] and box['y'] + box['height'] <= height, (name, box, height)
    chip_list = page.locator('[data-vm-acl-group-list]')
    assert chip_list.evaluate('el => el.scrollHeight > el.clientHeight')
    assert not app.errors, app.errors


def test_runtime_a_group_name_with_dollar_signs_is_named_as_it_is(open_app):
    """The remove button's label put the name in with String.replace, which reads $& in it."""
    app, page = _open(open_app, 'corporate-redesigned')
    _edit(page, 'web-1')
    box = page.locator('#vm-acl-group-input')
    box.fill('Ops$&')
    box.press('Enter')
    button = page.locator('[data-vm-acl-group="Ops$&"] button')
    assert button.get_attribute('aria-label') == 'Remove group Ops$&'
    assert button.get_attribute('title') == 'Remove group Ops$&'
    assert not app.errors, app.errors


_CONTRAST = """el => {
    const rgba = c => (c.match(/[\\d.]+/g) || []).map(Number);
    const lum = ([r, g, b]) => {
        const f = v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); };
        return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
    };
    let n = el, bg = null;
    while (n && !bg) {
        const c = rgba(getComputedStyle(n).backgroundColor);
        if (c.length >= 3 && (c.length < 4 || c[3] > 0)) bg = c;
        n = n.parentElement;
    }
    const a = lum(rgba(getComputedStyle(el).color)), b = lum(bg || [0, 0, 0]);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}"""


@pytest.mark.parametrize('layout', ['corporate-redesigned', 'modern'])
def test_runtime_the_group_hint_reads_at_the_contrast_text_needs(open_app, layout):
    """WCAG asks 4.5:1 of small text; the hint under the field had less."""
    app, page = _open(open_app, layout)
    _edit(page, 'web-1')
    ratio = page.locator('[data-vm-acl-groups-hint]').evaluate(_CONTRAST)
    assert ratio >= 4.5, ratio
    assert not app.errors, app.errors


# -- the review of the second version (MK Dec 2026) --------------------------------------------

OTHER = dict(CLUSTER, id='c2', name='Other', display_name='Other')
OTHER_VMS = {'vms': [{'vmid': 100, 'name': 'app-1', 'status': 'running'}]}
CHANGED = 'The permissions of this VM changed meanwhile - reload them and try again'


def _pick_cluster(page, cid):
    page.locator('select').filter(has=page.locator('option', has_text='Testi')).first.select_option(cid)
    page.wait_for_timeout(300)


def test_runtime_a_switch_of_cluster_drops_the_rows_of_the_one_before(open_app):
    """The rows of the cluster before stayed until the next cluster's came. Add opened a VM of
    the same id with that cluster's accounts and groups, and Save wrote them to this one."""
    app, page = _open(open_app, 'corporate-redesigned', clusters=[dict(CLUSTER), OTHER],
                      more={('GET', '/api/clusters/c2/vms'): (200, OTHER_VMS)})
    held = []
    page.route('**/api/clusters/c2/vm-acls', lambda route: held.append(route))
    _pick_cluster(page, 'c2')
    assert held, 'the rows of c2 are on their way'
    assert page.locator('[data-vm-acl-row-groups="100"]').count() == 0
    page.get_by_role('button', name='Add VM Permission').first.click()
    page.locator('[data-vm-acl-groups]').wait_for(timeout=3000)
    page.locator('[data-vm-acl-dialog] select').select_option('100')
    assert _chips(page) == []
    assert not page.locator('label', has_text='Ann').locator('input[type=checkbox]').is_checked()
    assert not app.errors, app.errors


def test_runtime_a_save_that_ends_after_a_switch_leaves_the_other_cluster_alone(open_app):
    """Cancel closes the editor and the save goes on. Done after a switch, it put the saved row
    into the list of the cluster now on screen and reloaded the list of the one before there."""
    app, page = _open(open_app, 'corporate-redesigned', clusters=[dict(CLUSTER), OTHER],
                      more={('GET', '/api/clusters/c2/vm-acls'): (200, []),
                            ('GET', '/api/clusters/c2/vms'): (200, OTHER_VMS)})
    _edit(page, 'web-1')
    held = []
    page.route('**/api/clusters/c1/vm-acls/100', lambda route: held.append(route))
    page.get_by_role('button', name='Save', exact=True).last.click()
    page.wait_for_timeout(300)
    assert held, 'the save is on its way'
    page.get_by_role('button', name='Cancel', exact=True).last.click()
    _pick_cluster(page, 'c2')
    assert ('GET', '/api/clusters/c2/vm-acls') in app.server.calls
    held[0].fallback()
    assert _wait_for_toast(page, 'VM permissions saved')
    page.wait_for_timeout(500)
    assert page.locator('[data-vm-acl-row-groups="100"]').count() == 0
    assert page.get_by_role('button', name='Edit').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_save_refused_as_changed_meanwhile_closes_the_editor(open_app):
    """The editor stayed open with the fields it had read, and a second Save wrote them over
    what the other admin had changed."""
    app, page = _open(open_app, 'corporate-redesigned', put=(409, {'error': CHANGED, 'code': 'ACL_CHANGED'}))
    _edit(page, 'web-1')
    reads = app.server.calls.count(('GET', '/api/clusters/c1/vm-acls'))
    page.get_by_role('button', name='Save', exact=True).last.click()
    assert _wait_for_toast(page, CHANGED)
    page.wait_for_timeout(300)
    assert page.locator('[data-vm-acl-groups]').count() == 0
    assert app.server.calls.count(('GET', '/api/clusters/c1/vm-acls')) > reads
    assert not app.errors, app.errors


def test_runtime_a_save_or_delete_that_reaches_no_server_says_so_in_words(open_app):
    app, page = _open(open_app, 'corporate-redesigned')
    page.route('**/api/clusters/c1/vm-acls/100', lambda route: route.abort())
    page.on('dialog', lambda d: d.accept())
    row = page.locator('div.flex.items-center.justify-between', has_text='web-1').last
    row.get_by_role('button', name='Delete').click()
    assert _wait_for_toast(page, 'Could not remove the VM permission')
    _edit(page, 'web-1')
    page.get_by_role('button', name='Save', exact=True).last.click()
    assert _wait_for_toast(page, 'Could not save the VM permission')
    assert not any(t.strip() == 'Error' for t in _toasts(page))
    assert not app.errors, app.errors


# -- the review of the third version (MK Dec 2026) ---------------------------------------------

def test_runtime_a_save_says_which_row_its_editor_opened_with(open_app):
    """The server weighed a save against the row as it found it, and the editor sent its fields
    alone: a group another admin took off after the editor opened came back with an unrelated
    change. The save names the row it saw, none for a VM that had none, and the server refuses
    one that is no longer so (test_vm_acl_group_grants_635.py)."""
    app, page = _open(open_app, 'corporate-redesigned', acls=[ACLS[0]])
    _edit(page, 'web-1')
    page.locator('label', has_text='Bob').locator('input[type=checkbox]').check()
    page.get_by_role('button', name='Save', exact=True).last.click()
    assert _wait_for_toast(page, 'VM permissions saved')
    body = app.server.bodies['/api/clusters/c1/vm-acls/100'][-1]
    assert (body['users'], body['expected']) == (['ann', 'bob'], SEEN_100)

    # under Add, a VM without a row: none
    page.get_by_role('button', name='Add VM Permission').first.click()
    page.locator('[data-vm-acl-groups]').wait_for(timeout=3000)
    page.locator('[data-vm-acl-dialog] select').select_option('101')
    page.locator('label', has_text='Ann').locator('input[type=checkbox]').check()
    page.get_by_role('button', name='Save', exact=True).last.click()
    for _ in range(50):
        if app.server.bodies.get('/api/clusters/c1/vm-acls/101'):
            break
        page.wait_for_timeout(100)
    assert app.server.bodies['/api/clusters/c1/vm-acls/101'][-1]['expected'] is None
    assert not app.errors, app.errors
