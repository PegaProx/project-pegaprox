"""Assign to Group is offered to the accounts PUT /api/clusters/<id>/group lets in.

The route asks for admin.groups. The cluster menu of the Corporate layouts asked for
cluster.config, so an account with that and without admin.groups got an entry that only
ended in a 403, and the Modern card showed its button to administrators alone. Both ask
for admin.groups now.

The group dialog in the settings showed "No tenant" for a group that has the default
tenant from before (the server no longer gives a group that tenant), and a save kept it
all the same. It shows that tenant now, so it can be changed. LW
"""
import re

import pytest

from test_ha_ui import CLUSTER, _read, browser, open_app  # noqa: F401 (fixtures)

PUT = ('PUT', '/api/clusters/c1/group')
GROUP = {'id': 'g1', 'name': 'Lab', 'description': '', 'color': '#E86F2D', 'tenant_id': None,
         'sort_order': 0, 'collapsed': 0}
TENANTS = [{'id': 'default', 'name': 'Default', 'clusters': []}, {'id': 'acme', 'name': 'Acme', 'clusters': []}]
# what a user who manages its clusters holds, without the groups
CONFIG = ['cluster.view', 'cluster.config', 'vm.view', 'node.view']


@pytest.fixture(scope='module')
def dash():
    return _read('web', 'src', 'dashboard.js')


# -- source ----------------------------------------------------------------------------------

def test_the_menu_entry_asks_what_the_route_asks(dash):
    menu = dash[dash.index('const buildContextMenuItemsRaw = (type, target) => {'):]
    assert re.search(r"\{ perm: 'admin\.groups', label: t\('assignToGroup'\)", menu)
    groups = _read('pegaprox', 'api', 'groups.py')
    route = groups[groups.index("@bp.route('/api/clusters/<cluster_id>/group', methods=['PUT'])"):]
    assert route.splitlines()[1].endswith("require_auth(perms=['admin.groups'])")


def test_the_modern_card_asks_the_same(dash):
    item = dash[dash.index('function ClusterSidebarItem('):dash.index('function RemoteClusterItem(')]
    assert 'isAdmin, canAssignGroup, handleDeleteCluster' in item
    at = item.index('setShowAssignGroup(cluster);')
    assert item.rfind('{canAssignGroup && (', 0, at) > item.rfind('{isAdmin && (', 0, at)
    # every card gets it, from can(): the standby rule comes along
    assert dash.count('<ClusterSidebarItem') == dash.count("canAssignGroup={can('admin.groups')}") == 2


def test_the_group_dialog_shows_an_old_default_tenant():
    modal = _read('web', 'src', 'settings_modal.js')
    sel = modal[modal.index('<option value="">No tenant (visible to all)</option>'):]
    sel = sel[:sel.index('</select>')]
    assert "tenants.filter(t => t.id !== 'default')" in sel
    assert "{editingGroup?.tenant_id === 'default' && (" in sel
    assert '<option value="default" disabled>' in sel


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    assert "{perm:'admin.groups',label:t('assignToGroup')" in bundle
    assert "canAssignGroup:can('admin.groups')" in bundle
    assert "editingGroup?.tenant_id==='default'&&" in bundle


# -- runtime ---------------------------------------------------------------------------------

def _open(open_app, layout, **kw):
    return open_app(role='standalone', layout=layout, clusters=[dict(CLUSTER)],
                    extra={('GET', '/api/cluster-groups'): (200, [GROUP]), PUT: (200, {'success': True})}, **kw)


def _menu_text(app):
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    return menu, menu.inner_text()


@pytest.mark.parametrize('layout', ['corporate', 'corporate-redesigned'])
def test_runtime_no_menu_entry_with_cluster_config_alone(open_app, layout):
    app = _open(open_app, layout, admin=False, permissions=CONFIG)
    _, text = _menu_text(app)
    assert 'Re-configure' in text, text           # the menu is the one of a cluster.config holder
    assert 'Assign to Group' not in text, text
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['corporate', 'corporate-redesigned'])
def test_runtime_the_menu_entry_with_admin_groups_assigns(open_app, layout):
    app = _open(open_app, layout, admin=False, permissions=['cluster.view', 'vm.view', 'admin.groups'])
    menu, text = _menu_text(app)
    assert 'Re-configure' not in text, text
    menu.get_by_text('Assign to Group').click()
    page = app.page
    page.locator('h3', has_text='Assign to Group').wait_for(timeout=3000)
    page.locator('button', has_text='Lab').last.click()
    page.wait_for_timeout(500)
    assert app.server.bodies['/api/clusters/c1/group'] == [{'group_id': 'g1'}]
    assert not app.errors, app.errors


@pytest.mark.parametrize('kw,shown', [
    ({'admin': False, 'permissions': CONFIG}, False),
    ({'admin': False, 'permissions': ['cluster.view', 'vm.view', 'admin.groups']}, True),
    ({'admin': True}, True),
], ids=['cluster-config', 'admin-groups', 'admin'])
def test_runtime_the_modern_card_button(open_app, kw, shown):
    app = _open(open_app, 'modern', **kw)
    page = app.page
    page.get_by_text('Testi').first.wait_for(timeout=3000)
    btn = page.locator('button[title="Assign to Group"]')
    assert btn.count() == (1 if shown else 0)
    if shown:
        btn.click()
        page.locator('h3', has_text='Assign to Group').wait_for(timeout=3000)
    assert PUT not in app.server.calls
    assert not app.errors, app.errors


def test_runtime_the_group_dialog_shows_and_changes_an_old_default_tenant(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[dict(CLUSTER)], extra={
        ('GET', '/api/cluster-groups'): (200, [dict(GROUP, tenant_id='default')]),
        ('GET', '/api/tenants'): (200, TENANTS),
        ('PUT', '/api/cluster-groups/g1'): (200, {'success': True})})
    page = app.page
    app.open_settings()
    page.locator('button', has_text='Cluster Groups').first.click()
    card = page.locator('div.rounded-xl.p-4', has=page.locator('h4', has_text='Lab'))
    card.wait_for(timeout=3000)
    card.locator('button').first.click()
    sel = page.locator('select', has=page.locator('option', has_text='No tenant (visible to all)'))
    sel.wait_for(timeout=3000)
    assert sel.evaluate('s => s.options[s.selectedIndex].text') == 'Default'
    assert sel.locator('option:not([disabled])').all_inner_texts() == ['No tenant (visible to all)', 'Acme']

    sel.select_option('')
    page.locator('button', has_text='Save').last.click()
    page.wait_for_timeout(500)
    assert app.server.bodies['/api/cluster-groups/g1'][-1]['tenant_id'] is None
    assert not app.errors, app.errors
