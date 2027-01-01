"""The default tenant whose last cluster was deleted is shown and edited as one with none.

Deleting the last cluster of a default tenant an admin had limited leaves '-' in its list
(rbac.NO_CLUSTER), an entry no cluster id is: an empty list would give every account of
that tenant every cluster. The tenant list showed it as "1 clusters", and the edit dialog
kept the '-' whatever the admin ticked, so the tenant could not be emptied to every cluster
any more. The list says "No clusters", a box ticked or cleared drops the '-', and a save
that touches no box sends the list as it was. LW
"""
import pytest

from test_ha_ui import CLUSTER, _read, browser, open_app  # noqa: F401 (fixtures)

PUT = '/api/tenants/default'
TENANTS = [{'id': 'default', 'name': 'Default', 'clusters': ['-'], 'user_count': 2},
           {'id': 'acme', 'name': 'Acme', 'clusters': ['c1'], 'user_count': 1}]


def test_the_list_and_the_boxes_read_the_dash_as_no_cluster():
    modal = _read('web', 'src', 'settings_modal.js')
    assert ": !tenant.clusters.some(c => c !== '-') ? 'No clusters'" in modal
    editor = modal[modal.index('checked={editingTenant.clusters?.includes(c.id)}'):]
    editor = editor[:editor.index('className="rounded border-gray-600"')]
    assert "const kept = (editingTenant.clusters || []).filter(x => x !== '-');" in editor
    assert 'clusters: [...kept, c.id]' in editor and 'clusters: kept.filter(x => x !== c.id)' in editor
    # the '-' is the one the server writes
    assert "NO_CLUSTER = '-'" in _read('pegaprox', 'utils', 'rbac.py')


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    assert ":!tenant.clusters.some(c=>c!=='-')?'No clusters'" in bundle
    assert "const kept=(editingTenant.clusters||[]).filter(x=>x!=='-');" in bundle


def _tenants(open_app):
    app = open_app(role='standalone', layout='modern', clusters=[dict(CLUSTER)], extra={
        ('GET', '/api/tenants'): (200, TENANTS),
        ('GET', '/api/tenants/default/quota'): (200, {}),
        ('PUT', PUT): (200, {'success': True})})
    page = app.page
    app.open_settings()
    page.locator('button', has_text='Tenants').first.click()
    row = page.locator('tr', has_text='Default')
    row.wait_for(timeout=5000)
    return app, page, row


def _edit(page, row):
    row.locator('button[title="Edit"]').click()
    box = page.locator('label', has_text='Testi').locator('input[type="checkbox"]')
    box.wait_for(timeout=3000)
    return box


def _save(app, page):
    page.locator('button', has_text='Save').last.click()
    page.wait_for_timeout(500)
    return app.server.bodies[PUT][-1]['clusters']


def test_runtime_the_list_says_no_clusters(open_app):
    app, page, row = _tenants(open_app)
    assert 'No clusters' in row.inner_text(), row.inner_text()
    assert '1 clusters' not in row.inner_text()
    # a tenant with a cluster is counted as before
    assert '1 clusters' in page.locator('tr', has_text='Acme').inner_text()
    assert not app.errors, app.errors


def test_runtime_a_save_that_ticks_no_box_keeps_it_limited(open_app):
    app, page, row = _tenants(open_app)
    box = _edit(page, row)
    assert not box.is_checked()
    assert _save(app, page) == ['-']
    assert not app.errors, app.errors


@pytest.mark.parametrize('clicks,sent', [(1, ['c1']), (2, [])], ids=['ticked', 'ticked-and-cleared'])
def test_runtime_a_box_drops_the_dash(open_app, clicks, sent):
    app, page, row = _tenants(open_app)
    box = _edit(page, row)
    for _ in range(clicks):
        box.click()
    assert _save(app, page) == sent
    assert not app.errors, app.errors
