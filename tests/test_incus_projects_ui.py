"""The projects of an Incus cluster in the web UI (#542, phase 3b, B5).

The guests of an Incus cluster are in projects, and two projects may each have a web1. The guest
list of an Incus cluster has a Project column and, where it lists more than one project, a filter
by project: the Resources list of Modern and Corporate Redesigned (ResourceTable) and the VM and
container lists of Cloud. The projects are the pools of the cluster (D10): the grant tab of the
settings (Permissions > Pool Permissions) speaks of projects there, offers no pool manager (a
project is made and removed in Incus), says what vm.create is on a project, and shows the limits
Incus keeps for the picked project with what its guests use of them, read only (GET
.../incus/projects/<project>/limits); limits that were not read are said, never as none. The
Proxmox VE cluster of the same page keeps its columns, its filters and its pool manager
(counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3b.py. LW Dec 2026
"""
import pytest

from _incus_ui3a import say3a
from _incus_ui3b import open_app, seen, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import GUESTS, _guest, _modern_cluster, _refused, _wait


def _list(app, cluster='Lab', layout='modern'):
    page = app.page
    if layout == 'modern':
        if cluster == 'Lab':
            _modern_cluster(app)
        else:
            page.get_by_text(cluster, exact=True).first.click()
            page.get_by_text('pve1').first.wait_for(timeout=8000)
        page.locator('button', has_text='Resources').first.click()
        page.locator('button[title="List View"]').first.click()
    else:
        page.locator('.corp-tree-item', has_text=cluster).first.click()
        page.locator('[data-cr-tab="resources"]').first.click()
    table = page.locator(f'[data-resource-table="{"i1" if cluster == "Lab" else "c1"}"]').first
    table.wait_for(timeout=8000)
    table.locator('tbody tr').first.wait_for(timeout=8000)
    return page, table


def _rows(table):
    """(vmid, project) of the rows shown, project None where the list has no such column"""
    out = []
    for tr in table.locator('tbody tr').all():
        cells = tr.locator('td')
        if cells.count() < 3:
            continue
        vmid = cells.nth(1).inner_text().strip()
        proj = tr.locator('td[data-col="project"]')
        out.append((vmid, proj.inner_text().strip() if proj.count() else None))
    return out


def _check_list(page, table):
    assert table.locator('th[data-col="project"]').count() == 1
    assert sorted(_rows(table)) == [('100', 'default'), ('101', 'tenant-a'), ('102', 'default'), ('103', 'default'),
                                    ('104', 'default')], _rows(table)
    pick = page.locator('[data-incus-project-filter]').first
    # LW Dec 2026 - '' is all projects: 'all' is a name a project may have
    assert pick.evaluate('e => [...e.options].map(o => o.value)') == ['', 'default', 'tenant-a']
    pick.select_option('tenant-a')
    # the web1 of tenant-a, not the one of default
    assert _wait(page, lambda: _rows(table) == [('101', 'tenant-a')]), _rows(table)
    pick.select_option(index=0)
    assert _wait(page, lambda: len(_rows(table)) == 5)
    # sorted by project
    table.locator('th[data-col="project"]').click()
    table.locator('th[data-col="project"]').click()
    assert _wait(page, lambda: _rows(table)[0] == ('101', 'tenant-a')), _rows(table)


def test_runtime_modern_the_list_has_a_project_column_and_filter(open_app):
    app = open_app(layout='modern')
    page, table = _list(app)
    _check_list(page, table)
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_the_list_has_a_project_column_and_filter(open_app):
    app = open_app(layout='corporate-redesigned')
    page, table = _list(app, layout='cr')
    _check_list(page, table)
    assert not app.errors, app.errors


def test_runtime_cloud_the_lists_have_a_project_column_and_filter(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text='Containers').first.click()
    page.get_by_text('web1', exact=True).first.wait_for(timeout=8000)
    table = page.locator('.cloud-table').first
    assert say3a('incusProject').upper() in [x.strip().upper() for x in table.locator('thead th').all_inner_texts()]
    projects = sorted(x.strip() for x in table.locator('td[data-col="project"]').all_inner_texts())
    assert projects == ['default', 'default', 'default', 'tenant-a'], projects
    pick = page.locator('[data-incus-project-filter]').first
    pick.select_option('tenant-a')
    assert _wait(page, lambda: [x.strip() for x in table.locator('td[data-col="project"]').all_inner_texts()] == ['tenant-a'])
    assert page.locator('.cloud-filterchip', has_text='tenant-a').count() == 1
    # the VMs of the cluster are in one project: a column, no filter
    page.locator('.cloud-nav-item', has_text='Virtual Machines').first.click()
    page.get_by_text('vm1', exact=True).first.wait_for(timeout=8000)
    assert page.locator('td[data-col="project"]').count() == 1
    assert page.locator('[data-incus-project-filter]').count() == 0
    assert not _refused(app), _refused(app)


def test_runtime_a_proxmox_list_has_no_project_column_or_filter(open_app):
    """Counterproof: the PVE cluster of the same page keeps its columns, in Modern, Corporate
    Redesigned and Cloud."""
    app = open_app(layout='modern')
    page, table = _list(app, cluster='Testi')
    assert table.locator('th[data-col="project"]').count() == 0
    assert table.locator('td[data-col="project"]').count() == 0
    assert page.locator('[data-incus-project-filter]').count() == 0
    assert table.locator('th[data-col="name"]').count() == 1

    cr = open_app(layout='corporate-redesigned')
    _p, crt = _list(cr, cluster='Testi', layout='cr')
    assert crt.locator('th[data-col="project"]').count() == 0

    from test_ha_ui import CLUSTER, VM
    cl = open_app(layout='cloud', clusters=[CLUSTER], resources=[VM, dict(VM, vmid=101, name='web02', project='x')])
    cl.page.locator('.cloud-shell').first.wait_for(timeout=10000)
    cl.page.locator('.cloud-nav-item', has_text='Virtual Machines').first.click()
    cl.page.get_by_text('web01', exact=True).first.wait_for(timeout=8000)
    assert cl.page.locator('td[data-col="project"]').count() == 0
    assert cl.page.locator('[data-incus-project-filter]').count() == 0


# LW Dec 2026 - a project named all, and a filter whose last guest went away
ALL_PROJECT = _guest(106, 'web9', 'lxc', 'incus-1', 'running', project='all')


@pytest.mark.parametrize('layout', ['modern', 'cr'])
def test_runtime_a_project_named_all_is_a_project_of_its_own(open_app, layout):
    app = open_app(layout='modern' if layout == 'modern' else 'corporate-redesigned', guests=GUESTS + [ALL_PROJECT])
    page, table = _list(app, layout=layout)
    pick = page.locator('[data-incus-project-filter]').first
    pick.select_option('all')
    assert _wait(page, lambda: _rows(table) == [('106', 'all')]), _rows(table)
    assert pick.evaluate('e => [...e.options].map(o => o.value)') == ['', 'all', 'default', 'tenant-a']
    pick.select_option(index=0)
    assert _wait(page, lambda: len(_rows(table)) == 6), _rows(table)


def test_runtime_cloud_a_project_named_all_is_a_project_of_its_own(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM], guests=GUESTS + [ALL_PROJECT])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text='Containers').first.click()
    page.get_by_text('web9', exact=True).first.wait_for(timeout=8000)
    table = page.locator('.cloud-table').first

    def shown():
        return sorted(x.strip() for x in table.locator('td[data-col="project"]').all_inner_texts())
    page.locator('[data-incus-project-filter]').first.select_option('all')
    assert _wait(page, lambda: shown() == ['all']), shown()
    chip = page.locator('.cloud-filterchip', has_text='all')
    assert chip.count() == 1
    chip.locator('button').click()
    assert _wait(page, lambda: shown() == ['all', 'default', 'default', 'default', 'tenant-a']), shown()


@pytest.mark.parametrize('layout', ['modern', 'cr'])
def test_runtime_a_project_filter_whose_last_guest_went_stays_resettable(open_app, layout):
    """tenant-a is picked and its last guest goes: one project is left, and the filter still shows
    tenant-a, so it can be set back to all projects."""
    app = open_app(layout='modern' if layout == 'modern' else 'corporate-redesigned')
    page, table = _list(app, layout=layout)
    page.locator('[data-incus-project-filter]').first.select_option('tenant-a')
    assert _wait(page, lambda: _rows(table) == [('101', 'tenant-a')]), _rows(table)
    app.server.guests = [g for g in app.server.guests if g['vmid'] != 101]
    # the list read again: the r shortcut of the dashboard, with nothing focused
    def reads():
        return len([c for c in app.server.calls if c == ('GET', '/api/clusters/i1/resources')])
    before = reads()
    page.evaluate('() => document.activeElement && document.activeElement.blur()')
    page.keyboard.press('r')
    assert _wait(page, lambda: reads() > before)
    assert _wait(page, lambda: table.locator('tbody td[data-col="project"]').count() == 0)
    assert say3a('noResults') in table.locator('tbody').first.inner_text()
    pick = page.locator('[data-incus-project-filter]')
    assert pick.count() == 1, 'the filter of a project that went away cannot be set back'
    assert pick.first.input_value() == 'tenant-a'
    pick.first.select_option(index=0)
    assert _wait(page, lambda: len(_rows(table)) == 4), _rows(table)
    # with one project left there is nothing to pick: the filter goes
    assert _wait(page, lambda: page.locator('[data-incus-project-filter]').count() == 0)


def _reread(app, page, cluster='i1'):
    """The list read again: the r shortcut of the dashboard, with nothing focused."""
    def reads():
        return len([c for c in app.server.calls if c == ('GET', f'/api/clusters/{cluster}/resources')])
    before = reads()
    page.evaluate('() => document.activeElement && document.activeElement.blur()')
    page.keyboard.press('r')
    assert _wait(page, lambda: reads() > before)


def _moved_to_default(app):
    # LW Dec 2026 - the web1 of tenant-a goes to project default: the same vmid, name, node and status
    app.server.guests = [dict(g, project='default') if g['vmid'] == 101 else g for g in app.server.guests]


@pytest.mark.parametrize('layout', ['modern', 'cr'])
def test_runtime_a_guest_that_goes_to_another_project_shows_there(open_app, layout):
    app = open_app(layout='modern' if layout == 'modern' else 'corporate-redesigned')
    page, table = _list(app, layout=layout)
    assert ('101', 'tenant-a') in _rows(table), _rows(table)
    _moved_to_default(app)
    _reread(app, page)
    assert _wait(page, lambda: ('101', 'default') in _rows(table)), _rows(table)
    assert sorted(_rows(table)) == [(v, 'default') for v in ('100', '101', '102', '103', '104')], _rows(table)
    # one project left: nothing to pick
    assert _wait(page, lambda: page.locator('[data-incus-project-filter]').count() == 0)
    assert not app.errors, app.errors


def test_runtime_cloud_a_guest_that_goes_to_another_project_shows_there(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text='Containers').first.click()
    page.get_by_text('web1', exact=True).first.wait_for(timeout=8000)
    table = page.locator('.cloud-table').first

    def shown():
        return sorted(x.strip() for x in table.locator('td[data-col="project"]').all_inner_texts())
    assert _wait(page, lambda: shown() == ['default', 'default', 'default', 'tenant-a']), shown()
    _moved_to_default(app)
    _reread(app, page)
    assert _wait(page, lambda: shown() == ['default'] * 4), shown()
    assert not app.errors, app.errors


def test_runtime_a_proxmox_guest_that_changes_still_shows_the_change(open_app):
    """Counterproof for the comparison of the lists, which every cluster shares: a guest of the PVE cluster that is
    renamed shows its new name after the next read, and one that did not change keeps its row."""
    app = open_app(layout='modern')
    page, table = _list(app, cluster='Testi')
    assert _wait(page, lambda: 'web01' in table.inner_text())
    app.server.resources = [dict(r, name='web01-new') for r in app.server.resources]
    _reread(app, page, cluster='c1')
    assert _wait(page, lambda: 'web01-new' in table.inner_text()), table.inner_text()
    assert table.locator('td[data-col="project"]').count() == 0
    assert not app.errors, app.errors


# -- LW Dec 2026 - a search result of a guest in another project than the one picked ---------------

def _search_result(vmid=101):
    g = next(g for g in GUESTS if g['vmid'] == vmid)
    return (200, {'query': g['name'], 'count': 1, 'tag_suggestions': [],
                  'results': [{'type': 'ct', 'cluster_id': 'i1', 'cluster_name': 'Lab', 'vmid': g['vmid'], 'node': g['node'],
                               'name': g['name'], 'status': g['status'], 'match_field': 'name'}]})


def _jump(page, text='web1', vmid=101):
    box = page.get_by_placeholder('Search all clusters...')
    box.click()
    box.fill(text)
    hit = page.locator('.pp-header-search div.cursor-pointer', has_text=f'#{vmid}').first
    hit.wait_for(timeout=5000)
    hit.click()


def _highlighted(table):
    return [tr.locator('td').nth(1).inner_text().strip() for tr in table.locator('tbody tr.ring-proxmox-orange').all()]


def test_runtime_a_search_result_in_another_project_clears_the_project_filter(open_app):
    """Modern: the list of the cluster is open with project default picked, and the header search opens the web1 of
    tenant-a. The guest is shown and highlighted; the project filter went for this jump only, so a project picked
    again while the guest is still highlighted stays picked across a read of the list."""
    app = open_app(layout='modern', extra={('GET', '/api/global/search'): _search_result(101)})
    page, table = _list(app)
    pick = page.locator('[data-incus-project-filter]').first
    pick.select_option('default')
    assert _wait(page, lambda: ('101', 'tenant-a') not in _rows(table)), _rows(table)
    _jump(page)
    assert _wait(page, lambda: _highlighted(table) == ['101']), (_rows(table), _highlighted(table))
    assert pick.input_value() == ''
    # picked again while 101 is highlighted, and a read of the list that changed meanwhile: the pick holds
    pick.select_option('default')
    app.server.guests = [dict(g, status='running') if g['vmid'] == 103 else g for g in app.server.guests]
    _reread(app, page)
    assert _wait(page, lambda: page.locator('tbody tr', has_text='alp1').locator('text=running').count() > 0)
    assert pick.input_value() == 'default'
    assert ('101', 'tenant-a') not in _rows(table), _rows(table)
    assert not app.errors, app.errors


def test_runtime_a_proxmox_search_result_is_still_highlighted(open_app):
    """Counterproof: the jump to a guest of the PVE cluster, whose list has no project filter, is highlighted as
    before."""
    result = (200, {'query': 'web01', 'count': 1, 'tag_suggestions': [],
                    'results': [{'type': 'vm', 'cluster_id': 'c1', 'cluster_name': 'Testi', 'vmid': 100, 'node': 'pve1',
                                 'name': 'web01', 'status': 'running', 'match_field': 'name'}]})
    app = open_app(layout='modern', extra={('GET', '/api/global/search'): result})
    page, table = _list(app, cluster='Testi')
    _jump(page, 'web01', 100)
    assert _wait(page, lambda: _highlighted(table) == ['100']), _highlighted(table)
    assert page.locator('[data-incus-project-filter]').count() == 0
    assert not app.errors, app.errors


# -- the grants on a project -----------------------------------------------------------------------

def _to_pools(app, cluster='i1'):
    page = app.page
    app.open_settings()
    page.wait_for_timeout(400)
    page.get_by_role('button', name='Permissions', exact=True).first.click()
    page.wait_for_timeout(300)
    page.get_by_role('button', name='Pool Permissions', exact=True).first.click()
    page.locator(f'select:has(option[value="{cluster}"])').first.select_option(cluster)
    page.wait_for_timeout(600)
    return page


def test_runtime_the_grant_tab_speaks_of_projects_and_shows_their_limits(open_app):
    app = open_app(layout='modern')
    page = _to_pools(app)
    assert page.locator('[data-incus-proj-note]').count() == 1
    # the pools of Proxmox VE are not spoken of on an Incus cluster
    assert page.locator('[data-pool-perms-desc]').count() == 0
    assert page.get_by_text(say3a('poolPermissionsDesc')).count() == 0
    page.get_by_text(say3a('incusProjSelect'), exact=True).first.wait_for(timeout=5000)
    # a project is made and removed in Incus: no pool manager
    assert page.get_by_title('Manage Pools').count() == 0
    page.locator('button', has_text='tenant-a').first.click()
    assert _wait(page, lambda: seen(app, 'GET', '/pools/tenant-a/permissions'))
    page.get_by_text('alice').first.wait_for(timeout=5000)
    lim = page.locator('[data-incus-proj-limits="tenant-a"]')
    lim.wait_for(timeout=5000)
    assert _wait(page, lambda: lim.get_attribute('data-incus-read-state') == 'ok')
    # the limits that are set, with what the guests use; no limit is no row
    keys = [r.get_attribute('data-incus-proj-limit') for r in lim.locator('[data-incus-proj-limit]').all()]
    assert keys == ['instances', 'memory'], keys
    inst = lim.locator('[data-incus-proj-limit="instances"] td').nth(1)
    assert (inst.get_attribute('data-usage'), inst.get_attribute('data-limit')) == ('1', '2')
    assert lim.locator('[data-incus-proj-limit="memory"] td').nth(1).get_attribute('data-limit') == str(4 * 1024 ** 3)
    # nothing to edit: the limits are Incus' own
    assert lim.locator('input, select, button').count() == 0

    # a grant on the project, vm.create among what it may carry
    page.locator('button', has_text='Add Permission').first.click()
    page.locator('[data-incus-proj-create-hint]').wait_for(timeout=5000)
    page.locator('select:has(option[value="group"])').last.select_option('group')
    page.locator('input[placeholder]').last.fill('tenant-a-ops')
    page.locator('label', has_text='create').first.locator('input[type="checkbox"]').check()
    page.locator('label', has_text='console').first.locator('input[type="checkbox"]').check()
    page.locator('button', has_text='Save').last.click()
    assert _wait(page, lambda: writes(app, 'POST', '/pools/tenant-a/permissions'))
    body = writes(app, 'POST', '/pools/tenant-a/permissions')[0][2]
    assert body['subject_type'] == 'group' and body['subject_id'] == 'tenant-a-ops'
    assert sorted(body['permissions']) == ['vm.console', 'vm.create'], body
    assert not app.errors, app.errors


def test_runtime_limits_that_were_not_read_are_said(open_app):
    answers = {('GET', '/incus/projects/tenant-a/limits'): (502, {'error': 'The limits of project tenant-a could not be read: timeout'})}
    app = open_app(layout='modern', answers=answers)
    page = _to_pools(app)
    page.locator('button', has_text='tenant-a').first.click()
    lim = page.locator('[data-incus-proj-limits="tenant-a"]')
    lim.wait_for(timeout=5000)
    err = lim.locator('[data-incus-read-error="limits"]')
    err.wait_for(timeout=5000)
    assert 'could not be read: timeout' in err.inner_text()
    assert lim.locator('[data-incus-proj-nolimits]').count() == 0
    app.server.answers.clear()
    err.locator('button').click()
    assert _wait(page, lambda: lim.get_attribute('data-incus-read-state') == 'ok')


def test_runtime_a_project_without_limits_says_so(open_app):
    app = open_app(layout='modern')
    page = _to_pools(app)
    page.locator('button', has_text='default').first.click()
    lim = page.locator('[data-incus-proj-limits="default"]')
    lim.wait_for(timeout=5000)
    assert _wait(page, lambda: lim.locator('[data-incus-proj-nolimits]').count() == 1)


def test_runtime_a_proxmox_cluster_keeps_its_pool_manager(open_app):
    """Counterproof: the pools of the PVE cluster keep the manager and show no limits of Incus."""
    app = open_app(layout='modern')
    page = _to_pools(app, cluster='c1')
    page.get_by_title('Manage Pools').first.wait_for(timeout=5000)
    assert page.locator('[data-incus-proj-note]').count() == 0
    assert say3a('poolPermissionsDesc') in page.locator('[data-pool-perms-desc]').inner_text()
    assert page.locator('[data-incus-proj-limits]').count() == 0
    assert page.get_by_text(say3a('incusProjSelect'), exact=True).count() == 0
    assert not seen(app, 'GET', '/limits')


def test_runtime_projects_or_their_guests_that_were_not_read_are_no_empty_list(open_app):
    answers = {('GET', '/pools'): (503, {'error': 'The projects of this cluster were not read yet'})}
    app = open_app(layout='modern', answers=answers)
    page = _to_pools(app)
    box = page.locator('[data-incus-proj-unread]')
    box.wait_for(timeout=5000)
    assert 'were not read yet' in box.inner_text()
    assert page.get_by_text(say3a('incusProjNone'), exact=True).count() == 0
    # read again: a project whose guests could not be told says '-', not 0
    app.server.answers.clear()
    app.server.pools[1]['members_unread'] = True
    box.locator('button').click()
    page.locator('button', has_text='tenant-a').first.wait_for(timeout=5000)
    assert '- VMs' in page.locator('button', has_text='tenant-a').first.inner_text()
    assert '4 VMs' in page.locator('button', has_text='default').first.inner_text()
