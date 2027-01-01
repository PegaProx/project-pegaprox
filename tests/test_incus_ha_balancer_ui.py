"""The healing of an Incus cluster and the balancer on it in the web UI (#542, phase 3b, B5).

The Settings tab of an Incus cluster (Modern and Corporate Redesigned) has a Healing card and a
balancer card in place of the HA and balancing sections of Proxmox VE; Cloud shows the Healing card
as its HA page, and the Datacenter summary of Corporate Redesigned says it beside the quorum an Incus
cluster has none of. The card reads GET .../ha/status (enabled, healing_threshold, offline_threshold,
remote_pools, nodes, protected_vms, recovery_in_progress) and says what it read: a status that did
not come is said with a retry and never as healing off. Only an administrator sets the threshold
(PUT .../incus/healing {healing_threshold}); without a remote pool Incus would evacuate a member
and bring no guest back, so a threshold above 0 goes out only with accept_local ticked. The
balancer card says that only running stateful VMs move, live, and keeps dry run until it is
switched off; each setting goes by PATCH .../config and counts as saved only where the answer names
it in updated_fields, else the switch goes back and the page says so. Balance now shows what the
server answered (a refusal while Incus balances itself). The members excluded from balancing come
from GET .../excluded-nodes. The Proxmox VE cluster of the same page keeps its HA and balancing
sections (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui3b.py. LW Dec 2026
"""
import copy

import pytest

from _incus_ui3a import say3a
from _incus_ui3b import HA_STATUS, open_app, seen, writes  # noqa: F401
from test_ha_ui import browser  # noqa: F401
from test_incus_cluster_views_ui import _modern_cluster, _refused, _wait


def _settings(app, cluster='Lab'):
    page = app.page
    if cluster == 'Lab':
        _modern_cluster(app)
    else:
        page.get_by_text(cluster, exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
    page.locator('button', has_text='Settings').first.click()
    page.wait_for_timeout(400)
    return page


def _heal(page):
    card = page.locator('[data-incus-heal]').first
    card.wait_for(timeout=8000)
    _wait(page, lambda: card.get_attribute('data-incus-heal-state') != 'loading')
    return card


def _fact(card, k):
    return card.locator(f'[data-incus-heal-fact="{k}"] span').nth(1).inner_text().strip()


def test_runtime_modern_the_healing_is_read_and_its_threshold_set(open_app):
    app = open_app(layout='modern')
    page = _settings(app)
    card = _heal(page)
    assert card.get_attribute('data-incus-heal-state') == 'ok'
    assert card.locator('[data-incus-heal-on]').get_attribute('data-incus-heal-on') == '1'
    assert _fact(card, 'offline') == '20 s' and _fact(card, 'remote') == 'ceph1' and _fact(card, 'guests') == '1'
    assert 'incus-3 (offline)' in _fact(card, 'members')
    assert card.locator('[data-incus-heal-noremote]').count() == 0
    box = card.locator('[data-incus-heal-input]')
    assert box.input_value() == '300'
    save = card.locator('[data-incus-heal-save]')
    assert save.is_disabled()                      # nothing changed yet
    box.fill('abc')
    assert card.locator('[data-incus-heal-bad]').count() == 1 and save.is_disabled()
    box.fill('600')
    reads = len(seen(app, 'GET', '/ha/status'))
    save.click()
    assert _wait(page, lambda: writes(app, 'PUT', '/incus/healing'))
    assert writes(app, 'PUT', '/incus/healing')[0][2] == {'healing_threshold': 600}
    # read again after the save, the answer of Incus is what is shown
    assert _wait(page, lambda: len(seen(app, 'GET', '/ha/status')) > reads)
    assert _wait(page, lambda: card.locator('[data-incus-heal-said="ok"]').count() == 1)
    assert box.input_value() == '600'
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_without_a_remote_pool_a_threshold_needs_accept_local(open_app):
    ha = dict(copy.deepcopy(HA_STATUS), healing_threshold=0, enabled=False, remote_pools=[], protected_vms=[])
    refusal = (409, {'error': 'No remote pool: Incus would evacuate the member and bring no guest back',
                     'code': 'INCUS_NO_REMOTE_POOL'})
    app = open_app(layout='modern', ha=ha)
    page = _settings(app)
    card = _heal(page)
    # off is said as off, and the missing remote pool is a warning
    assert card.locator('[data-incus-heal-on]').get_attribute('data-incus-heal-on') == '0'
    assert card.locator('[data-incus-heal-noremote]').count() == 1
    assert _fact(card, 'remote') == '-'
    card.locator('[data-incus-heal-input]').fill('120')
    save = card.locator('[data-incus-heal-save]')
    assert save.is_disabled(), 'a threshold without a remote pool went out without accept_local'
    card.locator('[data-incus-heal-local]').check()
    app.server.answers[('PUT', '/incus/healing')] = refusal
    save.click()
    assert _wait(page, lambda: writes(app, 'PUT', '/incus/healing'))
    assert writes(app, 'PUT', '/incus/healing')[0][2] == {'healing_threshold': 120, 'accept_local': True}
    said = card.locator('[data-incus-heal-said="error"]')
    said.wait_for(timeout=5000)
    assert refusal[1]['error'] in said.inner_text()
    # switched off again needs no accept_local
    app.server.answers.clear()
    card.locator('[data-incus-heal-input]').fill('0')
    assert card.locator('[data-incus-heal-local]').count() == 0 and save.is_disabled()   # 0 is what was read
    assert not app.errors, app.errors


def test_runtime_a_status_that_was_not_read_is_never_healing_off(open_app):
    app = open_app(layout='modern', ha=(503, {'error': 'The healing status of this cluster was not read: no answer'}))
    page = _settings(app)
    card = _heal(page)
    assert card.get_attribute('data-incus-heal-state') == 'unread'
    err = card.locator('[data-incus-read-error="ha-status"]')
    assert 'was not read: no answer' in err.inner_text()
    assert card.locator('[data-incus-heal-on]').count() == 0 and card.locator('[data-incus-heal-form]').count() == 0
    assert say3a('incusHealOff') not in card.inner_text()
    app.server.ha = copy.deepcopy(HA_STATUS)
    err.locator('button').click()
    assert _wait(page, lambda: card.get_attribute('data-incus-heal-state') == 'ok')
    assert card.locator('[data-incus-heal-on]').get_attribute('data-incus-heal-on') == '1'


def test_runtime_healing_in_progress_is_said(open_app):
    ha = dict(copy.deepcopy(HA_STATUS), recovery_in_progress=['incus-3'])
    app = open_app(layout='modern', ha=ha)
    card = _heal(_settings(app))
    assert 'incus-3' in card.locator('[data-incus-heal-recovering]').inner_text()


def test_runtime_the_members_incus_healed_are_said_until_they_are_restored(open_app):
    """LW Dec 2026 - healed (core/incus_ha.py): the members Incus took out, Evacuated until someone
    restores them. Said in the card of Modern and Corporate Redesigned and on the Datacenter line,
    beside a heal in progress; none when the list is empty."""
    said = say3a('incusHealHealed')
    assert said != 'incusHealHealed'
    ha = dict(copy.deepcopy(HA_STATUS), healed=['incus-3'])
    ha['nodes']['incus-3']['healed'] = True
    app = open_app(layout='modern', ha=ha)
    card = _heal(_settings(app))
    line = card.locator('[data-incus-heal-healed]')
    assert line.count() == 1 and line.inner_text().strip() == f'{said}: incus-3'
    assert card.locator('[data-incus-heal-recovering]').count() == 0
    assert not app.errors, app.errors

    cr = open_app(layout='corporate-redesigned', ha=ha)
    page = cr.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="settings"]').first.click()
    assert _heal(page).locator('[data-incus-heal-healed]').inner_text().strip() == f'{said}: incus-3'
    page.locator('[data-cr-tab="datacenter"]').first.click()
    dc = page.locator('[data-cr-dc-line="healed"]')
    dc.wait_for(timeout=8000)
    assert dc.inner_text().strip() == f'{said}: incus-3'
    assert page.locator('[data-cr-dc-line="healing-now"]').count() == 0
    assert not _refused(cr), _refused(cr)
    assert not cr.errors, cr.errors

    # restored: the list is empty and nothing is said
    app = open_app(layout='corporate-redesigned', ha=dict(copy.deepcopy(HA_STATUS), healed=[]))
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="datacenter"]').first.click()
    page.locator('[data-cr-dc-line="healing"]').wait_for(timeout=8000)
    page.wait_for_timeout(400)
    assert page.locator('[data-cr-dc-line="healed"]').count() == 0
    page.locator('[data-cr-tab="settings"]').first.click()
    assert _heal(page).locator('[data-incus-heal-healed]').count() == 0


def test_runtime_a_proxmox_cluster_says_no_healed_member(open_app):
    """Counterproof: the PVE cluster of the same page has no healing line and no card to say it in."""
    app = open_app(layout='modern', ha=dict(copy.deepcopy(HA_STATUS), healed=['incus-3']))
    page = _settings(app, cluster='Testi')
    page.get_by_text(say3a('proxmoxNativeHa'), exact=True).first.wait_for(timeout=8000)
    assert page.locator('[data-incus-heal-healed]').count() == 0
    cr = open_app(layout='corporate-redesigned', ha=dict(copy.deepcopy(HA_STATUS), healed=['incus-3']))
    cr.page.locator('.corp-tree-item', has_text='Testi').first.click()
    cr.page.locator('[data-cr-tab="datacenter"]').first.click()
    cr.page.locator('[data-cr-dc-sum]').first.wait_for(timeout=8000)
    cr.page.wait_for_timeout(800)
    assert cr.page.locator('[data-cr-dc-line="healed"]').count() == 0
    assert not app.errors and not cr.errors, (app.errors, cr.errors)


def test_runtime_cloud_an_account_that_is_no_admin_reads_the_healing_and_sets_nothing(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM], admin=False)
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text=say3a('cloudNavHa')).first.click()
    card = _heal(page)
    assert card.get_attribute('data-incus-heal-state') == 'ok'
    assert card.locator('[data-incus-heal-form]').count() == 0
    assert card.locator('[data-incus-heal-admin-only]').count() == 1
    assert not writes(app, 'PUT', '/incus/healing')


def test_runtime_cloud_the_ha_page_of_an_incus_cluster_is_its_healing(open_app):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM])
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    nav = [x.strip() for x in page.locator('.cloud-nav-item').all_inner_texts()]
    assert say3a('cloudNavHa') in nav, nav
    page.locator('.cloud-nav-item', has_text=say3a('cloudNavHa')).first.click()
    card = _heal(page)
    assert card.locator('[data-incus-heal-form]').count() == 1
    # none of the HA of Proxmox VE: its groups and resources are not read for an Incus cluster
    assert not [c for c in app.server.calls if '/ha/groups' in c[1] or '/ha/resources' in c[1]], app.server.calls
    assert not _refused(app), _refused(app)


def _bal(page):
    card = page.locator('[data-incus-bal]').first
    card.wait_for(timeout=8000)
    return card


def _flip(card, key):
    card.locator(f'[data-incus-bal-toggle="{key}"] .toggle-switch').click()


def test_runtime_modern_the_balancer_moves_live_vms_only_and_keeps_dry_run(open_app):
    app = open_app(layout='modern')
    page = _settings(app)
    card = _bal(page)
    assert card.locator('[data-incus-bal-live-only]').count() == 1
    # what Proxmox VE balances besides: containers, local disks, a prediction; none of it here
    for gone in ('balanceContainers', 'balanceLocalDisks', 'predictiveBalancing', 'excludedPools'):
        assert say3a(gone) not in card.inner_text(), gone
    assert card.locator('[data-incus-bal-dry]').count() == 0
    _flip(card, 'dry_run')
    assert _wait(page, lambda: writes(app, 'PATCH', '/config'))
    assert writes(app, 'PATCH', '/config')[0][2] == {'dry_run': True}
    assert card.locator('[data-incus-bal-toggle="dry_run"]').get_attribute('data-on') == '1'
    assert card.locator('[data-incus-bal-dry]').count() == 1
    _flip(card, 'auto_migrate')
    assert _wait(page, lambda: len(writes(app, 'PATCH', '/config')) == 2)
    assert writes(app, 'PATCH', '/config')[1][2] == {'auto_migrate': True}
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_a_setting_the_server_did_not_keep_goes_back(open_app):
    """The edit route of an Incus cluster leaves out a field it does not take and still answers 200:
    the switch that only looked as if it did something goes back, and the page says so."""
    app = open_app(layout='modern', kept=())
    page = _settings(app)
    card = _bal(page)
    _flip(card, 'dry_run')
    assert _wait(page, lambda: writes(app, 'PATCH', '/config'))
    assert _wait(page, lambda: card.locator('[data-incus-bal-toggle="dry_run"]').get_attribute('data-on') == '0')
    assert _wait(page, lambda: say3a('incusBalNotKept').split('{')[0] in page.locator('body').inner_text())


def test_runtime_balance_now_says_what_the_server_answered(open_app):
    why = 'Incus balances this cluster itself (cluster.rebalance.threshold is set): PegaProx moves nothing'
    answers = {('POST', '/balance-now'): (409, {'error': why, 'code': 'INCUS_REBALANCE_ON'})}
    app = open_app(layout='modern', answers=answers)
    page = _settings(app)
    card = _bal(page)
    card.locator('[data-incus-bal-now]').click()
    said = card.locator('[data-incus-bal-now-said="error"]')
    said.wait_for(timeout=5000)
    assert why in said.inner_text()
    app.server.answers.clear()
    page.wait_for_timeout(300)
    card.locator('[data-incus-bal-now]').click()
    assert _wait(page, lambda: card.locator('[data-incus-bal-now-said="ok"]').count() == 1)
    assert 'Balance check started' in card.locator('[data-incus-bal-now-said]').inner_text()
    assert len(writes(app, 'POST', '/balance-now')) == 2


def test_runtime_the_members_excluded_from_balancing(open_app):
    app = open_app(layout='modern', excluded=['incus-3'])
    page = _settings(app)
    card = _bal(page)
    row = card.locator('[data-incus-bal-excluded-node="incus-3"]')
    row.wait_for(timeout=5000)
    row.locator('button').click()
    assert _wait(page, lambda: writes(app, 'DELETE', '/excluded-nodes/incus-3'))
    assert _wait(page, lambda: card.locator('[data-incus-bal-excluded-node]').count() == 0)
    card.locator('[data-incus-bal-exclude-pick]').select_option('incus-2')
    card.locator('[data-incus-bal-exclude]').click()
    assert _wait(page, lambda: writes(app, 'POST', '/excluded-nodes/incus-2'))
    assert _wait(page, lambda: card.locator('[data-incus-bal-excluded-node="incus-2"]').count() == 1)


def test_runtime_an_exclusion_list_that_was_not_read_is_said(open_app):
    answers = {('GET', '/excluded-nodes'): (503, {'error': 'the configuration could not be read'})}
    app = open_app(layout='modern', answers=answers)
    card = _bal(_settings(app))
    err = card.locator('[data-incus-read-error="excluded-nodes"]')
    err.wait_for(timeout=5000)
    assert 'could not be read' in err.inner_text()
    # LW Dec 2026 - the card names the members (incusNoExcludedMembers), and says none of them when nothing was read
    assert say3a('incusNoExcludedMembers') not in card.inner_text() and say3a('noExcludedNodes') not in card.inner_text()
    assert card.locator('[data-incus-bal-exclude]').count() == 0


def test_runtime_corporate_redesigned_the_settings_and_the_datacenter_line(open_app):
    ha = dict(copy.deepcopy(HA_STATUS), recovery_in_progress=['incus-3'])
    app = open_app(layout='corporate-redesigned', ha=ha)
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="settings"]').first.click()
    card = _heal(page)
    assert card.get_attribute('data-incus-heal-state') == 'ok' and _bal(page).count() == 1
    page.locator('[data-cr-tab="datacenter"]').first.click()
    line = page.locator('[data-cr-dc-line="healing"]')
    line.wait_for(timeout=8000)
    # 'Not read yet' while it is read, then what it read
    assert _wait(page, lambda: 'Not read' not in line.inner_text())
    assert say3a('incusHealTitle') in line.inner_text()
    assert 'incus-3' in page.locator('[data-cr-dc-line="healing-now"]').inner_text()
    assert not _refused(app), _refused(app)
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_a_status_not_read_is_said_on_the_datacenter_line(open_app):
    app = open_app(layout='corporate-redesigned', ha=(503, {'error': 'no answer from Incus'}))
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="datacenter"]').first.click()
    line = page.locator('[data-cr-dc-line="healing"]')
    line.wait_for(timeout=8000)
    assert _wait(page, lambda: 'no answer from Incus' in line.inner_text())
    assert say3a('incusHealOff') not in line.inner_text()


def test_runtime_a_proxmox_cluster_keeps_its_ha_and_balancing(open_app):
    """Counterproof: the PVE cluster of the same page has its balancing and HA sections, and none of
    the Incus cards; its Datacenter summary has no healing line, its Cloud HA page the PVE groups."""
    app = open_app(layout='modern')
    page = _settings(app, cluster='Testi')
    page.get_by_text(say3a('balancingConfig'), exact=True).first.wait_for(timeout=8000)
    assert page.get_by_text(say3a('proxmoxNativeHa'), exact=True).count() >= 1
    assert page.locator('[data-incus-heal]').count() == 0 and page.locator('[data-incus-bal]').count() == 0
    assert not seen(app, 'GET', '/excluded-nodes')

    cr = open_app(layout='corporate-redesigned')
    cr.page.locator('.corp-tree-item', has_text='Testi').first.click()
    cr.page.locator('[data-cr-tab="datacenter"]').first.click()
    cr.page.locator('[data-cr-dc-sum]').first.wait_for(timeout=8000)
    cr.page.wait_for_timeout(800)
    assert cr.page.locator('[data-cr-dc-line="healing"]').count() == 0

    from test_ha_ui import CLUSTER, VM
    cl = open_app(layout='cloud', clusters=[CLUSTER], resources=[VM])
    cl.page.locator('.cloud-shell').first.wait_for(timeout=10000)
    cl.page.locator('.cloud-nav-item', has_text=say3a('cloudNavHa')).first.click()
    cl.page.wait_for_timeout(1500)
    assert cl.page.locator('[data-incus-heal]').count() == 0
    assert cl.page.locator('.cloud-mounted').count() >= 1


def test_runtime_guests_that_were_not_counted_and_the_warnings_of_incus_are_said(open_app):
    why = 'the volumes of pool ceph1 could not be read: timeout'
    ha = dict(copy.deepcopy(HA_STATUS), protected_vms=None, protected_error=why,
              warnings=['Incus waits cluster.offline_threshold (20 s) at least before it heals'])
    app = open_app(layout='modern', ha=ha)
    card = _heal(_settings(app))
    # a count that was not made is no 0
    assert _fact(card, 'guests') == '-'
    assert card.locator('[data-incus-heal-fact="guests"] [title]').get_attribute('title') == why
    assert 'offline_threshold (20 s)' in card.locator('[data-incus-heal-warnings]').inner_text()
    # the route takes a week at most
    card.locator('[data-incus-heal-input]').fill('604801')
    assert card.locator('[data-incus-heal-bad]').count() == 1
    card.locator('[data-incus-heal-input]').fill('604800')
    assert card.locator('[data-incus-heal-bad]').count() == 0 and not card.locator('[data-incus-heal-save]').is_disabled()


# -- LW Dec 2026 - what a confined caller is not told, the wait Incus keeps, and saves that overlap ----------------

LAYOUTS = ['modern', 'corporate-redesigned', 'cloud']


def _heal_in(app, layout):
    page = app.page
    if layout == 'modern':
        return _heal(_settings(app))
    if layout == 'corporate-redesigned':
        page.locator('.corp-tree-item', has_text='Lab').first.click()
        page.locator('[data-cr-tab="settings"]').first.click()
        return _heal(page)
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.locator('.cloud-nav-item', has_text=say3a('cloudNavHa')).first.click()
    return _heal(page)


def _open(open_app, layout, **kw):
    if layout == 'cloud':
        from test_incus_cluster_views_ui import INCUS, VM
        kw.setdefault('clusters', [INCUS])
        kw.setdefault('resources', [VM])
    return open_app(layout=layout, **kw)


def _dc_line(app):
    page = app.page
    page.locator('[data-cr-tab="datacenter"]').first.click()
    line = page.locator('[data-cr-dc-line="healing"]')
    line.wait_for(timeout=8000)
    assert _wait(page, lambda: 'Not read' not in line.inner_text())
    return line


# the healing status of a caller confined to some guests (api/clusters.py ha_status_answer): whether it is on,
# their members and guests; no threshold, no pools of the cluster
CONFINED_HA = {'enabled': True, 'nodes': {'incus-2': {'status': 'online'}}, 'recovery_in_progress': [],
               'protected_vms': [{'vmid': 102, 'name': 'vm1', 'node': 'incus-2', 'type': 'qemu'}]}


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_remote_pools_a_confined_caller_is_not_told_of_are_no_missing_pool(open_app, layout):
    app = _open(open_app, layout, ha=copy.deepcopy(CONFINED_HA))
    card = _heal_in(app, layout)
    assert card.get_attribute('data-incus-heal-state') == 'ok'
    assert card.locator('[data-incus-heal-on]').get_attribute('data-incus-heal-on') == '1'
    assert card.locator('[data-incus-heal-noremote]').count() == 0, card.inner_text()
    assert _fact(card, 'remote') == '-'
    if layout == 'corporate-redesigned':
        line = _dc_line(app)
        assert say3a('incusHealNoRemote') not in line.inner_text(), line.inner_text()
        assert line.locator('.cr-dot-warning').count() == 0
    assert not app.errors, app.errors


def test_runtime_corporate_redesigned_an_empty_pool_list_still_warns_on_the_datacenter_line(open_app):
    """Counterproof: remote_pools [] of a status that names them is no remote pool, said as before."""
    ha = dict(copy.deepcopy(HA_STATUS), remote_pools=[])
    app = open_app(layout='corporate-redesigned', ha=ha)
    app.page.locator('.corp-tree-item', has_text='Lab').first.click()
    line = _dc_line(app)
    assert say3a('incusHealNoRemote') in line.inner_text() and line.locator('.cr-dot-warning').count() == 1


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_healing_says_the_wait_incus_keeps(open_app, layout):
    """healing_threshold 5 below cluster.offline_threshold 20: Incus heals after 20 s (effective_threshold)."""
    ha = dict(copy.deepcopy(HA_STATUS), healing_threshold=5, offline_threshold=20, effective_threshold=20)
    app = _open(open_app, layout, ha=ha)
    card = _heal_in(app, layout)
    said = card.locator('[data-incus-heal-on]').inner_text().strip()
    assert said == say3a('incusHealOn').replace('{s}', '20'), said
    # what is set stays in the box
    assert card.locator('[data-incus-heal-input]').input_value() == '5'
    if layout == 'corporate-redesigned':
        line = _dc_line(app)
        assert say3a('incusHealOn').replace('{s}', '20') in line.inner_text(), line.inner_text()
        assert say3a('incusHealOn').replace('{s}', '5') not in line.inner_text()


# LW Dec 2026 - a standalone server keeps a threshold and heals nothing: enabled false is what the server says
STANDALONE_HA = dict(copy.deepcopy(HA_STATUS), enabled=False, clustered=False,
                     warnings=['A standalone Incus server has no other member to heal its guests on'])


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_healing_the_server_says_is_off_is_off_whatever_the_threshold(open_app, layout):
    app = _open(open_app, layout, ha=copy.deepcopy(STANDALONE_HA))
    card = _heal_in(app, layout)
    state = card.locator('[data-incus-heal-on]')
    assert state.get_attribute('data-incus-heal-on') == '0'
    assert state.inner_text().strip() == say3a('incusHealOff'), state.inner_text()
    # the threshold that is set stays in the box, and why it heals nothing is said
    assert card.locator('[data-incus-heal-input]').input_value() == '300'
    assert 'no other member' in card.locator('[data-incus-heal-warnings]').inner_text()
    if layout == 'corporate-redesigned':
        line = _dc_line(app)
        assert say3a('incusHealOff') in line.inner_text(), line.inner_text()
        assert say3a('incusHealOn').replace('{s}', '300') not in line.inner_text(), line.inner_text()
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_a_status_without_enabled_goes_by_the_threshold(open_app, layout):
    """Counterproof: where the status names no enabled, the threshold says it, as before."""
    ha = {k: v for k, v in copy.deepcopy(HA_STATUS).items() if k != 'enabled'}
    app = _open(open_app, layout, ha=ha)
    card = _heal_in(app, layout)
    assert card.locator('[data-incus-heal-on]').get_attribute('data-incus-heal-on') == '1'
    assert card.locator('[data-incus-heal-on]').inner_text().strip() == say3a('incusHealOn').replace('{s}', '300')
    if layout == 'corporate-redesigned':
        assert say3a('incusHealOn').replace('{s}', '300') in _dc_line(app).inner_text()


def _bal_in(app, layout):
    page = app.page
    if layout == 'modern':
        return _bal(_settings(app))
    page.locator('.corp-tree-item', has_text='Lab').first.click()
    page.locator('[data-cr-tab="settings"]').first.click()
    return _bal(page)


def _on(card, key):
    return card.locator(f'[data-incus-bal-toggle="{key}"]').get_attribute('data-on')


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_an_older_save_that_fails_leaves_a_newer_edit_as_it_is(open_app, layout):
    """Two saves of dry_run overlap: the first is answered only after two newer ones were kept, and with an
    error. The switch stays where the newer edit and the server have it."""
    app = open_app(layout=layout)
    page = app.page
    card = _bal_in(app, layout)
    assert _on(card, 'dry_run') == '0'
    app.server.park('PATCH', r'/config$')
    _flip(card, 'dry_run')
    assert _wait(page, lambda: len(app.server.parked) == 1)
    app.server.parks.clear()
    _flip(card, 'dry_run')
    assert _wait(page, lambda: len(writes(app, 'PATCH', '/config')) == 1)
    _flip(card, 'dry_run')
    assert _wait(page, lambda: len(writes(app, 'PATCH', '/config')) == 2)
    assert [b for _p, _q, b in writes(app, 'PATCH', '/config')] == [{'dry_run': False}, {'dry_run': True}]
    assert _on(card, 'dry_run') == '1'
    app.server.let_go((500, {'error': 'database is locked'}))
    assert _wait(page, lambda: 'database is locked' in page.locator('body').inner_text())
    assert _on(card, 'dry_run') == '1', 'an older failed save put back what the newer edit replaced'
    assert card.locator('[data-incus-bal-dry]').count() == 1


@pytest.mark.parametrize('layout', ['modern', 'corporate-redesigned'])
def test_runtime_balance_now_starts_after_the_settings_are_kept_and_not_after_one_failed(open_app, layout):
    app = open_app(layout=layout)
    page = app.page
    card = _bal_in(app, layout)
    # dry run switched on and Balance now pressed before the pause of the save ran out
    app.server.park('PATCH', r'/config$')
    _flip(card, 'dry_run')
    card.locator('[data-incus-bal-now]').click()
    assert _wait(page, lambda: len(app.server.parked) == 1)
    assert not writes(app, 'POST', '/balance-now'), 'the check started before dry run was saved'
    app.server.let_go()
    assert _wait(page, lambda: writes(app, 'POST', '/balance-now'))
    assert [b for _p, _q, b in writes(app, 'PATCH', '/config')] == [{'dry_run': True}]
    assert _wait(page, lambda: card.locator('[data-incus-bal-now-said="ok"]').count() == 1)
    # a save that is out when Balance now is pressed, and fails: no check
    app.server.park('PATCH', r'/config$')
    _flip(card, 'auto_migrate')
    assert _wait(page, lambda: len(app.server.parked) == 1)
    card.locator('[data-incus-bal-now]').click()
    assert _wait(page, lambda: card.locator('[data-incus-bal-now]').is_disabled())
    app.server.let_go((500, {'error': 'database is locked'}))
    said = card.locator('[data-incus-bal-now-said="error"]')
    said.wait_for(timeout=5000)
    assert say3a('incusBalNowUnsaved') in said.inner_text()
    assert len(writes(app, 'POST', '/balance-now')) == 1
    assert _on(card, 'auto_migrate') == '0'
