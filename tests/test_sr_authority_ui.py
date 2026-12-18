"""Which copy counts, in the browser (#806).

The plan says which side is authoritative since when and how far the fence of the copies at
the source is: a badge on the card, a banner above the tabs with the ways back (fail back,
discard, fence now, re-arm), a block for marks of an earlier version that wait for a review,
and a column with each guest's copy at the source. A failback, a discard and a word on the
authority are confirmed with the plan's name typed, and with a separate yes where both
copies took writes. The guest views say which copy a guest is; on the copy left at the
source Start is off, in the classic and the corporate layout.

Runs against the stub server of test_ha_ui with Playwright, as the other site recovery UI
tests do. MK Dec 2026
"""
import os
import re

import pytest

from test_ha_ui import CLUSTER, VM, _App, _FakeServer, browser  # noqa: F401
from test_sr_per_guest_failover_ui import REMOTE, _posts, _to_plan

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEYS = ['srFenceOk', 'srFenceWaiting', 'srFenceNotFenced', 'srFenceDiverged', 'srFenceReview', 'srSourceCopy',
        'srAuthBanner', 'srAuthCopies', 'srAuthWayBack', 'srReviewTitle', 'srFailbackDeletes', 'srDiscardHint',
        'srAcceptDiverged', 'srTypePlanName', 'srHeldNotAuthoritative', 'srHeldReview', 'srCopyAuthoritative',
        'srCopyReplica', 'srCopyDetached', 'srDeleteFailedOver', 'srStartAnyway', 'srAlertTitle', 'srAlertHelp',
        'srCopy_owed', 'srCopy_fenced', 'srCopy_failed', 'srCopy_gone', 'srCopy_review', 'srCopy_release']
PLACEHOLDERS = {'srFenceOk': ('{cluster}', '{n}', '{total}'), 'srAuthBanner': ('{cluster}', '{n}', '{time}'),
                'srAuthCopies': ('{cluster}', '{fenced}', '{waiting}', '{failed}'),
                'srHeldNotAuthoritative': ('{plan}', '{cluster}', '{vmid}', '{date}'),
                'srCopyAuthoritative': ('{vmid}', '{cluster}', '{plan}')}


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


# --- source --------------------------------------------------------------------------------

@pytest.mark.parametrize('key', KEYS)
def test_every_string_is_in_every_language_once(key):
    found = len(re.findall(rf'^\s*{key}:', _read('web', 'src', 'translations.js'), re.M))
    assert found == 10, f'{key} is in {found} of 10 language blocks'


def test_the_strings_sit_in_front_of_the_pinned_ha_blocks():
    tr = _read('web', 'src', 'translations.js').split('\n')
    banner = [i for i, line in enumerate(tr) if 'the banners of a group that fails over automatically' in line]
    assert len(banner) == 10
    for i in banner:
        assert re.match(r'^\s+srAlertSummary:', tr[i - 1]), tr[i - 1]


def test_placeholders_survive_translation_and_no_dash_slipped_in():
    tr = _read('web', 'src', 'translations.js')
    for key, phs in PLACEHOLDERS.items():
        values = re.findall(rf'^\s*{key}: ["\'](.*)["\'],$', tr, re.M)
        assert len(values) == 10 and all(all(p in v for p in phs) for v in values), (key, values)
    block = tr[tr.index('// LW Dec 2026 (#806)'):]
    block = block[:block.index('// LW Oct 2026 (#625) - the banners')]
    assert '\u2014' not in block and '\u2013' not in block


def test_the_bundle_was_rebuilt():
    built = _read('web', 'index.html')
    for needle in ('function SrAuthorityBanner(', 'function SrConfirmDialog(', 'function SrGuestBanner(',
                   'data-sr-start-blocked', 'site-recovery/roles/'):
        assert needle in built, needle


# --- runtime -------------------------------------------------------------------------------

def _vm(vmid, name, fence='fenced', failed_over='emergency', note='', diverged=0):
    return {'id': f'v{vmid}', 'vmid': vmid, 'vm_name': name, 'vm_type': 'qemu', 'boot_group': 0, 'boot_delay': 30,
            'failed_over': failed_over, 'failed_over_at': '2026-12-01T08:00:00' if failed_over else '',
            'failed_over_vmid': vmid + 9000 if failed_over else None, 'fence_state': fence if failed_over else '',
            'fence_note': note, 'source_diverged': diverged, 'sr_phase': '', 'last_replication': '2026-12-01T07:00:00'}


def _plan(vms, reachable=True, status='completed', auto=False):
    moved = [v for v in vms if v['failed_over']]
    counts = {k: sum(1 for v in moved if v['fence_state'] == k) for k in ('owed', 'fenced', 'failed', 'gone', 'review')}
    counts['diverged'] = sum(1 for v in moved if v['source_diverged'])
    return {'id': 'p1', 'name': 'DR-Plan-One', 'source_cluster': 'c1', 'target_cluster': 'c2', 'status': status,
            'vms': vms, 'vm_count': len(vms), 'failed_over_count': len(moved),
            'failover_state': 'none' if not moved else ('all' if len(moved) == len(vms) else 'partial'),
            'network_mappings': {}, 'storage_mappings': {}, 'auto_failover': auto, 'failover_timeout': 120,
            'authority': {'since': '2026-12-01T08:00:00', 'fence_counts': counts, 'source_reachable': reachable,
                          'source_configured': True}}


OK_ACTIONS = {a: (200, {'message': f'{a} started', 'status': 'running'})
              for a in ('failback', 'discard', 'authority', 'fence', 'rearm')}


def _open(browser, plan, layout='modern', roles=None, resources=None):
    from pegaprox.utils.rbac import get_user_permissions
    perms = sorted(get_user_permissions({'username': 'admin', 'role': 'admin'}))
    listed = {k: v for k, v in plan.items() if k != 'vms'}
    extra = {('GET', '/api/site-recovery/plans'): (200, [listed]),
             ('GET', '/api/site-recovery/plans/p1'): (200, plan),
             ('GET', '/api/site-recovery/plans/p1/events'): (200, []),
             ('GET', '/api/cross-cluster-replications'): (200, []),
             ('GET', '/api/site-recovery/roles/c1'): (200, roles or {}),
             ('GET', '/api/site-recovery/roles/c2'): (200, {}),
             ('POST', '/api/sse/token'): (200, {})}
    extra.update({('POST', f'/api/site-recovery/plans/p1/{a}'): r for a, r in OK_ACTIONS.items()})
    server = _FakeServer(role='active', layout=layout, language='en', clusters=[CLUSTER, REMOTE],
                         resources=resources or [VM], permissions=perms, extra=extra)
    app = _App(browser, server)
    app.dialogs = []
    app.page.on('dialog', lambda d: (app.dialogs.append(d.message), d.accept()))
    return app


@pytest.fixture
def open_app(browser):
    apps = []

    def _go(plan, **kw):
        app = _open(browser, plan, **kw)
        apps.append(app)
        return app
    yield _go
    for app in apps:
        app.ctx.close()


@pytest.mark.parametrize('layout', ['modern', 'corporate', 'cloud'])
def test_runtime_a_fenced_plan_says_the_target_counts(open_app, layout):
    app = open_app(_plan([_vm(100, 'web01'), _vm(101, 'db01', fence='gone')]), layout=layout)
    _to_plan(app, layout)
    page = app.page
    badge = page.locator('[data-sr-fence-badge]').first
    assert badge.get_attribute('data-sr-fence-badge') == 'srFenceOk'
    assert badge.inner_text() == 'Target counts, copies at Testi fenced (2/2)'
    banner = page.locator('[data-sr-authority]')
    assert banner.get_attribute('data-sr-authority') == 'ok'
    text = banner.inner_text()
    assert 'Remote counts for 2 guest(s) since' in text
    assert 'Their copies on Testi: 2 fenced or gone, 0 waiting, 0 not fenced.' in text
    assert page.locator('[data-sr-banner-action="fence"]').count() == 0
    page.locator('button', has_text='Protected VMs').first.click()
    assert page.locator('[data-sr-guest-copy="100"]').inner_text().strip() == 'fenced'
    assert page.locator('[data-sr-guest-copy="101"]').inner_text().strip() == 'gone'
    assert not app.errors, app.errors


def test_runtime_a_copy_not_fenced_while_the_source_answers_is_red_and_can_be_fenced_now(open_app):
    plan = _plan([_vm(100, 'web01', fence='failed', note='node pve2 is offline'), _vm(101, 'db01', fence='owed')])
    app = open_app(plan)
    _to_plan(app, 'modern')
    page = app.page
    assert page.locator('[data-sr-fence-badge]').first.inner_text() == 'Copy at Testi not fenced (2)'
    assert page.locator('[data-sr-authority]').get_attribute('data-sr-authority') == 'alert'
    page.locator('[data-sr-banner-action="fence"]').click()
    page.wait_for_timeout(300)
    assert len(_posts(app, 'fence')) == 1
    page.locator('button', has_text='Protected VMs').first.click()
    cell = page.locator('[data-sr-guest-copy="100"]').inner_text()
    assert 'not fenced' in cell and 'node pve2 is offline' in cell


def test_runtime_a_site_still_away_is_amber_and_offers_no_fence(open_app):
    app = open_app(_plan([_vm(100, 'web01', fence='owed')], reachable=False))
    _to_plan(app, 'modern')
    page = app.page
    assert page.locator('[data-sr-fence-badge]').first.inner_text() == 'Waiting for Testi: 1 to fence'
    banner = page.locator('[data-sr-authority]')
    assert banner.get_attribute('data-sr-authority') == 'waiting'
    assert 'Testi is not reachable' in banner.inner_text()
    assert page.locator('[data-sr-banner-action="fence"]').count() == 0


def test_runtime_failback_asks_for_the_name_and_the_diverged_yes(open_app):
    plan = _plan([_vm(100, 'web01'), _vm(101, 'db01', diverged=1), _vm(102, 'app01', fence='owed')])
    app = open_app(plan)
    _to_plan(app, 'modern')
    page = app.page
    assert page.locator('[data-sr-fence-badge]').first.inner_text() == 'Split brain stopped (1)'
    page.locator('[data-sr-banner-action="failback"]').click()
    picker = page.locator('[data-sr-pick="failback"]')
    picker.wait_for(timeout=5000)
    # 102's copy at the source is not fenced yet: not offered
    assert picker.locator('[data-sr-pick-row="102"] input').is_disabled()
    assert picker.locator('[data-sr-pick-unfenced]').count() == 1
    picker.locator('[data-sr-pick-start]').click()
    dlg = page.locator('[data-sr-confirm="failback"]')
    dlg.wait_for(timeout=5000)
    dlg.locator('[data-sr-confirm-name]').fill('DR-Plan-One')
    assert dlg.locator('[data-sr-confirm-go]').is_disabled(), 'went without the yes for the diverged guest'
    dlg.locator('[data-sr-ack-diverged] input').check()
    dlg.locator('[data-sr-offline]').check()
    dlg.locator('[data-sr-confirm-go]').click()
    page.wait_for_timeout(300)
    assert _posts(app, 'failback') == [{'vmids': [100, 101], 'confirm': 'DR-Plan-One', 'offline': True,
                                        'accept_diverged': True, 'accept_diverged_vmids': [101]}]
    assert not app.errors, app.errors


def test_runtime_discard_keeps_or_deletes_the_copies(open_app):
    app = open_app(_plan([_vm(100, 'web01'), _vm(101, 'db01', failed_over='')]))
    _to_plan(app, 'modern')
    page = app.page
    page.locator('[data-sr-banner-action="discard"]').click()
    picker = page.locator('[data-sr-pick="discard"]')
    picker.wait_for(timeout=5000)
    assert picker.locator('[data-sr-pick-start]').inner_text() == 'Discard (1)'
    picker.locator('[data-sr-pick-start]').click()
    dlg = page.locator('[data-sr-confirm="discard"]')
    dlg.wait_for(timeout=5000)
    assert dlg.locator('[data-sr-mode="keep"]').is_checked()
    dlg.locator('[data-sr-mode="delete"]').check()
    dlg.locator('[data-sr-confirm-name]').fill('DR-Plan-One')
    dlg.locator('[data-sr-confirm-go]').click()
    page.wait_for_timeout(300)
    assert _posts(app, 'discard') == [{'vmids': [100], 'confirm': 'DR-Plan-One', 'mode': 'delete'}]


def test_runtime_marks_of_an_earlier_version_ask_which_copy_counts(open_app):
    app = open_app(_plan([_vm(100, 'web01', fence='review'), _vm(101, 'db01', fence='review')], status='failed',
                         auto=True))
    _to_plan(app, 'modern')
    page = app.page
    block = page.locator('[data-sr-review]')
    assert block.get_attribute('data-sr-review') == '2'
    assert 'Which copy counts?' in block.inner_text()
    # the last run failed with auto-failover on: the banner offers the re-arm
    assert 'auto-failover waits until the plan is re-armed' in page.locator('[data-sr-authority]').inner_text()
    page.locator('[data-sr-review-side="target"]').click()
    dlg = page.locator('[data-sr-confirm="authority"]')
    dlg.wait_for(timeout=5000)
    assert 'the copies at the source are fenced' in dlg.inner_text()
    dlg.locator('[data-sr-confirm-name]').fill('DR-Plan-One')
    dlg.locator('[data-sr-confirm-go]').click()
    page.wait_for_timeout(300)
    assert _posts(app, 'authority') == [{'vmids': [100, 101], 'confirm': 'DR-Plan-One', 'side': 'target'}]
    page.locator('[data-sr-banner-action="rearm"]').click()
    page.wait_for_timeout(300)
    assert len(_posts(app, 'rearm')) == 1


HELD = {'100': {'role': 'source_held', 'plan_id': 'p1', 'plan': 'DR-Plan-One', 'cluster': 'c2',
                'cluster_name': 'Remote', 'vmid': 9100, 'since': '2026-12-01T08:00:00', 'fence_state': 'fenced',
                'fence_note': '', 'diverged': False}}
STOPPED = dict(VM, status='stopped', uptime=0)


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_the_copy_left_at_the_source_says_so_and_does_not_start(open_app, layout):
    from test_ha_ui import _open_resources
    app = open_app(_plan([_vm(100, 'web01')]), layout=layout, roles=HELD, resources=[STOPPED])
    page = app.page
    _open_resources(app)
    if layout == 'modern':
        page.locator('button[title="Compact View"]').first.click()
        page.locator('div.cursor-pointer', has_text='web01').first.click()
        page.get_by_text('Quick Actions').wait_for(timeout=5000)
    else:
        page.locator('span', has_text='web01').first.click()
        page.get_by_text('Snapshots').first.wait_for(timeout=5000)
    banner = page.locator('[data-sr-guest-banner="source_held"]').first
    banner.wait_for(timeout=5000)
    text = banner.inner_text()
    assert 'Not authoritative' in text and 'Remote as 9100' in text and 'DR-Plan-One' in text
    start = page.locator('[data-sr-start-blocked]').first
    assert start.is_disabled() and 'Not authoritative' in start.get_attribute('title')
    assert not [c for c in app.server.calls if c[1].endswith('/start')]
    assert not app.errors, app.errors


def test_runtime_the_copy_that_counts_and_a_replica_say_what_they_are(open_app):
    from test_ha_ui import _open_resources
    copy = {'100': {'role': 'authoritative_copy', 'plan_id': 'p1', 'plan': 'DR-Plan-One', 'cluster': 'c2',
                    'cluster_name': 'Remote', 'vmid': 100, 'since': '2026-12-01T08:00:00'}}
    app = open_app(_plan([_vm(100, 'web01')]), roles=copy, resources=[VM])
    page = app.page
    _open_resources(app)
    page.locator('button[title="Compact View"]').first.click()
    page.locator('div.cursor-pointer', has_text='web01').first.click()
    banner = page.locator('[data-sr-guest-banner="authoritative_copy"]').first
    banner.wait_for(timeout=5000)
    assert 'Authoritative copy of guest 100 on Remote' in banner.inner_text()
    assert page.locator('[data-sr-start-blocked]').count() == 0


def test_runtime_a_replica_starts_after_a_yes_and_the_yes_goes_with_the_second_ask(open_app):
    from test_ha_ui import _open_resources
    replica = dict(STOPPED, tags='pegaprox-replica;xcrepl-job-j1')
    app = open_app(_plan([_vm(100, 'web01')]), resources=[replica])
    start = '/api/clusters/c1/vms/pve1/qemu/100/start'
    app.server.extra[('POST', start)] = (409, {'error': 'Guest 100 is a replica kept stopped by cross-cluster '
                                                        'replication.', 'code': 'SR_REPLICA_CONFIRM'})
    page = app.page
    _open_resources(app)
    page.locator('button[title="Compact View"]').first.click()
    page.locator('div.cursor-pointer', has_text='web01').first.click()
    banner = page.locator('[data-sr-guest-banner="replica"]').first
    banner.wait_for(timeout=5000)
    assert 'Replica kept stopped' in banner.inner_text()
    page.locator('[data-vm-detail-panel] button', has_text='Start').first.click()
    page.wait_for_timeout(800)
    assert app.dialogs and 'Start it anyway?' in app.dialogs[0] and 'replica' in app.dialogs[0]
    assert app.server.bodies.get(start, [])[-1] == {'sr_confirm': True}
