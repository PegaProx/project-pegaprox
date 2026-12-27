"""The rotation of PegaProx's client certificate of an Incus cluster in the Connection check (#542, phase 4b).

The check of an Incus cluster has, for an administrator on the active instance and while the gate serves the route
(INCUS_FEATURES.identity), a Rotate button behind the typed name of the cluster: the name PegaProx keeps for it
(what the server compares), not the name shown. POST .../incus/identity/rotate {confirm}; the answer says what
Incus confirmed: the new fingerprint, and whether the old certificate left the trust store, never that it did when
Incus did not say so. A refusal says whether the old certificate still signs in. An answer that did not come is an
unknown outcome: nothing is offered again before the check has run once more. The check of a Proxmox VE cluster,
and an Incus cluster whose gate lacks the flag, have no such button (counterproof).

The built bundle in headless Chromium against the fake of tests/_incus_ui4b_admin.py. LW Dec 2026
"""
from _incus_ui4b_admin import ROTATED, open_app, writes  # noqa: F401
from test_ha_ui import CLUSTER, browser  # noqa: F401
from test_incus_cluster_views_ui import INCUS, _wait

ROTATE = r'/incus/identity/rotate$'


def _check(app, layout='modern', name='Lab'):
    page = app.page
    if layout == 'modern':
        card = page.locator('.card-hover', has_text=name).first
        card.wait_for(timeout=8000)
        card.locator('button[title="Check connection"]').click()
    else:
        page.locator('.corp-tree-item', has_text=name).first.click(button='right')
        menu = page.locator('.corp-context-menu').first
        menu.wait_for(timeout=3000)
        menu.get_by_text('Check connection').click()
    dialog = page.locator('[data-conn-check]').first
    dialog.wait_for(timeout=5000)
    return page, dialog


def _run(app, dialog):
    before = len(_checks(app))
    dialog.locator('button', has_text='Run').first.click()
    assert _wait(app.page, lambda: len(_checks(app)) > before)
    dialog.locator('[data-check-item="identity"]').wait_for(timeout=5000)


def _checks(app):
    return [c for c in app.server.calls if c == ('GET', '/api/clusters/i1/incus/check')]


def _rotations(app):
    return [b for _p, _q, b in writes(app, 'POST', '/incus/identity/rotate')]


def _open(dialog):
    rot = dialog.locator('[data-incus-rot="i1"]')
    rot.wait_for(timeout=3000)
    rot.locator('[data-incus-rot-open]').click()
    return rot


def test_runtime_modern_the_certificate_is_rotated_behind_the_typed_name_of_the_cluster(open_app):
    # the name shown is another one than the name PegaProx keeps for the cluster: the server compares the latter
    shown = dict(INCUS, display_name='Lab (prod)')
    app = open_app(layout='modern', clusters=[CLUSTER, shown])
    page, dialog = _check(app, name='Lab (prod)')
    _run(app, dialog)
    rot = _open(dialog)
    go = rot.locator('[data-incus-rot-go]')
    assert go.is_disabled()
    rot.locator('[data-incus-rot-confirm]').fill('Lab (prod)')
    assert go.is_disabled()
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    assert not go.is_disabled()
    checks = len(_checks(app))
    go.click()
    out = rot.locator('[data-incus-rot-out="done"]')
    out.wait_for(timeout=5000)
    assert _rotations(app) == [{'confirm': 'Lab'}]
    assert ROTATED['fingerprint'][:16] in out.inner_text() and ROTATED['old_fingerprint'][:16] in out.inner_text()
    assert out.locator('[data-incus-rot-old="removed"]').count() == 1
    # the check runs again with the new certificate
    assert _wait(page, lambda: len(_checks(app)) > checks)
    assert not app.errors, app.errors


def test_runtime_an_old_certificate_incus_did_not_confirm_gone_may_still_be_trusted(open_app):
    body = dict(ROTATED, old_removed=False, warnings=['Incus did not confirm the removal of the old certificate cdcdcdcdcdcd'])
    app = open_app(layout='corporate-redesigned', clusters=[CLUSTER, INCUS], rotate=(200, body))
    page, dialog = _check(app, layout='cr')
    _run(app, dialog)
    rot = _open(dialog)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    out = rot.locator('[data-incus-rot-out="done"]')
    out.wait_for(timeout=5000)
    assert out.locator('[data-incus-rot-old="kept"]').count() == 1
    assert out.locator('[data-incus-rot-old="removed"]').count() == 0
    assert out.locator('[data-incus-rot-warning]').inner_text() == body['warnings'][0]
    assert not app.errors, app.errors


def test_runtime_a_refused_rotation_says_whether_the_old_certificate_still_signs_in(open_app):
    refused = (502, {'error': 'Incus did not take the new certificate', 'code': 'INCUS_UNTRUSTED', 'rotated': False,
                     'signs_in': True})
    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], rotate=refused)
    page, dialog = _check(app)
    _run(app, dialog)
    rot = _open(dialog)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    out = rot.locator('[data-incus-rot-out="refused"]')
    out.wait_for(timeout=5000)
    assert 'Incus did not take the new certificate' in out.inner_text()
    assert out.locator('[data-incus-rot-signs-in="true"]').count() == 1
    assert rot.locator('[data-incus-rot-out="done"]').count() == 0
    assert not app.errors, app.errors


def test_runtime_a_rotation_whose_answer_did_not_come_is_unknown_until_the_check_ran_again(open_app):
    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], lose=[('POST', ROTATE)])
    page, dialog = _check(app)
    _run(app, dialog)
    rot = _open(dialog)
    rot.locator('[data-incus-rot-confirm]').fill('Lab')
    rot.locator('[data-incus-rot-go]').click()
    rot.locator('[data-incus-rot-out="unknown"]').wait_for(timeout=8000)
    assert rot.locator('[data-incus-rot-out="done"], [data-incus-rot-out="refused"]').count() == 0
    go = rot.locator('[data-incus-rot-go]')
    assert go.is_disabled() and rot.locator('[data-incus-rot-confirm]').is_disabled()
    go.click(force=True)
    page.wait_for_timeout(400)
    assert len(_rotations(app)) == 1
    # the check tells which certificate Incus trusts: then a rotation may be asked again
    _run(app, dialog)
    assert _wait(page, lambda: rot.locator('[data-incus-rot-out="unknown"]').count() == 0)
    assert not rot.locator('[data-incus-rot-go]').is_disabled()
    assert len(_rotations(app)) == 1
    assert not app.errors, app.errors


def test_runtime_the_check_of_a_proxmox_cluster_and_a_gate_without_the_flag_have_no_rotation(open_app):
    """Counterproof: the PVE check is as before, and an Incus gate without incus_cluster.rotate_identity shows its
    check without the button."""
    report = {'cluster_id': 'c1', 'cluster_type': 'proxmox', 'connected': True, 'ssh_checked': False,
              'checked_at': '2026-12-26T10:00:00+00:00', 'duration_ms': 800, 'summary': {'ok': 1, 'warn': 0, 'fail': 0, 'skip': 0},
              'items': [{'id': 'quorum', 'kind': 'quorum', 'status': 'ok', 'hint': None, 'quorate': True, 'standalone': False,
                         'nodes_total': 1, 'nodes_online': 1, 'offline': []}]}
    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], extra={('POST', '/api/clusters/c1/connection-check'): (200, report)})
    page, dialog = _check(app, name='Testi')
    dialog.locator('button', has_text='Run').first.click()
    dialog.locator('[data-check-item="quorum"]').wait_for(timeout=5000)
    assert dialog.locator('[data-incus-rot]').count() == 0
    assert dialog.locator('[data-check-toggle="capabilities"]').count() == 1

    app = open_app(layout='modern', clusters=[CLUSTER, INCUS], drop=('identity',))
    page, dialog = _check(app)
    _run(app, dialog)
    assert dialog.locator('[data-incus-rot]').count() == 0
    assert not _rotations(app)
    assert not app.errors, app.errors


def test_runtime_a_standby_offers_no_rotation(open_app):
    app = open_app(layout='corporate-redesigned', role='standby', clusters=[CLUSTER, INCUS])
    page = app.page
    page.locator('.corp-tree-item', has_text='Lab').first.click(button='right')
    menu = page.locator('.corp-context-menu').first
    menu.wait_for(timeout=3000)
    if menu.get_by_text('Check connection').count():
        menu.get_by_text('Check connection').click()
        dialog = page.locator('[data-conn-check]').first
        dialog.wait_for(timeout=5000)
        page.wait_for_timeout(300)
        assert dialog.locator('[data-incus-rot]').count() == 0
    assert not _rotations(app)
