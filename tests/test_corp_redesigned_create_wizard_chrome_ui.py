"""Corporate Redesigned creates a VM or a container in a wizard of its own (web/src/cr_create.js), the
dialog of the redesign's kit: where it opens, how it behaves as a dialog, and that it fits the window.

- Create new VM and Create new Container of the Resources tab and New VM of a node's menu open it (the
  node's menu on that node); Modern, Cloud and classic Corporate keep the classic wizard.
- role=dialog with aria-modal and its title; the focus goes in, Tab stays in, Escape closes it and the
  focus goes back. Escape in the open tag list or a filter with text in it only closes or clears that.
- At 1366x768, 1600x900 and 2560x1440, dark and light, every step with every fold open and three disks
  (two mount points for a container): no horizontal scroll in the page or the dialog, every step pill
  whole, the dialog the same height, and the first tip of a step inside the dialog's body.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/_cr_create_rig.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import VM, open_wizard
from _cr_create_rig import (CT_DIALOG, DASHES, DIALOG, IMAGE, NODES_STATUS, OTHER_ISO, TEMPLATE, WIZ, CrApp, CrWizardServer,  # noqa: F401
                            browser, cr_app, field, next_step, no_hscroll, open_cr, step_id, wait_preview)
from test_ha_ui import CLUSTER, NODE_METRICS

STEPS = ['general', 'os', 'system', 'disks', 'cpu', 'memory', 'network', 'confirm']
CT_STEPS = ['general', 'template', 'disks', 'cpu', 'memory', 'network', 'dns', 'confirm']
# where a tip opens, from the edges of the dialog's body: [left, right, top, bottom], each 0 or more when whole
TIP_ROOM = '''(btn) => { btn.focus(); const tip = btn.parentElement.querySelector('.cr-vc-tip-text');
    const b = btn.closest('.cr-sb-dbody').getBoundingClientRect(), r = tip.getBoundingClientRect();
    return [r.left - b.left, b.right - r.right, r.top - b.top, b.bottom - r.bottom].map(Math.round); }'''


def test_runtime_create_new_vm_and_container_open_the_redesigned_wizard(cr_app):
    app = cr_app()
    page = open_cr(app)
    assert page.locator(f'{DIALOG} [data-cr-cw="qemu"]').count() == 1
    assert page.locator('.corp-vm-modal').count() == 0
    page.locator(f'{DIALOG} [data-cr-cw-cancel]').click()
    page.locator(DIALOG).wait_for(state='detached', timeout=3000)
    page = open_cr(app, 'Container')
    assert page.locator(f'{CT_DIALOG} [data-cr-cw="lxc"]').count() == 1
    assert page.locator('.corp-vm-modal').count() == 0 and page.locator('input[placeholder="my-container"]').count() == 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('kind', ['VM', 'Container'])
@pytest.mark.parametrize('layout', ['modern', 'cloud'])
def test_runtime_modern_cloud_and_classic_corporate_keep_the_classic_wizard(cr_app, layout, kind):
    app = cr_app(layout)
    if layout == 'cloud':
        page = app.page
        page.locator('.cloud-nav-item', has_text=re.compile(r'^\s*(Virtual Machines|Containers)\s*$')).filter(
            has_text='Virtual Machines' if kind == 'VM' else 'Containers').first.click()
        page.locator('.cloud-page-header-actions button', has_text=f'New {kind}').first.click()
        page.locator(f'input[placeholder="{"my-virtual-machine" if kind == "VM" else "my-container"}"]').wait_for(timeout=8000)
    else:
        page = open_wizard(app, layout, kind)
    assert page.locator('[data-cr-cw]').count() == 0 and page.locator('[data-cr-upd-dialog^="create-"]').count() == 0
    assert page.locator(f'input[placeholder="{"my-virtual-machine" if kind == "VM" else "my-container"}"]').count() == 1


def test_runtime_new_vm_of_a_node_menu_starts_on_that_node(browser):  # noqa: F811
    metrics = {'pve1': NODE_METRICS['pve1'], 'pve2': dict(NODE_METRICS['pve1'])}
    rows = [dict(NODES_STATUS[0]), dict(NODES_STATUS[1], status='online')]
    server = CrWizardServer(layout='corporate-redesigned', clusters=[CLUSTER], metrics=metrics, resources=[VM],
                            role='standalone', nodes_status=rows)
    app = CrApp(browser, server)
    try:
        page = app.page
        page.locator('.corp-tree-item', has_text='Testi').first.click()
        page.locator('.corp-tree-child', has_text='pve2').first.click(button='right')
        page.get_by_text('New VM').first.click()
        page.locator(DIALOG).wait_for(timeout=8000)
        page.wait_for_function('() => document.querySelector(\'[data-cr-cw-field="node"]\').value === "pve2"', timeout=5000)
        assert 'pve2' in page.locator(f'{DIALOG} .cr-sp-sub').inner_text()
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_an_offline_node_is_offered_but_not_taken(cr_app):
    page = open_cr(cr_app())
    node = field(page, 'node')
    assert node.input_value() == 'pve1'
    assert node.locator('option[value="pve2"]').is_disabled()
    assert 'offline' in node.locator('option[value="pve2"]').inner_text()


def test_runtime_the_wizard_is_a_modal_dialog_that_keeps_and_gives_back_the_focus(cr_app):
    app = cr_app()
    page = open_cr(app)
    dlg = page.locator(DIALOG)
    assert dlg.get_attribute('role') == 'dialog' and dlg.get_attribute('aria-modal') == 'true'
    title = page.locator(f'#{dlg.get_attribute("aria-labelledby")}').inner_text()
    assert title == 'Create VM on Testi', title
    assert page.evaluate(f"() => document.querySelector('{DIALOG}').contains(document.activeElement)")
    for _ in range(40):
        page.keyboard.press('Tab')
        assert page.evaluate(f"() => document.querySelector('{DIALOG}').contains(document.activeElement)")
    # Escape in the open tag list closes the list, the next one the dialog
    tags = field(page, 'tags')
    tags.click()
    page.locator(f'{DIALOG} [data-cr-cw-suggest]').wait_for(timeout=3000)
    page.keyboard.press('Escape')
    assert page.locator(f'{DIALOG} [data-cr-cw-suggest]').count() == 0
    assert dlg.count() == 1
    page.keyboard.press('Escape')
    dlg.wait_for(state='detached', timeout=3000)
    opener = page.evaluate('() => document.activeElement && document.activeElement.textContent.trim()')
    assert opener == 'Create new VM', opener


def test_runtime_the_container_wizard_is_a_modal_dialog_that_keeps_and_gives_back_the_focus(cr_app):
    app = cr_app()
    page = open_cr(app, 'Container')
    dlg = page.locator(CT_DIALOG)
    assert dlg.get_attribute('role') == 'dialog' and dlg.get_attribute('aria-modal') == 'true'
    assert page.locator(f'#{dlg.get_attribute("aria-labelledby")}').inner_text() == 'Create container on Testi'
    assert page.locator(f'{CT_DIALOG} .cr-sp-sub').inner_text() == 'LXC · pve1 · ID 105'
    assert page.evaluate(f"() => document.querySelector('{CT_DIALOG}').contains(document.activeElement)")
    for _ in range(40):
        page.keyboard.press('Tab')
        assert page.evaluate(f"() => document.querySelector('{CT_DIALOG}').contains(document.activeElement)")
    # every step heading takes the focus as the step opens
    field(page, 'password').fill('secret1')
    field(page, 'password_again').fill('secret1')
    next_step(page)
    assert page.evaluate('() => document.activeElement.tagName') == 'H3'
    assert page.evaluate('() => document.activeElement.textContent') == 'Template'
    # Escape in the template filter clears it, the next one closes the dialog
    filt = page.locator(f'{CT_DIALOG} [data-cr-cw-filter="template"]')
    filt.fill('deb')
    filt.press('Escape')
    assert filt.input_value() == '' and dlg.count() == 1
    filt.press('Escape')
    dlg.wait_for(state='detached', timeout=3000)
    opener = page.evaluate('() => document.activeElement && document.activeElement.textContent.trim()')
    assert opener == 'Create new Container', opener
    assert not app.errors, app.errors


def test_runtime_escape_in_the_iso_filter_clears_it_first(cr_app):
    page = open_cr(cr_app())
    next_step(page)
    filt = page.locator(f'{DIALOG} [data-cr-cw-filter="iso"]')
    filt.fill('debian')
    filt.press('Escape')
    assert filt.input_value() == '' and page.locator(DIALOG).count() == 1
    filt.press('Escape')
    page.locator(DIALOG).wait_for(state='detached', timeout=3000)


def test_runtime_enter_in_a_field_does_not_move_on(cr_app):
    page = open_cr(cr_app())
    field(page, 'name').fill('web-01')
    field(page, 'name').press('Enter')
    page.wait_for_timeout(200)
    assert step_id(page) == 'general'


def _fill(page, sid):
    """What a step needs to pass, and its extra cards: three disks (one imported), two mount points"""
    if sid == 'os':
        field(page, 'iso').select_option(OTHER_ISO)
    if sid == 'disks' and page.locator(f'{WIZ} [data-cr-cw="qemu"]').count():
        page.locator(f'{WIZ} [data-cr-cw-add="disk"]').click()
        page.locator(f'{WIZ} [data-cr-cw-add="import"]').click()
        field(page, 'additional_disks[1].import_from').select_option(IMAGE)
    if sid == 'general' and page.locator(f'{WIZ} [data-cr-cw="lxc"]').count():
        field(page, 'password').fill('secret1')
        field(page, 'password_again').fill('secret1')
    if sid == 'template':
        page.wait_for_function("""() => document.querySelectorAll('[data-cr-cw-field="template"] option').length > 1""")
        field(page, 'template').select_option(TEMPLATE)
    if sid == 'disks' and page.locator(f'{WIZ} [data-cr-cw="lxc"]').count():
        page.locator(f'{WIZ} [data-cr-cw-add="mp"]').click()
        page.locator(f'{WIZ} [data-cr-cw-add="mp"]').click()


def _walk(page, steps, every_fold):
    """Every step with Advanced on (every fold open)"""
    page.locator(f'{WIZ} [data-cr-cw-field="advanced"]').check(force=True)
    seen = []
    for sid in steps:
        assert step_id(page) == sid
        _fill(page, sid)
        if every_fold:
            for fold in page.locator(f'{WIZ} [data-cr-cw-fold] > button[aria-expanded="false"]').all():
                fold.click()
        if sid == 'confirm':
            wait_preview(page)
        page.wait_for_timeout(150)
        pills = page.locator(f'{WIZ} [data-cr-step]').evaluate_all('ls => ls.map(l => l.scrollWidth <= l.clientWidth + 1)')
        box = page.locator(WIZ).bounding_box()
        tips = page.locator(f'{WIZ} .cr-cw-step .cr-vc-tip-btn')
        tip = tips.first.evaluate(TIP_ROOM) if tips.count() else [0, 0, 0, 0]
        seen.append((sid, no_hscroll(page), all(pills), round(box['height']), box['y'] >= 0, tip))
        if sid != 'confirm':
            next_step(page)
    return seen


@pytest.mark.parametrize('kind', ['VM', 'Container'])
@pytest.mark.parametrize('size', [(1366, 768), (1600, 900), (2560, 1440)])
@pytest.mark.parametrize('light', [False, True])
def test_runtime_every_step_fits_the_window(cr_app, size, light, kind):
    app = cr_app(viewport=size, light=light)
    page = open_cr(app, kind)
    # the tip of the Advanced switch, at the top right of the body
    assert min(page.locator(f'{WIZ} .cr-cw-adv .cr-vc-tip-btn').evaluate(TIP_ROOM)) >= 0
    seen = _walk(page, STEPS if kind == 'VM' else CT_STEPS, every_fold=True)
    for sid, (page_w, inner_w, body_w, body_cw), pills, _h, top, tip in seen:
        assert page_w <= inner_w and body_w <= body_cw, (sid, page_w, inner_w, body_w, body_cw)
        assert pills and top, sid
        assert min(tip) >= 0, (sid, tip)
    assert len({x[3] for x in seen}) == 1, seen
    foot = page.locator(f'{WIZ} .cr-sp-foot').bounding_box()
    assert foot['y'] + foot['height'] <= size[1], foot
    assert not app.errors, app.errors


@pytest.mark.parametrize('kind', ['VM', 'Container'])
def test_runtime_no_dash_and_no_raw_key_is_shown(cr_app, kind):
    app = cr_app()
    page = open_cr(app, kind)
    texts = []
    page.locator(f'{WIZ} [data-cr-cw-field="advanced"]').check(force=True)
    for sid in (STEPS if kind == 'VM' else CT_STEPS):
        _fill(page, sid)
        if sid == 'confirm':
            wait_preview(page)
        texts.append(page.locator(WIZ).inner_text())
        if sid != 'confirm':
            next_step(page)
    text = '\n'.join(texts)
    assert not any(d in text for d in DASHES)
    assert not re.search(r'\bcr(Cw|Vc)[A-Z]\w+', text), re.findall(r'\bcr(?:Cw|Vc)[A-Z]\w+', text)


def test_runtime_the_german_wizard_says_its_steps_whole(cr_app):
    app = cr_app(language='de', viewport=(1366, 768))
    page = app.page
    page.locator('.corp-tree-item', has_text='Testi').first.click()
    page.wait_for_timeout(500)
    page.locator('button', has_text=re.compile(r'^\s*Ressourcen\s*$')).first.click()
    page.locator('button', has_text='Neue VM erstellen').first.click()
    page.locator(DIALOG).wait_for(timeout=8000)
    pills = page.locator(f'{DIALOG} [data-cr-step]')
    assert pills.first.inner_text() == '1 Allgemein'
    assert all(pills.evaluate_all('ls => ls.map(l => l.scrollWidth <= l.clientWidth + 1)'))
    text = page.locator(DIALOG).inner_text()
    assert not re.search(r'\bcrCw[A-Z]\w+', text), text
    page.locator(f'{DIALOG} [data-cr-cw-cancel]').click()
    page.locator('button', has_text='Neuen Container erstellen').first.click()
    page.locator(CT_DIALOG).wait_for(timeout=8000)
    pills = page.locator(f'{CT_DIALOG} [data-cr-step]')
    assert pills.all_inner_texts()[1] == '2 Template'
    assert all(pills.evaluate_all('ls => ls.map(l => l.scrollWidth <= l.clientWidth + 1)'))
    assert page.locator(f'{CT_DIALOG} .cr-sp-title').inner_text() == 'Container auf Testi erstellen'
    text = page.locator(CT_DIALOG).inner_text()
    assert not re.search(r'\bcr(Cw|Vc)[A-Z]\w+', text), text
