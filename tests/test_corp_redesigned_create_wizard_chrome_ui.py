"""Corporate Redesigned creates a VM in a wizard of its own (web/src/cr_create.js), the dialog of the
redesign's kit: where it opens, how it behaves as a dialog, and that it fits the window.

- Create new VM of the Resources tab and New VM of a node's menu open it (the node's menu on that
  node); a container, Modern and classic Corporate keep the classic wizard.
- role=dialog with aria-modal and its title; the focus goes in, Tab stays in, Escape closes it and the
  focus goes back. Escape in the open tag list closes the list only.
- At 1366x768 and 1600x900, dark and light, every step with every fold open and three disks: no
  horizontal scroll in the page or the dialog, every step pill whole, the dialog the same height.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/_cr_create_rig.py and skip where Playwright is not installed. MK Dec 2026
"""
import re

import pytest

from _create_wizard_rig import VM, open_wizard
from _cr_create_rig import (DASHES, DIALOG, IMAGE, NODES_STATUS, OTHER_ISO, CrApp, CrWizardServer, browser, cr_app,  # noqa: F401
                            field, next_step, no_hscroll, open_cr, step_id, wait_preview)
from test_ha_ui import CLUSTER, NODE_METRICS

STEPS = ['general', 'os', 'system', 'disks', 'cpu', 'memory', 'network', 'confirm']


def test_runtime_create_new_vm_opens_the_redesigned_wizard_and_a_container_the_classic_one(cr_app):
    app = cr_app()
    page = open_cr(app)
    assert page.locator(f'{DIALOG} [data-cr-cw="qemu"]').count() == 1
    assert page.locator('.corp-vm-modal').count() == 0
    page.locator(f'{DIALOG} [data-cr-cw-cancel]').click()
    page.locator(DIALOG).wait_for(state='detached', timeout=3000)
    page.locator('button', has_text='Create new Container').first.click()
    page.locator('input[placeholder="my-container"]').wait_for(timeout=8000)
    assert page.locator('[data-cr-cw]').count() == 0
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', ['modern', 'corporate'])
def test_runtime_modern_and_classic_corporate_keep_the_classic_wizard(cr_app, layout):
    app = cr_app(layout)
    page = open_wizard(app, layout)
    assert page.locator('[data-cr-cw]').count() == 0
    assert page.locator('input[placeholder="my-virtual-machine"]').count() == 1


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
    page.locator(f'{DIALOG} [data-cr-cw-fold="general-adv"] > button').click()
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


def test_runtime_enter_in_a_field_does_not_move_on(cr_app):
    page = open_cr(cr_app())
    field(page, 'name').fill('web-01')
    field(page, 'name').press('Enter')
    page.wait_for_timeout(200)
    assert step_id(page) == 'general'


def _walk(page, every_fold):
    """Every step with Advanced on (every fold open), three disks, one of them imported"""
    page.locator(f'{DIALOG} [data-cr-cw-field="advanced"]').check(force=True)
    seen = []
    for sid in STEPS:
        assert step_id(page) == sid
        if sid == 'os':
            field(page, 'iso').select_option(OTHER_ISO)
        if sid == 'disks':
            page.locator(f'{DIALOG} [data-cr-cw-add="disk"]').click()
            page.locator(f'{DIALOG} [data-cr-cw-add="import"]').click()
            field(page, 'additional_disks[1].import_from').select_option(IMAGE)
        if every_fold:
            for fold in page.locator(f'{DIALOG} [data-cr-cw-fold] > button[aria-expanded="false"]').all():
                fold.click()
        if sid == 'confirm':
            wait_preview(page)
        page.wait_for_timeout(150)
        pills = page.locator(f'{DIALOG} [data-cr-step]').evaluate_all('ls => ls.map(l => l.scrollWidth <= l.clientWidth + 1)')
        box = page.locator(DIALOG).bounding_box()
        seen.append((sid, no_hscroll(page), all(pills), round(box['height']), box['y'] >= 0))
        if sid != 'confirm':
            next_step(page)
    return seen


@pytest.mark.parametrize('size', [(1366, 768), (1600, 900)])
@pytest.mark.parametrize('light', [False, True])
def test_runtime_every_step_fits_the_window(cr_app, size, light):
    app = cr_app(viewport=size, light=light)
    page = open_cr(app)
    seen = _walk(page, every_fold=True)
    for sid, (page_w, inner_w, body_w, body_cw), pills, _h, top in seen:
        assert page_w <= inner_w and body_w <= body_cw, (sid, page_w, inner_w, body_w, body_cw)
        assert pills and top, sid
    assert len({h for *_x, h, _t in seen}) == 1, seen
    foot = page.locator(f'{DIALOG} .cr-sp-foot').bounding_box()
    assert foot['y'] + foot['height'] <= size[1], foot
    assert not app.errors, app.errors


def test_runtime_no_dash_and_no_raw_key_is_shown(cr_app):
    app = cr_app()
    page = open_cr(app)
    texts = []
    page.locator(f'{DIALOG} [data-cr-cw-field="advanced"]').check(force=True)
    for sid in STEPS:
        if sid == 'os':
            field(page, 'iso').select_option(OTHER_ISO)
        if sid == 'confirm':
            wait_preview(page)
        texts.append(page.locator(DIALOG).inner_text())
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
