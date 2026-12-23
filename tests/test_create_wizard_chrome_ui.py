"""The create wizard can be read and reached in every layout, at the 1600x1000 the UI tests use.

- Corporate (classic; Corporate Redesigned has a wizard of its own, cr_create.js): the numbered
  stepper was wider than the dialog (857 of 758 px in English) with its scroll bar hidden, so
  the last step read '6' or '6 Optior' even while it was open. It wraps now.
- Corporate: Back on the first step was disabled but looked like an enabled one.
- Modern (and Cloud, which renders it): with OVMF, TPM and HA the Advanced step made the dialog
  taller than the window, header and footer were cut off and Create could not be reached. The
  dialog keeps to the window and the step scrolls between header and footer.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import re

import pytest

from _create_wizard_rig import (TEMPLATE, browser, open_app, open_wizard, select_of, sent,  # noqa: F401
                                step)

CLASSIC_GONE = 'drives a view of classic Corporate, unreachable since 1.6'

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKeyTestKeyTestKeyTestKeyTest0 ops@example'


def _to_last(app, layout, kind):
    page = open_wizard(app, layout, kind)
    if kind == 'VM':
        page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
        step(page, times=5)
    else:
        page.locator('input[placeholder="my-container"]').fill('ct-new')
        step(page)
        select_of(page, TEMPLATE).select_option(TEMPLATE)
        page.locator('textarea[placeholder^="ssh-rsa"]').fill(KEY)
        step(page, times=4)
    return page


def _stepper_box(page):
    return page.locator('.corp-vm-modal .corp-vm-stepper').evaluate('''el => {
        const box = el.getBoundingClientRect();
        const steps = Array.from(el.querySelectorAll('.corp-vm-step')).map(s => {
            const label = s.querySelector('.corp-vm-step-label').getBoundingClientRect();
            return { text: s.textContent.trim(), left: label.left, right: label.right,
                     active: s.classList.contains('active') };
        });
        return { left: box.left, right: box.right, scroll: el.scrollWidth, client: el.clientWidth, steps };
    }''')


@pytest.mark.skip(reason=CLASSIC_GONE)
@pytest.mark.parametrize('layout,kind,language', [
    ('corporate', 'VM', 'en'), ('corporate', 'Container', 'en'), ('corporate', 'VM', 'de'),
])
def test_runtime_the_corporate_stepper_shows_every_step(open_app, layout, kind, language):
    app = open_app(layout, language=language)
    if language == 'en':
        page = _to_last(app, layout, kind)
    else:
        page = app.page
        page.locator('.corp-tree-item', has_text='Testi').first.click()
        page.wait_for_timeout(500)
        page.locator('button', has_text=re.compile(r'^\s*Ressourcen\s*$')).first.click()
        page.locator('button', has_text='Neue VM erstellen').first.click()
        page.locator('.corp-vm-modal .corp-vm-stepper').wait_for(timeout=8000)
    box = _stepper_box(page)
    assert box['scroll'] <= box['client'], box
    for s in box['steps']:
        assert box['left'] <= s['left'] and s['right'] <= box['right'] + 0.5, (s, box)
    if language == 'en':
        active = [s for s in box['steps'] if s['active']]
        assert [s['text'] for s in active] == ['6' + ('Advanced' if kind == 'VM' else 'Options')], active


@pytest.mark.skip(reason=CLASSIC_GONE)
def test_runtime_corporate_back_on_the_first_step_looks_disabled(open_app):
    app = open_app('corporate')
    page = open_wizard(app, 'corporate')
    back = page.locator('.corp-vm-modal-footer button', has_text=re.compile(r'^\s*Back\s*$'))
    assert back.is_disabled()
    first = float(back.evaluate('el => getComputedStyle(el).opacity'))
    assert first < 0.7, first
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page)
    assert float(back.evaluate('el => getComputedStyle(el).opacity')) == 1.0


def test_runtime_modern_reaches_create_on_a_tall_advanced_step(open_app):
    app = open_app('modern', ha_groups=(200, [{'group': 'prod'}]))
    page = _to_last(app, 'modern', 'VM')
    select_of(page, 'ovmf').select_option('ovmf')
    page.locator('label', has_text='Enable TPM').locator('input').check()
    page.locator('label', has_text='Add to Proxmox Native HA').locator('input').check()
    dialog = page.locator('div.max-w-2xl', has=page.locator('h2', has_text='Create new VM')).last
    box = dialog.bounding_box()
    height = page.viewport_size['height']
    assert box['y'] >= 0 and box['y'] + box['height'] <= height, (box, height)
    create = page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last
    cbox = create.bounding_box()
    assert 0 <= cbox['y'] and cbox['y'] + cbox['height'] <= height, cbox
    # the step scrolls inside the dialog, down to its last box
    body = page.locator('[data-create-body]')
    assert body.evaluate('el => el.scrollHeight > el.clientHeight'), 'the step is short enough to need no scroll'
    page.locator('label', has_text='Start after creation').scroll_into_view_if_needed()
    assert dialog.bounding_box()['y'] >= 0
    create.click()
    page.wait_for_timeout(500)
    [body_sent] = sent(app)
    assert body_sent['bios'] == 'ovmf' and body_sent['ha_enabled'] is True, body_sent
