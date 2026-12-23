"""The container create wizard asks each thing at its own step and says why Create is greyed out.

- Next with an empty hostname set the error but showed nothing: the container step had no place
  for it. It shows like the VM name's now.
- The template was not asked at its step: Next went on without one, and at the end Create was
  greyed out with no reason (its title named only a missing password or key). The template
  step keeps the wizard until one is picked, and a greyed out Create says why next to it, in
  Modern too, where the tabs open the last step directly.
- The root password is checked as PVE checks it, 5 characters or more, and typed twice; the
  second one stays in the browser.
- The CT ID placeholder was German in every language.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import json
import re

import pytest

from _create_wizard_rig import (TEMPLATE, browser, create_button, open_app, open_wizard, select_of, sent,  # noqa: F401
                                step)

CLASSIC_GONE = 'drives a view of classic Corporate, unreachable since 1.6'

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0yTestKeyTestKeyTestKeyTestKeyTest0 ops@example'


def _general(app, layout):
    page = open_wizard(app, layout, 'Container')
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    step(page)
    return page


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_the_hostname_error_shows(open_app, layout):
    app = open_app(layout)
    page = open_wizard(app, layout, 'Container')
    step(page)
    assert page.locator('[data-step-error="name"]').inner_text().strip() == 'Required'
    assert page.locator('input[placeholder="my-container"]').count() == 1      # still on the first step
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    assert page.locator('[data-step-error="name"]').count() == 0


def test_runtime_the_ct_id_placeholder_is_in_the_language(open_app):
    app = open_app('modern')
    page = open_wizard(app, 'modern', 'Container')
    ctid = page.locator('input[type="number"][placeholder^="Next"]')
    assert ctid.count() == 1 and ctid.get_attribute('placeholder') == 'Next: 105'
    assert page.locator('input[placeholder^="Nächste"]').count() == 0


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_the_template_is_asked_at_its_step(open_app, layout):
    app = open_app(layout)
    page = _general(app, layout)
    page.locator('textarea[placeholder^="ssh-rsa"]').fill(KEY)
    step(page)
    err = page.locator('[data-step-error="template"]')
    assert err.inner_text().strip() == 'Pick a template for the container'
    assert select_of(page, TEMPLATE).count() == 1                               # still on the template step
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    step(page)
    page.get_by_text('CPU Cores').first.wait_for(timeout=3000)
    assert page.locator('[data-step-error]').count() == 0


def test_runtime_a_greyed_out_create_says_why_in_modern(open_app):
    # Modern's tabs open the last step with no template picked
    app = open_app('modern')
    page = open_wizard(app, 'modern', 'Container')
    page.locator('input[placeholder="my-container"]').fill('ct-new')
    page.get_by_role('button', name='Options', exact=True).last.click()
    create = create_button(page)
    why = page.locator('[data-create-why]')
    assert create.is_disabled()
    assert why.inner_text().strip() == 'Pick a template for the container' == create.get_attribute('title')
    page.get_by_role('button', name='Template', exact=True).last.click()
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    page.get_by_role('button', name='Options', exact=True).last.click()
    assert why.inner_text().strip() == 'Enter a root password or an SSH public key to create the container.'
    assert app.server.bodies.get('/api/clusters/c1/nodes/pve1/lxc') is None


@pytest.mark.skip(reason=CLASSIC_GONE)
def test_runtime_a_greyed_out_create_says_why_in_corporate(open_app):
    app = open_app('corporate')
    page = _general(app, 'corporate')
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    step(page, times=4)
    create = create_button(page)
    assert create.is_disabled()
    why = page.locator('[data-create-why]')
    assert why.is_visible() and why.inner_text().strip() == 'Enter a root password or an SSH public key to create the container.'


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_a_short_or_mistyped_password_stops_at_its_step(open_app, layout):
    app = open_app(layout)
    page = _general(app, layout)
    select_of(page, TEMPLATE).select_option(TEMPLATE)
    password = page.locator('input[type="password"][placeholder="••••••••"]')
    again = page.locator('input[data-create-pw-confirm]')
    password.fill('abcd')
    step(page)
    # held at the template step with the reason, not sent on to PVE's 400 at the end
    assert page.locator('[data-step-error="password"]').count() == 1, 'the short password went through'
    assert page.locator('[data-step-error="password"]').inner_text().strip() == (
        'The root password needs at least 5 characters')
    password.fill('abcde')
    again.fill('abcdx')
    step(page)
    assert page.locator('[data-step-error="password_confirm"]').inner_text().strip() == 'Passwords do not match'
    again.fill('abcde')
    step(page)
    page.get_by_text('CPU Cores').first.wait_for(timeout=3000)
    step(page, times=3)
    page.locator('button', has_text=re.compile(r'^\s*Create new Container\s*$')).last.click()
    page.wait_for_timeout(500)
    [body] = sent(app, 'lxc')
    assert body['password'] == 'abcde', body
    assert 'abcdx' not in json.dumps(body) and not any('confirm' in k for k in body), body
    assert not app.errors, app.errors
