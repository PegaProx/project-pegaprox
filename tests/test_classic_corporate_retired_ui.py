"""Classic Corporate is gone with 1.6: in the browser a stored or pinned 'corporate' is the redesign.

Until 1.6 classic Corporate said under its header that it is frozen and offered the switch to
Corporate Redesigned (bar and header button), and the layout choices showed its card to an
account still on it. Now the server moves those accounts and the lock
(tests/test_classic_corporate_retired.py), and the page reads a 'corporate' that still comes
along (a lock kept in this browser, an older server) the same way, in contexts.js:

  - an account on 'corporate' opens Corporate Redesigned, sends nothing to get there and keeps
    its palette (light, dark or the system choice of the top bar toggle);
  - a lock on 'corporate', read or kept in this browser, pins the redesign;
  - My Profile, the first-login choice and the lock select of Settings > Server offer Modern,
    Corporate Redesigned and Cloud, for an account on 'corporate' and under such a lock too;
  - the frozen notice, its switch and the header button are gone from the source.

The runtime tests drive the built bundle in headless Chromium against the lock-aware fake
server of tests/test_interface_lock_ui.py and skip where Playwright is not installed.
LW Nov 2026, MK Dec 2026
"""
import ast
import json
import re

import pytest

from test_ha_ui import _read, browser  # noqa: F401  (browser is a fixture)
from test_interface_lock_ui import _to_server_tab, open_page  # noqa: F401  (open_page is a fixture)

REDESIGN = 'corporate-redesigned'
NOTICE = '[data-corp-classic-notice]'
SWITCH = '[data-corp-switch]'
BODY = '() => [document.body.getAttribute("data-layout"), document.body.dataset.corpVariant || null]'


# --- source --------------------------------------------------------------------------------

def test_the_notice_and_the_switch_are_gone():
    dash = _read('web', 'src', 'dashboard.js')
    for gone in ('data-corp-classic-notice', 'data-corp-switch', 'corpClassicNoticeClosed', 'offerCorpRedesigned',
                 'switchToCorpRedesigned', 'hdrCorpSwitch', "'corp-classic-notice'"):
        assert gone not in dash, gone
    for name in ('dashboard.js', 'create_modals.js', 'settings_modal.js', 'contexts.js'):
        assert "t('corpClassic" not in _read('web', 'src', name), name


def test_no_choice_offers_classic_corporate():
    for name in ('dashboard.js', 'create_modals.js'):
        src = _read('web', 'src', name)
        assert not re.search(r"ui_layout: 'corporate'[,\s}]", src), name
        assert "pickLayout('corporate')" not in src, name
        assert "t('layoutCorporate')" not in src and "t('layoutCorporateDesc')" not in src, name
    assert '<option value="corporate">' not in _read('web', 'src', 'settings_modal.js')


def test_the_browser_reads_corporate_as_the_server_does():
    from pegaprox.core.db import RETIRED_UI_LAYOUTS
    ctx = _read('web', 'src', 'contexts.js')
    found = re.search(r'const RETIRED_LAYOUTS = (\{[^}]*\});', ctx)
    assert found
    js = re.sub(r'(\w[\w-]*)\s*:', r"'\1':", found.group(1))
    assert ast.literal_eval(js) == RETIRED_UI_LAYOUTS
    # where the account and the lock come in: the session check, the login, the preferences
    # answer, the lock read and its copy in this browser, and the layout hook itself
    assert ctx.count('setUser(me);') == 2
    assert 'ui_layout: currentUiLayout(data.ui_layout),' in ctx
    assert 'const layout = currentUiLayout(d.layout);' in ctx
    assert "const layout = currentUiLayout(layoutLock || user?.ui_layout || 'modern');" in ctx


def test_the_bundle_was_rebuilt():
    built = _read('web', 'index.html')
    assert 'RETIRED_LAYOUTS' in built and 'withCurrentLayout' in built
    assert 'data-corp-classic-notice' not in built and 'data-corp-switch' not in built


# --- runtime -------------------------------------------------------------------------------

def _variant(app):
    return app.page.evaluate(BODY)


def _redesign_drawn(app):
    app.page.wait_for_function('() => document.body.dataset.corpVariant === "redesigned"', timeout=10000)
    app.page.locator('.cr-header').first.wait_for(timeout=10000)


@pytest.mark.parametrize('theme,corp,want', [
    ('corporateDark', '', ''), ('corporateLight', 'light', 'light')], ids=['dark', 'light'])
def test_runtime_an_account_on_corporate_opens_the_redesign(open_page, theme, corp, want):
    app = open_page(layout='corporate', language='en', theme=theme,
                    init_js=f"try {{ localStorage.setItem('corp-theme', '{corp}'); }} catch (e) {{}}")
    _redesign_drawn(app)
    assert _variant(app) == ['corporate', 'redesigned']
    assert app.page.evaluate('document.body.dataset.corpTheme || ""') == want
    assert app.page.locator(NOTICE).count() == 0 and app.page.locator(SWITCH).count() == 0
    assert app.page.locator('header.sticky').count() == 0
    # nothing is saved for it: the server moved the account already
    assert app.server.puts == []
    assert not app.errors, app.errors


def test_runtime_a_system_choice_stays(open_page):
    app = open_page(layout='corporate', language='en', theme='system',
                    init_js="try { localStorage.setItem('pegaprox-theme', 'system'); } catch (e) {}")
    _redesign_drawn(app)
    assert app.page.evaluate("localStorage.getItem('pegaprox-theme')") == 'system'
    assert app.server.puts == []
    assert not app.errors, app.errors


@pytest.mark.parametrize('own', ['modern', 'corporate', REDESIGN])
def test_runtime_a_corporate_lock_pins_the_redesign(open_page, own):
    app = open_page(admin=False, layout=own, language='en', lock={'layout': 'corporate'})
    _redesign_drawn(app)
    assert _variant(app) == ['corporate', 'redesigned']
    assert app.page.locator('[data-layout-pick]').count() == 0
    assert app.page.locator(NOTICE).count() == 0 and app.page.locator(SWITCH).count() == 0
    assert json.loads(app.page.evaluate("localStorage.getItem('pegaprox-ui-lock')"))['layout'] == REDESIGN
    assert not app.errors, app.errors


def test_runtime_a_corporate_lock_kept_in_this_browser_pins_the_redesign(open_page):
    # the read fails, the copy of the last answer is from before 1.6
    last = json.dumps({'layout': 'corporate', 'language': '', 'admins': False})
    app = open_page(admin=False, layout='modern', language='en', lock_fails=True,
                    init_js=f"try {{ localStorage.setItem('pegaprox-ui-lock', '{last}'); }} catch (e) {{}}")
    _redesign_drawn(app)
    assert _variant(app) == ['corporate', 'redesigned']
    assert not app.errors, app.errors


def _profile_cards(app):
    page = app.page
    page.locator('[data-user-menu]').first.click()
    page.get_by_text('My Profile').first.click()
    card = page.locator('[data-layout-pick="corporate-redesigned"]')
    card.wait_for(timeout=5000)
    page.wait_for_timeout(300)
    return card, card.locator('xpath=..').locator(':scope > button .text-center > span').evaluate_all(
        "ns => ns.map(n => n.innerText.split('\\n')[0].trim())")


def test_runtime_my_profile_offers_no_classic_corporate_to_an_account_on_it(open_page):
    app = open_page(layout='corporate', language='en', theme='corporateDark')
    _redesign_drawn(app)
    card, names = _profile_cards(app)
    assert names == ['Modern', 'Corporate Redesigned', '☁️ Cloud'], names
    # the redesign is the account's layout now, its card is the selected one
    assert 'border-proxmox-orange' in card.get_attribute('class')
    assert app.page.get_by_text('Classic enterprise style').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_first_login_choice_offers_no_classic_corporate(open_page):
    app = open_page(layout='corporate', language='en', layout_chosen=False, wait='picker')
    picks = app.page.locator('[data-layout-pick]').evaluate_all('bs => bs.map(b => b.dataset.layoutPick)')
    assert REDESIGN in picks
    names = app.page.evaluate("""() => Array.from(document.querySelectorAll('.fixed button'))
        .filter(b => b.querySelector('.h-20')).map(b => b.querySelector('.text-center span').innerText.split('\\n')[0].trim())""")
    assert names == ['Modern', 'Corporate Redesigned', 'Cloud'], names
    assert app.page.get_by_text('Classic enterprise style').count() == 0
    assert not app.errors, app.errors


def test_runtime_the_lock_select_shows_a_corporate_pin_as_the_redesign(open_page):
    # an older server answers the classic value; the select has no option for it
    app = open_page(admin=True, language='en', lock={'layout': 'corporate'})
    page = _to_server_tab(app)
    values = page.locator('#ui-layout-lock option').evaluate_all('os => os.map(o => o.value)')
    assert values == ['', 'modern', REDESIGN, 'cloud'], values
    assert page.locator('#ui-layout-lock').input_value() == REDESIGN
    assert not app.errors, app.errors
