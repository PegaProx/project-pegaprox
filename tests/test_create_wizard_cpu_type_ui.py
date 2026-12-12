"""A new VM starts on the x86-64-v2-AES CPU type, as Proxmox VE's own wizard starts one.

The create wizard and its four quick templates gave every new VM the host type. host hands
the guest every flag of the node's CPU, so the VM can only live-migrate to nodes with the same
CPU; a mixed cluster found out at the first migration. Now the wizard and every quick template
start on x86-64-v2-AES, host stays in the list, and a line under the select says what host
gives and what it costs, in every language. A cluster whose CPU list lacks x86-64-v2-AES
still gets it offered, as the value the wizard starts with.

The runtime tests drive the built bundle in headless Chromium against the fake server of
tests/test_ha_ui.py and skip where Playwright is not installed. MK Dec 2026
"""

# Classic Corporate is gone with 1.6: an account on it opens Corporate Redesigned, which has tests of
# its own. The layouts here no longer list it; a test of a view only it had is skipped until it is
# retargeted or removed with that view.
import os
import re

import pytest

from _create_wizard_rig import browser, open_app, open_wizard, options, select_of, sent, step  # noqa: F401
from pegaprox.core.manager import vm_create_params

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
START = 'x86-64-v2-AES'
PRESETS = ['Ubuntu 24.04 LTS', 'Windows Server 2022', 'Windows 11', 'Minimal Linux']
HINT = "host gives the VM every feature of the node's CPU, but blocks live migration to nodes with a different CPU"
# the banner block that ends every language, see test_ha_lead_ui
BANNERS = '// LW Oct 2026 (#625) - the banners of a group that fails over automatically, for every user'
LANGUAGES = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')


def _create(page):
    page.locator('button', has_text=re.compile(r'^\s*Create new VM\s*$')).last.click()
    page.wait_for_timeout(500)


def _cpu(page):
    # the CPU type select is the one that offers kvm64
    return select_of(page, 'kvm64')


def _advanced(page):
    page.get_by_role('button', name='Advanced', exact=True).last.click()
    _cpu(page).wait_for(timeout=3000)


@pytest.mark.parametrize('layout', ['modern'])
def test_runtime_a_new_vm_starts_on_x86_64_v2_aes(open_app, layout):
    app = open_app(layout)
    page = open_wizard(app, layout)
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    step(page, times=5)
    cpu = _cpu(page)
    assert cpu.input_value() == START
    assert 'host' in options(cpu)
    assert page.get_by_text(HINT).count() == 1
    _create(page)
    [body] = sent(app)
    assert body['cpu'] == START, body
    assert vm_create_params(body, 105)['cpu'] == START
    assert not app.errors, app.errors


def test_runtime_host_stays_selectable(open_app):
    app = open_app('modern')
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    _advanced(page)
    _cpu(page).select_option('host')
    _create(page)
    [body] = sent(app)
    assert body['cpu'] == 'host', body


def test_runtime_every_quick_template_starts_on_x86_64_v2_aes(open_app):
    app = open_app('modern')
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    got = {}
    for label in PRESETS:
        _advanced(page)
        _cpu(page).select_option('host')          # a template sets its own type, not the one left here
        page.get_by_role('button', name='General', exact=True).last.click()
        page.locator('button', has_text=label).first.click()
        _advanced(page)
        got[label] = _cpu(page).input_value()
    assert got == {label: START for label in PRESETS}, got
    assert not app.errors, app.errors


def test_runtime_a_cluster_list_without_it_still_offers_it(open_app):
    app = open_app('modern', extra={('GET', '/api/clusters/c1/hardware-options'): (
        200, {'cpu_types': ['host', 'max', 'kvm64', 'EPYC-Genoa']})})
    page = open_wizard(app, 'modern')
    page.locator('input[placeholder="my-virtual-machine"]').fill('vm-new')
    _advanced(page)
    cpu = _cpu(page)
    assert options(cpu) == [START, 'host', 'max', 'kvm64', 'EPYC-Genoa']
    assert cpu.input_value() == START
    _create(page)
    [body] = sent(app)
    assert body['cpu'] == START, body


def test_runtime_the_hint_is_in_the_language(open_app):
    app = open_app('modern', language='de')
    page = app.page
    page.get_by_text('Testi').first.click()
    page.wait_for_timeout(500)
    page.locator('button', has_text=re.compile(r'^\s*Ressourcen\s*$')).first.click()
    page.locator('button', has_text='Neue VM erstellen').first.click()
    page.get_by_role('button', name='Erweitert', exact=True).last.click()
    _cpu(page).wait_for(timeout=3000)
    assert page.get_by_text('host gibt der VM jede Funktion der CPU des Nodes').count() == 1
    assert page.get_by_text(HINT).count() == 0


def test_the_hint_is_in_every_language_ahead_of_the_banner_block():
    with open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8') as fh:
        src = fh.read()
    starts = [(m.start(), m.group(1)) for m in re.finditer(r'^            ([a-z]{2}): \{$', src, re.M)]
    assert [lang for _pos, lang in starts] == list(LANGUAGES)
    seen = {}
    for n, (pos, lang) in enumerate(starts):
        block = src[pos:starts[n + 1][0] if n + 1 < len(starts) else len(src)]
        hint = re.findall(r"^                cpuHostHint: '((?:[^'\\]|\\.)+)',$", block, re.M)
        assert len(hint) == 1, (lang, hint)
        assert block.index('cpuHostHint:') < block.index(BANNERS), lang
        assert hint[0].startswith('host'), (lang, hint)
        seen[lang] = hint[0]
    assert seen['en'] == HINT.replace("'", "\\'")
    # each language its own text, none left in English
    assert len(set(seen.values())) == len(LANGUAGES), seen
