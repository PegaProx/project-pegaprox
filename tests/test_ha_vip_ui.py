"""The virtual IP card on the HA tab (#625), in the source and in the built bundle.

The leader sets the address (Check runs every check and saves nothing, Save wants the
password and the warnings ticked), a member reads it; every member row says whether it
could hold the address and shows the one line of its install path that gives it the
capabilities. The card renders in all three layouts without overflowing. The runtime tests
drive web/index.html in headless Chromium against the fake server of test_ha_auto_ui.py,
with PUT /api/ha/vip answered in the order of its checks in pegaprox/api/ha.py. They skip
where Playwright is not installed.
LW
"""
import copy
import json
import re
import time

import pytest

from pegaprox.core import ha_vip
from test_ha_auto_ui import _GroupServer
from test_ha_ui import (  # noqa: F401  (browser is a fixture)
    BASE, LANGS, PASSWORD, _App, _blocks, _classes, _iso_ago, _member, _open_ha, _open_ha_in, _read, _toasts,
    _wait_for_toast, browser)

OWN, B, C = 'a' * 32, 'b' * 32, 'c' * 32
VIP = '192.0.2.100'
MAC_A, MAC_B = '52:54:00:aa:00:10', '52:54:00:aa:00:11'
EM_DASH = chr(0x2014)


@pytest.fixture(scope='module')
def modal():
    return _read('web', 'src', 'settings_modal.js')


@pytest.fixture(scope='module')
def card(modal):
    start = modal.index('function HaVipCard(')
    return modal[start:modal.index('\n        // ═══', start)]


@pytest.fixture(scope='module')
def part(modal):
    """Everything this slice adds: from its header to the card's end."""
    start = modal.index('// LW Dec 2026 (#625) - the group\'s virtual IP')
    return modal[start:modal.index('\n        // ═══', modal.index('function HaVipCard(', start))]


def _keys(src):
    keys = set(re.findall(r"'(haVip[A-Za-z0-9]+)'", src))
    return sorted(keys)


# -- source -------------------------------------------------------------------------------------

def test_the_card_and_its_helpers_exist_once(modal):
    for name in ('HaVipCard', 'HaVipFix', 'haVipLine', 'haVipConfig'):
        assert modal.count(f'function {name}(') == 1, name


def test_the_card_sits_after_who_leads_and_before_the_split_panel(modal):
    cards = modal[modal.index('const groupCards = (leader) => {'):modal.index('if (!status) {')]
    assert 'const vip = status.vip && typeof status.vip === \'object\'' in cards
    assert "&& (leader || (status.vip.config && typeof status.vip.config === 'object')) && (" in cards
    assert cards.index('<HaLeadCard') < cards.index('{vip}') < cards.index('{split && (')
    # a removed instance shows none of the group's cards
    assert cards.index('if (status.removed) return null;') < cards.index('const vip')


def test_every_dialog_that_moves_the_lead_says_where_the_address_goes(modal):
    assert "{confirmAction === 'promote' && haVipLine(t, status, 'promote')}" in modal
    assert "(confirmAction === 'unpair' && role === 'active') || (confirmAction === 'remove' && members.length === 1)" in modal
    assert "vipLine={memberEdit.what === 'leader' ? haVipLine(t, status, 'make_leader', auto) : null}" in modal
    assert "vipLine={haVipLine(t, status, 'make_leader', auto)}" in modal
    assert "{haVipLine(t, status, 'force')}" in modal
    line = modal[modal.index('function haVipLine('):modal.index('function HaVipFix(')]
    # only while the group has an address and it is switched on
    assert 'const cfg = haVipConfig(status);' in line and 'if (!cfg) return null;' in line


def test_the_requests_are_what_the_route_reads(card):
    assert "haGroupSend(getAuthHeaders, 'PUT', 'vip', payload, t('pgHaActionFailed'))" in card
    assert ("const payload = dry ? { ...body(), dry_run: true }\n                    : { ...body(), accept: ticked, accept_warnings: reviewed, "
            "...(seen.current ? { seen: seen.current } : {}), ...(sso ? {} : { user_password: password }) };") in card
    for key in ('enabled: form.enabled', 'v4: form.v4.trim()', 'v6: form.v6.trim()', 'hostname: form.hostname.trim()',
                'announce_s:', 'interfaces: Object.fromEntries(Object.entries(form.ifaces).filter(([id]) => current(id)))'):
        assert key in card, key
    api = _read('pegaprox', 'api', 'ha.py')
    route = api[api.index("@bp.route('/api/ha/vip', methods=['PUT'])"):api.index("@bp.route('/api/ha/apply-config'")]
    for code in ('HA_VIP_REFUSED', 'HA_VIP_CONFIRM', "data.get('dry_run') is True", "data.get('accept_warnings')",
                 "data.get('seen')"):
        assert code in route, code
    # the codes the card turns into its own words
    assert "refused.code === 'HA_VIP_REFUSED' ? t('haVipRefused') : refused.code === 'HA_VIP_CONFIRM'" in card


def test_the_states_of_the_server_are_the_states_of_the_card(part):
    for state in ha_vip.STATES:
        assert re.search(rf"\b{state}: \['haVipState", part), state
    for install in ('apt', 'source', 'docker', 'rpm'):
        assert re.search(rf"\b{install}: 'haVipInstall", part), install


def test_every_key_exists_once_per_language_and_nothing_else():
    used = set(_keys(_read('web', 'src', 'settings_modal.js')))
    assert len(used) >= 60
    for lang, block in _blocks().items():
        defined = set(re.findall(r'^ +(haVip\w+): ', block, re.M))
        assert defined == used, (lang, sorted(defined ^ used))
        for key in used:
            assert len(re.findall(r'^ +%s: ' % key, block, re.M)) == 1, (lang, key)


def test_placeholders_survive_translation_and_no_em_dash():
    blocks = _blocks()
    for key in _keys(_read('web', 'src', 'settings_modal.js')):
        en = re.search(r'^ +%s: (.*),$' % key, blocks['en'], re.M).group(1)
        for lang, block in blocks.items():
            value = re.search(r'^ +%s: (.*),$' % key, block, re.M).group(1)
            assert sorted(re.findall(r'\{\w+\}', value)) == sorted(re.findall(r'\{\w+\}', en)), (lang, key)
            assert EM_DASH not in value, (lang, key)


def test_the_english_manual_note_is_the_servers():
    en = _blocks()['en']
    value = re.search(r"^ +haVipManualNote: '(.*)',$", en, re.M).group(1).replace("\\'", "'")
    assert value == ha_vip.MANUAL_NOTE


def test_switched_off_the_line_leaves_the_old_active_of_manual_mode_its_address():
    """Switched off, the leader lets go at once, but an old active of manual mode that is cut
    off from the group renews the address until it hears of the change. The line says so in
    every language, in the words its manual-mode note uses, and the docs say the same."""
    blocks = _blocks()

    def value(lang, key):
        return re.search(r"^ +%s: '(.*)',$" % key, blocks[lang], re.M).group(1).replace("\\'", "'")

    en = value('en', 'haVipSwitchedOff')
    assert 'no instance holds it' not in en
    for words in ('the leader no longer holds it', 'cut off from the group', 'manual mode', 'until it hears of the change',
                  'stop that instance'):
        assert words in en, words
    manual = {'de': 'manuellen modus', 'en': 'manual mode', 'zh': '手动模式', 'pl': 'trybie ręcznym', 'fr': 'mode manuel',
              'es': 'modo manual', 'pt': 'modo manual', 'ko': '수동 모드', 'it': 'modalità manuale', 'ru': 'ручном режиме'}
    assert sorted(manual) == sorted(LANGS)
    for lang, word in manual.items():
        assert word in value(lang, 'haVipManualNote').lower(), lang
        assert word in value(lang, 'haVipSwitchedOff').lower(), lang
    doc = ' '.join(_read('docs', 'ha-virtual-ip.md').split())
    off = doc[doc.index('## Switch it off'):doc.index('## Upgrades and mixed releases')]
    assert 'the only one that holds it' not in off
    assert 'An old active cut off from the group in manual mode may still hold it' in off


def test_the_keys_go_in_front_of_the_pinned_chain():
    """The end of every language is a chain of HA blocks the other tests pin: ours goes in front."""
    for lang, block in _blocks().items():
        ours = block.index('// LW Dec 2026 (#625) - the virtual IP of the group')
        banners = block.index('// LW Oct 2026 (#625) - the banners of a group that fails over automatically')
        assert ours < banners, lang
        between = block[ours:banners]
        assert between.count('\n                //') == 0 or between.rstrip().endswith(','), lang


def test_every_class_is_in_the_static_tailwind_build(part):
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = _classes(part) - {'card', 'field', 'input', 'btn', 'btnGhost'}
    missing = sorted(n for n in names if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_a_tick_belongs_to_the_draft_it_was_given_for(card):
    """The server takes a tick by its code alone: an edit of the draft drops the ticks, the
    gate of Save comes from a check of this draft only, and an answer to a draft that was
    edited or closed meanwhile is dropped."""
    field = card[card.index('const field = (key, value) => {'):card.index('const body = () => ({')]
    assert 'setTicked([]);' in field and 'setFindings(null);' in field and 'draft.current += 1;' in field
    assert 'setPassword' not in field
    assert 'const warns = Array.isArray(findings)' in card
    assert 'vip.findings' not in card[card.index('const warns ='):card.index('const blocked =')]
    send = card[card.index('const send = async (dry) => {'):card.index('const row = (label, value, attr)')]
    assert send.index('if (asked !== draft.current) return;') < send.index('setFindings(res.data.findings)')
    assert "if (res.code === 'HA_VIP_CHANGED') load();" in send


def test_the_name_of_the_virtual_ip_links_to_the_port_of_this_page(card):
    assert "href={`https://${cfg.hostname}${window.location.port ? ':' + window.location.port : ''}`}" in card


def test_no_em_dash_in_the_new_code(part):
    assert EM_DASH not in part


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    for needle in ('function HaVipCard(', 'function haVipLine(', 'data-ha-vip'):
        assert needle in bundle, needle
    for key in _keys(_read('web', 'src', 'settings_modal.js')):
        assert key in bundle, key
    for lang in LANGS:
        if lang == 'en':
            continue
        data = json.loads(_read('web', 'i18n', f'{lang}.json'))
        flat = json.dumps(data)
        assert '"haVipTitle"' in flat, lang


# -- runtime -----------------------------------------------------------------------------------------

def _fam(state='held'):
    held = state == 'held'
    return {'addr': VIP, 'state': state, 'why': '' if held else 'no interface of this host is in a subnet with 192.0.2.100',
            'iface': 'ens18' if held else '', 'mac': MAC_A if held else '', 'since': _iso_ago(300) if held else None,
            'lifetime_s': 14 if held else None, 'last_announce_ago': 12 if held else None,
            'conflict': ['52:54:00:de:ad:01'] if state == 'conflict' else None,
            'in_use': ['52:54:00:de:ad:01'] if state == 'in_use' else None, 'error': '', 'observed': None}


def _row(ch, ready=True, lacks=False, install='apt', reported=True, may_lead=True):
    ok = ready and not lacks
    row = {'instance_id': ch * 32, 'url': f'https://pegaprox-{ch}.example:5000', 'iface': '', 'reported': reported,
           'seen_at': _iso_ago(10), 'may_lead': may_lead}
    if reported:
        row.update(state='standby', install=install, lxc=False, port=5000, listens='all', drop_in=False,
                   privileges={'net_admin': not lacks, 'net_raw': not lacks}, observed={'v4': [MAC_A]},
                   fix=ha_vip.privilege_fix(install), cert_covers=True,
                   families={'v4': {'ready': ok, 'why': '' if ok else 'it lacks CAP_NET_ADMIN and CAP_NET_RAW',
                                    'iface': 'ens18' if ok else '', 'mac': MAC_B, 'held': False,
                                    'candidates': ['ens18']}})
    return row


def _vip(state='held', guarantee='probe', config=True, rows=None, findings=(), lacks=False, holder=OWN):
    cfg = {'enabled': True, 'v4': VIP, 'v6': '', 'hostname': 'pegaprox.example.com', 'announce_s': 60,
           'changed_at': _iso_ago(600)} if config else None
    rows = rows if rows is not None else [_row('b'), _row('c', lacks=True, install='docker')]
    if not config:
        # the server fills a member's families only for the addresses that are set
        rows = [dict(r, families={}) if r.get('reported') else r for r in rows]
    return {'supported': True, 'config': cfg, 'guarantee': guarantee, 'state': state if config else 'off',
            'text': f'Held on ens18 since {_iso_ago(300)}' if state == 'held' else 'not held',
            'families': {'v4': _fam(state)} if config else {},
            'holder': {'instance_id': holder, 'url': '', 'self': holder == OWN} if config and holder else None,
            'members': rows,
            'findings': list(findings), 'manual_note': ha_vip.MANUAL_NOTE if guarantee == 'probe' else None,
            'interfaces': {OWN: '', B: '', C: ''}, 'alerts': [], 'candidates': {'v4': ['ens18']}, 'nets': [],
            'privileges': {'net_admin': not lacks, 'net_raw': not lacks, 'install': 'apt', 'lxc': False,
                           'drop_in_present': False, 'fix': ha_vip.privilege_fix('apt')}}


def _finding(code, level, text, member=None):
    return {'code': code, 'level': level, 'text': text, 'member': member}


class _VipServer(_GroupServer):
    """The group server with the virtual IP: vip in the status, and PUT /api/ha/vip in the order
    of its checks (leader, reauth for a save, findings: block, then warnings not accepted)."""

    def __init__(self, vip=None, vip_findings=(), vip_changed=False, **kw):
        kw.setdefault('auto', None)
        super().__init__(**kw)
        self.vip = copy.deepcopy(vip)
        self.vip_findings = list(vip_findings)
        # another admin's save came in while this one was checked
        self.vip_changed = vip_changed

    def status(self):
        out = super().status()
        if self.vip is not None:
            out['vip'] = copy.deepcopy(self.vip)
        return out

    def vip_route(self, body):
        if self.role != 'active':
            return 409, {'code': 'HA_STANDBY', 'error': 'The virtual IP is set on the leader of a group'}
        dry = body.get('dry_run') is True
        if not dry:
            refusal = self._reauth_refusal(body)
            if refusal:
                return 403, refusal
        findings = self.vip_findings
        if dry:
            return 200, {'success': True, 'dry_run': True, 'changed': False, 'findings': findings, 'vip': self.vip}
        if any(f['level'] == 'block' for f in findings):
            return 409, {'code': 'HA_VIP_REFUSED', 'error': 'The virtual IP cannot be set like this', 'findings': findings}
        # as the route: each warning by its code and the member it is about
        reviewed = {(w.get('code'), w.get('member') or '') for w in body.get('accept_warnings') or []}
        if any(f['level'] == 'warn' and (f['code'], f.get('member') or '') not in reviewed for f in findings):
            return 409, {'code': 'HA_VIP_CONFIRM', 'error': 'Confirm the warnings first', 'findings': findings}
        if self.vip_changed:
            return 409, {'code': 'HA_VIP_CHANGED', 'error': 'The virtual IP was changed meanwhile - open the form again to see what holds now'}
        self.vip['config'] = {'enabled': body.get('enabled'), 'v4': body.get('v4'), 'v6': body.get('v6'),
                              'hostname': body.get('hostname'), 'announce_s': body.get('announce_s'),
                              'changed_at': _iso_ago(0)}
        self.vip['state'] = 'probing'
        return 200, {'success': True, 'changed': True, 'vip': self.vip, 'findings': findings}

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if path != '/api/ha/vip' or not req.url.startswith(BASE):
            return super().handle(route)
        self.calls.append((req.method, path))
        body = json.loads(req.post_data) if req.post_data else {}
        self.bodies.setdefault(path, []).append(body)
        status, data = self.vip_route(body)
        return route.fulfill(status=status, body=json.dumps(data), headers={'Content-Type': 'application/json'})


@pytest.fixture
def open_vip(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, _VipServer(**kw))
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def _no_overflow(locator):
    return locator.evaluate('el => el.scrollWidth <= el.clientWidth + 1')


@pytest.mark.parametrize('layout', ['modern', 'corporate', 'cloud'])
def test_runtime_the_leader_reads_who_holds_it_and_each_members_fix(open_vip, layout):
    app = open_vip(layout=layout, role='active', members=[_member('b'), _member('c')], vip=_vip())
    panel = _open_ha_in(app, layout)
    card = panel.locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    assert card.get_attribute('data-ha-vip') == 'held'
    text = card.inner_text()
    assert text.startswith('Virtual IP') and 'Held here' in text and VIP in text and 'pegaprox.example.com' in text
    assert card.locator('[data-ha-vip-holder]').get_attribute('data-ha-vip-holder') == OWN
    assert f'ens18 · {MAC_A}' in text and '14 s, renewed every 5 s' in text and '12 s ago' in text
    # manual mode: the page says what it guarantees and what not
    note = card.locator('[data-ha-vip-guarantee="probe"]').inner_text()
    assert 'Shut the old active down first' in note
    # b can hold it, c lacks the capabilities: its fix line, for its install path, with a copy button
    assert card.locator(f'[data-ha-vip-member="{B}"]').get_attribute('data-ha-vip-ready') == 'yes'
    row = card.locator(f'[data-ha-vip-member="{C}"]')
    assert row.get_attribute('data-ha-vip-ready') == 'no'
    fix = row.locator('[data-ha-vip-fix]')
    assert fix.get_attribute('data-ha-vip-fix') == 'docker'
    assert ha_vip.privilege_fix('docker') in fix.inner_text() and 'Docker: start with the override' in fix.inner_text()
    assert fix.locator('button').count() == 1
    assert _no_overflow(card)
    assert not app.errors, app.errors


def test_runtime_the_leader_checks_ticks_and_saves(open_vip):
    findings = [_finding('VIP_NOT_EVERYWHERE', 'warn', 'https://pegaprox-c.example:5000 may lead but cannot hold '
                         '192.0.2.100: it lacks CAP_NET_ADMIN and CAP_NET_RAW', C),
                _finding('VIP_PORTS_DIFFER', 'info', 'the members listen on different ports')]
    app = open_vip(role='active', members=[_member('b'), _member('c')], vip=_vip(config=False, holder=None),
                   vip_findings=findings)
    page = app.page
    panel = _open_ha(app, 'active')
    card = panel.locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    assert card.get_attribute('data-ha-vip') == 'off' and card.locator('[data-ha-vip-none]').count() == 1
    card.locator('[data-ha-vip-edit]').click()
    form = card.locator('[data-ha-vip-form]')
    form.wait_for(timeout=3000)
    page.fill('#pgha-vip-v4', VIP)
    page.fill('#pgha-vip-host', 'pegaprox.example.com')
    page.fill(f'#pgha-vip-if-{B}', 'ens19')
    form.locator('[data-ha-vip-check]').click()
    card.locator('[data-ha-vip-finding="VIP_NOT_EVERYWHERE"]').wait_for(timeout=3000)
    sent = app.server.bodies['/api/ha/vip']
    assert sent[-1] == {'enabled': True, 'v4': VIP, 'v6': '', 'hostname': 'pegaprox.example.com', 'announce_s': 60,
                        'interfaces': {OWN: '', B: 'ens19', C: ''}, 'dry_run': True}
    assert card.locator('[data-ha-vip-finding="VIP_PORTS_DIFFER"]').get_attribute('data-ha-vip-level') == 'info'
    save = form.locator('[data-ha-vip-save]')
    page.fill('#pgha-vip-password', PASSWORD)
    # the warning wants its tick first
    assert save.is_disabled()
    form.locator('[data-ha-vip-accept-code="VIP_NOT_EVERYWHERE"]').check()
    assert save.is_enabled()
    save.click()
    assert _wait_for_toast(page, 'Virtual IP saved')
    assert sent[-1] == {'enabled': True, 'v4': VIP, 'v6': '', 'hostname': 'pegaprox.example.com', 'announce_s': 60,
                        'interfaces': {OWN: '', B: 'ens19', C: ''}, 'accept': ['VIP_NOT_EVERYWHERE'],
                        # each warning ticked with the member it is about
                        'accept_warnings': [{'code': 'VIP_NOT_EVERYWHERE', 'member': C}],
                        'user_password': PASSWORD,
                        # what the form opened on, for the server to see a save made since
                        'seen': {'config': None, 'interfaces': {OWN: '', B: '', C: ''}}}
    assert not app.errors, app.errors


def test_runtime_a_blocked_address_keeps_save_off_and_says_why(open_vip):
    findings = [_finding('VIP_IN_USE', 'block', 'another host (de:ad:be:ef:00:01) answers for 192.0.2.100 - pick a free address')]
    app = open_vip(role='active', members=[_member('b')], vip=_vip(config=False, holder=None, rows=[_row('b')]),
                   vip_findings=findings)
    page = app.page
    panel = _open_ha(app, 'active')
    card = panel.locator('[data-ha-vip]')
    card.locator('[data-ha-vip-edit]').click()
    page.fill('#pgha-vip-v4', VIP)
    page.fill('#pgha-vip-password', PASSWORD)
    card.locator('[data-ha-vip-check]').click()
    card.locator('[data-ha-vip-finding="VIP_IN_USE"]').wait_for(timeout=3000)
    assert 'de:ad:be:ef:00:01' in card.inner_text()
    assert card.locator('[data-ha-vip-save]').is_disabled()
    assert ('PUT', '/api/ha/vip') in app.server.calls and len(app.server.bodies['/api/ha/vip']) == 1


def test_runtime_an_edit_after_a_tick_sends_no_tick(open_vip):
    """Check, tick the warning, then change the address: the tick was for the address before,
    Save sends none and the server asks again for this one."""
    findings = [_finding('VIP_NOT_EVERYWHERE', 'warn', 'https://pegaprox-c.example:5000 may lead but cannot hold '
                         '192.0.2.100: it lacks CAP_NET_ADMIN and CAP_NET_RAW', C)]
    app = open_vip(role='active', members=[_member('b'), _member('c')], vip=_vip(config=False, holder=None),
                   vip_findings=findings)
    page = app.page
    card = _open_ha(app, 'active').locator('[data-ha-vip]')
    card.locator('[data-ha-vip-edit]').click()
    form = card.locator('[data-ha-vip-form]')
    page.fill('#pgha-vip-v4', VIP)
    form.locator('[data-ha-vip-check]').click()
    form.locator('[data-ha-vip-accept-code="VIP_NOT_EVERYWHERE"]').check()
    page.fill('#pgha-vip-v4', '192.0.2.101')
    assert form.locator('[data-ha-vip-accept]').count() == 0
    page.fill('#pgha-vip-password', PASSWORD)
    form.locator('[data-ha-vip-save]').click()
    card.locator('[data-ha-vip-refused="HA_VIP_CONFIRM"]').wait_for(timeout=3000)
    sent = app.server.bodies['/api/ha/vip'][-1]
    assert sent['v4'] == '192.0.2.101' and sent['accept'] == []
    # the warning of this draft is back, to be ticked for it
    assert form.locator('[data-ha-vip-accept-code="VIP_NOT_EVERYWHERE"]').count() == 1
    assert not app.errors, app.errors


def test_runtime_switching_it_off_waits_for_no_warning_of_the_running_one(open_vip):
    warn = _finding('VIP_OLD_RELEASE', 'warn', 'https://pegaprox-b.example:5000 has not said whether it can hold a '
                    'virtual IP', B)
    app = open_vip(role='active', members=[_member('b')], vip=_vip(rows=[_row('b')], findings=[warn]))
    page = app.page
    card = _open_ha(app, 'active').locator('[data-ha-vip]')
    card.locator('[data-ha-vip-finding="VIP_OLD_RELEASE"]').wait_for(timeout=5000)
    card.locator('[data-ha-vip-edit]').click()
    form = card.locator('[data-ha-vip-form]')
    form.locator('input[type="checkbox"]').first.uncheck()
    page.fill('#pgha-vip-password', PASSWORD)
    # shown, never a gate
    assert form.locator('[data-ha-vip-accept]').count() == 0
    save = form.locator('[data-ha-vip-save]')
    assert save.is_enabled()
    save.click()
    assert _wait_for_toast(page, 'Virtual IP saved')
    assert app.server.bodies['/api/ha/vip'][-1]['enabled'] is False
    assert not app.errors, app.errors


def test_runtime_before_an_address_a_member_is_ready_by_its_capabilities(open_vip):
    rows = [_row('b'), _row('c', lacks=True, install='docker'), _row('d', reported=False)]
    app = open_vip(role='active', members=[_member('b'), _member('c'), _member('d')],
                   vip=_vip(config=False, holder=None, rows=rows))
    card = _open_ha(app, 'active').locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    b, c = card.locator(f'[data-ha-vip-member="{B}"]'), card.locator(f'[data-ha-vip-member="{C}"]')
    assert b.get_attribute('data-ha-vip-ready') == 'n/a' and b.get_attribute('data-ha-vip-capable') == 'yes'
    assert 'ready for a virtual IP' in b.inner_text()
    assert c.get_attribute('data-ha-vip-ready') == 'n/a' and c.get_attribute('data-ha-vip-capable') == 'no'
    assert 'lacks CAP_NET_ADMIN or CAP_NET_RAW' in c.inner_text() and c.locator('[data-ha-vip-fix]').count() == 1
    d = card.locator(f'[data-ha-vip-member="{"d" * 32}"]')
    assert 'not said' in d.inner_text() and d.get_attribute('data-ha-vip-capable') == 'no'
    assert not app.errors, app.errors


def test_runtime_a_save_another_one_overtook_says_so_and_reloads(open_vip):
    app = open_vip(role='active', members=[_member('b')], vip=_vip(rows=[_row('b')]), vip_changed=True)
    page = app.page
    card = _open_ha(app, 'active').locator('[data-ha-vip]')
    card.locator('[data-ha-vip-edit]').click()
    page.fill('#pgha-vip-v4', '192.0.2.101')
    page.fill('#pgha-vip-password', PASSWORD)
    loads = app.server.calls.count(('GET', '/api/ha/status'))
    card.locator('[data-ha-vip-save]').click()
    refused = card.locator('[data-ha-vip-refused="HA_VIP_CHANGED"]')
    refused.wait_for(timeout=3000)
    assert 'changed meanwhile' in refused.inner_text()
    deadline = time.time() + 3
    while app.server.calls.count(('GET', '/api/ha/status')) == loads and time.time() < deadline:
        # the route handler of the fake runs only while Playwright is called
        page.wait_for_timeout(50)
    assert app.server.calls.count(('GET', '/api/ha/status')) > loads
    assert not app.errors, app.errors


class _SlowSaveServer(_VipServer):
    """A save the test holds until it lets it go, then answered as it stands; and a save whose seen
    is not the config held any more is refused first, as pegaprox/api/ha.py does."""

    def __init__(self, **kw):
        super().__init__(**kw)
        self.hold_save, self.saves = False, []

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if self.hold_save and req.method == 'PUT' and path == '/api/ha/vip':
            self.hold_save = False
            self.saves.append(route)
            return None
        return super().handle(route)

    def let_go(self):
        held, self.saves = self.saves, []
        for route in held:
            super().handle(route)

    def vip_route(self, body):
        def bare(cfg):
            return {k: v for k, v in cfg.items() if k != 'changed_at'} if isinstance(cfg, dict) else None
        seen = body.get('seen')
        if body.get('dry_run') is not True and isinstance(seen, dict) \
                and bare(seen.get('config')) != bare(self.vip.get('config')):
            return 409, {'code': 'HA_VIP_CHANGED', 'error': 'The virtual IP was changed meanwhile - open the form again to see what holds now'}
        return super().vip_route(body)


@pytest.mark.parametrize('meanwhile', ['edit', 'cancel'])
def test_runtime_a_save_the_server_took_is_said_whatever_was_done_meanwhile(browser, meanwhile):
    """The admin edits the form, or closes it, while Save is out, and the server takes the save: the
    card says it was saved and reads the status again. An edited draft stays open, and its own Save
    goes out on the config that save made, not refused as overtaken by it."""
    server = _SlowSaveServer(role='active', members=[_member('b')], vip=_vip(config=False, holder=None, rows=[_row('b')]))
    app = _App(browser, server)
    try:
        page = app.page
        card = _open_ha(app, 'active').locator('[data-ha-vip]')
        card.locator('[data-ha-vip-edit]').click()
        form = card.locator('[data-ha-vip-form]')
        page.fill('#pgha-vip-v4', VIP)
        page.fill('#pgha-vip-password', PASSWORD)
        server.hold_save = True
        form.locator('[data-ha-vip-save]').click()
        deadline = time.time() + 3
        while not server.saves and time.time() < deadline:
            page.wait_for_timeout(50)
        assert server.saves, 'the save did not go out'
        if meanwhile == 'edit':
            page.fill('#pgha-vip-host', 'pegaprox.example.com')
        else:
            form.get_by_role('button', name='Cancel').click()
            form.wait_for(state='detached', timeout=3000)
        loads = server.calls.count(('GET', '/api/ha/status'))
        server.let_go()
        assert _wait_for_toast(page, 'Virtual IP saved'), 'a save the server took was not said'
        deadline = time.time() + 3
        while server.calls.count(('GET', '/api/ha/status')) == loads and time.time() < deadline:
            page.wait_for_timeout(50)
        assert server.calls.count(('GET', '/api/ha/status')) > loads, 'the card did not read the status again'
        assert server.vip['config']['v4'] == VIP
        if meanwhile == 'edit':
            assert form.count() == 1 and page.input_value('#pgha-vip-host') == 'pegaprox.example.com'
            form.locator('[data-ha-vip-save]').click()
            refused = card.locator('[data-ha-vip-refused]')
            deadline = time.time() + 3
            while form.count() and not refused.count() and time.time() < deadline:
                page.wait_for_timeout(50)
            assert refused.count() == 0, (f"refused as {refused.get_attribute('data-ha-vip-refused')}, "
                                          f"sent on {server.bodies['/api/ha/vip'][-1].get('seen')}")
            assert form.count() == 0 and server.vip['config']['hostname'] == 'pegaprox.example.com'
        else:
            assert form.count() == 0
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_poll_that_left_before_a_save_does_not_put_the_old_state_back(browser):
    """The ten-second poll leaves before Save and comes back after the status the save had the card
    read: the card keeps the newer state."""
    server = _VipServer(role='active', members=[_member('b')], vip=_vip(rows=[_row('b')]))
    app = _App(browser, server, clock=True)
    try:
        page = app.page
        card = _open_ha(app, 'active').locator('[data-ha-vip]')
        card.wait_for(timeout=5000)
        assert card.get_attribute('data-ha-vip') == 'held'
        server.hold_status = True
        page.clock.run_for(10500)
        deadline = time.time() + 3
        while not server.held and time.time() < deadline:
            page.wait_for_timeout(50)
        assert server.held, 'the poll did not go out'
        server.hold_status = False
        card.locator('[data-ha-vip-edit]').click()
        page.fill('#pgha-vip-v4', '192.0.2.101')
        page.fill('#pgha-vip-password', PASSWORD)
        card.locator('[data-ha-vip-save]').click()
        assert _wait_for_toast(page, 'Virtual IP saved')
        page.locator('[data-ha-vip="probing"]').wait_for(timeout=3000)
        # the poll's answer, as the server stood before the save
        server.release()
        page.wait_for_timeout(800)
        assert card.get_attribute('data-ha-vip') == 'probing', 'the poll from before the save put the old state back'
        assert '192.0.2.101' in card.inner_text()
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


@pytest.mark.parametrize('take_s,says', [(145, 'about 145 s'), (None, 'about 31 s')])
def test_runtime_make_leader_names_the_takeover_wait_the_server_keeps(browser, take_s, says):
    """A lease cut from 120 s to 20 s: the vote waits by the 120 s still in the config chain, and the
    status says so in take_s. A status without it has the wait worked out from lease_s."""
    from test_ha_lead_ui import _LeadServer, _member_auto, _split, _standby_members

    class _LeadVipServer(_VipServer, _LeadServer):
        pass
    auto = _member_auto(make_leader={'phrase': 'LEADER', 'self': True}, lease_s=20)
    if take_s is not None:
        auto['take_s'] = take_s
    app = _App(browser, _LeadVipServer(role='standby', members=_standby_members(), split=_split(), auto=auto,
                                       vip=_vip(state='standby', guarantee='lease', holder=B, rows=[_row('b')])))
    try:
        panel = _open_ha(app, 'standby')
        panel.locator('[data-ha-lead="self"]').get_by_role('button', name='Make this instance leader').click()
        line = panel.locator('[data-ha-vip-line="make_leader"]')
        line.wait_for(timeout=3000)
        assert says in line.inner_text(), line.inner_text()
        assert not app.errors, app.errors
    finally:
        app.ctx.close()


def test_runtime_a_wrong_password_stays_at_its_field(open_vip):
    app = open_vip(role='active', members=[_member('b')], vip=_vip(config=False, holder=None, rows=[_row('b')]))
    page = app.page
    panel = _open_ha(app, 'active')
    card = panel.locator('[data-ha-vip]')
    card.locator('[data-ha-vip-edit]').click()
    page.fill('#pgha-vip-v4', VIP)
    page.fill('#pgha-vip-password', 'wrong')
    card.locator('[data-ha-vip-save]').click()
    card.locator('[data-ha-reauth="HA_REAUTH"]').wait_for(timeout=3000)
    assert card.locator('[data-ha-vip-form]').count() == 1


@pytest.mark.parametrize('layout', ['modern', 'corporate', 'cloud'])
def test_runtime_a_member_reads_it_and_changes_nothing(open_vip, layout):
    app = open_vip(layout=layout, role='standby', members=[_member('b', role='active', source=True), _member('c')],
                   vip=_vip(state='standby', guarantee='lease', holder=B, rows=[_row('b'), _row('c')]))
    if layout == 'cloud':
        page = app.page
        page.locator('button[title="Settings"]').first.click()
        page.get_by_text('PegaProx Settings').first.wait_for(timeout=5000)
        page.locator('div.fixed.inset-0 button', has_text='High Availability').first.click()
        panel = page.locator('[data-ha-role="standby"]')
        panel.wait_for(timeout=5000)
    else:
        panel = _open_ha(app, 'standby')
    card = panel.locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    assert card.get_attribute('data-ha-vip') == 'standby'
    text = card.inner_text()
    assert 'The virtual IP is set on the leader of the group.' in text
    assert card.locator('[data-ha-vip-holder]').get_attribute('data-ha-vip-holder') == B
    assert card.locator('[data-ha-vip-guarantee="lease"]').count() == 1
    assert card.locator('[data-ha-vip-edit]').count() == 0 and card.locator('[data-ha-vip-form]').count() == 0
    assert _no_overflow(card)
    assert not [c for c in app.server.calls if c == ('PUT', '/api/ha/vip')]
    assert not app.errors, app.errors


@pytest.mark.parametrize('state,word', [('waiting', 'Waiting'), ('conflict', 'Conflict'),
                                        ('no_privileges', 'Capabilities missing'), ('in_use', 'Answered elsewhere')])
def test_runtime_each_state_has_its_badge(open_vip, state, word):
    app = open_vip(role='active', members=[_member('b')], vip=_vip(state=state, holder=None, rows=[_row('b')],
                                                                    lacks=state == 'no_privileges'))
    panel = _open_ha(app, 'active')
    card = panel.locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    assert card.get_attribute('data-ha-vip') == state
    assert card.locator('[data-ha-vip-state]').inner_text().strip() == word
    if state == 'no_privileges':
        assert card.locator('[data-ha-vip-privileges] [data-ha-vip-fix="apt"]').count() == 1


def test_runtime_the_promotion_says_where_the_address_goes(open_vip):
    app = open_vip(role='standby', members=[_member('b', role='active', source=True)],
                   vip=_vip(state='standby', holder=B, rows=[_row('b')]))
    page = app.page
    panel = _open_ha(app, 'standby')
    panel.get_by_role('button', name='Promote to active').first.click()
    line = panel.locator('[data-ha-vip-line="promote"]')
    line.wait_for(timeout=3000)
    text = line.inner_text()
    assert 'moves to this instance once no other host answers for it' in text
    # no bound the line cannot promise: the old active hears of it when the word reaches it
    assert 'https://pegaprox-b.example:5000' in text and 'when it hears of this promotion' in text
    assert 'within' not in text and '{interval}' not in text
    assert not app.errors, app.errors


def test_runtime_unpairing_the_leader_says_it_gives_the_address_up(open_vip):
    app = open_vip(role='active', members=[_member('b')], vip=_vip(rows=[_row('b')]))
    panel = _open_ha(app, 'active')
    panel.get_by_role('button', name='Unpair').first.click()
    line = panel.locator('[data-ha-vip-line="leave"]')
    line.wait_for(timeout=3000)
    assert f'gives up the virtual IP {VIP}' in line.inner_text()


def test_runtime_no_line_without_a_virtual_ip(open_vip):
    app = open_vip(role='active', members=[_member('b')], vip=_vip(config=False, holder=None, rows=[_row('b')]))
    panel = _open_ha(app, 'active')
    panel.get_by_role('button', name='Unpair').first.click()
    panel.locator('[data-ha-confirm="unpair"]').wait_for(timeout=3000)
    assert panel.locator('[data-ha-vip-line]').count() == 0


def test_runtime_switched_off_the_card_names_who_may_still_hold_it(open_vip):
    vip = _vip(rows=[_row('b')], holder=None)
    vip['config']['enabled'] = False
    vip.update(state='off', text='Set, switched off',
               families={'v4': dict(_fam(), state='off', iface='', mac='', since=None, lifetime_s=None,
                                    last_announce_ago=None)})
    app = open_vip(role='active', members=[_member('b')], vip=vip)
    card = _open_ha(app, 'active').locator('[data-ha-vip]')
    line = card.locator('[data-ha-vip-disabled]')
    line.wait_for(timeout=5000)
    text = line.inner_text()
    assert 'no instance holds it' not in text
    assert text.startswith('Set, and switched off: the leader no longer holds it.')
    assert 'An instance cut off from the group (an old active in manual mode) may still hold it' in text
    assert card.locator('[data-ha-vip-holder=""]').count() == 1
    assert not app.errors, app.errors


def test_runtime_the_card_speaks_german(open_vip):
    app = open_vip(role='active', language='de', members=[_member('b')], vip=_vip(rows=[_row('b')]))
    page = app.page
    # "g ," opens the settings in every language; the title is the German one here
    page.locator('body').click(position={'x': 5, 'y': 400})
    page.keyboard.press('g')
    page.keyboard.press(',')
    tab = page.locator('button', has_text='Hochverfügbarkeit').first
    tab.wait_for(timeout=5000)
    tab.click()
    card = app.page.locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    text = card.inner_text()
    assert text.startswith('Virtuelle IP') and 'Hier gehalten' in text and 'Gehalten von' in text


def test_runtime_a_narrow_window_keeps_the_card_inside(open_vip):
    app = open_vip(role='active', members=[_member('b'), _member('c')], vip=_vip())
    app.page.set_viewport_size({'width': 640, 'height': 900})
    panel = _open_ha(app, 'active')
    card = panel.locator('[data-ha-vip]')
    card.wait_for(timeout=5000)
    time.sleep(0.2)
    assert _no_overflow(card)
