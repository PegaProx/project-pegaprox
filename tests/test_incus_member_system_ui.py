"""DNS, /etc/hosts and the time of an Incus member in the web UI (#542, phase 4c), each against a Proxmox VE
counterproof of the same page.

The member has a System tab (Modern, and Cloud which opens the same node modal) and an incus-system tab in
Corporate Redesigned while the gate serves the six routes (INCUS_FEATURES nodeSystem):
- DNS: the nameservers and search domains of /etc/resolv.conf and who manages the file; the editor only where
  the server says the file may be written, otherwise the manager in words and no Save;
- hosts: the text of /etc/hosts with an editor that sends the digest of the read it was opened on, the cloud-init
  warning (and "could not be read" where the server could not tell), no editor for a link;
- time: the timezone, the member's local time, NTP on and the clock synchronized; only the timezone is set, with
  the digest of the read.
A stale digest (409 INCUS_CHANGED, or a read that came back with another digest while the editor was open) says so,
keeps what was typed, sends nothing and offers to read again. A write whose answer did not come, a 504 and a 5xx
without a code are unknown: the editor closes and the member is read back, nothing is sent again. A read that failed
says why and shows no value: no empty DNS list, no empty file, no UTC. A Proxmox VE node shows what it showed before
and sends what it sent before, without a digest.

The built bundle in headless Chromium against the fake of tests/_incus_system_env.py, which serves it with the nodeSystem
flag on or off whatever web/src/constants.js holds yet. The pure helpers run under node; the source tests check the
keys, the classes, the icons, the house rules and that the bundle was rebuilt. LW Dec 2026
"""
import json
import re

import pytest

from _incus_ui4b import say3a
from _incus_system_env import HOSTS, RESOLV, RESOLVED, STUB, SYSTEM_FLAG, Member, open_app, sha, sys_calls  # noqa: F401
from test_ha_ui import NODE_PATH, NODE_READS, _blocks, _classes, _read, browser  # noqa: F401
from test_incus_cluster_views_ui import _refused, _wait
from test_incus_ui_flags_match_the_gate import DASHES, _node

VENDOR_WORDS = ('VM' + 'ware', 'v' + 'Center')
LAYOUTS = ['modern', 'corporate-redesigned']
PARTS = ('dns', 'hosts', 'time')
# the components and helpers of the views, by the file they are in
FUNCS = {
    'node_modals.js': ('incusDnsModel', 'incusHostsModel', 'incusTimeModel', 'incusSysProblems', 'incusSysChanged',
                       'incusSysOutcome', 'incusSysNoteText', 'useIncusSystem', 'incusSysParts', 'incusSysUnread',
                       'IncusSysCard', 'IncusMemberSystem', 'incusMemberSshTabs'),
    'cr_node.js': ('CrIncusSysPart', 'CrNodeIncusSystem'),
}
# the lines 4c added to components that were there, by a marker each holds
LINES = {
    'node_modals.js': ("incusSsh.includes('incus-system') ? [{ id: 'incus-system'", "activeTab === 'incus-system' && isIncus",
                       "...crIncusSsh.filter(x => x === 'incus-system')", "tab === 'incus-system' ? t('nodeTabSystem')",
                       "activeDetailTab === 'incus-system' && crIncusSsh.includes('incus-system')",
                       '<CrNodeIncusSystem clusterId={clusterId} node={node} />'),
}


def _src(name):
    return _read('web', 'src', name)


def _function(src, name):
    for head in (f'        function {name}(', f'        async function {name}('):
        if head in src:
            start = src.index(head)
            return src[start:src.index('\n        }\n', start) + 10]
    raise AssertionError(f'no function {name}')


def _consts():
    """The constants of the views (patterns, tones, the part table) of node_modals.js and cr_node.js"""
    nm, cr = _src('node_modals.js'), _src('cr_node.js')
    return {'node_modals.js:consts': nm[nm.index('        const INCUS_SYS_DIGEST = '):nm.index('        // the answers as the views draw them')]
            + nm[nm.index('        const INCUS_SYS = {'):nm.index('        // what keeps a draft from being sent')]
            + nm[nm.index('        const incusSysZones = '):nm.index('        // one part in the Modern node modal')],
            'cr_node.js:consts': cr[cr.index('        const crIncusSysTime = '):cr.index('        function CrIncusSysPart(')]}


def _parts():
    out = {f'{name}:{fn}': _function(_src(name), fn) for name, fns in FUNCS.items() for fn in fns}
    out.update(_consts())
    for name, markers in LINES.items():
        src = _src(name)
        for marker in markers:
            assert src.count(marker) == 1, (name, marker)
            at = src.index(marker)
            out[f'{name}:{marker}'] = src[src.rindex('\n', 0, at) + 1:src.index('\n', at)]
    return out


def _keys():
    keys = set()
    for block in _parts().values():
        keys |= set(re.findall(r"'(incusSys[A-Z][A-Za-z0-9]*|incusAdm[A-Z][A-Za-z0-9]*|crNc[A-Z][A-Za-z0-9]*)'", block))
        keys |= set(re.findall(r"(?<![\w.])t\('([a-zA-Z][A-Za-z0-9]*)'\)", block))
    return keys


def _say(key):
    return say3a(key)


# -- source ---------------------------------------------------------------------------------------

def test_the_tab_asks_the_node_system_flag_and_only_on_incus():
    """The tab is in incusMemberSshTabs, which every layout asks, behind incusCan(c, 'nodeSystem'): a kind
    that is not Incus never has it (incusCan is false for it)."""
    tabs = _function(_src('node_modals.js'), 'incusMemberSshTabs')
    assert "incusCan(c, 'nodeSystem') ? ['incus-system'] : []" in tabs, tabs
    asked = set()
    for name in ('node_modals.js', 'cr_node.js', 'cloud.js', 'dashboard.js'):
        asked |= set(re.findall(r"incusCan\([^;]*?'(nodeSystem)'\)", _src(name)))
    assert asked == {'nodeSystem'}
    assert sorted(SYSTEM_FLAG['nodeSystem']) == sorted(
        f'nodes.{v}_node_{p}_api' for v in ('get', 'update') for p in PARTS)


def test_every_key_is_in_english_and_german_once():
    """Every key the System tab asks for is once in en and de, with the same placeholders."""
    keys = _keys()
    assert len(keys) > 50, sorted(keys)
    blocks = _blocks()
    for lang in ('en', 'de'):
        lines = blocks[lang].split('\n')
        missing = [k for k in sorted(keys) if len([ln for ln in lines if ln.startswith(f'                {k}: ')]) != 1]
        assert not missing, (lang, missing)
    texts = {lang: dict(re.findall(r"^ {16}(\w+): ['\"]((?:[^'\"\\]|\\.)*)['\"],", blocks[lang], re.M)) for lang in ('en', 'de')}
    for key in keys:
        en, de = texts['en'].get(key), texts['de'].get(key)
        assert en and de, key
        assert sorted(re.findall(r'\{\w+\}', en)) == sorted(re.findall(r'\{\w+\}', de)), key


def test_every_class_is_in_the_static_tailwind_build():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for block in _parts().values():
        names |= _classes(block)
    # the class strings the components put together (the tones, the input of the Modern editor)
    nm = _src('node_modals.js')
    tones = nm[nm.index('        const INCUS_SYS_TONE = {'):nm.index('        const incusSysNoteTone')]
    card = _function(nm, 'IncusSysCard')
    for s in re.findall(r"'([a-z][a-z0-9/:. -]+)'", tones) + re.findall(r"const input = '([^']+)'", card):
        names |= set(s.split())
    names = {n for n in names if n and '$' not in n and '{' not in n}
    missing = sorted(n for n in names if n not in have)
    assert not missing, f'not in static/css/tailwind.min.css: {missing}'


def test_every_icon_is_one_of_icons_js():
    icons = set(re.findall(r'^ {12}([A-Z][A-Za-z0-9]*): ', _src('icons.js'), re.M))
    used = set()
    for block in _parts().values():
        used |= set(re.findall(r'Icons\.([A-Z][A-Za-z0-9]*)', block))
    assert used and used <= icons, sorted(used - icons)


def test_the_new_code_keeps_the_house_rules():
    for where, block in _parts().items():
        assert DASHES[0] not in block and DASHES[1] not in block, where
        assert not any(w in block for w in VENDOR_WORDS), where
        assert not re.search(r'(?<![\w.])@[A-Za-z]', block), where


def test_the_bundle_was_rebuilt():
    html = _read('web', 'index.html')
    for needle in ('function IncusMemberSystem(', 'function CrNodeIncusSystem(', 'function useIncusSystem(',
                   'function incusSysOutcome(', "'incus-system'", 'incusSysDnsManaged', 'incusSysCloudInit'):
        assert needle in html, needle


# -- the pure helpers under node ------------------------------------------------------------------

def _helpers():
    nm = _src('node_modals.js')
    pure = nm[nm.index('        const INCUS_SYS_DIGEST = '):nm.index('        // the read and the editor of one part')]
    parts = nm[nm.index('        // the facts of a read for both layouts'):nm.index('        // one part in the Modern node modal')]
    const = _src('constants.js')
    zones = const[const.index('        const TIMEZONES = ['):]
    zones = zones[:zones.index('];') + 2]
    return zones + '\n' + _function(_src('cr_nodecfg.js'), 'crNcIsIp') + pure + parts


def _run(body):
    t = "const t = (k) => k;\nconst formatBytes = (n) => `${n} B`;\n"
    return _node(t + _helpers() + '\nprocess.stdout.write(JSON.stringify((() => {' + body + '})()));')


DIG = 'a' * 64


def test_an_answer_that_is_no_read_is_no_model_and_unread_values_stay_unread():
    got = _run(f"""
        const dns = incusDnsModel({{search: 'lab.example', dns1: '192.0.2.53', dns3: '192.0.2.55', digest: '{DIG}', exists: true,
                                    link: null, manager: null, manager_text: null, writable: true}});
        return {{
            dns, managed: incusDnsModel({{digest: '{DIG}', writable: true, manager: 'netplan', manager_text: 'netplan (...)'}}),
            noDigest: incusDnsModel({{search: '', dns1: '1.1.1.1', writable: true}}), list: incusDnsModel([]),
            hosts: incusHostsModel({{data: '', digest: '{DIG}', exists: false, writable: true, cloud_init: null}}),
            hostsNoData: incusHostsModel({{digest: '{DIG}', writable: true}}),
            time: incusTimeModel({{timezone: '', localtime: 5, time: 1, digest: '{DIG}'}}),
            timeNone: incusTimeModel({{digest: '{DIG}', localtime: 5}}),
        }};""")
    assert got['dns']['servers'] == ['192.0.2.53', '192.0.2.55'] and got['dns']['dns2'] == '' and got['dns']['writable'] is True
    # a manager named makes the file not writable whatever writable says
    assert got['managed']['writable'] is False and got['managed']['manager'] == 'netplan'
    assert got['noDigest'] is None and got['list'] is None and got['hostsNoData'] is None and got['timeNone'] is None
    # not read stays not read: null, never false; no zone stays no zone, never UTC
    assert got['hosts']['cloudInit'] is None and got['hosts']['exists'] is False
    assert got['time']['timezone'] == '' and got['time']['ntpActive'] is None and got['time']['ntpSync'] is None


@pytest.mark.parametrize('part,draft,fields', [
    ('dns', {'search': 'lab.example', 'dns1': '192.0.2.53', 'dns2': '', 'dns3': ''}, []),
    ('dns', {'search': '', 'dns1': '2001:db8::53', 'dns2': '', 'dns3': ''}, []),
    ('dns', {'search': '', 'dns1': '999.1.1.1', 'dns2': '', 'dns3': ''}, ['dns1']),
    ('dns', {'search': '', 'dns1': 'fe80::1%eth0', 'dns2': '', 'dns3': ''}, ['dns1']),
    ('dns', {'search': '', 'dns1': '', 'dns2': '', 'dns3': ''}, ['dns1']),
    ('dns', {'search': 'a b c d e f g', 'dns1': '192.0.2.53', 'dns2': '', 'dns3': ''}, ['search']),
    ('dns', {'search': 'a..b', 'dns1': '192.0.2.53', 'dns2': '', 'dns3': ''}, ['search']),
    ('dns', {'search': '-bad.example', 'dns1': '192.0.2.53', 'dns2': '', 'dns3': ''}, ['search']),
    ('dns', {'search': 'lab.example; touch x', 'dns1': '192.0.2.53', 'dns2': '', 'dns3': ''}, ['search']),
    ('hosts', HOSTS, []),
    ('hosts', '  \n', ['data']),
    ('hosts', '127.0.0.1 localhost\r\n', ['data']),
    ('hosts', '127.0.0.1\tlocalhost\n', []),
    ('hosts', '127.0.0.1 h\n' * 6000, ['data']),
    ('hosts', '127.0.0.1 ' + 'a' * 4100 + '\n', ['data']),
    ('time', 'Europe/Vienna', []), ('time', 'UTC', []), ('time', 'Etc/GMT+5', []),
    ('time', 'America/Argentina/Buenos_Aires', []), ('time', 'Mars/Base', ['timezone']),
    ('time', 'Europe/Vienna; reboot', ['timezone']), ('time', '../../etc/passwd', ['timezone']), ('time', '', ['timezone']),
], ids=lambda v: v[:24] if isinstance(v, str) else None)
def test_a_draft_the_server_refuses_is_not_sent(part, draft, fields):
    got = _run(f'return incusSysProblems({json.dumps(part)}, {json.dumps(draft)}).map(p => p.field);')
    assert got == fields, got


def test_the_dns_body_is_the_four_keys_with_the_search_domains_spaced_once():
    got = _run("return INCUS_SYS.dns.body({search: '  a.example   b.example ', dns1: ' 192.0.2.53 ', dns2: '', dns3: undefined});")
    assert got == {'search': 'a.example b.example', 'dns1': '192.0.2.53', 'dns2': '', 'dns3': ''}


@pytest.mark.parametrize('res,kind,close,reload', [
    ({'status': 0, 'body': None, 'lost': True}, 'unknown', True, True),
    ({'status': 504, 'body': {'error': 'Whether ... is not known', 'code': 'INCUS_WRITE_UNKNOWN'}}, 'unknown', True, True),
    ({'status': 504, 'body': None}, 'unknown', True, True),
    ({'status': 502, 'body': None}, 'unknown', True, True),
    ({'status': 500, 'body': {'error': 'Internal Server Error'}}, 'unknown', True, True),
    ({'status': 200, 'body': {'message': 'Hosts updated', 'read_back': False, 'changed': True}}, 'saved', True, True),
    ({'status': 200, 'body': {'message': 'Hosts updated', 'read_back': True, 'changed': True}}, 'readback', True, True),
    ({'status': 200, 'body': {'message': 'DNS unchanged', 'read_back': False, 'changed': False}}, 'same', True, True),
    ({'status': 409, 'body': {'error': 'changed since it was loaded', 'code': 'INCUS_CHANGED'}}, 'stale', False, False),
    ({'status': 409, 'body': {'error': 'managed by netplan', 'code': 'INCUS_DNS_MANAGED'}}, 'refused', True, True),
    ({'status': 409, 'body': {'error': 'a link', 'code': 'INCUS_FILE_LINK'}}, 'refused', True, True),
    ({'status': 502, 'body': {'error': 'was not changed', 'code': 'INCUS_WRITE_LOST'}}, 'refused', False, False),
    ({'status': 502, 'body': {'error': 'nothing was replaced', 'code': 'INCUS_WRITE_FAILED'}}, 'refused', False, False),
    ({'status': 409, 'body': {'error': 'another write runs', 'code': 'INCUS_SYSTEM_BUSY'}}, 'refused', False, False),
    ({'status': 409, 'body': {'error': 'no such zone', 'code': 'INCUS_NO_ZONE'}}, 'refused', False, False),
    ({'status': 503, 'body': {'error': 'standby', 'code': 'HA_NO_LEASE'}}, 'refused', False, False),
    ({'status': 502, 'body': {'error': 'did not answer on its SSH port', 'code': 'INCUS_NO_SSH'}}, 'refused', False, False),
])
def test_the_outcome_of_a_write_is_unknown_unless_the_answer_says_what_happened(res, kind, close, reload):
    got = _run(f'return incusSysOutcome({json.dumps(res)});')
    assert (got['kind'], got['close'], got['reload']) == (kind, close, reload), got


def test_the_words_of_a_read_say_unread_and_unknown_never_none():
    got = _run(f"""
        const dns = incusSysParts('dns', incusDnsModel({{dns1: '127.0.0.53', search: '', digest: '{DIG}', exists: true,
            link: '../run/systemd/resolve/stub-resolv.conf', manager: 'systemd-resolved', manager_text: 'systemd-resolved (it is a link)', writable: false}}), t, 'incus-1', String);
        const nofile = incusSysParts('dns', incusDnsModel({{digest: '{DIG}', exists: false, writable: true}}), t, 'incus-1', String);
        const ci = incusSysParts('hosts', incusHostsModel({{data: 'x\\n', digest: '{DIG}', writable: true, cloud_init: true, cloud_init_source: '/etc/cloud/cloud.cfg'}}), t, 'incus-1', String);
        const ciUnread = incusSysParts('hosts', incusHostsModel({{data: 'x\\n', digest: '{DIG}', writable: true, cloud_init: null}}), t, 'incus-1', String);
        const link = incusSysParts('hosts', incusHostsModel({{data: 'x\\n', digest: '{DIG}', writable: false, link: '/run/hosts', cloud_init: false}}), t, 'incus-1', String);
        const time = incusSysParts('time', incusTimeModel({{timezone: '', localtime: 7, time: 7, digest: '{DIG}', ntp_active: true, ntp_synchronized: false}}), t, 'incus-1', String);
        const pick = (p) => ({{notes: p.notes.map(n => n.id), rows: Object.fromEntries(p.rows.map(r => [r.k, r.value || r.none]))}});
        return {{dns: pick(dns), nofile: pick(nofile), ci: pick(ci), ciUnread: pick(ciUnread), link: pick(link), time: pick(time),
                 unread: incusSysUnread('time', {{error: 'incusSysNotAnswer'}}, t), zones: incusSysZones('Asia/Kathmandu').slice(0, 2),
                 badZone: incusSysZones('bad zone').includes('bad zone')}};""")
    assert got['dns']['notes'] == ['managed', 'stub'] and got['dns']['rows']['manager'] == 'systemd-resolved (it is a link)'
    assert got['nofile']['rows']['servers'] == 'incusSysDnsNoFile' and got['nofile']['rows']['manager'] == 'incusSysDnsPlain'
    assert got['ci']['notes'] == ['cloud-init'] and got['ci']['rows']['cloud-init'] == '/etc/cloud/cloud.cfg'
    assert got['ciUnread']['notes'] == ['cloud-init-unknown'] and got['ciUnread']['rows']['cloud-init'] == 'incusSysNotKnown'
    assert got['link']['notes'] == ['locked'] and got['link']['rows']['link'] == '/run/hosts'
    assert got['link']['rows']['cloud-init'] == 'incusSysCloudInitNo' and got['link']['rows']['lines'] == '1'
    assert got['time']['rows']['timezone'] == 'incusSysTimeNoZone' and got['time']['notes'] == ['unsynced']
    assert got['time']['rows']['ntp'] == 'incusSysOn' and got['time']['rows']['synced'] == 'no'
    assert got['unread'] == 'incusSysTimeUnread: incusSysNotAnswer'
    assert got['zones'] == ['Asia/Kathmandu', 'UTC'] and got['badZone'] is False


# -- runtime helpers ------------------------------------------------------------------------------

def _cr_cluster(page, name):
    page.locator('.corp-tree-item', has_text=name).first.click()
    page.wait_for_timeout(300)


def _modern_tabs(page):
    head = page.locator('[data-node-kind]').first
    modal = head.locator('xpath=ancestor::div[contains(@class,"max-w-6xl")]')
    return modal, [x.strip() for x in modal.locator('button').all_inner_texts()]


def _system(app, layout, node='incus-1'):
    """The System tab of a member, opened; (page, its box)"""
    page = app.page
    if layout == 'modern':
        from test_incus_node_tabs_ui import _node_modal
        _node_modal(app, node)
        modal, _labels = _modern_tabs(page)
        modal.get_by_role('button', name='System', exact=True).click()
    else:
        _cr_cluster(page, 'Lab')
        page.locator('.corp-tree-child', has_text=node).first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        page.locator('[data-cr-tab="incus-system"]').click()
    box = page.locator(f'[data-incus-member-system="{node}"]')
    box.wait_for(timeout=8000)
    return page, box


def _card(box, part, state='ok'):
    card = box.locator(f'[data-incus-sys="{part}"]')
    card.wait_for(timeout=8000)
    if state:
        assert _wait(box.page, lambda: card.get_attribute('data-incus-read-state') == state), card.get_attribute('data-incus-read-state')
    return card


def _fact(card, k):
    return card.locator(f'[data-incus-sys-fact="{k}"], [data-cr-nc-k="{k}"]').first.inner_text()


def _cancel(card, layout, part):
    card.locator(f'[data-incus-sys-cancel="{part}"]' if layout == 'modern' else f'[data-cr-nc-cancel="incus-sys-{part}"]').click()


def _no_errors(app):
    errors = [e for e in app.errors if '[Scripts] Failed to load' not in e]
    assert not errors, errors


def _pve_system(app, layout):
    """Counterproof: the Proxmox VE node of the same page, its system reads and writes as before (the classic
    routes, the classic bodies without a digest) and no Incus card; the page is loaded again for it"""
    page = app.page
    page.reload(wait_until='load')
    app.wait_for_app()
    before = len(app.server.seen)
    if layout == 'modern':
        page.get_by_text('Testi', exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
        page.wait_for_timeout(300)
        page.locator('button[title="Node Configuration"]').first.click()
        page.locator('[data-node-kind="proxmox"]').first.wait_for(timeout=8000)
        modal, labels = _modern_tabs(page)
        assert 'System' in labels, labels
        modal.get_by_role('button', name='System', exact=True).click()
        page.locator('xpath=//h4[normalize-space()="DNS"]').first.wait_for(timeout=8000)
        assert _wait(page, lambda: all(('GET', NODE_PATH + p) in app.server.calls for p in ('/dns', '/hosts', '/time')))
        page.locator('xpath=//h4[normalize-space()="DNS"]/following-sibling::button[1]').click()
        page.locator('xpath=//h4[normalize-space()="/etc/hosts"]/following-sibling::button[1]').click()
        page.locator('xpath=//span[normalize-space()="Timezone:"]/following-sibling::select[1]').select_option('Europe/Berlin')
        assert _wait(page, lambda: all(app.server.bodies.get(NODE_PATH + p) for p in ('/dns', '/hosts', '/time')))
        assert app.server.bodies[NODE_PATH + '/dns'][-1] == NODE_READS[('GET', NODE_PATH + '/dns')][1]
        assert app.server.bodies[NODE_PATH + '/hosts'][-1] == {'data': NODE_READS[('GET', NODE_PATH + '/hosts')][1]['data']}
        assert app.server.bodies[NODE_PATH + '/time'][-1] == {'timezone': 'Europe/Berlin'}
    else:
        _cr_cluster(page, 'Testi')
        page.locator('.corp-tree-child', has_text='pve1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert 'configure' in tabs and 'incus-system' not in tabs, tabs
        page.locator('[data-cr-tab="configure"]').click()
        page.locator('.corp-subnav-item', has_text=re.compile(r'^\s*DNS\s*$')).first.click()
        sec = page.locator('[data-cr-nc-sec="dns"]')
        sec.wait_for(timeout=8000)
        sec.locator('[data-cr-nc-edit="dns"]').click()
        sec.locator('#cr-nc-dns-dns2').fill('8.8.8.8')
        sec.locator('[data-cr-nc-save="dns"]').click()
        assert _wait(page, lambda: app.server.bodies.get(NODE_PATH + '/dns'))
        assert app.server.bodies[NODE_PATH + '/dns'][-1] == {'search': 'lan', 'dns1': '1.1.1.1', 'dns2': '8.8.8.8', 'dns3': ''}
    for p in ('/dns', '/hosts', '/time'):
        assert all('digest' not in b for b in app.server.bodies.get(NODE_PATH + p, [])), p
    assert page.locator('[data-incus-member-system], [data-incus-sys]').count() == 0
    # nothing of the member was asked for the node of Proxmox VE
    assert not [s for s in app.server.seen[before:] if re.search(r'/nodes/[^/]+/(dns|hosts|time)$', s[1])]


# -- the tab and its reads -------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_system_tab_reads_dns_hosts_and_time_of_the_member(open_app, layout):
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    if layout == 'modern':
        _modal, labels = _modern_tabs(page)
        order = [x for x in labels if x in ('Summary', 'Performance', 'Shell', 'Storage', 'Network', 'System', 'Syslog', 'Hardware', 'Tasks', 'Timeline')]
        assert order == ['Summary', 'Performance', 'Shell', 'Storage', 'Network', 'System', 'Syslog', 'Hardware', 'Tasks', 'Timeline'], order
    else:
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert tabs == ['summary', 'monitor', 'incus-storage', 'incus-network', 'incus-system', 'incus-hardware', 'incus-syslog',
                        'vms', 'shell'], tabs
    dns, hosts, time_ = (_card(box, p) for p in PARTS)
    assert '192.0.2.53, 192.0.2.54' in _fact(dns, 'servers') and 'lab.example' in _fact(dns, 'search')
    assert _say('incusSysDnsPlain') in _fact(dns, 'manager')
    assert 'incus-2.lab.example incus-2' in hosts.inner_text()
    assert 'Europe/Vienna' in _fact(time_, 'timezone')
    assert _say('incusSysOn') in _fact(time_, 'ntp') and 'Yes' in _fact(time_, 'synced')
    for part in PARTS:
        assert len(sys_calls(app, 'GET', part)) == 1, part
        assert box.locator(f'[data-incus-sys-edit="{part}"]').count() == 1, part
    assert not _refused(app), _refused(app)
    _no_errors(app)
    _pve_system(app, layout)
    _no_errors(app)


def _cloud_manage(app, name):
    page = app.page
    page.locator('.cloud-shell').first.wait_for(timeout=10000)
    page.get_by_text('Hosts', exact=True).first.click()
    card = page.locator('.cloud-node-card', has_text=name).first
    card.wait_for(timeout=8000)
    card.locator('button[title="Actions"]').first.click()
    menu = page.locator('.cloud-menu').first
    menu.wait_for(timeout=3000)
    menu.locator('.cloud-menu-item', has_text='Manage host').first.click()
    page.locator('[data-node-kind]').first.wait_for(timeout=8000)
    return page


@pytest.mark.parametrize('system', [True, False])
def test_runtime_cloud_manage_host_has_the_system_tab_with_its_flag(open_app, system):
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM], system=system)
    page = _cloud_manage(app, 'incus-1')
    modal, labels = _modern_tabs(page)
    assert ('System' in labels) == system, labels
    if system:
        modal.get_by_role('button', name='System', exact=True).click()
        box = page.locator('[data-incus-member-system="incus-1"]')
        box.wait_for(timeout=8000)
        assert '192.0.2.53' in _fact(_card(box, 'dns'), 'servers')
        assert 'Europe/Vienna' in _fact(_card(box, 'time'), 'timezone')
    else:
        assert not [s for s in app.server.seen if re.search(r'/nodes/[^/]+/(dns|hosts|time)$', s[1])]
    assert not _refused(app), _refused(app)
    _no_errors(app)


def test_runtime_cloud_a_proxmox_host_keeps_its_own_system_tab(open_app):
    """Counterproof: Manage host of a Proxmox VE host in Cloud opens the classic System tab: its routes, no Incus card."""
    from test_ha_ui import CLUSTER, VM
    app = open_app(layout='cloud', clusters=[CLUSTER], resources=[VM], metrics={'pve1': {'status': 'online'}})
    page = _cloud_manage(app, 'pve1')
    modal, labels = _modern_tabs(page)
    assert 'System' in labels, labels
    modal.get_by_role('button', name='System', exact=True).click()
    assert _wait(page, lambda: all(('GET', NODE_PATH + p) in app.server.calls for p in ('/dns', '/hosts', '/time')))
    page.locator('xpath=//h4[normalize-space()="DNS"]').first.wait_for(timeout=8000)
    assert page.locator('[data-incus-member-system], [data-incus-sys]').count() == 0
    _no_errors(app)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_an_xcpng_host_keeps_its_own_system_tab(open_app, layout):
    """Counterproof: a host of an XCP-ng pool on the same page has the tabs it had (System in Modern, Configure in
    Corporate Redesigned), reads its own routes and gets no Incus card."""
    from _incus_ui4a import XCP
    from test_ha_ui import CLUSTER
    from test_incus_cluster_views_ui import INCUS
    app = open_app(layout=layout, clusters=[CLUSTER, INCUS, XCP])
    page = app.page
    if layout == 'modern':
        page.get_by_text('pool', exact=True).first.click()
        page.get_by_text('pve1').first.wait_for(timeout=8000)
        page.wait_for_timeout(300)
        page.locator('button[title="Node Configuration"]').first.click()
        page.locator('[data-node-kind="xcpng"]').first.wait_for(timeout=8000)
        modal, labels = _modern_tabs(page)
        assert [x for x in labels if x in ('Summary', 'Performance', 'Shell', 'Network', 'System', 'Tasks', 'Timeline')] == [
            'Summary', 'Performance', 'Shell', 'Network', 'System', 'Tasks', 'Timeline'], labels
        modal.get_by_role('button', name='System', exact=True).click()
        assert _wait(page, lambda: all(('GET', f'/api/clusters/xcp1/nodes/pve1{p}') in app.server.calls for p in ('/dns', '/hosts', '/time')))
    else:
        _cr_cluster(page, 'pool')
        page.locator('.corp-tree-child', has_text='pve1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert 'configure' in tabs and 'incus-system' not in tabs, tabs
    page.wait_for_timeout(300)
    assert page.locator('[data-incus-member-system], [data-incus-sys]').count() == 0
    assert not [s for s in app.server.seen if re.search(r'/nodes/[^/]+/(dns|hosts|time)$', s[1])]


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_without_the_flag_there_is_no_system_tab_and_nothing_is_read(open_app, layout):
    app = open_app(layout=layout, system=False)
    page = app.page
    if layout == 'modern':
        from test_incus_node_tabs_ui import _node_modal
        _node_modal(app)
        _modal, labels = _modern_tabs(page)
        assert 'System' not in labels and 'Shell' in labels, labels
    else:
        _cr_cluster(page, 'Lab')
        page.locator('.corp-tree-child', has_text='incus-1').first.click()
        page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
        tabs = [x.get_attribute('data-cr-tab') for x in page.locator('[data-cr-tabs="node"] [data-cr-tab]').all()]
        assert 'incus-system' not in tabs and 'configure' not in tabs and 'incus-syslog' in tabs, tabs
    page.wait_for_timeout(300)
    assert not [s for s in app.server.seen if re.search(r'/nodes/[^/]+/(dns|hosts|time)$', s[1])]
    assert not _refused(app), _refused(app)
    _pve_system(app, layout)
    _no_errors(app)


# -- DNS -------------------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_managed_resolv_conf_names_its_manager_and_offers_no_save(open_app, layout):
    """systemd-resolved owns /etc/resolv.conf (the stub link): the card says who in words, explains 127.0.0.53 and
    has no editor; hosts and time keep theirs."""
    app = open_app(layout=layout, incus_members={'incus-1': Member(resolv=STUB, manager=RESOLVED,
                                                             resolv_link='../run/systemd/resolve/stub-resolv.conf')})
    page, box = _system(app, layout)
    dns = _card(box, 'dns')
    assert _say('incusSysDnsManaged') in dns.locator('[data-incus-sys-hint="managed"]').inner_text()
    assert dns.locator('[data-incus-sys-hint="stub"]').count() == 1
    # who manages it, in the server's words (here: the link and where it goes)
    assert RESOLVED[1] in _fact(dns, 'manager') and '127.0.0.53' in _fact(dns, 'servers')
    assert dns.locator('[data-incus-sys-edit], [data-incus-sys-save], [data-incus-sys-input]').count() == 0
    assert box.locator('[data-incus-sys-edit="hosts"]').count() == 1 and box.locator('[data-incus-sys-edit="time"]').count() == 1
    assert not sys_calls(app, 'PUT', 'dns')
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_dns_write_sends_the_digest_of_its_read_and_reads_again(open_app, layout):
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    dns = _card(box, 'dns')
    dns.locator('[data-incus-sys-edit="dns"]').click()
    dns.locator('[data-incus-sys-input="dns2"]').fill('192.0.2.99')
    dns.locator('[data-incus-sys-input="search"]').fill('  lab.example   corp.example ')
    dns.locator('[data-incus-sys-save="dns"]').click()
    assert _wait(page, lambda: dns.locator('[data-incus-sys-note="saved"]').count() == 1)
    puts = sys_calls(app, 'PUT', 'dns')
    assert [b for _q, b in puts] == [{'search': 'lab.example corp.example', 'dns1': '192.0.2.53', 'dns2': '192.0.2.99',
                                      'dns3': '', 'digest': sha(RESOLV)}], puts
    # what the member holds now is read again: the change, and the line of options the write kept
    assert _wait(page, lambda: len(sys_calls(app, 'GET', 'dns')) == 2)
    assert _wait(page, lambda: '192.0.2.99' in _fact(_card(box, 'dns'), 'servers'))
    assert 'corp.example' in _fact(dns, 'search') and 'options edns0' in app.server.incus_members['incus-1'].resolv
    assert dns.locator('[data-incus-sys-editor]').count() == 0
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_dns_draft_the_server_would_refuse_is_not_sent(open_app, layout):
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    dns = _card(box, 'dns')
    dns.locator('[data-incus-sys-edit="dns"]').click()
    save = dns.locator('[data-incus-sys-save="dns"]')
    dns.locator('[data-incus-sys-input="dns1"]').fill('999.1.1.1')
    assert _wait(page, lambda: _say('incusSysBadIp') in dns.inner_text()) and save.is_disabled()
    for k in ('dns1', 'dns2'):
        dns.locator(f'[data-incus-sys-input="{k}"]').fill('')
    assert _wait(page, lambda: _say('incusSysNoServer') in dns.inner_text()) and save.is_disabled()
    dns.locator('[data-incus-sys-input="dns1"]').fill('192.0.2.53')
    dns.locator('[data-incus-sys-input="search"]').fill('a..b')
    assert _wait(page, lambda: _say('incusSysBadSearch') in dns.inner_text()) and save.is_disabled()
    dns.locator('[data-incus-sys-input="search"]').fill('lab.example')
    assert _wait(page, lambda: not save.is_disabled())
    assert not sys_calls(app, 'PUT', 'dns')
    _no_errors(app)
    _pve_system(app, layout)


# -- hosts -----------------------------------------------------------------------------------------

NEW_HOSTS = HOSTS + '10.0.0.70 backup.lab.example backup\n'


def _edit_hosts(box, text=NEW_HOSTS):
    hosts = _card(box, 'hosts')
    hosts.locator('[data-incus-sys-edit="hosts"]').click()
    hosts.locator('[data-incus-sys-input="hosts"]').fill(text)
    return hosts


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_hosts_editor_sends_the_whole_text_with_the_digest_of_its_read(open_app, layout):
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    hosts = _edit_hosts(box)
    hosts.locator('[data-incus-sys-save="hosts"]').click()
    assert _wait(page, lambda: hosts.locator('[data-incus-sys-note="saved"]').count() == 1)
    assert [b for _q, b in sys_calls(app, 'POST', 'hosts')] == [{'data': NEW_HOSTS, 'digest': sha(HOSTS)}]
    assert app.server.incus_members['incus-1'].hosts == NEW_HOSTS
    assert _wait(page, lambda: len(sys_calls(app, 'GET', 'hosts')) == 2)
    assert _wait(page, lambda: 'backup.lab.example' in hosts.inner_text())
    assert hosts.locator('[data-incus-sys-editor]').count() == 0
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_stale_digest_says_so_keeps_the_text_and_reads_again_on_request(open_app, layout):
    """The file changed on the member after the editor opened: the member refuses the write (409 INCUS_CHANGED),
    the card says it was changed elsewhere and nothing was saved, keeps what was typed, offers no Save and sends
    nothing more; Read again drops the draft and shows the file as it is now."""
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    hosts = _edit_hosts(box)
    app.server.incus_members['incus-1'].hosts = HOSTS + '10.0.0.80 other.lab.example other\n'
    hosts.locator('[data-incus-sys-save="hosts"]').click()
    note = hosts.locator('[data-incus-sys-note="stale"]')
    note.wait_for(timeout=8000)
    assert _say('incusAdmStale') in note.inner_text()
    assert hosts.locator('[data-incus-sys-input="hosts"]').input_value() == NEW_HOSTS
    assert hosts.locator('[data-incus-sys-save="hosts"]').is_disabled()
    assert len(sys_calls(app, 'POST', 'hosts')) == 1 and app.server.applied == []
    assert len(sys_calls(app, 'GET', 'hosts')) == 1
    hosts.locator('[data-incus-sys-reread="hosts"]').click()
    assert _wait(page, lambda: len(sys_calls(app, 'GET', 'hosts')) == 2)
    assert _wait(page, lambda: 'other.lab.example' in hosts.inner_text())
    assert hosts.locator('[data-incus-sys-editor], [data-incus-sys-note]').count() == 0
    assert 'backup.lab.example' not in hosts.inner_text() and len(sys_calls(app, 'POST', 'hosts')) == 1
    _no_errors(app)
    _pve_system(app, layout)


def test_runtime_the_editor_stays_bound_to_the_read_it_was_opened_on(open_app):
    """A Refresh while the editor is open reads another digest: the draft was made on the old file, so the card
    says it is stale at once and sends nothing (the new digest is never put under the old draft). Modern only: the
    redesign offers no Refresh while a card is edited."""
    app = open_app(layout='modern')
    page, box = _system(app, 'modern')
    hosts = _edit_hosts(box)
    app.server.incus_members['incus-1'].hosts = HOSTS + '10.0.0.80 other.lab.example other\n'
    hosts.locator('[data-incus-sys-refresh="hosts"]').click()
    assert _wait(page, lambda: len(sys_calls(app, 'GET', 'hosts')) == 2)
    assert _wait(page, lambda: hosts.locator('[data-incus-sys-note="stale"]').count() == 1)
    assert hosts.locator('[data-incus-sys-save="hosts"]').is_disabled()
    assert hosts.locator('[data-incus-sys-input="hosts"]').input_value() == NEW_HOSTS
    page.evaluate('() => document.querySelector(\'[data-incus-sys-save="hosts"]\').click()')
    page.wait_for_timeout(300)
    assert not sys_calls(app, 'POST', 'hosts')
    _no_errors(app)
    _pve_system(app, 'modern')


def test_runtime_no_save_while_the_open_editor_reads_again(open_app):
    """A Refresh while the editor is open: until that read is in, Save waits (it may say the draft was made on a
    file that is no more), a click sends nothing. The read comes back with the same digest: Save is there again and
    sends the digest the editor was opened on. Modern only, as above."""
    app = open_app(layout='modern')
    page, box = _system(app, 'modern')
    hosts = _edit_hosts(box)
    save = hosts.locator('[data-incus-sys-save="hosts"]')
    assert not save.is_disabled()
    app.server.park('GET', r'/nodes/incus-1/hosts$')
    hosts.locator('[data-incus-sys-refresh="hosts"]').click()
    assert _wait(page, lambda: len(app.server.parked) == 1)
    assert hosts.get_attribute('data-incus-read-state') == 'loading'
    assert save.is_disabled()
    page.evaluate('() => document.querySelector(\'[data-incus-sys-save="hosts"]\').click()')
    page.wait_for_timeout(300)
    assert not sys_calls(app, 'POST', 'hosts')
    app.server.let_go()
    assert _wait(page, lambda: hosts.get_attribute('data-incus-read-state') == 'ok')
    assert _wait(page, lambda: not save.is_disabled())
    assert hosts.locator('[data-incus-sys-input="hosts"]').input_value() == NEW_HOSTS
    save.click()
    assert _wait(page, lambda: hosts.locator('[data-incus-sys-note="saved"]').count() == 1)
    assert [b for _q, b in sys_calls(app, 'POST', 'hosts')] == [{'data': NEW_HOSTS, 'digest': sha(HOSTS)}]
    _no_errors(app)


UNKNOWN_504 = (504, {'error': 'Whether /etc/hosts of incus-1 was changed is not known: the member did not answer in time, and '
                              'it reads as neither the old nor the new one. Load it again before another change',
                     'code': 'INCUS_WRITE_UNKNOWN'})


@pytest.mark.parametrize('layout', LAYOUTS)
@pytest.mark.parametrize('how', ['lost', '504', 'proxy'])
def test_runtime_a_write_whose_outcome_is_not_known_is_read_back_never_sent_again(open_app, layout, how):
    """No answer (the request broke off after the member took it), a 504 INCUS_WRITE_UNKNOWN, or a 5xx whose body is no
    JSON object (a proxy's error): the card says the outcome is not known, closes the editor and reads the member back;
    the write is sent once."""
    kw = {'lose': {('POST', 'hosts')}} if how == 'lost' else {'answers': {('POST', r'/nodes/incus-1/hosts$'): UNKNOWN_504}} \
        if how == '504' else {'answers': {('POST', r'/nodes/incus-1/hosts$'): (502, 'Bad Gateway')}}
    app = open_app(layout=layout, **kw)
    page, box = _system(app, layout)
    hosts = _edit_hosts(box)
    hosts.locator('[data-incus-sys-save="hosts"]').click()
    note = hosts.locator('[data-incus-sys-note="unknown"]')
    note.wait_for(timeout=8000)
    assert _say('incusAdmUnknown') in note.inner_text()
    if how == '504':
        assert UNKNOWN_504[1]['error'] in note.inner_text()
    assert _wait(page, lambda: len(sys_calls(app, 'GET', 'hosts')) == 2)
    assert hosts.locator('[data-incus-sys-editor]').count() == 0
    # what the read back found is shown: the lost write went through, the refused ones did not
    want = 'backup.lab.example' if how == 'lost' else '10.0.0.63 incus-3'
    assert _wait(page, lambda: want in hosts.inner_text())
    assert len(sys_calls(app, 'POST', 'hosts')) == 1 and len(app.server.applied) == (1 if how == 'lost' else 0)
    page.wait_for_timeout(500)
    assert len(sys_calls(app, 'POST', 'hosts')) == 1
    _no_errors(app)
    _pve_system(app, layout)


NEW = sha(NEW_HOSTS)
OUTCOMES = {
    'readback': ('hosts', (200, {'message': 'Hosts updated', 'digest': NEW, 'size': len(NEW_HOSTS), 'read_back': True, 'changed': True}),
                 'readback', 'incusSysSavedReadBack', True),
    'same': ('hosts', (200, {'message': 'Hosts updated', 'digest': NEW, 'size': len(NEW_HOSTS), 'read_back': False, 'changed': False}),
             'same', 'incusSysSame', True),
    'lost-not-done': ('hosts', (502, {'error': '/etc/hosts of incus-1 was not changed: the answer was lost, and it reads as before',
                                      'code': 'INCUS_WRITE_LOST'}), 'refused', 'incusSysNotSaved', False),
    'busy': ('hosts', (409, {'error': 'Another write of /etc/hosts of incus-1 runs, or the outcome of the last one is not settled yet',
                             'code': 'INCUS_SYSTEM_BUSY'}), 'refused', 'incusSysNotSaved', False),
    'link': ('hosts', (409, {'error': '/etc/hosts of incus-1 is a link or no regular file: PegaProx does not write it',
                             'code': 'INCUS_FILE_LINK'}), 'refused', 'incusSysNotSaved', True),
    'managed': ('dns', (409, {'error': '/etc/resolv.conf of incus-1 is managed by NetworkManager (it runs on incus-1 and writes the '
                                       'file): PegaProx writes it only where it is a plain file no manager owns',
                              'code': 'INCUS_DNS_MANAGED', 'manager': 'NetworkManager'}), 'refused', 'incusSysNotSaved', True),
    'sudo': ('time', (409, {'error': 'The login may not run the write with sudo -n on incus-1', 'code': 'INCUS_SSH_SUDO'}),
             'refused', 'incusSysNotSaved', False),
    'no-zone': ('time', (409, {'error': 'incus-1 has no timezone Asia/Kathmandu', 'code': 'INCUS_NO_ZONE'}), 'refused',
                'incusSysNotSaved', False),
}


def _change(box, part):
    card = _card(box, part)
    card.locator(f'[data-incus-sys-edit="{part}"]').click()
    if part == 'hosts':
        card.locator('[data-incus-sys-input="hosts"]').fill(NEW_HOSTS)
    elif part == 'dns':
        card.locator('[data-incus-sys-input="dns2"]').fill('192.0.2.99')
    else:
        card.locator('[data-incus-sys-input="timezone"]').fill('Asia/Kathmandu')
    return card


@pytest.mark.parametrize('layout', LAYOUTS)
@pytest.mark.parametrize('case', list(OUTCOMES))
def test_runtime_a_write_says_only_what_its_answer_confirmed(open_app, layout, case):
    """A read back that showed the change says so, nothing to change says so; a refusal says the server's words and
    keeps the editor, unless what refused it (a manager, a link) means the file cannot be written: then the card
    closes the editor and reads the member again."""
    part, answer, kind, key, closes = OUTCOMES[case]
    app = open_app(layout=layout, answers={(METHOD_OF[part], rf'/nodes/incus-1/{part}$'): answer})
    page, box = _system(app, layout)
    card = _change(box, part)
    card.locator(f'[data-incus-sys-save="{part}"]').click()
    note = card.locator(f'[data-incus-sys-note="{kind}"]')
    note.wait_for(timeout=8000)
    assert _say(key) in note.inner_text()
    if kind == 'refused':
        assert answer[1]['error'] in note.inner_text()
    assert _wait(page, lambda: (card.locator('[data-incus-sys-editor]').count() == 0) == closes)
    assert _wait(page, lambda: len(sys_calls(app, 'GET', part)) == (2 if closes else 1))
    page.wait_for_timeout(300)
    assert len(sys_calls(app, 'GET', part)) == (2 if closes else 1)
    assert len(sys_calls(app, METHOD_OF[part], part)) == 1
    if not closes:
        assert not card.locator(f'[data-incus-sys-save="{part}"]').is_disabled()
    _no_errors(app)
    _pve_system(app, layout)


METHOD_OF = {'dns': 'PUT', 'hosts': 'POST', 'time': 'PUT'}


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_cloud_init_is_warned_of_and_a_linked_hosts_file_gets_no_editor(open_app, layout):
    state = {'incus-1': Member(cloud_init=True, cloud_init_source='/etc/cloud/cloud.cfg.d/99-pve.cfg'),
             'incus-2': Member(cloud_init=None, hosts_link='/run/hosts')}
    app = open_app(layout=layout, incus_members=state)
    page, box = _system(app, layout)
    hosts = _card(box, 'hosts')
    assert _say('incusSysCloudInit') in hosts.locator('[data-incus-sys-hint="cloud-init"]').inner_text()
    assert '/etc/cloud/cloud.cfg.d/99-pve.cfg' in _fact(hosts, 'cloud-init')
    # cloud-init may put the file back, the write is still the operator's
    assert hosts.locator('[data-incus-sys-edit="hosts"]').count() == 1
    page2, box2 = _member_again(app, layout, 'incus-2')
    hosts2 = _card(box2, 'hosts')
    assert _say('incusSysCloudInitUnknown') in hosts2.locator('[data-incus-sys-hint="cloud-init-unknown"]').inner_text()
    assert _say('incusSysNotKnown') in _fact(hosts2, 'cloud-init')
    assert _say('incusSysHostsLink') in hosts2.locator('[data-incus-sys-hint="locked"]').inner_text()
    assert '/run/hosts' in _fact(hosts2, 'link')
    assert hosts2.locator('[data-incus-sys-edit], [data-incus-sys-input]').count() == 0
    assert not sys_calls(app, 'POST', 'hosts', 'incus-2')
    _no_errors(app)
    _pve_system(app, layout)


def _member_again(app, layout, node):
    """The System tab of another member of the same page"""
    page = app.page
    if layout == 'modern':
        page.keyboard.press('Escape')
        page.wait_for_timeout(300)
        if page.locator('[data-node-kind]').count():
            page.reload(wait_until='load')
            app.wait_for_app()
        return _system(app, layout, node)
    page.locator('.corp-tree-child', has_text=node).first.click()
    page.locator('[data-cr-objhead="node"]').first.wait_for(timeout=10000)
    page.locator('[data-cr-tab="incus-system"]').click()
    box = page.locator(f'[data-incus-member-system="{node}"]')
    box.wait_for(timeout=8000)
    return page, box


# -- reads that failed -----------------------------------------------------------------------------

UNREAD = {
    'dns': (409, {'error': 'Could not read /etc/resolv.conf: no SSH key is stored for this cluster (Re-configure > SSH)',
                  'code': 'INCUS_NO_SSH_KEY'}),
    'hosts': (502, {'error': 'Could not read /etc/hosts: the SSH host key of incus-1 is not the one PegaProx knows',
                    'code': 'INCUS_SSH_HOST_KEY'}),
    'time': (502, {'error': 'Could not read the time settings: the member answered, but timedatectl could not be read',
                   'code': 'INCUS_SYSTEM_UNREAD'}),
}


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_read_that_failed_says_why_and_shows_no_value(open_app, layout):
    """No empty DNS list, no empty file, no UTC: each card says its read failed with the server's reason, shows no
    facts and no editor, and reads again on Retry."""
    app = open_app(layout=layout, sys_reads={('incus-1', p): v for p, v in UNREAD.items()})
    page, box = _system(app, layout)
    lead = {'dns': 'incusSysDnsUnread', 'hosts': 'incusSysHostsUnread', 'time': 'incusSysTimeUnread'}
    for part, (_status, body) in UNREAD.items():
        card = _card(box, part, state='error')
        err = card.locator(f'[data-incus-sys-unread="{body["code"]}"]')
        assert body['error'] in err.inner_text() and _say(lead[part]) in err.inner_text()
        text = card.inner_text()
        for gone in ('UTC', _say('incusSysDnsNone'), _say('incusSysHostsEmptyFile'), _say('incusSysTimeNoZone'), _say('crNcNotSet')):
            assert gone not in text, (part, gone)
        assert card.locator('[data-incus-sys-facts], [data-incus-sys-edit], [data-incus-sys-input], [data-cr-nc-lines]').count() == 0
    app.server.sys_reads.clear()
    _card(box, 'time', state='error').get_by_role('button', name='Retry').click()
    time_ = _card(box, 'time')
    assert 'Europe/Vienna' in _fact(time_, 'timezone') and len(sys_calls(app, 'GET', 'time')) == 2
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_an_answer_that_is_no_read_of_the_member_is_no_empty_value(open_app, layout):
    app = open_app(layout=layout, sys_reads={('incus-1', 'dns'): (200, {'search': '', 'writable': True}),
                                             ('incus-1', 'time'): (200, {'digest': sha('UTC'), 'localtime': 0})})
    page, box = _system(app, layout)
    for part in ('dns', 'time'):
        card = _card(box, part, state='error')
        assert _say('incusSysNotAnswer') in card.locator('[data-incus-sys-unread]').inner_text()
        assert card.locator('[data-incus-sys-facts], [data-incus-sys-edit]').count() == 0
        assert 'UTC' not in card.inner_text()
    _no_errors(app)
    _pve_system(app, layout)


# -- time ------------------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_time_shows_ntp_and_sets_only_the_timezone_with_its_digest(open_app, layout):
    app = open_app(layout=layout, incus_members={'incus-1': Member(synced=False)})
    page, box = _system(app, layout)
    time_ = _card(box, 'time')
    assert _say('incusSysNtpUnsynced') in time_.locator('[data-incus-sys-hint="unsynced"]').inner_text()
    assert _say('incusSysOn') in _fact(time_, 'ntp') and 'No' in _fact(time_, 'synced')
    time_.locator('[data-incus-sys-edit="time"]').click()
    zone = time_.locator('[data-incus-sys-input="timezone"]')
    save = time_.locator('[data-incus-sys-save="time"]')
    zone.fill('Mars/Base')
    assert _wait(page, lambda: _say('incusSysBadZone') in time_.inner_text()) and save.is_disabled()
    zone.fill('Europe/Vienna')
    assert _wait(page, lambda: save.is_disabled())   # unchanged: nothing to send
    zone.fill('Asia/Kathmandu')
    assert _wait(page, lambda: not save.is_disabled())
    save.click()
    assert _wait(page, lambda: time_.locator('[data-incus-sys-note="saved"]').count() == 1)
    assert [b for _q, b in sys_calls(app, 'PUT', 'time')] == [{'timezone': 'Asia/Kathmandu', 'digest': sha('Europe/Vienna')}]
    assert _wait(page, lambda: 'Asia/Kathmandu' in _fact(_card(box, 'time'), 'timezone'))
    # the clock is never set: no other time route, no other key
    assert not [s for s in app.server.seen if s[0] != 'GET' and s[1] != '/nodes/incus-1/time' and 'time' in s[1]]
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_no_timezone_and_no_ntp_answer_are_said_never_utc(open_app, layout):
    app = open_app(layout=layout, incus_members={'incus-1': Member(tz='', ntp=None, synced=None, can_ntp=None)})
    page, box = _system(app, layout)
    time_ = _card(box, 'time')
    assert _say('incusSysTimeNoZone') in _fact(time_, 'timezone')
    assert _say('incusSysNotKnown') in _fact(time_, 'ntp') and _say('incusSysNotKnown') in _fact(time_, 'synced')
    assert 'UTC' not in _fact(time_, 'timezone')
    assert time_.locator('[data-incus-sys-hint="unsynced"]').count() == 0
    # a zone can be set where none is: bound to the digest of the empty name
    time_.locator('[data-incus-sys-edit="time"]').click()
    assert time_.locator('[data-incus-sys-input="timezone"]').input_value() == ''
    time_.locator('[data-incus-sys-input="timezone"]').fill('Europe/Berlin')
    time_.locator('[data-incus-sys-save="time"]').click()
    assert _wait(page, lambda: sys_calls(app, 'PUT', 'time'))
    assert sys_calls(app, 'PUT', 'time')[0][1] == {'timezone': 'Europe/Berlin', 'digest': sha('')}
    _no_errors(app)
    _pve_system(app, layout)


# -- who may change it -----------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
@pytest.mark.parametrize('who', ['viewer', 'operator', 'standby'])
def test_runtime_only_a_holder_of_node_network_on_an_active_gets_an_editor(open_app, layout, who):
    kw = {'viewer': dict(admin=False, permissions=['node.view']),
          'operator': dict(admin=False, permissions=['node.view', 'node.network']),
          'standby': dict(role='standby')}[who]
    app = open_app(layout=layout, **kw)
    page, box = _system(app, layout)
    for part in PARTS:
        card = _card(box, part)
        edit = card.locator(f'[data-incus-sys-edit="{part}"]').count()
        assert edit == (1 if who == 'operator' else 0), (who, part)
        assert card.locator('[data-incus-sys-readonly]').count() == (0 if who == 'operator' else 1), (who, part)
    # the reads are everyone's who sees the member
    assert all(len(sys_calls(app, 'GET', p)) == 1 for p in PARTS)
    _no_errors(app)


def test_runtime_two_clicks_on_save_send_one_write(open_app):
    """A second click while the first write is out sends nothing: the Save is busy until the answer is in."""
    app = open_app(layout='modern')
    page, box = _system(app, 'modern')
    hosts = _edit_hosts(box)
    app.server.park('POST', r'/nodes/incus-1/hosts$')
    page.evaluate('() => { const b = document.querySelector(\'[data-incus-sys-save="hosts"]\'); b.click(); b.click(); }')
    assert _wait(page, lambda: len(app.server.parked) >= 1)
    page.wait_for_timeout(500)
    assert len(app.server.parked) == 1, len(app.server.parked)
    assert hosts.locator('[data-incus-sys-save="hosts"]').is_disabled()
    app.server.let_go()
    assert _wait(page, lambda: hosts.locator('[data-incus-sys-note="saved"]').count() == 1)
    assert len(sys_calls(app, 'POST', 'hosts')) == 1 and len(app.server.applied) == 1
    _no_errors(app)
    _pve_system(app, 'modern')
