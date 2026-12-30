"""The System tab of an Incus member in the web UI (#542, phase 4c): what its editors take and how they read.

- an answer the server gives for a resolv.conf or hosts that is no regular file (no digest, not writable) is a read:
  the card names the manager or says why it is not written, it is no "not an answer" and opens no editor;
- a hosts file that is no UTF-8 says why it is not written;
- the DNS editor takes an address as the server does (Python's ipaddress), a compressed IPv6 with a trailing ::
  included, and refuses what the server refuses;
- every field of the editors has its label, the hosts text too, and the text of the read view can be scrolled from
  the keyboard;
- a hosts draft past the size the server takes shows its size error without a diff or a scan of it on every key;
- the notes of the cards read on the light palette of Modern (4.5:1), and Cloud, whose node modal stays dark in its
  light theme, keeps the shades that read there;
- the DNS card says the rule once, the hosts size is a count of bytes, the Polish read-only note names the standby.

The pure helpers run under node, the views in headless Chromium against the fake of tests/_incus_system_env.py, each
against the Proxmox VE node of the same page. LW Dec 2026
"""
import ipaddress
import json
import re

import pytest

from _incus_system_env import HOSTS, RESOLVED, STUB, Member, open_app, sha, sys_calls  # noqa: F401
from pegaprox.core import incus_member_system as ms
from test_blueprints_modern_cloud_ui import CONTRAST
from test_ha_ui import _blocks, _read, browser  # noqa: F401
from test_incus_cluster_views_ui import _wait
from test_incus_member_system_ui import (DIG, LAYOUTS, _card, _cloud_manage, _fact, _member_again, _modern_tabs,
                                         _no_errors, _pve_system, _run, _say, _system)

# what the server answers for a resolv.conf and a hosts that are no regular file (incus_member_system._sys_file)
DNS_ODD = (200, {'search': '', 'digest': None, 'exists': True, 'link': None, 'manager': 'not-a-file',
                 'manager_text': 'something else than a file (it is no regular file)', 'writable': False})
HOSTS_ODD = (200, {'data': '', 'digest': None, 'exists': True, 'link': None, 'writable': False, 'encoding': 'utf-8',
                   'cloud_init': False, 'cloud_init_source': None, 'size': 0})
LATIN1 = '127.0.0.1 localhost\n# caf� of the lab\n'
HOSTS_LATIN1 = (200, {'data': LATIN1, 'digest': 'b' * 64, 'exists': True, 'link': None, 'writable': False,
                      'encoding': 'not-utf-8', 'cloud_init': False, 'cloud_init_source': None, 'size': len(LATIN1) - 2})
IP_CASES = ['192.0.2.53', '0.0.0.0', '255.255.255.255', '256.1.1.1', '01.2.3.4', '1.2.3', '1.2.3.4.5', '', '::',
            '::1', '1::', '2001:db8::', 'fe80::1', '1:2:3:4:5:6:7::', '::2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8',
            '1:2:3:4:5:6:7:8:9', '1:2:3:4:5:6:7:8::', '::1:2:3:4:5:6:7:8', '1::2::3', ':::', '1:::2', ':1', '1:', '1:2:3',
            'g::1', '12345::', '::ffff:192.0.2.1', '::ffff:192.0.2.01', '::1.2.3', '1:2:3:4:5:6:1.2.3.4',
            '1:2:3:4:5:6:7:1.2.3.4', 'fe80::1%eth0', '2001:DB8::ABCD', '0000:0000:0000:0000:0000:0000:0000:0001',
            '1.2.3.4::', '::1.2.3.4:5', '1::2:3:4:5:6:7', '1::2:3:4:5:6:7:8']


def _word(key):
    """The English text of a key, in single or double quotes in translations.js (_say knows the first only)."""
    src = _read('web', 'src', 'translations.js')
    en = src[src.index('            en: {'):src.index('            zh: {')]
    m = re.search(r"""^ {16}%s: (['"])((?:(?!\1)[^\\]|\\.)*)\1,""" % re.escape(key), en, re.M)
    assert m, key
    return m.group(2).replace("\\'", "'").replace('\\"', '"')


def _type(locator, text):
    """Puts text into a field as one input event (as a paste), past what typing a key at a time takes."""
    locator.evaluate("""(el, v) => { const set = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value').set;
        set.call(el, v); el.dispatchEvent(new Event('input', { bubbles: true })); }""", text)


def _server_takes(v):
    """What incus_member_system._dns_body takes: no zone, then ipaddress.ip_address."""
    if '%' in v:
        return False
    try:
        ipaddress.ip_address(v.strip())
    except ValueError:
        return False
    return True


# -- the pure helpers under node -----------------------------------------------------------------

def test_the_editor_takes_an_address_as_the_server_does():
    got = _run(f'return {json.dumps(IP_CASES)}.map(incusSysIsIp);')
    assert dict(zip(IP_CASES, got)) == {v: _server_takes(v) for v in IP_CASES}
    # the compressed forms are taken, the refusals of before stay
    drafts = {v: {'search': '', 'dns1': v, 'dns2': '', 'dns3': ''} for v in
              ('2001:db8::', '::1', 'fe80::1', '1:2:3:4:5:6:7::', '999.1.1.1', 'fe80::1%eth0', '1:2:3', '01.2.3.4')}
    fields = _run(f'const d = {json.dumps(drafts)}; return Object.fromEntries(Object.entries(d).map(([k, v]) => '
                  '[k, incusSysProblems("dns", v).map(p => p.field)]));')
    assert fields == {'2001:db8::': [], '::1': [], 'fe80::1': [], '1:2:3:4:5:6:7::': [], '999.1.1.1': ['dns1'],
                      'fe80::1%eth0': ['dns1'], '1:2:3': ['dns1'], '01.2.3.4': ['dns1']}, fields


def test_a_read_only_answer_without_a_digest_is_a_read_and_opens_no_editor():
    got = _run(f"""
        const dir = incusDnsModel({json.dumps(DNS_ODD[1])});
        const odd = incusHostsModel({json.dumps(HOSTS_ODD[1])});
        const latin = incusHostsModel({json.dumps(HOSTS_LATIN1[1])});
        return {{dir, odd, latin,
                 dirNotes: incusSysParts('dns', dir, t, 'incus-1', String).notes.map(n => n.id),
                 dirManager: incusSysParts('dns', dir, t, 'incus-1', String).rows.find(r => r.k === 'manager').value,
                 oddNotes: incusSysParts('hosts', odd, t, 'incus-1', String).notes.map(n => n.text),
                 latinNotes: incusSysParts('hosts', latin, t, 'incus-1', String).notes.map(n => n.text),
                 writableNoDigest: incusDnsModel({{search: '', digest: null, writable: true}}),
                 noDigestAtAll: incusHostsModel({{data: '', writable: false}}),
                 time: incusTimeModel({{timezone: 'UTC', digest: null, writable: false}}),
                 refused: incusSysOutcome({{status: 409, body: {{error: 'no UTF-8', code: 'INCUS_FILE_NOT_UTF8'}}}})}};""")
    assert got['dir']['manager'] == 'not-a-file' and got['dir']['writable'] is False and got['dir']['digest'] is None
    assert got['dirNotes'] == ['managed'] and got['dirManager'] == DNS_ODD[1]['manager_text']
    assert got['odd']['writable'] is False and got['oddNotes'] == ['incusSysHostsOdd']
    assert got['latin']['encoding'] == 'not-utf-8' and got['latinNotes'] == ['incusSysHostsNotUtf8']
    # a digest is still asked of what may be written, and of the time
    assert got['writableNoDigest'] is None and got['noDigestAtAll'] is None and got['time'] is None
    assert (got['refused']['kind'], got['refused']['close'], got['refused']['reload']) == ('refused', True, True)


def test_a_draft_past_the_size_is_known_and_a_size_is_a_count_of_bytes():
    got = _run("""return {big: incusSysTooBig('a'.repeat(INCUS_SYS_FILE_MAX + 1)), edge: incusSysTooBig('a'.repeat(INCUS_SYS_FILE_MAX)),
                          wide: incusSysTooBig('\\u00e4'.repeat(INCUS_SYS_FILE_MAX / 2 + 1)),
                          none: incusSysTooBig(null), small: incusSysBytes(541), zero: incusSysBytes(0)};""")
    # 'wide' has fewer characters than the size and more UTF-8 bytes
    assert got == {'big': True, 'edge': False, 'wide': True, 'none': False, 'small': '541 B', 'zero': '0 B'}, got


def test_a_hosts_line_is_counted_in_characters_as_the_server_counts_them():
    """A line of characters past the BMP (two UTF-16 units each) is as long as the server counts it."""
    texts = ['#' + '\U0001F600' * 3000 + '\n', '#' + '\U0001F600' * ms.LINE_MAX + '\n', '#' + 'a' * ms.LINE_MAX + '\n',
             '#' + 'a' * (ms.LINE_MAX - 1) + '\n']
    got = _run(f'return {json.dumps(texts)}.map(s => incusSysProblems("hosts", s).map(p => p.key));')
    assert got == [[], ['incusSysHostsLine'], ['incusSysHostsLine'], []], got
    assert [ms._hosts_bytes(text)[1] is None for text in texts] == [keys == [] for keys in got]


def test_the_dns_card_says_its_rule_once_and_the_polish_note_names_the_standby():
    blocks = _blocks()
    for lang, block in blocks.items():
        desc = re.search(r"^ {16}incusSysDnsDesc: '((?:[^'\\]|\\.)*)',$", block, re.M).group(1)
        hint = re.search(r"^ {16}incusSysDnsManaged: '((?:[^'\\]|\\.)*)',$", block, re.M).group(1)
        # the description says where PegaProx writes the file; the hint under a manager says what to do instead
        assert 'PegaProx' in desc and 'PegaProx' not in hint and 'DNS' in hint, (lang, hint)
        assert re.search(r"^ {16}incusSysHostsNotUtf8: '.*UTF-8.*',$", block, re.M), lang
    pl = re.search(r"^ {16}incusSysReadOnly: '(.*)',$", blocks['pl'], re.M).group(1)
    assert 'instancją rezerwową tylko do odczytu' in pl and 'gotowo' not in pl, pl


# -- runtime ---------------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_file_that_is_no_regular_one_or_no_utf8_is_said_not_unread(open_app, layout):
    app = open_app(layout=layout, sys_reads={('incus-1', 'dns'): DNS_ODD, ('incus-1', 'hosts'): HOSTS_ODD,
                                             ('incus-2', 'hosts'): HOSTS_LATIN1})
    page, box = _system(app, layout)
    dns, hosts = _card(box, 'dns'), _card(box, 'hosts')
    assert DNS_ODD[1]['manager_text'] in _fact(dns, 'manager')
    assert _say('incusSysDnsManaged') in dns.locator('[data-incus-sys-hint="managed"]').inner_text()
    assert _say('incusSysHostsOdd') in hosts.locator('[data-incus-sys-hint="locked"]').inner_text()
    for card in (dns, hosts):
        assert card.locator('[data-incus-sys-unread]').count() == 0
        assert card.locator('[data-incus-sys-edit], [data-incus-sys-input], [data-incus-sys-save]').count() == 0
    page2, box2 = _member_again(app, layout, 'incus-2')
    latin = _card(box2, 'hosts')
    assert _say('incusSysHostsNotUtf8') in latin.locator('[data-incus-sys-hint="locked"]').inner_text()
    assert latin.locator('[data-incus-sys-edit="hosts"], [data-incus-sys-input]').count() == 0
    assert not sys_calls(app, 'PUT', 'dns') and not sys_calls(app, 'POST', 'hosts') and not sys_calls(app, 'POST', 'hosts', 'incus-2')
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_every_field_has_its_label_and_the_text_scrolls_from_the_keyboard(open_app, layout):
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    dns, hosts, time_ = (_card(box, p) for p in ('dns', 'hosts', 'time'))
    if layout == 'modern':
        text = hosts.locator('[data-incus-sys-text]')
        assert text.get_attribute('tabindex') == '0' and text.get_attribute('aria-label') == _word('crNcHostsEditLabel')
    dns.locator('[data-incus-sys-edit="dns"]').click()
    names = {'search': _word('crNcDnsSearch'), **{f'dns{n}': _word('crNcDnsServer').replace('{n}', str(n)) for n in (1, 2, 3)}}
    for k, name in names.items():
        assert dns.get_by_label(name, exact=True).get_attribute('data-incus-sys-input') == k, k
    hosts.locator('[data-incus-sys-edit="hosts"]').click()
    area = hosts.get_by_label(_word('crNcHostsEditLabel'), exact=True)
    assert area.get_attribute('data-incus-sys-input') == 'hosts' and area.get_attribute('maxlength') == str(2 * 65536)
    time_.locator('[data-incus-sys-edit="time"]').click()
    assert time_.get_by_label(_word('crNcTimezone'), exact=True).get_attribute('data-incus-sys-input') == 'timezone'
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_a_hosts_draft_past_the_size_shows_its_error_without_a_diff(open_app, layout):
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    hosts = _card(box, 'hosts')
    hosts.locator('[data-incus-sys-edit="hosts"]').click()
    area = hosts.locator('[data-incus-sys-input="hosts"]')
    lost = _word('crNcHostsLostName').replace('{node}', 'incus-1')
    _type(area, '# x\n' * 17000)
    assert _wait(page, lambda: _say('incusSysHostsTooBig') in hosts.inner_text())
    # no diff and no scan of the names: the draft lost incus-1, and nothing says so but the size
    assert hosts.locator('[data-cr-nc-diffsum], [data-incus-sys-hint="lost-name"]').count() == 0
    assert lost not in hosts.inner_text()
    assert hosts.locator('[data-incus-sys-save="hosts"]').is_disabled()
    # within the size both are there again
    _type(area, '127.0.0.1 localhost\n')
    assert _wait(page, lambda: lost in hosts.inner_text())
    if layout == 'corporate-redesigned':
        assert hosts.locator('[data-cr-nc-diffsum]').count() == 1
    assert not sys_calls(app, 'POST', 'hosts')
    _no_errors(app)
    _pve_system(app, layout)


@pytest.mark.parametrize('layout', LAYOUTS)
def test_runtime_the_hosts_size_is_a_count_of_bytes(open_app, layout):
    app = open_app(layout=layout)
    page, box = _system(app, layout)
    size = _fact(_card(box, 'hosts'), 'size')
    assert f'{len(HOSTS.encode())} B' in size and '.0 B' not in size, size
    _no_errors(app)
    _pve_system(app, layout)


def _tones(page):
    """The contrast of a note of each tone of the Modern card: info (the manager), warning (cloud-init, a check of the
    editor), ok (a save) and error (a write whose outcome is not known)"""
    box = page.locator('[data-incus-member-system="incus-1"]')
    for part in ('dns', 'hosts', 'time'):
        _card(box, part)
    got = {'info': page.evaluate(CONTRAST, '[data-incus-sys="dns"] [data-incus-sys-hint="managed"]'),
           'warning': page.evaluate(CONTRAST, '[data-incus-sys="hosts"] [data-incus-sys-hint="cloud-init"]')}
    hosts = _card(box, 'hosts')
    hosts.locator('[data-incus-sys-edit="hosts"]').click()
    hosts.locator('[data-incus-sys-input="hosts"]').fill(HOSTS + '10.0.0.9 a\x07\n')
    hosts.locator('[data-incus-sys-problem="data"]').first.wait_for(timeout=5000)
    got['check'] = page.evaluate(CONTRAST, '[data-incus-sys="hosts"] [data-incus-sys-problem="data"]')
    hosts.locator('[data-incus-sys-input="hosts"]').fill(HOSTS + '10.0.0.9 a\n')
    hosts.locator('[data-incus-sys-save="hosts"]').click()
    hosts.locator('[data-incus-sys-note="saved"]').wait_for(timeout=8000)
    got['ok'] = page.evaluate(CONTRAST, '[data-incus-sys="hosts"] [data-incus-sys-note="saved"]')
    time_ = _card(box, 'time')
    time_.locator('[data-incus-sys-edit="time"]').click()
    time_.locator('[data-incus-sys-input="timezone"]').fill('Europe/Berlin')
    time_.locator('[data-incus-sys-save="time"]').click()
    time_.locator('[data-incus-sys-note="unknown"]').wait_for(timeout=8000)
    got['error'] = page.evaluate(CONTRAST, '[data-incus-sys="time"] [data-incus-sys-note="unknown"]')
    return got


LIGHT = dict(incus_members={'incus-1': Member(resolv=STUB, manager=RESOLVED, resolv_link='../run/systemd/resolve/stub-resolv.conf',
                                               cloud_init=True, cloud_init_source='/etc/cloud/cloud.cfg')},
             lose={('PUT', 'time')})


def test_runtime_the_notes_read_on_the_light_palette_of_modern(open_app):
    app = open_app(layout='modern', **LIGHT)
    app.page.evaluate("applyTheme('corporateLight')")
    page, _box = _system(app, 'modern')
    assert page.evaluate("() => document.body.classList.contains('light-theme')")
    ratios = _tones(page)
    assert all(r >= 4.5 for r in ratios.values()), ratios
    _no_errors(app)
    _pve_system(app, 'modern')


def test_runtime_cloud_keeps_the_dark_card_and_its_shades_in_its_light_theme(open_app):
    """Cloud opens the node modal on its dark card in its light theme too: the rule of Modern's light palette does not
    reach it, and the notes keep their contrast there."""
    from test_incus_cluster_views_ui import INCUS, VM
    app = open_app(layout='cloud', clusters=[INCUS], resources=[VM], **LIGHT)
    app.page.evaluate("() => localStorage.setItem('pegaprox-cloud-theme', 'light')")
    app.page.reload(wait_until='load')
    app.wait_for_app()
    page = _cloud_manage(app, 'incus-1')
    assert page.evaluate("() => document.body.dataset.cloudTheme") == 'light'
    modal, _labels = _modern_tabs(page)
    modal.get_by_role('button', name='System', exact=True).click()
    page.locator('[data-incus-member-system="incus-1"]').wait_for(timeout=8000)
    ratios = _tones(page)
    assert all(r >= 4.5 for r in ratios.values()), ratios
    _no_errors(app)
