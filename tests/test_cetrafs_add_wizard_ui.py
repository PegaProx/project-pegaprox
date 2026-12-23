"""The guided cetrafs add of Add Storage (web/src/datacenter.js, CetrafsAddWizard).

An admin who knows little about storage adds a cetrafs datastore the way the OCFS2 setup goes:
picked from what the nodes have and see, never a device path typed or a shell step. Under the
red warning and its acknowledgement the dialog has five steps, each with Back and Next:

  1. Nodes: every online node picked, each with what the status read when the step opened says
     of it (ready, what is missing, a kernel outside 7.0 to 7.3, not read), and the install of
     what the picked nodes miss right there. Next only once every picked node is ready.
  2. LUN: GET .../storage/cetrafs/luns for the picked nodes, each LUN with its size, maker, state
     and the server's reasons and warnings; only a cetrafs volume no datastore uses or an empty
     LUN can be picked, and none too small for the nodes picked. A path typed by hand stays
     folded away for setups the list cannot show.
  3. Check: the COMPARE AND WRITE check runs by itself on the stable path of the LUN; only yes
     goes on.
  4. Format, for an empty LUN only: everything on it is lost, its WWID typed exactly and the
     acknowledgement given again, every answer of POST .../luns/<wwid>/format in words, and the
     LUNs read again before another try where the LUN changed or mkfs.cetra may have written.
  5. Add: the datastore id, the options folded with qcow2 and metadata, a summary, the add.

Each step says which permission it misses (cluster.admin for the list, admin.settings for the
install, the check and the format, storage.create for the add). The answers are the ones the
contract of the routes gives, the status built by the backend's own functions. The runtime tests
drive the built bundle in headless Chromium against a fake server and skip without Playwright.
LW Dec 2026
"""
import json
import os
import re
import shutil
import subprocess
import time

import pytest

from pegaprox.core import cetrafs
from _cetrafs_fakes import KERNEL, SHIP, UUID, answer
from test_cetrafs_add_storage_warns_installs_checks_and_shows_the_status_ui import (
    LIST, NEW, PLUGIN, _open_dialog, _storage)
from test_corp_redesigned_datacenter_ui import C1, LAYOUT, _DcServer
from test_corp_redesigned_guard_ui import DETERMINISTIC, _GuardApp

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RAW_KEY = re.compile(r'\b(?:cetra[A-Z]\w+|dcCetraWiz\w+)')
# the comment that opens the block of Site Recovery in each language
SR_BLOCK = '- which copy counts after a failover, the way back, the guest views'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    """{lang: {key: value}} of web/src/translations.js, the one-line entries in either quote."""
    lines = _read('web', 'src', 'translations.js').split('\n')
    starts = [(i, m.group(1)) for i, ln in enumerate(lines) if (m := re.match(r'^ {12}([a-z][a-z]): \{', ln))]
    out = {}
    for n, (at, lang) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        block = {}
        for ln in lines[at + 1:end]:
            m = re.match(r'''^ {16}(\w+): (['"])((?:(?!\2)[^\\]|\\.)*)\2,$''', ln)
            if m:
                block[m.group(1)] = re.sub(r'\\(.)', r'\1', m.group(3))
        out[lang] = block
    return out


BLOCKS = _blocks()
EN, DE = BLOCKS['en'], BLOCKS['de']
DC = _read('web', 'src', 'datacenter.js')
WIZ = DC[DC.index('        // the cetrafs part of Add Storage (LW Dec 2026)'):DC.index('        // Datacenter Tab Component\n')]


def _fill(key, words=None, **v):
    out = (words or EN)[key]
    for k, x in v.items():
        out = out.replace('{%s}' % k, str(x))
    return out


# --- the source ------------------------------------------------------------------------------

def _node(code):
    if not shutil.which('node'):
        pytest.skip('needs node')
    part = DC[DC.index('        const CETRA_DEV_BYID'):DC.index('        // every PP_ERR code of the install script')]
    run = subprocess.run(['node', '-e', part + code], capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, run.stderr
    return json.loads(run.stdout)


def _plain(**over):
    """A status answer of a node with cetrafs in place and no datastore on it."""
    return answer(conf=[], unit=[], mount=[], info_rc=[], info=[], **over)


MISSING = _plain(pkg__cetrafs_dash_dkms='-', pkg__cetrafs_dash_tools='-', module='no', module_version='-', module_file='-',
                 dkms=[], bundle='none')
OLD_KERNEL = _plain(kernel='6.8.12-4-pve', module='no', module_version='-', module_file='-', dkms=[],
                    boot=['running 6.8.12-4-pve', 'nextpin -', 'pin -', 'grubdefault 0', 'grubenv - -', 'kernel 6.8.12-4-pve 1 -', 'done'])
NODE_CASES = {
    'ready': _plain(),
    'missing': MISSING,
    # the packages are there, DKMS built nothing for the running kernel
    'no_module': _plain(module='no', module_version='-', module_file='-', dkms=[]),
    'old_scripts': _plain(bundle=f"{SHIP['version'] - 1} {SHIP['sha256']}"),
    'kernel': OLD_KERNEL,
    # a package line it could not read
    'unknown': _plain(pkg__cetrafs_dash_tools='?'),
}


def test_a_node_is_ready_by_what_the_add_checks_there_first():
    facts = {k: cetrafs.node_facts(k, v) for k, v in NODE_CASES.items()}
    facts['unread'] = cetrafs.unreadable('unread', 'no SSH login')
    status = dict(cetrafs.evaluate({k: True for k in facts}, facts, [], SHIP), nodes=facts, bundle=SHIP, details=True)
    public = cetrafs.public_view(status)
    got = _node("""
const full = %s, pub = %s, ship = %s, pubShip = %s;
const out = {};
for (const k of Object.keys(full)) out[k] = [cetraWizNode(full[k], ship), cetraWizNode(pub[k], pubShip)];
out.none = [cetraWizNode(undefined, ship), cetraWizNode(null, ship)];
process.stdout.write(JSON.stringify(out));
""" % (json.dumps(facts), json.dumps(public['nodes']), json.dumps(SHIP), json.dumps(public['bundle'])))
    want = {'ready': ('ready', []), 'missing': ('install', ['cetrafs-dkms', 'cetrafs-tools', 'scripts']),
            'no_module': ('install', ['module']), 'old_scripts': ('install', ['scripts']), 'kernel': ('kernel', []),
            'unknown': ('unknown', []), 'unread': ('unread', [])}
    for k, (state, missing) in want.items():
        # the full answer and the one without cluster.admin say the same
        for r in got[k]:
            assert (r['state'], r['missing']) == (state, missing), (k, got[k])
    assert all(r['state'] == 'unread' for r in got['none'])
    # what it reads is the backend's own view of the module and the node scripts
    for k, f in facts.items():
        if k in ('ready', 'old_scripts'):
            assert cetrafs.module_ready(f) is True
        assert ('scripts' in got[k][0]['missing']) == (cetrafs.bundle_current(f, SHIP) is False), k


GIB = 1024 ** 3
PICKED = ['pve1', 'pve2', 'pve4']


def _mp(w):
    return f'/dev/disk/by-id/dm-uuid-mpath-{w}'


def _wwn(w):
    return f'/dev/disk/by-id/wwn-0x{w[1:]}'


def _lun(wwid, state, size=100 * GIB, multipath=True, seen=PICKED, uuid=None, label=None, writers=100, reasons=(),
         warnings=(), path=None):
    return {'wwid': wwid, 'size': size, 'vendor': 'LIO-ORG', 'model': 'cetra-lab', 'path': path or (_mp(wwid) if multipath else _wwn(wwid)),
            'multipath': multipath, 'seen_on': list(seen), 'state': state, 'uuid': uuid, 'label': label, 'max_writers': writers,
            'reasons': [dict(r) for r in reasons], 'warnings': [dict(w) for w in warnings]}


def test_a_lun_is_picked_only_when_the_picked_nodes_can_take_it():
    cases = [_lun('36001405aa', 'cetrafs'), _lun('36001405aa', 'empty'), _lun('36001405aa', 'blocked'),
             _lun('36001405aa', 'something-later'), _lun('36001405aa', 'empty', path='/dev/sdq'),
             _lun('36001405aa', 'empty', path='/dev/mapper/../sdq'), _lun('36001405aa', 'empty', writers=2),
             _lun('36001405aa', 'cetrafs', writers=3), _lun('36001405aa', 'empty', writers=None), None]
    got = _node("process.stdout.write(JSON.stringify(%s.map(l => [cetraWizLunWhy(l, 3), cetraWizLunWhy(l, 2)])));" % json.dumps(cases))
    assert got == [['', ''], ['', ''], ['blocked'] * 2, ['blocked'] * 2, ['path'] * 2, ['path'] * 2, ['writers', ''],
                   ['', ''], ['', ''], ['blocked'] * 2]


def test_the_format_body_waits_for_the_wwid_typed_exactly_and_a_label_mkfs_takes():
    w = '36001405c0ffee000000000000000e01'
    cases = [[w, PICKED, w, ''], [w, PICKED, w + ' ', ''], [w, PICKED, w.upper(), ''], [w, PICKED, w[:-1], ''],
             [w, PICKED, '', ''], [w, [], w, ''], [w, PICKED, w, 'lab-2.v_1'], [w, PICKED, w, 'my label'],
             [w, PICKED, w, 'x' * 32], [w, PICKED, w, 'x' * 33], [w, PICKED, w, 'a/b'], ['bad wwid', PICKED, 'bad wwid', ''],
             [None, PICKED, None, '']]
    got = _node("process.stdout.write(JSON.stringify(%s.map(c => cetraFormatBody(...c))));" % json.dumps(cases))
    body = {'nodes': PICKED, 'experimental_ack': True, 'confirm': w}
    assert got == [body, None, None, None, None, None, dict(body, label='lab-2.v_1'), None, dict(body, label='x' * 32),
                   None, None, None, None]


def test_every_format_body_the_wizard_lets_out_the_route_takes():
    w = '36001405c0ffee000000000000000e01'
    cases = [[w, PICKED, w, ''], [w, PICKED, w, 'lab-2.v_1'], [w, ['pve2', 'pve1'], w, 'x' * 32], ['3600:a.b-c_d', PICKED, '3600:a.b-c_d', '']]
    got = _node("process.stdout.write(JSON.stringify(%s.map(c => cetraFormatBody(...c))));" % json.dumps(cases))
    for (wwid, *_rest), body in zip(cases, got):
        params, refused = cetrafs.format_params(wwid, body)
        assert refused is None and params['wwid'] == wwid and params['label'] == body.get('label'), (body, refused)
    # the same checks as the route's
    assert "CETRA_WWID = /^%s$/" % cetrafs.WWID_RE.pattern in DC and "CETRA_LABEL = /^%s$/" % cetrafs.LABEL_RE.pattern in DC


def test_the_steps_pass_the_format_by_unless_the_lun_is_empty():
    got = _node("""
const out = [];
for (const s of CETRA_WIZ_STEPS) for (const e of [true, false]) out.push([s, e, cetraWizMove(s, 1, e), cetraWizMove(s, -1, e)]);
process.stdout.write(JSON.stringify(out));
""")
    moves = {(s, e): (f, b) for s, e, f, b in got}
    assert moves[('nodes', True)] == ('lun', 'nodes') and moves[('lun', False)] == ('check', 'nodes')
    assert moves[('check', True)] == ('format', 'lun') and moves[('check', False)] == ('add', 'lun')
    assert moves[('add', True)] == ('add', 'format') and moves[('add', False)] == ('add', 'check')
    assert moves[('format', True)] == ('add', 'check')


def _format_codes():
    """Every error_code POST .../luns/<wwid>/format can answer, read from the backend."""
    api, flows, core = (_read('pegaprox', *f) for f in (('api', 'cetrafs.py'), ('core', 'cetrafs_flows.py'), ('core', 'cetrafs.py')))
    route = api[api.index('def format_cetrafs_lun('):]
    route = route[:route.index('\n@bp.route')] if '\n@bp.route' in route else route
    codes = set(re.findall(r"'error_code': '(cetrafs_\w+)'", route))
    # the late step of an earlier change, the refusals of the body and of the LUN read again
    codes |= set(re.findall(r"'error_code': '(cetrafs_\w+)'", api[api.index('def _late_answer('):api.index('def _remember(')]))
    params = core[core.index('def format_params('):]
    codes |= set(re.findall(r"'(cetrafs_\w+)'\)", params[:params.index('\ndef ')]))
    fmt = flows[flows.index('def _lun_context('):flows.index('def format_lun(')]
    codes |= set(re.findall(r"'(cetrafs_\w+)'", fmt))
    body = flows[flows.index('def format_lun('):]
    end = body.find('\ndef ')
    codes |= set(re.findall(r"fail\(\d+, '(cetrafs_\w+)'", body if end < 0 else body[:end]))
    return codes


def test_every_answer_of_the_format_has_words_and_says_when_to_read_again():
    def js_map(name):
        body = DC[DC.index(f'const {name} = {{'):]
        return dict(re.findall(r"""['"]?([\w.:-]+)['"]?: ['"](\w+)['"]""", body[:body.index('};')]))
    errs, steps = js_map('CETRA_FMT_ERR'), js_map('CETRA_FMT_STEP')
    codes = _format_codes()
    assert {'cetrafs_lun_not_empty', 'cetrafs_lun_in_use', 'cetrafs_lun_unseen', 'cetrafs_lun_changed', 'cetrafs_lun_unread',
            'cetrafs_lun_unfit', 'cetrafs_node_offline',
            'cetrafs_datastore_busy', 'cetrafs_format_failed', 'cetrafs_bad_request', 'cetrafs_experimental_needs_ack'} <= codes
    # a failed format has its words by the step it failed at
    assert set(errs) == codes - {'cetrafs_format_failed'}, codes ^ set(errs)
    flows = _read('pegaprox', 'core', 'cetrafs_flows.py')
    steps_sent = set(re.findall(r"step='(\w+)'", flows[flows.index('def format_lun('):]))
    steps_sent |= set(re.findall(r"^\s+(?:step=)?'(check|dry|mkfs|read)'", _read('pegaprox', 'core', 'cetrafs.py'), re.M))
    assert set(steps) == {'check', 'dry', 'mkfs', 'read'} >= steps_sent
    for key in list(errs.values()) + list(steps.values()):
        assert key in EN and key in DE, key
    reread = DC[DC.index('const CETRA_FMT_REREAD = ['):]
    assert set(re.findall(r"'(\w+)'", reread[:reread.index('];')])) == {'cetrafs_lun_not_empty', 'cetrafs_lun_in_use',
                                                                        'cetrafs_lun_unseen', 'cetrafs_lun_changed',
                                                                        'cetrafs_lun_unread', 'cetrafs_lun_unfit'}
    # one format route, with the WWID in its path
    assert DC.count('/storage/cetrafs/luns/${encodeURIComponent(body.confirm)}/format') == 1
    assert DC.count('/storage/cetrafs/luns?nodes=${picked.map(encodeURIComponent)') == 1


NEW_KEYS = sorted(set(re.findall(r"'(dcCetraWiz\w+)'", DC)))


def test_the_new_keys_are_said_in_english_and_german_before_the_sr_block():
    text = _read('web', 'src', 'translations.js')
    assert len(NEW_KEYS) > 50
    # nothing the wizard does not say stays behind
    assert NEW_KEYS == sorted(k for k in EN if k.startswith('dcCetraWiz')) == sorted(k for k in DE if k.startswith('dcCetraWiz'))
    for k in NEW_KEYS:
        for words in (EN, DE):
            v = words[k]
            assert v and sorted(re.findall(r'\{\w+\}', v)) == sorted(re.findall(r'\{\w+\}', EN[k])), k
            assert '\u2014' not in v and '\u2013' not in v, k
        # the words German takes as they are, and the name of the SCSI command
        assert DE[k] != EN[k] or k in ('dcCetraWizStepLun', 'dcCetraWizWwid', 'dcCetraWizSumVolume', 'dcCetraWizFmtLabel',
                                       'dcCetraWizSumCaw'), k
    for lang in ('en', 'de'):
        start = text.index(f'\n            {lang}: {{\n')
        block = text[start:text.index('\n            },', start)]
        sr = block.index(SR_BLOCK)
        for k in NEW_KEYS:
            assert block.count(f'\n                {k}: ') == 1, (lang, k)
            assert block.index(f'\n                {k}: ') < sr, (lang, k)
    # the keys of the old form that the wizard does not use went from every language
    for gone in ('cetraFormatNote', 'cetraNodesModule'):
        assert gone not in text and gone not in DC, gone


# what the add, the format and the restart say since the guided add formats an empty LUN: every
# language, and the shipped web/i18n/<lang>.json the same
SAID = ('cetraRefNotCetrafs', 'dcCetraWizFmtNotEmpty', 'dcCetraWizFmtUnread', 'dcCetraWizFmtFailRead', 'dcCetraWizFmtUnclear',
        'dcCetraWizCawOne', 'dcCetraWizSumCaw', 'dcCetraWizSumCawOne', 'crCetraUnitDown', 'crCetraRsGuestsPart', 'crCetraGuestsUnread')


def test_the_words_are_said_in_every_language_and_shipped_as_built():
    assert set(BLOCKS) == {'de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru'}
    for lang, words in BLOCKS.items():
        shipped = None if lang == 'en' else json.loads(_read('web', 'i18n', f'{lang}.json'))
        for k in SAID:
            v = words.get(k)
            assert v, (lang, k)
            assert sorted(re.findall(r'\{\w+\}', v)) == sorted(re.findall(r'\{\w+\}', EN[k])), (lang, k)
            assert '\u2014' not in v and '\u2013' not in v, (lang, k)
            if shipped is not None:
                assert shipped.get(k) == v, (lang, k)
    # the label of the summary row goes through t() as well
    assert "'COMPARE AND WRITE'" not in WIZ and "t('dcCetraWizSumCaw')" in WIZ
    # a guest read that is not complete may have listed part of the guests: never "no node listed"
    assert 'not complete' in EN['crCetraGuestsUnread'] and 'no node of it listed' not in EN['crCetraGuestsUnread']


def test_a_device_without_a_volume_is_sent_to_the_list_and_mkfs_only_for_what_it_does_not_show():
    # the guided add formats an empty LUN of its list (with its checks); mkfs.cetra by hand is for
    # a device the list does not show, and nothing says a LUN with data on it gets formatted
    en = EN['cetraRefNotCetrafs']
    assert 'never formats a LUN' not in en and 'empty LUN' in en and 'pick it from the list' in en
    assert 'only when its checks find it empty' in en and 'the list does not show needs mkfs.cetra by hand' in en
    assert 'formatiert nie eine LUN' not in DE['cetraRefNotCetrafs'] and 'leere LUN' in DE['cetraRefNotCetrafs']
    for lang, words in BLOCKS.items():
        v = words['cetraRefNotCetrafs']
        assert 'mkfs.cetra' in v and '{node}' in v and 'LUN' in v, lang
    # the old sentence went from every language
    old = {'zh': '从不格式化 LUN', 'pl': 'nigdy nie formatuje LUN', 'fr': 'ne formate jamais une LUN', 'es': 'nunca formatea una LUN',
           'pt': 'nunca formata uma LUN', 'ko': 'LUN을 포맷하지 않습니다', 'it': 'non formatta mai una LUN', 'ru': 'никогда не форматирует LUN'}
    for lang, said in old.items():
        assert said not in BLOCKS[lang]['cetraRefNotCetrafs'], lang


def test_one_picked_node_is_enough_to_refuse_the_format_and_the_words_say_so():
    # the server refuses once a single picked node finds something: no text claims every node did
    assert 'at least one picked node' in EN['dcCetraWizFmtNotEmpty'] and 'at least one picked node' in EN['dcCetraWizFmtFailRead']
    assert EN['dcCetraWizFmtUnread'].startswith('Not every picked node')
    assert 'mindestens einem gewählten Node' in DE['dcCetraWizFmtNotEmpty'] and 'mindestens ein gewählter Node' in DE['dcCetraWizFmtFailRead']
    # Korean said "all picked nodes" (모든 노드) in all three
    for k in ('dcCetraWizFmtNotEmpty', 'dcCetraWizFmtUnread', 'dcCetraWizFmtFailRead'):
        assert '선택한 모든 노드' not in BLOCKS['ko'][k] and '하나 이상' in BLOCKS['ko'][k], k
        assert not BLOCKS['fr'][k].startswith('Tous les nœuds'), k
        assert 'sur chaque nœud' not in BLOCKS['fr'][k] and 'на каждом выбранном узле' not in BLOCKS['ru'][k], k
        assert 'na każdym wybranym węźle' not in BLOCKS['pl'][k] and 'su ogni nodo' not in BLOCKS['it'][k], k
        assert 'auf jedem gewählten Node' not in DE[k] and 'on every picked node' not in EN[k], k


def test_the_wizard_keeps_the_warning_and_types_no_device_in_the_normal_way():
    assert '<CetraBanner ack={ack}' in WIZ and WIZ.count('<CetraBanner ') == 2
    assert "t('cetraBannerTitle')" in WIZ and "t('cetraAck')" in WIZ
    # the device input is only in the folded part of step 2
    assert WIZ.count('data-cetra-device=""') == 1
    typed = WIZ[WIZ.index('data-cetra-typed-open'):]
    assert typed.index('{pick.open && (') < typed.index('data-cetra-device=""')
    # the dialog asks the id in the last step and sends the add from there; its footer is the wizard's bar
    assert '<CetrafsAddWizard key={cetraWizSeq}' in DC and 'onAdd={createCetrafs}' in DC and 'onCancel={closeAddStorage}' in DC
    assert "{newStorage.type !== 'cetrafs' && <div className=\"flex justify-end gap-3 p-4 border-t" in DC
    assert "{newStorage.type !== 'cetrafs' && <div className=\"grid grid-cols-2 gap-4\">" in DC
    assert 'function CetrafsStorageFields' not in DC
    assert '\u2014' not in WIZ and 'LW Dec 2026' in WIZ


def test_every_icon_the_wizard_draws_exists():
    have = set(re.findall(r'^ {12}([A-Z]\w*): ', _read('web', 'src', 'icons.js'), re.M))
    used = set(re.findall(r'Icons\.(\w+)', WIZ))
    assert {'Check', 'ChevronRight', 'ChevronLeft', 'ChevronDown', 'RefreshCw', 'HardDrive', 'AlertTriangle'} <= used
    assert used <= have, sorted(used - have)


def test_every_class_the_wizard_uses_is_in_the_static_stylesheet():
    # the stylesheet is built ahead: a class it does not have does nothing
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    names = set()
    for m in re.finditer(r'className=(?:"([^"]*)"|\{`([^`]*)`\})', WIZ):
        names |= set(re.sub(r'\$\{[^}]*\}', ' ', m.group(1) or m.group(2)).split())
    for m in re.finditer(r"'((?:bg|text|border)-[\w/.-]+(?: [\w/:.-]+)*)'", WIZ):
        names |= set(m.group(1).split())
    assert len(names) > 80
    missing = sorted(n for n in names if n not in have)
    assert not missing, missing


def test_the_bundle_carries_the_wizard():
    bundle = _read('web', 'index.html')
    for needle in ('function CetrafsAddWizard', 'function CetraLunRow', 'function CetraInstallBox', 'data-cetra-wiz-step',
                   'data-cetra-lun-pick', 'data-cetra-fmt-wwid', 'storage/cetrafs/luns', 'dcCetraWizNext'):
        assert needle in bundle, needle
    assert 'function CetrafsStorageFields' not in bundle
    de = json.loads(_read('web', 'i18n', 'de.json'))
    assert de['dcCetraWizNext'] == DE['dcCetraWizNext']


# --- the answers ---------------------------------------------------------------------------------

ONLINE = {'pve1': True, 'pve2': True, 'pve3': False, 'pve4': True}
CX = f'{C1}/storage/cetrafs'
STATUS = ('GET', f'{CX}/status')
LUNS = ('GET', f'{CX}/luns')
CAW = ('POST', f'{CX}/caw-probe')
INSTALL = ('POST', f'{CX}/install')
DS = ('POST', f'{CX}/datastores')
SHOTS = os.environ.get('PEGAPROX_CETRA_SHOTS')

W_C = '36001405c0ffee000000000000000c01'   # a cetrafs volume no datastore uses
W_E = '36001405c0ffee000000000000000e01'   # empty
W_W = '36001405c0ffee000000000000000e02'   # empty, two paths on a node without multipath
W_S = '36001405c0ffee000000000000000e03'   # empty, room for two writers only
W_M = '36001405c0ffee000000000000000b01'   # mounted on a node
W_O = '36001405c0ffee000000000000000b02'   # a LUN of an OCFS2 domain
W_L = '36001405c0ffee000000000000000b03'   # a local disk of one node
NEW_UUID = '5d1f7a3e-0b2c-4e8f-9a61-2c3d4e5f6a7b'


def _fmt(wwid=W_E):
    return ('POST', f'{CX}/luns/{wwid}/format')


def _wiz_status(**nodes):
    """The status of Testi: every online node with cetrafs in place, or the answer given for it."""
    facts = {'pve3': cetrafs.unreadable('pve3', 'pve3 is not online in Proxmox VE')}
    for n in PICKED:
        facts[n] = cetrafs.node_facts(n, nodes.get(n) or _plain())
    res = cetrafs.evaluate(ONLINE, facts, LIST, SHIP)
    return dict(res, nodes=dict(sorted(facts.items())), bundle=SHIP, experimental=True, details=True)


def _luns(rows=None, nodes=None):
    read = {n: {'readable': True, 'error': None} for n in PICKED}
    read.update(nodes or {})
    return {'experimental': True, 'nodes': read, 'luns': rows if rows is not None else [
        _lun(W_C, 'cetrafs', uuid=UUID, label='lab1'),
        _lun(W_E, 'empty', size=200 * GIB, writers=200),
        _lun(W_W, 'empty', multipath=False, warnings=[{'code': 'paths_no_multipath', 'node': 'pve2',
                                                        'text': 'Seen over 2 paths without multipath: no failover'}]),
        _lun(W_S, 'empty', size=2 * GIB, writers=2, warnings=[{'code': 'few_writers', 'node': None,
                                                                'text': 'Up to 2 nodes can write to it, the cluster has 4'}]),
        _lun(W_M, 'blocked', reasons=[{'code': 'mounted', 'node': 'pve2', 'text': 'Mounted at /srv/data'}]),
        _lun(W_O, 'blocked', reasons=[{'code': 'ocfs2_domain', 'node': None, 'text': 'A LUN of the OCFS2 domain dom1 of PegaProx'},
                                      {'code': 'signature', 'node': 'pve1', 'text': 'Holds an ocfs2 signature'}]),
        _lun(W_L, 'blocked', size=50 * GIB, multipath=False, seen=['pve1'],
             reasons=[{'code': 'one_node', 'node': None, 'text': 'Seen on pve1 only: a local disk'}]),
    ]}


def _caw(caw='yes', node='pve1', device=None, code=None, lines=('caw-probe.cetra: COMPARE AND WRITE works',)):
    return {'caw': caw, 'probe_rc': 0 if caw == 'yes' else 1, 'lines': list(lines), 'error_code': code,
            'error': 'said by the server' if code else None, 'node': node, 'device': device or _mp(W_E)}


FORMATTED = {'success': True, 'wwid': W_E, 'path': _mp(W_E), 'uuid': NEW_UUID, 'node': 'pve1', 'max_writers': 200,
             'zone_groups': 1, 'block_groups': 200, 'log': ['mkfs.cetra: 1 zone group, 200 block groups'], 'experimental': True}
ADDED = {'success': True, 'storage': NEW, 'device': _mp(W_C), 'uuid': UUID, 'path': f'/mnt/pve/{NEW}', 'nodes': PICKED,
         'skipped': [], 'snapshot_mode': 'qcow2', 'preallocation': 'metadata', 'experimental': True, 'results': []}
INSTALLED = {'success': True, 'installed': 1, 'total': 1, 'experimental': True, 'bundle': SHIP, 'results': [
    {'node': 'pve2', 'success': True, 'already_installed': False, 'version': '0.11.1', 'kernel': KERNEL, 'error_code': None,
     'error': None, 'bundle': {'ok': True, 'version': SHIP['version'], 'changed': 3, 'error_code': None, 'error': None},
     'default_headers': 'installed', 'built_also': [], 'not_built': []}]}


# --- runtime -----------------------------------------------------------------------------------

@pytest.fixture(scope='module')
def browser():
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('Playwright is not installed')
    try:
        pw = sync_playwright().start()
    except Exception as e:
        pytest.skip(f'Playwright does not start here: {e}')
    try:
        br = pw.chromium.launch(headless=True, args=DETERMINISTIC)
    except Exception as e:
        pw.stop()
        pytest.skip(f'no Chromium for Playwright: {e}')
    yield br
    br.close()
    pw.stop()


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(layout=LAYOUT, extra=None, theme='', **kw):
        reads = {('GET', f'{C1}/datacenter/storage'): (200, LIST),
                 ('GET', f'{C1}/ocfs2/status'): (200, {'domains': []}),
                 STATUS: (200, _wiz_status()), LUNS: (200, _luns()), CAW: (200, _caw()),
                 _fmt(): (200, FORMATTED), DS: (200, ADDED), INSTALL: (200, INSTALLED)}
        reads.update(extra or {})
        app = _GuardApp(browser, _DcServer(layout=layout, extra=reads, **kw), corp_theme=theme)
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.close()


def _shot(app, name, show=None):
    if SHOTS:
        os.makedirs(SHOTS, exist_ok=True)
        if show is not None:
            show.scroll_into_view_if_needed()
        app.page.wait_for_timeout(300)
        app.page.screenshot(path=os.path.join(SHOTS, f'{name}.png'))


def _no_raw_keys(loc):
    text = loc.inner_text()
    assert not RAW_KEY.findall(text), RAW_KEY.findall(text)


def _wiz(app):
    """Add Storage with CetraFS picked, in the layout of the app."""
    return _open_dialog(_storage(app), app.server.layout == 'modern')


def _step(form, name):
    box = form.locator(f'[data-cetra-wiz-step="{name}"]')
    box.wait_for(timeout=8000)
    return box


def _next(form):
    btn = form.locator('[data-cetra-wiz-next]')
    btn.wait_for(timeout=5000)
    deadline = time.time() + 8
    while btn.is_disabled() and time.time() < deadline:
        form.page.wait_for_timeout(50)
    btn.click()


def _back(form):
    form.locator('[data-cetra-wiz-back]').click()


def _calls(app, key):
    method, path = key
    return [p for m, p in app.server.calls if m == method and p == path]


def _posts(app, key):
    return app.server.bodies.get(key[1], [])


def _wait(page, cond, timeout=8):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return
        page.wait_for_timeout(50)
    assert cond()


def _to_lun(app):
    page, form = _wiz(app)
    form.locator('[data-cetra-ack]').check()
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    _next(form)
    _step(form, 'lun')
    return page, form


def _to_check(app, wwid=W_E):
    page, form = _to_lun(app)
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    form.locator(f'[data-cetra-lun-pick="{wwid}"]').check()
    _next(form)
    _step(form, 'check')
    return page, form


def _to_format(app):
    page, form = _to_check(app, W_E)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    _next(form)
    return page, form, _step(form, 'format')


def _to_add(app, wwid=W_C):
    page, form = _to_check(app, wwid)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    _next(form)
    return page, form, _step(form, 'add')


def _stepper(form):
    return {li.get_attribute('data-cetra-wiz-stepper'): li.get_attribute('data-state')
            for li in form.locator('[data-cetra-wiz-stepper]').all()}


def test_runtime_step_one_reads_the_status_names_each_node_and_installs_what_is_missing(open_app):
    app = open_app(hold=[STATUS], extra={STATUS: (200, _wiz_status(pve2=MISSING, pve4=OLD_KERNEL))})
    page, form = _wiz(app)
    step = _step(form, 'nodes')
    assert EN['dcCetraWizNodesText'] in step.inner_text()
    assert _stepper(form) == {'nodes': 'now', 'lun': 'todo', 'check': 'todo', 'format': 'todo', 'add': 'todo'}
    # read when the step opens, said while it runs
    form.locator('[data-cetra-wiz-status="loading"]').wait_for(timeout=8000)
    assert EN['cetraReading'] in step.inner_text()
    nxt = form.locator('[data-cetra-wiz-next]')
    assert nxt.is_disabled() and form.locator('[data-cetra-wiz-back]').is_disabled()
    app.server.release()
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    rows = {li.get_attribute('data-cetra-wiz-node'): li for li in form.locator('[data-cetra-wiz-node]').all()}
    assert {n: r.get_attribute('data-cetra-wiz-node-state') for n, r in rows.items()} == {
        'pve1': 'ready', 'pve2': 'install', 'pve3': 'offline', 'pve4': 'kernel'}
    # every online node is picked, the offline one cannot be
    pick = {n: form.locator(f'[data-cetra-node-pick="{n}"]') for n in rows}
    assert [n for n, p in pick.items() if p.is_checked()] == PICKED and pick['pve3'].is_disabled()
    assert EN['dcCetraWizNodeReady'] in rows['pve1'].inner_text() and f'Kernel {KERNEL}' in rows['pve1'].inner_text()
    assert _fill('dcCetraWizNodeMissing', what=f"cetrafs-dkms, cetrafs-tools, {EN['dcCetraWizWhatScripts']}") in rows['pve2'].inner_text()
    assert EN['dcCetraWizNodeKernel'] in rows['pve4'].inner_text() and 'Kernel 6.8.12-4-pve' in rows['pve4'].inner_text()
    assert EN['offline'] in rows['pve3'].inner_text()
    assert form.locator('[data-cetra-wiz-ready]').inner_text() == _fill('dcCetraWizNodesReady', n=1, total=3)
    assert form.locator('[data-cetra-wiz-hint="blocked"]').inner_text() == EN['dcCetraWizNodesBlock']
    _shot(app, 'cetrafs_wizard_nodes', step)
    # the acknowledgement alone does not open Next, nor leaving the node with the old kernel out
    form.locator('[data-cetra-ack]').check()
    assert nxt.is_disabled()
    pick['pve4'].uncheck()
    assert form.locator('[data-cetra-wiz-ready]').inner_text() == _fill('dcCetraWizNodesReady', n=1, total=2)
    assert nxt.is_disabled()
    # the install ticks the picked nodes that miss something, and its answer reads the status again
    box = form.locator('[data-cetra-install]')
    box.locator('[data-cetra-install-open]').click()
    confirm = box.locator('[data-cetra-install-confirm]')
    assert [n for n in PICKED if confirm.locator(f'[data-cetra-install-node="{n}"]').is_checked()] == ['pve2']
    confirm.locator('[data-cetra-install-ack]').check()
    app.server.extra[STATUS] = (200, _wiz_status(pve4=OLD_KERNEL))
    confirm.locator('[data-cetra-install-go]').click()
    res = box.locator('[data-cetra-install-result]')
    res.wait_for(timeout=8000)
    assert _posts(app, INSTALL) == [{'experimental_ack': True, 'nodes': ['pve2']}]
    assert 'installed: 0.11.1' in res.locator('[data-cetra-install-node-result="pve2"]').inner_text()
    _wait(page, lambda: rows['pve2'].get_attribute('data-cetra-wiz-node-state') == 'ready')
    assert len(_calls(app, STATUS)) == 2
    assert form.locator('[data-cetra-wiz-ready]').inner_text() == _fill('dcCetraWizNodesReady', n=2, total=2)
    assert form.locator('[data-cetra-wiz-hint]').count() == 0 and not nxt.is_disabled()
    # no node picked: Next waits for one
    pick['pve1'].uncheck()
    pick['pve2'].uncheck()
    assert form.locator('[data-cetra-wiz-hint="none"]').inner_text() == EN['dcCetraWizNodesNone'] and nxt.is_disabled()
    pick['pve1'].check()
    pick['pve2'].check()
    # read again on request; a busy read is said and keeps Next off
    app.server.extra[STATUS] = (409, {'error': 'busy', 'error_code': 'cetrafs_read_busy'})
    form.locator('[data-cetra-wiz-status-read]').click()
    form.locator('[data-cetra-wiz-status="error"]').wait_for(timeout=8000)
    assert form.locator('[data-cetra-wiz-status-error]').inner_text() == EN['cetraReadBusy']
    assert len(_calls(app, STATUS)) == 3 and nxt.is_disabled()
    _no_raw_keys(form)
    assert not app.errors, app.errors


def test_runtime_step_one_reads_the_answer_without_cluster_admin_too(open_app):
    # only the LUN list wants cluster.admin; the status without it has flags instead of facts
    perms = ['storage.view', 'admin.settings', 'storage.create', 'cluster.view', 'node.view', 'vm.view']
    app = open_app(admin=False, permissions=perms, extra={STATUS: (200, cetrafs.public_view(_wiz_status(pve2=MISSING, pve4=OLD_KERNEL)))})
    page, form = _wiz(app)
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    states = {li.get_attribute('data-cetra-wiz-node'): li.get_attribute('data-cetra-wiz-node-state')
              for li in form.locator('[data-cetra-wiz-node]').all()}
    assert states == {'pve1': 'ready', 'pve2': 'install', 'pve3': 'offline', 'pve4': 'kernel'}
    # no kernel is named without cluster.admin
    assert 'Kernel ' not in form.locator('[data-cetra-wiz-nodes]').inner_text()
    form.locator('[data-cetra-ack]').check()
    form.locator('[data-cetra-node-pick="pve2"]').uncheck()
    form.locator('[data-cetra-node-pick="pve4"]').uncheck()
    _next(form)
    # the list is not read, the path can be typed right away
    step = _step(form, 'lun')
    assert step.locator('[data-cetra-wiz-needs="luns"]').inner_text() == EN['dcCetraWizNeedsAdmin']
    assert step.locator('[data-cetra-device]').count() == 1
    page.wait_for_timeout(300)
    assert _calls(app, LUNS) == []
    assert not app.errors, app.errors


def test_runtime_the_lun_list_says_each_state_with_its_reasons_and_warnings(open_app):
    app = open_app(hold=[LUNS])
    page, form = _to_lun(app)
    step = form.locator('[data-cetra-wiz-step="lun"]')
    assert EN['dcCetraWizLunText'] in step.inner_text()
    form.locator('[data-cetra-luns="loading"]').wait_for(timeout=8000)
    assert EN['dcCetraWizLunsReading'] in step.inner_text()
    nxt = form.locator('[data-cetra-wiz-next]')
    assert nxt.is_disabled()
    _wait(page, lambda: app.server.held)
    # one read, for the nodes picked (a held request is in calls, not in urls)
    assert app.server.held[0][0].request.url.endswith('/storage/cetrafs/luns?nodes=pve1,pve2,pve4')
    app.server.release()
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    assert len(_calls(app, LUNS)) == 1
    rows = {r.get_attribute('data-cetra-lun'): r for r in form.locator('[data-cetra-lun]').all()}
    # in the order the server sorted them
    assert list(rows) == [W_C, W_E, W_W, W_S, W_M, W_O, W_L]
    badge = {w: r.locator('[data-cetra-lun-badge]').inner_text() for w, r in rows.items()}
    assert badge == {W_C: EN['dcCetraWizLunCetrafs'], W_E: EN['dcCetraWizLunEmpty'], W_W: EN['dcCetraWizLunEmpty'],
                     W_S: EN['dcCetraWizLunBlocked'], W_M: EN['dcCetraWizLunBlocked'], W_O: EN['dcCetraWizLunBlocked'],
                     W_L: EN['dcCetraWizLunBlocked']}
    # only what the picked nodes can take is offered
    offered = [w for w in rows if not form.locator(f'[data-cetra-lun-pick="{w}"]').is_disabled()]
    assert offered == [W_C, W_E, W_W]
    c = rows[W_C].inner_text()
    for part in ('100.0 GB', 'LIO-ORG cetra-lab', W_C, _mp(W_C), _fill('dcCetraWizLunVolume', uuid=UUID),
                 _fill('dcCetraWizLunLabel', label='lab1'), _fill('dcCetraWizLunWriters', n=100),
                 _fill('dcCetraWizLunSeen', n=3, total=3), EN['dcCetraWizLunMultipath']):
        assert part in c, part
    assert EN['dcCetraWizLunNoMultipath'] in rows[W_W].inner_text() and _wwn(W_W) in rows[W_W].inner_text()
    warn = rows[W_W].locator('[data-cetra-lun-warning="paths_no_multipath"]')
    assert warn.inner_text() == 'pve2: Seen over 2 paths without multipath: no failover'
    # too small for three writers: said in words, its warning comes along
    assert rows[W_S].locator('[data-cetra-lun-why-text="writers"]').inner_text() == _fill('dcCetraWizLunTooFew', n=2, total=3)
    assert 'Up to 2 nodes can write to it' in rows[W_S].locator('[data-cetra-lun-warning="few_writers"]').inner_text()
    # the reasons of a LUN that cannot be picked, with the node they are about
    assert rows[W_M].locator('[data-cetra-lun-reason="mounted"]').inner_text() == 'pve2: Mounted at /srv/data'
    assert [li.get_attribute('data-cetra-lun-reason') for li in rows[W_O].locator('[data-cetra-lun-reason]').all()] == ['ocfs2_domain', 'signature']
    assert _fill('dcCetraWizLunSeen', n=1, total=3) in rows[W_L].inner_text()
    assert form.locator('[data-cetra-wiz-hint="pick"]').inner_text() == EN['dcCetraWizLunPick'] and nxt.is_disabled()
    # the list runs past the dialog, Back and Next stay in sight at its bottom
    seen = page.evaluate('''() => {
        const nav = document.querySelector('[data-cetra-wiz-nav]').getBoundingClientRect();
        const box = document.querySelector('[data-cetra-wiz-nav]').closest('.overflow-y-auto');
        const r = box.getBoundingClientRect();
        return [box.scrollHeight > box.clientHeight, nav.top >= r.top && nav.bottom <= r.bottom + 1];
    }''')
    assert seen == [True, True], seen
    _shot(app, 'cetrafs_wizard_luns', step)
    form.locator(f'[data-cetra-lun-pick="{W_E}"]').check()
    assert not nxt.is_disabled() and form.locator('[data-cetra-wiz-hint="pick"]').count() == 0
    # two nodes fit the small LUN: Back, one node off, and the list is read again for the two
    _back(form)
    _step(form, 'nodes')
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    form.locator('[data-cetra-node-pick="pve4"]').uncheck()
    _next(form)
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    urls = [u for u in app.server.urls if '/storage/cetrafs/luns' in u]
    assert len(_calls(app, LUNS)) == 2 and len(urls) == 1 and urls[0].endswith('?nodes=pve1,pve2')
    assert not form.locator(f'[data-cetra-lun-pick="{W_S}"]').is_disabled()
    assert form.locator(f'[data-cetra-lun="{W_S}"] [data-cetra-lun-why-text]').count() == 0
    # the pick stayed
    assert form.locator(f'[data-cetra-lun-pick="{W_E}"]').is_checked() and not nxt.is_disabled()
    _no_raw_keys(form)
    assert not app.errors, app.errors


def test_runtime_a_lun_read_that_did_not_go_is_said_and_read_again_on_request(open_app):
    app = open_app(extra={LUNS: (409, {'error': 'busy', 'error_code': 'cetrafs_read_busy'})})
    page, form = _to_lun(app)
    form.locator('[data-cetra-luns="busy"]').wait_for(timeout=8000)
    assert form.locator('[data-cetra-luns-error]').inner_text() == EN['cetraReadBusy']
    read = form.locator('[data-cetra-luns-read]')
    for status, body, said in ((502, {'error': 'Proxmox VE did not answer'}, 'Proxmox VE did not answer'),
                               (500, {}, EN['dcCetraWizLunsFailed'])):
        app.server.extra[LUNS] = (status, body)
        read.click()
        page.wait_for_function('(w) => { const e = document.querySelector("[data-cetra-luns-error]"); return e && e.innerText === w; }',
                               arg=said, timeout=8000)
        assert form.locator('[data-cetra-luns="error"]').count() == 1
    # nothing seen at all
    app.server.extra[LUNS] = (200, _luns(rows=[]))
    read.click()
    form.locator('[data-cetra-luns-none]').wait_for(timeout=8000)
    assert form.locator('[data-cetra-luns-none]').inner_text() == EN['dcCetraWizLunsNone']
    assert form.locator('[data-cetra-luns-cut]').count() == 0
    # a list the server cut says so
    app.server.extra[LUNS] = (200, dict(_luns(), truncated=True))
    read.click()
    form.locator('[data-cetra-luns-cut]').wait_for(timeout=8000)
    assert form.locator('[data-cetra-luns-cut]').inner_text() == EN['dcCetraWizLunsCut']
    # a node that could not be read is named, with why
    app.server.extra[LUNS] = (200, _luns(rows=[_lun(W_E, 'blocked', seen=['pve1', 'pve2'], reasons=[
        {'code': 'node_unread', 'node': 'pve4', 'text': 'pve4 could not be read'}])],
        nodes={'pve4': {'readable': False, 'error': 'ssh: connect timed out'}}))
    read.click()
    form.locator('[data-cetra-luns-unread]').wait_for(timeout=8000)
    assert form.locator('[data-cetra-luns-unread]').inner_text() == _fill('dcCetraWizLunsUnread', nodes='pve4 (ssh: connect timed out)')
    assert form.locator(f'[data-cetra-lun-pick="{W_E}"]').is_disabled()
    assert len(_calls(app, LUNS)) == 6 and form.locator('[data-cetra-luns-cut]').count() == 0
    assert form.locator('[data-cetra-wiz-next]').is_disabled()
    _no_raw_keys(form)
    assert not app.errors, app.errors


def test_runtime_a_lun_list_read_for_nodes_picked_before_never_lands(open_app):
    app = open_app(hold=[LUNS], extra={LUNS: (200, _luns(rows=[_lun(W_O, 'empty')]))})
    page, form = _to_lun(app)
    _wait(page, lambda: app.server.held)
    # the next reads go through; the first one is still out when the nodes change
    app.server.hold = set()
    _back(form)
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    form.locator('[data-cetra-node-pick="pve4"]').uncheck()
    app.server.extra[LUNS] = (200, _luns(rows=[_lun(W_E, 'empty', seen=['pve1', 'pve2'])]))
    _next(form)
    form.locator(f'[data-cetra-lun="{W_E}"]').wait_for(timeout=8000)
    app.server.extra[LUNS] = (200, _luns(rows=[_lun(W_O, 'empty')]))
    app.server.release()
    page.wait_for_timeout(1200)
    assert [r.get_attribute('data-cetra-lun') for r in form.locator('[data-cetra-lun]').all()] == [W_E]
    assert not app.errors, app.errors


def test_runtime_the_caw_check_runs_by_itself_and_only_yes_goes_on(open_app):
    probe = ['caw-probe.cetra: ' + _mp(W_E), 'COMPARE AND WRITE: not supported (ILLEGAL REQUEST)']
    app = open_app(extra={CAW: (200, _caw('no', lines=probe))})
    page, form = _to_check(app, W_E)
    step = form.locator('[data-cetra-wiz-step="check"]')
    assert EN['cetraCawHint'] in step.inner_text()
    form.locator('[data-cetra-caw-result="no"]').wait_for(timeout=8000)
    # on the first picked node, with the stable path of the LUN
    assert _posts(app, CAW) == [{'node': 'pve1', 'device': _mp(W_E), 'experimental_ack': True}]
    assert form.locator('[data-cetra-caw-on]').inner_text() == _fill('cetraCawOn', device=_mp(W_E), node='pve1')
    assert EN['cetraCawNo'] in step.inner_text() and form.locator('[data-cetra-caw-stop]').inner_text() == EN['dcCetraWizCawStop']
    assert form.locator('[data-cetra-caw-lines]').inner_text() == '\n'.join(probe)
    nxt = form.locator('[data-cetra-wiz-next]')
    assert nxt.is_disabled() and not form.locator('[data-cetra-wiz-back]').is_disabled()
    _shot(app, 'cetrafs_wizard_caw_no', step)
    # unknown says why and what to do
    app.server.extra[CAW] = (200, _caw('unknown', code='module-missing', lines=()))
    form.locator('[data-cetra-caw-go]').click()
    form.locator('[data-cetra-caw-result="unknown"]').wait_for(timeout=8000)
    for words in (EN['cetraCawUnknown'], EN['cetraCawErrModule'], EN['dcCetraWizCawUnknown']):
        assert words in step.inner_text(), words
    assert nxt.is_disabled()
    # a check that could not run
    app.server.extra[CAW] = (409, {'error': 'busy', 'error_code': 'cetrafs_caw_busy'})
    form.locator('[data-cetra-caw-go]').click()
    form.locator('[data-cetra-caw-error]').wait_for(timeout=8000)
    assert form.locator('[data-cetra-caw-error]').inner_text() == EN['cetraCawBusy'] and nxt.is_disabled()
    app.server.extra[CAW] = (200, _caw('yes'))
    form.locator('[data-cetra-caw-go]').click()
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    assert EN['cetraCawYes'] in step.inner_text() and form.locator('[data-cetra-caw-go]').count() == 0
    assert len(_posts(app, CAW)) == 4
    # an empty LUN goes on to its format
    _next(form)
    _step(form, 'format')
    # back again: the answer stays for that LUN, another LUN is checked by itself
    _back(form)
    _step(form, 'check')
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    assert len(_posts(app, CAW)) == 4
    _back(form)
    form.locator(f'[data-cetra-lun-pick="{W_C}"]').check()
    _next(form)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    assert _posts(app, CAW)[-1] == {'node': 'pve1', 'device': _mp(W_C), 'experimental_ack': True}
    # a volume of cetrafs passes the format by
    _next(form)
    _step(form, 'add')
    assert _stepper(form)['format'] == 'skip' and EN['dcCetraWizStepSkip'] in form.locator('[data-cetra-wiz-stepper="format"]').inner_text()
    _no_raw_keys(form)
    assert not app.errors, app.errors


def test_runtime_the_check_waits_for_the_acknowledgement_and_back_waits_for_the_check(open_app):
    app = open_app(hold=[CAW])
    page, form = _to_check(app, W_E)
    _wait(page, lambda: app.server.held)
    form.locator('[data-cetra-caw-busy]').wait_for(timeout=5000)
    assert EN['cetraCawRunning'] in form.locator('[data-cetra-caw-busy]').inner_text()
    # a check that runs is not left: its answer belongs to this LUN
    assert form.locator('[data-cetra-wiz-back]').is_disabled() and form.locator('[data-cetra-wiz-next]').is_disabled()
    app.server.release()
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    assert not form.locator('[data-cetra-wiz-back]').is_disabled()
    # the acknowledgement taken back stops everything that goes to a node
    form.locator('[data-cetra-ack]').uncheck()
    assert form.locator('[data-cetra-wiz-needs="ack"]').inner_text() == EN['cetraAckFirst']
    assert form.locator('[data-cetra-wiz-next]').is_disabled()
    form.locator('[data-cetra-ack]').check()
    assert not form.locator('[data-cetra-wiz-next]').is_disabled()
    assert len(_calls(app, CAW)) == 1
    assert not app.errors, app.errors


def test_runtime_the_format_wants_the_wwid_typed_and_the_acknowledgement_again(open_app):
    app = open_app()
    page, form, step = _to_format(app)
    assert EN['dcCetraWizFmtText'] in step.inner_text()
    box = step.locator('[data-cetra-fmt]')
    assert box.locator('[data-cetra-fmt-lost]').inner_text() == EN['dcCetraWizFmtLost']
    shown = {d.get_attribute('data-cetra-fmt-show'): d.inner_text() for d in box.locator('[data-cetra-fmt-show]').all()}
    assert shown == {'wwid': W_E, 'size': '200.0 GB', 'path': _mp(W_E), 'writers': _fill('dcCetraWizLunWriters', n=200)}
    assert box.evaluate('e => getComputedStyle(e).borderColor').startswith('rgba(239, 68, 68')
    # no Next here: the format itself goes on
    assert form.locator('[data-cetra-wiz-next]').count() == 0
    go = box.locator('[data-cetra-fmt-go]')
    typed = box.locator('[data-cetra-fmt-wwid]')
    assert _fill('dcCetraWizFmtType', wwid=W_E) in box.inner_text()
    assert go.is_disabled()
    for near in (W_E.upper(), W_E[:-1], W_E + ' ', ' ' + W_E):
        typed.fill(near)
        box.locator('[data-cetra-fmt-ack]').check()
        assert go.is_disabled(), near
    typed.fill(W_E)
    box.locator('[data-cetra-fmt-ack]').uncheck()
    assert go.is_disabled()
    box.locator('[data-cetra-fmt-ack]').check()
    assert not go.is_disabled()
    # the warning's acknowledgement counts as well
    form.locator('[data-cetra-ack]').uncheck()
    assert go.is_disabled()
    form.locator('[data-cetra-ack]').check()
    # a label mkfs.cetra would refuse
    label = box.locator('[data-cetra-fmt-label]')
    label.fill('my label')
    assert box.locator('[data-cetra-fmt-label-hint="bad"]').inner_text() == EN['dcCetraWizFmtLabelHint'] and go.is_disabled()
    label.fill('lab-2')
    assert box.locator('[data-cetra-fmt-label-hint="bad"]').count() == 0 and not go.is_disabled()
    _shot(app, 'cetrafs_wizard_format', step)
    assert _posts(app, _fmt()) == []
    go.click()
    # done: on to the add with the new volume
    add = _step(form, 'add')
    assert _posts(app, _fmt()) == [{'nodes': PICKED, 'experimental_ack': True, 'confirm': W_E, 'label': 'lab-2'}]
    page.get_by_text(_fill('dcCetraWizFmtDone', node='pve1', uuid=NEW_UUID)).first.wait_for(timeout=5000)
    assert add.locator('[data-cetra-fmt-done]').inner_text() == _fill('dcCetraWizFmtDone', node='pve1', uuid=NEW_UUID)
    assert add.locator('[data-cetra-sum="volume"]').inner_text() == NEW_UUID
    assert add.locator('[data-cetra-fmt-warning]').count() == 0
    assert _stepper(form)['format'] == 'done'
    # back from the add passes the format by: the LUN holds a volume now
    _back(form)
    _step(form, 'check')
    assert _stepper(form)['format'] == 'done'
    _next(form)
    _step(form, 'add')
    assert len(_posts(app, _fmt())) == 1
    _no_raw_keys(form)
    assert not app.errors, app.errors


def _format_answer(app, form, status, body, code):
    app.server.extra[_fmt()] = (status, body)
    box = form.locator('[data-cetra-fmt]')
    box.locator('[data-cetra-fmt-wwid]').fill(W_E)
    box.locator('[data-cetra-fmt-ack]').check()
    box.locator('[data-cetra-fmt-go]').click()
    out = form.locator(f'[data-cetra-fmt-outcome="{code}"]')
    out.wait_for(timeout=8000)
    return out


def test_runtime_a_format_that_did_not_go_says_why_and_changes_nothing_twice(open_app):
    app = open_app()
    page, form, step = _to_format(app)
    # refused before anything was written: said, and the format can go again
    for code, status, key, extra in (('cetrafs_experimental_needs_ack', 409, 'cetraAckFirst', {}),
                                     ('cetrafs_node_offline', 409, 'dcCetraWizFmtOffline', {'nodes': ['pve4']}),
                                     ('cetrafs_datastore_busy', 409, 'cetraChangeBusy', {'nodes': ['pve4']}),
                                     ('cetrafs_rows_unreadable', 503, 'crCetraRsRowsUnread', {}),
                                     ('cetrafs_pve_unreadable', 502, 'cetraPveUnread', {})):
        out = _format_answer(app, form, status, dict({'success': False, 'error': 'x', 'error_code': code}, **extra), code)
        assert out.locator('[data-cetra-fmt-head]').inner_text() == _fill(key, nodes='pve4'), code
        assert out.locator('[data-cetra-fmt-reread]').count() == 0 and step.locator('[data-cetra-fmt-go]').count() == 1, code
    out = _format_answer(app, form, 400, {'success': False, 'error': 'label: not a label mkfs.cetra takes',
                                          'error_code': 'cetrafs_bad_request'}, 'cetrafs_bad_request')
    assert out.locator('[data-cetra-fmt-head]').inner_text() == EN['cetraBadRequest']
    assert out.locator('[data-cetra-fmt-line="reason"]').inner_text() == 'label: not a label mkfs.cetra takes'
    # the check and the dry run wrote nothing: the node's lines come along, the format can go again
    for fstep, key in (('check', 'dcCetraWizFmtFailCheck'), ('dry', 'dcCetraWizFmtFailDry')):
        log = [f'line {i}' for i in range(40)]
        out = _format_answer(app, form, 502, {'success': False, 'error_code': 'cetrafs_format_failed', 'step': fstep,
                                              'error': f'{fstep} said no', 'log': log}, 'cetrafs_format_failed')
        assert out.get_attribute('data-cetra-fmt-step') == fstep
        assert out.locator('[data-cetra-fmt-head]').inner_text() == EN[key]
        assert out.locator('[data-cetra-fmt-line="reason"]').inner_text() == f'{fstep} said no'
        assert out.locator('[data-cetra-fmt-line="written"]').inner_text() == EN['dcCetraWizFmtWroteNo']
        # at most 30 lines of it
        assert out.locator('[data-cetra-fmt-log]').inner_text() == '\n'.join(log[:30])
        assert EN['dcCetraWizFmtLog'] in out.inner_text()
        assert out.locator('[data-cetra-fmt-reread]').count() == 0 and step.locator('[data-cetra-fmt-go]').count() == 1
    # mkfs.cetra that refused before it wrote (formatted false): nothing to read again either
    out = _format_answer(app, form, 502, {'success': False, 'error_code': 'cetrafs_format_failed', 'step': 'mkfs', 'formatted': False,
                                          'error': 'pve1: mkfs.cetra: the device is in use (exit 3)', 'log': []}, 'cetrafs_format_failed')
    assert out.locator('[data-cetra-fmt-head]').inner_text() == EN['dcCetraWizFmtFailMkfs']
    assert out.locator('[data-cetra-fmt-line="written"]').inner_text() == EN['dcCetraWizFmtWroteNo']
    assert out.locator('[data-cetra-fmt-reread]').count() == 0 and step.locator('[data-cetra-fmt-go]').count() == 1
    assert len(_posts(app, _fmt())) == 9
    _no_raw_keys(form)
    assert not app.errors, app.errors


def test_runtime_a_format_after_which_the_lun_may_have_changed_reads_the_luns_again_first(open_app):
    app = open_app()
    page, form, step = _to_format(app)
    reasons = [{'code': 'signature', 'node': 'pve2', 'text': 'Holds an ext4 signature now'}]
    # what the answer says of the LUN: mkfs.cetra may have written, or it did
    wrote = {'mkfs': 'dcCetraWizFmtWroteMaybe', 'read': 'dcCetraWizFmtWroteYes', 'check': 'dcCetraWizFmtWroteMaybe'}
    cases = (('cetrafs_lun_not_empty', 409, 'dcCetraWizFmtNotEmpty', {'reasons': reasons}),
             ('cetrafs_lun_in_use', 409, 'dcCetraWizFmtInUse', {'reasons': [{'code': 'mounted', 'node': 'pve1', 'text': 'Mounted at /x'}]}),
             ('cetrafs_lun_unseen', 409, 'dcCetraWizFmtUnseen', {'reasons': []}),
             ('cetrafs_lun_changed', 409, 'dcCetraWizFmtChanged', {}),
             ('cetrafs_lun_unread', 409, 'dcCetraWizFmtUnread', {'reasons': [{'code': 'pvs_unread', 'node': 'pve2', 'text': 'pvs did not answer'}]}),
             ('cetrafs_lun_unfit', 409, 'dcCetraWizFmtUnfit', {'reasons': [{'code': 'too_small', 'node': 'pve1', 'text': 'Too small'}]}),
             ('cetrafs_format_failed', 502, 'dcCetraWizFmtFailMkfs', {'step': 'mkfs', 'log': ['mkfs.cetra: write error']}),
             ('cetrafs_format_failed', 502, 'dcCetraWizFmtFailRead', {'step': 'read', 'formatted': True, 'log': []}),
             # a check that broke off where mkfs.cetra may have run after all (formatted null)
             ('cetrafs_format_failed', 500, 'dcCetraWizFmtFailCheck', {'step': 'check', 'formatted': None, 'log': []}),
             ('none', 504, 'dcCetraWizFmtNoAnswer', None),
             ('none', 502, None, {'error': 'Proxmox VE did not list the nodes of this cluster'}))
    reads = len(_calls(app, LUNS))
    for code, status, key, extra in cases:
        body = {} if extra is None else extra if key is None else dict({'success': False, 'error': 'x', 'error_code': code}, **extra)
        out = _format_answer(app, form, status, body, code)
        # an answer without the route's code: its words, or none came at all
        assert out.locator('[data-cetra-fmt-head]').inner_text() == (EN[key] if key else body['error']), code
        if code == 'cetrafs_format_failed':
            assert out.locator('[data-cetra-fmt-line="written"]').inner_text() == EN[wrote[extra['step']]], extra
        if extra and extra.get('reasons'):
            line = out.locator(f'[data-cetra-fmt-line="{extra["reasons"][0]["code"]}"]')
            assert extra['reasons'][0]['node'] in line.inner_text() and extra['reasons'][0]['text'] in line.inner_text()
        # no second try before the list was read again
        assert step.locator('[data-cetra-fmt-go]').count() == 0, code
        assert out.locator('[data-cetra-fmt-reread]').inner_text() == EN['dcCetraWizReread']
        out.locator('[data-cetra-fmt-reread]').click()
        _step(form, 'lun')
        form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
        reads += 1
        assert len(_calls(app, LUNS)) == reads, code
        # the LUN is still picked; the check stays as it was for it
        assert form.locator(f'[data-cetra-lun-pick="{W_E}"]').is_checked()
        _next(form)
        form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
        _next(form)
        step = _step(form, 'format')
        assert step.locator('[data-cetra-fmt-wwid]').input_value() == ''
    assert len(_posts(app, _fmt())) == len(cases) and len(_posts(app, CAW)) == 1
    _no_raw_keys(form)
    assert not app.errors, app.errors


def test_runtime_what_the_format_saw_that_the_add_refuses_is_said(open_app):
    warn = f'udev on pve2 names the volume {NEW_UUID} on another device than {_mp(W_E)} (a second path without multipath): the add refuses such a node'
    app = open_app(extra={_fmt(): (200, dict(FORMATTED, warnings=[warn]))})
    page, form, step = _to_format(app)
    step.locator('[data-cetra-fmt-wwid]').fill(W_E)
    step.locator('[data-cetra-fmt-ack]').check()
    step.locator('[data-cetra-fmt-go]').click()
    add = _step(form, 'add')
    assert [w.inner_text() for w in add.locator('[data-cetra-fmt-warning]').all()] == [warn]
    assert not app.errors, app.errors


def test_runtime_a_format_answer_after_the_dialog_closed_is_said_once(open_app):
    key = _fmt()
    app = open_app(hold=[key], extra={key: (502, {'success': False, 'error_code': 'cetrafs_format_failed', 'step': 'dry',
                                                  'error': 'x', 'log': []})})
    page, form, step = _to_format(app)
    step.locator('[data-cetra-fmt-wwid]').fill(W_E)
    step.locator('[data-cetra-fmt-ack]').check()
    step.locator('[data-cetra-fmt-go]').click()
    step.locator('[data-cetra-fmt-busy]').wait_for(timeout=5000)
    assert EN['dcCetraWizFmtRunning'] in step.inner_text()
    # a format that runs keeps every way out of the step closed
    assert form.locator('[data-cetra-wiz-back]').is_disabled() and form.locator('[data-cetra-ack]').is_disabled()
    _wait(page, lambda: app.server.held)
    page.locator('button', has_text=re.compile(r'^\s*Cancel\s*$')).last.click()
    form.wait_for(state='detached', timeout=5000)
    app.server.release()
    page.get_by_text(EN['dcCetraWizFmtFailDry']).first.wait_for(timeout=5000)
    assert not app.errors, app.errors


def test_runtime_the_add_takes_the_defaults_the_picked_nodes_and_the_stable_path(open_app):
    app = open_app()
    page, form, step = _to_add(app, W_C)
    assert EN['dcCetraWizAddText'] in step.inner_text()
    assert _stepper(form) == {'nodes': 'done', 'lun': 'done', 'check': 'done', 'format': 'skip', 'add': 'now'}
    add = form.locator('[data-cetra-wiz-add]')
    name = step.locator('[data-cetra-id]')
    assert name.input_value() == '' and add.is_disabled()
    assert step.locator('[data-cetra-id-hint]').inner_text() == _fill('cetraMountAt', id='<id>')
    # the options are folded away, with the defaults of the server
    assert step.locator('[data-cetra-snapshot]').count() == 0
    summary = {d.get_attribute('data-cetra-sum'): d.inner_text() for d in step.locator('[data-cetra-sum]').all()}
    assert summary == {'nodes': 'pve1, pve2, pve4', 'lun': f'LIO-ORG cetra-lab, 100.0 GB, {W_C}', 'path': _mp(W_C), 'volume': UUID,
                       'caw': _fill('dcCetraWizSumCawYes', node='pve1'), 'snapshot': EN['cetraSnapQcow2'],
                       'prealloc': EN['cetraPreMetadata']}
    for sid, hint in (('bundle', 'bad'), ('x', 'bad'), ('local', 'taken'), (PLUGIN, 'taken')):
        name.fill(sid)
        assert step.locator(f'[data-cetra-id-hint="{hint}"]').count() == 1 and add.is_disabled(), sid
    name.fill(NEW)
    assert step.locator('[data-cetra-id-hint]').inner_text() == _fill('cetraMountAt', id=NEW) and not add.is_disabled()
    step.locator('[data-cetra-more]').click()
    assert step.locator('[data-cetra-snapshot]').input_value() == 'qcow2'
    assert step.locator('[data-cetra-prealloc]').input_value() == 'metadata'
    assert EN['cetraSnapQcow2Hint'] in step.inner_text() and EN['cetraPreMetadataHint'] in step.inner_text()
    _shot(app, 'cetrafs_wizard_add', step)
    _no_raw_keys(form)
    add.click()
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    # the volume the list showed goes along: the server refuses another one at that path
    assert _posts(app, DS) == [{'experimental_ack': True, 'storage': NEW, 'device': _mp(W_C), 'snapshot_mode': 'qcow2',
                                'preallocation': 'metadata', 'nodes': PICKED, 'uuid': UUID}]
    assert _posts(app, ('POST', f'{C1}/datacenter/storage')) == [] and _posts(app, _fmt(W_C)) == []
    form.wait_for(state='detached', timeout=5000)
    assert not app.errors, app.errors


def test_runtime_a_path_typed_by_hand_is_checked_and_passes_the_format_by(open_app):
    app = open_app(extra={CAW: (200, _caw('yes', device='/dev/mapper/san9'))})
    page, form = _to_lun(app)
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    typed = form.locator('[data-cetra-typed]')
    # folded away in the normal way
    assert typed.locator('[data-cetra-device]').count() == 0
    assert typed.locator('[data-cetra-typed-open]').inner_text().strip() == EN['dcCetraWizTypedOpen']
    form.locator(f'[data-cetra-lun-pick="{W_E}"]').check()
    typed.locator('[data-cetra-typed-open]').click()
    assert EN['dcCetraWizTypedText'] in typed.locator('[data-cetra-format]').inner_text()
    dev = typed.locator('[data-cetra-device]')
    nxt = form.locator('[data-cetra-wiz-next]')
    dev.fill('/dev/sdb')
    # typing leaves the list: a path that is no stable one goes nowhere
    assert not form.locator(f'[data-cetra-lun-pick="{W_E}"]').is_checked()
    assert typed.locator('[data-cetra-device-hint="bad"]').count() == 1 and 'Never /dev/sdX' in typed.inner_text()
    assert nxt.is_disabled()
    dev.fill('/dev/mapper/san9')
    assert typed.locator('[data-cetra-device-hint="bad"]').count() == 0 and not nxt.is_disabled()
    _next(form)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    assert _posts(app, CAW) == [{'node': 'pve1', 'device': '/dev/mapper/san9', 'experimental_ack': True}]
    _next(form)
    step = _step(form, 'add')
    assert _stepper(form)['format'] == 'skip'
    assert step.locator('[data-cetra-sum="lun"]').inner_text() == EN['dcCetraWizSumTyped']
    assert step.locator('[data-cetra-sum="path"]').inner_text() == '/dev/mapper/san9'
    step.locator('[data-cetra-id]').fill(NEW)
    form.locator('[data-cetra-wiz-add]').click()
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    # a path typed by hand names no volume the wizard knows
    assert _posts(app, DS)[0]['device'] == '/dev/mapper/san9' and 'uuid' not in _posts(app, DS)[0]
    assert not app.errors, app.errors


def test_runtime_a_pick_from_the_list_again_takes_its_path_not_the_typed_one(open_app):
    app = open_app()
    page, form = _to_lun(app)
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    form.locator('[data-cetra-typed-open]').click()
    form.locator('[data-cetra-device]').fill('/dev/mapper/san9')
    form.locator(f'[data-cetra-lun-pick="{W_C}"]').check()
    _next(form)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    assert _posts(app, CAW) == [{'node': 'pve1', 'device': _mp(W_C), 'experimental_ack': True}]
    assert not app.errors, app.errors


def test_runtime_each_step_says_which_permission_it_misses(open_app):
    # admin.settings: no install, no check, so no format and no add
    app = open_app(admin=False, permissions=['storage.view', 'cluster.admin', 'storage.create', 'cluster.view', 'node.view', 'vm.view'])
    page, form = _wiz(app)
    assert form.locator('[data-cetra-needs-add]').inner_text() == EN['cetraNeedsAdd']
    assert form.locator('[data-cetra-needs-settings]').inner_text() == EN['cetraNeedsSettings']
    assert form.locator('[data-cetra-install-open]').count() == 0
    form.locator('[data-cetra-ack]').check()
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    _next(form)
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    form.locator(f'[data-cetra-lun-pick="{W_C}"]').check()
    _next(form)
    step = _step(form, 'check')
    assert step.locator('[data-cetra-wiz-needs="settings"]').inner_text() == EN['cetraNeedsSettings']
    page.wait_for_timeout(300)
    assert _posts(app, CAW) == [] and form.locator('[data-cetra-wiz-next]').is_disabled()
    assert not app.errors, app.errors
    # storage.create: everything up to the add, which stays off
    app = open_app(admin=False, permissions=['storage.view', 'cluster.admin', 'admin.settings', 'cluster.view', 'node.view', 'vm.view'])
    page, form, step = _to_add(app, W_C)
    assert form.locator('[data-cetra-needs-add]').inner_text() == EN['cetraNeedsAdd']
    step.locator('[data-cetra-id]').fill(NEW)
    assert form.locator('[data-cetra-wiz-add]').is_disabled()
    assert not app.errors, app.errors


def test_runtime_back_and_next_keep_what_was_picked(open_app):
    app = open_app()
    page, form = _wiz(app)
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    nxt = form.locator('[data-cetra-wiz-next]')
    # the acknowledgement first
    assert nxt.is_disabled()
    form.locator('[data-cetra-ack]').check()
    form.locator('[data-cetra-node-pick="pve4"]').uncheck()
    _next(form)
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    form.locator(f'[data-cetra-lun-pick="{W_E}"]').check()
    _next(form)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    _next(form)
    _step(form, 'format')
    assert _stepper(form) == {'nodes': 'done', 'lun': 'done', 'check': 'done', 'format': 'now', 'add': 'todo'}
    for name in ('check', 'lun', 'nodes'):
        _back(form)
        _step(form, name)
    assert form.locator('[data-cetra-wiz-back]').is_disabled()
    # every step opened again reads what it shows: the status here, the same LUNs once for the same nodes
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    assert not form.locator('[data-cetra-node-pick="pve4"]').is_checked()
    _next(form)
    assert form.locator(f'[data-cetra-lun-pick="{W_E}"]').is_checked()
    _next(form)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    _next(form)
    _step(form, 'format')
    assert len(_calls(app, STATUS)) == 2 and len(_calls(app, LUNS)) == 1 and len(_posts(app, CAW)) == 1
    # CetraFS picked again starts over
    page.locator('button', has_text='CetraFS').first.click()
    _step(form, 'nodes')
    assert not form.locator('[data-cetra-ack]').is_checked() and form.locator('[data-cetra-node-pick="pve4"]').is_checked()
    assert not app.errors, app.errors


def test_runtime_modern_has_the_same_wizard(open_app):
    app = open_app(layout='modern')
    page, form, step = _to_format(app)
    assert EN['cetraBannerTitle'] in form.locator('[data-cetra-banner]').inner_text()
    step.locator('[data-cetra-fmt-wwid]').fill(W_E)
    step.locator('[data-cetra-fmt-ack]').check()
    step.locator('[data-cetra-fmt-go]').click()
    add = _step(form, 'add')
    _shot(app, 'cetrafs_wizard_add_modern', add)
    add.locator('[data-cetra-id]').fill(NEW)
    form.locator('[data-cetra-wiz-add]').click()
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    assert _posts(app, DS)[0]['device'] == _mp(W_E) and _posts(app, DS)[0]['nodes'] == PICKED
    # the volume the format made, not whatever is at the path by the time of the add
    assert _posts(app, DS)[0]['uuid'] == NEW_UUID
    assert _posts(app, _fmt())[0]['confirm'] == W_E
    assert not app.errors, app.errors


def test_runtime_a_lun_without_caw_takes_a_datastore_of_one_node_only(open_app):
    # docs/cetrafs.md (CAW check): no is one node only, and the add takes such a LUN for one node.
    # The check says so instead of the stop and the summary names it; a second node needs yes again
    probe = ['caw-probe.cetra: ' + _mp(W_C), 'COMPARE AND WRITE: not supported (ILLEGAL REQUEST)']
    app = open_app(extra={CAW: (200, _caw('no', device=_mp(W_C), lines=probe))})
    page, form = _wiz(app)
    form.locator('[data-cetra-ack]').check()
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)

    def nodes(*keep):
        for n in PICKED:
            box = form.locator(f'[data-cetra-node-pick="{n}"]')
            box.check() if n in keep else box.uncheck()
        _next(form)
        _step(form, 'lun')
        form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
        form.locator(f'[data-cetra-lun-pick="{W_C}"]').check()
        _next(form)
        step = _step(form, 'check')
        step.locator('[data-cetra-caw-result="no"]').wait_for(timeout=8000)
        return step

    step = nodes('pve1')
    assert step.locator('[data-cetra-caw-one]').inner_text() == _fill('dcCetraWizCawOne', node='pve1')
    assert step.locator('[data-cetra-caw-stop]').count() == 0 and step.locator('[data-cetra-caw-go]').count() == 0
    assert not form.locator('[data-cetra-wiz-next]').is_disabled()
    _shot(app, 'cetrafs_wizard_caw_one', step)
    _next(form)
    add = _step(form, 'add')
    assert add.locator('[data-cetra-sum="caw"]').inner_text() == _fill('dcCetraWizSumCawOne', node='pve1')
    assert EN['dcCetraWizSumCaw'] in add.locator('[data-cetra-summary] dt').all_inner_texts()
    assert add.locator('[data-cetra-sum="nodes"]').inner_text() == 'pve1'
    # a second node: the same answer for that LUN stops the check again
    for _ in range(3):
        _back(form)
    _step(form, 'nodes').locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    step = nodes('pve1', 'pve2')
    assert step.locator('[data-cetra-caw-stop]').inner_text() == EN['dcCetraWizCawStop']
    assert step.locator('[data-cetra-caw-one]').count() == 0 and step.locator('[data-cetra-caw-go]').count() == 1
    assert form.locator('[data-cetra-wiz-next]').is_disabled()
    # one node again, and the add goes with it
    for _ in range(2):
        _back(form)
    _step(form, 'nodes').locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    nodes('pve1')
    _next(form)
    add = _step(form, 'add')
    add.locator('[data-cetra-id]').fill(NEW)
    _no_raw_keys(form)
    form.locator('[data-cetra-wiz-add]').click()
    form.wait_for(state='detached', timeout=8000)
    assert _posts(app, DS) == [{'experimental_ack': True, 'storage': NEW, 'device': _mp(W_C), 'snapshot_mode': 'qcow2',
                                'preallocation': 'metadata', 'nodes': ['pve1'], 'uuid': UUID}]
    assert len(_posts(app, CAW)) == 1
    assert not app.errors, app.errors


def test_runtime_a_fresh_read_that_names_another_volume_wins_over_what_the_format_made(open_app):
    # formatted, then the LUN was formatted again on the storage system: the list read again names
    # another volume, and that is the one the add asks for (the server refuses any other)
    app = open_app()
    page, form, step = _to_format(app)
    step.locator('[data-cetra-fmt-wwid]').fill(W_E)
    step.locator('[data-cetra-fmt-ack]').check()
    step.locator('[data-cetra-fmt-go]').click()
    _step(form, 'add')
    other = '0a0b0c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d'
    app.server.extra[LUNS] = (200, _luns(rows=[_lun(W_E, 'cetrafs', size=200 * GIB, writers=200, uuid=other)]))
    for _ in range(4):
        if form.locator('[data-cetra-luns-read]').is_visible():
            break
        _back(form)
    form.locator('[data-cetra-luns-read]').wait_for(timeout=5000)
    form.locator('[data-cetra-luns-read]').click()
    form.locator(f'[data-cetra-lun="{W_E}"][data-cetra-lun-state="cetrafs"]').wait_for(timeout=8000)
    form.locator(f'[data-cetra-lun-pick="{W_E}"]').check()
    for _ in range(4):
        if form.locator('[data-cetra-id]').is_visible():
            break
        _next(form)
        page.wait_for_timeout(300)
    form.locator('[data-cetra-id]').wait_for(timeout=5000)
    form.locator('[data-cetra-id]').fill(NEW)
    form.locator('[data-cetra-wiz-add]').click()
    page.get_by_text(_fill('cetraAdded', id=NEW, nodes='pve1, pve2, pve4')).first.wait_for(timeout=5000)
    assert _posts(app, DS)[-1]['uuid'] == other
    assert not app.errors, app.errors


def test_runtime_a_200_that_is_no_success_may_have_formatted_and_reads_the_luns_again_first(open_app):
    # a 200 whose body could not be read, or that is no success:true, does not say what happened:
    # the format may have run, so the old empty row of the list never gets a second Format
    app = open_app()
    page, form, step = _to_format(app)
    for body in (None, {}, {'success': False}, {'success': False, 'error': 'said by the server'}):
        out = _format_answer(app, form, 200, body, 'none')
        said = (body or {}).get('error') or EN['dcCetraWizFmtUnclear']
        assert out.locator('[data-cetra-fmt-head]').inner_text() == said, body
        assert 'border-red-500/50' in out.get_attribute('class'), body
        assert step.locator('[data-cetra-fmt-go]').count() == 0, body
        assert out.locator('[data-cetra-fmt-reread]').inner_text() == EN['dcCetraWizReread']
        out.locator('[data-cetra-fmt-reread]').click()
        _step(form, 'lun')
        form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
        _next(form)
        form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
        _next(form)
        step = _step(form, 'format')
    assert len(_posts(app, _fmt())) == 4 and len(_calls(app, LUNS)) == 5
    # no answer at all keeps its own words
    out = _format_answer(app, form, 504, {}, 'none')
    assert out.locator('[data-cetra-fmt-head]').inner_text() == EN['dcCetraWizFmtNoAnswer']
    _no_raw_keys(form)
    assert not app.errors, app.errors


@pytest.mark.parametrize('layout', [LAYOUT, 'modern'])
def test_runtime_an_install_that_answers_once_another_cluster_is_picked_reads_no_status_of_the_old_one(open_app, layout):
    # its answer reads the status again: that read is Testi's, and it neither goes out nor lands
    # once Prod is shown (the dashboard mounts the Datacenter tab anew for each cluster)
    app = open_app(layout=layout, hold=[INSTALL], extra={STATUS: (200, _wiz_status(pve2=MISSING))})
    page, form = _wiz(app)
    form.locator('[data-cetra-ack]').check()
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    box = form.locator('[data-cetra-install]')
    box.locator('[data-cetra-install-open]').click()
    confirm = box.locator('[data-cetra-install-confirm]')
    confirm.locator('[data-cetra-install-ack]').check()
    confirm.locator('[data-cetra-install-go]').click()
    _wait(page, lambda: app.server.held)
    form.locator('[data-cetra-wiz-cancel]').click()
    form.wait_for(state='detached', timeout=5000)
    if layout == 'modern':
        page.get_by_text('Prod', exact=True).first.click()
    else:
        page.locator('.corp-tree-item', has_text='Prod').first.click()
    _wait(page, lambda: _calls(app, ('GET', '/api/clusters/c2/storage/cetrafs/datastores')))
    page.wait_for_timeout(600)
    reads = len(_calls(app, STATUS))
    app.server.release()
    page.get_by_text(_fill('cetraInstallDone', done=1, total=1)).first.wait_for(timeout=8000)
    page.wait_for_timeout(800)
    assert len(_calls(app, STATUS)) == reads
    # nothing of Testi's status stands on the page of Prod
    assert page.locator('[data-cr-cetra-read], [data-cetra-status]').count() == 0
    assert not app.errors, app.errors


def _look(loc):
    return loc.evaluate('e => { const s = getComputedStyle(e); return [s.color, s.backgroundColor]; }')


def test_runtime_the_tinted_boxes_read_on_the_light_theme_of_corporate(open_app):
    # the warning, the format, its outcomes and the lines of a node are made for the dark palette:
    # on the light theme they take a faint tint and the darker text shades (index.html.original)
    app = open_app()
    page, form, step = _to_format(app)
    assert _look(form.locator('[data-cetra-banner]')) == ['rgb(254, 202, 202)', 'rgba(127, 29, 29, 0.3)']
    app = open_app(theme='light')
    page, form, step = _to_format(app)
    assert page.evaluate('document.body.dataset.corpTheme') == 'light'
    red, yellow, faint = ['rgb(220, 38, 38)', 'rgba(239, 68, 68, 0.06)'], ['rgb(180, 83, 9)', 'rgba(234, 179, 8, 0.08)'], 'rgba(0, 0, 0, 0.05)'
    assert _look(form.locator('[data-cetra-banner]')) == red
    assert _look(step.locator('[data-cetra-fmt]'))[1] == red[1]
    # only there: other boxes pair these classes with backgrounds of their own (an alert banner on red-600)
    outside = page.evaluate('''() => { const d = document.createElement('div'); d.className = 'text-red-200 bg-red-900/30';
        document.body.appendChild(d); const s = getComputedStyle(d); const r = [s.color, s.backgroundColor]; d.remove(); return r; }''')
    assert outside == ['rgb(254, 202, 202)', 'rgba(127, 29, 29, 0.3)']
    _shot(app, 'cetrafs_wizard_format_light', step)
    out = _format_answer(app, form, 409, {'success': False, 'error': 'x', 'error_code': 'cetrafs_node_offline', 'nodes': ['pve4']},
                         'cetrafs_node_offline')
    assert _look(out) == yellow
    out = _format_answer(app, form, 502, {'success': False, 'error_code': 'cetrafs_format_failed', 'step': 'dry', 'error': 'x',
                                          'log': ['mkfs.cetra: dry run']}, 'cetrafs_format_failed')
    assert _look(out) == red
    assert _look(out.locator('[data-cetra-fmt-log]')) == ['rgb(58, 71, 84)', faint]
    _shot(app, 'cetrafs_wizard_format_failed_light', step)
    _back(form)
    assert _look(_step(form, 'check').locator('[data-cetra-caw-lines]')) == ['rgb(58, 71, 84)', faint]
    # the note on a storage of the plugin type
    form.locator('[data-cetra-wiz-cancel]').click()
    form.wait_for(state='detached', timeout=5000)
    page.locator(f'[data-cr-dc-stor-edit="{PLUGIN}"]').click()
    note = page.locator('[data-cetra-plugin-edit]')
    note.wait_for(timeout=5000)
    assert _look(note) == ['rgb(37, 99, 235)', 'rgba(59, 130, 246, 0.06)']
    assert not app.errors, app.errors


def test_runtime_the_wizard_speaks_german(open_app):
    app = open_app(language='de')
    page, form = _wiz(app)
    step = _step(form, 'nodes')
    form.locator('[data-cetra-wiz-status="ok"]').wait_for(timeout=8000)
    assert DE['dcCetraWizNodesText'] in step.inner_text() and DE['cetraBannerTitle'] in form.inner_text()
    assert form.locator('[data-cetra-wiz-next]').inner_text().strip() == DE['dcCetraWizNext']
    assert DE['dcCetraWizNodeReady'] in form.locator('[data-cetra-wiz-node="pve1"]').inner_text()
    assert DE['dcCetraWizStepCheck'] in form.locator('[data-cetra-wiz-stepper="check"]').inner_text()
    form.locator('[data-cetra-ack]').check()
    _next(form)
    form.locator('[data-cetra-luns="ok"]').wait_for(timeout=8000)
    assert DE['dcCetraWizLunEmpty'] in form.locator(f'[data-cetra-lun="{W_E}"]').inner_text()
    assert '200,0 GB' in form.locator(f'[data-cetra-lun="{W_E}"]').inner_text()
    assert _fill('dcCetraWizLunTooFew', DE, n=2, total=3) in form.locator(f'[data-cetra-lun="{W_S}"]').inner_text()
    form.locator(f'[data-cetra-lun-pick="{W_E}"]').check()
    _next(form)
    form.locator('[data-cetra-caw-result="yes"]').wait_for(timeout=8000)
    _next(form)
    step = _step(form, 'format')
    assert DE['dcCetraWizFmtLost'] in step.inner_text() and DE['dcCetraWizFmtGo'] in step.inner_text()
    _shot(app, 'cetrafs_wizard_format_de', step)
    _no_raw_keys(form)
    assert not app.errors, app.errors
