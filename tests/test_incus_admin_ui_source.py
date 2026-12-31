"""The administration views of an Incus cluster, from the source (#542, phase 4b): the helpers of
web/src/incus_admin.js run under node, and the house rules of the files.

- incusPrfDiff: the change of a profile is the difference to the read on screen; a masked value is kept unless a
  new one is typed and never goes back, an emptied key is taken away, a device shown masked is not sent;
- incusLimDiff: only the limits typed that differ, null to take one away;
- incusAdmOutcome: no answer and a 504 are unknown, a 409 INCUS_CHANGED is stale, anything else said is a refusal;
- incusAdminPages and incusViewShown: nothing new for any kind but Incus, and on Incus only what its flags name
  (and of the views only those INCUS_VIEWS lists, tests/test_incus_views_fail_closed.py).
The runtime of the pages is in tests/test_incus_profiles_ui.py, test_incus_project_admin_ui.py,
test_incus_rotate_identity_ui.py and test_incus_admin_views_ui.py. LW Dec 2026
"""
import json
import re
import subprocess

import pytest

from test_ha_ui import _classes, _read
from test_incus_ui_flags_match_the_gate import DASHES, _node

ADMIN = 'incus_admin.js'


def _src(name):
    return _read('web', 'src', name)


def _helpers():
    """clusterKind and incusCan of constants.js, an INCUS_FEATURES of the 4b flags (or none), and the plain helpers of
    incus_admin.js"""
    const = _src('constants.js')
    kinds = const[const.index('const clusterKind = '):const.index('const CLUSTER_KIND_LABELS')]
    can = const[const.index('const incusCan = '):const.index('const clusterCreatesGuests')]
    admin = _src(ADMIN)
    plain = admin[admin.index('const INCUS_ADM_MASK'):admin.index('// the outcome of a write in words')]
    return kinds, can, plain


def _run(flags, body):
    kinds, can, plain = _helpers()
    feats = 'const INCUS_FEATURES = ' + json.dumps({f: ['x.y'] for f in flags}) + ';\n'
    stub = 'const PegaProxApiErrors = { coded: (b, t, f) => (b && b.error) || f };\n'
    return _node(kinds + feats + can + stub + plain + '\nprocess.stdout.write(JSON.stringify((() => {' + body + '})()));')


def _draft(config=(), devices=(), description=''):
    return {'description': description, 'config': list(config), 'devices': list(devices)}


ORIG = {'description': 'web tier', 'config': {'limits.cpu': '2', 'user.secret': '***', 'boot.autostart': 'true'},
        'devices': {'eth0': {'type': 'nic', 'network': 'incusbr0'}, 'data': {'type': 'disk', 'source': '***', 'path': '/srv'}}}


def _diff(draft):
    return _run((), f'return incusPrfDiff({json.dumps(ORIG)}, {json.dumps(draft)});')


def _row(key, value, was=None, masked=False, gone=False):
    r = {'key': key, 'value': value, 'masked': masked, 'gone': gone}
    if was is not None:
        r['was'] = was
    return r


def _dev(name, lines, was=None, masked=False, gone=False):
    d = {'name': name, 'lines': lines, 'masked': masked, 'gone': gone}
    if was is not None:
        d['was'] = was
    return d


KEPT = [_row('limits.cpu', '2', '2'), _row('user.secret', '', '***', masked=True), _row('boot.autostart', 'true', 'true')]
DEVS = [_dev('eth0', 'type=nic\nnetwork=incusbr0', ORIG['devices']['eth0']),
        _dev('data', 'type=disk\npath=/srv\nsource=***', ORIG['devices']['data'], masked=True)]


def test_a_profile_left_as_it_was_is_no_change():
    out = _diff(_draft(KEPT, DEVS, 'web tier'))
    assert out['empty'] is True and out['errors'] == []
    assert out['body'] == {'config': {}, 'delete': [], 'devices': {}, 'delete_devices': []}


def test_only_what_differs_goes_and_a_masked_value_stays_unless_a_new_one_is_typed():
    cfg = [_row('limits.cpu', '4', '2'), _row('user.secret', '', '***', masked=True), _row('boot.autostart', '', 'true'),
           _row('limits.processes', '500')]
    devs = [_dev('eth0', 'type=nic\nnetwork=incusbr1', ORIG['devices']['eth0']),
            # a masked device whose lines changed anyway is not sent: it may only go
            _dev('data', 'type=disk\npath=/elsewhere', ORIG['devices']['data'], masked=True),
            _dev('eth1', 'type=nic\nnetwork=incusbr0')]
    out = _diff(_draft(cfg, devs, 'web tier'))
    assert out['errors'] == [], out
    assert out['body'] == {'config': {'limits.cpu': '4', 'limits.processes': '500'}, 'delete': ['boot.autostart'],
                           'devices': {'eth0': {'type': 'nic', 'network': 'incusbr1'},
                                       'eth1': {'type': 'nic', 'network': 'incusbr0'}}, 'delete_devices': []}
    # a new value for the masked key goes, and a removed device and key go away
    cfg = [_row('limits.cpu', '2', '2'), _row('user.secret', 'hunter2', '***', masked=True),
           _row('boot.autostart', 'true', 'true', gone=True)]
    devs = [DEVS[0], _dev('data', '', ORIG['devices']['data'], masked=True, gone=True)]
    out = _diff(_draft(cfg, devs, 'another'))
    assert out['body'] == {'description': 'another', 'config': {'user.secret': 'hunter2'}, 'delete': ['boot.autostart'],
                           'devices': {}, 'delete_devices': ['data']}


def test_the_mask_never_goes_back_and_bad_rows_are_said():
    out = _diff(_draft(KEPT + [_row('user.token', '***')], DEVS))
    assert [e[0] for e in out['errors']] == ['incusPrfMaskBack']
    out = _diff(_draft(KEPT + [_row('limits.cpu', '3'), _row('bad key', '1')], DEVS + [_dev('eth0', 'type=nic'),
                                                                                      _dev('x', 'no line here'),
                                                                                      _dev('y', 'path=/a')]))
    assert [e[0] for e in out['errors']] == ['incusPrfDupKey', 'incusPrfBadKey', 'incusPrfDupDev', 'incusPrfDevLine',
                                             'incusPrfDevType'], out['errors']


def test_the_limits_are_what_was_typed_and_differs():
    shown = {'limits.instances': '2', 'limits.memory': '4GiB', 'restricted': 'false'}
    draft = {'limits.instances': '2', 'limits.memory': '', 'limits.cpu': ' 4 ', 'restricted': 'true', 'limits.disk': ''}
    out = _run((), f'return incusLimDiff({json.dumps(shown)}, {json.dumps(draft)});')
    assert out == {'limits.memory': None, 'limits.cpu': '4', 'restricted': 'true'}


def test_an_answer_that_did_not_come_is_unknown_and_a_stale_etag_is_no_refusal():
    cases = [{'ok': False, 'status': 0, 'data': None, 'code': '', 'error': ''},
             {'ok': False, 'status': 504, 'data': {'error': 'lost', 'code': 'INCUS_PROFILE_UNKNOWN'}, 'code': 'INCUS_PROFILE_UNKNOWN', 'error': 'lost'},
             {'ok': False, 'status': 502, 'data': {'error': 'x', 'code': 'INCUS_PROFILE_UNKNOWN'}, 'code': 'INCUS_PROFILE_UNKNOWN', 'error': 'x'},
             {'ok': False, 'status': 409, 'data': {'error': 'changed', 'code': 'INCUS_CHANGED'}, 'code': 'INCUS_CHANGED', 'error': 'changed'},
             {'ok': False, 'status': 409, 'data': {'error': 'in use', 'code': 'INCUS_PROFILE_IN_USE'}, 'code': 'INCUS_PROFILE_IN_USE', 'error': 'in use'},
             {'ok': True, 'status': 200, 'data': {'success': True}, 'code': '', 'error': ''},
             # read back as before: nothing happened, it may go once more
             {'ok': False, 'status': 504, 'data': {'error': 'did not happen', 'code': 'INCUS_PROFILE_LOST'}, 'code': 'INCUS_PROFILE_LOST', 'error': 'did not happen'}]
    out = _run((), f'const t = (k) => k; return {json.dumps(cases)}.map(r => incusAdmOutcome(r, t, "INCUS_PROFILE_UNKNOWN").kind);')
    assert out == ['unknown', 'unknown', 'unknown', 'stale', 'refused', 'done', 'refused']


FLAGS_4B = ['profiles', 'projectAdmin', 'identity', 'repin', 'costs', 'topology', 'reportSummary', 'cveScan', 'drift',
            'compliance']
KINDS = '[{cluster_type: "proxmox"}, {}, {cluster_type: "xcpng"}, {cluster_type: "esxi"}, {cluster_type: "incus"}, null]'
VIEWS = ['summary', 'cve', 'costs', 'topology', 'compliance', 'drift', 'insights', 'power']


@pytest.mark.parametrize('flags', [FLAGS_4B, []])
def test_only_an_incus_cluster_gets_the_pages_and_only_what_its_flags_name(flags):
    out = _run(flags, f'return {KINDS}.map(c => [incusAdminPages(c, true), incusAdminPages(c, false), '
                      f'{json.dumps(VIEWS)}.filter(v => !incusViewShown(c, v))]);')
    pve_like = [[], [], []]
    assert out[:4] == [pve_like] * 4
    # LW Dec 2026 - a view incus_admin.js does not list (Insights, Power & Carbon) is never on Incus, flags or not
    if flags:
        assert out[4] == [['profiles', 'projects'], ['profiles'], ['insights', 'power']]
    else:
        assert out[4] == [[], [], ['summary', 'cve', 'costs', 'topology', 'compliance', 'drift', 'insights', 'power']]
    # no cluster at all is no Incus cluster
    assert out[5] == pve_like


def test_the_views_ask_their_flags_by_name():
    asked = set()
    for name in (ADMIN, 'dashboard.js', 'cloud.js'):
        asked |= set(re.findall(r"incusCan\([^,()]+(?:\([^()]*\))?,\s*'([A-Za-z]+)'\)", _src(name)))
    # LW Dec 2026 - and those the views name in INCUS_VIEWS, which incusViewShown asks
    admin = _src(ADMIN)
    views = admin[admin.index('        const INCUS_VIEWS = {'):admin.index('        function incusViewShown(')]
    asked |= set(re.findall(r"'([A-Za-z]+)'", views))
    assert set(FLAGS_4B) <= asked, sorted(set(FLAGS_4B) - asked)


def _base():
    """Where the branch left origin/Testing (git merge-base), None where git cannot say: a checkout without that
    ref or without the history down to it (the shallow clone of CI's actions/checkout, fetch-depth 1)."""
    run = subprocess.run(['git', 'merge-base', 'HEAD', 'origin/Testing'], capture_output=True, text=True, cwd=_root())
    base = run.stdout.strip()
    return base if run.returncode == 0 and re.fullmatch(r'[0-9a-f]{40,64}', base) else None


def _added(name, base):
    """The lines of web/src/<name> added since base, committed or not."""
    run = subprocess.run(['git', 'diff', base, '--', f'web/src/{name}'], capture_output=True, text=True, cwd=_root())
    assert run.returncode == 0, run.stderr
    return [line[1:] for line in run.stdout.splitlines() if line.startswith('+') and not line.startswith('+++')]


def _root():
    import os
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _house_rules(lines):
    other = 'V' + 'Mware', 'v' + 'Center'
    for line in lines:
        assert DASHES[0] not in line and DASHES[1] not in line, line
        assert not any(w in line for w in other), line
        # no handle in a comment
        if '//' in line:
            assert not re.search(r'@\w', line.split('//', 1)[1]), line


def test_the_house_rules_of_the_module():
    # the whole module is new, so it needs no history: this runs in every checkout, a shallow one too
    lines = _src(ADMIN).splitlines()
    assert len(lines) > 500
    _house_rules(lines)
    head = _src(ADMIN)[:800]
    assert 'LW Dec 2026' in head and '#542' in head


def test_the_house_rules_of_the_new_lines():
    base = _base()
    if base is None:
        pytest.skip('the merge base with origin/Testing is not in this checkout (a shallow clone): the lines this branch '
                    'added to dashboard.js and cloud.js cannot be told from the rest')
    _house_rules(_added('dashboard.js', base) + _added('cloud.js', base))


def test_every_class_and_icon_of_the_module_exists():
    css = _read('static', 'css', 'tailwind.min.css') + _read('web', 'index.html.original')
    have = {m.group(1).replace('\\', '') for m in re.finditer(r'\.((?:\\.|[A-Za-z0-9_-])+)', css)}
    src = _src(ADMIN)
    names = _classes(src)
    assert len(names) > 40
    assert not sorted(n for n in names if n not in have)
    icons = _src('icons.js')
    for name in set(re.findall(r'Icons\.([A-Za-z]+)', src)):
        assert re.search(r'\b%s: \(' % name, icons), name


def test_the_bundle_was_rebuilt():
    bundle = _read('web', 'index.html')
    for needle in ('function IncusAdminTab(', 'function IncusProfilesPage(', 'function IncusLimitsEditor(',
                   'function IncusRotateIdentity(', 'data-incus-prf-ask', 'data-incus-lim-missing', 'incusViewShown(',
                   "'incus-admin'", 'CLOUD_GLOBAL_PAGES', 'data-incus-cve-unchecked'):
        assert needle in bundle, needle
