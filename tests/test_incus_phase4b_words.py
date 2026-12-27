"""The words of the Incus phase 4b views (#542): the profiles and projects pages, the rotation of
the client certificate and the Incus branches of the parity views (hardware, hardening, compliance,
drift, CVE scan, network map, topology, the alert strip) ask for keys that are once in English and
German, ahead of the #806 block, with the same placeholders in both. The labels of the hardening
controls and of the drift kinds are asked by id: every control of IncusHardeningMixin._CIS_CHECKS
and every kind of incus_drift.INCUS_KINDS has one.

LW Dec 2026
"""
import os
import re

from pegaprox.core import incus_drift
from pegaprox.core.incus_hardening import IncusHardeningMixin

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARKER = '// LW Dec 2026 (#806) - which copy counts after a failover, the way back, the guest views'
VIEWS = ('incus_admin.js', 'dashboard.js', 'cloud.js', 'cr_alerts.js', 'cr_compliance.js', 'cr_drift.js',
         'cr_harden.js', 'cr_modules.js', 'cr_node.js', 'cr_reports.js', 'cr_topology.js', 'node_modals.js')
# the prefixes of the keys the 4b views ask, as a literal (t(), the helpers of the views, a ternary)
_KEY = re.compile(r"['\"]((?:incusAdm|incusPrf|incusPja|incusLim|incusRot|incusHw|incusDrift|incusHarden|incusCmp"
                  r"|incusAl|incusTopo|incusCve|incusNet|incusWarning|incusCis)[A-Za-z0-9_]*)['\"]")


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = {m.group(1): m.start() for m in re.finditer(r'^            ([a-z]{2}): \{$', src, re.M)}
    order = sorted(starts, key=starts.get)
    return {lang: src[starts[lang]:starts[order[i + 1]] if i + 1 < len(order) else len(src)]
            for i, lang in enumerate(order)}


def _asked():
    """The keys the 4b views name, and those they build from the ids of the server."""
    code = ''.join(_read('web', 'src', name) for name in VIEWS)
    keys = set(_KEY.findall(code))
    keys |= {f'incusCis_{cid}' for cid in IncusHardeningMixin._CIS_CHECKS}
    keys |= {f'incusDriftKind_{kind}' for kind in incus_drift.INCUS_KINDS}
    return keys


def _misplaced(blocks, keys):
    """[(lang, key, why)] of the keys that are not once in en and de ahead of the marker, or whose
    placeholders differ between the two."""
    bad, texts = [], {}
    for lang in ('en', 'de'):
        block = blocks[lang]
        mark = block.index(MARKER)
        for key in sorted(keys):
            found = [m for m in re.finditer(rf'^ {{16}}{key}: (.*),$', block, re.M)]
            if len(found) != 1:
                bad.append((lang, key, f'{len(found)} times'))
            elif found[0].start() > mark:
                bad.append((lang, key, 'behind the marker'))
            elif chr(0x2014) in found[0].group(1) or chr(0x2013) in found[0].group(1):
                bad.append((lang, key, 'a long dash'))
            else:
                texts.setdefault(key, {})[lang] = found[0].group(1)
    for key, both in sorted(texts.items()):
        if len(both) == 2 and sorted(re.findall(r'\{\w+\}', both['en'])) != sorted(re.findall(r'\{\w+\}', both['de'])):
            bad.append(('de', key, 'other placeholders'))
    return bad


def test_the_words_of_the_4b_views_are_in_english_and_german_ahead_of_the_marker():
    keys = _asked()
    # the administration pages and the parity views, and the ids of the server
    assert len(keys) >= 150, len(keys)
    assert {'incusAdmTab', 'incusRotOpen', 'incusPrfSaved', 'incusLimSaved', 'incusHwOffline', 'incusDriftNoPolicy',
            'incusCis_ssh_root_login', 'incusDriftKind_incus_storage_pool'} <= keys, sorted(keys)
    blocks = _blocks()
    assert _misplaced(blocks, keys) == []
    # the tab says what it holds, in both
    tab = {lang: re.search(r"^ {16}incusAdmTab: '(.*)',$", blocks[lang], re.M).group(1) for lang in ('en', 'de')}
    assert tab == {'en': 'Profiles & projects', 'de': 'Profile & Projekte'}, tab


def test_a_key_left_out_put_behind_the_marker_or_with_other_placeholders_is_found(monkeypatch):
    """Counterproof of the check above, on a copy of the blocks: a key gone, one behind the marker,
    one whose German text lost its placeholder, and a control the server adds without its label."""
    blocks = _blocks()
    keys = {'incusRotOpen'}
    line = re.search(r'^ {16}incusRotOpen: .*\n', blocks['de'], re.M).group(0)
    gone = dict(blocks, de=blocks['de'].replace(line, ''))
    assert _misplaced(gone, keys) == [('de', 'incusRotOpen', '0 times')]
    behind = dict(blocks, de=blocks['de'].replace(line, '').replace(MARKER + '\n', MARKER + '\n' + line))
    assert _misplaced(behind, keys) == [('de', 'incusRotOpen', 'behind the marker')]
    de_line = re.search(r'^ {16}incusAdmTypeName: .*$', blocks['de'], re.M).group(0)
    assert '{name}' in de_line, de_line
    lost = dict(blocks, de=blocks['de'].replace(de_line, de_line.replace('{name}', 'name')))
    assert _misplaced(lost, {'incusAdmTypeName'}) == [('de', 'incusAdmTypeName', 'other placeholders')]
    monkeypatch.setitem(IncusHardeningMixin._CIS_CHECKS, 'planted_control', {'title': 'x', 'check': '', 'evidence': ''})
    assert ('en', 'incusCis_planted_control', '0 times') in _misplaced(blocks, _asked())
