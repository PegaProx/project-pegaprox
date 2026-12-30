"""The words of the Incus phase 4c views (#542): the System tab of a member (DNS, the hosts file
and the timezone) in Modern and Cloud (node_modals.js) and in Corporate Redesigned (cr_node.js)
asks for keys that are once in English and German, ahead of the #806 block, without a long
dash. The keys it borrows from the views before it (the stale and unknown words of the profile
editor, the DNS and time labels of the node config of Corporate Redesigned, the tab name) are
there in both as well.

LW Dec 2026
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARKER = '// LW Dec 2026 (#806) - which copy counts after a failover, the way back, the guest views'
VIEWS = ('node_modals.js', 'cr_node.js')
# the keys of the System tab, as a literal (t(), the table of its parts, a ternary). Not the
# journal's incusSyslog* of phase 3a
_KEY = re.compile(r"['\"](incusSys[A-Z][A-Za-z0-9_]*)['\"]")
# what the tab borrows
BORROWED = ('incusAdmStale', 'incusAdmUnknown', 'incusAdmReread', 'crNcDnsSearch', 'crNcDnsServer',
            'crNcTimezone', 'crNcLocalTime', 'crNcUtcTime', 'crNcHostsEditLabel', 'nodeTabSystem', 'hostsFile',
            'timeConfig', 'dns')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = {m.group(1): m.start() for m in re.finditer(r'^            ([a-z]{2}): \{$', src, re.M)}
    order = sorted(starts, key=starts.get)
    return {lang: src[starts[lang]:starts[order[i + 1]] if i + 1 < len(order) else len(src)]
            for i, lang in enumerate(order)}


def _asked(code=None):
    if code is None:
        code = ''.join(_read('web', 'src', name) for name in VIEWS)
    return set(_KEY.findall(code))


def _misplaced(blocks, keys, marker=True):
    """[(lang, key, why)] of the keys that are not once in en and de (ahead of the marker when
    `marker`), or that carry a long dash."""
    bad = []
    for lang in ('en', 'de'):
        block = blocks[lang]
        mark = block.index(MARKER)
        for key in sorted(keys):
            found = list(re.finditer(rf'^ {{16}}{key}: (.*),$', block, re.M))
            if len(found) != 1:
                bad.append((lang, key, f'{len(found)} times'))
            elif marker and found[0].start() > mark:
                bad.append((lang, key, 'behind the marker'))
            elif chr(0x2014) in found[0].group(1) or chr(0x2013) in found[0].group(1):
                bad.append((lang, key, 'a long dash'))
    return bad


def test_the_words_of_the_system_tab_are_in_english_and_german_ahead_of_the_marker():
    keys = _asked()
    # the three cards, their notes, the checks of the editor and the outcomes of a save
    assert len(keys) >= 40, sorted(keys)
    assert {'incusSysDnsManaged', 'incusSysDnsStub', 'incusSysHostsLink', 'incusSysCloudInit', 'incusSysBadZone',
            'incusSysTimeNoZone', 'incusSysSavedReadBack', 'incusSysReadOnly'} <= keys, sorted(keys)
    assert not {k for k in keys if k.startswith('incusSyslog')}
    blocks = _blocks()
    assert _misplaced(blocks, keys) == []
    assert _misplaced(blocks, set(BORROWED), marker=False) == []
    # the views ask the borrowed ones too, or the list above says nothing
    code = ''.join(_read('web', 'src', name) for name in VIEWS)
    assert all(f"t('{key}')" in code for key in BORROWED), [k for k in BORROWED if f"t('{k}')" not in code]
    # the stub note says what 127.0.0.53 is, in both
    stub = {lang: re.search(r"^ {16}incusSysDnsStub: '(.*)',$", blocks[lang], re.M).group(1) for lang in ('en', 'de')}
    assert all('127.0.0.53' in v and 'systemd-resolved' in v for v in stub.values()), stub


def test_a_key_left_out_put_behind_the_marker_or_asked_without_its_word_is_found():
    """Counterproof of the check above, on a copy of the blocks: a key gone, one behind the
    marker, one with a long dash, and a key a view asks that no language has."""
    blocks = _blocks()
    keys = {'incusSysDnsStub'}
    line = re.search(r'^ {16}incusSysDnsStub: .*\n', blocks['de'], re.M).group(0)
    gone = dict(blocks, de=blocks['de'].replace(line, ''))
    assert _misplaced(gone, keys) == [('de', 'incusSysDnsStub', '0 times')]
    behind = dict(blocks, de=blocks['de'].replace(line, '').replace(MARKER + '\n', MARKER + '\n' + line))
    assert _misplaced(behind, keys) == [('de', 'incusSysDnsStub', 'behind the marker')]
    dashed = dict(blocks, en=blocks['en'].replace("incusSysNtp: 'NTP',", f"incusSysNtp: 'NTP {chr(0x2014)} on',"))
    assert _misplaced(dashed, {'incusSysNtp'}) == [('en', 'incusSysNtp', 'a long dash')]
    planted = _asked("t('incusSysPlantedWord') t('incusSyslogEmpty')")
    assert planted == {'incusSysPlantedWord'}
    assert ('en', 'incusSysPlantedWord', '0 times') in _misplaced(blocks, planted)
