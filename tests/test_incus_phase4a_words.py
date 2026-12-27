"""The words of the Incus phase 4a dialogs (#542): Hypervisor Migration with Incus and Move Disk
of an Incus guest ask for keys that are once in English and German, ahead of the #806 block.

MK Dec 2026
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MARKER = '// LW Dec 2026 (#806) - which copy counts after a failover, the way back, the guest views'


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _blocks():
    src = _read('web', 'src', 'translations.js')
    starts = {m.group(1): m.start() for m in re.finditer(r'^            ([a-z]{2}): \{$', src, re.M)}
    order = sorted(starts, key=starts.get)
    return {lang: src[starts[lang]:starts[order[i + 1]] if i + 1 < len(order) else len(src)]
            for i, lang in enumerate(order)}


def _new_keys():
    """The keys the dialogs of 4a ask for: Hypervisor Migration with Incus, Move Disk of an Incus guest."""
    code = _read('web', 'src', 'dashboard.js') + _read('web', 'src', 'vm_config.js')
    return set(re.findall(r"\bt\('((?:xhmIncus|incusMoveDisk)[A-Za-z]*)'\)", code))


def _misplaced(blocks, keys):
    """[(lang, key, why)] of the keys that are not once in en and de ahead of the marker."""
    bad = []
    for lang in ('en', 'de'):
        block = blocks[lang]
        mark = block.index(MARKER)
        for key in sorted(keys):
            found = [m.start() for m in re.finditer(rf'^ {{16}}{key}: ', block, re.M)]
            if len(found) != 1:
                bad.append((lang, key, f'{len(found)} times'))
            elif found[0] > mark:
                bad.append((lang, key, 'behind the marker'))
            elif chr(0x2014) in block[found[0]:block.index('\n', found[0])]:
                bad.append((lang, key, 'a long dash'))
    return bad


def test_the_words_of_the_4a_dialogs_are_in_english_and_german_ahead_of_the_marker():
    keys = _new_keys()
    assert len(keys) >= 20 and {'xhmIncusCancelAsk', 'incusMoveDiskDropBackups'} <= keys, sorted(keys)
    blocks = _blocks()
    assert _misplaced(blocks, keys) == []
    # the note of the dialog says both ways a disk goes: through PegaProx, or between two Incus clusters
    note = re.search(r"^ {16}xhmIncusNote: '(.*)',$", blocks['en'], re.M).group(1)
    assert 'through PegaProx' in note and 'Incus cluster to the other' in note, note


def test_a_key_left_out_or_put_behind_the_marker_is_found():
    """Counterproof of the check above, on a copy of the blocks."""
    blocks = _blocks()
    keys = {'xhmIncusCancelAsk'}
    line = re.search(r'^ {16}xhmIncusCancelAsk: .*\n', blocks['de'], re.M).group(0)
    gone = dict(blocks, de=blocks['de'].replace(line, ''))
    assert _misplaced(gone, keys) == [('de', 'xhmIncusCancelAsk', '0 times')]
    behind = dict(blocks, de=blocks['de'].replace(line, '').replace(MARKER + '\n', MARKER + '\n' + line))
    assert _misplaced(behind, keys) == [('de', 'xhmIncusCancelAsk', 'behind the marker')]
