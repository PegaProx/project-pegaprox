"""The Tech Preview notes of an Incus member and instance, and of the add dialog, say what matters (#542).

Phase 1 wrote under every member and instance that the console, the configuration, snapshots, clone and delete of
an instance, and the network and disks of a member, were not available; phase 2 and 3 brought them, and the notes
grew into a long grey paragraph (incusNodePreview, incusGuestPreview) that said, last, when Incus heals. LW Dec 2026:
a Tech Preview badge and one line (incusPreviewHa) take their place: the HA of PegaProx does not run on Incus, and
the healing of Incus is off by default and switched on in the cluster settings. What the healing brings back (the
guests on a remote pool) is said where it is set (incusHealDesc), in every language. The two old keys are gone from
every language. The runtime tests (tests/test_incus_views_worded_for_incus_ui.py, test_incus_cluster_views_ui.py)
look for the line once in each view. The note of the add dialog still names what phase 2 and 3 brought.
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# the line, as en and de word it: the HA of PegaProx first, then the healing of Incus, off and where it goes on
LINE = {
    'en': ('The HA of PegaProx does not run on Incus', 'healing of Incus is off by default', 'switched on in the cluster settings'),
    'de': ('Die HA von PegaProx läuft nicht auf Incus', 'Selbstheilung von Incus ist ab Werk aus', 'in den Cluster-Einstellungen eingeschaltet'),
}
# what the healing brings back, in the card where it is set, as each language words the remote pool
REMOTE_POOL = {'en': 'remote pool', 'de': 'entfernten Pool', 'zh': '远程存储池', 'pl': 'zdalnej puli', 'fr': 'pool distant',
               'es': 'pool remoto', 'pt': 'pool remoto', 'ko': '원격 풀', 'it': 'pool remoto', 'ru': 'удалённом пуле'}


def _blocks():
    with open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8') as fh:
        src = fh.read()
    starts = sorted((m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M))
    assert len(starts) == 10
    return {lang: src[start:starts[n + 1][0] if n + 1 < len(starts) else len(src)] for n, (start, lang) in enumerate(starts)}


def _key(block, key):
    m = re.search(rf"^ {{16}}{key}: '((?:[^'\\]|\\.)*)',$", block, re.M)
    return m.group(1).replace("\\'", "'") if m else None


def test_the_line_names_the_ha_of_pegaprox_and_where_incus_heals():
    blocks = _blocks()
    for lang, words in LINE.items():
        line = _key(blocks[lang], 'incusPreviewHa')
        assert line, lang
        assert all(w in line for w in words), (lang, line)
        assert line.index(words[0]) < line.index(words[1]) < line.index(words[2]), (lang, line)
        # one line, no paragraph, and the badge says Tech Preview
        assert len(line) < 160 and 'Tech Preview' not in line, (lang, line)


def test_a_translated_line_keeps_the_names():
    """Where a language has the line it names the HA of PegaProx and Incus (the other languages come with their
    translation; tests/test_translation_backfill_ui.py holds that every language has it)."""
    for lang, block in _blocks().items():
        line = _key(block, 'incusPreviewHa')
        if line is not None:
            assert 'HA' in line and 'PegaProx' in line and 'Incus' in line, (lang, line)


def test_the_old_paragraphs_are_gone_from_every_language():
    for lang, block in _blocks().items():
        for key in ('incusGuestPreview', 'incusNodePreview'):
            assert _key(block, key) is None, (lang, key)


def test_the_healing_card_says_what_comes_back_in_every_language():
    for lang, block in _blocks().items():
        desc = _key(block, 'incusHealDesc')
        assert desc and REMOTE_POOL[lang] in desc and 'PegaProx' in desc, (lang, desc)


def test_the_note_of_the_add_dialog_names_what_phase_2_brought():
    """incusTechPreviewNote (the Incus tab of the add dialog) said the members, the instances and their
    power actions were all, and every other feature was missing."""
    blocks = _blocks()
    for lang, said, gone in (('en', ('console', 'snapshots', 'clone', 'storage pools', 'networks', 'migration', 'backups',
                                     'maintenance and updates'), 'Other features are not available'),
                             ('de', ('Konsole', 'Snapshots', 'Klonen', 'Speicherpools', 'Netzwerke', 'Migration', 'Backups',
                                     'Wartung und Updates'), 'Weitere Funktionen')):
        note = _key(blocks[lang], 'incusTechPreviewNote')
        assert gone not in note and all(w in note for w in said), (lang, note)
        # phase 3a: migration, backups, updates and maintenance are there; phase 3b: the graphical console (SPICE) of a
        # VM too, and only the HA of PegaProx is not
        offered, missing = note.split('.', 1)
        assert 'HA' in missing and 'SPICE' not in missing and 'igration' not in missing, (lang, note)
        assert 'SPICE' in offered, (lang, note)


def test_no_note_says_the_graphical_console_is_missing_in_any_language():
    for lang, block in _blocks().items():
        note = _key(block, 'incusTechPreviewNote')
        # the first sentence says what there is, the rest what is not (zh ends a sentence with 。)
        missing = re.split(r'[.。]', note, maxsplit=1)[1]
        assert 'SPICE' not in missing and 'HA' in missing, (lang, note)
