"""The Tech Preview notes of an Incus member and instance (web/src/translations.js,
incusNodePreview and incusGuestPreview) name what is still missing, in English and German.

Phase 1 wrote that the console, the configuration, snapshots, clone and delete of an
instance, and the network and disks of a member, were not available. Phase 2 brought them
(#542), and a note that still said so sent an admin away from what is there. The first
sentence of each note stays, the runtime tests of tests/test_incus_cluster_views_ui.py
look for it. LW Dec 2026
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# what phase 2 brought, as each note words it
BROUGHT = {
    'en': {'incusGuestPreview': ('Console', 'configuration', 'snapshots', 'clone', 'delete'),
           'incusNodePreview': ('Network', 'disks')},
    'de': {'incusGuestPreview': ('Konsole', 'Konfiguration', 'Snapshots', 'Klonen', 'Löschen'),
           'incusNodePreview': ('Netzwerk', 'Datenträger')},
}
STILL_MISSING = {
    'en': {'incusGuestPreview': ('Migration', 'backups', 'SPICE'), 'incusNodePreview': ('Updates', 'maintenance')},
    'de': {'incusGuestPreview': ('Migration', 'Backups', 'SPICE'), 'incusNodePreview': ('Updates', 'Wartung')},
}
FIRST = {
    'en': {'incusGuestPreview': 'Tech Preview: power actions, load and history of this instance.',
           'incusNodePreview': 'Tech Preview: summary, load, tasks and timeline of this member.'},
    'de': {'incusGuestPreview': 'Tech Preview: Power-Aktionen, Last und Verlauf dieser Instanz.',
           'incusNodePreview': 'Tech Preview: Übersicht, Last, Aufgaben und Zeitleiste dieses Mitglieds.'},
}


def _notes(lang):
    with open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8') as fh:
        src = fh.read()
    starts = {m.group(1): m.start() for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M)}
    start = starts[lang]
    block = src[start:min([p for p in starts.values() if p > start] or [len(src)])]
    return {key: re.search(rf"^ {{16}}{key}: '(.*)',$", block, re.M).group(1)
            for key in ('incusGuestPreview', 'incusNodePreview')}


def test_the_notes_do_not_say_that_what_phase_2_brought_is_missing():
    for lang, keys in BROUGHT.items():
        notes = _notes(lang)
        for key, words in keys.items():
            missing_part = notes[key][len(FIRST[lang][key]):]
            assert notes[key].startswith(FIRST[lang][key]), (lang, key, notes[key])
            assert not [w for w in words if w in missing_part], (lang, key, notes[key])
            assert all(w in missing_part for w in STILL_MISSING[lang][key]), (lang, key, notes[key])
