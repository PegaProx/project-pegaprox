"""The Tech Preview notes of an Incus member and instance (web/src/translations.js,
incusNodePreview and incusGuestPreview) name what is still missing, in English and German.

Phase 1 wrote that the console, the configuration, snapshots, clone and delete of an
instance, and the network and disks of a member, were not available. Phase 2 brought them
(#542), and a note that still said so sent an admin away from what is there; phase 3a
brought the migration and the backups of an instance, the updates, maintenance and shell of
a member. The first sentence of each note stays, the runtime tests of
tests/test_incus_cluster_views_ui.py look for it. Phase 3b: the healing of Incus is named with
what it needs (switched on, a remote pool), in every language. LW Dec 2026
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# what phase 2 brought, as each note words it
BROUGHT = {
    'en': {'incusGuestPreview': ('Console', 'configuration', 'snapshots', 'clone', 'delete', 'Migration', 'backups'),
           'incusNodePreview': ('Network', 'disks', 'Updates', 'shell', 'maintenance')},
    'de': {'incusGuestPreview': ('Konsole', 'Konfiguration', 'Snapshots', 'Klonen', 'Löschen', 'Migration', 'Backups'),
           'incusNodePreview': ('Netzwerk', 'Datenträger', 'Updates', 'Shell', 'Wartung')},
}
# LW Dec 2026 - phase 3b brought the graphical console (SPICE) of a VM and the healing Incus does itself: what is
# left is the HA of PegaProx, which does not run on Incus
STILL_MISSING = {
    'en': {'incusGuestPreview': ('HA',), 'incusNodePreview': ('HA',)},
    'de': {'incusGuestPreview': ('HA',), 'incusNodePreview': ('HA',)},
}
BROUGHT['en']['incusGuestPreview'] += ('SPICE',)
BROUGHT['de']['incusGuestPreview'] += ('SPICE',)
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


def test_the_note_of_the_add_dialog_names_what_phase_2_brought():
    """incusTechPreviewNote (the Incus tab of the add dialog) said the members, the instances and their
    power actions were all, and every other feature was missing."""
    for lang, said, gone in (('en', ('console', 'snapshots', 'clone', 'storage pools', 'networks', 'migration', 'backups',
                                     'maintenance and updates'), 'Other features are not available'),
                             ('de', ('Konsole', 'Snapshots', 'Klonen', 'Speicherpools', 'Netzwerke', 'Migration', 'Backups',
                                     'Wartung und Updates'), 'Weitere Funktionen')):
        with open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8') as fh:
            src = fh.read()
        starts = {m.group(1): m.start() for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M)}
        start = starts[lang]
        block = src[start:min([p for p in starts.values() if p > start] or [len(src)])]
        note = re.search(r"^ {16}incusTechPreviewNote: '(.*)',$", block, re.M).group(1)
        assert gone not in note and all(w in note for w in said), (lang, note)
        # phase 3a: migration, backups, updates and maintenance are there; phase 3b: the graphical console (SPICE) of a
        # VM too, and only the HA of PegaProx is not
        offered, missing = note.split('.', 1)
        assert 'HA' in missing and 'SPICE' not in missing and 'igration' not in missing, (lang, note)
        assert 'SPICE' in offered, (lang, note)


def test_no_note_says_the_graphical_console_is_missing_in_any_language():
    with open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8') as fh:
        src = fh.read()
    starts = sorted((m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M))
    assert len(starts) == 10
    for n, (start, lang) in enumerate(starts):
        block = src[start:starts[n + 1][0] if n + 1 < len(starts) else len(src)]
        for key in ('incusTechPreviewNote', 'incusGuestPreview', 'incusNodePreview'):
            note = re.search(rf"^ {{16}}{key}: '(.*)',$", block, re.M).group(1)
            # the first sentence says what there is, the rest what is not (zh ends a sentence with 。)
            missing = re.split(r'[.\u3002]', note, maxsplit=1)[1]
            assert 'SPICE' not in missing and 'HA' in missing, (lang, key, note)


# LW Dec 2026 - the healing of Incus brings a member's guests back only once it is switched on (off until a threshold
# is set) and only those whose disks are on a remote pool: both notes say so, apart from the HA of PegaProx
HEALING_PREREQUISITES = {
    'en': ('healing is switched on', 'off by default', 'remote pool'),
    'de': ('Selbstheilung eingeschaltet', 'ab Werk aus', 'entfernten Pool'),
    'zh': ('开启自愈后', '默认关闭', '远程存储池'),
    'pl': ('samonaprawa jest włączona', 'domyślnie wyłączona', 'zdalnej puli'),
    'fr': ('auto-réparation activée', 'désactivée par défaut', 'pool distant'),
    'es': ('autorreparación activada', 'desactivada por defecto', 'pool remoto'),
    'pt': ('autocorreção ativada', 'desativada por padrão', 'pool remoto'),
    'ko': ('자동 복구가 켜져 있을 때만', '기본값은 꺼짐', '원격 풀'),
    'it': ('auto-riparazione attivata', 'disattivata di default', 'pool remoto'),
    'ru': ('включённом самовосстановлении', 'по умолчанию выключено', 'удалённом пуле'),
}


def test_both_notes_say_when_incus_heals_in_every_language():
    with open(os.path.join(ROOT, 'web', 'src', 'translations.js'), encoding='utf-8') as fh:
        src = fh.read()
    starts = sorted((m.start(), m.group(1)) for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M))
    assert sorted(lang for _s, lang in starts) == sorted(HEALING_PREREQUISITES)
    for n, (start, lang) in enumerate(starts):
        block = src[start:starts[n + 1][0] if n + 1 < len(starts) else len(src)]
        for key in ('incusGuestPreview', 'incusNodePreview'):
            note = re.search(rf"^ {{16}}{key}: '(.*)',$", block, re.M).group(1)
            rest = re.split(r'[.。]', note, maxsplit=1)[1]
            # the HA of PegaProx first, then what the healing of Incus needs
            assert 'HA' in rest and 'PegaProx' in rest, (lang, key, note)
            missing = [w for w in HEALING_PREREQUISITES[lang] if w not in rest]
            assert not missing, (lang, key, missing, note)
            assert rest.index('PegaProx') < min(rest.index(w) for w in HEALING_PREREQUISITES[lang]), (lang, key, note)
