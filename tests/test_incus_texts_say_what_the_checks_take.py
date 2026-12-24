"""What the texts of the Incus views say against what the code takes (#542, phase 2), in every
language of web/src/translations.js.

The bounds of the create wizard are those of its check (create_modals.js incusCwCheck, core/
incus_lifecycle.py create_spec): the error of a field names them. A guest name may start with a
digit (the clone and the create take 1web, not 1234). Without an image remote a VM is still made
from an ISO. The button that drops the drafts of the configuration dialog is a word of each
language, and the boot delay is the wait after this guest started, before the next one starts.
LW Dec 2026
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LANGS = ('de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru')


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _texts(key):
    src = _read('web', 'src', 'translations.js')
    starts = {m.group(1): m.start() for m in re.finditer(r'^ {12}([a-z]{2}): \{$', src, re.M)}
    out = {}
    for lang, start in starts.items():
        block = src[start:min([p for p in starts.values() if p > start] or [len(src)])]
        m = re.search(r"^ {16}%s: '((?:[^'\\]|\\.)*)',$" % re.escape(key), block, re.M)
        out[lang] = m.group(1).replace("\\'", "'") if m else None
    return out


def test_every_language_is_read():
    assert sorted(_texts('incusCwCoresBad')) == sorted(LANGS)


def test_the_resource_errors_name_the_bounds_of_the_check():
    check = _read('web', 'src', 'create_modals.js')
    cores = re.search(r"whole\(f\.cores, (\d+), (\d+)\)", check).groups()
    memory = re.search(r"whole\(f\.memory, (\d+), (\d+)\)", check).groups()
    assert cores == ('1', '4096') and memory[0] == '16', (cores, memory)
    for lang, text in _texts('incusCwCoresBad').items():
        assert text and re.findall(r'\d+', text) == list(cores), (lang, text)
    for lang, text in _texts('incusCwMemoryBad').items():
        assert text and re.findall(r'\d+', text) == [memory[0]], (lang, text)


def test_the_name_rule_does_not_ask_for_a_leading_letter():
    rule = _texts('incusNameRule')
    assert 'starts with a letter' not in rule['en'] and 'digits only' in rule['en'], rule['en']
    assert 'beginnt mit einem Buchstaben' not in rule['de'] and 'nur aus Ziffern' in rule['de'], rule['de']
    # the rule the dialog checks: a digit first is taken, digits alone are not
    src = _read('web', 'src', 'vm_modals.js')
    assert "const INCUS_NAME_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/;" in src
    assert "!/^[0-9]+$/.test(String(name))" in src


def test_no_remote_still_leaves_the_iso():
    for lang, text in _texts('srvIncusRemotesNone').items():
        assert text and 'ISO' in text, (lang, text)


def test_the_button_that_drops_the_drafts_is_in_each_language():
    for lang, text in _texts('incusCfgDiscard').items():
        assert text and (lang == 'en' or text != 'Discard'), (lang, text)


def test_the_boot_delay_is_the_wait_after_the_start():
    texts = _texts('incusCfgBootDelay')
    assert 'after' in texts['en'] and 'après' in texts['fr'] and 'avant' not in texts['fr'], texts
