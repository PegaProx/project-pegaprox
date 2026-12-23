"""The rows of Settings > Server about the post-quantum grade at rest (settings_modal.js).

Above the key exchange rows the SSL/TLS card says what the database, the sealed fields, the
master key and the files of older versions are encrypted with. SQLCipher 4 and AES-256-GCM are
post-quantum grade and read green; a plain SQLite database reads yellow with its reason and
gets a warning with the fix for its machine: pip for the machines requirements.txt has a
package for, packaging/sqlcipher3/install.sh for the others (32-bit ARM), a package built for
this machine where one does not load. Fernet values and files left over are counted.

The page runs in Chromium against the fake server of the pixel guard, which answers
/api/settings/server with each at_rest the server can send: SQLCipher active, plain SQLite on
32-bit ARM, a SQLCipher package that does not load (German), a database still to be encrypted
at the next start, the short shape (engine, cipher, post_quantum, reason_code only) and a
failed check. In the Modern and the Corporate layout, which share the dialog. LW Dec 2026
"""
import pathlib
import re

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUNDLE = ROOT / 'web' / 'index.html'
LANGS = ['de', 'en', 'zh', 'pl', 'fr', 'es', 'pt', 'ko', 'it', 'ru']
KEYS = ['atRestDatabase', 'atRestFields', 'atRestKey', 'atRestFiles', 'atRestPqGrade', 'atRestPlain',
        'atRestWhySqlcipherMissing', 'atRestWhySqlcipherBroken', 'atRestWhyOptOut', 'atRestWhyConversionFailed',
        'atRestWhyNotConverted', 'atRestWhyUnreadable', 'atRestFieldsLegacy', 'atRestFieldsLegacyStandby',
        'atRestFieldsUndecryptable', 'atRestNoFieldKey', 'atRestKeySymmetric', 'atRestKeyCredential',
        'atRestKeyInConfig', 'atRestKeyError', 'atRestNoMasterKey', 'atRestKeyLegacyNote', 'atRestFilesLegacy',
        'atRestFilesUndecryptable', 'atRestNote', 'atRestUnavailable', 'atRestPlainWarning', 'atRestFixWheel',
        'atRestFixBuild', 'atRestFixBroken', 'atRestFixOptOut', 'atRestFixRestart', 'atRestFixDocs',
        'atRestFieldsPlain', 'atRestFieldsPlainStandby', 'atRestFieldsUnread']


def _blocks():
    lines = (ROOT / 'web' / 'src' / 'translations.js').read_text(encoding='utf-8').split('\n')
    starts = [(i, m.group(1)) for i, line in enumerate(lines)
              for m in [re.match(r'^ {12}([a-z]{2}): \{$', line)] if m]
    out = {}
    for n, (i, lang) in enumerate(starts):
        end = starts[n + 1][0] if n + 1 < len(starts) else len(lines)
        keys = {}
        for j in range(i + 1, end):
            m = re.match(r"^ {16}([A-Za-z0-9_]+): '((?:[^'\\]|\\.)*)',?$", lines[j])
            if m:
                keys.setdefault(m.group(1), []).append((j, m.group(2)))
        banner = [j for j in range(i + 1, end) if 'the banners of a group that fails over automatically' in lines[j]]
        out[lang] = (keys, banner[0] if banner else end)
    return out


@pytest.mark.parametrize('lang', LANGS)
def test_each_language_has_every_string_once_before_the_banners_with_the_placeholders_of_english(lang):
    blocks = _blocks()
    keys, banner = blocks[lang]
    english = blocks['en'][0]
    for key in KEYS:
        assert len(keys.get(key, [])) == 1, f'{key} is {len(keys.get(key, []))} times in {lang}'
        line, value = keys[key][0]
        assert line < banner, f'{key} in {lang} is not before the banner block'
        want = set(re.findall(r'\{\w+\}', english[key][0][1]))
        assert set(re.findall(r'\{\w+\}', value)) == want, (lang, key, value)
        assert not any('‐' <= ch <= '―' or ch == '−' for ch in value), (lang, key)
        assert value.strip(), (lang, key)
    # next to the key exchange strings, as one group
    (kex_line, _), = keys['kexSshHint']
    assert keys['atRestDatabase'][0][0] == kex_line + 2, lang


def test_the_settings_read_at_rest_and_never_send_it_back():
    src = (ROOT / 'web' / 'src' / 'settings_modal.js').read_text(encoding='utf-8')
    assert "at_rest: data.at_rest || ('at_rest' in data ? { error: '' } : null)," in src
    save = src[src.index('const handleSaveServerSettings = async () => {'):]
    save = save[:save.index('\n            };\n')]
    assert 'at_rest' not in save
    # the block sits before the key exchange one, which a test of its own cuts out of the bundle
    assert src.index('{serverSettings.at_rest && (() => {') < src.index('{serverSettings.key_exchange && (() => {')


# -- runtime -------------------------------------------------------------------------------

def _db(engine, pq, code='', **args):
    files = args.pop('db_files', {'pegaprox.db': 'encrypted' if pq else 'plain', 'syslog.db': 'missing'})
    return {'engine': engine, 'cipher': 'AES-256-CBC + HMAC-SHA512 (SQLCipher 4)' if engine == 'sqlcipher' else None,
            'post_quantum': pq, 'files': files, 'reason': 'the server says it in English', 'reason_code': code,
            'reason_args': {'files': [], **args}}


SEALED_FIELDS = {'cipher': 'AES-256-GCM', 'legacy_left': 0, 'undecryptable': 0, 'post_quantum': True, 'reason': '',
                 'reason_code': '', 'reason_args': {'legacy_left': 0, 'undecryptable': 0, 'left_in': [],
                                                    'undecryptable_in': [], 'standby': False}}
KEY_ETC = {'tier': 4, 'source': '/etc/pegaprox/secret.key', 'is_legacy': False, 'bits': 256, 'post_quantum': True,
           'reason': "a 256-bit symmetric key: Grover's search leaves 128-bit work", 'reason_code': 'symmetric_256',
           'reason_args': {}, 'field_key_bits': 256}
KEY_LEGACY = dict(KEY_ETC, tier=6, source='legacy:CONFIG_DIR', is_legacy=True)
FILES_SEALED = {'cipher': 'AES-256-GCM', 'legacy_left': 0, 'undecryptable': 0, 'files': {'clusters.enc': 'sealed'},
                'post_quantum': True, 'reason': '', 'reason_code': '', 'reason_args': {'files': []}}

SQLCIPHER = {'post_quantum': True, 'database': _db('sqlcipher', True), 'fields': SEALED_FIELDS, 'key': KEY_ETC,
             'files': FILES_SEALED}
PLAIN_ARM = {
    'post_quantum': False,
    'database': _db('sqlite', False, 'sqlcipher_missing', files=['pegaprox.db'], machine='armv7l', python='3.11.2',
                    error=None),
    'fields': {'cipher': 'AES-256-GCM', 'legacy_left': 3, 'undecryptable': 1, 'post_quantum': False,
               'reason': '1 value(s) ...', 'reason_code': 'undecryptable',
               'reason_args': {'legacy_left': 3, 'undecryptable': 1, 'left_in': ['clusters'],
                               'undecryptable_in': ['users'], 'standby': False}},
    'key': KEY_LEGACY,
    'files': {'cipher': 'AES-256-GCM', 'legacy_left': 1, 'undecryptable': 0,
              'files': {'users.enc': 'fernet', 'clusters.enc': 'sealed'}, 'post_quantum': False,
              'reason': 'users.enc still in the Fernet format', 'reason_code': 'legacy_left',
              'reason_args': {'files': ['users.enc']}},
}
# an installed package that does not load, its error with what a string replacement would read
BROKEN = dict(SQLCIPHER, post_quantum=False,
              database=_db('sqlite', False, 'sqlcipher_does_not_load', files=['pegaprox.db', 'syslog.db'],
                           machine='x86_64', python='3.12.3', error='ImportError: libcrypto.so.3 $& $` missing'))
# SQLCipher just installed (deploy.sh), PegaProx not restarted since
PENDING = dict(SQLCIPHER, post_quantum=False, database=_db('sqlcipher', False, 'not_converted', files=['pegaprox.db']))
# only the fields the parts were first sketched with
SHORT = {'database': {'engine': 'sqlite', 'cipher': None, 'post_quantum': False, 'reason_code': 'sqlcipher_missing'},
         'fields': {'cipher': 'AES-256-GCM', 'legacy_left': 0, 'undecryptable': 0},
         'key': {'source': 'user-config', 'post_quantum': True},
         'files': {'legacy_left': 0}}
FAILED = {'error': 'The check failed, the PegaProx log has the reason'}

GREEN, YELLOW, GREY = 'text-emerald-400', 'text-yellow-400', 'text-gray-500'
NOTE = ('AES-256 keeps 128-bit security against a quantum computer (Grover search), so it counts as '
        'post-quantum grade; the AES-128 of the older Fernet format does not.')
WARN = ('The database is plain SQLite. Passwords, keys and tokens in it stay sealed with AES-256-GCM, but hosts, '
        'users, the audit log and the sessions can be read from a copy of the file.')
DOCS = ' More in docs/SECURITY.md, Database encryption per platform.'
ENCRYPTS = ' The next start encrypts the database.'
FIX_WHEEL = ('Fix: pip install -r requirements.txt with the Python of this install (it brings sqlcipher3-binary on '
             'Linux x86_64, sqlcipher3 on aarch64, macOS and Windows), or apt-get install python3-sqlcipher3 for '
             'the Debian package, then restart PegaProx.' + ENCRYPTS + DOCS)
GOOD_ROWS = [(GREEN, 'Sealed fields: post-quantum grade, AES-256-GCM'),
             (GREEN, 'Master key: post-quantum grade, 256-bit symmetric (/etc/pegaprox/secret.key)'),
             (GREEN, 'Files of older versions: post-quantum grade, AES-256-GCM')]

# name: (language, at_rest, the rows, the lines of the warning)
CASES = {
    'sqlcipher': ('en', SQLCIPHER, [
        (GREEN, 'Database: post-quantum grade, AES-256-CBC + HMAC-SHA512 (SQLCipher 4)'), *GOOD_ROWS, (GREY, NOTE)], []),
    'plain armv7l': ('en', PLAIN_ARM, [
        (YELLOW, 'Database (pegaprox.db): plain SQLite, not encrypted as a whole '
                 '(sqlcipher3 is not installed on armv7l with Python 3.11.2)'),
        (YELLOW, 'Sealed fields: 3 value(s) still in the Fernet format (AES-128), the next start tries again to seal them '
                 'with AES-256-GCM'),
        (YELLOW, 'Sealed fields: 1 value(s) in the Fernet format do not open with the keys of this instance and stay '
                 'as they are: enter them again to seal them with AES-256-GCM'),
        (GREEN, 'Master key: post-quantum grade, 256-bit symmetric (in the config directory)'),
        (YELLOW, 'Files of older versions: users.enc still in the Fernet format (AES-128), the next start tries again to '
                 'seal them with AES-256-GCM'),
        (GREY, 'The master key sits in the config directory next to the database, so a copy of that directory holds '
               'both. /etc/pegaprox/secret.key or a systemd credential keeps them apart (docs/SECURITY.md).'),
        (GREY, NOTE)],
        [WARN, 'Fix for armv7l, which pip has no SQLCipher package for: as root apt-get install gcc libc6-dev '
               'libssl-dev python3-dev, then packaging/sqlcipher3/install.sh as the service user with the Python of '
               'this install (deploy.sh does both), then restart PegaProx.' + ENCRYPTS +
               ' The Docker image for arm/v7 has it built in.' + DOCS]),
    'does not load de': ('de', BROKEN, [
        (YELLOW, 'Datenbank (pegaprox.db, syslog.db): reines SQLite, nicht als Ganzes verschlüsselt (das '
                 'SQLCipher-Paket ist installiert, lädt aber nicht auf x86_64 mit Python 3.12.3: '
                 'ImportError: libcrypto.so.3 $& $` missing)'),
        (GREEN, 'Versiegelte Felder: post-quanten-tauglich, AES-256-GCM'),
        (GREEN, 'Hauptschlüssel: post-quanten-tauglich, 256 Bit symmetrisch (/etc/pegaprox/secret.key)'),
        (GREEN, 'Dateien älterer Versionen: post-quanten-tauglich, AES-256-GCM'),
        (GREY, 'AES-256 behält gegen einen Quantencomputer (Grover-Suche) 128 Bit Sicherheit und gilt deshalb als '
               'post-quanten-tauglich; das AES-128 des älteren Fernet-Formats nicht.')],
        ['Die Datenbank ist reines SQLite. Passwörter, Schlüssel und Tokens darin bleiben mit AES-256-GCM versiegelt, '
         'aber Hosts, Benutzer, das Audit-Log und die Sitzungen lassen sich aus einer Kopie der Datei lesen.',
         'Abhilfe: ein SQLCipher-Paket installieren, das für diese Maschine und diese Python-Version gebaut ist, dann '
         'PegaProx neu starten. Der nächste Start verschlüsselt die Datenbank. Mehr in docs/SECURITY.md, Database '
         'encryption per platform.']),
    'restart pending': ('en', PENDING, [
        (YELLOW, 'Database (pegaprox.db): plain SQLite, not encrypted as a whole (SQLCipher is there, the next start '
                 'encrypts it)'), *GOOD_ROWS, (GREY, NOTE)],
        [WARN, 'Restart PegaProx: the next start encrypts the database. If it fails again, the PegaProx log has the '
               'reason.' + DOCS]),
    'short shape': ('en', SHORT, [
        (YELLOW, 'Database: plain SQLite, not encrypted as a whole'),
        (GREEN, 'Sealed fields: post-quantum grade, AES-256-GCM'),
        (GREEN, 'Master key: post-quantum grade, 256-bit symmetric (~/.config/pegaprox/secret.key)'),
        (GREY, NOTE)], [WARN, FIX_WHEEL]),
    'check failed': ('en', FAILED, [
        (GREY, 'Data at rest: the check failed (The check failed, the PegaProx log has the reason)')], []),
}
KEX = {'https': {'post_quantum': True, 'group': 'X25519MLKEM768', 'library': 'OpenSSL 3.5.6 7 Apr 2026', 'reason': '',
                 'reason_code': '', 'reason_args': {}},
       'ssh': {'post_quantum': True, 'method': 'mlkem768x25519-sha256', 'reason': '', 'reason_code': '', 'reason_args': {}}}
TITLE = {'en': 'PegaProx Settings', 'de': 'PegaProx Einstellungen'}
READ = '''() => {
  const box = document.querySelector('[data-at-rest]');
  if (!box) return null;
  const tone = p => Array.from(p.classList).find(c => c.startsWith('text-') && c !== 'text-xs' && c !== 'text-sm') || '';
  const rows = box.tagName === 'P' ? [box] : Array.from(box.children).filter(e => e.tagName === 'P');
  const next = box.nextElementSibling;
  return {
    rows: rows.map(p => [tone(p), p.textContent]),
    warning: Array.from(box.querySelectorAll('[data-at-rest-warning] p')).map(p => p.textContent),
    kex_after: !!(next && next.matches('[data-kex]') && !next.matches('[data-at-rest]')),
  };
}'''


@pytest.fixture(scope='module')
def chromium():
    # the CI runner has no Playwright (the dev box runs these with it); skipped there, as the
    # other runtime tests are
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        pytest.skip('Playwright is not installed')
    pw = sync_playwright().start()
    br = pw.chromium.launch(headless=True)
    yield br
    br.close()
    pw.stop()


def _shown(chromium, layout, lang, at_rest):
    from test_corp_redesigned_guard_ui import _GuardApp, _GuardServer
    settings = {'domain': '', 'port': 5000, 'http_redirect_port': -1, 'key_exchange': KEX, 'at_rest': at_rest}
    server = _GuardServer(bundle=BUNDLE.read_bytes(), layout=layout, language=lang,
                          extra={('GET', '/api/settings/server'): (200, settings)})
    app = _GuardApp(chromium, server, storage={'pegaprox-language': lang})
    try:
        app.page.locator('body').click(position={'x': 5, 'y': 400})
        app.page.keyboard.press('g')
        app.page.keyboard.press(',')
        app.page.get_by_text(TITLE[lang]).first.wait_for(timeout=5000)
        app.page.get_by_role('button', name='Server', exact=True).first.click()
        app.page.locator('[data-at-rest]').first.wait_for(timeout=10000)
        got = app.page.evaluate(READ)
        assert not [e for e in app.errors if 'pageerror' in e], app.errors
        return got
    finally:
        app.close()


@pytest.mark.parametrize('name', list(CASES))
def test_runtime_the_rows_say_the_grade_at_rest_and_the_fix(chromium, name):
    lang, at_rest, rows, warning = CASES[name]
    got = _shown(chromium, 'modern', lang, at_rest)
    assert [tuple(r) for r in got['rows']] == rows
    assert got['warning'] == warning
    # the key exchange rows follow, as one group
    assert got['kex_after'], got


@pytest.mark.parametrize('name', ['sqlcipher', 'plain armv7l'])
def test_runtime_the_corporate_layout_shows_the_same(chromium, name):
    lang, at_rest, rows, warning = CASES[name]
    got = _shown(chromium, 'corporate', lang, at_rest)
    assert [tuple(r) for r in got['rows']] == rows
    assert got['warning'] == warning


# every kind of sealed value left at once, each on a line of its own in the words of the language:
# the server's English reason stood in for the plaintext ones, and only when no other line was there
EVERY_KIND = {'cipher': 'AES-256-GCM', 'legacy_left': 1, 'undecryptable': 0, 'plaintext_left': 2, 'unread': 1,
              'post_quantum': False, 'reason': 'the server says it in English', 'reason_code': 'unread',
              'reason_args': {'legacy_left': 1, 'undecryptable': 0, 'plaintext_left': 2, 'unread': 1}}


@pytest.mark.parametrize('lang,standby,want', [
    ('en', False, [
        'Sealed fields: 1 value(s) still in the Fernet format (AES-128), the next start tries again to seal them with '
        'AES-256-GCM',
        'Sealed fields: 2 value(s) stored in the clear by an older version, the next start tries again to seal them '
        'with AES-256-GCM',
        'Sealed fields: 1 place(s) in the database could not be read, so what they hold is not known: the server log '
        'says why']),
    ('de', True, [
        'Versiegelte Felder: 1 Wert(e) im Fernet-Format (AES-128) in den Tabellen, die dieser Standby für seinen '
        'Active hält; die erste Synchronisierung, nachdem der Active sie versiegelt hat, bringt sie mit AES-256-GCM '
        'versiegelt',
        'Versiegelte Felder: 2 Wert(e) von einer älteren Version im Klartext in den Tabellen, die dieser Standby für '
        'seinen Active hält; die erste Synchronisierung, nachdem der Active sie versiegelt hat, bringt sie mit '
        'AES-256-GCM versiegelt',
        'Versiegelte Felder: 1 Stelle(n) in der Datenbank ließen sich nicht lesen, was dort liegt, ist also nicht '
        'bekannt: das Server-Log sagt, warum']),
])
def test_runtime_every_kind_of_value_left_has_a_line_of_its_own(chromium, lang, standby, want):
    fields = dict(EVERY_KIND, reason_args=dict(EVERY_KIND['reason_args'], standby=standby))
    got = _shown(chromium, 'modern', lang, dict(SQLCIPHER, post_quantum=False, fields=fields))
    label = 'Versiegelte Felder' if lang == 'de' else 'Sealed fields'
    rows = [tuple(r) for r in got['rows'] if r[1].startswith(label)]
    assert rows == [(YELLOW, w) for w in want]
    assert not any('the server says it in English' in r[1] for r in got['rows'])
