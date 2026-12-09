"""The key exchange lines of Settings > Server (settings_modal.js) for each answer of the server.

post_quantum null was only ever the reverse proxy in front, and the settings said "up to the
reverse proxy" for every null. The server now also answers null where it cannot read the
OpenSSL configuration the way OpenSSL does (reason_code groups_unknown): that one reads as
"cannot be told" with its reason, and the proxy one stays as it was.

The block of the built bundle runs in node with React.createElement and t() stood in for.
MK Dec 2026
"""
import json
import os
import shutil
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
START = 'serverSettings.key_exchange&&(()=>{'
END = '})(),serverSettings.ssl_enabled&&'

UNKNOWN = {'post_quantum': None, 'group': None, 'library': 'OpenSSL 3.5.6 7 Apr 2026',
           'reason': 'whether /etc/ssl/openssl.cnf keeps X25519MLKEM768 cannot be told: $x has no value there',
           'reason_code': 'groups_unknown', 'reason_args': {'file': '/etc/ssl/openssl.cnf'}}
PROXY = {'post_quantum': None, 'group': None, 'library': None, 'reason': 'a reverse proxy in front serves HTTPS',
         'reason_code': 'proxy', 'reason_args': {}}
PQ = {'post_quantum': True, 'group': 'X25519MLKEM768', 'library': 'OpenSSL 3.5.6 7 Apr 2026', 'reason': '',
      'reason_code': '', 'reason_args': {}}
SSH = {'post_quantum': True, 'method': 'mlkem768x25519-sha256', 'reason': '', 'reason_code': '', 'reason_args': {}}


def _lines(status):
    """The text of each line the block shows, with the translation keys as their text"""
    if not shutil.which('node'):
        pytest.skip('needs node')
    with open(os.path.join(ROOT, 'web', 'index.html'), encoding='utf-8') as fh:
        page = fh.read()
    i = page.index(START) + len('serverSettings.key_exchange&&')
    block = page[i:page.index(END, i) + len('})()')]
    code = ('const React = {createElement: (type, props, ...kids) => ({type, props, kids})};\n'
            'const t = k => k;\n'
            f'const serverSettings = {{key_exchange: {json.dumps(status)}}};\n'
            'const text = n => n == null || n === false ? "" : typeof n !== "object" ? String(n)\n'
            '    : Array.isArray(n) ? n.map(text).join("") : n.kids.map(text).join("");\n'
            f'const root = {block};\n'
            'const rows = root.kids.flat().filter(n => n && typeof n === "object");\n'
            'process.stdout.write(JSON.stringify(rows.map(text)));\n')
    run = subprocess.run(['node', '-'], input=code, capture_output=True, text=True, timeout=60)
    assert run.returncode == 0, run.stderr[-2000:]
    return json.loads(run.stdout)


def test_a_configuration_that_cannot_be_read_says_so_and_names_the_file():
    lines = _lines({'https': UNKNOWN, 'https_out': UNKNOWN, 'ssh': SSH})
    https = [ln for ln in lines if ln.startswith('kexHttps:')]
    assert https == ['kexHttps: kexUnknown (kexWhyGroupsUnknown)'], lines
    assert not any('kexByProxy' in ln or 'kexHttpsOut' in ln for ln in lines), lines


def test_the_reverse_proxy_in_front_still_reads_as_the_proxy():
    lines = _lines({'https': PROXY, 'https_out': PQ, 'ssh': SSH})
    assert 'kexHttps: kexByProxy' in lines, lines
    assert 'kexHttpsOut: kexPostQuantum (X25519MLKEM768)' in lines, lines


def test_behind_a_proxy_a_configuration_that_cannot_be_read_says_so_for_the_https_to_the_nodes():
    lines = _lines({'https': PROXY, 'https_out': UNKNOWN, 'ssh': SSH})
    assert 'kexHttps: kexByProxy' in lines and 'kexHttpsOut: kexUnknown (kexWhyGroupsUnknown)' in lines, lines
