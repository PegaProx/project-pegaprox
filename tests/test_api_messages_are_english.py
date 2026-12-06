"""The texts the API sends back in 'message', 'error' and 'warning' are English: the UI
translates on its side, and scripts reading the API should not get one German line among
English ones."""

import ast
import pathlib
import re

API = pathlib.Path(__file__).resolve().parent.parent / 'pegaprox' / 'api'
KEYS = {'message', 'error', 'warning'}
GERMAN = re.compile(r'[äöüÄÖÜß]|\b(erstellt|gestartet|gelöscht|geloescht|aktiviert|deaktiviert|gespeichert|'
                    r'fehlgeschlagen|wurde|nicht|Platzsparend\w*|erfolgreich)\b')


def _texts(node):
    """The literal parts of a str constant or an f-string."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        yield node.value
    elif isinstance(node, ast.JoinedStr):
        for part in node.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                yield part.value


def _api_messages():
    for path in sorted(API.glob('*.py')):
        tree = ast.parse(path.read_text(encoding='utf-8'))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Dict):
                continue
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value in KEYS:
                    for text in _texts(v):
                        yield path.name, node.lineno, text
        # result.get('message', '<default>') hands its default on as the message
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'get' \
                    and len(node.args) == 2 and isinstance(node.args[0], ast.Constant) and node.args[0].value in KEYS:
                for text in _texts(node.args[1]):
                    yield path.name, node.lineno, text


def test_the_api_answers_in_english():
    german = [f'{f}:{line}: {text!r}' for f, line, text in _api_messages() if GERMAN.search(text)]
    assert not german, 'German texts in API answers:\n' + '\n'.join(german)


def test_the_scan_sees_the_snapshot_answer():
    # the scan must reach the f-string of the snapshot route, or the test above proves nothing
    assert any(f == 'vms.py' and 'Snapshot ' in text for f, _line, text in _api_messages())
