"""Every `id -u` PegaProx sends over SSH has a deadline.

Without one, a node that takes the login and never answers (a ~/.bashrc that waits for
input, a hung NFS home) holds the caller forever: a node update or PBS update task stays
"running" and a node action request never returns.

MK Nov 2026
"""
import ast
import pathlib

ROOT = pathlib.Path(__file__).resolve().parent.parent / 'pegaprox'


def _uid_calls():
    for path in sorted(ROOT.rglob('*.py')):
        if path.name.startswith('.'):
            continue
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == 'exec_command' and node.args
                    and isinstance(node.args[0], ast.Constant) and node.args[0].value == 'id -u'):
                yield path.relative_to(ROOT.parent), node


def test_there_are_uid_checks_to_look_at():
    assert len(list(_uid_calls())) >= 5


def test_each_one_passes_a_timeout():
    missing = []
    for path, node in _uid_calls():
        kw = {k.arg: k.value for k in node.keywords}
        t = kw.get('timeout')
        if t is None or (isinstance(t, ast.Constant) and t.value is None):
            missing.append(f'{path}:{node.lineno}')
    assert missing == []
