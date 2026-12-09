"""The permission table of docs/ocfs2.md is the route table: one row per OCFS2 route, with
the permissions or the role it demands and whether it wants the caller's password. A route
added or a permission changed turns this red until the guide says so.

MK Dec 2026
"""
import ast
import inspect
import os
import re
import textwrap

import pytest

from pegaprox.api import ocfs2 as api_ocfs2
from pegaprox.cli.gen_openapi import _split_rule, build

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWITCH_ROW = '`POST /api/settings/server` with an `ocfs2_*` key'


def _guide():
    with open(os.path.join(ROOT, 'docs', 'ocfs2.md'), encoding='utf-8') as fh:
        return fh.read()


def _rows(text):
    m = re.search(r'<!-- permissions -->\n(.*?)\n<!-- /permissions -->', text, re.S)
    assert m
    lines = [ln for ln in m.group(1).splitlines() if ln.startswith('|')]
    out = {}
    for ln in lines[2:]:
        cells = [c.strip() for c in ln.strip().strip('|').split(' | ')]
        assert cells[0] not in out, cells[0]
        out[cells[0]] = cells[1:]
    return out


def _body(src):
    """The lines of a function's body, dedented to four spaces for its first level."""
    lines = textwrap.dedent(src).splitlines()
    start = next(i for i, ln in enumerate(lines) if ln.startswith('def '))
    return lines[start + 1:]


def password_helpers(module_src):
    """The helpers of the module that always ask for the password: a _password( call at the
    first level of their body."""
    tree = ast.parse(module_src)
    out = set()
    for fn in tree.body:
        if isinstance(fn, ast.FunctionDef) and fn.name != '_password' and not fn.decorator_list:
            body = _body(ast.get_source_segment(module_src, fn))
            if any(re.match(r'^    \S', ln) and '_password(' in ln for ln in body):
                out.add(fn.name)
    return out


def password_cell(handler_src, helpers):
    """'yes' when the handler always asks (itself or through a helper), 'only' when it asks on
    one branch, 'no' when it never does."""
    calls = [re.compile(r'(?<![A-Za-z0-9_])' + re.escape(n) + r'\(') for n in ('_password', *sorted(helpers))]
    seen = 'no'
    for ln in _body(handler_src):
        if any(c.search(ln) for c in calls):
            if re.match(r'^    \S', ln):
                return 'yes'
            seen = 'only'
    return seen


def _ocfs2_ops(app):
    """{'METHOD /path': (needs, handler)} of every OCFS2 route."""
    by_path = {}
    for rule in app.url_map.iter_rules():
        path, _params = _split_rule(rule)
        for method in rule.methods - {'HEAD', 'OPTIONS'}:
            by_path[(path, method.lower())] = app.view_functions[rule.endpoint]
    out = {}
    for path, methods in build(app).items():
        if '/ocfs2' not in path:
            continue
        for method, op in methods.items():
            roles = op.get('x-pegaprox-roles') or []
            perms = op.get('x-pegaprox-permissions') or []
            needs = 'Admin role' if roles == ['admin'] else ', '.join(sorted(perms))
            out[f'`{method.upper()} {path}`'] = (needs, by_path[(path, method)])
    return out


@pytest.fixture(scope='module')
def helpers():
    return password_helpers(inspect.getsource(api_ocfs2))


def test_every_ocfs2_route_has_its_row_and_nothing_else(api):
    rows = _rows(_guide())
    ops = _ocfs2_ops(api.app)
    assert len(ops) >= 40
    assert sorted(set(rows) - {SWITCH_ROW}) == sorted(ops)


def test_each_row_needs_what_the_route_demands(api, helpers):
    rows = _rows(_guide())
    for op, (needs, fn) in sorted(_ocfs2_ops(api.app).items()):
        assert rows[op][0] == needs, op
        want = password_cell(inspect.getsource(inspect.unwrap(fn)), helpers)
        cell = rows[op][1]
        assert {'yes': cell == 'yes', 'no': cell == 'no', 'only': cell.startswith('only ')}[want], (op, cell, want)


def test_the_password_reading_tells_the_three_cases_apart():
    helpers = password_helpers('def _password(data, action):\n    return None\n\n\n'
                               'def _start_it(data):\n    bad = _password(data, "x")\n    return bad\n')
    assert helpers == {'_start_it'}
    always = 'def a(x):\n    bad = _digest_given(x) or _password(x, "y")\n    return bad\n'
    branch = 'def b(x):\n    if x.get("release"):\n        bad = _password(x, "y")\n    return 1\n'
    helper = 'def c(x):\n    return _start_it(x)\n'
    never = 'def d(x):\n    return _start(x)\n'
    assert [password_cell(s, helpers) for s in (always, branch, helper, never)] == ['yes', 'only', 'yes', 'no']


def test_the_switch_row_names_the_refusal_the_settings_give():
    row = _rows(_guide())[SWITCH_ROW]
    assert row[0] == 'Admin role, no tenant and no cluster limit' and row[1] == 'no'
    assert '`OCFS2_ADMIN_ONLY`' in row[2]
    from pegaprox.api import settings
    src = inspect.getsource(settings._refuse_ocfs2_switch)
    assert "'OCFS2_ADMIN_ONLY'" in src and '403' in src
