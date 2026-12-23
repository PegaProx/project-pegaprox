"""The OCFS2 part of docs/openapi.json says what a client has to send and what it can get back.

The generator knows paths, path parameters and permissions; the query strings and the
answers of the OCFS2 routes are written by hand, so they are held against the code here:

- GET /plan names op with every operation as a required query parameter, and every other
  value the route reads from the query string; the reads that take ?nodes= or ?wwids= name
  those too (preflight refuses without nodes);
- a route that never asks for the caller's password does not say its 401 could mean a
  wrong one, and a route without a plan digest names no plan refusal for its 409;
- the job reads take no read lock (no 409 for one) and answer 404 for a job or cluster
  that is not there;
- the generic storage delete and firewall options name the refusals an OCFS2 domain adds
  to them, with the code each answer carries;
- the writes are every POST, PUT and DELETE the OCFS2 blueprint registers, not a list kept
  here, so a route added later is held to the same rules;
- every error status a route can answer is documented: read from the handler and the
  helpers of api/ocfs2.py it calls, from the route helpers it uses, and from the refusals
  of core/ and background/ocfs2_*.py it catches.

MK Nov 2026
"""
import ast
import glob
import inspect
import json
import os
import re

import pytest

from pegaprox.api import ocfs2 as R
from pegaprox.api import plan_consent
from pegaprox.api import storage as ST
from pegaprox.api import vms as VM
from pegaprox.background import ocfs2_aio
from pegaprox.cli import gen_openapi as gen
from pegaprox.core import ocfs2_flows, ocfs2_jobs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, 'docs', 'openapi.json')
BASE = '/api/clusters/{cluster_id}/ocfs2'

# the writes this file held by hand before they were read from the route table
KNOWN_WRITES = {
    ('/domain', 'post'), ('/domain', 'delete'), ('/datastores', 'post'), ('/datastores/import', 'post'),
    ('/datastores/{storeid}', 'delete'), ('/datastores/{storeid}/mount', 'post'), ('/scripts', 'post'),
    ('/domain/options', 'put'), ('/aio-fix', 'post'),
}


@pytest.fixture(scope='module')
def paths():
    with open(SPEC, encoding='utf-8') as fh:
        return json.load(fh)['paths']


def _query(op):
    return {p['name']: p for p in op.get('parameters') or [] if p.get('in') == 'query'}


def _source(fn):
    return inspect.getsource(inspect.unwrap(fn))


def _routes(app):
    """{(openapi path, method): handler} of every rule of the OCFS2 blueprint."""
    out = {}
    for rule in app.url_map.iter_rules():
        if rule.endpoint.split('.')[0] != R.bp.name:
            continue
        path, _params = gen._split_rule(rule)
        for method in rule.methods - {'HEAD', 'OPTIONS'}:
            out[(path, method.lower())] = app.view_functions[rule.endpoint]
    return out


def _writes(app):
    return {k: fn for k, fn in _routes(app).items() if k[1] in ('post', 'put', 'patch', 'delete')}


# where the functions a route answers through live
_HELPER_MODULES = {R.__name__, plan_consent.__name__, 'pegaprox.api.helpers'}


def _reached(fn):
    """The handler and every route helper it calls, directly or through another one: the
    functions of api/ocfs2.py, api/helpers.py and api/plan_consent.py it names."""
    seen, todo = [], [inspect.unwrap(fn)]
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.append(f)
        for name in gen._code_refs(f)[0]:
            for ns in (R, plan_consent):
                g = getattr(ns, name, None)
                if inspect.isfunction(g) and g.__module__ in _HELPER_MODULES:
                    todo.append(g)
    return seen


def _said(fn):
    """The source of the handler and of every helper it reaches."""
    return '\n'.join(_source(f) for f in _reached(fn))


def test_the_plan_names_op_and_every_value_it_reads_from_the_query(paths):
    q = _query(paths[f'{BASE}/plan']['get'])
    assert q['op']['required'] is True
    assert q['op']['schema']['enum'] == list(ocfs2_flows.ops())
    read = set(re.findall(r"\ba\.get\('(\w+)'", _source(R._query_params)))
    # the two lists of a domain plan are read in a loop
    read |= set(re.findall(r"\('(\w+)', ocfs2_state\.\w+_RE", _source(R._query_params)))
    assert {'nodes', 'hb'} <= read
    assert read and read <= set(q), sorted(read - set(q))
    assert not any(p['required'] for name, p in q.items() if name != 'op')


@pytest.mark.parametrize('route,names,required', [
    ('/preflight', {'nodes', 'wwids'}, {'nodes'}),
    ('/luns', {'nodes'}, set()),
    ('/luns/{wwid}/check', {'nodes'}, set()),
])
def test_the_reads_name_the_nodes_and_luns_they_take(paths, route, names, required):
    q = _query(paths[BASE + route]['get'])
    assert set(q) == names
    assert {n for n, p in q.items() if p['required']} == required


def test_the_writes_come_from_the_route_table(api):
    have = {(path[len(BASE):], method) for path, method in _writes(api.app) if path.startswith(BASE)}
    assert KNOWN_WRITES <= have, sorted(KNOWN_WRITES - have)


def test_only_a_route_that_asks_for_the_password_says_so(api, paths):
    wrong = []
    for (route, method), fn in sorted(_writes(api.app).items()):
        said = paths[route][method]['responses']['401']['description']
        if ('password' in said.lower()) != ('_password(' in _said(fn)):
            wrong.append(f'{method.upper()} {route}: {said}')
    assert not wrong, wrong


def test_only_a_route_with_a_plan_digest_names_a_plan_refusal(api, paths):
    # such a route answers once the job holds the claim: the job reads the plan again and ends
    # failed on a changed one or on refusals, so the 202 says it and no 409 names them
    wrong = []
    for (route, method), fn in sorted(_writes(api.app).items()):
        responses = paths[route][method]['responses']
        said = responses.get('202', {}).get('description', '')
        takes_plan = '_digest_given(' in _said(fn)
        if ('reads the plan again' in said and 'changed' in said and 'refusals' in said) != takes_plan:
            wrong.append(f'{method.upper()} {route}: {said!r}')
        if {'plan_changed', 'plan_refused'} & set(re.findall(r'\w+', responses.get('409', {}).get('description', ''))):
            wrong.append(f"{method.upper()} {route} 409: {responses['409']['description']!r}")
    assert not wrong, wrong


@pytest.mark.parametrize('route', ['/jobs', '/jobs/{job_id}'])
def test_the_job_reads_answer_404_and_no_read_contention(paths, route):
    responses = paths[BASE + route]['get']['responses']
    assert '409' not in responses
    assert '404' in responses
    assert '_OneAtATime' not in _source(R.ocfs2_jobs_list) + _source(R.ocfs2_job_get)


@pytest.mark.parametrize('route,method,fn,codes', [
    ('/api/clusters/{cluster_id}/datacenter/storage/{storage_id}', 'delete', ST.delete_storage,
     {'409': 'OCFS2_DATASTORE', '503': None}),
    ('/api/clusters/{cluster_id}/datacenter/firewall/options', 'put', VM.set_firewall_options,
     {'409': 'OCFS2_FIREWALL_RULE_MISSING'}),
])
def test_the_generic_routes_name_what_an_ocfs2_domain_refuses(paths, route, method, fn, codes):
    responses = paths[route][method]['responses']
    src = _source(fn)
    for status, code in codes.items():
        # the route answers it, and the spec says so
        assert re.search(rf'\}}\),\s*{status}\b', src) and status in responses, status
        if code:
            assert code in responses[status]['description'] and f"'{code}'" in src


# --- every answer a route can give ------------------------------------------------------

_ANSWER = re.compile(r'\),\s*([45][0-9][0-9])\b')
# the refusals a route turns into its answer, by the name it catches them under
_REFUSALS = {'PlanError': ocfs2_flows.PlanError, 'Refused': ocfs2_jobs.Refused,
             'FixRefused': ocfs2_aio.FixRefused}


def _raised():
    """{refusal: statuses} of every place core/ and background/ocfs2_*.py make one; a status
    passed on from another refusal (e.status) counts where that one is made."""
    found = {name: set() for name in _REFUSALS}
    files = sorted(glob.glob(os.path.join(ROOT, 'pegaprox', 'core', 'ocfs2_*.py'))
                   + glob.glob(os.path.join(ROOT, 'pegaprox', 'background', 'ocfs2_*.py')))
    assert len(files) >= 8
    for path in files:
        with open(path, encoding='utf-8') as fh:
            tree = ast.parse(fh.read())
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, 'id', None)
            if name not in found:
                continue
            given = [k.value for k in node.keywords if k.arg == 'status'] + node.args[1:2]
            if not given:
                found[name].add(str(inspect.signature(_REFUSALS[name].__init__).parameters['status'].default))
            elif isinstance(given[0], ast.Constant) and isinstance(given[0].value, int):
                found[name].add(str(given[0].value))
    return found


def _answers(fn, raised):
    reached = _reached(fn)
    out = set()
    for f in reached:
        out.update(_ANSWER.findall(_source(f)))
    names = set().union(*(gen._code_refs(f)[0] for f in reached))
    for refusal, statuses in raised.items():
        if refusal in names:
            out |= statuses
    return out


def test_every_answer_a_route_can_give_is_documented(api):
    raised = _raised()
    # the collection itself, on routes whose answers are known
    assert {'400', '500'} <= raised['PlanError'] and {'403', '409', '500', '503'} <= raised['Refused']
    assert _answers(R.ocfs2_luns, raised) >= {'400', '403', '404', '409', '500', '502', '503'}
    assert _answers(R.ocfs2_domain_create, raised) >= {'401', '429', '409', '500'}
    assert '404' in _answers(R.ocfs2_aio_fix, raised)
    doc = gen.build(api.app)
    routes = _routes(api.app)
    assert len(routes) >= 17
    missing = []
    for (route, method), fn in sorted(routes.items()):
        documented = set(doc[route][method]['responses'])
        gap = sorted(_answers(fn, raised) - documented)
        if gap:
            missing.append(f"{method.upper()} {route}: {', '.join(gap)}")
    assert not missing, ('answers a route gives that the description leaves out - add them in '
                         'pegaprox/api/ocfs2_openapi.py and regenerate: ' + '; '.join(missing))


def test_the_plan_names_every_value_an_op_module_reads_from_the_query(paths):
    q = _query(paths[f'{BASE}/plan']['get'])
    read = set()
    for op in ocfs2_flows.ops():
        fn = ocfs2_flows.params_of(op)
        if fn is not None:
            read |= set(re.findall(r"\bargs\.get\('(\w+)'", _source(fn)))
    assert {'storeid', 'mode', 'slots'} <= read
    assert read <= set(q), sorted(read - set(q))
