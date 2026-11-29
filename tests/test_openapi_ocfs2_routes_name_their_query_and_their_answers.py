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
  to them, with the code each answer carries.

MK Nov 2026
"""
import inspect
import json
import os
import re

import pytest

from pegaprox.api import ocfs2 as R
from pegaprox.api import storage as ST
from pegaprox.api import vms as VM
from pegaprox.core import ocfs2_flows

SPEC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs', 'openapi.json')
BASE = '/api/clusters/{cluster_id}/ocfs2'

# route in the spec: the handler that serves it
WRITES = {
    ('/domain', 'post'): R.ocfs2_domain_create,
    ('/domain', 'delete'): R.ocfs2_domain_delete,
    ('/datastores', 'post'): R.ocfs2_datastore_create,
    ('/datastores/import', 'post'): R.ocfs2_datastore_import,
    ('/datastores/{storeid}', 'delete'): R.ocfs2_datastore_delete,
    ('/datastores/{storeid}/mount', 'post'): R.ocfs2_datastore_mount,
    ('/scripts', 'post'): R.ocfs2_scripts_update,
    ('/domain/options', 'put'): R.ocfs2_domain_options,
    ('/aio-fix', 'post'): R.ocfs2_aio_fix,
}


@pytest.fixture(scope='module')
def paths():
    with open(SPEC, encoding='utf-8') as fh:
        return json.load(fh)['paths']


def _query(op):
    return {p['name']: p for p in op.get('parameters') or [] if p.get('in') == 'query'}


def _source(fn):
    return inspect.getsource(inspect.unwrap(fn))


def test_the_plan_names_op_and_every_value_it_reads_from_the_query(paths):
    q = _query(paths[f'{BASE}/plan']['get'])
    assert q['op']['required'] is True
    assert q['op']['schema']['enum'] == list(ocfs2_flows.OPS)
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


@pytest.mark.parametrize('route,method', sorted(WRITES))
def test_only_a_route_that_asks_for_the_password_says_so(paths, route, method):
    src = _source(WRITES[(route, method)])
    said = paths[BASE + route][method]['responses']['401']['description']
    assert ('password' in said.lower()) == ('_password(' in src), said


@pytest.mark.parametrize('route,method', sorted(WRITES))
def test_only_a_route_with_a_plan_digest_names_a_plan_refusal(paths, route, method):
    src = _source(WRITES[(route, method)])
    said = paths[BASE + route][method]['responses']['409']['description']
    takes_plan = '_digest_given(' in src
    assert ('plan_changed' in said) == takes_plan and ('plan_refused' in said) == takes_plan, said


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
