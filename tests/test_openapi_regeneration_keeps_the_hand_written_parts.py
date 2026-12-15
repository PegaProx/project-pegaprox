"""docs/openapi.json keeps what the route table cannot say about the OCFS2 routes, through
every regeneration.

The query strings, bodies and answers of those routes live in pegaprox/api/ocfs2_openapi.py,
and the generator puts them on the operations it derives. The committed file and the
description an instance serves (GET /api/pegaprox/openapi.json) are therefore one document:

- every OCFS2 path, and every other path a part describes, is in the committed file exactly
  as the generator writes it now: an edit by hand to the JSON, or a part changed without
  regenerating, turns this red;
- every part describes an operation a route serves; one that does not is left out with a
  warning, the document still builds;
- a part sets the query, the body, the answers and the description and nothing else: not
  who may call the route, not where a parameter sits, and no route twice;
- the served description carries the parts; a broken part costs it those parts and nothing
  more, while the generator refuses to write a file with one.

MK Dec 2026
"""
import json
import os
import re
import sys
import types

import pytest

import pegaprox.app
from pegaprox.api import ocfs2_openapi
from pegaprox.cli import gen_openapi as gen
from pegaprox.cli.gen_openapi import build, hand_written_parts
from pegaprox.core import ocfs2_flows

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, 'docs', 'openapi.json')
ROUTE = '/api/pegaprox/openapi.json'
BASE = ocfs2_openapi.BASE
EXTRA = 'pp_test_openapi_parts'


@pytest.fixture(scope='module')
def committed():
    with open(SPEC, encoding='utf-8') as fh:
        return json.load(fh)


@pytest.fixture
def fresh():
    """Forget the description an earlier test had built and served."""
    import pegaprox.api.settings as st
    st._openapi_doc.clear()
    yield
    st._openapi_doc.clear()


def _extra(monkeypatch, described):
    """One more module of parts next to the OCFS2 one."""
    mod = types.ModuleType(EXTRA)
    mod.parts = lambda: described
    monkeypatch.setitem(sys.modules, EXTRA, mod)
    monkeypatch.setattr(gen, '_HAND_WRITTEN', gen._HAND_WRITTEN + (EXTRA,))


def _wanted(live):
    return sorted({p for p in live if '/ocfs2' in p} | {p for p, _m in hand_written_parts()})


def _stale(parts, live):
    return sorted(k for k in parts if k[1] not in live.get(k[0], {}))


def test_the_committed_ocfs2_parts_are_what_the_generator_writes(api, committed):
    live = build(api.app)
    wanted = _wanted(live)
    assert {ocfs2_openapi.STORAGE, ocfs2_openapi.FIREWALL_OPTIONS} <= set(wanted)
    assert len([p for p in wanted if p.startswith(BASE)]) >= 16
    drift = [p for p in wanted if live.get(p) != committed['paths'].get(p)]
    assert not drift, (f'{len(drift)} path(s) of docs/openapi.json are not what the generator writes, '
                       f'e.g. {drift[:4]} - change pegaprox/api/ocfs2_openapi.py, never the JSON, and run '
                       f'python -m pegaprox.cli.gen_openapi -o docs/openapi.json')


def test_the_parts_reach_the_document(api):
    """Not only equal to the file: the body, the query and the answers are on the operations."""
    live = build(api.app)
    create = live[f'{BASE}/datastores']['post']
    assert create['requestBody']['required'] is True
    assert 'typed' in create['requestBody']['content']['application/json']['schema']['required']
    assert create['responses']['429']['description'] == ocfs2_openapi._TOO_MANY_429
    # the path parameter stays first, the query follows
    check = live[f'{BASE}/luns/{{wwid}}/check']['get']['parameters']
    assert [(p['name'], p['in']) for p in check] == [('cluster_id', 'path'), ('wwid', 'path'), ('nodes', 'query')]
    assert list(live[f'{BASE}/luns']['get']['responses']) == sorted(live[f'{BASE}/luns']['get']['responses'])
    # a DELETE gets the body its handler reads, the generator gives it none of its own
    assert live[f'{BASE}/domain']['delete']['requestBody']['content']['application/json']['schema'][
        'required'] == ['digest', 'password']
    # and what the route table decides is still the route table's
    assert create['x-pegaprox-permissions'] == ['cluster.admin', 'storage.create']


def test_every_hand_written_part_belongs_to_a_live_operation(api):
    live = build(api.app)
    parts = hand_written_parts()
    assert len(parts) >= 19
    assert not _stale(parts, live)
    nowhere = (f'{BASE}/nowhere', 'get')
    assert _stale({**parts, nowhere: {'description': 'x'}}, live) == [nowhere]


def test_a_part_for_no_route_is_left_out_with_a_warning(api, monkeypatch, caplog):
    _extra(monkeypatch, {(f'{BASE}/nowhere', 'get'): {'responses': {'418': 'Never answered'}},
                         (ROUTE, 'get'): {'responses': {'418': 'Applied'}}})
    with caplog.at_level('WARNING', logger=gen.__name__):
        live = build(api.app)
    assert f'{BASE}/nowhere' not in live
    assert live[ROUTE]['get']['responses']['418'] == {'description': 'Applied'}
    assert f'GET {BASE}/nowhere' in caplog.text


@pytest.mark.parametrize('key,part', [
    ((ROUTE, 'get'), {'x-pegaprox-permissions': ['cluster.admin']}),
    ((ROUTE, 'get'), {'security': []}),
    ((ROUTE, 'get'), {'x-pegaprox-auth': 'public'}),
    ((ROUTE, 'get'), {'query': [{'name': 'cluster_id', 'in': 'path', 'schema': {'type': 'string'}}]}),
    ((ROUTE, 'get'), {'query': [{'required': True}]}),
    ((ROUTE, 'get'), {'responses': {'ok': 'Success'}}),
    ((ROUTE, 'get'), {'responses': {'403': ''}}),
    ((ROUTE, 'get'), {'responses': [['403', 'Denied']]}),
    ((ROUTE, 'get'), {'description': ['not', 'a', 'text']}),
    ((ROUTE, 'get'), {}),
    ((ROUTE, 'GET'), {'description': 'upper case method'}),
    (('api/pegaprox/openapi.json', 'get'), {'description': 'no leading slash'}),
    (ROUTE, {'description': 'not keyed by path and method'}),
    ((ROUTE, 'get'), {'query': [{'name': 'members'}]}),
    ((ROUTE, 'get'), {'query': [{'name': 'members', 'schema': {'type': 'string'}},
                                {'name': 'members', 'schema': {'type': 'integer'}}]}),
], ids=['permissions', 'security', 'auth', 'query-in', 'query-name', 'status', 'empty-text', 'answers-list',
        'description-type', 'empty', 'method-case', 'path', 'key', 'query-no-schema', 'query-twice'])
def test_a_part_cannot_set_what_the_route_table_decides(monkeypatch, key, part):
    _extra(monkeypatch, {key: part})
    with pytest.raises(ValueError):
        hand_written_parts()


def test_no_route_is_described_twice(monkeypatch):
    _extra(monkeypatch, {(f'{BASE}/plan', 'get'): {'description': 'a second one'}})
    with pytest.raises(ValueError, match='another module'):
        hand_written_parts()


def test_nor_twice_inside_the_module(monkeypatch):
    again = next(iter(ocfs2_openapi._reads()))
    monkeypatch.setattr(ocfs2_openapi, '_jobs', lambda: {again: {'description': 'again'}})
    with pytest.raises(ValueError, match='described twice'):
        ocfs2_openapi.parts()


def test_the_served_description_carries_the_parts(api, seed, fresh, committed):
    r = api.as_user(seed.user('ada', role='admin')).get(ROUTE)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    doc = r.get_json()['paths']
    op = {p['name']: p for p in doc[f'{BASE}/plan']['get']['parameters']}['op']
    assert op['in'] == 'query' and op['required'] is True
    assert op['schema']['enum'] == list(ocfs2_flows.ops())
    body = doc[f'{BASE}/datastores']['post']['requestBody']['content']['application/json']['schema']
    assert 'typed' in body['properties']
    for path in _wanted(build(api.app)):
        assert doc[path] == committed['paths'][path], path


def test_a_broken_part_costs_the_served_description_only_its_parts(api, seed, fresh, monkeypatch, caplog):
    _extra(monkeypatch, {(ROUTE, 'get'): {'security': []}})
    with caplog.at_level('ERROR', logger=gen.__name__):
        r = api.as_user(seed.user('ada', role='admin')).get(ROUTE)
    assert r.status_code == 200
    doc = r.get_json()['paths']
    assert len(doc) > 500 and f'{BASE}/plan' in doc
    # the generic body, as the route table alone describes it
    assert doc[f'{BASE}/datastores']['post']['requestBody']['content']['application/json']['schema'] == \
        {'type': 'object'}
    assert 'hand-written parts left out' in caplog.text


def test_the_generator_refuses_to_write_with_a_broken_part(api, monkeypatch, tmp_path):
    monkeypatch.setattr(pegaprox.app, 'create_app', lambda: api.app)
    _extra(monkeypatch, {(ROUTE, 'get'): {'x-pegaprox-roles': []}})
    out = tmp_path / 'openapi.json'
    with pytest.raises(ValueError):
        gen.main(['-o', str(out)])
    assert not out.exists()


def test_the_generator_refuses_to_write_with_a_part_for_no_route(api, monkeypatch, tmp_path):
    """MK Dec 2026 - the served description leaves it out with a warning; the file would have
    gone out without it while the count said it was in."""
    monkeypatch.setattr(pegaprox.app, 'create_app', lambda: api.app)
    _extra(monkeypatch, {(f'{BASE}/nowhere', 'get'): {'description': 'a route that was renamed'}})
    out = tmp_path / 'openapi.json'
    with pytest.raises(ValueError, match='nothing serves'):
        gen.main(['-o', str(out)])
    assert not out.exists()


def test_a_query_parameter_may_share_its_name_with_a_path_parameter(monkeypatch):
    _extra(monkeypatch, {('/api/clusters/{cluster_id}/pp-test', 'get'): {
        'query': [{'name': 'cluster_id', 'schema': {'type': 'string'}}]}})
    assert ('/api/clusters/{cluster_id}/pp-test', 'get') in hand_written_parts()


def test_the_generator_writes_the_parts_and_reports_in_english(api, monkeypatch, tmp_path, capsys, committed):
    monkeypatch.setattr(pegaprox.app, 'create_app', lambda: api.app)
    out = tmp_path / 'openapi.json'
    assert gen.main(['-o', str(out)]) == 0
    written = json.loads(out.read_text(encoding='utf-8'))['paths']
    for path in _wanted(build(api.app)):
        assert written[path] == committed['paths'][path], path
    said = capsys.readouterr().out
    assert re.search(r'\d+ paths, \d+ operations, \d+ naming a permission or role, \d+ with hand-written parts',
                     said), said
    assert not re.search(r'Pfade|Operationen|Rechte|Authentifizierung', said)


def test_what_the_generator_points_to_exists():
    named = set(re.findall(r'docs/[\w.-]+\.md', gen.__doc__ + ocfs2_openapi.__doc__))
    assert 'docs/openapi.md' in named
    for doc in named:
        assert os.path.exists(os.path.join(ROOT, doc)), doc
    with open(os.path.join(ROOT, 'docs', 'openapi.md'), encoding='utf-8') as fh:
        guide = fh.read()
    assert re.search(r'^## Hand-written parts$', guide, re.M)
    assert 'pegaprox/api/ocfs2_openapi.py' in guide
