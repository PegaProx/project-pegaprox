"""Discover a cross-cluster EVPN fabric and adopt it, stage 1 of #1194 (api/multi_sdn_adopt.py).

GET /api/multi-sdn/discover reads the EVPN controllers, zones, vnets and subnets of the
clusters the caller may read whole and groups what is on two clusters or more, side by side.
POST /api/multi-sdn/adopt writes the record of such a span and nothing on a cluster; what is
each member's own (exit nodes, peers) and the zone's (gateway MAC, MTU) is kept as a snapshot,
and api/multi_sdn.py builds a missing zone or controller from it and reports its drift.

MK Dec 2026
"""
import copy
import json
import pytest
import re
import types
from unittest.mock import MagicMock

from flask import jsonify

from pegaprox.api import multi_sdn as msdn


class _Missing:
    """Stands in for the module in a tree without it: a test fails at what it looks at."""

    def __getattr__(self, name):
        raise AssertionError('pegaprox/api/multi_sdn_adopt.py is missing')


try:
    from pegaprox.api import multi_sdn_adopt as adopt
except ImportError:
    adopt = _Missing()

DISCOVER, ADOPT = '/api/multi-sdn/discover', '/api/multi-sdn/adopt'
MAC = '02:00:00:00:00:01'


def _resp(status, data):
    r = MagicMock()
    r.status_code, r.text = status, ''
    r.json.return_value = {'data': data}
    return r


def fabric(**over):
    """A fabric as clusters hold it when they agree: controller 'fabric' (ASN 65000, two
    peers), zone 'z1' (VRF-VXLAN 101000, gateway MAC, MTU 1500, one exit node), vnet 'v10'
    (tag 100100, alias, one subnet with a gateway and SNAT)."""
    s = {
        'controllers': [{'controller': 'fabric', 'type': 'evpn', 'asn': '65000', 'peers': '10.0.0.1,10.0.0.2'}],
        'zones': [{'zone': 'z1', 'type': 'evpn', 'controller': 'fabric', 'vrf-vxlan': '101000', 'mac': MAC,
                   'mtu': '1500', 'exitnodes': 'pve1'}],
        'vnets': [{'vnet': 'v10', 'zone': 'z1', 'tag': '100100', 'alias': 'tenant a'}],
        'subnets': {'v10': [{'subnet': 'z1-10.10.0.0-24', 'type': 'subnet', 'cidr': '10.10.0.0/24',
                             'gateway': '10.10.0.1', 'snat': 1}]},
    }
    s.update(over)
    return s


class Fake:
    """A Proxmox VE cluster that answers the SDN reads from `s` and notes every write."""
    cluster_type = 'proxmox'

    def __init__(self, cid, s, connected=True, installed=True):
        self.cid, self.s, self.is_connected, self.installed = cid, s, connected, installed
        self.config, self.host, self.api_port = types.SimpleNamespace(name=cid), cid + '.example.org', 8006
        self.reads, self.writes = [], []

    def _api_get(self, url, **kw):
        path = url.split('/cluster/sdn', 1)[1]
        self.reads.append(path)
        if not self.installed:
            return _resp(501, None)          # SDN is not installed on this cluster
        if path in ('/controllers', '/zones', '/vnets'):
            return _resp(200, self.s.get(path[1:], []))
        found = re.fullmatch(r'/vnets/([A-Za-z0-9]+)/subnets', path)
        if found:
            under = self.s.get('subnets', {}).get(found.group(1))
            return _resp(200, under) if under is not None else _resp(500, None)
        return _resp(404, None)

    def _write(self, method):
        def sent(url, **kw):
            self.writes.append((method, url.split('/cluster/sdn', 1)[1], kw.get('data')))
            return _resp(200, None)
        return sent

    _api_post = property(lambda self: self._write('POST'))
    _api_put = property(lambda self: self._write('PUT'))
    _api_delete = property(lambda self: self._write('DELETE'))


def _clusters(api, **clusters):
    """{cluster id: (what it holds, connected)} in cluster_managers."""
    fakes = {}
    for cid, held in clusters.items():
        fakes[cid] = api.set_manager(cid, Fake(cid, *held))
    return fakes


def _one(s, connected=True, installed=True):
    return (s, connected, installed)


def _views(*held):
    """What _group takes: a view per cluster, as _view() makes it of what a cluster answered."""
    return {f'c{i}': adopt._view(s) for i, s in enumerate(held, 1)}


ADOPTED = {
    'name': 'v10', 'zone': 'z1', 'controller': 'fabric', 'alias': 'tenant a', 'vni': 100100,
    'asn': 65000, 'vrf_vxlan': 101000, 'peers': ['10.0.0.1', '10.0.0.2'],
    'subnets': [{'cidr': '10.10.0.0/24', 'gateway': '10.10.0.1', 'snat': True}],
    'member_clusters': ['c1', 'c2'],
    'zone_options': {'mac': MAC, 'mtu': '1500'},
    'members': {'c1': {'exitnodes': ['pve1'], 'peers': ['10.0.0.1', '10.0.0.2']},
                'c2': {'exitnodes': ['pve2'], 'peers': ['10.0.0.3']}},
    'adopted': {'at': '2026-12-04T20:00:00', 'by': 'root'},
}


# --- the grouping, with nothing asked ------------------------------------------------------

def test_what_two_clusters_hold_alike_is_one_span_that_can_be_adopted():
    """Exit nodes and peers are each member's own and keep it in the answer; all the rest
    is one span."""
    other = fabric(subnets={'v10': [{'cidr': '10.10.0.0/24', 'gateway': '10.10.0.1', 'snat': 1}]})
    other['zones'][0]['exitnodes'] = 'pve2'
    other['controllers'][0]['peers'] = '10.0.0.3'
    found = adopt._group(_views(fabric(), other), {})
    assert (found['conflicts'], found['local_only'], found['zones_without_vnet']) == ([], [], [])
    assert len(found['spans']) == 1
    span = found['spans'][0]
    assert (span['vnet'], span['zone'], span['controller'], span['asn'], span['vrf_vxlan'], span['tag']) == \
        ('v10', 'z1', 'fabric', 65000, 101000, 100100)
    assert span['clusters'] == ['c1', 'c2'] and span['adoptable'] is True and span['mismatches'] == []
    assert span['alias'] == 'tenant a' and span['managed'] is False
    assert span['subnets'] == [{'cidr': '10.10.0.0/24', 'gateway': '10.10.0.1', 'snat': True}]
    assert span['per_cluster']['c1']['exitnodes'] == ['pve1'] and span['per_cluster']['c2']['exitnodes'] == ['pve2']
    assert span['per_cluster']['c2']['peers'] == ['10.0.0.3'] and span['per_cluster']['c1']['mac'] == MAC


def test_the_gateway_mac_and_the_mtu_differ_and_refuse_the_span():
    """The gateway MAC and the MTU must be the same everywhere: a difference is said as a
    warning in the preview and refuses the adoption."""
    for field, value in (('mac', '02:00:00:00:00:02'), ('mtu', '1400'), ('mac', '')):
        other = fabric()
        other['zones'][0][field] = value
        span = adopt._group(_views(fabric(), other), {})['spans'][0]
        assert span['adoptable'] is False, (field, value)
        assert [m['field'] for m in span['mismatches']] == [field], span['mismatches']
        assert span['mismatches'][0]['values'] == {'c1': str(fabric()['zones'][0][field]), 'c2': value}
    # the subnets and the alias must be the same everywhere too
    for change in (lambda s: s['subnets']['v10'][0].update(gateway='10.10.0.254'),
                   lambda s: s['subnets']['v10'].append({'cidr': '10.10.1.0/24'}),
                   lambda s: s['subnets']['v10'][0].pop('snat'),
                   lambda s: s['vnets'][0].update(alias='tenant b')):
        other = fabric()
        change(other)
        span = adopt._group(_views(fabric(), other), {})['spans'][0]
        assert span['adoptable'] is False and len(span['mismatches']) == 1, span['mismatches']


def test_two_tags_on_one_vnet_id_are_a_conflict():
    other = fabric()
    other['vnets'][0]['tag'] = '100101'
    found = adopt._group(_views(fabric(), other), {})
    assert found['conflicts'] == [{'vnet': 'v10', 'zone': 'z1', 'clusters': ['c1', 'c2'],
                                   'tags': {'c1': '100100', 'c2': '100101'}}], found['conflicts']
    assert found['spans'][0]['adoptable'] is False


def test_a_vnet_id_in_two_fabrics_is_a_conflict():
    """The same vnet id in another fabric on other clusters: two spans of one name, not
    one. Each says where the other is, and neither can be adopted as it is."""
    far_zone = {'zone': 'z9', 'type': 'evpn', 'controller': 'fabric', 'vrf-vxlan': '109000', 'mac': MAC,
                'mtu': '1500', 'exitnodes': 'pve1'}
    far = fabric(zones=[far_zone])
    far['vnets'][0]['zone'] = 'z9'
    far['subnets']['v10'][0]['subnet'] = 'z9-10.10.0.0-24'
    found = adopt._group(_views(fabric(), fabric(), far, far), {})
    assert [(s['vnet'], s['zone']) for s in found['spans']] == [('v10', 'z1'), ('v10', 'z9')]
    assert [s['adoptable'] for s in found['spans']] == [False, False]
    assert (found['spans'][0]['elsewhere'], found['spans'][1]['elsewhere']) == ({'c3': 'z9', 'c4': 'z9'},
                                                                              {'c1': 'z1', 'c2': 'z1'})
    assert found['conflicts'] == [{'vnet': 'v10', 'zones': ['z1', 'z9'], 'clusters': ['c1', 'c2', 'c3', 'c4'],
                                   'elsewhere': {'z1': ['c1', 'c2'], 'z9': ['c3', 'c4']}}]


def test_a_vnet_on_one_cluster_alone_is_local_and_a_zone_without_one_is_said():
    """Three clusters share the fabric; a vnet on one of them alone is local; a zone they
    share with no vnet on two of them is said without one."""
    second_zone = {'zone': 'z2', 'type': 'evpn', 'controller': 'fabric', 'vrf-vxlan': '102000'}
    def with_z2(s):
        s['zones'].append(dict(second_zone))
        return s
    third = with_z2(fabric(subnets={}))
    third['vnets'].append({'vnet': 'v11', 'zone': 'z2', 'tag': '100200', 'alias': 'local'})
    alone = with_z2(fabric())
    alone['vnets'].append({'vnet': 'v12', 'zone': 'z1', 'tag': '100300'})
    found = adopt._group(_views(with_z2(fabric()), alone, third), {})
    assert [s['vnet'] for s in found['spans']] == ['v10'] and found['spans'][0]['clusters'] == ['c1', 'c2', 'c3']
    assert found['local_only'] == [{'vnet': 'v12', 'zone': 'z1', 'cluster': 'c2', 'tag': '100300', 'alias': ''},
                                   {'vnet': 'v11', 'zone': 'z2', 'cluster': 'c3', 'tag': '100200', 'alias': 'local'}]
    assert found['zones_without_vnet'] == [{'zone': 'z2', 'controller': 'fabric', 'asn': '65000',
                                            'vrf_vxlan': '102000', 'clusters': ['c1', 'c2', 'c3']}]


def test_the_same_zone_id_in_two_fabrics_is_two():
    """A zone id under another controller, ASN or VRF-VXLAN is another fabric: its vnets
    are no span with those of the first, how alike they look."""
    other = fabric()
    other['controllers'][0]['asn'] = '65001'
    found = adopt._group(_views(fabric(), other), {})
    assert found['spans'] == [] and found['zones_without_vnet'] == []
    assert found['local_only'] == [{'vnet': 'v10', 'zone': 'z1', 'cluster': 'c1', 'tag': '100100', 'alias': 'tenant a'},
                                   {'vnet': 'v10', 'zone': 'z1', 'cluster': 'c2', 'tag': '100100', 'alias': 'tenant a'}]
    assert found['conflicts'] == [{'zone': 'z1', 'fabrics': [
        {'controller': 'fabric', 'asn': '65000', 'vrf_vxlan': '101000', 'clusters': ['c1']},
        {'controller': 'fabric', 'asn': '65001', 'vrf_vxlan': '101000', 'clusters': ['c2']}]}], found['conflicts']
    # a zone that is no EVPN zone is no fabric: its vnets are not even local ones
    plain = fabric()
    plain['zones'][0]['type'] = 'simple'
    found = adopt._group(_views(fabric(), plain), {})
    assert found == {'spans': [], 'conflicts': [], 'zones_without_vnet': [],
                     'local_only': [{'vnet': 'v10', 'zone': 'z1', 'cluster': 'c1', 'tag': '100100', 'alias': 'tenant a'}]}


def test_what_could_not_be_read_on_a_member_is_no_guess():
    """The subnets or the peers of a member that could not be read are None, and that is a
    mismatch: the record would keep a guess."""
    blind = fabric(subnets={})
    span = adopt._group(_views(fabric(), blind), {})['spans'][0]
    assert span['adoptable'] is False
    assert span['mismatches'] == [{'field': 'subnets', 'values': {'c1': span['per_cluster']['c1']['subnets'], 'c2': None},
                                   'unreadable': ['c2']}], span['mismatches']
    junk = fabric()
    junk['controllers'][0]['peers'] = 'not-an-address'
    span = adopt._group(_views(fabric(), junk), {})['spans'][0]
    assert span['adoptable'] is False and {m['field'] for m in span['mismatches']} == {'peers'}, span['mismatches']


def test_subnets_no_member_could_read_are_no_span_to_adopt(api, seed, db):
    """The subnets of the vnet could be read on no member: a record would keep none of
    them, and a reconcile would take the ones that are there off the clusters. Not adopted."""
    fakes = _clusters(api, c1=_one(fabric(subnets={})), c2=_one(fabric(subnets={})))
    r = api.as_user(seed.user('evadmin', role='admin')).post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 409 and r.get_json()['code'] == 'SPAN_MISMATCH', r.data[:300]
    assert r.get_json()['mismatches'] == [{'field': 'subnets', 'values': {'c1': None, 'c2': None},
                                           'unreadable': ['c1', 'c2']}]
    assert _record(db) is None and _adoptions(db) == [] and all(f.writes == [] for f in fakes.values())


def test_what_no_record_can_keep_is_no_span_to_adopt():
    """An id or a number the record cannot hold is said with the span, and refuses it."""
    for field, value, where in (('tag', '0', 'vnets'), ('tag', '16777216', 'vnets'), ('alias', 'x' * 300, 'vnets'),
                                ('mtu', '1200', 'zones'), ('mac', '02:00:00:00:00', 'zones')):
        other = fabric()
        other[where][0][field] = value
        span = adopt._group(_views(fabric(), other), {})['spans'][0]
        assert span['adoptable'] is False and span['mismatches'][0]['field'] == field, (field, span['mismatches'])
    assert adopt._valid('vnet', 'v10') and not adopt._valid('vnet', 'v_10') and adopt._valid('controller', 'my-ctl_1')
    assert adopt._valid('mac', '') and adopt._valid('mtu', '') and not adopt._valid('mtu', '1200')
    assert adopt._valid('alias', 'umlaut-free zone 7') and not adopt._valid('alias', 'tab\there')


@pytest.mark.parametrize('body', ['[1]', '"v10"', '5', 'null', ''],
                         ids=['a list', 'a string', 'a number', 'a JSON null', 'nothing'])
def test_adopt_answers_400_to_a_body_that_is_no_object(api, seed, body):
    """A body that is not a JSON object is no body of the route: 400 with the field named, as
    for a vnet that is missing, and never the 500 of a body that has no get."""
    r = api.as_user(seed.user('evadmin', role='admin')).post(ADOPT, data=body,
                                                              content_type='application/json')
    assert r.status_code == 400, (r.status_code, r.data[:200])
    assert r.get_json() == {'error': 'vnet must start with a letter and be 1 to 8 letters and digits',
                            'code': 'INVALID_FIELD', 'field': 'vnet'}

def test_the_grouping_looks_at_every_vnet_of_a_cluster_once_however_many_fabrics_there_are(monkeypatch):
    """A fabric took its vnets by walking all the vnets of each of its clusters: with as many
    EVPN zones as vnets on every cluster that is the one number times the other, and three
    seconds on the hub inside the caps. Every vnet of a cluster is looked at once now, by its
    zone, and a fabric looks at its own alone. Counted here: how often the grouping asks what
    a value of a cluster says."""
    looked, real = [], adopt._text
    monkeypatch.setattr(adopt, '_text', lambda value: looked.append(1) or real(value))
    zones = [{'zone': f'z{i}', 'type': 'evpn', 'controller': 'fabric', 'vrf-vxlan': str(101000 + i),
              'mac': MAC, 'mtu': '1500'} for i in range(60)]
    vnets = [{'vnet': f'v{i}', 'zone': 'z0', 'tag': str(100100 + i), 'alias': 'tenant'} for i in range(60)]
    same = fabric(zones=zones, vnets=vnets, subnets={f'v{i}': [] for i in range(60)})
    live = {f'c{i}': adopt._view(same) for i in range(30)}
    out = adopt._group(live, {})
    # sixty spans, each on all thirty clusters; the fifty-nine zones without a vnet are said
    assert len(out['spans']) == 60 and all(len(s['clusters']) == 30 and s['adoptable'] for s in out['spans'])
    assert sorted(z['zone'] for z in out['zones_without_vnet']) == sorted(f'z{i}' for i in range(1, 60))
    # walking the vnets again per fabric were thirty clusters times sixty zones times sixty vnets
    # looks for that alone; under sixty thousand in all is the work on the spans themselves
    assert len(looked) < 60_000, len(looked)


def test_exit_nodes_that_are_no_node_names_are_no_guess():
    """Exit nodes that are no list of node names (a name with a domain, a word of junk, more
    than a record keeps) can go into no record. They were kept as nothing, and a zone that
    had to be rebuilt came back without them. They are a mismatch now, as peers that cannot
    be read are."""
    other = fabric()
    other['zones'][0]['exitnodes'] = 'pve1.example.com'
    span = adopt._group(_views(fabric(), other), {})['spans'][0]
    assert span['adoptable'] is False, span
    assert span['mismatches'] == [{'field': 'exitnodes', 'values': {'c1': ['pve1'], 'c2': None},
                                   'unreadable': ['c2']}], span['mismatches']
    for where, field, junk in (('zones', 'exitnodes', [f'pve{i}' for i in range(adopt.MAX_WORDS + 1)]),
                               ('controllers', 'peers', [f'10.1.{i // 250}.{i % 250}' for i in range(adopt.MAX_WORDS + 1)]),
                               ('controllers', 'peers', 'x' * (adopt.MAX_WORDS * 64 + 1))):
        long_ = fabric()
        long_[where][0][field] = junk
        span = adopt._group(_views(fabric(), long_), {})['spans'][0]
        assert span['adoptable'] is False and span['mismatches'][0]['unreadable'] == ['c2'], (field, span['mismatches'])
    # as many as a record keeps are kept
    full = fabric()
    full['zones'][0]['exitnodes'] = [f'pve{i}' for i in range(adopt.MAX_WORDS)]
    full['controllers'][0]['peers'] = [f'10.1.{i // 250}.{i % 250}' for i in range(adopt.MAX_WORDS)]
    both = adopt._group(_views(full, full), {})['spans'][0]
    assert both['adoptable'] is True and len(both['per_cluster']['c1']['exitnodes']) == adopt.MAX_WORDS


def test_no_text_of_a_cluster_makes_the_answer_big(api, seed):
    """A text of a cluster goes into an answer cut after SHOWN_TEXT signs. A cluster that
    answers with a hundred thousand signs makes no answer of its size."""
    hostile = fabric()
    hostile['vnets'][0]['alias'] = 'x' * 100_000
    hostile['zones'][0]['mac'] = 'm' * 100_000
    _clusters(api, c1=_one(fabric()), c2=_one(hostile))
    r = api.as_user(seed.user('evadmin', role='admin')).get(DISCOVER)
    assert r.status_code == 200 and len(r.data) < 10_000, len(r.data)
    span = r.get_json()['spans'][0]
    assert span['adoptable'] is False, span
    assert span['mismatches'][0]['values']['c2'] == 'x' * adopt.SHOWN_TEXT, span['mismatches'][0]
    assert len(r.get_json()['spans'][0]['per_cluster']['c2']['mac']) == adopt.SHOWN_TEXT


# --- discover ------------------------------------------------------------------------------

def test_discover_and_adopt_are_for_those_who_manage_sdn(api, seed):
    assert api.anon().get(DISCOVER).status_code == 401 and api.anon().post(ADOPT, json={'vnet': 'v10'}).status_code == 401
    plain = api.as_user(seed.user('plain', role='user'))
    assert plain.get(DISCOVER).status_code == 403
    assert plain.post(ADOPT, json={'vnet': 'v10'}).status_code == 403
    # managing SDN is enough to look; adopting is the administrator's, as building is
    operator = api.as_user(seed.user('sdnop', role='user', permissions=['sdn.manage']))
    assert operator.get(DISCOVER).status_code == 200
    assert operator.post(ADOPT, json={'vnet': 'v10'}).status_code == 403


def test_discover_names_no_cluster_the_caller_is_confined_to(api, seed, monkeypatch):
    _clusters(api, c1=_one(fabric()), c2=_one(fabric()), c3=_one(fabric()))
    monkeypatch.setattr(adopt, 'caller_is_scoped', lambda user, cid: cid == 'c2')
    monkeypatch.setattr(adopt, 'check_cluster_access', lambda cid: (cid != 'c3', (None, 403)))
    got = api.as_user(seed.user('evadmin', role='admin')).get(DISCOVER).get_json()
    assert sorted(got['clusters']) == ['c1'] and got['left_out'] == [], got['clusters']
    assert 'c2' not in json.dumps(got) and 'c3' not in json.dumps(got), got
    assert got['spans'] == [] and [v['cluster'] for v in got['local_only']] == ['c1']


def test_discover_shows_the_spans_side_by_side_and_says_what_was_not_read(api, seed):
    other = fabric()
    other['zones'][0]['mtu'] = '1400'
    _clusters(api, c1=_one(fabric()), c2=_one(other), c3=_one(fabric(), connected=False),
              c4=_one(fabric(), installed=False))
    r = api.as_user(seed.user('evadmin', role='admin')).get(DISCOVER)
    assert r.status_code == 200, r.data[:300]
    got = r.get_json()
    ok = {'status': 'ok', 'error': None, 'subnets_not_read': 0}
    assert got['clusters'] == {'c1': ok, 'c2': ok,
                               'c3': {'status': 'offline', 'error': 'offline'},
                               'c4': {'status': 'sdn_not_installed', 'error': 'sdn_not_installed'}}
    assert len(got['spans']) == 1 and got['spans'][0]['adoptable'] is False
    assert got['spans'][0]['mismatches'] == [{'field': 'mtu', 'values': {'c1': '1500', 'c2': '1400'}}]
    assert set(got['spans'][0]['per_cluster']['c2']) == {'zone', 'controller', 'vnet', 'asn', 'vrf_vxlan', 'tag',
                                                         'alias', 'mac', 'mtu', 'exitnodes', 'peers', 'subnets'}


def test_discover_reads_no_more_clusters_than_its_cap(api, seed, monkeypatch):
    _clusters(api, **{f'c{i}': _one(fabric()) for i in range(4)})
    monkeypatch.setattr(adopt, 'MAX_CLUSTERS', 3)
    got = api.as_user(seed.user('evadmin', role='admin')).get(DISCOVER).get_json()
    assert sorted(got['clusters']) == ['c0', 'c1', 'c2'] and got['left_out'] == ['c3']


def test_discover_asks_a_cluster_for_reads_only(api, seed):
    """Four reads of a cluster that holds one vnet in an EVPN zone: the three lists and the
    subnets of that vnet, and of a vnet outside an EVPN zone none."""
    stray = fabric(vnets=fabric()['vnets'] + [{'vnet': 'v99', 'zone': 'plain', 'tag': '9'}])
    fakes = _clusters(api, c1=_one(stray))
    assert api.as_user(seed.user('evadmin', role='admin')).get(DISCOVER).status_code == 200
    assert sorted(fakes['c1'].reads) == ['/controllers', '/vnets', '/vnets/v10/subnets', '/zones']
    assert fakes['c1'].writes == []
    assert adopt._read_cluster('nowhere')['status'] == 'not_found'


def test_the_api_description_describes_the_two_routes_as_the_app_serves_them(api):
    """docs/openapi.json names the two routes with the permissions they ask for. What the
    generator cannot derive from a handler - the body of the adoption, and the answers 201,
    403 and 409 with the five codes - is written in pegaprox/api/multi_sdn_adopt_openapi.py
    and put on the operation by the generator, so the committed file is what the generator
    writes. The codes the description names are held against the ones the route gives."""
    import inspect
    import os
    from pegaprox.cli.gen_openapi import build, hand_written_parts
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                           'docs', 'openapi.json'), encoding='utf-8') as fh:
        paths = json.load(fh)['paths']
    assert DISCOVER in paths and ADOPT in paths, 'docs/openapi.json does not describe the two routes'
    assert paths[DISCOVER]['get']['x-pegaprox-permissions'] == ['sdn.manage']
    assert paths[ADOPT]['post']['x-pegaprox-permissions'] == ['sdn.manage', 'admin.settings']
    # {status: the codes the route answers with it}, read from the source of the route
    given = {}
    for answer, status in re.findall(r"return jsonify\((.*?), (\d{3})\n", inspect.getsource(adopt.adopt), re.S):
        given.setdefault(status, set()).update(re.findall(r"code'?[=:] ?'([A-Z_]+)'", answer))
    assert given == {'400': {'INVALID_FIELD'}, '201': set(),
                     '409': {'NO_SPAN', 'NOT_MEMBERS', 'SPAN_MISMATCH', 'SPAN_CONFLICT', 'DUPLICATE'}}, given
    parts = hand_written_parts()
    assert (ADOPT, 'post') in parts, 'the generator does not know the part of the adoption'
    part = parts[(ADOPT, 'post')]
    assert set(part) == {'requestBody', 'responses'}, sorted(part)
    assert set(part['responses']) == {'201', '400', '403', '409'}, sorted(part['responses'])
    # the one query a discovery takes is described too, and nothing else of the two is by hand
    assert {(ADOPT, 'post'), (DISCOVER, 'get')} <= set(parts), sorted(parts)
    assert [q['name'] for q in parts[(DISCOVER, 'get')]['query']] == ['vnet']
    assert [p['name'] for p in paths[DISCOVER]['get']['parameters']] == ['vnet']
    for status, codes in given.items():
        assert set(re.findall(r'\b[A-Z_]{4,}\b', part['responses'][status])) == codes, (status, codes)
    # the committed file is what the generator writes: nothing in these two was typed by hand
    written = build(api.app)          # {path: {method: operation}}, as the generator writes them
    assert written[ADOPT]['post'] == paths[ADOPT]['post'], 'docs/openapi.json was not regenerated'
    assert written[DISCOVER]['get'] == paths[DISCOVER]['get'], 'docs/openapi.json was not regenerated'
    body = paths[ADOPT]['post']['requestBody']['content']['application/json']['schema']
    assert body['required'] == ['vnet'] and set(body['properties']) == {'vnet', 'cluster_ids', 'dry_run'}



def test_a_cluster_that_answers_slowly_is_left_out_and_the_others_are_read(api, seed, monkeypatch):
    """Each cluster is cut off after READ_DEADLINE seconds on its own: one that hangs costs
    its own answer and no other."""
    fakes = _clusters(api, c1=_one(fabric()), c2=_one(fabric()), c3=_one(fabric()))
    monkeypatch.setattr(adopt, 'READ_DEADLINE', 0.3)

    def hangs(url, **kw):
        from gevent import sleep
        sleep(5)
        return _resp(200, [])
    fakes['c2']._api_get = hangs
    import time
    began = time.monotonic()
    got = api.as_user(seed.user('evadmin', role='admin')).get(DISCOVER).get_json()
    assert time.monotonic() - began < 4, 'the discovery waited for the cluster that hangs'
    assert got['clusters']['c2']['status'] == 'error' and 'not read within' in got['clusters']['c2']['error']
    assert got['clusters']['c1'] == {'status': 'ok', 'error': None, 'subnets_not_read': 0}


def _call(client, method, url, **kw):
    """The answer of a call; an exception out of the route is the 500 it is for a caller."""
    try:
        return getattr(client, method)(url, **kw)
    except Exception as e:
        return types.SimpleNamespace(status_code=500, data=repr(e).encode(), get_json=lambda: {'raised': repr(e)})


@pytest.mark.parametrize('where', ['vnets', 'zones', 'both'], ids=['vnet id', 'zone id', 'the same boolean on two clusters'])
def test_an_id_a_cluster_answers_as_no_text_takes_no_route_down(api, seed, db, where):
    """A cluster may answer a number or a boolean for an id. Keyed by what came, true and
    "true" sorted together, and both routes went down with a 500. An id is text, whichever
    way it came: the id the cluster gave is one of its own, beside the one it holds as text,
    and one two clusters answer so is one span under it."""
    hostile, plain, asked = fabric(), fabric(), 'v10'
    if where == 'vnets':
        hostile['vnets'].append({'vnet': True, 'zone': 'z1', 'tag': '100900'})
        stray = 'True'
    elif where == 'zones':
        hostile['zones'].append(dict(hostile['zones'][0], zone=True))
        hostile['vnets'].append({'vnet': 'v11', 'zone': True, 'tag': '100900'})
        stray = 'v11'
    else:
        for held in (hostile, plain):
            held['vnets'].append({'vnet': True, 'zone': 'z1', 'tag': '100900'})
            held['subnets']['True'] = []
        stray, asked = None, 'True'
    fakes = _clusters(api, c1=_one(plain), c2=_one(hostile))
    admin = api.as_user(seed.user('evadmin', role='admin'))
    r = _call(admin, 'get', DISCOVER)
    assert r.status_code == 200, (r.status_code, r.data[:300])
    got = r.get_json()
    assert got['clusters']['c2'] == {'status': 'ok', 'error': None, 'subnets_not_read': 0}
    assert [s['vnet'] for s in got['spans']] == (['True', 'v10'] if asked == 'True' else ['v10']), got['spans']
    assert all(s['clusters'] == ['c1', 'c2'] and s['adoptable'] for s in got['spans']), got['spans']
    assert [v['vnet'] for v in got['local_only']] == ([] if stray is None else [stray]), got['local_only']
    r = _call(admin, 'post', ADOPT, json={'vnet': asked})
    assert r.status_code == 201, (r.status_code, r.data[:300])
    assert _record(db, asked)['name'] == asked and all(f.writes == [] for f in fakes.values())


def test_a_discovery_reads_the_subnets_of_so_many_vnets_of_a_cluster_and_no_more(api, seed, db, monkeypatch):
    """A look at everything reads the subnets of at most MAX_SUBNET_READS vnets of a cluster,
    in order, while there is room for MAX_CLUSTER_SUBNETS entries all together. The rest is
    in the answer with its subnets said as not read: not adoptable in this look. One vnet
    asked for by name is read on every cluster that holds it."""
    def three():
        s = fabric()
        s['vnets'] += [{'vnet': 'v11', 'zone': 'z1', 'tag': '100101'}, {'vnet': 'v12', 'zone': 'z1', 'tag': '100102'}]
        s['subnets'].update({'v11': [], 'v12': [{'cidr': '10.10.2.0/24'}]})
        return s
    fakes = _clusters(api, c1=_one(three()), c2=_one(three()))
    monkeypatch.setattr(adopt, 'MAX_SUBNET_READS', 2, raising=False)
    admin = api.as_user(seed.user('evadmin', role='admin'))
    got = admin.get(DISCOVER).get_json()
    assert got['clusters'] == {'c1': {'status': 'ok', 'error': None, 'subnets_not_read': 1},
                               'c2': {'status': 'ok', 'error': None, 'subnets_not_read': 1}}, got['clusters']
    assert [p for p in fakes['c1'].reads if p.endswith('/subnets')] == ['/vnets/v10/subnets', '/vnets/v11/subnets']
    assert [(s['vnet'], s['adoptable']) for s in got['spans']] == [('v10', True), ('v11', True), ('v12', False)], got['spans']
    assert got['spans'][2]['mismatches'] == [{'field': 'subnets', 'values': {'c1': None, 'c2': None},
                                              'unreadable': ['c1', 'c2']}]
    # one vnet asked for by name: read on every cluster, and the answer is about it alone
    got = admin.get(DISCOVER, query_string={'vnet': 'v12'}).get_json()
    assert [(s['vnet'], s['adoptable']) for s in got['spans']] == [('v12', True)], got['spans']
    assert (got['local_only'], got['conflicts'], got['zones_without_vnet']) == ([], [], [])
    assert got['clusters']['c1'] == {'status': 'ok', 'error': None, 'subnets_not_read': 0}
    assert admin.get(DISCOVER, query_string={'vnet': 'v_12'}).status_code == 400
    assert admin.get(DISCOVER, query_string={'vnet': 'v12/../x'}).status_code == 400
    # the adoption reads the subnets of its vnet itself, past the cap of a look or not
    assert admin.post(ADOPT, json={'vnet': 'v12'}).status_code == 201
    assert _record(db, 'v12')['status'] == 'applied'


def test_a_discovery_parses_so_many_subnets_of_a_cluster_and_no_more(api, seed, monkeypatch):
    """Room for whole vnets: once the subnets read so far leave room for less than one vnet's
    worth, the next one is not read. Counted here: the subnet entries a look parses of a
    cluster."""
    full = [{'cidr': f'10.{i // 250}.{i % 250}.0/24'} for i in range(adopt.MAX_SUBNETS)]

    def held():
        s = fabric()
        s['vnets'] += [{'vnet': f'v1{i}', 'zone': 'z1', 'tag': f'10010{i}'} for i in (1, 2, 3)]
        s['subnets'] = {v['vnet']: list(full) for v in s['vnets']}
        return s
    _clusters(api, c1=_one(held()), c2=_one(held()))
    monkeypatch.setattr(adopt, 'MAX_SUBNET_READS', 10, raising=False)
    monkeypatch.setattr(adopt, 'MAX_CLUSTER_SUBNETS', 2 * adopt.MAX_SUBNETS + adopt.MAX_SUBNETS // 2, raising=False)
    parsed, real = [], adopt._subnets
    monkeypatch.setattr(adopt, '_subnets', lambda entries: parsed.append(len(entries or [])) or real(entries))
    got = api.as_user(seed.user('evadmin', role='admin')).get(DISCOVER).get_json()
    assert got['clusters']['c1'] == {'status': 'ok', 'error': None, 'subnets_not_read': 2}, got['clusters']
    assert [(s['vnet'], s['adoptable']) for s in got['spans']] == [('v10', True), ('v11', True), ('v12', False), ('v13', False)]
    assert sum(parsed) == 2 * 2 * adopt.MAX_SUBNETS, sum(parsed)      # two clusters, two vnets each


def test_a_discovery_lets_the_hub_in_between_its_steps(api, seed, monkeypatch):
    """Parsing what the clusters answered and the grouping are plain Python on the hub. Thirty
    clusters at the caps held it for many seconds: every other request of the process waited.
    They let the hub in between their steps now. Measured here: the longest time the hub
    was held while the route ran, by a greenlet that ticks every five milliseconds. Counted
    too: that each of the loops takes its turns."""
    import gc
    import time
    import gevent
    reads = getattr(adopt, 'MAX_SUBNET_READS', 200)      # what a look reads of a cluster, at the caps
    full = [{'cidr': f'10.{i // 250}.{i % 250}.0/24'} for i in range(adopt.MAX_SUBNETS)]
    many = fabric(subnets={'v10': list(full)})
    for i in range(1, reads):
        many['vnets'].append({'vnet': f'v{i:03d}', 'zone': 'z1', 'tag': str(100100 + i)})
        many['subnets'][f'v{i:03d}'] = full
    clusters = 30
    _clusters(api, **{f'c{i}': _one(copy.deepcopy(many)) for i in range(clusters)})
    admin = api.as_user(seed.user('evadmin', role='admin'))
    took = []
    real = getattr(adopt, 'HubTurns', None)      # none in a tree that lets nobody in
    if real is None:
        class Counting:
            def take(self):
                took.append(1)
    else:
        class Counting(real):
            def take(self):
                took.append(1)
                super().take()
    monkeypatch.setattr(adopt, 'HubTurns', Counting, raising=False)

    def held():
        gaps, stop = [], []

        def tick():
            last = time.perf_counter()
            while not stop:
                gevent.sleep(0.005)
                now = time.perf_counter()
                gaps.append(now - last)
                last = now
        gc.collect()
        gc.disable()
        try:
            ticker = gevent.spawn(tick)
            gevent.sleep(0.05)
            began = time.perf_counter()
            r = admin.get(DISCOVER)
            wall = time.perf_counter() - began
            gevent.sleep(0.02)
            stop.append(1)
            ticker.join()
        finally:
            gc.enable()
        assert r.status_code == 200 and len(r.get_json()['spans']) == reads
        return max(gaps), wall
    # the better of two runs: a pause from outside (another process, the host) rarely meets both
    gap, wall = min(held(), held(), key=lambda run: run[0])
    # without a turn the whole look is one hold; honest, it is a sixth of the run at most
    assert gap < 0.3 or gap < wall / 4, (gap, wall)
    # a turn for every cluster read and every cluster of the grouping, for the fabric, and one a
    # span: two runs
    assert len(took) >= 2 * (clusters + clusters + 1 + reads), len(took)


# --- adopt ---------------------------------------------------------------------------------

def _record(db, name='v10'):
    row = db.query_one('SELECT * FROM multi_cluster_vnets WHERE name = ?', (name,))
    return dict(row) if row else None


def _adoptions(db):
    return [(e['user'], e['details']) for e in db.get_audit_log(limit=20, action='multi_sdn.vnet_adopted')]


def test_adopt_writes_the_record_with_what_each_member_holds_and_nothing_on_a_cluster(api, seed, db):
    other = fabric()
    other['zones'][0]['exitnodes'] = 'pve2'
    other['controllers'][0]['peers'] = '10.0.0.3'
    # a second vnet of the zone on one cluster alone, that the adoption does not look at
    alone = fabric(vnets=fabric()['vnets'] + [{'vnet': 'v11', 'zone': 'z1', 'tag': '100101'}])
    fakes = _clusters(api, c1=_one(alone), c2=_one(other))
    reads_before = {cid: len(f.reads) for cid, f in fakes.items()}
    r = api.as_user(seed.user('evadmin', role='admin')).post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 201, r.data[:300]
    got = r.get_json()
    assert (got['name'], got['zone'], got['controller'], got['vni'], got['asn'], got['vrf_vxlan'], got['alias']) == \
        ('v10', 'z1', 'fabric', 100100, 65000, 101000, 'tenant a')
    assert got['member_clusters'] == ['c1', 'c2'] and got['status'] == 'applied' and got['enabled'] is True
    assert got['subnets'] == [{'cidr': '10.10.0.0/24', 'gateway': '10.10.0.1', 'snat': True}]
    assert {c: v['status'] for c, v in got['per_cluster_status'].items()} == {'c1': 'in_sync', 'c2': 'in_sync'}
    defn = got['desired_state']
    assert defn['zone_options'] == {'mac': MAC, 'mtu': '1500'}
    assert defn['members'] == {'c1': {'exitnodes': ['pve1'], 'peers': ['10.0.0.1', '10.0.0.2']},
                               'c2': {'exitnodes': ['pve2'], 'peers': ['10.0.0.3']}}
    assert defn['adopted']['by'] == 'evadmin' and defn['peers'] == ['10.0.0.1', '10.0.0.2', '10.0.0.3']
    # read again at the adoption, the subnets of the vnet alone and of no other vnet of the
    # zone, and written nowhere
    assert all(len(f.reads) > reads_before[cid] for cid, f in fakes.items())
    asked = fakes['c1'].reads[reads_before['c1']:]
    assert '/vnets/v10/subnets' in asked and '/vnets/v11/subnets' not in asked, asked
    assert all(f.writes == [] for f in fakes.values()), 'something was written to a cluster'
    assert _record(db)['id'] == got['id'] and _record(db)['status'] == 'applied'
    assert len(_adoptions(db)) == 1 and 'nothing was written to a cluster' in _adoptions(db)[0][1]


def test_adopt_can_take_a_part_of_the_span_and_nothing_less_than_two(api, seed, db):
    """Two of three members may agree where all three do not: the part is looked at on its
    own. One member alone is no span."""
    odd = fabric()
    odd['zones'][0]['mtu'] = '1400'
    _clusters(api, c1=_one(fabric()), c2=_one(fabric()), c3=_one(odd))
    admin = api.as_user(seed.user('evadmin', role='admin'))
    r = admin.post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 409, r.data[:300]
    assert (r.get_json().get('code'), r.get_json()['clusters']) == ('SPAN_MISMATCH', ['c1', 'c2', 'c3'])
    r = admin.post(ADOPT, json={'vnet': 'v10', 'cluster_ids': ['c1', 'c2']})
    assert r.status_code == 201, r.data[:300]
    assert r.get_json()['member_clusters'] == ['c1', 'c2'] and set(r.get_json()['desired_state']['members']) == {'c1', 'c2'}
    assert sorted(r.get_json()['per_cluster_status']) == ['c1', 'c2']
    # on its own the odd member agrees with nothing: one is no span, and a cluster that is not a member is said
    for asked in (['c1'], ['c1', 'nowhere'], ['c3', 'c3'], []):
        r = admin.post(ADOPT, json={'vnet': 'v10', 'cluster_ids': asked})
        assert r.status_code == 409 and r.get_json()['code'] == 'NOT_MEMBERS', (asked, r.data[:200])


def test_adopt_refuses_what_differs_between_the_members_and_writes_nothing(api, seed, db):
    other = fabric()
    other['zones'][0]['mac'] = ''
    _clusters(api, c1=_one(fabric()), c2=_one(other))
    r = api.as_user(seed.user('evadmin', role='admin')).post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 409 and r.get_json()['code'] == 'SPAN_MISMATCH', r.data[:300]
    assert r.get_json()['mismatches'] == [{'field': 'mac', 'values': {'c1': MAC, 'c2': ''}}]
    assert _record(db) is None and _adoptions(db) == []
    # the same id in two fabrics
    far = fabric()
    far['zones'][0]['vrf-vxlan'] = '109000'
    far['vnets'][0]['zone'] = 'z9'
    far['zones'][0]['zone'] = 'z9'
    fakes = _clusters(api, c2=_one(fabric()), c3=_one(far), c4=_one(far))
    admin = api.as_user(seed.user('evadmin', role='admin'))
    r = admin.post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 409 and r.get_json()['code'] == 'SPAN_CONFLICT', r.data[:300]
    assert r.get_json()['mismatches'] == [] and r.get_json()['elsewhere'] == {'c3': 'z9', 'c4': 'z9'}
    assert _record(db) is None and _adoptions(db) == []
    # which of the two is meant, the members of one say: that one is adopted as it is, whichever
    # of the two comes first; members of both at once are of neither
    for named, zone in ((['c3', 'c4'], 'z9'), (['c2', 'c1'], 'z1')):
        r = admin.post(ADOPT, json={'vnet': 'v10', 'cluster_ids': named})
        assert r.status_code == 201 and _record(db)['zone'] == zone, r.data[:300]
        assert r.get_json()['member_clusters'] == sorted(named)
        db.execute('DELETE FROM multi_cluster_vnets')
    assert all(f.writes == [] for f in fakes.values()), 'something was written to a cluster'
    r = admin.post(ADOPT, json={'vnet': 'v10', 'cluster_ids': ['c1', 'c3']})
    assert r.status_code == 409 and r.get_json()['code'] == 'NOT_MEMBERS', r.data[:300]


def test_adopt_refuses_what_is_no_span_and_what_is_taken(api, seed, db):
    fakes = _clusters(api, c1=_one(fabric()))
    admin = api.as_user(seed.user('evadmin', role='admin'))
    # on one cluster alone: no span
    r = admin.post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 409 and r.get_json()['code'] == 'NO_SPAN', r.data[:300]
    assert r.get_json()['clusters'] == {'c1': {'status': 'ok', 'error': None, 'subnets_not_read': 0}}
    # an id that cannot go into a record
    for junk in ('v_10', 'v10/x', '', 'v1\n0', '012345678', 'v10;rm', 'v10 x', None, 10, ['v10']):
        assert admin.post(ADOPT, json={'vnet': junk}).status_code == 400, junk
    r = admin.post(ADOPT, json={'vnet': 'v10', 'cluster_ids': 'c1'})
    assert r.status_code == 400 and r.get_json()['field'] == 'cluster_ids'
    # a span of another vnet is there: asked for all the same, this one is on no two clusters
    other = fabric()
    other['vnets'][0]['vnet'] = 'v11'
    other['subnets'] = {'v11': other['subnets']['v10']}
    fakes['c2'] = api.set_manager('c2', Fake('c2', other))
    fakes['c1'].s = copy.deepcopy(other)
    r = admin.post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 409 and r.get_json()['code'] == 'NO_SPAN', r.data[:300]
    # a record of that name is taken
    fakes['c1'].s, fakes['c2'] = fabric(), api.set_manager('c2', Fake('c2', fabric()))
    now = '2026-12-04T20:00:00'
    db.execute('INSERT INTO multi_cluster_vnets (id, name, alias, zone, vni, asn, vrf_vxlan, controller, peers, '
               'member_clusters, subnets, desired_state, per_cluster_status, status, enabled, created_by, '
               'created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)',
               ('abcd1234', 'v10', '', 'z1', 100100, 65000, 101000, 'fabric', '', '["c1"]', '[]', '{}', '{}',
                'applied', 'root', now, now))
    r = admin.post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 409 and r.get_json()['code'] == 'DUPLICATE' and r.get_json()['existing_id'] == 'abcd1234'
    assert db.query('SELECT id FROM multi_cluster_vnets') and len(db.query('SELECT id FROM multi_cluster_vnets')) == 1


def test_the_dry_run_writes_nothing_and_says_what_it_would(api, seed, db):
    fakes = _clusters(api, c1=_one(fabric()), c2=_one(fabric()))
    r = api.as_user(seed.user('evadmin', role='admin')).post(ADOPT, json={'vnet': 'v10', 'dry_run': True})
    assert r.status_code == 200, r.data[:300]
    got = r.get_json()
    assert got['dry_run'] is True and got['mismatches'] == [] and got['clusters'] == ['c1', 'c2']
    assert got['would_write']['zone_options'] == {'mac': MAC, 'mtu': '1500'}
    assert got['would_write']['adopted']['by'] == 'evadmin'
    assert _record(db) is None and _adoptions(db) == [] and all(f.writes == [] for f in fakes.values())
    # the dry run of what differs says so, and is no error
    other = fabric()
    other['vnets'][0]['alias'] = 'other'
    fakes['c2'].s = other
    r = api.as_user(seed.user('evadmin', role='admin')).post(ADOPT, json={'vnet': 'v10', 'dry_run': True})
    assert r.status_code == 409 and [m['field'] for m in r.get_json()['mismatches']] == ['alias']
    # a cluster the administrator is confined to: refused, and nothing written
    fakes['c2'].s = fabric()


def test_adopt_is_for_the_administrator_of_every_member(api, seed, db, monkeypatch):
    """Adopting asks for the administrator whom no tenant or cluster list confines on every
    member, as building does: the record lets the routes of the neighbour write there."""
    _clusters(api, c1=_one(fabric()), c2=_one(fabric()))
    monkeypatch.setattr(msdn, 'require_unconfined', lambda cid, user=None: (jsonify({'error': 'confined'}), 403))
    admin = api.as_user(seed.user('evadmin', role='admin'))
    assert admin.get(DISCOVER).status_code == 200, 'to look is allowed: it is a read'
    r = admin.post(ADOPT, json={'vnet': 'v10'})
    assert r.status_code == 403, r.data[:300]
    assert _record(db) is None and _adoptions(db) == []


# --- the neighbour: build and compare from the snapshot -------------------------------------

def test_a_missing_zone_and_controller_are_rebuilt_as_they_were_adopted(api, seed):
    """Nothing of the fabric is on the cluster any more: the apply builds the controller
    with the peers of that member and the zone with its exit nodes, the gateway MAC and the
    MTU it had, then the vnet and the subnets."""
    fakes = _clusters(api, c2=_one(fabric(controllers=[], zones=[], vnets=[], subnets={})))
    got = msdn._apply_on_cluster('c2', ADOPTED)
    assert got['status'] == 'applied' and got['created'] == ['controller', 'zone', 'vnet'], got
    assert [w[:2] for w in fakes['c2'].writes] == [
        ('POST', '/controllers'), ('POST', '/zones'), ('POST', '/vnets'), ('POST', '/vnets/v10/subnets'),
        ('PUT', '')], fakes['c2'].writes
    bodies = [w[2] for w in fakes['c2'].writes]
    assert bodies[0] == {'controller': 'fabric', 'type': 'evpn', 'asn': 65000, 'peers': '10.0.0.3'}
    assert bodies[1] == {'zone': 'z1', 'type': 'evpn', 'controller': 'fabric', 'vrf-vxlan': 101000,
                         'mac': MAC, 'mtu': 1500, 'exitnodes': 'pve2'}
    assert bodies[2] == {'vnet': 'v10', 'zone': 'z1', 'tag': 100100, 'alias': 'tenant a'}
    assert bodies[3] == {'subnet': '10.10.0.0/24', 'type': 'subnet', 'gateway': '10.10.0.1', 'snat': 1}
    # a span built here is built as before: the shared peers, and no options of a zone
    built = {k: v for k, v in ADOPTED.items() if k not in ('zone_options', 'members', 'adopted')}
    fakes['c2'].writes.clear()
    assert msdn._apply_on_cluster('c2', built)['status'] == 'applied'
    assert [w[2] for w in fakes['c2'].writes][:2] == [
        {'controller': 'fabric', 'type': 'evpn', 'asn': 65000, 'peers': '10.0.0.1,10.0.0.2'},
        {'zone': 'z1', 'type': 'evpn', 'controller': 'fabric', 'vrf-vxlan': 101000}]
    # a snapshot that is no snapshot builds nothing strange
    junk = dict(ADOPTED, zone_options={'mac': {'x': 1}, 'mtu': 9}, members={'c2': {'exitnodes': 'pve1,x;rm', 'peers': 'no'}})
    assert msdn._zone_body(junk, 'c2') == {'zone': 'z1', 'type': 'evpn', 'controller': 'fabric', 'vrf-vxlan': 101000}
    assert msdn._controller_body(junk, 'c2')['peers'] == '10.0.0.1,10.0.0.2'
    # a snapshot that is a list of the wrong things builds none of it
    for bad in ({'exitnodes': ['pve1', 'pve 2'], 'peers': ['10.0.0.1', 'not-an-address']},
                {'exitnodes': ['pve1;rm -rf'], 'peers': [7]}, {'exitnodes': 'pve1', 'peers': '10.0.0.1'}):
        looked = dict(ADOPTED, members={'c2': bad})
        assert 'exitnodes' not in msdn._zone_body(looked, 'c2'), bad
        assert msdn._controller_body(looked, 'c2')['peers'] == '10.0.0.1,10.0.0.2', bad
    assert msdn._zone_body(dict(ADOPTED, zone_options={'mac': MAC, 'mtu': '1200'}), 'c2').get('mtu') is None
    assert msdn._zone_body(dict(ADOPTED, zone_options={'mac': MAC, 'mtu': '1500'}), 'c2')['mtu'] == 1500
    # a span built here has no snapshot: what each member holds comes from its definition
    built = dict(ADOPTED, adopted=None)
    assert 'exitnodes' not in msdn._zone_body(built, 'c2')
    assert msdn._controller_body(built, 'c2')['peers'] == ','.join(ADOPTED['peers'])
    # a gateway MAC of the snapshot that is no MAC builds none
    for junk in ({'mac': '02:00:00:00:00'}, {'mac': '02:00:00:00:00:01;rm'}, {'mac': 7}):
        assert 'mac' not in msdn._zone_body(dict(ADOPTED, zone_options=junk), 'c2'), junk


def test_the_drift_of_an_adopted_span_is_said_from_the_snapshot(api, seed):
    """The scanner compares what the member holds with what was adopted: the options of the
    zone, the peers and the subnets, each for itself. A span built here is looked at as before."""
    same = fabric()
    same['zones'][0]['exitnodes'] = 'pve2'
    same['controllers'][0]['peers'] = '10.0.0.3'
    fakes = _clusters(api, c2=_one(same))
    st = msdn._live_status_on_cluster('c2', ADOPTED)
    assert (st['status'], st['detail']) == ('in_sync', ''), st
    changed = copy.deepcopy(same)
    changed['zones'][0].update(mtu='1400', exitnodes='pve2,pve3')
    changed['controllers'][0]['peers'] = '10.0.0.3,10.0.0.4'
    changed['subnets']['v10'] = []
    fakes['c2'].s = changed
    st = msdn._live_status_on_cluster('c2', ADOPTED)
    assert st['status'] == 'drift'
    assert st['detail'].split('; ') == [
        'mtu=1400 (adopted: 1500)', 'exit nodes=pve2,pve3 (adopted: pve2)',
        'peers=10.0.0.3,10.0.0.4 (adopted: 10.0.0.3)', 'subnets=0 (adopted: 1)'], st['detail']
    # a member that was not adopted, and a span built here, have no snapshot to differ from
    assert msdn._live_status_on_cluster('c2', dict(ADOPTED, members={}))['status'] == 'in_sync'
    built = {k: v for k, v in ADOPTED.items() if k not in ('zone_options', 'members', 'adopted')}
    assert msdn._live_status_on_cluster('c2', built)['status'] == 'in_sync'
    # the vnet itself is gone: missing, as before
    fakes['c2'].s = fabric(vnets=[])
    assert msdn._live_status_on_cluster('c2', ADOPTED)['status'] == 'missing'


def test_the_snapshot_of_a_member_that_left_goes_with_it(api, db):
    now = '2026-12-04T20:00:00'
    db.execute('INSERT INTO multi_cluster_vnets (id, name, alias, zone, vni, asn, vrf_vxlan, controller, peers, '
               'member_clusters, subnets, desired_state, per_cluster_status, status, enabled, created_by, '
               'created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)',
               ('abcd1234', 'v10', '', 'z1', 100100, 65000, 101000, 'fabric', '', '["c1", "c2"]', '[]',
                json.dumps(ADOPTED), '{}', 'applied', 'root', now, now))
    msdn._persist_members(db, 'abcd1234', ADOPTED, ['c1'], {'c1': {'status': 'in_sync'}}, 'root')
    stored = json.loads(_record(db)['desired_state'])
    assert stored['member_clusters'] == ['c1'] and list(stored['members']) == ['c1']
    assert stored['members']['c1'] == {'exitnodes': ['pve1'], 'peers': ['10.0.0.1', '10.0.0.2']}
    assert _record(db)['status'] == 'applied'


def test_the_drift_of_exit_nodes_that_cannot_be_read_is_said(api, seed):
    """A zone whose exit nodes are no list of node names differs from the snapshot: said as
    such, and not passed over as if it were as adopted."""
    unreadable = fabric()
    unreadable['zones'][0]['exitnodes'] = 'pve1.example.com'
    fakes = _clusters(api, c2=_one(unreadable))
    st = msdn._live_status_on_cluster('c2', ADOPTED)
    assert st['status'] == 'drift', st
    assert 'exit nodes=pve1.example.com (no list of node names; adopted: pve2)' in st['detail'], st['detail']
    # a member that was not adopted has no snapshot to differ from
    assert msdn._live_status_on_cluster('c2', dict(ADOPTED, members={}))['status'] == 'in_sync'

def test_the_drift_scan_of_an_adopted_span_looks_at_no_more_subnets_than_an_adoption(api, seed):
    """The drift of the subnets compares no more than MAX_SUBNETS of them: a cluster that
    answers with a million of them cost five seconds on the hub. More than that is said as
    not compared."""
    loads = fabric()
    fakes = _clusters(api, c2=_one(loads))
    more = [ADOPTED['subnets'][0]] + [{'cidr': f'10.{i // 250}.{i % 250}.0/24'} for i in range(adopt.MAX_SUBNETS)]
    loads['subnets']['v10'] = more
    diffs = adopt.differences(fakes['c2'], ADOPTED, 'c2')
    assert diffs[-1] == f"subnets: more than {adopt.MAX_SUBNETS} on the cluster, not compared", diffs
    # as many as an adoption keeps are compared, and the adopted one among them makes no drift
    loads['subnets']['v10'] = more[:adopt.MAX_SUBNETS]
    after = adopt.differences(fakes['c2'], ADOPTED, 'c2')
    assert after[-1] == f"subnets={adopt.MAX_SUBNETS} (adopted: 1)", after
    loads['subnets']['v10'] = ADOPTED['subnets']
    assert [d for d in adopt.differences(fakes['c2'], ADOPTED, 'c2') if d.startswith('subnets')] == []
