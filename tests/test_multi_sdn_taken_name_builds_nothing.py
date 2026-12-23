"""A cross-cluster vnet whose name is taken here is refused before anything is built.

create_multi_vnet looked for a record with the same name only after the fan-out, under the
name lock it takes to write the record. A second span with a name this instance already
held built its controller, zone and vnet on every member cluster, then answered 409 with
nothing recorded of what it had built there. The name is checked before the pre-flight
now; the check under the lock stays for two creates racing the same name.

The members, their pre-flight and the build on them are stood in for: the build records
that it ran. MK
"""
import json
from datetime import datetime

import pytest

from pegaprox.api import multi_sdn as msdn

BODY = {'name': 'evpnA', 'zone': 'zoneA', 'controller': 'evpnctl1', 'vni': 100100, 'asn': 65001,
        'cluster_ids': ['cl_a', 'cl_b']}


@pytest.fixture
def members(monkeypatch):
    built = []
    monkeypatch.setattr(msdn, '_require_members_access', lambda *a, **kw: None)
    monkeypatch.setattr(msdn, '_resolve_member', lambda cid: (object(), None))
    monkeypatch.setattr(msdn, '_collisions_on_cluster', lambda mgr, defn: ([], None))

    def build(cid, defn):
        built.append(cid)
        return {'cluster_id': cid, 'status': 'applied', 'steps': [], 'created': []}
    monkeypatch.setattr(msdn, '_apply_on_cluster', build)
    return built


def _record(db, name):
    now = datetime.now().isoformat()
    db.execute(
        'INSERT INTO multi_cluster_vnets (id,name,alias,zone,vni,asn,vrf_vxlan,controller,'
        'peers,member_clusters,subnets,desired_state,per_cluster_status,status,enabled,'
        'created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)',
        ('v-held', name, '', 'zoneA', 100100, 65001, None, 'evpnctl1', '', json.dumps(['cl_a']),
         '[]', json.dumps({'name': name, 'member_clusters': ['cl_a']}), '{}', 'applied',
         'tester', now, now))


def test_a_taken_name_builds_nothing_on_the_members(api, seed, members):
    _record(seed.db, 'evpnA')
    admin = api.as_user(seed.user('evadmin', role='admin'))

    r = admin.post('/api/multi-sdn/vnets', json=BODY)

    assert r.status_code == 409 and r.get_json().get('existing_id') == 'v-held', r.get_data(as_text=True)
    assert members == [], f'the span was built on {members} before the 409'


def test_a_free_name_is_built_and_recorded(api, seed, members):
    admin = api.as_user(seed.user('evadmin', role='admin'))

    r = admin.post('/api/multi-sdn/vnets', json=BODY)

    assert r.status_code in (200, 201), r.get_data(as_text=True)
    assert sorted(members) == ['cl_a', 'cl_b']
    row = seed.db.query_one('SELECT name FROM multi_cluster_vnets WHERE name = ?', ('evpnA',))
    assert row is not None


def test_a_taken_name_of_another_tenants_span_is_refused_without_its_id(api, seed, members):
    """MK Dec 2026 - the name is unique over every tenant, the record is not: a caller who
    may not see every member of the span that holds the name gets the 409 without its id."""
    _record(seed.db, 'evpnA')
    for cid in ('cl_a', 'cl_x'):
        api.set_manager(cid, api.make_fake_manager(cid))
    seed.tenant('t1', ['cl_x'])
    ops = api.as_user(seed.user('ops', role='user', tenant_id='t1',
                                permissions=['sdn.manage', 'admin.settings']))

    r = ops.post('/api/multi-sdn/vnets', json=dict(BODY, cluster_ids=['cl_x']))

    assert r.status_code == 409, r.get_data(as_text=True)
    assert 'existing_id' not in r.get_json() and 'v-held' not in r.get_data(as_text=True)
    assert members == []
