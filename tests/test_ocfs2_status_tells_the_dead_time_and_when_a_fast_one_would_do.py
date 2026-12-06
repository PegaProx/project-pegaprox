"""The status of a managed domain tells its dead time (core/ocfs2_deadtime.py, an item module
of the look): the mode and threshold the row keeps, the seconds, the path budget the nodes
run now, and whether the fast one is allowed and why.

A fast dead time the domain could have and does not use is information, nothing to act on.
A domain that runs fast while its regions sit on one array and its paths are not measured
in full any more gets a warning: an array that stalls longer fences every node. So does one
whose regions are spread while a node no longer tells all of its paths: a failover on that
node that takes longer fences it. The status
route puts the row's mode and threshold over what the last look saw, and adds the number of
nodes the domain is planned for.

MK Dec 2026
"""
import threading

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, Logins, Pve, health_answers, seed_domain
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_deadtime as DT, ocfs2_eval as E, ocfs2_state
from pegaprox.globals import cluster_managers


@pytest.fixture
def loop(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_domain_clusters', [None])
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_active_since', [None])
    monkeypatch.setattr(H, '_last_prune', [0.0])
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    monkeypatch.setattr(H, '_stop', threading.Event())
    monkeypatch.setattr(H, 'STEP_MAX', 0)
    logins = Logins(health_answers(pve='9.2.25', fw=N.cluster_fw()))
    monkeypatch.setattr(H, '_opener', logins)
    cluster_managers[CID] = Pve().manager()
    yield logins
    cluster_managers.pop(CID, None)


def look():
    assert H.run_cycle() is True
    v = H.status(CID)['domains'][0]
    return v, {i['code']: i for i in v['items']}


def spread():
    for w, a in zip(N.HB, ('array-a', 'array-b', 'array-c')):
        ocfs2_state.set_lun(CID, w, array_key=a)


def unmeasured(logins, node='node2'):
    logins.answers[node] = logins.answers[node].replace('|cfg defaults polling_interval 5\n', '')


def test_a_standard_domain_hears_of_the_fast_one_it_could_have(loop):
    seed_domain()
    v, items = look()
    dt = v['views']['ocfs2_deadtime']
    assert dt == {'mode': 'standard', 'threshold': 61, 'seconds': 120, 'fast_allowed': True, 'fast_why': 'measured',
                  'fast_ack': True, 'budget_s': 50, 'fast_threshold': 26, 'fast_seconds': 50,
                  'standard_threshold': 31, 'standard_seconds': 60}
    it = items['dead_time_fast_possible']
    assert it['severity'] == 'info' and '50 s instead of 120 s' in it['message']
    assert 'dead_time_fast_possible' not in H.ALERT_CODES and 'dead_time_fast_unbacked' in H.ALERT_CODES


def test_spread_regions_say_so(loop):
    seed_domain()
    spread()
    v, items = look()
    assert (v['views']['ocfs2_deadtime']['fast_why'], v['views']['ocfs2_deadtime']['fast_ack']) == ('spread', False)
    assert items['dead_time_fast_possible']['why'] == 'spread'


def test_nothing_is_said_where_fast_is_not_allowed(loop):
    seed_domain()
    unmeasured(loop)
    v, items = look()
    assert v['views']['ocfs2_deadtime']['fast_allowed'] is False
    assert v['views']['ocfs2_deadtime']['fast_why'] == 'not_spread'
    assert not {'dead_time_fast_possible', 'dead_time_fast_unbacked'} & set(items)


def test_fast_without_spread_regions_or_measured_paths_warns(loop):
    seed_domain()
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=61, basis='measured')
    _v, items = look()
    # measured paths back it, the admin vouched for them
    assert not {'dead_time_fast_possible', 'dead_time_fast_unbacked'} & set(items)
    told = loop.answers['node2']
    unmeasured(loop)
    v, items = look()
    it = items['dead_time_fast_unbacked']
    assert it['severity'] == 'warning' and 'fences every node' in it['message']
    assert v['views']['ocfs2_deadtime']['mode'] == 'fast'
    # spread regions cover an array that stalls, not a failover on node2 its budget cannot tell
    spread()
    v, items = look()
    it = items['dead_time_fast_unbacked']
    assert v['views']['ocfs2_deadtime']['fast_why'] == 'budget_assumed'
    assert it['why'] == 'budget_assumed' and 'node2: multipathd did not tell its polling_interval' in it['message']
    # node2 tells it again
    loop.answers['node2'] = told
    v, items = look()
    assert v['views']['ocfs2_deadtime']['fast_why'] == 'spread' and 'dead_time_fast_unbacked' not in items


def test_fast_the_spread_allowed_warns_once_the_spread_is_gone_though_the_paths_are_measured(loop):
    seed_domain()
    spread()
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=61, basis='spread')
    _v, items = look()
    assert 'dead_time_fast_unbacked' not in items
    # a region change leaves two of three regions on one array; every node still tells every path
    ocfs2_state.set_lun(CID, N.HB[2], array_key='array-a')
    v, items = look()
    assert v['views']['ocfs2_deadtime']['fast_why'] == 'measured'
    it = items['dead_time_fast_unbacked']
    assert it['severity'] == 'warning' and 'never got' in it['message']
    # the same with the admin's word on the measured paths: nothing to warn about
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=21, basis='measured')
    _v, items = look()
    assert 'dead_time_fast_unbacked' not in items
    # a fast row that does not say what allowed it counts as resting on the spread
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=21)
    _v, items = look()
    assert 'dead_time_fast_unbacked' in items


def test_a_basis_is_kept_only_for_the_fast_dead_time():
    for bad in ({'dead_time': 'standard', 'dead_time_basis': 'spread'}, {'dead_time': 'fast', 'dead_time_basis': 'x'}):
        with pytest.raises(ocfs2_state.Ocfs2StateError):
            ocfs2_state._check_domain(dict(_ROW, **bad))
    assert ocfs2_state._check_domain(dict(_ROW, dead_time='fast', dead_time_basis='measured'))['dead_time_basis'] == \
        'measured'
    # an older backup knows no basis
    assert ocfs2_state._check_domain(dict(_ROW))['dead_time_basis'] == ''


_ROW = {'name': N.CLUSTER, 'cluster_id': CID, 'threshold': 31, 'created_at': '2026-12-01T00:00:00+00:00',
        'updated_at': '2026-12-01T00:00:00+00:00'}


def test_the_view_names_no_lun_and_everyone_who_sees_the_status_sees_it(loop):
    seed_domain()
    v, _items = look()
    pub = H.public_view(v)
    assert pub['views']['ocfs2_deadtime'] == v['views']['ocfs2_deadtime']
    assert not any(w in repr(pub['views']['ocfs2_deadtime']) for w in [N.DATA] + list(N.HB))
    assert DT.public(None) is None


def test_the_status_route_puts_the_row_over_the_look(loop):
    seed_domain()
    v, _items = look()
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=61)
    ocfs2_state.update_domain(N.CLUSTER, CID, plan_nodes=12)
    views = [dict(v)]
    R._status_more(CID, views, None)
    dt = views[0]['dead_time']
    assert (dt['mode'], dt['threshold'], dt['seconds'], dt['fast_why'], dt['budget_s']) == \
        ('fast', 21, 40, 'measured', 50)
    assert views[0]['plan_nodes'] == 12


def test_before_the_first_look_the_status_has_the_row_alone(loop):
    seed_domain()
    views = [dict(H.status(CID)['domains'][0])]
    R._status_more(CID, views, None)
    dt = views[0]['dead_time']
    assert (dt['mode'], dt['threshold'], dt['seconds'], dt['fast_allowed'], dt['budget_s']) == \
        ('standard', 61, 120, None, None)
    # a domain row from before plan_nodes reads as its node count
    assert views[0]['plan_nodes'] == 3


def test_a_discovered_domain_is_no_part_of_it():
    got = DT.items(E.Look({'cluster_name': 'ppx', 'nodes': {}, 'managed': False}, {}))
    assert got == ([], [], None, None)
