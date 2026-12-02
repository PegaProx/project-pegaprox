"""The status of a node that counts a failed region it no longer runs, and the codes around a
region LUN that is gone.

  * a failed bit no region of the node has is heartbeat_failed_bit_stale, critical (an info
    while a region change runs), with the margin it leaves; never heartbeat_region_failed,
    and heartbeat_quorum_lost only for what the running regions lose
  * every margin counts it: the region view, a region LUN on one path, the fence risk of
    slow regions
  * a LUN without a working path says nothing about how long its paths queue

MK Dec 2026
"""
import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_fake_watch import look as wlook, o2hb, of as wof, watch
from _ocfs2_pve import CID
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D, ocfs2_eval as E, ocfs2_state

GOOD = {'pve': '9.3.1', 'fw': N.cluster_fw()}


def target(pending=None):
    FR._db(list(N.HB), [N.DATA], list(N.HB), {}, 4, {})
    d = ocfs2_state.list_domains(CID)[0]
    if pending:
        d = dict(d, pending=pending)
    return H._managed_target(d, running={pending['job_id']} if pending else None)['domain']


def look(t, per_node=None):
    return E.health(t, N.domain(full=False, per_node=per_node), storages=None)


def of(res, code):
    return [i for i in res['items'] if i['code'] == code]


def test_a_failed_bit_no_region_has_is_its_own_code_and_counts(db):
    # regions 0, 1 and 2 run, number 3 was a region that failed and was removed
    t = target()
    res = look(t, per_node={1: {'failed': '3'}})
    stale = of(res, 'heartbeat_failed_bit_stale')
    assert [(i['node'], i['severity'], i['numbers'], i['tolerance']) for i in stale] == [('node1', 'critical', [3], 0)]
    assert 'may lose 0 more region(s) before it fences, not 1' in stale[0]['message']
    assert not of(res, 'heartbeat_region_failed') and not of(res, 'heartbeat_quorum_lost')
    assert res['views']['ocfs2_regions']['tolerance'] == 0
    # the bit next to a failed region that runs: both are named, the margin takes both
    res = look(t, per_node={1: {'failed': '1 3'}})
    (failed,) = of(res, 'heartbeat_region_failed')
    assert failed['message'] == f'node1 reports region {N.REGIONS[1][:8]} (heartbeat LUN {N.HB[1]}) failed.'
    assert (failed['regions'], failed['numbers']) == ([N.REGIONS[1]], [1])
    (lost,) = of(res, 'heartbeat_quorum_lost')
    assert lost['tolerance'] == -1 and 'counts 1 removed one(s) as failed' in lost['message']
    assert [i['numbers'] for i in of(res, 'heartbeat_failed_bit_stale')] == [[3]]


def test_while_a_region_change_runs_the_bit_is_an_info(db):
    pend = {'kind': 'regions', 'job_id': '0123456789abcdef', 'old_generation': '', 'new_generation': 'a' * 64,
            'at': '2026-12-01T00:00:00+00:00', 'adds': [], 'removes': []}
    res = look(target(pending=pend), per_node={2: {'failed': '3'}})
    assert [(i['node'], i['severity']) for i in of(res, 'heartbeat_failed_bit_stale')] == [('node2', 'info')]


def test_a_region_lun_on_one_path_is_critical_where_the_bit_took_the_margin(db):
    res = look(target(), per_node={1: {'failed': '3', 'paths': 1}, 2: {'paths': 1}})
    deg = {(i['node'], i['severity']) for i in of(res, 'heartbeat_lun_degraded')}
    assert deg == {('node1', 'critical'), ('node2', 'warning')}


def test_the_fence_risk_of_slow_regions_counts_the_bit():
    # one of three regions slow on node2: with the bit of a removed region it is the last one
    slow = {2: {'override': {'o2hb': o2hb((1004, 40000, 1004), failed=(5,))}}}
    its, _u, view, _c = watch(wlook(per_node=slow, hbwatch=False))
    (risk,) = wof(its, 'heartbeat_fence_risk')
    assert risk['node'] == 'node2' and risk['margin'] == 1
    assert view['heartbeat']['nodes']['node2']['margin'] == 1
    calm = {2: {'override': {'o2hb': o2hb((1004, 40000, 1004))}}}
    its, _u, _v, _c = watch(wlook(per_node=calm, hbwatch=False))
    assert not wof(its, 'heartbeat_fence_risk')


def test_a_lun_without_a_working_path_says_nothing_of_its_queueing():
    probes = N.domain(per_node={1: {'queueing': 'off'}}, **GOOD)
    devs = probes['node1']['multipath']['devices']
    next(d for d in devs if d['wwid'] == N.HB[1])['active_paths'] = 0
    (short,) = [i for i in D.apd_items(N.DOMAIN, probes)[0] if i['code'] == 'apd_queue_short']
    assert N.HB[1] not in short['wwids'] and N.HB[0] in short['wwids']
    # gone is the only one that reads 'off': nothing to say
    probes = N.domain(**GOOD)
    probes['node1']['mp_extra']['queueing'][N.HB[1]] = {'kind': 'fail', 'checks': 0}
    next(d for d in probes['node1']['multipath']['devices'] if d['wwid'] == N.HB[1])['active_paths'] = 0
    assert 'apd_queue_short' not in {i['code'] for i in D.apd_items(N.DOMAIN, probes)[0]}
    probes['node1']['multipath']['devices'] = [d for d in probes['node1']['multipath']['devices']
                                               if d['wwid'] != N.HB[1]]
    assert 'apd_queue_short' not in {i['code'] for i in D.apd_items(N.DOMAIN, probes)[0]}
