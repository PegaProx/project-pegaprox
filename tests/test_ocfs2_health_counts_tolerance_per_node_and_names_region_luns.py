"""The heartbeat regions in the status (ocfs2_eval.heartbeat_set_items, _path_health and the
status part of ocfs2_regions).

Per node: how many regions it may still lose, from its quorum regions and their failures,
against what the domain's region count is meant to allow; the region set configfs runs and
cluster.conf names against the database, the order, the region LUNs domain.conf lets the
SAN unit wait for, a region on another device than its LUN. Region LUNs get heartbeat codes
for their paths, each LUN once. While a region change of the domain runs, a node between the
old and the new set is an info, not an alarm. Every code that can alert has a fixed title.
Two arrays at half the regions each are both named, and only an acknowledgement of both turns
the warning into a note. Plus the view the panel shows, full for cluster.admin and counts only
for everybody else.

MK Dec 2026
"""
import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_pve import CID
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_state


def target(regions=tuple(N.HB), stores=(N.DATA,), heartbeat=tuple(N.HB), pending=None, **kw):
    FR._db(list(regions), list(stores), list(heartbeat), kw.pop('arrays', {}), kw.pop('target', 4), {})
    d = ocfs2_state.list_domains(CID)[0]
    if pending:
        d = dict(d, pending=pending)
    return H._managed_target(d, running={pending['job_id']} if pending else None)['domain']


def look(t, per_node=None, **kw):
    probes = N.domain(full=False, per_node=per_node, **kw)
    return E.health(t, probes, storages=None)


def codes(res, sev=None):
    return sorted({i['code'] for i in res['items'] if sev is None or i['severity'] == sev})


def test_a_domain_that_runs_its_regions_shows_none_of_the_region_alarms(db):
    res = look(target())
    bad = {'heartbeat_region_set_differs', 'heartbeat_conf_stale', 'region_conf_stale', 'heartbeat_quorum_lost',
           'heartbeat_lun_missing', 'heartbeat_lun_degraded', 'heartbeat_region_wrong_lun'}
    assert not bad & set(codes(res)), codes(res)
    view = res['views']['ocfs2_regions']
    assert view['count'] == 3 and view['tolerance'] == 1 and view['tolerance_design'] == 1
    assert [x['wwid'] for x in view['list']] == list(N.HB)
    assert {v['state'] for v in view['list'][0]['nodes'].values()} == {'live'}


def test_two_of_three_regions_in_quorum_is_a_node_without_margin(db):
    res = look(target(), per_node={2: {'quorum': '0 1'}})
    lost = [i for i in res['items'] if i['code'] == 'heartbeat_quorum_lost']
    assert [(i['node'], i['severity'], i['tolerance'], i['design']) for i in lost] == [('node2', 'critical', 0, 1)]


def test_a_failed_quorum_region_counts_against_the_margin(db):
    res = look(target(), per_node={1: {'failed': '2'}})
    assert ('node1', 'critical') in {(i['node'], i['severity']) for i in res['items']
                                     if i['code'] == 'heartbeat_quorum_lost'}
    assert 'heartbeat_region_failed' in codes(res, 'critical')


def test_nodes_that_run_other_regions_than_the_database_are_named(db):
    t = target(regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,))
    res = look(t)
    crit = codes(res, 'critical')
    assert {'heartbeat_region_set_differs', 'heartbeat_conf_stale', 'region_conf_stale'} <= set(crit)
    item = next(i for i in res['items'] if i['code'] == 'heartbeat_region_set_differs')
    assert item['missing'] == [N.DATA_UUID] and item['extra'] == [N.REGIONS[2]]


def test_while_a_region_change_runs_a_node_between_the_sets_is_an_info(db):
    pend = {'kind': 'regions', 'job_id': '0123456789abcdef', 'old_generation': '', 'new_generation': 'a' * 64,
            'at': '2026-12-01T00:00:00+00:00', 'adds': [{'wwid': N.DATA, 'uuid': N.DATA_UUID}],
            'removes': [{'wwid': N.HB[2], 'uuid': N.REGIONS[2]}]}
    t = target(regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,), pending=pend)
    res = look(t, per_node={3: {'quorum': '0 1'}})
    sev = {(i['code'], i['severity']) for i in res['items']}
    assert ('heartbeat_region_set_differs', 'info') in sev and ('heartbeat_region_set_differs', 'critical') not in sev
    assert ('heartbeat_quorum_lost', 'info') in sev and ('domain_change_pending', 'info') in sev


def test_a_region_lun_down_to_one_path_has_its_own_code_and_counts_once(db):
    t = target(regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,))
    res = look(t, per_node={1: {'paths': 1}})
    deg = [i for i in res['items'] if i['code'] in ('heartbeat_lun_degraded', 'paths_degraded') and i['node'] == 'node1']
    assert sorted((i['code'], i['wwid']) for i in deg) == sorted(
        [('heartbeat_lun_degraded', N.HB[0]), ('heartbeat_lun_degraded', N.HB[1]), ('heartbeat_lun_degraded', N.DATA)])


def test_two_arrays_at_half_each_are_both_named_and_acknowledged_only_together(db):
    arrays = {N.HB[0]: 'east', N.HB[1]: 'west', N.HB[2]: 'east', N.DATA: 'west'}
    target(regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], arrays=arrays)

    def placement(**policy):
        if policy:
            ocfs2_state.set_region_policy(N.CLUSTER, CID, **policy)
        res = look(H._managed_target(ocfs2_state.list_domains(CID)[0])['domain'])
        (it,) = [i for i in res['items'] if i['code'] == 'placement_half_on_one_array']
        return it, res['views']['ocfs2_regions']
    it, view = placement()
    assert it['severity'] == 'warning' and view['half_on'] == ['east', 'west'] and not view['acked']
    assert it['message'] == 'East and west each carry 2 of 4 heartbeat regions: the outage of either one fences ' \
                            'every node.'
    # east named primary and acknowledged alone does not cover the outage of west
    it, view = placement(primary_array='east', placement_ack='half_on:east')
    assert it['severity'] == 'warning' and not view['acked']
    it, view = placement(placement_ack='half_on:east,west')
    assert it['severity'] == 'info' and view['acked'] and it['message'].endswith('(acknowledged).')


def test_every_code_that_can_alert_has_a_title(db):
    t = target(regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=N.HB[:2], stores=(N.DATA,))
    res = look(t, per_node={1: {'paths': 1, 'quorum': '0'}, 2: {'failed': '1'}})
    titles = H.titles()
    for i in res['items']:
        if i['severity'] in ('critical', 'warning'):
            assert i['code'] in titles, i['code']
    for code in ('heartbeat_region_set_differs', 'heartbeat_conf_stale', 'cluster_conf_order', 'heartbeat_lun_missing',
                 'heartbeat_lun_paths_failed', 'heartbeat_lun_degraded', 'region_conf_stale', 'heartbeat_conf_wide',
                 'placement_half_on_one_array', 'heartbeat_regions_few'):
        assert code in titles
    assert 'heartbeat_regions_not_as_planned' in H.info_titles()


def test_few_regions_alarm_only_while_online_changes_could_fix_them(db):
    t = target(regions=[N.HB[0], N.DATA], heartbeat=N.HB[:1], stores=(N.DATA,))
    FR.online_regions(False)
    assert ('heartbeat_regions_few', 'info') in {(i['code'], i['severity']) for i in look(t)['items']}
    ocfs2_state.save_switch('ocfs2_enabled', True)
    FR.online_regions(True)
    assert ('heartbeat_regions_few', 'warning') in {(i['code'], i['severity']) for i in look(t)['items']}
    # two LUNs of the domain could carry one: Rebalance would give one region, a third LUN is the way
    (few,) = [i for i in look(t)['items'] if i['code'] == 'heartbeat_regions_few']
    assert few['message'] == ('2 heartbeat region(s) while 2 LUNs could carry one: one stalled LUN fences every node; '
                              'Add heartbeat LUN with a free LUN gives it a third.')


def test_two_regions_with_a_third_lun_of_the_domain_point_to_rebalance(db):
    t = target(regions=[N.HB[0], N.DATA], heartbeat=N.HB[:1], stores=(N.DATA, N.FREE))
    (few,) = [i for i in look(t)['items'] if i['code'] == 'heartbeat_regions_few']
    assert few['message'].endswith('while 3 LUNs could carry one: one stalled LUN fences every node; Rebalance regions '
                                   'gives the domain 3 or more.')


def test_the_status_view_gives_counts_only_to_a_caller_without_cluster_admin(db):
    res = look(target())
    view = {'domain': N.CLUSTER, 'managed': True, 'display_name': '', 'state': res['state'], 'items': [],
            'unknown': [], 'nodes': {}, 'datastores': [], 'scripts': {}, 'views': res['views']}
    pub = H.public_view(view)['views']['ocfs2_regions']
    assert pub == {'count': 3, 'tolerance': 1, 'tolerance_design': 1, 'arrays': 1, 'verdict': 'one_array'}
    text = repr(pub)
    assert N.HB[0] not in text and N.REGIONS[0] not in text and 'iqn' not in text
