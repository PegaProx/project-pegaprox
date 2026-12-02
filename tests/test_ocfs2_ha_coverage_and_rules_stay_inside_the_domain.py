"""The HA coverage of the guests on the datastores (ocfs2_datapath.ha_items).

A node that fences itself takes its guests down; only HA brings them back. Running guests
that are no HA resource (or one HA ignores) are a warning on a managed domain that expects
HA, information where the domain says it does not or PegaProx does not manage it; stopped
ones and templates are not. Where the cluster has nodes outside the domain, an HA guest must
be held to domain nodes by a strict node-affinity rule (Proxmox VE 9) or a restricted group
(Proxmox VE 8): HA picks recovery nodes without looking at storage. The timing invariant is
checked once HA covers a guest here. Lists are read only when there is a guest to judge, and
a list that cannot be read is unknown.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_eval as E
from _ocfs2_node import CLUSTER_NODES, DOMAIN

OUTSIDE = CLUSTER_NODES + [{'node': 'node4', 'name': 'node4', 'nodeid': '4', 'ring0_addr': '192.0.2.14'}]


def g(vmid, status='running', template=False):
    return {'node': 'node1', 'vmid': vmid, 'type': 'qemu', 'config': {}, 'status': status, 'template': template}


def look(guests, lists, *, managed=True, ha_expected=True, threshold=31, cluster_nodes=CLUSTER_NODES):
    asked = []

    def read(path):
        asked.append(path)
        return lists.get(path)
    dom = dict(DOMAIN, managed=managed, ha_expected=ha_expected, threshold=threshold)
    lk = E.Look(dom, {}, guests=guests, lists=read, cluster_nodes=cluster_nodes)
    lk.asked = asked
    return lk


def run(lk):
    items, unknown, cov = D.ha_items(lk)
    return {i['code']: i for i in items}, unknown, cov


def test_running_guests_without_ha_are_a_warning_where_ha_is_expected():
    lists = {'/cluster/ha/resources': [{'sid': 'vm:102', 'state': 'started', 'max_restart': 2},
                                       {'sid': 'vm:103', 'state': 'ignored'}]}
    got, unknown, cov = run(look([g(101), g(102), g(103), g(104, 'stopped'), g(105, 'stopped', True)], lists))
    assert unknown == []
    assert got['guests_without_ha']['severity'] == 'warning' and got['guests_without_ha']['vmids'] == [101, 103]
    assert got['guests_stopped_without_ha']['vmids'] == [104]
    assert cov == {'running_without_ha': 2, 'stopped_without_ha': 1, 'vmids': [101, 103]}


@pytest.mark.parametrize('kw', [{'ha_expected': False}, {'managed': False}])
def test_where_ha_is_not_expected_they_are_only_noted(kw):
    got, _u, _c = run(look([g(101)], {'/cluster/ha/resources': []}, **kw))
    assert got['guests_without_ha']['severity'] == 'info'


def test_without_a_guest_to_judge_no_list_is_read():
    lk = look([g(101, None), g(102, 'stopped', True)], {})
    assert D.ha_items(lk) == ([], [], None) and lk.asked == []


def test_a_list_that_cannot_be_read_is_unknown_and_takes_nothing_away():
    got, unknown, cov = run(look([g(101)], {}))
    assert got == {} and cov is None
    assert unknown == [{'node': None, 'what': 'HA resources', 'why': 'the HA resource list could not be read'}]


def test_restarts_and_timing_are_checked_once_ha_covers_a_guest():
    res = [{'sid': 'vm:101', 'state': 'started'}]
    got, _u, _c = run(look([g(101)], {'/cluster/ha/resources': res}, threshold=61))
    assert got['ha_max_restart_low']['vmids'] == [101] and got['ha_timing_invariant']['severity'] == 'warning'
    got, _u, _c = run(look([g(101)], {'/cluster/ha/resources': [dict(res[0], max_restart=3)]}, threshold=31))
    assert 'ha_max_restart_low' not in got and 'ha_timing_invariant' not in got


HA = {'/cluster/ha/resources': [{'sid': f'vm:{v}', 'state': 'started', 'max_restart': 2, 'group': 'san'}
                                for v in (101, 102, 103, 104)]}


def test_pve9_rules_hold_a_guest_only_when_strict_and_inside_the_domain():
    rules = [{'rule': 'a', 'type': 'node-affinity', 'resources': 'vm:101', 'nodes': 'node1:2,node2', 'strict': 1},
             {'rule': 'b', 'type': 'node-affinity', 'resources': 'vm:102', 'nodes': 'node1,node2', 'strict': 0},
             {'rule': 'c', 'type': 'node-affinity', 'resources': 'vm:103,vm:101', 'nodes': 'node3,node4', 'strict': 1},
             {'rule': 'd', 'type': 'resource-affinity', 'resources': 'vm:104,vm:101', 'affinity': 'negative'}]
    got, unknown, _c = run(look([g(v) for v in (101, 102, 103, 104)], dict(HA, **{'/cluster/ha/rules': rules}),
                                cluster_nodes=OUTSIDE))
    # 101 is held strictly but also named with node4; 102 not strictly; 103 with node4; 104 by no node rule
    assert got['ha_rule_outside_domain']['vmids'] == [101, 102, 103, 104] and unknown == []
    rules[0]['resources'], rules[2]['resources'] = 'vm:101,vm:104', 'vm:103'
    got, _u, _c = run(look([g(v) for v in (101, 102, 103, 104)], dict(HA, **{'/cluster/ha/rules': rules}),
                           cluster_nodes=OUTSIDE))
    assert got['ha_rule_outside_domain']['vmids'] == [102, 103]


def test_pve8_groups_stand_in_where_the_rules_list_is_not_there():
    groups = [{'group': 'san', 'nodes': 'node1,node2:1,node3', 'restricted': 1}]
    got, unknown, _c = run(look([g(101)], dict(HA, **{'/cluster/ha/groups': groups}), cluster_nodes=OUTSIDE))
    assert 'ha_rule_outside_domain' not in got and unknown == []
    for bad in ({'restricted': 0}, {'nodes': 'node1,node4'}, {'group': 'other'}):
        got, _u, _c = run(look([g(101)], dict(HA, **{'/cluster/ha/groups': [dict(groups[0], **bad)]}),
                               cluster_nodes=OUTSIDE))
        assert got['ha_rule_outside_domain']['vmids'] == [101], bad
    got, unknown, _c = run(look([g(101)], HA, cluster_nodes=OUTSIDE))
    assert 'ha_rule_outside_domain' not in got and unknown[0]['what'] == 'HA rules'


def test_a_cluster_of_domain_nodes_only_has_no_rule_to_check():
    lk = look([g(101)], HA)
    got, unknown, _c = run(lk)
    assert 'ha_rule_outside_domain' not in got and '/cluster/ha/rules' not in lk.asked
