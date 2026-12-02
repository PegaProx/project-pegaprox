"""What decides whether a node that loses its SAN removes itself (ocfs2_datapath.apd_items).

With the heartbeat on the data LUNs a node that loses every path fences after the dead time
and HA restarts its guests. What keeps that from happening is named: a LUN that queues I/O
forever (critical - a node that loses only that LUN never fences, its guests freeze), path
loss turning into I/O errors in under 20 s (OCFS2 then remounts read-only during a controller
failover), queue_without_daemon, a fence method other than reset. An array that carries
fewer than half of the regions does not fence when it alone is lost: information.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_eval as E
from _ocfs2_node import CLUSTER, DATA, DOMAIN, HB, REGIONS, cluster_fw, domain

GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}


def codes(items, severity=None):
    return [(i['code'], i.get('node')) for i in items if severity is None or i['severity'] == severity]


def test_a_healthy_domain_only_says_what_a_lost_san_leads_to():
    items, view = D.apd_items(dict(DOMAIN, threshold=31), domain(**GOOD))
    assert codes(items) == [('apd_reaction', None)]
    assert view == {'dead_time_s': 60, 'ha_recovery_s': E.HA_RECOVERY_S}
    assert 'after about 60 s' in items[0]['message']


def test_a_lun_that_queues_forever_is_critical_per_node_with_its_luns():
    probes = domain(per_node={2: {'queueing': 'on'}}, **GOOD)
    items, _v = D.apd_items(DOMAIN, probes)
    (it,) = [i for i in items if i['code'] == 'apd_queue_forever']
    assert (it['severity'], it['node']) == ('critical', 'node2')
    assert it['wwids'] == list(dict.fromkeys(HB + [DATA])) and 'overrides' in it['message']


@pytest.mark.parametrize('queueing,polling,short', [
    ('off', 5, True), ('3 chk', 5, True), ('4 chk', 5, False), ('6 chk', 5, False), ('2 chk', 10, False),
])
def test_queueing_shorter_than_twenty_seconds_is_a_warning(queueing, polling, short):
    probes = domain(per_node={1: {'queueing': queueing, 'polling': polling}}, **GOOD)
    got = codes(D.apd_items(DOMAIN, probes)[0], 'warning')
    assert (('apd_queue_short', 'node1') in got) is short


def test_queue_without_daemon_and_a_panic_fence_are_warnings():
    probes = domain(**GOOD)
    probes['node3']['mp_extra']['config']['overrides']['queue_without_daemon'] = 'yes'
    probes['node1']['configfs']['clusters'][CLUSTER]['fence_method'] = 'panic'
    got = codes(D.apd_items(DOMAIN, probes)[0], 'warning')
    assert ('mp_queue_without_daemon', 'node3') in got and ('fence_method_not_reset', 'node1') in got


def _regions(*arrays):
    return [{'wwid': w, 'uuid': r, 'array_key': a, 'position': k}
            for k, (w, r, a) in enumerate(zip(HB + ['X1'], REGIONS + ['A0000000000000000000000000000004'], arrays), 1)]


def test_an_array_with_fewer_than_half_the_regions_does_not_fence_alone():
    dom = dict(DOMAIN, regions=_regions('array-a', 'array-a', 'array-a', 'array-b'),
               luns=[{'wwid': DATA, 'role': 'datastore', 'array_key': 'array-c'}])
    (it,) = [i for i in D.apd_items(dom, domain(**GOOD))[0] if i['code'] == 'apd_partial_array']
    assert it['severity'] == 'info' and it['arrays'] == ['array-b', 'array-c']
    # each one on its own, not both together
    assert it['message'].startswith('Losing either array-b or array-c alone does not fence a node (4 regions in all)')
    dom = dict(DOMAIN, regions=_regions('array-a', 'array-a', 'array-a', 'array-b'))
    (it,) = [i for i in D.apd_items(dom, domain(**GOOD))[0] if i['code'] == 'apd_partial_array']
    assert it['message'].startswith('Losing array-b alone does not fence a node')
    dom = dict(DOMAIN, regions=_regions('array-a', 'array-b', 'array-c', 'array-d'))
    (it,) = [i for i in D.apd_items(dom, domain(**GOOD))[0] if i['code'] == 'apd_partial_array']
    assert it['message'].startswith('Losing any one of array-a, array-b, array-c or array-d alone does not fence')
    # two and two: losing either loses half the regions, which fences
    dom = dict(DOMAIN, regions=_regions('array-a', 'array-a', 'array-b', 'array-b'))
    assert 'apd_partial_array' not in [c for c, _n in codes(D.apd_items(dom, domain(**GOOD))[0])]
    # an array PegaProx does not know says nothing
    dom = dict(DOMAIN, regions=_regions('array-a', '', 'array-a', 'array-b'))
    assert 'apd_partial_array' not in [c for c, _n in codes(D.apd_items(dom, domain(**GOOD))[0])]


def test_the_queue_forever_item_replaces_the_budget_warning_in_the_status():
    res = E.health(DOMAIN, domain(per_node={1: {'queueing': 'on'}}, **GOOD))
    found = {i['code'] for i in res['items']}
    assert 'apd_queue_forever' in found and 'threshold_budget_unknown' not in found
