"""A datastore whose LUN carries a heartbeat region is in the region list and in the
datastore list of a domain: its paths are looked at once, and a missing or degraded map
gives one item per node, not two, with the heartbeat code. The region LUNs keep their order in
the status.

MK Dec 2026
"""
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E

DATA = '3600140500000000000000000000d0001'
HB = '3600140500000000000000000000e0001'


def _look(domain, devices):
    probe = {'readable': True, 'multipath': {'state': 'ok', 'devices': devices}}
    return E.Look(dict(domain, nodes={'node1': {}}), {'node1': probe})


def test_a_degraded_region_datastore_is_one_item():
    domain = {'hb_wwids': [DATA, HB], 'datastores': [{'storeid': 'ocfsdata', 'wwid': DATA}]}
    items = E._path_health(_look(domain, [{'wwid': DATA, 'active_paths': 1, 'total_paths': 2},
                                          {'wwid': HB, 'active_paths': 2, 'total_paths': 2}]))
    assert [(i['code'], i['wwid']) for i in items] == [('heartbeat_lun_degraded', DATA)]
    items = E._path_health(_look(domain, []))
    assert [(i['code'], i['wwid']) for i in items] == [('heartbeat_lun_missing', DATA), ('heartbeat_lun_missing', HB)]
    # a datastore that carries no region keeps the plain codes
    plain = {'hb_wwids': [HB], 'datastores': [{'storeid': 'ocfsdata', 'wwid': DATA}]}
    items = E._path_health(_look(plain, [{'wwid': DATA, 'active_paths': 1, 'total_paths': 2},
                                         {'wwid': HB, 'active_paths': 2, 'total_paths': 2}]))
    assert [(i['code'], i['wwid']) for i in items] == [('paths_degraded', DATA)]


def test_the_status_lists_the_region_luns_in_their_order():
    d = {'cluster_id': 'c1', 'name': 'ppstatus0001', 'display_name': '', 'threshold': 31, 'generation': '',
         'nodes': [{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'}],
         'regions': [{'wwid': HB, 'uuid': 'A' * 32, 'position': 2}, {'wwid': DATA, 'uuid': 'D' * 32, 'position': 5}],
         'datastores': [{'storeid': 'ocfsdata', 'wwid': DATA, 'fs_uuid': 'D' * 32, 'size_bytes': 1, 'slots': 8,
                         'localalloc_mb': 0, 'fill_limit': 90}]}
    assert H._managed_target(d)['domain']['hb_wwids'] == [HB, DATA]
    assert H._managed_target(dict(d, regions=[]))['domain']['hb_wwids'] == []
