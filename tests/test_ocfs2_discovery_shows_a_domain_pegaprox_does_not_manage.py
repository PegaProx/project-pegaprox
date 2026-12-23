"""An OCFS2 domain that runs on the nodes (or is configured there) but is not in the database
shows up as found and not managed: its nodes, its heartbeat regions and its datastores with
the PVE storages that point into them. Nothing is written anywhere.

MK Nov 2026
"""
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import CLUSTER, DATA, DATA_UUID, FREE, HB, REGIONS, STORAGES, domain


def test_a_running_domain_unknown_to_the_database_is_found():
    found = E.discover(domain(full=False), storages=STORAGES)
    assert len(found) == 1
    d = found[0]
    assert d['cluster_name'] == CLUSTER and d['heartbeat_mode'] == 'global' and d['dead_threshold'] == 61
    assert d['members'] == ['node1', 'node2', 'node3'] and d['regions'] == REGIONS
    assert d['nodes']['node2'] == {'online': True, 'configured': True, 'members': ['node1', 'node2', 'node3'],
                                   'local_number': 2}
    ds, = d['datastores']
    assert ds['uuid'] == DATA_UUID and ds['label'] == 'ocfsdata' and ds['mountpoint'] == '/mnt/pve/ocfsdata'
    assert ds['mounted_on'] == ['node1', 'node2', 'node3'] and ds['wwid'] == DATA
    assert ds['storages'] == ['ocfschain', 'ocfsdata']
    assert d['items'][0]['code'] == 'domain_unmanaged' and d['items'][0]['severity'] == 'info'


def test_a_managed_domain_is_not_shown_again():
    assert E.discover(domain(), managed={CLUSTER}, storages=STORAGES) == []


def test_a_node_configured_for_the_domain_but_offline_in_it():
    probes = domain(per_node={3: {'configfs_clusters': [], 'mounted': False}})
    d = E.discover(probes, storages=STORAGES)[0]
    assert d['nodes']['node3'] == {'online': False, 'configured': True, 'members': [], 'local_number': None}
    assert d['datastores'][0]['mounted_on'] == ['node1', 'node2']


def test_a_full_probe_also_finds_an_unmounted_datastore_of_the_domain():
    probes = domain()
    for p in probes.values():
        rows = p['ocfs2_devs']['rows']
        rows.append({'device': f'/dev/mapper/{FREE}', 'stack': 'o2cb', 'cluster': CLUSTER, 'global': True,
                     'uuid': 'D0000000000000000000000000000002', 'label': 'second'})
    d = E.discover(probes, storages=STORAGES)[0]
    second = next(x for x in d['datastores'] if x['uuid'] == 'D0000000000000000000000000000002')
    assert second == {'uuid': 'D0000000000000000000000000000002', 'label': 'second', 'mountpoint': None,
                      'mounted_on': [], 'wwid': FREE, 'storages': [], 'region': False}
    # the heartbeat LUNs carry OCFS2 too, but they are regions, not datastores
    assert {x['uuid'] for x in d['datastores']} == {DATA_UUID, 'D0000000000000000000000000000002'}
    assert [(r['wwid'], r['role']) for r in d['region_list']] == [(w, 'heartbeat') for w in HB]
    # an unmounted data LUN that heartbeats is still a datastore, flagged as a region
    for p in probes.values():
        p['configfs']['clusters'][CLUSTER]['regions']['D0000000000000000000000000000002'] = {'dev': None}
    d = E.discover(probes, storages=STORAGES)[0]
    second = next(x for x in d['datastores'] if x['uuid'] == 'D0000000000000000000000000000002')
    assert second['region'] is True
    assert ('D0000000000000000000000000000002', 'datastore') in {(r['uuid'], r['role']) for r in d['region_list']}


def test_nodes_that_could_not_be_read_are_named():
    probes = domain(full=False)
    probes['node3'] = P.unreadable('no answer', node='node3')
    d = E.discover(probes, storages=STORAGES)[0]
    assert d['unreadable'] == ['node3'] and 'node3' not in d['nodes']


def test_nodes_that_never_ran_o2cb_show_no_domain():
    from _ocfs2_node import FRESH
    assert E.discover(domain(**FRESH), storages=STORAGES) == []
