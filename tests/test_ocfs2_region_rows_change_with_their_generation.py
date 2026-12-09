"""The LUN rows of a domain, its regions and the generation they make.

  a) insert_domain takes the nodes, the regions in o2cb's order and the datastore made
     with the domain in one transaction; the datastore is a region where an entry names
     it. The generation is the sha256 of the cluster.conf the rows make, computed inside
     every helper that changes nodes or regions; update_domain cannot set it.
  b) add_regions appends after the last place, drop_regions leaves a gap, a region added
     again goes last. A heartbeat LUN goes with its region, a datastore LUN only loses its
     place. The last region cannot go, no more than 32 can be there. expect_generation is
     the cluster.conf the job put on the nodes: rows that make another one are refused
     and nothing of the change stays.
  c) A datastore whose LUN is a region leaves only with keep_region, and its LUN stays a
     heartbeat LUN at its place; an import takes such a LUN back as a datastore.
  d) adopt_domain takes the nodes' state: nodes, numbers and regions in their order.
  e) The admin's word on a LUN (array, preference) wins over what the probe finds; the
     region policy and the datastore options are checked as a whole row.

MK Dec 2026
"""
import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state as S

CID = 'c1'
NAME = 'ppregion0001'
NODES = [{'node': f'node{i}', 'number': i, 'ip': f'192.0.2.{10 + i}'} for i in (1, 2, 3)]


def wwid(i):
    return f'3600140500000000000000000000e{i:04x}'


def uuid(i):
    return f'A{i:031X}'


def hb(i, **kw):
    return dict({'wwid': wwid(i), 'uuid': uuid(i), 'role': 'heartbeat'}, **kw)


DATA_WWID, DATA_UUID = '3600140500000000000000000000d0001', 'D' + '0' * 30 + '1'
DATASTORE = dict(storeid='ocfsdata', wwid=DATA_WWID, fs_uuid=DATA_UUID, slots=8, cluster_size=1048576,
                 size_bytes=100 * 2 ** 30, localalloc_mb=4096, snapshot_mode='internal')


def make(luns=None, datastore=DATASTORE, nodes=NODES, **kw):
    return S.insert_domain(CID, NAME, threshold=31, nodes=nodes,
                           luns=luns if luns is not None else
                           [{'wwid': DATA_WWID, 'uuid': DATA_UUID, 'role': 'datastore'}, hb(1), hb(2)],
                           datastore=datastore, **kw)


def d():
    return S.get_domain(NAME, CID)


def places(dom=None):
    return [(r['wwid'], r['position']) for r in (dom or d())['regions']]


def settled():
    dom = d()
    return dom['generation'] == F.generation(dom) and len(dom['generation']) == 64


# --- a) the domain and its first datastore ----------------------------------------------------

def test_a_domain_comes_with_its_regions_and_the_datastore_made_with_it(db):
    gen = make(region_target=3, primary_array='array-a', placement_ack='half_on', pause_on_error=True)
    dom = d()
    assert places(dom) == [(DATA_WWID, 1), (wwid(1), 2), (wwid(2), 3)] and gen == dom['generation'] and settled()
    assert [s['storeid'] for s in dom['datastores']] == ['ocfsdata']
    data = dom['regions'][0]
    assert (data['role'], data['origin'], data['storeid'], data['uuid']) == ('datastore', 'datastore', 'ocfsdata',
                                                                             DATA_UUID)
    assert (dom['region_target'], dom['primary_array'], dom['placement_ack'], dom['pause_on_error']) == \
        (3, 'array-a', 'half_on', True)
    assert F.regions_of(dom) == [(DATA_WWID, DATA_UUID), (wwid(1), uuid(1)), (wwid(2), uuid(2))]


def test_a_datastore_no_entry_names_is_no_region(db):
    make(luns=[hb(1)])
    dom = d()
    assert places(dom) == [(wwid(1), 1)]
    assert [(x['wwid'], x['position'], x['storeid']) for x in dom['luns']] == \
        [(wwid(1), 1, ''), (DATA_WWID, None, 'ocfsdata')]
    assert settled()


@pytest.mark.parametrize('luns', [
    [{'wwid': DATA_WWID, 'uuid': uuid(9), 'role': 'datastore'}],             # not the datastore's volume
    [{'wwid': wwid(9), 'uuid': DATA_UUID, 'role': 'datastore'}],             # not its LUN
    [{'wwid': DATA_WWID, 'uuid': DATA_UUID, 'role': 'datastore'}] * 2,
    [hb(1, wwid=DATA_WWID)],                                                 # the datastore's LUN as heartbeat too
    [hb(1, uuid=DATA_UUID)],
])
def test_a_region_entry_that_does_not_fit_the_datastore_is_refused(db, luns):
    with pytest.raises(S.Ocfs2StateError):
        make(luns=luns)
    assert S.list_domains() == []


def test_a_domain_without_a_region_is_refused(db):
    with pytest.raises(S.Ocfs2StateError):
        make(luns=[])
    assert S.list_domains() == []


def test_the_generation_follows_the_nodes_and_nothing_sets_it_alone(db):
    gen = S.insert_domain(CID, NAME, threshold=31, nodes=[], luns=[hb(1)])
    assert gen == '' and d()['generation'] == ''
    S.insert_domain_node(NAME, 'node1', 1, '192.0.2.11')
    assert settled() and d()['generation'] == F.sha256(F.cluster_conf(NAME, NODES[:1], [uuid(1)]))
    with pytest.raises(S.Ocfs2StateError):
        S.update_domain(NAME, CID, generation='0' * 64)


# --- b) regions come and go -------------------------------------------------------------------

def test_regions_are_appended_after_the_last_place_and_leave_a_gap(db):
    make()
    first = d()['generation']
    assert S.add_regions(NAME, CID, [hb(3), hb(4, array_key='array-b', array_source='probe')]) == [4, 5]
    assert places() == [(DATA_WWID, 1), (wwid(1), 2), (wwid(2), 3), (wwid(3), 4), (wwid(4), 5)] and settled()
    assert d()['generation'] != first
    assert (d()['regions'][4]['array_key'], d()['regions'][4]['array_source']) == ('array-b', 'probe')
    # the datastore leaves the regions and keeps its row; the heartbeat LUN goes with its region
    S.drop_regions(NAME, CID, [DATA_UUID, uuid(2)])
    assert places() == [(wwid(1), 2), (wwid(3), 4), (wwid(4), 5)] and settled()
    assert [x['wwid'] for x in d()['luns']] == [wwid(1), wwid(3), wwid(4), DATA_WWID]
    assert S.wwids_in_use().get(wwid(2)) is None
    # added again, it goes last, as o2cb does it
    assert S.add_regions(NAME, CID, [{'wwid': DATA_WWID, 'uuid': DATA_UUID, 'role': 'datastore'}]) == [6]
    assert places()[-1] == (DATA_WWID, 6) and settled()
    assert F.regions_of(d())[-1] == (DATA_WWID, DATA_UUID)


def test_the_last_region_cannot_go_and_thirty_two_are_the_most(db):
    make(luns=[hb(1)])
    with pytest.raises(S.Ocfs2StateError, match='1 to 32'):
        S.drop_regions(NAME, CID, [uuid(1)])
    S.add_regions(NAME, CID, [hb(i) for i in range(2, 33)])
    assert len(d()['regions']) == 32
    with pytest.raises(S.Ocfs2StateError, match='1 to 32'):
        S.add_regions(NAME, CID, [hb(33)])
    assert len(d()['regions']) == 32 and S.wwids_in_use().get(wwid(33)) is None and settled()


@pytest.mark.parametrize('entries', [
    [hb(1)],                                                                   # a region already
    [{'wwid': DATA_WWID, 'uuid': DATA_UUID, 'role': 'datastore'}],             # likewise
    [{'wwid': wwid(1), 'uuid': uuid(1), 'role': 'datastore'}],                 # no datastore LUN
    [{'wwid': DATA_WWID, 'uuid': uuid(7), 'role': 'datastore'}],
    [hb(7, uuid=uuid(1))], [hb(7, wwid=DATA_WWID)], [hb(7, origin='datastore')], [hb(7, size=1)],
    [hb(7), hb(7)], [], 'nope', [hb(7, array_key='a,b')],
])
def test_a_region_that_cannot_come_is_refused_and_nothing_of_it_stays(db, entries):
    make()
    before = d()
    with pytest.raises(S.Ocfs2StateError):
        S.add_regions(NAME, CID, entries)
    assert d() == before


def test_a_region_another_domain_has_is_refused(db):
    make()
    S.insert_domain('c2', 'ppother00001', threshold=31, nodes=[], luns=[hb(8)])
    for entry in (hb(8), hb(9, uuid=uuid(8)), hb(9, wwid=wwid(8))):
        with pytest.raises(S.Ocfs2StateError, match='ppother00001'):
            S.add_regions(NAME, CID, [entry])
    with pytest.raises(S.Ocfs2StateError):
        S.drop_regions(NAME, CID, [uuid(8)])
    assert len(S.get_domain('ppother00001')['regions']) == 1


def test_rows_that_make_another_cluster_conf_than_the_nodes_got_are_refused(db):
    make()
    before = d()
    after = dict(before, regions=before['regions'] + [{'wwid': wwid(3), 'uuid': uuid(3), 'position': 4}])
    with pytest.raises(S.Ocfs2StateError, match='another cluster.conf'):
        S.add_regions(NAME, CID, [hb(3)], expect_generation='0' * 64)
    assert d() == before
    assert S.add_regions(NAME, CID, [hb(3)], expect_generation=F.generation(after)) == [4]
    gone = dict(d(), regions=[r for r in d()['regions'] if r['uuid'] != uuid(1)])
    with pytest.raises(S.Ocfs2StateError, match='another cluster.conf'):
        S.drop_regions(NAME, CID, [uuid(1)], expect_generation=before['generation'])
    assert len(d()['regions']) == 4
    assert S.drop_regions(NAME, CID, [uuid(1)], expect_generation=F.generation(gone)) == F.generation(gone)


def test_the_probe_writes_back_the_arrays_an_admin_did_not_name(db):
    make(luns=[{'wwid': DATA_WWID, 'uuid': DATA_UUID, 'role': 'datastore'}, hb(1, array_key='rack-1',
                                                                              array_source='admin'), hb(2)])
    assert S.set_probe_arrays(CID, {wwid(1): 'iqn:other', wwid(2): 'iqn:san-a', DATA_WWID: 'iqn:san-a'}) == 2
    got = {r['wwid']: (r['array_key'], r['array_source']) for r in d()['regions']}
    assert got == {wwid(1): ('rack-1', 'admin'), wwid(2): ('iqn:san-a', 'probe'), DATA_WWID: ('iqn:san-a', 'probe')}
    assert S.set_probe_arrays(CID, {wwid(2): 'iqn:san-a'}) == 0
    assert S.set_probe_arrays(CID, {wwid(2): ''}) == 1 and d()['regions'][2]['array_source'] == 'unknown'
    assert S.set_probe_arrays('c9', {DATA_WWID: 'x'}) == 0
    with pytest.raises(S.Ocfs2StateError):
        S.set_probe_arrays(CID, {wwid(2): 'a,b'})
    # an add carries the probe's array along, never over an admin's
    S.drop_regions(NAME, CID, [DATA_UUID])
    S.set_lun(CID, DATA_WWID, array_key='rack-2')
    S.add_regions(NAME, CID, [{'wwid': DATA_WWID, 'uuid': DATA_UUID, 'role': 'datastore', 'array_key': 'iqn:x',
                               'array_source': 'probe'}])
    assert (d()['regions'][-1]['array_key'], d()['regions'][-1]['array_source']) == ('rack-2', 'admin')


# --- c) a datastore whose LUN is a region ------------------------------------------------------

def test_a_datastore_whose_lun_is_a_region_leaves_only_keeping_it(db):
    make()
    with pytest.raises(S.Ocfs2StateError, match='heartbeat region'):
        S.delete_datastore(CID, 'ocfsdata')
    assert [s['storeid'] for s in d()['datastores']] == ['ocfsdata']
    gen = d()['generation']
    assert S.delete_datastore(CID, 'ocfsdata', keep_region=True) is True
    dom = d()
    kept = dom['regions'][0]
    assert dom['datastores'] == [] and (kept['wwid'], kept['role'], kept['origin'], kept['former_storeid'],
                                        kept['position']) == (DATA_WWID, 'heartbeat', 'kept', 'ocfsdata', 1)
    assert dom['generation'] == gen and settled()
    assert S.wwids_in_use()[DATA_WWID]['former_storeid'] == 'ocfsdata'
    # a domain keeps its kept LUN until the regions let it go
    with pytest.raises(S.Ocfs2StateError):
        S.insert_datastore(NAME, **dict(DATASTORE, storeid='again'))
    # an import takes it back as a datastore at the same place
    with pytest.raises(S.Ocfs2StateError, match='carries the volume'):
        S.insert_datastore(NAME, adopt=True, **dict(DATASTORE, storeid='again', fs_uuid='E' * 32))
    S.insert_datastore(NAME, adopt=True, **dict(DATASTORE, storeid='again'))
    back = d()['regions'][0]
    assert (back['role'], back['origin'], back['former_storeid'], back['storeid'], back['position']) == \
        ('datastore', 'datastore', '', 'again', 1) and settled()


def test_a_datastore_that_is_no_region_leaves_with_its_lun(db):
    make(luns=[hb(1)])
    assert S.delete_datastore(CID, 'ocfsdata') is True
    assert [x['wwid'] for x in d()['luns']] == [wwid(1)] and DATA_WWID not in S.wwids_in_use()
    assert S.delete_datastore(CID, 'ocfsdata') is False


def test_an_import_takes_only_a_heartbeat_lun_of_its_own_domain(db):
    make(luns=[hb(1)], datastore=None)
    S.insert_domain('c2', 'ppother00001', threshold=31, nodes=[], luns=[hb(8)])
    for ds in (dict(DATASTORE, wwid=wwid(8), fs_uuid=uuid(8)), dict(DATASTORE, wwid=wwid(5), fs_uuid=uuid(5))):
        with pytest.raises(S.Ocfs2StateError, match='no heartbeat LUN'):
            S.insert_datastore(NAME, adopt=True, **ds)
    assert d()['datastores'] == []


# --- d) taking the nodes' state ----------------------------------------------------------------

def test_the_nodes_state_replaces_nodes_numbers_and_regions(db):
    make()
    S.add_regions(NAME, CID, [hb(3)])
    S.set_lun(CID, wwid(2), array_key='rack-2')
    S.set_pending(NAME, CID, {'kind': 'regions', 'adds': [{'wwid': wwid(4), 'uuid': uuid(4)}], 'removes': [],
                              'old_generation': d()['generation'], 'new_generation': 'e' * 64,
                              'job_id': '0123456789abcdef', 'at': d()['updated_at']})
    added = d()['nodes'][0]['added_at']
    nodes = [NODES[0], {'node': 'node4', 'number': 4, 'ip': '192.0.2.14'}, NODES[1]]
    gen = S.adopt_domain(NAME, CID, nodes=nodes, regions=[
        {'wwid': wwid(2), 'uuid': uuid(2)}, {'wwid': wwid(5), 'uuid': uuid(5), 'array_key': 'rack-5',
                                             'array_source': 'admin'},
        {'wwid': DATA_WWID, 'uuid': DATA_UUID}])
    dom = d()
    assert places(dom) == [(wwid(2), 1), (wwid(5), 2), (DATA_WWID, 3)] and gen == dom['generation'] and settled()
    # the heartbeat LUNs the nodes no longer run go, the datastore stays
    assert {x['wwid'] for x in dom['luns']} == {wwid(2), wwid(5), DATA_WWID}
    assert (dom['regions'][0]['array_key'], dom['regions'][1]['array_source']) == ('rack-2', 'admin')
    assert [n['node'] for n in dom['nodes']] == ['node1', 'node2', 'node4'] and dom['nodes'][0]['added_at'] == added
    assert dom['retired'][-1]['node'] == 'node3' and dom['retired'][-1]['how'] == 'removed'
    assert dom['pending'] is None


@pytest.mark.parametrize('regions', [
    [{'wwid': wwid(9), 'uuid': uuid(1)}],                 # a region of the rows on another LUN
    [{'wwid': wwid(1), 'uuid': uuid(9)}],                 # a LUN of the rows with another region
    [{'wwid': DATA_WWID, 'uuid': uuid(9)}],
    [], [{'uuid': uuid(1)}], [{'wwid': wwid(1), 'uuid': 'x'}],
])
def test_a_nodes_state_that_does_not_fit_the_luns_is_refused(db, regions):
    make()
    before = d()
    with pytest.raises(S.Ocfs2StateError):
        S.adopt_domain(NAME, CID, nodes=NODES, regions=regions)
    assert d() == before
    with pytest.raises(S.Ocfs2StateError):
        S.adopt_domain(NAME, CID, nodes=[], regions=[{'wwid': wwid(1), 'uuid': uuid(1)}])


# --- e) policy, preferences and options --------------------------------------------------------

def test_the_admins_word_on_a_lun(db):
    make()
    lun = S.set_lun(CID, wwid(1), array_key='rack-1', region_pref='prefer')
    assert (lun['array_key'], lun['array_source'], lun['region_pref'], lun['position']) == \
        ('rack-1', 'admin', 'prefer', 2)
    lun = S.set_lun(CID, wwid(1), array_key=None)
    assert (lun['array_key'], lun['array_source'], lun['region_pref']) == ('', 'probe', 'prefer')
    assert S.set_lun(CID, DATA_WWID, region_pref='exclude')['storeid'] == 'ocfsdata'
    assert S.set_lun('c2', wwid(1), region_pref='auto') is None and S.set_lun(CID, wwid(9)) is None
    for kw in ({'array_key': 'a,b'}, {'array_key': ''}, {'array_key': 'x' * 65}, {'region_pref': 'never'}):
        with pytest.raises(S.Ocfs2StateError):
            S.set_lun(CID, wwid(1), **kw)
    assert d()['regions'][1]['region_pref'] == 'prefer'


def test_the_region_policy_is_checked_as_a_whole_row(db):
    make()
    assert S.set_region_policy(NAME, CID, region_target=5) is True and d()['region_target'] == 5
    assert S.set_region_policy(NAME, CID, primary_array='rack-1', placement_ack='half_on') is True
    assert (d()['region_target'], d()['primary_array'], d()['placement_ack']) == (5, 'rack-1', 'half_on')
    assert S.set_region_policy(NAME, CID, primary_array='') is True and d()['primary_array'] == ''
    assert S.set_region_policy('ppnone000001', CID, region_target=3) is False
    for kw in ({'region_target': 2}, {'region_target': 6}, {'region_target': True}, {'primary_array': 'a,b'},
               {'placement_ack': 'x' * 81}):
        with pytest.raises(S.Ocfs2StateError):
            S.set_region_policy(NAME, CID, **kw)
    assert d()['region_target'] == 5


def test_the_datastore_options_are_one_update_and_a_full_image_never_goes_with_a_chain(db):
    make()
    assert S.update_datastore(CID, 'ocfsdata', fill_limit=85, preallocation='full', guest_trim=True,
                              space_reclaim='off', fs_features='refcount unwritten', size_bytes=150 * 2 ** 30,
                              slots=12, localalloc_mb=2048) is True
    ds = d()['datastores'][0]
    assert (ds['fill_limit'], ds['preallocation'], ds['guest_trim'], ds['space_reclaim'], ds['fs_features'],
            ds['size_bytes'], ds['slots'], ds['localalloc_mb']) == (85, 'full', True, 'off', 'refcount unwritten',
                                                                    150 * 2 ** 30, 12, 2048)
    assert S.update_datastore(CID, 'nothere', fill_limit=85) is False
    for kw in ({'preallocation': 'thick'}, {'guest_trim': 1}, {'space_reclaim': 'weekly'},
               {'fs_features': 'Refcount'}, {'snapshot_mode': 'volume-chain'}, {'wwid': wwid(9)}, {'fill_limit': 99}):
        with pytest.raises(S.Ocfs2StateError):
            S.update_datastore(CID, 'ocfsdata', **kw)
    assert d()['datastores'][0]['preallocation'] == 'full'


@pytest.mark.parametrize('mode', ['falloc', 'full'])
def test_an_image_allocated_ahead_is_refused_on_a_volume_chain(db, mode):
    make(datastore=dict(DATASTORE, snapshot_mode='volume-chain'))
    with pytest.raises(S.Ocfs2StateError, match='volume chains'):
        S.update_datastore(CID, 'ocfsdata', preallocation=mode)
    S.update_datastore(CID, 'ocfsdata', preallocation='metadata')
    with pytest.raises(S.Ocfs2StateError, match='volume chains'):
        S.insert_datastore(NAME, **dict(DATASTORE, storeid='other', wwid=wwid(9), fs_uuid=uuid(9),
                                        snapshot_mode='volume-chain', preallocation=mode))
    S.insert_datastore(NAME, **dict(DATASTORE, storeid='other', wwid=wwid(9), fs_uuid=uuid(9), preallocation=mode))
    assert [s['preallocation'] for s in d()['datastores']] == ['metadata', mode]
