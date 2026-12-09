"""What a region plan says beyond the regions it moves (core/ocfs2_regions.py):

  * a change that takes the domain below its region target (a LUN set to Never and nothing
    to take its place) says so: the count, the LUN set to Never, the pin of 3 regions with a
    mount, a former heartbeat LUN of the domain it could take back by its WWID and label, and
    the way back; the facts say below_target and pinned_after
  * a change after which the running nodes number the regions with a gap says what a reboot
    then does and how the gap closes
  * Add and Release heartbeat LUN with a node whose o2cb is plainly stopped (nothing mounted,
    no other node sees its heartbeat) go ahead and write that node's files while it stays
    stopped, as Rebalance and Repair regions do; a node that runs o2cb and is not seen, or a
    stopped node with a mount, is still refused; a new heartbeat LUN is formatted on a node
    that runs o2cb

MK Dec 2026
"""
import json

import pytest

import _ocfs2_fake_regions as FR
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.core import ocfs2_state

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': True, 'adopt': False, 'absent_ok': False}
FORMER = 'B0000000000000000000000000000009'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    FR.online_regions()
    return e


def _items(p, code):
    return [i for i in p.items if i['code'] == code]


def _known(*entries):
    from pegaprox.core.db import get_db
    conn = get_db().conn
    conn.execute('UPDATE ocfs2_domains SET known_regions = ? WHERE name = ? AND cluster_id = ?',
                 (json.dumps(list(entries)), N.CLUSTER, CID))
    conn.commit()


def _never(env):
    """four regions, the datastore one set to Never: Rebalance takes it off, nothing replaces it"""
    FR.seed(env.c, regions=[N.DATA] + list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,), target=4)
    ocfs2_state.set_lun(CID, N.DATA, region_pref='exclude')


def test_a_rebalance_below_the_target_says_so_with_the_pin_and_the_way_back(env):
    _never(env)
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    assert p.facts['regions']['remove'] == [N.DATA] and p.facts['regions']['count_after'] == 3
    assert p.facts['regions']['below_target'] is True and p.facts['regions']['pinned_after'] is True
    (it,) = _items(p, 'regions_below_target')
    assert it['severity'] == 'warning'
    m = it['message']
    assert m.startswith('The domain goes from 4 to 3 heartbeat regions, below its target of 4 because ocfsdata is set '
                        'to Never and no other LUN can carry one. It tolerates 1 stalled region(s) afterwards.')
    assert 'At 3 regions with a mount o2cb pins every region: none of them can leave until one is added.' in m
    assert 'Add heartbeat LUN with a free LUN brings the domain back to its target.' in m
    assert m.endswith('Once ocfsdata may carry a region again, set it back to Auto and run Rebalance regions.')


def test_a_former_heartbeat_lun_of_the_domain_is_named_by_its_wwid_and_label(env):
    _never(env)
    _known({'uuid': FORMER, 'wwid': N.THICK, 'n': 4})
    (it,) = _items(plan(env, 'regions-apply', APPLY), 'regions_below_target')
    assert (f'{N.THICK} ({N.CLUSTER}-hb4) carried a region of this domain before: Add heartbeat LUN takes it back as '
            f'it is, without formatting, and brings the domain back to its target.') in it['message']
    # one the nodes do not all see, or one the domain runs, is no LUN to take back
    _known({'uuid': FORMER, 'wwid': '3600140500000000000000000000d0099', 'n': 4},
           {'uuid': N.REGIONS[0], 'wwid': N.HB[0], 'n': 1})
    (it,) = _items(plan(env, 'regions-apply', APPLY), 'regions_below_target')
    assert 'carried a region of this domain before' not in it['message']


def test_a_gap_in_the_region_numbers_says_what_a_reboot_does(env):
    _never(env)
    p = plan(env, 'regions-apply', APPLY)
    (it,) = _items(p, 'region_numbers_gap')
    assert it['severity'] == 'warning'
    assert 'node1, node2, node3 as 1, 2, 3' in it['message']
    assert ('numbers them 0 to 2 in cluster.conf order: it then runs them under other numbers than the nodes that did '
            'not reboot (heartbeat_region_numbers_differ, critical)') in it['message']
    assert it['message'].endswith('A region added before that takes the lowest free number and closes the gap (Add '
                                  'heartbeat LUN).')


def test_a_change_that_stays_at_its_target_without_a_gap_says_neither(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,), target=3)
    p = plan(env, 'heartbeat-add', {'wwid': N.FREE, 'array': '', 'placement_ack': True})
    assert p.ok, p.public()['refusals']
    assert not _items(p, 'regions_below_target') and not _items(p, 'region_numbers_gap')
    assert p.facts['regions']['below_target'] is False and p.facts['regions']['pinned_after'] is False


# ---------------------------------------------------------------------------
# a node with o2cb stopped
# ---------------------------------------------------------------------------

def _stop(node):
    node.online = False
    node.mounts = {}
    node.units['o2cb.service'][1] = 'inactive'


def test_add_heartbeat_lun_with_a_stopped_node_writes_its_files_while_it_stays_stopped(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    _stop(env.c.nodes['node1'])
    params = {'wwid': N.FREE, 'array': '', 'placement_ack': True}
    p = plan(env, 'heartbeat-add', params)
    assert p.ok, p.public()['refusals']
    (it,) = _items(p, 'region_node_stopped')
    assert it['severity'] == 'info' and it['node'] == 'node1'
    assert 'regions-offline' in [s['id'] for s in p.steps]
    row = run_job(env, 'heartbeat-add', params)
    assert row['state'] == 'done', row
    # formatted on a node that runs o2cb, and node1 got the new files without o2cb
    (mkfs,) = [c for c in env.c.calls if c[1] == 'mkfs']
    assert mkfs[0] == 'node2'
    d = ocfs2_state.list_domains(CID)[0]
    node1 = env.c.nodes['node1']
    assert len(d['regions']) == 4 and not node1.online
    assert [c for c in env.c.calls if c[0] == 'node1' and c[1] == 'region'] == []


def test_release_with_a_stopped_node_goes_ahead_the_same(env):
    FR.seed(env.c, regions=list(N.HB) + [N.DATA], heartbeat=list(N.HB), stores=(N.DATA,))
    _stop(env.c.nodes['node3'])
    p = plan(env, 'heartbeat-release', {'wwids': [N.HB[0]], 'placement_ack': True})
    assert p.ok, p.public()['refusals']
    assert [i['node'] for i in _items(p, 'region_node_stopped')] == ['node3']


def test_a_running_node_the_others_do_not_see_and_a_stopped_node_with_a_mount_are_refused(env, monkeypatch):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,))
    params = {'wwid': N.FREE, 'array': '', 'placement_ack': True}
    # node3 runs o2cb, but node1 does not see its heartbeat
    plain = env.c.live_numbers
    monkeypatch.setattr(env.c, 'live_numbers', lambda name: [k for k in plain(name) if k != 3])
    p = plan(env, 'heartbeat-add', params)
    assert 'heartbeat_node_missing' in [i['code'] for i in p.refusals]
    assert not _items(p, 'region_node_stopped')
    monkeypatch.setattr(env.c, 'live_numbers', plain)
    # node3 stopped, yet something of OCFS2 is still mounted there
    node3 = env.c.nodes['node3']
    _stop(node3)
    node3.mounts = {'ocfsdata': N.DATA}
    p = plan(env, 'heartbeat-add', params)
    assert {'o2cb_not_running'} <= {i['code'] for i in p.refusals}
    assert not _items(p, 'region_node_stopped')


def test_a_datastore_lun_that_could_take_the_place_and_is_set_to_never_is_named_too(env):
    # the lab: data1 and data2 both set to Never, the note named only data1
    FR.seed(env.c, regions=[N.DATA] + list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE), target=4)
    ocfs2_state.set_lun(CID, N.DATA, region_pref='exclude')
    ocfs2_state.set_lun(CID, N.FREE, region_pref='exclude')
    (it,) = _items(plan(env, 'regions-apply', APPLY), 'regions_below_target')
    store = FR.STORE_IDS[N.FREE]
    assert (f'because ocfsdata is set to Never and no other LUN can carry one ({store} is set to Never as well)'
            in it['message'])
    assert it['message'].endswith(f'Once ocfsdata, {store} may carry a region again, set it back to Auto and run '
                                  f'Rebalance regions.')
