"""A heartbeat region that failed while the domain has 3 regions (Repair regions, Add heartbeat
LUN, the offline repair).

An array that unmaps a region LUN leaves the map on every node that ran it: the region fails,
its LUN is not gone. o2cb lets no region go at 3 or fewer while anything is mounted, and no
heartbeat LUN is added while a region is failed, so the advice of a release (add a LUN first)
does not work there.

  * Repair regions is refused with the ways that do work: the LUN back, or the domain down
    for the repair
  * the repair with the domain down leaves out a LUN whose map has no active path: o2cb could
    not start its region; the others stay, and a small empty LUN fills up to the target
  * the failed bit a removed region would leave is said as it is: at 2 regions it costs no
    region of tolerance, and the plan does not claim it does
  * Add heartbeat LUN, refused while the region is failed, speaks of no removed region: the bit
    is the failed region's own
  * a release at 3 keeps its own advice
  * a Repair while a heartbeat write hangs, before the region failed, changes nothing and
    says why, and what works once it failed: at 3 regions with a mount not Repair regions

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_kernel as FK
import _ocfs2_fake_regions as FR
from _ocfs2_fake_kernel import fail
from _ocfs2_flows import NODES, plan

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
ADD = {'array': '', 'placement_ack': False}
HB2 = FR.UUIDS[N.HB[1]]


@pytest.fixture
def env(db, monkeypatch):
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA,))
    return e


def pathless(monkeypatch, wwid):
    """The map of `wwid` stays on every node, with no active path: an unmap on the array."""
    real = N.bodies

    def bodies(i, **kw):
        b = real(i, **kw)
        out = []
        for ln in b['multipath']:
            parts = ln.split(' ')
            if parts[0] == wwid and len(parts) == 4 and parts[3].isdigit():
                ln = ' '.join(parts[:3] + ['0'])
            elif parts[0] == wwid and 'active ready' in ln:
                ln = ln.replace('active ready', 'failed faulty')
            out.append(ln)
        b['multipath'] = out
        return b
    monkeypatch.setattr(N, 'bodies', bodies)


def test_repair_at_three_names_the_lun_or_the_domain_down(env):
    fail(env, N.HB[1])
    p = plan(env, 'regions-apply', APPLY)
    (pin,) = [i for i in p.refusals if i['code'] == 'region_pinned']
    text = pin['message']
    assert f'Region(s) {HB2} failed, and no heartbeat LUN is added while a region is failed' in text
    assert 'bring its LUN back' in text and 'Take the domain down for it' in text
    assert 'add 1 heartbeat LUN' not in text and 'keep the LUN' not in text
    (stay,) = [i for i in p.items if i['code'] == 'failed_bit_stays']
    assert 'with 2 regions they may lose 0 more before they fence either way' in stay['message']
    assert ', not 0' not in stay['message']


def test_a_release_at_three_keeps_its_own_advice(env):
    p = plan(env, 'heartbeat-release', {'wwids': [N.HB[1]], 'placement_ack': False})
    (pin,) = [i for i in p.refusals if i['code'] == 'region_pinned']
    assert 'add 1 heartbeat LUN(s) first, or keep the LUN as a heartbeat LUN' in pin['message']


def test_heartbeat_add_while_a_region_failed_speaks_of_no_removed_region(env):
    fail(env, N.HB[1])
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[2]))
    assert 'heartbeat_region_failed' in {i['code'] for i in p.refusals}
    assert not [i for i in p.items if i['code'] in ('failed_bit_stays', 'failed_bit_cleared')]
    assert p.facts['regions']['failed_bits']['node1'] == {'before': [1], 'after': [1], 'cleared': []}


def test_the_repair_with_the_domain_down_leaves_out_a_lun_without_a_path(env, monkeypatch):
    fail(env, N.HB[1])
    for n in NODES:
        node = env.c.nodes[n]
        node.online = False
        node.units['o2cb.service'] = ['enabled', 'inactive']
        node.mounts.clear()
    pathless(monkeypatch, N.HB[1])
    p = plan(env, 'regions-apply', APPLY)
    assert HB2 in p.ctx['offline']['drop'], p.public()['refusals']
    # both other regions stay, the empty HB[2] makes the third
    assert [r['wwid'] for r in p.facts['regions']['after']] == [N.HB[0], N.DATA, N.HB[2]]
    assert p.facts['regions']['remove'] == [N.HB[1]] and p.facts['regions']['formats'] == [N.HB[2]]


def test_a_repair_while_a_write_hangs_says_so_though_nothing_changes(env):
    # past half the dead time of 120 s on two nodes, not failed yet
    env.k.elapsed.update({('node1', HB2): 65000, ('node2', HB2): 66000})
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok and p.ctx['region_change'] is None
    (it,) = [i for i in p.items if i['code'] == 'regions_as_planned']
    assert it['message'] == (f'Every node runs the regions PegaProx picks; nothing changes on the nodes. A heartbeat '
                             f'write hangs (region {HB2[:8]} (heartbeat LUN {N.HB[1]}) on node1 65 s, node2 66 s; the '
                             f'dead time is 120 s): the region is not failed, so nothing changes now; once it fails, '
                             f'bring its LUN back (the region writes again and clears its failed bit by itself), or '
                             f'run Repair regions with Take the domain down for it: at 3 regions with a mount o2cb '
                             f'lets none go.')
    env.k.elapsed.clear()
    (it,) = [i for i in plan(env, 'regions-apply', APPLY).items if i['code'] == 'regions_as_planned']
    assert 'hangs' not in it['message']


def test_at_four_regions_a_hanging_write_is_left_to_repair_regions(db, monkeypatch):
    e = FK.env(monkeypatch)
    FR.seed(e.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA,))
    e.k.elapsed.update({('node1', HB2): 65000})
    (it,) = [i for i in plan(e, 'regions-apply', APPLY).items if i['code'] == 'regions_as_planned']
    assert it['message'].endswith('once it fails, Repair regions removes it.')
