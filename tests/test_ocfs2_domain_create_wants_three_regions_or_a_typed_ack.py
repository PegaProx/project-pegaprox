"""A new domain starts with 3 heartbeat regions (ocfs2_regions.plan_domain_create): with one,
a stall of its LUN past the dead time - a thin pool that runs full, a controller failover
past the path budget - reboots every node, and that LUN carries guest I/O. Fewer than 3 LUNs
that can carry a region are refused unless the admin confirms the single region; the plan
tells the wizard how many heartbeat LUNs would reach the target. An array carrying half or
more of them needs the admin's word; on two arrays the count is odd, so that only one of them
does.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import make_env, plan


@pytest.fixture
def env(db, monkeypatch):
    return make_env(monkeypatch)


def codes(p):
    return {i['code'] for i in p.refusals}


def test_the_datastore_lun_alone_is_refused_without_the_confirmation(env):
    p = plan(env, 'domain-create', FR.create_params())
    assert codes(p) == {'regions_too_few'} and 'Add 2 small heartbeat LUN(s)' in p.refusals[0]['message']
    assert p.facts['suggested_hb'] == 3
    p = plan(env, 'domain-create', FR.create_params(single_region_ack=True))
    assert p.ok, p.public()['refusals']
    assert p.facts['regions']['count_after'] == 1
    assert 'regions_single' in {i['code'] for i in p.items}


def test_one_heartbeat_lun_is_not_enough_either(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:1]))
    assert codes(p) == {'regions_too_few'} and 'Add 1 small' in p.refusals[0]['message']


def test_two_heartbeat_luns_reach_three(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    assert p.ok and p.facts['regions']['count_after'] == 3 and p.facts['suggested_hb'] == 1


def test_the_confirmation_is_part_of_what_the_admin_agreed_to(env):
    a = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    b = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2], single_region_ack=True))
    assert a.digest() != b.digest()


def test_half_on_one_named_array_needs_the_admins_word(env):
    params = FR.create_params(hb=N.HB[:2], arrays=['east', 'west'], array='east')
    p = plan(env, 'domain-create', params)
    assert codes(p) == {'placement_needs_ack'}
    p = plan(env, 'domain-create', dict(params, placement_ack=True, primary_array='east'))
    assert p.ok and p.facts['regions']['verdict_after'] == 'half_on' and p.facts['regions']['acked']
    assert 'placement_primary_array' in {i['code'] for i in p.items}


def test_one_array_names_no_array_as_carrying_half(env):
    p = plan(env, 'domain-create', FR.create_params(hb=N.HB[:2]))
    r = p.facts['regions']
    assert r['verdict_after'] == 'one_array' and (r['half_on_array'], r['half_on_arrays']) == ('', [])


def test_four_luns_on_two_arrays_start_with_three_regions_so_only_one_array_fences(env):
    params = FR.create_params(hb=list(N.HB), arrays=['east', 'west', 'west'], array='east')
    p = plan(env, 'domain-create', params)
    r = p.facts['regions']
    assert r['count_after'] == 3 and r['per_array_after'] == {'east': 1, 'west': 2}
    assert (r['half_on_array'], r['half_on_arrays']) == ('west', ['west'])
    (it,) = [i for i in p.items if i['code'] == 'regions_odd_for_two_arrays']
    assert it['message'] == '3 regions rather than 4: with 4, east and west would each carry half of them, and the ' \
                            'outage of either one would fence every node.'
    assert codes(p) == {'placement_needs_ack'}
    assert plan(env, 'domain-create', dict(params, placement_ack=True)).ok


def test_four_heartbeat_luns_at_half_on_each_of_two_arrays_name_both(env):
    # target 3 and four heartbeat LUNs, which always carry a region: no odd count fits
    params = FR.create_params(hb=list(N.HB) + [N.FREE], arrays=['east', 'west', 'east', 'west'], array='east',
                              region_target=3)
    p = plan(env, 'domain-create', params)
    (it,) = p.refusals
    assert it['code'] == 'placement_needs_ack' and it['message'].startswith(
        'East and west would each carry half of the regions, and the outage of either one fences every node')
    p = plan(env, 'domain-create', dict(params, placement_ack=True))
    assert p.ok and p.facts['regions']['half_on_arrays'] == ['east', 'west']


@pytest.mark.parametrize('target,arrays,count', [
    # the target asked for: the heartbeat LUNs alone, the datastore LUN carries none
    (3, ['', '', ''], 3),
    # the default target, but an odd count over two arrays
    (4, ['east', 'west', 'west'], 3),
    (4, ['', '', ''], 4),
    (5, ['', '', ''], 4),
], ids=['target-3', 'two-arrays', 'target-4', 'target-5'])
def test_the_plan_names_the_regions_its_own_region_plan_gives(env, target, arrays, count):
    # the preflight counts with the default target and takes every LUN as able; the plan says
    # what it adds, as its facts do
    p = plan(env, 'domain-create', FR.create_params(hb=list(N.HB), arrays=arrays, array='east' if 'east' in arrays
                                                    else '', region_target=target, placement_ack=True))
    assert p.facts['regions']['count_after'] == count
    (it,) = [i for i in p.items if i['code'] == 'regions_planned']
    assert (it['count'], it['tolerance']) == (count, p.facts['regions']['tolerance_after'])
    assert it['message'] == (f'{count} of these 4 LUN(s) would carry a heartbeat region; the domain then may lose '
                             f'{p.facts["regions"]["tolerance_after"]} of them without fencing.')
