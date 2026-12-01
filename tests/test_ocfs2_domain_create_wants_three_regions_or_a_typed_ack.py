"""A new domain starts with 3 heartbeat regions (ocfs2_regions.plan_domain_create): with one,
a stall of its LUN past the dead time - a thin pool that runs full, a controller failover
past the path budget - reboots every node, and that LUN carries guest I/O. Fewer than 3 LUNs
that can carry a region are refused unless the admin confirms the single region; the plan
tells the wizard how many heartbeat LUNs would reach the target. An array carrying half or
more of them needs the admin's word.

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
