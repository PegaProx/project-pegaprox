"""The OCFS2 check on PUT .../datacenter/firewall/options (api/vms.py) holds for every value
that would switch the cluster firewall on, not just the four spellings it knew.

The body goes to Proxmox VE form-encoded: a list for enable becomes one field per entry,
and a whole body that is a list of pairs becomes those fields - so neither may pass the
check by not looking like "1". PVE reads enable as a whole number, and any number above 0
switches the firewall on: only a value that is plainly off skips the check.

MK Nov 2026
"""
import types

import pytest

from _ocfs2_flows import CID, Cluster, db_domain, make_env

URL = f'/api/clusters/{CID}/datacenter/firewall/options'


@pytest.fixture
def world(api, seed, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True))
    env.mgr._create_session.return_value.put.return_value = types.SimpleNamespace(status_code=200, text='{}')
    api.set_manager(CID, env.mgr)
    env.admin = api.as_user(seed.user('root', role='admin'))
    db_domain()
    return env


def _sent(env):
    return env.mgr._create_session.return_value.put.call_count


@pytest.mark.parametrize('enable', [2, '2', '01', ' On ', 'TRUE', True])
def test_any_value_that_switches_it_on_is_checked(world, enable):
    r = world.admin.put(URL, json={'enable': enable})
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_FIREWALL_RULE_MISSING', r.get_json()
    assert _sent(world) == 0


@pytest.mark.parametrize('enable', [['1'], [1], ['0', '1'], {'1': 0}])
def test_a_list_or_an_object_for_enable_is_refused(world, enable):
    r = world.admin.put(URL, json={'enable': enable})
    assert r.status_code == 400, r.get_json()
    assert _sent(world) == 0


@pytest.mark.parametrize('body', [[['enable', '1']], ['enable'], 'enable=1'])
def test_a_body_that_is_no_object_is_refused(world, body):
    r = world.admin.put(URL, json=body)
    assert r.status_code == 400, r.get_json()
    assert _sent(world) == 0


@pytest.mark.parametrize('body', [{'enable': 0}, {'enable': '0'}, {'enable': False}, {'enable': 'off'},
                                  {'enable': ''}, {'policy_in': 'DROP'}, {}])
def test_switching_it_off_or_another_option_is_not_held_up(world, body):
    assert world.admin.put(URL, json=body).status_code == 200
    assert _sent(world) == 1
