"""PegaProx's own way to switch the cluster firewall on (PUT .../datacenter/firewall/options)
refuses while an OCFS2 domain of the cluster lacks its IPSet, an address in it or its rule
for TCP 7777: switched on, the firewall would cut o2net and every node of the domain would
fence itself a few minutes later. What cannot be read refuses as well; switching it off,
or a cluster without a domain, is never held up.

MK Nov 2026
"""
import types

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, Cluster, db_domain, make_env
from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_flows as FL

URL = f'/api/clusters/{CID}/datacenter/firewall/options'
IPSET = ocfs2_eval.ipset_name(N.CLUSTER)
IPS = ['192.0.2.11', '192.0.2.12', '192.0.2.13']


@pytest.fixture
def world(api, seed, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True))
    env.mgr._create_session.return_value.put.return_value = types.SimpleNamespace(status_code=200, text='{}')
    api.set_manager(CID, env.mgr)
    env.admin = api.as_user(seed.user('root', role='admin'))
    return env


def _rule(env, **over):
    env.pve.ipsets[IPSET] = {'comment': '', 'cidrs': list(IPS)}
    env.pve.rules.append(dict({'type': 'in', 'action': 'ACCEPT', 'source': f'+{IPSET}', 'proto': 'tcp',
                               'dport': '7777', 'enable': 1}, **over))


def _sent(env):
    return env.mgr._create_session.return_value.put.call_count


def test_a_domain_without_its_rule_keeps_the_firewall_off(world):
    db_domain()
    r = world.admin.put(URL, json={'enable': 1})
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_FIREWALL_RULE_MISSING'
    assert N.CLUSTER in r.get_json()['error'] and 'san one' in r.get_json()['error']
    assert _sent(world) == 0


def test_with_its_ipset_and_rule_the_firewall_goes_on(world):
    db_domain()
    _rule(world)
    r = world.admin.put(URL, json={'enable': 1})
    assert r.status_code == 200 and _sent(world) == 1


@pytest.mark.parametrize('change,said', [
    (lambda env: env.pve.ipsets[IPSET]['cidrs'].remove('192.0.2.12'), 'lacks 192.0.2.12'),
    (lambda env: env.pve.ipsets.pop(IPSET), f'the IPSet {IPSET} is missing'),
    (lambda env: env.pve.rules[0].update(enable=0), 'no enabled rule'),
    (lambda env: env.pve.rules[0].update(dport='22'), 'no enabled rule'),
    (lambda env: env.pve.rules[0].update(source='+other'), 'no enabled rule'),
    (lambda env: env.pve.fail.add('/cluster/firewall/rules'), 'could not be read'),
])
def test_an_incomplete_ipset_or_rule_or_an_unreadable_firewall_refuses(world, change, said):
    db_domain()
    _rule(world)
    change(world)
    r = world.admin.put(URL, json={'enable': '1'})
    assert r.status_code == 409 and said in r.get_json()['error'] and _sent(world) == 0


def test_switching_it_off_or_a_cluster_without_a_domain_is_never_held_up(world):
    assert world.admin.put(URL, json={'enable': 1}).status_code == 200
    db_domain()
    assert world.admin.put(URL, json={'enable': 0}).status_code == 200
    assert world.admin.put(URL, json={'policy_in': 'DROP'}).status_code == 200
    assert _sent(world) == 3


def test_the_rule_written_by_the_domain_job_is_one_the_check_takes(db, monkeypatch):
    env = make_env(monkeypatch, Cluster())
    FL._ensure_firewall(type('R', (), {'log': lambda *a: None})(), FL._Trail(None), env.mgr, N.CLUSTER, IPS)
    assert FL.firewall_state(env.mgr, N.CLUSTER, IPS) == ('ok', None)
    writes = len(env.pve.writes)
    with pytest.raises(nodejobs.StepFailed) as e:
        FL._ensure_firewall(type('R', (), {'log': lambda *a: None})(), FL._Trail(None), env.mgr, N.CLUSTER, IPS)
    # one that is there already is nobody's to change: refused before any write
    assert e.value.step == 'firewall' and 'there already' in e.value.message
    assert len(env.pve.writes) == writes
    FL._drop_firewall(env.mgr, N.CLUSTER, 'test')
    assert env.pve.ipsets == {} and env.pve.rules == []
