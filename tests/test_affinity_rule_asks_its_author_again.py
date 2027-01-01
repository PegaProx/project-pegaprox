"""An affinity rule is applied only as long as its author could still create it.

POST /api/clusters/<id>/affinity-rules requires vm.migrate on every member, since an enforced
rule makes the balancer migrate its members (_enforce_affinity_rules) and makes the migrate
routes refuse moves. The requirement was checked at creation only and the rule was stored
without the name of the account: a rule made by an account confined by a VM ACL kept
live-migrating a guest on every balance cycle after that guest had been taken away and given
to a customer of another tenant. The rule now records who made it (created_by), and every
place that applies a rule puts the route's questions to that account again
(helpers.affinity_rule_in_force), the way a scheduled action does (#1093).
MK Jan 2027
"""
import types
from unittest.mock import MagicMock

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.api.helpers import affinity_rule_in_force
from pegaprox.api.history import check_affinity_violation

RULES = '/api/clusters/cluster_1/affinity-rules'
NODES = {'n1': {'status': 'online', 'score': 1}, 'n2': {'status': 'online', 'score': 2}}


def _grant(seed, vmid, users):
    seed.vm_acl('cluster_1', vmid, users)
    rbac._vm_acls_cache = None


@pytest.fixture
def alice(api, seed):
    """alice (tenant_x) has guests 1 and 2 of cluster_1 through a VM ACL; both are on n1."""
    seed.tenant('tenant_x', clusters=['cluster_1'])
    seed.tenant('tenant_y', clusters=['cluster_1'])
    u = seed.user('alice', role='user', tenant_id='tenant_x', permissions=['cluster.view', 'cluster.config'])
    seed.user('bob', role='user', tenant_id='tenant_y')
    for vmid in (1, 2):
        _grant(seed, vmid, ['alice'])
    m = api.make_fake_manager(cluster_id='cluster_1')
    m.is_connected = True
    m.get_vm_resources.return_value = [{'vmid': 1, 'type': 'qemu', 'status': 'running', 'node': 'n1'},
                                       {'vmid': 2, 'type': 'qemu', 'status': 'running', 'node': 'n1'}]
    api.set_manager('cluster_1', m)
    return api.as_user(u)


def _rule(seed):
    return seed.db.get_affinity_rules('cluster_1')['cluster_1'][0]


def _moves(monkeypatch):
    """What one balance cycle of cluster_1 migrates because of the stored rules."""
    from pegaprox.core.manager import PegaProxManager
    from pegaprox.core import ha
    monkeypatch.setattr(ha, 'confirm_step', lambda *a, **kw: True)
    fake = MagicMock()
    fake.id = 'cluster_1'
    fake._stopping.return_value = False
    fake.config = types.SimpleNamespace(balance_containers=True, balance_local_disks=False, excluded_nodes=[])
    fake._derive_proxlb_tag_rules.return_value = {'rules': [], 'ignored': set(), 'pins': {}}
    fake.get_vm_resources.return_value = [{'vmid': 1, 'type': 'qemu', 'status': 'running', 'node': 'n1'},
                                          {'vmid': 2, 'type': 'qemu', 'status': 'running', 'node': 'n1'}]
    PegaProxManager._enforce_affinity_rules(fake, NODES)
    return [(c.args[0]['vmid'], c.args[1]) for c in fake.migrate_vm.call_args_list]


def _create(client, **body):
    r = client.post(RULES, json=dict({'type': 'separate', 'enforce': True, 'vm_ids': [1, 2]}, **body))
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()['rule']


def test_the_rule_keeps_the_account_that_made_it(alice, seed):
    assert _create(alice)['created_by'] == 'alice'
    assert _rule(seed)['created_by'] == 'alice'
    # creating another rule rewrites all rows of the table: the first one must not lose its author
    _create(alice, name='second')
    assert [r['created_by'] for r in seed.db.get_affinity_rules('cluster_1')['cluster_1']] == ['alice', 'alice']


def test_the_balancer_moves_a_member_while_its_author_holds_every_one(alice, seed, monkeypatch):
    _create(alice)
    assert affinity_rule_in_force('cluster_1', _rule(seed))
    assert _moves(monkeypatch) == [(2, 'n2')]


def test_the_balancer_leaves_a_guest_that_was_taken_from_the_author(alice, seed, monkeypatch):
    _create(alice)
    _grant(seed, 2, ['bob'])
    assert alice.post(RULES, json={'type': 'separate', 'vm_ids': [1, 2]}).status_code == 403
    assert not affinity_rule_in_force('cluster_1', _rule(seed))
    assert _moves(monkeypatch) == []
    # the rule itself was not touched: once the guest is alice's again it acts again
    _grant(seed, 2, ['alice'])
    assert _moves(monkeypatch) == [(2, 'n2')]


def test_the_rule_no_longer_holds_the_guest_back_either(alice, seed):
    _create(alice)
    assert check_affinity_violation('cluster_1', 2, 'n1', vm_nodes={'1': 'n1', '2': 'n2'})['violation'] is True
    _grant(seed, 2, ['bob'])
    assert check_affinity_violation('cluster_1', 2, 'n1', vm_nodes={'1': 'n1', '2': 'n2'}) == {'violation': False}


@pytest.mark.parametrize('change', ['disabled', 'removed', 'demoted'])
def test_a_rule_of_an_account_that_may_no_longer_make_it_does_not_act(alice, seed, monkeypatch, change):
    _create(alice)
    if change == 'disabled':
        seed.user('alice', role='user', tenant_id='tenant_x', permissions=['cluster.view', 'cluster.config'],
                  enabled=False)
    elif change == 'removed':
        seed.db.delete_user('alice')
    else:
        seed.user('alice', role='user', tenant_id='tenant_x', permissions=['cluster.view'])
    assert not affinity_rule_in_force('cluster_1', _rule(seed))
    assert _moves(monkeypatch) == []


def test_a_write_that_names_no_author_keeps_the_one_stored(alice, seed):
    rid = _create(alice)['id']
    seed.db.save_affinity_rule(rid, 'cluster_1', {'name': 'x', 'type': 'separate', 'vms': [1, 2],
                                                  'enabled': True, 'enforce': True})
    assert _rule(seed)['created_by'] == 'alice'


def test_a_rule_without_an_author_on_record_acts_as_before(alice, seed, monkeypatch):
    seed.db.save_affinity_rule('old', 'cluster_1', {'name': 'old', 'type': 'separate', 'vms': [1, 2],
                                                    'enabled': True, 'enforce': True})
    assert _rule(seed)['created_by'] == ''
    assert _moves(monkeypatch) == [(2, 'n2')]


def test_a_member_that_is_no_vmid_is_the_admins_to_name_only(api, alice, seed):
    seed.user('root', role='admin')
    for author, acts in (('root', True), ('alice', False)):
        seed.db.save_affinity_rule('odd', 'cluster_1', {'name': 'odd', 'type': 'separate', 'vms': [1, 'abc'],
                                                        'enabled': True, 'enforce': True, 'created_by': author})
        assert affinity_rule_in_force('cluster_1', _rule(seed)) is acts


def test_an_admin_who_picks_other_members_becomes_the_author(api, alice, seed):
    rid = _create(alice)['id']
    root = api.as_user(seed.user('root', role='admin'))
    assert root.put(f'/api/affinity-rules/{rid}', json={'name': 'renamed', 'enforce': False}).status_code == 200
    assert _rule(seed)['created_by'] == 'alice'
    assert root.put(f'/api/affinity-rules/{rid}', json={'vm_ids': [1, 2, 3]}).status_code == 200
    assert _rule(seed)['created_by'] == 'root'
    made = root.post('/api/affinity-rules', json={'cluster_id': 'cluster_1', 'vm_ids': [1, 3]})
    assert made.status_code == 201 and made.get_json()['created_by'] == 'root'


def test_an_admin_who_moves_the_rule_to_another_cluster_becomes_the_author(api, alice, seed):
    rid = _create(alice)['id']
    root = api.as_user(seed.user('root', role='admin'))
    # in the other cluster the same vmids name different guests
    assert root.put(f'/api/affinity-rules/{rid}', json={'cluster_id': 'cluster_2'}).status_code == 200
    moved = seed.db.get_affinity_rules('cluster_2')['cluster_2'][0]
    assert (moved['id'], moved['created_by']) == (rid, 'root')


def test_a_database_from_before_the_column_gets_it(seed):
    cur = seed.db.conn.cursor()
    cur.execute('DROP TABLE affinity_rules')
    cur.execute('''CREATE TABLE affinity_rules (id TEXT PRIMARY KEY, cluster_id TEXT NOT NULL, name TEXT NOT NULL,
                   type TEXT NOT NULL, vms TEXT NOT NULL DEFAULT '[]', enabled INTEGER DEFAULT 1,
                   enforce INTEGER DEFAULT 0, created_at TEXT)''')
    cur.execute("INSERT INTO affinity_rules (id, cluster_id, name, type, vms) VALUES ('r', 'cluster_1', 'r', 'separate', '[1, 2]')")
    seed.db.conn.commit()
    seed.db._init_db()
    assert _rule(seed)['created_by'] == ''
    seed.db.save_affinity_rule('r', 'cluster_1', dict(_rule(seed), created_by='alice'))
    assert _rule(seed)['created_by'] == 'alice'
