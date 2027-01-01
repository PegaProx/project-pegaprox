"""Creating or editing an affinity rule writes the row of that rule and no other.

POST /api/clusters/<id>/affinity-rules loaded the rules of all clusters first, then checked
the members against the caller's cluster (a pool lookup that cluster answers as slowly as it
likes), and at the end saved everything it had loaded. What the admin of another cluster had
deleted or disabled during that wait was back and enforced: a guest of theirs could not be
moved to the node the rule had kept it off. The flat routes in history.py likewise stored
every rule along with the one they were asked about.
"""
import pytest

import pegaprox.api.history as history_mod
import pegaprox.utils.rbac as rbac_mod


@pytest.fixture
def root(api, seed):
    for cid in ('cluster_1', 'cluster_2'):
        api.set_manager(cid, api.make_fake_manager(cid))
    return api.as_user(seed.user('root', role='admin'))


def _store(seed, rid, cluster_id, enabled=True, name=None):
    seed.db.save_affinity_rule(rid, cluster_id, {'name': name or rid, 'type': 'separate', 'vms': [101, 102],
                                                'enabled': enabled, 'enforce': True})


def _stored(seed):
    rows = seed.db.conn.execute('SELECT id, name, enabled FROM affinity_rules').fetchall()
    return {r['id']: (r['name'], bool(r['enabled'])) for r in rows}


def test_what_another_cluster_changed_during_the_member_check_stays_changed(root, seed, monkeypatch):
    _store(seed, 'gone', 'cluster_2')
    _store(seed, 'off', 'cluster_2')
    _store(seed, 'renamed', 'cluster_2')

    def during_the_member_check(user, cluster_id, vmid, perm=None, *a, **kw):
        seed.db.delete_affinity_rule('gone', 'cluster_2')
        _store(seed, 'off', 'cluster_2', enabled=False)
        _store(seed, 'renamed', 'cluster_2', name='new name')
        return True
    monkeypatch.setattr(rbac_mod, 'user_can_access_vm', during_the_member_check)

    r = root.post('/api/clusters/cluster_1/affinity-rules', json={'name': 'mine', 'type': 'separate',
                                                                  'vm_ids': [700]})
    assert r.status_code == 200, r.get_data(as_text=True)
    mine = r.get_json()['rule']['id']
    assert _stored(seed) == {'off': ('off', False), 'renamed': ('new name', True), mine: ('mine', True)}


def test_an_unnamed_rule_still_gets_the_next_number_of_its_own_cluster(root, seed):
    _store(seed, 'r1', 'cluster_1')
    _store(seed, 'r2', 'cluster_2')
    r = root.post('/api/clusters/cluster_1/affinity-rules', json={'type': 'together', 'vm_ids': []})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['rule']['name'] == 'Rule 2'
    assert set(_stored(seed)) == {'r1', 'r2', r.get_json()['rule']['id']}


def test_the_flat_routes_hand_the_save_the_one_rule_they_touch(root, seed, monkeypatch):
    _store(seed, 'r1', 'cluster_1')
    _store(seed, 'r2', 'cluster_2')
    saved = []
    save = history_mod.save_affinity_rules
    monkeypatch.setattr(history_mod, 'save_affinity_rules',
                        lambda config: saved.append([x['id'] for x in config['rules']]) or save(config))

    r = root.post('/api/affinity-rules', json={'name': 'new', 'cluster_id': 'cluster_1', 'vm_ids': [103, 104]})
    assert r.status_code == 201, r.get_data(as_text=True)
    new_id = r.get_json()['id']
    r = root.put('/api/affinity-rules/r1', json={'name': 'renamed', 'enforce': False})
    assert r.status_code == 200, r.get_data(as_text=True)

    assert saved == [[new_id], ['r1']]
    rules = {r['id']: r for rules in seed.db.get_affinity_rules().values() for r in rules}
    assert set(rules) == {'r1', 'r2', new_id}
    assert (rules['r1']['name'], rules['r1']['enforce'], rules['r1']['vms']) == ('renamed', False, [101, 102])
    assert (rules[new_id]['name'], rules[new_id]['vms']) == ('new', [103, 104])
    assert rules['r2']['name'] == 'r2'
