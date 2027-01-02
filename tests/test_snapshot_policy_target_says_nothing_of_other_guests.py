"""What a confined caller is told about a snapshot policy target does not depend on other guests.

A policy target was matched against every guest of the cluster and each match was walked.
For an account held to its own guests the answer then said what the rest of the cluster
has: a vmid or a tag of another customer's guest got 403, one no guest has got 200. A
policy on such a tag left its author's list, was refused to delete and to run, and its run
named the other guest as skipped. Now a vmid in a target is asked for by itself, a guest
behind it or not, and a tag matches the guests its author may see or snapshot.
"""
import json

import pytest

import pegaprox.api.snapshots as snaps
import pegaprox.utils.rbac as rbac
from pegaprox.core import ha

from test_guest_paths_low_oct2026 import _policy_cluster, _scoped, _vm

URL = '/api/clusters/cluster_1/snapshot-policies'
# guest 100 is hers, 200 another customer's and tagged customer-globex, 300 is nobody's
GUESTS = [_vm(100), _vm(200, 'customer-globex')]
PAIRS = [({'target_type': 'vm', 'target_value': '200'}, {'target_type': 'vm', 'target_value': '300'}),
         ({'target_type': 'tag', 'target_value': 'customer-globex'},
          {'target_type': 'tag', 'target_value': 'customer-initech'})]


@pytest.fixture(autouse=True)
def _lease(monkeypatch):
    monkeypatch.setattr(ha, 'confirm_step', lambda what: True)


def _acl_mallory(seed):
    seed.tenant('customers', clusters=[])
    u = seed.user('mallory', role='user', tenant_id='customers')
    seed.vm_acl('cluster_1', 100, ['mallory'])
    rbac.invalidate_vm_acls_cache()
    return u


def _pool_mallory(seed):
    return _scoped(seed, 'mallory', ['vm.snapshot'], pool_perms=('pool.view', 'vm.view', 'vm.snapshot'))


CONFINED = [_acl_mallory, _pool_mallory]


def _answer(r):
    body = r.get_json() or {}
    # a created policy differs by its id and stamps, nothing else of it is compared
    return r.status_code, body.get('error'), (body.get('policy') or {}).get('target_value') is not None


@pytest.mark.parametrize('confine', CONFINED)
def test_a_create_answers_alike_for_a_foreign_and_an_unused_target(api, seed, confine):
    mal = api.as_user(confine(seed))
    _policy_cluster(api, GUESTS)
    for foreign, unused in PAIRS:
        a = mal.post(URL, json={'name': 'p', 'enabled': False, **foreign})
        b = mal.post(URL, json={'name': 'p', 'enabled': False, **unused})
        assert _answer(a) == _answer(b), (foreign, a.get_data(as_text=True), b.get_data(as_text=True))
    # a vmid she holds no grant on is refused, whether or not a guest has it
    assert mal.post(URL, json={'name': 'p', 'target_type': 'vm', 'target_value': '300'}).status_code == 403
    # her own guest is hers to snapshot by policy
    assert mal.post(URL, json={'name': 'p', 'target_type': 'vm', 'target_value': '100'}).status_code == 200


@pytest.mark.parametrize('confine', CONFINED)
def test_a_retarget_answers_alike_for_a_foreign_and_an_unused_target(api, seed, confine):
    mal = api.as_user(confine(seed))
    _policy_cluster(api, GUESTS)
    pid = mal.post(URL, json={'name': 'p', 'target_type': 'vm', 'target_value': '100'}).get_json()['policy']['id']
    for foreign, unused in PAIRS:
        a = mal.put(f'{URL}/{pid}', json=foreign)
        if a.status_code == 200:
            mal.put(f'{URL}/{pid}', json={'target_type': 'vm', 'target_value': '100'})
        b = mal.put(f'{URL}/{pid}', json=unused)
        if b.status_code == 200:
            mal.put(f'{URL}/{pid}', json={'target_type': 'vm', 'target_value': '100'})
        assert _answer(a) == _answer(b), (foreign, a.get_data(as_text=True), b.get_data(as_text=True))


@pytest.mark.parametrize('confine', CONFINED)
def test_her_policy_on_a_tag_another_guest_has_behaves_as_one_on_an_unused_tag(api, seed, db, confine,
                                                                               monkeypatch):
    mal = api.as_user(confine(seed))
    m = _policy_cluster(api, GUESTS)
    ids = {}
    for tag in ('customer-globex', 'customer-initech'):
        r = mal.post(URL, json={'name': tag, 'target_type': 'tag', 'target_value': tag, 'enabled': False})
        assert r.status_code == 200, r.get_data(as_text=True)
        ids[tag] = r.get_json()['policy']['id']
    assert set(ids.values()) <= {p['id'] for p in mal.get(URL).get_json()['policies']}
    for pid in ids.values():
        snaps._execute_policy(pid, True)
    assert m.create_snapshot.call_args_list == []
    runs = {tag: mal.get(f'{URL}/{pid}/runs') for tag, pid in ids.items()}
    assert {r.status_code for r in runs.values()} == {200}
    logs = {tag: [(x['log'], x['summary']) for x in r.get_json()['runs']] for tag, r in runs.items()}
    assert logs['customer-globex'] == logs['customer-initech'] != []
    assert 'qemu/200' not in json.dumps(logs)
    started = []
    monkeypatch.setattr(snaps, '_execute_policy', lambda pid, force=False: started.append(pid))
    assert mal.post(f'{URL}/{ids["customer-globex"]}/run').status_code == 200
    assert mal.delete(f'{URL}/{ids["customer-globex"]}').status_code == 200


def test_an_admin_keeps_the_whole_match(api, seed):
    boss = api.as_user(seed.user('boss', role='admin'))
    m = _policy_cluster(api, GUESTS)
    r = boss.post(URL, json={'name': 'p', 'target_type': 'tag', 'target_value': 'customer-globex'})
    assert r.status_code == 200
    snaps._execute_policy(r.get_json()['policy']['id'], True)
    assert [c.args[1] for c in m.create_snapshot.call_args_list] == [200]


def test_an_older_run_naming_another_guest_stays_closed_on_her_own_policy(api, seed, db):
    """Her policy now matches only her guest, whatever else carries its tag. A run stored
    before, naming the other guest, is still not hers to read."""
    mal = api.as_user(_pool_mallory(seed))
    _policy_cluster(api, [_vm(100, 'nightly'), _vm(200, 'nightly')])
    db.conn.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
                    "schedule, created_by, created_at) VALUES ('hers', 'cluster_1', 'n', 'tag', 'nightly', "
                    "'daily', 'mallory', '2026-10-01')")
    db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, summary) VALUES "
                    "('hers', '2026-10-02', 'completed', '  \u2298 qemu/200@n1: skipped', '0 created')")
    db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, summary, targets) VALUES "
                    "('hers', '2026-10-03', 'completed', '  \u2713 qemu/200@n1', '1 created', ?)",
                    (json.dumps([['qemu', 100], ['qemu', 200]]),))
    db.conn.commit()
    r = mal.get(f'{URL}/hers/runs')
    assert r.status_code == 200 and r.get_json()['runs'] == []
