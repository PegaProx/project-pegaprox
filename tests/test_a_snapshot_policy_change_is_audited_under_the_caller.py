"""A change to a snapshot policy, and a run started by hand, is audited under the account.

A snapshot deleted by hand is audited as snapshot.deleted under who deleted it. A policy
deletes snapshots too, those past its retention, yet nothing done to a policy named an
account: creating, editing, deleting and 'run now' wrote no entry, and the run signed its
own 'system' from address 'system'. A holder of vm.snapshot on the guests of a policy set
its retention to 1, ran it and put the value back, and the log told of a prune by the
system. Each of the four requests now writes an entry under the caller and the client's
address, a run started by hand is audited under who started it, and a run of the scheduler
is still 'system'. A refused request writes nothing.
"""
import pytest

import pegaprox.api.snapshots as snaps

from test_guest_paths_low_oct2026 import _boss_policy, _mallory, _policy_cluster, _vm

URL = '/api/clusters/cluster_1/snapshot-policies'


@pytest.fixture
def started(monkeypatch):
    """Run now starts a thread; keep what it was handed and run nothing."""
    runs = []
    monkeypatch.setattr(snaps, '_execute_policy', lambda *args: runs.append(args))
    return runs


def _audited(db, action):
    """(user, details, ip) of one action, the oldest first."""
    return [(e['user'], e['details'], e.get('ip_address') or e.get('ip') or '')
            for e in reversed(db.get_audit_log(limit=200)) if e['action'] == action]


def test_edit_run_now_and_delete_are_audited_under_the_caller(api, seed, db, started):
    mal = api.as_user(_mallory(seed))
    _policy_cluster(api, [_vm(100)])
    _boss, pid = _boss_policy(api, seed, '100')
    (user, details, _ip), = _audited(db, 'snapshot.policy_created')
    assert user == 'boss' and pid in details and 'retention_count=7' in details

    assert mal.put(f'{URL}/{pid}', json={'retention_count': 1, 'prune_only': True}).status_code == 200
    (user, details, ip), = _audited(db, 'snapshot.policy_updated')
    assert user == 'mallory' and pid in details and ip and ip != 'system'
    assert 'retention_count 7 -> 1' in details and 'prune_only False -> True' in details

    assert mal.post(f'{URL}/{pid}/run').status_code == 200
    (user, details, _ip), = _audited(db, 'snapshot.policy_triggered')
    assert user == 'mallory' and pid in details
    assert started == [(pid, True, 'mallory')], 'the run was not told who started it'

    assert mal.delete(f'{URL}/{pid}').status_code == 200
    (user, details, _ip), = _audited(db, 'snapshot.policy_deleted')
    assert user == 'mallory' and pid in details


def test_the_notes_are_named_and_not_quoted(api, seed, db):
    _policy_cluster(api, [_vm(100)])
    boss, pid = _boss_policy(api, seed, '100')

    assert api.as_user(boss).put(f'{URL}/{pid}', json={'notes': 'call 0800 secret'}).status_code == 200

    (_user, details, _ip), = _audited(db, 'snapshot.policy_updated')
    assert 'notes' in details and 'secret' not in details


def test_a_refused_edit_run_or_delete_is_not_audited(api, seed, db, started):
    mal = api.as_user(_mallory(seed))
    _policy_cluster(api, [_vm(300)])
    _boss, pid = _boss_policy(api, seed, '300')          # her pool does not hold guest 300

    assert mal.put(f'{URL}/{pid}', json={'retention_count': 1}).status_code == 403
    assert mal.post(f'{URL}/{pid}/run').status_code == 403
    assert mal.delete(f'{URL}/{pid}').status_code == 403

    assert started == []
    for action in ('snapshot.policy_updated', 'snapshot.policy_triggered', 'snapshot.policy_deleted'):
        assert _audited(db, action) == []


def test_a_run_is_audited_under_who_started_it_and_the_schedulers_under_system(api, seed, db):
    _policy_cluster(api, [_vm(100)])
    _boss, pid = _boss_policy(api, seed, '100')

    snaps._execute_policy(pid, True, 'mallory')
    snaps._execute_policy(pid)

    by_hand, scheduled = _audited(db, 'snapshot.policy_run')
    assert by_hand[0] == 'mallory' and pid in by_hand[1] and '1 targets' in by_hand[1]
    assert scheduled[0] == 'system' and pid in scheduled[1]
