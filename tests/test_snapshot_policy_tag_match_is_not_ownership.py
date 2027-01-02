"""A snapshot policy that matches only the caller's guests right now is not theirs for that.

For a confined caller the policy routes walked the guests the policy resolves to, and asked
whose policy it is only when that walk found nothing. What it resolves to is the caller's to
steer: vm.config on a guest of their own is enough to put a policy's tag there, and a VMID
list loses the guests that have no node or are not in the inventory. A confined caller
tagged their guest, rewrote retention and schedule of an administrator's tag policy, which
kept running as the administrator, and the next run pruned another customer's snapshots.
Edit, delete, run now and the run log now need the policy to be the caller's whatever it
matches: written by them (and by the role their token writes with), or naming by vmid only
guests they reach. The list still shows a policy while all it matches is theirs.
MK Jan 2027
"""
import pytest

import pegaprox.api.snapshots as snaps

from test_guest_paths_low_oct2026 import _owner, _policy_cluster, _scoped, _token, _vm

URL = '/api/clusters/cluster_1/snapshot-policies'
TAKEOVER = {'prune_only': True, 'retention_count': 1, 'schedule': 'cron', 'schedule_cron': '* * * * *'}


@pytest.fixture
def started(monkeypatch):
    """Run now starts a thread; record the policy instead of running it."""
    runs = []
    monkeypatch.setattr(snaps, '_execute_policy', lambda pid, force=False, started_by='': runs.append(pid))
    return runs


def _mallory(seed):
    return _scoped(seed, 'mallory', ['vm.snapshot'],
                   pool_perms=('pool.view', 'vm.view', 'vm.config', 'vm.snapshot'))


def _policy(db, pid, target_type, target_value, created_by, created_role=''):
    db.conn.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
                    "schedule, retention_count, created_by, created_role, created_at) VALUES "
                    "(?, 'cluster_1', ?, ?, ?, 'daily', 7, ?, ?, '2026-12-01')",
                    (pid, f'policy {pid}', target_type, target_value, created_by, created_role))
    db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, summary) VALUES "
                    "(?, '2026-12-02', 'ok', '  + qemu/200@n1: auto-snap created', '1 ok')", (pid,))
    db.conn.commit()


def _stored(db, pid):
    row = db.conn.execute('SELECT schedule, retention_count, prune_only, created_by FROM snapshot_policies '
                          'WHERE id=?', (pid,)).fetchone()
    return tuple(row) if row else None


def _four(client, pid):
    """PUT, POST /run, GET /runs, DELETE: the status of each."""
    return (client.put(f'{URL}/{pid}', json=TAKEOVER).status_code,
            client.post(f'{URL}/{pid}/run').status_code,
            client.get(f'{URL}/{pid}/runs').status_code,
            client.delete(f'{URL}/{pid}').status_code)


REFUSED = (403, 403, 403, 403)


def test_the_tag_on_her_own_guest_does_not_hand_her_the_policy(api, seed, db, started):
    mal = api.as_user(_mallory(seed))
    seed.user('boss', role='admin')
    # guest 100 is hers and carries the tag now, guest 200 of another customer does not
    _policy_cluster(api, [_vm(100, 'maintenance'), _vm(200)])
    _policy(db, 'boss1', 'tag', 'maintenance', 'boss')
    before = _stored(db, 'boss1')
    assert _four(mal, 'boss1') == REFUSED
    assert _stored(db, 'boss1') == before
    assert started == []
    # still listed to her: all it matches right now is hers
    assert 'boss1' in {p['id'] for p in mal.get(URL).get_json()['policies']}


@pytest.mark.parametrize('listed', ['100,999', '100,101'])
def test_a_vmid_list_is_not_hers_for_the_guests_that_do_not_resolve(api, seed, db, started, listed):
    mal = api.as_user(_mallory(seed))
    seed.user('boss', role='admin')
    # 999 is in no inventory, 101 has no node right now
    _policy_cluster(api, [_vm(100), {'vmid': 101, 'type': 'qemu', 'node': '', 'tags': ''}])
    _policy(db, 'boss2', 'vm', listed, 'boss')
    before = _stored(db, 'boss2')
    assert _four(mal, 'boss2') == REFUSED
    assert _stored(db, 'boss2') == before
    assert started == []


def test_her_own_policy_and_one_naming_only_her_guests_stay_hers(api, seed, db, started):
    mal = api.as_user(_mallory(seed))
    seed.user('boss', role='admin')
    _policy_cluster(api, [_vm(100, 'mine'), _vm(200)])
    _policy(db, 'hers', 'tag', 'mine', 'mallory')
    _policy(db, 'named', 'vm', '100', 'boss')
    assert _four(mal, 'hers') == (200, 200, 200, 200)
    assert _four(mal, 'named') == (200, 200, 200, 200)
    assert sorted(started) == ['hers', 'named']


def test_a_cluster_wide_operator_keeps_the_administrators_policy(api, seed, db, started):
    op = api.as_user(_owner(seed, 'op', ['vm.snapshot']))
    seed.user('boss', role='admin')
    _policy_cluster(api, [_vm(100, 'maintenance'), _vm(200, 'maintenance')])
    _policy(db, 'boss3', 'tag', 'maintenance', 'boss')
    assert _four(op, 'boss3') == (200, 200, 200, 200)


def test_a_narrower_token_of_the_author_is_not_the_author(api, seed, db):
    """boss wrote the policy in a session and it runs as boss. His 'user' token reaches
    guest 100 only: it did not write the policy and may not rewrite it."""
    seed.user('boss', role='admin')
    seed.vm_acl('cluster_1', 100, ['boss'])
    _policy_cluster(api, [_vm(100, 'prod'), _vm(200)])
    _policy(db, 'session', 'tag', 'prod', 'boss')
    _policy(db, 'by-token', 'tag', 'prod', 'boss', created_role='user')
    tok = _token('boss', 'user')
    r = api.anon().put(f'{URL}/session', headers=tok, json=TAKEOVER)
    assert r.status_code == 403, r.get_data(as_text=True)
    r = api.anon().put(f'{URL}/by-token', headers=tok, json=TAKEOVER)
    assert r.status_code == 200, r.get_data(as_text=True)
    # the session of the account is the author of both
    assert api.as_user(seed.db.get_user('boss') | {'username': 'boss'}).put(
        f'{URL}/session', json={'enabled': 1}).status_code == 200
