"""A snapshot policy, a batch restore and a bulk migration made with an API token end with it.

Each acts as the token that made it (#1073): the owner's account capped at the token's
role. Only the role was kept with the work, not the token's id, so nothing could look the
token up again, and a policy or a queued run went on after the token was revoked, expired
or removed by a password change. The id is kept now where the role is (a policy's
created_token, as a schedule keeps it, and the run's session), and the work asks whether
the token still stands before it acts: only a yes goes on, a token table that cannot be
read refuses. A session, a token relayed from another site (no id here) and a policy stored
before the id was kept run as they did. An edit of a policy whose token has ended takes it
over, as a retarget does, so a rotated token does not leave its policies standing still.
"""
import datetime

import pytest

import pegaprox.api.snapshots as snaps
import pegaprox.utils.auth as auth
from pegaprox.core import batch_restore as batch
from pegaprox.core import bulk_migrate as bulk

from test_guest_paths_low_oct2026 import _policy_cluster, _snapped, _token, _vm

URL = '/api/clusters/cluster_1/snapshot-policies'


def _token_policy(api, seed, db):
    """boss writes a policy on guest 100 through a 'user' token: (manager, policy id, token id)."""
    seed.user('boss', role='admin')
    seed.vm_acl('cluster_1', 100, ['boss'])
    m = _policy_cluster(api, [_vm(100)])
    r = api.anon().post(URL, headers=_token('boss', 'user'),
                        json={'name': 'p', 'target_type': 'vm', 'target_value': '100'})
    assert r.status_code == 200, r.get_data(as_text=True)
    tid = db.conn.execute("SELECT id FROM api_tokens WHERE username = 'boss'").fetchone()[0]
    assert db.conn.execute('SELECT created_token FROM snapshot_policies').fetchone()[0] == tid
    return m, r.get_json()['policy']['id'], tid


def _last_run(db, pid):
    return dict(db.conn.execute('SELECT * FROM snapshot_runs WHERE policy_id = ? ORDER BY id DESC',
                                (pid,)).fetchone())


def _end(db, monkeypatch, tid, how):
    if how == 'revoked':
        assert auth.revoke_api_token(tid, 'boss')
    elif how == 'expired':
        db.conn.execute('UPDATE api_tokens SET expires_at = ? WHERE id = ?',
                        ((datetime.datetime.now() - datetime.timedelta(minutes=1)).isoformat(), tid))
        db.conn.commit()
    elif how == 'deleted':
        assert auth.revoke_user_api_tokens('boss') == 1     # what a password change does
    else:
        monkeypatch.setattr(auth, 'api_token_alive', lambda token_id: None)


@pytest.mark.parametrize('how', ['revoked', 'expired', 'deleted', 'unreadable'])
def test_a_policy_written_through_a_token_ends_with_the_token(api, seed, db, monkeypatch, how):
    m, pid, tid = _token_policy(api, seed, db)
    snaps._execute_policy(pid, force=True)
    assert _snapped(m) == [100], 'while the token stands its policy runs'

    _end(db, monkeypatch, tid, how)
    snaps._execute_policy(pid, force=True)

    assert _snapped(m) == [100], f'the policy of a token that is {how} took another snapshot'
    run = _last_run(db, pid)
    assert (run['status'], run['summary']) == ('failed', 'policy token revoked or expired')
    assert run['finished_at'] and not run['snapshots_created']
    assert db.conn.execute('SELECT last_run_status FROM snapshot_policies WHERE id = ?',
                           (pid,)).fetchone()[0] == 'failed'


def test_an_edit_from_a_session_takes_over_a_policy_whose_token_ended(api, seed, db):
    m, pid, tid = _token_policy(api, seed, db)
    assert auth.revoke_api_token(tid, 'boss')
    boss = db.get_user('boss')
    boss['username'] = 'boss'

    r = api.as_user(boss).put(f'{URL}/{pid}', json={'retention_count': 3})

    assert r.status_code == 200, r.get_data(as_text=True)
    row = db.conn.execute('SELECT created_by, created_role, created_token FROM snapshot_policies '
                          'WHERE id = ?', (pid,)).fetchone()
    assert tuple(row) == ('boss', '', None)
    snaps._execute_policy(pid, force=True)
    assert _snapped(m) == [100]


def test_an_edit_while_the_token_stands_leaves_the_policy_its(api, seed, db):
    _m, pid, tid = _token_policy(api, seed, db)
    boss = db.get_user('boss')
    boss['username'] = 'boss'

    assert api.as_user(boss).put(f'{URL}/{pid}', json={'retention_count': 3}).status_code == 200

    row = db.conn.execute('SELECT created_role, created_token FROM snapshot_policies WHERE id = ?',
                          (pid,)).fetchone()
    assert tuple(row) == ('user', tid)


def test_a_policy_stored_before_the_id_was_kept_runs_on(api, seed, db):
    m, pid, tid = _token_policy(api, seed, db)
    db.conn.execute('UPDATE snapshot_policies SET created_token = NULL WHERE id = ?', (pid,))
    db.conn.commit()
    assert auth.revoke_api_token(tid, 'boss')

    snaps._execute_policy(pid, force=True)

    assert _snapped(m) == [100]


def test_a_policy_written_in_a_session_stores_no_token(api, seed, db):
    boss = seed.user('boss', role='admin')
    _policy_cluster(api, [_vm(100)])
    r = api.as_user(boss).post(URL, json={'name': 'p', 'target_type': 'vm', 'target_value': '100'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert db.conn.execute('SELECT created_token FROM snapshot_policies').fetchone()[0] is None


# --- the runs of a batch restore and of a bulk migration -------------------------------------

def _alive(monkeypatch, answer):
    monkeypatch.setattr(auth, 'api_token_alive', lambda token_id: answer)


def test_a_batch_restore_started_with_a_token_restores_nothing_once_it_ended(seed, monkeypatch):
    monkeypatch.setattr(batch, 'AUTHZ_SECONDS', 0)
    seed.user('ops', role='admin')
    row = batch.new_row(100, 'qemu', 'pbs:backup/vm/100/2026-10-06T19:00:01Z', 6300, 'pve1')

    def _run(session):
        return batch.BatchRun('cluster_1', 'c', 'ops', session, '', 'pbs', 'new', 'pve1', '', 'sequential', 1,
                              [row])
    by_token = _run({'api_token': True, 'role': 'admin', 'token_id': 7})
    for answer, refused in ((True, False), (False, True), (None, True)):
        _alive(monkeypatch, answer)
        note = batch._may(by_token, row)
        assert bool(note) is refused and ('API token revoked or expired' in note) is refused, answer

    # a session, and a token relayed from another site: there is no id to ask about
    _alive(monkeypatch, False)
    assert batch._may(_run({}), row) == ''
    assert batch._may(_run({'api_token': True, 'role': 'admin', 'token_id': None}), row) == ''


def test_a_bulk_migration_started_with_a_token_moves_nothing_once_it_ended(seed, monkeypatch):
    monkeypatch.setattr(bulk, 'AUTHZ_SECONDS', 0)
    seed.user('ops', role='admin')
    row = bulk.new_row({'vmid': 100, 'node': 'pve1', 'type': 'qemu'})

    def _run(session):
        return bulk.BulkRun('cluster_1', 'c', 'ops', session, '', 'pve2', 'sequential', 1, True, False, [row])
    by_token = _run({'api_token': True, 'role': 'admin', 'token_id': 7})
    for answer, moves in ((True, True), (False, False), (None, False)):
        _alive(monkeypatch, answer)
        assert bulk._may(by_token, row) is moves, answer

    _alive(monkeypatch, False)
    assert bulk._may(_run({}), row) is True
    assert bulk._may(_run({'api_token': True, 'role': 'admin', 'token_id': None}), row) is True
