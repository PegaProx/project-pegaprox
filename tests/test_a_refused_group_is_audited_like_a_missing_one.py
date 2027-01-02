"""Whoever is refused a group can read the audit row of that refusal.

A group that is not there and a group of another tenant get one and the same 404 from the
group routes (test_group_routes_do_not_confirm_existence.py), and the refusal is kept in
the audit log. It was kept for the second case only, with the group's name in it, and the
refused caller reads it back: GET /api/audit returns their own rows, and what
PUT /api/clusters/<id>/group writes is filed in their own cluster's trail, which
cluster.view opens. The trail told which ids exist and what another tenant calls its group.

Both cases now leave a tenant-scoped caller the same row, which names nothing but the id
that was sent. An unscoped caller who does not find a group was not refused, and nothing is
recorded for it.
"""
import pytest

from tests.conftest import make_fake_manager

SECRET = 'Project Falcon'
DENIALS = ('cluster.group_assign_denied', 'cluster_group.update_denied',
           'cluster_group.delete_denied', 'xclb.manual_denied')


@pytest.fixture
def estate(api, seed):
    seed.tenant('acme', clusters=['cluster_1'])
    seed.tenant('globex', clusters=[])
    api.set_manager('cluster_1', make_fake_manager('cluster_1'))
    db = seed.db
    db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                  VALUES ('cluster_1', 'cluster_1', '10.0.0.1', 'root@pam', 'x')''')
    for gid, name, tid in (('g_acme', 'Mine', 'acme'), ('g_globex', SECRET, 'globex'),
                           ('g_glob', 'Everyone', None)):
        db.execute('''INSERT INTO cluster_groups (id, name, description, color, tenant_id,
                      sort_order, created_at, updated_at)
                      VALUES (?, ?, '', '#fff', ?, 0, '2026-01-01', '2026-01-01')''',
                   (gid, name, tid))
    return db


@pytest.fixture
def alice(api, seed, estate):
    return api.as_user(seed.user('alice', role='user', tenant_id='acme',
                                 permissions=['admin.groups', 'admin.audit', 'cluster.view',
                                              'cluster.config']))


def _asks(client, gid):
    """The status codes of the four routes that audit a refusal, in the order of DENIALS."""
    return [
        client.put('/api/clusters/cluster_1/group', json={'group_id': gid}).status_code,
        client.put(f'/api/cluster-groups/{gid}', json={'name': 'x'}).status_code,
        client.delete(f'/api/cluster-groups/{gid}').status_code,
        client.post(f'/api/cluster-groups/{gid}/balance-now', json={}).status_code,
    ]


def _entries(db, action):
    return [r['details'] for r in db.query('SELECT details FROM audit_log WHERE action = ?', (action,))]


def test_a_foreign_group_leaves_the_row_a_missing_one_leaves(alice, estate):
    for gid in ('g_globex', 'g_nowhere'):
        assert _asks(alice, gid) == [404] * len(DENIALS), gid
    for action in DENIALS:
        rows = _entries(estate, action)
        foreign = [d for d in rows if 'g_globex' in d]
        missing = [d for d in rows if 'g_nowhere' in d]
        assert len(foreign) == len(missing) == 1, (action, rows)
        assert foreign[0].replace('g_globex', 'g_nowhere') == missing[0], action


def test_no_row_says_the_name_of_the_group(alice, estate):
    _asks(alice, 'g_globex')
    said = [r['details'] for r in estate.query('SELECT details FROM audit_log')]
    assert said and not [d for d in said if SECRET in d], said


def test_the_callers_own_reads_of_the_trail_do_not_tell_the_two_apart(alice, estate):
    def trail():
        own = alice.get('/api/audit').get_json()
        cluster = alice.get('/api/clusters/cluster_1/audit').get_json()
        return sorted((r['action'], r['details']) for r in own + cluster
                      if r['action'].endswith('_denied'))

    _asks(alice, 'g_nowhere')
    after_missing = trail()
    estate.execute('DELETE FROM audit_log')
    _asks(alice, 'g_globex')
    after_foreign = trail()

    assert after_foreign, 'the refusals stopped being audited'
    assert [(a, d.replace('g_globex', 'g_nowhere')) for a, d in after_foreign] == after_missing
    assert SECRET not in str(after_foreign)


def test_the_id_in_the_row_is_cut_and_one_line(alice, estate):
    sent = 'g_' + 'x' * 500 + '\nforged line'
    assert alice.put('/api/clusters/cluster_1/group', json={'group_id': sent}).status_code == 404
    row, = _entries(estate, 'cluster.group_assign_denied')
    assert '\n' not in row and 'x' * 70 not in row, row


def test_an_unscoped_caller_not_finding_a_group_is_no_denial(api, seed, estate):
    boss = api.as_user(seed.user('boss', role='admin'))
    assert _asks(boss, 'g_nowhere') == [404] * len(DENIALS)
    assert not estate.query("SELECT id FROM audit_log WHERE action LIKE '%_denied'")


def test_an_admin_still_reads_the_name_of_the_group_a_cluster_left(api, seed, estate):
    boss = api.as_user(seed.user('boss', role='admin'))
    boss.put('/api/clusters/cluster_1/group', json={'group_id': 'g_globex'})
    boss.put('/api/clusters/cluster_1/group', json={'group_id': None})
    assert [d for d in _entries(estate, 'cluster.group_changed') if f"from '{SECRET}'" in d]


def test_the_owner_of_a_group_still_uses_it(alice, estate):
    assert alice.put('/api/clusters/cluster_1/group', json={'group_id': 'g_acme'}).status_code == 200
    assert alice.put('/api/cluster-groups/g_acme', json={'name': 'Ours'}).status_code == 200
    assert alice.delete('/api/cluster-groups/g_acme').status_code == 200
    assert not estate.query("SELECT id FROM audit_log WHERE action LIKE '%_denied'")
