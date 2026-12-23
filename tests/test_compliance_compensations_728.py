"""Compensating controls of the compliance dashboard (core/compliance_compensations.py, the
routes in api/reports.py) (#728).

A failed hardening control can be marked compensated per cluster: a justification is
required, evidence and a review date are optional, and who and when come with every
version. Nothing is changed in place, each mark, change and withdrawal is the next version
and an audit line. A mark whose review date has passed has expired and no longer counts.
Reading takes what the hardening check of the cluster takes, writing what the custom
hardening profiles take.

Driven through the real Flask app (conftest `api`, `seed`) with a fake manager.
MK Dec 2026
"""
import io
import json
from datetime import date, timedelta

import pytest

from pegaprox.core import compliance_compensations as cc
from test_ha_core import env, _be_active, _be_standby, _wire  # noqa: F401  (env is a fixture)
from test_sec_low_migrations import _ADMIN_PW, _BACKUP_PW, _admin_with_password

CLUSTER = 'cluster_1'
BASE = f'/api/clusters/{CLUSTER}/compliance/compensations'
TODAY = date(2026, 12, 15)

GOOD = {'justification': 'Root logins go through the bastion host only\nreviewed by the CISO',
        'evidence': 'https://wiki.example.test/isms/ssh-bastion',
        'review_by': '2027-06-30'}


@pytest.fixture(autouse=True)
def _day(monkeypatch):
    """Every test on the same day: review dates are held against today."""
    monkeypatch.setattr(cc, 'today', lambda: TODAY)


def _root(api, seed, name='root'):
    return api.as_user(seed.user(name, role='admin'))


def _ops(api, seed, **kw):
    """Runs the hardening checks and nothing of the settings."""
    return api.as_user(seed.user('ops', role='user', permissions=['node.maintenance'], **kw))


def _fake(api, cluster_id=CLUSTER, cluster_type='proxmox'):
    m = api.make_fake_manager(cluster_id, cluster_type=cluster_type)
    m.is_connected = True
    m.config.name = f'{cluster_id}-name'
    return api.set_manager(cluster_id, m)


def _rows(db):
    return [dict(r) for r in db.conn.execute(
        'SELECT * FROM compliance_compensations ORDER BY cluster_id, control_id, version').fetchall()]


def _audit(db):
    return [r['action'] for r in (db.query('SELECT action FROM audit_log ORDER BY id') or [])
            if r['action'].startswith('compliance.')]


def _mark(client, control='ssh_crypto', **kw):
    r = client.put(f'{BASE}/{control}', json=dict(GOOD, **kw))
    assert r.status_code == 200, r.data
    return r.get_json()


# -- marking, reading, the versions --------------------------------------------------------------

def test_an_admin_marks_a_control_and_a_maintenance_user_reads_it_with_who_and_when(api, seed):
    _fake(api)
    body = _mark(_root(api, seed))
    comp = body['compensation']
    assert body['changed'] == ['state', 'justification', 'evidence', 'review_by']
    assert (comp['control'], comp['version'], comp['state']) == ('ssh_crypto', 1, 'compensated')
    assert comp['active'] is True and comp['expired'] is False
    assert comp['justification'] == GOOD['justification'] and comp['evidence'] == GOOD['evidence']
    assert comp['review_by'] == '2027-06-30' and comp['by'] == 'root' and comp['at'].endswith('Z')
    assert _audit(seed.db) == ['compliance.compensation_marked']

    listed = _ops(api, seed).get(BASE)
    assert listed.status_code == 200, listed.data
    data = listed.get_json()
    assert data['can_manage'] is False and data['today'] == '2026-12-15'
    assert data['compensations'] == {'ssh_crypto': comp}
    assert _root(api, seed, 'root2').get(BASE).get_json()['can_manage'] is True


def test_every_change_is_a_new_version_and_the_history_keeps_them_all(api, seed):
    _fake(api)
    admin = _root(api, seed)
    _mark(admin)
    first = _rows(seed.db)[0]

    r = admin.put(f'{BASE}/ssh_crypto', json={'justification': 'Bastion only, see ISMS-12', 'version': 1})
    assert r.status_code == 200 and r.get_json()['changed'] == ['justification']
    # what the body leaves out stays
    assert r.get_json()['compensation']['evidence'] == GOOD['evidence']
    r = admin.put(f'{BASE}/ssh_crypto', json={'review_by': '', 'version': 2})
    assert r.get_json()['changed'] == ['review_by'] and r.get_json()['compensation']['review_by'] == ''
    # the same again stores nothing
    r = admin.put(f'{BASE}/ssh_crypto', json={'justification': 'Bastion only, see ISMS-12'})
    assert r.status_code == 200 and r.get_json()['changed'] == [] and len(_rows(seed.db)) == 3

    r = admin.delete(f'{BASE}/ssh_crypto', json={'reason': 'Bastion retired', 'version': 3})
    assert r.status_code == 200, r.data
    gone = r.get_json()['compensation']
    assert (gone['version'], gone['state'], gone['active'], gone['justification']) == (4, 'withdrawn', False, 'Bastion retired')

    rows = _rows(seed.db)
    assert [(x['version'], x['state']) for x in rows] == [(1, 'compensated'), (2, 'compensated'),
                                                          (3, 'compensated'), (4, 'withdrawn')]
    # the first version is as it was stored: nothing is changed in place
    assert rows[0] == first
    hist = admin.get(f'{BASE}/ssh_crypto/history').get_json()
    assert [v['version'] for v in hist['versions']] == [4, 3, 2, 1] and hist['truncated'] is False
    assert hist['versions'][3]['justification'] == GOOD['justification']
    assert _audit(seed.db) == ['compliance.compensation_marked', 'compliance.compensation_changed',
                               'compliance.compensation_changed', 'compliance.compensation_withdrawn']

    # withdrawn, it holds no more; marked again it starts from nothing the body leaves out
    assert admin.delete(f'{BASE}/ssh_crypto').status_code == 404
    r = admin.put(f'{BASE}/ssh_crypto', json={'justification': 'Back behind the bastion'})
    assert r.status_code == 200, r.data
    again = r.get_json()['compensation']
    assert (again['version'], again['evidence'], again['review_by']) == (5, '', '')
    assert _audit(seed.db)[-1] == 'compliance.compensation_marked'


def test_the_audit_line_says_what_was_marked_where(api, seed):
    _fake(api)
    _mark(_root(api, seed))
    row = seed.db.query("SELECT * FROM audit_log WHERE action = 'compliance.compensation_marked'")[0]
    assert 'ssh_crypto' in row['details'] and 'review by 2027-06-30' in row['details']
    assert 'version 1' in row['details'] and row['cluster_id'] == CLUSTER


def test_a_cluster_viewer_reads_neither_justification_nor_reason_in_the_audit_trail(api, seed):
    """The cluster's audit trail takes cluster.view, the marks take what the hardening check
    takes: the text of a mark or a withdrawal stays in the history, the audit line names the
    control and the version."""
    _fake(api)
    admin = _root(api, seed)
    _mark(admin)
    assert admin.delete(f'{BASE}/ssh_crypto', json={'reason': 'Bastion retired in Q3', 'version': 1}).status_code == 200
    viewer = api.as_user(seed.user('watcher', role='viewer'))
    assert viewer.get(BASE).status_code == 403
    r = viewer.get(f'/api/clusters/{CLUSTER}/audit')
    assert r.status_code == 200, r.data
    lines = [e['details'] for e in r.get_json() if e['action'].startswith('compliance.compensation')]
    assert len(lines) == 2, lines
    assert 'ssh_crypto' in lines[0] + lines[1]
    text = ' '.join(lines)
    assert 'bastion host' not in text and 'CISO' not in text and 'Bastion retired' not in text, lines
    assert 'with a reason' in text


def test_a_mark_made_on_an_older_version_is_refused(api, seed):
    _fake(api)
    admin = _root(api, seed)
    _mark(admin)
    r = _root(api, seed, 'other').put(f'{BASE}/ssh_crypto', json=dict(GOOD, justification='Mine', version=0))
    assert r.status_code == 409 and 'by root' in r.get_json()['error']
    assert r.get_json()['current']['version'] == 1
    assert admin.delete(f'{BASE}/ssh_crypto', json={'version': 0}).status_code == 409
    assert len(_rows(seed.db)) == 1


def test_a_mark_counts_through_its_review_day_and_has_expired_the_day_after(api, seed, monkeypatch):
    _fake(api)
    admin = _root(api, seed)
    _mark(admin, review_by='2026-12-15')
    comp = admin.get(BASE).get_json()['compensations']['ssh_crypto']
    assert comp['active'] is True and comp['expired'] is False

    monkeypatch.setattr(cc, 'today', lambda: TODAY + timedelta(days=1))
    comp = admin.get(BASE).get_json()['compensations']['ssh_crypto']
    assert comp['active'] is False and comp['expired'] is True and comp['state'] == 'compensated'
    # a change that keeps the passed day is refused: it is renewed with a new day, or none
    r = admin.put(f'{BASE}/ssh_crypto', json={'justification': 'Still the bastion'})
    assert r.status_code == 400 and 'passed' in r.get_json()['error']
    r = admin.put(f'{BASE}/ssh_crypto', json={'review_by': '2027-12-31'})
    assert r.status_code == 200 and r.get_json()['compensation']['active'] is True


def test_a_review_day_that_does_not_read_never_keeps_a_mark(api, seed):
    """A row from the sync written by another release: a day this one cannot read is no day."""
    seed.db.conn.execute("INSERT INTO compliance_compensations (id, cluster_id, control_id, version, state, "
                         "justification, review_by, created_by, created_at) VALUES "
                         "('aaaaaaaaaaaaaaaa', ?, 'ssh_crypto', 1, 'compensated', 'x', '2027-02-30', 'root', "
                         "'2026-12-01T00:00:00Z'), ('bbbbbbbbbbbbbbbb', ?, 'journald', 1, 'accepted', 'x', '', "
                         "'root', '2026-12-01T00:00:00Z')", (CLUSTER, CLUSTER))
    seed.db.conn.commit()
    _fake(api)
    comps = _root(api, seed).get(BASE).get_json()['compensations']
    assert comps['ssh_crypto']['active'] is False and comps['ssh_crypto']['expired'] is True
    assert comps['journald']['active'] is False and comps['journald']['state'] == 'unknown'


REJECTED = [
    ('no justification', {'justification': None}),
    ('a blank justification', {'justification': '   \n  '}),
    ('punctuation for a justification', {'justification': '...'}),
    ('a justification that is not text', {'justification': ['x']}),
    ('a justification over 2000', {'justification': 'j' * 2001}),
    ('a bell in the justification', {'justification': 'ok\x07'}),
    ('a bidi override in the justification', {'justification': 'ok\u202eko'}),
    ('a lone surrogate in the justification', {'justification': 'ok \ud83d'}),
    ('evidence over 2000', {'evidence': 'e' * 2001}),
    ('evidence that is not text', {'evidence': 5}),
    ('a review day that has passed', {'review_by': '2026-12-14'}),
    ('a review day that is no day', {'review_by': '2027-02-30'}),
    ('a review day in another form', {'review_by': '30.06.2027'}),
    ('a review day that is not text', {'review_by': 20270630}),
    ('a review day over ten years ahead', {'review_by': '2037-01-01'}),
    ('a version that is a bool', {'version': True}),
    ('a negative version', {'version': -1}),
]


@pytest.mark.parametrize('why,change', REJECTED, ids=[r[0] for r in REJECTED])
def test_a_body_that_does_not_pass_stores_nothing(api, seed, why, change):
    _fake(api)
    admin = _root(api, seed)
    r = admin.put(f'{BASE}/ssh_crypto', json=dict(GOOD, **change))
    assert r.status_code == 400, (why, r.data)
    assert r.get_json()['error']
    assert _rows(seed.db) == [] and _audit(seed.db) == []


@pytest.mark.parametrize('raw', ['{"reason": "Bastion retired", "version": 0', '["version", 0]', 'null', '"x"', ' \r\n '],
                         ids=['cut off', 'a list', 'null', 'a string', 'blanks only'])
def test_a_body_that_is_no_json_object_withdraws_nothing_and_marks_nothing(api, seed, raw):
    """Read as no body, a withdrawal would skip its version check and lose its reason."""
    _fake(api)
    admin = _root(api, seed)
    _mark(admin)
    r = admin.delete(f'{BASE}/ssh_crypto', data=raw, content_type='application/json')
    assert r.status_code == 400 and 'JSON object' in r.get_json()['error'], r.data
    r = admin.put(f'{BASE}/journald', data=raw, content_type='application/json')
    assert r.status_code == 400, r.data
    assert [(x['control_id'], x['version'], x['state']) for x in _rows(seed.db)] == [('ssh_crypto', 1, 'compensated')]
    assert _audit(seed.db) == ['compliance.compensation_marked']
    # no body at all is a withdrawal without version check and reason, as before
    assert admin.delete(f'{BASE}/ssh_crypto').status_code == 200


def test_the_edges_that_pass(api, seed):
    _fake(api)
    admin = _root(api, seed)
    body = _mark(admin, justification='  ' + 'j' * 2000 + '\r\n', evidence='e' * 2000,
                 review_by='2036-12-14')
    comp = body['compensation']
    assert comp['justification'] == 'j' * 2000 and len(comp['evidence']) == 2000
    # a tab is a space, any script reads
    comp = _mark(admin, control='journald', justification='Ärzte\tim Haus', review_by='2026-12-15')['compensation']
    assert comp['justification'] == 'Ärzte im Haus' and comp['active'] is True


def test_only_controls_the_check_of_that_cluster_has(api, seed):
    admin = _root(api, seed)
    _fake(api)
    for bad in ('rm_rf_root', 'firewall', 'SSH_CRYPTO', 'x' * 65):
        assert admin.put(f'{BASE}/{bad}', json=GOOD).status_code == 404, bad
    # an XCP-ng pool has a firewall control, and no PVE-only one
    _fake(api, 'pool_x', cluster_type='xcpng')
    assert admin.put('/api/clusters/pool_x/compliance/compensations/firewall', json=GOOD).status_code == 200
    assert admin.put('/api/clusters/pool_x/compliance/compensations/pam_faillock', json=GOOD).status_code == 404
    # an ESXi cluster has no hardening check at all
    _fake(api, 'esx', cluster_type='esxi')
    assert admin.put('/api/clusters/esx/compliance/compensations/ssh_crypto', json=GOOD).status_code == 404
    # nor a cluster this instance does not have
    assert admin.put('/api/clusters/nope/compliance/compensations/ssh_crypto', json=GOOD).status_code == 404
    assert admin.get('/api/clusters/nope/compliance/compensations').status_code == 404
    assert [r['cluster_id'] for r in _rows(seed.db)] == ['pool_x']


def test_a_mark_on_a_control_the_check_here_does_not_have_can_still_be_withdrawn(api, seed):
    """A backup or the sync of another release can bring one: the PUT refuses it, the
    withdrawal takes it, and an id no control can have stays a 404."""
    _fake(api)
    admin = _root(api, seed)
    _insert(seed.db, 'dddddddddddddddd', CLUSTER, 'dropped_control', 1)
    assert admin.put(f'{BASE}/dropped_control', json=GOOD).status_code == 404
    r = admin.delete(f'{BASE}/dropped_control', json={'reason': 'Control gone'})
    assert r.status_code == 200, r.data
    assert r.get_json()['compensation']['state'] == 'withdrawn'
    assert admin.delete(f'{BASE}/SSH_CRYPTO').status_code == 404


def test_an_unreadable_store_is_not_one_without_marks(api, seed, monkeypatch):
    _fake(api)
    admin = _root(api, seed)

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(cc, 'current', broken)
    assert admin.get(BASE).status_code == 503
    assert admin.put(f'{BASE}/ssh_crypto', json=GOOD).status_code == 500
    monkeypatch.setattr(cc, 'history', broken)
    assert admin.get(f'{BASE}/ssh_crypto/history').status_code == 503
    monkeypatch.undo()
    assert _rows(seed.db) == [] and _audit(seed.db) == []


def test_a_version_taken_in_between_is_a_conflict_not_an_error(api, seed, monkeypatch):
    """Another process stored the same version number between the read and the INSERT:
    the lock of this process does not see it, the UNIQUE index of the table does."""
    _fake(api)
    admin = _root(api, seed)
    _mark(admin)
    real = cc.current
    monkeypatch.setattr(cc, 'current', lambda cid, conn=None: {})
    r = admin.put(f'{BASE}/ssh_crypto', json=dict(GOOD, justification='Racing'))
    assert r.status_code == 409, r.data
    assert 'Changed meanwhile' in r.get_json()['error']
    # the withdrawal takes the same way: version 1 read as the newest, version 2 taken meanwhile
    first = _rows(seed.db)[0]
    _insert(seed.db, 'cccccccccccccccc', CLUSTER, 'ssh_crypto', 2)
    monkeypatch.setattr(cc, 'current', lambda cid, conn=None: {'ssh_crypto': first})
    r = admin.delete(f'{BASE}/ssh_crypto', json={'reason': 'Racing'})
    assert r.status_code == 409, r.data
    monkeypatch.setattr(cc, 'current', real)
    # nothing of either write was stored or waits on the connection, and nothing was audited
    seed.db.conn.commit()
    assert [x['version'] for x in _rows(seed.db)] == [1, 2] and admin.get(BASE).status_code == 200
    assert _audit(seed.db) == ['compliance.compensation_marked']


def test_a_stored_version_whose_audit_line_fails_still_answers_with_what_was_stored(api, seed, monkeypatch,
                                                                                    caplog):
    """The version is committed before its audit line is written: a failing audit must not
    answer 500 for a change that holds, and the error log says what the line would have said."""
    import logging
    from pegaprox.utils import audit
    _fake(api)
    admin = _root(api, seed)

    def broken(*a, **kw):
        raise RuntimeError('audit store gone')
    monkeypatch.setattr(audit, 'log_audit', broken)
    with caplog.at_level(logging.ERROR):
        r = admin.put(f'{BASE}/ssh_crypto', json=GOOD)
        assert r.status_code == 200, r.data
        assert r.get_json()['compensation']['version'] == 1
        r = admin.put(f'{BASE}/ssh_crypto', json={'justification': 'Bastion only', 'version': 1})
        assert r.status_code == 200 and r.get_json()['changed'] == ['justification']
        r = admin.delete(f'{BASE}/ssh_crypto', json={'reason': 'Bastion\nretired', 'version': 2})
        assert r.status_code == 200 and r.get_json()['compensation']['state'] == 'withdrawn'
    assert [(x['version'], x['state']) for x in _rows(seed.db)] == [
        (1, 'compensated'), (2, 'compensated'), (3, 'withdrawn')]
    lines = [rec.getMessage() for rec in caplog.records if 'no audit line' in rec.getMessage()]
    assert len(lines) == 3, lines
    assert 'compliance.compensation_marked' in lines[0] and 'version 1' in lines[0]
    assert 'bastion host' not in lines[0]
    assert 'compliance.compensation_changed' in lines[1] and 'version 2' in lines[1]
    # the reason is user text: one log line, not two
    assert 'compliance.compensation_withdrawn' in lines[2] and '\n' not in lines[2]


# -- who may -------------------------------------------------------------------------------------

@pytest.mark.parametrize('kind', ['maintenance_user', 'confined_settings_admin', 'capped_admin',
                                  'capped_default_admin', 'admins_viewer_token', 'viewer'])
def test_below_an_unconfined_settings_admin_nothing_is_marked(api, seed, kind):
    seed.tenant('globex', ['cluster_globex'])
    _fake(api)
    admin = _root(api, seed)
    _mark(admin)
    before = _rows(seed.db)
    headers = None
    if kind == 'maintenance_user':
        c = _ops(api, seed)
    elif kind == 'confined_settings_admin':
        c = api.as_user(seed.user('gxadmin', role='user', tenant_id='globex',
                                  permissions=['admin.settings', 'node.maintenance']))
    elif kind == 'capped_admin':
        c = api.as_user(seed.user('gx', role='admin', tenant_id='globex',
                                  tenant_permissions={'globex': {'role': 'user'}}))
    elif kind == 'capped_default_admin':
        c = api.as_user(seed.user('lowered', role='admin',
                                  tenant_permissions={'default': {'role': 'viewer'}}))
    elif kind == 'admins_viewer_token':
        from pegaprox.utils.auth import create_api_token
        res = create_api_token('root', 'ci', role='viewer')
        assert res.get('success'), res
        c, headers = api.anon(), {'Authorization': f"Bearer {res['token']}"}
    else:
        c = api.as_user(seed.user('watcher', role='viewer'))

    kw = {'headers': headers} if headers else {}
    for method, path, body in (('put', f'{BASE}/ssh_crypto', dict(GOOD, justification='Mine')),
                               ('put', f'{BASE}/journald', GOOD),
                               ('delete', f'{BASE}/ssh_crypto', {})):
        r = getattr(c, method)(path, json=body, **kw)
        assert r.status_code == 403, (kind, method, path, r.status_code, r.data)
    assert _rows(seed.db) == before

    r = c.get(BASE, **kw)
    if kind == 'maintenance_user':
        assert r.status_code == 200 and r.get_json()['can_manage'] is False
    else:
        # a tenant that does not own the cluster, a capped role, a viewer: not even a look
        assert r.status_code == 403, (kind, r.data)
    if kind == 'confined_settings_admin':
        r = c.put(f'{BASE}/journald', json=GOOD)
        assert b'not limited' in r.data, r.data     # our gate, not the permission check


def test_a_tenant_reads_the_marks_of_its_own_cluster_only_and_marks_none(api, seed):
    seed.tenant('globex', ['cluster_globex'])
    _fake(api)
    _fake(api, 'cluster_globex')
    admin = _root(api, seed)
    _mark(admin)
    r = admin.put('/api/clusters/cluster_globex/compliance/compensations/journald', json=GOOD)
    assert r.status_code == 200, r.data
    gx = api.as_user(seed.user('gxops', role='user', tenant_id='globex', permissions=['node.maintenance']))

    r = gx.get('/api/clusters/cluster_globex/compliance/compensations')
    assert r.status_code == 200 and list(r.get_json()['compensations']) == ['journald']
    assert gx.get('/api/clusters/cluster_globex/compliance/compensations/journald/history').status_code == 200
    # the other tenant's cluster: neither its marks nor their history
    assert gx.get(BASE).status_code == 403
    assert gx.get(f'{BASE}/ssh_crypto/history').status_code == 403
    # and its own cluster's marks are the unconfined admins' to set
    r = gx.put('/api/clusters/cluster_globex/compliance/compensations/journald',
               json={'justification': 'Ours now'})
    assert r.status_code == 403
    assert len(_rows(seed.db)) == 2


def test_a_user_with_a_vm_grant_in_the_cluster_reads_nothing(api, seed):
    """The VM and pool fallbacks of check_cluster_access let a confined caller reach the
    cluster; the marks are about the whole cluster, as the hardening check is."""
    _fake(api)
    _mark(_root(api, seed))
    seed.tenant('globex', [])
    seed.vm_acl(CLUSTER, 100, ['vmops'])
    c = api.as_user(seed.user('vmops', role='user', tenant_id='globex', permissions=['node.maintenance']))
    r = c.get(BASE)
    assert r.status_code == 403, r.data
    assert c.get(f'{BASE}/ssh_crypto/history').status_code == 403


def test_a_settings_admin_who_sees_everything_marks_them(api, seed):
    """Counterproof for the gate above: the bar is the scope and the permissions, not the
    admin role."""
    _fake(api)
    c = api.as_user(seed.user('delegate', role='user', permissions=['admin.settings', 'node.maintenance']))
    _mark(c)
    assert c.get(BASE).get_json()['can_manage'] is True
    assert c.delete(f'{BASE}/ssh_crypto').status_code == 200


def test_a_write_without_the_xhr_marker_is_refused(api, seed):
    _fake(api)
    admin = _root(api, seed)
    r = api.app.test_client().put(f'{BASE}/ssh_crypto', json=GOOD, base_url='http://localhost',
                                  headers={'X-Session-ID': admin.session_id})
    assert r.status_code == 403 and 'CSRF' in r.get_json()['error']
    assert _rows(seed.db) == []


# -- the standbys, the backup, the delete of a cluster -------------------------------------------

def _insert(db, rid, cluster, control, version, state='compensated', justification='Covered'):
    db.conn.execute('INSERT INTO compliance_compensations (id, cluster_id, control_id, version, state, '
                    'justification, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
                    (rid, cluster, control, version, state, justification, 'root', '2026-12-01T08:00:00Z'))
    db.conn.commit()


def test_the_marks_travel_with_the_sync(env, db):
    from pegaprox.core import ha
    _be_active()
    _insert(db, 'aaaaaaaaaaaaaaaa', CLUSTER, 'ssh_crypto', 1)
    snap = _wire(ha.build_snapshot())
    assert 'compliance_compensations' in snap['tables']

    db.conn.execute('DELETE FROM compliance_compensations')
    _insert(db, 'bbbbbbbbbbbbbbbb', CLUSTER, 'journald', 1)
    _be_standby()
    ha.apply_snapshot(snap)
    assert [(r['id'], r['control_id']) for r in _rows(db)] == [('aaaaaaaaaaaaaaaa', 'ssh_crypto')]


def test_the_delete_of_a_cluster_takes_its_marks(db):
    _insert(db, 'aaaaaaaaaaaaaaaa', 'c1', 'ssh_crypto', 1)
    _insert(db, 'bbbbbbbbbbbbbbbb', 'c2', 'ssh_crypto', 1)
    db.delete_cluster('c1')
    assert [r['cluster_id'] for r in _rows(db)] == ['c2']


def test_a_config_backup_carries_every_version_and_a_restore_brings_back_what_is_missing(api, seed):
    import pegaprox.api.settings as settings_api
    seed.db.save_cluster(CLUSTER, {'name': 'prod', 'host': '127.0.0.1', 'user': 'root@pam', 'pass': 'pw'})
    _fake(api)
    admin = _admin_with_password(api, seed)
    _mark(admin)
    _mark(admin, justification='Second thought')
    _mark(admin, control='journald')

    r = admin.post('/api/config/backup', json={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    blob = r.get_data()
    plain = json.loads(settings_api._decrypt_backup(blob, _BACKUP_PW))
    assert [(x['control_id'], x['version']) for x in plain['compliance_compensations']] == [
        ('journald', 1), ('ssh_crypto', 1), ('ssh_crypto', 2)]

    # since the backup: journald's history went another way, ssh_crypto lost its versions
    seed.db.conn.execute("DELETE FROM compliance_compensations WHERE control_id = 'ssh_crypto'")
    seed.db.conn.execute("DELETE FROM compliance_compensations WHERE control_id = 'journald'")
    seed.db.conn.commit()
    _insert(seed.db, 'cccccccccccccccc', CLUSTER, 'journald', 1, justification='Rewritten here')

    def restore(dry_run):
        r = admin.post('/api/config/restore', content_type='multipart/form-data',
                       data={'user_password': _ADMIN_PW, 'backup_password': _BACKUP_PW,
                             'dry_run': 'true' if dry_run else 'false',
                             'backup_file': (io.BytesIO(blob), 'x.pegabackup')})
        assert r.status_code == 200, r.get_data(as_text=True)
        return r.get_json()

    # a dry run counts and writes nothing, not even an audit line
    assert restore(True)['restored']['compliance_compensations'] == 2
    assert len(_rows(seed.db)) == 1 and 'compliance.compensation_restored' not in _audit(seed.db)
    body = restore(False)
    assert body['restored']['compliance_compensations'] == 2
    # the audit names who restored which versions where, not the text of the marks
    line = seed.db.query("SELECT * FROM audit_log WHERE action = 'compliance.compensation_restored'")
    assert len(line) == 1 and line[0]['user'] == 'root' and line[0]['cluster_id'] == CLUSTER, line
    assert 'ssh_crypto v1, ssh_crypto v2' in line[0]['details'] and 'Second thought' not in line[0]['details']
    assert any('journald' in e and 'changed here' in e for e in body['errors']), body['errors']
    rows = _rows(seed.db)
    assert [(x['control_id'], x['version'], x['justification']) for x in rows] == [
        ('journald', 1, 'Rewritten here'), ('ssh_crypto', 1, GOOD['justification']),
        ('ssh_crypto', 2, 'Second thought')]
    assert [x['id'] for x in rows[1:]] == [x['id'] for x in plain['compliance_compensations'][1:]]


_OK = {'id': 'aaaaaaaaaaaaaaaa', 'cluster_id': 'c1', 'control_id': 'ssh_crypto', 'version': 1,
       'state': 'compensated', 'justification': 'Covered', 'evidence': '', 'review_by': '2020-01-01',
       'created_by': 'root', 'created_at': '2019-12-01T08:00:00Z'}


def test_a_restore_checks_each_version_and_takes_a_history_whole_or_not_at_all(seed):
    db = seed.db
    ok = _OK
    entries = [
        ok,
        # an old review day is an expired mark, not a broken one; the withdrawal needs no reason
        dict(ok, id='bbbbbbbbbbbbbbbb', version=2, state='withdrawn', justification='', review_by=''),
        dict(ok, id='cccccccccccccccc', control_id='journald', justification=''),
        dict(ok, id='dddddddddddddddd', control_id='pw_aging', state='accepted'),
        dict(ok, id='../../etc/passwd', control_id='core_dumps'),
        dict(ok, id='eeeeeeeeeeeeeeee', control_id='core_dumps', created_at='yesterday'),
        dict(ok, id='ffffffffffffffff', control_id='apparmor', version=2),
        dict(ok, id='1111111111111111', cluster_id='gone', control_id='fs_modules'),
        dict(ok, id='2222222222222222', control_id='journald\x07'),
    ]
    has = lambda cid: cid == 'c1'
    count, why, done = cc.restore_rows(entries, has, dry_run=True)
    assert (count, done) == (2, []) and _rows(db) == []
    count, why, done = cc.restore_rows(entries, has)
    assert count == 2 and done == [('c1', 'ssh_crypto', 1), ('c1', 'ssh_crypto', 2)]
    left = ' | '.join(why)
    for ctl in ('journald', 'pw_aging', 'core_dumps', 'journald?'):
        assert f'{ctl} on c1: a version of it does not read' in left, why
    assert 'apparmor on c1: versions missing' in left and 'cluster gone is not on this instance' in left
    assert [(r['control_id'], r['version'], r['state']) for r in _rows(db)] == [
        ('ssh_crypto', 1, 'compensated'), ('ssh_crypto', 2, 'withdrawn')]
    # again: nothing new, nothing doubled
    assert cc.restore_rows(entries[:2], has) == (0, [], [])
    assert len(_rows(db)) == 2
    assert cc.restore_rows({'x': 1}, has)[0] == 0


def test_a_history_whose_last_version_does_not_read_is_not_taken_without_it(seed):
    """Taken without its withdrawal, version 1 would be the newest again: a mark that was
    withdrawn would hold. The history goes whole or not at all, the others are taken."""
    bad = dict(_OK, id='bbbbbbbbbbbbbbbb', version=2, state='withdrawn', justification='', review_by='',
               created_at='yesterday')
    other = dict(_OK, id='cccccccccccccccc', control_id='journald', review_by='')
    for dry_run in (True, False):
        count, why, _ = cc.restore_rows([_OK, bad, other], lambda cid: True, dry_run=dry_run)
        assert count == 1, why
        assert any('ssh_crypto on c1: a version of it does not read' in e for e in why), why
    assert [(r['control_id'], r['version']) for r in _rows(seed.db)] == [('journald', 1)]


def test_a_version_twice_in_a_backup_takes_neither(seed):
    """Which of the two would hold must not depend on their order in the file."""
    twin = dict(_OK, id='bbbbbbbbbbbbbbbb', justification='Covered otherwise')
    for order in ([_OK, twin], [twin, _OK]):
        count, why, done = cc.restore_rows(order, lambda cid: True)
        assert (count, done) == (0, []), why
        assert any('version 1 twice' in e for e in why), why
    assert _rows(seed.db) == []


@pytest.mark.parametrize('review', [False, 0, [], {}, '  ', '2027-02-30', 20270630])
def test_a_review_date_out_of_a_backup_is_a_day_or_none(seed, review):
    """A false or a 0 taken for no date would be a mark that never expires."""
    count, why, _ = cc.restore_rows([dict(_OK, review_by=review)], lambda cid: True)
    assert count == 0 and _rows(seed.db) == [], why
    assert any('no valid review date' in e for e in why), why


def test_a_backup_entry_without_a_review_date_has_none(seed):
    for i, review in enumerate((None, '')):
        entry = dict(_OK, id=f'{i}' * 16, control_id=f'c{i}', review_by=review)
        assert cc.restore_rows([entry], lambda cid: True)[0] == 1
    assert [r['review_by'] for r in _rows(seed.db)] == ['', '']


@pytest.mark.parametrize('odd', ['not an object', None, dict(_OK, id='bbbbbbbbbbbbbbbb', cluster_id=None),
                                 dict(_OK, id='bbbbbbbbbbbbbbbb', control_id=5)],
                         ids=['a string', 'null', 'no cluster', 'a control that is no text'])
def test_an_entry_that_names_no_cluster_and_control_restores_none(seed, odd):
    """It could be the last version of any history: nothing is taken rather than a history
    that ends a version too early."""
    count, why, done = cc.restore_rows([_OK, odd], lambda cid: True)
    assert (count, done) == (0, []) and 'names no cluster and control' in why[0], why
    assert _rows(seed.db) == []


def test_a_restore_that_fails_on_a_write_leaves_nothing_behind(seed):
    db = seed.db
    db.conn.execute("CREATE TRIGGER cc_boom BEFORE INSERT ON compliance_compensations "
                    "WHEN NEW.control_id = 'journald' BEGIN SELECT RAISE(ABORT, 'disk full'); END")
    db.conn.commit()
    row = {'id': 'aaaaaaaaaaaaaaaa', 'cluster_id': 'c1', 'control_id': 'apparmor', 'version': 1,
           'state': 'compensated', 'justification': 'Covered', 'evidence': '', 'review_by': '',
           'created_by': 'root', 'created_at': '2026-12-01T08:00:00Z'}
    with pytest.raises(Exception, match='disk full'):
        cc.restore_rows([row, dict(row, id='bbbbbbbbbbbbbbbb', control_id='journald')], lambda cid: True)
    db.conn.commit()
    assert _rows(db) == []
