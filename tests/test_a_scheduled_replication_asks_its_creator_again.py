"""The scheduler starts a replication job only while the job's creator is still allowed to.

A cross-cluster replication job sends a whole guest, its disks included, to a cluster the
creator picked, and it does so with the credentials the clusters are stored with. The
create route asked whether the creator may, and so does the route that starts a run by
hand. The scheduler did not ask at all. What is more, the only thing kept of the creator
was a user name, and a request made with an API token carries the name of the token's
owner: a token an administrator issued for a tenant's role saved a job, the token was
revoked and the tenant lost the source cluster, the run route told the token 403 and 401,
and the guest was still copied to the tenant's cluster every few minutes.

A job now records the token's id and role (created_token, created_role). Before each
scheduled run the gates of the create route are asked again, as for a scheduled action
(#1093). A token's job is judged as the token: as nobody when it is revoked or expired,
otherwise as its owner capped at the token's role. A job saved in a session is judged as
the account. A refusal ends up as the job's last error. Runs by hand answer to the caller.
MK Jan 2027
"""
import json
import time
import types

import pytest

import pegaprox.background.cross_cluster_replication as xcr
import pegaprox.background.site_recovery as srw
from pegaprox.api import schedules, vms as vms_api
from pegaprox.core import ha
from pegaprox.utils import rbac
from pegaprox.utils.auth import create_api_token

SHARED, OWN = 'cluster_1', 'cluster_2'


class _Stop(Exception):
    pass


def _tick(db, monkeypatch):
    """A single scheduler pass in which all jobs are due. Returns the ids it started."""
    started = []

    class _Thread:
        def __init__(self, target=None, args=(), daemon=None):
            self.job = args[1]

        def start(self):
            started.append(self.job['id'])
            xcr._release_job(self.job['id'])

    def nap(seconds):
        raise _Stop()
    db.execute("UPDATE cross_cluster_replications SET last_run = ''")
    rbac._vm_acls_cache = None
    monkeypatch.setattr(xcr, 'time', types.SimpleNamespace(sleep=nap, time=time.time))
    monkeypatch.setattr(xcr, 'threading', types.SimpleNamespace(Thread=_Thread))
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    monkeypatch.setattr(ha, 'confirm_step', lambda *a, **kw: True)
    monkeypatch.setattr(srw, 'replay_failover_state', lambda: None)
    monkeypatch.setattr(xcr, '_xcrepl_running', False)
    with pytest.raises(_Stop):
        xcr._xcrepl_loop()
    return sorted(started)


def _job(db, job_id, created_by, token_id=None, token_role='', vmid=100):
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, enabled, "
               "schedule, last_run, created_by, created_token, created_role, created_at) "
               "VALUES (?, ?, ?, ?, 1, '*/5 * * * *', '', ?, ?, ?, '2026-12-01')",
               (job_id, SHARED, OWN, vmid, created_by, token_id, token_role))


def _row(db, job_id):
    return dict(db.query_one('SELECT * FROM cross_cluster_replications WHERE id = ?', (job_id,)))


@pytest.fixture
def hoster(seed, db):
    """The administrator root, tenant acme owning both clusters, acme's role for replication."""
    seed.tenant('acme', clusters=[SHARED, OWN])
    seed.tenant('globex', clusters=[SHARED])
    seed.user('root', role='admin')
    db.conn.execute("INSERT OR REPLACE INTO custom_roles (name, permissions, description, tenant_id, created_at) "
                    "VALUES (?,?,?,?,?)",
                    ('acme-replication', json.dumps(['cluster.view', 'cluster.config', 'vm.view', 'vm.migrate']),
                     '', 'acme', '2026-01-01'))
    db.conn.commit()
    rbac.invalidate_roles_cache()
    return seed


def _token(owner, role):
    res = create_api_token(owner, 'automation', role=role)
    assert res.get('token'), res
    return res


def _operator(seed, **kw):
    return seed.user('olivia', **dict({'role': 'user', 'tenant_id': 'acme',
                                       'permissions': ['cluster.config']}, **kw))


# --- jobs saved through an API token ---------------------------------------------------------

def test_the_job_of_a_revoked_token_is_not_run(hoster, db, monkeypatch):
    token = _token('root', 'acme-replication')
    _job(db, 'tok', 'root', token['token_id'], 'acme-replication')
    _job(db, 'own', 'root')
    assert _tick(db, monkeypatch) == ['own', 'tok']

    db.conn.execute('UPDATE api_tokens SET revoked = 1 WHERE id = ?', (token['token_id'],))
    db.conn.commit()

    # only the token's job stops; the one root saved in a session keeps running
    assert _tick(db, monkeypatch) == ['own']
    row = _row(db, 'tok')
    # the job tells why, and blames the token: root itself is an administrator and may
    assert row['last_status'] == 'error' and 'API token' in row['last_error'], row
    assert row['last_run'], 'a refusal uses up the turn, it is not repeated on every tick'
    assert not xcr.is_job_inflight('tok')
    failed = db.query("SELECT details FROM audit_log WHERE action = 'replication.failed'")
    assert len(failed) == 1 and 'tok' in failed[0]['details'] and 'API token' in failed[0]['details']


def test_the_job_of_an_expired_or_deleted_token_is_not_run(hoster, db, monkeypatch):
    expired, deleted = _token('root', 'acme-replication'), _token('root', 'acme-replication')
    _job(db, 'exp', 'root', expired['token_id'], 'acme-replication')
    _job(db, 'del', 'root', deleted['token_id'], 'acme-replication')
    assert _tick(db, monkeypatch) == ['del', 'exp']

    db.conn.execute("UPDATE api_tokens SET expires_at = '2020-01-01T00:00:00' WHERE id = ?", (expired['token_id'],))
    db.conn.execute('DELETE FROM api_tokens WHERE id = ?', (deleted['token_id'],))
    db.conn.commit()
    assert _tick(db, monkeypatch) == []


def test_a_token_table_that_cannot_be_read_is_a_refusal(hoster, db, monkeypatch):
    token = _token('root', 'acme-replication')
    _job(db, 'tok', 'root', token['token_id'], 'acme-replication')
    import pegaprox.utils.auth as auth
    monkeypatch.setattr(auth, 'api_token_alive', lambda token_id: None)
    assert _tick(db, monkeypatch) == []


def test_the_job_is_held_to_the_tokens_role_and_not_its_owners(hoster, db, monkeypatch):
    token = _token('root', 'acme-replication')
    _job(db, 'tok', 'root', token['token_id'], 'acme-replication')
    _job(db, 'own', 'root')
    assert _tick(db, monkeypatch) == ['own', 'tok']

    # the shared cluster is taken from acme. The token is still good, but the role it
    # carries has no way to the guest any longer
    hoster.tenant('acme', clusters=[OWN])
    rbac.invalidate_tenants_cache()
    assert _tick(db, monkeypatch) == ['own']
    assert 'source guest' in _row(db, 'tok')['last_error']

    # with the cluster back, the next turn runs the job again
    hoster.tenant('acme', clusters=[SHARED, OWN])
    rbac.invalidate_tenants_cache()
    assert _tick(db, monkeypatch) == ['own', 'tok']


def test_a_token_role_that_is_gone_schedules_nothing(hoster, db, monkeypatch):
    token = _token('root', 'acme-replication')
    _job(db, 'tok', 'root', token['token_id'], 'acme-replication')
    assert _tick(db, monkeypatch) == ['tok']

    db.conn.execute("DELETE FROM custom_roles WHERE name = 'acme-replication'")
    db.conn.commit()
    rbac.invalidate_roles_cache()
    assert _tick(db, monkeypatch) == []


def test_a_viewer_token_of_an_administrator_schedules_nothing(hoster, db, monkeypatch):
    # the cap holds for built-in roles too. A role with no id is what a relayed token leaves
    _job(db, 'relayed', 'root', None, 'viewer')
    _job(db, 'own', 'root')
    assert _tick(db, monkeypatch) == ['own']
    assert 'cluster.config' in _row(db, 'relayed')['last_error']


def test_create_keeps_the_token_with_the_job(api, hoster, db):
    for cid in (SHARED, OWN):
        m = api.make_fake_manager(cid)
        m.config = types.SimpleNamespace(name=cid)
        api.set_manager(cid, m)
    token = _token('root', 'acme-replication')
    body = {'source_cluster': SHARED, 'target_cluster': OWN, 'vmid': 100, 'target_storage': 'local-zfs'}

    r = api.anon().post('/api/cross-cluster-replications', json=body,
                        headers={'Authorization': f"Bearer {token['token']}"})
    assert r.status_code == 200, r.get_data(as_text=True)
    row = _row(db, r.get_json()['id'])
    assert (row['created_by'], row['created_token'], row['created_role']) == \
        ('root', token['token_id'], 'acme-replication')

    r = api.as_user(hoster.user('root', role='admin')).post('/api/cross-cluster-replications', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)
    row = _row(db, r.get_json()['id'])
    assert (row['created_by'], row['created_token'], row['created_role']) == ('root', None, '')


# --- jobs saved in a session -----------------------------------------------------------------

@pytest.mark.parametrize('change', ['demoted', 'permission_gone', 'moved_tenant', 'disabled', 'deleted',
                                    'confined_on_target'])
def test_a_job_stops_once_its_creator_may_not(hoster, db, monkeypatch, change):
    _operator(hoster)
    _job(db, 'j100', 'olivia')
    assert _tick(db, monkeypatch) == ['j100']

    if change == 'demoted':
        _operator(hoster, role='viewer', permissions=[])
    elif change == 'permission_gone':
        _operator(hoster, permissions=[])
    elif change == 'moved_tenant':
        hoster.tenant('elsewhere', clusters=['cluster_9'])
        _operator(hoster, tenant_id='elsewhere')
    elif change == 'disabled':
        _operator(hoster, enabled=False)
    elif change == 'deleted':
        db.delete_user('olivia')
    else:
        hoster.vm_acl(OWN, 500, ['olivia'])

    assert _tick(db, monkeypatch) == [], f'the job still ran after its creator was {change}'
    row = _row(db, 'j100')
    assert row['last_status'] == 'error' and "'olivia'" in row['last_error'], row
    assert not xcr.is_job_inflight('j100')


def test_a_row_without_a_creator_on_record_runs_as_before(hoster, db, monkeypatch):
    _job(db, 'j100', '')
    assert _tick(db, monkeypatch) == ['j100']


def test_a_check_that_fails_refuses_the_job_and_not_the_ones_after_it(hoster, db, monkeypatch):
    _job(db, 'j100', 'root')
    _job(db, 'j101', 'root', vmid=101)

    def broken(user, cluster_id, vmid, *a, **kw):
        if vmid == 100:
            raise RuntimeError('store unavailable')
        return True
    monkeypatch.setattr(vms_api, 'user_can_access_vm', broken)
    assert _tick(db, monkeypatch) == ['j101']
    assert _row(db, 'j100')['last_status'] == 'error'
    assert not xcr.is_job_inflight('j100')


def test_a_run_by_hand_is_its_callers(api, hoster, db, monkeypatch):
    # the run route judges who calls it, so an administrator can run a job whose token is gone
    for cid in (SHARED, OWN):
        m = api.make_fake_manager(cid)
        m.config = types.SimpleNamespace(name=cid)
        api.set_manager(cid, m)
    _job(db, 'j100', 'root', 4711, 'acme-replication')
    ran = []
    monkeypatch.setattr(vms_api, '_execute_replication', lambda job, paced=False: ran.append(job['id']))

    class _Thread:
        def __init__(self, target=None, args=(), daemon=None):
            self.args = args

        def start(self):
            xcr._tracked_run(*self.args)
    monkeypatch.setattr(vms_api.threading, 'Thread', _Thread)
    r = api.as_user(hoster.user('root', role='admin')).post('/api/cross-cluster-replications/j100/run')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert ran == ['j100']


def test_the_creator_of_a_row_without_a_token_is_the_account(hoster):
    # rows of scheduled actions and rolling updates have no token keys: nothing changes for them
    assert schedules._creator({'created_by': 'root'})['role'] == 'admin'
    assert 'effective_role' not in schedules._creator({'created_by': 'root', 'created_token': None,
                                                       'created_role': ''})


def test_a_system_row_runs_as_before(hoster, db, monkeypatch):
    _job(db, 'sys', 'system')
    assert _tick(db, monkeypatch) == ['sys']
