"""An API token minted on a narrower role is not its owner where a thing is the owner's by name.

A token acts under its own role but carries its owner's name in the session. The checks that
settle "is this the caller's own?" compared that name and nothing else, so an admin's token
minted on one tenant's custom role rewrote and deleted the admin's blueprints, which every
tenant deploys, and published new ones as the admin's; it changed and deleted the admin's
custom images, read the admin's audit rows of every tenant, saw and cancelled the admin's
ESXi bulk runs, bulk migrations and batch restores, and read and closed the admin's change
plans, and it edited, deleted, ran and read the log of the owner's snapshot policies whose
guests had left them. A viewer token of any account listed its owner's push endpoints and,
through the test push, had them dropped.

The name counts together with rbac.acts_as_account now: a session, or a token minted on its
account's own role. A run keeps the token it was started with, so such a token still has
the runs it started itself, and a snapshot policy written through a token of its role stays
its own, as the policy runs as that token. The push list and the test push refuse every
token, as the subscribe and the inbox do. MK Jan 2027
"""
import types

import pytest

import pegaprox.api.templates_lib as tpl
from pegaprox.utils import rbac
from tests.test_guest_paths_low_oct2026 import _policy_cluster, _vm
from tests.test_vm_blueprints_1220 import GOOD, admin, no_thread  # noqa: F401
from tests.test_vm_blueprints_templates_1220 import _maps, lab  # noqa: F401

LOWER = 'acme_ops'


@pytest.fixture
def lower_role(db, seed):
    """A custom role of tenant acme, whose cluster is c1, with what a blueprint user needs."""
    seed.tenant('acme', ['c1'])
    assert rbac.save_custom_roles({'global': {}, 'tenants': {'acme': {LOWER: {
        'name': LOWER, 'permissions': ['vm.create', 'vm.clone', 'vm.view', 'cluster.view', 'admin.audit',
                                       'changes.view', 'changes.request']}}}})
    rbac.invalidate_roles_cache()
    yield LOWER
    rbac.invalidate_roles_cache()


def _bearer(owner, role):
    from pegaprox.utils.auth import create_api_token
    res = create_api_token(owner, 'ci', role=role)
    assert res.get('token'), res
    return {'Authorization': 'Bearer ' + res['token']}


def _session(role=LOWER, token_id=7):
    return {'user': 'root', 'role': role, 'api_token': True, 'token_id': token_id}


@pytest.fixture
def ctx(api):
    """A request as the given session, with the identity the routes build from it."""
    import contextlib
    from flask import request as _rq
    from pegaprox.utils.auth import build_authz_user

    @contextlib.contextmanager
    def go(session):
        with api.app.test_request_context('/', base_url='http://localhost', json={}):
            _rq.session = session
            yield build_authz_user(session['user'], session)
    return go


# --- blueprints and custom images ---------------------------------------------------------------

def test_the_token_of_a_narrower_role_writes_no_blueprint_of_its_owner(api, seed, admin, lower_role):
    bid = admin.post('/api/blueprints', json=GOOD).get_json()['blueprint']['id']
    lower, anon = _bearer('root', lower_role), api.anon()
    listed = anon.get('/api/blueprints', headers=lower).get_json()['blueprints']
    assert [(b['id'], b['can_edit']) for b in listed] == [(bid, False)]
    assert anon.put(f'/api/blueprints/{bid}', headers=lower, json=dict(GOOD, ciuser='root')).status_code == 403
    assert anon.delete(f'/api/blueprints/{bid}', headers=lower).status_code == 403
    # a new one would be filed under root and shown to every tenant
    assert anon.post('/api/blueprints', headers=lower, json=GOOD).status_code == 403
    assert [(b['id'], b['ciuser']) for b in admin.get('/api/blueprints').get_json()['blueprints']] == [(bid, 'ops')]


def test_a_token_on_its_accounts_own_role_and_the_session_still_edit(api, seed, admin, lower_role):
    bid = admin.post('/api/blueprints', json=GOOD).get_json()['blueprint']['id']
    same, anon = _bearer('root', 'admin'), api.anon()
    assert anon.get('/api/blueprints', headers=same).get_json()['blueprints'][0]['can_edit'] is True
    assert anon.put(f'/api/blueprints/{bid}', headers=same, json=dict(GOOD, cores=4)).status_code == 200
    # an account on that role with a token of its own is that account
    seed.user('ann', role=lower_role, tenant_id='acme')
    hers = _bearer('ann', lower_role)
    made = anon.post('/api/blueprints', headers=hers, json=GOOD)
    assert made.status_code == 201 and made.get_json()['blueprint']['can_edit'] is True, made.get_json()
    assert anon.delete(f"/api/blueprints/{made.get_json()['blueprint']['id']}", headers=hers).status_code == 200


def test_the_token_of_a_narrower_role_changes_no_custom_image_of_its_owner(api, admin, lower_role):
    image = admin.post('/api/templates/custom', json={'name': 'base', 'image_url': 'https://10.0.0.20/base.qcow2'})
    tid = image.get_json()['template']['id']
    lower, anon = _bearer('root', lower_role), api.anon()
    r = anon.put(f'/api/templates/custom/{tid}', headers=lower,
                 json={'name': 'base', 'image_url': 'https://10.0.0.21/other.qcow2'})
    assert r.status_code == 403, r.get_json()
    assert anon.delete(f'/api/templates/custom/{tid}', headers=lower).status_code == 403
    assert tpl._lookup_template(tid)['image_url'] == 'https://10.0.0.20/base.qcow2'
    assert anon.delete(f'/api/templates/custom/{tid}', headers=_bearer('root', 'admin')).status_code == 200
    assert tpl._lookup_template(tid) is None


def test_a_deploy_by_the_token_of_a_narrower_role_remembers_no_template(api, lab, db, lower_role, no_thread):
    body = {'cluster_id': 'c1', 'node': 'pve1', 'storage': 'local-lvm', 'name': 'web-01', 'vmid': 150,
            'template_vmid': 9100}
    r = api.anon().post(f'/api/blueprints/{lab.linux}/deploy', headers=_bearer('root', lower_role), json=body)
    assert r.status_code == 202, r.get_json()
    # the token may not change root's blueprint, so its pick held for this one deploy
    assert _maps(db) == []
    r = api.anon().post(f'/api/blueprints/{lab.linux}/deploy', headers=_bearer('root', 'admin'),
                        json=dict(body, vmid=151, name='web-02'))
    assert r.status_code == 202, r.get_json()
    assert _maps(db) == [(lab.linux, 'c1', 9100, 'root')]


# --- the audit log ----------------------------------------------------------------------------

def test_the_token_of_a_narrower_role_reads_no_audit_rows_by_its_owners_name(ctx, seed, lower_role):
    import pegaprox.api.audit_search as audit_search
    seed.user('root', role='admin')
    with ctx(_session()):
        clusters, own = audit_search._caller_scope()
    assert own == '' and clusters == ['c1']
    seed.user('ann', role=lower_role, tenant_id='acme')
    with ctx({'user': 'ann', 'role': lower_role}):
        assert audit_search._caller_scope()[1] == 'ann'


def test_the_audit_route_reads_no_rows_of_the_owner_through_such_a_token(api, seed, lower_role):
    from pegaprox.utils.audit import log_audit
    seed.user('root', role='admin')
    log_audit('root', 'user.login', 'signed in from 198.51.100.9', cluster_id='c9')
    r = api.anon().get('/api/audit', headers=_bearer('root', lower_role))
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert '198.51.100.9' not in r.get_data(as_text=True)


# --- change plans -------------------------------------------------------------------------------

def test_the_token_of_a_narrower_role_is_not_the_requester_of_its_owners_plan(ctx, seed, lower_role, monkeypatch):
    import pegaprox.api.changes as changes
    seed.user('root', role='admin')
    monkeypatch.setattr(changes, 'check_cluster_access', lambda cid: (True, None))
    plan = {'id': 'p1', 'requested_by': 'root', 'cluster_id': 'c2', 'status': 'approved',
            'scope': {'kind': 'cluster'}, 'title': 'reboot'}
    with ctx(_session()) as user:
        assert changes._mine(plan, user) is False
        assert changes._visible(plan, user, {}) is False
    with ctx({'user': 'root', 'role': 'admin'}) as user:
        assert changes._mine(plan, user) is True and changes._visible(plan, user, {}) is True


# --- runs --------------------------------------------------------------------------------------

def test_the_token_of_a_narrower_role_sees_no_esxi_bulk_run_of_its_owner(ctx, seed, lower_role):
    import pegaprox.api.vmware as esxi_api
    from pegaprox.core import esxi_bulk
    seed.user('root', role='admin')
    run = esxi_bulk.EsxiBulkRun('esx1', 'esx', 'root', {'user': 'root', 'role': 'admin'}, '198.51.100.9',
                                {}, 1, [], None)
    with ctx(_session()):
        assert esxi_api._bulk_view(run) is None
    with ctx({'user': 'root', 'role': 'admin'}):
        assert esxi_api._bulk_view(run)['may_cancel'] is True
    # a run the token started itself stays its own
    mine = esxi_bulk.EsxiBulkRun('esx1', 'esx', 'root', _session(), '198.51.100.9', {}, 1, [], None)
    with ctx(_session()):
        assert esxi_api._bulk_view(mine) is not None
    with ctx(_session(token_id=8)):
        assert esxi_api._bulk_view(mine) is None


@pytest.mark.parametrize('module, name', [('pegaprox.api.vms', '_may_cancel'),
                                          ('pegaprox.api.pbs', '_may_cancel_batch')])
def test_the_token_of_a_narrower_role_cancels_no_run_of_its_owner(ctx, seed, lower_role, monkeypatch,
                                                                  module, name):
    import importlib
    mod = importlib.import_module(module)
    # the token reaches c1 whole, but holds neither vm.migrate nor vm.backup there
    monkeypatch.setattr(mod, 'caller_is_scoped', lambda user, cid: False, raising=False)
    import pegaprox.api.helpers as helpers
    monkeypatch.setattr(helpers, 'caller_is_scoped', lambda user, cid: False)
    seed.user('root', role='admin')
    may_cancel = getattr(mod, name)
    theirs = types.SimpleNamespace(user='root', cluster_id='c1', _session={'token_id': None})
    mine = types.SimpleNamespace(user='root', cluster_id='c1', _session={'token_id': 7})
    with ctx(_session()):
        assert may_cancel(theirs) is False
        assert may_cancel(mine) is True
    with ctx({'user': 'root', 'role': 'admin'}):
        assert may_cancel(theirs) is True


def test_a_run_keeps_the_token_it_was_started_with():
    from pegaprox.core.batch_restore import BatchRun
    from pegaprox.core.bulk_migrate import BulkRun
    bulk = BulkRun('c1', 'lab', 'root', _session(), '198.51.100.9', 'pve2', 'migrate', 1, True, False, [])
    batch = BatchRun('c1', 'lab', 'root', _session(), '198.51.100.9', 'pbs', 'restore', 'pve1', 'local-lvm',
                     'new', 1, [])
    assert bulk._session['token_id'] == 7 and batch._session['token_id'] == 7


# --- snapshot policies ------------------------------------------------------------------------

SNAP = '/api/clusters/cluster_1/snapshot-policies'


def _snap_policy(db, pid, created_role=''):
    """A policy of boss whose tag matches no guest right now, written in a session or through
    a token of created_role."""
    db.conn.execute("INSERT INTO snapshot_policies (id, cluster_id, name, target_type, target_value, "
                    "schedule, created_by, created_role, created_at) VALUES (?, 'cluster_1', ?, 'tag', "
                    "'secretdb', 'daily', 'boss', ?, '2026-12-01')", (pid, f'policy {pid}', created_role))
    db.conn.execute("INSERT INTO snapshot_runs (policy_id, started_at, status, log, summary) VALUES "
                    "(?, '2026-12-02', 'ok', '  + qemu/200@n1: auto-snap created', '1 ok')", (pid,))
    db.conn.commit()


def _snap_stored(db, pid):
    row = db.conn.execute('SELECT enabled FROM snapshot_policies WHERE id=?', (pid,)).fetchone()
    return tuple(row) if row else None


def test_the_token_of_a_narrower_role_has_no_empty_snapshot_policy_of_its_owner(api, seed, db, monkeypatch):
    import pegaprox.api.snapshots as snaps
    runs = []
    monkeypatch.setattr(snaps, '_execute_policy', lambda pid, force=False, started_by='': runs.append(pid))
    seed.user('boss', role='admin')
    seed.vm_acl('cluster_1', 100, ['boss'])   # the 'user' token of this admin reaches guest 100 only
    _policy_cluster(api, [_vm(100)])
    _snap_policy(db, 'boss1')
    lower, anon = _bearer('boss', 'user'), api.anon()
    r = anon.get(SNAP, headers=lower)
    assert r.status_code == 200 and r.get_json()['policies'] == [], r.get_data(as_text=True)[:200]
    r = anon.get(f'{SNAP}/boss1/runs', headers=lower)
    assert r.status_code == 403 and 'qemu/200' not in r.get_data(as_text=True)
    assert anon.put(f'{SNAP}/boss1', headers=lower, json={'enabled': 0}).status_code == 403
    assert anon.post(f'{SNAP}/boss1/run', headers=lower).status_code == 403
    assert anon.delete(f'{SNAP}/boss1', headers=lower).status_code == 403
    assert _snap_stored(db, 'boss1') == (1,) and runs == []
    # one written through a token of that role is that token's: its runs act as it
    _snap_policy(db, 'tok1', created_role='user')
    assert [p['id'] for p in anon.get(SNAP, headers=lower).get_json()['policies']] == ['tok1']
    assert anon.get(f'{SNAP}/tok1/runs', headers=lower).status_code == 200
    assert anon.put(f'{SNAP}/tok1', headers=lower, json={'enabled': 0}).status_code == 200
    assert anon.post(f'{SNAP}/tok1/run', headers=lower).status_code == 200 and runs == ['tok1']
    assert anon.delete(f'{SNAP}/tok1', headers=lower).status_code == 200 and _snap_stored(db, 'tok1') is None
    # boss's own session still manages his
    boss = api.as_user(seed.db.get_user('boss') | {'username': 'boss'})
    assert boss.put(f'{SNAP}/boss1', json={'enabled': 0}).status_code == 200


# --- push --------------------------------------------------------------------------------------

@pytest.mark.parametrize('route', ['list_subs', 'send_test'])
def test_no_token_lists_or_tests_its_owners_push_subscriptions(ctx, seed, route, monkeypatch):
    import pegaprox.api.push as push
    seed.user('root', role='admin')
    push._ensure_inbox_table()
    seed.db.execute('''CREATE TABLE IF NOT EXISTS push_subscriptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL,
        endpoint TEXT NOT NULL UNIQUE, p256dh TEXT, auth TEXT, user_agent TEXT,
        created_at TEXT, last_used_at TEXT, failures INTEGER DEFAULT 0)''')
    seed.db.execute("INSERT INTO push_subscriptions (username, endpoint, p256dh, auth, created_at) VALUES "
                    "('root', 'https://push.example/owner-endpoint', 'k', 'a', '2026-12-01T10:00:00')")
    sent = []
    monkeypatch.setattr(push, '_wake_user', lambda user: sent.append(user))
    monkeypatch.setattr(push, '_push_to_inbox', lambda *a, **kw: sent.append(a[0]))
    fn = getattr(push, route)
    while hasattr(fn, '__wrapped__'):
        fn = fn.__wrapped__
    with ctx({'user': 'root', 'role': 'viewer', 'api_token': True, 'token_id': 3}):
        res = fn()
    assert isinstance(res, tuple) and res[1] == 403, res
    assert 'owner-endpoint' not in res[0].get_data(as_text=True) and sent == []
    with ctx({'user': 'root', 'role': 'admin'}):
        res = fn()
    assert not isinstance(res, tuple) or res[1] == 200
