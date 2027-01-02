"""A deploy job asks again whether its sender may still deploy, before it sends the next call.

The OCI, template and blueprint deploys judge the caller once, on the request, and hand the
work to a job that posts with the cluster's own credentials after an image pull, a download
or a clone: up to an hour later, later still behind other jobs for the same archive. An
account deleted, disabled, kept to the Client Portal, moved to another tenant, confined to
some guests or stripped of vm.create meanwhile, or whose API token was revoked, still got its
container created and started. The job now puts the route's questions again to the account
as it stands (helpers.job_sender_refusal) and fails, sending nothing, when one of them fails.
"""
import contextlib
import json
import types

import pytest

import pegaprox.api.blueprints as bpmod
import pegaprox.api.oci_catalog as oci
import pegaprox.api.templates_lib as tpl
import pegaprox.utils.rbac as rbac
from pegaprox.api.helpers import job_sender
from pegaprox.utils.auth import create_api_token, revoke_api_token
from tests.conftest import QCOW2_HEAD_OD, make_fake_manager
from test_oci_catalog import FakePve, REF

CREATED = '2026-11-02T09:00:00'
PULL = '/nodes/pve1/storage/local/oci-registry-pull'
CREATE = '/nodes/pve1/lxc'


def _stamp(db, name, when=CREATED):
    db.conn.execute('UPDATE users SET created_at = ? WHERE username = ?', (when, name))
    db.conn.commit()


def _edit(db, name, **fields):
    row = db.get_user(name)
    row.update(fields)
    db.save_user(name, row)


def _deleted(db, seed):
    db.conn.execute("DELETE FROM users WHERE username = 'mallory'")
    db.conn.commit()


def _made_again(db, seed):
    _deleted(db, seed)
    seed.user('mallory', role='user', permissions=['vm.create'])
    _stamp(db, 'mallory', '2026-12-24T18:00:00')


def _disabled(db, seed):
    _edit(db, 'mallory', enabled=False)


def _portal_only(db, seed):
    _edit(db, 'mallory', portal_only=True)


def _in_another_tenant(db, seed):
    _edit(db, 'mallory', tenant_id='t_other')
    rbac.invalidate_tenants_cache()


def _without_vm_create(db, seed):
    _edit(db, 'mallory', permissions=[])


def _confined(db, seed):
    seed.vm_acl('cluster_1', 700, users=['mallory'])
    rbac.invalidate_vm_acls_cache()


CHANGES = [_deleted, _made_again, _disabled, _portal_only, _in_another_tenant, _without_vm_create, _confined]


@pytest.fixture
def estate(api, seed, db):
    db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                  VALUES ('cluster_1', 'cluster_1', '10.0.0.1', 'root@pam', 'x')''')
    seed.tenant('t_other', clusters=['cluster_1'])
    rbac.invalidate_tenants_cache()
    seed.user('mallory', role='user', permissions=['vm.create'])
    _stamp(db, 'mallory')
    yield
    rbac.invalidate_tenants_cache()
    rbac.invalidate_vm_acls_cache()


# --- OCI deploy ---------------------------------------------------------------------------

@pytest.fixture
def oci_job(api, estate, monkeypatch):
    """A deploy the route took; call run() to let its job go, as its thread would."""
    with oci._jobs_lock:
        oci._jobs.clear()
    monkeypatch.setattr(oci, '_POLL_S', 0)
    later = []
    monkeypatch.setattr(oci, '_spawn', later.append)
    pve = FakePve()
    pve.manager(api)

    def send(client=None, headers=None):
        body = {'reference': REF, 'node': 'pve1', 'storage': 'local', 'rootfs_storage': 'local-lvm',
                'disk_gb': 2, 'hostname': 'web', 'cores': 1, 'memory': 256, 'swap': 256, 'start': False}
        client = client or api.as_user(api_user('mallory'))
        r = client.post('/api/clusters/cluster_1/oci/deploy', json=body, headers=headers or {})
        assert r.status_code == 200, r.get_data(as_text=True)
        return r.get_json()['job']['id']

    def run(job_id):
        oci._run(job_id)
        return oci._jobs[job_id]

    def api_user(name):
        from pegaprox.core.db import get_db
        return dict(get_db().get_user(name), username=name)

    yield types.SimpleNamespace(pve=pve, send=send, run=run, posts=lambda: [p for p, _ in pve.posts])
    with oci._jobs_lock:
        oci._jobs.clear()


@pytest.mark.parametrize('change', CHANGES, ids=lambda f: f.__name__.strip('_'))
def test_an_oci_job_sends_nothing_for_a_changed_sender(oci_job, db, seed, change):
    job_id = oci_job.send()
    change(db, seed)
    job = oci_job.run(job_id)
    assert oci_job.posts() == [], 'the job sent a call for a sender the route turns away'
    assert job['status'] == 'failed' and 'Not sent to the node' in job['error'], job


def test_an_oci_job_makes_no_container_when_the_sender_goes_during_the_pull(oci_job, db, seed, monkeypatch):
    real = oci._wait

    def wait(mgr, node, upid, timeout):
        if 'ociregistrypull' in upid:
            _deleted(db, seed)
        return real(mgr, node, upid, timeout)
    monkeypatch.setattr(oci, '_wait', wait)
    job = oci_job.run(oci_job.send())
    assert oci_job.posts() == [PULL]
    assert job['status'] == 'failed', job
    failed = db.query("SELECT details FROM audit_log WHERE action = 'container.create_failed'")
    assert failed and 'Not sent to the node' in failed[0]['details']


def _token(db):
    # a token does not carry its owner's extra grants: vm.create comes with its own role
    db.conn.execute("INSERT OR REPLACE INTO custom_roles (name, permissions, description, tenant_id, created_at) "
                    "VALUES (?,?,?,?,?)", ('deployer', json.dumps(['vm.create']), 'deployer', '', CREATED))
    db.conn.commit()
    rbac.invalidate_roles_cache()
    tok = create_api_token('mallory', 'ci', role='deployer')
    assert tok.get('token'), tok
    return tok


def test_an_oci_job_of_a_revoked_token_sends_nothing(api, oci_job, db):
    tok = _token(db)
    job_id = oci_job.send(api.anon(), {'Authorization': f"Bearer {tok['token']}"})
    assert revoke_api_token(tok['token_id'], 'mallory')
    job = oci_job.run(job_id)
    assert oci_job.posts() == [] and 'revoked or expired' in job['error'], job


def test_an_oci_job_of_a_sender_that_may_still_deploy_completes(api, oci_job, db):
    tok = _token(db)
    by_token = oci_job.send(api.anon(), {'Authorization': f"Bearer {tok['token']}"})
    assert oci_job.run(by_token)['status'] == 'completed', oci._jobs[by_token]
    assert oci_job.run(oci_job.send())['status'] == 'completed'
    assert oci_job.posts() == [PULL, CREATE, CREATE]


# --- template deploy ----------------------------------------------------------------------

@pytest.fixture
def node(monkeypatch):
    """A node that answers every command, and what was sent to it."""
    import pegaprox.utils.url_security as us
    from pegaprox.core import ocfs2_fill
    cmds, deps = [], []

    class Out:
        channel = types.SimpleNamespace(recv_exit_status=lambda: 0)

        def __init__(self, text=''):
            self.text = text

    def exec_command(cmd, **kw):
        cmds.append(cmd)
        return None, Out(QCOW2_HEAD_OD if cmd.startswith('od ') else ''), Out()

    mgr = make_fake_manager('cluster_1')
    mgr._ssh_connect.return_value = types.SimpleNamespace(exec_command=exec_command, close=lambda: None)
    mgr._get_node_ip.return_value = '10.0.0.5'
    monkeypatch.setitem(tpl.cluster_managers, 'cluster_1', mgr)
    monkeypatch.setattr(tpl, '_update_dep', lambda dep_id, **kw: deps.append(kw))
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    monkeypatch.setattr(us, 'sanitize_outbound_url', lambda url, **kw: url)
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    return types.SimpleNamespace(cmds=cmds, deps=deps)


def _sender(db, name='mallory', session=None):
    return job_sender(dict({'user': name}, **(session or {})), dict(db.get_user(name), username=name))


@pytest.mark.parametrize('change', CHANGES, ids=lambda f: f.__name__.strip('_'))
def test_a_template_job_makes_no_vm_for_a_changed_sender(estate, node, db, seed, change):
    sender = _sender(db)
    change(db, seed)
    tpl._run_deploy('d1', 'cluster_1', 'node1', 'debian-13', 'local-lvm', 9101, 'tpl-debian-13', sender=sender)
    assert not [c for c in node.cmds if c.startswith('qm ')], node.cmds
    assert node.cmds[-1].startswith('rm -rf /tmp/pegaprox-ci-')
    assert node.deps[-1]['status'] == 'failed' and 'no VM made' in node.deps[-1]['error']


def test_a_template_job_of_a_sender_that_may_still_deploy_completes(estate, node, db):
    tpl._run_deploy('d1', 'cluster_1', 'node1', 'debian-13', 'local-lvm', 9101, 'tpl-debian-13',
                    sender=_sender(db))
    assert [c.split()[1] for c in node.cmds if c.startswith('qm ')] == ['create', 'importdisk', 'set', 'template']
    assert node.deps[-1]['status'] == 'completed'


@contextlib.contextmanager
def _ctx(api, session, body):
    from flask import request as _rq
    with api.app.test_request_context('/', base_url='http://localhost', json=body):
        _rq.session = session
        yield


def test_the_template_route_hands_its_job_the_sender(api, estate, db, monkeypatch):
    api.set_manager('cluster_1', make_fake_manager('cluster_1'))
    monkeypatch.setattr(tpl, '_lookup_template',
                        lambda tid: {'name': 'Debian 12', 'distro': 'debian', 'version': '12'})
    started = []
    monkeypatch.setattr(tpl.threading, 'Thread',
                        lambda **kw: started.append(kw) or types.SimpleNamespace(start=lambda: None))
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    fn = tpl.deploy
    while hasattr(fn, '__wrapped__'):
        fn = fn.__wrapped__
    with _ctx(api, {'user': 'mallory', 'role': 'user'},
              {'template_id': 'debian-12', 'node': 'pve1', 'storage': 'local', 'vmid': 150}):
        assert fn('cluster_1').get_json()['status'] == 'queued'
    sender = started[0]['kwargs']['sender']
    assert (sender['user'], sender['created_at'], sender['tenant']) == ('mallory', CREATED, 'default')


# --- blueprint deploy ---------------------------------------------------------------------

def _blueprint_job(api, db, sender):
    from test_blueprint_deploy_changes_ha_and_access_1220 import _job_mgr
    m = api.set_manager('cluster_1', _job_mgr())
    db.conn.execute("INSERT INTO blueprint_deployments (id, blueprint_id, cluster_id, node, status) "
                    "VALUES ('d1', 'b1', 'cluster_1', 'pve1', 'queued')")
    db.conn.commit()
    row = {'name': 'web', 'cores': 2, 'memory': 2048, 'cpu': '', 'nics': '[]', 'ip_mode': 'dhcp', 'ciuser': '',
           'sshkeys': '', 'nameserver': '', 'searchdomain': '', 'ciupgrade': 1, 'tags': '', 'disk_gb': 0,
           'template_id': 'debian-12', 'start': 0}
    bpmod.run_deploy('d1', 'cluster_1', row, 'pve1', 'local-lvm', 150, 'web-01',
                     {'vmid': 9002, 'node': 'pve1', 'storage': 'local-lvm', 'shared': False}, None,
                     '', '', False, 'mallory', {'sender': sender})
    return m, dict(db.conn.execute("SELECT * FROM blueprint_deployments WHERE id = 'd1'").fetchone())


@pytest.mark.parametrize('change', CHANGES, ids=lambda f: f.__name__.strip('_'))
def test_a_blueprint_job_clones_nothing_for_a_changed_sender(api, estate, db, seed, change):
    sender = _sender(db)
    change(db, seed)
    m, row = _blueprint_job(api, db, sender)
    assert not m.clone_vm.called
    assert row['status'] == 'failed' and row['step'] == 'clone' and 'the clone refused' in row['error'], row


def test_a_blueprint_job_of_a_sender_that_may_still_deploy_completes(api, estate, db):
    m, row = _blueprint_job(api, db, _sender(db))
    assert m.clone_vm.called and row['status'] == 'completed', row
