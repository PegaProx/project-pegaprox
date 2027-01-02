"""A deploy's quota hold names its VMID only once the node made the guest under it.

An OCI, template or blueprint deploy is let through by the tenant quota in the request and
makes its guest minutes to an hour later, after an image pull, a download or a template
build. The hold kept on what it adds goes for good once the cluster shows a guest under
every VMID it names (rbac._pending_usage). A VMID typed into the request, or the ones a
blueprint picked, were named right away, so a guest that sat on the number or took it
during the pull ended the hold, and the tenant could create one more guest per round past a
blocking quota. The hold names no VMID now and counts in full until the create (or the
clone) was taken by the node.

NS Jan 2027
"""
import types

import pytest

import pegaprox.api.blueprints as bpmod
import pegaprox.api.oci_catalog as oci
import pegaprox.api.templates_lib as tpl
import pegaprox.utils.rbac as rbac
from tests.conftest import QCOW2_HEAD_OD
from test_oci_catalog import FakePve, _deploy, _job, _refused, _jobs_inline, admin  # noqa: F401
from test_vm_blueprints_1220 import _create as _bp_create, _job_mgr, _mgr as _bp_mgr, _row

GB = 1024 ** 3
_CT = {'vms': 1, 'cores': 1, 'memory_gb': 0.25, 'disk_gb': 2}


def _quota_of_ten(monkeypatch):
    monkeypatch.setattr(rbac, 'tenant_has_quota', lambda tid: True)
    monkeypatch.setattr(rbac, 'check_tenant_quota', lambda *a, **kw: {
        'ok': True, 'enforce': 'block', 'violations': [], 'usage': {}, 'quota': {'vms': 10}})


def _acme(seed, **quota):
    q = {'quota_max_vms': 2, 'quota_max_cores': 0, 'quota_max_memory_gb': 0, 'quota_max_disk_gb': 0}
    q.update(quota)
    seed.db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': ['cluster_1'],
                                 'quota_enforcement': 'block', **q})
    rbac.invalidate_tenants_cache()


def _held():
    return [h for h in rbac._quota_holds.values()]


# --- OCI deploy ---------------------------------------------------------------------------------

def test_an_oci_deploy_typed_onto_a_guests_id_is_held_until_its_create(api, seed, monkeypatch):
    """CT 100 is the tenant's one guest of two. A deploy typed onto 100 is let through and
    pulls; the guest on 100 is not the container it is to make, so the hold keeps counting
    and the next create of the tenant is refused, also once CT 100 is deleted."""
    monkeypatch.setattr(oci, '_spawn', lambda job_id: None)       # stays in flight
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES ('cluster_1', 'cluster_1', '10.0.0.1', 'root@pam', 'x')''')
    _acme(seed)
    tina = api.as_user(seed.user('tina', role='admin', tenant_id='acme'))
    rows = [{'vmid': 100, 'node': 'pve1', 'type': 'lxc', 'maxcpu': 1,
             'maxmem': 256 * 1024 ** 2, 'maxdisk': 2 * GB}]
    m = FakePve().manager(api)
    m.get_vm_resources = lambda max_age=0: list(rows)

    a = _job(_deploy(tina, vmid=100))                             # 1 there + 1 held of 2
    assert _deploy(tina, vmid=150).status_code == 403
    assert rbac.check_tenant_quota('acme', add_vms=0)['pending']['vms'] == 1
    assert rbac._quota_holds[a['_hold']]['vmids'] == set()

    # the tenant deletes CT 100 while the image is pulled: the deploy counts all the same
    rows.clear()
    assert _job(_deploy(tina, vmid=150))['_hold'] in rbac._quota_holds
    assert _deploy(tina, vmid=151).status_code == 403             # 2 held of 2

    # the create goes through and names the id from then on
    oci._run(a['id'])
    assert a['status'] == 'completed' and a['vmid'] == 100, a['error']
    assert rbac._quota_holds[a['_hold']]['vmids'] == {100}


def test_an_oci_create_the_node_refuses_names_no_id_and_the_failed_job_frees_the_hold(api, admin, monkeypatch):
    _quota_of_ten(monkeypatch)
    pve = FakePve()
    post = pve.post
    pve.post = lambda url, data=None, **kw: _refused(
        "CT 100 already exists on node 'pve1'", status=500) if url.endswith('/lxc') else post(url, data, **kw)
    pve.manager(api)
    job = _job(_deploy(admin, vmid=100))
    assert job['status'] == 'failed' and 'already exists' in job['error']
    assert rbac._quota_holds[job['_hold']]['vmids'] == set()
    # the job failed, so the next check lets the hold go
    assert rbac._pending_usage(rbac.DEFAULT_TENANT_ID, {'cluster_1': {100: _CT}})['vms'] == 0
    assert job['_hold'] not in rbac._quota_holds


# --- template deploy ----------------------------------------------------------------------------

def _tpl_mgr(api, rows):
    m = api.make_fake_manager('cluster_1')
    m.is_connected = True
    m.config.name = 'cluster_1'
    m.host, m.api_port = '10.0.0.1', 8006
    m.get_vm_resources = lambda max_age=0: list(rows)
    m.get_node_status.return_value = {'pve1': {'status': 'online'}}
    return api.set_manager('cluster_1', m)


def test_a_template_deploy_onto_a_guests_vmid_is_held_until_qm_create(api, seed, monkeypatch):
    """Guest 100 exists when a template deploy onto 100 passes the quota. The image comes down
    first; the hold names 100 once qm create made the VM, between it and the disk import."""
    import pegaprox.utils.url_security as us
    from pegaprox.core import ocfs2_fill
    seed.tenant('default', [])
    _acme(seed, quota_max_vms=2)
    tina = api.as_user(seed.user('tina', role='admin', tenant_id='acme'))
    rows = [{'vmid': 100, 'node': 'pve1', 'type': 'qemu', 'maxcpu': 1, 'maxmem': GB, 'maxdisk': 2 * GB}]
    m = _tpl_mgr(api, rows)
    started = []
    monkeypatch.setattr(tpl.threading, 'Thread',
                        lambda *a, **k: types.SimpleNamespace(start=lambda: started.append(k)))
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    tid = next(iter(tpl.CATALOG_BY_ID))
    url = '/api/clusters/cluster_1/templates/deploy'
    r = tina.post(url, json={'template_id': tid, 'node': 'pve1', 'storage': 'local-lvm', 'vmid': 100})
    assert r.status_code == 200, r.get_data(as_text=True)
    body = {'template_id': tid, 'node': 'pve1', 'storage': 'local-lvm', 'vmid': 181}
    assert tina.post(url, json=body).status_code == 403
    assert rbac.check_tenant_quota('acme', add_vms=0)['usage']['vms'] == 2      # 1 + the one held
    assert [h['vmids'] for h in _held()] == [set()]

    # the worker, run with what the route handed its thread, names the VMID after qm create
    hold = _held()[0]
    named_at = {}

    class Out:
        channel = types.SimpleNamespace(recv_exit_status=lambda: 0)

        def __init__(self, text=''):
            self.text = text

    def exec_command(cmd, **kw):
        if cmd.startswith('qm '):
            named_at.setdefault(' '.join(cmd.split()[:2]), set(hold['vmids']))
        return None, Out(QCOW2_HEAD_OD if cmd.startswith('od ') else ''), Out()
    m._ssh_connect.return_value = types.SimpleNamespace(exec_command=exec_command, close=lambda: None)
    m._get_node_ip.return_value = '10.0.0.5'
    monkeypatch.setattr(us, 'sanitize_outbound_url', lambda url, **kw: url)
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    monkeypatch.setattr(tpl, '_update_dep', lambda *a, **kw: None)
    kw = dict(started[0]['kwargs'], sender=None)
    tpl._run_deploy(*started[0]['args'], **kw)
    assert named_at['qm create'] == set() and named_at['qm importdisk'] == {100}


# --- blueprint deploy ---------------------------------------------------------------------------

@pytest.fixture
def bp_lab(api, seed, monkeypatch):
    started = []

    class _T:
        def __init__(self, target=None, args=(), **kw):
            self.args = args

        def start(self):
            started.append(self.args)
    monkeypatch.setattr(bpmod.threading, 'Thread', _T)
    _quota_of_ten(monkeypatch)
    m = api.set_manager('c1', _bp_mgr([]))
    root = api.as_user(seed.user('root', role='admin'))
    bid = _bp_create(root).get_json()['blueprint']['id']
    return types.SimpleNamespace(mgr=m, bid=bid, root=root, started=started)


def test_a_blueprint_deploy_and_the_template_it_builds_are_held_unnamed(bp_lab):
    """150 and the template's number are free at the deploy. A guest taking both while the
    template is built does not end the hold."""
    r = bp_lab.root.post(f'/api/blueprints/{bp_lab.bid}/deploy',
                         json={'cluster_id': 'c1', 'node': 'pve1', 'storage': 'local-lvm', 'name': 'web-01',
                               'vmid': 150})
    assert r.status_code == 202 and r.get_json()['build_needed'] is True, r.get_json()
    build = bp_lab.started[0][8]
    assert [(h['vmids'], h['adds']['vms']) for h in _held()] == [(set(), 2)]
    taken = {150: dict(_CT), build['vmid']: dict(_CT)}
    assert rbac._pending_usage(rbac.DEFAULT_TENANT_ID, {'c1': taken})['vms'] == 2
    # the job is handed the hold
    assert bp_lab.started[0][13]['holds'] == tuple(rbac._quota_holds)


def _run_job(api, db, holds, build=None, template=None, clone=None):
    m = api.set_manager('c1', _job_mgr())
    if clone is not None:
        m.clone_vm.side_effect = clone
    db.conn.execute("INSERT INTO blueprint_deployments (id, blueprint_id, cluster_id, node, status) "
                    "VALUES ('d1', 'b1', 'c1', 'pve1', 'queued')")
    db.conn.commit()
    bpmod.run_deploy('d1', 'c1', _row(), 'pve1', 'local-lvm', 150, 'web-01', template, build,
                     '', 'pw', False, 'root', {'holds': holds})
    return m, dict(db.conn.execute("SELECT * FROM blueprint_deployments WHERE id = 'd1'").fetchone())


def test_the_blueprint_job_names_the_vm_and_its_template_once_the_clone_was_taken(api, db, monkeypatch):
    def built(dep_id, *a, **kw):
        db.conn.execute("UPDATE cloud_init_deployments SET status = 'completed' WHERE id = ?", (dep_id,))
        db.conn.commit()
    monkeypatch.setattr(tpl, '_run_deploy', built)
    db.conn.execute("INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, vmid, storage, "
                    "status, started_at) VALUES ('lib1', 'c1', 'pve1', 'debian-12', 9003, 'local-lvm', "
                    "'queued', '2026-11-01T10:00')")
    db.conn.commit()
    tok = rbac.quota_hold(rbac.DEFAULT_TENANT_ID, 'c1', {'vms': 2, 'cores': 4})
    at_clone = []

    def clone(**kw):
        at_clone.append(set(rbac._quota_holds[tok]['vmids']))
        return {'success': True, 'data': 'UPID:pve1:clone'}
    m, row = _run_job(api, db, (tok,), build={'dep_id': 'lib1', 'vmid': 9003, 'name': 'tpl-debian-12'},
                      clone=clone)
    assert row['status'] == 'completed', row['log']
    assert at_clone == [set()] and rbac._quota_holds[tok]['vmids'] == {150, 9003}
    assert rbac._pending_usage(rbac.DEFAULT_TENANT_ID, {'c1': {150: _CT, 9003: _CT}})['vms'] == 0


def test_a_clone_the_node_refuses_names_nothing(api, db):
    tok = rbac.quota_hold(rbac.DEFAULT_TENANT_ID, 'c1', {'vms': 1, 'cores': 2})
    m, row = _run_job(api, db, (tok,), template={'vmid': 9002, 'node': 'pve1', 'storage': 'local-lvm',
                                                 'shared': False},
                      clone=lambda **kw: {'success': False, 'error': 'VM 150 already exists'})
    assert row['status'] == 'failed' and 'clone refused' in row['error']
    assert rbac._quota_holds[tok]['vmids'] == set()
