"""The tenant quota counts a library image as the disk that comes out of it.

A deploy from the image library put the disk_gb of the image's entry to the tenant quota,
while qm importdisk makes a disk of the virtual size written in the image's header, and the
two were never compared. Whoever saves a custom image picks the image and types disk_gb: a
qcow2 of 256 KiB that says 500 GiB, saved with disk_gb 1, went through a blocking quota of
20 GB. A library blueprint with no template of its image on the cluster builds one first and
clones it; both were counted at that 1 GB, and the clone, a guest with the image's 500 GB,
landed past the quota.

Now the node measures the image once it is down (qemu-img info with the format named) and,
before qm create, the quota is asked for what the image adds beyond what the route counted.
A size the node cannot tell is more than any disk quota holds, as for an import-from of
unknown size. A tenant without a quota is not asked and its deploy runs as before.
MK Jan 2027
"""
import json
import types
from unittest.mock import MagicMock

import pytest

import pegaprox.api.blueprints as bpmod
import pegaprox.api.templates_lib as tpl
import pegaprox.utils.rbac as rbac
import pegaprox.utils.url_security as us
from tests.conftest import QCOW2_HEAD_OD

CL = 'cluster_1'
GIB = 1024 ** 3
URL = 'https://10.0.0.20/images/big.qcow2'


class _Chan:
    def recv_exit_status(self):
        return 0


class _Out:
    channel = _Chan()

    def __init__(self, text=''):
        self.text = text


class _Node:
    """The SSH session to the node: records each command, prints `info` for qemu-img info
    and a qcow2 header for the first sector; everything else succeeds without output."""

    def __init__(self, info):
        self.info, self.cmds = info, []

    def exec_command(self, cmd, **kw):
        self.cmds.append(cmd)
        if 'qemu-img info' in cmd:
            return None, _Out(self.info), _Out()
        if cmd.startswith('od '):
            return None, _Out(QCOW2_HEAD_OD), _Out()
        return None, _Out(), _Out()

    def close(self):
        pass

    def qm(self):
        return [c.split()[1] for c in self.cmds if c.startswith('qm ')]


def _info(size):
    return json.dumps({'virtual-size': size, 'filename': 'big.qcow2', 'format': 'qcow2', 'actual-size': 262144})


def _resp(data):
    return types.SimpleNamespace(status_code=200, text='', json=lambda: {'data': data})


def _tenant(db, enforce='block', **quota):
    db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [CL], 'quota_enforcement': enforce, **quota})
    rbac.invalidate_tenants_cache()


@pytest.fixture
def lab(api, seed, monkeypatch):
    """The tenant acme with its admin tina, a blocking disk quota of 20 GB and a cluster of one
    node reachable over SSH. The jobs are kept, not started: run() runs the last one outside
    any Flask context, where the real thread runs it."""
    _tenant(seed.db, quota_max_disk_gb=20)
    monkeypatch.setattr(us, 'sanitize_outbound_url', lambda url, **kw: url)
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **kw: None)
    jobs = []

    class _Thread:
        def __init__(self, target=None, args=(), kwargs=None, **kw):
            self.job = (target, args, kwargs or {})

        def start(self):
            jobs.append(self.job)
    monkeypatch.setattr(tpl.threading, 'Thread', _Thread)
    monkeypatch.setattr(bpmod.threading, 'Thread', _Thread)

    mgr = MagicMock(name='mgr')
    mgr.cluster_type = 'proxmox'
    mgr.is_connected = True
    mgr.host, mgr.api_port = '10.0.0.1', 8006
    mgr.config = types.SimpleNamespace(name=CL, host='10.0.0.1')
    mgr.nodes = {'pve1': {'node': 'pve1', 'status': 'online'}}
    mgr.get_vm_resources.return_value = []
    mgr.get_next_vmid.return_value = {'success': True, 'vmid': 100}
    mgr._get_node_ip.return_value = '10.0.0.5'
    mgr.clone_vm.return_value = {'success': False, 'error': 'the test stops here'}
    mgr._api_get.side_effect = lambda url, **kw: _resp(
        [{'iface': 'vmbr0', 'type': 'bridge'}] if url.endswith('/network') else [{'storage': 'local-lvm', 'shared': 0}])
    api.set_manager(CL, mgr)
    ns = types.SimpleNamespace(db=seed.db, mgr=mgr, jobs=jobs,
                               tina=api.as_user(seed.user('tina', role='admin', tenant_id='acme')))

    def image(disk_gb=1):
        r = ns.tina.post('/api/templates/custom', json={'name': 'big', 'image_url': URL, 'disk_gb': disk_gb})
        assert r.status_code == 200, r.get_json()
        return r.get_json()['template']['id']

    def run(info):
        node = mgr._ssh_connect.return_value = _Node(info)
        target, args, kwargs = jobs.pop()
        target(*args, **kwargs)
        return node

    def deploy(template_id, info, vmid=9401):
        r = ns.tina.post(f'/api/clusters/{CL}/templates/deploy',
                         json={'template_id': template_id, 'node': 'pve1', 'storage': 'local-lvm', 'vmid': vmid})
        assert r.status_code == 200, r.get_json()
        node = run(info)
        return node, dict(seed.db.conn.execute('SELECT * FROM cloud_init_deployments WHERE id = ?',
                                               (r.get_json()['deployment_id'],)).fetchone())

    def blueprint(template_id, disk_gb=0):
        r = ns.tina.post('/api/blueprints', json={
            'name': 'web', 'template_id': template_id, 'cores': 1, 'memory': 1024, 'disk_gb': disk_gb,
            'nics': [{'bridge': 'vmbr0'}], 'ip_mode': 'dhcp', 'start': False})
        assert r.status_code == 201, r.get_json()
        return r.get_json()['blueprint']['id']

    def deploy_blueprint(bid, vmid=150):
        return ns.tina.post(f'/api/blueprints/{bid}/deploy', json={
            'cluster_id': CL, 'node': 'pve1', 'storage': 'local-lvm', 'name': 'web-01', 'vmid': vmid})
    ns.image, ns.run, ns.deploy, ns.blueprint, ns.deploy_blueprint = image, run, deploy, blueprint, deploy_blueprint
    return ns


# --- reading the size ------------------------------------------------------------------------

@pytest.mark.parametrize('info,gb', [
    (_info(500 * GIB), 500.0), (_info(GIB // 2), 0.5),
    ('', None), ('qemu-img: Could not open', None), ('[]', None), ('{}', None), (None, None),
    ('{"virtual-size": null}', None), ('{"virtual-size": "big"}', None), ('{"virtual-size": 0}', None),
    ('{"virtual-size": -1}', None), ('{"virtual-size": NaN}', None), ('{"virtual-size": Infinity}', None),
    ('{"virtual-size": 1' + '0' * 400 + '}', None),
])
def test_the_size_is_the_virtual_size_qemu_img_names_or_not_known(info, gb):
    assert tpl._image_gb(info) == gb


# --- a library blueprint that builds its template first --------------------------------------

def test_a_blueprint_build_of_an_image_past_the_quota_stops_before_the_vm(lab):
    bid = lab.blueprint(lab.image(disk_gb=1))
    # the route counts 1 GB of template and 1 GB of clone
    r = lab.deploy_blueprint(bid)
    assert r.status_code == 202 and r.get_json()['build_needed'] is True, r.get_json()
    node = lab.run(_info(500 * GIB))
    dep = dict(lab.db.conn.execute('SELECT * FROM blueprint_deployments').fetchone())
    assert dep['status'] == 'failed' and 'Tenant quota exceeded (disk)' in dep['error'], dep
    assert node.qm() == [] and not lab.mgr.clone_vm.called
    asked = next(c for c in node.cmds if 'qemu-img info' in c)
    assert ' -f qcow2 ' in asked, 'the format is named, so qemu-img probes nothing'
    assert node.cmds[-1].startswith('rm -rf /tmp/pegaprox-ci-'), 'the download was left on the node'


def test_a_blueprint_build_the_quota_has_room_for_goes_on(lab):
    bid = lab.blueprint(lab.image(disk_gb=1))
    lab.deploy_blueprint(bid)
    # 10 GB of template and a clone of 10 land on 20
    node = lab.run(_info(10 * GIB))
    assert node.qm() == ['create', 'importdisk', 'set', 'template'] and lab.mgr.clone_vm.called


def test_a_blueprint_that_grows_the_disk_counts_the_clone_once(lab):
    bid = lab.blueprint(lab.image(disk_gb=1), disk_gb=12)
    lab.deploy_blueprint(bid)
    # counted 12 + 1: an image of 8 makes 8 of template and a clone grown to 12, 20 in all
    node = lab.run(_info(8 * GIB))
    assert node.qm() == ['create', 'importdisk', 'set', 'template'] and lab.mgr.clone_vm.called
    bid = lab.blueprint(lab.image(disk_gb=1), disk_gb=12)
    lab.deploy_blueprint(bid, vmid=151)
    node = lab.run(_info(9 * GIB))
    assert node.qm() == [], '9 + 12 is past 20'


# --- a template deploy -----------------------------------------------------------------------

def test_a_500_gb_image_saved_as_1_gb_is_refused_before_qm_create(lab):
    node, dep = lab.deploy(lab.image(disk_gb=1), _info(500 * GIB))
    assert dep['status'] == 'failed', dep
    assert '500.00 GB' in dep['error'] and 'Tenant quota exceeded (disk)' in dep['error']
    assert node.qm() == []


def test_an_image_no_larger_than_its_entry_says_asks_nothing_more(lab):
    node, dep = lab.deploy(lab.image(disk_gb=10), _info(10 * GIB))
    assert dep['status'] == 'completed' and node.qm() == ['create', 'importdisk', 'set', 'template'], dep
    assert 'the image is a disk of 10.0 GB' in dep['log']


def test_the_hold_of_the_image_names_the_vmid_once_qm_create_made_the_vm(lab, monkeypatch):
    """A guest on the VMID, or one taking it while the image comes down, ended a hold that named
    it, as it did the deploy's own hold: the hold of the image check names none until qm create
    went through, and the VM's from then on."""
    taken = []
    real = rbac.quota_hold

    def hold(*a, **kw):
        tok = real(*a, **kw)
        taken.append((tok, a[2], set(kw.get('vmids') or ())))
        return tok
    monkeypatch.setattr(rbac, 'quota_hold', hold)
    node, dep = lab.deploy(lab.image(disk_gb=1), _info(10 * GIB))
    assert dep['status'] == 'completed', dep
    tok, _adds, named = next(t for t in taken if t[1].get('disk_gb') == 9.0 and not t[1].get('vms'))
    assert named == set(), 'the image check named the VMID before the VM was made'
    assert rbac._quota_holds[tok]['vmids'] == {9401} and rbac._quota_holds[tok]['key'] is None
    rbac.quota_release(tok)


@pytest.mark.parametrize('info', ['', 'qemu-img: Could not open', '{}', '{"virtual-size": 0}'])
def test_an_image_whose_size_the_node_does_not_tell_is_more_than_a_disk_quota(lab, info):
    _tenant(lab.db, quota_max_disk_gb=65536)
    node, dep = lab.deploy(lab.image(disk_gb=10), info)
    assert dep['status'] == 'failed' and node.qm() == []
    assert 'a size the node could not tell' in dep['error']


@pytest.mark.parametrize('info', [_info(500 * GIB), ''], ids=['500 GB', 'size not told'])
def test_a_tenant_without_a_quota_deploys_as_before(lab, info):
    _tenant(lab.db)
    node, dep = lab.deploy(lab.image(disk_gb=1), info)
    assert dep['status'] == 'completed' and node.qm() == ['create', 'importdisk', 'set', 'template'], dep
    assert not any('qemu-img info' in c for c in node.cmds), 'nothing to measure without a quota'


def test_warn_lets_the_image_through_and_says_so(lab):
    _tenant(lab.db, enforce='warn', quota_max_disk_gb=20)
    node, dep = lab.deploy(lab.image(disk_gb=1), _info(500 * GIB))
    assert dep['status'] == 'completed', dep
    warned = [r['details'] for r in lab.db.conn.execute(
        "SELECT details FROM audit_log WHERE action = 'tenant.quota_warning'")]
    assert any('the size of its image' in w and '(disk)' in w for w in warned), warned
