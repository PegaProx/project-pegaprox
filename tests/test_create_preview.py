"""A create preview says what a create would send to Proxmox VE, and creates nothing.

A create wizard that shows the user what goes to Proxmox VE before Create needs the
parameters the server builds, not a copy of them in the browser. POST .../qemu/preview and
.../lxc/preview run the checks of the create routes (one pre-flight for both) and answer
the parameters of the PVE create, the HA plan, the root@pam need and the quota, without a
POST to PVE, without a quota hold and without an audit line. The root password of a
container is never answered. A VM ID the cluster already has is said here; the create
leaves it to PVE.

The tenant VMID range refusal of the create routes names its field and code now.
"""
import json
import logging

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.core import migration_tunnel, ocfs2_subclusters
from test_start_after_create import VM, CT, CID, _manager

VM_BODIES = [
    dict(VM),
    dict(VM, storage='local-lvm', disk_size='8', bios='ovmf', efi_pre_enroll=True, tpm_storage='local-lvm',
         ostype='win11', machine='q35', scsihw='virtio-scsi-single', agent=True, onboot=True,
         additional_disks=[{'type': 'scsi', 'size': '16'}, {'type': 'ide', 'size': '4'}],
         net_tag=20, net_firewall=True, iso='local:iso/a.iso', virtio_iso='local:iso/virtio.iso'),
    dict(VM, ballooning=True, min_memory=256, shares=500, vga='serial0', start=True),
]
CT_BODIES = [
    dict(CT),
    dict(CT, unprivileged=True, nesting=True, swap=0, additional_disks=[{'size': '2', 'path': '/srv'}],
         net_ip_type='static', net_ip='192.0.2.5/24', net_gw='192.0.2.1', net_ip6_type='slaac',
         dns_domain='example.org', dns_servers='192.0.2.53', ssh_public_keys='ssh-ed25519 AAAA a@b'),
]


@pytest.fixture(autouse=True)
def _fresh_versions():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


@pytest.fixture
def rig(api, seed):
    m = _manager()
    m.get_vm_resources = lambda max_age=0: []
    m.wrote = []
    m._api_put = lambda url, **kw: m.wrote.append(('PUT', url))
    m._api_delete = lambda url, **kw: m.wrote.append(('DELETE', url))
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('root', role='admin'))

    def post(kind, body, preview=False, who=admin):
        return who.post(f"/api/clusters/{CID}/nodes/n1/{kind}{'/preview' if preview else ''}", json=body)
    return m, post


def _sent(m):
    (url, data), = m.posted
    return json.loads(json.dumps(data))


@pytest.mark.parametrize('kind, body', [('qemu', b) for b in VM_BODIES] + [('lxc', b) for b in CT_BODIES])
def test_the_preview_answers_what_the_create_posts(rig, kind, body):
    m, post = rig
    r = post(kind, body, preview=True)
    assert r.status_code == 200, r.get_data(as_text=True)
    got = r.get_json()
    assert m.posted == [] and m.wrote == []
    r = post(kind, body)
    assert r.status_code == 200, r.get_data(as_text=True)
    sent = _sent(m)
    if 'password' in sent:
        sent['password'] = '***'
    assert got['params'] == sent


def test_the_preview_writes_nothing_and_makes_no_disk_on_the_node(rig, monkeypatch):
    m, post = rig
    called = []
    monkeypatch.setattr(ocfs2_subclusters, 'create', lambda *a, **kw: called.append(a))
    monkeypatch.setattr(ocfs2_subclusters, 'prepare', lambda *a, **kw: called.append(a))
    for kind, body in (('qemu', VM_BODIES[1]), ('lxc', CT_BODIES[1])):
        assert post(kind, body, preview=True).status_code == 200
    assert called == [] and m.posted == [] and m.wrote == []


def test_the_root_password_is_hidden_and_logged_nowhere(rig, caplog):
    m, post = rig
    secret = 'Never-in-a-log-77'
    with caplog.at_level(logging.DEBUG):
        r = post('lxc', dict(CT, password=secret), preview=True)
    assert r.status_code == 200
    body = r.get_json()
    assert body['params']['password'] == '***' and body['hidden'] == ['password']
    assert secret not in r.get_data(as_text=True)
    assert secret not in caplog.text


def test_a_key_only_container_hides_nothing(rig):
    m, post = rig
    body = dict(CT, ssh_public_keys='ssh-ed25519 AAAA a@b')
    body.pop('password')
    got = post('lxc', body, preview=True).get_json()
    assert 'password' not in got['params'] and got['hidden'] == []


@pytest.mark.parametrize('kind, body', [
    ('qemu', dict(VM, disk_size='lots')),
    ('qemu', dict(VM, additional_disks=[{'size': '4', 'format': 'vdi'}])),
    ('lxc', dict(CT, password='abc')),
    ('lxc', dict(CT, template='')),
    ('lxc', dict(CT, password='', ssh_public_keys='')),
])
def test_a_refused_body_gets_the_create_answer(rig, kind, body):
    m, post = rig
    a, b = post(kind, body, preview=True), post(kind, body)
    assert a.status_code == b.status_code == 400
    assert a.get_json() == b.get_json() and a.get_json()['field']
    assert m.posted == []


def test_a_vm_id_in_use_is_said_with_its_field(rig):
    m, post = rig
    m.get_vm_resources = lambda max_age=0: [{'vmid': 100, 'type': 'lxc', 'node': 'n2'}]
    r = post('qemu', dict(VM, vmid=100), preview=True)
    assert r.status_code == 400
    assert r.get_json() == {'error': 'VM ID 100 is in use on this cluster', 'code': 'INVALID_CREATE',
                            'field': 'vmid'}
    assert post('qemu', dict(VM, vmid=101), preview=True).status_code == 200


def test_the_ha_plan_is_answered(rig, monkeypatch):
    m, post = rig
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: {'qemu-server': (9, 1, 4)})
    got = post('qemu', dict(VM, ha_enabled=True), preview=True).get_json()
    assert got['ha'] == {'how': 'param', 'group': ''} and got['params']['ha-managed'] == 1
    monkeypatch.setattr(migration_tunnel, 'packages', lambda mgr, node: {'qemu-server': (9, 0, 2)})
    got = post('qemu', dict(VM, ha_enabled=True), preview=True).get_json()
    assert got['ha'] == {'how': 'post', 'group': ''} and 'ha-managed' not in got['params']
    got = post('qemu', dict(VM), preview=True).get_json()
    assert got['ha'] == {'how': None, 'group': ''}
    assert m.posted == []


def test_what_needs_root_is_said_and_refused_on_a_token(rig):
    m, post = rig
    m.config.user, m._api_token = 'root@pam', None
    got = post('lxc', dict(CT, keyctl=True), preview=True).get_json()
    assert got['root'] == {'needed': 'set the container feature flags keyctl', 'via': 'password'}
    assert post('lxc', dict(CT), preview=True).get_json()['root'] == {'needed': None, 'via': None}
    m.config.user = 'root@pam!pegaprox'
    r = post('lxc', dict(CT, keyctl=True), preview=True)
    assert r.status_code == 403 and r.get_json()['code'] == 'PVE_ROOT_REQUIRED'
    assert m.posted == []


def _tenant(db, **quota):
    db.save_tenant('acme', dict({'id': 'acme', 'name': 'Acme', 'clusters': [CID], 'quota_enforcement': 'block',
                                 'quota_max_vms': 0, 'quota_max_cores': 0, 'quota_max_memory_gb': 0,
                                 'quota_max_disk_gb': 0}, **quota))
    rbac.invalidate_tenants_cache()


def test_the_quota_is_asked_but_nothing_is_held(api, seed, rig, monkeypatch):
    m, post = rig
    seed.tenant('default', [])
    _tenant(seed.db, quota_max_disk_gb=100)
    tina = api.as_user(seed.user('tina', role='admin', tenant_id='acme'))
    holds = []
    real = rbac.quota_hold
    monkeypatch.setattr(rbac, 'quota_hold', lambda *a, **kw: holds.append(a) or real(*a, **kw))
    r = post('qemu', dict(VM, disk_size='32'), preview=True, who=tina)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['quota'] == {'ok': True, 'enforce': 'block', 'violations': []}
    assert holds == []
    big = dict(VM, disk_size='200')
    a, b = post('qemu', big, preview=True, who=tina), post('qemu', big, who=tina)
    assert a.status_code == b.status_code == 403
    assert a.get_json()['quota']['violations'] == b.get_json()['quota']['violations'] == ['disk']
    assert holds == [] and m.posted == []
    assert post('qemu', dict(VM, disk_size='32'), who=tina).status_code == 200
    assert len(holds) == 1


def test_without_a_quota_the_preview_says_none(rig):
    m, post = rig
    assert post('qemu', dict(VM), preview=True).get_json()['quota'] is None


@pytest.mark.parametrize('preview', [True, False], ids=['preview', 'create'])
def test_the_tenant_range_refusal_names_the_vm_id(api, seed, rig, preview):
    m, post = rig
    seed.tenant('default', [])
    _tenant(seed.db, vmid_range_start=5000, vmid_range_end=5999)
    tina = api.as_user(seed.user('tina', role='admin', tenant_id='acme'))
    r = post('qemu', dict(VM, vmid=100), preview=preview, who=tina)
    assert r.status_code == 403
    assert r.get_json()['code'] == 'TENANT_VMID_RANGE' and r.get_json()['field'] == 'vmid'
    assert m.posted == []


def test_a_confined_caller_gets_no_preview(api, seed, rig):
    m, post = rig
    seed.tenant('tenant_x', [CID])
    pooled = seed.user('pooluser', role='viewer', tenant_id='tenant_x', permissions=['vm.create', 'vm.view'])
    seed.pool(CID, 'pool_1', 'pooluser', ['pool.view', 'vm.view'])
    import time
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool_1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    for kind, body in (('qemu', VM), ('lxc', CT)):
        r = post(kind, body, preview=True, who=api.as_user(pooled))
        assert r.status_code == 403 and 'whole cluster' in r.get_json()['error']


def test_vm_create_is_what_the_preview_asks_for(api, seed, rig):
    m, post = rig
    viewer = api.as_user(seed.user('v', role='viewer', permissions=['vm.view', 'cluster.view']))
    assert post('qemu', dict(VM), preview=True, who=viewer).status_code == 403
    creator = api.as_user(seed.user('c', role='viewer', permissions=['vm.create', 'vm.view', 'cluster.view']))
    assert post('qemu', dict(VM), preview=True, who=creator).status_code == 200


def test_only_proxmox_clusters_preview(api, seed):
    fake = api.make_fake_manager(CID, cluster_type='xcpng')
    api.set_manager(CID, fake)
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post(f'/api/clusters/{CID}/nodes/n1/qemu/preview', json=dict(VM))
    assert r.status_code == 400 and r.get_json()['code'] == 'UNSUPPORTED'
    fake.create_vm.assert_not_called()
