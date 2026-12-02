"""Who may clone fast, what may be cloned fast, and what the clone gets (core/ocfs2_clone.py
and its routes).

clone_config is what Proxmox VE makes of a clone: the volumes renamed to the new id with
every other part byte for byte, aio set on the disks, the MACs, the SMBIOS uuid and the
generation id left for Proxmox VE to make new, a fresh cloud-init drive, the snapshot and
template keys gone; the disks and the boot order that names them wait for the attach.

refusals() refuses every case on its own: a switch, a container, a confined or relayed
caller, a VM that runs, is locked or has snapshots, a disk anywhere but the one storage of a
managed datastore, a linked clone, no refcount, a datastore not mounted, full or unhealthy
on the source node, another job on the domain, nodes outside the domain, a taken id, a
datastore the status has not looked at yet.

The routes: the check needs vm.clone on the VM and the whole cluster, answers fast_clone_off
without reading anything while the switch is off; the clone route takes method copy or
reflink, refuses reflink for a confined or relayed caller, and answers 202 with the job.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_fake_clone import CID, QemuPve
from _ocfs2_pve import seed_domain
import pegaprox.utils.rbac as rbac
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_clone as C
from pegaprox.core import ocfs2_jobs, ocfs2_state

SRC = {'name': 'web', 'memory': '2048', 'scsihw': 'virtio-scsi-single', 'digest': 'a' * 40,
       'scsi0': 'ocfsdata:100/vm-100-disk-0.qcow2,cache=writeback,discard=on,iothread=1,size=32G',
       'virtio1': 'ocfsdata:100/vm-100-disk-1.raw,aio=io_uring,size=8G',
       'tpmstate0': 'ocfsdata:100/vm-100-disk-2.raw,size=4M,version=v2.0',
       'ide2': 'ocfsdata:100/vm-100-cloudinit.qcow2,media=cdrom',
       'ide0': 'local:iso/debian-13.iso,media=cdrom',
       'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1', 'net1': 'e1000,bridge=vmbr1,macaddr=BC:24:11:00:00:02',
       'smbios1': 'uuid=11111111-2222-3333-4444-555555555555,manufacturer=example',
       'vmgenid': '0a1b2c3d-0000-0000-0000-000000000001', 'boot': 'order=scsi0;ide2;net0', 'bootdisk': 'scsi0',
       'lock': 'backup', 'parent': 'before', 'snaptime': '1764590400', 'vmstate': 'x', 'template': '1',
       'meta': 'creation-qemu=9.2.0', 'runningmachine': 'pc-q35-9.2', 'runningcpu': 'host', 'unused0': 'ocfsdata:100/vm-100-disk-9.qcow2'}


# --- what a clone gets ------------------------------------------------------------------------

def test_the_create_takes_no_disk_and_leaves_what_must_be_new_to_proxmox():
    create, attach, pairs = C.clone_config(SRC, 100, 101, 'ocfsdata', ci={'ciuser': 'ops', 'cipassword': '', 'x': 1})
    assert not set(create) & {'digest', 'lock', 'parent', 'snaptime', 'vmstate', 'template', 'meta', 'runningmachine',
                              'runningcpu', 'boot', 'bootdisk', 'scsi0', 'virtio1', 'tpmstate0', 'unused0'}
    assert create['name'] == 'Copy-of-VM-web' and 'description' not in create
    assert create['net0'] == 'virtio,bridge=vmbr0,firewall=1' and create['net1'] == 'e1000,bridge=vmbr1'
    assert create['smbios1'].endswith(',manufacturer=example') and '1111' not in create['smbios1']
    assert create['vmgenid'] == '1' and create['ide2'] == 'ocfsdata:cloudinit,media=cdrom'
    assert create['ide0'] == 'local:iso/debian-13.iso,media=cdrom'
    # only what has a value goes in, and nothing that is no cloud-init key
    assert create['ciuser'] == 'ops' and 'cipassword' not in create and 'x' not in create
    assert attach == {
        'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,cache=writeback,discard=on,iothread=1,size=32G,aio=threads',
        'virtio1': 'ocfsdata:101/vm-101-disk-1.raw,aio=native,size=8G',
        'tpmstate0': 'ocfsdata:101/vm-101-disk-2.raw,size=4M,version=v2.0',
        'boot': 'order=scsi0;ide2;net0', 'bootdisk': 'scsi0'}
    assert pairs == [('vm-100-disk-0.qcow2', 'vm-101-disk-0.qcow2'), ('vm-100-disk-2.raw', 'vm-101-disk-2.raw'),
                     ('vm-100-disk-1.raw', 'vm-101-disk-1.raw')]


def test_a_name_a_description_and_the_error_policy_come_from_the_caller_and_the_domain():
    create, attach, _p = C.clone_config({'scsi0': 'ocfsdata:100/vm-100-disk-0.qcow2,werror=report'}, 100, 101,
                                        'ocfsdata', name='db2', description='', error_policy=True)
    assert create['name'] == 'db2' and create['description'] == ''
    # an error policy the source names stays its own
    assert attach['scsi0'] == 'ocfsdata:101/vm-101-disk-0.qcow2,werror=report,aio=native,rerror=stop'


@pytest.mark.parametrize('drive', ['ocfsdata:100/base-100-disk-0.qcow2/101/vm-101-disk-0.qcow2',
                                   'ocfsdata:100/vm-200-disk-0.qcow2', 'other:100/vm-100-disk-0.qcow2',
                                   'ocfsdata:100/vm-100-disk-0.vmdk', 'ocfsdata:100/vm-100-disk-0.qcow2,"x"'])
def test_a_disk_that_is_no_image_of_the_vm_of_its_own_is_refused(drive):
    with pytest.raises(C.CloneRefused) as e:
        C.clone_config({'scsi0': drive}, 100, 101, 'ocfsdata')
    assert e.value.code in ('linked_clone_source', 'drive_unreadable')


# --- what may be cloned fast ------------------------------------------------------------------

DOMAIN = {'name': N.CLUSTER, 'nodes': [{'node': n} for n in ('node1', 'node2', 'node3')]}
DS = {'storeid': 'ocfsdata', 'fill_limit': 90, 'fs_features': '', 'wwid': N.DATA}
GOOD_CFG = {k: v for k, v in SRC.items() if k not in ('lock', 'parent', 'unused0')}


def facts(**change):
    f = {'switch': True, 'cluster_type': 'proxmox', 'vm_type': 'qemu', 'confined': False, 'relayed': False,
         'node': 'node1', 'vmid': 100, 'target_storage': None, 'target_node': None, 'newid': 101,
         'status': 'stopped', 'config': dict(GOOD_CFG), 'snapshots': [{'name': 'current'}],
         'disks': C.disks_of(GOOD_CFG), 'disks_error': None, 'domain': DOMAIN, 'datastore': DS,
         'look': {'mounted_on': ['node1', 'node2', 'node3'], 'size_bytes': 100, 'used_bytes': 10, 'codes': set()},
         'features': {'refcount': True, 'unwritten': True}, 'storage_nodes': {'node1', 'node2', 'node3'},
         'busy': None, 'newid_taken': False}
    f.update(change)
    return f


def test_a_stopped_vm_on_one_healthy_datastore_is_refused_nothing():
    assert C.refusals(facts()) == []


@pytest.mark.parametrize('code,change', [
    ('fast_clone_off', {'switch': False}),
    ('not_qemu', {'vm_type': 'lxc'}),
    ('not_qemu', {'cluster_type': 'xcpng'}),
    ('confined', {'confined': True}),
    ('relayed', {'relayed': True}),
    ('vm_not_stopped', {'status': 'running'}),
    ('vm_not_stopped', {'status': None}),
    ('vm_unreadable', {'config': None}),
    ('vm_unreadable', {'config': {k: v for k, v in GOOD_CFG.items() if k != 'digest'}}),
    ('vm_unreadable', {'snapshots': None}),
    ('vm_locked', {'config': dict(GOOD_CFG, lock='backup')}),
    ('vm_has_snapshots', {'snapshots': [{'name': 'before'}, {'name': 'current'}]}),
    ('disk_elsewhere', {'datastore': None}),
    ('disk_elsewhere', {'disks': [{'key': 'scsi0', 'volume': 'local-lvm:vm-100-disk-0', 'storage': 'local-lvm'}]}),
    ('disks_on_two_datastores', {'disks': C.disks_of(GOOD_CFG) + [{'key': 'scsi5', 'volume': 'thick:vm-100-disk-5',
                                                                  'storage': 'thick'}]}),
    ('target_storage_other', {'target_storage': 'local-lvm'}),
    ('linked_clone_source', {'disks': [{'key': 'scsi0', 'storage': 'ocfsdata',
                                        'volume': 'ocfsdata:100/base-100-disk-0.qcow2/101/vm-101-disk-0.qcow2'}]}),
    ('no_refcount', {'features': {'refcount': False, 'unwritten': True}}),
    ('not_mounted', {'look': {'mounted_on': ['node2', 'node3'], 'size_bytes': 100, 'used_bytes': 10, 'codes': set()}}),
    ('datastore_full', {'fill': 'ocfsdata is 91.2 % full counting the local alloc windows of its nodes'}),
    ('datastore_unhealthy', {'look': {'mounted_on': ['node1'], 'size_bytes': 100, 'used_bytes': 10,
                                      'codes': {('node3', 'datastore_hanging')}}}),
    ('state_unknown', {'look': None}),
    ('domain_busy', {'busy': '0123456789abcdef'}),
    ('target_node_outside', {'target_node': 'node9'}),
    ('target_node_outside', {'storage_nodes': {'node1', 'node2'}, 'target_node': 'node3'}),
    ('newid_taken', {'newid_taken': True}),
])
def test_each_reason_refuses_on_its_own(code, change):
    got = [i['code'] for i in C.refusals(facts(**change))]
    assert got == [code], got


def test_read_only_on_the_source_node_is_not_mounted_there_and_unhealthy_anywhere():
    look = {'mounted_on': ['node1'], 'size_bytes': 100, 'used_bytes': 10, 'codes': {('node1', 'datastore_read_only')}}
    assert [i['code'] for i in C.refusals(facts(look=look))] == ['not_mounted', 'datastore_unhealthy']
    look['codes'] = {('node2', 'datastore_read_only')}
    assert [i['code'] for i in C.refusals(facts(look=look))] == ['datastore_unhealthy']


def test_a_source_node_outside_the_domain_is_refused():
    got = {i['code'] for i in C.refusals(facts(node='node9', target_node='node1'))}
    assert 'source_node_outside' in got


def test_unknown_features_pass_the_plan_and_the_node_step_reads_them_again():
    assert C.refusals(facts(features=None)) == []


# --- the routes -------------------------------------------------------------------------------

@pytest.fixture
def world(api, seed, monkeypatch):
    seed_domain()
    ocfs2_state.save_switch('ocfs2_enabled', True)
    ocfs2_state.save_switch('ocfs2_fast_clone', True)
    cfg = {k: v for k, v in GOOD_CFG.items() if k != 'digest'}
    pve = QemuPve({100: {'node': 'node1', 'status': 'stopped', 'config': cfg}}, storages=N.STORAGES)
    mgr = pve.manager()
    mgr.get_next_vmid.return_value = {'success': True, 'vmid': 101}
    api.set_manager(CID, mgr)
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {
        'datastores': [{'storeid': 'ocfsdata', 'mounted_on': ['node1', 'node2', 'node3'],
                        'size_bytes': 100 * N.GIB, 'used_bytes': 10 * N.GIB}], 'items': [], 'views': {},
        'checked_at': H._now()}})
    started = []
    monkeypatch.setattr(ocfs2_jobs, 'launch', lambda run, fn, *a: started.append((run.claim, a)))
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    seed.pool(CID, 'pool1', 'pooled', ['vm.view', 'vm.clone'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    users = {'admin': seed.user('root', role='admin'),
             'cloner': seed.user('cloner', role='user', tenant_id='acme', permissions=['vm.clone', 'vm.view']),
             'viewer': seed.user('viewer', role='viewer', tenant_id='acme'),
             'confined': seed.user('pooled', role='user', tenant_id='t_pool', permissions=['vm.clone', 'vm.view'])}
    return type('W', (), {'as_': {k: api.as_user(u) for k, u in users.items()}, 'pve': pve, 'started': started})


CHECK = f'/api/clusters/{CID}/ocfs2/fast-clone?node=node1&vmid=100'
CLONE = f'/api/clusters/{CID}/vms/node1/qemu/100/clone'


def test_the_check_tells_a_caller_with_vm_clone_and_nobody_else(world):
    r = world.as_['cloner'].get(CHECK)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['eligible'] is True and body['datastore'] == 'ocfsdata' and body['refusals'] == []
    assert {d['key'] for d in body['disks']} == {'scsi0', 'virtio1', 'tpmstate0'} and '_facts' not in body
    assert world.as_['viewer'].get(CHECK).status_code == 403
    assert world.as_['confined'].get(CHECK).status_code == 403
    assert world.as_['cloner'].get(f'/api/clusters/{CID}/ocfs2/fast-clone?node=node1&vmid=1x').status_code == 400


def test_the_check_reads_nothing_while_the_switch_is_off(world):
    ocfs2_state.save_switch('ocfs2_fast_clone', False)
    before = len(world.pve.calls)
    body = world.as_['cloner'].get(CHECK).get_json()
    assert body['eligible'] is False and [i['code'] for i in body['refusals']] == ['fast_clone_off']
    assert len(world.pve.calls) == before


def test_the_clone_route_takes_copy_or_reflink_and_reflink_only_from_the_whole_cluster(world):
    assert world.as_['admin'].post(CLONE, json={'method': 'rsync'}).status_code == 400
    r = world.as_['confined'].post(CLONE, json={'method': 'reflink', 'newid': 101})
    assert r.status_code == 403 and world.started == []
    r = world.as_['cloner'].post(CLONE, json={'method': 'reflink', 'newid': 101, 'name': 'web2', 'ciuser': 'ops'})
    assert r.status_code == 202, r.get_json()
    body = r.get_json()
    assert body['method'] == 'reflink' and body['newid'] == 101 and body['job_id']
    claim, (ctx,) = world.started[0]
    assert claim == C.claim_of(CID, 101) and ctx['ci'] == {'ciuser': 'ops'} and ctx['name'] == 'web2'
    # no PVE clone at all
    assert not [p for _m, p, _d in world.pve.calls if p.endswith('/clone')]


def test_a_refused_fast_clone_answers_409_with_its_code(world):
    world.pve.guests[100]['status'] = 'running'
    r = world.as_['cloner'].post(CLONE, json={'method': 'reflink', 'newid': 101})
    assert r.status_code == 409 and r.get_json()['code'] == 'vm_not_stopped'
    assert world.started == []


def test_a_relayed_request_never_starts_a_fast_clone(world, monkeypatch):
    import pegaprox.utils.auth as authmod
    client = world.as_['cloner']
    with authmod.sessions_lock:
        authmod.active_sessions[client.session_id]['fed_relay'] = 'site-b'
    monkeypatch.setattr(authmod, '_serves_relayed_request', lambda sid: True)
    r = client.post(CLONE, json={'method': 'reflink', 'newid': 101})
    assert r.status_code == 403 and r.get_json()['code'] == 'relayed' and world.started == []
