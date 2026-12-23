"""The fast clone job (core/ocfs2_clone.py) against a made-up Proxmox VE and a node that
answers the clone step.

The new VM id belongs to the clone before a byte is written under it: the empty VM is made
first, the images are reflinked under the source's config lock with both configs pinned,
then attached with the new VM's digest. A failure up to the attach removes the images it
reflinked, each by its volume, and then that VM with purge - never with
destroy-unreferenced-disks, which would take the images an earlier guest of that id left on
any storage - but only while it still has the digest it had right after the create. A VM somebody else holds, one changed meanwhile,
a create that did not end well, a copy that gave no answer and a verify that reads otherwise
are left and named. Never a fall back to a full copy, never aio's follow-up of a PVE clone.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_fake_clone import CID, CloneShell, QemuPve, digest
from _ocfs2_pve import seed_domain
from pegaprox.background import ocfs2_aio
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_clone as C
from pegaprox.core import ocfs2_flows as FL
from pegaprox.core import ocfs2_jobs, ocfs2_state
from pegaprox.globals import cluster_managers

SRC = {'name': 'tmpl', 'memory': '4096', 'cores': '2', 'scsihw': 'virtio-scsi-single',
       'scsi0': 'ocfsdata:100/base-100-disk-0.qcow2,iothread=1,size=32G',
       'efidisk0': 'ocfsdata:100/base-100-disk-1.qcow2,efitype=4m,size=528K',
       'ide2': 'ocfsdata:100/vm-100-cloudinit.qcow2,media=cdrom',
       'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0',
       'smbios1': 'uuid=11111111-2222-3333-4444-555555555555', 'vmgenid': '0a1b2c3d-0000-0000-0000-000000000001',
       'boot': 'order=scsi0;net0', 'template': '1', 'meta': 'creation-qemu=9.2.0,ctime=1764590400'}
NEW = 101


@pytest.fixture
def world(db, monkeypatch):
    seed_domain()
    ocfs2_state.save_switch('ocfs2_enabled', True)
    ocfs2_state.save_switch('ocfs2_fast_clone', True)
    pve = QemuPve({100: {'node': 'node1', 'status': 'stopped', 'config': SRC}}, storages=N.STORAGES)
    mgr = pve.manager()
    monkeypatch.setitem(cluster_managers, CID, mgr)
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {
        'datastores': [{'storeid': 'ocfsdata', 'mounted_on': ['node1', 'node2', 'node3'],
                        'size_bytes': 100 * N.GIB, 'used_bytes': 10 * N.GIB}],
        'items': [], 'views': {}, 'checked_at': H._now()}})
    shell = {'refuse': None, 'lost': False, 'then': None, 'sent': []}
    monkeypatch.setattr(FL, '_opener', lambda m, node: CloneShell(pve, node, shell['refuse'], shell['lost'],
                                                                 shell['sent'], shell['then']))
    clock = [1000.0]
    monkeypatch.setattr(C, '_mono', lambda: clock[0])
    monkeypatch.setattr(C, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    # the job runs on this thread
    monkeypatch.setattr(ocfs2_jobs, 'launch', lambda run, fn, *a: fn(run, *a))
    follow = []
    monkeypatch.setattr(ocfs2_aio, 'follow', lambda *a, **k: follow.append(a))
    audit = []
    import pegaprox.utils.audit as AU
    monkeypatch.setattr(AU, 'log_audit', lambda user, action, text, **kw: audit.append((action, text)))
    return type('W', (), {'pve': pve, 'mgr': mgr, 'shell': shell, 'follow': follow, 'audit': audit})


def clone(w, **kw):
    view = C.start(CID, w.mgr, 'node1', 100, NEW, user='root', **kw)
    return ocfs2_state.get_job(view['id'], CID)


def order(w):
    out = []
    for m, p, _d in w.pve.calls:
        if m == 'POST' and p == '/nodes/node1/qemu':
            out.append('create')
        elif m == 'PUT' and p == f'/nodes/node1/qemu/{NEW}/config':
            out.append('attach')
        elif m == 'DELETE' and '/content/' in p:
            out.append('image')
        elif m == 'DELETE':
            out.append('destroy')
    return out


def test_the_new_vm_is_made_first_then_copied_then_given_its_disks(world):
    calls_before = []

    def then(pve):
        # the copy runs while the new VM is there already, without disks
        calls_before.extend(order(world))
        assert NEW in pve.guests and 'scsi0' not in pve.guests[NEW]['config']
    world.shell['then'] = then
    row = clone(world)
    assert row['state'] == 'done', row
    assert calls_before == ['create'] and order(world) == ['create', 'attach']
    create = next(d for m, p, d in world.pve.calls if m == 'POST' and p == '/nodes/node1/qemu')
    assert create['vmid'] == NEW and create['name'] == 'Copy-of-VM-tmpl'
    assert not {'scsi0', 'efidisk0', 'boot', 'template', 'meta', 'digest'} & set(create)
    assert create['ide2'] == 'ocfsdata:cloudinit,media=cdrom' and create['net0'] == 'virtio,bridge=vmbr0'
    # Proxmox VE lets only root set vmgenid and gives the new VM one of its own (the lab: every clone
    # failed while it was sent)
    assert 'vmgenid' not in create and create['smbios1'].startswith('uuid=') and '1111' not in create['smbios1']
    cfg = world.pve.guests[NEW]['config']
    assert cfg['scsi0'] == 'ocfsdata:101/vm-101-disk-0.qcow2,iothread=1,size=32G,aio=native'
    assert cfg['efidisk0'] == 'ocfsdata:101/vm-101-disk-1.qcow2,efitype=4m,size=528K'
    assert cfg['boot'] == 'order=scsi0;net0'
    node, doc, _t = world.shell['sent'][0]
    assert node == 'node1' and doc['FILES'] == ('base-100-disk-1.qcow2/vm-101-disk-1.qcow2,'
                                                'base-100-disk-0.qcow2/vm-101-disk-0.qcow2')
    assert doc['CONF_SHA1'] == digest(SRC) and doc['NEW_NODE'] == 'node1'
    assert world.follow == []
    assert [a for a, _t in world.audit] == ['ocfs2.fastclone', 'vm.cloned'] and 'done' in world.audit[0][1]
    assert world.audit[1][1] == f'QEMU 100 cloned to {NEW} (fast clone)'
    assert C.view(CID, row['id'], 'root', False)['newid'] == NEW


def test_a_refused_copy_destroys_the_empty_vm_and_keeps_nothing(world):
    world.shell['refuse'] = 'reflink_unsupported'
    row = clone(world)
    assert row['state'] == 'failed' and 'reflink_unsupported' in row['error'] and 'nothing kept' in row['error']
    # a clone that never came to be is not in the audit log as one
    assert 'vm.cloned' not in [a for a, _t in world.audit]
    assert order(world) == ['create', 'destroy'] and NEW not in world.pve.guests
    _m, _p, params = world.pve.wrote('DELETE')[0]
    assert params == {'purge': 1}
    # no full copy instead
    assert not [p for _m, p, _d in world.pve.calls if p.endswith('/clone')]


def test_a_vm_changed_since_it_was_made_is_never_destroyed(world):
    world.shell['refuse'] = 'exists'
    world.shell['then'] = lambda pve: pve.guests[NEW]['config'].update(description='somebody uses this one')
    row = clone(world)
    assert row['state'] == 'partial' and 'changed since this job made it' in row['error']
    assert 'check it in Proxmox VE before you delete anything' in row['error']
    assert 'destroy' not in order(world) and NEW in world.pve.guests


def test_a_copy_without_an_answer_removes_the_vm_and_says_images_may_be_left(world):
    world.shell['lost'] = True
    row = clone(world)
    assert row['state'] == 'partial' and 'gave no answer' in row['error']
    assert 'may be left in images/101/' in row['error'] and order(world) == ['create', 'destroy']


def test_a_create_that_failed_touches_nobody_elses_vm(world):
    def other(method, path):
        if method == 'POST' and path == '/nodes/node1/qemu':
            # somebody took the id between the plan and the create
            world.pve.guests[NEW] = {'node': 'node2', 'status': 'running', 'config': {'name': 'theirs'},
                                     'pending': {}, 'snapshots': []}
    world.pve.before = other
    row = clone(world)
    assert row['state'] == 'failed' and 'did not make VM 101' in row['error']
    assert order(world) == ['create'] and world.pve.guests[NEW]['config'] == {'name': 'theirs'}
    assert world.shell['sent'] == []


def test_a_create_task_that_failed_is_named_and_left(world):
    world.pve.task_fails['qmcreate'] = 'unable to create VM 101 - got timeout'
    row = clone(world)
    assert row['state'] == 'failed' and 'got timeout' in row['error']
    assert world.shell['sent'] == [] and 'destroy' not in order(world)


def test_an_attach_proxmox_refuses_destroys_the_vm(world):
    world.pve.fail.add(('PUT', f'/nodes/node1/qemu/{NEW}/config'))
    row = clone(world)
    assert row['state'] == 'failed' and 'did not attach' in row['error']
    assert order(world) == ['create', 'attach', 'image', 'image', 'destroy'] and NEW not in world.pve.guests
    assert NEW not in world.pve.files


def test_images_an_earlier_guest_of_the_id_left_stay_when_the_clone_fails(world):
    # an orphan of a guest whose config went, on this datastore: the id reads as free
    world.pve.files[NEW] = ['vm-101-disk-0.qcow2']
    world.shell['refuse'] = 'exists'
    row = clone(world)
    assert row['state'] == 'failed' and 'exists' in row['error'] and 'nothing kept' in row['error']
    assert world.pve.files[NEW] == ['vm-101-disk-0.qcow2'] and NEW not in world.pve.guests
    assert all('destroy-unreferenced-disks' not in (d or {}) for _m, _p, d in world.pve.wrote('DELETE'))


def test_an_attach_that_fails_takes_only_the_images_the_copy_made(world):
    world.pve.files[NEW] = ['vm-101-disk-7.raw']
    world.pve.fail.add(('PUT', f'/nodes/node1/qemu/{NEW}/config'))
    row = clone(world)
    assert row['state'] == 'failed' and 'nothing kept' in row['error'], row
    assert world.pve.files[NEW] == ['vm-101-disk-7.raw']
    gone = sorted(p.rsplit('/', 1)[-1] for m, p, _d in world.pve.wrote('DELETE') if '/content/' in p)
    assert gone == ['ocfsdata%3A101%2Fvm-101-disk-0.qcow2', 'ocfsdata%3A101%2Fvm-101-disk-1.qcow2']


def test_a_stale_look_or_a_level_the_lock_counts_as_full_refuses_before_anything_is_made(world, monkeypatch):
    entry = H._cache[(CID, N.CLUSTER)]
    entry['checked_at'] = H._now() - H.STALE_AFTER - 5
    with pytest.raises(C.CloneRefused) as e:
        clone(world)
    assert e.value.code == 'state_unknown'
    entry['checked_at'] = H._now()
    # 79 GiB in df is below 90 %, the windows of the three nodes (4 GiB each) are not
    entry['datastores'][0]['used_bytes'] = 79 * N.GIB
    from pegaprox.core import ocfs2_fill
    monkeypatch.setattr(ocfs2_fill, '_rows', {})
    with pytest.raises(C.CloneRefused) as e:
        clone(world)
    assert e.value.code == 'datastore_full' and 'local alloc windows' in e.value.message
    # no figure at all: the lock refuses what it cannot tell
    entry['datastores'][0].pop('used_bytes')
    monkeypatch.setattr(ocfs2_fill, '_rows', {})
    monkeypatch.setattr(ocfs2_fill, '_levels', {})
    with pytest.raises(C.CloneRefused) as e:
        clone(world)
    assert e.value.code == 'datastore_full' and 'cannot be read' in e.value.message
    assert order(world) == []


def test_a_verify_that_reads_otherwise_is_partial_and_deletes_nothing(world):
    plain = world.pve.write

    def write(method, url, **kw):
        r = plain(method, url, **kw)
        if method == 'PUT' and url.endswith(f'/qemu/{NEW}/config'):
            world.pve.guests[NEW]['config']['scsi0'] = 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'
        return r
    world.mgr._api_put.side_effect = lambda url, **kw: write('PUT', url, **kw)
    row = clone(world)
    assert row['state'] == 'partial' and 'scsi0 has no aio=native' in row['error']
    assert 'destroy' not in order(world)


def test_a_second_clone_into_one_id_waits_for_the_first(world):
    ocfs2_state.start_job(CID, 'fast-clone', C.claim_of(CID, NEW), 'elsewhere:1', 300, domain=N.CLUSTER)
    with pytest.raises(C.CloneRefused) as e:
        clone(world)
    assert (e.value.code, e.value.status) == ('claim_held', 409)
    assert order(world) == []


def test_a_job_on_the_domain_refuses_the_clone(world):
    ocfs2_state.start_job(CID, 'datastore-options', ocfs2_jobs.claim_of(CID, N.CLUSTER), 'elsewhere:1', 300,
                          domain=N.CLUSTER)
    with pytest.raises(C.CloneRefused) as e:
        clone(world)
    assert (e.value.code, e.value.status) == ('domain_busy', 409)
    assert order(world) == []


def test_another_id_runs_beside_a_clone_and_the_job_is_only_its_starters(world):
    ocfs2_state.start_job(CID, 'fast-clone', C.claim_of(CID, 102), 'elsewhere:1', 300, domain=N.CLUSTER)
    row = clone(world)
    assert row['state'] == 'done'
    assert C.view(CID, row['id'], 'someone-else', False) is None
    assert C.view(CID, row['id'], 'someone-else', True)['state'] == 'done'
    assert C.view(CID, 'not-a-job-id', 'root', True) is None


def test_the_switch_is_read_when_the_clone_starts(world):
    ocfs2_state.save_switch('ocfs2_fast_clone', False)
    with pytest.raises(C.CloneRefused) as e:
        clone(world)
    assert (e.value.code, e.value.status) == ('fast_clone_off', 409)
    ocfs2_state.save_switch('ocfs2_enabled', False)
    with pytest.raises(C.CloneRefused) as e:
        clone(world)
    assert (e.value.code, e.value.status) == ('switched_off', 403)
    assert order(world) == []
