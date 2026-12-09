"""VMs whose internal snapshots make their images grow at the end again, as the OCFS2 status
names them (ocfs2_datapath.snapshot_items, code snapshots_expose_writes).

A snapshot inside a qcow2 shares every cluster of the image, so the first write into one takes
a new cluster at the end of the file, with metadata preallocation too. The lab took a snapshot
of a 4 GiB metadata disk and wrote 256 MiB into it with O_DIRECT: the image grew 256.1 MiB past
its preallocated length, and the status said nothing (images_growing compares the length with
the virtual size, snapshots_internal speaks of pauses). On the current kernels such a growing
image can lose writes.

  * a VM counts when its config names a snapshot (Proxmox VE keeps the newest as `parent` in
    the current config, which the look reads anyway) and it has a qcow2 disk on a storage of
    the datastore that keeps snapshots inside the qcow2
  * critical while such a guest runs with cache none or directsync on one of those disks, a
    warning otherwise, as images_growing
  * a storage with volume chains, a raw disk, a disk elsewhere, a container and a VM without
    a snapshot are not counted

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D, ocfs2_eval as E

GOOD = {'pve': '9.3.1', 'fw': N.cluster_fw()}
DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native,iothread=1,size=4G'


def _vm(vmid=9968, status='running', parent='s6c', drive=None, key='scsi0', name='e2e-s6c', kind='qemu', **cfg):
    config = {key: drive or DISK.format(v=vmid), 'name': name, 'scsihw': 'virtio-scsi-single', **cfg}
    if parent is not None:
        config['parent'] = parent
    return {'node': 'node1', 'vmid': vmid, 'type': kind, 'status': status, 'template': False, 'config': config,
            'pending': {}}


def _items(guests, managed=True):
    res = E.health(dict(N.DOMAIN, managed=managed), N.domain(**GOOD), storages=N.STORAGES,
                   cluster_nodes=N.CLUSTER_NODES, guests=guests, lists=lambda path: None)
    # a status part that broke would leave its items out and say so here
    assert not [u for u in res['unknown'] if 'datapath' in str(u.get('what'))], res['unknown']
    return [i for i in res['items'] if i['code'] == 'snapshots_expose_writes']


def test_a_running_vm_with_a_snapshot_and_a_direct_qcow2_disk_is_critical():
    (it,) = _items([_vm()])
    assert it['severity'] == 'critical' and it['storage'] == 'ocfsdata'
    assert it['count'] == 1 and it['running'] == 1 and it['vmids'] == [9968]
    assert it['guests'] == [{'vmid': 9968, 'name': 'e2e-s6c', 'running': True, 'snapshot': 's6c'}]
    assert it['volumes'] == ['ocfsdata:9968/vm-9968-disk-0.qcow2']
    msg = it['message']
    assert 'VM 9968 (e2e-s6c, running, snapshot s6c)' in msg
    assert 'also with metadata preallocation' in msg and 'measured on the lab on 06.12.2026' in msg
    assert 'can lose writes' in msg and 'Delete a snapshot when it is not needed' in msg
    assert 'volume chains keep each snapshot in its own preallocated overlay' in msg


@pytest.mark.parametrize('guest', [
    pytest.param(_vm(status='stopped'), id='stopped'),
    pytest.param(_vm(drive='ocfsdata:9968/vm-9968-disk-0.qcow2,aio=threads,cache=writeback,size=4G'), id='writeback'),
    pytest.param(_vm(drive='ocfsdata:9968/vm-9968-disk-0.qcow2,size=528K', key='efidisk0'), id='efidisk'),
])
def test_no_running_direct_writer_is_a_warning(guest):
    (it,) = _items([guest])
    assert it['severity'] == 'warning' and it['vmids'] == [9968]


@pytest.mark.parametrize('cache', ['none', 'directsync'])
def test_cache_none_and_directsync_write_directly(cache):
    (it,) = _items([_vm(drive=f'ocfsdata:9968/vm-9968-disk-0.qcow2,cache={cache},size=4G')])
    assert it['severity'] == 'critical'


@pytest.mark.parametrize('guest', [
    pytest.param(_vm(parent=None), id='no snapshot'),
    pytest.param(_vm(parent=''), id='empty parent'),
    pytest.param(_vm(drive='ocfschain:9968/vm-9968-disk-0.qcow2,aio=native,size=4G'), id='volume chain'),
    pytest.param(_vm(drive='ocfsdata:9968/vm-9968-disk-0.raw,aio=native,size=4G'), id='raw'),
    pytest.param(_vm(drive='local-lvm:vm-9968-disk-0,size=4G'), id='elsewhere'),
    pytest.param(_vm(drive='ocfsdata:iso/x.iso,media=cdrom'), id='cdrom'),
    pytest.param(_vm(kind='lxc', key='rootfs', drive='ocfsdata:9968/vm-9968-disk-0.raw,size=8G'), id='container'),
])
def test_what_does_not_grow_inside_a_qcow2_is_not_counted(guest):
    assert _items([guest]) == []


def test_a_qcow2_named_by_its_format_counts_too():
    (it,) = _items([_vm(drive='ocfsdata:9968/vm-9968-disk-0,format=qcow2,size=4G')])
    assert it['volumes'] == ['ocfsdata:9968/vm-9968-disk-0']


def test_many_guests_are_named_up_to_a_bound_and_the_running_first():
    guests = [_vm(vmid=200 + i, status='stopped', name=f'vm{i}') for i in range(10)] + [_vm(vmid=300, name='hot')]
    (it,) = _items(guests)
    assert it['count'] == 11 and it['severity'] == 'critical'
    assert it['message'].index('VM 300 (hot, running') < it['message'].index('VM 200 (vm0')
    assert '3 more' in it['message'] and len(it['guests']) == 11


def test_no_guests_read_says_nothing():
    res = E.health(dict(N.DOMAIN, managed=True), N.domain(**GOOD), storages=N.STORAGES,
                   cluster_nodes=N.CLUSTER_NODES, guests=None)
    assert not [i for i in res['items'] if i['code'] == 'snapshots_expose_writes']


def test_a_found_domain_is_judged_the_same_way():
    assert [i['severity'] for i in _items([_vm()], managed=False)] == ['critical']


def test_the_code_counts_for_the_alerts_and_a_caller_without_cluster_admin_sees_no_guest():
    assert 'snapshots_expose_writes' in D.TITLES and 'snapshots_expose_writes' in H.ALERT_CODES
    (it,) = _items([_vm()])
    seen = H.public_item(it)
    assert seen['code'] == 'snapshots_expose_writes' and 'vmids' not in seen and 'guests' not in seen
    assert '9968' not in seen['message']
