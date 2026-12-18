"""The answer of a snapshot taken through PegaProx (POST .../snapshots) warns when the VM has a
qcow2 disk on an OCFS2 storage that keeps snapshots inside the qcow2 (ocfs2_datapath.snapshot_warning).

While such a snapshot exists the image grows at its end again, metadata preallocation or not;
the lab measured 256 MiB past the preallocated length after one 256 MiB write. The route
answered 200 without a word. Now the 200 carries `warning`, an English text, and is otherwise
what it was. A cluster without OCFS2 storages gets no extra read, and nothing PegaProx cannot
read about OCFS2 (its tables gone, Proxmox VE not answering) turns a snapshot that was taken
into an error.

MK Dec 2026
"""
import time
import types

import pytest

from pegaprox.background import ocfs2_aio, ocfs2_health
from pegaprox.core import ocfs2_datapath as D

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}/vms/pve1/qemu/100'
TASK = 'UPID:pve1:00001234:00005678:65000000:qmsnapshot:100:root@pam:'
QCOW = 'ocfsdata:100/vm-100-disk-0.qcow2,aio=native,iothread=1,size=32G'
REAL_STORAGES = ocfs2_aio.ocfs2_storages


class Pve:
    """What Proxmox VE answers to the reads of the warning: the VM config and the storages."""

    def __init__(self, config, storages=None):
        self.config = config
        self.storages = storages if storages is not None else {'ocfsdata': {'storage': 'ocfsdata', 'type': 'dir'}}
        self.paths = []

    def read(self, mgr, path, timeout=None):
        self.paths.append(path)
        if path == '/nodes/pve1/qemu/100/config':
            return (200, dict(self.config)) if self.config is not None else (0, None)
        if path.startswith('/storage/'):
            e = self.storages.get(path.split('/')[-1])
            return (200, dict(e)) if e is not None else (0, None)
        return 404, None


@pytest.fixture
def client(api, seed, monkeypatch):
    m = api.make_fake_manager(cluster_id=CID, create_snapshot={'success': True, 'task': TASK})
    m.is_connected = True
    m.id = CID
    m.config = types.SimpleNamespace(name='lab')
    m._vm_resources_cache = (time.time(), [
        {'vmid': 100, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'running'}])
    m._node_status_cache = (time.monotonic(), {})
    api.set_manager(CID, m)
    monkeypatch.setattr(ocfs2_aio, 'ocfs2_storages', lambda cid, storages=None: {'ocfsdata', 'ocfschain'})
    return types.SimpleNamespace(m=m, c=api.as_user(seed.user('root', role='admin', tenant_id='default')))


def _take(client, monkeypatch, pve, kind='qemu'):
    monkeypatch.setattr(ocfs2_health, 'pve_read', pve.read)
    r = client.c.post(BASE.replace('/qemu/', f'/{kind}/') + '/snapshots', json={'snapname': 'nightly'})
    assert r.status_code == 200, r.get_data(as_text=True)
    return r.get_json()


def test_a_qcow2_disk_on_ocfs2_with_internal_snapshots_gets_the_warning(client, monkeypatch):
    body = _take(client, monkeypatch, Pve({'scsi0': QCOW, 'parent': 'nightly'}))
    assert body['task'] == TASK and body['message'] == 'Snapshot nightly created'
    w = body['warning']
    assert 'VM 100 has qcow2 disks on the OCFS2 storage(s) ocfsdata' in w
    assert 'new space at the end of each image again' in w
    assert 'also with metadata preallocation' in w and 'can lose writes' in w
    assert 'Delete the snapshot when it is not needed' in w and 'own preallocated overlay' in w
    # MK Dec 2026 - and by its code, for the UI to say it in the language of the page
    assert body['warning_code'] == 'ocfs2_snapshot_in_qcow2'
    assert body['warning_params'] == {'vmid': 100, 'storages': ['ocfsdata']}
    client.m.create_snapshot.assert_called_once()


@pytest.mark.parametrize('config', [
    pytest.param({'scsi0': 'ocfschain:100/vm-100-disk-0.qcow2,size=32G'}, id='volume chain'),
    pytest.param({'scsi0': 'ocfsdata:100/vm-100-disk-0.raw,size=32G'}, id='raw'),
    pytest.param({'scsi0': 'local-lvm:vm-100-disk-0,size=32G'}, id='not on ocfs2'),
    pytest.param({'ide2': 'ocfsdata:iso/a.qcow2,media=cdrom'}, id='cdrom'),
])
def test_anything_else_answers_as_before(client, monkeypatch, config):
    pve = Pve(config, storages={'ocfsdata': {'storage': 'ocfsdata'},
                                'ocfschain': {'storage': 'ocfschain', 'snapshot-as-volume-chain': 1}})
    body = _take(client, monkeypatch, pve)
    assert body == {'message': 'Snapshot nightly created', 'task': TASK}


def test_a_cluster_without_ocfs2_storages_reads_nothing_more(client, monkeypatch):
    monkeypatch.setattr(ocfs2_aio, 'ocfs2_storages', lambda cid, storages=None: set())
    pve = Pve({'scsi0': QCOW})
    assert 'warning' not in _take(client, monkeypatch, pve) and pve.paths == []


def test_a_container_reads_nothing_more(client, monkeypatch):
    client.m._vm_resources_cache = (time.time(), [
        {'vmid': 100, 'type': 'lxc', 'node': 'pve1', 'name': 'ct01', 'status': 'running'}])
    pve = Pve({'rootfs': 'ocfsdata:100/vm-100-disk-0.raw,size=8G'})
    assert 'warning' not in _take(client, monkeypatch, pve, kind='lxc') and pve.paths == []


def test_a_storage_proxmox_does_not_answer_for_counts_as_internal(client, monkeypatch):
    pve = Pve({'scsi0': QCOW}, storages={})
    assert 'ocfsdata' in _take(client, monkeypatch, pve)['warning']


@pytest.mark.parametrize('broken', ['tables', 'config', 'helper'])
def test_nothing_it_cannot_read_turns_the_snapshot_into_an_error(client, monkeypatch, broken):
    pve = Pve({'scsi0': QCOW})
    if broken == 'tables':
        # the OCFS2 tables are gone: no datastore known, and the cache knows none either
        import sqlite3

        def gone(cid):
            raise sqlite3.OperationalError('no such table: ocfs2_datastores')
        monkeypatch.setattr(ocfs2_aio, 'ocfs2_storages', REAL_STORAGES)
        monkeypatch.setattr(ocfs2_aio, '_managed_storeids', gone)
        monkeypatch.setattr(ocfs2_health, 'storages_seen', lambda cid: {})
    elif broken == 'config':
        pve.config = None
    else:
        def boom(*a, **kw):
            raise RuntimeError('broken')
        monkeypatch.setattr(D, 'snapshot_warning', boom)
    body = _take(client, monkeypatch, pve)
    assert body == {'message': 'Snapshot nightly created', 'task': TASK}
    if broken == 'tables':
        assert pve.paths == []


def test_the_helper_never_raises_and_names_each_storage_once(monkeypatch):
    monkeypatch.setattr(ocfs2_aio, 'ocfs2_storages', lambda cid, storages=None: {'ocfsdata', 'ocfsdata2'})

    def broken(mgr, path, timeout=None):
        raise OSError('no route to host')
    monkeypatch.setattr(ocfs2_health, 'pve_read', broken)
    assert D.snapshot_warning(object(), CID, 'pve1', 100, 'qemu') is None
    pve = Pve({'scsi0': QCOW, 'scsi1': QCOW.replace('disk-0', 'disk-1'),
               'virtio0': 'ocfsdata2:100/vm-100-disk-2.qcow2,size=8G'}, storages={})
    monkeypatch.setattr(ocfs2_health, 'pve_read', pve.read)
    w = D.snapshot_warning(object(), CID, 'pve1', 100, 'qemu')
    assert 'storage(s) ocfsdata, ocfsdata2, which keep' in w['warning']
    assert w['warning_params'] == {'vmid': 100, 'storages': ['ocfsdata', 'ocfsdata2']}


def test_the_description_names_the_warning():
    import json
    import os
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs', 'openapi.json'),
              encoding='utf-8') as fh:
        paths = json.load(fh)['paths']
    said = paths['/api/clusters/{cluster_id}/vms/{node}/{vm_type}/{vmid}/snapshots']['post']['responses']['200']
    assert 'warning' in said['description'] and 'inside the qcow2' in said['description']
