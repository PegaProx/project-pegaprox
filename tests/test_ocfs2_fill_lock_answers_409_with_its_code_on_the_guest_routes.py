"""Clone, add disk, a config change, move disk and snapshot answer the fill lock of an OCFS2
datastore as every other route that checks it does: 409 with code OCFS2_FILL_LOCKED and the
manager's sentence, which names the datastore, its level and its limit. They answered 500 with
the sentence alone, so a client could not tell a full datastore from a server error. Any
other failure of the manager stays a 500 without a code, and what the route adds to its answer
(the subcluster note of a new disk) stays in either.

MK Dec 2026
"""
import time
import types

import pytest

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}/vms/pve1/qemu/100'
SAID = ('ocfsdata is 90.2 % full counting the local alloc windows of its nodes (limit 90 %): PegaProx puts '
        'no new disk, clone, copy, restore, import or snapshot on it.')
LOCKED = {'success': False, 'error': SAID, 'code': 'OCFS2_FILL_LOCKED'}
BROKEN = {'success': False, 'error': 'Proxmox VE said no'}

ROUTES = [
    ('clone_vm', 'post', '/clone', {'newid': 999, 'name': 'c1'}),
    ('add_disk', 'post', '/disks', {'disk_id': 'scsi1', 'storage': 'ocfsdata', 'size': 8}),
    ('update_vm_config', 'put', '/config', {'scsi1': 'ocfsdata:8'}),
    ('move_disk', 'post', '/disks/scsi0/move', {'storage': 'ocfsdata', 'delete': False}),
    ('create_snapshot', 'post', '/snapshots', {'snapname': 'nightly'}),
]


@pytest.fixture
def client(api, seed):
    m = api.make_fake_manager(cluster_id=CID, get_vm_config={'success': True, 'config': {'raw': {}}},
                              get_tasks=[])
    m.is_connected = True
    m.id = CID
    m.config = types.SimpleNamespace(name='lab')
    m._vm_resources_cache = (time.time(), [
        {'vmid': 100, 'type': 'qemu', 'node': 'pve1', 'name': 'web01', 'status': 'stopped'}])
    m._node_status_cache = (time.monotonic(), {})
    api.set_manager(CID, m)
    return types.SimpleNamespace(m=m, c=api.as_user(seed.user('root', role='admin', tenant_id='default')))


@pytest.mark.parametrize('method,verb,path,body', ROUTES, ids=[r[0] for r in ROUTES])
def test_a_full_datastore_is_a_409_with_its_code(client, method, verb, path, body):
    getattr(client.m, method).return_value = dict(LOCKED)
    r = getattr(client.c, verb)(BASE + path, json=body)
    assert r.status_code == 409, r.get_data(as_text=True)
    assert r.get_json() == {'error': SAID, 'code': 'OCFS2_FILL_LOCKED'}
    getattr(client.m, method).assert_called_once()


@pytest.mark.parametrize('method,verb,path,body', ROUTES, ids=[r[0] for r in ROUTES])
def test_any_other_failure_stays_a_500_without_a_code(client, method, verb, path, body):
    getattr(client.m, method).return_value = dict(BROKEN)
    r = getattr(client.c, verb)(BASE + path, json=body)
    assert r.status_code == 500, r.get_data(as_text=True)
    assert r.get_json() == {'error': 'Proxmox VE said no'}


@pytest.mark.parametrize('method,verb,path,body', [r for r in ROUTES if r[0] in ('add_disk', 'update_vm_config')],
                         ids=['add_disk', 'update_vm_config'])
def test_the_subcluster_note_stays_in_the_answer(client, method, verb, path, body):
    note = {'made': [], 'by_pve': ['scsi1']}
    getattr(client.m, method).return_value = dict(LOCKED, ocfs2_subclusters=note)
    r = getattr(client.c, verb)(BASE + path, json=body)
    assert r.status_code == 409 and r.get_json()['ocfs2_subclusters'] == note
    getattr(client.m, method).return_value = dict(BROKEN, ocfs2_subclusters=note)
    r = getattr(client.c, verb)(BASE + path, json=body)
    assert r.status_code == 500 and r.get_json() == {'error': 'Proxmox VE said no', 'ocfs2_subclusters': note}


def test_the_description_names_the_409(api):
    import json
    import os
    with open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'docs', 'openapi.json'),
              encoding='utf-8') as fh:
        paths = json.load(fh)['paths']
    guest = '/api/clusters/{cluster_id}/vms/{node}/{vm_type}/{vmid}'
    for sub, verb in (('/clone', 'post'), ('/disks', 'post'), ('/config', 'put'), ('/disks/{disk_id}/move', 'post'),
                      ('/snapshots', 'post')):
        answers = paths[guest + sub][verb]['responses']
        assert 'OCFS2_FILL_LOCKED' in answers['409']['description'] and '500' in answers, sub
