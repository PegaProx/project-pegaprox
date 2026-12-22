"""The storage create of the datacenter (api/storage.py) makes no storage of the upstream cetrafs
plugin type: PegaProx adds cetrafs as a directory storage it mounts itself (POST
.../storage/cetrafs/datastores), since backup tools refuse custom storage types. Whatever the
body says, the type cetrafs never reaches Proxmox VE; other types are left as they were.

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

CID = 'cluster_1'
ROUTE = f'/api/clusters/{CID}/datacenter/storage'
DEV = '/dev/disk/by-id/dm-uuid-mpath-36001405abcdef0123456789abcdef012'


@pytest.fixture
def mgr(api):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = CID
    ok = MagicMock(status_code=200)
    ok.json.return_value = {'data': None}
    m._create_session.return_value.post.return_value = ok
    return api.set_manager(CID, m)


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root9', role='admin'))


@pytest.mark.parametrize('body', [
    {'type': 'cetrafs', 'storage': 'san1', 'cetrafs-device': DEV},
    {'type': 'cetrafs', 'storage': 'san1', 'cetrafs-device': DEV, 'experimental_ack': True},
    {'type': 'cetrafs', 'storage': 'san2', 'base': 'san-iscsi:0.0.1.scsi-36001405abc', 'experimental_ack': True},
    {'type': 'CetraFS', 'storage': 'san3', 'path': '/mnt/pve/san3', 'experimental_ack': True},
])
def test_the_plugin_type_is_refused_and_proxmox_is_not_asked(admin, mgr, body):
    r = admin.post(ROUTE, json=body)
    assert r.status_code == 400, r.data
    got = r.get_json()
    assert got['error_code'] == 'cetrafs_use_datastores'
    assert '/storage/cetrafs/datastores' in got['error']
    assert mgr._create_session.return_value.post.call_count == 0


def test_another_type_is_added_as_before(admin, mgr):
    r = admin.post(ROUTE, json={'type': 'nfs', 'storage': 'nas', 'server': '192.0.2.5', 'export': '/srv',
                                'shared': True})
    assert r.status_code == 200, r.data
    sent = mgr._create_session.return_value.post.call_args.kwargs['data']
    assert sent['type'] == 'nfs' and sent['shared'] == 1


def test_a_directory_storage_needs_no_acknowledgement_either(admin, mgr):
    r = admin.post(ROUTE, json={'type': 'dir', 'storage': 'scratch', 'path': '/srv/scratch'})
    assert r.status_code == 200, r.data


def test_a_viewer_adds_no_storage_of_any_type(api, seed, mgr):
    seed.tenant('t_own', clusters=[CID])
    vera = api.as_user(seed.user('vera', role='viewer', tenant_id='t_own'))
    assert vera.post(ROUTE, json={'type': 'cetrafs', 'storage': 'san1', 'cetrafs-device': DEV}).status_code == 403
    assert mgr._create_session.return_value.post.call_count == 0
