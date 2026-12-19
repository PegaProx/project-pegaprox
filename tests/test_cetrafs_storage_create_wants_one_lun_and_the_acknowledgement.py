"""A cetrafs storage through the storage create of the datacenter (api/storage.py): exactly one
of cetrafs-device and base, the device by a stable path, and experimental_ack: true, which
stays with PegaProx and never reaches Proxmox VE. Other storage types are left as they were.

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


def _sent(mgr):
    post = mgr._create_session.return_value.post
    assert post.call_count == 1, post.call_args_list
    return post.call_args.kwargs['data']


def test_without_the_acknowledgement_proxmox_is_not_asked(admin, mgr):
    for extra in ({}, {'experimental_ack': False}, {'experimental_ack': 'true'}):
        r = admin.post(ROUTE, json=dict({'type': 'cetrafs', 'storage': 'san1', 'cetrafs-device': DEV}, **extra))
        assert r.status_code == 409, (extra, r.data)
        assert r.get_json()['error_code'] == 'cetrafs_experimental_needs_ack'
    assert mgr._create_session.return_value.post.call_count == 0


@pytest.mark.parametrize('body', [
    {},
    {'cetrafs-device': DEV, 'base': 'san-iscsi:0.0.1.scsi-36001405abc'},
    {'cetrafs-device': '', 'base': ''},
])
def test_exactly_one_of_device_and_base(admin, mgr, body):
    r = admin.post(ROUTE, json=dict({'type': 'cetrafs', 'storage': 'san1', 'experimental_ack': True}, **body))
    assert r.status_code == 400, r.data
    assert 'exactly one' in r.get_json()['error']
    assert mgr._create_session.return_value.post.call_count == 0


@pytest.mark.parametrize('dev', ['/dev/sdb', '/dev/dm-4', '/dev/mapper/a;id', '/dev/mapper/../sdb',
                                 '/dev/disk/by-path/ip-10.0.0.1:3260-iscsi-x-lun-1'])
def test_a_device_without_a_stable_path_is_refused(admin, mgr, dev):
    r = admin.post(ROUTE, json={'type': 'cetrafs', 'storage': 'san1', 'experimental_ack': True, 'cetrafs-device': dev})
    assert r.status_code == 400, r.data
    assert r.get_json()['error_code'] == 'cetrafs_source'
    assert mgr._create_session.return_value.post.call_count == 0


def test_a_base_that_is_no_iscsi_volume_is_refused(admin, mgr):
    r = admin.post(ROUTE, json={'type': 'cetrafs', 'storage': 'san1', 'experimental_ack': True, 'base': 'x;id'})
    assert r.status_code == 400 and mgr._create_session.return_value.post.call_count == 0


def test_with_the_acknowledgement_the_storage_goes_to_proxmox_without_it(admin, mgr):
    r = admin.post(ROUTE, json={'type': 'cetrafs', 'storage': 'san1', 'experimental_ack': True,
                                'cetrafs-device': DEV, 'content': 'images', 'shared': True})
    assert r.status_code == 200, r.data
    sent = _sent(mgr)
    assert sent['type'] == 'cetrafs' and sent['cetrafs-device'] == DEV and sent['storage'] == 'san1'
    assert 'experimental_ack' not in sent
    # the plugin has no shared option: it is shared always
    assert 'shared' not in sent


def test_a_lun_of_an_iscsi_storage_is_taken_as_base(admin, mgr):
    r = admin.post(ROUTE, json={'type': 'cetrafs', 'storage': 'san2', 'experimental_ack': True,
                                'base': 'san-iscsi:0.0.1.scsi-36001405abc', 'path': '/mnt/pve/san2'})
    assert r.status_code == 200, r.data
    assert _sent(mgr)['base'] == 'san-iscsi:0.0.1.scsi-36001405abc'


def test_another_type_needs_no_acknowledgement(admin, mgr):
    r = admin.post(ROUTE, json={'type': 'nfs', 'storage': 'nas', 'server': '192.0.2.5', 'export': '/srv',
                                'shared': True})
    assert r.status_code == 200, r.data
    assert _sent(mgr)['shared'] == 1


@pytest.fixture
def roles(api, seed):
    from pegaprox.utils import rbac
    seed.tenant('t_own', clusters=[CID])
    rbac.save_custom_roles({'global': {}, 'tenants': {'t_own': {
        'storage_maker': {'name': 'storage_maker', 'permissions': ['storage.create', 'cluster.view', 'storage.view']},
        'settings_only': {'name': 'settings_only', 'permissions': ['admin.settings', 'cluster.view', 'storage.view']},
    }}})
    rbac.invalidate_roles_cache()
    try:
        yield {'maker': api.as_user(seed.user('sam', role='storage_maker', tenant_id='t_own')),
               'settings': api.as_user(seed.user('seth', role='settings_only', tenant_id='t_own'))}
    finally:
        rbac.save_custom_roles({'global': {}, 'tenants': {}})
        rbac.invalidate_roles_cache()


def test_storage_create_is_what_adds_one_and_admin_settings_is_not(roles, mgr):
    body = {'type': 'cetrafs', 'storage': 'san1', 'experimental_ack': True, 'cetrafs-device': DEV}
    r = roles['settings'].post(ROUTE, json=body)
    assert r.status_code == 403, r.data
    assert mgr._create_session.return_value.post.call_count == 0
    r = roles['maker'].post(ROUTE, json=body)
    assert r.status_code == 200, r.data
    assert _sent(mgr)['cetrafs-device'] == DEV


def test_a_viewer_adds_no_storage_of_any_type(api, seed, mgr):
    seed.tenant('t_own', clusters=[CID])
    vera = api.as_user(seed.user('vera', role='viewer', tenant_id='t_own'))
    r = vera.post(ROUTE, json={'type': 'cetrafs', 'storage': 'san1', 'experimental_ack': True, 'cetrafs-device': DEV})
    assert r.status_code == 403
