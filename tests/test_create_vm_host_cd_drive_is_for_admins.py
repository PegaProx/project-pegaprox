"""The node's own CD/DVD drive in a new VM is for administrators.

cd_mode 'cdrom' gives the VM the physical drive of the node (ide2: cdrom,media=cdrom). PVE
asks Sys.Console on / for it, but of the account PegaProx connects with and never of the
caller, so anyone with vm.create put a device of the host into their VM. A caller who does
not act as admin is refused with the field, as the other create refusals are, and nothing
goes to Proxmox VE; an ISO or no media stays open to them, and an admin still gets the drive.
"""
import re

import pytest

from test_start_after_create import VM, CID, _manager

URL = f'/api/clusters/{CID}/nodes/n1/qemu'
BODY = dict(VM, storage='local-lvm', disk_size='8')


@pytest.fixture
def cluster(api):
    """A real manager behind the route: what reaches PVE is what it posts"""
    m = _manager()
    m.config.name = CID
    api.set_manager(CID, m)
    return m


def _host_drives(m):
    """Every drive of every create posted to PVE that is the node's own CD/DVD drive"""
    return [(key, value) for _url, data in m.posted for key, value in data.items()
            if re.fullmatch(r'(?:ide|sata|scsi|virtio)[0-9]+', key) and str(value).split(',')[0] == 'cdrom']


def _creator(seed):
    return seed.user('creator', role='viewer', permissions=['vm.create'])


@pytest.mark.parametrize('who', ['creator', 'capped_admin'])
@pytest.mark.parametrize('tail', ['', '/preview'], ids=['create', 'preview'])
def test_a_caller_who_is_no_admin_does_not_get_the_hosts_drive(api, seed, cluster, who, tail):
    if who == 'creator':
        user = _creator(seed)
    else:
        # an admin account mapped down to a user inside the tenant it lives in
        user = seed.user('mapped', role='admin',
                         tenant_permissions={'default': {'role': 'user', 'extra': ['vm.create']}})
    r = api.as_user(user).post(URL + tail, json=dict(BODY, cd_mode='cdrom'))
    assert _host_drives(cluster) == []
    assert r.status_code == 400, r.get_data(as_text=True)
    body = r.get_json()
    assert body['code'] == 'INVALID_CREATE' and body['field'] == 'cd_mode'
    assert 'administrators' in body['error']
    assert cluster.posted == []


@pytest.mark.parametrize('config, ide2', [
    ({'cd_mode': 'none'}, 'none,media=cdrom'),
    ({'cd_mode': 'iso', 'iso': 'local:iso/debian.iso'}, 'local:iso/debian.iso,media=cdrom'),
    ({}, 'none,media=cdrom'),
])
def test_an_iso_or_no_media_stays_open_to_them(api, seed, cluster, config, ide2):
    r = api.as_user(_creator(seed)).post(URL, json=dict(BODY, **config))
    assert r.status_code == 200, r.get_data(as_text=True)
    (_url, data), = cluster.posted
    assert data['ide2'] == ide2


def test_an_admin_still_gets_the_drive(api, seed, cluster):
    r = api.as_user(seed.user('root', role='admin')).post(URL, json=dict(BODY, cd_mode='cdrom'))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _host_drives(cluster) == [('ide2', 'cdrom,media=cdrom')]
