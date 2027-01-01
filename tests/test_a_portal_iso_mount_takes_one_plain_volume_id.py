"""The Client Portal's ISO mount takes one plain ISO volume id, nothing after it.

The mount checked that the ISO was listed or lay in the hoster's ISO storage by its start,
and wrote the value into the drive line as it came: "<iso>,media=cdrom". The test meant to
refuse anything odd could never be true. So an allowed ISO with ",volume=<another guest's
disk>" behind it passed both checks, and PVE put that disk into the customer's CD-ROM slot
under the cluster's credential; the dashboard's CD-ROM change refuses a comma. The value is
one volume id now: storage:iso/name, no comma, no "=", no whitespace or control character,
no "..". MK Jan 2027
"""
import pytest

import plugins.client_portal as portal
from tests.test_portal_iso_switch import ISO, LISTED, _call, pve  # noqa: F401

OTHER_DISK = 'local-lvm:vm-217-disk-0'


@pytest.mark.parametrize('iso', [
    f'{ISO},volume={OTHER_DISK}', f'{ISO},file={OTHER_DISK}', f'{ISO},media=disk',
    'local:iso/,volume=/dev/pve/root', f'{ISO}\n', f'{ISO} ', 'local:iso/a=b.iso', 'local:iso/x\x01.iso',
    'local:iso/../images/100/vm-100-disk-0.qcow2', [ISO], {'volid': ISO}, 7,
], ids=['volume', 'file', 'media', 'empty name', 'newline', 'space', 'equals', 'control', 'dots',
        'list', 'object', 'number'])
def test_an_iso_with_anything_behind_it_is_refused(pve, monkeypatch, iso):
    monkeypatch.setattr(portal, '_load_config', lambda: dict(LISTED, allow_iso_mount=True))
    res, status = _call(portal._mount_iso, {'cluster_id': 'c1', 'vmid': 100, 'iso': iso})
    assert status == 400 and res['error'] == 'Invalid ISO path', (iso, res)
    assert not pve._api_post.called


@pytest.mark.parametrize('iso', [ISO, 'local:iso/other.iso', 'local:iso/ubuntu-24.04.1-live-server-amd64.iso'])
def test_a_plain_iso_of_the_list_or_the_storage_still_mounts(pve, monkeypatch, iso):
    monkeypatch.setattr(portal, '_load_config', lambda: dict(LISTED, allow_iso_mount=True))
    res, status = _call(portal._mount_iso, {'cluster_id': 'c1', 'vmid': 100, 'iso': iso})
    assert status == 200 and res.get('success'), res
    assert pve._api_post.call_args.kwargs['data'] == {'ide2': f'{iso},media=cdrom'}


def test_an_iso_of_another_storage_is_still_not_allowed(pve, monkeypatch):
    monkeypatch.setattr(portal, '_load_config', lambda: dict(LISTED, allow_iso_mount=True))
    res, status = _call(portal._mount_iso, {'cluster_id': 'c1', 'vmid': 100, 'iso': 'nfs:iso/x.iso'})
    assert status == 403 and not pve._api_post.called
