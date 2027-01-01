"""A datastore volume belongs to the guest its whole name names, the way PVE reads it.

Before its rules for disks, the datastore delete looked for vzdump-lxc-<id>- or /ct/<id>/
anywhere in the volume id and took that id as the owner. On a directory storage PVE reads
1/vzdump-lxc-100-.raw/200/vm-200-disk-0.raw as a linked clone of guest 200, whose base name
is free text, and deletes guest 200's disk, so a caller confined to guest 100 deleted it. A
backup counts as one now only in the shape PVE hands out (backup_volid_guest), everything
else goes by the disk rules (core.manager._volume_owner). MK Jan 2027
"""
import pytest

from test_guest_paths_low_oct2026 import _content_mgr, _owner, _scoped

URL = '/api/clusters/cluster_1/datastores/local/content/{}?node=n1'


@pytest.mark.parametrize('volid', [
    'local:1/vzdump-lxc-100-.raw/200/vm-200-disk-0.raw',
    'local:1/vzdump-qemu-100-x.qcow2/200/vm-200-disk-0.qcow2',
    'local:1/base-1-vzdump-lxc-100-.raw/200/vm-200-disk-0.raw',
    'local:200/vm-200-disk-0.raw',
    'local-zfs:base-1-vzdump-lxc-100-/subvol-200-disk-0',
    'local:backup/vzdump-lxc-200-2026_01_01-00_00_00.tar.zst',
    'pbs:backup/ct/200/2026-01-01T00:00:00Z',
])
def test_a_volume_of_another_guest_is_refused_whatever_it_mentions(api, seed, volid):
    u = _scoped(seed, 'volmal', ['storage.delete', 'cluster.view'])
    m = _content_mgr(api)
    r = api.as_user(u).delete(URL.format(volid))
    assert r.status_code == 403, r.get_data(as_text=True)
    assert not m._create_session.return_value.delete.called


@pytest.mark.parametrize('volid', [
    'local:backup/vzdump-lxc-100-2026_01_01-00_00_00.tar.zst',
    'pbs:backup/ct/100/2026-01-01T00:00:00Z',
    'local:100/vm-100-disk-0.raw',
    'local:iso/x.iso',
    'local:vztmpl/debian-12.tar.zst',
])
def test_the_own_guests_backups_and_disks_and_shared_content_still_go(api, seed, volid):
    u = _scoped(seed, 'volok', ['storage.delete', 'cluster.view'])
    m = _content_mgr(api)
    r = api.as_user(u).delete(URL.format(volid))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m._create_session.return_value.delete.called


def test_an_unconfined_storage_admin_deletes_them_all(api, seed):
    u = _owner(seed, 'stor', ['storage.delete', 'cluster.view'])
    for volid in ('local:1/vzdump-lxc-100-.raw/200/vm-200-disk-0.raw',
                  'local:backup/vzdump-lxc-200-2026_01_01-00_00_00.tar.zst', 'local:200/vm-200-disk-0.raw'):
        m = _content_mgr(api)
        r = api.as_user(u).delete(URL.format(volid))
        assert r.status_code == 200, (volid, r.get_data(as_text=True))
        assert m._create_session.return_value.delete.called
