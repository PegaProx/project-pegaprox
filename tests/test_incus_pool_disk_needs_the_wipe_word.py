"""A disk picked for a guided pool is formatted by Incus (mkfs.btrfs -f, zpool create -f,
pvcreate) and everything on it is lost, while "free" in the disk list only means no partitions
and no Incus pool: /1.0/resources says nothing of holders, file systems or mounts, so a disk an
LVM PV, a ZFS or RAID member or a file system uses whole looks free as well. The create takes a
disk only with the caller's word for it (wipe), through the route as through the manager; a
pool of loop files or a dir pool needs none. The dialog sends the word its checkbox gives and
says what free means (tests/test_incus_storage_network_ui.py).

On the lab fake. MK Dec 2026 (#542, phase 2)
"""
from _incus_infra_env import ADMIN, CID, _no_claims_left, app_lab, lab, listed, mgr, writes  # noqa: F401

POOLS = f'/api/clusters/{CID}/incus/storage-pools'
DISKS = {'incus-1': {'disk': 'sdb'}, 'incus-2': {'disk': 'sdb'}, 'incus-3': {'size': 6}}


def test_a_disk_is_formatted_only_on_the_word_of_the_caller(mgr, lab):
    lab.clear_calls()
    r = mgr.create_storage_pool('fast', 'btrfs', DISKS, caller=ADMIN)
    assert (r['success'], r['http_status'], r['code']) == (False, 400, 'INCUS_POOL_WIPE_UNCONFIRMED'), r
    assert 'looks free as well' in r['error']
    assert writes(lab) == [] and 'fast' not in lab.pools
    assert mgr.create_storage_pool('fast', 'btrfs', DISKS, caller=ADMIN, wipe=True)['success']
    assert lab.pools['fast']['status'] == 'Created'


def test_loop_files_and_a_dir_pool_need_no_word(mgr, lab):
    assert mgr.create_storage_pool('loops', 'btrfs', None, {'size': 8}, caller=ADMIN)['success']
    assert mgr.create_storage_pool('plain', 'dir', caller=ADMIN)['success']


def test_the_route_takes_the_word_from_the_body(app_lab, seed):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    admin = _admin(api, seed)
    lab.clear_calls()
    for word in (None, 'true', 1):
        body = {'name': 'fast', 'driver': 'btrfs', 'members': DISKS}
        if word is not None:
            body['wipe'] = word
        r = admin.post(POOLS, json=body)
        assert r.status_code == 400 and r.get_json()['code'] == 'INCUS_POOL_WIPE_UNCONFIRMED', (word, r.get_json())
    assert writes(lab) == []
    r = admin.post(POOLS, json={'name': 'fast', 'driver': 'btrfs', 'members': DISKS, 'wipe': True})
    assert r.status_code == 201, r.get_json()
