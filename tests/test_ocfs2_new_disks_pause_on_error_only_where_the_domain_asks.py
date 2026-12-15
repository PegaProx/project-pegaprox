"""What a disk gets on a managed datastore besides aio, and what the status says of the disks
and storages there.

A disk PegaProx makes gets werror=stop,rerror=stop only where its domain pauses guests on an
I/O error (pause_on_error), discard=on only where its datastore takes guest TRIM, and never a
key the drive names already. The attach suffix of the importers carries them only when the
caller hands in the options it writes itself: a key named twice makes Proxmox VE refuse the
whole attach. The aio auto-fix sets neither.

In the status: disks without discard on a datastore with guest TRIM, and disks without an
error policy where the domain pauses on errors, counted per storage, with the drives the drive
fix may change; an explicit discard=ignore or an error policy of the admin's stays out. A
storage whose preallocation is not the one its datastore was given is a warning; the same
mode is information only.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_state

NEW = 'ocfsdata:32'


@pytest.fixture
def domain_row(db):
    seed_domain()

    def set_(guest_trim=None, pause=None):
        if guest_trim is not None:
            ocfs2_state.update_datastore(CID, 'ocfsdata', guest_trim=guest_trim)
        if pause is not None:
            ocfs2_state.update_domain(N.CLUSTER, CID, pause_on_error=pause)
    return set_


def made(cfg):
    cfg = dict(cfg)
    A.native_on_ocfs2(CID, cfg)
    return cfg


def test_a_new_disk_gets_aio_alone_while_the_domain_asks_nothing(domain_row):
    assert made({'scsi0': NEW})['scsi0'] == 'ocfsdata:32,aio=native'


def test_pause_on_error_and_guest_trim_add_their_keys_and_only_missing_ones(domain_row):
    domain_row(pause=True)
    assert made({'scsi0': NEW})['scsi0'] == 'ocfsdata:32,aio=native,werror=stop,rerror=stop'
    assert made({'scsi0': NEW + ',werror=report'})['scsi0'] == 'ocfsdata:32,werror=report,aio=native,rerror=stop'
    domain_row(guest_trim=True, pause=False)
    assert made({'scsi0': NEW})['scsi0'] == 'ocfsdata:32,aio=native,discard=on'
    assert made({'scsi0': NEW + ',discard=ignore'})['scsi0'] == 'ocfsdata:32,discard=ignore,aio=native'
    # a disk elsewhere gets nothing of it
    assert made({'scsi1': 'local-lvm:32'})['scsi1'] == 'local-lvm:32'


def test_the_attach_suffix_carries_them_only_with_the_callers_options(domain_row):
    domain_row(guest_trim=True, pause=True)
    vol = 'ocfsdata:101/vm-101-disk-0.qcow2'
    assert A.attach_suffix(CID, vol) == ',aio=native'
    assert A.attach_suffix(CID, vol, options='') == ',aio=native,discard=on,werror=stop,rerror=stop'
    assert A.attach_suffix(CID, vol, options='discard=on,ssd=1') == ',aio=native,werror=stop,rerror=stop'
    assert A.attach_suffix(CID, 'local-lvm:vm-101-disk-0', options='') == ''


def test_the_aio_auto_fix_sets_neither(domain_row):
    domain_row(guest_trim=True, pause=True)
    rows = [{'key': 'scsi0', 'value': 'ocfsdata:101/vm-101-disk-0.qcow2,size=8G'}]
    plan = A.plan_drives(rows, {'ocfsdata'})
    assert [c[2] for c in plan['change']] == ['ocfsdata:101/vm-101-disk-0.qcow2,size=8G,aio=native']


def test_a_table_that_cannot_be_read_still_gives_aio(domain_row, monkeypatch):
    domain_row(pause=True)
    monkeypatch.setattr(A, '_managed_rows', lambda cid: (_ for _ in ()).throw(RuntimeError('locked')))
    assert made({'scsi0': NEW})['scsi0'] == 'ocfsdata:32,aio=native'


# --- the status -------------------------------------------------------------------------------

ON = E.storages_on_mounts(N.STORAGES, ['/mnt/pve/ocfsdata'])


def guests():
    cfg = {101: {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native', 'scsi1': 'ocfschain:101/vm-101-disk-1.qcow2,'
                 'aio=native,discard=on,werror=stop,rerror=stop'},
           102: {'virtio0': 'ocfsdata:102/vm-102-disk-0.qcow2,aio=native,discard=ignore,werror=report'},
           103: {'sata0': 'local-lvm:vm-103-disk-0'}}
    return [{'node': 'node1', 'vmid': v, 'type': 'qemu', 'config': c} for v, c in cfg.items()]


def stores(trim=True):
    return {sid: {'storeid': 'ocfsdata', 'guest_trim': trim} for sid in ON}


def test_disks_without_discard_and_without_an_error_policy_are_counted_with_what_to_fix():
    items, fix = D.disk_option_items(guests(), stores(), True)
    got = {i['code']: (i['storage'], i['count'], i['vmids']) for i in items}
    assert got == {'datastore_disks_without_discard': ('ocfsdata', 1, [101]),
                   'disk_error_policy': ('ocfsdata', 2, [101, 102])}
    assert all(i['severity'] == 'info' for i in items)
    assert fix == {'discard': {101: ['scsi0']}, 'error_policy': {101: ['scsi0'], 102: ['virtio0']}}


def test_without_guest_trim_or_pause_on_error_nothing_is_counted():
    assert D.disk_option_items(guests(), stores(trim=False), False) == ([], {'discard': {}, 'error_policy': {}})


def test_the_status_of_a_managed_domain_carries_them_and_a_discovered_one_not():
    probes = N.domain(pve='9.3.1', fw=N.cluster_fw())
    dom = dict(N.DOMAIN, managed=True, pause_on_error=True,
               datastores=[dict(N.DOMAIN['datastores'][0], guest_trim=True, preallocation='off')])
    res = E.health(dom, probes, storages=N.STORAGES, guests=guests())
    codes = {i['code'] for i in res['items']}
    assert {'datastore_disks_without_discard', 'disk_error_policy'} <= codes
    assert res['views']['ocfs2_datapath']['fixable']['discard'] == {101: ['scsi0']}
    res = E.health(N.DOMAIN, probes, storages=N.STORAGES, guests=guests())
    assert not {'datastore_disks_without_discard', 'disk_error_policy'} & {i['code'] for i in res['items']}


@pytest.mark.parametrize('expected,entry,drift', [
    ('off', 'off', False), ('full', 'full', False), ('metadata', None, False),
    ('off', None, True), ('falloc', 'off', True), ('off', 'full', True),
])
def test_a_storage_set_otherwise_than_its_datastore_is_a_warning(expected, entry, drift):
    storages = [dict(e) for e in N.STORAGES]
    for e in storages:
        if e['storage'] == 'ocfsdata':
            e.pop('preallocation', None)
            if entry:
                e['preallocation'] = entry
    on = E.storages_on_mounts(storages, ['/mnt/pve/ocfsdata'])
    items = D.prealloc_items([{'storeid': 'ocfsdata', 'preallocation': expected}], on)
    assert [(i['code'], i['severity']) for i in items] == ([('storage_preallocation_changed', 'warning')] if drift
                                                          else [])
    if drift:
        assert items[0]['expected'] == expected and items[0]['mode'] == (entry or 'metadata')
