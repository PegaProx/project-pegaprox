"""Every disk PegaProx creates, imports, clones or moves onto an OCFS2 datastore runs with
aio=native (threads next to a cache mode that is not a direct one), whether OCFS2 datastores
are switched on or not: Proxmox VE would give a disk on a dir storage io_uring, which fails on
OCFS2 over multipath once the qcow2 grows.

  create, add disk, a new disk in a config change   the drive string PegaProx sends
  ESXi import, XCP-ng import, cloud image template  the attach of the volume it imported
  clone, disk move, migration onto a storage         Proxmox VE copies the drive options; aio
                                                     is set once the task ended well, and a
                                                     running drive on io_uring is not copied
                                                     onto OCFS2 at all

Which storages are on OCFS2 comes from the database (each managed datastore's storage) and the
status cache (storages a look found on a mount, those of a discovered domain), never from a
login. Elsewhere nothing changes, and a drive that names native or threads keeps it. An
imported volume also gets the guest TRIM and the error policy of its datastore, each only
where the import does not write that key itself. A new VM whose SCSI disks land on OCFS2 gets
VirtIO SCSI single and iothread=1 on those disks where the create chose no controller (a guest
without an iothread stood still as a whole for 73.7 s after a node crash in the lab, with one
only its disk waited); a controller or an iothread the caller names stays.

MK Nov 2026
"""
import types
from unittest.mock import MagicMock

import pytest

import _ocfs2_node as N
from _ocfs2_guests import MP, GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import nodejobs, ocfs2_state
from pegaprox.core.manager import PegaProxManager
from pegaprox.globals import cluster_managers
from test_storage_balancing_members import _Pve, _cycles, _group, _guest, _store, pve, storage  # noqa: F401

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,iothread=1,size=32G'


@pytest.fixture(autouse=True)
def _room(monkeypatch):
    # every datastore has room here: the fill lock (core/ocfs2_fill.py) has tests of its own
    from pegaprox.core import ocfs2_fill
    for name in ('refusal', 'config_refusal', 'clone_refusal', 'drives_refusal', 'migrate_refusal',
                 'snapshot_refusal', 'restore_refusal'):
        monkeypatch.setattr(ocfs2_fill, name, lambda *a, **kw: None)


@pytest.fixture
def rig(db, monkeypatch):
    for name, empty in (('_dirty', {}), ('_follow', []), ('_tasks_seen', {}), ('_looked', {}), ('_fixed', {}),
                        ('_waiting', {}), ('_blocked', {}), ('_guest_locks', {})):
        monkeypatch.setattr(A, name, type(empty)())
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-test'))
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    import pegaprox.utils.audit as audit
    import pegaprox.utils.webhooks as webhooks
    monkeypatch.setattr(audit, 'log_audit', lambda *a, **kw: None)
    monkeypatch.setattr(webhooks, 'notify_lifecycle', lambda *a, **kw: None)
    # this part never asks the switch: it stays off throughout
    assert not ocfs2_state.datastores_enabled()
    seed_domain()
    api = GuestApi()
    yield api
    cluster_managers.pop(CID, None)


class _Manager(PegaProxManager):
    host, api_port, is_connected = '192.0.2.200', 8006, True


def _manager(api):
    m = _Manager.__new__(_Manager)
    m.id, m.api_timeout = CID, 5
    m.logger, m.config = MagicMock(), MagicMock()
    m._no_agent_vms = set()
    m._api_get, m._api_put, m._api_post = api.get, api.put, api.post
    m._with_conntrack_state = lambda a, b: False
    return m


# ---------------------------------------------------------------------------
# which storages are on OCFS2
# ---------------------------------------------------------------------------

def test_a_storage_is_on_ocfs2_by_the_database_and_the_cache_only(rig):
    assert A.on_ocfs2(CID, 'ocfsdata') is True          # the managed datastore's own storage
    assert A.on_ocfs2(CID, 'ocfschain') is False        # below its mount, not seen by a look yet
    assert A.on_ocfs2(CID, 'ocfschain', {'storage': 'ocfschain', 'type': 'dir', 'path': MP + '/chain'}) is True
    assert A.on_ocfs2(CID, 'local-lvm') is False and A.on_ocfs2('other', 'ocfsdata') is False
    cache_domain(rig)
    assert A.on_ocfs2(CID, 'ocfschain') is True
    assert rig.gets == []


def test_a_discovered_domains_storages_count_too(rig):
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    assert A.ocfs2_storages(CID) == set()
    cache_domain(rig, managed=False)
    assert A.ocfs2_storages(CID) == {'ocfsdata', 'ocfschain'}


def test_an_unreadable_database_counts_as_no_ocfs2_and_raises_nothing(rig, monkeypatch):
    import pegaprox.core.db as dbmod
    monkeypatch.setattr(dbmod, 'get_db', lambda: (_ for _ in ()).throw(RuntimeError('locked')))
    assert A.ocfs2_storages(CID) == set()


@pytest.mark.parametrize('config,keys,want', [
    ({'scsi0': 'ocfsdata:32,format=qcow2'}, None, {'scsi0': 'ocfsdata:32,format=qcow2,aio=native'}),
    ({'scsi0': 'ocfsdata:32,cache=writeback'}, None, {'scsi0': 'ocfsdata:32,cache=writeback,aio=threads'}),
    ({'scsi0': 'ocfsdata:32,aio=threads'}, None, {'scsi0': 'ocfsdata:32,aio=threads'}),
    ({'scsi0': 'ocfsdata:32,aio=io_uring'}, None, {'scsi0': 'ocfsdata:32,aio=native'}),
    ({'scsi0': 'local-lvm:32'}, None, {'scsi0': 'local-lvm:32'}),
    ({'scsi0': 'ocfsdata:0,import-from=local:import/a.vmdk'}, None,
     {'scsi0': 'ocfsdata:0,import-from=local:import/a.vmdk,aio=native'}),
    # a drive that names an existing volume is the user's to change, not a disk PegaProx makes
    ({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'}, None,
     {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=32G'}),
    ({'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2'}, {'scsi0'}, {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native'}),
    ({'efidisk0': 'ocfsdata:1,efitype=4m', 'tpmstate0': 'ocfsdata:1,version=v2.0', 'ide2': 'ocfsdata:iso/a.iso,media=cdrom',
      'net0': 'virtio,bridge=vmbr0'}, None,
     {'efidisk0': 'ocfsdata:1,efitype=4m', 'tpmstate0': 'ocfsdata:1,version=v2.0', 'ide2': 'ocfsdata:iso/a.iso,media=cdrom',
      'net0': 'virtio,bridge=vmbr0'}),
], ids=['new', 'writeback', 'threads-kept', 'io_uring-replaced', 'elsewhere', 'import-from', 'existing',
        'attach', 'no-aio-drives'])
def test_the_config_helper(rig, config, keys, want):
    A.native_on_ocfs2(CID, config, keys)
    assert config == want


# ---------------------------------------------------------------------------
# the drive strings PegaProx sends
# ---------------------------------------------------------------------------

VM = {'vmid': 150, 'name': 'a', 'cores': 1, 'sockets': 1, 'memory': 512, 'disk_size': '16', 'bios': 'ovmf'}


def test_create_puts_aio_on_every_disk_on_ocfs2_and_nothing_elsewhere(rig):
    m = _manager(rig)
    res = m.create_vm('node1', dict(VM, storage='ocfsdata', disk_format='qcow2', additional_disks=[
        {'type': 'scsi', 'storage': 'local-lvm', 'size': '4', 'discard': False, 'iothread': False},
        {'type': 'virtio', 'storage': 'ocfsdata', 'size': '4', 'cache': 'writeback', 'discard': False}]))
    assert res['success'] is True
    (path, data), = rig.posts
    assert path == '/nodes/node1/qemu'
    assert data['scsihw'] == 'virtio-scsi-single'
    assert data['scsi0'] == 'ocfsdata:16,format=qcow2,aio=native,iothread=1'
    assert data['scsi1'] == 'local-lvm:4'
    # VirtIO Block takes its IO thread as in PVE's dialog
    assert data['virtio1'] == 'ocfsdata:4,cache=writeback,iothread=1,aio=threads'
    assert data['efidisk0'] == 'ocfsdata:1,efitype=4m'


@pytest.mark.parametrize('off', [False, 0, 'false', 'off'])
def test_an_iothread_the_create_turned_off_stays_off_on_ocfs2(rig, off):
    """MK Dec 2026 - the builder leaves an iothread that is off out, and the OCFS2 helper gave a
    SCSI disk there without the option one: the request said off, the disk got iothread=1."""
    m = _manager(rig)
    res = m.create_vm('node1', dict(VM, storage='ocfsdata', disk_format='qcow2', disk_iothread=off,
                                    additional_disks=[{'type': 'scsi', 'storage': 'ocfsdata', 'size': '4',
                                                       'discard': False, 'iothread': off},
                                                      {'type': 'scsi', 'storage': 'ocfsdata', 'size': '4',
                                                       'discard': False}]))
    assert res['success'] is True, res
    data = rig.posts[0][1]
    assert data['scsihw'] == 'virtio-scsi-single'
    assert data['scsi0'] == 'ocfsdata:16,format=qcow2,iothread=0,aio=native'
    assert data['scsi1'] == 'ocfsdata:4,iothread=0,aio=native'
    # a disk whose request said nothing of it gets the default there
    assert data['scsi2'] == 'ocfsdata:4,aio=native,iothread=1'


def test_add_disk_keeps_an_iothread_turned_off_off_on_ocfs2(rig):
    rig.add(153, config={'scsihw': 'virtio-scsi-single', 'scsi0': DISK.format(v=153)})
    m = _manager(rig)
    res = m.add_disk('node1', 153, 'qemu', {'disk_id': 'scsi1', 'storage': 'ocfsdata', 'size': 8,
                                            'iothread': False})
    assert res['success'] is True, res
    assert rig.guests[153]['config']['scsi1'] == 'ocfsdata:8,iothread=0,aio=native'
    # elsewhere an off option stays left out, as before
    res = m.add_disk('node1', 153, 'qemu', {'disk_id': 'scsi2', 'storage': 'local-lvm', 'size': 8,
                                            'iothread': False})
    assert rig.guests[153]['config']['scsi2'] == 'local-lvm:8'


def test_create_on_another_storage_is_sent_as_before(rig):
    m = _manager(rig)
    m.create_vm('node1', dict(VM, storage='local-lvm', bios='seabios'))
    assert rig.posts[0][1]['scsi0'] == 'local-lvm:16' and rig.posts[0][1]['scsihw'] == 'virtio-scsi-pci'


@pytest.mark.parametrize('chosen,thread', [('virtio-scsi-pci', ''), ('lsi', ''), ('virtio-scsi-single', ',iothread=1')])
def test_a_controller_the_create_names_stays(rig, chosen, thread):
    # VirtIO SCSI single chosen in the dialog: its SCSI disks on OCFS2 get the iothread as well,
    # which Proxmox VE would ignore on the other controllers
    m = _manager(rig)
    m.create_vm('node1', dict(VM, storage='ocfsdata', disk_format='qcow2', bios='seabios', scsihw=chosen))
    data = rig.posts[0][1]
    assert data['scsihw'] == chosen and data['scsi0'] == 'ocfsdata:16,format=qcow2,aio=native' + thread


@pytest.mark.parametrize('config,want_hw,want', [
    # the main disk on VirtIO Block: no SCSI disk on OCFS2, the controller is not touched
    ({'virtio0': 'ocfsdata:16'}, None, {'virtio0': 'ocfsdata:16,aio=native'}),
    # a SCSI disk there with no controller in the config at all (Proxmox VE would take LSI)
    ({'scsi0': 'ocfsdata:16'}, 'virtio-scsi-single', {'scsi0': 'ocfsdata:16,aio=native,iothread=1'}),
    # an iothread the caller wrote, on or off, stays as it is
    ({'scsihw': 'virtio-scsi-pci', 'scsi0': 'ocfsdata:16,iothread=0', 'scsi1': 'ocfsdata:8,iothread=1'},
     'virtio-scsi-single', {'scsi0': 'ocfsdata:16,iothread=0,aio=native', 'scsi1': 'ocfsdata:8,iothread=1,aio=native'}),
    # only the SCSI disks on OCFS2 get one
    ({'scsihw': 'virtio-scsi-pci', 'scsi0': 'ocfsdata:16', 'scsi1': 'local-lvm:8'}, 'virtio-scsi-single',
     {'scsi0': 'ocfsdata:16,aio=native,iothread=1', 'scsi1': 'local-lvm:8'}),
], ids=['virtio-blk', 'no-controller', 'iothread-named', 'scsi-elsewhere'])
def test_a_create_without_a_controller_gets_virtio_scsi_single_with_iothreads(rig, config, want_hw, want):
    got = dict(config)
    changed = A.native_on_ocfs2(CID, got, controller=True)
    assert got.pop('scsihw', None) == want_hw and got == want
    assert ('scsihw' in changed) == (want_hw is not None)
    # an attach of volumes PegaProx imported keeps its controller
    got = dict(config)
    A.native_on_ocfs2(CID, got, keys={k for k in config if k != 'scsihw'}, controller=True)
    assert got.get('scsihw') == config.get('scsihw')


@pytest.mark.parametrize('storage,cache,want', [
    ('ocfsdata', '', 'ocfsdata:8,iothread=1,aio=native'),
    ('ocfsdata', 'writethrough', 'ocfsdata:8,cache=writethrough,iothread=1,aio=threads'),
    ('local-lvm', '', 'local-lvm:8,iothread=1'),
])
def test_add_disk(rig, storage, cache, want):
    rig.add(151, config={'scsi0': DISK.format(v=151)})
    m = _manager(rig)
    res = m.add_disk('node1', 151, 'qemu', {'disk_id': 'scsi1', 'storage': storage, 'size': 8, 'cache': cache,
                                            'iothread': True})
    assert res['success'] is True, res
    assert rig.guests[151]['config']['scsi1'] == want


def test_a_config_change_gives_a_new_disk_aio_and_leaves_what_the_user_wrote(rig):
    rig.add(152, config={'scsi0': DISK.format(v=152)})
    m = _manager(rig)
    res = m.update_vm_config('node1', 152, 'qemu', {
        'scsi1': 'ocfsdata:8', 'scsi0': DISK.format(v=152) + ',aio=io_uring', 'scsi2': 'ocfsdata:4,aio=threads'})
    assert res['success'] is True
    cfg = rig.guests[152]['config']
    assert cfg['scsi1'] == 'ocfsdata:8,aio=native'
    assert cfg['scsi2'] == 'ocfsdata:4,aio=threads'
    # the rewrite of an existing drive is sent as written; the auto-fix reads the guest next
    assert cfg['scsi0'] == DISK.format(v=152) + ',aio=io_uring'
    assert A._dirty[CID] == {152: 'config'}


# ---------------------------------------------------------------------------
# imports
# ---------------------------------------------------------------------------

def _v2p_task(**cfg):
    import pegaprox.core.v2p as v2p
    return v2p.V2PMigrationTask('t1', 'vw1', 'vm-42', CID, 'node1', 'ocfsdata',
                                config={'disk_iothread': False, 'disk_discard': 'ignore', **cfg})


@pytest.mark.parametrize('cfg,vol,want', [
    ({}, 'ocfsdata:150/vm-150-disk-0.qcow2', ',aio=native'),
    ({'disk_cache': 'writeback'}, 'ocfsdata:150/vm-150-disk-0.qcow2', ',cache=writeback,aio=threads'),
    ({'aio_mode': 'threads'}, 'ocfsdata:150/vm-150-disk-0.qcow2', ',aio=threads'),
    ({'aio_mode': 'io_uring'}, 'ocfsdata:150/vm-150-disk-0.qcow2', ',aio=native'),
    ({}, 'local-lvm:vm-150-disk-0', ''),
    ({'aio_mode': 'io_uring'}, 'local-lvm:vm-150-disk-0', ',aio=io_uring'),
    ({'disk_cache': 'directsync'}, None, ',cache=directsync'),
])
def test_an_esxi_import_attaches_with_aio_on_ocfs2(rig, cfg, vol, want):
    assert _v2p_task(**cfg)._disk_attach_opts(vol=vol) == want


def _trim_and_pause():
    ocfs2_state.update_datastore(CID, 'ocfsdata', guest_trim=True)
    ocfs2_state.update_domain(N.CLUSTER, CID, pause_on_error=True)


POLICY = ',discard=on,werror=stop,rerror=stop'


@pytest.mark.parametrize('cfg,vol,want', [
    ({}, 'ocfsdata:150/vm-150-disk-0.qcow2', ',aio=native' + POLICY),
    # a key the import writes itself is not named twice
    ({'disk_discard': 'on'}, 'ocfsdata:150/vm-150-disk-0.qcow2', ',discard=on,aio=native,werror=stop,rerror=stop'),
    ({'aio_mode': 'threads'}, 'ocfsdata:150/vm-150-disk-0.qcow2', ',aio=threads' + POLICY),
    ({'aio_mode': 'native', 'disk_cache': 'writeback'}, 'ocfsdata:150/vm-150-disk-0.qcow2',
     ',cache=writeback,aio=native' + POLICY),
    ({}, 'local-lvm:vm-150-disk-0', ''),
    ({'aio_mode': 'threads'}, 'local-lvm:vm-150-disk-0', ',aio=threads'),
])
def test_an_esxi_import_takes_the_trim_and_error_policy_of_its_datastore(rig, cfg, vol, want):
    _trim_and_pause()
    assert _v2p_task(**cfg)._disk_attach_opts(vol=vol) == want


def test_the_two_stage_boot_attaches_with_aio_on_ocfs2(rig, monkeypatch):
    import pegaprox.core.v2p_twostage as ts
    sent = []
    monkeypatch.setattr(ts, '_qm', lambda mgr, task, args, timeout=60: sent.append(args) or (0, ''))
    task = _v2p_task()
    task.proxmox_vmid = 150
    ts._attach(None, task, 'sata', 'ocfsdata:150/vm-150-disk-0.qcow2')
    ts._attach(None, task, 'sata', 'local-lvm:vm-150-disk-0')
    assert sent == ['set 150 --sata0 ocfsdata:150/vm-150-disk-0.qcow2,aio=native --boot order=sata0',
                    'set 150 --sata0 local-lvm:vm-150-disk-0 --boot order=sata0']


@pytest.mark.parametrize('policy', ['', POLICY])
def test_an_xcpng_import_attaches_with_aio_on_ocfs2(rig, policy):
    import pegaprox.core.xhm as xhm
    if policy:
        _trim_and_pause()
    sent = []
    mgr = types.SimpleNamespace(host='192.0.2.200', api_port=8006,
                                _api_put=lambda url, data=None, **kw: sent.append(data) or
                                types.SimpleNamespace(status_code=200))
    task = types.SimpleNamespace(target_node='node1', target_cluster=CID, log=lambda *a: None,
                                 set_phase=lambda *a: None)
    vols = [{'index': 0, 'vol_id': 'ocfsdata:200/vm-200-disk-0.raw'}, {'index': 1, 'vol_id': 'local-lvm:vm-200-disk-1'}]
    assert xhm._attach_pve_volumes(mgr, task, 200, vols) is True
    assert sent == [{'scsi0': 'ocfsdata:200/vm-200-disk-0.raw,aio=native' + policy},
                    {'scsi1': 'local-lvm:vm-200-disk-1'}]


@pytest.mark.parametrize('policy', ['', POLICY])
def test_a_cloud_image_template_attaches_with_aio_on_ocfs2(rig, monkeypatch, policy):
    import pegaprox.api.templates_lib as tpl
    import pegaprox.utils.url_security as us
    from tests.conftest import QCOW2_HEAD_OD, make_fake_manager

    if policy:
        _trim_and_pause()
    cmds = []

    class Out:
        channel = types.SimpleNamespace(recv_exit_status=lambda: 0)

        def __init__(self, text=''):
            self.text = text

    def exec_command(cmd, **kw):
        cmds.append(cmd)
        return None, Out(QCOW2_HEAD_OD if cmd.startswith('od ') else ''), Out()

    ssh = types.SimpleNamespace(exec_command=exec_command, close=lambda: None)
    mgr = make_fake_manager(CID)
    mgr._ssh_connect.return_value = ssh
    mgr._get_node_ip.return_value = '10.0.0.5'
    monkeypatch.setitem(tpl.cluster_managers, CID, mgr)
    monkeypatch.setattr(tpl, '_update_dep', lambda *a, **kw: None)
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    monkeypatch.setattr(us, 'sanitize_outbound_url', lambda url, **kw: url)
    # Proxmox VE lists its storages: local-lvm is none below an OCFS2 mount
    monkeypatch.setattr(H, 'pve_list', lambda m, path, timeout=None: [dict(e) for e in N.STORAGES]
                        if path == '/storage' else None)
    tpl._run_deploy('d1', CID, 'node1', 'debian-13', 'ocfsdata', 9101, 'tpl-debian-13')
    tpl._run_deploy('d2', CID, 'node1', 'debian-13', 'local-lvm', 9102, 'tpl-debian-13')
    sets = [c for c in cmds if c.startswith('qm set')]
    assert f'--scsi0 ocfsdata:vm-9101-disk-0,aio=native{policy} ' in sets[0]
    assert '--scsi0 local-lvm:vm-9102-disk-0 ' in sets[1]



@pytest.mark.parametrize('storage, out, vol', [
    # a directory storage names the volume <vmid>/vm-<vmid>-disk-0.<format>
    ('ocfsdata', "transferred 2.0 GiB of 2.0 GiB (100.00%)\nSuccessfully imported disk as 'unused0:ocfsdata:9101/vm-9101-disk-0.qcow2'",
     'ocfsdata:9101/vm-9101-disk-0.qcow2'),
    ('local-lvm', "Successfully imported disk as 'unused0:local-lvm:vm-9101-disk-0'", 'local-lvm:vm-9101-disk-0'),
    # a disk of another VM or on another storage is not taken
    ('ocfsdata', "Successfully imported disk as 'unused0:ocfsdata:9100/vm-9100-disk-0.qcow2'", 'ocfsdata:vm-9101-disk-0'),
    ('ocfsdata', "Successfully imported disk as 'unused0:other:9101/vm-9101-disk-0.qcow2'", 'ocfsdata:vm-9101-disk-0'),
    ('ocfsdata', "Successfully imported disk as 'unused0:ocfsdata:9101/vm-9101-disk-0.qcow2;x'", 'ocfsdata:vm-9101-disk-0'),
    ('ocfsdata', '', 'ocfsdata:vm-9101-disk-0'),
])
def test_the_template_attaches_the_volume_importdisk_named(storage, out, vol):
    import pegaprox.api.templates_lib as tpl
    assert tpl._imported_volume(out, storage, 9101) == vol


def test_a_template_on_a_directory_storage_attaches_the_volume_it_got(rig, monkeypatch):
    import pegaprox.api.templates_lib as tpl
    import pegaprox.utils.url_security as us
    from tests.conftest import QCOW2_HEAD_OD, make_fake_manager

    cmds = []

    class Out:
        channel = types.SimpleNamespace(recv_exit_status=lambda: 0)

        def __init__(self, text=''):
            self.text = text

    def exec_command(cmd, **kw):
        cmds.append(cmd)
        said = "Successfully imported disk as 'unused0:ocfsdata:9103/vm-9103-disk-0.qcow2'" \
            if cmd.startswith('qm importdisk') else QCOW2_HEAD_OD if cmd.startswith('od ') else ''
        return None, Out(said), Out()

    mgr = make_fake_manager(CID)
    mgr._ssh_connect.return_value = types.SimpleNamespace(exec_command=exec_command, close=lambda: None)
    mgr._get_node_ip.return_value = '10.0.0.5'
    monkeypatch.setitem(tpl.cluster_managers, CID, mgr)
    monkeypatch.setattr(tpl, '_update_dep', lambda *a, **kw: None)
    monkeypatch.setattr(tpl, '_read_capped', lambda f: f.text)
    monkeypatch.setattr(us, 'sanitize_outbound_url', lambda url, **kw: url)
    tpl._run_deploy('d3', CID, 'node1', 'debian-13', 'ocfsdata', 9103, 'tpl-debian-13')
    sets = [c for c in cmds if c.startswith('qm set')]
    assert '--scsi0 ocfsdata:9103/vm-9103-disk-0.qcow2,aio=native ' in sets[0]

# ---------------------------------------------------------------------------
# what Proxmox VE copies: clone, disk move, migration
# ---------------------------------------------------------------------------

def _end(api, upid, ok=True):
    api.task_status[upid] = {'status': 'stopped', 'exitstatus': 'OK' if ok else 'clone failed'}


def test_a_clone_gets_aio_once_its_task_ended_well(rig):
    rig.add(160, config={'scsi0': DISK.format(v=160), 'scsi1': 'local-lvm:vm-160-disk-1'})
    m = _manager(rig)
    res = m.clone_vm('node1', 160, 'qemu', 161, name='copy', target_storage='ocfsdata')
    upid = res['data']
    assert [f['vmid'] for f in A._follow] == [161]
    assert rig.posts[-1][1]['format'] == 'qcow2' and rig.posts[-1][1]['storage'] == 'ocfsdata'
    cluster_managers[CID] = rig.manager()
    A.run_once()
    assert rig.puts == []                       # still running
    # what PVE made of it: the drive options of the source, a new volume
    rig.add(161, config={'scsi0': DISK.format(v=161), 'scsi1': 'ocfsdata:161/vm-161-disk-1.qcow2'})
    _end(rig, upid)
    A.run_once()
    assert rig.guests[161]['config'] == {'scsi0': DISK.format(v=161) + ',aio=native',
                                         'scsi1': 'ocfsdata:161/vm-161-disk-1.qcow2,aio=native'}
    assert A._follow == []
    A.run_once()
    assert len(rig.puts) == 1


def test_a_failed_clone_and_a_cluster_without_ocfs2_are_not_followed(rig):
    rig.add(160, config={'scsi0': DISK.format(v=160)})
    m = _manager(rig)
    upid = m.clone_vm('node1', 160, 'qemu', 161)['data']
    rig.add(161, config={'scsi0': DISK.format(v=161)})
    _end(rig, upid, ok=False)
    cluster_managers[CID] = rig.manager()
    A.run_once()
    assert rig.puts == [] and A._follow == []
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    m.clone_vm('node1', 160, 'qemu', 162)
    assert A._follow == []


def test_a_disk_moved_onto_ocfs2_gets_aio_once_moved(rig):
    rig.add(170, config={'scsi0': 'local-lvm:vm-170-disk-0,iothread=1,size=8G', 'scsi1': 'local-lvm:vm-170-disk-1'})
    m = _manager(rig)
    res = m.move_disk('node1', 170, 'qemu', 'scsi0', 'ocfsdata')
    assert res['success'] is True
    # qcow2 asked for: PVE would keep the raw of LVM, a disk that takes no snapshot there
    assert rig.posts == [('/nodes/node1/qemu/170/move_disk',
                          {'disk': 'scsi0', 'storage': 'ocfsdata', 'delete': 1, 'format': 'qcow2'})]
    rig.guests[170]['config']['scsi0'] = 'ocfsdata:170/vm-170-disk-0.qcow2,iothread=1,size=8G'
    rig.guests[170]['config']['scsi1'] = 'ocfsdata:170/vm-170-disk-1.qcow2'
    _end(rig, res['task'])
    cluster_managers[CID] = rig.manager()
    A.run_once()
    # the moved disk only; the other one is the user's or the auto-fix's
    assert rig.guests[170]['config']['scsi0'] == 'ocfsdata:170/vm-170-disk-0.qcow2,iothread=1,size=8G,aio=native'
    assert rig.guests[170]['config']['scsi1'] == 'ocfsdata:170/vm-170-disk-1.qcow2'


@pytest.mark.parametrize('aio,moved', [('', False), (',aio=io_uring', False), (',aio=native', True)])
def test_a_running_drive_on_io_uring_is_not_moved_onto_ocfs2(rig, aio, moved):
    rig.add(171, status='running', config={'scsi0': f'local-lvm:vm-171-disk-0,size=8G{aio}'})
    res = _manager(rig).move_disk('node1', 171, 'qemu', 'scsi0', 'ocfsdata')
    assert res['success'] is moved
    assert bool(rig.posts) is moved
    if not moved:
        assert 'io_uring' in res['error'] and 'stopped' in res['error']


def test_a_move_elsewhere_reads_nothing_extra_and_follows_nothing(rig):
    rig.add(172, status='running', config={'scsi0': 'local-lvm:vm-172-disk-0'})
    assert _manager(rig).move_disk('node1', 172, 'qemu', 'scsi0', 'thick')['success'] is True
    assert rig.gets == [] and A._follow == []
    assert 'format' not in rig.posts[-1][1]


def test_a_clone_elsewhere_or_a_linked_one_keeps_the_format_proxmox_picks(rig):
    rig.add(163, config={'scsi0': DISK.format(v=163)})
    m = _manager(rig)
    m.clone_vm('node1', 163, 'qemu', 164, target_storage='thick')
    m.clone_vm('node1', 163, 'qemu', 165)
    m.clone_vm('node1', 163, 'qemu', 166, full=False, target_storage='ocfsdata')
    assert [p[1].get('format') for p in rig.posts[-3:]] == [None, None, None]


@pytest.mark.parametrize('read', ['status/current', 'config?current=1'])
def test_a_running_vm_that_cannot_be_read_is_not_moved_onto_ocfs2(rig, read):
    rig.add(173, status='running', config={'scsi0': 'local-lvm:vm-173-disk-0'})
    rig.fail.add(f'/nodes/node1/qemu/173/{read}')
    res = _manager(rig).move_disk('node1', 173, 'qemu', 'scsi0', 'ocfsdata')
    assert res['success'] is False and rig.posts == []
    assert ('state of VM 173' if read.startswith('status') else 'config of VM 173') in res['error']


def test_follow_takes_only_a_task_id_and_a_vm_id(rig):
    assert A.follow(CID, 'not-a-upid', 100) is False
    assert A.follow(CID, 'UPID:node 1:1:2:3:qmclone:100:root@pam:', 100) is False
    assert A.follow(CID, 'UPID:node1:1:2:3:qmclone:100:root@pam:', 'x') is False
    assert A.follow(CID, 'UPID:node1:1:2:3:qmclone:100:root@pam:', 100, ['scsi0', 'net0', 'scsi0']) is True
    assert [(f['node'], f['drives']) for f in A._follow] == [('node1', ['scsi0'])]


def test_a_migration_onto_ocfs2_follows_the_disks_it_copies(rig):
    rig.add(180, config={'scsi0': 'local-lvm:vm-180-disk-0', 'scsi1': DISK.format(v=180)})
    m = _manager(rig)
    res = m.migrate_vm_manual('node1', 180, 'qemu', 'node2', online=False, options={'targetstorage': 'ocfsdata'})
    assert res['success'] is True
    assert [(f['vmid'], f['drives']) for f in A._follow] == [(180, ['scsi0'])]


def test_a_live_migration_onto_ocfs2_is_refused_when_the_storages_cannot_be_read(rig):
    rig.add(182, status='running', config={'scsi0': 'local-lvm:vm-182-disk-0,aio=native'})
    rig.fail.add('/storage')
    res = _manager(rig).migrate_vm_manual('node1', 182, 'qemu', 'node2', online=True,
                                          options={'targetstorage': 'ocfsdata'})
    assert res['success'] is False and 'storages could not be read' in res['error'] and rig.posts == []


def test_a_live_migration_of_a_drive_on_io_uring_onto_ocfs2_is_refused(rig):
    rig.add(181, status='running', config={'scsi0': 'local-lvm:vm-181-disk-0', 'scsi1': 'shared:vm-181-disk-1'})
    m = _manager(rig)
    res = m.migrate_vm_manual('node1', 181, 'qemu', 'node2', online=True, options={'targetstorage': 'ocfsdata'})
    assert res['success'] is False and 'scsi0' in res['error'] and 'scsi1' not in res['error']
    assert rig.posts == []
    # the same on a storage that is no OCFS2 goes as before
    assert m.migrate_vm_manual('node1', 181, 'qemu', 'node2', online=True,
                               options={'targetstorage': 'thick'})['success'] is True


def test_the_storage_balancing_move_refuses_and_follows_the_same(api, seed, rig, monkeypatch):
    import pegaprox.api.storage as storage
    from pegaprox.core.cache import APIRateLimiter
    monkeypatch.setattr(storage, '_api_rate_limiter', APIRateLimiter(calls_per_second=1000, burst_limit=1000))
    rig.add(190, status='running', config={'scsi0': 'local-lvm:vm-190-disk-0'})
    rig.add(191, status='stopped', config={'scsi0': 'local-lvm:vm-191-disk-0'})
    m = api.make_fake_manager(cluster_id=CID)
    m.is_connected, m.host, m.api_port = True, '192.0.2.200', 8006
    m.config.name = CID
    m._create_session.return_value.get.side_effect = rig.get
    m._create_session.return_value.post.side_effect = rig.post
    m._api_get.side_effect = rig.get
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('aio-admin', role='admin'))

    def move(vmid):
        return admin.post(f'/api/clusters/{CID}/storage-balancing/migrate',
                          json={'vmid': vmid, 'disk': 'scsi0', 'target': 'ocfsdata'})
    r = move(190)
    assert r.status_code == 409 and 'io_uring' in r.get_json()['error']
    assert rig.posts == []
    r = move(191)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert [(f['vmid'], f['drives']) for f in A._follow] == [(191, ['scsi0'])]


def test_the_automatic_balance_skips_a_running_drive_on_io_uring_and_follows_a_moved_one(rig, pve, storage,
                                                                                          monkeypatch):
    monkeypatch.setattr(A, 'ocfs2_storages', lambda cid, storages=None: {'half'})
    configs = {100: {'scsi0': 'full:vm-100-disk-0,size=8G'}, 101: {'scsi0': 'full:vm-101-disk-0,size=4G'}}
    fake = pve(_Pve({'n1': [_store('full', 90), _store('half', 50)]},
                    guests=[_guest(100), _guest(101, status='stopped')], configs=configs,
                    status={100: {'status': 'running'}, 101: {'status': 'stopped'}}),
               [_group(['full', 'half'], auto_balance=True)])
    cluster_managers[CID]._api_get.side_effect = lambda url, **kw: fake.get(url.replace('?current=1', ''), **kw)
    _cycles(monkeypatch, storage, n=2)
    assert fake.posts == [('/nodes/n1/qemu/101/move_disk', {'disk': 'scsi0', 'storage': 'half', 'delete': 1})]
    assert [(f['vmid'], f['drives']) for f in A._follow] == [(101, ['scsi0'])]
