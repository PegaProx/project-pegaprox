"""A guest out of and into Incus for a move across hypervisors (core/incus_transfer.py): the
spec a plan reads, the temporary backup an export reads (deleted on every exit), and the
import of a VM disk or a CT root file system through the steps of import_backup.

On the lab fake with real tarballs (tests/_incus_fake_xhm.py, as Incus 7.0.2 writes and
reads them), each member spooling to its backups volume (read over REST). MK Dec 2026 (#542,
phase 4a)
"""
import hashlib
import io
import tarfile
import threading
import time

import pytest

from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager, wait_for  # noqa: F401
from _incus_env import lab_fake
from pegaprox.core import incus_backups, incus_tarball as tb, incus_transfer as tr
from pegaprox.core.incus_backups import import_busy
from pegaprox.core.incus_policy import Caller
from pegaprox.core.incus_transfer import CtTree, VmDisk

CID = 'inc0xfer4'
ADMIN = Caller('admin', 'root', CID)
USER = Caller('user', 'ursula', CID)
MIB = 1 << 20
MOVE = 'xhm-0a1b2c3d'
IMPORT = '/1.0/instances'


@pytest.fixture
def lab(tmp_path):
    with lab_fake(incus3='Online') as fake:
        fake.workdir = str(tmp_path / 'fake')
        fake.real_backups = True
        for member in fake.members:
            fake.set_spool(member, backups_volume='local/backups')
        yield fake


@pytest.fixture
def mgr(db, lab):
    lab.listen_as('incus-2')
    m = manager(lab, cid=CID)
    yield m
    m.stop()


def _stopped(lab, mgr, name):
    from _incus_fake import _set_status
    _set_status(lab.instance(name), 'Stopped', lab.now())
    assert mgr.refresh_cache(force=True)


def _vmid(mgr, name, project='default'):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r.get('project', 'default') == project)


def _read_all(reader):
    h, n = hashlib.sha256(), 0
    while True:
        piece = reader.read(1 << 16)
        if not piece:
            return h.hexdigest(), n
        h.update(piece)
        n += len(piece)


def _vm_spec(size, **kw):
    spec = {'cpus': 1, 'memory_mib': 384, 'secureboot': False, 'csm': False, 'arch': 'x86_64',
            'disks': [{'id': 'root', 'root': True, 'size_bytes': size}], 'nics': [{'id': 'eth0', 'network': 'incusbr0'}]}
    spec.update(kw)
    return spec


class _Disk(io.BytesIO):
    """A disk read as the dd of a node gives it; reads counts the calls."""

    def __init__(self, data, after=None, stop=None):
        super().__init__(data)
        self.reads, self.after, self.stop = 0, after, stop

    def read(self, n=-1):
        self.reads += 1
        if self.stop is not None and self.tell() >= self.stop:
            return b''
        if self.after is not None and self.reads == 2:
            self.after()
        return super().read(n)


def _uploads(lab):
    return [c for c in lab.calls if c.method == 'POST' and c.path == IMPORT]


# -- the spec ------------------------------------------------------------------------------

def test_the_spec_of_a_vm_and_a_ct_says_what_a_plan_needs(mgr, lab):
    vm = mgr.xhm_guest_spec(_vmid(mgr, 'vm1'), 'qemu')
    assert (vm['type'], vm['name'], vm['project'], vm['member'], vm['arch']) == ('qemu', 'vm1', 'default', 'incus-2',
                                                                                 'x86_64')
    assert (vm['memory_mib'], vm['secureboot'], vm['csm'], vm['status']) == (384, False, False, 'running')
    assert vm['uuid'] == lab.instance('vm1')['config']['volatile.uuid']
    assert [d['id'] for d in vm['disks'] if d['root']] == ['root']
    assert all(not d['source'].startswith(('cloud-init:', 'agent:')) for d in vm['disks'])
    ct = mgr.xhm_guest_spec(_vmid(mgr, 'alp1'), 'lxc')
    assert ct['type'] == 'lxc' and ct['privileged'] is False and ct['idmap_shifted'] is False
    assert sorted(n['id'] for n in ct['nics']) == ['eth0', 'eth1'] and ct['profiles'] == ['default', 'extra-nic']


def test_a_spec_that_was_not_read_is_unread_and_never_an_empty_guest(mgr, lab):
    gone = mgr.xhm_guest_spec(99999, 'qemu')
    assert getattr(gone, 'unavailable', False) and gone.status == 404 and not gone
    wrong = mgr.xhm_guest_spec(_vmid(mgr, 'vm1'), 'lxc')
    assert getattr(wrong, 'unavailable', False) and wrong.status in (400, 404)
    mgr._client, saved = None, mgr._client
    try:
        off = mgr.xhm_guest_spec(_vmid(mgr, 'vm1'), 'qemu')
    finally:
        mgr._client = saved
    assert getattr(off, 'unavailable', False) and off.offline


# -- out of Incus --------------------------------------------------------------------------

def test_the_export_reads_the_disk_of_a_temp_backup_and_deletes_it_at_the_end(mgr, lab):
    lab.set_disk('vm1', size=2 * MIB + 3, seed=b'vm1')
    _stopped(lab, mgr, 'vm1')
    lab.clear_calls()
    exp = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert isinstance(exp, tr.TempExport), exp
    with exp:
        assert exp.index['type'] == 'virtual-machine' and exp.index['name'] == 'vm1'
        size, disk = exp.root_disk()
        assert size == 2 * MIB + 3
        assert _read_all(disk) == (lab.instance('vm1')['_content'].sha256(), size)
        assert list(lab.instance('vm1')['_backups']) == [MOVE]
    [post] = [c for c in lab.calls if c.method == 'POST' and c.path == '/1.0/instances/vm1/backups']
    body = post.json
    assert (body['name'], body['compression_algorithm'], body['instance_only'], body['optimized_storage']) == (
        MOVE, 'gzip', True, False)
    from pegaprox.core.incus_guests import _epoch
    assert abs(_epoch(body['expires_at']) - time.time() - 6 * 3600) < 120
    assert lab.instance('vm1')['_backups'] == {} and exp.left is None
    assert incus_backups.exports_running() == 0


def test_a_temp_backup_whose_create_was_not_known_goes_once_incus_made_it(mgr, lab, monkeypatch):
    """Its answer lost and nothing seen: the move refuses, and the backup Incus makes all the same
    stayed until it expired, where the next move of the guest met it."""
    monkeypatch.setattr(tr, 'LATE_STEP', 0.05, raising=False)
    lab.set_disk('vm1', size=MIB, seed=b'vm1')
    _stopped(lab, mgr, 'vm1')
    real, made = mgr.backup_vm, []

    def unknown(*args, **kw):
        made.append(real(*args, **kw)['task'])
        return {'success': False, 'http_status': 504, 'code': 'INCUS_BACKUP_UNKNOWN',
                'error': f'Incus did not answer the backup of VM 100 and no backup {MOVE} is seen'}
    monkeypatch.setattr(mgr, 'backup_vm', unknown)
    lab.plan_operation(hold=True)
    r = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert r['success'] is False and r['code'] == 'INCUS_BACKUP_UNKNOWN', r
    # its create still runs: nothing races the write of its tarball
    time.sleep(0.3)
    assert lab.operations[made[0]].status_code < 200 and [c for c in lab.calls if c.method == 'DELETE'] == []
    lab.finish_operation(made[0])
    assert wait_for(lambda: lab.instance('vm1')['_backups'] == {}, timeout=15)
    assert len([c for c in lab.calls if c.method == 'POST' and c.path == '/1.0/instances/vm1/backups']) == 1


def test_the_late_cleanup_looks_as_long_as_the_backup_lives():
    """It stopped looking after an hour, where a create may take six and the backup lives six."""
    assert tr.LATE_WAIT >= tr.XHM_EXPIRY


def test_the_late_cleanup_deletes_nothing_while_the_operations_cannot_be_read(mgr, lab, monkeypatch):
    """An operation list that was not read was taken for one with no create running."""
    from pegaprox.core.incus_client import IncusError
    monkeypatch.setattr(tr, 'LATE_STEP', 0.05)
    lab.set_disk('vm1', size=MIB, seed=b'vm1')
    _stopped(lab, mgr, 'vm1')
    real, made, blind = mgr.backup_vm, [], [False]

    def unknown(*args, **kw):
        made.append(real(*args, **kw)['task'])
        return {'success': False, 'http_status': 504, 'code': 'INCUS_BACKUP_UNKNOWN', 'error': 'not known'}
    monkeypatch.setattr(mgr, 'backup_vm', unknown)
    real_get = mgr._client.get

    def get(path, **kw):
        if blind[0] and path == '/1.0/operations':
            raise IncusError('database is locked', status=500)
        return real_get(path, **kw)
    monkeypatch.setattr(mgr._client, 'get', get)
    lab.plan_operation(hold=True)
    r = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert r['code'] == 'INCUS_BACKUP_UNKNOWN', r
    blind[0] = True
    lab.finish_operation(made[0])
    assert wait_for(lambda: MOVE in lab.instance('vm1')['_backups'], timeout=5)
    time.sleep(0.5)
    assert MOVE in lab.instance('vm1')['_backups'] and [c for c in lab.calls if c.method == 'DELETE'] == []
    blind[0] = False
    assert wait_for(lambda: lab.instance('vm1')['_backups'] == {}, timeout=15)


def test_the_late_cleanup_reads_the_operations_once_a_round(mgr, lab, monkeypatch):
    """A first read of the list to check it came, then a second one inside the lookup that
    failed, and that None let a backup be deleted while its create still ran."""
    from pegaprox.core.incus_client import IncusError
    monkeypatch.setattr(tr, 'LATE_STEP', 0.05)
    lab.set_disk('vm1', size=MIB, seed=b'vm1')
    _stopped(lab, mgr, 'vm1')
    real, made = mgr.backup_vm, []

    def unknown(*args, **kw):
        made.append(real(*args, **kw)['task'])
        return {'success': False, 'http_status': 504, 'code': 'INCUS_BACKUP_UNKNOWN', 'error': 'not known'}
    monkeypatch.setattr(mgr, 'backup_vm', unknown)
    real_get, reads = mgr._client.get, []

    def get(path, **kw):
        if path == '/1.0/operations' and made:
            reads.append(1)
            if len(reads) % 2 == 0:
                raise IncusError('database is locked', status=500)
        if path == f'/1.0/instances/vm1/backups/{MOVE}' and made:
            # Incus lists a backup while it is being written
            return {'name': MOVE}
        return real_get(path, **kw)
    monkeypatch.setattr(mgr._client, 'get', get)
    lab.plan_operation(hold=True)
    r = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert r['code'] == 'INCUS_BACKUP_UNKNOWN', r
    assert wait_for(lambda: len(reads) >= 6, timeout=5)
    assert lab.operations[made[0]].status_code < 200
    assert [c for c in lab.calls if c.method == 'DELETE'] == []
    lab.finish_operation(made[0])
    assert wait_for(lambda: [c for c in lab.calls if c.method == 'DELETE'], timeout=15)


def _boom(exp):
    raise RuntimeError('the move broke')


def _cut(exp):
    _size, disk = exp.root_disk()
    _read_all(disk)


@pytest.mark.parametrize('how', ['raises', 'cut stream'])
def test_the_temp_backup_goes_on_every_exit(mgr, lab, how):
    lab.set_disk('vm1', size=4 * MIB, seed=b'vm1')
    _stopped(lab, mgr, 'vm1')
    if how == 'cut stream':
        lab.cut_next_export()
    exp = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert isinstance(exp, tr.TempExport), exp
    with pytest.raises(Exception) as e:
        with exp:
            (_boom if how == 'raises' else _cut)(exp)
    if how == 'cut stream':
        assert getattr(e.value, 'code', '') in ('INCUS_STREAM_SHORT', 'INCUS_UNREACHABLE'), e.value
    assert lab.instance('vm1')['_backups'] == {}
    assert incus_backups.exports_running() == 0


def test_an_export_that_cannot_be_read_deletes_its_backup_before_it_answers(mgr, lab, monkeypatch):
    lab.set_disk('vm1', size=MIB, seed=b'vm1')
    _stopped(lab, mgr, 'vm1')

    def refuses(stream, cap=None):
        raise tb.TarballError('The backup tarball does not begin with backup/index.yaml')
    monkeypatch.setattr(tb, 'read', refuses)
    r = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert r['success'] is False and r['code'] == tb.REFUSED, r
    assert lab.instance('vm1')['_backups'] == {} and incus_backups.exports_running() == 0


def test_the_rootfs_of_a_ct_comes_with_the_ids_of_its_namespace(mgr, lab):
    _stopped(lab, mgr, 'alp1')
    with mgr.xhm_export(_vmid(mgr, 'alp1'), 'lxc', caller=ADMIN, name=MOVE) as exp:
        got = {}
        for info, data in exp.rootfs():
            got[info.name] = (info.uid, info.gid, info.linkname, data.read() if info.isreg() else b'')
    assert got['etc/shadow'][:2] == (0, 42) and got['var/lib/systemd/network'][:2] == (998, 998)
    assert got['etc/hostname'][3] == b'alp1\n' and got['etc/alternatives/awk'][2] == '/usr/bin/mawk'
    assert lab.instance('alp1')['_backups'] == {}


@pytest.mark.parametrize('caller,code', [(None, 'INCUS_NO_CALLER'), (USER, 'INCUS_ADMIN_ONLY'),
                                         (Caller('admin', 'root', 'inc0other'), 'INCUS_NO_CALLER')])
def test_only_an_admin_of_this_cluster_exports_and_imports_and_nothing_is_sent_before(mgr, lab, caller, code):
    _stopped(lab, mgr, 'vm1')
    lab.clear_calls()
    r = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=caller, name=MOVE)
    assert (r['http_status'], r['code']) == (403, code)
    disk = _Disk(bytes(MIB))
    r = mgr.xhm_import(VmDisk(MIB, disk), name='vm9', project='default', member='incus-2', pool='local',
                       vm_type='qemu', spec=_vm_spec(MIB), caller=caller, xhm_id='0a1b2c3d')
    assert (r['http_status'], r['code']) == (403, code)
    assert disk.reads == 0 and [c for c in lab.calls if c.method != 'GET'] == []


def test_a_running_guest_and_an_old_incus_are_refused_before_any_backup(mgr, lab):
    lab.clear_calls()
    r = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert (r['http_status'], r['code']) == (409, 'XHM_SOURCE_RUNNING')
    _stopped(lab, mgr, 'vm1')
    mgr.server['environment']['server_version'] = '6.21.0'
    r = mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN, name=MOVE)
    assert (r['http_status'], r['code']) == (409, 'XHM_INCUS_TOO_OLD')
    r = mgr.xhm_import(VmDisk(MIB, _Disk(bytes(MIB))), name='vm9', project='default', member='incus-2', pool='local',
                       vm_type='qemu', spec=_vm_spec(MIB), caller=ADMIN, xhm_id='0a1b2c3d')
    assert r['code'] == 'XHM_INCUS_TOO_OLD'
    assert [c for c in lab.calls if c.method != 'GET'] == []


# -- into Incus ----------------------------------------------------------------------------

def _import(mgr, source, name='vm9', vm_type='qemu', spec=None, **kw):
    return mgr.xhm_import(source, name=name, project=kw.pop('project', 'default'), member=kw.pop('member', 'incus-2'),
                          pool='local', vm_type=vm_type, spec=spec if spec is not None else _vm_spec(source.size),
                          caller=kw.pop('caller', ADMIN), xhm_id=kw.pop('xhm_id', '0a1b2c3d'), **kw)


def test_a_vm_disk_sent_raw_lands_on_the_member_asked_for_with_a_uuid_of_its_own(mgr, lab):
    data = hashlib.sha256(b'disk').digest() * (MIB // 16)
    r = _import(mgr, VmDisk(len(data), _Disk(data)))
    assert r['success'], r
    inst = lab.instance('vm9')
    assert (r['node'], inst['location'], r['pool']) == ('incus-2', 'incus-2', 'local')
    assert r['uuid'] == inst['config']['volatile.uuid'] and r['vmid'] == _vmid(mgr, 'vm9')
    assert inst['_content'].sha256() == hashlib.sha256(data).hexdigest()
    assert inst['config']['security.secureboot'] == 'false' and inst['profiles'] == []
    [up] = _uploads(lab)
    assert up.headers['X-Incus-name'] == 'vm9' and up.body[257:262] == b'ustar'
    assert not import_busy(CID) and mgr._bk_held() == {}


def test_a_guest_made_anew_under_the_name_after_the_import_settled_is_no_success(mgr, lab, monkeypatch):
    """The vmid of the settled import and the uuid read after it named two guests, and the
    answer was a success."""
    import uuid as _uuid
    real = mgr._xfer_wait

    def settled_then_replaced(upid, wait, **kw):
        row = real(upid, wait, **kw)
        if kw.get('settled'):
            lab.instance('vm9')['config']['volatile.uuid'] = str(_uuid.uuid4())
        return row
    monkeypatch.setattr(mgr, '_xfer_wait', settled_then_replaced)
    data = bytes(MIB)
    r = _import(mgr, VmDisk(len(data), _Disk(data)))
    assert r['success'] is False and r['code'] == 'INCUS_IMPORT_UNKNOWN', r
    assert 'not the guest the import made' in r['error']


def test_a_vm_disk_goes_gzip_through_a_spool_where_the_host_has_room_and_raw_where_not(mgr, lab, tmp_path, monkeypatch):
    data = bytes(3 * MIB) + b'\x01' * 4096
    scratch = tmp_path / 'scratch'
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 64 << 30)
    try:
        r = _import(mgr, VmDisk(len(data), _Disk(data), scratch=str(scratch)))
        assert r['success'], r
        [up] = _uploads(lab)
        assert up.body[:2] == b'\x1f\x8b' and int(up.headers['Content-Length']) < len(data) // 10
        assert lab.instance('vm9')['_content'].sha256() == hashlib.sha256(data).hexdigest()
        # the spool is gone; the directory (and its mark) goes with the run of the move
        assert [p.name for p in scratch.iterdir()] == [tb.SCRATCH_MARK]
        monkeypatch.setattr(tb, 'free_bytes', lambda path: 1 << 20)
        lab.clear_calls()
        r = _import(mgr, VmDisk(len(data), _Disk(data), scratch=str(scratch)), name='vm8', xhm_id='0a1b2c3e')
        assert r['success'], r
        [up] = _uploads(lab)
        assert up.body[257:262] == b'ustar' and int(up.headers['Content-Length']) > len(data)
    finally:
        # the run of the move drops it, and with it the mark and its locked descriptor
        tb.drop_scratch(str(scratch))


def _rootfs_tar():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode='w', format=tarfile.GNU_FORMAT) as tw:
        for name, kind, data, gid in [('./', 'dir', b'', 0), ('./etc', 'dir', b'', 0),
                                      ('./etc/hostname', 'file', b'ct9\n', 0), ('./etc/shadow', 'file', b's', 42),
                                      ('./bin', 'symlink', b'usr/bin', 0)]:
            ti = tarfile.TarInfo(name)
            ti.gid = gid
            if kind == 'dir':
                ti.type, ti.mode = tarfile.DIRTYPE, 0o755
                tw.addfile(ti)
            elif kind == 'symlink':
                ti.type, ti.linkname = tarfile.SYMTYPE, data.decode()
                tw.addfile(ti)
            else:
                ti.size = len(data)
                tw.addfile(ti, io.BytesIO(data))
    buf.seek(0)
    return buf


def test_a_ct_rootfs_is_spooled_gzip_and_lands_with_its_ids(mgr, lab, tmp_path):
    scratch = tmp_path / 'scratch'
    spec = {'memory_mib': 256, 'arch': 'x86_64', 'nics': [{'id': 'eth0', 'network': 'incusbr0'}]}
    r = _import(mgr, CtTree(tb.tree(_rootfs_tar()), str(scratch)), name='ct9', vm_type='lxc', spec=spec)
    assert r['success'], r
    got = {e['name']: e for e in lab.instance('ct9')['_content']}
    assert got['etc/shadow']['gid'] == 42 and got['etc/hostname']['data'] == b'ct9\n'
    assert got['bin']['link'] == 'usr/bin'
    [up] = _uploads(lab)
    assert up.body[:2] == b'\x1f\x8b'
    assert [p.name for p in scratch.iterdir()] == [tb.SCRATCH_MARK]
    assert tb.drop_scratch(str(scratch)) is None and not scratch.exists()


def test_past_the_cap_nothing_of_the_disk_is_read(mgr, lab, monkeypatch):
    monkeypatch.setenv('PEGAPROX_INCUS_XHM_MAX_GB', '0.001')
    disk = _Disk(bytes(2 * MIB))
    r = _import(mgr, VmDisk(2 * MIB, disk))
    assert (r['http_status'], r['code']) == (413, 'INCUS_IMPORT_TOO_LARGE')
    assert disk.reads == 0 and _uploads(lab) == []


def test_a_disk_that_breaks_off_makes_no_guest_and_holds_nothing(mgr, lab):
    disk = _Disk(bytes(4 * MIB), stop=MIB)
    r = _import(mgr, VmDisk(4 * MIB, disk))
    assert r['success'] is False and r['code'] == 'INCUS_UPLOAD_SHORT', r
    assert ('default', 'vm9') not in lab.instances
    assert not import_busy(CID) and mgr._bk_held() == {}
    r = _import(mgr, VmDisk(MIB, _Disk(bytes(MIB))))
    assert r['success'], r


def test_a_cancel_during_the_upload_makes_no_guest(mgr, lab):
    cancel = threading.Event()
    disk = _Disk(bytes(8 * MIB), after=cancel.set)
    r = _import(mgr, VmDisk(8 * MIB, disk), cancel=cancel)
    assert r['success'] is False and r['code'] == 'XHM_CANCELLED', r
    assert ('default', 'vm9') not in lab.instances and not import_busy(CID)


def test_a_cancel_once_the_upload_went_out_deletes_the_guest_it_made(mgr, lab):
    cancel = threading.Event()

    def progress(stage, done, total):
        if done == total:
            cancel.set()
    r = _import(mgr, VmDisk(MIB, _Disk(bytes(MIB))), cancel=cancel, progress=progress)
    assert r['success'] is False and r['code'] == 'XHM_CANCELLED' and r['left'] is None, r
    assert 'deleted again' in r['error']
    assert wait_for(lambda: ('default', 'vm9') not in lab.instances)


def test_a_guest_the_checks_refuse_is_deleted_and_the_move_fails(mgr, lab, monkeypatch):
    monkeypatch.setattr(type(mgr), '_bk_twin', lambda self, client, uid, project, name: 'it has the uuid of default/vm1')
    r = _import(mgr, VmDisk(MIB, _Disk(bytes(MIB))))
    assert r['success'] is False and r['code'] == 'INCUS_IMPORT_REFUSED' and 'uuid of default/vm1' in r['error'], r
    assert ('default', 'vm9') not in lab.instances


def test_a_lost_answer_of_the_upload_is_read_back_and_never_sent_again(mgr, lab):
    lab.fail(IMPORT, kind='lost', method='POST', exact=True)
    r = _import(mgr, VmDisk(MIB, _Disk(bytes(MIB))))
    assert r['success'], r
    assert len(_uploads(lab)) == 1 and lab.instance('vm9')['config']['volatile.uuid'] == r['uuid']


def test_a_name_in_use_and_a_bad_spec_are_refused_before_the_disk_is_read(mgr, lab):
    disk = _Disk(bytes(MIB))
    r = _import(mgr, VmDisk(MIB, disk), name='vm1')
    assert (r['http_status'], r['code']) == (409, 'INCUS_NAME_TAKEN')
    r = _import(mgr, VmDisk(MIB, disk), spec=_vm_spec(MIB, disks=[{'id': 'root', 'root': True},
                                                                   {'id': 'scsi1', 'root': False}]))
    assert r['code'] == 'XHM_DISKS_REFUSED' and 'scsi1' in r['error']
    r = _import(mgr, CtTree([], None), vm_type='lxc', spec={})
    assert r['http_status'] == 400
    assert disk.reads == 0 and _uploads(lab) == []


@pytest.mark.parametrize('compression,sent', [('none', 'none'), ('gzip', 'gzip'), (None, None)])
def test_a_backup_asks_for_the_compression_it_is_given_and_else_leaves_it_to_the_cluster(mgr, lab, compression, sent):
    lab.clear_calls()
    r = mgr.backup_vm(None, _vmid(mgr, 'web1'), 'lxc', caller=ADMIN, compression=compression)
    assert r['success'], r
    [post] = [c for c in lab.calls if c.method == 'POST' and c.path == '/1.0/instances/web1/backups']
    assert post.json.get('compression_algorithm', None) == sent and ('compression_algorithm' in post.json) is bool(sent)


def test_a_compression_incus_would_not_take_is_refused_before_anything_is_sent(mgr, lab):
    lab.clear_calls()
    r = mgr.backup_vm(None, _vmid(mgr, 'web1'), 'lxc', caller=ADMIN, compression='zstd')
    assert (r['http_status'], r['field']) == (400, 'compression')
    assert [c for c in lab.calls if c.method != 'GET'] == []


# -- fix round ------------------------------------------------------------------------------

def test_a_vm_spools_only_into_a_scratch_directory_of_its_own(mgr, lab, tmp_path, monkeypatch):
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 64 << 30)
    scratch = tmp_path / 'xhm-scratch'
    scratch.mkdir(mode=0o755)          # made by someone else, readable for all
    disk = _Disk(bytes(MIB))
    r = _import(mgr, VmDisk(MIB, disk, scratch=str(scratch)))
    assert r['success'] is False and r['code'] == 'XHM_SPOOL_FAILED' and 'could not be made' in r['error'], r
    assert disk.reads == 0 and _uploads(lab) == [] and list(scratch.iterdir()) == []
    assert not import_busy(CID) and mgr._bk_held() == {}


def test_a_ct_import_reads_the_room_where_incus_spools_before_its_root_file_system(mgr, lab, tmp_path):
    lab.set_spool('incus-2', backups_volume='')       # the room is the member's root file system: over SSH
    pulled = []

    def entries():
        pulled.append(True)
        yield from tb.tree(_rootfs_tar())
    spec = {'memory_mib': 256, 'arch': 'x86_64', 'nics': [{'id': 'eth0', 'network': 'incusbr0'}]}
    r = _import(mgr, CtTree(entries(), str(tmp_path / 'scratch')), name='ct9', vm_type='lxc', spec=spec)
    assert (r['http_status'], r['code']) == (409, 'INCUS_SPOOL_UNCHECKED'), r
    assert pulled == [] and _uploads(lab) == []
    assert not import_busy(CID) and mgr._bk_held() == {}


def test_a_cancel_while_incus_makes_the_backup_reads_nothing_of_it_and_deletes_it(mgr, lab):
    lab.set_disk('vm1', size=MIB, seed=b'vm1')
    _stopped(lab, mgr, 'vm1')
    lab.plan_operation(hold=True)
    lab.clear_calls()
    cancel, out = threading.Event(), {}
    t = threading.Thread(target=lambda: out.update(r=mgr.xhm_export(_vmid(mgr, 'vm1'), 'qemu', caller=ADMIN,
                                                                     name=MOVE, cancel=cancel)))
    t.start()
    assert wait_for(lambda: any(o.plan.hold for o in list(lab.operations.values())))
    cancel.set()
    op = next(i for i, o in list(lab.operations.items()) if o.plan.hold)
    lab.finish_operation(op)
    t.join(30)
    r = out['r']
    assert isinstance(r, dict) and r['code'] == 'XHM_CANCELLED' and 'deleted unread' in r['error'], r
    assert [c.path for c in lab.calls if c.method == 'GET' and c.path.endswith('/export')] == []
    assert lab.instance('vm1')['_backups'] == {} and incus_backups.exports_running() == 0


def test_the_writes_of_a_move_job_name_the_user_who_started_it(mgr, lab):
    from pegaprox.core.incus_guests import _requester, acting_for
    out = {}

    def job():
        out['outside'] = _requester()
        with acting_for('alice', '198.51.100.7'):
            out['r'] = mgr.backup_vm(None, _vmid(mgr, 'web1'), 'lxc', caller=ADMIN)
        out['after'] = _requester()
    t = threading.Thread(target=job)
    t.start()
    t.join(30)
    assert out['r']['success'] and out['r']['task'], out
    row = mgr._ops[out['r']['task']]
    assert (row['pegaprox_user'], row['_ip']) == ('alice', '198.51.100.7')
    assert out['outside'] == out['after'] == (None, None)
