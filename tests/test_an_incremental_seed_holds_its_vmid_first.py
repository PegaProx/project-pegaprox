"""A rebuilding incremental replication run writes no disk of the target VMID before it
holds that VMID.

The run checked the target VMID once, seeded every disk as vm-<tgt>-disk-N and created the
replica last. For the whole copy the VMID was nobody's: a guest that took it meanwhile, of
another tenant too, lost its disk to the seed (`rbd snap purge; rbd rm` of the name, or
`zfs recv -F`) and then the create was refused. A rebuild now seeds under the job's own
names, creates the replica without disks (PVE refusing it is the proof), and only then
renames the seeds to the disk names and attaches them. A seed never removes or replaces a
vm-* name, not in a delta run either.

The target's storage is a stand-in that runs the rbd / zfs commands the run sends; the byte
relay copies between the stand-ins. MK Jan 2027
"""
import re
import shlex

import paramiko
import pytest

import pegaprox.api.vms as vms
import pegaprox.core.incremental_repl as incr
import pegaprox.globals as ppglobals
from test_xcincr_replica_tag import OURS, FakeMgr, _R

JOB = 'job1'


class _Out:
    def __init__(self, text):
        self.text = text

    def read(self):
        return self.text.encode()


class _Store:
    """A pool (rbd) or a parent dataset (zfs) of a node: {name: {'data': ..., 'snaps': set()}}."""

    def __init__(self, kind, where, images=None):
        self.kind, self.where, self.images, self.cmds = kind, where, dict(images or {}), []

    def _name(self, ref):
        ref = ref.split('@', 1)[0]
        assert ref.startswith(self.where + '/'), ref
        return ref[len(self.where) + 1:]

    def exec_command(self, cmd, timeout=None):
        self.cmds.append(cmd)
        return None, _Out(self._run(cmd)), _Out('')

    def _run(self, cmd):
        w = shlex.split(cmd.split(' 2>', 1)[0].split(' >/dev/null', 1)[0].split(';', 1)[0])
        if w[:2] == ['pvesm', 'config']:
            return ''
        rc = None
        if w[:3] == ['rbd', 'snap', 'ls']:
            img = self.images.get(self._name(w[-1]))
            return '\n'.join(sorted(img['snaps'])) if img else ''
        if w[:4] == ['zfs', 'list', '-t', 'snapshot']:
            img = self.images.get(self._name(w[-1]))
            return 'YES' if img and w[-1].split('@', 1)[1] in img['snaps'] else 'NO'
        if w[:2] == ['rbd', 'info'] or w[:3] == ['zfs', 'list', '-H']:
            return 'YES' if self._name(w[-1]) in self.images else 'NO'
        if w[:3] == ['rbd', 'snap', 'create']:
            self.images[self._name(w[3])]['snaps'].add(w[3].split('@', 1)[1])
            return ''
        if w[:3] == ['rbd', 'snap', 'purge']:
            name = self._name(w[3])
            if 'rbd rm' in cmd:
                rc = 0 if self.images.pop(name, None) is not None else 2
        elif w[:2] in (['rbd', 'mv'], ['zfs', 'rename']):
            old, new = self._name(w[2]), self._name(w[3])
            rc = 17 if new in self.images or old not in self.images else 0
            if rc == 0:
                self.images[new] = self.images.pop(old)
        elif w[:3] == ['zfs', 'destroy', '-r']:
            rc = 0 if self.images.pop(self._name(w[3]), None) is not None else 1
        if 'XCINCR_RC' in cmd:
            return f"XCINCR_RC={0 if rc is None else rc}"
        return ''


class _Target(FakeMgr):
    """The target cluster: a create of a VMID somebody holds is refused, as PVE does."""

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.deletes, self.put_status = [], 200

    def _api_post(self, url, data=None, **kw):
        self.posts.append((url, data))
        if url.endswith(f'/nodes/{self.node}/qemu') and int(data['vmid']) in self.vms_here:
            return _R(500, None)
        if url.endswith(f'/nodes/{self.node}/qemu'):
            self.vms_here.append(int(data['vmid']))
        return _R(200, 'UPID:task')

    def _api_put(self, url, data=None, **kw):
        self.puts.append((url, data))
        return _R(self.put_status)

    def _api_delete(self, url, params=None, **kw):
        self.deletes.append(url)
        vmid = int(url.rsplit('/', 1)[-1])
        if vmid in self.vms_here:
            self.vms_here.remove(vmid)
        return _R(200, 'UPID:delete')


@pytest.fixture
def lab(db, monkeypatch):
    seen = {'status': [], 'cleanup': [], 'during_copy': []}
    monkeypatch.setattr(vms, '_wait_for_task', lambda *a, **k: (True, 'OK'))
    monkeypatch.setattr(vms, '_update_repl_status', lambda _db, job_id, status, error='':
                        seen['status'].append((status, error)))
    monkeypatch.setattr(vms, '_cleanup_snapshot', lambda mgr, node, vmid, vt, snap:
                        seen['cleanup'].append((mgr.node, snap)))
    monkeypatch.setattr(vms, '_capture_vm_identity', lambda *a, **k: {})
    monkeypatch.setattr(vms, '_restore_vm_identity', lambda *a, **k: None)
    monkeypatch.setattr(vms, '_tag_as_replica', lambda *a, **k: (True, ''))
    monkeypatch.setattr(incr, 'rbd_prune_snapshots', lambda *a, **k: None)
    monkeypatch.setattr(incr, 'zfs_prune_snapshots', lambda *a, **k: None)

    def go(kind='rbd', target_vms=(), images=None, last_snapshot='', during_copy=None, put_status=200,
           source_cfg=None):
        where = 'far' if kind == 'rbd' else 'rpool/data'
        stype = 'rbd' if kind == 'rbd' else 'zfspool'
        tgt_store = _Store(kind, where, images)
        src_store = _Store(kind, 'fast' if kind == 'rbd' else 'tank',
                           {'vm-100-disk-0': {'data': 'SOURCE DISK', 'snaps': set()},
                            'vm-100-disk-1': {'data': 'SOURCE DISK', 'snaps': set()}})
        cfg = source_cfg or {'name': 'web', 'scsi0': 'fast:vm-100-disk-0,size=8G',
                             'scsi1': 'fast:vm-100-disk-1,size=1G', 'boot': 'order=scsi0', 'protection': 1}
        src = FakeMgr('192.0.2.1', 's1', [100], {'fast': stype}, {100: cfg})
        tgt = _Target('192.0.2.2', 't1', list(target_vms), {'far': stype}, {100: {'name': 'web', 'tags': OURS}})
        tgt.put_status = put_status
        src._ssh_connect = lambda ip, **kw: src_store
        tgt._ssh_connect = lambda ip, **kw: tgt_store
        monkeypatch.setitem(ppglobals.cluster_managers, 'src', src)
        monkeypatch.setitem(ppglobals.cluster_managers, 'tgt', tgt)
        monkeypatch.setattr(vms, '_xcincr_rbd_pool', lambda ssh, storage: ssh.where)
        monkeypatch.setattr(vms, '_xcincr_zfs_pool', lambda ssh, storage: ssh.where)
        real_exists = incr.rbd_snap_exists
        monkeypatch.setattr(incr, 'rbd_snap_exists', lambda ssh, pool, image, snap, **k:
                            True if ssh is src_store else real_exists(ssh, pool, image, snap))
        real_zexists = incr.zfs_snap_exists
        monkeypatch.setattr(incr, 'zfs_snap_exists', lambda ssh, ds, snap, **k:
                            True if ssh is src_store else real_zexists(ssh, ds, snap))

        def relay(src_ssh, src_cmd, tgt_ssh, tgt_cmd, **kw):
            seen['during_copy'].append([u for u, _ in tgt.posts if u.endswith('/qemu')])
            if during_copy:
                during_copy(tgt, tgt_store)
            name = tgt_store._name(shlex.split(tgt_cmd)[-1])
            if ' import - ' in tgt_cmd or ' recv ' in tgt_cmd:
                if name in tgt_store.images and '-F' not in tgt_cmd:
                    return {'ok': False, 'bytes': 0, 'error': 'destination exists'}
                snap = re.search(r'@(\S+)', src_cmd).group(1).strip("'")
                tgt_store.images[name] = {'data': 'SOURCE DISK', 'snaps': {snap} if kind != 'rbd' else set()}
            return {'ok': True, 'bytes': 11}
        monkeypatch.setattr(incr, '_relay_pipe', relay)
        db.execute("INSERT OR REPLACE INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, "
                   "last_snapshot) VALUES (?, 'src', 'tgt', 100, ?)", (JOB, last_snapshot))
        job = {'id': JOB, 'vmid': 100, 'vm_type': 'qemu', 'source_cluster': 'src', 'target_cluster': 'tgt',
               'target_storage': 'far', 'target_node': 't1', 'target_vmid': 100,
               'last_snapshot': last_snapshot, 'mode': 'incremental'}
        assert vms._execute_replication_incremental(job) is True
        return tgt, tgt_store, seen
    return go


def _drops_a_guest_disk(cmds):
    return [c for c in cmds if 'vm-100-' in c and (' rm ' in c or 'snap purge' in c or 'recv -F' in c
                                                   or 'destroy' in c)]


def _alice_takes_the_vmid(tgt, store):
    """While the first disk is copied, another tenant's new guest gets VMID 100 and a disk
    of the name the second seed goes to."""
    if 100 not in tgt.vms_here:
        tgt.vms_here.append(100)
        store.images['vm-100-disk-1'] = {'data': 'ALICE PAYROLL', 'snaps': set()}


@pytest.mark.parametrize('kind', ['rbd', 'zfs'])
def test_a_guest_that_takes_the_vmid_during_the_copy_keeps_its_disk(lab, kind):
    tgt, store, seen = lab(kind, during_copy=_alice_takes_the_vmid)

    assert store.images['vm-100-disk-1']['data'] == 'ALICE PAYROLL'
    assert _drops_a_guest_disk(store.cmds) == []
    (status, error), = seen['status']
    assert status == 'error' and 'nothing was written' in error
    assert list(store.images) == ['vm-100-disk-1']
    # the seed was the job's own, and it is gone again; so is the run's snapshot on the source
    assert not [n for n in store.images if n.startswith('xcincr-seed-')]
    assert any(c[0] == 's1' and c[1].startswith('xcincr-') for c in seen['cleanup'])
    assert tgt.puts == [] and tgt.deletes == []


@pytest.mark.parametrize('kind', ['rbd', 'zfs'])
def test_a_rebuild_makes_the_replica_first_and_then_gives_it_the_disks(lab, kind):
    tgt, store, seen = lab(kind)

    assert seen['status'] == [('ok', '')]
    # nothing of the VMID existed while the disks were copied
    assert seen['during_copy'] == [[], []]
    (url, create), = [(u, d) for u, d in tgt.posts if u.endswith('/qemu')]
    assert create['vmid'] == 100 and vms._job_tag(JOB) in create['tags']
    assert not {'scsi0', 'scsi1', 'boot', 'protection'} & set(create)
    assert sorted(store.images) == ['vm-100-disk-0', 'vm-100-disk-1']
    (url, attach), = tgt.puts
    assert url.endswith('/qemu/100/config')
    assert attach == {'scsi0': 'far:vm-100-disk-0,size=8G', 'scsi1': 'far:vm-100-disk-1,size=1G',
                      'boot': 'order=scsi0', 'protection': 1}
    assert _drops_a_guest_disk(store.cmds) == []


def test_a_protected_source_whose_attach_fails_is_replicated_the_next_time(lab, db):
    tgt, store, seen = lab(put_status=500)

    (status, error), = seen['status']
    assert status == 'error' and 'could not be attached' in error
    # the shell this run made is gone, and so are its disks
    assert len(tgt.deletes) == 1 and 100 not in tgt.vms_here and store.images == {}

    tgt, store, seen = lab()
    assert seen['status'][-1] == ('ok', '')
    assert sorted(store.images) == ['vm-100-disk-0', 'vm-100-disk-1']


def _the_link_drops_in_the_second_disk(tgt, store):
    """The first seed is there and part of the second when the session to the source ends:
    the copy raises instead of answering."""
    if any(n.startswith('xcincr-seed-') for n in store.images):
        store.images[vms._xcincr_staging_name(JOB, 'scsi1')] = {'data': 'HALF', 'snaps': set()}
        raise paramiko.SSHException('SSH session not active')


@pytest.mark.parametrize('kind', ['rbd', 'zfs'])
def test_a_rebuild_that_breaks_off_leaves_no_seed_behind(lab, kind):
    tgt, store, seen = lab(kind, during_copy=_the_link_drops_in_the_second_disk)

    (status, error), = seen['status']
    assert status == 'error' and 'SSH session not active' in error
    # neither the whole seed nor the half one keeps its place on the target storage
    assert store.images == {}
    assert [u for u, _ in tgt.posts if u.endswith('/qemu')] == [] and tgt.puts == []
    assert _drops_a_guest_disk(store.cmds) == []


def test_a_delta_run_removes_no_disk_that_lacks_the_base(lab, db):
    base = 'xcincr-job1-1000'
    tgt, store, seen = lab(target_vms=(100,), last_snapshot=base,
                           images={'vm-100-disk-0': {'data': 'REPLICA', 'snaps': {base}},
                                   'vm-100-disk-1': {'data': 'REPLICA', 'snaps': set()}})

    assert store.images['vm-100-disk-0']['data'] == 'REPLICA'
    assert _drops_a_guest_disk(store.cmds) == []
    (status, error), = seen['status']
    assert status == 'error' and 'not removed' in error
    # the next run seeds the replica anew, under the job's own names
    assert db.conn.execute("SELECT last_snapshot FROM cross_cluster_replications WHERE id = ?",
                           (JOB,)).fetchone()[0] == ''


class _Ssh:
    def __init__(self, store):
        self.store = store

    def exec_command(self, cmd, timeout=None):
        return self.store.exec_command(cmd, timeout)


@pytest.mark.parametrize('kind', ['rbd', 'zfs'])
def test_a_seed_never_replaces_a_vm_disk(kind, monkeypatch):
    where = 'far' if kind == 'rbd' else 'rpool/data'
    store = _Store(kind, where, {'vm-100-disk-0': {'data': 'SOMEONE', 'snaps': set()}})
    src = _Store(kind, 'fast', {'vm-100-disk-0': {'data': 'X', 'snaps': {'s1'}}})
    monkeypatch.setattr(incr, '_relay_pipe', lambda *a, **k: pytest.fail('nothing is copied'))
    if kind == 'rbd':
        res = incr.rbd_replicate_disk(src, store, 'fast', 'vm-100-disk-0', where, 'vm-100-disk-0', 's1')
    else:
        res = incr.zfs_replicate_dataset(src, store, 'fast/vm-100-disk-0', f'{where}/vm-100-disk-0', 's1')
    assert res['ok'] is False and res['reseed'] is True
    assert store.images['vm-100-disk-0']['data'] == 'SOMEONE'
    assert _drops_a_guest_disk(store.cmds) == []


def test_a_run_drops_only_its_own_names():
    store = _Store('rbd', 'far', {'vm-100-disk-0': {'data': 'A', 'snaps': set()},
                                  'xcincr-seed-job1-scsi0': {'data': 'B', 'snaps': set()}})
    assert incr.remove_staged(store, 'rbd', 'far', 'vm-100-disk-0')[0] is False
    assert incr.remove_staged(store, 'rbd', 'far', 'xcincr-seed-job1-scsi0') == (True, None)
    assert list(store.images) == ['vm-100-disk-0']
    # and a rename does not write over a name somebody holds
    store.images['xcincr-seed-job1-scsi0'] = {'data': 'B', 'snaps': set()}
    ok, err = incr.rename_staged(store, 'rbd', 'far', 'xcincr-seed-job1-scsi0', 'vm-100-disk-0')
    assert ok is False and store.images['vm-100-disk-0']['data'] == 'A'
