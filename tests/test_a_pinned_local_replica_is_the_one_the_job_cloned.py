"""A local replication job with a target VM ID replaces only the guest it cloned there itself.

The run of a pinned job deleted the guest on its target ID once the name (repl-<src>-<node>) or
the job's tag (xcrepl-job-<id>) said it was the job's replica. Both are guest config that
vm.config may write: one who may only configure a guest that sits on the ID of a job could tag
it and have the next run delete it, disks and all. The job keeps the VM ID it cloned its
replica to now (replica_vmid). A guest on the pinned ID is replaced only when that is its ID,
and still only when it is named or tagged as the replica; removing the job with delete_target
holds to the same. A database from before takes the ID for a pinned local job that went
through and whose replica was not refused since; any other job starts without one.

MK Dec 2026
"""
import re
from unittest.mock import MagicMock

import pytest

import pegaprox.api.vms as vms
import pegaprox.globals as ppglobals
from test_a_clone_or_a_local_replica_without_a_vm_id_keeps_to_the_tenant_range import _Cluster


@pytest.fixture(autouse=True)
def _no_wait(monkeypatch):
    monkeypatch.setattr(vms, '_wait_for_task', lambda *a, **k: (True, 'OK'))


# --- the guest on the pinned ID ---------------------------------------------------------------

@pytest.mark.parametrize('name, tags, made', [
    ('protected-vm', 'xcrepl-job-j1', None),          # tagged by one who may only configure it
    ('web', 'pegaprox-replica;xcrepl-job-j1', None),   # renamed to the source as well
    ('repl-100-n2', '', None),                         # the old replica name, written by hand
    ('web', 'pegaprox-replica;xcrepl-job-j1', 1003),   # the job's replica is on another ID
], ids=['tagged', 'tagged-and-renamed', 'old-name', 'other-id'])
def test_a_guest_the_job_did_not_clone_there_stays(name, tags, made):
    mgr = _Cluster(name, tags)
    ok, why = vms._free_local_target_vmid(mgr, 1002, 100, 'qemu', 'n2', 'j1', made)
    assert not ok and 'which this job did not create' in why, why
    assert mgr.deletes == []


@pytest.mark.parametrize('name, tags', [('web', 'pegaprox-replica;xcrepl-job-j1'), ('repl-100-n2', '')],
                         ids=['tag', 'old-name'])
def test_the_replica_the_job_cloned_there_is_replaced(name, tags):
    mgr = _Cluster(name, tags)
    assert vms._free_local_target_vmid(mgr, 1002, 100, 'qemu', 'n2', 'j1', '1002') == (True, '')
    assert mgr.deletes == ['/nodes/n2/qemu/1002']


def test_a_guest_the_job_cloned_but_renamed_and_untagged_stays():
    mgr = _Cluster('prod', 'mine')
    ok, why = vms._free_local_target_vmid(mgr, 1002, 100, 'qemu', 'n2', 'j1', 1002)
    assert not ok and 'is not a replica of VM 100' in why
    assert mgr.deletes == []


# --- a run notes the ID it cloned to ------------------------------------------------------------

def _resp(status, data=None):
    r = MagicMock()
    r.status_code = status
    r.text = ''
    r.json.return_value = {'data': data}
    return r


class _Pve:
    """Source 100 on nodeA; a clone lands on the ID it is asked for"""

    def __init__(self, guests=None):
        self.host, self.api_port, self.is_connected = 'h', 8006, True
        self.config = type('C', (), {'name': 'main'})()
        self.vms = {100: {'node': 'nodeA', 'name': 'websrv', 'net0': 'virtio=52:54:00:AB:CD:EF,bridge=vmbr0',
                          'tags': '', 'status': 'stopped'}}
        self.vms.update(guests or {})
        self.deleted, self.cloned = [], []

    def _api_get(self, url, params=None, **kw):
        if 'cluster/resources' in url:
            return _resp(200, [{'vmid': v, 'node': d['node'], 'name': d['name'], 'status': d['status']}
                               for v, d in self.vms.items()])
        if url.endswith('/nodes'):
            return _resp(200, [{'node': 'nodeA'}, {'node': 'nodeB'}])
        if url.endswith('/cluster/options'):
            return _resp(200, {})
        if url.endswith('/storage'):
            return _resp(200, [{'storage': 'local-lvm', 'type': 'lvmthin'}])
        m = re.search(r'/nodes/([^/]+)/qemu/(\d+)/status/current$', url)
        if m:
            d = self.vms.get(int(m.group(2)))
            return _resp(200, {'name': d['name'], 'status': d['status']}) if d and d['node'] == m.group(1) else _resp(500)
        m = re.search(r'/(\d+)/config$', url)
        if m:
            d = self.vms.get(int(m.group(1)), {})
            return _resp(200, {'name': d.get('name'), 'net0': d.get('net0'), 'tags': d.get('tags', '')})
        return _resp(404)

    def _api_post(self, url, data=None, **kw):
        if '/clone' in url:
            newid = int(data['newid'])
            self.cloned.append(newid)
            self.vms[newid] = {'node': 'nodeA', 'name': data.get('name') or 'clone', 'net0': 'virtio=AA:BB:CC:11:22:33',
                               'tags': '', 'status': 'stopped'}
        return _resp(200, 'UPID:x')

    def _api_put(self, url, data=None, **kw):
        m = re.search(r'/(\d+)/config$', url)
        if m and int(m.group(1)) in self.vms:
            self.vms[int(m.group(1))].update(data)
        return _resp(200)

    def _api_delete(self, url, params=None, **kw):
        m = re.search(r'/(\d+)$', url)
        if m:
            self.deleted.append(int(m.group(1)))
            self.vms.pop(int(m.group(1)), None)
        return _resp(200, 'UPID:del')

    def migrate_vm_manual(self, node, vmid, vm_type, target_node, online, options):
        self.vms[vmid]['node'] = target_node
        return {'success': True, 'task': 'UPID:mig'}

    def _get_vm_storage(self, node, vmid, vm_type):
        return 'local-lvm'


@pytest.fixture
def run(monkeypatch):
    status = []
    monkeypatch.setattr(vms, '_update_repl_status', lambda db, jid, st, err='': status.append((st, err)))
    monkeypatch.setattr(vms, '_cleanup_snapshot', lambda *a, **k: None)
    monkeypatch.setattr(vms, '_cleanup_clone_and_snap', lambda *a, **k: None)
    db = MagicMock()
    monkeypatch.setattr(vms, 'get_db', lambda: db)

    def _run(pve, **job):
        ppglobals.cluster_managers['c1'] = pve
        try:
            vms._execute_local_replication(dict({'id': 'J1', 'vmid': 100, 'vm_type': 'qemu', 'source_cluster': 'c1',
                                                 'target_cluster': 'c1', 'target_node': 'nodeB',
                                                 'target_storage': 'local-lvm', 'target_vmid': 900}, **job))
        finally:
            ppglobals.cluster_managers.pop('c1', None)
        noted = [c.args[1] for c in db.execute.call_args_list if 'SET replica_vmid' in c.args[0]]
        db.execute.reset_mock()
        return status.pop() if status else None, noted
    return _run


def test_a_first_run_on_a_free_id_notes_it_and_the_next_replaces_it(run):
    pve = _Pve()
    st, noted = run(pve, replica_vmid=None)
    assert st == ('ok', '') and pve.cloned == [900] and noted == [(900, 'J1')]
    assert 'xcrepl-job-J1' in pve.vms[900]['tags']
    st, noted = run(pve, replica_vmid=900)
    assert st == ('ok', '') and pve.deleted == [900] and pve.cloned == [900, 900] and noted == [(900, 'J1')]


def test_a_run_leaves_a_tagged_guest_it_did_not_clone(run):
    # Hacktron's case: the job was pinned to an ID a guest already had, then the guest got the tag
    pve = _Pve({900: {'node': 'nodeB', 'name': 'protected-vm', 'net0': '', 'tags': 'xcrepl-job-J1', 'status': 'running'}})
    st, noted = run(pve, replica_vmid=None)
    assert st[0] == 'error' and 'which this job did not create' in st[1]
    assert pve.deleted == [] and pve.cloned == [] and noted == []
    assert pve.vms[900]['name'] == 'protected-vm'


# --- removing the job with its replica ----------------------------------------------------------

def _teardown(pve, **job):
    ppglobals.cluster_managers['c1'] = pve
    try:
        return vms._delete_replica_target(dict({'id': 'J1', 'vmid': 100, 'vm_type': 'qemu', 'source_cluster': 'c1',
                                                'target_cluster': 'c1', 'target_node': 'nodeB', 'target_vmid': 900},
                                               **job))
    finally:
        ppglobals.cluster_managers.pop('c1', None)


@pytest.mark.parametrize('made, gone', [(900, True), (None, False), (901, False)], ids=['cloned-there', 'none', 'other'])
def test_removing_the_job_takes_only_the_replica_it_cloned(made, gone):
    pve = _Pve({900: {'node': 'nodeB', 'name': 'websrv', 'net0': '', 'tags': 'pegaprox-replica;xcrepl-job-J1',
                      'status': 'stopped'}})
    ok, detail = _teardown(pve, replica_vmid=made)
    assert ok is gone, detail
    assert pve.deleted == ([900] if gone else [])


# --- a database from before ---------------------------------------------------------------------

def _row(db, jid, source='c1', target='c1', target_vmid=None, ok_at='2026-12-01T10:00:00', error=''):
    db.conn.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, target_vmid, "
                    "last_ok_at, last_status, last_error) VALUES (?,?,?,?,?,?,?,?)",
                    (jid, source, target, 100, target_vmid, ok_at, 'error' if error else 'ok', error))


def test_an_older_database_trusts_only_a_pinned_local_job_that_went_through(db):
    _row(db, 'went', target_vmid=900)
    _row(db, 'never', target_vmid=901, ok_at=None)
    _row(db, 'refused', target_vmid=902, error='Target VMID 902 is in use by "x" which is not a replica of VM 100.')
    _row(db, 'failed-else', target_vmid=903, error='Cluster not connected')
    _row(db, 'unpinned')
    _row(db, 'cross', target='c2', target_vmid=904)
    db.conn.execute("ALTER TABLE cross_cluster_replications DROP COLUMN replica_vmid")
    db.conn.commit()
    db._init_db()
    got = dict(db.conn.execute("SELECT id, replica_vmid FROM cross_cluster_replications").fetchall())
    assert got == {'went': 900, 'never': None, 'refused': None, 'failed-else': 903, 'unpinned': None, 'cross': None}


def test_a_replica_the_job_could_not_note_is_no_run_that_went_through(run):
    """MK Dec 2026 - the clone went through, the note of its ID did not: the run said ok, and
    the next one refused the replica as a guest the job did not create. It says so now, and
    the replica stays for the operator."""
    import sqlite3
    pve = _Pve()
    tries = []

    def broken(sql, params=()):
        if 'SET replica_vmid' in sql:
            tries.append(params)
            raise sqlite3.OperationalError('database is locked')
    db = vms.get_db()
    db.execute.side_effect = broken
    st, _noted = run(pve, replica_vmid=None)
    assert st[0] == 'error' and 'VM 900' in st[1] and 'could not store' in st[1], st
    assert pve.cloned == [900] and 900 in pve.vms and pve.deleted == []
    # asked twice: once after the clone, once more before the run says how it went
    assert tries == [(900, 'J1'), (900, 'J1')]


def test_a_note_that_works_the_second_time_is_a_run_that_went_through(run):
    import sqlite3
    pve = _Pve()
    tries = []

    def once_locked(sql, params=()):
        if 'SET replica_vmid' in sql:
            tries.append(params)
            if len(tries) == 1:
                raise sqlite3.OperationalError('database is locked')
    vms.get_db().execute.side_effect = once_locked
    st, _noted = run(pve, replica_vmid=None)
    assert st == ('ok', '') and len(tries) == 2
