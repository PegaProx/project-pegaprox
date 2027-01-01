"""A replication job, and what else knows its guest by the VMID alone, ends with that guest.

A cross-cluster replication job found its source guest by the number, and the scheduler ran
it with the clusters' stored credentials. Delete the guest, or move it to another cluster, and
Proxmox VE hands the number to the next guest made there, another tenant's too: the job copied
that one, disks included, to the cluster its maker picked, whoever had made it. The guest's
tags, efficient snapshots and scheduled tasks stayed on the number as well, and a library
deploy cloned whichever template took the number of a build.

Now the time a VMID loses its guest is kept (db.note_vmid_vacated): by the delete through
PegaProx (purge_vm_grants) and by the guest list read, which sees a number gone or of another
type however that came about. A job made before that moment is switched off and never run
again, by the scheduler or by hand; a library build from before it is not the template on the
number. The delete also switches the guest's jobs off (not one a recovery plan holds) and drops
its tags, efficient snapshots and scheduled tasks. A failback that brings the guest home takes
it as its jobs' own again. MK Jan 2027
"""
import json
import time
import types
from datetime import datetime, timedelta

import pytest

import pegaprox.background.cross_cluster_replication as xcr
import pegaprox.core.manager as mgrmod
from pegaprox.api import blueprints
from pegaprox.core import ha
from pegaprox.models.tasks import PegaProxConfig

from tests.test_a_scheduled_replication_asks_its_creator_again import _tick, _row

SHARED, OWN = 'cluster_1', 'cluster_2'


def _job(db, job_id, vmid=100, created_at=None, source=SHARED, created_by=''):
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, enabled, "
               "schedule, last_run, created_by, created_at) VALUES (?, ?, ?, ?, 1, '*/5 * * * *', '', ?, ?)",
               (job_id, source, OWN, vmid, created_by,
                created_at or (datetime.now() - timedelta(days=1)).isoformat()))


# --- the delete through PegaProx --------------------------------------------------------------

def _count(db, sql, *args):
    return db.conn.execute(sql, args).fetchone()[0]


def test_the_delete_notes_the_time_the_number_was_freed(db):
    before = time.time()
    db.purge_vm_grants(SHARED, 100)
    assert db.vmid_vacated_at(SHARED, 100) >= before
    assert db.vmid_vacated_at(SHARED, 101) == 0.0
    assert db.vmid_vacated_at(OWN, 100) == 0.0


def test_the_time_is_never_lowered(db):
    db.note_vmid_vacated(SHARED, 100, at=2000)
    db.note_vmid_vacated(SHARED, 100, at=1000)
    assert db.vmid_vacated_at(SHARED, 100) == 2000
    db.note_vmid_vacated(SHARED, 100, at=3000)
    assert db.vmid_vacated_at(SHARED, 100) == 3000


def test_the_delete_switches_off_the_jobs_of_the_guest_and_keeps_the_rows(db):
    _job(db, 'gone')
    _job(db, 'other-vm', vmid=200)
    _job(db, 'other-cluster', source=OWN)
    _job(db, 'held')
    db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, replication_job_id, failed_over) "
               "VALUES ('v1', 'p1', 100, 'held', 'planned')")

    db.purge_vm_grants(SHARED, 100)

    gone = _row(db, 'gone')
    assert gone['enabled'] == 0 and gone['last_status'] == 'error' and 'removed' in gone['last_error']
    assert _row(db, 'other-vm')['enabled'] == 1
    assert _row(db, 'other-cluster')['enabled'] == 1
    # a recovery plan brings that one back with its guest
    assert _row(db, 'held')['enabled'] == 1


def test_the_delete_drops_tags_snapshots_tasks_and_releases_library_builds(db):
    for vmid in (100, 200):
        db.execute("INSERT INTO vm_tags (cluster_id, vmid, tag_name, tag_color) VALUES (?, ?, 'no-backup', '')",
                   (SHARED, vmid))
        db.execute("INSERT INTO efficient_snapshots (id, cluster_id, node, vmid, vm_type, snapname, vg_name, "
                   "disks, created_at) VALUES (?, ?, 'pve1', ?, 'qemu', 'before', 'vg', '[]', '2026-01-01')",
                   (f's{vmid}', SHARED, vmid))
        db.execute("INSERT INTO scheduled_tasks (id, cluster_id, name, task_type, schedule, config) "
                   "VALUES (?, ?, 'nightly', 'snapshot', '{}', ?)",
                   (f't{vmid}', SHARED, json.dumps({'action': 'snapshot', 'target_type': 'qemu',
                                                    'target_id': str(vmid), 'target_node': 'pve1'})))
        db.execute("INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, vmid, status, "
                   "finished_at) VALUES (?, ?, 'pve1', 'debian', ?, 'completed', '2026-01-01T00:00:00')",
                   (f'd{vmid}', SHARED, vmid))
    db.execute("INSERT INTO scheduled_tasks (id, cluster_id, name, task_type, schedule, config) "
               "VALUES ('node-task', ?, 'node', 'update', '{}', ?)",
               (SHARED, json.dumps({'action': 'update', 'target_type': 'node', 'target_id': 'pve1'})))

    db.purge_vm_grants(SHARED, 100)

    for table in ('vm_tags', 'efficient_snapshots'):
        assert _count(db, f'SELECT COUNT(*) FROM {table} WHERE cluster_id = ? AND vmid = 100', SHARED) == 0
        assert _count(db, f'SELECT COUNT(*) FROM {table} WHERE cluster_id = ? AND vmid = 200', SHARED) == 1
    assert sorted(r[0] for r in db.conn.execute('SELECT id FROM scheduled_tasks').fetchall()) == \
        ['node-task', 't200']
    assert db.conn.execute("SELECT vmid FROM cloud_init_deployments WHERE id = 'd100'").fetchone()[0] is None
    assert db.conn.execute("SELECT vmid FROM cloud_init_deployments WHERE id = 'd200'").fetchone()[0] == 200


# --- the guest list read ----------------------------------------------------------------------

class _Resp:
    def __init__(self, rows):
        self.status_code = 200
        self._rows = rows

    def json(self):
        return {'data': [dict(r) for r in self._rows]}


def _pve(rows):
    m = mgrmod.PegaProxManager(SHARED, PegaProxConfig({
        'name': 'lab', 'host': '127.0.0.1', 'api_port': 8006, 'user': 'root@pam', 'pass': 'x'}))
    m.is_connected, m.session = True, True
    m._create_session = lambda: types.SimpleNamespace(get=lambda url, **kw: _Resp(rows))
    return m


@pytest.fixture
def active(monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: True)


def test_a_vmid_gone_from_the_list_or_of_another_type_is_noted(db, active):
    rows = [{'vmid': 100, 'type': 'qemu', 'node': 'pve1'}, {'vmid': 101, 'type': 'qemu', 'node': 'pve1'},
            {'vmid': 102, 'type': 'lxc', 'node': 'pve1'}]
    m = _pve(rows)
    m.get_vm_resources()
    assert db.vmid_vacated_at(SHARED, 100) == 0.0, 'the first list is where the count starts'
    before = time.time()
    rows[:] = [{'vmid': 101, 'type': 'qemu', 'node': 'pve2'}, {'vmid': 102, 'type': 'qemu', 'node': 'pve1'}]
    m.get_vm_resources()
    assert db.vmid_vacated_at(SHARED, 100) >= before, 'deleted in PVE, or moved to another cluster'
    assert db.vmid_vacated_at(SHARED, 102) >= before, 'a VM where a container was'
    assert db.vmid_vacated_at(SHARED, 101) == 0.0, 'a guest that moved to another node is still there'


def test_a_list_that_was_not_read_notes_nothing(db, active):
    m = _pve([{'vmid': 100, 'type': 'qemu', 'node': 'pve1'}])
    m.get_vm_resources()
    m._create_session = lambda: types.SimpleNamespace(
        get=lambda url, **kw: types.SimpleNamespace(status_code=500, json=lambda: {}))
    m.get_vm_resources()
    assert db.vmid_vacated_at(SHARED, 100) == 0.0


def test_a_standby_notes_nothing(db, monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    rows = [{'vmid': 100, 'type': 'qemu', 'node': 'pve1'}]
    m = _pve(rows)
    m.get_vm_resources()
    rows[:] = []
    m.get_vm_resources()
    assert db.vmid_vacated_at(SHARED, 100) == 0.0


# --- the scheduler and the run by hand --------------------------------------------------------

def test_a_job_whose_guest_left_the_number_is_switched_off_whoever_made_it(db, monkeypatch, seed):
    seed.user('root', role='admin')
    _job(db, 'admins', created_by='root')
    _job(db, 'nobodys')
    _job(db, 'other-vm', vmid=200)
    assert _tick(db, monkeypatch) == ['admins', 'nobodys', 'other-vm']

    db.note_vmid_vacated(SHARED, 100)

    assert _tick(db, monkeypatch) == ['other-vm']
    for job_id in ('admins', 'nobodys'):
        row = _row(db, job_id)
        assert row['enabled'] == 0 and row['last_status'] == 'error', row
        assert 'another one' in row['last_error']
    assert not xcr.is_job_inflight('admins')


def test_a_number_whose_state_cannot_be_read_holds_the_run_and_keeps_the_job(db, monkeypatch):
    import pegaprox.core.db as dbmod
    _job(db, 'j100')

    def broken(self, cluster_id, vmid):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(dbmod.PegaProxDB, 'vmid_vacated_at', broken)
    assert _tick(db, monkeypatch) == []
    row = _row(db, 'j100')
    assert row['enabled'] == 1 and row['last_status'] == 'error' and 'could not be read' in row['last_error']


def test_a_job_made_after_the_number_was_freed_runs(db, monkeypatch):
    db.note_vmid_vacated(SHARED, 100, at=time.time() - 3600)
    _job(db, 'new', created_at=datetime.now().isoformat())
    assert _tick(db, monkeypatch) == ['new']


def test_a_failback_takes_the_guest_home_as_its_jobs_own(db, monkeypatch):
    from pegaprox.background.site_recovery import _mark_guest
    _job(db, 'j100')
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster) "
               "VALUES ('p1', 'g1', 'erp', ?, ?)", (SHARED, OWN))
    db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, replication_job_id, failed_over) "
               "VALUES ('v1', 'p1', 100, 'j100', 'planned')")
    # the failover freed the number at the source for a while
    db.note_vmid_vacated(SHARED, 100)
    vm = dict(db.query_one("SELECT * FROM site_recovery_vms WHERE id = 'v1'"))
    _mark_guest(vm, '')
    assert _tick(db, monkeypatch) == ['j100']


def test_a_run_by_hand_of_such_a_job_is_refused(api, seed, db, monkeypatch):
    for cid in (SHARED, OWN):
        m = api.make_fake_manager(cid)
        m.config = types.SimpleNamespace(name=cid)
        api.set_manager(cid, m)
    _job(db, 'j100')
    db.note_vmid_vacated(SHARED, 100)
    from pegaprox.api import vms as vms_api
    ran = []
    monkeypatch.setattr(vms_api, '_execute_replication', lambda job, paced=False: ran.append(job['id']))
    r = api.as_user(seed.user('root', role='admin')).post('/api/cross-cluster-replications/j100/run')
    assert r.status_code == 409, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'XCREPL_SOURCE_CHANGED'
    assert ran == [] and not xcr.is_job_inflight('j100')


# --- the library build ------------------------------------------------------------------------

def _template_mgr(vmid=100):
    return types.SimpleNamespace(get_vm_resources=lambda *a, **kw: [
        {'vmid': vmid, 'type': 'qemu', 'template': 1, 'node': 'pve1'}])


def _build(db, finished_at):
    db.execute("INSERT INTO cloud_init_deployments (id, cluster_id, node, template_id, vmid, storage, status, "
               "finished_at) VALUES ('d1', ?, 'pve1', 'debian', 100, 'local-lvm', 'completed', ?)",
               (SHARED, finished_at))


def test_a_build_whose_vmid_lost_its_template_since_is_not_cloned(db, monkeypatch):
    monkeypatch.setattr(blueprints, '_shared_storages', lambda mgr: set())
    _build(db, (datetime.now() - timedelta(hours=2)).isoformat())
    assert blueprints.find_template(_template_mgr(), SHARED, 'debian', 'pve1')['vmid'] == 100
    # the template went in Proxmox VE, and another one took the number
    db.note_vmid_vacated(SHARED, 100)
    assert blueprints.find_template(_template_mgr(), SHARED, 'debian', 'pve1') is None


def test_a_build_after_the_number_was_freed_is_the_template(db, monkeypatch):
    monkeypatch.setattr(blueprints, '_shared_storages', lambda mgr: set())
    db.note_vmid_vacated(SHARED, 100, at=time.time() - 3600)
    _build(db, datetime.now().isoformat())
    assert blueprints.find_template(_template_mgr(), SHARED, 'debian', 'pve1')['vmid'] == 100
