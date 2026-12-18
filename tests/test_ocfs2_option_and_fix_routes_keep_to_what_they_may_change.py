"""The OCFS2 option and fix routes through the real app, nodes and cluster API faked by
_ocfs2_flows.

  * the one-click aio fix and the drive fix check vm.config on every VM they are about to
    change, those they take from the status as well: a caller without it on one of them gets
    a 403 and no job starts
  * domain options and the kernel pin guard that find the domain gone at the write say so and
    audit nothing
  * a job read of one cluster ends no job of another cluster whose lease ran out
  * a preallocation set to what the database has already puts a storage that drifted right,
    and two changes of one datastore's preallocation do not cross

MK Dec 2026
"""
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_aio as A, ocfs2_drive_fix as DF, ocfs2_health as H
from pegaprox.core import ha, nodejobs, ocfs2_datapath, ocfs2_jobs, ocfs2_state
from pegaprox.core.db import get_db

BASE = f'/api/clusters/{CID}/ocfs2'


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {'datastores': [{'storeid': 'ocfsdata', 'offline': None}],
                                                         'items': [], 'views': {}}})
    c = Cluster(domain=True)
    env = make_env(monkeypatch, c, storages=WITH_DATASTORE)
    api.set_manager(CID, env.mgr)
    db_domain()
    audit = []
    monkeypatch.setattr(R, 'log_audit', lambda user, action, text, **kw: audit.append((user, action, text)))
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    # boards of their own: a fix a test starts holds nothing of the next test's
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-test'))
    monkeypatch.setattr(DF, '_board', nodejobs.Board('ocfs2-drive-fix-test'))
    env.admin = api.as_user(seed.user('root', role='admin'))
    env.audit = audit
    return env


def _deny(monkeypatch, vmid, perm='vm.config'):
    asked = []

    def can(user, cid, v, p, kind='qemu'):
        asked.append((v, p))
        return not (v == vmid and p == perm)
    monkeypatch.setattr(R, 'user_can_access_vm', can)
    return asked


# --- the fixes check every VM they change -------------------------------------------------------

@pytest.mark.parametrize('body', [{}, {'guests': [{'vmid': 101}]}])
def test_the_aio_fix_needs_vm_config_on_each_vm_it_changes(world, monkeypatch, body):
    monkeypatch.setattr(A, 'fixable', lambda cid: {101: {'scsi0'}, 102: {'scsi0'}})
    launched = []
    monkeypatch.setattr(A._board, 'launch', lambda job, *a: launched.append(job))
    asked = _deny(monkeypatch, 101)
    r = world.admin.post(f'{BASE}/aio-fix', json=body)
    assert r.status_code == 403, r.get_json()
    assert 'vm.config on VM 101' in r.get_json()['error']
    assert (101, 'vm.config') in asked and launched == []
    assert ocfs2_state.running_jobs(CID) == []


def test_the_aio_fix_starts_where_the_caller_may_change_every_vm(world, monkeypatch):
    monkeypatch.setattr(A, 'fixable', lambda cid: {101: {'scsi0'}})
    launched = []
    monkeypatch.setattr(A._board, 'launch', lambda job, *a: launched.append(job))
    _deny(monkeypatch, 999)
    r = world.admin.post(f'{BASE}/aio-fix', json={})
    assert r.status_code == 202, r.get_json()
    assert len(launched) == 1


def test_the_drive_fix_needs_vm_config_on_each_vm_it_changes(world, monkeypatch):
    monkeypatch.setattr(DF, 'fixable', lambda cid: {'discard': {101: {'scsi0'}}, 'error_policy': {102: {'scsi0'}}})
    launched = []
    monkeypatch.setattr(DF._board, 'launch', lambda job, *a: launched.append(job))
    _deny(monkeypatch, 102)
    r = world.admin.post(f'{BASE}/drive-fix', json={})
    assert r.status_code == 403, r.get_json()
    assert 'vm.config on VM 102' in r.get_json()['error'] and launched == []
    assert ocfs2_state.running_jobs(CID) == []


# --- a domain gone at the write -----------------------------------------------------------------

def test_options_of_a_domain_gone_at_the_write_are_a_404_without_an_audit(world, monkeypatch):
    monkeypatch.setattr(ocfs2_state, 'update_domain', lambda *a, **kw: False)
    r = world.admin.put(f'{BASE}/domain/options', json={'pause_on_error': True})
    assert r.status_code == 404, r.get_json()
    assert 'gone' in r.get_json()['error'] and world.audit == []


def test_the_pin_guard_of_a_domain_gone_at_the_write_is_a_404_without_an_audit(world, monkeypatch):
    monkeypatch.setattr(ocfs2_state, 'update_domain', lambda *a, **kw: False)
    monkeypatch.setattr(R, '_password', lambda data, what: None)
    now = ocfs2_state.list_domains(CID)[0].get('kernel_pin_guard', False)
    r = world.admin.post(f'{BASE}/domain/kernel-pin-guard', json={'enabled': not now, 'password': 'x'})
    assert r.status_code == 404, r.get_json()
    assert world.audit == []


# --- a read of one cluster's jobs -----------------------------------------------------------------

def test_reading_the_jobs_of_one_cluster_ends_no_job_of_another(world):
    other = ocfs2_state.start_job('cluster-b', 'node-add', 'domain:ppbbbbbbbbbb', 'elsewhere:4711', 60,
                                  domain='ppbbbbbbbbbb')
    get_db().conn.execute('UPDATE ocfs2_jobs SET lease_until = ? WHERE id = ?', (int(time.time()) - 5, other))
    get_db().conn.commit()
    for url in (f'{BASE}/jobs', f'{BASE}/jobs/{"0" * 16}'):
        world.admin.get(url)
        assert ocfs2_state.get_job(other)['state'] == 'running', url
    # the status loop's sweep, of every cluster, still ends it
    ocfs2_jobs.sweep()
    assert ocfs2_state.get_job(other)['state'] == 'interrupted'


# --- preallocation --------------------------------------------------------------------------------

def _row():
    return next(s for s in ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'] if s['storeid'] == 'ocfsdata')


def _entry(w):
    return next(e for e in w.pve.data['/storage'] if e.get('storage') == 'ocfsdata')


def test_setting_the_preallocation_the_database_has_puts_a_drifted_storage_right(world):
    assert _row()['preallocation'] == 'metadata'
    _entry(world)['preallocation'] = 'full'
    r = world.admin.put(f'{BASE}/datastores/ocfsdata/options', json={'preallocation': 'metadata'})
    assert r.status_code == 200, r.get_json()
    assert _entry(world)['preallocation'] == 'metadata' and _row()['preallocation'] == 'metadata'
    assert ('PUT', '/storage/ocfsdata') in [(m, p) for m, p, *_r in world.pve.writes]


def test_a_storage_that_cannot_be_read_holds_back_only_a_preallocation_sent_alone(world, monkeypatch):
    """MK Dec 2026 - a client that sends every option each time sends the same preallocation
    along: whether the storage drifted from it was read each time, and a read that failed
    refused the fill limit it changed with a 502."""
    real = ocfs2_datapath._pve_read
    monkeypatch.setattr(ocfs2_datapath, '_pve_read',
                        lambda mgr, path: (500, None) if path == '/storage/ocfsdata' else real(mgr, path))
    limit = 80 if _row()['fill_limit'] != 80 else 85
    r = world.admin.put(f'{BASE}/datastores/ocfsdata/options', json={'preallocation': 'metadata', 'fill_limit': limit})
    assert r.status_code == 200, r.get_json()
    assert _row()['fill_limit'] == limit and _row()['preallocation'] == 'metadata' and world.pve.writes == []
    r = world.admin.put(f'{BASE}/datastores/ocfsdata/options', json={'preallocation': 'metadata'})
    assert r.status_code == 502 and 'could not be read' in r.get_json()['error'], r.get_json()


def test_a_preallocation_in_line_with_the_storage_writes_nothing(world):
    r = world.admin.put(f'{BASE}/datastores/ocfsdata/options', json={'preallocation': 'metadata'})
    assert r.status_code == 200 and world.pve.writes == []


def test_two_changes_of_one_datastores_preallocation_do_not_cross(world, monkeypatch):
    get_db().conn.execute("UPDATE ocfs2_datastores SET fs_features = 'refcount unwritten'")
    get_db().conn.commit()
    ds = _row()
    inside, order = threading.Event(), []
    real = ocfs2_state.update_datastore

    def slow_update(cid, sid, **kw):
        order.append(('db', kw.get('preallocation')))
        if kw.get('preallocation') == 'full':
            inside.set()
            time.sleep(0.3)
        return real(cid, sid, **kw)
    monkeypatch.setattr(ocfs2_state, 'update_datastore', slow_update)
    real_write = world.pve.before_write

    def seen(m, p):
        order.append(('pve', _entry(world).get('preallocation')))
        if real_write:
            real_write(m, p)
    world.pve.before_write = seen
    first = threading.Thread(target=ocfs2_datapath.set_preallocation, args=(world.mgr, CID, ds, 'full'))
    first.start()
    assert inside.wait(5)
    ocfs2_datapath.set_preallocation(world.mgr, CID, ds, 'falloc')
    first.join(5)
    # the second write to Proxmox VE came only after the first database write
    assert order.index(('db', 'full')) < [k for k, x in enumerate(order) if x[0] == 'pve'][1]
    assert _entry(world)['preallocation'] == _row()['preallocation'] == 'falloc'
