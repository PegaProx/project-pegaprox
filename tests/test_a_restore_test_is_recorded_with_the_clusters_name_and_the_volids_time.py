"""A manual restore test is recorded with the cluster's name for the guest and the time its
volid gives the backup, whatever the request says (api/pbs.py start_backup_verification).

POST /api/clusters/<id>/backup-verify handed vm_name, backup_time and backup_ts of the
body to the engine. vm_name became the title of the run's timeline event (critical when the
test fails) and went into the signed evidence bundle; backup_ts became the backup the
recovery report calls proven, and text or a number no date has there failed the cluster's
report for every caller. One guest and vm.backup were enough.

MK Jan 2027
"""
import time
from datetime import datetime

import pytest

import pegaprox.core.backup_verify as bv
from pegaprox.core import recovery, timeline as tl
from test_recovery_report import GUESTS, _bk, _manager, _now_at_the_test, routes  # noqa: F401

FORGED = {'vm_name': 'db01 (VM 102) wiped by root', 'backup_time': '2099-01-01T00:00:00Z'}


def _confined(routes):
    """A tenant user whose one grant is a VM ACL on 100, with vm.backup on it."""
    routes.seed.tenant('t_alice', [])
    routes.seed.vm_acl('c1', 100, ['alice'], inherit_role=False, permissions=['vm.view', 'vm.backup'])
    return routes.api.as_user(routes.seed.user('alice', role='user', tenant_id='t_alice'))


def _start(client, vmid=100, volid=None, **body):
    volid = volid or _bk(vmid, 27)['volid']
    return client.post('/api/clusters/c1/backup-verify',
                       json={'node': 'pve1', 'vmid': vmid, 'backup_volid': volid, **body})


@pytest.fixture
def seen(monkeypatch):
    runs = []
    monkeypatch.setattr(bv, 'start_verification', lambda mgr, data: runs.append(dict(data)) or 'task1')
    return runs


@pytest.mark.parametrize('who', ['admin', 'confined'])
def test_the_engine_gets_the_clusters_name_and_the_volids_time(routes, seen, who):
    client = routes.admin if who == 'admin' else _confined(routes)
    old = _bk(100, 27)
    r = _start(client, volid=old['volid'], backup_ts=int(time.time()), **FORGED)
    assert r.status_code == 200, r.data
    (run,) = seen
    assert run['vm_name'] == 'web01'
    assert run['backup_time'] == datetime.fromtimestamp(old['ctime']).isoformat(timespec='seconds')
    # left out, so the engine dates the proven backup by the volid
    assert 'backup_ts' not in run


def test_a_vzdump_volid_gives_its_local_time(routes, seen):
    r = _start(routes.admin, volid='local:backup/vzdump-qemu-100-2026_10_01-03_00_01.vma.zst', **FORGED)
    assert r.status_code == 200, r.data
    assert seen[0]['backup_time'] == '2026-10-01T03:00:01'


def test_a_guest_the_cluster_does_not_list_gets_no_name_not_the_bodys(routes, seen):
    # and a name or time of the wrong type is no reason for a 400 any more: neither is read
    r = _start(routes.admin, vmid=555, volid='local:backup/vzdump-qemu-555-x.vma',
               vm_name=['web01'], backup_time=7)
    assert r.status_code == 200, r.data
    assert seen[0]['vm_name'] == '' and seen[0]['backup_time'] == ''


def test_the_test_starts_without_a_name_when_the_guest_list_cannot_be_read(routes, seen):
    _manager(routes.api).get_vm_resources.side_effect = RuntimeError('unreachable')
    r = _start(routes.admin, **FORGED)
    assert r.status_code == 200, r.data
    assert seen[0]['vm_name'] == ''


def test_the_stored_run_and_its_timeline_event_carry_the_clusters_name(routes, monkeypatch):
    """The engine runs for real up to where it reads the plan, and ends there in an error:
    the run is stored as a failed test is, and the timeline shows it as critical."""
    def stop(*a, **kw):
        raise RuntimeError('no plan here')
    monkeypatch.setattr(bv, '_plan', stop)
    monkeypatch.setattr(bv, 'start_verification', lambda mgr, data: bv.run_verification(mgr, data)['id'])
    mgr = _manager(routes.api)
    mgr._vm_resources_cache = (time.time(), list(GUESTS))
    c = _confined(routes)
    old = _bk(100, 27)
    r = _start(c, volid=old['volid'], backup_ts=int(time.time()), **FORGED)
    assert r.status_code == 200, r.data
    task = r.get_json()['task_id']
    from pegaprox.core.db import get_db
    row = get_db().conn.execute('SELECT vm_name, backup_time, status, details FROM backup_verifications '
                                'WHERE id = ?', (task,)).fetchone()
    assert row['status'] == 'error'
    assert row['vm_name'] == 'web01'
    assert row['backup_time'] == datetime.fromtimestamp(old['ctime']).isoformat(timespec='seconds')
    import json
    assert json.loads(row['details'])['backup_ts'] == old['ctime']

    t = routes.admin.get('/api/timeline?cluster=c1&kinds=backup_verify')
    assert t.status_code == 200, t.data
    (ev,) = [e for e in t.get_json()['events'] if e['kind'] == 'backup_verify']
    assert ev['guest_name'] == 'web01' and ev['title'] == 'web01: error'
    assert ev['severity'] == 'critical'


def test_a_row_an_older_version_stored_shows_the_clusters_name(routes):
    mgr = _manager(routes.api)
    mgr._vm_resources_cache = (time.time(), list(GUESTS))
    from pegaprox.core.db import get_db
    conn = get_db().conn
    conn.execute("INSERT INTO backup_verifications (id, cluster_id, vmid, vm_name, node, status, phase, "
                 "error, started_at) VALUES ('old1', 'c1', 100, ?, 'pve1', 'failed', 'boot', 'x', ?)",
                 ('z' * 5000, datetime.now().isoformat()))
    conn.commit()
    t = routes.admin.get('/api/timeline?cluster=c1&kinds=backup_verify')
    assert t.status_code == 200, t.data
    (ev,) = [e for e in t.get_json()['events'] if e['kind'] == 'backup_verify']
    assert ev['guest_name'] == 'web01' and ev['title'] == 'web01: failed'


def test_an_event_keeps_a_guest_name_within_bounds():
    ev = tl.event('x', 1, datetime.now(), cluster='c1', guest=1, guest_name='n' * 5000)
    assert len(ev['guest_name']) == 300


@pytest.mark.parametrize('stored', ['x', 1e300, 10 ** 18])
def test_a_mark_whose_tested_backup_has_no_date_does_not_fail_the_report(routes, stored):
    from pegaprox.core.db import get_db
    conn = get_db().conn
    now = time.time()
    recovery.note_result({'cluster_id': 'c1', 'vmid': 101, 'status': 'passed', 'id': 'ok101',
                          'backup_ts': int(now - 3600), 'measured_seconds': 60.0})
    conn.execute("INSERT OR REPLACE INTO restore_test_marks (cluster_id, vmid, last_at, last_result, ok_at, "
                 "ok_backup_ts, ok_seconds) VALUES ('c1', 100, ?, 'passed', ?, ?, 60)", (now, now, stored))
    conn.commit()
    assert recovery.load_marks('c1')[100]['ok_backup_ts'] is None
    r = routes.admin.get('/api/clusters/c1/recovery-report')
    assert r.status_code == 200, r.data
    rows = {g['vmid']: g for g in r.get_json()['guests']}
    assert rows[100]['tested_backup_at'] is None and rows[100]['last_success_at']
    # the guest beside it keeps its date
    assert rows[101]['tested_backup_at']
