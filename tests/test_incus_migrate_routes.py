"""The migrate routes with the real Incus manager behind them (api/vms.py, core/incus_migrate.py):
the dialog's check, one move and a bulk run whose rows follow the operations of the moves to
where Incus put the guests. The seams themselves (rights, the caller handed on) are pinned
with stand-ins in tests/test_incus_phase3a_route_seams.py and test_incus_bulk_migrate_runs.py.

MK Dec 2026 (#542)
"""
import time

import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from _incus_fake import _set_status
from pegaprox.core import bulk_migrate as bulk
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc0mig3'
ENDPOINTS = {'vms.migrate_vm_api', 'vms.migrate_check_api', 'vms.bulk_migrate_api'}


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(bulk, 'POLL_SECONDS', 0.02)
    bulk.reset_for_tests()
    yield
    for run in bulk.runs():
        bulk.cancel(run, 'teardown')
    wait_for(lambda: not any(r.state == 'running' for r in bulk.runs()), timeout=10)
    bulk.reset_for_tests()


@pytest.fixture
def fake():
    f = lab_fake(incus3='Online').start()
    for name in ('web1', 'vm1'):
        _set_status(f.instance(name), 'Stopped', f.now())
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def served(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | ENDPOINTS)
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    ids = {(r['project'], r['name']): r['vmid'] for r in m.get_vm_resources()}
    yield api, m, ids
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_check_and_one_move_through_the_routes(served, seed, fake):
    api, m, ids = served
    admin = _admin(api, seed)
    web = ids[('default', 'web1')]
    r = admin.get(f'/api/clusters/{CID}/vms/incus-1/lxc/{web}/migrate-check?target=incus-2')
    body = r.get_json()
    assert r.status_code == 200 and body['blocks'] == [] and body['refused'] is None, body
    fake.add_backup('web1')
    body = admin.get(f'/api/clusters/{CID}/vms/incus-1/lxc/{web}/migrate-check?target=incus-2').get_json()
    assert [b['code'] for b in body['blocks']] == ['INCUS_HAS_BACKUPS'] and 'backups' in body['refused'], body
    r = admin.post(f'/api/clusters/{CID}/vms/incus-1/lxc/{web}/migrate', json={'target': 'incus-2', 'online': False})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_HAS_BACKUPS', r.data
    fake.instance('web1')['_backups'].clear()
    r = admin.post(f'/api/clusters/{CID}/vms/incus-1/lxc/{web}/migrate', json={'target': 'incus-2', 'online': False})
    body = r.get_json()
    assert r.status_code == 200 and body['task'] and body['target'] == 'incus-2', body
    assert wait_for(lambda: fake.instance('web1')['location'] == 'incus-2')
    assert wait_for(lambda: (m.get_task_status('incus-1', body['task']) or {}).get('exitstatus') == 'OK')


def test_a_bulk_run_follows_the_operations_to_where_the_guests_went(served, seed, fake):
    api, m, ids = served
    admin = _admin(api, seed)
    vms = [{'vmid': ids[('default', 'web1')], 'node': 'incus-1', 'type': 'lxc'},
           {'vmid': ids[('default', 'vm1')], 'node': 'incus-2', 'type': 'qemu'}]
    fake.plan_operation(hold=True)
    r = admin.post(f'/api/clusters/{CID}/vms/bulk-migrate',
                   json={'vms': vms, 'target': 'incus-3', 'mode': 'sequential', 'online': False})
    assert r.status_code == 202, r.data
    run = r.get_json()['run']

    def rows():
        got = admin.get(f'/api/bulk-migrations/{run["id"]}').get_json()['run']['rows']
        return {row['vmid']: row for row in got}
    # the first move's operation is held: its row follows it and the second waits
    assert wait_for(lambda: rows()[vms[0]['vmid']]['state'] == 'migrating' and rows()[vms[0]['vmid']]['task'])
    time.sleep(0.2)
    assert rows()[vms[1]['vmid']]['state'] == bulk.WAITING
    op = rows()[vms[0]['vmid']]['task']
    fake.finish_operation(op)
    assert wait_for(lambda: bulk.get(run['id']).state != 'running', timeout=20)
    got = rows()
    assert [(got[v['vmid']]['state'], got[v['vmid']]['to']) for v in vms] == [('done', 'incus-3')] * 2, got
    assert fake.instance('web1')['location'] == 'incus-3' and fake.instance('vm1')['location'] == 'incus-3'
    assert len([c for c in fake.calls if c.method == 'POST' and c.path.startswith('/1.0/instances/')]) == 2


def _run_rows(client, run_id):
    got = client.get(f'/api/bulk-migrations/{run_id}').get_json()['run']['rows']
    return {row['vmid']: row for row in got}


def test_a_move_with_restart_asks_for_vm_stop_as_well(served, seed, fake):
    """A move with restart shuts a running guest down, which the power route gates by vm.stop:
    whoever may move it but not stop it gets a 403 and nothing goes out, from the move route,
    a bulk run and the bulk request without a mode."""
    api, m, ids = served
    web = ids[('default', 'web1')]
    _set_status(fake.instance('web1'), 'Running', fake.now())
    c = api.as_user(seed.user('mover', role='user', denied=['vm.stop']))
    fake.clear_calls()
    r = c.post(f'/api/clusters/{CID}/vms/incus-1/lxc/{web}/migrate',
               json={'target': 'incus-3', 'online': False, 'restart': True})
    assert r.status_code == 403 and 'vm.stop' in r.get_json()['error'], r.data
    # without restart the right to move is enough to be told that it runs
    r = c.post(f'/api/clusters/{CID}/vms/incus-1/lxc/{web}/migrate', json={'target': 'incus-3', 'online': False})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_RUNNING', r.data
    vms = [{'vmid': web, 'node': 'incus-1', 'type': 'lxc'}]
    r = c.post(f'/api/clusters/{CID}/vms/bulk-migrate',
               json={'vms': vms, 'target': 'incus-3', 'mode': 'sequential', 'online': False, 'restart': True})
    assert r.status_code == 202, r.data
    run = r.get_json()['run']
    assert wait_for(lambda: bulk.get(run['id']).state != 'running', timeout=10)
    row = _run_rows(c, run['id'])[web]
    assert row['state'] == 'skipped' and 'vm.stop' in row['note'], row
    r = c.post(f'/api/clusters/{CID}/vms/bulk-migrate',
               json={'vms': vms, 'target': 'incus-3', 'online': False, 'restart': True})
    assert r.status_code == 200, r.data
    (res,) = r.get_json()['results']
    assert res['success'] is False and 'vm.stop' in res['error'], res
    assert [x for x in fake.calls if x.method != 'GET'] == []
    assert fake.instance('web1')['status'] == 'Running' and fake.instance('web1')['location'] == 'incus-1'


def test_a_bulk_row_whose_move_answered_without_a_task_is_read_back(served, seed, fake, monkeypatch):
    """The answer of the move was lost and it is on the target, its operation listed no more:
    the manager answers success without a task, and the row says done, not unknown."""
    api, m, ids = served
    web = ids[('default', 'web1')]
    fake.op_duration = 0.0
    monkeypatch.setattr(m, '_mig_find_op', lambda client, ref, since: None)
    fake.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    admin = _admin(api, seed)
    r = admin.post(f'/api/clusters/{CID}/vms/bulk-migrate',
                   json={'vms': [{'vmid': web, 'node': 'incus-1', 'type': 'lxc'}], 'target': 'incus-2',
                         'mode': 'sequential', 'online': False})
    assert r.status_code == 202, r.data
    run = r.get_json()['run']
    assert wait_for(lambda: bulk.get(run['id']).state != 'running', timeout=10)
    row = _run_rows(admin, run['id'])[web]
    assert (row['state'], row['to'], row['task']) == ('done', 'incus-2', None), row
    assert fake.instance('web1')['location'] == 'incus-2'


def _says_of_another_guest(text):
    """Whether a text tells there is a guest of that name elsewhere (another project's)."""
    low = text.lower()
    return any(w in low for w in ('tenant-a', 'another guest', 'of this name', 'same name', 'another project',
                                  'namesake', 'web1'))


def test_the_name_on_the_target_names_no_guest_of_another_project(served, seed, fake):
    """Through the route, for a caller who may move the guest: the block, the warning and the failure
    of a read of a namesake on the target say nothing of a guest of that name, nor of its project:
    the caller may see none of it (MK Dec 2026, also the read that failed and the block's code)."""
    import json
    api, m, ids = served
    web = ids[('default', 'web1')]
    c = api.as_user(seed.user('mover', role='user'))
    url = f'/api/clusters/{CID}/vms/incus-1/lxc/{web}/migrate-check?target=incus-2'
    _set_status(fake.instance('web1'), 'Running', fake.now())
    _set_status(fake.instance('web1', 'tenant-a'), 'Running', fake.now())
    body = c.get(url).get_json()
    blocks = [b for b in body.get('blocks') or () if b['code'] == 'INCUS_NETWORK_CONFLICT']
    assert len(blocks) == 1, body
    assert not _says_of_another_guest(json.dumps(body)), body
    assert 'NAME' not in json.dumps([b['code'] for b in body['blocks']]), body
    _set_status(fake.instance('web1'), 'Stopped', fake.now())
    body = c.get(url).get_json()
    assert [w for w in body['warnings'] if w == blocks[0]['text']], body
    assert not _says_of_another_guest(json.dumps(body)), body
    fake.fail('/1.0/instances/web1', status=500, message='database is locked', method='GET', exact=True,
              project='tenant-a', times=None)
    r = c.get(url)
    assert r.status_code >= 500 and 'could not be read' in r.get_json()['error'], r.data
    assert not _says_of_another_guest(r.get_data(as_text=True)), r.data
