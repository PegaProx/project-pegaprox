"""What putting phase 3a together adds of its own (core/incus.py, app.py): the maintenance of
each member is brought in line with the members a plain refresh pass read, so a CLI
evacuation shows on /node-progress and in the update gate without a route asking first; that
step asks Incus nothing, so a pass where it alone ran says nothing about the connection and an
unreachable cluster still goes offline; the raw tarball of a backup import gets past the
body check of the app at that one route, and the API description says it takes one.

MK Dec 2026 (#542, phase 3a)
"""
import json
import os

import pytest

import pegaprox.globals as ppglobals
from _incus_env import lab_fake, manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from pegaprox.core import incus as incus_mod
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from pegaprox.core.incus import IncusManager
from pegaprox.core.incus_client import IncusError
from test_ha_api import _admin

CID = 'inc0int3'
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def fake():
    f = lab_fake(incus3='Online').start()
    yield f
    f.settle()
    f.stop()


@pytest.fixture
def mgr(db, fake):
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def test_a_plain_pass_finds_a_cli_evacuation_and_a_cli_restore(mgr, fake):
    """No route and no rolling run asks refresh_maintenance_status(): the loop's own pass
    with the steps as IncusCore lists them shows the member in maintenance, and out again."""
    assert fake.evacuate_member('incus-3') == []
    assert mgr.refresh_cache(force=True)
    task = mgr.nodes_in_maintenance.get('incus-3')
    assert task is not None and task.discovered and task.status == 'completed', task
    assert fake.restore_member('incus-3') == []
    assert mgr.refresh_cache(force=True)
    assert 'incus-3' not in mgr.nodes_in_maintenance


def test_node_progress_shows_a_cli_evacuation_without_a_route_asking_first(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'vms.get_node_progress'})
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    try:
        admin = _admin(api, seed)
        assert fake.evacuate_member('incus-2') == []
        assert m.refresh_cache(force=True)
        r = admin.get(f'/api/clusters/{CID}/node-progress')
        assert r.status_code == 200, r.data
        node = r.get_json()['nodes']['incus-2']
        assert node['maintenance_mode'] is True and node['maintenance_task']['discovered'] is True, node
    finally:
        stop_incus_managers(ppglobals.cluster_managers)


class _Down(IncusManager):
    """Every step that asks Incus fails as the steps of an unreachable cluster do; the
    maintenance step is the real one."""


def _unreachable(self, client):
    raise IncusError('no answer', code='INCUS_UNREACHABLE')


for _step, _every in IncusManager.REFRESH_STEPS:
    if _step not in IncusManager.LOCAL_STEPS:
        setattr(_Down, f'_refresh_{_step}', _unreachable)


def test_a_pass_where_only_the_maintenance_step_ran_still_counts_as_failed(db, fake):
    """The maintenance step makes no call of its own and never fails for a cluster that is
    gone: counted as a step that ran, it reset the failures of every pass and the cluster
    never went offline."""
    store(db, CID, fake, trusted_identity(fake))
    base = manager_from_db(db, CID)
    mgr = _Down(CID, base.config, identity=trusted_identity(fake))
    assert mgr.connect(), mgr.connection_error
    try:
        for i in range(incus_mod.FAILURES_BEFORE_OFFLINE):
            assert mgr.refresh_cache(force=True) is False, i
            assert mgr.is_connected, i
        assert 'maintenance' in mgr._step_ok, 'the step ran each time'
        assert mgr.refresh_cache(force=True) is False
        assert not mgr.is_connected and mgr.connection_error_code == 'INCUS_UNREACHABLE'
    finally:
        mgr.stop()


def test_a_failing_maintenance_step_alone_is_no_failure_of_the_connection(mgr, monkeypatch):
    """The other way round: the step that syncs from the members fails, in a pass where
    nothing else was due. Incus was not asked, so nothing counts against the connection; the
    step's error is said."""
    def boom(self):
        raise RuntimeError('sync broke')
    monkeypatch.setattr(type(mgr), '_mnt_sync', boom)
    assert mgr.refresh_cache(force=True) is True
    assert mgr._consecutive_failures == 0
    mgr.invalidate('maintenance')
    assert mgr.refresh_cache() is False, 'only the maintenance step was due'
    assert mgr._consecutive_failures == 0 and mgr.is_connected
    assert 'sync broke' in mgr.refresh_errors().get('maintenance', '')


def test_only_the_import_route_takes_a_raw_body(api, seed):
    """app.validate_request lets application/octet-stream through to the backup import and
    to no other route, which it refuses before the route runs. Another body of the import goes
    on to the route, which refuses it once the caller was looked at (its 401 first, then its own
    415: test_incus_backup_import.py); here the route finds no such cluster."""
    admin = _admin(api, seed)
    r = admin.post('/api/clusters/nosuch/vms/n1/lxc/100/backups/create', data=b'xyz',
                   headers={'Content-Type': 'application/octet-stream'})
    assert r.status_code == 415, r.data
    r = admin.post('/api/clusters/nosuch/incus/backups/upload?name=a&node=n1', data=b'{"a": 1}',
                   headers={'Content-Type': 'application/json'})
    assert r.status_code == 404 and r.get_json()['error'] == 'Cluster not found', r.data
    r = admin.post('/api/clusters/nosuch/incus/backups/upload?name=a&node=n1', data=b'xyz',
                   headers={'Content-Type': 'application/octet-stream'})
    assert r.status_code != 415, r.data


def test_the_import_is_described_with_its_raw_body_and_the_file_says_so(api):
    """docs/openapi.json and the description an instance serves take the tarball of the
    import as the raw body (pegaprox/api/incus_backups_openapi.py), not the JSON the
    generator takes a body for, and the committed file is what the generator writes."""
    from pegaprox.api import incus_backups_openapi as parts
    from pegaprox.cli.gen_openapi import build
    live = build(api.app)
    body = live[parts.IMPORT]['post']['requestBody']['content']
    assert list(body) == ['application/octet-stream'], body
    assert [q['name'] for q in live[parts.IMPORT]['post']['parameters'] if q['in'] == 'query'] == \
        ['name', 'node', 'project', 'storage']
    assert '429' in live[parts.EXPORT]['get']['responses']
    with open(os.path.join(ROOT, 'docs', 'openapi.json'), encoding='utf-8') as fh:
        committed = json.load(fh)['paths']
    for path in (parts.IMPORT, parts.EXPORT):
        assert committed.get(path) == live[path], path


def test_an_exit_while_the_evacuation_runs_says_so_and_sends_nothing(api, seed, db, fake, monkeypatch):
    """The exit of a member Incus is still evacuating is refused with the reason the manager
    gave, not as a member in no maintenance."""
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS
                        | {'vms.set_maintenance_mode', 'vms.exit_maintenance_mode_api'})
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    try:
        admin = _admin(api, seed)
        url = f'/api/clusters/{CID}/nodes/incus-2/maintenance'
        fake.plan_operation(hold=True)
        r = admin.put(url, json={'enable': True, 'mode': 'migrate'})
        assert r.status_code == 200 and r.get_json()['task']['status'] == 'evacuating', r.data
        task = m.nodes_in_maintenance['incus-2']
        posts = len([c for c in fake.calls if c.method == 'POST'])
        r = admin.delete(url)
        assert r.status_code == 409, r.data
        assert r.get_json()['code'] == 'INCUS_NOT_RESTORED' and 'still being evacuated' in r.get_json()['error']
        assert len([c for c in fake.calls if c.method == 'POST']) == posts
        fake.finish_operation(task.operation)
        assert wait_for(lambda: task.status == 'completed'), task.to_dict()
        assert admin.delete(url).status_code == 200
    finally:
        stop_incus_managers(ppglobals.cluster_managers)
