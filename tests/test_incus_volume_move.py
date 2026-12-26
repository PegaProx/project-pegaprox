"""A custom volume of an Incus cluster moved to another pool (core/incus_storage.py
move_volume, the route incus_infra.move_volume).

On the lab fake with a second dir pool. Incus 7.0.2 refuses the volume of a running guest
with HTTP 500 "Volume is still in use by running instances" (lab): the cache says so before
anything is sent, and the 500 of a guest that started meanwhile is a 409 as well. A stopped
guest keeps its volume, Incus points its device at the new pool. A non-admin needs vm.config
on every guest that uses it and moves none a profile uses. A lost answer is read back,
never sent again.

MK Dec 2026 (#542, phase 4a)
"""
import types

import pytest

import pegaprox.globals as ppglobals
from _incus_backup_env import (ADMIN, CID, CONFINED, PORTAL, USER, _go_like_sockets, _nothing_held_after,  # noqa: F401
                               lab, manager, mgr, vmid_of, writes)
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity, wait_for
from _incus_fake import _set_status
from pegaprox.core import incus_routes

VOL = '/1.0/storage-pools/local/volumes/custom/v1'


@pytest.fixture(autouse=True)
def pools(lab):
    lab.add_pool('l0pool', driver='dir', config={'source': '/var/lib/incus/storage-pools/l0pool'})
    lab.add_volume('local', 'v1', config={'size': '64MiB'}, location='incus-1')
    lab.add_volume('local', 'free1', config={'size': '8MiB'}, location='incus-1')
    lab.instance('web1')['devices']['v'] = {'type': 'disk', 'pool': 'local', 'source': 'v1', 'path': '/mnt/v'}


@pytest.fixture
def m(mgr):
    assert mgr.refresh_cache(force=True)
    return mgr


def _on(fake, pool, name):
    return any(k[0] == pool and k[2] == name for k in fake.volumes)


def _moves(fake, path=VOL):
    return [c for c in fake.calls if c.method == 'POST' and c.path == path]


def _ended(m, upid):
    return wait_for(lambda: m._ops.get(upid, {}).get('status') not in (None, 'running'), timeout=15)


def test_a_volume_nobody_uses_moves_as_a_task(m, lab):
    lab.clear_calls()
    out = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
    assert out['success'] and out['task'] and out['users'] == [], out
    [post] = _moves(lab, '/1.0/storage-pools/local/volumes/custom/free1')
    assert post.json == {'name': 'free1', 'pool': 'l0pool'} and post.query.get('target') == 'incus-1'
    assert _ended(m, out['task']) and m._ops[out['task']]['status'] == 'OK'
    assert _on(lab, 'l0pool', 'free1') and not _on(lab, 'local', 'free1')


def test_the_volume_of_a_running_guest_is_refused_before_anything_is_sent(m, lab):
    lab.clear_calls()
    out = m.move_volume('local', 'v1', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_VOLUME_IN_USE', 409), out
    assert out['in_use'] == ['default/web1'] and writes(lab) == []


def test_a_guest_that_started_after_the_last_pass_is_a_409_from_the_500_of_incus(m, lab):
    _set_status(lab.instance('web1'), 'Stopped', lab.now())
    assert m.refresh_cache(force=True)
    _set_status(lab.instance('web1'), 'Running', lab.now())
    lab.clear_calls()
    out = m.move_volume('local', 'v1', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_VOLUME_IN_USE', 409), out
    assert len(_moves(lab)) == 1 and _on(lab, 'local', 'v1')


def test_a_stopped_guest_keeps_its_volume_on_the_new_pool(m, lab):
    _set_status(lab.instance('web1'), 'Stopped', lab.now())
    assert m.refresh_cache(force=True)
    out = m.move_volume('local', 'v1', 'l0pool', caller=ADMIN)
    assert out['success'] and out['users'] == ['default/web1'], out
    assert _ended(m, out['task'])
    assert lab.instance('web1')['devices']['v'] == {'type': 'disk', 'pool': 'l0pool', 'source': 'v1', 'path': '/mnt/v'}


@pytest.mark.parametrize('args, code, status', [
    (('local', 'v1', 'local'), 'INCUS_SAME_POOL', 400),
    (('local', 'nope', 'l0pool'), 'INCUS_NO_VOLUME', 404),
    (('local', 'free1', 'nope'), 'INCUS_NO_POOL', 404),
    (('nope', 'free1', 'l0pool'), 'INCUS_NO_POOL', 404),
    (('local', 'a/b', 'l0pool'), 'INCUS_BAD_REQUEST', 400),
])
def test_what_a_volume_move_refuses_sends_nothing(m, lab, args, code, status):
    lab.clear_calls()
    out = m.move_volume(*args, caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == (code, status), out
    assert writes(lab) == []


def test_a_name_the_target_pool_has_is_refused_before_anything_is_sent(m, lab):
    lab.add_volume('l0pool', 'free1', location='incus-1')
    lab.clear_calls()
    out = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_VOLUME_EXISTS', 409), out
    assert writes(lab) == []


def test_a_non_admin_moves_only_the_volume_of_guests_it_may_change(m, lab):
    _set_status(lab.instance('web1'), 'Stopped', lab.now())
    assert m.refresh_cache(force=True)
    asked = []

    def no(vmid, vm_type):
        asked.append((vmid, vm_type))
        return False
    lab.clear_calls()
    out = m.move_volume('local', 'v1', 'l0pool', caller=USER, may_touch=no)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_VOLUME_FOREIGN', 403), out
    assert asked == [(vmid_of(m, 'web1'), 'lxc')] and writes(lab) == []
    assert m.move_volume('local', 'v1', 'l0pool', caller=USER)['code'] == 'INCUS_VOLUME_FOREIGN'
    out = m.move_volume('local', 'v1', 'l0pool', caller=USER, may_touch=lambda *a: True)
    assert out['success'], out


def test_a_volume_a_profile_uses_moves_for_an_admin_only(m, lab, monkeypatch):
    vol = next(v for k, v in lab.volumes.items() if k[0] == 'local' and k[2] == 'free1')
    real = lab._volume_used_by
    monkeypatch.setattr(lab, '_volume_used_by',
                        lambda v: real(v) + (['/1.0/profiles/shared'] if v is vol else []))
    out = m.move_volume('local', 'free1', 'l0pool', caller=USER, may_touch=lambda *a: True)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_ADMIN_ONLY', 403), out
    assert m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)['success']


@pytest.mark.parametrize('caller, code', [(None, 'INCUS_NO_CALLER'), (PORTAL, 'INCUS_NO_CALLER'),
                                          (CONFINED, 'INCUS_CONFINED')])
def test_no_caller_a_portal_or_a_confined_caller_moves_no_volume(m, lab, caller, code):
    lab.clear_calls()
    out = m.move_volume('local', 'free1', 'l0pool', caller=caller)
    assert not out['success'] and (out['code'], out['http_status']) == (code, 403), out
    assert writes(lab) == []


def test_a_volume_with_more_users_than_a_move_checks_is_refused_not_cut(m, lab, monkeypatch):
    """The used_by list was cut at LIST_MAX_USERS: a profile past the cut met no check, and a
    non-admin moved a volume that changes it."""
    _set_status(lab.instance('web1'), 'Stopped', lab.now())
    assert m.refresh_cache(force=True)
    vol = next(v for k, v in lab.volumes.items() if k[0] == 'local' and k[2] == 'free1')
    real = lab._volume_used_by
    many = ['/1.0/instances/web1'] * 1000 + ['/1.0/profiles/shared']
    monkeypatch.setattr(lab, '_volume_used_by', lambda v: many if v is vol else real(v))
    lab.clear_calls()
    for caller in (USER, ADMIN):
        out = m.move_volume('local', 'free1', 'l0pool', caller=caller, may_touch=lambda *a: True)
        assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_TOO_MANY_USERS', 409), out
    assert writes(lab) == [] and _on(lab, 'local', 'free1')


def test_a_non_admin_learns_no_name_of_a_running_guest_it_may_not_change(m, lab):
    assert lab.instance('web1')['status'] == 'Running'
    lab.clear_calls()
    out = m.move_volume('local', 'v1', 'l0pool', caller=USER, may_touch=lambda *a: False)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_VOLUME_FOREIGN', 403), out
    assert 'in_use' not in out and 'web1' not in out['error']
    # one it may change is named as it runs
    out = m.move_volume('local', 'v1', 'l0pool', caller=USER, may_touch=lambda *a: True)
    assert (out['code'], out['in_use']) == ('INCUS_VOLUME_IN_USE', ['default/web1']), out
    assert writes(lab) == []


def test_a_lost_answer_while_the_move_runs_is_not_known_and_names_the_operation(m, lab):
    """Incus names no volume in the operation of a move: the one that came up since may be the
    move of another volume, so it is named, not taken as this move's task."""
    path = '/1.0/storage-pools/local/volumes/custom/free1'
    lab.plan_operation(hold=True)
    lab.fail(path, kind='lost', method='POST', exact=True)
    out = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_MOVE_UNKNOWN', 504), out
    assert out['operation'] in lab.operations and out['operation'] not in m._ops
    assert 'not on l0pool' in out['error'] and 'may be this one' in out['error']
    assert len(_moves(lab, path)) == 1
    lab.finish_operation(out['operation'])
    assert _on(lab, 'l0pool', 'free1') and not _on(lab, 'local', 'free1')


def test_the_operation_is_named_also_when_the_pools_cannot_be_read(m, lab, monkeypatch):
    from pegaprox.core.incus_client import IncusError
    path = '/1.0/storage-pools/local/volumes/custom/free1'
    lab.plan_operation(hold=True)
    lab.fail(path, kind='lost', method='POST', exact=True)
    real = m._client.get

    def get(p, **kw):
        if p.startswith('/1.0/storage-pools/') and '/volumes/custom/free1' in p and _moves(lab, path):
            raise IncusError('database is locked', status=500)
        return real(p, **kw)
    monkeypatch.setattr(m._client, 'get', get)
    out = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
    assert (out['code'], out['http_status']) == ('INCUS_MOVE_UNKNOWN', 504), out
    assert 'cannot be read now' in out['error'] and out['operation'] in lab.operations, out
    lab.finish_operation(out['operation'])


def test_a_lost_answer_of_a_move_that_ended_reads_it_on_the_target_pool_only(m, lab):
    path = '/1.0/storage-pools/local/volumes/custom/free1'
    lab.op_duration = 0.0
    lab.fail(path, kind='lost', method='POST', exact=True)
    out = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
    assert out['success'] and out['task'] is None and 'it is on l0pool now' in out['message'], out
    assert len(_moves(lab, path)) == 1 and _on(lab, 'l0pool', 'free1') and not _on(lab, 'local', 'free1')


def test_a_volume_of_that_name_made_on_the_target_meanwhile_is_no_move(m, lab, monkeypatch):
    """Nothing reached Incus, and someone made free1 on l0pool after the check: the source
    still has it, so the move is not known, not done."""
    path = '/1.0/storage-pools/local/volumes/custom/free1'
    lab.fail(path, kind='reset', method='POST', exact=True)
    real = m._st_op_ids

    def made_meanwhile(client, project):
        lab.add_volume('l0pool', 'free1', location='incus-1')
        return real(client, project)
    monkeypatch.setattr(m, '_st_op_ids', made_meanwhile)
    out = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_MOVE_UNKNOWN', 504), out
    assert 'not seen gone from local' in out['error'] and 'operation' not in out
    assert _on(lab, 'local', 'free1') and len(_moves(lab, path)) == 1


# -- the route -----------------------------------------------------------------------------

ROUTE = f'/api/clusters/{CID}/incus/storage-pools/local/volumes/{{v}}/move'


@pytest.fixture
def app_lab(api, seed, db, lab, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'incus_infra.move_volume'})
    store(db, CID, lab, trusted_identity(lab))
    mm = manager_from_db(db, CID)
    assert mm.connect(), mm.connection_error
    assert mm.refresh_cache(force=True)
    api.set_manager(CID, mm)
    yield api, mm
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_route_is_the_endpoint_of_the_gate(api):
    rules = {r.rule: r.endpoint for r in api.app.url_map.iter_rules()}
    assert rules['/api/clusters/<cluster_id>/incus/storage-pools/<pool>/volumes/<volume>/move'] == \
        'incus_infra.move_volume'


def test_the_route_moves_a_volume_audits_it_and_refuses_what_it_does_not_take(app_lab, lab, seed, db):
    api, mm = app_lab
    admin = api.as_user(seed.user('root7', role='admin'))
    r = admin.post(ROUTE.format(v='free1'), json={'target_pool': 'l0pool'})
    assert r.status_code == 202 and r.get_json()['task'], r.get_json()
    rows = db.get_audit_log(limit=10, action='incus.volume_moved')
    assert rows and rows[0]['user'] == 'root7' and 'local/free1 (default) moved to l0pool' in rows[0]['details']
    r = admin.post(ROUTE.format(v='v1'), json={'target_pool': 'l0pool'})
    assert r.status_code == 409 and r.get_json() == {'error': r.get_json()['error'], 'code': 'INCUS_VOLUME_IN_USE',
                                                     'in_use': ['default/web1']}
    for body in ({}, {'target_pool': 5}, {'target_pool': 'l0pool', 'node': ['x']}, ['l0pool']):
        assert admin.post(ROUTE.format(v='free1'), json=body).status_code == 400, body


def test_the_route_needs_storage_config_and_vm_config_on_the_guests_of_the_volume(app_lab, lab, seed):
    api, mm = app_lab
    _set_status(lab.instance('web1'), 'Stopped', lab.now())
    assert mm.refresh_cache(force=True)
    viewer = api.as_user(seed.user('view7', role='viewer'))
    assert viewer.post(ROUTE.format(v='v1'), json={'target_pool': 'l0pool'}).status_code == 403
    lab.clear_calls()
    nocfg = api.as_user(seed.user('ops7', role='user', permissions=['storage.config'], denied=['vm.config']))
    r = nocfg.post(ROUTE.format(v='v1'), json={'target_pool': 'l0pool'})
    assert r.status_code == 403 and r.get_json()['code'] == 'INCUS_VOLUME_FOREIGN', r.get_json()
    assert writes(lab) == []
    ops = api.as_user(seed.user('ops8', role='user', permissions=['storage.config']))
    r = ops.post(ROUTE.format(v='v1'), json={'target_pool': 'l0pool'})
    assert r.status_code == 202, r.get_json()


def test_the_route_is_no_route_of_a_proxmox_cluster(api, seed):
    pve = api.make_fake_manager('pve7vm', cluster_type='proxmox')
    pve.config = types.SimpleNamespace(name='lab-pve')
    api.set_manager('pve7vm', pve)
    admin = api.as_user(seed.user('root7p', role='admin'))
    r = admin.post('/api/clusters/pve7vm/incus/storage-pools/local/volumes/v1/move', json={'target_pool': 'x'})
    assert r.status_code == 400 and r.get_json()['code'] == 'ONLY_ON_INCUS'
    assert not pve.move_volume.called


# -- a disk attached while the volume moves (follow-up on Testing) -------------------------------

def _attach(m, lab, name='web1', **kw):
    _set_status(lab.instance(name), 'Stopped', lab.now())
    return m.add_disk(None, vmid_of(m, name), 'lxc', dict({'storage': 'local', 'volume': 'free1'}, **kw),
                      caller=ADMIN)


def _puts(fake, name='web1'):
    return [c for c in fake.calls if c.method == 'PUT' and c.path == f'/1.0/instances/{name}']


@pytest.mark.parametrize('pool', ['local', 'l0pool'])
def test_no_disk_is_attached_from_a_volume_that_moves(m, lab, pool):
    """Incus points the devices of the volume's users at the new pool as it moves and deletes it on
    the old one: a disk PegaProx attached meanwhile pointed at a volume that was gone."""
    lab.plan_operation(hold=True)
    out = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
    assert out['success'] and out['task'], out
    lab.clear_calls()
    got = _attach(m, lab, storage=pool)
    assert _puts(lab) == [], got
    assert not got['success'] and (got.get('code'), got['http_status']) == ('INCUS_VOLUME_MOVING', 409), got
    assert m.volume_moving('local', 'free1') == out['task']
    lab.finish_operation(out['task'])
    assert _ended(m, out['task']) and m.volume_moving('local', 'free1') is None
    assert _attach(m, lab, storage='l0pool')['success']


def test_a_volume_being_attached_does_not_start_to_move(m, lab, monkeypatch):
    """The attach checked that no move held the volume, the move read its users before the attach
    was written, and the device of that attach pointed at the old pool."""
    real, got = m._cfg_devices_refusal, {}

    def meanwhile(*a, **kw):
        got['move'] = m.move_volume('local', 'free1', 'l0pool', caller=ADMIN)
        return real(*a, **kw)
    monkeypatch.setattr(m, '_cfg_devices_refusal', meanwhile)
    out = _attach(m, lab)
    assert not got['move']['success'] and (got['move']['code'], got['move']['http_status']) == \
        ('INCUS_VOLUME_BUSY', 409), got
    assert out['success'], out
    assert _moves(lab, '/1.0/storage-pools/local/volumes/custom/free1') == [] and _on(lab, 'local', 'free1')
