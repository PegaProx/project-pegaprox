# -*- coding: utf-8 -*-
"""An XCP-ng pool asks for the xapi.vm.* twin of a vm.* permission on every way to its guests (#1110).

The pool's own migrate and delete routes ask for both, the cross-hypervisor migration asked
for vm.migrate and vm.delete only: an account with no xapi.* permission at all had a pool's
guest copied to its Proxmox VE cluster and the original destroyed, or a new guest made and
started on the pool. The HA restart priority of a pool guest and the delete of a pool's
snapshot policy asked for vm.config and vm.snapshot alone, too.

The decision is driven through the real routes: plan, start, the removal gate, the migration
list and detail, the SSE frame, the target side of plan and start, the HA priority write and
the policy delete. The managers, the plan functions and the runners are stand-ins.
"""
import types

import pytest

import pegaprox.api.xhm as xhm_api
import pegaprox.globals as ppglobals

from test_snapshot_policy_tag_match_is_not_ownership import _policy


POOL, PVE = 'xcp_pool', 'cluster_2'
START = '/api/xhm/migrate'


@pytest.fixture
def lab(api, monkeypatch):
    """One XCP-ng pool and one Proxmox VE cluster; only the gates in front of the runs are looked at"""
    api.set_manager(POOL, api.make_fake_manager(POOL, cluster_type='xcpng'))
    api.set_manager(PVE, api.make_fake_manager(PVE))
    reg = {}
    monkeypatch.setattr(ppglobals, '_xhm_migrations', reg)
    monkeypatch.setattr(xhm_api, '_xhm_migrations', reg)
    ran = []
    for name in ('plan_xcpng_to_pve', 'plan_pve_to_xcpng'):
        monkeypatch.setattr(xhm_api, name, lambda *a: {'plan': 'ok'})
    for name in ('_run_xcpng_to_pve', '_run_pve_to_xcpng'):
        monkeypatch.setattr(xhm_api, name, lambda task: ran.append(task))
    return types.SimpleNamespace(registry=reg, ran=ran)


def _plan(src, tgt):
    return f'/api/xhm/plan?source_cluster={src}&target_cluster={tgt}&source_vmid=100&source_node=pve1'


def _body(src, tgt, **kw):
    b = {'source_cluster': src, 'source_vmid': 100, 'target_cluster': tgt,
         'target_storage': 'local', 'target_node': 'pve1', 'source_node': 'pve1'}
    b.update(kw)
    return b


def _viewer_with(seed, name, perms):
    return seed.user(name, role='viewer', permissions=list(perms))


def _ask(client, route, src, tgt, **kw):
    return client.get(_plan(src, tgt)) if route == 'plan' else client.post(START, json=_body(src, tgt, **kw))


# --------------------------------------------------------------------------- migration

@pytest.mark.parametrize('src,tgt', [(POOL, PVE), (PVE, POOL)], ids=['out_of_the_pool', 'into_the_pool'])
@pytest.mark.parametrize('route', ['plan', 'start'])
def test_vm_migrate_alone_reaches_no_pool_at_either_end(api, seed, lab, route, src, tgt):
    u = api.as_user(_viewer_with(seed, 'mig', ['vm.migrate', 'vm.delete']))
    r = _ask(u, route, src, tgt)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert lab.ran == [] and lab.registry == {}


@pytest.mark.parametrize('src,tgt', [(POOL, PVE), (PVE, POOL)], ids=['out_of_the_pool', 'into_the_pool'])
@pytest.mark.parametrize('route', ['plan', 'start'])
def test_with_xapi_vm_migrate_the_move_goes(api, seed, lab, route, src, tgt):
    u = api.as_user(_viewer_with(seed, 'mig', ['vm.migrate', 'xapi.vm.migrate']))
    r = _ask(u, route, src, tgt)
    assert r.status_code in (200, 202), r.get_data(as_text=True)


def test_the_builtin_user_role_keeps_its_moves(api, seed, lab):
    # it holds xapi.vm.migrate next to vm.migrate
    u = api.as_user(seed.user('usr', role='user'))
    assert u.post(START, json=_body(POOL, PVE)).status_code == 202
    assert u.post(START, json=_body(PVE, POOL)).status_code == 202


def test_removing_a_pool_source_needs_xapi_vm_delete(api, seed, lab):
    u = api.as_user(_viewer_with(seed, 'mig', ['vm.migrate', 'vm.delete', 'xapi.vm.migrate']))
    r = u.post(START, json=_body(POOL, PVE, remove_source=True))
    assert r.status_code == 403, r.get_data(as_text=True)
    assert lab.ran == [] and lab.registry == {}
    u = api.as_user(_viewer_with(seed, 'del', ['vm.migrate', 'vm.delete', 'xapi.vm.migrate', 'xapi.vm.delete']))
    assert u.post(START, json=_body(POOL, PVE, remove_source=True)).status_code == 202


def test_removing_a_proxmox_source_is_not_asked_for_xapi_vm_delete(api, seed, lab):
    u = api.as_user(_viewer_with(seed, 'mig', ['vm.migrate', 'vm.delete', 'xapi.vm.migrate']))
    assert u.post(START, json=_body(PVE, POOL, remove_source=True)).status_code == 202


def test_the_list_detail_and_sse_frame_of_a_run_out_of_the_pool_ask_the_twin(api, seed, lab):
    from pegaprox.utils.realtime import _sse_may_see_object_frame
    lab.registry['m1'] = types.SimpleNamespace(id='m1', source_cluster=POOL, source_vmid='100',
                                               target_cluster=PVE, direction='xcpng_to_pve',
                                               to_dict=lambda: {'id': 'm1'})
    u = api.as_user(_viewer_with(seed, 'mig', ['vm.migrate']))
    assert u.get('/api/xhm/migrations').get_json() == []
    assert u.get('/api/xhm/migrations/m1').status_code == 404
    assert _sse_may_see_object_frame('mig', 'xhm_migration_log', {'id': 'm1'}) is False
    x = api.as_user(_viewer_with(seed, 'xen', ['vm.migrate', 'xapi.vm.migrate']))
    assert x.get('/api/xhm/migrations').get_json() == [{'id': 'm1'}]
    assert x.get('/api/xhm/migrations/m1').status_code == 200
    assert _sse_may_see_object_frame('xen', 'xhm_migration_log', {'id': 'm1'}) is True


# --------------------------------------------------------------------------- HA restart priority

def _ha(api, seed, perms):
    api.set_manager(POOL, api.make_fake_manager(POOL, cluster_type='xcpng',
                                                set_vm_ha_restart_priority={'success': True}))
    u = api.as_user(_viewer_with(seed, 'cfg', perms))
    return u.put(f'/api/clusters/{POOL}/vms/100/ha-priority', json={'priority': ''})


def test_the_ha_priority_of_a_pool_guest_needs_xapi_vm_config(api, seed):
    r = _ha(api, seed, ['vm.config'])
    assert r.status_code == 403 and 'xapi.vm.config' in r.get_json()['error']
    ppglobals.cluster_managers[POOL].set_vm_ha_restart_priority.assert_not_called()


def test_with_xapi_vm_config_the_ha_priority_is_written(api, seed):
    r = _ha(api, seed, ['vm.config', 'xapi.vm.config'])
    assert r.status_code == 200, r.get_data(as_text=True)
    ppglobals.cluster_managers[POOL].set_vm_ha_restart_priority.assert_called_once_with(100, '')


# --------------------------------------------------------------------------- snapshot policy delete

def _pool_policy(api, db):
    m = api.make_fake_manager(POOL, cluster_type='xcpng')
    m.get_vm_resources.return_value = [{'vmid': 100, 'type': 'qemu', 'node': 'xcp1', 'tags': ''}]
    api.set_manager(POOL, m)
    _policy(db, 'p1', 'vmids', '100', 'boss')
    db.conn.execute("UPDATE snapshot_policies SET cluster_id=? WHERE id='p1'", (POOL,))
    db.conn.commit()


def _left(db):
    return db.conn.execute("SELECT COUNT(*) FROM snapshot_policies WHERE id='p1'").fetchone()[0]


def test_deleting_a_pools_snapshot_policy_needs_xapi_vm_snapshot(api, seed, db):
    _pool_policy(api, db)
    u = api.as_user(_viewer_with(seed, 'snap', ['vm.snapshot']))
    r = u.delete(f'/api/clusters/{POOL}/snapshot-policies/p1')
    assert r.status_code == 403 and 'xapi.vm.snapshot' in r.get_json()['error']
    assert _left(db) == 1


def test_with_xapi_vm_snapshot_the_pools_policy_is_deleted(api, seed, db):
    _pool_policy(api, db)
    u = api.as_user(_viewer_with(seed, 'snap', ['vm.snapshot', 'xapi.vm.snapshot']))
    r = u.delete(f'/api/clusters/{POOL}/snapshot-policies/p1')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _left(db) == 0
