"""The copy a failover left at the source does not come back by a side door (#806).

A start was gated; these were not:
- the per-node remote migration (the route a migration from another site lands on too)
  sent either copy to any PVE endpoint, with delete_source off a third copy on a cluster
  PegaProx does not hold, for a plain 'user' role;
- a snapshot rollback brought back the snapshot's onboot and NICs and resumed a snapshot
  with RAM; a config edit, a NIC added or changed and the link toggle took the fence off;
- the start gate let everything start when the plans could not be read (a busy database);
- a discard deleted or detached copies for a caller without vm.delete or vm.config, as
  long as that caller was not confined to part of the cluster;
- right after a discard that kept the copy, its detached tag was not in the cached guest
  list yet, and the copy started without the confirmation.
MK Dec 2026
"""
import sqlite3

import pytest

import pegaprox.background.sr_fence as sr_fence

from _sr_two_sites import audit, done, job, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    g = a.add(100, status='stopped', onboot=0)
    g.config['net0'] = sr_fence.link_down(g.config['net0'])
    a.add(101, status='stopped')              # a guest of no plan
    b.add(9100, status='running', tags=sr_fence.TAG_ACTIVE)
    plan(seed.db, [(100, 'qemu', '')])
    seed.db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_vmid = 9100, "
                    "failed_over_at = '2026-12-01T10:00:00', fence_state = 'fenced' WHERE vmid = 100")
    admin = api.as_user(seed.user('root', role='admin'))
    user = api.as_user(seed.user('bob', role='user'))
    return seed.db, a, b, admin, user, seed, api


ENDPOINT = {'target_endpoint': 'apitoken=PVEAPIToken=x!y=z,host=other.example,fingerprint=AA',
            'target_storage': 'local', 'target_bridge': 'vmbr0', 'online': False}


@pytest.mark.parametrize('cid,vmid', [('site_a', 100), ('site_b', 9100)])
@pytest.mark.parametrize('keep', [True, False])
def test_the_remote_migration_of_a_node_moves_neither_copy(two, monkeypatch, cid, vmid, keep):
    db, a, b, admin, user, seed, api = two
    site = a if cid == 'site_a' else b
    sent = []
    monkeypatch.setattr(site, 'remote_migrate_vm', lambda *x, **k: sent.append(x) or
                        {'success': True, 'task': 'UPID:n1:1:0:0:qmigrate:1:root@pam:'}, raising=False)
    r = admin.post(f'/api/clusters/{cid}/vms/n1/qemu/{vmid}/remote-migrate',
                   json=dict(ENDPOINT, delete_source=not keep))
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_FAILED_OVER', r.get_json()
    assert sent == []


def test_a_plain_user_cannot_copy_the_held_copy_away_and_other_guests_still_go(two, monkeypatch):
    db, a, b, admin, user, seed, api = two
    sent = []
    monkeypatch.setattr(a, 'remote_migrate_vm', lambda *x, **k: sent.append(x[1]) or
                        {'success': True, 'task': 'UPID:n1:1:0:0:qmigrate:1:root@pam:'}, raising=False)
    r = user.post('/api/clusters/site_a/vms/n1/qemu/100/remote-migrate', json=dict(ENDPOINT, delete_source=False))
    assert r.status_code == 409 and sent == []
    r = user.post('/api/clusters/site_a/vms/n1/qemu/101/remote-migrate', json=dict(ENDPOINT, delete_source=False))
    assert r.status_code == 200, r.get_json()
    assert sent == [101]


def test_a_rollback_of_the_held_copy_is_refused(two, monkeypatch):
    db, a, b, admin, user, seed, api = two
    from pegaprox.api import vms
    done_ = []
    monkeypatch.setattr(a, 'rollback_snapshot', lambda node, vmid, vm_type, snap: done_.append(('snap', vmid)) or
                        {'success': True, 'task': 'UPID:n1:2:0:0:qmrollback:1:root@pam:'}, raising=False)
    monkeypatch.setattr(a, 'rollback_efficient_snapshot', lambda node, vmid, vm_type, snap: done_.append(('eff', vmid))
                        or {'success': True}, raising=False)
    monkeypatch.setattr(vms, '_own_efficient_snapshot', lambda cid, vmid, sid: {'node': 'n1'})
    monkeypatch.setattr(vms, '_rollback_growth', lambda *x, **k: None, raising=False)
    monkeypatch.setattr(vms, 'tenant_quota_gate', lambda *x, **k: (None, None))
    for path in ('snapshots/before-upgrade/rollback', 'efficient-snapshots/e1/rollback'):
        r = user.post(f'/api/clusters/site_a/vms/n1/qemu/100/{path}', json={})
        assert r.status_code == 409 and r.get_json()['code'] == 'SR_NOT_AUTHORITATIVE', (path, r.get_json())
    assert done_ == [] and audit(db, 'site_recovery.held_copy_refused')
    # the guest next to it rolls back as ever
    assert user.post('/api/clusters/site_a/vms/n1/qemu/101/snapshots/before-upgrade/rollback', json={}).status_code == 200
    assert done_ == [('snap', 101)]


@pytest.mark.parametrize('change,refused', [
    ({'onboot': 1}, True),
    ({'net0': 'virtio=BC:24:11:00:64:00,bridge=vmbr0'}, True),
    ({'revert': 'net0'}, True),
    # MK Dec 2026 - split as Proxmox VE splits a revert list, and link_down=1 only as an
    # option of its own
    ({'revert': 'cores net0'}, True),
    ({'revert': 'cores;onboot'}, True),
    ({'revert': 'cores memory'}, False),
    ({'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0,tag=1,mtu=1500,xlink_down=1'}, True),
    ({'onboot': 0}, False),
    ({'net0': 'virtio=BC:24:11:00:64:00,bridge=vmbr1,link_down=1'}, False),
    ({'description': 'salvaged on Monday'}, False),
])
def test_a_config_change_that_takes_the_fence_off_is_refused(two, monkeypatch, change, refused):
    db, a, b, admin, user, seed, api = two
    from pegaprox.api import vms
    sent = []
    monkeypatch.setattr(a, 'update_vm_config', lambda node, vmid, vm_type, cfg: sent.append(dict(cfg)) or
                        {'success': True, 'message': 'updated'}, raising=False)
    monkeypatch.setattr(vms, 'tenant_quota_gate', lambda *x, **k: (None, None))
    r = admin.put('/api/clusters/site_a/vms/n1/qemu/100/config', json=change)
    if refused:
        assert r.status_code == 409 and r.get_json()['code'] == 'SR_NOT_AUTHORITATIVE', r.get_json()
        assert sent == []
    else:
        assert r.status_code != 409, r.get_json()
        assert sent == [change]
    # on a guest of no plan the same change is no business of site recovery
    sent.clear()
    assert admin.put('/api/clusters/site_a/vms/n1/qemu/101/config', json=change).status_code != 409
    assert sent == [change]


def test_its_nics_stay_down(two, monkeypatch):
    db, a, b, admin, user, seed, api = two
    sent = []
    monkeypatch.setattr(a, 'toggle_network_link', lambda node, vmid, net, down: sent.append(('link', down)) or
                        {'success': True, 'message': 'ok'}, raising=False)
    monkeypatch.setattr(a, 'add_network', lambda node, vmid, vt, cfg: sent.append(('add', dict(cfg))) or
                        {'success': True, 'message': 'ok'}, raising=False)
    monkeypatch.setattr(a, 'update_network', lambda node, vmid, vt, net, cfg: sent.append(('set', dict(cfg))) or
                        {'success': True, 'message': 'ok'}, raising=False)
    base = '/api/clusters/site_a/vms/n1/qemu/100/networks'
    assert user.put(f'{base}/net0/link', json={'link_down': False}).status_code == 409
    assert user.post(base, json={'bridge': 'vmbr0'}).status_code == 409
    assert user.put(f'{base}/net0', json={'bridge': 'vmbr1'}).status_code == 409
    assert sent == []
    assert user.put(f'{base}/net0/link', json={'link_down': True}).status_code == 200
    assert user.post(base, json={'bridge': 'vmbr0', 'link_down': True}).status_code == 200
    assert user.put(f'{base}/net0', json={'bridge': 'vmbr1', 'link_down': 1}).status_code == 200
    assert [s[0] for s in sent] == ['link', 'add', 'set']


def test_the_start_gate_starts_nothing_when_the_plans_cannot_be_read(two, monkeypatch):
    db, a, b, admin, user, seed, api = two
    real = sr_fence._held
    fails = {'n': 99}

    def busy(*x, **k):
        if fails['n'] > 0:
            fails['n'] -= 1
            raise sqlite3.OperationalError('database is locked')
        return real(*x, **k)
    monkeypatch.setattr(sr_fence, '_held', busy)
    # even a guest of no plan: whether it is one cannot be told
    r = admin.post('/api/clusters/site_a/vms/n1/qemu/101/start', json={'sr_confirm': True})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_UNREADABLE', r.get_json()
    assert a.guests[101].status == 'stopped'
    got = sr_fence.start_refusals('site_a', [100, 101], confirmed=True)
    assert {v: c for v, (c, _w) in got.items()} == {100: 'SR_UNREADABLE', 101: 'SR_UNREADABLE'}
    # a lock that clears within the retries is no refusal
    fails['n'] = 2
    assert admin.post('/api/clusters/site_a/vms/n1/qemu/101/start', json={}).status_code == 200
    assert a.guests[101].status == 'running'


def test_a_discard_needs_vm_delete_on_the_copy_for_every_caller(two):
    db, a, b, admin, user, seed, api = two
    job(db, 'j100', 100, target_vmid=9100)
    op = api.as_user(seed.user('drop', role='user', permissions=['site_recovery.view', 'site_recovery.failover']))
    r = op.post('/api/site-recovery/plans/p1/discard', json={'vmids': [100], 'mode': 'delete', 'confirm': 'DR plan'})
    assert r.status_code == 403 and 'vm.delete on 100' in r.get_json()['error'], r.get_json()
    assert 100 in a.guests and row(db, 100)['failed_over'] == 'emergency'
    # keeping it detached is a config change, which the role has
    r = op.post('/api/site-recovery/plans/p1/discard', json={'vmids': [100], 'mode': 'keep', 'confirm': 'DR plan'})
    assert r.status_code == 200, r.get_json()
    assert done(db, 'discard')['status'] == 'completed'
    assert who(db, 'site_recovery.discard') == ['drop']


def who(db, action):
    return [r['user'] for r in db.query('SELECT user FROM audit_log WHERE action = ? ORDER BY id', (action,))]


def test_a_copy_kept_by_a_discard_asks_for_the_confirmation_at_once(two):
    db, a, b, admin, user, seed, api = two
    a.cache_resources = True
    a.get_vm_resources(max_age=30)          # the guest list a poll of the UI just cached
    r = admin.post('/api/site-recovery/plans/p1/discard', json={'vmids': [100], 'mode': 'keep', 'confirm': 'DR plan'})
    assert r.status_code == 200, r.get_json()
    assert done(db, 'discard')['status'] == 'completed'
    assert row(db, 100) is None and sr_fence.TAG_DETACHED in a.guests[100].tags
    r = admin.post('/api/clusters/site_a/vms/n1/qemu/100/start', json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_DETACHED_CONFIRM', r.get_json()
    assert a.guests[100].status == 'stopped'
    assert admin.post('/api/clusters/site_a/vms/n1/qemu/100/start', json={'sr_confirm': True}).status_code == 200


def test_a_nic_asked_for_down_is_added_down():
    """The route lets a NIC of the held copy through when it is asked for down; the config line
    the manager sends has to say so, or the copy is on the network again."""
    from types import SimpleNamespace
    from unittest.mock import MagicMock
    from pegaprox.core.manager import PegaProxManager
    m = MagicMock(host='h', api_port=8006, is_connected=True)
    sent = []
    m._api_post = lambda url, data=None, **k: sent.append(data) or SimpleNamespace(status_code=200, text='')
    for down in (True, 1):
        sent.clear()
        got = PegaProxManager.add_network(m, 'n1', 100, 'qemu', {'net_id': 'net1', 'bridge': 'vmbr0',
                                                                  'link_down': down})
        assert got['success'] is True, got
        assert 'link_down=1' in sent[0]['net1'].split(','), sent
    sent.clear()
    PegaProxManager.add_network(m, 'n1', 100, 'qemu', {'net_id': 'net1', 'bridge': 'vmbr0'})
    assert 'link_down' not in sent[0]['net1'], sent


def test_the_cross_cluster_migration_checks_the_guest_before_it_names_the_plan(two):
    """MK Dec 2026 - a caller who reaches both clusters through other guests got the refusal
    of the held copy, with the name of its plan, before the check of the guest itself."""
    db, a, b, admin, user, seed, api = two
    seed.tenant('tenant_x', clusters=[])
    seed.vm_acl('site_a', 101, ['carol'], permissions=['vm.view', 'vm.migrate'])
    seed.vm_acl('site_b', 555, ['carol'], permissions=['vm.view'])
    carol = api.as_user(seed.user('carol', role='user', tenant_id='tenant_x'))
    body = {'source_cluster': 'site_a', 'target_cluster': 'site_b', 'vmid': 100, 'vm_type': 'qemu',
            'source_node': 'n1', 'target_node': 'n1'}

    r = carol.post('/api/cross-cluster-migrate', json=body)

    assert r.status_code == 403, r.get_json()
    assert r.get_json().get('code') != 'SR_FAILED_OVER' and 'DR' not in r.get_data(as_text=True)
    # whoever may migrate the guest is told why it stays, as before
    r = admin.post('/api/cross-cluster-migrate', json=body)
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_FAILED_OVER'
