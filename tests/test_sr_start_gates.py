"""No path inside PegaProx starts the copy a failover left at the source (#806).

The start and resume route, a node's start-all, a scheduled start, PegaProx's own VM-HA
(the recovery start and the start of guests an interrupted recovery moved) and a restore
over the VMID refuse such a copy; no confirmation lets it start, a failback or a discard
is the way. A detached copy and a replica start only when the caller confirms. The copy
that counts on the target moves to another cluster only by its failback, the stale one not
at all. GET /api/site-recovery/roles/<cluster> tells the guest views which is which.
MK Dec 2026
"""
import types

import pytest

import pegaprox.background.cross_cluster_lb as xclb
import pegaprox.background.sr_fence as sr_fence
from pegaprox.core.manager import PegaProxManager

from _sr_two_sites import audit, pair, plan, row


@pytest.fixture
def two(api, seed, monkeypatch):
    seed.tenant('tenant_a', clusters=['site_a', 'site_b'])
    a, b, clock = pair(monkeypatch)
    a.add(100, status='stopped')          # held: failed over to 9100
    a.add(101, status='stopped')          # at home, a normal guest
    b.add(9100, status='running', tags=sr_fence.TAG_ACTIVE)
    b.add(9101, status='stopped', tags='pegaprox-replica;xcrepl-job-j101')
    plan(seed.db, [(100, 'qemu', ''), (101, 'qemu', '')])
    seed.db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_vmid = 9100, "
                    "failed_over_at = '2026-12-01T10:00:00', fence_state = 'fenced' WHERE vmid = 100")
    admin = api.as_user(seed.user('root', role='admin'))
    return seed.db, a, b, admin


def _starts(site, vmid):
    return [w for w in site.writes if w[0] == 'POST' and w[1].endswith(f'/{vmid}/status/start')]


@pytest.mark.parametrize('action', ['start', 'resume'])
def test_the_vm_route_refuses_the_copy_left_at_the_source(two, action):
    db, a, b, admin = two
    for body in ({}, {'sr_confirm': True}):
        r = admin.post(f'/api/clusters/site_a/vms/n1/qemu/100/{action}', json=body)
        assert r.status_code == 409 and r.get_json()['code'] == 'SR_NOT_AUTHORITATIVE'
        assert "plan 'DR plan'" in r.get_json()['error'] and "'site_b' as 9100" in r.get_json()['error']
    assert _starts(a, 100) == [] and a.guests[100].status == 'stopped'
    assert audit(db, 'vm.start_refused')
    # the guest next to it starts as ever, and the copy may be stopped
    assert admin.post('/api/clusters/site_a/vms/n1/qemu/101/start', json={}).status_code == 200
    assert a.guests[101].status == 'running'
    assert admin.post('/api/clusters/site_a/vms/n1/qemu/100/stop', json={}).status_code == 200


def test_a_review_mark_holds_the_copy_too(two):
    db, a, b, admin = two
    db.execute("UPDATE site_recovery_vms SET fence_state = 'review' WHERE vmid = 100")
    r = admin.post('/api/clusters/site_a/vms/n1/qemu/100/start', json={})
    assert r.status_code == 409 and 'review' in r.get_json()['error']
    # once the plan says it is gone (a planned failover, deleted by hand) nothing is held
    db.execute("UPDATE site_recovery_vms SET fence_state = 'gone' WHERE vmid = 100")
    assert admin.post('/api/clusters/site_a/vms/n1/qemu/100/start', json={}).status_code == 200


def test_start_all_of_a_node_leaves_the_copy_out_and_says_so(two, monkeypatch):
    db, a, b, admin = two
    sent = []
    monkeypatch.setattr(a, 'node_guests_action', lambda node, action, vmids, **kw:
                        sent.append((node, action, list(vmids))) or {'success': True, 'task': 'UPID:n1:1:startall'},
                        raising=False)
    r = admin.post('/api/clusters/site_a/nodes/n1/guests/startall', json={})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert sent == [('n1', 'startall', [101])]
    assert {'vmid': 100, 'code': 'SR_NOT_AUTHORITATIVE'}.items() <= body['skipped'][0].items()


def test_a_scheduled_start_of_the_copy_is_refused_and_audited(two):
    db, a, b, admin = two
    from pegaprox.api.schedules import execute_scheduled_action
    for vmid in (100, 101):
        execute_scheduled_action({'id': f's{vmid}', 'cluster_id': 'site_a', 'vmid': vmid, 'vm_type': 'qemu',
                                  'action': 'start', 'created_by': 'root'})
    assert _starts(a, 100) == [] and len(_starts(a, 101)) == 1
    assert any('VM 100' in d and 'not authoritative' in d for d in audit(db, 'scheduled.refused'))


def _ha_self(site):
    refused = []
    me = types.SimpleNamespace(
        id=site.id, host=site.host, api_port=site.api_port, logger=site.logger,
        _ha_refuse=lambda action, details, node=None: refused.append((action, details)),
        get_vm_resources=site.get_vm_resources, _create_session=site._create_session,
        _ha_hold_if_back=lambda rec: None, ha_interrupted_recoveries=lambda: [],
        _ha_follow_start=lambda *a, **k: None)
    return me, refused


def test_pegaprox_vm_ha_does_not_recover_the_copy(two):
    db, a, b, admin = two
    me, refused = _ha_self(a)
    assert PegaProxManager._ha_start_vm_on_node(me, 100, 'qemu', 'n2', 'n1') is False
    assert refused and refused[0][0] == 'ha.sr_not_authoritative' and 'not recovered' in refused[0][1]
    # a guest that counts at home goes past the gate (and on into the recovery, which this
    # stand-in cannot do)
    refused.clear()
    PegaProxManager._ha_start_vm_on_node(me, 101, 'qemu', 'n2', 'n1')
    assert not [r for r in refused if r[0] == 'ha.sr_not_authoritative']


def test_pegaprox_vm_ha_recovers_nothing_when_the_gate_cannot_be_asked(two, monkeypatch):
    """MK Dec 2026 - a gate that raised was read as no refusal, and the recovery went on to
    move the config and start the guest; the moved guests already refused the same."""
    db, a, b, admin = two
    import pegaprox.background.sr_fence as sr_fence

    def broken(*args, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(sr_fence, 'start_refusals', broken)
    me, refused = _ha_self(a)
    assert PegaProxManager._ha_start_vm_on_node(me, 101, 'qemu', 'n2', 'n1') is False
    assert refused and refused[0][0] == 'ha.sr_not_authoritative' and 'could not be read' in refused[0][1]
    assert _starts(a, 101) == []


def test_the_guests_an_interrupted_recovery_moved_are_started_without_the_copy(two, monkeypatch):
    db, a, b, admin = two
    from pegaprox.core import ha
    monkeypatch.setattr(ha, 'recovery_drop_guests', lambda run, vmids: None)
    monkeypatch.setattr(ha, 'recovery_forget', lambda runs: None)
    me, refused = _ha_self(a)
    started = PegaProxManager.ha_start_moved_vms(
        me, listed=[{'run': 'r1', 'moved': [100, 101], 'guests_open': [], 'held': []}])
    assert started == {100: False, 101: True}
    assert _starts(a, 100) == [] and len(_starts(a, 101)) == 1
    assert refused[0][0] == 'ha.sr_not_authoritative'


def test_a_restore_over_the_copy_is_refused(two):
    db, a, b, admin = two
    r = admin.post('/api/clusters/site_a/vms/n1/qemu/100/backups/restore',
                   json={'volid': 'pbs:backup/vm/100/2026-11-30T00:00:00Z', 'start': True})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_NOT_AUTHORITATIVE'
    assert a.writes == []


def test_a_replica_starts_only_when_the_caller_confirms(two):
    db, a, b, admin = two
    r = admin.post('/api/clusters/site_b/vms/n1/qemu/9101/start', json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_REPLICA_CONFIRM'
    assert b.guests[9101].status == 'stopped'
    assert admin.post('/api/clusters/site_b/vms/n1/qemu/9101/start', json={'sr_confirm': True}).status_code == 200
    assert b.guests[9101].status == 'running'
    # the copy that counts there is no replica: it is started as any guest
    b.guests[9100].status = 'stopped'
    assert admin.post('/api/clusters/site_b/vms/n1/qemu/9100/start', json={}).status_code == 200


@pytest.mark.parametrize('cid,vmid', [('site_b', 9100), ('site_a', 100)])
def test_neither_copy_moves_to_another_cluster(two, cid, vmid):
    db, a, b, admin = two
    r = admin.post('/api/cross-cluster-migrate', json={
        'source_cluster': cid, 'target_cluster': 'site_a' if cid == 'site_b' else 'site_b', 'vmid': vmid,
        'vm_type': 'qemu', 'source_node': 'n1', 'target_node': 'n1', 'target_storage': 'local'})
    assert r.status_code == 409 and r.get_json()['code'] == 'SR_FAILED_OVER', r.get_json()
    assert sr_fence.move_refusal(cid, vmid)
    assert sr_fence.move_refusal('site_a', 101) is None and sr_fence.move_refusal('site_b', 9101) is None


def test_the_balancer_leaves_the_copy_that_counts_where_it_is(two, monkeypatch):
    db, a, b, admin = two
    from unittest.mock import MagicMock
    hi, lo = MagicMock(), MagicMock()
    hi.find_migration_candidate = lambda *x, **k: {'vmid': 9100, 'type': 'qemu', 'name': 'web'}
    monkeypatch.setattr(xclb, 'cluster_managers', {'site_b': hi, 'site_a': lo})
    monkeypatch.setattr(xclb, 'compute_cluster_score', lambda m: 90.0 if m is hi else 10.0)
    monkeypatch.setattr(xclb, '_pick_node', lambda m, highest: 'n1')
    monkeypatch.setattr(xclb.migration_tunnel, 'refusal', lambda *x, **k: None)
    monkeypatch.setattr(xclb, 'get_db', lambda: types.SimpleNamespace(
        query=lambda *x, **k: [{'id': 'site_b'}, {'id': 'site_a'}]))
    xclb.run_cross_cluster_balance_check({'id': 'g1', 'name': 'g', 'cross_cluster_threshold': 5,
                                          'cross_cluster_dry_run': 0})
    assert not lo.create_api_token.called and not hi.remote_migrate_vm.called


def test_the_roles_say_which_copy_is_which(two):
    db, a, b, admin = two
    src = admin.get('/api/site-recovery/roles/site_a').get_json()
    assert set(src) == {'100'} and src['100']['role'] == 'source_held'
    assert (src['100']['cluster'], src['100']['vmid'], src['100']['plan']) == ('site_b', 9100, 'DR plan')
    tgt = admin.get('/api/site-recovery/roles/site_b').get_json()
    assert set(tgt) == {'9100'} and tgt['9100']['role'] == 'authoritative_copy' and tgt['9100']['vmid'] == 100
