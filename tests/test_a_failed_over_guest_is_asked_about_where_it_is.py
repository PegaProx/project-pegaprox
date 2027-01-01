"""Site Recovery: a plan guest marked failed over is asked about on the target.

The gates of the plan routes asked about every guest on the source cluster under the VMID
it has there, after a failover too. A planned failover frees that VMID at the source and
Proxmox hands it to the next guest made there, so the customer granted that one opened a
plan that is not theirs (notes, mappings, events, webhooks; with site_recovery.manage its
edit and delete), and the customer the guest belongs to, granted it on the target, got 403.
_where_guest_is reads the mark the way the failback does (_dr_vmid_of), and _authz_plan_vms,
_console_vmids, the boot screenshot and the progress frames ask it. An emergency mark from
before failed_over_vmid stays on the source, where that copy still is.

A failback puts the guests on the source, and that loop was what asked a caller confined on
the source about them, so the failback refuses such a caller itself now. MK Jan 2027
"""
import pytest

import pegaprox.api.site_recovery as sr
import pegaprox.background.site_recovery as srw
import pegaprox.utils.realtime as rt
from pegaprox.background import sr_boot_shots as shots

PROD, DR = 'cluster_1', 'cluster_2'
PLAN = {'id': 'p1', 'source_cluster': PROD, 'target_cluster': DR}
PNG = b'\x89PNG\r\n\x1a\n' + b'\x00' * 32


def test_where_a_plan_guest_is():
    row = {'vmid': 100, 'vm_type': 'qemu', 'failed_over': '', 'failed_over_vmid': None}
    assert sr._where_guest_is(PLAN, row) == (PROD, 100)
    assert sr._where_guest_is(PLAN, dict(row, failed_over='planned', failed_over_vmid=100)) == (DR, 100)
    # a replica kept under a VMID of its own is asked about under that one
    assert sr._where_guest_is(PLAN, dict(row, failed_over='emergency', failed_over_vmid=9100)) == (DR, 9100)
    # an emergency mark from before failed_over_vmid: the copy at home is still there
    assert sr._where_guest_is(PLAN, dict(row, failed_over='emergency')) == (PROD, 100)
    with pytest.raises((ValueError, TypeError, KeyError)):
        sr._where_guest_is(PLAN, dict(row, vmid='x', failed_over='planned', failed_over_vmid=None))


def _site(seed, api, moved='', dr_vmid=None, perms=()):
    """Two customers, alice and bob, in one tenant that owns both clusters. VM-ACL rows
    confine each to their own guests. Plan p1 protects alice's guest 100."""
    seed.tenant('hosting', clusters=[PROD, DR])
    for cid in (PROD, DR):
        m = api.make_fake_manager(cid)
        m.is_connected = True
        api.set_manager(cid, m)
    seed.db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, status, "
                    "post_failover_webhook) VALUES ('p1', '', 'alice-erp', ?, ?, 'ready', ?)",
                    (PROD, DR, 'https://192.0.2.10/move-dns?key=alices-webhook-key'))
    seed.db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type, notes, failed_over, "
                    "failed_over_at, failed_over_vmid, fence_state) "
                    "VALUES ('v1', 'p1', 100, 'alice-erp', 'qemu', 'SAP', ?, ?, ?, ?)",
                    (moved, '2026-11-02T08:00:00' if moved else '', dr_vmid, 'gone' if moved else ''))
    # a row on a cluster is what confines an account there, so each keeps one of their own
    seed.vm_acl(PROD, 200, ['alice'])
    seed.vm_acl(PROD, 300, ['bob'])
    seed.vm_acl(DR, 400, ['bob'])
    alice = seed.user('alice', role='user', tenant_id='hosting', permissions=list(perms))
    bob = seed.user('bob', role='user', tenant_id='hosting', permissions=list(perms))
    return alice, bob


def _opens(api, user):
    c = api.as_user(user)
    listed = [p['id'] for p in c.get('/api/site-recovery/plans').get_json()]
    return (c.get('/api/site-recovery/plans/p1').status_code,
            c.get('/api/site-recovery/plans/p1/events').status_code, listed)


OPEN, SHUT = (200, 200, ['p1']), (403, 403, [])


def test_at_home_the_plan_is_the_guests_owners(api, seed):
    alice, bob = _site(seed, api)
    seed.vm_acl(PROD, 100, ['alice'])
    assert _opens(api, alice) == OPEN
    assert _opens(api, bob) == SHUT


def test_the_next_guest_on_the_freed_vmid_does_not_open_the_plan(api, seed):
    """alice's guest went to the target with the planned failover and is 100 there. At the
    source, 100 is a new guest of bob's now."""
    alice, bob = _site(seed, api, moved='planned', dr_vmid=100)
    seed.vm_acl(DR, 100, ['alice'])
    seed.vm_acl(PROD, 100, ['bob'])
    assert _opens(api, bob) == SHUT
    assert _opens(api, alice) == OPEN


def test_one_confined_on_the_target_alone_neither_lists_nor_opens_it(api, seed):
    """dave works on the whole source and on single guests of the target. Guest 100 is on the
    target now, and it is not one of his."""
    _site(seed, api, moved='planned', dr_vmid=100)
    seed.vm_acl(DR, 700, ['dave'])
    dave = seed.user('dave', role='user', tenant_id='hosting')
    assert _opens(api, dave) == SHUT


def test_nor_edit_or_delete_it(api, seed):
    alice, bob = _site(seed, api, moved='planned', dr_vmid=100, perms=['site_recovery.manage'])
    seed.vm_acl(DR, 100, ['alice'])
    seed.vm_acl(PROD, 100, ['bob'])
    c = api.as_user(bob)
    assert c.put('/api/site-recovery/plans/p1', json={'post_failover_webhook': 'https://192.0.2.66/'}).status_code == 403
    assert c.delete('/api/site-recovery/plans/p1').status_code == 403
    assert seed.db.query_one("SELECT post_failover_webhook AS w FROM site_recovery_plans WHERE id = 'p1'")['w'] \
        .endswith('alices-webhook-key')
    assert api.as_user(alice).put('/api/site-recovery/plans/p1', json={'name': 'erp'}).status_code == 200


def test_a_replica_under_its_own_vmid_is_the_guest_asked_about(api, seed):
    alice, bob = _site(seed, api, moved='emergency', dr_vmid=9100)
    seed.vm_acl(DR, 9100, ['alice'])
    # bob holds the guest's number at the source and on the target: neither is the guest
    seed.vm_acl(PROD, 100, ['bob'])
    seed.vm_acl(DR, 100, ['bob'])
    assert _opens(api, bob) == SHUT
    assert _opens(api, alice) == OPEN


def test_an_old_emergency_mark_is_asked_about_at_home(api, seed):
    """Such a run started the guest's own VMID on the target, which may be another guest:
    the copy at home is the one to ask about."""
    alice, bob = _site(seed, api, moved='emergency', dr_vmid=None)
    seed.db.execute("UPDATE site_recovery_vms SET failed_over_vmid = NULL WHERE id = 'v1'")
    seed.vm_acl(PROD, 100, ['alice'])
    seed.vm_acl(DR, 100, ['bob'])
    assert _opens(api, alice) == OPEN
    assert _opens(api, bob) == SHUT


def test_the_progress_frames_ask_the_same(api, seed):
    _site(seed, api, moved='planned', dr_vmid=100)
    seed.vm_acl(DR, 100, ['alice'])
    seed.vm_acl(PROD, 100, ['bob'])
    assert rt._sse_may_see_object_frame('bob', 'site_recovery', {'plan_id': 'p1'}) is False
    assert rt._sse_may_see_object_frame('alice', 'site_recovery', {'plan_id': 'p1'}) is True


def test_the_boot_screenshots_ask_the_same(api, seed):
    alice, bob = _site(seed, api, moved='planned', dr_vmid=100)
    seed.vm_acl(DR, 100, ['alice'])
    seed.vm_acl(DR, 90100, ['alice'])
    seed.vm_acl(PROD, 100, ['bob'])
    seed.db.execute("INSERT INTO site_recovery_events (id, plan_id, event_type, status, started_at, details) "
                    "VALUES ('ev1', 'p1', 'test', 'completed', '2026-11-01T08:00:00', '{}')")
    shots._store('p1', 'ev1', {'vmid': 100, 'test_vmid': 90100}, {}, PNG)
    r = api.as_user(alice).get('/api/site-recovery/plans/p1/events/ev1/screenshots/100')
    assert r.status_code == 200 and r.data == PNG
    assert api.as_user(bob).get('/api/site-recovery/plans/p1/events/ev1/screenshots/100').status_code == 403
    for who, seen in (('alice', [100]), ('bob', [])):
        with api.app.test_request_context('/'):
            sr.request.session = {'user': who, 'role': 'user'}
            assert sr._console_vmids(dict(PLAN)) == seen


# --- the failback ---------------------------------------------------------------------------

@pytest.fixture
def spawned(monkeypatch):
    """What the failback route hands the worker. The worker itself stays off."""
    runs = []
    monkeypatch.setattr(sr, '_safe_spawn_failover', lambda func, plan_id, *args: runs.append(args))
    monkeypatch.setattr(srw, 'run_alive', lambda plan_id: None)
    return runs


def test_a_failback_does_not_land_guests_where_the_caller_is_confined(api, seed, spawned):
    """carol has a row on the source, which confines her there, and none on the target, where
    her role starts alice's guest. The failback would put it on the source."""
    _site(seed, api, moved='planned', dr_vmid=100)
    seed.vm_acl(PROD, 500, ['carol'])
    carol = seed.user('carol', role='user', tenant_id='hosting', permissions=['site_recovery.failover'])
    r = api.as_user(carol).post('/api/site-recovery/plans/p1/failback')
    assert r.status_code == 403, r.get_data(as_text=True)
    assert 'source cluster' in r.get_json()['error']
    assert spawned == []
    assert seed.db.query_one("SELECT status FROM site_recovery_plans WHERE id = 'p1'")['status'] == 'ready'


def test_an_operator_of_both_clusters_still_fails_back(api, seed, spawned):
    _site(seed, api, moved='planned', dr_vmid=100)
    dr_op = seed.user('dr_op', role='user', tenant_id='hosting', permissions=['site_recovery.failover'])
    r = api.as_user(dr_op).post('/api/site-recovery/plans/p1/failback')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert len(spawned) == 1 and spawned[0][0] == 'failback'
