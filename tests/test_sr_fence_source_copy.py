"""The copy a failover leaves at the source is fenced and kept fenced (#806).

After an emergency failover the guest runs on the target and its old copy waits at the
source. The fence loop (background/sr_fence.py) keeps that copy from running again: once
the source cluster takes a write it cuts the copy's network and turns onboot off in one
config write, disables its PVE HA resource, stops it, then tags and notes it. What it
changes is recorded and sent on before the first write, so a release undoes exactly that.
It keeps looking from one guest list per cluster and fences again whatever undid it.

All on two in-memory PVE sites (tests/_sr_two_sites.py). MK Dec 2026
"""
import json

import pytest

import pegaprox.background.sr_fence as sr_fence
from pegaprox.core import ha

from _sr_two_sites import Reply, audit, job, pair, plan, row


@pytest.fixture
def two(db, monkeypatch):
    a, b, clock = pair(monkeypatch)
    return db, a, b, clock


def _failed_over(db, a, vmids, kind='qemu', at=None, state='owed'):
    """The plan's guests failed over in an emergency a minute ago; their copies are owed."""
    plan(db, [(v, kind, f'j{v}') for v in vmids])
    for v in vmids:
        job(db, f'j{v}', v)
        db.execute("UPDATE site_recovery_vms SET failed_over = 'emergency', failed_over_at = ?, "
                   "failed_over_vmid = ?, fence_state = ? WHERE vmid = ?",
                   (at or sr_fence._stamp(), v, state, v))


def _writes(site, vmid=None):
    return [(m, p, d) for m, p, d in site.writes if vmid is None or f'/{vmid}/' in p + '/' or
            p.endswith(f':{vmid}')]


def test_a_running_copy_loses_its_network_before_ha_before_the_stop_before_its_tag(two):
    db, a, b, clock = two
    g = a.add(100, status='running')
    a.add_ha(100)
    _failed_over(db, a, [100])
    assert sr_fence.tick() == sr_fence.TICK
    w = _writes(a)
    assert [(m, p) for m, p, _ in w] == [
        ('PUT', '/nodes/n1/qemu/100/config'),
        ('PUT', '/cluster/ha/resources/vm:100'),
        ('PUT', '/nodes/n1/qemu/100/config')]
    assert w[0][2] == {'onboot': 0, 'net0': 'virtio=BC:24:11:00:64:00,bridge=vmbr0,firewall=1,link_down=1'}
    assert w[1][2] == {'state': 'disabled'}
    assert set(w[2][2]) == {'tags', 'description'}
    # HA stopped it once disabled; the copy is cut off, stopped and says why
    assert g.status == 'stopped' and a.ha['vm:100']['state'] == 'disabled'
    assert g.link_up() == [] and 'onboot' in g.config and g.config['onboot'] == 0
    assert sr_fence.TAG_FENCED in g.tags
    assert sr_fence.NOTE_BEGIN in g.config['description'] and 'NOT authoritative' in g.config['description']
    r = row(db, 100)
    assert r['fence_state'] == 'fenced' and 'network cut and stopped' in r['fence_note']
    assert any("copies of 100 on 'site_a' are fenced" in d for d in audit(db, 'site_recovery.source_fenced'))
    assert b.writes == []


def test_a_copy_outside_ha_is_shut_down_after_its_network_is_cut(two):
    db, a, b, clock = two
    g = a.add(100, status='running')
    _failed_over(db, a, [100])
    sr_fence.tick()
    assert [(m, p) for m, p, _ in a.writes] == [
        ('PUT', '/nodes/n1/qemu/100/config'),
        ('POST', '/nodes/n1/qemu/100/status/shutdown'),
        ('PUT', '/nodes/n1/qemu/100/config')]
    assert a.writes[1][2] == {'timeout': 30, 'forceStop': 1}
    assert g.status == 'stopped' and row(db, 100)['fence_state'] == 'fenced'


def test_a_container_gets_onboot_off_and_a_stop_its_nics_cannot_be_cut(two):
    db, a, b, clock = two
    g = a.add(200, kind='lxc', status='running')
    _failed_over(db, a, [200], kind='lxc')
    sr_fence.tick()
    assert [(m, p) for m, p, _ in a.writes] == [
        ('PUT', '/nodes/n1/lxc/200/config'),
        ('POST', '/nodes/n1/lxc/200/status/stop'),
        ('PUT', '/nodes/n1/lxc/200/config')]
    assert a.writes[0][2] == {'onboot': 0}
    assert g.status == 'stopped' and row(db, 200)['fence_state'] == 'fenced'


def test_an_ha_stack_that_does_not_stop_the_copy_is_overruled(two, monkeypatch):
    db, a, b, clock = two
    g = a.add(100, status='running')
    a.add_ha(100)
    _failed_over(db, a, [100])
    monkeypatch.setattr(a, 'crm', lambda: None)   # the CRM is stuck
    t0 = clock.now()
    sr_fence.tick()
    paths = [(m, p, d) for m, p, d in a.writes]
    assert ('PUT', '/cluster/ha/resources/vm:100', {'state': 'ignored'}) in paths
    assert ('POST', '/nodes/n1/qemu/100/status/stop', {}) in paths
    assert clock.now() - t0 >= sr_fence.HA_STOP_WAIT
    assert g.status == 'stopped'
    r = row(db, 100)
    assert r['fence_state'] == 'fenced' and 'HA did not stop it' in r['fence_note']


def test_what_the_fence_changes_is_recorded_and_sent_on_before_its_first_write(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='running', tags='prod')
    a.add_ha(100, group='g1')
    _failed_over(db, a, [100])
    seen = []
    monkeypatch.setattr(ha, 'send_on', lambda what: seen.append(
        (len(a.writes), json.loads(row(db, 100)['source_restore'] or '{}'))))
    sr_fence.tick()
    first_send = seen[0]
    assert first_send[0] == 0, 'something was written to PVE before the record went out'
    prior = first_send[1]
    assert prior['onboot'] == 1 and prior['tags'] == 'prod'
    assert prior['nets'] == {'net0': 'virtio=BC:24:11:00:64:00,bridge=vmbr0,firewall=1'}
    assert prior['ha'] == {'sid': 'vm:100', 'state': 'started', 'group': 'g1', 'max_restart': 1, 'max_relocate': 1}
    assert prior['fingerprint'].startswith('uuid=')


def test_a_cluster_that_refuses_the_tag_leaves_the_copy_fenced_and_says_so(two):
    db, a, b, clock = two
    g = a.add(100, status='running')
    _failed_over(db, a, [100])
    a.refuse_if = lambda m, p, d: Reply(403, None, 'user-tag-access: tag not allowed') if 'tags' in d else None
    sr_fence.tick()
    r = row(db, 100)
    assert r['fence_state'] == 'fenced' and 'tag and note not written' in r['fence_note']
    assert g.status == 'stopped' and g.link_up() == [] and g.config['onboot'] == 0


def test_nothing_is_written_before_quorum_and_the_copy_is_fenced_the_pass_after(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped', onboot=1)
    _failed_over(db, a, [100])
    a.lose_quorum()
    assert sr_fence.tick() == sr_fence.TICK_QUORUM_WAIT
    assert a.writes == []
    assert 'without quorum' in row(db, 100)['fence_note']
    # quorum: PVE starts the onboot copy before PegaProx's next pass
    a.set_quorum(True)
    assert g.status == 'running'
    assert sr_fence.tick() == sr_fence.TICK
    assert a.writes[0][1] == '/nodes/n1/qemu/100/config' and 'link_down=1' in a.writes[0][2]['net0']
    assert g.status == 'stopped' and row(db, 100)['fence_state'] == 'fenced'


def test_a_copy_on_an_offline_node_gets_its_ha_disabled_and_waits_for_the_node(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped', node='n2')
    a.add_ha(100)
    a.node_down('n2')
    _failed_over(db, a, [100])
    sr_fence.tick()
    r = row(db, 100)
    # the config write goes to the dead node and fails; HA is cluster-wide and went through
    assert r['fence_state'] == 'failed'
    assert 'node n2 is offline' in r['fence_note'] and 'cannot run while n2 is down' in r['fence_note']
    assert a.ha['vm:100']['state'] == 'disabled'
    assert any('could not be fenced' in d for d in audit(db, 'site_recovery.source_fence_failed'))
    prior = json.loads(r['source_restore'])
    assert prior['partial'] is True and prior['ha']['state'] == 'started' and prior['nets'] is None
    # the node comes back: its startall leaves an HA resource to HA, which keeps it off now
    a.node_up('n2')
    assert g.status == 'stopped'
    sr_fence.tick()
    assert g.status == 'stopped' and g.config['onboot'] == 0 and g.link_up() == []
    r = row(db, 100)
    assert r['fence_state'] == 'fenced'
    # the record has what only the node could say, taken before the fence wrote there
    prior = json.loads(r['source_restore'])
    assert 'partial' not in prior and prior['onboot'] == 1 and prior['nets']['net0'].endswith('firewall=1')


def test_a_copy_without_ha_on_an_offline_node_is_fenced_when_the_node_boots_it(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped', node='n2')
    a.node_down('n2')
    _failed_over(db, a, [100])
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'failed' and a.writes == []
    # onboot starts it with the node, before the next pass: that pass cuts it off
    a.node_up('n2')
    assert g.status == 'running'
    sr_fence.tick()
    assert a.writes[0][1] == '/nodes/n2/qemu/100/config' and 'link_down=1' in a.writes[0][2]['net0']
    assert g.status == 'stopped' and row(db, 100)['fence_state'] == 'fenced'


def test_a_vmid_that_holds_another_guest_now_is_left_alone(two):
    db, a, b, clock = two
    a.add(100, status='running')
    _failed_over(db, a, [100])
    sr_fence.tick()
    assert row(db, 100)['fence_state'] == 'fenced'
    # the old copy was removed by hand and VMID 100 given to a new guest, which runs
    del a.guests[100]
    a.add(100, status='running')
    n = len(a.writes)
    clock.pause(sr_fence.VERIFY_EVERY)
    sr_fence.tick()
    r = row(db, 100)
    assert r['fence_state'] == 'gone' and 'holds another guest' in r['fence_note']
    assert a.writes[n:] == []
    assert a.guests[100].status == 'running'


def test_a_copy_started_again_in_pve_is_fenced_again_and_audited(two):
    db, a, b, clock = two
    g = a.add(100, status='running')
    _failed_over(db, a, [100])
    sr_fence.tick()
    # an admin starts it in the PVE UI
    a._start(g)
    clock.pause(sr_fence.VERIFY_EVERY - 1)
    sr_fence.tick()
    assert g.status == 'running', 'verified before its time'
    clock.pause(1)
    sr_fence.tick()
    assert g.status == 'stopped'
    assert any('fenced' in d for d in audit(db, 'site_recovery.source_refenced'))


def test_onboot_turned_back_on_is_turned_off_again_in_the_rotation(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped')
    _failed_over(db, a, [100])
    sr_fence.tick()
    assert g.config['onboot'] == 0
    g.config['onboot'] = 1
    clock.pause(sr_fence.ONBOOT_EVERY + sr_fence.VERIFY_EVERY)
    sr_fence.tick()
    assert g.config['onboot'] == 0 and row(db, 100)['fence_state'] == 'fenced'


def test_a_copy_that_ran_through_the_failover_is_called_diverged_and_stopped(two):
    db, a, b, clock = two
    from datetime import datetime, timedelta
    g = a.add(100, status='running')
    g.started_at = clock.now() - 3600        # up for an hour: it never went down
    # one that went down with its site and came up at quorum a minute ago ran in service
    # too, for that minute: diverged as well, said as such
    g2 = a.add(101, status='running')
    g2.started_at = clock.now() - 60
    # failed over ten minutes ago, behind a partition
    _failed_over(db, a, [100, 101], at=(datetime.utcnow() - timedelta(minutes=10)).isoformat())
    sr_fence.tick()
    r = row(db, 100)
    assert r['source_diverged'] == 1 and g.status == 'stopped' and r['fence_state'] == 'fenced'
    assert 'both copies took writes' in r['fence_note'] and 'ran through the failover' in r['fence_note']
    r2 = row(db, 101)
    assert r2['source_diverged'] == 1 and g2.status == 'stopped'
    assert 'started after the failover and ran 60 s with its network up' in r2['fence_note']
    # one line for the plan, naming both
    said = audit(db, 'site_recovery.source_diverged')
    assert len(said) == 1 and 'copies of 100, 101' in said[0]


def test_a_second_pass_over_a_fenced_copy_writes_nothing(two):
    db, a, b, clock = two
    a.add(100, status='running')
    a.add_ha(100)
    _failed_over(db, a, [100])
    sr_fence.tick()
    n = len(a.writes)
    site = sr_fence.Site('site_a').read()
    copies = sr_fence.sweep(site, [sr_fence.row('p1-100')])
    assert a.writes[n:] == [] and sr_fence.outcome(copies[0])[0] == 'fenced'


def test_a_release_puts_back_exactly_what_the_fence_changed(two):
    db, a, b, clock = two
    g = a.add(100, status='stopped', tags='prod;db', desc='the database')
    a.add_ha(100)
    before = dict(g.config)
    _failed_over(db, a, [100])
    sr_fence.tick()
    assert g.config != before
    # the source counts again (an undo): the loop releases the copy
    db.execute("UPDATE site_recovery_vms SET failed_over = '', fence_state = 'release' WHERE vmid = 100")
    sr_fence.tick()
    assert g.config == before
    assert a.ha['vm:100']['state'] == 'started'
    r = row(db, 100)
    assert r['fence_state'] == '' and r['source_restore'] == ''
    assert audit(db, 'site_recovery.source_released')


def test_a_source_cluster_that_is_away_keeps_the_duty_and_says_why(two):
    db, a, b, clock = two
    a.add(100, status='stopped')
    _failed_over(db, a, [100])
    a.go_dark()
    sr_fence.tick()
    r = row(db, 100)
    assert r['fence_state'] == 'owed' and "waiting for 'site_a'" in r['fence_note']
    a.config.paused = True
    a.come_back()
    sr_fence.tick()
    assert 'paused' in row(db, 100)['fence_note'] and a.writes == []


def test_a_standby_fences_nothing(two, monkeypatch):
    db, a, b, clock = two
    a.add(100, status='running')
    _failed_over(db, a, [100])
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    # one turn of the loop as a standby: no pass at all
    monkeypatch.setattr(sr_fence, '_running', True)
    calls = []
    monkeypatch.setattr(sr_fence, 'tick', lambda: calls.append(1) or sr_fence.TICK)

    class _Once:
        def __init__(self):
            self.n = 0

        def clear(self):
            pass

        def wait(self, t):
            sr_fence._running = False

        def set(self):
            pass
    monkeypatch.setattr('gevent.event.Event', _Once)
    sr_fence.fence_loop()
    assert calls == [] and a.writes == []


def test_a_row_a_worker_holds_is_left_to_it_and_taken_when_it_lets_go(two):
    db, a, b, clock = two
    g = a.add(100, status='running')
    _failed_over(db, a, [100])
    assert sr_fence.claim('p1-100')
    sr_fence.tick()
    assert a.writes == [] and row(db, 100)['fence_state'] == 'owed'
    sr_fence.let_go('p1-100')
    sr_fence.tick()
    assert g.status == 'stopped' and row(db, 100)['fence_state'] == 'fenced'


def test_a_run_that_took_the_guest_over_after_the_read_is_not_written_over(two, monkeypatch):
    """The pass read the row owed; before its first write a failback (another process, or a
    worker that did not wait for the claim) set its step. The pass writes nothing to PVE for
    it and leaves the row as that run left it."""
    db, a, b, clock = two
    g = a.add(100, status='running')
    _failed_over(db, a, [100])
    real_locate = sr_fence._locate

    def locate_then_taken(c):
        real_locate(c)
        db.execute("UPDATE site_recovery_vms SET sr_phase = 'failing_back', fence_state = 'gone' WHERE vmid = 100")
    monkeypatch.setattr(sr_fence, '_locate', locate_then_taken)
    monkeypatch.setattr(srw_mod(), 'run_alive', lambda plan_id: 'failback')
    sr_fence.tick()
    assert a.writes == [] and g.status == 'running'
    r = row(db, 100)
    assert (r['sr_phase'], r['fence_state']) == ('failing_back', 'gone')


def srw_mod():
    import pegaprox.background.site_recovery as srw
    return srw
