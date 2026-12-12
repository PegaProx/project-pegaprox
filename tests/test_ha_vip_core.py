"""The virtual IP of an HA group, its decision and its runtime on one instance (#625).

The runtime here runs against the fake segment of tests/_ha_vip_fake_net.py, with a lease
view the test sets by hand and a clock it turns: the margins per lease length, a claim
only after a confirmed lease and a fresh probe, renewals by the lease, the drop before
the lease ends, conflicts per mode, what is left on the host from before, the note, and
every way the address goes. tests/test_ha_vip_lease.py and test_ha_vip_manual.py run the
same code in a whole group.

MK Dec 2026 (#625)
"""
import ast
import errno
import inspect
import json
import math
import os
import textwrap

import pytest

from pegaprox.core import ha, ha_vip, ha_vote
from pegaprox.core import ha_vip_net as net
from _ha_vip_fake_net import IFINDEX, Segment, mac_of

ME, B = 'a' * 32, 'b' * 32
VIP4, VIP6 = '192.0.2.100', '2001:db8::100'


class Box:
    """One instance with the fake segment, a clock, and a lease view the test sets."""

    def __init__(self, monkeypatch, mode='auto', v6=False):
        self.t = 1000.0
        self.seg = Segment(lambda n: self.t)
        self.host = self.seg.host('a')
        self.other = self.seg.host('b')
        self.confirms, self.confirm_ok = [], True
        self.audits, self.looks = [], []
        # the lease loop renews every R (4 s at L = 20) unless a test cuts it off
        self.renewing, self.last_round = mode == 'auto', self.t
        self.view = {'role': 'active', 'in_group': True, 'mode': mode, 'active': True, 'holds': True,
                     'lease_until': self.t + 16, 'acting_from': 0.0, 'renewed_at': self.t, 'margin': 6.0,
                     'epoch': 3}
        if mode == 'manual':
            self.view.update(lease_until=0.0, renewed_at=None)
        monkeypatch.setattr(ha_vip, 'NET_FACTORY', lambda instance: self.host)
        monkeypatch.setattr(ha, 'ha_clock', lambda: self.t)
        monkeypatch.setattr(ha_vip, 'lease_view', lambda st=None: dict(self.view))
        monkeypatch.setattr(ha, 'confirm_lease', self._confirm)
        monkeypatch.setattr(ha_vip, '_audit', lambda action, text: self.audits.append((action, text)))
        monkeypatch.setattr(ha, 'watch_once', lambda timeout=10: self.looks.append(self.t) or 'ok')
        self.write({'enabled': True, 'v4': VIP4, 'v6': VIP6 if v6 else '', 'hostname': '', 'announce_s': 60})

    def _confirm(self, need=5.0):
        self.confirms.append((self.t, need))
        return self.confirm_ok

    def write(self, vip, **more):
        st = {'role': 'active', 'epoch': 3, 'instance_id': ME, 'interval': 30, 'pairing': None, 'sync': {},
              'members': {B: {'url': 'https://b.example:5000', 'fingerprint': '', 'public_key': '',
                              'secret_hash': '', 'role_seen': 'standby', 'epoch_seen': 3}}}
        if vip is not None:
            st['vip'] = vip
        st.update(more)
        with open(ha.STATE_FILE, 'w') as fh:
            json.dump(st, fh)
        ha.reset_for_tests()

    def tick(self, n=1, dt=0.5):
        for _ in range(n):
            if self.renewing and self.t - self.last_round >= 4.0:
                self.renew_round()
            ha_vip.tick()
            self.t += dt

    def run(self, seconds, dt=0.5):
        end = self.t + seconds
        while self.t < end:
            self.tick(dt=dt)

    def rt(self):
        return ha_vip.runtime(ME)

    def core(self, fam='v4'):
        return self.rt().cores[fam]

    def renew_round(self):
        """A majority round came back now, as the lease loop would note it."""
        self.view['lease_until'] = max(self.view['lease_until'], self.t + 16)
        self.view['renewed_at'] = self.last_round = self.t

    def held(self, addr=VIP4):
        return self.host.has(addr)


@pytest.fixture
def box(monkeypatch):
    return Box(monkeypatch)


@pytest.fixture
def manual(monkeypatch):
    return Box(monkeypatch, mode='manual')


# --- the rule ----------------------------------------------------------------------------

@pytest.mark.parametrize('lease_s,want', [(15, 4.5), (20, 6.0), (60, 14.0), (120, 26.0)])
def test_the_margin_is_a_round_and_its_timeout_at_least_three_seconds(lease_s, want):
    t = ha_vote.Timings(lease_s)
    assert ha_vip.margin(t) == pytest.approx(want)
    # the kernel lifetime given at the start of a round ends before the lease, with the
    # kernel's overshoot of 1.3 s, and a round later the next renewal is due
    assert t.per_round - ha_vip.margin(t) + 1.3 < t.per_round
    assert ha_vip.margin(t) >= t.R + t.renew_timeout


@pytest.mark.parametrize('lease_s', [15, 20, 60, 120])
def test_a_new_leader_acts_long_after_the_old_one_dropped_the_address(lease_s):
    """The old leader drops at lease_until - margin, its kernel by 1.3 s later; the next
    leader acts more than 35 s (at L 20) after the old lease_until (design 2.3)."""
    t = ha_vote.Timings(lease_s)
    old_until = 100.0
    gone_by = old_until - ha_vip.margin(t) + 1.3
    # a voter promises P from receipt, the winner waits W_take after its vote round
    new_acts = old_until + t.P - t.per_round + t.W_take
    assert gone_by < old_until < new_acts
    assert new_acts - old_until > 35 if lease_s == 20 else True


def test_the_rule_per_mode():
    v = {'role': 'active', 'in_group': True, 'mode': 'auto', 'active': True, 'holds': True,
         'lease_until': 116.0, 'acting_from': 0.0, 'renewed_at': 100.0, 'margin': 6.0, 'epoch': 1}
    r = ha_vip.rule(100.0, v)
    assert r['hold'] and r['claim'] and r['until'] == 110.0 and r['life'] == 10
    assert ha_vip.rule(109.2, v)['hold'] and not ha_vip.rule(109.2, v)['claim']
    assert not ha_vip.rule(110.0, v)['hold']
    assert ha_vip.rule(100.0, dict(v, active=False))['why'] == 'waiting'
    assert ha_vip.rule(100.0, dict(v, active=False, holds=False))['why'] == 'standby'
    # the probe of the claim during the takeover wait, from four seconds before
    early = dict(v, active=False, acting_from=104.0)
    assert ha_vip.rule(100.0, early)['early'] and not ha_vip.rule(99.9, early)['early']
    m = dict(v, mode='manual', lease_until=0.0)
    assert ha_vip.rule(100.0, m)['claim'] and ha_vip.rule(100.0, m)['life'] == ha_vip.MANUAL_LIFETIME
    assert not ha_vip.rule(100.0, dict(m, active=False))['hold']
    assert ha_vip.rule(100.0, dict(v, in_group=False))['why'] == 'not_in_group'


def test_the_lease_view_of_each_role(monkeypatch):
    base = {'role': 'standalone', 'epoch': 0, 'instance_id': ME, 'members': {}}
    assert not ha_vip.lease_view(base)['in_group']
    grp = dict(base, role='active', epoch=2, members={B: {}})
    v = ha_vip.lease_view(grp)
    assert v['in_group'] and v['mode'] == 'manual' and v['active']
    assert not ha_vip.lease_view(dict(grp, role='standby'))['active']
    assert not ha_vip.lease_view(dict(grp, removed={'epoch': 2}))['in_group']
    assert not ha_vip.lease_view(dict(grp, broken='x'))['in_group']
    # a lease in force without a node to ask: not active, whatever the role says
    monkeypatch.setattr(ha, '_lease_mode', lambda st: True)
    monkeypatch.setattr(ha, '_lease_live', lambda st: None)
    v = ha_vip.lease_view(grp)
    assert v['mode'] == 'auto' and not v['active'] and not v['holds']


# --- the claim ---------------------------------------------------------------------------

def test_a_claim_follows_a_clean_probe_and_a_confirmed_lease(box):
    box.tick()
    assert box.seg.probes == [('a', VIP4, [])] and not box.held()
    assert box.core().state == 'probing'
    box.tick()
    assert box.held() and len(box.confirms) == 1
    assert box.confirms[0][1] == pytest.approx(ha_vip.margin(ha_vote.Timings()) + 2)
    add = [c for c in box.host.calls if c[0] == 'add'][0]
    # the kernel lifetime ends by lease_until - margin
    assert add[2] == math.floor(box.view['lease_until'] - 6.0 - add[3])
    assert box.core().state == 'held'
    assert any(a == 'ha.vip_claimed' and 'lease epoch 3 confirmed' in t for a, t in box.audits)
    # announced at once, then at +1 s and +3 s
    box.run(4)
    assert len([a for a in box.seg.announced if a[0] == 'a']) == 3
    assert box.seg.client[VIP4] == mac_of('a')


def test_no_claim_without_a_confirmed_lease(box):
    box.confirm_ok = False
    box.run(5)
    assert not box.held() and len(box.confirms) >= 2
    assert not [c for c in box.host.calls if c[0] == 'add']


def test_counterproof_without_the_confirm_the_claim_would_go_through(box, monkeypatch):
    """The confirm is what holds the claim back: a claim that skips it adds the address."""
    box.confirm_ok = False
    src = textwrap.dedent(inspect.getsource(ha_vip._claim))
    assert 'if not ha.confirm_lease(margin(t) + 2):' in src
    patched = src.replace('if not ha.confirm_lease(margin(t) + 2):', 'if False:')
    ns = dict(ha_vip.__dict__)
    exec(compile(patched, ha_vip.__file__, 'exec'), ns)
    monkeypatch.setattr(ha_vip, '_claim', ns['_claim'])
    box.run(2)
    assert box.held()


def test_no_claim_with_a_probe_older_than_five_seconds(box, monkeypatch):
    box.tick()
    assert box.core().probe is not None
    # the probe came back, and the claim waits past its freshness
    box.t += ha_vip.PROBE_FRESH + 0.1
    monkeypatch.setattr(box.host, 'probe', lambda *a: box.seg.probes.append(('again',)) or [])
    box.tick()
    assert not box.held() and box.seg.probes[-1] == ('again',)


def test_another_host_that_answers_holds_the_claim_off_and_alerts_after_a_minute(box):
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    box.run(10)
    assert not box.held()
    assert box.core().state == 'in_use' and box.core().in_use['macs'] == [mac_of('b')]
    probes = [p for p in box.seg.probes if p[0] == 'a']
    # one probe every RETRY seconds, no more
    assert 2 <= len(probes) <= 3
    assert not box.rt().sent
    box.run(ha_vip.IN_USE_ALERT)
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_conflict']
    # gone: the next probe is clean, and the claim follows
    del box.other.vips[VIP4]
    box.run(ha_vip.RETRY + 1.5)
    assert box.held()


def test_the_takeover_wait_probes_ahead_and_claims_at_acting_from(box):
    box.view.update(active=False, holds=True, acting_from=box.t + 10)
    box.run(5.5)
    assert not box.seg.probes and box.core().state == 'waiting'
    box.run(1.5)
    assert len(box.seg.probes) == 1 and not box.held()
    box.view['active'] = True
    box.t = box.view['acting_from']
    box.tick()
    assert box.held() and len(box.seg.probes) == 1


# --- holding, renewing, dropping -----------------------------------------------------------

def _claimed(box):
    box.tick(2)
    assert box.held()


def test_the_lifetime_follows_the_lease_and_never_past_it(box):
    box.renewing = False
    _claimed(box)
    for _ in range(6):
        box.run(4)
        box.renew_round()
        box.tick()
        rec = box.host.vips[VIP4]
        # the kernel drops it by lease_until - margin, whatever happens to the process now
        assert rec['expires'] <= box.view['lease_until'] - 6.0 + 1e-9
    renews = [c for c in box.host.calls if c[0] == 'renew']
    assert len(renews) == 6


def test_one_lost_round_is_no_blink_and_two_drop_the_address(box):
    box.renewing = False
    _claimed(box)
    t0 = box.t
    box.renew_round()
    box.tick()
    # the round at t0 + 4 is lost, the one at t0 + 8 comes back
    box.run(8)
    box.renew_round()
    box.tick()
    assert box.held()
    t1 = box.t
    # two in a row lost: dropped at lease_until - margin, with the lease still running
    box.run(10)
    assert not box.held()
    assert box.t - t1 <= 10.5
    assert box.t < box.view['lease_until']
    assert box.core().released[0] == 'the lease is ending'
    assert any(a == 'ha.vip_released' and 'the lease is ending' in t for a, t in box.audits)
    assert t0 < t1


def test_a_process_that_stops_loses_the_address_to_the_kernel_before_its_lease_ends(box):
    _claimed(box)
    box.renew_round()
    box.tick()
    lease_until = box.view['lease_until']
    # nothing ticks any more: the kernel alone
    while box.host.has(VIP4):
        box.t += 0.1
    assert box.t < lease_until - 3.0 + 1.3 + 0.1


def test_counterproof_a_lifetime_past_the_lease_would_outlive_it(box, monkeypatch):
    monkeypatch.setattr(ha_vip, 'life_now', lambda until, now: 30)
    _claimed(box)
    lease_until = box.view['lease_until']
    while box.host.has(VIP4):
        box.t += 0.5
    assert box.t > lease_until


def test_announcing_again_wants_a_clean_self_probe_and_a_newer_renewal(box):
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 10})
    box.renewing = False
    t0 = box.t
    _claimed(box)
    box.run(3.5)
    first = len(box.seg.announced)
    assert first == 3
    # rounds come back at +4, +8 and +12, before the announcement is due 10 s after the
    # last one of the claim (+3.5)
    for at in (4, 8, 12):
        box.run(t0 + at - box.t)
        box.renew_round()
    box.run(t0 + 15.5 - box.t)
    # due, probed clean, and no round that started since came back: nothing said
    assert box.held() and len(box.seg.announced) == first
    assert [p for p in box.seg.probes if p[0] == 'a'][-1][2] == []
    box.renew_round()
    box.tick(2)
    assert len(box.seg.announced) == first + 1


def test_counterproof_a_round_from_before_the_due_time_would_do(box, monkeypatch):
    """With the older rule (any round since the last announcement) a leader that was
    renewed before it was due, and never after, would still announce."""
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 10})
    box.renewing = False
    t0 = box.t
    _claimed(box)
    src = textwrap.dedent(inspect.getsource(ha_vip.Core._holding))
    assert "v['renewed_at'] > due" in src
    ns = dict(ha_vip.__dict__)
    exec(compile(textwrap.indent(src.replace("v['renewed_at'] > due", "v['renewed_at'] > (self.announce_mark or 0)"),
                                 '    ').replace('    def _holding', 'class _P(Core):\n    def _holding', 1),
                 ha_vip.__file__, 'exec'), ns)
    monkeypatch.setattr(ha_vip.Core, '_holding', ns['_P']._holding)
    first = 3
    for at in (4, 8, 12):
        box.run(t0 + at - box.t)
        box.renew_round()
    box.run(t0 + 15.5 - box.t)
    assert len(box.seg.announced) == first + 1


def test_a_held_address_removed_on_the_host_is_said_and_taken_again(box):
    _claimed(box)
    del box.host.vips[VIP4]
    box.rt().facts_at = None
    box.tick()
    assert not box.core().held
    assert any(a == 'ha.vip_lost' for a, _t in box.audits)
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_lost']
    box.renew_round()
    box.run(2)
    assert box.held()


def test_a_link_without_carrier_is_said_after_ten_seconds(box):
    _claimed(box)
    box.host.carrier = False
    for _ in range(5):
        box.run(4)
        box.renew_round()
    assert box.core().state == 'link_down'
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_lost']


# --- conflicts -----------------------------------------------------------------------------

def test_auto_a_conflict_the_lease_holder_confirms_and_wins_back(box):
    _claimed(box)
    box.run(55)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    before = len(box.seg.announced)
    box.run(12)
    assert box.held() and box.core().state == 'conflict'
    assert len(box.seg.announced) == before + 1 and box.seg.client[VIP4] == mac_of('a')
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_conflict']
    assert any(a == 'ha.vip_conflict' for a, _t in box.audits)


def test_auto_a_conflict_a_leader_that_cannot_confirm_lets_go(box):
    _claimed(box)
    box.run(55)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    box.confirm_ok = False
    box.run(12)
    assert not box.held()
    assert box.core().released[0] == 'lost the confirm during a conflict'


def test_manual_a_conflict_asks_the_group_and_never_announces(manual):
    box = manual
    _claimed(box)
    box.run(58)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    before = len(box.seg.announced)
    box.run(30)
    assert box.held() and box.core().state == 'conflict'
    assert len(box.seg.announced) == before
    # a look at the group at once and then at most every LOOK_GAP seconds
    assert 2 <= len(box.looks) <= 4
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_conflict']
    # the other one let go: announced again
    del box.other.vips[VIP4]
    box.run(ha_vip.RETRY + 1)
    assert box.core().state == 'held' and len(box.seg.announced) == before + 1


def test_manual_renews_by_lifetime_every_five_seconds(manual):
    box = manual
    _claimed(box)
    box.run(20)
    renews = [c for c in box.host.calls if c[0] == 'renew']
    assert 3 <= len(renews) <= 5 and all(c[2] == ha_vip.MANUAL_LIFETIME for c in renews)
    # a dead process: the kernel lets go within MANUAL_LIFETIME
    t = box.t
    while box.host.has(VIP4):
        box.t += 0.5
    assert box.t - t <= ha_vip.MANUAL_LIFETIME + 1.5


def test_manual_an_active_that_is_one_no_longer_releases(manual):
    box = manual
    _claimed(box)
    box.view['active'] = False
    box.tick()
    assert not box.held()
    assert box.core().released[0] == 'no longer the active instance'


# --- what is on the host already -------------------------------------------------------------

def test_a_static_address_is_never_touched(box):
    box.host.static.append((VIP4, 24))
    box.run(10)
    assert box.core().state == 'static'
    assert not [c for c in box.host.calls if c[0] in ('add', 'delete', 'renew')]


def test_a_foreign_address_on_this_host_is_left_alone(box):
    box.host.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 50}
    box.run(10)
    assert box.core().state == 'foreign' and box.host.has(VIP4)
    assert not [c for c in box.host.calls if c[0] in ('add', 'delete', 'renew')]


def test_one_of_ours_from_before_goes(box):
    box.host.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 30, 'cstamp': 50}
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': 50}])
    box.tick()
    assert not box.host.has(VIP4)
    assert ha_vip._note_entries() == []


def test_the_note_is_on_disk_before_the_address_and_gone_after_it(box, monkeypatch):
    seen = []
    real = box.host.add

    def add(ifindex, addr, valid):
        seen.append(ha_vip._note_entries())
        return real(ifindex, addr, valid)
    monkeypatch.setattr(box.host, 'add', add)
    _claimed(box)
    assert seen and seen[0][0]['addr'] == VIP4 and seen[0][0]['cstamp'] is None
    # with the kernel's creation stamp once it is on
    assert ha_vip._note_entries()[0]['cstamp'] == box.host.vips[VIP4]['cstamp']
    assert oct(os.stat(ha_vip.NOTE_FILE).st_mode & 0o777) == '0o600'
    box.view['active'] = False
    box.tick()
    assert ha_vip._note_entries() == []


def test_boot_cleanup_takes_only_what_the_note_lists(box):
    box.host.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 20, 'cstamp': 50}
    box.host.vips['192.0.2.101'] = {'ifindex': IFINDEX, 'expires': box.t + 20, 'cstamp': 51}
    box.host.static.append(('192.0.2.102', 24))
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': 50},
                        {'family': 'v4', 'addr': '192.0.2.102', 'ifindex': IFINDEX, 'cstamp': None}])
    assert ha_vip.boot_cleanup() == [VIP4]
    assert not box.host.has(VIP4) and box.host.has('192.0.2.101')
    assert ('192.0.2.102', 24) in box.host.static
    assert not os.path.exists(ha_vip.NOTE_FILE)


def test_boot_cleanup_leaves_the_same_address_another_process_added(box):
    """Two instances on one host: the note names the address and the kernel's creation
    stamp of ours; one added later by another process has another stamp."""
    box.host.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 20, 'cstamp': 77}
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': 50}])
    assert ha_vip.boot_cleanup() == []
    assert box.host.has(VIP4)


# --- every way the address goes ----------------------------------------------------------------

def test_release_now_deletes_and_closes_the_runtime(box):
    _claimed(box)
    gone = ha_vip.release_now('restart')
    assert gone == [(VIP4, 'ens18')] and not box.held()
    assert box.rt().closed
    box.run(5)
    assert not box.held()
    assert any(a == 'ha.vip_released' and 'restart' in t for a, t in box.audits)


def test_release_now_natively_says_nothing(box):
    _claimed(box)
    box.audits.clear()
    assert ha_vip.release_now('the lease ran out', native=True) == [(VIP4, 'ens18')]
    assert not box.held() and box.audits == []


def test_a_renewal_decided_before_a_release_is_not_sent(box):
    """release_now from a way out between the decision and the send: the generation moved,
    the renewal stays home and nothing brings the address back."""
    _claimed(box)
    core, rt = box.core(), box.rt()
    gen = rt.gen
    ha_vip.release_now('shutting down', final=False)
    core.held = {'addr': VIP4, 'ifindex': IFINDEX, 'ifname': 'ens18', 'mac': mac_of('a'), 'since': box.t,
                 'until': box.t + 10, 'renewed_for': 0, 'last_renew': box.t, 'expires': box.t + 10,
                 'cstamp': None, 'since_wall': 0}
    ha_vip._renew(rt, 'v4', core, box.t + 10, box.t + 16, gen)
    assert not box.host.has(VIP4)


def test_counterproof_without_the_generation_the_renewal_brings_it_back(box):
    _claimed(box)
    core, rt = box.core(), box.rt()
    ha_vip.release_now('shutting down', final=False)
    core.held = {'addr': VIP4, 'ifindex': IFINDEX, 'ifname': 'ens18', 'mac': mac_of('a'), 'since': box.t,
                 'until': box.t + 10, 'renewed_for': 0, 'last_renew': box.t, 'expires': box.t + 10,
                 'cstamp': None, 'since_wall': 0}
    ha_vip._renew(rt, 'v4', core, box.t + 10, box.t + 16, rt.gen)
    assert box.host.has(VIP4)


def test_a_renewal_after_a_stop_past_the_lease_gives_nothing(box):
    """A process stopped between the decision and the send: the lifetime is worked out from
    the clock as it is at the send, and past the lease there is none."""
    _claimed(box)
    core, rt = box.core(), box.rt()
    until = core.held['until']
    box.t = until + 0.5
    ha_vip._renew(rt, 'v4', core, until, until + 6, rt.gen)
    assert not [c for c in box.host.calls if c[0] == 'renew']


@pytest.mark.parametrize('change,why', [({'enabled': False}, 'the virtual IP was switched off'),
                                        (None, 'the virtual IP was removed'),
                                        ({'v4': '192.0.2.110'}, 'the address changed')])
def test_a_new_config_releases_what_no_longer_applies(box, change, why):
    _claimed(box)
    if change is None:
        box.write(None)
    else:
        box.write(dict({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 60}, **change))
    assert ha_vip.drop_unwanted() == ['v4']
    assert not box.held() and box.core().released[0] == why


def test_leaving_the_group_releases_and_forgets(box):
    _claimed(box)
    assert os.path.exists(ha_vip.NOTE_FILE)
    ha_vip.left_group('left the group')
    assert not box.held() and not os.path.exists(ha_vip.NOTE_FILE)
    box.view['in_group'] = False
    box.run(5)
    assert not box.held() and box.core().state == 'not_in_group'


def test_no_privileges_no_address(box):
    box.host.priv.update(net_admin=False)
    box.run(5)
    assert box.core().state == 'no_privileges' and 'CAP_NET_ADMIN' in box.core().why
    assert not box.seg.probes


def test_nothing_off_linux(box, monkeypatch):
    monkeypatch.setattr(ha_vip, '_linux', lambda: False)
    box.run(5)
    assert box.core().state == 'unsupported' and not box.seg.probes and not box.held()


def test_both_families(monkeypatch):
    box = Box(monkeypatch, v6=True)
    _claimed(box)
    assert box.held(VIP6)
    assert [c[1] for c in box.host.calls if c[0] == 'add'] == [VIP4, VIP6]


def test_a_standby_on_the_link_observes_the_address(box):
    box.view.update(role='standby', active=False, holds=False)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    box.run(65)
    probes = [p for p in box.seg.probes if p[0] == 'a']
    assert len(probes) == 3 and probes[-1][2] == [mac_of('b')]
    assert ha_vip.peer_block()['observed'] == {'v4': [mac_of('b')]}


def test_the_holder_hears_from_members_that_nobody_answers(box):
    _claimed(box)
    box.rt().seen[B] = {'at': ha_vip.time.monotonic(), 'block': {'v': 1, 'observed': {'v4': []}}, 'when': ''}
    for _ in range(35):
        box.run(4)
        box.renew_round()
        box.rt().seen[B]['at'] = ha_vip.time.monotonic()
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_unreachable']


# --- the interface ---------------------------------------------------------------------------------

def _links(*names):
    return [{'index': i + 2, 'name': n, 'type': net.ARPHRD_ETHER, 'flags': net.IFF_UP | net.IFF_LOWER_UP,
             'up': True, 'carrier': True, 'operstate': net.IF_OPER_UP, 'mac': f'52:54:00:00:00:{i:02x}'}
            for i, n in enumerate(names)]


def _addr(index, addr, plen, flags=0):
    return {'family': 'v6' if ':' in addr else 'v4', 'addr': addr, 'prefixlen': plen, 'flags': flags, 'scope': 0,
            'index': index, 'preferred': net.INFINITY_LIFE_TIME, 'valid': net.INFINITY_LIFE_TIME, 'cstamp': 1}


def test_the_interface_in_the_subnet_is_found():
    links = _links('ens18', 'ens19')
    addrs = [_addr(2, '192.0.2.1', 24), _addr(3, '198.51.100.1', 24)]
    link, why = net.resolve(VIP4, '', links, addrs, route=lambda a: None)
    assert link['name'] == 'ens18' and why == ''
    assert net.resolve('203.0.113.5', '', links, addrs, route=lambda a: None)[1] == \
        'no interface of this host is in a subnet with 203.0.113.5'
    # the network and broadcast address of the subnet are no host
    assert net.resolve('192.0.2.255', '', links, addrs, route=lambda a: None)[0] is None
    assert net.resolve('192.0.2.0', '', links, addrs, route=lambda a: None)[0] is None


def test_several_interfaces_go_by_the_route_or_want_a_name():
    links = _links('ens18', 'ens19')
    addrs = [_addr(2, '192.0.2.1', 24), _addr(3, '192.0.2.2', 24)]
    assert net.resolve(VIP4, '', links, addrs, route=lambda a: 3)[0]['name'] == 'ens19'
    link, why = net.resolve(VIP4, '', links, addrs, route=lambda a: None)
    assert link is None and 'several interfaces are in a subnet with 192.0.2.100: ens18, ens19' in why
    assert net.resolve(VIP4, 'ens19', links, addrs)[0]['name'] == 'ens19'
    assert 'there is no interface nope' in net.resolve(VIP4, 'nope', links, addrs)[1]


def test_what_does_not_count_for_the_subnet():
    links = _links('ens18') + [{'index': 9, 'name': 'lo', 'type': 772, 'flags': net.IFF_UP | net.IFF_LOOPBACK,
                                'up': True, 'carrier': True, 'operstate': 0, 'mac': '00:00:00:00:00:00'}]
    for rec in ([_addr(2, '192.0.2.1', 24, net.IFA_F_DEPRECATED)], [_addr(2, '192.0.2.1', 24, net.IFA_F_TENTATIVE)],
                [_addr(2, '192.0.2.1', 32)], [_addr(9, '192.0.2.1', 24)], [_addr(2, VIP4, 24)]):
        assert net.resolve(VIP4, '', links, rec, route=lambda a: None)[0] is None, rec
    assert net.resolve('fe80::5', '', links, [_addr(2, 'fe80::1', 64)], route=lambda a: None)[0] is None
    down = [dict(links[0], up=False, flags=0)]
    assert net.resolve(VIP4, '', down, [_addr(2, '192.0.2.1', 24)], route=lambda a: None)[0] is None


# --- the config ---------------------------------------------------------------------------------------

@pytest.mark.parametrize('addr,fam,ok', [
    ('192.0.2.100', 'v4', True), ('10.0.0.5', 'v4', True), ('2001:db8::5', 'v6', True),
    ('127.0.0.1', 'v4', False), ('169.254.1.1', 'v4', False), ('224.0.0.5', 'v4', False), ('0.0.0.0', 'v4', False),
    ('0.1.2.3', 'v4', False), ('255.255.255.255', 'v4', False), ('240.0.0.1', 'v4', False),
    ('fe80::1', 'v6', False), ('ff02::1', 'v6', False), ('::', 'v6', False), ('::1', 'v6', False),
    ('::ffff:192.0.2.1', 'v6', False), ('192.0.2.1', 'v6', False), ('2001:db8::1', 'v4', False), ('x', 'v4', False)])
def test_which_addresses_a_lan_can_use(addr, fam, ok):
    assert (ha_vip.address_problem(addr, fam) == '') is ok


def test_a_config_is_taken_whole_or_not_at_all():
    good = {'enabled': True, 'v4': '192.0.2.100', 'v6': '2001:DB8::100', 'hostname': 'PegaProx.Example.com.',
            'announce_s': 60}
    cfg = ha_vip.clean_config(good)
    assert cfg['v6'] == '2001:db8::100' and cfg['hostname'] == 'pegaprox.example.com'
    for bad in ({'v4': '127.0.0.1'}, {'announce_s': 5}, {'announce_s': True}, {'hostname': 'bad host'},
                {'v4': '', 'v6': ''}, {'v4': 5}):
        assert ha_vip.clean_config(dict(good, **bad)) is None, bad
    assert ha_vip.clean_config('x') is None
    assert ha_vip.clean_config(dict(good, enabled='yes'))['enabled'] is False


def test_interface_names():
    assert ha_vip.clean_iface('ens18') == 'ens18' and ha_vip.clean_iface('vmbr0.20') == 'vmbr0.20'
    assert ha_vip.clean_iface(' ') == ''
    for bad in ('a' * 16, 'a/b', 'a b', '-x', 5, None):
        assert ha_vip.clean_iface(bad) is None
    assert ha.__dict__['_clean_iface']('bond0') == 'bond0' and ha.__dict__['_clean_iface']('a' * 16) is None


def test_the_fix_of_each_install_path():
    drop_in = ha_vip.privilege_fix('apt')
    assert drop_in == ha_vip.privilege_fix('source')
    assert ha_vip.DROP_IN_TEXT == '[Service]\nAmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n'
    assert "printf '[Service]\\nAmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\\n'" in drop_in
    assert 'daemon-reload' in drop_in and 'pegaprox.service.d/60-virtual-ip.conf' in drop_in
    assert ha_vip.privilege_fix('docker') == 'docker compose -f docker-compose.yml -f docker-compose.vip.yml up -d'
    assert ha_vip.privilege_fix('rpm') == ''


# --- the claim confirms right before it adds (design 13.3) ---------------------------------------------

def _calls_in_order(fn):
    tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    out = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')
            out.append((node.lineno, node.col_offset, name))
    return [n for _l, _c, n in sorted(out)]


def test_the_claim_confirms_the_lease_right_before_it_adds():
    calls = _calls_in_order(ha_vip._claim)
    assert 'confirm_lease' in calls and 'add' in calls
    first_confirm, add = calls.index('confirm_lease'), calls.index('add')
    assert first_confirm < add
    between = calls[first_confirm:add]
    # nothing that waits between the confirm and the add, and the lease is read again
    assert not {'sleep', 'wait', 'probe', 'spawn', '_spawn'} & set(between)
    assert 'lease_view' in between and 'rule' in between and 'ha_clock' in between


def test_counterproof_the_order_check_sees_a_claim_without_its_confirm():
    def _claim_wrong(rt, fam, core, addr, fact, gen):
        rt.net.add(1, addr, 10)
        return ha.confirm_lease(5)
    calls = _calls_in_order(_claim_wrong)
    assert calls.index('add') < calls.index('confirm_lease')


def test_the_netlink_writes_wait_on_nothing_under_the_lock():
    """Under the native lock only attribute reads, the clock and the netlink call: a yield
    there would hold the signal handler and the watchdog thread."""
    for fn in (ha_vip._claim, ha_vip._renew, ha_vip._release_family, ha_vip.release_now):
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
        for node in ast.walk(tree):
            if isinstance(node, ast.With) and any('lock' in ast.unparse(i.context_expr) for i in node.items):
                names = {getattr(c.func, 'attr', getattr(c.func, 'id', '')) for c in ast.walk(node)
                         if isinstance(c, ast.Call)}
                assert not names & {'sleep', 'confirm_lease', 'lease_view', '_load', 'probe', 'announce',
                                    '_note_set', '_audit', 'warning', 'info', 'error'}, (fn.__name__, names)


# --- the ways out of the process (design 6) ------------------------------------------------------

class _NoThread:
    started = []

    def __init__(self, target=None, daemon=None, name=None):
        self.name = name

    def start(self):
        _NoThread.started.append(self.name)


class _Left(BaseException):
    pass


def _no_way_out(monkeypatch, seen):
    """leave_process and the watchdog end in execv or _exit: here they raise instead, and
    what is still held at that moment is written down."""
    def stop(*a, **k):
        raise _Left()
    monkeypatch.setattr(os, 'execv', stop)
    monkeypatch.setattr(os, '_exit', stop)
    monkeypatch.setattr(ha, 'kill_children', lambda: seen.append(('kill', ha_vip._runtimes[ME].cores['v4'].held)))


def test_restart_process_gives_it_up_before_its_wait(box, monkeypatch):
    _claimed(box)
    monkeypatch.setattr(ha.threading, 'Thread', _NoThread)
    ha.restart_process('promoted to active')
    assert not box.held() and box.rt().closed
    assert any('promoted to active' in t for a, t in box.audits if a == 'ha.vip_released')


def test_counterproof_restart_process_without_its_hook_leaves_it(box, monkeypatch):
    _claimed(box)
    monkeypatch.setattr(ha.threading, 'Thread', _NoThread)
    monkeypatch.setattr(ha, '_vip', lambda fn, *a, **k: None)
    ha.restart_process('promoted to active')
    assert box.held()


def test_leave_process_gives_it_up_before_the_children_and_the_exec(box, monkeypatch):
    _claimed(box)
    seen = []
    _no_way_out(monkeypatch, seen)
    with pytest.raises(_Left):
        ha.leave_process()
    assert seen == [('kill', None)] and not box.held()


def test_the_watchdog_gives_it_up_natively_and_says_nothing(box, monkeypatch):
    _claimed(box)
    seen = []
    _no_way_out(monkeypatch, seen)
    box.audits.clear()
    with pytest.raises(_Left):
        ha._watchdog_leave('the lease ran out and the process did not step down')
    assert not box.held() and box.audits == []


def test_a_step_down_and_leaving_the_group_give_it_up(box, monkeypatch):
    _claimed(box)
    assert ha.step_down(4, B)
    # a standby now: released, and the runtime goes on (the restart follows from the caller)
    assert not box.held() and not box.rt().closed
    assert any('stepped down' in t for a, t in box.audits if a == 'ha.vip_released')
    box.tick(2)
    assert box.held()
    ha._group_left(ME, '')
    assert not box.held() and not os.path.exists(ha_vip.NOTE_FILE)


def test_every_lease_event_that_moves_the_lead_wakes_the_runtime(box, monkeypatch):
    woken = []
    monkeypatch.setattr(ha_vip, 'poke', lambda: woken.append(True))
    monkeypatch.setattr(ha, 'restart_process', lambda why: None)
    monkeypatch.setattr(ha, 'kill_children', lambda: None)
    rt = ha._rt()
    for name in ('step_down', 'lease_lost', 'acting_stop', 'boot_standby', 'acting', 'booted'):
        ha._lease_event(rt, name, {'why': 'test', 'acting_from': 0.0, 'epoch': 3})
    assert len(woken) == 6


def _app_function(name):
    import pegaprox.app as app
    tree = ast.parse(inspect.getsource(app))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node
    raise AssertionError(name)


def _order(fn, names):
    calls = sorted((c.lineno, c.col_offset, ast.unparse(c.func)) for c in ast.walk(fn) if isinstance(c, ast.Call))
    return [next(i for i, (_l, _c, n) in enumerate(calls) if n.endswith(name)) for name in names]


def test_the_signal_handler_gives_it_up_before_it_stops_the_servers():
    server = _app_function('_start_gevent_server')
    handler = next(n for n in ast.walk(server) if isinstance(n, ast.FunctionDef) and n.name == 'signal_handler')
    release, stop = _order(handler, ['ha_vip.release_now', 'spawn'])
    assert release < stop
    # and the runtime starts once the listeners are bound, right before serving
    start, serve = _order(server, ['ha_vip.start', 'http_server.serve_forever'])
    assert start < serve


def test_the_start_cleans_up_right_after_the_lock_of_the_config_directory():
    main = _app_function('main')
    lock, cleanup, boot = _order(main, ['ha.lock_config_dir', 'ha_vip.boot_cleanup', 'ha.check_peer_at_boot'])
    assert lock < cleanup < boot
