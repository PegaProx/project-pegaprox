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
    monkeypatch.setattr(box.host, 'probe', lambda *a, **kw: box.seg.probes.append(('again',)) or [])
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
    before = box.host.addresses()
    ha_vip.release_now('shutting down', final=False)
    core.held = {'addr': VIP4, 'ifindex': IFINDEX, 'ifname': 'ens18', 'mac': mac_of('a'), 'since': box.t,
                 'until': box.t + 10, 'renewed_for': 0, 'last_renew': box.t, 'expires': box.t + 10,
                 'cstamp': None, 'since_wall': 0}
    # the same dump as the counterproof below, from a moment before the release: only the
    # generation tells the two apart
    box.host.addresses = lambda: before
    ha_vip._renew(rt, 'v4', core, box.t + 10, box.t + 16, gen)
    assert not [c for c in box.host.calls if c[0] == 'renew']
    assert not box.host.has(VIP4)


def test_counterproof_without_the_generation_the_renewal_brings_it_back(box, monkeypatch):
    _claimed(box)
    core, rt = box.core(), box.rt()
    before = box.host.addresses()
    ha_vip.release_now('shutting down', final=False)
    core.held = {'addr': VIP4, 'ifindex': IFINDEX, 'ifname': 'ens18', 'mac': mac_of('a'), 'since': box.t,
                 'until': box.t + 10, 'renewed_for': 0, 'last_renew': box.t, 'expires': box.t + 10,
                 'cstamp': None, 'since_wall': 0}
    # the look at the host right before the renewal would stop it as well: here it still
    # sees the address (a dump from a moment before the release)
    monkeypatch.setattr(box.host, 'addresses', lambda: before)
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
    assert ha_vip.peer_block()['observed_addr'] == {'v4': VIP4}


def test_the_holder_hears_from_members_that_nobody_answers(box):
    _claimed(box)
    box.rt().seen[B] = {'at': ha_vip.time.monotonic(), 'when': '',
                        'block': {'v': 1, 'observed': {'v4': []}, 'observed_addr': {'v4': VIP4}}}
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
    for fn in (ha_vip._claim, ha_vip._renew, ha_vip._release_family, ha_vip.release_now, ha_vip._drop_stale):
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
    # as a standby it takes nothing
    box.view.update(active=False, holds=False, role='standby')
    box.tick(2)
    assert not box.held() and not box.rt().closed
    # and the runtime was not closed: leading again, it takes the address
    box.view.update(active=True, holds=True, role='active')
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
    # and the runtime starts before the handlers go in, and before serving: starting it
    # yields to the hub, and a stop() a SIGTERM queued in that gap would be undone when
    # serve_forever binds its listener
    start, sig, serve = _order(server, ['ha_vip.start', 'signal.signal', 'http_server.serve_forever'])
    assert start < sig < serve


def test_the_start_cleans_up_right_after_the_lock_of_the_config_directory():
    main = _app_function('main')
    lock, cleanup, boot = _order(main, ['ha.lock_config_dir', 'ha_vip.boot_cleanup', 'ha.check_peer_at_boot'])
    assert lock < cleanup < boot


def test_the_start_holds_the_two_capabilities_back_from_children_before_anything_else():
    main = _app_function('main')
    hold, lock = _order(main, ['ha_vip_net.hold_back_from_children', 'ha.lock_config_dir'])
    assert hold < lock
    # the first thing main does, past its docstring and imports: no thread runs yet
    first = [n for n in main.body if not isinstance(n, (ast.Import, ast.ImportFrom))][1]
    assert ast.unparse(first) == 'ha_vip_net.hold_back_from_children()'


def test_both_restarts_in_place_hand_the_capabilities_on_right_before_the_exec():
    for fn in (ha.leave_process, ha._watchdog_leave):
        calls = [n for n in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(fn)))) if isinstance(n, ast.Call)]
        names = [ast.unparse(c.func) for c in sorted(calls, key=lambda c: (c.lineno, c.col_offset))]
        assert names.index('_caps_for_exec') + 1 == names.index('os.execv'), (fn.__name__, names)


# --- two interfaces in the subnet: the one it is on stays ----------------------------------------

def _route(dst, plen, oif, table=net.RT_TABLE_MAIN, prio=0, rtype=net.RTN_UNICAST, gws=()):
    import ipaddress
    return {'family': 'v4', 'dst': ipaddress.ip_network(f'{dst}/{plen}'), 'table': table, 'type': rtype,
            'oif': oif, 'priority': prio, 'gateways': list(gws)}


def test_the_route_is_read_from_the_main_table_where_the_address_of_this_host_does_not_count():
    """Once the address is on this host a route lookup answers with its local route (lo):
    the interface is read from the main table, which never has that one."""
    local = _route(VIP4, 32, 1, table=net.RT_TABLE_LOCAL, rtype=2)
    both = [_route('192.0.2.0', 24, 2), _route('192.0.2.0', 24, 3)]
    assert net.main_route_oif(VIP4, [local] + both) == 2
    # the lower metric, then the longer prefix
    assert net.main_route_oif(VIP4, [_route('192.0.2.0', 24, 2, prio=100), _route('192.0.2.0', 24, 3)]) == 3
    assert net.main_route_oif(VIP4, both + [_route('192.0.2.64', 26, 4)]) == 4
    # a default route says where a gateway is, never where a host of the subnet is
    assert net.main_route_oif('203.0.113.9', both) is None
    gw = _route('0.0.0.0', 0, 2, gws=['192.0.2.254'])
    assert net.main_route_oif('203.0.113.9', both + [gw]) == 2
    assert net.gateways([local, gw] + both) == ['192.0.2.254']


def test_the_interface_it_holds_on_stays_while_it_is_in_the_subnet():
    links = _links('nic0', 'nic1')
    addrs = [_addr(2, '192.0.2.1', 24), _addr(3, '192.0.2.2', 24)]
    assert net.resolve(VIP4, '', links, addrs, route=lambda a: 2, keep=3)[0]['name'] == 'nic1'
    # out of the subnet: the route decides again
    assert net.resolve(VIP4, '', links, [addrs[0], _addr(3, '198.51.100.2', 24)], route=lambda a: None,
                       keep=3)[0]['name'] == 'nic0'


def _second_nic(box, addr='192.0.2.21/24'):
    box.host.extra.append({'name': 'ens19', 'mac': '52:54:00:aa:01:10', 'addr': addr})


def _lookup_turns_local(box, monkeypatch):
    """As a route lookup answers: the interface before the add, lo (1) once it is on."""
    monkeypatch.setattr(box.host, 'route_oif', lambda addr: 1 if box.host.has(VIP4) else IFINDEX)


def test_two_interfaces_in_the_subnet_and_the_address_stays_on_its_own(manual, monkeypatch):
    """The interface on automatic and a second one in the subnet: the holder keeps the
    address where it is, one claim and no release."""
    box = manual
    _second_nic(box)
    _lookup_turns_local(box, monkeypatch)
    box.run(40)
    assert box.held() and box.core().state == 'held'
    assert len([c for c in box.host.calls if c[0] == 'add']) == 1
    assert not [c for c in box.host.calls if c[0] == 'delete']
    assert not [a for a, _t in box.audits if a == 'ha.vip_released']


def test_counterproof_without_keeping_its_interface_the_address_flaps(manual, monkeypatch):
    box = manual
    _second_nic(box)
    _lookup_turns_local(box, monkeypatch)
    real = net.resolve
    monkeypatch.setattr(ha_vip.ha_vip_net, 'resolve', lambda *a, keep=None, **k: real(*a, **k))
    box.run(40)
    assert len([c for c in box.host.calls if c[0] == 'add']) > 3
    assert any('several interfaces are in a subnet' in t for a, t in box.audits if a == 'ha.vip_released')


# --- its own other interfaces answer too ---------------------------------------------------------

def test_a_second_interface_of_the_holder_on_the_link_is_no_other_holder(manual):
    """Linux answers ARP for every address of the host on every interface: the holder's own
    ens19 on the same link answers its self-probe. That is never a conflict."""
    box = manual
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 10}, vip_iface='ens18')
    _second_nic(box, addr='')
    _claimed(box)
    box.seg.foreign[VIP4] = '52:54:00:aa:01:10'
    box.run(60)
    assert box.core().state == 'held' and not box.core().conflict
    assert not box.rt().sent and not box.looks
    assert len([a for a in box.seg.announced if a[0] == 'a']) >= 7
    mine = [o for h, _a, o in box.seg.probe_opts if h == 'a']
    assert mine and all('52:54:00:aa:01:10' in o['ignore'] for o in mine)


def test_counterproof_without_its_own_macs_it_hears_itself_and_says_conflict(manual, monkeypatch):
    box = manual
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 10}, vip_iface='ens18')
    _second_nic(box, addr='')
    monkeypatch.setattr(ha_vip, 'own_macs', lambda links: [])
    _claimed(box)
    box.seg.foreign[VIP4] = '52:54:00:aa:01:10'
    box.run(30)
    assert box.core().state == 'conflict' and [a['metric'] for a in box.rt().sent] == ['ha_vip_conflict']


# --- two claims at the same moment (RFC 5227 2.1.1) ------------------------------------------------

def test_a_claim_that_hears_a_lower_mac_probe_too_leaves_it_to_that_one(manual):
    box = manual
    box.seg.rivals[VIP4] = ['52:54:00:00:00:01']
    box.tick(2)
    assert not box.held() and box.core().state == 'probing'
    assert '52:54:00:00:00:01 asks for it at the same time' in box.core().why
    assert [o['contend'] for h, _a, o in box.seg.probe_opts if h == 'a'] == [True]
    # that one took it and answers: waiting, never two
    box.seg.rivals.clear()
    box.seg.foreign[VIP4] = '52:54:00:00:00:01'
    box.run(ha_vip.RETRY + 2)
    assert not box.held() and box.core().state == 'in_use'


def test_a_claim_that_hears_a_higher_mac_probe_goes_on(manual):
    box = manual
    box.seg.rivals[VIP4] = ['52:54:00:ff:00:01']
    box.tick(2)
    assert box.held()


def test_counterproof_without_the_rivals_both_would_claim(manual, monkeypatch):
    box = manual
    box.seg.rivals[VIP4] = ['52:54:00:00:00:01']
    monkeypatch.setattr(ha_vip.Core, '_rivals', staticmethod(lambda p, fact: []))
    box.tick(2)
    assert box.held()


def test_a_standby_looks_with_a_plain_request_from_its_own_address(box):
    """A look is no probe: a member that claims at that moment does not take it for a rival."""
    box.view.update(role='standby', active=False, holds=False)
    box.tick()
    assert box.seg.probe_opts[-1][2] == {'ignore': [mac_of('a')], 'src': '192.0.2.1', 'contend': False}


def test_a_second_holder_shows_right_after_the_claim(manual):
    """The probes of two claims can still just miss each other: a self-probe once the
    claim's announcements went finds the other in seconds, not at the next announcement."""
    box = manual
    _claimed(box)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    box.run(ha_vip.POST_CLAIM_PROBE + 1)
    assert box.core().state == 'conflict' and box.looks


def test_counterproof_without_its_own_period_the_self_probe_waits_for_the_announcement(manual, monkeypatch):
    box = manual
    monkeypatch.setattr(ha_vip, 'POST_CLAIM_PROBE', 1e9)
    monkeypatch.setattr(ha_vip, 'SELF_PROBE_EVERY', 1e9)
    _claimed(box)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    box.run(30)
    assert box.core().state == 'held' and not box.looks


def test_the_holder_asks_for_its_address_every_ten_seconds_whatever_announce_s_is(box):
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 600})
    _claimed(box)
    start = len([p for p in box.seg.probes if p[0] == 'a'])
    box.run(60)
    asked = len([p for p in box.seg.probes if p[0] == 'a']) - start
    assert 5 <= asked <= 7


# --- another host next to the holder (a VM resumed after its lease) --------------------------------

def _looked(box, macs, at, addr=VIP4):
    box.rt().seen[B] = {'at': ha_vip.time.monotonic(), 'when': '',
                        'block': {'v': 1, 'observed': {'v4': macs}, 'observed_at': {'v4': at},
                                  'observed_addr': {'v4': addr}}}


def test_a_member_that_heard_another_host_has_the_holder_take_the_caches_back(box):
    """Its kernel announced the address on the resume (no PegaProx involved) and let go
    seconds later: the holder's own probe hears nobody by then, but the member's look
    heard both. The holder asks, and announces once a round came back since."""
    _claimed(box)
    box.run(20)
    box.seg.client[VIP4] = mac_of('b')
    _looked(box, [mac_of('a'), mac_of('b')], '2026-12-12T10:00:00Z')
    before = len(box.seg.announced)
    box.run(6)
    assert box.seg.client[VIP4] == mac_of('a') and len(box.seg.announced) == before + 1
    assert box.core().state == 'held' and box.core().suspect is None
    # the same look is acted on once: that announcement and its two repeats, one with each
    # round that comes back (one gratuitous ARP can be lost), and then nothing more
    box.run(20)
    assert len(box.seg.announced) == before + 1 + len(ha_vip.BURST)
    box.run(20)
    assert len(box.seg.announced) == before + 1 + len(ha_vip.BURST)


def test_a_member_that_heard_another_host_that_still_answers_is_a_conflict(box):
    _claimed(box)
    box.run(20)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    _looked(box, [mac_of('a'), mac_of('b')], '2026-12-12T10:00:00Z')
    box.run(2)
    assert box.core().state == 'conflict' and box.seg.client[VIP4] == mac_of('a')
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_conflict']


def test_counterproof_without_the_look_of_the_member_the_caches_stay_on_the_other(box, monkeypatch):
    _claimed(box)
    box.run(20)
    monkeypatch.setattr(ha_vip, '_check_observers', lambda rt, cfg, now: None)
    box.seg.client[VIP4] = mac_of('b')
    _looked(box, [mac_of('a'), mac_of('b')], '2026-12-12T10:00:00Z')
    box.run(20)
    assert box.seg.client[VIP4] == mac_of('b')


# --- a renewal never puts back what something on the host removed ----------------------------------

def test_an_address_removed_right_before_its_renewal_goes_the_way_of_a_lost_one(manual):
    """Removed after the facts were read and before the renewal: the facts still say held,
    and a renewal would create it again (a replace does), without a probe or a word."""
    box = manual
    _claimed(box)
    box.run(4)
    renews = len([c for c in box.host.calls if c[0] == 'renew'])
    del box.host.vips[VIP4]
    assert box.rt().facts_at is not None
    box.run(1.5)
    assert len([c for c in box.host.calls if c[0] == 'renew']) == renews
    assert any(a == 'ha.vip_lost' for a, _t in box.audits)
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_lost']
    # back through the claim path: a probe, then an add
    box.run(3)
    assert box.held() and len([c for c in box.host.calls if c[0] == 'add']) == 2


def test_counterproof_without_the_look_the_renewal_puts_it_back_silently(manual, monkeypatch):
    box = manual
    _claimed(box)
    box.run(4)
    before = box.host.addresses()
    del box.host.vips[VIP4]
    monkeypatch.setattr(box.host, 'addresses', lambda: before)
    box.run(1.5)
    assert box.host.has(VIP4) and not any(a == 'ha.vip_lost' for a, _t in box.audits)


# --- a signal while a section holds the lock --------------------------------------------------------

SIGNAL_SCRIPT = r'''
import json, os, signal, sys
from gevent import monkey
monkey.patch_all()
sys.path.insert(0, sys.argv[1])
os.environ['PEGAPROX_CONFIG_DIR'] = sys.argv[2]
from pegaprox.core import ha, ha_vip
ha.STATE_FILE = os.path.join(sys.argv[2], 'ha_state.json')
ha_vip.NOTE_FILE = os.path.join(sys.argv[2], 'ha_vip.json')
said = []
there = {'on': True}


class Net(ha_vip._NoNet):
    def addresses(self):
        return [{'family': 'v4', 'addr': '192.0.2.10', 'index': 2, 'prefixlen': 32, 'flags': 0x220,
                 'valid': 9, 'preferred': 0, 'cstamp': 1}] if there['on'] else []

    def renew(self, ifindex, addr, valid):
        said.append('renew')
        # SIGTERM while the section holds the lock: the handler runs right here
        os.kill(os.getpid(), signal.SIGTERM)
        # and the kernel creates the address on a replace
        there['on'] = True
        said.append('renew sent')

    def delete(self, ifindex, addr):
        said.append('delete')
        was, there['on'] = there['on'], False
        return was


ha_vip.NET_FACTORY = lambda instance: Net()
rt = ha_vip.runtime('a' * 32)
core = rt.cores['v4']
core.held = {'addr': '192.0.2.10', 'ifindex': 2, 'ifname': 'eth0', 'mac': '52:54:00:aa:00:01', 'since': 0,
             'until': None, 'renewed_for': None, 'last_renew': 0, 'expires': 20, 'cstamp': 1, 'since_wall': 0}


def handler(signum, frame):
    # what app.py's handler does first
    said.append('handler')
    gone = ha_vip.release_now('shutting down', audit=False)
    said.append(f'handler done {len(gone)}')


signal.signal(signal.SIGTERM, handler)
ha.ha_clock = lambda: 1.0
out = ha_vip._renew(rt, 'v4', core, None, None, rt.gen)
print(json.dumps({'said': said, 'out': out, 'on': there['on'], 'closed': rt.closed, 'held': core.held is not None}))
'''


def test_a_sigterm_in_the_middle_of_a_renewal_neither_hangs_nor_leaves_the_address(tmp_path):
    """The handler runs on the thread whose greenlet holds the lock: it goes on without it,
    and the renewal it interrupted takes back what it sent."""
    import subprocess
    import sys
    script = tmp_path / 'sig.py'
    script.write_text(SIGNAL_SCRIPT)
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        out = subprocess.run([sys.executable, str(script), root, str(tmp_path)], capture_output=True, text=True,
                             timeout=30)
    except subprocess.TimeoutExpired:
        pytest.fail('the process hung in its signal handler')
    assert out.returncode == 0, out.stderr[-2000:]
    got = json.loads(out.stdout.strip().splitlines()[-1])
    assert got['said'][:4] == ['renew', 'handler', 'delete', 'handler done 1'], got
    # the renewal put it back after the handler: its section took it away again
    assert got['said'][4:] == ['renew sent', 'delete'] and got['on'] is False, got
    assert got['closed'] and not got['held'] and got['out'] == ''


# --- an address something on this host put in place of ours --------------------------------------

CFG = {'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 60}


def _fam(addr):
    return 'v6' if ':' in addr else 'v4'


def _swap_in_static(box, addr, plen):
    """A network manager takes ours away and the host's configuration puts the same
    address on the same interface, after this tick's facts were read: they still say held."""
    box.host.vips.pop(addr)
    box.host.static.append((addr, plen))


def _touched(box, since, addr, kinds=('add', 'renew', 'delete')):
    return [c for c in box.host.calls[since:] if c[0] in kinds and c[1] == addr]


@pytest.mark.parametrize('addr,plen', [(VIP4, 32), (VIP6, 64)])
def test_an_address_put_in_place_of_ours_is_never_renewed(monkeypatch, addr, plen):
    """An IPv6 replace takes over whatever has the address, an IPv4 one a /32 in the same
    place: the renewal would make the host's own address PegaProx's, with a lifetime."""
    box = Box(monkeypatch, v6=True)
    box.renewing = False
    _claimed(box)
    assert box.held(VIP6)
    box.tick()
    assert box.rt().facts_at is not None
    _swap_in_static(box, addr, plen)
    calls = len(box.host.calls)
    box.renew_round()
    box.tick()
    assert not _touched(box, calls, addr)
    assert box.core(_fam(addr)).held is None
    assert (addr, plen) in box.host.static and not box.host.has(addr)
    assert ha_vip.facts_for(box.rt(), _fam(addr), addr, '', box.t, force=True)['present'] == 'static'
    box.renewing = True
    box.run(10)
    assert box.core(_fam(addr)).state == 'static' and not _touched(box, calls, addr)


def test_counterproof_by_address_and_interface_alone_the_host_address_is_renewed(box, monkeypatch):
    box.renewing = False
    _claimed(box)
    box.tick()
    monkeypatch.setattr(ha_vip, '_owned', lambda rec, h: rec['addr'] == h['addr'] and rec['index'] == h['ifindex'])
    _swap_in_static(box, VIP4, 32)
    calls = len(box.host.calls)
    box.renew_round()
    box.tick()
    assert _touched(box, calls, VIP4, ('renew',))


@pytest.mark.parametrize('addr,plen', [(VIP4, 32), (VIP6, 64)])
def test_an_address_put_in_place_of_ours_is_never_deleted(monkeypatch, addr, plen):
    box = Box(monkeypatch, v6=True)
    _claimed(box)
    box.tick()
    _swap_in_static(box, addr, plen)
    calls = len(box.host.calls)
    # the lead goes, on the facts read before the swap
    box.view['active'] = False
    box.tick()
    assert box.core(_fam(addr)).held is None
    assert not _touched(box, calls, addr, ('delete',)) and (addr, plen) in box.host.static
    assert any(addr in t and 'left alone' in t for a, t in box.audits if a == 'ha.vip_released')
    # the other family was ours, and went
    other = VIP6 if addr == VIP4 else VIP4
    assert _touched(box, calls, other, ('delete',)) and not box.host.has(other)


def test_counterproof_by_address_and_interface_alone_the_host_address_is_deleted(box, monkeypatch):
    _claimed(box)
    box.tick()
    monkeypatch.setattr(ha_vip, '_owned', lambda rec, h: rec['addr'] == h['addr'] and rec['index'] == h['ifindex'])
    _swap_in_static(box, VIP4, 32)
    calls = len(box.host.calls)
    box.view['active'] = False
    box.tick()
    assert _touched(box, calls, VIP4, ('delete',))


# --- a save while a claim confirms its lease --------------------------------------------------------

def _confirm_with(box, monkeypatch, during):
    real = box._confirm

    def confirm(need=5.0):
        during()
        return real(need)
    monkeypatch.setattr(ha, 'confirm_lease', confirm)


def _claimed_nothing(box):
    assert not _touched(box, 0, VIP4, ('add',))
    assert not [a for a in box.seg.announced if a[1] == VIP4]
    assert not [a for a, _t in box.audits if a == 'ha.vip_claimed']
    assert ha_vip._note_entries() == []


@pytest.mark.parametrize('vip,more', [(dict(CFG, enabled=False), {}), (dict(CFG, v4='192.0.2.110'), {}),
                                      (CFG, {'vip_iface': 'ens19'})])
def test_a_save_while_the_claim_confirms_its_lease_adds_nothing_of_before(box, monkeypatch, vip, more):
    """The admin switches it off, moves it or names another interface while the claim's
    confirm round is out (seconds): the claim of what was set before adds and announces
    nothing, and the next tick goes by the new config."""
    _second_nic(box)

    def save():
        box.write(vip, **more)
        ha_vip.drop_unwanted()
    _confirm_with(box, monkeypatch, save)
    box.tick()
    box.tick()
    _claimed_nothing(box)


def test_the_claim_reads_the_config_again_after_its_confirm(box, monkeypatch):
    """Without the leader's drop: a config that changed during the confirm alone stops it."""
    _confirm_with(box, monkeypatch, lambda: box.write(dict(CFG, enabled=False)))
    box.tick(2)
    _claimed_nothing(box)


def test_counterproof_without_reading_the_config_again_the_old_address_goes_on(box, monkeypatch):
    src = textwrap.dedent(inspect.getsource(ha_vip._claim))
    assert "if (cfg is None or not cfg['enabled']" in src
    ns = dict(ha_vip.__dict__)
    exec(compile(src.replace("if (cfg is None or not cfg['enabled']", "if False and (cfg is None"), ha_vip.__file__,
                 'exec'), ns)
    monkeypatch.setattr(ha_vip, '_claim', ns['_claim'])
    _confirm_with(box, monkeypatch, lambda: box.write(dict(CFG, enabled=False)))
    box.tick(2)
    assert _touched(box, 0, VIP4, ('add',)) and [a for a in box.seg.announced if a[1] == VIP4]


def test_a_save_moves_the_generation_with_nothing_held(box, monkeypatch):
    """The leader's drop after a save moves the generation even when nothing is held yet:
    a claim waiting for its confirm with the same config adds nothing, the next tick does."""
    rt = box.rt()
    gen = rt.gen
    assert ha_vip.drop_unwanted() == [] and rt.gen == gen + 1
    _confirm_with(box, monkeypatch, ha_vip.drop_unwanted)
    box.tick(2)
    _claimed_nothing(box)
    monkeypatch.setattr(ha, 'confirm_lease', box._confirm)
    box.tick(2)
    assert box.held()


def test_counterproof_a_drop_that_leaves_the_generation_lets_the_claim_through(box, monkeypatch):
    src = textwrap.dedent(inspect.getsource(ha_vip.drop_unwanted))
    assert 'rt.gen += 1' in src
    ns = dict(ha_vip.__dict__)
    exec(compile(src.replace('rt.gen += 1', 'pass'), ha_vip.__file__, 'exec'), ns)
    _confirm_with(box, monkeypatch, ns['drop_unwanted'])
    box.tick(2)
    assert box.held()


# --- the claim probe, read again after the confirm ----------------------------------------------------

def test_a_probe_that_went_stale_during_the_confirm_is_asked_again(box, monkeypatch):
    """The confirm can take seconds: a claim goes by a probe younger than PROBE_FRESH at the
    add, not at the decision, so a host that started answering meanwhile is heard first."""
    def slow():
        box.t += ha_vip.PROBE_FRESH
    _confirm_with(box, monkeypatch, slow)
    box.tick()
    probes = len(box.seg.probes)
    box.tick()
    _claimed_nothing(box)
    monkeypatch.setattr(ha, 'confirm_lease', box._confirm)
    box.tick(2)
    assert len(box.seg.probes) == probes + 1 and box.held()


def test_counterproof_without_the_second_look_at_the_probe_a_stale_one_does(box, monkeypatch):
    src = textwrap.dedent(inspect.getsource(ha_vip._claim))
    assert "elif p is None or p['macs'] or core._rivals(p, fact):" in src
    ns = dict(ha_vip.__dict__)
    exec(compile(src.replace("elif p is None or p['macs'] or core._rivals(p, fact):", 'elif False:'),
                 ha_vip.__file__, 'exec'), ns)
    monkeypatch.setattr(ha_vip, '_claim', ns['_claim'])
    _confirm_with(box, monkeypatch, lambda: setattr(box, 't', box.t + ha_vip.PROBE_FRESH))
    box.tick(2)
    assert box.held()


# --- the note of a claim that adds nothing --------------------------------------------------------------

def _release_inside_the_note(monkeypatch):
    real = ha_vip._note_set
    fired = []

    def note_set(fam, entry, addr=None, **kw):
        real(fam, entry, addr, **kw)
        if entry is not None and not fired:
            # a step down right after the note went to disk, before the add
            fired.append(True)
            ha_vip.release_now('stepped down', final=False)
    monkeypatch.setattr(ha_vip, '_note_set', note_set)
    return fired


def test_a_release_between_the_note_and_the_add_takes_the_note_back(box, monkeypatch):
    """The note of a claim names the address with no creation stamp yet, which matches any
    finite one at that place: a claim that adds nothing leaves no such entry behind."""
    fired = _release_inside_the_note(monkeypatch)
    box.tick(2)
    assert fired and not box.held()
    _claimed_nothing(box)


def test_counterproof_a_claim_that_returns_early_leaves_a_note_without_a_stamp(box, monkeypatch):
    src = textwrap.dedent(inspect.getsource(ha_vip._claim))
    old = 'if rt.closed or rt.gen != gen or life < 1:\n            pass'
    assert old in src
    _release_inside_the_note(monkeypatch)
    ns = dict(ha_vip.__dict__)
    exec(compile(src.replace(old, old.replace('pass', 'return False')), ha_vip.__file__, 'exec'), ns)
    monkeypatch.setattr(ha_vip, '_claim', ns['_claim'])
    box.tick(2)
    assert not box.held()
    assert [(e['addr'], e['cstamp']) for e in ha_vip._note_entries()] == [(VIP4, None)]


# --- a delete that fails ------------------------------------------------------------------------------

def test_an_address_whose_delete_failed_stays_in_the_note_and_goes_at_the_next_try(box, monkeypatch):
    _claimed(box)
    real = box.host.delete
    fails = [errno.ENOBUFS]

    def delete(ifindex, addr):
        if fails:
            box.host.calls.append(('delete', addr, box.t))
            raise net.NetError(fails.pop(), 'No buffer space available')
        return real(ifindex, addr)
    monkeypatch.setattr(box.host, 'delete', delete)
    box.view['active'] = False
    box.tick()
    assert box.core().held is None and box.held()
    assert [e['addr'] for e in ha_vip._note_entries()] == [VIP4]
    assert any('could not be removed' in t and 'lifetime ends it' in t for a, t in box.audits
               if a == 'ha.vip_released')
    # left over from before, as the note says: the next look takes it away
    box.tick()
    assert not box.held() and ha_vip._note_entries() == []


def test_boot_cleanup_keeps_in_the_note_what_it_could_not_remove(box, monkeypatch):
    box.host.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 20, 'cstamp': 50}
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': 50}])

    def refused(ifindex, addr):
        raise net.NetError(errno.EPERM, 'Operation not permitted')
    monkeypatch.setattr(box.host, 'delete', refused)
    assert ha_vip.boot_cleanup() == []
    assert [(e['addr'], e['cstamp']) for e in ha_vip._note_entries()] == [(VIP4, 50)]


# --- a host that cannot be read ---------------------------------------------------------------------------

def test_a_host_that_cannot_be_read_is_no_host_without_the_address(box, monkeypatch):
    """A dump that failed (interrupted on every try, a netlink error) says nothing about the
    address: the holder keeps it, and its renewal looks for itself."""
    _claimed(box)
    real = box.host.addresses

    def fails():
        raise net.NetError(errno.EINTR, 'the dump was interrupted by changes on every try')
    monkeypatch.setattr(box.host, 'addresses', fails)
    box.rt().facts_at = None
    box.run(3)
    assert box.core().held is not None and box.held()
    assert not _touched(box, 0, VIP4, ('delete',)) and not box.rt().sent
    assert ha_vip.facts_for(box.rt(), 'v4', VIP4, '', box.t)['unknown']
    monkeypatch.setattr(box.host, 'addresses', real)
    box.rt().facts_at = None
    renews = len(_touched(box, 0, VIP4, ('renew',)))
    box.run(5)
    assert box.held() and len(_touched(box, 0, VIP4, ('renew',))) > renews


def test_counterproof_a_failed_read_taken_for_an_empty_host_lets_it_go(box, monkeypatch):
    _claimed(box)
    monkeypatch.setattr(ha_vip, '_host', lambda rt, now, force=False: ([], []))
    box.tick()
    assert box.core().held is None and _touched(box, 0, VIP4, ('delete',))


# --- what is said once it is off ------------------------------------------------------------------------

def test_a_conflict_seen_before_it_was_switched_off_is_no_conflict_after(box):
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    box.run(3)
    assert box.core().in_use and ha_vip.metrics() == {'v4': (0, 1)}
    box.write(dict(CFG, enabled=False))
    box.tick()
    assert box.core().in_use is None and box.core().conflict is None and box.core().suspect is None
    assert ha_vip.metrics() == {'v4': (0, 0)}


def test_a_standby_that_stopped_looking_says_nothing_of_its_old_look(box):
    box.view.update(role='standby', active=False, holds=False)
    box.run(2)
    assert ha_vip.peer_block()['observed'] == {'v4': []}
    # its capability goes: no more looks, and the last one ages out
    box.host.priv.update(net_raw=False)
    box.rt().priv_at = None
    box.run(ha_vip.OBSERVED_FRESH + 1)
    block = ha_vip.peer_block()
    assert block['observed'] == {} and block['observed_at'] == {}


def test_counterproof_without_the_age_of_the_look_the_old_nothing_is_said(box, monkeypatch):
    monkeypatch.setattr(ha_vip, 'OBSERVED_FRESH', 1e9)
    box.view.update(role='standby', active=False, holds=False)
    box.run(2)
    box.host.priv.update(net_raw=False)
    box.rt().priv_at = None
    box.run(91)
    assert ha_vip.peer_block()['observed'] == {'v4': []}


def test_a_look_at_another_address_is_not_said_for_this_one(box):
    box.view.update(role='standby', active=False, holds=False)
    box.run(2)
    box.write(dict(CFG, v4='192.0.2.110'))
    assert ha_vip.peer_block()['observed'] == {}
    box.tick()
    assert ha_vip.peer_block()['observed'] == {'v4': []}
    assert ha_vip.runtime(ME).cores['v4'].observed['addr'] == '192.0.2.110'


# --- the renewal and the clock ----------------------------------------------------------------------------

def _slow_dump(box, monkeypatch, until):
    real = box.host.addresses

    def slow():
        # the look took this long: a stop of the process in the middle of it, say
        box.t = until - 0.5
        return real()
    monkeypatch.setattr(box.host, 'addresses', slow)


def test_the_renewal_reads_the_clock_after_its_look_at_the_host(box, monkeypatch):
    _claimed(box)
    core, rt = box.core(), box.rt()
    until = core.held['until']
    _slow_dump(box, monkeypatch, until)
    calls = len(box.host.calls)
    assert ha_vip._renew(rt, 'v4', core, until, until + 6, rt.gen) == ''
    assert not _touched(box, calls, VIP4, ('renew',))


def test_counterproof_a_clock_read_before_the_look_gives_time_past_the_lease(box, monkeypatch):
    _claimed(box)
    core, rt = box.core(), box.rt()
    until = core.held['until']
    t0 = box.t
    _slow_dump(box, monkeypatch, until)
    monkeypatch.setattr(ha, 'ha_clock', lambda: t0)
    calls = len(box.host.calls)
    ha_vip._renew(rt, 'v4', core, until, until + 6, rt.gen)
    sent = _touched(box, calls, VIP4, ('renew',))
    assert sent and sent[0][3] + sent[0][2] > until


# --- the leader's check, the way its runtime goes about it ----------------------------------------------

def test_the_check_goes_by_the_routing_table_of_this_instance(box, monkeypatch):
    """First setup, two interfaces of the leader in the subnet and none named: its main
    table picks ens18 at runtime, and so does the check, probe included."""
    _second_nic(box)
    box.write(None)
    st = dict(ha._load(), members={}, own_url='https://a.example:5000')
    cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP4})
    seen = []
    real = box.host.probe
    monkeypatch.setattr(box.host, 'probe', lambda ifname, mac, addr, **kw: seen.append(ifname) or real(
        ifname, mac, addr, **kw))
    codes = {f['code'] for f in ha_vip.check(st, cfg, {ME: ''})}
    assert not codes & {'VIP_NOWHERE', 'VIP_NOT_HERE'}, codes
    assert seen == ['ens18']


def test_a_member_with_two_interfaces_and_none_named_is_a_warning_not_a_block(box):
    box.host.priv.update(net_raw=False)
    box.rt().priv_at = None
    st = dict(ha._load(), own_url='https://a.example:5000')
    cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP4})
    one = {'iface': 'ens18', 'mac': '52:54:00:00:00:01', 'up': True, 'v4': ['192.0.2.2/24'], 'v6': []}
    two = dict(one, iface='ens19', mac='52:54:00:00:00:02', v4=['192.0.2.9/24'])
    box.rt().seen[B] = {'at': ha_vip.time.monotonic(), 'when': '', 'block': {
        'v': 1, 'privileges': {'net_admin': True, 'net_raw': True}, 'nets': [one, two], 'port': 5000}}
    found = {(f['code'], f['level'], f['member']) for f in ha_vip.check(st, cfg, {ME: '', B: ''}, live_probe=False)}
    assert ('VIP_NOWHERE', 'block', None) not in found
    assert ('VIP_NOT_EVERYWHERE', 'warn', B) in found and ('VIP_NOT_HERE', 'warn', ME) in found
    # named, it is ready
    found = {f['code'] for f in ha_vip.check(st, cfg, {ME: '', B: 'ens19'}, live_probe=False)}
    assert 'VIP_NOT_EVERYWHERE' not in found


def test_a_probe_that_fails_in_the_check_is_never_a_clean_result(box, monkeypatch):
    def broken(*a, **kw):
        raise PermissionError(errno.EPERM, 'Operation not permitted')
    monkeypatch.setattr(box.host, 'probe', broken)
    st = dict(ha._load(), members={}, own_url='https://a.example:5000')
    cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP4})
    found = [f for f in ha_vip.check(st, cfg, {ME: ''}) if f['code'] == 'VIP_NOT_PROBED']
    assert [(f['level'], f['member']) for f in found] == [('warn', ME)]
    assert 'not known' in found[0]['text']


@pytest.mark.parametrize('value', ['2001:db8::100%eth0', 'fe80::1%eth0', '2001:db8::100%1'])
def test_an_address_with_a_zone_is_refused_wherever_it_comes_from(value):
    """The kernel holds and reports the bare address: one saved with a zone would never be
    found again on its interface."""
    assert 'zone' in ha_vip.address_problem(value, 'v6')
    assert ha_vip.clean_config({'enabled': True, 'v6': value}) is None
    cfg, _ifaces, code, _err = ha_vip.proposed({'enabled': True, 'v6': value}, {'instance_id': ME, 'members': {}})
    assert cfg is None and code == 'VIP_BAD_ADDRESS'
    assert ha_vip.address_problem('2001:db8::100', 'v6') == ''


# --- the ways out that were not covered ----------------------------------------------------------------

def test_force_leader_closes_the_runtime_before_anything_that_can_wait():
    calls = sorted(((c.lineno, c.col_offset, c) for c in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(
        ha.force_leader)))) if isinstance(c, ast.Call)), key=lambda x: x[:2])
    names = [f'_vip:{c.args[0].value}' if isinstance(c.func, ast.Name) and c.func.id == '_vip'
             else ast.unparse(c.func) for _l, _c, c in calls]
    release = names.index('_vip:release_now')
    assert release < names.index('_lease_after') < names.index('_forced_alert')
    # and after the commit of the forced state
    assert names.index('_commit_locked') < release


def test_the_dev_server_gives_it_up_on_a_stop_and_when_it_ends():
    main = _app_function('main')
    stop = next(n for n in ast.walk(main) if isinstance(n, ast.FunctionDef) and n.name == '_stop_dev_server')
    assert 'ha_vip.release_now' in [ast.unparse(c.func) for c in ast.walk(stop) if isinstance(c, ast.Call)]
    calls = sorted((c.lineno, c.col_offset, ast.unparse(c)) for c in ast.walk(main) if isinstance(c, ast.Call))
    said = [s for _l, _c, s in calls]
    sig = [i for i, s in enumerate(said) if s.startswith('signal.signal(') and '_stop_dev_server' in s]
    run = [i for i, s in enumerate(said) if s.startswith('app.run(')]
    assert len(sig) == 2 and run and max(sig) < min(run)
    trys = [n for n in ast.walk(main) if isinstance(n, ast.Try) and n.finalbody
            and any('app.run' in ast.unparse(b) for b in n.body)]
    assert trys and 'ha_vip.release_now' in ast.unparse(trys[0].finalbody[0])


# --- a removal between the renewal's look and its send -------------------------------------------------

def test_an_address_removed_between_the_look_and_the_renewal_is_never_left_as_another_s(manual, monkeypatch):
    """Removed right after the renewal's look at the host and before its send: the replace
    makes it anew, with a creation stamp of its own. That one goes at once and the address
    takes the claim path; left there, it would read as another's on this host and stay
    unmanaged for its whole lifetime."""
    box = manual
    _claimed(box)
    real = box.host.renew
    cut = []

    def renew(ifindex, addr, valid):
        if not cut:
            cut.append(box.t)
            box.host.vips.pop(addr)
        return real(ifindex, addr, valid)
    monkeypatch.setattr(box.host, 'renew', renew)
    states = []
    for _ in range(int((ha_vip.MANUAL_RENEW + 10) / 0.5)):
        box.tick()
        states.append(box.core().state)
    assert cut
    assert 'foreign' not in states, states
    assert any(a == 'ha.vip_lost' for a, _t in box.audits)
    h = box.core().held
    assert h is not None and box.host.vips[VIP4]['cstamp'] == h['cstamp']
    assert [e['cstamp'] for e in ha_vip._note_entries()] == [h['cstamp']]


# --- a delete that failed for an address no family wants any more ---------------------------------------

def _failing_delete(box, monkeypatch, times):
    real = box.host.delete
    left = [times]

    def delete(ifindex, addr):
        if left[0] > 0:
            left[0] -= 1
            box.host.calls.append(('delete', addr, box.t))
            raise net.NetError(errno.ENOBUFS, 'No buffer space available')
        return real(ifindex, addr)
    monkeypatch.setattr(box.host, 'delete', delete)
    return left


@pytest.mark.parametrize('vip', [dict(CFG, enabled=False), None])
def test_an_address_switched_off_whose_delete_failed_goes_at_the_next_tick(manual, monkeypatch, vip):
    """Switched off or removed, no family holds or looks at the address any more: what the
    note still lists after a failed delete is tried again, not left to its lifetime."""
    box = manual
    _claimed(box)
    _failing_delete(box, monkeypatch, 1)
    box.write(vip)
    ha_vip.drop_unwanted()
    assert box.core().held is None and box.held()
    assert [e['addr'] for e in ha_vip._note_entries()] == [VIP4]
    box.tick()
    assert not box.held()
    assert ha_vip._note_entries() == []


@pytest.mark.parametrize('lost', [True, False])
def test_an_add_whose_answer_was_lost_is_taken_away_and_claimed_cleanly(box, monkeypatch, lost):
    """The kernel put the address in place, but no acknowledgement came back (none could be
    made for want of memory): what is there is ours and the note says so, so it goes and the
    next claim takes it with its own stamp. A refusal the kernel answered added nothing."""
    real = box.host.add
    left = [1]

    def add(ifindex, addr, valid):
        if left[0] > 0:
            left[0] -= 1
            if not lost:
                raise net.NetError(errno.EPERM, 'Operation not permitted')
            real(ifindex, addr, valid)
            raise OSError(errno.ENOBUFS, 'No buffer space available')
        return real(ifindex, addr, valid)
    monkeypatch.setattr(box.host, 'add', add)
    box.tick(2)
    assert box.core().held is None
    if lost:
        assert box.held() and [e['addr'] for e in ha_vip._note_entries()] == [VIP4]
    else:
        assert not box.held() and ha_vip._note_entries() == []
    states = []
    for _ in range(20):
        box.tick()
        states.append(box.core().state)
        if box.core().held is not None:
            break
    assert 'foreign' not in states, states
    h = box.core().held
    assert h is not None and box.host.vips[VIP4]['cstamp'] == h['cstamp']
    assert [e['cstamp'] for e in ha_vip._note_entries()] == [h['cstamp']]


def _unreadable_once(box, monkeypatch):
    real = box.host.addresses
    left = [1]

    def addresses():
        if left[0] > 0:
            left[0] -= 1
            raise net.NetError(errno.ENOBUFS, 'No buffer space available')
        return real()
    monkeypatch.setattr(box.host, 'addresses', addresses)


@pytest.mark.parametrize('swapped', [True, False])
def test_a_switch_off_that_cannot_read_the_host_deletes_nothing_on_a_guess(manual, monkeypatch, swapped):
    """Switched off while the host cannot be read: what is there may be the host's own address,
    put in place of ours, which no lifetime brings back after a delete. Nothing goes then; the
    note keeps it, and the next tick that reads the host takes ours away and leaves the host's."""
    box = manual
    _claimed(box)
    if swapped:
        _swap_in_static(box, VIP4, 32)
    _unreadable_once(box, monkeypatch)
    calls = len(box.host.calls)
    box.write(dict(CFG, enabled=False))
    ha_vip.drop_unwanted()
    assert not _touched(box, calls, VIP4, ('delete',))
    assert box.core().held is None
    assert [e['addr'] for e in ha_vip._note_entries()] == [VIP4]
    said = [t for a, t in box.audits if a == 'ha.vip_released']
    assert said and 'could not be read' in said[-1], said
    box.tick()
    if swapped:
        assert not _touched(box, calls, VIP4, ('delete',)) and (VIP4, 32) in box.host.static
    else:
        assert _touched(box, calls, VIP4, ('delete',)) and not box.held()
    assert ha_vip._note_entries() == []


def test_the_old_address_whose_delete_failed_goes_once_the_new_one_is_held(manual, monkeypatch):
    """The address changed and the delete of the old one failed twice, so the new one is
    claimed meanwhile: its note keeps the old one, and the next try takes that away."""
    box = manual
    _claimed(box)
    _failing_delete(box, monkeypatch, 2)
    new = '192.0.2.110'
    box.write(dict(CFG, v4=new))
    ha_vip.drop_unwanted()
    box.tick(2)
    assert box.held(new) and box.held(VIP4)
    box.run(ha_vip.FACTS_FRESH + 1)
    assert not box.held(VIP4) and box.held(new)
    assert [e['addr'] for e in ha_vip._note_entries()] == [new]


# --- what the note says was left over, by a look of its own -------------------------------------------

def _old_facts(box, monkeypatch):
    """Every dump of the tick fails from now on: the facts are the last ones read."""
    frozen = (box.host.links(), box.host.addresses())

    def host(rt, now, force=False):
        rt.facts, rt.facts_ok, rt.facts_at = frozen, False, now
        return frozen
    monkeypatch.setattr(ha_vip, '_host', host)


def test_a_left_over_is_deleted_only_while_the_host_has_it_as_it_was_added(box, monkeypatch):
    """The facts still show ours from before; meanwhile it ran out and the host's own
    configuration put the address on the interface for good. The delete goes by a look of
    its own and leaves that one alone, and ours leaves the note."""
    box.host.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 30, 'cstamp': 50}
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': 50}])
    _old_facts(box, monkeypatch)
    box.host.vips.pop(VIP4)
    box.host.static.append((VIP4, 32))
    box.tick()
    assert not _touched(box, 0, VIP4, ('delete',)) and (VIP4, 32) in box.host.static
    assert ha_vip._note_entries() == []


def test_a_left_over_stays_in_the_note_while_the_host_cannot_be_read(box, monkeypatch):
    box.host.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 30, 'cstamp': 50}
    ha_vip._write_note([{'family': 'v4', 'addr': VIP4, 'ifindex': IFINDEX, 'cstamp': 50}])
    _old_facts(box, monkeypatch)
    real = box.host.addresses

    def fails():
        raise net.NetError(errno.EINTR, 'the dump was interrupted by changes on every try')
    monkeypatch.setattr(box.host, 'addresses', fails)
    box.tick()
    assert not _touched(box, 0, VIP4, ('delete',)) and box.held()
    assert [(e['addr'], e['cstamp']) for e in ha_vip._note_entries()] == [(VIP4, 50)]
    # readable again: a fresh match still goes
    monkeypatch.setattr(box.host, 'addresses', real)
    box.run(ha_vip.FACTS_FRESH + 1)
    assert not box.held() and ha_vip._note_entries() == []


# --- the ways out, by the same look as the tick's release -------------------------------------------

@pytest.mark.parametrize('addr,plen', [(VIP4, 32), (VIP6, 128)])
def test_a_way_out_never_deletes_an_address_put_in_place_of_ours(monkeypatch, addr, plen):
    """Shutdown, a step down: what something on this host put in place of ours since the
    facts were read stays. The other family was ours, and goes."""
    box = Box(monkeypatch, v6=True)
    _claimed(box)
    box.tick()
    _swap_in_static(box, addr, plen)
    calls = len(box.host.calls)
    ha_vip.release_now('shutting down', final=False)
    assert not _touched(box, calls, addr, ('delete',)) and (addr, plen) in box.host.static
    other = VIP6 if addr == VIP4 else VIP4
    assert _touched(box, calls, other, ('delete',)) and not box.host.has(other)
    assert box.core('v4').held is None and box.core('v6').held is None


def test_a_delete_that_fails_on_the_way_out_is_said_and_stays_in_the_note(box, monkeypatch):
    """Out of the group while the delete fails: no line says it went, the note keeps it
    (the members' MACs go), and the runtime takes it away at its next tick."""
    _claimed(box)
    ha_vip._write_note(ha_vip._note_entries(), macs={B: [mac_of('b')]})
    _failing_delete(box, monkeypatch, 1)
    gone = ha_vip.left_group('left the group')
    assert box.held()
    said = [t for a, t in box.audits if a == 'ha.vip_released']
    assert said and all('could not be removed' in t and 'lifetime ends it' in t for t in said), said
    assert [e['addr'] for e in ha_vip._note_entries()] == [VIP4] and 'macs' not in ha_vip._read_note()
    assert [g[:2] for g in gone] == [(VIP4, 'ens18')] and gone[0][2]
    box.view['in_group'] = False
    box.tick()
    assert not box.held() and ha_vip._note_entries() == []


# --- a member's look at another address ------------------------------------------------------------

def test_a_look_at_the_address_of_before_is_not_taken_for_the_one_held_now(box):
    """A member that has not taken the new config yet still looks at the old address, and
    another host answers there: nothing of it is said or done for the one held now."""
    _claimed(box)
    box.run(20)
    _looked(box, [mac_of('c')], '2026-12-12T10:00:00Z', addr='192.0.2.99')
    before = len(box.seg.announced)
    for _ in range(12):
        box.tick()
        assert box.core().suspect is None
    assert len(box.seg.announced) == before and box.core().state == 'held'


# --- the default gateways that cannot be read --------------------------------------------------------

def _found(st, cfg, ifaces):
    return {(f['code'], f['level'], f['member']) for f in ha_vip.check(st, cfg, ifaces, live_probe=False)}


def test_gateways_that_cannot_be_read_are_a_warning_and_the_last_ones_still_block(box, monkeypatch):
    """A failed route dump is no host without a gateway: the check says so, to be accepted,
    and the gateways read last still block."""
    st = dict(ha._load(), members={}, own_url='https://a.example:5000')
    box.host.gateways = ['192.0.2.254']
    cfg = ha_vip.clean_config({'enabled': True, 'v4': '192.0.2.254'})
    found = _found(st, cfg, {ME: ''})
    assert ('VIP_IN_USE', 'block', ME) in found and ('VIP_GATEWAYS_UNKNOWN', 'warn', ME) not in found

    def fails():
        raise net.NetError(errno.EINTR, 'the dump was interrupted by changes on every try')
    monkeypatch.setattr(box.host, 'default_gateways', fails)
    box.t += ha_vip.FACTS_FRESH
    found = _found(st, cfg, {ME: ''})
    assert ('VIP_GATEWAYS_UNKNOWN', 'warn', ME) in found and ('VIP_IN_USE', 'block', ME) in found
    assert ha_vip.peer_block()['gateways_ok'] is False
    # never read at all: nothing to block on, and still no clean result
    box.rt().gws = None
    assert ('VIP_GATEWAYS_UNKNOWN', 'warn', ME) in _found(st, cfg, {ME: ''})


def test_a_member_whose_gateways_could_not_be_read_is_a_warning(box):
    st = dict(ha._load(), own_url='https://a.example:5000')
    cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP4})
    box.rt().seen[B] = {'at': ha_vip.time.monotonic(), 'when': '', 'block': {
        'v': 1, 'privileges': {'net_admin': True, 'net_raw': True}, 'nets': [], 'gateways': [], 'gateways_ok': False}}
    found = _found(st, cfg, {ME: '', B: ''})
    assert ('VIP_GATEWAYS_UNKNOWN', 'warn', B) in found and ('VIP_GATEWAYS_UNKNOWN', 'warn', ME) not in found


# --- the name of the virtual IP --------------------------------------------------------------------------

def test_a_name_a_member_is_reached_at_is_refused_by_the_check_as_by_the_save(box):
    """The dry run refuses what the save refuses (ha.set_vip by names_vip): a name a member,
    this instance included, is reached at is no name of the virtual IP."""
    st = dict(ha._load(), own_url='https://a.example:5000')
    for url, who in ((st['members'][B]['url'], B), (st['own_url'], ME)):
        cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP4, 'hostname': ha_vip._url_host(url)})
        assert ha_vip.names_vip(url, dict(st, vip=cfg))
        assert ('VIP_IS_MEMBER', 'block', who) in _found(st, cfg, {ME: '', B: ''}), url
    # a name of its own passes
    cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP4, 'hostname': 'pegaprox.example'})
    assert not {f for f in _found(st, cfg, {ME: '', B: ''}) if f[0] == 'VIP_IS_MEMBER'}
