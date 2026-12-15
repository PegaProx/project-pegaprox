"""A paused VM that held the virtual IP comes back after a takeover (#625).

Its kernel answers the ARP and neighbour requests that queued up during the pause, from
its MAC, the moment it runs again, and PegaProx there lets go a moment later: the caches
of the link point at a host that no longer answers, and a probe of the holder that comes
after it let go hears nobody. The holder learns that member is back (its renewal of an
older term, refused here, or its first answer to the holder's renewals after it left
them unanswered), asks the link for the address at once and announces it again, twice
more as after a claim. A member that still answers is a conflict. Once per member in
BACK_GAP, only on an instance that holds the address, and never by a leader whose own
rounds stopped.

The first half runs the runtime on one instance (tests/test_ha_vip_core.py), the second
the whole group (tests/test_ha_vip_lease.py).

MK Dec 2026 (#625)
"""
import logging
import types

import pytest

from pegaprox.core import ha, ha_vip
from _ha_lease_harness import T, auto  # noqa: F401 - the fixture
from _ha_vip_fake_net import IFINDEX, mac_of
from test_ha_members import IDS, group  # noqa: F401 - the fixture
from test_ha_vip_core import B, VIP4, _claimed, box, manual  # noqa: F401 - the fixtures
from test_ha_vip_lease import VIP, _paused_and_taken_over, vip  # noqa: F401 - the fixture

OLD_TERM = 'renewed a term older than this one'


def _probes(box):
    return [p for p in box.seg.probes if p[0] == 'a']


def _settled(box, announce_s=600):
    """The holder, its claim's announcements out and its next self-probe a while away.
    announce_s 600: the period is not what moves the caches back here."""
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': announce_s})
    _claimed(box)
    box.run(20)
    assert box.t < box.core().probe['at'] + ha_vip.SELF_PROBE_EVERY - 2


def _stale_burst(box):
    """The resumed VM answered what queued up for it, and PegaProx there let go."""
    box.seg.client[VIP4] = mac_of('b')


# --- the holder ---------------------------------------------------------------------------

def test_a_member_that_led_comes_back_and_the_holder_asks_at_once_and_announces(box, caplog):
    """What a pause and resume of real VMs showed: the caches went to the resumed VM, which
    let go before any probe of the holder. Without a word from the group they stay there
    until the next announcement on the period."""
    _settled(box)
    _stale_burst(box)
    probes, before = len(_probes(box)), len(box.seg.announced)
    with caplog.at_level(logging.INFO):
        assert ha_vip.member_back(B, OLD_TERM)
        t = box.t
        box.tick()
    # asked at once, with a probe that started after the word came
    assert len(_probes(box)) == probes + 1 and box.core().probe['started'] == t
    assert _probes(box)[-1][2] == []
    # announced once a round that started since came back (one comes every 4 s here)
    box.run(4.5)
    assert box.seg.client[VIP4] == mac_of('a')
    assert len(box.seg.announced) == before + 1 and box.core().suspect is None
    said = [r.getMessage() for r in caplog.records if 'asking the link' in r.getMessage()]
    assert said == [f'[HA] member https://b.example:5000 {OLD_TERM} - asking the link for {VIP4}'], said
    # not the line of a member that heard another host next to this one
    assert not [r for r in caplog.records if 'next to this instance' in r.getMessage()]


def test_the_announcement_goes_twice_more_each_after_a_clean_probe_and_a_round(box, monkeypatch):
    """One gratuitous ARP can be lost: as after a claim, two more follow, each by the rule
    of the periodic one (a probe since the last one, a round that started once it was
    due), and then the period again."""
    # no self-probe on its period here: every probe below is one of an announcement
    monkeypatch.setattr(ha_vip, 'SELF_PROBE_EVERY', 1e9)
    _settled(box)
    _stale_burst(box)
    before, probes = len(box.seg.announced), len(_probes(box))
    ha_vip.member_back(B, OLD_TERM)
    box.run(16)
    at = [a[2] for a in box.seg.announced[before:]]
    assert len(at) == 1 + len(ha_vip.BURST), at
    # a round apart (4 s here), never closer than a second
    assert all(b - a >= ha_vip.BURST[0] for a, b in zip(at, at[1:])), at
    # each after a probe of its own that heard nobody
    asked = _probes(box)[probes:]
    assert len(asked) == 1 + len(ha_vip.BURST) and all(p[2] == [] for p in asked), asked
    box.run(60)
    assert len(box.seg.announced) == before + 1 + len(ha_vip.BURST)


def test_the_repeats_stop_with_the_rounds(box):
    """A leader whose rounds stop after the first announcement says nothing more."""
    _settled(box)
    _stale_burst(box)
    before = len(box.seg.announced)
    ha_vip.member_back(B, OLD_TERM)
    box.run(4.5)
    assert len(box.seg.announced) == before + 1
    box.renewing = False
    box.run(8)
    assert len(box.seg.announced) == before + 1


def test_one_that_still_answers_is_a_conflict(box):
    """Back, and its PegaProx has not let go yet: the lease holder confirms its lease, says
    so (ha_vip_conflict), takes the caches back and probes until the other is gone."""
    _settled(box)
    box.other.vips[VIP4] = {'ifindex': IFINDEX, 'expires': box.t + 1e6, 'cstamp': 7}
    _stale_burst(box)
    confirms, before = len(box.confirms), len(box.seg.announced)
    ha_vip.member_back(B, OLD_TERM)
    # the probe of this tick, and what it heard decided at the next one
    box.tick(2)
    assert box.core().state == 'conflict' and box.core().conflict['macs'] == [mac_of('b')]
    assert [a['metric'] for a in box.rt().sent] == ['ha_vip_conflict']
    assert len(box.confirms) == confirms + 1
    assert box.seg.client[VIP4] == mac_of('a') and len(box.seg.announced) == before + 1
    # it lets go: once a probe finds nobody, the caches hear it once more
    del box.other.vips[VIP4]
    box.run(ha_vip.RETRY + 1)
    assert box.core().state == 'held' and len(box.seg.announced) == before + 2


def test_a_leader_that_is_behind_renews_several_times_and_is_asked_about_once(box, monkeypatch):
    """It renews every R (4 s at L = 20) until it hears of the newer term: the holder asks
    once in BACK_GAP, not once per renewal."""
    monkeypatch.setattr(ha_vip, 'SELF_PROBE_EVERY', 1e9)
    _settled(box)
    probes = len(_probes(box))
    said = []
    for _ in range(5):
        said.append(ha_vip.member_back(B, OLD_TERM))
        box.run(4)
    assert said == [True, False, False, False, False]
    # the probe of the word and one before each of the two repeats, no more
    assert len(_probes(box)) - probes == 1 + len(ha_vip.BURST)
    box.run(ha_vip.BACK_GAP)
    assert ha_vip.member_back(B, OLD_TERM)


def test_counterproof_without_the_gap_every_renewal_makes_it_ask(box, monkeypatch):
    monkeypatch.setattr(ha_vip, 'SELF_PROBE_EVERY', 1e9)
    monkeypatch.setattr(ha_vip, 'BACK_GAP', 0.0)
    _settled(box)
    probes = len(_probes(box))
    said = []
    for _ in range(5):
        said.append(ha_vip.member_back(B, OLD_TERM))
        box.run(4)
    assert said == [True] * 5
    assert len(_probes(box)) - probes > 1 + len(ha_vip.BURST)


def test_an_instance_that_holds_nothing_notes_nothing(box):
    """A standby hears an older term too (it refuses it the same way): nothing to ask,
    nothing kept for later, and the gap is not spent on it."""
    box.view.update(role='standby', active=False, holds=False)
    box.run(2)
    before = len(box.seg.announced)
    assert not ha_vip.member_back(B, OLD_TERM)
    assert box.rt().back == {} and box.rt().back_at == {}
    box.run(10)
    assert box.core().suspect is None and len(box.seg.announced) == before
    # only the standby's own looks, from its own address
    assert all(o[2]['src'] for o in box.seg.probe_opts if o[0] == 'a')
    # once it holds the address, the same member counts at once
    box.view.update(role='active', active=True, holds=True)
    box.renew_round()
    box.run(2)
    assert box.held() and ha_vip.member_back(B, OLD_TERM)


def test_a_leader_whose_rounds_stopped_asks_but_never_announces(box):
    """The rule of every announcement in automatic mode: a round that started after the
    word came back. A leader that is cut off, or paused itself, says nothing and lets go
    by its lease."""
    _settled(box)
    _stale_burst(box)
    box.renewing = False
    before = len(box.seg.announced)
    ha_vip.member_back(B, OLD_TERM)
    t = box.t
    box.tick()
    # it asks all the same: what it hears decides whether it lets go at once (a conflict)
    assert box.core().probe['started'] == t
    box.run(12)
    assert len(box.seg.announced) == before and box.seg.client[VIP4] == mac_of('b')
    box.run(20)
    assert not box.held() and box.core().released[0] == 'the lease is ending'
    assert len(box.seg.announced) == before


def test_manual_the_active_asks_and_announces_after_a_clean_probe(manual):
    box = manual
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': '', 'announce_s': 600})
    _claimed(box)
    box.run(20)
    _stale_burst(box)
    before = len(box.seg.announced)
    assert ha_vip.member_back(B, OLD_TERM)
    box.run(1)
    assert box.seg.client[VIP4] == mac_of('a') and len(box.seg.announced) == before + 1
    box.run(6)
    at = [a[2] for a in box.seg.announced[before:]]
    assert len(at) == 1 + len(ha_vip.BURST)
    assert all(b - a >= ha_vip.BURST[0] for a, b in zip(at, at[1:])), at


# --- what tells the holder (ha.py) -----------------------------------------------------------

@pytest.fixture
def heard(monkeypatch):
    out = []
    monkeypatch.setattr(ha_vip, 'member_back', lambda member_id, why: out.append((member_id, why)) or True)
    return out


def test_a_member_back_after_two_renewals_without_an_answer_is_said_once(heard):
    rt = types.SimpleNamespace(missed={})
    # one lost call is a busy link, not a member that was gone
    ha._heard_again(rt, B, None)
    ha._heard_again(rt, B, {'ok': True})
    assert heard == []
    for _ in range(ha.BACK_AFTER_MISSED):
        ha._heard_again(rt, B, None)
    # whatever it answers: GONE (it steps down on this renewal), HA_CLOCK, a grant
    ha._heard_again(rt, B, {'ok': False, 'reason': 'GONE'})
    ha._heard_again(rt, B, {'ok': True})
    assert heard == [(B, 'answers the renewals of this instance again')]
    assert rt.missed == {}


def test_only_renewals_count(heard, monkeypatch):
    rt = types.SimpleNamespace(missed={})
    answers = iter([None, None, {'ok': True}])
    monkeypatch.setattr(ha, '_lease_fetch', lambda item: next(answers))
    monkeypatch.setattr(ha, '_lease_answer', lambda rt, item, ans: None)
    monkeypatch.setattr(ha, '_lease_after', lambda rt, wake=True: None)
    for _ in range(3):
        ha._lease_deliver(rt, (B, 'vote', {}, 1, 1))
    assert rt.missed == {} and heard == []
    answers = iter([None, None, {'ok': True}])
    for _ in range(3):
        ha._lease_deliver(rt, (B, 'renew', {}, 1, 1))
    assert heard == [(B, 'answers the renewals of this instance again')]


# --- the whole group -------------------------------------------------------------------------

def _refused_for_its_clock(vip, monkeypatch, frm, to):
    """Every call of `frm` to `to` is refused for the clock of `frm`, as the transport
    refuses a call signed before the receiving process started: the clock of a resumed VM
    stood still with it, and the new leader restarted after its election."""
    real = ha._peer_call

    def call(method, base_url, fingerprint, path, *args, **kw):
        if vip.g.name() == frm and vip.g.by_url[base_url.rstrip('/')] == to:
            vip.g.calls.append((frm, to, method, path))
            body = {'code': 'HA_CLOCK', 'clock': 'early', 'error': 'signed before the start of this process'}
            return types.SimpleNamespace(status_code=401, json=lambda: body)
        return real(method, base_url, fingerprint, path, *args, **kw)
    monkeypatch.setattr(ha, '_peer_call', call)


def _spy(vip, monkeypatch):
    """(instance, member, why, whether its lease lock was held) of every member_back."""
    out, real = [], ha_vip.member_back

    def spy(member_id, why):
        n = vip.g.name()
        rt = vip.a.rt(n)
        out.append((n, member_id, why, bool(rt is not None and rt.lock._is_owned())))
        return real(member_id, why)
    monkeypatch.setattr(ha_vip, 'member_back', spy)
    return out


def test_a_resumed_leader_refused_for_its_clock_is_heard_by_its_answers(vip, seed, monkeypatch):
    """As on real VMs: the resumed VM's own calls never reach the new leader (its clock
    stood still), it steps down on the word of another member and lets go before any probe
    of the holder. It answers the holder's renewals again that it left unanswered during
    the pause, and the caches come back within two rounds, not a minute."""
    other = _paused_and_taken_over(vip, seed)
    new = other[0]
    # the claim's announcements are out, the next one on the period is a minute away
    vip.run(5)
    _refused_for_its_clock(vip, monkeypatch, 'a', new)
    said = _spy(vip, monkeypatch)
    resumed = vip.now
    vip.a.resume('a')
    vip.seg.client[VIP] = mac_of('a')
    vip.run(20, until=lambda: vip.seg.client[VIP] == mac_of(new))
    assert vip.seg.client[VIP] == mac_of(new), 'the caches stayed on the resumed VM'
    assert vip.now - resumed <= 2 * T.R + 1
    assert 'a' not in vip.seg.held_by(VIP) and vip.holders() == [new]
    mine = [s for s in said if s[0] == new]
    assert mine and mine[0][1:] == (IDS['a'], 'answers the renewals of this instance again', False), said
    # its renewal of the old term never got to the new leader
    assert not [s for s in said if s[0] == new and s[2] == OLD_TERM]


def test_the_holder_hears_a_renewal_of_the_older_term_outside_its_lock(vip, seed, monkeypatch):
    """The clock of the one that comes back is right (set on the resume, or a process
    that hung rather than a VM): its renewal of the old term reaches the new leader, which
    refuses it (OLD_EPOCH) and asks the link. The leader's own calls to it are cut here, so
    this word is the only one."""
    other = _paused_and_taken_over(vip, seed)
    new = other[0]
    vip.run(5)
    vip.a.cut(new, 'a', both=False)
    said = _spy(vip, monkeypatch)
    resumed = vip.now
    vip.a.resume('a')
    vip.seg.client[VIP] = mac_of('a')
    vip.run(20, until=lambda: vip.seg.client[VIP] == mac_of(new))
    assert vip.seg.client[VIP] == mac_of(new), 'the caches stayed on the resumed VM'
    assert vip.now - resumed <= 2 * T.R + 1
    assert (new, IDS['a'], OLD_TERM, False) in said, said
