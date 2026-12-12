"""The virtual IP of an automatic group in the simulator of tests/_ha_vote_sim.py (#625),
seed by seed: the decision core of pegaprox/core/ha_vip.py on every data member, a kernel
address table on each member's lease clock, and V1-V4 (VipLayer) checked next to I1-I8
after every event.

  V1  at most one member answers for the address at any true time, but a member resumed
      from a frozen pause (design 5.4) within its window
  V2  that window ends within its bound
  V3  no member's kernel holds the address past its lease less the margin, plus the
      kernel's lateness
  V4  only a member that acts adds the address

PEGAPROX_HA_SIM_SEEDS seeds (500 unless set; 10000 for the long run), one seed with
PEGAPROX_HA_SIM_SEED=<n>.

MK Dec 2026 (#625)
"""
import os

from pegaprox.core import ha_vip
from pegaprox.core import ha_vote as hv

import _ha_vote_sim as hs
from _ha_vote_sim import Violation

SEEDS = int(os.environ.get('PEGAPROX_HA_SIM_SEEDS', '500'))
ONLY = os.environ.get('PEGAPROX_HA_SIM_SEED')
T = hv.Timings()
# the slowest rate the runs here set, as the layer bounds a window by it (a counterproof
# moves hs.SLOWEST_RATE and keeps this one)
SLOWEST = hs.SLOWEST_RATE


def _seeds(n=None):
    if ONLY is not None:
        return [int(ONLY)]
    return range(SEEDS if n is None else n)


def _each(scenario, n=None):
    out = []
    for seed in _seeds(n):
        try:
            out.append(scenario(seed))
        except Violation as e:
            raise AssertionError(f'{scenario.__name__}, seed {seed}:\n{e}') from None
        except AssertionError as e:
            raise AssertionError(f'{scenario.__name__}, seed {seed}: {e}') from None
    return out


def _group(seed, data='abc', witness='', **kw):
    sim = hs.Sim(seed, vip=True, **kw)
    for i in data:
        sim.add(i)
    for i in witness:
        sim.add(i, kind=hv.KIND_WITNESS)
    sim.start('a', rates={i: sim.rng.uniform(hs.SLOWEST_RATE, 1.1) for i in sim.order})
    return sim


def _held_by(sim, who, limit=60):
    assert sim.wait_for(lambda: sim.vip.holders() == [who], limit), f'{who} never held it: {sim.vip.holders()}'


def leader_crash(seed):
    """The leader crashes (its kernel keeps the address) or stops: the next leader holds it,
    never next to the old one."""
    sim = _group(seed)
    _held_by(sim, 'a')
    sim.run(sim.now + sim.rng.uniform(1, 30))
    if seed % 2:
        sim.crash('a', downtime=(200.0, 300.0))
    else:
        sim.stop('a')
    assert sim.wait_for(lambda: sim.vip.holders() in (['b'], ['c']), 200), sim.vip.holders()
    return sim.vip.claims


def frozen_leader(seed):
    """Design 5.4: the leader's VM is paused with its clocks, another member takes over,
    the VM is resumed. In half the seeds it was cut off from the voters with the pause and
    stays so: nothing it queued tells it of the new leader, and it answers until its own
    clock ends the address. The overlap is bounded either way."""
    sim = _group(seed)
    _held_by(sim, 'a')
    sim.run(sim.now + sim.rng.uniform(0, 10))
    sim.pause('a', freeze_clock=True)
    if seed % 2:
        sim.isolate('a')
    assert sim.wait_for(lambda: [h for h in sim.vip.holders() if h != 'a'], 240), 'nobody took over'
    sim.run(sim.now + sim.rng.uniform(0, 60))
    sim.resume('a')
    sim.run(sim.now + 30)
    sim.heal_all()
    sim.run(sim.now + 30)
    assert len(sim.vip.holders()) == 1
    return sim.vip.max_overlap


def fuzz(seed):
    """Random faults for 300 s - partitions, cuts, isolation, crashes, stopped processes,
    frozen VMs, clock rates, host reboots, hand-overs and planned restarts - then a heal:
    V1-V4 and I1-I8 throughout, and one holder in the end."""
    layouts = (('abc', ''), ('abcd', ''), ('abc', 'w'), ('ab', 'w'))
    sim = hs.Sim(seed, vip=True, late=0.01)
    rng = sim.rng
    data, wit = layouts[seed % len(layouts)]
    for i in data:
        sim.add(i)
    for i in wit:
        sim.add(i, kind=hv.KIND_WITNESS)
    sim.start('a', rates={i: rng.uniform(hs.SLOWEST_RATE, 1.1) for i in sim.order})
    ids = list(sim.order)
    end = 330.0

    def fault():
        if sim.now > end:
            return
        r = rng.random()
        x = rng.choice(ids)
        if r < 0.15:
            g = rng.sample(ids, rng.randint(1, len(ids) - 1))
            sim.partition(g, [i for i in ids if i not in g])
            sim.after(rng.uniform(5, 60), sim.heal_all)
        elif r < 0.25:
            y = rng.choice([i for i in ids if i != x])
            sim.cut(x, y, both=rng.random() < 0.5, how=rng.choice(('blackhole', 'drop')))
            sim.after(rng.uniform(5, 60), sim.heal, x, y)
        elif r < 0.35:
            sim.isolate(x)
            sim.after(rng.uniform(5, 60), sim.heal_all)
        elif r < 0.5:
            sim.crash(x)
        elif r < 0.6:
            sim.pause(x)
            sim.after(rng.uniform(1, 40), sim.resume, x)
        elif r < 0.67:
            sim.pause(x, freeze_clock=True)
            sim.after(rng.uniform(1, 90), sim.resume, x)
        elif r < 0.75:
            sim.set_rate(x, rng.uniform(hs.SLOWEST_RATE, 1.1))
        elif r < 0.8:
            sim.reboot_host(x)
        elif r < 0.9:
            ld = sim.leader()
            cands = [i for i in ids if i != ld and sim.members[i].kind == hv.KIND_DATA]
            if ld is not None and cands:
                sim.node(ld).transfer_to(rng.choice(cands))
                sim._after(sim.members[ld])
        else:
            ld = sim.leader()
            if ld is not None:
                sim.node(ld).planned_restart()
                sim._after(sim.members[ld])
        sim.after(rng.uniform(3, 25), fault)

    sim.at(30, fault)
    sim.run(end)
    sim.heal_all()
    for i in ids:
        sim.resume(i)
        if not sim.members[i].up:
            sim.boot(i)
    sim.mark_heal()
    bound = (hs.bound_i6(T) + T.hold_after_start + T.L) / 0.9
    sim.run(end + bound + 30)
    assert sim.leader() is not None
    ld = sim.leader()
    assert sim.wait_for(lambda: sim.vip.holders() == [ld], 30), (ld, sim.vip.holders())
    return sim.vip.claims


def test_a_crashed_or_stopped_leader():
    claims = _each(leader_crash)
    assert min(claims) >= 2


def test_a_frozen_leader_resumed_overlaps_only_within_its_bound():
    overlaps = _each(frozen_leader)
    # the window opens in some runs (a VM resumed before its lifetime ran out) and is
    # bounded: the lifetime of a round less the margin and the kernel's lateness, on a clock
    # that may run 10% slow, and a tick (design 5.4: about 11.3 s at L = 20). One seed
    # replayed alone may be one where the VM was resumed after its lifetime: no overlap
    if ONLY is None:
        assert max(overlaps) > 0
    assert max(overlaps) <= (T.per_round - ha_vip.margin(T) + hs.VIP_LATE) / hs.SLOWEST_RATE + hs.VIP_TICK + 0.1


def frozen_then_slowed(seed):
    """A leader whose clock ran fast is paused with it and cut off, another member takes
    over, and right after the resume its clock is set to the slowest rate: the lifetime it
    has left runs out later in true time than at the rate it was resumed with. V2 holds
    the window to the slowest rate, so the run passes."""
    sim = hs.Sim(seed, vip=True)
    for i in 'abc':
        sim.add(i)
    sim.start('a', rates={'a': 1.1, 'b': 1.0, 'c': 1.0})
    _held_by(sim, 'a')
    sim.run(sim.now + sim.rng.uniform(0, 4))
    sim.pause('a', freeze_clock=True)
    sim.isolate('a')
    assert sim.wait_for(lambda: [h for h in sim.vip.holders() if h != 'a'], 240), 'nobody took over'
    sim.resume('a')
    sim.set_rate('a', SLOWEST)
    sim.run(sim.now + 30)
    sim.heal_all()
    sim.run(sim.now + 30)
    return sim.vip.max_overlap


def test_a_resumed_member_slowed_down_stays_within_its_window():
    _each(frozen_then_slowed, 30)


def test_counterproof_a_window_at_the_rate_of_the_resume_is_too_short(monkeypatch):
    """The window by the rate the clock had at the resume, as the layer had it: the slowed
    clock lets the address live past it."""
    monkeypatch.setattr(hs, 'SLOWEST_RATE', 10.0)
    said = _first_violation(frozen_then_slowed, range(30))
    assert said is not None and 'V2' in said, said


def test_a_host_that_reboots_after_its_process_crashed_holds_nothing():
    """A crash keeps the address in the kernel until its lifetime ends; a host reboot after
    it takes it with the kernel, whatever the old expiry reads on the new clock."""
    def crashed_then_rebooted(seed):
        sim = _group(seed)
        _held_by(sim, 'a')
        sim.crash('a', downtime=(600.0, 700.0))
        assert 'a' in sim.vip.holders()
        sim.reboot_host('a', downtime=(600.0, 700.0))
        assert 'a' not in sim.vip.holders()
        assert sim.wait_for(lambda: sim.vip.holders() in (['b'], ['c']), 200), sim.vip.holders()
    _each(crashed_then_rebooted, 20)


def test_random_faults():
    claims = _each(fuzz)
    assert sum(claims) > len(claims)


# --- counterproofs: a broken rule is caught -----------------------------------------------------

def _first_violation(scenario, seeds):
    for seed in seeds:
        try:
            scenario(seed)
        except Violation as e:
            return str(e).split('\n')[0]
        except AssertionError:
            continue
    return None


def test_a_lifetime_past_the_lease_is_caught(monkeypatch):
    monkeypatch.setattr(ha_vip, 'life_now', lambda until, now: 60)
    said = _first_violation(fuzz, range(40))
    assert said is not None and ('V3' in said or 'V1' in said), said


def stopped_and_cut(seed):
    """The leader's process is stopped (SIGSTOP: its clock and its kernel run on) and its
    host is cut off at the same time: nobody hears its kernel answer, another member takes
    over, and the cut heals. Only the kernel lifetime takes the address off the stopped
    host before that."""
    sim = _group(seed)
    _held_by(sim, 'a')
    sim.run(sim.now + sim.rng.uniform(0, 10))
    sim.pause('a')
    sim.isolate('a')
    assert sim.wait_for(lambda: [h for h in sim.vip.holders() if h != 'a'], 240), 'nobody took over'
    sim.heal_all()
    sim.run(sim.now + 30)
    assert 'a' not in sim.vip.holders()


def test_a_stopped_leader_that_is_cut_off_loses_it_to_its_kernel():
    _each(stopped_and_cut)


def test_without_the_kernel_lifetime_a_stopped_leader_answers_next_to_the_new_one(monkeypatch):
    """A lifetime of an hour: the stopped host answers on, and once the cut heals two do."""
    monkeypatch.setattr(ha_vip, 'life_now', lambda until, now: 3600)
    monkeypatch.setattr(hs.VipLayer, '_set', lambda self, m, life, cap: self._of(m).update(
        expires=m.clock.at(self.sim.now) + life, cap=None))
    said = _first_violation(stopped_and_cut, range(20))
    assert said is not None and 'V1' in said, said


def test_a_claim_by_a_member_that_does_not_act_is_caught(monkeypatch):
    """A rule that lets the winner claim once it holds the lease, before it may act, and a
    claim that skips the confirm (which would refuse it): V4 sees it."""
    real = ha_vip.rule

    def rule(now, v):
        r = real(now, v)
        if v['mode'] == 'auto' and v['holds'] and not v['active']:
            until = v['lease_until'] - v['margin']
            r = dict(r, hold=now < until, claim=now < until - 1, life=max(0, int(until - now)))
        return r
    monkeypatch.setattr(ha_vip, 'rule', rule)
    monkeypatch.setattr(hs.VipLayer, '_claim', lambda self, m, st: self._claimed(m, st, True))
    said = _first_violation(leader_crash, range(20))
    assert said is not None and 'V4' in said, said


def test_the_simulator_without_a_virtual_ip_is_unchanged(monkeypatch):
    """Without vip=True nothing of the layer runs: each of its hooks raises here, and a run
    through a crash, a host reboot and a frozen pause goes through to a leader."""
    def ran(*a, **kw):
        raise AssertionError('the virtual IP layer ran')
    for name in ('__init__', 'boot', 'down', 'paused', 'resumed', 'renewed', 'check', 'tick'):
        monkeypatch.setattr(hs.VipLayer, name, ran)
    sim = hs.Sim(1)
    assert sim.vip is None
    for i in 'abc':
        sim.add(i)
    sim.start('a', rates={i: sim.rng.uniform(hs.SLOWEST_RATE, 1.1) for i in sim.order})
    sim.run(sim.now + 30)
    sim.crash('b')
    sim.reboot_host('c')
    sim.pause('a', freeze_clock=True)
    sim.run(sim.now + 20)
    sim.resume('a')
    sim.run(sim.now + 200)
    assert sim.leader() is not None
