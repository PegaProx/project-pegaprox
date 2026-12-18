"""The virtual IP in a group that fails over automatically (#625), the whole group in one
process (tests/_ha_lease_harness.py) on the fake segment of tests/_ha_vip_fake_net.py.

Each member's kernel keeps its address on that member's lease clock: it freezes with a
paused VM and runs on through a crash or a stopped process. After every step of every
test: at most one member answers for the address, except in the window of a paused VM
that is resumed later (design 5.4), whose length is held to its bound. A restart goes
the way restart_process takes it (the address first), and the next process starts with
the note's cleanup.

MK Dec 2026 (#625)
"""
import pytest
import requests

from pegaprox.core import ha as _ha
from pegaprox.core import ha_transport as hx
from pegaprox.core import ha_vip
from test_ha_api import ADMIN_PW, _audit
from test_ha_members import IDS, _sync, group  # noqa: F401 - the fixture
from _ha_lease_harness import NAME_OF, T, auto  # noqa: F401 - the fixture
from _ha_vip_fake_net import Segment, mac_of

VIP = '192.0.2.100'
# a paused VM's leader, resumed: it answers for at most a renewal round and its timeout,
# and its kernel's lateness, after the resume (design 5.4)
PAUSE_BOUND = T.R + T.renew_timeout + 1.3
START = 'https://10.0.0.1:8006/api2/json/nodes/pve1/qemu/101/status/start'


class VipGroup:
    def __init__(self, auto, monkeypatch, tmp_path):
        self.a, self.g = auto, auto.g
        self.seg = Segment(lambda n: auto.clock[n], frozen=lambda n: n in auto.frozen)
        self.now = 0.0
        self.both = []
        self.old = set()          # members on a release without the virtual IP
        monkeypatch.setattr(ha_vip, 'NET_FACTORY', lambda iid: self.seg.backend(NAME_OF[iid]))
        monkeypatch.setattr(ha_vip, '_note_path', lambda: str(tmp_path / f'vip-{self.g.name()}.json'))
        stand_in = self.g.restarted

        def restarted(reason):
            # what restart_process does before its wait (ha.py): the address goes first
            ha_vip.release_now(reason)
            stand_in(reason)
        monkeypatch.setattr(auto.ha, 'restart_process', restarted)
        boot = auto.restart

        def restart(n):
            # a new process: a runtime of its own, and the note's leftovers go
            ha_vip._runtimes.pop(IDS[n], None)
            with self.g.at(n):
                ha_vip.boot_cleanup()
            return boot(n)
        auto.restart = restart

    def tick(self, n):
        if n in self.a.paused or n in self.g.down or n in self.old:
            return
        with self.g.at(n):
            ha_vip.tick()

    def look(self):
        holders = self.seg.holders(VIP)
        if len(holders) > 1:
            self.both.append((self.now, tuple(holders)))

    def run(self, seconds, dt=0.5, until=None, members=None):
        passed = 0.0
        while passed < seconds:
            self.a.advance(dt)
            self.now += dt
            passed += dt
            for n in members or self.a.members:
                self.a.step(n)
                self.tick(n)
            self.look()
            if until is not None and until():
                break
        return passed

    def form(self, seed, **cfg):
        self.a.form(seed)
        self.configure(**cfg)
        self.run(4)
        assert self.holders() == ['a'], self.holders()

    def configure(self, **more):
        self.a.watch('a')
        body = dict({'enabled': True, 'v4': VIP, 'user_password': ADMIN_PW}, **more)
        r = self.a.put('a', '/api/ha/vip', body)
        if r.status_code == 409 and r.get_json().get('code') == 'HA_VIP_CONFIRM':
            body['accept_warnings'] = [{'code': f['code'], 'member': f['member'] or ''}
                                       for f in r.get_json()['findings'] if f['level'] == 'warn']
            r = self.a.put('a', '/api/ha/vip', body)
        assert r.status_code == 200, r.data
        for n in self.a.members:
            if n != 'a' and n not in self.g.down:
                _sync(self.g, self.a.admin, n)
        return r.get_json()

    def holders(self):
        return self.seg.holders(VIP)

    def status(self, n):
        with self.g.at(n):
            return ha_vip.status_block()

    def leader(self):
        return self.a.leader()


@pytest.fixture
def vip(auto, monkeypatch, tmp_path):
    return VipGroup(auto, monkeypatch, tmp_path)


def _never_two(vip):
    assert not vip.both, vip.both[:5]


def test_the_leader_holds_it_and_the_members_take_the_config(vip, seed):
    vip.form(seed)
    for n in 'bc':
        assert vip.a.file(n)['vip']['v4'] == VIP
        assert vip.status(n)['families']['v4']['state'] == 'standby'
    st = vip.status('a')
    assert st['guarantee'] == 'lease' and st['state'] == 'held' and st['manual_note'] is None
    assert st['families']['v4']['mac'] == mac_of('a')
    assert vip.seg.client[VIP] == mac_of('a')
    vip.run(60)
    assert vip.holders() == ['a']
    _never_two(vip)
    # the kernel lifetime never runs past the lease
    node = vip.a.node('a')
    rec = vip.seg.host('a').vips[VIP]
    assert rec['expires'] <= node.lease_until - ha_vip.margin(node.t) + 1e-6


def test_a_crashed_leader_keeps_it_until_its_kernel_lets_go_and_the_next_takes_it_later(vip, seed):
    vip.form(seed)
    claimed = len(_audit('ha.vip_claimed'))
    vip.a.crash('a')
    crashed, gone_at = vip.now, None
    for _ in range(400):
        vip.run(0.5)
        if gone_at is None and 'a' not in vip.seg.held_by(VIP):
            gone_at = vip.now
        if vip.holders() and vip.holders() != ['a']:
            break
    # by the kernel alone: a round at most, less the margin, and its lateness
    assert gone_at is not None and gone_at - crashed <= T.per_round - ha_vip.margin(T) + 1.3 + 0.5
    new = vip.holders()
    assert new and new[0] in 'bc' and vip.leader() == new[0]
    # the new leader took it more than 35 s after the old one's kernel let go
    assert vip.now - gone_at > 30
    _never_two(vip)
    # the successor said so: a claim line of its own after the first leader's
    assert len(_audit('ha.vip_claimed')) > claimed


def test_an_isolated_leader_lets_go_and_the_majority_takes_over(vip, seed):
    vip.form(seed)
    vip.a.isolate('a')
    vip.run(T.per_round)
    assert 'a' not in vip.holders()
    vip.run(240, until=lambda: vip.holders() != [])
    assert vip.holders() and vip.holders()[0] in 'bc'
    _never_two(vip)
    said = [r['details'] for r in _audit('ha.vip_released')]
    assert any('the lease is ending' in d for d in said), said


class _Wire(requests.adapters.BaseAdapter):
    """The transport of a guarded session: it notes what reaches it, and sends nothing."""

    def __init__(self):
        super().__init__()
        self.sent = []

    def send(self, request, **kwargs):
        self.sent.append(f'{request.method} {request.url}')
        raise requests.ConnectionError('the test transport sends nothing')

    def close(self):
        pass


def _write_from(vip, n):
    """A write of a request to n, through a guarded session. Returns what reached the
    transport and why the guard refused (None: it did not)."""
    wire, why = _Wire(), None
    with requests.Session() as s:
        s.mount('https://', wire)
        hx.guard_session(s)
        with vip.g.at(n) as ha, vip.g.api.app.test_request_context('/', method='POST'):
            assert ha.takes_writes(), 'its own lease ran out: the guard is not what refuses here'
            try:
                s.post(START, timeout=5)
            except ha.GuardRefused as e:
                why = e.why
            except requests.ConnectionError:
                pass
    return wire.sent, why


def _paused_and_taken_over(vip, seed):
    vip.form(seed)
    vip.a.pause('a', freeze=True)
    vip.run(240, members='bc', until=lambda: [h for h in vip.holders() if h != 'a'])
    other = [h for h in vip.holders() if h != 'a']
    assert other, 'nobody took over'
    # frozen: its kernel holds the address still, and answers nothing
    assert 'a' in vip.seg.held_by(VIP) and 'a' not in vip.holders()
    return other


def test_a_paused_vm_resumed_after_a_takeover_lets_go_at_its_first_round(vip, seed):
    other = _paused_and_taken_over(vip, seed)
    resumed = vip.now
    vip.a.resume('a')
    vip.run(30)
    window = [t for t, _h in vip.both]
    # its first renewal round hears of the higher epoch, and it steps down: here the round
    # trip takes no time, on a real network a round and its timeout at most
    assert not window or max(window) - resumed <= PAUSE_BOUND
    assert vip.holders() == other and 'a' not in vip.seg.held_by(VIP)
    assert [b for b in vip.a.boots if b[0] == 'a'], 'it did not step down and restart'


@pytest.mark.guard_refusals
def test_a_paused_vm_resumed_while_still_cut_off_answers_only_within_its_bound(vip, seed):
    """Resumed, it still believes its lease and its address; its rounds reach nobody. It
    answers next to the new leader until its own clock says the lease is ending, at most
    per_round - margin plus the kernel's lateness, never announces, and a self-probe of
    either side sees the other: the lease holder confirms and takes the caches back. A
    write it is asked for meanwhile never reaches the transport."""
    other = _paused_and_taken_over(vip, seed)
    vip.a.isolate('a')
    resumed = vip.now
    announced = len(vip.seg.announced)
    vip.a.resume('a')
    took = vip.run(60, until=lambda: vip.both)
    assert sorted(vip.holders()) == sorted(['a'] + other), \
        'the resumed leader never answered: the window is not tested'
    # inside the window: its own lease check passes, and still the write goes nowhere,
    # the round the guard asks for first reaches nobody
    clock = vip.a.clock['a']
    sent, why = _write_from(vip, 'a')
    assert sent == [], f'the resumed leader sent {sent} while another one leads'
    assert why == _ha.GUARD_UNCONFIRMED, why
    # what that round waited is part of the window
    vip.now += vip.a.clock['a'] - clock
    vip.run(60 - took)
    window = [t for t, _h in vip.both]
    assert max(window) - resumed <= T.per_round - ha_vip.margin(T) + 1.3 + 0.5
    assert vip.holders() == other
    assert not [x for x in vip.seg.announced[announced:] if x[0] == 'a']
    assert vip.seg.client[VIP] == mac_of(other[0])


def test_a_stopped_process_loses_the_address_to_its_kernel(vip, seed):
    """SIGSTOP: the clock runs on, the kernel too; nothing of the process does."""
    vip.form(seed)
    vip.a.pause('a', freeze=False)
    vip.run(T.per_round - ha_vip.margin(T) + 2, members='bc')
    assert 'a' not in vip.seg.held_by(VIP)
    vip.run(240, members='bc', until=lambda: vip.holders() != [])
    assert vip.holders() and vip.holders()[0] in 'bc'
    _never_two(vip)


def test_make_leader_moves_it(vip, seed):
    vip.form(seed)
    r = vip.a.post('a', '/api/ha/make-leader', {'target': IDS['b'], 'confirm': 'LEADER', 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    vip.run(T.W_take + 20, until=lambda: vip.holders() == ['b'])
    assert vip.holders() == ['b'] and vip.leader() == 'b'
    _never_two(vip)
    assert vip.seg.client[VIP] == mac_of('b')


def test_a_planned_restart_gives_it_up_and_takes_it_again(vip, seed):
    vip.form(seed)
    vip.run(T.hold_after_start + 2)
    with vip.g.at('a') as ha:
        assert ha.planned_restart('the admin restarted the service')
    # it stops acting at once: the address goes with the next tick, before the restart
    vip.run(1)
    assert vip.holders() == []
    # the caller restarts it (api/settings.py: systemctl, or leave_process in place)
    with vip.g.at('a'):
        ha_vip.release_now('restart')
    vip.a.restart('a')
    vip.run(30, until=lambda: vip.holders() == ['a'])
    assert vip.holders() == ['a']
    _never_two(vip)
    assert any('the lease is ending' in r['details'] for r in _audit('ha.vip_released'))
    assert len(_audit('ha.vip_claimed')) == 2


def test_switching_automatic_failover_off_keeps_it_on_the_leader(vip, seed):
    vip.form(seed)
    r = vip.a.put('a', '/api/ha/mode', {'mode': 'manual', 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    vip.run(3 * T.R, dt=1.0)
    assert vip.a.mode('a') == 'manual'
    vip.run(30)
    assert vip.holders() == ['a']
    st = vip.status('a')
    assert st['guarantee'] == 'probe' and st['manual_note'] == ha_vip.MANUAL_NOTE
    renews = [c for c in vip.seg.host('a').calls if c[0] == 'renew']
    assert renews[-1][2] == ha_vip.MANUAL_LIFETIME
    _never_two(vip)


def test_a_leader_without_the_capabilities_holds_nothing_and_says_why(vip, seed):
    vip.seg.host('a').priv.update(net_admin=False, net_raw=False)
    vip.a.form(seed)
    got = vip.configure()
    assert {f['code'] for f in got['findings']} >= {'VIP_NOT_HERE'}
    vip.run(10)
    assert vip.holders() == []
    st = vip.status('a')
    assert st['state'] == 'no_privileges'
    assert st['privileges']['fix'] == ha_vip.privilege_fix('source')


def test_a_member_on_an_older_release_leads_without_it(vip, seed, monkeypatch):
    """b runs a release without the virtual IP: no vip block in its status, no runtime.
    Leader, it holds nothing; nobody else does either, neither a (a standby now) nor c,
    and nothing unsafe happens."""
    vip.old.add('b')
    real = ha_vip.peer_block

    def block():
        if vip.g.name() == 'b':
            raise RuntimeError('an older release says nothing about it')
        return real()
    monkeypatch.setattr(ha_vip, 'peer_block', block)
    vip.a.form(seed)
    got = vip.configure()
    assert ('VIP_OLD_RELEASE', IDS['b']) in {(f['code'], f['member']) for f in got['findings']}
    vip.run(4)
    with vip.g.at('a') as ha:
        found = {(f['code'], f['member']) for f in ha.auto_findings()}
    assert ('VIP_OLD_RELEASE', IDS['b']) in found
    # b gets the lead by hand: an election after a crash goes to c now and then, and then
    # an old-release leader is not what the run sees
    r = vip.a.post('a', '/api/ha/make-leader', {'target': IDS['b'], 'confirm': 'LEADER', 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    vip.run(T.W_take + 20, until=lambda: vip.leader() == 'b')
    assert vip.leader() == 'b'
    vip.run(5)
    assert vip.holders() == []
    _never_two(vip)
