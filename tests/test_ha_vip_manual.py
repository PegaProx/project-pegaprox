"""The virtual IP in a group run by hand (#625), the group of tests/test_ha_members.py on
the fake segment of tests/_ha_vip_fake_net.py, every member on one clock the test turns.

What manual mode guarantees (ha_vip.MANUAL_NOTE, docs/ha-virtual-ip.md): only the active
adds the address; a promotion never pushes it away from an instance that still answers
for it; an active gives it up the moment it learns it is no longer the active, on its
way out, and to the kernel within MANUAL_LIFETIME when it dies; two answers lead to a
look at the group and an alert, never to an ARP fight. And what it does not: two actives
made by hand that cannot see each other both hold it until they meet again.

MK Dec 2026 (#625)
"""
import os

import pytest

from pegaprox.core import ha, ha_vip
from test_ha_api import ADMIN_PW, _audit
from test_ha_members import (IDS, URLS, _built, _fresh_windows, _post, _promote, _sync,  # noqa: F401
                             _watch, group)
from _ha_vip_fake_net import Segment, mac_of

VIP = '192.0.2.100'
NAME = {v: k for k, v in IDS.items()}


class Manual:
    def __init__(self, g, monkeypatch, tmp_path):
        self.g = g
        self.t = 1000.0
        self.fresh = set()
        self.both = []
        monkeypatch.setattr(ha, 'ha_clock', lambda: self.t)
        self.seg = Segment(lambda n: self.t)
        monkeypatch.setattr(ha_vip, 'NET_FACTORY', lambda iid: self.seg.backend(NAME[iid]))
        monkeypatch.setattr(ha_vip, '_note_path', lambda: str(tmp_path / f'vip-{g.name()}.json'))
        stand_in = g.restarted

        def restarted(reason):
            # restart_process (ha.py): the address goes before the wait, then a new process
            ha_vip.release_now(reason)
            stand_in(reason)
            self.fresh.add(g.name())
        monkeypatch.setattr(ha, 'restart_process', restarted)
        self.admin = None
        self.members = 'ab'

    def tick(self, n):
        if n in self.g.down:
            return
        with self.g.at(n):
            if n in self.fresh:
                self.fresh.discard(n)
                ha_vip._runtimes.pop(IDS[n], None)
                ha_vip.boot_cleanup()
            ha_vip.tick()

    def run(self, seconds, dt=0.5):
        end = self.t + seconds
        while self.t < end:
            self.t += dt
            for n in self.members:
                self.tick(n)
            holders = self.seg.holders(VIP)
            if len(holders) > 1:
                self.both.append((self.t, tuple(holders)))

    def form(self, seed, standbys='b'):
        self.admin = _built(self.g, seed, standbys)
        self.members = 'a' + standbys
        _watch(self.g, 'a')
        r = self.put({'enabled': True, 'v4': VIP})
        assert r.status_code == 200, r.data
        for n in standbys:
            _sync(self.g, self.admin, n)
        self.run(2)
        assert self.holders() == ['a']

    def put(self, body, at='a', password=True):
        _fresh_windows(__import__('pegaprox.api.ha', fromlist=['x']))
        if password:
            body = dict(body, user_password=ADMIN_PW)
        with self.g.at(at):
            return self.admin.put('/api/ha/vip', json=body)

    def holders(self):
        return self.seg.holders(VIP)

    def state(self, n):
        with self.g.at(n):
            return ha_vip.runtime().cores['v4'].state

    def status(self, n):
        with self.g.at(n):
            return ha_vip.status_block()


@pytest.fixture
def man(group, monkeypatch, tmp_path):
    return Manual(group, monkeypatch, tmp_path)


def test_the_active_holds_it_the_standby_does_not_and_the_page_says_what_manual_mode_promises(man, seed):
    man.form(seed)
    man.run(60)
    assert man.holders() == ['a'] and not man.both
    st = man.status('a')
    assert st['guarantee'] == 'probe' and st['manual_note'] == ha_vip.MANUAL_NOTE
    assert 'Shut the old active down first, or use automatic failover' in st['manual_note']
    assert man.state('b') == 'standby'
    # renewed every five seconds with a lifetime of twenty
    renews = [c for c in man.seg.host('a').calls if c[0] == 'renew']
    assert len(renews) >= 10 and {c[2] for c in renews} == {ha_vip.MANUAL_LIFETIME}


def test_a_promotion_the_old_active_hears_moves_it_without_two_holders(man, seed):
    man.form(seed)
    r = _promote(man.g, man.admin, 'b')
    assert r.status_code == 200, r.data
    # told at once: a stepped down, and its address went before its restart
    assert man.g.file('a')['role'] == 'standby'
    assert 'a' not in man.seg.held_by(VIP)
    man.run(8)
    assert man.holders() == ['b'] and not man.both
    assert any('stepped down' in r['details'] for r in _audit('ha.vip_released'))


def test_a_promotion_waits_until_the_old_active_lets_go(man, seed):
    """a cannot be told (the calls between the two are cut, the link is shared): b waits
    while a answers, names it, and takes the address once a heard of the promotion."""
    man.form(seed)
    man.g.cut.add(frozenset('ab'))
    with man.g.at('b'):
        r = _post(man.admin, '/api/ha/promote', {'confirm': 'PROMOTE', 'force': True, 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    man.run(10)
    assert man.holders() == ['a'] and man.state('b') == 'in_use'
    with man.g.at('b'):
        core = ha_vip.runtime().cores['v4']
        assert core.in_use['macs'] == [mac_of('a')]
    # a's next look at the group hears of the newer epoch: it steps down and lets go first
    man.g.cut.clear()
    _watch(man.g, 'a')
    assert 'a' not in man.seg.held_by(VIP)
    man.run(ha_vip.RETRY + 4)
    assert man.holders() == ['b'] and not man.both


def test_a_crashed_active_keeps_it_until_its_kernel_lets_go(man, seed):
    man.form(seed)
    man.g.down.add('a')
    with man.g.at('b'):
        r = _post(man.admin, '/api/ha/promote', {'confirm': 'PROMOTE', 'force': True, 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    start = man.t
    man.run(ha_vip.MANUAL_LIFETIME + 10)
    assert man.holders() == ['b'] and not man.both
    claimed = [c for c in man.seg.host('b').calls if c[0] == 'add']
    assert claimed and claimed[0][3] - start <= ha_vip.MANUAL_LIFETIME + 1.3 + ha_vip.RETRY + 3


def test_an_active_that_comes_back_to_a_newer_one_steps_down_at_its_boot_check_and_never_claims(man, seed):
    man.form(seed)
    man.g.down.add('a')
    with man.g.at('b'):
        r = _post(man.admin, '/api/ha/promote', {'confirm': 'PROMOTE', 'force': True, 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    man.run(ha_vip.MANUAL_LIFETIME + 10)
    assert man.holders() == ['b']
    # a starts again: the boot check steps it down before anything runs
    man.g.down.discard('a')
    ha_vip._runtimes.pop(IDS['a'], None)
    with man.g.at('a') as h:
        h.check_peer_at_boot()
        assert h.role() == 'standby'
    man.run(30)
    assert man.holders() == ['b'] and not [c for c in man.seg.host('a').calls if c[0] == 'add' and c[3] > 1020]
    assert not man.both


def test_two_actives_that_meet_again_look_at_the_group_and_the_older_one_lets_go(man, seed):
    """The limit of manual mode: promoted while cut off, both hold the address in their
    part of the network. When the parts meet, neither announces; both say so, and the
    look at the group steps the older epoch down."""
    man.form(seed)
    man.g.cut.add(frozenset('ab'))
    man.seg.cut.add(frozenset('ab'))
    with man.g.at('b'):
        r = _post(man.admin, '/api/ha/promote', {'confirm': 'PROMOTE', 'force': True, 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    man.run(5)
    assert sorted(man.seg.held_by(VIP)) == ['a', 'b']
    healed = man.t
    man.g.cut.clear()
    man.seg.cut.clear()
    announced = len(man.seg.announced)
    man.run(ha_vip.ANNOUNCE_DEFAULT + 20)
    # both held it in their part of the network all along (the documented limit); once the
    # parts met, the self-probe before the next announcement found the other, and the older
    # one let go after its look at the group
    assert man.both and man.both[0][0] < healed
    assert man.both[-1][0] - healed <= ha_vip.ANNOUNCE_DEFAULT + 10
    assert man.holders() == ['b']
    # a looked at the group, heard of epoch 2, and let go: never an announcement in between
    during = [x for x in man.seg.announced[announced:] if x[2] < man.both[-1][0] + 0.5]
    assert not during, during
    # and by what the segment saw at each one: none while another answered next to it
    assert not [x for x in man.seg.announced if x[3] > 1], man.seg.announced
    with man.g.at('a') as h:
        assert h.role() == 'standby'
    # whichever found it first said so, naming the other by its MAC and its address
    said = ' '.join(r['details'] for r in _audit('ha.vip_conflict'))
    assert (mac_of('b') in said and URLS['b'] in said) or (mac_of('a') in said and URLS['a'] in said), said


def test_leaving_the_group_releases_and_forgets_the_address(man, seed):
    man.form(seed)
    with man.g.at('a'):
        r = _post(man.admin, '/api/ha/unpair', {'confirm': 'UNPAIR', 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    assert man.holders() == []
    st = man.g.file('a')
    assert 'vip' not in st and 'vip_iface' not in st
    assert not os.path.exists(str(man.g.files['a']).replace('a.json', 'vip-a.json'))
    man.run(10, dt=1.0)
    assert man.holders() == [] and man.state('a') == 'off'


def test_a_removed_active_lets_go(man, seed):
    man.form(seed)
    with man.g.at('a') as h:
        assert h._mark_removed(IDS['b'], 3) == 'active'
    assert man.holders() == []
    man.run(10, dt=1.0)
    assert man.holders() == [] and man.state('a') == 'not_in_group'
    assert any('removed from the group' in r['details'] for r in _audit('ha.vip_released'))


def test_a_member_that_may_not_hold_it_is_named_with_its_fix(man, seed):
    man.seg.host('b').priv.update(net_admin=False, net_raw=False)
    man.admin = _built(man.g, seed, 'b')
    _watch(man.g, 'a')
    r = man.put({'enabled': True, 'v4': VIP})
    assert r.status_code == 409 and r.get_json()['code'] == 'HA_VIP_CONFIRM'
    found = {(f['code'], f['member']) for f in r.get_json()['findings']}
    assert ('VIP_NOT_EVERYWHERE', IDS['b']) in found
    r = man.put({'enabled': True, 'v4': VIP, 'accept_warnings': [{'code': 'VIP_NOT_EVERYWHERE', 'member': IDS['b']}]})
    assert r.status_code == 200, r.data
    row = next(m for m in r.get_json()['vip']['members'] if m['instance_id'] == IDS['b'])
    assert row['families']['v4']['ready'] is False and 'CAP_NET_ADMIN and CAP_NET_RAW' in row['families']['v4']['why']
    assert row['fix'] == ha_vip.privilege_fix('source') and 'pegaprox.service.d' in row['fix']


def _promote_cut_off(man):
    """b promoted while a still runs, cut off from b's calls."""
    man.g.cut.add(frozenset('ab'))
    with man.g.at('b'):
        r = _post(man.admin, '/api/ha/promote', {'confirm': 'PROMOTE', 'force': True, 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data


def test_the_cut_off_old_active_is_named_as_the_member_it_is_after_the_promotion(man, seed):
    """The restart of the promotion forgets what the status answers said, and a never
    answers again: what b kept in its note names a, in the status and in the alert."""
    man.form(seed)
    _watch(man.g, 'b')
    _promote_cut_off(man)
    man.run(ha_vip.IN_USE_ALERT + 10)
    with man.g.at('b'):
        rt = ha_vip.runtime()
        assert rt.cores['v4'].state == 'in_use' and IDS['a'] not in rt.seen
        text = ha_vip.status_block()['text']
        alert = rt.sent[-1]['message']
    assert f"{VIP} is answered by {mac_of('a')} (member {URLS['a']})" == text
    assert f"{mac_of('a')} (member {URLS['a']}) - waiting" in alert
    said = _audit('ha.vip_in_use')
    assert said and f"(member {URLS['a']})" in said[-1]['details']


def test_counterproof_without_the_note_the_old_active_is_nobody_known(man, seed, monkeypatch):
    man.form(seed)
    _watch(man.g, 'b')
    monkeypatch.setattr(ha_vip, '_known_macs', lambda rt: {})
    _promote_cut_off(man)
    man.run(ha_vip.IN_USE_ALERT + 10)
    with man.g.at('b'):
        alert = ha_vip.runtime().sent[-1]['message']
    assert f'{mac_of("a")} (not reported by any member)' in alert


def _greenlet_runs_while_it_tells(man, monkeypatch):
    """The calls to the members take seconds (5 s each at most): the virtual IP's
    greenlet of the promoted process runs meanwhile, here three seconds of it."""
    real = ha.tell_members

    def slow(*a, **k):
        for _ in range(6):
            man.t += 0.5
            ha_vip.tick()
        return real(*a, **k)
    monkeypatch.setattr(ha, 'tell_members', slow)


def test_a_promotion_takes_the_address_only_in_the_process_after_its_restart(man, seed, monkeypatch):
    man.form(seed)
    man.seg.cut.add(frozenset('ab'))
    _greenlet_runs_while_it_tells(man, monkeypatch)
    _promote_cut_off(man)
    # nothing in the old process: no claim to give up again with its restart
    assert not [c for c in man.seg.host('b').calls if c[0] == 'add']
    assert not [r for r in _audit('ha.vip_released') if 'promoted' in r['details']]
    man.run(5)
    assert 'b' in man.seg.held_by(VIP)
    assert len([c for c in man.seg.host('b').calls if c[0] == 'add']) == 1


def test_counterproof_without_closing_it_the_old_process_claims_and_drops_it(man, seed, monkeypatch):
    man.form(seed)
    man.seg.cut.add(frozenset('ab'))
    _greenlet_runs_while_it_tells(man, monkeypatch)
    real = ha._vip
    monkeypatch.setattr(ha, '_vip', lambda fn, *a, **k: None if a[:1] == ('promoted to active',) else real(fn, *a, **k))
    _promote_cut_off(man)
    assert [c for c in man.seg.host('b').calls if c[0] == 'add']
    assert any('promoted to active' in r['details'] for r in _audit('ha.vip_released'))
