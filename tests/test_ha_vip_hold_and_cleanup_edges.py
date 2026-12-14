"""The virtual IP at the edges of holding and giving it up.

- A member forced to lead that cut out every other member has none left in its list, and
  is still the group the address was set for: it takes the address as a manual active
  does (the force dialog says it follows). A standalone, a removed instance and an active
  with no members that was not forced take nothing.
- A shorter lease moves lease_until back at once: the lifetime in the kernel follows it
  down at the next tick, not only up with the next renewal.
- The release on the way out sends no delete when the host cannot be read, as the tick's
  release does not: the note keeps the address for the next start.
- The watchdog kills the children first and only then gives up the address: its delete
  can wait on netlink, and a child may still act on a cluster.
- Leaving the group drops from the note what went, and keeps what is still on the host:
  a delete that failed before (an address change) included.
- A claim taken back because a release ran meanwhile keeps its note when its delete fails.
- A member's report says which address it is ready for; the report of the address before
  is no proof for a new one.
- A member that refuses our calls for our clock stays on the HA page as it was, and the
  check of a new address no longer reads its report as ready.
- The witness is never reached at the virtual IP, neither when it pairs nor when the
  address is set after it.
- The metric says held only for the address set now.
"""
import ast
import base64
import inspect
import os
import textwrap

import pytest

from pegaprox.core import ha, ha_vip
from test_ha_vip_core import B, ME, VIP4, _Left, _claimed, _no_way_out, box  # noqa: F401 - the fixture

OTHER = '192.0.2.101'


def _state(**more):
    st = {'role': ha.ROLE_ACTIVE, 'instance_id': ME, 'epoch': 7, 'members': {}}
    st.update(more)
    return st


# --- a member forced to lead, alone -----------------------------------------------------------

def test_a_forced_leader_with_no_member_left_takes_the_address_as_a_manual_active():
    st = _state(forced={'epoch': 7, 'cut_out': [B]})
    v = ha_vip.lease_view(st)
    assert v['in_group'] and v['mode'] == 'manual' and v['active']
    r = ha_vip.rule(0.0, v)
    assert r['claim'] and r['hold'] and r['life'] == ha_vip.MANUAL_LIFETIME


@pytest.mark.parametrize('st', [
    _state(),                                                      # never forced
    _state(forced={'epoch': 6}),                                   # forced at an epoch before
    _state(role=ha.ROLE_STANDALONE, forced={'epoch': 7}),
    _state(forced={'epoch': 7}, removed=True),
    _state(forced={'epoch': 7}, broken=True),
    _state(role=ha.ROLE_STANDBY, forced={'epoch': 7}),
])
def test_no_one_else_without_members_takes_the_address(st):
    v = ha_vip.lease_view(st)
    assert ha_vip.rule(0.0, v)['claim'] is False
    assert not (v['in_group'] and v['active'])


# --- a shorter lease ----------------------------------------------------------------------------

def test_a_shorter_lease_shortens_the_lifetime_in_the_kernel_at_once(box):
    box.renewing = False
    _claimed(box)
    box.renew_round()
    box.tick()
    assert box.host.vips[VIP4]['expires'] > box.t + 8
    # the admin cut the length: lease_until goes back to 6 s from now
    box.view['lease_until'] = box.t + 6 + box.view['margin']
    box.tick()
    assert box.host.vips[VIP4]['expires'] <= box.view['lease_until'] - box.view['margin']
    # and once the shorter lease ends the address goes with it
    box.run(7)
    assert not box.held()


# --- the release on the way out -----------------------------------------------------------------

def test_the_release_on_the_way_out_deletes_nothing_on_a_guess(box, monkeypatch):
    _claimed(box)

    def unreadable():
        raise OSError('netlink did not answer')
    monkeypatch.setattr(box.host, 'addresses', unreadable)
    deletes = []
    monkeypatch.setattr(box.host, 'delete', lambda ifindex, addr: deletes.append(addr))
    gone = ha_vip.release_now('shutting down')
    assert deletes == []
    assert len(gone) == 1 and gone[0][0] == VIP4 and 'could not be read' in gone[0][2]
    # the note keeps it: the next start reads it as ours left over
    assert [e['addr'] for e in ha_vip._note_entries()] == [VIP4]
    assert box.rt().left_over and box.rt().cores['v4'].held is None


def test_the_watchdog_kills_the_children_before_it_touches_the_address(box, monkeypatch):
    _claimed(box)
    seen = []
    _no_way_out(monkeypatch, [])
    monkeypatch.setattr(ha, '_child_groups', set())
    monkeypatch.setattr(ha, '_children', lambda: [(424242, os.getpgrp())])
    monkeypatch.setattr(os, 'kill', lambda pid, sig: seen.append((pid, box.held())))
    with pytest.raises(_Left):
        ha._watchdog_leave('the lease ran out and the process did not step down')
    assert seen == [(424242, True)]
    assert not box.held()


def test_in_the_watchdog_no_call_that_can_wait_comes_before_the_kills():
    calls = [n for n in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(ha._watchdog_leave))))
             if isinstance(n, ast.Call)]
    names = [ast.unparse(c.func) for c in sorted(calls, key=lambda c: (c.lineno, c.col_offset))]
    assert names.index('vip.release_now') > max(i for i, n in enumerate(names) if n in ('os.kill', 'os.killpg'))


# --- leaving the group ---------------------------------------------------------------------------

def test_leaving_the_group_keeps_an_address_whose_delete_failed_before(box):
    _claimed(box)
    entries = ha_vip._note_entries()
    left = dict(entries[0], addr=OTHER)
    ha_vip._write_note(entries + [left])
    ha_vip.left_group('the group was dissolved')
    assert not box.held()
    assert [e['addr'] for e in ha_vip._note_entries()] == [OTHER]


def test_leaving_the_group_with_nothing_left_over_drops_the_note(box):
    _claimed(box)
    ha_vip.left_group('the group was dissolved')
    assert not os.path.exists(ha_vip._note_path())


def test_a_claim_taken_back_whose_delete_fails_keeps_its_note(box, monkeypatch):
    add = box.host.add

    def add_then_released(ifindex, addr, valid):
        add(ifindex, addr, valid)
        # a release from a signal handler on this thread, right after the kernel answered
        box.rt().gen += 1
    monkeypatch.setattr(box.host, 'add', add_then_released)

    def refused(ifindex, addr):
        raise OSError('no buffer space')
    monkeypatch.setattr(box.host, 'delete', refused)
    box.tick(2)
    assert box.rt().cores['v4'].held is None and box.host.has(VIP4)
    # the note keeps it: read as ours left over, not as another's, by the next ticks and
    # the next start
    assert VIP4 in [e['addr'] for e in ha_vip._note_entries()]


# --- what a member reports -------------------------------------------------------------------------

def _block(addr_reported):
    return {'v': ha_vip.V, 'supported': True, 'privileges': {'net_admin': True, 'net_raw': True},
            'nets': [{'iface': 'eth0', 'up': True, 'v4': ['192.0.2.10/24']},
                     {'iface': 'eth1', 'up': True, 'v4': ['192.0.2.20/24']}],
            'families': {'v4': {'iface': 'eth0', 'ready': True, 'addr': addr_reported}}}


def test_a_member_s_report_counts_only_for_the_address_it_was_made_for():
    assert ha_vip._readiness(_block(VIP4), 'v4', VIP4, '') == (True, '', 'eth0')
    ok, why, iface = ha_vip._readiness(_block(VIP4), 'v4', OTHER, '')
    assert ok is None and 'several interfaces' in why and iface == ''
    # an older member says no address: a warning, never a block
    block = _block(VIP4)
    del block['families']['v4']['addr']
    assert ha_vip._readiness(block, 'v4', VIP4, '')[0] is None


def test_the_member_says_which_address_its_report_is_for(box):
    assert ha_vip.peer_block()['families']['v4']['addr'] == VIP4


def test_a_member_that_refuses_for_our_clock_is_not_read_as_ready_for_a_new_address(box, monkeypatch):
    box.rt().seen[B] = {'at': ha_vip.time.monotonic(), 'when': '', 'block': _block(VIP4)}
    assert ha_vip._member_reports(ha._load())[B] is not None
    monkeypatch.setattr(ha, 'members', lambda: [{'instance_id': B, 'url': 'https://b.example:5000'}])
    monkeypatch.setattr(ha, '_fan_out', lambda calls, timeout: [
        (None, ha.PeerRefused('clocks differ', 401, code='HA_CLOCK', clock='window'))])
    monkeypatch.setattr(ha, '_note_lease_clock', lambda mid, err: None)
    assert ha._ask_members(1) == {}
    # still there for the HA page, not for the check of a new address
    assert B in box.rt().seen
    assert ha_vip._member_reports(ha._load())[B] is None
    # its next answer counts again
    ha_vip.note_seen(B, _block(VIP4))
    assert ha_vip._member_reports(ha._load())[B] is not None


# --- the witness and the virtual IP ----------------------------------------------------------------

def _key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    raw = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def test_a_witness_reached_at_the_virtual_ip_is_refused_when_it_pairs(box, monkeypatch):
    box.write({'enabled': True, 'v4': VIP4, 'v6': '', 'hostname': 'pegaprox.example', 'announce_s': 60})
    monkeypatch.setattr(ha, 'witness_code_ok', lambda code: True)
    monkeypatch.setattr(ha, 'witness_refusal', lambda st: '')
    for url in (f'https://{VIP4}:5000', 'https://pegaprox.example:5000'):
        with pytest.raises(ha.HaError, match='virtual IP'):
            ha.accept_witness('code', 'c' * 32, url, '', _key())
    assert 'witness' not in ha._load()


def test_the_address_of_the_witness_is_refused_as_the_virtual_ip(box):
    witness = {'instance_id': 'c' * 32, 'url': 'https://w.example:5000', 'fingerprint': '',
               'public_key': _key(), 'site': ''}
    box.write(None, witness=witness)
    assert ha._witness(ha._load())['url'] == 'https://w.example:5000'
    cfg = ha_vip.clean_config({'enabled': True, 'v4': VIP4, 'hostname': 'w.example'})
    with pytest.raises(ha.HaError, match='address or name of a member'):
        ha.set_vip(cfg, {})
    assert ha.set_vip(ha_vip.clean_config({'enabled': True, 'v4': VIP4, 'hostname': 'pegaprox.example'}), {})


# --- the metric ------------------------------------------------------------------------------------

def test_the_metric_says_held_only_for_the_address_set_now(box):
    _claimed(box)
    assert ha_vip.metrics()['v4'][0] == 1
    # the admin moved it; the runtime still holds the one before until its next tick
    box.write({'enabled': True, 'v4': OTHER, 'v6': '', 'hostname': '', 'announce_s': 60})
    assert box.rt().cores['v4'].held['addr'] == VIP4
    assert ha_vip.metrics()['v4'][0] == 0
