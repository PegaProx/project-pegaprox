"""The witness takes its orders from the leader of its group, and from no other member (#625).

An update order, the word to leave the group and the code bundles the witness installs
were taken from any data voter of the voter config it holds, while each of them is the
leader's to give: a standby could have the witness fetch code from an address of its
choosing and run it, or take the group's third vote away. The witness now follows the
leader as it knows it itself. In automatic mode that is the member whose term its lease
backs. In manual mode it is the member that made the config it holds, or one that told
it since, in a signed order, that it is the active at a later epoch: a member promoted
by hand, as the members follow it too. After a promotion by hand and the switch that
follows it (the witness takes the new leader's chain), the new leader gives the orders.

The code bundle is the leader's, signed by it. Where the witness cannot reach the leader
it fetches from another data voter, which signs what it serves itself: that is taken only
when it is the very bundle the leader named in its order, release and digest.

The group is the one of tests/_ha_lease_harness.py, the witness that of
tests/test_ha_witness_group.py.

MK Dec 2026 (#625)
"""
import os

import pytest

from pegaprox import witness as wm
from pegaprox import witness_boot as wb
from pegaprox.core import ha_vote as hv
from pegaprox.core import ha_wire
from _ha_lease_harness import T, auto  # noqa: F401  (the fixture)
from test_ha_api import ADMIN_PW
from test_ha_members import IDS, URLS, _promote, _sync, group  # noqa: F401  (the fixture)
from test_ha_witness_group import _form, _pair
from test_ha_witness_a_removed_member_has_no_say_there import (MARK, _UpdHost, _bundle, _installed, _order,
                                                                _updatable, _upkeep_once)


@pytest.fixture
def host(auto, tmp_path, monkeypatch):
    return _UpdHost(auto, tmp_path, monkeypatch)


def _private(auto, n):
    return ha_wire.private_key(auto.file(n)['signing_key'])


def _update_word(epoch=None, **more):
    body = {'release': '99.0.0', 'wire': ha_wire.WITNESS_WIRE, 'update': True,
            'url': 'https://elsewhere.example:8443', 'fingerprint': '', 'voters': []}
    if epoch is not None:
        body['epoch'] = epoch
    body.update(more)
    return body


def _manual(auto, host, seed):
    """a leads b in manual mode, the witness paired by a; b holds the witness record."""
    auto.pair(seed, 'b')
    _pair(auto, host)
    assert _sync(auto.g, auto.admin, 'b') == 'applied'
    assert host.node.view.mode == hv.MODE_MANUAL and host.w.leader() == IDS['a']
    return int(auto.file('b')['epoch'])


# --- a member that does not lead ------------------------------------------------------------------

def test_a_standby_gives_the_witness_no_update_order(auto, host, seed):
    epoch = _manual(auto, host, seed)
    b = _private(auto, 'b')
    # without an epoch, and at its own, which is the leader's: it is no active of a later one
    for word in (_update_word(), _update_word(epoch)):
        status, ans = _order(host, b, IDS['b'], wm.UPDATE_PATH, word)
        assert (status, ans) == (200, {'accepted': False, 'reason': 'NOT_LEADER'}), word
    assert host.w.job is None and 'leader' not in host.w.update_state


def test_a_standby_cannot_take_the_witness_out_of_the_group(auto, host, seed):
    epoch = _manual(auto, host, seed)
    status, ans = _order(host, _private(auto, 'b'), IDS['b'], wm.UNPAIRED_PATH, {'removed': True, 'epoch': epoch})
    assert status == 200 and ans['left_group'] is False and host.w.paired()


def test_a_bundle_a_standby_signed_is_taken_only_as_the_code_the_leader_named(auto, host, seed):
    _manual(auto, host, seed)
    mine = _bundle(_private(auto, 'b'), IDS['b'])
    name = mine['manifest']['name']
    with pytest.raises(wm.WitnessError, match='does not lead this group'):
        host.w.verify_bundle(mine)
    with pytest.raises(wm.WitnessError, match='is not the code the leader named'):
        host.w.verify_bundle(mine, named=wb.bundle_name('99.0.0', 'f' * 64))
    assert host.w.verify_bundle(mine, named=name)[0]['name'] == name
    # the leader's own needs no name
    assert host.w.verify_bundle(_bundle(_private(auto, 'a'), IDS['a']))[0]['by'] == IDS['a']


def test_in_automatic_mode_only_the_lease_holder_gives_orders(auto, host, seed, tmp_path, monkeypatch):
    _form(auto, host, seed)
    auto.run(10)
    assert host.w.leader() == IDS['a'] and host.file()['voted_for'] == IDS['a']
    b = _private(auto, 'b')
    # an epoch it names counts for nothing here: the lease says who leads
    status, ans = _order(host, b, IDS['b'], wm.UPDATE_PATH, _update_word(hv.EPOCH_MAX))
    assert ans == {'accepted': False, 'reason': 'NOT_LEADER'}
    status, ans = _order(host, b, IDS['b'], wm.UNPAIRED_PATH, {'removed': True, 'epoch': hv.EPOCH_MAX})
    assert ans['left_group'] is False and host.w.paired()
    assert 'follows' not in host.file()
    # the leader is taken
    _updatable(host, tmp_path, monkeypatch)
    with auto.at('a') as ha:
        ha._ask_witness()
        assert ha._witness_update_check()['answer'] == {'accepted': True}
    assert host.w.job['instance_id'] == IDS['a']


# --- the leader -------------------------------------------------------------------------------------

def test_the_leader_of_a_manual_group_updates_its_witness(auto, host, seed, tmp_path, monkeypatch):
    _manual(auto, host, seed)
    _updatable(host, tmp_path, monkeypatch)
    with auto.at('a') as ha:
        ha._ask_witness()
        assert ha._witness_update_check()['answer'] == {'accepted': True}
    assert _upkeep_once(host.w) == [True] and host.w.exit_code == wm.EXIT_UPDATED
    assert host.w.update_state['last']['state'] == 'installed' and _installed(host) != MARK


def test_a_member_promoted_by_hand_gives_the_orders_from_then_on(auto, host, seed):
    """b is promoted by hand: the config the witness holds is still the one a made. b's
    order names the epoch b leads at, above it, and from then on the witness follows b;
    a, a standby now at that same epoch, gives no order there any more."""
    _manual(auto, host, seed)
    r = _promote(auto.g, auto.admin, 'b')
    assert r.status_code == 200, r.data
    auto.watch()
    b_epoch = int(auto.file('b')['epoch'])
    assert host.node.view.cfg['by'] == IDS['a'] and b_epoch > hv.pair(host.node.view.cfg['id'])[0]
    # taken as the leader's word: kept, and refused only for what this witness is (no code tree)
    status, ans = _order(host, _private(auto, 'b'), IDS['b'], wm.UPDATE_PATH, _update_word(b_epoch, update=False))
    assert ans == {'accepted': False, 'reason': 'NOT_UPDATABLE'}, ans
    assert host.w.leader() == IDS['b'] and host.file()['follows']['id'] == IDS['b']
    assert host.w.update_state['leader']['instance_id'] == IDS['b']
    # the active before it, at the epoch it stepped down to, or below
    for epoch in (b_epoch, b_epoch - 1, None):
        status, ans = _order(host, _private(auto, 'a'), IDS['a'], wm.UPDATE_PATH, _update_word(epoch))
        assert ans == {'accepted': False, 'reason': 'NOT_LEADER'}, epoch
    # a restart keeps whom it follows
    host.restart()
    assert host.w.leader() == IDS['b']
    # and the leader takes its witness out, which the witness does
    r = auto.post('b', '/api/ha/witness/remove', {'confirm': 'REMOVE', 'user_password': ADMIN_PW})
    assert r.status_code == 200 and r.get_json() == {'success': True, 'told': True}, r.data
    assert not host.w.paired()


def test_after_the_switch_of_a_member_promoted_by_hand_the_witness_follows_it(auto, host, seed):
    """The adopt path: b, promoted by hand, founds a chain of its own when it switches the
    group on, and the witness takes it (test_ha_witness_group). The lease it backs from
    then on is b's, and so are the orders."""
    auto.pair(seed, 'b')
    _pair(auto, host)
    assert _sync(auto.g, auto.admin, 'b') == 'applied'
    r = _promote(auto.g, auto.admin, 'b')
    assert r.status_code == 200, r.data
    auto.watch()
    r = auto.put('b', '/api/ha/mode', {'mode': 'auto', 'lease_s': 20, 'user_password': ADMIN_PW})
    assert r.status_code == 200, r.data
    auto.run(4 * T.R, dt=1.0, until=lambda: all(auto.mode(n) == 'auto' for n in 'ab'))
    auto.step('b')
    assert host.node.view.mode == hv.MODE_AUTO and host.node.view.cfg['by'] == IDS['b']
    assert host.w.leader() == IDS['b']
    status, ans = _order(host, _private(auto, 'a'), IDS['a'], wm.UNPAIRED_PATH,
                         {'removed': True, 'epoch': hv.EPOCH_MAX})
    assert ans['left_group'] is False and host.w.paired()
    status, ans = _order(host, _private(auto, 'b'), IDS['b'], wm.UPDATE_PATH, _update_word(update=False))
    assert ans == {'accepted': False, 'reason': 'NOT_UPDATABLE'}, ans
    assert host.w.update_state['leader']['instance_id'] == IDS['b']


# --- where the code comes from ---------------------------------------------------------------------

def _leader_out_of_reach(host):
    real = host.w.call
    reached = []

    def call(method, url, fingerprint, path, raw, headers, timeout=15):
        reached.append(url.rstrip('/'))
        if url.rstrip('/') == URLS['a'].rstrip('/'):
            raise wm.WitnessError(f'Cannot reach {url}: ConnectTimeoutError: timed out')
        return real(method, url, fingerprint, path, raw, headers, timeout=timeout)
    host.w.call = call
    return reached, real


def test_the_leaders_code_comes_from_another_member_where_the_leader_is_out_of_reach(auto, host, seed, tmp_path,
                                                                                    monkeypatch):
    _form(auto, host, seed)
    auto.run(10)
    _updatable(host, tmp_path, monkeypatch)
    with auto.at('a') as ha:
        ha._ask_witness()
        assert ha._witness_update_check()['answer'] == {'accepted': True}
        named = ha._own_bundle_name()
    assert host.w.job['name'] == named
    reached, _real = _leader_out_of_reach(host)
    assert _upkeep_once(host.w) == [True], host.w.update_state.get('last')
    assert reached == [URLS['a'].rstrip('/'), URLS['b'].rstrip('/')]
    last = host.w.update_state['last']
    assert last['state'] == 'installed' and last['name'] == named


def test_another_member_that_serves_other_code_is_not_taken(auto, host, seed, tmp_path, monkeypatch):
    _form(auto, host, seed)
    auto.run(10)
    _updatable(host, tmp_path, monkeypatch)
    with auto.at('a') as ha:
        ha._ask_witness()
        assert ha._witness_update_check()['answer'] == {'accepted': True}
    other = _bundle(_private(auto, 'b'), IDS['b'], release='99.0.0')
    reached, real = _leader_out_of_reach(host)

    def b_serves_its_own(method, url, fingerprint, path, raw, headers, timeout=15):
        if url.rstrip('/') == URLS['b'].rstrip('/') and path == wm.BUNDLE_PATH:
            reached.append(url.rstrip('/'))
            return 200, other
        return real(method, url, fingerprint, path, raw, headers, timeout=timeout)
    outer = host.w.call

    def call(method, url, fingerprint, path, raw, headers, timeout=15):
        if url.rstrip('/') == URLS['b'].rstrip('/'):
            return b_serves_its_own(method, url, fingerprint, path, raw, headers, timeout=timeout)
        return outer(method, url, fingerprint, path, raw, headers, timeout=timeout)
    host.w.call = call
    named = host.w.job['name']
    assert _upkeep_once(host.w) == []
    last = host.w.update_state['last']
    assert last['state'] == 'failed' and 'did not serve it' in last['error'], last
    assert URLS['b'].rstrip('/') in reached
    assert _installed(host) != MARK and not os.path.islink(os.path.join(host.dir, wb.UPDATES, 'current'))
    # what b served is signed by a data voter, and it is not the code the leader named
    with pytest.raises(wm.WitnessError, match='is not the code the leader named'):
        host.w.verify_bundle(other, named=named)


@pytest.mark.parametrize('path,body', [
    (wm.UPDATE_PATH, {'release': 'not a release', 'wire': 0}),
    (wm.REMOVED_PATH, {'removed': 'not a list'}),
], ids=['update', 'members-removed'])
def test_a_malformed_order_of_a_member_promoted_by_hand_moves_nothing(auto, host, seed, path, body):
    """MK Dec 2026 - the order was checked for its sender first, and that check noted the later
    epoch as the leader's on the way: an order refused as malformed still moved whom the
    witness follows. A sound order of the same member moves it, as before."""
    _manual(auto, host, seed)
    r = _promote(auto.g, auto.admin, 'b')
    assert r.status_code == 200, r.data
    auto.watch()
    b_epoch = int(auto.file('b')['epoch'])
    status, ans = _order(host, _private(auto, 'b'), IDS['b'], path, dict(body, epoch=b_epoch))
    assert ans.get('reason') == 'BAD_REQUEST', ans
    assert host.w.leader() == IDS['a'] and 'follows' not in host.file()
    status, ans = _order(host, _private(auto, 'b'), IDS['b'], wm.UPDATE_PATH, _update_word(b_epoch, update=False))
    assert ans == {'accepted': False, 'reason': 'NOT_UPDATABLE'}, ans
    assert host.w.leader() == IDS['b'] and host.file()['follows']['id'] == IDS['b']
