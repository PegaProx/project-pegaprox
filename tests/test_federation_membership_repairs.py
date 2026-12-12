"""The member list after an answer that got lost, a certificate that changed and a mirror
held back by a name conflict here.

- A member that missed its own removal (its leave went through at the others and the answer
  got lost) lets go once a member answers it 410 from a later member list than its own. With
  two sites the majority of the old list could never be reached: the member cannot vote on its
  own removal. A member that is merely behind (it missed the change that took the asker in
  again) holds an older list and does not count.
- A join whose answer got lost is answered again for a new code as well, when the very same
  instance with the very same key asks.
- A switch to a CA certificate is announced as no pin at all; one that cannot be read
  announces nothing.
- A snapshot that left rows out for a conflict here is fetched whole at the next pull, so
  the row comes in once the conflict is resolved here, while the home's snapshot stays the
  same.

The harness of tests/test_federation.py: several instances in one process.

MK Dec 2026
"""
import pytest

from pegaprox.core import federation
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _defaults_out_of_the_config_dir, _fresh_budgets, clock, identity_sides,
    Side, URL, _add_local_user, _code, _db_of, _join, _pair_with_identities, _sides, _sync,
    _users, _view, _wire, at, iid)
from tests.test_federation_protocol import _settle


def _cut_after_the_commit(side):
    """The commit `side` sends arrives, its answer does not, and nothing after it gets
    through: the process stopped, or the network broke off, right after the commit went out."""
    inner = side.wire
    state = {'cut': False}

    def transport(url, method, path, body, headers):
        if state['cut']:
            return 0, b'', {}
        got = inner(url, method, path, body, headers)
        if path == federation.MEMBERSHIP_PATH:
            state['cut'] = True
            return 0, b'', {}
        return got
    side.runtime['transport'] = transport


def _left_at_b_but_not_told(tmp_path, clock):
    a, b = _sides(tmp_path, 'ab')
    _cut_after_the_commit(a)
    with at(a):
        with pytest.raises(federation.FederationError) as err:
            federation.leave()
    assert err.value.code == 'FED_NO_QUORUM'
    a.runtime['transport'] = a.wire
    # b took the leave, a still lists b
    assert _view(b)[2] == [] and _view(a)[2] == [iid(b)]
    return a, b


def test_a_leave_that_hears_it_went_through_finishes(tmp_path):
    """The answer to the commit got lost, but b answers the release of the lock with 410
    from its later list: the leave is done, here as there."""
    a, b = _sides(tmp_path, 'ab')
    inner = a.wire

    def lost(url, method, path, body, headers):
        got = inner(url, method, path, body, headers)
        return (0, b'', {}) if path == federation.MEMBERSHIP_PATH else got
    a.runtime['transport'] = lost
    with at(a):
        assert federation.leave() == {'left': True, 'not_told': []}
        assert federation.members() == {}
    assert _view(b)[2] == []


def test_a_leave_whose_answer_got_lost_lets_go_with_two_sites(tmp_path, clock):
    a, b = _left_at_b_but_not_told(tmp_path, clock)
    _settle(clock)
    with at(a):
        federation.catch_up()                     # b answers 410, from its later list
        assert federation.removed_by_some() == [iid(b)]
        assert federation._check_removed_by() is True
        assert federation.members() == {}
        assert (federation.identity() or {}).get('removed', {}).get('by') == iid(b)


def test_the_sync_tick_lets_go_of_it(tmp_path, clock):
    a, b = _left_at_b_but_not_told(tmp_path, clock)
    _settle(clock)
    with at(a):
        federation._sync_tick()                   # the catch-up hears the 410
        federation._sync_tick()                   # and the next tick lets go
        assert federation.members() == {}


def test_a_leave_tried_again_goes_through_unforced(tmp_path, clock):
    a, b = _left_at_b_but_not_told(tmp_path, clock)
    _settle(clock)
    with at(a):
        out = federation.leave()
        assert out == {'left': True, 'not_told': []}
        assert federation.members() == {}


def test_a_removal_as_gone_for_good_says_the_other_site_took_it_out(tmp_path, clock):
    a, b = _left_at_b_but_not_told(tmp_path, clock)
    _settle(clock)
    with at(a):
        federation.catch_up()
        # the 410 noted, nothing let go yet: the removal of b as gone for good is what asks
        with pytest.raises(federation.FederationError) as err:
            federation.remove_member(iid(b), by='admin:root', gone=True)
        assert err.value.code == 'FED_REMOVED_THERE'
        assert federation.members() == {}


def test_an_end_record_goes_before_a_plain_letting_go(tmp_path, clock):
    """The other site carried on alone without b and answers it 410 with its end record,
    from a later list as well. b takes the record (which stops what it names), whichever
    way it notices: the plain letting go would leave that undone."""
    from tests.test_federation import _heal
    from tests.test_federation_two_sites import _gone_setup
    a, b = _gone_setup(tmp_path, clock)
    with at(a):
        federation.remove_member(iid(b), by='admin:test', gone=True, drop_clusters=True)
    _heal([a, b])
    with at(b):
        status, body, _h = federation.call_peer(iid(a), 'GET', federation.STATUS_PATH)
        assert status == 410 and body.get('end')
        assert federation.removed_at_later_view() == [iid(a)]
        assert federation._check_removed_by() is True
        removed = federation.identity()['removed']
    assert removed['ended'] is True and removed['clusters'] == ['c2']


def test_a_member_behind_does_not_count_alone(tmp_path):
    """b answers 410 from an older list than a's own (it missed the change that took a in
    again): a stays. Two of three saying so is still a majority."""
    a, b, c = _sides(tmp_path, 'abc')
    with at(a):
        mine = federation.view_epoch()
        federation._runtime['removed_by'][iid(b)] = 1
        federation._runtime['removed_epoch'][iid(b)] = mine - 1
        assert federation._check_removed_by() is False
        federation._runtime['removed_epoch'][iid(b)] = mine
        assert federation._check_removed_by() is False
        assert sorted(federation.members()) == sorted([iid(b), iid(c)])
        # a majority of the list still decides as before
        federation._runtime['removed_by'][iid(c)] = 1
        assert federation._check_removed_by() is True


def test_the_410_carries_the_epoch_of_the_answering_site(tmp_path, clock):
    a, b = _left_at_b_but_not_told(tmp_path, clock)
    with at(a):
        status, body, _h = federation.call_peer(iid(b), 'GET', federation.STATUS_PATH)
    assert status == 410 and body['code'] == 'FED_REMOVED'
    assert body['epoch'] == _view(b)[0] > _view(a)[0]


# --- a join whose answer got lost ----------------------------------------------------------

def _join_answer_lost(tmp_path):
    a, b = _sides(tmp_path, 'ab')
    c = Side(tmp_path, 'c')
    _wire([a, b, c])
    code = _code(a)
    inner = c.wire

    def lost(url, method, path, body, headers):
        got = inner(url, method, path, body, headers)
        if path == federation.JOIN_PATH:
            return 0, b'', {}
        return got
    c.runtime['transport'] = lost
    with pytest.raises(federation.FederationError):
        _join(c, code)
    c.runtime['transport'] = c.wire
    assert iid(c) in _view(a)[2] and _view(c)[2] == []
    return a, b, c


def test_a_joiner_whose_answer_got_lost_joins_with_a_new_code(tmp_path):
    a, b, c = _join_answer_lost(tmp_path)
    fresh = _code(a)                              # the first code was replaced
    out = _join(c, fresh)
    assert out['joined'] == iid(a)
    assert sorted(_view(c)[2]) == sorted([iid(a), iid(b)])
    # added once, and the new code is spent on it
    assert _view(a)[2].count(iid(c)) == 1 and _view(a)[0] == _view(c)[0]
    with at(a):
        assert federation._lease_state().get('pairing') is None


def test_another_key_under_a_member_id_is_still_refused(tmp_path):
    a, b, c = _join_answer_lost(tmp_path)
    fresh = _code(a)
    from pegaprox.core import ha_wire
    with at(a):
        with pytest.raises(federation.FederationError) as err:
            federation.accept_join(fresh, URL['c'], iid(c),
                                   ha_wire.public_of(ha_wire.private_key(ha_wire.new_signing_key())),
                                   'site-c')
    assert 'member already' in str(err.value)


def test_the_joiner_waits_for_the_issuers_vote(monkeypatch, tmp_path):
    a, b = _sides(tmp_path, 'ab')
    c = Side(tmp_path, 'c')
    _wire([a, b, c])
    seen = []
    real = federation._send

    def send(url, fps, method, path, body=None, headers=None, read_timeout=10, *rest, **kw):
        if path == federation.JOIN_PATH:
            seen.append(read_timeout)
        return real(url, fps, method, path, body, headers, read_timeout, *rest, **kw)
    monkeypatch.setattr(federation, '_send', send)
    _join(c, _code(a))
    assert seen == [federation.JOIN_TIMEOUT] and federation.JOIN_TIMEOUT >= 3 * federation.VOTE_TIMEOUT


# --- a certificate from a CA ------------------------------------------------------------------

FP_OLD = ':'.join(['AB'] * 32)


def test_a_switch_to_a_ca_certificate_is_announced(tmp_path, monkeypatch):
    a, b = _sides(tmp_path, 'ab')
    pushed = []
    inner = a.wire

    def counting(url, method, path, body, headers):
        if path == federation.MEMBER_UPDATE_PATH:
            pushed.append(url)
        return inner(url, method, path, body, headers)
    a.runtime['transport'] = counting
    fps = [FP_OLD]
    monkeypatch.setitem(federation._fp_provider, 'fn', lambda: list(fps))
    with at(a):
        federation._push_self_update()
    with at(b):
        assert federation.member_record(iid(a))['fingerprints'] == [FP_OLD]
    fps[:] = []                                   # a CA certificate: nothing to pin
    with at(a):
        federation._push_self_update()
        assert federation.identity()['self']['fingerprints'] == []
    assert len(pushed) == 2
    with at(b):
        assert federation.member_record(iid(a))['fingerprints'] == []


def test_a_certificate_that_cannot_be_read_announces_nothing(tmp_path, monkeypatch):
    a, b = _sides(tmp_path, 'ab')
    fps = [FP_OLD]
    monkeypatch.setitem(federation._fp_provider, 'fn', lambda: list(fps))
    with at(a):
        federation._push_self_update()

    def unreadable():
        raise OSError('cert.pem: permission denied')
    monkeypatch.setitem(federation._fp_provider, 'fn', unreadable)
    with at(a):
        federation._push_self_update()
        assert federation.identity()['self']['fingerprints'] == [FP_OLD]
    with at(b):
        assert federation.member_record(iid(a))['fingerprints'] == [FP_OLD]


def test_the_provider_tells_a_ca_certificate_from_a_read_error(monkeypatch):
    from pegaprox.api import federation as api_fed
    from pegaprox.api import ha as ha_api
    monkeypatch.setattr(ha_api, '_own_fingerprint', lambda: '')
    monkeypatch.setattr('pegaprox.core.ha.members', lambda: [])
    monkeypatch.setattr(api_fed, '_nothing_to_pin', lambda: True)
    assert api_fed.own_fingerprints() == []
    monkeypatch.setattr(api_fed, '_nothing_to_pin', lambda: False)
    with pytest.raises(RuntimeError):
        api_fed.own_fingerprints()
    monkeypatch.setattr(ha_api, '_own_fingerprint', lambda: FP_OLD)
    assert api_fed.own_fingerprints() == [FP_OLD]


# --- a mirror held back by a conflict here ------------------------------------------------------

def test_a_name_conflict_resolved_here_lets_the_mirror_in(identity_sides):
    a, b = identity_sides
    _pair_with_identities(a, b)
    _add_local_user(a, 'root', hash_='theirs')
    _add_local_user(b, 'root', hash_='ours')
    _sync(b)
    assert _users(b)['root'] == ('ours', '')
    with at(b):
        assert federation.sync_state()[iid(a)]['etag'].endswith(federation.AGAIN_MARK)
    # the local account goes; the home's snapshot does not change
    _db_of(b).conn.execute("DELETE FROM users WHERE username = 'root'")
    _db_of(b).conn.commit()
    _sync(b)
    assert _users(b)['root'] == ('theirs', iid(a))
    with at(b):
        assert not federation.sync_state()[iid(a)]['etag'].endswith(federation.AGAIN_MARK)
