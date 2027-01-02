"""410 HA_REMOVED takes an instance out of its group only when a member it holds says so.

The witness gets the calls a member gets (_ask_witness, _lease_fetch, _members_said,
_group_says), yet it is no member and only votes. Its 410 used to empty the member list
of the leader and of every standby alike, and so did the 410 a member just removed sent
back to the notice of its removal.

MK Jan 2027
"""
import pytest

from _ha_lease_harness import auto  # noqa: F401  (the fixture)
from test_ha_api import _audit
from test_ha_members import IDS, _sync, group  # noqa: F401  (the fixture)
from test_ha_witness_group import _form, _pair, _wid, host  # noqa: F401  (the fixture)

REMOVED = (410, {'code': 'HA_REMOVED', 'epoch': 7})


def _group_of(auto, host, seed, automatic):
    if automatic:
        _form(auto, host, seed)
    else:
        auto.pair(seed, 'b')
        _pair(auto, host)
        assert _sync(auto.g, auto.admin, 'b') == 'applied'


def _through(ha, wid, path):
    """One way a call of this instance reaches the witness."""
    if path == '_ask_witness':
        ha._ask_witness()
    elif path == '_lease_fetch':
        assert ha._lease_fetch((wid, 'renew', {})) is None
    elif path == '_group_says':
        said = {rec['instance_id']: err for rec, _status, err in ha._group_says()}
        assert isinstance(said[wid], ha.PeerRefused) and said[wid].status == 410
    else:
        ha._members_said()


@pytest.mark.parametrize('path', ['_ask_witness', '_lease_fetch', '_group_says', '_members_said'])
@pytest.mark.parametrize('automatic', [False, True])
def test_a_witness_that_answers_removed_takes_nobody_out(auto, host, seed, monkeypatch, automatic, path):
    _group_of(auto, host, seed, automatic)
    wid = _wid(host)
    monkeypatch.setattr(host.w, 'handle', lambda *a, **kw: REMOVED)
    # a promotion by hand asks the members about the mode on a standby only
    for n in ('b',) if path == '_members_said' else 'ab':
        before, asked = auto.file(n), len(host.calls)
        with auto.at(n) as ha:
            _through(ha, wid, path)
            assert len(host.calls) == asked + 1, n
            assert ha._mark_removed(wid, 7) is None
        after = auto.file(n)
        assert not after.get('removed') and after['members'], n
        assert after == before, n
        assert after['witness']['instance_id'] == wid
    assert _audit('ha.removed') == []
    assert auto.active() == ['a']


def test_the_same_answer_from_a_member_still_takes_the_instance_out(auto, host, seed):
    """Counterproof: a member with a tombstone for us is obeyed as before."""
    _group_of(auto, host, seed, False)
    with auto.at('b') as ha:
        assert ha._mark_removed(IDS['a'], 7) == 'standby'
    assert auto.file('b')['removed']['by'] == IDS['a'] and not auto.file('b')['members']
    assert len(_audit('ha.removed')) == 1


def test_a_member_removed_a_moment_ago_does_not_take_the_leader_out(auto, seed):
    """The leader tells a member it removed: that one's 410 to the notice is no member's.
    Three of them, so the leader still leads a group once one is gone."""
    auto.pair(seed, 'bc')
    with auto.at('a') as ha:
        ha.remove_member(IDS['b'], shut_down=True)
        st = ha._load()
        assert st['role'] == 'active' and set(st['members']) == {IDS['c']}
        assert ha._mark_removed(IDS['b'], 7) is None
    after = auto.file('a')
    assert after['role'] == 'active' and set(after['members']) == {IDS['c']}
    assert not after.get('removed') and _audit('ha.removed') == []
