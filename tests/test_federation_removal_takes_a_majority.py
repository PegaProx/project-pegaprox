"""A member lets go of the federation on the word of one other member only in a federation
of two sites.

A member that missed its own removal (its leave whose answer got lost, or a removal while it
was down) hears 410 FED_REMOVED from the others. The answer carries the epoch of the member
list held there, a bare number: no signed commit and no lock grants of a majority come with
it. With two sites the other site's word from a later list is taken, as the majority of the
old list can never be reached there (a site cannot vote on its own removal), and that site
can carry on alone anyway, the way an end record is taken only with two sites (valid_end).

With three or more sites one member's 410, whatever epoch it names, no longer makes another
member wipe its membership: docs/federation.md says no single member changes the member list
on its own. The majority of 410s decides there, as it did before the shortcut. A leave that
no majority took is refused with FED_NO_QUORUM even when one member claims it went through;
forced, it goes ahead alone, as documented.

A member that says what it likes is simulated by editing its own identity row (it controls
its own database): the victim moved to its tombstones and its epoch raised.

The harness of tests/test_federation.py: several instances in one process.

MK Dec 2026
"""
import pytest

from pegaprox.core import federation
from tests.test_federation import (  # noqa: F401 - fixtures by name
    URL, _cut, _defaults_out_of_the_config_dir, _fresh_budgets, _heal, _sides, _view, _without, at, iid)


def _claims_removed(liar, victim_id, by=7):
    """`liar` answers `victim_id` with 410 FED_REMOVED from an epoch `by` ahead."""
    def go(ident):
        rec = ident['view']['members'].pop(victim_id)
        ident['view']['epoch'] = int(ident['view']['epoch']) + by
        ident.setdefault('tombstones', {})[victim_id] = {
            'public_key': rec['public_key'], 'removed_at': 1, 'removed_by': 'made up', 'n': 1}
        return True
    with at(liar):
        federation._mutate_identity(go)


def _two_ticks(side):
    """The ordinary background sync, twice: the catch-up hears the 410s, the next tick acts."""
    with at(side):
        federation._sync_tick()
        federation._sync_tick()
        return sorted(federation.members()), (federation.identity() or {}).get('removed')


def test_one_member_alone_cannot_make_another_leave_a_federation_of_three(tmp_path):
    a, b, c = _sides(tmp_path, 'abc')
    a_id, b_id, c_id = iid(a), iid(b), iid(c)
    epoch_before = _view(a)[0]
    assert _view(a)[:2] == _view(b)[:2] == _view(c)[:2]
    # the same two ticks on an honest federation keep a
    assert _two_ticks(a) == (sorted([b_id, c_id]), None)

    _claims_removed(c, a_id)
    held, removed = _two_ticks(a)

    # b, the rest of the majority, still counts a in the very same list
    assert a_id in _view(b)[2] and _view(b)[0] == epoch_before
    assert removed is None, f'a was made to leave by c alone: removed={removed}'
    assert held == sorted([b_id, c_id]), f'a wiped its membership on the word of c alone: {held}'
    # and not because the 410 went unheard: a noted it, it did not act on it alone
    with at(a):
        assert federation.removed_by_some() == [c_id]


def test_fewer_than_a_majority_of_four_cannot_make_another_leave(tmp_path):
    a, b, c, d = _sides(tmp_path, 'abcd')
    a_id = iid(a)
    others = sorted([iid(b), iid(c), iid(d)])
    _claims_removed(c, a_id)
    _claims_removed(d, a_id, by=3)
    held, removed = _two_ticks(a)
    assert removed is None, f'a was made to leave by two of four: removed={removed}'
    assert held == others


def test_a_removal_a_majority_took_while_it_was_cut_off_still_makes_it_let_go(tmp_path):
    """The other side of the property: b and c removed a while a was cut off. Both answer
    a with 410 once it is back, and a lets go at its own sync."""
    a, b, c = _sides(tmp_path, 'abc')
    a_id = iid(a)
    _cut([a, b, c], a)
    with at(b):
        federation.remove_member(a_id, by='admin:test')
    assert a_id not in _view(b)[2] and a_id not in _view(c)[2]
    _heal([a, b, c])
    held, removed = _two_ticks(a)
    assert held == [] and removed is not None


def test_the_other_site_of_two_still_makes_it_let_go_on_its_word(tmp_path):
    """The same answer that one of three cannot give counts from the other site of two: a
    removal there cannot reach a majority without the removed site."""
    a, b = _sides(tmp_path, 'ab')
    b_id = iid(b)
    _claims_removed(b, iid(a))
    held, removed = _two_ticks(a)
    assert held == [] and removed is not None and removed['by'] == b_id


def test_a_leave_no_majority_took_is_refused_even_when_one_member_claims_it_went_through(tmp_path):
    a, b, c = _sides(tmp_path, 'abc')
    a_id, b_id, c_id = iid(a), iid(b), iid(c)
    # b does not answer, c claims a is out already
    a.runtime['transport'] = _without(a.wire, URL['b'])
    _claims_removed(c, a_id)
    with at(a):
        with pytest.raises(federation.FederationError) as err:
            federation.leave()
        assert err.value.code == 'FED_NO_QUORUM'
        assert sorted(federation.members()) == sorted([b_id, c_id])
        assert (federation.identity() or {}).get('removed') is None
        # forced, it goes ahead alone, and says whom it could not tell
        out = federation.leave(force=True)
    assert out['left'] is True and sorted(out['not_told']) == sorted([b_id, c_id])
