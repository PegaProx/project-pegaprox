"""A voter config of a chain to take over whose `by` is no member id is refused as one no
voter signed, on a member and on the witness: the call answers instead of failing.

Both places check the body of the config (ha_vote.body_error) before they read it, and
looked `by` up as it came: a list or a dict there is no key of a dict. Only a peer that
signed its call reaches them (the active a standby follows, a data voter of the config the
witness holds), so this is about a clean answer, not about who gets in.
"""
import pytest

from pegaprox import witness
from pegaprox.core import ha, ha_vote

ME, B, W = 'a' * 32, 'b' * 32, 'c' * 32

# the last one is a member id, with no signature: the refusal the others have to get
SHAPES = [[B], {'id': B}, 7, None, B]


def _body():
    voters = [{'id': i, 'public_key': 'key-' + i[:4], 'voter': True, 'may_lead': True} for i in (ME, B)]
    return {'mode': ha_vote.MODE_MANUAL, 'lease_s': 30, 'voters': voters,
            'witness': {'id': W, 'public_key': 'key-w'}}


def _cfg(by, epoch=8):
    return {'id': [epoch, 1], 'prev': None, 'by': by, 'body': _body(), 'sig': ''}


def test_the_body_used_here_is_a_good_one():
    assert ha_vote.body_error(_body()) == ''


@pytest.mark.parametrize('by', SHAPES)
def test_a_member_refuses_it_as_unsigned(by):
    st = {'instance_id': ME, 'members': {}}
    assert ha._anchor_error(st, B, _cfg(by)) == 'none of its voters signed it'


@pytest.mark.parametrize('by', SHAPES)
def test_the_witness_refuses_it_as_unsigned(by):
    view = ha_vote.CfgView({'id': [7, 3], 'prev': None, 'by': B, 'body': _body(), 'sig': ''})
    said = witness.Witness._anchor_error(object(), view, B, _cfg(by))
    assert said == 'none of the data voters of the config held here signed it'
