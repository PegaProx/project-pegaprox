"""A leader of an automatic group ends its term only for a member that could win the next one.

A vote request above the leader's epoch ends its term (4.7: there is no re-term). Before,
that happened before the rules looked at the sender at all: a quarantined voter, a member
without a vote, the witness, or a member that may not lead on its own could skip its
pre-vote, send the vote itself, and the leader gave up a lease a majority still backed.
Now the sender has to be a candidate by the voter config the leader holds, or by a newer
one the request carries once that chain holds. Anybody else is refused the way its
pre-vote would be (NOT_CANDIDATE), and the leader goes on leading. The planned hand-over,
a vote of a real candidate, the start of a leader and the switch to automatic mode work
as before.

Each case runs one node as tests/test_ha_vote.py does: a clock the test turns, a dict for
the state file and a list for what it sends.

MK Dec 2026 (#625)
"""
import pytest

from pegaprox.core import ha_vote as hv
from test_ha_vote import KEYS, T, Box, _ok, body, genesis

LED = {'epoch': 1, 'cv': (1, 5), 'take_after': {'boot_id': 'boot-1', 'at': 0.0}}


def _leading(cfg=None, **kw):
    """a leads term 1 and holds its lease: the members acked its first renewal."""
    box = Box('a', cfg or genesis(), role=hv.ROLE_LEADER, led=dict(LED), **kw)
    box.answer_all('renew', _ok)
    assert box.node.is_active() and box.node.holds_lease()
    return box


def _cfg(by='a', epoch=1, prev=None, **kw):
    b = body(**{k: v for k, v in kw.items() if k != 'quarantined'})
    b['quarantined'] = list(kw.get('quarantined') or ())
    return hv.make_cfg(prev, epoch, by, b, KEYS[by][1])


def _keeps_its_term(box):
    assert not box.restarts and not box.node.dead
    assert box.store.state['role'] == hv.ROLE_LEADER and box.store.state['epoch'] == 1
    assert box.store.state['voted_for'] == 'a'
    assert box.node.is_active() and box.node.holds_lease()


def _ended_its_term(box):
    assert box.restarts and box.store.state['role'] == hv.ROLE_STANDBY
    assert not box.node.is_active()


# --- who is refused ------------------------------------------------------------------------

def test_a_quarantined_voter_that_skips_its_pre_vote_does_not_end_the_term():
    box = _leading(_cfg(data='abcd', quarantined=['b']))
    ans = box.vote('b', 2)
    assert ans['granted'] is False and ans['reason'] == 'NOT_CANDIDATE', ans
    _keeps_its_term(box)
    # and the leader renews at the epoch it won, as before
    box.later(T.R)
    assert {b['epoch'] for _, k, b, _ in box.sent if k == 'renew'} == {1}


def test_a_member_without_a_vote_does_not_end_the_term():
    box = _leading(_cfg(data='abcd', d={'voter': False}))
    assert box.vote('d', 2)['reason'] == 'NOT_CANDIDATE'
    _keeps_its_term(box)


def test_the_witness_does_not_end_the_term():
    box = _leading(_cfg(data='ab', witness='w'))
    ans = box.vote('w', 5)
    assert ans['reason'] == 'NOT_CANDIDATE'
    _keeps_its_term(box)


def test_an_instance_the_voter_config_does_not_name_does_not_end_the_term():
    box = _leading()
    assert box.vote('e', 2)['reason'] == 'NOT_CANDIDATE'
    _keeps_its_term(box)


def test_a_member_that_may_not_lead_does_not_end_the_term_with_a_vote_on_the_timer():
    box = _leading(_cfg(data='abc', c={'may_lead': False}))
    # its pre-vote on the timer is refused everywhere, so a vote on the timer never follows one
    assert box.vote('c', 2, why='timer')['reason'] == 'NOT_CANDIDATE'
    req = {'epoch': 2, 'candidate': 'c', 'pre': False, 'cv': (1, 5), 'cfg_id': box.node.view.id}
    # a request that names no reason is one on the timer
    assert box.node.on_request('c', 'vote', req)['reason'] == 'NOT_CANDIDATE'
    _keeps_its_term(box)


def test_a_config_the_quarantined_voter_signed_itself_does_not_make_it_a_candidate():
    """Any data voter signs a link of the chain that holds, a quarantined one too. While
    the leader holds its lease no later term made a config, so the chain in the request
    counts for nothing, whether it holds or not."""
    held = _cfg(data='abcd', quarantined=['b'])
    box = _leading(held)
    own = _cfg(by='b', epoch=2, prev=held, data='abcd')
    assert hv.newer_chain([held], [own], hv.ed25519_verify)[-1] == own
    ans = box.vote('b', 2, chain=[own])
    assert ans['reason'] == 'NOT_CANDIDATE'
    _keeps_its_term(box)
    assert box.node.view.id == (1, 1)
    # nor one under a signature that is not b's
    bad = dict(own, sig=KEYS['c'][1](bytes.fromhex(hv.cfg_digest(own))))
    assert box.vote('b', 2, chain=[bad])['reason'] == 'NOT_CANDIDATE'
    _keeps_its_term(box)


def test_a_refused_request_ends_no_start_of_the_leader():
    """At its start the leader renews at the epoch it won before it acts; a vote request
    of a member that cannot win does not turn it into a standby."""
    box = Box('a', _cfg(data='abcd', quarantined=['b']), role=hv.ROLE_LEADER, led=dict(LED))
    assert box.node._booting is not None
    assert box.vote('b', 2)['reason'] == 'NOT_CANDIDATE'
    assert box.node._booting is not None and 'boot_standby' not in box.names()
    box.answer_all('renew', _ok)
    _keeps_its_term(box)


# --- who still ends it ---------------------------------------------------------------------

def test_a_candidate_above_the_term_still_ends_it():
    box = _leading()
    assert box.vote('b', 2)['reason'] == 'LEADER'
    _ended_its_term(box)


@pytest.mark.parametrize('why', ['make_leader', 'catchup'])
def test_a_member_that_may_not_lead_on_its_own_still_ends_it_when_made_leader(why):
    """Make leader takes a member that may not lead on its own as well, and the pre-vote
    rules let it through (test_ha_vote.test_only_a_voter_of_my_config_is_a_candidate): its
    vote is one the voters grant, and a vote above the term ends it."""
    box = _leading(_cfg(data='abc', c={'may_lead': False}))
    assert box.vote('c', 2, why=why)['reason'] == 'LEADER'
    _ended_its_term(box)


def test_at_its_start_a_candidate_of_a_newer_config_the_request_carries_ends_it():
    """b is quarantined in the config this leader holds. While it was down a later leader
    took b back in a config this one never saw: at the start the chain counts once it
    holds, and by it b can win. A chain that does not hold counts for nothing there too."""
    held = _cfg(data='abcd', quarantined=['b'])
    newer = _cfg(by='c', epoch=3, prev=held, data='abcd')
    box = Box('a', held, role=hv.ROLE_LEADER, led=dict(LED))
    assert box.node._booting is not None
    box.now += T.hold_after_start + 1
    bad = dict(newer, sig=KEYS['d'][1](bytes.fromhex(hv.cfg_digest(newer))))
    assert box.vote('b', 4, chain=[bad])['reason'] == 'NOT_CANDIDATE'
    assert box.node._booting is not None and box.store.state['role'] == hv.ROLE_LEADER
    ans = box.vote('b', 4, cfg_id=(3, 2), chain=[newer])
    assert 'boot_standby' in box.names() and box.store.state['role'] == hv.ROLE_STANDBY
    assert ans['granted'] is True and box.node.view.id == (3, 2)


def test_the_planned_hand_over_goes_through():
    box = _leading(_cfg(data='abc', b={'may_lead': False}))
    assert box.node.transfer_to('b') == ''
    box.later(0.01)
    assert box.node.transfer['phase'] == 'release'
    ans = box.vote('b', 2, why='transfer')
    assert ans['granted'] is True
    assert box.restarts == ['handed over'] and box.store.state['voted_for'] == 'b'


def test_a_candidate_at_the_start_of_the_leader_still_makes_it_a_standby():
    box = Box('a', genesis(), role=hv.ROLE_LEADER, led=dict(LED))
    assert box.node._booting is not None
    box.now += T.hold_after_start + 1
    ans = box.vote('b', 2)
    assert 'boot_standby' in box.names() and not box.restarts
    assert box.store.state['role'] == hv.ROLE_STANDBY
    # a standby from then on, which votes by the rules
    assert ans['granted'] is True and box.store.state['voted_for'] == 'b'


def test_the_switch_to_automatic_mode_still_makes_its_leader():
    box = Box('a', genesis(mode=hv.MODE_MANUAL), role=hv.ROLE_ACTIVE, voted_for=None)
    assert box.node.switch_on() == ''
    box.later(0.01)
    digest = hv.cfg_digest(box.node.view.cfg)
    box.answer_all('renew', lambda to, b: {'ok': True, 'epoch': 1, 'cfg_id': box.node.view.id,
                                           'cfg_digest': digest, 'gen': 1})
    box.later(T.R)
    assert box.store.state['role'] == hv.ROLE_LEADER and box.node.view.mode == hv.MODE_AUTO
    # and that leader, too, keeps its term against a member that cannot win it
    box.answer_all('renew', _ok)
    assert box.vote('e', 2)['reason'] == 'NOT_CANDIDATE'
    assert box.store.state['role'] == hv.ROLE_LEADER and not box.restarts
