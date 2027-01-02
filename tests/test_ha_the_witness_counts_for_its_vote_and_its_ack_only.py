"""The witness of an automatic group holds no data and never leads: it has a vote and an
ack to give (#625). A leader stepped down on any answer naming a higher epoch than its
own, the witness's too, and that number is signed by nobody. So whoever holds the witness
ended every lead by naming 2^31-1, the group had no leader for as long as it kept
answering, and with 2^31-2 and a made-up voter config id the data members wrote the last
epoch there is to disk and stayed standbys after the witness was put right.

Now a term is taken from data members only. A higher epoch in the witness's answer is no
ack and ends no lead: a member that won that epoch has a majority behind it, and that
majority renews nothing here, so the lease runs out by itself. A campaign the witness
refuses for its term goes one term up, whatever it names. A voter config the witness
names ends a lead once its answer shows that config, signed and going on from the one
the leader holds; a data member's word is enough, as before.
"""
import pytest

from pegaprox.core import ha_vote as hv
from test_ha_vote import KEYS, T, Box, _ok, body, genesis, settled


def _leader_with_witness(data='ab'):
    led = {'epoch': 1, 'cv': (1, 5), 'take_after': {'boot_id': 'boot-1', 'at': 0.0}}
    box = Box('a', genesis(data=data, witness='w'), role=hv.ROLE_LEADER, led=led)
    box.answer_all('renew', _ok)
    assert box.node.is_active()
    box.later(T.R)
    return box


def _witness_says(**said):
    return lambda to, b: dict(_ok(to, b), **said) if to == 'w' else _ok(to, b)


def test_a_term_the_witness_names_ends_no_lead():
    box = _leader_with_witness()
    t0 = box.now

    box.answer_all('renew', _witness_says(epoch=hv.EPOCH_MAX))

    assert not box.restarts and box.store.state['role'] == hv.ROLE_LEADER and box.node.is_active()
    assert box.node.lease_until == pytest.approx(t0 + T.per_round)
    assert [i['acks'] for n, i in box.events if n == 'lease'][-1] == {'a', 'b'}
    assert box.node.epoch_seen == 1
    # a data voter that names one is believed, as before
    box.later(T.R)
    box.answer_all('renew', lambda to, b: dict(_ok(to, b), ok=False, epoch=2) if to == 'b' else _ok(to, b))
    assert box.restarts == ['epoch 2 seen'] and box.store.state['role'] == hv.ROLE_STANDBY


def test_the_same_answer_over_many_rounds_leaves_the_leader_where_it_is():
    """The constant answer of the lasting form of the attack, round after round."""
    box = _leader_with_witness()
    said = {'ok': False, 'granted': False, 'reason': 'TERM', 'epoch': hv.EPOCH_MAX - 1,
            'cfg_id': (hv.EPOCH_MAX, hv.EPOCH_MAX)}
    for _ in range(30):
        box.answer_all('renew', _witness_says(**said))
        box.later(T.R)

    assert not box.restarts and box.node.is_active()
    assert box.node.epoch_seen == 1 and box.store.state['epoch'] == 1


def test_a_witness_that_names_a_higher_term_renews_no_lease():
    """Alone, a witness naming a higher term extends nothing: the lease runs out."""
    box = _leader_with_witness()
    until = box.node.lease_until

    box.answer_all('renew', lambda to, b: dict(_ok(to, b), epoch=2) if to == 'w' else None)

    assert not box.restarts and box.node.lease_until == until
    box.later(until - box.now)
    assert box.restarts == ['lease ran out']


def test_a_late_answer_of_the_witness_ends_no_lead_either():
    box = _leader_with_witness()
    late = [(to, tag, b) for to, k, b, tag in box.sent if k == 'renew' and to == 'w']
    box.answer_all('renew', _ok)
    box.later(T.R)
    box.answer_all('renew', _ok)

    for to, tag, b in late:
        box.node.on_answer(to, tag, dict(_ok(to, b), epoch=hv.EPOCH_MAX))
    assert not box.restarts and box.node.is_active()
    # the same late answer from a data voter ends it
    for to, tag, b in late:
        box.node.on_answer('b', tag, dict(_ok(to, b), epoch=2))
    assert box.restarts == ['epoch 2 seen']


def test_a_leader_at_boot_is_not_held_off_by_the_witness():
    led = {'epoch': 1, 'cv': (1, 5), 'take_after': {'boot_id': 'boot-1', 'at': 0.0}}
    box = Box('a', genesis(data='ab', witness='w'), role=hv.ROLE_LEADER, led=led)

    box.answer_all('renew', _witness_says(epoch=hv.EPOCH_MAX))

    assert box.store.state['role'] == hv.ROLE_LEADER and box.node.is_active()
    assert 'booted' in box.names() and 'boot_standby' not in box.names()


def test_a_config_the_witness_names_ends_a_lead_once_it_shows_it():
    """For a state that went back the id a data member names is enough. From the
    witness the config itself has to come, signed by a data voter and going on from the
    one held here: no chain, a forged one, a branch or no chain at all ends nothing."""
    g = genesis(data='ab', witness='w')
    c2 = hv.make_cfg(g, 1, 'a', body(data='ab', witness='w', lease_s=30), KEYS['a'][1])
    forged = hv.make_cfg(g, 1, 'w', body(data='ab', witness='w', lease_s=30), KEYS['w'][1])

    for shown in ({}, {'chain': [forged]}, {'chain': 7}, {'chain': [c2['id']]}, {'chain': {'x': 1}}):
        box = _leader_with_witness()
        box.answer_all('renew', _witness_says(cfg_id=(1, 2), **shown))
        assert not box.restarts and box.node.is_active(), shown
    box = _leader_with_witness()
    assert {b['cfg_id'] for _, k, b, _ in box.sent if k == 'renew'} == {(1, 1)}

    box.answer_all('renew', _witness_says(cfg_id=(1, 2), chain=[c2]))

    assert box.store.state['role'] == hv.ROLE_STANDBY
    assert 'voter config [1, 2], newer than the [1, 1] held here' in box.restarts[0]


def test_a_data_voter_is_taken_at_its_word_for_a_config_as_before():
    box = _leader_with_witness()

    box.answer_all('renew', lambda to, b: dict(_ok(to, b), cfg_id=(1, 2)) if to == 'b' else _ok(to, b))

    assert box.store.state['role'] == hv.ROLE_STANDBY
    assert 'voter config [1, 2], newer than the [1, 1] held here' in box.restarts[0]


def test_a_voter_hands_a_leader_the_configs_it_lacks():
    g = genesis(data='ab', witness='w')
    c2 = hv.make_cfg(g, 1, 'a', body(data='ab', witness='w', lease_s=30), KEYS['a'][1])
    w = settled(Box('w', c2, chain=[g], kind=hv.KIND_WITNESS, role=hv.ROLE_WITNESS))

    ans = w.renew('a', 1, cfg_id=(1, 1))

    assert ans['ok'] and ans['chain'] == [c2]
    assert 'chain' not in w.renew('a', 1, cfg_id=(1, 2)) and 'chain' not in w.renew('a', 1)


def _campaign(box, answers):
    """`box` campaigns once: its pre-vote and then its vote get answers(to, body), the
    witness first. Returns the epoch the vote asked for."""
    assert box.node.campaign_now() == ''
    asked = [b['epoch'] for _, k, b, _ in box.sent if k == 'vote']
    for _ in range(2):
        box.sent.sort(key=lambda s: s[0] != 'w')
        box.answer_all('vote', answers)
    return asked[0]


def test_a_term_the_witness_names_loses_no_election():
    """Five votes, three elect. The witness answers first and refuses with the highest
    term there is: one vote not given, and the other three carry it."""
    box = settled(Box('b', genesis(data='abcd', witness='w'), restart_on_win=False))
    grant = {'granted': True, 'epoch': 1, 'cv': (1, 5), 'cfg_id': (1, 1)}
    no = {'granted': False, 'reason': 'TERM', 'epoch': hv.EPOCH_MAX, 'cv': None, 'cfg_id': (1, 1)}

    assert _campaign(box, lambda to, b: no if to == 'w' else grant if to in 'cd' else None) == 2

    assert box.store.state['role'] == hv.ROLE_LEADER and box.store.state['epoch'] == 2


def test_a_campaign_the_witness_refuses_for_its_term_goes_one_term_up():
    """An honest witness can be a term ahead of every data member (it voted for a
    candidate that reached nobody else). The campaign after the refused one asks for the
    next term; the step stays one term for any number it names."""
    box = settled(Box('b', genesis(data='abcd', witness='w'), restart_on_win=False))
    grant = {'granted': True, 'epoch': 1, 'cv': (1, 5), 'cfg_id': (1, 1)}

    def answers(said):
        no = {'granted': False, 'reason': 'TERM', 'epoch': said, 'cv': None, 'cfg_id': (1, 1)}
        return lambda to, b: no if to == 'w' else grant if to == 'c' else None

    assert _campaign(box, answers(2)) == 2
    assert box.store.state['role'] == hv.ROLE_STANDBY and box.node.epoch_seen == 2
    assert _campaign(box, answers(hv.EPOCH_MAX)) == 3
    assert box.node.epoch_seen == 3
    # the term a data voter names is taken whole, as before
    no = {'granted': False, 'reason': 'TERM', 'epoch': 9, 'cv': (1, 5), 'cfg_id': (1, 1)}
    _campaign(box, lambda to, b: no if to == 'c' else None)
    assert box.node.epoch_seen == 9
