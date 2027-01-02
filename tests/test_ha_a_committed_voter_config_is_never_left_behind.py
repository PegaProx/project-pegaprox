"""A voter config a majority holds is never left behind again (#625).

newer_chain let a new config hang off any config a member still holds, not only its
newest, and checked the signature against the voters of that older config. Leaving a
config behind is meant for one the leader before made and never committed; nothing
checked that, so a committed removal went like any other. An instance removed from the
group still has its key and the configs that named it: a branch it signs off one of
those names whoever it likes. The witness knows a sender its newest config does not name
from the chain in the request itself, so a new id with a key of its own, named by such a
branch, renewed there, the witness stored the branch and an epoch of a million, and the
real leader stepped down. A data member took the same branch from a vote answer.

Now a leader names in its renewals the config of its own term a majority holds, each
member keeps the newest it was told of (on disk, with the renewal) and no chain leaves it
behind; a config nobody said is committed can still be left, as the protocol needs. At the
witness, a sender known by nothing but the chain it brings gets no branch at all.
"""
import time

import pytest

from pegaprox import witness as wm
from pegaprox.core import ha_vote as hv
from pegaprox.core import ha_wire
import test_ha_vote as tv
import test_ha_witness as tw

V = hv.ed25519_verify


# --- the rule, on its own ----------------------------------------------------------------

def _removal():
    """g and c2 name a, b and c; c3, the removal of c, names a and b. The branch c signs
    off c2 names c and a newcomer e, at an epoch that ranks above c3."""
    g = tv.genesis(data='abc', witness='w')
    c2 = hv.make_cfg(g, 1, 'a', tv.body(data='abc', witness='w', lease_s=30), tv.KEYS['a'][1])
    c3 = hv.make_cfg(c2, 1, 'a', tv.body(data='ab', witness='w', lease_s=30), tv.KEYS['a'][1])
    branch = hv.make_cfg(c2, 1000000, 'c', tv.body(data='ce', witness='w'), tv.KEYS['c'][1])
    return g, c2, c3, branch


def test_a_chain_that_drops_the_committed_config_is_refused():
    g, c2, c3, branch = _removal()
    held = [g, c2, c3]
    # the signature holds: c is a data voter of c2
    assert hv.newer_chain(held, [branch], V) == [g, c2, branch]

    with pytest.raises(hv.CfgRefused) as e:
        hv.newer_chain(held, [branch], V, committed=hv.cfg_digest(c3))

    assert e.value.code == 'BAD_CFG'


def test_a_config_nobody_committed_is_still_left_behind():
    """The next leader's chain goes another way than the last config of the one before,
    which only that one held: the committed config before it stays, the other goes."""
    g, c2, c3, _ = _removal()
    uncommitted = hv.make_cfg(c3, 1, 'a', tv.body(data='ab', witness='w', lease_s=40), tv.KEYS['a'][1])
    theirs = hv.make_cfg(c3, 2, 'b', c3['body'], tv.KEYS['b'][1])

    assert hv.newer_chain([g, c2, c3, uncommitted], [theirs], V,
                          committed=hv.cfg_digest(c3)) == [g, c2, c3, theirs]


def test_without_a_branch_only_the_newest_config_goes_on():
    g, c2, c3, branch = _removal()
    c4 = hv.make_cfg(c3, 1, 'a', tv.body(data='abd', witness='w', lease_s=30), tv.KEYS['a'][1])

    with pytest.raises(hv.CfgRefused) as e:
        hv.newer_chain([g, c2, c3], [branch], V, branch=False)
    assert e.value.code == 'BAD_CFG'
    assert hv.newer_chain([g, c2, c3], [c4], V, branch=False) == [g, c2, c3, c4]


# --- the word of the leader --------------------------------------------------------------

def _follower():
    g, c2, c3, branch = _removal()
    box = tv.settled(tv.Box('b', c3, chain=[g, c2]))
    return box, (g, c2, c3, branch)


def test_a_member_keeps_the_committed_config_the_leader_names():
    box, (g, c2, c3, branch) = _follower()

    ans = box.renew('a', 1, committed=hv.cfg_digest(c3))

    assert ans['ok'] and box.store.state.get('committed') == hv.cfg_digest(c3)
    # forward only, and never to a config not held here
    assert box.renew('a', 1, committed=hv.cfg_digest(c2))['ok']
    assert box.renew('a', 1, committed='00' * 32)['ok']
    assert box.store.state.get('committed') == hv.cfg_digest(c3)
    # the vote request of the removed member with its branch is refused, the chain stays
    box.later(tv.T.P + 1)
    assert box.vote('c', 1000000, chain=[branch])['reason'] == 'BAD_CFG'
    assert box.node.view.id == (1, 3)


def _campaigning(box):
    """The leader went quiet: past the promise, the timer starts a pre-vote."""
    box.later(3 * tv.T.P)
    assert 'prevote' in box.names()


def test_a_candidate_takes_no_branch_from_a_vote_answer_that_drops_the_committed_config():
    box, (g, c2, c3, branch) = _follower()
    box.renew('a', 1, committed=hv.cfg_digest(c3))
    _campaigning(box)
    no = {'granted': False, 'reason': 'STALE', 'epoch': 1, 'cv': (1, 5), 'cfg_id': (1000000, 3),
          'chain': [branch]}

    box.answer_all('vote', lambda to, b: no if to == 'w' else None)

    assert box.node.view.id == (1, 3) and box.store.state['cfg'] == c3


def test_without_the_word_a_vote_answer_can_still_move_a_candidate_on():
    """The counterpart: the rule refuses only what drops the config the leader named."""
    box, (g, c2, c3, branch) = _follower()
    box.renew('a', 1)
    _campaigning(box)
    no = {'granted': False, 'reason': 'STALE', 'epoch': 1, 'cv': (1, 5), 'cfg_id': (1000000, 3),
          'chain': [branch]}

    box.answer_all('vote', lambda to, b: no if to == 'w' else None)

    assert box.store.state['cfg'] == branch


def test_a_leader_names_a_config_of_its_own_term_once_a_majority_holds_it():
    g = tv.genesis(data='ab', witness='w')
    led = {'epoch': 2, 'cv': (1, 5), 'take_after': {'boot_id': 'boot-1', 'at': 0.0}}
    box = tv.Box('a', g, role=hv.ROLE_LEADER, led=led, epoch=2)
    # the genesis is of term 1: a later leader may still leave it, nothing is named
    assert all('committed' not in b for _, k, b, _ in box.sent if k == 'renew')
    box.answer_all('renew', tv._holds(box))
    box.later(tv.T.R)
    # the config of its own term is made and goes out; nobody holds it yet
    assert box.node.view.id == (2, 2) and box.store.state.get('committed') is None
    box.answer_all('renew', tv._holds(box))
    box.later(tv.T.R)

    said = {b.get('committed') for _, k, b, _ in box.sent if k == 'renew'}

    assert said == {hv.cfg_digest(box.node.view.cfg)}
    assert box.store.state.get('committed') == hv.cfg_digest(box.node.view.cfg)


# --- at the witness ----------------------------------------------------------------------

E = 'e' * 32


def _witness_after_the_removal(tmp_path):
    """The witness holds g, c2 (a, b and c vote) and c3, the removal of c, and was told by
    a that c3 is committed. c kept its key and c2."""
    A, B, C, W = tw.A, tw.B, tw.C, tw.W
    g = tw.genesis(data=(A, B, C))
    c2 = hv.make_cfg(g, 1, A, tw.body(data=(A, B, C), lease_s=30), tw.sign_as(A))
    c3 = hv.make_cfg(c2, 1, A, tw.body(data=(A, B), lease_s=30), tw.sign_as(A))
    box = tw.Box(tmp_path / 'w', c3, chain=[g, c2]).settle()
    status, ans = box.renew(A, 1, committed=hv.cfg_digest(c3))
    assert status == 200 and ans['ok'], ans
    return box, c2, c3


def _as_newcomer(box, key, payload):
    raw = ha_wire.wire_body(payload)
    h = ha_wire.signed_headers(key, E, tw.W, 'POST', wm.RENEW_PATH, raw, time.time())
    return box.w.handle('POST', wm.RENEW_PATH, h, raw, remote='192.0.2.10')


def test_a_newcomer_named_by_a_branch_of_a_removed_voter_is_not_known_at_the_witness(tmp_path):
    box, c2, c3 = _witness_after_the_removal(tmp_path)
    key = ha_wire.private_key(ha_wire.new_signing_key())
    forged_body = tw.body(data=(tw.C,))
    forged_body['voters'].append({'id': E, 'public_key': ha_wire.public_of(key), 'voter': True,
                                  'may_lead': True, 'site': ''})
    forged = hv.make_cfg(c2, 1000000, tw.C, forged_body, tw.sign_as(tw.C))

    status, _ = _as_newcomer(box, key, {'epoch': 1000000, 'leader': E, 'lease_s': 20, 'cv': [1, 9],
                                        'floor_cv': [1, 0], 'wall': time.time(), 'chain': [forged]})

    assert status == 401
    st = box.file()
    assert st['cfg'] == c3 and st['epoch'] == 1 and st['voted_for'] != E
    # nor does the removed voter itself get in with it
    status, _ = box.renew(tw.C, 1000000, chain=[forged])
    assert status == 401 and box.file()['cfg'] == c3


def test_a_member_cannot_hand_the_witness_a_branch_that_drops_the_committed_config(tmp_path):
    box, c2, c3 = _witness_after_the_removal(tmp_path)
    assert box.file().get('committed') == hv.cfg_digest(c3)
    forged = hv.make_cfg(c2, 1000000, tw.C, tw.body(data=(tw.B, tw.C)), tw.sign_as(tw.C))

    status, ans = box.vote(tw.B, 1000000, cfg_id=(1, 3), chain=[forged])

    assert status == 200 and not ans['granted'] and ans['reason'] == 'BAD_CFG'
    assert box.file()['cfg'] == c3


def test_the_word_outlasts_a_restart_of_the_witness(tmp_path):
    box, c2, c3 = _witness_after_the_removal(tmp_path)
    box.restart()
    box.settle()
    forged = hv.make_cfg(c2, 1000000, tw.C, tw.body(data=(tw.B, tw.C)), tw.sign_as(tw.C))

    status, ans = box.vote(tw.B, 1000000, cfg_id=(1, 3), chain=[forged])

    assert ans['reason'] == 'BAD_CFG' and box.file()['cfg'] == c3
