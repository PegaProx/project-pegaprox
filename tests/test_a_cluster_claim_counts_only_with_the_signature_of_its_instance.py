"""The claim watch steps down only for a cluster claim the instance it names has signed.

/etc/pve/pegaprox/claim lies on the managed cluster, so root on any of its nodes writes
what it likes into it, and the line there hands over the leader's own id. Keeping that id
and raising the epoch made the leader give up its role for the whole group; at the
highest epoch there is, no instance of a manual group could be promoted any more. The
instance that writes a claim now signs the cluster, the epoch and its id with the key of
its peer calls, and that signature is the sixth word of the line.

MK Jan 2027
"""
import pytest

from pegaprox.core.manager import PegaProxManager
from _ha_lease_harness import auto  # noqa: F401  (the fixture)
from test_ha_claim import A, B, _claim, _lock, _plant, _sh, _write, pve  # noqa: F401  (the fixture)
from test_ha_claim_watch import _cluster, _signed, _watch
from test_ha_members import IDS, group  # noqa: F401  (the fixture)

PROOF = ('Ab+/' * 21 + 'Ab==', 'Cd+/' * 21 + 'Cd==')


@pytest.mark.parametrize('line', [
    lambda auto: f"5 {IDS['b']} - 0 0\n",                              # a member's id, no sixth word
    lambda auto: f"7 {IDS['a']} - 0 0\n",                              # the leader's id, from the file
    lambda auto: f"{2 ** 31 - 1} {IDS['a']} - 0 0\n",                  # the highest epoch there is
    lambda auto: f"{2 ** 31} {IDS['a']} - 0 0\n",                      # and past it
    lambda auto: f"5 {IDS['b']} - 0 0 {'A' * 86}==\n",                  # a sixth word nobody signed
    lambda auto: _signed(auto, 'b', 9, at=1),                          # signed for epoch 1
    lambda auto: _signed(auto, 'b', 5, cluster='c2'),                  # signed for cluster c2
    lambda auto: _signed(auto, 'c', 5).replace(IDS['c'], IDS['b']),    # signed by member c
], ids=['member', 'own', 'max', 'past_max', 'forged', 'other_epoch', 'other_cluster', 'other_member'])
def test_a_higher_claim_its_instance_did_not_sign_is_not_followed(auto, seed, pve, line):  # noqa: F811
    auto.pair(seed)
    m = _cluster(auto, pve)
    theirs = line(auto)
    _plant(pve, theirs)

    assert _watch(auto, 'a') == 'ok'

    a = auto.file('a')
    assert a['role'] == 'active' and a['epoch'] == 1
    assert not [why for n, why in auto.g.restarts if n == 'a']
    state = m.ha_config['claim_state']
    assert state['state'] == 'higher' and state['proven'] is False and _claim(pve) == theirs
    # refused on that cluster and looked at again later, not on every pass
    sent = len(m.sent)
    assert _watch(auto, 'a') == 'none' and len(m.sent) == sent
    # the other instance can still be promoted: the file gave nobody its epoch
    assert auto.file('b')['epoch'] == 1


def test_the_claim_the_active_writes_carries_its_signature(auto, seed, pve):  # noqa: F811
    auto.pair(seed)
    _cluster(auto, pve)
    assert _watch(auto, 'a') == 'ok'

    words = _claim(pve).split()
    assert words[:2] == ['1', IDS['a']] and words[5:] == _signed(auto, 'a', 1).split()[5:]
    with auto.at('b') as ha:
        assert ha.claim_proven('c1', 1, IDS['a'], words[5]) is True
        assert ha.claim_proven('c1', 2, IDS['a'], words[5]) is False
        assert ha.claim_proven('c2', 1, IDS['a'], words[5]) is False


def test_the_claim_an_earlier_release_wrote_is_signed_at_the_next_look(auto, seed, pve):  # noqa: F811
    auto.pair(seed)
    _cluster(auto, pve)
    _plant(pve, f"1 {IDS['a']} - 0 0\n")

    assert _watch(auto, 'a') == 'ok'

    assert _claim(pve).split()[5:] == _signed(auto, 'a', 1).split()[5:]


# --- the shell on the node ----------------------------------------------------------------------

def test_the_proof_goes_behind_the_line_and_comes_back_with_a_claim_that_stays(pve):
    assert _write(pve, 3, A, proof=PROOF[0]) == f'CLAIM_OURS 3 {A}'
    assert _claim(pve).split()[5:] == [PROOF[0]] and _claim(pve).count('\n') == 1

    assert _write(pve, 2, B, proof=PROOF[1]) == f'CLAIM_HIGHER 3 {A} {PROOF[0]}'
    assert _write(pve, 3, B, proof=PROOF[1]) == f'CLAIM_SAME 3 {A} {PROOF[0]}'
    assert _write(pve, 3, A, proof=PROOF[0]) == f'CLAIM_OURS 3 {A}'
    assert _claim(pve).split()[5:] == [PROOF[0]]
    # the guard of a recovery step and the removal go by the first two words, as before
    assert _sh(PegaProxManager._claim_guard_cmd(3, A, 'echo ran', pve=str(pve)))[:2] == (0, 'ran')
    assert _sh(PegaProxManager._claim_remove_cmd(3, A, pve=str(pve)))[1] == 'CLAIM_REMOVED'


def test_our_line_without_the_proof_gets_it_once(pve):
    _plant(pve, f'3 {A} - 1700000000 0\n')
    assert _write(pve, 3, A, proof=PROOF[0]) == f'CLAIM_OURS 3 {A}'
    words = _claim(pve).split()
    assert words[:3] + words[4:] == ['3', A, '-', '0', PROOF[0]] and not _lock(pve).exists()
    # a line with our proof is not written again, nor by an instance without a key
    _plant(pve, f'3 {A} - 1700000000 0 {PROOF[0]}\n')
    assert _write(pve, 3, A, proof=PROOF[0]) == _write(pve, 3, A) == f'CLAIM_OURS 3 {A}'
    assert _claim(pve) == f'3 {A} - 1700000000 0 {PROOF[0]}\n'


@pytest.mark.parametrize('shut', ['readonly', 'busy'])
def test_our_line_stays_ours_where_the_cluster_takes_no_write(pve, shut):
    _plant(pve, f'3 {A} - 1700000000 0\n')
    if shut == 'busy':
        _lock(pve).mkdir()
    else:
        _lock(pve).parent.rmdir()
    assert _write(pve, 3, A, proof=PROOF[0]) == f'CLAIM_OURS 3 {A}'
    assert _claim(pve) == f'3 {A} - 1700000000 0\n'
    assert _lock(pve).exists() is (shut == 'busy')


@pytest.mark.parametrize('proof', ['', None, 7, '-', 'x"; reboot; "', '$(reboot)', 'A' * 88, 'A' * 85 + '=='])
def test_only_a_signature_goes_into_the_shell_as_the_proof(pve, proof):
    cmd = PegaProxManager._claim_write_cmd(3, A, pve=str(pve), proof=proof)
    assert cmd == PegaProxManager._claim_write_cmd(3, A, pve=str(pve)) and 'reboot' not in cmd
    assert _sh(cmd)[1] == f'CLAIM_OURS 3 {A}' and len(_claim(pve).split()) == 5
