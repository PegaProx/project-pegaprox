"""The name of a new OCFS2 domain and the o2cb number of each node.

  a) A name is pp and 10 random lowercase letters or digits from the secrets module: 12
     characters, under the 16 o2cb takes. No two domains of this database have the same
     one, whichever cluster they belong to, and none of the names passed in as taken (a
     domain found on nodes) either, in any case. A draw that collides is drawn again, a
     malformed one as well, and after NAME_TRIES of them the helper gives up loudly
     instead of handing out a name twice.
  b) A node keeps its corosync nodeid as o2cb number when that is 1-254 and free in the
     domain, the text PVE answers counts the same; anything else gets the smallest free
     number, 0 included. All 255 in use is an error that says so, and a used number that
     is no o2cb number is refused rather than ignored.
  c) Nodes joining together: those that can keep their nodeid get it before any other
     node falls back, so a fallback never takes a number that is somebody's own.

MK Nov 2026
"""
import hashlib
import re
import secrets

import pytest

from pegaprox.core import ocfs2_state as st



def _domain(name, cluster_id='c1'):
    region = hashlib.sha256(name.encode()).hexdigest()[:32].upper()
    st.insert_domain(cluster_id, name, threshold=31, nodes=[],
                     luns=[{'wwid': '36001405' + name[2:].rjust(25, '0'), 'uuid': region, 'role': 'heartbeat',
                            'array_key': 'array-1', 'array_source': 'admin'}])


# --- a) names ------------------------------------------------------------------------------

def test_a_name_is_pp_and_ten_random_lowercase_letters_or_digits(db):
    names = {st.new_domain_name() for _ in range(50)}
    assert len(names) == 50
    for name in names:
        assert re.fullmatch(r'pp[a-z0-9]{10}', name) and len(name) == 12


def test_the_characters_come_from_the_secrets_module(db, monkeypatch):
    drawn = []

    def choice(alphabet):
        drawn.append(alphabet)
        return 'z'
    monkeypatch.setattr(secrets, 'choice', choice)
    assert st.new_domain_name() == 'pp' + 'z' * 10
    assert drawn == [st.NAME_ALPHABET] * 10 and st.NAME_ALPHABET == 'abcdefghijklmnopqrstuvwxyz0123456789'


def _draws(monkeypatch, *names):
    seq = iter(names)
    monkeypatch.setattr(st, '_random_name', lambda: next(seq))


def test_a_name_another_domain_has_is_drawn_again_whatever_its_cluster(db, monkeypatch):
    _domain('ppaaaaaaaaaa', 'c1')
    _domain('ppbbbbbbbbbb', 'c2')
    _draws(monkeypatch, 'ppaaaaaaaaaa', 'ppbbbbbbbbbb', 'ppcccccccccc')
    assert st.new_domain_name() == 'ppcccccccccc'


def test_a_name_found_on_nodes_is_drawn_again_in_any_case(db, monkeypatch):
    _draws(monkeypatch, 'ppaaaaaaaaaa', 'ppbbbbbbbbbb', 'ppcccccccccc')
    assert st.new_domain_name(taken=['PPAAAAAAAAAA', 'ppbbbbbbbbbb', None]) == 'ppcccccccccc'


def test_a_malformed_draw_is_never_handed_out(db, monkeypatch):
    _draws(monkeypatch, 'ppAAAAAAAAAA', 'pp-aaaaaaaaa', 'ppaaaaaaaaa', None, 'ppdddddddddd')
    assert st.new_domain_name() == 'ppdddddddddd'


def test_after_the_tries_run_out_it_says_so(db, monkeypatch):
    _domain('ppaaaaaaaaaa')
    monkeypatch.setattr(st, '_random_name', lambda: 'ppaaaaaaaaaa')
    with pytest.raises(st.Ocfs2StateError, match='random source'):
        st.new_domain_name()


def test_the_tries_are_bounded(db, monkeypatch):
    calls = []

    def draw():
        calls.append(1)
        return 'ppaaaaaaaaaa'
    _domain('ppaaaaaaaaaa')
    monkeypatch.setattr(st, '_random_name', draw)
    with pytest.raises(st.Ocfs2StateError):
        st.new_domain_name()
    assert len(calls) == st.NAME_TRIES


# --- b) one number -------------------------------------------------------------------------

@pytest.mark.parametrize('nodeid,used,number', [
    (3, [1, 2], 3),
    ('3', [1, 2], 3),                      # PVE hands the nodeid out as text too
    (254, [], 254),
    (1, [], 1),
])
def test_a_free_nodeid_is_kept(nodeid, used, number):
    assert st.o2cb_number(nodeid, used) == number


@pytest.mark.parametrize('nodeid,used,number', [
    (2, [1, 2], 0),                        # taken: the smallest free, 0 is one
    (2, [0, 1, 2], 3),
    (255, [0, 1], 2),                      # over 254
    (1000, [], 0),
    (0, [], 0),                            # 0 is no corosync nodeid; 0 is free anyway
    (0, [0], 1),
    (None, [0, 2], 1),
    (True, [], 0),                         # a bool is no nodeid, even one that equals 1
    ('3a', [0], 1),
    (-3, [], 0),
    (3.0, [0], 1),
])
def test_otherwise_the_smallest_free_number(nodeid, used, number):
    assert st.o2cb_number(nodeid, used) == number


def test_the_last_free_number_is_found():
    used = [n for n in range(255) if n != 200]
    assert st.o2cb_number(7, used) == 200


def test_all_255_in_use_is_an_error_that_says_so():
    with pytest.raises(st.Ocfs2StateError, match='All 255 o2cb node numbers'):
        st.o2cb_number(5, range(255))


@pytest.mark.parametrize('bad', [255, -1, '3', True, 2.0, None])
def test_a_used_number_that_is_no_o2cb_number_is_refused(bad):
    with pytest.raises(st.Ocfs2StateError):
        st.o2cb_number(9, [1, bad])


# --- c) several at once --------------------------------------------------------------------

def test_a_fallback_never_takes_another_nodes_own_number():
    # node0's nodeid 300 falls back; on its own it would take 1, which is node9's nodeid
    got = st.assign_numbers({'node0': 300, 'node9': 1, 'node5': '2'}, used=[0])
    assert got == {'node9': 1, 'node5': 2, 'node0': 3}


def test_nodes_joining_a_domain_with_numbers_in_use():
    got = st.assign_numbers({'node4': 4, 'node5': 1, 'node6': None}, used=[0, 1, 2, 3])
    assert got == {'node4': 4, 'node5': 5, 'node6': 6}


def test_the_same_nodeid_twice_still_gives_two_numbers():
    got = st.assign_numbers({'node1': 1, 'node2': 1})
    assert got == {'node1': 1, 'node2': 0}
