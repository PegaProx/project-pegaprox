"""node_creds keeps, per cluster, which node the manager placed at which address (#1136).
What fills that book is a node's API answer: every row of /cluster/status is noted. Past
1024 addresses every note walked and rebuilt the whole book to prune it, and it pruned
only what had run out, so a fresh answer with 10,000 addresses cost time quadratic in its
rows, on the loop every request shares: /api/health waited 13 to 17 s.

The book now holds MAX_ADDRESSES addresses and MAX_NAMES names at one. A full book turns a
new address away and looks for ones that ran out at most once a SWEEP_EVERY. It pushes
nothing fresh out: a node's answer could so clear another node's place, and the node at
the address it named instead would be offered that node's password. An address a full
book may have turned away places nobody, not even the one kept with a node's password.
"""
import pytest

from pegaprox.core import node_creds

CID = 'cluster_1'
A, B = '10.0.0.1', '10.0.0.2'
ADDRESSES, NAMES = 1024, 64      # node_creds.MAX_ADDRESSES, MAX_NAMES


class _Clock:
    def __init__(self):
        self.t = 5000.0

    def __call__(self):
        return self.t


class _CountingBook(dict):
    """A cluster's book that counts the walks over it (the prune)."""
    walks = 0

    def __iter__(self):
        type(self).walks += 1
        return super().__iter__()


@pytest.fixture
def clock(monkeypatch):
    c = _Clock()
    monkeypatch.setattr(node_creds, '_now', c)
    with node_creds._lock:
        node_creds._addresses.clear()
        getattr(node_creds, '_pruned', {}).clear()      # not there on a tree without the bound
        node_creds._secrets.clear()
    yield c
    node_creds.forget_cluster(CID)


def _flood(count, start=0):
    for i in range(start, start + count):
        node_creds.note_address(CID, f'n{i}', f'fd00::{i:x}')


def test_a_flood_of_addresses_costs_one_walk_and_keeps_the_book_bounded(clock):
    _CountingBook.walks = 0
    node_creds._addresses[CID] = _CountingBook()

    _flood(5000)

    book = node_creds._addresses[CID]
    assert len(book) == ADDRESSES
    # once full, the one prune of this SWEEP_EVERY; every other note is a lookup
    assert _CountingBook.walks == 1
    clock.t += node_creds.SWEEP_EVERY - 1
    _flood(2000, start=5000)
    assert _CountingBook.walks == 1 and len(book) == ADDRESSES
    clock.t += 1
    _flood(2000, start=7000)
    assert _CountingBook.walks == 2 and len(book) == ADDRESSES


def test_a_flood_pushes_no_placement_out(clock):
    node_creds.note_address(CID, 'pve1', A)
    node_creds.note_address(CID, 'pve2', B)

    _flood(5000)
    clock.t += node_creds.ADDRESS_TTL - 10        # still fresh, past a sweep
    for step in range(3):
        clock.t += 3
        _flood(1000, start=10000 * (step + 1))

    assert node_creds.nodes_at(CID, A) == {'pve1'}
    assert node_creds.nodes_at(CID, B) == {'pve2'}
    # a later note of the same place still refreshes it
    node_creds.note_address(CID, 'pve1', A)
    assert node_creds._addresses[CID][A]['pve1'] == clock.t


def test_a_full_book_places_nobody_at_an_address_it_turned_away(clock):
    """pve2 has a password of its own, last kept at 10.0.0.9. The cluster now names another
    node there while the book is full: the kept address must not speak for pve2."""
    node_creds._secrets[CID] = (clock.t, {'pve2': 'pve2-own-root!'}, {'pve2': '10.0.0.9'})
    _flood(ADDRESSES)

    node_creds.note_address(CID, 'pve3', '10.0.0.9')

    assert node_creds.nodes_at(CID, '10.0.0.9') == set()


def test_with_room_in_the_book_the_kept_address_still_speaks(clock):
    """The counterpart: a start with nothing resolved yet falls back to the kept address."""
    node_creds._secrets[CID] = (clock.t, {'pve2': 'pve2-own-root!'}, {'pve2': '10.0.0.9'})
    _flood(10)

    assert node_creds.nodes_at(CID, '10.0.0.9') == {'pve2'}


def test_the_own_resolution_of_a_node_gets_into_a_full_book(clock, monkeypatch):
    monkeypatch.setattr(node_creds, '_loaded', lambda cid: ({}, {}))
    _flood(ADDRESSES)

    node_creds.note_address(CID, 'pve2', B, primary=True)

    assert node_creds.nodes_at(CID, B) == {'pve2'}
    # and no further than twice the bound
    for i in range(3000):
        node_creds.note_address(CID, f'p{i}', f'fd01::{i:x}', primary=True)
    assert len(node_creds._addresses[CID]) == 2 * ADDRESSES


def test_what_ran_out_leaves_and_makes_room_again(clock):
    _flood(ADDRESSES)
    clock.t += node_creds.ADDRESS_TTL + 1

    node_creds.note_address(CID, 'pve2', B)

    assert list(node_creds._addresses[CID]) == [B]
    assert node_creds.nodes_at(CID, B) == {'pve2'}


def test_one_address_holds_a_bounded_number_of_names_and_places_none_of_them(clock):
    node_creds.note_address(CID, 'pve1', A)
    for i in range(500):
        node_creds.note_address(CID, f'n{i}', A)

    names = node_creds._addresses[CID][A]
    assert len(names) == NAMES and 'pve1' in names
    assert len(node_creds.nodes_at(CID, A)) == NAMES
    # names that ran out make room for a new one
    clock.t += node_creds.ADDRESS_TTL
    node_creds.note_address(CID, 'pve7', A)
    assert node_creds.nodes_at(CID, A) == {'pve7'}
