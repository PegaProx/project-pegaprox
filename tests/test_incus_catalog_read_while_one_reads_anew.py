"""While one request reads the catalogue of a remote anew (its TTL ran out), every other one
gets the rows kept at once, marked stale, and does not wait up to FETCH_TOTAL for that read:
several users opening the create wizard right after the TTL each tied up a greenlet for two
minutes. Only a remote never read yet makes the others wait for its first read.

No network: the read is the lock another request holds. MK Dec 2026 (#542, phase 2)
"""
import time

import pytest

from pegaprox.core import incus_catalog as cat
from test_incus_images import IMAGES, ROWS, _nothing_kept  # noqa: F401


@pytest.fixture
def short_fetch(monkeypatch):
    # what a request waits at most for a read another one runs: FETCH_TOTAL + 5, here 2 s
    monkeypatch.setattr(cat, 'FETCH_TOTAL', -3.0)
    monkeypatch.setattr(cat, 'fetch_catalogue', lambda remote: pytest.fail('read a remote'))


def test_a_stale_catalogue_answers_at_once_while_it_is_read_anew(short_fetch):
    ent = cat._entry(IMAGES)
    ent.rows = list(ROWS)
    ent.fetched_at, ent.fetched_mono = cat._wall() - cat.CACHE_TTL - 60, cat._clock() - cat.CACHE_TTL - 60
    assert ent.lock.acquire(blocking=False)      # another request is reading it anew
    try:
        t0 = time.monotonic()
        snap = cat.read_catalogue(IMAGES)
        took = time.monotonic() - t0
    finally:
        ent.lock.release()
    assert took < 0.5, took
    assert snap['rows'] == ROWS and snap['stale'] is True


def test_a_remote_never_read_waits_for_its_first_read(short_fetch):
    ent = cat._entry(IMAGES)
    assert ent.rows is None
    assert ent.lock.acquire(blocking=False)
    try:
        t0 = time.monotonic()
        with pytest.raises(cat.CatalogUnread):
            cat.read_catalogue(IMAGES)
        took = time.monotonic() - t0
    finally:
        ent.lock.release()
    assert took >= 1.5, took
