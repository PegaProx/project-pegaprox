"""Linked mode: the live feed of another site's cluster meets the IP lists of the site that
leads it, under the address of the account's browser, as every relayed call does.

A relayed request runs through that site's app under the address the signed envelope
names, so check_ip_whitelist judges it. The feed runs through no request of the app, and
the lists only ever saw the sending site's server: from an address the relayed reads got
403 for, the feed still carried guests, tasks and metrics.

MK Jan 2027
"""
import pytest

from pegaprox.core import federation_stream as fstream
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _defaults_out_of_the_config_dir, _fresh_budgets, at, iid)
from tests.test_federation_relay import CID, _fresh_relay, linked  # noqa: F401
from tests.test_federation_stream import _fresh_streams, _open, _principal  # noqa: F401

BROWSER = '192.0.2.7'   # where alice works from (_principal)


@pytest.fixture
def lists(monkeypatch):
    import pegaprox.api.settings as st
    monkeypatch.setattr(st, '_ip_whitelist_enabled', True)
    # the sending site's server calls from the test client's address
    monkeypatch.setattr(st, '_ip_whitelist', {'127.0.0.1'})
    monkeypatch.setattr(st, '_ip_blacklist', set())
    return st


def _feeds():
    from pegaprox.utils.realtime import sse_clients
    return [k for k in sse_clients if k.startswith('fed-')]


def _call(a, **over):
    return dict(_principal(a), tok=None, **over)


def test_a_feed_from_an_address_off_the_allow_list_is_refused_before_it_is_held(linked, lists):
    a, b = linked
    assert _principal(a)['ip'] == BROWSER
    resp, _n, _r = _open(a, b)
    opened = resp.status_code
    if opened != 403:
        resp.close()    # a feed: its body never ends
    assert opened == 403
    assert resp.get_json()['code'] == 'FED_STREAM_ADDRESS'
    assert _feeds() == [] and fstream._streams_in._used == 0


def test_an_address_on_the_allow_list_streams_and_is_kept(linked, lists, monkeypatch):
    a, b = linked
    monkeypatch.setattr(lists, '_ip_whitelist', {'127.0.0.1', '192.0.2.0/24'})
    resp, _n, _r = _open(a, b)
    opened = resp.status_code
    resp.close()
    assert opened == 200
    with at(b):
        assert fstream._recheck(iid(a), _call(a), [CID], [CID])[0] == [CID]


def test_an_open_feed_ends_once_the_address_is_blocked(linked, lists, monkeypatch):
    a, b = linked
    monkeypatch.setattr(lists, '_ip_whitelist', set())
    with at(b):
        assert fstream._recheck(iid(a), _call(a), [CID], [CID])[0] == [CID]
    monkeypatch.setattr(lists, '_ip_blacklist', {BROWSER})
    with at(b):
        assert fstream._recheck(iid(a), _call(a), [CID], [CID])[0] == []
    resp, _n, _r = _open(a, b)
    assert resp.status_code == 403 and resp.get_json()['code'] == 'FED_STREAM_ADDRESS'


def test_an_open_feed_ends_once_the_address_drops_off_the_allow_list(linked, lists):
    a, b = linked
    with at(b):
        assert fstream._recheck(iid(a), _call(a), [CID], [CID])[0] == []
        # an envelope without an address is the sending site's own call, judged with it
        assert fstream._recheck(iid(a), _call(a, ip=''), [CID], [CID])[0] == [CID]
