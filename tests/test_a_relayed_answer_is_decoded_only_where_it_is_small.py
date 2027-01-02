"""Linked mode: an answer of another site is decoded on its way to the browser only where it is
a short refusal, and a frame of its live feed only while it holds no more values than the
guest list of the largest cluster.

json.loads holds up every other request of the process while it runs, and what it costs
goes by the values the text holds, which the cluster's node fills. browser_answer decoded
every JSON answer of up to 16 MiB only to look for an HA_ code, and the feed decoded frames
of up to 8 MiB only to swap the cluster id: lists nested in a field the node fills stalled
the relaying site for seconds.

MK Jan 2027
"""
import json

import pytest

from pegaprox.core import federation_relay as relay
from pegaprox.core import federation_stream as fstream
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _defaults_out_of_the_config_dir, _fresh_budgets, at, iid)
from tests.test_federation_relay import CID, _fresh_relay, linked  # noqa: F401
from tests.test_federation_stream import _feed_into_browser, _fresh_streams  # noqa: F401

AS_JSON = {'Content-Type': 'application/json'}


@pytest.fixture
def decoded(monkeypatch):
    """The length of every text json.loads is given, while the test runs."""
    seen, loads = [], json.loads

    def counting(data, *a, **kw):
        seen.append(len(data))
        return loads(data, *a, **kw)
    monkeypatch.setattr(json, 'loads', counting)
    return seen


def test_an_answer_that_is_no_refusal_goes_on_undecoded(decoded):
    nested = b'{"data": ' + b'[' * 100 + b']' * 100 + b'}'
    assert relay.browser_answer('answer', 200, AS_JSON, nested, False) == (200, AS_JSON, nested)
    assert decoded == []
    # not even one that names a code of the HA group: only a refusal says so
    said = json.dumps({'code': 'HA_STANDBY'}).encode()
    assert relay.browser_answer('answer', 200, AS_JSON, said, False) == (200, AS_JSON, said)
    assert decoded == []


def test_a_refusal_too_long_to_be_one_is_not_decoded(decoded):
    # past 64 KiB (relay.MAX_REFUSAL), where no refusal of PegaProx gets
    long = json.dumps({'code': 'HA_STANDBY', 'error': 'x' * 64 * 1024}).encode()
    assert relay.browser_answer('answer', 409, AS_JSON, long, False) == (409, AS_JSON, long)
    assert decoded == []
    status, _h, body = relay.browser_answer('answer', 401, AS_JSON, long, False)
    assert decoded == []
    assert status == 403 and json.loads(body) == {
        'code': 'FED_RELAY_AUTH', 'error': 'The site that leads this cluster did not take your sign-in'}


def test_a_short_refusal_is_still_read(decoded):
    """Counterproof: the switch-over and the sign-in refusal are told as before."""
    short = json.dumps({'code': 'HA_STANDBY', 'error': 'standby'}).encode()
    status, _h, body = relay.browser_answer('answer', 503, AS_JSON, short, False)
    assert status == 503 and json.loads(body)['code'] == 'FED_SITE_SWITCHING'
    status, _h, body = relay.browser_answer('answer', 401, AS_JSON, short, False)
    assert status == 403 and json.loads(body)['error'] == 'standby'
    assert decoded.count(len(short)) == 2


def test_what_this_site_reads_of_an_answer_is_bounded(decoded):
    """A guest's config, a migration's grant, a console's ticket, a task's status."""
    big = json.dumps({'raw': {'description': 'x' * relay.MAX_DECODED}}).encode()
    assert relay.answer_object(big) == {}
    assert decoded == []
    assert relay.answer_object(b'{"task": "UPID:n1"}') == {'task': 'UPID:n1'}
    assert relay.answer_object(b'[1]') == {} and relay.answer_object(b'') == {}


def _frames(b, *frames):
    nonce, rid = 'n' * 24, 'f' * 32
    with at(b):
        lines = [fstream.signed_line(nonce, rid, 0, json.dumps({'type': 'fed_stream'}))]
        lines += [fstream.signed_line(nonce, rid, i, f) for i, f in enumerate(frames, 1)]
    return lines, nonce, rid


def test_a_frame_with_more_values_than_a_guest_list_is_passed_over_undecoded(linked, decoded):
    a, b = linked
    n = fstream.MAX_FRAME_VALUES // 50 + 1
    dear = json.dumps({'type': 'resources', 'cluster_id': CID, 'data': []})[:-2] + \
        ','.join(['[' * 50 + ']' * 50] * n) + ']}'
    from pegaprox.utils.realtime import _MAX_BROADCAST_BYTES
    assert len(dear) < _MAX_BROADCAST_BYTES
    after = json.dumps({'type': 'tasks', 'cluster_id': CID, 'data': []})
    lines, nonce, rid = _frames(b, dear, after)
    good, got = _feed_into_browser(a, b, lines, nonce, rid)
    assert good is True
    # the frame was checked and counted, not decoded, and the feed went on after it
    assert len(dear) not in decoded
    assert [(f['type'], f['cluster_id']) for f in got] == [('tasks', f'{CID}~{iid(b)}')]


def test_the_guest_list_of_a_large_cluster_still_comes_through(linked):
    """Counterproof at scale: 10,000 guests in one frame are passed on."""
    a, b = linked
    vm = {'vmid': 0, 'name': 'vm', 'node': 'pve1', 'status': 'running', 'type': 'qemu',
          'cpu': 0.01, 'maxcpu': 4, 'mem': 1, 'maxmem': 4, 'disk': 0, 'maxdisk': 32,
          'uptime': 1, 'netin': 1, 'netout': 1, 'diskread': 0, 'diskwrite': 0,
          'template': 0, 'tags': '', 'pool': '', 'hastate': None, 'lock': None, 'id': 'qemu/0'}
    frame = json.dumps({'type': 'resources', 'cluster_id': CID,
                        'data': [dict(vm, vmid=i) for i in range(10000)]})
    lines, nonce, rid = _frames(b, frame)
    good, got = _feed_into_browser(a, b, lines, nonce, rid)
    assert good is True and len(got) == 1 and len(got[0]['data']) == 10000
