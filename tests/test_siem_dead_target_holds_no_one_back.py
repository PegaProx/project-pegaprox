"""A SIEM target that does not answer no longer holds every event back from the ones that do.

The targets share one forwarder, which sends each event to every enabled target in turn. A
target whose host drops packets or is gone behind a router waits out the send timeout
(syslog_tcp 5 s, the HTTP types 10 s) for every event, and the healthy target behind it got
one event per 5-10 s: a few audit events a minute put it an hour behind, and the queue of
10000 overflowed after half a day. Now a send that failed slowly holds its target back for
5 s, doubling to 300 s, and the events of that time go to the others at once. A send that
fails fast (refused, an HTTP error) cost no time and is still tried for every event.

The tests run the real _worker_loop with time scaled down: a "slow" failure takes 0.06 s
against a threshold of 0.03 s, and they count sends instead of timing them.

MK Dec 2026
"""
import threading
import time
from queue import Empty

import pytest

import pegaprox.api.siem as siem


class _Stop(Exception):
    pass


class _Queue:
    # The app of an earlier test in the same worker started the real forwarder, and it reads
    # the same module-level queue: while the dead target's send sleeps it would take the next
    # event. Only the loop the test runs gets one.
    def __init__(self, items):
        self.items, self.done = list(items), 0
        self.owner = threading.get_ident()

    def get(self, timeout=None):
        if threading.get_ident() != self.owner:
            time.sleep(timeout or 0.01)
            raise Empty()
        if not self.items:
            raise _Stop()
        return self.items.pop(0)

    def task_done(self):
        self.done += 1


TARGETS = [{'id': 'dead', 'name': 'blackholed', 'type': 'syslog_tcp'},
           {'id': 'good', 'name': 'healthy', 'type': 'generic'}]


@pytest.fixture
def forwarder(monkeypatch):
    sent, tried, results = [], [], []
    monkeypatch.setattr(siem, '_worker_running', True)
    monkeypatch.setattr(siem, '_held', {}, raising=False)
    monkeypatch.setattr(siem, '_SLOW_FAIL_S', 0.03, raising=False)
    monkeypatch.setattr(siem, '_list_enabled', lambda: [dict(t) for t in TARGETS])
    monkeypatch.setattr(siem, '_record_result', lambda tid, ok, msg='': results.append((tid, ok, str(msg))))
    how = {'dead': 'slow'}

    def dead(target, event):
        tried.append(event['action'])
        if how['dead'] == 'slow':
            time.sleep(0.06)        # the connect timeout, scaled
            raise TimeoutError('timed out')
        if how['dead'] == 'fast':
            raise ConnectionRefusedError('refused')

    monkeypatch.setitem(siem._DISPATCH, 'syslog_tcp', dead)
    monkeypatch.setitem(siem._DISPATCH, 'generic', lambda t, e: sent.append(e['action']))

    def run(n, start=0):
        q = _Queue([{'action': f'e{i}'} for i in range(start, start + n)])
        monkeypatch.setattr(siem, '_queue', q)
        with pytest.raises(_Stop):
            siem._worker_loop()
        assert q.done == n
    return run, sent, tried, results, how


def test_a_target_that_times_out_is_tried_once_and_the_others_get_every_event(forwarder):
    run, sent, tried, results, _how = forwarder
    run(50)
    assert sent == [f'e{i}' for i in range(50)]
    assert tried == ['e0'], f'the dead target was tried {len(tried)} times for 50 events'
    assert siem._held['dead']['skipped'] == 49
    assert siem._held['dead']['wait'] == siem._HOLD_FIRST_S


def test_the_hold_doubles_while_it_does_not_answer_and_ends_when_it_does(forwarder):
    run, sent, tried, results, how = forwarder
    run(3)
    siem._held['dead']['until'] = 0          # the hold is over
    run(3, start=3)
    assert tried == ['e0', 'e3']
    assert siem._held['dead']['wait'] == 2 * siem._HOLD_FIRST_S
    assert siem._held['dead']['skipped'] == 4
    # the error the second try left names the events the target did not get
    assert ('dead', False, 'timed out (2 events not sent to it while it did not answer)') in results
    for _ in range(10):
        siem._held['dead']['until'] = 0
        run(1, start=100)
    assert siem._held['dead']['wait'] == siem._HOLD_MAX_S
    how['dead'] = 'ok'
    siem._held['dead']['until'] = 0
    run(2, start=200)
    assert 'dead' not in siem._held
    assert tried[-2:] == ['e200', 'e201']


def test_a_target_that_refuses_at_once_is_still_tried_for_every_event(forwarder):
    run, sent, tried, results, how = forwarder
    how['dead'] = 'fast'
    run(20)
    assert tried == [f'e{i}' for i in range(20)]
    assert sent == [f'e{i}' for i in range(20)]
    assert siem._held == {}


def test_a_target_removed_while_held_leaves_nothing_behind(forwarder, monkeypatch):
    run, sent, tried, results, how = forwarder
    run(2)
    assert 'dead' in siem._held
    monkeypatch.setattr(siem, '_list_enabled', lambda: [dict(TARGETS[1])])
    run(1, start=10)
    assert siem._held == {}


# MK Dec 2026 - a target that answers a test, or gets a new endpoint, is not held back any more

@pytest.fixture
def held_target(api, seed, monkeypatch):
    monkeypatch.setattr(siem, '_held', {}, raising=False)
    monkeypatch.setattr(siem, '_hold_epoch', {}, raising=False)
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post('/api/siem/targets', json={'name': 'soc', 'type': 'syslog_tcp', 'endpoint': '10.0.0.9:514'})
    assert r.status_code == 200, r.get_data(as_text=True)
    tid = r.get_json()['target']['id']
    siem._held[tid] = {'until': time.monotonic() + 300, 'wait': 300.0, 'skipped': 7}
    return admin, tid


def test_a_test_that_gets_through_ends_the_hold(held_target, monkeypatch):
    admin, tid = held_target
    monkeypatch.setattr(siem, '_deliver_one', lambda target, event, note='': False)
    assert admin.post(f'/api/siem/targets/{tid}/test').get_json()['ok'] is False
    assert tid in siem._held, 'a test that failed changes nothing'
    monkeypatch.setattr(siem, '_deliver_one', lambda target, event, note='': True)
    assert admin.post(f'/api/siem/targets/{tid}/test').get_json()['ok'] is True
    assert tid not in siem._held


def test_a_new_endpoint_ends_the_hold_and_a_new_name_does_not(held_target):
    admin, tid = held_target
    assert admin.put(f'/api/siem/targets/{tid}', json={'name': 'soc-2'}).status_code == 200
    assert tid in siem._held
    assert admin.put(f'/api/siem/targets/{tid}', json={'endpoint': '10.0.0.10:514'}).status_code == 200
    assert tid not in siem._held


def test_a_send_on_its_way_when_the_hold_ended_does_not_set_it_again(monkeypatch):
    monkeypatch.setattr(siem, '_held', {}, raising=False)
    monkeypatch.setattr(siem, '_hold_epoch', {}, raising=False)
    monkeypatch.setattr(siem, '_SLOW_FAIL_S', 0.03, raising=False)
    monkeypatch.setattr(siem, '_record_result', lambda *a, **k: None)

    def slow(target, event):
        # the admin fixes the target while this send to the old address waits out its timeout
        # (a build without the release just has no hold to end yet)
        getattr(siem, '_release_hold', lambda tid: None)('t1')
        time.sleep(0.06)
        raise TimeoutError('timed out')
    monkeypatch.setitem(siem._DISPATCH, 'syslog_tcp', slow)
    assert siem._deliver_or_hold({'id': 't1', 'name': 'soc', 'type': 'syslog_tcp'}, {'action': 'e0'}) is False
    assert 't1' not in siem._held
