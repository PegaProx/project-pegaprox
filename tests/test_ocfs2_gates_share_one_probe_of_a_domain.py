"""The maintenance and reboot gates of an OCFS2 domain read its members with one probe each
(core/ocfs2_maint.py members). Requests that come in while that probe runs wait for its answer
instead of logging in to every member again, so a burst of PUT .../maintenance or node actions
costs one root login per member; the next request after it probes anew, and one whose wait
ends without an answer probes on its own.

MK Dec 2026
"""
import threading
import time

from pegaprox.core import ocfs2_flows as FL, ocfs2_maint as M

DOMAIN = {'cluster_id': 'cluster_1', 'name': 'ppsanone000', 'nodes': [{'node': f'node{k}'} for k in (1, 2, 3)]}


def _rig(monkeypatch, delay=0.3, fail=False):
    calls = []
    lock = threading.Lock()

    def probe(mgr, nodes, online, full):
        with lock:
            calls.append(tuple(nodes))
        time.sleep(delay)
        if fail:
            raise RuntimeError('the fan-out broke off')
        return {n: {'readable': False, 'node': n} for n in nodes}
    monkeypatch.setattr(FL, '_probe', probe)
    monkeypatch.setattr(M, '_online', lambda mgr: {'node1': True, 'node2': True, 'node3': True})
    monkeypatch.setattr(M, 'member_state', lambda d, p: 'unknown')
    return calls


def _burst(n):
    out, errors = [], []

    def one():
        try:
            out.append(M.members(object(), DOMAIN))
        except Exception as e:
            errors.append(e)
    threads = [threading.Thread(target=one) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    return out, errors


def test_a_burst_of_gate_requests_probes_the_members_once(monkeypatch):
    calls = _rig(monkeypatch)
    out, errors = _burst(12)
    assert errors == [] and len(out) == 12
    assert calls == [('node1', 'node2', 'node3')]
    assert all(states == {'node1': 'unknown', 'node2': 'unknown', 'node3': 'unknown'} for states, _p in out)
    # each caller has dicts of its own
    out[0][0]['node1'] = 'healthy'
    assert out[1][0]['node1'] == 'unknown'


def test_the_next_request_after_the_burst_probes_again(monkeypatch):
    calls = _rig(monkeypatch, delay=0.01)
    M.members(object(), DOMAIN)
    M.members(object(), DOMAIN)
    assert len(calls) == 2 and M._flights == {}


def test_a_probe_that_broke_off_leaves_each_waiter_to_probe_on_its_own(monkeypatch):
    calls = _rig(monkeypatch, delay=0.2, fail=True)
    _out, errors = _burst(3)
    assert len(errors) == 3 and len(calls) == 3 and M._flights == {}
