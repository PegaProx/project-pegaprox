"""The read path of an Incus cluster at the size PegaProx is built for: 200 members and
10k instances in two projects, every tenth name in both (plan 1.5). One call per step and
per member, never one per instance; what the manager itself does with the answers is
timed apart from the fake (it runs in this process and makes the JSON and the metrics
texts of all of them); the history of every guest stays inside a few KB each.
That own work is timed in CPU seconds of this thread (time.thread_time): on a shared CI
runner the wall clock also counts the other workers, a copy of the list that takes 0.02 s
took 1.1 s there, and once 1.26 s of CPU too, so that copy is judged by the fastest of three.
What a CPU clock cannot see, a read that goes to Incus, is checked in the
calls the fake saw, and a pass that hangs by a wall bound far above the rest.

MK Dec 2026 (#542)
"""
import time

import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import incus_metrics as im
from pegaprox.core.incus_client import LIST_CAP, api_path
from pegaprox.core.incus_guests import Guest

CID = 'inc0scal'
MEMBERS, INSTANCES = 200, 10000


@pytest.fixture(scope='module')
def big():
    with IncusFake() as fake:
        fake.seed_scale(members=MEMBERS, instances=INSTANCES)
        for m in fake.members.values():
            m['url'] = f'https://{fake.host}:{fake.port}'
        yield fake


class _Canned:
    """A client that answers what was read before: the manager's own work, timed alone."""

    def __init__(self, rows):
        self.rows = rows

    def get(self, path, **kw):
        assert path == api_path('instances') and kw.get('all_projects')
        return self.rows


def test_two_hundred_members_and_ten_thousand_instances(db, big):
    store(db, CID, big, trusted_identity(big))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    try:
        big.clear_calls()
        t0, c0 = time.monotonic(), time.thread_time()
        assert mgr.refresh_cache(force=True)
        first, first_wall = time.thread_time() - c0, time.monotonic() - t0
        assert mgr._step_errors == {}, mgr._step_errors
        # the fake makes every answer in this process: a bound for a pass that went wrong
        assert first < 60, first
        assert first_wall < 300, first_wall

        # one call a step, one a member where it is about a member, none per instance
        by_path = {}
        for c in big.calls:
            by_path[c.path] = by_path.get(c.path, 0) + 1
        assert by_path.pop('/1.0/cluster/members') == 1
        assert by_path.pop('/1.0/instances') == 1
        assert by_path.pop('/1.0/operations') == 1
        assert by_path.pop('/1.0/metrics') == MEMBERS
        assert by_path.pop('/1.0/resources') == MEMBERS
        states = [p for p in by_path if p.endswith('/state')]
        assert len(states) == MEMBERS and all(by_path.pop(p) == 1 for p in states)
        # MK Dec 2026 - phase 2: the local images of every project, one call, none per member
        assert by_path.pop('/1.0/images') == 1
        # MK Dec 2026 - phase 4b: the warnings of the whole cluster, one call (incus_warnings)
        assert by_path.pop('/1.0/warnings') == 1
        assert set(by_path) <= {'/1.0/projects', '/1.0/storage-pools', '/1.0/networks'}, by_path

        rows = mgr.get_vm_resources(max_age=6)
        assert len(rows) == INSTANCES and len({r['vmid'] for r in rows}) == INSTANCES
        dup = [r for r in rows if r['project'] == 'tenant-a']
        assert dup and all(r['vmid'] != next(x['vmid'] for x in rows if x['project'] == 'default'
                                             and x['name'] == r['name']) for r in dup[:20])
        assert len(mgr.get_node_status()) == MEMBERS and len(mgr.get_nodes()) == MEMBERS
        # the list is not kept as Incus sent it, a few facts per instance
        assert 'instances' not in mgr._cache
        assert all(isinstance(g, Guest) for g in mgr._cache['guests'].values())

        # the reads cost nothing worth naming, and none of them asks Incus
        big.clear_calls()
        c0 = time.thread_time()
        for _ in range(100):
            mgr.get_vm_resources(max_age=6)
            mgr.get_node_status()
        assert time.thread_time() - c0 < 0.05
        # a copy of the list, the fastest of three: on the CI runner one copy took 1.26 s of this
        # thread's CPU where it takes 0.02 s here, a cost of the runner and not of the copy, which
        # does the same work each time
        copies = []
        for _ in range(3):
            c0 = time.thread_time()
            assert len(mgr.get_vm_resources()) == INSTANCES
            copies.append(time.thread_time() - c0)
        assert min(copies) < 0.5, copies
        assert big.calls == [], [c.path for c in big.calls][:5]

        # the 8-second steps once more, as the loop runs them
        c0 = time.thread_time()
        mgr._refresh_members(mgr._client)
        listed = mgr._client.get(api_path('instances'), all_projects=True, recursion=1, max_bytes=LIST_CAP)
        fetched = time.thread_time() - c0
        big.clear_calls()
        c0 = time.thread_time()
        mgr._refresh_instances(_Canned(listed))
        mgr._compose(['members', 'instances'])
        ours = time.thread_time() - c0
        assert big.calls == [], [c.path for c in big.calls][:5]
        assert ours < 3.0, ours
        assert fetched + ours < 10, (fetched, ours)

        # the metrics of every member: parsed in well under a second
        texts = [mgr._client.text(api_path('metrics'), target=m) for m in list(big.members)]
        c0 = time.thread_time()
        parsed = sum(len(im.parse_metrics(t)) for t in texts)
        took = time.thread_time() - c0
        assert parsed == sum(1 for i in big.instances.values() if i['status'] == 'Running')
        assert took < 1.0, took

        # a history for every running guest and member, a few KB each
        for _ in range(3):
            mgr._last_feed = 0
            mgr._compose(['metrics'])
        held = mgr._guest_history._rings
        assert len(held) == parsed and len(mgr._node_history) == MEMBERS
        size = sum(r.vals.itemsize * len(r.vals) + r.epoch.itemsize * len(r.epoch)
                   + r.count.itemsize * len(r.count) for pair in held.values() for r in pair)
        assert size / len(held) < 6000 and size < 100 << 20
    finally:
        mgr.stop()
