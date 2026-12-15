"""A node that leaves is dropped by the members only once none of them sees it any more
(core/ocfs2_members.py, the gone step of node-remove): not in the heartbeat of the node, not
in that of any region, not connected over o2net. A member drops a remote node without
refusing (the kernel only pins its own), so this wait is what keeps a live node from having
its o2net cut.

  * the members are only asked to change once every one of them answers quiet
  * past the dead time plus a margin the job fails, and its rollback starts o2cb on the node
    again, mounts its datastores, enables its units and offers the storages there again

MK Dec 2026
"""
import pytest

import _ocfs2_fake_members as M
import _ocfs2_node as N
from pegaprox.core import ocfs2_eval, ocfs2_members as MB

FOUR = ('node1', 'node2', 'node3', 'node4')


@pytest.fixture
def e(db, monkeypatch):
    return M.env(monkeypatch, members=FOUR, outside=())


def test_the_members_change_only_after_every_one_is_quiet(e):
    looks = []

    def watch(node, script):
        if script == MB.ocfs2_steps.SCRIPTS['slotwatch']:
            looks.append(node)
            # the node is still seen in the first two rounds
            e.c.ghosts = {4} if len(looks) <= 6 else set()
    e.c.on_call = watch
    e.c.ghosts = set()
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'done', row
    calls = e.c.calls
    last_look = max(i for i, c in enumerate(calls) if c[1] == 'slotwatch')
    first_member = min(i for i, c in enumerate(calls) if c[1] == 'member')
    assert last_look < first_member and len(looks) == 9
    docs = [d for _n, d in M.calls_of(e, 'slotwatch')]
    assert all(d['NUMBER'] == '4' and d['DISK'] == '0' for d in docs)
    gone = next(s for s in row['steps'] if s['step'] == 'gone' and s['state'] == 'ok')
    assert 'No member sees node 4' in gone['message']


def test_a_node_still_seen_after_the_dead_time_brings_the_node_back(e):
    e.c.ghosts = {4}
    t0 = e.clock[0]
    row = M.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'failed' and 'still seen' in row['error'] and 'rolled back' in row['error'], row
    # the dead time of threshold 61 and the margin, not a minute more
    waited = e.clock[0] - t0
    limit = ocfs2_eval.dead_time(61) + MB.GONE_MARGIN
    assert limit <= waited <= limit + MB.GONE_EVERY + 1
    assert not M.calls_of(e, 'member')
    fourth = e.c.nodes['node4']
    assert fourth.online and fourth.mounts == {'ocfsdata': N.DATA}
    assert fourth.units['o2cb.service'] == ['enabled', 'active']
    assert fourth.units['pegaprox-ocfs2-retry.timer'] == ['enabled', 'active']
    storage = next(s for s in e.pve.data['/storage'] if s['storage'] == 'ocfsdata')
    assert storage['nodes'] == 'node1,node2,node3,node4'
    assert M.domain()['pending'] is None
