"""A failed heartbeat region and the bit it leaves behind (Repair regions, Add heartbeat LUN).

o2hb numbers the regions of a node, the lowest free number first, and fences once twice its
failed bits reach its quorum regions. It clears a failed bit when a region under that number
writes again, not when the region is removed: a node that removed a failed region counts one
failed region more than it runs. Here a small model of that runs under the fake nodes:

  * Repair regions takes a failed region off before it adds a free LUN, so the new region
    takes the number and no node keeps the bit; the plan says so and counts it
  * without a free LUN the job still ends done, its verify waits for no bit a removed region
    left, and its end says what the nodes now count; so do the plan and the status, which
    take the bit off the tolerance and give it its own code instead of a failed region
  * the LUN of the removed region, once it is back, is taken back by Add heartbeat LUN as it
    is, without mkfs, and takes the number back; an OCFS2 of another cluster or a datastore
    of the domain is still refused
  * the verify of a region change fails on a failed region that runs, by its UUID

MK Dec 2026
"""
import pytest

import _ocfs2_flows as FLW
import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, WITH_DATASTORE, make_env, plan, run_job
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_regions as R, ocfs2_state

APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}
FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}
ADD = {'array': '', 'placement_ack': False}


class Kernel:
    """o2hb on each fake node: the number of each region it runs, its failed bits, and the
    regions whose LUN fails every heartbeat (failing). A new region takes the lowest free
    number and clears that bit once it writes, unless its LUN fails; a removed one frees its
    number and keeps its bit."""

    def __init__(self, c):
        self.c = c
        self.nums = {n: {} for n in c.nodes}
        self.failed = {n: set() for n in c.nodes}
        self.failing = set()

    def sync(self, n):
        node = self.c.nodes[n]
        regions = node.conf()[2] if node.online else []
        nums = self.nums[n]
        for u in [u for u in nums if u not in regions]:
            del nums[u]
        for u in regions:
            if u not in nums:
                nums[u] = min(set(range(32)) - set(nums.values()))
                if u not in self.failing:
                    self.failed[n].discard(nums[u])
            if u in self.failing:
                self.failed[n].add(nums[u])
        return nums

    def o2hb(self, n):
        nums = self.sync(n)
        run = ' '.join(str(k) for k in sorted(nums.values()))
        peers = ' '.join(str(x) for x in self.c.live_numbers(N.CLUSTER))
        return (['debugfs 1', 'o2hb 1', f'live_regions = {run} ', f'quorum_regions = {run} ',
                 f"failed_regions = {' '.join(map(str, sorted(self.failed[n])))} ", f'livenodes = {peers} ',
                 f"connected = {' '.join(str(x) for x in self.c.live_numbers(N.CLUSTER) if x != N.NODES[n][1])} "]
                + [f'hbregion {u} {k} 1004 0 = {peers} ' for u, k in sorted(nums.items(), key=lambda x: x[1])])

    def verify(self, n):
        def edit(lines):
            if 'hb unknown' in lines:
                return lines
            nums = self.sync(n)
            run = ' '.join(str(k) for k in sorted(nums.values()))
            out = []
            for ln in lines:
                if ln.startswith(('hb live_regions', 'hb quorum_regions')):
                    ln = f"{ln.split(' ')[0]} {ln.split(' ')[1]} {run}".rstrip()
                elif ln.startswith('hb failed_regions'):
                    ln = f"hb failed_regions {' '.join(map(str, sorted(self.failed[n])))}".rstrip()
                elif ln.startswith('hbinfo '):
                    u = ln.split(' ')[1]
                    ln = f'hbinfo {u} {nums[u]} 0 1004'
                out.append(ln)
            return out
        return edit


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    FR.online_regions()
    e.k = Kernel(e.c)
    real = N.bodies
    names = {i: n for n, i in FLW.IDX.items()}

    def bodies(i, **kw):
        o = kw.get('override')
        if o and 'o2hb' in o and e.c.nodes[names[i]].online:
            o['o2hb'] = e.k.o2hb(names[i])
        return real(i, **kw)
    monkeypatch.setattr(N, 'bodies', bodies)
    for n in e.c.nodes:
        e.c.verify_edit[n] = e.k.verify(n)
    return e


def fail(env, wwid):
    env.k.failing.add(FR.UUIDS[wwid])
    for n in env.c.nodes:
        env.k.sync(n)


def look(env):
    d = ocfs2_state.list_domains(CID)[0]
    probes = FL._probe(env.mgr, list(FLW.NODES), {n: True for n in FLW.NODES}, full=False)
    return E.health(H._managed_target(d)['domain'], probes, storages=None)


def of(res, code):
    return [i for i in res['items'] if i['code'] == code]


def test_a_failed_region_leaves_before_its_replacement_which_takes_its_number(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    fail(env, N.HB[2])
    res = look(env)
    (it,) = of(res, 'heartbeat_region_failed')[:1]
    assert it['message'] == f'node1 reports region A0000000 (heartbeat LUN {N.HB[2]}) failed.'
    assert it['regions'] == [N.REGIONS[2]] and it['numbers'] == [2]
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    steps = [s['id'] for s in p.public()['steps']]
    assert steps.index('regions-failed') < steps.index('regions-add') and 'regions-remove' not in steps
    r = p.facts['regions']
    # four regions with one failed before, four sound ones after
    assert (r['tolerance_before'], r['tolerance_after']) == (0, 1)
    codes = {i['code'] for i in p.items}
    assert 'failed_bit_cleared' in codes and 'failed_bit_stays' not in codes
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert [x['wwid'] for x in d['regions']] == [N.HB[0], N.HB[1], N.DATA, N.FREE]
    for n in FLW.NODES:
        assert env.k.failed[n] == set() and env.k.nums[n][FR.UUIDS[N.FREE]] == 2, n
    gone = [k for k, c in enumerate(env.c.calls) if c[1] == 'region' and c[2] == f'remove:{N.REGIONS[2]}']
    added = [k for k, c in enumerate(env.c.calls) if c[1] == 'region' and c[2] == f'add:{N.FREE}']
    assert max(gone) < min(added)
    res = look(env)
    assert not of(res, 'heartbeat_failed_bit_stale') and not of(res, 'heartbeat_region_failed')


def test_without_a_free_lun_the_job_ends_done_and_everything_counts_the_bit(env, monkeypatch):
    audit = []
    monkeypatch.setattr(FL, '_audit', lambda run, action, text: audit.append(text))
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA,))
    fail(env, N.HB[1])
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    r = p.facts['regions']
    assert (r['count_before'], r['tolerance_before'], r['count_after'], r['tolerance_after']) == (4, 0, 3, 0)
    assert r['failed_bits']['node1'] == {'before': [1], 'after': [1], 'cleared': []}
    (stay,) = [i for i in p.items if i['code'] == 'failed_bit_stays']
    assert stay['severity'] == 'warning' and 'node1, node2, node3 still count a removed region as failed' in \
        stay['message'] and 'may lose 0 more before they fence, not 1' in stay['message']
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'done', row
    assert not any(s['step'] == 'rollback' for s in row['steps'])
    said = [s['message'] for s in row['steps'] if s['step'] == 'regions-verify' and s['state'] == 'warning']
    assert said and 'node1, node2, node3 still count a removed region as failed' in said[0]
    assert audit[-1].endswith(said[0])
    for n in FLW.NODES:
        assert env.k.failed[n] == {1} and 1 not in env.k.nums[n].values(), n
    res = look(env)
    assert not of(res, 'heartbeat_region_failed') and not of(res, 'heartbeat_quorum_lost')
    stale = of(res, 'heartbeat_failed_bit_stale')
    assert [(i['node'], i['severity'], i['numbers'], i['tolerance']) for i in stale] == \
        [(n, 'critical', [1], 0) for n in FLW.NODES]
    assert 'may lose 0 more region(s) before it fences, not 1' in stale[0]['message']
    assert res['views']['ocfs2_regions']['tolerance'] == 0
    # the way out: the LUN is back, and Add heartbeat LUN takes its region back as it is
    env.k.failing.clear()
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.HB[1]))
    assert p.ok, p.public()['refusals']
    assert 'heartbeat_lun_former_region' in {i['code'] for i in p.items}
    assert [s['id'] for s in p.public()['steps']][:2] == ['recheck', 'superblock']
    assert p.facts['label'] == f'{N.CLUSTER}-hb2' and p.facts['former_region'] == N.REGIONS[1]
    assert 'failed_bit_cleared' in {i['code'] for i in p.items}
    assert p.facts['regions']['tolerance_after'] == 1
    row = run_job(env, 'heartbeat-add', dict(ADD, wwid=N.HB[1]))
    assert row['state'] == 'done', row
    assert env.c.called('mkfs') == []
    d = ocfs2_state.list_domains(CID)[0]
    assert N.REGIONS[1] in [x['uuid'] for x in d['regions']]
    for n in FLW.NODES:
        assert env.k.failed[n] == set() and env.k.nums[n][N.REGIONS[1]] == 1, n
    assert not of(look(env), 'heartbeat_failed_bit_stale')


@pytest.mark.parametrize('what', ['another cluster', 'a datastore of the domain'])
def test_an_ocfs2_that_is_no_former_region_of_the_domain_is_still_refused(env, what):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA,))
    if what == 'another cluster':
        env.c.formatted[N.FREE] = {'uuid': 'C0000000000000000000000000000009', 'label': 'ppzzzzzzzzzz-hb1',
                                   'cluster': 'ppzzzzzzzzzz', 'kind': 'heartbeat', 'slots': 0}
    else:
        env.c.formatted[N.FREE] = {'uuid': 'C0000000000000000000000000000009', 'label': 'ocfsold',
                                   'cluster': N.CLUSTER, 'kind': 'data', 'slots': 8}
    p = plan(env, 'heartbeat-add', dict(ADD, wwid=N.FREE))
    codes = {i['code'] for i in p.refusals}
    assert {'lun_has_ocfs2', 'deep_head_not_zero', 'deep_signature'} <= codes, codes
    assert 'heartbeat_lun_former_region' not in {i['code'] for i in p.items}


def test_a_former_region_some_node_still_runs_is_no_former_region(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA,))
    d = ocfs2_state.list_domains(CID)[0]
    probes = FL._probe(env.mgr, list(FLW.NODES), {n: True for n in FLW.NODES}, full=True)
    # the domain forgot it, the nodes still run it
    assert R.former_region(R.without_regions(dict(d, luns=[x for x in d['luns'] if x['wwid'] != N.HB[2]]),
                                             [N.REGIONS[2]]), probes, N.HB[2]) is None
    assert R.former_region(d, probes, N.HB[2]) is None
    for node in env.c.nodes.values():
        node.files[FR.F.CLUSTER_CONF] = FR.F.cluster_conf(N.CLUSTER, FR.ROWS, N.REGIONS[:2] + [N.DATA_UUID])
    probes = FL._probe(env.mgr, list(FLW.NODES), {n: True for n in FLW.NODES}, full=True)
    gone = dict(d, luns=[x for x in d['luns'] if x['wwid'] != N.HB[2]],
                regions=[x for x in d['regions'] if x['wwid'] != N.HB[2]])
    assert R.former_region(gone, probes, N.HB[2]) == {'uuid': N.REGIONS[2], 'label': f'{N.CLUSTER}-hb3'}


def test_the_verify_tells_a_failed_region_from_the_bit_of_a_removed_one():
    res = {'ok': True, 'heartbeat': {'failed_regions': [1], 'live_regions': [0, 2], 'quorum_regions': [0, 2],
                                     'livenodes': [1]},
           'hbregions': {N.REGIONS[0]: [1], N.REGIONS[2]: [1]},
           'hbinfo': {N.REGIONS[0]: {'num': 0}, N.REGIONS[2]: {'num': 2}}}
    d = {'regions': [{'wwid': N.HB[0], 'uuid': N.REGIONS[0], 'position': 1},
                     {'wwid': N.HB[2], 'uuid': N.REGIONS[2], 'position': 2}]}

    def why(r):
        return FL._verified(dict(r, cluster_conf='g', o2cb_defaults='o', o2cb='active', configfs='c', connected=None,
                                 hbdevs={}), d, 'g', 'o', 'c', [1])
    assert why(res) is None
    failed = dict(res, heartbeat=dict(res['heartbeat'], failed_regions=[2]))
    assert why(failed) == 'heartbeat region A0000000 failed'
    # a region whose number cannot be read: every bit is one of a running region
    blind = dict(res, hbinfo={N.REGIONS[0]: {'num': 0}})
    assert why(blind) == 'heartbeat region(s) failed (o2hb number(s) 1)'


def test_a_failed_region_that_had_to_wait_for_the_addition_is_not_put_back_by_a_rollback(env):
    # 3 regions with a mount: the failed one leaves only after the new one came, and the job
    # then fails; the rollback takes the new one off, never the failed one back on
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    fail(env, N.HB[1])
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok, p.public()['refusals']
    ch = p.ctx['region_change']
    assert ch['failed'] == [] and ch['remove'] == [N.REGIONS[1]] and ch['failing'] == [N.REGIONS[1]]
    gone = []

    def on_call(node, script):
        if gone and node == 'node1' and script == FLW.F.installer_script():
            env.c.fail[('node1', 'install')] = 'the disk is full'
    env.c.on_call = on_call
    env.c.region_edit = lambda lines: (gone.append(1) if f'region {N.REGIONS[1]} removed' in lines else None) or lines
    row = run_job(env, 'regions-apply', APPLY)
    assert row['state'] == 'failed', row
    assert gone
    assert [c for c in env.c.calls if c[1] == 'region' and c[2] == f'add:{N.HB[1]}'] == []
    assert not any(N.REGIONS[1] in s['message'] for s in row['steps'] if s['step'] == 'rollback')


def test_a_new_region_takes_the_lowest_free_number_and_may_miss_the_bit():
    # regions 0, 3 and 4 run, 1 failed and was removed, 2 is free and clean
    f = {'nums': {'X': 0, 'Y': 3, 'Z': 4}, 'failed': set(), 'stale': [1]}
    assert R.failed_after(f, [('add', 1)]) == ([1], [], [1])
    f = {'nums': {'X': 0, 'Y': 3, 'Z': 4}, 'failed': set(), 'stale': [2]}
    assert R.failed_after(f, [('add', 1)]) == ([2], [2], [])
    assert R.failed_after(f, [('add', 2)]) == ([2], [], [2])
    # a failed region removed before the addition hands its number on, after it the bit stays
    f = {'nums': {'X': 0, 'Y': 1, 'Z': 2, 'W': 3}, 'failed': {'Y'}, 'stale': []}
    assert R.failed_after(f, [('remove', ['Y']), ('add', 1)]) == ([1], [], [1])
    assert R.failed_after(f, [('add', 1), ('remove', ['Y'])]) == ([1], [1], [])
    assert R.failed_after(dict(f, nums=dict(f['nums'], W=None)), [('add', 1)]) is None


def test_the_grow_check_takes_the_bit_of_a_removed_region_for_no_failure():
    from pegaprox.core import ocfs2_grow as G
    res = {'heartbeat': {'failed_regions': [1], 'quorum_regions': [0, 2, 3]},
           'hbregions': {'A': [1], 'B': [1], 'C': [1]}, 'hbinfo': {'A': {'num': 0}, 'B': {'num': 2}, 'C': {'num': 3}}}
    assert G._heartbeat_sound(res, 3)
    assert not G._heartbeat_sound(dict(res, heartbeat=dict(res['heartbeat'], failed_regions=[2])), 3)


def test_a_repair_with_nothing_to_do_names_the_node_without_o2cb(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA,))
    env.c.nodes['node3'].online = False
    env.c.nodes['node3'].units['o2cb.service'] = ['enabled', 'failed']
    p = plan(env, 'regions-apply', APPLY)
    (it,) = [i for i in p.items if i['code'] == 'regions_as_planned']
    assert 'node3 run(s) no o2cb' in it['message'] and 'retry timer brings it in' in it['message']


def test_a_bit_that_came_since_the_plan_stops_the_job(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    fail(env, N.HB[2])
    # node2 counts a removed region more by the time the job starts: the plan's numbers are off
    row = run_job(env, 'regions-apply', APPLY, before=lambda _p: env.k.failed['node2'].add(7))
    assert row['state'] == 'failed', row
    assert any('node2: its regions are not as in the plan' in s['message'] for s in row['steps']
               if s['step'] == 'regions-check'), row['steps']
    assert not env.c.called('region')


def test_with_only_the_bit_left_repair_names_the_ways_and_a_rebalance_that_adds_clears_it(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.HB[2], N.DATA], heartbeat=list(N.HB), stores=(N.DATA, N.FREE))
    for n in FLW.NODES:
        env.k.sync(n)
        env.k.failed[n] = {4}
    p = plan(env, 'regions-apply', APPLY)
    assert p.ok and p.ctx['region_change'] is None
    codes = {i['code'] for i in p.items}
    assert {'regions_as_planned', 'failed_bit_stays'} <= codes
    (stay,) = [i for i in p.items if i['code'] == 'failed_bit_stays']
    assert f'Rebalance regions with region target 5, which adds {N.FREE}' in stay['message']
    assert 'Add heartbeat LUN' in stay['message']
    more = dict(APPLY, region_target=5)
    p = plan(env, 'regions-apply', more)
    assert p.facts['regions']['add'] == [N.FREE] and 'failed_bit_cleared' in {i['code'] for i in p.items}
    assert p.facts['regions']['tolerance_before'] == 0 and p.facts['regions']['tolerance_after'] == 2
    row = run_job(env, 'regions-apply', more)
    assert row['state'] == 'done', row
    for n in FLW.NODES:
        assert env.k.failed[n] == set() and env.k.nums[n][FR.UUIDS[N.FREE]] == 4, n
