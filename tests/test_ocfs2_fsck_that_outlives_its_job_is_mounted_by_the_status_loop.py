"""A check that ran past its job is followed by the status loop (background/ocfs2_health.py
_follow, core/ocfs2_offline.py follow):

  * once the last look shows a clean result of this very hold and the hold asks for it,
    PegaProx starts the mount on its own, as system, without a password; the view a real
    look of the nodes keeps is the one it reads
  * not before: errors left, a hold that stays offline on purpose, fsck still running, nodes
    with different holds, a look that is too old, a job on the domain, the switch off; and the
    plan read now decides, so a result of another hold on the nodes starts nothing. Nodes left
    with and without one hold whose fsck ended clean are a bring-back that stopped half way,
    which the mount finishes
  * at most one start per cluster and cycle
  * the loop runs it after each cycle on the active instance and sweeps the support bundles on
    any instance

MK Dec 2026
"""
import time

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_bundle, ocfs2_jobs as J, ocfs2_offline, ocfs2_state

SID = 'ocfsdata'
OID = '0123456789abcdef'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    O.honour_holds(monkeypatch)
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    O.hold(e)
    e.c.nodes['node1'].results[SID] = O.result()
    return e


def _offline(**over):
    return dict({'reason': 'fsck', 'mode': 'check', 'node': 'node1', 'since': 1764500000, 'running': False, 'rc': 0,
                 'ended_at': 1764500700, 'remount': True, 'log': f'/var/log/pegaprox/ocfs2-fsck-{SID}.log',
                 'clean': True, 'differs': False, 'id': OID}, **over)


def _entry(age=10, **over):
    return {'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'checked_at': time.time() - age,
            'datastores': [{'storeid': SID, 'offline': _offline(**over)}]}


def _store(entry):
    H._cache[(entry['cluster_id'], entry['domain'])] = entry


def _mounted(env):
    return all(node.mounts.get(SID) == N.DATA for node in env.c.nodes.values())


def test_a_clean_result_of_its_hold_mounts_it_on_its_own(env):
    _store(_entry())
    H._follow()
    (row,) = ocfs2_state.list_jobs(CID)
    assert row['kind'] == 'datastore-mount' and row['state'] == 'done' and row['started_by'] == 'system', row
    assert _mounted(env)
    assert all('OFFLINE=' not in n.files[f'/etc/pegaprox/ocfs2/{SID}.conf'] for n in env.c.nodes.values())


def test_a_real_look_of_the_nodes_is_what_the_mount_follows(env, monkeypatch):
    monkeypatch.setattr(H, '_opener', env.c.opener)
    t = H._managed_target(ocfs2_state.list_domains(CID)[0])
    # fsck still runs on node1: the look says so and nothing starts
    env.c.nodes['node1'].fsck_units[SID] = 'active'
    env.c.nodes['node1'].results[SID] = dict(O.result(), STATE='running', RC='', END='')
    H._look(t, H._Seen(CID, env.mgr))
    off = H._cache[(CID, N.CLUSTER)]['datastores'][0]['offline']
    assert off['running'] and off['clean'] is None, off
    H._follow()
    assert ocfs2_state.list_jobs(CID) == []
    # it ended clean: the next look and the follow bring the datastore back
    env.c.nodes['node1'].fsck_units[SID] = 'inactive'
    env.c.nodes['node1'].results[SID] = O.result()
    H._look(t, H._Seen(CID, env.mgr))
    off = H._cache[(CID, N.CLUSTER)]['datastores'][0]['offline']
    assert (off['id'], off['clean'], off['remount'], off['running']) == (OID, True, True, False), off
    H._follow()
    (row,) = ocfs2_state.list_jobs(CID)
    assert row['kind'] == 'datastore-mount' and row['state'] == 'done', row
    assert _mounted(env)


@pytest.mark.parametrize('over', [{'clean': False, 'rc': 4}, {'remount': False}, {'running': True},
                                  {'differs': True, 'mixed': True}, {'clean': None}, {'reason': None}])
def test_nothing_starts_before_it_is_due(env, over):
    _store(_entry(**over))
    H._follow()
    assert ocfs2_state.list_jobs(CID) == [] and not _mounted(env)


def test_a_look_that_is_too_old_starts_nothing(env):
    _store(_entry(age=H.STALE_AFTER + 60))
    H._follow()
    assert ocfs2_state.list_jobs(CID) == []


def test_the_plan_read_now_decides_a_result_of_another_hold_starts_nothing(env):
    env.c.nodes['node1'].results[SID] = O.result(oid='fedcba9876543210')
    _store(_entry())
    assert ocfs2_offline.follow(CID, H._cache[(CID, N.CLUSTER)]) == (True, None)
    assert ocfs2_state.list_jobs(CID) == [] and not _mounted(env)


def test_a_job_on_the_domain_or_the_switch_off_starts_nothing(env):
    _store(_entry())
    ocfs2_state.start_job(CID, 'scripts-update', f'domain:{N.CLUSTER}', 'test:1', 300, domain=N.CLUSTER)
    H._follow()
    assert [r['kind'] for r in ocfs2_state.list_jobs(CID)] == ['scripts-update']
    ocfs2_state.save_switch('ocfs2_enabled', False)
    assert ocfs2_offline.follow(CID, H._cache[(CID, N.CLUSTER)]) == (False, None)


def test_the_switch_off_keeps_the_loop_from_following_at_all(env, monkeypatch):
    _store(_entry())
    ocfs2_state.save_switch('ocfs2_enabled', False)
    asked = []
    monkeypatch.setattr(ocfs2_offline, 'follow', lambda *a, **kw: asked.append(a) or (False, None))
    H._follow()
    assert asked == []


def test_one_start_per_cluster_and_cycle(env, monkeypatch):
    entry = _entry()
    entry['datastores'].append({'storeid': 'ocfsother', 'offline': _offline()})
    _store(entry)
    _store(dict(_entry(), domain='ppsecondzzzz'))
    started = []
    monkeypatch.setattr(ocfs2_offline.FL, 'start_unattended',
                        lambda op, cid, params, user='system': started.append((op, cid, params, user)))
    H._follow()
    # bound to the hold whose clean check asked for the mount
    assert started == [('datastore-mount', CID, {'storeid': SID, 'expect_hold': OID}, 'system')]


def test_a_follow_that_breaks_is_logged_and_the_next_cluster_goes_on(env, monkeypatch, caplog):
    _store(_entry())
    _store(dict(_entry(), cluster_id='cluster_2'))
    seen = []

    def follow(cid, entry, now=None):
        seen.append(cid)
        if cid == CID:
            raise RuntimeError('boom')
        return False, None
    monkeypatch.setattr(ocfs2_offline, 'follow', follow)
    H._follow()
    assert seen == [CID, 'cluster_2'] and 'boom' in caplog.text


@pytest.mark.parametrize('active', [True, False])
def test_the_loop_follows_after_each_cycle_on_the_active_and_sweeps_bundles_everywhere(monkeypatch, active):
    done = []
    monkeypatch.setattr(ha, 'is_active', lambda: active)
    monkeypatch.setattr(J, 'sweep', lambda: done.append('jobs'))
    monkeypatch.setattr(H, 'run_cycle', lambda: done.append('cycle'))
    monkeypatch.setattr(H, '_follow', lambda: done.append('follow'))
    monkeypatch.setattr(H, '_prune', lambda: done.append('prune'))
    monkeypatch.setattr(H, '_active_since', [None])
    monkeypatch.setattr(H, '_domain_clusters', [None])

    def sweep(now=None):
        done.append('bundles')
        H._stop.set()
    monkeypatch.setattr(ocfs2_bundle, 'sweep', sweep)
    H._stop.clear()
    try:
        H._loop()
    finally:
        H._stop.clear()
    assert done == (['jobs', 'cycle', 'follow', 'prune', 'bundles'] if active else ['bundles'])
