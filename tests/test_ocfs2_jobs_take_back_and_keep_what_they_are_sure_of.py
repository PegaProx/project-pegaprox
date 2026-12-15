"""What the OCFS2 jobs take back, keep and hold when a step fails or an answer goes missing,
on the fake domain of _ocfs2_flows.

  * a disabled datastore whose content Proxmox VE does not list is not deleted as empty
  * a datastore in the database is kept whatever its region change does after it
  * a region change that would run more regions on the way than the nodes take is refused
    before anything is formatted; a region a node dropped comes back on it when the database
    then refuses the drop; a region the first try added and lost the answer of goes again with
    a rollback; an offline repair keeps the placement the admin acknowledged
  * a leave whose marker answer got lost takes the marker away again; a rollback tries every
    remount; an async exit goes with the rejoin a timed-out sync exit started; a busy leave
    keeps the rolling update paused while the mounts are held
  * a kernel check leaves maintenance under its claim, refuses a domain without a datastore,
    and passes only a node that stayed in the boot that ran the checks
  * a node whose apt hold did not go keeps domain.conf, so Remove node can finish it

MK Dec 2026
"""
import pytest

import _ocfs2_fake_regions as FR
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ha, nodejobs, ocfs2_files as F, ocfs2_flows as FL, ocfs2_maint as M, ocfs2_state
from test_ocfs2_datastore_jobs_format_only_what_the_plan_saw import NEW, _storage

FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}
APPLY = {'region_target': None, 'primary_array': None, 'placement_ack': False, 'adopt': False, 'absent_ok': False}


def _codes(p):
    return {i['code'] for i in p.refusals}


# --- datastores ------------------------------------------------------------------------------------

@pytest.fixture
def plain(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    ocfs2_state.save_switch('ocfs2_online_regions', False)
    return e


def test_a_disabled_datastore_whose_content_is_not_listed_is_not_deleted_as_empty(plain):
    next(e for e in plain.pve.data['/storage'] if e['storage'] == 'ocfsdata')['disable'] = 1
    for n in ('node1', 'node2', 'node3'):
        plain.pve.fail.add(f'/nodes/{n}/storage/ocfsdata/content')
    p = plan(plain, 'datastore-delete', {'storeid': 'ocfsdata'})
    item = next(i for i in p.refusals if i['code'] == 'refs_unreadable')
    assert 'disabled' in item['message'] and 'enable it' in item['message']


def test_a_datastore_in_the_database_is_kept_whatever_comes_after_its_row(plain, monkeypatch):
    def broken(*a, **kw):
        raise RuntimeError('the domain row could not be read again')
    monkeypatch.setattr(FL, '_raise_plan_nodes', broken)
    row = run_job(plain, 'datastore-create', NEW)
    assert row['state'] == 'failed' and 'is kept' in row['error'], row
    # nothing of the new datastore was taken back: it is complete and in the database
    assert _storage(plain, 'ocfsnew') is not None
    assert 'ocfsnew' in {s['storeid'] for s in ocfs2_state.list_domains(CID)[0]['datastores']}
    for n, node in plain.c.nodes.items():
        assert node.mounts.get('ocfsnew') == N.FREE, n


def test_a_region_change_that_breaks_off_after_the_row_leaves_the_datastore_kept(plain, monkeypatch):
    class Run:
        cluster_id, id = CID, 'f' * 16

        def log(self, *a):
            pass
    monkeypatch.setattr(ocfs2_state, 'get_domain', lambda *a, **kw: (_ for _ in ()).throw(OSError('disk I/O')))
    p = type('P', (), {'ctx': {'region_change': {'add': []}}})()
    got = FL._store_regions_run(Run(), p, {}, {'name': N.CLUSTER})
    assert 'did not run' in got and 'OSError' in got


# --- regions ------------------------------------------------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    for n in ('node1', 'node2', 'node3'):
        e.pve.data[f'/nodes/{n}/storage/ocfsfree/content'] = []
    FR.online_regions()
    return e


def _moving(env):
    FR.seed(env.c, regions=[N.HB[0], N.HB[1], N.DATA], heartbeat=[N.HB[0], N.HB[1]], stores=(N.DATA, N.FREE))


def test_more_regions_on_the_way_than_the_nodes_take_is_refused_before_anything_is_formatted(env, monkeypatch):
    _moving(env)
    assert plan(env, 'datastore-delete', {'storeid': 'ocfsdata'}).ok
    # FREE comes in before DATA leaves: four on the way where the nodes take three
    monkeypatch.setattr(ocfs2_state, 'REGIONS_MAX', 3)
    p = plan(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert 'regions_peak_over_cap' in _codes(p)


def test_a_region_the_nodes_dropped_comes_back_when_the_database_refuses_the_drop(env, monkeypatch):
    _moving(env)
    before = {n: set(FR.node_regions(env.c, n)) for n in env.c.nodes}

    def refuse(*a, **kw):
        raise ocfs2_state.Ocfs2StateError('the database refused it')
    monkeypatch.setattr(ocfs2_state, 'drop_regions', refuse)
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed', row
    for n in env.c.nodes:
        assert N.DATA_UUID in FR.node_regions(env.c, n), n
        assert set(FR.node_regions(env.c, n)) == before[n], n


def test_a_region_whose_first_answer_got_lost_goes_again_with_the_rollback(env, monkeypatch):
    _moving(env)
    env.c.answer_lost = {('node2', 'region')}

    def refuse(*a, **kw):
        raise ocfs2_state.Ocfs2StateError('the database refused it')
    monkeypatch.setattr(ocfs2_state, 'add_regions', refuse)
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed', row
    free = FR.UUIDS[N.FREE]
    for n in env.c.nodes:
        assert free not in FR.node_regions(env.c, n), n


def test_an_offline_repair_keeps_the_placement_the_admin_acknowledged(env):
    FR.seed(env.c, regions=list(N.HB), heartbeat=list(N.HB), stores=(N.DATA,),
            arrays={N.HB[0]: 'east', N.HB[1]: 'west', N.HB[2]: 'north', N.DATA: 'east'})
    env.c.retry_fires = True
    params = dict(APPLY, offline=True, region_target=5, placement_ack=True)
    p = plan(env, 'regions-apply', params)
    assert p.ok, p.public()['refusals']
    row = run_job(env, 'regions-apply', params)
    assert row['state'] == 'done', row
    assert ocfs2_state.list_domains(CID)[0]['placement_ack'] == p.ctx['region_plan']['ack_key'] != ''


# --- maintenance -----------------------------------------------------------------------------------

@pytest.fixture
def maint(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    e.pve.data['/cluster/resources?type=vm'] = []
    e.mgr.nodes_in_maintenance = {}
    e.mgr._maint_exit_held = {}
    return e


def test_a_marker_whose_answer_got_lost_is_taken_away_again(maint):
    maint.c.answer_lost = {('node2', 'units:leave-hold')}
    got = M.leave(maint.mgr, 'node2')
    assert got['state'] == 'failed', got
    assert maint.c.nodes['node2'].maint_marker is None


def test_a_rollback_tries_every_remount_whatever_the_one_before_did(monkeypatch):
    # one and two unmount, three is busy: the rollback mounts both again even when one fails
    tried = []

    def undo(shells, nodes, sid):
        def fn():
            tried.append(sid)
            if sid == 'one':
                raise nodejobs.StepFailed('rollback', 'mount: one failed')
        return fn
    monkeypatch.setattr(FL, '_undo_mount', undo)
    answers = iter([True, True, False])

    def on(shells, nodes, call):
        if call.step == 'units':
            return {n: {'ok': True} for n in nodes}
        ok = next(answers)
        return {n: {'ok': ok, 'already': False, 'busy': not ok, 'users': [], 'error': 'busy'} for n in nodes}
    monkeypatch.setattr(FL, '_on', on)
    monkeypatch.setattr(FL, '_open', lambda run, mgr, nodes: {n: object() for n in nodes})
    monkeypatch.setattr(FL, '_require', lambda *a, **kw: None)
    monkeypatch.setattr(FL, '_undo_units', lambda *a, **kw: (lambda: None))
    monkeypatch.setattr(ha, 'is_active', lambda: True)
    rolled = []
    monkeypatch.setattr(FL, '_end', lambda run, tr, *a, **kw: rolled.append(tr.roll_back()))

    class Run:
        lost, id = False, 'f' * 16

        def check(self, step):
            pass

        def log(self, *a):
            pass
    p = type('P', (), {})()
    p.ctx = {'mgr': object(), 'domain': {'name': N.CLUSTER}, 'node': 'node2', 'mounted': ['one', 'two', 'three']}
    M.run_leave(Run(), p)
    assert tried == ['one', 'two'] and rolled == [False]


def test_an_async_exit_goes_with_the_rejoin_a_sync_exit_started(monkeypatch):
    class Mgr:
        id = CID
        _maint_exit_held = {}
    mgr = Mgr()
    monkeypatch.setattr(M, '_cid', lambda m: CID)
    monkeypatch.setattr(M, 'domain_of', lambda cid, node: {'name': N.CLUSTER})
    monkeypatch.setattr(M.ocfs2_state, 'datastores_enabled', lambda: True)
    monkeypatch.setattr(M, '_rejoins', {})
    monkeypatch.setattr(M, '_exit_after', {})
    started = []
    monkeypatch.setattr(M, 'start_rejoin', lambda m, node, who, ip, then_exit=False: started.append(then_exit) or
                        {'id': 'a' * 16})
    monkeypatch.setattr(M, '_wait_job', lambda cid, job, deadline: {'state': 'running'})
    monkeypatch.setattr(M.ocfs2_state, 'get_job', lambda job, cid=None: {'state': 'running'})
    held = M.exit_gate(mgr, 'node2', mode='sync')
    assert 'still runs' in held and started == [False]
    mgr._maint_exit_held['node2'] = held
    assert M.exit_gate(mgr, 'node2', mode='async') == f"rejoin job {'a' * 16}"
    # no second rejoin bounced off the claim, and the running one takes the node out
    assert started == [False] and M._exits_after('a' * 16)


def test_a_busy_leave_keeps_the_rolling_update_paused_while_the_mounts_are_held(monkeypatch):
    d = {'name': N.CLUSTER, 'datastores': [{'storeid': 'ocfsdata'}], 'nodes': [{'node': 'node2'}]}
    task = type('T', (), {'ocfs2': {'state': 'busy', 'users': []}})()

    class Mgr:
        nodes_in_maintenance = {'node2': task}
    monkeypatch.setattr(M, '_cid', lambda m: CID)
    monkeypatch.setattr(M, 'domain_of', lambda cid, node: d)
    monkeypatch.setattr(M, '_held_exits', lambda m, dom, node: [])
    monkeypatch.setattr(M, 'members', lambda m, dom: ({'node2': 'healthy'}, {'node2': {}}))
    monkeypatch.setattr(M, '_domain_verdict', lambda *a: None)
    monkeypatch.setattr(M, '_mounted_here', lambda ds, probe: True)
    monkeypatch.setattr(M.ocfs2_state, 'datastores_enabled', lambda: True)
    monkeypatch.setattr(M, 'leave', lambda m, node: pytest.fail('a second leave'))
    users = {'ocfsdata': [{'command': 'kvm', 'pid': 4711}]}
    monkeypatch.setattr(M, '_users_of', lambda m, node, sids: users)
    v = M._rolling_look(Mgr(), 'node2', 'updating', (), True, try_leave=False)
    assert v['ok'] is False and v['code'] == 'ocfs2_busy'
    users.clear()
    assert M._rolling_look(Mgr(), 'node2', 'updating', (), True, try_leave=False)['ok'] is True
    assert M._rolling_look(Mgr(), 'node2', 'updating', ('ocfs2_busy',), True, try_leave=False)['ok'] is True


# --- the kernel check ---------------------------------------------------------------------------------

from test_ocfs2_kernel_check_owns_its_pins_and_comes_back_on_every_way_out import (  # noqa: E402
    _crash, _soak_looks, env as kq, params)


def test_a_check_leaves_maintenance_while_it_still_holds_its_claim(kq):
    real = kq.mgr.enter_maintenance_mode.side_effect
    seen = []

    def enter(node, **kw):
        real(node, **kw)
        raise RuntimeError('the ceph flags could not be set')
    kq.mgr.enter_maintenance_mode.side_effect = enter
    exit_ = kq.mgr.exit_maintenance_mode.side_effect

    def leave(node, **kw):
        seen.append(ocfs2_state.list_jobs(CID)[0]['state'])
        return exit_(node, **kw)
    kq.mgr.exit_maintenance_mode.side_effect = leave
    row = run_job(kq, 'kernel-qualify', params())
    assert row['state'] == 'failed', row
    assert seen == ['running']


def test_a_reboot_into_the_same_kernel_after_the_last_look_is_no_pass(kq, monkeypatch):
    done = []

    def look(now, until):
        if now >= until and not done:
            done.append(_crash(kq, 'node1'))
    _soak_looks(monkeypatch, look)
    row = run_job(kq, 'kernel-qualify', params(node='node1', kernel=None))
    assert done and row['state'] == 'failed' and 'another boot' in row['error'], row


@pytest.fixture
def bare(db, monkeypatch):
    import _ocfs2_kq as KQ
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain(datastore=False)
    return KQ.make(monkeypatch, e)


def test_a_check_of_a_domain_without_a_datastore_is_refused(bare):
    assert 'kq_no_datastore' in _codes(plan(bare, 'kernel-qualify', params()))


# --- a node taken out of the domain ---------------------------------------------------------------------

def test_a_node_whose_apt_hold_did_not_go_keeps_domain_conf_for_the_next_remove(db, monkeypatch):
    import _ocfs2_fake_members as MB
    from pegaprox.core import ocfs2_eval
    four = ('node1', 'node2', 'node3', 'node4')
    e = MB.env(monkeypatch, members=four, outside=())
    s = ocfs2_eval.ipset_name(N.CLUSTER)
    e.pve.ipsets[s] = {'comment': 'o2net', 'cidrs': [N.NODES[n][0] for n in four]}
    e.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{s}', 'proto': 'tcp', 'dport': '7777',
                        'enable': 1})
    e.c.fail[('node4', 'apt:unhold')] = 'dpkg holds a lock'
    row = MB.run(e, 'node-remove', {'node': 'node4'})
    assert row['state'] == 'partial' and 'apt hold' in row['error'], row
    assert F.DOMAIN_CONF in e.c.nodes['node4'].files
    # what is left goes with a second Remove node, which tells the node by that file
    e.c.fail.pop(('node4', 'apt:unhold'))
    assert plan(e, 'node-remove', {'node': 'node4'}).ok
