"""A kernel checked on one node of the customer's cluster (core/ocfs2_kq.py, op
kernel-qualify), on the fake domain of _ocfs2_flows:

  * the plan says what it would do, and refuses with a code for every blocker
  * the order: maintenance, the node out of its domain, the permanent pin before the one-time
    pin, both read back, then the reboot; nothing reboots before that
  * a kernel that passes is rated tested for this cluster, the pins go back as they were,
    the node leaves maintenance and its guests come back
  * one that fails after it booted is rated bad, the node goes out again, reboots into the
    pinned kernel, rejoins, and keeps that pin
  * a node that does not come back is left alone; one back on another kernel ends the check
  * the scratch files go on every way out

MK Dec 2026
"""
import pytest

import _ocfs2_kq as KQ
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_kq as K, ocfs2_state

CANDIDATE = '7.0.14-26-pve'      # what node2 boots next: the newest installed
OLD = '7.0.6-2-pve'              # what node2 runs


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return KQ.make(monkeypatch, e)


def params(**over):
    p = {'node': 'node2', 'kernel': CANDIDATE, 'soak_minutes': 15, 'return_guests': True}
    p.update(over)
    return p


def refusals(p):
    return {r['code'] for r in p.public()['refusals']}


# --- params and the plan ---------------------------------------------------------------

@pytest.mark.parametrize('args,said', [
    ({}, 'node'), ({'node': 'node 2'}, 'node'), ({'node': 'node2', 'kernel': '7.0'}, 'kernel'),
    ({'node': 'node2', 'kernel': '7.0.14-26-pve;reboot'}, 'kernel'), ({'node': 'node2', 'soak_minutes': '14'}, 'soak'),
    ({'node': 'node2', 'soak_minutes': 1441}, 'soak'), ({'node': 'node2', 'soak_minutes': True}, 'soak'),
    ({'node': 'node2', 'return_guests': 'yes'}, 'return_guests'),
])
def test_params_take_only_what_a_check_needs(args, said):
    with pytest.raises(FL.ParamError, match=said):
        K.params_qualify(args)


def test_the_query_and_the_body_give_one_set_of_params():
    q = K.params_qualify({'node': 'node2', 'kernel': CANDIDATE, 'soak_minutes': '30', 'return_guests': '0'})
    b = K.params_qualify({'node': 'node2', 'kernel': CANDIDATE, 'soak_minutes': 30, 'return_guests': False})
    assert q == b == {'node': 'node2', 'kernel': CANDIDATE, 'soak_minutes': 30, 'return_guests': False}
    assert K.params_qualify({'node': 'node2'}) == {'node': 'node2', 'kernel': None, 'soak_minutes': 60,
                                                   'return_guests': True}


def test_the_plan_names_the_candidate_the_members_that_stay_and_the_checks(env):
    p = plan(env, 'kernel-qualify', params(kernel=None))
    assert p.ok, p.public()['refusals']
    f = p.facts
    assert (f['node'], f['kernel'], f['running'], f['variant']) == ('node2', CANDIDATE, OLD, 'candidate')
    assert f['others'] == ['node1', 'node3'] and f['guests'] == 1 and f['soak_minutes'] == 15
    assert f['checks'] == list(ocfs2_state.KQ_CHECKS) and f['return_guests'] is True
    assert [s['id'] for s in p.steps] == ['maintenance', 'leave', 'pin', 'reboot', 'checks', 'soak', 'finish']
    infos = {i['code']: i['message'] for i in p.public()['infos']}
    assert 'Advanced options' in infos['kq_way_out'] and 'Proxmox does not support it' in infos['kq_support_note']


def test_the_running_kernel_is_checked_by_a_plain_reboot_into_it(env):
    p = plan(env, 'kernel-qualify', params(node='node1', kernel=None))
    assert p.ok and p.facts['variant'] == 'running' and p.facts['kernel'] == p.facts['running'] == CANDIDATE


@pytest.mark.parametrize('case,code', [
    ('tested', 'kq_kernel_tested'), ('bad', 'kq_kernel_bad'), ('missing', 'kq_kernel_not_installed'),
    ('not_ready', 'kq_kernel_not_ready'), ('one_time', 'kq_next_boot_pinned'), ('other_out', 'ocfs2_second_node'),
    ('maintenance', 'kq_node_in_maintenance'), ('member_down', 'kq_too_few_members'), ('job', 'kq_job_running'),
    ('stranger', 'not_a_member'), ('unknown', 'kq_kernel_unknown'), ('admin_pin', 'kernel_pin_admin'),
    ('other_pin', 'kernel_pin_admin'), ('no_target', 'kq_no_target'),
])
def test_every_blocker_refuses_with_its_code(env, case, code):
    par = params()
    if case == 'tested':
        ocfs2_state.add_kernel(CANDIDATE, '', 'root@pam')
    elif case == 'bad':
        ocfs2_state.put_kernel_check(CID, CANDIDATE, node='node1', result='bad', checks=['modules'], soak_minutes=0,
                                     why='lock_pingpong failed')
    elif case == 'missing':
        par = params(kernel='7.0.99-1-pve')
    elif case == 'not_ready':
        env.c.kstate['node2']['noinitrd'] = {CANDIDATE}
    elif case == 'one_time':
        env.c.kstate['node2']['nextpin'] = OLD
    elif case == 'other_out':
        env.mgr.nodes_in_maintenance['node3'] = object()
    elif case == 'maintenance':
        env.mgr.nodes_in_maintenance['node2'] = object()
    elif case == 'member_down':
        n = env.c.nodes['node3']
        n.mounts.clear()
        n.online = False
        n.units['o2cb.service'][1] = 'inactive'
    elif case == 'job':
        ocfs2_state.start_job(CID, 'fast-clone', 'clone:ocfsdata', 'elsewhere:1', 300, domain=N.CLUSTER)
    elif case == 'stranger':
        par = params(node='node9')
    elif case == 'unknown':
        # a GRUB entry by number: which kernel that is cannot be told
        par = params(kernel=None)
        env.c.kstate['node2']['grub'] = '2'
    elif case == 'admin_pin':
        # a failed check would keep a pin there, which then looked like PegaProx's
        env.c.kstate['node2']['pin'] = OLD
    elif case == 'other_pin':
        # PegaProx noted a pin of another kernel there: this one is not it
        env.c.kstate['node2']['pin'] = OLD
        ocfs2_state.put_kernel_pin(CID, 'node2', kernel='6.17.2-1-pve', reason='guard', held=CANDIDATE)
    elif case == 'no_target':
        env.mgr.maintenance_capacity_preview.side_effect = lambda node, threshold=90.0: {
            'ok': False, 'reason': 'no_target_nodes', 'guest_count': 1, 'headroom_sufficient': False}
    got = refusals(plan(env, 'kernel-qualify', par))
    assert code in got, got


def test_a_check_plan_read_again_under_its_own_claim_does_not_refuse_itself(env):
    p = plan(env, 'kernel-qualify', params())
    run = J.Run(CID, 'kernel-qualify', domain=N.CLUSTER, digest=p.digest(), user='root')
    run.start()
    again = FL.make_plan('kernel-qualify', CID, env.mgr, params(), job_id=run.id)
    assert again.ok and again.digest() == p.digest()
    # read by anyone else, that running job is one more job on the domain
    assert 'kq_job_running' in refusals(FL.make_plan('kernel-qualify', CID, env.mgr, params()))


# --- the run that passes ---------------------------------------------------------------------

def test_the_permanent_pin_comes_before_the_one_time_pin_and_both_before_the_reboot(env):
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'done', row
    seq = KQ.kinds(env, 'node2')
    pin = seq.index('kernel:pin')
    assert seq.index('maintenance:enter') < seq.index('units:leave-hold') < seq.index('unmount:ocfsdata') \
        < seq.index('units:o2cb-stop') < pin < seq.index('reboot')
    doc = next(c[2] for c in env.c.calls if c[1] == 'kernel:pin')
    assert (doc['RUNNING'], doc['NEXT']) == (OLD, CANDIDATE)


def test_a_kernel_that_passes_is_tested_here_and_the_node_comes_back_as_it_was(env):
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'done', row
    st = env.c.kstate['node2']
    assert st['running'] == CANDIDATE and (st['pin'], st['nextpin']) == ('-', '-')
    entry = ocfs2_state.list_kernel_checks(CID)
    assert [(e['kernel'], e['node'], e['result'], e['soak_minutes']) for e in entry] == [(CANDIDATE, 'node2', 'ok',
                                                                                          15)]
    assert entry[0]['checks'] == list(ocfs2_state.KQ_CHECKS)
    run = ocfs2_state.get_kernel_run(row['id'])
    assert run['result'] == 'tested' and run['step'] == 'done' and run['out'] == 'no' and run['pinned'] is None
    assert all(c['ok'] is True for c in run['checks'])
    seq = KQ.kinds(env, 'node2')
    assert seq[-2:] == ['kernel:unpin', 'maintenance:exit:checked']
    unpin = [c[2] for c in env.c.calls if c[1] == 'kernel:unpin'][-1]
    assert (unpin['BEFORE'], unpin['EXPECT']) == ('-', OLD)
    # the guest that ran there goes back, for real
    assert env.moved == [(101, 'node2', False)]
    assert env.c.scratch == {}
    # the evacuation's own leave stood back for the check
    assert env.left['node2']['state'] == 'skipped' and env.left['node2']['job_id'] == row['id']


def test_refused_reads_of_a_deleted_inode_pass_the_kernel_log_as_a_note(env):
    # the orphan scan of kernels from 6.19 on logs them every quarter of an hour or so
    env.c.kq_orphans = 2
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'done', row
    (km,) = [c for c in ocfs2_state.get_kernel_run(row['id'])['checks'] if c['name'] == 'kmsg']
    assert km['ok'] is True and '2 refused read(s) of a deleted inode' in km['detail']


def test_a_pin_the_node_had_is_put_back_after_a_pass(env):
    # the guard's pin, noted as PegaProx's: back afterwards, and so is its note
    env.c.kstate['node2']['pin'] = OLD
    ocfs2_state.put_kernel_pin(CID, 'node2', kernel=OLD, reason='guard', held=CANDIDATE)
    row = run_job(env, 'kernel-qualify', params(return_guests=False))
    assert row['state'] == 'done' and env.c.kstate['node2']['pin'] == OLD
    pin = ocfs2_state.list_kernel_pins(CID)['node2']
    assert (pin['kernel'], pin['reason'], pin['held']) == (OLD, 'guard', CANDIDATE)
    assert env.moved == []


def test_the_reboot_gate_passes_a_kernel_tested_on_this_cluster_only(env):
    from pegaprox.core import ocfs2_kernels
    run_job(env, 'kernel-qualify', params())
    mine = ocfs2_state.kernel_entries(CID)
    assert ocfs2_kernels.status(CANDIDATE, mine, CID)['state'] == 'tested'
    assert ocfs2_kernels.status(CANDIDATE, mine, CID)['source'] == 'cluster'
    assert ocfs2_kernels.status(CANDIDATE, mine, 'other-cluster')['state'] == 'untested'
    assert ocfs2_kernels.status(CANDIDATE, mine)['state'] == 'untested'


# --- failures --------------------------------------------------------------------------------

@pytest.mark.parametrize('check,how', [
    ('modules', lambda c: c.kq_unloaded.add('ocfs2_dlm')),
    ('cross_io', lambda c: c.kq_stale.add('node1')),
    ('lock_pingpong', lambda c: c.fail.__setitem__(('node1', 'kq:pingpong'), 'mv: Input/output error')),
    ('reflink', lambda c: c.fail.__setitem__(('node2', 'kq:reflink'), 'cp: Operation not supported')),
    ('punch_hole', lambda c: c.fail.__setitem__(('node2', 'kq:punch'), 'fallocate: Operation not supported')),
    ('kmsg', lambda c: c.kq_kmsg.append('(o2net,1234,0):o2net_connect_expired:ERROR: no connection')),
])
def test_a_check_that_fails_after_userspace_rates_bad_and_the_node_returns_pinned(env, check, how):
    how(env.c)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and f'{check} failed' in row['error'], row
    assert f'pinned to it' in row['error']
    entry = ocfs2_state.list_kernel_checks(CID)[0]
    assert (entry['kernel'], entry['result']) == (CANDIDATE, 'bad') and check not in entry['checks']
    st = env.c.kstate['node2']
    # back on the pinned kernel, the pin kept
    assert st['running'] == OLD and st['pin'] == OLD and st['nextpin'] == '-'
    pin = ocfs2_state.list_kernel_pins(CID)['node2']
    assert (pin['kernel'], pin['reason'], pin['held']) == (OLD, 'failed', CANDIDATE)
    run = ocfs2_state.get_kernel_run(row['id'])
    assert run['result'] == 'bad' and run['pinned'] == {'kernel': OLD,
                                                        'reason': f'pinned to {OLD} because {CANDIDATE} failed {check}'}
    seq = KQ.kinds(env, 'node2')
    second = [i for i, k in enumerate(seq) if k == 'reboot'][1]
    assert 'units:o2cb-stop' in seq[:second] and seq.count('reboot') == 2
    assert seq[-1] == 'maintenance:exit:checked'
    assert 'kernel:unpin' not in seq
    # the scratch files went on this way out too
    assert env.c.scratch == {}
    assert env.moved == []


def test_a_soak_that_sees_a_heartbeat_stall_fails_the_kernel(env, monkeypatch):
    from pegaprox.core import ocfs2_eval
    real = ocfs2_eval.health

    def stalled(target, probes, **kw):
        got = real(target, probes, **kw)
        got['items'].append(ocfs2_eval.item('heartbeat_write_hung', 'critical', 'node2: writes pending 40 s',
                                            node='node2'))
        return got
    monkeypatch.setattr(ocfs2_eval, 'health', stalled)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'soak failed: node2: writes pending 40 s' in row['error']
    assert ocfs2_state.list_kernel_checks(CID)[0]['result'] == 'bad'


def test_a_soak_ignores_what_concerns_other_nodes_or_is_no_stall(env, monkeypatch):
    from pegaprox.core import ocfs2_eval
    real = ocfs2_eval.health

    def elsewhere(target, probes, **kw):
        got = real(target, probes, **kw)
        got['items'] += [ocfs2_eval.item('heartbeat_write_hung', 'critical', 'node3 slow', node='node3'),
                         ocfs2_eval.item('heartbeat_write_slow', 'warning', 'node2 slowish', node='node2')]
        return got
    monkeypatch.setattr(ocfs2_eval, 'health', elsewhere)
    assert run_job(env, 'kernel-qualify', params())['state'] == 'done'


def test_a_node_that_does_not_come_back_is_left_alone_with_the_way_out(env):
    env.c.dies.add('node2')
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'did not come back within 20 minutes' in row['error']
    assert 'Advanced options' in row['error']
    run = ocfs2_state.get_kernel_run(row['id'])
    assert run['step'] == 'not_back' and run['result'] == ''
    seq = KQ.kinds(env, 'node2')
    # nothing after the reboot: no exit, no unpin, no entry
    assert seq[-1] == 'reboot' and not ocfs2_state.list_kernel_checks(CID)
    assert 'node2' in env.mgr.nodes_in_maintenance


def test_a_node_back_on_another_kernel_ends_the_check_without_an_entry(env):
    env.c.boots_other['node2'] = OLD
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and row['error'].startswith('did_not_boot')
    assert not ocfs2_state.list_kernel_checks(CID)
    st = env.c.kstate['node2']
    assert (st['pin'], st['nextpin']) == ('-', '-')
    assert KQ.kinds(env, 'node2')[-1] == 'maintenance:exit:checked'


def test_pins_that_do_not_read_back_stop_before_any_reboot(env):
    env.c.fail[('node2', 'kernel:readback')] = 'once'
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and "GRUB's default" in row['error'] and 'pins are back' in row['error']
    seq = KQ.kinds(env, 'node2')
    assert 'reboot' not in seq
    # taken back: into the domain again and out of maintenance
    assert seq[-1] == 'maintenance:exit:checked' and 'units:o2cb-dropin-restore' in seq
    assert 'ocfsdata' in env.c.nodes['node2'].mounts
    assert (env.c.kstate['node2']['pin'], env.c.kstate['node2']['nextpin']) == ('-', '-')


def test_guests_that_do_not_move_stop_the_check_before_the_node_is_touched(env):
    env.stuck = [{'vmid': 101, 'name': 'web', 'error': 'no target'}]
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'did not move' in row['error']
    seq = KQ.kinds(env, 'node2')
    # the plan read the kernel list; the job touched nothing on the node
    assert seq[seq.index('maintenance:enter'):] == ['maintenance:enter', 'maintenance:exit:checked']


def test_the_running_kernel_that_fails_is_not_pinned_and_not_rebooted_twice(env):
    env.c.fail[('node1', 'kq:reflink')] = 'cp: Operation not supported'
    row = run_job(env, 'kernel-qualify', params(node='node1', kernel=None))
    assert row['state'] == 'failed' and 'reflink failed' in row['error']
    seq = KQ.kinds(env, 'node1')
    assert seq.count('reboot') == 1 and seq[-2:] == ['kernel:unpin', 'maintenance:exit:checked']
    doc = next(c[2] for c in env.c.calls if c[1] == 'kernel:pin')
    assert 'NEXT' not in doc
    assert not ocfs2_state.list_kernel_pins(CID)
    assert env.c.kstate['node1']['pin'] == '-'


def test_a_node_that_does_not_get_back_into_its_domain_stays_in_maintenance(env):
    env.c.fail[('node2', 'kernel:readback')] = 'once'
    # the way back fails at the mount: HA must not send guests to a node without its datastores
    env.c.fail[('node2', 'mount:ocfsdata')] = 'mount: wrong fs type'
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'rollback incomplete' in row['error'], row
    assert 'maintenance:exit:checked' not in KQ.kinds(env, 'node2')
    assert 'node2' in env.mgr.nodes_in_maintenance
