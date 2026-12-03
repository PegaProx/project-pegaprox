"""The dead time of a domain changes later only while the domain runs on no node
(core/ocfs2_deadtime.py, op dead-time, POST .../ocfs2/domain/dead-time).

o2net puts the heartbeat timeout into its handshake and drops a node whose timeout differs,
and the kernel takes a new threshold only while no region heartbeats. The job takes the
domain down itself (core/ocfs2_window.py): the maintenance marker on every node, the
datastores unmounted, o2cb stopped. A guest that runs on the datastores, one HA would
start, a node out for maintenance, a cluster.conf of its own or no answer refuses the plan.
The job checks every node again, writes /etc/default/o2cb and domain.conf with the new
threshold, reads back what each node runs, keeps the row and brings the domain back. A node
that came up meanwhile with the old threshold puts the old files back everywhere; one that
came up with the new one is fine. Fast asks the same as at create time.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_deadtime as DT, ocfs2_files as F, ocfs2_flows as FL, ocfs2_state
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

BASE = f'/api/clusters/{CID}/ocfs2'
PASSWORD = 'C0rrect-horse-battery'


def down(c, *nodes):
    """o2cb stopped on these nodes (all by default): nothing mounted, nothing in configfs."""
    for n in nodes or c.nodes:
        node = c.nodes[n]
        node.online, node.mounts = False, {}
        node.units['o2cb.service'] = ['enabled', 'inactive']


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return e


def codes(p):
    return {i['code'] for i in p.refusals}


def test_a_domain_that_runs_goes_down_for_the_change_and_comes_back_with_it(env):
    env.c.retry_fires = True
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    assert p.ok, p.public()['refusals']
    assert p.ctx['window'] == {'mounted': {n: ['ocfsdata'] for n in env.c.nodes}, 'running': sorted(env.c.nodes)}
    assert [s['id'] for s in p.public()['steps']] == ['hold', 'unmount', 'o2cb-stop', 'verify', 'files', 'check',
                                                      'database', 'o2cb-start', 'release', 'mount']
    held = []

    def look(node, script):
        # whenever the files go out, every node holds the marker: neither the retry timer nor a
        # mount unit brings the domain up with half of a change
        if script == F.installer_script():
            held.append((node, env.c.nodes[node].maint_marker is not None, env.c.nodes[node].online,
                         dict(env.c.nodes[node].mounts)))
    env.c.on_call = look
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'done', row
    assert sorted(held) == [(n, True, False, {}) for n in sorted(env.c.nodes)]
    d = ocfs2_state.list_domains(CID)[0]
    assert (d['threshold'], d['dead_time'], d['dead_time_basis']) == (31, 'standard', '')
    for name, node in env.c.nodes.items():
        assert node.online and node.threshold() == 31 and node.maint_marker is None, name
        assert node.mounts == {'ocfsdata': N.DATA} and F.sha256(node.configfs_text()) in node.files[F.DOMAIN_CONF]
    assert [c[1] for c in env.c.calls if c[0] == 'node1' and c[1] != 'probe-health'] == [
        'units:leave-hold', 'unmount:ocfsdata', 'units:o2cb-stop', 'verify', 'install', 'verify', 'verify',
        'units:o2cb-dropin-restore', 'units:restart:pegaprox-ocfs2-san.service', 'units:start:o2cb.service', 'verify',
        'units:leave-release', 'mount:ocfsdata', 'probe']


def test_a_running_guest_or_one_ha_would_start_refuses_the_plan(env):
    O.guests(env, {101: {'status': 'running'}, 102: {'status': 'stopped'}})
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    item = next(i for i in p.refusals if i['code'] == 'window_guests_running')
    assert 'Guest(s) 101 ' in item['message']
    O.guests(env, {101: {'status': 'stopped'}, 102: {'status': 'stopped'}})
    env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:102'}, {'sid': 'vm:101', 'state': 'stopped'}]
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    assert codes(p) == {'window_ha_started'} and 'guest(s) 102 ' in p.refusals[0]['message']
    env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:102', 'state': 'ignored'}]
    assert plan(env, 'dead-time', {'dead_time': 'standard'}).ok


def test_a_node_in_maintenance_or_a_storage_without_is_mountpoint_refuses_the_plan(env):
    env.c.nodes['node2'].maint_marker = 1700000000
    assert 'window_node_in_maintenance' in codes(plan(env, 'dead-time', {'dead_time': 'standard'}))
    env.c.nodes['node2'].maint_marker = None
    next(e for e in env.pve.data['/storage'] if e['storage'] == 'ocfsdata').pop('is_mountpoint', None)
    assert 'window_storage_not_mountpoint' in codes(plan(env, 'dead-time', {'dead_time': 'standard'}))


def test_a_node_that_came_up_by_itself_is_not_started_again(env):
    # the domain ran; node2 reboots after the new files landed and comes up with them
    _comes_up(env, False)
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'done', row
    assert {n: (node.online, node.threshold(), bool(node.mounts)) for n, node in env.c.nodes.items()} == \
        {n: (True, 31, True) for n in env.c.nodes}
    # a restart of its SAN unit would take o2cb down with it: it is held against the domain only
    assert not [c for c in env.c.calls if c[0] == 'node2' and c[1].startswith('units:restart')]


def test_after_the_row_is_kept_a_node_that_does_not_come_back_makes_the_job_partial(env):
    # node2 does not start o2cb again, node3 does not mount: the new dead time stays, nothing is
    # taken back, and every node loses the marker so its retry timer goes on
    env.c.fail[('node2', 'units:start:o2cb.service')] = 'o2cb did not come up'
    env.c.fail[('node3', 'mount:ocfsdata')] = 'busy'
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'partial', row
    assert 'o2cb did not start on node2' in row['error'] and 'ocfsdata did not mount on node3' in row['error']
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 31
    assert {n: node.maint_marker for n, node in env.c.nodes.items()} == {n: None for n in env.c.nodes}
    assert {n: bool(node.mounts) for n, node in env.c.nodes.items()} == {'node1': True, 'node2': False, 'node3': False}
    assert {node.threshold() for node in env.c.nodes.values()} == {31}


def test_an_o2cb_that_does_not_stop_brings_the_domain_back_as_it_was(env):
    before = {n: dict(node.files) for n, node in env.c.nodes.items()}
    env.c.fail[('node2', 'units:o2cb-stop')] = 'o2cb did not stop (it is active); its drop-in is back'
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'failed' and 'o2cb did not stop' in row['error'] and 'rolled back' in row['error'], row
    assert not [c for c in env.c.calls if c[1] == 'install']
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 61
    for n, node in env.c.nodes.items():
        assert node.online and node.mounts == {'ocfsdata': N.DATA} and node.maint_marker is None, n
        assert node.files[F.O2CB_DEFAULTS].replace('O2CB_ENABLED=false', 'O2CB_ENABLED=true') == \
            before[n][F.O2CB_DEFAULTS], n


def test_the_standard_dead_time_follows_the_paths_while_the_domain_is_down(env):
    down(env.c)
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    assert p.ok, p.public()['refusals']
    assert (p.facts['threshold_before'], p.facts['threshold'], p.facts['dead_time']['seconds']) == (61, 31, 60)
    assert p.type_text == [] and p.public()['confirm']['password'] is True
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert (d['threshold'], d['dead_time']) == (31, 'standard')
    want = {fmt: F.domain_files(d, d['targets'], ha_maintenance=d['ha_maintenance'], held=d['held'], fmt=fmt)
            for fmt in (1, 2)}
    for name, node in env.c.nodes.items():
        assert node.threshold() == 31, name
        assert node.files[F.O2CB_DEFAULTS] == want[2][F.O2CB_DEFAULTS]
        # the mount and gate scripts compare the configfs hash in domain.conf with the new threshold
        assert node.files[F.DOMAIN_CONF] in (want[1][F.DOMAIN_CONF], want[2][F.DOMAIN_CONF])
        assert F.sha256(node.configfs_text()) in node.files[F.DOMAIN_CONF]
        assert not node.online
    assert [c[1] for c in env.c.calls if c[0] == 'node1' and c[1] in ('verify', 'install')] == \
        ['verify', 'install', 'verify']


def test_fast_on_one_array_asks_for_the_typed_acknowledgement(env):
    down(env.c)
    p = plan(env, 'dead-time', {'dead_time': 'fast'})
    assert p.ok, p.public()['refusals']
    assert (p.facts['threshold'], p.facts['dead_time']['fast_why']) == (21, 'measured')
    assert p.type_text == ['dead time 40 s']
    row = run_job(env, 'dead-time', {'dead_time': 'fast'})
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    assert (d['threshold'], d['dead_time'], d['dead_time_basis']) == (21, 'fast', 'measured')
    assert {node.threshold() for node in env.c.nodes.values()} == {21}


def test_fast_that_rested_on_the_spread_takes_the_acknowledgement_again(env):
    # the regions lost their spread: the same threshold, now on the measured paths and the admin's word
    down(env.c)
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=61, basis='spread')
    p = plan(env, 'dead-time', {'dead_time': 'fast'})
    assert p.ok and p.type_text == ['dead time 40 s'], p.public()['refusals']
    assert run_job(env, 'dead-time', {'dead_time': 'fast'})['state'] == 'done'
    assert ocfs2_state.list_domains(CID)[0]['dead_time_basis'] == 'measured'
    assert 'dead_time_unchanged' in codes(plan(env, 'dead-time', {'dead_time': 'fast'}))


def test_what_is_set_already_or_cannot_be_read_is_refused(env):
    down(env.c)
    ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=31, mode='standard', expect_threshold=61)
    assert 'dead_time_unchanged' in codes(plan(env, 'dead-time', {'dead_time': 'standard'}))
    env.c.fail[('node2', 'login')] = 'unreachable'
    p = plan(env, 'dead-time', {'dead_time': 'fast'})
    assert any(i['code'] == 'node_unreadable' and i['node'] == 'node2' for i in p.refusals)


def test_a_node_with_a_cluster_conf_of_its_own_is_refused(env):
    down(env.c)
    env.c.nodes['node3'].files[F.CLUSTER_CONF] += '\n'
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    assert any(i['code'] == 'cluster_conf_differs' and i['node'] == 'node3' for i in p.refusals)


def _comes_up(env, at_install, kernel=None):
    """node2 reboots during the job (the marker goes with /run) and o2cb comes up with the files
    it has: right before the new files land (kernel: the old threshold) or right after."""
    seen = []

    def hook(node, script):
        if node != 'node2':
            return
        if script == F.installer_script() and not seen:
            seen.append('installed')
            if at_install:
                n = env.c.nodes['node2']
                n.online, n.maint_marker, n.kernel_threshold = True, None, kernel
        elif seen == ['installed'] and not at_install:
            env.c.nodes['node2'].online, env.c.nodes['node2'].maint_marker = True, None
            seen.append('up')
    env.c.on_call = hook


def test_a_node_that_came_up_with_the_old_threshold_puts_the_old_files_back(env):
    down(env.c)
    before = {n: dict(node.files) for n, node in env.c.nodes.items()}
    _comes_up(env, True, kernel=61)
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'failed' and 'node2: came up meanwhile with the old threshold' in row['error'], row
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 61
    for n, node in env.c.nodes.items():
        assert node.files[F.O2CB_DEFAULTS] == before[n][F.O2CB_DEFAULTS], n
        # written again from the row, in the format the job writes: the hash of threshold 61
        assert node.threshold() == 61 and F.sha256(node.configfs_text()) in node.files[F.DOMAIN_CONF], n
        assert node.maint_marker is None, n


def test_a_node_that_came_up_with_the_new_threshold_is_part_of_the_change(env):
    down(env.c)
    _comes_up(env, False)
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'done', row
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 31
    assert {n: node.threshold() for n, node in env.c.nodes.items()} == {n: 31 for n in env.c.nodes}
    # the job started nothing it had not stopped: only node2 runs, as it came up by itself
    assert {n for n, node in env.c.nodes.items() if node.online} == {'node2'}


def test_a_job_that_finds_the_domain_up_writes_nothing(env):
    down(env.c)
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    env.c.nodes['node1'].mounts = {'ocfsdata': N.DATA}
    from pegaprox.core import ocfs2_jobs as J
    run = J.Run(CID, 'dead-time', domain=N.CLUSTER, digest=p.digest(), user='root')
    run.start()
    DT.run_dead_time(run, p)
    row = run.row()
    assert row['state'] == 'failed' and 'node1: an OCFS2 is mounted' in row['error']
    assert not [c for c in env.c.calls if c[1] == 'install']
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 61


@pytest.mark.parametrize('edit,why', [
    (lambda lines: [ln.replace('o2cb inactive', 'o2cb active') for ln in lines], 'o2cb.service is active'),
    (lambda lines: [ln.replace('mounts 0', 'mounts unknown') for ln in lines], 'whether an OCFS2 is mounted'),
    (lambda lines: [ln for ln in lines if not ln.startswith('file cluster.conf')] + ['file cluster.conf absent'],
     'cluster.conf is not the one of the domain'),
])
def test_a_node_that_is_not_plainly_down_stops_the_job_before_it_writes(env, edit, why):
    down(env.c)
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    env.c.verify_edit['node3'] = edit
    from pegaprox.core import ocfs2_jobs as J
    run = J.Run(CID, 'dead-time', domain=N.CLUSTER, digest=p.digest(), user='root')
    run.start()
    DT.run_dead_time(run, p)
    row = run.row()
    assert row['state'] == 'failed' and f'node3: {why}' in row['error'], row['error']
    assert not [c for c in env.c.calls if c[1] == 'install']


def _back_as_it_was(env, threshold=61):
    """Every node runs the domain with `threshold` again, its datastore mounted, no marker."""
    for n, node in env.c.nodes.items():
        assert node.online and (node.kernel_threshold or node.threshold()) == threshold, n
        assert node.mounts == {'ocfsdata': N.DATA} and node.maint_marker is None, n


@pytest.mark.parametrize('key', ['units:leave-hold', 'unmount:ocfsdata', 'units:o2cb-stop'])
def test_a_window_step_whose_answer_got_lost_is_taken_back_on_that_node_too(env, key):
    # node2 did the step, its answer never came: the rollback goes there as well
    env.c.answer_lost.add(('node2', key))
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 61
    _back_as_it_was(env)


def test_files_an_install_wrote_without_an_answer_go_back_on_that_node_too(env):
    before = {n: node.files[F.O2CB_DEFAULTS] for n, node in env.c.nodes.items()}
    env.c.answer_lost.add(('node2', 'install'))
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    for n, node in env.c.nodes.items():
        assert node.files[F.O2CB_DEFAULTS].replace('O2CB_ENABLED=false', 'O2CB_ENABLED=true') == before[n], n
    _back_as_it_was(env)


def test_a_node_up_with_the_new_threshold_goes_down_again_when_another_fails_the_check(env):
    # node2 reboots once the new files are there and comes up with them; node3 does not answer the check
    seen = []

    def hook(node, script):
        if script == F.installer_script() and node == 'node3' and not seen:
            seen.append('installed')
            env.c.fail[('node3', 'verify')] = ['no answer']
        elif node == 'node2' and seen == ['installed']:
            n = env.c.nodes['node2']
            n.online, n.maint_marker, n.kernel_threshold = True, None, 31
            seen.append('up')
    env.c.on_call = hook
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert seen == ['installed', 'up']
    assert row['state'] == 'failed' and 'node3: no answer' in row['error'] and 'rolled back' in row['error'], row
    # one threshold on every node, the old one: o2net drops a node whose timeout differs
    _back_as_it_was(env)
    assert len({F.sha256(node.configfs_text()) for node in env.c.nodes.values()}) == 1


def test_the_check_reads_no_node_once_the_job_may_not_write(env, monkeypatch):
    from pegaprox.core import ocfs2_jobs as J
    off, real = [], J.write_refusal
    monkeypatch.setattr(J, 'write_refusal', lambda: J.Refused(J.SWITCHED_OFF, 403, 'switched_off') if off else real())

    def hook(node, script):
        if script == F.installer_script():
            off.append(node)
    env.c.on_call = hook
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    assert [s['step'] for s in row['steps'] if s['state'] == 'failed'][0] == 'check'
    # between the new files and the old ones going back, no node was read
    installs = [k for k, c in enumerate(env.c.calls) if c[1] == 'install']
    assert len(installs) == 6
    assert [c for c in env.c.calls[installs[0]:installs[3]] if c[1] == 'verify'] == []


def test_once_the_row_is_kept_the_domain_comes_back_although_the_job_may_not_write(env, monkeypatch):
    # the switch goes off right after the database step: the domain is not left down with
    # every marker held, the job brings it back and says why it went on
    from pegaprox.core import ocfs2_jobs as J
    off, real, keep = [], J.write_refusal, ocfs2_state.set_dead_time
    monkeypatch.setattr(J, 'write_refusal', lambda: J.Refused(J.SWITCHED_OFF, 403, 'switched_off') if off else real())

    def kept(*a, **kw):
        got = keep(*a, **kw)
        off.append(True)
        return got
    monkeypatch.setattr(ocfs2_state, 'set_dead_time', kept)
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    assert row['state'] == 'done', row
    _back_as_it_was(env, 31)
    said = [s for s in row['steps'] if s['state'] == 'failed']
    assert len(said) == 1 and said[0]['step'] == 'o2cb-start' and 'goes on' in said[0]['message']


def test_once_the_row_is_kept_a_lost_lease_ends_the_job_partial_naming_what_is_down(env, monkeypatch):
    from pegaprox.core import ocfs2_jobs as J
    keep = ocfs2_state.set_dead_time
    runs = []
    real_start = J.Run.start

    def start(self):
        runs.append(self)
        return real_start(self)
    monkeypatch.setattr(J.Run, 'start', start)

    def kept(*a, **kw):
        got = keep(*a, **kw)
        runs[0].lost = True
        return got
    monkeypatch.setattr(ocfs2_state, 'set_dead_time', kept)
    row = run_job(env, 'dead-time', {'dead_time': 'standard'})
    # no command leaves without the lease: the job says what is still down instead of failing
    assert row['state'] == 'partial', row
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 31
    assert 'o2cb did not start on node1, node2, node3: ' in row['error']
    assert 'the maintenance marker stays on node1, node2, node3: ' in row['error']


def test_an_ocfs2_mounted_that_is_none_of_the_domains_datastores_refuses_the_window(env):
    # o2cb would not stop with it mounted, after every datastore went down for nothing
    env.c.formatted[N.FREE] = {'uuid': 'F' * 32, 'label': 'own', 'cluster': N.CLUSTER, 'kind': 'data', 'slots': 8}
    env.c.nodes['node2'].mounts['scratch'] = N.FREE
    p = plan(env, 'dead-time', {'dead_time': 'standard'})
    item = next(i for i in p.refusals if i['code'] == 'window_foreign_mount')
    assert item['node'] == 'node2' and '/mnt/pve/scratch' in item['message']
    del env.c.nodes['node2'].mounts['scratch']
    assert plan(env, 'dead-time', {'dead_time': 'standard'}).ok


def test_the_row_moves_only_from_the_threshold_the_job_read(env):
    with pytest.raises(ocfs2_state.Ocfs2StateError):
        ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='fast', expect_threshold=31)
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 61
    with pytest.raises(ocfs2_state.Ocfs2StateError):
        ocfs2_state.set_dead_time(N.CLUSTER, CID, threshold=21, mode='quick', expect_threshold=61)
    assert ocfs2_state.set_dead_time('ppnosuchname', CID, threshold=21, mode='fast', expect_threshold=61) is False


def test_the_op_reads_its_mode_strictly():
    assert DT.params_dead_time({'dead_time': 'fast'}) == {'dead_time': 'fast'}
    for bad in ({}, {'dead_time': 'Fast'}, {'dead_time': 1}):
        with pytest.raises(FL.ParamError):
            DT.params_dead_time(bad)
    assert 'dead-time' in FL.ops() and 'dead-time' not in FL.no_password_ops()


# --- the route --------------------------------------------------------------------------------

@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    seed.tenant('acme', clusters=[CID])
    users = {'admin': seed.user('root', role='admin'),
             'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin'])}
    salt, digest = hash_password(PASSWORD)
    seed.db.save_user('root', {**seed.db.get_user('root'), 'password_salt': salt, 'password_hash': digest})
    c = Cluster(domain=True)
    env = make_env(monkeypatch, c, storages=WITH_DATASTORE)
    api.set_manager(CID, env.mgr)
    db_domain()
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env, w.c = env, c
    return w


def _wait(job_id, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        row = ocfs2_state.get_job(job_id)
        if row and row['state'] != 'running':
            return row
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


def test_the_route_takes_the_admin_role_the_password_and_the_plan(world):
    down(world.c)
    admin = world.as_['admin']
    r = world.as_['cluster_admin'].post(f'{BASE}/domain/dead-time', json={'dead_time': 'standard'})
    assert r.status_code == 403
    assert admin.post(f'{BASE}/domain/dead-time', json={'dead_time': 'slow'}).status_code == 400
    r = admin.post(f'{BASE}/domain/dead-time', json={'dead_time': 'standard'})
    assert r.status_code == 400 and r.get_json()['code'] == 'consent_required'
    p = admin.get(f'{BASE}/plan?op=dead-time&dead_time=standard').get_json()
    assert p['ok'] and p['facts']['threshold'] == 31 and p['confirm'] == {'password': True, 'type_text': []}
    r = admin.post(f'{BASE}/domain/dead-time', json={'dead_time': 'standard', 'digest': p['digest']})
    assert r.status_code == 401
    r = admin.post(f'{BASE}/domain/dead-time', json={'dead_time': 'standard', 'digest': p['digest'],
                                                     'password': PASSWORD})
    assert r.status_code == 202, r.get_json()
    assert _wait(r.get_json()['job_id'])['state'] == 'done'
    assert ocfs2_state.list_domains(CID)[0]['threshold'] == 31


def test_the_route_refuses_while_a_guest_runs_and_without_the_acknowledgement(world):
    admin = world.as_['admin']
    O.guests(world.env, {101: {'status': 'running'}})
    p = admin.get(f'{BASE}/plan?op=dead-time&dead_time=fast').get_json()
    assert not p['ok'] and 'window_guests_running' in {x['code'] for x in p['refusals']}
    r = admin.post(f'{BASE}/domain/dead-time', json={'dead_time': 'fast', 'digest': p['digest'],
                                                     'password': PASSWORD})
    # the job reads the plan again under the claim and ends on its refusals
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == '; '.join(x['message'] for x in p['refusals'][:3])
    O.guests(world.env, {101: {'status': 'stopped'}})
    down(world.c)
    p = admin.get(f'{BASE}/plan?op=dead-time&dead_time=fast').get_json()
    assert p['ok'] and p['confirm']['type_text'] == ['dead time 40 s']
    r = admin.post(f'{BASE}/domain/dead-time', json={'dead_time': 'fast', 'digest': p['digest'],
                                                     'password': PASSWORD})
    assert r.status_code == 202, r.get_json()
    row = _wait(r.get_json()['job_id'])
    assert row['state'] == 'failed' and row['error'] == FL.TYPED_WRONG
    assert ocfs2_state.list_domains(CID)[0]['dead_time'] == 'standard'
    r = admin.post(f'{BASE}/domain/dead-time', json={'dead_time': 'fast', 'digest': p['digest'],
                                                     'password': PASSWORD, 'typed': ['dead time 40 s']})
    assert r.status_code == 202, r.get_json()
    assert _wait(r.get_json()['job_id'])['state'] == 'done'
    assert ocfs2_state.list_domains(CID)[0]['dead_time'] == 'fast'
