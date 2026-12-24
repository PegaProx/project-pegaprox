"""The gates a node of an OCFS2 domain passes before maintenance and before a reboot
(core/ocfs2_maint.py maintenance_refusal, reboot_refusal; api/vms.py).

Maintenance: no second node of the domain out (in PegaProx maintenance, or holding the marker
with nothing mounted), two other healthy members, every other member readable, no OCFS2 job
on the domain, no fsck on the node. A domain below three nodes goes only with the node name
typed. The gate only reads, so it holds with OCFS2 changes off as well. A node in no domain
is not looked at. From its gate until it is registered a node holds its domain (entering):
a request for another node of the domain meanwhile is refused as a second one, and the hold
ends with the block, whichever way it ends.

Reboot: the same, then a change of the domain left half way, a region LUN without two active
paths, what the node boots next (its initrd and modules, on the tested list, a canary that is
well), and its mounts: left now, a busy one holds unless accepted.

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, FakeShell, db_domain, make_env
from pegaprox.core import ocfs2_jobs as J, ocfs2_maint as M, ocfs2_state

SID = 'ocfsdata'
NEXT = '7.0.14-26-pve'      # the newest vmlinuz of the made-up nodes, what they boot next


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    e.pve.data['/cluster/resources?type=vm'] = []
    e.mgr.nodes_in_maintenance = {}
    e.mgr._maint_exit_held = {}
    real = FakeShell._mount

    def mount(self, doc):
        # the read-only users action of the mount step, which the shared fake does not know
        if doc['ACTION'] != 'users':
            return real(self, doc)
        sid = doc['STOREID']
        self.c.calls.append((self.node, f'users:{sid}', None))
        if sid not in self.n.mounts:
            return self._frame('mount', [f'unmounted {sid} already'])
        if sid in self.n.busy:
            return self._frame('mount', ['user 4711 root F.... kvm', f'inuse {sid}'])
        return self._frame('mount', [f'idle {sid}'])
    monkeypatch.setattr(FakeShell, '_mount', mount)
    return e


def _code(v):
    return (v or {}).get('code')


# --- maintenance -------------------------------------------------------------------------

def test_a_healthy_three_node_domain_spares_one(env):
    assert M.maintenance_refusal(env.mgr, 'node2') is None


def test_a_node_in_no_domain_is_not_looked_at(env):
    assert M.maintenance_refusal(env.mgr, 'node9') is None
    assert env.c.calls == []


def test_a_second_node_in_maintenance_refuses(env):
    env.mgr.nodes_in_maintenance = {'node3': object()}
    v = M.maintenance_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_second_node' and 'node3' in v['message']


def test_a_second_node_out_of_the_domain_refuses(env):
    n = env.c.nodes['node3']
    n.maint_marker = 1764590000
    n.mounts.pop(SID)
    assert _code(M.maintenance_refusal(env.mgr, 'node2')) == 'ocfs2_second_node'


def test_fewer_than_two_other_healthy_members_refuse(env):
    env.c.nodes['node3'].mounts.pop(SID)
    v = M.maintenance_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_domain_degraded' and 'node3 degraded' in v['message']


def test_a_member_that_cannot_be_read_refuses(env):
    env.c.fail[('node3', 'login')] = 'no route to host'
    assert _code(M.maintenance_refusal(env.mgr, 'node2')) == 'ocfs2_unreadable'


def test_a_running_job_on_the_domain_refuses(env):
    run = J.Run(CID, 'scripts-update', domain=N.CLUSTER, user='root')
    run.start()
    try:
        assert _code(M.maintenance_refusal(env.mgr, 'node2')) == 'ocfs2_job_running'
    finally:
        run.finish('done')


def test_a_fsck_on_the_node_refuses(env):
    env.c.nodes['node2'].fsck_units[SID] = 'active'
    assert _code(M.maintenance_refusal(env.mgr, 'node2')) == 'ocfs2_fsck_running'


def test_the_gate_reads_only_and_holds_with_ocfs2_changes_off(env):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    env.mgr.nodes_in_maintenance = {'node3': object()}
    assert _code(M.maintenance_refusal(env.mgr, 'node2')) == 'ocfs2_second_node'
    assert {c[1] for c in env.c.calls} == {'probe-health'}


def _two_nodes(monkeypatch):
    real = ocfs2_state.list_domains

    def listed(cid):
        out = real(cid)
        for d in out:
            d['nodes'] = [n for n in d['nodes'] if n['node'] != 'node3']
        return out
    monkeypatch.setattr(ocfs2_state, 'list_domains', listed)


def test_a_domain_below_three_nodes_goes_only_with_the_node_typed(env, monkeypatch):
    _two_nodes(monkeypatch)
    v = M.maintenance_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_domain_small' and v['acceptable'] and v['typed'] == 'node2'
    assert M.maintenance_refusal(env.mgr, 'node2', accepted=('ocfs2_domain_small',)) is None


def test_a_node_on_its_way_into_maintenance_counts_as_out_for_the_others(env):
    with M.entering(env.mgr, 'node2') as refused:
        assert refused is None
        with M.entering(env.mgr, 'node3') as second:
            assert _code(second) == 'ocfs2_second_node' and 'node2 of the OCFS2 domain' in second['message']
        v = M.maintenance_refusal(env.mgr, 'node3')
        assert _code(v) == 'ocfs2_second_node' and 'node2' in v['message']
        # a second request for the same node goes on, and its end does not end the first one's hold
        with M.entering(env.mgr, 'node2') as again:
            assert again is None
        assert _code(M.maintenance_refusal(env.mgr, 'node3')) == 'ocfs2_second_node'
    assert M.maintenance_refusal(env.mgr, 'node3') is None
    # a block that raises lets go too
    with pytest.raises(RuntimeError):
        with M.entering(env.mgr, 'node3') as refused:
            assert refused is None
            raise RuntimeError('the entry broke off')
    assert M.maintenance_refusal(env.mgr, 'node2') is None and M._entering == {}


def test_a_node_another_request_took_in_meanwhile_is_refused_without_a_probe(env):
    env.mgr.nodes_in_maintenance = {'node3': object()}
    with M.entering(env.mgr, 'node2') as second:
        assert _code(second) == 'ocfs2_second_node' and 'node3' in second['message']
    assert env.c.calls == [] and M._entering == {}
    # a node in no domain holds nothing
    with M.entering(env.mgr, 'node9') as refused:
        assert refused is None and M._entering == {}


def test_an_even_count_left_behind_is_said(env):
    assert M.maintenance_warnings(env.mgr, 'node2')
    assert 'even number' in M.maintenance_warnings(env.mgr, 'node2')[0]


# --- the route ---------------------------------------------------------------------------

@pytest.fixture
def route(env, api, seed):
    api.set_manager(CID, env.mgr)
    env.mgr.enter_maintenance_mode.return_value.to_dict.return_value = {'status': 'evacuating'}
    return api.as_user(seed.user('root', role='admin'))


def test_the_route_answers_409_and_enters_nothing(env, route):
    env.mgr.nodes_in_maintenance = {'node3': object()}
    r = route.put(f'/api/clusters/{CID}/nodes/node2/maintenance', json={'enable': True})
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_MAINTENANCE_REFUSED'
    assert r.get_json()['reason'] == 'ocfs2_second_node'
    env.mgr.enter_maintenance_mode.assert_not_called()


def test_the_route_takes_a_small_domain_with_the_node_name(env, route, monkeypatch):
    _two_nodes(monkeypatch)
    r = route.put(f'/api/clusters/{CID}/nodes/node2/maintenance', json={'enable': True})
    assert r.status_code == 409 and r.get_json()['typed'] == 'node2'
    r = route.put(f'/api/clusters/{CID}/nodes/node2/maintenance', json={'enable': True, 'accept_small_domain': 'node1'})
    assert r.status_code == 409
    r = route.put(f'/api/clusters/{CID}/nodes/node2/maintenance', json={'enable': True, 'accept_small_domain': 'node2'})
    assert r.status_code == 200, r.get_json()
    env.mgr.enter_maintenance_mode.assert_called_once()
    # as a list of one, the way the typed confirmations go
    r = route.put(f'/api/clusters/{CID}/nodes/node2/maintenance', json={'enable': True, 'accept_small_domain': ['node2']})
    assert r.status_code == 200, r.get_json()


def test_a_request_for_another_node_while_one_enters_is_refused(env, route):
    said = []

    def enter(node, **kw):
        if node == 'node2':
            # node3 is asked for while node2 is on its way in, before the manager has it
            r = route.put(f'/api/clusters/{CID}/nodes/node3/maintenance', json={'enable': True})
            said.append((r.status_code, r.get_json().get('reason')))
        env.mgr.nodes_in_maintenance[node] = object()
        return env.mgr.enter_maintenance_mode.return_value
    env.mgr.enter_maintenance_mode.side_effect = enter
    r = route.put(f'/api/clusters/{CID}/nodes/node2/maintenance', json={'enable': True})
    assert r.status_code == 200, r.get_json()
    assert said == [(409, 'ocfs2_second_node')] and list(env.mgr.nodes_in_maintenance) == ['node2']
    assert M._entering == {}


def test_a_refused_gate_holds_nothing(env, route):
    env.c.nodes['node3'].mounts.pop(SID)
    r = route.put(f'/api/clusters/{CID}/nodes/node2/maintenance', json={'enable': True})
    assert r.status_code == 409 and r.get_json()['reason'] == 'ocfs2_domain_degraded'
    assert M._entering == {}
    env.mgr.enter_maintenance_mode.assert_not_called()


# --- reboot ------------------------------------------------------------------------------

def _tested(kernel=NEXT):
    ocfs2_state.add_kernel(kernel, 'ran here', 'root')


def test_a_node_that_may_reboot_leaves_its_domain_on_the_way(env):
    _tested()
    assert M.reboot_refusal(env.mgr, 'node2') is None
    assert env.c.nodes['node2'].maint_marker and SID not in env.c.nodes['node2'].mounts


def test_an_untested_kernel_holds_and_says_how_to_go_on(env):
    v = M.reboot_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_kernel_untested' and v['kernel'] == NEXT
    assert 'mark' in v['message'] and 'proxmox-boot-tool kernel pin' in v['message']
    # nothing was left: the kernel decides first
    assert SID in env.c.nodes['node2'].mounts


def _probes(monkeypatch, change):
    real = M.members

    def members(mgr, d):
        states, probes = real(mgr, d)
        change(probes)
        return {n: M.member_state(d, probes.get(n)) for n in states}, probes
    monkeypatch.setattr(M, 'members', members)


def test_a_kernel_without_the_ocfs2_modules_holds(env, monkeypatch):
    _tested()
    _probes(monkeypatch, lambda p: p['node2']['boot']['kernels'][NEXT].update(missing=['ocfs2_dlm']))
    v = M.reboot_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_kernel_not_ready' and 'ocfs2_dlm' in v['message']


def test_a_canary_that_is_not_well_holds(env, monkeypatch):
    _tested()
    env.c.fail[('node1', 'probe')] = 'odirect failed'
    v = M.reboot_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_kernel_canary_failed' and 'node1' in v['message']


def test_the_canaries_are_probed_side_by_side(env, monkeypatch):
    from pegaprox.core import nodejobs
    _tested()
    # node3 runs what node2 boots next as well: both are canaries now
    _probes(monkeypatch, lambda p: p['node3']['boot'].update(running=NEXT))
    logins = []
    real = nodejobs.open_shells

    def open_shells(mgr, nodes, opener=None):
        logins.append(sorted(nodes))
        return real(mgr, nodes, opener=opener)
    monkeypatch.setattr(nodejobs, 'open_shells', open_shells)
    assert M.reboot_refusal(env.mgr, 'node2') is None
    assert ['node1', 'node3'] in logins
    probed = sorted(n for n, what, _x in env.c.calls if what == 'probe')
    assert probed == ['node1', 'node3']


def test_a_region_lun_without_two_paths_holds(env, monkeypatch):
    _tested()

    def one_path(p):
        dev = next(x for x in p['node2']['multipath']['devices'] if x['wwid'] == N.HB[1])
        dev['active_paths'] = 1
    _probes(monkeypatch, one_path)
    v = M.reboot_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_region_lun_missing' and N.HB[1] in v['message']


def test_a_change_of_the_domain_left_half_way_holds(env):
    _tested()
    d = ocfs2_state.list_domains(CID)[0]
    assert ocfs2_state.set_pending(d['name'], CID, {'kind': 'add', 'node': 'node4', 'number': 4, 'ip': '192.0.2.14',
                                                    'job_id': '0123456789abcdef', 'at': '2026-12-01T10:00:00+00:00',
                                                    'old_generation': d['generation'], 'new_generation': 'a' * 64})
    assert _code(M.reboot_refusal(env.mgr, 'node2')) == 'ocfs2_domain_unsound'


def test_a_busy_mount_holds_unless_accepted(env):
    _tested()
    env.c.nodes['node2'].busy.add(SID)
    v = M.reboot_refusal(env.mgr, 'node2')
    assert _code(v) == 'ocfs2_busy' and v['acceptable'] and 'kvm' in v['message']
    assert M.reboot_refusal(env.mgr, 'node2', accepted=('ocfs2_busy',)) is None


def test_with_changes_off_a_mount_is_only_asked_who_holds_it(env):
    _tested()
    ocfs2_state.save_switch('ocfs2_enabled', False)
    assert M.reboot_refusal(env.mgr, 'node2') is None
    assert SID in env.c.nodes['node2'].mounts and [c for c in env.c.calls if c[1].startswith('users:')]
    env.c.nodes['node2'].busy.add(SID)
    assert _code(M.reboot_refusal(env.mgr, 'node2')) == 'ocfs2_busy'
    assert not [c for c in env.c.calls if c[1].startswith(('unmount', 'units'))]


def test_a_second_node_out_holds_the_reboot_too(env):
    _tested()
    env.mgr.nodes_in_maintenance = {'node2': object(), 'node3': object()}
    assert _code(M.reboot_refusal(env.mgr, 'node2')) == 'ocfs2_second_node'


def test_the_reboot_route_answers_409(env, route):
    env.mgr.nodes_in_maintenance = {'node2': type('T', (), {'status': 'completed'})()}
    r = route.post(f'/api/clusters/{CID}/nodes/node2/action/reboot', json={})
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_REBOOT_HELD'
    assert r.get_json()['reason'] == 'ocfs2_kernel_untested'
    env.mgr._ssh_connect.assert_not_called()


def test_the_update_task_passes_only_what_the_run_accepted_for_its_node(env, monkeypatch):
    from pegaprox.core.manager import PegaProxManager
    seen = []
    monkeypatch.setattr(M, 'reboot_refusal', lambda mgr, node, accepted=(): seen.append(sorted(accepted)))
    m = PegaProxManager.__new__(PegaProxManager)
    m.logger = env.mgr.logger
    m._rolling_update = {'status': 'running', 'ocfs2_risk_accepted': ['node2:ocfs2_busy', 'node3:ocfs2_busy']}
    m._ocfs2_reboot_gate('node2')
    m._rolling_update = {'status': 'completed', 'ocfs2_risk_accepted': ['node2:ocfs2_busy']}
    m._ocfs2_reboot_gate('node2')
    assert seen == [['ocfs2_busy'], []]


def test_a_held_reboot_sends_no_shutdown_and_keeps_maintenance():
    import inspect
    from pegaprox.core.manager import PegaProxManager
    src = inspect.getsource(PegaProxManager._perform_node_update)
    assert 'if needrestart_validated and not task.reboot_held:' in src
    assert "and not getattr(task, 'reboot_held', None):" in \
        src.split('Auto-exit maintenance mode')[1].split('exit_maintenance_mode')[0]


@pytest.fixture(autouse=True)
def _listed_nodes(monkeypatch):
    """The maintenance route takes a node the cluster's node list holds, and asks for it first."""
    import pegaprox.api.vms as vms_api
    monkeypatch.setattr(vms_api, '_cluster_node_names', lambda mgr: ['node1', 'node2', 'node3'])
