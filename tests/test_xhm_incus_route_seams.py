"""The hypervisor migration routes with an Incus side (#542, phase 4a).

/api/xhm/plan and /api/xhm/migrate take Proxmox VE and Incus both ways and Incus to Incus, of
a VM or a container (vm_type). The plan and the run of each leg come from its module
(core/xhm_incus_vm, xhm_incus_ct, xhm_incus_remote); here they are stand-ins, and these tests
pin what the routes do around them:

  - signed out is 401; a non-admin is 403 before anything of either cluster is read; an admin
    without a Caller for an Incus side writes nothing (403)
  - XCP-ng or ESXi with an Incus side stays 400 NOT_ON_INCUS, and so does a leg whose module
    has no function yet
  - each leg gets its plan and its run, the task the Callers of both sides, the user, vm_type,
    target project and member; to_dict never shows a Caller
  - one move of a guest at a time (409), the quota with the guest type
  - Proxmox VE to XCP-ng, XCP-ng to Proxmox VE and ESXi to Proxmox VE as before
  - the record of a move with an Incus side, and its SSE frames, are an admin's; such a move
    can be cancelled, no other

MK Dec 2026
"""
import threading
import types

import pytest

import pegaprox.api.helpers as helpers
import pegaprox.api.xhm as xhm_api
import pegaprox.core.xhm as xhm_core
import pegaprox.globals as ppglobals
import pegaprox.utils.rbac as rbac
from pegaprox.core import xhm_incus_ct, xhm_incus_remote, xhm_incus_vm
from pegaprox.core.incus_policy import ADMIN, USER, Caller

INC, INC2, PVE, PVE2, XCP, ESX = 'inc4a', 'inc4b', 'pve4a', 'pve4b', 'xcp4a', 'esx4a'
_THREAD = threading.Thread      # the env runs a leg in place; a test that needs its own thread takes this
KINDS = {INC: 'incus', INC2: 'incus', PVE: 'proxmox', PVE2: 'proxmox', XCP: 'xcpng', ESX: 'esxi'}

LEGS = {  # (direction, vm_type): (module, plan, run)
    ('pve_to_incus', 'qemu'): (xhm_incus_vm, 'plan_pve_to_incus', 'run_pve_to_incus'),
    ('incus_to_pve', 'qemu'): (xhm_incus_vm, 'plan_incus_to_pve', 'run_incus_to_pve'),
    ('pve_to_incus', 'lxc'): (xhm_incus_ct, 'plan_pve_ct_to_incus', 'run_pve_ct_to_incus'),
    ('incus_to_pve', 'lxc'): (xhm_incus_ct, 'plan_incus_ct_to_pve', 'run_incus_ct_to_pve'),
    ('incus_to_incus', 'qemu'): (xhm_incus_remote, 'plan_incus_to_incus', 'run_incus_to_incus'),
    ('incus_to_incus', 'lxc'): (xhm_incus_remote, 'plan_incus_to_incus', 'run_incus_to_incus'),
}
PAIRS = {'pve_to_incus': (PVE, INC), 'incus_to_pve': (INC, PVE), 'incus_to_incus': (INC, INC2)}
OLD = {  # the directions before phase 4a: (source, target, plan, runner)
    'pve_to_xcpng': (PVE, XCP, 'plan_pve_to_xcpng', '_run_pve_to_xcpng'),
    'xcpng_to_pve': (XCP, PVE, 'plan_xcpng_to_pve', '_run_xcpng_to_pve'),
    'esxi_to_pve': (ESX, PVE, 'plan_esxi_to_pve', '_run_esxi_to_pve'),
}
OLD_TASK_KEYS = {'id', 'direction', 'source_cluster', 'source_vmid', 'target_cluster', 'target_node',
                 'target_storage', 'vm_name', 'target_vmid', 'phase', 'status', 'progress', 'error',
                 'started_at', 'completed_at', 'disk_progress', 'phase_times', 'log', 'config'}


def _mgr(api, cid, kind):
    m = api.make_fake_manager(cid, cluster_type=kind)
    m.config = types.SimpleNamespace(name=cid)
    m.is_connected = True
    return api.set_manager(cid, m)


def _asked(m):
    """The methods of a fake manager a route called."""
    return [c[0] for c in m.mock_calls if not c[0].startswith('__')]


@pytest.fixture
def env(api, seed, monkeypatch):
    """Six clusters, an admin and an operator, every leg a stand-in, the runner run in place."""
    reg, calls, audit = {}, [], []
    monkeypatch.setattr(ppglobals, '_xhm_migrations', reg)
    monkeypatch.setattr(xhm_api, '_xhm_migrations', reg)
    ms = {cid: _mgr(api, cid, kind) for cid, kind in KINDS.items()}
    monkeypatch.setitem(ppglobals.vmware_managers, ESX, types.SimpleNamespace(linked_clusters=[], host='10.0.0.5'))

    def plan(name):
        return lambda *a, **kw: calls.append((name, a, kw)) or {'direction': name, 'source': {}, 'targets': []}

    def run(name):
        return lambda task: calls.append((name, task))
    for module, p, r in LEGS.values():
        monkeypatch.setattr(module, p, plan(p), raising=False)
        monkeypatch.setattr(module, r, run(r), raising=False)
    for _d, (_s, _t, p, r) in OLD.items():
        monkeypatch.setattr(xhm_api, p, plan(p))
        monkeypatch.setattr(xhm_api, r, run(r))
    monkeypatch.setattr(xhm_api.threading, 'Thread',
                        lambda target=None, args=(), **k: types.SimpleNamespace(start=lambda: target(*args)))
    monkeypatch.setattr(xhm_api, 'log_audit', lambda *a, **k: audit.append((a, k)))
    read = []
    _real = xhm_api._may_migrate_source
    monkeypatch.setattr(xhm_api, '_may_migrate_source', lambda *a, **k: read.append(a) or _real(*a, **k))
    return types.SimpleNamespace(
        api=api, reg=reg, calls=calls, audit=audit, read=read, m=ms,
        admin=api.as_user(seed.user('root4a', role='admin')),
        oper=api.as_user(seed.user('oper4a', role='user')))


def _plan(client, src, tgt, **q):
    q = {'source_node': 'pve1', **q}
    extra = ''.join(f'&{k}={v}' for k, v in q.items())
    return client.get(f'/api/xhm/plan?source_cluster={src}&source_vmid=105&target_cluster={tgt}{extra}')


def _body(src, tgt, **over):
    body = {'source_cluster': src, 'source_vmid': '105', 'source_node': 'pve1', 'target_cluster': tgt,
            'target_node': 'pve1', 'target_storage': 'local'}
    body.update(over)
    return body


def _start(client, src, tgt, **over):
    return client.post('/api/xhm/migrate', json=_body(src, tgt, **over))


def _code(r):
    return r.status_code, (r.get_json() or {}).get('code')


def _nothing_happened(env):
    assert env.calls == [] and env.reg == {}, (env.calls, env.reg)
    assert env.read == [], env.read
    for cid, m in env.m.items():
        assert _asked(m) == [], (cid, _asked(m))


# -- who may ------------------------------------------------------------------------------------

def test_signed_out_is_401(env):
    anon = env.api.anon()
    assert _plan(anon, PVE, INC).status_code == 401
    assert _start(anon, PVE, INC).status_code == 401
    assert anon.post('/api/xhm/migrations/0123abcd/cancel', json={}).status_code == 401
    _nothing_happened(env)


@pytest.mark.parametrize('direction', sorted(PAIRS))
@pytest.mark.parametrize('vm_type', ['qemu', 'lxc'])
def test_a_non_admin_is_refused_before_anything_is_read(env, direction, vm_type):
    src, tgt = PAIRS[direction]
    r = _plan(env.oper, src, tgt, vm_type=vm_type)
    assert _code(r) == (403, 'INCUS_ADMIN_ONLY'), r.get_data(as_text=True)
    r = _start(env.oper, src, tgt, vm_type=vm_type, remove_source=True)
    assert _code(r) == (403, 'INCUS_ADMIN_ONLY'), r.get_data(as_text=True)
    _nothing_happened(env)


@pytest.mark.parametrize('caller', [None, 'user-kind'])
@pytest.mark.parametrize('direction', sorted(PAIRS))
def test_an_admin_without_an_admin_caller_on_an_incus_side_writes_nothing(env, monkeypatch, direction, caller):
    """Fail closed: incus_caller answering none, or a Caller that is no admin's."""
    src, tgt = PAIRS[direction]
    monkeypatch.setattr(xhm_api, 'incus_caller',
                        lambda user, cid: None if caller is None else Caller(USER, 'root4a', cid))
    assert _code(_plan(env.admin, src, tgt)) == (403, 'INCUS_NO_CALLER')
    assert _code(_start(env.admin, src, tgt)) == (403, 'INCUS_NO_CALLER')
    _nothing_happened(env)


@pytest.mark.parametrize('src, tgt, other', [(INC, XCP, 'XCP-ng'), (XCP, INC, 'XCP-ng'),
                                             (ESX, INC, 'ESXi'), (INC, ESX, 'ESXi')])
def test_xcpng_and_esxi_with_an_incus_side_stay_not_on_incus(env, src, tgt, other):
    for r in (_plan(env.admin, src, tgt), _start(env.admin, src, tgt, remove_source=True)):
        body = r.get_json()
        assert _code(r) == (400, 'NOT_ON_INCUS'), body
        assert body['error'] == f'A migration between {other} and Incus is not in this release'
    # the operator gets the same answer: there is nothing to be refused for
    assert _code(_start(env.oper, src, tgt)) == (400, 'NOT_ON_INCUS')
    _nothing_happened(env)


@pytest.mark.parametrize('leg', sorted(LEGS))
def test_a_leg_whose_module_has_no_function_yet_is_not_on_incus(env, monkeypatch, leg):
    """G1 holds for a leg not built: the route never falls through to another direction."""
    module, p, r = LEGS[leg]
    monkeypatch.delattr(module, p)
    monkeypatch.delattr(module, r)
    src, tgt = PAIRS[leg[0]]
    assert _code(_plan(env.admin, src, tgt, vm_type=leg[1])) == (400, 'NOT_ON_INCUS')
    assert _code(_start(env.admin, src, tgt, vm_type=leg[1])) == (400, 'NOT_ON_INCUS')
    _nothing_happened(env)


def test_the_same_incus_cluster_is_no_target(env):
    assert _code(_plan(env.admin, INC, INC)) == (400, 'XHM_SAME_CLUSTER')
    assert _code(_start(env.admin, INC, INC)) == (400, 'XHM_SAME_CLUSTER')
    _nothing_happened(env)


# -- the legs -----------------------------------------------------------------------------------

@pytest.mark.parametrize('leg', sorted(LEGS))
def test_each_leg_gets_its_plan_and_its_run_with_the_callers_of_both_sides(env, leg):
    direction, vm_type = leg
    _module, p, r = LEGS[leg]
    src, tgt = PAIRS[direction]
    res = _plan(env.admin, src, tgt, vm_type=vm_type)
    assert res.status_code == 200 and res.get_json()['direction'] == p, res.get_data(as_text=True)
    (name, args, kw), = env.calls
    assert name == p and args == (src, 'pve1', '105', tgt), args
    assert kw['vm_type'] == vm_type and set(kw) == {'vm_type', 'caller', 'target_caller'}
    for key, cid in (('caller', src), ('target_caller', tgt)):
        c = kw[key]
        if KINDS[cid] == 'incus':
            assert isinstance(c, Caller) and c.kind == ADMIN and c.cluster_id == cid and c.username == 'root4a'
        else:
            assert c is None
    env.calls.clear()

    res = _start(env.admin, src, tgt, vm_type=vm_type, target_project='tenant-a', target_member='incus-2',
                 vm_name='web1', remove_source=True, network_map={'net0': 'incusbr0'})
    assert res.status_code == 202, res.get_data(as_text=True)
    (name, task), = env.calls
    assert name == r and task is env.reg[res.get_json()['migration_id']]
    assert (task.direction, task.vm_type, task.user) == (direction, vm_type, 'root4a')
    assert task.remove_source is True and task.source_vmid == '105'
    assert (task.caller.cluster_id if task.caller else None) == (src if KINDS[src] == 'incus' else None)
    assert (task.target_caller.cluster_id if task.target_caller else None) == (tgt if KINDS[tgt] == 'incus' else None)
    if KINDS[tgt] == 'incus':
        assert (task.target_project, task.target_member, task.target_node) == ('tenant-a', 'incus-2', 'incus-2')
    else:
        assert (task.target_project, task.target_member, task.target_node) == ('', '', 'pve1')
    shown = res.get_json()['task']
    assert set(shown) == OLD_TASK_KEYS | {'vm_type', 'target_project', 'target_member'}
    assert shown['vm_type'] == vm_type and 'caller' not in repr(shown) and 'root4a' not in repr(shown)
    (args, _kw), = [a for a in env.audit if a[0][1] == 'xhm.migration.started']
    assert args[0] == 'root4a' and args[2].startswith(f'XHM {direction} ({vm_type}): ')


def test_an_incus_target_takes_the_default_project_and_lets_incus_pick_the_member(env):
    res = _start(env.admin, PVE, INC)
    assert res.status_code == 202, res.get_data(as_text=True)
    (_n, task), = env.calls
    assert (task.target_project, task.target_member, task.target_node, task.vm_type) == ('default', '', '', 'qemu')


@pytest.mark.parametrize('direction, over, field', [
    ('pve_to_incus', {'vm_type': 'docker'}, 'vm_type'),
    ('pve_to_incus', {'target_project': 'a/b'}, 'target_project'),
    ('pve_to_incus', {'target_member': '../x'}, 'target_member'),
    ('pve_to_incus', {'target_storage': 'pool.with.too.many.' + 'x' * 60}, 'target_storage'),
    ('pve_to_incus', {'vm_name': 'web 1'}, 'vm_name'),
    ('pve_to_incus', {'network_map': {'net0': 'br/0'}}, 'network_map'),
    ('pve_to_incus', {'remove_source': 'false'}, 'remove_source'),
    ('incus_to_pve', {'start_after': 1}, 'start_after'),
    ('incus_to_incus', {'remove_source': 'yes'}, 'remove_source'),
    # MK Dec 2026 - the backups that may go are named as the plan showed them: true names none
    ('incus_to_incus', {'remove_source': True, 'drop_backups': True}, 'drop_backups'),
    ('incus_to_incus', {'remove_source': True, 'drop_backups': 'backup0'}, 'drop_backups'),
    ('incus_to_incus', {'remove_source': True, 'drop_backups': [None]}, 'drop_backups'),
])
def test_a_field_an_incus_leg_cannot_take_is_400_and_nothing_starts(env, direction, over, field):
    src, tgt = PAIRS[direction]
    r = _start(env.admin, src, tgt, **over)
    body = r.get_json()
    assert r.status_code == 400 and body.get('field') == field, body
    assert env.calls == [] and env.reg == {}


@pytest.mark.parametrize('drop', [['backup0', 'nightly'], [], False])
def test_the_names_of_the_backups_that_may_go_reach_the_run(env, drop):
    r = _start(env.admin, INC, INC2, remove_source=True, drop_backups=drop)
    assert r.status_code == 202, r.get_data(as_text=True)
    (_name, task), = env.calls
    assert task.config['drop_backups'] == drop


@pytest.mark.parametrize('direction, drop, word', [('pve_to_incus', 'source_node', 'source_node'),
                                                   ('incus_to_pve', 'target_node', 'target_node')])
def test_the_proxmox_side_names_its_node(env, direction, drop, word):
    src, tgt = PAIRS[direction]
    body = _body(src, tgt)
    body.pop(drop)
    r = env.admin.post('/api/xhm/migrate', json=body)
    assert r.status_code == 400 and word in r.get_json()['error'], r.get_json()
    r = _start(env.admin, src, tgt, **{drop: 'pve1;reboot'})
    assert r.status_code == 400 and r.get_json()['error'] == 'Invalid node name'
    assert env.calls == [] and env.reg == {}


def test_a_plan_refusal_keeps_its_status_and_code(env, monkeypatch):
    monkeypatch.setattr(xhm_incus_vm, 'plan_pve_to_incus', lambda *a, **kw: {
        'error': 'VM must be stopped before cross-hypervisor migration', 'code': 'INCUS_RUNNING', 'http_status': 409},
        raising=False)
    r = _plan(env.admin, PVE, INC)
    assert r.status_code == 409 and r.get_json() == {'error': 'VM must be stopped before cross-hypervisor migration',
                                                     'code': 'INCUS_RUNNING'}
    monkeypatch.setattr(xhm_incus_vm, 'plan_pve_to_incus', lambda *a, **kw: {'error': 'no'}, raising=False)
    assert _plan(env.admin, PVE, INC).status_code == 400


def test_a_plan_that_raises_says_nothing_of_what_it_held(env, monkeypatch, caplog):
    secret, op = 'f' * 64, '6b1c0e52-0d6e-4a4f-9a51-2d3c4b5a6f70'

    def boom(*a, **kw):
        raise RuntimeError(f'websocket https://10.0.0.9:8443/1.0/operations/{op}/websocket?secret={secret} refused')
    monkeypatch.setattr(xhm_incus_remote, 'plan_incus_to_incus', boom, raising=False)
    r = _plan(env.admin, INC, INC2)
    assert r.status_code == 500 and secret not in r.get_data(as_text=True) and op not in r.get_data(as_text=True)
    said = [rec.getMessage() for rec in caplog.records if '[XHM] plan' in rec.getMessage()]
    assert len(said) == 1 and 'RuntimeError' in said[0] and 'refused' in said[0], said
    assert secret not in caplog.text and op not in caplog.text


# -- one move of a guest at a time --------------------------------------------------------------

def _finish(env, mid):
    env.reg[mid].set_phase('completed')


def test_one_move_of_a_guest_at_a_time(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    first = _start(env.admin, PVE, INC)
    assert first.status_code == 202
    mid = first.get_json()['migration_id']
    calls = len(env.calls)
    for r in (_start(env.admin, PVE, INC2), _start(env.admin, PVE, INC, vm_type='lxc'), _plan(env.admin, PVE, INC2),
              _start(env.admin, PVE, XCP)):
        body = r.get_json()
        assert _code(r) == (409, 'XHM_SOURCE_BUSY') and body['migration_id'] == mid, body
    assert len(env.calls) == calls and list(env.reg) == [mid]
    # another guest of the cluster moves, and this one again once the first has ended
    assert _start(env.admin, PVE, INC, source_vmid='106').status_code == 202
    _finish(env, mid)
    assert _start(env.admin, PVE, INC).status_code == 202


def test_a_move_to_incus_waits_for_a_run_to_xcpng_of_the_guest(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    first = _start(env.admin, PVE, XCP)
    assert first.status_code == 202
    assert _code(_start(env.admin, PVE, INC)) == (409, 'XHM_SOURCE_BUSY')
    # two runs to XCP-ng of one guest start as they did before
    assert _start(env.admin, PVE, XCP).status_code == 202
    assert len(env.reg) == 2


def test_the_claim_is_taken_where_the_task_is_registered(env, monkeypatch):
    """Two starts that both pass the early check: the one that registers second gets 409."""
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    real = helpers.tenant_quota_gate
    sneaked = []

    def gate(*a, **kw):
        # another start of the same guest lands while this one reads the quota
        if not sneaked:
            sneaked.append(xhm_core.XHMigrationTask('0badf00d', 'incus_to_pve', INC, '', '105', PVE, 'pve1', 'local'))
            env.reg['0badf00d'] = sneaked[0]
        return real(*a, **kw)
    monkeypatch.setattr(helpers, 'tenant_quota_gate', gate)
    r = _start(env.admin, INC, PVE)
    assert _code(r) == (409, 'XHM_SOURCE_BUSY') and r.get_json()['migration_id'] == '0badf00d'
    assert list(env.reg) == ['0badf00d'] and env.calls == []


def test_xhm_source_busy_names_the_running_move(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    assert xhm_api.xhm_source_busy(INC, 105) is None
    mid = _start(env.admin, INC, PVE).get_json()['migration_id']
    assert xhm_api.xhm_source_busy(INC, 105) == mid and xhm_api.xhm_source_busy(INC, '105') == mid
    assert xhm_api.xhm_source_busy(INC, 106) is None and xhm_api.xhm_source_busy(INC2, 105) is None
    _finish(env, mid)
    assert xhm_api.xhm_source_busy(INC, 105) is None


def test_no_move_to_another_cluster_while_the_disk_of_the_guest_moves(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    env.m[INC].pool_move_running.side_effect = lambda vmid: 'incus:op9' if vmid == 105 else None
    for tgt in (PVE, INC2):
        r = _start(env.admin, INC, tgt)
        assert _code(r) == (409, 'INCUS_DISK_MOVING'), r.get_data(as_text=True)
        assert 'op9' not in r.get_data(as_text=True)
    assert env.calls == [] and env.reg == {}
    # another guest, and a move into the cluster, start; the guest once its disk is where it goes
    assert _start(env.admin, INC, PVE, source_vmid='106').status_code == 202
    assert _start(env.admin, PVE, INC).status_code == 202
    env.m[INC].pool_move_running.side_effect = lambda vmid: None
    assert _start(env.admin, INC, PVE).status_code == 202


def test_the_job_of_a_leg_writes_for_the_user_who_started_it(env, monkeypatch):
    from pegaprox.core.incus_guests import _requester
    seen = []
    monkeypatch.setattr(xhm_incus_vm, 'run_incus_to_pve', lambda task: seen.append((_requester(), task.ip)))

    def thread(target=None, args=(), **k):
        t = _THREAD(target=target, args=args, daemon=True)
        return types.SimpleNamespace(start=lambda: (t.start(), t.join(30)))
    monkeypatch.setattr(xhm_api.threading, 'Thread', thread)
    r = _start(env.admin, INC, PVE)
    assert r.status_code == 202, r.get_data(as_text=True)
    [((user, ip), task_ip)] = seen
    assert user == 'root4a' and ip == task_ip and ip
    assert _requester() == (None, None)


# -- the quota ----------------------------------------------------------------------------------

@pytest.mark.parametrize('src, tgt, vm_type, counted', [
    (PVE, INC, 'lxc', 'lxc'), (INC, PVE, 'lxc', 'lxc'), (INC, INC2, 'qemu', 'qemu'), (PVE, INC, 'qemu', 'qemu'),
    (PVE, XCP, 'lxc', 'qemu'),   # the old directions read a VM, whatever the body says
])
def test_the_quota_reads_the_guest_as_what_it_is(env, monkeypatch, src, tgt, vm_type, counted):
    seen = []
    monkeypatch.setattr(helpers, 'tenant_quota_gate', lambda user, what, adds, **kw: (adds() and None, None))
    monkeypatch.setattr(helpers, 'guest_size', lambda mgr, node, kind, vmid: seen.append((mgr, kind, vmid)) or {})
    monkeypatch.setattr(rbac, 'landing_adds', lambda tenant, cid, size, **kw: {'vms': 1})
    r = _start(env.admin, src, tgt, vm_type=vm_type)
    assert r.status_code == 202, r.get_data(as_text=True)
    assert seen == [(env.m[src], counted, 105)]


# -- the directions there were ------------------------------------------------------------------

@pytest.mark.parametrize('direction', sorted(OLD))
def test_the_directions_before_incus_are_unchanged(env, monkeypatch, direction):
    src, tgt, plan, runner = OLD[direction]
    r = _plan(env.admin, src, tgt, vm_type='lxc')
    assert r.status_code == 200 and r.get_json()['direction'] == plan, r.get_data(as_text=True)
    assert [c[0] for c in env.calls] == [plan]
    r = _start(env.admin, src, tgt, vm_type='lxc', remove_source='yes')
    assert r.status_code == 202, r.get_data(as_text=True)
    assert [c[0] for c in env.calls] == [plan, runner]
    task = env.calls[-1][1]
    assert task.direction == direction and task.vm_type == 'qemu' and task.remove_source == 'yes'
    assert task.caller is None and task.target_caller is None and task.target_project == ''
    assert set(r.get_json()['task']) == OLD_TASK_KEYS
    (args, _kw), = [a for a in env.audit if a[0][1] == 'xhm.migration.started']
    assert args[0] == 'root4a' and args[2].startswith(f'XHM {direction}: ')
    # a second run of the same guest starts as well, as it did
    assert _start(env.admin, src, tgt).status_code == 202
    # and the operator plans and starts it, no admin needed
    env.calls.clear()
    assert _start(env.oper, src, tgt).status_code == 202 and [c[0] for c in env.calls] == [runner]


# -- the record and the cancel ------------------------------------------------------------------

def _task(direction, src, tgt, mid, **kw):
    return xhm_core.XHMigrationTask(mid, direction, src, 'pve1', '105', tgt, '', 'local', **kw)


def test_the_record_of_a_move_with_an_incus_side_is_an_admins(env):
    env.reg['a1c00001'] = _task('pve_to_incus', PVE, INC, 'a1c00001', vm_type='lxc')
    env.reg['b0d00002'] = _task('pve_to_xcpng', PVE, XCP, 'b0d00002')
    assert sorted(t['id'] for t in env.admin.get('/api/xhm/migrations').get_json()) == ['a1c00001', 'b0d00002']
    # the operator may migrate guest 105 of PVE, and sees the run to XCP-ng only
    assert [t['id'] for t in env.oper.get('/api/xhm/migrations').get_json()] == ['b0d00002']
    assert env.oper.get('/api/xhm/migrations/a1c00001').status_code == 404
    assert env.oper.get('/api/xhm/migrations/b0d00002').status_code == 200
    assert env.admin.get('/api/xhm/migrations/a1c00001').get_json()['vm_type'] == 'lxc'


def test_a_row_with_an_incus_side_builds_the_caller_once(env, monkeypatch):
    """The admin check and the source check built it each, and each reads the user table."""
    env.reg['a1c00001'] = _task('pve_to_incus', PVE, INC, 'a1c00001', vm_type='lxc')
    real, built = xhm_api.build_authz_user, []

    def counted(*a, **k):
        built.append(1)
        return real(*a, **k)
    monkeypatch.setattr(xhm_api, 'build_authz_user', counted)
    assert [t['id'] for t in env.admin.get('/api/xhm/migrations').get_json()] == ['a1c00001']
    assert len(built) == 1, built


def test_the_sse_frames_of_a_move_with_an_incus_side_reach_an_admin_only(env):
    from pegaprox.utils.realtime import _sse_may_see_object_frame
    env.reg['a1c00001'] = _task('incus_to_pve', INC, PVE, 'a1c00001')
    env.reg['b0d00002'] = _task('pve_to_xcpng', PVE, XCP, 'b0d00002')
    for frame in ('xhm_migration', 'xhm_migration_log'):
        assert _sse_may_see_object_frame('root4a', frame, {'id': 'a1c00001'}) is True
        assert _sse_may_see_object_frame('oper4a', frame, {'id': 'a1c00001'}) is False
        assert _sse_may_see_object_frame('oper4a', frame, {'id': 'b0d00002'}) is True


def test_a_move_with_an_incus_side_can_be_cancelled_and_no_other(env, monkeypatch):
    monkeypatch.setattr(xhm_core, 'log_audit', lambda *a, **k: None)
    t = env.reg['a1c00001'] = _task('incus_to_incus', INC, INC2, 'a1c00001')
    old = env.reg['b0d00002'] = _task('pve_to_xcpng', PVE, XCP, 'b0d00002')
    # the operator does not see it, an unknown or malformed id is no migration
    assert env.oper.post('/api/xhm/migrations/a1c00001/cancel', json={}).status_code == 404
    assert env.admin.post('/api/xhm/migrations/deadbeef/cancel', json={}).status_code == 404
    odd = env.reg['NOT-A-MID'] = _task('incus_to_incus', INC, INC2, 'NOT-A-MID')
    assert env.admin.post('/api/xhm/migrations/NOT-A-MID/cancel', json={}).status_code == 404
    assert not t.cancel_event.is_set() and not odd.cancel_event.is_set()
    r = env.admin.post('/api/xhm/migrations/b0d00002/cancel', json={})
    assert _code(r) == (400, 'XHM_NO_CANCEL') and not old.cancel_event.is_set()
    r = env.admin.post('/api/xhm/migrations/a1c00001/cancel', json={})
    assert r.status_code == 202 and t.cancel_event.is_set(), r.get_data(as_text=True)
    assert t.log_lines[-1].endswith('Cancel asked by root4a')
    (args, _kw), = [a for a in env.audit if a[0][1] == 'xhm.migration.cancel_requested']
    assert args[0] == 'root4a'
    t.set_phase('failed', 'Cancelled')
    assert _code(env.admin.post('/api/xhm/migrations/a1c00001/cancel', json={})) == (409, 'XHM_ENDED')


# -- the refusal of a disk the copy cannot stream -----------------------------------------------

def test_the_raw_refusal_names_the_target_it_was_asked_for():
    disks = [{'key': 'scsi0', 'volume': 'local:100/vm-100-disk-0.qcow2', 'format': 'qcow2', 'rbd': False},
             {'key': 'scsi1', 'volume': 'ceph:vm-100-disk-1', 'format': 'raw', 'rbd': True}]
    xcp = xhm_core._xcp_export_refusal(disks)
    assert xcp == xhm_core._pve_raw_refusal(disks, 'XCP-ng')
    assert 'and the copy to XCP-ng streams raw images only, none from Ceph RBD' in xcp
    inc = xhm_core._pve_raw_refusal(disks, 'Incus')
    assert inc == xcp.replace('the copy to XCP-ng', 'the copy to Incus')
    assert xhm_core._pve_raw_refusal([{'key': 'scsi0', 'volume': 'lvm:vm-100-disk-0'}], 'Incus') is None


def test_a_backup_the_start_does_not_name_is_refused_before_the_task_with_every_name(env):
    """MK Dec 2026 - the start answered 202 and the move failed later with a text: the source's manager reads
    the backups first (remote_backups_refusal), and a backup the start does not name answers 409 with the list."""
    refusal = {'success': False, 'http_status': 409, 'code': 'INCUS_HAS_BACKUPS', 'backups': ['backup0', 'backup1'],
               'error': 'CT 105 has backups (backup1), and they go with the source once it is removed'}
    env.m[INC].remote_backups_refusal.return_value = refusal
    r = _start(env.admin, INC, INC2, vm_type='lxc', remove_source=True, drop_backups=['backup0'])
    assert r.status_code == 409, r.get_data(as_text=True)
    assert {k: r.get_json()[k] for k in ('code', 'backups', 'error')} == {
        'code': 'INCUS_HAS_BACKUPS', 'backups': ['backup0', 'backup1'], 'error': refusal['error']}
    assert env.calls == [] and env.reg == {}
    (args, kw), = [(c.args, c.kwargs) for c in env.m[INC].remote_backups_refusal.call_args_list]
    assert args == (105, 'lxc', ['backup0']) and kw['caller'].kind == ADMIN and kw['caller'].cluster_id == INC
    # the names it read: the start goes
    env.m[INC].remote_backups_refusal.return_value = None
    assert _start(env.admin, INC, INC2, vm_type='lxc', remove_source=True,
                  drop_backups=['backup0', 'backup1']).status_code == 202
    env.reg.clear()     # one move of a guest at a time
    # a source that stays keeps its backups: nothing to ask
    env.m[INC].remote_backups_refusal.reset_mock()
    env.m[INC].remote_backups_refusal.return_value = refusal
    assert _start(env.admin, INC, INC2, vm_type='lxc', remove_source=False).status_code == 202
    assert not env.m[INC].remote_backups_refusal.called
