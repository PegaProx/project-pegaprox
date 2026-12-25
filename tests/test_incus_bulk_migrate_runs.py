"""A bulk migration of Incus guests (api/vms.py bulk_migrate_api, core/bulk_migrate.py), and
the moves between clusters, which an Incus cluster takes no part in yet.

The task of an Incus move is the id of its operation, no UPID. The worker follows it through
the manager's get_task_status (in the shape of Proxmox VE): a worker that knows UPIDs only
reads nothing and leaves the row migrating until it gives up on it. Each move goes out for
the starter of the run as the worker judged them (caller=), restart rides along, and a move
whose answer was lost is not sent again: its row says so and the task list says where it
went.

/api/cross-cluster-migrate* are no /api/clusters/<id> routes, so the gate never saw them:
either side being an Incus cluster is a 400 NOT_ON_INCUS before anything is read or sent.

MK Dec 2026 (#542)
"""
import time

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core import bulk_migrate as bulk
from pegaprox.core import incus_routes
from pegaprox.core.config import save_config
from pegaprox.core.incus_policy import ADMIN, USER, Caller, caller_refusal
from pegaprox.core.manager import UnreadDict
from test_ha_api import _admin

CID = 'inc0bulk'
OPS = {101: '00000000-0000-4000-8000-000000000b01', 102: '00000000-0000-4000-8000-000000000b02'}


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(bulk, 'POLL_SECONDS', 0.02)
    monkeypatch.setattr(bulk, 'BLIND_SECONDS', 1.0)
    bulk.reset_for_tests()
    yield
    for run in bulk.runs():
        bulk.cancel(run, 'teardown')
    _wait(lambda: not any(r.state == 'running' for r in bulk.runs()), seconds=10, what='the runs to end',
          check=False)
    bulk.reset_for_tests()


def _wait(cond, seconds=5.0, what='condition', check=True):
    deadline = time.time() + seconds
    while time.time() < deadline:
        if cond():
            return True
        time.sleep(0.01)
    if check:
        assert cond(), f'timed out waiting for {what}'
    return cond()


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_member('incus2')
    f.add_instance('web1', location='incus1', status='Stopped')
    f.add_instance('web2', location='incus1', status='Stopped')
    yield f
    f.stop()


class _Moves:
    """migrate_vm_manual and get_task_status as core/incus_migrate.py gives them: a move
    refused without a caller, an operation id as its task, the operation running until
    finish()."""

    def __init__(self, ids):
        self.calls, self.looked = [], []
        self.ops = {}
        self.by_vmid = {v: OPS[i] for i, v in zip((101, 102), ids)}
        self.fail = {}

    def migrate_vm_manual(self, node, vmid, vm_type, target_node, online=True, options=None, *, caller=None):
        self.calls.append((node, vmid, vm_type, target_node, online, options, caller))
        no = caller_refusal(caller, CID)
        if no is not None:
            return no.result()
        op = self.by_vmid[vmid]
        self.ops[op] = 'running'
        return {'success': True, 'task': op, 'data': op}

    def get_task_status(self, node, upid):
        self.looked.append((node, upid))
        st = self.ops.get(upid)
        if st is None:
            return None
        if st == 'running':
            return {'upid': upid, 'status': 'running'}
        return {'upid': upid, 'status': 'stopped', 'exitstatus': st}

    def finish(self, vmid, exitstatus='OK'):
        self.ops[self.by_vmid[vmid]] = exitstatus


@pytest.fixture
def env(api, seed, db, fake, monkeypatch):
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'vms.bulk_migrate_api'})
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    rows = {r['name']: r['vmid'] for r in mgr.get_vm_resources()}
    ids = [rows['web1'], rows['web2']]
    moves = _Moves(ids)
    monkeypatch.setattr(mgr, 'migrate_vm_manual', moves.migrate_vm_manual, raising=False)
    monkeypatch.setattr(mgr, 'get_task_status', moves.get_task_status)
    yield api, mgr, ids, moves
    stop_incus_managers(ppglobals.cluster_managers)


def _start(client, ids, **body):
    r = client.post(f'/api/clusters/{CID}/vms/bulk-migrate',
                    json=dict({'vms': [{'vmid': v, 'node': 'incus1', 'type': 'lxc'} for v in ids], 'target': 'incus2',
                               'mode': 'sequential', 'online': False}, **body))
    assert r.status_code == 202, r.get_data(as_text=True)
    return r.get_json()['run']


def _rows(client, run_id):
    r = client.get(f'/api/bulk-migrations/{run_id}')
    assert r.status_code == 200, r.get_data(as_text=True)
    return {row['vmid']: row for row in r.get_json()['run']['rows']}


def test_a_run_follows_the_operations_of_its_moves(env, seed):
    api, mgr, ids, moves = env
    c = api.as_user(seed.user('plain', role='user'))
    run = _start(c, ids, restart=True)
    _wait(lambda: moves.calls, what='the first move')
    # for the starter, as user, cold with restart
    caller = moves.calls[0][6]
    assert isinstance(caller, Caller) and caller.kind == USER and caller.username == 'plain', caller
    time.sleep(0.15)
    # several looks later the second has not started: the first operation still runs
    assert len(moves.calls) == 1 and _rows(c, run['id'])[ids[0]]['state'] == 'migrating'
    assert (('incus1', OPS[101]) in moves.looked), moves.looked
    moves.finish(ids[0])
    _wait(lambda: len(moves.calls) == 2, what='the second move')
    assert _rows(c, run['id'])[ids[0]]['state'] == 'done' and _rows(c, run['id'])[ids[0]]['to'] == 'incus2'
    moves.finish(ids[1], 'Instances with backups cannot be moved')
    _wait(lambda: bulk.get(run['id']).state != 'running', what='the end of the run')
    rows = _rows(c, run['id'])
    assert (rows[ids[0]]['state'], rows[ids[0]]['task']) == ('done', OPS[101])
    assert (rows[ids[1]]['state'], rows[ids[1]]['note']) == ('failed', 'Instances with backups cannot be moved')
    # each move for the starter, as user, cold with restart
    for (node, vmid, vtype, target, online, options, caller), want in zip(moves.calls, ids):
        assert (node, vmid, vtype, target, online, options) == ('incus1', want, 'lxc', 'incus2', False,
                                                                {'restart': True})
        assert isinstance(caller, Caller) and caller.kind == USER and caller.username == 'plain', caller


def test_a_move_whose_answer_was_lost_is_not_sent_again(env, seed, monkeypatch):
    api, mgr, ids, moves = env
    sent = []

    def lost(*a, **kw):
        sent.append(a)
        raise TimeoutError('read timed out')
    monkeypatch.setattr(mgr, 'migrate_vm_manual', lost, raising=False)
    c = _admin(api, seed)
    run = _start(c, ids[:1])
    _wait(lambda: bulk.get(run['id']).state != 'running', what='the end of the run')
    row = _rows(c, run['id'])[ids[0]]
    assert row['state'] == 'unknown' and 'lost' in row['note'], row
    assert len(sent) == 1


def test_a_move_refused_at_the_exit_is_a_failed_one(env, seed, monkeypatch):
    from pegaprox.core.ha import NoLease
    api, mgr, ids, moves = env

    def refused(*a, **kw):
        raise NoLease('this instance holds no lease')
    monkeypatch.setattr(mgr, 'migrate_vm_manual', refused, raising=False)
    c = _admin(api, seed)
    run = _start(c, ids[:1])
    _wait(lambda: bulk.get(run['id']).state != 'running', what='the end of the run')
    assert _rows(c, run['id'])[ids[0]]['state'] == 'failed'


def test_an_admin_run_moves_as_admin_and_takes_no_local_disk_flag(env, seed):
    api, mgr, ids, moves = env
    c = _admin(api, seed)
    r = c.post(f'/api/clusters/{CID}/vms/bulk-migrate',
               json={'vms': [{'vmid': ids[0], 'node': 'incus1', 'type': 'lxc'}], 'target': 'incus2',
                     'mode': 'sequential', 'with_local_disks': True})
    assert r.status_code == 400 and moves.calls == []
    r = c.post(f'/api/clusters/{CID}/vms/bulk-migrate',
               json={'vms': [{'vmid': ids[0], 'node': 'incus1', 'type': 'lxc'}], 'target': 'incus2',
                     'mode': 'sequential', 'restart': 'yes'})
    assert r.status_code == 400 and moves.calls == []
    run = _start(c, ids[:1])
    _wait(lambda: len(moves.calls) == 1, what='the move')
    assert moves.calls[0][5] == {'restart': False} and moves.calls[0][6].kind == ADMIN
    moves.finish(ids[0])
    _wait(lambda: bulk.get(run['id']).state != 'running', what='the end of the run')


def test_a_run_over_members_that_were_not_read_starts_nothing(env, seed, monkeypatch):
    api, mgr, ids, moves = env
    c = _admin(api, seed)
    monkeypatch.setattr(mgr, 'get_node_status', lambda: UnreadDict('the members were not read yet'))
    r = c.post(f'/api/clusters/{CID}/vms/bulk-migrate',
               json={'vms': [{'vmid': ids[0], 'node': 'incus1', 'type': 'lxc'}], 'target': 'incus2',
                     'mode': 'sequential'})
    assert r.status_code >= 500 and r.get_json()['code'] == 'PVE_READ_FAILED', r.data
    assert moves.calls == [] and bulk.runs() == []


def test_task_state_reads_an_operation_id_of_an_incus_manager_only(env):
    api, mgr, ids, moves = env
    moves.ops[OPS[101]] = 'running'
    assert bulk.task_state(mgr, OPS[101], node='incus1') == ('running', '')
    moves.ops[OPS[101]] = 'OK'
    assert bulk.task_state(mgr, OPS[101], node='incus1') == ('ok', 'OK')
    assert bulk.task_state(mgr, OPS[101]) is None            # no node, nothing asked

    class _Pve:
        cluster_type = 'proxmox'

        def get_task_status(self, node, upid):
            raise AssertionError('a PVE manager is asked about UPIDs only')
    assert bulk.task_state(_Pve(), OPS[101], node='pve1') is None


# --- the moves between clusters ------------------------------------------------------------

class _PveCluster:
    """A Proxmox VE cluster that must not be reached: any call is a failure of the test."""
    cluster_type = 'proxmox'
    is_connected = True

    def __init__(self):
        import types
        self.config = types.SimpleNamespace(name='pve-lab', host='192.0.2.10')

    def __getattr__(self, name):
        raise AssertionError(f'the Proxmox VE cluster was asked for {name}')


@pytest.mark.parametrize('path', ['/api/cross-cluster-migrate', '/api/cross-cluster-migrate/preflight'])
@pytest.mark.parametrize('incus_side', ['source', 'target'])
def test_a_move_between_clusters_to_or_from_incus_is_not_on_incus(env, seed, fake, path, incus_side):
    api, mgr, ids, moves = env
    api.set_manager('pvelab1', _PveCluster())
    src, tgt = (CID, 'pvelab1') if incus_side == 'source' else ('pvelab1', CID)
    fake.clear_calls()
    c = _admin(api, seed)
    r = c.post(path, json={'source_cluster': src, 'target_cluster': tgt, 'vmid': ids[0], 'vm_type': 'lxc',
                           'source_node': 'incus1', 'target_node': 'pve1', 'vms': [ids[0]]})
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', r.get_data(as_text=True)
    assert moves.calls == [] and [x for x in fake.calls if x.method != 'GET'] == []
    # not signed in, or without vm.migrate: refused before
    assert api.anon().post(path, json={'source_cluster': src, 'target_cluster': tgt}).status_code == 401
    viewer = api.as_user(seed.user('looker', role='viewer'))
    assert viewer.post(path, json={'source_cluster': src, 'target_cluster': tgt, 'vmid': ids[0],
                                   'target_node': 'pve1', 'source_node': 'incus1'}).status_code == 403
