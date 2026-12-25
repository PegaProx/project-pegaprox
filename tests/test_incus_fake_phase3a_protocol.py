"""The protocol fake for phase 3a (tests/_incus_fake_ops.py and its seams in _incus_fake.py,
the SSH fake tests/_incus_ssh_fake.py, lab_ssh and ssh_row in _incus_env.py), one case per
rule the slices of 3a build on: moves, the member state, backups, the export and the
import, and the SSH side of a member. Through the real IncusClient over the pinned TLS
port, and paramiko against the SSH fake.

Where a rule comes from is said in the module docstrings (lxc/incus v7.0.2, the lab's
version); the lab probes of 3a (L1) replace what is marked (fake) there.

MK Dec 2026
"""
import datetime
import hashlib
import io
import json
import time

import paramiko
import pytest

from _incus_env import lab_fake, lab_ssh, manager_from_db, ssh_row, store, trusted_identity
from _incus_fake import IncusFake
from _incus_fake_ops import BackupStream, backup_header, backup_tarball, parse_backup
from _incus_ssh_fake import IncusSshFake, make_ssh_key
from pegaprox.core.incus_client import IncusClient, IncusError, api_path, instance_path
from pegaprox.core.incus_identity import generate_identity

MEMBER_STATE = '/1.0/cluster/members/{}/state'


@pytest.fixture(scope='module')
def ident():
    return generate_identity('pegaprox')


@pytest.fixture(scope='module')
def key():
    return make_ssh_key()


def _client(fake, ident):
    return IncusClient(fake.host, fake.port, ident.cert_pem, ident.key_pem, fake.cert_pem)


@pytest.fixture
def lab(ident):
    """The lab with all three members online."""
    with lab_fake(incus3='Online') as fake:
        fake.trust(ident.cert_pem)
        c = _client(fake, ident)
        try:
            yield fake, c
        finally:
            c.close()


def _done(c, resp, timeout=10):
    return c.wait(resp, timeout=timeout, check=False)


def _err(fn):
    with pytest.raises(IncusError) as e:
        fn()
    return e.value.status, e.value.message


def _raw(fake, ident, method, path, body=b'', headers=None):
    """One request on a socket of our own: (status, headers, body) as they come."""
    import http.client
    c = _client(fake, ident)
    sock = c.open_tls_socket(timeout=5)
    try:
        head = [f'{method} {path} HTTP/1.1', f'Host: {fake.host}:{fake.port}', f'Content-Length: {len(body)}',
                'Connection: close'] + [f'{k}: {v}' for k, v in (headers or {}).items()]
        sock.sendall(('\r\n'.join(head) + '\r\n\r\n').encode() + body)
        resp = http.client.HTTPResponse(sock, method=method)
        resp.begin()
        try:
            data = resp.read()
        except http.client.IncompleteRead as e:
            data = e.partial
        return resp.status, dict(resp.getheaders()), data
    finally:
        sock.close()
        c.close()


def _until(cond, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.02)
    return False


def _move(c, name, target, live=False, project=None, **body):
    return c.post(instance_path(name), dict({'migration': True, 'live': live}, **body), target=target,
                  project=project)


def _state(c, member, action, mode=None):
    body = {'action': action}
    if mode is not None:
        body['mode'] = mode
    return c.post(api_path('cluster', 'members', member, 'state'), body)


def _events(fake, action):
    return [e for e in list(fake.event_log) if e['type'] == 'lifecycle' and e['metadata']['action'] == action]


def _stop(fake, name, project='default'):
    """Stopped as a user stops it (last_state STOPPED)."""
    inst = fake.instance(name, project)
    inst['status'], inst['status_code'] = 'Stopped', 102
    inst['config']['volatile.last_state.power'] = 'STOPPED'
    return inst


# ---------------------------------------------------------------------------
# the fake itself
# ---------------------------------------------------------------------------

def test_no_part_of_the_fake_hides_a_name_of_another():
    """IncusFake and its mixins share one namespace: a method of the same name in two of
    them lets one shadow the other without a word (the snapshot _restore once hid the
    member restore)."""
    import _incus_fake_ops
    import _incus_fake_store
    import _incus_fake_ws
    parts = [IncusFake, _incus_fake_store.StoreMixin, _incus_fake_ws.WsMixin, _incus_fake_ops.OpsMixin]
    seen = {}
    for cls in parts:
        for name in vars(cls):
            if name.startswith('__'):
                continue
            assert name not in seen, f'{name} is in {seen.get(name)} and {cls.__name__}'
            seen[name] = cls.__name__


def test_api_extensions_of_phase_3a(lab):
    _, c = lab
    ext = c.server()['api_extensions']
    for e in ('clustering_evacuation', 'clustering_evacuation_live', 'clustering_evacuation_mode',
              'cluster_evacuating_restoring', 'container_backup', 'direct_backup', 'migration_stateful',
              'migration_progress'):
        assert e in ext


# ---------------------------------------------------------------------------
# moves
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('setup, name, target, live, want', [
    (None, 'web1', 'incus-2', False,
     (400, 'Instance must be stopped for a stateless move to another cluster member')),
    ('stop', 'web1', 'nowhere', False, (404, 'Cluster member "nowhere" not found')),
    ('stop+offline', 'web1', 'incus-3', False, (400, 'Target cluster member is offline')),
    ('stop', 'web1', 'incus-1', False, (400, 'Requested target server is the same as current server')),
    (None, 'web1', 'incus-2', 'refresh', (400, "Refresh migration can't be used with a stateful migration")),
])
def test_a_move_is_refused_as_incus_refuses_it(lab, setup, name, target, live, want):
    """instance_post.go (v7.0.2) :107, :245, :260, CheckTarget, :491, :504, in that order."""
    fake, c = lab
    if setup and 'stop' in setup:
        _stop(fake, name)
    if setup and 'offline' in setup:
        fake.set_member('incus-3', status='Offline')
    body = {'refresh': True} if live == 'refresh' else {}
    assert _err(lambda: _move(c, name, target, live=live == 'refresh', **body)) == want
    assert fake.instance(name)['location'] == 'incus-1' and not fake.moves


def test_a_target_on_a_standalone_server_and_a_source_that_is_offline(ident):
    with IncusFake(server_name='solo', clustered=False) as fake:
        fake.trust(ident.cert_pem)
        fake.add_instance('web1', status='Stopped')
        with _client(fake, ident) as c:
            assert _err(lambda: _move(c, 'web1', 'm2')) == (400, 'Target only allowed when clustered')
    with lab_fake(incus3='Offline') as fake:
        fake.trust(ident.cert_pem)
        with _client(fake, ident) as c:
            assert _err(lambda: c.post(instance_path('alp1'), {'migration': True})) == \
                (400, "Can't perform action as server is currently offline")


def test_a_guest_with_a_backup_cannot_move(lab):
    """instance_post.go:516-530: any backup, whoever made it, refuses the move; without it
    the same move goes through."""
    fake, c = lab
    _stop(fake, 'web1')
    fake.add_backup('web1')
    assert _err(lambda: _move(c, 'web1', 'incus-2')) == (400, 'Instances with backups cannot be moved')
    assert fake.instance('web1')['location'] == 'incus-1' and not fake.moves
    fake.instance('web1')['_backups'].clear()
    assert _done(c, _move(c, 'web1', 'incus-2'))['status'] == 'Success'
    assert fake.instance('web1')['location'] == 'incus-2'


def test_a_cold_move_keeps_the_uuid_stays_stopped_and_reports_its_progress(lab):
    fake, c = lab
    inst = _stop(fake, 'web1')
    inst['_snapshots']['snap0'] = fake._snapshot_of(inst, 'snap0')
    uid = inst['config']['volatile.uuid']
    fake.plan_operation(duration=10)
    r = _move(c, 'web1', 'incus-3')
    op = c.operation(r)
    assert op['description'] == 'Migrating instance' and op['location'] == 'incus-1'
    assert op['resources'] == {'instances': ['/1.0/instances/web1']}
    assert op['metadata']['fs_progress'].startswith('web1: ')
    assert inst['location'] == 'incus-1'                # nothing moved while it runs
    fake.finish_operation(op['id'])
    assert _done(c, r)['status'] == 'Success'
    got = c.get(instance_path('web1'))
    assert (got['location'], got['status'], got['config']['volatile.uuid']) == ('incus-3', 'Stopped', uid)
    assert 'snap0' in inst['_snapshots']
    assert fake.moves == [{'project': 'default', 'name': 'web1', 'from': 'incus-1', 'to': 'incus-3', 'live': False,
                           'uuid': uid}]
    [ev] = _events(fake, 'instance-migrated')
    assert ev['location'] == 'incus-1' and ev['metadata']['name'] == 'web1'


def test_a_live_move_needs_migration_stateful(lab):
    """driver_qemu MigrateSend: the operation fails, the VM stays; with migration.stateful it
    moves and keeps running, its progress ends in live_migrate_instance_progress."""
    fake, c = lab
    op = _done(c, _move(c, 'vm1', 'incus-1', live=True))
    assert op['status'] == 'Failure' and op['err'] == (
        'Instance move to destination failed on source: Failed migration on source: Live migration requires '
        'migration.stateful to be set to true')
    assert fake.instance('vm1')['location'] == 'incus-2'
    fake.instance('vm1')['config']['migration.stateful'] = 'true'
    fake.plan_operation(duration=1.0)
    r = _move(c, 'vm1', 'incus-1', live=True)
    assert _until(lambda: 'live_migrate_instance_progress' in c.operation(r)['metadata'], 3)
    assert _done(c, r)['status'] == 'Success'
    assert (fake.instance('vm1')['location'], fake.instance('vm1')['status']) == ('incus-1', 'Running')
    assert not _events(fake, 'instance-shutdown')


def test_a_live_move_of_a_container_needs_criu_and_live_is_dropped_for_a_stopped_one(lab):
    fake, c = lab
    op = _done(c, _move(c, 'web1', 'incus-2', live=True))
    assert op['status'] == 'Failure' and op['err'].startswith(
        "Failed setting up instance migration on source: Unable to perform live container migration. CRIU isn't "
        "installed on the source server.")
    fake.criu = True
    assert _done(c, _move(c, 'web1', 'incus-2', live=True))['status'] == 'Success'
    assert fake.instance('web1')['status'] == 'Running'
    _stop(fake, 'vm1')
    assert _done(c, _move(c, 'vm1', 'incus-1', live=True))['status'] == 'Success'
    assert fake.moves[-1]['live'] is False


def test_an_evacuated_target_takes_a_move(lab):
    """createFromMigration skips its evacuated check for a cluster request: Incus itself
    does not keep a move off a member in maintenance, PegaProx has to."""
    fake, c = lab
    _stop(fake, 'web1')
    fake.set_member('incus-2', status='Evacuated')
    assert _done(c, _move(c, 'web1', 'incus-2'))['status'] == 'Success'
    assert fake.instance('web1')['location'] == 'incus-2'


def test_a_lost_202_still_moves_and_a_second_send_is_refused(lab):
    """The fault 'lost': the move happens, its answer is a reset. Read back: the location
    and the operation list say it; a second POST is refused as the same member."""
    fake, c = lab
    _stop(fake, 'web1')
    fake.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    with pytest.raises(IncusError):
        _move(c, 'web1', 'incus-2')
    assert fake.settle()
    assert c.get(instance_path('web1'))['location'] == 'incus-2'
    ops = [o for o in c.get(api_path('operations'), recursion=1).get('success', [])
           if o['description'] == 'Migrating instance']
    assert len(ops) == 1
    assert _err(lambda: _move(c, 'web1', 'incus-2')) == (400, 'Requested target server is the same as current server')
    assert len(fake.moves) == 1


def test_the_fail_and_hold_knobs_of_a_move(lab):
    fake, c = lab
    _stop(fake, 'web1')
    fake.fail_move('web1', err='Instance move to destination failed: the disk broke')
    op = _done(c, _move(c, 'web1', 'incus-2'))
    assert (op['status'], op['err']) == ('Failure', 'Instance move to destination failed: the disk broke')
    assert fake.instance('web1')['location'] == 'incus-1'
    fake.plan_operation(hold=True)
    r = _move(c, 'web1', 'incus-2')
    time.sleep(0.2)
    assert c.operation(r)['status'] == 'Running' and fake.instance('web1')['location'] == 'incus-1'
    fake.finish_operation(r.metadata['id'])
    assert _done(c, r)['status'] == 'Success' and fake.instance('web1')['location'] == 'incus-2'


def test_a_local_volume_goes_along_only_when_it_is_dependent(lab):
    """disk.CanMigrate: a custom volume of a local pool moves with the instance when it is
    `dependent`. One that is not does not stop a cold move (seen on Incus 7.0.2): the instance moves, the
    volume stays where it was and the start on the new member fails on it."""
    fake, c = lab
    inst = _stop(fake, 'web1')
    fake.add_volume('local', 'data', location='incus-1')
    inst['devices']['data'] = {'type': 'disk', 'pool': 'local', 'source': 'data', 'path': '/srv'}
    assert _done(c, _move(c, 'web1', 'incus-3'))['status'] == 'Success'
    assert inst['location'] == 'incus-3'
    assert [loc for (p, proj, n, loc) in fake.volumes if n == 'data'] == ['incus-1']
    op = _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}))
    assert (op['status'], op['err']) == ('Failure', 'Failed start validation for device "data": Failed loading '
                                                    'custom volume: Storage volume not found')
    assert inst['status'] == 'Stopped'
    # moved back, it starts again; dependent, the volume goes along
    assert _done(c, _move(c, 'web1', 'incus-1'))['status'] == 'Success'
    assert _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}))['status'] == 'Success'
    _stop(fake, 'web1')
    inst['devices']['data']['dependent'] = 'true'
    assert _done(c, _move(c, 'web1', 'incus-3'))['status'] == 'Success'
    assert [loc for (p, proj, n, loc) in fake.volumes if n == 'data'] == ['incus-3']
    assert _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}))['status'] == 'Success'


def test_a_guest_does_not_start_where_one_of_its_name_runs_on_the_same_network(lab):
    """checkAddressConflict across projects (seen on Incus 7.0.2): web1 of default moved to incus-2, where
    web1 of tenant-a runs on incusbr0 too, does not start there. A stopped one, or one on
    another member, is no conflict."""
    fake, c = lab
    inst = _stop(fake, 'web1')
    assert fake.instance('web1', 'tenant-a')['status'] == 'Running'
    assert _done(c, _move(c, 'web1', 'incus-2'))['status'] == 'Success'
    op = _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}))
    assert (op['status'], op['err']) == ('Failure', 'Failed start validation for device "eth0": Instance DNS name '
                                                    '"web1" already used on network')
    assert inst['status'] == 'Stopped'
    _stop(fake, 'web1', 'tenant-a')
    assert _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}))['status'] == 'Success'
    op = _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}, project='tenant-a'))
    assert op['status'] == 'Failure' and 'Instance DNS name "web1" already used on network' in op['err']
    assert _done(c, _move(c, 'web1', 'incus-1', project='tenant-a'))['status'] == 'Success'
    assert _done(c, c.put(instance_path('web1', 'state'), {'action': 'start'}, project='tenant-a'))['status'] == \
        'Success'


def test_an_evacuated_guest_that_does_not_start_on_its_new_member_fails_the_evacuation(lab):
    """evacuateInstancesFunc starts a guest it moved cold on the target; a start that fails is
    collected (seen on Incus 7.0.2: 'Failed to evacuate instances:\n - default/p3q: Failed start
    validation ...'), the rest goes on, the guest stays moved and stopped, the member is
    Online again."""
    fake, c = lab
    fake.set_member('incus-3', status='Offline')
    op = _done(c, _state(c, 'incus-2', 'evacuate'))
    assert (op['status'], op['err']) == ('Failure', 'Failed to evacuate instances:\n - tenant-a/web1: Failed start '
                                                    'validation for device "eth0": Instance DNS name "web1" already '
                                                    'used on network')
    web = fake.instance('web1', 'tenant-a')
    assert (web['location'], web['status']) == ('incus-1', 'Stopped')
    assert web['config']['volatile.evacuate.origin'] == 'incus-2'
    assert (fake.instance('vm1')['location'], fake.instance('vm1')['status']) == ('incus-1', 'Running')
    assert fake.members['incus-2']['status'] == 'Online'


def test_a_restore_ends_at_the_first_start_on_the_member_that_fails(lab):
    """restoreClusterMember starts the guests on the member first and stops at the first that
    fails, with its text (seen on Incus 7.0.2); the member is Evacuated again."""
    fake, c = lab
    assert _done(c, _state(c, 'incus-2', 'evacuate', 'stop'))['status'] == 'Success'
    # web1 of default, running on incus-2 meanwhile, keeps web1 of tenant-a from starting there
    _stop(fake, 'web1')
    fake.instance('web1')['location'] = 'incus-2'
    fake.instance('web1')['status'] = 'Running'
    op = _done(c, _state(c, 'incus-2', 'restore'))
    assert op['status'] == 'Failure' and op['err'].startswith(
        'Failed to start instance "web1": Failed start validation for device "eth0": Instance DNS name "web1" '
        'already used on network'), op['err']
    assert fake.members['incus-2']['status'] == 'Evacuated'


def test_a_cli_restore_that_ends_at_a_failed_start_leaves_the_member_evacuated(lab):
    """The CLI restore of the fake (restore_member) ends the same way: Evacuated, and the failure
    said, never a member left Restoring."""
    fake, c = lab
    assert _done(c, _state(c, 'incus-2', 'evacuate', 'stop'))['status'] == 'Success'
    _stop(fake, 'web1')
    fake.instance('web1')['location'] = 'incus-2'
    fake.instance('web1')['status'] = 'Running'
    failures = fake.restore_member('incus-2')
    assert len(failures) == 1 and 'Instance DNS name "web1" already used on network' in failures[0], failures
    assert fake.members['incus-2']['status'] == 'Evacuated'


# ---------------------------------------------------------------------------
# the member state: evacuate and restore
# ---------------------------------------------------------------------------

def test_an_evacuation_is_an_operation_without_project_while_the_member_is_evacuating(lab):
    """clusterNodeStatePost: a task with project "" on the member; listed in every project;
    Evacuating with "Unavailable due to maintenance", evacuation_progress a plain string,
    then Evacuated and cluster-member-evacuated."""
    fake, c = lab
    fake.plan_operation(duration=10)
    r = _state(c, 'incus-2', 'evacuate')
    member = c.get(api_path('cluster', 'members', 'incus-2'))
    assert (member['status'], member['message']) == ('Evacuating', 'Unavailable due to maintenance')
    op = c.operation(r)
    assert (op['description'], op['location'], op['resources']) == ('Evacuating cluster member', 'incus-2', {})
    assert isinstance(op['metadata']['evacuation_progress'], str)
    assert op['metadata']['evacuation_progress'].startswith(('Migrating "', 'Stopping "'))
    for project in ('default', 'tenant-a'):
        assert f'/1.0/operations/{op["id"]}' in c.get(api_path('operations'), project=project)['running']
    fake.finish_operation(op['id'])
    assert _done(c, r)['status'] == 'Success'
    assert c.get(api_path('cluster', 'members', 'incus-2'))['status'] == 'Evacuated'
    [ev] = _events(fake, 'cluster-member-evacuated')
    assert ev['metadata']['source'] == '/1.0/cluster/members/incus-2'


def test_the_auto_rule_decides_per_guest(lab):
    """canMigrate: live for a stateful VM whose devices all move, migrate when they all
    move (stopped, moved, started again), stop when one cannot (a proxy device, a host
    path); cluster.evacuate wins over auto. volatile.evacuate.origin on what moved."""
    fake, c = lab
    fake.instance('vm1')['config']['migration.stateful'] = 'true'
    fake.add_instance('pinned', location='incus-2', devices={
        'web': {'type': 'proxy', 'listen': 'tcp:0.0.0.0:80', 'connect': 'tcp:127.0.0.1:80'}})
    fake.add_instance('hostpath', location='incus-2', devices={
        'srv': {'type': 'disk', 'source': '/srv', 'path': '/srv'}})
    fake.add_instance('told', location='incus-2', config={'cluster.evacuate': 'stop'})
    assert _done(c, _state(c, 'incus-2', 'evacuate'))['status'] == 'Success'
    web = fake.instance('web1', 'tenant-a')
    assert web['location'] != 'incus-2' and web['status'] == 'Running'
    assert web['config']['volatile.evacuate.origin'] == 'incus-2'
    vm = fake.instance('vm1')
    assert vm['location'] != 'incus-2' and vm['status'] == 'Running'
    for name in ('pinned', 'hostpath', 'told'):
        inst = fake.instance(name)
        assert (inst['location'], inst['status']) == ('incus-2', 'Stopped'), name
        assert inst['config']['volatile.last_state.power'] == 'RUNNING', name
        assert 'volatile.evacuate.origin' not in inst['config']
    stopped = {e['metadata']['name'] for e in _events(fake, 'instance-shutdown')}
    assert stopped == {'web1', 'pinned', 'hostpath', 'told'}       # vm1 moved live, never stopped


def test_a_guest_without_a_target_is_stopped_in_place_and_the_evacuation_succeeds(lab):
    """evacuateInstancesFunc: a guest that would move live was not stopped first; with no
    candidate it is stopped in place, marked RUNNING, and the evacuation still succeeds."""
    fake, c = lab
    fake.instance('vm1')['config']['migration.stateful'] = 'true'
    fake.set_member('incus-1', status='Offline')
    fake.set_member('incus-3', status='Evacuated')
    assert _done(c, _state(c, 'incus-2', 'evacuate'))['status'] == 'Success'
    for key in (('tenant-a', 'web1'), ('default', 'vm1')):
        inst = fake.instances[key]
        assert (inst['location'], inst['status']) == ('incus-2', 'Stopped'), key
        assert inst['config']['volatile.last_state.power'] == 'RUNNING'
    assert fake.members['incus-2']['status'] == 'Evacuated' and not fake.moves


def test_a_failing_guest_fails_the_evacuation_and_the_member_goes_back_online(lab):
    """concurrentInstanceActions: every guest is tried, the failures are listed, the
    reverter puts the member back to Online; what moved stays moved."""
    fake, c = lab
    fake.fail_move('web1', project='tenant-a', err='the disk broke')
    op = _done(c, _state(c, 'incus-2', 'evacuate'))
    assert (op['status'], op['err']) == ('Failure', 'Failed to evacuate instances:\n - tenant-a/web1: the disk broke')
    assert fake.members['incus-2']['status'] == 'Online'
    assert fake.instance('vm1')['location'] != 'incus-2'
    assert fake.instance('web1', 'tenant-a')['location'] == 'incus-2'
    assert not _events(fake, 'cluster-member-evacuated')


@pytest.mark.parametrize('action, mode, want', [
    ('evacuate', 'refresh', (400, 'Invalid value "refresh" (not one of [auto migrate live-migrate refresh-migrate '
                                  'stop stateful-stop force-stop])')),
    ('restore', 'auto', (400, 'Invalid restore mode "auto"')),
    ('heal', None, (400, 'Unknown action "heal"')),
])
def test_the_member_state_is_refused_as_incus_refuses_it(lab, action, mode, want):
    fake, c = lab
    assert _err(lambda: _state(c, 'incus-2', action, mode)) == want
    assert fake.members['incus-2']['status'] == 'Online'
    assert _err(lambda: _state(c, 'nobody', 'evacuate')) == (404, 'Cluster member not found')


def test_a_single_member_takes_auto_as_stop_and_refuses_the_rest(ident):
    with IncusFake() as fake:
        fake.trust(ident.cert_pem)
        fake.add_instance('web1')
        with _client(fake, ident) as c:
            assert _err(lambda: _state(c, 'incus1', 'evacuate', 'migrate')) == \
                (400, 'Can\'t perform "migrate" evacuation on a single node cluster')
            assert _done(c, _state(c, 'incus1', 'evacuate'))['status'] == 'Success'
            assert fake.instance('web1')['status'] == 'Stopped' and fake.members['incus1']['status'] == 'Evacuated'


def test_a_second_evacuation_while_one_runs_fails_and_leaves_the_state(lab):
    fake, c = lab
    fake.plan_operation(hold=True)
    first = _state(c, 'incus-2', 'evacuate')
    op = _done(c, _state(c, 'incus-2', 'evacuate'))
    assert (op['status'], op['err']) == ('Failure', 'Cluster member is already in requested state')
    assert fake.members['incus-2']['status'] == 'Evacuating'
    fake.finish_operation(first.metadata['id'])
    assert _done(c, first)['status'] == 'Success' and fake.members['incus-2']['status'] == 'Evacuated'


def test_a_restore_starts_what_stopped_and_moves_back_what_came_from_the_member(lab):
    fake, c = lab
    fake.instance('vm1')['config']['migration.stateful'] = 'true'
    fake.add_instance('pinned', location='incus-2', devices={
        'web': {'type': 'proxy', 'listen': 'tcp:0.0.0.0:80', 'connect': 'tcp:127.0.0.1:80'}})
    assert _done(c, _state(c, 'incus-2', 'evacuate'))['status'] == 'Success'
    fake.plan_operation(duration=10)
    r = _state(c, 'incus-2', 'restore')
    assert c.get(api_path('cluster', 'members', 'incus-2'))['status'] == 'Restoring'
    op = c.operation(r)
    assert op['description'] == 'Restoring cluster member'
    assert op['metadata']['evacuation_progress'].startswith('Migrating "')
    fake.finish_operation(op['id'])
    assert _done(c, r)['status'] == 'Success'
    for key in (('tenant-a', 'web1'), ('default', 'vm1'), ('default', 'pinned')):
        inst = fake.instances[key]
        assert (inst['location'], inst['status']) == ('incus-2', 'Running'), key
        assert 'volatile.evacuate.origin' not in inst['config']
    assert fake.members['incus-2']['status'] == 'Online'
    assert len(_events(fake, 'cluster-member-restored')) == 1


def test_a_restore_with_skip_leaves_every_guest_where_it_is(lab):
    fake, c = lab
    assert _done(c, _state(c, 'incus-2', 'evacuate'))['status'] == 'Success'
    away = {k: i['location'] for k, i in fake.instances.items()}
    assert _done(c, _state(c, 'incus-2', 'restore', 'skip'))['status'] == 'Success'
    assert {k: i['location'] for k, i in fake.instances.items()} == away
    assert fake.members['incus-2']['status'] == 'Online'


def test_a_restore_of_an_online_member_is_not_refused(lab):
    """v7.0.2 sets Restoring from Created without a check: a restore of a member that is
    Online goes through, and starts what is stopped there with last_state RUNNING."""
    fake, c = lab
    inst = fake.instance('vm1')
    inst['status'], inst['status_code'] = 'Stopped', 102          # stopped, last_state still RUNNING
    assert _done(c, _state(c, 'incus-2', 'restore'))['status'] == 'Success'
    assert fake.members['incus-2']['status'] == 'Online' and inst['status'] == 'Running'


def test_a_guest_with_a_backup_is_evacuated_but_does_not_come_back(lab):
    """The evacuation calls migrateInstance directly (no backup check); the restore goes
    through the move API, which refuses it. The restore fails and the member stays
    Evacuated."""
    fake, c = lab
    fake.add_backup('vm1')
    assert _done(c, _state(c, 'incus-2', 'evacuate'))['status'] == 'Success'
    assert fake.instance('vm1')['location'] != 'incus-2'
    op = _done(c, _state(c, 'incus-2', 'restore'))
    assert op['status'] == 'Failure'
    assert op['err'] == ('Failed to restore instances:\n - default/vm1: Migration API failure: '
                         'Instances with backups cannot be moved')
    assert fake.members['incus-2']['status'] == 'Evacuated'
    assert fake.instance('web1', 'tenant-a')['location'] == 'incus-2'


def test_a_member_in_maintenance_refuses_a_create_in_every_state(lab):
    """LocalNodeIsEvacuated: Evacuated, Evacuating and Restoring."""
    fake, c = lab
    for status in ('Evacuating', 'Restoring', 'Evacuated'):
        fake.set_member('incus-2', status=status)
        assert _err(lambda: c.post(api_path('instances'), {'name': 'x', 'source': {'type': 'none'}},
                                   target='incus-2')) == (403, 'Cluster member is evacuated'), status
        fake.self_member = 'incus-2'            # the member that got the request
        assert _err(lambda: c.post(api_path('instances'), {'name': 'x', 'source': {'type': 'none'}})) == \
            (403, 'Cluster member is evacuated'), status
        fake.self_member = None


def test_the_cli_evacuation_and_restore_behind_pegaprox_s_back(lab):
    fake, c = lab
    assert fake.evacuate_member('incus-2') == []
    assert c.get(api_path('cluster', 'members', 'incus-2'))['status'] == 'Evacuated'
    assert fake.instance('vm1')['config']['volatile.evacuate.origin'] == 'incus-2'
    assert fake.restore_member('incus-2') == []
    assert fake.instance('vm1')['location'] == 'incus-2'
    assert c.get(api_path('cluster', 'members', 'incus-2'))['status'] == 'Online'


def test_a_member_that_goes_down_and_comes_back_after_a_reboot(lab):
    """member_down/member_up (the SSH fake's reboot): Offline with its instances listed as
    Error, then what it was, uptime from 0, what ran starts again."""
    fake, c = lab
    fake.member_down('incus-2')
    rows = {i['name']: i for i in c.get(api_path('instances'), project='tenant-a', recursion=1)}
    assert rows['web1']['status'] == 'Error'
    # MK Dec 2026 - seen on Incus 7.0.2: 503, not the 500 this guessed before
    assert _err(lambda: c.get(api_path('cluster', 'members', 'incus-2', 'state'))) == \
        (503, 'Cluster member "incus-2" is offline')
    fake.member_up('incus-2')
    assert c.get(api_path('cluster', 'members', 'incus-2'))['status'] == 'Online'
    assert c.get(api_path('cluster', 'members', 'incus-2', 'state'))['sysinfo']['uptime'] <= 1
    assert fake.instance('web1', 'tenant-a')['status'] == 'Running'
    fake.evacuate_member('incus-3')
    fake.member_down('incus-3')
    fake.member_up('incus-3')
    assert fake.members['incus-3']['status'] == 'Evacuated'


# ---------------------------------------------------------------------------
# backups
# ---------------------------------------------------------------------------

def test_backups_are_listed_made_got_renamed_and_deleted(lab):
    fake, c = lab
    fake.add_backup('web1', 'backup4')
    r = c.post(instance_path('web1', 'backups'), {})
    op = c.operation(r)
    assert op['description'] == 'Backing up instance'
    assert op['resources'] == {'instances': ['/1.0/instances/web1'], 'backups': ['/1.0/instances/web1/backups/backup5']}
    assert _done(c, r)['status'] == 'Success'
    assert c.get(instance_path('web1', 'backups')) == ['/1.0/instances/web1/backups/backup4',
                                                        '/1.0/instances/web1/backups/backup5']
    rows = c.get(instance_path('web1', 'backups'), recursion=1)
    assert set(rows[0]) == {'name', 'created_at', 'expires_at', 'instance_only', 'optimized_storage'}
    assert rows[1]['expires_at'] == '0001-01-01T00:00:00Z'
    # another project's list carries no project in its URLs (instanceBackupsGet)
    assert _done(c, c.post(instance_path('web1', 'backups'), {'name': 'mine'}, project='tenant-a'))['status'] == 'Success'
    assert c.get(instance_path('web1', 'backups'), project='tenant-a') == ['/1.0/instances/web1/backups/mine']
    assert c.get(instance_path('web1', 'backups', 'backup5'))['name'] == 'backup5'
    assert _err(lambda: c.get(instance_path('web1', 'backups', 'nope'))) == (404, 'Instance backup not found')
    r = c.post(instance_path('web1', 'backups', 'backup5'), {'name': 'kept'})
    assert c.operation(r)['description'] == 'Renaming instance backup' and _done(c, r)['status'] == 'Success'
    r = c.delete(instance_path('web1', 'backups', 'kept'))
    assert c.operation(r)['description'] == 'Removing instance backup' and _done(c, r)['status'] == 'Success'
    assert list(fake.instance('web1')['_backups']) == ['backup4']
    actions = [e['metadata']['action'] for e in fake.event_log if e['type'] == 'lifecycle'
               and 'backup' in e['metadata']['action']]
    assert actions == ['instance-backup-created'] * 3 + ['instance-backup-renamed', 'instance-backup-deleted']


def test_a_duplicate_backup_fails_its_operation_and_a_slash_is_refused(lab):
    fake, c = lab
    fake.add_backup('web1', 'nightly')
    op = _done(c, c.post(instance_path('web1', 'backups'), {'name': 'nightly'}))
    assert (op['status'], op['err']) == ('Failure', 'Backup "web1/nightly" already exists')
    assert _err(lambda: c.post(instance_path('web1', 'backups'), {'name': 'a/b'})) == \
        (400, 'Invalid backup name: Name contains invalid character "/"')
    assert _err(lambda: c.post(instance_path('web1', 'backups', 'nightly'), {'name': 'a/b'})) == \
        (400, 'Invalid backup name: Name contains invalid character "/"')


def test_a_project_that_blocks_backups(lab):
    """AllowBackupCreation returns a plain error: SmartError makes it a 500 (as the lab
    showed for the snapshot twin)."""
    fake, c = lab
    fake.projects['tenant-a']['config'].update({'restricted': 'true', 'restricted.backups': 'block'})
    assert _err(lambda: c.post(instance_path('web1', 'backups'), {}, project='tenant-a')) == \
        (500, 'Project "tenant-a" doesn\'t allow for backup creation')


def test_expired_backups_go_on_tick(lab):
    fake, c = lab
    fake.add_backup('web1', 'old', expires_at='2026-12-25T00:00:00Z')
    fake.add_backup('web1', 'keep')
    fake.add_backup('web1', 'later', expires_at='2026-12-31T00:00:00.123456789Z')
    fake.wall = lambda: datetime.datetime(2026, 12, 24, 12, tzinfo=datetime.timezone.utc)
    assert fake.tick() == []
    fake.wall = lambda: datetime.datetime(2026, 12, 26, tzinfo=datetime.timezone.utc)
    c.get(instance_path('web1', 'backups'))                 # a call alone prunes nothing
    assert set(fake.instance('web1')['_backups']) == {'old', 'keep', 'later'}
    assert fake.tick() == ['web1/old']
    assert set(fake.instance('web1')['_backups']) == {'keep', 'later'}
    assert len(_events(fake, 'instance-backup-deleted')) == 1


def test_optimized_storage_only_on_a_pool_that_has_it(lab):
    fake, c = lab
    assert _done(c, c.post(instance_path('web1', 'backups'), {'optimized_storage': True}))['status'] == 'Success'
    assert c.get(instance_path('web1', 'backups', 'backup0'))['optimized_storage'] is False      # dir
    fake.pools['local']['driver'] = 'btrfs'
    assert _done(c, c.post(instance_path('web1', 'backups'), {'optimized_storage': True}))['status'] == 'Success'
    assert c.get(instance_path('web1', 'backups', 'backup1'))['optimized_storage'] is True


def test_recursion_2_carries_the_backups(lab):
    fake, c = lab
    fake.add_backup('web1')
    full = c.get(instance_path('web1'), recursion=1)
    assert [b['name'] for b in full['backups']] == ['backup0']


def test_the_export_streams_the_whole_tarball(lab, ident):
    fake, c = lab
    fake.backup_size = 3 << 20
    fake.add_backup('web1', 'b0')
    want = fake.backup_stream('web1', 'b0')
    status, headers, body = _raw(fake, ident, 'GET', '/1.0/instances/web1/backups/b0/export')
    assert status == 200 and headers['Content-Type'] == 'application/octet-stream'
    assert headers['Content-Length'] == str(3 << 20) and headers['Content-Disposition'] == 'inline;filename='
    assert len(body) == 3 << 20 and hashlib.sha256(body).hexdigest() == want.sha256()
    head = parse_backup(body)
    assert head['name'] == 'web1' and head['config']['volatile.uuid'] == fake.instance('web1')['config']['volatile.uuid']
    assert fake.exports[-1] == {'project': 'default', 'name': 'web1', 'backup': 'b0', 'size': 3 << 20,
                                'bytes': 3 << 20, 'complete': True, 'cut': False}
    assert len(_events(fake, 'instance-backup-retrieved')) == 1
    status, _, body = _raw(fake, ident, 'GET', '/1.0/instances/web1/backups/nope/export')
    assert (status, json.loads(body)['error']) == (404, 'Instance backup not found')


def test_the_cut_and_stall_knobs_of_the_export(lab, ident):
    fake, c = lab
    fake.add_backup('web1', 'b0', size=1 << 20)
    fake.cut_next_export()
    status, headers, body = _raw(fake, ident, 'GET', '/1.0/instances/web1/backups/b0/export')
    assert status == 200 and len(body) == 1 << 19 and fake.exports[-1]['cut'] is True
    fake.stall_next_export(1000, 0.6)
    started = time.monotonic()
    status, _, body = _raw(fake, ident, 'GET', '/1.0/instances/web1/backups/b0/export')
    assert len(body) == 1 << 20 and time.monotonic() - started >= 0.5


def test_a_direct_backup_streams_and_keeps_nothing(lab, ident):
    """Accept: application/octet-stream on the POST (direct_backup, v7.0.2): the tarball
    comes in the answer, no backup is kept, so nothing blocks a move."""
    fake, c = lab
    status, headers, body = _raw(fake, ident, 'POST', '/1.0/instances/web1/backups', b'{}',
                                 {'Accept': 'application/octet-stream', 'Content-Type': 'application/json'})
    assert status == 200 and headers.get('Transfer-Encoding') == 'chunked'
    assert parse_backup(body)['name'] == 'web1' and len(body) == fake.backup_size
    assert fake.instance('web1')['_backups'] == {}
    assert fake.settle()
    status, _, body = _raw(fake, ident, 'POST', '/1.0/instances/web1/backups', b'{"name": "x"}',
                           {'Accept': 'application/octet-stream', 'Content-Type': 'application/json'})
    assert (status, json.loads(body)['error']) == (400, 'No backup name can be set when requesting a direct backup '
                                                        'with Accept: application/octet-stream')


# ---------------------------------------------------------------------------
# the import
# ---------------------------------------------------------------------------

def _import(c, blob, project=None, target=None, **headers):
    hdrs = {f'X-Incus-{k}': v for k, v in headers.items()}
    return c.upload(api_path('instances'), io.BytesIO(blob), length=len(blob), headers=hdrs, project=project,
                    target=target)


def test_an_import_lands_on_the_member_that_got_it_with_the_uuid_of_the_backup(lab):
    """createFromBackup does not read ?target: the member that got the request takes it.
    A task "Restoring backup"; the instance is there once it succeeded, stopped, with the
    config of the backup, the volatile keys included."""
    fake, c = lab
    fake.self_member = 'incus-2'
    uid = fake.instance('web1')['config']['volatile.uuid']
    blob = backup_tarball('web1', config={'volatile.uuid': uid, 'limits.memory': '256MiB'}, size=2 << 20,
                          snapshots=['snap0'])
    fake.plan_operation(duration=10)
    r = _import(c, blob, target='incus-3', name='web1copy')
    op = c.operation(r)
    assert (op['description'], op['location']) == ('Restoring backup', 'incus-2')
    assert op['resources'] == {'instances': ['/1.0/instances/web1copy']}
    assert ('default', 'web1copy') not in fake.instances
    fake.finish_operation(op['id'])
    assert _done(c, r)['status'] == 'Success'
    got = c.get(instance_path('web1copy'))
    assert (got['location'], got['status']) == ('incus-2', 'Stopped')
    assert got['config']['volatile.uuid'] == uid and got['config']['limits.memory'] == '256MiB'
    assert not any(k.startswith('image.') for k in got['config'])
    assert list(fake.instance('web1copy')['_snapshots']) == ['snap0']
    up = fake.backup_uploads[-1]
    assert (up['bytes'], up['complete'], up['member']) == (2 << 20, True, 'incus-2')
    assert up['sha256'] == hashlib.sha256(blob).hexdigest()


def test_a_member_s_own_address_takes_the_import_on_that_member(lab, ident):
    """listen_as: a port of its own per member, named by the member's url. What comes in
    there is answered as that member, so an import streamed to a member's own address lands
    on it and an evacuated member refuses it there only."""
    fake, c = lab
    port = fake.listen_as('incus-3')
    url = {m['server_name']: m['url'] for m in c.get(api_path('cluster', 'members'), recursion=1)}
    assert url['incus-3'] == f'https://127.0.0.1:{port}' and url['incus-2'] == f'https://127.0.0.1:{fake.port}'
    with IncusClient(fake.host, port, ident.cert_pem, ident.key_pem, fake.cert_pem) as c3:
        assert _done(c3, _import(c3, backup_tarball('on3')))['status'] == 'Success'
        fake.set_member('incus-3', status='Evacuated')
        assert _err(lambda: _import(c3, backup_tarball('again'))) == (403, 'Cluster member is evacuated')
    assert fake.instance('on3')['location'] == 'incus-3'
    assert _done(c, _import(c, backup_tarball('again')))['status'] == 'Success'
    assert fake.instance('again')['location'] == 'incus-1'


def test_the_overrides_of_an_import(lab):
    fake, c = lab
    blob = backup_tarball('raw1', config={'raw.lxc': 'lxc.apparmor.profile=unconfined'},
                          devices={'eth0': {'type': 'nic', 'network': 'incusbr0', 'name': 'eth0'}})
    assert _done(c, _import(c, blob, config='limits.cpu=2 boot.autostart=false',
                            devices='eth0,network=incusbr1'))['status'] == 'Success'
    inst = fake.instance('raw1')
    assert inst['config']['raw.lxc'] == 'lxc.apparmor.profile=unconfined'       # Incus takes it, PegaProx must not
    assert (inst['config']['limits.cpu'], inst['devices']['eth0']['network']) == ('2', 'incusbr1')


@pytest.mark.parametrize('blob, headers, want', [
    (b'\x1f\x8b' + b'\x00' * 64, {}, (400, 'Backup is missing at "backup/index.yaml"')),
    (b'\x00' * 257 + b'ustar' + b'\x00' * 250, {}, (400, 'Backup is missing at "backup/index.yaml"')),
    (b'not an archive at all' * 50, {}, (500, 'Unsupported compression')),
    (None, {'name': '-x'}, (400, 'Invalid instance name: Name must not start with "-" character')),
    (None, {'name': 'a_b'}, (400, 'Invalid instance name: Name can only contain alphanumeric and hyphen characters')),
    (None, {'config': 'limits.cpu'}, (400, 'Failed to parse config <key>=<value>: "limits.cpu"')),
    (None, {'devices': 'eth0'}, (400, 'Failed to parse device <device>,<key>=<value>: "eth0"')),
    (None, {'pool': 'nopool'}, (500, 'Storage pool not found: Storage pool not found')),
])
def test_an_import_is_refused_as_incus_refuses_it(lab, blob, headers, want):
    fake, c = lab
    blob = blob if blob is not None else backup_tarball('imp1')
    assert _err(lambda: _import(c, blob, **headers)) == want
    assert fake.backup_uploads[-1]['complete'] is True          # read whole, then refused
    assert ('default', 'imp1') not in fake.instances


def test_an_evacuated_member_refuses_an_import_before_the_body(lab):
    fake, c = lab
    for status in ('Evacuated', 'Evacuating', 'Restoring'):
        fake.set_member('incus-1', status=status)
        assert _err(lambda: _import(c, backup_tarball('imp1', size=4 << 20))) == (403, 'Cluster member is evacuated')
    assert fake.backup_uploads == []


def test_a_taken_name_fails_the_import(lab):
    """On the member that holds it the volume unpack fails, elsewhere the record check of
    internalImportFromBackup."""
    fake, c = lab
    op = _done(c, _import(c, backup_tarball('web1')))
    assert (op['status'], op['err']) == ('Failure', 'Create instance from backup: Cannot restore volume, already exists '
                                                    'on target')
    fake.self_member = 'incus-3'
    op = _done(c, _import(c, backup_tarball('vm1')))
    assert (op['status'], op['err']) == ('Failure', 'Failed importing backup: Entry for instance "vm1" already exists '
                                                    'in the database')
    assert fake.instance('vm1')['location'] == 'incus-2'


def test_the_uuid_knob_of_the_import(lab):
    """v7.0.2 keeps the volatile keys of the backup (no X-Incus-copy before 7.8): next to its
    source the import duplicates the uuid. import_uuid='refuse' fails it (L1 decides which
    one the lab does), 'new' gives a fresh one."""
    fake, c = lab
    uid = fake.instance('web1')['config']['volatile.uuid']
    blob = backup_tarball('web1', config={'volatile.uuid': uid})
    assert _done(c, _import(c, blob, name='dup'))['status'] == 'Success'
    assert fake.instance('dup')['config']['volatile.uuid'] == uid
    fake.import_uuid = 'refuse'
    op = _done(c, _import(c, blob, name='dup2'))
    assert op['status'] == 'Failure' and uid in op['err'] and ('default', 'dup2') not in fake.instances
    fake.import_uuid = 'new'
    assert _done(c, _import(c, blob, name='fresh'))['status'] == 'Success'
    assert fake.instance('fresh')['config']['volatile.uuid'] != uid


def test_a_cut_upload_leaves_no_instance(lab):
    fake, c = lab
    fake.cut_upload_after(100_000)
    with pytest.raises(IncusError):
        _import(c, backup_tarball('imp1', size=1 << 20))
    assert fake.backup_uploads[-1]['cut'] is True and ('default', 'imp1') not in fake.instances
    assert fake.settle() and not [o for o in fake.operations.values() if o.description == 'Restoring backup']


def test_an_export_imports_again(lab, ident):
    fake, c = lab
    fake.add_backup('vm1', 'b0')
    _, _, body = _raw(fake, ident, 'GET', '/1.0/instances/vm1/backups/b0/export')
    assert _done(c, _import(c, body, name='vm1back'))['status'] == 'Success'
    back, src = fake.instance('vm1back'), fake.instance('vm1')
    assert back['type'] == 'virtual-machine' and back['config']['limits.memory'] == src['config']['limits.memory']


def test_the_tarball_stream_is_made_as_it_is_read():
    s = BackupStream(backup_header('big'), size=64 << 20)
    pieces, n = 0, 0
    while True:
        piece = s.read(1 << 20)
        if not piece:
            break
        pieces += 1
        n += len(piece)
    assert n == 64 << 20 and pieces == 64 and len(s._block) == 64 << 10


# ---------------------------------------------------------------------------
# the SSH fake
# ---------------------------------------------------------------------------

@pytest.fixture
def ssh(key):
    with IncusSshFake(['incus-1', 'incus-2'], authorized=[key.public]) as fake:
        yield fake


def _run(client, cmd, timeout=10):
    _, o, e = client.exec_command(cmd, timeout=timeout)
    out, err = o.read().decode(), e.read().decode()
    return o.channel.recv_exit_status(), out, err


def test_each_member_has_its_own_port_and_host_key_and_a_changed_one_is_refused(ssh, key):
    assert ssh.port_of('incus-1') != ssh.port_of('incus-2')
    assert ssh.host_fingerprint('incus-1') != ssh.host_fingerprint('incus-2')
    assert ssh.node_endpoints() == {m: {'host': '127.0.0.1', 'ssh_port': ssh.port_of(m)} for m in ('incus-1', 'incus-2')}
    with ssh.client('incus-1', key) as c:
        assert _run(c, 'hostname')[1] == 'incus-1\n'
    pinned = ssh.members['incus-1'].host_key
    ssh.rotate_host_key('incus-1')
    c = paramiko.SSHClient()
    c.get_host_keys().add(f'[127.0.0.1]:{ssh.port_of("incus-1")}', pinned.get_name(), pinned)
    c.set_missing_host_key_policy(paramiko.RejectPolicy())
    with pytest.raises(paramiko.BadHostKeyException):
        c.connect('127.0.0.1', port=ssh.port_of('incus-1'), username='debian', pkey=key.pkey, allow_agent=False,
                  look_for_keys=False, timeout=5)
    c.close()
    last = ssh.dials('incus-1')[-1]
    assert last['auth'] == [] and last['authenticated'] is False     # no credential went out


def test_only_an_authorized_key_logs_in_and_a_password_only_where_one_is_set(ssh, key):
    other = make_ssh_key()
    with pytest.raises(paramiko.AuthenticationException):
        ssh.client('incus-1', other)
    with pytest.raises(paramiko.AuthenticationException):
        ssh.client('incus-1', password='debian')
    ssh.passwords['debian'] = 'pw'
    with ssh.client('incus-1', password='pw') as c:
        assert _run(c, 'whoami')[1] == 'debian\n'
    ssh.authorize(other.public, member='incus-2')
    with ssh.client('incus-2', other) as c:
        assert _run(c, 'id -u')[1] == '1000\n'
    with pytest.raises(paramiko.AuthenticationException):
        ssh.client('incus-1', other)


def test_sudo_n_runs_as_root_and_without_it_a_root_command_fails_as_debian_fails_it(ssh, key):
    with ssh.client('incus-1', key) as c:
        assert _run(c, 'id -u') == (0, '1000\n', '')
        assert _run(c, 'sudo -n id -u') == (0, '0\n', '')
        rc, _, err = _run(c, 'apt-get update')
        assert rc == 100 and 'Permission denied' in err
        rc, _, err = _run(c, 'systemctl reboot')
        assert rc == 1 and 'Interactive authentication required' in err
        ssh.members['incus-1'].sudo = 'password'
        assert _run(c, 'sudo -n apt-get update') == (1, '', 'sudo: a password is required\n')
        rc, _, err = _run(c, 'sudo apt-get update')
        assert rc == 1 and 'a terminal is required' in err
    run = ssh.runs_on('incus-1')[1]
    assert run.steps == [(['id', '-u'], True)] and run.sudo and run.sudo_n
    assert ssh.runs_on('incus-1')[-1].sudo_n is False


def test_argv_is_recorded_through_bash_c_env_and_timeout(ssh, key):
    with ssh.client('incus-1', key) as c:
        rc, out, _ = _run(c, "sudo -n bash -c 'DEBIAN_FRONTEND=noninteractive timeout 600 apt-get -y -o "
                             "Dpkg::Options::=--force-confold dist-upgrade'")
    assert rc == 0
    [run] = ssh.runs_on('incus-1')
    assert run.ran('apt-get', '-y') and run.steps == [(['apt-get', '-y', '-o', 'Dpkg::Options::=--force-confold',
                                                        'dist-upgrade'], True)]


def test_updates_show_after_apt_get_update_and_an_upgrade_needs_y(ssh, key):
    ssh.set_updates('incus-1', [('openssl', '3.5.1-1', '3.5.4-1~deb13u1'),
                                ('linux-image-amd64', '6.12.41-1', '6.12.57-1')])
    with ssh.client('incus-1', key) as c:
        assert _run(c, 'apt list --upgradable -qq')[1] == ''
        rc, out, _ = _run(c, 'sudo -n apt-get update -q')
        assert rc == 0 and 'Reading package lists' in out
        rc, out, err = _run(c, 'apt list --upgradable')
        assert out.splitlines() == ['Listing...', 'openssl/trixie-security 3.5.4-1~deb13u1 amd64 [upgradable from: 3.5.1-1]',
                                    'linux-image-amd64/trixie-security 6.12.57-1 amd64 [upgradable from: 6.12.41-1]']
        assert 'does not have a stable CLI interface' in err
        rc, out, _ = _run(c, 'apt-get -s dist-upgrade')
        assert rc == 0 and 'Inst openssl [3.5.1-1] (3.5.4-1~deb13u1 ' in out and '2 upgraded' in out
        rc, out, _ = _run(c, 'sudo -n apt-get dist-upgrade')
        assert rc == 1 and out.endswith('Abort.\n')
        assert _run(c, 'test -f /run/reboot-required')[0] == 1
        rc, out, _ = _run(c, 'sudo -n env DEBIAN_FRONTEND=noninteractive apt-get -y dist-upgrade')
        assert rc == 0 and 'Setting up openssl (3.5.4-1~deb13u1)' in out
        assert _run(c, 'test -f /run/reboot-required && cat /run/reboot-required.pkgs')[1] == 'linux-image-amd64\n'
        assert _run(c, 'apt list --upgradable 2>/dev/null')[1] == 'Listing...\n'


def test_a_second_apt_while_an_upgrade_runs_gets_the_lock(ssh, key):
    import threading
    ssh.set_updates('incus-1', [('openssl', '3.5.1-1', '3.5.4-1~deb13u1')], refreshed=True)
    ssh.members['incus-1'].upgrade_takes = 1.0
    box = {}

    def first():
        with ssh.client('incus-1', key) as c:
            box['first'] = _run(c, 'sudo -n apt-get -y dist-upgrade')[0]
    t = threading.Thread(target=first)
    t.start()
    assert _until(lambda: ssh.members['incus-1'].apt_busy, 3)
    with ssh.client('incus-1', key) as c:
        rc, _, err = _run(c, 'sudo -n apt-get -y dist-upgrade')
        assert rc == 100 and 'Could not get lock /var/lib/dpkg/lock-frontend' in err
        rc, _, err = _run(c, 'sudo -n apt-get update')
        assert rc == 100 and 'Could not get lock' in err
    t.join(5)
    assert box['first'] == 0 and not ssh.members['incus-1'].apt_busy


def test_a_member_without_internet_and_one_without_apt(key):
    with IncusSshFake(['incus-3', 'arch1'], authorized=[key.public]) as ssh:
        ssh.members['incus-3'].internet = False
        ssh.members['arch1'].apt = False
        ssh.set_updates('incus-3', [('openssl', '3.5.1-1', '3.5.4-1~deb13u1')], refreshed=True)
        with ssh.client('incus-3', key) as c:
            rc, out, err = _run(c, 'sudo -n apt-get update')
            # apt 3.0, Error-Mode persistent: a resolve failure is a warning and rc 0
            assert rc == 0 and err.startswith('W: Failed to fetch') and 'Temporary failure resolving' in err
            rc, _, err = _run(c, 'sudo -n apt-get -o APT::Update::Error-Mode=any update')
            assert rc == 100 and err.startswith('E: Failed to fetch')
            rc, _, err = _run(c, 'sudo -n apt-get -y dist-upgrade')
            assert rc == 100 and 'Unable to fetch some archives' in err
        with ssh.client('arch1', key) as c:
            assert _run(c, 'command -v apt-get') == (1, '', '')
            assert _run(c, 'command -v apt-get >/dev/null 2>&1 && echo apt || echo none')[1] == 'none\n'
            assert _run(c, 'sudo -n apt-get update')[0] == 127


def test_apt_get_update_without_internet_waits_on_dns_with_the_lock_held(key):
    """Seen on Incus 7.0.2: on incus-3 apt-get update waits minutes on the resolver. A client that stops
    reading leaves it running there with the lists lock; `timeout N` ends it with 124."""
    with IncusSshFake(['incus-3'], authorized=[key.public]) as ssh:
        m = ssh.members['incus-3']
        m.internet, m.resolve_takes = False, 1.5
        with ssh.client('incus-3', key) as c:
            began = time.monotonic()
            _, o, _e = c.exec_command('sudo -n apt-get -q -o APT::Update::Error-Mode=any update', timeout=0.4)
            with pytest.raises(Exception):
                o.read()
            rc, _, err = _run(c, 'sudo -n apt-get -q update')
            assert rc == 100 and 'Could not get lock /var/lib/apt/lists/lock' in err, err
            assert _until(lambda: not m.apt_busy, 3) and time.monotonic() - began >= 1.4
            began = time.monotonic()
            assert _run(c, 'sudo -n env LC_ALL=C timeout -k 5 0.5 apt-get -q update') == (124, '', '')
            assert time.monotonic() - began < 1.2 and not m.apt_busy
            rc, _, err = _run(c, 'sudo -n apt-get -q -o APT::Update::Error-Mode=any update')
            assert rc == 100 and 'Temporary failure resolving' in err


def test_lab_ssh_is_the_lab(key):
    """lab-facts.md: the user debian with the lab key and sudo without password on all three
    members, incus-3 without internet."""
    with lab_fake(incus3='Online') as fake, lab_ssh(fake, key) as ssh:
        assert set(ssh.members) == {'incus-1', 'incus-2', 'incus-3'}
        assert [n for n, m in ssh.members.items() if not m.internet] == ['incus-3']
        with ssh.client('incus-3', key) as c:
            assert _run(c, 'sudo -n id -un') == (0, 'root\n', '')
        row = ssh_row(ssh, key)
        assert (row['ssh_user'], row['ssh_key']) == ('debian', key.private)
        assert row['node_endpoints']['incus-3'] == {'host': '127.0.0.1', 'ssh_port': ssh.port_of('incus-3')}


def test_a_reboot_takes_the_member_offline_and_back_with_a_new_boot_id_and_uptime_0(key):
    with lab_fake(incus3='Online') as fake, lab_ssh(fake, key) as ssh:
        ssh.down_for = 0.4
        with ssh.client('incus-2', key) as c:
            boot = _run(c, 'cat /proc/sys/kernel/random/boot_id')[1].strip()
            up = float(_run(c, 'cat /proc/uptime')[1].split()[0])
            assert up >= 86400
            assert _run(c, 'sudo -n systemctl reboot')[0] == 0
        assert _until(lambda: fake.members['incus-2']['status'] == 'Offline', 2)
        assert fake.instance('web1', 'tenant-a')['status'] == 'Stopped'
        with pytest.raises(Exception):
            ssh.client('incus-2', key, timeout=2)
        assert ssh.dials('incus-2')[-1]['refused'] is True
        assert _until(lambda: fake.members['incus-2']['status'] == 'Online', 3)
        with ssh.client('incus-2', key) as c:
            assert _run(c, 'cat /proc/sys/kernel/random/boot_id')[1].strip() != boot
            assert float(_run(c, 'cat /proc/uptime')[1].split()[0]) < 5
        assert fake._member_state(fake.members['incus-2'])['sysinfo']['uptime'] < 5
        assert fake.instance('web1', 'tenant-a')['status'] == 'Running'
        assert ssh.members['incus-2'].boots == 2


def test_a_reboot_that_never_happens_and_one_that_drops_the_session(ssh, key):
    """reboot_mode 'noop': the command says 0 and nothing reboots (only a new boot_id proves
    a reboot); 'drop': the session dies before an exit status (-1 in paramiko)."""
    m = ssh.members['incus-1']
    m.reboot_mode = 'noop'
    with ssh.client('incus-1', key) as c:
        boot = _run(c, 'cat /proc/sys/kernel/random/boot_id')[1]
        assert _run(c, 'sudo -n reboot')[0] == 0
    time.sleep(0.2)
    with ssh.client('incus-1', key) as c:
        assert _run(c, 'cat /proc/sys/kernel/random/boot_id')[1] == boot
    m.reboot_mode = 'drop'
    with ssh.client('incus-1', key) as c:
        _, o, _ = c.exec_command('sudo -n shutdown -r now', timeout=5)
        assert o.channel.recv_exit_status() == -1
    assert _until(lambda: m.boots == 2, 3)


def test_journalctl_lines_formats_and_the_boot(ssh, key):
    with ssh.client('incus-1', key) as c:
        rc, out, _ = _run(c, 'journalctl -n 2 --no-pager -o short-iso')
        lines = out.splitlines()
        assert rc == 0 and len(lines) == 2 and ' incus-1 sshd' not in lines[0] and 'incusd[812]:' in lines[1]
        assert lines[0][:4].isdigit() and lines[0][10] == 'T'
        rc, out, _ = _run(c, 'journalctl -u incus -o json --no-pager')
        rows = [json.loads(x) for x in out.splitlines()]
        assert {r['SYSLOG_IDENTIFIER'] for r in rows} == {'incusd'} and rows[0]['_HOSTNAME'] == 'incus-1'
        assert _run(c, 'journalctl -n 1 -o cat')[1] == 'Cluster member is online\n'
        assert _run(c, 'journalctl --bogus')[0] == 1
    ssh.reboot('incus-1', down_for=0.1)
    assert _until(lambda: ssh.members['incus-1'].boots == 2 and not ssh.members['incus-1'].down, 3)
    with ssh.client('incus-1', key) as c:
        assert len(_run(c, 'journalctl -b -o cat')[1].splitlines()) == 4
        assert 'Reached target reboot.target' in _run(c, 'journalctl -o cat')[1]


def test_an_interactive_shell_with_a_typed_password(ssh):
    ssh.passwords['debian'] = 'pw'
    with ssh.client('incus-2', password='pw') as c:
        chan = c.invoke_shell(term='xterm-256color', width=120, height=40)
        chan.settimeout(5)
        seen = b''
        while b'debian@incus-2:~$ ' not in seen:
            seen += chan.recv(1024)
        chan.sendall(b'hostname\r')
        while seen.count(b'debian@incus-2:~$ ') < 2:
            seen += chan.recv(1024)
        assert b'hostname\r\nincus-2\r\n' in seen
        chan.sendall(b'exit\r')
        assert chan.recv_exit_status() == 0
    assert ssh.runs_on('incus-2', shell=True)[0].command == 'hostname'


def test_stopping_incus_takes_the_guests_down(key):
    with lab_fake(incus3='Online') as fake, lab_ssh(fake, key) as ssh:
        with ssh.client('incus-2', key) as c:
            assert _run(c, 'systemctl is-active incus.socket') == (0, 'active\n', '')
            assert _run(c, 'sudo -n systemctl stop incus.socket incus.service')[0] == 0
            assert _run(c, 'systemctl is-active incus')[0] == 3
        assert ssh.incus_stops == [('incus-2', ['incus.socket', 'incus.service'])]
        assert fake.members['incus-2']['status'] == 'Offline'
        assert fake.instance('vm1')['status'] == 'Stopped'


def test_a_stored_cluster_reaches_the_ssh_fake_with_its_key_and_pegaprox_s_host_key_policy(
        db, key, tmp_path, monkeypatch, ident):
    """ssh_row: a cluster row with the stored key and node_endpoints; the manager built
    from it names the member's address (member_node_ip) and port (node_ssh_port) on the
    SSH fake, PegaProx's TOFU policy takes the first key and refuses a changed one."""
    from pegaprox.utils import ssh_security
    from pegaprox.utils.ssh import node_ssh_port
    monkeypatch.setattr(ssh_security, '_KNOWN_HOSTS', str(tmp_path / 'known_hosts'))
    monkeypatch.delenv('PEGAPROX_SSH_STRICT_HOST_KEYS', raising=False)
    with lab_fake(incus3='Online') as fake, lab_ssh(fake, key) as ssh:
        store(db, 'inc0a1', fake, trusted_identity(fake), **ssh_row(ssh, key))
        mgr = manager_from_db(db, 'inc0a1')
        try:
            assert mgr.connect(), mgr.connection_error
            assert mgr.refresh_cache(force=True)
            host = mgr.member_node_ip('incus-2')
            port = node_ssh_port(mgr.config, 'incus-2', host)
            assert (host, port) == ('127.0.0.1', ssh.port_of('incus-2'))
            pkey = paramiko.Ed25519Key.from_private_key(io.StringIO(mgr.config.ssh_key))

            def dial():
                c = paramiko.SSHClient()
                ssh_security.apply_host_key_policy(c, paramiko)
                c.connect(host, port=port, username=mgr.config.ssh_user, pkey=pkey, allow_agent=False,
                          look_for_keys=False, timeout=5)
                return c
            c = dial()
            assert _run(c, 'hostname')[1] == 'incus-2\n'
            ssh_security.persist_host_keys(c)
            c.close()
            ssh.rotate_host_key('incus-2')
            with pytest.raises(paramiko.SSHException):
                dial()
            assert ssh.dials('incus-2')[-1]['auth'] == []
        finally:
            mgr.stop()
