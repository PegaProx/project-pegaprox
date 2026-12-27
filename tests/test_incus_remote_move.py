"""A guest moved to another Incus cluster by the pull of Incus itself (core/incus_remote.py
remote_move, core/xhm_incus_remote.py the plan and the task of the direction incus_to_incus).

On two fakes that are peers (tests/_incus_env.py two_clusters: the lab cluster incus-1..3
and the standalone incus-4), the target dialling the source as Incus 7.0.2 does. What is
pinned here: the source goes last, only once the copy was read back by the uuid the move
gave it; the target create follows the source POST at once (the source waits 30 s); the
secrets and the operation never show in a text, a log, the task or the audit, even when
Incus echoes them; a lost answer is read back from both sides, never sent again; and
everything the move refuses is refused before anything is sent.

MK Dec 2026 (#542, phase 4a)
"""
import logging
import threading
import types

import pytest

import pegaprox.globals as ppglobals
from _incus_backup_env import _go_like_sockets, _nothing_held_after, manager  # noqa: F401
from _incus_env import two_clusters, wait_for
from _incus_fake import OpPlan, _set_status
from _incus_fake_tar import tree_digest
from pegaprox.core import incus_remote as rm
from pegaprox.core import xhm_incus_remote as leg
from pegaprox.core.incus_client import IncusClient
from pegaprox.core.incus_policy import Caller
from pegaprox.core.xhm import XHMigrationTask

CA, CB = 'inc0rmA1', 'inc0rmB4'
SRC, DST = Caller('admin', 'root', CA), Caller('admin', 'root', CB)
MIB = 1 << 20


@pytest.fixture
def two(tmp_path):
    with two_clusters(tmp_path) as t:
        yield t


@pytest.fixture
def mgrs(db, two):
    a = manager(two.a, cid=CA, ident=two.ident_a)
    b = manager(two.b, cid=CB, ident=two.ident_b)
    yield a, b
    a.stop()
    b.stop()


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


@pytest.fixture
def logs(mgrs, caplog):
    """Every line the two managers and the rest of PegaProx log while a test runs."""
    caplog.set_level(logging.DEBUG)
    h = _Lines()
    for m in mgrs:
        m.logger.addHandler(h)
    # urllib3's own wire lines (DEBUG) name the path of every request, an operation's too; they
    # carry no secret and are no line of PegaProx's
    yield types.SimpleNamespace(text=lambda: '\n'.join(h.lines + [r.getMessage() for r in caplog.records
                                                                  if not r.name.startswith('urllib3')]))
    for m in mgrs:
        m.logger.removeHandler(h)


def _vmid(mgr, name, project='default'):
    return next(r['vmid'] for r in mgr.get_vm_resources() if r['name'] == name and r.get('project', 'default') == project)


def _stop(fake, name, project='default'):
    _set_status(fake.instance(name, project), 'Stopped', fake.now())


def _writes(fake):
    return [(c.method, c.path) for c in fake.calls if c.method != 'GET']


def _move(a, b, name='web1', vm_type='lxc', **kw):
    args = dict(project='default', pool='local', member=None, network_map={'eth0': 'incusbr0'}, keep_source=False,
                caller=SRC, target_caller=DST)
    args.update(kw)
    return a.remote_move(_vmid(a, name), vm_type, b, **args)


def _record(monkeypatch, two):
    """(side, method, path) of every request the test's own thread sends, in order."""
    seen, me, real = [], threading.get_ident(), IncusClient.request

    def request(self, method, path, **kw):
        if threading.get_ident() == me:
            seen.append(('a' if self.port == two.a.port else 'b', method.upper(), path))
        return real(self, method, path, **kw)
    monkeypatch.setattr(IncusClient, 'request', request)
    return seen


def _secrets_of(two):
    """The secrets the source handed out and the ids of its migration operations."""
    return [x for x in list(two.a.issued_secrets) + [s.op.id for s in two.a.migrations] if x]


def _posts(fake, path):
    return [c for c in fake.calls if c.method == 'POST' and c.path == path]


# -- the move ------------------------------------------------------------------------------

def test_a_stopped_container_is_pulled_and_the_source_goes_after_the_read_back(mgrs, two, monkeypatch):
    a, b = mgrs
    _stop(two.a, 'web1')
    src = two.a.instance('web1')
    src_uuid, want = src['config']['volatile.uuid'], tree_digest(two.a.content_of(src))
    seen = _record(monkeypatch, two)
    out = _move(a, b)
    assert out['success'] and out['source_removed'], out
    got = two.b.instance('web1')
    assert tree_digest(got['_content']) == want
    assert got['config']['volatile.uuid'] == out['uuid'] != src_uuid
    assert got['profiles'] == ['default'] and got['devices']['root'] == {'type': 'disk', 'path': '/', 'pool': 'local'}
    assert got['devices']['eth0'] == {'type': 'nic', 'network': 'incusbr0', 'name': 'eth0'}
    assert ('default', 'web1') not in two.a.instances
    read = max(i for i, s in enumerate(seen) if s == ('b', 'GET', '/1.0/instances/web1'))
    deleted = seen.index(('a', 'DELETE', '/1.0/instances/web1'))
    assert read < deleted, seen
    assert b.refresh_cache(force=True) and out['vmid'] == _vmid(b, 'web1') and out['node'] == b.standalone_name()


def test_the_target_create_is_the_very_next_request_after_the_source_post(mgrs, two, monkeypatch):
    """The source operation waits 30 s for the target to dial in (lab): nothing is read
    between the two POSTs, and the secrets are those of the source's answer."""
    a, b = mgrs
    _stop(two.a, 'web1')
    seen = _record(monkeypatch, two)
    assert _move(a, b)['success']
    at = seen.index(('a', 'POST', '/1.0/instances/web1'))
    assert seen[at + 1] == ('b', 'POST', '/1.0/instances'), seen[at:at + 3]
    [post] = _posts(two.b, '/1.0/instances')
    source = post.json['source']
    session = two.a.migrations[-1]
    assert source['secrets'] == {k: session.secrets[k] for k in ('control', 'fs')}
    assert source['operation'] == f'https://{two.a.host}:{two.a.port}/1.0/operations/{session.op.id}'
    assert source['certificate'] == two.a.cert_pem and source['mode'] == 'pull'
    assert post.json['architecture'] == 'x86_64' and post.json['type'] == 'container'
    assert not any(k.startswith('volatile.') and k != 'volatile.uuid' for k in post.json['config'])


def test_the_source_stays_when_the_copy_cannot_be_read_back(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')

    def log(text):
        # from the pull on, the target answers no read of the guest
        if 'pulls' in text:
            two.b.fail('/1.0/instances/web1', status=500, method='GET', times=50, exact=True)
    out = _move(a, b, log=log)
    assert not out['success'] and out['code'] == rm.MOVE_UNKNOWN, out
    assert ('default', 'web1') in two.a.instances and ('DELETE', '/1.0/instances/web1') not in _writes(two.a)


def test_the_source_stays_when_the_copy_is_not_the_one_the_move_made(mgrs, two, monkeypatch):
    """A target that ignores the uuid the move sends: the guest under the name is not known to
    be this move's copy, so nothing of the source goes, and nothing of the target either."""
    a, b = mgrs
    _stop(two.a, 'web1')
    real = two.b._migration_create

    def no_uuid(call, caller, project, body, target):
        body = dict(body, config={k: v for k, v in body['config'].items() if k != 'volatile.uuid'})
        return real(call, caller, project, body, target)
    monkeypatch.setattr(two.b, '_migration_create', no_uuid)
    out = _move(a, b)
    assert not out['success'] and out['code'] == rm.MOVE_UNKNOWN, out
    assert ('default', 'web1') in two.a.instances and ('default', 'web1') in two.b.instances


@pytest.mark.parametrize('keep', [True, False])
def test_a_vm_keeps_its_mac_only_when_the_source_goes(mgrs, two, keep):
    a, b = mgrs
    vm = two.a.instance('vm1')
    vm['config']['volatile.eth0.hwaddr'] = '10:66:6a:aa:bb:01'
    vm['config']['volatile.cloud-init.instance-id'] = 'a1b2c3'
    vm['devices']['eth1'] = {'type': 'nic', 'network': 'incusbr1', 'hwaddr': '10:66:6a:aa:bb:02'}
    two.a.set_disk('vm1', size=2 * MIB + 5, seed=b'vm1')
    want = two.a.content_of(vm).sha256()
    _stop(two.a, 'vm1')
    two.b.add_network('incusbr9', config={'ipv4.address': '10.65.0.1/24'})
    assert b.refresh_cache(force=True)
    # a map that names no device: the first NIC by its network, the second by its place among the NICs
    out = _move(a, b, 'vm1', 'qemu', keep_source=keep, network_map={'incusbr0': 'incusbr0', '1': 'incusbr9'})
    assert out['success'], out
    got = two.b.instance('vm1')
    assert got['_content'].sha256() == want and got['devices']['eth1']['network'] == 'incusbr9'
    if keep:
        assert 'volatile.eth0.hwaddr' not in got['config'] and 'hwaddr' not in got['devices']['eth1']
        assert 'volatile.cloud-init.instance-id' not in got['config']
        assert ('default', 'vm1') in two.a.instances
    else:
        assert got['config']['volatile.eth0.hwaddr'] == '10:66:6a:aa:bb:01'
        assert got['devices']['eth1']['hwaddr'] == '10:66:6a:aa:bb:02'
        assert got['config']['volatile.cloud-init.instance-id'] == 'a1b2c3'
        assert ('default', 'vm1') not in two.a.instances


def test_a_running_guest_moves_with_restart_and_starts_where_it_ends(mgrs, two):
    a, b = mgrs
    assert two.a.instance('web1')['status'] == 'Running'
    two.a.clear_calls()
    out = _move(a, b)
    assert not out['success'] and out['code'] == rm.SOURCE_RUNNING and out['http_status'] == 409
    assert _writes(two.a) == [] and _writes(two.b) == []
    out = _move(a, b, restart=True, keep_source=True)
    assert out['success'], out
    assert wait_for(lambda: two.a.instance('web1')['status'] == 'Running')
    assert two.b.instance('web1')['status'] == 'Stopped'
    two.b.delete_instance('web1')
    out = _move(a, b, restart=True, start=True)
    assert out['success'] and out['source_removed'], out
    assert two.b.instance('web1')['status'] == 'Running' and ('default', 'web1') not in two.a.instances


def test_a_named_member_of_a_cluster_target_takes_the_guest_and_an_evacuated_one_none(mgrs, two):
    """b to a: a member named goes as ?target= (the pull is a create, Incus places it there),
    one in maintenance is refused by PegaProx; Incus would take it (the create is forwarded)."""
    a, b = mgrs
    two.b.add_instance('ct9', status='Stopped')
    assert b.refresh_cache(force=True)
    two.a.set_member('incus-3', status='Evacuated')
    assert a.refresh_cache(force=True)
    two.b.clear_calls()

    def move(member):
        return b.remote_move(_vmid(b, 'ct9'), 'lxc', a, project='default', pool='local', member=member,
                             network_map={'eth0': 'incusbr0'}, keep_source=True, caller=DST, target_caller=SRC)
    out = move('incus-3')
    assert not out['success'] and out['code'] == 'INCUS_MEMBER_EVACUATED', out
    a.nodes_in_maintenance['incus-2'] = {'started': 1}
    assert move('incus-2')['code'] == 'INCUS_MEMBER_EVACUATED'
    assert _writes(two.b) == [] and ('default', 'ct9') not in two.a.instances
    out = move('incus-1')
    assert out['success'] and out['node'] == 'incus-1', out
    assert two.a.instance('ct9')['location'] == 'incus-1'
    [post] = _posts(two.a, '/1.0/instances')
    assert post.query.get('target') == 'incus-1'


def _setup(two, what):
    web = two.a.instance('web1')
    if what == 'volume':
        two.a.add_volume('local', 'data', location='incus-1')
        web['devices']['data'] = {'type': 'disk', 'pool': 'local', 'source': 'data', 'path': '/data'}
    elif what == 'hostpath':
        web['devices']['share'] = {'type': 'disk', 'source': '/srv/share', 'path': '/share'}
    elif what == 'gpu':
        web['devices']['gpu0'] = {'type': 'gpu'}
    elif what == 'raw':
        web['config']['raw.lxc'] = 'lxc.apparmor.profile=unconfined'
    elif what == 'backups':
        two.a.add_backup('web1', 'nightly')
    elif what == 'xhm':
        two.a.add_backup('web1', 'xhm-0a1b2c3d')
    elif what == 'protected':
        web['config']['security.protection.delete'] = 'true'
    elif what == 'running':
        _set_status(web, 'Running', two.a.now())
    elif what == 'paused':
        _set_status(web, 'Frozen', two.a.now())
    elif what == 'arch':
        web['architecture'] = 'aarch64'
    elif what == 'taken':
        two.b.add_instance('web1', status='Stopped')


@pytest.mark.parametrize('what, kw, code, status', [
    ('volume', {}, 'XHM_DISKS_REFUSED', 400),
    ('hostpath', {}, 'XHM_DISKS_REFUSED', 400),
    ('gpu', {}, 'XHM_DEVICES_REFUSED', 400),
    ('raw', {}, 'INCUS_KEY_REFUSED', 400),
    ('backups', {}, 'INCUS_HAS_BACKUPS', 409),
    ('xhm', {'keep_source': True}, 'INCUS_XHM_BACKUP', 409),
    ('protected', {}, 'INCUS_PROTECTED', 409),
    ('running', {}, rm.SOURCE_RUNNING, 409),
    ('paused', {'restart': True}, rm.SOURCE_RUNNING, 409),
    ('arch', {}, rm.ARCH_MISMATCH, 409),
    ('taken', {}, 'INCUS_NAME_TAKEN', 409),
    (None, {'project': 'nope'}, 'INCUS_NO_PROJECT', 404),
    (None, {'pool': 'nope'}, 'INCUS_NO_POOL', 404),
    (None, {'network_map': {}}, 'XHM_NETWORK_UNMAPPED', 400),
    (None, {'network_map': {'eth0': 'nonet'}}, 'INCUS_NO_NETWORK', 404),
    (None, {'member': 'incus-9'}, 'INCUS_NOT_A_MEMBER', 400),
    (None, {'caller': None}, 'INCUS_NO_CALLER', 403),
    (None, {'target_caller': None}, 'INCUS_NO_CALLER', 403),
    (None, {'target_caller': Caller('admin', 'root', 'inc0other')}, 'INCUS_NO_CALLER', 403),
    (None, {'caller': Caller('user', 'ursula', CA)}, 'INCUS_ADMIN_ONLY', 403),
    (None, {'target_caller': Caller('confined', 'carol', CB)}, 'INCUS_ADMIN_ONLY', 403),
    (None, {'restart': 'yes'}, 'INCUS_BAD_REQUEST', 400),
    # MK Dec 2026 - drop_backups names the backups that may go: true names none
    ('backups', {'drop_backups': True}, 'INCUS_BAD_REQUEST', 400),
    ('backups', {'drop_backups': 'nightly'}, 'INCUS_BAD_REQUEST', 400),
])
def test_what_the_move_refuses_it_refuses_before_anything_is_sent(mgrs, two, what, kw, code, status):
    a, b = mgrs
    _stop(two.a, 'web1')
    _setup(two, what)
    two.a.clear_calls()
    two.b.clear_calls()
    out = _move(a, b, **kw)
    assert not out['success'] and (out['code'], out['http_status']) == (code, status), out
    assert _writes(two.a) == [] and _writes(two.b) == []
    assert ('default', 'web1') in two.a.instances


def test_backups_stay_with_a_source_that_stays_and_go_with_one_that_goes_when_asked(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')
    two.a.add_backup('web1', 'nightly')
    out = _move(a, b)
    assert out['code'] == 'INCUS_HAS_BACKUPS' and out['backups'] == ['nightly'], out
    assert _move(a, b, keep_source=True)['success']
    assert list(two.a.instance('web1')['_backups']) == ['nightly']
    two.b.delete_instance('web1')
    out = _move(a, b, drop_backups=['nightly'])
    assert out['success'] and out['source_removed'], out


def test_a_backup_the_start_does_not_name_keeps_the_source_and_nothing_is_sent(mgrs, two):
    """MK Dec 2026 - the start names the backups the plan showed: weekly, made after that read,
    is not among them and refuses the move before anything is sent; named too, it goes."""
    a, b = mgrs
    _stop(two.a, 'web1')
    two.a.add_backup('web1', 'nightly')
    two.a.add_backup('web1', 'weekly')
    two.a.clear_calls()
    out = _move(a, b, drop_backups=['nightly'])
    assert not out['success'] and (out['code'], out['http_status']) == ('INCUS_HAS_BACKUPS', 409), out
    assert out['backups'] == ['nightly', 'weekly'] and '(weekly)' in out['error'], out
    assert _writes(two.a) == [] and _writes(two.b) == []
    out = _move(a, b, drop_backups=['nightly', 'weekly'])
    assert out['success'] and out['source_removed'], out


def test_a_container_of_a_personality_of_the_target_moves(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')
    two.a.instance('web1')['architecture'] = 'i686'
    assert _move(a, b)['success']


# -- what goes wrong -----------------------------------------------------------------------

def test_a_target_that_cannot_reach_the_source_fails_clearly_and_the_source_runs_again(mgrs, two):
    a, b = mgrs
    two.peers.block(f'{two.a.host}:{two.a.port}')
    out = _move(a, b, restart=True)
    assert not out['success'] and out['code'] == rm.PULL_FAILED, out
    assert 'connection refused' in out['error'] and 'stays as it was' in out['error']
    assert ('default', 'web1') in two.a.instances and ('default', 'web1') not in two.b.instances
    assert wait_for(lambda: two.a.instance('web1')['status'] == 'Running')
    assert all(s.op.status_code >= 200 for s in two.a.migrations)


def test_a_copy_that_does_not_start_is_taken_back_and_the_source_stays(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')
    two.b.fail('/1.0/instances/web1/state', status=500, method='PUT')
    out = _move(a, b, start=True)
    assert not out['success'] and out['code'] == 'XHM_TARGET_NOT_STARTED', out
    assert ('default', 'web1') in two.a.instances and ('default', 'web1') not in two.b.instances


def test_secrets_and_the_operation_never_leave_even_when_incus_echoes_them(mgrs, two, monkeypatch, logs, db):
    """A target whose failure text holds the URL of the source operation and its secrets:
    the answer, the logs, the task (what the browser gets) and the audit show none of it."""
    a, b = mgrs
    _stop(two.a, 'web1')
    real = two.b._sink_run

    def echo(op, inst, row, url, secrets, cert, plan, start, caller_fp):
        plan = OpPlan(outcome='failure', err=f'Error transferring instance data: dial {url}/websocket?'
                                             f'secret={secrets["control"]}: fs {secrets["fs"]} control '
                                             f'{secrets["control"]}')
        return real(op, inst, row, url, secrets, cert, plan, start, caller_fp)
    monkeypatch.setattr(two.b, '_sink_run', echo)
    monkeypatch.setitem(ppglobals.cluster_managers, CA, a)
    monkeypatch.setitem(ppglobals.cluster_managers, CB, b)
    task = _task(a, 'web1', remove_source=True)
    leg.run_incus_to_incus(task)
    assert task.status == 'failed' and 'The pull of CT' in task.error, task.error
    shown = repr(task.to_dict()) + '\n'.join(task.log_lines) + logs.text() + repr(db.get_audit_log(limit=50))
    hidden = _secrets_of(two)
    assert len(hidden) >= 3
    assert [s for s in hidden if s in shown] == []
    assert '/1.0/operations/' + two.a.migrations[-1].op.id not in shown
    assert ('default', 'web1') in two.a.instances


def test_a_lost_source_answer_is_cancelled_and_nothing_reaches_the_target(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')
    two.a.fail('/1.0/instances/web1', kind='lost', method='POST', exact=True)
    out = _move(a, b)
    assert not out['success'] and (out['code'], out['http_status']) == (rm.MOVE_LOST, 504), out
    assert len(_posts(two.a, '/1.0/instances/web1')) == 1
    assert _writes(two.b) == []
    [session] = two.a.migrations
    assert session.op.status_code == 401        # cancelled, not left to time out
    assert ('default', 'web1') in two.a.instances


def test_a_lost_target_answer_is_followed_on_the_target_and_not_sent_again(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')
    two.b.fail('/1.0/instances', kind='lost', method='POST', exact=True)
    out = _move(a, b)
    assert out['success'] and out['source_removed'], out
    assert len(_posts(two.b, '/1.0/instances')) == 1
    assert two.b.instance('web1')['config']['volatile.uuid'] == out['uuid']


def test_a_target_answer_lost_before_it_arrived_leaves_both_sides_as_they_were(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')
    two.b.fail('/1.0/instances', kind='reset', method='POST', exact=True)
    out = _move(a, b)
    assert not out['success'] and out['code'] == rm.MOVE_LOST, out
    assert len(_posts(two.b, '/1.0/instances')) == 1
    assert ('default', 'web1') in two.a.instances and ('default', 'web1') not in two.b.instances
    assert all(s.op.status_code == 401 for s in two.a.migrations)


@pytest.mark.parametrize('when', ['pull', 'creating'])
def test_a_cancel_takes_back_what_the_move_made(mgrs, two, when):
    a, b = mgrs
    _stop(two.a, 'web1')
    cancel = threading.Event()

    def log(text):
        if when == 'pull' and 'pulls' in text:
            cancel.set()

    def step(phase):
        if phase == when:
            cancel.set()
    out = _move(a, b, cancel=cancel, log=log, step=step)
    assert not out['success'] and out['code'] == rm.CANCELLED, out
    assert ('default', 'web1') in two.a.instances and ('default', 'web1') not in two.b.instances
    assert all(s.op.status_code >= 200 for s in two.a.migrations)


def test_a_backup_made_during_the_pull_keeps_the_source_it_would_go_with(mgrs, two, monkeypatch):
    """The backups were read before the pull only: one a schedule made meanwhile went with the
    source, which drop_backups had not let go."""
    a, b = mgrs
    _stop(two.a, 'web1')
    two.a.add_backup('web1', 'nightly')
    real = a._rmt_landed

    def landed_and_backed_up(*args):
        got = real(*args)
        two.a.add_backup('web1', 'scheduled')
        return got
    monkeypatch.setattr(a, '_rmt_landed', landed_and_backed_up)
    out = _move(a, b, drop_backups=['nightly'])
    assert out['success'] and not out['source_removed'], out
    assert any('did not let go: scheduled' in w and 'stays stopped there' in w for w in out['warnings']), out
    assert sorted(two.a.instance('web1')['_backups']) == ['nightly', 'scheduled']
    assert two.b.instance('web1')['config']['volatile.uuid'] == out['uuid']


def test_a_lost_answer_of_the_source_delete_is_read_back_and_not_sent_again(mgrs, two):
    a, b = mgrs
    _stop(two.a, 'web1')
    two.a.fail('/1.0/instances/web1', kind='lost', method='DELETE', exact=True)
    out = _move(a, b)
    assert out['success'] and out['source_removed'] and out['warnings'] == [], out
    assert ('default', 'web1') not in two.a.instances
    assert len([c for c in two.a.calls if (c.method, c.path) == ('DELETE', '/1.0/instances/web1')]) == 1


@pytest.mark.parametrize('how', ['client cleared', 'read-back raises'])
def test_a_source_delete_that_did_not_end_clearly_never_takes_the_copy_back(mgrs, two, monkeypatch, how):
    """The delete of the source went out and its answer was lost; then the read-back broke (a
    reconnect cleared the client, or it raised). That reached the undo, which deleted the copy
    as well: both were gone."""
    a, b = mgrs
    _stop(two.a, 'web1')
    monkeypatch.setattr(rm, 'DELETE_WAIT', 0.5)
    two.a.fail('/1.0/instances/web1', kind='lost', method='DELETE', exact=True)
    real, saved = a.delete_vm, a._client

    def delete(*args, **kw):
        out = real(*args, **kw)
        if how == 'read-back raises':
            raise AttributeError("'NoneType' object has no attribute 'get'")
        a._client = None
        return out
    monkeypatch.setattr(a, 'delete_vm', delete)
    try:
        out = _move(a, b)
    finally:
        a._client = saved
    assert out['success'] and not out['source_removed'], out
    assert any(w.startswith('Whether CT ') and 'is not known' in w for w in out['warnings']), out
    # and the last line says so too: the source may be gone
    assert 'the source stays' not in out['message'] and 'is not known' in out['message'], out['message']
    assert two.b.instance('web1')['config']['volatile.uuid'] == out['uuid']
    # the delete Incus took ends all the same: without the copy both would be gone
    assert wait_for(lambda: two.a._tick() or ('default', 'web1') not in two.a.instances)


def test_the_undo_after_the_source_delete_went_out_leaves_the_copy(mgrs, two, monkeypatch):
    """Whatever breaks after the delete of the source may have gone out, the copy stays."""
    a, b = mgrs
    _stop(two.a, 'web1')

    def broke(*args, **kw):
        raise RuntimeError('the move broke after the delete')
    monkeypatch.setattr(a, '_rmt_delete_source', lambda *args: (True, None))
    real = a._rmt_run

    def run(look, tgt, st, *args):
        out = real(look, tgt, st, *args)
        assert st.deleting
        broke()
        return out
    monkeypatch.setattr(a, '_rmt_run', run)
    out = _move(a, b)
    assert not out['success'] and out['code'] == 'XHM_MOVE_BROKE', out
    assert any('the copy default/web1 on the target stays' in x for x in out['left']), out
    assert ('default', 'web1') in two.b.instances


def test_a_lease_gone_on_the_target_after_the_copy_landed_frees_the_name_and_starts_the_source(mgrs, two,
                                                                                               monkeypatch):
    """The start of the copy is refused at the exit, and so is the delete of the copy that
    follows: the undo went on to the source and the claim of the name was let go."""
    from pegaprox.core.federation import LeaseRefused
    a, b = mgrs

    def refused(*args, **kw):
        raise LeaseRefused(CB, 'write')
    monkeypatch.setattr(b._client, 'put', refused)
    monkeypatch.setattr(b._client, 'delete', refused)
    out = _move(a, b, restart=True, start=True)
    assert not out['success'] and out['code'] == 'XHM_NO_LEASE', out
    assert any('could not be deleted' in x and 'LeaseRefused' in x for x in out['left']), out
    assert wait_for(lambda: two.a.instance('web1')['status'] == 'Running')
    assert ('default', 'web1') not in b._lc_claims()


def test_waits_of_the_pull_that_fail_count_in_a_row_only():
    """Five failed waits spread over a long pull, each followed by a healthy one, are no lost
    pull: WAIT_MISSES are waits that fail in a row."""
    from pegaprox.core.incus_client import IncusError
    a = types.SimpleNamespace(stop_event=types.SimpleNamespace(is_set=lambda: False, wait=lambda t=None: False))
    script = [IncusError('connection reset', code='INCUS_UNREACHABLE'),
              IncusError('still running', code='INCUS_OP_TIMEOUT')] * rm.WAIT_MISSES + [{'status_code': 200}]

    class _Client:
        def wait(self, upid, timeout, check):
            x = script.pop(0)
            if isinstance(x, Exception):
                raise x
            return x
    assert rm.IncusRemoteMixin._rmt_wait(a, _Client(), 'op1', None, lambda: None) == {'status_code': 200}
    script[:] = [IncusError('connection reset', code='INCUS_UNREACHABLE')] * rm.WAIT_MISSES
    assert rm.IncusRemoteMixin._rmt_wait(a, _Client(), 'op1', None, lambda: None) is None


# -- the plan and the task -----------------------------------------------------------------

def _task(a, name, **cfg):
    data = dict({'remove_source': False, 'start_after': False, 'network_map': {'eth0': 'incusbr0'},
                 'target_storage': 'local'}, **cfg)
    return XHMigrationTask('0a1b2c3d', 'incus_to_incus', CA, '', str(_vmid(a, name)), CB, '', 'local', vm_name='',
                           config=data, vm_type='lxc', user='root', ip='10.0.0.9', target_project='default',
                           target_member='', caller=SRC, target_caller=DST)


def test_the_task_of_the_direction_ends_completed_with_the_new_vmid(mgrs, two, monkeypatch):
    a, b = mgrs
    monkeypatch.setitem(ppglobals.cluster_managers, CA, a)
    monkeypatch.setitem(ppglobals.cluster_managers, CB, b)
    task = _task(a, 'web1', restart=True, remove_source=True, start_after=True)
    phases, real = [], task.set_phase

    def set_phase(phase, error=None):
        phases.append(phase)
        real(phase, error)
    monkeypatch.setattr(task, 'set_phase', set_phase)
    leg.run_incus_to_incus(task)
    assert task.status == 'completed', task.error
    assert phases == ['transfer', 'creating', 'completed']
    assert b.refresh_cache(force=True) and task.target_vmid == _vmid(b, 'web1')
    assert ('default', 'web1') not in two.a.instances and two.b.instance('web1')['status'] == 'Running'


def test_the_task_reads_restart_as_true_only_and_drop_backups_as_names_only(mgrs, two, monkeypatch):
    a, b = mgrs
    monkeypatch.setitem(ppglobals.cluster_managers, CA, a)
    monkeypatch.setitem(ppglobals.cluster_managers, CB, b)
    task = _task(a, 'web1', restart='true')
    leg.run_incus_to_incus(task)
    assert task.status == 'failed' and 'with restart' in task.error, task.error
    assert two.a.instance('web1')['status'] == 'Running' and _writes(two.b) == []
    # MK Dec 2026 - a bare true names no backup, the names the plan showed let them go
    _stop(two.a, 'web1')
    two.a.add_backup('web1', 'nightly')
    task = _task(a, 'web1', remove_source=True, drop_backups=True)
    leg.run_incus_to_incus(task)
    assert task.status == 'failed' and 'has backups (nightly)' in task.error, task.error
    assert _writes(two.b) == [] and ('default', 'web1') in two.a.instances
    task = _task(a, 'web1', remove_source=True, drop_backups=['nightly'])
    leg.run_incus_to_incus(task)
    assert task.status == 'completed', task.error
    assert ('default', 'web1') not in two.a.instances


def test_the_plan_shows_the_guest_what_it_needs_and_what_the_target_offers(mgrs, two, monkeypatch):
    a, b = mgrs
    monkeypatch.setitem(ppglobals.cluster_managers, CA, a)
    monkeypatch.setitem(ppglobals.cluster_managers, CB, b)
    two.a.add_backup('web1', 'nightly')
    two.a.clear_calls()
    two.b.clear_calls()
    plan = leg.plan_incus_to_incus(CA, 'incus-1', str(_vmid(a, 'web1')), CB, vm_type='lxc', caller=SRC,
                                   target_caller=DST)
    assert 'error' not in plan, plan
    assert plan['direction'] == 'incus_to_incus' and plan['guest']['name'] == 'web1' and plan['blocks'] == []
    assert {n['code']: n.get('lifted_by') for n in plan['needs']} == {rm.SOURCE_RUNNING: 'restart',
                                                                       'INCUS_HAS_BACKUPS': 'drop_backups'}
    assert plan['network_map'] == {'eth0': 'incusbr0'}
    assert [p['name'] for p in plan['target']['pools']] == ['local']
    assert [m['name'] for m in plan['target']['members'] if m['usable']] == [b.standalone_name()]
    assert {n['name'] for n in plan['target']['networks']} == {'incusbr0'}
    assert _writes(two.a) == [] and _writes(two.b) == []
    refused = leg.plan_incus_to_incus(CA, '', str(_vmid(a, 'web1')), CB, vm_type='lxc',
                                      caller=Caller('user', 'ursula', CA), target_caller=DST)
    assert refused['code'] == 'INCUS_ADMIN_ONLY' and refused['http_status'] == 403


# -- MK Dec 2026: the review of the 4a dialogs (#542) ------------------------------------------------------

def test_the_nics_go_by_their_device_name_and_one_added_after_the_plan_is_refused(mgrs, two):
    """The dialog keys each NIC by its device name, which the move takes first: a NIC added to the source after
    the plan (a0, which sorts first and would have taken place 0) is unmapped and refused before anything is
    sent; without it each device gets its own network wherever it sits."""
    a, b = mgrs
    _stop(two.a, 'web1')
    two.b.add_network('incusbr7')
    assert b.refresh_cache(force=True)
    devs = two.a.instance('web1')['devices']
    devs['eth1'] = {'type': 'nic', 'network': 'incusbr0', 'name': 'eth1'}
    devs['a0'] = {'type': 'nic', 'network': 'incusbr0', 'name': 'a0'}
    names = {'eth0': 'incusbr7', 'eth1': 'incusbr0'}
    two.a.clear_calls()
    two.b.clear_calls()
    out = _move(a, b, network_map=names)
    assert not out['success'] and out['code'] == 'XHM_NETWORK_UNMAPPED' and 'a0' in out['error'], out
    assert _writes(two.a) == [] and _writes(two.b) == []
    del devs['a0']
    out = _move(a, b, network_map=names)
    assert out['success'], out
    copy = two.b.instance('web1')['devices']
    assert (copy['eth0']['network'], copy['eth1']['network']) == ('incusbr7', 'incusbr0')


def test_a_nic_on_a_network_named_like_a_mapped_device_does_not_take_its_network(mgrs, two):
    """The dialog mapped eth0 and eth1 by their device names. eth1 went after the plan and eth2 came, on a network
    called eth1: through the network it took the network meant for eth1 and the move went on. A map that names
    one NIC by its device name names them all so, and eth2 is refused before anything is sent."""
    a, b = mgrs
    _stop(two.a, 'web1')
    two.b.add_network('incusbr7')
    assert b.refresh_cache(force=True)
    two.a.instance('web1')['devices']['eth2'] = {'type': 'nic', 'network': 'eth1', 'name': 'eth2'}
    two.a.clear_calls()
    two.b.clear_calls()
    out = _move(a, b, network_map={'eth0': 'incusbr0', 'eth1': 'incusbr7'})
    assert not out['success'] and out['code'] == 'XHM_NETWORK_UNMAPPED' and 'eth2' in out['error'], out
    assert _writes(two.a) == [] and _writes(two.b) == []


def test_a_map_by_network_that_names_a_device_is_read_by_device_name(mgrs, two):
    """A caller maps by network, incusbr0 and a network called eth0, where eth1 is. The key eth0 is the device eth0
    as well: it took the network meant for the network eth0, so did eth1, and the move was refused for two NICs
    on one network. Read by device name, eth1 has no entry and is refused as unmapped."""
    a, b = mgrs
    _stop(two.a, 'web1')
    two.b.add_network('incusbr7')
    assert b.refresh_cache(force=True)
    two.a.instance('web1')['devices']['eth1'] = {'type': 'nic', 'network': 'eth0', 'name': 'eth1'}
    two.a.clear_calls()
    two.b.clear_calls()
    out = _move(a, b, network_map={'incusbr0': 'incusbr0', 'eth0': 'incusbr7'})
    assert not out['success'] and out['code'] == 'XHM_NETWORK_UNMAPPED' and 'eth1' in out['error'], out
    assert _writes(two.a) == [] and _writes(two.b) == []


def test_a_map_by_network_and_the_map_the_plan_suggests_still_move_the_guest(mgrs, two):
    """A map that names no device goes by the network; the map of the plan is keyed by device name, as the dialog
    keys it, and moves the guest as it is."""
    a, b = mgrs
    _stop(two.a, 'web1')
    for net in ('incusbr1', 'incusbr7'):
        two.b.add_network(net)
    assert b.refresh_cache(force=True)
    two.a.instance('web1')['devices']['eth1'] = {'type': 'nic', 'network': 'incusbr1', 'name': 'eth1'}
    vmid = _vmid(a, 'web1')

    def copy_as(name, network_map):
        return a.remote_move(vmid, 'lxc', b, project='default', pool='local', member=None, network_map=network_map,
                             keep_source=True, caller=SRC, target_caller=DST, name=name)
    out = copy_as('copy1', {'incusbr0': 'incusbr7', 'incusbr1': 'incusbr0'})
    assert out['success'], out
    copy = two.b.instance('copy1')['devices']
    assert (copy['eth0']['network'], copy['eth1']['network']) == ('incusbr7', 'incusbr0')
    plan = a.remote_move_check(vmid, 'lxc', b, caller=SRC, target_caller=DST)
    assert plan['network_map'] == {'eth0': 'incusbr0', 'eth1': 'incusbr1'}, plan
    out = copy_as('copy2', plan['network_map'])
    assert out['success'], out
    copy = two.b.instance('copy2')['devices']
    assert (copy['eth0']['network'], copy['eth1']['network']) == ('incusbr0', 'incusbr1')


def test_the_start_refuses_a_backup_it_does_not_name_with_every_name(mgrs, two, monkeypatch):
    """What the start route asks before it answers (remote_backups_refusal): the plan showed nightly, weekly came
    after it; the start that names nightly only is refused with both, nothing is written."""
    a, b = mgrs
    monkeypatch.setitem(ppglobals.cluster_managers, CA, a)
    monkeypatch.setitem(ppglobals.cluster_managers, CB, b)
    _stop(two.a, 'web1')
    two.a.add_backup('web1', 'nightly')
    vmid = _vmid(a, 'web1')
    plan = leg.plan_incus_to_incus(CA, 'incus-1', str(vmid), CB, vm_type='lxc', caller=SRC, target_caller=DST)
    (need,) = [n for n in plan['needs'] if n['code'] == 'INCUS_HAS_BACKUPS']
    assert need['backups'] == ['nightly']
    two.a.add_backup('web1', 'weekly')
    two.a.clear_calls()
    out = a.remote_backups_refusal(vmid, 'lxc', need['backups'], caller=SRC)
    assert (out['code'], out['http_status'], out['backups']) == ('INCUS_HAS_BACKUPS', 409, ['nightly', 'weekly']), out
    assert '(weekly)' in out['error'] and _writes(two.a) == []
    assert a.remote_backups_refusal(vmid, 'lxc', ['weekly', 'nightly'], caller=SRC) is None
    assert a.remote_backups_refusal(vmid, 'lxc', True, caller=SRC)['code'] == 'INCUS_BAD_REQUEST'
    assert a.remote_backups_refusal(vmid, 'lxc', [], caller=Caller('user', 'ursula', CA))['code'] == 'INCUS_ADMIN_ONLY'
