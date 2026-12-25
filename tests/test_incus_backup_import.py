"""The import of a backup tarball as a new Incus guest (core/incus_backups.py import_backup and
the route POST .../incus/backups/upload): the raw body with its length goes to the member's
own address as the page sends it, after the checks that need no byte of it (411, 413, a
name in use, a member in maintenance, the room on the pool, one import per cluster). A body
cut on the way makes nothing and is never sent again; a lost answer is read back. Once the
import succeeded the guest is checked: one whose config the policy refuses, or whose uuid
another guest has, is deleted before anyone starts it and gets no vmid.

On the lab fake, whose tarball is its own (tests/_incus_fake_ops.py). MK Dec 2026 (#542,
phase 3a)
"""
import hashlib
import io

import gevent
import pytest

from _incus_backup_env import (ADMIN, CID, MIB, USER, _go_like_sockets, _nothing_held_after,  # noqa: F401
                               app_lab, lab, listed, mgr, vmid_of, wait_for)
from _incus_fake_ops import BackupStream, backup_header, backup_tarball
from pegaprox.core import incus_backups, incus_storage
from pegaprox.core.incus_backups import IMPORT_CLAIM, import_busy

IMPORT = '/1.0/instances'


class _Page:
    """The body as the page sends it: `data`, read as asked; stop: ends it after that many
    bytes; stall: before the read past that many bytes, sleep that long."""

    def __init__(self, data, stop=None, stall=None):
        self.data, self.pos, self.reads = data, 0, 0
        self.stop, self.stall = stop, stall

    def read(self, n=-1):
        self.reads += 1
        if self.stall and self.pos >= self.stall[0]:
            gevent.sleep(self.stall[1])
            self.stall = None
        end = len(self.data) if n is None or n < 0 else self.pos + n
        if self.stop is not None:
            end = min(end, self.stop)
        out = self.data[self.pos:end]
        self.pos += len(out)
        return out


def _tarball(name='imp1', size=MIB, **kw):
    return backup_tarball(name, size=size, **kw)


def _import(mgr, data, name='imp1', member='incus-2', caller=ADMIN, **kw):
    src = data if hasattr(data, 'read') else _Page(data)
    length = kw.pop('length', len(data) if isinstance(data, (bytes, bytearray)) else None)
    return mgr.import_backup(src, length, name=name, member=member, caller=caller, **kw), src


def _done(mgr, r):
    """The kept row of the import's task once its done-hook settled it (checked, deleted or
    given its vmid), None for an import that had no task."""
    upid = r.get('task')
    if not upid:
        return None
    assert wait_for(lambda: ((mgr._ops.get(upid) or {}).get('_extra') or {}).get('settled'), timeout=20), upid
    return dict(mgr._ops[upid])


def _uploads(lab):
    return [c for c in lab.calls if c.method == 'POST' and c.path == IMPORT]


@pytest.fixture
def own(lab, mgr):
    """incus-2 answers on an address of its own, as a member does: what goes there lands on
    incus-2 and nowhere else."""
    lab.listen_as('incus-2')
    assert mgr.refresh_cache(force=True)
    return mgr


# -- what lands where ---------------------------------------------------------------------

def test_the_tarball_goes_whole_to_the_member_it_is_for_and_lands_there(own, lab):
    data = _tarball(size=3 * MIB + 11)
    lab.clear_calls()
    r, _src = _import(own, data)
    assert r['success'], r
    assert (r['node'], r['pool'], r['project'], r['name']) == ('incus-2', 'local', 'default', 'imp1')
    [up] = lab.backup_uploads
    assert (up['member'], up['content_length'], up['bytes'], up['complete']) == ('incus-2', len(data), len(data), True)
    assert up['sha256'] == hashlib.sha256(data).hexdigest()
    [post] = _uploads(lab)
    assert post.headers.get('X-Incus-name') == 'imp1' and post.headers.get('X-Incus-pool') == 'local'
    assert post.headers.get('Content-Type') == 'application/octet-stream'
    task = _done(own, r)
    assert (task['status'], task['exitstatus'], task['type']) == ('OK', 'OK', 'vzimport'), task
    inst = lab.instance('imp1')
    assert inst['location'] == 'incus-2' and inst['status'] == 'Stopped'
    # checked, and it has its vmid now
    assert wait_for(lambda: (own.refresh_cache(force=True), any(r['name'] == 'imp1' for r in own.get_vm_resources()))[1])
    assert task['vmid'] == vmid_of(own, 'imp1')
    assert not import_busy(CID)


def test_without_its_own_address_the_member_would_not_get_it(mgr, lab):
    # every member of the fake answers on one port as incus-1 until listen_as: an import "to
    # incus-2" through it lands on incus-1, which is why the manager dials the member itself
    r, _src = _import(mgr, _tarball())
    assert r['success'], r
    _done(mgr, r)
    assert lab.instance('imp1')['location'] == 'incus-1'
    assert lab.backup_uploads[0]['member'] == 'incus-1'


def test_the_body_is_never_held_in_memory(own, lab):
    """What was read from the page and is not at Incus yet stays far below the body: one that is
    read whole before it goes out has all of it at once."""
    size = 64 * MIB

    class Counted(BackupStream):
        read_at, ahead = 0, 0

        def read(self, n=-1):
            piece = super().read(n)
            self.read_at += len(piece)
            got = lab.backup_uploads[-1]['bytes'] if lab.backup_uploads else 0
            self.ahead = max(self.ahead, self.read_at - got)
            return piece
    src = Counted(backup_header('big1'), size)
    r = own.import_backup(src, size, name='big1', member='incus-2', caller=ADMIN)
    assert r['success'], r
    assert lab.backup_uploads[-1]['bytes'] == size and lab.backup_uploads[-1]['complete']
    assert src.read_at == size and src.ahead < size // 2, src.ahead
    _done(own, r)


# -- refused before the body is read --------------------------------------------------------

@pytest.mark.parametrize('length', [None, 0, -1, True, '1000'])
def test_no_length_is_a_411(mgr, lab, length):
    lab.clear_calls()
    r, src = _import(mgr, _tarball(), length=length)
    assert r['http_status'] == 411 and src.reads == 0 and lab.calls == []


def test_a_tarball_past_the_cap_is_a_413_before_anything(mgr, lab, monkeypatch):
    monkeypatch.setenv('PEGAPROX_INCUS_BACKUP_MAX_GB', '0.001')
    lab.clear_calls()
    r, src = _import(mgr, _tarball(size=2 * MIB))
    assert (r['http_status'], r['code']) == (413, 'INCUS_IMPORT_TOO_LARGE')
    assert src.reads == 0 and lab.calls == []
    monkeypatch.setenv('PEGAPROX_INCUS_BACKUP_MAX_GB', '500')
    assert incus_backups.import_max_bytes() == 100 << 30
    monkeypatch.delenv('PEGAPROX_INCUS_BACKUP_MAX_GB')
    assert incus_backups.import_max_bytes() == 32 << 30


def test_a_name_in_use_is_a_409_before_the_body(own, lab):
    r, src = _import(own, _tarball('web1'), name='web1')
    assert (r['http_status'], r['code']) == (409, 'INCUS_NAME_TAKEN') and src.reads == 0
    assert lab.backup_uploads == []


def test_one_import_per_cluster(own, lab):
    assert incus_storage.claim(CID, IMPORT_CLAIM)
    r, src = _import(own, _tarball())
    assert (r['http_status'], r['code']) == (409, 'INCUS_IMPORT_RUNNING') and src.reads == 0
    incus_storage.release(CID, IMPORT_CLAIM)
    second = []

    def meanwhile(page):
        if not second:
            assert import_busy(CID)
            second.append(own.import_backup(_Page(_tarball('imp2')), MIB, name='imp2', member='incus-2',
                                            caller=ADMIN))
    page = _Page(_tarball(size=3 * MIB))
    real = page.read
    page.read = lambda n=-1: (meanwhile(page), real(n))[1]
    r = own.import_backup(page, len(page.data), name='imp1', member='incus-2', caller=ADMIN)
    assert r['success'], r
    assert (second[0]['http_status'], second[0]['code']) == (409, 'INCUS_IMPORT_RUNNING')
    assert [u['name'] for u in lab.backup_uploads] == ['imp1']
    _done(own, r)
    assert not import_busy(CID)


def test_the_one_import_lasts_until_incus_unpacked_it_and_its_guest_was_checked(own, lab):
    """D7: the upload ended, and Incus unpacks the tarball in its operation; a second import
    meanwhile would have read the free space of the pool without the first guest."""
    lab.plan_operation(hold=True)
    r, _src = _import(own, _tarball())
    assert r['success'] and r['task'], r
    assert import_busy(CID)
    second, src = _import(own, _tarball('imp2'), name='imp2')
    assert (second.get('http_status'), second.get('code'), second.get('task')) == (409, 'INCUS_IMPORT_RUNNING',
                                                                                   r['task']), second
    assert src.reads == 0 and [u['name'] for u in lab.backup_uploads] == ['imp1']
    lab.finish_operation(r['task'])
    _done(own, r)
    assert not import_busy(CID)
    third, _src = _import(own, _tarball('imp2'), name='imp2')
    assert third['success'], third
    _done(own, third)


@pytest.mark.parametrize('status', ['Evacuated', 'Evacuating', 'Restoring'])
def test_a_member_in_maintenance_takes_no_import_and_no_byte_is_read(own, lab, status):
    lab.set_member('incus-2', status=status)
    assert own.refresh_cache(force=True)
    lab.clear_calls()
    r, src = _import(own, _tarball())
    assert (r['http_status'], r['code']) == (409, 'INCUS_MEMBER_EVACUATED'), r
    assert src.reads == 0 and _uploads(lab) == []


def test_an_evacuated_member_that_the_list_did_not_show_yet_refuses_it(own, lab):
    # Incus says it before it reads the body (createFromBackup); the answer is ours to tell
    lab.set_member('incus-2', status='Evacuated')
    r, _src = _import(own, _tarball())
    assert (r['http_status'], r['code']) == (409, 'INCUS_MEMBER_EVACUATED'), r
    assert 'imp1' not in [n for (_p, n) in lab.instances]


def test_an_answer_incus_gives_before_the_whole_body_is_its_reason_not_a_cut(own, lab, monkeypatch):
    """Incus may answer before it read the body (a member evacuated after the list was read, a
    name it refuses) and close; the client reads that answer after the broken pipe
    (IncusClient.upload). Its reason is what the caller gets, not "the import was cut"."""
    from pegaprox.core.incus_client import IncusClient, IncusError

    def answers_early(status, text):
        def upload(self, path, stream, *, length, **kw):
            stream.read(64 * 1024)
            raise IncusError(text, status=status)
        return upload
    monkeypatch.setattr(IncusClient, 'upload', answers_early(403, 'Cluster member is evacuated'))
    r, src = _import(own, _tarball(size=2 * MIB))
    assert src.reads and (r['http_status'], r['code']) == (409, 'INCUS_MEMBER_EVACUATED'), r
    monkeypatch.setattr(IncusClient, 'upload', answers_early(400, 'Invalid instance name: bad'))
    r, _src = _import(own, _tarball(size=2 * MIB))
    assert r['http_status'] == 400 and 'Invalid instance name' in r['error'], r
    assert r.get('code') != 'INCUS_UPLOAD_SHORT' and not import_busy(CID)


def test_twice_its_size_has_to_be_free_on_the_pool(own, lab):
    lab.members['incus-2']['_pools'] = {'local': (0, 5 * MIB)}
    r, src = _import(own, _tarball(size=3 * MIB))
    assert (r['http_status'], r['code']) == (507, 'INCUS_NO_SPACE') and 'needs 6 MiB' in r['error']
    assert src.reads == 0 and lab.backup_uploads == []
    r, _src = _import(own, _tarball(size=2 * MIB))
    assert r['success'], r


@pytest.mark.parametrize('kw,status', [({'name': 'not a name'}, 400), ({'name': '123'}, 400),
                                       ({'project': 'nope'}, 404), ({'member': 'incus-9'}, 404),
                                       ({'member': None}, 400), ({'pool': 'nope'}, 404),
                                       ({'pool': '../x'}, 400)])
def test_what_is_no_import_reads_nothing(own, lab, kw, status):
    r, src = _import(own, _tarball(), **kw)
    assert r['http_status'] == status, r
    assert src.reads == 0 and lab.backup_uploads == []


def test_projects_nobody_read_are_no_project_that_is_not_there(own, lab):
    own._step_ok.pop('storage')
    r, src = _import(own, _tarball())
    assert (r['http_status'], r['code']) == (503, 'INCUS_UNREAD') and src.reads == 0


def test_only_an_admin_imports(own, lab):
    for caller in (USER, None):
        r, src = _import(own, _tarball(), caller=caller)
        assert r['http_status'] == 403 and src.reads == 0
    assert lab.backup_uploads == []


# -- cut on the way ----------------------------------------------------------------------

def test_a_body_the_page_ends_short_makes_nothing(own, lab):
    data = _tarball(size=2 * MIB)
    r, _src = _import(own, _Page(data, stop=MIB), length=len(data))
    assert (r['success'], r['code']) == (False, 'INCUS_UPLOAD_SHORT'), r
    lab.settle()
    assert not any(u['complete'] for u in lab.backup_uploads)
    assert ('default', 'imp1') not in lab.instances and not import_busy(CID)


def test_a_page_that_goes_quiet_is_cut_after_the_idle_time(own, lab, monkeypatch):
    monkeypatch.setattr(incus_backups, 'PAGE_IDLE', 0.3)
    data = _tarball(size=2 * MIB)
    r, _src = _import(own, _Page(data, stall=(MIB, 3.0)), length=len(data))
    assert (r['success'], r['code']) == (False, 'INCUS_UPLOAD_SHORT') and 'sent nothing' in r['error'], r
    lab.settle()
    assert ('default', 'imp1') not in lab.instances


def test_a_connection_cut_on_the_way_makes_nothing_and_is_not_sent_again(own, lab):
    lab.cut_upload_after(MIB)
    r, _src = _import(own, _tarball(size=4 * MIB))
    assert r['success'] is False and r['code'] == 'INCUS_UPLOAD_SHORT', r
    lab.settle()
    assert len(lab.backup_uploads) == 1 and lab.backup_uploads[0]['cut']
    assert ('default', 'imp1') not in lab.instances and not import_busy(CID)


def test_a_lost_answer_after_the_whole_body_is_read_back(own, lab):
    lab.fail(IMPORT, kind='lost', method='POST', exact=True)
    r, _src = _import(own, _tarball())
    assert r['success'], r
    assert 'answer of Incus was lost' in r['message']
    _done(own, r)
    assert wait_for(lambda: ('default', 'imp1') in lab.instances)
    assert len(lab.backup_uploads) == 1 and len(_uploads(lab)) == 1


# -- checked once it is there ---------------------------------------------------------------

def test_a_tarball_with_a_config_the_policy_refuses_is_deleted_again(own, lab, seed):
    data = _tarball(config={'raw.lxc': 'lxc.apparmor.profile=unconfined'})
    r, _src = _import(own, data)
    assert r['success'], r
    task = _done(own, r)
    assert task['exitstatus'] != 'OK' and 'raw.lxc' in task['exitstatus'] and 'deleted again' in task['exitstatus']
    assert wait_for(lambda: ('default', 'imp1') not in lab.instances)
    # Incus took it as it came (the config of the backup), PegaProx deleted it and gave it no vmid
    assert [c for c in lab.calls if c.method == 'DELETE' and c.path == '/1.0/instances/imp1']
    own.refresh_cache(force=True)
    assert not any(r['name'] == 'imp1' for r in own.get_vm_resources())
    rows = seed.db.conn.execute("SELECT details FROM audit_log WHERE action = 'backup.import_refused'").fetchall()
    assert len(rows) == 1 and 'raw.lxc' in rows[0][0]


def test_a_refused_import_says_failed_before_its_delete_ended(own, lab):
    lab.plan_operation()                    # the import
    lab.plan_operation(hold=True)           # the delete of what it made
    r, _src = _import(own, _tarball(config={'raw.qemu': '-S'}))
    assert r['success'], r

    def row():
        return own._ops.get(r['task']) or {}
    assert wait_for(lambda: row().get('status') == 'failed', timeout=20), row()
    assert 'being deleted' in row()['error'] and ('default', 'imp1') in lab.instances

    def held():
        return [o for o in lab.operations.values() if o.status_code < 200]
    # the delete goes out after the task said it, and is held there
    assert wait_for(lambda: held(), timeout=10), 'the delete is not held'
    assert row()['status'] == 'failed' and ('default', 'imp1') in lab.instances
    lab.finish_operation(held()[0].id)
    task = _done(own, r)
    assert 'deleted again' in task['exitstatus'] and ('default', 'imp1') not in lab.instances


def test_a_refused_one_that_is_protected_from_delete_is_deleted_all_the_same(own, lab):
    data = _tarball(config={'raw.lxc': 'x', 'security.protection.delete': 'true'})
    r, _src = _import(own, data)
    _done(own, r)
    assert wait_for(lambda: ('default', 'imp1') not in lab.instances)
    patch = [c for c in lab.calls if c.method == 'PATCH' and c.path == '/1.0/instances/imp1']
    delete = [c for c in lab.calls if c.method == 'DELETE' and c.path == '/1.0/instances/imp1']
    assert patch and patch[0].json == {'config': {'security.protection.delete': 'false'}}
    assert delete and lab.calls.index(patch[0]) < lab.calls.index(delete[0])


def test_a_guest_that_keeps_the_uuid_of_another_is_deleted_again(own, lab):
    web1 = lab.instance('web1')
    uid = web1['config']['volatile.uuid']
    src_vmid = vmid_of(own, 'web1')
    # the backup of web1, imported next to it: Incus 7.0.2 keeps its volatile.uuid
    data = _tarball('web1', config={'volatile.uuid': uid})
    r, _src = _import(own, data, name='web1-copy')
    task = _done(own, r)
    assert 'uuid' in task['exitstatus'] and 'default/web1' in task['exitstatus'], task
    assert wait_for(lambda: ('default', 'web1-copy') not in lab.instances)
    # web1 keeps its vmid, and its row still names it
    from pegaprox.core.db import get_db
    row = get_db().incus_resolve_vmid(CID, src_vmid)
    assert (row['name'], row['uuid']) == ('web1', uid.lower())


def test_a_restored_guest_whose_source_is_gone_keeps_its_vmid(own, lab):
    web1 = lab.instance('web1')
    uid, vmid = web1['config']['volatile.uuid'], vmid_of(own, 'web1')
    data = _tarball('web1', config={'volatile.uuid': uid})
    lab.instances.pop(('default', 'web1'))
    own.refresh_cache(force=True)
    r, _src = _import(own, data, name='web1')
    task = _done(own, r)
    assert task['exitstatus'] == 'OK', task
    assert task['vmid'] == vmid and lab.instance('web1')['location'] == 'incus-2'


def test_one_with_a_new_uuid_stays(own, lab):
    lab.import_uuid = 'new'
    data = _tarball('web1', config={'volatile.uuid': lab.instance('web1')['config']['volatile.uuid']})
    r, _src = _import(own, data, name='web1-copy')
    task = _done(own, r)
    assert task['exitstatus'] == 'OK' and task['vmid'], task
    assert ('default', 'web1-copy') in lab.instances


def test_a_guest_that_cannot_be_read_to_be_checked_is_deleted(own, lab):
    lab.plan_operation(hold=True)
    r, _src = _import(own, _tarball())
    assert r['success'] and r['task'], r
    lab.fail('/1.0/instances/imp1', kind='status', status=500, message='database is locked', method='GET',
             exact=True, times=None)
    lab.finish_operation(r['task'])
    task = _done(own, r)
    assert 'could not be read' in task['exitstatus'], task
    assert wait_for(lambda: ('default', 'imp1') not in lab.instances)


def test_what_an_import_made_gets_no_vmid_and_says_running_until_it_was_checked(own, lab, monkeypatch):
    """The refresh of the loop may run while the guest an import made is being checked: it gives
    that guest no vmid (nobody starts it), and the task says running, not OK, until the check
    said it stays."""
    import threading
    inside, go = threading.Event(), threading.Event()
    real = own._bk_refusal

    def refusal(*a, **k):
        inside.set()
        go.wait(10)
        return real(*a, **k)
    monkeypatch.setattr(own, '_bk_refusal', refusal)
    r, _src = _import(own, _tarball())
    assert r['success'] and r['task'], r
    try:
        assert inside.wait(20) and ('default', 'imp1') in lab.instances
        assert own.refresh_cache(force=True)
        assert not any(row['name'] == 'imp1' for row in own.get_vm_resources())
        assert own.get_task_status('incus-2', r['task'])['status'] == 'running'
        # the list of the tasks too, whatever the listing of Incus says of the operation
        assert [t['status'] for t in own.get_tasks() if t['upid'] == r['task']] == ['running']
    finally:
        go.set()
    task = _done(own, r)
    assert task['exitstatus'] == 'OK' and task['vmid'], task
    assert own.get_task_status('incus-2', r['task'])['status'] == 'stopped'
    assert own.refresh_cache(force=True)
    assert [row['vmid'] for row in own.get_vm_resources() if row['name'] == 'imp1'] == [task['vmid']]


def test_a_refused_one_that_could_not_be_deleted_gets_no_vmid(own, lab):
    lab.fail('/1.0/instances/imp1', kind='status', status=500, message='database is locked', method='DELETE',
             exact=True, times=None)
    r, _src = _import(own, _tarball(config={'raw.lxc': 'x'}))
    task = _done(own, r)
    assert 'could not be deleted' in task['exitstatus'] and ('default', 'imp1') in lab.instances, task
    assert own.refresh_cache(force=True)
    assert not any(row['name'] == 'imp1' for row in own.get_vm_resources())
    # another guest made under that name later is listed as any other
    lab.delete_instance('imp1')
    lab.add_instance('imp1', status='Stopped', location='incus-2')
    assert own.refresh_cache(force=True)
    assert any(row['name'] == 'imp1' for row in own.get_vm_resources())


def test_a_uuid_is_checked_against_the_guests_as_they_are_now(own, lab):
    """web1 was renamed outside PegaProx after the last pass: under its new name it still has
    the uuid, and the copy of its backup is deleted again all the same."""
    uid = lab.instance('web1')['config']['volatile.uuid']
    lab.rename_instance('web1', 'web2')
    r, _src = _import(own, _tarball('web1', config={'volatile.uuid': uid}), name='aaa-copy')
    task = _done(own, r)
    assert 'uuid' in task['exitstatus'] and 'default/web2' in task['exitstatus'], task
    assert wait_for(lambda: ('default', 'aaa-copy') not in lab.instances)


def test_a_manager_in_the_place_of_another_takes_no_import_while_incus_unpacks_one(own, lab, db):
    """A re-configure (or a restart) puts a new manager in place, which has no task of the import
    the old one sent: Incus' own operations say that one is still unpacked."""
    from _incus_backup_env import manager
    lab.plan_operation(hold=True)
    r, _src = _import(own, _tarball())
    assert r['success'] and r['task'], r
    other = manager(lab)
    try:
        sent = len(_uploads(lab))
        again, _src = _import(other, _tarball('imp2'), name='imp2')
        assert (again['http_status'], again['code']) == (409, 'INCUS_IMPORT_RUNNING'), again
        assert again['task'] == r['task'] and len(_uploads(lab)) == sent
    finally:
        lab.finish_operation(r['task'])
        _done(own, r)
        other.stop()


def test_a_listed_guest_whose_uuid_cannot_be_read_is_no_proof_of_none(own, lab):
    """A guest on a member that does not answer is listed without its config: one PegaProx has a
    vmid for is checked by the uuid the map has, one it never mapped refuses the import."""
    uid = lab.instance('alp1')['config']['volatile.uuid']
    lab.set_member('incus-3', status='Offline')
    r, _src = _import(own, _tarball('alp1', config={'volatile.uuid': uid}), name='alp-copy')
    task = _done(own, r)
    assert 'uuid' in task['exitstatus'] and 'default/alp1' in task['exitstatus'], task
    lab.add_instance('cli9', location='incus-3')
    r, _src = _import(own, _tarball('imp2'), name='imp2')
    task = _done(own, r)
    assert 'cli9 could not be read' in task['exitstatus'], task
    assert wait_for(lambda: ('default', 'imp2') not in lab.instances)


def test_an_offline_guest_whose_name_the_map_has_for_another_is_no_proof_either(own, lab):
    """PegaProx mapped g1 and g2 on incus-3. Outside of it g1 was deleted and g2 renamed to g1, then
    incus-3 stopped answering: the list shows g1 without its config, and the uuid the map has for
    g1 is the one of the guest that is gone. The copy of g2's backup is refused: its uuid was not
    checked against the guest under g1 now. MK Dec 2026"""
    lab.add_instance('g1', location='incus-3')
    lab.add_instance('g2', location='incus-3')
    assert own.refresh_cache(force=True)
    uid = lab.instance('g2')['config']['volatile.uuid']
    lab.delete_instance('g1')
    lab.rename_instance('g2', 'g1')
    lab.set_member('incus-3', status='Offline')
    r, _src = _import(own, _tarball('g2', config={'volatile.uuid': uid}), name='g2-copy')
    task = _done(own, r)
    assert 'default/g1' in task['exitstatus'] and 'could not be read' in task['exitstatus'], task
    assert wait_for(lambda: ('default', 'g2-copy') not in lab.instances)


@pytest.mark.parametrize('metadata', [[], {'running': {'id': 'x'}}, 'none'])
def test_an_operation_list_of_another_shape_sends_no_import(own, lab, metadata):
    """The operations of the cluster come as something else than a map of lists: whether Incus
    unpacks an import was not read, nothing is sent and no byte of the body is read. MK Dec 2026"""
    import json
    lab.fail('/1.0/operations', kind='raw', method='GET', exact=True, times=None,
             raw=(200, {'Content-Type': 'application/json'},
                  json.dumps({'type': 'sync', 'status': 'Success', 'status_code': 200,
                              'metadata': metadata}).encode()))
    sent = len(_uploads(lab))
    r, src = _import(own, _tarball())
    assert (r['success'], r.get('code')) == (False, 'INCUS_UNREAD'), r
    assert len(_uploads(lab)) == sent and src.pos == 0


def test_a_refused_one_never_read_is_held_until_its_name_is_gone(own, lab):
    """Neither read nor deleted: held by its name alone. Once a whole list no longer has that name
    (someone deleted it), a guest made under it later is listed as any other."""
    lab.plan_operation(hold=True)
    r, _src = _import(own, _tarball())
    assert r['success'] and r['task'], r
    for method in ('GET', 'DELETE'):
        lab.fail('/1.0/instances/imp1', kind='status', status=500, message='database is locked', method=method,
                 exact=True, times=None)
    lab.finish_operation(r['task'])
    task = _done(own, r)
    assert 'could not be deleted' in task['exitstatus'] and own._bk_held().get(('default', 'imp1')) == '', task
    lab.clear_faults()
    lab.delete_instance('imp1')
    assert own.refresh_cache(force=True)
    assert ('default', 'imp1') not in own._bk_held()
    lab.add_instance('imp1', status='Stopped', location='incus-2')
    assert own.refresh_cache(force=True)
    assert any(row['name'] == 'imp1' for row in own.get_vm_resources())


def test_a_list_asked_for_before_a_hold_came_does_not_drop_it(own, lab, monkeypatch):
    """The refresh asked Incus for its guests before an import made imp1; meanwhile that import was
    refused and could not be deleted (held without its uuid). The answer of before has no imp1:
    it is no news of that hold, which stays, and imp1 gets no vmid at the next pass. MK Dec 2026"""
    real, done = own._client.get, []

    def get(path, **kw):
        out = real(path, **kw)
        if path == '/1.0/instances' and not done:
            done.append(path)
            lab.add_instance('imp1', status='Stopped', location='incus-2')
            own._bk_hold(('default', 'imp1'), '')
        return out
    monkeypatch.setattr(own._client, 'get', get)
    assert own.refresh_cache(force=True) and done
    assert own._bk_held().get(('default', 'imp1')) == ''
    assert own.refresh_cache(force=True)
    assert not any(row['name'] == 'imp1' for row in own.get_vm_resources())


def test_the_holds_are_stored_and_read_back(db):
    """incus_import_holds as the manager writes it: names, the uuid and who imported, nothing
    secret. A write goes over the hold of that name, a drop only while it is the hold asked for
    (None: the one being checked). MK Dec 2026"""
    db.incus_hold_import('c1', 'default', 'imp1', None, by_user='root')
    db.incus_hold_import('c1', 'tenant-a', 'imp1', 'ABC-1', by_user='root')
    db.incus_hold_import('c2', 'default', 'imp1', '')
    got = db.incus_import_holds('c1')
    assert {k: v['uuid'] for k, v in got.items()} == {('default', 'imp1'): None, ('tenant-a', 'imp1'): 'abc-1'}
    assert got[('default', 'imp1')]['by_user'] == 'root' and got[('default', 'imp1')]['held_at']
    assert db.incus_release_import('c1', 'tenant-a', 'imp1', 'other') == 0
    db.incus_hold_import('c1', 'default', 'imp1', '', by_user='root')
    assert db.incus_release_import('c1', 'default', 'imp1', None) == 0
    assert db.incus_release_import('c1', 'default', 'imp1', '') == 1
    assert set(db.incus_import_holds('c1')) == {('tenant-a', 'imp1')}
    assert db.incus_import_holds('c2')[('default', 'imp1')]['uuid'] == ''
    cols = {r[1] for r in db.conn.execute('PRAGMA table_info(incus_import_holds)')}
    assert cols == {'cluster_id', 'project', 'name', 'uuid', 'by_user', 'held_at'}


def _after(lab, own, restart):
    """The manager that sent the import stops (a re-configure, a pause): its check never runs. With
    restart the process starts anew as well, what it held in memory is gone."""
    from _incus_backup_env import manager
    from pegaprox.core import incus_backups
    own.stop()
    if restart:
        incus_backups.forget_holds()
    return manager(lab)


@pytest.mark.parametrize('restart', [True, False], ids=['restart', 'manager-swap'])
def test_an_unchecked_import_is_held_by_the_manager_after_this_one(own, lab, seed, restart):
    """The one after it holds the guest as well: no vmid while Incus unpacks it, then it is checked.
    Refused (raw.lxc) it stays without a vmid and is not deleted, and the audit log says so. MK Dec 2026"""
    lab.plan_operation(hold=True)
    r, _src = _import(own, _tarball(config={'raw.lxc': 'lxc.apparmor.profile=unconfined'}))
    assert r['success'] and r['task'], r
    nxt = _after(lab, own, restart)
    try:
        assert nxt.refresh_cache(force=True)
        lab.finish_operation(r['task'])
        assert ('default', 'imp1') in lab.instances
        for _ in range(3):
            assert nxt.refresh_cache(force=True)
            assert not any(row['name'] == 'imp1' for row in nxt.get_vm_resources())
        uid = lab.instance('imp1')['config']['volatile.uuid'].lower()
        assert nxt._bk_held().get(('default', 'imp1')) == uid
        assert ('default', 'imp1') in lab.instances
        assert not [c for c in lab.calls if c.method == 'DELETE' and c.path == '/1.0/instances/imp1']
        rows = seed.db.conn.execute("SELECT details FROM audit_log WHERE action = 'backup.import_refused'").fetchall()
        assert len(rows) == 1 and 'raw.lxc' in rows[0][0] and 'delete it' in rows[0][0], rows
        lab.delete_instance('imp1')
        assert nxt.refresh_cache(force=True)
        assert ('default', 'imp1') not in nxt._bk_held()
    finally:
        nxt.stop()


def test_an_unchecked_import_that_passes_its_check_gets_its_vmid_after_a_restart(own, lab):
    lab.plan_operation(hold=True)
    r, _src = _import(own, _tarball())
    assert r['success'] and r['task'], r
    nxt = _after(lab, own, True)
    try:
        lab.finish_operation(r['task'])
        assert wait_for(lambda: nxt.refresh_cache(force=True)
                        and any(row['name'] == 'imp1' for row in nxt.get_vm_resources()), timeout=10)
        assert ('default', 'imp1') not in nxt._bk_held()
    finally:
        nxt.stop()


def test_a_project_answered_with_no_list_is_no_project_without_guests(own, lab):
    """The list of a project read for a restricted certificate (and the uuid check of an import)
    that comes as something else is a project not read, not one without guests."""
    import json
    lab.fail('/1.0/instances', kind='raw', method='GET', exact=True, project='tenant-a', times=None,
             raw=(200, {'Content-Type': 'application/json'},
                  json.dumps({'type': 'sync', 'status': 'Success', 'status_code': 200, 'metadata': {}}).encode()))
    _rows, kept = own._instances_per_project(own._client)
    assert 'tenant-a' in kept, kept


# -- the route ----------------------------------------------------------------------------

def _url(**q):
    from urllib.parse import urlencode
    return f'/api/clusters/{CID}/incus/backups/upload?' + urlencode(q)


def _post(client, data, ctype='application/octet-stream', **q):
    return client.post(_url(**q), data=data, headers={'Content-Type': ctype})


def test_the_route_imports_the_raw_body(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.listen_as('incus-2')
    m.refresh_cache(force=True)
    data = _tarball()
    r = _post(_admin(api, seed), data, name='imp1', node='incus-2')
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['success'] and body['task'] and (body['node'], body['pool']) == ('incus-2', 'local')
    assert lab.backup_uploads[0]['sha256'] == hashlib.sha256(data).hexdigest()
    rows = seed.db.conn.execute("SELECT details FROM audit_log WHERE action = 'backup.imported'").fetchall()
    assert len(rows) == 1 and 'default/imp1 on incus-2' in rows[0][0]
    assert wait_for(lambda: not m.task_running(body['task']), timeout=20)


def test_the_route_wants_the_raw_body_with_its_length(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.post(_url(name='imp1', node='incus-2'), data={'file': (io.BytesIO(_tarball()), 'b.tar.gz')},
                   content_type='multipart/form-data')
    assert r.status_code == 415
    r = api.app.test_client().post(_url(name='imp1', node='incus-2'), input_stream=io.BytesIO(b'x' * 100),
                                   headers={'X-Session-ID': admin.session_id, 'X-Requested-With': 'XMLHttpRequest',
                                            'Origin': 'http://localhost', 'Content-Type': 'application/octet-stream',
                                            'Transfer-Encoding': 'chunked'}, base_url='http://localhost')
    assert r.status_code == 411, r.get_json()
    assert lab.backup_uploads == []


def test_the_route_refuses_past_the_cap_before_the_body(app_lab, seed, monkeypatch):
    from test_ha_api import _admin
    api, m, lab = app_lab
    monkeypatch.setenv('PEGAPROX_INCUS_BACKUP_MAX_GB', '0.0001')
    r = _post(_admin(api, seed), _tarball(size=MIB), name='imp1', node='incus-2')
    assert (r.status_code, r.get_json()['code']) == (413, 'INCUS_IMPORT_TOO_LARGE')
    assert lab.backup_uploads == [] and not import_busy(CID)


def test_the_route_is_an_admins_and_asks_the_manager_for_nobody_else(app_lab, seed, monkeypatch):
    api, m, lab = app_lab
    asked = []
    monkeypatch.setattr(m, 'import_backup', lambda *a, **kw: asked.append(kw) or {'success': False}, raising=False)
    assert _post(api.anon(), _tarball(), name='imp1', node='incus-2').status_code == 401
    for role in ('user', 'viewer'):
        assert _post(api.as_user(seed.user(f'{role}1', role=role)), _tarball(), name='imp1',
                     node='incus-2').status_code == 403, role
    assert asked == [] and lab.backup_uploads == []


def test_the_route_answers_a_refusal_with_its_status(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    r = _post(_admin(api, seed), _tarball('web1'), name='web1', node='incus-2')
    assert (r.status_code, r.get_json()['code']) == (409, 'INCUS_NAME_TAKEN')


def test_the_app_takes_the_raw_tarball(app_lab, seed):
    """Without the stand-in: the app lets the raw tarball through to the import route, and to
    no other route."""
    from test_ha_api import _admin
    api, m, lab = app_lab
    admin = _admin(api, seed)
    r = _post(admin, _tarball('web1'), name='web1', node='incus-2')
    other = admin.post(f'/api/clusters/{CID}/vms/incus-1/lxc/{vmid_of(m, "web1")}/backups/create', data=b'xyz',
                       headers={'Content-Type': 'application/octet-stream'})
    assert other.status_code == 415
    assert (r.status_code, r.get_json().get('code')) == (409, 'INCUS_NAME_TAKEN'), r.get_json()


def test_a_body_of_another_type_is_refused_after_the_caller_was_looked_at(app_lab, seed):
    """The app lets any body type through to the import route, which refuses all but the raw
    tarball itself: one who is not signed in gets the 401, not a 415 that answers before."""
    from test_ha_api import _admin
    api, m, lab = app_lab
    r = api.anon().post(_url(name='imp1', node='incus-2'), json={'name': 'imp1'})
    assert r.status_code == 401
    r = _admin(api, seed).post(_url(name='imp1', node='incus-2'), json={'name': 'imp1'})
    assert (r.status_code, r.get_json().get('code')) == (415, 'INVALID_BODY')
    assert lab.backup_uploads == []
