"""The backups Incus keeps of a guest (core/incus_backups.py get_backups, backup_vm,
delete_backup, and the backup arms of api/vms.py): listed in the rows of the PVE backup
list, made with an expiry and a name of their own, deleted; every write refused without a
caller, and an answer that got lost read back by the name, never sent again.

On the lab fake. MK Dec 2026 (#542, phase 3a)
"""
import pytest

from _incus_backup_env import (ADMIN, CID, ELSEWHERE, PORTAL, USER, _go_like_sockets,  # noqa: F401
                               _nothing_held_after, app_lab, lab, listed, mgr, vmid_of, wait_for, writes)
from pegaprox.core.incus_backups import BACKUP_EXPIRY, next_backup_name
from pegaprox.core.manager import UnreadList

BACKUPS = '/1.0/instances/web1/backups'


def _expiry(fake, name, guest='web1', project='default'):
    from _incus_fake_ops import _parse_time
    return _parse_time(fake.instance(guest, project)['_backups'][name]['expires_at']).timestamp()


# -- the list -----------------------------------------------------------------------------

def test_the_backups_are_listed_newest_first_in_the_rows_of_the_pve_list(mgr, lab):
    lab.add_backup('web1', 'nightly', expires_at='2027-01-02T03:04:05Z')
    lab.add_backup('web1', instance_only=True)
    rows = mgr.get_backups('incus-1', vmid_of(mgr, 'web1'), 'lxc')
    assert [r['name'] for r in rows] == ['backup0', 'nightly'] or [r['name'] for r in rows] == ['nightly', 'backup0']
    by = {r['name']: r for r in rows}
    assert by['nightly']['volid'] == 'nightly' and by['nightly']['format'] == 'incus'
    assert by['nightly']['expires_at'] == 1798859045
    # Incus lists no size: none said, not a size of 0
    assert by['nightly']['size'] is None and by['backup0']['instance_only'] is True
    # no expiry is the zero time of Go, which is no time
    assert by['backup0']['expires_at'] is None
    assert all(r['ctime'] > 0 and r['vmid'] == vmid_of(mgr, 'web1') for r in rows)
    assert rows == sorted(rows, key=lambda r: (r['ctime'], r['name']), reverse=True)


def test_a_list_nobody_read_is_no_empty_list(mgr, lab):
    vmid = vmid_of(mgr, 'web1')
    # the client tries a dropped keep-alive once more
    lab.fail(BACKUPS, kind='timeout', delay=0.1, exact=True, times=2)
    got = mgr.get_backups('incus-1', vmid, 'lxc')
    assert isinstance(got, UnreadList) and got.unavailable
    mgr.is_connected = False
    got = mgr.get_backups('incus-1', vmid, 'lxc')
    assert isinstance(got, UnreadList) and got.offline


def test_the_list_of_a_guest_that_is_gone_is_a_404(mgr, lab):
    vmid = vmid_of(mgr, 'web1')
    lab.instances.pop(('default', 'web1'))
    got = mgr.get_backups('incus-1', vmid, 'lxc')
    assert got['success'] is False and got['http_status'] == 404


# -- create -------------------------------------------------------------------------------

def test_a_backup_is_named_as_incus_names_it_and_expires_in_seven_days(mgr, lab):
    lab.add_backup('web1', 'backup4')
    lab.clear_calls()
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=USER)
    assert r['success'], r
    assert r['name'] == 'backup5' and r['task']
    assert wait_for(lambda: not mgr.task_running(r['task']))
    [post] = writes(lab)
    assert post.path == BACKUPS and post.json['name'] == 'backup5'
    assert post.json['instance_only'] is False and post.json['optimized_storage'] is False
    assert 'backup5' in lab.instance('web1')['_backups']
    assert abs(_expiry(lab, 'backup5') - (mgr._wall() + BACKUP_EXPIRY)) < 5
    assert r['expires_at'] == int(_expiry(lab, 'backup5'))
    # the guest moves nowhere now, and the answer says so
    assert 'moves CT' in r['warning'] and r['warning'] == '; '.join(r['warnings'])


def test_a_named_backup_with_its_expiry_and_flags(mgr, lab):
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=ADMIN, name='before-upgrade',
                      expires_in=3600, instance_only=True, optimized=True)
    assert r['success'], r
    assert wait_for(lambda: not mgr.task_running(r['task']))
    rec = lab.instance('web1')['_backups']['before-upgrade']
    assert rec['instance_only'] is True
    assert abs(_expiry(lab, 'before-upgrade') - (mgr._wall() + 3600)) < 5
    # the lab's pool is dir: Incus makes a plain one, and the answer says so
    assert rec['optimized_storage'] is False and any('btrfs or zfs' in w for w in r['warnings'])


def test_the_storage_of_a_pve_backup_is_said_to_mean_nothing(mgr, lab):
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=ADMIN, storage='local')
    assert r['success'] and 'the storage local is not used' in r['warning']


def test_the_scheduler_backs_up_with_three_days(mgr, lab, monkeypatch):
    from pegaprox.background import scheduler
    import pegaprox.globals as ppglobals
    monkeypatch.setitem(ppglobals.cluster_managers, CID, mgr)
    vmid = vmid_of(mgr, 'web1')
    task = {'cluster_id': CID, 'action': 'backup', 'target_type': 'lxc', 'target_id': str(vmid),
            'target_node': 'incus9', 'name': 'nightly', 'backup_storage': 'local'}
    assert scheduler.task_refusal(CID, 'backup') is None
    assert scheduler.execute_scheduled_task(task) is None
    lab.settle()
    [name] = lab.instance('web1')['_backups']
    assert abs(_expiry(lab, name) - (mgr._wall() + 3 * 86400)) < 5
    # the stored node is an old word: the guest is found by its vmid
    assert [c.path for c in writes(lab)] == [BACKUPS]


@pytest.mark.parametrize('caller', [None, 'root', PORTAL, ELSEWHERE], ids=['none', 'text', 'portal', 'elsewhere'])
def test_no_backup_without_a_caller(mgr, lab, caller):
    lab.clear_calls()
    vmid = vmid_of(mgr, 'web1')
    for r in (mgr.backup_vm('incus-1', vmid, 'lxc', caller=caller),
              mgr.delete_backup('incus-1', vmid, 'lxc', 'backup0', caller=caller)):
        assert (r['success'], r['http_status'], r['code']) == (False, 403, 'INCUS_NO_CALLER')
    assert lab.calls == []


@pytest.mark.parametrize('kw,field', [({'name': 'a/b'}, 'name'), ({'name': '-x'}, 'name'),
                                      ({'expires_in': 60}, 'expires_in'), ({'expires_in': 400 * 86400}, 'expires_in'),
                                      ({'expires_in': True}, 'expires_in'), ({'expires_in': '3600'}, 'expires_in'),
                                      ({'instance_only': 'yes'}, 'instance_only')])
def test_what_is_no_backup_sends_nothing(mgr, lab, kw, field):
    lab.clear_calls()
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=ADMIN, **kw)
    assert (r['http_status'], r['field']) == (400, field)
    assert lab.calls == []


def test_a_name_in_use_is_a_409_before_anything_is_sent(mgr, lab):
    lab.add_backup('web1', 'nightly')
    lab.clear_calls()
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=ADMIN, name='nightly')
    assert (r['http_status'], r['code']) == (409, 'INCUS_BACKUP_EXISTS')
    assert writes(lab) == []


def test_a_project_that_blocks_backups_is_a_403(mgr, lab):
    lab.projects['tenant-a']['config'].update({'restricted': 'true', 'restricted.backups': 'block'})
    r = mgr.backup_vm('incus-2', vmid_of(mgr, 'web1', 'tenant-a'), 'lxc', caller=ADMIN)
    assert (r['http_status'], r['code']) == (403, 'INCUS_BACKUPS_BLOCKED'), r
    assert lab.instance('web1', 'tenant-a')['_backups'] == {}


def test_a_guest_of_another_type_than_asked_is_refused(mgr, lab):
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'qemu', caller=ADMIN)
    assert r['success'] is False and r['http_status'] == 400
    assert lab.instance('web1')['_backups'] == {}


def test_a_lost_answer_is_read_back_by_its_name_and_not_sent_again(mgr, lab):
    lab.fail(BACKUPS, kind='lost', method='POST', exact=True)
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=ADMIN)
    assert r['success'], r
    assert 'answer of Incus was lost' in r['message'] and r['name'] == 'backup0'
    if r['task']:
        assert wait_for(lambda: not mgr.task_running(r['task']))
    lab.settle()
    assert list(lab.instance('web1')['_backups']) == ['backup0']
    assert len([c for c in lab.calls if c.method == 'POST' and c.path == BACKUPS]) == 1


def test_a_lost_answer_of_a_backup_still_running_is_its_task(mgr, lab):
    lab.plan_operation(hold=True)
    lab.fail(BACKUPS, kind='lost', method='POST', exact=True)
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=ADMIN, name='slow')
    assert r['success'] and r['task'] and 'not sent again' in r['message'], r
    assert mgr.task_running(r['task'])
    lab.finish_operation(r['task'])
    assert wait_for(lambda: not mgr.task_running(r['task']))
    assert 'slow' in lab.instance('web1')['_backups']
    assert len([c for c in lab.calls if c.method == 'POST' and c.path == BACKUPS]) == 1


def test_a_lost_answer_with_no_backup_seen_is_a_504_and_nothing_again(mgr, lab):
    # the request never reached Incus: refused before it could make anything
    lab.fail(BACKUPS, kind='reset', method='POST', exact=True)
    r = mgr.backup_vm('incus-1', vmid_of(mgr, 'web1'), 'lxc', caller=ADMIN)
    assert (r['http_status'], r['code']) == (504, 'INCUS_BACKUP_UNKNOWN'), r
    assert len([c for c in lab.calls if c.method == 'POST' and c.path == BACKUPS]) == 1
    assert lab.instance('web1')['_backups'] == {}


def test_next_backup_name():
    assert next_backup_name([]) == 'backup0'
    assert next_backup_name(['backup0', 'backup9', 'nightly', 'backup2x']) == 'backup10'


# -- delete -------------------------------------------------------------------------------

def test_a_backup_is_deleted(mgr, lab):
    lab.add_backup('web1', 'nightly')
    r = mgr.delete_backup('incus-1', vmid_of(mgr, 'web1'), 'lxc', 'nightly', caller=USER)
    assert r['success'] and r['task'], r
    assert wait_for(lambda: not mgr.task_running(r['task']))
    assert lab.instance('web1')['_backups'] == {}


def test_a_backup_named_with_the_cli_is_listed_deleted_and_exported_by_one_rule(mgr, lab):
    """Incus takes more in a backup name than letters, digits and .-_ (shared/validate
    IsAPIName): one made as nightly:1 or pre@upgrade outside PegaProx is listed, and what is
    listed can be deleted and exported. A name Incus refuses is none here either."""
    from pegaprox.core.incus_backups import export_filename, valid_backup_name
    lab.add_backup('web1', 'nightly:1')
    lab.add_backup('web1', 'pre@upgrade')
    vmid = vmid_of(mgr, 'web1')
    assert sorted(r['name'] for r in mgr.get_backups('incus-1', vmid, 'lxc')) == ['nightly:1', 'pre@upgrade']
    r = mgr.delete_backup('incus-1', vmid, 'lxc', 'nightly:1', caller=USER)
    assert r['success'] and r['task'], r
    assert wait_for(lambda: list(lab.instance('web1')['_backups']) == ['pre@upgrade'])
    r = mgr.backup_vm('incus-1', vmid, 'lxc', caller=ADMIN, name='before:7.0.3')
    assert r['success'], r
    # the file name of an export holds plain characters only
    assert export_filename(vmid, 'web1', 'pre@upgrade:1', b'\x1f\x8b') == f'incus-{vmid}-web1-pre_upgrade_1.tar.gz'
    for bad in ('_x', 'x_', 'x y', 'a/b', 'a%b', 'a#b', 'a\\b', 'a"b', 'a*b', 'a' * 65, '', None, 7):
        assert not valid_backup_name(bad), bad
    assert valid_backup_name('a' * 64) and valid_backup_name('a')


def test_a_backup_that_is_not_there_is_a_404(mgr, lab):
    r = mgr.delete_backup('incus-1', vmid_of(mgr, 'web1'), 'lxc', 'nightly', caller=ADMIN)
    assert (r['success'], r['http_status']) == (False, 404)
    lab.clear_calls()
    r = mgr.delete_backup('incus-1', vmid_of(mgr, 'web1'), 'lxc', '../x', caller=ADMIN)
    assert r['http_status'] == 404 and lab.calls == []


def test_a_lost_delete_is_read_back(mgr, lab):
    lab.add_backup('web1', 'nightly')
    lab.fail(BACKUPS + '/nightly', kind='lost', method='DELETE', exact=True)
    r = mgr.delete_backup('incus-1', vmid_of(mgr, 'web1'), 'lxc', 'nightly', caller=ADMIN)
    assert r['success'], r
    lab.settle()
    assert lab.instance('web1')['_backups'] == {}
    assert len([c for c in lab.calls if c.method == 'DELETE']) == 1


# -- the routes of Proxmox VE, on the real manager ------------------------------------------

def _vm_url(m, tail='', name='web1'):
    return f'/api/clusters/{CID}/vms/incus-1/lxc/{vmid_of(m, name)}/backups{tail}'


def test_the_routes_make_list_and_delete_a_backup(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.post(_vm_url(m, '/create'), json={'name': 'nightly', 'expires_in': 7200, 'storage': 'local'})
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert body['success'] and body['task'] and body['name'] == 'nightly'
    assert abs(body['expires_at'] - (m._wall() + 7200)) < 5 and 'not used' in body['warning']
    assert wait_for(lambda: not m.task_running(body['task']))
    rows = admin.get(_vm_url(m)).get_json()
    assert [x['volid'] for x in rows] == ['nightly'] and rows[0]['format'] == 'incus'
    r = admin.delete(_vm_url(m, '/nightly'))
    assert r.status_code == 200 and r.get_json()['task'], r.get_json()
    assert wait_for(lambda: not m.task_running(r.get_json()['task']))
    assert admin.get(_vm_url(m)).get_json() == []
    acts = [x[0] for x in seed.db.conn.execute("SELECT action FROM audit_log WHERE action LIKE 'backup.%'")]
    assert acts == ['backup.created', 'backup.deleted']


def test_the_route_deletes_a_backup_the_list_shows_under_a_name_of_the_cli(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.add_backup('web1', 'pre@upgrade:1')
    admin = _admin(api, seed)
    assert [x['volid'] for x in admin.get(_vm_url(m)).get_json()] == ['pre@upgrade:1']
    r = admin.delete(_vm_url(m, '/pre@upgrade:1'))
    assert r.status_code == 200 and r.get_json()['success'], r.get_json()
    assert wait_for(lambda: lab.instance('web1')['_backups'] == {})
    r = admin.post(_vm_url(m, '/create'), json={'name': '_x'})
    assert (r.status_code, r.get_json()['field']) == (400, 'name'), r.get_json()


def test_a_list_the_route_could_not_read_is_an_error_not_an_empty_list(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    url = _vm_url(m)
    lab.fail(BACKUPS, kind='timeout', delay=0.1, exact=True, times=2)
    r = _admin(api, seed).get(url)
    assert r.status_code >= 500 and not isinstance(r.get_json(), list), r.get_json()


def test_a_backup_the_project_blocks_is_the_routes_403(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    lab.projects['default']['config'].update({'restricted': 'true', 'restricted.backups': 'block'})
    r = _admin(api, seed).post(_vm_url(m, '/create'), json={})
    assert (r.status_code, r.get_json()['code']) == (403, 'INCUS_BACKUPS_BLOCKED')
