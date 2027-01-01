"""A backup belongs to the guest holding its VMID today only if it was taken of that guest.

Until now the owner of a backup was worked out from the VMID in its name and from who may
back up the guest that has this number at present. A backup lives longer than its guest,
though, and Proxmox VE gives the lowest free number to whatever is created next. So the
customer whose new VM came out as 200 could list what the previous VM 200, some other
customer's, had left behind, open the files in it, restore it into the own VM and delete it.
The VM ACL has been dropped with the guest since the VMID reuse fix; nothing did the same
for the backups.

A confined caller is now refused the older backups of the number (helpers.backup_of_earlier_guest,
and backups_of_guests_now for the listings): the ones from before the number last lost its
guest, which PegaProx notes itself (db.note_vmid_vacated: the delete through PegaProx, and the
guest list read for a number gone or of another type however that came about). Nor does such a
caller lift Proxmox VE's own check with allow_identity_mismatch. Admins and operators of the
whole cluster keep every backup. MK Jan 2027
"""
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

import pegaprox.api.helpers as helpers
import pegaprox.globals as ppglobals
from pegaprox.core import ha
from pegaprox.core.recovery import backup_time


def _epoch(day):
    return int(datetime.strptime(day, '%Y-%m-%d').replace(tzinfo=timezone.utc).timestamp())


CHANGED_HANDS = _epoch('2026-06-01')
BEFORE = 'pbs:backup/vm/200/2026-01-01T00:00:00Z'      # left by the VM 200 that was removed
AFTER = 'pbs:backup/vm/200/2026-09-01T00:00:00Z'       # taken of today's VM 200
FILE_BEFORE = 'local:backup/vzdump-qemu-200-2026_01_01-00_00_00.vma.zst'
FILE_AFTER = 'local:backup/vzdump-qemu-200-2026_09_01-00_00_00.vma.zst'
C = '/api/clusters/cluster_1'
VM = f'{C}/vms/n1/qemu/200'
PERMS = ['vm.view', 'vm.backup', 'vm.config', 'vm.console', 'backup.view', 'backup.restore',
         'backup.delete', 'storage.view', 'storage.delete', 'pbs.view', 'pbs.datastore.view',
         'pbs.snapshot.browse', 'pbs.snapshot.delete', 'pbs.snapshot.notes']
DENIED = 'Permission denied for source backup'


def _resp(data, status=200):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': data}
    return r


def _rows(volids, times=None):
    return [{'volid': v, 'vmid': 200, 'content': 'backup', 'format': 'pbs-vm', 'size': 1,
             'ctime': (times or {}).get(v, backup_time(v))} for v in volids]


@pytest.fixture
def cluster(api, seed):
    """The hoster's one cluster with VM 200 on it, and a storage holding an older and a newer backup."""
    seed.tenant('hoster', clusters=['cluster_1'])
    seed.tenant('acme', clusters=[])
    cm = api.make_fake_manager('cluster_1', get_vm_resources=[
        {'type': 'qemu', 'vmid': 200, 'name': 'acme-web', 'node': 'n1'}])
    cm.is_connected = True
    cm.host, cm.api_port = 'pve.example.com', 8006
    cm.guest_config = {}
    cm.listed = _rows([BEFORE, AFTER])
    cm._api_get.side_effect = lambda url, *a, **k: _resp(
        cm.guest_config if url.endswith('/config') else cm.listed if url.endswith('/content') else [])
    session = cm._create_session.return_value
    session.get.side_effect = lambda url, *a, **k: (
        _resp([{'storage': 'pbs', 'type': 'pbs', 'content': 'backup'}]) if url.endswith('/storage')
        else _resp([dict(r) for r in cm.listed]) if url.endswith('/content') else _resp([]))
    session.post.return_value = _resp('UPID:n1:0:0:0:qmrestore:200:root@pam:')
    session.delete.return_value = _resp(None)
    return api.set_manager('cluster_1', cm)


@pytest.fixture
def acme(api, seed, cluster):
    """The customer who holds today's VM 200, through a VM ACL and nothing else."""
    seed.vm_acl('cluster_1', 200, ['acme'])
    return api.as_user(seed.user('acme', role='user', tenant_id='acme', permissions=PERMS))


@pytest.fixture
def changed_hands(db, seed, cluster):
    """The previous VM 200 was deleted through PegaProx on CHANGED_HANDS, and its grants went
    with it; acme was granted today's VM 200 afterwards."""
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    db.purge_vm_grants('cluster_1', 200)
    db.conn.execute('UPDATE vmid_vacated SET vacated_at = ? WHERE cluster_id = ? AND vmid = ?',
                    (CHANGED_HANDS, 'cluster_1', 200))
    db.conn.commit()
    seed.vm_acl('cluster_1', 200, ['acme'])
    invalidate_vm_acls_cache()


def _listed(client, path=f'{VM}/backups'):
    r = client.get(path)
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    return [row['volid'] for row in r.get_json() if 'backup/' in row.get('volid', '')]


def _refused(r, why=DENIED):
    assert r.status_code == 403, r.get_data(as_text=True)[:200]
    assert why in r.get_json()['error']


def _asked(api, volid, **kw):
    user = {'username': 'acme', 'role': 'user', 'tenant_id': 'acme', 'permissions': PERMS}
    with api.app.test_request_context('/'):
        return helpers.backup_of_earlier_guest('cluster_1', user, volid, **kw)


# -- the moment the number became free ----------------------------------------------------

def test_removing_a_guest_notes_when_its_vmid_was_given_up(db):
    assert db.vmid_vacated_at('cluster_1', 200) == 0
    assert db.purge_vm_grants('cluster_1', 200) == {'vm_acls': 0, 'scheduled_actions': 0, 'favorites': 0}
    assert db.vmid_vacated_at('cluster_1', 200) > 0
    assert db.vmid_vacated_at('cluster_2', 200) == 0 and db.vmid_vacated_at('cluster_1', 201) == 0


def test_a_standby_knows_it_too():
    assert 'vmid_vacated' in ha.SYNC_TABLES


# -- what the previous guest left, seen by the customer who holds today's guest -----------

def test_they_are_not_listed(acme, changed_hands):
    assert _listed(acme) == [AFTER]
    assert _listed(acme, f'{C}/nodes/n1/storage/pbs/content') == [AFTER]


def test_their_files_are_not_opened(acme, cluster, changed_hands):
    _refused(acme.get(f'{VM}/backups/files', query_string={'volid': BEFORE}))
    assert acme.get(f'{VM}/backups/files', query_string={'volid': AFTER}).status_code == 200


def test_they_are_not_restored(acme, cluster, changed_hands):
    _refused(acme.post(f'{VM}/backups/restore', json={'volid': BEFORE}))
    _refused(acme.post(f'{VM}/backups/restore', json={'volid': BEFORE, 'target_vmid': 9000}))
    _refused(acme.post(f'{C}/backup-restore', json={
        'volid': BEFORE, 'target_node': 'n1', 'target_vmid': 200, 'mode': 'overwrite'}))
    _refused(acme.post(f'{C}/backup-verify', json={'node': 'n1', 'vmid': 200, 'backup_volid': BEFORE}),
             'backup_volid does not belong to the given VM')
    assert not cluster._create_session.return_value.post.called and not cluster._api_post.called


def test_they_are_not_deleted(acme, cluster, changed_hands):
    _refused(acme.delete(f'{VM}/backups/{BEFORE}'))
    _refused(acme.delete(f'{C}/datastores/pbs/content/{BEFORE}'), 'Access denied to this volume')
    assert not cluster._create_session.return_value.delete.called


def test_the_guest_of_today_keeps_its_own(acme, cluster, changed_hands):
    r = acme.post(f'{VM}/backups/restore', json={'volid': AFTER})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert acme.delete(f'{VM}/backups/{AFTER}').status_code == 200


def test_a_number_that_never_changed_hands_keeps_all_of_its_backups(acme, cluster):
    assert sorted(_listed(acme)) == sorted([BEFORE, AFTER])
    assert acme.get(f'{VM}/backups/files', query_string={'volid': BEFORE}).status_code == 200


# -- callers the question is not put to ---------------------------------------------------

def test_an_admin_reaches_them(api, seed, cluster, changed_hands):
    admin = api.as_user(seed.user('root-admin', role='admin'))
    assert sorted(_listed(admin)) == sorted([BEFORE, AFTER])
    assert admin.get(f'{VM}/backups/files', query_string={'volid': BEFORE}).status_code == 200


def test_an_operator_of_the_whole_cluster_reaches_them(api, seed, cluster, changed_hands):
    operator = api.as_user(seed.user('olga', role='user', tenant_id='hoster', permissions=PERMS))
    assert sorted(_listed(operator)) == sorted([BEFORE, AFTER])
    assert operator.get(f'{VM}/backups/files', query_string={'volid': BEFORE}).status_code == 200


# -- a guest gone in Proxmox VE directly: the guest list read notes it ----------------------

def test_a_number_the_guest_list_saw_freed_cuts_off_the_same(acme, db, cluster):
    db.note_vmid_vacated('cluster_1', 200, at=CHANGED_HANDS)
    assert _listed(acme) == [AFTER]
    _refused(acme.get(f'{VM}/backups/files', query_string={'volid': BEFORE}))
    _refused(acme.post(f'{VM}/backups/restore', json={'volid': BEFORE}))


def test_a_state_that_cannot_be_read_is_a_refusal(api, acme, cluster, monkeypatch):
    import pegaprox.core.db as dbmod

    def broken(self, cluster_id, vmid):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(dbmod.PegaProxDB, 'vmid_vacated_at', broken)
    assert _asked(api, AFTER)
    assert _listed(acme) == []


# -- Proxmox VE's own identity check ------------------------------------------------------

def test_a_confined_caller_does_not_lift_the_identity_check(acme, cluster, changed_hands):
    cluster.get_node_pve_version.return_value = (9, 3, 1)
    r = acme.post(f'{VM}/backups/restore', json={'volid': AFTER, 'allow_identity_mismatch': True})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    sent = cluster._create_session.return_value.post.call_args.kwargs['data']
    assert 'allow-identity-mismatch' not in sent and sent['force'] == 1
    assert 'confined' in r.get_json()['identity_warning']


def test_an_operator_of_the_whole_cluster_still_lifts_it(api, seed, cluster, changed_hands):
    cluster.get_node_pve_version.return_value = (9, 3, 1)
    operator = api.as_user(seed.user('olga', role='user', tenant_id='hoster', permissions=PERMS))
    r = operator.post(f'{VM}/backups/restore', json={'volid': BEFORE, 'allow_identity_mismatch': True})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert cluster._create_session.return_value.post.call_args.kwargs['data']['allow-identity-mismatch'] == 1


def test_a_batch_does_not_restore_them_either(api, seed, cluster, changed_hands):
    from pegaprox.core import batch_restore as batch
    seed.user('acme', role='user', tenant_id='acme', permissions=PERMS)
    run = batch.BatchRun('cluster_1', 'lab', 'acme', {}, '127.0.0.1', 'pbs', 'overwrite', 'n1', '',
                         'sequential', 1, [], allow_identity_mismatch=True)
    with api.app.test_request_context('/'):
        assert batch._may(run, {'vmid': 200, 'type': 'qemu', 'volid': BEFORE, 'target_vmid': 200}) == DENIED
        assert batch._may(run, {'vmid': 200, 'type': 'qemu', 'volid': AFTER, 'target_vmid': 200}) == ''
        assert 'confined' in batch.identity_override_refused(run._authz, 'cluster_1')


# -- vzdump files: the name carries the node's local time, the node's listing the epoch ---

def test_a_vzdump_file_is_asked_by_the_time_its_node_lists(api, acme, cluster, changed_hands):
    # this node runs nine hours ahead of us, so its name alone dates the file after the change
    late_name = 'local:backup/vzdump-qemu-200-2026_06_01-05_00_00.vma.zst'
    cluster.listed = _rows([FILE_BEFORE, FILE_AFTER, late_name], {late_name: CHANGED_HANDS - 4 * 3600})
    assert _asked(api, FILE_BEFORE) and not _asked(api, FILE_AFTER)
    assert _asked(api, late_name)
    # a time that came with a listing is used before the node is asked; a file the node
    # does not list has no time at all
    assert not _asked(api, late_name, taken=CHANGED_HANDS + 60)
    assert _asked(api, 'local:backup/vzdump-qemu-200-2026_09_02-00_00_00.vma.zst')
    assert _listed(acme) == [FILE_AFTER]


# -- and the same backups by way of the backup server's own routes ------------------------

@pytest.fixture
def pbs(cluster):
    snaps = [{'backup-type': 'vm', 'backup-id': '200', 'backup-time': backup_time(v), 'files': []}
             for v in (BEFORE, AFTER)]
    m = MagicMock()
    m.linked_clusters = ['cluster_1']
    m.get_snapshots.return_value = {'data': snaps}
    m.get_groups.return_value = {'data': [
        {'backup-type': 'vm', 'backup-id': '200', 'last-backup': backup_time(AFTER), 'backup-count': 2}]}
    m.browse_catalog.return_value = {'data': [{'text': 'root.pxar.didx'}]}
    ppglobals.pbs_managers['pbs_1'] = m
    return m


def test_the_pbs_routes_ask_the_same(api, seed, pbs, changed_hands):
    # a backup server is only reached through a cluster of the caller's own tenant, so this
    # is the hoster's customer desk, confined to today's VM 200 by a VM ACL
    from pegaprox.utils.rbac import invalidate_vm_acls_cache
    seed.vm_acl('cluster_1', 200, ['acme', 'desk'])
    invalidate_vm_acls_cache()
    desk = api.as_user(seed.user('desk', role='user', tenant_id='hoster', permissions=PERMS))
    store = '/api/pbs/pbs_1/datastores/store1'
    r = desk.get(f'{store}/snapshots')
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert [s['backup-time'] for s in r.get_json()] == [backup_time(AFTER)]
    assert len(desk.get(f'{store}/groups').get_json()) == 1

    def catalog(volid):
        return desk.get(f'{store}/catalog', query_string={
            'backup-type': 'vm', 'backup-id': '200', 'backup-time': str(backup_time(volid))})

    assert catalog(BEFORE).status_code == 403 and not pbs.browse_catalog.called
    assert catalog(AFTER).status_code == 200
    r = desk.delete(f'{store}/snapshots', json={
        'backup_type': 'vm', 'backup_id': '200', 'backup_time': backup_time(BEFORE)})
    assert r.status_code == 403 and not pbs.delete_snapshot.called

    # a backup group without a single backup of today's guest is the former guest's
    pbs.get_groups.return_value['data'][0]['last-backup'] = backup_time(BEFORE)
    assert desk.get(f'{store}/groups').get_json() == []

    # the notes of the whole group hold the former guest's too
    for call in (lambda: desk.get(f'{store}/group-notes', query_string={'backup-type': 'vm', 'backup-id': '200'}),
                 lambda: desk.put(f'{store}/group-notes', json={'backup-type': 'vm', 'backup-id': '200',
                                                                 'notes': 'mine'})):
        r = call()
        assert r.status_code == 403 and 'permission for this backup' in r.get_json()['error'], r.get_data(as_text=True)
    assert not pbs.set_group_notes.called
    # who reaches the whole cluster reads and writes them as before
    pbs.get_group_notes.return_value = {'data': 'notes'}
    pbs.set_group_notes.return_value = {'data': None}
    olga = api.as_user(seed.user('olga', role='user', tenant_id='hoster', permissions=PERMS))
    assert olga.get(f'{store}/group-notes', query_string={'backup-type': 'vm', 'backup-id': '200'}).status_code == 200
