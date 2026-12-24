"""The disk writes of a node and the XCP-ng SR create leave an audit entry.

Creating an LVM group, a thin pool, a ZFS pool or a directory, initializing GPT and wiping a
disk all run with storage.config and wrote nothing to the audit log, though four of them
also add a storage entry to the whole cluster by default and the wipe destroys what is on
the disk. The SR create on XCP-ng was the same.

The entry names node, disk and name and says whether a cluster storage entry was added.
The wipe is written as a warning: its action name has no delete in it, so the severity
worked out from the name would be info. A refused request writes nothing. MK Dec 2026
"""
import pytest

CID = 'c1'
NODE = 'pve1'
BASE = f'/api/clusters/{CID}/nodes/{NODE}'

# path, manager method, body, action, details (before the cluster suffix), severity
DISK_CASES = [
    ('disks/lvm', 'create_node_lvm', {'device': '/dev/sdb', 'name': 'vg1'},
     'disk.lvm_created', 'Created LVM volume group vg1 on /dev/sdb on node pve1, added as cluster storage', 'info'),
    ('disks/lvmthin', 'create_node_lvmthin', {'device': '/dev/sdc', 'name': 'thin1', 'add_storage': False},
     'disk.lvmthin_created', 'Created LVM-Thin pool thin1 on /dev/sdc on node pve1, not added as cluster storage',
     'info'),
    ('disks/zfs', 'create_node_zfs', {'name': 'tank', 'devices': ['/dev/sdd', '/dev/sde'], 'raidlevel': 'mirror'},
     'disk.zfs_created', 'Created ZFS pool tank (mirror) on /dev/sdd, /dev/sde on node pve1, added as cluster storage',
     'info'),
    ('disks/directory', 'create_node_directory', {'device': '/dev/sdf', 'name': 'dir1', 'filesystem': 'xfs'},
     'disk.directory_created', 'Created xfs directory dir1 on /dev/sdf on node pve1, added as cluster storage', 'info'),
    ('disks/initgpt', 'init_disk_gpt', {'disk': '/dev/sdg'},
     'disk.gpt_initialized', 'Initialized GPT on /dev/sdg on node pve1', 'info'),
    ('disks/wipe', 'wipe_disk', {'disk': '/dev/sdh', 'confirm_name': '/dev/sdh'},
     'disk.wiped', 'Wiped disk /dev/sdh on node pve1', 'warning'),
]
DISK_IDS = [c[0].split('/')[-1] for c in DISK_CASES]

# what the route refuses before the manager is asked, per path
DISK_REFUSED = {
    'disks/lvm': {'device': '/dev/sdb'},
    'disks/lvmthin': {'name': 'thin1'},
    'disks/zfs': {'name': 'tank', 'devices': []},
    'disks/directory': {'device': '/dev/sdf'},
    'disks/initgpt': {},
    'disks/wipe': {'disk': '/dev/sdh', 'confirm_name': '/dev/sdx'},
}

SR_CASES = [
    ('nfs', 'create_sr_nfs', {'server': '192.0.2.20', 'path': '/export/vm'}, 'from 192.0.2.20:/export/vm'),
    ('iscsi', 'create_sr_iscsi', {'target': '192.0.2.30', 'iqn': 'iqn.2026-12.org.example:t1', 'scsi_id': '36001',
                                  'chap_user': 'chapadmin', 'chap_pass': 'S3cret-chap'},
     'from iqn.2026-12.org.example:t1 on 192.0.2.30'),
    ('lvm', 'create_sr_lvm', {'device': '/dev/sdb'}, 'from /dev/sdb'),
    ('ext', 'create_sr_ext', {'device': '/dev/sdc'}, 'from /dev/sdc'),
]
SR_IDS = [c[0] for c in SR_CASES]


def _audit(db):
    return [dict(r) for r in db.conn.execute(
        "SELECT user, action, details, cluster, cluster_id, severity FROM audit_log "
        "WHERE action LIKE 'disk.%' OR action LIKE 'storage.%' ORDER BY id")]


def _admin(api, seed, cluster_type='proxmox', **returns):
    m = api.make_fake_manager(CID, cluster_type=cluster_type, **returns)
    m.is_connected = True
    m.config.name = 'lab'
    api.set_manager(CID, m)
    return m, api.as_user(seed.user('storeadmin', role='admin'))


@pytest.mark.parametrize('path,method,body,action,text,severity', DISK_CASES, ids=DISK_IDS)
def test_a_disk_write_that_went_through_is_audited(api, seed, db, path, method, body, action, text, severity):
    m, c = _admin(api, seed, **{method: {'success': True, 'task': 'UPID:pve1:0001:disk'}})
    r = c.post(f'{BASE}/{path}', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert getattr(m, method).call_count == 1
    row, = _audit(db)
    assert row == {'user': 'storeadmin', 'action': action, 'details': f'{text} [lab]',
                   'cluster': 'lab', 'cluster_id': CID, 'severity': severity}


@pytest.mark.parametrize('path,method,body,action,text,severity', DISK_CASES, ids=DISK_IDS)
def test_a_disk_write_proxmox_refused_leaves_no_entry(api, seed, db, path, method, body, action, text, severity):
    m, c = _admin(api, seed, **{method: {'success': False, 'error': 'disk is in use'}})
    r = c.post(f'{BASE}/{path}', json=body)
    assert r.status_code == 500, r.get_data(as_text=True)[:300]
    assert getattr(m, method).call_count == 1
    assert _audit(db) == []


@pytest.mark.parametrize('path,method,body,action,text,severity', DISK_CASES, ids=DISK_IDS)
def test_a_disk_write_refused_by_the_route_leaves_no_entry(api, seed, db, path, method, body, action, text,
                                                           severity):
    m, c = _admin(api, seed, **{method: {'success': True, 'task': 'UPID:pve1:0001:disk'}})
    r = c.post(f'{BASE}/{path}', json=DISK_REFUSED[path])
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    getattr(m, method).assert_not_called()
    assert _audit(db) == []


@pytest.mark.parametrize('path,method,body,action,text,severity', DISK_CASES, ids=DISK_IDS)
def test_a_disk_write_without_the_permission_leaves_no_entry(api, seed, db, path, method, body, action, text,
                                                             severity):
    m = api.make_fake_manager(CID, **{method: {'success': True, 'task': 'UPID:pve1:0001:disk'}})
    m.config.name = 'lab'
    api.set_manager(CID, m)
    seed.tenant('t1', clusters=[CID])
    c = api.as_user(seed.user('looker', role='viewer', tenant_id='t1'))
    r = c.post(f'{BASE}/{path}', json=body)
    assert r.status_code == 403, r.get_data(as_text=True)[:300]
    getattr(m, method).assert_not_called()
    assert _audit(db) == []


@pytest.mark.parametrize('sr_type,method,fields,source', SR_CASES, ids=SR_IDS)
def test_an_sr_create_that_went_through_is_audited(api, seed, db, sr_type, method, fields, source):
    m, c = _admin(api, seed, cluster_type='xcpng', **{method: {'success': True, 'uuid': 'sr-uuid-1'}})
    r = c.post(f'{BASE}/sr/create', json={'type': sr_type, 'name': f'{sr_type}1', **fields})
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert getattr(m, method).call_count == 1
    row, = _audit(db)
    assert row == {'user': 'storeadmin', 'action': 'storage.sr_created',
                   'details': f"Created {sr_type} SR '{sr_type}1' {source} on node pve1 [lab]",
                   'cluster': 'lab', 'cluster_id': CID, 'severity': 'info'}
    # the CHAP login goes to XCP-ng, not into the audit log
    assert 'chapadmin' not in row['details'] and 'S3cret' not in row['details']


@pytest.mark.parametrize('sr_type,method,fields,source', SR_CASES, ids=SR_IDS)
def test_an_sr_create_xcpng_refused_leaves_no_entry(api, seed, db, sr_type, method, fields, source):
    m, c = _admin(api, seed, cluster_type='xcpng', **{method: {'success': False, 'error': 'SR_BACKEND_FAILURE'}})
    r = c.post(f'{BASE}/sr/create', json={'type': sr_type, 'name': f'{sr_type}1', **fields})
    assert r.status_code == 500, r.get_data(as_text=True)[:300]
    assert getattr(m, method).call_count == 1
    assert _audit(db) == []


@pytest.mark.parametrize('body', [
    {'type': 'nfs', 'server': '192.0.2.20', 'path': '/export/vm'},        # no name
    {'type': 'nfs', 'name': 'nfs1', 'server': '192.0.2.20'},              # no path
    {'type': 'gluster', 'name': 'g1'},                                    # unknown type
], ids=['no-name', 'no-path', 'unknown-type'])
def test_an_sr_create_refused_by_the_route_leaves_no_entry(api, seed, db, body):
    m, c = _admin(api, seed, cluster_type='xcpng', create_sr_nfs={'success': True, 'uuid': 'sr-uuid-1'})
    r = c.post(f'{BASE}/sr/create', json=body)
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    m.create_sr_nfs.assert_not_called()
    assert _audit(db) == []


def test_an_sr_create_on_a_proxmox_cluster_leaves_no_entry(api, seed, db):
    m, c = _admin(api, seed, create_sr_nfs={'success': True, 'uuid': 'sr-uuid-1'})
    r = c.post(f'{BASE}/sr/create', json={'type': 'nfs', 'name': 'nfs1', 'server': '192.0.2.20',
                                          'path': '/export/vm'})
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    m.create_sr_nfs.assert_not_called()
    assert _audit(db) == []
