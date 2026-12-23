"""A CD-ROM change and an accepted remote migration write an audit entry.

Both change a guest, and neither said so in the audit log: the CD-ROM route broadcast the
new config, the remote migration registered who owns its task, and that was all. They write
an entry with the acting user and the source address now; the migration as asked for, since
its task decides how it ends, and with the host of the target only: the endpoint carries
the API token of the target cluster.

MK Dec 2026
"""
import pytest

CL = 'cluster_1'
SECRET = '9b1e0c55-0000-4000-8000-00000000beef'


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


@pytest.fixture
def mgr(api):
    m = api.make_fake_manager(CL)
    m.is_connected = True
    m.config.name = 'lab'
    m.set_cdrom.return_value = {'success': True, 'message': 'done'}
    m.get_vm_config.return_value = {'success': False}
    m.remote_migrate_vm.return_value = {'success': True, 'task': 'UPID:pve1:1:0:0:qmigrate:100:root@pam:'}
    api.set_manager(CL, m)
    return m


def _audit(db, action):
    return [dict(r) for r in db.query('SELECT user, action, details, ip_address FROM audit_log '
                                      'WHERE action = ?', (action,))]


def test_a_cdrom_change_is_audited(admin, mgr, db):
    r = admin.put(f'/api/clusters/{CL}/vms/pve1/qemu/100/cdrom', json={'iso': 'local:iso/debian.iso'})
    assert r.status_code == 200, r.get_data(as_text=True)
    r = admin.put(f'/api/clusters/{CL}/vms/pve1/qemu/100/cdrom', json={'iso': None})
    assert r.status_code == 200
    rows = _audit(db, 'vm.cdrom_changed')
    assert [row['details'] for row in rows] == ['QEMU 100 - ide2: local:iso/debian.iso inserted [lab]',
                                                'QEMU 100 - ide2: ejected [lab]']
    assert all(row['user'] == 'root' and row['ip_address'] for row in rows)


def test_a_refused_cdrom_change_is_not_audited(admin, mgr, db):
    mgr.set_cdrom.return_value = {'success': False, 'error': 'no'}
    admin.put(f'/api/clusters/{CL}/vms/pve1/qemu/100/cdrom', json={'iso': 'local:iso/debian.iso'})
    assert _audit(db, 'vm.cdrom_changed') == []


def test_a_remote_migration_is_audited_as_requested_without_the_token(admin, mgr, db):
    endpoint = f'apitoken=PVEAPIToken=root@pam!mig={SECRET},host=pve.other.example,fingerprint=AA:BB'
    r = admin.post(f'/api/clusters/{CL}/vms/pve1/qemu/100/remote-migrate',
                   json={'target_endpoint': endpoint, 'target_storage': 'local', 'target_bridge': 'vmbr0',
                         'online': False, 'delete_source': False})
    assert r.status_code == 200, r.get_data(as_text=True)
    [row] = _audit(db, 'vm.remote_migrate_requested')
    assert row['user'] == 'root' and row['ip_address']
    assert 'pve.other.example' in row['details'] and 'requested' in row['details']
    assert 'source kept' in row['details'] and 'UPID:pve1' in row['details']
    assert SECRET not in row['details'] and 'apitoken' not in row['details']
