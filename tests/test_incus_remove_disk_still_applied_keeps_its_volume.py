"""remove_disk with delete_data while Incus is still applying the detach (its PUT outlived
CONFIG_WAIT and is answered as a task): the volume is still in use then, nothing follows the
task to delete it later, so it stays. The answer and the audit line say so (volume_deleted
False, "was not deleted", "(data kept)") instead of naming it deleted. Where the detach is
done, the volume goes as before.

On the protocol fake. MK Dec 2026 (#542, phase 2)
"""
import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from pegaprox.core import incus_config
from test_incus_devices_write import CID, USER, _devices, _vmid, _volume, fake, mgr  # noqa: F401


def _volume_deletes(fake):
    return [c for c in fake.calls if c.method == 'DELETE' and c.path.startswith('/1.0/storage-pools/')]


def test_a_detach_still_applied_keeps_the_volume_and_says_so(mgr, fake, monkeypatch):
    monkeypatch.setattr(incus_config, 'CONFIG_WAIT', 0.3)
    vmid = _vmid(mgr, 'web1')
    fake.plan_operation(hold=True)
    fake.clear_calls()
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'data', True, caller=USER)
    assert got['success'] and got['task'], got
    assert got['volume_deleted'] is False and 'local/data1 was not deleted' in got['message'], got
    assert _volume(fake, 'data1') is not None and _volume_deletes(fake) == []
    fake.finish_operation(got['task'])
    # done in time: the volume goes with the disk
    assert mgr.add_disk('incus1', vmid, 'lxc', {'storage': 'local', 'volume': 'data2', 'name': 'two'},
                        caller=USER)['success']
    got = mgr.remove_disk('incus1', vmid, 'lxc', 'two', True, caller=USER)
    assert got['success'] and got['volume_deleted'] is True and not got.get('task'), got
    assert _volume(fake, 'data2') is None


@pytest.fixture
def env(api, db, fake):
    from pegaprox.core.config import save_config
    store(db, CID, fake, trusted_identity(fake))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    api.set_manager(CID, m)
    save_config()
    yield api, m
    stop_incus_managers(ppglobals.cluster_managers)


def test_the_audit_names_the_volume_deleted_only_where_it_went(env, seed, db, fake, monkeypatch):
    from test_ha_api import _admin
    api, m = env
    monkeypatch.setattr(incus_config, 'CONFIG_WAIT', 0.3)
    admin = _admin(api, seed)
    vmid = _vmid(m, 'web1')
    fake.plan_operation(hold=True)
    r = admin.delete(f'/api/clusters/{CID}/vms/incus1/lxc/{vmid}/disks/data?delete_data=true')
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['volume_deleted'] is False and body['task'] and 'was not deleted' in body['message'], body
    rows = db.get_audit_log(limit=5, action='vm.disk_removed')
    assert rows and '(data kept)' in rows[0]['details'] and 'data deleted' not in rows[0]['details'], rows
    fake.finish_operation(body['task'])
