"""A new Incus guest against the tenant quota and its vmid (#542, phase 2 review): the create
counts what the guest gets, its profiles' limits where the body leaves them out; its quota
hold lasts from the task until the guest list counts the guest, not only while the task
runs; a body Incus would not take (a profile that is no name, a number past what a float
holds) is a 400 and no server error; and a create whose guest could not be read when it
ended gets its vmid at a later pass, without the create being sent again.

On the protocol fake seeded as the lab. MK Dec 2026
"""
import pytest

from _incus_env import wait_for
from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import IncusError, instance_path
from pegaprox.utils import rbac
from test_ha_api import _admin
from test_incus_create_guest import ADMIN, CID, _ended, _posts, _task, env, fake, mgr  # noqa: F401


def _quota(db, **quota):
    db.save_tenant('acme', dict({'name': 'acme', 'clusters': [CID], 'quota_enforcement': 'block'}, **quota))
    rbac.invalidate_tenants_cache()


def _usage():
    return rbac.check_tenant_quota('acme', add_vms=0, force=True)['usage']


def _room(db, dim, field, room):
    """A quota on `field` that leaves `room` of `dim` above what the tenant's cluster counts."""
    _quota(db)
    _quota(db, **{field: _usage()[dim] + room})


def _holds():
    return [h for h in rbac._quota_holds.values() if h['tenant'] == 'acme']


@pytest.fixture(autouse=True)
def _no_holds_left():
    yield
    for tok in [t for t, h in rbac._quota_holds.items() if h['tenant'] == 'acme']:
        rbac.quota_release(tok)


def test_a_new_guest_counts_from_its_task_until_the_list_shows_it(env, seed, db, fake, monkeypatch):
    api, m = env
    _room(db, 'vms', 'quota_max_vms', 1)
    tina = _admin(api, seed, 'tina', tenant_id='acme')
    url = f'/api/clusters/{CID}/nodes/incus-1/lxc'
    # no instance pass meanwhile: the list does not show the new guest yet
    frozen, real = [True], m._refresh_instances
    monkeypatch.setattr(m, '_refresh_instances', lambda client: None if frozen[0] else real(client))
    r = tina.post(url, json={'name': 'ct9', 'image': 'debian/13', 'cores': 1, 'memory': 256})
    assert r.status_code == 200, r.data
    task = r.get_json()['task']
    assert _ended(m, task) and _task(m, task)['status'] == 'OK' and _task(m, task)['vmid'] is not None
    assert ('default', 'ct9') in fake.instances and ('default', 'ct9') not in m._cache['guest_keys']
    # the task ended, the hold of ct9 still counts it
    r = tina.post(url, json={'name': 'ct8', 'image': 'debian/13', 'cores': 1, 'memory': 256})
    assert r.status_code == 403 and r.get_json()['quota']['violations'] == ['vms'], r.data
    assert ('default', 'ct8') not in fake.instances
    # once the list shows it, it counts from there: once, and the hold is gone
    frozen[0] = False
    assert m.refresh_cache(force=True) and ('default', 'ct9') in m._cache['guest_keys']
    with rbac.quota_tenant_lock('acme'):
        chk = rbac.check_tenant_quota('acme', add_vms=0)
    assert 'pending' not in chk and _holds() == [], chk


def test_a_failed_create_lets_its_hold_go(env, seed, db, fake):
    api, m = env
    _room(db, 'vms', 'quota_max_vms', 1)
    tina = _admin(api, seed, 'tina', tenant_id='acme')
    fake.fail_next_create('Failed creating instance from image: no space left')
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-1/lxc', json={'name': 'ct9', 'image': 'debian/13'})
    assert r.status_code == 200, r.data
    assert _ended(m, r.get_json()['task']) and _task(m, r.get_json()['task'])['status'] == 'failed'
    r = tina.post(f'/api/clusters/{CID}/nodes/incus-1/lxc', json={'name': 'ct8', 'image': 'debian/13'})
    assert r.status_code == 200, r.data


def test_a_create_counts_what_its_profiles_give(env, seed, db, fake):
    api, m = env
    root = {'path': '/', 'pool': 'local', 'type': 'disk', 'size': '16GiB'}
    fake.add_profile('default', config={'limits.cpu': '8', 'limits.memory': '4GiB'},
                     devices={'root': root, 'eth0': {'name': 'eth0', 'network': 'incusbr0', 'type': 'nic'}})
    assert m.refresh_cache(force=True)
    assert m.create_footprint('incus-1', {'name': 'ct9', 'image': 'debian/13'}, 'container') == (8, 4.0, 16.0)
    # what the body says goes before the profile
    assert m.create_footprint('incus-1', {'name': 'ct9', 'image': 'debian/13', 'cores': 2, 'memory': 512,
                                          'disk_size': 4}, 'container') == (2, 0.5, 4.0)
    _room(db, 'cores', 'quota_max_cores', 4)
    tina = _admin(api, seed, 'tina', tenant_id='acme')
    url = f'/api/clusters/{CID}/nodes/incus-1/lxc'
    fake.clear_calls()
    r = tina.post(url, json={'name': 'ct9', 'image': 'debian/13'})
    assert r.status_code == 403 and r.get_json()['quota']['violations'] == ['cores'], r.data
    assert _posts(fake) == []
    r = tina.post(url, json={'name': 'ct9', 'image': 'debian/13', 'cores': 2})
    assert r.status_code == 200, r.data


def test_profiles_that_cannot_be_read_count_the_body(mgr, fake):
    fake.fail('/1.0/profiles/default', status=500, times=None)
    assert mgr.create_footprint('incus-1', {'name': 'ct9', 'image': 'debian/13', 'cores': 2}, 'container') is None


def test_a_number_past_a_float_is_a_400(env, seed):
    api, _m = env
    admin = _admin(api, seed)
    for field in ('cores', 'memory', 'disk_size'):
        r = admin.post(f'/api/clusters/{CID}/nodes/incus-1/lxc',
                       json={'name': 'ct9', 'image': 'debian/13', field: 10 ** 400})
        assert r.status_code == 400 and r.get_json().get('field') == field, (field, r.status_code, r.data)


def test_a_profile_that_is_no_name_is_a_400(mgr, fake):
    fake.clear_calls()
    for profiles in ([{}], [['default']], ['default', {}]):
        got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13', 'profiles': profiles},
                                   caller=ADMIN)
        assert (got['success'], got['http_status'], got['code'], got['field']) == \
            (False, 400, pol.BAD_REQUEST, 'profiles'), got
    assert _posts(fake) == []


def test_a_new_guest_not_read_when_its_task_ended_gets_its_vmid_later(mgr, fake, db, monkeypatch):
    fake.plan_operation(hold=True)
    got = mgr.create_container('incus-1', {'name': 'ct9', 'image': 'debian/13'}, caller=ADMIN)
    assert got['success'], got
    client, real = mgr._client, mgr._client.get
    broke = []

    def get(path, **kw):
        if path == instance_path('ct9') and not broke:
            broke.append(path)
            raise IncusError('The connection to Incus broke', code='INCUS_UNREACHABLE')
        return real(path, **kw)
    monkeypatch.setattr(client, 'get', get)
    fake.finish_operation(got['task'])
    assert _ended(mgr, got['task'])
    task = _task(mgr, got['task'])
    assert broke and task['status'] == 'OK' and task['vmid'] is None, task
    fake.clear_calls()
    mgr._refresh_operations(client)
    uid = fake.instance('ct9')['config']['volatile.uuid']
    assert _task(mgr, got['task'])['vmid'] == db.incus_get_vmid(CID, uid, 'default', 'ct9', 'container',
                                                                 create=False) is not None
    # looked up, never sent again
    assert _posts(fake) == []
    assert wait_for(lambda: mgr._lc_claims() == {})
