"""A task of no one guest is not cancelled by a caller held to some guests of the cluster.

DELETE /api/clusters/<id>/nodes/<node>/tasks/<upid> checked vm.stop on the task's guest
when the task named one (field 6 of a Proxmox VE task id, the vmid an XCP-ng task is
tracked with) and nothing at all when it did not. A backup of several guests, an apt
refresh, a disk image delete or a download went to stop_task, which cancels with the
cluster's own credentials, for an account of role user with one VM ACL row in the cluster,
of another tenant even. The log and the status of the same task refused it. Such a task
is for callers that are not confined in the cluster now (require_unconfined). MK Jan 2027
"""
import pytest

from test_incus_tasks_routes import cluster, fake  # noqa: F401

BASE = '/api/clusters/cluster_1/nodes/pve1/tasks/'
NO_GUEST = ('UPID:pve1:00001:00002:00003:vzdump::root@pam:',
            'UPID:pve1:00001:00002:00003:aptupdate::root@pam:',
            'UPID:pve1:00001:00002:00003:imgdel:vm-200-disk-0@local:root@pam:',
            'UPID:pve1:00001:00002:00003:download:debian-12.iso:root@pam:')


def _carol(seed):
    """role user in a tenant that owns another cluster, reaching cluster_1 through one VM
    ACL row on guest 100 that gives vm.view and vm.stop."""
    seed.tenant('tenant_iso', clusters=['cluster_other'])
    seed.user('carol', role='user', tenant_id='tenant_iso', permissions=['vm.stop', 'node.view'])
    seed.vm_acl('cluster_1', 100, users=['carol'], inherit_role=False, permissions=['vm.view', 'vm.stop'])
    return {'username': 'carol', 'role': 'user'}


def test_a_confined_caller_cancels_no_task_of_no_guest(api, seed):
    pve = api.set_manager('cluster_1', api.make_fake_manager(stop_task=True))
    pve._active_tasks = {}
    carol = api.as_user(_carol(seed))
    for upid in NO_GUEST:
        r = carol.delete(BASE + upid)
        assert r.status_code == 403, (upid, r.get_data(as_text=True))
        assert 'whole cluster' in r.get_json()['error']
        # the same answer as its log
        assert carol.get(BASE + upid + '/log').status_code == 403
    assert not pve.stop_task.called


def test_the_task_of_its_own_guest_still_cancels(api, seed):
    pve = api.set_manager('cluster_1', api.make_fake_manager(stop_task=True))
    pve._active_tasks = {}
    carol = api.as_user(_carol(seed))
    own = 'UPID:pve1:00001:00002:00003:qmshutdown:100:root@pam:'
    assert carol.delete(BASE + own).status_code == 200
    assert pve.stop_task.call_args[0] == ('pve1', own)
    assert carol.delete(BASE + 'UPID:pve1:00001:00002:00003:qmshutdown:200:root@pam:').status_code == 403


def test_an_xcpng_task_without_a_guest_is_refused_too(api, seed):
    carol = api.as_user(_carol(seed))
    xen = api.make_fake_manager(cluster_type='xcpng', stop_task=True)
    xen._active_tasks = {'a1b2c3d4': {'vmid': None}, 'e5f6a7b8': {'vmid': 100}}
    api.set_manager('cluster_1', xen)
    tasks = '/api/clusters/cluster_1/nodes/h1/tasks/'
    # tracked with no vmid, and not tracked at all
    assert carol.delete(tasks + 'a1b2c3d4').status_code == 403
    assert carol.delete(tasks + 'f0f0f0f0').status_code == 403
    assert not xen.stop_task.called
    assert carol.delete(tasks + 'e5f6a7b8').status_code == 200


def test_a_cluster_wide_operator_still_cancels_the_backup_of_all_guests(api, seed):
    """An account of the tenant that owns the cluster, with no ACL row or pool grant there."""
    seed.tenant('tenant_own', clusters=['cluster_1'])
    seed.user('oscar', role='user', tenant_id='tenant_own', permissions=['vm.stop'])
    pve = api.set_manager('cluster_1', api.make_fake_manager(stop_task=True))
    pve._active_tasks = {}
    r = api.as_user({'username': 'oscar', 'role': 'user'}).delete(BASE + NO_GUEST[0])
    assert r.status_code == 200, r.get_data(as_text=True)
    assert pve.stop_task.call_args[0] == ('pve1', NO_GUEST[0])


def test_the_task_id_is_not_kept_in_the_latency_samples(api):
    """GET .../api-latency lists the slowest paths: a task id there is a handle to it."""
    from pegaprox.core.manager import PegaProxManager
    m = PegaProxManager.__new__(PegaProxManager)
    m._api_latency = None
    m._record_api_sample('GET', 'https://10.0.0.1:8006/api2/json/nodes/pve1/tasks/'
                                + NO_GUEST[0] + '/status', 900, 200)
    assert [s['endpoint'] for s in m._api_latency] == ['/nodes/{name}/tasks/{upid}/status']


@pytest.fixture
def incus(cluster, fake):  # noqa: F811
    api, admin, mgr = cluster
    return api, admin, mgr, fake


def test_a_confined_starter_still_cancels_its_own_incus_create(incus, seed):
    """A create of ours has no vmid while it runs: its starter cancels it, confined or not
    (the create wizard of a tenant in its granted project)."""
    from test_incus_cancel_a_task_of_no_vmid_yet import _cancels, _ours
    from test_incus_tasks_routes import CID, _ok
    api, _admin, mgr, fake = incus
    seed.user('tina', role='user')
    seed.vm_acl(CID, 100, ['tina'])
    tina = api.as_user(seed.db.get_user('tina') | {'username': 'tina'})
    hers = _ours(mgr, fake, 'tina', description='Creating instance', action='create')
    assert _ok(tina.delete(f'/api/clusters/{CID}/nodes/incus1/tasks/{hers}'))['success'] is True
    assert _cancels(fake, hers) == 1
