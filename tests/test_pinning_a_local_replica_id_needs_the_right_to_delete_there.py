"""A replication job inside one cluster with a target ID deletes the guest it finds on that ID
at each run, once the name or the job's tag says it is the job's replica. The tag is part of
the guest's config, and vm.config may write it: an operator with cluster.config could pin a
job to the ID of a guest they may only configure, tag it, run the job and have PegaProx
delete it. Whoever pins the ID now needs vm.delete for a guest on it. An admin, a job
without a target ID and a job to another cluster are judged as before.

Also here: a create whose root@pam session cannot be opened gives its quota hold back, and
the tag list of a create is refused at the first tag too many.

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

import pegaprox.api.vms as vms
import pegaprox.utils.rbac as rbac
from pegaprox.core import target_vmid
from pegaprox.core.manager import ClusterPaused, CreateRefused, GUEST_TAGS_MAX, guest_tags
from test_a_clone_or_a_local_replica_without_a_vm_id_keeps_to_the_tenant_range import LOCAL, _guests, _jobs
from test_confined_guest_placement import CID, _manager


@pytest.fixture(autouse=True)
def _fresh():
    target_vmid.reset_for_tests()
    yield
    target_vmid.reset_for_tests()


def _pinner(api, seed, extra=()):
    return api.as_user(seed.user('pinner', role='user', permissions=['cluster.config', *extra]))


def test_pinning_a_guest_one_may_only_configure_is_refused(api, seed):
    # the user role: vm.config and vm.migrate on every guest of the cluster, no vm.delete
    _guests(_manager(api, CID), [100, 1002])
    r = _pinner(api, seed).post('/api/cross-cluster-replications', json=dict(LOCAL, target_vmid=1002))
    assert r.status_code == 403, r.get_data(as_text=True)
    got = r.get_json()
    assert got['code'] == 'REPLICA_TARGET_DELETE' and got['field'] == 'target_vmid'
    assert '1002' in got['error']
    assert _jobs(seed) == 0


def test_a_free_id_needs_the_right_as_well(api, seed):
    _guests(_manager(api, CID), [100])
    r = _pinner(api, seed).post('/api/cross-cluster-replications', json=dict(LOCAL, target_vmid=1003))
    assert r.status_code == 403 and r.get_json()['code'] == 'REPLICA_TARGET_DELETE'
    assert _jobs(seed) == 0


def test_with_vm_delete_the_job_is_made(api, seed):
    _guests(_manager(api, CID), [100, 1002])
    r = _pinner(api, seed, ['vm.delete']).post('/api/cross-cluster-replications', json=dict(LOCAL, target_vmid=1002))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _jobs(seed) == 1


def test_an_admin_and_a_job_without_a_target_id_are_judged_as_before(api, seed):
    _guests(_manager(api, CID), [100, 1002])
    admin = api.as_user(seed.user('root', role='admin'))
    assert admin.post('/api/cross-cluster-replications', json=dict(LOCAL, target_vmid=1002)).status_code == 200
    r = _pinner(api, seed).post('/api/cross-cluster-replications', json=LOCAL)
    assert r.status_code == 200, r.get_data(as_text=True)


# --- the quota hold of a create whose root@pam session does not open ---------------------------------

def test_a_root_session_that_does_not_open_gives_the_hold_back(api, seed, monkeypatch):
    from test_start_after_create import CT
    m = api.make_fake_manager(CID, create_container={'success': True, 'vmid': 100})
    m.is_connected = True
    m.config.name = CID
    api.set_manager(CID, m)
    m.pve_root_access.return_value = {'via': 'password', 'root': True, 'fresh_ticket': False, 'reason': None}
    m._create_session.side_effect = ClusterPaused('paused by an admin')
    held = object()
    monkeypatch.setattr(vms, '_create_quota', lambda flight, cid, hold=False: (None, held, None))
    released = MagicMock()
    monkeypatch.setattr(rbac, 'quota_release', released)
    admin = api.as_user(seed.user('root', role='admin'))
    r = admin.post(f'/api/clusters/{CID}/nodes/n1/lxc', json=dict(CT, keyctl=True))
    assert r.status_code == 503, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'PVE_ROOT_LOGIN_FAILED'
    released.assert_called_once_with(held)
    m.create_container.assert_not_called()


# --- tags ----------------------------------------------------------------------------------------------

class _Counted(list):
    """A list that counts the items read out of it"""
    read = 0

    def __iter__(self):
        for item in list.__iter__(self):
            type(self).read += 1
            yield item


def test_the_tags_are_refused_at_the_first_one_too_many():
    many = _Counted(f't{i}' for i in range(5000))
    _Counted.read = 0
    with pytest.raises(CreateRefused) as e:
        guest_tags(many)
    assert e.value.args[0] == f'A guest takes at most {GUEST_TAGS_MAX} tags'
    # the type check reads them all once, the tag loop stops at the first one over
    assert _Counted.read == 5000 + GUEST_TAGS_MAX + 1


def test_a_repeated_tag_counts_once():
    tags = [f't{i}' for i in range(GUEST_TAGS_MAX)]
    assert guest_tags(tags + tags[::-1] + tags) == tags
    with pytest.raises(CreateRefused):
        guest_tags(tags + ['one-more'])
