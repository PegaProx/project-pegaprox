"""A create or preview whose tenant cannot be read creates nothing.

The pre-flight of the create routes read the caller's tenant from a second read of the whole
users table. A read that came back empty or failed made the caller a default-tenant user, and
the default tenant has no VM ID range, so a tenant user's create went out with any VM ID. A
range check that raised was taken as passed as well. The tenant comes from the record the
request was signed in with now, and a record or a range check that cannot be read is a 503
with code TENANT_VMID_RANGE, and nothing is created.

MK Dec 2026
"""
import pytest

import pegaprox.api.helpers as helpers
import pegaprox.api.vms as vms
import pegaprox.utils.rbac as rbac
from pegaprox.core import migration_tunnel
from test_start_after_create import CID, CT, VM, _manager


@pytest.fixture(autouse=True)
def _fresh():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


@pytest.fixture
def rig(api, seed):
    m = _manager()
    m.get_vm_resources = lambda max_age=0: []
    api.set_manager(CID, m)
    seed.tenant('default', [])
    seed.db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [CID],
                                 'vmid_range_start': 5000, 'vmid_range_end': 5999})
    rbac.invalidate_tenants_cache()
    tina = api.as_user(seed.user('tina', role='admin', tenant_id='acme'))

    def post(kind, body, preview=False):
        return tina.post(f"/api/clusters/{CID}/nodes/n1/{kind}{'/preview' if preview else ''}", json=body)
    return m, post


KINDS = [('qemu', dict(VM, vmid=999999)), ('lxc', dict(CT, vmid=999999))]
WAYS = pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])


@WAYS
@pytest.mark.parametrize('kind, body', KINDS)
def test_a_users_table_that_reads_empty_keeps_the_callers_range(rig, monkeypatch, kind, body, preview):
    m, post = rig
    monkeypatch.setattr(vms, 'load_users', lambda *a, **kw: {})
    r = post(kind, body, preview=preview)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'TENANT_VMID_RANGE' and r.get_json()['field'] == 'vmid'
    assert m.posted == []


@WAYS
@pytest.mark.parametrize('kind, body', KINDS)
def test_a_caller_whose_record_cannot_be_read_creates_nothing(rig, monkeypatch, kind, body, preview):
    m, post = rig
    monkeypatch.setattr(vms, 'load_users', lambda *a, **kw: {})
    monkeypatch.setattr(helpers, 'acting_user', lambda: {})
    r = post(kind, body, preview=preview)
    assert r.status_code == 503, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'TENANT_VMID_RANGE'
    assert m.posted == []


@WAYS
@pytest.mark.parametrize('kind, body', KINDS)
def test_a_range_check_that_raises_creates_nothing(rig, monkeypatch, kind, body, preview):
    m, post = rig

    def broken(*a, **kw):
        raise RuntimeError('tenant table locked')
    monkeypatch.setattr(rbac, 'check_tenant_vmid', broken)
    r = post(kind, body, preview=preview)
    assert r.status_code == 503, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'TENANT_VMID_RANGE'
    assert m.posted == []


@pytest.mark.parametrize('kind, body', KINDS)
def test_inside_the_range_the_create_goes_out(rig, kind, body):
    m, post = rig
    r = post(kind, dict(body, vmid=5005))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert len(m.posted) == 1
