"""The VM ID the create dialog starts with keeps to the tenant's range, and a typed one is checked.

GET /nodes/<node>/nextid, which the create dialogs read, answered Proxmox VE's next ID for
everyone. A tenant with a VMID range was offered an ID its own create then refused. It answers
the lowest ID of the range that no guest has, no ESXi migration or portal create of this
process holds and Proxmox VE takes, the way the cluster-wide nextid and the ESXi migration
pick one; a full range is a 409. ?vmid=N says whether a typed ID is free and inside the range,
so the dialog can say so on the ID field instead of after Create.
"""
import types

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.core import target_vmid

CID = 'cluster_1'
URL = f'/api/clusters/{CID}/nodes/n1/nextid'


@pytest.fixture(autouse=True)
def _no_claims():
    target_vmid.reset_for_tests()
    yield
    target_vmid.reset_for_tests()


def _answer(status, errors=None):
    return types.SimpleNamespace(status_code=status, text='', reason='',
                                 json=lambda: {'data': None, 'errors': errors or {}})


@pytest.fixture
def rig(api, seed):
    m = api.make_fake_manager(CID, get_next_vmid={'success': True, 'vmid': 105})
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.rows = []
    m.get_vm_resources = lambda max_age=0: list(m.rows)
    m.pve = {}          # vmid -> answer of /cluster/nextid?vmid=

    def get(url, **kw):
        vmid = int(url.rsplit('=', 1)[1])
        return m.pve.get(vmid, _answer(200))
    m._api_get.side_effect = get
    api.set_manager(CID, m)
    seed.tenant('default', [])
    seed.db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [CID],
                                 'vmid_range_start': 5000, 'vmid_range_end': 5004})
    rbac.invalidate_tenants_cache()
    tenant = api.as_user(seed.user('tina', role='user', tenant_id='acme', permissions=['vm.create']))
    plain = api.as_user(seed.user('op', role='viewer', permissions=['vm.create']))
    return m, tenant, plain


def test_without_a_range_pves_next_id(rig):
    m, _tenant, plain = rig
    r = plain.get(URL)
    assert r.status_code == 200 and r.get_json() == {'vmid': 105, 'range': None}


def test_with_a_range_the_lowest_free_id_in_it(rig):
    m, tenant, _plain = rig
    m.rows = [{'vmid': 5000}, {'vmid': 105}]
    assert tenant.get(URL).get_json() == {'vmid': 5001, 'range': [5000, 5004]}
    m.get_next_vmid.assert_not_called()


def test_an_id_pve_refuses_is_stepped_over(rig):
    m, tenant, _plain = rig
    m.pve[5000] = _answer(400, {'vmid': "VM 5000 already exists on node 'n2'"})
    assert tenant.get(URL).get_json()['vmid'] == 5001


def test_an_id_a_migration_holds_is_stepped_over(rig):
    m, tenant, _plain = rig
    target_vmid.claim(CID, 5000, 'v2p-1', lambda: True)
    assert tenant.get(URL).get_json()['vmid'] == 5001


def test_a_full_range_is_a_409(rig):
    m, tenant, _plain = rig
    m.rows = [{'vmid': v} for v in range(5000, 5005)]
    r = tenant.get(URL)
    assert r.status_code == 409 and r.get_json()['range'] == [5000, 5004]


def test_a_range_pve_refuses_is_said(rig):
    m, tenant, _plain = rig
    # a lower boundary of 6000 refuses every ID of the range 5000-5004, and an ID refused for it
    # is passed over (test_create_ids_previews_and_drives_hold_to_what_pve_takes)
    for v in range(5000, 5005):
        m.pve[v] = _answer(400, {'vmid': f'vmid {v} is outside the lower boundary 6000'})
    r = tenant.get(URL)
    assert r.status_code == 409 and 'boundary' in r.get_json()['error']


def test_without_an_answer_of_pve_the_candidate_stands(rig):
    m, tenant, _plain = rig
    m.pve[5000] = _answer(500)
    assert tenant.get(URL).get_json() == {'vmid': 5000, 'range': [5000, 5004]}


def test_unread_guests_are_said(rig):
    m, tenant, _plain = rig
    m.get_vm_resources = lambda max_age=0: None
    assert tenant.get(URL).status_code == 503


def test_a_typed_id_is_checked(rig):
    m, tenant, plain = rig
    m.rows = [{'vmid': 5001}]
    assert tenant.get(URL + '?vmid=5000').get_json() == {'vmid': 5000, 'free': True, 'in_range': True,
                                                         'range': [5000, 5004], 'reason': ''}
    got = tenant.get(URL + '?vmid=5001').get_json()
    assert got['free'] is False and got['in_range'] is True and '5001' in got['reason']
    got = tenant.get(URL + '?vmid=200').get_json()
    assert got['free'] is True and got['in_range'] is False
    assert plain.get(URL + '?vmid=200').get_json() == {'vmid': 200, 'free': True, 'in_range': True,
                                                       'range': None, 'reason': ''}
    m.pve[300] = _answer(400, {'vmid': "VM 300 already exists on node 'n2'"})
    got = plain.get(URL + '?vmid=300').get_json()
    assert got['free'] is False and 'already exists' in got['reason']
    m.pve[301] = _answer(500)
    assert plain.get(URL + '?vmid=301').get_json()['free'] is None


@pytest.mark.parametrize('bad', ['abc', '99', '1000000000', '-5', '5000,1', ''])
def test_a_typed_id_that_is_no_vm_id_is_a_400(rig, bad):
    m, tenant, _plain = rig
    assert tenant.get(URL + f'?vmid={bad}').status_code == 400


def test_a_confined_caller_checks_no_typed_id(api, seed, rig):
    import time
    m, _tenant, _plain = rig
    seed.tenant('tenant_x', [CID])
    pooled = seed.user('pooluser', role='viewer', tenant_id='tenant_x', permissions=['vm.view'])
    seed.pool(CID, 'pool_1', 'pooluser', ['pool.view', 'vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool_1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    assert api.as_user(pooled).get(URL + '?vmid=200').status_code == 403
