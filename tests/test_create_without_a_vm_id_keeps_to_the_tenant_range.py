"""A create or preview without a VM ID gets one inside the caller's tenant range.

The range check of the create routes judged the VM ID of the body, and a body without one had
nothing to judge: the manager took Proxmox VE's next ID, 101 on a young cluster, wherever the
tenant's range was. The create dialogs always send an ID from GET .../nextid, which keeps to the
range, so only a direct API call went around it. Now a tenant with a range gets the lowest ID of
it that no guest has, none an ESXi migration or portal create holds and Proxmox VE takes, the
same pick as nextid's. A full range is a 409 and guests that cannot be read a 503, both with
code TENANT_VMID_RANGE and field vmid; a tenant table that cannot be read refuses as it does
for an ID that was given. Without a range nothing changes.
"""
import types

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.core import migration_tunnel, target_vmid
from test_start_after_create import CID, CT, VM, _manager

PVE_NEXT = 101


@pytest.fixture(autouse=True)
def _fresh():
    migration_tunnel.reset_for_tests()
    target_vmid.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()
    target_vmid.reset_for_tests()


def _answer(status, errors=None):
    return types.SimpleNamespace(status_code=status, text='', reason='',
                                 json=lambda: {'data': None, 'errors': errors or {}})


@pytest.fixture
def rig(api, seed):
    m = _manager()
    m.rows = [{'vmid': 5000, 'type': 'qemu', 'node': 'n1'}, {'vmid': 5001, 'type': 'lxc', 'node': 'n1'}]
    m.get_vm_resources = lambda max_age=0: list(m.rows) if m.rows is not None else None
    m.pve_taken = set()
    m.asked = []

    def get(url, **kw):
        if '/cluster/nextid?vmid=' in url:
            vmid = int(url.rsplit('=', 1)[1])
            m.asked.append(vmid)
            return _answer(400, {'vmid': f'VM {vmid} already exists'}) if vmid in m.pve_taken else _answer(200)
        return _answer(404)
    m._api_get = get
    m.get_next_vmid = lambda: {'success': True, 'vmid': PVE_NEXT}
    api.set_manager(CID, m)
    seed.tenant('default', [])

    def tenant(start, end):
        seed.db.save_tenant('acme', {'id': 'acme', 'name': 'Acme', 'clusters': [CID],
                                     'vmid_range_start': start, 'vmid_range_end': end})
        rbac.invalidate_tenants_cache()
    tenant(5000, 5999)
    tina = api.as_user(seed.user('tina', role='user', tenant_id='acme', permissions=['vm.create', 'vm.view']))
    plain = api.as_user(seed.user('op', role='user', permissions=['vm.create', 'vm.view']))

    def post(kind, body, preview=False, who=tina):
        return who.post(f"/api/clusters/{CID}/nodes/n1/{kind}{'/preview' if preview else ''}", json=body)
    return m, post, tenant, plain


def _without_id(base, empty=False):
    body = dict(base)
    if empty:
        body['vmid'] = ''
    else:
        body.pop('vmid')
    return body


def _vmid_of(m, r, preview):
    if preview:
        return int(r.get_json()['params']['vmid'])
    (url, data), = m.posted
    return int(data['vmid'])


KINDS = [('qemu', VM), ('lxc', CT)]


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
@pytest.mark.parametrize('empty', [False, True], ids=['left-out', 'empty'])
def test_the_id_is_the_lowest_free_one_of_the_range(rig, kind, base, preview, empty):
    m, post, _tenant, _plain = rig
    r = post(kind, _without_id(base, empty), preview=preview)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _vmid_of(m, r, preview) == 5002
    if not preview:
        assert r.get_json()['vmid'] == 5002


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_one_proxmox_ve_refuses_is_stepped_over(rig, kind, base, preview):
    m, post, _tenant, _plain = rig
    m.pve_taken = {5002, 5003}       # used before (next-id 'unique') or not in the list yet
    r = post(kind, _without_id(base), preview=preview)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _vmid_of(m, r, preview) == 5004
    assert m.asked[:3] == [5002, 5003, 5004]


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_a_full_range_is_a_409_and_never_pves_next_id(rig, kind, base, preview):
    m, post, tenant, _plain = rig
    tenant(5000, 5001)
    r = post(kind, _without_id(base), preview=preview)
    assert r.status_code == 409, r.get_data(as_text=True)
    got = r.get_json()
    assert got['code'] == 'TENANT_VMID_RANGE' and got['field'] == 'vmid' and got['range'] == [5000, 5001], got
    assert m.posted == []


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_guests_that_cannot_be_read_are_a_503(rig, kind, base, preview):
    m, post, _tenant, _plain = rig
    m.rows = None
    r = post(kind, _without_id(base), preview=preview)
    assert r.status_code == 503, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'TENANT_VMID_RANGE' and r.get_json()['field'] == 'vmid'
    assert m.posted == []


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_an_unreadable_tenant_table_refuses_as_for_a_given_id(rig, monkeypatch, kind, base, preview):
    m, post, _tenant, _plain = rig

    def unknown(tid):
        raise rbac.TenantRangeUnknown(tid)
    monkeypatch.setattr(rbac, 'tenant_vmid_range', unknown)
    r = post(kind, _without_id(base), preview=preview)
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'TENANT_VMID_RANGE' and r.get_json()['field'] == 'vmid'
    assert m.posted == []


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_a_given_id_in_the_range_is_kept(rig, kind, base, preview):
    m, post, _tenant, _plain = rig
    r = post(kind, dict(base, vmid=5500), preview=preview)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _vmid_of(m, r, preview) == 5500
    # nothing is picked; the preview asks Proxmox VE about the ID it was given, as the create
    # will (test_create_ids_previews_and_drives_hold_to_what_pve_takes)
    assert m.asked == ([5500] if preview else [])


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
def test_without_a_range_the_create_takes_pves_next_id(rig, kind, base):
    m, post, _tenant, plain = rig
    r = post(kind, _without_id(base), who=plain)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _vmid_of(m, r, False) == PVE_NEXT
    assert m.asked == []


# --- the hold of a picked ID (MK Dec 2026) -------------------------------------------------------

@pytest.mark.parametrize('kind, base, bad', [('qemu', VM, {'cores': 'many'}), ('lxc', CT, {'disk_size': 'huge'})],
                         ids=['vm', 'ct'])
def test_a_create_refused_after_the_pick_gives_its_id_back(rig, kind, base, bad):
    """A tenant with one free ID sent a create the builder refuses: the ID stayed held for two
    minutes, and the corrected create found the range full."""
    m, post, tenant, _plain = rig
    tenant(5000, 5002)
    r = post(kind, dict(_without_id(base), **bad))
    assert r.status_code == 400, r.get_data(as_text=True)
    assert target_vmid.claimed(CID) == set()
    r = post(kind, _without_id(base))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _vmid_of(m, r, False) == 5002


@pytest.mark.parametrize('kind, base', KINDS, ids=['vm', 'ct'])
def test_an_accepted_create_keeps_its_id_held(rig, kind, base):
    m, post, tenant, _plain = rig
    r = post(kind, _without_id(base))
    assert r.status_code == 200, r.get_data(as_text=True)
    assert target_vmid.claimed(CID) == {5002}


def test_a_create_proxmox_ve_refused_gives_its_id_back(rig):
    m, post, tenant, _plain = rig
    m.create_vm = lambda node, config, **kw: {'success': False, 'error': 'storage full'}
    r = post('qemu', _without_id(VM))
    assert r.status_code == 400, r.get_data(as_text=True)
    assert target_vmid.claimed(CID) == set()
