"""A number too large for a float is a 400 with its field on the create routes, never a 500.

The CPU limit, the bandwidth limits of a disk and the size of a new volume are read as decimals:
the check turned a whole number into a float first, and one of a few hundred digits raised
OverflowError there. The routes answered with an unhandled 500 instead of the 400 INVALID_CREATE
naming the field, and so did a memory of that size when the pre-flight worked out the GB the
tenant quota counts. Nothing reached Proxmox VE either way; the caller only learnt nothing.
"""
import pytest

from pegaprox.core import migration_tunnel
from pegaprox.core.manager import ct_create_params, vm_create_params
from test_start_after_create import CID, CT, VM, _manager

HUGE = 10 ** 400

VM_CASES = [
    ({'cpulimit': HUGE}, 'cpulimit'),
    ({'memory': HUGE}, 'memory'),
    ({'disk_size': HUGE}, 'disk_size'),
    ({'disk_mbps_rd': HUGE}, 'disk_mbps_rd'),
    ({'disk_mbps_wr': HUGE}, 'disk_mbps_wr'),
    ({'disk_mbps_rd': 10, 'disk_mbps_rd_max': HUGE}, 'disk_mbps_rd_max'),
    ({'disk_mbps_wr': 10, 'disk_mbps_wr_max': HUGE}, 'disk_mbps_wr_max'),
    ({'disk_iops_rd': HUGE}, 'disk_iops_rd'),
    ({'additional_disks': [{'size': HUGE}]}, 'additional_disks[0].size'),
    ({'additional_disks': [{'size': '4', 'mbps_rd': HUGE}]}, 'additional_disks[0].mbps_rd'),
    ({'additional_disks': [{'size': '4', 'mbps_wr': HUGE}]}, 'additional_disks[0].mbps_wr'),
    ({'additional_disks': [{'size': '4', 'mbps_rd': 10, 'mbps_rd_max': HUGE}]}, 'additional_disks[0].mbps_rd_max'),
    ({'additional_disks': [{'size': '4', 'mbps_wr': 10, 'mbps_wr_max': HUGE}]}, 'additional_disks[0].mbps_wr_max'),
]
CT_CASES = [
    ({'cpulimit': HUGE}, 'cpulimit'),
    ({'memory': HUGE}, 'memory'),
    ({'disk_size': HUGE}, 'disk_size'),
    ({'additional_disks': [{'size': HUGE, 'path': '/srv'}]}, 'additional_disks[0].size'),
]
CASES = [('qemu', dict(VM, storage='local-lvm', disk_size='8'), more, f) for more, f in VM_CASES] + \
        [('lxc', CT, more, f) for more, f in CT_CASES]
IDS = [f'{kind}-{f}' for kind, _b, _m, f in CASES]


@pytest.fixture(autouse=True)
def _fresh_versions():
    migration_tunnel.reset_for_tests()
    yield
    migration_tunnel.reset_for_tests()


@pytest.fixture
def rig(api, seed):
    m = _manager()
    m.get_vm_resources = lambda max_age=0: []
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('root', role='admin'))

    def post(kind, body, preview=False):
        return admin.post(f"/api/clusters/{CID}/nodes/n1/{kind}{'/preview' if preview else ''}", json=body)
    return m, post


@pytest.mark.parametrize('kind, base, more, field', CASES, ids=IDS)
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_the_routes_answer_400_with_the_field(rig, kind, base, more, field, preview):
    m, post = rig
    r = post(kind, dict(base, **more), preview=preview)
    assert r.status_code == 400, (r.status_code, r.get_data(as_text=True)[:300])
    got = r.get_json()
    assert got['code'] == 'INVALID_CREATE' and got['field'] == field, got
    assert m.posted == []


@pytest.mark.parametrize('kind, base, more, field', [c for c in CASES if c[3] != 'memory'],
                         ids=[i for i, c in zip(IDS, CASES) if c[3] != 'memory'])
def test_the_parameter_builders_refuse_it(kind, base, more, field):
    from pegaprox.core.manager import CreateRefused
    build = vm_create_params if kind == 'qemu' else ct_create_params
    with pytest.raises(CreateRefused) as e:
        build(dict(base, **more), 100)
    assert e.value.field == field


@pytest.mark.parametrize('kind, base', [('qemu', VM), ('lxc', CT)])
def test_the_manager_refuses_it_without_the_route(kind, base):
    m = _manager()
    create = m.create_vm if kind == 'qemu' else m.create_container
    res = create('n1', dict(base, cpulimit=HUGE))
    assert res['success'] is False and res['code'] == 'INVALID_CREATE' and res['field'] == 'cpulimit', res
    assert m.posted == []


@pytest.mark.parametrize('kind, base, field, value, sent', [
    ('qemu', VM, 'cpulimit', 4, '4'),
    ('qemu', VM, 'cpulimit', '1.5', '1.5'),
    ('lxc', CT, 'cpulimit', 8192, '8192'),
])
def test_numbers_in_range_still_go_out(kind, base, field, value, sent):
    build = vm_create_params if kind == 'qemu' else ct_create_params
    assert build(dict(base, **{field: value}), 100)[field] == sent
