"""The templates of an XCP-ng pool are its templates, not the snapshots of its guests.

VM.snapshot keeps a copy of the guest's record and sets is_a_template on it next to
is_a_snapshot. XcpngManager asked is_a_template alone, so GET .../nodes/<n>/templates carried
every snapshot of every guest in the pool (name, uuid, and a description that is the guest's
notes when nobody typed another). The rows have no vmid and the route scopes none of them, so
an account a VM ACL or a pool grant holds to its own guests read them all. It could also name a
snapshot of its own guest after a real template: the name stood twice in Create VM, and
create_vm cloned the snapshot, its "is a template" check asking the same flag. So did the
built-in template lookup of an ISO/PXE install and of a migration into the pool (xhm).

A snapshot now stays out of the list and every template lookup passes it over or refuses it,
the split _fetch_vms already makes.
"""
import logging
import types

import pytest

from pegaprox.core.xcpng import XcpngManager
from test_node_and_storage_reads_confine_1218 import (  # noqa: F401  (fixtures)
    mgr, who, BASE, CONFINED, WHOLE)
from test_xhm_esxi_to_xcpng_attaches_disks import _run as _esxi_to_xcpng
from test_xhm_failed_attach_keeps_source import _pve_to_xcpng

TEMPLATE = {'uuid': 'u-tpl', 'name_label': 'Debian Bookworm 12', 'name_description': 'golden image',
            'is_a_template': True, 'is_a_snapshot': False, 'is_control_domain': False}
BUILTIN = dict(TEMPLATE, uuid='u-builtin', name_label='Other install media', name_description='')
DEBIAN = dict(TEMPLATE, uuid='u-debian', name_label='Debian Bullseye 11', name_description='')
GUEST = {'uuid': 'u-guest', 'name_label': 'payroll-db', 'name_description': 'DBA on call: 555-0100',
         'is_a_template': False, 'is_a_snapshot': False, 'is_control_domain': False}


def _snapshot(uuid, name, description=GUEST['name_description']):
    """The record VM.snapshot writes: the guest's, with both flags set."""
    return dict(GUEST, uuid=uuid, name_label=name, name_description=description,
                is_a_template=True, is_a_snapshot=True)


# VM.get_all promises no order: each snapshot stands ahead of what it imitates
RECORDS = {
    'OpaqueRef:snap-own': _snapshot('u-snap-own', 'payroll-db before year-end closing'),
    'OpaqueRef:snap-tpl': _snapshot('u-snap-tpl', TEMPLATE['name_label'], TEMPLATE['name_description']),
    'OpaqueRef:snap-builtin': _snapshot('u-snap-builtin', BUILTIN['name_label']),
    'OpaqueRef:snap-debian': _snapshot('u-snap-debian', DEBIAN['name_label']),
    'OpaqueRef:guest': GUEST,
    'OpaqueRef:tpl': TEMPLATE,
    'OpaqueRef:builtin': BUILTIN,
    'OpaqueRef:debian': DEBIAN,
}


class _Pool:
    """As much XAPI as the template list and a create need; notes what gets cloned. A clone
    is a task, over at the first look."""

    def __init__(self, records=RECORDS):
        self.cloned = []
        ns = types.SimpleNamespace

        def by_uuid(uuid):
            for ref, rec in records.items():
                if rec['uuid'] == uuid:
                    return ref
            raise RuntimeError('UUID_INVALID')

        def clone(ref, name):
            self.cloned.append(ref)
            return 'OpaqueRef:task'

        nothing = lambda *a: None
        self.VM = ns(
            get_all=lambda: list(records), get_record=records.__getitem__, get_by_uuid=by_uuid,
            get_by_name_label=lambda name: [r for r, rec in records.items() if rec['name_label'] == name],
            get_is_a_template=lambda ref: records[ref]['is_a_template'],
            get_is_a_snapshot=lambda ref: records[ref]['is_a_snapshot'],
            provision=nothing, set_is_a_template=nothing, remove_from_other_config=nothing,
            get_VBDs=lambda ref: [], set_HVM_boot_params=nothing, set_HVM_boot_policy=nothing,
            get_uuid=lambda ref: 'u-new', destroy=nothing)
        self.Async = ns(VM=ns(clone=clone))
        self.task = ns(get_status=lambda ref: 'success', get_result=lambda ref: '<value>OpaqueRef:new</value>')
        self.pool = ns(get_all=lambda: ['OpaqueRef:pool'], get_default_SR=lambda ref: 'OpaqueRef:sr')
        self.VDI = ns(create=lambda rec: 'OpaqueRef:vdi')
        self.VBD = ns(create=nothing)


def _xcp(pool):
    m = object.__new__(XcpngManager)
    m.id = 'xcp_1'
    m.logger = logging.getLogger('test.xcpng')
    m._api = lambda: pool
    m._cached_vms = None
    return m


def test_the_template_list_holds_the_templates_and_no_snapshot():
    rows = _xcp(_Pool()).get_templates('xcp1')
    assert sorted(r['uuid'] for r in rows) == ['u-builtin', 'u-debian', 'u-tpl'], rows
    assert not [r for r in rows if GUEST['name_description'] in r['description']], rows


def test_the_route_hands_no_caller_a_snapshot(who, mgr):
    xcp = _xcp(_Pool())
    mgr.cluster_type = 'xcpng'
    mgr.get_templates.side_effect = xcp.get_templates
    for kind in WHOLE + CONFINED:
        r = who[kind].get(f'{BASE}/nodes/xcp1/templates')
        assert r.status_code == 200, (kind, r.get_data(as_text=True))
        assert sorted(t['uuid'] for t in r.get_json()) == ['u-builtin', 'u-debian', 'u-tpl'], kind


def test_create_vm_refuses_the_uuid_of_a_snapshot(db):
    pool = _Pool()
    for uuid in ('u-snap-tpl', 'u-snap-own'):
        got = _xcp(pool).create_vm('xcp1', {'template': uuid, 'name': 'new-guest'})
        assert got['success'] is False and got['error'] == 'Specified VM is not a template', got
    assert pool.cloned == []


def test_create_vm_still_clones_a_template_by_uuid_and_refuses_a_guest(db):
    pool = _Pool()
    assert _xcp(pool).create_vm('xcp1', {'template': 'u-tpl', 'name': 'new-guest'})['success']
    assert pool.cloned == ['OpaqueRef:tpl']
    got = _xcp(pool).create_vm('xcp1', {'template': 'u-guest', 'name': 'new-guest'})
    assert got['error'] == 'Specified VM is not a template' and pool.cloned == ['OpaqueRef:tpl']


def test_create_vm_by_name_takes_the_template_and_not_the_snapshot_of_that_name(db):
    pool = _Pool()
    assert _xcp(pool).create_vm('xcp1', {'template': TEMPLATE['name_label'], 'name': 'new-guest'})['success']
    assert pool.cloned == ['OpaqueRef:tpl']
    # a name only a snapshot answers to is no template
    got = _xcp(pool).create_vm('xcp1', {'template': 'payroll-db before year-end closing', 'name': 'g2'})
    assert not got['success'] and 'Template not found' in got['error'], got
    assert pool.cloned == ['OpaqueRef:tpl']


@pytest.mark.parametrize('os_type, expected', [
    ('debian', 'OpaqueRef:debian'),        # a template of its own in this pool
    ('linux', 'OpaqueRef:builtin'),        # 'Other install media' directly
    ('ubuntu', 'OpaqueRef:builtin'),       # no Ubuntu template here: the fallback
])
def test_a_vm_from_scratch_clones_the_builtin_template_and_not_a_snapshot_of_its_name(db, os_type, expected):
    pool = _Pool()
    got = _xcp(pool).create_vm('xcp1', {'install_method': 'pxe', 'os_type': os_type, 'name': 'new-guest'})
    assert got['success'], got
    assert pool.cloned == [expected]


def test_a_pool_with_only_a_snapshot_of_that_name_has_no_builtin_template(db):
    pool = _Pool({ref: rec for ref, rec in RECORDS.items() if rec['is_a_snapshot']})
    got = _xcp(pool).create_vm('xcp1', {'install_method': 'pxe', 'os_type': 'debian', 'name': 'new-guest'})
    assert not got['success'] and 'Built-in template not found' in got['error'], got
    assert pool.cloned == []


# A migration into a pool, from Proxmox VE or from ESXi, finds the built-in template by name. In
# the stand-ins of both, 'snap' is a snapshot of that name listed ahead of 'tpl'.

def test_a_migration_from_proxmox_clones_the_template_and_not_a_snapshot_of_its_name(db, monkeypatch):
    _, xapi, _ = _pve_to_xcpng(monkeypatch)
    assert [call.args[0] for call in xapi.VM.clone.call_args_list] == ['tpl']


def test_a_migration_from_esxi_clones_the_template_and_not_a_snapshot_of_its_name(db, monkeypatch, tmp_path):
    _, xapi = _esxi_to_xcpng(monkeypatch, tmp_path)
    assert xapi.cloned == ['tpl']
