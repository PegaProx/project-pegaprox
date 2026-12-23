"""A guest that ran on Proxmox VE 9.2.33 or newer moves to an older node neither live nor offline.

In the lab, pve1 on 9.2.25 and pve2 on 9.3.1, Proxmox VE refused the offline migration of a stopped
VM that had run on pve2 back to pve1 ("node 'pve1' runs Proxmox VE 9.2.25, keeping the guest
identity requires 9.2.33 or newer - upgrade the node first"), as it refused the live one. The
status said that only live migration to the older nodes is refused, and GET .../migrate-check
answered supported: true and nothing else.

  * mixed_pve_versions names the older nodes such a guest cannot move to, offline as well; where
    every node is on the same side of 9.2.33 it says what it said
  * migrate-check names each node Proxmox VE refuses the guest to (refused_targets) and, for a
    target asked for, why (refused). The config is read for it only where such nodes are next to
    the guest's node; a guest without an identity is refused nowhere, a confined caller hears of
    the nodes it sees only
  * the migration preflight blocks such a move, live and offline, and no override lifts it

MK Dec 2026
"""
import json
import time

import pytest

import _ocfs2_node as N
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_members, preflight as pf
from test_migrate_snapshot_check import CID, URL, _manager, _pool_user, _fresh_storage_cache  # noqa: F401
from test_migration_preflight import _Pve, _guest, _node

V = {'pve1': 'pve-manager/9.3.1/61c64a6a3dd1a3fb', 'pve2': 'pve-manager/9.2.25/f2a1b4c0d9e8a7b6',
     'pve3': 'pve-manager/9.3.1/61c64a6a3dd1a3fb'}
META = 'creation-qemu=11.0.3,ctime=1797111570,uid=7d6f4e2a-11aa-4c3b-9e0f-5a1b2c3d4e5f'
REASON = ('It carries the guest identity of Proxmox VE 9.2.33 and newer, and pve2 runs 9.2.25: Proxmox VE refuses '
          'to move it there, live and offline alike - upgrade pve2 first')


# --- the status -----------------------------------------------------------------------------------

def test_the_status_says_offline_too_where_the_versions_straddle_the_guest_identity():
    text = E.mixed_versions_text({'pve1': (9, 2, 25), 'pve2': (9, 3, 1), 'pve3': (9, 2, 25)})
    assert text == (
        'Mixed Proxmox VE versions (pve1 9.2.25, pve2 9.3.1, pve3 9.2.25): live migration to the older ones is '
        'refused and HA can move a guest back and forth. A guest that ran on a node of 9.2.33 or newer keeps its '
        'guest identity, and Proxmox VE refuses to move it to pve1, pve3 offline as well, until they run 9.2.33 or '
        'newer; HA cannot place it there either.')
    assert 'until that node runs 9.2.33' in E.mixed_versions_text({'pve1': (9, 2, 25), 'pve2': (9, 2, 33)})
    # both sides of nothing: as before
    for known in ({'pve1': (9, 0, 5), 'pve2': (9, 1, 2)}, {'pve1': (9, 2, 33), 'pve2': (9, 3, 1)}):
        assert E.mixed_versions_text(known).endswith('live migration to the older ones is refused and HA can move '
                                                     'a guest back and forth.'), known


def test_the_look_the_preflight_and_a_member_add_say_it_alike():
    per = {1: {'pve': '9.2.25'}, 2: {'pve': '9.3.1'}, 3: {'pve': '9.2.25'}}
    look = E.Look(dict(N.DOMAIN, managed=True), N.domain(per_node=per))
    (it,) = E._version_items(look)
    assert it['code'] == 'mixed_pve_versions' and 'refuses to move it to node1, node3 offline as well' in it['message']
    # each of the three texts is the one
    for mod, items in ((E, 2), (ocfs2_members, 1)):
        src = open(mod.__file__, encoding='utf-8').read()
        assert src.count("item('mixed_pve_versions', 'warning', ") == items, mod
        assert src.count("'mixed_pve_versions', 'warning', mixed_versions_text(known)") + src.count(
            "'mixed_pve_versions', 'warning', E.mixed_versions_text(known)") == items, mod


# --- migrate-check ------------------------------------------------------------------------------------

def _check_mgr(api, meta=META, versions=V, snaps=(), vmid=100):
    cfg = {'name': 'web01', 'scsi0': f'ceph:vm-{vmid}-disk-0,size=8G'}
    if meta is not None:
        cfg['meta'] = meta
    m = _manager(api, snaps=snaps, cfg=cfg, guests=(('qemu', vmid),))
    m.get_node_status.return_value = {n: {'status': 'online', 'pveversion': v} for n, v in versions.items()}
    return m


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


def test_the_check_names_the_older_nodes_a_guest_with_an_identity_cannot_go_to(api, admin):
    m = _check_mgr(api)
    d = admin.get(URL).get_json()
    assert d['refused_targets'] == {'pve2': {'version': '9.2.25', 'reason': REASON}}
    assert 'refused' not in d and d['supported'] is True
    assert m.reads == ['/nodes/pve1/qemu/100/snapshot', '/nodes/pve1/qemu/100/config']
    # a target asked for: why, or None
    assert admin.get(URL + '?target=pve2').get_json()['refused'] == REASON
    assert admin.get(URL + '?target=pve3').get_json()['refused'] is None
    assert admin.get(URL + '?target=pve_9').status_code == 400


def test_with_snapshots_the_config_is_read_once(api, admin):
    m = _check_mgr(api, snaps=[{'name': 's1', 'snaptime': 1}])
    d = admin.get(URL).get_json()
    assert d['snapshot_count'] == 1 and list(d['refused_targets']) == ['pve2']
    assert m.reads.count('/nodes/pve1/qemu/100/config') == 1


@pytest.mark.parametrize('meta,versions,reads_config', [
    # no identity: refused nowhere, its config was read to tell
    ('creation-qemu=11.0.3,ctime=1797111570', V, True),
    (None, V, True),
    # the guest's node is the older one: Proxmox VE checks nothing there
    (META, dict(V, pve1='pve-manager/9.2.25/x', pve2='pve-manager/9.3.1/y'), False),
    # every node on 9.2.33 or newer, or none
    (META, {n: 'pve-manager/9.3.1/x' for n in V}, False),
    (META, {n: 'pve-manager/9.2.25/x' for n in V}, False),
    # a version the live view does not have tells nothing
    (META, dict(V, pve2=''), False),
])
def test_the_check_refuses_nothing_where_proxmox_does_not(api, admin, meta, versions, reads_config):
    m = _check_mgr(api, meta=meta, versions=versions)
    d = admin.get(URL).get_json()
    assert d['refused_targets'] == {}
    assert ('/nodes/pve1/qemu/100/config' in m.reads) is reads_config


def test_an_unreadable_node_status_refuses_nothing_and_costs_no_read(api, admin):
    m = _check_mgr(api)
    m.get_node_status.side_effect = RuntimeError('no answer')
    d = admin.get(URL).get_json()
    assert d['refused_targets'] == {} and m.reads == ['/nodes/pve1/qemu/100/snapshot']


def test_a_confined_caller_hears_of_the_nodes_it_sees_only(api, seed, monkeypatch):
    import pegaprox.api.helpers as helpers
    import pegaprox.api.vms as vms
    user = api.as_user(_pool_user(seed, 'mallory', ['vm.view', 'vm.migrate']))
    _check_mgr(api, versions=V, vmid=101)
    # mallory's guests run on pve1 and pve3 only
    monkeypatch.setattr(helpers, 'caller_guest_nodes', lambda cid, **kw: {'pve1', 'pve3'})
    monkeypatch.setattr(vms, '_require_vm_access', lambda *a, **k: None)
    d = user.get(f'/api/clusters/{CID}/vms/pve1/qemu/101/migrate-check').get_json()
    assert d['refused_targets'] == {}
    monkeypatch.setattr(helpers, 'caller_guest_nodes', lambda cid, **kw: {'pve1', 'pve2'})
    d = user.get(f'/api/clusters/{CID}/vms/pve1/qemu/101/migrate-check').get_json()
    assert list(d['refused_targets']) == ['pve2']


def test_the_helpers_read_the_version_and_the_identity_as_proxmox_writes_them():
    assert pf.node_pve_version({'pveversion': 'pve-manager/9.2.25/f2a1b4c0'}) == (9, 2, 25)
    assert pf.node_pve_version({'pveversion': 'pve-manager/7.4-3/9002ab8a'}) == (7, 4, 3)
    for row in ({'pveversion': ''}, {}, None, 'pve1', {'pveversion': 'pve-manager/x'}):
        assert pf.node_pve_version(row) is None, row
    assert pf.has_guest_identity({'meta': META}) and pf.has_guest_identity({'meta': 'uid=1'})
    for cfg in ({'meta': 'creation-qemu=11.0.3,ctime=1'}, {'meta': 'nouid=1'}, {}, None, {'uid': 'x'}):
        assert not pf.has_guest_identity(cfg), cfg
    assert pf.GUEST_IDENTITY_PVE == (9, 2, 33)
    from pegaprox.core import batch_restore
    assert batch_restore.IDENTITY_OVERRIDE_PVE == pf.GUEST_IDENTITY_PVE


# --- the migration preflight ---------------------------------------------------------------------------

def _pf_pve(api, status='stopped'):
    nodes = {n: _node(pveversion=v) for n, v in V.items()}
    return _Pve(api, nodes=nodes, guests=[_guest(100, status=status), _guest(101, status=status)],
                configs={100: {'name': 'g100', 'meta': META, 'scsi0': 'ceph:vm-100-disk-0,size=8G',
                               'net0': 'virtio=AA:BB:CC:00:00:01,bridge=vmbr0'},
                         101: {'name': 'g101', 'meta': 'creation-qemu=11.0.3,ctime=1',
                               'scsi0': 'ceph:vm-101-disk-0,size=8G', 'net0': 'virtio=AA:BB:CC:00:00:02,bridge=vmbr0'}})


@pytest.mark.parametrize('status,online', [('stopped', False), ('running', True)])
def test_the_preflight_blocks_the_move_live_and_offline(api, seed, status, online):
    p = _pf_pve(api, status=status)
    res = pf.intra(CID, p, [100, 101], 'pve2', online=online)
    rows = {g['vmid']: g for g in res['guests']}
    assert rows[100]['verdict'] == 'blocked'
    (r,) = [r for r in rows[100]['reasons'] if r['code'] == 'guest_identity']
    assert r['text'] == REASON and r['args'] == {'detail': REASON} and not r.get('overridable')
    assert not [r for r in rows[101]['reasons'] if r['code'] == 'guest_identity']
    # to a node of 9.2.33 or newer it goes
    res = pf.intra(CID, p, [100], 'pve3', online=online)
    assert not [r for r in res['guests'][0]['reasons'] if r['code'] == 'guest_identity']
    assert json.dumps(res) and time.time()
