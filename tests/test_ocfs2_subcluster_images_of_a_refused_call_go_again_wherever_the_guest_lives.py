"""A subcluster image made for a call Proxmox VE refused goes again, whichever node the call
named (core/ocfs2_subclusters.py, _referenced).

On a datastore with subclusters on, put() and create() make the qcow2 on the node of the call
first and then ask Proxmox VE. When Proxmox VE refuses, an image the guest does not name is
deleted again, and one whose guest cannot be read stays. That read used to go to the node of
the call, which the caller picks from the URL: a config change sent to a node the VM is not on,
or a create with the id of a guest that lives on another node, made the read fail, so each
refused call left a full-size image on the shared datastore that no guest names and no quota
counts. The read now goes to the node /cluster/resources names for the guest, as a qemu or lxc
config, so the caller no longer decides that an image stays. A guest whose config cannot be
read where it lives still keeps the image, as before.

MK Dec 2026
"""
import time
import types
from unittest.mock import MagicMock

import pytest

from _ocfs2_fake_guestdisk import GuestPve, SubdiskShell, linux, _resp
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_fill, ocfs2_state
from pegaprox.core import ocfs2_subclusters as S
from pegaprox.core.manager import PegaProxManager

CREATE_URL = 'https://192.0.2.200:8006/api2/json/nodes/node2/qemu'


class SpreadPve(GuestPve):
    """The guest fake as Proxmox VE answers a config write on a node the VM is not on, with
    containers beside the VMs."""

    def __init__(self, guests, cts=None):
        super().__init__(guests)
        self.cts = dict(cts or {})    # ctid -> node

    def get(self, path, data, params):
        if path == '/cluster/resources?type=vm':
            rows = super().get(path, data, params).json()['data']
            rows += [{'vmid': v, 'node': n, 'type': 'lxc', 'status': 'running', 'name': f'ct{v}', 'template': 0}
                     for v, n in sorted(self.cts.items())]
            return _resp(200, rows)
        bits = path.split('?', 1)[0].strip('/').split('/')
        if len(bits) == 5 and bits[0] == 'nodes' and bits[2] == 'lxc':
            if self.cts.get(int(bits[3])) != bits[1]:
                return _resp(500, message=f'Configuration file nodes/{bits[1]}/lxc/{bits[3]}.conf does not exist')
            if bits[4] == 'config':
                return _resp(200, {'hostname': f'ct{bits[3]}', 'rootfs': f'local:subvol-{bits[3]}-disk-0',
                                   'digest': 'd' * 40})
            if bits[4] == 'pending':
                return _resp(200, [{'key': 'hostname', 'value': f'ct{bits[3]}'}])
        return super().get(path, data, params)

    def put(self, path, data, params):
        bits = path.strip('/').split('/')
        if len(bits) == 5 and bits[2] == 'qemu' and bits[4] == 'config':
            g = self.guests.get(int(bits[3]))
            if g is None or g['node'] != bits[1]:
                return _resp(500, message=f'Configuration file nodes/{bits[1]}/qemu-server/{bits[3]}.conf '
                                          f'does not exist')
        return super().put(path, data, params)

    def _create(self, node, data):
        ct = self.cts.get(int(data['vmid']))
        if ct:
            return _resp(500, message=f"CT {data['vmid']} already exists on node '{ct}'")
        return super()._create(node, data)


class _Manager(PegaProxManager):
    host, api_port, is_connected = '192.0.2.200', 8006, True


def _manager(pve):
    m = _Manager.__new__(_Manager)
    m.id, m.api_timeout = CID, 5
    m.logger, m.config = MagicMock(), MagicMock()
    m._no_agent_vms = set()
    m._api_get = lambda url, **kw: pve.request('GET', url, **kw)
    m._api_put = lambda url, **kw: pve.request('PUT', url, **kw)
    m._api_post = lambda url, **kw: pve.request('POST', url, **kw)
    m._api_delete = lambda url, **kw: pve.request('DELETE', url, **kw)
    m._with_conntrack_state = lambda a, b: False
    return m


def _wire(monkeypatch, pve):
    seed_domain()
    # a datastore set up for fast first writes, its disks reserved at once
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=True, preallocation='falloc')
    ocfs2_state.save_switch('ocfs2_enabled', True)
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(ocfs2_fill, 'config_refusal', lambda *a, **kw: None)
    clock = [1000.0]
    monkeypatch.setattr(S, '_mono', lambda: clock[0])
    monkeypatch.setattr(S, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    w = types.SimpleNamespace(pve=pve, steps=[], logins=[])

    def opener(mgr, node):
        w.logins.append(node)
        return SubdiskShell(pve, node, None, w.steps)
    monkeypatch.setattr(S, '_opener', opener)
    w.mgr = _manager(pve)
    return w


@pytest.fixture
def rig(db, monkeypatch):
    # VMs 101 and 200 and container 300 live on node1, VM 210 on node2
    return _wire(monkeypatch, SpreadPve({101: linux(101, node='node1'), 200: linux(200, node='node1'),
                                         210: linux(210, node='node2')}, cts={300: 'node1'}))


def _made(w):
    """The images the subdisk step made, with their size and preallocation."""
    return sorted((name, f.get('size'), f.get('preallocation')) for name, f in w.pve.files.get('ocfsdata', {}).items()
                  if f.get('subclusters'))


def _unnamed(w):
    named = {str(v).split(',')[0].split(':', 1)[1] for v in w.pve.guests[101]['config'].values()
             if isinstance(v, str) and v.startswith('ocfsdata:')}
    return [m for m in _made(w) if m[0] not in named]


# --- a config change sent to a node the VM is not on ------------------------------------------------

def test_a_config_change_sent_to_another_node_leaves_no_image_behind(rig):
    for _ in range(5):
        res = rig.mgr.update_vm_config('node2', 101, 'qemu', {'scsi5': 'ocfsdata:500'})
        assert res['success'] is False and 'does not exist' in res['error']
    assert not _unnamed(rig), f'refused config changes left images no VM names: {_unnamed(rig)}'
    # each image was made and deleted again, by the node the call named
    assert rig.logins == ['node2'] * 5
    assert sum(1 for m, p in rig.pve.calls if m == 'DELETE' and p.startswith('/nodes/node2/storage/ocfsdata/')) == 5


def test_through_the_route_a_vm_config_user_leaves_no_image_on_another_node(api, seed, rig):
    m = api.make_fake_manager(cluster_id=CID)
    m.is_connected = True
    m.id = CID
    m.config = types.SimpleNamespace(name='lab')
    m._vm_resources_cache = (time.time(), [{'vmid': 101, 'type': 'qemu', 'node': 'node1', 'name': 'g101',
                                            'status': 'running'}])
    m._node_status_cache = (time.monotonic(), {})
    m.get_vm_config.return_value = {'success': False, 'error': 'not on this node'}
    m.update_vm_config.side_effect = lambda node, vmid, vm_type, updates: rig.mgr.update_vm_config(
        node, vmid, vm_type, updates)
    api.set_manager(CID, m)
    c = api.as_user(seed.user('operator1', role='user', tenant_id='default'))
    for _ in range(3):
        r = c.put(f'/api/clusters/{CID}/vms/node2/qemu/101/config', json={'scsi5': 'ocfsdata:500'})
        assert r.status_code >= 400, r.get_data(as_text=True)
    assert m.update_vm_config.call_count == 3, 'the route did not reach the manager'
    assert not _unnamed(rig), f'a user with vm.config left images on the shared datastore: {_unnamed(rig)}'


def test_the_same_change_on_the_node_of_the_vm_still_attaches_its_image(rig):
    res = rig.mgr.update_vm_config('node1', 101, 'qemu', {'scsi5': 'ocfsdata:500'})
    assert res['success'] is True, res
    assert res['ocfs2_subclusters']['made'] == [{'drive': 'scsi5', 'volume': 'ocfsdata:101/vm-101-disk-1.qcow2',
                                                 'verified': True}]
    assert rig.pve.guests[101]['config']['scsi5'].startswith('ocfsdata:101/vm-101-disk-1.qcow2')
    assert _made(rig) == [('101/vm-101-disk-1.qcow2', 500 * 1024 ** 3, 'falloc')]
    assert not any(m == 'DELETE' for m, _p in rig.pve.calls)


def test_an_image_whose_vm_cannot_be_read_where_it_lives_still_stays(rig):
    # whether the VM names it cannot be told: the image stays and the report says so
    rig.pve.fail.add(('GET', '/nodes/node1/qemu/101/config'))
    _r, rep = S.put(rig.mgr, CID, 'node2', 101, 'https://192.0.2.200:8006/api2/json/nodes/node2/qemu/101/config',
                    {'scsi5': 'ocfsdata:4'})
    assert [m[0] for m in _made(rig)] == ['101/vm-101-disk-1.qcow2']
    assert any('cannot be read, so they stay' in n for n in rep['notes']), rep
    assert not any(m == 'DELETE' for m, _p in rig.pve.calls)


# --- a create with an id another guest has ------------------------------------------------------------

@pytest.mark.parametrize('vmid,where', [
    (200, 'a VM on another node'),
    (300, 'a container on another node'),
    (210, 'a VM on the node of the create'),
])
def test_a_create_with_a_taken_id_leaves_nothing_in_that_guests_directory(rig, vmid, where):
    reps = []
    for _ in range(3):
        resp, rep = S.create(rig.mgr, CID, 'node2', vmid, CREATE_URL, {'vmid': vmid, 'scsi0': 'ocfsdata:500'})
        assert resp.status_code == 500 and 'already exists' in resp.json()['message'], where
        reps.append(rep)
    assert not _made(rig), f'refused creates with the id of {where} left images in its directory: {_made(rig)}'
    assert all(r['made'] == [] and r['fallback'][0]['code'] == 'attach_refused' for r in reps), reps
    # Proxmox VE was asked again with the config as it came, and refused that too
    assert [p for m, p in rig.pve.calls if m == 'POST'] == ['/nodes/node2/qemu'] * 6


def test_a_create_with_a_free_id_still_gets_its_image(rig):
    resp, rep = S.create(rig.mgr, CID, 'node2', 120, CREATE_URL, {'vmid': 120, 'scsi0': 'ocfsdata:16'})
    assert resp.status_code == 200
    assert rep['made'] == [{'drive': 'scsi0', 'volume': 'ocfsdata:120/vm-120-disk-0.qcow2', 'verified': True}]
    assert rig.pve.guests[120]['node'] == 'node2'
    assert [m[0] for m in _made(rig)] == ['120/vm-120-disk-0.qcow2']
