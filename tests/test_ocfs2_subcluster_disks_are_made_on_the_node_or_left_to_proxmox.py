"""New qcow2 disks with subclusters on the OCFS2 datastores that ask for them
(core/ocfs2_subclusters.py, the step 'subdisk').

Where a datastore's option subclusters is on, a drive PegaProx creates there (VM create, add
disk, a new disk in a config change) is made by the node of the VM with qemu-img, 128 KiB
clusters and subclusters and the datastore's preallocation, under a name PegaProx picks after
listing the storage; Proxmox VE then gets that volume with every drive option the caller gave,
and the storage must list it afterwards. Anything that refuses or fails falls back to Proxmox
VE's own allocation of the same drive, and the result says so. A volume made here is deleted
again only when the VM does not name it. The option is off by default; elsewhere, and with it
off, nothing changes.

MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

import _ocfs2_node as N
from _ocfs2_fake_guestdisk import GuestPve, SubdiskShell, linux
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_fill, ocfs2_state
from pegaprox.core import ocfs2_subclusters as S
from pegaprox.core.manager import PegaProxManager

GIB = 1024 ** 3
URL = 'https://192.0.2.200:8006/api2/json/nodes/node1/qemu/101/config'


@pytest.fixture
def rig(db, monkeypatch):
    seed_domain()
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=True)
    ocfs2_state.save_switch('ocfs2_enabled', True)
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(ocfs2_fill, 'config_refusal', lambda *a, **kw: None)
    clock = [1000.0]
    monkeypatch.setattr(S, '_mono', lambda: clock[0])
    monkeypatch.setattr(S, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    pve = GuestPve({101: linux(101)})
    w = type('W', (), {})()
    w.pve, w.mgr, w.steps, w.answer, w.logins = pve, pve.manager(), [], None, []

    def opener(mgr, node):
        w.logins.append(node)
        return SubdiskShell(pve, node, w.answer, w.steps)
    monkeypatch.setattr(S, '_opener', opener)
    return w


def made(w, sid='ocfsdata'):
    return sorted(k for k, f in w.pve.files.get(sid, {}).items() if f['subclusters'])


def puts(w):
    return [c for c in w.mgr._api_put.call_args_list]


# --- the drive goes to the node ------------------------------------------------------------------

def test_a_new_disk_is_made_on_the_node_and_attached_with_every_option_given(rig):
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL,
                      {'scsi1': 'ocfsdata:32,aio=native,iothread=1,discard=on,format=qcow2', 'name': 'x'})
    assert resp.status_code == 200
    (node, doc, timeout), = rig.steps
    assert node == 'node1' and doc == {'STOREID': 'ocfsdata', 'WWID': N.DATA, 'VMID': '101',
                                       'FILE': 'vm-101-disk-1.qcow2', 'SIZE': str(32 * GIB), 'PREALLOC': 'metadata',
                                       'WAIT': '60', 'TAG': doc['TAG']}
    # PVE gets the volume, every option of the caller but the format, which the file names
    assert rig.mgr._api_put.call_args.kwargs['data'] == {
        'scsi1': 'ocfsdata:101/vm-101-disk-1.qcow2,aio=native,iothread=1,discard=on', 'name': 'x'}
    assert rig.pve.guests[101]['config']['scsi1'].startswith('ocfsdata:101/vm-101-disk-1.qcow2')
    assert rep == {'made': [{'drive': 'scsi1', 'volume': 'ocfsdata:101/vm-101-disk-1.qcow2', 'verified': True}],
                   'fallback': []}
    assert made(rig) == ['101/vm-101-disk-1.qcow2']


@pytest.mark.parametrize('mode', ['off', 'metadata', 'falloc', 'full'])
def test_the_datastores_preallocation_goes_to_qemu_img_as_it_is(rig, mode):
    ocfs2_state.update_datastore(CID, 'ocfsdata', preallocation=mode)
    S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4'})
    assert rig.steps[0][1]['PREALLOC'] == mode
    # full writes every byte: the step waits for it by the size
    assert int(rig.steps[0][1]['WAIT']) == (60 if mode != 'full' else 30 + 2 * 4)


def test_the_name_is_the_first_free_one_also_for_two_drives_at_once(rig):
    rig.pve.files['ocfsdata']['101/vm-101-disk-1.raw'] = {'vmid': 101, 'subclusters': False}
    rig.pve.files['ocfsdata']['102/vm-102-disk-2.qcow2'] = {'vmid': 102, 'subclusters': False}
    _r, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4', 'scsi2': 'ocfsdata:8'})
    assert [d['FILE'] for _n, d, _t in rig.steps] == ['vm-101-disk-2.qcow2', 'vm-101-disk-3.qcow2']
    assert [m['volume'] for m in rep['made']] == ['ocfsdata:101/vm-101-disk-2.qcow2',
                                                   'ocfsdata:101/vm-101-disk-3.qcow2']


def test_a_vm_create_names_the_volume_made_and_follows_its_task(rig):
    url = 'https://192.0.2.200:8006/api2/json/nodes/node2/qemu'
    resp, rep = S.create(rig.mgr, CID, 'node2', 120, url, {'vmid': 120, 'scsi0': 'ocfsdata:16,aio=native',
                                                          'scsi1': 'local-lvm:4', 'start': '1'})
    assert resp.status_code == 200 and rig.steps[0][0] == 'node2'
    sent = rig.mgr._api_post.call_args.kwargs['data']
    assert sent['scsi0'] == 'ocfsdata:120/vm-120-disk-0.qcow2,aio=native' and sent['scsi1'] == 'local-lvm:4'
    assert rep['made'] == [{'drive': 'scsi0', 'volume': 'ocfsdata:120/vm-120-disk-0.qcow2', 'verified': True}]
    assert any(p.endswith('/status') and '/tasks/' in p for _m, p in rig.pve.calls)


# --- what stays with Proxmox VE --------------------------------------------------------------------

def test_with_the_option_off_or_on_another_storage_nothing_changes(rig):
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=False)
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4,aio=native'})
    assert rep is None and not rig.steps and not rig.logins
    assert rig.mgr._api_put.call_args.kwargs['data'] == {'scsi1': 'ocfsdata:4,aio=native'}
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=True)
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi2': 'local-lvm:4', 'net0': 'virtio,bridge=vmbr0',
                                                       'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native'})
    assert rep is None and not rig.steps


@pytest.mark.parametrize('setup,drive,code', [
    (lambda w: ocfs2_state.save_switch('ocfs2_enabled', False), 'ocfsdata:4', 'switched_off'),
    (lambda w: None, 'ocfsdata:4,format=raw', 'not_qcow2'),
    (lambda w: w.pve.storages[4].pop('format'), 'ocfsdata:4', 'not_qcow2'),
    (lambda w: None, 'ocfsdata:0.5', 'size_not_whole'),
    (lambda w: ocfs2_state.update_datastore(CID, 'ocfsdata', preallocation='full'), 'ocfsdata:100', 'too_big_for_full'),
    (lambda w: setattr(w, 'answer', 'refused exists vm-101-disk-1.qcow2 is there already'), 'ocfsdata:4', 'exists'),
    (lambda w: setattr(w, 'answer', 'refused not_mounted /mnt/pve/ocfsdata is no OCFS2 mount on this node'),
     'ocfsdata:4', 'not_mounted'),
    (lambda w: setattr(w, 'answer', 'failed qemu-img create ended with exit 1: x'), 'ocfsdata:4', 'step_failed'),
    (lambda w: setattr(w, 'answer', '~~pp-ocfs2-step subdisk 1\n'), 'ocfsdata:4', 'step_failed'),
    (lambda w: w.pve.fail.add(('GET', '/nodes/node1/storage/ocfsdata/content?vmid=101')), 'ocfsdata:4',
     'content_unreadable'),
    (lambda w: w.pve.fail.add(('GET', '/storage')), 'ocfsdata:4', 'storage_unreadable'),
    (lambda w: w.pve.storages[4].update(path='/mnt/pve/ocfsdata/sub'), 'ocfsdata:4', 'storage_differs'),
])
def test_anything_that_refuses_goes_to_proxmox_s_own_allocation_and_says_so(rig, setup, drive, code):
    setup(rig)
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': drive})
    assert resp.status_code == 200
    assert rep['made'] == [] and [(f['drive'], f['code']) for f in rep['fallback']] == [('scsi1', code)], rep
    assert rep['fallback'][0]['why']
    assert rig.mgr._api_put.call_args.kwargs['data'] == {'scsi1': drive}
    assert made(rig) == []


def test_a_node_outside_the_domain_and_a_full_datastore_make_nothing(rig, monkeypatch):
    rig.pve.guests[101]['node'] = 'node4'
    _r, rep = S.put(rig.mgr, CID, 'node4', 101, URL.replace('node1', 'node4'), {'scsi1': 'ocfsdata:4'})
    assert rep['fallback'][0]['code'] == 'node_outside' and not rig.logins
    rig.pve.guests[101]['node'] = 'node1'
    monkeypatch.setattr(ocfs2_fill, 'config_refusal', lambda *a, **kw: 'ocfsdata is 91.0 % full')
    _r, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4'})
    assert rep['fallback'][0]['code'] == 'fill_locked' and not rig.logins


def test_a_vm_id_that_is_not_known_yet_makes_nothing(rig):
    _r, rep = S.put(rig.mgr, CID, 'node1', 'next', URL, {'scsi1': 'ocfsdata:4'})
    assert rep['fallback'][0]['code'] == 'vmid_unknown' and not rig.logins


def test_a_login_that_fails_is_a_fallback_too(rig, monkeypatch):
    from pegaprox.core import nodejobs

    def no_login(mgr, node):
        raise nodejobs.NodeError('node node1: PegaProx cannot log in over SSH')
    monkeypatch.setattr(S, '_opener', no_login)
    _r, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4'})
    assert rep['fallback'][0]['code'] == 'step_failed' and 'log in' in rep['fallback'][0]['why']


# --- after the call --------------------------------------------------------------------------------

def test_an_attach_proxmox_refuses_removes_the_image_and_lets_proxmox_allocate(rig):
    rig.pve.put_refuses = lambda vmid, data: 'storage busy' if '/vm-' in str(data.get('scsi1')) else None
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4,aio=native'})
    assert resp.status_code == 200
    assert rep['made'] == [] and rep['fallback'][0]['code'] == 'attach_refused'
    # the image is gone, and PVE allocated a plain disk of its own
    assert made(rig) == []
    assert any(m == 'DELETE' for m, _p in rig.pve.calls)
    assert rig.pve.guests[101]['config']['scsi1'] == 'ocfsdata:101/vm-101-disk-1.qcow2,aio=native'
    assert rig.pve.files['ocfsdata']['101/vm-101-disk-1.qcow2']['subclusters'] is False


def test_an_image_the_vm_names_stays_whatever_the_call_said(rig):
    rig.pve.pending[101] = {'scsi1': 'ocfsdata:101/vm-101-disk-1.qcow2,aio=native'}
    rig.pve.put_refuses = lambda vmid, data: 'hotplug failed'
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4'})
    assert resp.status_code == 500
    assert made(rig) == ['101/vm-101-disk-1.qcow2'] and not any(m == 'DELETE' for m, _p in rig.pve.calls)
    assert 'kept' in rep['notes'][0]
    # one the VM may name but cannot be read: it stays too
    rig.pve.fail.add(('GET', '/nodes/node1/qemu/101/pending'))
    rig.pve.pending.clear()
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi2': 'ocfsdata:4'})
    assert made(rig) == ['101/vm-101-disk-1.qcow2', '101/vm-101-disk-2.qcow2'] and 'cannot be read' in rep['notes'][0]


def test_images_the_vm_does_not_name_after_a_failed_call_go_and_are_said(rig):
    # PVE kept scsi1 as pending and failed before it reached scsi2
    rig.pve.pending[101] = {'scsi1': 'ocfsdata:101/vm-101-disk-1.qcow2'}
    rig.pve.put_refuses = lambda vmid, data: 'allocation of scsi3 failed'
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4', 'scsi2': 'ocfsdata:4'})
    assert resp.status_code == 500
    assert made(rig) == ['101/vm-101-disk-1.qcow2']
    assert [m['volume'] for m in rep['made']] == ['ocfsdata:101/vm-101-disk-1.qcow2']
    assert any('ocfsdata:101/vm-101-disk-2.qcow2 was named by nothing and is deleted again' == n for n in rep['notes'])
    # no second call: what PVE kept stays as it is
    assert len(puts(rig)) == 1


def _no_answer(real, exc):
    """A transport that raises once a request names a volume PegaProx made, as requests does on a
    read timeout; with apply, PVE carries the call out first."""
    def call(url, apply=False, **kw):
        if '/vm-' in str((kw.get('data') or {}).values()):
            if apply:
                real(url, **kw)
            raise exc('Read timed out. (read timeout=10)')
        return real(url, **kw)
    return call


def test_a_call_that_gets_no_answer_deletes_nothing_and_says_which_images_stay(rig):
    import requests
    real = rig.mgr._api_put.side_effect
    rig.mgr._api_put.side_effect = _no_answer(real, requests.exceptions.ReadTimeout)
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:64,aio=native'})
    assert resp.status_code == 504 and 'Read timed out' in resp.text
    # PVE may still take it: the image stays, no second call, no delete
    assert made(rig) == ['101/vm-101-disk-1.qcow2'] and len(puts(rig)) == 1
    assert not any(m == 'DELETE' for m, _p in rig.pve.calls)
    assert rep['made'] == [{'drive': 'scsi1', 'volume': 'ocfsdata:101/vm-101-disk-1.qcow2', 'verified': None}]
    assert 'gave no answer (ReadTimeout)' in rep['notes'][0] and 'ocfsdata:101/vm-101-disk-1.qcow2 stay' in \
        rep['notes'][0]
    # one PVE did take: the report says the VM names it
    rig.mgr._api_put.side_effect = lambda url, **kw: _no_answer(real, requests.exceptions.ReadTimeout)(
        url, apply=True, **kw)
    _resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi2': 'ocfsdata:4'})
    assert rep['notes'] == ['Proxmox VE gave no answer (ReadTimeout); the VM names '
                            'ocfsdata:101/vm-101-disk-2.qcow2 already']


def _proxied(real, status, text='', apply=False):
    """A transport whose call naming a volume PegaProx made gets `status` from a proxy that lost
    the node behind it; with apply that node carries the call out all the same."""
    import json
    import types

    def call(url, **kw):
        if '/vm-' in str((kw.get('data') or {}).values()):
            if apply:
                real(url, **kw)
            return types.SimpleNamespace(status_code=status, text=text, json=lambda: json.loads(text))
        return real(url, **kw)
    return call


@pytest.mark.parametrize('status,text', [(596, ''), (595, ''), (599, ''), (502, '<html>Bad Gateway</html>'),
                                         (503, '{"data": null}'), (504, '<html>Gateway Time-out</html>'),
                                         (500, '<html>Internal Server Error</html>'),
                                         (500, '{"error": "upstream timed out"}')])
def test_an_answer_that_does_not_say_how_the_call_ended_deletes_nothing(rig, status, text):
    # pveproxy gave up forwarding to the node, which took the call afterwards
    real = rig.mgr._api_put.side_effect
    rig.mgr._api_put.side_effect = _proxied(real, status, text)
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4,aio=native'})
    assert resp.status_code == status
    assert made(rig) == ['101/vm-101-disk-1.qcow2'] and len(puts(rig)) == 1
    assert not any(m == 'DELETE' for m, _p in rig.pve.calls) and rep['fallback'] == []
    assert f'Proxmox VE answered {status}' in rep['notes'][0] and 'stay on the datastore' in rep['notes'][0]
    # the same for a create
    rig.mgr._api_post.side_effect = _proxied(rig.mgr._api_post.side_effect, status, text)
    url = 'https://192.0.2.200:8006/api2/json/nodes/node1/qemu'
    resp, rep = S.create(rig.mgr, CID, 'node1', 140, url, {'vmid': 140, 'scsi0': 'ocfsdata:16'})
    assert resp.status_code == status and rig.mgr._api_post.call_count == 1
    assert made(rig) == ['101/vm-101-disk-1.qcow2', '140/vm-140-disk-0.qcow2']
    assert not any(m == 'DELETE' for m, _p in rig.pve.calls)


def test_a_call_proxmox_refused_itself_still_falls_back(rig):
    import json
    import types
    real = rig.mgr._api_put.side_effect
    body = {'data': None, 'errors': {'scsi1': 'invalid format'}}

    def refused(url, **kw):
        if '/vm-' in str((kw.get('data') or {}).values()):
            return types.SimpleNamespace(status_code=400, text=json.dumps(body), json=lambda: body)
        return real(url, **kw)
    rig.mgr._api_put.side_effect = refused
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4'})
    assert resp.status_code == 200 and rep['fallback'][0]['code'] == 'attach_refused' and made(rig) == []


def test_a_second_call_that_gets_no_answer_is_no_answer_too(rig):
    # the first call is refused, the one with the config as it came times out: it may still be done
    import requests
    rig.pve.put_refuses = lambda vmid, data: 'storage busy' if '/vm-' in str(data.get('scsi1')) else None
    real = rig.mgr._api_put.side_effect

    def second(url, **kw):
        if '/vm-' not in str((kw.get('data') or {}).values()):
            real(url, **kw)
            raise requests.exceptions.ReadTimeout('Read timed out. (read timeout=15)')
        return real(url, **kw)
    rig.mgr._api_put.side_effect = second
    resp, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4'})
    assert resp.status_code == 504 and 'Read timed out' in resp.text
    assert len(puts(rig)) == 2 and rep['fallback'][0]['code'] == 'attach_refused'
    assert any('calling Proxmox VE again' in n and 'ReadTimeout' in n for n in rep['notes'])


def test_a_create_that_gets_no_answer_keeps_its_image_and_the_manager_says_so(rig):
    import requests
    real = rig.mgr._api_post.side_effect
    m = _manager(rig.pve)
    m._api_post = _no_answer(lambda url, **kw: rig.pve.request('POST', url, **kw), requests.exceptions.ConnectionError)
    res = m.create_vm('node1', {'vmid': 130, 'name': 'n', 'cores': 1, 'sockets': 1, 'memory': 512,
                                'disk_size': '16', 'storage': 'ocfsdata', 'disk_format': 'qcow2'})
    assert res['success'] is False and 'Read timed out' in res['error']
    assert res['ocfs2_subclusters']['made'][0]['volume'] == 'ocfsdata:130/vm-130-disk-0.qcow2'
    assert 'stay on the datastore' in res['ocfs2_subclusters']['notes'][0]
    assert made(rig) == ['130/vm-130-disk-0.qcow2']
    # without an image of PegaProx the error goes its old way
    rig.mgr._api_post.side_effect = lambda url, **kw: (_ for _ in ()).throw(requests.exceptions.ConnectionError('x'))
    with pytest.raises(requests.exceptions.ConnectionError):
        S.create(rig.mgr, CID, 'node1', 131, 'https://192.0.2.200:8006/api2/json/nodes/node1/qemu',
                 {'vmid': 131, 'scsi0': 'local-lvm:4'})
    rig.mgr._api_post.side_effect = real


def test_a_create_whose_task_failed_and_left_no_vm_goes_again_without_the_image(rig):
    rig.pve.task_exit['qmcreate'] = 'unable to create VM 120 - got lock timeout'
    url = 'https://192.0.2.200:8006/api2/json/nodes/node1/qemu'
    resp, rep = S.create(rig.mgr, CID, 'node1', 120, url, {'vmid': 120, 'scsi0': 'ocfsdata:16,aio=native'})
    assert resp.status_code == 200
    assert rig.mgr._api_post.call_count == 2
    assert rig.mgr._api_post.call_args.kwargs['data']['scsi0'] == 'ocfsdata:16,aio=native'
    assert rep['fallback'][0]['code'] == 'attach_refused' and made(rig) == []


def test_a_create_whose_vm_is_there_after_a_failed_start_keeps_its_images(rig):
    rig.pve.task_exit['qmcreate'] = 'start failed: no such bridge'
    url = 'https://192.0.2.200:8006/api2/json/nodes/node1/qemu'
    resp, rep = S.create(rig.mgr, CID, 'node1', 120, url, {'vmid': 120, 'scsi0': 'ocfsdata:16', 'start': '1'})
    assert rig.mgr._api_post.call_count == 1 and made(rig) == ['120/vm-120-disk-0.qcow2']
    assert rep['made'][0]['verified'] is True and 'kept' in rep['notes'][0]


def test_a_create_proxmox_refused_at_once_goes_again_without_the_image(rig):
    url = 'https://192.0.2.200:8006/api2/json/nodes/node1/qemu'
    resp, rep = S.create(rig.mgr, CID, 'node1', 101, url, {'vmid': 101, 'scsi0': 'ocfsdata:16'})
    assert resp.status_code == 500 and rig.mgr._api_post.call_count == 2
    assert made(rig) == [] and rep['fallback'][0]['code'] == 'attach_refused'


def test_an_image_the_storage_does_not_list_afterwards_is_said(rig):
    real = rig.pve._content
    rig.pve._content = lambda sid, vmid=None: [r for r in real(sid, vmid) if 'disk-1' not in r['volid']] \
        if len(rig.steps) else real(sid, vmid)
    _r, rep = S.put(rig.mgr, CID, 'node1', 101, URL, {'scsi1': 'ocfsdata:4'})
    assert rep['made'][0]['verified'] is False and 'not listed' in rep['notes'][0]


# --- the manager's calls go through it ---------------------------------------------------------------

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


def test_add_disk_create_and_a_config_change_each_make_their_new_disk_on_the_node(rig):
    m = _manager(rig.pve)
    res = m.add_disk('node1', 101, 'qemu', {'disk_id': 'scsi1', 'storage': 'ocfsdata', 'size': 8, 'iothread': True,
                                            'format': 'qcow2'})
    assert res['success'] is True, res
    assert rig.pve.guests[101]['config']['scsi1'] == 'ocfsdata:101/vm-101-disk-1.qcow2,iothread=1,aio=native'
    assert res['ocfs2_subclusters']['made'][0]['drive'] == 'scsi1'
    res = m.update_vm_config('node1', 101, 'qemu', {'scsi2': 'ocfsdata:4'})
    assert res['success'] is True and res['ocfs2_subclusters']['made'][0]['volume'] == \
        'ocfsdata:101/vm-101-disk-2.qcow2'
    res = m.create_vm('node1', {'vmid': 130, 'name': 'n', 'cores': 1, 'sockets': 1, 'memory': 512,
                                'disk_size': '16', 'storage': 'ocfsdata', 'disk_format': 'qcow2'})
    assert res['success'] is True and res['ocfs2_subclusters']['made'][0]['volume'] == \
        'ocfsdata:130/vm-130-disk-0.qcow2'
    assert made(rig) == ['101/vm-101-disk-1.qcow2', '101/vm-101-disk-2.qcow2', '130/vm-130-disk-0.qcow2']
    # a container keeps Proxmox VE's own allocation
    rig.steps.clear()
    m.add_disk('node1', 101, 'lxc', {'storage': 'ocfsdata', 'size': 8})
    assert not rig.steps


def test_without_a_subcluster_datastore_the_calls_read_nothing_more(rig):
    ocfs2_state.update_datastore(CID, 'ocfsdata', subclusters=False)
    m = _manager(rig.pve)
    before = len(rig.pve.calls)
    m.update_vm_config('node1', 101, 'qemu', {'memory': 4096})
    m.add_disk('node1', 101, 'qemu', {'disk_id': 'scsi3', 'storage': 'local-lvm', 'size': 8})
    # the aio part may look up an unknown storage; this part lists nothing and logs in nowhere
    assert [p for _m, p in rig.pve.calls[before:] if '/content' in p] == [] and not rig.logins
    assert 'ocfs2_subclusters' not in m.add_disk('node1', 101, 'qemu', {'disk_id': 'scsi4', 'storage': 'ocfsdata',
                                                                       'size': 8})
