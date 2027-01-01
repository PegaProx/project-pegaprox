"""A guest moved onto Proxmox VE holds its VMID before anything is stored under it.

The XCP-ng and the ESXi leg of the cross-hypervisor migration read /cluster/nextid, which
reserves nothing, allocated and filled every disk under that number and created the VM
last. For the hours of the copy the number was free: nextid and the create dialog offered
it to anyone, a guest made meanwhile got it, and the copied disks showed as that guest's
own volumes, attachable and readable by whoever it belonged to. A run that failed left them
there for the next guest. The VM is made first now, without a disk and with the move named
in its notes; a refused create goes again under the next free number, and a run that fails
afterwards names the VM that holds what it copied. The Incus leg has the same order
(tests/test_xhm_incus_to_pve_vm.py).

On the node and Proxmox VE fakes of
tests/test_xhm_target_volumes_are_allocated_raw_on_every_storage.py. MK Jan 2027
"""
import types

import pytest
import requests

import pegaprox.core.xhm as xhm
import test_xhm_target_volumes_are_allocated_raw_on_every_storage as raw

VMID = raw.VMID


class _Events:
    """One timeline of what the node and the API were asked, in order."""

    def __init__(self):
        self.seen = []

    def node(self, base):
        events = self

        class _N(base):
            def exec_command(self, cmd, timeout=None, **kw):
                if cmd.startswith('pvesm alloc'):
                    events.seen.append(('alloc', cmd.split()[3]))
                return super().exec_command(cmd, timeout, **kw)
        return _N

    def pve(self, base):
        events = self

        class _P(base):
            def _api_post(self, url, data=None, **kw):
                if url.endswith('/qemu'):
                    events.seen.append(('create', str(data['vmid'])))
                return super()._api_post(url, data, **kw)

            def _api_put(self, url, data=None, **kw):
                events.seen.append(('attach', url.split('/qemu/')[1].split('/')[0]))
                return super()._api_put(url, data, **kw)
        return _P


def _run(monkeypatch, leg, node, pve, nextid=None, disks=1, then=None):
    """A run of leg ('xcpng' or 'esxi'); nextid: the answers /cluster/nextid gives, in turn."""
    raw._common(monkeypatch, node, pve)
    if nextid:
        answers = iter(nextid)
        monkeypatch.setattr(xhm, '_next_pve_vmid', lambda mgr: next(answers))
    freed = []
    monkeypatch.setattr(xhm, '_pve_node_exec', lambda mgr, n, cmd, **kw: freed.append(cmd) or (0, '', ''))
    if leg == 'esxi':
        esxi = raw._Esxi()
        esxi.disks = disks
        monkeypatch.setitem(xhm.cluster_managers, 'esxi1', esxi)
        task = xhm.XHMigrationTask('c0ffee02', 'esxi_to_pve', 'esxi1', 'esx-a', '42', 'pve-c1', 'pve-a',
                                   node.storage_id)
        node.task = task
        xhm._run_esxi_to_pve(task)
        return task, freed
    rec = raw._xcp_vm(VBDs=[f'OpaqueRef:vbd-{n}' for n in range(disks)])
    monkeypatch.setitem(xhm.cluster_managers, 'xcp1', raw._xcp_source(rec))
    task = xhm.XHMigrationTask('c0ffee01', 'xcpng_to_pve', 'xcp1', '', '7', 'pve-c1', 'pve-a', node.storage_id)
    exports = []

    def get(url, **kw):
        exports.append(url)
        if then:
            then(task, len(exports))
        return raw._Export(1 << 20)
    monkeypatch.setattr(requests, 'get', get)
    xhm._run_xcpng_to_pve(task)
    return task, freed


# --------------------------------------------------------------------------- the order

@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
def test_the_vm_is_made_before_the_first_volume_and_gets_the_disks_after(monkeypatch, leg):
    ev = _Events()
    node, pve = ev.node(raw._Node)('lvm-thick'), ev.pve(raw._Pve)()
    task, _ = _run(monkeypatch, leg, node, pve, disks=2)
    assert task.phase == 'completed', task.error
    kinds = [k for k, _ in ev.seen]
    assert kinds == ['create', 'alloc', 'alloc', 'attach', 'attach'], ev.seen
    assert {v for _, v in ev.seen} == {str(VMID)}
    # the phases as they ran: the VM, then its disks
    assert list(task.phase_times)[:4] == ['planning', 'creating', 'transfer', 'attaching'], task.phase_times
    assert f'(migration {task.id})' in pve.created[0]['description']


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
def test_a_create_refused_while_nextid_moves_on_goes_again_under_the_new_number(monkeypatch, leg):
    class _TakenOnce(raw._Pve):
        def _api_post(self, url, data=None, **kw):
            if url.endswith('/qemu') and str(data['vmid']) == str(VMID):
                self.created.append(data)
                return raw._Answer(500, message=f'unable to create VM {VMID} - VM {VMID} already exists')
            return super()._api_post(url, data, **kw)
    ev = _Events()
    node, pve = ev.node(raw._Node)('lvm-thick'), ev.pve(_TakenOnce)()
    task, _ = _run(monkeypatch, leg, node, pve, nextid=[VMID, VMID + 1])
    assert task.phase == 'completed', task.error
    assert [str(c['vmid']) for c in pve.created] == [str(VMID), str(VMID + 1)]
    assert task.target_vmid == VMID + 1
    assert [v for k, v in ev.seen if k == 'alloc'] == [str(VMID + 1)], ev.seen


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
def test_a_create_refused_with_nextid_unchanged_stores_nothing(monkeypatch, leg):
    node, pve = raw._Node('lvm-thick'), raw._Pve(create_status=500)
    task, _ = _run(monkeypatch, leg, node, pve, nextid=[VMID, VMID])
    assert task.phase == 'failed' and 'nothing was copied' in task.error, task.error
    assert raw._allocs(node) == [] and raw._writes(node) == [] and len(pve.created) == 1


def test_a_create_without_an_answer_is_read_back_and_never_sent_again(monkeypatch):
    class _LostAnswer(raw._Pve):
        def _api_post(self, url, data=None, **kw):
            r = super()._api_post(url, data, **kw)
            if url.endswith('/qemu'):
                raise requests.exceptions.ConnectionError('the answer was lost')
            return r

        def _api_get(self, url, **kw):
            if url.endswith(f'/qemu/{VMID}/config') and self.created:
                return raw._Answer(200, {'name': 'web-01', 'description': self.created[-1]['description']})
            return super()._api_get(url, **kw)
    monkeypatch.setattr(xhm, '_READ_BACK_WAIT', 0)
    node, pve = raw._Node('lvm-thick'), _LostAnswer()
    task, _ = _run(monkeypatch, 'xcpng', node, pve)
    assert task.phase == 'completed', task.error
    assert len(pve.created) == 1 and pve.attached


# --------------------------------------------------------------------------- after the create

def test_a_run_whose_second_disk_fails_leaves_the_first_with_the_vm_it_made(monkeypatch):
    class _SecondRefused(raw._Node):
        def exec_command(self, cmd, timeout=None, **kw):
            if cmd.startswith('pvesm alloc') and raw._allocs(self):
                self.alloc = raw.OFFLINE
            return super().exec_command(cmd, timeout, **kw)
    node, pve = _SecondRefused('lvm-thick'), raw._Pve()
    task, _ = _run(monkeypatch, 'xcpng', node, pve, disks=2)
    assert task.phase == 'failed' and 'is not online' in task.error, task.error
    # what the copy stored is under the number the move's VM holds, and the error says so
    assert len(pve.created) == 1 and str(pve.created[0]['vmid']) == str(VMID)
    assert f'VM {VMID} on pve-a, made for this move, holds the copied volumes (san-lvm:vm-{VMID}-disk-0)' \
        in task.error, task.error


def test_a_cancel_before_any_disk_names_the_empty_vm(monkeypatch):
    def cancel(task, exports):
        task.cancel_event.set()
    node, pve = raw._Node('lvm-thick'), raw._Pve()
    task, _ = _run(monkeypatch, 'xcpng', node, pve, then=cancel)
    assert task.phase == 'failed' and task.error.startswith('Cancelled'), task.error
    assert f'VM {VMID} on pve-a, made for this move' in task.error and len(pve.created) == 1


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
def test_a_vm_that_is_no_longer_the_moves_gets_no_disk(monkeypatch, leg):
    """The move's VM was deleted during the copy and a guest made at its number: the copied
    volumes go to nobody and are freed."""
    class _Replaced(raw._Pve):
        def _api_get(self, url, **kw):
            if url.endswith(f'/qemu/{VMID}/config'):
                return raw._Answer(200, {'name': 'theirs', 'smbios1': 'uuid=1b6e5a4c-0000-4000-8000-000000000001'})
            return super()._api_get(url, **kw)
    node, pve = raw._Node('lvm-thick'), _Replaced()
    task, freed = _run(monkeypatch, leg, node, pve)
    assert task.phase == 'failed' and 'is no longer the VM this move made' in task.error, task.error
    assert pve.attached == []
    assert freed == [f'pvesm free {node.raw}'] and 'the copied volumes were freed' in task.error
