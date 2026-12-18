"""A cross-hypervisor import onto an OCFS2 datastore starts its VM only with the start guard set.

The hookscript of the VM start guard was queued (guard_soon) and the start went out two seconds
later: a slow config read or SSH login left it unset when the VM started. The import sets it
now and waits for the answer; a VM the guard covers and could not get is not started, the
source stays.

MK Dec 2026
"""
import types

import pytest

import pegaprox.core.xhm as xhm
from pegaprox.core import ocfs2_vmguard


class _Pve:
    host, api_port = '10.0.0.9', 8006

    def __init__(self):
        self.puts = []

    def _api_put(self, url, data=None, **kw):
        self.puts.append(data)
        return types.SimpleNamespace(status_code=200, json=lambda: {'data': None}, text='')


def _task():
    return xhm.XHMigrationTask(mid='g1', direction='esxi_to_pve', source_cluster='esxi1', source_node='esx-a',
                               source_vmid=42, target_cluster='pve1', target_node='pve-a', target_storage='ocfsdata')


@pytest.mark.parametrize('answer,started', [('set', True), ('already', True), ('skipped', True), ('failed', False)])
def test_the_vm_is_started_only_once_the_guard_answered(monkeypatch, answer, started):
    asked = []
    monkeypatch.setattr(ocfs2_vmguard, 'guard_vm', lambda mgr, cid, vmid, why='': asked.append((cid, vmid, why)) or answer)
    monkeypatch.setattr(ocfs2_vmguard, 'guard_soon', lambda *a, **k: pytest.fail('queued, not waited for'))
    task = _task()
    got = xhm._attach_pve_volumes(_Pve(), task, 901, [{'vol_id': 'ocfsdata:901/vm-901-disk-0.raw', 'index': 0}])
    assert got is started and asked == [('pve1', 901, 'import')]
    if not started:
        assert task.status == 'failed' and 'start guard' in task.error and 'source VM stays' in task.error


def test_a_guard_that_raises_keeps_the_vm_off(monkeypatch):
    def boom(*a, **k):
        raise TimeoutError('no answer')
    monkeypatch.setattr(ocfs2_vmguard, 'guard_vm', boom)
    task = _task()
    assert xhm._attach_pve_volumes(_Pve(), task, 901, [{'vol_id': 'ocfsdata:901/vm-901-disk-0.raw', 'index': 0}]) is False
