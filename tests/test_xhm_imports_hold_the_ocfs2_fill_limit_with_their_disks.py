"""A cross-hypervisor import onto Proxmox VE counts its disks against the fill limit of an
OCFS2 datastore before its first allocation.

The route refused a datastore that was at its limit already, with no sizes: an import that
would take an unlocked datastore from 75% past an 80% limit went on to allocate and write.
Both runners that land on Proxmox VE ask now, with the sizes of the planning step.

MK Dec 2026
"""
import pegaprox.core.xhm as xhm
from pegaprox.core import ocfs2_fill

REFUSED = 'ocfsdata would go from 75% to 85% full, past its fill limit of 80%.'


class _Esxi:
    is_connected = True
    host = 'esx.local'

    class config:
        ssh_user = 'root'
        pass_ = 'pw'
        ssh_key = ''
        ssh_port = 22

    def get_vm_disks_for_export(self, vmid):
        return {'data': {'name': 'web01', 'guest_os': 'ubuntu64Guest', 'memory_mb': 1024, 'cpu_count': 1,
                         'disks': [{'vmdk_file': '[ds1] web01/web01.vmdk', 'capacity_bytes': 6 << 30,
                                    'capacity_gb': 6, 'label': 'd1'},
                                   {'vmdk_file': '[ds1] web01/web01_1.vmdk', 'capacity_bytes': 4 << 30,
                                    'capacity_gb': 4, 'label': 'd2'}]}}


class _Pve(_Esxi):
    api_port = 8006
    host = '10.0.0.9'


def test_an_esxi_import_whose_disks_would_pass_the_limit_allocates_nothing(monkeypatch):
    seen, reached = [], []
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda mgr, cid, targets, action='copy', adds=None: (
        seen.append((cid, list(targets), action, dict(adds or {}))) or REFUSED))
    monkeypatch.setitem(xhm.cluster_managers, 'esxi1', _Esxi())
    monkeypatch.setitem(xhm.cluster_managers, 'pve1', _Pve())
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda mgr, node: reached.append('ip') or '10.0.0.9')
    monkeypatch.setattr(xhm, '_next_pve_vmid', lambda mgr: reached.append('vmid') or 137)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **k: reached.append('ssh'))
    task = xhm.XHMigrationTask(
        mid='cafe1234', direction='esxi_to_pve', source_cluster='esxi1', source_node='esx-a',
        source_vmid=42, target_cluster='pve1', target_node='pve-a', target_storage='ocfsdata')
    xhm._run_esxi_to_pve(task)
    assert task.status == 'failed' and REFUSED in task.error and 'Nothing was created' in task.error
    assert seen == [('pve1', ['ocfsdata'], 'import', {'ocfsdata': 10 << 30})]
    assert reached == [] and not task.target_vmid


def test_an_esxi_import_that_fits_goes_on(monkeypatch):
    monkeypatch.setattr(ocfs2_fill, 'refusal', lambda *a, **k: None)
    monkeypatch.setitem(xhm.cluster_managers, 'esxi1', _Esxi())
    monkeypatch.setitem(xhm.cluster_managers, 'pve1', _Pve())
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda mgr, node: '10.0.0.9')
    monkeypatch.setattr(xhm, '_next_pve_vmid', lambda mgr: 137)

    def _stop(*a, **kw):
        raise RuntimeError('stop here')
    monkeypatch.setattr(xhm, '_connect_ssh', _stop)
    task = xhm.XHMigrationTask(
        mid='cafe1235', direction='esxi_to_pve', source_cluster='esxi1', source_node='esx-a',
        source_vmid=42, target_cluster='pve1', target_node='pve-a', target_storage='ocfsdata')
    xhm._run_esxi_to_pve(task)
    assert task.target_vmid == 137


def test_both_runners_onto_proxmox_ask_before_their_first_allocation():
    import inspect
    for fn in (xhm._run_esxi_to_pve, xhm._run_xcpng_to_pve):
        src = inspect.getsource(fn)
        assert src.index('_ocfs2_fill_refusal(tgt_mgr, task,') < src.index('_alloc_raw_volume('), fn.__name__
        assert src.index('_ocfs2_fill_refusal(tgt_mgr, task,') < src.index('_next_pve_vmid(tgt_mgr)'), fn.__name__
