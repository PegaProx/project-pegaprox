"""A container from Proxmox VE to Incus (core/xhm_incus_ct.py, pve_to_incus with vm_type lxc):
the plan and what it refuses, the run from the vzdump on the node to the CT on the member
asked for, the source destroyed only once the new CT is read back (and runs when asked), and
nothing left on any other exit: a vzdump that fails or stops early, a cancel, too little room.

On the Incus lab fake with real 7.0.2 tarballs and the Proxmox VE stub (tests/_xhm_ct_env.py).
MK Dec 2026 (#542, phase 4a)
"""
import io
import os
import tarfile

import pytest

from _incus_fake_tar import default_rootfs
from _xhm_ct_env import (ADMIN, CID, PVE, VZDUMP, imports, incus, lab, make_task, owners, pve, quick,  # noqa: F401
                         run, tar_of, vzdump_gives)
from pegaprox.core import incus_tarball as tb, xhm_incus_ct as ct
from pegaprox.core.incus_backups import import_busy

NET = {'vmbr0': 'incusbr0'}
MAC = 'BC:24:11:00:00:02'


def _ct(pve, vmid=200, **kw):
    kw.setdefault('rootfs', default_rootfs('web9'))
    return pve.add_ct(vmid, node='pve2', hostname=kw.pop('hostname', 'web9'), **kw)


def _move(tmp_path, vmid=200, **kw):
    kw.setdefault('network_map', NET)
    kw.setdefault('target_member', 'incus-2')
    return make_task(tmp_path, 'pve_to_incus', vmid, source_node='pve2', **kw)


def _vzdumps(pve):
    return [r.argv for r in pve.runs if r.argv and r.argv[0] == 'vzdump']


def _plan(vmid=200, **kw):
    return ct.plan_pve_ct_to_incus(PVE, kw.pop('node', 'pve2'), str(vmid), CID, vm_type='lxc', caller=None,
                                   target_caller=kw.pop('target_caller', ADMIN))


# -- the run --------------------------------------------------------------------------------

def test_a_pve_ct_lands_on_the_member_asked_for_with_its_rootfs_owners_and_config(incus, lab, pve, quick, tmp_path):
    _ct(pve, memory=256, cores=2, size_gb=1, extra={'features': 'nesting=1'})
    t = run(_move(tmp_path))
    assert t.status == 'completed', (t.error, t.log_lines)
    inst = lab.instance('web9')
    assert inst['location'] == 'incus-2' and inst['type'] == 'container'
    assert owners(inst['_content']) == owners(default_rootfs('web9'))
    cfg = inst['config']
    assert (cfg['limits.memory'], cfg['limits.cpu'], cfg['security.nesting']) == ('256MiB', '2', 'true')
    assert 'security.privileged' not in cfg and inst['profiles'] == []
    devs = inst['devices']
    assert devs['root'] == {'type': 'disk', 'path': '/', 'pool': 'local', 'size': str(1 << 30)}
    assert devs['eth0'] == {'type': 'nic', 'network': 'incusbr0', 'name': 'eth0'}      # no MAC: the source stays
    assert _vzdumps(pve) == [VZDUMP]
    [up] = imports(lab)
    assert up.headers['X-Incus-name'] == 'web9' and up.body[:2] == b'\x1f\x8b'
    assert incus.xhm_guest_spec(t.target_vmid, 'lxc')['name'] == 'web9'
    assert 200 in pve.guests and pve.guests[200]['status'] == 'stopped'
    assert not os.path.exists(t.scratch) and not import_busy(CID) and incus._bk_held() == {}


def test_without_a_member_the_one_with_the_most_room_on_the_pool_takes_it(incus, lab, pve, quick, tmp_path):
    lab.members['incus-3']['_pools']['local'] = (1 << 30, 22 << 30)
    assert incus.refresh_cache(force=True)
    _ct(pve)
    t = run(_move(tmp_path, target_member=''))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert lab.instance('web9')['location'] == 'incus-3' == t.target_member == t.target_node


def test_remove_source_destroys_the_pve_ct_once_the_new_one_runs_and_keeps_the_mac(incus, lab, pve, quick, tmp_path,
                                                                                    monkeypatch):
    _ct(pve)
    seen = []
    real = pve._api_delete

    def delete(url, **kw):
        seen.append((url.split('/api2/json', 1)[1], lab.instance('web9')['status']))
        return real(url, **kw)
    monkeypatch.setattr(pve, '_api_delete', delete)
    t = run(_move(tmp_path, start_after=True, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert seen == [('/nodes/pve2/lxc/200?purge=1&destroy-unreferenced-disks=1', 'Running')]
    assert 200 not in pve.guests
    assert lab.instance('web9')['devices']['eth0']['hwaddr'] == MAC.lower()


def test_a_lost_answer_of_the_source_destroy_is_read_back_and_not_sent_again(incus, lab, pve, quick, tmp_path,
                                                                             monkeypatch):
    import threading
    _ct(pve)
    real, sent = pve._api_delete, []

    def delete(url, **kw):
        # PVE took it and runs the destroy as a task, the answer never came
        sent.append(url)
        threading.Timer(0.3, lambda: real(url, **kw)).start()
        raise ConnectionError('the answer was lost')
    monkeypatch.setattr(pve, '_api_delete', delete)
    t = run(_move(tmp_path, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert 'Source CT 200 destroyed on Proxmox VE' in '\n'.join(t.log_lines), t.log_lines
    assert 200 not in pve.guests and len(sent) == 1


def test_a_destroy_whose_outcome_cannot_be_read_is_said_to_be_unknown(incus, lab, pve, quick, tmp_path,
                                                                       monkeypatch):
    _ct(pve)
    monkeypatch.setattr(ct, 'DELETE_WAIT', 0.2)

    def delete(url, **kw):
        raise ConnectionError('the answer was lost')
    monkeypatch.setattr(pve, '_api_delete', delete)
    monkeypatch.setattr(ct, '_pve_ct_gone', lambda mgr, node, vmid: None)
    t = run(_move(tmp_path, remove_source=True))
    text = '\n'.join(t.log_lines)
    assert 'Whether source CT 200 was destroyed could not be read' in text, t.log_lines
    assert 'remove it there' not in text


def test_a_new_ct_that_does_not_start_keeps_the_source(incus, lab, pve, quick, tmp_path):
    _ct(pve)
    lab.fail('/1.0/instances/web9/state', method='PUT', status=500, message='Failed to start (fake)', times=None)
    t = run(_move(tmp_path, start_after=True, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert 200 in pve.guests and not [c for c in pve.calls if c[0] == 'DELETE']
    assert any('does not run - the source CT 200 stays' in line for line in t.log_lines)


@pytest.mark.parametrize('change', ['config', 'running'])
def test_a_source_that_changed_after_the_copy_stays(incus, lab, pve, quick, tmp_path, monkeypatch, change):
    _ct(pve)
    real = incus.xhm_import

    def changed(*a, **kw):
        out = real(*a, **kw)
        if change == 'config':
            pve.guests[200]['config']['memory'] = '1024'
        else:
            pve.guests[200]['status'] = 'running'
        return out
    monkeypatch.setattr(incus, 'xhm_import', changed)
    t = run(_move(tmp_path, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert 200 in pve.guests and not [c for c in pve.calls if c[0] == 'DELETE']
    assert any('left in place' in line for line in t.log_lines)


# -- what is left on the other exits --------------------------------------------------------

def test_a_cancel_while_the_rootfs_spools_leaves_nothing_anywhere(incus, lab, pve, quick, tmp_path, monkeypatch):
    _ct(pve)
    t = _move(tmp_path)
    real = incus.xhm_import

    def cancelled(*a, **kw):
        seen = kw['progress']

        def progress(stage, done, total):
            t.cancel_event.set()
            seen(stage, done, total)
        return real(*a, **dict(kw, progress=progress))
    monkeypatch.setattr(incus, 'xhm_import', cancelled)
    run(t)
    assert t.status == 'failed' and t.error.startswith('Cancelled'), t.error
    assert ('default', 'web9') not in lab.instances and imports(lab) == []
    assert not os.path.exists(t.scratch) and not import_busy(CID) and incus._bk_held() == {}
    assert 200 in pve.guests


def test_a_cancel_once_the_ct_is_imported_takes_it_back(incus, lab, pve, quick, tmp_path, monkeypatch):
    _ct(pve)
    t = _move(tmp_path, remove_source=True)
    real = incus.xhm_import

    def then_cancel(*a, **kw):
        out = real(*a, **kw)
        t.cancel_event.set()
        return out
    monkeypatch.setattr(incus, 'xhm_import', then_cancel)
    run(t)
    assert t.status == 'failed' and t.error.startswith('Cancelled'), t.error
    assert ('default', 'web9') not in lab.instances and len(imports(lab)) == 1
    assert 200 in pve.guests and not os.path.exists(t.scratch)


def test_a_vzdump_that_fails_imports_nothing_and_says_why(incus, lab, pve, quick, tmp_path):
    _ct(pve)
    pve.fail_run('^vzdump ', rc=255, stderr='ERROR: Backup of VM 200 failed - unable to open the rootfs\n')
    t = run(_move(tmp_path))
    assert t.status == 'failed' and 'exit code 255' in t.error and 'unable to open the rootfs' in t.error, t.error
    assert imports(lab) == [] and ('default', 'web9') not in lab.instances and not os.path.exists(t.scratch)


def _cut_at_a_member(data, keep):
    """The first `keep` members of a tar, with no end blocks: what a dump cut between two
    members looks like (tarfile reads it as a whole tarball)."""
    with tarfile.open(fileobj=io.BytesIO(data), mode='r:') as tar:
        last = tar.getmembers()[keep - 1]
    return data[:last.offset_data + -(-last.size // 512) * 512]


def test_a_vzdump_cut_between_two_members_is_no_whole_rootfs(incus, lab, pve, quick, tmp_path):
    _ct(pve)
    rows = [('./etc/vzdump/pct.conf', 'file', 0, 0, b'arch: amd64\n'), ('.', 'dir', 0, 0, b''),
            ('./etc', 'dir', 0, 0, b''), ('./etc/hostname', 'file', 0, 0, b'web9\n'), ('./usr', 'dir', 0, 0, b'')]
    vzdump_gives(pve, _cut_at_a_member(tar_of(rows), 4), rc=1, stderr='tar: write error: Broken pipe\n')
    t = run(_move(tmp_path))
    assert t.status == 'failed' and 'exit code 1' in t.error and 'Broken pipe' in t.error, t.error
    assert imports(lab) == [] and ('default', 'web9') not in lab.instances and not os.path.exists(t.scratch)


def test_too_little_room_for_the_spool_is_refused_before_the_vzdump(incus, lab, pve, quick, tmp_path, monkeypatch):
    _ct(pve)
    monkeypatch.setattr(tb, 'free_bytes', lambda path: 512 << 20)
    t = run(_move(tmp_path))
    assert t.status == 'failed' and 'MiB at the least are needed' in t.error, t.error
    assert _vzdumps(pve) == [] and imports(lab) == [] and not os.path.exists(t.scratch)


def test_the_scratch_directory_is_its_own_and_made_0700(incus, lab, pve, quick, tmp_path, monkeypatch):
    _ct(pve)
    t = _move(tmp_path)
    modes = []
    real = incus.xhm_import

    def look(source, **kw):
        modes.append(os.stat(source.scratch).st_mode & 0o777)
        return real(source, **kw)
    monkeypatch.setattr(incus, 'xhm_import', look)
    assert run(t).status == 'completed' and modes == [0o700]
    t2 = _move(tmp_path)
    os.mkdir(t2.scratch)                    # someone was there first
    run(t2)
    assert t2.status == 'failed' and 'scratch directory' in t2.error and _vzdumps(pve) == [VZDUMP]


def test_a_nic_without_a_network_of_the_target_is_refused_before_any_byte(incus, lab, pve, quick, tmp_path):
    _ct(pve)
    t = run(_move(tmp_path, network_map={}))
    assert t.status == 'failed' and 'net0 (vmbr0) has none' in t.error, t.error
    t = run(_move(tmp_path, network_map={'vmbr0': 'eth0'}))           # a host interface, no managed network
    assert t.status == 'failed' and 'no managed network' in t.error, t.error
    assert _vzdumps(pve) == [] and imports(lab) == []


def test_a_name_taken_on_the_target_is_refused_before_the_vzdump(incus, lab, pve, quick, tmp_path):
    _ct(pve, hostname='alp1')
    t = run(_move(tmp_path))
    assert t.status == 'failed' and 'alp1' in t.error, t.error
    assert _vzdumps(pve) == [] and imports(lab) == []


# -- the plan -------------------------------------------------------------------------------

def test_the_plan_shows_the_source_the_targets_and_what_is_not_carried(incus, lab, pve, quick):
    _ct(pve, memory=256, extra={'features': 'nesting=1,keyctl=1', 'unused0': 'local-lvm:vm-200-disk-9'})
    p = _plan()
    assert 'error' not in p, p
    assert (p['direction'], p['vm_type']) == ('pve_to_incus', 'lxc')
    src = p['source']
    assert (src['name'], src['memory_mb'], src['nesting'], src['arch']) == ('web9', 256, True, 'x86_64')
    assert src['networks'] == [{'id': 'net0', 'name': 'eth0', 'bridge': 'vmbr0', 'mac': MAC}]
    [target] = p['targets']
    assert target['type'] == 'incus' and 'tenant-a' in target['projects']
    assert {n['name'] for n in target['networks']} == {'incusbr0', 'incusbr1'}
    assert [pool['name'] for pool in target['pools']] == ['local']
    assert any('keyctl' in w for w in p['warnings']) and any('unused0' in w for w in p['warnings'])
    assert pve.runs == [] and [c for c in lab.calls if c.method != 'GET'] == []


@pytest.mark.parametrize('kw,code,status,said', [
    ({'unprivileged': False}, 'XHM_PRIVILEGED_REFUSED', 400, 'privileged'),
    ({'extra': {'mp0': 'local-lvm:vm-200-disk-1,mp=/srv,size=1G', 'mp10': 'local:200/x.raw,mp=/x',
                'dev0': '/dev/ttyUSB0'}}, 'XHM_DISKS_REFUSED', 400, 'dev0, mp0, mp10'),
    ({'extra': {'lxc': [['lxc.idmap', 'u 0 100000 65536']]}}, 'XHM_IDMAP_REFUSED', 400, 'lxc.idmap'),
    ({'extra': {'template': '1'}}, 'XHM_TEMPLATE_REFUSED', 400, 'template'),
    ({'extra': {'lock': 'backup'}}, 'XHM_SOURCE_LOCKED', 400, 'locked (backup)'),
    ({'extra': {'arch': 's390x'}}, 'XHM_ARCH_REFUSED', 400, 's390x'),
    ({'status': 'running'}, 'XHM_SOURCE_RUNNING', 409, 'stop it first'),
])
def test_the_plan_and_the_run_refuse_what_does_not_move_before_anything_runs(incus, lab, pve, quick, tmp_path, kw,
                                                                             code, status, said):
    _ct(pve, **kw)
    p = _plan()
    assert (p.get('code'), p.get('http_status')) == (code, status) and said in p['error'], p
    t = run(_move(tmp_path))
    assert t.status == 'failed' and said in t.error, t.error
    assert pve.runs == [] and imports(lab) == []


def test_the_plan_needs_an_admin_of_the_target_and_a_container(incus, lab, pve, quick):
    _ct(pve)
    assert _plan(target_caller=None)['http_status'] == 403
    r = ct.plan_pve_ct_to_incus(PVE, 'pve2', '200', CID, vm_type='qemu', caller=None, target_caller=ADMIN)
    assert r['code'] == 'INVALID_FIELD'
    r = ct.plan_pve_ct_to_incus(CID, 'pve2', '200', PVE, vm_type='lxc', caller=None, target_caller=ADMIN)
    assert r['http_status'] == 404
    assert _plan(node='pve2;id')['code'] == 'INVALID_FIELD'


def test_the_lists_of_a_target_not_read_yet_are_unread_not_empty(incus, lab, pve, quick, monkeypatch):
    _ct(pve)
    monkeypatch.setattr(incus, '_step_ok', {k: v for k, v in incus._step_ok.items() if k != 'storage'})
    [target] = _plan()['targets']
    assert target['projects'] is None and target['pools'] is None


@pytest.mark.parametrize('who', [None, 'user'])
def test_a_run_without_an_admin_of_the_target_writes_nothing(incus, lab, pve, quick, tmp_path, who):
    from pegaprox.core.incus_policy import Caller
    _ct(pve)
    t = _move(tmp_path)
    t.target_caller = None if who is None else Caller('user', 'ursula', CID)
    run(t)
    assert t.status == 'failed' and 'Permission denied' in t.error
    assert 'planning' not in t.phase_times and not os.path.exists(t.scratch)
    assert pve.runs == [] and [c for c in lab.calls if c.method != 'GET'] == []


def test_an_operation_path_in_what_incus_answers_reaches_no_task_row(incus, lab, pve, quick, tmp_path, monkeypatch):
    _ct(pve)
    op = '/1.0/operations/5c0a8f4e-6b0e-4d0e-9a51-0123456789ab'
    monkeypatch.setattr(incus, 'xhm_import', lambda *a, **kw: {
        'success': False, 'error': f'Restoring failed at https://127.0.0.1:8443{op}/wait (fake)', 'http_status': 502})
    t = run(_move(tmp_path))
    assert t.status == 'failed' and '/1.0/operations/[hidden]' in t.error, t.error
    assert all(op not in line for line in t.log_lines + [t.error] + [str(t.to_dict())])
