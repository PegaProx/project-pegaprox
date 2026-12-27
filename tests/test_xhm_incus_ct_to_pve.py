"""A container from Incus to Proxmox VE (core/xhm_incus_ct.py, incus_to_pve with vm_type lxc):
the plan and what it refuses, the run from the temporary backup to a template on the node and
an unprivileged CT made from it, the template and the backup gone on every exit, the source
deleted only once the new CT is read back (and runs when asked) and has no backups.

On the Incus lab fake with real 7.0.2 tarballs and the Proxmox VE stub (tests/_xhm_ct_env.py).
MK Dec 2026 (#542, phase 4a)
"""
import gzip
import shlex

import pytest

from _incus_fake_tar import default_rootfs
from _xhm_ct_env import (ADMIN, CID, PVE, incus, lab, make_task, owners, pve, quick, run, stopped,  # noqa: F401
                         vmid_of)
from pegaprox.core import xhm_incus_ct as ct
from pegaprox.core.incus_backups import exports_running

NET = {'incusbr0': 'vmbr0'}
TEMPLATES = '/var/lib/vz/template/cache/'


def _move(tmp_path, vmid, **kw):
    kw.setdefault('network_map', NET)
    return make_task(tmp_path, 'incus_to_pve', vmid, target_node=kw.pop('node', 'pve3'),
                     storage=kw.pop('storage', 'local-lvm'), **kw)


def _new(pve):
    return {v: g for v, g in pve.guests.items() if g['type'] == 'lxc'}


def _templates(pve):
    return [p for (_n, p) in pve.files if p.startswith(TEMPLATES)]


def _nothing_left(lab, pve, name='web1'):
    assert _templates(pve) == [], _templates(pve)
    assert lab.instance(name)['_backups'] == {} and exports_running() == 0


def _plan(vmid, caller=ADMIN):
    return ct.plan_incus_ct_to_pve(CID, '', str(vmid), PVE, vm_type='lxc', caller=caller, target_caller=None)


# -- the run --------------------------------------------------------------------------------

def test_an_incus_ct_lands_on_pve_unprivileged_with_its_rootfs_and_the_template_goes(incus, lab, pve, quick, tmp_path,
                                                                                    monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    lab.instance('web1')['config']['security.nesting'] = 'true'
    lab.instance('web1')['config']['volatile.eth0.hwaddr'] = '10:66:6a:aa:bb:cc'
    written = []
    real = pve._cmd_dd

    def dd(node, args, chan, run_, done):
        written.append((node, args))
        return real(node, args, chan, run_, done)
    monkeypatch.setattr(pve, '_cmd_dd', dd)
    t = run(_move(tmp_path, vmid))
    assert t.status == 'completed', (t.error, t.log_lines)
    [(new, g)] = _new(pve).items()
    assert t.target_vmid == new and g['node'] == 'pve3'
    cfg = g['config']
    assert (cfg['hostname'], cfg['unprivileged'], cfg['arch'], cfg['ostype'], cfg['memory']) == \
        ('web1', '1', 'amd64', 'debian', '256')
    assert cfg['features'] == 'nesting=1' and cfg['rootfs'].startswith('local-lvm:vm-')
    assert cfg['net0'] == 'name=eth0,bridge=vmbr0,type=veth'                # no MAC: the source stays
    assert f'(migration {t.id})' in cfg['description']
    assert owners(g['rootfs']) == owners(default_rootfs('web1')) and g['ids_out_of_range'] == []
    [(node, args)] = written
    path = args[0][len('of='):]
    assert node == 'pve3' and path.startswith(TEMPLATES + f'xhm-{t.id}-') and path.endswith('.tar.gz')
    assert args[1:] == ['bs=4M', 'conv=fdatasync', 'status=none']
    assert g['template'] == f'local:vztmpl/{path[len(TEMPLATES):]}'
    _nothing_left(lab, pve)
    assert lab.instance('web1')['status'] == 'Stopped'                       # the source stays


def test_the_template_is_gzip_and_holds_the_rootfs_as_a_pve_template_does(incus, lab, pve, quick, tmp_path,
                                                                          monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    kept = {}
    real = pve._create

    def create(node, kind, q):
        m = q['ostemplate'].split('vztmpl/', 1)[1]
        with open(pve.file_of(node, TEMPLATES + m), 'rb') as f:
            kept['data'] = f.read()
        return real(node, kind, q)
    monkeypatch.setattr(pve, '_create', create)
    assert run(_move(tmp_path, vmid)).status == 'completed'
    raw = gzip.decompress(kept['data'])
    import io
    import tarfile
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:') as tar:
        names = tar.getnames()
    assert names[0] == '.' and './etc/hostname' in names and all(n == '.' or n.startswith('./') for n in names)


def test_remove_source_deletes_the_incus_ct_once_the_pve_ct_runs_and_keeps_the_mac(incus, lab, pve, quick, tmp_path,
                                                                                    monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    lab.instance('web1')['config']['volatile.eth0.hwaddr'] = '10:66:6a:aa:bb:cc'
    seen = []
    real = incus.delete_vm

    def delete(node, vmid_, vm_type, *a, **kw):
        seen.append({v: g['status'] for v, g in _new(pve).items()})
        return real(node, vmid_, vm_type, *a, **kw)
    monkeypatch.setattr(incus, 'delete_vm', delete)
    t = run(_move(tmp_path, vmid, start_after=True, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert seen == [{t.target_vmid: 'running'}]
    assert ('default', 'web1') not in lab.instances
    assert _new(pve)[t.target_vmid]['config']['net0'] == 'name=eth0,bridge=vmbr0,type=veth,hwaddr=10:66:6A:AA:BB:CC'


def test_the_ct_keeps_the_password_of_root_it_had_on_incus(incus, lab, pve, quick, tmp_path):
    """A create with a managed OS type runs the setup of PVE in the guest, which sets root's
    password to '*' when the create names none: the CT is made unmanaged, its OS type set after."""
    vmid = stopped(lab, incus, 'web1')
    shadow = b'root:$6$x5V0bTfq$W1hJ2sZKq9:20000:0:99999:7:::\n'
    lab.set_rootfs('web1', [dict(e, data=shadow) if e['name'] == 'etc/shadow' else e
                            for e in default_rootfs('web1')])
    t = run(_move(tmp_path, vmid, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    g = _new(pve)[t.target_vmid]
    assert owners(g['rootfs'])['etc/shadow'][4] == shadow
    assert g['config']['ostype'] == 'debian' and ('default', 'web1') not in lab.instances


def test_a_lost_answer_of_the_source_delete_is_read_back_and_not_sent_again(incus, lab, pve, quick, tmp_path):
    vmid = stopped(lab, incus, 'web1')
    lab.fail('/1.0/instances/web1', kind='lost', method='DELETE', exact=True)
    t = run(_move(tmp_path, vmid, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert f'Source CT {vmid} deleted on Incus' in '\n'.join(t.log_lines), t.log_lines
    assert ('default', 'web1') not in lab.instances
    assert len([c for c in lab.calls if (c.method, c.path) == ('DELETE', '/1.0/instances/web1')]) == 1


def test_a_delete_answered_404_is_read_back_as_well(incus, lab, pve, quick, tmp_path, monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    real = incus.delete_vm

    def delete(*args, **kw):
        real(*args, **kw)
        return {'success': False, 'http_status': 404, 'error': f'VM {vmid} not found'}
    monkeypatch.setattr(incus, 'delete_vm', delete)
    t = run(_move(tmp_path, vmid, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert f'Source CT {vmid} deleted on Incus' in '\n'.join(t.log_lines), t.log_lines


def test_a_delete_whose_outcome_cannot_be_read_is_said_to_be_unknown(incus, lab, pve, quick, tmp_path,
                                                                     monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    monkeypatch.setattr(ct, 'DELETE_WAIT', 0.2)
    lab.fail('/1.0/instances/web1', kind='reset', method='DELETE', exact=True)
    real, sent = ct._incus_state, []

    def state(mgr, v, uuid):
        return None if sent else real(mgr, v, uuid)
    monkeypatch.setattr(ct, '_incus_state', state)
    real_delete = incus.delete_vm

    def delete(*args, **kw):
        sent.append(1)
        return real_delete(*args, **kw)
    monkeypatch.setattr(incus, 'delete_vm', delete)
    t = run(_move(tmp_path, vmid, remove_source=True))
    text = '\n'.join(t.log_lines)
    assert f'Whether source CT {vmid} was deleted on Incus could not be read' in text, t.log_lines
    assert 'remove it there' not in text


def test_a_ct_the_cancel_cannot_read_is_said_to_stay(incus, lab, pve, quick, tmp_path, monkeypatch):
    """Its config not read is no CT that is gone: the cancel says it may stay."""
    vmid = stopped(lab, incus, 'web1')
    t = _move(tmp_path, vmid)
    real_create, real_config = pve._create, ct._pve_ct_config
    made = []

    def create(node, kind, q):
        out = real_create(node, kind, q)
        made.append(int(q['vmid']))
        t.cancel_event.set()
        return out
    monkeypatch.setattr(pve, '_create', create)
    monkeypatch.setattr(ct, '_pve_ct_config', lambda mgr, node, v: None if made and t.cancel_event.is_set()
                        and 'Created CT' in '\n'.join(t.log_lines) else real_config(mgr, node, v))
    run(t)
    assert t.status == 'failed' and t.error.startswith('Cancelled'), t.error
    assert f'CT {made[0]} on pve3 could not be read: if this move made it, delete it there' in t.error, t.error
    assert made[0] in pve.guests


def test_a_ct_with_backups_is_not_moved_with_remove_source(incus, lab, pve, quick, tmp_path):
    vmid = stopped(lab, incus, 'web1')
    lab.add_backup('web1', 'nightly')
    t = run(_move(tmp_path, vmid, remove_source=True))
    assert t.status == 'failed' and 'nightly' in t.error and 'delete them first' in t.error, t.error
    assert list(lab.instance('web1')['_backups']) == ['nightly'] and _new(pve) == {}
    assert [r for r in pve.runs if r.argv and r.argv[0] == 'dd'] == []
    t = run(_move(tmp_path, vmid))                              # without remove_source it moves, backups and all
    assert t.status == 'completed', t.error
    assert list(lab.instance('web1')['_backups']) == ['nightly']


def test_a_pve_ct_that_does_not_start_keeps_the_source(incus, lab, pve, quick, tmp_path):
    vmid = stopped(lab, incus, 'web1')
    pve.start_fails = True
    t = run(_move(tmp_path, vmid, start_after=True, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert ('default', 'web1') in lab.instances and len(_new(pve)) == 1
    assert any('does not run - the source CT' in line for line in t.log_lines)


def test_a_source_made_anew_meanwhile_is_not_deleted(incus, lab, pve, quick, tmp_path, monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    real = pve._create

    def create(node, kind, q):
        lab.instance('web1')['config']['volatile.uuid'] = '00000000-0000-4000-8000-000000000001'
        return real(node, kind, q)
    monkeypatch.setattr(pve, '_create', create)
    t = run(_move(tmp_path, vmid, remove_source=True))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert ('default', 'web1') in lab.instances
    assert any('no longer the stopped CT that was copied' in line for line in t.log_lines)


# -- what is left on the other exits --------------------------------------------------------

@pytest.mark.parametrize('how', ['refused', 'task'])
def test_a_create_that_fails_leaves_no_template_no_ct_and_no_backup(incus, lab, pve, quick, tmp_path, how):
    vmid = stopped(lab, incus, 'web1')
    if how == 'refused':
        pve.fail(r'^/nodes/pve3/lxc$', 500, "unable to create CT - storage 'local-lvm' is full", method='POST')
    else:
        pve.task_fails('lxccreate')
    t = run(_move(tmp_path, vmid))
    assert t.status == 'failed' and 'the source stays' in t.error, t.error
    if how == 'refused':
        assert 'storage' in t.error
    else:
        # the stub keeps what a failed create made: the move takes it away, it names the move
        assert any(c[0] == 'DELETE' and c[1] == f'/nodes/pve3/lxc/{t.target_vmid}' for c in pve.calls)
    assert _new(pve) == {}
    _nothing_left(lab, pve)
    assert ('default', 'web1') in lab.instances


def test_a_lost_create_answer_is_read_back_and_never_sent_again(incus, lab, pve, quick, tmp_path, monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    real = pve._api_post

    def lost(url, data=None, **kw):
        out = real(url, data=data, **kw)
        if url.endswith('/nodes/pve3/lxc'):
            raise ConnectionError('Connection aborted.')
        return out
    monkeypatch.setattr(pve, '_api_post', lost)
    t = run(_move(tmp_path, vmid))
    assert t.status == 'completed', (t.error, t.log_lines)
    assert [c for c in pve.calls if c[0] == 'POST' and c[1] == '/nodes/pve3/lxc'] != []
    assert len([c for c in pve.calls if c[0] == 'POST' and c[1] == '/nodes/pve3/lxc']) == 1
    assert len(_new(pve)) == 1
    _nothing_left(lab, pve)


def test_a_cancel_while_the_template_is_written_leaves_nothing(incus, lab, pve, quick, tmp_path, monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    t = _move(tmp_path, vmid)
    real = t.update_progress

    def progress(key, done, total):
        t.cancel_event.set()
        real(key, done, total)
    monkeypatch.setattr(t, 'update_progress', progress)
    lab.set_rootfs('web1', default_rootfs('web1') + [{'name': 'big', 'type': 'file', 'data': b'x' * (3 << 20),
                                                      'mode': 0o644, 'uid': 0, 'gid': 0, 'link': ''}])
    run(t)
    assert t.status == 'failed' and t.error.startswith('Cancelled'), t.error
    assert _new(pve) == {}
    _nothing_left(lab, pve)


def test_a_cancel_once_the_ct_is_made_takes_it_back(incus, lab, pve, quick, tmp_path, monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    t = _move(tmp_path, vmid, start_after=True, remove_source=True)
    real = pve._create

    def create(node, kind, q):
        out = real(node, kind, q)
        t.cancel_event.set()
        return out
    monkeypatch.setattr(pve, '_create', create)
    run(t)
    assert t.status == 'failed' and t.error.startswith('Cancelled'), t.error
    assert _new(pve) == {} and ('default', 'web1') in lab.instances
    _nothing_left(lab, pve)


def test_a_node_that_does_not_take_the_template_frees_what_it_wrote(incus, lab, pve, quick, tmp_path):
    vmid = stopped(lab, incus, 'web1')
    pve.fail_run('^dd of=', rc=1, stderr="dd: error writing: No space left on device\n")
    t = run(_move(tmp_path, vmid))
    assert t.status == 'failed' and 'No space left on device' in t.error, t.error
    assert _new(pve) == {}
    _nothing_left(lab, pve)


def test_a_template_name_taken_on_the_node_is_never_overwritten(incus, lab, pve, quick, tmp_path, monkeypatch):
    vmid = stopped(lab, incus, 'web1')
    monkeypatch.setattr(ct.secrets, 'token_hex', lambda n: 'cafe0000')
    t = _move(tmp_path, vmid)
    mine = pve.add_template('pve3', f'xhm-{t.id}-cafe0000.tar.gz', b'an admin\'s own template')
    run(t)
    assert t.status == 'failed' and 'is there already' in t.error, t.error
    with open(pve.file_of('pve3', TEMPLATES + mine.split('vztmpl/', 1)[1]), 'rb') as f:
        assert f.read() == b'an admin\'s own template'
    assert lab.instance('web1')['_backups'] == {} and _new(pve) == {}


@pytest.mark.parametrize('field,value,said', [
    ('network_map', {'incusbr0': 'vmbr0,firewall=0'}, 'no bridge of the node'),
    ('network_map', {'incusbr0': 'vmbr9'}, 'no bridge of the node'),
    ('network_map', {}, 'eth0 (incusbr0) has none'),
    ('template_storage', 'local-lvm', 'takes no templates'),
    ('template_storage', "local;rm -rf /", 'takes no templates'),
    ('storage', 'local', 'takes no container root'),
])
def test_what_the_body_names_is_checked_before_any_write(incus, lab, pve, quick, tmp_path, field, value, said):
    vmid = stopped(lab, incus, 'web1')
    kw = {field: value}
    t = run(_move(tmp_path, vmid, **kw))
    assert t.status == 'failed' and said in t.error, t.error
    assert [r for r in pve.runs if r.argv and r.argv[0] in ('dd', 'pvesm')] == [] and _new(pve) == {}
    assert lab.instance('web1')['_backups'] == {} and not [c for c in lab.calls if c.method == 'POST']


def test_every_node_command_is_one_program_with_its_words(incus, lab, pve, quick, tmp_path):
    vmid = stopped(lab, incus, 'web1')
    t = run(_move(tmp_path, vmid))
    assert t.status == 'completed', t.error
    cmds = [r.cmd for r in pve.runs]
    assert cmds and all(r.rc != 2 for r in pve.runs)
    assert {shlex.split(c)[0] for c in cmds} <= {'pvesm', 'test', 'dd', 'rm'}


# -- the plan -------------------------------------------------------------------------------

def test_the_plan_shows_the_source_the_node_storages_and_bridges(incus, lab, pve, quick):
    vmid = stopped(lab, incus, 'web1')
    lab.add_backup('web1', 'nightly')
    p = _plan(vmid)
    assert 'error' not in p, p
    src = p['source']
    assert (src['name'], src['project'], src['ostype'], src['pve_arch']) == ('web1', 'default', 'debian', 'amd64')
    assert src['networks'] == [{'id': 'eth0', 'network': 'incusbr0', 'name': 'eth0', 'mac': ''}]
    assert src['backups'] == ['nightly'] and any('nightly' in w for w in p['warnings'])
    [target] = p['targets']
    assert target['nodes'] == ['pve2', 'pve3']
    assert target['storages']['pve3'] == ['local-lvm'] and target['template_storages']['pve3'] == ['local']
    assert target['bridges']['pve3'] == ['vmbr0']
    assert [c for c in lab.calls if c.method != 'GET'] == [] and pve.runs == []


def test_the_plan_refuses_a_running_a_privileged_ct_and_one_with_more_disks(incus, lab, pve, quick):
    vmid = vmid_of(incus, 'web1')
    assert (_plan(vmid)['code'], _plan(vmid)['http_status']) == ('XHM_SOURCE_RUNNING', 409)
    stopped(lab, incus, 'web1')
    lab.instance('web1')['config']['security.privileged'] = 'true'
    assert _plan(vmid)['code'] == 'XHM_PRIVILEGED_REFUSED'
    del lab.instance('web1')['config']['security.privileged']
    lab.instance('web1')['devices']['data'] = {'type': 'disk', 'pool': 'local', 'source': 'vol1', 'path': '/srv'}
    p = _plan(vmid)
    assert p['code'] == 'XHM_DISKS_REFUSED' and 'data' in p['error']
    assert _plan(vmid, caller=None)['http_status'] == 403
    assert _plan(99999)['http_status'] == 404
    assert [c for c in lab.calls if c.method != 'GET'] == []


@pytest.mark.parametrize('said', ["/var/lib/vz/template/cache/x';reboot;'.tar.gz", '/var/lib/vz/../../etc/cron.d/x',
                                  'relative/xhm.tar.gz', '/var/lib/vz/template/cache/another-name.tar.gz'])
def test_a_template_path_pvesm_names_that_is_not_plain_is_refused_before_any_write(incus, lab, pve, quick,
                                                                                   tmp_path, monkeypatch, said):
    vmid = stopped(lab, incus, 'web1')
    real = pve._cmd_pvesm

    def pvesm(node, args, chan, run_, done):
        if args[:1] == ['path'] and ':vztmpl/' in args[1]:
            return done(0, f'{said}\n'.encode())
        return real(node, args, chan, run_, done)
    monkeypatch.setattr(pve, '_cmd_pvesm', pvesm)
    t = run(_move(tmp_path, vmid))
    assert t.status == 'failed' and 'named no path' in t.error, t.error
    assert [r for r in pve.runs if r.argv and r.argv[0] in ('dd', 'test')] == [] and _new(pve) == {}
    assert lab.instance('web1')['_backups'] == {} and not [c for c in lab.calls if c.method == 'POST']


# -- MK Dec 2026: the NICs by their device name (#542, review of phase 4a) --------------------------------

def test_the_nics_of_an_incus_ct_go_by_their_device_name_and_a_new_one_is_refused():
    nics = [{'id': 'eth1', 'network': 'incusbr0', 'name': 'eth1', 'hwaddr': ''},
            {'id': 'eth0', 'network': 'incusbr1', 'name': 'eth0', 'hwaddr': ''}]
    nets, why = ct._pve_nets(nics, {'eth0': 'vmbr0', 'eth1': 'vmbr1'}, False, {'vmbr0', 'vmbr1'})
    assert why is None and nets == {'net0': 'name=eth1,bridge=vmbr1,type=veth',
                                    'net1': 'name=eth0,bridge=vmbr0,type=veth'}
    nets, why = ct._pve_nets(nics + [{'id': 'eth9', 'network': 'incusbr0', 'name': 'eth9'}],
                             {'eth0': 'vmbr0', 'eth1': 'vmbr1'}, False, {'vmbr0', 'vmbr1'})
    assert nets is None and 'eth9 (incusbr0)' in why


# MK Dec 2026 - device names and network names share the keys of network_map (#542)
_ETH1_ON_ETH0 = [{'id': 'eth0', 'network': 'incusbr0', 'name': 'eth0', 'hwaddr': ''},
                 {'id': 'eth1', 'network': 'eth0', 'name': 'eth1', 'hwaddr': ''}]


def test_a_ct_nic_on_a_network_named_like_a_mapped_device_does_not_take_its_bridge():
    """The dialog mapped eth0 by its device name; eth1 came after the plan, on a network called eth0, and took the
    bridge of eth0 through the network. A map that names one NIC by its device name names them all so."""
    nets, why = ct._pve_nets(_ETH1_ON_ETH0, {'eth0': 'vmbr0'}, False, {'vmbr0', 'vmbr1'})
    assert nets is None and why and 'eth1 (eth0) has none' in why, (nets, why)


def test_a_ct_map_by_network_that_names_a_device_puts_no_two_nics_on_one_bridge():
    """A caller maps by network, incusbr0 and a network called eth0. The key eth0 is the device eth0 as well, which
    took vmbr1, and eth1 on the network eth0 too: read by device name, eth1 has no entry and is refused."""
    nets, why = ct._pve_nets(_ETH1_ON_ETH0, {'incusbr0': 'vmbr0', 'eth0': 'vmbr1'}, False, {'vmbr0', 'vmbr1'})
    assert nets is None and why and 'eth1 (eth0) has none' in why, (nets, why)


def test_a_ct_map_by_network_or_by_place_still_maps_the_nics():
    nics = [{'id': 'eth0', 'network': 'incusbr0', 'name': 'eth0', 'hwaddr': ''},
            {'id': 'eth1', 'network': '', 'parent': 'lan', 'name': 'eth1', 'hwaddr': ''}]
    for nmap, want in (({'incusbr0': 'vmbr0', 'lan': 'vmbr1'}, ('vmbr0', 'vmbr1')),
                       ({'0': 'vmbr1', '1': 'vmbr0'}, ('vmbr1', 'vmbr0')),
                       ({'eth0': 'vmbr1', 'eth1': 'vmbr0', 'lan': 'vmbr1'}, ('vmbr1', 'vmbr0'))):
        nets, why = ct._pve_nets(nics, nmap, False, {'vmbr0', 'vmbr1'})
        assert why is None and nets == {'net0': f'name=eth0,bridge={want[0]},type=veth',
                                        'net1': f'name=eth1,bridge={want[1]},type=veth'}, (nmap, nets, why)


def test_the_nics_of_a_pve_ct_go_by_the_number_of_their_netn():
    """The dialog sends the number of netN for a Proxmox VE source (the plan row says net0, net2): the worker
    takes it, also with a gap in the numbers."""
    nics = [{'key': 'net0', 'index': 0, 'name': 'eth0', 'bridge': 'vmbr0', 'hwaddr': ''},
            {'key': 'net2', 'index': 2, 'name': 'eth2', 'bridge': 'vmbr0', 'hwaddr': ''}]
    rows, why = ct._incus_nics(nics, {'0': 'incusbr0', '2': 'incusbr1'}, False, {'incusbr0', 'incusbr1'})
    assert why is None and [(r['id'], r['network']) for r in rows] == [('eth0', 'incusbr0'), ('eth2', 'incusbr1')]
