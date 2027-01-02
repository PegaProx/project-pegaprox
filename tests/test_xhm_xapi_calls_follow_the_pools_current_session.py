"""Each XAPI call of a cross-hypervisor migration goes out under the pool's session of that moment.

The runs kept the XenAPI proxy they got at the start. A disk copy takes hours, and meanwhile
the pool's manager logs in anew (its keepalive timed out on the busy link, or the pool was
edited in the settings, which makes a new manager) and logs out the session it replaces.
XenAPI then sends every call of the old proxy with session None, nil on the wire, and XAPI
refuses that before it runs anything: INTERNAL_ERROR "Expected string, got 'N'". From XCP-ng
to Proxmox VE that was the first call after the copy, so every disk was copied and no VM was
made (#1398). Each call asks the manager for its session now, and so does each raw VDI url.

The pool here is the real XenAPI library against an XML-RPC wire that answers the way XAPI
does: a nil anywhere fails the call, a session that was logged out is SESSION_INVALID.
"""
import subprocess
import types
import xmlrpc.client
from unittest.mock import MagicMock

import pytest
import requests

import pegaprox.core.xhm as xhm
from test_xhm_target_volumes_are_allocated_raw_on_every_storage import _Node, _Pve
import gevent

NIL = ['INTERNAL_ERROR', 'Failure("Expected string, got \'N\'")']
LOGIN_1, LOGIN_2 = 'OpaqueRef:login-1', 'OpaqueRef:login-2'
MIB = 1 << 20


def _nil_in(value):
    if value is None:
        return True
    if isinstance(value, dict):
        return any(_nil_in(v) for v in value.values())
    if isinstance(value, (list, tuple)):
        return any(_nil_in(v) for v in value)
    return False


class _PoolMaster:
    """XAPI on the wire. `answers`: method -> value, or a callable of the call's arguments."""

    def __init__(self, answers):
        self.answers = answers
        self.logins, self.live, self.sent = [], set(), []
        self.task = None

    def request(self, body):
        params, name = xmlrpc.client.loads(body)
        if name == 'session.login_with_password':
            ref = f'OpaqueRef:login-{len(self.logins) + 1}'
            self.logins.append(ref)
            self.live.add(ref)
            return ({'Status': 'Success', 'Value': ref},)
        self.sent.append((self.task.phase if self.task else '', name, params))
        if _nil_in(params):
            return ({'Status': 'Failure', 'ErrorDescription': NIL},)
        if params[0] not in self.live:
            return ({'Status': 'Failure', 'ErrorDescription': ['SESSION_INVALID', params[0]]},)
        if name == 'session.logout':
            self.live.discard(params[0])
            return ({'Status': 'Success', 'Value': ''},)
        answer = self.answers.get(name, 'OpaqueRef:done')
        return ({'Status': 'Success', 'Value': answer(*params[1:]) if callable(answer) else answer},)

    def calls_in(self, *phases):
        return [(name, params) for phase, name, params in self.sent if phase in phases]


def _pool_manager(monkeypatch, answers):
    """A real XcpngManager, logged in to the wire above as login-1 and registered as xcp1."""
    from pegaprox.core.xcpng import XcpngManager
    from pegaprox.models.tasks import PegaProxConfig
    pool = _PoolMaster(answers)
    monkeypatch.setattr(xmlrpc.client.Transport, 'request',
                        lambda self, host, handler, body, verbose=False: pool.request(body))
    mgr = XcpngManager('xcp1', PegaProxConfig({'name': 'pool', 'host': '10.0.1.1', 'user': 'root',
                                                'pass': 'pw', 'cluster_type': 'xcpng'}))
    assert mgr.connect() and pool.logins == [LOGIN_1]
    monkeypatch.setitem(xhm.cluster_managers, 'xcp1', mgr)
    return pool, mgr


def _log_in_anew(mgr, how):
    """What happens to the pool's login while a disk copies."""
    if how == 'keepalive':
        # _keepalive after a get_uuid that timed out: the manager's own reconnect
        mgr.is_connected = False
        assert mgr.connect()
        return mgr
    # the pool edited in the settings: a new manager tested, the old one stopped, swapped in
    from pegaprox.core.xcpng import XcpngManager
    new = XcpngManager('xcp1', mgr.config)
    assert new.connect()
    mgr.stop()
    xhm.cluster_managers['xcp1'] = new
    return new


# --- XCP-ng to Proxmox VE: a UEFI guest with two NICs ------------------------------------------

def _uefi_guest_with_two_nics():
    vm = {'name_label': 'app 01', 'power_state': 'Halted', 'memory_static_max': str(4 << 30),
          'VCPUs_max': '2', 'platform': {'viridian': 'true', 'secureboot': 'false',
                                         'device-model': 'qemu-upstream-uefi'},
          'HVM_boot_policy': 'BIOS order', 'HVM_boot_params': {'firmware': 'uefi', 'order': 'cd'},
          'VBDs': ['OpaqueRef:vbd-disk', 'OpaqueRef:vbd-cd'],
          'VIFs': ['OpaqueRef:vif-0', 'OpaqueRef:vif-1']}
    vbds = {'OpaqueRef:vbd-disk': {'type': 'Disk', 'VDI': 'OpaqueRef:vdi-0', 'userdevice': '0',
                                   'bootable': True},
            'OpaqueRef:vbd-cd': {'type': 'CD', 'VDI': 'OpaqueRef:NULL', 'userdevice': '3',
                                 'bootable': False}}
    vifs = {'OpaqueRef:vif-0': {'network': 'OpaqueRef:net-lan', 'device': '0', 'MAC': 'aa:bb:cc:00:00:01'},
            'OpaqueRef:vif-1': {'network': 'OpaqueRef:net-dmz', 'device': '1', 'MAC': 'aa:bb:cc:00:00:02'}}
    return {
        'VM.get_power_state': 'Halted',
        'VM.get_record': lambda ref: vm,
        'VBD.get_record': vbds.get,
        'VDI.get_record': lambda ref: {'uuid': 'vdi-uuid-0', 'virtual_size': str(2 * MIB),
                                       'name_label': 'app01 disk'},
        'VIF.get_record': vifs.get,
        'network.get_name_label': {'OpaqueRef:net-lan': 'LAN', 'OpaqueRef:net-dmz': 'DMZ'}.get,
    }


class _BrokenExport:
    """export_raw_vdi that breaks half way the first time, and is resumed by range after."""

    def __init__(self, url, headers, on_first):
        self.url, self.range = url, (headers or {}).get('Range')
        self._on_first = on_first
        self.status_code = 206 if self.range else 200
        self.headers = {'Content-Range': f'bytes {MIB}-{2 * MIB - 1}/{2 * MIB}'} if self.range else {}

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size=None):
        if self.range:
            yield b'\0' * MIB
            return
        yield b'\0' * MIB
        self._on_first()
        raise requests.exceptions.ChunkedEncodingError('connection reset by peer')

    def close(self):
        pass


def _xcpng_to_pve(monkeypatch, how):
    pool, mgr = _pool_manager(monkeypatch, _uefi_guest_with_two_nics())
    monkeypatch.setattr(mgr, '_resolve_vm', lambda vmid: 'OpaqueRef:vm')
    node, pve = _Node('lvm-thick'), _Pve()
    monkeypatch.setitem(xhm.cluster_managers, 'pve-c1', pve)
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda m, n: '10.0.0.9')
    monkeypatch.setattr(xhm, '_next_pve_vmid', lambda m: 900)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **kw: node)
    monkeypatch.setattr(xhm, 'ssh_password_to', lambda m, h, node=None: 'pw')
    monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))
    exports = []

    def get(url, headers=None, **kw):
        first = not exports
        exports.append(_BrokenExport(url, headers, lambda: first and _log_in_anew(mgr, how)))
        return exports[-1]
    monkeypatch.setattr(requests, 'get', get)
    task = xhm.XHMigrationTask('5e551011', 'xcpng_to_pve', 'xcp1', '', '7', 'pve-c1', 'pve-a', 'san-lvm',
                               config={'network_map': {'LAN': 'vmbr0', 'DMZ': 'vmbr1'}})
    pool.task = task
    xhm._run_xcpng_to_pve(task)
    return task, pool, pve, exports


@pytest.mark.parametrize('how', ['keepalive', 'reconfigure'])
def test_the_vm_is_made_before_the_copy_under_the_login_of_that_moment(monkeypatch, how):
    # MK Jan 2027 - the VM comes before its disks (xhm._create_pve_shell), from the record the
    # planning read: only its NICs' networks are read for it, under the login before the copy
    task, pool, pve, exports = _xcpng_to_pve(monkeypatch, how)
    assert task.phase == 'completed', (task.error, task.log_lines[-6:])
    assert pool.logins == [LOGIN_1, LOGIN_2] and pool.live == {LOGIN_2}
    creating = pool.calls_in('creating')
    assert [n for n, _ in creating] == ['VIF.get_record', 'network.get_name_label',
                                        'VIF.get_record', 'network.get_name_label'], creating
    assert all(p[0] == LOGIN_1 for _, p in creating), creating
    assert pve.created and pve.attached == [{'scsi0': 'san-lvm:vm-900-disk-0'}]


@pytest.mark.parametrize('how', ['keepalive', 'reconfigure'])
def test_the_resumed_export_carries_the_new_login(monkeypatch, how):
    """The first attempt ran under login-1 and broke after the new login; the resume asks for
    the rest of the disk under login-2."""
    task, pool, pve, exports = _xcpng_to_pve(monkeypatch, how)
    assert [(e.url.rsplit('session_id=', 1)[1], e.range) for e in exports] == \
        [(LOGIN_1, None), (LOGIN_2, f'bytes={MIB}-')], [(e.url, e.range) for e in exports]


def test_no_call_of_a_uefi_guest_with_two_nics_sends_a_nil(monkeypatch):
    task, pool, pve, exports = _xcpng_to_pve(monkeypatch, 'keepalive')
    assert task.phase == 'completed', task.error
    assert pool.sent and not [s for s in pool.sent if _nil_in(s[2])], pool.sent
    made = pve.created[0]
    assert (made['bios'], made['net0'], made['net1'], made['name'], made['ostype']) == \
        ('ovmf', 'virtio,bridge=vmbr0', 'virtio,bridge=vmbr1', 'app-01', 'win10'), made
    # a Windows guest keeps the Microsoft keys with Secure Boot off as well, as in the V2P import
    assert ('/nodes/pve-a/qemu/900/config',
            {'efidisk0': 'san-lvm:1,efitype=4m,pre-enrolled-keys=1'}) in pve.posted, pve.posted


def test_a_none_never_reaches_the_pool_and_the_error_names_the_field(monkeypatch):
    pool, mgr = _pool_manager(monkeypatch, {})
    api = xhm._LiveXapi('xcp1', mgr)
    with pytest.raises(ValueError) as err:
        api.VBD.create({'VM': 'OpaqueRef:vm', 'VDI': None, 'userdevice': '0'})
    assert "XAPI VBD.create: argument 1, field 'VDI' has no value" in str(err.value)
    with pytest.raises(ValueError, match='XAPI VM.clone: argument 2 has no value'):
        api.VM.clone('OpaqueRef:tpl', None)
    assert pool.sent == []
    # counterproof: the same calls with every value set go out
    api.VBD.create({'VM': 'OpaqueRef:vm', 'VDI': 'OpaqueRef:vdi', 'userdevice': '0'})
    api.VM.clone('OpaqueRef:tpl', 'app01')
    assert [n for _, n, _ in pool.sent] == ['VBD.create', 'VM.clone']


def test_a_proxy_kept_past_a_new_login_sends_session_none(monkeypatch):
    """What the runs did before, on the same wire: the proxy of login-1, kept past the new
    login, sends session None and gets the answer the ticket quotes."""
    pool, mgr = _pool_manager(monkeypatch, {'VM.get_record': lambda ref: {'name_label': 'x'}})
    held = mgr._api()
    _log_in_anew(mgr, 'keepalive')
    with pytest.raises(Exception) as err:
        held.VM.get_record('OpaqueRef:vm')
    assert str(err.value) == str(NIL)
    assert pool.sent[-1] == ('', 'VM.get_record', (None, 'OpaqueRef:vm'))
    # counterproof: the live proxy of the same manager goes out under login-2
    assert xhm._LiveXapi('xcp1', mgr).VM.get_record('OpaqueRef:vm') == {'name_label': 'x'}
    assert pool.sent[-1] == ('', 'VM.get_record', (LOGIN_2, 'OpaqueRef:vm'))


def test_a_pool_that_cannot_log_in_says_so():
    stopped = types.SimpleNamespace(_api=lambda: None, _session=None)
    with pytest.raises(ConnectionError, match='not connected'):
        xhm._LiveXapi('nowhere', stopped).VM.get_all()
    with pytest.raises(ConnectionError, match='no XAPI session'):
        xhm._xcp_session_ref('nowhere', stopped)


# --- Proxmox VE and ESXi to XCP-ng: two disks, the new login during the first upload ------------

_TARGET = {'SR.get_all': ['OpaqueRef:sr'], 'SR.get_record': {'name_label': 'sr1', 'uuid': 'sr-uuid'},
           'VDI.get_uuid': lambda ref: f'uuid-{ref[-1]}', 'VM.get_all': ['OpaqueRef:tpl'],
           'VM.get_is_a_template': True, 'VM.get_is_a_snapshot': False,
           'VM.get_name_label': 'Other install media',
           'VM.clone': 'OpaqueRef:new-vm', 'VM.get_VBDs': [], 'VM.get_VIFs': [], 'VM.get_platform': {},
           'VM.get_uuid': 'new-uuid', 'VM.get_power_state': 'Running',
           'network.get_by_uuid': 'OpaqueRef:net-0'}


def _vdi_refs():
    made = iter(['OpaqueRef:vdi-a', 'OpaqueRef:vdi-b'])
    return lambda rec: next(made)


def _uploads(monkeypatch, mgr, how):
    urls = []

    def put(method, url, data=None, **kw):
        while data.read(MIB):
            pass
        urls.append(url)
        if len(urls) == 1:
            _log_in_anew(mgr, how)
        return types.SimpleNamespace(status_code=200)
    monkeypatch.setattr(xhm.ha_transport, 'http', put)
    return urls


class _Export:
    def __init__(self):
        self.channel = types.SimpleNamespace(exit_status_ready=lambda: False, recv_exit_status=lambda: 0)
        self._left = [b'\0' * 64]

    def read(self, n=-1):
        return self._left.pop() if self._left else b''


def _pve_to_xcpng(monkeypatch, how):
    pool, mgr = _pool_manager(monkeypatch, dict(_TARGET, **{'VDI.create': _vdi_refs()}))
    raw = {'name': 'db01', 'memory': '2048', 'cores': '2', 'sockets': '1', 'ostype': 'l26',
           'scsi0': 'local-lvm:vm-100-disk-0,size=1G', 'scsi1': 'local-lvm:vm-100-disk-1,size=1G',
           'net0': 'virtio=AA:BB:CC:00:00:01,bridge=vmbr0'}
    src = types.SimpleNamespace(
        is_connected=True, id='pve-c1',
        config=types.SimpleNamespace(ssh_user='root', ssh_key='', ssh_port=22, pass_='pw'),
        get_vm_config=lambda node, vmid, kind: {'success': True, 'config': {'raw': dict(raw)}})
    monkeypatch.setitem(xhm.cluster_managers, 'pve-c1', src)
    monkeypatch.setattr(xhm, '_pve_node_exec',
                        lambda m, n, cmd, timeout=600, **kw: (0, f"/dev/pve/{cmd.rsplit(':', 1)[1]}\n", ''))
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda m, n: '10.0.0.9')
    monkeypatch.setattr(xhm, 'ssh_password_to', lambda m, h, node=None: 'pw')
    shell = types.SimpleNamespace(exec_command=lambda cmd, timeout=None: (
        MagicMock(), _Export(), types.SimpleNamespace(read=lambda: b'')), close=lambda: None)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **k: shell)
    monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))
    urls = _uploads(monkeypatch, mgr, how)
    task = xhm.XHMigrationTask('5e551012', 'pve_to_xcpng', 'pve-c1', 'pve-a', '100', 'xcp1', '', 'sr1',
                               config={'network_map': {'vmbr0': 'net-uuid-0'}})
    pool.task = task
    xhm._run_pve_to_xcpng(task)
    return task, pool, urls


def _esxi_to_xcpng(monkeypatch, tmp_path, how):
    pool, mgr = _pool_manager(monkeypatch, dict(_TARGET, **{'VDI.create': _vdi_refs()}))

    def run(argv, **kw):
        with open(argv[-1], 'wb') as fh:
            fh.write(b'\0' * 16)
        return types.SimpleNamespace(returncode=0, stderr=b'', stdout=b'')
    monkeypatch.setattr(subprocess, 'run', run)
    disks = {'data': {'name': 'vm1', 'memory_mb': 2048, 'cpu_count': 2, 'disks': [
        {'vmdk_file': '[ds1] vm1/vm1.vmdk', 'capacity_bytes': MIB, 'capacity_gb': 1},
        {'vmdk_file': '[ds1] vm1/vm1_1.vmdk', 'capacity_bytes': MIB, 'capacity_gb': 1}]}}
    monkeypatch.setitem(xhm.cluster_managers, 'esxi1', types.SimpleNamespace(
        is_connected=True, host='10.0.0.5', config=types.SimpleNamespace(ssh_user='root', pass_='pw'),
        get_vm_disks_for_export=lambda vmid: disks))
    urls = _uploads(monkeypatch, mgr, how)
    task = xhm.XHMigrationTask('5e551013', 'esxi_to_xcpng', 'esxi1', '', '5', 'xcp1', '', 'sr1',
                               config={'network_map': {'0': 'net-uuid-0'}})
    task.scratch = str(tmp_path / 'scratch')
    pool.task = task
    xhm._run_esxi_to_xcpng(task)
    return task, pool, urls


@pytest.mark.parametrize('how', ['keepalive', 'reconfigure'])
@pytest.mark.parametrize('leg', ['pve_to_xcpng', 'esxi_to_xcpng'])
def test_the_legs_into_xcpng_go_on_under_the_new_login(db, monkeypatch, tmp_path, leg, how):
    if leg == 'pve_to_xcpng':
        task, pool, urls = _pve_to_xcpng(monkeypatch, how)
    else:
        task, pool, urls = _esxi_to_xcpng(monkeypatch, tmp_path, how)
    assert task.phase == 'completed', (task.error, task.log_lines[-6:])
    assert pool.logins == [LOGIN_1, LOGIN_2]
    # the second disk goes up under the login the pool has then
    assert [u.split('session_id=', 1)[1].split('&', 1)[0] for u in urls] == [LOGIN_1, LOGIN_2], urls
    later = pool.calls_in('creating', 'attaching')
    assert {'VM.clone', 'VBD.create', 'VIF.create'} <= {n for n, _ in later}, later
    assert all(p[0] == LOGIN_2 for _, p in later), later
    assert not [s for s in pool.sent if _nil_in(s[2])]
