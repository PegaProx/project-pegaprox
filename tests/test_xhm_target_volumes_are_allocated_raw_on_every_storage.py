"""Every target volume of a migration onto Proxmox VE is allocated raw, the way it is written.

The XCP-ng and ESXi legs write raw bytes into the volume they allocate (dd, qemu-img -O raw),
but pvesm alloc went out without --format, so the storage's default applied. PVE 9 hands out
qcow2 on an LVM with volume chains: the copy overwrote the qcow2 header and pvesm list said
"Image is not in qcow2 format" (#1398). Each alloc of each leg says --format raw now, on every
kind of storage: block storages take raw only, and on a file storage raw is what the copy
writes. The volume pvesm names is attached as it is, so no format= can disagree with it. When
pvesm refuses, the run says what pvesm said on stderr.

An RBD image gets its bytes through a kernel device: pvesm path names a krbd image under
/dev/rbd-pve before anything mapped it, and a librbd one as an rbd: url no dd opens. The run
maps it, writes, and unmaps it again; an image that cannot be mapped gets no byte and goes.

A run that fails or is cancelled after a disk was copied names the volumes it copied, with the
command that removes them, and the new guest gets a name Proxmox VE takes and the firmware
keys the V2P import gives it.
"""
import re
import shlex
import types

import pytest
import requests

import pegaprox.core.v2p as v2p
import pegaprox.core.xhm as xhm
import gevent

VMID = 900
UPID = 'UPID:pve-a:0000ABCD:0001F00D:6729A000:qmcreate:900:root@pam:'

# storage id, the volume pvesm names for --format raw, the one PVE 9 hands out without a
# format where the storage defaults to qcow2 (None: raw is all it has), what pvesm path says
# for the raw one, and where the copy has to land
STORAGES = {
    'lvm-thick': ('san-lvm', 'san-lvm:vm-900-disk-0', 'san-lvm:vm-900-disk-0.qcow2',
                  '/dev/san/vm-900-disk-0', '/dev/san/vm-900-disk-0'),
    'lvm-thin': ('local-lvm', 'local-lvm:vm-900-disk-0', None, '/dev/pve/vm-900-disk-0',
                 '/dev/pve/vm-900-disk-0'),
    'dir': ('local', 'local:900/vm-900-disk-0.raw', 'local:900/vm-900-disk-0.qcow2',
            '/var/lib/vz/images/900/vm-900-disk-0.raw', '/var/lib/vz/images/900/vm-900-disk-0.raw'),
    'zfs': ('local-zfs', 'local-zfs:vm-900-disk-0', None, '/dev/zvol/rpool/data/vm-900-disk-0',
            '/dev/zvol/rpool/data/vm-900-disk-0'),
    'rbd': ('ceph', 'ceph:vm-900-disk-0', None,
            'rbd:ceph/vm-900-disk-0:conf=/etc/pve/ceph.conf:id=admin:keyring=/etc/pve/priv/ceph/ceph.keyring',
            '/dev/rbd0'),
    'krbd': ('ceph-krbd', 'ceph-krbd:vm-900-disk-0', None, '/dev/rbd-pve/f5c1/ceph/vm-900-disk-0',
             '/dev/rbd0'),
}
MAP_LINE = {
    'rbd': 'rbd -p ceph -c /etc/pve/ceph.conf --id admin --keyring /etc/pve/priv/ceph/ceph.keyring '
           'map vm-900-disk-0',
    'krbd': 'rbd -p ceph -c /etc/pve/ceph.conf --id admin --keyring /etc/pve/priv/ceph/ceph-krbd.keyring '
            'map vm-900-disk-0',
}


class _Out:
    def __init__(self, payload=b'', rc=0):
        self._payload = payload
        self.channel = types.SimpleNamespace(recv_exit_status=lambda: rc, shutdown_write=lambda: None,
                                             exit_status_ready=lambda: False)

    def read(self, *a):
        return self._payload


class _In:
    def __init__(self, *sinks):
        self._sinks = sinks
        self.channel = types.SimpleNamespace(shutdown_write=lambda: None)

    def write(self, data):
        for sink in self._sinks:
            sink.append(len(data))

    def flush(self):
        pass

    def close(self):
        pass


class _Node:
    """The PVE node of the target. pvesm alloc answers as PVE 9 does: the storage's default
    format when the command names none, `alloc` (stdout, stderr, rc) when given. A write lands
    where a real one would: dd onto a /dev path that is no block device makes a plain file
    there (phantoms), qemu-img refuses to create an RBD image the alloc made already, and
    Ceph removes no image that is still mapped."""

    def __init__(self, storage, listing=b'web01-flat.vmdk\n', alloc=None, map_fails=False,
                 mapped_by_pve=False, fail_write=False, on_convert=None, map_hollow=False):
        self.kind = storage
        self.storage_id, self.raw, self.qcow2, self.path, self.dest = STORAGES[storage]
        self.listing, self.alloc, self.map_fails = listing, alloc, map_fails
        # rbd map names a device that never shows up as one (udev, a stale node)
        self.map_hollow = map_hollow
        self.fail_write, self.on_convert = fail_write, on_convert
        self.calls, self.written, self.phantoms, self.maps = [], [], [], []
        self.landed = {}
        self.blocks = {self.path} if mapped_by_pve else set()
        self._allocs = 0

    def is_block(self, path):
        if path in self.blocks:
            return True
        return self.kind in ('lvm-thick', 'lvm-thin', 'zfs') and path.startswith(self.path[:-1])

    def mapped_now(self):
        return [d for d in self.maps if d in self.blocks]

    def _land(self, target):
        if target.startswith('/dev/') and not self.is_block(target):
            self.phantoms.append(target)
        return self.landed.setdefault(target, [])

    def exec_command(self, cmd, timeout=None, **kw):
        self.calls.append(cmd)
        try:
            argv = shlex.split(cmd)
        except ValueError:
            argv = cmd.split()
        if cmd.startswith('pvesm alloc'):
            if self.alloc:
                out, err, rc = self.alloc
                return _In(), _Out(out, rc), _Out(err)
            vol = self.raw if cmd.endswith('--format raw') or not self.qcow2 else self.qcow2
            vol = vol.replace('disk-0', f'disk-{self._allocs}')
            self._allocs += 1
            return _In(), _Out(f"successfully created '{vol}'\n".encode()), _Out()
        if cmd.startswith('pvesm path'):
            vol = argv[2]
            path = self.path.replace('disk-0', 'disk-' + re.search(r'disk-(\d+)', vol).group(1))
            if vol.endswith('.qcow2'):
                path = re.sub(r'(\.raw)?$', '.qcow2', path, count=1)
            return _In(), _Out(path.encode() + b'\n'), _Out()
        if argv[:2] == ['test', '-b']:
            return _In(), _Out(rc=0 if self.is_block(argv[2]) else 1), _Out()
        if argv[:1] == ['rbd'] and 'map' in argv:
            if self.map_fails:
                return _In(), _Out(rc=1), _Out(b'rbd: sysfs write failed\nrbd: map failed: (2) No such file\n')
            dev = f'/dev/rbd{len(self.maps)}'
            self.maps.append(dev)
            if not self.map_hollow:
                self.blocks.add(dev)
            return _In(), _Out(dev.encode() + b'\n'), _Out()
        if argv[:2] == ['rbd', 'unmap']:
            self.blocks.discard(argv[2])
            return _In(), _Out(), _Out()
        if argv[:2] == ['pvesm', 'free'] and self.mapped_now():
            return _In(), _Out(rc=1), _Out(b'rbd error: image still has watchers\n')
        if argv[:2] == ['qemu-img', 'dd'] or (argv[:2] == ['qemu-img', 'convert'] and argv[-1].startswith('rbd:')):
            return _In(), _Out(rc=1), _Out(b'error while creating output image: File exists\n')
        if argv[:1] == ['dd']:
            sink = self._land(next(a[3:] for a in argv if a.startswith('of=')))
            return _In(self.written, sink), _Out(rc=1 if self.fail_write else 0), _Out()
        if argv[:2] == ['qemu-img', 'convert']:
            self._land(argv[-1]).append(1)
            if self.on_convert:
                self.on_convert()
            return _In(), _Out(rc=1 if self.fail_write else 0), _Out(b'write error' if self.fail_write else b'')
        if cmd.lstrip().startswith('ls '):
            return _In(), _Out(self.listing), _Out()
        return _In(), _Out(), _Out()

    def close(self):
        pass


class _Answer:
    def __init__(self, status, data=None, message=None):
        self.status_code = status
        self._body = {'data': data, **({'message': message} if message else {})}
        self.text = str(self._body)
        self.headers = {'content-type': 'application/json;charset=UTF-8'}

    def json(self):
        return self._body


class _Pve:
    """The Proxmox VE API of the target: what it is asked to create and attach."""
    is_connected = True
    host = '10.0.0.9'
    api_port = 8006
    id = 'pve-c1'
    config = types.SimpleNamespace(ssh_user='root', pass_='pw', ssh_key='', ssh_port=22)

    def __init__(self, create_status=200):
        self.created, self.attached, self.posted = [], [], []
        self._create_status = create_status

    def _api_post(self, url, data=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if path.endswith('/qemu'):
            self.created.append(data)
            if self._create_status != 200:
                return _Answer(self._create_status, message="name: value does not look like a valid DNS name")
            return _Answer(200, UPID)
        self.posted.append((path, data))
        return _Answer(200)

    def _api_put(self, url, data=None, **kw):
        self.attached.append(data)
        return _Answer(200)

    def _wait_for_task(self, node, upid, timeout=600):
        return True

    def _api_get(self, url, **kw):
        return _Answer(200, {'status': 'running'})


def _xcp_vm(**over):
    """An XCP-ng 8.3 guest as XAPI has it: UEFI with Secure Boot off, two NICs, one disk."""
    rec = {'name_label': 'web 01', 'power_state': 'Halted', 'memory_static_max': str(2 << 30),
           'VCPUs_max': '2', 'platform': {'viridian': 'false', 'secureboot': 'false'},
           'HVM_boot_policy': 'BIOS order', 'HVM_boot_params': {'firmware': 'uefi', 'order': 'cd'},
           'VBDs': ['OpaqueRef:vbd-0'], 'VIFs': ['OpaqueRef:vif-0', 'OpaqueRef:vif-1']}
    rec.update(over)
    return rec


def _xcp_source(rec, fail_record_after=None):
    """An XCP-ng pool manager whose XAPI hands out `rec`. `fail_record_after`: VM.get_record
    raises from that call on."""
    reads = []

    def get_record(ref):
        reads.append(ref)
        if fail_record_after is not None and len(reads) > fail_record_after:
            raise RuntimeError('the pool master went away')
        return rec
    xapi = types.SimpleNamespace(
        VM=types.SimpleNamespace(get_power_state=lambda ref: 'Halted', get_record=get_record),
        VBD=types.SimpleNamespace(get_record=lambda ref: {'type': 'Disk', 'VDI': f'OpaqueRef:vdi-{ref[-1]}',
                                                          'userdevice': ref[-1], 'bootable': ref[-1] == '0'}),
        VDI=types.SimpleNamespace(get_record=lambda ref: {'uuid': f'vdi-uuid-{ref[-1]}',
                                                          'virtual_size': str(1 << 20),
                                                          'name_label': f'web01 disk {ref[-1]}'}),
        VIF=types.SimpleNamespace(get_record=lambda ref: {'network': f'OpaqueRef:net-{ref[-1]}'}),
        network=types.SimpleNamespace(get_name_label=lambda ref: {'OpaqueRef:net-0': 'LAN',
                                                                  'OpaqueRef:net-1': 'DMZ'}[ref]))
    return types.SimpleNamespace(
        is_connected=True, host='xcp', id='xcp1', _api=lambda: xapi,
        _session=types.SimpleNamespace(_session='OpaqueRef:login-1'),
        _resolve_vm=lambda vmid: 'OpaqueRef:vm', config=types.SimpleNamespace(ssl_verification=False))


class _Export:
    """export_raw_vdi of a VDI of size bytes, in one piece; `then` runs once it is sent."""

    def __init__(self, size, then=None):
        self.status_code = 200
        self.headers = {}
        self._size = size
        self._then = then

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size=None):
        yield b'\0' * self._size
        if self._then:
            self._then()

    def close(self):
        pass


def _ceph_storage_config(mgr, node, cmd, timeout=None, **kw):
    """pvesh get /storage/<id> of a pveceph-managed krbd storage, and its keyring on the node."""
    assert cmd.startswith('pvesh get /storage/'), cmd
    sid = shlex.split(cmd)[2].rsplit('/', 1)[1]
    return 0, ('{"type": "rbd", "pool": "ceph", "krbd": 1, "content": "images"}\n'
               f'HAVE /etc/pve/priv/ceph/{sid}.keyring\n'), ''


def _common(monkeypatch, node, pve):
    monkeypatch.setitem(xhm.cluster_managers, 'pve-c1', pve)
    monkeypatch.setattr(xhm, '_resolve_pve_node_ip', lambda mgr, n: '10.0.0.9')
    monkeypatch.setattr(xhm, '_next_pve_vmid', lambda mgr: VMID)
    monkeypatch.setattr(xhm, '_connect_ssh', lambda *a, **kw: node)
    monkeypatch.setattr(xhm, 'ssh_password_to', lambda mgr, host, node=None: 'pw')
    monkeypatch.setattr(xhm.time, 'sleep', lambda s: gevent.sleep(0))
    monkeypatch.setattr(v2p, '_pve_node_exec', _ceph_storage_config)


def _xcpng_to_pve(monkeypatch, node, pve, rec=None, fail_record_after=None, network_map=None,
                  then=None):
    _common(monkeypatch, node, pve)
    monkeypatch.setitem(xhm.cluster_managers, 'xcp1', _xcp_source(rec or _xcp_vm(), fail_record_after))
    task = xhm.XHMigrationTask('c0ffee01', 'xcpng_to_pve', 'xcp1', '', '7', 'pve-c1', 'pve-a',
                               node.storage_id, config={'network_map': network_map or {}})
    exports = []

    def get(url, **kw):
        exports.append(url)
        return _Export(1 << 20, then=(lambda: then(task, len(exports))) if then else None)
    monkeypatch.setattr(requests, 'get', get)
    xhm._run_xcpng_to_pve(task)
    return task


class _Esxi:
    is_connected = True
    host = '10.0.0.5'
    config = types.SimpleNamespace(ssh_user='root', pass_='pw', ssh_key='', ssh_port=22)
    disks = 1

    def get_vm_disks_for_export(self, vmid):
        return {'data': {'name': 'web_01', 'guest_os': 'ubuntu64Guest', 'memory_mb': 2048, 'cpu_count': 2,
                         'disks': [{'vmdk_file': f'[datastore1] web01/web01{"_%d" % n if n else ""}.vmdk',
                                    'capacity_bytes': (1 << 30) + 512, 'capacity_gb': 1,
                                    'label': f'Hard disk {n + 1}'} for n in range(self.disks)]}}


def _esxi_to_pve(monkeypatch, node, pve, disks=1):
    _common(monkeypatch, node, pve)
    esxi = _Esxi()
    esxi.disks = disks
    monkeypatch.setitem(xhm.cluster_managers, 'esxi1', esxi)
    task = xhm.XHMigrationTask('c0ffee02', 'esxi_to_pve', 'esxi1', 'esx-a', '42', 'pve-c1', 'pve-a',
                               node.storage_id)
    node.task = task
    xhm._run_esxi_to_pve(task)
    return task


def _allocs(node):
    return [c for c in node.calls if c.startswith('pvesm alloc')]


def _writes(node):
    return [c for c in node.calls if c.startswith(('dd ', 'qemu-img'))]


# --- each leg, each kind of storage ------------------------------------------------------------

@pytest.mark.parametrize('storage', sorted(STORAGES))
def test_the_xcpng_leg_allocates_raw_and_attaches_that_volume(monkeypatch, storage):
    node, pve = _Node(storage), _Pve()
    task = _xcpng_to_pve(monkeypatch, node, pve)
    assert task.phase == 'completed', (task.error, task.log_lines[-6:])
    allocs = _allocs(node)
    assert allocs == [f"pvesm alloc {node.storage_id} {VMID} '' 1024 --format raw"], allocs
    assert pve.attached == [{'scsi0': node.raw}], pve.attached
    # every byte went into the volume itself (an RBD image through its kernel device), none
    # into a plain file under /dev, and no map of the run is left
    assert node.landed == {node.dest: [1 << 20]}, node.landed
    assert node.phantoms == [] and node.mapped_now() == []
    writes = _writes(node)
    assert writes and all(c.startswith(f'dd of={node.dest} ') for c in writes), writes


@pytest.mark.parametrize('listing', [b'web01-flat.vmdk\n', b''], ids=['sshfs', 'scp-fallback'])
@pytest.mark.parametrize('storage', sorted(STORAGES))
def test_the_esxi_leg_allocates_raw_and_attaches_that_volume(monkeypatch, storage, listing):
    node, pve = _Node(storage, listing), _Pve()
    task = _esxi_to_pve(monkeypatch, node, pve)
    assert task.phase == 'completed', (task.error, task.log_lines[-6:])
    # 1 GiB and 512 bytes take 1048577 KiB: the convert has room for the last sector
    assert _allocs(node) == [f"pvesm alloc {node.storage_id} {VMID} '' 1048577 --format raw"], node.calls
    assert pve.attached == [{'scsi0': node.raw}], pve.attached
    converts = [c for c in node.calls if c.startswith('qemu-img convert')]
    assert len(converts) == 1 and '-O raw' in converts[0] and converts[0].endswith(f' {node.dest}'), converts
    assert node.phantoms == [] and node.mapped_now() == []


def test_no_alloc_line_of_the_module_goes_without_a_format():
    """The three alloc sites go through one helper, and its line names raw."""
    import inspect
    lines = re.findall(r'''f["']pvesm alloc (?!failed)[^\n]*''', inspect.getsource(xhm))
    assert len(lines) == 1 and lines[0].endswith('--format raw"'), lines
    assert inspect.getsource(xhm._alloc_raw_volume).count('_raw_alloc_cmd(') == 1
    assert inspect.getsource(xhm._run_xcpng_to_pve).count('_alloc_raw_volume(') == 1
    assert inspect.getsource(xhm._run_esxi_to_pve).count('_alloc_raw_volume(') == 2
    assert xhm._raw_alloc_cmd("it's", 1, 0) == "pvesm alloc 'it'\"'\"'s' 1 '' 1 --format raw"


# --- what pvesm answers ------------------------------------------------------------------------

@pytest.mark.parametrize('output,volid', [
    ("successfully created 'local-lvm:vm-900-disk-0'\n", 'local-lvm:vm-900-disk-0'),
    ("  WARNING: Sum of all thin volume sizes exceeds the size of thin pool\n"
     "  Logical volume \"vm-900-disk-0\" created.\nsuccessfully created 'local-lvm:vm-900-disk-0'",
     'local-lvm:vm-900-disk-0'),
    ('  Logical volume "vm-900-disk-0" created.\nsan-lvm:vm-900-disk-0\n', 'san-lvm:vm-900-disk-0'),
    ("WARNING: something\nlocal:900/vm-900-disk-0.raw\n", 'local:900/vm-900-disk-0.raw'),
    ("storage 'nope' does not exist\n", ''),
    ("lvcreate 'san/vm-900-disk-0' error:   Volume group \"san\" has insufficient free space\n", ''),
    ("", ''),
], ids=['plain', 'thin-warnings', 'lv-notice', 'file-after-warning', 'no-storage', 'lvm-error', 'empty'])
def test_the_volume_is_read_from_what_pvesm_says(output, volid):
    assert xhm._allocated_volid(output) == volid


# what a real pvesm does when it refuses: nothing on stdout, the reason on stderr, exit 255
OFFLINE = (b'', b"storage 'san-lvm' is not online\n", 255)


@pytest.mark.parametrize('listing', [b'web01-flat.vmdk\n', b''], ids=['sshfs', 'scp-fallback'])
def test_an_esxi_alloc_pvesm_refuses_says_why_and_stops_before_the_convert(monkeypatch, listing):
    """The SSHFS branch took whatever line came last as the volume and converted into the
    path of an error message; both branches read stdout only, so the reason was lost."""
    node = _Node('lvm-thick', listing, alloc=OFFLINE)
    task = _esxi_to_pve(monkeypatch, node, _Pve())
    assert task.phase == 'failed' and "pvesm alloc failed: storage 'san-lvm' is not online" in task.error, \
        task.error
    assert not [c for c in node.calls if c.startswith(('pvesm path', 'qemu-img convert'))], node.calls
    assert [c for c in node.calls if c.startswith('fusermount -u')], 'the datastore stayed mounted'


def test_an_xcpng_alloc_pvesm_refuses_says_why(monkeypatch):
    node = _Node('lvm-thick', alloc=OFFLINE)
    task = _xcpng_to_pve(monkeypatch, node, _Pve())
    assert task.phase == 'failed' and task.error.startswith("pvesm alloc failed: storage 'san-lvm' is not online"), \
        task.error
    # MK Jan 2027 - the VM was made first and stays, without a disk, named (_create_pve_shell)
    assert f'VM {VMID} on pve-a, made for this move, has no disk yet' in task.error, task.error
    assert _writes(node) == []


def test_a_volume_named_by_an_alloc_that_failed_is_not_taken():
    """A non-zero exit is a failed alloc even where stdout has a line that looks like a volume."""
    node = _Node('lvm-thick', alloc=(b'san-lvm:vm-900-disk-0\n', b'', 2))
    assert xhm._alloc_raw_volume(node, 'san-lvm', VMID, 1) == ('', 'san-lvm:vm-900-disk-0')
    node = _Node('lvm-thick', alloc=(b'', b'', 5))
    assert xhm._alloc_raw_volume(node, 'san-lvm', VMID, 1) == ('', 'exit 5')


# --- RBD: through a kernel device --------------------------------------------------------------

def _leg(monkeypatch, leg, node, pve=None):
    pve = pve or _Pve()
    if leg == 'xcpng':
        return _xcpng_to_pve(monkeypatch, node, pve)
    return _esxi_to_pve(monkeypatch, node, pve)


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
@pytest.mark.parametrize('storage', ['rbd', 'krbd'])
def test_an_rbd_image_is_mapped_written_and_unmapped(monkeypatch, storage, leg):
    """A librbd image is mapped with the conf and keyring its url names, an unmapped krbd one
    with those of its storage; the copy goes to the device rbd map printed, and the map goes
    once the copy is through, before the guest is made."""
    node = _Node(storage)
    task = _leg(monkeypatch, leg, node)
    assert task.phase == 'completed', (task.error, task.log_lines[-6:])
    maps = [c for c in node.calls if c.startswith('rbd ')]
    assert maps == [MAP_LINE[storage], 'rbd unmap /dev/rbd0'], maps
    write = node.calls.index(_writes(node)[-1])
    assert node.calls.index(MAP_LINE[storage]) < write < node.calls.index('rbd unmap /dev/rbd0')
    assert '/dev/rbd0' in node.landed and node.phantoms == [] and node.mapped_now() == []


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
def test_a_krbd_image_pve_has_mapped_is_written_as_it_is_and_stays_mapped(monkeypatch, leg):
    node = _Node('krbd', mapped_by_pve=True)
    task = _leg(monkeypatch, leg, node)
    assert task.phase == 'completed', task.error
    assert not [c for c in node.calls if c.startswith('rbd ')], node.calls
    assert list(node.landed) == [node.path] and node.phantoms == []
    assert node.path in node.blocks


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
@pytest.mark.parametrize('storage', ['rbd', 'krbd'])
def test_an_rbd_image_that_cannot_be_mapped_gets_no_byte_and_goes(monkeypatch, storage, leg):
    node, pve = _Node(storage, map_fails=True), _Pve()
    task = _leg(monkeypatch, leg, node, pve)
    assert task.phase == 'failed', task.phase
    assert f'rbd map of {node.raw} failed: rbd: sysfs write failed' in task.error, task.error
    assert 'ceph-common' in task.error
    assert _writes(node) == [] and node.landed == {}, node.calls
    assert f'pvesm free {node.raw}' in node.calls and 'stays on' not in task.error
    # the VM made before the copy holds nothing now, and the error names it
    assert len(pve.created) == 1 and f'VM {VMID} on pve-a, made for this move, has no disk yet' in task.error


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
def test_a_device_the_map_names_but_the_node_has_not_gets_no_byte(monkeypatch, leg):
    """dd onto a /dev path that is no block device writes a plain file and says it copied
    everything: the device rbd map printed has to be one before the copy starts."""
    node, pve = _Node('krbd', map_hollow=True), _Pve()
    task = _leg(monkeypatch, leg, node, pve)
    assert task.phase == 'failed', task.phase
    assert 'was mapped as /dev/rbd0, but the node has no block device there' in task.error, task.error
    assert [c for c in node.calls if c == 'test -b /dev/rbd0'] == ['test -b /dev/rbd0'] * 5
    assert _writes(node) == [] and node.phantoms == [] and len(pve.created) == 1
    assert node.calls.index('rbd unmap /dev/rbd0') < node.calls.index(f'pvesm free {node.raw}')


@pytest.mark.parametrize('leg', ['xcpng', 'esxi'])
def test_a_failed_copy_into_an_rbd_image_unmaps_it_before_it_frees_it(monkeypatch, leg):
    """Ceph removes no image that is mapped: the free after a failed copy went to an image
    that still had the run's map on it."""
    node = _Node('rbd', fail_write=True)
    task = _leg(monkeypatch, leg, node)
    assert task.phase == 'failed', task.phase
    assert node.calls.index('rbd unmap /dev/rbd0') < node.calls.index(f'pvesm free {node.raw}')
    assert 'stays on' not in task.error and node.mapped_now() == [], task.error


# --- a run that fails or stops once a disk is copied ------------------------------------------

# MK Jan 2027 - the VM is made before its disks (_create_pve_shell): a refused create stops the
# run before anything is stored, and the source is read once, in the planning

def test_a_refused_create_stops_before_any_disk(monkeypatch):
    node, pve = _Node('lvm-thick'), _Pve(create_status=400)
    task = _xcpng_to_pve(monkeypatch, node, pve)
    assert task.phase == 'failed' and 'creating' in task.phase_times and 'transfer' not in task.phase_times
    assert 'nothing was copied, the source VM stays' in task.error, task.error
    assert _allocs(node) == [] and _writes(node) == [] and pve.attached == []


def test_the_new_config_comes_from_the_planning_read_of_the_source(monkeypatch):
    """A second read of the VM after the copy is gone: a pool master that goes away then
    changes nothing for the VM that is made."""
    node, pve = _Node('lvm-thick'), _Pve()
    task = _xcpng_to_pve(monkeypatch, node, pve, fail_record_after=1)
    assert task.phase == 'completed', task.error
    assert len(pve.created) == 1 and pve.attached


def test_the_esxi_leg_stops_before_any_disk_when_the_create_is_refused(monkeypatch):
    node, pve = _Node('lvm-thin'), _Pve(create_status=400)
    task = _esxi_to_pve(monkeypatch, node, pve)
    assert task.phase == 'failed' and 'nothing was copied' in task.error, task.error
    assert _allocs(node) == [] and _writes(node) == []


def _cancel_after(disk):
    def then(task, exports):
        if exports == disk:
            task.cancel_event.set()
    return then


@pytest.mark.parametrize('disks', [1, 2], ids=['after-the-last-disk', 'between-two-disks'])
def test_a_cancel_once_a_disk_is_copied_names_its_volume(monkeypatch, disks):
    node, pve = _Node('lvm-thick'), _Pve()
    rec = _xcp_vm(VBDs=[f'OpaqueRef:vbd-{n}' for n in range(disks)])
    task = _xcpng_to_pve(monkeypatch, node, pve, rec=rec, then=_cancel_after(1))
    assert task.phase == 'failed' and task.error.startswith('Cancelled'), task.error
    assert f'VM {VMID} on pve-a, made for this move, holds the copied volumes (san-lvm:vm-900-disk-0)' \
        in task.error, task.error
    assert len(_allocs(node)) == 1 and len(pve.created) == 1 and pve.attached == []


def test_a_later_xcpng_disk_pvesm_refuses_names_the_one_copied_before(monkeypatch):
    class _SecondRefused(_Node):
        def exec_command(self, cmd, timeout=None, **kw):
            if cmd.startswith('pvesm alloc') and _allocs(self):
                self.alloc = OFFLINE
            return super().exec_command(cmd, timeout, **kw)
    node = _SecondRefused('lvm-thick')
    rec = _xcp_vm(VBDs=['OpaqueRef:vbd-0', 'OpaqueRef:vbd-1'])
    task = _xcpng_to_pve(monkeypatch, node, _Pve(), rec=rec)
    assert task.phase == 'failed' and 'is not online' in task.error
    assert 'copied volumes (san-lvm:vm-900-disk-0)' in task.error, task.error


def test_a_cancel_between_two_esxi_disks_names_the_first_volume(monkeypatch):
    node = _Node('lvm-thin', on_convert=lambda: node.task.cancel_event.set())
    task = _esxi_to_pve(monkeypatch, node, _Pve(), disks=2)
    assert task.phase == 'failed' and task.error.startswith('Cancelled'), task.error
    assert 'copied volumes (local-lvm:vm-900-disk-0)' in task.error, task.error
    assert len(_allocs(node)) == 1


@pytest.mark.parametrize('listing', [b'web01-flat.vmdk\n', b''], ids=['sshfs', 'scp-fallback'])
def test_a_later_esxi_disk_that_fails_names_the_volume_copied_before(monkeypatch, listing):
    class _SecondFails(_Node):
        def exec_command(self, cmd, timeout=None, **kw):
            if cmd.startswith('qemu-img convert') and self.landed:
                self.fail_write = True
            return super().exec_command(cmd, timeout, **kw)
    node = _SecondFails('lvm-thin', listing)
    task = _esxi_to_pve(monkeypatch, node, _Pve(), disks=2)
    assert task.phase == 'failed' and 'qemu-img convert failed' in task.error, task.error
    assert 'copied volumes (local-lvm:vm-900-disk-0)' in task.error, task.error
    # the second disk's own volume went
    assert 'pvesm free local-lvm:vm-900-disk-1' in node.calls


# --- what the new guest is made of -------------------------------------------------------------

def test_a_uefi_guest_of_xcpng_is_made_uefi_with_its_secure_boot_setting(monkeypatch):
    """XCP-ng 8 keeps UEFI in HVM_boot_params under the policy 'BIOS order': the policy alone
    made every UEFI guest a SeaBIOS one that does not boot."""
    node, pve = _Node('lvm-thick'), _Pve()
    task = _xcpng_to_pve(monkeypatch, node, pve, network_map={'LAN': 'vmbr0', 'DMZ': 'vmbr1'})
    assert task.phase == 'completed', task.error
    made = pve.created[0]
    assert made['bios'] == 'ovmf'
    assert (made['net0'], made['net1']) == ('virtio,bridge=vmbr0', 'virtio,bridge=vmbr1'), made
    efi = [d['efidisk0'] for _, d in pve.posted if d and 'efidisk0' in d]
    assert efi == ['san-lvm:1,efitype=4m,pre-enrolled-keys=0'], pve.posted


@pytest.mark.parametrize('params,policy,bios', [
    ({'firmware': 'uefi', 'order': 'cd'}, 'BIOS order', 'ovmf'),
    ({'firmware': 'bios', 'order': 'cd'}, 'BIOS order', 'seabios'),
    ({'order': 'dc'}, 'BIOS order', 'seabios'),
    ({}, 'UEFI', 'ovmf'),
    (None, None, 'seabios'),
])
def test_the_firmware_is_read_from_the_boot_params(params, policy, bios):
    assert xhm._xcp_bios({'HVM_boot_params': params, 'HVM_boot_policy': policy}) == bios


@pytest.mark.parametrize('platform,keys', [
    ({'viridian': 'false', 'secureboot': 'true'}, '1'),
    ({'viridian': 'false', 'secureboot': 'auto'}, '1'),
    ({'viridian': 'false', 'secureboot': 'false'}, '0'),
    ({'viridian': 'false'}, '0'),
    ({'viridian': 'true', 'secureboot': 'false'}, '1'),
    ({'viridian': 'true'}, '1'),
], ids=['linux-on', 'linux-auto', 'linux-off', 'linux-unset', 'windows-off', 'windows-unset'])
def test_the_microsoft_keys_go_where_the_v2p_import_puts_them(monkeypatch, platform, keys):
    """Secure Boot on (or auto) keeps the keys, and so does every Windows guest: its boot
    manager is signed by Microsoft. A Linux guest without Secure Boot, the key unset being
    off on XCP-ng too, gets none and boots its unsigned loader."""
    node, pve = _Node('lvm-thick'), _Pve()
    task = _xcpng_to_pve(monkeypatch, node, pve, rec=_xcp_vm(platform=platform))
    assert task.phase == 'completed', task.error
    assert [d['efidisk0'] for _, d in pve.posted if d and 'efidisk0' in d] == \
        [f'san-lvm:1,efitype=4m,pre-enrolled-keys={keys}']


def test_a_nic_whose_network_is_gone_keeps_its_place(monkeypatch):
    """A VIF whose network was destroyed has network OpaqueRef:NULL. Its NIC used to vanish
    past the first one; it is mapped by its index now, and no XAPI call gets the NULL ref."""
    asked = []
    rec = _xcp_vm()
    node, pve = _Node('lvm-thick'), _Pve()
    _common(monkeypatch, node, pve)
    src = _xcp_source(rec)
    xapi = src._api()
    xapi.VIF = types.SimpleNamespace(
        get_record=lambda ref: {'network': 'OpaqueRef:net-0' if ref.endswith('0') else 'OpaqueRef:NULL'})
    real = xapi.network.get_name_label
    xapi.network = types.SimpleNamespace(get_name_label=lambda ref: asked.append(ref) or real(ref))
    monkeypatch.setitem(xhm.cluster_managers, 'xcp1', src)
    monkeypatch.setattr(requests, 'get', lambda url, **kw: _Export(1 << 20))
    task = xhm.XHMigrationTask('c0ffee03', 'xcpng_to_pve', 'xcp1', '', '7', 'pve-c1', 'pve-a', 'san-lvm',
                               config={'network_map': {'LAN': 'vmbr0', '1': 'vmbr7'}})
    xhm._run_xcpng_to_pve(task)
    assert task.phase == 'completed', task.error
    assert (pve.created[0]['net0'], pve.created[0]['net1']) == ('virtio,bridge=vmbr0', 'virtio,bridge=vmbr7')
    assert asked == ['OpaqueRef:net-0']


@pytest.mark.parametrize('name,pve_name', [
    ('web 01', 'web-01'), ('web_01', 'web-01'), ('db01', 'db01'), ('01 backup', 'vm-01-backup'),
    ('  ', 'vm-900'), ('', 'vm-900'), ('x' * 80, 'x' * 63), ('Win Server (2022) #2', 'Win-Server-2022-2'),
])
def test_the_new_guest_gets_a_name_proxmox_ve_takes(name, pve_name):
    task = types.SimpleNamespace(log=lambda m: None)
    got = xhm._pve_vm_name(task, name, VMID)
    assert got == pve_name
    assert len(got) <= 63 and got[0].isalpha() and not got.endswith('-')


def test_both_legs_onto_proxmox_send_that_name(monkeypatch):
    node, pve = _Node('lvm-thin'), _Pve()
    assert _xcpng_to_pve(monkeypatch, node, pve).phase == 'completed'
    node2, pve_b = _Node('lvm-thin'), _Pve()
    assert _esxi_to_pve(monkeypatch, node2, pve_b).phase == 'completed'
    assert pve.created[0]['name'] == 'web-01' and pve_b.created[0]['name'] == 'web-01'
