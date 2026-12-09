"""A made-up Proxmox VE cluster API for the guest disk timeouts and the subcluster disks: VMs
with configs, the QEMU guest agent of each (os info, exec and its status), the storage
contents, VM create and config PUT the way PVE allocates <storage>:<GiB>, volume deletes and
the task states. A node shell that answers the 'subdisk' step by making the file here.

Every value a test can look at afterwards is state on the fake: guests[vmid]['disks'] the
timeouts inside the guest, guests[vmid]['reg'] the TimeOutValue of a Windows guest, files the
images on each storage, execs every command a guest agent ran.

MK Dec 2026
"""
import json
import types
from unittest.mock import MagicMock
from urllib.parse import unquote

from _ocfs2_pve import CID
import _ocfs2_node as N
from pegaprox.core import ocfs2_guest_timeouts as G
from pegaprox.core import ocfs2_steps

QEMU = 'QEMU HARDDISK   '
# the guest driver of a disk's controller when a test names none: LSI (scsihw lsi), which gives up
DRIVER = 'sym53c8xx'
REG_MISSING = {'en': 'ERROR: The system was unable to find the specified registry key or value.\r\n',
               'de': 'FEHLER: Der angegebene Registrierungsschl\u00fcssel bzw. Wert wurde nicht gefunden.\r\n'}


def linux(v, node='node1', status='running', disks=(('sda', 30, QEMU),), agent='1', **cfg):
    return {'node': node, 'status': status, 'os': 'linux', 'agent_state': 'ok',
            'disks': [list(x) for x in disks], 'reg': None,
            'config': dict({'name': f'g{v}', 'ostype': 'l26', 'agent': agent, 'scsihw': 'lsi',
                            'scsi0': f'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native,size=8G'}, **cfg)}


def windows(v, node='node1', reg=None, status='running', **cfg):
    return {'node': node, 'status': status, 'os': 'windows', 'agent_state': 'ok', 'disks': [], 'reg': reg,
            'config': dict({'name': f'w{v}', 'ostype': 'win11', 'agent': '1',
                            'scsi0': f'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native,size=60G'}, **cfg)}


def _resp(code, data=None, message=None):
    body = {'data': data}
    if message is not None:
        body['message'] = message
    return types.SimpleNamespace(status_code=code, json=lambda: body, text=json.dumps(body))


class GuestPve:
    def __init__(self, guests, storages=None, nodes=('node1', 'node2', 'node3')):
        self.guests = {v: dict(g, config=dict(g['config'])) for v, g in guests.items()}
        self.storages = [dict(e) for e in (storages if storages is not None else N.STORAGES)]
        if storages is None:
            # as PegaProx creates a datastore's storage: qcow2 by default (dir storages say raw)
            next(e for e in self.storages if e['storage'] == 'ocfsdata')['format'] = 'qcow2'
        self.nodes = list(nodes)
        self.files = {}               # storage -> {volname: {'vmid', 'subclusters'}}
        for v, g in self.guests.items():
            for val in g['config'].values():
                vol = str(val).split(',')[0]
                if ':' in vol and '/' in vol:
                    sid, name = vol.split(':', 1)
                    self.files.setdefault(sid, {})[name] = {'vmid': v, 'subclusters': False}
        self.execs = []               # (vmid, argv)
        self.calls = []               # (method, path)
        self.tasks = {}
        self.task_exit = {}           # kind -> exit status of the next such task
        self.fail = set()             # (method, path) answered 500
        self.put_refuses = None       # fn(vmid, data) -> message or None
        self.rule = {}                # vmid -> the timeout the udev rule sets
        self.rule_match = {}          # vmid -> the match of the timeouts it raises
        self.hold = None              # fn(vmid, argv) run before a guest command, a test's clock
        self.pending = {}             # vmid -> {key: value} PVE kept as pending
        self._n = 0

    # --- the transport ----------------------------------------------------------------------

    def manager(self, cid=CID):
        m = MagicMock(name=f'manager[{cid}]')
        m.cluster_id, m.cluster_type, m.is_connected, m.id = cid, 'proxmox', True, cid
        m.host, m.api_port = '192.0.2.200', 8006
        m.config.name = cid
        m._api_get.side_effect = lambda url, **kw: self.request('GET', url, **kw)
        m._api_post.side_effect = lambda url, **kw: self.request('POST', url, **kw)
        m._api_put.side_effect = lambda url, **kw: self.request('PUT', url, **kw)
        m._api_delete.side_effect = lambda url, **kw: self.request('DELETE', url, **kw)
        return m

    def request(self, method, url, data=None, params=None, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        self.calls.append((method, path))
        if (method, path) in self.fail:
            return _resp(500, message='refused by the test')
        return getattr(self, method.lower())(path, data or {}, params or {})

    def _upid(self, node, kind, vmid, exit_status='OK'):
        self._n += 1
        upid = f'UPID:{node}:0000{self._n:04X}:0000ABCD:65000000:{kind}:{vmid}:root@pam:'
        self.tasks[upid] = {'status': 'stopped', 'exitstatus': exit_status}
        return upid

    # --- reads ------------------------------------------------------------------------------

    def _content(self, sid, vmid=None):
        return [{'volid': f'{sid}:{name}', 'vmid': f['vmid'], 'content': 'images',
                 'format': name.rsplit('.', 1)[-1]}
                for name, f in sorted(self.files.get(sid, {}).items()) if vmid is None or f['vmid'] == vmid]

    def get(self, path, data, params):
        if path == '/storage':
            return _resp(200, [dict(e) for e in self.storages])
        if path.startswith('/storage/'):
            e = next((dict(e) for e in self.storages if e['storage'] == path.split('/')[2]), None)
            return _resp(200 if e else 500, e)
        if path == '/cluster/resources?type=vm':
            return _resp(200, [{'vmid': v, 'node': g['node'], 'type': 'qemu', 'status': g['status'],
                                'name': g['config'].get('name', ''), 'template': 0}
                               for v, g in sorted(self.guests.items())])
        parts = path.split('?', 1)
        bits = parts[0].strip('/').split('/')
        if len(bits) == 5 and bits[0] == 'nodes' and bits[2] == 'storage' and bits[4] == 'content':
            vmid = int(parts[1].split('=', 1)[1]) if len(parts) == 2 else None
            return _resp(200, self._content(bits[3], vmid))
        if len(bits) >= 4 and bits[0] == 'nodes' and bits[2] == 'tasks':
            t = self.tasks.get(unquote(bits[3]))
            return _resp(200 if t else 500, t)
        if len(bits) >= 5 and bits[0] == 'nodes' and bits[2] == 'qemu':
            vmid = int(bits[3])
            g = self.guests.get(vmid)
            if g is None or g['node'] != bits[1]:
                return _resp(500, message=f'Configuration file nodes/{bits[1]}/qemu-server/{vmid}.conf does not exist')
            rest = '/'.join(bits[4:])
            if rest == 'config':
                return _resp(200, dict(g['config'], digest='d' * 40))
            if rest == 'pending':
                rows = [{'key': k, 'value': v} for k, v in g['config'].items()]
                rows += [{'key': k, 'pending': v} for k, v in (self.pending.get(vmid) or {}).items()]
                return _resp(200, rows)
            if rest == 'status/current':
                return _resp(200, {'status': g['status']})
            if rest == 'agent/get-osinfo':
                return self._agent(g, lambda: {'result': {'id': 'mswindows', 'name': 'Microsoft Windows'}
                                                if g['os'] == 'windows' else
                                                {'id': 'debian', 'kernel-release': '6.12.0', 'name': 'Debian'}})
            if rest == 'agent/exec-status':
                got = g.setdefault('pids', {}).get(int(params['pid']))
                return _resp(200, got) if got else _resp(500, message='unknown pid')
        raise AssertionError(f'a read the fake does not know: {path}')

    def _agent(self, g, fn):
        if g['status'] != 'running':
            return _resp(500, message=f"VM {g['config'].get('name')} is not running")
        if g['agent_state'] == 'silent' or str(g['config'].get('agent', '0')) == '0':
            return _resp(500, message='QEMU guest agent is not running')
        return _resp(200, fn())

    # --- the guest agent --------------------------------------------------------------------

    def _run(self, vmid, g, argv):
        """(exitcode, out, err) of a command in the guest, as the guest would run it."""
        if self.hold:
            self.hold(vmid, argv)
        if argv[:3] == ['/bin/sh', '-c', G.READ_LINUX]:
            out = ''
            for disk in g['disks']:
                dev, secs, model = disk[:3]
                driver = disk[3] if len(disk) > 3 else DRIVER
                if dev.startswith('vd'):
                    out += f'virtio {dev}\n'
                else:
                    out += f"scsi {dev} {'-' if secs is None else secs} {driver or '-'} {model}\n"
            return 0, out + 'end\n', ''
        if argv[:3] == ['/bin/sh', '-c', G.WRITE_LINUX]:
            # as the script does it: the virtual disks below the number get it, no other
            n, below = int(argv[4]), argv[5]
            self.rule[vmid] = n
            self.rule_match[vmid] = below
            for d in g['disks']:
                if d[2].startswith('QEMU HARDDISK') and not g.get('sticky') and d[1] is not None and d[1] < n:
                    d[1] = n
            return 0, 'written\n', ''
        if argv == ['reg', 'query', G.DISK_SERVICE]:
            # the listing of the key: the same words in every language of the guest
            out = '\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Disk\r\n' \
                  '    DisplayName    REG_SZ    Disk Driver\r\n' \
                  '    ErrorControl    REG_DWORD    0x1\r\n'
            if g['reg'] is not None:
                out += f"    TimeOutValue    REG_DWORD    {hex(g['reg'])}\r\n"
            return 0, out + '    Type    REG_DWORD    0x1\r\n\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\' \
                            'Services\\Disk\\Enum\r\n', ''
        if argv[:2] == ['reg', 'query']:
            # one value asked by name: reg.exe says it is missing in the language of the guest
            if g['reg'] is None:
                return 1, '', REG_MISSING[g.get('lang', 'en')]
            return 0, f"\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Disk\r\n    TimeOutValue    " \
                      f"REG_DWORD    {hex(g['reg'])}\r\n\r\n", ''
        if argv[:2] == ['reg', 'add']:
            if not g.get('sticky'):
                g['reg'] = int(argv[argv.index('/d') + 1])
            return 0, 'The operation completed successfully.\r\n', ''
        raise AssertionError(f'a command the fake guest does not know: {argv}')

    def post(self, path, data, params):
        bits = path.strip('/').split('/')
        if len(bits) >= 6 and bits[2] == 'qemu' and bits[4:] == ['agent', 'exec']:
            vmid = int(bits[3])
            g = self.guests[vmid]
            argv = list(data['command'])
            self.execs.append((vmid, argv))
            if g['agent_state'] == 'blocked':
                return _resp(500, message="Agent error: The command guest-exec has been disabled for this instance")
            pre = self._agent(g, lambda: None)
            if pre.status_code != 200:
                return pre
            code, out, err = self._run(vmid, g, argv)
            pid = len(g.setdefault('pids', {})) + 1
            # a command that hangs in the guest never says it exited; hang_write: only a change
            reads = argv[:2] == ['reg', 'query'] or argv[2:3] == [G.READ_LINUX]
            g['pids'][pid] = {'exited': 0} if g.get('hang') or (g.get('hang_write') and not reads) else \
                {'exited': 1, 'exitcode': code, 'out-data': out, 'err-data': err}
            if g.get('truncated'):
                g['pids'][pid]['out-truncated'] = True
            return _resp(200, {'pid': pid})
        if len(bits) == 3 and bits[0] == 'nodes' and bits[2] == 'qemu':
            return self._create(bits[1], data)
        raise AssertionError(f'a write the fake does not know: POST {path}')

    # --- disks ------------------------------------------------------------------------------

    def _allocate(self, vmid, value):
        """The drive string with <storage>:<GiB> made into a volume, as PVE does it; None for
        a volume PVE would refuse (one that does not exist)."""
        vol, _, rest = value.partition(',')
        sid, _, name = vol.partition(':')
        if '/' in name:
            return value if name in self.files.get(sid, {}) else None
        n = 0
        while f'{vmid}/vm-{vmid}-disk-{n}.qcow2' in self.files.setdefault(sid, {}):
            n += 1
        new = f'{vmid}/vm-{vmid}-disk-{n}.qcow2'
        self.files[sid][new] = {'vmid': vmid, 'subclusters': False}
        opts = [p for p in rest.split(',') if p and not p.startswith('format=')]
        return ','.join([f'{sid}:{new}'] + opts)

    def _apply(self, vmid, data):
        out = {}
        for k, v in data.items():
            if k[:4] in ('scsi', 'sata', 'virt') or k[:3] == 'ide':
                got = self._allocate(vmid, str(v))
                if got is None:
                    return None, f"volume '{str(v).split(',')[0]}' does not exist"
                out[k] = got
            elif k not in ('vmid', 'start'):
                out[k] = v
        return out, None

    def _create(self, node, data):
        vmid = int(data['vmid'])
        if vmid in self.guests:
            return _resp(500, message=f'VM {vmid} already exists')
        why = self.put_refuses(vmid, data) if self.put_refuses else None
        if why:
            return _resp(500, message=why)
        cfg, why = self._apply(vmid, data)
        if why:
            return _resp(500, message=why)
        status = self.task_exit.pop('qmcreate', 'OK')
        if status == 'OK' or 'start' in status:
            self.guests[vmid] = {'node': node, 'status': 'stopped', 'os': 'linux', 'agent_state': 'ok', 'disks': [],
                                 'reg': None, 'config': cfg}
        return _resp(200, self._upid(node, 'qmcreate', vmid, status))

    def put(self, path, data, params):
        bits = path.strip('/').split('/')
        if len(bits) == 5 and bits[2] == 'qemu' and bits[4] == 'config':
            vmid = int(bits[3])
            g = self.guests[vmid]
            why = self.put_refuses(vmid, data) if self.put_refuses else None
            if why:
                return _resp(500, message=why)
            cfg, why = self._apply(vmid, data)
            if why:
                return _resp(500, message=why)
            g['config'].update(cfg)
            return _resp(200, None)
        raise AssertionError(f'a write the fake does not know: PUT {path}')

    def delete(self, path, data, params):
        bits = path.strip('/').split('/')
        if len(bits) == 6 and bits[2] == 'storage' and bits[4] == 'content':
            sid, name = unquote(bits[5]).split(':', 1)
            self.files.get(sid, {}).pop(name, None)
            return _resp(200, self._upid(bits[1], 'imgdel', name.split('/')[0]))
        raise AssertionError(f'a write the fake does not know: DELETE {path}')


class SubdiskShell:
    """A node login that answers the 'subdisk' step: makes the file on the fake, or answers
    what `answer` says ('refused <code> <text>', 'failed <text>', or a whole answer)."""

    def __init__(self, pve, node, answer=None, log=None):
        self.pve, self.node, self.answer, self.log = pve, node, answer, log if log is not None else []
        self.closed = False

    def run(self, script, data=None, timeout=None, limit=None):
        assert script == ocfs2_steps.script('subdisk'), 'a script that is not the subdisk step went to a node'
        head, *rest = data.rstrip('\n').split('\n')
        assert head == 'pegaprox-ocfs2-step subdisk 1' and rest[-1] == 'end', data
        doc = dict(ln.split('=', 1) for ln in rest[:-1])
        self.log.append((self.node, doc, timeout))
        status, lines = 'ok', []
        if self.answer:
            got = self.answer(self.node, doc) if callable(self.answer) else self.answer
            if got.startswith('refused '):
                status, lines = 'refused', [got]
            elif got.startswith('failed '):
                status, lines = 'failed', [got]
            else:
                return 0, got, ''
        else:
            sid, vmid, name = doc['STOREID'], int(doc['VMID']), doc['FILE']
            files = self.pve.files.setdefault(sid, {})
            if f'{vmid}/{name}' in files:
                status, lines = 'refused', [f'refused exists {name} is there already']
            else:
                files[f'{vmid}/{name}'] = {'vmid': vmid, 'subclusters': True, 'size': int(doc['SIZE']),
                                           'preallocation': doc['PREALLOC']}
                lines = [f"made {name} {doc['SIZE']} 4242"]
        rc = {'ok': 0, 'refused': 3, 'failed': 1}[status]
        return rc, '\n'.join(['~~pp-ocfs2-step subdisk 1'] + lines + [f'~~end pp-ocfs2-step subdisk {status}']) + '\n', ''

    def close(self):
        self.closed = True
