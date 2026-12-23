"""The Proxmox VE API of a few VMs as state, and a node that answers the clone step - for the
fast clone, the guest recovery and the drive fix.

QemuPve keeps each VM's node, state, config, pending changes and snapshots, and answers
what those jobs read and write: config with a digest (the sha1 of the config text, as
Proxmox VE gives it), status, snapshots, pending, the guest and HA lists, tasks, create,
config writes with a digest check, stop, migrate, start and destroy. A task ends at once;
what it does is in `tasks`. A test changes the state between calls with before(method,
path), makes a call answer 500 with fail {(method, path)}, keeps a VM from stopping with
stuck {vmid} and from moving with pinned {vmid}. files {vmid: [image file]} are the images
of each id on the datastore, the clone's and any an earlier guest left: a destroy takes the
ones its config names, all of them with destroy-unreferenced-disks, and a DELETE of a
storage volume takes that one.

CloneShell is the node the copy runs on: it checks the document's pins against QemuPve
the way the step does under the lock, then "reflinks" (notes the files); refuse=code makes
it refuse with that code, lost=True gives no answer at all, then(pve) runs once it answered.
"""
import hashlib
import json
import types
from unittest.mock import MagicMock
from urllib.parse import unquote

from pegaprox.core import ocfs2_steps

CID = 'cluster_1'
UPID = 'UPID:{node}:0000AAAA:0000BBBB:6789ABCD:{kind}:{vmid}:root@pam:'


def conf_text(cfg):
    return ''.join(f'{k}: {v}\n' for k, v in sorted(cfg.items()))


def digest(cfg):
    return hashlib.sha1(conf_text(cfg).encode()).hexdigest()


def _resp(status, data=None, message=None):
    body = {'data': data} if status == 200 else {'message': message or 'refused by the test'}
    return types.SimpleNamespace(status_code=status, json=lambda: body, text=json.dumps(body))


class QemuPve:
    def __init__(self, guests, storages=None, nodes=('node1', 'node2', 'node3'), ha_resources=None):
        """guests {vmid: {'node', 'status', 'config', 'snapshots'?, 'pending'?, 'lock'?}}"""
        self.guests = {v: dict(g, config=dict(g['config']), pending=dict(g.get('pending') or {}),
                               snapshots=list(g.get('snapshots') or []))
                       for v, g in guests.items()}
        self.storages = [dict(e) for e in storages or []]
        self.nodes = list(nodes)
        self.ha = list(ha_resources or [])
        self.tasks = {}
        self.calls = []
        self.fail = set()
        self.stuck, self.pinned = set(), set()
        self.before = None
        self.task_fails = {}            # kind -> exit status of the next such task
        self.files = {}                 # vmid -> image files the clone step made

    # --- reads ------------------------------------------------------------------------------

    def _guest_path(self, path):
        parts = path.strip('/').split('/')
        if len(parts) >= 4 and parts[0] == 'nodes' and parts[2] == 'qemu' and parts[3].isdigit():
            return parts[1], int(parts[3]), '/'.join(parts[4:])
        return None, None, None

    def read(self, path):
        if path == '/cluster/resources?type=vm':
            return [{'vmid': v, 'node': g['node'], 'type': 'qemu', 'status': g['status'],
                     'name': g['config'].get('name', f'g{v}'), 'template': 0} for v, g in sorted(self.guests.items())]
        if path == '/cluster/ha/resources':
            return list(self.ha)
        if path == '/storage':
            return [dict(e) for e in self.storages]
        if path.startswith('/storage/'):
            sid = unquote(path.split('/')[2])
            return next((dict(e) for e in self.storages if e.get('storage') == sid), None)
        if path == '/nodes':
            return [{'node': n, 'status': 'online'} for n in self.nodes]
        if path == '/cluster/config/nodes':
            return [{'node': n, 'name': n, 'nodeid': str(k)} for k, n in enumerate(self.nodes, 1)]
        if path.startswith('/nodes/') and '/tasks/' in path:
            upid = unquote(path.split('/tasks/', 1)[1].rsplit('/status', 1)[0])
            return self.tasks.get(upid)
        node, vmid, rest = self._guest_path(path)
        g = self.guests.get(vmid)
        if g is None or g['node'] != node:
            return None
        if rest == 'status/current':
            out = {'status': g['status'], 'name': g['config'].get('name', '')}
            if g.get('lock'):
                out['lock'] = g['lock']
            return out
        if rest == 'config':
            out = dict(g['config'], digest=digest(g['config']))
            if g.get('lock'):
                out['lock'] = g['lock']
            return out
        if rest == 'snapshot':
            return [{'name': s} for s in g['snapshots']] + [{'name': 'current'}]
        if rest == 'pending':
            rows = [{'key': k, 'value': v} for k, v in g['config'].items()]
            for k, v in g['pending'].items():
                row = next((r for r in rows if r['key'] == k), None)
                if row is None:
                    rows.append({'key': k, 'pending': v})
                else:
                    row['pending'] = v
            return rows
        return None

    def get(self, url, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        self.calls.append(('GET', path, None))
        if ('GET', path) in self.fail:
            return _resp(500)
        data = self.read(path)
        return _resp(200, data) if data is not None else _resp(500, message='no such thing')

    # --- writes -----------------------------------------------------------------------------

    def _task(self, node, kind, vmid, ok=True):
        upid = UPID.format(node=node, kind=kind, vmid=vmid)
        n = sum(1 for u in self.tasks if u.startswith(upid))
        upid = f'{upid}{n}' if n else upid
        status = self.task_fails.pop(kind, None)
        self.tasks[upid] = {'status': 'stopped', 'exitstatus': status or ('OK' if ok else 'failed')}
        return upid, status is None and ok

    def write(self, method, url, data=None, params=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if self.before:
            self.before(method, path)
        d = dict(data or {})
        self.calls.append((method, path, dict(d, **(params or {}))))
        if (method, path) in self.fail:
            return _resp(500)
        if method == 'POST' and path.count('/') == 3 and path.endswith('/qemu'):
            node, vmid = path.split('/')[2], int(d.pop('vmid'))
            if vmid in self.guests:
                return _resp(500, message=f'VM {vmid} already exists')
            # as Proxmox VE answers anyone but root@pam; it gives every new VM a vmgenid itself
            if 'vmgenid' in d:
                return _resp(500, message="only root can set 'vmgenid' config")
            d.setdefault('vmgenid', f'00000000-0000-4000-8000-{vmid:012d}')
            upid, ok = self._task(node, 'qmcreate', vmid)
            if ok:
                self.guests[vmid] = {'node': node, 'status': 'stopped', 'config': d, 'pending': {}, 'snapshots': []}
            return _resp(200, upid)
        if method == 'DELETE' and '/storage/' in path and '/content/' in path:
            vol = unquote(path.split('/content/', 1)[1])
            owner, _s, name = vol.partition(':')[2].partition('/')
            have = self.files.get(int(owner), []) if owner.isdigit() else []
            if name not in have:
                return _resp(500, message=f'volume {vol} does not exist')
            have.remove(name)
            upid, _ok = self._task(path.split('/')[2], 'imgdel', int(owner))
            return _resp(200, upid)
        node, vmid, rest = self._guest_path(path)
        g = self.guests.get(vmid)
        if method == 'DELETE' and rest == '' and g is not None:
            upid, ok = self._task(node, 'qmdestroy', vmid)
            if ok:
                cfg = self.guests.pop(vmid)['config']
                named = {str(v).split(',')[0].rsplit('/', 1)[-1] for v in cfg.values()}
                left = [] if (params or {}).get('destroy-unreferenced-disks') else \
                    [x for x in self.files.get(vmid, []) if x not in named]
                if left:
                    self.files[vmid] = left
                else:
                    self.files.pop(vmid, None)
            return _resp(200, upid)
        if g is None or g['node'] != node:
            return _resp(500, message='no such VM')
        if method == 'PUT' and rest == 'config':
            if d.pop('digest', None) != digest(g['config']):
                return _resp(500, message='detected modified configuration - file changed by other user?')
            target = g['pending'] if g['status'] == 'running' else g['config']
            target.update(d)
            return _resp(200, None)
        if method == 'POST' and rest == 'status/stop':
            upid, ok = self._task(node, 'qmstop', vmid, ok=vmid not in self.stuck)
            if ok:
                g['status'] = 'stopped'
            return _resp(200, upid)
        if method == 'POST' and rest == 'migrate':
            upid, ok = self._task(node, 'qmigrate', vmid, ok=vmid not in self.pinned and g['status'] == 'stopped')
            if ok:
                g['node'] = d['target']
            return _resp(200, upid)
        if method == 'POST' and rest == 'status/start':
            upid, ok = self._task(node, 'qmstart', vmid)
            if ok:
                g['status'] = 'running'
            return _resp(200, upid)
        raise AssertionError(f'a write the fake does not know: {method} {path}')

    def manager(self, cid=CID):
        m = MagicMock(name=f'manager[{cid}]')
        m.cluster_id, m.cluster_type, m.is_connected = cid, 'proxmox', True
        m.host, m.api_port = '192.0.2.200', 8006
        m.config.name = cid
        m._api_get.side_effect = self.get
        m._api_post.side_effect = lambda url, **kw: self.write('POST', url, **kw)
        m._api_put.side_effect = lambda url, **kw: self.write('PUT', url, **kw)
        m._api_delete.side_effect = lambda url, **kw: self.write('DELETE', url, **kw)
        return m

    def wrote(self, method=None):
        return [(m, p, d) for m, p, d in self.calls if m != 'GET' and (method is None or m == method)]


class CloneShell:
    """A node login that answers the clone step from the state of a QemuPve."""

    def __init__(self, pve, node, refuse=None, lost=False, sent=None, then=None):
        self.pve, self.node, self.refuse, self.lost, self.then = pve, node, refuse, lost, then
        self.sent = sent if sent is not None else []
        self.closed = False

    def close(self):
        self.closed = True

    def run(self, script, data=None, timeout=None, limit=None):
        assert script == ocfs2_steps.script('clone'), 'a script that is not the clone step went to the node'
        lines = data.rstrip('\n').split('\n')
        assert lines[0] == 'pegaprox-ocfs2-step clone 1' and lines[-1] == 'end'
        doc = dict(ln.split('=', 1) for ln in lines[1:-1])
        self.sent.append((self.node, doc, timeout))
        try:
            return self._answer(doc)
        finally:
            if self.then:
                self.then(self.pve)

    def _answer(self, doc):
        if self.lost:
            return 124, '', ''
        vmid, newid = int(doc['VMID']), int(doc['NEWID'])
        src, new = self.pve.guests.get(vmid), self.pve.guests.get(newid)
        code = self.refuse
        if code is None and (src is None or src['node'] != self.node):
            code = 'not_on_this_node'
        if code is None and digest(src['config']) != doc['CONF_SHA1']:
            code = 'config_changed'
        if code is None and (new is None or digest(new['config']) != doc['NEW_SHA1']):
            code = 'new_vm_changed'
        if code is None and src['status'] != 'stopped':
            code = 'vm_not_stopped'
        head = ['~~pp-ocfs2-step clone 1']
        if code:
            return 3, '\n'.join(head + [f'refused {code} the test says no', '~~end pp-ocfs2-step clone refused']) + '\n', ''
        out = []
        for k, pair in enumerate(doc['FILES'].split(',')):
            dst = pair.split('/', 1)[1]
            self.pve.files.setdefault(newid, []).append(dst)
            out.append(f'cloned {dst} {34359738368} {1310720 + k}')
        return 0, '\n'.join(head + out + ['~~end pp-ocfs2-step clone ok']) + '\n', ''
