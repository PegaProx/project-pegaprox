"""The guest configs of a Proxmox VE cluster as the OCFS2 aio fix reads and writes them.

GuestApi answers GET status/current, config (with the pending values applied, or as it runs
with current=1), pending, /cluster/resources and /storage, and takes PUT .../config the way
qemu-server does: the digest has to match, a stopped VM gets the change at once, a running
one gets a drive whose aio changes as pending (aio cannot be hotplugged) and keeps running on
the old value. Every read and write is kept. No network anywhere.

The domain is the one of _ocfs2_node and _ocfs2_pve: datastore ocfsdata on /mnt/pve/ocfsdata
with a second storage ocfschain below it.
"""
import hashlib
import json
import threading
import time
import types
from unittest.mock import MagicMock

import _ocfs2_node as N
from _ocfs2_pve import CID
from pegaprox.background import ocfs2_health
from pegaprox.core import ocfs2_eval

MP = '/mnt/pve/ocfsdata'


def _resp(status, data=None, message=''):
    return types.SimpleNamespace(status_code=status, json=lambda: {'data': data, 'message': message},
                                 text=message)


class GuestApi:
    def __init__(self, guests=None, storages=None):
        """guests: {vmid: {'node', 'status', 'config', 'pending'?, 'lock'?, 'name'?}}"""
        self.guests = {}
        for vmid, g in (guests or {}).items():
            self.add(vmid, **g)
        self.storages = N.STORAGES if storages is None else storages
        self.gets, self.puts, self.posts = [], [], []
        self.fail = set()
        self.tasks = []
        self.task_status = {}
        self.no_digest = False
        self._lock = threading.Lock()

    def add(self, vmid, node='node1', status='stopped', config=None, pending=None, lock=None, name=None):
        self.guests[vmid] = {'node': node, 'status': status, 'config': dict(config or {}),
                             'pending': dict(pending or {}), 'lock': lock, 'name': name or f'vm{vmid}'}

    @staticmethod
    def digest(g):
        return hashlib.sha1(json.dumps([g['config'], g['pending']], sort_keys=True).encode()).hexdigest()

    def _guest(self, path):
        parts = path.split('?')[0].split('/')
        # /nodes/<n>/qemu/<vmid>/...
        if len(parts) < 6 or parts[1] != 'nodes' or parts[3] != 'qemu':
            return None, None
        g = self.guests.get(int(parts[4]))
        if g is None or g['node'] != parts[2]:
            return None, None
        return g, '/'.join(parts[5:])

    def get(self, url, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        with self._lock:
            self.gets.append(path)
        if path in self.fail:
            return _resp(500)
        if path == '/cluster/resources?type=vm':
            return _resp(200, [{'vmid': v, 'node': g['node'], 'type': 'qemu', 'name': g['name'],
                                'status': g['status']} for v, g in sorted(self.guests.items())])
        if path == '/storage':
            return _resp(200, self.storages)
        g, rest = self._guest(path)
        if g is None:
            return _resp(500)
        if rest == 'status/current':
            out = {'status': g['status'], 'name': g['name']}
            if g['lock']:
                out['lock'] = g['lock']
            return _resp(200, out)
        if rest == 'config':
            cfg = dict(g['config'])
            if '?current=1' not in path:
                cfg.update(g['pending'])
            if not self.no_digest:
                cfg['digest'] = self.digest(g)
            return _resp(200, dict(cfg, name=g['name']))
        if rest == 'pending':
            rows = [{'key': k, 'value': v} for k, v in sorted(g['config'].items())]
            for k, v in g['pending'].items():
                row = next((r for r in rows if r['key'] == k), None)
                if row is None:
                    rows.append({'key': k, 'pending': v})
                else:
                    row['pending'] = v
            return _resp(200, rows)
        return _resp(500)

    def put(self, url, data=None, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        data = dict(data or {})
        with self._lock:
            self.puts.append((path, dict(data)))
        g, rest = self._guest(path)
        if g is None or rest != 'config':
            return _resp(500, message='no such guest')
        # without a digest PVE takes it as it comes; with one it has to be the current one
        if data.pop('digest', self.digest(g)) != self.digest(g):
            return _resp(500, message='detected modified configuration - file changed by other user? Try again.')
        for k, v in data.items():
            old = g['config'].get(k)
            aio_changes = old is not None and ocfs2_eval.drive_options(old)[1].get('aio') != \
                ocfs2_eval.drive_options(v)[1].get('aio')
            if g['status'] == 'running' and aio_changes:
                g['pending'][k] = v
            else:
                g['config'][k] = v
        return _resp(200, None)

    def post(self, url, data=None, **kw):
        """A create, clone, disk move or migration: kept, answered with a task id."""
        path = url.split('/api2/json', 1)[1]
        data = dict(data or {})
        with self._lock:
            self.posts.append((path, data))
        last = path.rstrip('/').rsplit('/', 1)[-1]
        kind = {'clone': 'qmclone', 'move_disk': 'qmmove', 'migrate': 'qmigrate'}.get(last, 'qmcreate')
        vmid = data.get('vmid') if kind == 'qmcreate' else path.split('/')[4]
        return _resp(200, f'UPID:node1:0000A1B2:0001C3D4:6700AB01:{kind}:{vmid}:root@pam:')

    def manager(self, cid=CID, tasks=None):
        m = MagicMock(name=f'manager[{cid}]')
        m.id = m.cluster_id = cid
        m.cluster_type, m.is_connected = 'proxmox', True
        m.host, m.api_port = '192.0.2.200', 8006
        m.config.name = 'cluster one'
        m._api_get.side_effect = self.get
        m._api_put.side_effect = self.put
        m._api_post.side_effect = self.post
        m.get_tasks.side_effect = lambda limit=50, force=False: list(self.tasks)
        m.get_task_status.side_effect = lambda node, upid: self.task_status.get(upid)
        return m


def cache_domain(api, cid=CID, name=N.CLUSTER, managed=True, checked_at=None, storages=None):
    """Put a status look at the domain into the cache of ocfs2_health, with the disk items the
    evaluation finds in the guests of `api` as they are now; the look read every guest."""
    on = ocfs2_eval.storages_on_mounts(api.storages if storages is None else storages, [MP])
    guests = [{'node': g['node'], 'vmid': v, 'type': 'qemu', 'config': dict(g['config']),
               'pending': dict(g['pending'])} for v, g in sorted(api.guests.items())]
    entry = {'cluster_id': cid, 'domain': name, 'managed': managed, 'display_name': '', 'state': 'critical',
             'items': ocfs2_eval.disk_scan(guests, on), 'unknown': [], 'nodes': {},
             'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID, 'mountpoint': MP,
                             'storages': sorted(on) if not managed else []}],
             'checked_at': time.time() if checked_at is None else checked_at, 'duration_s': 0.1,
             'deadline_s': 60, 'lawinmoves': {}, 'storages_on': {sid: MP for sid in on},
             'guests_read': [g['vmid'] for g in guests], 'guests_whole': True}
    with ocfs2_health._lock:
        ocfs2_health._cache[(cid, name)] = entry
    if not managed:
        with ocfs2_health._lock:
            ocfs2_health._discovered.setdefault(cid, {'at': time.time(), 'domains': {}})['domains'][name] = {
                'nodes': ['node1', 'node2', 'node3'], 'numbers': {}, 'dead_threshold': 61, 'hb_wwids': [],
                'datastores': [{'storeid': 'ocfsdata', 'wwid': N.DATA, 'uuid': N.DATA_UUID, 'mountpoint': MP,
                                'storages': sorted(on), 'size_bytes': None}]}
    return entry
