"""Two Proxmox VE sites in memory for the site recovery tests (#806).

Each Site stands in for a cluster manager: the PVE API paths site recovery calls answer from
its state (nodes, quorum, guests with config, status, uptime, node and tags, HA resources, a
task table whose UPIDs end after a set number of reads), and the manager methods the workers
call (vm_action, remote_migrate_vm, get_vm_resources, ...) act on the same state. A path it
does not know fails the test: a fake that answers anything hides what the code really sends.

A site can go dark (not connected, every call raises) and come back with or without quorum.
At quorum PVE starts what it starts by itself before PegaProx's next pass can act: the onboot
guests that are not HA resources (pve-guests startall) and the HA resources in state started
(the CRM). That is the worst case the fence is built for.

Time is a Clock the tests hand to sr_fence (_now, _pause): a poll advances it, so a wait of
90 s costs nothing. MK Dec 2026
"""
import itertools
import time
import types
import uuid

import gevent
import requests

import pegaprox.background.site_recovery as srw
import pegaprox.background.sr_fence as sr_fence

_upids = itertools.count(1)


class Clock:
    def __init__(self, start=None):
        self.t = float(int(start if start is not None else time.time()))
        self.log = []      # (site, method, path, data) of the writes of every site, in order

    def now(self):
        return self.t

    def pause(self, seconds):
        self.t += max(0.0, float(seconds))
        gevent.sleep(0)


class Reply:
    def __init__(self, status, data=None, text=''):
        self.status_code, self._data, self.text = status, data, text

    def json(self):
        return {'data': self._data}


class UnknownPath(AssertionError):
    pass


class Guest:
    def __init__(self, vmid, kind='qemu', node='n1', status='stopped', onboot=1, nics=1, tags='',
                 name=None, desc='', uuid_=None):
        self.vmid, self.kind, self.node, self.status = int(vmid), kind, node, status
        self.started_at = None
        self.lock = None
        self.config = {'name' if kind == 'qemu' else 'hostname': name or f'guest{vmid}'}
        if onboot:
            self.config['onboot'] = 1
        if kind == 'qemu':
            self.config['smbios1'] = f"uuid={uuid_ or uuid.uuid4()}"
            self.config['meta'] = 'creation-qemu=9.0.0,ctime=1700000000'
            for i in range(nics):
                self.config[f'net{i}'] = f'virtio=BC:24:11:00:{vmid % 256:02X}:{i:02X},bridge=vmbr0,firewall=1'
        else:
            for i in range(nics):
                self.config[f'net{i}'] = f'name=eth{i},bridge=vmbr0,hwaddr=BC:24:11:01:{vmid % 256:02X}:{i:02X},ip=dhcp'
        if tags:
            self.config['tags'] = tags
        if desc:
            self.config['description'] = desc

    @property
    def tags(self):
        return [t for t in str(self.config.get('tags') or '').split(';') if t]

    def link_up(self):
        return [k for k, v in self.config.items()
                if k.startswith('net') and k[3:].isdigit() and 'link_down=1' not in str(v)]


class Task:
    def __init__(self, site, node, kind, vmid, reads=1, ok=True, end=None, error='failed'):
        self.upid = f"UPID:{node}:{next(_upids):08X}:0:{int(site.clock.now()):08X}:{kind}:{vmid}:root@pam:"
        self.node, self.kind, self.vmid = node, kind, int(vmid)
        self.left, self.ok, self.end, self.error = reads, ok, end, error
        self.start = site.clock.now()
        self.done = reads <= 0
        if self.done and end:
            end()

    def read(self):
        if not self.done:
            self.left -= 1
            if self.left <= 0:
                self.done = True
                if self.end and self.ok:
                    self.end()
        return self.status()

    def status(self):
        if not self.done:
            return {'status': 'running', 'upid': self.upid, 'type': self.kind}
        return {'status': 'stopped', 'exitstatus': 'OK' if self.ok else self.error, 'upid': self.upid,
                'type': self.kind}


class Site:
    """One cluster. Also the manager PegaProx holds for it."""

    def __init__(self, cid, clock, nodes=('n1', 'n2')):
        self.id = self.cluster_id = cid
        self.host, self.api_port = f'{cid}.example', 8006
        self.clock = clock
        self.config = types.SimpleNamespace(name=cid, paused=False, user='root@pam')
        self.cluster_type = 'proxmox'
        self.is_connected = True      # what PegaProx last saw
        self.dark = False             # what is: nothing of the site answers
        self.logins = 0
        self.cache_resources = False  # get_vm_resources(max_age) as the manager caches it
        self.nodes = {n: True for n in nodes}
        self.quorate = True
        self.guests = {}
        self.ha = {}
        self.tasks = {}
        self.writes = []          # (method, path, data) in order
        self.calls = []           # (method, path)
        self.refuse = {}          # (method, path suffix) -> (status, text)
        self.refuse_if = None     # (method, path, data) -> Reply or None
        self.task_reads = 1       # reads until a task ends
        self.migrate_reads = 2
        self.partner = None
        self.tokens = set()
        self.logger = types.SimpleNamespace(info=lambda *a, **k: None, warning=lambda *a, **k: None,
                                            error=lambda *a, **k: None, debug=lambda *a, **k: None)
        self.inflight = 0
        self.inflight_max = 0
        self.inflight_node = {}
        self.inflight_node_max = 0
        self.yield_writes = False

    # --- the state ----------------------------------------------------------------------------

    def add(self, vmid, **kw):
        g = Guest(vmid, **kw)
        if g.status == 'running':
            g.started_at = self.clock.now()
        self.guests[g.vmid] = g
        return g

    def add_ha(self, vmid, kind='qemu', state='started', group=None):
        sid = f"{'ct' if kind == 'lxc' else 'vm'}:{vmid}"
        self.ha[sid] = {'sid': sid, 'state': state, 'max_restart': 1, 'max_relocate': 1, 'type': kind == 'lxc' and 'ct' or 'vm'}
        if group:
            self.ha[sid]['group'] = group
        return sid

    def sid_of(self, g):
        return f"{'ct' if g.kind == 'lxc' else 'vm'}:{g.vmid}"

    def go_dark(self):
        self.is_connected = False
        self.dark = True

    def come_back(self, quorate=True):
        self.is_connected = True
        self.dark = False
        self.set_quorum(quorate)

    def connect_to_proxmox(self):
        """The manager's login: it works once the site answers."""
        self.logins += 1
        self.is_connected = not self.dark
        return self.is_connected

    def set_quorum(self, quorate):
        was = self.quorate
        self.quorate = quorate
        if quorate and not was or quorate and getattr(self, '_boot_pending', False):
            self._boot_pending = False
            self.boot()

    def lose_quorum(self):
        self.quorate = False
        self._boot_pending = True

    def boot(self):
        """What PVE does by itself once quorate: startall of the onboot guests that are no HA
        resource, then a round of the HA CRM."""
        for g in sorted(self.guests.values(), key=lambda x: x.vmid):
            if self.nodes.get(g.node) and g.status != 'running' and g.config.get('onboot') in (1, '1') \
                    and self.sid_of(g) not in self.ha:
                self._start(g)
        self.crm()

    def crm(self):
        """One round of the HA stack: started resources run, disabled and stopped ones do not."""
        if not self.quorate or not self.is_connected:
            return
        for sid, h in self.ha.items():
            g = self.guests.get(int(sid.split(':')[1]))
            if g is None or not self.nodes.get(g.node):
                continue
            if h['state'] == 'started' and g.status != 'running':
                self._start(g)
            elif h['state'] in ('disabled', 'stopped') and g.status == 'running':
                g.status, g.started_at = 'stopped', None

    def _start(self, g):
        g.status, g.started_at = 'running', self.clock.now()
        t = Task(self, g.node, 'vzstart' if g.kind == 'lxc' else 'qmstart', g.vmid, reads=0)
        self.tasks[t.upid] = t

    def pve_start(self, vmid):
        """A start in the PVE UI or with qm start: an HA resource is started through HA (its
        state goes to started), anything else directly."""
        g = self.guests[int(vmid)]
        h = self.ha.get(self.sid_of(g))
        if h and h['state'] != 'ignored':
            h['state'] = 'started'
        self._start(g)

    def node_down(self, node):
        self.nodes[node] = False
        for g in self.guests.values():
            if g.node == node:
                g.status, g.started_at = 'stopped', None

    def node_up(self, node, boot=True):
        self.nodes[node] = True
        if boot and self.quorate:
            for g in self.guests.values():
                if g.node == node and g.status != 'running' and g.config.get('onboot') in (1, '1') \
                        and self.sid_of(g) not in self.ha:
                    self._start(g)
            self.crm()

    def replica_of(self, src, vmid, job_id, at=None, kind=None):
        """What a replication run leaves on this site: a stopped copy of src's guest under `at`
        with its MACs, a SMBIOS uuid of its own (a clone), the replica tags and onboot 0."""
        s = src.guests[int(vmid)]
        g = Guest(at or vmid, kind=kind or s.kind, node=next(iter(self.nodes)), status='stopped', onboot=0, nics=0)
        for k, v in s.config.items():
            if k.startswith('net') or k in ('name', 'hostname', 'memory'):
                g.config[k] = v
        g.config['tags'] = f'pegaprox-replica;xcrepl-job-{job_id}'
        g.config.pop('onboot', None)
        self.guests[g.vmid] = g
        return g

    # --- the transport ----------------------------------------------------------------------

    def _check(self):
        if self.dark or not self.is_connected:
            raise requests.exceptions.ConnectionError(f'{self.cid} is dark')

    @property
    def cid(self):
        return self.id

    def _path(self, url):
        return url.split('/api2/json', 1)[1]

    def _refused(self, method, path):
        for (m, suffix), (st, text) in self.refuse.items():
            if m == method and path.endswith(suffix):
                return Reply(st, None, text)
        return None

    def _guest_at(self, node, kind, vmid):
        g = self.guests.get(int(vmid))
        if g is None or g.node != node or g.kind != kind:
            return None, Reply(500, None, f"Configuration file 'nodes/{node}/{kind}/{vmid}.conf' does not exist")
        if not self.nodes.get(node):
            return None, Reply(595, None, f'no route to host {node}')
        return g, None

    def _resources(self):
        out = []
        for g in self.guests.values():
            st = g.status if self.nodes.get(g.node) else 'unknown'
            e = {'vmid': g.vmid, 'id': f'{g.kind}/{g.vmid}', 'node': g.node, 'type': g.kind, 'status': st,
                 'name': g.config.get('name') or g.config.get('hostname'), 'template': 0,
                 'tags': g.config.get('tags', ''),
                 'uptime': int(self.clock.now() - g.started_at) if g.status == 'running' and g.started_at else 0}
            h = self.ha.get(self.sid_of(g))
            if h:
                e['hastate'] = h['state']
            if g.lock:
                e['lock'] = g.lock
            out.append(e)
        return sorted(out, key=lambda e: e['vmid'])

    def _api_get(self, url, params=None, **kw):
        self._check()
        path = self._path(url)
        self.calls.append(('GET', path))
        if path == '/cluster/status':
            return Reply(200, [{'type': 'cluster', 'name': self.id, 'quorate': 1 if self.quorate else 0}]
                         + [{'type': 'node', 'name': n, 'online': 1 if up else 0} for n, up in self.nodes.items()])
        if path == '/cluster/resources':
            self.crm()
            return Reply(200, self._resources())
        if path == '/cluster/ha/resources':
            return Reply(200, [dict(h) for h in self.ha.values()])
        if path == '/nodes':
            return Reply(200, [{'node': n, 'status': 'online' if up else 'offline'} for n, up in self.nodes.items()])
        if path == '/cluster/options':
            return Reply(200, {})
        parts = path.strip('/').split('/')
        if len(parts) == 5 and parts[0] == 'nodes' and parts[4] == 'config':
            g, err = self._guest_at(parts[1], parts[2], parts[3])
            return err or Reply(200, dict(g.config))
        if len(parts) == 5 and parts[0] == 'nodes' and parts[2] == 'tasks' and parts[4] == 'status':
            t = self.tasks.get(parts[3])
            if t is None:
                return Reply(500, None, 'no such task')
            return Reply(200, t.read())
        if len(parts) == 3 and parts[0] == 'nodes' and parts[2] == 'tasks':
            p = dict(params or {})
            types_ = {p.get('typefilter')} if p.get('typefilter') else None
            out = []
            for t in self.tasks.values():
                if t.node != parts[1] or (p.get('vmid') and t.vmid != int(p['vmid'])):
                    continue
                if types_ and t.kind not in types_:
                    continue
                if p.get('since') and t.start < int(p['since']):
                    continue
                e = {'upid': t.upid, 'type': t.kind, 'starttime': int(t.start), 'id': str(t.vmid), 'node': t.node}
                if t.done:
                    e['status'] = 'OK' if t.ok else t.error
                out.append(e)
            return Reply(200, out)
        if len(parts) == 6 and parts[0] == 'nodes' and parts[4] == 'status' and parts[5] == 'current':
            g, err = self._guest_at(parts[1], parts[2], parts[3])
            return err or Reply(200, {'status': g.status, 'vmid': g.vmid})
        raise UnknownPath(f'GET {path} on {self.id}')

    def _write(self, method, url, data=None, params=None):
        self._check()
        path = self._path(url)
        self.calls.append((method, path))
        self.writes.append((method, path, dict(data or {}) if isinstance(data, dict) else data))
        self.clock.log.append((self.id, method, path, dict(data or {}) if isinstance(data, dict) else data))
        node = None
        parts = path.strip('/').split('/')
        if parts[0] == 'nodes' and len(parts) > 1:
            node = parts[1]
        self.inflight += 1
        self.inflight_max = max(self.inflight_max, self.inflight)
        if node:
            self.inflight_node[node] = self.inflight_node.get(node, 0) + 1
            self.inflight_node_max = max(self.inflight_node_max, self.inflight_node[node])
        try:
            if self.yield_writes:
                gevent.sleep(0)
            refused = self._refused(method, path) or (self.refuse_if and self.refuse_if(method, path, data or {}))
            if refused:
                return refused
            return self._do(method, path, parts, dict(data or {}) if isinstance(data, dict) else {}, dict(params or {}))
        finally:
            self.inflight -= 1
            if node:
                self.inflight_node[node] -= 1

    def _no_quorum(self):
        return Reply(500, None, "cluster not ready - no quorum? (500)")

    def _do(self, method, path, parts, data, params):
        if parts[:3] == ['cluster', 'ha', 'resources']:
            if not self.quorate:
                return self._no_quorum()
            if method == 'POST' and len(parts) == 3:
                sid = data['sid']
                if sid in self.ha:
                    return Reply(500, None, f'resource ID {sid} already defined')
                if data.get('group') and data['group'] not in getattr(self, 'groups', {data['group']}):
                    return Reply(500, None, f"group '{data['group']}' does not exist")
                self.ha[sid] = {k: v for k, v in data.items()}
                self.ha[sid].setdefault('state', 'started')
                return Reply(200, None)
            sid = parts[3]
            if sid not in self.ha:
                return Reply(500, None, f"no such resource '{sid}'")
            if method == 'PUT':
                self.ha[sid].update(data)
                return Reply(200, None)
            if method == 'DELETE':
                del self.ha[sid]
                return Reply(200, None)
        if parts[0] == 'nodes' and len(parts) >= 4:
            node, kind, vmid = parts[1], parts[2], parts[3]
            g, err = self._guest_at(node, kind, vmid)
            if err:
                return err
            if not self.quorate:
                return self._no_quorum()
            if method == 'PUT' and parts[4:] == ['config']:
                for k, v in data.items():
                    if k == 'delete':
                        for d in str(v).split(','):
                            g.config.pop(d.strip(), None)
                    else:
                        g.config[k] = v
                return Reply(200, None)
            if method == 'POST' and len(parts) == 6 and parts[4] == 'status':
                act = parts[5]
                if act == 'start':
                    h = self.ha.get(self.sid_of(g))
                    if h and h['state'] != 'ignored':
                        h['state'] = 'started'
                    self._start(g)
                    return Reply(200, list(self.tasks)[-1])
                if act in ('stop', 'shutdown'):
                    if self.sid_of(g) in self.ha and self.ha[self.sid_of(g)]['state'] not in ('ignored',):
                        # PVE sends a stop of an HA resource through the HA stack
                        self.ha[self.sid_of(g)]['state'] = 'stopped'
                    g.status, g.started_at = 'stopped', None
                    t = Task(self, node, f'qm{act}' if kind == 'qemu' else f'vz{act}', g.vmid, reads=self.task_reads)
                    self.tasks[t.upid] = t
                    return Reply(200, t.upid)
            if method == 'DELETE' and len(parts) == 4:
                if g.status == 'running':
                    return Reply(500, None, f'VM {vmid} is running - destroy failed')
                if self.sid_of(g) in self.ha:
                    return Reply(500, None, f'VM {vmid} is an HA resource')
                t = Task(self, node, 'qmdestroy' if kind == 'qemu' else 'vzdestroy', g.vmid,
                         reads=self.task_reads, end=lambda: self.guests.pop(g.vmid, None))
                self.tasks[t.upid] = t
                return Reply(200, t.upid)
        raise UnknownPath(f'{method} /{"/".join(parts)} on {self.id}')

    def _api_put(self, url, data=None, **kw):
        return self._write('PUT', url, data=data, params=kw.get('params'))

    def _api_post(self, url, data=None, **kw):
        return self._write('POST', url, data=data, params=kw.get('params'))

    def _api_delete(self, url, params=None, **kw):
        return self._write('DELETE', url, params=params)

    # --- the manager methods the workers call -------------------------------------------------

    def get_vm_resources(self, max_age=0):
        if self.cache_resources and max_age > 0:
            cached = getattr(self, '_vm_resources_cache', None)
            if cached and self.clock.now() - cached[0] < max_age:
                return cached[1]
        if not self.is_connected:
            return []
        out = self._resources()
        if self.cache_resources:
            self._vm_resources_cache = (self.clock.now(), out)
        return out

    def get_vms(self, node=None):
        return [r for r in self.get_vm_resources() if node is None or r['node'] == node]

    def get_node_status(self):
        self._check()
        return {n: {'status': 'online' if up else 'offline', 'mem_total': 64 << 30, 'mem_used': 1 << 30}
                for n, up in self.nodes.items()}

    def get_storage_list(self, node):
        return []

    def get_network_list(self, node):
        return []

    def get_vm_config(self, node, vmid, vm_type):
        r = self._api_get(f'https://{self.host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/config')
        if r.status_code != 200:
            return {'success': False, 'error': r.text}
        return {'success': True, 'config': {'raw': r.json()['data']}}

    def vm_action(self, node, vmid, vm_type, action, force=False):
        r = self._api_post(f'https://{self.host}:8006/api2/json/nodes/{node}/{vm_type}/{vmid}/status/{action}')
        if r.status_code != 200:
            return {'success': False, 'error': r.text}
        return {'success': True, 'data': r.json()['data']}

    def _create_session(self):
        """The raw session a few callers post through themselves (the scheduler, VM-HA)."""
        site = self
        return types.SimpleNamespace(
            post=lambda url, data=None, **kw: site._write('POST', url, data=data),
            get=lambda url, params=None, **kw: site._api_get(url, params=params))

    def get_task_status(self, node, upid):
        t = self.tasks.get(upid)
        return t.read() if t else None

    def _wait_for_task(self, node, upid, timeout=600, first_poll=2):
        t = self.tasks.get(upid)
        while t and not t.done:
            t.read()
        return bool(t and t.ok)

    def create_api_token(self, name, expire=None, paced=False):
        self.tokens.add(name)
        return {'success': True, 'token_id': f'root@pam!{name}', 'token_value': 'secret'}

    def delete_api_token(self, name):
        self.tokens.discard(name)
        return {'success': True}

    def get_cluster_fingerprint(self):
        return {'success': True, 'fingerprint': 'AA:BB'}

    def migrate_to(self, vmid, other, target_vmid=None, online=True, fail=None):
        """A remote migration of guest vmid to `other` as a task: on its end the guest is
        there, config as it was (no new SMBIOS uuid, a migration is no clone), and gone here."""
        self._check()
        g = self.guests.get(int(vmid))
        if g is None:
            return None, f'VM {vmid} not found'
        at = int(target_vmid or vmid)

        def land():
            moved = self.guests.pop(g.vmid)
            moved.vmid = at
            moved.node = next(iter(other.nodes))
            if not online:
                moved.status, moved.started_at = 'stopped', None
            other.guests[at] = moved

        if at in other.guests:
            t = Task(self, g.node, 'qmigrate', g.vmid, reads=self.migrate_reads, ok=False,
                     error=f'VM {at} already exists')
        else:
            t = Task(self, g.node, 'qmigrate', g.vmid, reads=self.migrate_reads, ok=fail is None,
                     end=land, error=fail or 'failed')
        self.tasks[t.upid] = t
        return t, None


def migrate(src, tgt, vmid, vm_type, storage_map, net_map, target_vmid=None, on_task=None, online=True):
    """_migrate_vm_cross_cluster on two Sites: the task noted, its end awaited."""
    try:
        t, err = src.migrate_to(vmid, tgt, target_vmid, online=online)
    except requests.exceptions.ConnectionError as e:
        return False, str(e)
    if err:
        return False, err
    if on_task:
        on_task(t.upid, t.node)
    while not t.done:
        t.read()
        gevent.sleep(0)
    if not t.ok:
        return False, f'Migration task aborted on PVE: {t.error}'
    return True, ''


def install(monkeypatch, clock):
    """The workers and the fence on the two Sites: their clock, the migration and the version
    check of the migration tunnel (not asked here)."""
    monkeypatch.setattr(sr_fence, '_now', clock.now)
    monkeypatch.setattr(sr_fence, '_pause', clock.pause)
    monkeypatch.setattr(srw, '_migrate_vm_cross_cluster', migrate)
    monkeypatch.setattr(srw, '_tunnel_refusal', lambda *a, **kw: None)
    monkeypatch.setattr(srw, '_broadcast_progress', lambda *a, **kw: None)
    monkeypatch.setattr(srw, '_fire_webhook', lambda *a, **kw: None)
    monkeypatch.setattr(sr_fence, 'broadcast_sse', lambda *a, **kw: None)
    monkeypatch.setattr(sr_fence, '_last_verify', {})
    monkeypatch.setattr(sr_fence, '_onboot_at', {})
    monkeypatch.setattr(sr_fence, '_reconnects', {})
    monkeypatch.setattr(sr_fence, '_reconnect_at', {})
    # a host of the site answers its API port while the site is not dark, whatever PegaProx's
    # flag says
    monkeypatch.setattr(sr_fence, 'answers', lambda mgr, timeout=None: not getattr(mgr, 'dark', False))


def pair(monkeypatch, clock=None):
    """Two Sites, home 'site_a' and DR 'site_b', in cluster_managers."""
    import pegaprox.globals as ppglobals
    clock = clock or Clock()
    a, b = Site('site_a', clock), Site('site_b', clock)
    a.partner, b.partner = b, a
    monkeypatch.setitem(ppglobals.cluster_managers, a.id, a)
    monkeypatch.setitem(ppglobals.cluster_managers, b.id, b)
    install(monkeypatch, clock)
    return a, b, clock


def plan(db, guests, plan_id='p1', name='DR plan', src='site_a', tgt='site_b', status='ready', **cols):
    """A plan from src to tgt; guests is [(vmid, kind, job_id or '')]."""
    db.execute("INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, status, "
               "auto_failover, failover_timeout) VALUES (?, 'g', ?, ?, ?, ?, ?, ?)",
               (plan_id, name, src, tgt, status, cols.get('auto_failover', 0), cols.get('failover_timeout', 0)))
    for vmid, kind, job in guests:
        db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type, boot_group, boot_delay, "
                   "replication_job_id) VALUES (?, ?, ?, ?, ?, 0, 0, ?)",
                   (f'{plan_id}-{vmid}', plan_id, vmid, f'guest{vmid}', kind, job))


def job(db, job_id, vmid, src='site_a', tgt='site_b', target_vmid=None, kind='qemu', onboot=1, ha='',
        last_snapshot='', mode='full'):
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, vm_type, "
               "enabled, last_status, last_run, last_ok_at, target_vmid, source_onboot, source_ha, last_snapshot, "
               "mode) VALUES (?, ?, ?, ?, ?, 1, 'ok', datetime('now'), datetime('now'), ?, ?, ?, ?, ?)",
               (job_id, src, tgt, vmid, kind, target_vmid, onboot, ha, last_snapshot, mode))


def row(db, vmid, plan_id='p1'):
    r = db.query_one('SELECT * FROM site_recovery_vms WHERE plan_id = ? AND vmid = ?', (plan_id, vmid))
    return dict(r) if r else None


def done(db, kind, plan_id='p1', n=1, timeout=20):
    """The latest event of this kind once the worker finished the n-th one."""
    import json
    deadline = time.time() + timeout
    while time.time() < deadline:
        rows = db.query('SELECT * FROM site_recovery_events WHERE plan_id = ? AND event_type = ? '
                        'ORDER BY started_at DESC', (plan_id, kind))
        if len(rows) >= n and rows[0]['status'] != 'running':
            ev = dict(rows[0])
            ev['details'] = json.loads(ev['details'] or '{}')
            return ev
        gevent.sleep(0.02)
    raise AssertionError(f'the {kind} run did not finish')


def audit(db, action):
    return [r['details'] for r in db.query('SELECT details FROM audit_log WHERE action = ? ORDER BY id', (action,))]
