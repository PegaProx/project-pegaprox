# -*- coding: utf-8 -*-
"""
Incus members as nodes - Layer 5
The members of an Incus cluster in the shapes the PegaProx routes and loops know from
Proxmox VE nodes, and the storage pools and networks they hold (read only).

MK Dec 2026 - Incus support, phase 1 (#542). Mixed into IncusManager; every read method
answers from the cache the refresh steps fill (core/incus.py REFRESH_STEPS):

  members       GET /1.0/cluster/members?recursion=1                every 8 s
  member_state  GET /1.0/cluster/members/<m>/state per member        every 30 s
                (uptime, load, memory, swap, the usage of each pool)
  resources     GET /1.0/resources?target=<m> per member              every 60 s
                (cores, CPU model, memory used as total less available)
  storage       storage pools, networks, projects                     every 60 s

A standalone server has no members API: it is one member, named as GET /1.0 calls it
(the host name), while Incus itself calls it "none" in an instance's location and in the
member path. Incus has no CPU figure of a host: the CPU of a member is what its guests
use of its cores (cpu_basis 'guests'), and so are its network rates.
"""


from urllib.parse import unquote

from pegaprox.core.incus_client import (
    IncusCertChanged, IncusError, LIST_CAP, api_path, bare_host, member_path, parse_address, target_refusal,
    url_host, valid_host, valid_member, valid_project,
)

STANDALONE = 'none'                 # what Incus calls the member of a standalone server
MAX_MEMBERS = 1000
MAX_POOLS = 500
MAX_NETWORKS = 2000
MAX_PROJECTS = 1000
STATE_MAX_AGE = 120.0               # a member state older than this is not shown any more
RESOURCES_MAX_AGE = 600.0
SUMMARY_TTL = 300.0
# what GET /1.0 environment reports as the architecture, and what PVE calls it
_ARCH = {'x86_64': 'amd64', 'aarch64': 'arm64', 'i686': 'i386', 'armv7l': 'armhf', 'ppc64le': 'ppc64el',
         's390x': 's390x', 'riscv64': 'riscv64'}
# drivers whose pool is one for all members, when the server does not say
_REMOTE_DRIVERS = frozenset(('ceph', 'cephfs', 'cephobject', 'lvmcluster', 'linstor', 'truenas'))


def _num(value, default=0):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return value if value == value else default


def _text(value, limit=200):
    return str(value)[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ''


class IncusNodesMixin:

    # -- what the server says of itself --------------------------------------------------

    def _environment(self):
        env = (self.server or {}).get('environment')
        return env if isinstance(env, dict) else {}

    def _clustered(self):
        return self._environment().get('server_clustered') is True

    def standalone_name(self):
        """The node name of a standalone server: its host name, 'none' when that is not
        one a node may have."""
        name = self._environment().get('server_name')
        return name if valid_member(name) and name != STANDALONE else STANDALONE

    def node_of(self, location):
        """The node an instance location names: 'none' is the standalone server."""
        if not location or location == STANDALONE:
            return self.standalone_name()
        return location

    def _member_api_name(self, node):
        """The member name of a node for a path or ?target=, None for one that is no member."""
        for m in self._cache.get('members') or ():
            if m['name'] == node:
                return m['api']
        return None

    def _target(self, member):
        """?target= for a call about one member; a standalone server takes none."""
        return member if self._clustered() and member != STANDALONE else None

    # -- refresh steps -------------------------------------------------------------------

    def _refresh_members(self, client):
        if not self._clustered():
            # what GET /1.0 says may change (clustered later, another host name)
            info = client.server()
            if info.get('auth') != 'trusted':
                raise IncusError('Incus does not trust the PegaProx certificate any more',
                                 code='INCUS_UNTRUSTED')
            self.server = info
        if not self._clustered():
            env = self._environment()
            arch = env.get('kernel_architecture')
            members = [{'name': self.standalone_name(), 'api': STANDALONE, 'status': 'Online',
                        'message': 'Fully operational', 'roles': [], 'architecture': _text(arch, 32),
                        'url': '', 'failure_domain': '', 'groups': [], 'database': True}]
        else:
            rows = client.get(api_path('cluster', 'members'), recursion=1, max_bytes=LIST_CAP)
            if not isinstance(rows, list):
                raise IncusError('Incus answered the member list with something else', code='INCUS_BAD_RESPONSE')
            members, seen = [], set()
            for m in rows:
                name = m.get('server_name') if isinstance(m, dict) else None
                if not valid_member(name) or name in seen:
                    continue
                seen.add(name)
                members.append({
                    'name': name, 'api': name, 'status': _text(m.get('status'), 32) or 'Unknown',
                    'message': _text(m.get('message')),
                    'roles': [r for r in (m.get('roles') or []) if isinstance(r, str)][:10],
                    'architecture': _text(m.get('architecture'), 32), 'url': _text(m.get('url'), 300),
                    'failure_domain': _text(m.get('failure_domain'), 64),
                    'groups': [g for g in (m.get('groups') or []) if isinstance(g, str)][:20],
                    'database': m.get('database') is True,
                })
                if len(members) >= MAX_MEMBERS:
                    break
        with self._cache_lock:
            self._cache['members'] = members
            names = {m['name'] for m in members}
            for key in ('member_state', 'resources', 'member_errors'):
                held = self._cache.get(key) or {}
                for gone in [n for n in held if n not in names]:
                    held.pop(gone, None)
        self._learn_member_hosts(members)

    def _learn_member_hosts(self, members):
        """MK Dec 2026 - a trust token names the member it was made on and no other, so a
        cluster added with one knew a single address and went offline with that member while
        the others served on (lab, 23.12.). Every member answers with the cluster certificate
        the pin holds, so their addresses become fallback hosts, as the nodes of a Proxmox VE
        cluster do (manager._auto_discover_fallback_hosts): added, never dropped (one the admin
        set stays where it is), by member_node_ip's rule of what PegaProx dials, up to the
        hosts a connect tries, and stored where this instance acts (save_config writes
        nothing on a standby)."""
        if not self._clustered():
            return
        from pegaprox.core.incus import MAX_HOSTS
        port = self._port()
        have = [h for h in (getattr(self.config, 'fallback_hosts', None) or []) if isinstance(h, str)]
        known = set()
        for item in [getattr(self.config, 'host', '')] + have:
            hp = parse_address(item, default_port=port) if isinstance(item, str) else None
            if hp is not None:
                known.add(hp)
        new = []
        for m in members:
            host = self.member_node_ip(m['name'])
            url = m.get('url') or ''
            if not host or not url.startswith('https://'):
                continue
            hp = parse_address(url[len('https://'):].split('/', 1)[0], default_port=port)
            if hp is None or hp[0] != host or hp in known:
                continue
            known.add(hp)
            new.append(host if hp[1] == port else f'{url_host(host)}:{hp[1]}')
        new = new[:max(0, MAX_HOSTS - 1 - len(have))]
        if not new:
            return
        self.config.fallback_hosts = have + new
        self.logger.info(f"Members as fallback hosts: {', '.join(new)}")
        try:
            from pegaprox.core.config import save_config
            save_config(only=self.id)
        except Exception as e:
            # a standby, or a manager no registry holds: they are used from memory
            self.logger.debug(f'the fallback hosts are not stored: {e}')

    def _reachable_members(self):
        return [m for m in self._cache.get('members') or () if m['status'] != 'Offline']

    def _refresh_member_state(self, client):
        # MK Dec 2026 - a member the list shows Offline is not asked, and what was kept of it does
        # not stand for it: once Incus heals it, the list says Evacuated while it is still down,
        # and a state from before it went down read it as online for up to STATE_MAX_AGE (seen on
        # Incus 7.0.2)
        down = [m['name'] for m in self._cache.get('members') or () if m['status'] == 'Offline']
        if down:
            with self._cache_lock:
                states = dict(self._cache.get('member_state') or {})
                errors = dict(self._cache.get('member_errors') or {})
                for name in down:
                    states.pop(name, None)
                    errors[name] = 'the member is offline'
                self._cache['member_state'] = states
                self._cache['member_errors'] = errors
        members = self._reachable_members()
        if not members:
            return

        def one(m):
            st = client.get(member_path(m['api'], 'state'))
            return _member_state(st)
        got = self._each_member(one, members)
        states = dict(self._cache.get('member_state') or {})
        errors = dict(self._cache.get('member_errors') or {})
        now, ok = self._mono(), 0
        for m in members:
            res = got.get(m['name'])
            if isinstance(res, IncusCertChanged):
                raise res
            if isinstance(res, Exception) or res is None:
                errors[m['name']] = res.message if isinstance(res, IncusError) else 'no answer'
                # Incus itself says the member is down (503 "... is offline"): nothing kept of it stands
                if isinstance(res, IncusError) and res.status == 503 and 'is offline' in (res.message or ''):
                    states.pop(m['name'], None)
                continue
            res['at'] = now
            states[m['name']] = res
            errors.pop(m['name'], None)
            ok += 1
        with self._cache_lock:
            self._cache['member_state'] = states
            self._cache['member_errors'] = errors
        if not ok:
            first = next((r for r in got.values() if isinstance(r, Exception)), None)
            raise first if isinstance(first, IncusError) else IncusError('No member answered its state')

    def _refresh_resources(self, client):
        members = self._reachable_members()
        if not members:
            return

        def one(m):
            return _resources(client.get(api_path('resources'), target=self._target(m['api'])))
        got = self._each_member(one, members)
        held = dict(self._cache.get('resources') or {})
        now, ok = self._mono(), 0
        for m in members:
            res = got.get(m['name'])
            if isinstance(res, IncusCertChanged):
                raise res
            if isinstance(res, dict):
                res['at'] = now
                held[m['name']] = res
                ok += 1
        with self._cache_lock:
            self._cache['resources'] = held
        if not ok:
            first = next((r for r in got.values() if isinstance(r, Exception)), None)
            raise first if isinstance(first, IncusError) else IncusError('No member answered its resources')

    def _refresh_storage(self, client):
        projects = self._list_projects(client)
        pools = []
        for p in client.get(api_path('storage-pools'), recursion=1, max_bytes=LIST_CAP) or []:
            if not isinstance(p, dict) or not isinstance(p.get('name'), str):
                continue
            pools.append({'name': _text(p['name'], 64), 'driver': _text(p.get('driver'), 32),
                          'status': _text(p.get('status'), 32), 'description': _text(p.get('description')),
                          'locations': [x for x in (p.get('locations') or []) if isinstance(x, str)][:MAX_MEMBERS]})
            if len(pools) >= MAX_POOLS:
                break
        # networks are a project's: a restricted certificate asks in one of its own
        net_project = None
        if self.restricted:
            net_project = projects[0] if projects else None
        networks = []
        if not self.restricted or net_project:
            for n in client.get(api_path('networks'), recursion=1, project=net_project,
                                max_bytes=LIST_CAP) or []:
                if not isinstance(n, dict) or not isinstance(n.get('name'), str):
                    continue
                cfg = n.get('config') if isinstance(n.get('config'), dict) else {}
                # the config stays here: it can hold a BGP password or a tunnel secret
                networks.append({
                    'name': _text(n['name'], 64), 'type': _text(n.get('type'), 32), 'managed': n.get('managed') is True,
                    'status': _text(n.get('status'), 32), 'description': _text(n.get('description')),
                    'ipv4': _text(cfg.get('ipv4.address'), 64), 'ipv6': _text(cfg.get('ipv6.address'), 64),
                    'nat': cfg.get('ipv4.nat') == 'true',
                    'locations': [x for x in (n.get('locations') or []) if isinstance(x, str)][:MAX_MEMBERS]})
                if len(networks) >= MAX_NETWORKS:
                    break
        with self._cache_lock:
            self._cache['pools'] = pools
            self._cache['networks'] = networks

    def _list_projects(self, client):
        """The project names this certificate sees (a restricted one: its own)."""
        rows = client.get(api_path('projects'), max_bytes=LIST_CAP) or []
        names = []
        for url in rows:
            if not isinstance(url, str):
                continue
            name = unquote(url.split('?', 1)[0].rstrip('/').rsplit('/', 1)[-1])
            if valid_project(name) and name not in names:
                names.append(name)
            if len(names) >= MAX_PROJECTS:
                break
        with self._cache_lock:
            self._cache['projects'] = names
        return names

    # -- composed after a refresh --------------------------------------------------------

    def _compose_nodes(self, guest_sums):
        """The node rows and the node status map from the cache. guest_sums: member ->
        {'cpu': cores in use, 'netin', 'netout': bytes/s, 'rated', 'unread'} of its running
        guests; a member whose running guests have no fresh rate (the metrics fail), or with
        guests of a project that went unread (their load is not known), has load_unread in
        its status, its CPU and network are no reading."""
        now = self._mono()
        states = self._cache.get('member_state') or {}
        resources = self._cache.get('resources') or {}
        errors = self._cache.get('member_errors') or {}
        env = self._environment()
        version = _text(env.get('server_version'), 32)
        rows, status = [], {}
        for m in self._cache.get('members') or ():
            name = m['name']
            st = states.get(name)
            if st is not None and now - st['at'] > STATE_MAX_AGE:
                st = None
            res = resources.get(name)
            if res is not None and now - res['at'] > RESOURCES_MAX_AGE:
                res = None
            online = m['status'] != 'Offline' and (st is not None or name not in errors)
            sums = guest_sums.get(name) or {}
            cores = (res or {}).get('cpus') or 0
            mem_total = (res or {}).get('mem_total') or (st or {}).get('mem_total') or 0
            mem_used = (res or {}).get('mem_used')
            if mem_used is None and st is not None:
                mem_used = max(0, st['mem_total'] - st['mem_free'] - st['mem_buffered'])
            mem_used = mem_used or 0
            cpu = min(1.0, sums.get('cpu', 0.0) / cores) if (online and cores) else 0.0
            uptime = int((st or {}).get('uptime') or 0) if online else 0
            netin = round(sums.get('netin', 0.0), 1) if online else 0
            netout = round(sums.get('netout', 0.0), 1) if online else 0
            maintenance = name in self.nodes_in_maintenance or m['status'] == 'Evacuated'
            row = {'node': name, 'id': f'node/{name}', 'type': 'node', 'status': 'online' if online else 'offline',
                   'cpu': round(cpu, 4), 'maxcpu': cores, 'mem': mem_used if online else 0, 'maxmem': mem_total,
                   'disk': 0, 'maxdisk': 0, 'uptime': uptime, 'netin': netin, 'netout': netout, 'level': '',
                   'incus_status': m['status'], 'message': m['message'], 'roles': list(m['roles']),
                   'architecture': m['architecture'], 'cpu_basis': 'guests'}
            rows.append(row)
            cpu_pct = round(cpu * 100, 2)
            mem_pct = round(mem_used / mem_total * 100, 2) if (online and mem_total) else 0
            task = self.nodes_in_maintenance.get(name)
            # MK Dec 2026 - phase 3a: the update of a member as on Proxmox VE, the node card draws its banner from it
            updating = self.nodes_updating.get(name)
            status[name] = {
                'status': row['status'], 'cpu_percent': cpu_pct, 'mem_percent': mem_pct,
                'mem_used': row['mem'], 'mem_total': mem_total,
                # Incus reports no root filesystem of a member: None, not a 0 that reads as empty
                'disk_used': None, 'disk_total': None, 'disk_percent': None,
                'netin': netin, 'netout': netout, 'score': round(cpu_pct + mem_pct, 2) if online else 0,
                'uptime': uptime, 'loadavg': list((st or {}).get('load') or []) if online else [],
                'cpuinfo': ({'cpus': cores, 'cores': res.get('cores') or cores, 'sockets': res.get('sockets') or 1,
                             'model': res.get('model') or ''} if res else None),
                'pveversion': f'Incus {version}' if version else 'Incus', 'kversion': '',
                'arch': _ARCH.get(m['architecture'], m['architecture'] or None),
                'maintenance_mode': maintenance,
                'maintenance_task': task.to_dict() if hasattr(task, 'to_dict') else None,
                'maintenance_acknowledged': bool(getattr(task, 'acknowledged', False)),
                'is_updating': updating is not None,
                'update_task': updating.to_dict() if hasattr(updating, 'to_dict') else None,
                'offline': not online, 'cpu_basis': 'guests',
                'incus_status': m['status'], 'message': m['message'],
                'load_unread': bool(online and sums and (sums.get('unread') or not sums.get('rated', True))),
                'swap_total': (st or {}).get('swap_total', 0) if online else 0,
                'swap_used': max(0, (st or {}).get('swap_total', 0) - (st or {}).get('swap_free', 0)) if online else 0,
            }
        return rows, status

    # -- reads ---------------------------------------------------------------------------

    def _members_unread(self, kind):
        """MK Dec 2026 - kind (UnreadList or UnreadDict) while the members were never read
        (the other steps may have answered and composed rows of nothing), None once they
        were: no row then is no member, not one that was not read."""
        if 'members' in self._step_ok:
            return None
        why = self._step_errors.get('members')
        return kind(f'the members were not read yet: {why}' if why else 'the members were not read yet')

    def get_nodes(self) -> list:
        """The members as node rows: node, status (online/offline), cpu (the guests' share
        of the cores), maxcpu, mem, maxmem, uptime, netin, netout (bytes/s), type 'node'.
        An UnreadList until the members were read."""
        if not self.is_connected:
            return []
        from pegaprox.core.manager import UnreadList
        unread = self._members_unread(UnreadList)
        if unread is not None:
            return unread
        return [dict(r) for r in self._composed.get('node_rows') or ()]

    def get_node_status(self) -> dict:
        """{member: the entry of PegaProxManager.get_node_status}. The broadcast loop asks
        every second: the map of the last refresh, never written to. An UnreadDict until
        the members were read."""
        if not self.is_connected:
            return {}
        from pegaprox.core.manager import UnreadDict
        unread = self._members_unread(UnreadDict)
        if unread is not None:
            return unread
        return self._composed.get('node_status') or {}

    def member_node_ip(self, node_name):
        """The address of a member as its URL names it; the cluster host for a standalone
        server. None for a name that is no member, and for a member address PegaProx does
        not dial: that one is the cluster's word, not the admin's, and the shell and the
        node jobs take it for SSH (no link-local or metadata address, no loopback but for a
        cluster that was added at one)."""
        for m in self._cache.get('members') or ():
            if m['name'] != node_name:
                continue
            if m['api'] == STANDALONE:
                return bare_host(self.config.host) if valid_host(self.config.host) else None
            url = m.get('url') or ''
            if not url.startswith('https://'):
                return None
            hostport = url[len('https://'):].split('/', 1)[0]
            host = hostport[1:hostport.index(']')] if hostport.startswith('[') and ']' in hostport \
                else hostport.rsplit(':', 1)[0]
            if not valid_host(host):
                return None
            # loopback only for a cluster an admin added at a loopback address of its own
            own = getattr(self.config, 'host', '')
            local = bool(target_refusal(own, allow_loopback=False)) and not target_refusal(own)
            why = target_refusal(host, allow_loopback=local)
            if why:
                said = self._refused_hosts
                if (node_name, host) not in said and len(said) < 1000:
                    said.add((node_name, host))
                    self.logger.warning(f'Member {node_name} is reported at {host}, which PegaProx does not dial: {why}')
                return None
            return host
        return None

    def get_storages(self, node=None) -> list:
        """The storage pools as storage rows: one per member for a local pool, one for a
        pool all members share. node: the pools of that member only."""
        if not self.is_connected:
            return []
        remote = self._remote_drivers()
        states = self._cache.get('member_state') or {}
        out = []
        for p in self._cache.get('pools') or ():
            shared = p['driver'] in remote
            where = [m['name'] for m in self._cache.get('members') or ()
                     if not p['locations'] or m['api'] in p['locations'] or m['name'] in p['locations']]
            if node is not None:
                where = [n for n in where if n == node]
            if shared and where:
                # every member sees the same pool: its figures from the first that answered
                first = next((n for n in where if p['name'] in (states.get(n) or {}).get('pools', {})), where[0])
                where = [first]
            for n in where:
                used, total = ((states.get(n) or {}).get('pools') or {}).get(p['name'], (None, None))
                ok = p['status'] == 'Created' and total is not None
                total, used = int(total or 0), int(used or 0)
                out.append({'storage': p['name'], 'node': None if shared and node is None else n,
                            'type': p['driver'], 'total': total, 'used': used, 'avail': max(0, total - used),
                            'used_fraction': round(used / total, 4) if total else 0,
                            'status': 'available' if ok else 'unknown', 'active': 1 if ok else 0, 'enabled': 1,
                            'shared': shared, 'content': 'images,rootdir,iso', 'pool_status': p['status'],
                            'description': p['description']})
        return out

    def _remote_drivers(self):
        drivers = self._environment().get('storage_supported_drivers')
        names = {d.get('Name') for d in drivers if isinstance(d, dict) and d.get('Remote') is True} \
            if isinstance(drivers, list) else set()
        return names | _REMOTE_DRIVERS

    def get_networks(self, node=None) -> list:
        """The networks Incus knows (managed ones and the host interfaces it lists)."""
        if not self.is_connected:
            return []
        out = []
        for n in self._cache.get('networks') or ():
            if node is not None and n['locations'] and node not in n['locations'] \
                    and self._member_api_name(node) not in n['locations']:
                continue
            out.append({'iface': n['name'], 'name': n['name'], 'type': n['type'], 'managed': n['managed'],
                        'active': n['status'] in ('Created', '') or not n['managed'], 'status': n['status'],
                        'cidr': n['ipv4'], 'cidr6': n['ipv6'], 'nat': n['nat'], 'description': n['description']})
        return out

    def get_projects(self) -> list:
        return list(self._cache.get('projects') or ())

    def get_cluster_status(self) -> dict:
        """The figures of the cluster, and refresh_errors: {step: why} of the parts of the
        last pass that failed, guests_unread while the instance list is not live, or a
        project of it (guests_unread_projects)."""
        nodes = (self._composed.get('node_rows') or []) if self.is_connected else []
        vms = self._guest_rows()
        stale = self.stale_projects() if hasattr(self, 'stale_projects') else []
        qemu = [v for v in vms if v.get('type') == 'qemu']
        lxc = [v for v in vms if v.get('type') == 'lxc']
        return {'nodes': len(nodes), 'nodes_online': sum(1 for n in nodes if n['status'] == 'online'),
                'vms': len(vms), 'running_vms': sum(1 for v in vms if v.get('status') == 'running'),
                'qemu': len(qemu), 'lxc': len(lxc),
                'total_cpu': sum(n.get('maxcpu') or 0 for n in nodes),
                'total_mem': sum(n.get('maxmem') or 0 for n in nodes),
                'used_mem': sum(n.get('mem') or 0 for n in nodes),
                'clustered': self._clustered(), 'version': _text(self._environment().get('server_version'), 32),
                'cluster_type': 'incus', 'refresh_errors': self.refresh_errors(),
                'guests_unread': bool(getattr(vms, 'unavailable', False)) or bool(stale),
                'guests_unread_projects': stale}

    def get_node_summary(self, node) -> dict:
        """The node summary of the PVE route for a member, {} for a name that is no
        member, an UnreadDict while the cluster is not connected or its members were not
        read yet. Kernel and OS come from GET /1.0 of that member, read once in a while."""
        from pegaprox.core.manager import UnreadDict
        if not self.is_connected:
            return UnreadDict('the cluster is not connected', offline=True)
        unread = self._members_unread(UnreadDict)
        if unread is not None:
            return unread
        row = next((r for r in self._composed.get('node_rows') or () if r['node'] == node), None)
        st = (self._composed.get('node_status') or {}).get(node)
        if row is None or st is None:
            return {}
        env = self._member_environment(node) if row['status'] == 'online' else {}
        res = (self._cache.get('resources') or {}).get(node) or {}
        state = (self._cache.get('member_state') or {}).get(node) or {}
        mem_total, mem_used = row['maxmem'], row['mem']
        swap_total = state.get('swap_total', 0)
        swap_free = state.get('swap_free', 0)
        return {
            'node': node, 'status': row['status'], 'uptime': row['uptime'], 'cpu': row['cpu'],
            'cpu_basis': 'guests',
            'cpuinfo': {'cpus': res.get('cpus') or 0, 'cores': res.get('cores') or 0,
                        'sockets': res.get('sockets') or 0, 'model': res.get('model') or ''},
            'memory': {'total': mem_total, 'used': mem_used, 'free': max(0, mem_total - mem_used)},
            'swap': {'total': swap_total, 'used': max(0, swap_total - swap_free), 'free': swap_free},
            'loadavg': st.get('loadavg') or [],
            'kversion': _text(env.get('kernel_version'), 64),
            'os': ' '.join(x for x in (_text(env.get('os_name'), 64), _text(env.get('os_version'), 32)) if x),
            'pveversion': st.get('pveversion') or 'Incus',
            'incus_version': _text(env.get('server_version') or self._environment().get('server_version'), 32),
            'incus_status': row['incus_status'], 'message': row['message'], 'roles': row['roles'],
            'architecture': row['architecture'], 'processes': state.get('processes') or 0,
            'storage_pools': [{'pool': p, 'used': u, 'total': t}
                              for p, (u, t) in sorted((state.get('pools') or {}).items())],
            'maintenance_mode': st.get('maintenance_mode', False),
            # its CPU is what its guests use: none of them had a fresh rate (the alert rules)
            'load_unread': bool(st.get('load_unread')),
        }

    def get_node_details(self, node) -> dict:
        return self.get_node_summary(node)

    def _member_environment(self, node):
        """environment of GET /1.0 of one member, cached for SUMMARY_TTL. {} when it does
        not answer."""
        held = self._summary_env.get(node)
        now = self._mono()
        if held is not None and now - held[0] < SUMMARY_TTL:
            return held[1]
        client, api = self._client, self._member_api_name(node)
        if client is None or api is None:
            return {}
        try:
            info = client.get(api_path(), target=self._target(api))
            env = info.get('environment') if isinstance(info, dict) else None
            env = env if isinstance(env, dict) else {}
        except IncusError as e:
            self.logger.debug(f'GET /1.0 of member {node} failed: {e.message}')
            env = {}
        self._summary_env[node] = (now, env)
        return env


def _member_state(st):
    if not isinstance(st, dict):
        raise IncusError('Incus answered a member state with something else', code='INCUS_BAD_RESPONSE')
    si = st.get('sysinfo') if isinstance(st.get('sysinfo'), dict) else {}
    pools = {}
    for name, p in (st.get('storage_pools') or {}).items():
        space = p.get('space') if isinstance(p, dict) else None
        if isinstance(name, str) and isinstance(space, dict):
            pools[name[:64]] = (int(_num(space.get('used'))), int(_num(space.get('total'))))
        if len(pools) >= MAX_POOLS:
            break
    load = [round(float(x), 2) for x in (si.get('load_averages') or [])[:3]
            if isinstance(x, (int, float)) and not isinstance(x, bool)]
    return {'uptime': int(_num(si.get('uptime'))), 'load': load,
            'mem_total': int(_num(si.get('total_ram'))), 'mem_free': int(_num(si.get('free_ram'))),
            'mem_buffered': int(_num(si.get('buffered_ram'))),
            'swap_total': int(_num(si.get('total_swap'))), 'swap_free': int(_num(si.get('free_swap'))),
            'processes': int(_num(si.get('processes'))), 'pools': pools}


def _resources(res):
    if not isinstance(res, dict):
        raise IncusError('Incus answered the resources with something else', code='INCUS_BAD_RESPONSE')
    cpu = res.get('cpu') if isinstance(res.get('cpu'), dict) else {}
    mem = res.get('memory') if isinstance(res.get('memory'), dict) else {}
    sockets = [s for s in (cpu.get('sockets') or []) if isinstance(s, dict)]
    cores = sum(len(s.get('cores') or []) for s in sockets)
    model = next((s.get('name') for s in sockets if isinstance(s.get('name'), str)), '')
    total = int(_num(mem.get('total')))
    used = mem.get('used')
    return {'cpus': int(_num(cpu.get('total'))) or cores, 'cores': cores, 'sockets': len(sockets),
            'model': _text(model, 120), 'mem_total': total,
            'mem_used': int(used) if isinstance(used, (int, float)) and not isinstance(used, bool) else None}
