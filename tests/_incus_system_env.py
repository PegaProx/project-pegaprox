"""The fake server of the DNS, hosts and time views of an Incus member (#542, phase 4c), on top of the phase 4b
fake of tests/_incus_ui4b.py (which refuses every other route of the Incus cluster i1 as the gate does). The
Proxmox VE cluster c1 (node pve1) of the same page is the counterproof: its system reads are those of
test_ha_ui.NODE_READS and its writes answer as before, without a digest.

Shapes and codes as the routes of api/nodes.py answer them on an Incus cluster:
- GET .../nodes/<member>/dns {search, dns1..dns3 (a key absent where there is no such server), digest, exists,
  link, manager, manager_text, writable}; GET .../hosts {data, digest, exists, link, writable, cloud_init,
  cloud_init_source, size}; GET .../time {timezone, localtime, time, digest, ntp_active, ntp_synchronized,
  can_ntp}. The digest is the SHA-256 of the file (of the zone name for time), as the member reads it.
- PUT .../dns {digest, search, dns1..dns3}, POST .../hosts {data, digest}, PUT .../time {timezone, digest}: no
  digest is 400 INCUS_DIGEST_REQUIRED, a manager 409 INCUS_DNS_MANAGED, a link 409 INCUS_FILE_LINK, another
  digest than the file's now 409 INCUS_CHANGED, a zone the member lacks 409 INCUS_NO_ZONE; a write answers
  {message, digest, read_back, changed}.
- A failed read is {error, code} with its status (reads=).

system: the nodeSystem flag of INCUS_FEATURES on or off in the bundle this server serves, whatever
web/src/constants.js holds yet (off: the six routes are refused as the gate refuses a route it does not
list). incus_members: {name: Member} the state of each member (members= is the HA group of test_ha_ui). lose: {(method, part)}: the write is done on the
member and its answer never comes (the request is aborted after the change). answers (of tests/_incus_ui2.py)
answers a route as given, before anything is done. sys_reads: {(member, part): (status, body)} for a read.
LW Dec 2026
"""
import copy
import hashlib
import ipaddress
import json
import os
import re

import pytest

from _incus_ui4b import CID, ParityServer
from _incus_ui4b import bundle as bundle4b
from test_ha_ui import NODE_PATH, NODE_READS, _App
from test_incus_cluster_views_ui import NOW

_SEG = r'[^/]+'
SYSTEM_FLAG = {'nodeSystem': ['nodes.get_node_dns_api', 'nodes.update_node_dns_api', 'nodes.get_node_hosts_api',
                              'nodes.update_node_hosts_api', 'nodes.get_node_time_api', 'nodes.update_node_time_api']}
_PART = re.compile(rf'/nodes/({_SEG})/(dns|hosts|time)')
_PATH = re.compile(rf'/api/clusters/{CID}(/nodes/({_SEG})/(dns|hosts|time))')
METHOD = {'dns': 'PUT', 'hosts': 'POST', 'time': 'PUT'}
ZONE = re.compile(r'^(?:UTC|(?:Africa|America|Antarctica|Arctic|Asia|Atlantic|Australia|Europe|Indian|Pacific|Etc)'
                  r'(?:/[A-Za-z][A-Za-z0-9_+-]{0,39}){1,2})\Z')
OFFSET = {'UTC': 0, 'Europe/Vienna': 3600, 'Asia/Kathmandu': 20700}

RESOLV = '# written by hand\nnameserver 192.0.2.53\nnameserver 192.0.2.54\nsearch lab.example\noptions edns0\n'
HOSTS = ('127.0.0.1 localhost\n10.0.0.61 incus-1.lab.example incus-1\n10.0.0.62 incus-2.lab.example incus-2\n'
         '10.0.0.63 incus-3.lab.example incus-3\n')
STUB = '# This is /run/systemd/resolve/stub-resolv.conf managed by man:systemd-resolved(8).\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n'
RESOLVED = ('systemd-resolved', 'systemd-resolved (it is a link to ../run/systemd/resolve/stub-resolv.conf)')

# the PVE node's system writes, answered as before
PVE_WRITES = {('PUT', NODE_PATH + '/dns'): (200, {'message': 'DNS updated'}),
              ('POST', NODE_PATH + '/hosts'): (200, {'message': 'Hosts updated'}),
              ('PUT', NODE_PATH + '/time'): (200, {'message': 'Timezone updated'})}


def sha(text):
    return hashlib.sha256(text.encode('utf-8')).hexdigest()


class Member:
    """What a member has: /etc/resolv.conf (its text, a manager, a link), /etc/hosts (its text, a link, what
    cloud-init does with it), its timezone, NTP and the zones it has under /usr/share/zoneinfo."""

    def __init__(self, resolv=RESOLV, manager=None, resolv_link=None, hosts=HOSTS, hosts_link=None, cloud_init=False,
                 cloud_init_source=None, tz='Europe/Vienna', ntp=True, synced=True, can_ntp=True, zones=None,
                 resolv_exists=True):
        self.resolv, self.manager, self.resolv_link, self.resolv_exists = resolv, manager, resolv_link, resolv_exists
        self.hosts, self.hosts_link = hosts, hosts_link
        self.cloud_init, self.cloud_init_source = cloud_init, cloud_init_source
        self.tz, self.ntp, self.synced, self.can_ntp = tz, ntp, synced, can_ntp
        self.zones = set(zones if zones is not None else ('UTC', 'Europe/Vienna', 'Europe/Berlin', 'Asia/Kathmandu'))

    def dns(self):
        lines = self.resolv.split('\n')
        servers = [ln.split()[1] for ln in lines if ln.startswith('nameserver ') and len(ln.split()) > 1][:3]
        search = ''
        for ln in lines:
            parts = ln.split()
            if parts and parts[0] in ('search', 'domain'):
                search = ' '.join(parts[1:])
        out = {'search': '' if search == '.' else search}
        out.update({f'dns{i + 1}': s for i, s in enumerate(servers)})
        manager, text = self.manager or (None, None)
        out.update(digest=sha(self.resolv), exists=self.resolv_exists, link=self.resolv_link, manager=manager,
                   manager_text=text, writable=manager is None)
        return out

    def hosts_view(self):
        return {'data': self.hosts, 'digest': sha(self.hosts), 'exists': True, 'link': self.hosts_link,
                'writable': self.hosts_link is None, 'cloud_init': self.cloud_init,
                'cloud_init_source': self.cloud_init_source, 'size': len(self.hosts.encode('utf-8'))}

    def time(self):
        return {'timezone': self.tz, 'localtime': NOW + OFFSET.get(self.tz, 0), 'time': NOW, 'digest': sha(self.tz),
                'ntp_active': self.ntp, 'ntp_synchronized': self.synced, 'can_ntp': self.can_ntp}

    def read(self, part):
        return {'dns': self.dns, 'hosts': self.hosts_view, 'time': self.time}[part]()


def _resolv_with(text, servers, search):
    kept = [ln for ln in text.rstrip('\n').split('\n') if ln and ln.split()[0] not in ('nameserver', 'search', 'domain')]
    return '\n'.join(kept + ([f'search {search}'] if search else []) + [f'nameserver {s}' for s in servers]) + '\n'


def _bad(text, field):
    return 400, {'error': text, 'code': 'INCUS_BAD_REQUEST', 'field': field}


_PAGES = {}


def page(on):
    """web/index.html (or PEGAPROX_INCUS_UI_BUNDLE, a counterproof built from a changed copy of web/src) with the
    parity flags of 4b and the nodeSystem flag of INCUS_FEATURES on, or with nodeSystem taken out"""
    base = bundle4b(True)
    path = os.environ.get('PEGAPROX_INCUS_UI_BUNDLE') or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'web', 'index.html')
    key = (on, path, os.path.getmtime(path))
    if key not in _PAGES:
        m = re.search(r'const incusCan\s*=', base)
        assert m, 'the bundle has no incusCan'
        patch = f'Object.assign(INCUS_FEATURES,{json.dumps(SYSTEM_FLAG)});' if on else 'delete INCUS_FEATURES.nodeSystem;'
        _PAGES.clear()
        _PAGES[key] = base[:m.start()] + patch + base[m.start():]
    return _PAGES[key]


class SystemServer(ParityServer):
    """ParityServer with the DNS, hosts and time routes of the members of i1 and the system reads and writes of
    the Proxmox VE node pve1."""

    def __init__(self, system=True, incus_members=None, lose=(), sys_reads=None, extra=None, **kw):
        merged = dict(NODE_READS)
        merged.update(PVE_WRITES)
        merged.update(extra or {})
        super().__init__(extra=merged, **kw)
        self.system = system
        self.incus_members = {n: copy.deepcopy((incus_members or {}).get(n) or Member()) for n in self.status_map}
        self.lose = set(lose)
        self.sys_reads = dict(sys_reads or {})
        self.applied = []       # (member, part, what was written) of every write the member took
        self.lost = []          # (method, path) of the writes whose answer never came

    def _incus(self, method, sub, body):
        m = _PART.fullmatch(sub)
        if not m:
            return super()._incus(method, sub, body)
        query = self._q()
        self.seen.append((method, sub, query, body))
        if not self.system:
            return None
        node, part = m.groups()
        if method != 'GET':
            self.writes.append((method, sub, query, body))
        got = self._answer(method, sub, None)
        if got:
            return got
        if node not in self.incus_members:
            return 404, {'error': f'{node} is no member of this cluster', 'code': 'INCUS_NOT_A_MEMBER'}
        mem = self.incus_members[node]
        if method == 'GET':
            got = self.sys_reads.get((node, part))
            return got if got is not None else (200, mem.read(part))
        if method != METHOD[part]:
            return 405, {'error': 'Method not allowed'}
        return self._write(node, mem, part, body)

    def _write(self, node, mem, part, body):
        if not isinstance(body, dict):
            return 400, {'error': 'The body is no JSON object', 'code': 'INVALID_BODY'}
        digest = body.get('digest')
        if digest is None or digest == '':
            return 400, {'error': 'The write needs the digest of the read it was made on', 'code': 'INCUS_DIGEST_REQUIRED',
                         'field': 'digest'}
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            return _bad('digest is 64 hex digits', 'digest')
        if part == 'dns':
            servers = []
            for k in ('dns1', 'dns2', 'dns3'):
                v = body.get(k) or ''
                if v:
                    try:
                        servers.append(str(ipaddress.ip_address(v)))
                    except ValueError:
                        return _bad(f'{k} is an IPv4 or IPv6 address', k)
            if not servers:
                return _bad('At least one DNS server (dns1) is needed', 'dns1')
            search = ' '.join(str(body.get('search') or '').split())
            if mem.manager:
                return 409, {'error': f'/etc/resolv.conf of {node} is managed by {mem.manager[1]}: PegaProx writes it only '
                                      f'where it is a plain file no manager owns. Change the DNS servers there',
                             'code': 'INCUS_DNS_MANAGED', 'manager': mem.manager[0]}
            if digest != sha(mem.resolv):
                return 409, {'error': f'/etc/resolv.conf of {node} changed since it was loaded: load it again and make '
                                      f'the change on what it is now', 'code': 'INCUS_CHANGED'}
            new = _resolv_with(mem.resolv, servers, search)
            view = dict({'search': search}, **{f'dns{i + 1}': s for i, s in enumerate(servers)})
            if new == mem.resolv:
                return 200, dict(view, message='DNS unchanged', digest=digest, read_back=False, changed=False)
            mem.resolv = new
            self.applied.append((node, part, new))
            return 200, dict(view, message='DNS updated', digest=sha(new), read_back=False, changed=True)
        if part == 'hosts':
            if mem.hosts_link:
                return 409, {'error': f'/etc/hosts of {node} is a link (to {mem.hosts_link}): PegaProx does not write '
                                      f'through it', 'code': 'INCUS_FILE_LINK'}
            data = body.get('data')
            if not isinstance(data, str) or not data.strip():
                return _bad('data is the whole text of /etc/hosts, not empty', 'data')
            if not data.endswith('\n'):
                data += '\n'
            if digest != sha(mem.hosts):
                return 409, {'error': f'/etc/hosts of {node} changed since it was loaded: load it again and make the '
                                      f'change on what it is now', 'code': 'INCUS_CHANGED'}
            changed = data != mem.hosts
            mem.hosts = data
            self.applied.append((node, part, data))
            return 200, {'message': 'Hosts updated', 'digest': sha(data), 'size': len(data.encode('utf-8')),
                         'read_back': False, 'changed': changed}
        tz = body.get('timezone')
        if not isinstance(tz, str) or not ZONE.match(tz):
            return _bad('timezone is UTC or Area/City (as Europe/Vienna)', 'timezone')
        if tz not in mem.zones:
            return 409, {'error': f'{node} has no timezone {tz} (no file /usr/share/zoneinfo/{tz})', 'code': 'INCUS_NO_ZONE'}
        if digest != sha(mem.tz):
            return 409, {'error': f'The timezone of {node} changed since it was loaded: load it again and make the change '
                                  f'on what it is now', 'code': 'INCUS_CHANGED'}
        if tz == mem.tz:
            return 200, {'message': 'Timezone unchanged', 'timezone': tz, 'digest': digest, 'read_back': False,
                         'changed': False}
        mem.tz = tz
        self.applied.append((node, part, tz))
        return 200, {'message': 'Timezone updated', 'timezone': tz, 'digest': sha(tz), 'read_back': False, 'changed': True}

    def handle(self, route):
        req = route.request
        path = re.sub(r'^https?://[^/]+', '', req.url).split('?')[0]
        if path in ('/', '/index.html'):
            return route.fulfill(status=200, body=page(self.system), headers={'Content-Type': 'text/html; charset=utf-8'})
        m = _PATH.fullmatch(path)
        if m and req.method != 'GET' and (req.method, m.group(3)) in self.lose:
            # done on the member, the answer lost on the way back
            self.calls.append((req.method, path))
            self.urls.append(req.url)
            try:
                body = json.loads(req.post_data) if req.post_data else {}
            except ValueError:
                body = {}
            self.bodies.setdefault(path, []).append(body)
            self._incus(req.method, m.group(1), body)
            self.lost.append((req.method, path))
            return route.abort('connectionreset')
        return super().handle(route)


@pytest.fixture
def open_app(browser):
    apps = []

    def _open(**kw):
        app = _App(browser, SystemServer(**kw))
        app.page.on('dialog', lambda d: d.accept())
        apps.append(app)
        return app
    yield _open
    for app in apps:
        app.ctx.close()


def sys_calls(app, method, part, node='incus-1'):
    """The requests of the page to .../nodes/<node>/<part> of i1 with this method: [(query, body)]"""
    return [(q, b) for m, p, q, b in app.server.seen if m == method and p == f'/nodes/{node}/{part}']
