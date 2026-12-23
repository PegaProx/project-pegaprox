"""A Proxmox VE cluster as the OCFS2 status loop and the OCFS2 routes see it.

Pve answers the API reads from a dict of paths (an unknown path is a 500, so a read nobody
expected fails the test that made it) and keeps every path it was asked. Logins stands in
for nodejobs.open_shell: each node answers the probe it is given, after a latency if asked
to, and every login is counted, with how many were open at once per cluster.

The domain is the one of _ocfs2_node: node1..node3, the datastore ocfsdata, three heartbeat
LUNs. seed_domain() puts it into the database as PegaProx would have created it.
"""
import threading
import types
from unittest.mock import MagicMock

import gevent

import _ocfs2_node as N
from pegaprox.core import ocfs2_state
from pegaprox.core.db import get_db

CID = 'cluster_1'
GUEST = 101


def resources(*rows):
    return [{'vmid': v, 'node': n, 'type': t, 'name': f'g{v}'} for v, n, t in rows]


def pending(config, pend=None):
    """What /nodes/<n>/<type>/<vmid>/pending answers for a config and its pending values."""
    out = [{'key': k, 'value': v} for k, v in config.items()]
    for k, v in (pend or {}).items():
        row = next((r for r in out if r['key'] == k), None)
        if row is None:
            out.append({'key': k, 'pending': v})
        else:
            row['pending'] = v
    return out


class Pve:
    def __init__(self, nodes=('node1', 'node2', 'node3'), offline=(), storages=None, cluster_nodes=None,
                 guests=None, fail=()):
        """guests: {vmid: (node, type, config, pending)} with a volume on ocfsdata each."""
        guests = {} if guests is None else guests
        self.data = {
            '/nodes': [{'node': n, 'status': 'offline' if n in offline else 'online'} for n in nodes],
            '/storage': N.STORAGES if storages is None else storages,
            '/cluster/config/nodes': N.CLUSTER_NODES if cluster_nodes is None else cluster_nodes,
            '/cluster/resources?type=vm': resources(*[(v, g[0], g[1]) for v, g in guests.items()]),
        }
        for n in nodes:
            for sid in ('ocfsdata', 'ocfschain'):
                self.data[f'/nodes/{n}/storage/{sid}/content'] = [
                    {'volid': f'{sid}:{v}/vm-{v}-disk-0.qcow2', 'vmid': v, 'content': 'images', 'format': 'qcow2'}
                    for v, g in guests.items() if sid == 'ocfsdata']
        for v, (node, kind, cfg, pend) in guests.items():
            self.data[f'/nodes/{node}/{kind}/{v}/pending'] = pending(cfg, pend)
        self.fail = set(fail)
        self.asked = []
        self._lock = threading.Lock()

    def get(self, url, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        with self._lock:
            self.asked.append(path)
        if path in self.fail or path not in self.data:
            return types.SimpleNamespace(status_code=500, json=lambda: {'data': None})
        data = self.data[path]
        return types.SimpleNamespace(status_code=200, json=lambda: {'data': data})

    def manager(self, cid=CID, connected=True, name=None):
        m = MagicMock(name=f'manager[{cid}]')
        m.cluster_id, m.cluster_type, m.is_connected = cid, 'proxmox', connected
        m.host, m.api_port = '192.0.2.200', 8006
        m.config.name = name or cid
        m._api_get.side_effect = self.get
        return m


class Shell:
    def __init__(self, logins, cid, node):
        self.node, self._logins, self._cid = node, logins, cid
        self.scripts, self.closed = [], False

    def run(self, script, data=None, timeout=None, limit=None):
        self.scripts.append((script, data))
        if self._logins.latency:
            gevent.sleep(self._logins.latency)
        answer = self._logins.answers.get(self.node)
        if callable(answer):
            return answer(script, data)
        if answer is None:
            return 255, '', 'EOFError'
        return 0, answer, ''

    def close(self):
        self.closed = True
        self._logins.leave(self._cid)


class Logins:
    """opener(mgr, node) for ocfs2_probe: answers {node: probe text or fn(script, data)}."""

    def __init__(self, answers=None, latency=0.0, login_latency=0.0, refuse=()):
        self.answers = dict(answers or {})
        self.latency, self.login_latency, self.refuse = latency, login_latency, set(refuse)
        self.count = {}
        self.open, self.most = {}, {}
        self.shells = []
        self._lock = threading.Lock()

    def __call__(self, mgr, node):
        cid = getattr(mgr, 'cluster_id', '?')
        with self._lock:
            self.count[node] = self.count.get(node, 0) + 1
            self.open[cid] = self.open.get(cid, 0) + 1
            self.most[cid] = max(self.most.get(cid, 0), self.open[cid])
        if self.login_latency:
            gevent.sleep(self.login_latency)
        if node in self.refuse:
            self.leave(cid)
            from pegaprox.core.nodejobs import NodeError
            raise NodeError(f'node {node}: PegaProx cannot log in over SSH (refused)')
        s = Shell(self, cid, node)
        self.shells.append(s)
        return s

    def leave(self, cid):
        with self._lock:
            self.open[cid] -= 1


def health_answers(full=False, per_node=None, **kw):
    """{node: probe text} of the three nodes, per_node {i: {keyword: value}} for one of them."""
    out = {}
    for i in (1, 2, 3):
        extra = dict(kw)
        extra.update((per_node or {}).get(i, {}))
        out[f'node{i}'] = N.frame(N.bodies(i, **extra), full=full)
    return out


def seed_domain(cid=CID, name=N.CLUSTER, nodes=None, threshold=61, datastore=True):
    rows = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in (N.NODES if nodes is None else nodes).items()]
    ocfs2_state.insert_domain(cid, name, threshold=threshold, display_name='san one', nodes=rows,
                              luns=[{'wwid': w, 'uuid': r, 'role': 'heartbeat', 'array_key': 'array-a',
                                     'array_source': 'admin'} for w, r in zip(N.HB, N.REGIONS)])
    if datastore:
        ocfs2_state.insert_datastore(name, storeid='ocfsdata', wwid=N.DATA, fs_uuid=N.DATA_UUID, slots=8,
                                     cluster_size=1048576, size_bytes=100 * N.GIB, localalloc_mb=4096,
                                     snapshot_mode='internal')
    # the made-up nodes report this hash of their cluster.conf, not the one the rows make
    conn = get_db().conn
    conn.execute('UPDATE ocfs2_domains SET generation = ? WHERE name = ?', (N.CLUSTER_CONF_SHA, name))
    conn.commit()
    return name
