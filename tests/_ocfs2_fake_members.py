"""Node changes on the made-up cluster of _ocfs2_flows: the answers of the member, slotwatch,
san-setup and reach steps, and a fourth node, node4 (192.0.2.14, corosync id 4).

The answers are registered once, on import. On top of _ocfs2_flows.Node a node keeps

  registered   the cluster.conf text its o2cb runs: configfs follows the file only when the
               member step registers the cluster or o2cb starts, and a stop clears it
  san          {'records', 'sessions', 'listed'} (targets and WWIDs it has), 'chap' (targets
               whose record logs in with CHAP), 'hidden' (its maps are not there yet), 'active'
               and 'size' {wwid: n} (its maps have other path counts or sizes)

and the cluster

  reach_fail   {ip: 'timeout' | 'refused'} for the reach step
  slot_moves   o2cb numbers whose heartbeat slot moves on every region (a host outside the
               domain writes it)
  net_unknown  nodes whose kernel does not tell o2net peers
  lost         {node: region} the member step reports stopped
  ticks        the sequence numbers slots advance by
  used         {node: bytes} its df shows used on every datastore
  recovering   {node: [numbers]} it recovers on every datastore it has mounted
  recovery_tmo {node: seconds} the replacement timeout of its iSCSI sessions
  ghosts       o2cb numbers every member sees heartbeat and connected without a node

env(monkeypatch, members=..., outside=...) builds the cluster, the database rows and the API:
members the nodes of the domain (node1-node3, or node1-node4), outside the node the cluster
has beyond them. The probes of the jobs and the status loop carry the o2net peers of each
node, as the kernel tells them.
"""
import itertools
import types

import _ocfs2_flows as FF
import _ocfs2_node as N
from _ocfs2_pve import CID
from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_probe, ocfs2_state

NODE4 = ('192.0.2.14', 4)
TARGETS = [f'{N.TARGET}@{N.PORTALS[0]}:3260', f'{N.TARGET}@{N.PORTALS[1]}:3260']


def _sha(text):
    return FF.sha(text or '')


def _live(c, name):
    return set(c.live_numbers(name)) | set(getattr(c, 'ghosts', ()))


def _member(shell, doc):
    n, c = shell.n, shell.c
    c.calls.append((shell.node, 'member', dict(doc)))
    why = shell._failed('member')
    if why:
        return shell._frame('member', [f'failed {why}'], 'failed')
    name = doc['CLUSTER']
    text = n.files.get(F.CLUSTER_CONF)
    if text is None or _sha(text) != doc['CONF_SHA256']:
        return shell._frame('member', ['refused /etc/ocfs2/cluster.conf is not the one PegaProx wrote for this change'],
                            'refused')
    if _sha(n.files.get(F.O2CB_DEFAULTS)) != doc['O2CB_SHA256']:
        return shell._frame('member', ['refused /etc/default/o2cb is not the one of the domain'], 'refused')
    if not n.online or n.conf()[0] != name:
        return shell._frame('member', [f'refused o2cb does not run {name} on this node'], 'refused')
    regions = n.conf()[2]
    cfs = _sha(n.configfs_text())
    post = [f'post regions {len(regions)} quorum {len(regions)}']
    if cfs == doc['AFTER_SHA256']:
        return shell._frame('member', ['state after', f'configfs {cfs}'] + post)
    if cfs != doc['BEFORE_SHA256']:
        return shell._frame('member', [f'refused configfs runs neither the old nor the new node set of {name}'],
                            'refused')
    names = [e.split(':')[1] for e in doc['NODES'].split(',')]
    if shell.node not in names:
        return shell._frame('member', [f'refused this node ({shell.node}) is not in the node set it is to run'],
                            'refused')
    lines = []
    for e in doc['REGIONS'].split(','):
        w, u = e.split('@')
        lines.append(f'region {u} {N.dm_of(n.i, w)} running')
    if 'GONE' in doc:
        if int(doc['GONE']) in _live(c, name):
            return shell._frame('member', lines + [f"refused node {doc['GONE']} still heartbeats here"], 'refused')
        lines.append(f"gone {doc['GONE']} absent")
    lines += [f'pre regions {len(regions)} quorum {len(regions)}', 'apply rc 0']
    n.registered = text
    after = _sha(n.configfs_text())
    lines += [f'configfs {after}'] + post
    lost = getattr(c, 'lost', {}).get(shell.node)
    if lost:
        return shell._frame('member', lines + [f'lost {lost}', 'failed a heartbeat region stopped on this node during '
                                                               'the change'], 'failed')
    if after != doc['AFTER_SHA256']:
        return shell._frame('member', lines + ['failed configfs does not run the new node set after o2cb register '
                                               '(exit 0)'], 'failed')
    return shell._frame('member', lines)


def _slotwatch(shell, doc):
    n, c = shell.n, shell.c
    c.calls.append((shell.node, 'slotwatch', dict(doc)))
    why = shell._failed('slotwatch')
    if why:
        return shell._frame('slotwatch', [f'failed {why}'], 'failed')
    number = int(doc['NUMBER'])
    name = doc['CLUSTER']
    live = number in _live(c, name) and n.online
    where = ' '.join(n.conf()[2]) if live else '-'
    lines = []
    for i in range(1, int(doc['SAMPLES']) + 1):
        lines.append(f"live {i} {1 if live else 0} {where}")
        lines.append(f"net {i} {'unknown' if shell.node in c.net_unknown else (1 if live else 0)}")
        for e in (doc['REGIONS'].split(',') if doc['DISK'] == '1' else ()):
            _w, u = e.split('@')
            if live or number in c.slot_moves:
                lines.append(f'slot {i} {u} {next(c.ticks):016x} {number:016x}')
            elif number in getattr(c, 'slot_still', ()):
                lines.append(f'slot {i} {u} {7:016x} {0:016x}')
            else:
                lines.append(f'slot {i} {u} empty')
    return shell._frame('slotwatch', lines)


def _san(shell, doc):
    n, c = shell.n, shell.c
    c.calls.append((shell.node, f"san-setup:{doc['ACTION']}", dict(doc)))
    why = shell._failed(f"san-setup:{doc['ACTION']}")
    if why:
        return shell._frame('san-setup', [f'failed {why}'], 'failed')
    st = n.san
    targets = doc['TARGETS'].split(',') if 'TARGETS' in doc else []
    wwids = doc['WWIDS'].split(',')
    want = dict(e.split('#') for e in doc['PATHS'].split(','))

    def maps():
        out = []
        for w in wwids:
            if st['hidden']:
                out.append(f'map {w} - 0 0 0')
            else:
                out.append(f"map {w} {N.dm_of(n.i, w)} {st['active'].get(w, 2)} 2 {st['size'].get(w, N.SIZES[w])}")
        return out
    if doc['ACTION'] == 'read':
        lines = [f'initiator iqn.2005-10.org.example:{shell.node}', 'fcport host7 0x2100000e1e000004']
        for t in targets:
            auth = 'chap' if t in st['chap'] else 'none'
            lines += [f"record {t} {'present' if t in st['records'] else 'absent'} auth {auth} startup manual rt 5",
                      f"session {t} {1 if t in st['sessions'] else 0}"]
        for w, m in zip(wwids, maps()):
            lines += [f"wwid {w} {'listed' if w in st['listed'] else 'absent'}", m]
        lines.append(f"mpconf {st.get('mpconf') or 'a' * 64}")
        return shell._frame('san-setup', lines)
    lines = []
    for t in targets:
        if t not in st['records']:
            st['records'].add(t)
            lines.append(f'added record {t}')
    for t in targets:
        st['sessions'].add(t)
        lines.append(f'login {t} ok')
    if doc['PVE_MP'] == '0':
        for w in wwids:
            if w not in st['listed']:
                st['listed'].add(w)
                lines.append(f'added wwid {w}')
    st['hidden'] = False
    lines += maps()
    short = [w for w in wwids if st['active'].get(w, 2) < int(want[w])]
    if short:
        return shell._frame('san-setup', lines + ['failed not every LUN of the domain has its paths on this node'],
                            'failed')
    return shell._frame('san-setup', lines)


def _reach(shell, doc):
    c = shell.c
    c.calls.append((shell.node, 'reach', dict(doc)))
    got = {a: c.reach_fail.get(a, 'ok') for a in doc['ADDRS'].split(',')}
    lines = [f'reach {a} {v}' for a, v in got.items()]
    if any(v != 'ok' for v in got.values()):
        return shell._frame('reach', lines + ['failed TCP 7777 of a node of the domain cannot be reached from here'],
                            'failed')
    return shell._frame('reach', lines)


for _step, _fn in (('member', _member), ('slotwatch', _slotwatch), ('san-setup', _san), ('reach', _reach)):
    FF.register_answer(_step, _fn)


# --- the cluster ----------------------------------------------------------------------------

def _fresh_san(node):
    node.san = {'records': set(TARGETS), 'sessions': set(TARGETS), 'listed': set(N.LUNS), 'chap': set(),
                'hidden': False, 'active': {}, 'size': {}}


def _patch(monkeypatch, c):
    real_conf = FF.Node.conf
    real_act = FF.FakeShell._act
    real_probe = ocfs2_probe.probe_nodes

    def conf(self):
        text = getattr(self, 'registered', None) if self.online else None
        return FF.parse_conf(text) if text else real_conf(self)

    def act(self, a):
        was = self.n.online
        why = real_act(self, a)
        if why is None and was != self.n.online:
            self.n.registered = self.n.files.get(F.CLUSTER_CONF) if self.n.online else None
        return why

    def probe_nodes(mgr, nodes, full=False, opener=None):
        got = real_probe(mgr, nodes, full=full, opener=opener)
        for name, p in got.items():
            node = c.nodes.get(name)
            if node is None or not p.get('readable'):
                continue
            hb = p.get('o2hb') or {}
            if hb.get('state') == 'ok' and hb.get('available') and name not in c.net_unknown:
                own = {m['number'] for m in node.conf()[1] if m['node'] == name}
                hb['connected'] = sorted(set(c.live_numbers(node.conf()[0])) - own)
            fs = p.get('fs_state') or {}
            if name in c.recovering and fs.get('state') == 'ok':
                for vol in (fs.get('volumes') or {}).values():
                    vol['recovery_nodes'] = list(c.recovering[name])
            tmo = c.recovery_tmo.get(name)
            if tmo is not None and (p.get('iscsi_sys') or {}).get('state') == 'ok':
                for sess in p['iscsi_sys']['sessions'].values():
                    sess['recovery_tmo'] = tmo
            used = c.used.get(name)
            if used is not None and (p.get('mounts') or {}).get('state') == 'ok':
                for m in p['mounts']['mounts']:
                    m['used_bytes'] = used
            if node.san['hidden'] and (p.get('blockdev') or {}).get('state') == 'ok':
                # no map, and no session to the domain's target that would carry one
                p['blockdev']['maps'] = {}
                (p.get('multipath') or {})['devices'] = []
                if (p.get('iscsi_sys') or {}).get('state') == 'ok':
                    p['iscsi_sys']['sessions'] = {k: v for k, v in p['iscsi_sys']['sessions'].items()
                                                  if v.get('target') != N.TARGET}
                if (p.get('iscsi') or {}).get('state') == 'ok':
                    p['iscsi']['sessions'] = [x for x in p['iscsi']['sessions'] if x.get('target') != N.TARGET]
        return got
    monkeypatch.setattr(FF.Node, 'conf', conf)
    monkeypatch.setattr(FF.FakeShell, '_act', act)
    monkeypatch.setattr(ocfs2_probe, 'probe_nodes', probe_nodes)


def _node4_tables(monkeypatch):
    monkeypatch.setitem(N.KERNELS, 4, '7.0.6-2-pve')
    monkeypatch.setitem(N.PVE, 4, '9.3.1')
    monkeypatch.setitem(FF.IDX, 'node4', 4)
    real_dm = N.dm_of
    monkeypatch.setattr(N, 'dm_of', lambda i, w: f'dm-{56 + N.LUNS.index(w)}' if i == 4 else real_dm(i, w))


def cluster_nodes(names):
    return [{'node': n, 'name': n, 'nodeid': str(N.NODES[n][1]), 'ring0_addr': N.NODES[n][0], 'quorum_votes': '1'}
            for n in names]


def env(monkeypatch, members=('node1', 'node2', 'node3'), outside=('node4',), storages=None, missing=None):
    """The fake cluster wired into the jobs (_ocfs2_flows.make_env) with the domain on
    `members` and the nodes `outside` in the cluster beyond them, the rows in the database,
    the probes and steps of node changes. The domain has its datastore ocfsdata."""
    four = 'node4' in members or 'node4' in outside
    if four:
        _node4_tables(monkeypatch)
    every = list(members) + list(outside)
    known = dict(N.NODES, node4=NODE4)
    # the rows and node files of the domain take N.NODES as it is when they are made; the
    # probe finds a node's address by its place in it. A new dict each time, put back whole:
    # deleting and adding keys of the shared one would leave its order changed
    monkeypatch.setattr(N, 'NODES', {n: known[n] for n in sorted(members)})
    c = FF.Cluster(missing=missing)
    if four:
        c.nodes['node4'] = FF.Node('node4', c)
    c.seed_domain()
    monkeypatch.setattr(N, 'NODES', {n: known[n] for n in sorted(every)})
    for name, node in c.nodes.items():
        _fresh_san(node)
        node.registered = node.files.get(F.CLUSTER_CONF) if node.online else None
        if name not in members:
            node.files = {F.O2CB_DEFAULTS: FF.O2CB_PACKAGE_DEFAULT}
            node.ledger, node.orig, node.fstab, node.mounts = set(), {}, {}, {}
            node.units = {u: list(v) for u, v in FF.UNITS_BASE.items()}
            node.online, node.held, node.registered = False, set(), None
            node.kernel, node.kept = dict(FF.KERNEL_OWN), None
    c.reach_fail, c.slot_moves, c.net_unknown, c.lost, c.used, c.recovering = {}, set(), set(), {}, {}, {}
    c.recovery_tmo = {}
    c.ticks = itertools.count(0x100)
    _patch(monkeypatch, c)
    e = FF.make_env(monkeypatch, c, storages=FF.WITH_DATASTORE if storages is None else storages)
    e.pve.data['/nodes'] = [{'node': n, 'status': 'online'} for n in every]
    e.pve.data['/cluster/config/nodes'] = cluster_nodes(every)
    e.pve.data['/cluster/status'] = [{'type': 'cluster', 'name': 'c', 'quorate': 1}] + \
        [{'type': 'node', 'name': n, 'online': 1} for n in every]
    e.pve.data['/cluster/ha/status/current'] = []
    e.pve.data['/cluster/ha/rules'] = []
    for n in every:
        for sid in ('ocfsdata', 'ocfschain'):
            e.pve.data.setdefault(f'/nodes/{n}/storage/{sid}/content', [])
    ocfs2_state.insert_domain(CID, N.CLUSTER, threshold=61, display_name='san one',
                              nodes=[{'node': n, 'number': N.NODES[n][1], 'ip': N.NODES[n][0]} for n in members],
                              luns=[{'wwid': w, 'uuid': r, 'role': 'heartbeat', 'array_key': 'array-a',
                                     'array_source': 'admin'} for w, r in zip(N.HB, N.REGIONS)],
                              targets=TARGETS, held=['ocfs2-tools'])
    ocfs2_state.insert_datastore(N.CLUSTER, storeid='ocfsdata', wwid=N.DATA, fs_uuid=N.DATA_UUID, slots=8,
                                 cluster_size=1048576, size_bytes=100 * N.GIB, localalloc_mb=4096,
                                 snapshot_mode='internal')
    # the storage of the datastore is offered on the domain's nodes
    for s in e.pve.data['/storage']:
        if s.get('storage') == 'ocfsdata':
            s['nodes'] = ','.join(sorted(members))
    e.members, e.outside = list(members), list(outside)
    return e


def down(e, node):
    """`node` crashed: off the network, out of corosync, its heartbeat gone."""
    n = e.c.nodes[node]
    n.online, n.registered, n.mounts = False, None, {}
    e.pve.data['/nodes'] = [x if x['node'] != node else dict(x, status='offline') for x in e.pve.data['/nodes']]
    e.pve.data['/cluster/status'] = [x if x.get('name') != node else dict(x, online=0)
                                     for x in e.pve.data['/cluster/status']]
    e.c.fail[(node, 'login')] = 'no route to host'


def domain():
    return ocfs2_state.get_domain(N.CLUSTER, CID)


def configfs_nodes(e, node):
    """The node names the o2cb of `node` runs with, None while it runs none."""
    n = e.c.nodes[node]
    if not n.online or not getattr(n, 'registered', None):
        return None
    return sorted(m['node'] for m in FF.parse_conf(n.registered)[1])


def calls_of(e, kind):
    return [(c[0], c[2]) for c in e.c.calls if c[1] == kind]


def step_order(row):
    return [s['step'] for s in row['steps'] if s['state'] in ('ok', 'failed')]


def run(e, op, params, before=None):
    return FF.run_job(e, op, params, before=before)


Namespace = types.SimpleNamespace
