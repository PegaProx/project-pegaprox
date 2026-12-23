"""The offline work of a datastore on the made-up cluster of _ocfs2_flows: the fsck and slots
steps answered the way the shipped scripts answer them, the guests' power state in the PVE
API, and a mount unit that refuses a datastore its conf holds offline, as ocfs2-mount does.

  fsck free     fails while the node has the datastore mounted or its fsck unit runs, and on
                the node that asks the slot map while any node (or mounted_elsewhere) has it
  fsck start    refused unless the conf holds this very OFFLINE_ID for this node and the unit
                is idle; then the unit runs as Cluster.fsck_run says: {'rc', 'polls' (status
                reads it still runs for), 'state' (done | refused | stopped | lost | never),
                'reason' (of a refusal), 'problems' (the lines fsck asked about, 0 by default;
                None leaves PROBLEMS and FIXED out, as node scripts before bundle 6 did),
                'cosmetic' (COSMETIC, of those), 'own' (the lines fsck.ocfs2 printed of its own)}
  fsck status   the unit's state, the result file (FORMAT=1 keys) or noresult, and once a run
                started the errors of its own in its log (ownerrs, the first ones as ownerr)

Cluster.fsck_confs keeps (node, conf) as each start saw it, Cluster.fsck_started (node,
storeid, mode) of each run, and Cluster.fsck_start_refuse makes the start refuse.
  slots         refused while any node has the datastore mounted or o2cb is down; tunefs sets
                the slots of the LUN, fail[(node, 'slots')] makes it fail with them unchanged

Each call is in Cluster.calls as (node, 'fsck:<action>' or 'slots', doc).

guests(env, rows) puts guests with a disk on ocfsdata into the PVE API: their configs, the
cluster resources (status, lock, hastate) and status/current, and answers status/shutdown and
status/start (stubborn ones keep running). env.pve.writes records each.

MK Dec 2026
"""
import re
import types

import _ocfs2_flows as FF
import _ocfs2_node as N
from pegaprox.core import ocfs2_files as F

RUNNING = ('active', 'activating')


def _conf(node, sid):
    text = node.files.get(F.datastore_conf_path(sid), '')
    return dict(ln.split('=', 1) for ln in text.splitlines() if re.match(r'^[A-Z][A-Z0-9_]*=', ln))


def _result_lines(node, sid):
    res = node.results.get(sid)
    return [f'result {k}={v}' for k, v in res.items()] if res else ['noresult']


def _finish(c, node, sid):
    run = node.fsck_pending.pop(sid)
    state, rc = run['state'], run['rc']
    if state == 'lost':
        node.fsck_units[sid] = 'failed'
        return
    node.results[sid] = dict(node.results[sid], STATE=state, RC=str(rc), END=str(FF.EPOCH + 600),
                             REASON='the unit was stopped while fsck ran' if state == 'stopped' else '')
    problems = run.get('problems', 0)
    if state == 'done' and problems is not None:
        repair = node.results[sid].get('MODE') == 'repair'
        node.results[sid].update(PROBLEMS=str(problems), FIXED=str(problems if repair else 0))
        if run.get('cosmetic') is not None:
            node.results[sid]['COSMETIC'] = str(run['cosmetic'])
    node.fsck_own[sid] = list(run.get('own') or ())
    node.fsck_units[sid] = 'inactive' if state == 'done' and rc in (0, 1) else 'failed'


def _fsck(shell, doc):
    c, n, node = shell.c, shell.n, shell.node
    action, sid = doc['ACTION'], doc['STOREID']
    c.calls.append((node, f'fsck:{action}', dict(doc)))
    if not hasattr(n, 'fsck_pending'):
        n.fsck_pending = {}
    why = shell._failed(f'fsck:{action}')
    if why:
        return shell._frame('fsck', [f'failed {why}'], 'failed')
    unit = n.fsck_units.get(sid, 'inactive')
    if action == 'free':
        if sid in n.mounts:
            return shell._frame('fsck', [f'failed /mnt/pve/{sid} is mounted on this node (ocfs2)'], 'failed')
        if unit in RUNNING:
            return shell._frame('fsck', [f'failed pegaprox-ocfs2-fsck@{sid}.service is {unit}'], 'failed')
        if doc['SLOTMAP'] == '1':
            on = sorted(k for k, x in c.nodes.items() if sid in x.mounts) + \
                sorted(c.mounted_elsewhere.get(doc['WWID'], ()))
            if on:
                return shell._frame('fsck', [f"failed {sid} is mounted on {', '.join(on)}"], 'failed')
        return shell._frame('fsck', [f'free {sid}'])
    if action == 'start':
        conf = _conf(n, sid)
        c.fsck_confs = getattr(c, 'fsck_confs', []) + [(node, dict(conf))]
        if getattr(c, 'fsck_start_refuse', None):
            return shell._frame('fsck', [f'refused {c.fsck_start_refuse}'], 'refused')
        if conf.get('OFFLINE_ID') != doc['OFFLINE_ID']:
            return shell._frame('fsck', [f'refused /etc/pegaprox/ocfs2/{sid}.conf holds {sid} offline under another '
                                         f'hold'], 'refused')
        if conf.get('FSCK_NODE') != node:
            return shell._frame('fsck', [f"refused the check of {sid} is for {conf.get('FSCK_NODE')}, this is {node}"],
                                'refused')
        if unit in RUNNING:
            return shell._frame('fsck', [f'refused pegaprox-ocfs2-fsck@{sid}.service is {unit} already'], 'refused')
        run = dict({'rc': 0, 'polls': 1, 'state': 'done'}, **(getattr(c, 'fsck_run', None) or {}))
        c.fsck_started = getattr(c, 'fsck_started', []) + [(node, sid, conf.get('FSCK_MODE'))]
        if run['state'] != 'never':
            base = {'FORMAT': '1', 'STATE': 'running', 'OFFLINE_ID': doc['OFFLINE_ID'],
                    'MODE': conf.get('FSCK_MODE'), 'NODE': node, 'START': str(FF.EPOCH), 'END': '', 'RC': '',
                    'REASON': ''}
            if run['state'] == 'refused':
                n.results[sid] = dict(base, STATE='refused', REASON=run.get('reason', 'the slot map names node3'),
                                       END=str(FF.EPOCH))
                n.fsck_units[sid] = 'failed'
            else:
                n.results[sid] = base
                n.fsck_units[sid] = 'activating'
                n.fsck_pending[sid] = run
                # the unit starts a new log
                n.fsck_own[sid] = []
        return shell._frame('fsck', [f'started {sid}', f"unit {n.fsck_units.get(sid, 'inactive')}"])
    run = n.fsck_pending.get(sid)
    if run is not None:
        if run['polls'] <= 0:
            _finish(c, n, sid)
        else:
            run['polls'] -= 1
    own = n.fsck_own.get(sid)
    told = [] if own is None else [f'ownerrs {len(own)}'] + [f'ownerr {ln}' for ln in own[:5]]
    return shell._frame('fsck', [f"unit {n.fsck_units.get(sid, 'inactive')}"] + _result_lines(n, sid) + told)


def _slots(shell, doc):
    c, n, node = shell.c, shell.n, shell.node
    c.calls.append((node, 'slots', dict(doc)))
    sid, w, want = doc['STOREID'], doc['WWID'], int(doc['SLOTS'])
    on = sorted(k for k, x in c.nodes.items() if sid in x.mounts)
    if on:
        return shell._frame('slots', [f"refused {sid} is mounted on {', '.join(on)}"], 'refused')
    if not n.online:
        return shell._frame('slots', [f"refused o2cb runs no cluster {doc['CLUSTER']} on this node"], 'refused')
    g = c.formatted.get(w)
    if not g or g['uuid'] != doc['UUID']:
        return shell._frame('slots', [f"refused {w} does not carry {doc['UUID']}"], 'refused')
    before = g['slots']
    lines = [f'before {before}']
    if before == want:
        return shell._frame('slots', lines + [f'slots {before}'])
    if before > want:
        return shell._frame('slots', lines + [f'refused {sid} has {before} node slots, more than {want}'], 'refused')
    why = shell._failed('slots')
    if why:
        return shell._frame('slots', lines + ['tunefs start', 'tunefs rc 1', f'log {why}', f'slots {before}',
                                              'failed tunefs.ocfs2 -N ended with exit 1'], 'failed')
    g['slots'] = want
    return shell._frame('slots', lines + ['tunefs start', 'tunefs rc 0', f'slots {want}'])


if 'fsck' not in FF.ANSWERS:
    FF.register_answer('fsck', _fsck)
if 'slots' not in FF.ANSWERS:
    FF.register_answer('slots', _slots)


def honour_holds(monkeypatch):
    """The mount of a datastore its conf holds offline fails, as ocfs2-mount exits 3."""
    plain = FF.FakeShell._mount

    def mount(self, doc):
        if doc['ACTION'] == 'mount' and doc['STOREID'] not in self.n.mounts and \
                _conf(self.n, doc['STOREID']).get('OFFLINE'):
            self.c.calls.append((self.node, f"mount:{doc['STOREID']}", 'held'))
            return self._frame('mount', [f"failed {doc['STOREID']} is offline: PegaProx brings it back"], 'failed')
        return plain(self, doc)
    monkeypatch.setattr(FF.FakeShell, '_mount', mount)


def hold(env, sid='ocfsdata', **over):
    """The conf of `sid` with an offline hold on every node, its unit disabled, not mounted, and
    the storage disabled: what a check that went on past its job leaves."""
    from pegaprox.core import ocfs2_state
    ds = next(s for s in ocfs2_state.list_domains(FF.CID)[0]['datastores'] if s['storeid'] == sid)
    h = dict({'reason': 'fsck', 'id': '0123456789abcdef', 'since': 1764500000, 'mode': 'check', 'node': 'node1',
              'remount': True, 'reenable': [sid]}, **over)
    conf, _line = F.datastore_files(N.CLUSTER, ds, offline=h)
    for node in env.c.nodes.values():
        node.install(F.manifest(conf)[0])
        node.mounts.pop(sid, None)
        node.units[f'pegaprox-ocfs2@{sid}.service'][0] = 'disabled'
    entry = next((e for e in env.pve.data['/storage'] if e['storage'] == sid), None)
    if entry is not None:
        entry['disable'] = 1
    return h


def result(oid='0123456789abcdef', rc=0, state='done', mode='check', node='node1', problems=0):
    """A result file as the fsck unit leaves it; problems None leaves out PROBLEMS and FIXED,
    as node scripts before bundle 6 did."""
    out = {'FORMAT': '1', 'STATE': state, 'OFFLINE_ID': oid, 'MODE': mode, 'NODE': node, 'START': '1764500100',
           'END': '1764500700', 'RC': str(rc), 'REASON': ''}
    if problems is not None and state == 'done':
        out.update(PROBLEMS=str(problems), FIXED=str(problems if mode == 'repair' else 0))
    return out


def guests(env, rows, stubborn=()):
    """rows {vmid: dict(node, type, status, name, lock, hastate, disk)}: guests with a disk on the
    datastore (disk: the config line, ocfsdata by default)."""
    listed = []
    for vmid, g in sorted(rows.items()):
        g = dict({'node': 'node2', 'type': 'qemu', 'status': 'stopped', 'name': f'g{vmid}'}, **g)
        rows[vmid] = g
        entry = {'vmid': vmid, 'node': g['node'], 'type': g['type'], 'name': g['name'], 'status': g['status']}
        for k in ('lock', 'hastate'):
            if g.get(k):
                entry[k] = g[k]
        listed.append(entry)
        base = f"/nodes/{g['node']}/{g['type']}/{vmid}"
        env.pve.data[f'{base}/config'] = {'scsi0': g.get('disk', f'ocfsdata:{vmid}/vm-{vmid}-disk-0.qcow2')}
        env.pve.data[f'{base}/snapshot'] = [{'name': 'current'}]
        env.pve.data[f'{base}/status/current'] = {'status': g['status']}
    env.pve.data['/cluster/resources?type=vm'] = listed
    plain = env.mgr._api_post.side_effect

    def post(url, **kw):
        path = url.split('/api2/json', 1)[1]
        m = re.match(r'^/nodes/([^/]+)/(qemu|lxc)/([0-9]+)/status/(shutdown|start|stop)$', path)
        if not m:
            return plain(url, **kw)
        env.pve.writes.append(('POST', path, dict(kw.get('data') or {})))
        env.c.calls.append(('pve', f'POST {path}', dict(kw.get('data') or {})))
        vmid, verb = int(m.group(3)), m.group(4)
        cur = env.pve.data[f'/nodes/{m.group(1)}/{m.group(2)}/{vmid}/status/current']
        if verb == 'shutdown' and vmid not in stubborn:
            cur['status'] = 'stopped'
        elif verb == 'start':
            cur['status'] = 'running'
        for e in env.pve.data['/cluster/resources?type=vm']:
            if e['vmid'] == vmid:
                e['status'] = cur['status']
        return types.SimpleNamespace(status_code=200, text='{"data": "UPID:node2:0001"}')
    env.mgr._api_post.side_effect = post
    return rows
