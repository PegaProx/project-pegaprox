"""The heartbeat regions on the made-up cluster of _ocfs2_flows: the region step as node
scripts of bundle 2 answer it, the SAN unit with data LUNs among the regions, LUNs that are
gone from a node, and a domain seeded with any region set.

The region step (fake): an addition checks each LUN's map and superblock, refuses while a
region cluster.conf keeps has no map on the node (o2cb.init online would stop the heartbeat),
appends the region to cluster.conf and, online, the running cluster takes it. A removal on a
node with a mount and 3 or fewer regions answers 'pinned' and refuses before it changes
anything, as o2cb does. Cluster.region_kept {(node, uuid)} has the kernel keep a region the
removal dropped (the step puts it back last and fails), Cluster.region_lost {(node, uuid)}
has an online lose a region it should keep. Node.gone holds the LUNs whose map the node lost:
the probe leaves them out of multipath and blockdev, and mounted.ocfs2 finds no device of them.
Node.unpathed holds the LUNs an array unmapped while the node kept the map: multipath lists it
with 0 active paths, mounted.ocfs2 finds nothing on it and its signature read hangs.

Importing this module swaps the fake's region answer and SAN check for these.

MK Dec 2026
"""
import re

import _ocfs2_flows as FL
import _ocfs2_node as N
from _ocfs2_pve import CID
from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_probe, ocfs2_state


def _region(shell, doc):
    c, n = shell.c, shell.n
    action = doc['ACTION']
    c.calls.append((shell.node, 'region', f"{action}:{doc.get('WWIDS') or doc.get('UUIDS')}"))
    why = shell._failed('region')
    if why:
        return shell._frame('region', [f'failed {why}'], 'failed')
    name, members, regions = n.conf()
    if name != doc['CLUSTER']:
        return shell._frame('region', [f"refused /etc/ocfs2/cluster.conf does not describe {doc['CLUSTER']}"],
                            'refused')
    live = doc['ONLINE'] == '1' and n.online
    gone = getattr(n, 'gone', set())
    lines = []
    before = list(regions)

    def missing(keep):
        return [u for u in keep if (c.wwid_of(u) or '') in gone]
    if action == 'add':
        wwids = doc['WWIDS'].split(',')
        for w in wwids:
            g = c.formatted.get(w)
            if w in gone:
                return shell._frame('region', [f'refused {w} has no multipath map on this node'], 'refused')
            if not g or g['cluster'] != name or not g.get('global', True):
                return shell._frame('region', [f'refused {w} is no global heartbeat region of {name}'], 'refused')
        if live and missing(regions):
            return shell._frame('region', [f"refused region(s) {' '.join(missing(regions))} of cluster.conf have no "
                                           f"device on this node: an online would stop every heartbeat here"],
                                'refused')
        for w in wwids:
            u = c.formatted[w]['uuid']
            lines.append(f"region {w} {u} {'present' if u in regions else 'added'}")
            if u not in regions:
                regions.append(u)
        if doc.get('MODE_GLOBAL') == '1':
            lines.append('mode global')
    else:
        uuids = doc['UUIDS'].split(',')
        if live:
            for u in uuids:
                if u in regions and n.mounts and len(regions) <= 3:
                    return shell._frame('region', [f'pinned {u}', f'refused o2cb holds region {u}: this node has a '
                                                                   f'mount and 3 or fewer regions'], 'refused')
            if missing([u for u in regions if u not in uuids]):
                return shell._frame('region', ['refused a region of cluster.conf has no device on this node'],
                                    'refused')
        said = {}
        for u in uuids:
            said[u] = 'removed' if u in regions else 'absent'
            if u in regions:
                regions.remove(u)
        kept = [u for u in uuids if live and (shell.node, u) in c.region_kept and said[u] == 'removed']
        for u in kept:
            regions.append(u)
            said[u] = 'kept'
        lines = []
    n.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, regions)
    lost = [u for u in before if live and (shell.node, u) in c.region_lost and u in regions]
    if doc['ONLINE'] == '0':
        lines.append('online skipped')
    elif not n.online:
        lines.append('online offline')
    else:
        lines.append('online done')
    lines += [f'lost {u}' for u in lost]
    if action == 'remove':
        lines += [f'region {u} {said[u]}' for u in uuids]
    if n.online:
        for k, u in enumerate(regions):
            w = c.wwid_of(u)
            dev = N.dm_of(n.i, w) if w and w not in gone else '-'
            lines.append(f"cfg {u} {dev} {4221 + k if u not in lost else '-'}")
    lines += [f'confregion {u}' for u in regions]
    lines.append(f'conf {FL.sha(n.files[F.CLUSTER_CONF])}')
    if c.region_edit:
        lines = c.region_edit(lines)
    if lost:
        return shell._frame('region', lines + [f"failed o2cb stopped region(s) {' '.join(lost)}"], 'failed')
    if action == 'remove' and kept:
        return shell._frame('region', lines + [f"failed the kernel kept region(s) {' '.join(kept)}"], 'failed')
    return shell._frame('region', lines)


def _san(self):
    """packaging/ocfs2/ocfs2-san as bundle 2 stops: no domain.conf, a region LUN that is gone,
    or one that carries no global heartbeat of the cluster; in FORMAT 2 only the LUNs whose
    region cluster.conf names count."""
    text = self.n.files.get(F.DOMAIN_CONF)
    if text is None:
        return 'domain.conf is missing'
    conf = dict(ln.split('=', 1) for ln in text.splitlines() if re.match(r'^[A-Z][A-Z0-9_]*=', ln))
    wwids = conf.get('HB_WWIDS', '').split(',')
    if conf.get('FORMAT') == '2':
        _name, _m, regions = self.n.conf()
        uuids = conf.get('REGION_UUIDS', '').split(',')
        wwids = [w for w, u in zip(wwids, uuids) if u in regions]
    for w in wwids:
        g = self.c.formatted.get(w)
        if w in getattr(self.n, 'gone', ()):
            return f'region LUN {w} did not turn up'
        if not g or g['cluster'] != conf.get('CLUSTER') or not g.get('global', True):
            return f"region LUN {w} is no global heartbeat region of {conf.get('CLUSTER')}"
    return None


_run = FL.FakeShell.run


def _unpathed(out, n, bare):
    """The probe answer of node n whose maps of `bare` lost every path."""
    dms = {N.dm_of(n.i, w) for w in bare}
    devs = {f'/dev/mapper/{w}' for w in bare} | {f'/dev/{p}' for w in bare for p in N.PATHS.get(w, ())}
    keep, sec, blk, dm = [], None, None, None
    for ln in out.split('\n'):
        if ln.startswith('~~s '):
            sec, blk, dm = ln[4:], None, None
        body = ln[1:] if ln.startswith('|') else None
        if body is None:
            keep.append(ln)
            continue
        toks = body.split(' ')
        if sec == 'multipath' and body.startswith('#'):
            blk = body
        elif sec == 'multipath' and blk == '#maps' and len(toks) == 4 and toks[1] in bare:
            ln = '|' + ' '.join(toks[:3] + ['0'])
        elif sec == 'multipath' and blk == '#paths' and len(toks) > 3 and toks[0] in bare:
            ln = '|' + ' '.join(toks[:2] + ['failed', 'faulty'] + toks[4:])
        elif sec == 'ocfs2_devs' and set(body.split()) & devs:
            continue
        elif sec == 'signatures' and body.startswith('dev '):
            dm = body[4:]
            if dm in dms:
                keep += [ln, '|wipefs hanging', '|blkid hanging']
                continue
        elif sec == 'signatures' and dm in dms and body.startswith(('wipefs ', 'blkid ')):
            continue
        keep.append(ln)
    return '\n'.join(keep)


def _probe_run(self, script, data=None, timeout=None, limit=None):
    rc, out, err = _run(self, script, data=data, timeout=timeout, limit=limit)
    bare = getattr(self.n, 'unpathed', set())
    if bare and script in (ocfs2_probe.HEALTH_SCRIPT, ocfs2_probe.FULL_SCRIPT):
        out = _unpathed(out, self.n, bare)
    gone = getattr(self.n, 'gone', set())
    if gone and script in (ocfs2_probe.HEALTH_SCRIPT, ocfs2_probe.FULL_SCRIPT):
        dms = {N.dm_of(self.n.i, w) for w in gone}
        devs = {f'/dev/mapper/{w}' for w in gone} | {f'/dev/{p}' for w in gone for p in N.PATHS.get(w, ())}
        keep, sec = [], None
        for ln in out.split('\n'):
            if ln.startswith('~~s '):
                sec = ln[4:]
            body = ln[1:] if ln.startswith('|') else None
            if body is not None and sec in ('multipath', 'mp_extra', 'blockdev'):
                toks = body.split(' ')
                if any(t in gone or t in dms for t in toks[:3]):
                    continue
            if body is not None and sec == 'ocfs2_devs' and set(body.split()) & devs:
                continue
            keep.append(ln)
        out = '\n'.join(keep)
    return rc, out, err


if 'region' not in FL.ANSWERS:
    # the bundle 1 answer the shared fake has is gone with the step it answered
    del FL.FakeShell._region
    FL.register_answer('region', _region)
    FL.FakeShell._san = _san
    FL.FakeShell.run = _probe_run
    FL.Cluster.region_kept = frozenset()
    FL.Cluster.region_lost = frozenset()


TARGETS = [f'{N.TARGET}@{N.PORTALS[0]}:3260', f'{N.TARGET}@{N.PORTALS[1]}:3260']
ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in N.NODES.items()]
# the LUNs a seeded domain may use as datastores: DATA and FREE are 100 GiB, the 1 GiB ones do
# as datastores here because nothing is planned onto them
STORE_IDS = {N.DATA: 'ocfsdata', N.FREE: 'ocfsfree', N.HB[0]: 'ocfsone', N.HB[1]: 'ocfstwo', N.HB[2]: 'ocfsthree'}
UUIDS = {N.DATA: N.DATA_UUID, N.FREE: 'D0000000000000000000000000000003', N.HB[0]: N.REGIONS[0],
         N.HB[1]: N.REGIONS[1], N.HB[2]: N.REGIONS[2]}


def seed(c, *, regions, stores=(N.DATA,), heartbeat=(), arrays=None, mounted=True, db=True, target=4, kept=None):
    """A domain on the nodes of `c` (and in the database with db): `stores` the datastore LUNs,
    `heartbeat` the heartbeat LUNs, `regions` the region LUNs in o2cb's order (each one of
    them), every datastore mounted on every node with mounted. arrays {wwid: name} are an
    admin's names; kept {wwid: former storeid} makes a heartbeat LUN a kept one."""
    arrays = arrays or {}
    kept = kept or {}
    for w in list(stores) + list(heartbeat):
        hb = w in heartbeat
        label = f'{N.CLUSTER}-hb{list(heartbeat).index(w) + 1}' if hb and w not in kept else STORE_IDS[w]
        c.formatted[w] = {'uuid': UUIDS[w], 'label': label, 'cluster': N.CLUSTER,
                          'kind': 'heartbeat' if hb and w not in kept else 'data',
                          'slots': 0 if hb and w not in kept else 8,
                          'features': FL.MKFS_FEATURES}
    if db:
        _db(regions, stores, heartbeat, arrays, target, kept)
        d = ocfs2_state.list_domains(CID)[0]
    else:
        d = {'name': N.CLUSTER, 'threshold': 61, 'nodes': ROWS,
             'regions': [{'wwid': w, 'uuid': UUIDS[w], 'position': k} for k, w in enumerate(regions, 1)],
             'ha_maintenance': True, 'held': ['ocfs2-tools']}
    files = F.bundle_files()
    files.update(F.domain_files(d, TARGETS, held=['ocfs2-tools'], fmt=2))
    for node in c.nodes.values():
        node.install(F.manifest(files)[0])
        node.units.update({'pegaprox-ocfs2-san.service': ['enabled', 'active'],
                           'pegaprox-ocfs2-gate.service': ['enabled', 'inactive'],
                           'pegaprox-ocfs2-retry.timer': ['enabled', 'active'],
                           'o2cb.service': ['enabled', 'active'], 'ocfs2.service': ['masked', 'inactive']})
        node.online = True
        node.held = {'ocfs2-tools'}
        node.kernel, node.kept = dict(FL.KERNEL_OCFS2), dict(FL.KERNEL_OWN)
        for w in stores:
            sid = STORE_IDS[w]
            conf, line = F.datastore_files(N.CLUSTER, {'storeid': sid, 'wwid': w, 'fs_uuid': UUIDS[w],
                                                      'size_bytes': N.SIZES[w], 'localalloc_mb': 4096})
            node.install(F.manifest(conf, fstab_set={sid: line})[0])
            node.units[f'pegaprox-ocfs2@{sid}.service'] = ['enabled', 'active']
            if mounted:
                node.mounts[sid] = w
    return d


def _db(regions, stores, heartbeat, arrays, target, kept):
    def lun(w):
        e = {'wwid': w, 'uuid': UUIDS[w], 'role': 'datastore' if w in stores else 'heartbeat'}
        if w in heartbeat:
            e['origin'] = 'kept' if w in kept else 'formatted'
            if w in kept:
                e['former_storeid'] = kept[w]
        if w in arrays and w in heartbeat:
            e.update(array_key=arrays[w], array_source='admin')
        return e

    def store(w):
        out = {'storeid': STORE_IDS[w], 'wwid': w, 'fs_uuid': UUIDS[w], 'slots': 8, 'cluster_size': 1048576,
               'size_bytes': N.SIZES[w], 'localalloc_mb': 4096, 'snapshot_mode': 'internal'}
        if w in arrays:
            out.update(array_key=arrays[w], array_source='admin')
        return out
    first = stores[0] if stores else None
    head = []
    for w in regions:
        if w == first or w in heartbeat:
            head.append(w)
        else:
            break
    if not head:
        raise ValueError('the first region is the first datastore or a heartbeat LUN')
    ocfs2_state.insert_domain(CID, N.CLUSTER, threshold=61, display_name='san one', nodes=ROWS,
                              luns=[lun(w) for w in head], datastore=store(first) if first else None,
                              targets=TARGETS, held=['ocfs2-tools'], region_target=target)
    for w in stores[1:]:
        kw = store(w)
        ocfs2_state.insert_datastore(N.CLUSTER, **kw)
    for w in regions[len(head):]:
        ocfs2_state.add_regions(N.CLUSTER, CID, [lun(w)])


def create_params(hb=(), **over):
    """The params of a domain plan with DATA as its first datastore."""
    out = {'nodes': list(FL.NODES), 'hb': list(hb), 'arrays': [''] * len(hb), 'name': 'san one',
           'packages': False, 'aio_autofix': True, 'ha_maintenance': True, 'wwid': N.DATA, 'storeid': 'ocfsdata',
           'slots': 0, 'snapshot_mode': 'internal', 'preallocation': 'metadata', 'guest_trim': False,
           'space_reclaim': 'daily', 'array': '', 'region_target': 4, 'primary_array': '', 'placement_ack': False,
           'single_region_ack': False}
    out.update(over)
    return out


def node_regions(c, node):
    return c.nodes[node].conf()[2]


def online_regions(on=True):
    ocfs2_state.save_switch('ocfs2_online_regions', on)
