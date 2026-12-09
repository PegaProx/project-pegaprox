"""The grow step of the made-up cluster of _ocfs2_flows: what each node sees of the LUN of
'ocfsdata', and what a rescan, a map resize and tunefs.ocfs2 change of it.

state(c) holds, per cluster:

  lun        the size the array gives the LUN now (a rescan makes the paths see it)
  fs         the size of the filesystem (tunefs.ocfs2 sets it; N.SIZES[DATA] follows, so the
             superblock step and the probe read it too - patch that entry in the test)
  nodes      {node: {'map', 'name', 'paths' [{'dev', 'state', 'checker', 'bytes'}], 'ro',
                     'recovery', 'tunefs', 'kmsg', 'orphans', 'clock', 'df'}}; orphans are the times of
             the refused reads of a deleted inode the node logged
  tunefs_rc  an exit code tunefs.ocfs2 ends with instead of 0, clusters_left what it left
             (what df shows after it); clusters_read what debugfs.ocfs2 reads of the device
             right after it, when that is behind (after a cut and after a whole grow); dlmfs
             what became of the lock domain it left in dlmfs (none, removed or kept)
  order      the node of each resize, in the order they came

Every call is in c.calls as (node, 'grow:<action>', doc). The answer is the one the real
script gives: its action lines, then the facts.
"""
import _ocfs2_node as N
from _ocfs2_flows import EPOCH, register_answer

MIB = 1024 ** 2
FRIENDLY = 'mpatha'


def state(c):
    st = getattr(c, 'grow', None)
    if st is None:
        st = c.grow = {'lun': N.SIZES[N.DATA], 'fs': N.SIZES[N.DATA], 'tunefs_rc': None, 'clusters_left': None,
                       'order': [], 'nodes': {}}
        for name, node in c.nodes.items():
            a, b = N.PATHS[N.DATA]
            st['nodes'][name] = {
                'map': N.SIZES[N.DATA], 'name': N.DATA, 'ro': False, 'recovery': [], 'tunefs': False, 'kmsg': [],
                'orphans': [], 'clock': EPOCH + 60 * node.i, 'df': None,
                'paths': [{'dev': d, 'state': 'active', 'checker': 'ready', 'bytes': N.SIZES[N.DATA]} for d in (a, b)]}
    return st


def _facts(shell, g, st):
    n = shell.n
    w = N.DATA
    dm = N.dm_of(n.i, w)
    out = [f"clock {g['clock']}", f"map {g['name']} {dm} {g['map']}"]
    out += [f"path {p['dev']} {p['state']} {p['checker']} {p['bytes']}" for p in g['paths']]
    mounted = 'ocfsdata' in n.mounts
    if mounted:
        out += [f"mount {'ro' if g['ro'] else 'rw'} 252:{dm.split('-')[1]}", f'fs {N.DATA_UUID}',
                'recovery ' + (' '.join(map(str, g['recovery'])) if g['recovery'] else 'none'),
                f"df {g['df'] if g['df'] is not None else st['fs']} 14600372224"]
    else:
        out += ['mount none -', 'fs -', 'recovery unknown', 'df unknown']
    out.append(f"tunefsproc {'running' if g['tunefs'] else 'none'}")
    lines = [t for at, t in g['kmsg'] if at >= int(shell._since)]
    out.append(f'kmsg {len(lines)}')
    out.append(f"kmsgorphan {len([at for at in g['orphans'] if at >= int(shell._since)])}")
    out += [f'kmsgline {t}' for t in lines[:5]]
    out.append(f'kernel {N.KERNELS[n.i]}')
    return out


def _sound(g):
    return len(g['paths']) >= 2 and all(p['state'] == 'active' and p['checker'] == 'ready' for p in g['paths'])


def answer(shell, doc):
    c = shell.c
    st = state(c)
    g = st['nodes'][shell.node]
    action = doc['ACTION']
    c.calls.append((shell.node, f'grow:{action}', dict(doc)))
    shell._since = doc.get('SINCE', '0')
    why = shell._failed(f'grow:{action}')
    if why:
        return shell._frame('grow', [f'failed {why}'], 'failed')
    lines = []
    if action == 'rescan':
        odd = [p['dev'] for p in g['paths'] if not p['dev'].startswith('sd')]
        if odd:
            return shell._frame('grow', [f'refused the path {odd[0]} is no SCSI disk'], 'refused')
        for p in g['paths']:
            if p['state'] == 'active':
                p['bytes'] = st['lun']
            lines.append(f"rescanned {p['dev']} {p['bytes']}")
    elif action == 'resize':
        sizes = {p['bytes'] for p in g['paths']}
        if not _sound(g) or len(sizes) != 1 or next(iter(sizes)) <= g['map']:
            return shell._frame('grow', ['refused not every path is ready, or they do not agree'], 'refused')
        st['order'].append(shell.node)
        g['map'] = next(iter(sizes))
        lines.append(f"resized {g['map']}")
    elif action == 'tunefs':
        blocks = int(doc['BLOCKS'])
        if not _sound(g) or g['map'] < blocks * 4096 or 'ocfsdata' not in shell.n.mounts or g['ro'] or \
                doc['UUID'] != N.DATA_UUID or g['tunefs']:
            return shell._frame('grow', ['refused the map, its paths or the mount are not as asked'], 'refused')
        lines.append('tunefs start')
        if st['tunefs_rc']:
            left = st['clusters_left'] if st['clusters_left'] is not None else st['fs'] // MIB
            st['fs'] = left * MIB
            N.SIZES[N.DATA] = st['fs']
            read = st.get('clusters_read') if st.get('clusters_read') is not None else left
            lines += [f"tunefs rc {st['tunefs_rc']}", 'log tunefs.ocfs2: Online resize failed', f'clusters {read}']
            if st.get('dlmfs'):
                lines.append(f"dlmfs {st['dlmfs']}")
            lines.append(f"failed tunefs.ocfs2 ended with exit {st['tunefs_rc']}")
            return shell._frame('grow', lines, 'failed')
        st['fs'] = blocks * 4096
        N.SIZES[N.DATA] = st['fs']
        read = st.get('clusters_read') if st.get('clusters_read') is not None else st['fs'] // MIB
        lines += ['tunefs rc 0', f'clusters {read}']
    return shell._frame('grow', lines + _facts(shell, g, st))


register_answer('grow', answer)
