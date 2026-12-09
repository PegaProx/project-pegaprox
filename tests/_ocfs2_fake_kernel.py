"""o2hb on each fake node of _ocfs2_flows: the number of each region it runs, its failed bits,
the regions whose LUN fails every heartbeat (failing), and the nodes a failed region keeps
live after they went down (held).

A new region takes the lowest free number and clears that bit once it writes, unless its LUN
fails; a removed one frees its number and keeps its bit. A failed region reads no slot any
more: a node that was live in it stays live there, and in the node's live map, for as long as
the region runs; o2net has no connection to it. env() puts it under the probe and the verify
step of a fake cluster.

MK Dec 2026
"""
import _ocfs2_flows as FLW
import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import WITH_DATASTORE, make_env

FREE_STORAGE = {'storage': 'ocfsfree', 'type': 'dir', 'path': '/mnt/pve/ocfsfree', 'content': 'images', 'shared': 1,
                'is_mountpoint': 'yes'}


class Kernel:
    def __init__(self, c):
        self.c = c
        self.nums = {n: {} for n in c.nodes}
        self.failed = {n: set() for n in c.nodes}
        self.failing = set()
        self.held = {}               # o2cb number -> {region UUID} that still count it live
        self.elapsed = {}            # (node, region UUID) -> ms since its last heartbeat write

    def sync(self, n):
        node = self.c.nodes[n]
        regions = node.conf()[2] if node.online else []
        nums = self.nums[n]
        for u in [u for u in nums if u not in regions]:
            del nums[u]
        for u in regions:
            if u not in nums:
                nums[u] = min(set(range(32)) - set(nums.values()))
                if u not in self.failing:
                    self.failed[n].discard(nums[u])
            if u in self.failing:
                self.failed[n].add(nums[u])
        return nums

    def peers(self, n, u=None):
        """The nodes node n counts live (in region u): the running ones and those a failing
        region it runs still holds."""
        nums = self.sync(n)
        out = set(self.c.live_numbers(N.CLUSTER))
        for k, us in self.held.items():
            if any(x in nums and x in self.failing and (u is None or x == u) for x in us):
                out.add(k)
        return sorted(out)

    def o2hb(self, n):
        nums = self.sync(n)
        run = ' '.join(str(k) for k in sorted(nums.values()))
        own = N.NODES[n][1]
        return (['debugfs 1', 'o2hb 1', f'live_regions = {run} ', f'quorum_regions = {run} ',
                 f"failed_regions = {' '.join(map(str, sorted(self.failed[n])))} ",
                 f"livenodes = {' '.join(map(str, self.peers(n)))} ",
                 f"connected = {' '.join(str(x) for x in self.c.live_numbers(N.CLUSTER) if x != own)} "]
                + [f"hbregion {u} {k} {self.elapsed.get((n, u), 1004)} 0 = {' '.join(map(str, self.peers(n, u)))} "
                   for u, k in sorted(nums.items(), key=lambda x: x[1])])

    def verify(self, n):
        def edit(lines):
            if 'hb unknown' in lines:
                return lines
            nums = self.sync(n)
            run = ' '.join(str(k) for k in sorted(nums.values()))
            out = []
            for ln in lines:
                if ln.startswith(('hb live_regions', 'hb quorum_regions')):
                    ln = f"{ln.split(' ')[0]} {ln.split(' ')[1]} {run}".rstrip()
                elif ln.startswith('hb failed_regions'):
                    ln = f"hb failed_regions {' '.join(map(str, sorted(self.failed[n])))}".rstrip()
                elif ln.startswith('hb livenodes'):
                    ln = f"hb livenodes {' '.join(map(str, self.peers(n)))}".rstrip()
                elif ln.startswith('hbregion '):
                    u = ln.split(' ')[1]
                    ln = f"hbregion {u} {' '.join(map(str, self.peers(n, u)))}".rstrip()
                elif ln.startswith('hbinfo '):
                    u = ln.split(' ')[1]
                    ln = f'hbinfo {u} {nums[u]} 0 1004'
                out.append(ln)
            return out
        return edit

    def boot(self, n):
        """Node n starts o2cb afresh: every region number goes, the regions come up in the order
        of its cluster.conf and take 0, 1, 2 ... A reboot clears the failed bits too."""
        self.nums[n] = {}
        self.failed[n] = set()
        return self.sync(n)


def env(monkeypatch):
    """A fake cluster with the kernel above under its probe and verify step (e.k), the online
    region switch on, and ocfsfree a Proxmox VE storage as well."""
    e = make_env(monkeypatch, storages=WITH_DATASTORE)
    e.pve.data['/storage'].append(dict(FREE_STORAGE))
    FR.online_regions()
    e.k = Kernel(e.c)
    real = N.bodies
    names = {i: n for n, i in FLW.IDX.items()}

    def bodies(i, **kw):
        o = kw.get('override')
        if o and 'o2hb' in o and e.c.nodes[names[i]].online:
            o['o2hb'] = e.k.o2hb(names[i])
        if o and o.get('hb_labels'):
            o['hb_labels'] = _lagging(o['hb_labels'], e.k.failing)
        return real(i, **kw)
    monkeypatch.setattr(N, 'bodies', bodies)
    for n in e.c.nodes:
        e.c.verify_edit[n] = e.k.verify(n)
    return e


def _lagging(lines, failing):
    """The label lines of a node: a failing region's writes lag, so its device is not read."""
    out, skip = [], False
    for ln in lines:
        if ln.startswith(('region ', 'skip ')):
            u = ln.split(' ')[1]
            skip = ln.startswith('region ') and u in failing
            out.append(f'skip {u}' if skip else ln)
        elif not skip:
            out.append(ln)
    return out


def fail(e, wwid):
    e.k.failing.add(FR.UUIDS[wwid])
    for n in e.c.nodes:
        e.k.sync(n)
