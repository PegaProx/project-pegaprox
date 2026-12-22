"""A made-up cluster of three nodes that the OCFS2 jobs can change, end to end and without a network.

Nodes keep what the node installer wrote, their units, whether o2cb runs, what is mounted,
the unit states units-keep noted and the installer's copy of /etc/fstab (fstab_orig, the
admin's own lines of the file at the first PegaProx entry; fstab_lines are those lines
now); the LUNs (those of _ocfs2_node) keep what was formatted on them. FakeShell answers the
probe from that state in the formats of _ocfs2_node, runs the installer manifest and every
step document the way the shipped scripts answer them, and writes down each call. A test
fails a step on a node with fail[(node, key)] = 'why' (every call) or ['why'] (the first call
only), key as calls lists it:

  install, mkfs, superblock, region, units:<action>, mount:<storeid>, unmount:<storeid>,
  barrier:<storeid> (the remount that switches its write barriers; a why that starts with
  'still runs' answers as a remount that outlived the step), probe, verify, apt:<action>, login

answer_lost holds (node, key) of a call the node carries out and whose answer gets lost on the
way back (exit 124, nothing read), once each.

With retry_fires the retry timer of a node runs right after every unmount, as it may on a
real one, and mounts again unless the node holds the maintenance marker. FakePve is the PVE API of the cluster with the storage list and the firewall
IPSets and rules as state; fail_writes holds (method, path) that answer 500, a rule delete
with a digest the rule list no longer has is refused as Proxmox VE refuses it, and
before_write(method, path) lets a test change the state between a read and a write.

A step this fake does not answer itself gets its answer from register_answer(step, fn): a
fake module of its own (tests/_ocfs2_fake_<topic>.py) registers fn(shell, doc) once, shell
being the FakeShell (shell.n its Node, shell.c the Cluster, shell._frame to answer) and doc
the step's document as a dict.
"""
import base64
import hashlib
import re
import types

import _ocfs2_node as N
from _ocfs2_pve import CID, Pve
from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_probe, ocfs2_state, ocfs2_steps

NODES = ('node1', 'node2', 'node3')
IDX = {n: i for i, n in enumerate(NODES, 1)}
PKG_VERSION = '1.8.8-3'
DEPENDS = [('ocfs2-tools', 'libc6', 'installed'), ('ocfs2-tools', 'libglib2.0-0t64', 'installed'),
           ('ocfs2-tools', 'debconf', 'installed')]
UNITS_BASE = {'o2cb.service': ['disabled', 'inactive'], 'ocfs2.service': ['enabled', 'inactive']}
O2CB_PACKAGE_DEFAULT = '# from the package\nO2CB_ENABLED=false\nO2CB_BOOTCLUSTER=ocfs2\n'
KERNEL_OWN = {'panic_on_oops': 0, 'panic': 0}
KERNEL_OCFS2 = {'panic_on_oops': 1, 'panic': 30}
# the three heartbeat LUNs as d['regions'] holds them
REGION_ROWS = [{'wwid': w, 'uuid': r, 'role': 'heartbeat', 'position': i} for i, (w, r) in
               enumerate(zip(N.HB, N.REGIONS), 1)]
# what mkfs.ocfs2 -T vmstore sets, as the superblock step names it
MKFS_FEATURES = ('sparse extended-slotmap inline-data xattr indexed-dirs refcount discontig-bg clusterinfo '
                 'append-dio unwritten')
EPOCH = 1764590400
# step -> fn(shell, doc): the answers later fake modules bring
ANSWERS = {}


def register_answer(step, fn):
    """FakeShell answers `step` with fn(shell, doc) from now on. A step the fake answers
    itself, or one another fake registered, is refused: two fakes never answer one step."""
    if step not in ocfs2_steps.SCRIPTS:
        raise ValueError(f'{step!r} is no step of ocfs2_steps')
    if callable(getattr(FakeShell, f'_{step}', None)) or step in ANSWERS:
        raise ValueError(f'the step {step} has its answer already')
    ANSWERS[step] = fn


def sha(text):
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def parse_conf(text):
    """(name, [{'node', 'number', 'ip'}], [regions]) of a cluster.conf as cluster_conf writes it."""
    name, nodes, regions, cur = None, [], [], None
    for line in text.splitlines():
        if line.endswith(':'):
            cur = {'kind': line[:-1]}
            if cur['kind'] == 'node':
                nodes.append(cur)
            continue
        k, _sep, v = line.strip().partition(' = ')
        if cur is None:
            continue
        if cur['kind'] == 'cluster' and k == 'name':
            name = v
        elif cur['kind'] == 'heartbeat' and k == 'region':
            regions.append(v)
        elif cur['kind'] == 'node':
            cur[k] = v
    return name, [{'node': n['name'], 'number': int(n['number']), 'ip': n['ip_address']} for n in nodes], regions


class Node:
    def __init__(self, name, cluster):
        self.name, self.i, self.cluster = name, IDX[name], cluster
        self.files = {F.O2CB_DEFAULTS: O2CB_PACKAGE_DEFAULT}
        self.ledger, self.orig = set(), {}
        self.fstab = {}
        self.units = {u: list(v) for u, v in UNITS_BASE.items()}
        self.online = False
        self.mounts = {}               # storeid -> wwid
        self.barriers = {}             # storeid -> whether its mount here runs with barrier=1
        self.write_cache = 'write through'  # what the maps of the LUNs report
        self.held, self.held_aside = set(), False
        # what an older PegaProx's stop left in /run, for a node that still has it
        self.held_aside_text = '[Unit]\n'
        self.packages = {'ocfs2-tools': PKG_VERSION}
        self.busy = set()
        self.section_rc = {}           # probe section -> exit code it ends with
        self.kernel = dict(KERNEL_OWN)  # panic_on_oops and panic as the kernel runs them
        self.kept = None               # what the sysctl action kept of them
        self.units_kept = None         # {'o2cb': unit file state, 'ocfs2': masked|unmasked} of units-keep
        self.fstab_lines = ['/dev/pve/root / ext4 errors=remount-ro 0 1']
        self.fstab_orig = None
        self.maint_marker = None       # the time leave-hold wrote, None without the marker
        self.kernel_threshold = None   # the threshold o2cb took when it came up, where not what the files say
        self.ha_marker = False         # the gate asked HA for maintenance of this node
        self.fsck_units = {}           # storeid -> active state of its pegaprox-ocfs2-fsck@ unit
        self.results = {}              # storeid -> {KEY: value} of its last fsck run here
        self.fsck_own = {}             # storeid -> the errors fsck.ocfs2 printed of its own in that run's log
        self.trim_states = {}          # storeid -> what its last daily trim here kept
        self.san_runs = 0              # how often the SAN unit ran its script, not a start of an active one
        self.san_pair = None           # (domain.conf, cluster.conf) its last run checked

    # --- what the node runs -----------------------------------------------------------------

    def conf(self):
        text = self.files.get(F.CLUSTER_CONF)
        return parse_conf(text) if text else (None, [], [])

    def threshold(self):
        m = re.search(r'^O2CB_HEARTBEAT_THRESHOLD=([0-9]+)$', self.files.get(F.O2CB_DEFAULTS, ''), re.M)
        return int(m.group(1)) if m else None

    def configfs_text(self):
        name, nodes, regions = self.conf()
        return F.configfs_text(name, self.kernel_threshold or self.threshold(), nodes, regions)

    def fstab_barrier(self, sid):
        """Whether the fstab line of `sid` here has barrier=1, which a mount takes."""
        fields = self.fstab.get(sid, '').split(' ')
        return len(fields) > 3 and 'barrier=1' in fields[3].split(',')

    def unit_known(self, unit):
        if unit in UNITS_BASE:
            return True
        if unit.startswith('pegaprox-ocfs2@'):
            return '/etc/systemd/system/pegaprox-ocfs2@.service' in self.files
        return f'/etc/systemd/system/{unit}' in self.files

    # --- the probe --------------------------------------------------------------------------

    def bodies(self, full):
        c = self.cluster
        name, members, regions = self.conf()
        o = {}
        text = self.files.get(F.CLUSTER_CONF)
        o['cluster_conf'] = [f'present {sha(text)}'] + text.rstrip('\n').split('\n') if text else ['absent']
        dflt = self.files.get(F.O2CB_DEFAULTS)
        o['o2cb_conf'] = (['default 1'] + [f'kv {ln}' for ln in dflt.splitlines() if ln.startswith('O2CB_')]
                          if dflt is not None else ['default 0']) + ['sysconfig 0']
        cf = ['configfs 1']
        if self.online:
            cf += [f'cluster {name}', f'attr {name} fence_method reset', f'attr {name} idle_timeout_ms 60000',
                   f'attr {name} keepalive_delay_ms 2000', f'attr {name} reconnect_delay_ms 2000',
                   f'attr {name} hb_mode global', f'attr {name} hb_dead_threshold {self.threshold()}']
            for m in members:
                cf.append(f"node {name} {m['node']} {m['number']} {m['ip']} 7777 {1 if m['node'] == self.name else 0}")
            for k, r in enumerate(regions):
                w = c.wwid_of(r)
                cf.append(f'region {name} {r} {N.dm_of(self.i, w) if w else "-"} 255 {4221 + k} 2184 512')
        o['configfs'] = cf
        if self.online:
            live = ' '.join(str(k) for k in range(len(regions)))
            nums = ' '.join(str(n) for n in c.live_numbers(name))
            o['o2hb'] = ['debugfs 1', 'o2hb 1', f'live_regions = {live} ', f'quorum_regions = {live} ',
                         'failed_regions = ', f'livenodes = {nums} '] + \
                [f'hbregion {r} {k} 1004 0 = {nums} ' for k, r in enumerate(regions)]
        else:
            o['o2hb'] = ['debugfs 1', 'o2hb 0']
        units = []
        for u in ocfs2_probe.UNITS:
            st = self.units.get(u)
            if st is None and u == 'fstrim.timer':
                st = ['enabled', 'active']
            units.append(f'unit {u} {st[0]} {st[1]}' if st else f'unit {u} - -')
        for sid in sorted(c.storeids()):
            unit = f'pegaprox-ocfs2@{sid}.service'
            st = self.units.get(unit)
            if st:
                units.append(f"inst {unit} loaded {'active' if sid in self.mounts else 'inactive'} exited {st[0]}")
        units += [f'fsckinst pegaprox-ocfs2-fsck@{sid}.service loaded {act} '
                  f"{'running' if act == 'active' else 'dead'}" for sid, act in sorted(self.fsck_units.items())]
        units += ['fsckinst_rc 0', f"hold {self.maint_marker or '-'}"]
        units += ['inst_rc 0', f"dropin o2cb {int('/etc/systemd/system/o2cb.service.d/50-pegaprox.conf' in self.files)}",
                  f"dropin ocfs2 {int('/etc/systemd/system/ocfs2.service.d/50-pegaprox.conf' in self.files)}",
                  'sysctl panic_on_oops 1', 'sysctl panic 30', 'fstrim_last Sat 2026-11-28 15:42:35 CET']
        o['units'] = units
        mounts, fs = [], ['debugfs 1', 'ocfs2 1']
        for sid, w in sorted(self.mounts.items()):
            dmn = N.dm_of(self.i, w).split('-')[1]
            uuid = c.formatted[w]['uuid']
            opts = N.DATA_OPTS + (',barrier=1' if self.barriers.get(sid) else '')
            mounts += [f'mount /mnt/pve/{sid} /dev/mapper/{w} 252:{dmn} {opts}', 'check | directory',
                       'check |    1B-blocks        Used       Avail', 'check | 107374182400 14600372224 92773810176',
                       'check | ', 'check rc 0']
            text_ = N.fs_state_text(self.i).replace(N.DATA_UUID, uuid).replace(
                f"252,{N.dm_of(self.i, N.DATA).split('-')[1]}", f'252,{dmn}')
            fs += [f'fs {uuid}'] + ['= ' + ln.strip() for ln in text_.splitlines()
                                    if re.match(r'^ *(Device|Volume|Sizes|Cluster|Recovery|Journal|Stats|LocalAlloc|Mount) =>', ln)]
        o['mounts'] = mounts + [f'mounts {len(self.mounts)}']
        o['fs_state'] = fs
        pp = [f for f in sorted(self.files) if f.startswith(F.CONF_DIR + '/')]
        o['pp_conf'] = ['dir 1' if pp else 'dir 0']
        for f in pp:
            o['pp_conf'].append(f'file {f.rsplit("/", 1)[1]}')
            o['pp_conf'] += [f'kv {ln}' for ln in self.files[f].splitlines() if re.match(r'^[A-Z][A-Z0-9_]*=', ln)]
        for sid, kv in sorted(self.results.items()):
            o['pp_conf'] += [f'result {sid}'] + [f'kv {k}={v}' for k, v in kv.items()]
            if sid in self.fsck_own:
                o['pp_conf'].append(f'ownerr {sid} {len(self.fsck_own[sid])}')
        base = N.bodies(self.i, mounted=False, pkgs={p: None for p in c.missing.get(self.name, ())}, pve=c.pve.get(self.name),
                        write_cache=self.write_cache)
        bd = [ln for ln in base['blockdev'] if ln != 'done' and not ln.startswith('mnt 0:25')]
        bd += [f"mnt 252:{N.dm_of(self.i, w).split('-')[1]}" for w in self.mounts.values()] + ['done']
        o['blockdev'] = bd
        sig = []
        for w in N.LUNS:
            dm = N.dm_of(self.i, w)
            sig.append(f'dev {dm}')
            got = c.formatted.get(w)
            if got:
                sig += ['wipefs | DEVICE OFFSET TYPE  UUID                                 LABEL',
                        f"wipefs | {dm}  0x2000 ocfs2 {N.dashed(got['uuid'])} {got['label']}", 'wipefs | ', 'wipefs rc 0',
                        f'blkid | DEVNAME=/dev/{dm}', f"blkid | UUID={N.dashed(got['uuid'])}", 'blkid | TYPE=ocfs2',
                        'blkid | ', 'blkid rc 0']
            elif w == N.THICK:
                sig += base['signatures'][base['signatures'].index(f'dev {dm}') + 1:
                                          base['signatures'].index(f'dev {dm}') + 12]
            else:
                sig += ['wipefs | ', 'wipefs rc 0', 'blkid | ', 'blkid rc 2']
        o['signatures'] = sig + ['done']
        rows = []
        for w, got in sorted(c.formatted.items()):
            for pth in N.PATHS[w]:
                rows.append((f'/dev/{pth}', got))
            rows.append((f'/dev/mapper/{w}', got))
        width = max(len(f'/dev/mapper/{N.DATA}'), 6) + 2
        scan = [f"{'Device':<{width}}{'Stack':<7}{'Cluster':<14}{'F':<3}{'UUID':<34}Label"]
        scan += [f"{d:<{width}}{'o2cb':<7}{g['cluster']:<14}{'G':<3}{g['uuid']:<34}{g['label']}" for d, g in rows]
        o['ocfs2_devs'] = [f'scan | {ln}' for ln in scan] + ['scan | ', 'scan rc 0']
        # the label of each region it runs, read from its device; none from a LUN the node lost
        lost = set(getattr(self, 'gone', ())) | set(getattr(self, 'unpathed', ()))
        o['hb_labels'] = []
        for r in (regions if self.online else []):
            w = c.wwid_of(r)
            if not w or w in lost:
                o['hb_labels'].append(f'skip {r}')
                continue
            dm = N.dm_of(self.i, w)
            o['hb_labels'] += [f'region {r} {dm}'] + \
                [f'scan | {ln}' for ln in N.mounted_ocfs2_one(f'/dev/{dm}', r, c.formatted[w]['label'],
                                                              c.formatted[w]['cluster'])] + ['scan rc 0']
        o['net'] = [ln.replace('listen7777 1', f'listen7777 {1 if self.online else 0}') for ln in base['net']]
        o['images'] = [x for sid in sorted(self.mounts) for x in (f'mount /mnt/pve/{sid}', 'img rc 0')] + \
            [f'walked {len(self.mounts)}']
        b = N.bodies(self.i, pkgs={p: None for p in c.missing.get(self.name, ())}, pve=c.pve.get(self.name),
                     override=o)
        return N.frame(b, full=full, rc=dict(self.section_rc))

    # --- the installer ----------------------------------------------------------------------

    def install(self, text):
        lines = text.rstrip('\n').split('\n')
        assert lines[0] == 'pegaprox-ocfs2-manifest 1' and lines[1] in ('mode apply', 'mode check')
        assert lines[-1] == f'end {len(lines) - 3}'
        out, changed = ['~~pp-ocfs2-install 1'], 0
        for rec in lines[2:-1]:
            kind, _, rest = rec.partition(' ')
            if kind == 'file':
                path, mode, digest, b64 = rest.split(' ')
                assert F.mode_of(path) == int(mode, 8), path
                data = base64.b64decode(b64).decode()
                assert sha(data) == digest
                if self.files.get(path) == data and path in self.ledger:
                    out.append(f'unchanged {path}')
                    continue
                if path in self.files and path not in self.ledger and path not in self.orig:
                    self.orig[path] = self.files[path]
                self.files[path] = data
                self.ledger.add(path)
                out.append(f'written {path}')
                changed += 1
            elif kind in ('remove', 'release'):
                path = rest
                if path in self.orig:
                    self.files[path] = self.orig.pop(path)
                    self.ledger.discard(path)
                    out.append(f'restored {path}')
                    changed += 1
                elif path not in self.files:
                    out.append(f'absent {path}')
                elif path not in self.ledger and kind == 'release':
                    out.append(f'foreign {path}')
                elif path not in self.ledger:
                    out += [f'failed {path} was not written by PegaProx, it stays', '~~end pp-ocfs2-install failed 0']
                    return 1, '\n'.join(out) + '\n', ''
                else:
                    del self.files[path]
                    self.ledger.discard(path)
                    out.append(f'removed {path}')
                    changed += 1
            elif kind == 'fstab-set':
                sid, line = rest.split(' ', 1)
                if self.fstab.get(sid) == line:
                    out.append(f'unchanged fstab {sid}')
                else:
                    first = not self.fstab
                    if first:
                        self.fstab_orig = list(self.fstab_lines)
                    self.fstab[sid] = line
                    out.append(f"set fstab {sid}{' original-kept' if first else ''}")
                    changed += 1
            elif kind == 'fstab-remove':
                result = 'absent' if self.fstab.pop(rest, None) is None else 'removed'
                orig = ''
                if not self.fstab and self.fstab_orig is not None:
                    if self.fstab_orig == self.fstab_lines:
                        self.fstab_orig, orig = None, ' original-dropped'
                    else:
                        orig = ' original-differs'
                out.append(f'{result} fstab {rest}{orig}')
                changed += result == 'removed'
            elif kind == 'fstab-orig':
                orig = ''
                if not self.fstab and self.fstab_orig is not None:
                    if self.fstab_orig == self.fstab_lines:
                        self.fstab_orig, orig = None, ' original-dropped'
                    else:
                        orig = ' original-differs'
                out.append(f'checked fstab-orig{orig}')
            else:
                raise AssertionError(rec)
        out.append(f'~~end pp-ocfs2-install ok {changed}')
        return 0, '\n'.join(out) + '\n', ''


class Cluster:
    """The nodes and LUNs one test changes."""

    def __init__(self, domain=False, missing=None, pve=None):
        self.nodes = {n: Node(n, self) for n in NODES}
        self.formatted = {}            # wwid -> {'uuid', 'label', 'cluster', 'kind', 'slots'}
        self.fail = {}
        self.answer_lost = set()       # (node, key): carried out, the answer lost, once each
        self.calls = []
        self.missing = dict(missing or {})
        self.pve = dict(pve or {})
        self.uuids = iter(f'F{k:031X}' for k in range(1, 1000))
        self.deep_over = {}            # (node, wwid) -> fields of the deep check that differ
        self.uring = 'eio'
        self.mounted_elsewhere = {}    # wwid -> nodes outside the domain that mounted.ocfs2 -f names
        self.slotmap_unread = set()    # nodes where mounted.ocfs2 -f gives no answer
        self.verify_edit = {}          # node -> fn(lines) of its verify answer
        self.region_edit = None        # fn(lines) of every region answer
        self.on_call = None            # fn(node, kind) on each call, before it is answered
        self.simulate = {}             # node -> more lines of its apt-get -s answer
        self.retry_fires = False       # the retry timer runs right after every unmount
        if domain:
            self.seed_domain()

    def seed_domain(self, datastore=True):
        """The domain of _ocfs2_node as PegaProx would have left it on the nodes."""
        for k, (w, r) in enumerate(zip(N.HB, N.REGIONS), 1):
            self.formatted[w] = {'uuid': r, 'label': f'{N.CLUSTER}-hb{k}', 'cluster': N.CLUSTER, 'kind': 'heartbeat',
                                 'slots': 0}
        rows = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in N.NODES.items()]
        drow = {'name': N.CLUSTER, 'threshold': 61, 'nodes': rows, 'regions': REGION_ROWS}
        files = F.bundle_files()
        files.update(F.domain_files(drow, [f'{N.TARGET}@{N.PORTALS[0]}:3260', f'{N.TARGET}@{N.PORTALS[1]}:3260'],
                                    held=['ocfs2-tools']))
        if datastore:
            self.formatted[N.DATA] = {'uuid': N.DATA_UUID, 'label': 'ocfsdata', 'cluster': N.CLUSTER, 'kind': 'data',
                                      'slots': 8}
        for node in self.nodes.values():
            node.install(F.manifest(files)[0])
            node.units.update({'pegaprox-ocfs2-san.service': ['enabled', 'active'],
                               'pegaprox-ocfs2-gate.service': ['enabled', 'inactive'],
                               'pegaprox-ocfs2-retry.timer': ['enabled', 'active'],
                               'o2cb.service': ['enabled', 'active'], 'ocfs2.service': ['masked', 'inactive']})
            node.online = True
            node.held = {'ocfs2-tools'}
            node.kernel, node.kept = dict(KERNEL_OCFS2), dict(KERNEL_OWN)
            if datastore:
                conf, line = F.datastore_files(N.CLUSTER, {'storeid': 'ocfsdata', 'wwid': N.DATA, 'fs_uuid': N.DATA_UUID,
                                                           'size_bytes': 100 * N.GIB, 'localalloc_mb': 4096})
                node.install(F.manifest(conf, fstab_set={'ocfsdata': line})[0])
                node.units['pegaprox-ocfs2@ocfsdata.service'] = ['enabled', 'active']
                node.mounts['ocfsdata'] = N.DATA
                node.barriers['ocfsdata'] = node.fstab_barrier('ocfsdata')

    def wwid_of(self, region):
        return next((w for w, g in self.formatted.items() if g['uuid'] == region), None)

    def storeids(self):
        out = set()
        for node in self.nodes.values():
            out |= set(node.mounts) | {u[len('pegaprox-ocfs2@'):-len('.service')] for u in node.units
                                       if u.startswith('pegaprox-ocfs2@')}
        return out

    def live_numbers(self, name):
        nums = []
        for node in self.nodes.values():
            n_name, members, _r = node.conf()
            if node.online and n_name == name:
                nums += [m['number'] for m in members if m['node'] == node.name]
        return sorted(nums)

    def called(self, kind=None, node=None):
        return [c for c in self.calls if (kind is None or c[1] == kind or c[1].startswith(kind + ':'))
                and (node is None or c[0] == node)]

    def opener(self, mgr, node):
        if (node, 'login') in self.fail:
            from pegaprox.core.nodejobs import NodeError
            raise NodeError(f'node {node}: {self.fail[(node, "login")]}')
        return FakeShell(self, node)

    def deep(self, node, wwid):
        res = ocfs2_probe._deep_blank(None, wwid)
        g = self.formatted.get(wwid)
        res.update(readable=True, dm=N.dm_of(IDX[node], wwid), size_bytes=N.SIZES[wwid], sector_size=512,
                   head={'offset': 0, 'bytes': ocfs2_probe.EDGE_BYTES, 'nonzero': 4096 if g else 0},
                   tail={'offset': 1, 'bytes': ocfs2_probe.EDGE_BYTES, 'nonzero': 0},
                   samples={'count': 256, 'read': 256, 'nonzero': [], 'failed': []},
                   pr={'state': 'ok', 'keys': [], 'reservation': None},
                   signatures={'state': 'ok', 'rows': [{'device': 'x', 'offset': '0x2000', 'type': 'ocfs2'}] if g else [],
                               'blkid': {}})
        res.update(self.deep_over.get((node, wwid), {}))
        return res


class FakeShell:
    def __init__(self, cluster, node):
        self.c, self.node, self.closed = cluster, node, False
        self.n = cluster.nodes[node]

    def close(self):
        self.closed = True

    def _failed(self, key):
        why = self.c.fail.get((self.node, key))
        if isinstance(why, list):
            # a list fails as many calls as it has reasons, then the step works again
            return why.pop(0) if why else None
        return why

    def run(self, script, data=None, timeout=None, limit=None):
        before = len(self.c.calls)
        got = self._answer(script, data)
        lost = getattr(self.c, 'answer_lost', None)
        hit = {(self.node, c[1]) for c in self.c.calls[before:] if c[0] == self.node} & lost if lost else None
        if hit:
            lost -= hit
            return 124, '', ''
        return got

    def _answer(self, script, data):
        if self.c.on_call:
            self.c.on_call(self.node, script)
        if script in (ocfs2_probe.HEALTH_SCRIPT, ocfs2_probe.FULL_SCRIPT):
            full = script == ocfs2_probe.FULL_SCRIPT
            self.c.calls.append((self.node, 'probe-full' if full else 'probe-health', None))
            return 0, self.n.bodies(full), ''
        if script == F.installer_script():
            self.c.calls.append((self.node, 'install', data))
            why = self._failed('install')
            if why:
                return 1, f'~~pp-ocfs2-install 1\nfailed {why}\n~~end pp-ocfs2-install failed 0\n', ''
            return self.n.install(data)
        step = next((s for s, text in ocfs2_steps.SCRIPTS.items() if text == script), None)
        assert step, 'a script that is none of the OCFS2 steps went to a node'
        head, *rest = data.rstrip('\n').split('\n')
        assert head == f'pegaprox-ocfs2-step {step} 1' and rest[-1] == 'end', data
        doc = dict(ln.split('=', 1) for ln in rest[:-1])
        if step in ANSWERS:
            return ANSWERS[step](self, doc)
        return getattr(self, f'_{step}')(doc)

    # --- answers ----------------------------------------------------------------------------

    def _frame(self, step, lines, status='ok'):
        rc = {'ok': 0, 'refused': 3, 'failed': 1}[status]
        return rc, '\n'.join([f'~~pp-ocfs2-step {step} 1'] + lines + [f'~~end pp-ocfs2-step {step} {status}']) + '\n', ''

    def _mkfs(self, doc):
        w = doc['WWID']
        self.c.calls.append((self.node, 'mkfs', dict(doc)))
        lines = [f"dev {N.dm_of(self.n.i, w)} {N.SIZES[w]}"]
        if int(doc['SIZE']) != N.SIZES[w]:
            return self._frame('mkfs', lines + ['refused the device is not the size the plan saw'], 'refused')
        if w in self.c.formatted or w == N.THICK:
            return self._frame('mkfs', lines + ['hit signature ocfs2', 'refused the LUN is not empty'], 'refused')
        why = self._failed('mkfs')
        if why:
            return self._frame('mkfs', lines + ['mkfs start', 'mkfs rc 1', f'failed {why}'], 'failed')
        uuid = next(self.c.uuids)
        self.c.formatted[w] = {'uuid': uuid, 'label': doc['LABEL'], 'cluster': doc['CLUSTER'],
                               'kind': doc['KIND'], 'slots': int(doc.get('SLOTS', 0)), 'features': MKFS_FEATURES}
        return self._frame('mkfs', lines + ['mkfs start', 'mkfs rc 0',
                                            f"sb o2cb {doc['CLUSTER']} G {uuid} {doc['LABEL']}"])

    def _superblock(self, doc):
        w = doc['WWID']
        self.c.calls.append((self.node, 'superblock', w))
        why = self._failed('superblock')
        if why:
            return self._frame('superblock', [f'failed {why}'], 'failed')
        g = self.c.formatted.get(w)
        lines = [f"dev {N.dm_of(self.n.i, w)} {N.SIZES[w]}"]
        if not g:
            return self._frame('superblock', lines + ['nosb'])
        on = sorted(n for n, node in self.c.nodes.items() if w in node.mounts.values())
        on += sorted(self.c.mounted_elsewhere.get(w, ()))
        size = N.SIZES[w] // 1048576
        flag = 'G' if g.get('global', True) else '-'
        slots = f"mountedon {','.join(on) if on else '-'}"
        if self.node in self.c.slotmap_unread:
            slots = 'unknown mountedon'
        feats = g.get('features', MKFS_FEATURES)
        return self._frame('superblock', lines + [f"sb o2cb {g['cluster']} {flag} {g['uuid']} {g['label']}", slots,
                                                  f"geometry 4096 1048576 {g['slots'] or 1}",
                                                  f'features {feats}' if feats else 'unknown features',
                                                  f'clusters {size}'])

    def _region(self, doc):
        self.c.calls.append((self.node, 'region', doc['WWIDS']))
        why = self._failed('region')
        if why:
            return self._frame('region', [f'failed {why}'], 'failed')
        name, members, regions = self.n.conf()
        if name != doc['CLUSTER']:
            return self._frame('region', [f'refused /etc/ocfs2/cluster.conf does not describe {doc["CLUSTER"]}'],
                               'refused')
        lines = []
        for w in doc['WWIDS'].split(','):
            g = self.c.formatted.get(w)
            if not g or g['cluster'] != name or g['kind'] != 'heartbeat':
                return self._frame('region', [f'refused {w} is no global heartbeat region of {name}'], 'refused')
            lines.append(f"region {w} {g['uuid']} {'present' if g['uuid'] in regions else 'added'}")
            if g['uuid'] not in regions:
                regions.append(g['uuid'])
        self.n.files[F.CLUSTER_CONF] = F.cluster_conf(name, members, regions)
        lines += ['mode global', f'conf {sha(self.n.files[F.CLUSTER_CONF])}']
        return self._frame('region', self.c.region_edit(lines) if self.c.region_edit else lines)

    def _units(self, doc):
        acts = doc['ACTIONS'].split(',')
        out = []
        for k, a in enumerate(acts):
            self.c.calls.append((self.node, f'units:{a}', None))
            self.said = 'ok'
            why = self._failed(f'units:{a}') or self._act(a)
            if why:
                out.append(f'fail {a} {why}')
                out += [f'skipped {b}' for b in acts[k + 1:]]
                return self._frame('units', out, 'failed')
            out.append(f'done {a} {self.said}')
        return self._frame('units', out)

    def _act(self, a):
        n = self.n
        dropin = '/etc/systemd/system/o2cb.service.d/50-pegaprox.conf'
        if a == 'daemon-reload':
            return None
        if a == 'sysctl':
            if '/etc/sysctl.d/90-pegaprox-ocfs2.conf' not in n.files:
                return 'the sysctl file is not there'
            if n.kept is None:
                n.kept = dict(n.kernel)
            n.kernel = dict(KERNEL_OCFS2)
            return None
        if a == 'sysctl-restore':
            if n.kept is not None:
                n.kernel, n.kept = n.kept, None
            return None
        if a == 'units-keep':
            k = n.units_kept
            if k is None:
                # a node without ocfs2-tools has no o2cb to note
                gone = 'ocfs2-tools' in self.c.missing.get(self.node, ())
                k = n.units_kept = {'o2cb': 'not-installed' if gone else n.units['o2cb.service'][0],
                                    'ocfs2': 'masked' if n.units['ocfs2.service'][0] == 'masked' else 'unmasked'}
                self.said = f"o2cb.service {k['o2cb']}, ocfs2.service {k['ocfs2']}"
            else:
                self.said = f"kept before: o2cb.service {k['o2cb']}, ocfs2.service {k['ocfs2']}"
            return None
        if a == 'units-restore':
            k = n.units_kept
            st = n.units['ocfs2.service']
            if k and k['ocfs2'] == 'masked':
                st[0] = 'masked'
            elif st[0] == 'masked':
                st[0] = 'disabled'
            o2cb = n.units['o2cb.service']
            if k and k['o2cb'] == 'enabled':
                o2cb[0] = 'enabled'
            elif k and o2cb[0] == 'enabled':
                # never a stop: a running o2cb keeps running
                o2cb[0] = 'disabled'
            n.units_kept = None
            self.said = f"o2cb.service {k['o2cb']}, ocfs2.service {k['ocfs2']}" if k else 'nothing kept'
            return None
        if a == 'o2cb-stop':
            if n.mounts:
                return 'an OCFS2 filesystem is mounted'
            # the drop-in in /etc stays; only a runtime one in /run lets the stop through
            n.online, n.kernel_threshold = False, None
            n.units['o2cb.service'][1] = 'inactive'
            if F.O2CB_DEFAULTS in n.files:
                n.files[F.O2CB_DEFAULTS] = n.files[F.O2CB_DEFAULTS].replace('O2CB_ENABLED=true', 'O2CB_ENABLED=false')
            return None
        if a == 'o2cb-start':
            # as the step: an o2cb.service systemd holds active with no cluster online is
            # stopped first, a start alone does nothing for it
            if n.units['o2cb.service'][1] == 'active' and not n.online:
                why = self._act('o2cb-stop')
                if why:
                    return why
                said = 'stopped (active with no cluster online), then started'
            else:
                said = 'started'
            why = self._act('start:o2cb.service')
            if why:
                return why
            if not n.online:
                return 'o2cb.service is active, but no cluster is online'
            self.said = said
            return None
        if a == 'san-start':
            # as the step: o2cb active with no cluster online is stopped first; a SAN unit systemd
            # still holds active runs again while o2cb is down, and stays as it is while o2cb runs
            o2cb = n.units['o2cb.service']
            pre = ''
            if o2cb[1] == 'active' and not n.online:
                why = self._act('o2cb-stop')
                if why:
                    return why
                pre = 'o2cb stopped first (active with no cluster online), '
            san = n.units.setdefault('pegaprox-ocfs2-san.service', ['disabled', 'inactive'])
            if san[1] == 'active' and o2cb[1] == 'active':
                self.said = 'active, o2cb runs on that run'
                return None
            verb = 'restart' if san[1] == 'active' else 'start'
            why = self._act(f'{verb}:pegaprox-ocfs2-san.service')
            self.said = pre + ('run again (active from an earlier run)' if verb == 'restart' else 'started')
            return why
        if a == 'o2cb-dropin-restore':
            if n.held_aside:
                if dropin in n.files:
                    return 'a drop-in of o2cb is in place already and one is held aside'
                n.files[dropin] = n.held_aside_text
                n.held_aside = False
                return None
            return None if dropin in n.files else 'the drop-in of o2cb is neither in place nor held aside'
        if a == 'o2cb-dropin-discard':
            n.held_aside = False
            return None
        if a == 'leave-hold':
            n.maint_marker = n.maint_marker or EPOCH
            self.said = str(n.maint_marker)
            return None
        if a == 'leave-release':
            n.maint_marker = None
            self.said = 'released'
            return None
        if a == 'ha-maint-release':
            self.said = 'lifted' if n.ha_marker else 'no marker'
            n.ha_marker = False
            return None
        if a == 'state-discard':
            gone = len(n.results) + len(n.trim_states) + (n.maint_marker is not None)
            n.results, n.trim_states, n.maint_marker = {}, {}, None
            self.said = f'{gone} removed'
            return None
        verb, unit = a.split(':', 1)
        # as the step: by the state of o2cb.service, which stays active when o2cb is taken offline by hand
        if unit == 'pegaprox-ocfs2-san.service' and verb in ('stop', 'restart') and \
                (n.online or n.units['o2cb.service'][1] not in ('inactive', 'failed')):
            return f"o2cb is {n.units['o2cb.service'][1]}: a {verb} of the SAN unit would take o2cb down with it"
        if not n.unit_known(unit) and verb not in ('stop', 'disable'):
            # stop and disable of a unit without its file pass, as the step answers them
            return f'{unit} does not exist'
        st = n.units.setdefault(unit, ['disabled', 'inactive'])
        if verb in ('mask', 'unmask'):
            st[0] = 'masked' if verb == 'mask' else 'disabled'
        elif verb == 'enable':
            st[0] = 'enabled'
        elif verb == 'disable':
            st[0] = 'disabled'
        elif verb == 'start' and st[1] == 'active':
            # systemd starts nothing for a unit it holds active, o2cb taken offline by hand too
            return None
        elif verb in ('start', 'enable-now', 'restart'):
            if unit == 'o2cb.service':
                name, members, regions = n.conf()
                if not regions or n.threshold() is None:
                    return 'o2cb did not come online'
                # its drop-in requires the SAN unit, which starts first or fails o2cb with it
                if dropin in n.files:
                    why = self._san()
                    if why:
                        return f'a dependency failed: {why}'
                    san = n.units.setdefault('pegaprox-ocfs2-san.service', ['disabled', 'inactive'])
                    # systemd starts the SAN unit with o2cb only where it does not hold it active
                    if san[1] != 'active':
                        n.san_runs += 1
                        n.san_pair = (n.files.get(F.DOMAIN_CONF), n.files.get(F.CLUSTER_CONF))
                    san[1] = 'active'
                    # its ExecStartPre (node bundle 13): o2cb starts only on the pair that run checked
                    if n.san_pair != (n.files.get(F.DOMAIN_CONF), n.files.get(F.CLUSTER_CONF)):
                        return ('o2cb did not come online: domain.conf or cluster.conf changed since the SAN '
                                'unit checked them')
                if n.files.get(F.O2CB_DEFAULTS):
                    n.files[F.O2CB_DEFAULTS] = n.files[F.O2CB_DEFAULTS].replace('O2CB_ENABLED=false', 'O2CB_ENABLED=true')
                n.online = True
            if unit == 'pegaprox-ocfs2-san.service':
                why = self._san()
                if why:
                    return why
                n.san_runs += 1
                n.san_pair = (n.files.get(F.DOMAIN_CONF), n.files.get(F.CLUSTER_CONF))
            if verb == 'enable-now':
                st[0] = 'enabled'
            st[1] = 'active'
        elif verb == 'stop':
            st[1] = 'inactive'
        elif verb == 'trigger':
            # queued; the run itself is the node's
            st[1] = 'activating'
        return None

    def _san(self):
        """What packaging/ocfs2/ocfs2-san stops at: no domain.conf, or a heartbeat LUN that
        carries no global heartbeat region of the cluster (an empty one carries none)."""
        text = self.n.files.get(F.DOMAIN_CONF)
        if text is None:
            return 'domain.conf is missing'
        conf = dict(ln.split('=', 1) for ln in text.splitlines() if re.match(r'^[A-Z][A-Z0-9_]*=', ln))
        for w in conf.get('HB_WWIDS', '').split(','):
            g = self.c.formatted.get(w)
            if not g or g['kind'] != 'heartbeat' or g['cluster'] != conf.get('CLUSTER'):
                return f"heartbeat LUN {w} is no global heartbeat region of {conf.get('CLUSTER')}"
        return None

    def _mount(self, doc):
        sid, action = doc['STOREID'], doc['ACTION']
        self.c.calls.append((self.node, f'{action}:{sid}', doc.get('BARRIER')))
        n = self.n
        why = self._failed(f'{action}:{sid}')
        if action == 'barrier':
            # mount -o remount,barrier=N: the fstab line has it already, the mount stays
            want = doc['BARRIER'] == '1'
            if sid not in n.mounts:
                return self._frame('mount', [f'unmounted {sid} already'])
            if why and why.startswith('still runs'):
                return self._frame('mount', [f'remounting {sid}', f'failed mount -o remount of /mnt/pve/{sid} {why}'],
                                   'failed')
            if why:
                return self._frame('mount', [f'log mount: {why}', f'failed /mnt/pve/{sid} runs with barrier='
                                             f'{int(n.barriers.get(sid, False))} after mount -o remount,barrier='
                                             f"{doc['BARRIER']} (exit 32)"], 'failed')
            if n.barriers.get(sid, False) == want:
                return self._frame('mount', [f"barrier {sid} {doc['BARRIER']} already"])
            n.barriers[sid] = want
            return self._frame('mount', [f"barrier {sid} {doc['BARRIER']}"])
        if action == 'mount':
            if sid in n.mounts:
                # a mount in place says how it runs
                return self._frame('mount', [f'barrier {sid} {int(n.barriers.get(sid, False))} already',
                                             f'mounted {sid} already'])
            conf = n.files.get(F.datastore_conf_path(sid), '')
            m = re.search(r'^WWID=(\S+)$', conf, re.M)
            w = m.group(1) if m else None
            if why or not w or not n.online or w not in self.c.formatted:
                return self._frame('mount', [f'failed {why or sid + " did not mount"}'], 'failed')
            n.mounts[sid] = w
            n.barriers[sid] = n.fstab_barrier(sid)
            return self._frame('mount', [f'mounted {sid}'])
        if sid not in n.mounts:
            return self._frame('mount', [f'unmounted {sid} already'])
        if sid in n.busy or why:
            return self._frame('mount', ['user 4711 root F.... kvm', f'busy {sid}'], 'failed')
        w = n.mounts.pop(sid)
        if self.c.retry_fires and n.units.get('pegaprox-ocfs2-retry.timer', ['', ''])[1] == 'active' and \
                n.units.get(f'pegaprox-ocfs2@{sid}.service', [''])[0] == 'enabled' and \
                F.datastore_conf_path(sid) in n.files and n.maint_marker is None:
            # ocfs2-retry runs right then: an enabled unit with its conf and no mount gets a restart
            n.mounts[sid] = w
            n.barriers[sid] = n.fstab_barrier(sid)
        return self._frame('mount', [f'unmounted {sid}'])

    def _probe(self, doc):
        sid = doc['STOREID']
        self.c.calls.append((self.node, 'probe', sid))
        if sid not in self.n.mounts:
            return self._frame('probe', [f'failed /mnt/pve/{sid} is no OCFS2 mount on this node'], 'failed')
        why = self._failed('probe')
        uring = 'skipped' if doc['IO_URING'] == '0' else self.c.uring
        if why:
            return self._frame('probe', ['odirect failed', f'uring {uring}'], 'failed')
        return self._frame('probe', ['odirect ok', f'uring {uring}'])

    def _verify(self, doc):
        self.c.calls.append((self.node, 'verify', None))
        why = self._failed('verify')
        if why:
            return self._frame('verify', [f'failed {why}'], 'failed')
        n = self.n
        lines = []
        for key, path in (('cluster.conf', F.CLUSTER_CONF), ('o2cb', F.O2CB_DEFAULTS)):
            lines.append(f'file {key} {sha(n.files[path]) if path in n.files else "absent"}')
        name, members, regions = n.conf()
        online = n.online and name == doc['CLUSTER']
        if online:
            lines += [f'configfs {sha(n.configfs_text())}', 'o2cb active']
            nums = ' '.join(str(x) for x in self.c.live_numbers(name))
            live = ' '.join(str(k) for k in range(len(regions)))
            lines += [f'hb livenodes {nums}', f'hb live_regions {live}', f'hb quorum_regions {live}',
                      'hb failed_regions'] + [f'hbregion {r} {nums}' for r in regions]
            lines += [f'hbinfo {r} {k} 0 1004' for k, r in enumerate(regions)]
            for k, r in enumerate(regions):
                w = self.c.wwid_of(r)
                lines.append(f"cfg {r} {N.dm_of(n.i, w) if w else '-'} {4221 + k}")
        else:
            lines += ['configfs offline', 'o2cb inactive', 'hb unknown']
        lines += [f'confregion {r}' for r in regions]
        stamp = dict(ln.split('=', 1) for ln in n.files.get(F.BUNDLE_CONF, '').splitlines() if '=' in ln)
        ver, digest = stamp.get('VERSION', ''), stamp.get('SHA256', '')
        lines.append(f'bundle {ver} {digest}' if ver.isdigit() and len(digest) == 64 else 'bundle -')
        lines.append(f'mounts {len(n.mounts)}')
        own = next((m['number'] for m in members if m['node'] == self.node), None)
        lines.append('net ' + ' '.join(str(x) for x in self.c.live_numbers(name) if x != own) if online
                     else 'net unknown')
        edit = self.c.verify_edit.get(self.node)
        return self._frame('verify', edit(lines) if edit else lines)

    def _apt(self, doc):
        action, pkgs = doc['ACTION'], doc['PACKAGES'].split(',')
        self.c.calls.append((self.node, f'apt:{action}', doc['PACKAGES']))
        why = self._failed(f'apt:{action}')
        if why:
            return self._frame('apt', [f'failed {why}'], 'failed')
        n = self.n
        if action == 'simulate':
            return self._frame('apt', [f'inst {p} {PKG_VERSION}' for p in pkgs] + self.c.simulate.get(self.node, []))
        if action == 'install':
            for p in pkgs:
                n.packages[p] = PKG_VERSION
            if 'ocfs2-tools' in pkgs:
                # the package's own postinst enables o2cb
                n.units['o2cb.service'][0] = 'enabled'
            self.c.missing.pop(self.node, None)
            return self._frame('apt', [f'installed {p} {PKG_VERSION}' for p in pkgs])
        if action == 'hold':
            n.held |= set(pkgs)
            return self._frame('apt', [f'held {p}' for p in pkgs])
        if action == 'unhold':
            n.held -= set(pkgs)
            return self._frame('apt', [f'unheld {p}' for p in pkgs])
        return self._frame('apt', [f'dep {a} {b} {c}' for a, b, c in DEPENDS])


class FakePve(Pve):
    """The cluster API with the storages and the firewall as state."""

    def __init__(self, storages=None, log=None, **kw):
        super().__init__(storages=[dict(e) for e in (N.STORAGES if storages is None else storages)], **kw)
        self.log = log if log is not None else []
        self.ipsets = {}               # name -> {'comment', 'cidrs': []}
        self.rules = []                # [{'type', 'action', 'source', 'proto', 'dport', 'enable', 'comment'}]
        self.writes = []
        self.fail_writes = set()
        self.before_write = None       # fn(method, path) before a write is answered
        self.data['/cluster/backup'] = []
        self.data['/cluster/ha/resources'] = []

    def get(self, url, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if path in self.fail:
            with self._lock:
                self.asked.append(path)
            return types.SimpleNamespace(status_code=500, json=lambda: {'data': None})
        dyn = self._dynamic(path)
        if dyn is not None:
            with self._lock:
                self.asked.append(path)
            return types.SimpleNamespace(status_code=200, json=lambda: {'data': dyn})
        return super().get(url, timeout=timeout, **kw)

    def _dynamic(self, path):
        if path == '/cluster/firewall/ipset':
            return [{'name': k, 'comment': v['comment']} for k, v in sorted(self.ipsets.items())]
        if path.startswith('/cluster/firewall/ipset/'):
            name = path.rsplit('/', 1)[1]
            return [{'cidr': c} for c in self.ipsets[name]['cidrs']] if name in self.ipsets else None
        if path == '/cluster/firewall/rules':
            return [dict(r, pos=k, digest=self.rules_digest()) for k, r in enumerate(self.rules)]
        if path.startswith('/storage/'):
            sid = path.split('/')[2]
            return next((dict(e) for e in self.data['/storage'] if e.get('storage') == sid), None)
        return None

    def rules_digest(self):
        return hashlib.sha1(repr(self.rules).encode()).hexdigest()

    def _write(self, method, url, data=None, timeout=None, params=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if self.before_write:
            self.before_write(method, path)
        self.writes.append((method, path, dict(data or {})))
        self.log.append(('pve', f'{method} {path}', dict(data or {})))
        if (method, path) in self.fail_writes:
            return types.SimpleNamespace(status_code=500, text='{"message": "refused by the test"}')
        digest = (params or {}).get('digest') or (data or {}).get('digest')
        if path.startswith('/cluster/firewall/rules') and digest and digest != self.rules_digest():
            return types.SimpleNamespace(status_code=500, text='{"message": "detected modified configuration - '
                                                               'file changed by other user? Try again."}')
        ok = types.SimpleNamespace(status_code=200, text='{"data": null}')
        d = dict(data or {})
        if method == 'POST' and path == '/storage':
            self.data['/storage'].append({k: v for k, v in d.items()})
        elif method == 'PUT' and path.startswith('/storage/'):
            e = next(e for e in self.data['/storage'] if e.get('storage') == path.split('/')[2])
            for key in str(d.get('delete') or '').split(','):
                e.pop(key.strip(), None)
            e.update({k: v for k, v in d.items() if k != 'delete'})
        elif method == 'DELETE' and path.startswith('/storage/'):
            self.data['/storage'] = [e for e in self.data['/storage'] if e.get('storage') != path.split('/')[2]]
        elif method == 'POST' and path == '/cluster/firewall/ipset':
            self.ipsets[d['name']] = {'comment': d.get('comment', ''), 'cidrs': []}
        elif method == 'POST' and path.startswith('/cluster/firewall/ipset/'):
            self.ipsets[path.rsplit('/', 1)[1]]['cidrs'].append(d['cidr'])
        elif method == 'DELETE' and path.startswith('/cluster/firewall/ipset/'):
            parts = path.split('/')[4:]
            if len(parts) == 2:
                self.ipsets[parts[0]]['cidrs'].remove(parts[1])
            else:
                self.ipsets.pop(parts[0])
        elif method == 'POST' and path == '/cluster/firewall/rules':
            rule = {k: v for k, v in d.items() if k != 'pos'}
            self.rules.insert(int(d.get('pos', len(self.rules))), rule)
        elif method == 'DELETE' and path.startswith('/cluster/firewall/rules/'):
            del self.rules[int(path.rsplit('/', 1)[1])]
        else:
            raise AssertionError(f'a write the fake does not know: {method} {path}')
        return ok

    def manager(self, cid=CID, connected=True, name=None):
        m = super().manager(cid, connected, name)
        m._api_post.side_effect = lambda url, **kw: self._write('POST', url, **kw)
        m._api_put.side_effect = lambda url, **kw: self._write('PUT', url, **kw)
        m._api_delete.side_effect = lambda url, **kw: self._write('DELETE', url, **kw)
        return m


def db_domain(cid=CID, datastore=True):
    """The domain of Cluster.seed_domain in the database, as a job would have written it."""
    ocfs2_state.insert_domain(cid, N.CLUSTER, threshold=61, display_name='san one',
                              nodes=[{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in N.NODES.items()],
                              luns=[{'wwid': w, 'uuid': r, 'role': 'heartbeat', 'array_key': 'array-a',
                                     'array_source': 'admin'} for w, r in zip(N.HB, N.REGIONS)],
                              targets=[f'{N.TARGET}@{N.PORTALS[0]}:3260', f'{N.TARGET}@{N.PORTALS[1]}:3260'],
                              held=['ocfs2-tools'])
    if datastore:
        ocfs2_state.insert_datastore(N.CLUSTER, storeid='ocfsdata', wwid=N.DATA, fs_uuid=N.DATA_UUID, slots=8,
                                     cluster_size=1048576, size_bytes=100 * N.GIB, localalloc_mb=4096,
                                     snapshot_mode='internal')


# the storages of the cluster before any datastore
PLAIN = [e for e in N.STORAGES if e['storage'] not in ('ocfsdata', 'ocfschain')]
WITH_DATASTORE = [e for e in N.STORAGES if e['storage'] != 'ocfschain']


def make_env(monkeypatch, cluster=None, storages=None):
    """The fake cluster wired into the OCFS2 jobs: their node logins, the deep check, a clock
    that moves only when a job waits, the switch on, the manager in cluster_managers."""
    from pegaprox.core import ocfs2_flows as FL
    from pegaprox.globals import cluster_managers
    c = cluster or Cluster()
    pve = FakePve(storages=PLAIN if storages is None else storages, log=c.calls)
    mgr = pve.manager()
    clock = [1000.0]
    monkeypatch.setattr(FL, '_opener', c.opener)
    monkeypatch.setattr(FL, '_mono', lambda: clock[0])
    monkeypatch.setattr(FL, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    monkeypatch.setattr(ocfs2_probe, 'run_deep_check', lambda shell, wwid: shell.c.deep(shell.node, wwid))
    ocfs2_state.save_switch('ocfs2_enabled', True)
    # through monkeypatch: the registry is the process's, the next test gets it back as it was
    monkeypatch.setitem(cluster_managers, CID, mgr)
    return types.SimpleNamespace(c=c, pve=pve, mgr=mgr, clock=clock)


def plan(env, op, params):
    from pegaprox.core import ocfs2_flows as FL
    return FL.make_plan(op, CID, env.mgr, params)


def run_job(env, op, params, before=None):
    """The plan of op, which has to be ok, then its job on this thread; the job row.
    before(plan) runs between the two: what changes after the admin read the plan."""
    from pegaprox.core import ocfs2_flows as FL, ocfs2_jobs as J
    p = plan(env, op, params)
    assert p.ok, p.public()['refusals']
    if before:
        before(p)
    domain = (p.ctx.get('domain') or {}).get('name', '')
    run = J.Run(CID, op, domain=domain, digest=p.digest(), user='root')
    run.start()
    FL.runners()[op](run, p)
    return run.row()


DOMAIN_PARAMS = {'nodes': list(NODES), 'hb': list(N.HB), 'arrays': ['array-a', 'array-b', 'array-c'], 'name': 'san one',
                 'packages': False, 'aio_autofix': True, 'ha_maintenance': True}


def pegaprox_files(node):
    """What of a node's files the installer wrote and still holds."""
    return {p for p in node.files if p in node.ledger}
