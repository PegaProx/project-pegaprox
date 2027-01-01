# -*- coding: utf-8 -*-
"""
Incus instances as guests - Layer 5
The instances of an Incus cluster as PVE guests: a vmid each from the map in the database
(db.incus_vmid_map, keyed by volatile.uuid), rows in the shape of PVE /cluster/resources,
the config and the guest info of one of them.

MK Dec 2026 - Incus support, phase 1 (#542): the reads and the power actions. Mixed into
IncusManager.

The list is one call every 8 s: GET /1.0/instances?all-projects=true&recursion=1 (a
restricted certificate may not ask for all projects, it lists its own one by one; a 403
of one of them leaves that one out, any other error keeps what was known of it). The
answer is cut down to a few facts per instance right away, at 10k instances the objects
themselves would hold a few hundred MB.

An instance on a member that is offline comes back from Incus with status Error and
without its config, so without its uuid: it keeps the vmid it had under that project and
name, as status unknown, the way PVE lists a guest on a node that is down.

Everything about one guest asks Incus anew and checks the uuid: Incus addresses an
instance by name, and an instance deleted and made again under that name is another guest
(another uuid, another vmid), which the ACLs and grants of the old vmid do not cover.

A power action is PUT /1.0/instances/<name>/state, right after that check. The state call
takes no If-Match (doc/rest-api.yaml, instance_state_put: the name, ?project= and the body),
so a name that comes to hold another instance in those milliseconds is not refused: once the
operation ended the name is read again, and another instance there is logged and audited
(_target_changed). As Proxmox VE's: stop and reset are the hard ones (force), a
shutdown and a reboot ask the guest and wait SHUTDOWN_TIMEOUT for it, suspend and resume
are freeze and unfreeze (a paused VM, a frozen container). Incus answers with an
operation, which incus_tasks keeps as the task. Only vm_action is there: start_vm,
stop_vm and the like stay undefined, the scheduler asks hasattr() whether a cluster can
run its power tasks and refuses them on Incus until they are wired (phase 2).
"""

import re
import threading
from contextlib import contextmanager
from datetime import datetime

from pegaprox.core.incus_client import (
    IncusCertChanged, IncusError, IncusNameError, LIST_CAP, api_path, instance_path, valid_instance_name, valid_project,
)
from pegaprox.core import incus_metrics as im

MAX_INSTANCES = 50000
METRICS_MAX_AGE = 45.0              # a sample older than this is not shown as the load any more
IPS_TTL = 600.0
VM_DEFAULT_CPUS = 1                 # what Incus gives a VM without limits.cpu
VM_DEFAULT_MEM = 1 << 30            # and without limits.memory

# Incus status -> PVE status
STATUS = {'Running': 'running', 'Ready': 'running', 'Stopping': 'running', 'Freezing': 'running',
          'Thawed': 'running', 'Stopped': 'stopped', 'Starting': 'stopped', 'Frozen': 'paused',
          'Error': 'unknown'}

_SIZE_RE = re.compile(r'^\s*(\d+(?:\.\d+)?)\s*([kKMGTPE]i?B|[kKMGTPE]|B)?\s*$')
_UNITS = {'': 1, 'B': 1, 'K': 1000, 'KB': 1000, 'M': 1000 ** 2, 'MB': 1000 ** 2, 'G': 1000 ** 3,
          'GB': 1000 ** 3, 'T': 1000 ** 4, 'TB': 1000 ** 4, 'P': 1000 ** 5, 'PB': 1000 ** 5,
          'E': 1000 ** 6, 'EB': 1000 ** 6, 'KIB': 1 << 10, 'MIB': 1 << 20, 'GIB': 1 << 30,
          'TIB': 1 << 40, 'PIB': 1 << 50, 'EIB': 1 << 60}
_PERCENT_RE = re.compile(r'^\s*(\d+(?:\.\d+)?)\s*%\s*$')
_TIME_RE = re.compile(r'^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?(Z|z|[+-]\d\d:\d\d)$')
_TYPES = ('container', 'virtual-machine')

SHUTDOWN_TIMEOUT = 600              # what Incus waits for a clean stop when it is not told
_UP = ('Running', 'Ready')
# PVE power action -> (body of PUT /1.0/instances/<name>/state, the Incus states it goes from)
POWER = {
    'start': ({'action': 'start'}, ('Stopped',)),
    'stop': ({'action': 'stop', 'force': True}, _UP + ('Frozen', 'Error')),
    'shutdown': ({'action': 'stop', 'force': False, 'timeout': SHUTDOWN_TIMEOUT}, _UP),
    'reboot': ({'action': 'restart', 'force': False, 'timeout': SHUTDOWN_TIMEOUT}, _UP),
    'reset': ({'action': 'restart', 'force': True}, _UP),
    'suspend': ({'action': 'freeze'}, _UP),
    'resume': ({'action': 'unfreeze'}, ('Frozen',)),
}

# config keys whose value is never handed out: code or secrets for the guest. user.* is
# free-form metadata (a key, a credential under any name), so none of its values goes out,
# only the key names. MK Dec 2026 - phase 4b (profiles are read masked too): the systemd
# credentials Incus hands the guest (systemd.credential.*, systemd.credential-binary.*) and
# the free-form SMBIOS type 11 strings of a VM, which carry them as well. The one rule of the
# config and the device fields of a guest, a profile and a project: reads, previews, audit
# lines and drift all go by masked_key
_MASKED_PREFIXES = ('cloud-init.', 'environment.', 'user.', 'systemd.credential', 'smbios11.')
_MASKED_WORDS = ('password', 'secret', 'token', 'key', 'passphrase', 'private', 'credential')
MASK = '***'


def parse_bytes(text):
    """Bytes of an Incus size ('2GiB', '512MB', '1073741824'), None for none or a percentage."""
    if isinstance(text, (int, float)) and not isinstance(text, bool):
        return int(text) if text >= 0 else None
    m = _SIZE_RE.match(str(text or ''))
    if not m:
        return None
    unit = (m.group(2) or '').upper()
    mult = _UNITS.get(unit)
    return int(float(m.group(1)) * mult) if mult else None


def parse_percent(text):
    m = _PERCENT_RE.match(str(text or ''))
    return float(m.group(1)) if m else None


def cpu_count(limit):
    """CPUs of limits.cpu: a count ('2') or a set of pinned ones ('0-3', '0,2,4-5')."""
    text = str(limit or '').strip()
    if not text:
        return None
    if text.isdigit():
        n = int(text)
        return n if 0 < n <= 4096 else None
    seen = set()
    for part in text.split(','):
        lo, sep, hi = part.strip().partition('-')
        if not lo.isdigit() or (sep and not hi.isdigit()):
            return None
        lo, hi = int(lo), int(hi) if sep else int(lo)
        if hi < lo or hi - lo > 4096:
            return None
        seen.update(range(lo, hi + 1))
        if len(seen) > 4096:
            return None
    return len(seen) or None


def _epoch(text):
    """Unix seconds of an RFC 3339 time of Incus (Go writes up to nine digits of a second,
    which datetime of Python 3.10 does not read), None for the zero time or nonsense."""
    m = _TIME_RE.match(text) if isinstance(text, str) else None
    if not m or m.group(1).startswith(('0001-', '1970-01-01T00:00:00')):
        return None
    zone = '+00:00' if m.group(3) in ('Z', 'z') else m.group(3)
    try:
        t = datetime.fromisoformat(m.group(1) + zone).timestamp()
    except ValueError:
        return None
    return t + float('0' + (m.group(2) or ''))


def masked_key(key):
    """Whether the value of config or device key `key` is never handed out: code or a
    secret for the guest (the read of a config, the preview of a create, the audit line of
    a change, a drift snapshot)."""
    low = str(key).lower()
    return low.startswith(_MASKED_PREFIXES) or any(w in low for w in _MASKED_WORDS)


def masked_config(cfg):
    """An instance config as it may be shown: what holds code or secrets masked (every
    user.* value with it, the keys stay), the volatile keys out except the uuid."""
    out = {}
    for k, v in (cfg or {}).items():
        if not isinstance(k, str):
            continue
        if k.startswith('volatile.') and k != 'volatile.uuid':
            continue
        if masked_key(k):
            out[k] = MASK
        else:
            out[k] = v if isinstance(v, str) else str(v)
    return out


def masked_devices(devs):
    """Devices as they may be shown: the host path of a disk is not the guest's business,
    and a field masked_key names (user.* metadata, a credential) is masked as in a config."""
    out = {}
    for name, dev in (devs or {}).items():
        if not isinstance(name, str) or not isinstance(dev, dict):
            continue
        d = {k: (v if isinstance(v, str) else str(v)) for k, v in dev.items() if isinstance(k, str)}
        if d.get('type') == 'disk' and d.get('source') and not d.get('pool'):
            d['source'] = MASK
            d['source_kind'] = 'host'
        # MK Dec 2026 - and the host end of a passed-through device or a proxy: a device node
        # or socket of the member, an address and port it listens on
        elif d.get('type') in ('unix-char', 'unix-block', 'unix-hotplug') and d.get('source'):
            d['source'] = MASK
            d['source_kind'] = 'host'
        elif d.get('type') == 'proxy':
            for k in ('listen', 'connect'):
                if d.get(k):
                    d[k] = MASK
        for k in list(d):
            if masked_key(k):
                d[k] = MASK
        out[name] = d
    return out


class Guest:
    """What the list keeps of one instance."""
    __slots__ = ('vmid', 'uuid', 'project', 'name', 'itype', 'status', 'location', 'cpus', 'mem',
                 'mem_pct', 'root', 'started', 'stub')

    def __init__(self, vmid, uuid, project, name, itype, status, location):
        self.vmid, self.uuid, self.project, self.name, self.itype = vmid, uuid, project, name, itype
        self.status, self.location = status, location
        self.cpus = self.mem = self.mem_pct = self.root = self.started = None
        self.stub = False


def _facts(inst):
    """(name, project, itype, expanded config, expanded devices) of an instance object,
    None for one that is not one."""
    if not isinstance(inst, dict):
        return None
    name, project, itype = inst.get('name'), inst.get('project') or 'default', inst.get('type')
    if not valid_instance_name(name) or not valid_project(project) or itype not in _TYPES:
        return None
    cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else inst.get('config')
    devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else inst.get('devices')
    return name, project, itype, cfg if isinstance(cfg, dict) else {}, devs if isinstance(devs, dict) else {}


def _held_import(inst, held):
    """Whether an instance is one an import made that gets no vmid yet (incus_backups
    _bk_held: None or '' for any uuid under that name, else that uuid)."""
    if not isinstance(inst, dict):
        return False
    want = held.get((inst.get('project') or 'default', inst.get('name')), 0)
    if want == 0:
        return False
    cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
    return not want or str(cfg.get('volatile.uuid') or '').lower() == want


class IncusGuestsMixin:

    # -- refresh step --------------------------------------------------------------------

    def _refresh_instances(self, client):
        # MK Dec 2026 - an import not checked yet, or refused and not deleted, gets no vmid, so no start
        # (incus_backups): which generation of its holds this list is news of, asked before it
        marked = getattr(self, '_bk_hold_mark', None)
        pass_ = marked(client) if marked is not None else None
        if self.restricted:
            rows, kept = self._instances_per_project(client)
        else:
            rows = client.get(api_path('instances'), all_projects=True, recursion=1, max_bytes=LIST_CAP)
            kept = ()
        if not isinstance(rows, list):
            raise IncusError('Incus answered the instance list with something else', code='INCUS_BAD_RESPONSE')
        if len(rows) > MAX_INSTANCES:
            raise IncusError(f'Incus lists more than {MAX_INSTANCES} instances', code='INCUS_TOO_LARGE')
        old = self._cache.get('guests') or {}
        if pass_ is not None:
            rows = self._bk_hold_rows(client, rows, kept, pass_)
        rows = self._one_per_uuid(rows, old)
        vmids = self.map_vmids(rows)
        by_name = {(g.project, g.name, g.itype): g.vmid for g in old.values()}
        turns = _turns()
        guests = {}
        stubs = []
        for i, inst in enumerate(rows):
            if i % 500 == 0:
                turns.take()
            facts = _facts(inst)
            if facts is None:
                continue
            name, project, itype, cfg, devs = facts
            # the uuid as vmid_key reads it, of the instance's own config
            own = inst.get('config') if isinstance(inst.get('config'), dict) else {}
            uid = own.get('volatile.uuid')
            if isinstance(uid, str):
                vmid = vmids.get(uid.lower())
            else:
                # no config: an instance Incus could not ask its member about
                stubs.append((inst, name, project, itype))
                continue
            if vmid is None or vmid in guests:
                continue
            g = Guest(vmid, uid.lower(), project, name, itype, _text(inst.get('status'), 32),
                      _text(inst.get('location'), 255))
            g.cpus = cpu_count(cfg.get('limits.cpu'))
            g.mem = parse_bytes(cfg.get('limits.memory'))
            g.mem_pct = parse_percent(cfg.get('limits.memory'))
            root = next((d for d in devs.values() if isinstance(d, dict) and d.get('type') == 'disk'
                         and d.get('path') == '/'), None)
            g.root = parse_bytes((root or {}).get('size'))
            g.started = _epoch(inst.get('last_used_at'))
            guests[vmid] = g
        gone = self._seen_gone
        if stubs:
            known = None
            for inst, name, project, itype in stubs:
                vmid = by_name.get((project, name, itype))
                if vmid is None:
                    if known is None:
                        # by vmid, the newest last: of two rows of one name the later one. Not a
                        # row whose instance was seen gone, the stub is another one of its name
                        from pegaprox.core.db import get_db
                        known = {(r['project'], r['name'], r['itype']): r['vmid']
                                 for r in get_db().incus_vmid_rows(self.id) if r['uuid'] not in gone}
                    vmid = known.get((project, name, itype))
                if vmid is None or vmid in guests:
                    continue
                prev = old.get(vmid)
                g = Guest(vmid, prev.uuid if prev else '', project, name, itype, 'Error',
                          _text(inst.get('location'), 255))
                if prev is not None:
                    g.cpus, g.mem, g.mem_pct, g.root = prev.cpus, prev.mem, prev.mem_pct, prev.root
                g.stub = True
                guests[vmid] = g
        # a project that did not answer keeps what was known of it
        for g in old.values():
            if g.project in kept and g.vmid not in guests:
                guests[g.vmid] = g
        self._note_gone(old, guests, stubs)
        left = [(g.project, g.name) for v, g in old.items() if v not in guests]
        with self._cache_lock:
            self._cache['guests'] = guests
            self._cache['guest_keys'] = {(g.project, g.name): g.vmid for g in guests.values()}
        if left:
            self._rates.forget(left)
        # MK Dec 2026 - phase 3b: a project is a pool (incus_projects); what a project grant
        # reaches follows the guests that came, went or changed their project
        self._pools_follow(old, guests)

    def _note_gone(self, old, guests, stubs):
        """Remember the uuids of instances this process saw go: listed with their config
        before, now neither listed nor a stub of their name (deleted, or deleted and made
        again under it). A stub of that name later is another instance, and the map row of
        the old one is no vmid for it. Only remembered, nothing in the map changes."""
        gone = self._seen_gone
        now = {g.uuid for g in guests.values() if g.uuid and not g.stub}
        gone.difference_update(now)
        held = {(p, n, t) for _inst, n, p, t in stubs}
        for g in old.values():
            if g.uuid and not g.stub and g.uuid not in now and (g.project, g.name, g.itype) not in held:
                gone.add(g.uuid)
        if len(gone) > MAX_INSTANCES:
            gone.clear()

    def _one_per_uuid(self, rows, old):
        """The instance list with one instance per volatile.uuid. Two that carry the same
        one (an import or a restore that kept it) would share a vmid, and the map would
        follow whichever came last: the one PegaProx listed under it stays, the others are
        left out and said once."""
        first, dups = {}, {}
        for i, inst in enumerate(rows):
            cfg = inst.get('config') if isinstance(inst, dict) else None
            uid = cfg.get('volatile.uuid') if isinstance(cfg, dict) else None
            if not isinstance(uid, str):
                continue
            uid = uid.lower()
            if uid in first:
                dups.setdefault(uid, [first[uid]]).append(i)
            else:
                first[uid] = i
        said = self._dup_said
        if not dups:
            said.clear()
            return rows
        def key(i):
            return rows[i].get('project') or 'default', str(rows[i].get('name') or '')
        listed = {g.uuid: (g.project, g.name) for g in old.values() if g.uuid}
        mapped = None
        drop = set()
        for uid, idx in dups.items():
            want = listed.get(uid)
            if want is None:
                if mapped is None:
                    from pegaprox.core.db import get_db
                    mapped = {r['uuid']: (r['project'], r['name']) for r in get_db().incus_vmid_rows(self.id)}
                want = mapped.get(uid)
            keep = next((i for i in idx if key(i) == want), min(idx, key=key))
            drop.update(i for i in idx if i != keep)
            if uid not in said and not self._pool_copy(uid, [key(i)[1] for i in idx if i != keep]):
                said.add(uid)
                names = ', '.join(f'{p}/{n}' for p, n in sorted(key(i) for i in idx))
                self.logger.warning(f'Instances {names} share the uuid {uid}: only {"/".join(key(keep))} '
                                    f'is listed, the others get no vmid until one of them has a uuid of its own')
        said.intersection_update(dups)
        return [inst for i, inst in enumerate(rows) if i not in drop]

    def _pool_copy(self, uid, others):
        """True when the other instances of `uid` are the copy Incus makes while an operation
        of ours runs on the guest (a pool move goes as a copy to move-of-<n>, see
        read_guests_before_ok): Incus' own way, nothing to warn about."""
        if not others or not all(n.startswith('move-of-') for n in others):
            return False
        with self._task_lock:
            return any(e['status'] == 'running' and (e.get('_ref') or {}).get('uuid') == uid
                       for e in self._ops.values())

    def _instances_per_project(self, client):
        """(instances, projects that failed other than 403) of a restricted certificate.
        When each project was last read and why it failed last go to _project_ok and
        _project_errors: one that keeps failing while the others answer is said in
        refresh_errors, and once stale its guests are no live state (stale_projects)."""
        projects = self._cache.get('projects') or self._list_projects(client)
        rows, kept, denied, errors = [], set(), 0, []
        ok, why = self._project_ok, self._project_errors
        # MK Dec 2026 - phase 3b: the projects Incus refused this pass, a partial result of
        # the pools (incus_projects.get_pool_members says it)
        refused = set()
        for p in projects:
            try:
                got = client.get(api_path('instances'), project=p, recursion=1, max_bytes=LIST_CAP)
            except IncusNameError:
                continue
            except IncusError as e:
                if e.status == 403:
                    denied += 1
                    ok.pop(p, None)
                    why.pop(p, None)
                    refused.add(p)
                    continue
                if isinstance(e, IncusCertChanged):
                    raise
                kept.add(p)
                errors.append(e)
                why[p] = e.message
                continue
            if not isinstance(got, list):
                # MK Dec 2026 - an answer that is no list is no project without guests
                kept.add(p)
                errors.append(IncusError('Incus answered the instance list with something else',
                                         code='INCUS_BAD_RESPONSE'))
                why[p] = 'Incus answered the instance list with something else'
                continue
            ok[p] = self._mono()
            why.pop(p, None)
            rows.extend(got)
        for p in (set(ok) | set(why)) - set(projects):
            ok.pop(p, None)
            why.pop(p, None)
        self.__dict__['_projects_refused'] = frozenset(refused)
        if errors and len(errors) + denied >= len(projects):
            raise errors[0]
        return rows, kept

    def stale_projects(self):
        """The projects whose instance list failed for longer than the list may go unread
        (stale_after), or failed and was never read, while the others answer: what is known of
        their guests is kept with their vmids, as status unknown. Sorted."""
        why = self._project_errors
        if not why:
            return []
        now, limit = self._mono(), self.stale_after('instances')
        ok = self._project_ok
        return sorted(p for p in why if p not in ok or now - ok[p] > limit)

    # -- composed after a refresh --------------------------------------------------------

    def _compose_guests(self):
        """(guest rows sorted by vmid, {member: {'cpu' (cores in use), 'netin', 'netout'}}
        of the running guests, {vmid: the values of a ring sample} of those with a load).
        Plain Python over every guest: kept tight, at 10k guests it runs every 8 s."""
        now_m, now_w = self._mono(), self._wall()
        samples = self._cache.get('metrics') or {}
        seen = self._cache.get('metrics_at') or {}
        resources = self._cache.get('resources') or {}
        rates = self._rates.rates
        ips = self._ips
        oldest = now_m - METRICS_MAX_AGE
        CPUS, MEM_TOTAL, MEM_AVAIL, MEM_FREE, RSS = im.CPUS, im.MEM_TOTAL, im.MEM_AVAIL, im.MEM_FREE, im.RSS
        RX, TX, RD, WR, FS_SIZE, FS_AVAIL, BOOT, CPU_S = im.RX, im.TX, im.RD, im.WR, im.FS_SIZE, im.FS_AVAIL, \
            im.BOOT, im.CPU_S
        nodes = {}
        sums, points = {}, {}
        rows = []
        turns = _turns()
        stale = set(self.stale_projects())
        for i, g in enumerate(sorted((self._cache.get('guests') or {}).values(), key=_by_vmid)):
            if not i % 500:
                turns.take()
            node = nodes.get(g.location)
            if node is None:
                node = nodes[g.location] = self.node_of(g.location)
            # a project not read for a while: its guests keep their vmids, not their state
            unread = g.project in stale
            status = 'unknown' if unread else STATUS.get(g.status, 'unknown')
            if unread:
                # what such a guest uses is not known, so neither is the sum of its member
                sums.setdefault(node, {'cpu': 0.0, 'netin': 0.0, 'netout': 0.0, 'rated': False})['unread'] = True
            running = status == 'running' or status == 'paused'
            key = (g.project, g.name)
            v = None
            if running and seen.get(key, -1e18) >= oldest:
                s = samples.get(key)
                v = s.v if s is not None else None
            rate = {}
            if v is not None:
                got = rates.get(key)
                if got is not None and got[0] >= oldest:
                    rate = got[1]
            host = resources.get(node) or _EMPTY
            is_vm = g.itype == 'virtual-machine'
            x = v[CPUS] if v is not None else _NAN
            cpus = (x if x == x and x > 0 else 0) or g.cpus or (VM_DEFAULT_CPUS if is_vm else host.get('cpus')) or 1
            x = v[MEM_TOTAL] if v is not None else _NAN
            maxmem = (x if x == x else 0) or g.mem
            if not maxmem and g.mem_pct and host.get('mem_total'):
                maxmem = host['mem_total'] * g.mem_pct / 100
            maxmem = int(maxmem or (VM_DEFAULT_MEM if is_vm else host.get('mem_total') or 0))
            mem = disk = uptime = netin = netout = rd = wr = 0
            mem_read = disk_read = False
            maxdisk = int(g.root or 0)
            busy = rate.get(CPU_S)
            cpu = min(1.0, max(0.0, busy / cpus)) if busy is not None else 0.0
            if v is not None:
                total, avail = v[MEM_TOTAL], v[MEM_AVAIL]
                mem_read = True
                if total == total and avail == avail:
                    mem = total - avail
                elif v[RSS] == v[RSS]:
                    mem = v[RSS]
                elif total == total and v[MEM_FREE] == v[MEM_FREE]:
                    mem = total - v[MEM_FREE]
                else:
                    mem_read = False
                mem = int(mem) if mem > 0 else 0
                size = v[FS_SIZE]
                if size == size and size > 0:
                    maxdisk = int(size)
                    if v[FS_AVAIL] == v[FS_AVAIL]:
                        disk = max(0, int(size - v[FS_AVAIL]))
                        disk_read = True
                netin = int(v[RX]) if v[RX] == v[RX] else 0
                netout = int(v[TX]) if v[TX] == v[TX] else 0
                rd = int(v[RD]) if v[RD] == v[RD] else 0
                wr = int(v[WR]) if v[WR] == v[WR] else 0
            if running:
                boot = v[BOOT] if v is not None else _NAN
                start = boot if boot == boot and boot > 0 else g.started
                uptime = int(now_w - start) if start and now_w > start else 0
            vm_type = 'qemu' if is_vm else 'lxc'
            row = {
                'id': f'{vm_type}/{g.vmid}', 'vmid': g.vmid, 'name': g.name, 'type': vm_type,
                'status': status, 'node': node, 'cpu': round(cpu, 4), 'maxcpu': int(cpus),
                'mem': mem, 'maxmem': maxmem, 'disk': disk, 'maxdisk': maxdisk, 'uptime': uptime,
                'netin': netin, 'netout': netout, 'diskread': rd, 'diskwrite': wr,
                'template': 0, 'tags': '', 'lock': '', 'project': g.project, 'uuid': g.uuid,
                'incus_status': '' if unread else g.status, 'cpu_percent': round(cpu * 100, 1),
                'mem_percent': round(mem * 100 / maxmem, 1) if maxmem else 0,
                'disk_percent': round(disk * 100 / maxdisk, 1) if maxdisk else 0,
            }
            if running or status == 'unknown':
                # the 0 of a load that was not measured (metrics stale, no rate yet) stays a
                # number for whoever sums the rows; the alert rules read this and skip it
                missing = tuple(k for k, read in (('cpu', busy is not None), ('memory', mem_read),
                                                  ('disk', disk_read)) if not read)
                if missing:
                    row['unmeasured'] = missing
            if ips and running:
                got = ips.get(g.vmid)
                if got and now_m - got[1] < IPS_TTL:
                    row['ip'] = got[0][0] if got[0] else None
                    row['ip_addresses'] = list(got[0])
            rows.append(row)
            if running:
                agg = sums.get(node)
                if agg is None:
                    # rated: a guest of it had a fresh rate; none had, the 0s are no load read
                    agg = sums[node] = {'cpu': 0.0, 'netin': 0.0, 'netout': 0.0, 'rated': False}
                if rate:
                    agg['rated'] = True
                    agg['cpu'] += busy or 0.0
                    agg['netin'] += rate.get(RX) or 0.0
                    agg['netout'] += rate.get(TX) or 0.0
            if v is not None:
                points[g.vmid] = (cpu if busy is not None else None, mem, maxmem, rate.get(RX),
                                  rate.get(TX), rate.get(RD), rate.get(WR))
        return rows, sums, points

    # -- reads ---------------------------------------------------------------------------

    def get_vms(self, node=None) -> list:
        """The guest rows, those on `node` only when given. A copy each."""
        rows = self._guest_rows()
        if getattr(rows, 'unavailable', False):
            return rows
        return [dict(r) for r in rows if node is None or r.get('node') == node]

    def get_vm_resources(self, max_age: float = 0.0) -> list:
        """The guests in the shape of PVE /cluster/resources?type=vm: vmid, name, type
        (qemu or lxc), status (running, stopped, paused, unknown), node, cpu (share of
        maxcpu), maxcpu, mem, maxmem, disk, maxdisk, uptime, netin, netout, diskread,
        diskwrite (counters since start, as PVE), template, tags, lock, plus project,
        uuid and the percentages. Served from the cache: max_age > 0 gets the list the
        cache holds (_vm_resources_cache), 0 a copy of it. An UnreadList before the first
        read and while disconnected."""
        rows = self._guest_rows()
        if getattr(rows, 'unavailable', False):
            return rows
        if max_age and max_age > 0:
            return rows
        return [dict(r) for r in rows]

    def _guest_rows(self):
        held = self._vm_resources_cache
        if not self.is_connected or held is None:
            from pegaprox.core.manager import UnreadList
            return UnreadList('the cluster is not connected' if not self.is_connected else 'not read yet',
                              offline=not self.is_connected)
        if 'instances' not in self._step_ok:
            # the members answered and the rows were composed, the list never was: no guests
            # is not what Incus said (an empty list read once is)
            from pegaprox.core.manager import UnreadList
            why = self._step_errors.get('instances')
            return UnreadList(f'the instance list was not read yet: {why}' if why else 'not read yet')
        stale = self.step_stale('instances')
        if stale is not None:
            # the list keeps failing while the members answer: what it had is no live state
            from pegaprox.core.manager import UnreadList
            why = self._step_errors.get('instances') or 'no answer'
            return UnreadList(f'the instance list was not read for {int(stale)} s: {why}')
        return held[1]

    def resolve_guest(self, vmid, vm_type=None):
        """(ref, None) of a vmid: ref the map row {vmid, uuid, project, name, itype}; or
        (None, (message, http status)) for one that is unknown, retired or of another
        type than vm_type asks."""
        from pegaprox.core.db import get_db
        from pegaprox.core.incus import INCUS_TYPE
        ref = get_db().incus_resolve_vmid(self.id, vmid)
        if ref is None:
            return None, (f'VM {vmid} not found', 404)
        if vm_type is not None and INCUS_TYPE.get(vm_type) != ref['itype']:
            return None, (f'VM {vmid} is no {vm_type} guest', 400)
        if not valid_instance_name(ref['name']) or not valid_project(ref['project']):
            return None, (f'VM {vmid} not found', 404)
        # MK Dec 2026 - phase 3b: the map follows a guest into another project during the instance
        # pass, the rows and the pool cache built from them at its end. In between a grant on the
        # old project was checked and the new one acted on: until they agree, a 409
        seen = getattr(self, '_pj_row_project', None)
        was = seen(ref['vmid']) if seen is not None else None
        if was is not None and was != ref['project']:
            return None, (f'VM {vmid} changed its project a moment ago: retry in a few seconds', 409)
        return ref, None

    def _fetch_guest(self, vmid, vm_type, recursion=0):
        """(instance, etag, ref, None) of a vmid as Incus has it now, after the uuid check;
        or (None, None, None, error dict)."""
        ref, why = self.resolve_guest(vmid, vm_type)
        if why:
            return None, None, None, _failure(*why)
        client = self._client
        if client is None or not self.is_connected:
            return None, None, None, _failure('The Incus cluster is not connected', 503)
        try:
            inst, etag = client.get_etag(instance_path(ref['name']), project=ref['project'],
                                         recursion=recursion or None)
        except IncusError as e:
            if e.status == 404 and self._moved_copy(ref):
                return None, None, None, dict(_failure(f'The disk move of VM {vmid} is ending: try again in a moment',
                                                       409), code='INCUS_DISK_MOVING')
            if e.status == 404:
                return None, None, None, _failure(f'VM {vmid} not found', 404)
            return None, None, None, _failure(e.message, 403 if e.status == 403 else 502)
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        if str(cfg.get('volatile.uuid') or '').lower() != ref['uuid']:
            # deleted and made again under that name: another guest
            return None, None, None, _failure(f'VM {vmid} not found', 404)
        return inst, etag, ref, None

    def _moved_copy(self, ref):
        """Whether the map names the guest of ref by the copy of a disk move of ours
        (move-of-<n>, see incus_tasks.read_guests_before_ok). MK Dec 2026 - a read of the
        guests after that move that failed left the map on the copy, which Incus renamed back:
        the guest answered 404 until a pass read the list again."""
        from pegaprox.core.incus_migrate import POOL_ACTION, POOL_COPY
        if not str(ref.get('name') or '').startswith(POOL_COPY):
            return False
        with self._task_lock:
            return any(e.get('_action') == POOL_ACTION and (e.get('_ref') or {}).get('uuid') == ref['uuid']
                       for e in self._ops.values())

    def get_vm_config(self, node, vmid, vm_type='qemu') -> dict:
        """{'success': True, 'config': ...} of one guest, read from Incus now: general,
        hardware, options, disks and networks the way the PVE config view reads them, the
        instance itself under 'incus' (what holds code or a secret masked), raw the
        config. A failure carries http_status (404 unknown or gone, 400 wrong type).
        incus.local is the guest's own config and devices, incus.from_profiles names the
        keys and devices its profiles give it, a disk or NIC row says whether it is local."""
        inst, etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        # MK Dec 2026 - phase 2: what is the guest's own and what comes from its profiles,
        # the config writes change the one and override the other (incus_config)
        own_cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
        own_devs = inst.get('devices') if isinstance(inst.get('devices'), dict) else {}
        status = STATUS.get(inst.get('status'), 'unknown')
        cpus = cpu_count(cfg.get('limits.cpu'))
        mem = parse_bytes(cfg.get('limits.memory'))
        disks, nets = [], []
        for name, d in sorted(devs.items()):
            if not isinstance(d, dict):
                continue
            if d.get('type') == 'disk':
                size = parse_bytes(d.get('size'))
                disks.append({'id': name, 'storage': _text(d.get('pool'), 64), 'path': _text(d.get('path'), 255),
                              'size': _text(d.get('size'), 32), 'size_bytes': size,
                              'volume': _text(d.get('source'), 255) if d.get('pool') else '',
                              'host_path': bool(d.get('source') and not d.get('pool')),
                              'boot_priority': _text(d.get('boot.priority'), 8), 'root': d.get('path') == '/',
                              'media': 'cdrom' if name == 'cdrom' or str(d.get('source') or '').endswith('.iso')
                              else 'disk', 'local': name in own_devs})
            elif d.get('type') == 'nic':
                mac = d.get('hwaddr') or (inst.get('config') or {}).get(f'volatile.{name}.hwaddr')
                nets.append({'id': name, 'network': _text(d.get('network'), 64),
                             'nictype': _text(d.get('nictype'), 32), 'parent': _text(d.get('parent'), 64),
                             'name': _text(d.get('name'), 32), 'hwaddr': _text(mac, 32),
                             'mtu': _text(d.get('mtu'), 8), 'ipv4': _text(d.get('ipv4.address'), 64),
                             'ipv6': _text(d.get('ipv6.address'), 64), 'limits_max': _text(d.get('limits.max'), 32),
                             'local': name in own_devs})
        is_vm = ref['itype'] == 'virtual-machine'
        out = {
            'vmid': ref['vmid'], 'node': self.node_of(inst.get('location')), 'type': 'qemu' if is_vm else 'lxc',
            'name': ref['name'], 'project': ref['project'], 'uuid': ref['uuid'],
            'status': {'status': status, 'incus_status': _text(inst.get('status'), 32)},
            'general': {'name': ref['name'], 'description': _text(inst.get('description'), 2000), 'tags': '',
                        'hostname': ref['name'], 'project': ref['project']},
            'hardware': {'cores': cpus or (VM_DEFAULT_CPUS if is_vm else None), 'sockets': 1,
                         'memory': int(mem / (1 << 20)) if mem else (VM_DEFAULT_MEM >> 20 if is_vm else None),
                         'cpu_limit': _text(cfg.get('limits.cpu'), 64),
                         'memory_limit': _text(cfg.get('limits.memory'), 32),
                         'architecture': _text(inst.get('architecture'), 32)},
            'options': {'onboot': 1 if cfg.get('boot.autostart') in ('true', '1') else 0,
                        'ostype': _text(cfg.get('image.os'), 64), 'osrelease': _text(cfg.get('image.release'), 64),
                        'protection': 1 if cfg.get('security.protection.delete') in ('true', '1') else 0},
            'disks': disks, 'networks': nets, 'unused_disks': [],
            'raw': masked_config(inst.get('config')),
            'incus': {'name': ref['name'], 'project': ref['project'], 'uuid': ref['uuid'], 'type': ref['itype'],
                      'location': _text(inst.get('location'), 255), 'architecture': _text(inst.get('architecture'), 32),
                      'profiles': [p for p in (inst.get('profiles') or []) if isinstance(p, str)],
                      'description': _text(inst.get('description'), 2000),
                      'created_at': _text(inst.get('created_at'), 40),
                      'last_used_at': _text(inst.get('last_used_at'), 40),
                      'ephemeral': inst.get('ephemeral') is True, 'stateful': inst.get('stateful') is True,
                      'config': masked_config(inst.get('config')), 'expanded_config': masked_config(cfg),
                      'devices': masked_devices(inst.get('devices')), 'expanded_devices': masked_devices(devs),
                      'local': {'config': masked_config(own_cfg), 'devices': masked_devices(own_devs)},
                      'from_profiles': {
                          'config': sorted(k for k in cfg if isinstance(k, str) and k not in own_cfg
                                           and not k.startswith('volatile.')),
                          'devices': sorted(n for n in devs if isinstance(n, str) and n not in own_devs)}},
            'lock': {'locked': False},
        }
        return {'success': True, 'config': out}

    def get_guest_info(self, node, vmid, vm_type='qemu') -> dict:
        """What the guest itself says, from the state of the instance: host name, OS, the
        addresses of its interfaces. A VM says it only with the incus-agent running.
        {'success': False, 'error', 'http_status'} for one that is unknown or gone."""
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type, recursion=1)
        if err:
            return err
        state = inst.get('state') if isinstance(inst.get('state'), dict) else None
        if state is None:
            try:
                state = self._client.get(instance_path(ref['name'], 'state'), project=ref['project'])
            except IncusError as e:
                return _failure(e.message, 502)
        state = state if isinstance(state, dict) else {}
        is_vm = ref['itype'] == 'virtual-machine'
        osi = state.get('os_info') if isinstance(state.get('os_info'), dict) else {}
        ips, ifaces = [], []
        for nic_name, nic in sorted((state.get('network') or {}).items()):
            if not isinstance(nic, dict) or nic_name == 'lo' or nic.get('type') == 'loopback':
                continue
            addrs = []
            for a in nic.get('addresses') or []:
                if not isinstance(a, dict) or not isinstance(a.get('address'), str):
                    continue
                fam = 'ipv6' if a.get('family') == 'inet6' else 'ipv4'
                addrs.append({'address': a['address'], 'family': fam, 'prefix': _text(a.get('netmask'), 8)})
                if a.get('scope') == 'global' and a['address'] not in ips:
                    ips.append(a['address'])
            ifaces.append({'name': _text(nic_name, 32), 'mac': _text(nic.get('hwaddr'), 32), 'ips': addrs,
                           'state': _text(nic.get('state'), 16), 'host_name': _text(nic.get('host_name'), 32)})
        if len(self._ips) > MAX_INSTANCES:
            self._ips.clear()
        self._ips[ref['vmid']] = (ips[:16], self._mono())
        os_name = _text(osi.get('os'), 64)
        return {
            'success': True,
            'agent_running': bool(osi) if is_vm else False, 'is_lxc': not is_vm,
            'hostname': _text(osi.get('hostname'), 255) or (ref['name'] if not is_vm else None),
            'os_pretty_name': ' '.join(x for x in (os_name, _text(osi.get('os_version'), 32)) if x) or None,
            'os_id': os_name.lower() or None, 'os_version': _text(osi.get('os_version'), 32) or None,
            'os_kernel': _text(osi.get('kernel_version'), 64) or None,
            'kernel_version': _text(osi.get('kernel_version'), 64) or None,
            'ip_addresses': ips, 'interfaces': ifaces,
            'processes': int(state.get('processes') or 0) if isinstance(state.get('processes'), int) else 0,
            'project': ref['project'], 'name': ref['name'], 'incus_status': _text(state.get('status'), 32),
        }

    # -- power -----------------------------------------------------------------------------

    def vm_action(self, node, vmid, vm_type='qemu', action='start', force=False) -> dict:
        """start, stop, shutdown, reboot, reset, suspend or resume of a guest, as
        PegaProxManager.vm_action: {'success': True, 'data': <operation id>}, the task the
        UI follows, or {'success': False, 'error', 'http_status'} (400 unknown action or
        type, 404 unknown or gone, 409 not in a state for it, 503 not connected, 502 what
        Incus refused otherwise). `node` is the one of the URL and is not looked at, the
        guest is found by its vmid; force changes nothing, stop is a hard stop anyway."""
        # MK Dec 2026 - no caller here, on purpose: a power action changes no config, device
        # or profile, so core/incus_policy has nothing to ask. The right is checked before:
        # the power route asks vm.start/vm.stop/vm.restart on the guest, a scheduled action
        # asks it of its creator at run time, the scheduler's own tasks are an admin's.
        # tests/test_incus_power_takes_no_caller.py pins the routes that get here
        step = POWER.get(action)
        if step is None:
            return _failure(f'Unknown action: {_text(action, 40)}', 400)
        if vm_type not in ('qemu', 'lxc'):
            return _failure(f'Unknown guest type: {_text(vm_type, 40)}', 400)
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        body, ok_from = step
        status = inst.get('status')
        if status not in ok_from:
            return _failure(_power_refusal(action, vm_type, ref['vmid'], status), 409)
        client = self._client
        if client is None:
            return _failure('The Incus cluster is not connected', 503)
        try:
            resp = client.put(instance_path(ref['name'], 'state'), dict(body), project=ref['project'])
        except IncusError as e:
            return _failure(e.message, e.status if e.status in (400, 403, 404, 409) else 502)
        user, ip = _requester()
        upid = self._track_op(resp, action, ref, self.node_of(inst.get('location')), user=user, ip=ip)
        self.logger.info(f"{action} of {vm_type}/{ref['vmid']} ({ref['project']}/{ref['name']}) "
                         f"-> operation {upid or 'done'}")
        return {'success': True, 'data': upid}

    def _guest_landed(self, ref, upid=None, user=None):
        """After an operation of ours on a guest ended: its state read anew into the cache
        and its row, so the lists show it before the next pass of the loop. Returns False
        when the name holds another instance now (see _target_changed)."""
        client = self._client
        if client is None:
            return None
        try:
            inst = client.get(instance_path(ref['name']), project=ref['project'])
        except IncusError:
            return None
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        if str(cfg.get('volatile.uuid') or '').lower() != ref['uuid']:
            if cfg.get('volatile.uuid'):
                self._target_changed(ref, upid, user)
            return False
        status = _text(inst.get('status'), 32)
        with self._cache_lock:
            g = (self._cache.get('guests') or {}).get(ref['vmid'])
            if g is None or g.uuid != ref['uuid']:
                return True
            g.status = status
        held = self._vm_resources_cache
        if held is None:
            return True
        for i, row in enumerate(held[1]):
            if row.get('vmid') != ref['vmid']:
                continue
            new = dict(row, status=STATUS.get(status, 'unknown'), incus_status=status)
            up = ('running', 'paused')
            if new['status'] not in up:
                new.update(cpu=0.0, cpu_percent=0.0, mem=0, mem_percent=0, uptime=0)
            # what a guest that just started or went unknown uses is measured at the next pass
            if new['status'] == 'stopped':
                new.pop('unmeasured', None)
            elif new['status'] == 'unknown' or row.get('status') not in up:
                new['unmeasured'] = ('cpu', 'memory', 'disk')
            rows = list(held[1])
            rows[i] = new
            # a pass that composed meanwhile has the newer rows
            if self._vm_resources_cache is held:
                self._vm_resources_cache = (self._wall(), rows)
            return True
        return True

    def _target_changed(self, ref, upid, user):
        """The state call goes by name and takes no If-Match: between the uuid check and the
        call (milliseconds) or later, the name came to hold another instance. Whether the
        call reached it cannot be told afterwards, so it is said and audited, not hidden."""
        what = f"{ref['project']}/{ref['name']} (vmid {ref['vmid']})"
        self.logger.warning(f'After operation {upid or "?"} {what} is another instance than the one checked: '
                            f'it was deleted and made again under its name meanwhile')
        try:
            from pegaprox.utils.audit import log_audit
            log_audit(user or 'system', 'vm.target_changed',
                      f"{what}: operation {upid or '?'} ended and the name holds another instance now, "
                      f"which the action may have reached", cluster=getattr(self.config, 'name', None) or self.id,
                      cluster_id=self.id, severity='warning')
        except Exception as e:
            self.logger.warning(f'The changed instance of {what} was not audited: {type(e).__name__}')


def _power_refusal(action, vm_type, vmid, status):
    kind = 'VM' if vm_type == 'qemu' else 'CT'
    if status in _UP:
        return f'{kind} {vmid} is already running' if action == 'start' else f'{kind} {vmid} is not paused'
    if status == 'Frozen':
        return f'{kind} {vmid} is paused already' if action == 'suspend' else f'{kind} {vmid} is paused, resume it first'
    if status == 'Stopped':
        return f'{kind} {vmid} is not running'
    return f'{kind} {vmid} is {_text(status, 32).lower() or "in an unknown state"} right now'


# MK Dec 2026 - phase 4a (#542): the job of a move across hypervisors writes outside a request, for
# the user who started it (api/xhm.py runs its leg in acting_for)
_acting = threading.local()


@contextmanager
def acting_for(user, ip):
    """Calls in this thread outside a request name `user` and `ip` as _requester does."""
    old = getattr(_acting, 'who', None)
    _acting.who = ((user if isinstance(user, str) and user else None), (ip if isinstance(ip, str) and ip else None))
    try:
        yield
    finally:
        _acting.who = old


def _requester():
    """(PegaProx user, address) of the request a call came with, or of the job acting_for
    names; (None, None) outside of both."""
    try:
        from flask import has_request_context, request
        if not has_request_context():
            return getattr(_acting, 'who', None) or (None, None)
        from pegaprox.utils.audit import get_client_ip
        user = (getattr(request, 'session', None) or {}).get('user')
        return (user if isinstance(user, str) else None), get_client_ip()
    except Exception:
        return None, None


def _requesting_token():
    """The id of the API token behind the request a call came with, None for a signed-in
    session and outside a request. MK Jan 2027 - an operation that makes a new guest keeps
    it: a token minted on a narrower role carries the starter's name, not its reach."""
    try:
        from flask import has_request_context, request
        if not has_request_context():
            return None
        sess = getattr(request, 'session', None) or {}
        return sess.get('token_id') if sess.get('api_token') else None
    except Exception:
        return None


_NAN = float('nan')
_EMPTY = {}


def _by_vmid(g):
    return g.vmid


def _failure(message, http_status):
    return {'success': False, 'error': message, 'http_status': http_status}


def _text(value, limit=200):
    return str(value)[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ''


def _turns():
    from pegaprox.utils.concurrent import HubTurns
    return HubTurns()
