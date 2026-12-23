# -*- coding: utf-8 -*-
"""What the probe results of an OCFS2 domain mean - MK Nov 2026

Pure functions: probe results of ocfs2_probe (one dict per node) and what the Proxmox VE API
returns, as plain dicts, go in; lists of result items come out. Nothing here logs in
anywhere, reads the database or keeps state between calls.

A result item is a dict:

    {'code': stable machine code, 'severity': 'critical' | 'warning' | 'info' | 'refusal',
     'message': one short English sentence with the numbers that matter,
     'node': str | None, ... and whatever else locates it (wwid, storage, vmid, disk)}

'refusal' only comes from the checks before a change (preflight, LUN candidates, the deep
check): the change must not go ahead. 'critical' and 'warning' are for a running domain.
A node whose probe could not be read is never counted as fine: the checks that need it
refuse (preflight, LUNs) or name it as unknown (health).

Inputs the functions take, as the PVE API hands them out:

    cluster_nodes   /cluster/config/nodes: [{'node' or 'name', 'nodeid', 'ring0_addr',
                    'ring1_addr'?}]; ring0_addr has to be an IPv4 address here
    storages        /storage: [{'storage', 'type', 'path', 'content', 'is_mountpoint',
                    'shared', 'preallocation', 'nodes', 'snapshot-as-volume-chain',
                    'disable', ...}]
    guests          [{'node', 'vmid', 'type' ('qemu' | 'lxc'), 'config': what
                    /nodes/<n>/<type>/<vmid>/config returns, 'pending': {key: value}?}]
    versions        {node: '9.2.25'} - optional, the probe's pve-manager version otherwise
"""

import ipaddress
import math
import posixpath
import re
import time
from datetime import datetime

from pegaprox.core import ocfs2_probe
from pegaprox.core.preflight import GUEST_IDENTITY_PVE

SEVERITIES = ('critical', 'warning', 'info', 'refusal')

MIN_NODES = 3
MAX_NODES = 8
# why two nodes are refused: o2cb and Corosync each count their own quorum (quorum.c)
TWO_NODES_WHY = ('o2cb decides its own quorum, apart from Corosync, and at an even split the node with the '
                 'lowest o2cb number keeps OCFS2. A QDevice only adds a vote to Corosync, and QNetd gives it to '
                 'the node that reaches it, which can be the other one: then the node that keeps OCFS2 has no '
                 'Proxmox VE quorum and the HA watchdog fences it where HA guests run, while o2quo fences the '
                 'other. A third node with access to the LUNs, even one without guests, gives both the same '
                 'majority.')
O2NET_PORT = 7777
# o2cb's heartbeat: a node is dead after (threshold - 1) x 2 s. 61 is 120 s, more than any
# source describes; 31 is o2cb's own default and the floor - an array that fails over its
# controllers takes longer than any timeout on the node says
THRESHOLD_CAP = 61
THRESHOLD_FLOOR = 31
# the fast dead time goes down to what the paths need, never below 11 (20 s); allowed only
# where a stalled array cannot fence a node or an admin vouches for the measured paths
THRESHOLD_FAST_FLOOR = 11
DEAD_TIME_MODES = ('standard', 'fast')
DEAD_TIME_DEFAULT = 'standard'
HB_INTERVAL_S = 2
DEFAULT_POLLING = 5
REQUIRED_PACKAGES = ('ocfs2-tools', 'multipath-tools', 'sg3-utils', 'open-iscsi')
# localalloc in MB: at most 4 GiB per node, never below what the kernel takes by itself
LA_MAX_MB = 4096
LA_KERNEL_DEFAULT_MB = 256
FILL_WARN_PCT = 80
FILL_HARD_PCT = 95
FILL_LIMIT_DEFAULT = 90
# what /cluster/resources says of a guest whose QEMU runs; io-error is one QEMU stopped after
# an I/O error on a disk with werror or rerror stop
GUEST_RUNS = ('running', 'paused', 'suspended', 'prelaunch', 'io-error')
REGION_TARGET = 4                # what a domain aims for unless its admin set 3 or 5 (ocfs2_state)
DISK_KEY = re.compile(r'^(ide|sata|scsi|virtio)[0-9]{1,2}\Z')
SPECIAL_DISK_KEY = re.compile(r'^(efidisk0|tpmstate0)\Z')
CT_DISK_KEY = re.compile(r'^(rootfs|mp[0-9]{1,3})\Z')
UNMAP_MODES = ('unmap', 'writesame_16', 'writesame_10', 'writesame_10_ubd')
TRUE = ('1', 'yes', 'true', 'on')
PTTYPES = ('gpt', 'dos', 'PMBR', 'atari', 'bsd', 'mac', 'sun', 'sgi', 'solaris', 'aix', 'minix')
# 'Direct IO failed' stays in dmesg until the node reboots: an EIO one is critical while the
# last is younger than this or a disk on the datastores still runs io_uring, a warning after that
DIO_QUIET_S = 24 * 3600
# the errors ocfs2_dio_end_io prints as "bytes = <n>": io_uring over multipath, and a full datastore
DIO_EIO = -5
DIO_ENOSPC = -28
# HA restarts the guests of a dead node about HA_RECOVERY_S after it went; the other nodes
# need about RECOVERY_MARGIN_S past the dead time to recover its locks and replay its journal
HA_RECOVERY_S = 120
RECOVERY_MARGIN_S = 30
# guest discard stays off on a new datastore until it has been proven under load and through
# a node crash
GUEST_TRIM_DEFAULT = False
# the node scripts that bring the journal fence (pegaprox-ocfs2-jfence.service), its unit, and
# how long a fence it left a marker of is a warning, then a note
JFENCE_BUNDLE = 14
JFENCE_UNIT = 'pegaprox-ocfs2-jfence.service'
JFENCE_WARN_S = 24 * 3600
JFENCE_NOTE_S = 7 * 24 * 3600
# the key under which kmsg_items keeps, per node, the slab leak of ocfs2_dlm it saw in a boot
KMSG_CARRY = 'kmsg'
# and the end of the newest repair of a datastore of the domain it saw (orphans_repaired)
ORPHAN_CARRY = 'kmsg_orphans'
# the time at the start of a `dmesg --time-format iso` line
_KMSG_TIME = re.compile(r'^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})(?:[,.][0-9]+)?([+-][0-9]{2}:?[0-9]{2})')


def kmsg_time(line):
    """The Unix time a kernel message line starts with, None when it starts with none."""
    m = _KMSG_TIME.match(line or '')
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1) + m.group(2), '%Y-%m-%dT%H:%M:%S%z').timestamp()
    except ValueError:
        return None


def _born(domain):
    """The Unix time the domain was created, None when it does not say."""
    raw = (domain or {}).get('created_at')
    if not isinstance(raw, str):
        return None
    try:
        at = datetime.fromisoformat(raw)
    except ValueError:
        return None
    return at.timestamp() if at.tzinfo is not None else None


def kmsg_lines(lines, domain):
    """The kernel lines that can be about the domain: what a node logged before the domain
    was created is about something else (another cluster, a test). A line without a time
    stays."""
    born = _born(domain)
    if born is None:
        return list(lines)
    return [ln for ln in lines if kmsg_time(ln) is None or kmsg_time(ln) >= born]


def kmsg_since(k, lines):
    """What a count over `lines` (kmsg_lines of the probe's kmsg section k) covers, for its
    text: '' when it is all of them since the boot or the domain's creation, else since when.
    The probe keeps the newest lines only, so a burst of one kind pushes older ones out."""
    if not k.get('full') or not lines or len(lines) < len(k.get('lines') or ()):
        return ''
    at = kmsg_time(lines[0])
    return (f" since {_when(int(at)) if at is not None else 'an unknown time'} (the last "
            f"{ocfs2_probe.KMSG_KEEP} kernel lines PegaProx reads)")


def item(code, severity, message, **where):
    assert severity in SEVERITIES
    out = {'code': code, 'severity': severity, 'message': message, 'node': None}
    out.update(where)
    return out


def refused(items):
    return any(i['severity'] == 'refusal' for i in items)


def _ok(probe, section):
    return bool(probe) and probe.get(section, {}).get('state') == 'ok'


def _gib(n):
    return f'{n / 1024 ** 3:.1f} GiB' if n is not None else '?'


def version_tuple(text):
    """(9, 2, 25) of '9.2.25', None for anything else."""
    m = re.match(r'^([0-9]{1,3})\.([0-9]{1,3})(?:[.-]([0-9]{1,4}))?', str(text or ''))
    return tuple(int(g or 0) for g in m.groups()) if m else None


def pve_versions(probes, versions=None):
    """{node: (major, minor, patch) or None} - the given versions first, then the
    pve-manager package of the probe."""
    out = {}
    for node, p in probes.items():
        v = version_tuple((versions or {}).get(node))
        if v is None and _ok(p, 'packages'):
            pkg = p['packages']['packages'].get('pve-manager') or {}
            v = version_tuple(pkg.get('version')) if pkg.get('installed') else None
        out[node] = v
    return out


def _vstr(v):
    return '.'.join(str(x) for x in v) if v else 'unknown'


def mixed_versions_text(known):
    """The text of mixed_pve_versions for {node: (major, minor, patch)} of more than one version.
    MK Dec 2026 - a guest that ran on pve-manager 9.2.33 or newer keeps its guest identity, and
    Proxmox VE moves it to an older node neither live nor offline (core/preflight.py)."""
    text = ('Mixed Proxmox VE versions (' + ', '.join(f'{n} {_vstr(v)}' for n, v in sorted(known.items()))
            + '): live migration to the older ones is refused and HA can move a guest back and forth.')
    older = sorted(n for n, v in known.items() if v < GUEST_IDENTITY_PVE)
    if older and max(known.values()) >= GUEST_IDENTITY_PVE:
        text += (f" A guest that ran on a node of {_vstr(GUEST_IDENTITY_PVE)} or newer keeps its guest identity, and "
                 f"Proxmox VE refuses to move it to {', '.join(older)} offline as well, until "
                 f"{'that node runs' if len(older) == 1 else 'they run'} {_vstr(GUEST_IDENTITY_PVE)} or newer; HA "
                 f"cannot place it there either.")
    return text


def _node_entry(cluster_nodes, node):
    for e in cluster_nodes or ():
        if isinstance(e, dict) and (e.get('node') or e.get('name')) == node:
            return e
    return None


def _ipv4(text):
    try:
        return str(ipaddress.IPv4Address(str(text)))
    except (ipaddress.AddressValueError, ValueError):
        return None


def _nodeid(entry):
    try:
        n = int(str(entry.get('nodeid')))
    except (TypeError, ValueError):
        return None
    return n if n >= 1 else None


def _slaves_by_map(probe, wwids=None):
    """{sdX: wwid} of the paths of the multipath maps (of `wwids`, or all of them)."""
    out = {}
    if not _ok(probe, 'blockdev'):
        return out
    for wwid, m in probe['blockdev']['maps'].items():
        if wwids is not None and wwid not in wwids:
            continue
        for s in m['slaves']:
            out[s['name']] = wwid
    return out


# ---------------------------------------------------------------------------
# the heartbeat threshold
# ---------------------------------------------------------------------------

def threshold_for(budget_s, mode=DEAD_TIME_DEFAULT):
    """The o2cb threshold for a budget in seconds: budget/2 + 1, rounded up, never below
    THRESHOLD_FLOOR, or THRESHOLD_FAST_FLOOR for the fast dead time."""
    if mode not in DEAD_TIME_MODES:
        raise ValueError(f'a dead time is one of {", ".join(DEAD_TIME_MODES)}')
    floor = THRESHOLD_FAST_FLOOR if mode == 'fast' else THRESHOLD_FLOOR
    return max(floor, math.ceil(budget_s / 2) + 1)


def dead_time(threshold):
    return (threshold - 1) * HB_INTERVAL_S


def effective_budget(probes, wwids=None):
    """How long the paths of the domain's LUNs may hold I/O before a node has to be taken
    for dead, from what the nodes run now (not from configuration files).

    Per node and map: the longest transport timeout of its paths (iSCSI: the NOP-out interval
    and timeout that notice a path gone silent, then recovery_tmo of the session; FC
    fast_io_fail_tmo, or dev_loss_tmo where fast_io_fail is off) plus one multipathd polling
    interval to notice it, plus no_path_retry checks x polling_interval of queueing once every
    path is gone. The budget is the largest of these. (The lab: NOP-out 5 + 5 s and
    replacement_timeout 5 s failed a dropped path after 15.6 s, not 5.)

    Returns {'known' bool, 'budget_s', 'needed' (budget/2 + 1), 'threshold' (needed, never
    below THRESHOLD_FLOOR), 'dead_time_s' (int|None), 'over_cap' bool, 'worst': {node, wwid,
    transport_s, transport, queue_s, polling_s}|None, 'parts': [{'node', 'kind', 'name',
    'seconds'}], 'problems': [str], 'unread': [{'node', 'text'}], 'queue_forever': [{'node',
    'wwid'}]}. 'known' is False when a node could not be read, a map's queueing could not be
    told, or a map queues forever (no_path_retry queue: no budget covers it). 'unread' holds
    the problems that are a gap in what came back rather than something the nodes run;
    'queue_forever' the maps that queue forever, which the status names on their own.

    'complete' is True only when nothing in the budget was assumed: known, every path of every
    map counted carries a timeout the node told, and multipathd told its polling interval.
    'loose' lists what kept it from that ([str]); the fast dead time goes by it."""
    problems, unread, parts, worst, best = [], [], [], None, -1
    forever, loose = [], []

    def gap(node, text):
        problems.append(text)
        unread.append({'node': node, 'text': text})

    for node in sorted(probes):
        p = probes[node]
        need = ('blockdev', 'iscsi_sys', 'fc', 'mp_extra')
        bad = [s for s in need if not _ok(p, s) and not (s == 'mp_extra' and p and p.get(s, {}).get('state') == 'absent')]
        if bad:
            gap(node, f"{node}: {', '.join(bad)} could not be read")
            continue
        maps = {w: m for w, m in p['blockdev']['maps'].items() if wwids is None or w in wwids}
        if wwids is not None:
            for w in wwids:
                if w not in maps:
                    problems.append(f'{node}: no multipath map for {w}')
        if not maps:
            continue
        mpx = p['mp_extra']
        if mpx['state'] != 'ok' or not mpx['running']:
            problems.append(f'{node}: multipathd does not run')
            continue
        poll_txt = mpx['config']['defaults'].get('polling_interval')
        polling = int(poll_txt) if poll_txt and poll_txt.isdigit() else DEFAULT_POLLING
        if not (poll_txt and poll_txt.isdigit()):
            loose.append(f'{node}: multipathd did not tell its polling_interval, {DEFAULT_POLLING} s assumed')
        # {path device: (seconds, what, (why the time to notice a silent path is missing, session) or None)}
        transport, nop_off, nop_untold = {}, set(), set()
        # MK Dec 2026 - {path device: why its timeout is not known}: a gap only where a map of the
        # domain runs over that path, never for a session or port that carries none of them
        untimed = {}
        for sid, s in p['iscsi_sys']['sessions'].items():
            if s['recovery_tmo'] is None and s['devices']:
                for dev in s['devices']:
                    untimed.setdefault(dev, f'{node}: recovery_tmo of {sid} could not be read')
                continue
            if not s['devices']:
                continue
            recv, ping, tmo = s.get('recv_tmo'), s.get('ping_tmo'), s['recovery_tmo']
            if recv is None or ping is None or not recv or not ping:
                miss = ('untold' if recv is None or ping is None else 'off', sid)
                secs, name = tmo, f"iSCSI replacement_timeout of {sid} ({s['target'] or '?'})"
            else:
                miss, secs = None, recv + ping + tmo
                name = f"iSCSI NOP-out {recv} s + {ping} s and replacement_timeout {tmo} s of {sid} ({s['target'] or '?'})"
            for dev in s['devices']:
                if secs > transport.get(dev, (-1,))[0]:
                    transport[dev] = (secs, name, miss)
        for rp_name, rp in p['fc']['rports'].items():
            t = rp['fast_io_fail_tmo']
            label = f'FC fast_io_fail_tmo of {rp_name}'
            if t is None:
                t, label = rp['dev_loss_tmo'], f'FC dev_loss_tmo of {rp_name} (fast_io_fail_tmo is off)'
            if t is None and rp['devices']:
                for dev in rp['devices']:
                    untimed.setdefault(dev, f'{node}: {rp_name} has neither fast_io_fail_tmo nor dev_loss_tmo')
                continue
            for dev in rp['devices']:
                if t > transport.get(dev, (-1,))[0]:
                    transport[dev] = (t, label, None)
        told = set()
        for wwid, m in sorted(maps.items()):
            missing = sorted({untimed[sl['name']] for sl in m['slaves'] if sl['name'] in untimed} - told)
            if missing or any(sl['name'] in untimed for sl in m['slaves']):
                for text in missing:
                    told.add(text)
                    gap(node, text)
                continue
            q = mpx['queueing'].get(wwid)
            if q is None:
                gap(node, f'{node}: multipathd did not say how {wwid} queues')
                continue
            if q['kind'] == 'queue':
                problems.append(forever_text(node, wwid))
                forever.append({'node': node, 'wwid': wwid})
                continue
            if q['kind'] == 'counting':
                problems.append(f'{node}: {wwid} has lost every path and counts down right now')
                continue
            checks = q['checks'] or 0
            found = [transport[s['name']] for s in m['slaves'] if s['name'] in transport]
            for _secs, _name, miss in found:
                if miss:
                    (nop_untold if miss[0] == 'untold' else nop_off).add(miss[1])
            bare = sorted(s['name'] for s in m['slaves'] if s['name'] not in transport)
            if found and bare:
                loose.append(f"{node}: no timeout for the path(s) {', '.join(bare[:4])} of {wwid}")
            if not found:
                # a datastore sits on iSCSI or FC; what else carries this map has no timeout here
                problems.append(f'{node}: no iSCSI session or FC port carries the paths of {wwid}')
                continue
            tr = max(found, key=lambda t: (t[0], t[1]))
            total = tr[0] + polling + checks * polling
            parts.append({'node': node, 'kind': 'transport', 'name': tr[1], 'seconds': tr[0], 'wwid': wwid})
            parts.append({'node': node, 'kind': 'queue', 'name': f'no_path_retry {checks} x polling_interval {polling} s',
                          'seconds': checks * polling, 'wwid': wwid})
            if total > best:
                best = total
                worst = {'node': node, 'wwid': wwid, 'transport_s': tr[0], 'transport': tr[1],
                         'queue_s': checks * polling, 'checks': checks, 'polling_s': polling}
        if nop_untold:
            loose.append(f"{node}: the NOP-out interval and timeout of {', '.join(sorted(nop_untold)[:4])} could not "
                         f"be read, so the time to notice a silent path is left out")
        if nop_off:
            loose.append(f"{node}: NOP-out is off on {', '.join(sorted(nop_off)[:4])}: a path that goes silent is "
                         f"noticed only when a SCSI command times out")
    known = not problems and worst is not None
    if not known:
        return {'known': False, 'budget_s': None, 'needed': None, 'threshold': None, 'dead_time_s': None,
                'over_cap': False, 'worst': worst, 'parts': parts,
                'problems': problems or ['no multipath map to measure'], 'unread': unread,
                'queue_forever': forever, 'complete': False, 'loose': loose}
    needed = math.ceil(best / 2) + 1
    thr = threshold_for(best)
    return {'known': True, 'budget_s': best, 'needed': needed, 'threshold': thr, 'dead_time_s': dead_time(thr),
            'over_cap': needed > THRESHOLD_CAP, 'worst': worst, 'parts': parts, 'problems': [], 'unread': [],
            'queue_forever': [], 'complete': not loose, 'loose': loose}


def forever_text(node, wwid):
    return f'{node}: {wwid} queues forever (no_path_retry queue)'


# ---------------------------------------------------------------------------
# the dead time: standard (floor 31) or fast (down to what the paths need)
# ---------------------------------------------------------------------------

FAST_WHY = {
    'spread': 'no array carries half or more of the heartbeat regions, so an array that stalls cannot fence a node',
    'measured': 'every node told the timeout of every path; an array that stalls longer than they say would fence '
                'the nodes, so it takes your typed acknowledgement',
    'not_spread': 'an array carries half or more of the heartbeat regions (or the array of one cannot be told), and '
                  'not every node told the timeout of every path',
    'budget_assumed': 'not every node told the timeout of every path and its polling interval, and a path failover '
                      'on a node stalls every heartbeat region there, however the regions are spread',
    'no_gain': 'the paths need the standard dead time or more already',
    'budget_unknown': 'the path timeouts cannot be worked out',
    'budget_exceeded': 'the paths need more than the highest threshold',
}
FAST_ACK = 'dead time {seconds} s'


def array_loss_tolerated(counts, total):
    """Whether every node keeps running when any one array is lost: counts {array: regions}
    as per_array gives them ('?' for a region whose array cannot be told), total the region
    count. o2hb fences once half or more of its regions failed, so no array may carry more
    than tolerance(total) of them; with one or two regions that is none, so they never do."""
    if type(total) is not int or not counts or sum(counts.values()) != total:
        return False
    if any(not a or a == '?' for a in counts):
        return False
    return all(c <= tolerance(total) for c in counts.values())


def budget_measured(budget, nodes, probes):
    """The budget covers every one of `nodes`, each read, and assumed nothing (complete)."""
    nodes = list(nodes or ())
    return bool(budget.get('known') and budget.get('complete') and nodes
                and all((probes.get(n) or {}).get('readable') for n in nodes))


def fast_dead_time(budget, *, counts, total, nodes, probes):
    """What the fast dead time gives and whether it may be chosen: only where every node
    measured its whole path budget (budget_measured), since the fast one ends with it; then
    where the regions sit so that no single array can fence a node, else only with the
    admin's typed acknowledgement (ack). Never where it gives nothing over the standard one.

    {'allowed', 'why' (a FAST_WHY key), 'ack', 'threshold', 'seconds' (of fast),
    'standard_threshold', 'standard_seconds'}; the numbers are None without a budget."""
    out = {'allowed': False, 'why': 'budget_unknown', 'ack': False, 'threshold': None, 'seconds': None,
           'standard_threshold': None, 'standard_seconds': None}
    if not budget.get('known'):
        return out
    std, fast = threshold_for(budget['budget_s']), threshold_for(budget['budget_s'], 'fast')
    out.update(threshold=fast, seconds=dead_time(fast), standard_threshold=std, standard_seconds=dead_time(std))
    if budget.get('over_cap') or fast > THRESHOLD_CAP:
        return dict(out, why='budget_exceeded')
    if fast >= std:
        return dict(out, why='no_gain')
    measured = budget_measured(budget, nodes, probes)
    if array_loss_tolerated(counts, total):
        # the spread covers an array that stalls, not a failover on a node: that one has to
        # end within the dead time, so the paths are measured here as well
        return dict(out, allowed=True, why='spread') if measured else dict(out, why='budget_assumed')
    if measured:
        return dict(out, allowed=True, why='measured', ack=True)
    return dict(out, why='not_spread')


def dead_time_view(mode, threshold, budget, fast):
    """The dead time of a domain as the status and the plans show it."""
    return {'mode': mode, 'threshold': threshold,
            'seconds': dead_time(threshold) if type(threshold) is int else None,
            'fast_allowed': fast['allowed'], 'fast_why': fast['why'], 'fast_ack': fast['ack'],
            'budget_s': budget.get('budget_s') if budget.get('known') else None,
            'fast_threshold': fast['threshold'], 'fast_seconds': fast['seconds'],
            'standard_threshold': fast['standard_threshold'], 'standard_seconds': fast['standard_seconds']}


def dead_time_basis(view):
    """What a domain row keeps of the dead time view of a plan: why the fast one was allowed
    (spread or measured), '' for the standard one."""
    return (view.get('fast_why') or '') if view.get('mode') == 'fast' else ''


def fast_refusal(fast):
    """The refusal of a plan that asks for the fast dead time where it is not allowed."""
    secs = f" ({fast['seconds']} s instead of {fast['standard_seconds']} s)" if fast['seconds'] else ''
    fix = ('have every node tell the timeout of each path and its multipathd polling_interval'
           if fast['why'] == 'budget_assumed' else 'spread the heartbeat regions over three arrays or more')
    return item('dead_time_fast_refused', 'refusal',
                f"The fast dead time{secs} is not possible here: {FAST_WHY[fast['why']]}. Keep the standard "
                f"dead time, or {fix}.", why=fast['why'])


def budget_said(budget):
    """'paths hold I/O up to N s on <node>: <what it is made of>' of a known budget, so the
    plans and the status say where the number comes from."""
    w = budget.get('worst') or {}
    said = f"paths hold I/O up to {budget.get('budget_s')} s on {w.get('node') or '?'}"
    if w.get('transport'):
        said += (f": {w['transport']}, {w['transport_s']} s, then polling_interval {w['polling_s']} s and "
                 f"{w['checks']} no_path_retry checks x {w['polling_s']} s")
    return said


def fast_planned(budget, fast):
    """The info of a plan that sets the fast dead time; the threshold_planned of preflight
    goes by the standard one."""
    return item('threshold_planned', 'info',
                f"Threshold {fast['threshold']}, the fast dead time: a node counts as dead after {fast['seconds']} s "
                f"instead of {fast['standard_seconds']} s ({budget_said(budget)}); {FAST_WHY[fast['why']]}.",
                threshold=fast['threshold'], needed=budget.get('needed'), dead_time_s=fast['seconds'],
                budget_s=budget['budget_s'], mode='fast')


def budget_items(budget, *, preflight=True, configured=None, chosen=True):
    """The items of an effective_budget(): before a change an unknown or too large budget is
    a refusal; for a running domain (configured = its threshold) a warning when the paths
    now need more than it gives. chosen=False: no LUN is picked yet and every map of the
    nodes was counted, so neither refuses."""
    final = 'refusal' if preflight and chosen else 'warning'
    if not budget['known']:
        what = '; '.join(budget['problems'][:4])
        if preflight and not chosen:
            return [item('threshold_budget_unknown', 'info',
                         f'The heartbeat threshold is worked out once the LUNs are chosen ({what}).',
                         problems=budget['problems'])]
        return [item('threshold_budget_unknown', final,
                     f'The heartbeat threshold cannot be worked out: {what}', problems=budget['problems'])]
    w = budget['worst']
    if budget['over_cap']:
        return [item('threshold_budget_exceeded', final,
                     f"The paths can hold I/O for {budget['budget_s']} s ({w['transport']} {w['transport_s']} s, "
                     f"{w['checks']} no_path_retry checks x {w['polling_s']} s on {w['node']}), which needs a "
                     f"threshold of {budget['threshold']}; o2cb allows {THRESHOLD_CAP} ({dead_time(THRESHOLD_CAP)} s). "
                     f"Lower these values first.", node=w['node'], wwid=w['wwid'],
                     budget_s=budget['budget_s'], threshold=budget['threshold'])]
    # the floor is what PegaProx plans with; a domain that runs below it but above what its
    # paths need cannot be fenced by a failover, so drift is measured against the need
    needed = budget.get('needed') or budget['threshold']
    if configured is not None and configured < needed:
        return [item('threshold_drift', 'warning',
                     f"The paths now need a threshold of {needed} ({budget['budget_s']} s on {w['node']}), "
                     f"the domain runs with {configured}: a path failover can fence a node.",
                     node=w['node'], threshold=needed, configured=configured)]
    if preflight:
        raised = f", raised from {needed} to o2cb's default" if budget['threshold'] > needed else ''
        return [item('threshold_planned', 'info',
                     f"Threshold {budget['threshold']}{raised}: a node counts as dead after {budget['dead_time_s']} s "
                     f"({budget_said(budget)}).",
                     threshold=budget['threshold'], needed=needed, dead_time_s=budget['dead_time_s'],
                     budget_s=budget['budget_s'])]
    return []


# ---------------------------------------------------------------------------
# firewall
# ---------------------------------------------------------------------------

def ipset_name(cluster_name):
    return f'pegaprox-ocfs2-{cluster_name}'.lower()


def _dport_has(dport, port):
    for part in str(dport or '').split(','):
        a, sep, b = part.partition(':')
        try:
            if (int(a) <= port <= int(b)) if sep else int(a) == port:
                return True
        except ValueError:
            continue
    return False


def firewall_items(cluster_name, probes, node_ips, *, preflight=False):
    """The PVE firewall against o2net: the IPSet pegaprox-ocfs2-<cluster name> with every
    domain node's o2net address and an enabled cluster rule IN ACCEPT TCP 7777 from it.
    Before the domain exists both are planned (info); for a running domain a missing rule is
    a warning even while the firewall is off - switching it on would cut o2net and fence
    every node after about three minutes."""
    fw = None
    for node in sorted(probes):
        p = probes[node]
        if _ok(p, 'cluster_fw'):
            fw = p['cluster_fw']
            break
    if fw is None:
        return [item('firewall_unknown', 'warning', 'The cluster firewall configuration could not be read on any node.')]
    parsed = fw['parsed'] or {'options': {}, 'ipsets': {}, 'rules': []}
    enabled = str(parsed['options'].get('enable', '0')).strip() in TRUE
    name = ipset_name(cluster_name) if cluster_name else 'pegaprox-ocfs2-<cluster name>'
    members = set(parsed['ipsets'].get(name, []))
    rule = any(r['enabled'] and (r['dir'] or '').upper() == 'IN' and (r['action'] or '').upper() == 'ACCEPT'
               and (r['source'] or '').lower() in (f'+{name}', f'+dc/{name}')
               and (r['proto'] or '').lower() == 'tcp' and _dport_has(r['dport'], O2NET_PORT)
               for r in parsed['rules'])
    missing_ips = sorted(ip for ip in node_ips.values() if ip and ip not in members)
    if preflight:
        state = 'on' if enabled else 'off'
        return [item('firewall_rule_planned', 'info',
                     f'The cluster firewall is {state}; PegaProx adds the IPSet {name} and a rule for TCP {O2NET_PORT} '
                     f'before o2cb starts, so switching it on later does not cut o2net.', enabled=enabled)]
    out = []
    if not rule:
        out.append(item('firewall_rule_missing', 'warning',
                        f"No enabled cluster firewall rule lets TCP {O2NET_PORT} in from +{name}"
                        f"{' and the firewall is on' if enabled else '; switching the firewall on would fence every node'}.",
                        enabled=enabled))
    if missing_ips:
        out.append(item('firewall_ipset_incomplete', 'warning',
                        f"The IPSet {name} lacks {', '.join(missing_ips)}.", missing=missing_ips))
    return out


# ---------------------------------------------------------------------------
# preflight
# ---------------------------------------------------------------------------

def _kernel_series(k):
    m = re.match(r'^([0-9]+\.[0-9]+)', k or '')
    return m.group(1) if m else None


def preflight(nodes, probes, cluster_nodes, *, cluster_name=None, max_nodes=MAX_NODES, wwids=None,
              storages=None, versions=None):
    """Whether these nodes can form an OCFS2 domain (or, with cluster_name, still are a sound
    one). nodes: candidate node names; probes: {node: probe result} (a full or a health probe);
    cluster_nodes as /cluster/config/nodes; wwids: the LUNs chosen so far (heartbeat and data),
    to count their paths in the threshold budget; storages as /storage.

    Returns {'ok' bool (no refusal), 'items' [...], 'budget' effective_budget(),
    'versions' {node: str}}."""
    items = []
    nodes = list(nodes or [])
    if len(set(nodes)) != len(nodes):
        items.append(item('node_listed_twice', 'refusal', 'A node is listed twice.'))
    nodes = sorted(set(nodes))
    if len(nodes) < MIN_NODES:
        items.append(item('domain_too_small', 'refusal',
                          f'A domain needs at least {MIN_NODES} nodes, {len(nodes)} given: with two, a split '
                          f'fences both sides. {TWO_NODES_WHY}', count=len(nodes)))
    elif len(nodes) > max_nodes:
        items.append(item('domain_too_large', 'refusal',
                          f'A domain has at most {max_nodes} nodes, {len(nodes)} given; split them into domains.',
                          count=len(nodes), limit=max_nodes))
    elif len(nodes) % 2 == 0:
        items.append(item('domain_even_size', 'warning',
                          f'{len(nodes)} nodes: when half of them lose the other half, the half with the lowest '
                          f'node number survives.', count=len(nodes)))
    if len(nodes) == MIN_NODES:
        items.append(item('domain_three_nodes', 'info',
                          'With 3 nodes, maintenance of one leaves no room for a failure; 4 keep 3 during it.'))

    readable = {}
    for node in nodes:
        p = probes.get(node)
        if not p or not p.get('readable'):
            why = (p or {}).get('error') or 'no answer'
            items.append(item('probe_unreadable', 'refusal', f'{node} could not be read: {why}', node=node))
            continue
        readable[node] = p

    ips = {}
    for node in nodes:
        entry = _node_entry(cluster_nodes, node)
        if entry is None:
            items.append(item('node_not_in_cluster', 'refusal', f'{node} is not a node of this cluster.', node=node))
            continue
        nid = _nodeid(entry)
        if nid is None:
            items.append(item('nodeid_unreadable', 'refusal', f'The corosync node id of {node} cannot be read.', node=node))
        elif nid > 254:
            items.append(item('o2cb_number_differs', 'info',
                              f'{node} has corosync node id {nid}; o2cb numbers end at 254, so it gets a free one.',
                              node=node, nodeid=nid))
        raw = entry.get('ring0_addr') or entry.get('link0')
        ip = _ipv4(raw) if raw else None
        if not raw:
            items.append(item('link0_missing', 'refusal', f'{node} has no corosync link 0 address.', node=node))
        elif ip is None:
            items.append(item('link0_not_ipv4', 'refusal',
                              f'The corosync link 0 address of {node} ({str(raw)[:64]}) is no IPv4 address; o2net '
                              f'needs one.', node=node))
        else:
            ips[node] = ip
        if entry.get('ring1_addr') or entry.get('link1'):
            items.append(item('corosync_second_link', 'warning',
                              f'{node} has a second corosync link; o2net uses link 0 only, so a failure of link 0 '
                              f'fences the node while corosync stays up.', node=node))

    for node, p in sorted(readable.items()):
        items.extend(_node_preflight(node, p, ips.get(node), cluster_name))

    vers = pve_versions(readable, versions)
    known = {n: v for n, v in vers.items() if v}
    for node in readable:
        v = vers.get(node)
        if v is None:
            items.append(item('pve_version_unknown', 'refusal', f'The Proxmox VE version of {node} cannot be read.',
                              node=node))
        elif v < (9, 0, 0):
            items.append(item('pve_version_too_old', 'refusal',
                              f'{node} runs Proxmox VE {_vstr(v)}; OCFS2 datastores need 9.0 or newer.', node=node))
    if len(set(known.values())) > 1:
        items.append(item('mixed_pve_versions', 'warning', mixed_versions_text(known),
                          versions={n: _vstr(v) for n, v in known.items()}))

    series = {n: _kernel_series(p['host']['kernel']) for n, p in readable.items() if _ok(p, 'host')}
    if len(set(s for s in series.values() if s)) > 1:
        items.append(item('mixed_kernel_series', 'warning',
                          'The nodes run different kernel series (' + ', '.join(f'{n} {s}' for n, s in sorted(series.items()))
                          + '): mixed kernels were only tried within one series.'))

    budget = effective_budget(readable, set(wwids) if wwids else None) if readable else \
        {'known': False, 'problems': ['no node could be read'], 'parts': [], 'worst': None}
    items.extend(budget_items(budget, preflight=True, chosen=bool(wwids)))

    if readable:
        items.extend(firewall_items(cluster_name, readable, ips, preflight=True))
    if wwids:
        items.extend(_pve_allowlist_items(readable, wwids))
        from pegaprox.core import ocfs2_regions
        items.append(regions_planned(ocfs2_regions.want_count(len(set(wwids)), REGION_TARGET), len(set(wwids))))
    return {'ok': not refused(items), 'items': items, 'budget': budget,
            'versions': {n: _vstr(v) for n, v in vers.items()}}


def regions_planned(k, luns):
    """The info that k of `luns` LUNs would carry a heartbeat region. The preflight counts with
    the default target and takes every LUN as able to; a create plan says what its own region
    plan chose (MK Dec 2026)."""
    return item('regions_planned', 'info',
                f'{k} of these {luns} LUN(s) would carry a heartbeat region; the domain then may lose '
                f'{max(tolerance(k), 0)} of them without fencing.', count=k, tolerance=tolerance(k))


def _node_preflight(node, p, ip, cluster_name):
    out = []
    need = ('host', 'packages', 'modules', 'cluster_conf', 'o2cb_conf', 'configfs', 'iscsi_sys',
            'multipath', 'blockdev', 'net')
    for sec in need:
        if not _ok(p, sec) and not (sec == 'multipath' and p.get(sec, {}).get('state') == 'absent'):
            out.append(item('probe_part_unreadable', 'refusal',
                            f"{node}: {sec} could not be read ({p.get(sec, {}).get('error') or 'unknown'}).",
                            node=node, section=sec))
    if _ok(p, 'host') and p['host']['hostname'] != node:
        out.append(item('hostname_mismatch', 'refusal',
                        f"The short host name of {node} is {p['host']['hostname']}; o2cb names nodes by it, it must "
                        f"equal the node name.", node=node, hostname=p['host']['hostname']))
    if _ok(p, 'configfs'):
        others = sorted(c for c in p['configfs']['clusters'] if c != cluster_name)
        if others:
            out.append(item('o2cb_cluster_active', 'refusal',
                            f"{node} is online in the o2cb cluster {', '.join(others)}; a node runs one o2cb cluster.",
                            node=node, clusters=others))
    if _ok(p, 'cluster_conf') and p['cluster_conf']['present']:
        parsed = p['cluster_conf']['parsed']
        names = sorted({c.get('name') for c in (parsed or {}).get('clusters', []) if c.get('name')})
        if parsed is None:
            out.append(item('cluster_conf_unreadable', 'refusal',
                            f'/etc/ocfs2/cluster.conf on {node} cannot be read; it is not PegaProx\'s to overwrite.',
                            node=node))
        elif any(n != cluster_name for n in names):
            out.append(item('cluster_conf_other_cluster', 'refusal',
                            f"/etc/ocfs2/cluster.conf on {node} describes the cluster {', '.join(names)}.",
                            node=node, clusters=names))
    if _ok(p, 'o2cb_conf') and p['o2cb_conf']['sysconfig']:
        out.append(item('sysconfig_o2cb_present', 'refusal',
                        f'{node} has /etc/sysconfig/o2cb; o2cb would take its values over /etc/default/o2cb.', node=node))
    if _ok(p, 'modules'):
        m = p['modules']
        if not m['running_ok']:
            out.append(item('kernel_module_missing', 'refusal',
                            f"The running kernel {m['running']} of {node} has no ocfs2 or ocfs2_stack_o2cb module.",
                            node=node, kernel=m['running']))
        if m['newest'] and m['newest'] != m['running'] and m['newest_ok'] is False:
            out.append(item('newest_kernel_module_missing', 'warning',
                            f"The newest installed kernel {m['newest']} of {node} has no OCFS2 modules: after a reboot "
                            f"into it the node cannot mount.", node=node, kernel=m['newest']))
    if _ok(p, 'packages'):
        pk = p['packages']['packages']
        missing = [n for n in REQUIRED_PACKAGES if not pk[n]['installed']]
        broken = [n for n in REQUIRED_PACKAGES if pk[n]['broken']]
        if broken:
            out.append(item('package_broken', 'refusal',
                            f"{node}: {', '.join(broken)} is half installed ({pk[broken[0]]['status']}).",
                            node=node, packages=broken))
        if missing:
            out.append(item('package_install_needed', 'info',
                            f"{node} needs {', '.join(missing)}; PegaProx installs them only with your consent.",
                            node=node, packages=missing, consent='package_install'))
    if _ok(p, 'multipath'):
        mp = p['multipath']
        if mp['package_installed'] and not mp['running']:
            out.append(item('multipathd_not_running', 'warning', f'multipath-tools is installed on {node} but multipathd '
                            f'does not run; there are no maps to put a datastore on.', node=node))
        if mp['managed_by_pve'] is True:
            out.append(item('multipath_managed_by_pve', 'warning',
                            f'Proxmox VE manages multipath on {node}: the domain\'s LUNs must stay on its multipath list '
                            f'(Datacenter > SAN), or a change there removes their maps.', node=node))
        elif mp['managed_by_pve'] is None and mp['running']:
            out.append(item('multipath_owner_unknown', 'warning',
                            f'Whether Proxmox VE manages multipath on {node} cannot be told (/etc/pve not mounted).',
                            node=node))
    if _ok(p, 'iscsi_sys'):
        extra = sorted({f for d, fs in p['iscsi_sys']['ifaces'].items() for f in fs if f != 'default'})
        if extra:
            out.append(item('iscsi_extra_iface', 'refusal',
                            f"{node} has iSCSI interface records {', '.join(extra)}: Proxmox VE's iSCSI storage logs in "
                            f"over every one of them after a reboot and LUNs it uses without multipath get a second "
                            f"path. Remove them first.", node=node, ifaces=extra))
        out.extend(_multi_session_items(node, p))
    if _ok(p, 'net') and ip:
        addrs = p['net']['addrs']
        if ip not in addrs:
            out.append(item('link0_not_on_node', 'refusal',
                            f'{node} does not carry its corosync link 0 address {ip}.', node=node, ip=ip))
        elif not _bonded(p['net']['ifaces'], addrs[ip]):
            out.append(item('link0_single_nic', 'warning',
                            f'o2net on {node} runs over {addrs[ip]}, which is not a bond: one NIC failure fences the '
                            f'node.', node=node, iface=addrs[ip]))
        if p['net']['listen_7777'] and not (_ok(p, 'configfs') and cluster_name in p['configfs']['clusters']):
            out.append(item('port_7777_in_use', 'refusal',
                            f'Something listens on TCP {O2NET_PORT} on {node} already; o2net needs that port.',
                            node=node))
    return out


def _bonded(ifaces, name, depth=0):
    i = ifaces.get(name)
    if not i or depth > 4:
        return False
    if i['kind'] == 'bond':
        return True
    return i['kind'] in ('bridge', 'vlan') and any(_bonded(ifaces, low, depth + 1) for low in i['lower'])


def _multi_session_items(node, p):
    """A target with more than one session whose LUNs are not multipath maps: the second
    session is a second path that nothing joins."""
    slaves = _slaves_by_map(p)
    by_target = {}
    for sid, s in p['iscsi_sys']['sessions'].items():
        by_target.setdefault(s['target'] or '?', []).append(s)
    out = []
    for target, sessions in sorted(by_target.items()):
        if len(sessions) < 2:
            continue
        loose = sorted({d for s in sessions for d in s['devices'] if d not in slaves})
        if loose:
            out.append(item('iscsi_multi_session_without_multipath', 'refusal',
                            f"{node} has {len(sessions)} sessions to {target} and its devices {', '.join(loose[:6])} "
                            f"are no multipath paths: LVM or a guest sees the same LUN twice.",
                            node=node, target=target, devices=loose))
    return out


def _pve_allowlist_items(probes, wwids):
    out = []
    for node, p in sorted(probes.items()):
        if not _ok(p, 'multipath') or p['multipath']['managed_by_pve'] is not True or not _ok(p, 'mp_extra'):
            continue
        listed = set(p['mp_extra']['pve_wwids'])
        missing = sorted(w for w in wwids if w not in listed)
        if missing:
            out.append(item('wwid_not_in_pve_allowlist', 'warning',
                            f"On {node} the LUNs {', '.join(missing)} are not on Proxmox VE's multipath list as far as "
                            f"its files could be read.", node=node, wwids=missing))
    return out


# ---------------------------------------------------------------------------
# LUN candidates
# ---------------------------------------------------------------------------

def _storage_text(entry):
    return ' '.join(str(v) for k, v in entry.items() if k not in ('digest',)).lower()


def _lun_targets(p, wwid):
    """The iSCSI targets whose sessions carry a path of this map."""
    if not _ok(p, 'iscsi_sys') or not _ok(p, 'blockdev'):
        return set()
    m = p['blockdev']['maps'].get(wwid) or {}
    paths = {s['name'] for s in m.get('slaves', [])}
    return {s['target'] for s in p['iscsi_sys']['sessions'].values() if s['target'] and paths & set(s['devices'])}


def _ocfs2_rows_by_wwid(p):
    """{wwid: [rows of mounted.ocfs2 -d]} - a row of a path and the row of its map belong to
    the same LUN; rows on devices that are no map or path stay under None."""
    out = {}
    if not _ok(p, 'ocfs2_devs') or not _ok(p, 'blockdev'):
        return out
    slaves = _slaves_by_map(p)
    maps = p['blockdev']['maps']
    by_dm = {m['dm']: w for w, m in maps.items()}
    for row in p['ocfs2_devs']['rows']:
        dev = row['device']
        base = posixpath.basename(dev)
        w = None
        if dev.startswith('/dev/mapper/') and base in maps:
            w = base
        elif dev.startswith('/dev/disk/by-id/dm-uuid-mpath-') and dev[len('/dev/disk/by-id/dm-uuid-mpath-'):] in maps:
            w = dev[len('/dev/disk/by-id/dm-uuid-mpath-'):]
        elif base in by_dm:
            w = by_dm[base]
        elif base in slaves:
            w = slaves[base]
        out.setdefault(w, []).append(row)
    return out


def lun_candidates(nodes, probes, *, storages=(), foreign=None, domain_wwids=(), labels=None):
    """Every LUN that is a multipath map on at least one of `nodes`, by WWID, with what keeps
    it from becoming a datastore or heartbeat LUN. Needs full probes (signatures, pvs,
    mounted.ocfs2); a health probe leaves the signature checks unknown, which refuses.

    foreign: {wwid: 'where it is used'} - in storage.cfg of another PegaProx cluster or in
    another domain of the database; domain_wwids: LUNs this domain uses already.

    labels: {wwid: array} an admin named.

    Returns [{'wwid', 'size_bytes', 'vendor', 'model', 'serial', 'eligible' bool,
    'nodes': {node: {'present', 'dm', 'size_bytes', 'active_paths', 'total_paths'}},
    'region': {node: {'cluster', 'uuid'}} (where a heartbeat region runs on it), 'array'
    {'key', 'label', 'evidence', 'source'}, 'refusals': [items]}], sorted by WWID."""
    nodes = sorted(set(nodes or []))
    wwids = set()
    for n in nodes:
        p = probes.get(n)
        if _ok(p, 'blockdev'):
            wwids.update(p['blockdev']['maps'])
    used = {}
    for e in storages or ():
        if isinstance(e, dict):
            used[e.get('storage') or '?'] = e
    clone_uuids = {}
    for n in nodes:
        for w, rows in _ocfs2_rows_by_wwid(probes.get(n)).items():
            for r in rows:
                clone_uuids.setdefault(r['uuid'], set()).add(w)
    from pegaprox.core import ocfs2_regions
    arrays = ocfs2_regions.lun_arrays({n: probes[n] for n in nodes if _ok(probes.get(n), 'blockdev')},
                                      sorted(wwids), labels)
    out = []
    for wwid in sorted(wwids):
        a = arrays.get(wwid) or {}
        lun = {'wwid': wwid, 'size_bytes': None, 'vendor': None, 'model': None, 'serial': None,
               'nodes': {}, 'refusals': [], 'region': {},
               'array': {k: a.get(k) for k in ('key', 'label', 'evidence', 'source')}}
        refs = lun['refusals']
        idents = {}
        for n in nodes:
            p = probes.get(n)
            entry = {'present': False, 'dm': None, 'size_bytes': None, 'active_paths': None, 'total_paths': None}
            lun['nodes'][n] = entry
            if not p or not p.get('readable') or not _ok(p, 'blockdev'):
                refs.append(item('lun_unreadable', 'refusal', f'{n} could not be read.', node=n, wwid=wwid))
                continue
            m = p['blockdev']['maps'].get(wwid)
            if m is None:
                refs.append(item('lun_missing_on_node', 'refusal', f'{wwid} is no multipath map on {n}.',
                                 node=n, wwid=wwid))
                continue
            entry.update(present=True, dm=m['dm'], size_bytes=m['size_bytes'])
            ident = {(s['vendor'], s['model'], s['serial']) for s in m['slaves']}
            idents[n] = ident
            if len(ident) > 1:
                refs.append(item('lun_identity_differs', 'refusal',
                                 f'The paths of {wwid} on {n} report different vendors, models or serials.',
                                 node=n, wwid=wwid))
            refs.extend(_lun_paths(n, p, wwid, entry))
            refs.extend(_lun_node_refusals(n, p, wwid, m, used, lun['region']))
        sizes = {e['size_bytes'] for e in lun['nodes'].values() if e['present']}
        if None in sizes:
            refs.append(item('lun_size_unknown', 'refusal', f'The size of {wwid} could not be read on every node.',
                             wwid=wwid))
        elif len(sizes) > 1:
            refs.append(item('lun_size_differs', 'refusal',
                             f"{wwid} has different sizes on the nodes ({', '.join(_gib(s) for s in sorted(sizes))}): "
                             f"a node has not rescanned.", wwid=wwid))
        elif sizes:
            lun['size_bytes'] = sizes.pop()
        all_ids = set().union(*idents.values()) if idents else set()
        if len(all_ids) > 1:
            refs.append(item('lun_identity_differs', 'refusal',
                             f'{wwid} reports different vendors, models or serials on different nodes.', wwid=wwid))
        elif all_ids:
            lun['vendor'], lun['model'], lun['serial'] = next(iter(all_ids))
        for uuid, ws in clone_uuids.items():
            if wwid in ws and len(ws - {None}) > 1:
                others = sorted(w for w in ws if w and w != wwid)
                refs.append(item('lun_ocfs2_clone', 'refusal',
                                 f'{wwid} carries the OCFS2 {uuid} that {", ".join(others)} carries as well: a copy '
                                 f'of a LUN, mounting both corrupts them.', wwid=wwid, uuid=uuid))
        if wwid in set(domain_wwids or ()):
            refs.append(item('lun_in_domain', 'refusal', f'{wwid} is a LUN of this domain already.', wwid=wwid))
        if foreign and wwid in foreign:
            refs.append(item('lun_used_elsewhere', 'refusal', f'{wwid} is in use elsewhere: {foreign[wwid]}.',
                             wwid=wwid))
        # a warning stays visible, it does not keep the LUN from being picked
        lun['eligible'] = not refused(refs)
        out.append(lun)
    return out


def _lun_paths(n, p, wwid, entry):
    if not _ok(p, 'multipath'):
        return [item('lun_unreadable', 'refusal', f'The multipath state of {n} could not be read.', node=n, wwid=wwid)]
    dev = next((d for d in p['multipath']['devices'] if d['wwid'] == wwid), None)
    if dev is None:
        return [item('lun_missing_on_node', 'refusal', f'multipathd on {n} does not list {wwid}.', node=n, wwid=wwid)]
    entry['active_paths'], entry['total_paths'] = dev['active_paths'], dev['total_paths']
    if dev['active_paths'] < 1:
        return [item('lun_no_active_path', 'refusal', f'{wwid} has no active path on {n}.', node=n, wwid=wwid)]
    if dev['active_paths'] < 2:
        return [item('lun_single_path', 'refusal',
                     f'{wwid} has {dev["active_paths"]} active path of {dev["total_paths"]} on {n}; a datastore needs '
                     f'at least 2 so that one failure does not take the node out.', node=n, wwid=wwid,
                     active=dev['active_paths'])]
    return []


def _lun_node_refusals(n, p, wwid, m, used, region=None):
    out = []
    # a heartbeat region runs on the map or one of its paths: whatever the signatures say (a
    # data LUN carries an OCFS2 anyway), formatting it fences every node of that cluster
    devs_of = {m['dm']} | {s['name'] for s in m['slaves']}
    cf = p.get('configfs') or {}
    for cname, c in sorted((cf.get('clusters') or {}).items() if cf.get('state') == 'ok' else ()):
        for u, r in sorted((c.get('regions') or {}).items()):
            if r.get('dev') in devs_of:
                if region is not None:
                    region[n] = {'cluster': cname, 'uuid': u}
                out.append(item('lun_is_region', 'refusal',
                                f'{wwid} carries the heartbeat region {u} of the cluster {cname} on {n}.',
                                node=n, wwid=wwid, cluster=cname))
    if m['holders']:
        out.append(item('lun_has_holders', 'refusal', f"{wwid} is held by {', '.join(m['holders'])} on {n}.",
                        node=n, wwid=wwid))
    devs = {m['dm'], wwid} | {s['name'] for s in m['slaves']}
    if m['maj_min'] and m['maj_min'] in p['blockdev']['mounted']:
        out.append(item('lun_mounted', 'refusal', f'{wwid} is mounted on {n}.', node=n, wwid=wwid))
    if any(posixpath.basename(s) in devs or s == f'/dev/mapper/{wwid}' for s in p['blockdev']['swaps']):
        out.append(item('lun_mounted', 'refusal', f'{wwid} is swap on {n}.', node=n, wwid=wwid))

    sig = p.get('signatures') or {}
    if sig.get('state') != 'ok' or m['dm'] not in sig['maps']:
        why = 'late' if sig.get('state') == 'ok' and m['dm'] in sig.get('late', []) else 'not read'
        out.append(item('lun_unreadable', 'refusal',
                        f'The signatures of {wwid} on {n} could not be read ({why}).', node=n, wwid=wwid))
    else:
        s = sig['maps'][m['dm']]
        if s['wipefs']['state'] != 'ok' or s['blkid']['state'] != 'ok':
            state = 'hangs' if 'hanging' in (s['wipefs']['state'], s['blkid']['state']) else 'failed'
            out.append(item('lun_unreadable', 'refusal', f'Reading the signatures of {wwid} on {n} {state}.',
                            node=n, wwid=wwid))
        else:
            types = sorted({r['type'] for r in s['wipefs']['rows']} | {s['blkid']['values'].get('TYPE', '')} - {''})
            pt = s['blkid']['values'].get('PTTYPE') or next((t for t in types if t in PTTYPES), None)
            if pt:
                out.append(item('lun_has_partition_table', 'refusal', f'{wwid} has a {pt} partition table on {n}.',
                                node=n, wwid=wwid))
            if 'ocfs2' in types:
                lab = s['blkid']['values'].get('LABEL')
                out.append(item('lun_has_ocfs2', 'refusal',
                                f"{wwid} holds an OCFS2{' labelled ' + lab if lab else ''} on {n}.", node=n, wwid=wwid))
            if 'LVM2_member' in types:
                out.append(item('lun_is_lvm_pv', 'refusal', f'{wwid} is an LVM physical volume on {n}.',
                                node=n, wwid=wwid))
            rest = [t for t in types if t not in ('ocfs2', 'LVM2_member') and t not in PTTYPES]
            if rest:
                out.append(item('lun_has_signature', 'refusal', f"{wwid} carries {', '.join(rest)} on {n}.",
                                node=n, wwid=wwid, types=rest))
    pvs = p.get('pvs') or {}
    if pvs.get('state') != 'ok':
        out.append(item('lun_unreadable', 'refusal', f'The LVM physical volumes of {n} could not be read.',
                        node=n, wwid=wwid))
    else:
        vgs = sorted({pv['vg'] or '-' for pv in pvs['pvs'] if pv['dev'] in devs})
        if vgs:
            out.append(item('lun_is_lvm_pv', 'refusal', f"{wwid} is in the volume group {', '.join(vgs)} on {n}.",
                            node=n, wwid=wwid, vgs=vgs))
            for sid, e in used.items():
                if e.get('type') == 'lvm' and e.get('vgname') in vgs:
                    out.append(item('lun_in_storage_cfg', 'refusal', f'{wwid} carries the storage {sid}.',
                                    node=n, wwid=wwid, storage=sid))
    rows = _ocfs2_rows_by_wwid(p).get(wwid) or []
    if (p.get('ocfs2_devs') or {}).get('state') != 'ok' and (p.get('ocfs2_devs') or {}).get('state') != 'absent':
        out.append(item('lun_unreadable', 'refusal', f'mounted.ocfs2 could not scan {n}.', node=n, wwid=wwid))
    elif rows and not any(i['code'] == 'lun_has_ocfs2' for i in out):
        clusters = sorted({r['cluster'] or '-' for r in rows})
        out.append(item('lun_has_ocfs2', 'refusal', f"{wwid} holds an OCFS2 of the cluster {', '.join(clusters)} on {n}.",
                        node=n, wwid=wwid))
    for sid, e in used.items():
        if wwid.lower() in _storage_text(e):
            out.append(item('lun_in_storage_cfg', 'refusal', f'{wwid} is named in the storage {sid}.',
                            node=n, wwid=wwid, storage=sid))
    targets = _lun_targets(p, wwid)
    for sid, e in used.items():
        if e.get('type') == 'iscsi' and e.get('target') in targets:
            content = {c.strip() for c in str(e.get('content') or '').split(',') if c.strip()}
            out.append(item('lun_target_in_pve_iscsi', 'refusal' if 'images' in content else 'warning',
                            f"{wwid} sits on the target {e.get('target')} of the iSCSI storage {sid}"
                            f"{', which hands its LUNs to guests' if 'images' in content else ''}.",
                            node=n, wwid=wwid, storage=sid))
    # one item per code and node is enough
    seen, uniq = set(), []
    for i in out:
        key = (i['code'], i.get('storage'))
        if key not in seen:
            seen.add(key)
            uniq.append(i)
    return uniq


# ---------------------------------------------------------------------------
# the deep check of one LUN
# ---------------------------------------------------------------------------

def deep_check_items(node, res, *, size_bytes=None):
    """Refusals from a parse_deep() result of one node. Nothing read means nothing known:
    every part that did not come back refuses. size_bytes: the size the LUN list showed."""
    w = res.get('wwid')
    out = [item('deep_masking', 'info',
                'These checks catch data in the places they read; only LUN masking on the array to exactly the '
                'domain nodes rules out use by another host for sure.', node=node, wwid=w)]
    if not res.get('readable'):
        out.append(item('deep_unreadable', 'refusal', f"The deep check on {node} gave no answer: {res.get('error')}",
                        node=node, wwid=w))
        return out
    if res['dm'] is None:
        out.append(item('deep_no_map', 'refusal', f'{w} is no multipath map on {node}.', node=node, wwid=w))
        return out
    if res['size_bytes'] is None or res['size_bytes'] < 32 * 1024 * 1024:
        out.append(item('deep_size_unknown', 'refusal', f'The size of {w} on {node} could not be read.', node=node, wwid=w))
    elif size_bytes is not None and res['size_bytes'] != size_bytes:
        out.append(item('deep_size_differs', 'refusal',
                        f"{w} is {_gib(res['size_bytes'])} on {node}, the LUN list showed {_gib(size_bytes)}.",
                        node=node, wwid=w))
    if res['holders']:
        out.append(item('deep_holders', 'refusal', f"{w} is held by {', '.join(res['holders'])} on {node}.",
                        node=node, wwid=w))
    for key, where in (('head', 'first'), ('tail', 'last')):
        part = res[key]
        if part is None or part['bytes'] != ocfs2_probe.EDGE_BYTES:
            out.append(item('deep_edges_unread', 'refusal', f'The {where} 16 MiB of {w} could not be read on {node}.',
                            node=node, wwid=w))
        elif part['nonzero']:
            out.append(item(f'deep_{key}_not_zero', 'refusal',
                            f"The {where} 16 MiB of {w} are not empty ({part['nonzero']} bytes not zero).",
                            node=node, wwid=w))
    s = res['samples']
    if s['read'] < s['count']:
        out.append(item('deep_samples_unread', 'refusal',
                        f"Only {s['read']} of {s['count']} samples of {w} could be read on {node}.", node=node, wwid=w))
    if s['nonzero']:
        out.append(item('deep_samples_not_zero', 'refusal',
                        f"{len(s['nonzero'])} of {s['count']} samples of {w} hold data (first at "
                        f"{_gib(s['nonzero'][0])}).", node=node, wwid=w, offsets=s['nonzero'][:16]))
    pr = res['pr']
    if pr['state'] == 'ok':
        if pr['keys']:
            out.append(item('deep_pr_registrations', 'refusal',
                            f"{w} has {len(pr['keys'])} SCSI-3 registration(s): another host uses it.", node=node, wwid=w))
        if pr['reservation']:
            out.append(item('deep_pr_reservation', 'refusal', f'{w} has a SCSI-3 reservation: another host holds it.',
                            node=node, wwid=w))
    elif pr['state'] == 'unsupported':
        out.append(item('deep_pr_unsupported', 'warning',
                        f'{w} does not answer SCSI-3 persistent reservation queries; registrations cannot be checked.',
                        node=node, wwid=w))
    else:
        out.append(item('deep_pr_unknown', 'refusal',
                        f"The SCSI-3 registrations of {w} could not be read on {node}"
                        f"{' (sg3-utils is not installed)' if pr['state'] == 'absent' else ''}.", node=node, wwid=w))
    sig = res['signatures']
    if sig['state'] != 'ok':
        out.append(item('deep_signature_unread', 'refusal', f'The signatures of {w} could not be read on {node}.',
                        node=node, wwid=w))
    else:
        types = sorted({r['type'] for r in sig['rows']} | ({sig['blkid'].get('TYPE')} - {None})
                       | ({sig['blkid'].get('PTTYPE')} - {None}))
        if types:
            out.append(item('deep_signature', 'refusal', f"{w} carries {', '.join(types)} on {node}.",
                            node=node, wwid=w, types=types))
    return out


# ---------------------------------------------------------------------------
# storages on OCFS2 mounts
# ---------------------------------------------------------------------------

def _norm(path):
    """A normalised absolute path, None for a relative one."""
    if not isinstance(path, str) or not path.startswith('/') or '\x00' in path:
        return None
    return posixpath.normpath(path)


def _walks_up(path):
    return isinstance(path, str) and '..' in path.split('/')


def _under(path, mp):
    return path == mp or path.startswith(mp.rstrip('/') + '/')


def storages_on_mounts(storages, mountpoints):
    """{storeid: {'mountpoint', 'path', 'entry', 'unclear'}} for every dir storage whose path
    is an OCFS2 mountpoint or lies below one (several PVE storages can point into one mount).
    A path with '..' in it is taken as it reads once normalised and marked unclear: through a
    symlink it may land elsewhere, but leaving it out would leave its disks unchecked."""
    mps = sorted({m for m in (_norm(x) for x in mountpoints or ()) if m}, key=len, reverse=True)
    out = {}
    for e in storages or ():
        if not isinstance(e, dict) or e.get('type') != 'dir':
            continue
        path = _norm(e.get('path'))
        if not path:
            continue
        mp = next((m for m in mps if _under(path, m)), None)
        if mp:
            out[e.get('storage')] = {'mountpoint': mp, 'path': path, 'entry': e,
                                     'unclear': _walks_up(e.get('path'))}
    return out


def snapshot_mode(entry):
    return 'volume-chain' if str(entry.get('snapshot-as-volume-chain', '0')).strip() in TRUE else 'internal'


def storage_nodes(entry):
    return {n.strip() for n in str(entry.get('nodes') or '').split(',') if n.strip()}


def storage_disabled(entry):
    return str(entry.get('disable', '0')).strip() in TRUE


# PVE leaves the key out for its own default, which is metadata for qcow2 on a directory
def storage_prealloc(entry):
    return str(entry.get('preallocation') or '').strip()[:32] or 'metadata'


# Measured on the lab on 06.12.2026 (16384 small writes, each into a new MiB): metadata 17.8 to
# 19.0 s, thin 13.6 to 14.8 s; with 128 KiB clusters and subclusters metadata 20.3 to 20.9 s and
# thin 8.4 s. An earlier figure for metadata did not hold when measured again, so falloc gets
# none until it is measured again; written (full) has no first write at all. Thin is no mode of
# these: storage_items calls it a risk
PREALLOC_SAID = {
    'metadata': 'with their qcow2 tables written and the data thin: each image has its full length from the start, '
                'which keeps the guests clear of the kernel issue of growing images. A first write into empty '
                'space costs a little more that way, measured on the lab on 06.12.2026 1.2 to 1.4 times thin for '
                'small writes. Until a kernel carries its fix, a write into that empty space can be lost when its '
                'node crashes although the guest flushed it (kernel_known_issue); guests that must not lose one '
                'belong on full',
    'falloc': 'with their whole size reserved on the datastore while the array stays thin: the datastore cannot run '
              'full under a guest and each image has its full length from the start. A first write into the '
              'reserved space costs about as much as with metadata, measured on the lab on 06.12.2026 1.3 times '
              'thin for small writes. Until a kernel carries its fix, a write into the reserved space can be lost '
              'when its node crashes although the guest flushed it (kernel_known_issue); guests that must not lose '
              'one belong on full',
    'full': 'with their whole size written (thick): the guests only overwrite, which needs no new space and sees '
            'only the short pause after a node crash; the array allocates the whole size unless it detects zeros',
}
# a storage that makes thin disks: what they risk on the kernels the lab ran, and the way out
THIN_TEXT = ('The storage {sid} makes new disks thin (preallocation off): they grow at their end as their guests '
             'write, and on the current kernels a growing image with cache=none or directsync can lose writes and '
             'show old data of deleted files, also of other guests. Set its preallocation to metadata (datastore '
             'options, or pvesm set {sid} --preallocation metadata); disks made before keep growing, the status '
             'lists them (images_growing).')


def storage_items(on_mounts, versions, *, preflight=False, domain_nodes=None, cluster_node_names=None):
    """Each PVE storage on an OCFS2 mount: snapshot mode, preallocation, is_mountpoint,
    shared, content, nodes, and PVE 9 for volume chains. on_mounts from storages_on_mounts();
    versions {node: (major, minor, patch) or None}."""
    out = []
    by_mp = {}
    for sid, s in sorted(on_mounts.items()):
        e, mp, path = s['entry'], s['mountpoint'], s['path']
        by_mp.setdefault(mp, []).append(sid)
        if storage_disabled(e):
            out.append(item('storage_disabled', 'info',
                            f'The storage {sid} on {mp} is disabled: Proxmox VE lists none of its volumes, so the '
                            f'guest disks on it are checked once it is enabled again.', storage=sid))
        if s.get('unclear'):
            out.append(item('storage_path_unclear', 'warning',
                            f"The path of the storage {sid} ({str(e.get('path'))[:120]}) walks up with '..'; PegaProx "
                            f"takes it for {path} on {mp}, a symlink on the way could make it something else.",
                            storage=sid))
        ism = str(e.get('is_mountpoint') or '').strip()
        ism_path = _norm(ism) if ism.startswith('/') else None
        if not ism or ism.lower() in ('0', 'no', 'false', 'off'):
            out.append(item('storage_not_mountpoint', 'critical',
                            f'The storage {sid} ({path}) has no is_mountpoint: with {mp} not mounted Proxmox VE writes '
                            f'into the empty directory underneath.', storage=sid))
        elif ism.lower() in TRUE:
            if path != mp:
                out.append(item('storage_mountpoint_wrong_path', 'warning',
                                f'The storage {sid} ({path}) lies below {mp} but is_mountpoint asks {path} itself to be '
                                f'a mount; it never becomes active. Set is_mountpoint to {mp}.', storage=sid))
        elif ism_path != mp:
            if ism_path and _under(ism_path, mp):
                out.append(item('storage_mountpoint_wrong_path', 'warning',
                                f'The storage {sid} waits for {ism_path} to be a mount, which it never is; set '
                                f'is_mountpoint to {mp}.', storage=sid))
            else:
                out.append(item('storage_not_mountpoint', 'critical',
                                f'The storage {sid} ({path}) waits for {ism[:120]} instead of the OCFS2 mount {mp}: with '
                                f'{mp} not mounted Proxmox VE writes into the empty directory.', storage=sid))
        # whether it is the one the datastore was given is told by the status part that knows
        # the database (ocfs2_datapath); thin is the one mode that puts the guests at risk
        pre = storage_prealloc(e)
        if pre in ('falloc', 'full') and snapshot_mode(e) == 'volume-chain':
            out.append(item('storage_falloc_chain', 'warning',
                            f'The storage {sid} preallocates ({pre}) and keeps snapshots as volume chains: each '
                            f'snapshot can reserve the whole size of the disk once more.', storage=sid, mode=pre))
        elif pre == 'off':
            out.append(item('preallocation_exposes_writes', 'critical', THIN_TEXT.format(sid=sid), storage=sid,
                            mode=pre))
        else:
            out.append(item('storage_preallocation_mode', 'info',
                            f"The storage {sid} makes new disks {PREALLOC_SAID.get(pre, f'with preallocation {pre}')}.",
                            storage=sid, mode=pre))
        if str(e.get('shared', '0')).strip() not in TRUE:
            out.append(item('storage_not_shared', 'warning',
                            f'The storage {sid} is not marked shared: migration and HA copy or refuse its disks.',
                            storage=sid))
        content = sorted({c.strip() for c in str(e.get('content') or '').split(',') if c.strip()})
        odd = [c for c in content if c != 'images']
        if odd:
            out.append(item('storage_content_unsupported', 'warning',
                            f"The storage {sid} also takes {', '.join(odd)}; on OCFS2 only images are supported.",
                            storage=sid, content=content))
        nodes = storage_nodes(e) or set(cluster_node_names or ())
        if domain_nodes is not None:
            outside = sorted(n for n in nodes if n not in set(domain_nodes))
            if outside or not storage_nodes(e) and cluster_node_names is None:
                out.append(item('storage_nodes_outside_domain', 'warning',
                                f"The storage {sid} is offered on "
                                f"{', '.join(outside) if outside else 'every node'}, not just on the domain nodes.",
                                storage=sid, nodes=outside))
        mode = snapshot_mode(e)
        if mode == 'volume-chain':
            scope = nodes or set(domain_nodes or ()) or set(versions)
            bad = sorted(n for n in scope if versions.get(n) is not None and versions[n] < (9, 0, 0))
            if preflight:
                # before the storage exists a version that cannot be read is no 9
                bad = sorted(set(bad) | {n for n in scope if versions.get(n) is None})
            if bad:
                out.append(item('volume_chain_needs_pve9', 'refusal' if preflight else 'warning',
                                f"The storage {sid} keeps snapshots as volume chains, which need Proxmox VE 9 on every "
                                f"node; {', '.join(bad)} runs an older version or one that cannot be read.",
                                storage=sid, nodes=bad))
            out.append(item('snapshots_volume_chain', 'info',
                            f'The storage {sid} keeps snapshots as volume chains: a create stops the VM about 0.3 s '
                            f'whatever the size, a delete not at all; still a technology preview on Directory '
                            f'storages in Proxmox VE 9.3.', storage=sid, mode=mode))
        else:
            out.append(item('snapshots_internal', 'info',
                            f'The storage {sid} keeps snapshots inside the qcow2: a create stops the VM and a delete '
                            f'stops the I/O of all its disks, both longer the more of the disk is allocated (measured: '
                            f'2.0 s and 1.75 s with 200 GiB allocated).', storage=sid, mode=mode))
    for mp, sids in sorted(by_mp.items()):
        if len(sids) > 1:
            out.append(item('storages_share_mount', 'info',
                            f"The storages {', '.join(sids)} all live on {mp}.", storages=sids, mountpoint=mp))
    return out


# ---------------------------------------------------------------------------
# guest disks
# ---------------------------------------------------------------------------

def drive_options(value):
    """(volume, {option: value}) of a drive string 'store:vol,aio=native,discard=on'."""
    parts = str(value or '').split(',')
    opts = {}
    for p in parts[1:]:
        k, sep, v = p.partition('=')
        if sep:
            opts[k.strip()] = v.strip()
    vol = parts[0].strip()
    if '=' in vol and vol.startswith('file='):
        vol = vol[5:]
    return vol, opts


HINT_VMIDS_MAX = 64
SCSI_SINGLE = 'virtio-scsi-single'
# what a disk setting costs on a shared filesystem, counted per storage: at 10k guests one
# item per disk would bury everything else in the status
HINT_TEXT = {
    'disk_cache_buffered': '{n} guest disk(s) on {sid} use the host page cache (cache=writeback or writethrough): '
                           'aio=native is not possible there, the aio fix gives them threads, and every node '
                           'that runs one caches its image in RAM.',
    'disk_controller_shared': '{n} SCSI disk(s) on {sid} sit on a controller other than VirtIO SCSI single (an '
                              'unset scsihw is LSI): their disks share one I/O thread; VirtIO SCSI single gives '
                              'each disk its own.',
    'disk_no_iothread': '{n} guest disk(s) on {sid} run without iothread=1: their I/O runs in the QEMU main loop, '
                        'and a write that waits for a cluster lock can hold the whole VM.',
    'disk_emulated_bus': '{n} guest disk(s) on {sid} use an emulated SATA or IDE bus: slower, and no iothread.',
}
_ON = ('1', 'on', 'yes', 'true')


def qemu_drives(guests, sids):
    """(guest, key, volume, options, storage) of every VM disk drive on the storages `sids`:
    a DISK_KEY that is no cdrom. efidisk0 and tpmstate0 take none of the disk options."""
    for g in guests or ():
        if not isinstance(g, dict) or not isinstance(g.get('config'), dict) or (g.get('type') or 'qemu') != 'qemu':
            continue
        for key, val in sorted(g['config'].items()):
            if not isinstance(val, str) or not DISK_KEY.match(key):
                continue
            vol, opts = drive_options(val)
            sid = vol.split(':', 1)[0] if ':' in vol else None
            if sid in sids and opts.get('media') != 'cdrom':
                yield g, key, vol, opts, sid


def counted_items(found, texts, severity='info'):
    """One item per (code, storage) of found {(code, storage): [vmid, ...]}, one vmid per disk:
    the number of disks and at most HINT_VMIDS_MAX guest ids."""
    out = []
    for (code, sid), vmids in sorted(found.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        out.append(item(code, severity, texts[code].format(n=len(vmids), sid=sid), storage=sid, count=len(vmids),
                        vmids=sorted(set(vmids), key=str)[:HINT_VMIDS_MAX]))
    return out


def disk_scan(guests, on_mounts):
    """Guest disks on the PVE storages of on_mounts: io_uring or no aio (PVE's default for dir
    storages, EIO on OCFS2 over multipath when the qcow2 grows) is critical, cache=unsafe a
    warning per disk. A pending aio change counts as not applied until the guest is stopped
    and started. What costs speed or makes a lock wait reach the whole VM (host page cache,
    a shared SCSI controller, no iothread, an emulated bus) is counted per storage and comes
    last."""
    sids = set(on_mounts)
    out = []
    hints = {}
    for g in guests or ():
        if not isinstance(g, dict) or not isinstance(g.get('config'), dict):
            continue
        node, vmid, kind = g.get('node'), g.get('vmid'), g.get('type') or 'qemu'
        cfg, pending = g['config'], g.get('pending') or {}
        for key, val in sorted(cfg.items()):
            if not isinstance(val, str):
                continue
            vol, opts = drive_options(val)
            sid = vol.split(':', 1)[0] if ':' in vol else None
            if sid not in sids:
                continue
            where = {'node': node, 'vmid': vmid, 'disk': key, 'storage': sid}
            if kind == 'lxc':
                if CT_DISK_KEY.match(key):
                    out.append(item('container_on_ocfs2', 'warning',
                                    f'Container {vmid} has {key} on {sid}; containers on OCFS2 are not supported.',
                                    **where))
                continue
            if SPECIAL_DISK_KEY.match(key):
                out.append(item('disk_no_aio_option', 'info',
                                f'VM {vmid} has {key} on {sid}; that drive takes no aio option.', **where))
                continue
            if not DISK_KEY.match(key) or opts.get('media') == 'cdrom':
                continue
            aio = opts.get('aio')
            if aio in (None, '', 'io_uring'):
                pend_aio = drive_options(pending.get(key))[1].get('aio') if pending.get(key) else None
                fixed = pend_aio in ('native', 'threads')
                out.append(item('disk_io_uring', 'critical',
                                f"VM {vmid} {key} on {sid} uses io_uring{' (no aio set, the Proxmox VE default)' if not aio else ''}: "
                                f"writes that grow its qcow2 fail with I/O errors. "
                                + ('aio=native is pending: stop and start the VM (a reboot inside it is not enough).'
                                   if fixed else 'Set aio=native, then stop and start the VM.'),
                                implicit=not aio, pending_fix=fixed, **where))
            cache = opts.get('cache')
            if cache == 'unsafe':
                out.append(item('disk_cache_unsafe', 'warning',
                                f'VM {vmid} {key} on {sid} uses cache=unsafe: a host crash loses writes the guest '
                                f'saw as done, and after an HA restart the qcow2 can be inconsistent.', **where))
            elif cache in ('writeback', 'writethrough'):
                hints.setdefault(('disk_cache_buffered', sid), []).append(vmid)
            bus = DISK_KEY.match(key).group(1)
            if bus in ('sata', 'ide'):
                hints.setdefault(('disk_emulated_bus', sid), []).append(vmid)
            elif bus == 'scsi' and str(cfg.get('scsihw') or 'lsi') != SCSI_SINGLE:
                hints.setdefault(('disk_controller_shared', sid), []).append(vmid)
            elif str(opts.get('iothread') or '').lower() not in _ON:
                hints.setdefault(('disk_no_iothread', sid), []).append(vmid)
    return out + counted_items(hints, HINT_TEXT)


# ---------------------------------------------------------------------------
# local alloc window
# ---------------------------------------------------------------------------

def _pow2_floor(n):
    return 1 << (int(n).bit_length() - 1) if n >= 1 else 0


def recommended_localalloc_mb(size_bytes, nodes, slots=None):
    """localalloc in MB for a volume: min(4096, size / (4 x nodes)) rounded down to a power of
    two, never below the kernel's own default (256 MB, less for a volume too small for that
    on each slot). Each mounted node reserves this much of the volume."""
    nodes = max(1, int(nodes))
    size_mb = max(0, int(size_bytes)) // (1024 * 1024)
    floor = min(LA_KERNEL_DEFAULT_MB, size_mb // max(1, int(slots or nodes)))
    want = _pow2_floor(min(LA_MAX_MB, size_mb // (4 * nodes)))
    return max(floor, want, 1)


def localalloc_reserved_bytes(localalloc_mb, nodes):
    """What the local alloc windows of `nodes` mounted nodes keep from the free space."""
    return int(localalloc_mb) * 1024 * 1024 * int(nodes)


def _bits_mb(bits, cluster_size):
    if not isinstance(bits, int) or not isinstance(cluster_size, int) or cluster_size <= 0:
        return None
    return bits * cluster_size // (1024 * 1024)


def localalloc_items(datastores, probes, nodes, previous=None, full=None):
    """For each mounted datastore of the domain: the local alloc window it mounts with below
    the recommendation, a window the kernel shrank or switched off, and LAWinMoves grown since
    the previous run (an allocating writer stalls for the whole dead time when a node dies).
    datastores: [{'storeid', 'uuid', 'size_bytes', 'slots'?}]; previous: {node: {UUID:
    LAWinMoves}} of the last run; full: {storeid: percent} of the datastores the status counts
    as filling up (fill_level, fill_locked).

    fs_state has the window the mount set (Default) and the one the kernel runs now (Size).
    fs/ocfs2/localalloc.c halves the window each time a new one finds too little free space,
    or no free run of its size, and switches it off where half would be 1 MB or less; 30 s
    later, or once a free run of the whole window is given back, the next window move takes
    the mount's size again. A smaller Size is that, not the mount; /proc/mounts shows Size
    as well.

    Returns (items, moves) - moves is the {node: {UUID: LAWinMoves}} to hand in next time."""
    out, moves = [], {}
    count = len(set(nodes))
    for ds in datastores or ():
        sid = ds.get('storeid')
        uuid = str(ds.get('uuid') or '').replace('-', '').upper()
        rec = recommended_localalloc_mb(ds.get('size_bytes') or 0, count, ds.get('slots'))
        pct = (full or {}).get(sid)
        for node in sorted(set(nodes)):
            p = probes.get(node)
            if not _ok(p, 'fs_state') or not _ok(p, 'mounts'):
                continue
            vol = p['fs_state']['volumes'].get(uuid)
            if vol is None:
                continue
            mnt = next((m for m in p['mounts']['mounts'] if m['maj_min'] == vol['device']), None)
            if mnt is None:
                # debugfs lists a mount that has not finished (one hanging in its DLM join) or is
                # going away: it has no window to judge
                continue
            now = _bits_mb(vol['la_size_bits'], vol['cluster_size'])
            if now is None and mnt:
                now = mnt['options']['localalloc_mb']
            # a kernel that tells no Default leaves the current window as the only figure
            mounted = _bits_mb(vol['la_default_bits'], vol['cluster_size'])
            if mounted is None:
                mounted = now
            if mounted is not None and mounted < rec:
                out.append(item('localalloc_below_recommendation', 'warning',
                                f"{sid} on {node} mounts with a local alloc window of {mounted} MB, "
                                f"{rec} MB recommended: allocating writers stall until a dead node is evicted.",
                                node=node, storage=sid, localalloc_mb=mounted, recommended_mb=rec))
            state = vol['la_state']
            shrunk = state in (2, 3) or (now is not None and mounted is not None and now < mounted)
            if state == 0:
                out.append(item('localalloc_throttled', 'warning',
                                f"{sid} on {node} runs without a local alloc window (state 0): every allocation "
                                f"takes the cluster lock of the global bitmap.", node=node, storage=sid, state=0))
            elif shrunk:
                what = (f"The kernel switched the local alloc window of {sid} on {node} off" if state == 3 else
                        f"The kernel shrank the local alloc window of {sid} on {node} to {now} MB of the "
                        f"{mounted} MB it mounts with")
                why = (f"{sid} is {pct:.1f} % full, too little free space is left for a whole window. Freeing "
                       f"space brings the window back at its next move" if pct is not None else
                       f"no free run of its size was left, so free space ran low or is fragmented. The window "
                       f"comes back at its next move once such a run is free")
                # state 1 again: the kernel lifted the throttle, the size follows at the next move
                out.append(item('localalloc_throttled', 'warning' if state in (2, 3) or pct is not None else 'info',
                                f"{what}: {why}; a larger localalloc does not.", node=node, storage=sid,
                                state=state, localalloc_mb=now, mounted_mb=mounted))
            cur = vol['la_win_moves']
            if cur is not None:
                moves.setdefault(node, {})[uuid] = cur
                before = ((previous or {}).get(node) or {}).get(uuid)
                # a remount starts the counter again
                if before is not None and cur > before:
                    out.append(_moves_item(sid, node, cur - before, shrunk and state != 0, mounted, rec))
    return out, moves


def _moves_item(sid, node, n, small, mounted, rec):
    """localalloc_window_moves for n moves since the last look. A window at the size PegaProx
    sets (the recommendation, at most LA_MAX_MB) moves once per window of new space: a disk
    move, a restore or a clone of more than that moves it as designed, and nothing can be
    enlarged. Only a window the mount set below the recommendation is too small for the load."""
    said = f"{sid} on {node} moved its local alloc window {n} time(s) since the last check"
    if small:
        return item('localalloc_window_moves', 'info',
                    f"{said}, a window the kernel keeps small while free space is low (localalloc_throttled): free "
                    f"space, not a larger localalloc, ends that.", node=node, storage=sid, moves=n)
    if mounted is not None and mounted >= min(rec, LA_MAX_MB):
        return item('localalloc_window_moves', 'info',
                    f"{said} at its full size of {mounted} MB, about {n * mounted / 1024:.0f} GiB of new space: bulk "
                    f"allocation, such as a disk move, a restore, a clone or a guest filling new space. A larger "
                    f"localalloc would not change it ({rec} MB recommended for this datastore, at most {LA_MAX_MB} "
                    f"MB).", node=node, storage=sid, moves=n, localalloc_mb=mounted, recommended_mb=rec)
    if mounted is not None:
        return item('localalloc_window_moves', 'warning',
                    f"{said}: the window is too small for this load. It mounts with {mounted} MB, {rec} MB "
                    f"recommended (localalloc_below_recommendation).",
                    node=node, storage=sid, moves=n, localalloc_mb=mounted, recommended_mb=rec)
    return item('localalloc_window_moves', 'warning',
                f"{said}: the window may be too small for this load; its size could not be read.",
                node=node, storage=sid, moves=n)


# ---------------------------------------------------------------------------
# returning freed space to the array
# ---------------------------------------------------------------------------

def unmap_supported(probe, wwid):
    """True when the map passes discards and a path is provisioned for unmap, False when
    not, None when it cannot be told."""
    if not _ok(probe, 'blockdev'):
        return None
    m = probe['blockdev']['maps'].get(wwid)
    if m is None or m['discard_max_bytes'] is None:
        return None
    modes = {s['provisioning_mode'] for s in m['slaves']}
    return m['discard_max_bytes'] > 0 and bool(modes & set(UNMAP_MODES))


def trim_items(probes, data_wwids):
    """A data LUN that takes unmap while no domain node runs fstrim.timer: freed space stays
    allocated on the array (no online discard on OCFS2)."""
    supported = []
    for w in sorted(set(data_wwids or ())):
        if any(unmap_supported(p, w) for p in probes.values()):
            supported.append(w)
    if not supported:
        return []
    timers = {}
    for node, p in probes.items():
        if _ok(p, 'units'):
            u = p['units']['units'].get('fstrim.timer') or {}
            timers[node] = u.get('enabled') in ('enabled', 'enabled-runtime', 'static') and True
    if any(timers.values()):
        return []
    if len(timers) < len(probes):
        return []          # a node not read may run it; health reports that node as unknown
    return [item('trim_not_scheduled', 'warning',
                 f"{', '.join(supported)} take unmap, but no domain node runs fstrim.timer: freed space is not "
                 f"returned to the array.", wwids=supported)]


# ---------------------------------------------------------------------------
# discovery
# ---------------------------------------------------------------------------

def discover(probes, *, managed=(), storages=()):
    """OCFS2 domains the nodes run or are configured for that the database does not know.
    managed: o2cb cluster names PegaProx manages. Nothing is written anywhere.

    Returns [{'cluster_name', 'heartbeat_mode', 'dead_threshold', 'nodes' {node: {'online'
    bool, 'configured' bool, 'members' [names], 'local_number'}}, 'members' [names of the
    o2cb node list], 'regions' [UUID], 'datastores' [{'uuid', 'label', 'mountpoint',
    'mounted_on' [node], 'wwid', 'storages' [storeid], 'region' bool}], 'region_list' [{'uuid',
    'wwid', 'role' datastore|heartbeat|unknown, 'label', 'nodes'}], 'unreadable' [node]}]. A
    full probe (mounted.ocfs2) tells the LUN of a region; an unmounted data LUN that carries a
    region stays listed as a datastore."""
    managed = set(managed or ())
    found = {}
    unreadable = sorted(n for n, p in probes.items() if not p or not p.get('readable'))

    def dom(name):
        return found.setdefault(name, {'cluster_name': name, 'heartbeat_mode': None, 'dead_threshold': None,
                                       'nodes': {}, 'members': set(), 'regions': set(), 'datastores': {},
                                       'region_luns': {}, 'unreadable': list(unreadable)})
    for node in sorted(probes):
        p = probes[node]
        if _ok(p, 'configfs'):
            for name, c in p['configfs']['clusters'].items():
                if name in managed:
                    continue
                d = dom(name)
                d['heartbeat_mode'] = d['heartbeat_mode'] or c['hb_mode']
                d['dead_threshold'] = d['dead_threshold'] or c['dead_threshold']
                d['members'].update(c['nodes'])
                d['regions'].update(c['regions'])
                local = next((v['num'] for v in c['nodes'].values() if v['local']), None)
                d['nodes'].setdefault(node, {'online': False, 'configured': False, 'members': [], 'local_number': None})
                d['nodes'][node].update(online=True, members=sorted(c['nodes']), local_number=local)
        if _ok(p, 'cluster_conf') and p['cluster_conf']['parsed']:
            parsed = p['cluster_conf']['parsed']
            for c in parsed['clusters']:
                name = c.get('name')
                if not name or name in managed:
                    continue
                d = dom(name)
                d['heartbeat_mode'] = d['heartbeat_mode'] or c.get('heartbeat_mode')
                d['nodes'].setdefault(node, {'online': False, 'configured': False, 'members': [], 'local_number': None})
                d['nodes'][node]['configured'] = True
                d['members'].update(n.get('name') for n in parsed['nodes'] if n.get('cluster') == name and n.get('name'))
                d['regions'].update(h.get('region', '').upper() for h in parsed['heartbeats']
                                    if h.get('cluster') == name and h.get('region'))
    # datastores: OCFS2 mounts and fs_state of the nodes in each domain, and what
    # mounted.ocfs2 found of that cluster on a full probe
    for name, d in found.items():
        for node, view in d['nodes'].items():
            p = probes.get(node)
            # a node runs one o2cb cluster: its cluster OCFS2 mounts are this domain's
            if not view['online'] or not _ok(p, 'mounts'):
                continue
            vols = p['fs_state']['volumes'] if _ok(p, 'fs_state') else {}
            for m in p['mounts']['mounts']:
                if m['options'].get('cluster_stack') not in (None, 'o2cb'):
                    continue
                uuid = next((u for u, v in vols.items() if v['device'] == m['maj_min']), None)
                key = uuid or m['target']
                ds = d['datastores'].setdefault(key, {'uuid': uuid, 'label': None, 'mountpoint': m['target'],
                                                      'mounted_on': [], 'wwid': None, 'storages': []})
                if uuid:
                    ds['label'] = vols[uuid]['label']
                ds['mounted_on'].append(node)
                src = posixpath.basename(m['source'])
                if _ok(p, 'blockdev') and src in p['blockdev']['maps']:
                    ds['wwid'] = src
                elif _ok(p, 'blockdev'):
                    ds['wwid'] = next((w for w, mm in p['blockdev']['maps'].items() if mm['maj_min'] == m['maj_min']),
                                      ds['wwid'])
            for w, rows in _ocfs2_rows_by_wwid(p).items():
                for r in rows:
                    if r['cluster'] != name:
                        continue
                    if r['uuid'] in d['regions']:
                        d['region_luns'].setdefault(r['uuid'], {'wwid': w, 'label': r['label'], 'nodes': set()})
                        d['region_luns'][r['uuid']]['nodes'].add(node)
                        # a heartbeat LUN is no datastore; a data LUN that heartbeats still is one
                        if re.fullmatch(rf'{re.escape(name)}-hb[0-9]{{1,2}}', r['label'] or ''):
                            continue
                    ds = d['datastores'].setdefault(r['uuid'], {'uuid': r['uuid'], 'label': r['label'], 'mountpoint': None,
                                                                'mounted_on': [], 'wwid': w, 'storages': []})
                    ds['wwid'] = ds['wwid'] or w
        mps = {ds['mountpoint'] for ds in d['datastores'].values() if ds['mountpoint']}
        on = storages_on_mounts(storages, mps)
        for ds in d['datastores'].values():
            ds['storages'] = sorted(sid for sid, s in on.items() if s['mountpoint'] == ds['mountpoint'])
            ds['mounted_on'] = sorted(set(ds['mounted_on']))
    out = []
    for name in sorted(found):
        d = found[name]
        d['members'] = sorted(m for m in d['members'] if m)
        d['regions'] = sorted(r for r in d['regions'] if r)
        lun_of = d.pop('region_luns')
        for ds in d['datastores'].values():
            ds['region'] = ds['uuid'] in d['regions']
        d['datastores'] = sorted(d['datastores'].values(), key=lambda x: (x['mountpoint'] or '', x['uuid'] or ''))
        stores = {ds['uuid'] for ds in d['datastores'] if ds['uuid']}
        d['region_list'] = [{'uuid': u, 'wwid': (lun_of.get(u) or {}).get('wwid'),
                             'role': 'datastore' if u in stores else 'heartbeat' if u in lun_of else 'unknown',
                             'label': (lun_of.get(u) or {}).get('label'),
                             'nodes': sorted((lun_of.get(u) or {}).get('nodes') or ())} for u in d['regions']]
        d['items'] = [item('domain_unmanaged', 'info',
                           f"The OCFS2 domain {name} runs on {', '.join(sorted(d['nodes']))} and is not managed by "
                           f"PegaProx.", cluster=name)]
        out.append(d)
    return out


# ---------------------------------------------------------------------------
# rules the plans and the looks share
# ---------------------------------------------------------------------------

def tolerance(count):
    """How many of `count` heartbeat regions a node may lose and keep running: o2hb fences a
    node once half or more of its quorum regions failed, so ceil(R / 2) - 1. 1 and 2 regions
    tolerate none, 3 and 4 one, 5 two; no region at all is -1."""
    if type(count) is not int or count < 0:
        raise ValueError('a region count is a whole number from 0')
    return math.ceil(count / 2) - 1


def failed_bits(failed, nums):
    """(running, stale) of the failed region numbers o2hb shows on a node: the ones a region
    the node runs has (nums: the number of each of them), and the others. o2hb clears the
    failed bit of a region when that region writes again, not when it is removed, and fences
    on every bit of its failed bitmap: a removed failed region leaves its bit, and the node
    counts one failed region more than it runs until a new region takes that number. A
    region whose number cannot be read makes every bit a running one."""
    failed = sorted(set(failed or ()))
    nums = list(nums or ())
    if any(k is None for k in nums):
        return failed, []
    return [k for k in failed if k in nums], [k for k in failed if k not in nums]


def margin(quorum, failed):
    """How many more regions a node with `quorum` quorum regions and `failed` failed bits may
    lose and keep running: o2hb fences at a write timeout once twice the failed bits reach
    the quorum regions, the bits of regions it no longer runs among them. -1 without quorum."""
    return tolerance(quorum) - failed if quorum else -1


def region_words(domain, uuid):
    """How a message names a region: the start of its UUID and the LUN that carries it."""
    w = next((r['wwid'] for r in domain.get('regions') or () if r.get('uuid') == uuid), None)
    if w is None:
        return f'region {uuid[:8]}'
    sid = next((s['storeid'] for s in domain.get('datastores') or () if s.get('wwid') == w), None)
    return f'region {uuid[:8]} (datastore {sid}, {w})' if sid else f'region {uuid[:8]} (heartbeat LUN {w})'


def _stamp_pair(stamp):
    """(version, sha256) of a node scripts stamp: a (version, sha256) pair, a dict with
    'version' and 'sha256', or the VERSION and SHA256 keys of bundle.conf. None for anything
    that is none of them."""
    if isinstance(stamp, (tuple, list)) and len(stamp) == 2:
        v, sha = stamp
    elif isinstance(stamp, dict):
        v = stamp.get('version', stamp.get('VERSION'))
        sha = stamp.get('sha256', stamp.get('SHA256'))
    else:
        return None
    if isinstance(v, str) and v.isdigit() and len(v) <= 6:
        v = int(v)
    if type(v) is not int or not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{64}', sha):
        return None
    return v, sha


def stamp_current(stamp, shipped):
    """Whether a node's stamp is exactly the shipped one; None when either cannot be read.
    A higher version or another sha256 of the same version is not current either: a node
    gets its features from what it runs, not from a number."""
    want, have = _stamp_pair(shipped), _stamp_pair(stamp)
    if want is None:
        return None
    if stamp is None:
        return False
    return None if have is None else have == want


def scripts_current(probe, shipped):
    """True when a node runs exactly the node scripts `shipped` (version and sha256 of the
    bundle), False when it runs others or none, None when its probe did not tell. Every change
    that needs the newer scripts on the node gates on this."""
    if not probe or not probe.get('readable'):
        return None
    pp = probe.get('pp_conf') or {}
    if pp.get('state') != 'ok':
        return None
    f = (pp.get('files') or {}).get('bundle.conf')
    if not f:
        return False if _stamp_pair(shipped) else None
    return stamp_current(f, shipped)


_HOLD_KEYS = ('OFFLINE', 'OFFLINE_ID', 'OFFLINE_SINCE', 'FSCK_MODE', 'FSCK_NODE', 'REMOUNT', 'REENABLE')
_UNIT_BUSY = ('active', 'activating', 'deactivating', 'reloading')


def _whole(value, high=10 ** 12):
    return int(value) if isinstance(value, str) and value.isdigit() and len(value) <= 12 and int(value) < high \
        else None


def fsck_verdict(res, mode=None, own=None, own_unread=False):
    """(clean, problems, fixed) of a result an fsck unit left of a run: problems the lines
    fsck.ocfs2 asked about (PROBLEMS), fixed those a repair said yes to (FIXED), None where
    the node scripts did not count them (before bundle 6, or a log that could not be read),
    both less those of the kinds a volume in use always shows on the current kernels
    (COSMETIC, bundle 7: allocator chains the kernel emptied in place, a directory without its
    index). ocfs2-tools 1.8.8 exits 0 also after a check that declined fixes and after a
    repair that made them, so the exit alone does not decide: a check is clean with exit 0 and
    nothing asked, a repair with exit 0 or 1. Without the counts a check goes by its exit, as
    before. own: the errors fsck.ocfs2 printed of its own in the log of the run
    (ocfs2_probe.FSCK_OWN_ERROR), None where they were not read; a run with any is not clean,
    whatever it exited with. own_unread: the log of the run is there but could not be read
    for them, so a run that ended done is not clean either: that check did not run. clean is
    False for a run refused or stopped, None for one that did not end."""
    res = res or {}
    rc = _whole(res.get('RC'), 256)
    problems, fixed = _whole(res.get('PROBLEMS'), 10 ** 9), _whole(res.get('FIXED'), 10 ** 9)
    # bundle 7 counts apart what a volume in use always shows (COSMETIC): those do not count
    cosmetic = _whole(res.get('COSMETIC'), 10 ** 9)
    if problems is not None and cosmetic is not None and cosmetic <= problems:
        problems -= cosmetic
    # MK Dec 2026 - a repair says yes to those as well, and the unit counts every yes as FIXED
    # (bundle 12 too): "repaired 10 problems" right after "1 item ... they do not count"
    if (res.get('MODE') or mode) == 'repair' and fixed is not None and cosmetic is not None and cosmetic <= fixed:
        fixed -= cosmetic
    if res.get('STATE') in ('refused', 'stopped'):
        return False, problems, fixed
    if res.get('STATE') != 'done' or rc is None:
        return None, problems, fixed
    if own_unread:
        return False, problems, fixed
    if (res.get('MODE') or mode) == 'check':
        return rc == 0 and not problems and not own, problems, fixed
    return rc in (0, 1) and not own, problems, fixed


def fsck_said(rc, problems, fixed, mode):
    """What a finished fsck run did, in words: 'found no problems (exit 0)', 'found 5
    problems and changed nothing (exit 0)', 'repaired 6 problems (exit 0)'."""
    ex = f'exit {rc}'
    if problems:
        if mode == 'check':
            return f"found {problems} problem{'s' if problems != 1 else ''} and changed nothing ({ex})"
        n = fixed if fixed is not None else problems
        return f"repaired {n} problem{'s' if n != 1 else ''} ({ex})"
    if problems == 0:
        return f'fixed errors ({ex})' if rc == 1 else f'found no problems ({ex})'
    return f'ended with {ex}; the node scripts did not count the problems it listed'


def own_said(own):
    """The errors fsck.ocfs2 printed of its own in a run, in words ('' for none)."""
    if not own:
        return ''
    return f"fsck.ocfs2 also logged {own} error{'s' if own != 1 else ''} of its own"


def offline_of(ds, readable):
    """What keeps a datastore offline, from the probes of the readable nodes: the hold its
    <storeid>.conf carries, its fsck unit where that runs, and the result the fsck node keeps
    of the last run. None while no node holds it, none runs fsck on it and every readable
    node told both. Otherwise

      {'held' bool, 'reason', 'id', 'since' int|None, 'mode', 'node', 'remount' bool|None,
       'reenable' [storage], 'on' [nodes with the hold], 'without' [nodes without it],
       'differs' bool, 'mixed' bool (the nodes with a hold do not all have the same one), 'running' [nodes whose fsck unit runs], 'result' {KEY: value}|None (the
       run of this hold only), 'clean' bool|None, 'rc' int|None, 'problems' int|None,
       'fixed' int|None, 'own_errors' int|None, 'ended_at' int|None, 'log',
       'unread' [nodes whose conf files or fsck units could not be read]}

    clean: a check that found nothing (exit 0, no problem asked about) or a repair that fixed
    what it found (0 or 1), as fsck_verdict() reads the result; False for any other exit, for
    a check that declined fixes, for a run in whose log fsck.ocfs2 printed errors of its own
    (own_errors, from the probe), for a run the node script refused and for one its unit was
    stopped under (STATE=stopped: fsck.ocfs2 exits 1 when interrupted, too)."""
    sid = ds.get('storeid')
    holds, without, running, unread = {}, [], [], []
    for n, p in sorted(readable.items()):
        pp, units = p.get('pp_conf') or {}, p.get('units') or {}
        if pp.get('state') != 'ok':
            unread.append(n)
        else:
            conf = (pp.get('files') or {}).get(f'{sid}.conf') or {}
            if conf.get('OFFLINE'):
                holds[n] = tuple(conf.get(k) for k in _HOLD_KEYS)
            else:
                without.append(n)
        if units.get('state') != 'ok' or not units.get('fsck_known'):
            if n not in unread:
                unread.append(n)
        elif ((units.get('fsck_units') or {}).get(sid) or {}).get('active') in _UNIT_BUSY:
            running.append(n)
    if not holds and not running and not unread:
        return None
    reason, oid, since, mode, node, remount, reenable = holds[min(holds)] if holds else (None,) * len(_HOLD_KEYS)
    out = {'held': bool(holds), 'reason': reason, 'id': oid, 'since': _whole(since), 'mode': mode, 'node': node,
           'remount': {'1': True, '0': False}.get(remount),
           'reenable': [s for s in (reenable or '').split(',') if s],
           'on': sorted(holds), 'without': without,
           'differs': len(set(holds.values())) > 1 or bool(holds and without),
           'mixed': len(set(holds.values())) > 1,
           'running': running, 'result': None, 'clean': None, 'rc': None, 'problems': None, 'fixed': None,
           'own_errors': None, 'own_unread': False, 'ended_at': None,
           'log': f'/var/log/pegaprox/ocfs2-fsck-{sid}.log', 'unread': unread}
    at = readable.get(node) if node else None
    if at is not None and (at.get('pp_conf') or {}).get('state') == 'ok':
        res = (at['pp_conf'].get('results') or {}).get(sid)
        # an older run's result says nothing about this hold
        if res and oid and res.get('OFFLINE_ID') == oid:
            counted = at['pp_conf'].get('own_errors') or {}
            own = counted.get(sid)
            # MK Dec 2026 - a log the probe found but could not read ("-") is no count of 0
            unread_own = sid in counted and own is None and res.get('STATE') == 'done'
            clean, problems, fixed = fsck_verdict(res, mode, own, unread_own)
            out.update(result=res, rc=_whole(res.get('RC'), 256), ended_at=_whole(res.get('END')), clean=clean,
                       problems=problems, fixed=fixed, own_errors=own, own_unread=unread_own)
    return out


def offline_view(off):
    """The status view of offline_of(), None for a datastore that is not offline."""
    if off is None or not (off['held'] or off['running']):
        return None
    return {'reason': off['reason'], 'mode': off['mode'], 'node': off['node'], 'since': off['since'],
            'running': bool(off['running']), 'rc': off['rc'], 'ended_at': off['ended_at'],
            'remount': off['remount'], 'log': off['log'], 'clean': off['clean'], 'differs': off['differs'],
            'id': off['id'], 'problems': off.get('problems'), 'fixed': off.get('fixed'),
            'own_errors': off.get('own_errors'), 'own_unread': bool(off.get('own_unread')),
            'mixed': bool(off.get('mixed'))}


def datastore_held(d, readable, storeid):
    """Refusals for a plan that touches the datastore `storeid` of the domain `d` while it is
    held offline or fsck runs on it, from the probes of the readable nodes. A node that could
    not tell refuses as well: an fsck it runs is not seen."""
    ds = next((s for s in (d or {}).get('datastores') or () if s.get('storeid') == storeid), {'storeid': storeid})
    off = offline_of(ds, readable)
    if off is None:
        return []
    if off['running']:
        return [item('fsck_running', 'refusal',
                     f"fsck runs on {', '.join(off['running'])} for {storeid}; nothing else touches the datastore "
                     f"until it has ended.", storage=storeid, nodes=off['running'])]
    if off['held']:
        return [item('datastore_offline', 'refusal',
                     f"{storeid} is held offline for {off['reason']}: bring it back first (Mount, or Check "
                     f"filesystem once more).", storage=storeid)]
    return [item('offline_state_unknown', 'refusal',
                 f"Whether {storeid} is held offline or checked by fsck cannot be told on {', '.join(off['unread'])}.",
                 storage=storeid, nodes=off['unread'])]


def node_busy(d, readable, node):
    """Refusals for taking `node` away (maintenance, a reboot, its removal) while fsck runs
    there: a shutdown stops fsck.ocfs2 -fy halfway. One whose units could not be read refuses
    too."""
    p = readable.get(node)
    units = (p or {}).get('units') or {}
    if p is None or units.get('state') != 'ok' or not units.get('fsck_known'):
        return [item('offline_state_unknown', 'refusal', f'Whether fsck runs on {node} cannot be told.', node=node)]
    busy = sorted(sid for sid, u in (units.get('fsck_units') or {}).items() if (u or {}).get('active') in _UNIT_BUSY)
    if not busy:
        return []
    return [item('ocfs2_fsck_running', 'refusal',
                 f"fsck runs on {node} for {', '.join(busy)}: {node} stays until it has ended.", node=node,
                 storages=busy)]


def _feature_names(features):
    if features is None:
        return None
    if isinstance(features, str):
        return set(features.split())
    return {str(f) for f in features}


def prealloc_refusals(mode, snapshot_mode, features):
    """Refusals for preallocation `mode` on a datastore: a mode PegaProx does not know, falloc
    or full with snapshots as volume chains (PVE makes each overlay with the storage's mode,
    so every snapshot would reserve the whole virtual size again), and falloc on a filesystem
    without unwritten extents, where fallocate and with it every disk create fails. features:
    the superblock's feature names (a string or a set), None while they are not known."""
    from pegaprox.core import ocfs2_state
    if mode not in ocfs2_state.PREALLOC_MODES:
        return [item('preallocation_bad', 'refusal',
                     f"Preallocation is one of {', '.join(ocfs2_state.PREALLOC_MODES)}.")]
    out = []
    if mode in ('falloc', 'full') and snapshot_mode == 'volume-chain':
        out.append(item('falloc_with_chain', 'refusal',
                        f'Preallocation {mode} does not go with snapshots as volume chains: every snapshot would '
                        f'reserve the whole size of the disk once more.'))
    names = _feature_names(features)
    if mode == 'falloc' and (names is None or 'unwritten' not in names):
        out.append(item('falloc_needs_unwritten', 'refusal',
                        'Preallocation falloc needs a filesystem with unwritten extents; '
                        + ('which features this one has could not be read.' if names is None
                           else 'this one was formatted without them.')))
    return out


def ha_timing_items(threshold):
    """A warning when Proxmox VE HA could start a guest of a dead node elsewhere while the
    other nodes still recover its locks: the dead time plus the DLM recovery reach the time HA
    takes to restart it."""
    if type(threshold) is not int:
        return []
    dead = dead_time(threshold)
    if dead + RECOVERY_MARGIN_S < HA_RECOVERY_S:
        return []
    return [item('ha_timing_invariant', 'warning',
                 f'A dead node is evicted after {dead} s and its locks recovered about {RECOVERY_MARGIN_S} s later; '
                 f'HA restarts its guests after about {HA_RECOVERY_S} s, so a guest may start before its disk '
                 f'is free.', dead_time_s=dead, threshold=threshold)]


# ---------------------------------------------------------------------------
# a running domain
# ---------------------------------------------------------------------------

def _unknown(node, what, why=None):
    return {'node': node, 'what': what, 'why': why}


# modules with items(look) -> (items, unknown, view, carry), TITLES, INFO_TITLES and
# public(view); each adds its own line, the health check imports them when it runs
_ITEM_MODULES = (
    'pegaprox.core.ocfs2_regions',
    'pegaprox.core.ocfs2_members',
    'pegaprox.core.ocfs2_grow',
    'pegaprox.core.ocfs2_maint',
    'pegaprox.core.ocfs2_datapath',
    'pegaprox.core.ocfs2_watch',
    'pegaprox.core.ocfs2_deadtime',
    'pegaprox.core.ocfs2_guest_timeouts',
    'pegaprox.core.ocfs2_kq',
    'pegaprox.core.ocfs2_provision',
    'pegaprox.core.ocfs2_vmguard',
)


def item_modules():
    """[(key, module)] of _ITEM_MODULES, imported now; the key is the last part of the name."""
    import importlib
    return [(name.rsplit('.', 1)[-1], importlib.import_module(name)) for name in _ITEM_MODULES]


class Look:
    """What one look at a domain hands each part of the health check.

    domain, probes, storages, guests, cluster_nodes and versions as health() takes them;
    readable {node: probe} and unknown (the list every part adds to); carry {module key:
    what that module kept from the last look}, and kept {key: ...} what the parts of this
    module keep for the next one (kmsg_items under KMSG_CARRY); now and since (the time of
    this and of the last look, None for a first one); managed (a domain of the database, not
    one a discovery found); maintenance_nodes (the nodes PegaProx has in maintenance).
    cluster_list(path) reads a list of the cluster API once for every domain of the cycle;
    kernels_tested(kver) rates a kernel with the admin's list and what the kernel checks rated
    on the domain's cluster."""

    def __init__(self, domain, probes, *, storages=None, guests=None, carry=None, cluster_nodes=None,
                 versions=None, now=None, since=None, lists=None, maintenance=(), kernels=None):
        self.domain, self.probes = domain, probes
        self.readable, self.unknown = {}, []
        for n in sorted(domain.get('nodes') or {}):
            p = probes.get(n)
            if not p or not p.get('readable'):
                self.unknown.append(_unknown(n, 'probe', (p or {}).get('error') or 'no answer'))
            else:
                self.readable[n] = p
        self.storages, self.guests = storages, guests
        self.carry = dict(carry or {})
        self.kept = {}
        self.cluster_nodes, self.versions = cluster_nodes, versions
        self.now = time.time() if now is None else now
        self.since = since
        self.managed = domain.get('managed') is True
        self.maintenance_nodes = frozenset(maintenance or ())
        self._lists, self._read = lists, {}
        self._kernels = kernels
        # filled by health() for the parts after it: the storages on the datastores' mounts,
        # the disk items (None without guests or storages), the Proxmox VE version of each node
        self.on_mounts, self.disks, self.vers = {}, None, {}

    def cluster_list(self, path):
        """The list a GET of the cluster API answers, once per cycle; None when it was not read."""
        if path not in self._read:
            got = None
            if self._lists is not None:
                try:
                    got = self._lists(path)
                except Exception:
                    got = None
            self._read[path] = got
        return self._read[path]

    def kernels_tested(self, kver):
        """ocfs2_kernels.status() of a kernel release with the admin's entries. Without them a
        kernel the shipped list does not rate tested or bad is unknown, never untested."""
        from pegaprox.core import ocfs2_kernels
        got = ocfs2_kernels.status(kver, self._kernels or (), self.domain.get('cluster_id'))
        if self._kernels is None and got['state'] in ('untested', 'patch'):
            got = dict(got, state='unknown')
        return got


def health(domain, probes, *, storages=None, guests=None, previous=None, cluster_nodes=None, versions=None,
           now=None, carry=None, since=None, lists=None, maintenance=(), kernels=None):
    """The state of a managed (or discovered) domain from one probe per node.

    domain: {'cluster_name', 'threshold' int|None, 'generation' (sha256 of the expected
    cluster.conf) | None, 'nodes': {node: {'number', 'ip'}}, 'hb_wwids': [wwid] (the region
    LUNs in o2cb's order, datastore LUNs that are regions among them), 'regions' and 'luns' as
    the database keeps them (managed domains), 'managed' bool, 'pending' (an unfinished node or
    region change with 'job_running', 'old_set', 'new_set') | None,
    'datastores': [{'storeid', 'wwid', 'uuid', 'size_bytes', 'slots'?, 'localalloc_mb'?,
    'fill_limit_pct'?, 'mountpoint'? (default /mnt/pve/<storeid>)}], 'journal_fence'? and
    'vm_start_guard'? (the switches the nodes of a managed domain should run, None where they
    could not be read)}. now: the Unix time the age
    of a kernel message is told by, this host's clock by default (the nodes keep NTP time).
    carry, since, lists, maintenance and kernels: see Look.

    Returns {'state': 'critical' | 'unknown' | 'warning' | 'ok', 'items' [...],
    'unknown' [{'node', 'what', 'why'}], 'lawinmoves' {node: {UUID: n}} for the next run,
    'offline' {storeid: offline_view()}, 'views' and 'carry' {module key: what the module of
    _ITEM_MODULES returned}}. A node that could not be read, or a part of it, is unknown -
    never ok."""
    look = Look(domain, probes, storages=storages, guests=guests, carry=carry, cluster_nodes=cluster_nodes,
                versions=versions, now=now, since=since, lists=lists, maintenance=maintenance, kernels=kernels)
    items = _conf_items(look)
    items.extend(heartbeat_set_items(look))
    items.extend(_datastore_health(look))
    items.extend(_path_health(look))

    mps = [_mountpoint(d) for d in domain.get('datastores') or []]
    look.on_mounts = storages_on_mounts(storages, mps) if storages is not None else {}
    look.disks = disk_scan(guests, look.on_mounts) if guests is not None else None
    items.extend(kmsg_items(look))
    items.extend(_unit_items(look))
    items.extend(jfence_items(look))
    items.extend(module_items(look))
    items.extend(_version_items(look))
    if look.readable:
        items.extend(budget_health_items(look))
        items.extend(firewall_items(domain['cluster_name'], look.readable,
                                    {n: v.get('ip') for n, v in domain['nodes'].items()}))
    if storages is not None:
        items.extend(storage_items(look.on_mounts, look.vers, domain_nodes=sorted(domain.get('nodes') or {}),
                                   cluster_node_names=[(e.get('node') or e.get('name'))
                                                       for e in cluster_nodes or []] or None))
    if look.disks is not None:
        items.extend(look.disks)
    # the kernel shrinks the windows of a datastore that runs out of space, which the fill items tell
    full = {i.get('storage'): i.get('percent') for i in items if i['code'] in ('fill_level', 'fill_locked')}
    la, moves = localalloc_items(domain.get('datastores') or [], look.readable, sorted(domain.get('nodes') or {}),
                                 previous, full=full)
    items.extend(la)
    # managed domains trim with PegaProx's own timer, which their fstab lines leave fstrim.timer out of
    if not look.managed:
        items.extend(trim_items(look.readable, [d['wwid'] for d in domain.get('datastores') or [] if d.get('wwid')]))
    # what the core parts keep, where they keep anything; the modules' own beside it
    views, kept = {}, {k: v for k, v in look.kept.items() if v}
    for key, mod in item_modules():
        got = _module_look(key, mod, look)
        if got is None:
            continue
        its, unk, view, carry_out = got
        items.extend(its)
        look.unknown.extend(unk)
        views[key], kept[key] = view, carry_out
    items.extend(pending_items(look))
    items = _not_explained(look, items)
    offline = {d.get('storeid'): offline_view(offline_of(d, look.readable)) for d in domain.get('datastores') or []}
    return {'state': summarize(items, look.unknown), 'items': items, 'unknown': look.unknown, 'lawinmoves': moves,
            'offline': offline, 'views': views, 'carry': kept}


def _module_look(key, mod, look):
    """(items, unknown, view, carry) of one item module; a module that breaks or answers in
    another shape makes its part unknown and takes nothing else down with it."""
    try:
        got = mod.items(look)
        its, unk, view, carry = got
        if not isinstance(its, list) or not isinstance(unk, list) or \
                not all(isinstance(i, dict) and i.get('severity') in SEVERITIES for i in its):
            raise ValueError('items and unknown are lists of dicts')
    except Exception as e:
        look.unknown.append(_unknown(None, key, f'that part of the check failed ({type(e).__name__})'))
        return None
    return its, unk, view, carry


def _conf_items(look):
    """cluster.conf on every node against the others and the generation, and the cluster
    each node runs in configfs against the domain."""
    domain, readable, unknown = look.domain, look.readable, look.unknown
    name = domain['cluster_name']
    items = []
    hashes = {}
    for n, p in readable.items():
        cc = p['cluster_conf']
        if cc['state'] != 'ok':
            unknown.append(_unknown(n, 'cluster.conf', cc['error']))
            continue
        if not cc['present']:
            items.append(item('cluster_conf_missing', 'critical', f'{n} has no /etc/ocfs2/cluster.conf.', node=n))
            continue
        hashes[n] = cc['sha256']
    if len(set(hashes.values())) > 1:
        groups = {}
        for n, h in hashes.items():
            groups.setdefault(h, []).append(n)
        items.append(item('cluster_conf_differs', 'critical',
                          'cluster.conf differs between the nodes (' + '; '.join(
                              f"{', '.join(sorted(v))}: {k[:12]}" for k, v in sorted(groups.items())) + ').'))
    elif hashes and domain.get('generation') and set(hashes.values()) != {domain['generation']}:
        items.append(item('cluster_conf_drift', 'warning',
                          'cluster.conf on the nodes is not the one PegaProx wrote; it changes nothing until you '
                          'decide.', expected=domain['generation'][:12], found=next(iter(hashes.values()))[:12]))

    member_sets = {}
    thresholds = {}
    for n, p in readable.items():
        cf, units = p['configfs'], p['units']
        if cf['state'] != 'ok':
            unknown.append(_unknown(n, 'configfs', cf['error']))
            continue
        clusters = cf['clusters']
        others = sorted(c for c in clusters if c != name)
        if others:
            items.append(item('o2cb_other_cluster', 'critical', f"{n} runs the o2cb cluster {', '.join(others)}.", node=n))
        c = clusters.get(name)
        active = units['state'] == 'ok' and (units['units']['o2cb.service']['active'] == 'active')
        if c is None:
            items.append(item('o2cb_not_running', 'critical',
                              f'{n} is not online in {name}: it cannot mount the datastores.', node=n))
            continue
        if units['state'] == 'ok' and not active:
            items.append(item('o2cb_not_running', 'critical', f'o2cb.service is not active on {n}.', node=n))
        member_sets[n] = _member_set(c)
        thresholds[n] = c['dead_threshold']
        if c['hb_mode'] != 'global':
            items.append(item('heartbeat_mode', 'critical',
                              f"{n} heartbeats in {c['hb_mode'] or 'no'} mode, not global.", node=n))
        want = domain['nodes'].get(n) or {}
        mine = c['nodes'].get(n)
        if mine and ((want.get('number') is not None and mine['num'] != want['number'])
                     or (want.get('ip') and mine['ip'] != want['ip'])):
            items.append(item('node_identity_changed', 'warning',
                              f"{n} runs as o2cb node {mine['num']} on {mine['ip']}, PegaProx has {want.get('number')} "
                              f"on {want.get('ip')}: the correction needs the domain stopped.", node=n))
    if len(set(member_sets.values())) > 1:
        items.append(item('configfs_nodes_differ', 'critical',
                          'The nodes run with different o2cb node lists: a node whose list differs cannot mount.'))
    configured = domain.get('threshold')
    drift = sorted({t for t in thresholds.values() if t is not None} - ({configured} if configured else set()))
    if len(set(thresholds.values())) > 1 or (configured and drift):
        items.append(item('threshold_drift', 'warning',
                          'The heartbeat threshold differs: ' + ', '.join(f'{n} {t}' for n, t in sorted(thresholds.items()))
                          + (f' (PegaProx set {configured})' if configured else '') + '.'))
    return items


def _member_set(c):
    """The o2cb node list a node runs, as a set to compare: (name, number, address) sorted."""
    return tuple(sorted((k, v['num'], v['ip']) for k, v in c['nodes'].items()))


def _regions_moving(look):
    """Whether a region change of this domain runs right now (its job holds its lease): the
    regions a node counts then lag behind for seconds, which is no alarm."""
    pend = look.domain.get('pending') or {}
    return pend.get('kind') == 'regions' and bool(pend.get('job_running'))


def heartbeat_set_items(look):
    """The heartbeat of every node: failed and missing regions, the nodes it sees heartbeat,
    and how many regions it may still lose. o2hb fences a node once half or more of its quorum
    regions failed, so a node with q quorum regions and f failed bits tolerates
    ceil(q/2) - 1 - f more (margin()); below what the domain's region count tolerates
    (tolerance()) it has lost quorum margin. A failed bit no running region has is the one a
    removed failed region left (failed_bits()): it counts all the same, and has its own code."""
    domain, name, items = look.domain, look.domain['cluster_name'], []
    numbers = {v.get('number') for v in domain['nodes'].values() if v.get('number') is not None}
    moving = 'info' if _regions_moving(look) else None
    planned = len(domain.get('regions') or ()) if domain.get('managed') else None
    for n, p in look.readable.items():
        hb = p['o2hb']
        if hb['state'] != 'ok' or not hb['available']:
            if p['configfs']['state'] == 'ok' and name in p['configfs']['clusters']:
                look.unknown.append(_unknown(n, 'heartbeat', hb['error'] or 'debugfs shows no o2hb'))
            continue
        regions = (p['configfs']['clusters'].get(name) or {}).get('regions', {}) if p['configfs']['state'] == 'ok' else {}
        num_of = {v.get('num'): u for u, v in (hb.get('regions') or {}).items() if v.get('num') is not None}
        running, stale = failed_bits(hb['failed_regions'], [v.get('num') for v in (hb.get('regions') or {}).values()])
        if running:
            named = [region_words(domain, num_of[k]) if k in num_of else f'o2hb number {k}' for k in running]
            items.append(item('heartbeat_region_failed', 'critical', f"{n} reports {', '.join(named)} failed.",
                              node=n, regions=[num_of.get(k) for k in running], numbers=running))
        if regions and hb['live_regions'] is not None and len(hb['live_regions']) < len(regions):
            items.append(item('heartbeat_region_missing', moving or 'warning',
                              f"{n} heartbeats on {len(hb['live_regions'])} of {len(regions)} regions.", node=n))
        q = len(hb['quorum_regions']) if hb['quorum_regions'] is not None else None
        have = margin(q, len(hb['failed_regions'] or ())) if q is not None else None
        want = planned if planned else len(regions)
        if want and q is not None:
            f = len(set(running) & set(hb['quorum_regions']))
            # the bits of removed regions have their own code below; this one is for the regions that run
            if margin(q, f) < tolerance(want):
                items.append(item('heartbeat_quorum_lost', moving or 'critical',
                                  f"{n} has {q} quorum region(s), {f} of them failed"
                                  + (f", and counts {len(stale)} removed one(s) as failed" if stale else '')
                                  + f": it may lose {max(have, 0)} more before it fences, the domain's {want} regions "
                                    f"are meant to allow {tolerance(want)}.", node=n, tolerance=have,
                                  design=tolerance(want)))
        if stale:
            items.append(item('heartbeat_failed_bit_stale', moving or 'critical',
                              f"{n} still counts {len(stale)} removed heartbeat region(s) as failed (o2hb number(s) "
                              f"{', '.join(map(str, stale))}): "
                              + (f"it may lose {max(have, 0)} more region(s) before it fences, not {tolerance(q)}. "
                                 if have is not None else '')
                              + f"A region added to the domain takes the lowest free number and clears its bit: Add "
                                f"heartbeat LUN, or Rebalance regions with one region more, and the plan says whether "
                                f"it reaches this one; a reboot of {n} clears it too.",
                              node=n, numbers=stale, tolerance=have))
        if hb['livenodes'] is not None and numbers:
            gone = sorted(numbers - set(hb['livenodes']))
            if gone:
                items.append(item('heartbeat_node_missing', 'warning',
                                  f"{n} does not see o2cb node(s) {', '.join(map(str, gone))} heartbeat.", node=n,
                                  numbers=gone))
    return items


def kmsg_items(look):
    """What the kernel logged on each node, with the age of 'Direct IO failed' told against
    whether a disk on the datastores still runs io_uring. The heartbeat, o2net and thin array
    lines age in ocfs2_watch. Lines from before the domain was created do not count. A slab
    leak of ocfs2_dlm stays as long as the taint of that boot (_slab_leak); what it saw of
    each node is kept in look.kept[KMSG_CARRY] for the next look. A refused orphan counts only
    from the end of the newest repair on (orphans_repaired)."""
    items = []
    # whether no disk on the datastores runs io_uring now; not known without the guests and storages
    uring_gone = look.disks is not None and look.storages is not None and \
        not any(i['code'] == 'disk_io_uring' for i in look.disks)
    repaired = orphans_repaired(look)
    before = look.carry.get(KMSG_CARRY)
    before = before if isinstance(before, dict) else {}
    # a node this look could not read keeps what an earlier one saw of it
    kept = {n: v for n, v in before.items() if n in (look.domain.get('nodes') or {}) and n not in look.readable}
    for n, p in look.readable.items():
        k = p['kmsg']
        if k['state'] != 'ok':
            look.unknown.append(_unknown(n, 'kernel messages', k['error']))
            if n in before:
                kept[n] = before[n]
            continue
        lines = kmsg_lines(k['lines'], look.domain)
        c, lasts = ocfs2_probe.kmsg_counts(lines)
        span = kmsg_since(k, lines)
        if c['direct_io_failed']:
            items.extend(_dio_items(look, n, lines, span, uring_gone, c['dm_io_error']))
        for kind, code, what in (('beyond_end', 'kmsg_beyond_end', 'accesses beyond the end of a device'),
                                 ('no_free_slots', 'kmsg_no_free_slots', "'no free slots' errors"),
                                 ('ocfs2_error', 'kmsg_ocfs2_error', 'OCFS2 errors'),
                                 ('dm_io_error', 'kmsg_dm_io_error', 'I/O errors on multipath maps')):
            if c[kind]:
                items.append(item(code, 'warning', f'{n} logged {c[kind]} {what}{span}. Last: {lasts[kind][:160]}',
                                  node=n, count=c[kind]))
        orphan = _orphan_item(n, lines, span, repaired) if c['orphan_inode'] else None
        if orphan:
            items.append(orphan)
        leak, seen = _slab_leak(look, n, k, c['dlm_slab_leak'], lasts.get('dlm_slab_leak'), span, before.get(n))
        if leak:
            items.append(leak)
        if seen:
            kept[n] = seen
    look.kept[KMSG_CARRY] = kept
    items.extend(_journal_items(look))
    return items


def _slab_leak(look, n, k, count, last, span, seen):
    """(kmsg_dlm_slab_leak or None, what to keep of node n for the next look or None).

    From its lines: the newest kernel lines (count, last and span as kmsg_items has them), or
    the whole ring buffer, which the probe reads for them where the kernel is tainted B. Without
    them, what an earlier look saw in the same boot, while the kernel is still tainted B. The
    taint alone never says it, B has other causes; a new boot id forgets it. A probe that did
    not tell its boot leaves what was seen as it is.

    MK Dec 2026 - the leak taints the kernel until a reboot, but in the lab the item went as
    soon as a few hundred newer OCFS2 lines had pushed its lines out of the newest ones"""
    taint, boot = k.get('tainted'), k.get('boot_id')
    tainted = isinstance(taint, int) and bool(taint & ocfs2_probe.TAINT_BAD_PAGE)
    if not (isinstance(seen, dict) and isinstance(seen.get('boot'), str) and isinstance(seen.get('count'), int)):
        seen = None
    same = seen if seen and boot is not None and seen['boot'] == boot else None
    ring = k.get('slab') or {}
    born, at = _born(look.domain), kmsg_time(ring.get('last'))
    if ring.get('count') and (born is None or at is None or at >= born):
        count, last, where = ring['count'], ring['last'], ' in this boot (its whole kernel ring buffer)'
    elif count:
        where = span
    elif same and tainted:
        return item('kmsg_dlm_slab_leak', 'warning',
                    f"{n} logged {same['count']} line(s) of the kernel's ocfs2_dlm leaking lock resources when o2cb "
                    f"stopped in this boot (an earlier look read them; newer kernel lines have pushed them out of "
                    f"what PegaProx reads since): the module left objects in its slab caches, and the kernel of {n} "
                    f"is still tainted (B), until it reboots. Nothing to do for the data; the taint goes with the "
                    f"next reboot. Last: {str(same.get('last') or '')[:160]}",
                    node=n, count=same['count']), same
    else:
        return None, (seen if boot is None else None)
    if same and same['count'] > count:
        # older lines of the same boot dropped out of what was read: the count never goes down
        count, where = same['count'], ' in this boot (an earlier look read them all)'
    keep = {'boot': boot, 'count': count, 'last': last[:400]} if boot is not None and tainted else \
        (seen if boot is None else None)
    return item('kmsg_dlm_slab_leak', 'warning',
                f"{n} logged {count} line(s) of the kernel's ocfs2_dlm leaking lock resources when o2cb "
                f"stopped{where}: the module left objects in its slab caches, and the kernel of {n} is tainted (B) "
                f"until it reboots. Nothing to do for the data; the taint goes with the next reboot. "
                f"Last: {last[:160]}", node=n, count=count), keep


def _journal_items(look):
    """kmsg_journal_aborted: a node that aborted its journal of a datastore keeps its cluster
    locks there until it is rebooted. Its heartbeat runs on other LUNs, so o2cb does not fence
    it; the journal fence of its node scripts does, while it is on and runs."""
    items = []
    for sid, by in sorted(journal_aborts(look).items()):
        for n, e in sorted(by.items()):
            at = e['at']
            fence = jfence_state(look, n)
            if fence == 'on':
                way = (f"its heartbeat runs on other LUNs, so o2cb does not fence it, but its journal fence is on: "
                       f"{n} fences itself as o2cb would, within seconds of the abort, and the others replay its "
                       f"journal and go on. Still up, the fence did not take: migrate what can still move off {n}, "
                       f"then reboot it")
            else:
                why = {'off': ', and its journal fence is off (ocfs2_journal_fence)',
                       'stopped': ', and its journal fence does not run',
                       'old': ', and its node scripts have no journal fence'}.get(fence, '')
                way = (f"its heartbeat runs on other LUNs, so it does not fence{why}. Only a reboot of {n} releases "
                       f"them: migrate what can still move off {n}, then reboot it; the others replay its journal "
                       f"and go on")
            items.append(item(
                'kmsg_journal_aborted', 'critical',
                f"{n} aborted its journal of {sid}: {e['count']} kernel line(s) since its boot, the last "
                f"{'at ' + _when(int(at)) if at is not None else 'without a time'}. A metadata write of {n} (a new "
                f"file, a delete, a size change) could not reach the LUN, most likely because its paths of {sid} were "
                f"gone when the queueing gave up. {n} cannot write metadata to {sid} any more and keeps every cluster "
                f"lock it holds there, so the other nodes wait on the files and directories it touched, without "
                f"limit; {way} (Runbooks: A node aborted its journal). Last: {e['last'][:160]}",
                node=n, storage=sid, count=e['count'], at=at))
    return items


def _bundle_of(p):
    pp = (p or {}).get('pp_conf') or {}
    v = ((pp.get('files') or {}).get('bundle.conf') or {}).get('VERSION') if pp.get('state') == 'ok' else None
    return int(v) if isinstance(v, str) and v.isdigit() and len(v) <= 6 else None


def jfence_state(look, n):
    """What the journal fence of node n does about an aborted journal: 'on' (it fences the node),
    'off' (its switch file says so), 'stopped' (its unit is not active), 'old' (node scripts
    without it), or None where that cannot be told or the domain is not PegaProx's."""
    p = look.readable.get(n)
    if not look.managed or not p:
        return None
    v = _bundle_of(p)
    if v is None:
        return None
    if v < JFENCE_BUNDLE:
        return 'old'
    units, jf = p.get('units') or {}, p.get('jfence') or {}
    if units.get('state') != 'ok' or jf.get('state') != 'ok':
        return None
    if (units['units'].get(JFENCE_UNIT) or {}).get('active') != 'active':
        return 'stopped'
    return 'on' if jf['switch'] else 'off'


def jfence_items(look):
    """The journal fence of the nodes of a managed domain: journal_fence_fenced for a node that
    left its marker (a warning for a day, then a note for a week; critical while it is of the
    boot the node still runs, as the fence did not take), journal_fence_not_running for a node
    whose unit is not active while the switch is on, and journal_fence_differs for a node whose
    switch file says other than this PegaProx. Nodes with older node scripts are left to
    scripts_outdated."""
    items = []
    if not look.managed:
        return items
    want = look.domain.get('journal_fence')
    names = {ds.get('storeid') for ds in look.domain.get('datastores') or []}
    for n, p in sorted(look.readable.items()):
        v = _bundle_of(p)
        if v is None or v < JFENCE_BUNDLE:
            continue
        jf = p.get('jfence') or {}
        if jf.get('state') != 'ok':
            look.unknown.append(_unknown(n, 'journal fence', jf.get('error')))
            continue
        if jf['marker'] is not None:
            got = _jfence_marker(look, n, jf, names)
            if got:
                items.append(got)
        units = p.get('units') or {}
        if want is True and units.get('state') == 'ok':
            u = units['units'].get(JFENCE_UNIT) or {}
            if u.get('active') != 'active':
                items.append(item('journal_fence_not_running', 'warning',
                                  f"The journal fence of {n} does not run (its unit is "
                                  f"{u.get('active') or 'not known to systemd'}): should {n} abort its journal of a "
                                  f"datastore, it keeps its cluster locks there and the other nodes wait on them until "
                                  f"someone reboots it. Restart {JFENCE_UNIT} on {n}, or update the node scripts.",
                                  node=n))
        if isinstance(want, bool) and jf['switch'] != want:
            items.append(item('journal_fence_differs', 'warning',
                              f"The journal fence is {'on' if want else 'off'} on this PegaProx (ocfs2_journal_fence), "
                              f"but {'off' if want else 'on'} on {n}: \"Update node scripts\" writes it to the nodes.",
                              node=n))
    return items


def _jfence_marker(look, n, jf, names):
    """journal_fence_fenced of the marker the journal fence of node n left, None once it is
    older than JFENCE_NOTE_S or cannot be read."""
    m = jf['marker']
    at = _whole(m.get('AT'))
    if m.get('FORMAT') != '1' or at is None:
        return None
    sid = m.get('STOREID') if m.get('STOREID') in names else None
    where = sid or str(m.get('MOUNTPOINT') or 'a datastore')[:80]
    dev = str(m.get('DEVICE') or '?')[:32]
    how = 'a panic' if m.get('METHOD') == 'panic' else 'a reset'
    kw = {'node': n, 'at': at}
    if sid:
        kw['storage'] = sid
    if jf['boot_id'] and m.get('BOOT') == jf['boot_id']:
        return item('journal_fence_fenced', 'critical',
                    f"{n} tried to fence itself at {_when(at)}, as its journal of {where} ({dev}) aborted, but it "
                    f"still runs the same boot: the SysRq write did not take. It keeps its cluster locks on {where} "
                    f"and the other nodes wait on them: migrate what can still move off {n}, then reboot it "
                    f"(Runbooks: A node aborted its journal).", **kw)
    age = look.now - at
    if age >= JFENCE_NOTE_S:
        return None
    return item('journal_fence_fenced', 'warning' if age < JFENCE_WARN_S else 'info',
                f"{n} fenced itself by {how} at {_when(at)}: its journal of {where} ({dev}) aborted, which leaves a "
                f"node holding its cluster locks there, and the others replayed its journal once it was gone. Most "
                f"likely its paths of {where} were lost while it wrote metadata there: look at its paths and the "
                f"array before it takes load again (Runbooks: A node aborted its journal).", **kw)


def journal_aborts(look):
    """{storeid: {node: {'count', 'last', 'at'}}} of the kernel lines that say a node aborted
    its journal of a datastore: JBD2 names the device (its multipath map or a path of it on
    that node), the commit thread of the volume the start of its UUID. A line about another
    device, such as an ext4 of the node itself, counts for none."""
    dss = [(ds.get('storeid'), str(ds.get('uuid') or '').replace('-', '').upper()[:6], ds.get('wwid'))
           for ds in look.domain.get('datastores') or [] if ds.get('storeid')]
    starts = [u for _s, u, _w in dss if len(u) == 6]
    # two volumes whose UUIDs start alike cannot be told apart by their commit thread
    by_uuid = {u: sid for sid, u, _w in dss if len(u) == 6 and starts.count(u) == 1}
    out = {}
    for n, p in sorted(look.readable.items()):
        k = p.get('kmsg') or {}
        if k.get('state') != 'ok':
            continue
        bd = p.get('blockdev') or {}
        maps = (bd.get('maps') or {}) if bd.get('state') == 'ok' else {}
        by_dev = {}
        for sid, _u, w in dss:
            m = maps.get(w) if w else None
            if m:
                by_dev[m['dm']] = sid
                by_dev.update((x['name'], sid) for x in m.get('slaves') or ())
        for ln in kmsg_lines(k['lines'], look.domain):
            got = ocfs2_probe.journal_abort_of(ln)
            sid = (by_dev if got[0] == 'dev' else by_uuid).get(got[1]) if got else None
            if not sid:
                continue
            e = out.setdefault(sid, {}).setdefault(n, {'count': 0, 'last': '', 'at': None})
            e['count'] += 1
            e['last'] = ln[:400]
            e['at'] = kmsg_time(ln)
    return out


def aborted_words(aborts, sid, n):
    """The sentence a hang or a lock wait on `sid` seen from node `n` gets when a node aborted
    its journal there ('' for none): that node is what they wait for."""
    who = sorted(aborts.get(sid) or ())
    if not who:
        return ''
    if who == [n]:
        return f' {n} aborted its journal of {sid} (kmsg_journal_aborted): only a reboot of {n} ends this.'
    names = ', '.join(who)
    return (f" {names} aborted {'its journal' if len(who) == 1 else 'their journals'} of {sid} "
            f"(kmsg_journal_aborted) and {'keeps its' if len(who) == 1 else 'keep their'} locks there until "
            f"{'it is' if len(who) == 1 else 'they are'} rebooted: reboot {names}.")


def _dio_items(look, n, lines, span, uring_gone, dm_errors=0):
    """kmsg_direct_io_failed by the error ocfs2_dio_end_io printed as bytes: -5 (EIO) is how
    io_uring fails on OCFS2 over multipath, and how any direct write fails that the node could
    not get to the LUN (its paths gone, the queueing of multipath over): while no disk on the
    datastores runs io_uring it is that, a warning (lab: a guest write on a node whose paths of
    the datastore were cut, aio=native everywhere). -28 (ENOSPC) is a datastore that ran out of
    space during a direct write; any other number is named as it is."""
    out = []
    by = ocfs2_probe.dio_errors(lines)
    eio = by.pop(DIO_EIO, None)
    if eio:
        at = kmsg_time(eio['last'])
        if uring_gone and (at is None or look.now - at < DIO_QUIET_S):
            near = f' with the {dm_errors} I/O error(s) on multipath maps it logged' if dm_errors else ''
            out.append(item('kmsg_direct_io_failed', 'warning',
                            f"{n} logged {eio['count']} 'Direct IO failed' error(s) with EIO{span}: direct writes "
                            f"the node could not get to the LUN{near}, as a path or LUN loss of {n} gives; the writer "
                            f"got the error (a guest with werror=stop pauses). No guest disk on these datastores uses "
                            f"io_uring now. The line goes with the next reboot of {n}. Last: {eio['last'][:160]}",
                            node=n, errno=DIO_EIO, count=eio['count']))
        elif uring_gone:
            out.append(item('kmsg_direct_io_failed', 'warning',
                            f"{n} logged {eio['count']} 'Direct IO failed' error(s) with EIO"
                            f"{span or ' since its last boot'}, none in the last {DIO_QUIET_S // 3600} h, and no guest "
                            f"disk on these datastores uses io_uring now: it goes with the next reboot of {n}. Last: "
                            f"{eio['last'][:160]}", node=n, errno=DIO_EIO, count=eio['count']))
        else:
            out.append(item('kmsg_direct_io_failed', 'critical',
                            f"{n} logged {eio['count']} 'Direct IO failed' error(s) with EIO{span}: a guest disk most "
                            f"likely runs with io_uring. Last: {eio['last'][:160]}", node=n, errno=DIO_EIO,
                            count=eio['count']))
    full = by.pop(DIO_ENOSPC, None)
    if full:
        out.append(item('kmsg_direct_io_failed', 'warning',
                        f"{n} logged {full['count']} 'Direct IO failed' error(s) with ENOSPC{span}: a datastore ran "
                        f"out of space during a direct write, and the writer got an error for it (a guest with "
                        f"werror=stop pauses). PegaProx locks a datastore at its fill limit for the disks, clones and "
                        f"snapshots it makes (fill_locked), but writes into thin space go on until it is full: free "
                        f"space there. The line goes with the next reboot of {n}. Last: {full['last'][:160]}",
                        node=n, errno=DIO_ENOSPC, count=full['count']))
    if by:
        last = max(by.values(), key=lambda e: e['at'])['last']
        count = sum(e['count'] for e in by.values())
        nums = sorted(e for e in by if e is not None)
        said = 'error ' + ', '.join(map(str, nums)) if nums else 'no error number'
        if nums and None in by:
            said += ' or none'
        out.append(item('kmsg_direct_io_failed', 'warning',
                        f"{n} logged {count} 'Direct IO failed' error(s) with {said}{span}: a direct write to an OCFS2 "
                        f"datastore failed and the writer got the error. Last: {last[:160]}",
                        node=n, errnos=nums, count=count))
    return out


def orphans_repaired(look):
    """{'at', 'storeid'}: the end of the newest repair of a datastore of the domain that ran to
    its end (exit 0 or 1), from what the readable nodes keep of their fsck runs (the result of
    the last one, the logs of the last two) and what an earlier look saw (look.carry
    [ORPHAN_CARRY]); None for none. Kept in look.kept for the next look.

    MK Dec 2026 - Pass 4a of a repair frees every inode in the orphan directories, but the
    kernel lines of the refusals stay in the ring buffer until a reboot, and the note kept
    naming the freed inodes as if the repair had not worked. A refusal line names no device
    and no volume, and an inode number is a block of its own volume, the same on another one:
    no line maps to its datastore. So the end of the newest repair of any datastore of the
    domain starts the count again, also one whose fsck.ocfs2 printed errors of its own (it
    ran Pass 4a all the same). An inode still left there, or on another datastore, is logged
    again at the next orphan scan, about every 20 minutes on each node. A check frees nothing
    and skips the orphan directories (-n), so it does not count.

    MK Dec 2026 - the carry lives in the memory of this instance only, and a check afterwards
    replaces the result of the repair on its node: in the lab a repair and then a check of the
    same datastore on the same node, and after a restart of PegaProx the note named the freed
    inodes again. The node keeps the log of the run before as .log.1, so the probe reads the
    first and last lines of both logs and when each was written last: the end of a repair
    holds over a restart and one later run of the same datastore on that node, without a node
    bundle or a database change. Two later runs there, with no look in between, lose it."""
    best = look.carry.get(ORPHAN_CARRY)
    if not (isinstance(best, dict) and type(best.get('at')) is int and isinstance(best.get('storeid'), str)):
        best = None
    sids = {ds.get('storeid') for ds in look.domain.get('datastores') or ()}
    for _n, p in sorted(look.readable.items()):
        pp = p.get('pp_conf') or {}
        if pp.get('state') != 'ok':
            continue
        for sid, res in sorted((pp.get('results') or {}).items()):
            end = _whole(res.get('END'))
            if sid not in sids or res.get('MODE') != 'repair' or res.get('STATE') != 'done' or end is None \
                    or _whole(res.get('RC'), 256) not in (0, 1):
                continue
            if best is None or end > best['at']:
                best = {'at': end, 'storeid': sid}
        for sid, logs in sorted((pp.get('fsck_logs') or {}).items()):
            for lg in logs.values():
                if sid not in sids or lg.get('mode') != 'repair' or lg.get('rc') not in (0, 1) \
                        or type(lg.get('at')) is not int:
                    continue
                if best is None or lg['at'] > best['at']:
                    best = {'at': lg['at'], 'storeid': sid}
    if best is not None:
        look.kept[ORPHAN_CARRY] = best
    return best


def _orphan_item(n, lines, span='', repaired=None):
    """An inode deleted while still open that the orphan scan keeps reading, and the kernel
    refuses: a note however often it comes, None when every refusal came before the end of
    the newest repair (orphans_repaired). Nothing is damaged; the inode and its space stay
    until a repair of the datastore that holds it."""
    refused = [ln for ln in lines if ocfs2_probe.kmsg_kind(ln) == 'orphan_inode']
    after = ''
    if repaired is not None:
        kept = [ln for ln in refused if kmsg_time(ln) is None or kmsg_time(ln) >= repaired['at']]
        if not kept:
            return None
        if len(kept) < len(refused):
            refused = kept
            span = f" since the repair of {repaired['storeid']} ended at {_when(repaired['at'])}"
            after = (f"Refusals from before that repair count no more: the kernel names no datastore in them, so "
                     f"the repair of any datastore of the domain starts the count again, and an inode still left is "
                     f"logged again at the next orphan scan. ")
    inodes = sorted({int(m.group(1)) for m in map(ocfs2_probe.ORPHAN_INODE.search, refused) if m})
    return item('kmsg_orphan_inode', 'info',
                f"{n} logged {len(refused)} refused read(s) of the deleted inode(s) "
                f"{', '.join(f'#{i}' for i in inodes)}{span}: the kernel's orphan scan finds a file that was deleted "
                f"while still open, and this kernel refuses its link count of 0. No data is damaged and the "
                f"datastore stays writable, but the inode and its space stay until a repair (Check filesystem with "
                f"repair, the datastore offline on every node) frees them. {after}A kernel fix for orphaned inodes "
                f"is pending upstream. Last: {refused[-1][:160]}",
                node=n, count=len(refused), inodes=inodes)


def _unit_items(look):
    items = []
    for n, p in look.readable.items():
        u = p['units']
        if u['state'] != 'ok':
            look.unknown.append(_unknown(n, 'units', u['error']))
            continue
        if u['units']['ocfs2.service']['enabled'] != 'masked':
            items.append(item('ocfs2_service_not_masked', 'warning',
                              f"ocfs2.service on {n} is {u['units']['ocfs2.service']['enabled'] or 'not known'}, not "
                              f"masked: its stop runs umount -a and kills what holds the mounts.", node=n))
        for d, have in sorted(u['dropins'].items()):
            if not have:
                items.append(item('dropin_missing', 'warning',
                                  f'The PegaProx drop-in for {d}.service is missing on {n}.', node=n, unit=f'{d}.service'))
        # a fence ends in a panic: without these the node halts there and stays down
        if u['sysctl'].get('panic_on_oops') != 1 or not u['sysctl'].get('panic'):
            items.append(item('panic_sysctl', 'critical',
                              f"{n} has kernel.panic_on_oops={u['sysctl'].get('panic_on_oops')} and "
                              f"kernel.panic={u['sysctl'].get('panic')}: a fence there halts the node until someone "
                              f"resets it, instead of rebooting it. o2cb fencing needs 1 and a reboot delay.", node=n))
    return items


def module_items(look):
    """The OCFS2 modules of the newest installed kernel on each node. Where the probe read what
    the node boots next, ocfs2_watch says whether that kernel brings OCFS2 up, which is the
    better question: the newest one is not always what boots."""
    items = []
    for n, p in look.readable.items():
        m = p['modules']
        if m['state'] != 'ok':
            look.unknown.append(_unknown(n, 'kernel modules', m['error']))
        elif (p.get('boot') or {}).get('state') == 'ok':
            continue
        elif m['newest'] and m['newest_ok'] is False:
            items.append(item('newest_kernel_module_missing', 'warning',
                              f"The newest installed kernel {m['newest']} of {n} has no OCFS2 modules.", node=n))
    return items


def _version_items(look):
    look.vers = vers = pve_versions(look.readable, look.versions)
    for n in sorted(look.readable):
        if vers.get(n) is None:
            # a node left out would make one version look like all of them
            look.unknown.append(_unknown(n, 'Proxmox VE version', look.readable[n]['packages'].get('error')))
    known = {n: v for n, v in vers.items() if v}
    if len(set(known.values())) > 1:
        return [item('mixed_pve_versions', 'warning', mixed_versions_text(known))]
    return []


def budget_health_items(look):
    """The path timeouts the nodes run now against the threshold of the domain."""
    domain, configured, items = look.domain, look.domain.get('threshold'), []
    budget = effective_budget(look.readable, set(domain.get('hb_wwids') or [])
                              | {d['wwid'] for d in domain.get('datastores') or [] if d.get('wwid')} or None)
    gaps = set()
    for u in budget['unread']:
        gaps.add(u['text'])
        look.unknown.append(_unknown(u['node'], 'path timeouts', u['text']))
    if budget['known']:
        items.extend(budget_items(budget, preflight=False, configured=configured))
    else:
        # what the nodes do run can keep the threshold from being worked out as well: a map
        # without paths, a node without multipathd. A map that queues forever has a critical
        # item of its own (apd_queue_forever) and is not named here a second time
        gaps |= {forever_text(q['node'], q['wwid']) for q in budget['queue_forever']}
        real = [t for t in budget['problems'] if t not in gaps]
        if real:
            items.extend(budget_items(dict(budget, problems=real), preflight=False, configured=configured))
    return items


# what an unfinished change explains while the nodes stand between its two states
PENDING_EXPLAINS = frozenset(('cluster_conf_differs', 'cluster_conf_drift', 'configfs_nodes_differ'))
PENDING_WHAT = {'add': 'Adding {node} to the domain', 'remove': 'Removing {node} from the domain',
                 'dead': 'Removing the dead node {node}', 'regions': 'The change of the heartbeat regions'}


def pending_items(look):
    """One item for a node or region change the database holds as not finished: info while
    the job named in it still holds its lease, critical once that job has ended without
    finishing (the nodes may stand half way). Whether the job runs comes with the domain."""
    pend = look.domain.get('pending')
    if not pend:
        return []
    kind, job = pend.get('kind'), pend.get('job_id') or '?'
    what = PENDING_WHAT.get(kind, 'A change of the domain').format(node=pend.get('node') or '?')
    running = pend.get('job_running')
    if running:
        until = pend.get('lease_until')
        if type(until) is not int or until <= 0:
            return [item('domain_change_pending', 'info', f'{what} is under way (job {job}).', kind=kind, job_id=job)]
        # the same end the plan of a node change names (ocfs2_members._claimed)
        at = time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime(until))
        return [item('domain_change_pending', 'info',
                     f'{what} is under way (job {job}). Its claim runs to {at} for now: a job that runs renews it, '
                     f'one that a restart or a failover of PegaProx cut off keeps it until then, when what it sent to '
                     f'the nodes is over, and the change can be finished after that.', kind=kind, job_id=job,
                     claim_until=until)]
    again = ' Run the same change again to finish it' + (', or remove the node to take the add back.'
                                                          if kind == 'add' else '.')
    if running is None:
        said = f'{what} was started by job {job}; whether that job still runs cannot be read.{again}'
    else:
        said = f'{what} did not finish: job {job} ended and left the nodes between the old and the new state.{again}'
    return [item('domain_change_pending', 'critical', said, kind=kind, job_id=job)]


def _not_explained(look, items):
    """items without those an unfinished change explains: the nodes hold cluster.conf of the
    old or the new state, and run the old or the new node list. Anything outside both stays."""
    pend = look.domain.get('pending')
    if not pend:
        return items
    gens = {g for g in (pend.get('old_generation'), pend.get('new_generation')) if g}
    sets = {tuple(map(tuple, s)) for s in (pend.get('old_set'), pend.get('new_set')) if s is not None}
    name = look.domain['cluster_name']
    hashes_inside, sets_inside = True, True
    for p in look.readable.values():
        cc, cf = p['cluster_conf'], p['configfs']
        if cc['state'] == 'ok' and cc['present'] and cc['sha256'] not in gens:
            hashes_inside = False
        c = cf['clusters'].get(name) if cf['state'] == 'ok' else None
        if c is not None and (not sets or _member_set(c) not in sets):
            sets_inside = False
    drop = set()
    if hashes_inside and gens:
        drop |= {'cluster_conf_differs', 'cluster_conf_drift'}
    if sets_inside and sets:
        drop.add('configfs_nodes_differ')
    return [i for i in items if not (i['code'] in drop and i['code'] in PENDING_EXPLAINS)]


def _mountpoint(ds):
    return ds.get('mountpoint') or f"/mnt/pve/{ds.get('storeid')}"


def _when(epoch):
    return time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(epoch)) if isinstance(epoch, int) else 'an unknown time'


def _offline_items(sid, off):
    """The one item of a datastore that is held offline or under fsck."""
    if off is None or not (off['held'] or off['running']):
        return []
    where = {'storage': sid}
    if off['running']:
        how = f" ({off['mode']})" if off['mode'] else ''
        return [item('fsck_running', 'info', f"fsck{how} runs on {', '.join(off['running'])} for {sid}; the "
                                             f"datastore stays offline until it ends.", nodes=off['running'], **where)]
    if off['differs']:
        said = (f"{', '.join(off['on'])} hold it, {', '.join(off['without'])} do not" if off['without']
                else f"{', '.join(off['on'])} hold it with different holds")
        way = ('Mount brings it back on every node, as fsck ended clean for that hold' if off['clean'] and
               not off.get('mixed') else 'Mount with release lifts the holds left and brings it back on every node')
        return [item('datastore_offline', 'warning', f'The nodes do not agree that {sid} is offline: {said}. {way}.',
                     **where)]
    since, node = _when(off['since']), off['node'] or 'the fsck node'
    res = off['result'] or {}
    if res.get('STATE') == 'refused':
        return [item('datastore_offline', 'warning',
                     f"{sid} is offline for {off['reason']} since {since}, and fsck refused to run on {node}: "
                     f"{str(res.get('REASON') or 'see its log')[:ocfs2_probe.FSCK_REASON_MAX]}", **where)]
    if res.get('STATE') == 'stopped':
        if off['mode'] == 'check':
            return [item('datastore_offline', 'warning',
                         f"The check of {sid} on {node} was stopped before it ended (exit {off['rc']}): run it "
                         f"again.", rc=off['rc'], **where)]
        return [item('fsck_errors_left', 'critical',
                     f"The repair of {sid} on {node} was stopped before it ended (exit {off['rc']}), a shutdown "
                     f"or a stop of its unit: the filesystem may be half repaired. The datastore stays offline; "
                     f"run the repair again.", rc=off['rc'], **where)]
    if res.get('STATE') == 'running' and off['node'] not in (off.get('unread') or ()):
        # its unit is not running, and the run never wrote its end: killed, or the node went down
        if off['mode'] == 'check':
            return [item('datastore_offline', 'warning',
                         f"The check of {sid} on {node} ended without writing its result (killed, or the node "
                         f"went down): run it again.", **where)]
        return [item('fsck_errors_left', 'critical',
                     f"The repair of {sid} on {node} ended without writing its result (killed, or the node went "
                     f"down): the filesystem may be half repaired. The datastore stays offline; run the repair "
                     f"again.", **where)]
    if off['clean'] is False and off['mode'] == 'check' and off.get('problems') and off['rc'] in (0, 1):
        return [item('fsck_errors_left', 'critical',
                     f"The check of {sid} on {node} {fsck_said(off['rc'], off['problems'], off['fixed'], 'check')}: "
                     f"the problems are still there. The datastore stays offline; run a repair, or mount it with "
                     f"release. Its log is {off['log']} on {node}.", rc=off['rc'], problems=off['problems'], **where)]
    if off['clean'] is False and off.get('own_errors') and off['rc'] in (0, 1):
        # MK Dec 2026 - fsck ended as if all went well, but printed an error of its own
        said = fsck_said(off['rc'], off['problems'], off['fixed'], off['mode'])
        way = ('run a repair, or mount it with release' if off['mode'] == 'check' else
               'run Check filesystem on it (a check, which changes nothing): PegaProx mounts it again once the '
               'check finds nothing and logs no such error')
        return [item('fsck_errors_left', 'critical',
                     f"The {'check' if off['mode'] == 'check' else 'repair'} of {sid} on {node} {said}, but "
                     f"{own_said(off['own_errors'])} besides the problems it asked about (such as an internal logic "
                     f"failure): whether the filesystem is sound is not told. The datastore stays offline; {way}. "
                     f"Its log is {off['log']} on {node}.", rc=off['rc'], own_errors=off['own_errors'], **where)]
    if off['clean'] is False:
        return [item('fsck_errors_left', 'critical',
                     f"fsck {off['mode'] or ''} of {sid} on {node} ended with exit {off['rc']}: errors are left. The "
                     f"datastore stays offline; " + ('run a repair.' if off['mode'] == 'check' else
                                                     f"its log is {off['log']} on {node}; open a support bundle."),
                     rc=off['rc'], **where)]
    said = fsck_said(off['rc'], off.get('problems'), off.get('fixed'), off['mode'])
    if off['clean'] and not off['remount']:
        return [item('datastore_offline', 'warning',
                     f'{sid} is offline on purpose since {since}; fsck {said}: mount it again when done.',
                     **where)]
    if off['clean']:
        return [item('datastore_offline', 'info', f'{sid} is offline since {since}; fsck {said}, and PegaProx '
                                                  f'mounts it again.', **where)]
    return [item('datastore_offline', 'warning',
                 f"{sid} is held offline for {off['reason']} since {since}, and fsck did not end: check "
                 f"{off['log']} on {node}.", **where)]


def _out_for_maintenance(look):
    """The nodes with the maintenance marker that PegaProx has in maintenance."""
    return {n for n, p in look.readable.items() if n in look.maintenance_nodes
            and (p.get('units') or {}).get('state') == 'ok' and (p.get('units') or {}).get('hold_marker')}


def _datastore_health(look):
    """Each datastore on each node: mounted, the filesystem it should be, writable, answering,
    its fill level and a recovery under way; and a datastore held offline on purpose, whose
    missing mounts are no fault."""
    out, readable, unknown = [], look.readable, look.unknown
    aborts = None
    for ds in look.domain.get('datastores') or []:
        mp = _mountpoint(ds)
        sid = ds.get('storeid')
        uuid = str(ds.get('uuid') or '').replace('-', '').upper()
        off = offline_of(ds, readable)
        held = set(off['on']) if off and off['held'] else set()
        # a node PegaProx took out for maintenance unmounted them on purpose: maint_node_out says so
        held |= _out_for_maintenance(look)
        df, claimed = None, set()
        for n, p in sorted(readable.items()):
            mt = p['mounts']
            if mt['state'] != 'ok':
                unknown.append(_unknown(n, f'mount of {sid}', mt['error']))
                continue
            m = next((x for x in mt['mounts'] if x['target'] == mp), None)
            if m is None:
                if n in held:
                    continue
                if mt['more']:
                    unknown.append(_unknown(n, f'mount of {sid}', 'too many mounts to list'))
                else:
                    out.append(item('datastore_not_mounted', 'critical', f'{sid} is not mounted on {n}.',
                                    node=n, storage=sid))
                continue
            fs = p['fs_state']
            vols = fs['volumes'] if fs['state'] == 'ok' else {}
            vol_uuid = next((u for u, v in vols.items() if v['device'] == m['maj_min']), None)
            if vol_uuid is None:
                # debugfs not read, or not mounted: which filesystem sits there, a recovery and
                # the local alloc window are then all not known
                unknown.append(_unknown(n, f'filesystem state of {sid}',
                                        fs['error'] if fs['state'] != 'ok' else 'debugfs shows no state for this mount'))
            elif uuid and vol_uuid != uuid:
                out.append(item('datastore_wrong_device', 'critical',
                                f'{mp} on {n} holds the OCFS2 {vol_uuid}, not {sid} ({uuid}).', node=n, storage=sid))
                continue
            if m['options']['read_only']:
                out.append(item('datastore_read_only', 'critical',
                                f'{sid} is mounted read-only on {n}: OCFS2 hit an error and remounted it.',
                                node=n, storage=sid))
            if m['check'] == 'hanging':
                if aborts is None:
                    aborts = journal_aborts(look)
                said, sev = aborted_words(aborts, sid, n), 'critical'
                if not said:
                    # MK Dec 2026 - inside the dead time after a crash, with the node up again
                    # and its heartbeat held back, stat and df wait for what it held, as the
                    # lock waits do: a warning that says so, as lock_wait_long has it. The lab
                    # showed it critical and without a word, next to those lock waits
                    from pegaprox.core import ocfs2_watch
                    waits = {x: up for x, up in (ocfs2_watch.evictions(look)[1].get(sid) or {}).items() if x != n}
                    if waits:
                        sev = 'warning'
                        said = ocfs2_watch.dead_time_words(look, p) + ocfs2_watch.eviction_words(waits)
                out.append(item('datastore_hanging', sev, f'{sid} does not answer on {n}: stat and df hang.' + said,
                                node=n, storage=sid))
                continue
            if m['check'] != 'ok':
                unknown.append(_unknown(n, f'mount of {sid}', f"the check {m['check']}"))
                continue
            # df of a cluster filesystem reads the same on every node: the first that answers it
            # speaks for all, whichever node has it unmounted or hanging. MK Dec 2026 - one
            # without a size is named and is no answer: the next node's is taken
            if df is None:
                if m['size_bytes']:
                    df = m
                else:
                    unknown.append(_unknown(n, f'fill level of {sid}', 'df gave no size'))
            vol = vols.get(vol_uuid) if vol_uuid else None
            # a node with a window on this volume has it in df's used space already
            if vol and isinstance(vol.get('la_win_moves'), int) and vol['la_win_moves'] >= 1:
                claimed.add(n)
            if vol and vol['recovery_nodes']:
                out.append(item('recovery_running', 'warning',
                                f"{sid} on {n} is recovering node(s) {', '.join(map(str, vol['recovery_nodes']))}.",
                                node=n, storage=sid))
        if df is not None:
            out.extend(_fill_items(look, ds, df, claimed))
        out.extend(_offline_items(sid, off))
    return out


def _fill_items(look, ds, df, claimed):
    """fill_locked or fill_level of one datastore from one df, counting the local alloc
    windows the nodes may still claim (core/ocfs2_fill.py, the same figure the lock uses). A
    domain nobody gave limits locks at FILL_HARD_PCT, with the kernel's window where the mount
    names none."""
    from pegaprox.core import ocfs2_fill
    sid = ds.get('storeid')
    limit = ds.get('fill_limit_pct') or (FILL_LIMIT_DEFAULT if look.managed else FILL_HARD_PCT)
    la = ds.get('localalloc_mb') or (df.get('options') or {}).get('localalloc_mb') or LA_KERNEL_DEFAULT_MB
    # a managed datastore is held the same way here and by the lock, whichever read it first
    cid = look.domain.get('cluster_id') if look.managed else None
    st = ocfs2_fill.fill_state(df['size_bytes'], df['used_bytes'], la, sorted(look.domain.get('nodes') or {}),
                               claimed, limit, was_locked=ocfs2_fill.was_locked(cid, sid, limit, ds.get('uuid')))
    ocfs2_fill.note(cid, sid, limit, ds.get('uuid'), st)
    got = ocfs2_fill.severity(st)
    if got is None:
        return []
    code, sev = got
    pct, reserve = st['effective_pct'], _gib(st['reserve'])
    extra = {}
    if code == 'fill_locked':
        # where it opens again, also at the limit; a found domain is never held, it opens at the limit
        release = ocfs2_fill.release_text(st) if cid else ''
        text = (f"{sid} is {pct:.1f} % full counting the local alloc windows of its nodes ({reserve} held for "
                f"them, limit {limit} %{release}): PegaProx puts no new disk, clone, copy, restore, import or "
                f"snapshot on it. Grow the LUN or free space; the Proxmox VE GUI does not know this limit.")
        extra['release_pct'] = st['release_pct']
    else:
        text = (f"{sid} is {pct:.1f} % full counting the local alloc windows of its nodes ({reserve} held for them, "
                f"{_gib(df.get('avail_bytes'))} free in df, limit {limit} %).")
    return [item(code, sev, text, storage=sid, percent=pct, limit=limit, reserve_bytes=st['reserve'], **extra)]


def _portals_without_session(look, n, p):
    """The target@portal entries of the domain that node n has no iSCSI session to, None when
    its sessions could not be read (unknown then) or the domain logs in no targets."""
    targets = [t for t in look.domain.get('targets') or () if isinstance(t, str) and '@' in t]
    if not targets:
        return None
    sec = p.get('iscsi') or {}
    if sec.get('state') != 'ok':
        look.unknown.append(_unknown(n, 'iSCSI sessions', sec.get('error') or 'not read'))
        return None
    have = {(s.get('target'), str(s.get('portal') or '').rsplit(',', 1)[0]) for s in sec['sessions']}
    return [t for t in targets if tuple(t.rsplit('@', 1)) not in have]


def _path_health(look):
    """The paths of every LUN of the domain on every node, each LUN once: a region LUN gets
    the heartbeat codes (it keeps a node out of the domain when it is gone), a datastore LUN
    that is no region the plain ones. A region LUN down to one path is critical on a node that
    may not lose another region. A LUN whose target has a portal without a session on that
    node runs on fewer paths than the portals give: the item names the portal, whatever
    multipath counts (a path that never came is no failed path in its map)."""
    out = []
    domain = look.domain
    regions = [r['wwid'] for r in sorted(domain.get('regions') or (), key=lambda r: r['position'])] \
        if domain.get('regions') else list(domain.get('hb_wwids') or [])
    wwids = list(dict.fromkeys(regions + [d['wwid'] for d in domain.get('datastores') or [] if d.get('wwid')]))
    region = set(regions)
    for n, p in sorted(look.readable.items()):
        mp = p['multipath']
        if mp['state'] != 'ok':
            look.unknown.append(_unknown(n, 'multipath', mp['error']))
            continue
        hb = p.get('o2hb') or {}
        q = hb.get('quorum_regions') if hb.get('state') == 'ok' else None
        left = margin(len(q), len(hb.get('failed_regions') or ())) if q else None
        devs = {d['wwid']: d for d in mp['devices']}
        gone = _portals_without_session(look, n, p) or []
        for w in wwids:
            d = devs.get(w)
            hbl = w in region
            if d is None:
                out.append(item('heartbeat_lun_missing' if hbl else 'lun_missing', 'critical',
                                f'{w} is no multipath map on {n}'
                                + (': the node cannot rejoin the domain until the LUN is back or the region moved.'
                                   if hbl else '.'), node=n, wwid=w))
            elif d['active_paths'] < 1:
                out.append(item('heartbeat_lun_paths_failed' if hbl else 'paths_failed', 'critical',
                                f'{w} has no active path on {n}.', node=n, wwid=w))
            else:
                mine = _lun_targets(p, w)
                lost = [t for t in gone if t.rsplit('@', 1)[0] in mine]
                if d['active_paths'] >= 2 and not lost:
                    continue
                sev = 'critical' if hbl and d['active_paths'] < 2 and left is not None and left <= 0 else 'warning'
                text = (f"{w} runs on {d['active_paths']} of {d['total_paths']} path(s) on {n}"
                        + (', and the node may not lose a region' if sev == 'critical' else ''))
                if lost:
                    pairs = [t.rsplit('@', 1) for t in lost]
                    text += (f"; it has no iSCSI session to {', '.join(f'{a} at {b}' for a, b in pairs)} (a login "
                             f"iscsid gave up at boot, or a logout). pegaprox-ocfs2-retry logs in again while o2cb "
                             f"runs, or now: iscsiadm -m node -T {pairs[0][0]} -p {pairs[0][1]} --login")
                out.append(item('heartbeat_lun_degraded' if hbl else 'paths_degraded', sev, text + '.',
                                node=n, wwid=w, **({'portals': lost} if lost else {})))
    return out


RANK = {'critical': 3, 'unknown': 2, 'warning': 1, 'ok': 0}


def summarize(items, unknown):
    """critical before unknown before warning before ok: a part that could not be read is
    never ok, and a known critical is never hidden behind it."""
    if any(i['severity'] in ('critical', 'refusal') for i in items):
        return 'critical'
    if unknown:
        return 'unknown'
    if any(i['severity'] == 'warning' for i in items):
        return 'warning'
    return 'ok'
