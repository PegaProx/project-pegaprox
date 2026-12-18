# -*- coding: utf-8 -*-
"""What a look at a running OCFS2 domain watches besides the set of its regions - MK Dec 2026

  heartbeat   how long the write of each region has been pending, against the dead time the
              node runs: from the heartbeat watch of the node, which samples every 2 s and
              keeps its peaks, or from the point sample of this look where no watch runs.
              25 % of the dead time warns, 50 % is where the kernel starts its timeout
              negotiation. A node fences itself once half or more of its quorum regions
              failed, so slow regions that alone could get it there are critical
  kernel log  heartbeat, o2net and thin array lines of the ring buffer: critical while new
              since the last look, a warning for a day, then a note until the node reboots.
              A critical that never clears is one nobody reads any more
  locks       the oldest waiter of each datastore on each node (locking_state, which keeps
              its wait times only with CONFIG_OCFS2_FS_STATS) and the mean lock time since
              the last look. While a dead node is recovered every lock may wait for the
              dead time, so that is a warning at most; so is a wait while the others have
              yet to evict a node that crashed and is back up without its heartbeat (the
              node bundle holds that back for the dead time, lab: back after 10 s, evicted
              at 64 s). A node the DLM of a datastore still counts as a member on the
              others, while that node answers and has neither the datastore mounted nor its
              DLM domain joined, and either heartbeats again or has been up longer than the
              dead time and EVICT_MARGIN_S, was never evicted: the locks it held keep the
              datastore standing still
  latency     the mean time an I/O took on each map since the last look, a note only
  MTU         per o2net peer and iSCSI portal the MTU a node sends with, and whether a full
              frame that must not fragment arrives
  kernels     the running and the next kernel of each node against the tested list,
              whether the next one can bring OCFS2 up at all, and the known issues of the
              kernels the nodes run

items(look) is a part of ocfs2_eval.health() (ocfs2_eval._ITEM_MODULES). explain_locks() is
the live read behind GET .../datastores/<storeid>/locks: who holds what a waiter waits for.
"""

import math
import re

from pegaprox.core import nodejobs
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_kernels as K
from pegaprox.core import ocfs2_probe as P
from pegaprox.core import ocfs2_state
from pegaprox.core import ocfs2_steps

KEY = 'ocfs2_watch'

HB_SLOW_PCT = 25
HB_HUNG_PCT = 50
HB_LAG_MS = 6000
HB_WATCH_STALE_S = 60
# the node scripts that bring the heartbeat watch
HBWATCH_BUNDLE = 2
# a look counts what happened since the one before it, give or take the time a look takes;
# the first one looks back one interval and a half
RECENT_SLACK_S = 30
FIRST_LOOK_S = 330
KMSG_DAY_S = 24 * 3600

LOCK_WAIT_SHOW_MS = 1000
LOCK_WAIT_WARN_MS = 10000
LOCK_WAIT_CRIT_MS = 30000
# past the dead time the others evict a silent node and recover its locks (lab: 2 to 10 s);
# a node up longer than both and still a member of their DLM was not evicted
EVICT_MARGIN_S = 30
# a note until a measured load says what a slow mean is
LOCK_MEAN_INFO_MS = 50
LOCK_MEAN_MIN_GETS = 100
LOCK_TOP = 5

# the same holds for the latency of a map
LATENCY_INFO_MS = 50
LATENCY_MIN_IOS = 100

TITLES = {
    'heartbeat_write_slow': 'heartbeat writes are slow',
    'heartbeat_write_hung': 'heartbeat writes hang',
    'heartbeat_fence_risk': 'a node is close to fencing itself',
    'hbwatch_not_running': 'the heartbeat watch does not run',
    'heartbeat_slot_collision': 'another node heartbeats in the slot of a node',
    'kmsg_hb_write_hung': 'the kernel logged a hung heartbeat write',
    'kmsg_hb_all_hung': 'the kernel logged a heartbeat region down for every node',
    'kmsg_hb_write_timeout': 'the kernel logged a heartbeat write timeout',
    'kmsg_hb_io_error': 'the kernel logged heartbeat I/O errors',
    'kmsg_o2net_idle': 'an o2net connection timed out',
    'kmsg_o2net_no_conn': 'o2net could not connect to a node',
    'kmsg_thin_soft_threshold': 'the array reached a thin provisioning threshold',
    'kmsg_thin_space_exhausted': 'the array ran out of thin provisioned space',
    'kmsg_lun_lost_permanently': 'the array reports a LUN as gone for good',
    'lock_wait_long': 'a cluster lock wait is long',
    'dlm_recovery_running': 'the DLM of a datastore is recovering',
    'dlm_node_not_evicted': 'a node came back without being evicted',
    'dlmfs_domain_left': 'an OCFS2 tool left its lock domain on a node',
    'mtu_differs': 'the MTU differs between the nodes',
    'mtu_path_blocked': 'full-size frames are dropped on a path',
    'kernel_known_bad': 'a node runs a kernel with a known OCFS2 problem',
    'kernel_untested': 'a node runs a kernel series not tested with OCFS2',
    'kernel_next_known_bad': 'the next boot of a node starts a kernel with a known OCFS2 problem',
    'boot_kernel_not_ready': 'the kernel a node boots next cannot bring OCFS2 up',
    'boot_kernel_unknown': 'which kernel a node boots next cannot be told',
    'mixed_kernel_series': 'the nodes run different kernel series',
}
INFO_TITLES = {
    'heartbeat_write_lag': 'heartbeat writes lag',
    'heartbeat_peak_24h': 'heartbeat writes were slow in the last day',
    'lock_stats_unavailable': 'lock statistics are not available',
    'lock_mean_slow': 'cluster locks take long on average',
    'mtu_not_testable': 'the path MTU could not be tested',
    'kernel_patch_untested': 'a node runs a kernel release not tested with OCFS2',
    'kernel_next_untested': 'the next boot of a node starts an untested kernel',
    'kernel_known_issue': 'the nodes run a kernel with a known OCFS2 issue',
    'datastore_latency_high': 'a datastore answers slowly',
}

# (kind of ocfs2_probe.KMSG_KINDS, code, what a new line is, what the lines are, what it means)
# 'day' is critical for a whole day: two nodes in one slot end in a fence either way
KMSG_WATCH = (
    ('hb_write_hung', 'kmsg_hb_write_hung', 'critical', 'hung heartbeat write(s)',
     'a region LUN held a heartbeat write for half the dead time or longer'),
    ('hb_all_hung', 'kmsg_hb_all_hung', 'critical', 'heartbeat write(s) hung for every node',
     'a region LUN stalled for every node: look at that LUN and its array'),
    ('hb_write_timeout', 'kmsg_hb_write_timeout', 'critical', 'heartbeat write timeout(s)',
     'the kernel gave up on a region: after the dead time, or usually after about one and a half dead times when '
     'every node lost it and runs it under the same o2hb number'),
    ('hb_io_error', 'kmsg_hb_io_error', 'critical', 'heartbeat I/O error(s)',
     'a region LUN fails its writes; it is marked failed after the dead time, or usually after about one and a half '
     'dead times when every node lost it and runs it under the same o2hb number'),
    ('hb_other_node', 'heartbeat_slot_collision', 'day', "line(s) saying another node writes its heartbeat slot",
     'two nodes run with one o2cb number, or another cluster heartbeats on the LUN'),
    ('o2net_idle', 'kmsg_o2net_idle', 'critical', 'o2net connection timeout(s)',
     'a node stopped answering on the cluster network'),
    ('o2net_no_conn', 'kmsg_o2net_no_conn', 'critical', 'failed o2net connection(s)',
     'a node could not reach another one on port 7777'),
    ('thin_soft_threshold', 'kmsg_thin_soft_threshold', 'warning', 'thin provisioning threshold warning(s)',
     'the thin pool of the array runs low; with regions on data LUNs a full pool can fence the domain'),
    ('thin_space_exhausted', 'kmsg_thin_space_exhausted', 'critical', 'out-of-space write error(s)',
     'the thin pool of the array is full and writes fail'),
    ('lun_lost_permanently', 'kmsg_lun_lost_permanently', 'critical', "'logical unit not supported' answer(s)",
     'the array says a LUN is gone for good: it does not come back by itself'),
)
# kinds a node logs for any LUN it has: they count only on a path or map of the domain
DEVICE_KINDS = frozenset(('thin_soft_threshold', 'thin_space_exhausted', 'lun_lost_permanently'))
# the heartbeat thread is named after the start of its region's UUID: o2hb- and as much of it
# as the 15 characters of a task name leave (10 hex digits), 8 on older kernels
_HB_THREAD = re.compile(r'\(o2hb-([0-9A-Fa-f]{8,10}),')
# mlog puts the task that runs into the line: o2hb_bio_end_io runs as whatever task completes
# the I/O (another region's thread, ksoftirqd), and its line names no device. Only what the
# heartbeat thread logs itself tells its region
_BIO_END = re.compile(r'\):o2hb_bio_end_io:')
_HB_START = re.compile(r'o2hb: Heartbeat started on region ([0-9A-Fa-f]{32})\b')
_IMAGE = re.compile(r'^/?images/([0-9]{1,9})/')


def hb_thread_regions(lines, names, former=None):
    """The regions the o2hb threads of `lines` belong to: the label of each region of `names`
    (UUID -> name) whose UUID starts as a thread name does. A thread no region of `names`
    matches ran a region the domain no longer has: named as the others are, by the start of
    its UUID and its LUN, where `former` (UUID -> LUN, what the database still knows of the
    regions it removed) has it, else as such. A line of o2hb_bio_end_io names no region: the
    task in it is the one that completed the I/O."""
    short = sorted({m.group(1).upper() for ln in lines if not _BIO_END.search(ln)
                    for m in [_HB_THREAD.search(ln)] if m})
    rest = [s for s in short if not any(u.startswith(s) for u in names)]
    former = {_uuid(u): w for u, w in (former or {}).items() if _uuid(u) not in names}
    gone = [f'region {u[:8]} ({w}), which the domain no longer runs' for u, w in sorted(former.items())
            if any(u.startswith(s) for s in rest)]
    rest = [s for s in rest if not any(u.startswith(s) for u in former)]
    return [_label(u, names) for u in sorted(names) if any(u.startswith(s) for s in short)] + gone + \
        (['a region the domain no longer runs' if len(rest) == 1 else f'{len(rest)} regions the domain no longer '
                                                                      f'runs'] if rest else [])

_RANK = {'info': 0, 'warning': 1, 'critical': 2}


def _sec(p, name):
    s = (p or {}).get(name)
    return s if isinstance(s, dict) and s.get('state') == 'ok' else None


def _why(p, name):
    return ((p or {}).get(name) or {}).get('error') or 'the probe did not answer this part'


def _uuid(value):
    return str(value or '').replace('-', '').upper()


def _when(epoch):
    return E._when(int(epoch)) if isinstance(epoch, (int, float)) else 'an unknown time'


def _domain_wwids(domain):
    return list(dict.fromkeys(list(domain.get('hb_wwids') or [])
                              + [d['wwid'] for d in domain.get('datastores') or [] if d.get('wwid')]))


def _mounted(p, ds):
    """Whether the node has the datastore mounted: True, False, or None when not read."""
    mt = _sec(p, 'mounts')
    if mt is None:
        return None
    return any(m['target'] == E._mountpoint(ds) for m in mt['mounts'])


# ---------------------------------------------------------------------------
# the look
# ---------------------------------------------------------------------------

def items(look):
    """(items, unknown, view, carry) of one look at a domain; see the module text."""
    since = look.since if isinstance(look.since, (int, float)) else look.now - FIRST_LOOK_S
    before = look.carry.get(KEY) or {}
    out, unknown = [], []
    names = _region_names(look)
    its, hb = _heartbeat(look, names, since, unknown)
    out += its
    out += _kmsg(look, names, since)
    its, locks, totals = _locks(look, before.get('locks') or {}, unknown)
    out += its
    its, latency, counters = _latency(look, before.get('dmstat') or {})
    out += its
    its, network = _mtu(look, unknown)
    out += its
    its, kernels = _kernels(look, unknown)
    out += its
    view = {'heartbeat': hb, 'locks': locks, 'latency': latency, 'network': network, 'kernels': kernels}
    return out, unknown, view, {'locks': totals, 'dmstat': counters}


def public(view):
    """What a caller without cluster.admin sees: no WWID, UUID, lock name, address or path."""
    view = view or {}
    hb = {n: None if v is None else {'worst_pct': v['worst_pct'], 'margin': v['margin'], 'failed': len(v['failed'])}
          for n, v in (view.get('heartbeat') or {}).get('nodes', {}).items()}
    locks = {sid: {n: None if v is None else {'waiting': v.get('waiting'), 'oldest_ms': v.get('oldest_ms')}
                   for n, v in by.items()}
             for sid, by in (view.get('locks') or {}).items()}
    latency = {}
    for n, maps in (view.get('latency') or {}).items():
        for v in (maps or {}).values():
            if v.get('storeid'):
                latency.setdefault(v['storeid'], {})[n] = {'read_ms': v['read_ms'], 'write_ms': v['write_ms']}
    return {'heartbeat': {'nodes': hb}, 'locks': locks, 'latency': latency, 'kernels': view.get('kernels')}


# ---------------------------------------------------------------------------
# heartbeat timing
# ---------------------------------------------------------------------------

def _region_names(look):
    """{UUID: (position, wwid[, words])} of the regions: from the rows of a managed domain,
    with the words the other items name a region by, else by the device each region runs on in
    configfs and the region LUNs of the domain."""
    out = {}
    for r in look.domain.get('regions') or []:
        u = _uuid(r.get('uuid'))
        if u:
            out[u] = (r.get('position'), r.get('wwid'), E.region_words(look.domain, r.get('uuid')))
    if out:
        return out
    order = list(look.domain.get('hb_wwids') or [])
    name = look.domain['cluster_name']
    for p in look.readable.values():
        cf, bd = _sec(p, 'configfs'), _sec(p, 'blockdev')
        if not cf or not bd:
            continue
        by_dm = {m['dm']: w for w, m in bd['maps'].items()}
        for u, r in ((cf['clusters'].get(name) or {}).get('regions') or {}).items():
            w = by_dm.get(r.get('dev'))
            if w and u not in out:
                out[u] = (order.index(w) + 1 if w in order else None, w)
    return out


def _label(uuid, names):
    """A region as the other items and the panel name it: the start of its UUID and its LUN,
    never its place in the rows, which moves with every region change."""
    got = tuple(names.get(uuid) or ())
    if len(got) > 2 and got[2]:
        return got[2]
    w = got[1] if len(got) > 1 else None
    return f'region {uuid[:8]} ({w})' if w else f'region {uuid[:8]}'


def _dead_ms(look, p):
    cf = _sec(p, 'configfs')
    t = (cf['clusters'].get(look.domain['cluster_name']) or {}).get('dead_threshold') if cf else None
    t = t or look.domain.get('threshold')
    return E.dead_time(t) * 1000 if isinstance(t, int) and t >= 2 else None


def _fresh_watch(p):
    """The heartbeat watch of the node when it wrote its file within HB_WATCH_STALE_S of the
    node's own clock and saw the heartbeat; else None, and the point sample has to do."""
    w = _sec(p, 'hbwatch')
    if not w or not w['present'] or not w['o2hb'] or w['clock'] is None or w['now'] is None:
        return None
    return w if abs(w['clock'] - w['now']) <= HB_WATCH_STALE_S else None


def _pct(ms, dead):
    return None if ms is None else int(ms * 100 // dead)


def _bundle_version(p):
    pp = _sec(p, 'pp_conf')
    v = ((pp or {}).get('files') or {}).get('bundle.conf', {}).get('VERSION') if pp else None
    return int(v) if isinstance(v, str) and v.isdigit() and len(v) <= 6 else None


def _heartbeat(look, names, since, unknown):
    items, nodes = [], {}
    recent = since - RECENT_SLACK_S
    slow = {}            # UUID -> {node: row} of the regions slow or hung now
    seen = {}            # UUID -> [node] that evaluated it
    for n, p in sorted(look.readable.items()):
        if look.managed and (_bundle_version(p) or 0) >= HBWATCH_BUNDLE:
            items.extend(_watch_items(n, p, unknown))
        o2 = _sec(p, 'o2hb')
        if not o2 or not o2['available'] or o2['live_regions'] is None:
            # heartbeat_set_items has said what it could not read
            nodes[n] = None
            continue
        dead = _dead_ms(look, p)
        if dead is None:
            unknown.append(E._unknown(n, 'heartbeat timing', 'the dead time of the node cannot be read'))
            nodes[n] = None
            continue
        watch = _fresh_watch(p)
        live, quorum = set(o2['live_regions']), set(o2['quorum_regions'] or ())
        failed = set(o2['failed_regions'] or ())
        rows = []
        for u, r in sorted(o2['regions'].items(), key=lambda kv: (kv[1]['num'] is None, kv[1]['num'] or 0, kv[0])):
            if r['num'] is None or r['num'] not in live:
                continue
            w = (watch['regions'].get(u) if watch else None)
            if w:
                now_ms, peak, p24 = w['cur'], max(w['p1h'], w['cur']), w['p24h']
                is_slow, is_hung = w['t25'] >= recent, w['t50'] >= recent
            else:
                now_ms = peak = r['elapsed_ms']
                p24 = None
                is_slow = peak is not None and peak * 100 >= HB_SLOW_PCT * dead
                is_hung = peak is not None and peak * 100 >= HB_HUNG_PCT * dead
            row = {'uuid': u, 'num': r['num'], 'position': names.get(u, (None, None))[0],
                   'wwid': names.get(u, (None, None))[1], 'now_ms': now_ms, 'peak_1h_ms': peak if w else None,
                   'peak_24h_ms': p24, 'last_slow_at': (w['t25'] or None) if w else None,
                   'last_hung_at': (w['t50'] or None) if w else None, 'quorum': r['num'] in quorum,
                   'failed': r['num'] in failed, 'peak_ms': peak}
            # past the dead time and not failed: the kernel has not counted it, or not yet
            row['over'] = now_ms is not None and now_ms > dead and not row['failed']
            row['level'] = None if row['failed'] else 'hung' if (is_hung or row['over']) else 'slow' if is_slow else None
            # the watch saw it stall since the look before, and it writes in time again now
            row['back'] = bool(w) and now_ms is not None and now_ms * 100 < HB_SLOW_PCT * dead and not row['failed']
            rows.append(row)
            seen.setdefault(u, []).append(n)
            if row['level']:
                slow.setdefault(u, {})[n] = dict(row, dead=dead)
        # every failed bit counts, the one a removed region left as well
        q = len(quorum)
        margin = E.margin(q, len(failed)) + 1 if q else None
        worst = max([_pct(r['peak_ms'], dead) or 0 for r in rows] or [0])
        nodes[n] = {'source': 'watch' if watch else 'sample', 'dead_ms': dead, 'quorum': q, 'failed': sorted(failed),
                    'margin': margin, 'worst_pct': worst,
                    'regions': [{k: v for k, v in r.items() if k not in ('peak_ms', 'over', 'level', 'back')}
                                for r in rows]}
        items.extend(_node_heartbeat(n, rows, dead, margin, q, names, recent))
    items.extend(_slow_items(slow, seen, names, {n: _region_starts(look, p) for n, p in look.readable.items()}))
    return items, {'nodes': nodes}


def _node_heartbeat(n, rows, dead, margin, q, names, recent):
    out = []
    risky = [r for r in rows if r['level'] and r['quorum'] and not r.get('back')]
    if risky and margin is not None and margin >= 1 and len(risky) >= margin:
        out.append(E.item('heartbeat_fence_risk', 'critical',
                          f"{n} fences itself if {margin} more of its {q} quorum regions fail; slow now: "
                          + ', '.join(_label(r['uuid'], names) for r in risky) + '.',
                          node=n, margin=margin, regions=[r['uuid'] for r in risky]))
    calm = [r for r in rows if not r['level'] and not r['failed'] and r['peak_ms'] is not None]
    if not any(r['level'] for r in rows):
        lag = [r for r in calm if r['peak_ms'] >= HB_LAG_MS]
        if lag:
            r = max(lag, key=lambda x: x['peak_ms'])
            out.append(E.item('heartbeat_write_lag', 'info',
                              f"Heartbeat writes lag on {n}: {_label(r['uuid'], names)} up to "
                              f"{r['peak_ms'] / 1000:.1f} s ({_pct(r['peak_ms'], dead)} % of the dead time).", node=n))
    day = [r for r in rows if not r['level'] and r['peak_24h_ms'] is not None
           and r['peak_24h_ms'] * 100 >= HB_SLOW_PCT * dead and not (r['last_slow_at'] or 0) >= recent]
    if day:
        r = max(day, key=lambda x: x['peak_24h_ms'])
        out.append(E.item('heartbeat_peak_24h', 'info',
                          f"{_label(r['uuid'], names)} held heartbeat writes on {n} up to "
                          f"{r['peak_24h_ms'] / 1000:.0f} s within the last day ({_pct(r['peak_24h_ms'], dead)} % "
                          f"of the dead time), the last time at {_when(r['last_slow_at'])}.", node=n))
    return out


def _region_starts(look, p):
    """{UUID: Unix time} of the last 'Heartbeat started on region' line the kernel log of the
    node holds for each region; {} where it was not read."""
    k = _sec(p, 'kmsg')
    out = {}
    for ln in E.kmsg_lines(k['lines'], look.domain) if k else ():
        m = _HB_START.search(ln)
        at = E.kmsg_time(ln) if m else None
        if at is not None:
            out[m.group(1).upper()] = at
    return out


def _slow_items(slow, seen, names, starts=None):
    """One item for a region slow on every node that ran it then (the LUN or its array), else
    one per node (that node's paths). A node that started the region only after the last slow
    write the others saw (it rebooted, or was down) saw nothing of it either way."""
    out = []
    for u in sorted(slow):
        by = slow[u]
        label = _label(u, names)
        # the later of both: a write that hung, then one that was slow, ends at the slow one
        last = max(max(r.get('last_hung_at') or 0, r.get('last_slow_at') or 0) for r in by.values())
        late = sorted(n for n in seen[u] if n not in by and last and ((starts or {}).get(n) or {}).get(u, 0) > last)
        ran = [n for n in seen[u] if n not in late]
        everywhere = len(ran) > 1 and set(by) == set(ran)
        groups = [sorted(by)] if everywhere else [[n] for n in sorted(by)]
        for group in groups:
            rows = [by[n] for n in group]
            hung = any(r['level'] == 'hung' for r in rows)
            # over by now: a warning until the next look, not an alarm that reads as current
            back = all(r.get('back') for r in rows)
            top = max(rows, key=lambda r: (r['peak_ms'] or 0) * 1000 // r['dead'])
            where = (f"on every node that ran it then ({', '.join(late)} started it only afterwards): look at the LUN "
                     f"and its array" if late else 'on every node: look at the LUN and its array') if everywhere else \
                f'only on {group[0]}: look at its paths'
            text = (f"{label}: heartbeat writes {'were ' if back else ''}pending up to "
                    f"{(top['peak_ms'] or 0) / 1000:.0f} s ({_pct(top['peak_ms'], top['dead'])} % of the dead time of "
                    f"{top['dead'] // 1000} s) {where}.")
            over = [r for r in rows if r['over']]
            if over:
                r = over[0]
                text += (f" It has not written for {r['now_ms'] / 1000:.0f} s, past the dead time, and is not marked "
                         f"failed: " + ('the kernel fails it any moment.' if r['quorum'] else
                                        'it is not yet a quorum device, its timeout does not count.'))
            elif back:
                text += f" It writes in time again ({max(r['now_ms'] for r in rows) / 1000:.1f} s now)."
            else:
                # the peak is the watch's of the last hour: a stall a little earlier can be the larger one
                nows = [r['now_ms'] for r in rows if r['now_ms'] is not None]
                if nows and max(nows) + 1000 < (top['peak_ms'] or 0):
                    text += f" Pending {max(nows) / 1000:.0f} s now; the peak is of the last hour."
                if hung:
                    text += ' The kernel starts its timeout negotiation from half the dead time.'
            where_kw = {'nodes': group} if everywhere else {'node': group[0]}
            where_kw.update(region=u, wwid=names.get(u, (None, None))[1])
            if hung:
                out.append(E.item('heartbeat_write_hung', 'warning' if back else 'critical', text, **where_kw))
            else:
                out.append(E.item('heartbeat_write_slow', 'warning', text, **where_kw))
    return out


def _watch_items(n, p, unknown):
    """hbwatch_not_running for a node whose node scripts bring the watch."""
    w = p.get('hbwatch') or {}
    if w.get('state') != 'ok':
        unknown.append(E._unknown(n, 'heartbeat watch', _why(p, 'hbwatch')))
        return []
    why = []
    units = _sec(p, 'units')
    unit = (units['units'].get('pegaprox-ocfs2-hbwatch.service') or {}) if units else None
    if unit is not None and unit.get('active') != 'active':
        why.append(f"its unit is {unit.get('active') or 'not known to systemd'}")
    if not w['present']:
        why.append('it left no state file')
    elif w['clock'] is not None and w['now'] is not None and w['clock'] - w['now'] > HB_WATCH_STALE_S:
        why.append(f"its state file is {w['clock'] - w['now']} s old")
    elif w['clock'] is None or w['now'] is None:
        why.append('the age of its state file cannot be told')
    if not why:
        return []
    return [E.item('hbwatch_not_running', 'warning',
                   f"The heartbeat watch of {n} does not run ({'; '.join(why)}): a heartbeat stall between two "
                   f"looks goes unseen. Restart pegaprox-ocfs2-hbwatch.service on {n}, or update the node scripts.",
                   node=n)]


# ---------------------------------------------------------------------------
# the kernel log
# ---------------------------------------------------------------------------

def aged(gravity, at, now, since):
    """The severity of a kind of kernel line whose last line is from `at` (None: no time on
    it): `gravity` while newer than the look before, a warning for a day, then info. 'day'
    stays critical for that whole day."""
    if gravity == 'day':
        return 'critical' if at is None or now - at < KMSG_DAY_S else 'info'
    if at is not None and at >= since - RECENT_SLACK_S:
        return gravity
    return 'warning' if at is None or now - at < KMSG_DAY_S else 'info'


def _kinds(lines, wanted):
    """{kind: [line]} of the lines of the wanted kinds, by the same first match parse_kmsg counts with."""
    out = {k: [] for k in wanted}
    for ln in lines:
        for kind, pat in P.KMSG_KINDS:
            if pat.search(ln):
                if kind in out:
                    out[kind].append(ln)
                break
    return out


def _devices(look, p):
    """The dm and path names of the domain's maps on the node, None when not read."""
    bd = _sec(p, 'blockdev')
    if bd is None:
        return None
    out = set()
    for w in _domain_wwids(look.domain):
        m = bd['maps'].get(w)
        if m:
            out.add(m['dm'])
            out.update(s['name'] for s in m['slaves'])
    return out


def _kmsg(look, names, since):
    out = []
    for n, p in sorted(look.readable.items()):
        k = _sec(p, 'kmsg')
        if not k:
            # kmsg_items has said it could not read them
            continue
        counts = k['counts']
        todo = [row for row in KMSG_WATCH if counts.get(row[0])]
        if not todo:
            continue
        # what a node logged before the domain existed is not about it
        kept = E.kmsg_lines(k['lines'], look.domain)
        lines = _kinds(kept, {row[0] for row in todo})
        span = E.kmsg_since(k, kept)
        devs = _devices(look, p) if any(row[0] in DEVICE_KINDS for row in todo) else None
        for kind, code, gravity, what, means in todo:
            got = lines[kind]
            if kind in DEVICE_KINDS and devs is not None:
                got = [ln for ln in got if P.kmsg_device(ln) in devs or P.kmsg_device(ln) is None]
            if not got:
                continue
            last = got[-1]
            at = E.kmsg_time(last)
            sev = aged(gravity, at, look.now, since)
            extra = ''
            if kind == 'hb_io_error':
                regs = hb_thread_regions(got, names, look.domain.get('former_regions'))
                extra = f" ({', '.join(regs)})" if regs else ' (of a heartbeat region the lines do not name)'
            elif kind in DEVICE_KINDS and P.kmsg_device(last) is None:
                extra = ' (the line names no device, so it may be about another LUN of the node)'
            out.append(E.item(code, sev, f"{n} logged {len(got)} {what}{extra}{span}, the last at {_when(at)}: "
                                         f"{means}. Last: {last[:160]}", node=n, count=len(got), at=at))
    return out


# ---------------------------------------------------------------------------
# lock waits
# ---------------------------------------------------------------------------

def _stats(lk, vols):
    if lk['fs_stats'] is not None:
        return lk['fs_stats']
    # no kernel config in /boot: a lock got at all says the counters run
    return any((v.get('totals') or {}).get('gets_pr', 0) + (v.get('totals') or {}).get('gets_ex', 0) > 0
               for v in vols)


def _recovering(look, p, uuid):
    """The o2cb numbers being recovered on that volume of the node ([] for none): what fs_state
    and the DLM say, and domain nodes the heartbeat of the node does not see."""
    nums = set()
    fs = _sec(p, 'fs_state')
    vol = (fs['volumes'].get(uuid) if fs else None) or {}
    nums.update(vol.get('recovery_nodes') or ())
    lk = _sec(p, 'locks')
    dlm = (lk['dlm'].get(uuid) if lk else None) or {}
    if dlm.get('reco_state') == 'ACTIVE':
        nums.update(x for x in (dlm.get('reco_map') or [dlm.get('dead_node')]) if isinstance(x, int) and x < 255)
    o2 = _sec(p, 'o2hb')
    if o2 and o2['livenodes'] is not None:
        want = {v.get('number') for v in look.domain['nodes'].values() if v.get('number') is not None}
        nums.update(want - set(o2['livenodes']))
    return sorted(nums)


def _mean(now, before):
    """{'pr', 'ex'} mean lock time in ms per mode since the totals of the look before, None for
    a mode without enough locks or after a remount reset the counters."""
    out = {'pr': None, 'ex': None, 'gets': {'pr': 0, 'ex': 0}}
    if not now or not before:
        return out
    for mode in ('pr', 'ex'):
        try:
            gets = now[f'gets_{mode}'] - before[f'gets_{mode}']
            ns = now[f'ns_{mode}'] - before[f'ns_{mode}']
        except (KeyError, TypeError):
            continue
        if gets <= 0 or ns < 0:
            continue
        out['gets'][mode] = gets
        out[mode] = round(ns / gets / 1e6, 1)
    return out


def _locks(look, before, unknown):
    items, view, totals = [], {}, {}
    dss = _datastores(look)
    numbers = {v.get('number'): n for n, v in look.domain['nodes'].items()}
    stuck, evicting = evictions(look)
    aborts = E.journal_aborts(look)
    for sid, _u, _ds in dss:
        view[sid] = {}
    for n, p in sorted(look.readable.items()):
        lk = p.get('locks') or {}
        mounted = {sid: _mounted(p, ds) for sid, _u, ds in dss}
        if lk.get('state') == 'ok':
            items.extend(_dlmfs_items(n, lk, dss))
        if lk.get('state') != 'ok' or not lk['debugfs']:
            for sid in view:
                view[sid][n] = None
            if any(m is not False for m in mounted.values()):
                unknown.append(E._unknown(n, 'lock waits', _why(p, 'locks') if lk.get('state') != 'ok'
                                          else 'debugfs is not mounted'))
            continue
        vols = {u: lk['volumes'][u] for _s, u, _d in dss if u in lk['volumes']}
        stats = _stats(lk, vols.values())
        if vols and not stats:
            items.append(E.item('lock_stats_unavailable', 'info',
                                f'The kernel of {n} keeps no OCFS2 lock statistics (CONFIG_OCFS2_FS_STATS): lock '
                                f'waits on it are not visible, only how many locks are busy.', node=n))
        dead = _dead_ms(look, p)
        kept = {}
        for sid, u, ds in dss:
            v = vols.get(u)
            if v is None:
                view[sid][n] = None
                if mounted[sid]:
                    unknown.append(E._unknown(n, f'lock waits of {sid}', 'debugfs shows no lock state for this mount'))
                continue
            if not v['read']:
                # the byte budget of the look went to the other volumes: said, never "none"
                view[sid][n] = {'read': False, 'stats': stats, 'lockres': None, 'waiting': None, 'busy': None,
                                'oldest_ms': None, 'top': [], 'mean_ms': None, 'recovering': []}
                continue
            if v['odd'] and not v['lockres']:
                unknown.append(E._unknown(n, f'lock waits of {sid}', 'locking_state has a layout PegaProx does not read'))
                view[sid][n] = None
                continue
            rec = _recovering(look, p, u)
            waiting = v['waiting'] if stats else None
            ages = [w['age_us'] // 1000 for w in v['waiters'] if w['age_us'] is not None] if stats else []
            oldest = max(ages) if ages else None
            top = [{'lock': w['name'], 'type': w['type'], 'inode': w['inode'], 'wait_ms': w['age_us'] // 1000,
                    'level': w['level'], 'requested': w['requested']}
                   for w in v['waiters'] if stats and w['age_us'] is not None
                   and w['age_us'] // 1000 >= LOCK_WAIT_SHOW_MS][:LOCK_TOP]
            # MK Dec 2026 - totals of a list the byte budget cut are of part of the locks: a lock
            # that is in this one and was not in the last would count all its history as new.
            # No mean from them, and no baseline for the next look
            whole = not (v['cut'] or v['odd'])
            mean = _mean(v['totals'] if stats and whole else None, (before.get(n) or {}).get(u))
            view[sid][n] = {'read': True, 'partial': bool(v['cut'] or v['odd']), 'stats': stats, 'lockres': v['lockres'],
                            'waiting': waiting, 'busy': v['busy'], 'oldest_ms': oldest, 'top': top,
                            'mean_ms': {'pr': mean['pr'], 'ex': mean['ex']} if stats else None,
                            'recovering': [numbers.get(x, x) for x in rec]}
            if stats and v['totals'] and whole:
                kept[u] = {k: v['totals'][k] for k in ('gets_pr', 'gets_ex', 'ns_pr', 'ns_ex')}
            items.extend(_wait_items(n, sid, v, oldest, rec, numbers, dead, evicting.get(sid) or {},
                                     E.aborted_words(aborts, sid, n)))
            items.extend(_dlm_items(n, sid, p, u, numbers))
            slow = [m for m in ('pr', 'ex') if mean[m] is not None and mean['gets'][m] >= LOCK_MEAN_MIN_GETS
                    and mean[m] >= LOCK_MEAN_INFO_MS]
            if slow:
                items.append(E.item('lock_mean_slow', 'info',
                                    f"Cluster locks of {sid} on {n} took long on average since the last look: "
                                    + ', '.join(f"{m.upper()} {mean[m]:.0f} ms over {mean['gets'][m]} locks"
                                                for m in slow) + '.', node=n, storage=sid))
        if kept:
            totals[n] = kept
    items.extend(stuck)
    # a node not read this time keeps what it had, so its next mean spans two looks
    for n, kept in before.items():
        if n not in totals and n in look.domain['nodes'] and n not in look.readable:
            totals[n] = kept
    return items, view, totals


def _wait_items(n, sid, v, oldest, rec, numbers, dead, evicting=None, aborted=''):
    if oldest is None or oldest < LOCK_WAIT_WARN_MS:
        return []
    w = next(x for x in v['waiters'] if x['age_us'] is not None and x['age_us'] // 1000 == oldest)
    kind = w['type'] or 'cluster'
    what = f"{'an' if kind[0] in 'aeiou' else 'a'} {kind} lock" + \
        (f" of inode {w['inode']}" if w['inode'] is not None else '')
    sev = 'critical' if oldest >= LOCK_WAIT_CRIT_MS else 'warning'
    text = (f"On {n}, {what} on {sid} has waited {oldest // 1000} s (wants {w['requested']}): guest I/O on that file "
            f"stands still.")
    if dead and not aborted:
        text += f' The dead time is {dead // 1000} s.'
    if aborted:
        # a node that aborted its journal there keeps its locks: no dead time ends that wait
        text += aborted
    elif rec:
        # every lock of a dead node waits for its recovery; that is no fault of its own
        sev = 'warning'
        text += ' This happens while node ' + ', '.join(str(numbers.get(x, x)) for x in rec) + ' is recovered.'
    elif evicting:
        # a node that crashed and is up again without its heartbeat: the others evict it at the
        # dead time, and what it held waits until then
        sev = 'warning'
        text += eviction_words(evicting)
    return [E.item('lock_wait_long', sev, text, node=n, storage=sid, wait_ms=oldest, lock=w['name'])]


def eviction_words(evicting):
    """The sentence of a wait that ends when the others evict the nodes of `evicting` {node:
    seconds up or None}: lock_wait_long and datastore_hanging (ocfs2_eval) say the same."""
    return ' It waits for the others to evict ' + ', '.join(
        f'{x} (up again for {up} s)' if up is not None else x for x, up in sorted(evicting.items())) + \
        ', which crashed and runs no heartbeat yet; that happens at the dead time.'


def dead_time_words(look, p):
    """' The dead time is N s.' of the node's probe p, or '' when it is not known."""
    dead = _dead_ms(look, p)
    return f' The dead time is {dead // 1000} s.' if dead else ''


def _datastores(look):
    return [(ds.get('storeid'), _uuid(ds.get('uuid')), ds) for ds in look.domain.get('datastores') or []
            if ds.get('uuid')]


def evictions(look):
    """_not_evicted of the datastores of a look, worked out once for it: the mount items of
    ocfs2_eval ask for the nodes the others wait to evict as well."""
    got = getattr(look, '_evictions', None)
    if got is None:
        got = _not_evicted(look, _datastores(look))
        look._evictions = got
    return got


def _dlmfs_items(n, lk, dss):
    """dlmfs_domain_left: a lock domain of a datastore in dlmfs on a node where no OCFS2 tool
    runs. ocfs2-tools keep one there while they run and take it away at their end; in the lab
    a tunefs.ocfs2 killed during an online grow left it, the node stayed in the DLM domain
    after the unmount, and the next filesystem check stopped at its free check. A tool that
    runs, or a probe that cannot tell, says nothing."""
    if lk.get('ocfs2_tool') is not False:
        return []
    out = []
    for sid, u, _ds in dss:
        files = (lk.get('dlmfs') or {}).get(u)
        if files is None:
            continue
        out.append(E.item(
            'dlmfs_domain_left', 'warning',
            f'{n} keeps the lock domain of {sid} in dlmfs (/dlm/{u}, {files} lock file(s)), which a tunefs.ocfs2 or '
            f'another OCFS2 tool left that did not end: {n} stays in the DLM domain of {sid} after an unmount, so a '
            f'filesystem check or a slot change stops at it. With no OCFS2 tool running on {n}, rm -r /dlm/{u} on {n} '
            f'takes it away (the kernel keeps a lock a process still holds), or reboot {n} (Runbooks: A lock domain '
            f'left in dlmfs).', node=n, storage=sid, files=files))
    return out


def _dlm_items(n, sid, p, uuid, numbers):
    lk, fs = _sec(p, 'locks'), _sec(p, 'fs_state')
    dlm = (lk['dlm'].get(uuid) if lk else None) or {}
    vol = (fs['volumes'].get(uuid) if fs else None)
    if dlm.get('reco_state') != 'ACTIVE' or vol is None or vol.get('recovery_nodes') != []:
        return []
    dead = [x for x in (dlm.get('reco_map') or [dlm.get('dead_node')]) if isinstance(x, int) and x < 255]
    who = ', '.join(str(numbers.get(x, x)) for x in dead) or 'a node'
    return [E.item('dlm_recovery_running', 'warning', f'The DLM of {sid} on {n} recovers {who}.', node=n,
                   storage=sid)]


# the DLM states (dlm_state, Thread Pid line) of a node that has joined a domain or leaves it
# on its own: an unmount takes the node out of the others' maps only at its very end
_DLM_IN = ('JOINED', 'SHUTDOWN', 'LEAVING')


def _heartbeats(p):
    """Whether the node runs its heartbeat now: True, False, or None when not read."""
    o2 = _sec(p, 'o2hb')
    if o2 is None:
        return None
    if not o2['available']:
        return False
    return None if o2['live_regions'] is None else bool(o2['live_regions'])


def _up_s(p):
    st = _sec(p, 'dmstat')
    return st['uptime_ms'] // 1000 if st and isinstance(st.get('uptime_ms'), int) else None


def _not_evicted(look, dss):
    """(items, {storeid: {node: seconds up or None}}). dlm_node_not_evicted: the DLM of a
    datastore on a node that has it mounted still names another node of the domain in its
    domain map, while that node answers, has the datastore not mounted and its own DLM of it
    not joined (none, or one still trying to join). With global heartbeat a node that crashed
    and started its heartbeat again inside the dead time is never evicted: the others drop it
    from one region at a time for about 2 s, never from all of them at once, so they see no
    node go down, and every lock it held keeps the datastore standing still on them. Its own
    mount cannot join. A clean stop of its heartbeat evicts it at once.

    A node that is back without its heartbeat (the node bundle holds it back for the dead time
    after a boot) is the ordinary wait for the eviction, which comes at the dead time: no item,
    it goes into the second part for the lock waits. Only once it heartbeats again, or has been
    up longer than the dead time and EVICT_MARGIN_S, is it one that was not evicted; a node
    whose heartbeat and uptime were both not read is taken for one too."""
    numbers = {v.get('number'): n for n, v in look.domain['nodes'].items() if v.get('number') is not None}
    dead = E.dead_time(look.domain.get('threshold')) if isinstance(look.domain.get('threshold'), int) else None
    out, evicting = [], {}
    for sid, u, ds in dss:
        seen = {}
        for s, p in sorted(look.readable.items()):
            lk = _sec(p, 'locks')
            dlm = (lk['dlm'].get(u) if lk else None) or {}
            for num in dlm.get('domain_map') or ():
                n = numbers.get(num)
                if n and n != s:
                    seen.setdefault(n, []).append(s)
        for n, by in sorted(seen.items()):
            p = look.readable.get(n)
            lk = _sec(p, 'locks') if p else None
            if lk is None or not lk['debugfs'] or _mounted(p, ds) is not False:
                continue
            state = (lk['dlm'].get(u) or {}).get('state')
            if state in _DLM_IN:
                continue
            hb, up = _heartbeats(p), _up_s(p)
            late = up is not None and dead is not None and up > dead + EVICT_MARGIN_S
            if not hb and not late and (hb is False or up is not None):
                evicting.setdefault(sid, {})[n] = up
                continue
            out.append(E.item(
                'dlm_node_not_evicted', 'critical',
                f"The DLM of {sid} on {', '.join(by)} still counts {n} as a member, while {n} has {sid} not mounted "
                f"and " + ('is still trying to join its DLM domain' if state else 'has not joined its DLM domain')
                + f": {n} came back inside the dead time and was never evicted, and every lock it held keeps {sid} "
                f"standing still on the others. Keep the heartbeat of {n} off for longer than the dead time: on {n} "
                f"mask o2cb and stop the retry timer, then o2cb.init offline; the others evict it within seconds. "
                f"Then unmask o2cb and reboot {n} cleanly (Runbooks: A node came back inside the dead time).",
                node=n, storage=sid, nodes=by))
    return out, evicting


# ---------------------------------------------------------------------------
# map latency
# ---------------------------------------------------------------------------

def _latency(look, before):
    items, view, counters = [], {}, {}
    sids = {ds['wwid']: ds.get('storeid') for ds in look.domain.get('datastores') or [] if ds.get('wwid')}
    wwids = _domain_wwids(look.domain)
    for n, p in sorted(look.readable.items()):
        st = _sec(p, 'dmstat')
        if st is None:
            # a note only, nothing alerts on it: the view says it was not read
            view[n] = None
            if n in before:
                counters[n] = before[n]
            continue
        prev = before.get(n) or {}
        same_boot = prev.get('boot_id') and prev.get('boot_id') == st['boot_id'] and \
            isinstance(prev.get('uptime_ms'), int) and isinstance(st['uptime_ms'], int) and \
            st['uptime_ms'] > prev['uptime_ms']
        span = (st['uptime_ms'] - prev['uptime_ms']) // 1000 if same_boot else None
        maps, keep = {}, {}
        for w in wwids:
            m = st['maps'].get(w)
            if not m or m.get('writes') is None:
                continue
            keep[w] = {k: m[k] for k in ('dm', 'reads', 'read_ms', 'writes', 'write_ms')}
            old = (prev.get('maps') or {}).get(w) if same_boot else None
            row = {'storeid': sids.get(w), 'read_ms': None, 'write_ms': None, 'reads': None, 'writes': None,
                   'interval_s': span}
            if old and old.get('dm') == m['dm']:
                d = {k: m[k] - old[k] for k in ('reads', 'read_ms', 'writes', 'write_ms')}
                if min(d.values()) >= 0:
                    row.update(reads=d['reads'], writes=d['writes'],
                               read_ms=round(d['read_ms'] / d['reads'], 1) if d['reads'] else None,
                               write_ms=round(d['write_ms'] / d['writes'], 1) if d['writes'] else None)
            maps[w] = row
            if row['storeid']:
                items.extend(_latency_items(n, row))
        view[n] = maps
        counters[n] = {'boot_id': st['boot_id'], 'uptime_ms': st['uptime_ms'], 'maps': keep}
    return items, view, counters


def _latency_items(n, row):
    slow = [(what, row[f'{what}_ms'], row[f'{what}s']) for what in ('write', 'read')
            if row[f'{what}_ms'] is not None and (row[f'{what}s'] or 0) >= LATENCY_MIN_IOS
            and row[f'{what}_ms'] >= LATENCY_INFO_MS]
    if not slow:
        return []
    said = ', '.join(f'{what}s took {ms:.0f} ms on average ({count} {what}s)' for what, ms, count in slow)
    return [E.item('datastore_latency_high', 'info',
                   f"{row['storeid']} answers slowly on {n} over the last {row['interval_s']} s: {said}. This stays a "
                   f"note until measurements set a threshold.", node=n, storage=row['storeid'])]


# ---------------------------------------------------------------------------
# path MTU
# ---------------------------------------------------------------------------

def _peer_ips(look):
    ips = {n: v.get('ip') for n, v in look.domain['nodes'].items() if v.get('ip')}
    name = look.domain['cluster_name']
    for p in look.readable.values():
        cf = _sec(p, 'configfs')
        for n, v in (((cf['clusters'].get(name) or {}).get('nodes') or {}) if cf else {}).items():
            if n in look.domain['nodes'] and n not in ips and v.get('ip'):
                ips[n] = v['ip']
    return ips


def _blocked(pg):
    return bool(pg) and pg['small'] == 0 and pg['large'] not in (None, 0)


def _mtu(look, unknown):
    items, o2v, iscv = [], {}, {}
    secs = {}
    for n, p in sorted(look.readable.items()):
        s = _sec(p, 'mtu')
        if s is None:
            unknown.append(E._unknown(n, 'path MTU', _why(p, 'mtu')))
        secs[n] = s
    ips = _peer_ips(look)
    eff, untested, skipped = {}, {}, {}
    for a, s in secs.items():
        if s is None:
            continue
        if not s['ping_tool']:
            items.append(E.item('mtu_not_testable', 'info', f'{a} has no ping: its path MTU could not be tested.',
                                node=a))
        for b in sorted(look.domain['nodes']):
            ip = ips.get(b)
            if b == a or not ip:
                continue
            d, pg = s['dst'].get(ip), s['ping'].get(ip)
            o2v.setdefault(a, {})[b] = {'mtu': d['eff'] if d else None, 'small': pg['small'] if pg else None,
                                        'large': pg['large'] if pg else None}
            if d and d['eff']:
                eff[(a, b)] = d['eff']
            if s['ping_tool'] and (d is None or (pg and pg['small'] != 0)) and ip in s['dst']:
                untested.setdefault(a, []).append(f'{b} ({ip})')
            elif s['ping_tool'] and ip not in s['dst']:
                # MK Dec 2026 - past the probe's limit of destinations: not tested at all, which
                # is not a ping that got no answer
                skipped.setdefault(a, []).append(f'{b} ({ip})')
    if len(set(eff.values())) > 1:
        per = {}
        for (a, _b), e in eff.items():
            per.setdefault(a, set()).add(e)
        items.append(E.item('mtu_differs', 'warning', 'The o2net MTU differs between the nodes: '
                            + ', '.join(f"{a} {'/'.join(map(str, sorted(v)))}" for a, v in sorted(per.items())) + '.'))
    for (a, b), e in sorted(eff.items()):
        pg = secs[a]['ping'].get(ips[b])
        if not _blocked(pg):
            continue
        back = eff.get((b, a))
        if back is not None and back >= e:
            items.append(E.item('mtu_path_blocked', 'critical',
                                f"Frames of {e} bytes from {a} do not reach {b}: o2net TCP between them can stall "
                                f"until the idle timeout fences a node.", node=a, peer=b, mtu=e))
        else:
            other = f'{b} sends with {back}' if back is not None else f'what {b} sends with could not be read'
            items.append(E.item('mtu_path_blocked', 'warning',
                                f"{a} sends frames of {e} bytes that do not reach {b}; {other}, so TCP keeps to the "
                                f"smaller size, but the path drops full frames.", node=a, peer=b, mtu=e))
    items.extend(_iscsi_mtu(look, secs, iscv, untested, skipped))
    for a, what in sorted(untested.items()):
        items.append(E.item('mtu_not_testable', 'info',
                            f"{a} got no ping answer from {', '.join(what)}: the path MTU there could not be tested "
                            f"(ICMP may be filtered).", node=a))
    for a, what in sorted(skipped.items()):
        items.append(E.item('mtu_not_testable', 'info',
                            f"{a} did not test the path MTU to {', '.join(what)}: the probe tests at most "
                            f"{P.MTU_DESTS_MAX} destinations per node.", node=a))
    return items, {'o2net': o2v, 'iscsi': iscv}


def _iscsi_mtu(look, secs, view, untested, skipped=None):
    out, effs = [], {}
    wwids = _domain_wwids(look.domain)
    for n, s in secs.items():
        p = look.readable[n]
        isys, bd = _sec(p, 'iscsi_sys'), _sec(p, 'blockdev')
        if s is None or isys is None or bd is None:
            continue
        lun_paths = {w: {sl['name'] for sl in bd['maps'][w]['slaves']} for w in wwids if w in bd['maps']}
        ours = set().union(*lun_paths.values()) if lun_paths else set()
        sessions = {sid: set(v.get('devices') or ()) for sid, v in isys['sessions'].items()
                    if set(v.get('devices') or ()) & ours and s['conns'].get(sid)}
        blocked = set()
        for sid in sorted(sessions):
            ip = s['conns'][sid]
            d, pg = s['dst'].get(ip), s['ping'].get(ip)
            view.setdefault(ip, {})[n] = {'mtu': d['eff'] if d else None, 'dev': d['dev'] if d else None,
                                          'small': pg['small'] if pg else None, 'large': pg['large'] if pg else None}
            if d and d['eff']:
                effs.setdefault(ip, {})[n] = d['eff']
            if _blocked(pg):
                blocked.add(ip)
            elif s['ping_tool'] and ip in s['dst'] and (d is None or (pg and pg['small'] != 0)):
                if f'the portal {ip}' not in untested.get(n, []):
                    untested.setdefault(n, []).append(f'the portal {ip}')
            elif s['ping_tool'] and ip not in s['dst'] and skipped is not None:
                if f'the portal {ip}' not in skipped.get(n, []):
                    skipped.setdefault(n, []).append(f'the portal {ip}')
        whole = sorted(w for w, paths in lun_paths.items()
                       if {s['conns'][sid] for sid, devs in sessions.items() if devs & paths}
                       and {s['conns'][sid] for sid, devs in sessions.items() if devs & paths} <= blocked)
        if whole:
            out.append(E.item('mtu_path_blocked', 'critical',
                              f"Every iSCSI portal of {', '.join(whole)} on {n} drops full frames "
                              f"({', '.join(sorted(blocked))}): I/O of these LUNs can stall.", node=n, wwids=whole))
        elif blocked:
            out.append(E.item('mtu_path_blocked', 'warning',
                              f"Full frames from {n} do not reach the iSCSI portal(s) {', '.join(sorted(blocked))}; "
                              f"TCP keeps to the smaller size, but the path drops them.", node=n,
                              portals=sorted(blocked)))
    for ip, by in sorted(effs.items()):
        if len(set(by.values())) > 1:
            out.append(E.item('mtu_differs', 'warning', f'The MTU towards the iSCSI portal {ip} differs: '
                              + ', '.join(f'{n} {e}' for n, e in sorted(by.items())) + '.', portal=ip))
    return out


# ---------------------------------------------------------------------------
# kernels
# ---------------------------------------------------------------------------

def _running(p):
    for name, key in (('boot', 'running'), ('modules', 'running'), ('host', 'kernel')):
        s = _sec(p, name)
        if s and s.get(key):
            return s[key]
    return None


def _kernels(look, unknown):
    items, nodes, series = [], {}, {}
    for n, p in sorted(look.readable.items()):
        run = _running(p)
        if run is None:
            unknown.append(E._unknown(n, 'kernel', 'the probe told no running kernel'))
            nodes[n] = None
            continue
        series[n] = K.series(run)
        rated = look.kernels_tested(run)
        entry = {'running': run, 'running_state': rated['state'], 'note': rated.get('note') or '',
                 'next': None, 'next_state': None, 'next_source': None, 'ready': None}
        nodes[n] = entry
        items.extend(_running_items(n, run, rated))
        boot = p.get('boot') or {}
        if boot.get('state') != 'ok':
            unknown.append(E._unknown(n, 'next boot kernel', _why(p, 'boot')))
            continue
        items.extend(_next_items(look, n, run, boot, entry))
    known = {n: s for n, s in series.items() if s}
    if len(set(known.values())) > 1:
        items.append(E.item('mixed_kernel_series', 'warning',
                            'The nodes run different kernel series (' + ', '.join(f'{n} {s}' for n, s in sorted(known.items()))
                            + '): OCFS2 across mixed kernels was only tried within one series.'))
    its, issues = _issue_items(nodes, _not_written(look))
    items.extend(its)
    return items, {'list_version': K.LIST_VERSION, 'nodes': nodes, 'issues': issues}


def _not_written(look):
    """The storages on the domain's mounts that make disks with new space in them (any
    preallocation but full), sorted; None when the storages were not read."""
    if look.storages is None:
        return None
    mps = [E._mountpoint(ds) for ds in look.domain.get('datastores') or []]
    on = E.storages_on_mounts(look.storages, mps)
    return sorted(sid for sid, v in on.items() if E.storage_prealloc(v['entry']) != 'full')


def _issue_items(nodes, not_written=None):
    """One note per known issue the running kernels have, with the nodes that run one. Where
    the image layout keeps the guests clear of it the items of the disks say so. An issue of
    ADVICE_ISSUES loses writes the guest flushed on any layout but full: its note names the
    storages that make such disks and the way out. A note, not a warning: every domain on these
    kernels would stay yellow and alert until a fixed kernel ships, with nothing to acknowledge."""
    items, out = [], {}
    for issue in K.ISSUES:
        hit = sorted(n for n, e in nodes.items() if e and issue in K.issues(e['running']))
        if not hit:
            continue
        out[issue['id']] = hit
        fixed = sorted(issue['fixed'].values(), key=P._kver_key)
        advise = issue['id'] in K.ADVICE_ISSUES and not_written != []
        text = (f"{', '.join(hit)} run{'s' if len(hit) == 1 else ''} a kernel with a known OCFS2 issue: "
                f"{issue['why']}. "
                + (f"Kernels carry its fix from {', '.join(fixed)} on in their series." if fixed else
                   'No kernel is known to carry a fix yet; one is marked here once it ran in the tests.'))
        extra = {}
        if advise:
            where = (f"the datastores {', '.join(not_written)} make" if not_written else
                     'the datastores of the domain could not be read; any but full makes')
            text += (f" Until then {where} disks with new space in them. Put guests that must not lose a write they "
                     f"flushed, databases above all, on a datastore with preallocation full; Guest TRIM makes their "
                     f"space new again.")
            extra['datastores'] = not_written
        items.append(E.item('kernel_known_issue', 'info', text, issue=issue['id'],
                            nodes=hit, kernels=sorted({nodes[n]['running'] for n in hit}), **extra))
    return items, out


def _running_items(n, run, rated):
    st = rated['state']
    if st == 'bad':
        return [E.item('kernel_known_bad', 'critical',
                       f"{n} runs {run}, a kernel with a known OCFS2 problem: {rated.get('note') or 'see the list'}. "
                       f"Boot a kernel without it.", node=n, kernel=run)]
    if st == 'untested':
        # while PegaProx ships no tested kernel at all, every kernel is untested: that is a note
        sev = 'warning' if K.SHIPPED else 'info'
        lead = '' if K.SHIPPED else 'PegaProx ships no tested kernel yet. '
        return [E.item('kernel_untested', sev,
                       f"{lead}{n} runs {run}, whose series {K.series(run) or '?'} is not on the list of kernels OCFS2 "
                       f"ran on. Check it on this cluster (OCFS2 panel, Kernel), or mark it as tested once OCFS2 ran "
                       f"well with it.", node=n, kernel=run)]
    if st == 'patch':
        return [E.item('kernel_patch_untested', 'info',
                       f"{n} runs {run}: its series is on the list of kernels OCFS2 ran on, this release is not.",
                       node=n, kernel=run)]
    return []


def _next_items(look, n, run, boot, entry):
    out = []
    nb = K.next_boot(boot)
    entry['next'], entry['next_source'] = nb['kernel'], nb['source']
    todo = [nb['kernel']] if nb['kernel'] else list(nb['candidates'])
    if not nb['kernel']:
        why = ('lists more kernels in /boot than the probe reads' if boot.get('more') else
               'has a file in /boot whose kernel cannot be named' if boot.get('odd') else
               'pins or picks a kernel the probe cannot match to one in /boot')
        out.append(E.item('boot_kernel_unknown', 'warning',
                          f"Which kernel {n} boots next cannot be told: it {why}. "
                          + ('Every installed kernel then has to bring OCFS2 up.' if todo else
                             'Nothing says OCFS2 comes back after its next reboot.'), node=n))
    unready = []
    for k in todo:
        r = K.readiness(boot, k)
        if not r['ready']:
            what = (['the initrd'] if not r['initrd'] else []) + \
                (['what modinfo says of the OCFS2 modules'] if r['missing'] is None else r['missing'])
            unready.append(f"{k} without {', '.join(what)}")
    entry['ready'] = not unready if todo else None
    if unready:
        out.append(E.item('boot_kernel_not_ready', 'warning',
                          f"{n} would boot {'; '.join(unready)}: OCFS2 would not come up after its next reboot.",
                          node=n, kernel=nb['kernel']))
    states = {}
    for k in todo:
        if k != run:
            states[k] = look.kernels_tested(k)['state']
    if nb['kernel']:
        entry['next_state'] = states.get(nb['kernel'], entry['running_state'])
    bad = sorted(k for k, s in states.items() if s == 'bad')
    new = sorted(k for k, s in states.items() if s in ('untested', 'patch'))
    if bad:
        out.append(E.item('kernel_next_known_bad', 'warning',
                          f"{n} would boot {', '.join(bad)} next, a kernel with a known OCFS2 problem: pin another "
                          f"one with proxmox-boot-tool kernel pin.", node=n, kernel=bad[0]))
    elif new:
        untested = [k for k in new if states[k] == 'untested']
        patch = [k for k in new if states[k] == 'patch']
        said = []
        if untested:
            said.append(f"{', '.join(untested)}, which is not on the list of kernels OCFS2 ran on")
        if patch:
            said.append(f"{', '.join(patch)}, a release of a listed series that is not listed itself: it boots on one "
                        f"node at a time as a canary")
        out.append(E.item('kernel_next_untested', 'info', f"{n} would boot {'; and '.join(said)} next.",
                          node=n, kernel=new[0]))
    return out


# ---------------------------------------------------------------------------
# Explain: who holds what a waiter waits for
# ---------------------------------------------------------------------------

class LockReadError(Exception):
    """The live lock read could not be done; status 400, 404 or 502."""

    def __init__(self, message, status):
        super().__init__(message)
        self.status = status


def _level_name(v):
    return P.DLM_LEVELS.get(v, str(v))


def _vmid(path):
    m = _IMAGE.match(path or '')
    return int(m.group(1)) if m else None


def _run_step(mgr, node, call, opener):
    opener = opener or nodejobs.open_shell
    try:
        shell = opener(mgr, node)
    except nodejobs.NodeError as e:
        return {'ok': False, 'error': str(e)}
    except Exception as e:
        return {'ok': False, 'error': f'node {node}: {type(e).__name__}'}
    if shell is None:
        return {'ok': False, 'error': f'node {node}: no SSH login'}
    try:
        return ocfs2_steps.run(shell, call)
    finally:
        shell.close()


def _datastore(cid, storeid):
    for d in ocfs2_state.list_domains(cid):
        for ds in d['datastores']:
            if ds['storeid'] == storeid:
                return d, ds
    return None, None


def explain_locks(mgr, cid, storeid, node, opener=None):
    """The lock waits of one datastore on one node, read live: the waiters on `node`, for an
    inode its path (and the VM of an image), and from the master of each lock who holds it
    and who else waits. Reads only, debugfs.ocfs2 on the LUN. Raises LockReadError.

    {'storeid', 'node', 'stats' (True/False, None: no kernel config to tell), 'lockres',
    'waiting', 'waiters': [{'lock', 'type', 'inode', 'path', 'vmid', 'wait_ms', 'level',
    'wants', 'master', 'master_number', 'holders' [{'node', 'level'}] | None,
    'waiting_on_master' [{'node', 'level', 'queue'}] | None}], 'unread': [node]}"""
    d, ds = _datastore(cid, storeid)
    if d is None:
        raise LockReadError(f'{storeid} is no datastore of an OCFS2 domain PegaProx manages here', 404)
    names = {n['node']: n['number'] for n in d['nodes']}
    if node not in names:
        raise LockReadError(f'{node} is no node of the domain of {storeid}', 400)
    by_number = {num: n for n, num in names.items()}
    uuid = _uuid(ds['fs_uuid'])
    try:
        call = ocfs2_steps.locks('waiters', storeid, ds['wwid'], uuid)
    except ocfs2_steps.StepError as e:
        raise LockReadError(str(e), 400)
    first = _run_step(mgr, node, call, opener)
    if not first.get('ok'):
        raise LockReadError(f"The lock waits of {storeid} on {node} could not be read: {first.get('error')}", 502)
    queues = {name: (first['owners'].get(name), first['queues'].get(name)) for name in first['owners']}
    asks = {}
    for name, (owner, _q) in queues.items():
        master = by_number.get(owner)
        if master and master != node:
            asks.setdefault(master, []).append(name)
    unread, theirs = [], {}
    if asks:
        from pegaprox.utils.concurrent import run_per_node
        calls = {m: ocfs2_steps.locks('owners', storeid, ds['wwid'], uuid, ns) for m, ns in asks.items()}
        deadline = nodejobs.budget(len(calls), P.LOGIN_TIMEOUT + calls[next(iter(calls))].timeout)
        got = run_per_node({m: (lambda m: _run_step(mgr, m, calls[m], opener)) for m in calls},
                           max_concurrent=nodejobs.FANOUT, timeout=deadline, whole=True)
        for m in sorted(calls):
            r = got.get(m)
            if not isinstance(r, dict) or not r.get('ok'):
                unread.append(m)
                continue
            for name in asks[m]:
                # MK Dec 2026 - only the queue of a node that is the master still: one that
                # names another master now shows its own lock, not who holds it
                if name in r['owners'] and r['owners'][name] == names.get(m):
                    theirs[name] = r['queues'].get(name) or []
    out = []
    for w in first['waiters']:
        name = w['name']
        owner = (queues.get(name) or (None, None))[0]
        master = by_number.get(owner)
        rows = None
        if owner is not None and master == node:
            rows = (queues.get(name) or (None, None))[1] or []
        elif name in theirs:
            rows = theirs[name]
        out.append({
            'lock': name, 'type': P.lock_type(name), 'inode': P.lock_inode(name), 'path': first['paths'].get(name),
            'vmid': _vmid(first['paths'].get(name)), 'wait_ms': None if w['age_us'] is None else w['age_us'] // 1000,
            'level': _level_name(w['level']), 'wants': _level_name(w['requested']), 'master': master,
            'master_number': owner,
            'holders': None if rows is None else [{'node': by_number.get(r['node'], r['node']), 'level': r['level']}
                                                  for r in rows if r['queue'] == 'Granted'],
            'waiting_on_master': None if rows is None else [
                {'node': by_number.get(r['node'], r['node']), 'level': r['level'], 'queue': r['queue']}
                for r in rows if r['queue'] != 'Granted']})
    return {'storeid': storeid, 'node': node, 'stats': first['stats'], 'lockres': first['lockres'],
            'waiting': first['waiting'], 'waiters': out, 'unread': unread}
