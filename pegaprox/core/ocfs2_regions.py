# -*- coding: utf-8 -*-
"""OCFS2 heartbeat regions: which LUNs carry them, how a running domain gets from one region
set to the next, and what the status says of them - MK Dec 2026

Every node of a domain writes its heartbeat to each region and fences itself once half or
more of them stall past the dead time. The regions are a chosen part of the domain's LUNs
(ocfs2_state keeps them in o2cb's order), and each one is a boot dependency of every node:
o2cb comes up only with all of them there.

  arrays    which LUNs share an array, told from the probes (iSCSI target and portal, FC
            node and port names, the NAA 6 prefix of the WWID); LUNs that share any of
            these are one array. An admin's name for a LUN wins and spreads to the LUNs
            the probe put with it. A LUN nothing tells apart carries no region.
  the rule  count: the domain's target (3, 4 or 5) once that many LUNs can carry one,
            else 4 or 3 when there are that many, else 1; never 2. Heartbeat LUNs always
            carry one. Picked fewest first over the arrays; an array that would carry half
            or more needs the admin's word (the primary array, whose loss fences). An even
            count on two arrays puts half on each, and the loss of either fences: one region
            more or one fewer then, where the LUNs and the target allow it.
  a change  dead regions first (their LUN is gone on a running node), one node at a time;
            then the additions, every node at once; then the other removals, one region
            and one node at a time. A node with a mount lets a region go only while it has
            more than 3 (o2cb pins them at 3 or fewer). Neither o2cb remove-heartbeat nor
            o2cb.init online says by its exit code what happened: the region step compares
            what runs before and after (core/ocfs2_steps.py), and the job compares configfs,
            cluster.conf and the database on every node before it starts and once it is
            done. domain.conf names both states while the nodes move, the database holds
            the change as pending until its end.
  ops       heartbeat-add, heartbeat-release and regions-apply (rebalance, repair, take the
            nodes' state, rewrite stopped nodes) here; datastore create, import and delete
            in core/ocfs2_flows.py call into it for their own regions.
  status    a part of the health check (ocfs2_eval._ITEM_MODULES): the set each node runs
            against the database, region LUN paths, placement, and a view of the regions
            for the panel.
"""

import logging
from datetime import datetime, timezone

from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_files, ocfs2_flows as FL, ocfs2_state, ocfs2_steps

log = logging.getLogger(__name__)

OPS = ('heartbeat-add', 'heartbeat-release', 'regions-apply')
NO_PASSWORD = ()
REGIONS_MAX = ocfs2_state.REGIONS_MAX
PIN_CUT = 3                          # o2cb keeps every region while a node has a mount and this many or fewer
O2HB_NUMBERS = 32                    # the region numbers o2hb hands out, lowest free first
RELEASE_MAX = 5
HB_SIZE_MIN = 32 * 1024 ** 2         # what mkfs of a heartbeat LUN takes at least
HB_PICK_MAX = 16 * 1024 ** 3         # a free LUN an offline repair formats on its own: small ones only, as the wizard picks
SWITCH_TEXT = ('Online heartbeat changes are off on this server (Settings, OCFS2 datastores): the regions stay as '
               'they are while o2cb runs.')
# what Add and Release heartbeat LUN let pass of the soundness check where a node with o2cb
# plainly stopped explains it: the change writes that node's files while it stays stopped
# (regions-offline), as Rebalance and Repair regions do
STOPPED_ALLOW = frozenset(('o2cb_not_running', 'heartbeat_node_missing', 'heartbeat_quorum_lost'))
# the way to a third region of a plan that o2cb's pin refuses: no heartbeat LUN is added then
PINNED_TWO = ('bring the LUN of the failed or gone region back, or run Repair regions with Take the domain down for '
              'it, which fills up from free LUNs in the same job (no heartbeat LUN is added while o2cb keeps a '
              'failed region).')

_RANK = {'iqn': 0, 'fcnode': 1, 'portal': 2, 'fcport': 3, 'naa': 4}
_KIND_WORDS = {'iqn': 'the array of target {}', 'fcnode': 'the array of FC node {}', 'portal': 'the array at portal {}',
               'fcport': 'the array of FC port {}', 'naa': 'the array of NAA prefix {}'}


def array_words(key, capital=False):
    """How a message names the array behind `key`: a name the admin gave as it is, a key
    PegaProx took from the paths (kind:value) in words; 'one array' for none."""
    kind, sep, rest = str(key or '').partition(':')
    text = _KIND_WORDS[kind].format(rest) if sep and rest and kind in _KIND_WORDS else (key or 'one array')
    return text[:1].upper() + text[1:] if capital else text


def _item(code, severity, message, node=None):
    return FL._item(code, severity, message, node)


# ---------------------------------------------------------------------------
# arrays
# ---------------------------------------------------------------------------

def _portal(text):
    """The address of an iSCSI portal without port and portal group; IPv6 in brackets."""
    t = (text or '').strip()
    if ',' in t:
        t = t.rsplit(',', 1)[0]
    if t.startswith('['):
        return t.split(']', 1)[0] + ']' if ']' in t else ''
    return t.rsplit(':', 1)[0] if t.count(':') == 1 else t


def _evidence(probes, wwids):
    """{wwid: {(kind, value)}} of what the readable probes tell of each LUN's array."""
    tokens = {w: set() for w in wwids}
    for _n, p in sorted(probes.items()):
        if not p or not p.get('readable') or (p.get('blockdev') or {}).get('state') != 'ok':
            continue
        path_of = {}
        for w in wwids:
            m = p['blockdev']['maps'].get(w)
            for s in (m or {}).get('slaves') or ():
                path_of[s['name']] = w
                # NAA 6: the vendor's OUI and the first digits of its own part, which arrays
                # mostly fill with their serial
                if len(w) == 33 and w[:2] == '36' and all(c in '0123456789abcdefABCDEF' for c in w) and s.get('vendor'):
                    tokens[w].add(('naa', f"{s['vendor']}/{s.get('model') or ''}/{w[1:17].lower()}"))
        sys_, sess = p.get('iscsi_sys') or {}, p.get('iscsi') or {}
        if sys_.get('state') == 'ok':
            by_sid = {s['sid']: s for s in sess.get('sessions') or ()} if sess.get('state') == 'ok' else {}
            for sid, s in sys_['sessions'].items():
                hit = {path_of[d] for d in s.get('devices') or () if d in path_of}
                if not hit:
                    continue
                num = sid[len('session'):]
                row = by_sid.get(int(num)) if num.isdigit() else None
                target = (row or {}).get('target') or s.get('target')
                portal = _portal((row or {}).get('portal'))
                for w in hit:
                    if target:
                        tokens[w].add(('iqn', target))
                    if portal:
                        tokens[w].add(('portal', portal))
        fc = p.get('fc') or {}
        if fc.get('state') == 'ok':
            for rp in fc['rports'].values():
                for w in {path_of[d] for d in rp.get('devices') or () if d in path_of}:
                    if rp.get('node_name'):
                        tokens[w].add(('fcnode', rp['node_name']))
                    if rp.get('port_name'):
                        tokens[w].add(('fcport', rp['port_name']))
    return tokens


def lun_arrays(probes, wwids, labels=None):
    """{wwid: {'key', 'label', 'evidence', 'source', 'unknown', 'conflict'}}: the array each
    LUN sits on. LUNs that share any evidence are one array (two arrays read as one cost a
    warning, one read as two would hide a fence), named after the first token in the order
    iqn, fcnode, portal, fcport, naa. labels {wwid: name} are the admin's: they win for their
    LUN and spread to the unnamed LUNs of the same group; two names in one group stay as given
    (conflict lists them). A LUN without evidence and name is unknown."""
    labels = {w: k for w, k in (labels or {}).items() if k}
    wwids = list(dict.fromkeys(wwids))
    tokens = _evidence(probes, wwids)
    parent = {w: w for w in wwids}

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x
    owner = {}
    for w in wwids:
        for t in sorted(tokens[w]):
            if t in owner:
                parent[find(w)] = find(owner[t])
            else:
                owner[t] = w
    groups = {}
    for w in wwids:
        groups.setdefault(find(w), []).append(w)
    out = {}
    for members in groups.values():
        toks = set().union(*(tokens[w] for w in members))
        first = min(toks, key=lambda t: (_RANK[t[0]], t[1])) if toks else None
        label = f'{first[0]}:{first[1]}'[:64] if first else ''
        named = sorted({labels[w] for w in members if w in labels})
        for w in members:
            if w in labels:
                key, source = labels[w], 'admin'
            elif len(named) == 1:
                key, source = named[0], 'admin'
            elif label:
                key, source = label, 'probe'
            else:
                key, source = '', 'unknown'
            out[w] = {'key': key, 'label': key, 'evidence': sorted(f'{a}:{b}' for a, b in tokens[w]),
                      'source': source, 'unknown': not key, 'conflict': named if len(named) > 1 else []}
    return out


def domain_labels(d):
    """{wwid: array} the admin named among the domain's LUNs."""
    return {lun['wwid']: lun['array_key'] for lun in (d or {}).get('luns') or ()
            if lun.get('array_source') == 'admin' and lun.get('array_key')}


# ---------------------------------------------------------------------------
# which LUN may carry a region
# ---------------------------------------------------------------------------

def lun_region_fitness(probes, nodes, wwid, threshold, *, array=None, held=False):
    """{'eligible', 'why': [codes]} of one LUN on every domain node: a map with 2 active paths
    at least, paths that give up within the dead time, on the multipath list where Proxmox VE
    keeps one, a known array, no offline hold. A node that cannot tell counts against it."""
    why = set()
    readable = {}
    for n in nodes:
        p = probes.get(n)
        mp = (p or {}).get('multipath') or {}
        if not p or not p.get('readable') or mp.get('state') != 'ok':
            why.add('region_paths_short')
            continue
        readable[n] = p
        dev = next((x for x in mp['devices'] if x['wwid'] == wwid), None)
        if dev is None or dev['active_paths'] < 2:
            why.add('region_paths_short')
        extra = p.get('mp_extra') or {}
        if mp.get('managed_by_pve') is True and extra.get('state') == 'ok' and wwid not in extra['pve_wwids']:
            why.add('region_not_in_pve_allowlist')
    if isinstance(threshold, int) and readable:
        budget = ocfs2_eval.effective_budget(readable, {wwid})
        if not budget['known'] or budget['budget_s'] > ocfs2_eval.dead_time(threshold):
            why.add('region_budget_exceeds_dead_time')
    if array is not None and array.get('unknown'):
        why.add('region_array_unknown')
    if held:
        why.add('region_offline')
    return {'eligible': not why, 'why': sorted(why)}


WHY_TEXT = {
    'region_paths_short': 'fewer than 2 active paths on a node, or a node that cannot tell',
    'region_budget_exceeds_dead_time': 'its paths may hold I/O longer than the dead time',
    'region_not_in_pve_allowlist': "not on Proxmox VE's multipath list",
    'region_array_unknown': 'its array cannot be told: name it',
    'region_offline': 'its datastore is held offline',
}


def candidates(d, probes, nodes, threshold, *, arrays, extra=(), readable=None):
    """The LUNs region_plan picks from: those of the domain in their order, then `extra` (new
    ones a plan brings, {'wwid', 'uuid', 'role', 'storeid', 'pref'}; a free LUN a repair may
    take says 'spare' and its 'rank'), each with its array, preference, place and fitness."""
    readable = readable if readable is not None else {n: p for n, p in probes.items() if p and p.get('readable')}
    stores = sorted((d or {}).get('datastores') or (), key=lambda s: (s.get('created_at') or '', s['storeid']))
    age = {s['wwid']: i for i, s in enumerate(stores)}
    out = []
    for lun in list((d or {}).get('luns') or ()) + list(extra):
        a = arrays.get(lun['wwid']) or {'key': '', 'source': 'unknown', 'unknown': True}
        held = bool(lun.get('storeid')) and bool(ocfs2_eval.datastore_held(d, readable, lun['storeid'])) \
            if d else False
        fit = lun_region_fitness(probes, nodes, lun['wwid'], threshold, array=a, held=held)
        pos = lun.get('position')
        out.append({'wwid': lun['wwid'], 'uuid': lun.get('uuid'), 'role': lun.get('role', 'datastore'),
                    'origin': lun.get('origin', 'datastore'), 'storeid': lun.get('storeid', ''),
                    'former_storeid': lun.get('former_storeid', ''), 'array': a['key'], 'array_source': a['source'],
                    'pref': lun.get('region_pref', lun.get('pref', 'auto')), 'position': pos,
                    'eligible': fit['eligible'], 'why': fit['why'],
                    'rank': pos if pos is not None else 10 ** 7 + age.get(lun['wwid'], 10 ** 6)})
        if lun.get('spare'):
            out[-1].update(spare=lun['spare'], rank=lun['rank'])
    return out


# ---------------------------------------------------------------------------
# the rule
# ---------------------------------------------------------------------------

def per_array(chosen, by):
    out = {}
    for w in chosen:
        a = by[w].get('array') or '?'
        out[a] = out.get(a, 0) + 1
    return out


def placement_verdict(counts, total, primary=''):
    """(verdict, array): single, one_array, spread (no array carries half), half_on (that
    array carries half or more, with 2 arrays at least; on an even split over two arrays both
    do, see halves), none."""
    if total <= 0:
        return 'none', ''
    if total == 1:
        return 'single', ''
    if len(counts) <= 1:
        return 'one_array', next(iter(counts), '')
    top = max(counts.values())
    if 2 * top < total:
        return 'spread', ''
    worst = sorted((a for a, c in counts.items() if c == top), key=lambda a: (a != primary, a))
    return 'half_on', worst[0]


def halves(counts, total, primary=''):
    """The arrays whose outage alone fences every node, the primary first: the one that
    carries half or more, or both of two arrays that carry half each. [] for one array."""
    if total < 2 or len(counts) < 2:
        return []
    return sorted((a for a, c in counts.items() if 2 * c >= total), key=lambda a: (a != primary, a))


def ack_key(array):
    """What an acknowledgement is kept as: the array that carries half or more, or both
    arrays of an even split (no array name has a comma)."""
    names = [array] if isinstance(array, str) else sorted(array)
    return f"half_on:{','.join(names)}"[:ocfs2_state.PLACEMENT_ACK_MAX]


def halves_words(arrays, capital=False):
    """'the array of target x' or 'A and B' for the arrays of halves()."""
    return ' and '.join(array_words(a, capital and not k) for k, a in enumerate(arrays))


def want_count(n, target, forced=0):
    """How many regions n LUNs that could carry one give: the target once there are that
    many, else 4 or 3, else 1 - two regions fence on one failure like one, with twice the
    boot dependencies. Heartbeat LUNs carry one whatever the count says."""
    if n >= target:
        base = target
    elif n >= 4:
        base = 4
    elif n >= PIN_CUT:
        base = PIN_CUT
    else:
        base = 1
    return min(max(base, forced), n, REGIONS_MAX)


def _choose(start, pool, want, by, cur, primary):
    chosen = list(start)
    left = [w for w in pool if w not in chosen]
    while len(chosen) < want and left:
        counts = per_array(chosen, by)
        arrays = sorted({by[w].get('array') or '?' for w in left})
        a = min(arrays, key=lambda x: (counts.get(x, 0), x != primary,
                                       -sum(1 for w in left if (by[w].get('array') or '?') == x), x))
        pick = min((w for w in left if (by[w].get('array') or '?') == a),
                   key=lambda w: (w not in cur, by[w].get('pref') != 'prefer', by[w].get('rank', 0), w))
        chosen.append(pick)
        left.remove(pick)
    return chosen


def region_plan(luns, current, *, target=ocfs2_state.REGION_TARGET_DEFAULT, primary='', mode='fill', leaving=(),
                mounted=True):
    """The region set for `luns` (candidates()) when the regions now are `current` (WWIDs in
    their order). mode 'fill' keeps every current region that is not leaving and only adds
    (datastore create and import, delete, release); 'best' picks anew from the heartbeat LUNs
    (heartbeat-add, regions-apply), current regions first among equals. leaving: WWIDs that
    go whatever happens (a deleted datastore, a released LUN, a dead region). A heartbeat LUN
    marked spare (a free LUN an offline repair may take) is picked like a datastore LUN, not
    forced.

    {'chosen' (the order the nodes will have), 'add', 'remove', 'count', 'want', 'tolerance',
    'per_array', 'verdict', 'half_on', 'halves', 'ack_key', 'short', 'spares_needed',
    'three_for_spread', 'odd_for_two' ({'count', 'arrays'} of the even split it avoided, or
    None)}."""
    by = {lun['wwid']: lun for lun in luns}
    gone = set(leaving)
    cur = [w for w in current if w in by]
    forced = [w for w in by if by[w]['role'] == 'heartbeat' and w not in gone and not by[w].get('spare')]
    pool = [w for w in by if (by[w]['role'] == 'datastore' or by[w].get('spare')) and w not in gone
            and by[w].get('pref') != 'exclude' and (by[w].get('eligible') or (w in cur and mode == 'best'))]
    start = forced + [w for w in cur if w not in gone and w not in forced] if mode == 'fill' else list(forced)
    n = len(set(forced) | set(pool) | set(start))
    want = want_count(n, target, len(forced))
    if mounted and len(cur) >= PIN_CUT:
        want = min(max(want, PIN_CUT), n)
    want = max(want, len(start)) if mode == 'fill' else want
    chosen = _choose(start, pool, want, by, cur, primary)
    verdict, half = placement_verdict(per_array(chosen, by), len(chosen), primary)
    three = False
    if mode == 'best' and target == 4 and len(chosen) == 4 and verdict == 'half_on' and len(forced) <= PIN_CUT:
        alt = _choose(start, pool, PIN_CUT, by, cur, primary)
        if placement_verdict(per_array(alt, by), len(alt), primary)[0] == 'spread':
            chosen, verdict, half, three = alt, 'spread', '', True
    odd = None
    even = halves(per_array(chosen, by), len(chosen), primary)
    if len(even) == 2:
        # two arrays at half each: the outage of either one fences every node. One region more
        # (at most one past the target) or else one fewer leaves only one of them at half
        low = max(len(start), min(PIN_CUT, n) if mounted and len(cur) >= PIN_CUT else 1)
        for k in (len(chosen) + 1, len(chosen) - 1):
            alt = _choose(start, pool, k, by, cur, primary) if low <= k <= min(n, target + 1, REGIONS_MAX) else []
            if len(alt) == k and len(halves(per_array(alt, by), k)) < 2:
                odd = {'count': len(chosen), 'arrays': even}
                chosen = alt
                verdict, half = placement_verdict(per_array(chosen, by), k, primary)
                break
    hv = halves(per_array(chosen, by), len(chosen), primary) if verdict == 'half_on' else []
    add = [w for w in chosen if w not in cur]
    order = [w for w in cur if w in chosen] + add
    short = bool(mounted and cur and len(chosen) < PIN_CUT and len(cur) >= PIN_CUT)
    return {'chosen': order, 'add': add, 'remove': [w for w in cur if w not in chosen], 'count': len(chosen),
            'want': want, 'tolerance': ocfs2_eval.tolerance(len(chosen)), 'per_array': per_array(chosen, by),
            'verdict': verdict, 'half_on': half, 'halves': hv, 'ack_key': ack_key(hv) if hv else '',
            'short': short, 'spares_needed': max(0, PIN_CUT - len(chosen)) if short else 0,
            'three_for_spread': three, 'odd_for_two': odd}


# ---------------------------------------------------------------------------
# what the nodes run
# ---------------------------------------------------------------------------

def facts_from_probe(name, p):
    """What one probe says of the domain's regions on that node, or None when it cannot be
    read: {'running', 'configfs' [uuid] (with device and writer), 'devs' {uuid: dev},
    'conf' [uuid in cluster.conf order] | None, 'mounts', 'failed' {uuid}, 'stale' [the failed
    bits no running region has, ocfs2_eval.failed_bits()], 'nums' {uuid: o2hb number}, 'quorum',
    'pinned' {uuid: 0|1|None}, 'maps' {wwid: dm}}."""
    if not p or not p.get('readable'):
        return None
    cf, cc, hb, mt, bd = (p.get(k) or {} for k in ('configfs', 'cluster_conf', 'o2hb', 'mounts', 'blockdev'))
    if cf.get('state') != 'ok' or cc.get('state') != 'ok' or bd.get('state') != 'ok' or mt.get('state') != 'ok':
        return None
    c = cf['clusters'].get(name)
    conf = None
    if cc.get('present') and cc.get('parsed'):
        conf = [h['region'].upper() for h in cc['parsed']['heartbeats'] if h.get('cluster') == name and h.get('region')]
    elif cc.get('present') is False:
        conf = []
    regions = (c or {}).get('regions') or {}
    hbr = hb.get('regions') or {} if hb.get('state') == 'ok' else {}
    num_of = {u: (v or {}).get('num') for u, v in hbr.items()}
    failed = {u for u, k in num_of.items() if k is not None and k in (hb.get('failed_regions') or ())}
    return {'running': c is not None, 'configfs': sorted(u for u, r in regions.items() if r.get('dev') and r.get('pid')),
            'devs': {u: r.get('dev') for u, r in regions.items()}, 'conf': conf,
            'mounts': len(mt['mounts']), 'failed': failed, 'nums': num_of,
            'stale': ocfs2_eval.failed_bits(hb.get('failed_regions'), num_of.values())[1],
            'quorum': len(hb['quorum_regions']) if hb.get('state') == 'ok' and hb.get('quorum_regions') is not None
            else None,
            'pinned': {u: (v or {}).get('pinned') for u, v in hbr.items()},
            'maps': {w: m['dm'] for w, m in bd['maps'].items()}}


def facts_from_verify(res):
    """The same from a verify step answer (maps unknown), None for one that is not whole."""
    if not res or not res.get('ok'):
        return None
    hb = res.get('heartbeat') or {}
    info = res.get('hbinfo') or {}
    num_of = {u: (info.get(u) or {}).get('num') for u in set(res.get('hbregions') or {}) | set(info)}
    failed = {u for u, k in num_of.items() if k is not None and k in (hb.get('failed_regions') or ())}
    cfg = res.get('cfg') or {}
    return {'running': bool(res.get('online')),
            'configfs': sorted(u for u, v in cfg.items() if v.get('dev') and v.get('pid') is not None),
            'devs': {u: v.get('dev') for u, v in cfg.items()}, 'conf': list(res.get('confregions') or []),
            'mounts': res.get('mounts'), 'failed': failed, 'nums': num_of,
            'stale': ocfs2_eval.failed_bits(hb.get('failed_regions'), num_of.values())[1],
            'quorum': len(hb['quorum_regions']) if hb.get('quorum_regions') is not None else None,
            'pinned': {u: v.get('pinned') for u, v in (res.get('hbinfo') or {}).items()}, 'maps': None}


def _shape(f):
    """What a plan rests on of a node's facts, to compare with what the job finds. Not its
    mounts: the datastore job around the change mounts or unmounts on purpose, and the region
    step reads the pin right before each removal anyway."""
    if f is None:
        return None
    return [f['running'], sorted(f['configfs']), list(f['conf'] or []) if f['conf'] is not None else None,
            sorted(f['failed']), sorted(f.get('stale') or ())]


# ---------------------------------------------------------------------------
# whether a change can run
# ---------------------------------------------------------------------------

def feasible(change, facts, *, mounted_after):
    """Refusals for `change` ({'count' now, 'dead' [uuid], 'remove' [uuid], 'after' count}) on
    nodes with `facts` ({node: facts} of the running nodes). mounted_after: a node still has
    an OCFS2 mount while the regions go (after the job's own unmounts). Each removal on a node
    with a mount needs more than PIN_CUT regions right then: dead ones go first, before any
    addition, because an online on a node that misses a region device stops its heartbeat."""
    items = []
    count, dead, remove, after = change['count'], change['dead'], change['remove'], change['after']
    if dead and mounted_after and count - len(dead) < PIN_CUT:
        items.append(dict(_item('region_dead_pinned', 'refusal',
                                f"{len(dead)} region LUN(s) are gone and the domain has {count} regions: o2cb lets none "
                                f"go while anything is mounted, and no region can be added while one is missing. The "
                                f"LUN must come back, or Repair regions runs offline: it takes the domain down on every "
                                f"node for that (every guest on its datastores stopped first) and brings it back."),
                          way='offline'))
    elif dead and mounted_after:
        # the dead ones go before a node that lacks a region gets it back, so its own count holds them
        for n, f in sorted(facts.items()):
            mine = [u for u in dead if u in (f or {}).get('devs', {})]
            if f and f.get('mounts') and mine and len(f['devs']) - len(mine) < PIN_CUT:
                items.append(_item('region_dead_pinned', 'refusal',
                                   f"{n} runs {len(f['devs'])} regions with a mount, {len(mine)} of them on a LUN that "
                                   f"is gone: o2cb lets none go there. The LUN must come back, or {n} unmounts the "
                                   f"domain's datastores first.", n))
    failed = set().union(*[f['failed'] for f in facts.values() if f and f['running']] or [set()]) - set(dead)
    healthy = [u for u in remove if u not in failed]
    if failed - set(remove) and healthy:
        items.append(_item('region_failed_elsewhere', 'refusal',
                           f"A node reports failed region(s) {', '.join(sorted(failed - set(remove)))} that this change "
                           f"keeps: no healthy region is removed until they are back or removed."))
    stuck = sorted(u for u in remove if u in failed)
    if remove and mounted_after and after < PIN_CUT and stuck:
        # no heartbeat LUN is added while a region is failed: what works is its LUN or the domain down
        items.append(dict(_item('region_pinned', 'refusal',
                                f"The domain would keep {after} heartbeat region(s), and o2cb lets none go at {PIN_CUT} "
                                f"or fewer while anything is mounted. Region(s) {', '.join(stuck)} failed, and no "
                                f"heartbeat LUN is added while a region is failed: bring its LUN back (the region writes "
                                f"again and clears its failed bit by itself), or run Repair regions with Take the domain "
                                f"down for it, after every guest on the domain's datastores is shut down."),
                          way='offline'))
    elif remove and mounted_after and after < PIN_CUT:
        need = PIN_CUT - after
        items.append(_item('region_pinned', 'refusal',
                           f'The domain would keep {after} heartbeat region(s), and o2cb lets none go at {PIN_CUT} or '
                           f'fewer while anything is mounted: add {need} heartbeat LUN(s) first, or keep the LUN as a '
                           f'heartbeat LUN.'))
    if after > REGIONS_MAX:
        items.append(_item('regions_cap', 'refusal', f'o2cb takes {REGIONS_MAX} regions, the change needs {after}.'))
    return items


def walk_numbers(f, steps):
    """What o2hb does on a running node with facts `f` through `steps` ([('remove', [uuid]) or
    ('add', count or [key])], in the order the job takes them): {'nums' {uuid or key: o2hb
    number} afterwards, 'before' and 'after' (the failed bits), 'cleared' (the bits a new
    region clears), 'stale' (the bits afterwards no region runs under)}, or None where a
    region number cannot be read. o2hb gives a new region the lowest number no region runs
    under, and that region clears its failed bit once it writes; a removed region frees its
    number and leaves its failed bit (ocfs2_eval.failed_bits)."""
    nums = dict(f.get('nums') or {})
    if any(k is None for k in nums.values()):
        return None
    bits = set(f.get('stale') or ()) | {nums[u] for u in f.get('failed') or () if u in nums}
    before, cleared = sorted(bits), []
    for kind, what in steps:
        if kind == 'remove':
            for u in what:
                nums.pop(u, None)
            continue
        for key in (list(what) if isinstance(what, (list, tuple)) else [None] * what):
            free = sorted(set(range(O2HB_NUMBERS)) - set(nums.values()))
            if not free:
                break
            nums[('new', len(nums), free[0]) if key is None else key] = free[0]
            if free[0] in bits:
                cleared.append(free[0])
                bits.discard(free[0])
    return {'nums': nums, 'before': before, 'after': sorted(bits), 'cleared': cleared,
            'stale': sorted(b for b in bits if b not in nums.values())}


def failed_after(f, steps):
    """(failed bits before, failed bits after, the bits a new region clears): walk_numbers()
    of a running node, or None where a region number cannot be read."""
    w = walk_numbers(f, steps)
    return None if w is None else (w['before'], w['after'], w['cleared'])


def _bit_items(p, walks, count, spare, renumber=False):
    """What a plan says of the failed bits removed regions leave: the ones a new region of the
    change clears, and the ones that stay with the way to clear them. The bit of a failed
    region that still runs afterwards is that region's own failure, not one of these.
    renumber: o2cb starts again and numbers every region from 0 (an offline change)."""
    gone = {n: w['cleared'] for n, w in walks.items() if w['cleared'] and not w['stale']}
    if gone:
        p.add(_item('failed_bit_cleared', 'info',
                    ('o2cb numbers the regions from 0 when the job starts it again, and the region' if renumber else
                     'A new region') + ' takes the o2hb number a removed failed region left counted as failed ('
                    + '; '.join(f"{n}: {', '.join(map(str, k))}" for n, k in sorted(gone.items()))
                    + '): afterwards no node counts a failed region it does not run.'))
    stay = {n: w['stale'] for n, w in walks.items() if w['stale']}
    if stay:
        worst = max(len(walks[n]['after']) for n in stay)
        lose, design = max(ocfs2_eval.margin(count, worst), 0), ocfs2_eval.tolerance(count)
        cost = (f"with {count} regions they may lose {lose} more before they fence, not {design}" if lose < design else
                f"with {count} regions they may lose {lose} more before they fence either way, but the bit counts "
                f"again once the domain has more regions")
        way = ('Add heartbeat LUN with a free LUN, or with the LUN of the removed region once it is back'
               + (f', or Rebalance regions with region target {count + 1}, which adds {spare[0]}'
                  if spare and count + 1 in ocfs2_state.REGION_TARGETS else ''))
        p.add(_item('failed_bit_stays', 'warning',
                    f"{', '.join(sorted(stay))} still count a removed region as failed after this change (o2hb "
                    f"number(s) " + '; '.join(f"{n}: {', '.join(map(str, k))}" for n, k in sorted(stay.items()))
                    + f"): {cost}. A region added afterwards takes the lowest free number and clears its bit: "
                      f"{way}. A reboot of the node clears it too."))


# ---------------------------------------------------------------------------
# o2hb numbers: every node numbers its regions itself
# ---------------------------------------------------------------------------

def number_order(want, nums_of, current=None):
    """The order of the regions `want` (UUIDs) in which a node that starts o2cb gets the o2hb
    numbers running nodes use, or None. o2cb start-heartbeat starts the regions in the order
    of the heartbeat stanzas of cluster.conf and o2hb gives each the lowest free number, so
    such a node runs them as 0 to n-1 in that order. nums_of {node: {uuid: number}} of the
    running nodes: the numbering most of them share among those that run exactly `want` as 0
    to n-1, on a tie `current` where it is one of them. None where no node does (numbers
    with holes, or one not read)."""
    dense = {}
    for n, nums in sorted(nums_of.items()):
        if set(nums) != set(want) or any(type(v) is not int for v in nums.values()) or \
                sorted(nums.values()) != list(range(len(want))):
            continue
        dense.setdefault(tuple(sorted(want, key=lambda u: nums[u])), []).append(n)
    if not dense:
        return None
    return list(min(dense.items(), key=lambda kv: (-len(kv[1]), list(kv[0]) != list(current or ()), kv[1][0]))[0])


def numbers_apart(want, nums_of):
    """{uuid: {node: number}} of the regions of `want` the running nodes of `nums_of` run
    under more than one o2hb number."""
    out = {}
    for u in want:
        got = {n: nums[u] for n, nums in nums_of.items() if type(nums.get(u)) is int}
        if len(set(got.values())) > 1:
            out[u] = dict(sorted(got.items()))
    return out


def _numbers_words(name, apart):
    """'region X runs as 1 on a, b and as 3 on c; ...' of numbers_apart(), each region as
    name(key) words it."""
    parts = []
    for u, by in sorted(apart.items()):
        groups = {}
        for n, k in by.items():
            groups.setdefault(k, []).append(n)
        parts.append(f"{name(u)} runs as "
                     + ' and as '.join(f"{k} on {', '.join(sorted(ns))}" for k, ns in sorted(groups.items())))
    return '; '.join(parts)


# ---------------------------------------------------------------------------
# the change on the nodes
# ---------------------------------------------------------------------------

def without_regions(d, uuids):
    """A copy of the domain dict `d` without the regions `uuids`; the others keep their place."""
    gone = set(uuids)
    return dict(d, regions=[dict(r) for r in d['regions'] if r['uuid'] not in gone])


def with_regions(d, entries):
    """A copy of `d` with `entries` ({'wwid', 'uuid', 'role', ...}) as new regions after the
    last place, the places add_regions gives them."""
    top = max([r['position'] for r in d['regions']] or [0])
    regs = [dict(r) for r in d['regions']]
    for i, e in enumerate(entries, 1):
        regs.append({'wwid': e['wwid'], 'uuid': e['uuid'], 'role': e.get('role', 'datastore'), 'position': top + i})
    return dict(d, regions=regs)


def _uuids(d):
    return [r['uuid'] for r in sorted(d['regions'], key=lambda r: r['position'])]


def _now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _fresh(run, name):
    d = ocfs2_state.get_domain(name, run.cluster_id)
    if d is None:
        raise nodejobs.StepFailed('regions-check', f'The domain {name} is gone from the database')
    return d


def _conf_text(d, targets, fmt, transition_to=None):
    return ocfs2_files.domain_files(d, targets, ha_maintenance=d.get('ha_maintenance', True),
                                    held=d.get('held') or [], fmt=fmt,
                                    transition_to=transition_to)[ocfs2_files.DOMAIN_CONF]


def _take_over(run, name, job_id):
    """The pending region change job `job_id` left when it ended becomes this job's, compare
    and set: this job finishes it, or leaves it to the next Repair regions."""
    step = 'regions-check'
    was = (ocfs2_state.get_domain(name, run.cluster_id) or {}).get('pending')
    if not was or was.get('kind') != 'regions' or was.get('job_id') != job_id:
        raise nodejobs.StepFailed(step, 'The pending change of the domain changed since the plan was made')
    if job_id in {j['id'] for j in ocfs2_state.running_jobs(run.cluster_id)}:
        raise nodejobs.StepFailed(step, f'Job {job_id} still runs; it finishes its own change')
    if not ocfs2_state.set_pending(name, run.cluster_id, dict(was, job_id=run.id, at=_now()), expect=was):
        raise nodejobs.StepFailed(step, 'The pending change of the domain changed under this job')
    run.log(step, 'ok', f'The unfinished region change of job {job_id} is taken over')


def _settle_back(run, shells, name, running, wrote_down, targets):
    """The last undo of a region change, once the others ran: cluster.conf and domain.conf of
    the regions the database ends up with, on every running node that runs that set. A region
    put back by o2cb add-heartbeat lands last in cluster.conf and a dead one never comes back,
    so neither the domain.conf from before the change nor the order on a node holds any more.
    A running node with another set gets the domain.conf and is named for Repair regions, one
    that does not answer gets it as before the change; a stopped node this job wrote gets
    both files."""
    def fn():
        back = _fresh(run, name)
        files = ocfs2_files.domain_files(back, targets, ha_maintenance=back.get('ha_maintenance', True),
                                         held=back.get('held') or [], fmt=2)
        want_conf, want = files[ocfs2_files.CLUSTER_CONF], set(_uuids(back))
        res = FL._on(shells, running, ocfs2_steps.verify(name))
        apart, reorder, bad = [], [], {}
        for n in running:
            r = res.get(n) or {}
            f = facts_from_verify(r)
            if f is None:
                run.log('rollback', 'ok', f"{n}: cluster.conf not read back ({r.get('error') or 'no answer'}); "
                                          f"domain.conf written for the regions of the database")
            elif set(f['configfs']) != want or set(f['conf'] or ()) != want:
                apart.append(n)
            elif r.get('cluster_conf') != ocfs2_files.sha256(want_conf):
                reorder.append(n)
        if reorder:
            got = FL._install(run, 'rollback', shells, reorder, files={ocfs2_files.CLUSTER_CONF: want_conf})
            bad.update({n: r.get('error') for n, r in got.items() if not r.get('ok')})
        got = FL._install(run, 'rollback', shells, [n for n in running if n not in bad],
                          files={ocfs2_files.DOMAIN_CONF: files[ocfs2_files.DOMAIN_CONF]})
        bad.update({n: r.get('error') for n, r in got.items() if not r.get('ok')})
        if wrote_down:
            got = FL._install(run, 'rollback', shells, sorted(set(wrote_down)), files={
                ocfs2_files.CLUSTER_CONF: want_conf, ocfs2_files.DOMAIN_CONF: files[ocfs2_files.DOMAIN_CONF]})
            bad.update({n: r.get('error') for n, r in got.items() if not r.get('ok')})
        if apart or bad:
            said = [f'{n}: {w}' for n, w in sorted(bad.items())]
            if apart:
                said.append(f"{', '.join(apart)} run(s) another region set than the database; Repair regions "
                            f"brings them to it")
            raise nodejobs.StepFailed('rollback', '; '.join(said))
    return fn


def _transition(run, trail, shells, nodes, cur, nxt, targets):
    """Note the step from `cur` to `nxt` as the pending change of the domain (compare and set
    on what this job noted before) and give the running nodes a domain.conf that takes both.
    The files a rollback leaves are _settle_back's."""
    step = 'regions-conf'
    run.check(step)
    was = (ocfs2_state.get_domain(cur['name'], run.cluster_id) or {}).get('pending')
    if was and was.get('job_id') != run.id:
        raise nodejobs.StepFailed(step, f"Another change of the domain is pending (job {was.get('job_id')})")
    before, after = set(_uuids(cur)), set(_uuids(nxt))
    by = {r['uuid']: r['wwid'] for r in cur['regions'] + nxt['regions']}
    pend = {'kind': 'regions', 'job_id': run.id, 'old_generation': ocfs2_files.generation(cur),
            'new_generation': ocfs2_files.generation(nxt), 'at': _now(),
            'adds': [{'wwid': by[u], 'uuid': u} for u in _uuids(nxt) if u not in before],
            'removes': [{'wwid': by[u], 'uuid': u} for u in _uuids(cur) if u not in after]}
    if not ocfs2_state.set_pending(cur['name'], run.cluster_id, pend, expect=was):
        raise nodejobs.StepFailed(step, 'The pending change of the domain changed under this job')
    if not was:
        # first in, last out: a rollback that took everything back ends the pending change too
        trail.add('the pending region change dropped', lambda: ocfs2_state.clear_pending(
            cur['name'], run.cluster_id, run.id))
    res = FL._install(run, step, shells, nodes, files={ocfs2_files.DOMAIN_CONF: _conf_text(cur, targets, 2, nxt)})
    FL._require(run, step, res, 'domain.conf names the regions before and after')


def _one(shells, node, call):
    return FL._on(shells, [node], call)[node]


def _readd(run, shells, nodes, name, wwid, want):
    """Put a region back by its LUN where this job took it away (adds are never pinned, one
    still there stays as it is), then hold the answer against `want`, the regions the node ran
    before: each has to be in cluster.conf and running again."""
    bad = []
    for n in nodes:
        r = _one(shells, n, ocfs2_steps.region_add(name, [wwid], online=True))
        if not r.get('ok'):
            bad.append(f"{n}: {r.get('error') or 'no answer'}")
            continue
        short = [u for u in want if u not in (r.get('confregions') or ()) or u not in (r.get('running') or ())]
        if short:
            bad.append(f"{n}: {', '.join(short)} not in cluster.conf or not running afterwards")
    return bad


def _remove(run, trail, shells, nodes, cur, uuid, *, dead, step):
    """One region off every running node, a node at a time, then off the database. A node that
    refuses (o2cb holds it) or where the kernel keeps it stops the step; the nodes already done
    get it back unless its LUN is gone, and so does the node that failed whenever the step may
    have got past its checks there (anything but a refusal)."""
    name = cur['name']
    wwid = next(r['wwid'] for r in cur['regions'] if r['uuid'] == uuid)
    nxt = without_regions(cur, [uuid])
    done = []
    for n in nodes:
        run.check(step)
        r = _one(shells, n, ocfs2_steps.region_remove(name, [uuid], online=True))
        if r.get('ok'):
            done.append(n)
            continue
        said = (r.get('removed') or {}).get(uuid)
        touched = r.get('status') != 'refused'
        why = ('o2cb holds it there (a mount and 3 or fewer regions)' if r.get('pinned') else
               'the kernel kept it' + ('; it is back in cluster.conf there' if uuid in (r.get('confregions') or ())
                                       else ', and it is not back in cluster.conf there') if said == 'kept' else
               f"o2cb lost region(s) {', '.join(r['lost'])} on the way" if r.get('lost') else
               r.get('error') or 'no answer')
        where = done + [n] if touched else done
        back = '' if dead else '; '.join(_readd(run, shells, where, name, wwid, _uuids(cur)))
        raise nodejobs.StepFailed(step, f'Region {uuid} ({wwid}) did not leave {n}: {why}'
                                  + (f". Taken back on {', '.join(where)}" if where and not dead and not back else '')
                                  + (f'. Not taken back: {back}' if back else '')
                                  + (f'. Whether it is still on {n} cannot be told' if dead and touched else ''))
    if not dead:
        lun = next(x for x in cur['luns'] if x['uuid'] == uuid)
        entry = _entry_of(lun)

        def undo():
            bad = _readd(run, shells, done, name, wwid, _uuids(cur))
            if bad:
                raise nodejobs.StepFailed('rollback', f"region {uuid} not back on {'; '.join(bad)}")
            back = _fresh(run, name)
            # the row only where the drop took it away
            if uuid not in _uuids(back):
                ocfs2_state.add_regions(name, run.cluster_id, [entry],
                                        expect_generation=ocfs2_files.generation(with_regions(back, [entry])))
        # MK Dec 2026 - before the database: a drop that fails leaves the nodes without the
        # region, and the rollback has to put it back there all the same
        trail.add(f'region {uuid} back on {", ".join(done)}', undo)
    gen = ocfs2_state.drop_regions(name, run.cluster_id, [uuid], expect_generation=ocfs2_files.generation(nxt))
    run.log(step, 'ok', f"Region {uuid} ({wwid}) left {', '.join(done) or 'no running node'}")
    return _fresh(run, name), gen


def _entry_of(lun):
    """A row of d['luns'] as add_regions takes it back."""
    if lun['role'] == 'datastore':
        return {'wwid': lun['wwid'], 'uuid': lun['uuid'], 'role': 'datastore'}
    return {'wwid': lun['wwid'], 'uuid': lun['uuid'], 'role': 'heartbeat', 'origin': lun['origin'],
            'former_storeid': lun.get('former_storeid', ''), 'array_key': lun.get('array_key', ''),
            'array_source': lun.get('array_source', 'unknown'), 'region_pref': lun.get('region_pref', 'auto')}


def _add(run, trail, shells, nodes, cur, entries, left, labels=None, formatted=()):
    """New regions on every running node at once, retried once where a node failed, then the
    wait until every node counts them as quorum regions, then the database (with `labels`,
    {wwid: label} of heartbeat LUNs, and the WWIDs among them the job `formatted`, for
    known_regions)."""
    step = 'regions-add'
    name = cur['name']
    nxt = with_regions(cur, entries)
    wwids = [e['wwid'] for e in entries]
    said = {}
    for k in range(0, len(wwids), ocfs2_steps.REGION_CALL_MAX):
        part = wwids[k:k + ocfs2_steps.REGION_CALL_MAX]
        run.check(step)
        call = ocfs2_steps.region_add(name, part, online=True)
        res = FL._on(shells, nodes, call)
        for n, r in res.items():
            said.setdefault(n, []).extend(x['uuid'] for x in r.get('regions') or () if x.get('added'))
        again = [n for n, r in res.items() if not r.get('ok')]
        if again:
            # MK Dec 2026 - the first try may have added a region and failed after it (or lost its
            # answer): the second one finds it present. A new region a node has is this job's
            # either way, and goes again with a rollback
            new = {e['uuid'] for e in entries}
            retry = FL._on(shells, again, call)
            for n, r in retry.items():
                mine = said.setdefault(n, [])
                mine.extend(x['uuid'] for x in r.get('regions') or ()
                            if x.get('uuid') in new and x['uuid'] not in mine)
            res.update(retry)
        bad = {n: r for n, r in res.items() if not r.get('ok')}
        if bad:
            _undo_adds(run, shells, said, name, left)()
            raise nodejobs.StepFailed(step, '; '.join(f"{n}: {r.get('error') or 'no answer'}" for n, r in
                                                       sorted(bad.items())))
    trail.add('the new regions taken off the nodes again', _undo_adds(run, shells, said, name, left))
    _quorum(run, shells, nodes, nxt)
    run.check(step)
    ocfs2_state.add_regions(name, run.cluster_id, entries, expect_generation=ocfs2_files.generation(nxt),
                            labels=labels, formatted=formatted)
    added = {e['uuid'] for e in entries}

    def undo_db():
        back = _fresh(run, name)
        gone = [u for u in added if u in set(_uuids(back)) and u not in _still(left)]
        if gone:
            ocfs2_state.drop_regions(name, run.cluster_id, gone,
                                     expect_generation=ocfs2_files.generation(without_regions(back, gone)))
    # last first: the nodes give the regions back before the rows do
    trail.undo.insert(len(trail.undo) - 1, ('the new regions out of the database again', undo_db))
    run.log(step, 'ok', f"{len(entries)} region(s) on {', '.join(nodes)}, each a quorum region on every node")
    return _fresh(run, name)


def _still(left):
    return {u for s in left for u in s.get('uuids', ())}


def _undo_adds(run, shells, said, name, left):
    def fn():
        bad = []
        for n, us in sorted(said.items()):
            if not us:
                continue
            r = _one(shells, n, ocfs2_steps.region_remove(name, us, online=True))
            if not r.get('ok'):
                stay = [u for u in us if r.get('removed', {}).get(u) != 'removed']
                left.append({'node': n, 'uuids': stay})
                bad.append(f"{n} keeps {', '.join(stay)}")
        if bad:
            raise nodejobs.StepFailed('rollback', 'new regions stay: ' + '; '.join(bad))
    return fn


def left_text(left):
    """The sentence a job that could not take back an added region ends with."""
    if not left:
        return ''
    where = {}
    for s in left:
        for u in s['uuids']:
            where.setdefault(u, []).append(s['node'])
    return ' '.join(f"Region {u} stays a heartbeat region on {', '.join(sorted(ns))}: do not unmap or wipe its LUN; "
                    f"Repair regions takes it into the database or off the nodes." for u, ns in sorted(where.items()))


def _quorum(run, shells, nodes, nxt):
    """Wait until every running node counts each region of `nxt` as a quorum region."""
    want = len(nxt['regions'])
    end = FL._mono() + FL.VERIFY_WAIT
    while True:
        res = FL._on(shells, nodes, ocfs2_steps.verify(nxt['name']))
        short = {}
        for n, r in res.items():
            f = facts_from_verify(r)
            if f is None or f['quorum'] != want or set(f['configfs']) != set(_uuids(nxt)):
                short[n] = r.get('error') if not r.get('ok') else \
                    f"{f['quorum'] if f else '?'} of {want} regions in quorum"
        if not short:
            return
        if FL._mono() >= end:
            raise nodejobs.StepFailed('regions-add', '; '.join(f'{n}: {w}' for n, w in sorted(short.items())))
        FL._sleep(FL.VERIFY_EVERY)


def _check(run, shells, d, ch):
    """Every node as the plan saw it: the region set configfs runs, cluster.conf, whether it
    mounts anything, the failed regions. Anything else and nothing changes."""
    step = 'regions-check'
    run.check(step)
    nodes = ch['running'] + ch['down']
    res = FL._on(shells, nodes, ocfs2_steps.verify(d['name']))
    moved = []
    for n in nodes:
        f = facts_from_verify(res.get(n))
        if f is None:
            moved.append(f"{n}: {(res.get(n) or {}).get('error') or 'no answer'}")
        elif _shape(f) != ch['shape'].get(n):
            moved.append(f'{n}: its regions are not as in the plan')
    if moved:
        raise nodejobs.StepFailed(step, 'The nodes changed since the plan was made: ' + '; '.join(moved))
    run.log(step, 'ok', f"{len(nodes)} node(s) run the regions as the plan saw them")


def _align(run, trail, shells, d, node, fix, left):
    """A running node brought to the region set of the database on its own: what it runs
    beyond it goes, what it lacks comes (by LUN). Its mounts decide whether o2cb lets one go."""
    step = 'regions-align'
    name = d['name']
    if fix.get('remove'):
        run.check(step)
        r = _one(shells, node, ocfs2_steps.region_remove(name, fix['remove'], online=True))
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"{node}: {r.get('error') or 'no answer'}")
    if fix.get('add'):
        run.check(step)
        r = _one(shells, node, ocfs2_steps.region_add(name, fix['add'], online=True))
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"{node}: {r.get('error') or 'no answer'}")
    run.log(step, 'ok', f"{node} runs the regions of the database: {len(fix.get('add') or ())} added, "
                        f"{len(fix.get('remove') or ())} removed")


def apply_change(run, trail, shells, d, ch, left, takeover=None):
    """The region change `ch` of a plan (change_of) on the nodes and in the database, step by
    step; returns the domain as the database has it afterwards. Raises StepFailed at the first
    step that fails, with what it did on the trail (left collects the regions whose undo was
    refused). takeover: the job whose unfinished region change this one finishes."""
    name = d['name']
    running, down = list(ch['running']), list(ch['down'])
    targets = sorted(set(d.get('targets') or []) | set(ch.get('targets') or []))
    _check(run, shells, d, ch)
    if takeover:
        _take_over(run, name, takeover)
    wrote_down = []
    trail.add('cluster.conf and domain.conf as the database has the regions',
              _settle_back(run, shells, name, running, wrote_down, targets))
    cur = _fresh(run, name)
    # dead ones first: an online on a node stops its heartbeat while a region of its
    # cluster.conf has no device, and the align below goes online too
    for u in ch['dead']:
        nxt = without_regions(cur, [u])
        _transition(run, trail, shells, running, cur, nxt, targets)
        cur, _gen = _remove(run, trail, shells, running, cur, u, dead=True, step='regions-dead')
    # failed ones next, so that an addition takes the number each leaves; none comes back
    # on a rollback: its LUN fails the heartbeat it would get
    failing = set(ch.get('failing') or ())
    for u in ch.get('failed') or ():
        nxt = without_regions(cur, [u])
        _transition(run, trail, shells, running, cur, nxt, targets)
        cur, _gen = _remove(run, trail, shells, running, cur, u, dead=True, step='regions-failed')
    for node, fix in sorted((ch.get('align') or {}).items()):
        _align(run, trail, shells, d, node, fix, left)
    if ch['add']:
        nxt = with_regions(cur, ch['add'])
        _transition(run, trail, shells, running, cur, nxt, targets)
        cur = _add(run, trail, shells, running, cur, ch['add'], left, labels=ch.get('labels'),
                   formatted=ch.get('formatted') or ())
    for u in ch['remove']:
        nxt = without_regions(cur, [u])
        _transition(run, trail, shells, running, cur, nxt, targets)
        cur, _gen = _remove(run, trail, shells, running, cur, u, dead=u in failing, step='regions-remove')
    cur = _number_order(run, trail, shells, cur, running, targets)
    stale = _settle_nodes(run, shells, cur, running, down, targets, wrote_down)
    if stale:
        trail.notes.append(stale)
    ocfs2_state.clear_pending(name, run.cluster_id, run.id)
    return _fresh(run, name)


def ordered(d, uuids):
    """A copy of the domain dict `d` with its regions in the order of `uuids`."""
    place = {u: k for k, u in enumerate(uuids, 1)}
    return dict(d, regions=[dict(r, position=place[r['uuid']]) for r in d['regions']])


def _number_order(run, trail, shells, cur, running, targets):
    """The regions of `cur` in the order in which a node that starts o2cb gets the o2hb
    numbers the running nodes use (number_order), in the database and in a domain.conf that
    takes both orders; regions-order then writes cluster.conf that way. `cur` as it is where
    the nodes have that order already or allow none."""
    if not running:
        return cur
    step = 'regions-order'
    run.check(step)
    res = FL._on(shells, running, ocfs2_steps.verify(cur['name']))
    nums_of = {n: f['nums'] for n, f in ((n, facts_from_verify(r)) for n, r in sorted(res.items()))
               if f is not None and f['running']}
    want = _uuids(cur)
    best = number_order(want, nums_of, want)
    if best is None or best == want:
        return cur
    nxt = ordered(cur, best)
    _transition(run, trail, shells, running, cur, nxt, targets)
    ocfs2_state.order_regions(cur['name'], run.cluster_id, best, expect_generation=ocfs2_files.generation(nxt))
    alike = sorted(n for n, v in nums_of.items() if v == {u: k for k, u in enumerate(best)})
    run.log(step, 'ok', f"The regions take the order {', '.join(alike)} number(s) them in ({', '.join(best)}): a "
                        f"node that starts o2cb gets the same o2hb numbers")
    return _fresh(run, cur['name'])


def _settle_nodes(run, shells, cur, running, down, targets, wrote_down=None):
    """regions-order, -offline, -final and -verify: the canonical cluster.conf where only its
    order differs, the stopped nodes rewritten, domain.conf with one state, then every running
    node checked whole. Returns what to say of the failed bits removed regions left, '' for none."""
    name = cur['name']
    files = ocfs2_files.domain_files(cur, targets, ha_maintenance=cur.get('ha_maintenance', True),
                                     held=cur.get('held') or [], fmt=2)
    want = files[ocfs2_files.CLUSTER_CONF]
    step = 'regions-order'
    run.check(step)
    res = FL._on(shells, running, ocfs2_steps.verify(name))
    reorder = []
    for n, r in sorted(res.items()):
        f = facts_from_verify(r)
        if f is None or set(f['configfs']) != set(_uuids(cur)) or set(f['conf'] or ()) != set(_uuids(cur)):
            raise nodejobs.StepFailed(step, f"{n} does not run the regions of the database: "
                                            f"{r.get('error') or 'another set'}")
        if r.get('cluster_conf') != ocfs2_files.sha256(want):
            reorder.append(n)
    if reorder:
        got = FL._install(run, step, shells, reorder, files={ocfs2_files.CLUSTER_CONF: want})
        FL._require(run, step, got, 'cluster.conf in the order PegaProx keeps the regions')
    else:
        run.log(step, 'ok', f"cluster.conf lists the regions in their order already: "
                            f"{', '.join(running) or 'no running node'}")
    if down:
        step = 'regions-offline'
        run.check(step)
        if wrote_down is not None:
            wrote_down.extend(down)
        got = FL._install(run, step, shells, down, files={ocfs2_files.CLUSTER_CONF: want,
                                                          ocfs2_files.DOMAIN_CONF: files[ocfs2_files.DOMAIN_CONF]})
        FL._require(run, step, got, 'cluster.conf and domain.conf of the new regions where o2cb is stopped')
    step = 'regions-final'
    run.check(step)
    got = FL._install(run, step, shells, running, files={ocfs2_files.DOMAIN_CONF: files[ocfs2_files.DOMAIN_CONF]})
    FL._require(run, step, got, 'domain.conf names the regions as they are now')
    step = 'regions-verify'
    gen, o2sha, cfs = FL._expected(cur)
    own = {n['node']: n['number'] for n in cur['nodes']}
    numbers = [own[n] for n in running if n in own]
    end = FL._mono() + FL.VERIFY_WAIT
    while True:
        res = FL._on(shells, running, ocfs2_steps.verify(name))
        bad = {n: FL._verified(r, cur, gen, o2sha, cfs, numbers, own.get(n)) for n, r in res.items()}
        bad = {n: w for n, w in bad.items() if w}
        if not bad:
            break
        if FL._mono() >= end:
            raise nodejobs.StepFailed(step, '; '.join(f'{n}: {w}' for n, w in sorted(bad.items())))
        FL._sleep(FL.VERIFY_EVERY)
    run.log(step, 'ok', f"{len(cur['regions'])} region(s) on {', '.join(running) or 'no running node'}, "
                        f"cluster.conf and configfs as the database has them")
    # the bit a removed failed region left is no fault of the change, but the node counts it
    stale = {n: f['stale'] for n, f in ((n, facts_from_verify(r)) for n, r in sorted(res.items())) if f and f['stale']}
    if not stale:
        return ''
    text = (f"{', '.join(stale)} still count a removed region as failed (o2hb number(s) "
            + '; '.join(f"{n}: {', '.join(map(str, k))}" for n, k in stale.items())
            + '): a region added to the domain takes the lowest free number and clears it, Add heartbeat LUN or '
              'Rebalance regions with one region more')
    run.log(step, 'warning', text)
    return text


# ---------------------------------------------------------------------------
# planning a change
# ---------------------------------------------------------------------------

def _public_region(r, luns, arrays):
    lun = luns.get(r['wwid']) or {}
    a = arrays.get(r['wwid']) or {}
    return {'wwid': r['wwid'], 'uuid': r.get('uuid'), 'role': lun.get('role', r.get('role')),
            'storeid': lun.get('storeid', ''), 'former_storeid': lun.get('former_storeid', ''),
            'array': a.get('key', lun.get('array', '')), 'position': r.get('position')}


def region_facts(rp, before, after, cands, arrays, *, primary='', acked=False, outcome='none', bits_before=0,
                 bits_after=0):
    """facts['regions'] of a plan that touches the regions. bits_before and bits_after: the
    most failed bits a running node counts before and after the change (failed_after()),
    which the tolerance takes off."""
    by = {c['wwid']: c for c in cands}
    return {
        'before': [_public_region(r, by, arrays) for r in before],
        'after': [_public_region(r, by, arrays) for r in after],
        'add': list(rp['add']), 'remove': list(rp['remove']),
        'count_before': len(before), 'count_after': len(after),
        # none may stall is the least: past it the next write timeout fences, which the bits say
        'tolerance_before': max(0, ocfs2_eval.tolerance(len(before)) - bits_before),
        'tolerance_after': max(0, ocfs2_eval.tolerance(len(after)) - bits_after),
        'per_array_after': rp['per_array'], 'verdict_after': rp['verdict'],
        # only where an array carries half: on one array the verdict says it all
        'half_on_array': rp['half_on'] if rp['verdict'] == 'half_on' else '',
        'half_on_arrays': list(rp['halves']), 'primary_array': primary,
        'arrays': {a['key']: {'label': a['label'], 'source': a['source'], 'evidence': a['evidence']}
                   for a in arrays.values() if a['key']},
        'ack_needed': rp['verdict'] == 'half_on', 'acked': bool(acked), 'pinned': bool(rp['short']),
        'spares_needed': rp['spares_needed'], 'outcome': outcome,
    }


def _switch_on():
    return ocfs2_state.online_regions_enabled()


def _node_facts(p, d, nodes, probes, online, absent_ok=False):
    """({node: facts} of the readable nodes, [absent nodes]); refusals for the others."""
    facts, absent = {}, []
    for n in nodes:
        f = facts_from_probe(d['name'], probes.get(n))
        if f is not None:
            facts[n] = f
        elif absent_ok and not online.get(n):
            absent.append(n)
            p.add(_item('region_node_absent', 'warning',
                        f'{n} is off: it keeps the old region list and will not mount until PegaProx sets it right.',
                        n))
        else:
            p.add(_item('region_node_unreachable', 'refusal',
                        f"What {n} runs of the heartbeat regions cannot be read: every node takes part in a region "
                        f"change{' (or is off, with absent_ok)' if not absent_ok else ''}.", n))
    return facts, absent


def _set_items(p, d, facts):
    """Refusals for a running node whose configfs, cluster.conf and the database name other
    region sets: such a node goes through Repair regions first."""
    want = set(_uuids(d))
    for n, f in sorted(facts.items()):
        if f['running'] and (set(f['configfs']) != want or set(f['conf'] or ()) != want):
            p.add(_item('heartbeat_region_set_differs', 'refusal',
                        f'{n} runs other heartbeat regions than the database has: run Repair regions first.', n))
        elif not f['running'] and f['conf'] is not None and set(f['conf']) != want:
            p.add(_item('heartbeat_conf_stale', 'refusal',
                        f'cluster.conf on {n} names other regions than the database: run Repair regions first.', n))


def _missing(d, facts):
    """UUIDs of regions whose LUN is no map on a running node."""
    out = set()
    for f in facts.values():
        if f['running'] and f['maps'] is not None:
            out |= {r['uuid'] for r in d['regions'] if r['wwid'] not in f['maps']}
    return out


def _arrays_for(d, probes, nodes, extra_labels=None, extra=()):
    readable = {n: probes[n] for n in nodes if (probes.get(n) or {}).get('readable')}
    labels = dict(domain_labels(d), **(extra_labels or {}))
    wwids = [lun['wwid'] for lun in (d or {}).get('luns') or ()] + [e['wwid'] for e in extra]
    return lun_arrays(readable, wwids, labels), readable


def _entry_for(c):
    """What add_regions takes for a candidate that becomes a region."""
    if c['role'] == 'datastore':
        e = {'wwid': c['wwid'], 'uuid': c['uuid'], 'role': 'datastore'}
        if c['array_source'] != 'admin':
            e.update(array_key=c['array'], array_source='probe' if c['array'] else 'unknown')
        return e
    return {'wwid': c['wwid'], 'uuid': c['uuid'], 'role': 'heartbeat', 'origin': c['origin'],
            'former_storeid': c.get('former_storeid', ''), 'array_key': c['array'],
            'array_source': c['array_source'] if c['array'] else 'unknown', 'region_pref': c['pref']}


def plan_change(p, d, nodes, probes, online, *, mode, leaving=(), extra=(), extra_labels=None, target=None,
                primary=None, ack=False, mounted_after=True, repair=False, absent_ok=False, outcome='changed'):
    """The region part of a plan on a domain: region_plan, the pin and the order, the
    placement, the switch and the node scripts; facts['regions'], the change for the job in
    ctx['region_change'] and what it rests on in the digest. Returns the region plan, or None
    when the nodes could not be read."""
    facts, absent = _node_facts(p, d, nodes, probes, online, absent_ok)
    if len(facts) + len(absent) != len(nodes):
        return None
    threshold = d['threshold']
    arrays, readable = _arrays_for(d, probes, nodes, extra_labels, extra)
    cands = candidates(d, probes, list(facts), threshold, arrays=arrays, extra=extra, readable=readable)
    by = {c['wwid']: c for c in cands}
    for a in sorted({tuple(x['conflict']) for x in arrays.values() if x['conflict']}):
        p.add(_item('arrays_label_conflict', 'info', f"Detected as one array, named {' and '.join(a)} by an admin."))
    current = [w for w, _u in ocfs2_files.regions_of(d)]
    target = target or d.get('region_target') or ocfs2_state.REGION_TARGET_DEFAULT
    primary = d.get('primary_array') or '' if primary is None else primary
    dead = _missing(d, facts) if repair else set()
    failed = set().union(*[f['failed'] for f in facts.values() if f['running']] or [set()]) if repair else set()
    uuid_of = {r['wwid']: r['uuid'] for r in d['regions']}
    wwid_of = {r['uuid']: r['wwid'] for r in d['regions']}
    gone = set(leaving) | {wwid_of[u] for u in dead | failed if u in wwid_of}
    rp = region_plan(cands, current, target=target, primary=primary, mode=mode, leaving=gone, mounted=mounted_after)
    acked = ack or (rp['ack_key'] and d.get('placement_ack') == rp['ack_key'])
    running = sorted(n for n, f in facts.items() if f['running'])
    down = sorted(n for n, f in facts.items() if not f['running'])
    remove_u = [uuid_of[w] for w in rp['remove'] if w in uuid_of]
    dead_u = [u for u in remove_u if u in dead]
    rest = sorted((u for u in remove_u if u not in dead), key=lambda u: (u not in failed, current.index(wwid_of[u])))
    # a failed region leaves before the additions where o2cb lets it go: a new region takes
    # the lowest free number, its number, and clears the failed bit it leaves behind
    first, left_n = [], len(current) - len(dead_u)
    for u in [u for u in rest if u in failed]:
        if not (mounted_after and running) or left_n > PIN_CUT:
            first.append(u)
            left_n -= 1
    rest = [u for u in rest if u not in first]
    align = {}
    if repair:
        want = set(_uuids(d))
        for n in running:
            f = facts[n]
            have = set(f['configfs']) & set(f['conf'] or ())
            extra_u = (set(f['configfs']) | set(f['conf'] or ())) - want
            lack = [wwid_of[u] for u in _uuids(d) if u not in have and u not in dead]
            if extra_u or lack:
                if extra_u and f['mounts'] and len(f['configfs']) <= PIN_CUT:
                    p.add(_item('region_pinned', 'refusal',
                                f'{n} runs {len(f["configfs"])} regions with a mount: o2cb lets none of them go, and '
                                f'{", ".join(sorted(extra_u))} would have to.', n))
                align[n] = {'remove': sorted(extra_u), 'add': lack}
    else:
        _set_items(p, d, facts)
    pinned = feasible({'count': len(current), 'dead': dead_u, 'remove': first + rest, 'after': rp['count']},
                      {n: facts[n] for n in running}, mounted_after=mounted_after and bool(running))
    p.add(pinned)
    # MK Dec 2026 - the new regions come before the old ones leave: the count on the way, not
    # only the one at the end, has to fit in what o2cb and the SAN unit take
    peak = len(current) - len(dead_u) - len(first) + len(rp['add'])
    if rp['add'] and running and peak > ocfs2_state.REGIONS_MAX:
        p.add(_item('regions_peak_over_cap', 'refusal',
                    f"The new region(s) come in before {len(rest)} old one(s) leave: the nodes would run {peak} "
                    f"regions on the way, more than the {ocfs2_state.REGIONS_MAX} they take. Remove a region "
                    f"first, or add fewer at once."))
    if rp['verdict'] == 'half_on' and not acked and len(rp['halves']) == 2:
        p.add(_item('placement_needs_ack', 'refusal',
                    f"{halves_words(rp['halves'], True)} would each carry {rp['per_array'].get(rp['half_on'])} of "
                    f"{rp['count']} regions: the outage of either one fences every node. Acknowledge that, or add a "
                    f"heartbeat LUN on a third array or site."))
    elif rp['verdict'] == 'half_on' and not acked:
        p.add(_item('placement_needs_ack', 'refusal',
                    f"{array_words(rp['half_on'], True)} would carry {rp['per_array'].get(rp['half_on'])} of {rp['count']} regions: its "
                    f"outage fences every node. Acknowledge it as the primary array, or add a heartbeat LUN on a third "
                    f"array or site."))
    # where o2cb keeps the failed or gone region, no heartbeat LUN comes now either
    _placement_items(p, rp, acked, PINNED_TWO if any(i.get('way') == 'offline' for i in pinned) else '')
    _fast_items(p, d, rp, per_array([w for w in current if w in by], by), len(current), repair=repair)
    if rp['three_for_spread']:
        p.add(_item('regions_three_for_spread', 'info', 'Three regions on three arrays: any one array may fail; a '
                                                        'fourth would put half of them on one array.'))
    _odd_item(p, rp)
    for w in rp['add']:
        if not by[w]['eligible'] and by[w]['role'] == 'datastore':
            p.add(_item('region_not_fit', 'refusal', f'{w} cannot carry a region: '
                                                     + ', '.join(WHY_TEXT[x] for x in by[w]['why']) + '.'))
    moves = bool(rp['add'] or remove_u or align)
    # the o2hb numbers each running node gives the regions once the change is done, a new
    # region by its UUID where the plan knows it, else by its LUN
    key_of = {c['wwid']: c.get('uuid') or c['wwid'] for c in cands}
    walks = {}
    for n in running:
        fix = align.get(n) or {}
        w = walk_numbers(facts[n], [('remove', dead_u + first), ('remove', fix.get('remove') or ()),
                                    ('add', [key_of.get(x, x) for x in fix.get('add') or ()]),
                                    ('add', [key_of.get(x, x) for x in rp['add']]), ('remove', rest)])
        if w is not None:
            walks[n] = w
    keys = [key_of.get(w, w) for w in rp['chosen']]
    best = number_order(keys, {n: w['nums'] for n, w in walks.items()}, keys)
    renumber = best if best and best != keys else None
    # nothing to move, but files a change left behind: the order o2cb appended in, or a
    # domain.conf with both states; the steps after the moves write them as the rows have it.
    # Or the regions in another order than the running nodes number them: a node that starts
    # o2cb would get other numbers
    off = [] if moves or not repair else [n for n in running if _files_off(d, facts[n], probes.get(n))]
    resettle = off or (list(running) if renumber and repair and not moves else [])
    touches = moves or bool(resettle)
    if moves and running and not _switch_on():
        p.add(_item('switched_off_regions', 'refusal', SWITCH_TEXT))
    if touches:
        FL.scripts_refusals(p, probes, list(facts), 'a region change')
    _numbers_plan(p, d, rp, keys, walks, renumber if touches else None, moves)
    if moves:
        _below_target(p, d, rp, cands, current, target, mounted_after and bool(running), facts)
        _number_gap(p, walks, rp['count'])
    if off:
        p.add(_item('region_files_rewritten', 'info',
                    f"cluster.conf or domain.conf on {', '.join(resettle)} lists the regions otherwise than the "
                    f"database (the order o2cb appended them in, or both states of a change that did not end): "
                    f"they are written again; no region moves."))
    bits = {n: w for n, w in walks.items() if w['before'] or w['after']}
    before = sorted(d['regions'], key=lambda r: r['position'])
    # in the order cluster.conf ends up with: the job's regions-order step writes the order of
    # the numbers where it takes one
    wwid_of_key = {key_of.get(w, w): w for w in rp['chosen']}
    after_regs = [dict(by[w], position=None) for w in ([wwid_of_key[k] for k in renumber] if renumber and touches
                                                       else rp['chosen'])]
    spare = [c['wwid'] for c in cands if c['wwid'] not in rp['chosen'] and c['role'] == 'datastore'
             and c['eligible'] and c['pref'] != 'exclude']
    _bit_items(p, bits, rp['count'], spare)
    p.facts['regions'] = region_facts(rp, before, after_regs, cands, arrays, primary=primary, acked=acked,
                                      outcome=outcome if moves else 'none',
                                      bits_before=max([len(b['before']) for b in bits.values()] or [0]),
                                      bits_after=max([len(b['after']) for b in bits.values()] or [0]))
    p.facts['regions']['below_target'] = bool(moves) and rp['count'] < target
    p.facts['regions']['pinned_after'] = bool(moves and mounted_after and running and rp['count'] <= PIN_CUT)
    p.facts['regions']['failed_bits'] = {n: {'before': b['before'], 'after': b['after'], 'cleared': b['cleared']}
                                         for n, b in sorted(bits.items())}
    adds = [_entry_for(by[w]) for w in rp['add']]
    p.ctx['region_change'] = {'dead': dead_u, 'failed': first, 'add': adds, 'remove': rest, 'running': running,
                              'down': down, 'absent': absent, 'align': align, 'targets': [],
                              'wake': [n for n in down if _retry_runs(probes.get(n))],
                              'failing': sorted(failed & set(remove_u)),
                              'shape': {n: _shape(facts[n]) for n in facts}} if touches else None
    p.ctx['region_plan'] = rp
    p.ctx['region_arrays'] = arrays
    p.basis['regions'] = {'plan': [rp['chosen'], rp['add'], rp['remove']], 'dead': sorted(dead_u), 'first': first,
                          'align': align, 'facts': {n: _shape(facts[n]) for n in sorted(facts)},
                          'arrays': {w: [a['key'], a['source']] for w, a in sorted(arrays.items())},
                          'switch': _switch_on(), 'absent': absent, 'acked': bool(acked), 'resettle': resettle,
                          'renumber': renumber if touches else None}
    return rp


def _numbers_plan(p, d, rp, keys, walks, renumber, moves):
    """What a region plan says of the o2hb numbers: the order cluster.conf takes so that a
    node that starts o2cb gets the numbers of the running nodes (the job's regions-order step
    writes it), and the regions that still run under different numbers afterwards. A region
    keeps its number while it runs; only a node that starts o2cb numbers them anew."""
    new = set(rp['add'])

    def name(k):
        return f'the new region on {k}' if k in new else ocfs2_eval.region_words(d, k)
    nums_after = {n: w['nums'] for n, w in walks.items()}
    if renumber:
        alike = sorted(n for n, v in nums_after.items() if v == {u: k for k, u in enumerate(renumber)})
        p.add(_item('region_order_numbers', 'info',
                    f"cluster.conf lists the regions in another order than {', '.join(alike)} number them"
                    + (' after this change' if moves else '') + f": it is written in their order "
                    f"({', '.join(name(k) for k in renumber)}), so that a node that starts o2cb gets the same o2hb "
                    f"numbers." + ('' if moves else ' No region moves.')))
    apart = numbers_apart(keys, nums_after)
    if apart:
        p.add(_item('region_numbers_differ', 'warning',
                    f"{len(apart)} of {len(keys)} regions run under different o2hb numbers on the nodes "
                    + ('after this change' if moves else 'and keep them') + f": {_numbers_words(name, apart)}. "
                    f"A region keeps its number while it runs; a node that starts o2cb numbers the regions in "
                    f"cluster.conf order, so a reboot of the nodes that differ, one node at a time, brings them in "
                    f"line. Until then these regions get no timeout extension when their writes hang on every node "
                    f"at once: they fail after the dead time."))


def _former_free(d, facts):
    """[(wwid, label, uuid)] of the LUNs that carried a region of this domain before and left it
    (known_regions), which every node that tells sees as a map and which are no LUN of the
    domain now: what Add heartbeat LUN takes back without formatting, once its checks pass."""
    mine = {lun['wwid'] for lun in d.get('luns') or ()} | {r['wwid'] for r in d.get('regions') or ()}
    live = {r['uuid'] for r in d.get('regions') or ()}
    told = [f for f in facts.values() if f and f.get('maps') is not None]
    out = []
    for k in d.get('known_regions') or ():
        if k['uuid'] in live or k['wwid'] in mine or not told or any(k['wwid'] not in f['maps'] for f in told):
            continue
        out.append((k['wwid'], f"{d['name']}-hb{k['n']}" if k.get('n') else f"region {k['uuid'][:8]}", k['uuid']))
    return out


def _below_target(p, d, rp, cands, current, target, pinned, facts):
    """regions_below_target: a change that leaves fewer regions than the domain's target and
    fewer than it has now (a LUN set to Never and nothing to take its place), with the pin
    that follows, a former heartbeat LUN of the domain to take back, and the way back."""
    before, after = len(current), rp['count']
    if after >= target or after >= before:
        return
    by = {c['wwid']: c for c in cands}
    never = [by[w].get('storeid') or w for w in rp['remove'] if (by.get(w) or {}).get('pref') == 'exclude']
    # a datastore LUN that could take the place, held back by Never as well
    held = [c.get('storeid') or c['wwid'] for c in cands if c.get('pref') == 'exclude' and c.get('eligible')
            and c['wwid'] not in rp['remove'] and c['wwid'] not in current]
    why = (f" because {', '.join(never)} {'is' if len(never) == 1 else 'are'} set to Never and no other LUN can "
           f"carry one" if never else ', as no other LUN can carry one')
    if held:
        why += f" ({', '.join(held)} {'is' if len(held) == 1 else 'are'} set to Never as well)"
    never = never + held
    text = (f"The domain goes from {before} to {after} heartbeat regions, below its target of {target}{why}. It "
            f"tolerates {ocfs2_eval.tolerance(after)} stalled region(s) afterwards.")
    if pinned:
        text += (f" At {after} regions with a mount o2cb pins every region: none of them can leave until one is "
                 f"added.")
    former = _former_free(d, facts)
    if former:
        text += (' ' + '; '.join(f"{w} ({label}) carried a region of this domain before" for w, label, _u in former)
                 + ": Add heartbeat LUN takes it back as it is, without formatting, and brings the domain back to "
                   "its target.")
    else:
        text += ' Add heartbeat LUN with a free LUN brings the domain back to its target.'
    if never:
        text += (f" Once {', '.join(never)} may carry a region again, set it back to Auto and run Rebalance regions.")
    p.add(_item('regions_below_target', 'warning', text))


def _number_gap(p, walks, count):
    """region_numbers_gap: running nodes that run the regions under o2hb numbers with a gap
    after the change (a region left between others). A node that starts o2cb numbers them 0 to
    n-1 in cluster.conf order, so after a reboot it runs them under other numbers than the
    nodes that did not reboot, until each one did."""
    gaps = {}
    for n, w in sorted(walks.items()):
        got = sorted(v for v in w['nums'].values() if type(v) is int)
        if len(got) == count and got != list(range(count)):
            gaps.setdefault(tuple(got), []).append(n)
    if not gaps:
        return
    said = '; '.join(f"{', '.join(ns)} as {', '.join(map(str, k))}" for k, ns in sorted(gaps.items()))
    p.add(_item('region_numbers_gap', 'warning',
                f"After this change the nodes run the regions under o2hb numbers with a gap ({said}). A node that "
                f"starts o2cb, at a reboot, numbers them 0 to {count - 1} in cluster.conf order: it then runs them "
                f"under other numbers than the nodes that did not reboot (heartbeat_region_numbers_differ, critical) "
                f"until each node has rebooted once, one at a time. A region added before that takes the lowest free "
                f"number and closes the gap (Add heartbeat LUN)."))


def _files_off(d, f, probe):
    """Whether a node that names the database's region set keeps a cluster.conf or domain.conf
    other than the database's files: the regions in another order, or a domain.conf with two
    states or other LUNs. Only where cluster.conf is the database's but for that order; any
    other difference is not the regions' to settle."""
    if f is None or f['conf'] is None or set(f['conf']) != set(_uuids(d)):
        return False
    cc = (probe or {}).get('cluster_conf') or {}
    if cc.get('state') != 'ok' or not cc.get('present'):
        return False
    gen = ocfs2_files.generation(d)
    if cc.get('sha256') != gen:
        return cc.get('sha256') == ocfs2_files.sha256(ocfs2_files.cluster_conf(d['name'], d['nodes'], f['conf']))
    pp = (probe or {}).get('pp_conf') or {}
    kv = (pp.get('files') or {}).get('domain.conf') if pp.get('state') == 'ok' else None
    return isinstance(kv, dict) and (kv.get('CONF_SHA256') != gen or
                                     kv.get('HB_WWIDS') != ','.join(w for w, _u in ocfs2_files.regions_of(d)))


def _fast_items(p, d, rp, counts_before, total_before, *, repair):
    """A fast dead time the spread of the regions allowed, without the admin's typed word,
    holds only while no array carries half of them. A change that ends the spread is refused;
    a repair, which cannot wait, and a change on regions that lost it already, say it."""
    if (d.get('dead_time') or 'standard') != 'fast' or d.get('dead_time_basis') == 'measured':
        return
    if ocfs2_eval.array_loss_tolerated(rp['per_array'], rp['count']):
        return
    secs = ocfs2_eval.dead_time(d['threshold'])
    text = (f"The domain runs the fast dead time ({secs} s) because no array carries half of its heartbeat "
            f"regions; after this change one does, or the array of one cannot be told, and an array that stalls "
            f"longer than {secs} s fences every node.")
    if repair or not ocfs2_eval.array_loss_tolerated(counts_before, total_before):
        p.add(_item('dead_time_fast_spread_lost', 'warning',
                    text + ' Spread the regions again, or set the dead time again.'))
    else:
        p.add(_item('dead_time_fast_spread_lost', 'refusal',
                    text + ' Keep the regions on three arrays or more, or set the standard dead time first.'))


def _placement_items(p, rp, acked, two=''):
    """The placement of a plan's regions, and two regions said as such. two: what the plan
    adds to that, the way to a third region where it knows one."""
    if rp['count'] == 2:
        # what a change keeps never drops to one for the rule: two cost a boot dependency more
        # and tolerate the same, so the way out is a third
        p.add(_item('regions_two', 'warning',
                    'Two heartbeat regions tolerate no failure, as one does: a stall of either LUN past the dead '
                    'time fences every node, and every node needs both LUNs to start o2cb. A third region leaves '
                    'room for one failure: ' + (two or 'Add heartbeat LUN, or Rebalance regions where a datastore '
                                                      'LUN can carry one.')))
    if rp['verdict'] == 'one_array':
        p.add(_item('placement_one_array', 'warning',
                    f"Every heartbeat region sits on {array_words(rp['half_on'])}: an outage of that array fences "
                    f"every node of the domain at once."))
    elif rp['verdict'] == 'half_on' and acked and len(rp['halves']) == 2:
        p.add(_item('placement_primary_array', 'warning',
                    f"{halves_words(rp['halves'], True)} each carry half of the regions: the outage of either one "
                    f"fences every node."))
    elif rp['verdict'] == 'half_on' and acked:
        p.add(_item('placement_primary_array', 'warning',
                    f"{array_words(rp['half_on'], True)} carries half or more of the regions: its outage fences every node; the outage "
                    f"of any other array does not."))
    elif rp['verdict'] == 'single':
        p.add(_item('regions_single', 'warning', 'One heartbeat region: a stall of that LUN longer than the dead time '
                                                 'fences every node of the domain. With 3 the domain tolerates one.'))
    elif rp['verdict'] == 'spread':
        p.add(_item('placement_spread', 'info', 'No array carries half of the regions: the outage of any one array '
                                                'leaves the domain running.'))


def _odd_item(p, rp):
    odd = rp.get('odd_for_two')
    if odd:
        p.add(_item('regions_odd_for_two_arrays', 'info',
                    f"{rp['count']} regions rather than {odd['count']}: with {odd['count']}, "
                    f"{halves_words(odd['arrays'])} would each carry half of them, and the outage of either one would "
                    f"fence every node."))


def change_steps(p, ch):
    """The region steps of a plan, as the job runs them."""
    if not ch:
        return
    p.step('regions-check', 'Read configfs, cluster.conf, mounts and failed regions on every node: exactly as now')
    for u in ch['dead']:
        p.step('regions-dead', f'Remove the region {u}, whose LUN is gone, one node at a time')
    for u in ch.get('failed') or ():
        p.step('regions-failed', f'Remove the region {u}, which failed, one node at a time, before anything is added')
    for n, fix in sorted(ch['align'].items()):
        p.step('regions-align', f"{n}: remove {', '.join(fix['remove']) or 'nothing'}, add "
                                f"{', '.join(fix['add']) or 'nothing'}, then o2cb online on that node")
    if ch['add']:
        p.step('regions-add', f"Add {', '.join(e['wwid'] for e in ch['add'])} on every running node at once, then "
                              f"wait until each is a quorum region everywhere")
    for u in ch['remove']:
        p.step('regions-remove', f'Remove the region {u}, one node at a time, each only while it holds more than '
                                 f'{PIN_CUT}')
    p.step('regions-order', 'Write cluster.conf in the order of the regions where only its order differs; where the '
                            'running nodes number the regions 0 to n-1, in the order of those numbers, so that a '
                            'node that starts o2cb gets the same ones')
    if ch['down']:
        p.step('regions-offline', f"Write cluster.conf and domain.conf on {', '.join(ch['down'])}, where o2cb is "
                                  f"stopped")
    p.step('regions-final', 'domain.conf with the regions as they are now')
    p.step('regions-verify', 'Check cluster.conf, configfs and every quorum region on every running node')


def _mounted_now(facts):
    return any(f['mounts'] for f in facts.values())


def _retry_runs(probe):
    """Whether the retry timer of a node runs and the node did not leave its domain for
    maintenance: a retry run started now does what that timer does next anyway."""
    u = (probe or {}).get('units') or {}
    t = ((u.get('units') or {}).get('pegaprox-ocfs2-retry.timer') or {}) if u.get('state') == 'ok' else {}
    return t.get('enabled') == 'enabled' and t.get('active') == 'active' and u.get('hold_marker') is False


def wake_step(p):
    """The last step of a region job that rewrote stopped nodes (change_steps)."""
    nodes = (p.ctx.get('region_change') or {}).get('wake') or []
    if nodes:
        p.step('wake', f"Start the retry run (pegaprox-ocfs2-retry.service) on {', '.join(nodes)}: o2cb comes up "
                       f"with the new regions now, not at the next run of its timer")


def _wake(run, plan, shells):
    """The retry run started on the stopped nodes the change rewrote, once the database keeps
    the change: before, a rollback would write their old files back under a running o2cb.
    Nothing here fails the job, which is done; where the run does not start, the timer still
    starts it."""
    nodes = [n for n in (plan.ctx.get('region_change') or {}).get('wake') or () if n in shells]
    if not nodes:
        return
    try:
        run.check('wake')
        res = FL._on(shells, nodes, ocfs2_steps.units(['trigger:pegaprox-ocfs2-retry.service']))
    except Exception as e:
        why = getattr(e, 'message', None) or type(e).__name__
        run.log('wake', 'warning', f"The retry run was not started on {', '.join(nodes)} ({why}); its timer starts it")
        return
    good = sorted(n for n, r in res.items() if r.get('ok'))
    bad = sorted(f"{n} ({r.get('error') or 'no answer'})" for n, r in res.items() if not r.get('ok'))
    if good:
        run.log('wake', 'ok', f"The retry run started on {', '.join(good)}: o2cb comes up with the new regions")
    if bad:
        run.log('wake', 'warning', f"The retry run did not start on {', '.join(bad)}; its timer starts it")


# ---------------------------------------------------------------------------
# the ops of this module
# ---------------------------------------------------------------------------

def _flag(v, key):
    if v in (None, '', False, '0', 0):
        return False
    if v in (True, '1', 1):
        return True
    raise FL.ParamError(f'{key}: 0 or 1')


def _label(v, key):
    if v in (None, ''):
        return ''
    if not isinstance(v, str) or not ocfs2_state.ARRAY_RE.fullmatch(v.strip()):
        raise FL.ParamError(f'{key}: an array or controller name of up to 64 characters, no comma')
    return v.strip()


def _wwid(v, key='wwid'):
    if not isinstance(v, str) or not ocfs2_state.WWID_RE.fullmatch(v):
        raise FL.ParamError(f'{key}: not a WWID')
    return v


def params_add(args):
    return {'wwid': _wwid(args.get('wwid')), 'array': _label(args.get('array'), 'array'),
            'placement_ack': _flag(args.get('placement_ack'), 'placement_ack')}


def params_release(args):
    raw = args.get('wwids')
    got = raw.split(',') if isinstance(raw, str) else raw
    if not isinstance(got, list) or not 1 <= len(got) <= RELEASE_MAX:
        raise FL.ParamError(f'wwids: 1 to {RELEASE_MAX} heartbeat LUNs, each once')
    # each one a WWID before they are compared: a {} or [] of a JSON body cannot be hashed
    wwids = [_wwid(w, 'wwids') for w in got]
    if len(set(wwids)) != len(wwids):
        raise FL.ParamError(f'wwids: 1 to {RELEASE_MAX} heartbeat LUNs, each once')
    return {'wwids': wwids, 'placement_ack': _flag(args.get('placement_ack'), 'placement_ack')}


def params_apply(args):
    t = args.get('region_target')
    if t in (None, ''):
        target = None
    elif str(t) in {str(x) for x in ocfs2_state.REGION_TARGETS} and not isinstance(t, bool):
        target = int(t)
    else:
        raise FL.ParamError('region_target: ' + ', '.join(map(str, ocfs2_state.REGION_TARGETS)))
    prim = args.get('primary_array')
    return {'region_target': target, 'primary_array': None if prim is None else _label(prim, 'primary_array'),
            'placement_ack': _flag(args.get('placement_ack'), 'placement_ack'),
            'adopt': _flag(args.get('adopt'), 'adopt'), 'absent_ok': _flag(args.get('absent_ok'), 'absent_ok'),
            'offline': _flag(args.get('offline'), 'offline')}


def _hb_index(d, probes):
    """The smallest N free for a new <cluster>-hbN label (_hb_indexes), None for none."""
    got = _hb_indexes(d, probes, 1)
    return got[0] if got else None


def _read_through(p, wwid):
    """Whether the node of probe p read the LUN `wwid` itself: its map has an active path, and
    the OCFS2 scan and the signature read of that device answered. An array that unmapped the
    LUN leaves the map without a path, and the scan then shows nothing on it."""
    mp = p.get('multipath') or {}
    dev = next((x for x in mp.get('devices') or () if x.get('wwid') == wwid), None) \
        if mp.get('state') == 'ok' else None
    if not dev or not dev.get('active_paths') or (p.get('ocfs2_devs') or {}).get('state') != 'ok':
        return False
    sig = p.get('signatures') or {}
    got = (sig.get('maps') or {}).get(p['blockdev']['maps'][wwid].get('dm')) if sig.get('state') == 'ok' else None
    return bool(got) and 'ok' in ((got.get('wipefs') or {}).get('state'), (got.get('blkid') or {}).get('state'))


def _label_left(k, probes):
    """Whether the LUN of a known region carries something else now: every node that has its
    map read it (_read_through) and found no region of that UUID on it, and one node at least
    has it. A node that could not be read, a map without an active path and a device the scan
    did not read count as not seen: such a LUN may come back with its label."""
    seen = False
    for p in probes.values():
        if not (p or {}).get('readable') or (p.get('blockdev') or {}).get('state') != 'ok':
            return False
        if k['wwid'] not in p['blockdev']['maps']:
            continue
        if not _read_through(p, k['wwid']):
            return False
        if any(r.get('uuid') == k['uuid'] for r in ocfs2_eval._ocfs2_rows_by_wwid(p).get(k['wwid']) or ()):
            return False
        seen = True
    return seen


def read_labels(d, probes):
    """{wwid: label} of the domain's heartbeat LUNs whose <cluster>-hbN label the nodes read
    with the region the database has on them: what a job keeps in known_regions."""
    out = {}
    for lun in d.get('luns') or ():
        if lun.get('role') != 'heartbeat':
            continue
        got = {r.get('label') for p in probes.values() if (p or {}).get('readable')
               for r in ocfs2_eval._ocfs2_rows_by_wwid(p).get(lun['wwid']) or () if r.get('uuid') == lun['uuid']}
        if len(got) == 1 and ocfs2_state.label_number(d['name'], next(iter(got))) is not None:
            out[lun['wwid']] = next(iter(got))
    return out


def _shared_label(d, probes, w, former, leaving=()):
    """The warning where the former region taken back on `w` carries the label of a region the
    domain runs and keeps: as the nodes read it, or as known_regions has its number. Nothing
    breaks, o2cb goes by the UUID; the label is doubled until one LUN is formatted anew."""
    n = ocfs2_state.label_number(d['name'], former['label'])
    read = read_labels(d, probes)
    known = {k['uuid']: k['n'] for k in d.get('known_regions') or ()}
    holders = sorted(lun['wwid'] for lun in d.get('luns') or ()
                     if lun.get('role') == 'heartbeat' and lun.get('position') is not None
                     and lun['uuid'] != former['uuid'] and lun['wwid'] not in leaving
                     and (read.get(lun['wwid']) == former['label'] or (n is not None and known.get(lun['uuid']) == n)))
    if not holders:
        return []
    return [dict(_item('heartbeat_lun_label_shared', 'warning',
                       f"{w} carries {former['label']}, and so does the region on {', '.join(holders)}: both keep "
                       f"the label. o2cb tells regions apart by their UUID, so nothing breaks; the label stays doubled "
                       f"until one of these LUNs is released, wiped and added again."), wwid=w, holders=holders)]


# what a LUN that carried a region of this domain shows of it, and is no reason to refuse it
FORMER_ACCEPTS = frozenset(('lun_has_ocfs2', 'deep_head_not_zero', 'deep_tail_not_zero', 'deep_samples_not_zero',
                            'deep_signature'))


def former_region(d, probes, wwid):
    """{'uuid', 'label'} of the region `wwid` carried for the domain `d` before it left it
    (Repair regions drops a dead region's LUN from the domain, Release heartbeat LUNs gives one
    back with its filesystem), None for anything else: every
    node that has its map reads one global heartbeat filesystem of the domain's cluster on it,
    labelled <cluster>-hbN as PegaProx formats a heartbeat LUN, under a UUID that is no region,
    LUN or datastore of the domain, and no node runs that region or names it in cluster.conf.
    Such a LUN becomes a region again as it is, without mkfs."""
    if wwid in {lun['wwid'] for lun in d.get('luns') or ()}:
        return None
    rows = []
    for p in probes.values():
        if not (p or {}).get('readable') or (p.get('blockdev') or {}).get('state') != 'ok':
            return None
        if wwid not in p['blockdev']['maps']:
            continue
        if (p.get('ocfs2_devs') or {}).get('state') != 'ok':
            return None
        mine = ocfs2_eval._ocfs2_rows_by_wwid(p).get(wwid) or []
        if not mine:
            return None
        rows += mine
    if not rows or len({r['uuid'] for r in rows}) != 1 or len({r['label'] for r in rows}) != 1:
        return None
    if any(r['stack'] != 'o2cb' or r['cluster'] != d['name'] or not r['global'] for r in rows):
        return None
    uuid, label = rows[0]['uuid'], rows[0]['label'] or ''
    if not label.startswith(f"{d['name']}-hb") or not label[len(d['name']) + 3:].isdigit():
        return None
    known = {r['uuid'] for r in d.get('regions') or ()} | {lun['uuid'] for lun in d.get('luns') or ()} | \
        {s.get('fs_uuid') for s in d.get('datastores') or ()}
    if uuid in known:
        return None
    for p in probes.values():
        for c in ((p.get('configfs') or {}).get('clusters') or {}).values():
            if uuid in (c.get('regions') or {}):
                return None
        f = facts_from_probe(d['name'], p)
        if f is None or uuid in (f['conf'] or ()):
            return None
    return {'uuid': uuid, 'label': label}


def _former_items(items, former):
    """The LUN items of a former region of the domain without what only says it carries that
    region: its OCFS2 and the data the deep check finds where its heartbeat was written."""
    if not former:
        return list(items)
    return [i for i in items if not (i['code'] in FORMER_ACCEPTS and (i['code'] != 'deep_signature'
                                                                       or i.get('types') == ['ocfs2']))]


def _stopped(d, probes, nodes):
    """The nodes with o2cb plainly stopped: readable, no cluster in configfs, nothing mounted,
    and no node that runs o2cb sees their heartbeat."""
    facts = {n: facts_from_probe(d['name'], probes.get(n)) for n in nodes}
    live = set()
    for n, f in facts.items():
        hb = (probes.get(n) or {}).get('o2hb') or {}
        if f and f['running'] and hb.get('state') == 'ok':
            live |= set(hb.get('livenodes') or ())
    number = {x['node']: x['number'] for x in d['nodes']}
    return {n for n, f in facts.items() if f and not f['running'] and not f['mounts'] and number.get(n) not in live}


def _stopped_items(p, d, probes, nodes, held_back):
    """After plan_change: each item of STOPPED_ALLOW the soundness check held back passes only
    where a node with o2cb plainly stopped explains it and the change rewrites that node
    offline (regions-offline); any other is the refusal it would have been."""
    down = set((p.ctx.get('region_change') or {}).get('down') or ())
    ok = _stopped(d, probes, nodes) & down
    nums = {x['number']: x['node'] for x in d['nodes']}
    passed = set()
    for it in held_back:
        if it.get('node') in ok or (it['code'] == 'heartbeat_node_missing' and it.get('numbers')
                                    and all(nums.get(k) in ok for k in it['numbers'])):
            passed |= {it['node']} if it.get('node') in ok else {nums[k] for k in it['numbers']}
            continue
        p.add(_item(it['code'], 'refusal', it['message'], it.get('node')))
    for n in sorted(passed):
        p.add(_item('region_node_stopped', 'info',
                    f"{n} runs no o2cb (stopped, nothing mounted, no other node sees its heartbeat): the change "
                    f"writes its cluster.conf and domain.conf while it stays stopped, and it starts with the new "
                    f"regions.", n))


def _sound_but_stopped(p, d, probes, storages, cnodes):
    """_domain_sound() with STOPPED_ALLOW held back for _stopped_items()."""
    res = FL._domain_sound(p, d, probes, storages, cnodes, allow=STOPPED_ALLOW)
    return [i for i in res['items'] if i['code'] in STOPPED_ALLOW and i['severity'] in ('critical', 'warning')]


def _mkfs_node(p, nodes):
    """The node that formats a new heartbeat LUN: one that runs o2cb, the first of the domain
    where all do."""
    running = (p.ctx.get('region_change') or {}).get('running') or ()
    return next((n for n in nodes if n in running), nodes[0] if nodes else None)


def _plan_heartbeat_add(p, reaches):
    got = FL._plan_on_domain(p, True)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    wwid = p.params['wwid']
    evidence, probes = FL.lun_evidence(p.ctx['mgr'], p.cid, nodes, [wwid], storages, online, reaches)
    former = former_region(d, probes, wwid)
    p.add(_former_items(evidence[wwid]['items'], former))
    held_back = _sound_but_stopped(p, d, probes, storages, cnodes)
    size = evidence[wwid]['size_bytes']
    if isinstance(size, int) and size < HB_SIZE_MIN:
        p.add(_item('lun_too_small', 'refusal', f'{wwid} has {FL._gib(size)}; a heartbeat LUN needs 32 MiB at least.'))
    index = _hb_index(d, probes)
    if index is None:
        p.add(_item('regions_cap', 'refusal', f"Every label {d['name']}-hb1 to -hb{REGIONS_MAX} is taken."))
        return
    if not _switch_on():
        p.add(_item('switched_off_regions', 'refusal', SWITCH_TEXT))
    extra = [{'wwid': wwid, 'uuid': former['uuid'] if former else None, 'role': 'heartbeat', 'origin': 'formatted',
              'region_pref': 'auto'}]
    labels = {wwid: p.params['array']} if p.params['array'] else {}
    facts = {n: facts_from_probe(d['name'], probes.get(n)) for n in nodes}
    rp = plan_change(p, d, nodes, probes, online, mode='best', extra=extra, extra_labels=labels,
                     ack=p.params['placement_ack'], mounted_after=_mounted_now({n: f for n, f in facts.items() if f}),
                     outcome='added')
    if rp is None:
        return
    _stopped_items(p, d, probes, nodes, held_back)
    FL._targets_plan(p, d, probes, wwid)
    p.ctx.update(probes=probes, evidence=evidence, storages=storages, nodes=nodes, hb_index=index, former=former,
                 labels=read_labels(d, probes), mkfs_node=_mkfs_node(p, nodes))
    if p.ctx.get('region_change'):
        p.ctx['region_change']['targets'] = p.ctx['targets']
    p.facts.update(wwid=wwid, label=former['label'] if former else f"{d['name']}-hb{index}", size_bytes=size,
                   former_region=former['uuid'] if former else None)
    p.basis.update(evidence={wwid: evidence[wwid]['fingerprint']}, hb_index=index, former=former)
    p.type_text = [wwid[-FL.TYPE_LAST:]]
    if former:
        p.add(_item('heartbeat_lun_former_region', 'info',
                    f"{wwid} carries {former['label']}, the region {former['uuid']} this domain had before: it "
                    f"becomes a heartbeat region of every node again as it is, nothing is formatted."))
        p.add(_shared_label(d, probes, wwid, former))
        p.step('recheck', f'Check {wwid} again on every node of the domain, right before it becomes a region')
        p.step('superblock', f"Read the region {former['uuid']} on it on every node")
    else:
        p.add(_item('heartbeat_lun_planned', 'info',
                    f"{wwid} is formatted as {d['name']}-hb{index} and becomes a heartbeat region of every node. A "
                    f"thick LUN or a pool that is not overcommitted: a region fails when its pool runs full."))
        p.step('recheck', f'Check {wwid} again on every node of the domain, right before formatting')
        p.step('mkfs_heartbeat', f"Format {wwid} as the heartbeat LUN {d['name']}-hb{index}")
        p.step('superblock', 'Read the new filesystem back on every node')
    change_steps(p, p.ctx.get('region_change'))
    p.step('database', 'Keep the regions and the policy in the database')
    wake_step(p)


def _plan_heartbeat_release(p, reaches):
    got = FL._plan_on_domain(p, True)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    luns = {lun['wwid']: lun for lun in d['luns']}
    for w in p.params['wwids']:
        if (luns.get(w) or {}).get('role') != 'heartbeat':
            p.add(_item('release_not_heartbeat', 'refusal', f'{w} is no heartbeat LUN of the domain.'))
    if p.refusals:
        return
    probes = FL._probe(p.ctx['mgr'], nodes, online, full=False)
    held_back = _sound_but_stopped(p, d, probes, storages, cnodes)
    facts = {n: facts_from_probe(d['name'], probes.get(n)) for n in nodes}
    mounted = _mounted_now({n: f for n, f in facts.items() if f})
    rp = plan_change(p, d, nodes, probes, online, mode='fill', leaving=p.params['wwids'],
                     ack=p.params['placement_ack'], mounted_after=mounted, outcome='removed')
    if rp is None:
        return
    _stopped_items(p, d, probes, nodes, held_back)
    # how many of them could go now: each removal needs more than PIN_CUT regions right then,
    # counting the LUNs that come first; the others wait for LUNs that can take their place
    if rp['count'] >= PIN_CUT or not mounted:
        can = len(p.params['wwids'])
    else:
        can = max(0, len(d['regions']) + len(rp['add']) - PIN_CUT)
    p.facts['regions']['releasable'] = min(can, len(p.params['wwids']))
    if any(i['code'] == 'region_pinned' for i in p.refusals):
        p.add(_item('release_pinned', 'refusal',
                    f"{p.facts['regions']['releasable']} of the {len(p.params['wwids'])} heartbeat LUN(s) can go now; "
                    f"release that many, or add LUNs that can carry a region first."))
    p.ctx.update(probes=probes, storages=storages, nodes=nodes)
    p.add(_item('lun_keeps_filesystem', 'info', 'A released LUN keeps its filesystem; unmap it only once the job '
                                                'ended done.'))
    change_steps(p, p.ctx.get('region_change'))
    p.step('database', 'Forget the released LUNs')
    wake_step(p)


def _adopt_plan(p, d, nodes, probes):
    """What every reachable node agrees on: the node list and the regions of cluster.conf
    (configfs the same where o2cb runs), each region on the LUN behind its device."""
    seen, sets, regions = {}, set(), None
    for n in nodes:
        pr = probes.get(n)
        f = facts_from_probe(d['name'], pr)
        if f is None:
            continue
        cc = pr['cluster_conf']
        if not cc.get('parsed'):
            p.add(_item('regions_nodes_disagree', 'refusal', f'{n} has no cluster.conf PegaProx can read.', n))
            continue
        mine = sorted((x.get('name'), int(x.get('number', -1)), x.get('ip_address'))
                      for x in cc['parsed']['nodes'] if x.get('cluster') == d['name'])
        sets.add(tuple(mine))
        if f['running'] and set(f['configfs']) != set(f['conf'] or ()):
            p.add(_item('regions_nodes_disagree', 'refusal', f'{n} runs other regions than its cluster.conf names.', n))
        seen[n] = f
        if regions is None:
            regions = list(f['conf'] or ())
        elif list(f['conf'] or ()) != regions:
            p.add(_item('regions_nodes_disagree', 'refusal', 'The nodes name different regions in cluster.conf.'))
    if len(sets) > 1:
        p.add(_item('regions_nodes_disagree', 'refusal', 'The nodes name different node lists in cluster.conf.'))
    if not seen or not regions or len(sets) != 1:
        if not p.refusals:
            p.add(_item('regions_nodes_disagree', 'refusal', 'No node told a region list to take over.'))
        return None
    known = {lun['uuid']: lun['wwid'] for lun in d['luns']}
    out = []
    for u in regions:
        w = known.get(u)
        if w is None:
            for n, f in seen.items():
                dev = f['devs'].get(u)
                w = next((x for x, dm in (f['maps'] or {}).items() if dm == dev), None) if dev else None
                if w:
                    break
        if w is None:
            p.add(_item('regions_nodes_disagree', 'refusal', f'Which LUN carries region {u} cannot be told.'))
            return None
        out.append({'wwid': w, 'uuid': u})
    rows = [{'node': a, 'number': b, 'ip': c} for a, b, c in next(iter(sets))]
    return {'nodes': rows, 'regions': out}


def _held_items(p, d, held, ch):
    """A node only a failed region keeps live (heartbeat_node_held) lets Repair regions run
    when the change removes every such region: o2hb drops the node once no region has it. A
    change that keeps one of them is refused with the status text."""
    gone = set((ch or {}).get('dead') or ()) | set((ch or {}).get('failed') or ()) | set((ch or {}).get('remove') or ())
    for it in held:
        keep = [u for u in it.get('regions') or () if u not in gone]
        if keep or not it.get('regions'):
            p.add(_item('heartbeat_node_held', 'refusal', it['message'], it.get('node')))
            continue
        who = ', '.join(f'node {k}' for k in it.get('numbers') or ())
        words = ', '.join(ocfs2_eval.region_words(d, u) for u in it['regions'])
        p.add(_item('region_frees_held_node', 'info',
                    f"Removing {words} on {it['node']} lets o2hb there report {who} down: the DLM evicts it and "
                    f"OCFS2 recovers its journal where it did not unmount cleanly.", it.get('node')))


def _hung_text(d, probes, pinned=False):
    """What a plan that changes nothing says of a region whose heartbeat write hangs on a node
    and that is not failed yet: '' for none. pinned: o2cb lets no region go (3 or fewer with a
    mount), so what works once it failed is its LUN back or the domain down."""
    if type(d.get('threshold')) is not int:
        return ''
    dead_ms = ocfs2_eval.dead_time(d['threshold']) * 1000
    mine, hung = {r['uuid'] for r in d['regions']}, {}
    for n, pr in sorted(probes.items()):
        hb = (pr or {}).get('o2hb') or {}
        if not (pr or {}).get('readable') or hb.get('state') != 'ok':
            continue
        failed = set(hb.get('failed_regions') or ())
        for u, r in (hb.get('regions') or {}).items():
            ms = r.get('elapsed_ms')
            if u in mine and r.get('num') not in failed and isinstance(ms, int) and ms * 2 >= dead_ms:
                hung.setdefault(u, []).append(f'{n} {ms // 1000} s')
    if not hung:
        return ''
    words = '; '.join(f"{ocfs2_eval.region_words(d, u)} on {', '.join(v)}" for u, v in sorted(hung.items()))
    way = (f"bring its LUN back (the region writes again and clears its failed bit by itself), or run Repair regions "
           f"with Take the domain down for it: at {len(d['regions'])} regions with a mount o2cb lets none go"
           if pinned else 'Repair regions removes it')
    return (f" A heartbeat write hangs ({words}; the dead time is {dead_ms // 1000} s): the region is not failed, "
            f"so nothing changes now; once it fails, {way}.")


def _plan_regions_apply(p, reaches):
    pend = None
    got = FL._plan_on_domain(p, True, pending_ok=True)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    pend = d.get('pending')
    if pend and pend.get('kind') != 'regions' and not p.params['adopt']:
        p.add(_item('domain_change_pending', 'refusal', f"A {pend.get('kind')} of a node (job {pend.get('job_id')}) "
                                                        f"has not finished: run it again first."))
        return
    if pend and not p.params['adopt']:
        # a region change whose job ended (a restart, a lost lease) is this one's to finish
        try:
            alive = pend.get('job_id') in {j['id'] for j in ocfs2_state.running_jobs(p.cid)}
        except Exception as e:
            log.warning(f"[OCFS2] running jobs of {p.cid} unreadable: {e}")
            alive = True
        if alive:
            p.add(_item('domain_change_pending', 'refusal', f"The region change of job {pend.get('job_id')} still "
                                                            f"runs, or whether it does cannot be read; wait until it "
                                                            f"has ended."))
            return
        p.ctx['takeover'] = pend.get('job_id')
        p.basis['takeover'] = pend.get('job_id')
        p.add(_item('regions_pending_taken', 'info', f"The region change of job {pend.get('job_id')} did not end: "
                                                     f"this run finishes it from what the nodes run now."))
    # the offline repair takes back a former region, which only the full probe shows
    probes = FL._probe(p.ctx['mgr'], nodes, online, full=bool(p.params.get('offline')))
    target, primary = p.params['region_target'], p.params['primary_array']
    p.ctx.update(probes=probes, storages=storages, nodes=nodes, policy={
        'region_target': target, 'primary_array': primary})
    if p.params['adopt']:
        got = _adopt_plan(p, d, nodes, probes)
        p.ctx['adopt'] = got
        if got:
            p.facts.update(adopt={'nodes': [r['node'] for r in got['nodes']],
                                  'regions': [r['wwid'] for r in got['regions']]})
            p.basis['adopt'] = got
            p.add(_item('regions_adopt', 'info', 'The database takes the node list and the regions every node agrees '
                                                 'on; nothing on the nodes changes.'))
            p.step('database', 'Take the nodes, their numbers and the regions into the database')
        return
    facts = {n: facts_from_probe(d['name'], probes.get(n)) for n in nodes}
    readable = {n: f for n, f in facts.items() if f}
    if not p.params.get('offline') and len(readable) == len(nodes) and _repair_gone(d, readable):
        # a dead or failed region: the former heartbeat LUN a repair takes back, and what the
        # repair with the domain down would do, show only in what the full probe reads. One
        # read for both, the plan made from it
        probes = FL._probe(p.ctx['mgr'], nodes, online, full=True)
        p.ctx['probes'] = probes
        facts = {n: facts_from_probe(d['name'], probes.get(n)) for n in nodes}
        readable = {n: f for n, f in facts.items() if f}
    allow = {'heartbeat_region_set_differs', 'heartbeat_conf_stale', 'heartbeat_region_failed', 'heartbeat_lun_missing',
             'heartbeat_lun_paths_failed', 'heartbeat_region_missing', 'heartbeat_quorum_lost', 'region_conf_stale',
             'cluster_conf_differs', 'cluster_conf_drift', 'domain_change_pending', 'heartbeat_region_wrong_lun',
             'o2cb_not_running', 'heartbeat_node_missing', 'heartbeat_node_held'}
    sound = FL._domain_sound(p, d, probes, storages, cnodes, allow=allow)
    held = [i for i in sound['items'] if i['code'] == 'heartbeat_node_held']
    if p.params['absent_ok']:
        # a node Proxmox VE has offline is the one absent_ok leaves out (it keeps its old list)
        p.items = [i for i in p.items if not (i.get('code') == 'node_unreadable' and i.get('node')
                                              and not online.get(i['node']))]
    if p.params.get('offline'):
        # the way out of a dead region at three with mounts: the domain down on every node for it
        from pegaprox.core import ocfs2_window as W
        w = W.plan(p, d, nodes, probes, storages, 'Repair regions offline')
        if w is not None and _plan_offline(p, d, nodes, probes, online, readable, window=True, storages=storages,
                                           reaches=reaches):
            W.steps_up(p, w)
        return
    if readable and not any(f['running'] for f in readable.values()):
        return _plan_offline(p, d, nodes, probes, online, readable, storages=storages, reaches=reaches)
    take = _online_take_back(p, d, nodes, online, probes, storages, reaches, readable)
    rp = plan_change(p, d, nodes, probes, online, mode='best', target=target, primary=primary,
                     ack=p.params['placement_ack'], mounted_after=_mounted_now(readable), repair=True,
                     absent_ok=p.params['absent_ok'], outcome='changed', extra=take['extra'] if take else ())
    if rp is None:
        return
    _take_back_plan(p, d, nodes, online, probes, storages, reaches, rp, take)
    ways = [i for i in p.refusals if i.get('way') == 'offline']
    if ways:
        said = _offline_said(p, d, nodes, online, storages, reaches)
        for i in ways:
            i['message'] += said
    _held_items(p, d, held, p.ctx.get('region_change'))
    if not p.ctx.get('region_change'):
        out = sorted(n for n, f in readable.items() if not f['running'])
        p.add(_item('regions_as_planned', 'info',
                    ('Every node runs the regions PegaProx picks; nothing changes on the nodes.' if not out else
                     f"Every node that runs o2cb runs the regions PegaProx picks; nothing changes on the nodes. "
                     f"{', '.join(out)} run(s) no o2cb: once its region LUNs are there, the retry timer brings it "
                     f"in, or Mount missing does.")
                    + _hung_text(d, probes, _mounted_now(readable) and len(d['regions']) <= PIN_CUT)))
    change_steps(p, p.ctx.get('region_change'))
    p.step('database', 'Keep the regions and the policy in the database'
           + (f", and end the unfinished change of job {p.ctx['takeover']}" if p.ctx.get('takeover') else ''))
    wake_step(p)


def _repair_gone(d, facts):
    """The region LUNs Repair regions removes for what the running nodes of `facts` show, as
    plan_change counts them: no map on a running node, or a failed region."""
    wwid_of = {r['uuid']: r['wwid'] for r in d['regions']}
    failed = set().union(*[f['failed'] for f in facts.values() if f and f['running']] or [set()])
    return {wwid_of[u] for u in _missing(d, {n: f for n, f in facts.items() if f}) | failed if u in wwid_of}


def _online_take_back(p, d, nodes, online, probes, storages, reaches, readable):
    """What an online repair may take back: where a dead or failed region leaves and the
    regions fall short of the target, a free LUN that carries a region this domain had, picked
    and checked as the offline repair does it (_offline_pick, no mkfs). Only with every node
    read, and only where the gone regions leave before anything is added (more than 3 stay
    with a mount, or nothing is mounted): no heartbeat LUN is added while a region is failed.
    None where it takes none."""
    gone = _repair_gone(d, readable)
    mounted = _mounted_now(readable)
    if not gone or len(readable) != len(nodes) or (mounted and len(d['regions']) - len(gone) < PIN_CUT):
        return None
    got = _offline_pick(p, d, nodes, online, probes, storages, reaches, gone, deep=True, mode='best',
                        mounted=mounted, fresh=False)
    return got if got['extra'] else None


def _take_back_plan(p, d, nodes, online, probes, storages, reaches, rp, take):
    """The part of an online repair plan that takes former heartbeat LUNs back: their checks
    (any that was not checked is now), the iSCSI targets they bring, the facts, the steps
    before the region steps and what the job keeps."""
    took = [w for w in rp['add'] if take and take['spare'].get(w) == 'former']
    if p.facts.get('regions') is not None:
        p.facts['regions']['take_back'] = took
    if not took:
        return
    former, evidence = {w: take['former'][w] for w in took}, dict(take['evidence'])
    todo = [w for w in took if w not in evidence]
    if todo:
        got, _pr = FL.lun_evidence(p.ctx['mgr'], p.cid, nodes, todo, storages, online, reaches, probes=probes)
        evidence.update(got)
    for w in took:
        p.add(_former_items(evidence[w]['items'], former[w]))
    have = sorted(d.get('targets') or [])
    found, odd = FL.lun_targets(probes, took)
    for o in odd:
        p.add(_item('target_unreadable', 'refusal', f"Which iSCSI target carries a LUN this job takes on {o} cannot "
                                                    f"be told.", node=o.split(' ')[0]))
    targets = sorted(set(have) | set(found))
    if len(targets) > ocfs2_state.TARGETS_MAX:
        p.add(_item('targets_too_many', 'refusal', f'The domain would log in {len(targets)} iSCSI target portals; '
                                                   f'domain.conf takes {ocfs2_state.TARGETS_MAX}.'))
    ch = p.ctx.get('region_change')
    if ch is not None:
        ch['targets'] = targets
        ch['labels'] = dict(read_labels(d, probes), **{w: former[w]['label'] for w in took})
    p.ctx.update(take_back=former, evidence={w: evidence[w] for w in took}, targets=targets)
    p.basis['evidence'] = {w: evidence[w]['fingerprint'] for w in sorted(took)}
    p.basis['targets'] = targets
    for w in took:
        p.add(_item('heartbeat_lun_former_region', 'info',
                    f"{w} carries {former[w]['label']}, the region {former[w]['uuid']} this domain had before: it "
                    f"becomes a heartbeat region of every node again as it is, nothing is formatted."))
        p.add(_shared_label(d, probes, w, former[w], leaving=rp['remove']))
    if targets != have:
        p.step('targets', 'Add the iSCSI targets of the LUNs it takes back to domain.conf, so the SAN unit logs them '
                          'in at boot')
    p.step('recheck', f"Check {', '.join(took)} again on every node of the domain, right before "
                      f"{'they become' if len(took) > 1 else 'it becomes'} a region")
    p.step('superblock', 'Read the region on each of them on every node' if len(took) > 1 else
                         f"Read the region on {took[0]} on every node")


def _gone_luns(d, probes, nodes):
    """The region LUNs of `d` an offline change leaves out: no map on a node that answered, or
    a map without an active path (an array that unmapped the LUN keeps the map on a node that
    ran it). o2cb could start neither."""
    gone = set()
    mine = {r['wwid'] for r in d['regions']}
    for n in nodes:
        f = facts_from_probe(d['name'], probes.get(n))
        if f is not None:
            gone |= {w for w in mine if w not in (f['maps'] or {})}
        mp = (probes.get(n) or {}).get('multipath') or {}
        if mp.get('state') == 'ok':
            gone |= {x['wwid'] for x in mp['devices'] if x.get('active_paths') == 0 and x['wwid'] in mine}
    return gone


def _hb_indexes(d, probes, count):
    """The `count` smallest N free for new <cluster>-hbN labels, None where too few are left.
    Taken is every such label an OCFS2 the nodes see carries, and the label of every region
    the domain has or had (known_regions): a region LUN that is gone, or one a repair removed
    or a release gave back, keeps its label and may be mapped again. Free again only once its
    LUN reads as something else."""
    taken = set()
    for p in probes.values():
        dv = (p or {}).get('ocfs2_devs') or {}
        for r in dv.get('rows') or ():
            n = ocfs2_state.label_number(d['name'], r.get('label'))
            if n is not None:
                taken.add(n)
    live = {r['uuid'] for r in d.get('regions') or ()}
    for k in d.get('known_regions') or ():
        if k.get('n') and (k['uuid'] in live or not _label_left(k, probes)):
            taken.add(k['n'])
    free = [k for k in range(1, REGIONS_MAX + 1) if k not in taken]
    return free[:count] if len(free) >= count else None


def _free_luns(p, d, nodes, probes, storages, reaches):
    """(former, fresh, foreign) of the LUNs no domain, storage or other cluster uses: former
    [(lun, {'uuid', 'label'})] carry a region this domain had before (taken back as it is, the
    checks of Add heartbeat LUN), fresh [lun] are empty ones of HB_SIZE_MIN to HB_PICK_MAX,
    smallest first (formatted). foreign: what foreign_luns read, for the deep checks. Nothing
    where the storages of another cluster could not be read: a LUN in use there looks free."""
    wwids = set()
    for pr in probes.values():
        if (pr or {}).get('readable') and (pr.get('blockdev') or {}).get('state') == 'ok':
            wwids.update(pr['blockdev']['maps'])
    mine = {lun['wwid'] for lun in d.get('luns') or ()}
    wwids -= mine
    if not wwids or storages is None:
        return [], [], None
    foreign = FL.foreign_luns(p.cid, sorted(wwids), reaches)
    if foreign[1] or foreign[2]:
        return [], [], None
    former, fresh = [], []
    for lun in ocfs2_eval.lun_candidates(nodes, probes, storages=storages, foreign=foreign[0]):
        w, size = lun['wwid'], lun.get('size_bytes')
        if w in mine or not isinstance(size, int) or size < HB_SIZE_MIN:
            continue
        f = former_region(d, probes, w)
        if f is not None:
            if not [i for i in _former_items(lun['refusals'], f) if i.get('severity') == 'refusal']:
                former.append((lun, f))
        elif lun['eligible'] and size <= HB_PICK_MAX:
            fresh.append(lun)
    fresh.sort(key=lambda x: (x['size_bytes'], x['wwid']))
    return former, fresh, foreign


def _offline_pick(p, d, nodes, online, probes, storages, reaches, gone, *, deep, mode=None, mounted=False,
                  fresh=True):
    """The regions an offline change writes. Nothing gone: picked as Rebalance picks them.
    A repair (gone): every region whose LUN is there stays, the gone ones leave, and LUNs no
    one uses fill up to the target: on each array a former region of this domain before an
    empty LUN that gets formatted, the smallest first; the arrays are picked as for any region
    first. The count rule holds for the regions that result, so two that stay are kept rather
    than cut to one. deep: the LUN checks of Add heartbeat LUN for each free LUN it takes; one
    that fails them is left out. mode, mounted and fresh for the online repair: it picks as
    Repair regions does with the domain running, and takes former regions only (no mkfs).

    {'rp', 'cands', 'arrays', 'spare' {wwid: 'former' | 'fresh'}, 'former' {wwid: {'uuid',
    'label'}}, 'evidence' {wwid: lun_evidence entry}, 'extra' (the free LUNs it picked among,
    as candidates() takes them)}; probes may be read anew, in p.ctx['probes']."""
    target = p.params['region_target'] or d.get('region_target') or ocfs2_state.REGION_TARGET_DEFAULT
    primary = p.params['primary_array'] if p.params['primary_array'] is not None else d.get('primary_array') or ''
    current = [w for w, _u in ocfs2_files.regions_of(d)]
    mode = mode or ('fill' if gone else 'best')

    def pick(chunks):
        # the free LUNs rank after the domain's own: a former region first, then the smallest
        extra = [dict(e, spare=k, rank=(2 if k == 'former' else 3) * 10 ** 7 + i) for k, chunk in chunks
                 for i, e in enumerate(chunk)]
        arrays, rd = _arrays_for(d, probes, nodes, extra=extra)
        cands = candidates(d, probes, nodes, d['threshold'], arrays=arrays, extra=extra, readable=rd)
        return region_plan(cands, current, target=target, primary=primary, mode=mode, leaving=gone,
                           mounted=mounted), cands, arrays, extra
    rp, cands, arrays, extra = pick([])
    out = {'rp': rp, 'cands': cands, 'arrays': arrays, 'spare': {}, 'former': {}, 'evidence': {}, 'extra': []}
    if not gone or rp['count'] >= target:
        return out
    if any(not (pr or {}).get('full') for pr in probes.values()):
        # a former region shows only in what mounted.ocfs2 reads, which the full probe has
        probes = FL._probe(p.ctx['mgr'], nodes, online, full=True)
        p.ctx['probes'] = probes
    storages = storages if storages is not None else p.ctx.get('storages')
    former, free, foreign = _free_luns(p, d, nodes, probes, storages, reaches)
    free = free if fresh else []
    known = {lun['wwid']: f for lun, f in former}
    evidence, dropped = {}, set()

    def entries(rows, kind):
        return [{'wwid': x['wwid'], 'uuid': known[x['wwid']]['uuid'] if kind == 'former' else None,
                 'role': 'heartbeat', 'origin': 'formatted', 'region_pref': 'auto'} for x in rows
                if x['wwid'] not in dropped]
    for _round in range(REGIONS_MAX):
        rp, cands, arrays, extra = pick([('former', entries([lun for lun, _f in former], 'former')),
                                         ('fresh', entries(free, 'fresh'))])
        kinds = {c['wwid']: c['spare'] for c in cands if c.get('spare')}
        took = [w for w in rp['add'] if w in kinds]
        if not deep or not took:
            break
        todo = [w for w in took if w not in evidence]
        if todo:
            got, _pr = FL.lun_evidence(p.ctx['mgr'], p.cid, nodes, todo, storages, online, reaches,
                                       probes=probes, foreign=foreign)
            evidence.update(got)
        bad = [w for w in took if [i for i in _former_items(evidence[w]['items'], known.get(w))
                                   if i.get('severity') == 'refusal']]
        if not bad:
            break
        dropped.update(bad)
    spare = {c['wwid']: c['spare'] for c in cands if c.get('spare')}
    return {'rp': rp, 'cands': cands, 'arrays': arrays, 'spare': spare,
            'former': {w: f for w, f in known.items() if w in spare},
            'evidence': {w: e for w, e in evidence.items() if w in rp['add']}, 'extra': extra}


def _two_way(spare, rp):
    """What the regions_two warning of an offline repair says of the way to a third region."""
    if any(w in spare for w in rp['add']):
        return ''
    return ('no LUN is free to take one in this job: map a LUN of 32 MiB or more to every node and plan again, and '
            'the job formats it as a heartbeat LUN; or Add heartbeat LUN once the domain is back, with a new LUN or '
            'the removed one once it is mapped again.')


def _offline_said(p, d, nodes, online, storages, reaches):
    """For a refusal that names Repair regions with Take the domain down for it: what that
    repair would keep, take back and format, and the regions it ends with, a single one or two
    said as such. '' where the nodes cannot tell. From the plan's own read where it is the
    full one (a repair with a dead or failed region reads that), else read anew."""
    try:
        probes = p.ctx.get('probes') or {}
        if set(probes) != set(nodes) or any(not (pr or {}).get('full') for pr in probes.values()):
            probes = FL._probe(p.ctx['mgr'], nodes, online, full=True)
        if any(not (pr or {}).get('readable') for pr in probes.values()):
            return ''
        gone = _gone_luns(d, probes, nodes)
        got = _offline_pick(p, d, nodes, online, probes, storages, reaches, gone, deep=False)
        rp, spare = got['rp'], got['spare']
    except Exception as e:
        log.warning(f"[OCFS2] what an offline repair of {d['name']} would leave cannot be told: {e}")
        return ''
    if not rp['chosen']:
        return ''
    keep = len([w for w, _u in ocfs2_files.regions_of(d) if w in rp['chosen']])
    own = [w for w in rp['add'] if w not in spare]
    back = [w for w in rp['add'] if spare.get(w) == 'former']
    fmt = [w for w in rp['add'] if spare.get(w) == 'fresh']
    text = (f" With the domain down, Repair regions keeps {keep} region(s) whose LUN is there"
            + (f", adds the datastore LUN(s) {', '.join(own)}" if own else '')
            + (f", takes back {', '.join(back)}, which carr{'ies' if len(back) == 1 else 'y'} a former region of "
               f"this domain (nothing is formatted)" if back else '')
            + (f", formats {', '.join(fmt)} as heartbeat LUN(s)" if fmt else '')
            + f" and ends with {rp['count']} region(s).")
    if rp['count'] == 1:
        text += (' That is a single region: a stall of that LUN past the dead time fences every node. Map a LUN of '
                 '32 MiB or more to every node first, and that repair formats it as a heartbeat LUN.')
    elif rp['count'] == 2:
        text += ' Two regions tolerate no failure either: add a heartbeat LUN once the domain is back.'
    return text


def _plan_offline(p, d, nodes, probes, online, readable, window=False, storages=None, reaches=FL.never_named):
    """No node runs o2cb, or none will (window: the job takes the domain down first and brings
    it up after): cluster.conf and domain.conf are written on every node for a region set of
    the LUNs every node has; without the window the retry timer or Mount brings the nodes
    back. A region LUN that is gone leaves, every other region stays, and free LUNs fill up
    to the target (_offline_pick): a former region is taken back as it is, an empty LUN is
    formatted with its WWID typed. True when it planned."""
    if len(readable) != len(nodes):
        p.add(_item('region_node_unreachable', 'refusal', 'Every node has to answer before its files are rewritten.'))
        return False
    gone = _gone_luns(d, probes, nodes)
    current = [w for w, _u in ocfs2_files.regions_of(d)]
    got = _offline_pick(p, d, nodes, online, probes, storages, reaches, gone, deep=True)
    rp, cands, arrays, spare, former, evidence = (got[k] for k in ('rp', 'cands', 'arrays', 'spare', 'former',
                                                                   'evidence'))
    probes = p.ctx.get('probes') or probes
    if not rp['chosen']:
        p.add(_item('regions_none', 'refusal', 'No LUN of the domain is there on every node to carry a region.'))
        return False
    acked = p.params['placement_ack'] or (rp['ack_key'] and d.get('placement_ack') == rp['ack_key'])
    if rp['verdict'] == 'half_on' and not acked and len(rp['halves']) == 2:
        p.add(_item('placement_needs_ack', 'refusal', f"{halves_words(rp['halves'], True)} would each carry half of "
                                                      f"the regions, and the outage of either one fences every node: "
                                                      f"acknowledge that."))
    elif rp['verdict'] == 'half_on' and not acked:
        p.add(_item('placement_needs_ack', 'refusal', f"{array_words(rp['half_on'], True)} would carry half or more of the regions: "
                                                      f"acknowledge it as the primary array."))
    _placement_items(p, rp, acked, _two_way(spare, rp) if gone else '')
    _odd_item(p, rp)
    by = {c['wwid']: c for c in cands}
    _fast_items(p, d, rp, per_array([w for w in current if w in by and w not in gone], by), len(current), repair=True)
    uuid_of = {r['wwid']: r['uuid'] for r in d['regions']}
    drop = [uuid_of[w] for w in current if w not in rp['chosen']]
    back = [w for w in rp['add'] if spare.get(w) == 'former']
    fmt = [w for w in rp['add'] if spare.get(w) == 'fresh']
    index = _hb_indexes(d, probes, len(fmt)) if fmt else []
    if index is None:
        p.add(_item('regions_cap', 'refusal', f"Every label {d['name']}-hb1 to -hb{REGIONS_MAX} is taken."))
        index = []
    for w in back + fmt:
        p.add(_former_items(evidence[w]['items'], former.get(w)) if w in evidence else [])
    adds = [_entry_for(by[w]) for w in rp['add']]
    targets = sorted(d.get('targets') or [])
    if back or fmt:
        found, odd = FL.lun_targets(probes, back + fmt)
        for o in odd:
            p.add(_item('target_unreadable', 'refusal', f"Which iSCSI target carries a LUN this job takes on {o} cannot "
                                                        f"be told.", node=o.split(' ')[0]))
        targets = sorted(set(targets) | set(found))
        if len(targets) > ocfs2_state.TARGETS_MAX:
            p.add(_item('targets_too_many', 'refusal', f'The domain would log in {len(targets)} iSCSI target portals; '
                                                       f'domain.conf takes {ocfs2_state.TARGETS_MAX}.'))
    FL.scripts_refusals(p, probes, nodes, 'rewriting the regions')
    # o2cb numbers the regions from 0 again when it starts, and a failed bit below the count is
    # cleared once its region writes; one above stays while the module is loaded
    walks = {}
    for n in nodes:
        f = facts_from_probe(d['name'], probes.get(n))
        w = walk_numbers(f, [('remove', list(f['nums'])), ('add', rp['count'])]) if f else None
        if w is not None and (w['before'] or w['after']):
            walks[n] = w
    _bit_items(p, walks, rp['count'], [], renumber=True)
    p.facts['regions'] = region_facts(rp, sorted(d['regions'], key=lambda r: r['position']),
                                      [dict(by[w]) for w in rp['chosen']], cands, arrays, acked=acked,
                                      outcome='offline',
                                      bits_before=max([len(b['before']) for b in walks.values()] or [0]),
                                      bits_after=max([len(b['after']) for b in walks.values()] or [0]))
    p.facts['regions'].update(take_back=back, formats=fmt)
    p.ctx['offline'] = {'drop': drop, 'add': adds, 'nodes': nodes, 'targets': targets,
                        'take_back': {w: former[w] for w in back},
                        'format': [{'wwid': w, 'index': k, 'size': evidence[w]['size_bytes']}
                                   for w, k in zip(fmt, index)],
                        'labels': dict(read_labels(d, probes), **{w: former[w]['label'] for w in back},
                                       **{w: f"{d['name']}-hb{k}" for w, k in zip(fmt, index)})}
    p.ctx['evidence'] = evidence
    # MK Dec 2026 - the placement the admin acknowledged here is kept as the online way keeps it
    # (_policy reads it from the region plan)
    p.ctx['region_plan'] = rp
    p.basis['offline'] = [drop, [e['wwid'] for e in adds], {n: _shape(f) for n, f in sorted(readable.items())},
                          targets, {w: former[w] for w in back}, list(zip(fmt, index))]
    p.basis['evidence'] = {w: e['fingerprint'] for w, e in sorted(evidence.items())}
    p.type_text = [w[-FL.TYPE_LAST:] for w in fmt]
    for w in back:
        p.add(_item('heartbeat_lun_former_region', 'info',
                    f"{w} carries {former[w]['label']}, the region {former[w]['uuid']} this domain had before: it "
                    f"becomes a heartbeat region of every node again as it is, nothing is formatted."))
        p.add(_shared_label(d, probes, w, former[w], leaving=rp['remove']))
    for w, k in zip(fmt, index):
        p.add(_item('heartbeat_lun_planned', 'info',
                    f"{w} is formatted as {d['name']}-hb{k} and becomes a heartbeat region of every node. A thick "
                    f"LUN or a pool that is not overcommitted: a region fails when its pool runs full."))
    p.add(_item('regions_offline', 'info',
                'The domain goes down on every node, the region list is rewritten on every node, and the job '
                'brings the domain back.' if window else
                'No node runs o2cb: the region list is rewritten on every node; Mount or the retry timer brings the '
                'nodes back.'))
    # the LUNs it takes are checked and formatted while the domain still runs: a LUN that
    # reads otherwise stops the job before anything goes down
    first = []
    if back or fmt:
        first.append(('recheck', f"Check {', '.join(back + fmt)} again on every node of the domain, right before "
                                 f"{'they become' if len(back + fmt) > 1 else 'it becomes'} a region"))
    for w, k in zip(fmt, index):
        first.append(('mkfs_heartbeat', f"Format {w} as the heartbeat LUN {d['name']}-hb{k}"))
    if back or fmt:
        first.append(('superblock', 'Read the region on each of them on every node' if len(back + fmt) > 1 else
                                    f"Read the region on {(back + fmt)[0]} on every node"))
    p.steps[0:0] = [{'id': s, 'text': t} for s, t in first]
    p.step('regions-offline', 'Write cluster.conf and domain.conf of the new regions on every node'
           + (', with the iSCSI targets of the LUNs it takes' if targets != sorted(d.get('targets') or []) else ''))
    p.step('database', 'Keep the regions in the database')
    return True


def _end_partial(run, step, message, action, what, left):
    text = left_text(left)
    run.log(step, 'failed', message)
    run.log('result', 'failed', text)
    FL._audit(run, action, f'{what} failed at {step}: {nodejobs.short(message, 200)}. {text}')
    run.finish('partial', nodejobs.short(f'{message}. {text}', ocfs2_state.MESSAGE_MAX))


def _job(run, plan, action, what, body):
    """The frame of the jobs of this module: the logins, the trail, the end."""
    mgr = plan.ctx['mgr']
    trail = FL._Trail(run)
    left, shells, step = [], {}, ['login']
    try:
        ch = plan.ctx.get('region_change') or {}
        nodes = (ch.get('running', []) + ch.get('down', [])) if ch else list(plan.ctx.get('nodes') or [])
        if plan.ctx.get('offline'):
            nodes = plan.ctx['offline']['nodes']
        shells = FL._open(run, mgr, sorted(set(nodes) | set(plan.ctx.get('login_too') or ()))) if nodes else {}
        done = body(shells, trail, left, step)
        step[0] = 'wake'
        _wake(run, plan, shells)
        # a body that took the domain down says what did not come back up
        done, short = done if isinstance(done, tuple) else (done, None)
        if trail.notes:
            done = '; '.join([done] + trail.notes)
        FL._audit(run, action, f'{what}: {done}' + (f'; not back yet: {nodejobs.short(short, 300)}' if short else ''))
        if short:
            run.finish('partial', nodejobs.short(f'{done}; not back yet: {short}', ocfs2_state.MESSAGE_MAX))
            return
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError, ocfs2_steps.StepError) as e:
        where, msg = getattr(e, 'step', step[0]), getattr(e, 'message', str(e))
        if trail.undo:
            rolled = trail.roll_back()
            trail.undo = []
            trail.settled = 'rolled back' if rolled else 'rollback incomplete'
        if left:
            _end_partial(run, where, msg, action, what, left)
        else:
            FL._end(run, trail, where, msg, action, what)
    except Exception as e:
        log.error(f"[OCFS2] {run.kind} {run.id} broke off at {step[0]}: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, trail, step[0], f'{type(e).__name__} - see the PegaProx log', action, what)
    finally:
        nodejobs.close_all(shells)


def _policy(plan):
    """The policy fields of set_region_policy a job keeps; None leaves one as it is."""
    pol = plan.ctx.get('policy') or {}
    rp = plan.ctx.get('region_plan') or {}
    ack = rp.get('ack_key') if plan.params.get('placement_ack') and rp.get('verdict') == 'half_on' else None
    return {'region_target': pol.get('region_target') or None, 'primary_array': pol.get('primary_array'),
            'placement_ack': ack or None}


def _save_policy(run, d, plan):
    fields = _policy(plan)
    if any(v is not None for v in fields.values()):
        ocfs2_state.set_region_policy(d['name'], run.cluster_id, **fields)


def run_heartbeat_add(run, plan):
    d = plan.ctx['domain']
    wwid, index = plan.facts['wwid'], plan.ctx['hb_index']
    plan.ctx['login_too'] = plan.ctx['nodes']

    former = plan.ctx.get('former')

    def body(shells, trail, left, step):
        nodes = plan.ctx['nodes']
        step[0] = 'recheck'
        run.check(step[0])
        FL._recheck(run, plan, plan.ctx['mgr'], nodes, wwid, keep=lambda items: _former_items(items, former))
        if former:
            uuid = former['uuid']
        else:
            step[0] = 'mkfs_heartbeat'
            run.check(step[0])
            FL._confirm(step[0], f'OCFS2 mkfs of heartbeat LUN {wwid}')
            on = plan.ctx.get('mkfs_node') or nodes[0]
            r = FL._mkfs_on(shells, on, ocfs2_steps.mkfs_heartbeat(wwid, d['name'], index, plan.facts['size_bytes']))
            if r.get('formatted') is True:
                trail.formatted.append(wwid)
            elif r.get('formatted') is None:
                trail.maybe.append(wwid)
            if not r.get('ok'):
                raise nodejobs.StepFailed(step[0], f"{on}: {r.get('error') or 'mkfs failed'}")
            uuid = r['sb']['uuid']
            run.log(step[0], 'ok', f"{wwid} formatted as {plan.facts['label']} on {on}")
        step[0] = 'superblock'
        sbs = FL._on(shells, nodes, ocfs2_steps.superblock(wwid))
        bad = sorted(n for n, x in sbs.items() if not x.get('ok') or (x.get('fs') or {}).get('uuid') != uuid)
        if bad:
            raise nodejobs.StepFailed(step[0], f"The {'region' if former else 'new heartbeat LUN'} reads otherwise on "
                                               f"{', '.join(bad)}")
        run.log(step[0], 'ok', f"{', '.join(sorted(sbs))} read{'s' if len(sbs) == 1 else ''} the region {uuid} on "
                               f"{wwid}")
        ch = dict(plan.ctx['region_change'])
        ch['add'] = [dict(e, uuid=uuid) if e['wwid'] == wwid else e for e in ch['add']]
        ch['labels'] = dict(plan.ctx.get('labels') or {}, **{wwid: plan.facts['label']})
        ch['formatted'] = [] if former else [wwid]
        step[0] = 'regions'
        after = apply_change(run, trail, shells, d, ch, left)
        if plan.ctx['targets'] != sorted(d.get('targets') or []):
            ocfs2_state.update_domain(d['name'], run.cluster_id, targets=plan.ctx['targets'])
        _save_policy(run, d, plan)
        run.log('database', 'ok', f"{len(after['regions'])} region(s) kept")
        return f"heartbeat LUN {wwid} ({plan.facts['label']}, region {uuid}) added; {len(after['regions'])} regions"
    _job(run, plan, 'ocfs2.heartbeat.add', f"OCFS2 domain {d['name']}: heartbeat LUN {wwid}", body)


def run_heartbeat_release(run, plan):
    d = plan.ctx['domain']
    wwids = plan.params['wwids']

    def body(shells, trail, left, step):
        step[0] = 'regions'
        after = apply_change(run, trail, shells, d, plan.ctx['region_change'], left)
        step[0] = 'database'
        run.check(step[0])
        # the placement the release leaves was acknowledged with it
        _save_policy(run, d, plan)
        run.log(step[0], 'ok', f"{', '.join(wwids)} forgotten; {len(after['regions'])} region(s) kept")
        return f"heartbeat LUN(s) {', '.join(wwids)} released; {len(after['regions'])} regions, each LUN keeps " \
               f"its filesystem"
    _job(run, plan, 'ocfs2.heartbeat.release', f"OCFS2 domain {d['name']}: release of {', '.join(wwids)}", body)


def run_regions_apply(run, plan):
    d = plan.ctx['domain']

    def body(shells, trail, left, step):
        if plan.ctx.get('adopt'):
            step[0] = 'database'
            run.check(step[0])
            a = plan.ctx['adopt']
            ocfs2_state.adopt_domain(d['name'], run.cluster_id, nodes=a['nodes'], regions=a['regions'])
            run.log(step[0], 'ok', f"Took {len(a['nodes'])} node(s) and {len(a['regions'])} region(s) as the nodes "
                                   f"run them")
            return f"the nodes' state taken: {len(a['regions'])} regions"
        if plan.ctx.get('offline'):
            return _run_offline(run, plan, shells, d, step, trail)
        ch = plan.ctx.get('region_change')
        after = d
        if ch:
            back = plan.ctx.get('take_back') or {}
            if back:
                # a former heartbeat LUN is checked and read on every node before anything moves
                ch = dict(ch, add=_taken(run, plan, shells, d, step, trail, ch['running'] + ch['down'], back, [],
                                         ch['add']))
            step[0] = 'regions'
            after = apply_change(run, trail, shells, d, ch, left, takeover=plan.ctx.get('takeover'))
            if back and plan.ctx.get('targets') not in (None, sorted(d.get('targets') or [])):
                ocfs2_state.update_domain(d['name'], run.cluster_id, targets=plan.ctx['targets'])
        step[0] = 'database'
        run.check(step[0])
        if plan.ctx.get('takeover') and not ch:
            # every node runs the rows' regions already: the change that stopped half way is over
            ocfs2_state.clear_pending(d['name'], run.cluster_id, plan.ctx['takeover'])
            run.log(step[0], 'ok', f"The unfinished region change of job {plan.ctx['takeover']} is ended")
        _save_policy(run, d, plan)
        run.log(step[0], 'ok', f"{len(after['regions'])} region(s) and the policy kept")
        return f"{len(after['regions'])} regions" + ('' if ch else ', nothing changed on the nodes')
    _job(run, plan, 'ocfs2.regions.apply', f"OCFS2 domain {d['name']}: heartbeat regions", body)


def _take_luns(run, plan, shells, d, step, trail):
    """The free LUNs an offline repair takes, while the domain still runs (_taken)."""
    off = plan.ctx['offline']
    return _taken(run, plan, shells, d, step, trail, off['nodes'], off.get('take_back') or {}, off.get('format') or [],
                  off['add'])


def _taken(run, plan, shells, d, step, trail, nodes, back, fmt, adds):
    """The free LUNs a repair takes, before any region moves: each checked again as the plan
    saw it, an empty one formatted, then the region on each read on every node. `adds`, the
    add entries of the plan, each with the UUID of its region."""
    if not back and not fmt:
        return list(adds)
    mgr = plan.ctx['mgr']
    step[0] = 'recheck'
    for w in list(back) + [f['wwid'] for f in fmt]:
        run.check(step[0])
        FL._recheck(run, plan, mgr, nodes, w, keep=lambda items, f=back.get(w): _former_items(items, f))
    uuid = {w: f['uuid'] for w, f in back.items()}
    for f in fmt:
        step[0] = 'mkfs_heartbeat'
        run.check(step[0])
        FL._confirm(step[0], f"OCFS2 mkfs of heartbeat LUN {f['wwid']}")
        r = FL._mkfs_on(shells, nodes[0], ocfs2_steps.mkfs_heartbeat(f['wwid'], d['name'], f['index'], f['size']))
        if r.get('formatted') is True:
            trail.formatted.append(f['wwid'])
        elif r.get('formatted') is None:
            trail.maybe.append(f['wwid'])
        if not r.get('ok'):
            raise nodejobs.StepFailed(step[0], f"{nodes[0]}: {r.get('error') or 'mkfs failed'}")
        uuid[f['wwid']] = r['sb']['uuid']
        run.log(step[0], 'ok', f"{f['wwid']} formatted as {d['name']}-hb{f['index']}")
    step[0] = 'superblock'
    for w, u in uuid.items():
        run.check(step[0])
        sbs = FL._on(shells, nodes, ocfs2_steps.superblock(w))
        bad = sorted(n for n, x in sbs.items() if not x.get('ok') or (x.get('fs') or {}).get('uuid') != u)
        if bad:
            raise nodejobs.StepFailed(step[0], f"The region on {w} reads otherwise on {', '.join(bad)}")
        run.log(step[0], 'ok', f"{', '.join(sorted(sbs))} read{'s' if len(sbs) == 1 else ''} the region {u} on {w}")
    return [dict(e, uuid=uuid[e['wwid']]) if e['wwid'] in uuid else e for e in adds]


def _run_offline(run, plan, shells, d, step, trail):
    from pegaprox.core import ocfs2_window as W
    off, w = plan.ctx['offline'], plan.ctx.get('window')
    adds = _take_luns(run, plan, shells, d, step, trail)
    nxt = with_regions(without_regions(d, off['drop']), adds)
    have = sorted(d.get('targets') or [])
    targets = off.get('targets') or have
    stopped = []
    if w:
        step[0] = 'down'
        stopped = W.down(run, trail, shells, d, w)
    step[0] = 'regions-offline'
    run.check(step[0])
    res = FL._on(shells, off['nodes'], ocfs2_steps.verify(d['name']))
    up = sorted(n for n, r in res.items() if not r.get('ok') or r.get('online'))
    if up:
        raise nodejobs.StepFailed(step[0], f"o2cb runs or cannot be read on {', '.join(up)}: nothing was written")
    pair = (ocfs2_files.CLUSTER_CONF, ocfs2_files.DOMAIN_CONF)
    files = ocfs2_files.domain_files(nxt, targets, ha_maintenance=d.get('ha_maintenance', True),
                                     held=d.get('held') or [], fmt=2)
    old = ocfs2_files.domain_files(d, have, ha_maintenance=d.get('ha_maintenance', True),
                                   held=d.get('held') or [], fmt=2)
    # on every node, one whose answer got lost too: the window's o2cb start comes after this
    # undo, and o2hb fences on nodes that start with different region sets
    trail.add('cluster.conf and domain.conf of the old regions back on every node',
              FL._undo_install(run, shells, off['nodes'], 'old regions', files={k: old[k] for k in pair}))
    got = FL._install(run, step[0], shells, off['nodes'], files={k: files[k] for k in pair})
    FL._require(run, step[0], got, 'cluster.conf and domain.conf of the new regions')
    step[0] = 'database'
    run.check(step[0])
    ocfs2_state.rewrite_regions(d['name'], run.cluster_id, drop=off['drop'], add=adds,
                                expect_generation=ocfs2_files.generation(nxt),
                                targets=targets if targets != have else None, labels=off.get('labels'),
                                formatted=[f['wwid'] for f in off.get('format') or ()],
                                **_policy(plan))
    run.log(step[0], 'ok', f"{len(nxt['regions'])} region(s) and the policy kept")
    # kept: the nodes keep the new regions, nothing is taken back
    trail.undo = []
    took = [e['wwid'] for e in adds if e['wwid'] in (off.get('take_back') or {})]
    made = [f['wwid'] for f in off.get('format') or ()]
    done = (f"{len(nxt['regions'])} regions written to every node while o2cb is stopped"
            + (f", {', '.join(took)} taken back" if took else '') + (f", {', '.join(made)} formatted" if made else ''))
    if not w:
        trail.settled = 'the regions are changed'
        return done
    trail.settled = 'the regions are changed; the domain may not be back on every node'
    step[0] = 'up'
    left = W.up(run, shells, nxt, w, stopped)
    return done + ', the domain up again', '; '.join(left) or None


PLANS = {'heartbeat-add': _plan_heartbeat_add, 'heartbeat-release': _plan_heartbeat_release,
         'regions-apply': _plan_regions_apply}
RUNNERS = {'heartbeat-add': run_heartbeat_add, 'heartbeat-release': run_heartbeat_release,
           'regions-apply': run_regions_apply}
PARAMS = {'heartbeat-add': params_add, 'heartbeat-release': params_release, 'regions-apply': params_apply}
# a node that runs or keeps another region set than the database cannot take part in any change
BLOCKERS = frozenset(('heartbeat_region_set_differs', 'heartbeat_conf_stale', 'heartbeat_region_wrong_lun',
                      'heartbeat_lun_missing', 'heartbeat_lun_paths_failed', 'region_conf_stale'))


# ---------------------------------------------------------------------------
# what domain create and the datastore flows ask of the regions
# ---------------------------------------------------------------------------

def plan_domain_create(p, nodes, probes, threshold, data, hb, labels):
    """The regions of a new domain among its first datastore LUN and the heartbeat LUNs, all
    of them formatted by the job: items, facts['regions'], facts['suggested_hb']. Returns the
    region LUNs in the order o2cb learns them, [] when none can carry one."""
    params = p.params
    readable = {n: probes[n] for n in nodes if (probes.get(n) or {}).get('readable')}
    arrays = lun_arrays(readable, [data] + list(hb), labels)
    extra = [{'wwid': data, 'uuid': None, 'role': 'datastore', 'region_pref': 'auto', 'storeid': params['storeid']}]
    extra += [{'wwid': w, 'uuid': None, 'role': 'heartbeat', 'origin': 'formatted'} for w in hb]
    cands = candidates(None, probes, nodes, threshold, arrays=arrays, extra=extra, readable=readable)
    target = params.get('region_target') or ocfs2_state.REGION_TARGET_DEFAULT
    primary = params.get('primary_array') or ''
    rp = region_plan(cands, [], target=target, primary=primary, mode='best', mounted=False)
    able = sum(1 for c in cands if c['role'] == 'heartbeat' or c['eligible'])
    by = {c['wwid']: c for c in cands}
    if not rp['chosen']:
        p.add(_item('regions_none', 'refusal', f"No LUN can carry a heartbeat region: {data} - "
                    + ', '.join(WHY_TEXT[x] for x in by[data]['why']) + '. Add a heartbeat LUN every node sees.'))
    elif rp['count'] < PIN_CUT and not params.get('single_region_ack'):
        p.add(_item('regions_too_few', 'refusal',
                    f'{able} LUN(s) can carry a heartbeat region; a domain starts with 3, so that one stalled LUN does '
                    f'not fence every node. Add {PIN_CUT - able} small heartbeat LUN(s), or confirm the single region '
                    f'(single_region_ack).'))
    acked = params.get('placement_ack') or False
    if rp['verdict'] == 'half_on' and not acked and len(rp['halves']) == 2:
        p.add(_item('placement_needs_ack', 'refusal',
                    f"{halves_words(rp['halves'], True)} would each carry half of the regions, and the outage of either "
                    f"one fences every node: acknowledge that, or add a heartbeat LUN on a third array or site."))
    elif rp['verdict'] == 'half_on' and not acked:
        p.add(_item('placement_needs_ack', 'refusal',
                    f"{array_words(rp['half_on'], True)} would carry half or more of the regions: acknowledge it as the primary array, "
                    f"or add a heartbeat LUN on a third array or site."))
    _placement_items(p, rp, acked)
    _odd_item(p, rp)
    for c in cands:
        if c['role'] == 'heartbeat' and not c['eligible']:
            p.add(_item('region_not_fit', 'refusal', f"{c['wwid']} cannot carry a region: "
                                                     + ', '.join(WHY_TEXT[x] for x in c['why']) + '.'))
    if not _switch_on():
        p.add(_item('regions_fixed_while_off', 'info', 'Online heartbeat changes are off: the regions stay as created '
                                                       'until they are switched on.'))
    p.facts['regions'] = region_facts(rp, [], [dict(by[w]) for w in rp['chosen']], cands, arrays, primary=primary,
                                      acked=acked, outcome='added' if rp['chosen'] else 'none')
    p.facts['suggested_hb'] = max(0, min(target, 1 + 5) - able)
    p.basis['regions'] = {'chosen': rp['chosen'], 'arrays': {w: [a['key'], a['source']] for w, a in sorted(arrays.items())}}
    p.ctx['region_plan'] = rp
    return rp['chosen'], rp


def create_entries(rp, data, uuids, arrays):
    """The region entries insert_domain takes, in o2cb's order; uuids {wwid: uuid} of the
    job's mkfs."""
    out = []
    for w in rp['chosen']:
        a = arrays.get(w) or {}
        role = 'datastore' if w == data else 'heartbeat'
        e = {'wwid': w, 'uuid': uuids[w], 'role': role}
        if role == 'heartbeat':
            e.update(origin='formatted', array_key=a.get('key', ''),
                     array_source=a.get('source', 'unknown') if a.get('key') else 'unknown')
        out.append(e)
    return out


def plan_datastore_add(p, d, nodes, probes, online, wwid):
    """The regions a new datastore brings (datastore create and import only add, they never
    swap a region): planned on a side plan, so that what keeps the regions as they are is a
    warning and never a reason to refuse the datastore."""
    side = FL.Plan(p.op, p.cid, p.params)
    side.ctx.update(bundle=p.ctx.get('bundle'), mgr=p.ctx.get('mgr'))
    extra = [{'wwid': wwid, 'uuid': None, 'role': 'datastore', 'region_pref': p.params.get('region_pref') or 'auto',
              'storeid': p.params['storeid']}]
    labels = {wwid: p.params['array']} if p.params.get('array') else {}
    rp = plan_change(side, d, nodes, probes, online, mode='fill', extra=extra, extra_labels=labels,
                     ack=p.params.get('placement_ack', False), mounted_after=True, outcome='added')
    ch = side.ctx.get('region_change')
    if ch:
        ch['remove'], ch['dead'], ch['align'] = [], [], {}
    why = [i for i in side.items if i['severity'] == 'refusal']
    p.facts['regions'] = side.facts.get('regions')
    if rp is None or why or not ch or not ch['add']:
        if why:
            code = ('regions_wait_for_ack' if any(i['code'] == 'placement_needs_ack' for i in why) else
                    'regions_wait_for_switch' if any(i['code'] == 'switched_off_regions' for i in why) else
                    'regions_not_changed')
            p.add(_item(code, 'warning', 'The heartbeat regions stay as they are: '
                        + ' '.join(i['message'] for i in why[:3]) + ' The datastore is set up all the same.'))
            if p.facts.get('regions'):
                p.facts['regions']['outcome'] = 'waiting_ack' if code == 'regions_wait_for_ack' else \
                    'waiting_switch' if code == 'regions_wait_for_switch' else 'none'
        # why a new LUN stays out: it would split the regions evenly over two arrays
        p.add([i for i in side.items if i['code'] == 'regions_odd_for_two_arrays'])
        p.ctx['region_change'] = None
        p.basis['regions'] = {'skipped': sorted({i['code'] for i in why})}
        return
    p.add([i for i in side.items if i['severity'] != 'refusal'])
    p.ctx.update(region_change=ch, region_plan=rp, region_arrays=side.ctx.get('region_arrays'))
    p.basis['regions'] = side.basis.get('regions')


def run_datastore_add(run, plan, shells, d_after):
    """The region change of a datastore that is in the database now; '' when it went through
    or none was planned, else what failed - the datastore stays usable either way."""
    ch = plan.ctx.get('region_change')
    if not ch:
        return ''
    uuid_of = {lun['wwid']: lun['uuid'] for lun in d_after['luns']}
    ch = dict(ch, add=[dict(e, uuid=e.get('uuid') or uuid_of.get(e['wwid'])) for e in ch['add']])
    trail, left = FL._Trail(run), []
    try:
        apply_change(run, trail, {n: s for n, s in shells.items() if n in ch['running'] + ch['down']}, d_after,
                     ch, left)
        _save_policy(run, d_after, plan)
        return ''
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        run.log(getattr(e, 'step', 'regions'), 'failed', getattr(e, 'message', str(e)))
        if trail.undo:
            trail.roll_back()
        text = left_text(left)
        return f"its heartbeat region change failed: {getattr(e, 'message', str(e))}" + (f' {text}' if text else '')
    except Exception as e:
        # the datastore is kept by now: whatever broke off here ends with the region change alone
        log.error(f"[OCFS2] region change of job {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        run.log('regions', 'failed', f'{type(e).__name__} - see the PegaProx log')
        if trail.undo:
            trail.roll_back()
        text = left_text(left)
        return f"its heartbeat region change broke off ({type(e).__name__})" + (f' {text}' if text else '')


def plan_datastore_delete(p, d, nodes, probes, online, ds, mounted):
    """The region of a datastore that goes: none, removed (no other LUN takes its place), moved
    (another one does first), kept (it stays a heartbeat LUN). facts['region_outcome']."""
    lun = next((x for x in d['luns'] if x['wwid'] == ds['wwid']), None)
    p.ctx['keep_region'] = False
    if lun is None or lun['position'] is None:
        p.facts['region_outcome'] = 'none'
        return
    if p.params.get('keep_as_heartbeat'):
        p.ctx['keep_region'] = True
        p.facts['region_outcome'] = 'kept'
        p.add(_item('lun_stays_heartbeat', 'warning',
                    f"{ds['wwid']} stays a heartbeat region of the domain: it stays presented to every node and keeps "
                    f"its files. Do not unmap or reuse it; release it later."))
        return
    if len(d['regions']) == 1:
        p.add(_item('last_region', 'refusal', f"{ds['wwid']} carries the only heartbeat region of the domain: keep it "
                                              f"as a heartbeat LUN, or add another one first."))
        p.facts['region_outcome'] = 'none'
        return
    facts = {n: facts_from_probe(d['name'], probes.get(n)) for n in nodes}
    left_mounted = any(f and (f['mounts'] or 0) - (1 if n in mounted else 0) > 0 for n, f in facts.items())
    rp = plan_change(p, d, nodes, probes, online, mode='fill', leaving=[ds['wwid']],
                     ack=p.params.get('placement_ack', False), mounted_after=left_mounted, outcome='moved')
    if rp is None:
        return
    p.facts['region_outcome'] = 'moved' if rp['add'] else 'removed'
    if p.facts.get('regions'):
        p.facts['regions']['outcome'] = p.facts['region_outcome']


def run_datastore_delete(run, plan, shells, trail):
    """The region change of a datastore delete, between its files and its storage: what fails
    here is taken back with the rest of the job."""
    ch = plan.ctx.get('region_change')
    if not ch:
        return []
    left = []
    apply_change(run, trail, {n: s for n, s in shells.items() if n in ch['running'] + ch['down']},
                 plan.ctx['domain'], ch, left)
    return left


def stale_conf(d, probe):
    """For the mount of a datastore: 'rewrite' where o2cb is stopped and cluster.conf names
    other regions than the database, 'refuse' where it runs with them, None otherwise."""
    f = facts_from_probe(d['name'], probe)
    if f is None:
        return None
    want = set(_uuids(d))
    if f['running']:
        return 'refuse' if set(f['configfs']) != want else None
    return 'rewrite' if f['conf'] is not None and set(f['conf']) != want else None


# ---------------------------------------------------------------------------
# the status
# ---------------------------------------------------------------------------

TITLES = {
    'heartbeat_region_set_differs': 'a node runs other heartbeat regions than PegaProx has',
    'heartbeat_conf_stale': 'cluster.conf of a node names other heartbeat regions',
    'cluster_conf_order': 'cluster.conf of a node lists the regions in another order',
    'heartbeat_region_wrong_lun': 'a heartbeat region runs on another device than its LUN',
    'heartbeat_lun_missing': 'a heartbeat region LUN is no multipath map on a node',
    'heartbeat_lun_paths_failed': 'a heartbeat region LUN has no active path',
    'heartbeat_lun_degraded': 'a heartbeat region LUN runs on fewer than two paths or misses a portal',
    'heartbeat_lun_not_in_pve_allowlist': "a heartbeat region LUN is not on Proxmox VE's multipath list",
    'heartbeat_regions_few': 'the domain has few heartbeat regions',
    'placement_half_on_one_array': 'one array carries half or more of the heartbeat regions',
    'region_conf_stale': 'domain.conf of a node names other heartbeat region LUNs',
    'heartbeat_conf_wide': 'domain.conf still names two region sets',
    'heartbeat_region_numbers_differ': 'a heartbeat region runs under different o2hb numbers on the nodes',
}
INFO_TITLES = {
    'heartbeat_regions_not_as_planned': 'the heartbeat regions differ from what PegaProx would pick',
    'placement_one_array': 'every heartbeat region sits on one array',
    'heartbeat_lun_kept': 'a former datastore LUN stays a heartbeat LUN',
    'arrays_label_conflict': 'two array names for what looks like one array',
}


def _between(look):
    """(lo, hi): a node whose set lies between them is explained by the region change the
    domain's pending job carries out right now; None without one. The rows may already hold
    either side of the step, so what neither adds nor removes is the floor."""
    pend = look.domain.get('pending') or {}
    if pend.get('kind') != 'regions' or not pend.get('job_running'):
        return None
    want = {r['uuid'] for r in look.domain['regions']}
    adds, removes = {x['uuid'] for x in pend.get('adds') or ()}, {x['uuid'] for x in pend.get('removes') or ()}
    core = want - adds - removes
    return core, core | adds | removes


def _sev(between, have, sev):
    return 'info' if between and between[0] <= have <= between[1] else sev


def items(look):
    """(items, unknown, view, carry) of the regions of a managed domain."""
    dom = look.domain
    if not dom.get('managed') or not dom.get('regions'):
        return [], [], None, None
    name = dom['cluster_name']
    regions = sorted(dom['regions'], key=lambda r: r['position'])
    want = [r['uuid'] for r in regions]
    wset = set(want)
    wwid_of = {r['uuid']: r['wwid'] for r in regions}
    between = _between(look)
    out, unknown, nodes_view, tols, nums_of = [], [], {}, [], {}
    for n, p in sorted(look.readable.items()):
        f = facts_from_probe(name, p)
        if f is None:
            unknown.append({'node': n, 'what': 'heartbeat regions', 'why': 'configfs, cluster.conf or the maps'})
            continue
        hb = p.get('o2hb') or {}
        hbr = hb.get('regions') or {} if hb.get('state') == 'ok' else {}
        quorum = set(hb.get('quorum_regions') or ()) if hb.get('state') == 'ok' else set()
        if f['running']:
            have = set(f['configfs'])
            if have != wset:
                miss, more = sorted(wset - have), sorted(have - wset)
                out.append(ocfs2_eval.item(
                    'heartbeat_region_set_differs', _sev(between, have, 'critical'),
                    f"{n} runs other heartbeat regions than PegaProx has (missing {', '.join(miss) or 'none'}, extra "
                    f"{', '.join(more) or 'none'}): it cannot mount until that is repaired.", node=n,
                    missing=miss, extra=more))
            by_dm = {dm: w for w, dm in (f['maps'] or {}).items()}
            for u, dev in sorted(f['devs'].items()):
                if u in wwid_of and dev and (by_dm.get(dev, wwid_of[u]) != wwid_of[u] or not dev.startswith('dm-')):
                    out.append(ocfs2_eval.item(
                        'heartbeat_region_wrong_lun', 'critical',
                        f"Region {u} runs on {dev} on {n}, which is not the map of {wwid_of[u]}: a copy of the LUN, or "
                        f"a single path.", node=n, uuid=u))
            # a failed bit counts whether or not its region still runs here
            tols.append(ocfs2_eval.margin(len(quorum), len(set(hb.get('failed_regions') or ()))))
            if hb.get('state') == 'ok':
                nums_of[n] = dict(f['nums'])
        conf = f['conf']
        if conf is not None and set(conf) != wset:
            out.append(ocfs2_eval.item('heartbeat_conf_stale', _sev(between, set(conf), 'critical'),
                                       f'cluster.conf on {n} names other heartbeat regions than PegaProx has: the node '
                                       f'does not rejoin until it is repaired.', node=n))
        elif conf is not None and conf != want:
            out.append(ocfs2_eval.item('cluster_conf_order', 'warning',
                                       f'cluster.conf on {n} lists the regions in another order; Repair regions '
                                       f'writes it in the order PegaProx keeps.', node=n))
        out.extend(_domain_conf_items(n, p, regions, between))
        missing = {u for u in want if wwid_of[u] not in (f['maps'] or {})}
        nodes_view[n] = {u: {'state': ('failed' if u in f['failed'] else 'live' if u in f['configfs'] else
                                       'missing' if u in missing else 'not_started' if f['running'] else 'stopped'),
                             'quorum': (hbr.get(u) or {}).get('num') in quorum if u in hbr else None,
                             'pinned': (hbr.get(u) or {}).get('pinned'),
                             'elapsed_ms': (hbr.get(u) or {}).get('elapsed_ms'),
                             'num': (hbr.get(u) or {}).get('num')} for u in want}
    out.extend(_numbers_items(dom, want, nums_of, between))
    view = _region_view(look, regions, nodes_view, tols, out)
    return out, unknown, view, None


def _numbers_items(d, want, nums_of, between):
    """heartbeat_region_numbers_differ: a region the running nodes run under different o2hb
    numbers. o2hb keys the messages of its timeout negotiation by the region's number
    (crc32 of the name seeded with the number), so a node that numbers the region otherwise
    never reaches the handler of the others: none of them gets the extension. Critical where
    those regions are half or more of all: hanging writes on all of them fence every node."""
    apart = numbers_apart(want, {n: {u: k for u, k in v.items() if u in want} for n, v in nums_of.items()})
    if not apart:
        return []
    r = len(want)
    best = number_order(want, nums_of, want)
    if best is None:
        way = (f"No node runs them as 0 to {r - 1}, the numbers a node that starts o2cb gives them in cluster.conf "
               f"order: they line up once every node rebooted, one node at a time.")
    else:
        alike = sorted(n for n, v in nums_of.items() if v == {u: k for k, u in enumerate(best)})
        odd = sorted(n for n in nums_of if n not in alike)
        way = (f"A node that starts o2cb numbers the regions in cluster.conf order, as {', '.join(alike)} run them: "
               f"reboot {', '.join(odd)}, one node at a time." if best == want else
               f"cluster.conf lists the regions in another order than {', '.join(alike)} number them, so a node that "
               f"starts o2cb now gets numbers no running node has: Repair regions writes it in their order, then "
               f"reboot {', '.join(odd)}, one node at a time.")
    crit = 2 * len(apart) >= r
    text = (f"The o2hb numbers of {len(apart)} of {r} heartbeat regions differ between the nodes: "
            f"{_numbers_words(lambda u: ocfs2_eval.region_words(d, u), apart)}. The kernel keys its timeout negotiation by that number, so these regions "
            f"get no extension when their writes hang on every node at once: they fail after the dead time on every "
            f"node instead of waiting for their array, and after one dead time, not about one and a half, when their "
            f"LUN is gone."
            + (f" That is half or more of the regions: writes that hang on all of them together without an I/O error "
               f"(one array that carries them, or the SAN) fence every node, where equal numbers would let the nodes "
               f"wait." if crit else '')
            + f" {way}")
    return [ocfs2_eval.item('heartbeat_region_numbers_differ', 'info' if between else 'critical' if crit else 'warning',
                            text, regions=[{'uuid': u, 'numbers': by} for u, by in sorted(apart.items())],
                            repair=best is not None and best != want)]


def _domain_conf_items(n, p, regions, between):
    pp = p.get('pp_conf') or {}
    kv = (pp.get('files') or {}).get('domain.conf') if pp.get('state') == 'ok' else None
    if not kv:
        return []
    out = []
    listed = kv.get('HB_WWIDS')
    wwids = [r['wwid'] for r in regions]
    if isinstance(listed, str) and set(listed.split(',')) != set(wwids) and not between:
        out.append(ocfs2_eval.item('region_conf_stale', 'critical',
                                   f'domain.conf on {n} names other region LUNs than PegaProx has: at its next boot '
                                   f'the SAN unit waits for the wrong ones.', node=n))
    if ',' in (kv.get('CONF_SHA256') or '') and not between:
        out.append(ocfs2_eval.item('heartbeat_conf_wide', 'warning',
                                   f'domain.conf on {n} still takes two region sets: a region change did not finish '
                                   f'there.', node=n))
    return out


def _region_view(look, regions, nodes_view, tols, out):
    dom = look.domain
    threshold = dom.get('threshold')
    luns = {lun['wwid']: lun for lun in dom.get('luns') or ()}
    labels = {w: x['array_key'] for w, x in luns.items() if x.get('array_source') == 'admin' and x.get('array_key')}
    arrays = lun_arrays(look.readable, list(luns), labels)
    d = {'name': dom['cluster_name'], 'luns': list(luns.values()), 'regions': regions,
         'datastores': [dict(s, fs_uuid=s.get('uuid')) for s in dom.get('datastores') or ()]}
    cands = candidates(d, look.readable, sorted(look.readable), threshold, arrays=arrays, readable=look.readable)
    by = {c['wwid']: c for c in cands}
    current = [r['wwid'] for r in regions]
    target = dom.get('region_target') or ocfs2_state.REGION_TARGET_DEFAULT
    primary = dom.get('primary_array') or ''
    best = region_plan(cands, current, target=target, primary=primary, mode='best', mounted=True)
    counts = per_array([w for w in current if w in by], by)
    verdict, half = placement_verdict(counts, len(current), primary)
    hv = halves(counts, len(current), primary) if verdict == 'half_on' else []
    # an even split is acknowledged only as such: naming one of the two primary does not cover the other
    acked = bool(hv) and (dom.get('placement_ack') == ack_key(hv) or (len(hv) == 1 and primary == half))
    able = sum(1 for c in cands if c['role'] == 'heartbeat' or (c['eligible'] and c['pref'] != 'exclude'))
    r = len(current)
    off = not ocfs2_state.online_regions_enabled()
    if r == 1 and able < PIN_CUT:
        out.append(ocfs2_eval.item('heartbeat_regions_few', 'info',
                                   'One heartbeat region, as the domain has fewer than 3 LUNs that can carry one: a '
                                   'stall of that LUN past the dead time fences every node.'))
    elif r <= 2:
        # Rebalance picks from the domain's own LUNs: below three of them it would give one
        out.append(ocfs2_eval.item('heartbeat_regions_few', 'info' if off else 'warning',
                                   f'{r} heartbeat region(s) while {able} LUNs could carry one: one stalled LUN fences '
                                   f'every node; ' + ('Rebalance regions gives the domain 3 or more.' if able >= PIN_CUT
                                                      else 'Add heartbeat LUN with a free LUN gives it a third.')))
    elif r == PIN_CUT and able >= 4 and target >= 4:
        out.append(ocfs2_eval.item('heartbeat_regions_few', 'info',
                                   'Three heartbeat regions while 4 LUNs could carry one: a dead region LUN keeps '
                                   'rebooting nodes out until it returns or every node unmounts.'))
    if best['add'] or best['remove']:
        out.append(ocfs2_eval.item('heartbeat_regions_not_as_planned', 'info',
                                   f"Rebalance regions would add {', '.join(best['add']) or 'none'} and remove "
                                   f"{', '.join(best['remove']) or 'none'}."))
    if verdict == 'one_array':
        out.append(ocfs2_eval.item('placement_one_array', 'info', f'Every heartbeat region sits on {array_words(half)}: '
                                                                   f'its outage fences every node.'))
    elif verdict == 'half_on':
        said = (f'{halves_words(hv, True)} each carry {counts.get(half)} of {r} heartbeat regions: the outage of '
                f'either one fences every node' + (' (acknowledged).' if acked else '.')) if len(hv) == 2 else \
            (f'{array_words(half, True)} carries {counts.get(half)} of {r} heartbeat regions: its outage fences '
             f'every node' + (' (acknowledged as the primary array).' if acked else '.'))
        out.append(ocfs2_eval.item('placement_half_on_one_array', 'info' if acked else 'warning', said))
    for lun in luns.values():
        if lun.get('origin') == 'kept':
            out.append(ocfs2_eval.item('heartbeat_lun_kept', 'info',
                                       f"{lun['wwid']} stays a heartbeat LUN, formerly the datastore "
                                       f"{lun.get('former_storeid') or '?'}: its files are still on it."))
    for n, p in sorted(look.readable.items()):
        mp, ex = p.get('multipath') or {}, p.get('mp_extra') or {}
        if mp.get('state') == 'ok' and mp.get('managed_by_pve') is True and ex.get('state') == 'ok':
            lack = [w for w in current if w not in ex['pve_wwids']]
            if lack:
                out.append(ocfs2_eval.item('heartbeat_lun_not_in_pve_allowlist', 'warning',
                                           f"The region LUN(s) {', '.join(lack)} are not on Proxmox VE's multipath "
                                           f"list on {n}.", node=n))
    return {
        'count': r, 'target': target, 'max': REGIONS_MAX,
        'tolerance': min(tols) if tols else None, 'tolerance_design': ocfs2_eval.tolerance(r),
        'per_array': counts, 'verdict': verdict, 'half_on': hv, 'primary_array': primary, 'acked': bool(acked),
        'list': [{'position': x['position'], 'wwid': x['wwid'], 'uuid': x['uuid'],
                  'role': (luns.get(x['wwid']) or {}).get('role', x.get('role')),
                  'storeid': (luns.get(x['wwid']) or {}).get('storeid', ''),
                  'former_storeid': (luns.get(x['wwid']) or {}).get('former_storeid', ''),
                  'array': (arrays.get(x['wwid']) or {}).get('key', ''),
                  'array_source': (arrays.get(x['wwid']) or {}).get('source', 'unknown'),
                  'nodes': {n: v[x['uuid']] for n, v in nodes_view.items()}} for x in regions],
        'candidates': [{'wwid': c['wwid'], 'storeid': c['storeid'], 'array': c['array'],
                        'array_source': c['array_source'], 'pref': c['pref'], 'eligible': c['eligible'],
                        'why': c['why']} for c in cands if c['position'] is None],
        'as_planned': not (best['add'] or best['remove']),
        'suggested': {'add': best['add'], 'remove': best['remove']},
    }


def public(view):
    """What a caller without cluster.admin sees of the regions: counts, no LUN, no UUID."""
    if not view:
        return None
    return {'count': view.get('count'), 'tolerance': view.get('tolerance'),
            'tolerance_design': view.get('tolerance_design'), 'arrays': len(view.get('per_array') or {}),
            'verdict': view.get('verdict')}
