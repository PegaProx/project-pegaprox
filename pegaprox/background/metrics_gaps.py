# -*- coding: utf-8 -*-
"""
PegaProx Metrics Gaps - Layer 7
The snapshots PegaProx missed, filled from the RRD of Proxmox VE.

MK Dec 2026 - PegaProx stopped or restarted, a cluster it could not reach, a node that was
offline: the 5-minute history has no snapshot of them there, and the charts, power and the
reports have a hole. Proxmox VE keeps an RRD of every node and guest itself, one point a
minute for the last hour. When a cluster is in a snapshot again, or a node of it, what it
is missing of the last 35 minutes is filled from that, once, in the background:

- a stretch without any snapshot (PegaProx was not running) gets a row every 5 minutes, back
  from the row after it, none closer than 5 minutes to the row before it;
- a snapshot the cluster is missing from (it was not connected) gets the cluster;
- a snapshot the cluster is in but a node of it is not (it was offline) gets the node.

A filled value is the average of the RRD points within 2.5 minutes of the snapshot's time,
and a slot without any point stays a gap. Nothing a poll stored is changed. What is filled
says so with 'filled': 'rrd', on the cluster where the whole cluster came from the RRD and
on each node. A filled node has cpu, mem_percent, maxcpu and maxmem: no temperature, no
hardware health. A filled cluster has its nodes, the cpu and memory totals over them and no
storage. Its guests only where the RRD of every guest answered (GUEST_MAX guests at most):
type, running, cpu, mem, maxmem and maxcpu, with the host empty, as the RRD of a guest does
not say where it ran. Without them the guest map is empty and the counts are left out, as
for a poll that could not read the guest list; a slot only some of them have a point in
keeps those guests and has no counts either.

A cluster or node that was in no snapshot of the day before is new to PegaProx: nothing of
it was missed, nothing is filled.
"""

import json
import logging
import math
import os
import threading
import time
import zlib
from datetime import datetime
from urllib.parse import quote

from pegaprox import constants
from pegaprox.core import dbcrypto
from pegaprox.background import metrics_store as ms
from pegaprox.utils.concurrent import run_per_node


FILLED = 'rrd'
STEP = 300              # the cadence of the collector
BACK = 35 * 60          # the oldest slot filled: what the hour of the RRD safely holds
HALF = 150              # a slot averages the RRD points this close to its time
LOOKBACK = 86400        # in no snapshot of the day before: new, not missed
NODE_PARALLEL = 8
NODE_BUDGET = 60
GUEST_PARALLEL = 4
GUEST_BUDGET = 300
GUEST_MAX = 2000        # a cluster with more guests is filled with its nodes only
GUEST_EVERY = 1800      # the guests of one cluster are read at most this often
READ_TIMEOUT = 8

# the one clock this module reads (the tests pin it)
_clock = time.time

_seen = {}              # cluster id -> the nodes of the last snapshot it was in
_waiting = {}           # cluster id -> None while its check runs, else the check queued after it
_guests_read = {}       # cluster id -> when its guests were last read
_state = threading.Lock()
_one = []


def enabled():
    """On unless PEGAPROX_METRICS_GAP_FILL is 0, off, false or no."""
    raw = os.environ.get('PEGAPROX_METRICS_GAP_FILL', '1').strip().lower()
    return raw not in ('0', 'off', 'false', 'no')


def _gate():
    # one fill at a time in the process: after a restart every cluster is back at once
    if not _one:
        _one.append(threading.Lock())
    return _one[0]


def _iso(sec):
    return datetime.fromtimestamp(sec).isoformat()


def _num(v):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    return v if math.isfinite(v) else None


class Job:
    """One check of a cluster, from the snapshot it is back in: its time (the anchor), its
    name, its nodes and its guests, {vmid: (type, node)}. Where that poll could not read the
    guest list the collector stored none, and none are read here either."""
    __slots__ = ('cid', 'mgr', 'anchor', 'name', 'nodes', 'guests')

    def __init__(self, cid, mgr, anchor, cd):
        self.cid, self.mgr, self.anchor = cid, mgr, anchor
        self.name = cd.get('name') or cid
        self.nodes = sorted(n for n in (cd.get('nodes') or {}) if isinstance(n, str))
        vms = cd.get('vms') if isinstance(cd.get('vms'), dict) else {}
        self.guests = {vid: (v.get('t'), v.get('n') or '') for vid, v in vms.items() if isinstance(v, dict)}


# --- when to look -----------------------------------------------------------------------------

def after_snapshot(snapshot, managers=None):
    """After each snapshot of the collector: a check for every cluster in it that was not in
    the one before (back, or the first snapshot since PegaProx started) or that has a node
    the one before did not have. Only sets are compared here, the checks run apart."""
    if managers is None:
        from pegaprox.globals import cluster_managers as managers
    try:
        anchor = datetime.fromisoformat(snapshot['timestamp']).timestamp()
    except (KeyError, TypeError, ValueError):
        return []
    on = enabled()
    started, seen = [], {}
    for cid, cd in (snapshot.get('clusters') or {}).items():
        if not isinstance(cd, dict):
            continue
        nodes = set(cd.get('nodes') or {})
        seen[cid] = nodes
        before = _seen.get(cid)
        if before is not None and nodes <= before:
            continue
        mgr = managers.get(cid)
        # the RRD read here is Proxmox VE's; an XCP-ng pool keeps its own in another shape
        if not on or mgr is None or getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
            continue
        try:
            started.append(_start(Job(cid, mgr, anchor, cd)))
        except Exception as e:
            # MK Dec 2026 - not taken as seen: the next snapshot finds it back and asks again
            logging.warning(f"[metrics] {cid}: the check for missed snapshots did not start: {e}")
            seen.pop(cid, None)
    _seen.clear()
    _seen.update(seen)
    return started


def _start(job):
    """The check in a thread of its own (a greenlet under gevent). One per cluster at a time:
    a check asked for while one runs goes after it, a newer one in its place."""
    with _state:
        if job.cid in _waiting:
            _waiting[job.cid] = job
            return None
        _waiting[job.cid] = None
    try:
        t = threading.Thread(target=_run, args=(job,), name=f'metrics-gaps-{job.cid}', daemon=True)
        t.start()
    except BaseException:
        # MK Dec 2026 - no thread came up to take the place: kept, every check asked for
        # later would queue behind a worker that is not there, until a restart
        with _state:
            _waiting.pop(job.cid, None)
        raise
    return t


def _run(job):
    while job is not None:
        try:
            with _gate():
                fill(job)
        except Exception as e:
            logging.warning(f"[metrics] {job.cid}: missed snapshots not filled: {e}")
        with _state:
            nxt = _waiting.get(job.cid)
            if nxt is None:
                _waiting.pop(job.cid, None)
            else:
                _waiting[job.cid] = None
        job = nxt


# --- what is missing --------------------------------------------------------------------------

class Row:
    """A snapshot as the check sees it: has (the cluster is in it), nodes (the cluster's node
    names, None where they cannot be told) and parts (its node part can take a node more)."""
    __slots__ = ('id', 'at', 'fmt', 'has', 'nodes', 'parts')

    def __init__(self, sid, at, fmt, has=False, nodes=None, parts=False):
        self.id, self.at, self.fmt = sid, at, fmt
        self.has, self.nodes, self.parts = has, nodes, parts


def _rows(conn, cid, now, anchor):
    """Row of every snapshot of the day before the anchor, oldest first. Of a row an older
    PegaProx wrote (one JSON of the whole fleet, up to a few MB) only whether the cluster is
    in it is asked, by its key in the JSON; its nodes are not told."""
    lo, hi = _iso(now - LOOKBACK), _iso(anchor)
    found = conn.execute('SELECT id, timestamp, fmt, CASE WHEN fmt != ? THEN instr(data, ?) END AS hit '
                         'FROM metrics_history WHERE timestamp >= ? AND timestamp < ? ORDER BY timestamp, id',
                         (ms.FMT_PARTS, json.dumps(cid) + ': ', lo, hi)).fetchall()
    parts = {}
    for p in conn.execute('SELECT snap_id, part, body FROM metrics_part WHERE cluster_id = ? AND part IN (?, ?, ?) '
                          'AND snap_id IN (SELECT id FROM metrics_history WHERE timestamp >= ? AND timestamp < ?)',
                          (cid, ms.P_HEAD, ms.P_NODES, ms.P_WHOLE, lo, hi)):
        parts.setdefault(p['snap_id'], {})[p['part']] = p['body']
    out = []
    for row in found:
        try:
            at = datetime.fromisoformat(row['timestamp']).timestamp()
        except (TypeError, ValueError):
            continue
        r = Row(row['id'], at, row['fmt'])
        if row['fmt'] == ms.FMT_PARTS:
            have = parts.get(row['id']) or {}
            r.has = ms.P_HEAD in have or ms.P_WHOLE in have
            if ms.P_NODES in have:
                try:
                    nodes = json.loads(have[ms.P_NODES])
                except ValueError:
                    nodes = None
                if isinstance(nodes, dict):
                    r.nodes, r.parts = set(nodes), True
        else:
            r.has = bool(row['hit'])
        out.append(r)
    return out


def plan(rows, nodes, anchor, now):
    """The slots to fill, oldest first: ('new', None, at) a row of its own where no snapshot
    was taken, ('cluster', id, at) the cluster into a snapshot it is missing from, and
    ('nodes', id, at, names) nodes into a snapshot of the cluster that does not have them.
    rows are the snapshots before the anchor (_rows). Only from now - BACK on, and only for
    a cluster (a node) that was in a snapshot before."""
    lo = now - BACK
    rows = sorted(rows, key=lambda r: (r.at, r.id))
    first = next((r.at for r in rows if r.has), None)
    if first is None:
        return []
    since = {}
    for r in rows:
        for n in (r.nodes or ()):
            since.setdefault(n, r.at)
    out = []
    for r in rows:
        if r.at <= first or r.at < lo:
            continue
        if not r.has:
            # a row an older PegaProx wrote is left as it is
            if r.fmt == ms.FMT_PARTS:
                out.append(('cluster', r.id, r.at))
        elif r.parts:
            miss = [n for n in nodes if n not in r.nodes and since.get(n, r.at) < r.at]
            if miss:
                out.append(('nodes', r.id, r.at, miss))
    edges = [r.at for r in rows] + [anchor]
    for a, b in zip(edges, edges[1:]):
        if a < first:
            continue
        at = b - STEP
        while at - a >= STEP and at >= lo:
            out.append(('new', None, at))
            at -= STEP
    out.sort(key=lambda s: s[2])
    return out


# --- the RRD ----------------------------------------------------------------------------------

def _rrd(mgr, path):
    """The points of the last hour of the RRD at path, None where it did not answer."""
    try:
        resp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json{path}",
                            params={'timeframe': 'hour', 'cf': 'AVERAGE'}, timeout=READ_TIMEOUT)
    except Exception as e:
        logging.debug(f"[metrics] GET {path} failed: {e}")
        return None
    if getattr(resp, 'status_code', 0) != 200:
        return None
    try:
        data = resp.json().get('data')
    except Exception:
        return None
    return data if isinstance(data, list) else None


def node_points(data, lo, hi):
    """[(time, cpu, maxcpu, memused, memtotal)] of the RRD points of a node from lo to hi
    that have all four, oldest first."""
    out = []
    for p in data:
        if not isinstance(p, dict):
            continue
        t = _num(p.get('time'))
        if t is None or not lo <= t < hi:
            continue
        v = (_num(p.get('cpu')), _num(p.get('maxcpu')), _num(p.get('memused')), _num(p.get('memtotal')))
        if None not in v:
            out.append((t,) + v)
    out.sort()
    return out


def guest_points(data, lo, hi):
    """[(time, cpu, mem, maxmem, maxcpu)] of the RRD points of a guest from lo to hi, oldest
    first. PVE leaves cpu and mem out of a minute the guest was not running, its size stays."""
    out = []
    for p in data:
        if not isinstance(p, dict):
            continue
        t = _num(p.get('time'))
        if t is None or not lo <= t < hi:
            continue
        v = (_num(p.get('cpu')), _num(p.get('mem')), _num(p.get('maxmem')), _num(p.get('maxcpu')))
        if v != (None, None, None, None):
            out.append((t,) + v)
    out.sort()
    return out


def _window(points, at):
    return [p for p in (points or ()) if at - HALF <= p[0] < at + HALF]


def node_entry(points, at):
    """(node entry, cores used, memory used) of a node at `at`, None without a point there.
    As the collector has it: cpu and memory in percent, the last size in the window."""
    got = _window(points, at)
    if not got:
        return None
    n = len(got)
    cpu = sum(p[1] for p in got) / n
    used = sum(p[3] for p in got) / n
    maxcpu, total = int(got[-1][2]), int(got[-1][4])
    entry = {'cpu': round(cpu * 100, 1), 'mem_percent': round(used / max(total, 1) * 100, 1),
             'maxcpu': maxcpu, 'maxmem': total, 'filled': FILLED}
    return entry, cpu * maxcpu, used


def guest_entry(points, at, kind):
    """A guest at `at` in the collector's shape, None without a point there. Running where
    a minute of the window has cpu; cpu and mem are averaged over those minutes."""
    got = _window(points, at)
    if not got:
        return None
    cpus = [p[1] for p in got if p[1] is not None]
    mems = [p[2] / p[3] * 100 for p in got if p[1] is not None and p[2] is not None and p[3]]
    maxmem = next((p[3] for p in reversed(got) if p[3] is not None), 0)
    maxcpu = next((p[4] for p in reversed(got) if p[4] is not None), 0)
    run = bool(cpus)
    return {'t': kind, 'r': run, 'cpu': round(sum(cpus) / len(cpus) * 100, 1) if run else None,
            'mem': round(sum(mems) / len(mems), 1) if run and mems else None,
            'maxmem': int(maxmem), 'maxcpu': int(maxcpu), 'n': ''}


def cluster_at(job, at, nodes, guests):
    """The cluster at `at` as the RRD has it, None where no node has a point there. nodes:
    {name: node_points}; guests: {vmid: guest_points} of every guest, or None."""
    entries, cores, used, cpu_total, mem_total = {}, 0.0, 0.0, 0, 0
    for name in job.nodes:
        got = node_entry(nodes.get(name), at)
        if got is None:
            continue
        e, c, u = got
        entries[name] = e
        cores += c
        used += u
        cpu_total += e['maxcpu']
        mem_total += e['maxmem']
    if not entries:
        return None
    totals, vms = {}, {}
    if guests:
        for vid, (kind, _node) in job.guests.items():
            g = guest_entry(guests.get(vid), at, kind)
            if g is not None:
                vms[vid] = g
        # no guest with a point there: not known, not "none running". MK Dec 2026 - nor where
        # only some have one: the counts are of every guest or none, as the collector's are;
        # the guests that have a point are kept
        if vms and len(vms) == len(job.guests):
            for key, kind, run in (('vms_running', 'qemu', True), ('vms_stopped', 'qemu', False),
                                   ('cts_running', 'lxc', True), ('cts_stopped', 'lxc', False)):
                totals[key] = sum(1 for g in vms.values() if g['t'] == kind and g['r'] is run)
    totals.update({'cpu_used': cores, 'cpu_total': cpu_total, 'mem_used': int(round(used)), 'mem_total': mem_total})
    return {'name': job.name, 'nodes': entries, 'totals': totals, 'vms': vms, 'filled': FILLED}


def _read_nodes(job, names, lo, hi):
    """{node: node_points or None}, NODE_PARALLEL at a time."""
    mgr = job.mgr

    def one(name):
        data = _rrd(mgr, f"/nodes/{quote(name, safe='')}/rrddata")
        return None if data is None else node_points(data, lo, hi)
    return run_per_node({n: one for n in names}, max_concurrent=NODE_PARALLEL, timeout=NODE_BUDGET, whole=True)


def _read_guests(job, now, lo, hi):
    """{vmid: guest_points} of every guest of the anchor, or None: more than GUEST_MAX of them,
    read less than GUEST_EVERY ago, or one that did not answer (a part of the guests would
    split a host's power among the wrong ones). GUEST_PARALLEL at a time."""
    guests, mgr = job.guests, job.mgr
    if not guests or len(guests) > GUEST_MAX:
        return None
    last = _guests_read.get(job.cid)
    if last is not None and 0 <= now - last < GUEST_EVERY:
        return None
    if any(kind not in ('qemu', 'lxc') or not node for kind, node in guests.values()):
        return None
    _guests_read[job.cid] = now

    def one(vid):
        kind, node = guests[vid]
        data = _rrd(mgr, f"/nodes/{quote(node, safe='')}/{kind}/{int(vid)}/rrddata")
        return None if data is None else guest_points(data, lo, hi)
    got = run_per_node({vid: one for vid in guests}, max_concurrent=GUEST_PARALLEL, timeout=GUEST_BUDGET,
                       whole=True)
    if any(v is None for v in got.values()):
        return None
    return got


# --- writing ----------------------------------------------------------------------------------

def _busy_hosts(cur, sid, cid, names):
    """The nodes of `names` a running guest of that snapshot is recorded on. A node entry
    added there would make it count for the power model, which its stored guest columns and
    host sums do not, so such a node is left out of that snapshot."""
    try:
        row = cur.execute('SELECT roster, body FROM metrics_part WHERE snap_id = ? AND cluster_id = ? AND part = ?',
                          (sid, cid, ms.P_GUESTS)).fetchone()
        if row is None:
            return set()
        rid, body = row[0], row[1]
        busy = set()
        if body[:4] == ms._DYN_MAGIC:
            raw = cur.execute('SELECT body FROM metrics_roster WHERE id = ?', (rid,)).fetchone()
            r = ms.decode_roster(zlib.decompress(raw[0]))
            dfl, _cpu, _mem = ms._dyn(body, r.n)
            for pos in range(r.n):
                if dfl[pos] & ms.D_RUN and r.sfl[pos] & ms.S_HAS_N and r.names[r.ncode[pos]] in names:
                    busy.add(r.names[r.ncode[pos]])
        else:
            for v in json.loads(body).values():
                if isinstance(v, dict) and v.get('r') and v.get('n') in names:
                    busy.add(v['n'])
        return busy
    except Exception:
        return set(names)


def _add_nodes(cur, sid, cid, at, names, nodes):
    """names into the node part of the cluster in snapshot sid, the ones the RRD has at `at`
    (plan found that part a dict without them, in this transaction)."""
    add = {}
    for name in names:
        got = node_entry(nodes.get(name), at)
        if got is not None:
            add[name] = got[0]
    busy = _busy_hosts(cur, sid, cid, set(add)) if add else set()
    add = {n: e for n, e in add.items() if n not in busy}
    if not add:
        return False
    have = json.loads(cur.execute('SELECT body FROM metrics_part WHERE snap_id = ? AND cluster_id = ? AND part = ?',
                                  (sid, cid, ms.P_NODES)).fetchone()[0])
    have.update(add)
    cur.execute('UPDATE metrics_part SET body = ? WHERE snap_id = ? AND cluster_id = ? AND part = ?',
                (ms._dumps(have), sid, cid, ms.P_NODES))
    return True


def _write(job, now, nodes, guests, whole):
    """Write the slots, worked out once more from the snapshots there are now, in one
    transaction under the store's write lock. whole: every node of the cluster was read (a
    slot the cluster is missing from needs them all). {'new', 'cluster', 'nodes'}: how many."""
    db_path = constants.DATABASE_FILE
    check = ms._check_every_save

    def work(conn):
        slots = plan(_rows(conn, job.cid, now, job.anchor), job.nodes, job.anchor, now)
        cur = conn.cursor()
        counts, learned = {'new': 0, 'cluster': 0, 'nodes': 0}, {}
        for slot in slots:
            kind, sid, at = slot[0], slot[1], slot[2]
            if kind == 'nodes':
                counts['nodes'] += _add_nodes(cur, sid, job.cid, at, slot[3], nodes)
                continue
            if not whole:
                continue
            cd = cluster_at(job, at, nodes, guests)
            if cd is None:
                continue
            parts = ms.encode_cluster(cd, check, None, job.cid)
            if kind == 'new':
                cur.execute("INSERT INTO metrics_history (timestamp, data, fmt) VALUES (?, '', ?)",
                            (_iso(at), ms.FMT_PARTS))
                sid, order = cur.lastrowid, 0
            else:
                order = cur.execute('SELECT COALESCE(MAX(ord), -1) + 1 FROM metrics_part WHERE snap_id = ?',
                                    (sid,)).fetchone()[0]
            ms._insert_parts(cur, db_path, sid, [(job.cid, order, p, raw, body) for p, raw, body in parts], learned)
            counts[kind] += 1
        return counts

    with ms._write_lock():
        return dbcrypto.run_off_hub(work, db_path, commit=True)


def fill(job, now=None):
    """Fill what the cluster of `job` is missing; how many slots of each kind were written.
    The database is read, the RRD asked for what is missing, and the write works the slots
    out once more from what is there then: a row another check or the collector wrote in
    between is taken as it is."""
    now = _clock() if now is None else now
    counts = {'new': 0, 'cluster': 0, 'nodes': 0}
    db_path = constants.DATABASE_FILE
    slots = plan(dbcrypto.run_off_hub(lambda conn: _rows(conn, job.cid, now, job.anchor), db_path),
                 job.nodes, job.anchor, now)
    if not slots:
        return counts
    whole = any(s[0] != 'nodes' for s in slots)
    names = job.nodes if whole else sorted({n for s in slots for n in s[3]})
    lo, hi = now - BACK - HALF, job.anchor + HALF
    nodes = _read_nodes(job, names, lo, hi)
    guests = _read_guests(job, now, lo, hi) if whole and any(nodes.values()) else None
    counts = _write(job, now, nodes, guests, whole)
    if any(counts.values()):
        logging.info(f"[metrics] {job.cid}: filled from the RRD of Proxmox VE: {counts['new']} snapshot(s) "
                     f"PegaProx did not take, the cluster into {counts['cluster']}, nodes into {counts['nodes']}")
    return counts
