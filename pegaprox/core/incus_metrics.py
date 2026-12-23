# -*- coding: utf-8 -*-
"""
Incus metrics - Layer 5
What PegaProx keeps of the guests' load on an Incus cluster: the Prometheus text of
/1.0/metrics read into one sample per instance, counters turned into rates, and ring
buffers of the last hour and day for the RRD charts.

MK Dec 2026 - Incus support, phase 1 (#542). Incus has no RRD. Every member answers
/1.0/metrics for the running instances it holds (?target= names the member, stopped
instances are not in it), so the manager reads one text per member and keeps its own
history: the hour and the day in array('f') rings here, about 5 KB per guest, the week
and longer from the 5-minute snapshots background/metrics.py stores anyway.

The text is parsed by hand (no prometheus_client): only the series named in _WANTED are
looked at, a line of any other metric costs a find() and a dict lookup. A label value is
taken as Prometheus escapes it. A name or project that is not one Incus could have is
dropped, and so is a text with more than MAX_SERIES instances.
"""

import math
import re
import time
from array import array

from pegaprox.core.incus_client import valid_instance_name, valid_project

MAX_SERIES = 50000          # instances one metrics text may hold
MAX_RINGS = 20000           # guests and members with a history in memory

# index of each figure in Sample.v
CPU_S, CPUS, MEM_TOTAL, MEM_AVAIL, MEM_FREE, RSS, RD, WR, RX, TX, FS_SIZE, FS_AVAIL, BOOT = range(13)
_FIGURES = 13

_WANTED = {
    'incus_cpu_seconds_total': CPU_S,
    'incus_cpu_effective_total': CPUS,
    'incus_memory_MemTotal_bytes': MEM_TOTAL,
    'incus_memory_MemAvailable_bytes': MEM_AVAIL,
    'incus_memory_MemFree_bytes': MEM_FREE,
    'incus_memory_RSS_bytes': RSS,
    'incus_disk_read_bytes_total': RD,
    'incus_disk_written_bytes_total': WR,
    'incus_network_receive_bytes_total': RX,
    'incus_network_transmit_bytes_total': TX,
    'incus_filesystem_size_bytes': FS_SIZE,
    'incus_filesystem_avail_bytes': FS_AVAIL,
    'incus_boot_time_seconds': BOOT,
}
# figures that are a sum over their devices or cpus (the others are taken once)
_SUMMED = frozenset((CPU_S, RD, WR, RX, TX))
# time a CPU spent doing nothing for the guest
_IDLE_MODES = frozenset(('idle', 'iowait'))

_LABEL_RE = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)="((?:[^"\\]|\\.)*)"')
_UNESCAPE = {'\\\\': '\\', '\\"': '"', '\\n': '\n'}
_ESCAPED_RE = re.compile(r'\\[\\"n]')
_INF = float('inf')


class MetricsTooLarge(ValueError):
    pass


class Sample:
    """One instance in one metrics text. v holds the figures by index, NaN where the
    text had none; itype is the type label."""
    __slots__ = ('v', 'itype')

    def __init__(self, itype):
        self.v = [math.nan] * _FIGURES
        self.itype = itype

    def get(self, idx):
        x = self.v[idx]
        return None if x != x else x


def _unescape(text):
    return _ESCAPED_RE.sub(lambda m: _UNESCAPE[m.group(0)], text) if '\\' in text else text


def _labels(text):
    """The labels of a series. Without a backslash in it (every line Incus writes for its
    own names) split at the quotes: a quote inside a value is always escaped, so '",' only
    ever ends a value. With one, the full regex."""
    if '\\' in text:
        return {k: _unescape(v) for k, v in _LABEL_RE.findall(text)}
    out = {}
    for part in text.split('",'):
        k, sep, v = part.partition('="')
        if sep:
            out[k] = v[:-1] if v.endswith('"') else v
    return out


def parse_metrics(text, max_series=MAX_SERIES):
    """{(project, name): Sample} of the instance series in a /1.0/metrics text. Lines
    without a name and a project label (the server's own series) are skipped, so is a
    value that is not a finite number. Raises MetricsTooLarge past max_series instances."""
    out = {}
    refused = set()
    wanted = _WANTED
    # the memory series of an instance share one label text: parsed once
    known = {}
    for line in text.splitlines():
        brace = line.find('{')
        if brace <= 0:
            continue
        idx = wanted.get(line[:brace])
        if idx is None:
            continue
        close = line.rfind('}')
        if close < brace:
            continue
        rest = line[close + 1:].split()
        if not rest:
            continue
        try:
            value = float(rest[0])
        except ValueError:
            continue
        if value != value or value in (_INF, -_INF):
            continue
        ltext = line[brace + 1:close]
        lab = known.get(ltext)
        if lab is None:
            if len(known) > 4096:
                known.clear()
            lab = known[ltext] = _labels(ltext)
        key = (lab.get('project') or 'default', lab.get('name'))
        sample = out.get(key)
        if sample is None:
            if key in refused:
                continue
            if not valid_project(key[0]) or not valid_instance_name(key[1]):
                refused.add(key)
                continue
            if len(out) >= max_series:
                raise MetricsTooLarge(f'More than {max_series} instances in one metrics answer')
            sample = out[key] = Sample(lab.get('type') or '')
        if idx == CPU_S:
            if lab.get('mode') in _IDLE_MODES:
                continue
        elif idx == RX or idx == TX:
            if lab.get('device') == 'lo':
                continue
        elif idx == FS_SIZE or idx == FS_AVAIL:
            # the root filesystem only: the mount point where the text names one, else
            # the device a container's root disk is called
            mount = lab.get('mountpoint')
            if (mount != '/') if mount is not None else (lab.get('device') != 'root'):
                continue
        v = sample.v
        if idx in _SUMMED:
            old = v[idx]
            v[idx] = value if old != old else old + value
        else:
            v[idx] = value
    return out


# -- counters to rates -----------------------------------------------------------------

RATES = (CPU_S, RD, WR, RX, TX)


class Rates:
    """The per-second rate of the counters of each instance, from two samples in a row.
    A counter that went back (the instance restarted) gives no rate for that sample,
    nor does a first sample. Keys not seen for FORGET seconds are dropped."""

    FORGET = 600.0
    MIN_GAP = 1.0

    def __init__(self):
        self._prev = {}         # key -> (t, [counters])
        self.rates = {}         # key -> (t, {idx: rate or None})

    def update(self, samples, now):
        for key, sample in samples.items():
            counters = [sample.v[i] for i in RATES]
            prev = self._prev.get(key)
            self._prev[key] = (now, counters)
            if prev is None:
                self.rates[key] = (now, {})
                continue
            dt = now - prev[0]
            if dt < self.MIN_GAP:
                # the same text twice (Incus caches it for 8 s): keep what was worked out
                self._prev[key] = prev
                continue
            out = {}
            for i, idx in enumerate(RATES):
                a, b = prev[1][i], counters[i]
                if a != a or b != b or b < a:
                    out[idx] = None
                else:
                    out[idx] = (b - a) / dt
            self.rates[key] = (now, out)
        for key in [k for k, (t, _c) in self._prev.items() if now - t > self.FORGET]:
            self._prev.pop(key, None)
            self.rates.pop(key, None)

    def get(self, key, max_age, now):
        """{idx: rate} of a key worked out at most max_age seconds ago, {} else."""
        got = self.rates.get(key)
        if got is None or now - got[0] > max_age:
            return {}
        return got[1]

    def forget(self, keys):
        for key in keys:
            self._prev.pop(key, None)
            self.rates.pop(key, None)


# -- ring buffers ------------------------------------------------------------------------

HOUR = (60, 70)             # step in seconds, slots: about the 70 points PVE gives
DAY = (1200, 72)
RING_SPAN = {'hour': 3600, 'day': 86400}

# the series of a guest's and of a member's ring
G_CPU, G_MEM, G_MAXMEM, G_NETIN, G_NETOUT, G_DISKREAD, G_DISKWRITE = range(7)
GUEST_SERIES = 7
N_CPU, N_MEM, N_MAXMEM, N_SWAP, N_MAXSWAP, N_LOAD, N_NETIN, N_NETOUT = range(8)
NODE_SERIES = 8


class Ring:
    """A fixed number of slots of `step` seconds, each the mean of what was added in it.
    A slot not written since its turn came round again reads as empty, so a gap stays a
    gap. Floats as array('f'): about 4 bytes a value. The mean of a series counts only the
    values it got: a feed without one (a counter reset, no rate) does not pull it down."""
    __slots__ = ('step', 'slots', 'series', 'vals', 'epoch', 'count', 'seen')

    def __init__(self, step, slots, series):
        self.step, self.slots, self.series = step, slots, series
        self.vals = array('f', [math.nan]) * (slots * series)
        self.epoch = array('i', [-1]) * slots
        self.count = array('H', [0]) * slots
        # values of each series in its slot, a byte each (a day slot gets some 80)
        self.seen = array('B', [0]) * (slots * series)

    def add(self, t, values):
        e = int(t // self.step)
        i = e % self.slots
        base = i * self.series
        if self.epoch[i] != e:
            self.epoch[i] = e
            self.count[i] = 0
            for k in range(self.series):
                self.vals[base + k] = math.nan
                self.seen[base + k] = 0
        n = self.count[i]
        for k, x in enumerate(values):
            if x is None or x != x:
                continue
            m = self.seen[base + k]
            old = self.vals[base + k]
            self.vals[base + k] = x if (m == 0 or old != old) else old + (x - old) / (m + 1)
            if m < 255:
                self.seen[base + k] = m + 1
        if n < 65535:
            self.count[i] = n + 1

    def read(self, now):
        """(timestamps, [[value or None per slot] per series]) of the slots of the last
        `slots` steps that hold anything, oldest first."""
        top = int(now // self.step)
        ts, cols = [], [[] for _ in range(self.series)]
        for e in range(top - self.slots + 1, top + 1):
            i = e % self.slots
            if self.epoch[i] != e or not self.count[i]:
                continue
            ts.append(e * self.step)
            base = i * self.series
            for k in range(self.series):
                x = self.vals[base + k]
                cols[k].append(None if x != x else float(x))
        return ts, cols


class History:
    """The hour and the day ring of every guest and member, bounded by MAX_RINGS."""

    def __init__(self, series, limit=MAX_RINGS):
        self.series = series
        self.limit = limit
        self._rings = {}

    def add(self, key, t, values):
        rings = self._rings.get(key)
        if rings is None:
            if len(self._rings) >= self.limit:
                return False
            rings = self._rings[key] = (Ring(*HOUR, self.series), Ring(*DAY, self.series))
        for r in rings:
            r.add(t, values)
        return True

    def read(self, key, timeframe, now):
        rings = self._rings.get(key)
        if rings is None or timeframe not in RING_SPAN:
            return [], [[] for _ in range(self.series)]
        return rings[0 if timeframe == 'hour' else 1].read(now)

    def keep(self, keys):
        """Drop the rings of every key not in `keys`."""
        for k in [k for k in self._rings if k not in keys]:
            del self._rings[k]

    def __len__(self):
        return len(self._rings)

    def __contains__(self, key):
        return key in self._rings


# -- the RRD answers ---------------------------------------------------------------------

TIMEFRAMES = ('hour', 'day', 'week', 'month', 'year')
_SPAN = {'hour': 3600, 'day': 86400, 'week': 604800, 'month': 2592000, 'year': 31536000}


def _pct(used, total):
    out = []
    for u, t in zip(used, total):
        out.append(round(u / t * 100, 2) if u is not None and t else None)
    return out


def _scaled(vals, factor=1.0, nd=2):
    return [None if x is None else round(x * factor, nd) for x in vals]


def _history(cluster_id, timeframe, pick, parts, fields, now):
    """The stored 5-minute snapshots of the span of `timeframe` as an RRD series."""
    from pegaprox.background.metrics import history_series, load_metrics_range
    return history_series(load_metrics_range(now - _SPAN[timeframe], now, pick, cluster_id=cluster_id,
                                             parts=parts), fields)


def _merged(ring_ts, hist, names):
    """The ring's slots, with the stored snapshots before the first of them in front (a
    restart of PegaProx empties the rings). names: the ring column of each series the
    history has; the other series are gaps there."""
    first = ring_ts[0] if ring_ts else None
    ts, cols = [], {n: [] for n in names}
    for i, t in enumerate(hist.get('timestamps') or []):
        if first is not None and t >= first:
            break
        ts.append(t)
        for n in names:
            series = (hist.get('metrics') or {}).get(n)
            cols[n].append(series[i] if series and i < len(series) else None)
    return ts, cols


def guest_rrd(history, cluster_id, vmid, node, vm_type, timeframe, now=None):
    """The answer of get_vm_rrd: {timeframe, vmid, node, type, metrics: {cpu, memory (%),
    disk_read, disk_write, net_in, net_out (bytes/s)}, timestamps}."""
    now = time.time() if now is None else now
    key = str(vmid)
    if timeframe in RING_SPAN:
        ts, cols = history.read(key, timeframe, now)
        cpu = _scaled(cols[G_CPU], 100)
        mem = _pct(cols[G_MEM], cols[G_MAXMEM])
        rest = {'disk_read': _scaled(cols[G_DISKREAD]), 'disk_write': _scaled(cols[G_DISKWRITE]),
                'net_in': _scaled(cols[G_NETIN]), 'net_out': _scaled(cols[G_NETOUT])}
    else:
        ts, cpu, mem, rest = [], [], [], {k: [] for k in ('disk_read', 'disk_write', 'net_in', 'net_out')}

    def _pick(clusters):
        return ((clusters.get(cluster_id) or {}).get('vms') or {}).get(key)
    span_start = now - _SPAN[timeframe]
    if not ts or ts[0] > span_start + _SPAN[timeframe] / 20:
        hist = _history(cluster_id, timeframe, _pick, ('vms', 'head'), {'cpu': 'cpu', 'memory': 'mem'}, now)
        hts, hcols = _merged(ts, hist, ('cpu', 'memory'))
        if hts:
            gaps = [None] * len(hts)
            ts = hts + ts
            cpu = hcols['cpu'] + cpu
            mem = hcols['memory'] + mem
            rest = {k: gaps + v for k, v in rest.items()}
    return {'timeframe': timeframe, 'vmid': vmid, 'node': node, 'type': vm_type,
            'metrics': dict({'cpu': cpu, 'memory': mem}, **rest), 'timestamps': ts}


def node_rrd(history, cluster_id, node, timeframe, now=None):
    """The answer of get_node_rrddata, the shape of PVE's: {timeframe, node, metrics: {cpu,
    memory, swap (%), iowait, loadavg, net_in, net_out (KB/s), rootfs}, timestamps}. CPU
    is what the guests on the member use of its cores; net_in and net_out the traffic of
    the guests. Incus reports neither iowait nor the root filesystem of a member: gaps."""
    now = time.time() if now is None else now
    if timeframe in RING_SPAN:
        ts, cols = history.read(node, timeframe, now)
        m = {'cpu': _scaled(cols[N_CPU], 100), 'memory': _pct(cols[N_MEM], cols[N_MAXMEM]),
             'swap': [None if t is None else (0 if not t else round((u or 0) / t * 100, 2))
                      for u, t in zip(cols[N_SWAP], cols[N_MAXSWAP])],
             'loadavg': _scaled(cols[N_LOAD]),
             'net_in': _scaled(cols[N_NETIN], 1 / 1024), 'net_out': _scaled(cols[N_NETOUT], 1 / 1024)}
    else:
        ts, m = [], {k: [] for k in ('cpu', 'memory', 'swap', 'loadavg', 'net_in', 'net_out')}

    def _pick(clusters):
        return ((clusters.get(cluster_id) or {}).get('nodes') or {}).get(node)
    span_start = now - _SPAN[timeframe]
    if not ts or ts[0] > span_start + _SPAN[timeframe] / 20:
        hist = _history(cluster_id, timeframe, _pick, ('nodes',), {'cpu': 'cpu', 'memory': 'mem_percent'}, now)
        hts, hcols = _merged(ts, hist, ('cpu', 'memory'))
        if hts:
            gaps = [None] * len(hts)
            ts = hts + ts
            m = {k: (hcols[k] if k in hcols else gaps) + v for k, v in m.items()}
    gaps = [None] * len(ts)
    m['iowait'] = list(gaps)
    m['rootfs'] = list(gaps)
    return {'timeframe': timeframe, 'node': node, 'metrics': m, 'timestamps': ts}


# -- the manager's part ------------------------------------------------------------------

FEED_EVERY = 10.0           # seconds between two samples into the rings


class IncusMetricsMixin:
    """The metrics step of the refresh and the RRD reads of IncusManager."""

    def _refresh_metrics(self, client):
        from pegaprox.core.incus_client import IncusCertChanged, IncusError, LIST_CAP, api_path
        members = self._reachable_members()
        if not members:
            return
        # a restricted certificate sees nothing without ?project=, so one text per project
        projects = [None]
        if self.restricted:
            projects = list(self._cache.get('projects') or self._list_projects(client)) or []
            if not projects:
                return

        def one(m):
            merged, denied = {}, 0
            for p in projects:
                try:
                    text = client.text(api_path('metrics'), target=self._target(m['api']), project=p,
                                       max_bytes=LIST_CAP)
                except IncusError as e:
                    # a project the certificate lost: the others still count
                    if e.status != 403 or p is None or isinstance(e, IncusCertChanged):
                        raise
                    denied += 1
                    continue
                merged.update(parse_metrics(text))
            if denied and denied == len(projects):
                raise IncusError('Every project of this certificate was refused', status=403)
            return merged
        got = self._each_member(one, members)
        now = self._mono()
        fresh, ok, first = {}, 0, None
        for m in members:
            res = got.get(m['name'])
            if isinstance(res, IncusCertChanged):
                raise res
            if isinstance(res, dict):
                fresh.update(res)
                ok += 1
            elif first is None:
                first = res
        self._rates.update(fresh, now)
        samples = dict(self._cache.get('metrics') or {})
        seen = dict(self._cache.get('metrics_at') or {})
        samples.update(fresh)
        for k in fresh:
            seen[k] = now
        for k in [k for k, t in seen.items() if now - t > Rates.FORGET]:
            seen.pop(k, None)
            samples.pop(k, None)
        with self._cache_lock:
            self._cache['metrics'] = samples
            self._cache['metrics_at'] = seen
        if not ok:
            raise first if isinstance(first, IncusError) else IncusError(
                f'No member answered its metrics ({type(first).__name__})', code='INCUS_METRICS')

    def _feed_history(self, guest_points, node_status):
        """One sample of every running guest with a fresh load and of every online member
        into the rings, at most every FEED_EVERY seconds."""
        now_m = self._mono()
        if now_m - self._last_feed < FEED_EVERY:
            return
        self._last_feed = now_m
        now = self._wall()
        for vmid, values in guest_points.items():
            self._guest_history.add(str(vmid), now, values)
        for name, st in (node_status or {}).items():
            if st.get('offline'):
                continue
            load = st.get('loadavg') or [None]
            # CPU and network are what the guests use: with their metrics failing a gap, the
            # memory and the load of the member state stay
            unread = st.get('load_unread')
            self._node_history.add(name, now, (
                None if unread else (st.get('cpu_percent') or 0) / 100, st.get('mem_used'), st.get('mem_total'),
                st.get('swap_used'), st.get('swap_total'), load[0], None if unread else st.get('netin'),
                None if unread else st.get('netout')))

    def get_vm_rrd(self, node, vmid, vm_type='qemu', timeframe='hour'):
        """{'success': True, 'data': ...} in the shape of PegaProxManager.get_vm_rrd: the
        hour and the day from the rings, the week and longer from the stored snapshots
        (CPU and memory only). A failure carries http_status."""
        if timeframe not in TIMEFRAMES:
            return {'success': False, 'error': f'Invalid timeframe. Valid: {list(TIMEFRAMES)}', 'http_status': 400}
        ref, why = self.resolve_guest(vmid, vm_type)
        if why:
            return {'success': False, 'error': why[0], 'http_status': why[1]}
        row = next((r for r in (self._vm_resources_cache or (0, ()))[1] if r.get('vmid') == ref['vmid']), None)
        where = row['node'] if row else node
        return {'success': True, 'data': guest_rrd(self._guest_history, self.id, ref['vmid'], where,
                                                   vm_type, timeframe, now=self._wall())}

    def get_node_rrddata(self, node, timeframe='hour'):
        """The node charts in the shape of PegaProxManager.get_node_rrddata, {'error',
        'http_status'} for a name that is no member (404) or a timeframe there is none of."""
        if timeframe not in TIMEFRAMES:
            return {'error': f'Invalid timeframe. Valid: {list(TIMEFRAMES)}', 'http_status': 400}
        if not any(m['name'] == node for m in self._cache.get('members') or ()):
            return {'error': f'{node} is no member of this cluster', 'http_status': 404}
        return node_rrd(self._node_history, self.id, node, timeframe, now=self._wall())
