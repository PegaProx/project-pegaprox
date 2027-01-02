# -*- coding: utf-8 -*-
"""
Prometheus / OpenMetrics exporter.

MK Apr 2026: One endpoint — /api/metrics — that lets any Prometheus/Grafana stack
scrape PegaProx with zero custom instrumentation. We expose a curated set of gauges
that match what admins typically want to alert on (node down, high CPU, quorum
at risk, etc). Most data is derived from existing in-memory state; APT update
availability is queried through Proxmox and cached briefly per node. Storage, replication
and backup age come from reads other views make too (see _ESTATE_FAMILIES).

Auth: Bearer token via existing API tokens (admin-view role is enough), or the
endpoint can be made public by setting `metrics_public: true` in server settings —
some setups put PegaProx behind a mutual-TLS reverse proxy and want to skip auth.

MK Dec 2026 - Incus (#542, phase 4b): the storage rows from the pools its manager holds, and
the APT gauge of a member from reads over SSH that run beside the scrape, never in it.
"""
import os
import time
import logging
import threading
from urllib.parse import quote
from flask import Blueprint, request, Response

from pegaprox.globals import (
    cluster_managers, pbs_managers, vmware_managers,
    active_sessions, sessions_lock,
)
from pegaprox.api.helpers import load_server_settings
from pegaprox.utils.auth import validate_api_token, load_users, build_authz_user
from pegaprox.core.db import get_db
from pegaprox.core import ha  # PegaProx's own warm standby (#625)
from pegaprox.models.permissions import ROLE_ADMIN
from pegaprox.utils.rbac import has_permission
from pegaprox.utils import auth as auth_state
from pegaprox.utils.concurrent import HubTurns, run_per_node


bp = Blueprint('metrics_exporter', __name__)

_APT_UPDATE_CACHE_TTL = 15 * 60
_apt_update_cache = {}
_apt_update_due = {}    # cid -> nodes a scrape found without a fresh APT read
_apt_update_cache_lock = threading.Lock()

# MK Dec 2026 - the APT gauge of an Incus member is one `apt-get -s dist-upgrade` over SSH. A
# scrape never waits for one: it answers what the last reads found and starts at most
# _INCUS_APT_READS new ones beside it, the members never read and read longest ago first. A
# member whose read failed is no sample (unknown is not "no updates") and is asked again
# after _INCUS_APT_RETRY; a value older than _INCUS_APT_SERVE_MAX is no sample either.
_INCUS_APT_READS = 8
_INCUS_APT_RETRY = 5 * 60
_INCUS_APT_SERVE_MAX = 2 * _APT_UPDATE_CACHE_TTL
_incus_apt = {}                 # cluster id -> {member: (time.time() of the read, 1, 0 or None)}
_incus_apt_lock = threading.Lock()

# MK Jan 2027 - how many guests, storages, replication jobs and OSDs a cluster has, and what
# they are called, is whatever its nodes answer. Each such row becomes several series (a
# guest eleven or more), all built, joined and compressed inside the request of a scrape. A
# node that listed 200,000 bare guests in 0.5 MB cost 260 MB of exposition, 1 GB of memory
# and ten seconds of a hub that served nobody else, every scrape.
#   - Above _SERIES_ROWS_MAX rows a list gets no series per row and the cluster keeps its
#     totals only. The default is double the 10,000 guests of a large estate;
#     PEGAPROX_METRICS_SERIES_ROWS_MAX in the environment changes it. Read at import, so a
#     value that is no whole number falls back to the default rather than stop the start.
#   - _LABEL_MAX characters of a label value are kept, every series repeats them.
#   - Between two rows the loops give the hub a turn (HubTurns), and the answer goes out in
#     pieces of _BODY_LINES lines with a turn before each.
def _series_rows_max():
    try:
        return max(1, int(os.environ.get('PEGAPROX_METRICS_SERIES_ROWS_MAX', '').strip() or 20000))
    except ValueError:
        return 20000


_SERIES_ROWS_MAX = _series_rows_max()
_series_rows_cut = set()        # (cluster id, kind) warned about since the start
_LABEL_MAX = 128                # characters; the vmid label still tells two guests apart
_BODY_LINES = 2000


def _escape_label(s):
    """Prometheus labels can't contain raw quotes, backslashes, or newlines."""
    if s is None:
        return ''
    if isinstance(s, (dict, list)):
        # a node put a list or an object where a name belongs: no label, and str() of it
        # would walk all of it again for every sample
        return ''
    return str(s)[:_LABEL_MAX].replace('\\', '\\\\').replace('"', '\\"').replace('\n', ' ')


def _sample(name, value, labels=None, help_text=None, mtype=None):
    """Build one or two lines of Prometheus exposition format."""
    lines = []
    # The HELP/TYPE lines appear once per metric name — caller should emit those
    # before the first sample. Kept out of here so repeated _sample() calls don't
    # duplicate metadata.
    if labels:
        lbl = ','.join(f'{k}="{_escape_label(v)}"' for k, v in labels.items())
        lines.append(f'{name}{{{lbl}}} {value}')
    else:
        lines.append(f'{name} {value}')
    return lines


def _num(value, default=0):
    """Return a Prometheus-safe numeric value."""
    try:
        if value in (None, ''):
            return default
        return float(value)
    except Exception:
        return default


def _round_num(value, default=0, places=2):
    try:
        return round(float(value), places)
    except Exception:
        return default


def _pct(used, total):
    try:
        total = float(total or 0)
        if total <= 0:
            return 0
        return round((float(used or 0) / total) * 100, 2)
    except Exception:
        return 0


def _resource_type_label(resource_type):
    if resource_type == 'qemu':
        return 'vm'
    if resource_type == 'lxc':
        return 'lxc'
    return resource_type or 'unknown'


# MK Oct 2026 - storage, replication and backup age. Storage is the one
# /cluster/resources?type=storage per cluster that the health pill and the storage overview
# share for 30 seconds (api/clusters.py). Replication reads the job list and every source
# node (alert_events.read_replication); the backup age comes from the scan behind the VM
# list's backup pill (api/pbs.py): the snapshot lists of the linked PBS datastores and the
# vzdump files on the backup storages, per datastore and storage, never per guest. Those two
# can take seconds and Prometheus gives a scrape 10, so they run in the background, one per
# cluster and source at a time, and a scrape hands out the last read.
_REPLICATION_EVERY = 60
_REPLICATION_SERVE_MAX = 600
_BACKUP_EVERY = 600            # backup age moves by the hour
_BACKUP_PARTIAL_RETRY = 60
_BACKUP_SERVE_MAX = 3600
_repl_reads = {}               # cid -> (epoch, read_replication data or None)
_reads_running = set()         # (source, cid)
_reads_lock = threading.Lock()

# written out family by family after the cluster walk: the exposition format wants all
# samples of a metric in one group
_ESTATE_FAMILIES = (
    ('pegaprox_cluster_source_up', 'gauge',
     '1 if the last read of a source behind these metrics answered in full '
     '(storage, replication, backups, clock, node_pressure, ceph_osd)'),
    ('pegaprox_storage_active', 'gauge', '1 if the storage is active (a shared one: on at least one node)'),
    ('pegaprox_storage_inactive_nodes', 'gauge', 'Nodes that list a shared storage without having it active'),
    ('pegaprox_storage_used_bytes', 'gauge', 'Bytes used on an active storage'),
    ('pegaprox_storage_total_bytes', 'gauge', 'Size of an active storage in bytes'),
    ('pegaprox_replication_enabled', 'gauge', '1 if the replication job is enabled'),
    ('pegaprox_replication_last_sync_timestamp_seconds', 'gauge',
     'Unix time of the last successful sync of a replication job, 0 if it never synced'),
    ('pegaprox_replication_last_sync_age_seconds', 'gauge',
     'Seconds since the last successful sync of a replication job'),
    ('pegaprox_replication_fail_count', 'gauge', 'Failed runs of a replication job in a row'),
    ('pegaprox_replication_failed', 'gauge', '1 if the last run of a replication job failed'),
    ('pegaprox_guest_last_backup_timestamp_seconds', 'gauge',
     'Unix time of the newest backup of a VM or LXC container on a linked PBS or a backup storage, 0 if none'),
    ('pegaprox_guest_last_backup_age_seconds', 'gauge',
     'Seconds since the newest backup of a VM or LXC container'),
)

# MK Oct 2026 - node health and guest tags. Temperature and power are what the 5-minute
# hardware poll left in the manager's caches (background/metrics.py), nothing is asked for
# them here. The clock is the read the clock_drift alert makes too (alert_events), one
# /nodes/<n>/time per online node every 5 minutes, and node pressure the newest point of
# /nodes/<n>/rrddata once a minute: both in the background like replication. Guest pressure
# only where /cluster/resources lists it with the guests; never a read per guest.
_CLOCK_SERVE_MAX = 900
_PRESSURE_EVERY = 60
_PRESSURE_SERVE_MAX = 300
_PRESSURE_ABSENT_RETRY = 3600   # a node whose RRD has no pressure (before Proxmox VE 9)
_PRESSURE_PARALLEL = 8
_PRESSURE_BUDGET = 30
_GUEST_TAGS_MAX = 10            # tag series per guest, so a tag-happy estate stays bounded
_PRESSURE = (('cpu', 'pressurecpusome', 'pressurecpufull'),
             ('memory', 'pressurememorysome', 'pressurememoryfull'),
             ('io', 'pressureiosome', 'pressureiofull'))
_pressure_reads = {}            # cid -> (epoch, {'nodes': {node: {key: value}}, 'failed': set()})
_pressure_absent = {}           # (cid, node) -> epoch to ask again

_HEALTH_FAMILIES = (
    ('pegaprox_node_clock_offset_seconds', 'gauge',
     'Node clock minus the PegaProx clock in seconds; Proxmox answers whole seconds, so about '
     '0.5 s plus half the round trip either way'),
    ('pegaprox_node_temperature_celsius', 'gauge',
     'Hottest temperature sensor of the node from the 5-minute hardware poll'),
    ('pegaprox_node_power_watts', 'gauge',
     'Power draw of the node as its BMC reports it, from the 5-minute hardware poll'),
    ('pegaprox_node_pressure_some_percent', 'gauge',
     'Share of time in which some tasks of the node waited for cpu, memory or io '
     '(pressure stall information, 10 s average, Proxmox VE 9)'),
    ('pegaprox_node_pressure_full_percent', 'gauge',
     'Share of time in which all non-idle tasks of the node waited for cpu, memory or io'),
    ('pegaprox_guest_pressure_some_percent', 'gauge',
     'Share of time in which some tasks of a running VM or LXC container waited for cpu, memory or io'),
    ('pegaprox_guest_pressure_full_percent', 'gauge',
     'Share of time in which all tasks of a running VM or LXC container waited for cpu, memory or io'),
    ('pegaprox_guest_tag_info', 'gauge',
     'One series per tag of a VM or LXC container (Proxmox and PegaProx tags, lower case); '
     'join it on cluster_id and vmid'),
    ('pegaprox_cluster_qdevice_connected', 'gauge',
     '1 if the QDevice daemon of the node is connected to the QNetd host, 0 if it is not or runs '
     'none; from the last QDevice read of the UI or the alert rule, a scrape never reads'),
)

# MK Oct 2026 - Ceph OSD latency from the OSD list the ceph_osd_latency alert reads
# (alert_events.ceph_osds): one /nodes/<n>/ceph/osd per cluster at most once a minute, in
# the background, only for a cluster that has shown Ceph. PegaProx's own replication jobs
# come from its database, one query per scrape, the clusters are not asked.
_DR_FAMILIES = (
    ('pegaprox_ceph_osd_apply_latency_seconds', 'gauge',
     'Apply latency of a Ceph OSD as the OSD list of Proxmox VE reports it'),
    ('pegaprox_ceph_osd_commit_latency_seconds', 'gauge',
     'Commit latency of a Ceph OSD as the OSD list of Proxmox VE reports it'),
    ('pegaprox_cross_cluster_replication_active', 'gauge',
     '1 if a replication job of PegaProx runs on its schedule, 0 if it is disabled or waits for '
     'the failback of its guest'),
    ('pegaprox_cross_cluster_replication_interval_seconds', 'gauge',
     'Interval of a replication job of PegaProx from its schedule'),
    ('pegaprox_cross_cluster_replication_last_success_age_seconds', 'gauge',
     'Seconds since the last successful run of a replication job of PegaProx; none while there is none'),
    ('pegaprox_cross_cluster_replication_failed', 'gauge',
     '1 if the last run of a replication job of PegaProx failed'),
)

# MK Dec 2026 (#1133) - the host PegaProx runs on and the process itself: the newest sample
# of background/host_status.py, read there once a minute; a scrape never reads /proc itself.
# A value that could not be read is left out and not written as 0. No series says which
# member of an HA group answered, so a scraper wants each one on its own address. They go
# to a scraper that named itself (an admin token, metrics.view) and not to an anonymous one
# that metrics_public lets in: GET /api/host/status shows them to an unconfined admin only.
_HOST_FAMILIES = (
    ('pegaprox_host_cpu_percent', 'gauge',
     'CPU of the host in use, between the last two samples a minute apart'),
    ('pegaprox_host_cpu_count', 'gauge', 'CPUs the kernel lets this process run on'),
    ('pegaprox_host_load1', 'gauge', 'Load average of the host over one minute'),
    ('pegaprox_host_load5', 'gauge', 'Load average of the host over five minutes'),
    ('pegaprox_host_load15', 'gauge', 'Load average of the host over fifteen minutes'),
    ('pegaprox_host_memory_total_bytes', 'gauge', 'Memory of the host'),
    ('pegaprox_host_memory_available_bytes', 'gauge', 'Memory of the host a process could get'),
    ('pegaprox_host_swap_total_bytes', 'gauge', 'Swap of the host'),
    ('pegaprox_host_swap_free_bytes', 'gauge', 'Swap of the host not in use'),
    ('pegaprox_host_disk_total_bytes', 'gauge',
     'Size of the file system a place of PegaProx is on (place: config, database or logs)'),
    ('pegaprox_host_disk_free_bytes', 'gauge',
     'Free bytes of the file system a place of PegaProx is on (place: config, database or logs)'),
    ('pegaprox_host_uptime_seconds', 'gauge', 'Seconds since the host booted'),
    ('pegaprox_process_uptime_seconds', 'gauge', 'Seconds since this PegaProx process started'),
    ('pegaprox_process_resident_memory_bytes', 'gauge', 'Resident memory of the PegaProx process'),
    ('pegaprox_process_open_fds', 'gauge', 'File descriptors the PegaProx process has open'),
    ('pegaprox_process_max_fds', 'gauge', 'File descriptors the PegaProx process may have open'),
    ('pegaprox_process_threads', 'gauge', 'Threads the PegaProx process runs'),
    ('pegaprox_process_greenlets', 'gauge',
     'Greenlets started since the app was created and not ended'),
    ('pegaprox_streams_active', 'gauge',
     'Entries of the live stream registries, to browsers and to other sites of the federation '
     '(type: sse or ws)'),
    ('pegaprox_database_bytes', 'gauge', 'The database file with its write-ahead log'),
    ('pegaprox_host_sample_age_seconds', 'gauge',
     'Seconds since the newest sample of the host was taken: a collector that hangs shows here'),
)

# the field of the sample behind each family; the two disks take the place as their label
_HOST_KEYS = {
    'pegaprox_host_cpu_percent': 'cpu_percent',
    'pegaprox_host_cpu_count': 'cpu_count',
    'pegaprox_host_load1': 'load1',
    'pegaprox_host_load5': 'load5',
    'pegaprox_host_load15': 'load15',
    'pegaprox_host_memory_total_bytes': 'mem_total',
    'pegaprox_host_memory_available_bytes': 'mem_available',
    'pegaprox_host_swap_total_bytes': 'swap_total',
    'pegaprox_host_swap_free_bytes': 'swap_free',
    'pegaprox_host_uptime_seconds': 'uptime',
    'pegaprox_process_uptime_seconds': 'process_uptime',
    'pegaprox_process_resident_memory_bytes': 'rss',
    'pegaprox_process_open_fds': 'open_fds',
    'pegaprox_process_max_fds': 'max_fds',
    'pegaprox_process_threads': 'threads',
    'pegaprox_process_greenlets': 'greenlets',
    'pegaprox_database_bytes': 'db_bytes',
}
_HOST_PLACES = (('pegaprox_host_disk_total_bytes', 'disk_total_'),
                ('pegaprox_host_disk_free_bytes', 'disk_free_'))
_HOST_STREAMS = (('pegaprox_streams_active', ('sse', 'sse_clients'), ('ws', 'ws_clients')),)


def _put(fam, name, value, labels):
    fam[name].extend(_sample(name, value, labels))


def _series_rows(cid, kind, rows):
    """The rows themselves while the cluster lists no more than _SERIES_ROWS_MAX of them,
    and none of them above that: a part of a list would pass for the whole. Whoever loops
    over the result gives the hub a turn per row, 10,000 guests alone are most of a second
    of plain Python."""
    if len(rows) <= _SERIES_ROWS_MAX:
        return rows
    if (cid, kind) not in _series_rows_cut:
        _series_rows_cut.add((cid, kind))
        logging.warning(f"[metrics] {cid}: no series per {kind}, the cluster lists {len(rows)} of them "
                        f"(PEGAPROX_METRICS_SERIES_ROWS_MAX is {_SERIES_ROWS_MAX})")
    return ()


def _in_pieces(lines):
    """The exposition as a stream of _BODY_LINES lines a piece, a turn for the hub ahead of
    each. Joined, encoded and compressed in one go, the 70 MB of 20,000 guests held the hub
    over half a second more once the last row was done."""
    turns = HubTurns()
    for at in range(0, len(lines), _BODY_LINES):
        turns.take()
        yield '\n'.join(lines[at:at + _BODY_LINES]) + '\n'


def _put_host(fam, named=True):
    """The newest sample of this host, one series per value: a value that could not be
    read is left out and not written as 0, and before the first sample there is no series.
    A scrape never reads the host itself. `named` is False for a scrape only metrics_public
    let in: it gets the families and no series."""
    fam.update({name: [] for name, _type, _help in _HOST_FAMILIES})
    if not named:
        return
    try:
        from pegaprox.background import host_status
        sample = host_status.latest()
    except Exception as e:
        logging.debug(f"[metrics] host status failed: {e}")
        return
    if not sample:
        return
    try:
        age = int(time.time()) - int(sample['ts'])
    except (KeyError, TypeError, ValueError):
        age = None
    if age is not None and age >= 0:
        _put(fam, 'pegaprox_host_sample_age_seconds', age, None)
    for name, field in _HOST_KEYS.items():
        if sample.get(field) is not None:
            _put(fam, name, sample[field], None)
    for name, prefix in _HOST_PLACES:
        for place in host_status.PLACES:
            if sample.get(prefix + place) is not None:
                _put(fam, name, sample[prefix + place], {'place': place})
    for name, first, second in _HOST_STREAMS:
        for kind, field in (first, second):
            if sample.get(field) is not None:
                _put(fam, name, sample[field], {'type': kind})


def _spawn(fn):
    threading.Thread(target=fn, daemon=True, name='metrics-read').start()


def _read_in_background(source, cid, read):
    """Start read() in the background unless one for this cluster and source runs already."""
    key = (source, cid)
    with _reads_lock:
        if key in _reads_running:
            return
        _reads_running.add(key)

    def run():
        try:
            read()
        except Exception as e:
            logging.debug(f"[metrics] {cid} {source} read failed: {e}")
        finally:
            with _reads_lock:
                _reads_running.discard(key)
    try:
        _spawn(run)
    except Exception as e:
        logging.debug(f"[metrics] {cid} {source} read not started: {e}")
        with _reads_lock:
            _reads_running.discard(key)


def _replication_state(cid, mgr, now):
    """The replication data of the last read when it is recent enough, else None."""
    hit = _repl_reads.get(cid)
    if hit is None or now - hit[0] >= _REPLICATION_EVERY:
        def read():
            from pegaprox.background.alert_events import read_replication
            _status, data = read_replication(mgr)
            _repl_reads[cid] = (time.time(), data)
        _read_in_background('replication', cid, read)
        hit = _repl_reads.get(cid)
    if hit is None or now - hit[0] >= _REPLICATION_SERVE_MAX:
        return None
    return hit[1]


def _last_backups(cid, mgr, now):
    """{vmid: epoch of the newest backup, 0 for none} of the last complete scan, or None
    while there is none to hand out (not read yet, partial, too old)."""
    from pegaprox.api import pbs as pbs_api
    entry = pbs_api.backup_status_entry(cid)
    age = now - entry[0] if entry else 0
    if entry is None or age >= _BACKUP_EVERY or (not entry[2] and age >= _BACKUP_PARTIAL_RETRY):
        _read_in_background('backups', cid, lambda: pbs_api.scan_backup_status(cid, mgr))
        entry = pbs_api.backup_status_entry(cid)
        age = now - entry[0] if entry else 0
    # a partial scan may lack a guest's newest backup and report it older than it is
    if entry is None or not entry[2] or age >= _BACKUP_SERVE_MAX:
        return None
    out = {}
    for row in entry[1] or ():
        try:
            out[int(row.get('vmid'))] = int(row.get('last_backup_ts') or 0)
        except (TypeError, ValueError):
            continue
    return out


def _storage_rows(cid, mgr, ctype):
    """The storage overview rows of a cluster (api/clusters.py), None when unread."""
    from pegaprox.api import clusters as clusters_api
    if ctype == 'xcpng':
        return clusters_api._xcpng_storage_rows(cid, mgr)
    if ctype == 'incus':
        return clusters_api._incus_storage_rows(cid, mgr)
    rows = clusters_api.cluster_storage_resources(cid, mgr)
    return None if rows is None else clusters_api._storage_overview_rows(_series_rows(cid, 'storage', rows))


def _put_storage(fam, base, rows):
    turns = HubTurns()
    for row in _series_rows(base['cluster_id'], 'storage', rows):
        turns.take()
        # an Incus pool whose figures of its member were not read: not known, so no sample
        if row.get('active') is None:
            continue
        labels = {**base, 'node': row.get('node') or '', 'storage': row.get('storage') or '',
                  'type': row.get('type') or '', 'shared': '1' if row.get('shared') else '0'}
        if row.get('uuid'):
            labels['sr_uuid'] = row['uuid']
        _put(fam, 'pegaprox_storage_active', 1 if row.get('active') else 0, labels)
        if row.get('shared'):
            _put(fam, 'pegaprox_storage_inactive_nodes', len(row.get('inactive_on') or ()), labels)
        # the figures of a storage that is not active are pvestatd's last ones
        if row.get('active') and row.get('total') is not None:
            _put(fam, 'pegaprox_storage_used_bytes', int(row.get('used') or 0), labels)
            _put(fam, 'pegaprox_storage_total_bytes', int(row.get('total') or 0), labels)


def _put_replication(fam, base, data, now):
    turns = HubTurns()
    for job in _series_rows(base['cluster_id'], 'replication job', data.get('jobs') or ()):
        turns.take()
        jid = str(job.get('id') or '')
        if not jid:
            continue
        labels = {**base, 'job': jid, 'vmid': str(job.get('guest') or jid.split('-', 1)[0]),
                  'node': str(job.get('source') or ''), 'target': str(job.get('target') or '')}
        enabled = not job.get('disable')
        _put(fam, 'pegaprox_replication_enabled', 1 if enabled else 0, labels)
        st = data['status'].get(jid)
        if not enabled or st is None:
            continue   # a disabled job has no state to alert on, an unread source node an unknown one
        last = int(_num(st.get('last_sync')))
        fails = int(_num(st.get('fail_count')))
        _put(fam, 'pegaprox_replication_last_sync_timestamp_seconds', last, labels)
        if last > 0:
            _put(fam, 'pegaprox_replication_last_sync_age_seconds', max(0, round(now - last)), labels)
        _put(fam, 'pegaprox_replication_fail_count', fails, labels)
        failed = fails > 0 or bool(str(st.get('error') or '').strip())
        _put(fam, 'pegaprox_replication_failed', 1 if failed else 0, labels)


def _clock_state(cid, mgr, now):
    """The last clock read of the cluster when it is recent enough, else None. Older than
    the alert's own pace, a new one starts in the background."""
    from pegaprox.background import alert_events
    hit = alert_events.clock_reading(cid)
    if hit is None or not 0 <= now - hit['at'] < alert_events.CLOCK_EVERY:
        _read_in_background('clock', cid, lambda: alert_events.read_node_clocks(cid, mgr))
        hit = alert_events.clock_reading(cid)
    if hit is None or now - hit['at'] >= _CLOCK_SERVE_MAX:
        return None
    return hit


def _api_data(mgr, path, timeout=8):
    """(status, data) of a GET on the cluster API, (0, None) when nothing came back."""
    try:
        resp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json{path}", timeout=timeout)
    except Exception as e:
        logging.debug(f"[metrics] GET {path} failed: {e}")
        return 0, None
    if resp.status_code != 200:
        return resp.status_code, None
    try:
        return 200, resp.json().get('data')
    except Exception:
        return 0, None


def _last_pressure(mgr, node):
    """{rrd key: value} of the newest RRD point of a node that has pressure figures, {} when
    its RRD has none (before Proxmox VE 9), None when it did not answer. The newest one or two
    points of the hour are still being averaged and come back empty."""
    status, rows = _api_data(mgr, f"/nodes/{quote(node, safe='')}/rrddata?timeframe=hour&cf=AVERAGE")
    if status != 200 or not isinstance(rows, list):
        return None
    for row in reversed(rows):
        if not isinstance(row, dict):
            continue
        got = {k: row[k] for _r, some, full in _PRESSURE for k in (some, full)
               if isinstance(row.get(k), (int, float)) and not isinstance(row.get(k), bool)}
        if got:
            return got
    return {}


def _read_node_pressure(cid, mgr):
    now = time.time()
    try:
        nodes = mgr.get_node_status() or {}
    except Exception:
        nodes = {}
    if not nodes:
        _pressure_reads[cid] = (now, None)
        return
    online = sorted(n for n, info in nodes.items() if (info or {}).get('status') == 'online')
    ask = [n for n in online if _pressure_absent.get((cid, n), 0) <= now]
    got = run_per_node({n: (lambda node: _last_pressure(mgr, node)) for n in ask},
                       max_concurrent=_PRESSURE_PARALLEL, timeout=_PRESSURE_BUDGET) or {}
    out, failed = {}, set()
    for node in ask:
        values = got.get(node)
        if values is None:
            failed.add(node)
        elif not values:
            _pressure_absent[(cid, node)] = now + _PRESSURE_ABSENT_RETRY
        else:
            _pressure_absent.pop((cid, node), None)
            out[node] = values
    for key in [k for k in _pressure_absent if k[0] == cid and k[1] not in nodes]:
        _pressure_absent.pop(key, None)
    _pressure_reads[cid] = (now, {'nodes': out, 'failed': failed})


def _node_pressure(cid, mgr, now):
    """{'nodes': {node: {key: value}}, 'failed': {node}} of the last read when it is recent
    enough, else None."""
    hit = _pressure_reads.get(cid)
    if hit is None or not 0 <= now - hit[0] < _PRESSURE_EVERY:
        _read_in_background('pressure', cid, lambda: _read_node_pressure(cid, mgr))
        hit = _pressure_reads.get(cid)
    if hit is None or hit[1] is None or now - hit[0] >= _PRESSURE_SERVE_MAX:
        return None
    return hit[1]


def _put_pressure(fam, scope, values, labels):
    for resource, some, full in _PRESSURE:
        lbl = {**labels, 'resource': resource}
        if isinstance(values.get(some), (int, float)) and not isinstance(values.get(some), bool):
            _put(fam, f'pegaprox_{scope}_pressure_some_percent', _round_num(values[some], places=3), lbl)
        if isinstance(values.get(full), (int, float)) and not isinstance(values.get(full), bool):
            _put(fam, f'pegaprox_{scope}_pressure_full_percent', _round_num(values[full], places=3), lbl)


def _put_node_health(fam, base, mgr, names, clock, pressure):
    """Clock offset, temperature, power and pressure of each node the cluster lists."""
    temp_of = getattr(mgr, 'get_cached_node_temp', None)
    hw_of = getattr(mgr, 'get_cached_node_hardware', None)
    for name in names:
        labels = {**base, 'node': name}
        reading = (clock or {}).get('nodes', {}).get(name)
        if reading:
            _put(fam, 'pegaprox_node_clock_offset_seconds', _round_num(reading[0], places=2), labels)
        try:
            temp = temp_of(name) if callable(temp_of) else None
            hw = hw_of(name) if callable(hw_of) else None
        except Exception as e:
            logging.debug(f"[metrics] {base.get('cluster_id')}/{name} hardware cache: {e}")
            temp = hw = None
        if isinstance(temp, (int, float)) and not isinstance(temp, bool):
            _put(fam, 'pegaprox_node_temperature_celsius', _round_num(temp, places=1), labels)
        watts = hw.get('power_w') if isinstance(hw, dict) and hw.get('available') else None
        if isinstance(watts, (int, float)) and not isinstance(watts, bool):
            _put(fam, 'pegaprox_node_power_watts', _round_num(watts, places=1), labels)
        if pressure and name in pressure['nodes']:
            _put_pressure(fam, 'node', pressure['nodes'][name], labels)


def _put_qdevice(fam, base, cid, now):
    """Per node that answered the last QDevice read (core/qdevice.py), kept there for the
    QDevice view and the alert rule. A node that was not asked or did not answer has no
    series, and neither has a cluster without a QDevice."""
    from pegaprox.core import qdevice
    v = qdevice.cached(cid, now)
    if v is None or not (v['present'] or v.get('seen')):
        return
    for r in v['nodes']:
        if r['answered']:
            _put(fam, 'pegaprox_cluster_qdevice_connected', 1 if r['connected'] else 0,
                 {**base, 'node': r['node']})


def _osd_state(cid, mgr, now, ceph):
    """The last OSD read of the cluster when it is recent enough, else None, and False for a
    cluster that has not shown Ceph: neither the health probe nor a status or OSD read found
    it, so nobody probes its nodes for an OSD list here. Older than a minute, a new read
    starts in the background."""
    from pegaprox.background import alert_events
    if not (ceph or alert_events.ceph_seen(cid) or alert_events.osd_seen(cid)):
        return False
    hit = alert_events.osd_reading(cid)
    if hit is None or not 0 <= now - hit['at'] < alert_events.OSD_EVERY:
        _read_in_background('ceph_osd', cid, lambda: alert_events.ceph_osds(cid, mgr))
        hit = alert_events.osd_reading(cid)
    if hit is None or now - hit['at'] >= alert_events.OSD_SERVE_MAX:
        return None
    return hit


def _put_osds(fam, base, entry):
    turns = HubTurns()
    for oid, o in sorted(_series_rows(base['cluster_id'], 'OSD', entry['osds'].items())):
        turns.take()
        labels = {**base, 'osd': f'osd.{oid}', 'host': o['host']}
        if o['apply'] is not None:
            _put(fam, 'pegaprox_ceph_osd_apply_latency_seconds', _round_num(o['apply'] / 1000, places=4), labels)
        if o['commit'] is not None:
            _put(fam, 'pegaprox_ceph_osd_commit_latency_seconds', _round_num(o['commit'] / 1000, places=4), labels)


def _put_own_replication(fam, clusters, now):
    """Per replication job of PegaProx whose source cluster is registered, connected or not:
    the database knows its runs either way."""
    from pegaprox.background.alert_events import own_replications
    names = {cid: getattr(getattr(mgr, 'config', None), 'name', cid) or cid for cid, mgr in clusters}
    for j in own_replications(now) or ():
        if j['source'] not in names:
            continue
        labels = {'cluster_id': j['source'], 'cluster': names[j['source']], 'job': j['id'],
                  'vmid': j['vmid'], 'target_cluster_id': j['target'],
                  'target_cluster': names.get(j['target'], j['target'])}
        _put(fam, 'pegaprox_cross_cluster_replication_active', 1 if j['enabled'] and not j['held'] else 0, labels)
        _put(fam, 'pegaprox_cross_cluster_replication_interval_seconds', j['interval'], labels)
        if j['success']:
            _put(fam, 'pegaprox_cross_cluster_replication_last_success_age_seconds',
                 max(0, round(now - j['success'])), labels)
        _put(fam, 'pegaprox_cross_cluster_replication_failed', 1 if j['last_status'] == 'error' else 0, labels)


def _guest_tags(cid, vms):
    """{vmid: [tag, ...]} sorted and cut to _GUEST_TAGS_MAX, from the rows the scrape read and
    PegaProx's own tags (one query per cluster), merged as the tag views merge them."""
    from pegaprox.background.alert_events import guest_tags
    out = {}
    turns = HubTurns()          # ten tags are kept, but every tag of the guest is sorted first
    for vmid, tags in guest_tags(cid, vms).items():
        turns.take()
        kept = sorted(t[:64] for t in tags if t)[:_GUEST_TAGS_MAX]
        if kept:
            out[vmid] = kept
    return out


def _incus_apt_due(cid, mgr, members, now):
    """Start the background read of the APT state of the members of an Incus cluster that
    are due, at most _INCUS_APT_READS of them, unless one for this cluster runs already.
    Not on a standby: the active reads the same members."""
    names = set(members)
    with _incus_apt_lock:
        for gone in [c for c in _incus_apt if c not in cluster_managers]:
            del _incus_apt[gone]
        held = _incus_apt.setdefault(cid, {})
        for m in [m for m in held if m not in names]:
            del held[m]
        seen = dict(held)
    if not ha.is_active():
        return

    def due(m):
        at, value = seen.get(m, (None, None))
        if at is None:
            return True
        return now - at >= (_INCUS_APT_RETRY if value is None else _APT_UPDATE_CACHE_TTL)
    picked = sorted((m for m in names if due(m)), key=lambda m: (m in seen, seen.get(m, (0, 0))[0], m))
    picked = picked[:_INCUS_APT_READS]
    if not picked:
        return

    def read_one(m):
        try:
            got = mgr.get_node_apt_updates(m)
            value = None if getattr(got, 'unavailable', False) else (1 if got else 0)
        except Exception as e:
            logging.debug(f"[metrics] {cid}/{m} apt update check failed: {e}")
            value = None
        with _incus_apt_lock:
            _incus_apt.setdefault(cid, {})[m] = (time.time(), value)
        return True

    def read():
        # MK Dec 2026 - the members side by side: one SSH read each, and one that does not
        # answer holds up none of the others (left unread, due again at the next scrape)
        from pegaprox.core.incus_ssh import APT_PLAN_TIMEOUT
        from pegaprox.utils.concurrent import run_concurrent
        done = run_concurrent([lambda m=m: read_one(m) for m in picked], timeout=APT_PLAN_TIMEOUT + 30)
        # one cut at the deadline is killed before it wrote anything: its old value is no
        # current one (GreenletExit passes the except of read_one)
        at = time.time()
        with _incus_apt_lock:
            held = _incus_apt.setdefault(cid, {})
            for m, ok in zip(picked, done):
                if ok is not True:
                    held[m] = (at, None)
    _read_in_background('incus_apt', cid, read)


def _incus_apt_available(cid, member, now):
    """1 or 0 of the last read of an Incus member's APT state, None when there is none,
    it failed or it is too old."""
    with _incus_apt_lock:
        at, value = (_incus_apt.get(cid) or {}).get(member, (None, None))
    if at is None or value is None or now - at >= _INCUS_APT_SERVE_MAX:
        return None
    return value


def _node_apt_updates_available(cid, mgr, node):
    """Return 1 when any APT update is available on a node, otherwise 0.

    The Proxmox endpoint is read-only, but it can still be expensive across
    larger clusters. Cache per node briefly so frequent scrapes stay cheap.
    MK Jan 2027 - read beside the scrape, one reader per cluster (_read_apt_updates), and
    answered from the last read, 0 before the first: made in the scrape, a node that let its
    answer out a byte at a time held every scrape, and each one took a request slot.
    """
    if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
        return None

    key = (cid, node)
    now = time.time()
    with _apt_update_cache_lock:
        cached = _apt_update_cache.get(key)
        if cached and now - cached.get('at', 0) < _APT_UPDATE_CACHE_TTL:
            return cached.get('available', 0)
        _apt_update_due.setdefault(cid, set()).add(node)
    _read_in_background('apt', cid, lambda: _read_apt_updates(cid, mgr))
    with _apt_update_cache_lock:
        cached = _apt_update_cache.get(key)
    return cached.get('available', 0) if cached else 0


def _read_apt_updates(cid, mgr):
    """The APT reads of the nodes of `cid` that scrapes found due, one node after the other,
    until none is left. A failed read counts as no update, as it did in the scrape."""
    while True:
        with _apt_update_cache_lock:
            # a scrape during a read found the node due as well: read once
            now = time.time()
            due = sorted(n for n in _apt_update_due.pop(cid, ())
                         if now - (_apt_update_cache.get((cid, n)) or {}).get('at', 0) >= _APT_UPDATE_CACHE_TTL)
        if not due:
            return
        for node in due:
            try:
                available = 1 if mgr.get_node_apt_updates(node) else 0
            except Exception as e:
                logging.debug(f"[metrics] {cid}/{node} apt update check failed: {e}")
                available = 0
            with _apt_update_cache_lock:
                _apt_update_cache[(cid, node)] = {'at': time.time(), 'available': available}


# MK Sep 2026 (#818) - tokens we have already said the warning about, so a 15-second
# scrape interval does not turn one warning into 5 760 a day. Keyed by the token id
# from our own table, so nothing a caller invents lands in here, and it is rebuilt on
# restart which is exactly when an operator wants to see it again.
_metrics_perm_announced = set()

# MK Dec 2026 (#1133) - the same for a refused token. With metrics_public on the token is
# looked at first, so one whose owner is disabled or no longer an admin is refused on every
# scrape while the scrape itself still answers 200. Token id -> the line said last; it is
# said again when the reason changes or after the token got in between. The line names the
# owner too, so an id a later token gets again is not kept quiet.
_metrics_refusal_said = {}


def _say_refused(info, line):
    tid = info.get('token_id')
    if _metrics_refusal_said.get(tid) != line:
        _metrics_refusal_said[tid] = line
        logging.warning(line)


def _auth_ok():
    """Allow a scrape when one of these holds:

      (a) metrics_public = true
      (b) the bearer token is an ADMIN-role token whose owner is still an enabled admin
      (c) MK Sep 2026 (#818) - the token carries `metrics.view`

    NS Aug 2026 (Aikido pentest): /api/metrics emits cluster-wide, cross-tenant infra gauges
    (node status, quorum, CPU, VM counts across every cluster). Mere token validity is not
    enough — a viewer/tenant-scoped token would otherwise scrape all tenants' operational data.
    That is why (b) demands the admin role rather than any valid token.

    (c) does not weaken that: it is a permission nobody holds unless an admin grants it, it is
    in no builtin role, and the UI says out loud at the point of granting that it is not
    tenant-scoped. What it buys is the thing #818 asked for - a monitoring account that can
    scrape and do nothing else, instead of an admin token in a Prometheus config file.

    The permission is resolved through build_authz_user(), not off the stored account: a token
    is capped by its own role AND by what its owner holds today, and reading the account
    directly would let an admin-owned, viewer-capped token through.

    MK Dec 2026 (#1133) - says how: 'token' for (b) and (c), 'public' where only (a) lets the
    scrape in, False when it is refused. The host series go to a scraper that named itself
    only (_put_host), so with metrics_public on a token is still looked at.
    """
    settings = load_server_settings()
    if _token_ok():
        return 'token'
    return 'public' if settings.get('metrics_public', False) else False


def _token_ok():
    """(b) or (c) of _auth_ok: the bearer token of the request may scrape."""
    auth = request.headers.get('Authorization', '')
    # MK Jan 2027 - read as require_auth and the portal_only hook read it (_request_accounts):
    # "Bearer  pgx_..." went past the hook as no token at all and was validated here
    if auth.startswith('Bearer pgx_'):
        token = auth[7:]
        try:
            info = validate_api_token(token)
            # sec (audit): this route has no @require_auth, so it never ran the decorator's
            # account-exists / account-enabled checks. validate_api_token only looks at revoked +
            # expires_at, and disabling a user does NOT revoke their tokens — so a disabled or
            # demoted admin kept scraping every cluster's inventory. Re-check the owner here.
            if info:
                try:
                    owner = get_db().get_user(info.get('user'))
                except Exception:
                    owner = None
                # a mirror of another federation member with the federation off here
                # counts as disabled, as it does for every require_auth route
                from pegaprox.utils.auth import mirror_switched_off
                if not (owner and owner.get('enabled', True)) or mirror_switched_off(owner):
                    _say_refused(info, f"[metrics] rejected token for '{info.get('user')}' - "
                                       "account is gone or disabled")
                    return False
                # the next check of require_auth, not left to the hook in front of this route
                from pegaprox.utils.rbac import portal_only_holds
                if portal_only_holds(owner):
                    _say_refused(info, f"[metrics] rejected token for '{info.get('user')}' - "
                                       "account is kept to the Client Portal")
                    return False
                if info.get('role') == ROLE_ADMIN:
                    # an owner a tenant override lowers is not an admin here either (#1028)
                    from pegaprox.utils.rbac import acts_as_admin
                    if acts_as_admin(owner):
                        _metrics_refusal_said.pop(info.get('token_id'), None)
                        return True
                    _say_refused(info, f"[metrics] rejected admin token for '{info.get('user')}' - "
                                       "owner is no longer admin")
                    return False
                # neither refusal above holds any more
                _metrics_refusal_said.pop(info.get('token_id'), None)
                # (c) #818
                try:
                    if has_permission(build_authz_user(info.get('user'), info), 'metrics.view'):
                        tid = info.get('token_id')
                        if tid not in _metrics_perm_announced:
                            _metrics_perm_announced.add(tid)
                            logging.warning(
                                f"[metrics] token '{info.get('token_name')}' of "
                                f"'{info.get('user')}' scrapes /api/metrics via metrics.view - "
                                "this endpoint is NOT tenant-scoped and exposes every cluster")
                        return True
                except Exception as e:
                    logging.debug(f"[metrics] metrics.view check failed: {e}")
        except Exception as e:
            logging.debug(f"[metrics] token validate failed: {e}")
    return False


@bp.route('/api/metrics', methods=['GET'])
def prometheus_metrics():
    access = _auth_ok()
    if not access:
        return Response(
            '# unauthorized - use an admin API token, a token with the metrics.view '
            'permission, or enable metrics_public\n',
            status=401, mimetype='text/plain; version=0.0.4'
        )

    out = []
    emit = out.append

    # ── PegaProx self metrics ──
    emit('# HELP pegaprox_info Build information')
    emit('# TYPE pegaprox_info gauge')
    try:
        from pegaprox.constants import PEGAPROX_VERSION, PEGAPROX_BUILD
        out.extend(_sample('pegaprox_info', 1, {'version': PEGAPROX_VERSION, 'build': PEGAPROX_BUILD}))
    except Exception:
        pass

    emit('# HELP pegaprox_scrape_timestamp_seconds Unix time of this scrape')
    emit('# TYPE pegaprox_scrape_timestamp_seconds gauge')
    out.extend(_sample('pegaprox_scrape_timestamp_seconds', f'{time.time():.0f}'))

    # ── Session + auth state ──
    with sessions_lock:
        sessions = getattr(auth_state, 'active_sessions', active_sessions)
        sess_total = len(sessions)
        active_users = set()
        for s in sessions.values():
            u = s.get('user', '?')
            if u and u != '?':
                active_users.add(u)
    emit('# HELP pegaprox_sessions_active Currently authenticated sessions')
    emit('# TYPE pegaprox_sessions_active gauge')
    out.extend(_sample('pegaprox_sessions_active', sess_total))
    emit('# HELP pegaprox_users_logged_in Unique PegaProx users with an active session')
    emit('# TYPE pegaprox_users_logged_in gauge')
    out.extend(_sample('pegaprox_users_logged_in', len(active_users)))

    try:
        users = load_users(readonly=True) or {}
        enabled_users = sum(1 for u in users.values() if u.get('enabled', True))
        emit('# HELP pegaprox_users_total Configured PegaProx user accounts')
        emit('# TYPE pegaprox_users_total gauge')
        out.extend(_sample('pegaprox_users_total', len(users)))
        emit('# HELP pegaprox_users_enabled Enabled PegaProx user accounts')
        emit('# TYPE pegaprox_users_enabled gauge')
        out.extend(_sample('pegaprox_users_enabled', enabled_users))
    except Exception as e:
        logging.debug(f"[metrics] user stats failed: {e}")

    # ── Clusters ──
    emit('# HELP pegaprox_cluster_connected 1 if PegaProx can reach the cluster API')
    emit('# TYPE pegaprox_cluster_connected gauge')
    emit('# HELP pegaprox_cluster_nodes_total Node count per cluster')
    emit('# TYPE pegaprox_cluster_nodes_total gauge')
    emit('# HELP pegaprox_cluster_nodes_online Online node count')
    emit('# TYPE pegaprox_cluster_nodes_online gauge')
    emit('# HELP pegaprox_cluster_vms_total VMs/CTs per cluster')
    emit('# TYPE pegaprox_cluster_vms_total gauge')
    emit('# HELP pegaprox_cluster_vms_running Running VMs/CTs per cluster')
    emit('# TYPE pegaprox_cluster_vms_running gauge')
    emit('# HELP pegaprox_cluster_quorum_held 1 if quorum is currently held')
    emit('# TYPE pegaprox_cluster_quorum_held gauge')

    emit('# HELP pegaprox_node_cpu_percent CPU usage percent per node')
    emit('# TYPE pegaprox_node_cpu_percent gauge')
    emit('# HELP pegaprox_node_mem_percent Memory usage percent per node')
    emit('# TYPE pegaprox_node_mem_percent gauge')
    emit('# HELP pegaprox_node_uptime_seconds Node uptime in seconds')
    emit('# TYPE pegaprox_node_uptime_seconds gauge')
    emit('# HELP pegaprox_node_online 1 if the node is online')
    emit('# TYPE pegaprox_node_online gauge')
    emit('# HELP pegaprox_node_apt_updates_available 1 if any APT package update is available on the node')
    emit('# TYPE pegaprox_node_apt_updates_available gauge')

    emit('# HELP pegaprox_guest_running 1 if the VM or LXC container is running')
    emit('# TYPE pegaprox_guest_running gauge')
    emit('# HELP pegaprox_guest_cpu_percent CPU usage percent per VM or LXC container')
    emit('# TYPE pegaprox_guest_cpu_percent gauge')
    emit('# HELP pegaprox_guest_mem_used_bytes Memory used by a VM or LXC container')
    emit('# TYPE pegaprox_guest_mem_used_bytes gauge')
    emit('# HELP pegaprox_guest_mem_total_bytes Configured memory limit for a VM or LXC container')
    emit('# TYPE pegaprox_guest_mem_total_bytes gauge')
    emit('# HELP pegaprox_guest_mem_percent Memory usage percent per VM or LXC container')
    emit('# TYPE pegaprox_guest_mem_percent gauge')
    emit('# HELP pegaprox_guest_disk_used_bytes Disk bytes used by a VM or LXC container')
    emit('# TYPE pegaprox_guest_disk_used_bytes gauge')
    emit('# HELP pegaprox_guest_disk_total_bytes Configured disk size for a VM or LXC container')
    emit('# TYPE pegaprox_guest_disk_total_bytes gauge')
    emit('# HELP pegaprox_guest_disk_percent Disk usage percent per VM or LXC container')
    emit('# TYPE pegaprox_guest_disk_percent gauge')
    emit('# HELP pegaprox_guest_network_receive_bytes_total Cumulative network bytes received by a VM or LXC container')
    emit('# TYPE pegaprox_guest_network_receive_bytes_total counter')
    emit('# HELP pegaprox_guest_network_transmit_bytes_total Cumulative network bytes transmitted by a VM or LXC container')
    emit('# TYPE pegaprox_guest_network_transmit_bytes_total counter')
    emit('# HELP pegaprox_guest_disk_read_bytes_total Bytes a VM or LXC container read from its disks since it started')
    emit('# TYPE pegaprox_guest_disk_read_bytes_total counter')
    emit('# HELP pegaprox_guest_disk_write_bytes_total Bytes a VM or LXC container wrote to its disks since it started')
    emit('# TYPE pegaprox_guest_disk_write_bytes_total counter')
    emit('# HELP pegaprox_guest_uptime_seconds Uptime in seconds for a VM or LXC container')
    emit('# TYPE pegaprox_guest_uptime_seconds gauge')
    # Ceph (#540) — only emitted for clusters that actually run Ceph
    emit('# HELP pegaprox_ceph_health_status Ceph cluster health (0=OK, 1=WARN, 2=ERR, 3=unknown)')
    emit('# TYPE pegaprox_ceph_health_status gauge')
    emit('# HELP pegaprox_ceph_osd_up Number of Ceph OSDs currently up')
    emit('# TYPE pegaprox_ceph_osd_up gauge')
    emit('# HELP pegaprox_ceph_osd_in Number of Ceph OSDs currently in')
    emit('# TYPE pegaprox_ceph_osd_in gauge')

    now = time.time()
    fam = {name: [] for name, _t, _h in _ESTATE_FAMILIES + _HEALTH_FAMILIES + _DR_FAMILIES}

    # a scrape walks every cluster over the API; copy the dict so a cluster
    # registered mid-scrape can't break the whole exposition
    clusters = list(cluster_managers.items())
    for cid, mgr in clusters:
        cname = getattr(getattr(mgr, 'config', None), 'name', cid) or cid
        base = {'cluster_id': cid, 'cluster': cname}
        connected = 1 if getattr(mgr, 'is_connected', False) else 0
        out.extend(_sample('pegaprox_cluster_connected', connected, base))
        if not connected:
            continue
        ctype = getattr(mgr, 'cluster_type', 'proxmox')

        # Node counts + per-node stats
        node_names = []
        try:
            node_status = mgr.get_node_status()
            if ctype == 'incus' and getattr(node_status, 'unavailable', False):
                # the members were not read: no node series this scrape rather than "0 online"
                raise LookupError(f"the members were not read: {getattr(node_status, 'text', '')}")
            node_status = node_status or {}
            node_names = sorted(node_status)
            nodes_total = len(node_status)
            nodes_online = 0
            if ctype == 'incus':
                _incus_apt_due(cid, mgr, [n for n, i in node_status.items() if i.get('status') == 'online'],
                               now)
            for name, info in node_status.items():
                is_online = (info.get('status') == 'online') or (not info.get('offline', False))
                if is_online:
                    nodes_online += 1
                nlabels = {**base, 'node': name}
                out.extend(_sample('pegaprox_node_online', 1 if is_online else 0, nlabels))
                out.extend(_sample('pegaprox_node_cpu_percent',
                                   _round_num(info.get('cpu_percent', _num(info.get('cpu', 0)) * 100)),
                                   nlabels))
                out.extend(_sample('pegaprox_node_mem_percent',
                                   _round_num(info.get('mem_percent', 0)), nlabels))
                out.extend(_sample('pegaprox_node_uptime_seconds',
                                   _num(info.get('uptime', 0)), nlabels))
                if ctype == 'incus':
                    # an offline member is not known to be up to date: no sample
                    apt_available = _incus_apt_available(cid, name, now) if is_online else None
                else:
                    apt_available = _node_apt_updates_available(cid, mgr, name) if is_online else 0
                if apt_available is not None:
                    out.extend(_sample('pegaprox_node_apt_updates_available', apt_available, nlabels))
            out.extend(_sample('pegaprox_cluster_nodes_total', nodes_total, base))
            out.extend(_sample('pegaprox_cluster_nodes_online', nodes_online, base))
            # Quorum: >50% online
            quorum = 1 if nodes_online * 2 > nodes_total else 0
            out.extend(_sample('pegaprox_cluster_quorum_held', quorum, base))
        except Exception as e:
            logging.debug(f"[metrics] {cid} node stats failed: {e}")

        # Ceph health (#540) — best-effort; get_ceph_health_summary returns None when
        # the cluster has no Ceph, so no ceph_* series are emitted for those clusters.
        # One SSH probe per cluster per scrape, consistent with the apt-updates metric.
        # MK Sep 2026 (#625) - not from a PegaProx standby, like the metrics collector:
        # ceph -s goes over SSH, the active reads the same nodes already, and a host key
        # pinned here lands in the known_hosts file the next sync replaces. A standby
        # scrape then has no ceph series, as for a cluster without Ceph.
        ceph = None
        try:
            ceph = (mgr.get_ceph_health_summary()
                    if ha.is_active() and hasattr(mgr, 'get_ceph_health_summary') else None)
            if ceph:
                _cmap = {'HEALTH_OK': 0, 'HEALTH_WARN': 1, 'HEALTH_ERR': 2}
                out.extend(_sample('pegaprox_ceph_health_status', _cmap.get(ceph.get('status'), 3), base))
                out.extend(_sample('pegaprox_ceph_osd_up', _num(ceph.get('osd_up', 0)), base))
                out.extend(_sample('pegaprox_ceph_osd_in', _num(ceph.get('osd_in', 0)), base))
        except Exception as e:
            logging.debug(f"[metrics] {cid} ceph health failed: {e}")
        if ctype == 'proxmox':
            try:
                osd = _osd_state(cid, mgr, now, ceph)
            except Exception as e:
                logging.debug(f"[metrics] {cid} ceph osd latency failed: {e}")
                osd = None
            if osd is not False:
                _put(fam, 'pegaprox_cluster_source_up', 0 if osd is None else 1, {**base, 'source': 'ceph_osd'})
                if osd:
                    _put_osds(fam, base, osd)

        if ctype in ('proxmox', 'xcpng', 'incus'):
            try:
                srows = _storage_rows(cid, mgr, ctype)
            except Exception as e:
                logging.debug(f"[metrics] {cid} storage failed: {e}")
                srows = None
            # MK Dec 2026 - an Incus pool whose member figures were not read is a partial read
            partial = ctype == 'incus' and any(r.get('active') is None for r in srows or ())
            _put(fam, 'pegaprox_cluster_source_up', 0 if srows is None or partial else 1,
                 {**base, 'source': 'storage'})
            _put_storage(fam, base, srows or ())
        last_backup = None
        if ctype == 'proxmox':
            try:
                repl = _replication_state(cid, mgr, now)
                if repl is not None:
                    _put_replication(fam, base, repl, now)
            except Exception as e:
                logging.debug(f"[metrics] {cid} replication failed: {e}")
                repl = None
            _put(fam, 'pegaprox_cluster_source_up', 1 if repl is not None and not repl.get('failed') else 0,
                 {**base, 'source': 'replication'})
            try:
                last_backup = _last_backups(cid, mgr, now)
            except Exception as e:
                logging.debug(f"[metrics] {cid} backup ages failed: {e}")
            _put(fam, 'pegaprox_cluster_source_up', 0 if last_backup is None else 1,
                 {**base, 'source': 'backups'})
        clock = pressure = None
        if ctype == 'proxmox':
            try:
                clock = _clock_state(cid, mgr, now)
            except Exception as e:
                logging.debug(f"[metrics] {cid} clock failed: {e}")
            _put(fam, 'pegaprox_cluster_source_up',
                 1 if clock is not None and len(clock['nodes']) == len(clock['online']) else 0,
                 {**base, 'source': 'clock'})
            try:
                pressure = _node_pressure(cid, mgr, now)
            except Exception as e:
                logging.debug(f"[metrics] {cid} node pressure failed: {e}")
            _put(fam, 'pegaprox_cluster_source_up', 1 if pressure is not None and not pressure['failed'] else 0,
                 {**base, 'source': 'node_pressure'})
        _put_node_health(fam, base, mgr, node_names, clock, pressure)
        if ctype == 'proxmox':
            try:
                _put_qdevice(fam, base, cid, now)
            except Exception as e:
                logging.debug(f"[metrics] {cid} qdevice failed: {e}")

        # VM counts
        try:
            vms = []
            if hasattr(mgr, 'get_vm_resources'):
                vms = mgr.get_vm_resources()
                if getattr(vms, 'unavailable', False) is True:
                    # the guest list did not answer: no counts this scrape rather than
                    # "0 running", which an alert on the series reads as every guest down
                    continue
                vms = vms or []
            elif hasattr(mgr, 'get_resources'):
                vms = [r for r in (mgr.get_resources() or []) if r.get('type') in ('qemu', 'lxc')]
            out.extend(_sample('pegaprox_cluster_vms_total', len(vms), base))
            running = sum(1 for v in vms if v.get('status') == 'running')
            out.extend(_sample('pegaprox_cluster_vms_running', running, base))
            vms = _series_rows(cid, 'guest', vms)
            try:
                tags = _guest_tags(cid, vms)
            except Exception as e:
                logging.debug(f"[metrics] {cid} guest tags failed: {e}")
                tags = {}

            turns = HubTurns()
            for v in vms:
                turns.take()
                vmid = v.get('vmid', '')
                labels = {
                    **base,
                    'node': v.get('node', ''),
                    'type': _resource_type_label(v.get('type')),
                    'vmid': vmid,
                    'name': v.get('name') or v.get('hostname') or str(vmid),
                }
                mem_used = _num(v.get('mem', 0))
                mem_total = _num(v.get('maxmem', 0))
                disk_used = _num(v.get('disk', 0))
                disk_total = _num(v.get('maxdisk', 0))
                out.extend(_sample('pegaprox_guest_running', 1 if v.get('status') == 'running' else 0, labels))
                out.extend(_sample('pegaprox_guest_cpu_percent',
                                   _round_num(v.get('cpu_percent', _num(v.get('cpu', 0)) * 100)),
                                   labels))
                out.extend(_sample('pegaprox_guest_mem_used_bytes', mem_used, labels))
                out.extend(_sample('pegaprox_guest_mem_total_bytes', mem_total, labels))
                out.extend(_sample('pegaprox_guest_mem_percent',
                                   _round_num(v.get('mem_percent', _pct(mem_used, mem_total))),
                                   labels))
                out.extend(_sample('pegaprox_guest_disk_used_bytes', disk_used, labels))
                out.extend(_sample('pegaprox_guest_disk_total_bytes', disk_total, labels))
                out.extend(_sample('pegaprox_guest_disk_percent',
                                   _round_num(v.get('disk_percent', _pct(disk_used, disk_total))),
                                   labels))
                out.extend(_sample('pegaprox_guest_network_receive_bytes_total', _num(v.get('netin', 0)), labels))
                out.extend(_sample('pegaprox_guest_network_transmit_bytes_total', _num(v.get('netout', 0)), labels))
                # /cluster/resources counts these since the guest started; a cluster type
                # that does not report them gets no series rather than a zero
                if 'diskread' in v:
                    out.extend(_sample('pegaprox_guest_disk_read_bytes_total', _num(v.get('diskread')), labels))
                if 'diskwrite' in v:
                    out.extend(_sample('pegaprox_guest_disk_write_bytes_total', _num(v.get('diskwrite')), labels))
                out.extend(_sample('pegaprox_guest_uptime_seconds', _num(v.get('uptime', 0)), labels))
                for tag in tags.get(int(vmid), ()) if str(vmid).isdigit() else ():
                    _put(fam, 'pegaprox_guest_tag_info', 1, {**base, 'vmid': vmid, 'tag': tag})
                if v.get('status') == 'running':
                    _put_pressure(fam, 'guest', v, labels)
                if last_backup is not None and v.get('type') in ('qemu', 'lxc') and not v.get('template'):
                    try:
                        ts = last_backup.get(int(vmid), 0)
                    except (TypeError, ValueError):
                        continue
                    _put(fam, 'pegaprox_guest_last_backup_timestamp_seconds', ts, labels)
                    if ts:
                        _put(fam, 'pegaprox_guest_last_backup_age_seconds', max(0, round(now - ts)), labels)
        except Exception as e:
            logging.debug(f"[metrics] {cid} vm list failed: {e}")

    try:
        _put_own_replication(fam, clusters, now)
    except Exception as e:
        logging.debug(f"[metrics] own replication jobs failed: {e}")

    _put_host(fam, named=access != 'public')

    for name, mtype, help_text in _ESTATE_FAMILIES + _HEALTH_FAMILIES + _DR_FAMILIES + _HOST_FAMILIES:
        emit(f'# HELP {name} {help_text}')
        emit(f'# TYPE {name} {mtype}')
        out.extend(fam[name])

    # MK Dec 2026 - the virtual IP of the HA group, this instance's part: one series per
    # address family it is set for. Scraping the virtual IP gives the leader's, scraping each
    # member shows who holds it. That is HA state of this instance like the host series, so
    # an anonymous scrape metrics_public lets in gets the families and no series
    vip = {}
    if access != 'public':
        try:
            from pegaprox.core import ha_vip
            vip = ha_vip.metrics()
        except Exception as e:
            logging.debug(f"[metrics] virtual IP failed: {e}")
            vip = {}
    emit('# HELP pegaprox_ha_vip_held 1 if this instance holds the virtual IP of its HA group')
    emit('# TYPE pegaprox_ha_vip_held gauge')
    for family, (held, _conflict) in sorted(vip.items()):
        out.extend(_sample('pegaprox_ha_vip_held', held, {'family': family}))
    emit('# HELP pegaprox_ha_vip_conflict 1 if another host answers for the virtual IP this '
         'instance holds or should hold')
    emit('# TYPE pegaprox_ha_vip_conflict gauge')
    for family, (_held, conflict) in sorted(vip.items()):
        out.extend(_sample('pegaprox_ha_vip_conflict', conflict, {'family': family}))

    # ── PBS backup servers ──
    if pbs_managers:
        emit('# HELP pegaprox_pbs_connected 1 if PBS is reachable')
        emit('# TYPE pegaprox_pbs_connected gauge')
        for pid, pmgr in pbs_managers.items():
            labels = {'pbs_id': pid, 'pbs': getattr(pmgr, 'name', '') or pid}
            out.extend(_sample('pegaprox_pbs_connected',
                               1 if getattr(pmgr, 'connected', False) else 0, labels))

    # ── VMware/ESXi ──
    if vmware_managers:
        emit('# HELP pegaprox_esxi_connected 1 if ESXi/vCenter is reachable')
        emit('# TYPE pegaprox_esxi_connected gauge')
        for vid, vmgr in vmware_managers.items():
            labels = {'esxi_id': vid, 'host': getattr(vmgr, 'host', '') or vid}
            out.extend(_sample('pegaprox_esxi_connected',
                               1 if getattr(vmgr, 'connected', False) else 0, labels))

    return Response(_in_pieces(out), mimetype='text/plain; version=0.0.4; charset=utf-8')
