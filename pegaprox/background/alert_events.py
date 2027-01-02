# -*- coding: utf-8 -*-
"""
PegaProx Event Alerts - Layer 7
Failed Proxmox tasks, Ceph health, slow Ceph OSDs, replication, PegaProx's own
replication jobs past their RPO, stale snapshots, guests without a backup job, ZFS pools
in trouble, node clocks that drift, guests in a restart loop, a QDevice that is not
connected and a QNetd host that is down.

The metric rules in alerts.py compare a number on every tick and send again after each
cooldown for as long as it stays over the line. The rules here watch a condition: one
message when it starts, one when it clears, nothing on the polls in between. The open
active_alerts row of a condition is what remembers that it was said, so a restart does
not say it again, and a mute holds a condition back until the mute runs out.

What it reads, per cluster that has such a rule:
  - one /cluster/tasks per tick, compared from a cursor on
  - one /cluster/ceph/status per tick where Ceph answers (a cluster without it is asked
    again after CEPH_RETRY), shared with the Ceph overview of all clusters (api/ceph.py)
    and the cluster health score (api/clusters.py) for CEPH_FRESH seconds, whichever
    asked last
  - /cluster/replication plus one status read per source node every REPLICATION_EVERY
  - the snapshot list of each guest once after a start, SNAPSHOT_READS_PER_TICK per tick,
    then only for a guest whose snapshot task shows up in the task list
  - /cluster/backup-info/not-backed-up every BACKUP_EVERY, shared with the overview of
    guests without a backup job (api/clusters.py), whichever asked last
  - the ZFS pool list of every online node every ZFS_EVERY, and `zpool status` of a pool
    (/nodes/<n>/disks/zfs/<pool>) while it is not ONLINE or shows errors, else every
    ZFS_DETAIL_EVERY, at most ZFS_DETAILS_PER_PASS per cluster and pass
  - /nodes/<n>/time of every online node every CLOCK_EVERY, shared with the Prometheus
    exporter (api/metrics_exporter.py), whichever asked last
  - restart loops need no read of their own: the start and reboot tasks of the task list
    above, kept per guest for RESTART_WINDOW_MAX minutes
  - /cluster/status and /cluster/config/qdevice of each node that can be asked, at most
    every qdevice.FRESH seconds, shared with the QDevice view of the UI (core/qdevice.py)
  - nothing of the cluster for a QNetd host: the status core/qnetd.py keeps of every host a
    cluster is attached to, refreshed in the background every qnetd.REFRESH_EVERY
  - nothing of the cluster for its OCFS2 domains either: the status background/ocfs2_health.py
    keeps of each, from its own looks every ocfs2_health.INTERVAL
  - /nodes/<n>/ceph/osd, the CRUSH tree with the latencies of every OSD, through one node
    that has Ceph, at most every OSD_EVERY, shared with the Prometheus exporter
  - PegaProx's own replication jobs (cross_cluster_replications, the ones behind the
    recovery plans included) need nothing from a cluster: one query per tick for all of
    them, and a source cluster out of reach is still watched
  - restore tests need the guest list above and one query per cluster and tick of the
    last result of each guest (restore_test_marks, core/recovery.py)
Nothing here asks a cluster per guest on every tick. Only the active instance runs any
of it (alerts.alert_check_loop, #625); active_alerts is a table of its own, so after a
takeover a condition that still holds is said once more by the new active.
MK Oct 2026

MK Dec 2026 - an Incus cluster (#542, phase 4b) serves INCUS_METRICS, read by _read_incus:
  - the task list is what the manager holds of the operations (core/incus_tasks.py): its
    own for DONE_KEPT_S, the cluster's as the last listing had them. Incus keeps no task log,
    so an operation started outside PegaProx that ended between two listings is not seen.
    While that listing was not read, or is old, no task rule changes anything
  - the snapshot list of each guest as above, one call each, and again every
    SNAPSHOT_INCUS_REREAD: a snapshot Incus deletes on its own (snapshots.expiry) or one
    deleted with the CLI leaves no task to see
  - a backup job is a scheduled backup task of PegaProx (scheduled_tasks, one query every
    BACKUP_EVERY): Incus has no backup schedule of its own
  - incus_warning: what Incus warns about itself (core/incus_warnings.py, read with the
    members), one incident per warning, the heartbeat warnings of one member as one (about
    that member, the early sign of a member that goes down). A list a restricted
    certificate may not read is unread, not one without warnings
Every other metric on an Incus cluster records that it is not available there.
"""

import html as html_lib
import json
import logging
import re
import threading
import time
import uuid
from datetime import datetime
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import qdevice
from pegaprox.core.db import get_db
from pegaprox.utils.concurrent import run_concurrent, run_per_node
from pegaprox.utils import zpool

try:
    import re._parser as _re_parser
except ImportError:  # python < 3.11
    import sre_parse as _re_parser


EVENT_METRICS = ('task_failed', 'ceph_health', 'replication', 'snapshot_age', 'backup_coverage',
                 'zfs_health', 'clock_drift', 'restart_loop', 'qdevice', 'ceph_osd_latency',
                 'replication_rpo', 'restore_test_age', 'qnetd', 'ocfs2_health', 'site_recovery',
                 'incus_warning')
# MK Dec 2026 - what an Incus cluster serves of them (module docstring, #542)
INCUS_METRICS = ('task_failed', 'restart_loop', 'snapshot_age', 'backup_coverage', 'incus_warning')
# the rules that leave out the guests tagged like this
TAGGED_OUT = ('backup_coverage', 'restore_test_age')
# the rules that have no number to set; a threshold sent along is ignored
_NO_THRESHOLD = ('task_failed', 'qdevice', 'qnetd')
# the rules that read PegaProx's database only: they go on while their cluster is out of reach
# (a QNetd host is no part of the cluster: what is known of it is kept in this process; the
# OCFS2 status as well, and a domain the loop could not reach reads as unknown there)
# (site_recovery: the duty to the copies a failover left on this cluster, kept in the plan
# rows, #806 - most needed while the cluster is the one that is gone)
DB_ONLY = ('replication_rpo', 'qnetd', 'ocfs2_health', 'site_recovery')

# the fields a matching decision rests on; a rule whose one of these changed starts over
MATCH_FIELDS = ('metric', 'target_type', 'target_id', 'threshold', 'task_type', 'task_status',
                'task_warnings', 'snapshot_ignore_policy', 'backup_exclude_tags',
                'restart_window_minutes')

TASK_LOOKBACK = 24 * 3600     # how far back a rule looks the first time it reads a cluster
TASK_OVERLAP = 300            # pmxcfs hands on the tasks of other nodes late: read behind the cursor
CEPH_RETRY = 1800
CEPH_PROBE_NODES = 10
CEPH_FRESH = 30               # a status read this recent serves the tick and the Ceph overview alike
REPLICATION_EVERY = 300
REPLICATION_BUDGET = 40       # seconds for the per-node status reads of one cluster
SNAPSHOT_EVAL_EVERY = 600
SNAPSHOT_READS_PER_TICK = 300
SNAPSHOT_PARALLEL = 8
SNAPSHOT_RETRY = 1800
NOTICES_PER_RULE = 20         # per rule and tick; the rest go out as one summary
MUTE_MAX_MINUTES = 30 * 24 * 60
PATTERN_MAX = 120
PATTERN_REPEATS = 2
SUBJECT_MAX = 200
POLICY_PREFIX = 'pegaprox-'   # snapshot policies name their snapshots like this (api/snapshots.py)
BACKUP_EVERY = 300            # which jobs cover which guest changes seldom
BACKUP_FRESH = 60             # a read the overview made this recently serves the tick too
BACKUP_TIMEOUT = 20           # pveproxy opens the config of every guest it lists
EXCLUDE_TAGS_DEFAULT = ('no-backup',)
EXCLUDE_TAGS_MAX = 20
_TAG_RE = re.compile(r'^[\w.+-]{1,64}$')
ZFS_EVERY = 300               # the pool list of each node; a pool changes state seldom
ZFS_DETAIL_EVERY = 1800       # zpool status of a pool that looks fine, for its error counts
ZFS_DETAILS_PER_PASS = 40     # per cluster and pass, the pools in trouble first
ZFS_PARALLEL = 8              # reads at a time against one cluster
ZFS_BUDGET = 30               # seconds for the lists of one cluster, the same again for the pools
CLOCK_EVERY = 300             # a clock drifts slowly
CLOCK_PARALLEL = 8
CLOCK_BUDGET = 30
CLOCK_ROUND_TRIP_MAX = 5      # an answer that took longer says too little about the offset
CLOCK_CRITICAL = 60           # where the connection check fails a clock as well (core/conncheck.py)
RESTART_TASKS = frozenset(('qmstart', 'vzstart', 'qmreboot', 'vzreboot'))
RESTART_WINDOW_DEFAULT = 15   # minutes
RESTART_WINDOW_MAX = 1440     # minutes; the starts of a guest are kept this long
RESTART_KEEP = 200            # starts kept per guest
OSD_EVERY = 60                # the OSD list of a cluster at most this often, whoever asks
OSD_STREAK = 3                # reads in a row above the limit before a slow OSD is reported
OSD_SERVE_MAX = 300           # an OSD read older than this says nothing about now
OSD_BUDGET = 30               # seconds to find a node that lists the OSDs
OSD_CRITICAL = 10             # times the limit from which a slow OSD is critical
SNAPSHOT_INCUS_REREAD = 6 * 3600   # an Incus guest's snapshot list is read again this often
WARNING_RANK = {'low': 0, 'moderate': 1, 'high': 2}

_THRESHOLDS = {
    # metric: (default, lowest, highest)
    'task_failed': (1, 1, 1),
    'ceph_health': (0, 0, 1),           # 0: HEALTH_WARN or worse, 1: HEALTH_ERR only
    'replication': (60, 1, 10080),      # minutes since the last sync
    'snapshot_age': (14, 1, 3650),      # days
    'backup_coverage': (1, 0, 720),     # hours a guest may be in no backup job before it counts
    'zfs_health': (0, 0, 1),            # 0: not ONLINE or with errors, 1: not ONLINE only
    'clock_drift': (2, 1, 3600),        # seconds a node's clock may be off ours
    'restart_loop': (3, 2, 100),        # starts within restart_window_minutes
    'qdevice': (0, 0, 0),               # nothing to set: connected or not
    'ceph_osd_latency': (100, 5, 10000),  # ms of apply or commit latency
    'replication_rpo': (0, 0, 10080),   # minutes since the last successful run; 0: twice the interval
    'restore_test_age': (30, 1, 365),   # days a guest may go without a restore test that passed
    'qnetd': (0, 0, 0),                 # nothing to set: reachable and running or not
    'ocfs2_health': (0, 0, 1),          # 0: critical and warnings, 1: critical only
    'site_recovery': (1, 0, 60),        # minutes a copy may wait for its fence while its cluster answers
    'incus_warning': (0, 0, 2),         # the lowest severity: 0 low and up, 1 moderate and up, 2 high only
}
_SNAPSHOT_TASKS = frozenset(('qmsnapshot', 'qmdelsnapshot', 'qmrollback',
                             'vzsnapshot', 'vzdelsnapshot', 'vzrollback'))
_TASK_LABELS = {
    'vzdump': 'Backup', 'qmigrate': 'Migration', 'vzmigrate': 'Migration',
    'qmrestore': 'Restore', 'vzrestore': 'Restore', 'qmclone': 'Clone', 'vzclone': 'Clone',
    'qmsnapshot': 'Snapshot', 'vzsnapshot': 'Snapshot', 'qmstart': 'Start', 'vzstart': 'Start',
}
_CEPH_LEVELS = {'HEALTH_OK': 0, 'HEALTH_WARN': 1, 'HEALTH_ERR': 2}

# per cluster, in this process. The cursors start over after a restart; the open
# incidents in the database keep that from saying anything twice.
_tasks = {}       # cid -> {'cursor': epoch, 'seen': {upid: endtime}}
_ceph = {}        # cid -> {'absent_until': epoch, 'node': str|None, 'last': (epoch, status)}
_ceph_locks = {}
_ceph_guard = threading.Lock()
_repl = {}        # cid -> {'next_at': epoch}
_snaps = {}       # cid -> {'guests': {vmid: [(name, ts)]}, 'tried': {vmid: epoch}, 'dirty': set(), 'next_eval': epoch}
_backup = {}      # cid -> {'next_at': epoch, 'since': {vmid: epoch first seen in no job}}
_zfs = {}         # cid -> {'next_at': epoch, 'pools': {node: {pool: health}}, 'detail': {(node, pool): (epoch, detail)}}
_coverage = {}    # cid -> (epoch, status, rows or None): the last not-backed-up read, any caller
_coverage_locks = {}
_coverage_guard = threading.Lock()
_status = {}      # cid -> {source: {'at': epoch, 'ok': bool, 'note': str}} for the diagnostics
# the sources read on the nodes (pools, clocks, QDevice votes, OSDs): their notes name the
# nodes they asked, as their alerts do, so the diagnostics show them where a node's alerts go
NODE_SOURCES = ('zfs', 'clock', 'qdevice', 'ceph_osd')
_clock = {}       # cid -> the last read_node_clocks() of a cluster, any caller
_starts = {}      # cid -> {vmid: [epoch of each start or reboot task]}
_osd = {}         # cid -> {'at': last try, 'node', 'seen', 'absent_until', 'last': the last read (ceph_osds)}
_osd_locks = {}
_own_repl = {}    # job id -> (paused at the last look, epoch it was last resumed or 0)
_sr_answering = {}  # cid -> {object: epoch since the copy is owed while its cluster answers}
_wall = time.time  # our clock against the nodes'; the tests set it


# ---------------------------------------------------------------------------
# patterns
# ---------------------------------------------------------------------------

def check_pattern(pattern):
    """The compiled pattern, or ValueError saying what is wrong with it.

    A rule's patterns run in the alert loop against text from the cluster, and that loop
    is one thread for every tenant. Python's re has no time limit, so a pattern that
    backtracks for long would hold up every alert of the install. Refused are a repeat
    inside a repeat, alternatives inside a repeat, back-references and more than
    PATTERN_REPEATS open repeats; the text it runs on is cut to SUBJECT_MAX.
    """
    if not isinstance(pattern, str):
        raise ValueError('the pattern must be text')
    if len(pattern) > PATTERN_MAX:
        raise ValueError(f'the pattern is longer than {PATTERN_MAX} characters')
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
        tree = _re_parser.parse(pattern)
    except (re.error, OverflowError, RecursionError) as e:
        raise ValueError(f'invalid pattern: {e}')
    repeats = [0]

    def walk(items, in_repeat):
        for op, av in items:
            name = str(op)
            if name in ('MAX_REPEAT', 'MIN_REPEAT', 'POSSESSIVE_REPEAT'):
                lo, hi, sub = av
                # x{n} - a fixed count is no choice, but what it repeats is repeated all the
                # same: (.*a){10} or (a|aa){25} take seconds to fail on 30 characters. x? is
                # a choice like any other repeat: '.?' * 20 + 'Z' takes seconds to fail on a
                # 66-character task status
                if lo == hi:
                    walk(sub, in_repeat if hi <= 1 else True)
                    continue
                if in_repeat:
                    raise ValueError('a repeat inside a repeat can take very long to fail')
                repeats[0] += 1
                # x? matches once or not at all: what is inside it, alternatives too, is no
                # more inside a repeat than it was (vz(dump|restore)? is fine); a * or + is
                walk(sub, in_repeat if hi == 1 else True)
            elif name == 'BRANCH':
                if in_repeat:
                    raise ValueError('alternatives inside a repeat can take very long to fail')
                for branch in av[1]:
                    walk(branch, in_repeat)
            elif name == 'SUBPATTERN':
                walk(av[-1], in_repeat)
            elif name == 'ATOMIC_GROUP':
                walk(av, in_repeat)
            elif name in ('ASSERT', 'ASSERT_NOT'):
                walk(av[1], in_repeat)
            elif name.startswith('GROUPREF'):
                raise ValueError('back-references are not supported')
    walk(tree, False)
    if repeats[0] > PATTERN_REPEATS:
        raise ValueError(f'at most {PATTERN_REPEATS} open repeats (*, +, ? or {{n,m}}) per pattern')
    return compiled


# ---------------------------------------------------------------------------
# rule fields (api/alerts.py)
# ---------------------------------------------------------------------------

def _int_in(value, lo, hi):
    if isinstance(value, bool):
        return None
    # a float only when it is whole: 59.9 is no whole number, and inf or nan never are
    if isinstance(value, float) and not value.is_integer():
        return None
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return n if lo <= n <= hi else None


def tag_list(value):
    """(tags, None) from a list or a comma/space separated text, or (None, error text).
    Duplicates go regardless of case; the order stays as written."""
    if value is None:
        return [], None
    if isinstance(value, str):
        parts = re.split(r'[\s,;]+', value)
    elif isinstance(value, (list, tuple)) and all(isinstance(v, str) for v in value):
        parts = list(value)
    else:
        return None, 'the tags are a list of words'
    out, seen = [], set()
    for p in parts:
        p = p.strip()
        if not p:
            continue
        if not _TAG_RE.match(p):
            return None, f"'{p[:70]}' is no tag (letters, digits, - _ . + and at most 64 of them)"
        if p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    if len(out) > EXCLUDE_TAGS_MAX:
        return None, f'at most {EXCLUDE_TAGS_MAX} tags'
    return out, None


def normalize_rule(rule, data, prev_metric=None):
    """Bring the event fields of `rule` in shape, from the request body `data`.

    Returns an error text for the caller to answer 400 with, or None. A rule on any
    other metric only takes notify_resolved from here.
    """
    metric = rule.get('metric')
    if metric == 'qnetd' or prev_metric == 'qnetd':
        # the QNetd hosts are an administrator's (api/qnetd.py): so is the rule that watches
        # them, set up, changed or moved off. It keeps who saved it; it watches only while
        # that one is an administrator (qnetd_rules_allowed)
        who = _qnetd_caller()
        if who is None:
            return 'only an administrator can set up or change the QNetd host rule'
        if metric == 'qnetd':
            rule['qnetd_by'] = who
    if metric != 'qnetd':
        rule.pop('qnetd_by', None)
    if 'notify_resolved' in data:
        rule['notify_resolved'] = bool(data.get('notify_resolved'))
    if metric not in TAGGED_OUT:
        rule.pop('backup_exclude_tags', None)
    if metric != 'restart_loop':
        rule.pop('restart_window_minutes', None)
    if metric not in EVENT_METRICS:
        for k in ('task_type', 'task_status', 'task_warnings', 'snapshot_ignore_policy'):
            rule.pop(k, None)
        return None
    if metric == 'incus_warning':
        # MK Dec 2026 (#542) - saved on another cluster it would look set up and watch nothing
        mgr = cluster_managers.get(rule.get('cluster_id'))
        if mgr is not None and getattr(mgr, 'cluster_type', None) != 'incus':
            return 'an Incus warning rule watches an Incus cluster'

    rule['operator'] = 'event'
    rule.setdefault('notify_resolved', True)
    default, lo, hi = _THRESHOLDS[metric]
    if 'threshold' in data and metric not in _NO_THRESHOLD:
        n = _int_in(data.get('threshold'), lo, hi)
        if n is None:
            return f'threshold must be a whole number from {lo} to {hi} for {metric}'
        rule['threshold'] = n
    else:
        kept = _int_in(rule.get('threshold'), lo, hi) if prev_metric == metric else None
        rule['threshold'] = default if kept is None else kept

    if metric == 'task_failed':
        ttype = data.get('task_type', rule.get('task_type')) or 'vzdump'
        tstatus = data.get('task_status', rule.get('task_status')) or ''
        for label, pat in (('task type', ttype), ('exit status', tstatus)):
            if pat:
                try:
                    check_pattern(pat)
                except ValueError as e:
                    return f'{label}: {e}'
        rule['task_type'] = ttype
        rule['task_status'] = tstatus
        rule['task_warnings'] = bool(data.get('task_warnings', rule.get('task_warnings', False)))
    if metric == 'snapshot_age':
        rule['snapshot_ignore_policy'] = bool(
            data.get('snapshot_ignore_policy', rule.get('snapshot_ignore_policy', True)))
    if metric in TAGGED_OUT:
        # a guest tagged like this is left out on purpose: no alert, and an open one closes
        raw = data['backup_exclude_tags'] if 'backup_exclude_tags' in data \
            else rule.get('backup_exclude_tags', list(EXCLUDE_TAGS_DEFAULT))
        tags, bad = tag_list(raw)
        if bad:
            return f'excluded tags: {bad}'
        rule['backup_exclude_tags'] = tags
    if metric == 'restart_loop':
        if 'restart_window_minutes' in data:
            minutes = _int_in(data.get('restart_window_minutes'), 1, RESTART_WINDOW_MAX)
            if minutes is None:
                return f'restart_window_minutes must be a whole number from 1 to {RESTART_WINDOW_MAX}'
        else:
            minutes = _int_in(rule.get('restart_window_minutes'), 1, RESTART_WINDOW_MAX)
        rule['restart_window_minutes'] = minutes or RESTART_WINDOW_DEFAULT

    if metric in ('ceph_health', 'qnetd', 'ocfs2_health', 'site_recovery'):
        rule['target_type'], rule['target_id'] = 'cluster', None
    ttype = rule.get('target_type') or 'cluster'
    tid = rule.get('target_id')
    if ttype not in ('cluster', 'node', 'vm'):
        return 'target_type must be cluster, node or vm'
    if ttype == 'vm' and metric == 'zfs_health':
        return 'a ZFS rule watches the pools of the cluster or of one node'
    if ttype == 'vm' and metric == 'clock_drift':
        return 'a clock rule watches the nodes of the cluster or one node'
    if ttype == 'vm' and metric == 'qdevice':
        return 'a QDevice rule watches the nodes of the cluster or one node'
    if ttype == 'vm' and metric == 'ceph_osd_latency':
        return 'an OSD latency rule watches the OSDs of the cluster or of one node'
    if ttype == 'node' and metric == 'replication_rpo':
        return 'a replication RPO rule watches the jobs of the cluster or of one guest'
    if ttype == 'vm' and not str(tid or '').isdigit():
        return 'a VM target needs its numeric ID'
    if ttype == 'node' and not (isinstance(tid, str) and tid.strip()):
        return 'a node target needs the node name'
    if ttype == 'cluster':
        tid = None
    rule['target_type'], rule['target_id'] = ttype, (str(tid).strip() if tid is not None else None)
    return None


def _qnetd_caller():
    """The administrator saving a rule in this request: the account name, or None for
    anyone else and outside a request. The test of the QNetd routes, with the role
    require_auth worked out (a token's floored one, a tenant mapping that lowers an
    admin)."""
    try:
        from flask import has_request_context, request
        if not has_request_context():
            return None
        session = getattr(request, 'session', None) or {}
        name = session.get('user')
        if not isinstance(name, str) or not name:
            return None
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.utils.rbac import acts_as_admin
        user = dict(build_authz_user(name, session),
                    effective_role=session.get('effective_role', session.get('role')))
        return name if acts_as_admin(user) else None
    except Exception as e:
        logging.debug(f"[AlertEvents] caller of a qnetd rule unknown: {e}")
        return None


def _is_admin(name):
    if not isinstance(name, str) or not name:
        return False
    try:
        from pegaprox.utils.rbac import acts_as_admin
        user = get_db().get_user(name)
    except Exception as e:
        logging.debug(f"[AlertEvents] user {name!r} unreadable: {e}")
        return False
    return bool(user) and user.get('enabled', True) is not False and acts_as_admin(user)


def qnetd_rules_allowed(rules, record=None):
    """`rules` without the qnetd rules no administrator stands behind: one made through
    POST /api/alerts (alert.manage takes any metric there, normalize_rule never sees it)
    and one whose administrator is gone or one no more. Such a rule reads no QNetd host
    and raises nothing; what it had open closes with the orphans."""
    if not any(r.get('metric') == 'qnetd' for r in rules):
        return rules
    known, out = {}, []
    for r in rules:
        if r.get('metric') == 'qnetd':
            who = r.get('qnetd_by')
            if who not in known:
                known[who] = _is_admin(who)
            if not known[who]:
                if record:
                    record(r.get('id'), reason='no administrator set this QNetd rule up (or is one any '
                                               'more): an administrator saves it again',
                           cluster_id=r.get('cluster_id'), metric='qnetd')
                continue
        out.append(r)
    return out


# ---------------------------------------------------------------------------
# mutes
# ---------------------------------------------------------------------------

def _row(row):
    return {k: row[k] for k in row.keys()}


def active_mutes(cluster_id=None, now=None):
    """Every mute that has not run out yet, as dicts. Never raises: no mutes on error."""
    try:
        now_dt = datetime.fromtimestamp(now) if now else datetime.now()
        cur = get_db().conn.cursor()
        if cluster_id is None:
            rows = cur.execute('SELECT * FROM alert_mutes').fetchall()
        else:
            rows = cur.execute('SELECT * FROM alert_mutes WHERE cluster_id = ?', (cluster_id,)).fetchall()
    except Exception as e:
        logging.debug(f"[AlertEvents] mutes unreadable: {e}")
        return []
    out = []
    for r in rows:
        m = _row(r)
        try:
            if datetime.fromisoformat(m['until']) <= now_dt:
                continue
        except (TypeError, ValueError):
            continue
        out.append(m)
    return out


def mute_for(mutes, cluster_id, rule_id, object_key='', target_key=''):
    """The mute that holds this back - the one that runs longest - or None.

    A mute names a rule, an object or both. An object mute matches the incident's own
    object (a task, a job) and the guest or node it is about, so muting `vm:101` silences
    every rule on that guest.
    """
    best = None
    for m in mutes or ():
        if m.get('cluster_id') != cluster_id:
            continue
        mrule, mobj = m.get('rule_id') or '', m.get('object_key') or ''
        if not mrule and not mobj:
            continue
        if mrule and mrule != rule_id:
            continue
        if mobj and mobj not in (object_key, target_key):
            continue
        if best is None or m['until'] > best['until']:
            best = m
    return best


_last_prune = [0.0]


def prune_mutes(now=None):
    """Drop mutes that ran out more than a day ago, once an hour. The table is synced to
    the standbys, so only the active does this (it runs from check_event_alerts)."""
    now = now or time.time()
    if now - _last_prune[0] < 3600:
        return
    _last_prune[0] = now
    try:
        cutoff = datetime.fromtimestamp(now - 86400).isoformat(timespec='seconds')
        db = get_db()
        db.conn.execute('DELETE FROM alert_mutes WHERE until < ?', (cutoff,))
        # committed even when nothing matched: the DELETE opened a write transaction
        # either way, and left open it holds the write lock for the next writer
        db.conn.commit()
    except Exception as e:
        logging.debug(f"[AlertEvents] mute cleanup failed: {e}")


def object_vmid(object_key):
    """The guest an object key is about, or None: vm:101, replication:101-0, task:pve1:vzdump:101,
    xcrepl:101:<job> (a replication job of PegaProx's own), incus_warning:vm:101:<uuid> (what
    Incus warns about a guest)."""
    key = str(object_key or '')
    if key.startswith('vm:'):
        tail = key[3:]
    elif key.startswith('replication:'):
        tail = key.split(':', 1)[1].split('-', 1)[0]
    elif key.startswith('xcrepl:'):
        tail = key.split(':', 2)[1]
    elif key.startswith('task:'):
        tail = key.rsplit(':', 1)[-1]
    elif key.startswith('incus_warning:vm:'):
        tail = key.split(':', 3)[2]
    else:
        return None
    return int(tail) if tail.isdigit() else None


# ---------------------------------------------------------------------------
# reading the cluster
# ---------------------------------------------------------------------------

def _get(mgr, path, timeout=10):
    """(status, data) of a GET on the cluster API; (0, None) when nothing came back."""
    try:
        resp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json{path}", timeout=timeout)
    except Exception as e:
        logging.debug(f"[AlertEvents] GET {path} failed: {e}")
        return 0, None
    if resp.status_code != 200:
        return resp.status_code, None
    try:
        return 200, resp.json().get('data')
    except Exception:
        return 0, None


def _num(value):
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _note(cid, source, ok, note=''):
    _status.setdefault(cid, {})[source] = {'at': time.time(), 'ok': bool(ok), 'note': note}


def _task_window(cid, tasks, now):
    """The finished tasks behind the cursor (plus the overlap), and the ones never seen."""
    st = _tasks.setdefault(cid, {'cursor': now - TASK_LOOKBACK, 'seen': {}})
    since = st['cursor'] - TASK_OVERLAP
    window, fresh = [], []
    newest = st['cursor']
    for t in tasks:
        end = _num(t.get('endtime'))
        if not end or not t.get('status'):
            continue                      # still running
        newest = max(newest, end)
        if end <= since:
            continue
        window.append(t)
        upid = t.get('upid') or ''
        if upid and upid not in st['seen']:
            fresh.append(t)
            st['seen'][upid] = end
    st['cursor'] = min(newest, now)
    keep_after = st['cursor'] - TASK_OVERLAP
    st['seen'] = {u: e for u, e in st['seen'].items() if e > keep_after}
    return window, fresh


def _read_ceph(cid, mgr, now):
    """The Ceph status dict, or None. Absent Ceph is asked again after CEPH_RETRY."""
    return ceph_status(cid, mgr, max_age=CEPH_FRESH, now=now)[1]


def ceph_status(cid, mgr, max_age=0, now=None):
    """(state, status dict, read at) of the Ceph of a cluster: 'ok' with what
    /cluster/ceph/status or a node with Ceph answered, 'none' while no node has Ceph (asked
    again after CEPH_RETRY), 'unreadable' when it did not answer this time; dict and time
    None then. A read younger than max_age is handed out again, so the alert tick and the
    Ceph overview of all clusters (api/ceph.py) ask a cluster once between them. MK Oct 2026
    """
    clock = now is None
    now = time.time() if clock else now

    def fresh(st, at):
        last = st.get('last')
        if last and max_age and 0 <= at - last[0] < max_age:
            return 'ok', last[1], last[0]
        return None

    hit = fresh(_ceph.setdefault(cid, {'absent_until': 0, 'node': None, 'seen': False}), now)
    if hit:
        return hit
    with _ceph_guard:
        lock = _ceph_locks.setdefault(cid, threading.Lock())
    # one read per cluster at a time: an overview opened by many at once, or next to the
    # tick, waits for the read under way and takes its answer
    with lock:
        now = time.time() if clock else now
        st = _ceph.setdefault(cid, {'absent_until': 0, 'node': None, 'seen': False})
        hit = fresh(st, now)
        if hit:
            return hit
        state, data = _ceph_read(cid, mgr, st, now)
        if data is None:
            if state == 'unreadable' and st['seen'] and not st.get('silent_since'):
                st['silent_since'] = now
            return state, None, None
        st['last'] = (now, data)
        st['silent_since'] = None
        return 'ok', data, now


def ceph_seen(cid):
    """Whether the Ceph of a cluster has answered since this process started."""
    return bool((_ceph.get(cid) or {}).get('seen'))


def ceph_reading(cid):
    """The last Ceph status of a cluster as (read at, status dict), however old, or None.
    Asks nothing."""
    return (_ceph.get(cid) or {}).get('last')


def ceph_silent_since(cid):
    """Since when the Ceph of a cluster that answered before has not answered, None while
    its last read worked. Asks nothing."""
    return (_ceph.get(cid) or {}).get('silent_since')


def ceph_absent(cid, now=None):
    """Whether no node of a cluster had Ceph at the last look and CEPH_RETRY has not run
    out since: ceph_status() answers 'none' then without asking."""
    now = time.time() if now is None else now
    return now < (_ceph.get(cid) or {}).get('absent_until', 0)


def _ceph_read(cid, mgr, st, now):
    if now < st['absent_until']:
        return 'none', None
    status, data = _get(mgr, '/cluster/ceph/status')
    if status == 200 and isinstance(data, dict):
        st['seen'] = True
        return 'ok', data
    if status == 0:
        return 'unreadable', None         # no answer this time - not the same as no Ceph
    if st['node']:
        s2, d2 = _get(mgr, f"/nodes/{quote(st['node'], safe='')}/ceph/status")
        if s2 == 200 and isinstance(d2, dict):
            return 'ok', d2
    if st['seen']:
        # it answered before: a Ceph in trouble can fail the status call itself, and that
        # is the moment not to stop asking. Next tick again; the condition stays as it is
        _note(cid, 'ceph', False, f'status unreadable (HTTP {status})')
        return 'unreadable', None
    # the API host may run without Ceph in a cluster that has it (#191): look for a node
    # that answers, a few of them, and not again before CEPH_RETRY if none does
    try:
        nodes = [n for n, info in (mgr.get_node_status() or {}).items()
                 if (info or {}).get('status') == 'online']
    except Exception:
        nodes = []
    for node in sorted(nodes)[:CEPH_PROBE_NODES]:
        s3, d3 = _get(mgr, f"/nodes/{quote(node, safe='')}/ceph/status")
        if s3 == 200 and isinstance(d3, dict):
            st['node'], st['seen'] = node, True
            return 'ok', d3
    st['absent_until'] = now + CEPH_RETRY
    _note(cid, 'ceph', False, f'no Ceph answered (HTTP {status}); asking again in {CEPH_RETRY // 60} minutes')
    return 'none', None


def _latency(value):
    """An OSD latency in ms as the OSD list gives it, or None where it is missing or no number."""
    if isinstance(value, bool):
        return None
    try:
        ms = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return ms if 0 <= ms < float('inf') else None


def _osd_id(row):
    oid = row.get('id')
    if isinstance(oid, int) and not isinstance(oid, bool):
        return oid if oid >= 0 else None      # the buckets of the tree count below zero
    m = re.match(r'^osd\.(\d{1,9})$', str(row.get('name') or ''))
    return int(m.group(1)) if m else None


def ceph_osds(cid, mgr, now=None):
    """The last OSD read of a cluster, read again once it is OSD_EVERY old: {'at', 'node',
    'osds': {id: {'host', 'status', 'apply', 'commit'}}, 'hist': {id: [the higher of the two
    latencies, or None, per read]}}, the last OSD_STREAK reads per OSD. None while there is
    no read younger than OSD_SERVE_MAX (no Ceph, not answering).

    One GET /nodes/<n>/ceph/osd per cluster - the CRUSH tree with the apply and commit
    latency of every OSD - through the node that answered it last, else the one the Ceph
    status probe found, else the online nodes in turn. The alert tick and the Prometheus
    exporter share it, so a cluster is read at most every OSD_EVERY whoever asks, and the
    reads in a row are the same for both. MK Oct 2026
    """
    clock = now is None
    with _ceph_guard:
        lock = _osd_locks.setdefault(cid, threading.Lock())
    with lock:
        now = time.time() if clock else now
        st = _osd.setdefault(cid, {'at': 0, 'node': None, 'seen': False, 'absent_until': 0, 'last': None})
        if not 0 <= now - st['at'] < OSD_EVERY:
            st['at'] = now
            _read_osds(cid, mgr, st, now)
        last = st['last']
        if last is None or not 0 <= now - last['at'] < OSD_SERVE_MAX:
            return None
        return last


def osd_reading(cid):
    """The last OSD read of a cluster (ceph_osds), however old, or None."""
    return (_osd.get(cid) or {}).get('last')


def osd_seen(cid):
    """Whether a node of the cluster has listed its OSDs since this process started."""
    return bool((_osd.get(cid) or {}).get('seen'))


def _read_osds(cid, mgr, st, now):
    ceph = _ceph.get(cid) or {}
    if not st['seen'] and (now < st['absent_until'] or (now < ceph.get('absent_until', 0)
                                                        and not ceph.get('seen'))):
        return                            # no Ceph here, as far as anyone found out lately
    deadline = time.monotonic() + OSD_BUDGET
    asked, got = [], None

    def ask(node):
        asked.append(node)
        s, d = _get(mgr, f"/nodes/{quote(node, safe='')}/ceph/osd", timeout=10)
        return d if s == 200 and isinstance(d, (dict, list)) else None

    for node in dict.fromkeys(n for n in (st['node'], ceph.get('node')) if n):
        data = ask(node)
        if data is not None:
            got = (node, data)
            break
    if got is None:
        try:
            online = sorted(n for n, info in (mgr.get_node_status() or {}).items()
                            if (info or {}).get('status') == 'online')
        except Exception:
            online = []
        for node in [n for n in online if n not in asked][:CEPH_PROBE_NODES]:
            if time.monotonic() > deadline:
                break
            data = ask(node)
            if data is not None:
                got = (node, data)
                break
    if got is None:
        if st['seen']:
            _note(cid, 'ceph_osd', False, f"OSD list unreadable (asked {', '.join(asked[:5]) or 'no node'})")
        else:
            st['absent_until'] = now + CEPH_RETRY
            _note(cid, 'ceph_osd', False, f"no node listed Ceph OSDs ({len(asked)} asked); asking again "
                                          f"in {CEPH_RETRY // 60} minutes")
        return
    node, data = got
    from pegaprox.api.ceph import _flatten_osd_tree
    prev = st['last']
    # a gap longer than this is no run of reads in a row
    past = prev['hist'] if prev and 0 <= now - prev['at'] < OSD_SERVE_MAX else {}
    osds, hist = {}, {}
    for row in _flatten_osd_tree(data):
        oid = _osd_id(row) if isinstance(row, dict) else None
        if oid is None:
            continue
        apply_ms, commit_ms = _latency(row.get('apply_latency_ms')), _latency(row.get('commit_latency_ms'))
        known = [v for v in (apply_ms, commit_ms) if v is not None]
        osds[oid] = {'host': str(row.get('host') or '')[:SUBJECT_MAX], 'status': str(row.get('status') or ''),
                     'apply': apply_ms, 'commit': commit_ms}
        hist[oid] = (list(past.get(oid, ())) + [max(known) if known else None])[-OSD_STREAK:]
    st['node'], st['seen'] = node, True
    st['last'] = {'at': now, 'node': node, 'osds': osds, 'hist': hist}
    timed = {o: h[-1] for o, h in hist.items() if h[-1] is not None}
    slow = max(timed, key=timed.get, default=None)
    _note(cid, 'ceph_osd', True,
          f"{len(osds)} OSD(s) listed by {node}, {len(osds) - len(timed)} without latency figures"
          + (f", slowest osd.{slow} at {timed[slow]:.0f} ms" if slow is not None else ''))


def _read_replication(cid, mgr, now):
    """{'jobs': [...], 'status': {job_id: entry}, 'failed': {node}} or None when not due/unread."""
    st = _repl.setdefault(cid, {'next_at': 0})
    if now < st['next_at']:
        return None
    st['next_at'] = now + REPLICATION_EVERY
    status, data = read_replication(mgr)
    if data is None:
        st['next_at'] = now + 60
        _note(cid, 'replication', False, f'job list unreadable (HTTP {status})')
        return None
    failed = data['failed']
    _note(cid, 'replication', not failed,
          f"{len(data['jobs'])} job(s), {len(data['sources'])} source node(s)"
          + (f", unread: {sorted(failed)}" if failed else ''))
    return data


def read_replication(mgr):
    """(HTTP status of the job list, {'jobs', 'status': {job_id: entry}, 'failed': {node},
    'sources': {node}}), the dict None when the job list could not be read. A job's state
    comes from its source node; the jobs of a node that did not answer have no entry, which
    is unknown, not fine. The alert tick reads it at its pace, the Prometheus exporter at
    its own (api/metrics_exporter.py). MK Oct 2026"""
    status, jobs = _get(mgr, '/cluster/replication')
    if status != 200 or not isinstance(jobs, list):
        return status, None
    sources = {str(j.get('source')) for j in jobs if j.get('source')}
    if any(not j.get('source') for j in jobs):
        # PVE fills `source` once a job has run; until then ask every online node
        try:
            sources |= {n for n, info in (mgr.get_node_status() or {}).items()
                        if (info or {}).get('status') == 'online'}
        except Exception:
            pass
    by_id, failed = {}, set()
    # one node after the other, inside a time budget: the cluster's other reads share
    # this greenlet, and a node that does not answer costs its whole timeout. What the
    # budget leaves unread is unknown this round, not fine.
    deadline = time.monotonic() + REPLICATION_BUDGET
    for node in sorted(sources):
        if time.monotonic() > deadline:
            failed.add(node)
            continue
        s, entries = _get(mgr, f"/nodes/{quote(node, safe='')}/replication", timeout=8)
        if s != 200 or not isinstance(entries, list):
            failed.add(node)
            continue
        for e in entries:
            jid = e.get('id')
            if not jid:
                continue
            prev = by_id.get(jid)
            if prev is None or _num(e.get('last_sync')) >= _num(prev.get('last_sync')):
                by_id[jid] = e
    return status, {'jobs': jobs, 'status': by_id, 'failed': failed, 'sources': sources}


def _epoch(text):
    if not text:
        return None
    try:
        return datetime.fromisoformat(str(text)).timestamp()
    except (TypeError, ValueError, OverflowError):
        return None


def own_replications(now=None):
    """PegaProx's own replication jobs - across clusters and within one, the ones the
    recovery plans link included - in one query: [{'id', 'vmid', 'source', 'target',
    'target_node', 'enabled', 'held', 'interval', 'success', 'created', 'resumed',
    'last_status', 'last_error'}], the times as epochs or None. None when the table could
    not be read. Nothing is asked of a cluster.

    `held` is a job whose guest a recovery plan has failed over: it waits for the failback
    (background/site_recovery.py). `resumed` is when a job that was disabled or held came
    back, as far as this process saw it: the age of its last run says nothing until it had
    the chance of a run. The alert tick and the Prometheus exporter both read it. MK Oct 2026
    """
    from pegaprox.background.cross_cluster_replication import _parse_interval_seconds
    from pegaprox.background.site_recovery import HELD_JOB_SQL
    now = now or time.time()
    try:
        rows = get_db().conn.execute(
            f"SELECT r.*, {HELD_JOB_SQL} AS held FROM cross_cluster_replications r").fetchall()
    except Exception as e:
        logging.debug(f"[AlertEvents] replication jobs unreadable: {e}")
        return None
    out = []
    for r in rows:
        j = _row(r)
        jid = str(j.get('id') or '')
        vmid = j.get('vmid')
        if not jid or isinstance(vmid, bool) or not str(vmid).isdigit():
            continue
        enabled, held = bool(j.get('enabled')), bool(j.get('held'))
        was = _own_repl.get(jid)
        resumed = was[1] if was else 0
        if was and was[0] and enabled and not held:
            resumed = now
        _own_repl[jid] = (not enabled or held, resumed)
        status = str(j.get('last_status') or '')
        # a run writes last_run either way; last_ok_at only when it went through
        success = _epoch(j.get('last_ok_at')) or (_epoch(j.get('last_run')) if status == 'ok' else None)
        out.append({
            'id': jid, 'vmid': int(vmid), 'source': str(j.get('source_cluster') or ''),
            'target': str(j.get('target_cluster') or ''), 'target_node': str(j.get('target_node') or ''),
            'enabled': enabled, 'held': held,
            'interval': _parse_interval_seconds(str(j.get('schedule') or '0 */6 * * *')),
            'success': success, 'created': _epoch(j.get('created_at')), 'resumed': resumed or None,
            'last_status': status, 'last_error': str(j.get('last_error') or '').strip(),
        })
    for gone in set(_own_repl) - {j['id'] for j in out}:
        _own_repl.pop(gone, None)
    return out


def not_backed_up(cid, mgr, max_age=0, now=None):
    """(status, rows, read at) of /cluster/backup-info/not-backed-up: the guests no backup
    job of the cluster covers, as [{'vmid', 'type', 'name'}]; rows is None when it was not
    read.

    Proxmox counts every vzdump job, a disabled one too, and lists templates as well. A
    read younger than max_age is handed out again, so the alert tick and the overview of
    every cluster ask once between them. MK Oct 2026
    """
    clock = now is None

    def fresh(at):
        hit = _coverage.get(cid)
        if hit and max_age and 0 <= at - hit[0] < max_age:
            return hit
        return None

    hit = fresh(now or time.time())
    if hit:
        return hit[1], hit[2], hit[0]
    with _coverage_guard:
        lock = _coverage_locks.setdefault(cid, threading.Lock())
    # one read per cluster at a time: an overview opened by many at once, or next to the
    # tick, waits for the read under way and takes its answer instead of asking again
    with lock:
        now = time.time() if clock else now
        hit = fresh(now)
        if hit:
            return hit[1], hit[2], hit[0]
        status, data = _get(mgr, '/cluster/backup-info/not-backed-up', timeout=BACKUP_TIMEOUT)
        rows = None
        if status == 200 and isinstance(data, list):
            rows = []
            for g in data:
                vmid = (g or {}).get('vmid')
                if isinstance(vmid, bool) or not str(vmid).isdigit():
                    continue
                rows.append({'vmid': int(vmid), 'type': str(g.get('type') or ''),
                             'name': str(g.get('name') or '')})
        elif status == 200:
            status = 0
        _coverage[cid] = (now, status, rows)
    return status, rows, now


def guest_tags(cid, resources):
    """{vmid: {tag, ...}} in lower case: the Proxmox tags of each guest and the ones set in
    PegaProx (vm_tags), as the tag views merge them (api/search.py)."""
    from pegaprox.utils.concurrent import HubTurns
    turns = HubTurns()          # MK Jan 2027 - a guest may carry hundreds of tags, a scrape reads each
    out = {}
    for r in resources or ():
        turns.take()
        # MK Jan 2027 - the row is the cluster's and this runs outside the try of a rule: a
        # VMID of a superscript digit passes str.isdigit() and int() raises, which ended the
        # tick for the rules of every cluster after this one. ASCII digits or an int only
        vmid = r.get('vmid') if isinstance(r, dict) else None
        if isinstance(vmid, str) and vmid.isascii() and vmid.isdigit() and len(vmid) <= 9:
            vmid = int(vmid)
        raw = r.get('tags') if type(vmid) is int else None
        if not raw:
            continue
        parts = raw if isinstance(raw, list) else re.split(r'[;,\s]+', str(raw))
        out.setdefault(vmid, set()).update(str(p).strip().lower() for p in parts if str(p).strip())
    try:
        rows = get_db().conn.execute('SELECT vmid, tag_name FROM vm_tags WHERE cluster_id = ?', (cid,)).fetchall()
    except Exception as e:
        logging.debug(f"[AlertEvents] stored tags of {cid} unreadable: {e}")
        rows = []
    for vmid, name in rows:
        if str(vmid).isdigit() and name:
            out.setdefault(int(vmid), set()).add(str(name).strip().lower())
    return out


def _read_coverage(cid, mgr, now):
    """{vmid: row} of the guests in no backup job, or None when not due or not read."""
    st = _backup.setdefault(cid, {'since': {}})
    if now < st.get('next_at', 0):
        return None
    status, rows, _at = not_backed_up(cid, mgr, max_age=BACKUP_FRESH, now=now)
    if rows is None:
        st['next_at'] = now + 60
        why = 'the API user needs Sys.Audit on /' if status == 403 else f'HTTP {status}'
        _note(cid, 'backup', False, f'not-backed-up list unreadable ({why})')
        return None
    return _uncovered_since(cid, st, {r['vmid']: r for r in rows}, now, 'in no backup job')


def _uncovered_since(cid, st, uncovered, now, said):
    """The bookkeeping of a coverage read that answered: when the next is due, since when each
    guest is uncovered (one covered again starts over), the note. Returns uncovered."""
    st['next_at'] = now + BACKUP_EVERY
    since = st['since']
    for vmid in [v for v in since if v not in uncovered]:
        since.pop(vmid)
    for vmid in uncovered:
        since.setdefault(vmid, now)
    _note(cid, 'backup', True, f'{len(uncovered)} guest(s) {said}')
    return uncovered


def incus_not_backed_up(cid, guests):
    """MK Dec 2026 (#542) - ({vmid: row}, '') of the guests of an Incus cluster that no
    enabled scheduled backup task of PegaProx covers, or (None, why) when the guest list or
    the tasks could not be read. A row is read by the scheduler's own reading
    (background/scheduler.task_of_row), and a task covers a guest only where its backup runs:
    its target type is the guest's, or none ('' or 'vm', which Incus' backup_vm takes for
    either type)."""
    from pegaprox.background.scheduler import task_of_row
    if not guests:
        return None, 'the guest list was not read'
    try:
        rows = get_db().conn.execute('SELECT * FROM scheduled_tasks WHERE cluster_id = ?', (cid,)).fetchall()
        tasks = [task_of_row(r) for r in rows]
    except Exception as e:
        return None, f'scheduled tasks unreadable ({type(e).__name__})'
    covered = {}
    for t in tasks:
        target = str(t['target_id'])
        if t['enabled'] and t['action'] == 'backup' and target.isdigit():
            covered.setdefault(int(target), set()).add(str(t['target_type'] or ''))

    def runs_for(vmid, row):
        types = covered.get(vmid, ())
        return bool({'', 'vm', str(row.get('type') or '')} & set(types))
    return {v: {'vmid': v, 'type': str(r.get('type') or ''), 'name': str(r.get('name') or '')}
            for v, r in guests.items() if not runs_for(v, r)}, ''


def _read_incus_coverage(cid, guests, now):
    """_read_coverage of an Incus cluster: {vmid: row} of the guests in no scheduled backup
    task, or None when not due or not read."""
    st = _backup.setdefault(cid, {'since': {}})
    if now < st.get('next_at', 0):
        return None
    uncovered, why = incus_not_backed_up(cid, guests)
    if uncovered is None:
        st['next_at'] = now + 60
        _note(cid, 'backup', False, f'guests in no scheduled backup unknown: {why}')
        return None
    return _uncovered_since(cid, st, uncovered, now, 'in no scheduled backup task of PegaProx')


def _plan_zfs(cid, mgr, now):
    """The online nodes whose pool list to read this tick, or None when it is not due.
    A node that left the cluster takes its pools along; an offline one keeps them, so
    what was wrong there stays open until the node answers again."""
    st = _zfs.setdefault(cid, {'pools': {}, 'detail': {}})
    if now < st.get('next_at', 0):
        return None
    try:
        nodes = mgr.get_node_status() or {}
    except Exception:
        nodes = {}
    if not nodes:
        st['next_at'] = now + 60
        _note(cid, 'zfs', False, 'node list unreadable')
        return None
    st['next_at'] = now + ZFS_EVERY
    for gone in [n for n in st['pools'] if n not in nodes]:
        st['pools'].pop(gone)
    st['detail'] = {k: v for k, v in st['detail'].items() if k[0] in nodes}
    return sorted(n for n, info in nodes.items() if (info or {}).get('status') == 'online')


def _zfs_wants_errors(rules):
    return any(r.get('metric') == 'zfs_health' and _int_in(r.get('threshold'), 0, 1) != 1
               for r in rules if r.get('enabled', True))


def _read_zfs(cid, mgr, nodes, want_errors, now):
    """The pool list of each node in `nodes`, then `zpool status` of the pools that need
    it: one not ONLINE on every pass (what is wrong with it), one that showed errors on
    every pass (whether they were cleared), any other every ZFS_DETAIL_EVERY when a rule
    asks about errors. Returns {'read': the nodes whose list came back}; a node that did
    not answer keeps what was known of it."""
    st = _zfs.setdefault(cid, {'pools': {}, 'detail': {}})
    lists = run_per_node(
        {n: (lambda node: _get(mgr, f"/nodes/{quote(node, safe='')}/disks/zfs", timeout=8)) for n in nodes},
        max_concurrent=ZFS_PARALLEL, timeout=ZFS_BUDGET) or {}
    read, unread = set(), []
    for node in nodes:
        status, rows = lists.get(node) or (0, None)
        if status != 200 or not isinstance(rows, list):
            unread.append(node)
            continue
        read.add(node)
        st['pools'][node] = {str(r['name']): str(r.get('health') or '').upper()
                             for r in rows if isinstance(r, dict) and r.get('name')}
    listed = {(n, name) for n in read for name in st['pools'][n]}
    st['detail'] = {k: v for k, v in st['detail'].items() if k[0] not in read or k in listed}

    due = []
    for node, name in listed:
        if not zpool.valid_pool_name(name):
            continue                      # Proxmox takes no other name for the detail call
        at, detail = st['detail'].get((node, name), (0, None))
        if st['pools'][node][name] != zpool.HEALTHY:
            due.append((0, at, node, name))
        elif want_errors and detail is not None and detail['has_errors']:
            due.append((1, at, node, name))
        elif want_errors and now - at >= ZFS_DETAIL_EVERY:
            due.append((2, at, node, name))
    due = sorted(due)[:ZFS_DETAILS_PER_PASS]
    done = 0
    if due:
        got = run_per_node(
            {f"{node}/{name}": (lambda _key, n=node, p=name: _get(
                mgr, f"/nodes/{quote(n, safe='')}/disks/zfs/{quote(p, safe='')}", timeout=10))
             for _, _, node, name in due},
            max_concurrent=ZFS_PARALLEL, timeout=ZFS_BUDGET) or {}
        for _, _, node, name in due:
            status, data = got.get(f"{node}/{name}") or (0, None)
            if status == 200 and isinstance(data, dict):
                d = zpool.pool_detail(data)
                # what the alert says, not the whole tree
                st['detail'][(node, name)] = (now, {k: d[k] for k in ('state', 'devices', 'data_errors',
                                                                      'has_errors', 'scan')})
                done += 1
    _note(cid, 'zfs', not unread,
          f"{len(listed)} pool(s) on {len(read)} of {len(nodes)} online node(s), {done} of {len(due)} "
          f"pool status read(s)" + (f", unread: {sorted(unread)[:10]}" if unread else ''))
    return {'read': read}


def _run_zfs_reads(order, results, now):
    """The pool reads of every cluster that is due: all clusters at once, ZFS_PARALLEL at a
    time against any one of them. After the cluster reads, like the snapshot lists, so
    their time does not count against those."""
    due = [(cid, mgr, crules, seen) for (cid, mgr, crules), seen in zip(order, results)
           if seen is not None and seen.get('zfs_nodes') is not None]
    if not due:
        return
    got = run_concurrent(
        [lambda c=cid, m=mgr, rs=crules, s=seen: _read_zfs(c, m, s['zfs_nodes'], _zfs_wants_errors(rs), now)
         for cid, mgr, crules, seen in due],
        timeout=2 * ZFS_BUDGET + 10)
    for (_cid, _mgr, _rules, seen), z in zip(due, got):
        seen['zfs'] = z


def _node_clock(mgr, node):
    """(offset, error) of one node's clock against ours in seconds, or None.

    Proxmox answers whole seconds (Perl's time()). The node took its reading T somewhere
    between our t0 and t1, while its clock stood between T and T + 1, so the offset lies
    in [T - t1, T + 1 - t0]: the middle of that, and half its width as the error.
    """
    t0 = _wall()
    status, data = _get(mgr, f"/nodes/{quote(node, safe='')}/time", timeout=8)
    t1 = _wall()
    if status != 200 or not isinstance(data, dict) or t1 - t0 > CLOCK_ROUND_TRIP_MAX:
        return None
    t = data.get('time')
    if isinstance(t, bool) or not isinstance(t, (int, float)):
        return None
    lo, hi = t - t1, t + 1 - t0
    return round((lo + hi) / 2, 2), round((hi - lo) / 2, 2)


def read_node_clocks(cid, mgr, now=None):
    """Read the clock of every online node of a cluster, keep it for clock_reading() and
    return it: {'at', 'nodes': {node: (offset, error)}, 'online': [...], 'known': {every
    node}}. None when the node list could not be read. A node that did not answer has no
    entry, which is unknown, not fine. The alert tick reads at CLOCK_EVERY, the Prometheus
    exporter at its own pace; each takes what the other read when it is recent enough."""
    try:
        nodes = mgr.get_node_status() or {}
    except Exception:
        nodes = {}
    if not nodes:
        _note(cid, 'clock', False, 'node list unreadable')
        return None
    online = sorted(n for n, info in nodes.items() if (info or {}).get('status') == 'online')
    got = run_per_node({n: (lambda node: _node_clock(mgr, node)) for n in online},
                       max_concurrent=CLOCK_PARALLEL, timeout=CLOCK_BUDGET) or {}
    readings = {n: got[n] for n in online if got.get(n)}
    entry = {'at': now or time.time(), 'nodes': readings, 'online': online, 'known': set(nodes)}
    _clock[cid] = entry
    worst = max((abs(o) for o, _e in readings.values()), default=0.0)
    unread = [n for n in online if n not in readings]
    _note(cid, 'clock', not unread,
          f"{len(readings)} of {len(online)} online node(s) read, largest offset {worst:.1f} s"
          + (f", unread: {unread[:10]}" if unread else ''))
    return entry


def clock_reading(cid):
    """The last clock read of a cluster (read_node_clocks), or None."""
    return _clock.get(cid)


def _run_clock_reads(order, results, now):
    """The clock reads of every cluster whose last one is older than CLOCK_EVERY, all
    clusters at once; then each tick evaluates the newest read it has."""
    due = [(cid, mgr) for (cid, mgr, _r), seen in zip(order, results)
           if seen is not None and seen.get('clock_due')]
    if due:
        run_concurrent([lambda c=cid, m=mgr: read_node_clocks(c, m, now) for cid, mgr in due],
                       timeout=CLOCK_BUDGET + 10)
    for (cid, _mgr, _r), seen in zip(order, results):
        if seen is None or 'clock_due' not in seen:
            continue
        hit = _clock.get(cid)
        # a read from before a long outage says nothing about now
        seen['clock'] = hit if hit is not None and now - hit['at'] < 2 * CLOCK_EVERY else None


def _record_starts(cid, fresh, now):
    """Keep the start and reboot tasks just seen in the task list, per guest. Only those
    that went through: a start that failed is a failed task (task_failed), not a start."""
    st = _starts.setdefault(cid, {})
    for t in fresh or ():
        if t.get('type') not in RESTART_TASKS:
            continue
        status = str(t.get('status') or '')
        tid = str(t.get('id') or '')
        if not tid.isdigit() or not (status == 'OK' or status.upper().startswith('WARNINGS')):
            continue
        st.setdefault(int(tid), []).append(_num(t.get('starttime')) or _num(t.get('endtime')))
    keep_after = now - RESTART_WINDOW_MAX * 60
    for vmid in list(st):
        kept = sorted(s for s in st[vmid] if s > keep_after)[-RESTART_KEEP:]
        if kept:
            st[vmid] = kept
        else:
            del st[vmid]


def _guests(resources):
    out = {}
    for r in resources or ():
        if r.get('type') not in ('qemu', 'lxc') or r.get('template'):
            continue
        try:
            out[int(r.get('vmid'))] = r
        except (TypeError, ValueError):
            continue
    return out


def _plan_snapshot_reads(cid, guests, fresh, now, reread=None):
    """The guests whose snapshot list to read this tick: those a snapshot task touched
    first, then the ones never read, up to SNAPSHOT_READS_PER_TICK. reread (Incus): then
    the ones whose list is older than that many seconds, the oldest first."""
    st = _snaps.setdefault(cid, {'guests': {}, 'tried': {}, 'dirty': set(), 'next_eval': 0})
    for t in fresh:
        if t.get('type') in _SNAPSHOT_TASKS and str(t.get('id') or '').isdigit():
            st['dirty'].add(int(t['id']))
    if guests:
        # a guest that is gone takes its entry along; an empty list may be a failed read
        for vmid in [v for v in st['guests'] if v not in guests]:
            st['guests'].pop(vmid, None)
        st['dirty'] &= set(guests)
    plan = []
    for vmid in sorted(st['dirty']):
        if vmid in guests:
            plan.append(vmid)
    for vmid in sorted(guests):
        if len(plan) >= SNAPSHOT_READS_PER_TICK:
            break
        if vmid in st['guests'] or vmid in st['dirty']:
            continue
        if now - st['tried'].get(vmid, 0) < SNAPSHOT_RETRY:
            continue
        plan.append(vmid)
    if reread is not None and len(plan) < SNAPSHOT_READS_PER_TICK:
        # MK Dec 2026 (#542) - Incus keeps no task log: what deleted a snapshot may have
        # left no task this tick saw
        planned = set(plan)
        old = sorted((st['tried'].get(v, 0), v) for v in st['guests']
                     if v in guests and v not in planned and now - st['tried'].get(v, 0) >= reread)
        plan += [v for _at, v in old[:SNAPSHOT_READS_PER_TICK - len(plan)]]
    plan = plan[:SNAPSHOT_READS_PER_TICK]
    return [(vmid, guests[vmid].get('type'), guests[vmid].get('node')) for vmid in plan]


def _read_snapshots(mgr, node, vtype, vmid):
    """[(name, snaptime)] of one guest, or None when it could not be read."""
    if vtype not in ('qemu', 'lxc') or not node:
        return None
    if getattr(mgr, 'cluster_type', None) == 'incus':
        # MK Dec 2026 (#542) - one call by the instance's name and project (incus_warnings)
        times = getattr(mgr, 'snapshot_times', None)
        return times(int(vmid)) if times is not None else None
    status, data = _get(mgr, f"/nodes/{quote(str(node), safe='')}/{vtype}/{int(vmid)}/snapshot")
    if status != 200 or not isinstance(data, list):
        return None
    return [(str(s.get('name') or ''), _num(s.get('snaptime')))
            for s in data if s.get('name') and s.get('name') != 'current']


def _seed_complete(cid, guests, now):
    st = _snaps.get(cid)
    if not st or not guests:
        return False
    return all(v in st['guests'] or now - st['tried'].get(v, 0) < SNAPSHOT_RETRY for v in guests)


def _read_cluster(cid, mgr, kinds, now):
    """Everything the rules of one cluster need from it this tick. Runs in a greenlet of
    its own per cluster; touches only that cluster's state."""
    seen = {}
    if kinds & {'task_failed', 'snapshot_age', 'restart_loop'}:
        status, tasks = _get(mgr, '/cluster/tasks')
        if status == 200 and isinstance(tasks, list):
            seen['tasks'], seen['fresh'] = _task_window(cid, tasks, now)
            # whichever rule asked for the list: a restart rule added later finds the history
            _record_starts(cid, seen['fresh'], now)
            _note(cid, 'tasks', True, f"{len(tasks)} listed, {len(seen['tasks'])} in the window")
        else:
            _note(cid, 'tasks', False, f'task list unreadable (HTTP {status})')
    if kinds & {'task_failed', 'snapshot_age', 'replication', 'backup_coverage', 'restart_loop',
                 'replication_rpo', 'restore_test_age'}:
        try:
            seen['resources'] = mgr.get_vm_resources(max_age=60) or []
        except Exception:
            seen['resources'] = []
        seen['guests'] = _guests(seen['resources'])
    # before the slower reads below: the snapshot tasks just seen are marked here, and a
    # greenlet that runs out of time later must not take those marks with it
    if 'snapshot_age' in kinds:
        seen['snapshot_plan'] = _plan_snapshot_reads(cid, seen.get('guests') or {},
                                                     seen.get('fresh') or [], now)
    if 'ceph_health' in kinds:
        seen['ceph'] = _read_ceph(cid, mgr, now)
        if seen['ceph'] is not None:
            _note(cid, 'ceph', True, str((seen['ceph'].get('health') or {}).get('status', '')))
    if 'ceph_osd_latency' in kinds:
        seen['osd'] = ceph_osds(cid, mgr, now=now)
    if 'replication' in kinds:
        seen['replication'] = _read_replication(cid, mgr, now)
    if 'backup_coverage' in kinds:
        seen['backup'] = _read_coverage(cid, mgr, now)
    if 'zfs_health' in kinds:
        seen['zfs_nodes'] = _plan_zfs(cid, mgr, now)
    if 'clock_drift' in kinds:
        hit = _clock.get(cid)
        seen['clock_due'] = hit is None or not 0 <= now - hit['at'] < CLOCK_EVERY
    if 'qdevice' in kinds:
        seen['qdevice'] = v = qdevice.view(cid, mgr, now=now)
        if v is None:
            _note(cid, 'qdevice', False, 'node list unreadable')
        else:
            rows = v['nodes']
            asked = [r for r in rows if r['asked']]
            _note(cid, 'qdevice', all(r['answered'] for r in asked),
                  f"{sum(1 for r in asked if r['answered'])} of {len(asked)} node(s) asked answered, "
                  f"{len(rows) - len(asked)} not reachable on an address of their own"
                  + (f", {sum(1 for r in rows if r['connected'])} connected" if v['present'] else ', no QDevice'))
    return seen


def _incus_tasks(mgr):
    """(rows, '') of the tasks of an Incus manager (incus_tasks.get_tasks, from memory), the
    exit text as their status as Proxmox VE has it; (None, why) while the listing of the
    cluster's operations was not read or is old: then what ran is not known."""
    from pegaprox.core.incus_tasks import LISTED_MAX, TASKS_KEPT
    if 'operations' not in (getattr(mgr, '_step_ok', None) or {}):
        return None, 'the operations were not listed yet'
    stale = mgr.step_stale('operations')
    if stale is not None:
        return None, f'the operations were not listed for {int(stale)} s'
    try:
        rows = mgr.get_tasks(limit=TASKS_KEPT + LISTED_MAX)
    except Exception as e:
        return None, f'task list unreadable ({type(e).__name__})'
    if not isinstance(rows, list):
        return None, 'task list unreadable'
    out = []
    for t in rows:
        if not isinstance(t, dict):
            continue
        if t.get('endtime') and t.get('status') == 'failed':
            t = dict(t, status=str(t.get('exitstatus') or 'failed')[:SUBJECT_MAX])
        out.append(t)
    return out, ''


def _read_incus_warnings(cid, mgr):
    """The warning rows of an Incus manager (incus_warnings.get_warnings), None when they
    were not read: a 403 of a certificate restricted to projects included."""
    get = getattr(mgr, 'get_warnings', None)
    try:
        rows = get() if get is not None else None
    except Exception as e:
        _note(cid, 'incus_warnings', False, f'warnings unreadable ({type(e).__name__})')
        return None
    if rows is None or getattr(rows, 'unavailable', False) or not isinstance(rows, list):
        why = getattr(rows, 'text', '') or 'not read'
        if getattr(rows, 'status', 0) == 403:
            why = ('Incus shows its warnings to a certificate that is not restricted to projects only'
                   if getattr(mgr, 'restricted', False) else 'Incus refused the list (HTTP 403)')
        _note(cid, 'incus_warnings', False, f'warnings unread: {why}'[:300])
        return None
    high = sum(1 for w in rows if w.get('severity') == 'high')
    cut = getattr(rows, 'cut', 0)
    _note(cid, 'incus_warnings', True, f'{len(rows)} warning(s) new or acknowledged, {high} high'
                                       + (f', {cut} more not kept (the list holds the first {len(rows)})' if cut else ''))
    return rows


def _incus_unread_vmids(cid, mgr):
    """The vmids of the guests of the projects Incus refused the last instance pass (a
    restricted certificate that lost a grant): unread, never gone. None when the map of
    the vmids could not be read, and then no guest of the cluster is gone."""
    refused = mgr.__dict__.get('_projects_refused') or frozenset()
    if not refused:
        return frozenset()
    try:
        return frozenset(r['vmid'] for r in get_db().incus_vmid_rows(cid) if r['project'] in refused)
    except Exception:
        return None


def _read_incus(cid, mgr, kinds, now):
    """_read_cluster of an Incus cluster (module docstring): the rules of INCUS_METRICS."""
    seen = {}
    if kinds & {'task_failed', 'snapshot_age', 'restart_loop'}:
        tasks, why = _incus_tasks(mgr)
        if tasks is None:
            _note(cid, 'tasks', False, f'operations unread: {why}')
        else:
            seen['tasks'], seen['fresh'] = _task_window(cid, tasks, now)
            _record_starts(cid, seen['fresh'], now)
            _note(cid, 'tasks', True, f"{len(tasks)} operation(s) known, {len(seen['tasks'])} in the window "
                                      f"(Incus keeps no task log)")
    if kinds & {'task_failed', 'snapshot_age', 'backup_coverage', 'restart_loop'}:
        try:
            seen['resources'] = mgr.get_vm_resources(max_age=60) or []
        except Exception:
            seen['resources'] = []
        # an UnreadList is empty too: no guests then is no guest gone
        seen['guests'] = _guests(seen['resources'])
        seen['unread_vmids'] = _incus_unread_vmids(cid, mgr)
    if 'snapshot_age' in kinds:
        seen['snapshot_plan'] = _plan_snapshot_reads(cid, seen.get('guests') or {}, seen.get('fresh') or [], now,
                                                     reread=SNAPSHOT_INCUS_REREAD)
    if 'backup_coverage' in kinds:
        seen['backup'] = _read_incus_coverage(cid, seen.get('guests'), now)
        seen['backup_jobs'] = 'pegaprox'
    if 'incus_warning' in kinds:
        seen['incus_warnings'] = _read_incus_warnings(cid, mgr)
    return seen


def _run_snapshot_reads(plans, now):
    """Read the planned snapshot lists: every cluster at once, SNAPSHOT_PARALLEL at a time
    against any one of them (pveproxy runs few workers)."""
    queues = [(cid, mgr, list(items)) for cid, mgr, items in plans if items]
    done = set()
    while any(q[2] for q in queues):
        chunk = []
        for cid, mgr, items in queues:
            chunk += [(cid, mgr, item) for item in items[:SNAPSHOT_PARALLEL]]
            del items[:SNAPSHOT_PARALLEL]
        results = run_concurrent(
            [lambda m=mgr, it=item: _read_snapshots(m, it[2], it[1], it[0]) for _, mgr, item in chunk],
            timeout=30)
        for (cid, _, item), snaps in zip(chunk, results):
            st = _snaps[cid]
            vmid = item[0]
            st['tried'][vmid] = now
            if snaps is None:
                continue
            st['guests'][vmid] = snaps
            st['dirty'].discard(vmid)
            done.add(cid)
    return done


# ---------------------------------------------------------------------------
# the rules
# ---------------------------------------------------------------------------

class _Pass:
    """What one look at a rule found: the conditions that hold, the objects seen fine
    (with what their resolved note says), and what tells an object that is gone - the
    jobs the cluster still lists, the guests it still has. None where it was not read."""

    def __init__(self, guests=None):
        self.firing = {}
        self.fine = {}
        self.known = None
        # an empty guest list may be a read that failed: then nothing counts as gone
        self.vmids = set(guests) if guests else None
        # guests that were not read (a project Incus refused): None for every guest
        self.unread = frozenset()


def _guest_label(guests, vmid):
    r = (guests or {}).get(int(vmid)) if str(vmid).isdigit() else None
    name = (r or {}).get('name')
    return f"{name} ({vmid})" if name else f"VM {vmid}"


def _target_ok(rule, node, vmid):
    ttype, tid = rule.get('target_type') or 'cluster', str(rule.get('target_id') or '')
    if ttype == 'node':
        return node == tid
    if ttype == 'vm':
        return str(vmid) == tid
    return True


def _eval_tasks(rule, seen, cname):
    window = seen.get('tasks')
    if window is None:
        return None
    type_re = check_pattern(rule.get('task_type') or 'vzdump')
    status_re = check_pattern(rule['task_status']) if rule.get('task_status') else None
    newest = {}
    for t in window:
        ttype = str(t.get('type') or '')
        if not type_re.fullmatch(ttype[:SUBJECT_MAX]):
            continue
        node, tid = str(t.get('node') or ''), str(t.get('id') or '')
        if not _target_ok(rule, node, tid):
            continue
        obj = f"task:{node}:{ttype}:{tid}"
        key = (_num(t.get('endtime')), _num(t.get('starttime')))
        if obj not in newest or key > newest[obj][0]:
            newest[obj] = (key, t)
    guests = seen.get('guests')
    p = _Pass(guests)
    for obj, (_, t) in newest.items():
        ttype, node, tid = str(t.get('type') or ''), str(t.get('node') or ''), str(t.get('id') or '')
        status = str(t.get('status') or '')
        label = _TASK_LABELS.get(ttype, ttype)
        if tid.isdigit():
            who = _guest_label(guests, tid)
            subject, where = f"{label} of {who}", f" on node {node}"
            target = ('vm', tid, who, f"vm:{tid}")
        else:
            subject = f"{label} on {node}" + (f" ({tid})" if tid else '')
            where = ''
            target = ('node', node, node, f"node:{node}")
        ok = status == 'OK' or (status.upper().startswith('WARNINGS') and not rule.get('task_warnings'))
        if ok:
            p.fine[obj] = (f"Resolved: {subject}", f"{subject}{where} succeeded again.")
            continue
        if status_re is not None and not status_re.search(status[:SUBJECT_MAX]):
            continue                      # a failure this rule does not ask about
        ended = datetime.fromtimestamp(_num(t.get('endtime'))).strftime('%Y-%m-%d %H:%M')
        p.firing[obj] = {
            'object': obj, 'target_type': target[0], 'target_id': target[1],
            'target_name': target[2], 'target_key': target[3],
            'name': f"{subject} failed",
            'message': f"{subject}{where} failed: {status[:SUBJECT_MAX]}",
            'value': _num(t.get('endtime')), 'display': status[:SUBJECT_MAX],
            'severity': 'warning',
            'details': [('Task', str(t.get('upid') or '')), ('Ended', ended)],
        }
    return p


def _eval_ceph(rule, seen, cname):
    data = seen.get('ceph')
    if not data:
        return None
    health = data.get('health') or {}
    state = str(health.get('status') or health.get('overall_status') or '')
    level = _CEPH_LEVELS.get(state)
    if level is None:
        return None
    p = _Pass()
    if level <= int(rule.get('threshold') or 0):
        p.fine['ceph'] = (f"Resolved: Ceph on {cname}", f"Ceph on {cname} is back to {state}.")
        return p
    checks = health.get('checks') or {}
    ordered = sorted(checks.items(), key=lambda kv: (-_CEPH_LEVELS.get((kv[1] or {}).get('severity'), 0), kv[0]))
    parts = []
    for name, chk in ordered[:5]:
        msg = (((chk or {}).get('summary') or {}).get('message') or '').strip()
        parts.append(f"{name}: {msg}" if msg else name)
    if len(ordered) > 5:
        parts.append(f"{len(ordered) - 5} more")
    p.firing['ceph'] = {
        'object': 'ceph', 'target_type': 'cluster', 'target_id': '', 'target_name': cname,
        'target_key': '', 'name': f"Ceph {state} on {cname}",
        'message': f"Ceph on {cname} reports {state}" + (f": {'; '.join(parts)}" if parts else ''),
        'value': float(level), 'display': state,
        'severity': 'critical' if level >= 2 else 'warning',
        'changed_name': f"Ceph on {cname} is now {state}",
    }
    return p


def _eval_replication(rule, seen, cname, now):
    data = seen.get('replication')
    if not data:
        return None
    limit = int(rule.get('threshold') or _THRESHOLDS['replication'][0])
    guests = seen.get('guests')
    p = _Pass(guests)
    p.known = set()
    for job in data['jobs']:
        jid = str(job.get('id') or '')
        if not jid:
            continue
        p.known.add(f"replication:{jid}")
        guest = str(job.get('guest') or jid.split('-', 1)[0])
        if not _target_ok(rule, str(job.get('source') or ''), guest):
            continue
        obj = f"replication:{jid}"
        who = _guest_label(guests, guest)
        dest = job.get('target') or '?'
        if job.get('disable'):
            p.fine[obj] = (f"Resolved: replication {jid}", f"Replication job {jid} of {who} was disabled.")
            continue
        st = data['status'].get(jid)
        if st is None:
            continue                      # its source node did not answer: unknown, not fine
        fails = int(_num(st.get('fail_count')))
        err = str(st.get('error') or '').strip()
        last = _num(st.get('last_sync'))
        lag = (now - last) / 60.0 if last else 0.0
        base = {'object': obj, 'target_type': 'vm', 'target_id': guest, 'target_name': who,
                'target_key': f"vm:{guest}"}
        if fails > 0 or err:
            p.firing[obj] = dict(base, name=f"Replication {jid} of {who} is failing",
                                 message=(f"Replication job {jid} ({who} to {dest}) failed "
                                          f"{max(fails, 1)} time(s)" + (f": {err[:SUBJECT_MAX]}" if err else '')),
                                 value=-1.0, display='failed', severity='critical')
        elif last and lag > limit:
            p.firing[obj] = dict(base, name=f"Replication {jid} of {who} is behind",
                                 message=(f"Replication job {jid} ({who} to {dest}) last synced "
                                          f"{int(lag)} minutes ago, the limit is {limit}"),
                                 value=round(lag), display=f"{int(lag)} min", severity='warning')
        else:
            p.fine[obj] = (f"Resolved: replication {jid}",
                           f"Replication job {jid} ({who} to {dest}) is in sync again.")
    return p


def _eval_snapshots(rule, seen, cname, cid, now):
    st = _snaps.get(cid)
    guests = seen.get('guests') or {}
    if not st or not _seed_complete(cid, guests, now):
        return None
    days = int(rule.get('threshold') or _THRESHOLDS['snapshot_age'][0])
    cutoff = now - days * 86400
    skip_policy = rule.get('snapshot_ignore_policy', True)
    p = _Pass(guests)
    for vmid, snaps in st['guests'].items():
        r = guests.get(vmid) or {}
        if not _target_ok(rule, r.get('node') or '', vmid):
            continue
        obj = f"vm:{vmid}"
        who = _guest_label(guests, vmid)
        old = sorted((ts, name) for name, ts in snaps
                     if ts and ts < cutoff and not (skip_policy and name.startswith(POLICY_PREFIX)))
        if not old:
            p.fine[obj] = (f"Resolved: old snapshots on {who}",
                           f"{who} has no snapshot older than {days} days any more.")
            continue
        oldest_ts, oldest = old[0]
        age = int((now - oldest_ts) // 86400)
        p.firing[obj] = {
            'object': obj, 'target_type': 'vm', 'target_id': str(vmid), 'target_name': who,
            'target_key': obj, 'name': f"Old snapshots on {who}",
            'message': (f"{who} has {len(old)} snapshot(s) older than {days} days; the oldest, "
                        f"'{oldest}', is {age} days old"),
            'value': float(age), 'display': f"{age} days", 'severity': 'warning',
        }
    return p


def _eval_backup(rule, seen, cname, cid, now):
    uncovered = seen.get('backup')
    guests = seen.get('guests')
    if uncovered is None or not guests:
        return None                       # an empty guest list may be a read that failed
    grace = int(rule.get('threshold') or 0) * 3600
    skip = {t.lower() for t in (rule.get('backup_exclude_tags') or ())}
    tags = seen.get('tags') or {}
    since = (_backup.get(cid) or {}).get('since') or {}
    p = _Pass(guests)
    # MK Dec 2026 (#542) - on Incus the job is a scheduled backup task of PegaProx
    scheduled = seen.get('backup_jobs') == 'pegaprox'
    # what the rule watches; an open incident of a guest outside it (a template now, tagged
    # to be left out, on another node) closes without a word
    p.known = set()
    for vmid, r in guests.items():
        if not _target_ok(rule, r.get('node') or '', vmid) or (skip & tags.get(vmid, set())):
            continue
        obj = f"vm:{vmid}"
        p.known.add(obj)
        who = _guest_label(guests, vmid)
        if vmid not in uncovered:
            p.fine[obj] = ((f"Resolved: {who} has a scheduled backup",
                            f"A scheduled backup task of PegaProx covers {who} on {cname} now.") if scheduled else
                           (f"Resolved: {who} has a backup job", f"A backup job of {cname} covers {who} now."))
            continue
        if now - since.get(vmid, now) < grace:
            continue                      # new to the list: a job may still be on its way
        node, state = r.get('node') or '?', r.get('status') or 'unknown'
        p.firing[obj] = {
            'object': obj, 'target_type': 'vm', 'target_id': str(vmid), 'target_name': who,
            'target_key': obj, 'name': f"No backup job covers {who}",
            'message': f"{who} on node {node} ({state}) is in no backup job of {cname}",
            'value': 1.0, 'display': 'no backup job', 'severity': 'warning',
            'details': [('Node', node), ('Status', state)],
        }
        if scheduled:
            p.firing[obj].update(name=f"No scheduled backup covers {who}",
                                 message=f"{who} on member {node} ({state}) is in no scheduled backup task of "
                                         f"PegaProx on {cname}",
                                 display='no scheduled backup', details=[('Member', node), ('Status', state)])
    return p


def _warning_object(w):
    """(object key, node, vmid) of an Incus warning row: the heartbeat warnings of one member
    are one object about that member, a warning of a known guest is about the guest, any
    other about the member that reported it."""
    if w.get('offline_member'):
        return f"incus_warning:node:{w['offline_member']}:offline", w['offline_member'], None
    if w.get('vmid') is not None:
        return f"incus_warning:vm:{w['vmid']}:{w['uuid']}", w.get('member') or '', w['vmid']
    return f"incus_warning:node:{w.get('member') or ''}:{w['uuid']}", w.get('member') or '', None


def _eval_incus_warnings(rule, seen, cname, cid):
    """MK Dec 2026 (#542, D19) - one incident per warning Incus lists as new or acknowledged
    at the rule's severity or above; Incus' high is critical, the rest a warning. A member's
    heartbeat warnings count while they still count up (incus_warnings: live). An open
    incident Incus no longer lists so is resolved where the list was kept whole: one cut at
    the rule's severity or above (incus_warnings.WarningRows) resolves nothing it cannot
    see. PegaProx acknowledges nothing in Incus."""
    rows = seen.get('incus_warnings')
    if rows is None:
        return None                       # not read (a restricted certificate's 403 too): no change
    floor = _int_in(rule.get('threshold'), 0, 2) or 0
    cut_rank = getattr(rows, 'cut_rank', None) if getattr(rows, 'cut', 0) else None
    whole = cut_rank is None or cut_rank < floor
    groups = {}
    for w in rows:
        if WARNING_RANK.get(w.get('severity'), 0) < floor or not w.get('live', True):
            continue
        obj, node, vmid = _warning_object(w)
        if _target_ok(rule, node, '' if vmid is None else vmid):
            groups.setdefault(obj, []).append(w)
    p = _Pass()
    for obj, ws in groups.items():
        w = max(ws, key=lambda r: (r.get('last_seen') or 0, r['uuid']))
        count = sum(int(r.get('count') or 0) for r in ws)
        high = any(r.get('severity') == 'high' for r in ws)
        acked = all(r.get('status') == 'acknowledged' for r in ws)
        node = w.get('member') or ''
        if w.get('offline_member'):
            m = w['offline_member']
            target = ('node', m, m, f"node:{m}")
            name = f"Cluster member {m} does not answer the heartbeat"
            text = f"Incus reports {count} failed heartbeat(s) of cluster member {m}"
            display = f"{count} failed heartbeat(s)"
        elif w.get('vmid') is not None:
            who = f"{w['instance']} ({w['vmid']})" if w.get('instance') else f"VM {w['vmid']}"
            target = ('vm', str(w['vmid']), who, f"vm:{w['vmid']}")
            name = f"Incus warns about {who}: {w['type']}"
            text = f"{w['type']} on {who}" + (f" (member {node})" if node else '')
            display = f"seen {count} time(s)"
        else:
            target = ('node', node, node or cname, f"node:{node}" if node else '')
            name = f"Incus warning on {node or cname}: {w['type']}"
            text = f"{w['type']} on {node or cname}"
            display = f"seen {count} time(s)"
        if w.get('message'):
            text += f": {w['message']}"
        if acked:
            text += ' (acknowledged in Incus)'
        last = datetime.fromtimestamp(w['last_seen']).strftime('%Y-%m-%d %H:%M:%S') if w.get('last_seen') else '-'
        p.firing[obj] = {
            'object': obj, 'target_type': target[0], 'target_id': target[1], 'target_name': target[2],
            'target_key': target[3], 'name': name[:SUBJECT_MAX], 'message': text,
            'value': float(count), 'display': display, 'severity': 'critical' if high else 'warning',
            'details': [('Warning', w['type']), ('Severity in Incus', w.get('severity') or 'low'),
                        ('Reported by', node or '-'), ('Project', w.get('project') or '-'),
                        ('Status in Incus', w.get('status') or '-'), ('Last seen', last)],
        }
    rid = rule.get('id', '')
    held = get_db().conn.execute(
        "SELECT object_key, target_name FROM active_alerts WHERE cluster_id = ? AND alert_id = ? AND metric = ? "
        "AND resolved_at IS NULL", (cid, rid, 'incus_warning')).fetchall()
    for obj, tname in held:
        if not obj or obj in p.firing or not whole:
            continue
        if obj.endswith(':offline'):
            p.fine[obj] = (f"Resolved: heartbeat of {tname}",
                           f"Incus reports no failed heartbeat of cluster member {tname} any more.")
        else:
            p.fine[obj] = (f"Resolved: Incus warning on {tname}",
                           f"Incus lists this warning on {tname} as new or acknowledged no more.")
    return p


def _eval_zfs(rule, seen, cname, cid):
    z = seen.get('zfs')
    st = _zfs.get(cid)
    if not z or st is None:
        return None
    errors_too = _int_in(rule.get('threshold'), 0, 1) != 1
    p = _Pass()
    # what the cluster still has: an incident of a pool its node no longer lists, or of
    # a node that left, closes without a word
    p.known = {f"zfs:{node}:{name}" for node, pools in st['pools'].items() for name in pools}
    for node in sorted(z['read']):
        if not _target_ok(rule, node, None):
            continue
        for name, health in sorted(st['pools'].get(node, {}).items()):
            obj = f"zfs:{node}:{name}"
            _at, detail = st['detail'].get((node, name), (0, None))
            has_errors = bool(detail and detail['has_errors'])
            if health == zpool.HEALTHY and not (errors_too and has_errors):
                if errors_too and detail is None:
                    continue              # its error counts not read yet: unknown, not fine
                p.fine[obj] = (f"Resolved: ZFS pool {name} on {node}",
                               f"ZFS pool {name} on node {node} is ONLINE"
                               + (" with no errors" if errors_too else '') + " again.")
                continue
            lvl = zpool.level(health, has_errors)
            devices = (detail or {}).get('devices') or []
            notes = [zpool.device_note(d)[:SUBJECT_MAX] for d in devices[:5]]
            if len(devices) > 5:
                notes.append(f"{len(devices) - 5} more")
            if detail and detail['data_errors']:
                notes.append(detail['data_errors'][:SUBJECT_MAX])
            if health == zpool.HEALTHY:
                name_of, display = f"ZFS pool {name} on {node} has errors", 'errors'
                changed = f"ZFS pool {name} on {node} is ONLINE again, with errors"
            else:
                display = health or 'UNKNOWN'
                name_of = f"ZFS pool {name} on {node} is {display}"
                changed = f"ZFS pool {name} on {node} is now {display}"
            rows = [('Node', node), ('Pool', name), ('State', display)]
            scan = (detail or {}).get('scan') or {}
            if scan.get('text'):
                rows.append(('Last scan', scan['text']))
            p.firing[obj] = {
                'object': obj, 'target_type': 'node', 'target_id': node, 'target_name': node,
                'target_key': f"node:{node}", 'name': name_of,
                'message': f"ZFS pool {name} on node {node} is {health or 'UNKNOWN'}"
                           + (' with errors' if health == zpool.HEALTHY else '')
                           + (f": {'; '.join(notes)}" if notes else ''),
                'value': float(lvl), 'display': display,
                'severity': 'critical' if lvl >= 3 or (detail and detail['data_errors']) else 'warning',
                'changed_name': changed, 'details': rows,
            }
    return p


def _eval_clock(rule, seen, cname):
    """One incident per node whose clock is surely off ours by more than the limit, closed
    once it is surely within it. With whole seconds from Proxmox the band between the two
    is too close to call, and an open incident stays as it is there."""
    entry = seen.get('clock')
    if not entry:
        return None
    limit = int(rule.get('threshold') or _THRESHOLDS['clock_drift'][0])
    readings = entry['nodes']
    p = _Pass()
    # a node that left takes its incident along; an offline one keeps it until it answers
    p.known = {f"clock:{n}" for n in entry['known']}
    # every node off the same way by about as much: likelier this host's clock than theirs
    ours = len(readings) >= 2 and (all(o - e > limit for o, e in readings.values())
                                   or all(o + e < -limit for o, e in readings.values()))
    if ours:
        offs = [o for o, _e in readings.values()]
        ours = max(offs) - min(offs) <= 2 * max(e for _o, e in readings.values()) + 1
    for node in sorted(readings):
        if not _target_ok(rule, node, None):
            continue
        off, err = readings[node]
        obj = f"clock:{node}"
        if abs(off) + err <= limit:
            p.fine[obj] = (f"Resolved: clock of {node}",
                           f"The clock of node {node} is within {limit} s of PegaProx again.")
            continue
        if abs(off) - err <= limit:
            continue
        way = 'ahead of' if off > 0 else 'behind'
        note = (f" Every node of {cname} is about as far off: the clock of the PegaProx host may "
                f"be the one that is wrong." if ours else '')
        p.firing[obj] = {
            'object': obj, 'target_type': 'node', 'target_id': node, 'target_name': node,
            'target_key': f"node:{node}", 'name': f"Clock of {node} is off by {abs(off):.0f} s",
            'message': f"The clock of node {node} is {abs(off):.1f} s {way} PegaProx, the limit is {limit} s."
                       + note,
            'value': round(off, 1), 'display': f"{off:+.1f} s",
            'severity': 'critical' if abs(off) - err >= CLOCK_CRITICAL else 'warning',
            'details': [('Node', node), ('Offset', f"{off:+.1f} s (± {err:.1f} s)"), ('Limit', f"{limit} s")],
        }
    return p


def _eval_qdevice(rule, seen):
    """One incident per node whose QDevice daemon is not connected to the QNetd host, or
    that answers without a daemon while the cluster has a QDevice; closed once it is
    connected again. A node that was not asked or did not answer stays as it is. Every
    node asked answering without a daemon is a QDevice taken out of the cluster: what was
    open closes without a word. Without a QDevice seen since this process started, an
    open incident is left alone too - after a restart it is the only trace of one."""
    v = seen.get('qdevice')
    if v is None:
        return None
    p = _Pass()
    p.known = {f"qdevice:{r['node']}" for r in v['nodes']}
    if v.get('removed'):
        p.known = set()
        return p
    if not v['present'] and not v.get('seen'):
        return p
    answered = [r for r in v['nodes'] if r['answered']]
    qnetd = v.get('qnetd_host') or 'the QNetd host'
    # two nodes or more and none of them connected: likelier the QNetd host or the way to it
    lost = len(answered) >= 2 and not any(r['connected'] for r in answered)
    for r in answered:
        node = r['node']
        if not _target_ok(rule, node, None):
            continue
        obj = f"qdevice:{node}"
        if r['connected']:
            p.fine[obj] = (f"Resolved: QDevice on {node}",
                           f"The QDevice daemon of node {node} is connected to {qnetd} again.")
            continue
        if r['present']:
            state = r.get('state') or 'unknown'
            name = f"QDevice not connected on {node}"
            message = f"The QDevice daemon of node {node} reports {state} for {qnetd}."
        else:
            state = 'no daemon'
            name = f"QDevice daemon not answering on {node}"
            # most often a node that came after the setup, which gives it no certificate and no
            # daemon. Setting it up again only fits an even node count (the setup refuses odd ones)
            count = len(v['nodes'])
            way = ("remove the QDevice in PegaProx and set it up again" if count % 2 == 0 else
                   f"remove the QDevice in PegaProx; Proxmox VE advises against a QDevice for an odd "
                   f"number of nodes ({count} here)")
            message = (f"Node {node} answers without a QDevice: its corosync-qdevice daemon is not "
                       f"running, so it does not reach {qnetd}. If it joined the cluster after the QDevice "
                       f"was set up, it got neither the certificate nor the daemon: {way}.")
        if lost:
            message += (f" None of the {len(answered)} nodes PegaProx asked is connected: the cluster "
                        f"may have lost the vote of the QDevice.")
        p.firing[obj] = {
            'object': obj, 'target_type': 'node', 'target_id': node, 'target_name': node,
            'target_key': f"node:{node}", 'name': name, 'message': message,
            'value': 0.0, 'display': state, 'severity': 'critical' if lost else 'warning',
            'details': [('Node', node), ('State', state), ('QNetd host', qnetd),
                        ('Last poll', r.get('last_poll') or '-')],
        }
    return p


def _eval_qnetd(rule, seen):
    """One incident per QNetd host this cluster votes through, not one per node: the
    QDevice rule says which nodes lost it, this one that the host itself is down or its
    corosync-qnetd stopped. A host without a recent enough read is left as it is; one the
    cluster no longer hangs on closes without a word. The incident names no host, address
    or error: anybody with the cluster sees its alerts, the QNetd hosts are an
    administrator's (Settings > High Availability > QNetd hosts has the rest)."""
    rows = seen.get('qnetd')
    if rows is None:
        return None
    p = _Pass()
    p.known = {f"qnetd:{r['qnetd_id']}" for r in rows}
    for r in rows:
        obj = f"qnetd:{r['qnetd_id']}"
        if r['state'] == 'unknown':
            continue
        if r['state'] == 'ok':
            p.fine[obj] = ('Resolved: QNetd host',
                           'The QNetd host this cluster votes through answers and corosync-qnetd runs again.')
            continue
        what = {'down': 'does not answer', 'inactive': 'answers, but corosync-qnetd is not running',
                'outdated': 'runs a helper older than this PegaProx speaks'}.get(r['state'], 'is not ready')
        message = (f"The QNetd host this cluster votes through {what}. The cluster keeps quorum while "
                   f"all its nodes run, but loses the vote of its QDevice. Which host and why: Settings > "
                   f"High Availability > QNetd hosts.")
        p.firing[obj] = {
            'object': obj, 'target_type': 'cluster', 'target_id': None,
            'target_name': 'QNetd host', 'target_key': '',
            'name': f"QNetd host {r['state']}", 'message': message,
            'value': 0.0, 'display': r['state'], 'severity': 'critical' if r['state'] == 'down' else 'warning',
            'details': [('State', r['state']), ('Last read', r.get('read_at') or '-')],
        }
    return p


_OCFS2_WHERE_MAX = 6


def _ocfs2_where(items):
    nodes = sorted({i['node'] for i in items if i.get('node')})
    stores = sorted({i['storage'] for i in items if i.get('storage')})
    parts = []
    for label, names in (('storage', stores), ('node', nodes)):
        if names:
            shown = ', '.join(names[:_OCFS2_WHERE_MAX]) + (f' and {len(names) - _OCFS2_WHERE_MAX} more'
                                                          if len(names) > _OCFS2_WHERE_MAX else '')
            parts.append(f"{label}{'s' if len(names) > 1 else ''} {shown}")
    return '; '.join(parts)


def _eval_ocfs2(rule, seen):
    """One incident per OCFS2 domain and kind of trouble (the item code), whatever number of
    nodes or storages it is about; one more while part of the domain cannot be read or its
    last look is too old. What could not be read keeps every incident of that domain open:
    only a look that read everything closes one. A domain that is gone closes its incidents
    without a word. The texts name nodes and storages, never a WWID, path or kernel line:
    anybody with the cluster sees its alerts."""
    from pegaprox.background import ocfs2_health
    rows = seen.get('ocfs2')
    if rows is None:
        return None
    crit_only = _int_in(rule.get('threshold'), 0, 1) == 1
    p = _Pass()
    p.known = set()
    for r in rows:
        dom = r['domain']
        label = r.get('display_name') or dom
        codes = ocfs2_health.ALERT_CODES
        p.known.update(f"ocfs2:{dom}:{c}" for c in codes)
        p.known.add(f"ocfs2:{dom}:unknown")
        if r['state'] == 'pending':
            continue                      # not looked at yet by this instance: no change either way
        groups = {}
        for it in r['items']:
            if it['code'] in codes and (it['severity'] == 'critical' or not crit_only):
                groups.setdefault(it['code'], []).append(it)
        for code, its in sorted(groups.items()):
            obj = f"ocfs2:{dom}:{code}"
            crit = any(i['severity'] == 'critical' for i in its)
            what = ocfs2_health.title(code)
            where = _ocfs2_where(its)
            p.firing[obj] = {
                'object': obj, 'target_type': 'cluster', 'target_id': None,
                'target_name': f"OCFS2 {label}", 'target_key': '',
                'name': f"OCFS2 {label}: {what}",
                'message': f"OCFS2 domain {label}: {what}" + (f" ({where})" if where else '') + '.',
                'value': float(len(its)), 'display': 'critical' if crit else 'warning',
                'severity': 'critical' if crit else 'warning',
                'details': [('Domain', label), ('Found', what)] + ([('Where', where)] if where else []),
            }
        unread = r['state'] == 'stale' or bool(r['unknown'])
        if unread:
            obj = f"ocfs2:{dom}:unknown"
            if r['state'] == 'stale':
                message = (f"PegaProx has no recent status of the OCFS2 domain {label}: its last look is too old "
                           f"or never happened.")
            else:
                where = _ocfs2_where(r['unknown'])
                parts = sorted({u['what'] for u in r['unknown'] if u.get('what')})
                message = (f"PegaProx could not read all of the OCFS2 domain {label} ({', '.join(parts[:6])}"
                           + (f"; {where}" if where else '') + "). Nothing it could not read counts as fine.")
            p.firing[obj] = {
                'object': obj, 'target_type': 'cluster', 'target_id': None,
                'target_name': f"OCFS2 {label}", 'target_key': '',
                'name': f"OCFS2 {label}: status unknown", 'message': message,
                'value': float(len(r['unknown']) or 1), 'display': 'unknown', 'severity': 'warning',
                'details': [('Domain', label), ('State', 'unknown')],
            }
            continue
        for code in codes:
            obj = f"ocfs2:{dom}:{code}"
            if obj not in p.firing:
                p.fine[obj] = (f"Resolved: OCFS2 {label}", f"OCFS2 domain {label}: cleared "
                               f"({ocfs2_health.title(code)}).")
        p.fine[f"ocfs2:{dom}:unknown"] = (f"Resolved: OCFS2 {label}",
                                          f"PegaProx reads all of the OCFS2 domain {label} again.")
    return p


def _eval_site_recovery(rule, seen, now, cid=''):
    """MK Dec 2026 (#806) - one incident per guest whose copy on this cluster a failover left
    behind and PegaProx has not fenced: the fence failed, it is owed longer than the
    threshold while the cluster answers, both copies took writes, or an earlier version's
    mark waits for an admin to say which copy counts. A copy seen fenced or gone closes it.

    MK Dec 2026 - the threshold counts from when the cluster answers again, not from the
    failover: the failover is mostly because it did not, and after an hour away its copy was
    reported on the first tick back, before the fence had its turn. Kept per process
    (_sr_answering): after a restart the time starts over, an open incident stays open."""
    rows = seen.get('sr')
    if rows is None:
        return None
    wait = (_int_in(rule.get('threshold'), 0, 60) or 0) * 60
    p = _Pass()
    p.known = {f"sr:{r['plan_id']}:{r['vmid']}" for r in rows}
    before, answering = _sr_answering.get(cid) or {}, {}
    for r in rows:
        obj = f"sr:{r['plan_id']}:{r['vmid']}"
        state = r['fence_state'] or 'owed'
        if state == 'owed' and r['reachable']:
            answering[obj] = max(before.get(obj, now), r['owed_since'] or now)
    _sr_answering[cid] = answering
    for r in rows:
        obj = f"sr:{r['plan_id']}:{r['vmid']}"
        state = r['fence_state'] or 'owed'
        label = f"{r['vm_name'] or 'guest'} ({r['vmid']})"
        why = None
        if r['source_diverged']:
            why = ('critical', 'ran through the failover: both copies took writes since. PegaProx stopped '
                               'the copy here; fail back or discard decides which data is kept')
        elif state == 'failed':
            why = ('critical', f"could not be fenced: {r['fence_note'] or 'see Site Recovery'}")
        elif obj in answering and now - answering[obj] >= wait:
            why = ('critical', 'is not fenced yet although this cluster answers')
        elif state == 'review':
            why = ('warning', 'was failed over by an earlier version: say in Site Recovery which copy counts')
        if why is None:
            if state in ('fenced', 'gone'):
                p.fine[obj] = (f"Resolved: {label}", f"The copy of {label} on this cluster is "
                                                      f"{'fenced' if state == 'fenced' else 'gone'}.")
            continue
        p.firing[obj] = {
            'object': obj, 'target_type': 'cluster', 'target_id': None,
            'target_name': f"Site Recovery {r['plan_name']}", 'target_key': '',
            'name': f"Site Recovery {r['plan_name']}: copy of {label} {state}",
            'message': (f"Recovery plan '{r['plan_name']}' failed {label} over to '{r['target_name']}'. "
                        f"Its copy on this cluster {why[1]}."),
            'value': 1.0, 'display': state, 'severity': why[0],
            'details': [('Plan', r['plan_name']), ('Guest', label), ('Copy here', state)],
        }
    return p


def _eval_restarts(rule, seen, cname, cid, now):
    """One incident per guest that started `threshold` times within the window; it closes
    once the guest stayed quiet for a whole window, so a loop is said once, not on every
    start in it."""
    guests = seen.get('guests')
    if seen.get('tasks') is None or not guests:
        return None                       # without this tick's tasks a quiet guest may not be quiet
    need = int(rule.get('threshold') or _THRESHOLDS['restart_loop'][0])
    minutes = _int_in(rule.get('restart_window_minutes'), 1, RESTART_WINDOW_MAX) or RESTART_WINDOW_DEFAULT
    since = now - minutes * 60
    starts = _starts.get(cid) or {}
    p = _Pass(guests)
    for vmid, r in guests.items():
        node = r.get('node') or ''
        if not _target_ok(rule, node, vmid):
            continue
        obj = f"vm:{vmid}"
        who = _guest_label(guests, vmid)
        recent = [s for s in starts.get(vmid, ()) if s > since]
        if not recent:
            p.fine[obj] = (f"Resolved: {who} stopped restarting",
                           f"{who} has not started again for {minutes} minutes.")
            continue
        if len(recent) < need:
            continue
        last = datetime.fromtimestamp(recent[-1]).strftime('%Y-%m-%d %H:%M:%S')
        p.firing[obj] = {
            'object': obj, 'target_type': 'vm', 'target_id': str(vmid), 'target_name': who,
            'target_key': obj, 'name': f"{who} is in a restart loop",
            'message': f"{who} on node {node or '?'} started {len(recent)} times in the last {minutes} minutes",
            'value': float(len(recent)), 'display': f"{len(recent)} starts", 'severity': 'warning',
            'details': [('Node', node or '?'), ('Starts', f"{len(recent)} in {minutes} minutes"),
                        ('Last start', last)],
        }
    return p


def _ms_text(ms):
    return '-' if ms is None else f"{ms:.0f} ms"


def _eval_osds(rule, seen):
    """One incident per OSD whose apply or commit latency was above the limit in each of the
    last OSD_STREAK reads, so one slow minute does not page; closed once a read has it at or
    below the limit. An OSD without latency figures in the last read (down, or a Ceph that
    does not report them) stays as it is, and one that left the tree closes without a word."""
    entry = seen.get('osd')
    if not entry:
        return None
    limit = int(rule.get('threshold') or _THRESHOLDS['ceph_osd_latency'][0])
    p = _Pass()
    p.known = {f"osd:{o['host']}:{oid}" for oid, o in entry['osds'].items()}
    for oid, o in sorted(entry['osds'].items()):
        host = o['host']
        if not _target_ok(rule, host, None):
            continue
        obj = f"osd:{host}:{oid}"
        hist = entry['hist'].get(oid) or []
        if not hist or hist[-1] is None:
            continue
        if hist[-1] <= limit:
            p.fine[obj] = (f"Resolved: latency of osd.{oid} on {host}",
                           f"osd.{oid} on node {host} is at or below {limit} ms again "
                           f"(apply {_ms_text(o['apply'])}, commit {_ms_text(o['commit'])}).")
            continue
        streak = hist[-OSD_STREAK:]
        if len(streak) < OSD_STREAK or any(v is None or v <= limit for v in streak):
            continue                      # not long enough yet to say
        worst = hist[-1]
        p.firing[obj] = {
            'object': obj, 'target_type': 'node', 'target_id': host, 'target_name': host,
            'target_key': f"node:{host}", 'name': f"osd.{oid} on {host} is slow",
            'message': (f"osd.{oid} on node {host}: apply latency {_ms_text(o['apply'])}, commit latency "
                        f"{_ms_text(o['commit'])}, above {limit} ms in each of the last {OSD_STREAK} reads"),
            'value': round(worst, 1), 'display': f"{worst:.0f} ms",
            'severity': 'critical' if worst >= OSD_CRITICAL * limit else 'warning',
            'details': [('OSD', f"osd.{oid}"), ('Node', host), ('Apply latency', _ms_text(o['apply'])),
                        ('Commit latency', _ms_text(o['commit'])), ('Limit', f"{limit} ms")],
        }
    return p


def _span(seconds):
    """A duration as people say it: 45 min, 7 h 20 min, 3 d 4 h."""
    minutes = max(0, int(seconds // 60))
    if minutes < 60:
        return f"{minutes} min"
    hours, minutes = divmod(minutes, 60)
    if hours < 48:
        return f"{hours} h {minutes} min" if minutes else f"{hours} h"
    days, hours = divmod(hours, 24)
    return f"{days} d {hours} h" if hours else f"{days} d"


def _eval_own_replication(rule, seen, cname, now):
    """One incident per replication job of PegaProx's own (cross-cluster, and the ones
    behind the recovery plans) whose last successful run is older than the RPO: the rule's
    minutes, or twice the job's interval when it says 0. A job with no success on record
    counts from its creation, one that was just switched on again or failed back from when
    it came back. A disabled job, or one held while its guest is failed over, closes."""
    jobs = seen.get('xcrepl')
    if jobs is None:
        return None
    from pegaprox.background.cross_cluster_replication import is_job_inflight
    from pegaprox.core.migration_tunnel import unnamed
    guests = seen.get('guests')
    minutes = _int_in(rule.get('threshold'), 0, _THRESHOLDS['replication_rpo'][2]) or 0
    p = _Pass()
    p.known = {f"xcrepl:{j['vmid']}:{j['id']}" for j in jobs}
    for j in jobs:
        vmid, jid = j['vmid'], j['id']
        if not _target_ok(rule, '', vmid):
            continue
        obj = f"xcrepl:{vmid}:{jid}"
        who = _guest_label(guests, vmid)
        dest = _cluster_name(j['target'])
        route = (f"{who} to node {j['target_node'] or '?'} of {cname}" if j['target'] == j['source']
                 else f"{who} from {cname} to {dest}")
        resolved = f"Resolved: replication of {who}"
        if not j['enabled']:
            p.fine[obj] = (resolved, f"Replication job {jid} ({route}) was disabled.")
            continue
        if j['held']:
            p.fine[obj] = (resolved, f"Replication job {jid} ({route}) waits for the failback of its guest.")
            continue
        rpo = minutes * 60 or 2 * j['interval']
        since = max(j['success'] or j['created'] or 0, j['resumed'] or 0)
        if not since:
            continue                      # no time to count from: unknown, not fine
        age = now - since
        if age <= rpo:
            p.fine[obj] = (resolved, f"Replication job {jid} ({route}) is within its RPO of {_span(rpo)} again.")
            continue
        if j['resumed'] and since == j['resumed']:
            when = f"came back {_span(age)} ago and has not completed a run since"
        elif j['success']:
            when = f"last ran successfully {_span(age)} ago"
        else:
            when = f"has no successful run on record since it was created {_span(age)} ago"
        # NS Jan 2027 - a tunnel refusal names the node the copy lands on and the version installed
        # there. The incident is one row for every reader of the source cluster's alerts, a guest's
        # confined viewer and a tenant without the target among them, so it is worded without
        # them, in full before the cut: the replication list hands the wording to who may read it
        err = unnamed(j['last_error']).rstrip('.') if j['last_status'] == 'error' else ''
        message = f"Replication job {jid} ({route}) {when}; the RPO is {_span(rpo)}"
        if err:
            message += f". The last run failed: {err[:SUBJECT_MAX]}"
        if is_job_inflight(jid):
            message += '. A run is under way'
        rows = [('Job', jid), ('Guest', who), ('Source', cname),
                ('Target', dest + (f", node {j['target_node']}" if j['target_node'] else '')),
                ('Last success', datetime.fromtimestamp(j['success']).strftime('%Y-%m-%d %H:%M')
                 if j['success'] else 'none on record'),
                ('RPO', _span(rpo) + ('' if minutes else ' (twice the interval)'))]
        if err:
            rows.append(('Last error', err[:SUBJECT_MAX]))
        p.firing[obj] = {
            'object': obj, 'target_type': 'vm', 'target_id': str(vmid), 'target_name': who,
            'target_key': f"vm:{vmid}", 'name': f"Replication of {who} is past its RPO",
            'message': message + '.', 'value': float(round(age / 60)), 'display': _span(age),
            'severity': 'critical' if age > 2 * rpo else 'warning', 'details': rows,
        }
    return p


_RUN_FAILED = '. The last run failed: '
# a tunnel refusal unnamed() could not word: cut at SUBJECT_MAX before the part it matches on
_REFUSAL_LEFT = re.compile(r"Proxmox VE refuses this move: (?!the source node runs)"
                           r"|The (?:qemu-server|pve-container) version of (?!the source node or of the target cluster)")


def incident_message(metric, message):
    """The message of a stored incident as it is handed out: an RPO incident written before
    _eval_own_replication worded the failed run without nodes has it worded now, and one
    whose refusal was cut too short for that says only that the last run failed. NS Jan 2027"""
    if metric != 'replication_rpo' or not isinstance(message, str) or _RUN_FAILED not in message:
        return message
    from pegaprox.core.migration_tunnel import unnamed
    head, err = message.split(_RUN_FAILED, 1)
    err = unnamed(err)
    if _REFUSAL_LEFT.search(err):
        return f"{head}. The last run failed."
    return f"{head}{_RUN_FAILED}{err}"


def _restore_marks(cid):
    """{vmid: mark} of the restore tests of a cluster, None when unreadable."""
    try:
        from pegaprox.core.recovery import load_marks
        marks = load_marks(cid)
    except Exception as e:
        _note(cid, 'restore_tests', False, f'restore test results unreadable: {e}')
        return None
    _note(cid, 'restore_tests', True, f'{len(marks)} guest(s) with a restore test on record')
    return marks


def _eval_restore_tests(rule, seen, cname, now):
    """One incident per guest that passed no restore test within the rule's days: never
    tested, tested too long ago, or failing since. Closed by a test that passes. The test
    guests of a run (tagged pegaprox-verify) and guests tagged as the rule leaves out are
    not watched, and an incident of one closes without a word."""
    marks, guests = seen.get('restore_marks'), seen.get('guests')
    if marks is None or not guests:
        return None                       # an empty guest list may be a read that failed
    days = _int_in(rule.get('threshold'), 1, _THRESHOLDS['restore_test_age'][2]) or _THRESHOLDS['restore_test_age'][0]
    cutoff = now - days * 86400
    from pegaprox.core.recovery import TEST_TAG
    skip = {t.lower() for t in (rule.get('backup_exclude_tags') or ())}
    tags = seen.get('tags') or {}
    p = _Pass(guests)
    p.known = set()
    for vmid, r in guests.items():
        own = tags.get(vmid) or {t.strip().lower() for t in re.split(r'[;,\s]+', str(r.get('tags') or '')) if t.strip()}
        if TEST_TAG in own or (skip & own) or not _target_ok(rule, r.get('node') or '', vmid):
            continue
        obj = f"vm:{vmid}"
        p.known.add(obj)
        who = _guest_label(guests, vmid)
        m = marks.get(vmid) or {}
        ok_at = m.get('ok_at') if isinstance(m.get('ok_at'), (int, float)) else None
        if ok_at and ok_at >= cutoff:
            p.fine[obj] = (f"Resolved: restore test of {who}",
                           f"A restore test of {who} passed {_span(now - ok_at)} ago.")
            continue
        fail_at = m.get('fail_at') if isinstance(m.get('fail_at'), (int, float)) else None
        failing = m.get('last_result') in ('failed', 'error') and fail_at and (not ok_at or fail_at >= ok_at)
        when = (f"the last one that passed was {_span(now - ok_at)} ago" if ok_at
                else 'none has passed yet' if fail_at else 'it has never been tested')
        message = f"No restore test of {who} passed in the last {days} days: {when}"
        rows = [('Guest', who), ('Cluster', cname), ('Window', f"{days} days"),
                ('Last passed', datetime.fromtimestamp(ok_at).strftime('%Y-%m-%d %H:%M') if ok_at else 'never')]
        if failing:
            cause = str(m.get('fail_cause') or 'failed')[:SUBJECT_MAX]
            message += f". The last test, {_span(now - fail_at)} ago, failed: {cause}"
            rows.append(('Last failure', cause))
        age = (now - ok_at) / 86400 if ok_at else None
        p.firing[obj] = {
            'object': obj, 'target_type': 'vm', 'target_id': str(vmid), 'target_name': who,
            'target_key': obj, 'name': f"No recent restore test of {who}",
            'message': message + '.', 'value': float(round(age)) if age is not None else -1.0,
            'display': f"{age:.0f} days" if age is not None else 'never',
            'severity': 'critical' if failing else 'warning', 'details': rows,
        }
    return p


# ---------------------------------------------------------------------------
# incidents and notices
# ---------------------------------------------------------------------------

def _severity(rule, auto):
    sev = rule.get('severity')
    return sev if sev and sev != 'auto' else auto


def _cluster_name(cid):
    name = getattr(getattr(cluster_managers.get(cid), 'config', None), 'name', None)
    return name if isinstance(name, str) and name else cid


def _apply(rule, cid, p, mutes, now):
    """Compare what the rule found with its open incidents; write and return the notices."""
    rid, metric = rule.get('id', ''), rule.get('metric')
    db = get_db()
    cur = db.conn.cursor()
    rows = cur.execute(
        "SELECT id, object_key, current_value, message, severity, target_type, target_id, target_name "
        "FROM active_alerts WHERE cluster_id = ? AND alert_id = ? AND metric = ? AND resolved_at IS NULL",
        (cid, rid, metric)).fetchall()
    open_rows = {(r['object_key'] or ''): _row(r) for r in rows}
    stamp = datetime.now().isoformat()
    notices, muted = [], 0
    for obj, c in p.firing.items():
        sev = _severity(rule, c['severity'])
        row = open_rows.get(obj)
        if row is not None:
            if c.get('changed_name') and row['current_value'] is not None \
                    and float(row['current_value']) != float(c['value']):
                if mute_for(mutes, cid, rid, obj, c.get('target_key', '')):
                    muted += 1
                else:
                    notices.append(('changed', c))
            if row['message'] != c['message'] or row['severity'] != sev or \
                    (row['current_value'] is None or float(row['current_value']) != float(c['value'])):
                cur.execute("UPDATE active_alerts SET message=?, severity=?, current_value=?, last_fired_at=? "
                            "WHERE id=?", (c['message'], sev, c['value'], stamp, row['id']))
            continue
        if mute_for(mutes, cid, rid, obj, c.get('target_key', '')):
            muted += 1
            continue
        cur.execute(
            """INSERT INTO active_alerts
               (id, alert_key, alert_id, cluster_id, metric, target_type, target_id, target_name,
                severity, message, current_value, threshold, operator, triggered_at, last_fired_at,
                escalation_step, object_key)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,?)""",
            (uuid.uuid4().hex[:12], f"{rid}:{cid}:{obj}", rid, cid, metric, c['target_type'],
             str(c.get('target_id') or ''), c['target_name'], sev, c['message'], c['value'],
             rule.get('threshold'), 'event', stamp, stamp, obj))
        notices.append(('firing', c))

    for obj, row in open_rows.items():
        if obj in p.firing:
            continue
        if obj in p.fine:
            cur.execute("UPDATE active_alerts SET resolved_at=?, resolved_by='clear' WHERE id=?",
                        (stamp, row['id']))
            if rule.get('notify_resolved', True) and not mute_for(
                    mutes, cid, rid, obj, _target_key_of(obj)):
                name, message = p.fine[obj]
                notices.append(('resolved', {'object': obj, 'name': name, 'message': message,
                                             'target_type': row['target_type'],
                                             'target_id': row['target_id'],
                                             'target_name': row['target_name'], 'value': 0,
                                             'display': 'resolved', 'severity': 'info'}))
            continue
        # the job left the cluster's list, the guest left the cluster: nothing to clear
        # any more, so the incident closes without a word
        vmid = object_vmid(obj)
        if vmid is not None and (p.unread is None or vmid in p.unread):
            continue
        if (p.known is not None and obj not in p.known) or \
                (p.vmids is not None and vmid is not None and vmid not in p.vmids):
            cur.execute("UPDATE active_alerts SET resolved_at=?, resolved_by='gone' WHERE id=?",
                        (stamp, row['id']))
    db.conn.commit()
    return notices, muted


def _target_key_of(obj):
    vmid = object_vmid(obj)
    if vmid is not None:
        return f"vm:{vmid}"
    if obj.startswith(('task:', 'zfs:', 'clock:', 'qdevice:', 'osd:')):
        return f"node:{obj.split(':')[1]}"
    if obj.startswith('incus_warning:node:') and obj.split(':')[2]:
        return f"node:{obj.split(':')[2]}"
    return ''


def _send(rule, cid, notices, settings):
    """Hand the notices to the one dispatch every alert uses. Past NOTICES_PER_RULE in a
    tick the rest of a kind goes out as one summary, so a rule switched on over a cluster
    with hundreds of matches does not send hundreds of mails."""
    from pegaprox.background import alerts as A
    if not notices:
        return 0
    cname = _cluster_name(cid)
    recipients = settings.get('alert_email_recipients') or []
    sent = 0
    by_kind = {}
    for kind, c in notices:
        by_kind.setdefault(kind, []).append(c)
    budget = NOTICES_PER_RULE
    for kind, items in by_kind.items():
        single, rest = items[:max(budget, 0)], items[max(budget, 0):]
        budget -= len(single)
        for c in single:
            _deliver(A, rule, cid, cname, kind, c, recipients)
            sent += 1
        if rest:
            names = ', '.join(c['name'] for c in rest[:10]) + (', ...' if len(rest) > 10 else '')
            word = {'firing': 'more alerts', 'resolved': 'more resolved', 'changed': 'more changes'}[kind]
            _deliver(A, rule, cid, cname, kind, {
                'object': '', 'target_type': 'cluster', 'target_name': cname,
                # the guests and nodes it stands for: whoever reads it has to see each one
                'targets': sorted({(c.get('target_type') or 'cluster', str(c.get('target_id') or ''))
                                   for c in rest}),
                'name': f"{rule.get('name') or rule.get('metric')}: {len(rest)} {word}",
                'message': f"{len(rest)} {word} for this rule on {cname}: {names}",
                'value': len(rest), 'display': len(rest),
                'severity': 'info' if kind == 'resolved' else rest[0].get('severity', 'warning'),
            }, recipients)
            sent += 1
    return sent


def _deliver(A, rule, cid, cname, kind, c, recipients):
    if kind == 'changed':
        name = c.get('changed_name') or c['name']
    else:
        name = c['name']
    sev = 'info' if kind == 'resolved' else _severity(rule, c.get('severity', 'warning'))
    alert_data = {
        'alert_name': name, 'metric': rule.get('metric'), 'operator': 'event',
        'threshold': rule.get('threshold'), 'current_value': c.get('display', c.get('value')),
        'target_type': c.get('target_type') or 'cluster', 'target_name': c.get('target_name') or cname,
        'target_id': str(c.get('target_id') or ''),
        'cluster_id': cid, 'severity': sev, 'timestamp': datetime.now().isoformat(),
        'message': c['message'], 'event': kind, 'object': c.get('object', ''),
    }
    if c.get('targets'):
        alert_data['targets'] = [list(t) for t in c['targets']]
    stamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    rows = [('Rule', rule.get('name') or rule.get('metric')), ('Cluster', cname), ('Time', stamp)]
    rows += list(c.get('details') or [])
    body = f"{c['message']}\n\n" + '\n'.join(f"{k}: {v}" for k, v in rows) + \
        "\n\nThis is an automated alert from PegaProx.\n"
    _e = html_lib.escape
    color = '#16a34a' if kind == 'resolved' else '#e74c3c'
    html_body = (
        f"<h2 style=\"color: {color};\">{_e(str(name))}</h2><p>{_e(str(c['message']))}</p>"
        "<table style=\"border-collapse: collapse; width: 100%; max-width: 500px;\">"
        + ''.join(f"<tr><td style=\"padding: 6px; border: 1px solid #ddd;\"><strong>{_e(str(k))}</strong></td>"
                  f"<td style=\"padding: 6px; border: 1px solid #ddd;\">{_e(str(v))}</td></tr>" for k, v in rows)
        + "</table><p style=\"color: #666; font-size: 12px; margin-top: 20px;\">"
          "This is an automated alert from PegaProx.</p>")
    prefix = '[PegaProx]' if kind == 'resolved' else '[PegaProx Alert]'
    A.dispatch_alert(rule, alert_data, f"{prefix} {name}", body, html_body, recipients)


def _close_orphans(rules):
    """Open incidents of an event rule that is gone, off, or on another metric now are
    closed without a word - nothing watches their condition any more."""
    live = {(r.get('id'), r.get('cluster_id'), r.get('metric'))
            for r in rules if r.get('enabled', True)}
    try:
        db = get_db()
        cur = db.conn.cursor()
        marks = ','.join('?' for _ in EVENT_METRICS)
        rows = cur.execute(
            f"SELECT id, alert_id, cluster_id, metric FROM active_alerts "
            f"WHERE resolved_at IS NULL AND metric IN ({marks})", EVENT_METRICS).fetchall()
        stale = [r['id'] for r in rows if (r['alert_id'], r['cluster_id'], r['metric']) not in live]
        if stale:
            stamp = datetime.now().isoformat()
            cur.executemany("UPDATE active_alerts SET resolved_at=?, resolved_by='rule' WHERE id=?",
                            [(stamp, i) for i in stale])
            db.conn.commit()
    except Exception as e:
        logging.debug(f"[AlertEvents] orphan sweep failed: {e}")


def rule_changed(cluster_id, rule_id):
    """A rule's matching changed (api/alerts.py): its open incidents are closed, and what
    still holds is raised again under the new terms on the next tick."""
    try:
        db = get_db()
        cur = db.conn.cursor()
        marks = ','.join('?' for _ in EVENT_METRICS)
        cur.execute(
            f"UPDATE active_alerts SET resolved_at=?, resolved_by='rule' "
            f"WHERE cluster_id=? AND alert_id=? AND resolved_at IS NULL AND metric IN ({marks})",
            (datetime.now().isoformat(), cluster_id, rule_id) + EVENT_METRICS)
        db.conn.commit()
    except Exception as e:
        logging.debug(f"[AlertEvents] reset of {rule_id} failed: {e}")
    _snaps.get(cluster_id, {}).pop('next_eval', None)
    _backup.get(cluster_id, {}).pop('next_at', None)
    _zfs.get(cluster_id, {}).pop('next_at', None)


def _evaluate(A, rule, cid, seen, mutes, settings, now):
    metric = rule.get('metric')
    cname = _cluster_name(cid)
    try:
        if metric == 'task_failed':
            p = _eval_tasks(rule, seen, cname)
        elif metric == 'ceph_health':
            p = _eval_ceph(rule, seen, cname)
        elif metric == 'replication':
            p = _eval_replication(rule, seen, cname, now)
        elif metric == 'backup_coverage':
            p = _eval_backup(rule, seen, cname, cid, now)
        elif metric == 'zfs_health':
            p = _eval_zfs(rule, seen, cname, cid)
        elif metric == 'clock_drift':
            p = _eval_clock(rule, seen, cname)
        elif metric == 'restart_loop':
            p = _eval_restarts(rule, seen, cname, cid, now)
        elif metric == 'qdevice':
            p = _eval_qdevice(rule, seen)
        elif metric == 'qnetd':
            p = _eval_qnetd(rule, seen)
        elif metric == 'ocfs2_health':
            p = _eval_ocfs2(rule, seen)
        elif metric == 'site_recovery':
            p = _eval_site_recovery(rule, seen, now, cid)
        elif metric == 'ceph_osd_latency':
            p = _eval_osds(rule, seen)
        elif metric == 'replication_rpo':
            p = _eval_own_replication(rule, seen, cname, now)
        elif metric == 'restore_test_age':
            p = _eval_restore_tests(rule, seen, cname, now)
        elif metric == 'incus_warning':
            p = _eval_incus_warnings(rule, seen, cname, cid)
        else:
            p = _eval_snapshots(rule, seen, cname, cid, now)
    except ValueError as e:
        A._record_eval(rule.get('id'), reason=f'pattern refused: {e}', cluster_id=cid, metric=metric)
        return
    if p is None:
        return                            # nothing read for it this tick: no change either way
    if 'unread_vmids' in seen:
        p.unread = seen['unread_vmids']
    notices, muted = _apply(rule, cid, p, mutes, now)
    sent = _send(rule, cid, notices, settings)
    A._record_eval(rule.get('id'), cluster_id=cid, metric=metric, firing=len(p.firing),
                   fine=len(p.fine), notices=len(notices), sent=sent, muted=muted,
                   triggered=bool(p.firing),
                   reason=f"{len(p.firing)} firing, {len(notices)} new notice(s)"
                          + (f", {muted} muted" if muted else ''))


# the stored event rules the last tick left out for whoever stands behind them, as
# (id, cluster_id, metric). check_event_alerts keeps what they have open for one tick.
_left_out = set()


def _rule_key(r):
    return (r.get('id'), r.get('cluster_id'), r.get('metric'))


def check_event_alerts(now=None):
    """One tick of every event rule. alerts.alert_check_loop calls it on the active only."""
    global _left_out
    from pegaprox.background import alerts as A
    from pegaprox.api.helpers import load_server_settings
    now = now or time.time()
    try:
        rules = [r for r in (A.load_alerts_config().get('alerts') or [])
                 if r.get('metric') in EVENT_METRICS]
    except Exception as e:
        logging.warning(f"[AlertEvents] rules unreadable: {e}")
        return
    stored = rules
    rules = A.rules_in_force(qnetd_rules_allowed(rules, A._record_eval), A._record_eval)
    # MK Jan 2027 - a rule left out for its author or its QNetd administrator has what it had
    # open closed once it was left out two ticks running. A read of the account, its grants
    # or its tenant that fails leaves it out for that tick alone, and its incidents closed
    # then and were raised again on the next tick, with a new notice.
    kept = {_rule_key(r) for r in rules}
    out = {_rule_key(r) for r in stored} - kept
    spared = [r for r in stored if _rule_key(r) in out and _rule_key(r) not in _left_out]
    _left_out = out
    _close_orphans(rules + spared)
    prune_mutes(now)
    by_cluster = {}
    for r in rules:
        if r.get('enabled', True):
            by_cluster.setdefault(r.get('cluster_id') or '', []).append(r)
    if not by_cluster:
        return
    settings = load_server_settings() or {}
    mutes = active_mutes(now=now)

    order, jobs = [], []
    for cid, crules in by_cluster.items():
        mgr = cluster_managers.get(cid)
        pve = mgr is not None and getattr(mgr, 'cluster_type', 'proxmox') == 'proxmox'
        if getattr(getattr(mgr, 'config', None), 'paused', False) is True:
            # MK Dec 2026 - paused by an admin: none of its rules is looked at, not even the
            # ones that read the database only - their jobs wait for the cluster as well
            for r in crules:
                A._record_eval(r.get('id'), reason=f"cluster '{cid}' is paused",
                               cluster_id=cid, metric=r.get('metric'))
            continue
        if getattr(mgr, 'cluster_type', None) == 'incus':
            # MK Dec 2026 (#542, D20) - the rules an Incus cluster serves; the others say so
            # rather than that the cluster is not connected
            served = []
            for r in crules:
                if r.get('metric') not in INCUS_METRICS:
                    A._record_eval(r.get('id'), reason=f"'{r.get('metric')}' is not available on an Incus cluster",
                                   cluster_id=cid, metric=r.get('metric'))
                elif not getattr(mgr, 'is_connected', False):
                    A._record_eval(r.get('id'), reason=f"cluster '{cid}' not connected",
                                   cluster_id=cid, metric=r.get('metric'))
                else:
                    served.append(r)
            if served:
                order.append((cid, mgr, served))
                jobs.append(lambda c=cid, m=mgr, k=frozenset(r.get('metric') for r in served): _read_incus(c, m, k, now))
            continue
        if mgr is not None and any(r.get('metric') == 'incus_warning' for r in crules):
            # one saved through POST /api/alerts, which takes any metric
            for r in crules:
                if r.get('metric') == 'incus_warning':
                    A._record_eval(r.get('id'), reason='Incus warnings are read on an Incus cluster only',
                                   cluster_id=cid, metric='incus_warning')
            crules = [r for r in crules if r.get('metric') != 'incus_warning']
            if not crules:
                continue
        if not (pve and getattr(mgr, 'is_connected', False)):
            # PegaProx's own replication jobs need nothing of the cluster, and a source
            # cluster out of reach is just when they fall behind
            kept = [r for r in crules if pve and r.get('metric') in DB_ONLY]
            for r in crules:
                if not (pve and r.get('metric') in DB_ONLY):
                    A._record_eval(r.get('id'), reason=f"cluster '{cid}' not connected (or not Proxmox VE)",
                                   cluster_id=cid, metric=r.get('metric'))
            if kept:
                order.append((cid, mgr, kept))
                jobs.append(lambda: {})
            continue
        kinds = {r.get('metric') for r in crules}
        order.append((cid, mgr, crules))
        jobs.append(lambda c=cid, m=mgr, k=kinds: _read_cluster(c, m, k, now))
    if not jobs:
        return
    # every cluster at once, so one that does not answer holds up none of the others
    results = run_concurrent(jobs, timeout=90)
    own = None
    if any(r.get('metric') == 'replication_rpo' for _c, _m, rs in order for r in rs):
        listed = own_replications(now)
        # an unreadable table is no empty one: then nothing is raised or closed this tick
        if listed is not None:
            own = {}
            for j in listed:
                own.setdefault(j['source'], []).append(j)

    watched = sorted({c for c, _m, rs in order if any(r.get('metric') == 'qnetd' for r in rs)})
    if watched:
        # what the rules below read was kept by an earlier tick; this one only starts
        # the background read of the hosts of these clusters that went stale (at most
        # every qnetd.REFRESH_EVERY), it never waits for a QNetd host
        from pegaprox.core import qnetd
        qnetd.kick_refresh(now, cluster_ids=watched)

    plans = [(cid, mgr, (seen or {}).get('snapshot_plan') or [])
             for (cid, mgr, _), seen in zip(order, results)]
    read_now = _run_snapshot_reads([p for p in plans if p[2]], now)
    _run_zfs_reads(order, results, now)
    _run_clock_reads(order, results, now)

    for (cid, mgr, crules), seen in zip(order, results):
        if seen is None:
            for r in crules:
                if r.get('metric') not in DB_ONLY:
                    A._record_eval(r.get('id'), reason='cluster did not answer in time',
                                   cluster_id=cid, metric=r.get('metric'))
            crules = [r for r in crules if r.get('metric') in DB_ONLY]
            if not crules:
                continue
            seen = {}
        if any(r.get('metric') == 'replication_rpo' for r in crules):
            seen['xcrepl'] = None if own is None else own.get(cid, [])
            if own is None:
                _note(cid, 'own_replication', False, 'replication jobs unreadable')
            else:
                mine = seen['xcrepl']
                _note(cid, 'own_replication', True,
                      f"{len(mine)} PegaProx replication job(s) from this cluster, "
                      f"{sum(1 for j in mine if j['enabled'] and not j['held'])} running on schedule")
        snap_due = False
        if any(r.get('metric') == 'snapshot_age' for r in crules):
            st = _snaps.get(cid) or {}
            snap_due = cid in read_now or now >= st.get('next_eval', 0)
            guests = seen.get('guests') or {}
            done = sum(1 for v in guests if v in st.get('guests', {}))
            _note(cid, 'snapshots', True, f"snapshot lists read for {done} of {len(guests)} guests")
        if seen.get('tasks') is not None and any(r.get('metric') == 'restart_loop' for r in crules):
            _note(cid, 'restarts', True, f"start tasks of the last {RESTART_WINDOW_MAX // 60} hours kept "
                                         f"for {len(_starts.get(cid) or {})} guest(s)")
        if seen.get('backup') is not None and any(r.get('metric') == 'backup_coverage'
                                                  and r.get('backup_exclude_tags') for r in crules):
            seen['tags'] = guest_tags(cid, seen.get('resources'))
        if any(r.get('metric') == 'qnetd' for r in crules):
            from pegaprox.core import qnetd
            seen['qnetd'] = qnetd.alert_view(cid, now=now)
            if seen['qnetd'] is None:
                _note(cid, 'qnetd', False, 'QNetd attachments unreadable')
            else:
                _note(cid, 'qnetd', True, f"{len(seen['qnetd'])} QNetd host(s): "
                      + (', '.join(r['state'] for r in seen['qnetd']) or 'none attached'))
        if any(r.get('metric') == 'site_recovery' for r in crules):
            from pegaprox.background import sr_fence
            seen['sr'] = sr_fence.alert_view(cid)
            if seen['sr'] is None:
                _note(cid, 'site_recovery', False, 'recovery plans unreadable')
            else:
                _note(cid, 'site_recovery', True,
                      f"{sum(1 for r in seen['sr'] if r.get('fence_state') != 'gone')} copy(ies) a failover "
                      f"left here")
        if any(r.get('metric') == 'ocfs2_health' for r in crules):
            from pegaprox.background import ocfs2_health
            seen['ocfs2'] = ocfs2_health.alert_view(cid, now=now)
            if seen['ocfs2'] is None:
                _note(cid, 'ocfs2', False, 'OCFS2 domains unreadable')
            else:
                _note(cid, 'ocfs2', True, f"{len(seen['ocfs2'])} OCFS2 domain(s): "
                      + (', '.join(r['state'] for r in seen['ocfs2']) or 'none'))
        if any(r.get('metric') == 'restore_test_age' for r in crules) and seen.get('guests'):
            seen['restore_marks'] = _restore_marks(cid)
            if 'tags' not in seen and any(r.get('metric') == 'restore_test_age' and r.get('backup_exclude_tags')
                                          for r in crules):
                seen['tags'] = guest_tags(cid, seen.get('resources'))
        for rule in crules:
            if rule.get('metric') == 'snapshot_age' and not snap_due:
                continue
            try:
                _evaluate(A, rule, cid, seen, mutes, settings, now)
            except Exception as e:
                logging.warning(f"[AlertEvents] rule {rule.get('id')} on {cid}: {e}")
                # the text in `error`, which only a settings admin of the installation reads
                # (api/alerts._OWN_EVAL): what raised here may name a host, a path, a store
                A._record_eval(rule.get('id'), reason='evaluation failed', error=str(e),
                               cluster_id=cid, metric=rule.get('metric'))
        if snap_due and _seed_complete(cid, seen.get('guests') or {}, now):
            _snaps[cid]['next_eval'] = now + SNAPSHOT_EVAL_EVERY


def source_status(cluster_ids=None):
    """What each source last saw, per cluster, for /api/alerts/diagnostics."""
    out = {}
    for cid, sources in list(_status.items()):
        if cluster_ids is not None and cid not in cluster_ids:
            continue
        out[cid] = {k: dict(v) for k, v in sources.items()}
    return out
