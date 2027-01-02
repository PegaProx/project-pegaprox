# -*- coding: utf-8 -*-
"""
PegaProx Alert Monitoring - Layer 7
Background alert checking and notification.
"""

import os
import math
import time
import json
import logging
import functools
import threading
import uuid
import html as html_lib  # MK May 2026 - aliased so we don't shadow local `html` vars
from collections import deque
from datetime import datetime

from pegaprox.constants import (
    ALERTS_CONFIG_FILE, GITHUB_REPO_URL, GITHUB_VERSION_URL, MIRROR_VERSION_URL,
    PEGAPROX_VERSION,
)
from pegaprox.globals import (
    cluster_managers, _alert_running, _alert_last_sent, _alert_thread,
    _notification_handlers,
)
from pegaprox.core.db import get_db
from pegaprox.core import ha
from pegaprox.api.helpers import load_server_settings, save_server_settings
from pegaprox.utils.email import send_email
from pegaprox.background.alert_events import EVENT_METRICS, active_mutes, mute_for

def load_alerts_config():
    """Load alerts configuration from SQLite database.

    NS May 2026 — Cluster-level alerts (created via the per-cluster UI under
    Automation → Alerts) live in the `cluster_alerts` table. The legacy `alerts`
    table contains old global-style rows. The background check loop used to
    only read `alerts`, which is why nothing ever fired for users who created
    alerts in the new UI. Now we read both, prefer cluster_alerts, and inject
    `cluster_id` from the table column when missing in the JSON config.
    """
    defaults = {'alerts': [], 'enabled': True}
    out = []
    seen_ids = set()

    # Primary source — cluster_alerts (populated by /api/clusters/<id>/alerts)
    try:
        db = get_db()
        cur = db.conn.cursor()
        cur.execute('SELECT cluster_id, alert_type, config, enabled '
                    'FROM cluster_alerts')
        for row in cur.fetchall():
            try:
                cfg = json.loads(row['config'] or '{}')
            except Exception:
                continue
            if not cfg:
                continue
            cfg.setdefault('id', row['alert_type'])
            cfg.setdefault('cluster_id', row['cluster_id'])
            # row['enabled'] wins over a stale config payload
            cfg['enabled'] = bool(row['enabled']) and cfg.get('enabled', True)
            if not cfg.get('metric'):
                continue  # incomplete row — skip
            out.append(cfg)
            seen_ids.add(cfg.get('id'))
    except Exception as e:
        logging.debug(f"[alerts] cluster_alerts read failed: {e}")

    # Legacy source — `alerts` table. Only include rows that look fully
    # populated (skip the empty-`type` stubs from old migrations).
    try:
        db = get_db()
        legacy = db.get_all_alerts() or {}
        for aid, a in legacy.items():
            if aid in seen_ids:
                continue
            metric = a.get('metric') or a.get('type')
            if not metric:
                continue
            a.setdefault('id', aid)
            a.setdefault('metric', metric)
            out.append(a)
    except Exception as e:
        logging.error(f"Error loading alerts from database: {e}")
        if os.path.exists(ALERTS_CONFIG_FILE):
            try:
                with open(ALERTS_CONFIG_FILE, 'r') as f:
                    return {**defaults, **json.load(f)}
            except Exception:
                pass

    return {'alerts': out, 'enabled': True}


def save_alerts_config(config):
    """Save alerts configuration to SQLite database
    
    SQLite migration
    """
    try:
        db = get_db()
        
        # Convert alerts list to dict format for database
        alerts_dict = {}
        for alert in config.get('alerts', []):
            alert_id = alert.get('id', str(uuid.uuid4()))
            alerts_dict[alert_id] = alert
        
        db.save_all_alerts(alerts_dict)
        return True
    except Exception as e:
        logging.error(f"Error saving alerts config: {e}")
        return False

_last_eval = {}  # alert_id -> dict with ts/cluster/metric/value/triggered/reason
_last_tick_at = 0.0


def _record_eval(alert_id, **fields):
    """NS May 2026 — keep the last evaluation per alert so the diagnostics
    endpoint can show *why* something fired (or didn't). Customer-facing —
    saves us a round-trip when triaging 'no alerts arrive' tickets."""
    snap = {'ts': time.time(), 'alert_id': alert_id}
    snap.update(fields)
    _last_eval[alert_id] = snap


def rules_in_force(rules, record=None):
    """`rules` without those whose author may no longer set them up
    (helpers.alert_rule_in_force), in their order: they read nothing and send nothing, and
    what they have open is escalated to nobody. Asked once per author and cluster a call.

    MK Jan 2027 - what acts on stored rules takes them from here: the metric poll, the event
    rules, the reboot notice of a rolling update and the escalation chain."""
    from pegaprox.api.helpers import alert_rule_in_force
    known, out = {}, []
    for r in rules:
        who = (str(r.get('created_by') or ''), str(r.get('cluster_id') or ''))
        if who not in known:
            known[who] = alert_rule_in_force(r)
        if known[who]:
            out.append(r)
        elif record:
            record(r.get('id', ''), reason='not evaluated: the account that set this rule up is gone or '
                                          'may no longer configure the alerts of this cluster; an account '
                                          'that may saves it again with its target or channels',
                   cluster_id=r.get('cluster_id', ''), metric=r.get('metric', ''))
    return out


# MK Jan 2027 - "every enabled channel of the installation", made up here for a rule from
# before `channels` whose action is 'all', and nowhere else. A stored `channels` list is what
# the rule's author picked, and the channels are shared by all tenants: the word in there is
# no channel (the write routes drop it, and a list stored earlier is read without it).
ALL_WEBHOOKS = '__all_webhooks__'


def _selected_channels(rule):
    # NS Apr 2026 (#213) - honour the per-rule channel selection.
    # `channels` (new, list) takes precedence; fall back to legacy `action`.
    sel = rule.get('channels')
    if isinstance(sel, list):
        return [str(s) for s in sel if str(s) != ALL_WEBHOOKS]
    legacy = (rule.get('action') or 'log').lower()
    if legacy == 'email':
        return ['email']
    if legacy == 'all':
        # old "fire everything" - keep broadcast (None = all webhooks)
        return ['email', ALL_WEBHOOKS]
    return []  # 'log' or anything unknown


def _metric_object(target_type, target_id):
    """The object a mute names for a metric rule's target; a cluster has none."""
    if target_type in ('node', 'vm') and target_id not in (None, ''):
        return f"{target_type}:{target_id}"
    return ''


def dispatch_alert(rule, alert_data, subject, body, html_body, recipients):
    """Send one alert to everything the rule picked: email, the notification handlers
    (push and the inbox) and the webhook channels. The metric loop and the event rules
    (alert_events.py) both go through here, so no source reaches one exit and not the
    others (#815).

    Returns (selected, sent_anywhere, email_status, webhook_status). MK Oct 2026
    """
    alert_id = rule.get('id', '')
    selected = _selected_channels(rule)
    want_email = 'email' in selected
    webhook_ids = [s for s in selected if s not in ('email', 'log', ALL_WEBHOOKS)]
    fire_all_webhooks = ALL_WEBHOOKS in selected

    sent_anywhere = False
    email_status = 'not selected'
    if want_email and not recipients:
        email_status = 'no recipients configured'
        logging.warning(f"[AlertCheck]   alert {alert_id} wants email but no alert_email_recipients set")
    elif want_email and recipients:
        success, error = send_email(recipients, subject, body, html_body)
        if success:
            sent_anywhere = True
            email_status = f'ok → {len(recipients)} recipient(s)'
            logging.info(f"[AlertCheck]   alert {alert_id} email → ok ({len(recipients)})")
        elif error:
            email_status = f'failed: {error}'
            logging.warning(f"[AlertCheck]   alert {alert_id} email → FAILED: {error}")

    for handler in list(_notification_handlers):
        try:
            handler(alert_data)
        except Exception as he:
            logging.debug(f"Notification handler error: {he}")

    webhook_status = 'no webhook channels selected'
    if webhook_ids or fire_all_webhooks:
        try:
            from pegaprox.utils.webhooks import send_to_channels
            send_to_channels(alert_data, channel_ids=None if fire_all_webhooks else webhook_ids)
            sent_anywhere = True
            webhook_status = f'dispatched to {webhook_ids or "all webhooks"}'
            logging.info(f"[AlertCheck]   alert {alert_id} webhooks → {webhook_status}")
        except Exception as he:
            webhook_status = f'dispatch error: {he}'
            logging.warning(f"[AlertCheck]   alert {alert_id} webhooks → FAILED: {he}")
    return selected, sent_anywhere, email_status, webhook_status


# H5 (scale audit): the backup-store walk runs on the alert tick, so its result is kept this long
# whether an alert fired or not. Backups change slowly
_SLA_SCAN_TTL = 600
# MK Dec 2026 (#1416) - a scan that missed a node or store is read again sooner: a backup server
# that answers a minute after its node is back kept its guests unknown for ten more minutes
_SLA_PARTIAL_TTL = 90
# the rules that scan the backups of their cluster
SLA_METRICS = ('backup_sla_breached_pct', 'backup_sla_compliance_pct')
_SLA_NO_TARGET = 'no backup SLA target is set on this cluster'
# MK Dec 2026 - the alert keys of the Backup SLA rules whose last look could not tell (their
# backups were not read) while the last look that read them found the condition true. Their
# incident is no recovery: process_alert_lifecycle keeps it open without a notice until a look
# that read the backups says so. Set anew each pass; _sla_found holds that last verdict per
# key, also from the scans of a rule in its cooldown
_sla_unknown = set()
_sla_found = {}


def _triggers(value, operator, threshold):
    return ((operator == '>' and value > threshold) or (operator == '<' and value < threshold)
            or (operator == '>=' and value >= threshold) or (operator == '<=' and value <= threshold))


def _sla_look(alert_key, value, no_value, operator, threshold, unknown):
    """Note what one look of a Backup SLA rule found: the verdict where it read the backups,
    else the key in `unknown` while the verdict before was a breach (or there was none)."""
    if value is not None:
        _sla_found[alert_key] = _triggers(value, operator, threshold)
    elif no_value and no_value != _SLA_NO_TARGET and _sla_found.get(alert_key, True):
        unknown.add(alert_key)


# MK Dec 2026 (#1416) - (started, ended) of the last few passes of check_and_send_alerts, and the
# starts of those under way. The clusters are scanned one after the other within a pass: one in
# which many of them run their backup scans to the deadline can take longer than the gap of a
# Backup SLA count, and the scans of one cluster then lie a pass or more apart (_sla_gap in
# api/clusters.py)
_PASSES = deque(maxlen=5)
_PASSES_UNDER_WAY = []


def _timed_pass(check):
    @functools.wraps(check)
    def run():
        started = time.time()
        _PASSES_UNDER_WAY.append(started)
        try:
            return check()
        finally:
            _PASSES_UNDER_WAY.remove(started)
            _PASSES.append((started, time.time()))
    return run


def longest_recent_pass(now=None):
    """Seconds the longest of the last few passes took, the ones under way so far included. A
    pass that ended longer ago than twice its length no longer counts: by then the loop has
    stopped, on an HA standby for one, and only the page scans the cluster."""
    now = time.time() if now is None else now
    took = [now - s for s in tuple(_PASSES_UNDER_WAY)]
    took += [e - s for s, e in tuple(_PASSES) if now - e <= 2 * (e - s)]
    return max(took + [0])


def _sla_kept(ent):
    """How long a scan is kept. One that missed a node or store is kept _SLA_PARTIAL_TTL, or ten
    times what it took when that is longer: the scan runs on the alert loop, and a backup server
    that hangs until the deadline at every read would hold the loop up most of the time."""
    if not ent['unread']:
        return _SLA_SCAN_TTL
    return min(_SLA_SCAN_TTL, max(_SLA_PARTIAL_TTL, 10 * ent.get('took', 0)))


def _backup_sla_scan(manager, seen):
    """The backups of a cluster as the /backup-sla route reads them (one shared scan, bounded
    by its deadlines), or None when its node list was not read."""
    from pegaprox.api.clusters import _sla_newest, _sla_nothing_read, _sla_offline, _sla_scan
    base = f"https://{manager.host}:{manager.api_port}/api2/json"
    started = time.time()
    try:
        nr = manager._create_session().get(f"{base}/nodes", timeout=10)
        if nr.status_code != 200:
            _sla_nothing_read(manager)
            return None
        listed = nr.json().get('data') or []
        online = [n['node'] for n in listed if isinstance(n, dict) and n.get('status') == 'online']
        found, unread = _sla_scan(manager, base, online)
    except Exception as e:
        logging.debug(f"[AlertCheck] backup_sla scan failed: {e}")
        _sla_nothing_read(manager)
        return None
    return {'at': time.time(), 'took': max(time.time() - started, 0), 'seen': seen,
            'unread': _sla_offline(manager, listed) + unread, 'newest': _sla_newest(found)}


def _backup_sla_current(manager, per_node):
    """The scan of a cluster the alert loop goes by, or a str with why there is none: the one
    it keeps, read anew once that is due (_sla_kept) or as soon as the nodes that are online
    differ from the ones it saw."""
    if int(getattr(manager.config, 'backup_sla_max_age_hours', 0) or 0) <= 0:
        return _SLA_NO_TARGET
    seen = frozenset(n for n, st in (per_node or {}).items()
                     if isinstance(st, dict) and (st.get('status') or '').lower() == 'online')
    ent = getattr(manager, '_backup_sla_cache', None)
    if isinstance(ent, dict) and time.time() - ent['at'] < _sla_kept(ent) and (not seen or seen == ent['seen']):
        return ent
    ent = _backup_sla_scan(manager, seen)
    if ent is None:
        # never the scan of before: its ages are older than the backups are now
        return 'backup SLA not evaluated: the backups of this cluster could not be read'
    manager._backup_sla_cache = ent
    return ent


def _sla_lapsed_note(lapsed, now):
    """Why guests count as missed although not everything was read: what has not been read
    for longer than the target, for the alert text."""
    said = []
    for u in lapsed[:3]:
        what = f"node {u.get('node')}" if not u.get('storage') else \
            f"backups on {u['storage']}" + (f" ({u['node']})" if u.get('node') and not u.get('shared') else '')
        said.append(f"{what} not readable for {(now - u['since']) // 3600} h")
    more = f' and {len(lapsed) - 3} more' if len(lapsed) > 3 else ''
    return f"{', '.join(said)}{more}, longer than the target"


def _backup_sla_value(manager, metric, ent):
    """(value, what the alert text adds to it, why there is no value) of a backup SLA metric
    of a cluster, from its scan `ent` (_backup_sla_current).

    MK Dec 2026 (#1416) - a node that reboots is no missed backup. The scan used to count a
    store or node it could not read as "no backups there": while one node of two rebooted,
    every guest without a backup found read as breached, the empty result was kept for ten
    minutes as if it were complete, and compliance went to 0 %. Now a guest whose backups
    were not read is unknown (_sla_judge), the value is the share of the guests that were
    read, and no guest read at all is no value (no alert). A scan is read anew as soon as
    the nodes that are online differ from the ones it saw, so a node that is back counts
    again on the next tick. What has not been read for longer than the target holds no
    guest back (_sla_lapsed), the text then says what."""
    from pegaprox.api.clusters import _sla_judge, _sla_lapsed
    if isinstance(ent, str):
        return None, None, ent
    max_age = int(getattr(manager.config, 'backup_sla_max_age_hours', 0) or 0)
    now = int(time.time())
    judged = _sla_judge(manager.get_vm_resources() or [], ent['newest'], ent['unread'], max_age, now)
    states = [state for _, state, _ in judged]
    unknown = states.count('unknown')
    known = len(states) - unknown
    if not known:
        if unknown:
            return None, None, (f'backup SLA unknown: the backups of all {unknown} guest(s) may lie on '
                                f'nodes or storages that were not read')
        return None, None, None
    missed = states.count('breached') + states.count('no-backup')
    # the share is of the guests that were read; a guest missed while not everything was read
    # is one whose backups went unseen for longer than the target
    lapsed = _sla_lapsed(ent['unread'], max_age, now)
    note = f'{unknown} guest(s) not read, left out' if unknown else \
        _sla_lapsed_note(lapsed, now) if lapsed and missed else None
    if metric == 'backup_sla_breached_pct':
        return round(100 * missed / known, 1), note, None
    return round(100 * (known - missed) / known, 1), note, None


@_timed_pass
def check_and_send_alerts():
    """Check all alert conditions and send notifications.

    LW: This runs periodically in a background thread
    Checks CPU, RAM, Disk usage against thresholds
    """
    global _last_tick_at
    _last_tick_at = time.time()
    config = load_alerts_config()
    if not config.get('enabled'):
        _sla_unknown.clear()
        return

    settings = load_server_settings()
    recipients = settings.get('alert_email_recipients', [])
    cooldown = settings.get('alert_cooldown', 300)

    # NS Apr 2026 (#213) — don't bail just because email isn't configured.
    # Webhook-only setups (ntfy, slack) were silently skipped because of this.
    current_time = time.time()
    alerts_list = rules_in_force(config.get('alerts', []), _record_eval)
    mutes = active_mutes()
    # the backup scan of each cluster a Backup SLA rule watches, looked at once a pass however
    # many rules watch it (_backup_sla_current)
    sla_scans = {}
    # MK Dec 2026 - and the guests of each cluster a VM rule watches, read once a pass and
    # found by vmid. Each rule walked /cluster/resources of its own (3.8 MB and 0.1 s of hub
    # CPU at 10k guests) and searched the list for one guest
    guest_rows = {}
    logging.info(f"[AlertCheck] tick: {len(alerts_list)} alert(s), {len(cluster_managers)} cluster(s) loaded, recipients={len(recipients)}")
    unknown = set()
    try:
        _check_rules(alerts_list, mutes, recipients, cooldown, current_time, sla_scans, guest_rows, unknown)
    finally:
        _sla_unknown.clear()
        _sla_unknown.update(unknown)


def _check_rules(alerts_list, mutes, recipients, cooldown, current_time, sla_scans, guest_rows, unknown):
    """The rules of one pass of check_and_send_alerts; `unknown` gets the alert keys of the
    Backup SLA rules that could not tell this pass."""
    for alert in alerts_list:
        alert_id = alert.get('id', '')
        if not alert.get('enabled', True):
            _record_eval(alert_id, reason='disabled')
            continue

        cluster_id = alert.get('cluster_id', '')
        metric = alert.get('metric', '')  # cpu, memory, disk
        threshold = alert.get('threshold', 80)
        # JB Nov 2026 - a rule stored with text here raised at the comparison below and took every later rule of
        # every cluster with it, each round
        # a flag, nan or inf would compare as nonsense: never or always firing
        try:
            if isinstance(threshold, bool):
                raise TypeError
            if not isinstance(threshold, int):
                threshold = float(threshold)
                if not math.isfinite(threshold):
                    raise ValueError
        except (TypeError, ValueError):
            _record_eval(alert_id, reason=f"threshold is not a number: {alert.get('threshold')!r}")
            continue
        operator = alert.get('operator', '>')  # >, <, =
        target_type = alert.get('target_type', 'cluster')  # cluster, node, vm
        target_id = alert.get('target_id', '')  # node name or vmid

        # Rolling-update reboots are event-driven.  They are evaluated by the
        # update worker when the reboot is issued, never by this metric poll.
        if metric == 'rolling_update':
            _record_eval(alert_id, reason='event-driven rolling-update alarm',
                         cluster_id=cluster_id, metric=metric, target_type=target_type)
            continue
        if metric in EVENT_METRICS:
            continue  # alert_events.check_event_alerts, it records its own evaluation

        # Check cooldown
        # NS May 2026: include alert_id so a warning rule and a critical rule
        # on the same metric don't poison each other's cooldown.
        alert_key = f"{alert_id}:{cluster_id}:{target_type}:{target_id}:{metric}"
        if alert_key in _alert_last_sent:
            if current_time - _alert_last_sent[alert_key] < cooldown:
                _record_eval(alert_id, reason=f'cooldown ({int(current_time - _alert_last_sent[alert_key])}s of {cooldown}s)',
                             cluster_id=cluster_id, metric=metric)
                # MK Dec 2026 (#1416) - the cooldown holds back the alert, not the scan. A node or
                # store that does not answer counts as down only over scans at most 30 minutes
                # apart, and with a cooldown of hours a backup server down for days was counted
                # anew after each alert: its guests unknown again, its incident resolved, the next
                # alert a day later. The scan is kept as long as ever, so this reads no more than
                # a rule outside its cooldown would
                if metric in SLA_METRICS and target_type == 'cluster' and cluster_id in cluster_managers \
                        and cluster_id not in sla_scans:
                    manager = cluster_managers[cluster_id]
                    try:
                        sla_scans[cluster_id] = _backup_sla_current(manager, manager.get_node_status() or {})
                    except Exception as e:
                        logging.debug(f"[AlertCheck]   alert {alert_id} backup_sla scan in cooldown raised: {e}")
                # MK Dec 2026 - and what the scan says counts for the incident: a breach read as
                # over within the cooldown is one, a scan that read nothing holds it open
                if metric in SLA_METRICS and target_type == 'cluster' and cluster_id in sla_scans:
                    try:
                        value, _note, why = _backup_sla_value(cluster_managers[cluster_id], metric,
                                                              sla_scans[cluster_id])
                        _sla_look(alert_key, value, why, operator, threshold, unknown)
                    except Exception as e:
                        logging.debug(f"[AlertCheck]   alert {alert_id} backup_sla value in cooldown raised: {e}")
                        if _sla_found.get(alert_key, True):
                            unknown.add(alert_key)
                continue

        # Get current value
        current_value = None
        target_name = target_id
        sla_note, no_value, not_measured = None, None, False

        if cluster_id not in cluster_managers:
            # MK Jan 2027 - the loaded clusters in a key of their own: the reason is read by a
            # caller limited to some clusters too, and the list names all of them
            _record_eval(alert_id, reason=f"cluster '{cluster_id}' not loaded",
                         loaded_clusters=sorted(cluster_managers.keys()),
                         cluster_id=cluster_id, metric=metric, target_type=target_type)
            logging.info(f"[AlertCheck]   skip {alert_id}: cluster '{cluster_id}' not in cluster_managers")
            continue

        if cluster_id in cluster_managers:
            manager = cluster_managers[cluster_id]

            # NS May 2026 — guard the metric lookup. The old code called
            # `manager.get_cluster_summary()` and `manager.get_resources()` —
            # neither method exists on PegaProxManager. Cluster + VM targets
            # have been raising AttributeError since this was written.
            try:
                if target_type == 'cluster':
                    # Aggregate cluster CPU/mem/disk from per-node status
                    per_node = manager.get_node_status() or {}
                    online = [n for n in per_node.values()
                              if (n.get('status') or '').lower() == 'online']
                    if metric == 'cpu' and online and any(n.get('load_unread') for n in online):
                        # MK Dec 2026 - an Incus member whose guests gave no fresh rate has a 0
                        # there that is no reading: the average of the cluster is none either (#542)
                        no_value = 'the CPU of a node of this cluster is not measured right now'
                        not_measured = True
                    elif metric == 'cpu' and online:
                        current_value = sum(n.get('cpu_percent', 0) for n in online) / len(online)
                    elif metric == 'memory':
                        used = sum(n.get('mem_used', 0) for n in online)
                        total = sum(n.get('mem_total', 0) for n in online)
                        if total > 0:
                            current_value = used / total * 100
                    elif metric == 'disk':
                        # MK Dec 2026 - an Incus member reports no root file system: its
                        # disk_used is None, and the sum raised on every check (#542)
                        used = sum(n.get('disk_used') or 0 for n in online)
                        total = sum(n.get('disk_total') or 0 for n in online)
                        if total > 0:
                            current_value = used / total * 100
                        elif online and all(n.get('disk_total') is None for n in online):
                            no_value = 'the nodes of this cluster report no root file system'
                    elif metric == 'temperature':
                        # #601 — hottest cached node temperature (°C) across the cluster.
                        # Populated by the 5-min metrics collector; we never SSH here.
                        temps = []
                        for nname in list(getattr(manager, '_node_temp_cache', {}) or {}):
                            tv = manager.get_cached_node_temp(nname)
                            if tv is not None:
                                temps.append(tv)
                        if temps:
                            current_value = max(temps)
                    elif metric == 'hardware_health':
                        # #609 — worst cached in-band BMC health across the cluster,
                        # mapped ok/warning/critical -> 0/1/2. Populated by the 5-min
                        # collector; we never SSH here. Wired as '>' threshold 0 (warning+)
                        # or '>' threshold 1 (critical only) — matches the frontend selector.
                        rank = {'ok': 0, 'warning': 1, 'critical': 2}
                        worst = None
                        for nname in list(getattr(manager, '_node_hw_cache', {}) or {}):
                            summ = manager.get_cached_node_hardware(nname)
                            if not summ or not summ.get('available'):
                                continue
                            code = rank.get(summ.get('health'), 0)
                            worst = code if worst is None else max(worst, code)
                        if worst is not None:
                            current_value = worst
                    elif metric in SLA_METRICS:
                        # MK May 2026 — Backup SLA-aware alerts. Run the same
                        # eval as the /backup-sla endpoint and feed the % into
                        # the alerting pipeline. Threshold direction depends on
                        # which metric: breached_pct >= X (warn when too many
                        # behind), compliance_pct <= Y (warn when below floor).
                        if cluster_id not in sla_scans:
                            sla_scans[cluster_id] = _backup_sla_current(manager, per_node)
                        current_value, sla_note, no_value = _backup_sla_value(manager, metric, sla_scans[cluster_id])
                    try:
                        target_name = manager.config.name
                    except Exception:
                        target_name = cluster_id

                elif target_type == 'node':
                    node_summary = manager.get_node_summary(target_id) or {}
                    if metric == 'cpu' and node_summary.get('load_unread'):
                        no_value = f"cpu of node '{target_id}' is not measured right now"
                        not_measured = True
                    elif metric == 'cpu':
                        current_value = node_summary.get('cpu', 0) * 100
                    elif metric == 'memory':
                        mem = node_summary.get('memory', {}) or {}
                        if mem.get('total', 0) > 0:
                            current_value = (mem.get('used', 0) / mem.get('total', 1)) * 100
                    elif metric == 'disk':
                        rootfs = node_summary.get('rootfs', {}) or {}
                        if rootfs.get('total', 0) > 0:
                            current_value = (rootfs.get('used', 0) / rootfs.get('total', 1)) * 100
                    elif metric in ('temperature', 'hardware_health'):
                        # MK Dec 2026 - only a Proxmox VE manager keeps these caches; on XCP-ng
                        # and Incus the lookup raised on every check
                        read = getattr(manager, 'get_cached_node_temp' if metric == 'temperature'
                                       else 'get_cached_node_hardware', None)
                        if read is None:
                            no_value = f"{metric} is not read on a {getattr(manager, 'cluster_type', '?')} cluster"
                        elif metric == 'temperature':
                            # #601 - cached hottest-sensor temp (°C) for this node.
                            current_value = read(target_id)
                        else:
                            # #609 - cached in-band BMC health code (0/1/2) for this node.
                            summ = read(target_id)
                            if summ and summ.get('available'):
                                current_value = {'ok': 0, 'warning': 1, 'critical': 2}.get(summ.get('health'), 0)

                elif target_type == 'vm':
                    # MK: was `manager.get_resources()` which doesn't exist; the
                    # actual VM enumerator on PegaProxManager is get_vm_resources()
                    if cluster_id not in guest_rows:
                        fetch = getattr(manager, 'get_vm_resources', None)
                        vms = fetch() if callable(fetch) else []
                        by_vmid = {}
                        for res in (vms or []):
                            by_vmid.setdefault(str(res.get('vmid')), res)
                        guest_rows[cluster_id] = by_vmid
                    res = guest_rows[cluster_id].get(str(target_id))
                    # MK Dec 2026 - an Incus row says what of its load was not measured (its
                    # metrics went stale, no rate yet): the 0 there is no reading (#542)
                    if res is not None and metric in (res.get('unmeasured') or ()):
                        no_value = f"{metric} of {target_type} '{target_id}' is not measured right now"
                        not_measured = True
                        target_name = res.get('name', target_id)
                    elif res is not None:
                        if metric == 'cpu':
                            current_value = res.get('cpu', 0) * 100
                        elif metric == 'memory':
                            if res.get('maxmem', 0) > 0:
                                current_value = (res.get('mem', 0) / res.get('maxmem', 1)) * 100
                        elif metric == 'disk':
                            if res.get('maxdisk', 0) > 0:
                                current_value = (res.get('disk', 0) / res.get('maxdisk', 1)) * 100
                        target_name = res.get('name', target_id)
            except Exception as e:
                logging.warning(f"[AlertCheck]   alert {alert_id} metric lookup raised: {e}")
                # MK Jan 2027 - the error's text in a key of its own, like loaded_clusters: a
                # connection error names the host and port the cluster is reached on, and the
                # reason is read by a caller limited to some clusters too
                _record_eval(alert_id, reason='metric lookup failed', error=str(e),
                             cluster_id=cluster_id, metric=metric, target_type=target_type)
                continue
        
        if metric in SLA_METRICS and target_type == 'cluster':
            # MK Dec 2026 - backups that were not read are not known to be in order: an open
            # breach is not resolved by them (_sla_unknown)
            _sla_look(alert_key, current_value, no_value, operator, threshold, unknown)
        if not_measured:
            # a load that was not measured is no reading either way: an open incident stays
            # until a reading clears it, not closed by the grace as if it had recovered (#542)
            unknown.add(alert_key)
        if current_value is None:
            _record_eval(alert_id, reason=no_value or f"metric '{metric}' returned no value for {target_type} '{target_id}'",
                         cluster_id=cluster_id, metric=metric, target_type=target_type, target_id=target_id)
            logging.info(f"[AlertCheck]   skip {alert_id}: {target_type} '{target_id}' / {metric} → no value")
            continue
        # MK Jan 2027 - the value is the cluster's (a CPU load times 100): a text repeats
        # itself there and raised at the comparison, an int no float holds at the format,
        # and the rules of every cluster after this one went unchecked each round
        try:
            if isinstance(current_value, bool) or not isinstance(current_value, (int, float)) \
                    or not math.isfinite(current_value):
                raise ValueError
        except (ValueError, OverflowError):
            _record_eval(alert_id, reason=f"metric '{metric}' returned no number for {target_type} '{target_id}'",
                         cluster_id=cluster_id, metric=metric, target_type=target_type, target_id=target_id)
            continue

        # Check condition
        triggered = _triggers(current_value, operator, threshold)

        # #601 — temperature is an absolute °C reading, every other metric is a %.
        unit = '°C' if metric == 'temperature' else '' if metric == 'hardware_health' else '%'

        # #609 — hardware_health's "value" is a categorical code (0/1/2). Show the label
        # in human-facing text (email/message/eval-reason) while keeping the numeric
        # current_value for the DB row + threshold comparison.
        if metric == 'hardware_health':
            _val_display = {0: 'OK', 1: 'WARNING', 2: 'CRITICAL'}.get(int(current_value), str(current_value))
        else:
            _val_display = f"{current_value:.1f}{unit}"
        if sla_note:
            # the guests left out, or what has not been read for longer than the target (#1416)
            _val_display += f" ({sla_note})"

        if not triggered:
            _record_eval(alert_id, reason=f'below threshold ({metric}={_val_display} {operator} {threshold}{unit} → false)',
                         cluster_id=cluster_id, metric=metric, current_value=round(current_value, 1),
                         threshold=threshold, operator=operator, triggered=False)

        _mute = mute_for(mutes, cluster_id, alert_id, '', _metric_object(target_type, target_id)) \
            if triggered else None
        if _mute:
            _record_eval(alert_id, reason=f"muted until {_mute['until']}", cluster_id=cluster_id,
                         metric=metric, current_value=round(current_value, 1), threshold=threshold,
                         operator=operator, triggered=True, sent=False)
            triggered = False

        if triggered:
            # Send alert
            alert_name = alert.get('name', f'{metric} Alert')
            subject = f"[PegaProx Alert] {alert_name}"
            body = f"""
Alert: {alert_name}
Target: {target_type.capitalize()} - {target_name}
Metric: {metric.upper()}
Condition: {metric} {operator} {threshold}{unit}
Current Value: {_val_display}
Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
Cluster: {cluster_id}

This is an automated alert from PegaProx.
"""
            # MK May 2026 - escape user-controlled strings in the HTML email
            # (alert_name + target_name come from user-defined alert rules, target_type
            # from manager state, metric/operator from rule config). current_value +
            # threshold are floats so format-spec coercion already kills any payload.
            # The backup SLA note in the value names stores and nodes, so it is escaped too.
            _e = html_lib.escape
            html_body = f"""
<h2 style="color: #e74c3c;">⚠️ PegaProx Alert: {_e(str(alert_name))}</h2>
<table style="border-collapse: collapse; width: 100%; max-width: 500px;">
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Target</strong></td><td style="padding: 8px; border: 1px solid #ddd;">{_e(str(target_type).capitalize())} - {_e(str(target_name))}</td></tr>
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Metric</strong></td><td style="padding: 8px; border: 1px solid #ddd;">{_e(str(metric).upper())}</td></tr>
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Condition</strong></td><td style="padding: 8px; border: 1px solid #ddd;">{_e(str(metric))} {_e(str(operator))} {threshold}{unit}</td></tr>
<tr style="background-color: #fee2e2;"><td style="padding: 8px; border: 1px solid #ddd;"><strong>Current Value</strong></td><td style="padding: 8px; border: 1px solid #ddd;"><strong>{_e(_val_display)}</strong></td></tr>
<tr><td style="padding: 8px; border: 1px solid #ddd;"><strong>Time</strong></td><td style="padding: 8px; border: 1px solid #ddd;">{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</td></tr>
</table>
<p style="color: #666; font-size: 12px; margin-top: 20px;">This is an automated alert from PegaProx.</p>
"""
            
            # NS #501: a rule may pin an explicit severity; otherwise derive it.
            _rule_sev = alert.get('severity')
            if _rule_sev and _rule_sev != 'auto':
                severity = _rule_sev
            elif metric == 'temperature':
                # #601 — absolute °C thresholds for auto-severity (not the %-based ladder)
                severity = 'critical' if current_value >= 85 else 'warning' if current_value >= 75 else 'info'
            elif metric == 'hardware_health':
                # #609 — 0=ok, 1=warning, 2=critical (the categorical rollup as a code)
                severity = 'critical' if current_value >= 2 else 'warning' if current_value >= 1 else 'info'
            else:
                severity = 'critical' if current_value > 90 else 'warning' if current_value > 70 else 'info'
            alert_data = {
                'alert_name': alert_name,
                'metric': metric,
                'operator': operator,
                'threshold': threshold,
                'current_value': round(current_value, 1),
                'target_type': target_type,
                'target_name': target_name,
                # the vmid or the node: who may read the alert goes by it (push inbox)
                'target_id': '' if target_id is None else str(target_id),
                'cluster_id': cluster_id,
                'severity': severity,
                'timestamp': datetime.now().isoformat(),
                'message': f"{target_type.capitalize()} {target_name}: {metric} is {_val_display} (threshold: {operator} {threshold}{unit})",
            }
            selected, sent_anywhere, email_status, webhook_status = dispatch_alert(
                alert, alert_data, subject, body, html_body, recipients)

            # NS #501: persist this firing as an active incident (for ack + escalation)
            try:
                _upsert_active_alert(alert_key, alert_id, alert_data, round(current_value, 1), threshold, operator, target_id)
            except Exception as _aae:
                logging.debug(f"[AlertCheck] active-alert persist failed: {_aae}")

            _record_eval(alert_id, triggered=True, current_value=round(current_value, 1),
                         threshold=threshold, operator=operator, metric=metric,
                         cluster_id=cluster_id, target_type=target_type, target_id=target_id,
                         severity=severity, email=email_status, webhooks=webhook_status,
                         sent=sent_anywhere)

            # bump cooldown only if at least one destination ran (email OR webhook)
            # purely "log" rules should still respect cooldown, but we don't dedupe them
            if sent_anywhere or not selected:
                _alert_last_sent[alert_key] = current_time


# Alert check thread
_alert_thread = None
_alert_running = False

# NS Apr 2026 (#331) — throttle the version poll. The main alert loop ticks every 60s
# but hitting GitHub that often would be silly. Keep a module-level timestamp and
# skip until `UPDATE_CHECK_INTERVAL` has passed.
# NS 2026-04-24: bumped to 24h after user feedback — once a day is plenty and keeps
# us well clear of any rate-limit suspicion from upstream mirrors.
UPDATE_CHECK_INTERVAL = 24 * 60 * 60  # 24 hours
_FIRST_CHECK_DELAY = 15 * 60  # wait 15min after process start before the first poll
_last_update_check_at = 0.0
_process_started_at = time.time()


def _parse_ver(v):
    try:
        parts = str(v).replace('Alpha ', '').replace('Beta ', '').split('.')
        return tuple(int(p) for p in parts if p.isdigit())
    except Exception:
        return (0, 0)


def check_update_available_alert():
    """Poll version.json and send an email when a new release appears.

    Fires at most once per *new* version (dedup via server_settings.alert_last_notified_version).
    No-op when `alert_update_available` is False or there are no recipients.
    """
    global _last_update_check_at
    now = time.time()
    # don't hammer the mirror right on startup (server restarts shouldn't refire the poll)
    if _last_update_check_at == 0.0 and (now - _process_started_at) < _FIRST_CHECK_DELAY:
        return
    if now - _last_update_check_at < UPDATE_CHECK_INTERVAL:
        return
    _last_update_check_at = now

    try:
        settings = load_server_settings()
    except Exception as e:
        logging.debug(f"[update-alert] cannot load settings: {e}")
        return

    if not settings.get('alert_update_available'):
        return
    recipients = settings.get('alert_email_recipients') or []
    if not recipients:
        return

    remote = None
    try:
        import requests  # local import — background threads shouldn't block module load
        for url in (GITHUB_VERSION_URL, MIRROR_VERSION_URL):
            try:
                # MK Sep 2026 - version.json is a few hundred bytes. Without stream=True
                # requests buffers whatever the far end sends before .json() ever runs,
                # so a hostile mirror (or anyone on the path) sizes our memory for us.
                r = requests.get(url, timeout=10, stream=True)
                if r.status_code == 200:
                    _body = r.raw.read(256 * 1024, decode_content=True)
                    remote = json.loads(_body.decode('utf-8', errors='replace'))
                    break
            except Exception:
                continue
    except Exception as e:
        logging.debug(f"[update-alert] fetch failed: {e}")
        return
    if not remote:
        return

    latest = remote.get('version', '')
    if not latest:
        return
    if _parse_ver(latest) <= _parse_ver(PEGAPROX_VERSION):
        return  # already on latest

    last_notified = settings.get('alert_last_notified_version') or ''
    if last_notified == latest:
        return  # already told the user about this one

    # compose + send
    release_date = remote.get('release_date') or ''
    changelog = remote.get('changelog', []) or []
    subject = f"[PegaProx] Update available — {latest}"
    body_lines = [
        f"A new PegaProx release is available: {latest}",
        f"Current version: {PEGAPROX_VERSION}",
        f"Released: {release_date}" if release_date else '',
        '',
        'Changelog:',
    ]
    # MK Nov 2026 - the link of the mail is an https page or the repo, never another scheme
    download_url = ha.valid_https_url(remote.get('download_url')) or GITHUB_REPO_URL
    body_lines += [f"  - {line}" for line in changelog[:10]]
    body_lines += ['', f"Download: {download_url}"]
    body = '\n'.join([ln for ln in body_lines if ln is not None])
    # MK May 2026 - changelog + version come from remote update server (version.json).
    # If GitHub-mirror is ever compromised an attacker could ship `<script>` inside
    # the release notes; escape them all before they hit the email's HTML body.
    html_items = ''.join(f"<li>{html_lib.escape(str(c))}</li>" for c in changelog[:10])
    html_body = (
        f"<h2>PegaProx update available</h2>"
        f"<p>A new release <b>{html_lib.escape(str(latest))}</b> is available.</p>"
        f"<p>Current: <code>{html_lib.escape(PEGAPROX_VERSION)}</code>"
        + (f" · Released: {html_lib.escape(str(release_date))}" if release_date else '') + "</p>"
        f"<ul>{html_items}</ul>"
        f"<p><a href=\"{html_lib.escape(str(download_url), quote=True)}\">Release page</a></p>"
    )

    ok, err = send_email(recipients, subject, body, html_body)
    if ok:
        try:
            # MK Jan 2027 - that one key: the settings above were read before the fetch and the
            # mail, and all of them stored again undid what an admin saved meanwhile
            save_server_settings({'alert_last_notified_version': latest})
        except Exception as e:
            # non-fatal — we'll just re-notify next cycle
            logging.debug(f"[update-alert] could not persist last_notified_version: {e}")
        logging.info(f"[update-alert] sent notification for {latest}")
    elif err:
        logging.warning(f"[update-alert] email failed: {err}")


# NS 2026-04-24 (#213) — node up/down watcher. Background thread compares
# the current node status per cluster to the previous tick and fires an alert
# on transition. A small streak counter keeps short flaps (single missed poll)
# from spamming the on-call channel — default 3 consecutive misses = ~3 min.
_node_last_status = {}   # (cluster_id, node_name) -> 'online' | 'offline' | 'rebooting'
_node_offline_streak = {}  # (cluster_id, node_name) -> int
_NODE_OFFLINE_FLAP_THRESHOLD = 3
# MK Dec 2026 (#1219) - what the alert of a node is called by its status; any other status is a
# recovery, as before
_NODE_EVENT_NAMES = {'offline': 'DOWN', 'rebooting': 'rebooting for an update'}

# MK Dec 2026 (#1219) - a reboot PegaProx handed to a node for an update is no outage. The update
# says so (note_update_reboot) with the seconds it waits for the node; until they are over, and
# one round of the watcher longer, a node that goes away is said to be rebooting for an update.
# After that the note stays until the watcher sees the node online, so that one still away is
# called down with the reason: the DOWN comes at the end of that time or when the streak of the
# watcher is long enough, whichever is later, and it says why the node is away.
_node_reboot_hold = {}   # (cluster_id, node_name) -> (monotonic seconds until the hold is over, seconds waited)
_REBOOT_HOLD_LONGER = 60   # one round of the watcher (alert_check_loop)
# the note under which the watcher saw the node away: seen online after that, the node is back
# from that reboot and the note is spent, also when it was away for fewer rounds than the streak
_node_reboot_away = {}   # (cluster_id, node_name) -> the note of _node_reboot_hold it was away under
# the update task writes a note while the watcher takes one; without gevent they are two threads
_node_reboot_lock = threading.Lock()


def note_update_reboot(cluster_id, node, waited):
    """PegaProx has handed a reboot to a node for an update and waits `waited` seconds for the
    node to come back. Until that time is over, and one round of the watcher longer, a node that
    goes away is said to be rebooting for an update and not to be down; after it, a node still
    away is called down with that reason (check_node_status_transitions)."""
    waited = int(waited)
    with _node_reboot_lock:
        _node_reboot_hold[(cluster_id, node)] = (time.monotonic() + waited + _REBOOT_HOLD_LONGER, waited)


def _hold_gone(key, hold):
    """Take the note the watcher read off a node, and only that one: a note that came in
    between stays."""
    with _node_reboot_lock:
        if _node_reboot_hold.get(key) == hold:
            _node_reboot_hold.pop(key, None)
        if _node_reboot_away.get(key) == hold:
            _node_reboot_away.pop(key, None)


def check_node_status_transitions():
    try:
        settings = load_server_settings() or {}
    except Exception:
        settings = {}
    if not settings.get('alert_node_status', True):
        return  # disabled by admin

    threshold = int(settings.get('alert_node_status_flap_threshold') or _NODE_OFFLINE_FLAP_THRESHOLD)
    recipients = settings.get('alert_email_recipients') or []

    for cluster_id, mgr in list(cluster_managers.items()):
        try:
            if not getattr(mgr, 'is_connected', False):
                continue
            statuses = mgr.get_node_status() or {}
        except Exception as e:
            logging.debug(f"[NodeWatch] {cluster_id}: status fetch failed: {e}")
            continue

        for node, info in statuses.items():
            # MK Jan 2027 - the state is what the cluster's node list says: a number there
            # raised outside the try above and the clusters after this one were not watched
            status = info.get('status') if isinstance(info, dict) else None
            status = status.lower() if isinstance(status, str) else ''
            if status not in ('online', 'offline'):
                continue
            key = (cluster_id, node)
            prev = _node_last_status.get(key)
            # MK Dec 2026 (#1219) - the note of a reboot for an update. While its time lasts a node
            # that goes away is said to reboot; is the node seen online after that time, or after
            # it was seen away under that note, the note is spent. A note that came after the
            # status was read was not seen away and stays. The clock is read here, after the
            # status came: a slow read of the cluster does not keep a hold that is over
            now = time.monotonic()
            hold = _node_reboot_hold.get(key)
            until, waited = hold if hold else (0.0, 0)
            if status == 'offline' and hold:
                _node_reboot_away[key] = hold
            if status == 'online' and hold and (now >= until or _node_reboot_away.get(key) == hold):
                _hold_gone(key, hold)

            # track streak
            if status == 'offline':
                _node_offline_streak[key] = _node_offline_streak.get(key, 0) + 1
            else:
                _node_offline_streak[key] = 0

            # MK Dec 2026 (#1219) - away while the update that rebooted it waits for it: said once, as
            # a warning, where the critical alert would be
            if prev == 'online' and status == 'offline' and _node_offline_streak[key] >= threshold and now < until:
                _emit_node_status_event(cluster_id, node, 'rebooting',
                                         f"Node {node} is rebooting for an update on cluster {cluster_id}. "
                                         f"Expected back within {waited} seconds", 'warning', recipients)
                _node_last_status[key] = 'rebooting'
                continue

            # MK Dec 2026 (#1219) - the update gave the node up, and so does the watcher: the
            # critical alert, and it says why the node is away. Also where that time ended before
            # the streak was long enough for the warning: the down alert is then the first word
            if (prev == 'online' and status == 'offline' and _node_offline_streak[key] >= threshold and hold) \
                    or (prev == 'rebooting' and status == 'offline' and now >= until):
                _emit_node_status_event(cluster_id, node, 'offline',
                                         f"Node {node} is offline on cluster {cluster_id}: it did not come "
                                         f"back from its reboot for an update", 'critical', recipients)
                _node_last_status[key] = 'offline'
                _hold_gone(key, hold)
                continue

            # online -> offline: only fire once the streak crosses the flap threshold
            if prev == 'online' and status == 'offline' and _node_offline_streak[key] >= threshold:
                _emit_node_status_event(cluster_id, node, 'offline',
                                         f"Node {node} is offline on cluster {cluster_id}",
                                         'critical', recipients)
                _node_last_status[key] = 'offline'
                continue

            # offline -> online recovery; from a reboot for an update, said so
            if prev in ('offline', 'rebooting') and status == 'online':
                from_reboot = ': it is back from its reboot for an update' if prev == 'rebooting' else ''
                _emit_node_status_event(cluster_id, node, 'online',
                                         f"Node {node} recovered on cluster {cluster_id}{from_reboot}",
                                         'info', recipients)
                _node_last_status[key] = 'online'
                continue

            # first time we see this node — seed without firing
            if prev is None:
                # treat initial offline as "unseen yet" — don't spam on startup
                _node_last_status[key] = status


def _emit_node_status_event(cluster_id, node, new_status, message, severity, recipients):
    alert_data = {
        'alert_name': f"Node {node} {_NODE_EVENT_NAMES.get(new_status, 'recovered')}",
        'metric': 'node_status',
        'target_type': 'node',
        'target_name': node,
        'cluster_id': cluster_id,
        'severity': severity,
        'current_value': new_status,
        'timestamp': datetime.now().isoformat(),
        'message': message,
    }
    logging.warning(f"[NodeWatch] {message} (severity={severity})")

    if recipients:
        try:
            subject = f"[PegaProx] {alert_data['alert_name']}"
            body = f"{message}\n\nCluster: {cluster_id}\nNode: {node}\nTime: {alert_data['timestamp']}\n"
            # MK May 2026 - alert_data['alert_name'] is user-defined; message comes
            # from the watcher (mostly safe) but cluster_id can be free-form. Escape
            # everything before it hits HTML.
            html_email = (
                f"<h2>{html_lib.escape(str(alert_data['alert_name']))}</h2>"
                f"<p>{html_lib.escape(str(message))}</p>"
                f"<p><b>Cluster:</b> {html_lib.escape(str(cluster_id))}<br>"
                f"<b>Time:</b> {html_lib.escape(str(alert_data['timestamp']))}</p>"
            )
            send_email(recipients, subject, body, html_email)
        except Exception as e:
            logging.debug(f"[NodeWatch] email failed: {e}")

    try:
        from pegaprox.utils.webhooks import send_to_channels
        send_to_channels(alert_data)
    except Exception as e:
        logging.debug(f"[NodeWatch] webhook dispatch failed: {e}")


def emit_rolling_update_reboot_event(cluster_id, node):
    """Publish an informational alert when a rolling update reboots a node.

    The update worker calls this only after it has successfully handed the reboot
    command to the node.  Keeping the event here sends it through the same
    notification-handler pipeline as regular alerts, which includes the alerts
    menu/browser notification inbox, while preserving cluster access scoping.
    """
    rules = []
    try:
        for rule in load_alerts_config().get('alerts', []):
            if (rule.get('enabled', True) and rule.get('metric') == 'rolling_update'
                    and rule.get('cluster_id') == cluster_id):
                # Cluster-wide alarms apply to every reboot. A node-targeted
                # alarm applies only to its named node; other targets cannot
                # describe a node reboot event.
                if rule.get('target_type', 'cluster') == 'cluster' or (
                        rule.get('target_type') == 'node' and str(rule.get('target_id')) == str(node)):
                    rules.append(rule)
    except Exception as e:
        logging.debug(f"[RollingUpdate] could not load alarm rules: {e}")
        return False

    rules = rules_in_force(rules, _record_eval)
    if not rules:
        return False

    for rule in rules:
        alert_data = {
            # NS Sep 2026 - named after the node, not after the rule: a six-node run
            # otherwise sends six notifications with an identical subject and the node
            # only in the body. _emit_node_status_event above does the same, and this
            # is the same kind of thing - a node lifecycle event, not a threshold breach.
            # The emitted metric is likewise the EVENT (`node_status` has its own), while
            # the rule that selected it keeps `rolling_update`.
            'alert_name': f"Node {node} rebooting for rolling update",
            'metric': 'rolling_update_reboot',
            'target_type': 'node',
            'target_name': node,
            'target_id': node,
            'cluster_id': cluster_id,
            'severity': rule.get('severity') if rule.get('severity') not in (None, 'auto') else 'info',
            'current_value': 'rebooting',
            'timestamp': datetime.now().isoformat(),
            'message': f"Node {node} is rebooting as part of a rolling update on cluster {cluster_id}",
        }
        logging.info("[RollingUpdate] %s", alert_data['message'])
        # NS Sep 2026 - the metric poll records this rule as skipped on every pass, so
        # without this the diagnostics endpoint keeps reporting it as never evaluated
        # even right after it fired, which is the first thing anybody looks at when a
        # notification does not arrive.
        _record_eval(rule.get('id', 'rolling_update'), fired=True, reason='rolling-update reboot',
                     cluster_id=cluster_id, metric='rolling_update_reboot',
                     target_type='node', target_id=node)

        try:
            _upsert_active_alert(
                f"{rule.get('id', 'rolling_update')}:{cluster_id}:node:{node}:rolling_update",
                rule.get('id', 'rolling_update'), alert_data, 1, 0, 'event', node)
        except Exception as e:
            logging.debug(f"[RollingUpdate] active alert persist failed: {e}")

        # MK Jan 2027 - through dispatch_alert like every other alert (#815): the handlers and
        # the webhooks went out from here, the mail never, though the rule dialog offers it
        # and ticks it for a new rule. The channels the rule names and no more, as before
        selected = rule.get('channels') if isinstance(rule.get('channels'), list) else []
        stamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        rows = [('Rule', rule.get('name') or 'rolling_update'), ('Cluster', cluster_id),
                ('Node', node), ('Time', stamp)]
        body = (f"{alert_data['message']}\n\n" + '\n'.join(f"{k}: {v}" for k, v in rows)
                + "\n\nThis is an automated alert from PegaProx.\n")
        _e = html_lib.escape
        html_body = (
            f"<h2 style=\"color: #2563eb;\">{_e(alert_data['alert_name'])}</h2>"
            f"<p>{_e(alert_data['message'])}</p>"
            "<table style=\"border-collapse: collapse; width: 100%; max-width: 500px;\">"
            + ''.join(f"<tr><td style=\"padding: 6px; border: 1px solid #ddd;\"><strong>{_e(str(k))}</strong></td>"
                      f"<td style=\"padding: 6px; border: 1px solid #ddd;\">{_e(str(v))}</td></tr>" for k, v in rows)
            + "</table><p style=\"color: #666; font-size: 12px; margin-top: 20px;\">"
              "This is an automated alert from PegaProx.</p>")
        try:
            recipients = (load_server_settings() or {}).get('alert_email_recipients') or []
        except Exception:
            recipients = []
        try:
            dispatch_alert(dict(rule, channels=selected), alert_data,
                           f"[PegaProx Alert] {alert_data['alert_name']}", body, html_body, recipients)
        except Exception as e:
            logging.debug(f"[RollingUpdate] notification failed: {e}")
    return True


_SESSION_CLEANUP_INTERVAL = 6 * 60 * 60   # every 6 hours
_last_session_cleanup_at = 0.0


def _periodic_session_cleanup():
    """NS Apr 2026 — expire stale sessions in the background. Was called on boot only,
    which left tokens alive for the full timeout (default 8h) after a logout/crash.
    Piggy-backs on the alert loop so we don't spawn yet another thread."""
    global _last_session_cleanup_at
    now = time.time()
    if now - _last_session_cleanup_at < _SESSION_CLEANUP_INTERVAL:
        return
    _last_session_cleanup_at = now
    try:
        from pegaprox.utils.auth import cleanup_expired_sessions
        cleanup_expired_sessions()
    except Exception as e:
        logging.debug(f"[SessionCleanup] background pass failed: {e}")


def _periodic_login_attempts_sweep():
    """MK Dec 2026 - the login-attempt entries out of their window go every pass. Only a
    failed password login swept them, and the OIDC callback adds one per source address
    without a login (utils/auth.prune_login_attempts)."""
    from pegaprox.api.helpers import get_login_settings
    from pegaprox.utils.auth import prune_login_attempts
    gone = prune_login_attempts(get_login_settings()['attempt_window'])
    if gone:
        logging.debug(f"[LoginAttempts] {gone} entries out of their window dropped")


_AUDIT_CLEANUP_INTERVAL = 24 * 60 * 60   # daily
_last_audit_cleanup_at = 0.0


def _periodic_audit_cleanup():
    """M5 (scale audit): enforce audit_retention_days. cleanup_audit_log() was
    never called anywhere, so audit_log grew unbounded — bloating the DB and
    making the get_tasks LIKE fallback + audit search/integrity scans slower over
    the install lifetime. Daily, piggy-backing the alert loop; the prune runs
    off-hub via run_heavy_write (see audit.cleanup_audit_log)."""
    global _last_audit_cleanup_at
    now = time.time()
    if now - _last_audit_cleanup_at < _AUDIT_CLEANUP_INTERVAL:
        return
    _last_audit_cleanup_at = now
    try:
        from pegaprox.utils.audit import cleanup_audit_log
        cleanup_audit_log()
    except Exception as e:
        logging.debug(f"[AuditCleanup] background pass failed: {e}")
    try:
        gone = prune_resolved_incidents(_incident_retention_days())
        if gone:
            logging.info(f"[AlertHistory] {gone} resolved incident(s) past the retention removed")
    except Exception as e:
        logging.debug(f"[AlertHistory] prune failed: {e}")


# MK Dec 2026 - a resolved incident stayed in active_alerts for good: every flap of a rule is a
# row (and five index entries, about 520 B), so the table, the main database and its backups
# grew for the life of the install. The open ones are what the alert views read, the
# timeline reads the ended ones of the last 30 days at most. Those that ended before the audit
# retention (audit_retention_days, 30 days at the least) go with the daily audit cleanup, in
# slices off the hub.
_INCIDENT_SLICE = 2000


def _incident_retention_days():
    from pegaprox.constants import AUDIT_RETENTION_DAYS
    from pegaprox.core.db import get_db
    try:
        v = get_db().get_server_setting('audit_retention_days', None)
        if v is not None:
            return max(30, min(3650, int(v)))
    except Exception:
        pass
    return max(30, int(AUDIT_RETENTION_DAYS))


def prune_resolved_incidents(days):
    """Delete the incidents that ended more than `days` ago, an open one never. Returns how
    many went."""
    from datetime import timedelta
    from pegaprox.core import dbcrypto
    from pegaprox.core.db import get_db
    cutoff = (datetime.now() - timedelta(days=max(30, int(days)))).isoformat()
    path = get_db().db_path
    gone = 0
    while True:
        n = dbcrypto.run_off_hub(lambda conn: conn.execute(
            "DELETE FROM active_alerts WHERE id IN (SELECT id FROM active_alerts "
            "WHERE resolved_at IS NOT NULL AND resolved_at < ? LIMIT ?)",
            (cutoff, _INCIDENT_SLICE)).rowcount, path, commit=True) or 0
        gone += n
        if n < _INCIDENT_SLICE:
            return gone
        time.sleep(0.1)


_AUDIT_CHECKPOINT_INTERVAL = 60 * 60   # hourly
_last_audit_checkpoint_at = 0.0


def _periodic_audit_checkpoint():
    """MK Oct 2026 - a signed checkpoint of this host's audit chain, hourly when it moved.
    Rows deleted from the end of the chain leave no hole in the numbers; up to the last
    checkpoint they do (and the SIEM targets hold a copy of each checkpoint)."""
    global _last_audit_checkpoint_at
    now = time.time()
    if now - _last_audit_checkpoint_at < _AUDIT_CHECKPOINT_INTERVAL:
        return
    _last_audit_checkpoint_at = now
    from pegaprox.utils.audit import checkpoint_audit_log
    checkpoint_audit_log()


def _upsert_active_alert(alert_key, alert_id, alert_data, current_value, threshold, operator, target_id):
    """#501 — create/refresh the persisted active-alert row for an ongoing incident.
    First fire inserts; later fires only bump last_fired_at (used for auto-resolve)."""
    from pegaprox.core.db import get_db
    import uuid as _uuid
    now = datetime.now().isoformat()
    db = get_db()
    cur = db.conn.cursor()
    existing = cur.execute(
        "SELECT id FROM active_alerts WHERE alert_key = ? AND resolved_at IS NULL",
        (alert_key,)).fetchone()
    sev = alert_data.get('severity', 'warning')
    msg = alert_data.get('message', '')
    # NS Jan 2027 - a value that does not bind (a threshold past 64 bits, a guest name with
    # half a surrogate pair) raised after the BEGIN: the loop's connection, which lives as
    # long as its thread, then read every tenant's rules, mutes and recipients as they were
    try:
        if existing:
            cur.execute(
                "UPDATE active_alerts SET last_fired_at=?, severity=?, message=?, current_value=?, threshold=?, operator=? WHERE id=?",
                (now, sev, msg, current_value, threshold, operator, existing[0]))
        else:
            cur.execute(
                """INSERT INTO active_alerts
                   (id, alert_key, alert_id, cluster_id, metric, target_type, target_id, target_name,
                    severity, message, current_value, threshold, operator, triggered_at, last_fired_at, escalation_step)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)""",
                (str(_uuid.uuid4())[:12], alert_key, alert_id, alert_data.get('cluster_id'),
                 alert_data.get('metric'), alert_data.get('target_type'),
                 ('' if target_id is None else str(target_id)), alert_data.get('target_name'),
                 sev, msg, current_value, threshold, operator, now, now))
        db.conn.commit()
    except Exception:
        db.conn.rollback()
        raise


def process_alert_lifecycle():
    """#501 — auto-resolve stale active alerts + escalate unacked ones. Runs each
    tick after check_and_send_alerts. Resolution is driven by last_fired_at going
    stale (independent of the per-rule cooldown); escalation by the rule's
    escalation steps measured from triggered_at. Acked incidents stop escalating."""
    from pegaprox.core.db import get_db
    cooldown = load_server_settings().get('alert_cooldown', 300)
    resolve_grace = max(cooldown * 2, 600) + 60  # no re-fire within this → cleared
    now = datetime.now()
    db = get_db()
    cur = db.conn.cursor()
    rows = cur.execute(
        """SELECT id, alert_key, alert_id, cluster_id, severity, message, target_name,
                  triggered_at, last_fired_at, acked_at, escalation_step,
                  metric, target_type, target_id, threshold, operator, object_key
           FROM active_alerts WHERE resolved_at IS NULL""").fetchall()
    if not rows:
        return
    rules_by_id = None
    mutes = None
    resolved = []
    for r in rows:
        (aid, alert_key, rule_id, cluster_id, severity, message, target_name,
         triggered_at, last_fired_at, acked_at, esc_step,
         metric, target_type, target_id, threshold, operator, object_key) = tuple(r)
        if rules_by_id is None:
            try:
                # a rule whose author lost the right to it is not in here: what it has open
                # gets no escalation step and no resolved note
                rules_by_id = {a.get('id'): a
                               for a in rules_in_force(load_alerts_config().get('alerts', []) or [])}
            except Exception:
                rules_by_id = {}
        # 1) auto-resolve incidents that stopped re-firing. An event incident is the
        # event rule's to close (alert_events.py): it does not fire again while it holds.
        try:
            lf = datetime.fromisoformat(last_fired_at) if last_fired_at else None
        except Exception:
            lf = None
        if metric not in EVENT_METRICS and lf and (now - lf).total_seconds() > resolve_grace \
                and alert_key not in _sla_unknown:
            cur.execute("UPDATE active_alerts SET resolved_at=?, resolved_by='auto' WHERE id=?",
                        (now.isoformat(), aid))
            rule = rules_by_id.get(rule_id) or {}
            if rule.get('notify_resolved'):
                resolved.append((rule, cluster_id, metric, target_type, target_id, target_name,
                                 threshold, operator))
            continue
        # 2) escalate unacked incidents along their rule's chain. A mute stops it like
        # an ack does, for as long as it holds: muting a firing incident is how it is
        # silenced from the alert list.
        if acked_at:
            continue
        # MK Dec 2026 - a cluster an admin paused sends nothing: its event rules are not looked
        # at (alert_events) and its incidents do not escalate either. No step is used up, the
        # one that is due goes out once the pause ends
        if getattr(getattr(cluster_managers.get(cluster_id), 'config', None), 'paused', False) is True:
            continue
        if mutes is None:
            mutes = active_mutes()
        if mute_for(mutes, cluster_id, rule_id or '', object_key or '', _metric_object(target_type, target_id)):
            continue
        steps = (rules_by_id.get(rule_id) or {}).get('escalation') or []
        if not isinstance(steps, list) or not steps:
            continue
        steps = steps[:10]  # F1 defense-in-depth: bound runaway/legacy chains (matches write-time cap)
        try:
            trg = datetime.fromisoformat(triggered_at) if triggered_at else now
        except Exception:
            trg = now
        elapsed_min = (now - trg).total_seconds() / 60.0
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            if idx < (esc_step or 0):
                continue
            try:
                after = float(step.get('after_minutes', 0))
            except Exception:
                after = 0
            if elapsed_min < after:
                break  # ordered steps — later ones aren't due yet
            channels = step.get('channels') or []
            esc_data = {
                'alert_name': f"{message or 'Alert'} [escalation {idx + 1}]",
                'severity': severity, 'cluster_id': cluster_id,
                'target_name': target_name, 'message': message or '',
                'timestamp': now.isoformat(),
            }
            try:
                wh = [c for c in channels if c not in ('email', 'log')]
                if wh:
                    from pegaprox.utils.webhooks import send_to_channels
                    send_to_channels(esc_data, channel_ids=wh)
                if 'email' in channels:
                    recips = load_server_settings().get('alert_email_recipients', [])
                    if recips:
                        send_email(recips, f"[ESCALATION] {esc_data['alert_name']}", message or '', None)
                logging.info(f"[AlertEscalation] {alert_key} → step {idx + 1} via {channels}")
            except Exception as ee:
                logging.warning(f"[AlertEscalation] step {idx + 1} dispatch failed: {ee}")
            cur.execute("UPDATE active_alerts SET escalation_step=?, last_escalated_at=? WHERE id=?",
                        (idx + 1, now.isoformat(), aid))
    db.conn.commit()
    if resolved:
        _send_metric_resolved(resolved)


def _send_metric_resolved(items):
    """The note a metric rule with notify_resolved gets once its incident went quiet.
    A mute that holds the rule or its target back holds this back as well."""
    settings = load_server_settings() or {}
    recipients = settings.get('alert_email_recipients') or []
    mutes = active_mutes()
    for rule, cluster_id, metric, target_type, target_id, target_name, threshold, operator in items:
        if mute_for(mutes, cluster_id, rule.get('id', ''), '', _metric_object(target_type, target_id)):
            continue
        unit = '°C' if metric == 'temperature' else '' if metric == 'hardware_health' else '%'
        try:
            limit = f"{float(threshold):g}"
        except (TypeError, ValueError):
            limit = str(threshold)
        what = f"{(target_type or 'cluster').capitalize()} {target_name}"
        message = f"{what}: {metric} is no longer {operator} {limit}{unit}"
        name = f"Resolved: {rule.get('name') or metric}"
        alert_data = {
            'alert_name': name, 'metric': metric, 'operator': operator, 'threshold': threshold,
            'current_value': 'resolved', 'target_type': target_type, 'target_name': target_name,
            'target_id': '' if target_id is None else str(target_id),
            'cluster_id': cluster_id, 'severity': 'info', 'timestamp': datetime.now().isoformat(),
            'message': message, 'event': 'resolved',
        }
        body = f"{message}\nCluster: {cluster_id}\nTime: {alert_data['timestamp']}\n"
        html_body = (f"<h2 style=\"color: #16a34a;\">{html_lib.escape(name)}</h2>"
                     f"<p>{html_lib.escape(message)}</p>"
                     f"<p><b>Cluster:</b> {html_lib.escape(str(cluster_id))}</p>")
        try:
            dispatch_alert(rule, alert_data, f"[PegaProx] {name}", body, html_body, recipients)
        except Exception as e:
            logging.debug(f"[AlertCheck] resolved note for {rule.get('id')} failed: {e}")


def alert_check_loop():
    """Background thread that checks alerts periodically"""
    global _alert_running
    _alert_running = True

    while _alert_running:
        # MK Sep 2026 (#625) - a standby sends nothing, the active instance watches the
        # same clusters and would otherwise mail every alert twice. The two cleanups
        # below are about this host's own sessions and audit log, those keep running.
        if ha.is_active():
            try:
                check_and_send_alerts()
            except Exception as e:
                logging.error(f"Alert check error: {e}")
            try:
                from pegaprox.background.alert_events import check_event_alerts
                check_event_alerts()  # failed tasks, Ceph, replication, old snapshots
            except Exception as e:
                logging.error(f"Event alert check error: {e}")
            try:
                process_alert_lifecycle()  # NS #501: auto-resolve + escalation
            except Exception as e:
                logging.debug(f"Alert lifecycle error: {e}")
            try:
                check_node_status_transitions()
            except Exception as e:
                logging.debug(f"Node status watcher error: {e}")
            try:
                check_update_available_alert()
            except Exception as e:
                logging.debug(f"Update alert check error: {e}")
        try:
            _periodic_session_cleanup()
        except Exception as e:
            logging.debug(f"session cleanup tick error: {e}")
        try:
            _periodic_login_attempts_sweep()
        except Exception as e:
            logging.debug(f"login attempts sweep error: {e}")
        try:
            _periodic_audit_cleanup()
        except Exception as e:
            logging.debug(f"audit cleanup tick error: {e}")
        # the chain is this host's own (audit_log is per instance), a standby keeps one too
        try:
            _periodic_audit_checkpoint()
        except Exception as e:
            logging.debug(f"audit checkpoint tick error: {e}")
        # NS Jan 2027 - no round ends with a transaction open on the loop's connection: a write
        # that raised and was not rolled back held the lock or an old snapshot into the next
        try:
            from pegaprox.core.db import end_open_transaction
            if end_open_transaction():
                logging.warning("[alerts] a check left a transaction open - rolled back")
        except Exception as e:
            logging.error(f"[alerts] the transaction left open was not rolled back: {e}")

        # Check every 60 seconds
        time.sleep(60)

def start_alert_thread():
    global _alert_thread
    if _alert_thread is None or not _alert_thread.is_alive():
        _alert_thread = threading.Thread(target=alert_check_loop, daemon=True)
        _alert_thread.start()
        logging.info("Alert monitoring thread started")
