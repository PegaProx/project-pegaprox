# -*- coding: utf-8 -*-
"""alerts & cluster affinity rules routes - split from monolith dec 2025, NS/MK"""

import os
import json
import math
import logging
import uuid
from datetime import datetime
from flask import Blueprint, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db

from pegaprox.utils.auth import require_auth
from pegaprox.utils.audit import log_audit
from pegaprox.api.helpers import (bounded_limit, check_cluster_access, safe_error, scope_vm_rows,
                                  require_unconfined, alert_scope, refuse_confined)
from pegaprox.background.alerts import load_alerts_config, save_alerts_config, ALL_WEBHOOKS
from pegaprox.background import alert_events

bp = Blueprint('alerts', __name__)


def _mask_channel(ch):
    """Webhook URLs and tokens are bearer capabilities — never hand them back on a read or as
    the echo of a write. Only GET ?full=1 (admin.settings) returns the raw values."""
    # a row edited by hand can be a bare url string, or no object at all
    c = dict(ch) if isinstance(ch, dict) else {'url': ch}
    u = c.get('url') or ''
    if u:
        # MK Nov 2026 - the first 24 and the last 6 characters showed the tail of the token
        # a Slack, Teams or Discord hook carries in its path, and the channels have names to
        # tell them apart. Scheme and host only; the "…" is also what an edit skips on.
        # A url that is no string (a settings row edited by hand) is masked whole: urlsplit
        # raised on it, and with it the channel list and the server settings read.
        from urllib.parse import urlsplit
        p, host = None, ''
        if isinstance(u, str):
            try:
                p = urlsplit(u)
                # An unescaped '#', '?' or '/' in the password ends the netloc there, and
                # the "host" was the user and the start of the password. Its port is no
                # number then (p.port raises), or an '@' lies outside the netloc (a password
                # can hold an '@' before the '#' too). Either masks the whole url; an '@' in
                # the query of an ntfy url does too.
                p.port
                host = '' if u.count('@') > p.netloc.count('@') else p.netloc.rpartition('@')[2]
            except ValueError:
                p, host = None, ''
        c['url'] = f"{p.scheme}://{host}/…" if p is not None and p.scheme and host else '********'
    if c.get('token'):
        c['token'] = '********'
    # NS Oct 2026 - an ntfy topic is the channel: without a token, whoever knows it reads
    # and posts the feed (#993). Same when it was typed into the url instead.
    if c.get('topic'):
        c['topic'] = '********'
    return c


def _alert_scoper(cluster_id, user=None):
    """sec (audit): the cluster-scoped alert reads sit behind check_cluster_access only, which by
    design admits pool-/ACL-scoped callers. Their rows name VMs (target_id / target_name) and carry
    live metric values, so a confined caller enumerated the whole cluster through them. Returns a
    predicate over a vmid (None => keep everything, i.e. the caller isn't confined)."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    from pegaprox.api.helpers import caller_is_scoped
    _au = user if user is not None else build_authz_user(request.session.get('user', ''), request.session)
    if not caller_is_scoped(_au, cluster_id):
        return None

    def _ok(vmid):
        try:
            return user_can_access_vm(_au, cluster_id, int(vmid), 'vm.view')
        except (TypeError, ValueError):
            return False
    return _ok


def _rule_target(rule):
    """(target_type, target_id) of a rule, as alert_scope asks it. A row of the old alerts
    table has no target_type and names its guest or node in vmid / node."""
    if rule.get('target_type'):
        return rule['target_type'], rule.get('target_id')
    if rule.get('vmid') not in (None, ''):
        return 'vm', rule['vmid']
    if rule.get('node'):
        return 'node', rule['node']
    return 'cluster', None


def _visible_rules(rules):
    """The rules of `rules` the caller may read, by the rule active-alerts reads the
    incidents by (alert_scope): a confined caller gets the cluster's and those of the guests
    it sees, a node's rules only a cluster-wide caller with node.view and a guest's only one
    with vm.view. One scope per cluster."""
    from pegaprox.utils.auth import build_authz_user
    user = build_authz_user(request.session.get('user', ''), request.session)
    scopes, out = {}, []
    for a in rules:
        if not isinstance(a, dict):
            continue
        cid = a.get('cluster_id')
        if cid not in scopes:
            scopes[cid] = alert_scope(user, cid)
        if scopes[cid] is not None and not scopes[cid](*_rule_target(a)):
            continue
        out.append(a)
    return out


def _caller_sees_nodes():
    """node.view, asked of the identity the node routes ask it of (require_auth perms)."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import has_permission
    return has_permission(build_authz_user(request.session.get('user', ''), request.session), 'node.view')


def _caller_sees_guests():
    """vm.view, asked of the identity the guest list asks it of (require_auth perms)."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import has_permission
    return has_permission(build_authz_user(request.session.get('user', ''), request.session), 'vm.view')

# NOTE: get_cluster_report_summary is in reports.py (no duplicate here)

@bp.route('/api/clusters/<cluster_id>/reports/top-vms', methods=['GET'])
@require_auth()
def get_cluster_top_vms(cluster_id):
    """Get top VMs by resource usage for a specific cluster

    503 when the cluster is not connected or its guest list did not answer, 500 when a
    row cannot be ranked: an error, no empty list that reads as "no running VMs".
    """
    ok, err = check_cluster_access(cluster_id)
    if not ok: 
        return err
    
    if cluster_id not in cluster_managers:
        return jsonify({'error': 'Cluster not found'}), 404
    
    mgr = cluster_managers[cluster_id]
    metric = request.args.get('metric', 'cpu')
    limit = bounded_limit(request.args.get('limit'), 10, 10000)
    
    # A list that was not read is no "no running VMs", so say so. The broadcast loop's
    # guest list will do (max_age): the page asks for the CPU and the memory list at once.
    if not mgr.is_connected:
        return jsonify({'error': 'Cluster not connected', 'offline': True}), 503
    rows = mgr.get_vm_resources(max_age=6)
    if getattr(rows, 'unavailable', False):
        return jsonify({'error': 'The guest list of the cluster could not be read'}), 503

    vms = []
    try:
        # #773 audit — top-VMs is per-VM identifiable; scope to what the caller may see so a
        # pool-/ACL-scoped user gets their own top VMs, not the whole cluster's.
        resources = scope_vm_rows(cluster_id, rows)
        for r in resources:
            if r.get('status') != 'running':
                continue
            
            vm_data = {
                'vmid': r.get('vmid'),
                'name': r.get('name'),
                'node': r.get('node'),
                'type': r.get('type'),
                'cpu': r.get('cpu', 0),
                'mem': r.get('mem', 0),
                'maxmem': r.get('maxmem', 0),
                'mem_percent': round(r.get('mem', 0) / max(r.get('maxmem', 1), 1) * 100, 1)
            }
            vms.append(vm_data)
    except (AttributeError, TypeError, ValueError) as e:
        # a row the ranking cannot read (not a dict, mem or maxmem not a number): an
        # error for the page, the partial list it left was shown as the whole one
        return jsonify({'error': safe_error(e, 'The guest list of the cluster could not be ranked')}), 500
    
    # Sort by metric
    if metric == 'memory':
        vms.sort(key=lambda x: x.get('mem_percent', 0), reverse=True)
    else:
        vms.sort(key=lambda x: x.get('cpu', 0), reverse=True)
    
    return jsonify(vms[:limit])


# ============================================
# Cluster-Based Alerts Endpoints
# moved to per-cluster
# ============================================

def load_cluster_alerts():
    """Load alerts config from SQLite database
    
    NS: Migrated from JSON to SQLite Jan 2026
    MK: keeps falling back to json if db fails which is kinda nice for debugging
    
    Returns: {cluster_id: [list of alert objects]}
    """
    try:
        db = get_db()
        cursor = db.conn.cursor()
        # MK Oct 2026 - every row, the switched-off ones too: with `enabled = 1` here a
        # rule switched off vanished from the list on reload, and the PUT that would
        # switch it on again answered 404. The background loop reads the column itself.
        cursor.execute('SELECT * FROM cluster_alerts')

        alerts = {}
        for row in cursor.fetchall():
            cluster_id = row['cluster_id']
            if cluster_id not in alerts:
                alerts[cluster_id] = []

            try:
                # config contains the full alert object as JSON
                alert_data = json.loads(row['config'] or '{}')
                # ensure id is present
                if 'id' not in alert_data:
                    alert_data['id'] = row['alert_type']
                alert_data['enabled'] = bool(row['enabled']) and alert_data.get('enabled', True)
                alerts[cluster_id].append(alert_data)
            except:
                # fallback for old format where config was just settings
                alerts[cluster_id].append({
                    'id': row['alert_type'],
                    'name': row['alert_type'],
                    'config': row['config']
                })
        
        return alerts
    except Exception as e:
        logging.error(f"Error loading cluster alerts from DB: {e}")
        # Fallback to JSON for backwards compat
        try:
            alerts_file = os.path.join(CONFIG_DIR, 'cluster_alerts.json')
            if os.path.exists(alerts_file):
                with open(alerts_file, 'r') as f:
                    return json.load(f)
        except:
            pass
        return {}

def save_cluster_alerts(alerts):
    """Save alerts config to SQLite database
    
    NS: stores each alert as a row with config containing full alert object
    
    Expects: {cluster_id: [list of alert objects]}
    """
    try:
        db = get_db()
        cursor = db.conn.cursor()
        now = datetime.now().isoformat()
        
        for cluster_id, alert_list in alerts.items():
            # Handle list format (from API)
            if isinstance(alert_list, list):
                for alert in alert_list:
                    alert_id = alert.get('id', str(uuid.uuid4())[:8])
                    cursor.execute('''
                        INSERT OR REPLACE INTO cluster_alerts 
                        (cluster_id, alert_type, config, enabled, updated_at)
                        VALUES (?, ?, ?, ?, ?)
                    ''', (
                        cluster_id,
                        alert_id,
                        json.dumps(alert),
                        1 if alert.get('enabled', True) else 0,
                        now
                    ))
            # Handle dict format (legacy)
            elif isinstance(alert_list, dict):
                for alert_type, config in alert_list.items():
                    cursor.execute('''
                        INSERT OR REPLACE INTO cluster_alerts 
                        (cluster_id, alert_type, config, enabled, updated_at)
                        VALUES (?, ?, ?, 1, ?)
                    ''', (
                        cluster_id,
                        alert_type,
                        json.dumps(config) if isinstance(config, dict) else str(config),
                        now
                    ))
        
        db.conn.commit()
    except Exception as e:
        logging.error(f"Error saving cluster alerts to DB: {e}")

@bp.route('/api/clusters/<cluster_id>/alerts', methods=['GET'])
@require_auth()
def get_cluster_alerts(cluster_id):
    """Get alerts for a specific cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    
    try:
        alerts = load_cluster_alerts()
        cluster_alerts = alerts.get(cluster_id, [])
        # the rules go by what active-alerts shows of their incidents: no node's rule (its
        # name and threshold) for a confined caller or one without node.view, and no guest's
        # rule (its name and VMID) for a cluster-wide caller without vm.view
        from pegaprox.utils.auth import build_authz_user
        _sees = alert_scope(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
        if _sees is not None:
            cluster_alerts = [a for a in cluster_alerts if isinstance(a, dict) and _sees(*_rule_target(a))]
        return jsonify({'alerts': cluster_alerts})
    except Exception as e:
        logging.error(f"Error getting cluster alerts: {e}")
        return jsonify({'alerts': [], 'error': safe_error(e, 'Alert operation failed')})

# NS #501 hardening (F1): bound the escalation chain + channel fan-out so a runaway
# rule can't flood notification channels or stall the single-threaded alert loop.
MAX_ESCALATION_STEPS = 10
MAX_STEP_CHANNELS = 20
MAX_AFTER_MINUTES = 10080  # cap a step delay at one week


def _threshold_error(data):
    """A 400 when the body sets a threshold that is no number: the alert loop compares it with each metric."""
    if 'threshold' not in data:
        return None
    value = data['threshold']
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return jsonify({'error': "'threshold' must be a number"}), 400
    # the JSON parser takes NaN, Infinity and 1e999 as floats, and the rule list then reads back as no JSON
    if isinstance(value, float) and not math.isfinite(value):
        return jsonify({'error': "'threshold' must be a number"}), 400
    return None


def _rule_says(rule):
    """What of an alert rule decides what it reads and whom it tells: the metric, the target
    (100 and '100' are one guest, a cluster rule has none) and the channels and escalation
    (missing is empty). An edit that changes it makes the editor the rule's author."""
    ttype = rule.get('target_type') or 'cluster'
    tid = rule.get('target_id')
    return (rule.get('metric'), ttype, '' if ttype == 'cluster' or tid is None else str(tid),
            rule.get('channels') or [], rule.get('escalation') or [])


def _target_error(rule, cluster_id):
    """A 400 when the rule's target would not stay one segment of an API path of its cluster.

    MK Jan 2027 - the alert loop writes a node rule's target_id into /nodes/<node>/status
    once a minute, with the credential stored for the cluster. The request hook
    (app.refuse_odd_route_arguments) knows a node as `node`, `target` and their kin, never as
    target_id, so it is judged here, on the finished rule: a value kept from before must not
    become a node's name by a change of target_type alone. An XCP-ng pool and an ESXi host
    name their hosts freely and put none of it into a path, as in the hook."""
    from pegaprox.utils.sanitization import not_one_path_segment
    target = rule.get('target_id')
    if target is None or target == '':
        return None
    mgr = cluster_managers.get(cluster_id) if isinstance(cluster_id, str) else None
    if getattr(mgr, 'cluster_type', 'proxmox') in ('xcpng', 'esxi'):
        return None
    # a list or an object would go into the path as its text, slashes and all
    if isinstance(target, bool) or not isinstance(target, (str, int)) or not_one_path_segment(target):
        return jsonify({'error': "'target_id' must be a node name or a VMID"}), 400
    return None


def _sanitize_channels(raw):
    if not isinstance(raw, list):
        return []
    # MK Jan 2027 - ALL_WEBHOOKS is no channel but the alert loop's word for every channel of
    # the installation: a rule (or an escalation step) lists the channels it goes to
    return [str(c) for c in raw
            if isinstance(c, (str, int)) and str(c) != ALL_WEBHOOKS][:MAX_STEP_CHANNELS]


def _sanitize_escalation(raw):
    """Normalise an escalation chain to a bounded list of {after_minutes, channels}."""
    if not isinstance(raw, list):
        return []
    out = []
    for s in raw:
        if not isinstance(s, dict):
            continue
        try:
            after = int(s.get('after_minutes', 0) or 0)
        except (TypeError, ValueError):
            after = 0
        out.append({
            'after_minutes': max(0, min(after, MAX_AFTER_MINUTES)),
            'channels': _sanitize_channels(s.get('channels')),
        })
        if len(out) >= MAX_ESCALATION_STEPS:
            break
    return out


@bp.route('/api/clusters/<cluster_id>/alerts', methods=['POST'])
@require_auth(perms=['cluster.config'])
def create_cluster_alert(cluster_id):
    """Create a new alert for a cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    data = request.get_json(silent=True)
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400

    alerts = load_cluster_alerts()
    if cluster_id not in alerts:
        alerts[cluster_id] = []
    
    # NS May 2026 — used to silently drop `channels` and `cluster_id`, so the
    # background loop never knew where to dispatch and which cluster the alert
    # belonged to. Persist both in the JSON config.
    channels = _sanitize_channels(data.get('channels'))
    _te = _threshold_error(data)
    if _te:
        return _te
    metric = data.get('metric', 'cpu')
    is_rolling_update = metric == 'rolling_update'
    alert = {
        'id': str(uuid.uuid4())[:8],
        'name': data.get('name', 'Unnamed Alert'),
        'cluster_id': cluster_id,
        'metric': metric,
        # #609: the categorical hardware_health code (0/1/2) is only meaningful with '>';
        # a '<' rule would silently never fire on degraded hardware — pin it to '>'.
        'operator': 'event' if is_rolling_update else ('>' if metric == 'hardware_health' else data.get('operator', '>')),
        'threshold': 1 if is_rolling_update else data.get('threshold', 80),
        'target_type': data.get('target_type', 'cluster'),
        'target_id': data.get('target_id'),
        'channels': channels,
        'severity': data.get('severity', 'auto'),  # NS #501: 'auto' | critical | warning | info
        'escalation': _sanitize_escalation(data.get('escalation')),  # NS #501 (F1: bounded chain)
        'action': data.get('action', 'log'),  # legacy fallback
        'enabled': data.get('enabled', True),
        'created_at': datetime.now().isoformat(),
        # MK Jan 2027 - the account that passed the gates above, from the session. The rule
        # is read and sent for long after this request: the loops put the same gates to
        # this account on every pass (helpers.alert_rule_in_force)
        'created_by': request.session.get('user', ''),
    }
    bad = alert_events.normalize_rule(alert, data)
    if bad:
        return jsonify({'error': bad}), 400
    _te = _target_error(alert, cluster_id)
    if _te:
        return _te

    alerts[cluster_id].append(alert)
    save_cluster_alerts(alerts)
    log_audit(request.session.get('user', 'unknown'), 'alert.created',
              f"Created alert '{alert['name']}' ({metric})", cluster=cluster_id)

    return jsonify({'success': True, 'alert': alert})

@bp.route('/api/clusters/<cluster_id>/alerts/<alert_id>', methods=['PUT'])
@require_auth(perms=['cluster.config'])
def update_cluster_alert(cluster_id, alert_id):
    """Update an alert"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    alerts = load_cluster_alerts()
    _te = _threshold_error(data)
    if _te:
        return _te
    cluster_alerts = alerts.get(cluster_id, [])

    for alert in cluster_alerts:
        if alert['id'] == alert_id:
            # MK Jan 2027 - a rule from before `channels` goes by its action, and 'all' there
            # is every channel of the installation. One that has it keeps it; an edit does
            # not make another
            if ('channels' not in data and not isinstance(alert.get('channels'), list)
                    and str(alert.get('action') or '').lower() != 'all'
                    and str(data.get('action') or '').lower() == 'all'):
                return jsonify({'error': "'action' can no longer be set to 'all': name the "
                                         "rule's channels in 'channels'"}), 400
            before = {k: alert.get(k) for k in alert_events.MATCH_FIELDS}
            before_says = _rule_says(alert)
            for k in ('enabled', 'name', 'threshold', 'metric', 'operator',
                      'target_type', 'target_id', 'action', 'severity'):
                if k in data:
                    alert[k] = data[k]
            if 'channels' in data:
                alert['channels'] = _sanitize_channels(data['channels'])
            if 'escalation' in data:
                alert['escalation'] = _sanitize_escalation(data['escalation'])  # NS #501 (F1: bounded)
            # #609: keep hardware_health rules on '>' (the categorical 0/1/2 ladder)
            if alert.get('metric') in alert_events.EVENT_METRICS:
                pass  # normalize_rule below pins operator and threshold
            elif alert.get('metric') == 'hardware_health':
                alert['operator'] = '>'
            elif alert.get('metric') == 'rolling_update':
                alert['operator'] = 'event'
                alert['threshold'] = 1
            elif alert.get('operator') == 'event':
                # MK Sep 2026 (scan) - this rule WAS a rolling-update rule and has just
                # been moved to a metric that is compared against a number. 'event' is
                # not a comparison, so the poll would stop skipping the rule and then
                # never match anything: a rule that looks configured and silently never
                # fires.
                # The operator is reset unconditionally. Guarding on "the caller did not
                # send one" reads careful and is dead: the copy loop above has already
                # written any operator from the request, so reaching here at all means
                # the value IS 'event' - either left over or sent that way, and neither
                # belongs on a metric that gets compared. The threshold is different: a
                # caller-supplied number is meaningful, so only a leftover 1 is replaced.
                alert['operator'] = '>'
                if 'threshold' not in data:
                    alert['threshold'] = 80
            bad = alert_events.normalize_rule(alert, data, prev_metric=before.get('metric'))
            if bad:
                return jsonify({'error': bad}), 400
            _te = _target_error(alert, cluster_id)
            if _te:
                return _te
            # ensure cluster_id is always present for older rows
            alert.setdefault('cluster_id', cluster_id)
            # the loops ask the account that chose what the rule reads and where it sends it
            # (helpers.alert_rule_in_force): a new target or channel is the editor's choice.
            # A name, a threshold or the switch is none, the rule would then send in the
            # editor's name to channels somebody else picked
            if _rule_says(alert) != before_says:
                alert['created_by'] = request.session.get('user', '')
            save_cluster_alerts(alerts)
            # MK Oct 2026 - what the rule matches changed: what it reported under the old
            # terms is closed, and the next tick raises what still holds under the new ones
            if any(alert.get(k) != v for k, v in before.items()):
                alert_events.rule_changed(cluster_id, alert_id)
            log_audit(request.session.get('user', 'unknown'), 'alert.updated',
                      f"Updated alert '{alert.get('name')}' ({alert_id})", cluster=cluster_id)
            return jsonify({'success': True, 'alert': alert})

    return jsonify({'error': 'Alert not found'}), 404

@bp.route('/api/clusters/<cluster_id>/alerts/<alert_id>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def delete_cluster_alert(cluster_id, alert_id):
    """Delete an alert"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    # NS: delete directly from DB for efficiency
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute('DELETE FROM cluster_alerts WHERE cluster_id = ? AND alert_type = ?',
                      (cluster_id, alert_id))
        deleted = cursor.rowcount > 0
        # its own mutes go with it; a mute of an object stays for the other rules
        cursor.execute('DELETE FROM alert_mutes WHERE cluster_id = ? AND rule_id = ?',
                       (cluster_id, alert_id))
        db.conn.commit()
        if deleted:
            log_audit(request.session.get('user', 'unknown'), 'alert.deleted',
                      f"Deleted alert {alert_id}", cluster=cluster_id)
        return jsonify({'success': True, 'deleted': deleted})
    except Exception as e:
        logging.error(f"Error deleting cluster alert: {e}")
        return jsonify({'error': safe_error(e, 'Alert operation failed')}), 500


@bp.route('/api/clusters/<cluster_id>/active-alerts', methods=['GET'])
@require_auth()
def get_active_alerts(cluster_id):
    """List currently-firing (unresolved) alert incidents for a cluster (#501)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    try:
        db = get_db()
        cur = db.conn.cursor()
        cols = ['id', 'alert_id', 'severity', 'message', 'target_type', 'target_name', 'metric',
                'current_value', 'threshold', 'operator', 'triggered_at', 'last_fired_at',
                'acked_at', 'acked_by', 'escalation_step', 'object_key']
        # target_id is not part of the response, but we need it to scope the rows
        _q = cols + ['target_id']
        rows = cur.execute(
            f"SELECT {', '.join(_q)} FROM active_alerts "
            "WHERE cluster_id = ? AND resolved_at IS NULL ORDER BY triggered_at DESC",
            (cluster_id,)).fetchall()
        incidents = [dict(zip(_q, r)) for r in rows]
        # a confined caller: its own guests' incidents and the cluster's (Ceph health); a
        # cluster-wide role without node.view: all but a node's, and one without vm.view: all
        # but a guest's. The push inbox asks the same.
        from pegaprox.utils.auth import build_authz_user
        _sees = alert_scope(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
        if _sees is not None:
            incidents = [i for i in incidents if _sees(i.get('target_type'), i.get('target_id'))]
        mutes = alert_events.active_mutes(cluster_id)
        out = []
        for i in incidents:
            row = {k: i[k] for k in cols}
            row['message'] = alert_events.incident_message(i.get('metric'), i.get('message'))
            m = alert_events.mute_for(mutes, cluster_id, i.get('alert_id') or '', i.get('object_key') or '',
                                      _incident_target_key(i))
            row['muted_until'] = m['until'] if m else None
            out.append(row)
        return jsonify({'active_alerts': out})
    except Exception as e:
        logging.error(f"Error listing active alerts: {e}")
        return jsonify({'active_alerts': [], 'error': safe_error(e, 'Alert operation failed')})


@bp.route('/api/clusters/<cluster_id>/active-alerts/<fired_id>/ack', methods=['POST'])
@require_auth(perms=['cluster.config'])
def ack_active_alert(cluster_id, fired_id):
    """Acknowledge a firing alert — stops escalation for this incident (#501)."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    user = getattr(request, 'username', None) or (request.session.get('user', 'unknown') if hasattr(request, 'session') else 'unknown')
    try:
        db = get_db()
        cur = db.conn.cursor()
        cur.execute(
            "UPDATE active_alerts SET acked_at=?, acked_by=? WHERE id=? AND cluster_id=? AND resolved_at IS NULL",
            (datetime.now().isoformat(), user, fired_id, cluster_id))
        db.conn.commit()
        if cur.rowcount > 0:
            # NS Nov 2026 - an ack stops the escalation, so it goes into the audit like a mute
            row = cur.execute("SELECT message, metric FROM active_alerts WHERE id=? AND cluster_id=?",
                              (fired_id, cluster_id)).fetchone()
            msg = alert_events.incident_message(row['metric'], row['message']) if row else None
            log_audit(user, 'alert.acknowledged', f"Acknowledged incident {fired_id}" + (f": {msg}" if msg else ''),
                      cluster=cluster_id)
            return jsonify({'success': True, 'acked_by': user})
        return jsonify({'error': 'Active alert not found or already resolved'}), 404
    except Exception as e:
        logging.error(f"Error acknowledging alert: {e}")
        return jsonify({'error': safe_error(e, 'Alert operation failed')}), 500


# MK Oct 2026 - mutes: hold back what a rule, an object (a guest, a node, a task, a
# replication job) or both would send, until a set time. alert_events.mute_for decides.
MUTE_OBJECT_MAX = 200


def _incident_target_key(row):
    """The guest or node an incident is about, as a mute names it ('' for the cluster)."""
    ttype, tid = row.get('target_type'), row.get('target_id')
    if ttype in ('vm', 'node') and tid not in (None, ''):
        return f"{ttype}:{tid}"
    return ''


def _mute_out(m):
    return {k: m.get(k) for k in ('id', 'cluster_id', 'rule_id', 'object_key', 'object_label',
                                  'until', 'reason', 'created_by', 'created_at')}


@bp.route('/api/clusters/<cluster_id>/alert-mutes', methods=['GET'])
@require_auth()
def list_alert_mutes(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    mutes = alert_events.active_mutes(cluster_id)
    _ok = _alert_scoper(cluster_id)
    if _ok is not None:
        # a confined caller sees the mutes of the guests it sees, and none that would
        # name another guest through its rule's target
        vm_rules = {a.get('id'): a.get('target_id') for a in load_cluster_alerts().get(cluster_id, [])
                    if a.get('target_type') == 'vm'}

        def _visible(m):
            key = str(m.get('object_key') or '')
            # a replication job of PegaProx's own (xcrepl:<vmid>:<job>) is its guest's
            vmid = alert_events.object_vmid(key)
            # an object that is no guest (a node, a node task, a pool, an OSD, the clock or
            # the QDevice of a node) names the cluster's nodes: not for a confined caller
            if key and vmid is None:
                return False
            if vmid is not None and not _ok(vmid):
                return False
            if m.get('rule_id') in vm_rules and not _ok(vm_rules[m['rule_id']]):
                return False
            return True
        mutes = [m for m in mutes if _visible(m)]
    else:
        if not _caller_sees_nodes():
            # the mute of a node's object names the node and what is on it, as its incident does
            mutes = [m for m in mutes if not (m.get('object_key')
                                              and alert_events.object_vmid(str(m['object_key'])) is None)]
        if not _caller_sees_guests():
            # MK Jan 2027 - a guest's object, or a rule watching a guest, names the guest in its
            # mute: not without vm.view, as alert_scope drops the incident and the rule
            vm_rules = {a.get('id') for a in load_cluster_alerts().get(cluster_id, [])
                        if isinstance(a, dict) and _rule_target(a)[0] == 'vm'}
            mutes = [m for m in mutes if m.get('rule_id') not in vm_rules
                     and alert_events.object_vmid(str(m.get('object_key') or '')) is None]
    # MK Jan 2027 - the mute of a rule the caller may not read (_visible_rules) names the rule,
    # and its label and reason its node or guest: it goes as the rule does. A node's rule
    # muted as a whole got past the checks above, which look at the object only
    from pegaprox.utils.auth import build_authz_user
    scope = alert_scope(build_authz_user(request.session.get('user', ''), request.session), cluster_id)
    if scope is not None:
        unseen = {a.get('id') for a in load_cluster_alerts().get(cluster_id, [])
                  if isinstance(a, dict) and not scope(*_rule_target(a))}
        mutes = [m for m in mutes if not (m.get('rule_id') and m['rule_id'] in unseen)]
    mutes.sort(key=lambda m: m.get('until') or '')
    return jsonify({'mutes': [_mute_out(m) for m in mutes]})


@bp.route('/api/clusters/<cluster_id>/alert-mutes', methods=['POST'])
@require_auth(perms=['cluster.config'])
def create_alert_mute(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    data = request.get_json(silent=True)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        return jsonify({'error': 'The request body must be a JSON object'}), 400
    minutes = data.get('minutes')
    if isinstance(minutes, bool) or not isinstance(minutes, int) \
            or not 1 <= minutes <= alert_events.MUTE_MAX_MINUTES:
        return jsonify({'error': f'minutes must be a whole number from 1 to {alert_events.MUTE_MAX_MINUTES}'}), 400
    db = get_db()
    cur = db.conn.cursor()
    label = None
    if data.get('active_alert_id'):
        row = cur.execute(
            "SELECT alert_id, object_key, target_type, target_id, target_name FROM active_alerts "
            "WHERE id = ? AND cluster_id = ? AND resolved_at IS NULL",
            (str(data['active_alert_id']), cluster_id)).fetchone()
        if row is None:
            return jsonify({'error': 'Active alert not found'}), 404
        row = {k: row[k] for k in row.keys()}
        target = _incident_target_key(row)
        label = row.get('target_name')
        if data.get('whole_object'):
            if not target:
                return jsonify({'error': 'this alert is about the whole cluster: mute its rule instead'}), 400
            rule_id, object_key = '', target
        else:
            rule_id, object_key = row.get('alert_id') or '', row.get('object_key') or target
    else:
        rule_id = str(data.get('rule_id') or '')
        object_key = str(data.get('object_key') or '').strip()
        if not rule_id and not object_key:
            return jsonify({'error': 'name a rule, an object or an active alert'}), 400
        if len(object_key) > MUTE_OBJECT_MAX:
            return jsonify({'error': f'object_key is longer than {MUTE_OBJECT_MAX} characters'}), 400
        if rule_id and not any(a.get('id') == rule_id for a in load_cluster_alerts().get(cluster_id, [])):
            return jsonify({'error': 'Alert not found'}), 404
        label = str(data.get('object_label') or '')[:MUTE_OBJECT_MAX] or None
    from datetime import timedelta
    user = request.session.get('user', 'unknown')
    now = datetime.now()
    mute = {
        'id': uuid.uuid4().hex[:12], 'cluster_id': cluster_id, 'rule_id': rule_id,
        'object_key': object_key, 'object_label': label,
        'until': (now + timedelta(minutes=minutes)).isoformat(timespec='seconds'),
        'reason': str(data.get('reason') or '')[:MUTE_OBJECT_MAX] or None,
        'created_by': user, 'created_at': now.isoformat(timespec='seconds'),
    }
    cur.execute("INSERT INTO alert_mutes (id, cluster_id, rule_id, object_key, object_label, until, "
                "reason, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                tuple(mute[k] for k in ('id', 'cluster_id', 'rule_id', 'object_key', 'object_label',
                                        'until', 'reason', 'created_by', 'created_at')))
    db.conn.commit()
    what = ' / '.join(x for x in (f"rule {rule_id}" if rule_id else '', object_key) if x)
    log_audit(user, 'alert.muted', f"Muted {what} until {mute['until']}", cluster=cluster_id)
    return jsonify({'success': True, 'mute': mute})


@bp.route('/api/clusters/<cluster_id>/alert-mutes/<mute_id>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def delete_alert_mute(cluster_id, mute_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    db = get_db()
    cur = db.conn.cursor()
    row = cur.execute("SELECT rule_id, object_key FROM alert_mutes WHERE id = ? AND cluster_id = ?",
                      (mute_id, cluster_id)).fetchone()
    if row is None:
        return jsonify({'error': 'Mute not found'}), 404
    cur.execute("DELETE FROM alert_mutes WHERE id = ? AND cluster_id = ?", (mute_id, cluster_id))
    db.conn.commit()
    what = ' / '.join(x for x in (f"rule {row['rule_id']}" if row['rule_id'] else '', row['object_key']) if x)
    log_audit(request.session.get('user', 'unknown'), 'alert.unmuted', f"Lifted the mute of {what}",
              cluster=cluster_id)
    return jsonify({'success': True})


# ============================================
# Cluster-Based Affinity Rules Endpoints
# moved to per-cluster
# ============================================

def load_cluster_affinity_rules():
    """Load affinity rules from SQLite database
    
    MK: affinity = keep VMs together, anti-affinity = keep them apart
    useful for HA where you want replicas on different hosts
    NS: reuses the affinity_rules table we already had
    """
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute('SELECT * FROM affinity_rules WHERE enabled = 1')
        
        rules = {}
        for row in cursor.fetchall():
            cluster_id = row['cluster_id']
            if cluster_id not in rules:
                rules[cluster_id] = []
            
            vms_list = json.loads(row['vms'] or '[]')
            rules[cluster_id].append({
                'id': row['id'],
                'name': row['name'],
                'type': row['type'],
                'vms': vms_list,
                'vm_ids': vms_list,  # NS: alias for frontend compatibility
                'enabled': bool(row['enabled']),
                'enforce': bool(row['enforce']) if 'enforce' in row.keys() else False,
                'created_at': row['created_at'],
                'created_by': (row['created_by'] if 'created_by' in row.keys() else '') or '',
            })
        
        return rules
    except Exception as e:
        logging.error(f"Error loading affinity rules from DB: {e}")
        # Fallback to JSON for backwards compat
        try:
            rules_file = os.path.join(CONFIG_DIR, 'cluster_affinity_rules.json')
            if os.path.exists(rules_file):
                with open(rules_file, 'r') as f:
                    return json.load(f)
        except:
            pass
        return {}

def save_cluster_affinity_rules(rules):
    """Save affinity rules to SQLite database
    
    NS: uses upsert pattern, handles both 'vms' and 'vm_ids' field names
    """
    try:
        db = get_db()
        cursor = db.conn.cursor()
        now = datetime.now().isoformat()
        
        for cluster_id, cluster_rules in rules.items():
            for rule in cluster_rules:
                # generate id if missing (old rules might not have one)
                rule_id = rule.get('id', str(uuid.uuid4()))
                # NS: handle both 'vms' and 'vm_ids' field names
                vms_data = rule.get('vms') or rule.get('vm_ids') or []
                # MK Jan 2027 - created_by too: this writes every rule back, and a row
                # written without it lost the author the balancer asks (affinity_rule_in_force)
                cursor.execute('''
                    INSERT OR REPLACE INTO affinity_rules
                    (id, cluster_id, name, type, vms, enabled, enforce, created_at, created_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?,
                            COALESCE(?, (SELECT created_by FROM affinity_rules WHERE id = ?), ''))
                ''', (
                    rule_id,
                    cluster_id,
                    rule.get('name', ''),
                    rule.get('type', 'affinity'),
                    json.dumps(vms_data),
                    1 if rule.get('enabled', True) else 0,
                    1 if rule.get('enforce', False) else 0,
                    rule.get('created_at', now),
                    rule.get('created_by'), rule_id,
                ))
        
        db.conn.commit()
    except Exception as e:
        logging.error(f"Error saving affinity rules to DB: {e}")

# MK Jan 2027 - this one answers the path, not the one in history.py registered after it, and
# it asks what that one asks
@bp.route('/api/clusters/<cluster_id>/affinity-rules', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_cluster_affinity_rules(cluster_id):
    """Get affinity rules for a specific cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    
    try:
        rules = load_cluster_affinity_rules()
        cluster_rules = rules.get(cluster_id, [])
        # sec (audit): an affinity rule names the VMs it groups, so this list enumerated the whole
        # cluster's inventory to a pool/ACL-scoped caller (check_cluster_access lets them in by
        # design). Show a confined caller only the rules whose every member VM they may view.
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.api.helpers import affinity_rules_in_view
        _au = build_authz_user(request.session.get('user', ''), request.session)
        cluster_rules = affinity_rules_in_view(_au, cluster_rules, cluster_id)
        return jsonify({'rules': cluster_rules})
    except Exception as e:
        logging.error(f"Error getting affinity rules: {e}")
        return jsonify({'rules': [], 'error': safe_error(e, 'Alert operation failed')})

@bp.route('/api/clusters/<cluster_id>/affinity-rules', methods=['POST'])
@require_auth(perms=['cluster.config'])
def create_cluster_affinity_rule(cluster_id):
    """Create a new affinity rule for a cluster"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    # NS: get vms from either 'vm_ids' or 'vms' field
    vms_data = data.get('vm_ids') or data.get('vms') or []

    # sec (audit): members were taken on trust, but _enforce_affinity_rules MIGRATES guests that
    # violate a rule — so a scoped cluster.config holder could name another pool's VMs and have
    # them moved. Require vm.migrate on every member, the same perm the manual move demands.
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    _au = build_authz_user(request.session.get('user', ''), request.session)
    for _v in vms_data:
        try:
            if not user_can_access_vm(_au, cluster_id, int(_v), 'vm.migrate'):
                return jsonify({'error': f'Access denied: no permission for VM {_v}'}), 403
        except (TypeError, ValueError):
            return jsonify({'error': f'Invalid VM id: {_v}'}), 400
    
    rule = {
        'id': str(uuid.uuid4())[:8],
        'name': data.get('name', f"Rule {len(load_cluster_affinity_rules().get(cluster_id, [])) + 1}"),
        'type': data.get('type', 'together'),  # 'together' or 'separate'
        'vms': vms_data,
        'vm_ids': vms_data,  # alias for frontend
        'enforce': data.get('enforce', False),
        'enabled': True,
        'created_at': datetime.now().isoformat(),
        # MK Jan 2027 - vm.migrate on the members holds now, the rule acts for long after:
        # whatever applies it asks this account again (helpers.affinity_rule_in_force)
        'created_by': request.session.get('user', ''),
    }
    
    # MK Jan 2027 - the new rule and no other row: the member check above waits on the
    # cluster, and every cluster's rules as read before that put back what another admin
    # deleted, disabled or changed in the meantime (save only upserts, as DELETE knows)
    save_cluster_affinity_rules({cluster_id: [rule]})
    
    return jsonify({'success': True, 'rule': rule})

@bp.route('/api/clusters/<cluster_id>/affinity-rules/<rule_id>', methods=['DELETE'])
@require_auth(perms=['cluster.config'])
def delete_cluster_affinity_rule(cluster_id, rule_id):
    """Delete an affinity rule"""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    _cerr = require_unconfined(cluster_id)
    if _cerr:
        return _cerr
    
    # NS: Delete directly from DB instead of load/filter/save
    try:
        db = get_db()
        cursor = db.conn.cursor()
        cursor.execute('DELETE FROM affinity_rules WHERE id = ? AND cluster_id = ?', 
                      (rule_id, cluster_id))
        db.conn.commit()
        deleted = cursor.rowcount > 0
        return jsonify({'success': True, 'deleted': deleted})
    except Exception as e:
        logging.error(f"Error deleting affinity rule: {e}")
        return jsonify({'error': safe_error(e, 'Alert operation failed')}), 500


# ============================================

@bp.route('/api/alerts', methods=['GET'])
@require_auth(perms=['cluster.view'])
def get_alerts():
    """Get all alert configurations"""
    cfg = load_alerts_config()
    # NS Jul 2026 (CodeAnt IDOR) — scope alert configs to the caller's reachable clusters
    # (was exposing every tenant's alert rules — names, cluster/VM targets — to any viewer).
    from pegaprox.utils.rbac import get_user_clusters
    # MK Sep 2026 - g.current_user is the RAW stored record; it has no effective_role, so a
    # restricted bearer token was scoped as its OWNER. For an admin owner get_user_clusters
    # then answers None ("all clusters") and the filter below is skipped entirely, which is
    # how a viewer-capped token read every tenant's rows. acting_user applies the token floor.
    from pegaprox.api.helpers import acting_user
    _allowed = get_user_clusters(acting_user())
    cfg = dict(cfg)
    if _allowed is not None:
        cfg['alerts'] = [a for a in cfg.get('alerts', []) if a.get('cluster_id') in _allowed]
    # reaching a cluster is not seeing every guest in it: the per-cluster list's rule
    cfg['alerts'] = _visible_rules(cfg.get('alerts', []))
    return jsonify(cfg)

@bp.route('/api/alerts', methods=['POST'])
@require_auth(perms=['alert.manage'])
def create_alert():
    """Create a new alert"""
    data = request.json or {}
    # sec (private disclosure Sep 2026 — audit): gate on the target cluster, not just the (delegatable)
    # alert.manage perm, so a tenant-scoped holder can't create alerts against clusters they can't
    # reach. Admins pass check_cluster_access unconditionally. Mirrors the cluster-scoped alert routes.
    ok, err = check_cluster_access(data.get('cluster_id', ''))
    if not ok:
        return err
    # MK Nov 2026 - nor may a caller confined to pools or guests there, as on the
    # per-cluster routes; the same for the rule's cluster on an edit or a delete
    _cerr = require_unconfined(data.get('cluster_id', ''))
    if _cerr:
        return _cerr
    config = load_alerts_config()

    _te = _threshold_error(data)
    if _te:
        return _te
    import uuid
    new_alert = {
        'id': str(uuid.uuid4())[:8],
        'name': data.get('name', 'New Alert'),
        'cluster_id': data.get('cluster_id', ''),
        'target_type': data.get('target_type', 'cluster'),
        'target_id': data.get('target_id', ''),
        'metric': data.get('metric', 'cpu'),
        'operator': data.get('operator', '>'),
        'threshold': data.get('threshold', 80),
        'enabled': data.get('enabled', True),
        'created': datetime.now().isoformat()
    }
    _te = _target_error(new_alert, new_alert['cluster_id'])
    if _te:
        return _te
    if new_alert['metric'] == 'qnetd':
        # MK Oct 2026 - the QNetd host rule is an administrator's here too, not only on the
        # cluster routes (alert_events.normalize_rule stamps who saved it)
        bad = alert_events.normalize_rule(new_alert, data)
        if bad:
            return jsonify({'error': bad}), 400

    config['alerts'].append(new_alert)
    save_alerts_config(config)
    
    user = request.session.get('user', 'unknown')
    log_audit(user, 'alert.created', f"Created alert: {new_alert['name']}")
    
    return jsonify(new_alert), 201

@bp.route('/api/alerts/<alert_id>', methods=['PUT'])
@require_auth(perms=['alert.manage'])
def update_alert(alert_id):
    """Update an alert"""
    data = request.json or {}
    _te = _threshold_error(data)
    if _te:
        return _te
    config = load_alerts_config()
    
    for alert in config['alerts']:
        if alert['id'] == alert_id:
            # sec (private disclosure Sep 2026 — audit): must be able to reach the alert's cluster
            # (was IDOR — any alert.manage holder could edit/disclose another tenant's alert), and
            # any cluster it's being retargeted to.
            ok, err = check_cluster_access(alert.get('cluster_id', ''))
            if not ok:
                return err
            _cerr = require_unconfined(alert.get('cluster_id', ''))
            if _cerr:
                return _cerr
            _new_cid = data.get('cluster_id', alert.get('cluster_id', ''))
            if _new_cid != alert.get('cluster_id', ''):
                ok2, err2 = check_cluster_access(_new_cid)
                if not ok2:
                    return err2
                _cerr = require_unconfined(_new_cid)
                if _cerr:
                    return _cerr
            _prev_metric = alert.get('metric')
            alert.update({
                'name': data.get('name', alert['name']),
                'cluster_id': data.get('cluster_id', alert['cluster_id']),
                'target_type': data.get('target_type', alert['target_type']),
                'target_id': data.get('target_id', alert['target_id']),
                'metric': data.get('metric', alert['metric']),
                'operator': data.get('operator', alert['operator']),
                'threshold': data.get('threshold', alert['threshold']),
                'enabled': data.get('enabled', alert['enabled']),
            })
            _te = _target_error(alert, alert.get('cluster_id'))
            if _te:
                return _te
            if 'qnetd' in (alert.get('metric'), _prev_metric):
                bad = alert_events.normalize_rule(alert, data, prev_metric=_prev_metric)
                if bad:
                    return jsonify({'error': bad}), 400
            save_alerts_config(config)
            return jsonify(alert)
    
    return jsonify({'error': 'Alert not found'}), 404

@bp.route('/api/alerts/<alert_id>', methods=['DELETE'])
@require_auth(perms=['alert.manage'])
def delete_alert(alert_id):
    """Delete an alert"""
    config = load_alerts_config()
    # sec (private disclosure Sep 2026 — audit): gate on the alert's cluster before deleting (was
    # IDOR — any alert.manage holder could delete another tenant's alert by guessing its id).
    _target = next((a for a in config['alerts'] if a['id'] == alert_id), None)
    if _target is None:
        return jsonify({'error': 'Alert not found'}), 404
    ok, err = check_cluster_access(_target.get('cluster_id', ''))
    if not ok:
        return err
    _cerr = require_unconfined(_target.get('cluster_id', ''))
    if _cerr:
        return _cerr
    config['alerts'] = [a for a in config['alerts'] if a['id'] != alert_id]
    save_alerts_config(config)

    user = request.session.get('user', 'unknown')
    log_audit(user, 'alert.deleted', f"Deleted alert: {alert_id}")

    return jsonify({'success': True})


# ─────────────────────────────────────────────────────────
# MK Apr 2026 — webhook alert channels (Slack, Discord, Teams, ntfy, generic)
# ─────────────────────────────────────────────────────────

def _require_settings_admin():
    """Writing to an installation-wide list is a settings-admin act, not a tenant one.

    Returns an error response to `return`, or None. MK Sep 2026

    MK Dec 2026 - and one of an account not limited to a tenant or to some clusters: a tenant
    admin holds admin.settings inside its tenant, the list is every tenant's.
    """
    from pegaprox.utils.rbac import has_permission
    from pegaprox.utils.auth import build_authz_user
    _caller = build_authz_user(request.session.get('user', ''), request.session)
    if not has_permission(_caller, 'admin.settings'):
        return jsonify({'error': 'Permission denied: admin.settings'}), 403
    return refuse_confined('Managing the alert channels')


@bp.route('/api/alert-channels', methods=['GET'])
@require_auth(perms=['alert.manage'])
def list_alert_channels():
    from pegaprox.api.helpers import load_server_settings
    channels = (load_server_settings() or {}).get('alert_webhooks') or []
    # MK: scrub url secrets on read — ?full=1 bypasses for edit flows
    # sec (audit): alert_webhooks is a GLOBAL list, so the bypass handed every alert.manage holder
    # (a delegable, tenant-scoped permission) every tenant's raw webhook URLs and tokens. A webhook
    # URL is a bearer capability. Keep the edit flow, but require the settings-admin permission.
    if request.args.get('full', '').lower() in ('1', 'true', 'yes'):
        _serr = _require_settings_admin()
        if _serr:
            return _serr
        return jsonify(channels)
    # a row that is no object has no id to edit it by, as in the server settings read
    return jsonify([_mask_channel(ch) for ch in channels if isinstance(ch, dict)])


@bp.route('/api/clusters/<cluster_id>/alert-channels', methods=['GET'])
@require_auth(perms=['alert.manage'])
def list_cluster_alert_channels(cluster_id):
    """The channels an alert rule of this cluster may name, masked as above.

    MK Dec 2026 - the site that leads a cluster stores and fires its rules, so the picker of
    a rule asks here, a cluster route: for another site's cluster the federation relays it
    there and the rule names that site's channels. This site's ids name nothing there, and
    an alert sent to them reached nobody."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    from pegaprox.api.helpers import load_server_settings
    channels = (load_server_settings() or {}).get('alert_webhooks') or []
    return jsonify([_mask_channel(ch) for ch in channels if isinstance(ch, dict)])


@bp.route('/api/alert-channels', methods=['POST'])
@require_auth(perms=['alert.manage'])
def create_alert_channel():
    # MK Sep 2026 - alert_webhooks is ONE installation-wide list, and alert.manage is a
    # delegable, tenant-scoped permission. So a tenant delegate could edit the URL of the
    # channel another tenant receives their alerts on and point it at their own endpoint,
    # or simply delete it. The read path already draws this line for the unmasked view
    # (?full=1 requires admin.settings); writing a global object is at least as sensitive.
    _serr = _require_settings_admin()
    if _serr:
        return _serr
    from pegaprox.api.helpers import load_server_settings, save_server_settings
    from pegaprox.utils.webhooks import new_channel
    # MK Jan 2027 - the body before the settings, and only the channel list back: the client
    # chooses how long the body takes, and settings loaded ahead of that wait were saved over
    # what another admin stored meanwhile
    ch = new_channel(request.get_json() or {})
    settings = load_server_settings()
    channels = list(settings.get('alert_webhooks') or [])
    if not ch.get('url'):
        return jsonify({'error': 'url required'}), 400
    channels.append(ch)
    save_server_settings({'alert_webhooks': channels})
    log_audit(request.session.get('user', 'admin'), 'alerts.channel_create', f"added webhook '{ch.get('name')}' ({ch.get('type')})")
    return jsonify({'success': True, 'channel': _mask_channel(ch)})


@bp.route('/api/alert-channels/<cid>', methods=['PUT'])
@require_auth(perms=['alert.manage'])
def update_alert_channel(cid):
    _serr = _require_settings_admin()      # see create_alert_channel
    if _serr:
        return _serr
    from pegaprox.api.helpers import load_server_settings, save_server_settings
    data = request.get_json() or {}         # ahead of the load, as in create_alert_channel
    settings = load_server_settings()
    channels = list(settings.get('alert_webhooks') or [])
    for i, ch in enumerate(channels):
        if not isinstance(ch, dict) or ch.get('id') != cid:
            continue
        # Merge the allowed fields. Skip url/token if caller sent the masked placeholder
        # (admin UI shows dots; don't wipe secret because of a round-trip).
        updated = dict(ch)
        for k in ('name', 'type', 'enabled', 'topic', 'url', 'token'):
            if k in data:
                v = data[k]
                if k in ('url', 'token', 'topic') and isinstance(v, str) and ('…' in v or v == '********'):
                    continue  # untouched
                updated[k] = v
        channels[i] = updated
        save_server_settings({'alert_webhooks': channels})
        log_audit(request.session.get('user', 'admin'), 'alerts.channel_update', f"updated webhook '{updated.get('name')}'")
        return jsonify({'success': True, 'channel': _mask_channel(updated)})
    return jsonify({'error': 'channel not found'}), 404


@bp.route('/api/alert-channels/<cid>', methods=['DELETE'])
@require_auth(perms=['alert.manage'])
def delete_alert_channel(cid):
    _serr = _require_settings_admin()      # see create_alert_channel
    if _serr:
        return _serr
    from pegaprox.api.helpers import load_server_settings, save_server_settings
    settings = load_server_settings()
    before = settings.get('alert_webhooks') or []
    after = [c for c in before if not (isinstance(c, dict) and c.get('id') == cid)]
    if len(after) == len(before):
        return jsonify({'error': 'channel not found'}), 404
    settings['alert_webhooks'] = after
    save_server_settings(settings)
    log_audit(request.session.get('user', 'admin'), 'alerts.channel_delete', f"removed webhook {cid}")
    return jsonify({'success': True})


@bp.route('/api/alert-channels/<cid>/test', methods=['POST'])
@require_auth(perms=['alert.manage'])
def test_alert_channel(cid):
    # NS Oct 2026 - the channel list is installation-wide, so is firing at it (#989)
    _serr = _require_settings_admin()
    if _serr:
        return _serr
    from pegaprox.api.helpers import load_server_settings
    from pegaprox.utils.webhooks import send_to_channel, _redact_webhook_url
    channels = (load_server_settings() or {}).get('alert_webhooks') or []
    ch = next((c for c in channels if isinstance(c, dict) and c.get('id') == cid), None)
    if not ch:
        return jsonify({'error': 'channel not found'}), 404
    alert = {
        'alert_name': 'PegaProx test alert',
        'metric': 'test',
        'current_value': 42,
        'threshold': 0,
        'operator': '>',
        'target_type': 'server',
        'target_name': 'pegaprox',
        'cluster_id': 'test-cluster',
        'severity': 'info',
        'message': 'This is a test alert triggered from PegaProx settings.',
        'timestamp': datetime.now().isoformat(),
    }
    ok, why = send_to_channel(ch, alert)
    if not ok:
        # the answer below stays coarse, the log is where an admin reads why the test failed
        logging.warning(f"[webhooks] test -> {ch.get('name', ch.get('id'))}: FAILED ({_redact_webhook_url(why)})")
    # M-7: don't echo the precise upstream HTTP status / connect-vs-refuse — that
    # turned this admin endpoint into an SSRF port-scan oracle. Coarse pass/fail
    # still lets an admin validate a real Slack/Discord/ntfy URL.
    detail = 'Delivered' if ok else 'Delivery failed — check the channel URL and that the endpoint is reachable'
    return jsonify({'success': ok, 'detail': detail})


# MK Jan 2027 - the keys of a rule's last evaluation that are the rule's own: what the loop
# measured and what it decided. The rest is the installation's: how the alert went out (the
# mail error names every refused recipient, the sender and the relay, the webhook text the
# channels), which clusters are loaded and the text of what raised (`error`, where a failed
# connection names the host and port). A key added to the record later stays out until it
# is listed here.
_OWN_EVAL = ('ts', 'alert_id', 'cluster_id', 'metric', 'target_type', 'target_id', 'current_value',
             'threshold', 'operator', 'triggered', 'severity', 'sent', 'muted', 'fired', 'firing',
             'fine', 'notices', 'reason')


def _sees_delivery():
    """Whether the caller reads the whole record, delivery included: an account that holds
    admin.settings and is not limited to a tenant or to some clusters, the line the unmasked
    channel list draws (_require_settings_admin). The recipients live in the server settings."""
    from pegaprox.utils.rbac import has_permission
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_unconfined
    _caller = build_authz_user(request.session.get('user', ''), request.session)
    return has_permission(_caller, 'admin.settings') and caller_unconfined()


def _evaluation_for(ev, whole):
    """A rule's last evaluation as the caller reads it: whole for one who sees the delivery,
    else only the _OWN_EVAL keys."""
    if whole or not isinstance(ev, dict):
        return ev
    return {k: ev[k] for k in _OWN_EVAL if k in ev}


# NS May 2026 — when customers report "alerts don't fire", the previous
# diagnostic story was: nothing. The check loop ran silently every 60s and
# you couldn't tell *why* a rule didn't trigger. These two endpoints give
# admins a way to see what the loop saw and force a re-check on demand.

@bp.route('/api/alerts/diagnostics', methods=['GET'])
@require_auth(perms=['alert.manage'])
def alerts_diagnostics():
    from pegaprox.api.helpers import load_server_settings
    from pegaprox.background import alerts as A
    settings = load_server_settings() or {}
    cfg = A.load_alerts_config()
    # sec (audit): the sibling GET /api/alerts scopes its rules to the caller's clusters; this
    # route returned the raw global config plus every cluster id in the install. Same filter.
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import get_user_clusters
    _allowed = get_user_clusters(build_authz_user(request.session.get('user', ''), request.session))
    _reach = (lambda cid: True) if _allowed is None else (lambda cid: cid in _allowed)
    _rules = _visible_rules([a for a in cfg.get('alerts', []) if _reach(a.get('cluster_id'))])
    # NS Oct 2026 - the count, the recipients and the channels were the whole installation's
    # for a caller confined to some clusters; they get their own rules and nothing global
    _whole = _allowed is None
    _delivery = _sees_delivery()
    _sources = alert_events.source_status(None if _allowed is None else set(_allowed))
    # MK Nov 2026 - what was read on a cluster's nodes, for whom alert_scope lets through that
    # cluster's node alerts: not for a caller confined there, nor one without node.view
    _user = build_authz_user(request.session.get('user', ''), request.session)
    for _cid, _seen in _sources.items():
        _sees = alert_scope(_user, _cid)
        if _sees is not None and not _sees('node', None):
            for _k in alert_events.NODE_SOURCES:
                _seen.pop(_k, None)
    return jsonify({
        'last_tick_at': A._last_tick_at,
        'tick_interval_seconds': 60,
        'alerts_in_config': len(_rules),
        'enabled': cfg.get('enabled', True),
        'cooldown_seconds': settings.get('alert_cooldown', 300),
        'email_recipients': len(settings.get('alert_email_recipients') or []) if _whole else None,
        'webhook_channels': [
            {'id': c.get('id'), 'name': c.get('name'), 'type': c.get('type'),
             'enabled': c.get('enabled', True)}
            for c in (settings.get('alert_webhooks') or []) if isinstance(c, dict)
        ] if _whole else None,
        'clusters_loaded': sorted([
            {'id': cid, 'connected': bool(getattr(m, 'is_connected', False))}
            for cid, m in cluster_managers.items() if _reach(cid)
        ], key=lambda r: r['id']),
        'alerts': [
            {'id': a.get('id'), 'name': a.get('name'),
             'cluster_id': a.get('cluster_id'),
             'metric': a.get('metric'),
             'operator': a.get('operator'),
             'threshold': a.get('threshold'),
             'target_type': a.get('target_type'),
             'target_id': a.get('target_id'),
             'channels': a.get('channels'),
             'enabled': a.get('enabled', True),
             'last_evaluation': _evaluation_for(A._last_eval.get(a.get('id')), _delivery)}
            for a in _rules
        ],
        # what the event sources last read per cluster (failed tasks, Ceph, replication,
        # snapshots), same cluster filter as the rules
        'event_sources': _sources,
    })


@bp.route('/api/alerts/force-check', methods=['POST'])
@require_auth(perms=['alert.manage'])
def alerts_force_check():
    """Run check_and_send_alerts() once, optionally clearing the cooldown
    map so an alert that already fired in this process can re-fire."""
    from pegaprox.background import alerts as A
    # sec (audit): check_and_send_alerts() evaluates and FIRES every tenant's rules, and
    # _alert_last_sent is the global cooldown map — so a delegated alert.manage holder in one
    # tenant could spam every other tenant's notification channels on demand, and wipe the
    # cooldown that stops repeat sends. Both side effects are global; only a global admin gets
    # them. Everyone else still gets the diagnostic read below, scoped to their own clusters.
    from pegaprox.utils.auth import build_authz_user as _bau
    from pegaprox.utils.rbac import acts_as_admin
    _fc_admin = acts_as_admin(_bau(request.session.get('user', ''), request.session))
    if not _fc_admin:
        from pegaprox.utils.rbac import get_user_clusters as _guc
        _al = _guc(_bau(request.session.get('user', ''), request.session))
        _all_rules = [a for a in (A.load_alerts_config().get('alerts') or [])
                      if isinstance(a, dict) and (_al is None or a.get('cluster_id') in _al)]
        # what the loop read for the rules the diagnostics list the caller, nothing of the
        # others (a guest's it does not see, a node's) nor of a rule no longer configured
        _shown = {a.get('id') for a in _visible_rules(_all_rules)}
        _delivery = _sees_delivery()
        _ev_only = {k: _evaluation_for(v, _delivery) for k, v in list(A._last_eval.items()) if k in _shown}
        return jsonify({'ok': True, 'evaluations': _ev_only, 'forced': False,
                        'note': 'a forced run fires every tenant\'s rules — global admin only'})
    if (request.args.get('reset_cooldown', '').lower() in ('1', 'true', 'yes')):
        A._alert_last_sent.clear()
    try:
        A.check_and_send_alerts()
        # sec (audit): _last_eval is the global map (every tenant's rule ids + last metric value)
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.utils.rbac import get_user_clusters
        _allowed = get_user_clusters(build_authz_user(request.session.get('user', ''), request.session))
        _ev = A._last_eval
        if _allowed is not None:
            # _record_eval snapshots ts/alert_id/reason/triggered/current_value — no cluster —
            # so resolve each rule's cluster from the config rather than from the snapshot.
            _rule_cluster = {a.get('id'): a.get('cluster_id')
                             for a in (A.load_alerts_config().get('alerts') or [])}
            _ev = {k: v for k, v in _ev.items() if _rule_cluster.get(k) in _allowed}
        _delivery = _sees_delivery()
        _ev = {k: _evaluation_for(v, _delivery) for k, v in list(_ev.items())}
        return jsonify({'ok': True, 'evaluations': _ev})
    except Exception as e:
        return jsonify({'ok': False, 'error': safe_error(e)}), 500


# =====================================================
