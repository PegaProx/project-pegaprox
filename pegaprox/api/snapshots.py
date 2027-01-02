# -*- coding: utf-8 -*-
"""
Snapshot Scheduling — NS May 2026.

Lightweight scheduler that fires `mgr.create_snapshot()` on a repeating
schedule against a list of VMIDs or a tag, with retention pruning. This
sits BETWEEN the existing one-shot snapshot endpoint (`/api/clusters/<id>
/vms/.../snapshots POST`) and the heavyweight PBS backup system — perfect
for "give me the last 24h of hourly snapshots on my prod DB without
copying GBs to PBS every hour."

Schedules:
  - hourly:  every full hour
  - daily:   once per day at schedule_at (HH:MM)
  - weekly:  once per Sunday at schedule_at
  - monthly: once per month on schedule_day at schedule_at   (#586)
  - once:    a single run at run_once_at (ISO datetime), then never again   (#586)
  - cron:    a 5-field cron expression in schedule_cron       (#586)

Mode:
  - prune_only: skip creating snapshots, only run retention pruning   (#586)

Targets:
  - vm:  comma-separated list of VMIDs
  - tag: VMs whose Proxmox tag matches target_value (substring match)

Retention:
  - retention_count > 0: keep only the last N snapshots created BY THIS POLICY
                         (named pegaprox-<policy-id>-<ts>)
  - retention_days > 0:  also prune snapshots older than N days
"""
import json
import time
import uuid
import logging
import calendar
import threading
from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request

from pegaprox.globals import cluster_managers
from pegaprox.utils.auth import require_auth, build_authz_user
from pegaprox.api.helpers import check_cluster_access, xapi_permission_missing
from pegaprox.core.db import get_db
from pegaprox.core import ha
from pegaprox.utils.audit import log_audit
from pegaprox.utils.rbac import user_can_access_vm
from pegaprox.models.permissions import ROLE_ADMIN

bp = Blueprint('snapshot_schedule', __name__)


# ──────────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────────

def _current_user():
    try:
        u = request.session.get('user') if hasattr(request, 'session') else ''
        if isinstance(u, dict): return u.get('username', '') or ''
        return u or ''
    except Exception:
        return ''


def _current_token_role():
    """The role of the API token behind this request, '' for a signed-in session. NS Oct 2026 -
    kept with the policy, so a scheduled run is judged as that token and not as its owner (#1073)"""
    try:
        s = request.session
        return str(s.get('role') or '') if s.get('api_token') else ''
    except Exception:
        return ''


def _current_token_id():
    """The id of the API token behind this request, None for a signed-in session and for a
    token relayed from another site. NS Jan 2027 - kept beside the token's role, so a later
    run can tell whether the token still stands (created_token, as schedules keep it)"""
    try:
        s = request.session
        return s.get('token_id') if s.get('api_token') else None
    except Exception:
        return None


def _audit_policy(action, policy, what='', user=None):
    """One audit entry about a policy, under the account of the request; a run has no request
    and hands its account in as user. Never raises into the route.

    NS Jan 2027 - creating, editing, deleting and 'run now' left no entry and a run signed
    itself 'system', so whoever held vm.snapshot on the guests could cut a policy's retention,
    run it and put the value back, and the log named nobody for the snapshots it pruned. The
    id is in the text: the snapshots are named after it, the name can change."""
    try:
        mgr = cluster_managers.get(policy['cluster_id'])
        log_audit(user or _current_user() or 'system', action,
                  f"policy '{policy['name']}' ({policy['id']}, {policy['target_type']} "
                  f"{policy['target_value']})" + (f": {what}" if what else ''),
                  cluster=mgr.config.name if hasattr(mgr, 'config') else policy['cluster_id'],
                  cluster_id=policy['cluster_id'])
    except Exception:
        logging.exception('audit entry of a snapshot policy failed')


def _row_to_policy(r):
    return {
        'id': r['id'],
        'cluster_id': r['cluster_id'],
        'name': r['name'],
        'target_type': r['target_type'],
        'target_value': r['target_value'],
        'schedule': r['schedule'],
        'schedule_at': r['schedule_at'] or '03:00',
        'schedule_cron': (r['schedule_cron'] or '') if 'schedule_cron' in r.keys() else '',
        'schedule_day': (r['schedule_day'] or 1) if 'schedule_day' in r.keys() else 1,
        'run_once_at': (r['run_once_at'] or '') if 'run_once_at' in r.keys() else '',
        'prune_only': bool(r['prune_only']) if 'prune_only' in r.keys() else False,
        'retention_count': r['retention_count'] or 0,
        'retention_days': r['retention_days'] or 0,
        'include_ram': bool(r['include_ram']),
        'enabled': bool(r['enabled']),
        'last_run_at': r['last_run_at'],
        'last_run_status': r['last_run_status'] or '',
        'notes': r['notes'] or '',
        'created_by': r['created_by'] or '',
        'created_role': (r['created_role'] or '') if 'created_role' in r.keys() else '',
        'created_at': r['created_at'],
    }


def _keep_value(body, key, default):
    """retention_count or retention_days of a create or edit body, as a whole number >= 0.

    Left out, null or '' gives `default` (7 or 0 on create, None on edit, where the stored
    value then stays). A negative number is 0, which _prune reads as "no rule" anyway.
    Text, a fraction, true/false or a list raise ValueError, which both routes answer
    with a 400; a bare int() there ended in a 500.
    """
    v = body.get(key)
    if v is None or v == '':
        return default
    if isinstance(v, bool) or (isinstance(v, float) and not v.is_integer()):
        raise ValueError(f'{key} must be a whole number')
    try:
        return max(0, int(v))
    except (TypeError, ValueError, OverflowError):
        raise ValueError(f'{key} must be a whole number') from None


class TargetResolutionFailed(Exception):
    """The cluster could not say what this policy points at.

    MK Sep 2026 - this used to be an empty target list, and both the create and the
    update handler authorize a policy by walking its resolved targets: no targets
    means nothing to deny, so a failed inventory fetch let a policy be pointed at VMs
    the caller cannot touch without a single check running. The offline branch of the
    update handler already fails closed for a scoped caller; this makes the
    manager-is-here-but-did-not-answer case behave the same way.
    """


def _resolve_targets(mgr, policy, strict=True):
    """Return list of (node, vmid, vm_type) tuples that match the policy.

    Raises TargetResolutionFailed when the inventory could not be read - an empty
    list means "nothing matches", never "I could not look". Only a confined caller is
    walked over the targets to be denied, so the routes pass strict=False for any other
    and an admin can still disable or delete a policy while the cluster is out of reach.
    NS Nov 2026
    """
    targets = []
    try:
        resources = mgr.get_vm_resources()
    except Exception as e:
        logging.warning(f"[snap-sched] get_vm_resources failed: {e}")
        raise TargetResolutionFailed(str(e)) from e
    # JB Nov 2026 - a read that timed out comes back as an empty list that says so, and `or []` threw that away
    if getattr(resources, 'unavailable', False):
        if strict:
            raise TargetResolutionFailed(getattr(resources, 'text', '') or 'the guest list could not be read')
        resources = []
    resources = resources or []

    if policy['target_type'] == 'vm':
        wanted = {x.strip() for x in (policy['target_value'] or '').split(',') if x.strip()}
        for r in resources:
            vid = str(r.get('vmid', ''))
            t = r.get('type')
            n = r.get('node')
            if t in ('qemu', 'lxc') and vid in wanted and n:
                targets.append((n, int(vid), t))
    elif policy['target_type'] == 'tag':
        wanted_tag = (policy['target_value'] or '').strip().lower()
        if not wanted_tag:
            return targets
        for r in resources:
            tags_str = (r.get('tags') or '').lower()
            tag_set = {t.strip() for t in tags_str.split(';') if t.strip()}
            if r.get('type') in ('qemu', 'lxc') and wanted_tag in tag_set and r.get('node'):
                targets.append((r['node'], int(r['vmid']), r['type']))
    return targets


# NS #586 — small self-contained cron matcher so we don't pull in croniter.
# 5 fields: "min hour dom month dow". Supports *, lists (a,b), ranges (a-b),
# and steps (*/n, a-b/n). dow: 0 or 7 = Sunday.
def _cron_field(field, value, lo, hi):
    field = field.strip()
    if field == '*':
        return True
    for part in field.split(','):
        part = part.strip()
        if not part:
            continue
        step = 1
        rng = part
        if '/' in part:
            rng, _, st = part.partition('/')
            try:
                step = int(st)
            except ValueError:
                continue
            if step <= 0:
                continue
        if rng == '*':
            start, end = lo, hi
        elif '-' in rng:
            a, _, b = rng.partition('-')
            try:
                start, end = int(a), int(b)
            except ValueError:
                continue
        else:
            try:
                start = end = int(rng)
            except ValueError:
                continue
        if start > end:
            continue
        if value < start or value > end:
            continue
        if (value - start) % step == 0:
            return True
    return False


def _cron_match(expr, dt):
    """True if dt matches the 5-field cron expr. A malformed expr never fires."""
    if not expr:
        return False
    parts = expr.split()
    if len(parts) != 5:
        return False
    mn, hr, dom, mon, dow = parts
    cron_dow = (dt.weekday() + 1) % 7  # python Mon=0..Sun=6 -> cron Sun=0..Sat=6
    if not _cron_field(mn, dt.minute, 0, 59):
        return False
    if not _cron_field(hr, dt.hour, 0, 23):
        return False
    if not _cron_field(mon, dt.month, 1, 12):
        return False
    dom_restricted = dom.strip() != '*'
    dow_restricted = dow.strip() != '*'
    dom_ok = _cron_field(dom, dt.day, 1, 31)
    dow_ok = _cron_field(dow, cron_dow, 0, 7) or (cron_dow == 0 and _cron_field(dow, 7, 0, 7))
    # standard cron rule: if both DOM and DOW are restricted, match either
    if dom_restricted and dow_restricted:
        return dom_ok or dow_ok
    if dom_restricted:
        return dom_ok
    if dow_restricted:
        return dow_ok
    return True


def _valid_cron(expr):
    """Structural check for a 5-field cron expr (charset only — _cron_match does
    the real evaluation, and a non-matching/garbage expr simply never fires)."""
    parts = (expr or '').split()
    if len(parts) != 5:
        return False
    allowed = set('0123456789*,/-')
    return all(p and set(p) <= allowed for p in parts)


def _is_due(policy, now=None):
    """Check whether the policy should fire right now. Idempotent: also reads
    last_run_at to avoid double-fires when the scheduler wakes during the
    same minute."""
    # the group's zone when this instance is in one, so a failover does not shift a
    # schedule; datetime.now() on an instance of its own (#625)
    now = now or ha.schedule_now()
    last_run = policy['last_run_at']
    last_dt = None
    if last_run:
        try:
            last_dt = datetime.fromisoformat(last_run)
        except Exception:
            last_dt = None

    sch = (policy['schedule'] or 'daily').lower()
    if sch == 'hourly':
        # fire at the top of each hour
        if now.minute > 5: return False  # only within first 5 min of the hour
        if last_dt and (now - last_dt).total_seconds() < 3000: return False  # 50 min guard
        return True

    # #586 — cron + once don't use schedule_at, so handle them before that gate
    if sch == 'cron':
        if not _cron_match(policy.get('schedule_cron') or '', now): return False
        # loop ticks ~every 60s — guard a double-fire inside the same minute
        if last_dt and (now - last_dt).total_seconds() < 55: return False
        return True
    if sch == 'once':
        once_at = (policy.get('run_once_at') or '').strip()
        if not once_at: return False
        if last_dt is not None: return False  # already fired once → never again
        try:
            once_dt = datetime.fromisoformat(once_at)
        except Exception:
            return False
        return now >= once_dt

    # daily / weekly / monthly use schedule_at HH:MM
    schedule_at = (policy['schedule_at'] or '03:00').strip()
    try:
        hh, mm = [int(x) for x in schedule_at.split(':', 1)]
    except Exception:
        hh, mm = 3, 0
    if not (now.hour == hh and 0 <= now.minute - mm < 5):
        return False
    if sch == 'daily':
        if last_dt and (now - last_dt).total_seconds() < 23 * 3600: return False
        return True
    if sch == 'weekly':
        # fire on Sunday (weekday == 6)
        if now.weekday() != 6: return False
        if last_dt and (now - last_dt).total_seconds() < 6 * 24 * 3600: return False
        return True
    if sch == 'monthly':
        # #586 — once per month on schedule_day (hour/minute already gated above).
        # clamp to the month's length so day=31 still fires on Feb 28/29, Apr 30, etc.
        # (otherwise "run on the 31st" silently skips ~5 months a year).
        try:
            day = int(policy.get('schedule_day') or 1)
        except Exception:
            day = 1
        day = max(1, min(31, day))
        dim = calendar.monthrange(now.year, now.month)[1]
        if now.day != min(day, dim): return False
        if last_dt and (now - last_dt).total_seconds() < 27 * 24 * 3600: return False
        return True
    return False


def _run_kind(policy):
    """What says whether `policy` has runs, as _is_due takes it: its kind, and the expression
    of a cron policy. The hour, the day of the month and the moment of a one-time policy
    only move a run."""
    kind = str(policy.get('schedule') or 'daily').lower()
    return kind, str(policy.get('schedule_cron') or '') if kind == 'cron' else ''


def _snap_name(policy_id):
    """Deterministic prefix so retention can find policy-owned snapshots."""
    ts = datetime.now().strftime('%Y%m%d-%H%M%S')
    safe = (policy_id or 'pol')[:12]
    return f"pegaprox-{safe}-{ts}"


# MK Nov 2026 (#1347) - PVE answers a snapshot DELETE with a task and takes the guest's lock
# only inside it, so a delete sent while the one before still runs is accepted and then fails
# in its task ('VM is locked (snapshot-delete)'). Every delete here waits for its task before
# the next one of the same guest goes out.
SNAP_DELETE_WAIT = 600        # seconds one delete task may take before we stop waiting for it
SNAP_DELETE_POLL = 0.25       # its second status read after this, then twice as long up to 2s
# MK Nov 2026 - the bulk delete answers within its request. 90s stays below the 100s of
# Cloudflare and the 300s Firefox wait for an answer; what was not started by then is said per
# snapshot and can be sent again. Sixteen guests at a time, with the first status reads a
# quarter second apart, take the 200 rows of the overview (one snapshot each, tasks of about
# a second) in some 25s
BULK_DELETE_SECONDS = 90      # a bulk delete request in all
BULK_DELETE_GUESTS = 16       # guests whose snapshots are deleted at the same time
_TASK_READ_BACKOFF = 5        # what PegaProxManager._wait_for_task sleeps after a status read failed


def _read_seconds(mgr):
    """How long one task status read of `mgr` may take (its api_timeout)."""
    return float(getattr(mgr, 'api_timeout', 10) or 10)


def _delete_done(mgr, node, res, deadline=None):
    """('gone'|'failed'|'busy'|'unread'|'unanswered', why) of one snapshot delete, `res` being the
    manager's answer to it. Only a task that ended OK is gone; a failed one says what PVE said.
    'busy': the task still runs when we stop waiting, the guest keeps its lock and the next
    delete of it would only fail. 'unread': PVE started its task and that could not be read, so
    whether the snapshot went is not known. 'unanswered': no answer from Proxmox in time, the
    DELETE may or may not have gone out (the manager cannot tell a late answer from a TLS
    handshake that hung before it was sent), so it may or may not have started. A delete
    without a task (XCP-ng deletes within the call) is gone once it was accepted. With `deadline` (a time.monotonic()
    value) the answer is there by then, also when status reads are slow."""
    if not isinstance(res, dict):
        return 'failed', 'no answer'
    if not res.get('success'):
        said = ' '.join(str(res.get('error') or 'refused').split())[:200]
        if res.get('unanswered'):
            return 'unanswered', f'its delete was sent, no answer from Proxmox: it may or may not have started ({said})'
        return 'failed', said
    upid = res.get('task')
    if not upid or not hasattr(mgr, '_wait_for_task'):
        return 'gone', ''
    t0, wait, one_read = time.monotonic(), SNAP_DELETE_WAIT, 0
    if deadline is not None:
        # MK Nov 2026 - _wait_for_task can overrun its timeout by one status read plus its
        # back-off after a read that failed, slow reads being the case where that happens. The
        # wait ends early enough for that, and the one read below is only made if it fits too
        one_read = _read_seconds(mgr)
        wait = min(wait, deadline - t0 - one_read - _TASK_READ_BACKOFF)
    if wait > 0 and mgr._wait_for_task(node, upid, timeout=wait, first_poll=SNAP_DELETE_POLL):
        return 'gone', ''
    if deadline is not None and deadline - time.monotonic() < one_read:
        return 'unread', f'its delete task was started, its status was not read before the request had to answer ({upid})'
    try:
        st = mgr.get_task_status(node, upid) if hasattr(mgr, 'get_task_status') else None
    except Exception:
        st = None
    if not isinstance(st, dict):
        return 'unread', f'its delete task was started, its status could not be read ({upid})'
    if st.get('status') == 'running':
        return 'busy', f'its delete task still runs in Proxmox after {int(time.monotonic() - t0)}s ({upid})'
    said = ' '.join(str(st.get('exitstatus') or '').split())[:200]
    if said == 'OK' or said.startswith('WARNINGS'):
        # the status could not be read while we waited, the task did end well
        return 'gone', ''
    return 'failed', said or f'the delete task did not end OK ({upid})'


def delete_per_guest(guests, user=''):
    """The deletes of a bulk request. `guests` holds one list of jobs per guest, a job being
    {mgr, cluster_id, node, vmid, vm_type, name}. The snapshots of a guest go one after the
    other, each once the task of the one before ended; up to BULK_DELETE_GUESTS guests at a
    time. Everything is answered within BULK_DELETE_SECONDS, and nothing new starts once there
    is no time left in them to wait for its task. A cluster whose deletes have no task (XCP-ng)
    takes its guests one after the other. Each job comes back with 'state' (gone, failed, busy,
    unread, unanswered, skipped, error), 'why' and its 'task', in the order the jobs were handed
    in. busy and unread were started in Proxmox and not seen to end; unanswered got no answer
    from Proxmox, it may or may not have gone out and started. After any of the three the
    guest's next snapshots are not sent. `user` is named as the one who started each task."""
    from pegaprox.api.helpers import register_task_user
    from pegaprox.utils.concurrent import run_per_node
    until = time.monotonic() + BULK_DELETE_SECONDS

    def one_guest(jobs):
        for n, job in enumerate(jobs):
            left = until - time.monotonic()
            # MK Nov 2026 - the wait for a task keeps a status read and the back-off after it free
            # before the deadline (_delete_done); with no more than that left it would not wait at all
            if hasattr(job['mgr'], '_wait_for_task'):
                left -= _read_seconds(job['mgr']) + _TASK_READ_BACKOFF
            if left <= 0:
                job.update(state='skipped', why=f'not started, the request ran out of its {BULK_DELETE_SECONDS}s')
                continue
            # MK Nov 2026 - a delete still on its way when the request answers may or may not have
            # reached Proxmox: sent and unanswered until its answer says otherwise
            job.update(state='unanswered', task=None,
                       why='its delete was on its way, no answer from Proxmox before the request ended: it may or may not have started')
            try:
                res = job['mgr'].delete_snapshot(job['node'], job['vmid'], job['vm_type'], job['name'])
            except Exception as e:
                job['state'], job['why'] = 'error', str(e)
                continue
            try:
                job['task'] = res.get('task') if isinstance(res, dict) else None
                if job['task']:
                    # MK Nov 2026 - Proxmox answered with its task: started, till its end is read
                    job.update(state='unread', why=f"its delete task was started, its status was "
                                                   f"not read before the request ended ({job['task']})")
                if user and job['task']:
                    # out of the request's context here, the manager cannot name the user itself
                    register_task_user(job['task'], user, job.get('cluster_id'))
                job['state'], job['why'] = _delete_done(job['mgr'], job['node'], res, deadline=until)
            except Exception as e:
                # Proxmox took the delete, what became of it is not known here
                job['state'], job['why'] = 'unread', f'its result could not be read: {e}'
            if job['state'] in ('busy', 'unread', 'unanswered'):
                # MK Nov 2026 - the guest's lock is held, or may be, by that task: the next delete
                # of the guest would go into it
                still = 'still runs' if job['state'] == 'busy' else 'may still run'
                for later in jobs[n + 1:]:
                    later.update(state='skipped', why=f"not started, the delete of {job['name']} {still}")
                break

    # MK Nov 2026 - a PVE guest gets a lane of its own. A cluster without delete tasks talks
    # over one session that takes one call at a time (XCP-ng: one XML-RPC connection, two
    # greenlets on it both fail with Request-sent / Idle), so its guests share one lane and go
    # one after the other, as every delete went before
    lanes = {}
    for i, jobs in enumerate(guests):
        if jobs:
            mgr = jobs[0]['mgr']
            lanes.setdefault(('guest', i) if hasattr(mgr, '_wait_for_task') else ('cluster', id(mgr)), []).append(jobs)
    lanes = list(lanes.values())

    def one_lane(i):
        for jobs in lanes[i]:
            one_guest(jobs)

    # a pool of its own: a wait for a task holds none of the shared slots. carry() here and not
    # only in run_per_node: that one carries while the HA lease is in force, and a refusal of the
    # federation's exit is to be noted for this request also when it is not (409 FED_NO_LEASE)
    run_per_node({i: ha.carry(one_lane) for i in range(len(lanes))}, max_concurrent=BULK_DELETE_GUESTS,
                 timeout=BULK_DELETE_SECONDS + 60)
    # copies: a lane still waiting for Proxmox after the timeout goes on writing into its jobs
    out = [dict(job) for jobs in guests for job in jobs]
    for job in out:
        if 'state' not in job:
            job.update(state='skipped', why='not started before the request ended', task=None)
    return out


def _prune(mgr, node, vmid, vm_type, policy, errors=None):
    """Delete snapshots owned by this policy beyond retention. Owned =
    name starts with `pegaprox-<policy_id_prefix>-`. The count of those that went;
    `errors`, a list, gets a line for each that did not."""
    pruned = 0
    # JB Nov 2026 - both off is no rule at all, not a rule that nothing stays: the edit form can save it, and
    # the next run then took every snapshot of this policy, the one it had just made too
    if policy['retention_count'] <= 0 and policy['retention_days'] <= 0:
        return pruned
    prefix = f"pegaprox-{policy['id'][:12]}-"
    try:
        snaps = mgr.list_snapshots(node, vmid, vm_type) if hasattr(mgr, 'list_snapshots') else []
    except Exception:
        snaps = []
    if not snaps:
        # fallback: list via direct API
        try:
            url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot"
            resp = mgr._api_get(url)
            if resp and resp.status_code == 200:
                snaps = resp.json().get('data') or []
        except Exception:
            snaps = []

    owned = []
    for s in snaps:
        name = s.get('name') or ''
        if not name.startswith(prefix): continue
        snap_t = s.get('snaptime', 0)
        owned.append((snap_t, name))
    owned.sort(reverse=True)  # newest first

    keep_set = set()
    if policy['retention_count'] > 0:
        for _, name in owned[:policy['retention_count']]:
            keep_set.add(name)
    cutoff = 0
    if policy['retention_days'] > 0:
        cutoff = (datetime.now() - timedelta(days=policy['retention_days'])).timestamp()
    doomed = [name for snap_t, name in owned if name not in keep_set and not (cutoff and snap_t >= cutoff)]

    for i, name in enumerate(doomed):
        # delete this snapshot: not from a leader that lost its lease (#625)
        if not ha.confirm_step(f'pruning {name} of {vmid}'):
            break
        try:
            if hasattr(mgr, 'delete_snapshot'):
                res = mgr.delete_snapshot(node, vmid, vm_type, name)
            else:
                url = f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{vm_type}/{vmid}/snapshot/{name}"
                resp = mgr._api_delete(url)
                res = {'success': resp.status_code == 200, 'error': f'HTTP {resp.status_code}'}
                if res['success']:
                    res['task'] = (resp.json() or {}).get('data')
            state, why = _delete_done(mgr, node, res)
        except Exception as e:
            state, why = 'failed', str(e)
        if state == 'gone':
            pruned += 1
            continue
        logging.warning(f"[snap-sched] prune delete failed for {name}: {why}")
        if errors is not None:
            errors.append(f'{name}: {why}')
        if state in ('busy', 'unread', 'unanswered'):
            # the guest keeps its lock while that task runs (or may: its task could not be read, or
            # PVE did not answer the DELETE and may or may not have started it), the next delete
            # would only fail
            still = 'still runs' if state == 'busy' else 'may still run'
            if errors is not None:
                errors.extend(f'{later}: not started, the delete of {name} {still}' for later in doomed[i + 1:])
            break
    return pruned


def _execute_policy(policy_id, force=False, started_by=''):
    """Run one policy. Persists a row in snapshot_runs. force=True runs even a
    disabled policy (used by the manual 'run now' button, #586). started_by is the
    account that pressed 'run now', '' for the scheduler: the run is audited under it."""
    db = get_db()
    c = db.conn.cursor()
    c.execute('SELECT * FROM snapshot_policies WHERE id = ?', (policy_id,))
    row = c.fetchone()
    if not row:
        return
    policy = _row_to_policy(row)
    if not policy['enabled'] and not force:
        return

    # #586 — a 'once' policy must fire exactly once. Stamp last_run_at up front so
    # an early exit below (e.g. the cluster manager being temporarily gone) can't
    # leave it un-stamped and have the 60s scheduler re-dispatch it every tick.
    # The final UPDATE just refreshes last_run_at with the real finish time/status.
    if policy['schedule'] == 'once':
        try:
            c.execute("UPDATE snapshot_policies SET last_run_at=? WHERE id=?",
                      (ha.schedule_now().isoformat(), policy_id))
            db.conn.commit()
        except Exception:
            pass

    started_at = datetime.now().isoformat()
    c.execute(
        '''INSERT INTO snapshot_runs (policy_id, started_at, status)
           VALUES (?, ?, 'running')''',
        (policy_id, started_at)
    )
    run_id = c.lastrowid
    db.conn.commit()

    log_lines = []
    created = 0
    failed = 0
    pruned_total = 0
    skipped_authz = 0

    # NS Jan 2027 - a run that ends before it reached a guest records none ('[]', see
    # list_runs), so its author still reads it; NULL is a row of an older version
    mgr = cluster_managers.get(policy['cluster_id'])
    if not mgr:
        log_lines.append('cluster manager not found')
        c.execute('''UPDATE snapshot_runs SET status='failed', finished_at=?, log=?, summary=?,
                     targets='[]' WHERE id=?''',
                  (datetime.now().isoformat(), '\n'.join(log_lines), 'no manager', run_id))
        db.conn.commit()
        return

    try:
        targets = _resolve_targets(mgr, policy)
    except TargetResolutionFailed as e:
        # do not snapshot a guessed target set
        log_lines.append(f'could not resolve targets: {e}')
        c.execute('''UPDATE snapshot_runs SET status='failed', finished_at=?, log=?, summary=?,
                     targets='[]' WHERE id=?''',
                  (datetime.now().isoformat(), '\n'.join(log_lines),
                   'target resolution failed', run_id))
        c.execute("UPDATE snapshot_policies SET last_run_status='failed' WHERE id=?", (policy_id,))
        db.conn.commit()
        return

    # MK Jun 2026 (sec-review): a tag/all-VMs policy must only snapshot VMs its creator
    # can actually touch — otherwise a vm.snapshot holder could tag-target VMs they can't
    # see. Resolve the creator once; legacy policies with no recorded creator keep running
    # unfiltered (don't break existing automation), we just can't scope them.
    policy_creator = None
    creator_name = policy.get('created_by', '')
    if creator_name:
        from pegaprox.utils.auth import resolve_authz_user, api_token_alive, apply_token_role
        refused = None
        try:
            _token_id = row['created_token'] if 'created_token' in row.keys() else None
            if _token_id is not None and api_token_alive(_token_id) is not True:
                # NS Jan 2027 - written through an API token, the policy is that token's and
                # ends with it: revoked, expired, gone, or a token table that cannot be read.
                # Only the role was kept, and a policy left behind by a token went on after it
                refused = ('policy token revoked or expired',
                           f"the API token of '{creator_name}' that wrote this policy is revoked or "
                           f"expired - refusing to run it in that token's name")
            else:
                # NS Jan 2027 - as require_auth asks: an account an admin disabled, or a
                # federation mirror while the federation is off (resolve_authz_user), acts for
                # nobody. The row alone was asked for, and a disabled account's policy ran on
                policy_creator = resolve_authz_user({'user': creator_name})
                if not policy_creator or not policy_creator.get('enabled', True):
                    policy_creator = None
                    # MK Sep 2026 - this said "per-VM authz not applied" and then ran the
                    # policy over every resolved target. An off-boarded account's policy
                    # therefore kept snapshotting VMs its creator was never allowed to
                    # touch. require_auth() already fails closed on a deleted account; a
                    # policy acting in that account's name has to do the same.
                    refused = ('policy creator no longer exists or is disabled',
                               f"creator '{creator_name}' no longer exists or is disabled - refusing "
                               f"to run this policy unscoped")
                else:
                    _token_role = row['created_role'] if 'created_role' in row.keys() else ''
                    if _token_role:
                        # NS Oct 2026 - written through an API token: the run is that token (#1073)
                        policy_creator = apply_token_role(policy_creator, _token_role)
        except Exception as e:
            policy_creator = None
            refused = ('creator lookup failed', f"could not load the creator to scope this run: {e}")
        if refused:
            log_lines.append(refused[1])
            c.execute('''UPDATE snapshot_runs SET status='failed', finished_at=?, log=?,
                         summary=?, targets='[]' WHERE id=?''',
                      (datetime.now().isoformat(), '\n'.join(log_lines), refused[0], run_id))
            # and the policy says so, not the status of its last run that went through
            c.execute("UPDATE snapshot_policies SET last_run_status='failed' WHERE id=?", (policy_id,))
            db.conn.commit()
            return
    else:
        log_lines.append('policy has no recorded creator — per-VM authz not applied (legacy policy)')

    # NS Jan 2027 - a confined author's run has none of the guests they can neither snapshot
    # nor see: it does not count them, name them as skipped or keep them with the row
    targets = _in_authors_view(policy_creator, policy['cluster_id'], targets)
    log_lines.insert(0, f"resolved {len(targets)} target VMs")
    left_out, _why = _guests_left_out(c, policy, policy_creator, run_id, targets)
    if left_out:
        log_lines.insert(1, f"{left_out} {_why}")
    # the guests of this run, skipped ones too, stay with its row: the log below names them,
    # and the policy may match other guests by the time someone reads it (list_runs)
    c.execute('UPDATE snapshot_runs SET targets=? WHERE id=?',
              (json.dumps([[t, v] for _n, v, t in targets]), run_id))
    db.conn.commit()

    prune_only = bool(policy.get('prune_only'))
    if prune_only:
        log_lines.append('prune-only policy — not creating new snapshots, retention sweep only')
    _xapi_missing = policy_creator and xapi_permission_missing(policy['cluster_id'], policy_creator,
                                                                'vm.snapshot')
    for node, vmid, vm_type in targets:
        if _xapi_missing:
            skipped_authz += 1
            log_lines.append(f"  ⊘ {vm_type}/{vmid}@{node}: skipped (creator lacks {_xapi_missing})")
            continue
        if policy_creator and not user_can_access_vm(policy_creator, policy['cluster_id'], vmid, 'vm.snapshot', vm_type):
            skipped_authz += 1
            log_lines.append(f"  ⊘ {vm_type}/{vmid}@{node}: skipped (creator lacks vm.snapshot)")
            continue
        # #586 — prune-only: skip create, just sweep this policy's old snapshots
        if prune_only:
            not_pruned = []
            try:
                pruned = _prune(mgr, node, vmid, vm_type, policy, not_pruned)
                if pruned:
                    pruned_total += pruned
                    log_lines.append(f"  ⌫ {vm_type}/{vmid}@{node}: pruned {pruned} old snapshot(s)")
            except Exception as e:
                log_lines.append(f"  ✗ {vm_type}/{vmid}@{node}: prune err: {e}")
            log_lines += [f"  ⚠ {vm_type}/{vmid}@{node}: not pruned {why}" for why in not_pruned]
            continue
        snap = _snap_name(policy['id'])
        create_ok = False
        if not ha.confirm_step(f"snapshot policy {policy['name']} on {vmid}"):
            log_lines.append(f"  ✗ {vm_type}/{vmid}@{node}: not taken - this instance does not hold the lease")
            break
        try:
            res = mgr.create_snapshot(node, vmid, vm_type, snap, f"PegaProx policy {policy['name']}", policy['include_ram'])
            if res.get('success'):
                # MK May 2026 (#436 aalandez): create_snapshot returns success as soon
                # as PVE accepts the request and the task starts — NOT when it
                # completes. While the create task runs, PVE holds the VM at
                # `lock = snapshot`. If we issued the retention-delete immediately,
                # it would hit "VM is locked (snapshot)" and fail. Block on the
                # task UPID first so the lock has been released before _prune runs.
                task_upid = res.get('task')
                if task_upid and hasattr(mgr, '_wait_for_task'):
                    try:
                        finished_ok = mgr._wait_for_task(node, task_upid, timeout=600)
                        if not finished_ok:
                            log_lines.append(
                                f"    ⚠ create task for {snap} did not finish OK — "
                                f"prune may still race the lock; check task log"
                            )
                    except Exception as wait_err:
                        log_lines.append(f"    wait-for-create-task failed (non-fatal): {wait_err}")
                created += 1
                create_ok = True
                log_lines.append(f"  ✓ {vm_type}/{vmid}@{node} → {snap}")
            else:
                failed += 1
                log_lines.append(f"  ✗ {vm_type}/{vmid}@{node}: {res.get('error', 'unknown')}")
        except Exception as e:
            failed += 1
            log_lines.append(f"  ✗ {vm_type}/{vmid}@{node}: exception: {e}")
            continue
        # Only attempt prune when create actually succeeded — otherwise we
        # might silently prune the wrong policy's snapshots if the VM is
        # already locked from something else.
        if not create_ok:
            continue
        not_pruned = []
        try:
            pruned = _prune(mgr, node, vmid, vm_type, policy, not_pruned)
            if pruned:
                pruned_total += pruned
                log_lines.append(f"    pruned {pruned} old snapshot(s)")
        except Exception as e:
            log_lines.append(f"    prune err: {e}")
        log_lines += [f"    ⚠ not pruned {why}" for why in not_pruned]

    finished_at = datetime.now().isoformat()
    status = 'completed' if failed == 0 else ('partial' if created > 0 else 'failed')
    summary = f"{created} created · {failed} failed · {pruned_total} pruned · {skipped_authz} authz-skipped · {len(targets)} targets"
    if left_out:
        summary += f" · {left_out} not reached"

    c.execute('''UPDATE snapshot_runs SET status=?, finished_at=?, log=?, summary=?,
                 snapshots_created=?, snapshots_failed=?, snapshots_pruned=?
                 WHERE id=?''',
              (status, finished_at, '\n'.join(log_lines), summary,
               created, failed, pruned_total, run_id))
    # last_run_at is what _is_due counts from, on the same clock as its `now`
    c.execute('''UPDATE snapshot_policies SET last_run_at=?, last_run_status=? WHERE id=?''',
              (ha.schedule_now().isoformat() if ha.group_timezone() else finished_at,
               status, policy['id']))
    db.conn.commit()

    # a run started by hand under who started it, one of the scheduler as 'system'
    _audit_policy('snapshot.policy_run', policy, summary, user=started_by or 'system')


# ──────────────────────────────────────────────────────────────────────────
# Background scheduler
# ──────────────────────────────────────────────────────────────────────────

_scheduler_running = False
_scheduler_lock = threading.Lock()


# policy id -> the stamp of a skip that could not be stored yet
_skips_owed = {}


def _skipped_while_paused(db, policy):
    """MK Dec 2026 - a policy that comes due while its cluster is paused is skipped, with a
    log line, and not kept for later: the slot is stamped as its run, so neither its window
    nor a 'once' policy fires it again after the resume. True when it was skipped."""
    mgr = cluster_managers.get(policy.get('cluster_id'))
    if getattr(getattr(mgr, 'config', None), 'paused', False) is not True:
        return False
    logging.info(f"[snap-sched] policy {policy['id']} skipped: cluster {policy.get('cluster_id')} is paused")
    _stamp_skip(db, policy['id'], ha.schedule_now().isoformat())
    return True


def _stamp_skip(db, policy_id, at):
    """Store a skipped slot as the last run, said 'skipped' and not as the run before it. One
    that cannot be stored is owed: the scheduler stores it before the policy may run again,
    or a resume within the window (or of a 'once' policy) ran the slot after all."""
    try:
        db.conn.cursor().execute("UPDATE snapshot_policies SET last_run_at=?, last_run_status='skipped' "
                                 "WHERE id=?", (at, policy_id))
        db.conn.commit()
    except Exception as e:
        _skips_owed[policy_id] = at
        logging.warning(f"[snap-sched] could not stamp the skipped run of policy {policy_id}: {e}")
        return False
    _skips_owed.pop(policy_id, None)
    return True


# NS Jan 2027 - cluster id -> True while a pass over its due policies runs. The policies of
# every cluster ran one after another in this one loop, so a cluster that did not answer (an
# XCP-ng pool master that read a VM.snapshot and kept silent, or sent a byte now and then)
# held every other tenant's scheduled snapshots as long. Each cluster's pass runs in a
# thread of its own now, and a cluster whose pass is still out gets no second one.
_policy_passes = {}


def _run_policies(cluster_id, policy_ids):
    """One pass over the due policies of one cluster, in their order."""
    try:
        for pid in policy_ids:
            # the instance may have become a standby meanwhile
            if not ha.is_active():
                return
            try:
                # and the cluster may have been paused while an earlier policy of this pass
                # ran: the pause is looked at right before each run, as the serial loop did
                if _skipped_while_paused(get_db(), {'id': pid, 'cluster_id': cluster_id}):
                    continue
                _execute_policy(pid)
            except Exception as e:
                logging.warning(f"[snap-sched] policy {pid} run failed: {e}")
    finally:
        _policy_passes.pop(cluster_id, None)


def _scheduler_loop():
    while _scheduler_running:
        try:
            db = get_db()
            c = db.conn.cursor()
            c.execute("SELECT * FROM snapshot_policies WHERE enabled = 1")
            due = {}
            for row in c.fetchall():
                p = _row_to_policy(row)
                owed = _skips_owed.get(p['id'])
                if owed is not None:
                    # a skipped slot not stored yet: stored first, and nothing runs for it
                    _stamp_skip(db, p['id'], owed)
                    continue
                # a busy cluster: its policy stays due and is looked at again next tick
                if _policy_passes.get(p.get('cluster_id')):
                    continue
                # a standby takes no snapshots, the policies run on the active instance
                if _is_due(p) and ha.is_active():
                    if _skipped_while_paused(db, p):
                        continue
                    due.setdefault(p.get('cluster_id'), []).append(p['id'])
            if due and ha.is_active():
                for cid, ids in due.items():
                    _policy_passes[cid] = True
                    try:
                        threading.Thread(target=_run_policies, args=(cid, ids), daemon=True,
                                         name=f'snapshot-policies-{cid}').start()
                    except Exception:
                        _policy_passes.pop(cid, None)
                        raise
        except Exception as e:
            logging.debug(f"[snap-sched] loop iter err: {e}")
        # check every 60s
        for _ in range(60):
            if not _scheduler_running:
                return
            time.sleep(1)


def start_scheduler():
    global _scheduler_running
    with _scheduler_lock:
        if _scheduler_running:
            return
        _scheduler_running = True
    t = threading.Thread(target=_scheduler_loop, daemon=True, name='snapshot-scheduler')
    t.start()
    logging.info("[snap-sched] scheduler thread started (60s tick)")


# ──────────────────────────────────────────────────────────────────────────
# Endpoints
# ──────────────────────────────────────────────────────────────────────────

@bp.route('/api/clusters/<cluster_id>/snapshot-policies', methods=['GET'])
@require_auth(perms=['vm.snapshot'])
def list_policies(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM snapshot_policies WHERE cluster_id=? ORDER BY created_at DESC', (cluster_id,))
        _pols = [_row_to_policy(r) for r in c.fetchall()]
        # sec (audit): a policy names the guests it snapshots, and every other route on this
        # object is per-target gated — the listing was not, so a scoped caller read the whole
        # cluster's policies. Same predicate the run-log route already uses.
        from pegaprox.utils.auth import build_authz_user
        from pegaprox.api.helpers import caller_is_scoped
        if caller_is_scoped(build_authz_user(request.session.get('user', ''), request.session),
                            cluster_id):
            _pols = [p for p in _pols if _policy_targets_authorized(cluster_id, p, 'vm.view')]
        return jsonify({'policies': _pols})
    except Exception:
        logging.exception('snapshot policies list failed')
        return jsonify({'error': 'internal error'}), 500


@bp.route('/api/clusters/<cluster_id>/snapshot-policies', methods=['POST'])
@require_auth(perms=['vm.snapshot'])
def create_policy(cluster_id):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    body = request.get_json(silent=True) or {}
    name = (body.get('name') or '').strip()[:80]
    target_type = body.get('target_type') or 'tag'
    target_value = (body.get('target_value') or '').strip()[:300]
    schedule = body.get('schedule') or 'daily'
    schedule_at = (body.get('schedule_at') or '03:00')[:5]
    schedule_cron = (body.get('schedule_cron') or '').strip()[:120]
    try:
        schedule_day = max(1, min(31, int(body.get('schedule_day') or 1)))
    except (TypeError, ValueError):
        schedule_day = 1
    run_once_at = (body.get('run_once_at') or '').strip()[:32]
    prune_only = bool(body.get('prune_only'))
    # 7 is the default of a field left out; a 0 that was sent means "no count rule", as on edit
    try:
        retention_count = _keep_value(body, 'retention_count', 7)
        retention_days = _keep_value(body, 'retention_days', 0)
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    include_ram = bool(body.get('include_ram'))
    enabled = bool(body.get('enabled', True))
    notes = (body.get('notes') or '')[:500]

    if not name or not target_value:
        return jsonify({'error': 'name and target_value required'}), 400
    if target_type not in ('vm', 'tag'):
        return jsonify({'error': 'target_type must be vm or tag'}), 400
    if schedule not in ('hourly', 'daily', 'weekly', 'monthly', 'once', 'cron'):
        return jsonify({'error': 'invalid schedule'}), 400
    if schedule == 'cron' and not _valid_cron(schedule_cron):
        return jsonify({'error': 'cron schedule needs a valid 5-field expression in schedule_cron'}), 400
    if schedule == 'once':
        try:
            datetime.fromisoformat(run_once_at)
        except Exception:
            return jsonify({'error': 'once schedule needs run_once_at as an ISO datetime'}), 400

    # MK: a creator can only point a policy at VMs they could snapshot by hand
    mgr = cluster_managers.get(cluster_id)
    if not mgr:
        return jsonify({'error': 'cluster manager not found'}), 404
    creator = build_authz_user(request.session.get('user', ''), request.session)
    _missing = xapi_permission_missing(cluster_id, creator, 'vm.snapshot')
    if _missing:
        return jsonify({'error': f'Permission denied: {_missing}'}), 403
    from pegaprox.api.helpers import caller_is_scoped
    try:
        denied = _new_target_denied(mgr, creator, cluster_id, target_type, target_value,
                                    caller_is_scoped(creator, cluster_id))
    except Exception as e:
        return jsonify({'error': f'failed to resolve targets: {e}'}), 400
    if denied:
        # don't echo the specific out-of-scope VM identifiers back — that would disclose the
        # existence/ids of VMs the caller has no access to (info leak). Log server-side only.
        logging.warning(f"[SNAP-POLICY] {request.session.get('user','?')} denied on {len(denied)} out-of-scope target VM(s) creating a policy on {cluster_id}")
        return jsonify({'error': "Permission denied: you lack vm.snapshot on some of this policy's target VMs"}), 403

    pid = uuid.uuid4().hex[:12]
    try:
        c = get_db().conn.cursor()
        c.execute('''INSERT INTO snapshot_policies
            (id, cluster_id, name, target_type, target_value, schedule, schedule_at,
             schedule_cron, schedule_day, run_once_at, prune_only,
             retention_count, retention_days, include_ram, enabled, notes,
             created_by, created_role, created_token, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
            (pid, cluster_id, name, target_type, target_value, schedule, schedule_at,
             schedule_cron, schedule_day, run_once_at, 1 if prune_only else 0,
             retention_count, retention_days, 1 if include_ram else 0, 1 if enabled else 0,
             notes, _current_user(), _current_token_role(), _current_token_id(),
             datetime.now().isoformat()))
        get_db().conn.commit()
        c.execute('SELECT * FROM snapshot_policies WHERE id=?', (pid,))
        created = _row_to_policy(c.fetchone())
        _audit_policy('snapshot.policy_created', created,
                      f"schedule={created['schedule']}, retention_count={created['retention_count']}, "
                      f"retention_days={created['retention_days']}, prune_only={int(created['prune_only'])}, "
                      f"enabled={int(created['enabled'])}")
        return jsonify({'policy': created})
    except Exception:
        logging.exception('create snapshot policy failed')
        return jsonify({'error': 'internal error'}), 500


@bp.route('/api/clusters/<cluster_id>/snapshot-policies/<pid>', methods=['PUT'])
@require_auth(perms=['vm.snapshot'])
def update_policy(cluster_id, pid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    body = request.get_json(silent=True) or {}

    # sec (private disclosure Sep 2026 — audit): ALWAYS re-validate the caller against the policy's
    # target VMs, not only when the body changes targeting — else a bare {"enabled":0} could edit a
    # policy whose targets are out of scope. Effective target = new value if supplied, else the stored
    # one. Resolve via the live manager when present; when the cluster is OFFLINE, authorize a direct-VM
    # target by its vmid (no round-trip) and fail closed for a scoped caller on a tag target we can't
    # expand — but NEVER 404 a non-targeting edit just because the manager is momentarily absent.
    cc = get_db().conn.cursor()
    cc.execute('SELECT * FROM snapshot_policies WHERE id=? AND cluster_id=?', (pid, cluster_id))
    row0 = cc.fetchone()
    if not row0:
        return jsonify({'error': 'not found'}), 404
    cur = _row_to_policy(row0)
    tt = body.get('target_type', cur['target_type'])
    tv = body.get('target_value', cur['target_value'])
    creator = build_authz_user(request.session.get('user', ''), request.session)
    _missing = xapi_permission_missing(cluster_id, creator, 'vm.snapshot')
    if _missing:
        return jsonify({'error': f'Permission denied: {_missing}'}), 403
    mgr = cluster_managers.get(cluster_id)
    # NS Oct 2026 - a retarget answers for the guests the policy had as well as for the new
    # ones, and the policy then runs as whoever retargeted it, not as its old creator (#1011)
    retarget = (str(tt), str(tv)[:300]) != (cur['target_type'], cur['target_value'])
    # MK Jan 2027 - so does an edit that gives the policy runs its creator never asked for:
    # switching it on, another kind or cron expression (a one-time policy stays listed, spent,
    # once it ran), or snapshots where it only pruned. A new hour or day keeps the creator
    _after = dict(cur, **{k: str(body[k])[:300] for k in ('schedule', 'schedule_cron') if k in body})
    rearm = ((bool(body.get('enabled')) and not cur['enabled']) or _run_kind(_after) != _run_kind(cur)
             or ('prune_only' in body and cur.get('prune_only') and not body['prune_only']))
    denied = []
    from pegaprox.api.helpers import caller_is_scoped
    _scoped = caller_is_scoped(creator, cluster_id)
    # MK Jan 2027 - the policy as stored has to be the caller's, whatever it matches right
    # now. A new target of a retarget may match nothing yet, that one is only walked
    if _scoped and not _policy_is_callers(creator, cluster_id, cur):
        denied.append("<not the caller's policy>")
    _walk = [(tt, tv)] + ([(cur['target_type'], cur['target_value'])] if retarget else [])
    for _i, (_tt, _tvv) in enumerate(_walk):
        if mgr:
            try:
                if retarget and _i == 0:
                    # the new target, as the UPDATE below stores it, goes by the rule of a create
                    denied += _new_target_denied(mgr, creator, cluster_id, str(_tt), str(_tvv)[:300], _scoped)
                    continue
                _targets = _policy_targets(mgr, cur, strict=_scoped)
                denied += [f"{t}/{v}@{n}" for n, v, t in _targets
                           if not user_can_access_vm(creator, cluster_id, v, 'vm.snapshot', t)]
            except Exception as e:
                return jsonify({'error': f'failed to resolve targets: {e}'}), 400
        else:
            _tv = str(_tvv).strip()
            if str(_tt).lower() in ('vm', 'vmid') and _tv.lstrip('-').isdigit():
                denied += [] if user_can_access_vm(creator, cluster_id, int(_tv), 'vm.snapshot') else [_tv]
            else:
                denied += ['<unresolved: cluster offline>'] if _scoped else []
    if denied:
        logging.warning(f"[SNAP-POLICY] {request.session.get('user','?')} denied on {len(denied)} out-of-scope target VM(s) updating policy {pid}@{cluster_id}")
        return jsonify({'error': "Permission denied: you lack vm.snapshot on some of this policy's target VMs"}), 403

    # #586 — validate the new schedule fields when present
    if body.get('schedule') and body['schedule'] not in ('hourly', 'daily', 'weekly', 'monthly', 'once', 'cron'):
        return jsonify({'error': 'invalid schedule'}), 400
    if body.get('schedule_cron') and not _valid_cron(body['schedule_cron']):
        return jsonify({'error': 'invalid cron expression'}), 400
    if body.get('run_once_at'):
        try:
            datetime.fromisoformat(body['run_once_at'])
        except Exception:
            return jsonify({'error': 'run_once_at must be an ISO datetime'}), 400
    try:
        keep = [(k, _keep_value(body, k, None)) for k in ('retention_count', 'retention_days')]
    except ValueError as e:
        return jsonify({'error': str(e)}), 400

    fields = []; params = []
    for k, t in (('name', str), ('target_type', str), ('target_value', str),
                 ('schedule', str), ('schedule_at', str), ('schedule_cron', str),
                 ('run_once_at', str), ('notes', str)):
        if k in body:
            fields.append(f'{k}=?')
            params.append(str(body[k])[:300])
    if 'schedule_day' in body:
        # no day number: the stored one stays. The placeholder went in before int() threw,
        # one more than there were values, and the whole edit ended in a 500
        try:
            day = max(1, min(31, int(body['schedule_day'])))
        except (TypeError, ValueError):
            day = None
        if day is not None:
            fields.append('schedule_day=?'); params.append(day)
    if 'prune_only' in body:
        fields.append('prune_only=?'); params.append(1 if body['prune_only'] else 0)
    for k, v in keep:
        if v is not None:   # left out or empty: the stored value stays
            fields.append(f'{k}=?'); params.append(v)
    if 'include_ram' in body:
        fields.append('include_ram=?'); params.append(1 if body['include_ram'] else 0)
    if 'enabled' in body:
        fields.append('enabled=?'); params.append(1 if body['enabled'] else 0)
    if not fields:
        return jsonify({'error': 'nothing to update'}), 400
    # NS Jan 2027 - a policy whose API token has ended runs no more (_execute_policy), so an
    # edit that passed the checks above takes it over, as a retarget or a re-arm does: rotating
    # a token would otherwise leave every policy it wrote standing still
    takes_over = retarget or rearm
    _token = row0['created_token'] if 'created_token' in row0.keys() else None
    if not takes_over and _token is not None:
        from pegaprox.utils.auth import api_token_alive
        takes_over = api_token_alive(_token) is not True
    if takes_over:
        fields += ['created_by=?', 'created_role=?', 'created_token=?']
        params += [_current_user(), _current_token_role(), _current_token_id()]
    params.extend([pid, cluster_id])
    try:
        c = get_db().conn.cursor()
        c.execute(f"UPDATE snapshot_policies SET {','.join(fields)} WHERE id=? AND cluster_id=?", params)
        get_db().conn.commit()
        if c.rowcount == 0:
            return jsonify({'error': 'not found'}), 404
        c.execute('SELECT * FROM snapshot_policies WHERE id=?', (pid,))
        updated = _row_to_policy(c.fetchone())
        # the stored row before against the one after, so a value put back later shows too;
        # the notes are free text and only named, last_run* is the run's doing
        changed = ', '.join('notes' if k == 'notes' else f'{k} {cur[k]!r} -> {updated[k]!r}'
                            for k in updated if updated[k] != cur[k] and not k.startswith('last_run'))
        _audit_policy('snapshot.policy_updated', updated, changed or 'no change')
        return jsonify({'policy': updated})
    except Exception:
        logging.exception('update snapshot policy failed')
        return jsonify({'error': 'internal error'}), 500


@bp.route('/api/clusters/<cluster_id>/snapshot-policies/<pid>', methods=['DELETE'])
@require_auth(perms=['vm.snapshot'])
def delete_policy(cluster_id, pid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err

    # sec-report 2026-08-17 (BOLA): the cluster gate above can pass via the VM-ACL
    # fallback, so re-check the caller against the policy's targets before the
    # DELETE — a scoped user must not remove retention policies protecting VMs
    # outside their scope. Mirror update_policy's target re-validation.
    dc = get_db().conn.cursor()
    dc.execute('SELECT * FROM snapshot_policies WHERE id=? AND cluster_id=?', (pid, cluster_id))
    prow = dc.fetchone()
    if not prow:
        return jsonify({'error': 'not found'}), 404
    mgr = cluster_managers.get(cluster_id)
    if not mgr:
        return jsonify({'error': 'cluster manager not found'}), 404
    caller = build_authz_user(request.session.get('user', ''), request.session)
    # MK Jan 2027 - a pool's policy goes with xapi.vm.snapshot, as its create, update and run
    _missing = xapi_permission_missing(cluster_id, caller, 'vm.snapshot')
    if _missing:
        return jsonify({'error': f'Permission denied: {_missing}'}), 403
    _pol = _row_to_policy(prow)
    from pegaprox.api.helpers import caller_is_scoped
    _scoped = caller_is_scoped(caller, cluster_id)
    try:
        _targets = _policy_targets(mgr, _pol, strict=_scoped)
        denied = [f"{t}/{v}@{n}" for n, v, t in _targets
                  if not user_can_access_vm(caller, cluster_id, v, 'vm.snapshot', t)]
    except Exception as e:
        return jsonify({'error': f'failed to resolve targets: {e}'}), 400
    if _scoped and not _policy_is_callers(caller, cluster_id, _pol):
        denied = ["<not the caller's policy>"]
    if denied:
        # don't echo the specific out-of-scope VM identifiers back — that would disclose the
        # existence/ids of VMs the caller has no access to (info leak). Log server-side only.
        logging.warning(f"[SNAP-POLICY] {request.session.get('user','?')} denied on {len(denied)} out-of-scope target VM(s) for policy {pid}@{cluster_id}")
        return jsonify({'error': "Permission denied: you lack vm.snapshot on some of this policy's target VMs"}), 403

    try:
        c = get_db().conn.cursor()
        c.execute('DELETE FROM snapshot_policies WHERE id=? AND cluster_id=?', (pid, cluster_id))
        get_db().conn.commit()
        if c.rowcount == 0:
            return jsonify({'error': 'not found'}), 404
        _audit_policy('snapshot.policy_deleted', _pol)
        return jsonify({'ok': True})
    except Exception:
        logging.exception('delete snapshot policy failed')
        return jsonify({'error': 'internal error'}), 500


@bp.route('/api/clusters/<cluster_id>/snapshot-policies/<pid>/run', methods=['POST'])
@require_auth(perms=['vm.snapshot'])
def run_policy_now(cluster_id, pid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    # verify it exists + belongs to this cluster
    c = get_db().conn.cursor()
    c.execute('SELECT * FROM snapshot_policies WHERE id=? AND cluster_id=?', (pid, cluster_id))
    prow = c.fetchone()
    if not prow:
        return jsonify({'error': 'not found'}), 404

    # sec-report 2026-08-17 (BOLA): _execute_policy gates each VM against the policy
    # CREATOR's access, not the caller's — so a scoped user could force-run a policy
    # covering VMs outside their grant. Re-check the CALLER against the policy targets
    # here before dispatch (ACL-scope-wins), mirroring create/update_policy.
    mgr = cluster_managers.get(cluster_id)
    if not mgr:
        return jsonify({'error': 'cluster manager not found'}), 404
    caller = build_authz_user(request.session.get('user', ''), request.session)
    _missing = xapi_permission_missing(cluster_id, caller, 'vm.snapshot')
    if _missing:
        return jsonify({'error': f'Permission denied: {_missing}'}), 403
    _pol = _row_to_policy(prow)
    from pegaprox.api.helpers import caller_is_scoped
    _scoped = caller_is_scoped(caller, cluster_id)
    try:
        _targets = _policy_targets(mgr, _pol, strict=_scoped)
        denied = [f"{t}/{v}@{n}" for n, v, t in _targets
                  if not user_can_access_vm(caller, cluster_id, v, 'vm.snapshot', t)]
    except Exception as e:
        return jsonify({'error': f'failed to resolve targets: {e}'}), 400
    # is the policy the caller's: the same rule as for its run log
    if _scoped and not _policy_is_callers(caller, cluster_id, _pol):
        denied = ["<not the caller's policy>"]
    if denied:
        # don't echo the specific out-of-scope VM identifiers back — that would disclose the
        # existence/ids of VMs the caller has no access to (info leak). Log server-side only.
        logging.warning(f"[SNAP-POLICY] {request.session.get('user','?')} denied on {len(denied)} out-of-scope target VM(s) for policy {pid}@{cluster_id}")
        return jsonify({'error': "Permission denied: you lack vm.snapshot on some of this policy's target VMs"}), 403

    # fire in a thread so the request returns fast. force=True so 'run now' works
    # even on a disabled policy (#586 — run without having to enable the schedule).
    # The start is audited here, where the account and its address are known: a run that
    # gives up early writes no entry of its own, one that goes through writes it under them
    _audit_policy('snapshot.policy_triggered', _pol, 'run now')
    t = threading.Thread(target=_execute_policy, args=(pid, True, _current_user()), daemon=True,
                         name=f'snap-run-{pid}')
    t.start()
    return jsonify({'ok': True, 'message': 'policy run started'})


def _in_authors_view(author, cluster_id, targets):
    """The part of `targets` a policy written by `author` has.

    NS Jan 2027 - a target was matched against every guest of the cluster, whoever wrote it,
    and each match was walked. A confined account read the rest of the cluster off that: a
    vmid or tag of another customer's guest got 403 and one that no guest has got 200, its
    own tag policy left its list once such a guest had the tag, and a run named that guest
    as skipped. For a confined author the guests they may neither snapshot nor see are no
    targets: not asked on create, not walked by the policy's routes, not touched, counted or
    named by a run. An author who is not confined, or none on record, keeps the whole match."""
    from pegaprox.api.helpers import caller_is_scoped
    if not author or not targets or not caller_is_scoped(author, cluster_id):
        return targets
    return [(n, v, t) for n, v, t in targets
            if user_can_access_vm(author, cluster_id, v, 'vm.snapshot', t)
            or user_can_access_vm(author, cluster_id, v, 'vm.view', t)]


def _guests_left_out(c, policy, author, run_id, targets):
    """How many guests a confined author's policy should have and this run has not, and the
    line that says why, or (0, '').

    NS Jan 2027 - _in_authors_view drops the guests such an author lost, with their grant or
    with an ACL store that could not be read, and a run went on saying "0 targets" with no
    word of them. The count never comes from the guests it dropped, a tag of another
    customer's guest would show in it: for a vm target it is the named ids the run has not,
    gone or out of reach alike, for a tag the guests of its last run that had any."""
    from pegaprox.api.helpers import caller_is_scoped
    if not author or not caller_is_scoped(author, policy['cluster_id']):
        return 0, ''
    have = {(t, v) for _n, v, t in targets}
    if policy['target_type'] == 'vm':
        ids = {v for _t, v in have}
        named = {x.strip() for x in str(policy.get('target_value') or '').split(',') if x.strip()}
        k = sum(1 for i in named if not (i.isdigit() and int(i) in ids))
        return k, "of the guests it names are not on the cluster or out of the author's reach"
    c.execute("SELECT targets FROM snapshot_runs WHERE policy_id=? AND id<? AND targets IS NOT NULL "
              "AND targets != '[]' ORDER BY id DESC LIMIT 1", (policy['id'], run_id))
    row = c.fetchone()
    try:
        before = {(str(t), int(v)) for t, v in json.loads(row['targets'])} if row else set()
    except Exception:
        before = set()
    return len(before - have), ("of the guests of its last run with any are not in this one: "
                                "untagged, gone or out of the author's reach")


def _policy_author(policy):
    """Who a stored policy acts as, read as _execute_policy reads it: the account in
    created_by, cut down to the role of the API token it came in through (#1073). None when
    none is recorded or the account is gone."""
    name = policy.get('created_by') or ''
    author = get_db().get_user(name) if name else None
    if not author:
        return None
    author['username'] = name
    if policy.get('created_role'):
        from pegaprox.utils.auth import apply_token_role
        author = apply_token_role(author, policy['created_role'])
    return author


def _policy_targets(mgr, policy, strict=True):
    """What a stored policy resolves to, in its author's view (_in_authors_view)."""
    return _in_authors_view(_policy_author(policy), policy['cluster_id'],
                            _resolve_targets(mgr, policy, strict))


def _new_target_denied(mgr, caller, cluster_id, target_type, target_value, scoped):
    """Why `caller` may not give a policy this target, empty when they may. Asked on create
    and of the new target of a retarget, after which the caller is the policy's author.

    The guests it matches are taken in the caller's view first. That alone would let a
    confined caller name any vmid, a guest out of reach no longer being walked, so each vmid
    of a vm target is asked for by itself, a guest behind it or not: foreign and unused ids
    get the same 403. A tag no guest of theirs has matches nothing, whoever else has it."""
    targets = _in_authors_view(caller, cluster_id, _resolve_targets(mgr, {
        'target_type': target_type, 'target_value': target_value, 'cluster_id': cluster_id}, strict=scoped))
    denied = [f"{t}/{v}@{n}" for n, v, t in targets
              if not user_can_access_vm(caller, cluster_id, v, 'vm.snapshot', t)]
    if scoped and target_type == 'vm':
        ids = [x.strip() for x in str(target_value or '').split(',') if x.strip()]
        denied += [i for i in ids
                   if not (i.isdigit() and user_can_access_vm(caller, cluster_id, int(i), 'vm.snapshot'))]
    return denied


def _policy_is_callers(caller, cluster_id, policy, perm='vm.snapshot'):
    """Is the policy this scoped caller's to have, apart from what its targets resolve to?

    MK Oct 2026 - the walks over the resolved targets had nothing to deny on a policy that
    matched nothing, so a confined caller read the run log of a policy whose guests had left
    it, and could edit, delete or run it. Now it is theirs when they made it, or when it names
    guests by vmid and they may reach each of them. A tag no longer says which guests it had.

    MK Jan 2027 - nor which it will have: vm.config on a guest of one's own puts a tag there.
    Asked only of a policy that matched nothing, a confined caller tagged their own guest,
    rewrote schedule and retention of an administrator's tag policy, and it went on running
    as the administrator over whatever got the tag next. So every route asks it now. The
    author is who a run is judged as (_execute_policy): the account, and for a policy written
    through an API token that token's role. A session and a token of the account's own role
    count as the account (rbac.acts_as_account), a token minted on a narrower role carries
    the name too and counts only for a policy written through a token of that role."""
    from pegaprox.utils.rbac import acts_as_account
    owner = policy.get('created_by') or ''
    written = policy.get('created_role') or ''
    if owner and owner == _current_user() and (
            acts_as_account(caller) or (written and _current_token_role() == written)):
        return True
    if str(policy.get('target_type') or '').lower() not in ('vm', 'vmid'):
        return False
    ids = [x.strip() for x in str(policy.get('target_value') or '').split(',') if x.strip()]
    return bool(ids) and all(i.isdigit() and user_can_access_vm(caller, cluster_id, int(i), perm)
                             for i in ids)


def _policy_targets_authorized(cluster_id, policy, perm='vm.snapshot', owned=False):
    """sec (private disclosure Sep 2026 — audit): may the caller see/act on this policy's target
    VMs? Admins and plain cluster-wide operators always may; a scoped caller must be able to reach
    every target. That is the policy as it matches now, in its author's view (_policy_targets);
    one of its runs goes by the guests that run had (_run_is_readable), which list_runs asks on
    top of this.
    Offline cluster: a direct-VM target is authorized by its vmid, anything we cannot expand fails
    closed for a scoped caller. owned: the policy has to be the caller's as well
    (_policy_is_callers), what the run log asks, as it names the guests of past runs too."""
    from pegaprox.api.helpers import caller_is_scoped
    creator = build_authz_user(request.session.get('user', ''), request.session)
    if not caller_is_scoped(creator, cluster_id):
        return True
    if owned and not _policy_is_callers(creator, cluster_id, policy, perm):
        return False
    mgr = cluster_managers.get(cluster_id)
    if mgr:
        try:
            _targets = _policy_targets(mgr, policy)
            if not _targets:
                return _policy_is_callers(creator, cluster_id, policy, perm)
            for _n, _v, _t in _targets:
                if not user_can_access_vm(creator, cluster_id, _v, perm, _t):
                    return False
            return True
        except Exception:
            return False
    _tv = str(policy.get('target_value') or '').strip()
    if str(policy.get('target_type') or '').lower() in ('vm', 'vmid') and _tv.lstrip('-').isdigit():
        return user_can_access_vm(creator, cluster_id, int(_tv), perm)
    return False


def _run_is_readable(caller, cluster_id, targets, reach):
    """May this confined caller read a run that covered `targets` (the stored JSON)?

    NS Jan 2027 - the run log was judged by the guests the policy matches today, and each run
    names the guests it had then. Once another customer's guest lost the tag, was deleted or
    the policy was retargeted, a confined caller read that guest's vmid, node, snapshot names
    and errors. A run is theirs to read when they reach every guest it had, the skipped ones
    included. A row with no record, older than the column or of a run that died on its way,
    cannot be judged and stays closed; a run that ended before it reached a guest records
    none and is readable. `reach` keeps the answer per guest for the request, the runs of a
    policy mostly have the same guests."""
    if targets is None:
        return False
    try:
        guests = [(str(t), int(v)) for t, v in json.loads(targets)]
    except Exception:
        return False
    for guest in guests:
        if guest not in reach:
            reach[guest] = user_can_access_vm(caller, cluster_id, guest[1], 'vm.snapshot', guest[0])
        if not reach[guest]:
            return False
    return True


RUNS_LISTED = 50


@bp.route('/api/clusters/<cluster_id>/snapshot-policies/<pid>/runs', methods=['GET'])
@require_auth(perms=['vm.snapshot'])
def list_runs(cluster_id, pid):
    ok, err = check_cluster_access(cluster_id)
    if not ok: return err
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM snapshot_policies WHERE id=? AND cluster_id=?', (pid, cluster_id))
        _prow = c.fetchone()
        if not _prow:
            return jsonify({'error': 'not found'}), 404
        if not _policy_targets_authorized(cluster_id, _row_to_policy(_prow), owned=True):
            return jsonify({'error': "Permission denied: this policy's target VMs are outside your scope"}), 403
        from pegaprox.api.helpers import caller_is_scoped
        caller = build_authz_user(request.session.get('user', ''), request.session)
        scoped = caller_is_scoped(caller, cluster_id)
        if scoped:
            # the newest runs they may read, not the newest 50 thinned out afterwards
            c.execute('SELECT id, targets FROM snapshot_runs WHERE policy_id=? ORDER BY started_at DESC',
                      (pid,))
            reach, ids = {}, []
            for r in c.fetchall():
                if _run_is_readable(caller, cluster_id, r['targets'], reach):
                    ids.append(r['id'])
                    if len(ids) >= RUNS_LISTED:
                        break
            rows = []
            if ids:
                c.execute(f"SELECT * FROM snapshot_runs WHERE id IN ({','.join('?' * len(ids))}) "
                          "ORDER BY started_at DESC", ids)
                rows = c.fetchall()
        else:
            c.execute('''SELECT * FROM snapshot_runs WHERE policy_id=?
                         ORDER BY started_at DESC LIMIT ?''', (pid, RUNS_LISTED))
            rows = c.fetchall()
        runs = [dict(r) for r in rows]
        for r in runs:
            # kept to judge a run by, the answer has the keys it had
            if r.pop('targets', None) == '[]' and r.get('status') == 'failed' and scoped:
                # ended before any guest: the error of the cluster read or the creator lookup
                # says more of the installation than of the run, its summary is a fixed line
                r['log'] = r.get('summary') or ''
        return jsonify({'runs': runs})
    except Exception:
        logging.exception('list snapshot runs failed')
        return jsonify({'error': 'internal error'}), 500
