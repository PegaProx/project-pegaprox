# site recovery plans & failover orchestration - NS Mar 2026

import json
import re
import uuid
import logging
import time
from datetime import datetime
from flask import Blueprint, Response, jsonify, request

from pegaprox.constants import *
from pegaprox.globals import *
from pegaprox.models.permissions import *
from pegaprox.core.db import get_db
from pegaprox.utils.auth import require_auth
from pegaprox.utils.audit import log_audit
# MK 2026-06-04 (CWE-117): plan-name + status are admin-controlled but the
# scanner can't tell — apply _sl consistently with the other log-injection
# fixes so future grep stays clean.
from pegaprox.utils.sanitization import sanitize_log_message as _sl
from pegaprox.api.helpers import check_cluster_access, incus_side_refusal

bp = Blueprint('site_recovery', __name__)


# #225: wrap greenlet spawns so a crash sets plan status to 'failed' instead of stuck 'running'
def _safe_spawn_failover(func, plan_id, *args):
    import gevent
    def _wrapper():
        try:
            func(plan_id, *args)
        except Exception as e:
            logging.error(f"[SR] Background task crashed for plan {plan_id}: {e}")
            try:
                db = get_db()
                db.execute("UPDATE site_recovery_plans SET status = 'failed', updated_at = ? WHERE id = ?",
                           (datetime.utcnow().isoformat(), plan_id))
            except Exception:
                pass
    # in an automatic group what goes out between the confirms of the run asks at its exit (#625)
    from pegaprox.core import ha
    from pegaprox.background.site_recovery import hold_plan, hand_plan_to, let_go_of_plan
    # MK Oct 2026 - the plan is the worker's from here, not from its first turn: a cancel or
    # a cleanup in between found nothing running and went ahead beside it
    kind = getattr(func, 'plan_kind', None) or (args[0] if args and isinstance(args[0], str) else 'new')
    claim = object()
    if not hold_plan(plan_id, kind, claim):
        return False
    try:
        # spawn() runs nothing before this request yields, so the worker takes the hold over
        worker = gevent.spawn(ha.as_job(_wrapper, f'site recovery plan {plan_id}'))
    except Exception:
        let_go_of_plan(plan_id, claim)
        raise
    hand_plan_to(plan_id, claim, worker)
    worker.link(lambda done: let_go_of_plan(plan_id, done))
    return True


def _held_elsewhere(plan_id, claimed=None, back_to=None):
    """The 409 when another worker took the plan between the check and the start, with
    the state this request claimed put back."""
    if claimed:
        get_db().execute("UPDATE site_recovery_plans SET status = ?, updated_at = ? WHERE id = ? AND status = ?",
                         (back_to, datetime.utcnow().isoformat(), plan_id, claimed))
    return _run_under_way(plan_id) or (jsonify({'error': 'A run of this plan is still under way',
                                                'code': 'SR_RUN_ALIVE'}), 409)



# ---- helpers ----

def _get_plan(plan_id):
    db = get_db()
    row = db.query_one('SELECT * FROM site_recovery_plans WHERE id = ?', (plan_id,))
    if not row:
        return None
    plan = dict(row)
    # parse json fields
    for k in ('network_mappings', 'storage_mappings'):
        try:
            plan[k] = json.loads(plan[k] or '{}')
        except (json.JSONDecodeError, TypeError):
            plan[k] = {}
    return plan


def _get_plan_vms(plan_id):
    db = get_db()
    rows = db.query('SELECT * FROM site_recovery_vms WHERE plan_id = ? ORDER BY boot_group, vmid', (plan_id,))
    return [dict(r) for r in rows] if rows else []


def _failover_state(total, moved):
    """'none', 'partial' or 'all': how much of a plan is failed over, guest by guest."""
    if not moved:
        return 'none'
    return 'all' if moved >= total else 'partial'


def _guest_view(vm):
    """A plan guest as the API shows it: what the fence recorded stays inside (#806)."""
    try:
        prior = json.loads(vm.get('source_restore') or '{}')
    except (TypeError, ValueError):
        prior = {}
    try:
        task = json.loads(vm.get('sr_phase_task') or '{}')
    except (TypeError, ValueError):
        task = {}
    vm.pop('source_restore', None)
    vm.pop('sr_phase_task', None)
    vm.pop('failback_base', None)
    vm['ha_managed'] = bool((prior or {}).get('ha')) if isinstance(prior, dict) else False
    vm['sr_phase_step'] = (task or {}).get('step', '') if isinstance(task, dict) else ''
    if vm.get('failed_over') and not vm.get('fence_state'):
        vm['fence_state'] = 'gone' if vm['failed_over'] == 'planned' else 'owed'
    return vm


# MK Dec 2026 - the plan list and the plan detail count the same states under the same keys:
# an empty state reads as _guest_view reads it (gone after a planned failover, else owed)
FENCE_COUNT_KEYS = ('owed', 'fenced', 'failed', 'gone', 'review', 'release')


def _authority(plan, vms):
    """What the plan says about which copy counts (#806), from its guests: the time the
    target took over, the fence counts and whether the source cluster answers now."""
    moved = [v for v in vms if v.get('failed_over')]
    counts = {k: 0 for k in FENCE_COUNT_KEYS}
    diverged = 0
    for v in moved:
        counts[v.get('fence_state') or 'owed'] = counts.get(v.get('fence_state') or 'owed', 0) + 1
        diverged += 1 if v.get('source_diverged') else 0
    src = cluster_managers.get(plan.get('source_cluster'))
    return {'since': min((v.get('failed_over_at') or '' for v in moved), default='') or None,
            'fence_counts': dict(counts, diverged=diverged),
            'source_reachable': bool(src is not None and getattr(src, 'is_connected', False)
                                     and getattr(getattr(src, 'config', None), 'paused', False) is not True),
            'source_configured': src is not None}


def _plan_with_vms(plan):
    """Enrich plan with VMs and replication status"""
    plan['vms'] = [_guest_view(v) for v in _get_plan_vms(plan['id'])]
    moved = sum(1 for v in plan['vms'] if v.get('failed_over'))
    plan['failed_over_count'] = moved
    plan['failover_state'] = _failover_state(len(plan['vms']), moved)
    plan['authority'] = _authority(plan, plan['vms'])
    # attach RPO info from replication jobs, or from the external provider
    db = get_db()
    from pegaprox.core.replication_providers import plan_is_external
    external = plan_is_external(plan)
    statuses = {}
    if external:
        # one time budget for the plan, and only the guests at home: a failed-over guest's
        # replication waits for its failback, as on a native plan
        from pegaprox.background.site_recovery import provider_statuses
        statuses = provider_statuses(plan, [v for v in plan['vms'] if not v.get('failed_over')])
    for vm in plan['vms']:
        if external:
            # An unloaded provider must not fall through to a native job this plan
            # used to have. The status stays unavailable until the plugin is back.
            status = statuses.get(vm['id']) or {}
            vm['replication_status'] = ('held' if vm.get('failed_over') else
                                        'unavailable' if status.get('error') else
                                        str(status.get('state') or 'unavailable'))
            vm['last_replication'] = status.get('last_sync') or ''
            if status.get('rpo_seconds') is not None:
                vm['rpo_seconds'] = status.get('rpo_seconds')
            if status.get('error'):
                vm['replication_error'] = str(status['error'])[:300]
            continue
        if vm.get('replication_job_id'):
            repl = db.query_one('SELECT last_run, last_status FROM cross_cluster_replications WHERE id = ?',
                                (vm['replication_job_id'],))
            if repl:
                vm['last_replication'] = repl['last_run']
                vm['replication_status'] = repl['last_status']
    return plan


# NS Aug 2026 (BOLA/CWE-639 sec-report) — cluster reach via the #248/#555 VM-ACL
# fallback is NOT sufficient for plan actions/reads: a VM-ACL/pool-scoped caller
# who reaches the source cluster must still be scoped to EVERY VM the plan
# protects, otherwise they could failover/read VMs outside their explicit grant.
# ACL-scope-wins (mirrors add_plan_vm's per-VM gate). Returns (True, None) when the
# caller can access every plan VM, else (False, <403 response>) to `return err`.
def _approved_vmids(plan):
    """The VM ids that _authz_plan_vms just signed off on, for the worker to hold to.

    The route authorizes a list and then spawns a greenlet that reads the list again.
    Anything added in between was acted on unauthorized, so the worker gets told what
    was approved rather than looking it up a second time. MK Sep 2026

    NS Oct 2026 - looking it up here was that second time: the checks can wait on the
    cluster, and a guest added meanwhile came back from this read unchecked. The list
    _authz_plan_vms checked is kept for the request.
    """
    from flask import g
    checked = (getattr(g, '_sr_checked_vmids', None) or {}).get(plan['id'])
    if checked is not None:
        return list(checked)
    return [v.get('vmid') for v in _get_plan_vms(plan['id'])]


def _where_guest_is(plan, vm):
    """(cluster, VMID) a plan guest is asked about under: the source and its own VMID while
    it is at home, the target and the VMID its failover gave it there once it is marked
    failed over, the copy the failback fetches (_dr_vmid_of).

    MK Jan 2027 - the gates asked about the source and the guest's own VMID after a failover
    too. A planned failover frees that VMID at the source and Proxmox hands it to the next
    guest made there, so whoever was granted that one opened the moved guest's plan, and its
    owner, who holds it on the target, was refused. An emergency mark from before
    failed_over_vmid stays on the source: that copy is still there, and the guest's own VMID
    on the target may be another guest."""
    from pegaprox.background.site_recovery import _dr_vmid_of, _mark_before_the_vmid
    if vm.get('failed_over') and not _mark_before_the_vmid(vm):
        return plan['target_cluster'], _dr_vmid_of(vm)
    return plan['source_cluster'], int(vm['vmid'])


# what a planned failover and a failback do to each guest on top of starting it: the worker
# moves it with a remote migration that sets delete=1 (_migrate_vm_cross_cluster)
_MOVES_VMS = ('vm.migrate', 'vm.delete')


def _authz_plan_vms(plan, starts_vms=False, moves_vms=False):
    """Every VM in the plan has to be one the caller may touch.

    NS Sep 2026 (Aikido 469089217) — starts_vms=True on the routes that actually power VMs on at
    the target. For a caller confined by a pool or a VM-ACL, vm.view was too weak a question there:
    a read-only pool grant let them fire a failover that starts every VM in it. Ask for vm.start
    instead, but only for a confined caller — site_recovery.failover is admin-only by default, so
    demanding vm.start from an unconfined DR operator would just break a legitimate custom role
    without closing anything.

    NS Jan 2027 - moves_vms=True on the planned failover and the failback. Their run migrates
    each guest to the other cluster and removes it where it was, so a confined caller is asked
    for vm.migrate and vm.delete as well, what POST /api/cross-cluster-migrate asks for the same
    move. vm.start alone let a row that stops at starting a guest have it moved away and deleted,
    while the migration and the delete routes turned the same caller down."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    from pegaprox.api.helpers import caller_is_scoped
    user = build_authz_user(request.session['user'], request.session)
    _src = plan.get('source_cluster') or ''
    _tgt = plan.get('target_cluster') or ''
    _confined = caller_is_scoped(user, _src) or (_tgt and caller_is_scoped(user, _tgt))
    perms = ('vm.view',)
    if starts_vms and _confined:
        perms = ('vm.start',) + (_MOVES_VMS if moves_vms else ())

    _vms = _get_plan_vms(plan['id'])
    # one read, checked below and handed to the worker by _approved_vmids
    from flask import g
    if not hasattr(g, '_sr_checked_vmids'):
        g._sr_checked_vmids = {}
    g._sr_checked_vmids[plan['id']] = [v.get('vmid') for v in _vms]

    # MK Sep 2026 - an EMPTY plan walked straight out of the loop below and answered
    # "authorized". That is the wrong default for a plan a confined caller does not own:
    # every write route in this file gates on this helper, so an empty plan was editable
    # by anyone - add VMs to it afterwards and the plan is yours. An unconfined operator
    # keeps the old answer, because an empty plan is a perfectly normal draft for them.
    if not _vms:
        if _confined:
            return False, (jsonify({'error': 'Access denied: this plan has no VMs to '
                                             'authorize you against'}), 403)
        return True, None

    for vm in _vms:
        try:
            where, vmid = _where_guest_is(plan, vm)
        except (ValueError, TypeError, KeyError):
            # can't derive the vmid → deny for scoped users
            return False, (jsonify({'error': 'Access denied: unresolved VM in plan'}), 403)
        for perm in perms:
            if not user_can_access_vm(user, where, vmid, perm, vm.get('vm_type', 'qemu')):
                return False, (jsonify({'error': 'Access denied: you do not have permission for every VM in this plan'
                                                 + (f' ({perm})' if perm in _MOVES_VMS else '')}), 403)

    # MK Sep 2026 - and the TARGET. The checks above ask about a guest at home, but a
    # failover starts these guests on the target: it consumes that cluster's CPU, memory and
    # storage and puts a running workload there. A caller confined on the target has no
    # standing to place one, however well they own the source side.
    if starts_vms and _tgt and caller_is_scoped(user, _tgt):
        return False, (jsonify({'error': 'Access denied: you are not authorized to place '
                                         'workloads on the target cluster'}), 403)
    return True, None


def _sees_node_text(plan):
    """True when the caller is shown the texts of a run as they were written. They can name
    nodes of either cluster and the version installed on one (a tunnel refusal, a test
    failover that found no replica), and since #1218 an account confined on a cluster is
    shown only the nodes its guests run on. The routes that call this asked for reach of
    both clusters already. NS Jan 2027"""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    user = build_authz_user(request.session['user'], request.session)
    return not any(caller_is_scoped(user, c) for c in (plan.get('source_cluster') or '',
                                                        plan.get('target_cluster') or '') if c)


# the nodes a test failover looked through, in what a run before Jan 2027 stored
_NOT_FOUND_ON_NODES = re.compile(r"(VM not found on target \(looked for vmid \d+) on nodes \[[^\]]*\]\)")


def _unnamed_details(value):
    """An event's details with its texts worded without node names (_sees_node_text)."""
    if isinstance(value, dict):
        return {k: _unnamed_details(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_unnamed_details(v) for v in value]
    if isinstance(value, str):
        from pegaprox.core.migration_tunnel import unnamed
        return unnamed(_NOT_FOUND_ON_NODES.sub(r'\1)', value))
    return value


def _may_view_guests(plan, guests):
    """True when the caller may view each guest a past run of the plan recorded, guests as
    [(vmid, vm_type or None), ...]. _authz_plan_vms asked about the plan's guests of today
    (where each is now) before this; a recorded guest that left the plan since is asked about
    on the source, under its own VMID. None is a run that recorded no guests: only for a
    caller who is not confined on either cluster of the plan. MK Jan 2027"""
    from flask import g
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    from pegaprox.api.helpers import caller_is_scoped
    user = build_authz_user(request.session['user'], request.session)
    _src = plan['source_cluster'] or ''
    if guests is None:
        _tgt = plan['target_cluster'] or ''
        return not (caller_is_scoped(user, _src) or (_tgt and caller_is_scoped(user, _tgt)))
    checked = getattr(g, '_sr_checked_vmids', {}).get(plan['id'])
    if checked is None:
        checked = [v.get('vmid') for v in _get_plan_vms(plan['id'])]
    in_plan = set()
    for v in checked:
        try:
            in_plan.add(int(v))
        except (TypeError, ValueError):
            pass
    # a list of runs names the same few guests again and again: each is asked once a request
    if not hasattr(g, '_sr_guest_view'):
        g._sr_guest_view = {}
    for vmid, vm_type in guests:
        try:
            vmid = int(vmid)
        except (TypeError, ValueError):
            return False
        if vmid in in_plan:
            continue
        key = (_src, vmid, vm_type or None)
        if key not in g._sr_guest_view:
            g._sr_guest_view[key] = user_can_access_vm(user, _src, vmid, 'vm.view', vm_type or None)
        if not g._sr_guest_view[key]:
            return False
    return True


def _event_guests(details):
    """The guests an event's details name, as _may_view_guests takes them. A failover or a
    discard stores {vmid: result}, a test failover {'results': {vmid: result}, ...}; the
    other keys (a pre-flight abort, the mode, counts) are no guests. The type is not kept."""
    if not isinstance(details, dict):
        return []
    results = details.get('results')
    named = list(details) + (list(results) if isinstance(results, dict) else [])
    return [(vmid, None) for vmid in named if str(vmid).isdigit()]


def _console_vmids(plan):
    """The plan's guests the caller may open the console of, the question the screenshot
    route asks (api/vms.py get_vm_screenshot). A test failover takes its boot screenshots
    of those only: the job that takes them has no caller to ask. MK Oct 2026"""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    user = build_authz_user(request.session['user'], request.session)
    out = []
    for vm in _get_plan_vms(plan['id']):
        try:
            vmid = int(vm['vmid'])
            where, there = _where_guest_is(plan, vm)
        except (ValueError, TypeError, KeyError):
            continue
        if user_can_access_vm(user, where, there, 'vm.console', vm.get('vm_type', 'qemu')):
            out.append(vmid)
    return out


# MK Oct 2026 - an emergency failover or a failback of single guests: the body names them as
# {"vmids": [...]}. Without it both take the whole plan, as they always did.
_PICK_CAP = 20000


def _picked_vmids(plan):
    """(the guests picked, or None for the whole plan; an error response or None).

    Called after _authz_plan_vms: what may be picked is what that approved. A body that is
    there but is not a JSON object is refused instead of read as "no selection" - a pick of
    one guest that arrives garbled must not fail over every guest of the plan."""
    raw = request.get_data(cache=True) or b''
    if not raw.strip():
        return None, None
    data = request.get_json(silent=True, force=True)
    if not isinstance(data, dict):
        return None, (jsonify({'error': 'The body must be a JSON object'}), 400)
    picked = data.get('vmids')
    if picked is None:
        return None, None
    if not isinstance(picked, list) or not picked:
        return None, (jsonify({'error': 'vmids must be a non-empty list of VM ids'}), 400)
    if len(picked) > _PICK_CAP:
        return None, (jsonify({'error': f'vmids takes at most {_PICK_CAP} entries'}), 400)
    out = []
    for v in picked:
        if isinstance(v, bool):
            v = None
        elif isinstance(v, str) and re.fullmatch(r'[0-9]{1,9}', v):
            v = int(v)
        if not isinstance(v, int) or not 0 < v < 1000000000:
            return None, (jsonify({'error': 'vmids must be a non-empty list of VM ids'}), 400)
        out.append(v)
    out = list(dict.fromkeys(out))
    in_plan = set()
    for v in _approved_vmids(plan):
        try:
            in_plan.add(int(v))
        except (TypeError, ValueError):
            pass
    stray = [v for v in out if v not in in_plan]
    if stray:
        return None, (jsonify({'error': f'Not a guest of this plan: {_vmid_list(stray)}'}), 400)
    return out, None


def _release_held_replication(plan, vm):
    """A failed-over guest leaving its plan: switch its replication jobs off, returns how many.

    The plan held them (background/site_recovery.py HELD_JOB_SQL). Without it the next run
    would replace the guest running on the target with its old source."""
    if not vm.get('failed_over'):
        return 0
    db = get_db()
    cur = db.conn.cursor()
    # MK Dec 2026 - the jobs HELD_JOB_SQL holds, each of them: a job from the DR site home
    # that copies the guest's copy there (its VMID there, or the guest's for a mark from
    # before failed_over_vmid) ran again once the guest left the plan
    back = vm.get('failed_over_vmid')
    back = vm['vmid'] if back in (None, '') else back
    cur.execute('UPDATE cross_cluster_replications SET enabled = 0 WHERE enabled = 1 AND (id = ? '
                'OR (vmid = ? AND source_cluster = ? AND target_cluster = ?) '
                'OR (vmid = ? AND source_cluster = ? AND target_cluster = ?))',
                (vm.get('replication_job_id') or None, vm['vmid'], plan['source_cluster'], plan['target_cluster'],
                 back, plan['target_cluster'], plan['source_cluster']))
    db.conn.commit()
    return cur.rowcount


_PROVIDER_ID = re.compile(r'^[a-z][a-z0-9_-]{0,31}$')


def _provider_choice(kind, provider_id):
    """(error, kind, provider_id). kind is native or external."""
    kind = kind or 'native'
    if kind not in ('native', 'external'):
        return 'replication_provider must be native or external', None, None
    if provider_id is None:
        provider_id = ''
    elif not isinstance(provider_id, str):
        return 'provider_id must be a string', None, None
    provider_id = provider_id.strip()
    if kind == 'external':
        if not _PROVIDER_ID.match(provider_id):
            return 'an external plan needs a provider_id such as pure', None, None
    elif provider_id:
        return 'provider_id is only set when replication_provider is external', None, None
    return None, kind, provider_id


def _resolved_provider(data, plan=None):
    """(error, kind, provider_id) for a create, or for an update that touches either field.

    Setting the plan back to native clears a stored provider_id the request did
    not repeat. An external plan keeps the stored id when the request only
    changes the kind.
    """
    plan = plan or {}
    kind = data.get('replication_provider', plan.get('replication_provider') or 'native')
    if 'provider_id' in data:
        provider_id = data.get('provider_id')
    elif kind == 'native':
        provider_id = ''
    else:
        provider_id = plan.get('provider_id') or ''
    return _provider_choice(kind, provider_id)


# MK Dec 2026 - provider_ref is served to every reader of the plan: names a credential goes by,
# read with camelCase, dashes and dots as underscores (apiKey, api-key, X-Auth-Token)
_REF_SECRET_WORDS = ('password', 'passwd', 'passphrase', 'pwd', 'secret', 'token', 'apikey', 'api_key',
                     'private_key', 'privatekey', 'access_key', 'accesskey', 'credential', 'authoriz',
                     'bearer', 'cookie', 'signature')
# and as a word of their own: auth, smtp_pass, pw, ssh_key (not author, passive or keyspace)
_REF_SECRET_PARTS = re.compile(r'(?<![a-z0-9])(?:auth|pass|pw|key)(?![a-z0-9])')
# a value that carries one under any name: user:pw@ in a url, Password= of a connection string,
# an Authorization header value
_REF_SECRET_VALUE = re.compile(
    r'^\s*[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]*:[^@\s]*@'
    r'|(?:^|;)\s*[A-Za-z0-9 _.-]*?(?:password|pwd|secret|token|key)\s*=\s*[^;\s]'
    r'|^\s*(?:bearer|basic)\s+\S', re.IGNORECASE)


def _ref_secret_name(name):
    n = re.sub(r'(?<=[a-z0-9])(?=[A-Z])', '_', str(name)).lower()
    n = re.sub(r'[^a-z0-9]+', '_', n)
    return any(w in n for w in _REF_SECRET_WORDS) or bool(_REF_SECRET_PARTS.search(n))


def _ref_secret_key(obj, depth=0):
    """The first key in obj (nested dicts and lists too) that names a credential or holds a
    value that carries one, else None."""
    if depth > 20:
        return '(nested too deep)'
    if isinstance(obj, dict):
        items = obj.items()
    elif isinstance(obj, list):
        items = (('(a list entry)', v) for v in obj)
    else:
        return None
    for k, v in items:
        if (isinstance(obj, dict) and _ref_secret_name(k)) or (isinstance(v, str) and _REF_SECRET_VALUE.search(v)):
            return str(k)
        found = _ref_secret_key(v, depth + 1)
        if found:
            return found
    return None


def _provider_ref_text(value):
    """JSON object text, or '' . Raises ValueError when it is not an object, is too large or
    holds a credential: a provider keeps those in its plugin config, which is masked."""
    if value in (None, ''):
        return ''
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (ValueError, TypeError):
            raise ValueError('provider_ref must be a JSON object')
    else:
        parsed = value
    if not isinstance(parsed, dict):
        raise ValueError('provider_ref must be a JSON object')
    text = json.dumps(parsed, separators=(',', ':'))
    if len(text) > 65536:
        raise ValueError('provider_ref is too large')
    secret = _ref_secret_key(parsed)
    if secret:
        raise ValueError(f"provider_ref holds no credential ('{secret[:60]}'): keep it in the provider's plugin config")
    return text


def _provider_ref_refusal(user):
    """MK Dec 2026 - what a provider builds on the DR site at failover comes from provider_ref,
    and it does so with PegaProx's own access there: written by an admin only."""
    from pegaprox.utils.rbac import acts_as_admin
    if acts_as_admin(user):
        return None
    return jsonify({'error': 'Only an admin sets provider_ref: a replication provider builds the guest '
                             'on the DR site from it'}), 403


def _ref_object(text):
    try:
        got = json.loads(text) if isinstance(text, str) and text.strip() else (text or {})
    except (ValueError, TypeError):
        return text
    return got if got else {}


def _ref_change_refusal(plan, row):
    """A 409 while a new provider_ref would reach a failback the old one went out by."""
    if row['failed_over'] or row['sr_phase']:
        return jsonify({'error': f"provider_ref of {row['vmid']} is not changed while it is failed over: the "
                                 f"failback asks the provider about the reference it was promoted by"}), 409
    if plan.get('status') in ('running', 'cancelling', 'testing'):
        return jsonify({'error': 'provider_ref is not changed while a run or a test of the plan is on'}), 409
    return _run_under_way(plan['id'])


def _replication_job_refusal(plan, vmid, job_id):
    """Why `job_id` cannot be linked to guest `vmid` of `plan`, None when it can (or is empty).

    MK Oct 2026 - the link is what the auto-failover asks about the guest's replica, what
    holds a job while the guest is failed over and what switches it off when the guest
    leaves the plan. It took any id, so a plan could lean on another guest's healthy job, or
    hold and switch off a job of other clusters."""
    if job_id in (None, ''):
        return None
    if not isinstance(job_id, str) or len(job_id) > 128:
        return 'replication_job_id is the id of a replication job'
    job = get_db().query_one('SELECT vmid, source_cluster, target_cluster FROM cross_cluster_replications '
                             'WHERE id = ?', (job_id,))
    if not job or str(job['vmid']) != str(vmid) or job['source_cluster'] != plan['source_cluster'] \
            or job['target_cluster'] != plan['target_cluster']:
        return "replication_job_id names no replication job of this guest between the plan's clusters"
    return None


def _provider_switch_refusal(plan):
    """MK Dec 2026 - a 409 while switching the plan's replication would strand something:
    a failed-over guest comes back the way it went (a failback of a native one migrates, of
    an external one asks the provider that promoted it), and a test's copies are cleaned up
    by the provider that made them."""
    if plan.get('status') in ('running', 'cancelling', 'testing'):
        return jsonify({'error': 'Its replication is not switched while a run or a test of the plan is on'}), 409
    busy = _run_under_way(plan['id'])
    if busy:
        return busy
    away = get_db().query("SELECT vmid FROM site_recovery_vms WHERE plan_id = ? AND (failed_over > '' "
                          "OR sr_phase > '')", (plan['id'],)) or []
    if away:
        return jsonify({'error': f"Its replication is not switched while guests are failed over: "
                                 f"{_vmid_list(r['vmid'] for r in away)}. Fail them back first"}), 409
    return None


def _pending_test_copies(plan_id):
    """How many provider handles the plan's test events still list for a cleanup."""
    n = 0
    for ev in get_db().query("SELECT details FROM site_recovery_events WHERE plan_id = ? AND event_type = 'test' "
                             "AND details LIKE '%provider_handles%'", (plan_id,)) or []:
        try:
            handles = (json.loads(ev['details'] or '{}') or {}).get('provider_handles')
        except (ValueError, TypeError, AttributeError):
            continue
        n += len(handles) if isinstance(handles, list) else 0
    return n


def _run_under_way(plan_id):
    """A 409 while a worker of this process is still on the plan, else None. MK Oct 2026 -
    a cancelled run finishes the guest it is on first, and nothing may start beside it."""
    from pegaprox.background.site_recovery import run_alive
    kind = run_alive(plan_id)
    if kind:
        return jsonify({'error': f'A {kind} run of this plan is still under way', 'code': 'SR_RUN_ALIVE'}), 409
    return None


def _vmid_list(vmids, cap=20):
    vmids = list(vmids)
    text = ', '.join(str(v) for v in vmids[:cap])
    return text + (f' and {len(vmids) - cap} more' if len(vmids) > cap else '')


def _diverged_unacknowledged(body, diverged):
    """The guests of `diverged` (both copies took writes) the caller did not acknowledge one by
    one in accept_diverged_vmids. MK Dec 2026 - a plain accept_diverged covered every guest of
    the request, also one that diverged after the admin read the dialog."""
    said = body.get('accept_diverged_vmids')
    said = {v for v in said if type(v) is int} if isinstance(said, list) else set()
    return [v for v in diverged if v not in said]


# ---- CRUD: Plans ----

# MK Dec 2026 - a plan fails over with Proxmox VE replicas and remote migrations: not with an
# Incus side, a plan stored before the create refused one included (#542)
_SR_NOT_ON_INCUS = 'Site recovery with an Incus cluster is not in this release'


def _incus_plan_refusal(plan):
    return incus_side_refusal((plan.get('source_cluster'), plan.get('target_cluster')), _SR_NOT_ON_INCUS)


def _mapping_refusal(plan, data, stored=None):
    """The 403 for a caller confined on either cluster of the plan who sets its network or
    storage mappings to anything but what is stored, or None. stored is the plan as it is,
    None on the create.

    MK Jan 2027 - the mappings pick the bridge and the storage a failover and a failback put
    the guests on, whoever runs them. A caller held to single guests on one of the clusters
    pointed them at another customer's bridge and storage there, for an operator's next run.
    The mappings sent back unchanged are no change."""
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    keys = [k for k in ('network_mappings', 'storage_mappings') if k in data] if isinstance(data, dict) else []
    if not keys:
        return None
    user = build_authz_user(request.session['user'], request.session)
    if not any(c and caller_is_scoped(user, c)
               for c in (plan.get('source_cluster'), plan.get('target_cluster'))):
        return None
    for k in keys:
        new = data[k]
        if isinstance(new, str):
            try:
                new = json.loads(new or '{}')
            except (json.JSONDecodeError, TypeError):
                pass
        if new != ((stored or {}).get(k) or {}):
            return jsonify({'error': 'Access denied: only an operator of both clusters may change '
                                     'the network and storage mappings of a plan'}), 403
    return None


@bp.route('/api/site-recovery/plans', methods=['GET'])
@require_auth(perms=['site_recovery.view'])
def list_plans():
    db = get_db()
    # NS Jul 2026 (pentest MEDIUM) — a site_recovery.view holder must not enumerate
    # EVERY tenant's DR plans (names, source/target clusters, network/storage mappings,
    # webhooks). Filter to clusters the caller can reach; admins / untenanted users get
    # allowed=None = all, unchanged (same pattern as the replication-jobs fix).
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    _user = build_authz_user(request.session.get('user', ''), request.session)
    # NS Jan 2027 - both clusters, the pair get_plan_detail asks for. Either one was enough
    # here, so the tenant that owns the source read the target cluster's id and the storage
    # and bridge names of its mappings off a plan whose own routes all said 403. Asked once
    # per cluster in a request; check_cluster_access counts VM-ACL and pool reach (#248).
    _reached = {}

    def _reaches(cid):
        if cid not in _reached:
            _reached[cid] = check_cluster_access(cid)[0]
        return _reached[cid]
    rows = db.query('SELECT * FROM site_recovery_plans ORDER BY created_at DESC')
    plans = []
    for row in (rows or []):
        p = dict(row)
        if not (_reaches(p.get('source_cluster') or '') and _reaches(p.get('target_cluster') or '')):
            continue
        # sec (audit): the cluster filter alone left two holes. get_user_clusters returns None
        # (= all) for a default-tenant VM-ACL user, so they saw every plan in the install; and a
        # pool-scoped caller saw plans the detail route (_authz_plan_vms) refuses to open. Confine
        # a genuinely scoped caller to the plans whose VMs they may all view.
        # MK Jan 2027 - scoped on the target too: a guest failed over is asked about there now
        if caller_is_scoped(_user, p.get('source_cluster') or '') or \
                caller_is_scoped(_user, p.get('target_cluster') or ''):
            _ok, _ = _authz_plan_vms(p)
            if not _ok:
                continue
        # a list view has no use for the failover webhooks, and those URLs are bearer secrets —
        # get_plan_detail serves them to a holder of site_recovery.manage only.
        p.pop('pre_failover_webhook', None)
        p.pop('post_failover_webhook', None)
        for k in ('network_mappings', 'storage_mappings'):
            try:
                p[k] = json.loads(p[k] or '{}')
            except Exception:
                p[k] = {}
        # include vm count, and how many of them are failed over; and what is owed to their
        # copies at the source (#806), in the same one aggregate per plan
        cnt = db.query_one(
            "SELECT COUNT(*) as c, SUM(CASE WHEN COALESCE(failed_over, '') != '' THEN 1 ELSE 0 END) as f, "
            "SUM(CASE WHEN failed_over > '' AND (fence_state = 'owed' OR (COALESCE(fence_state, '') = '' "
            "AND failed_over != 'planned')) THEN 1 ELSE 0 END) as fo, "
            "SUM(CASE WHEN failed_over > '' AND (fence_state = 'gone' OR (COALESCE(fence_state, '') = '' "
            "AND failed_over = 'planned')) THEN 1 ELSE 0 END) as fg, "
            "SUM(CASE WHEN failed_over > '' AND fence_state = 'failed' THEN 1 ELSE 0 END) as ff, "
            "SUM(CASE WHEN failed_over > '' AND fence_state = 'fenced' THEN 1 ELSE 0 END) as fd, "
            "SUM(CASE WHEN failed_over > '' AND fence_state = 'review' THEN 1 ELSE 0 END) as fr, "
            "SUM(CASE WHEN failed_over > '' AND fence_state = 'release' THEN 1 ELSE 0 END) as frl, "
            "SUM(CASE WHEN failed_over > '' AND source_diverged = 1 THEN 1 ELSE 0 END) as dv, "
            "MIN(CASE WHEN failed_over > '' THEN failed_over_at END) as since "
            "FROM site_recovery_vms WHERE plan_id = ?", (p['id'],))
        p['vm_count'] = cnt['c'] if cnt else 0
        p['failed_over_count'] = (cnt['f'] or 0) if cnt else 0
        p['failover_state'] = _failover_state(p['vm_count'], p['failed_over_count'])
        _src = cluster_managers.get(p.get('source_cluster'))
        p['authority'] = {
            'since': cnt['since'] if cnt else None,
            'fence_counts': {k: ((cnt[col] or 0) if cnt else 0)
                             for k, col in (('owed', 'fo'), ('fenced', 'fd'), ('failed', 'ff'), ('gone', 'fg'),
                                            ('review', 'fr'), ('release', 'frl'), ('diverged', 'dv'))},
            'source_reachable': bool(_src is not None and getattr(_src, 'is_connected', False)
                                     and getattr(getattr(_src, 'config', None), 'paused', False) is not True),
            'source_configured': _src is not None}
        plans.append(p)
    return jsonify(plans)


@bp.route('/api/site-recovery/plans', methods=['POST'])
@require_auth(perms=['site_recovery.manage'])
def create_plan():
    data = request.json or {}
    if not data.get('name') or not data.get('source_cluster') or not data.get('target_cluster'):
        return jsonify({'error': 'name, source_cluster and target_cluster are required'}), 400

    if data['source_cluster'] == data['target_cluster']:
        return jsonify({'error': 'Source and target cluster must be different'}), 400

    # NS: validate clusters actually exist
    if data['source_cluster'] not in cluster_managers or data['target_cluster'] not in cluster_managers:
        return jsonify({'error': 'One or both clusters not found'}), 404

    # NS Aug 2026 (BOLA sec-report) — this route was the only one without a
    # cluster gate, so a tenant-scoped operator could bind a plan (+ webhooks) to
    # clusters outside their scope. Enforce cluster-scope on both, like siblings.
    ok, err = check_cluster_access(data['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(data['target_cluster'])
    if not ok:
        return err
    refused = _incus_plan_refusal(data)
    if refused:
        return refused
    refused = _mapping_refusal(data, data)
    if refused:
        return refused

    _perr, provider_kind, provider_id = _resolved_provider(data)
    if _perr:
        return jsonify({'error': _perr}), 400

    plan_id = str(uuid.uuid4())[:8]
    now = datetime.utcnow().isoformat()
    db = get_db()

    db.execute('''INSERT INTO site_recovery_plans
        (id, group_id, name, source_cluster, target_cluster, network_mappings, storage_mappings,
         auto_failover, failover_timeout, pre_failover_webhook, post_failover_webhook,
         test_disconnect_nics, replication_provider, provider_id,
         created_by, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (plan_id, data.get('group_id', ''), data['name'],
         data['source_cluster'], data['target_cluster'],
         json.dumps(data.get('network_mappings', {})),
         json.dumps(data.get('storage_mappings', {})),
         1 if data.get('auto_failover') else 0,
         data.get('failover_timeout', 120),
         data.get('pre_failover_webhook', ''),
         data.get('post_failover_webhook', ''),
         1 if data.get('test_disconnect_nics') else 0,
         provider_kind, provider_id,
         getattr(request, 'session', {}).get('user', 'system'),
         now, now))

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.plan_created', f"Created recovery plan '{data['name']}': {data['source_cluster']} → {data['target_cluster']}")

    return jsonify({'id': plan_id, 'message': 'Plan created'}), 201


@bp.route('/api/site-recovery/plans/<plan_id>', methods=['GET'])
@require_auth(perms=['site_recovery.view'])
def get_plan_detail(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err

    # per-VM scope (BOLA sec-report): detail leaks the full VM list + mappings +
    # webhooks, so a scoped caller must be scoped to every VM in the plan.
    ok, err = _authz_plan_vms(plan)
    if not ok:
        return err

    # MK Jan 2027 - the webhook URLs are bearer secrets, and setting them takes
    # site_recovery.manage. A viewer who may open the plan got them as they were stored; now
    # only who may set them reads them, asked of the identity the PUT asks it of.
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import has_permission
    if not has_permission(build_authz_user(request.session.get('user', ''), request.session),
                          'site_recovery.manage'):
        plan.pop('pre_failover_webhook', None)
        plan.pop('post_failover_webhook', None)
    return jsonify(_plan_with_vms(plan))


@bp.route('/api/site-recovery/plans/<plan_id>', methods=['PUT'])
@require_auth(perms=['site_recovery.manage'])
def update_plan(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    # sec (private disclosure Sep 2026 — audit): the read/failover siblings gate the plan's VMs
    # per-object (_authz_plan_vms); the write routes did not, so a co-tenant reaching the plan's
    # clusters could edit/delete another tenant's DR plan (and repoint its failover webhooks). Match them.
    ok, err = _authz_plan_vms(plan)
    if not ok:
        return err
    refused = _incus_plan_refusal(plan)
    if refused:
        return refused

    data = request.json or {}
    refused = _mapping_refusal(plan, data, stored=plan)
    if refused:
        return refused
    switches = False
    if 'replication_provider' in data or 'provider_id' in data:
        _perr, provider_kind, provider_id = _resolved_provider(data, plan)
        if _perr:
            return jsonify({'error': _perr}), 400
        if (provider_kind, provider_id) != (plan.get('replication_provider') or 'native', plan.get('provider_id') or ''):
            refused = _provider_switch_refusal(plan)
            if refused:
                return refused
            switches = True
        data['replication_provider'] = provider_kind
        data['provider_id'] = provider_id
    allowed = {'name', 'network_mappings', 'storage_mappings', 'auto_failover',
               'failover_timeout', 'pre_failover_webhook', 'post_failover_webhook', 'group_id',
               'test_disconnect_nics', 'replication_provider', 'provider_id'}  # MK Jul 2026 (#413)
    updates = []
    params = []
    for key in allowed:
        if key in data:
            val = data[key]
            if key in ('network_mappings', 'storage_mappings'):
                val = json.dumps(val) if isinstance(val, dict) else val
            elif key in ('auto_failover', 'test_disconnect_nics'):
                val = 1 if val else 0
            updates.append(f"{key} = ?")
            params.append(val)

    if not updates:
        return jsonify({'error': 'No fields to update'}), 400

    updates.append("updated_at = ?")
    params.append(datetime.utcnow().isoformat())
    params.append(plan_id)

    db = get_db()
    held = ''
    if switches:
        # MK Dec 2026 - a run claims the plan by its status and a failover marks its guests:
        # the switch asks both again in its own write, a run admitted since the check keeps
        # the provider it was admitted with
        held = (" AND status NOT IN ('running', 'cancelling', 'testing') AND NOT EXISTS (SELECT 1 FROM "
                "site_recovery_vms v WHERE v.plan_id = site_recovery_plans.id AND (v.failed_over > '' "
                "OR v.sr_phase > ''))")
    cur = db.conn.cursor()
    cur.execute(f"UPDATE site_recovery_plans SET {', '.join(updates)} WHERE id = ?{held}", params)
    db.conn.commit()
    if switches and cur.rowcount != 1:
        return jsonify({'error': 'Its replication is not switched: a run of the plan started or a guest '
                                 'failed over meanwhile'}), 409

    usr = getattr(request, 'session', {}).get('user', 'system')
    changed = [k for k in allowed if k in data]
    if 'replication_provider' in data:
        # which code fails the plan over is worth more than the field name
        changed = [k for k in changed if k not in ('replication_provider', 'provider_id')]
        changed.append(f"replication {data['replication_provider']}"
                       + (f" ({data['provider_id']})" if data.get('provider_id') else ''))
    log_audit(usr, 'site_recovery.plan_updated', f"Updated plan '{plan['name']}': {', '.join(changed)}")

    return jsonify({'message': 'Plan updated'})


@bp.route('/api/site-recovery/plans/<plan_id>', methods=['DELETE'])
@require_auth(perms=['site_recovery.manage'])
def delete_plan(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    ok, err = _authz_plan_vms(plan)   # sec (audit): per-VM gate, matching the read/failover routes
    if not ok:
        return err

    # #238: allow force-delete of stuck plans via ?force=1 query param; a cancelled run is
    # active until its worker is through
    if plan['status'] in ('running', 'testing', 'cancelling'):
        force = request.args.get('force', '').lower() in ('1', 'true')
        if not force:
            return jsonify({'error': 'Plan is currently active. Use force=1 to delete anyway.'}), 409
        logging.warning(f"[SR] Force-deleting plan '{_sl(plan['name'])}' while status={_sl(plan['status'])}")

    # MK Dec 2026 - the copies a test had a replication provider make are known to the plan's
    # test events only, which go with it: cleaned up first, or left behind on purpose
    copies = _pending_test_copies(plan_id)
    if copies and request.args.get('force', '').lower() not in ('1', 'true'):
        return jsonify({'error': f"{copies} test cop{'y' if copies == 1 else 'ies'} of its replication provider "
                                 f"are not cleaned up yet: run the test cleanup first, or force=1 to leave "
                                 f"them behind", 'code': 'SR_TEST_COPIES_LEFT'}), 409

    # MK Dec 2026 (#806) - a guest failed over has a copy at the source the plan keeps from
    # running; without the plan nothing would. Fail back or discard first, or force with the
    # plan's name typed
    moved = [v for v in _get_plan_vms(plan_id) if v.get('failed_over')]
    if moved:
        refused = _refuse_unless_forced(plan, moved)
        if refused:
            return refused
        denied = _lacks_to_detach(plan, moved)
        if denied:
            return denied

    db = get_db()
    held = sum(_release_held_replication(plan, vm) for vm in _get_plan_vms(plan_id))
    _detach_left_copies(plan, moved)
    db.execute('DELETE FROM site_recovery_vms WHERE plan_id = ?', (plan_id,))
    db.execute('DELETE FROM site_recovery_events WHERE plan_id = ?', (plan_id,))
    db.execute('DELETE FROM site_recovery_screenshots WHERE plan_id = ?', (plan_id,))
    db.execute('DELETE FROM site_recovery_plans WHERE id = ?', (plan_id,))

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.plan_deleted', f"Deleted recovery plan '{plan['name']}'"
              + (f", {held} replication job(s) of failed-over guests disabled" if held else '')
              + (f", {copies} test copies of its replication provider left behind" if copies else ''))

    return jsonify({'message': 'Plan deleted', 'replications_disabled': held})


# ---- CRUD: Protected VMs ----

@bp.route('/api/site-recovery/plans/<plan_id>/vms', methods=['GET'])
@require_auth(perms=['site_recovery.view'])
def list_plan_vms(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err

    # per-VM scope (BOLA sec-report) — same leak as get_plan_detail
    ok, err = _authz_plan_vms(plan)
    if not ok:
        return err

    return jsonify([_guest_view(v) for v in _get_plan_vms(plan_id)])


@bp.route('/api/site-recovery/plans/<plan_id>/vms', methods=['POST'])
@require_auth(perms=['site_recovery.manage'])
def add_plan_vm(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    # sec (audit): every other plan-mutating route gates the plan itself; this one only gated the
    # VM being added, so a scoped caller could inject their VM into another tenant's DR plan and
    # have it dragged along on the next failover.
    ok, err = _authz_plan_vms(plan)
    if not ok:
        return err

    data = request.json or {}
    if not data.get('vmid'):
        return jsonify({'error': 'vmid is required'}), 400
    try:
        data['vmid'] = int(data['vmid'])
    except (ValueError, TypeError):
        return jsonify({'error': 'vmid must be a number'}), 400

    # MK May 2026 (#477 port) — VM-level ACL gate on top of cluster-level above.
    # Without this a user with cluster-view but no specific-VM access could add
    # the VM to a recovery plan and trigger an authorized failover/test against
    # a VM they shouldn't touch.
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    user = build_authz_user(request.session['user'], request.session)
    vm_type = data.get('vm_type', 'qemu')
    # MK Nov 2026 - stored with the guest and put into the API paths of every failover and
    # test run: one of the two guest types, nothing that would add to such a path
    if vm_type not in ('qemu', 'lxc'):
        return jsonify({'error': 'vm_type is qemu or lxc'}), 400
    if not user_can_access_vm(user, plan['source_cluster'], data['vmid'], 'vm.view', vm_type):
        return jsonify({'error': 'Access denied: you do not have permission to add this VM to the plan'}), 403

    _jerr = _replication_job_refusal(plan, data['vmid'], data.get('replication_job_id'))
    if _jerr:
        return jsonify({'error': _jerr}), 400
    try:
        provider_ref = _provider_ref_text(data.get('provider_ref', ''))
    except ValueError as exc:
        return jsonify({'error': str(exc)}), 400
    if provider_ref:
        refused = _provider_ref_refusal(user)
        if refused:
            return refused

    vm_id = str(uuid.uuid4())[:8]
    db = get_db()

    # check for duplicate
    exists = db.query_one('SELECT id FROM site_recovery_vms WHERE plan_id = ? AND vmid = ?',
                          (plan_id, data['vmid']))
    if exists:
        return jsonify({'error': f"VM {data['vmid']} already in this plan"}), 409

    db.execute('''INSERT INTO site_recovery_vms
        (id, plan_id, vmid, vm_name, vm_type, boot_group, boot_delay, replication_job_id, notes,
         provider_ref)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
        (vm_id, plan_id, data['vmid'], data.get('vm_name', ''),
         data.get('vm_type', 'qemu'), data.get('boot_group', 0),
         data.get('boot_delay', 30), data.get('replication_job_id', ''),
         data.get('notes', ''), provider_ref))

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.vm_added', f"VM {data['vmid']} added to plan '{plan['name']}'")

    return jsonify({'id': vm_id, 'message': 'VM added to plan'}), 201


@bp.route('/api/site-recovery/plans/<plan_id>/vms/<vm_id>', methods=['PUT'])
@require_auth(perms=['site_recovery.manage'])
def update_plan_vm(plan_id, vm_id):
    # First get the plan to check cluster access
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    ok, err = _authz_plan_vms(plan)   # sec (audit): per-VM gate, matching the read/failover routes
    if not ok:
        return err

    db = get_db()
    row = db.query_one('SELECT * FROM site_recovery_vms WHERE id = ? AND plan_id = ?', (vm_id, plan_id))
    if not row:
        return jsonify({'error': 'VM not found in plan'}), 404

    data = request.json or {}
    if 'replication_job_id' in data:
        _jerr = _replication_job_refusal(plan, row['vmid'], data['replication_job_id'])
        if _jerr:
            return jsonify({'error': _jerr}), 400
    if 'provider_ref' in data:
        from pegaprox.utils.auth import build_authz_user
        refused = _provider_ref_refusal(build_authz_user(request.session['user'], request.session))
        if refused:
            return refused
    allowed = {'boot_group', 'boot_delay', 'replication_job_id', 'notes', 'vm_name', 'provider_ref'}
    updates = []
    params = []
    ref_moves = False
    for key in allowed:
        if key in data:
            value = data[key]
            if key == 'provider_ref':
                try:
                    value = _provider_ref_text(value)
                except ValueError as exc:
                    return jsonify({'error': str(exc)}), 400
                ref_moves = _ref_object(value) != _ref_object(row['provider_ref'])
            updates.append(f"{key} = ?")
            params.append(value)
    if ref_moves:
        # MK Dec 2026 - the failback asks the provider about the reference the promote went by:
        # a new one is not taken while the guest is failed over or a run of the plan is on
        refused = _ref_change_refusal(plan, row)
        if refused:
            return refused
    if updates:
        params.append(vm_id)
        # the mark may go in between the check and this write: the write asks again
        held = " AND COALESCE(failed_over, '') = '' AND COALESCE(sr_phase, '') = ''" if ref_moves else ''
        cur = db.conn.cursor()
        cur.execute(f"UPDATE site_recovery_vms SET {', '.join(updates)} WHERE id = ?{held}", params)
        db.conn.commit()
        if ref_moves and cur.rowcount != 1:
            return jsonify({'error': 'provider_ref is not changed while the guest is failed over'}), 409

        usr = getattr(request, 'session', {}).get('user', 'system')
        log_audit(usr, 'site_recovery.vm_updated', f"VM {row['vmid']} config changed in plan {plan_id}")

    return jsonify({'message': 'VM updated'})


@bp.route('/api/site-recovery/plans/<plan_id>/vms/<vm_id>', methods=['DELETE'])
@require_auth(perms=['site_recovery.manage'])
def remove_plan_vm(plan_id, vm_id):
    # First get the plan to check cluster access
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    ok, err = _authz_plan_vms(plan)   # sec (audit): per-VM gate, matching the read/failover routes
    if not ok:
        return err

    db = get_db()
    row = db.query_one('SELECT * FROM site_recovery_vms WHERE id = ? AND plan_id = ?', (vm_id, plan_id))
    if row and row['failed_over']:
        refused = _refuse_unless_forced(plan, [dict(row)])
        if refused:
            return refused
        denied = _lacks_to_detach(plan, [dict(row)])
        if denied:
            return denied
    held = _release_held_replication(plan, dict(row)) if row else 0
    if row and row['failed_over']:
        _detach_left_copies(plan, [dict(row)])
    db.execute('DELETE FROM site_recovery_vms WHERE id = ? AND plan_id = ?', (vm_id, plan_id))

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.vm_removed', f"VM {row['vmid'] if row else vm_id} removed from plan {plan_id}"
              + (f", {held} replication job(s) of the failed-over guest disabled" if held else ''))

    return jsonify({'message': 'VM removed from plan'})


# ---- Actions ----

@bp.route('/api/site-recovery/plans/<plan_id>/readiness', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def check_readiness(plan_id):
    """Pre-validate that failover can succeed"""
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    ok, err = _authz_plan_vms(plan)   # sec (audit): per-VM gate, matching the read/failover routes
    if not ok:
        return err
    refused = _incus_plan_refusal(plan)
    if refused:
        return refused

    issues = []
    vms = _get_plan_vms(plan_id)

    # check source cluster connected
    src_mgr = cluster_managers.get(plan['source_cluster'])
    if not src_mgr:
        issues.append({'severity': 'error', 'msg': f"Source cluster '{plan['source_cluster']}' not found"})
    elif not src_mgr.is_connected:
        issues.append({'severity': 'warning', 'msg': 'Source cluster not connected (emergency failover only)'})

    # check target cluster connected
    tgt_mgr = cluster_managers.get(plan['target_cluster'])
    if not tgt_mgr:
        issues.append({'severity': 'error', 'msg': f"Target cluster '{plan['target_cluster']}' not found"})
    elif not tgt_mgr.is_connected:
        issues.append({'severity': 'error', 'msg': 'Target cluster not connected'})

    if not vms:
        issues.append({'severity': 'warning', 'msg': 'No VMs in recovery plan'})

    # check replication status per VM. An external plan asks its provider instead of a copy job.
    db = get_db()
    src_up = bool(src_mgr and src_mgr.is_connected)
    from pegaprox.core.replication_providers import plan_is_external
    from pegaprox.background.site_recovery import _external_issues
    if plan_is_external(plan):
        # A failed-over guest is not refreshed, so its cached link is not a
        # readiness signal. The note in the loop is the same one a native plan gets.
        issues.extend(_external_issues(plan, [vm for vm in vms if not vm.get('failed_over')]))
    for vm in vms:
        if vm.get('failed_over'):
            # its replication is held until it is failed back, so its age says nothing here
            issues.append({'severity': 'info', 'msg': f"VM {vm['vmid']}: failed over ({vm['failed_over']}), "
                                                      f"replication waits for its failback"})
            # MK Dec 2026 (#806) - and what is owed to its copy at the source
            fs = _guest_view(dict(vm)).get('fence_state')
            if fs == 'failed' or (fs == 'owed' and src_up):
                issues.append({'severity': 'error', 'msg': f"VM {vm['vmid']}: its copy at the source is not fenced"
                               + (f" ({vm.get('fence_note')})" if vm.get('fence_note') else '')})
            elif fs == 'review':
                issues.append({'severity': 'warning', 'msg': f"VM {vm['vmid']}: failed over by an earlier version, "
                                                             f"say which copy counts"})
            elif fs == 'owed':
                issues.append({'severity': 'info', 'msg': f"VM {vm['vmid']}: its copy at the source is fenced "
                                                          f"once the source cluster is back"})
            if vm.get('source_diverged'):
                issues.append({'severity': 'error', 'msg': f"VM {vm['vmid']}: both copies took writes after the "
                                                           f"failover (the source copy ran through it)"})
            continue
        if plan_is_external(plan):
            continue
        if vm.get('replication_job_id'):
            repl = db.query_one('SELECT last_run, last_status, enabled FROM cross_cluster_replications WHERE id = ?',
                                (vm['replication_job_id'],))
            if not repl:
                issues.append({'severity': 'warning', 'msg': f"VM {vm['vmid']}: replication job not found"})
            elif repl['last_status'] == 'error':
                issues.append({'severity': 'error', 'msg': f"VM {vm['vmid']}: last replication failed"})
            elif not repl['enabled']:
                issues.append({'severity': 'warning', 'msg': f"VM {vm['vmid']}: replication job disabled"})
        else:
            issues.append({'severity': 'info', 'msg': f"VM {vm['vmid']}: no replication job linked"})
    # MK Nov 2026 - the replica an emergency failover starts: one it cannot tell apart is
    # refused there, so it is said here. An external plan has no pre-seeded replica,
    # so another guest's native jobs must not make this check fail.
    if not plan_is_external(plan):
        from pegaprox.background.site_recovery import replica_vmids
        for vmid, (_there, why) in replica_vmids(plan, [v for v in vms if not v.get('failed_over')]).items():
            if why:
                issues.append({'severity': 'error', 'msg': f"VM {vmid}: {why}"})

    # a source cluster leased to another instance: no fence can be written from here
    try:
        from pegaprox.core import federation as _fed
        if _fed.enabled() and not _fed.worker_takes_writes_for(plan['source_cluster']):
            issues.append({'severity': 'warning', 'msg': 'Another PegaProx instance holds the federation lease '
                                                         'on the source cluster: the copies left there after a '
                                                         'failover are fenced from there only'})
    except Exception:
        pass

    # check target resources (basic: is there enough RAM?)
    # MK Apr 2026 (#350) — get_node_status() returns mem_total/mem_used, not the
    # /cluster/resources field names maxmem/mem. The old code subtracted two
    # always-missing keys → 0 → warning fired even on clusters with 13G+ free.
    if tgt_mgr and tgt_mgr.is_connected:
        try:
            node_status = tgt_mgr.get_node_status()
            if node_status:
                total_mem_free = sum(
                    d.get('mem_total', 0) - d.get('mem_used', 0)
                    for d in node_status.values()
                    if d.get('status') == 'online'
                )
                if total_mem_free < 2 * 1024**3:  # less than 2GB free
                    issues.append({'severity': 'warning', 'msg': 'Target cluster has less than 2GB free memory'})
        except Exception:
            pass

    # check network mappings
    net_maps = plan.get('network_mappings', {})
    stor_maps = plan.get('storage_mappings', {})
    if not net_maps:
        issues.append({'severity': 'info', 'msg': 'No network mappings configured (VMs will keep original bridge names)'})

    # NS 2026-04-24 — actually verify mapping targets exist on target cluster.
    # Root cause of most mid-flight failover crashes: admin typo'd a storage name
    # like `local_lvm` → `local-lvmm`. Proxmox doesn't check until migration starts.
    if tgt_mgr and tgt_mgr.is_connected:
        try:
            from pegaprox.background.site_recovery import validate_mappings
            issues.extend(validate_mappings(tgt_mgr, stor_maps, net_maps))
        except Exception as e:
            issues.append({'severity': 'warning', 'msg': f'Mapping validation failed to run: {e}'})

    # update last readiness check timestamp
    now = datetime.utcnow().isoformat()
    db.execute('UPDATE site_recovery_plans SET last_readiness_check = ?, updated_at = ? WHERE id = ?',
               (now, now, plan_id))

    has_errors = any(i['severity'] == 'error' for i in issues)
    status = 'failed' if has_errors else 'passed'
    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.readiness_check',
              f"Readiness of plan '{_sl(plan['name'])}': {status}, {sum(1 for i in issues if i['severity'] == 'error')} "
              f"error(s), {len(issues)} issue(s)")

    return jsonify({
        'status': status,
        'issues': issues,
        'vm_count': len(vms),
        'checked_at': now
    })


@bp.route('/api/site-recovery/plans/<plan_id>/failover', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def execute_planned_failover(plan_id):
    """Graceful planned failover - source must be reachable"""
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err

    # per-VM scope (BOLA sec-report): cluster reach isn't enough — the caller must
    # be scoped to every VM in the plan before we drive an authorized failover.
    ok, err = _authz_plan_vms(plan, starts_vms=True, moves_vms=True)
    if not ok:
        return err
    refused = _incus_plan_refusal(plan)
    if refused:
        return refused

    if plan['status'] in ('running', 'cancelling'):
        return jsonify({'error': 'Failover already in progress'}), 409
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    # MK Nov 2026 - a planned failover stops guests at the source and starts them at the
    # target: both need this instance's federation lease before anything starts
    refused = _refuse_unleased(plan['source_cluster'], plan['target_cluster'])
    if refused:
        return refused

    src_mgr = cluster_managers.get(plan['source_cluster'])
    tgt_mgr = cluster_managers.get(plan['target_cluster'])
    if not src_mgr or not src_mgr.is_connected:
        return jsonify({'error': 'Source cluster not reachable. Use emergency failover instead.'}), 503
    if not tgt_mgr or not tgt_mgr.is_connected:
        return jsonify({'error': 'Target cluster not reachable'}), 503

    vms = _get_plan_vms(plan_id)
    if not vms:
        return jsonify({'error': 'No VMs in plan'}), 400
    # the worker passes over a guest failed over already; with none left there is nothing to do
    if all(v.get('failed_over') for v in vms):
        return jsonify({'error': 'Every guest of this plan is failed over already'}), 409

    # MK May 2026 (#413 layer 5) - was `WHERE status = 'ready'` which broke the moment
    # a plan had been failed-over once before: a successful run sets status='completed',
    # which is non-'ready', so the next click rowcount=0 → 409 "concurrent failover".
    # @blackshocks hit this after his first test passed. Accept the three terminal
    # states so a plan can be re-run; concurrent-state-protection is still done by
    # the 'running' check above + this UPDATE's narrow set.
    db = get_db()
    now = datetime.utcnow().isoformat()
    cur = db.conn.cursor()
    cur.execute(
        "UPDATE site_recovery_plans SET status = 'running', updated_at = ? "
        "WHERE id = ? AND status IN ('ready', 'completed', 'failed')",
        (now, plan_id)
    )
    db.conn.commit()
    if cur.rowcount != 1:
        fresh = _get_plan(plan_id)
        actual = (fresh or {}).get('status', 'unknown')
        return jsonify({'error': f"Cannot start failover — plan is in state '{actual}' (need ready/completed/failed)"}), 409

    from pegaprox.background.site_recovery import execute_failover
    if _safe_spawn_failover(execute_failover, plan_id, 'planned', _approved_vmids(plan)) is False:
        return _held_elsewhere(plan_id, 'running', plan['status'])

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.failover', f"Planned failover started: {plan['name']}")

    return jsonify({'message': 'Planned failover started', 'status': 'running'})


def _refuse_unleased(*cluster_ids):
    """409 FED_NO_LEASE for the first of `cluster_ids` this instance holds no federation
    lease on, before a run marks the plan and starts: the worker would only fail at its
    first write and report the run as failed. None otherwise, and while the federation is
    off."""
    from pegaprox.api.federation import refuse_unleased
    for cid in cluster_ids:
        refused = refuse_unleased(cid, f'cluster {cid}')
        if refused:
            return refused
    return None


@bp.route('/api/site-recovery/plans/<plan_id>/emergency', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def execute_emergency_failover(plan_id):
    """Emergency failover - source may be unreachable

    An optional body {"vmids": [...]} fails over only those guests of the plan; the
    others stay at the source and keep replicating."""
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err

    # per-VM scope (BOLA sec-report): scoped caller must be scoped to every plan VM
    ok, err = _authz_plan_vms(plan, starts_vms=True)
    if not ok:
        return err
    refused = _incus_plan_refusal(plan)
    if refused:
        return refused
    picked, err = _picked_vmids(plan)
    if err:
        return err

    if plan['status'] in ('running', 'cancelling'):
        return jsonify({'error': 'Failover already in progress'}), 409
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    # the replicas start on the target: its lease before the plan is marked running. The
    # source is not asked - it may be the site that is gone
    refused = _refuse_unleased(plan['target_cluster'])
    if refused:
        return refused

    tgt_mgr = cluster_managers.get(plan['target_cluster'])
    if not tgt_mgr or not tgt_mgr.is_connected:
        return jsonify({'error': 'Target cluster not reachable'}), 503

    vms = _get_plan_vms(plan_id)
    if not vms:
        return jsonify({'error': 'No VMs in plan'}), 400
    moved = {int(v['vmid']) for v in vms if v.get('failed_over')}
    if picked is not None:
        again = [v for v in picked if v in moved]
        if again:
            return jsonify({'error': f'Failed over already: {_vmid_list(again)}'}), 409
    elif len(moved) >= len(vms):
        return jsonify({'error': 'Every guest of this plan is failed over already'}), 409

    # MK May 2026 (#413 layer 5) - mirror the planned-failover relaxation: a successful
    # prior emergency leaves status='completed', which `WHERE status='ready'` rejected.
    db = get_db()
    now = datetime.utcnow().isoformat()
    cur = db.conn.cursor()
    cur.execute(
        "UPDATE site_recovery_plans SET status = 'running', updated_at = ? "
        "WHERE id = ? AND status IN ('ready', 'completed', 'failed')",
        (now, plan_id)
    )
    db.conn.commit()
    if cur.rowcount != 1:
        fresh = _get_plan(plan_id)
        actual = (fresh or {}).get('status', 'unknown')
        return jsonify({'error': f"Cannot start emergency failover — plan is in state '{actual}' (need ready/completed/failed)"}), 409

    from pegaprox.background.site_recovery import execute_failover
    if _safe_spawn_failover(execute_failover, plan_id, 'emergency', _approved_vmids(plan), picked) is False:
        return _held_elsewhere(plan_id, 'running', plan['status'])

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.emergency', f"Emergency failover started: {plan['name']}"
              + (f" (guests {_vmid_list(picked)})" if picked is not None else ''))

    return jsonify({'message': 'Emergency failover started', 'status': 'running', 'vmids': picked})


def _test_vmid_range(user):
    """((start, end) the test clones are numbered in, or None; a refusal or None). A caller
    no admin whose tenant has a VMID range gets the clones inside it, as a clone does; an
    admin and a tenant without a range keep the replica's VMID + 90000. MK Jan 2027"""
    from pegaprox.core import target_vmid
    from pegaprox.utils.rbac import TenantRangeUnknown
    try:
        start, end, strict = target_vmid.caller_range(user)
    except TenantRangeUnknown:
        return None, (jsonify({'error': 'Cannot verify the tenant VMID range right now - '
                                        'check the server logs'}), 403)
    return ((start, end) if strict else None), None


def _test_clone_adds(plan, tgt_mgr):
    """What a test adds to the tenant on the target: one guest the size of its replica for
    each guest of the plan the worker clones (approved, not failed over, not another plan's,
    its replica found). On an external plan the provider builds a test guest for each of
    them, the size of the source guest (its copy is the provider's, not in the guest list).
    None where it clones nothing. MK Jan 2027"""
    from pegaprox.api.helpers import guest_size
    from pegaprox.background.site_recovery import replica_vmids, taken_by_another_plan
    from pegaprox.core.replication_providers import plan_is_external
    approved = {str(v) for v in _approved_vmids(plan)}
    vms = [v for v in _get_plan_vms(plan['id']) if str(v.get('vmid')) in approved
           and not v.get('failed_over') and not taken_by_another_plan(plan, v)]
    external = plan_is_external(plan)
    src_mgr = cluster_managers.get(plan.get('source_cluster')) if external else None
    replicas = {} if external else replica_vmids(plan, vms)
    adds = {'vms': 0, 'cores': 0, 'memory_gb': 0.0, 'disk_gb': 0.0}
    for vm in vms:
        if external:
            size = guest_size(src_mgr, '', vm.get('vm_type') or 'qemu', vm['vmid']) if src_mgr is not None else {}
            adds['vms'] += 1
            for dim in ('cores', 'memory_gb', 'disk_gb'):
                adds[dim] += size.get(dim) or 0
            continue
        there, why = replicas[int(vm['vmid'])]
        if why:
            continue
        size = guest_size(tgt_mgr, '', vm.get('vm_type') or 'qemu', there)
        adds['vms'] += 1
        for dim in ('cores', 'memory_gb', 'disk_gb'):
            adds[dim] += size.get(dim) or 0
    return adds if adds['vms'] else None


@bp.route('/api/site-recovery/plans/<plan_id>/test', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def execute_test_failover(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err

    # per-VM scope (BOLA sec-report): scoped caller must be scoped to every plan VM
    ok, err = _authz_plan_vms(plan, starts_vms=True)
    if not ok:
        return err
    refused = _incus_plan_refusal(plan)
    if refused:
        return refused

    if plan['status'] in ('running', 'testing', 'cancelling'):
        return jsonify({'error': 'Action already in progress'}), 409
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    # MK Dec 2026 (#806) - a failed-over guest's copy on the target is the running guest: a
    # test would clone and start its twin
    _vms = _get_plan_vms(plan_id)
    if _vms and all(v.get('failed_over') for v in _vms):
        return jsonify({'error': 'Every guest of this plan is failed over: their copies on the target are '
                                 'the running guests, a test would start their twins', 'code': 'SR_FAILED_OVER'}), 409
    # the test clones are made and started on the target
    refused = _refuse_unleased(plan['target_cluster'])
    if refused:
        return refused

    tgt_mgr = cluster_managers.get(plan['target_cluster'])
    if not tgt_mgr or not tgt_mgr.is_connected:
        return jsonify({'error': 'Target cluster not reachable'}), 503

    # MK Jan 2027 - a test clone is a new guest on the target until the cleanup. As one made
    # by the clone route it counts against the tenant quota and takes a VMID of the tenant's
    # range: + 90000 left the range, and the quota was never asked
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import tenant_quota_gate, quota_hold_alive
    user = build_authz_user(request.session['user'], request.session)
    vmid_range, refused = _test_vmid_range(user)
    if refused:
        return refused
    refused, quota_warning = tenant_quota_gate(
        user, f"test failover of plan {plan['name']}", lambda: _test_clone_adds(plan, tgt_mgr),
        cluster=getattr(getattr(tgt_mgr, 'config', None), 'name', plan['target_cluster']),
        # no VMIDs: the worker picks them
        hold={'cluster_id': plan['target_cluster']})
    if refused:
        return refused

    db = get_db()
    now = datetime.utcnow().isoformat()
    # one claim, as the failover routes make theirs: two requests at once start one test
    cur = db.conn.cursor()
    cur.execute("UPDATE site_recovery_plans SET status = 'testing', updated_at = ? "
                "WHERE id = ? AND status IN ('ready', 'completed', 'failed')", (now, plan_id))
    db.conn.commit()
    if cur.rowcount != 1:
        return jsonify({'error': 'Action already in progress'}), 409

    from pegaprox.background.site_recovery import execute_test_failover, run_alive
    if _safe_spawn_failover(execute_test_failover, plan_id, _console_vmids(plan), _approved_vmids(plan),
                            plan['status'], vmid_range) is False:
        return _held_elsewhere(plan_id, 'testing', plan['status'])
    # held while the worker clones; after that the clones are guests the cluster lists
    quota_hold_alive(alive=lambda: run_alive(plan_id) == 'test')

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.test', f"Test failover started: {plan['name']}")

    return jsonify({'message': 'Test failover started', 'status': 'testing',
                    **({'quota_warning': quota_warning} if quota_warning else {})})


@bp.route('/api/site-recovery/plans/<plan_id>/test/cleanup', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def cleanup_test_failover(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    # MK Jan 2027 - taking a test down stops and deletes its clones on the target: it asks
    # what starting one asks (vm.start for a confined caller, not confined on the target)
    ok, err = _authz_plan_vms(plan, starts_vms=True)
    if not ok:
        return err
    # MK Oct 2026 - not beside a run of the plan: a failover's state would be set back to
    # ready under it, a test still cloning would leave its last clones behind
    if plan['status'] in ('running', 'cancelling'):
        return jsonify({'error': 'A failover of this plan is under way'}), 409
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    # the test clones are stopped and deleted on the target
    refused = _refuse_unleased(plan['target_cluster'])
    if refused:
        return refused

    from pegaprox.background.site_recovery import cleanup_test
    if _safe_spawn_failover(cleanup_test, plan_id) is False:
        return _held_elsewhere(plan_id)

    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.test_cleanup', f"Test cleanup started: {plan['name']}")

    return jsonify({'message': 'Test cleanup started'})


@bp.route('/api/site-recovery/plans/<plan_id>/failback', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def execute_failback(plan_id):
    """Reverse direction - migrate VMs back to original source

    Only guests that are failed over go back: all of them, or the ones a body
    {"vmids": [...]} names. A guest whose two copies both took writes goes only when
    accept_diverged_vmids names it (400 SR_DIVERGED with the vmids that lack it)."""
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err

    # NS Jan 2027 - the SOURCE, where a failback lands the guests and whatever their
    # mappings point at. The per-guest check below asks about a failed-over guest on the
    # target, so nothing asked a caller confined on the source. Such a caller may not place
    # a workload there, the rule the failover and the cross-cluster migration apply to where
    # they land.
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.api.helpers import caller_is_scoped
    if caller_is_scoped(build_authz_user(request.session['user'], request.session), plan['source_cluster']):
        return jsonify({'error': 'Access denied: you are not authorized to place '
                                 'workloads on the source cluster'}), 403
    # per-VM scope (BOLA sec-report): scoped caller must be scoped to every plan VM.
    # NS Jan 2027 - the run migrates each guest back with delete=1, so what the planned
    # failover asks, of the whole plan even when the body picks single guests
    ok, err = _authz_plan_vms(plan, starts_vms=True, moves_vms=True)
    if not ok:
        return err
    refused = _incus_plan_refusal(plan)
    if refused:
        return refused
    picked, err = _picked_vmids(plan)
    if err:
        return err

    if plan['status'] in ('running', 'cancelling'):
        return jsonify({'error': 'Action already in progress'}), 409
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    # the guests go back from the target to the source: a write on both
    refused = _refuse_unleased(plan['source_cluster'], plan['target_cluster'])
    if refused:
        return refused

    # MK Oct 2026 - per guest: a guest still at the source has no copy to bring home, and
    # migrating its replica over it is what the worker refuses anyway
    rows = {int(v['vmid']): _guest_view(v) for v in _get_plan_vms(plan_id) if v.get('failed_over')}
    moved = set(rows)
    if picked is not None:
        home = [v for v in picked if v not in moved]
        if home:
            return jsonify({'error': f'Not failed over: {_vmid_list(home)}'}), 409
    elif not moved:
        return jsonify({'error': 'No guest of this plan is failed over'}), 409
    going = [rows[v] for v in (picked if picked is not None else sorted(moved))]
    body = request.get_json(silent=True, force=True) or {}
    if not isinstance(body, dict):
        body = {}
    # MK Dec 2026 (#806) - PegaProx deletes the stale copy at home itself now, so it has to
    # have seen it fenced; a guest whose two copies both took writes is acknowledged apart
    from pegaprox.background.site_recovery import failback_refusal
    not_fenced = [v['vmid'] for v in going if failback_refusal(v)]
    if not_fenced:
        return jsonify({'error': f"The copies at the source of {_vmid_list(not_fenced)} are not seen fenced yet: "
                                 f"{failback_refusal(rows[not_fenced[0]])}",
                        'code': 'SR_SOURCE_NOT_FENCED', 'vmids': not_fenced}), 409
    replaced = [v['vmid'] for v in going if v.get('fence_state') == 'fenced']
    if replaced and body.get('confirm') != plan['name']:
        return jsonify({'error': f"The stale copies of {_vmid_list(replaced)} at the source are deleted by the "
                                 f"failback: type the plan's name to confirm", 'code': 'SR_CONFIRM',
                        'vmids': replaced}), 400
    diverged = _diverged_unacknowledged(body, [v['vmid'] for v in going if v.get('source_diverged')])
    if diverged:
        return jsonify({'error': f"Both copies of {_vmid_list(diverged)} took writes after the failover; the "
                                 f"failback keeps the one on the target and deletes the other. Acknowledge each "
                                 f"in accept_diverged_vmids", 'code': 'SR_DIVERGED', 'vmids': diverged}), 400
    offline = body.get('offline') is True
    from pegaprox.core.replication_providers import plan_is_external
    if plan_is_external(plan):
        # MK Dec 2026 - an external failback deletes nothing: it undoes the fence of the copies
        # at home (config and HA back), and stops and detaches the provider's copies on the DR
        # site (onboot off, retagged) as a fence would
        denied = _lacks_on_guests(plan['source_cluster'], replaced, 'vm.config', _kinds(going))
        if not denied:
            dr = {int(v.get('failed_over_vmid') or v['vmid']): ('lxc' if v.get('vm_type') == 'lxc' else 'qemu')
                  for v in going}
            denied = _lacks_on_guests(plan['target_cluster'], list(dr), FENCE_PERMS, dr)
    else:
        # the failback deletes the copies at home: vm.delete on each, for every caller
        denied = _lacks_on_guests(plan['source_cluster'], replaced, 'vm.delete')
    if denied:
        return denied

    # for failback, the original target is now source and vice versa
    original_src = cluster_managers.get(plan['source_cluster'])
    original_tgt = cluster_managers.get(plan['target_cluster'])
    if not original_src or not original_src.is_connected:
        return jsonify({'error': 'Original source cluster not reachable (needed for failback)'}), 503
    if not original_tgt or not original_tgt.is_connected:
        return jsonify({'error': 'Current cluster (original target) not reachable'}), 503

    db = get_db()
    now = datetime.utcnow().isoformat()
    # the claim the failover routes make: it was a plain write, so a failback raced a
    # failover started in the same moment
    cur = db.conn.cursor()
    cur.execute("UPDATE site_recovery_plans SET status = 'running', updated_at = ? "
                "WHERE id = ? AND status IN ('ready', 'completed', 'failed')", (now, plan_id))
    db.conn.commit()
    if cur.rowcount != 1:
        return jsonify({'error': 'Action already in progress'}), 409

    from pegaprox.background.site_recovery import execute_failover
    usr = getattr(request, 'session', {}).get('user', 'system')
    if _safe_spawn_failover(execute_failover, plan_id, 'failback', _approved_vmids(plan), picked, offline,
                            usr) is False:
        return _held_elsewhere(plan_id, 'running', plan['status'])

    log_audit(usr, 'site_recovery.failback', f"Failback started: {plan['name']}"
              + (f" (guests {_vmid_list(picked)})" if picked is not None else '')
              # the worker audits each delete once PVE confirmed it (site_recovery.stale_copy_deleted)
              + (f", stale copies at the source to replace: {_vmid_list(replaced)}" if replaced else '')
              + (', offline' if offline else ''))

    return jsonify({'message': 'Failback started', 'status': 'running', 'vmids': picked})


@bp.route('/api/site-recovery/plans/<plan_id>/cancel', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def cancel_action(plan_id):
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    # MK Jan 2027 - stopping a run, a failover another operator started as well, asks what
    # starting one asks, not the vm.view of the read routes
    ok, err = _authz_plan_vms(plan, starts_vms=True)
    if not ok:
        return err

    if plan['status'] not in ('running', 'testing', 'cancelling'):
        return jsonify({'error': 'No active action to cancel'}), 409
    prev_status = plan['status']
    db = get_db()
    usr = getattr(request, 'session', {}).get('user', 'system')
    # MK Oct 2026 - a run under way is asked to stop before its next guest, and its worker
    # sets the plan's state when it is through; until then the plan reads 'cancelling' and
    # nothing else starts on it. Writing 'ready' at once let a second run start over it
    from pegaprox.background.site_recovery import ask_to_stop
    if ask_to_stop(plan_id):
        if prev_status == 'running':
            db.execute("UPDATE site_recovery_plans SET status = 'cancelling', updated_at = ? "
                       "WHERE id = ? AND status = 'running'", (datetime.utcnow().isoformat(), plan_id))
        log_audit(usr, 'site_recovery.cancelled',
                  f"Asked the {prev_status} action on plan '{plan['name']}' to stop before its next guest")
        return jsonify({'message': 'The run stops before its next guest'
                                   + ('; clean up the test afterwards' if prev_status == 'testing' else ''),
                        'status': 'cancelling' if prev_status == 'running' else prev_status}), 202
    # nothing runs for it here: a test that is through cloning, or a state a restart left
    db.execute("UPDATE site_recovery_plans SET status = 'ready', updated_at = ? WHERE id = ?",
               (datetime.utcnow().isoformat(), plan_id))
    log_audit(usr, 'site_recovery.cancelled', f"Cancelled {prev_status} action on plan '{plan['name']}'")

    return jsonify({'message': 'Action cancelled'})


# ---- Which copy counts (#806) ----

def _refuse_unless_forced(plan, moved):
    """409 while guests of `plan` are failed over, unless ?force=1 and the plan's name typed
    as confirm (query or body). None when the caller forced it."""
    force = request.args.get('force', '').lower() in ('1', 'true')
    body = request.get_json(silent=True) or {}
    confirm = request.args.get('confirm') or (body.get('confirm') if isinstance(body, dict) else None)
    if force and confirm == plan['name']:
        logging.warning(f"[SR] plan '{_sl(plan['name'])}': {len(moved)} failed-over guest(s) leave it by force")
        return None
    return jsonify({'error': f"{_vmid_list(v['vmid'] for v in moved)} failed over: fail back or discard first. "
                             f"Forcing it (force=1 with the plan's name as confirm) leaves the copies at the "
                             f"source without protection",
                    'code': 'SR_FAILED_OVER', 'vmids': [v['vmid'] for v in moved]}), 409


def _detach_left_copies(plan, moved):
    """A forced removal: copies seen fenced become detached ones (best effort, in the
    background), and a copy still owed is said loudly: nothing keeps it from running now."""
    if not moved:
        return
    usr = getattr(request, 'session', {}).get('user', 'system')
    owed = [v['vmid'] for v in moved if (v.get('fence_state') or 'owed') in ('owed', 'failed', 'review')]
    if owed:
        log_audit(usr, 'site_recovery.fence_dropped',
                  f"WARNING plan '{plan['name']}': the copies at the source of {_vmid_list(owed)} were not fenced "
                  f"and nothing keeps them from running now")
    fenced = [dict(v) for v in moved if v.get('fence_state') == 'fenced']
    if not fenced:
        return
    import gevent
    from pegaprox.core import ha

    def said(left, why):
        # MK Dec 2026 - the plan row that named the duty is gone by now: what did not go is
        # said where an admin looks. Such a copy keeps pegaprox-sr-fenced, and the start gate
        # asks for a confirmation before it starts one no plan holds (sr_fence.start_refusals)
        from pegaprox.background import sr_fence
        logging.warning(f"[SR] plan '{_sl(plan['name'])}': copies {left} not detached: {_sl(why)}")
        log_audit(usr, 'site_recovery.detach_failed',
                  f"WARNING plan '{plan['name']}': the copies at the source of {_vmid_list(left)} were not "
                  f"detached ({why}). They keep the tag {sr_fence.TAG_FENCED} and stay out of service; detach them "
                  f"by hand (out of PVE HA, the tag off)")

    def detach():
        from pegaprox.background import sr_fence
        site = sr_fence.Site(plan['source_cluster'])
        why = site.why_not()
        if why is None:
            try:
                site.read()
            except Exception as e:
                logging.warning(f"[SR] source of plan '{_sl(plan['name'])}' not read: {_sl(str(e))}")
                why = f"'{site.name}' could not be read"
        if why:
            said([v['vmid'] for v in fenced], why)
            return
        left = []
        for v in fenced:
            kind = 'lxc' if v.get('vm_type') == 'lxc' else 'qemu'
            g = site.guests.get(int(v['vmid']))
            if not g:
                continue
            try:
                cfg = site.config(g.get('node'), kind, v['vmid'])
                tags = [t for t in sr_fence._tags(cfg.get('tags')) if t != sr_fence.TAG_FENCED]
                tags.append(sr_fence.TAG_DETACHED)
                sid = f"{'ct' if kind == 'lxc' else 'vm'}:{int(v['vmid'])}"
                if sid in (site.ha or {}):
                    site.write('DELETE', f'/cluster/ha/resources/{sid}', what=f'HA off the detached copy of {v["vmid"]}')
                site.put_config(g.get('node'), kind, v['vmid'], {'tags': ';'.join(tags)},
                                what=f'detaching the copy of {v["vmid"]}')
            except Exception as e:
                logging.warning(f"[SR] the copy of {v['vmid']} was not detached: {e}")
                left.append(v['vmid'])
        sr_fence.forget_guest_list(plan['source_cluster'])
        if left:
            said(left, f"'{site.name}' refused the write")
    gevent.spawn(ha.as_job(detach, f"detaching the copies of plan {plan['id']}"))


def _lacks_on_guests(cluster_id, vmids, perm, kinds=None):
    """403 when the caller lacks `perm` on one of `vmids` of `cluster_id`. Asked of every
    caller, not only one confined to part of the cluster: site_recovery.failover lets a
    role fail over, and the copies a failback or a discard deletes (vm.delete) or detaches
    (vm.config) are guests like any other.

    MK Dec 2026 - perm may be a tuple, every one of them is asked (a fence stops the copy and
    changes its config); kinds is {vmid: 'qemu'|'lxc'} for the pool lookup."""
    if not vmids:
        return None
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    user = build_authz_user(request.session['user'], request.session)
    perms = (perm,) if isinstance(perm, str) else tuple(perm)
    for v in vmids:
        for p in perms:
            if not user_can_access_vm(user, cluster_id, int(v), p, (kinds or {}).get(int(v))):
                return jsonify({'error': f'Permission denied: {p} on {v}'}), 403
    return None


# what the fence pass does to a copy at the source: stops it, takes it out of PVE HA,
# turns onboot off and cuts its NICs
FENCE_PERMS = ('vm.stop', 'vm.config')


def _kinds(rows):
    return {int(v['vmid']): ('lxc' if v.get('vm_type') == 'lxc' else 'qemu') for v in rows}


def _lacks_to_detach(plan, moved):
    """A forced removal detaches the copies seen fenced at the source (_detach_left_copies):
    out of PVE HA and retagged, a config change on each one. MK Dec 2026"""
    fenced = [v for v in moved if v.get('fence_state') == 'fenced']
    return _lacks_on_guests(plan['source_cluster'], [v['vmid'] for v in fenced], 'vm.config', _kinds(fenced))


def _plan_gate(plan_id, starts_vms=False):
    """(plan, None) for a caller the plan routes let through, else (None, response)."""
    plan = _get_plan(plan_id)
    if not plan:
        return None, (jsonify({'error': 'Plan not found'}), 404)
    for cid in (plan['source_cluster'], plan['target_cluster']):
        ok, err = check_cluster_access(cid)
        if not ok:
            return None, err
    ok, err = _authz_plan_vms(plan, starts_vms=starts_vms)
    if not ok:
        return None, err
    return plan, None


def _picked_rows(plan, picked):
    rows = {int(v['vmid']): v for v in _get_plan_vms(plan['id'])}
    return [rows[v] for v in (picked if picked is not None else sorted(rows)) if v in rows]


@bp.route('/api/site-recovery/plans/<plan_id>/discard', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def discard_failed_over(plan_id):
    """The guests stay on the target for good. Body {vmids, mode: delete|keep, confirm:
    <plan name>, accept_diverged_vmids?: each guest whose copies both took writes, else 400
    SR_DIVERGED}: the copy at the source is deleted, or kept stopped and
    detached (tag pegaprox-sr-detached, out of PVE HA, onboot 0, NICs down); the guest
    leaves the plan and its replication job is switched off."""
    plan, err = _plan_gate(plan_id)
    if err:
        return err
    picked, err = _picked_vmids(plan)
    if err:
        return err
    if picked is None:
        return jsonify({'error': 'vmids names the guests to discard'}), 400
    body = request.get_json(silent=True, force=True) or {}
    if not isinstance(body, dict):
        return jsonify({'error': 'The body must be a JSON object'}), 400
    mode = body.get('mode')
    if mode not in ('delete', 'keep'):
        return jsonify({'error': 'mode is delete or keep'}), 400
    if body.get('confirm') != plan['name']:
        return jsonify({'error': "Type the plan's name to confirm", 'code': 'SR_CONFIRM'}), 400
    if plan['status'] in ('running', 'cancelling', 'testing'):
        return jsonify({'error': 'Action already in progress'}), 409
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    rows = [_guest_view(v) for v in _picked_rows(plan, picked)]
    home = [v['vmid'] for v in rows if not v.get('failed_over')]
    if home:
        return jsonify({'error': f'Not failed over: {_vmid_list(home)}'}), 409
    unseen = [v['vmid'] for v in rows if v.get('fence_state') not in ('fenced', 'gone')]
    if unseen:
        return jsonify({'error': f"The copies at the source of {_vmid_list(unseen)} are not seen fenced yet",
                        'code': 'SR_SOURCE_NOT_FENCED', 'vmids': unseen}), 409
    diverged = _diverged_unacknowledged(body, [v['vmid'] for v in rows if v.get('source_diverged')])
    if diverged:
        return jsonify({'error': f"Both copies of {_vmid_list(diverged)} took writes after the failover: "
                                 f"acknowledge each in accept_diverged_vmids", 'code': 'SR_DIVERGED',
                        'vmids': diverged}), 400
    if any(v.get('fence_state') != 'gone' for v in rows):
        src = cluster_managers.get(plan['source_cluster'])
        if not src or not src.is_connected:
            return jsonify({'error': 'The source cluster is not reachable'}), 503
        refused = _refuse_unleased(plan['source_cluster'])
        if refused:
            return refused
    denied = _lacks_on_guests(plan['source_cluster'], [v['vmid'] for v in rows if v.get('fence_state') == 'fenced'],
                              'vm.delete' if mode == 'delete' else 'vm.config')
    if denied:
        return denied
    db = get_db()
    cur = db.conn.cursor()
    cur.execute("UPDATE site_recovery_plans SET status = 'running', updated_at = ? "
                "WHERE id = ? AND status IN ('ready', 'completed', 'failed')", (datetime.utcnow().isoformat(), plan_id))
    db.conn.commit()
    if cur.rowcount != 1:
        return jsonify({'error': 'Action already in progress'}), 409
    usr = getattr(request, 'session', {}).get('user', 'system')
    from pegaprox.background.site_recovery import execute_discard
    if _safe_spawn_failover(execute_discard, plan_id, [v['vmid'] for v in rows], mode, usr, plan['status']) is False:
        return _held_elsewhere(plan_id, 'running', plan['status'])
    log_audit(usr, 'site_recovery.discard_started',
              f"Discard ({mode}) started on plan '{plan['name']}': {_vmid_list(v['vmid'] for v in rows)}")
    return jsonify({'message': 'Discard started', 'status': 'running', 'vmids': [v['vmid'] for v in rows]})


@bp.route('/api/site-recovery/plans/<plan_id>/authority', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def set_authority(plan_id):
    """Which copy counts, said by an admin. Body {vmids, side: target|source, confirm}.
    target: a mark from an earlier version (review) is confirmed, its copy at the source
    gets fenced. source: the failover is undone - only for a copy on the target that never
    started (an interrupted run, a click by mistake), or a review mark whose copy there is
    stopped; the copy at the source is released from its fence."""
    plan, err = _plan_gate(plan_id)
    if err:
        return err
    picked, err = _picked_vmids(plan)
    if err:
        return err
    if picked is None:
        return jsonify({'error': 'vmids names the guests'}), 400
    body = request.get_json(silent=True, force=True) or {}
    side = body.get('side')
    if side not in ('target', 'source'):
        return jsonify({'error': 'side is target or source'}), 400
    if body.get('confirm') != plan['name']:
        return jsonify({'error': "Type the plan's name to confirm", 'code': 'SR_CONFIRM'}), 400
    if plan['status'] in ('running', 'cancelling', 'testing'):
        return jsonify({'error': 'Action already in progress'}), 409
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    from pegaprox.background import sr_fence
    # MK Dec 2026 - the guests are this request's alone while it decides: a pass of the fence
    # loop on one of them wrote its outcome over the one said here (an undo's release became
    # fenced again, and nothing looked at it after). Refused while a pass is on them; the rows
    # are read again once they are held
    held = []
    try:
        for v in _picked_rows(plan, picked):
            if not sr_fence.claim(v['id']):
                return jsonify({'error': 'The fence pass is on these guests right now: try again in a moment',
                                'code': 'SR_FENCE_BUSY'}), 409
            held.append(v['id'])
        return _say_authority(plan, picked, side, [_guest_view(v) for v in _picked_rows(plan, picked)])
    finally:
        for row_id in held:
            sr_fence.let_go(row_id)


def _say_authority(plan, picked, side, rows):
    """set_authority once the guests' rows are held and read again."""
    from pegaprox.background import sr_fence
    home = [v['vmid'] for v in rows if not v.get('failed_over')]
    if home:
        return jsonify({'error': f'Not failed over: {_vmid_list(home)}'}), 409
    open_step = [v['vmid'] for v in rows if v.get('sr_phase')]
    if open_step:
        return jsonify({'error': f'A step is still open on {_vmid_list(open_step)}'}), 409
    # MK Dec 2026 - what each side does to the guests, asked before anything is written:
    # target fences the copies at the source; source releases them (their config and HA
    # back) and turns the copies on the target into replicas again (a config write there)
    if side == 'target':
        denied = _lacks_on_guests(plan['source_cluster'], [v['vmid'] for v in rows], FENCE_PERMS, _kinds(rows))
    else:
        denied = _lacks_on_guests(plan['source_cluster'], [v['vmid'] for v in rows], 'vm.config', _kinds(rows))
        if not denied:
            dr = {int(v.get('failed_over_vmid') or v['vmid']): ('lxc' if v.get('vm_type') == 'lxc' else 'qemu')
                  for v in rows}
            denied = _lacks_on_guests(plan['target_cluster'], list(dr), 'vm.config', dr)
    if denied:
        return denied
    usr = getattr(request, 'session', {}).get('user', 'system')
    if side == 'target':
        wrong = [v['vmid'] for v in rows if v.get('fence_state') != 'review']
        if wrong:
            return jsonify({'error': f'Only guests waiting for review are confirmed this way: {_vmid_list(wrong)}'}), 409
        for v in rows:
            sr_fence.save(v['id'], fence_state='owed', fence_note='confirmed by an admin: the target copy counts')
        sr_fence.synced('the authority of recovery guests')
        sr_fence.kick()
        log_audit(usr, 'site_recovery.authority',
                  f"Plan '{plan['name']}': the copies on '{plan['target_cluster']}' count for "
                  f"{_vmid_list(v['vmid'] for v in rows)}; their copies at the source are fenced")
        return jsonify({'message': 'The target copies count; the copies at the source are fenced', 'vmids': picked})
    # undo: only a copy on the target that never ran since its failover
    from pegaprox.core.replication_providers import plan_is_external
    if plan_is_external(plan):
        # MK Dec 2026 - the undo makes the target copy a replica again and gives the source
        # copy back its say; the provider that promoted the storage is not asked. Its way
        # back is the failback, which asks it to reprotect
        return jsonify({'error': 'A guest of an external plan goes back by failback: its replication provider '
                                 'has to turn the storage around', 'code': 'SR_EXTERNAL_UNDO'}), 409
    refused = _refuse_unleased(plan['target_cluster'])
    if refused:
        return refused
    site = sr_fence.Site(plan['target_cluster'])
    why = site.why_not()
    if why is None:
        try:
            site.read(ha_res=False)
        except Exception as e:
            logging.warning(f"[SR] undo on plan '{_sl(plan['name'])}': '{_sl(site.name)}' not read: {_sl(str(e))}")
            why = f"'{site.name}' could not be read: nothing was changed"
    if why:
        return jsonify({'error': why}), 503
    ran, unread = [], []
    for v in rows:
        dr = int(v.get('failed_over_vmid') or v['vmid'])
        kind = 'lxc' if v.get('vm_type') == 'lxc' else 'qemu'
        g = site.guests.get(dr)
        if g is not None and g.get('status') == 'running':
            ran.append(v)
            continue
        if v.get('fence_state') == 'review':
            continue
        # MK Dec 2026 (#806) - a start PegaProx saw go through is no question for a task list
        # (whose times are the node's clock, not PegaProx's): such a copy ran, full stop. For
        # the others the list is read from well before the mark, see start_outcome
        if v.get('target_started'):
            ran.append(v)
            continue
        since = sr_fence._epoch(v.get('failed_over_at'))
        seen = sr_fence.start_outcome(site, kind, dr, since) if since else None
        if seen is None:
            unread.append(v['vmid'])
        elif seen != 'none':
            ran.append(v)
    if ran:
        return jsonify({'error': f"The copies on '{site.name}' of {_vmid_list(v['vmid'] for v in ran)} ran since "
                                 f"their failover: use failback or discard", 'code': 'SR_TARGET_RAN',
                        'vmids': [v['vmid'] for v in ran]}), 409
    if unread:
        return jsonify({'error': f"Whether the copies of {_vmid_list(unread)} ran could not be read from "
                                 f"'{site.name}': nothing was changed"}), 503
    from pegaprox.background.site_recovery import _mark_guest
    undone, kept = [], []
    for v in rows:
        full = sr_fence.row(v['id']) or v
        ok, note = sr_fence.retag_as_replica(site, full, sr_fence.job_of(full), ran=v.get('fence_state') == 'review')
        if not ok:
            # MK Dec 2026 - the copy on the target may keep onboot 1 and the active tag: the
            # mark stays (it holds the job and the copy at the source), the undo can be asked again
            logging.warning(f"[SR] undo of {v['vmid']} on plan '{_sl(plan['name'])}' held back: {_sl(note)}")
            kept.append(v['vmid'])
            continue
        had = bool(full.get('source_restore'))
        _mark_guest(v, '', send=True, sr_phase='', sr_phase_task='', source_diverged=0,
                    fence_state='release' if had else '', fence_note='')
        undone.append(v['vmid'])
    if undone:
        sr_fence.kick()
        log_audit(usr, 'site_recovery.authority',
                  f"Plan '{plan['name']}': failover undone for {_vmid_list(undone)}; the copies at "
                  f"'{plan['source_cluster']}' count again")
    if kept:
        log_audit(usr, 'site_recovery.authority_failed',
                  f"Plan '{plan['name']}': the failover of {_vmid_list(kept)} is not undone: the copies on "
                  f"'{site.name}' could not be made replicas again")
        return jsonify({'error': f"The copies on '{site.name}' of {_vmid_list(kept)} could not be made replicas "
                                 f"again: those guests stay failed over, ask again once '{site.name}' takes the "
                                 f"write", 'code': 'SR_TARGET_NOT_DEMOTED', 'vmids': kept, 'undone': undone}), 503
    return jsonify({'message': 'The copies at the source count again', 'vmids': picked})


@bp.route('/api/site-recovery/plans/<plan_id>/fence', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def fence_now(plan_id):
    """Fence the copies at the source now (all failed-over guests whose fence is owed or
    failed, or the ones of an optional {vmids})."""
    plan, err = _plan_gate(plan_id)
    if err:
        return err
    picked, err = _picked_vmids(plan)
    if err:
        return err
    busy = _run_under_way(plan_id)
    if busy:
        return busy
    rows = [_guest_view(v) for v in _picked_rows(plan, picked)]
    due = [v for v in rows if v.get('failed_over') and v.get('fence_state') in ('owed', 'failed', 'fenced')]
    if not due:
        return jsonify({'error': 'No copy at the source to fence'}), 409
    denied = _lacks_on_guests(plan['source_cluster'], [v['vmid'] for v in due], FENCE_PERMS, _kinds(due))
    if denied:
        return denied
    from pegaprox.background import sr_fence
    for v in due:
        # a fenced one too: the pass looks at it again and fences what was undone
        sr_fence.save(v['id'], fence_state='owed', fence_note='fence asked for')
    sr_fence.synced('a fence asked for')
    sr_fence.kick()
    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.fence_now', f"Plan '{plan['name']}': fence asked for "
              f"{_vmid_list(v['vmid'] for v in due)}")
    return jsonify({'message': 'The fence runs now', 'vmids': [v['vmid'] for v in due]})


@bp.route('/api/site-recovery/plans/<plan_id>/rearm', methods=['POST'])
@require_auth(perms=['site_recovery.manage'])
def rearm_plan(plan_id):
    """A plan whose last run failed takes auto-failover again (#806: a failed run leaves it
    off until an admin looked)."""
    plan, err = _plan_gate(plan_id)
    if err:
        return err
    db = get_db()
    cur = db.conn.cursor()
    cur.execute("UPDATE site_recovery_plans SET status = 'ready', updated_at = ? WHERE id = ? AND status = 'failed'",
                (datetime.utcnow().isoformat(), plan_id))
    db.conn.commit()
    if cur.rowcount != 1:
        return jsonify({'error': f"Only a plan whose last run failed is re-armed (it is '{plan['status']}')"}), 409
    usr = getattr(request, 'session', {}).get('user', 'system')
    log_audit(usr, 'site_recovery.rearm', f"Plan '{plan['name']}' re-armed")
    return jsonify({'message': 'Plan re-armed', 'status': 'ready'})


@bp.route('/api/site-recovery/roles/<cluster_id>', methods=['GET'])
@require_auth()
def guest_roles(cluster_id):
    """{vmid: {...}} of the guests of a cluster site recovery holds (#806): the copies a
    failover left at the source and the copies running in their place. For the guest views;
    only guests the caller may view."""
    ok, err = check_cluster_access(cluster_id)
    if not ok:
        return err
    from pegaprox.background import sr_fence
    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_vm_access
    user = build_authz_user(request.session['user'], request.session)
    may = user_vm_access(user, cluster_id, 'vm.view')
    out = {}
    for vmid, role in sr_fence.roles(cluster_id).items():
        if getattr(may, 'everything', False) or may(vmid, None):
            out[str(vmid)] = role
    return jsonify(out)


# ---- Events ----

@bp.route('/api/site-recovery/plans/<plan_id>/events', methods=['GET'])
@require_auth(perms=['site_recovery.view'])
def get_plan_events(plan_id):
    # First get the plan to check cluster access
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404

    # Enforce cluster-level authorization for both source and target
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err

    # per-VM scope (BOLA sec-report) — same leak as get_plan_detail
    ok, err = _authz_plan_vms(plan)
    if not ok:
        return err

    db = get_db()
    rows = db.query('SELECT * FROM site_recovery_events WHERE plan_id = ? ORDER BY started_at DESC LIMIT 50',
                    (plan_id,))
    named = _sees_node_text(plan)
    events = []
    for r in (rows or []):
        ev = dict(r)
        try:
            ev['details'] = json.loads(ev.get('details', '{}') or '{}')
        except Exception:
            ev['details'] = {}
        # MK Dec 2026 - what a provider gets back for its test cleanup is the provider's, not
        # the reader's: how many are left is enough here
        if isinstance(ev['details'], dict) and 'provider_handles' in ev['details']:
            ev['details']['provider_handles'] = len(ev['details'].get('provider_handles') or [])
        # MK Jan 2027 - the plan may have lost a guest since: asked about the ones it names
        if not _may_view_guests(plan, _event_guests(ev['details'])):
            continue
        if not named:
            ev['details'] = _unnamed_details(ev['details'])
        events.append(ev)
    return jsonify(events)


# MK Oct 2026 - the boot screenshots of a test failover (background/sr_boot_shots.py)
@bp.route('/api/site-recovery/plans/<plan_id>/events/<event_id>/screenshots/<int:vmid>', methods=['GET'])
@require_auth(perms=['site_recovery.view'])
def get_event_screenshot(plan_id, event_id, vmid):
    """The boot screenshot a test failover took of one guest, as image/png.

    It is a picture of a console, so on top of what the event list asks the caller has
    to pass what the screenshot route asks: vm.console on the guest it shows, the plan's
    guest where it is now, on the target once it is failed over, and its test clone there."""
    plan = _get_plan(plan_id)
    if not plan:
        return jsonify({'error': 'Plan not found'}), 404
    ok, err = check_cluster_access(plan['source_cluster'])
    if not ok:
        return err
    ok, err = check_cluster_access(plan['target_cluster'])
    if not ok:
        return err
    ok, err = _authz_plan_vms(plan)
    if not ok:
        return err

    from pegaprox.background import sr_boot_shots
    ev = get_db().query_one('SELECT id FROM site_recovery_events WHERE id = ? AND plan_id = ?',
                            (event_id, plan_id))
    test_vmid, png = sr_boot_shots.load(event_id, vmid) if ev else (None, None)
    if png is None:
        return jsonify({'error': 'No screenshot of this guest in this event'}), 404

    from pegaprox.utils.auth import build_authz_user
    from pegaprox.utils.rbac import user_can_access_vm
    user = build_authz_user(request.session['user'], request.session)
    # a guest taken out of the plan since the test has no row left and is asked about at home
    row = next((v for v in _get_plan_vms(plan_id) if str(v.get('vmid')) == str(vmid)), None)
    try:
        where, there = _where_guest_is(plan, row) if row else (plan['source_cluster'], vmid)
    except (ValueError, TypeError, KeyError):
        return jsonify({'error': 'Permission denied: vm.console'}), 403
    if not (user_can_access_vm(user, where, there, 'vm.console', 'qemu')
            and user_can_access_vm(user, plan['target_cluster'], int(test_vmid or 0), 'vm.console', 'qemu')):
        return jsonify({'error': 'Permission denied: vm.console'}), 403
    resp = Response(png, mimetype='image/png')
    resp.headers['Cache-Control'] = 'private, max-age=300'
    return resp
