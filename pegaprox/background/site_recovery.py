# site recovery failover orchestrator
# NS Mar 2026 - handles planned, emergency, test failovers and auto-heartbeat

import functools
import json
import logging
import threading
import time
import uuid
import requests
from contextlib import contextmanager
from datetime import datetime, timezone

from pegaprox.core.db import get_db
from pegaprox.core import dbcrypto, ha, migration_tunnel, transfer_net
from pegaprox.background import sr_boot_shots, sr_fence
from pegaprox.globals import cluster_managers
from pegaprox.utils.audit import log_audit
from pegaprox.utils.realtime import broadcast_sse
from pegaprox.utils.sanitization import sanitize_log_message as _sl  # MK #338693885 (Aikido CWE-117): plan name is request-body-controlled → strip CR/LF before any log/audit/SSE line
from pegaprox.utils.sanitization import redact_url, drop_answer

logger = logging.getLogger('pegaprox.site_recovery')

# MK Oct 2026 - the plans a worker of this process is on, and the ones asked to stop. A
# cancel used to write 'ready' only: the worker went on with the next guest, and with the
# plan 'ready' a second failover or a failback started over it
# Each entry belongs to the worker greenlet that made it: one finishing (its webhook can
# take 30 s after the plan reads ready again) removes its own entry only, and a stop asked
# of the plan reaches the worker that runs it now.
_live = {}             # plan_id -> {'kind': planned|emergency|failback|test|cleanup, 'owner', 'stop'}
_live_lock = threading.Lock()


# MK Dec 2026 - two plans may hold the same guest of a cluster: two runs at once each asked
# whether another plan had it failed over, both before either wrote its mark, and both
# started a copy on the target. The guest (source cluster, VMID) is one run's from that
# question through the step; another waits, then asks with the first one's mark in place
_guests = {}           # (source cluster, vmid) -> the worker greenlet that has the guest
_guests_lock = threading.Lock()


def _take_guest(cluster_id, vmid):
    from greenlet import getcurrent
    import gevent
    key, me = (cluster_id, int(vmid)), getcurrent()
    while True:
        with _guests_lock:
            if _guests.get(key) in (None, me):
                _guests[key] = me
                return key
        gevent.sleep(0.2)


def _let_guest_go(key):
    from greenlet import getcurrent
    with _guests_lock:
        if key is not None and _guests.get(key) is getcurrent():
            del _guests[key]


def _let_every_guest_go(owner):
    with _guests_lock:
        for key in [k for k, v in _guests.items() if v is owner]:
            del _guests[key]


def run_alive(plan_id):
    """What a worker of this process runs for the plan, None when nothing does."""
    with _live_lock:
        entry = _live.get(plan_id)
        return entry['kind'] if entry else None


def ask_to_stop(plan_id):
    """The plan's worker stops before its next guest. False when none runs."""
    with _live_lock:
        entry = _live.get(plan_id)
        if entry is None:
            return False
        entry['stop'] = True
        return True


def _stopping(plan_id):
    from greenlet import getcurrent
    with _live_lock:
        entry = _live.get(plan_id)
        return bool(entry and entry['owner'] is getcurrent() and entry['stop'])


def hold_plan(plan_id, kind, owner):
    """The plan for a worker that is about to start, before it runs: False when another
    holds it. Taken where the worker is spawned, so a second start or a cancel in between
    sees it at once, not only once the worker got its first turn."""
    with _live_lock:
        if plan_id in _live:
            return False
        _live[plan_id] = {'kind': kind, 'owner': owner, 'stop': False}
        return True


def hand_plan_to(plan_id, holder, owner):
    with _live_lock:
        entry = _live.get(plan_id)
        if entry is not None and entry['owner'] is holder:
            entry['owner'] = owner


def let_go_of_plan(plan_id, owner):
    with _live_lock:
        if (_live.get(plan_id) or {}).get('owner') is owner:
            del _live[plan_id]


@contextmanager
def _running(plan_id, kind):
    from greenlet import getcurrent
    me = getcurrent()
    with _live_lock:
        held = _live.get(plan_id)
        if held is not None and held['owner'] is me:
            # held for it when it was spawned; a cancel since then still counts
            held['kind'] = kind
        else:
            _live[plan_id] = {'kind': kind, 'owner': me, 'stop': False}
    try:
        yield
    finally:
        with _live_lock:
            if (_live.get(plan_id) or {}).get('owner') is me:
                del _live[plan_id]
        # a run that broke off in the middle of a guest still lets it go
        _let_every_guest_go(me)


def _on_the_plan(kind=None):
    """A worker is on its plan (the first argument) while it runs. kind names it; None
    takes the failover type it was given."""
    def wrap(fn):
        @functools.wraps(fn)
        def run(plan_id, *args, **kwargs):
            what = kind or (args[0] if args else kwargs.get('failover_type', 'planned'))
            with _running(plan_id, what):
                return fn(plan_id, *args, **kwargs)
        run.plan_kind = kind
        return run
    return wrap

_heartbeat_running = False


def _create_event(plan_id, event_type, triggered_by='system'):
    event_id = str(uuid.uuid4())[:8]
    now = datetime.utcnow().isoformat()
    db = get_db()
    db.execute('''INSERT INTO site_recovery_events (id, plan_id, event_type, status, started_at, triggered_by)
        VALUES (?, ?, ?, 'running', ?, ?)''', (event_id, plan_id, event_type, now, triggered_by))
    return event_id


def _complete_event(event_id, status, details=None):
    now = datetime.utcnow().isoformat()
    db = get_db()
    db.execute('UPDATE site_recovery_events SET status = ?, completed_at = ?, details = ? WHERE id = ?',
               (status, now, json.dumps(details or {}), event_id))


def _fire_webhook(url):
    """Call pre/post failover webhook, don't block on failure"""
    if not url:
        return
    try:
        # NS May 2026 — SSRF guard: failover webhooks are admin-set; refuse
        # internal/metadata targets so a misconfig doesn't ping AWS metadata.
        try:
            from pegaprox.utils.url_security import resolve_and_pin_url, SsrfError
            # GHSA-hmcf-9q7f-vx35 — pin the vetted IP so requests can't re-resolve to an internal
            # address (http pinned; verified https stays a hostname so its TLS cert check applies).
            url = resolve_and_pin_url(url, allowed_schemes=('https', 'http'))
        except SsrfError as guard_err:
            logger.warning(f"[SR] webhook URL rejected: {guard_err}")
            return
        # M-8: don't follow a 30x to an internal host (the guard above only
        # validates the first hop).
        # MK Sep 2026 - nothing here reads the response, but without stream=True requests
        # downloads the whole body anyway. The URL is operator-configured and the guard
        # above only decides where it may point, not what comes back, so a webhook that
        # answers with a gigabyte would take the failover worker with it. Ask for the
        # headers, then close.
        _wh = requests.post(url, json={'event': 'site_recovery',
                                       'timestamp': datetime.utcnow().isoformat()},
                            timeout=30, allow_redirects=False, stream=True,
                            # NS Jan 2027 - the body of a redirect is read even so
                            hooks={'response': [drop_answer]})
        _wh.close()
    except Exception as e:
        # MK Sep 2026 - a Slack or Teams webhook URL has no userinfo: the secret IS the
        # path, and this printed the whole thing on every failure. The exception text can
        # carry it too, so both go through the redactor.
        logger.warning(f"[SR] Webhook failed: {redact_url(url)} - {redact_url(str(e))}")


# NS 2026-04-24 — pre-flight validation. Real-world cause of most "Site Recovery failed
# at 50%" reports: storage/bridge mappings reference names that don't exist on the
# target. Proxmox returns HTTP 500 mid-migration with a useless error. We now check
# before we start.
def _reverse_mapping(mapping, kind):
    """Flip a {source: target} plan mapping for a failback run.

    A plan is authored in one direction, so replaying it backwards with the forward
    map puts every VM on the DR site's storage/bridge names — on the production
    cluster. Two sources pointing at the same target can't be reversed unambiguously,
    so say so rather than pick one. Returns (reversed, issues).
    """
    reversed_map, ambiguous = {}, set()
    for src, tgt in (mapping or {}).items():
        if not tgt:
            continue
        if tgt in reversed_map and reversed_map[tgt] != src:
            ambiguous.add(tgt)
        reversed_map[tgt] = src
    issues = [{'severity': 'error',
               'msg': f"{kind} mapping is not reversible for failback: "
                      f"'{t}' is the target of more than one source"}
              for t in sorted(ambiguous)]
    return reversed_map, issues


def validate_mappings(tgt_mgr, storage_map, net_map):
    """Validate that the mapping targets actually exist on the target cluster.
    Returns a list of {severity, msg} entries. Empty list = all good."""
    issues = []
    if not tgt_mgr:
        issues.append({'severity': 'error', 'msg': 'Target cluster manager unavailable'})
        return issues
    if not getattr(tgt_mgr, 'is_connected', False):
        issues.append({'severity': 'error', 'msg': 'Target cluster not connected — cannot validate mappings'})
        return issues

    # pick any online target node to query storage + network from
    node_name = None
    try:
        ns = tgt_mgr.get_node_status() or {}
        for n, info in ns.items():
            if info.get('status') == 'online':
                node_name = n; break
    except Exception as e:
        issues.append({'severity': 'warning', 'msg': f'Could not enumerate target nodes: {e}'})
    if not node_name:
        issues.append({'severity': 'error', 'msg': 'No online node on target cluster to validate mappings against'})
        return issues

    # storage existence check
    try:
        storages = tgt_mgr.get_storage_list(node_name) or []
        stor_names = {s.get('storage') for s in storages if s.get('storage')}
        for src, tgt in (storage_map or {}).items():
            if not tgt:
                issues.append({'severity': 'error', 'msg': f"Storage mapping '{src}' → (empty) — fill in the target storage"})
            elif tgt not in stor_names:
                issues.append({'severity': 'error',
                               'msg': f"Target storage '{tgt}' (mapped from '{src}') does not exist on target cluster"})
    except Exception as e:
        issues.append({'severity': 'warning', 'msg': f'Storage validation failed: {e}'})

    # network existence check
    try:
        nets = tgt_mgr.get_network_list(node_name) or []
        net_names = set()
        for n in nets:
            name = n.get('iface') or n.get('name')
            if name:
                net_names.add(name)
        for src, tgt in (net_map or {}).items():
            if not tgt:
                issues.append({'severity': 'error', 'msg': f"Network mapping '{src}' → (empty) — fill in the target bridge/vnet"})
            elif tgt not in net_names:
                issues.append({'severity': 'error',
                               'msg': f"Target bridge '{tgt}' (mapped from '{src}') does not exist on target cluster"})
    except Exception as e:
        issues.append({'severity': 'warning', 'msg': f'Network validation failed: {e}'})

    return issues


def _broadcast_progress(plan_id, message, progress=None, names_nodes=False):
    """Push realtime update to frontend. names_nodes marks a message that names a node, which
    the stream holds back from an account confined on either cluster (utils/realtime.py)."""
    # MK May 2026 (#413) — broadcast_sse signature is (update_type, data, cluster_id=None);
    # the single-dict call was crashing the SR background task with "missing 1 required
    # positional argument: 'data'" the moment a Test/Planned failover hit progress emit.
    data = {'plan_id': plan_id, 'message': message, 'progress': progress}
    if names_nodes:
        data['names_nodes'] = True
    broadcast_sse('site_recovery', data)


def _get_plan(plan_id):
    db = get_db()
    row = db.query_one('SELECT * FROM site_recovery_plans WHERE id = ?', (plan_id,))
    if not row:
        return None
    plan = dict(row)
    for k in ('network_mappings', 'storage_mappings'):
        try:
            plan[k] = json.loads(plan[k] or '{}')
        except Exception:
            plan[k] = {}
    return plan


def _get_plan_vms(plan_id):
    db = get_db()
    rows = db.query('SELECT * FROM site_recovery_vms WHERE plan_id = ? ORDER BY boot_group, vmid', (plan_id,))
    return [dict(r) for r in rows] if rows else []


def _provider_for(plan):
    """The loaded provider for an external plan, else None."""
    from pegaprox.core.replication_providers import provider_for_plan
    return provider_for_plan(plan)


def _as_map(value):
    if isinstance(value, dict):
        return value
    if isinstance(value, str) and value.strip():
        try:
            loaded = json.loads(value)
        except (ValueError, TypeError):
            return {}
        return loaded if isinstance(loaded, dict) else {}
    return {}


def _plan_ctx(plan, failover_type, src_id, tgt_id, net_map, stor_map):
    """What a provider is allowed to see. Mappings are already reversed on failback."""
    return {
        'plan_id': plan.get('id'),
        'name': plan.get('name') or '',
        'source_cluster': plan.get('source_cluster') or '',
        'target_cluster': plan.get('target_cluster') or '',
        'acting_source': src_id,
        'acting_target': tgt_id,
        'network_mappings': _as_map(net_map),
        'storage_mappings': _as_map(stor_map),
        'provider_id': plan.get('provider_id') or '',
        'failover_type': failover_type,
        'test_disconnect_nics': bool(plan.get('test_disconnect_nics')),
    }


def _vm_ref(vm):
    """The guest plus its opaque provider_ref. Core does not interpret the object."""
    raw = vm.get('provider_ref') or ''
    parsed = {}
    if isinstance(raw, dict):
        parsed = raw
        raw = json.dumps(raw)
    elif isinstance(raw, str) and raw.strip():
        try:
            loaded = json.loads(raw)
            parsed = loaded if isinstance(loaded, dict) else {}
        except (ValueError, TypeError):
            parsed = {}
    return {
        'id': vm.get('id'),
        'vmid': vm.get('vmid'),
        'vm_type': vm.get('vm_type') or 'qemu',
        'vm_name': vm.get('vm_name') or '',
        'target_vmid': vm.get('target_vmid'),
        'provider_ref': parsed,
    }


def _guest_observed(mgr, vmid, node=None, kind=None):
    """(state, node, kind). state is running, stopped, absent, or unknown; kind is the
    guest's type as PVE lists it (qemu or lxc), None when not seen.

    unknown is a guest we can see but not classify, or a list we could not read.
    It is not treated as stopped: a planned cutover must not proceed on it.
    With node and kind the guest's own status is read there: a shutdown is polled every
    2 s, and the guest list of a cluster with 10k guests is megabytes. A guest not found
    there (moved, gone) is looked for in the list.
    """
    if not mgr or not getattr(mgr, 'is_connected', False):
        return 'unknown', None, None
    if node and kind in ('qemu', 'lxc'):
        try:
            res = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/nodes/{node}/{kind}/"
                               f"{int(vmid)}/status/current")
            status = (res.json().get('data') or {}).get('status') if res.status_code == 200 else None
            if status in ('running', 'stopped'):
                return status, node, kind
        except Exception:
            pass
    try:
        res = mgr._api_get(
            f"https://{mgr.host}:{mgr.api_port}/api2/json/cluster/resources",
            params={'type': 'vm'})
        if res.status_code != 200:
            return 'unknown', None, None
        for row in res.json().get('data', []):
            if int(row.get('vmid', 0)) != int(vmid):
                continue
            status = row.get('status') or ''
            node = row.get('node')
            kind = row.get('type') if row.get('type') in ('qemu', 'lxc') else None
            if status == 'running':
                return 'running', node, kind
            if status == 'stopped':
                return 'stopped', node, kind
            return 'unknown', node, kind
        return 'absent', None, None
    except Exception:
        return 'unknown', None, None


def _stop_guest_for_recovery(mgr, vmid, vm_type, before_stop=None):
    """Shut the guest down. (ok, error, was_running, kind): stopped or absent is success,
    unknown is not. was_running is what this call saw and acted on, so a rollback starts
    exactly the guest it stopped (an earlier read of its own could have failed where this
    one did not). kind is the type PVE lists the guest as, vm_type when it was not seen:
    the stop and whatever is done to the guest after it go by that. before_stop() runs once
    the guest was seen running, before the shutdown is sent; what it raises stops it there."""
    if not mgr or not getattr(mgr, 'is_connected', False):
        return False, 'cluster not connected', False, vm_type
    state, node, kind = _guest_observed(mgr, vmid)
    kind = kind or vm_type
    if state in ('stopped', 'absent'):
        return True, '', False, kind
    if state != 'running' or not node:
        return False, f'VM {vmid} power state is unknown', False, kind
    if before_stop is not None:
        try:
            before_stop()
        except Exception as exc:
            return False, f'not shut down: {exc}', False, kind
    try:
        mgr.vm_action(node, int(vmid), kind, 'shutdown')
    except Exception as exc:
        logger.warning(f"[SR] shutdown of {vmid} on {node} failed: {exc}")
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        state, node, kind = _poll_stop(mgr, vmid, node, kind)
        if state in ('stopped', 'absent'):
            return True, '', True, kind
        time.sleep(2)
    try:
        mgr.vm_action(node, int(vmid), kind, 'stop', force=True)
    except Exception as exc:
        return False, str(exc), True, kind
    # the force stop is accepted before the guest is off; one read would
    # report failure while that task is still running
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        state, node, kind = _poll_stop(mgr, vmid, node, kind)
        if state in ('stopped', 'absent'):
            return True, '', True, kind
        time.sleep(2)
    return False, f'VM {vmid} did not stop', True, kind


def _poll_stop(mgr, vmid, node, kind):
    """One look during a shutdown; node and kind stay as they were where it said none."""
    state, seen_node, seen_kind = _guest_observed(mgr, vmid, node, kind)
    return state, seen_node or node, seen_kind or kind


def _provider_error(result):
    """A provider may raise, or return {'error': ...}. None and any other return proceed."""
    if isinstance(result, dict) and result.get('error'):
        return str(result['error'])
    return ''


def _json_handle(handle):
    """The part of a test handle that can be stored on the event and handed back later."""
    if not isinstance(handle, dict):
        return None
    try:
        return json.loads(json.dumps(handle))
    except (TypeError, ValueError):
        safe = {}
        for key, value in handle.items():
            try:
                json.dumps(value)
            except (TypeError, ValueError):
                continue
            safe[key] = value
        return safe


_LEASE = 'not started: this instance does not hold the lease of its group'


def _holds_lease(what):
    return ha.confirm_step(what)


def _provider_now(plan, step):
    """The provider as the registry has it right now. None with the error to stop on when
    its plugin was unloaded since the run began; a reload hands over the new copy."""
    provider = _provider_for(plan)
    if provider is None:
        return None, (f"replication provider '{plan.get('provider_id') or ''}' is not loaded any more "
                      f"(before {step})")
    return provider, ''


def _ask_provider(plan, step, *args):
    """(result, error). error is set when the provider is gone, raised or ran out of time."""
    from pegaprox.core import replication_providers as rp
    provider, err = _provider_now(plan, step)
    if provider is None:
        return None, err
    try:
        return rp.call(provider, step, *args), ''
    except Exception as exc:
        return None, f'{step} failed: {exc}'


def _prefence(plan, vm, src_mgr, seen, since, dr_vmid):
    """The source copy of an emergency failover fenced before the target starts, where its
    cluster answers and the copy is stopped: a node that died, PVE HA about to bring the
    copy back. (pre, refusal): pre is (state, note) when a fence was tried, None else;
    refusal is set when a quorate source could not be fenced and the guest must not start."""
    try:
        sr_fence.set_phase(vm['id'], 'failing_over', {'step': 'prefence', 'since': since,
                                                      'cluster': plan['source_cluster']})
    except Exception as e:
        return None, f"not started: could not record the step: {e}"
    running, checked = seen or (False, False)
    if not (checked and not running and _lease_held(plan['source_cluster'])):
        return None, None
    r = _full_row(vm)
    r.update(failed_over_at=since, failed_over_vmid=dr_vmid, plan_name=plan['name'],
             source_cluster=plan['source_cluster'], target_cluster=plan['target_cluster'])
    state, note, quorate = sr_fence.fence_now(r, src_mgr)
    if state == 'failed' and quorate and 'is offline' not in note:
        left = sr_fence.row(vm['id']) or {}
        sr_fence.set_phase(vm['id'], '', fence_state='release' if left.get('source_restore') else '',
                           fence_note=note[:500])
        return None, (f"not started: the source cluster is reachable and its copy could not be "
                      f"fenced: {note}. Fix that or use planned failover")
    logger.info(f"[SR] source copy of {vm['vmid']} before the start: {state} ({note})")
    return (state, note), None


def _owed_after(pre, waiting):
    """The fence duty a failover leaves on the copy at the source, from the fence tried
    before (_prefence)."""
    if pre is None:
        return 'owed', waiting
    if pre[0] == 'failed':
        return ('owed' if 'no quorum' in pre[1] or 'could not be read' in pre[1] else 'failed'), pre[1]
    return pre


def _external_failover_guest(plan, failover_type, src_mgr, tgt_mgr, src_id, tgt_id, vm, stor_map, net_map,
                             seen=None, user='system'):
    """One guest of an external plan: the provider's steps, then the same start the
    emergency path uses. Returns (ok, error, started_vmid).

    Planned shuts the source copy down, prepares and promotes; emergency promotes without
    prepare, the source is the side we cannot reach. The lease is confirmed again before
    each of those and before the start, and the provider is looked up again before each
    step. Failback is _external_failback.

    MK Dec 2026 (#806) - the guest is not moved, its copy at the source stays where it was.
    The mark goes in before prepare or promote is asked, with that copy owed its fence as
    after an emergency failover (a planned one too: it is stopped, not gone), so nothing
    starts it beside the one the provider brings up. A refusal before promote takes the
    mark back and starts the source copy again if this run stopped it. Once promote was
    asked the mark stays whatever follows: the storage may have moved, and the way back is
    the failback.
    """
    if not tgt_mgr or not getattr(tgt_mgr, 'is_connected', False):
        return False, 'Target cluster not connected', None
    if failover_type == 'failback':
        return _external_failback(plan, src_mgr, tgt_mgr, src_id, tgt_id, vm, stor_map, net_map, user)
    ctx = _plan_ctx(plan, failover_type, src_id, tgt_id, net_map, stor_map)
    ref = _vm_ref(vm)
    vmid = int(vm['vmid'])
    vm_type = vm.get('vm_type') or 'qemu'
    name = _sl(vm.get('vm_name') or vmid)
    since = datetime.utcnow().isoformat()
    was_running = False
    src_type = vm_type
    pre = None
    if failover_type == 'planned':
        if not _holds_lease(f'shut down {name} for site recovery'):
            return False, _LEASE, None
        # MK Dec 2026 - on disk before the shutdown, as the offline failback has it: a restart
        # before the mark below starts the guest again (sr_fence.restart_source), nothing moved
        stopped, err, was_running, src_type = _stop_guest_for_recovery(
            src_mgr, vmid, vm_type, before_stop=lambda: sr_fence.set_phase(
                vm['id'], 'failing_over', {'step': 'shutdown', 'since': since, 'restart': True,
                                           'cluster': plan['source_cluster']}))
        if not stopped:
            if was_running:
                err = _with_restart(err or 'source guest did not stop', src_mgr, vmid, src_type)
            _phase_off(vm)
            return False, err or 'source guest did not stop', None
        state, note = 'owed', 'stopped by the planned failover, fenced next'
    else:
        pre, refusal = _prefence(plan, vm, src_mgr, seen, since, vmid)
        if refusal:
            return False, refusal, None
        state, note = _owed_after(pre, 'waiting for the source cluster to take a write')

    def back(err):
        # nothing moved: the copy at the source counts, and runs again if this run stopped it
        left = sr_fence.row(vm['id']) or {}
        try:
            _mark_guest(vm, '', send=True, sr_phase='', sr_phase_task='', fence_note='',
                        fence_state='release' if left.get('source_restore') else '')
        except Exception as e:
            # the mark may still say failed over: the source copy is not started then
            logger.error(f"[SR] could not take back the failover mark of {name} ({vmid}): {e}")
            return False, f"{err}; the failover mark could not be taken back ({e}), the source copy stays stopped", None
        if was_running:
            err = _with_restart(err, src_mgr, vmid, src_type)
        return False, err, None

    try:
        _mark_guest(vm, failover_type, send=True, dr_vmid=vmid, target_started=0, sr_phase='', sr_phase_task='',
                    fence_state=state, fence_note=note[:500], fence_at=datetime.utcnow().isoformat())
    except Exception as e:
        return back(f"not started: could not record that the guest moves: {e}")

    if failover_type == 'planned':
        if not _holds_lease(f'prepare site recovery of {name}'):
            return back(_LEASE)
        step, err = _ask_provider(plan, 'prepare_failover', ctx, ref, failover_type)
        err = err or _provider_error(step)
        if err:
            return back(err)
    if not _holds_lease(f'promote site recovery of {name}'):
        return back(_LEASE)
    provider, err = _provider_now(plan, 'promote')
    if provider is None:
        return back(err)
    from pegaprox.core import replication_providers as rp
    try:
        step = rp.call(provider, 'promote', ctx, ref, failover_type)
    except Exception as exc:
        return _moved_but(plan, vm, f'promote failed: {exc}', user)
    err = _provider_error(step)
    if err:
        # a refusal it answered with: the storage did not change
        return back(err)

    # from here the storage may be on the target: the mark stays
    ensured, err = _ask_provider(plan, 'ensure_target_vm', ctx, ref, failover_type)
    started, vm_type, err = _ensured_guest(ensured, err, vm_type)
    if err:
        return _moved_but(plan, vm, err, user)
    if started != vmid:
        # the failback stops and brings home this one, not the plan guest's own VMID there
        try:
            _mark_guest(vm, failover_type, send=True, dr_vmid=started)
        except Exception as exc:
            return _moved_but(plan, vm, f'could not record the recovery guest id {started}: {exc}', user)
    if not _holds_lease(f'start site recovery of {name}'):
        sr_fence.kick()
        return False, _LEASE, started
    ok, err = _start_replicated_vm(tgt_mgr, started, vm_type)
    if not ok:
        return _moved_but(plan, vm, f'the start of {started} failed: {err}', user)[:2] + (started,)
    try:
        sr_fence.save(vm['id'], target_started=1)
    except Exception as e:
        logger.error(f"[SR] {vmid}: that its copy {started} started was not recorded: {e}")
    _tag_dr_copy(tgt_mgr, plan, vm_type, started, active=True)
    sr_fence.kick()
    return True, '', started


def _phase_off(vm):
    try:
        sr_fence.set_phase(vm['id'], '')
    except Exception as e:
        # the fence loop finds the step open and starts the guest again, which this run did
        logger.warning(f"[SR] the step of {vm.get('vmid')} stays open: {e}")


def _ensured_guest(ensured, err, vm_type, where=''):
    """(vmid, vm_type, error) of what ensure_target_vm answered: the guest it names and its
    type, vm_type when it gives none. error when the call failed, refused or named no guest."""
    if not err and not isinstance(ensured, dict):
        err = 'provider ensure_target_vm returned nothing usable'
    if not err and ensured.get('error'):
        err = str(ensured['error'])
    if err:
        return 0, vm_type, err
    try:
        started = int(ensured.get('vmid'))
    except (TypeError, ValueError):
        started = 0
    if started <= 0:
        return 0, vm_type, f'provider did not name the guest to start{where}'
    return started, (ensured['vm_type'] if ensured.get('vm_type') in ('qemu', 'lxc') else vm_type), ''


def _moved_but(plan, vm, err, user):
    """A step after promote failed: the guest stays failed over and its copy at the source
    held, and an admin is told, as a failback is the way on from here."""
    logger.error(f"[SR] {vm['vmid']}: {err}; promote was asked, the guest stays failed over")
    try:
        log_audit(user or 'system', 'site_recovery.external_incomplete',
                  f"Plan '{_sl(plan['name'])}': {vm['vmid']} {_sl(err)[:200]} after its storage was promoted; "
                  f"it stays failed over, fail it back once the provider is fine")
    except Exception:
        pass
    sr_fence.kick()
    return False, f"{err}. Promote was asked, so the guest stays failed over: fail it back from here", None


def _external_failback(plan, dr_mgr, home_mgr, dr_id, home_id, vm, stor_map, net_map, user='system'):
    """One guest of an external plan home: its copy on the DR site shut down, the provider's
    reprotect and the guest it names at home, the DR copy detached, the fence on the copy at
    home undone (#806) and the guest started. (ok, error, started_vmid).

    Nothing at home is changed before reprotect went through; a refusal before then starts
    the DR copy again if this run stopped it. After reprotect the mark stays until the DR
    copy is left stopped with onboot off and the detached tag, so neither a boot nor a start
    in PegaProx runs it beside the one at home, and until the copy at home is released. The
    guest comes home under its own VMID: the plan, the fence and the next failover know it
    by that one."""
    ctx = _plan_ctx(plan, 'failback', dr_id, home_id, net_map, stor_map)
    vmid = int(vm['vmid'])
    vm_type = vm.get('vm_type') or 'qemu'
    name = _sl(vm.get('vm_name') or vmid)
    dr_vmid = _dr_vmid_of(vm)
    ref = dict(_vm_ref(vm), recovery_vmid=dr_vmid)
    if not _holds_lease(f'shut down {name} for its failback'):
        return False, _LEASE, None
    provider, err = _provider_now(plan, 'the failback')
    if provider is None:
        return False, err, None
    # the DR copy is the type the provider made it as, which the plan does not record. A
    # restart before reprotect starts it again (sr_fence.restart_dr), as after an offline failback
    stopped, err, was_running, dr_type = _stop_guest_for_recovery(
        dr_mgr, dr_vmid, vm_type, before_stop=lambda: sr_fence.set_phase(
            vm['id'], 'failing_back', {'step': 'shutdown', 'since': datetime.utcnow().isoformat(),
                                       'restart': True, 'cluster': plan['target_cluster']}))
    if not stopped:
        if was_running:
            err = _with_restart(err or 'the copy on the DR site did not stop', dr_mgr, dr_vmid, dr_type)
        _phase_off(vm)
        return False, err or 'the copy on the DR site did not stop', None

    def back(err):
        if was_running:
            err = _with_restart(err, dr_mgr, dr_vmid, dr_type)
        _phase_off(vm)
        return False, err, None

    if not _holds_lease(f'reprotect site recovery of {name}'):
        return back(_LEASE)
    provider, err = _provider_now(plan, 'reprotect_or_failback')
    if provider is None:
        return back(err)
    if was_running:
        # from reprotect on the DR copy is not started again by a restart: the storage may be home
        try:
            sr_fence.set_phase(vm['id'], '')
        except Exception as e:
            return back(f'not reprotected: the step could not be recorded: {e}')
    from pegaprox.core import replication_providers as rp
    try:
        step = rp.call(provider, 'reprotect_or_failback', ctx, ref)
    except Exception as exc:
        return _moved_but(plan, vm, f'reprotect failed: {exc}', user)
    err = _provider_error(step)
    if err:
        return back(err)
    ensured, err = _ask_provider(plan, 'ensure_target_vm', ctx, ref, 'failback')
    started, vm_type, err = _ensured_guest(ensured, err, vm_type, ' at home')
    if not err and started != vmid:
        # MK Dec 2026 - the plan row, the fence of the copy at home and the next failover go by
        # the guest's VMID there: one brought home under another would leave them on the old copy
        err = (f'provider named {started} at home, the guest is {vmid} there: it is not recorded home under '
               f'another VMID')
    if err:
        return _moved_but(plan, vm, err, user)
    if not _holds_lease(f'failback of {name}'):
        return False, _LEASE, started
    # before the mark goes: with the guest home nothing holds the DR copy any more
    err = _tag_dr_copy(dr_mgr, plan, dr_type, dr_vmid, active=False)
    if err:
        return _moved_but(plan, vm, f'its copy {dr_vmid} on the DR site could not be left detached: {err}', user)
    home = sr_fence.Site(plan['source_cluster'], home_mgr)
    try:
        home.read()
    except Exception as e:
        return _moved_but(plan, vm, f"'{home.name}' could not be read to undo the fence of its copy there: {e}",
                          user)
    released, note = sr_fence.release(home, _full_row(vm))
    if not released:
        return _moved_but(plan, vm, f'the fence of its copy at home was not undone: {note}', user)
    try:
        _mark_guest(vm, '', send=True, fence_state='', fence_note='', source_diverged=0, sr_phase='',
                    sr_phase_task='', failback_base='', source_restore='')
    except Exception as e:
        return False, f'the copy at home is released, but the guest could not be recorded home: {e}', started
    log_audit(user or 'system', 'site_recovery.failback_guest',
              f"Plan '{_sl(plan['name'])}': {vmid} is home on '{home.name}' and counts there again "
              f"(external provider, fence {note})", cluster=home.name, cluster_id=home.cid)
    if not _holds_lease(f'start {name} at home'):
        return False, f"{_LEASE}; the guest is home on '{home.name}', start it there", started
    ok, err = _start_replicated_vm(home_mgr, started, vm_type)
    if not ok:
        return False, f"the guest is home on '{home.name}' and did not start there: {err}", started
    return True, '', started


def _tag_dr_copy(mgr, plan, vm_type, vmid, active):
    """The copy a provider made on the DR site: pegaprox-sr-active while it counts; once the
    guest is home again stopped for good, onboot off and the detached tag (the start gate
    asks before it runs beside the guest at home). The error, '' when done or when the copy
    is not there; the failback waits on the detach, the active tag is best effort."""
    site = sr_fence.Site(plan['target_cluster'], mgr)
    try:
        site.refresh_guests()
        entry = site.guests.get(int(vmid))
        if not entry:
            return ''
        kind = entry.get('type') if entry.get('type') in ('qemu', 'lxc') else ('lxc' if vm_type == 'lxc' else 'qemu')
        cfg = site.config(entry.get('node'), kind, vmid)
        tags = [t for t in sr_fence._tags(cfg.get('tags'))
                if t not in (sr_fence.TAG_ACTIVE, sr_fence.TAG_DETACHED)]
        data = {}
        if active:
            tags.append(sr_fence.TAG_ACTIVE)
        else:
            tags.append(sr_fence.TAG_DETACHED)
            if sr_fence._onboot(cfg):
                data['onboot'] = 0
        data['tags'] = ';'.join(tags)
        site.put_config(entry.get('node'), kind, vmid, data,
                        what=f"{vmid} on {site.cid} {'counts' if active else 'is left after its failback'}")
        if not active:
            sr_fence.forget_guest_list(plan['target_cluster'])
    except Exception as e:
        logger.warning(f"[SR] the copy {vmid} on '{plan['target_cluster']}' keeps its tags and onboot: {e}")
        return str(e) or type(e).__name__
    return ''


def _with_restart(err, mgr, vmid, vm_type):
    """err, with how starting the guest this run stopped went when it did not. Only before
    the storage was promoted or reprotected."""
    try:
        ok, why = _start_replicated_vm(mgr, vmid, vm_type)
    except Exception as exc:
        ok, why = False, str(exc)
    if ok:
        return err
    logger.error(f"[SR] could not start VM {vmid} again after a refused recovery: {why}")
    return f"{err}; VM {vmid} was stopped for it and could not be started again: {why}"


def _external_test_guest(provider, plan, tgt_mgr, vm, vmid_range=None):
    """A test guest built by the provider, then isolated and started by core.

    Returns (result, handle). The handle is kept for cleanup even when start fails,
    so a volume copied for the test can still be removed.
    vmid_range: (start, end) of the tenant that started the test, or None. The provider
    finds it in the context as vmid_range, and core starts no test guest outside it.
    """
    from pegaprox.core import replication_providers as rp
    ctx = _plan_ctx(plan, 'test', plan.get('source_cluster'), plan.get('target_cluster'),
                    plan.get('network_mappings'), plan.get('storage_mappings'))
    ctx['vmid_range'] = list(vmid_range) if vmid_range else None
    try:
        handle = rp.call(provider, 'test_prepare', ctx, _vm_ref(vm)) or {}
    except Exception as exc:
        return {'success': False, 'error': str(exc)}, None
    if not isinstance(handle, dict):
        return {'success': False, 'error': 'provider test_prepare returned nothing usable'}, None
    if handle.get('error'):
        return {'success': False, 'error': str(handle['error'])}, handle
    test_vmid = _test_vmid_of(handle.get('test_vmid'))
    node = handle.get('node')
    vm_type = handle.get('vm_type') or vm.get('vm_type') or 'qemu'
    if vm_type not in ('qemu', 'lxc'):
        return {'success': False, 'error': f'unsupported test guest type {vm_type}'}, handle
    if not test_vmid or test_vmid <= 0 or not node:
        return {'success': False, 'error': 'provider did not return a test guest'}, handle
    # MK Jan 2027 - a test clone core makes takes a VMID of the tenant's range, so does a test
    # guest it starts; one outside stays stopped, and the cleanup removes it with its copy
    if vmid_range and not vmid_range[0] <= test_vmid <= vmid_range[1]:
        return {'success': False, 'test_vmid': test_vmid, 'vm_type': vm_type,
                'error': f"the test guest {test_vmid} is outside the tenant's VMID range "
                         f"({vmid_range[0]}-{vmid_range[1]}), not started"}, handle
    # MK Dec 2026 - the cleanup removes a test guest by that name only: one without it would run
    # on after the cleanup, and its provider copy go from under it
    if not str(handle.get('name') or '').startswith('SR-TEST-'):
        return {'success': False, 'test_vmid': test_vmid, 'vm_type': vm_type,
                'error': 'a test guest must be named SR-TEST-<guest>, not started'}, handle
    warning = ''
    if plan.get('test_disconnect_nics'):
        isolated = _disconnect_test_nics(tgt_mgr, node, test_vmid, vm_type)
        if not isolated.get('ok'):
            return {
                'success': False,
                'test_vmid': test_vmid,
                'vm_type': vm_type,
                'error': "test guest created but NIC isolation failed, not started: "
                         + str(isolated.get('error') or ''),
            }, handle
        if isolated.get('unsupported'):
            # as on the native path: link_down has no container counterpart
            warning = f'NIC isolation was asked for, but a container has no link_down: CT {test_vmid} is on the live network'
            logger.warning(f"[SR] Test failover: {warning}")
    try:
        started = tgt_mgr.vm_action(node, test_vmid, vm_type, 'start')
    except Exception as exc:
        return {'success': False, 'test_vmid': test_vmid, 'vm_type': vm_type, 'error': str(exc)}, handle
    if isinstance(started, dict) and not started.get('success'):
        return {'success': False, 'test_vmid': test_vmid, 'vm_type': vm_type,
                'error': started.get('error') or 'start failed'}, handle
    out = {'success': True, 'test_vmid': test_vmid, 'vm_type': vm_type, 'node': node}
    if warning:
        out['warning'] = warning
    return out, handle


def _journal_test(event_id, plan, test_vmids, provider_handles):
    """What a test made so far, on its running event (recover_orphan_runs keeps it)."""
    try:
        get_db().execute("UPDATE site_recovery_events SET details = ? WHERE id = ? AND status = 'running'",
                         (json.dumps({'test_vmids': test_vmids, 'provider_handles': provider_handles,
                                      'provider_id': plan.get('provider_id') or ''}), event_id))
    except Exception as e:
        logger.error(f"[SR] what the test of '{_sl(plan.get('name') or '')}' made so far is not on its event: {e}")


# what a test event that a restart cut short keeps for its cleanup
_TEST_LEFTOVERS = ('test_vmids', 'provider_handles', 'provider_id')


def _abort_before_move(plan_id, event_id, plan, message):
    logger.error(f"[SR] {message} for plan '{_sl(plan['name'])}'")
    _broadcast_progress(plan_id, message, 100)
    _complete_event(event_id, 'failed', {'aborted': 'before any VM moved', 'error': message})
    get_db().execute("UPDATE site_recovery_plans SET status = 'failed', updated_at = ? WHERE id = ?",
                     (datetime.utcnow().isoformat(), plan_id))


def _external_issues(plan, vms):
    """Readiness issues from the provider. A missing provider is an error."""
    from pegaprox.core import replication_providers as rp
    if not rp.plan_is_external(plan):
        return []
    provider = _provider_for(plan)
    if provider is None:
        return [{'severity': 'error',
                 'msg': f"Replication provider '{plan.get('provider_id') or ''}' is not loaded"}]
    try:
        issues = rp.call(provider, 'readiness_check', _plan_ctx(
            plan, 'readiness', plan.get('source_cluster'), plan.get('target_cluster'),
            plan.get('network_mappings') or {}, plan.get('storage_mappings') or {}), vms,
            timeout=rp.READ_TIMEOUT)
    except Exception as exc:
        return [{'severity': 'error', 'msg': f'Replication provider readiness failed: {exc}'}]
    return _readiness_issues(issues)


_UNUSABLE = 'Replication provider readiness returned nothing usable'


def _readiness_issues(issues):
    """A list of {severity, msg}. An error dict is one issue, not its keys. A severity that
    is not error, warning or info reads as error: the readiness route and the heartbeat
    both go by it, and a missing one must not let an auto-failover through."""
    if isinstance(issues, dict):
        if issues.get('error'):
            return [{'severity': 'error', 'msg': str(issues['error'])}]
        if not issues.get('msg'):
            return [{'severity': 'error', 'msg': _UNUSABLE}]
        issues = [issues]
    # only an empty list says ready: None (a provider that forgot its return) does not
    if not isinstance(issues, (list, tuple)):
        return [{'severity': 'error', 'msg': _UNUSABLE}]
    if not issues:
        return []
    out = []
    for item in issues:
        if not isinstance(item, dict) or not item.get('msg'):
            return [{'severity': 'error', 'msg': _UNUSABLE}]
        sev = item.get('severity')
        out.append({'severity': sev if sev in ('error', 'warning', 'info') else 'error', 'msg': str(item['msg'])})
    return out


def provider_statuses(plan, vms, budget=None):
    """{row id: status} from the provider for the guests of an external plan still at
    home, within one time budget for the lot: a slow array API makes the plan detail
    slow once, not once per guest. A guest not asked or not answered has {'error': ...}."""
    from pegaprox.core import replication_providers as rp
    budget = rp.READ_TIMEOUT if budget is None else budget
    out = {}
    provider = _provider_for(plan)
    deadline = time.monotonic() + budget
    for vm in vms:
        if provider is None:
            out[vm['id']] = {'error': f"provider '{plan.get('provider_id') or ''}' is not loaded"}
            continue
        left = deadline - time.monotonic()
        if left <= 0:
            out[vm['id']] = {'error': 'not asked: the provider took too long for this plan'}
            continue
        try:
            status = rp.call(provider, 'get_status', _vm_ref(vm), timeout=left)
        except Exception as exc:
            logger.warning(f"[SR] provider status of {vm.get('vmid')} in plan '{_sl(plan.get('name') or '')}': {exc}")
            out[vm['id']] = {'error': str(exc)}
            continue
        out[vm['id']] = status if isinstance(status, dict) else {}
    return out


def status_age(status):
    """Seconds since the guest's last sync as the provider says it, None when it does not."""
    try:
        if status.get('rpo_seconds') is not None:
            return max(0.0, float(status['rpo_seconds']))
    except (TypeError, ValueError):
        pass
    try:
        last = datetime.fromisoformat(str(status.get('last_sync') or '').replace('Z', '+00:00'))
    except ValueError:
        return None
    if last.tzinfo is not None:
        last = last.astimezone(timezone.utc).replace(tzinfo=None)
    return max(0.0, (datetime.utcnow() - last).total_seconds())


def _group_vms_by_boot(vms):
    """Group VMs by boot_group, returns sorted list of (group_num, [vms])"""
    groups = {}
    for vm in vms:
        g = vm.get('boot_group', 0)
        groups.setdefault(g, []).append(vm)
    return sorted(groups.items())


# MK: the actual migration logic delegates to the existing cross-cluster-migrate infra
def _migrate_vm_cross_cluster(src_mgr, tgt_mgr, vmid, vm_type, storage_map, net_map, target_vmid=None,
                              on_task=None, online=True):
    """Migrate single VM from source to target using existing remote_migrate API.
    vmid is the guest's VMID on the source of this run, target_vmid the one it takes on
    the target (None: the same). on_task(upid, node) is told the PVE task before the wait,
    so a restart can read its end (#806); online=False moves a stopped guest.
    Returns (success: bool, error: str)"""
    try:
        # find VM's node on source
        node_status = src_mgr.get_node_status()
        vm_node = None
        if node_status:
            for node_name, ndata in node_status.items():
                vms_on_node = src_mgr.get_vms(node_name) if hasattr(src_mgr, 'get_vms') else []
                for v in vms_on_node:
                    if v.get('vmid') == vmid:
                        vm_node = node_name
                        break
                if vm_node:
                    break

        if not vm_node:
            return False, f"VM {vmid} not found on source cluster"

        # determine target storage — build PVE mapping format "source:target"
        # MK: check if VM's current storage has a mapping, else use first available
        # NS 2026-04-24: the old `except: pass` silently hid get_vm_config failures
        # and dumped VMs onto whichever storage happened to be first in the map.
        # Now we surface the reason + record it in the result so admins can see *why*
        # the fallback kicked in.
        target_storage = ''
        fallback_reason = None
        if storage_map:
            try:
                # MK Jul 2026 (#413) — get_vm_config returns {'success','config'};
                # the flat scsiN/virtioN/rootfs keys live in config['raw']. The old
                # code iterated the wrapper dict, so this remap NEVER matched and every
                # cross-cluster failover silently fell back to the default storage.
                _cfg_res = src_mgr.get_vm_config(vm_node, vmid, vm_type)
                config = ((_cfg_res.get('config') or {}).get('raw') or {}) \
                    if isinstance(_cfg_res, dict) and _cfg_res.get('success') else {}
                if not config:
                    fallback_reason = 'source config empty (API call returned no data)'
                else:
                    # build PVE mapping format: "src_stor:tgt_stor,src_stor2:tgt_stor2"
                    mappings = []
                    for k, v in (config or {}).items():
                        if k.startswith(('scsi', 'virtio', 'ide', 'sata', 'rootfs', 'mp')) and isinstance(v, str) and ':' in v:
                            src_stor = v.split(':')[0]
                            if src_stor and src_stor != 'none' and src_stor in storage_map:
                                mappings.append(f"{src_stor}:{storage_map[src_stor]}")
                    if mappings:
                        target_storage = ','.join(dict.fromkeys(mappings))  # dedupe
                    else:
                        unmapped = sorted({v.split(':')[0] for k, v in (config or {}).items()
                                           if k.startswith(('scsi', 'virtio', 'ide', 'sata', 'rootfs', 'mp'))
                                           and isinstance(v, str) and ':' in v}
                                          - set(storage_map.keys()) - {'none'})
                        fallback_reason = (f"VM uses storage(s) {unmapped} but no mapping exists"
                                           if unmapped else 'no disk entries in VM config')
            except Exception as _e:
                fallback_reason = f'get_vm_config failed: {_e}'
                logger.warning(f"[SR] _migrate_vm_cross_cluster({vmid}): storage-map lookup failed: {_e}")
        if not target_storage:
            if storage_map:
                # deterministic fallback: sort mapping by source-storage name so repeat runs pick same target
                fallback = sorted(storage_map.items())[0][1]
            else:
                fallback = 'local-lvm'
            logger.warning(f"[SR] VM {vmid} falling back to storage '{fallback}'"
                           + (f" ({fallback_reason})" if fallback_reason else ''))
            target_storage = fallback

        target_bridge = 'vmbr0'
        if net_map:
            # PVE remote_migrate uses colon separator (same as target-storage)
            target_bridge = ','.join(f"{s}:{t}" for s, t in net_map.items())

        # MK Dec 2026 - not onto an OCFS2 datastore of the target at its fill limit
        from pegaprox.core import ocfs2_fill
        fill = ocfs2_fill.remote_refusal(src_mgr, vm_node, vmid, vm_type, getattr(tgt_mgr, 'id', None),
                                         target_storage)
        if fill:
            return False, fill

        # create temp token on target for migration auth
        # fix (audit): the name used to be the fixed string 'pegaprox-sr', and the cleanup then
        # deleted BY NAME after a one-hour grace. Two failovers running at once, or one
        # starting while an earlier grace was still pending, meant the first cleanup revoked the
        # token the second migration was still authenticating with. The xclb path already mints
        # per-job names for the same reason; do the same here.
        _sr_token_name = f"pegaprox-sr-{uuid.uuid4().hex[:8]}"
        token_result = tgt_mgr.create_api_token(_sr_token_name, expire=transfer_net.token_expiry())
        if not token_result.get('success'):
            return False, f"Failed to create API token on target: {token_result.get('error', 'unknown')}"

        token_id = token_result['token_id']
        token_value = token_result['token_value']

        # get target fingerprint
        # MK Oct 2026 - a target with a transfer network: a node's address there
        xfer = transfer_net.migration_route(tgt_mgr)
        if xfer and xfer['host']:
            fp_result = {'success': True, 'fingerprint': xfer['fingerprint']}
        else:
            fp_result = tgt_mgr.get_cluster_fingerprint()
        if not fp_result.get('success'):
            tgt_mgr.delete_api_token(_sr_token_name)
            return False, f"Failed to get target fingerprint: {fp_result.get('error', '')}"
        transfer_net.report_fallback(xfer, logger)

        fingerprint = fp_result['fingerprint']
        # MK Jan 2027 - the host the fingerprint was read on, as the other endpoints take it:
        # after a failover tgt_mgr.host is another node than the one pinned
        target_host = xfer['host'] if xfer and xfer['host'] else (fp_result.get('host') or tgt_mgr.host)
        if xfer and xfer['host']:
            logger.info(f"[SR] VM {vmid} goes to {xfer['node']} at {target_host} (transfer network {xfer['network']})")

        # build target endpoint string (Proxmox format)
        target_endpoint = transfer_net.endpoint({'token_id': token_id, 'token_value': token_value},
                                                target_host, fingerprint, fp_result.get('port'))

        # execute migration
        result = src_mgr.remote_migrate_vm(
            node=vm_node, vmid=vmid, vm_type=vm_type,
            target_endpoint=target_endpoint,
            target_storage=target_storage,
            target_bridge=target_bridge,
            target_vmid=target_vmid or vmid,
            online=online, delete_source=True
        )

        what = f'{vm_type}/{vmid}'
        if not result.get('success'):
            tgt_mgr.delete_api_token(_sr_token_name)
            return False, result.get('error', 'Migration failed')

        # MK May 2026 (#413 layer 4) — remote_migrate_vm returns success the
        # moment PVE accepts the task UPID, NOT when the underlying qmigrate
        # actually finishes. A failover where the target already has the VMID
        # (e.g. xcrepl pre-replicated it) submits fine then aborts mid-flight
        # with "VM N already exists" — and the old code treated that as a clean
        # planned_complete, which is how @blackshocks ended up with a Failback
        # button on a migration that never actually moved the VM. Poll the
        # UPID's PVE task status before declaring victory.
        task_upid = result.get('task')
        if task_upid and on_task is not None:
            try:
                on_task(task_upid, vm_node)
            except Exception as e:
                logger.error(f"[SR] the task of the move of {vmid} was not recorded: {e}")
        if not task_upid:
            # successful submit without a UPID — extremely unusual but treat as
            # opaque success (don't make this stricter than before for paths
            # we don't fully understand). Nothing to follow: the token stays as long
            # as for a task nobody can read, and its delete asks for the lease (#625)
            import gevent
            gevent.spawn(ha.as_job(transfer_net.drop_token_when_done, f'token cleanup for {vmid}'),
                         tgt_mgr, src_mgr, _sr_token_name, None, what)
            return True, ''
        # the task's own status by its UPID until it ends, however long the copy takes, and
        # the token goes then. A fixed hour took it away under a large guest, and the wait
        # here gave up at the same hour and reported a guest failed that was still moving.
        # The settle and the delete run on in the background, the next guest does not wait
        end = transfer_net.drop_token_when_done(tgt_mgr, src_mgr, _sr_token_name, task_upid, what,
                                                later=True)
        if not end:
            err = "The end of the migration task could not be read, see the log of the source cluster"
            logger.error(f"[SR] {err} (vmid {vmid}, task {task_upid})")
            return False, err
        if end[0] != 'ok':
            detail = end[1]
            err = f"Migration task aborted on PVE: {detail}"
            # hint for the most common cause we can identify from the detail string
            if detail and 'already exists' in detail.lower():
                err += " (target VMID already in use — likely a replication-pre-seeded VM; consider Emergency Failover instead of Planned)"
            logger.error(f"[SR] {err} (vmid {vmid}, task {task_upid})")
            return False, err
        return True, ''

    except Exception as e:
        logger.error(f"[SR] Migration error for VM {vmid}: {e}")
        return False, str(e)


def _look_again(mgr):
    """Log in to a cluster PegaProx has as not connected, when it answers at all. True when
    it is connected afterwards."""
    try:
        if sr_fence.answers(mgr) and mgr.connect_to_proxmox():
            logger.info(f"[SR] '{getattr(getattr(mgr, 'config', None), 'name', '?')}' answers and is logged in to again")
            return True
    except Exception as e:
        logger.debug(f"[SR] login to a cluster that answers failed: {e}")
    return bool(getattr(mgr, 'is_connected', False))


def _source_vm_is_running(src_mgr, vmid):
    """(running, checked) for the source guest.

    MK Sep 2026 - emergency failover starts the replica on the target while the source is
    presumed gone. If the source is in fact still up, both guests now run with the same
    identity on the same replicated disks, and whichever the storage believes last wins.

    The important half is what happens when we CANNOT look: that is the network partition,
    which is the case emergency failover exists for. Refusing there would block the one
    scenario the feature is for, so unreachable means proceed - loudly. Only a source we
    can see AND that is still running gets refused, because that is not an emergency, it
    is a planned failover somebody clicked the wrong button for.

    Returns (running, checked). checked=False means we could not tell.
    """
    if not src_mgr or not getattr(src_mgr, 'is_connected', False):
        return False, False
    try:
        res = src_mgr._api_get(
            f"https://{src_mgr.host}:{src_mgr.api_port}/api2/json/cluster/resources",
            params={'type': 'vm'})
        if res.status_code != 200:
            return False, False
        for r in res.json().get('data', []):
            if int(r.get('vmid', 0)) == int(vmid):
                return r.get('status') == 'running', True
        return False, True          # gone from the source entirely: nothing to collide with
    except Exception as e:
        logger.debug(f"[SR] could not read source state for {vmid}: {e}")
        return False, False


def _start_replicated_vm(tgt_mgr, vmid, vm_type='qemu'):
    """Start a replicated VM on target (emergency failover).
    The VM should already exist on target from replication.
    Returns (success, error)
    NS Apr 2026: was calling non-existent start_vm() — use vm_action('start')
    Also check cluster/resources directly instead of per-node get_vms (faster + reliable)"""
    try:
        # find target node for the VM via cluster resources (one call vs N)
        try:
            res = tgt_mgr._api_get(
                f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/cluster/resources",
                params={'type': 'vm'}
            )
            if res.status_code != 200:
                return False, f"Cannot list target VMs (HTTP {res.status_code})"
            target_node = None
            current_status = None
            for r in res.json().get('data', []):
                if int(r.get('vmid', 0)) == int(vmid):
                    target_node = r.get('node')
                    current_status = r.get('status')
                    break
            if not target_node:
                return False, f"VM {vmid} not found on target cluster (not replicated?)"
        except Exception as e:
            return False, f"Failed to locate target VM: {e}"

        # if already running (e.g. from previous failover), treat as success
        if current_status == 'running':
            return True, ''

        result = tgt_mgr.vm_action(target_node, int(vmid), vm_type, 'start')
        if result.get('success'):
            # MK Dec 2026 - Proxmox VE took the start; one whose task fails is audited then
            from pegaprox.core import start_tasks
            start_tasks.follow(tgt_mgr, getattr(tgt_mgr, 'id', None) or '', target_node, int(vmid), vm_type,
                               result.get('data'), 'system', 'site recovery failover')
            return True, ''
        return False, result.get('error', 'start failed')
    except Exception as e:
        return False, str(e)


def _target_vmid_exists(tgt_mgr, vmid):
    """MK Jul 2026 (#413) — is this VMID already present on the target cluster?
    Used to fast-detect a replication-pre-seeded target before launching a qmigrate
    that can only abort (PVE can't reconcile an existing target VMID)."""
    try:
        res = tgt_mgr._api_get(
            f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/cluster/resources",
            params={'type': 'vm'}
        )
        if res.status_code != 200:
            return False
        for r in res.json().get('data', []):
            if int(r.get('vmid', 0)) == int(vmid):
                return True
    except Exception as e:
        logger.debug(f"[SR] target-VMID existence probe failed: {e}")
    return False


def _tunnel_refusal(src_mgr, tgt_mgr, vmid, vm_type):
    """MK Nov 2026 - why Proxmox VE would refuse the move of vmid for the version of the
    migration tunnel (a PVE 9.3 source into an older target cluster), or None. It refuses
    in the task, after the target reserved the VMID, guest after guest; asked here before
    the guest is marked or a token made (core/migration_tunnel.py)."""
    try:
        node = next((r.get('node') for r in src_mgr.get_vm_resources(max_age=5) or ()
                     if isinstance(r, dict) and str(r.get('vmid')) == str(vmid)), None)
    except Exception as e:
        logger.debug(f"[SR] node of {vmid} not read for the tunnel check: {e}")
        return None
    if not isinstance(node, str) or not node:
        return None
    # the endpoint of _migrate_vm_cross_cluster names the host we talk to, not config.host
    return migration_tunnel.refusal(src_mgr, node, vm_type, tgt_mgr, host=tgt_mgr.host)


def _replicas_kept(plan):
    """{vmid: [(job id, replica VMID)]} of the replication jobs between the plan's clusters."""
    kept = {}
    rows = get_db().query('SELECT id, vmid, target_vmid FROM cross_cluster_replications '
                          'WHERE source_cluster = ? AND target_cluster = ?',
                          (plan.get('source_cluster'), plan.get('target_cluster'))) or []
    for r in rows:
        try:
            vmid = int(r['vmid'])
            kept.setdefault(vmid, []).append((r['id'], int(r['target_vmid'] or 0) or vmid))
        except (TypeError, ValueError):
            continue
    return kept


def replica_vmids(plan, vms):
    """{vmid: (VMID of the guest's replica on the plan's target, None), or (None, why not)}.

    MK Nov 2026 - an emergency failover starts the replica and a test clones it, and a
    replication job can keep the replica under a VMID of its own (its target_vmid). Both
    went by the guest's VMID, which on the target is another guest or none. In order: the
    plan row's target_vmid, the linked replication job, the guest's jobs between the plan's
    clusters. Jobs that disagree leave it open, and so does a job table that cannot be read:
    a guess here starts somebody else's guest."""
    out, kept, unread = {}, None, None
    for vm in vms:
        vmid = int(vm['vmid'])
        named = vm.get('target_vmid')
        if named:
            # nothing writes the column, so only a hand edit puts something odd there
            try:
                named = int(named)
            except (TypeError, ValueError):
                named = 0
            out[vmid] = (named, None) if named > 0 else (None, 'the plan names no valid VMID for its replica')
            continue
        if kept is None and unread is None:
            try:
                kept = _replicas_kept(plan)
            except Exception as e:
                unread = str(e)
                logger.error(f"[SR] replication jobs of plan '{_sl(plan.get('name') or '')}' unreadable: {e}")
        if unread is not None:
            out[vmid] = (None, f"the VMID of its replica is unknown, the replication jobs "
                               f"could not be read: {unread}")
            continue
        jobs = kept.get(vmid, [])
        linked = [there for job_id, there in jobs if job_id == vm.get('replication_job_id')]
        seen = sorted(set(linked or [there for _, there in jobs]))
        if len(seen) > 1:
            out[vmid] = (None, f"its replication jobs keep replicas under VMIDs "
                               f"{', '.join(str(v) for v in seen)} - link the one to use in the plan")
        else:
            out[vmid] = (seen[0] if seen else vmid, None)
    return out


def _dr_vmid_of(vm):
    """The VMID a failed-over guest has on the DR site, where its failover put it. A mark
    from before failed_over_vmid comes from a run that used the guest's own."""
    return int(vm.get('failed_over_vmid') or 0) or int(vm['vmid'])


def _mark_before_the_vmid(vm):
    """An emergency mark from before failed_over_vmid: its run started the guest's own VMID."""
    return vm.get('failed_over') == 'emergency' and not vm.get('failed_over_vmid')


def _old_mark_refusal(vm, replica, dr_id):
    """Why a failback cannot take the guest from where an emergency mark from before
    failed_over_vmid puts it, None when it can. replica is replica_vmids' answer for it.

    MK Nov 2026 - that run started the guest's own VMID on the DR site. Where the replica is
    kept under another one, it started another guest or none, and what runs under the
    guest's VMID there is nothing to bring home, nor a reason to remove the copy at home."""
    if not _mark_before_the_vmid(vm) or replica is None:
        return None
    vmid = int(vm['vmid'])
    there, why = replica
    if there == vmid:
        return None
    head = (f"VMID {vmid} on '{dr_id}' may be another guest: the emergency failover of this one "
            f"ran before PegaProx kept the VMID it started")
    if why:
        return f"{head}, and {why}"
    return (f"{head}, and its replica is kept as {there}. Check which copy is current, then take "
            f"the guest out of the plan and add it again.")


def _disconnect_test_nics(tgt_mgr, node, vmid, vm_type='qemu'):
    """MK Jul 2026 (#413) — bring a Test-Failover clone up with every NIC
    'unplugged' (link_down=1) so the isolated test can't collide with production
    IPs on the live network. QEMU-only (link_down is a KVM NIC property); a no-op
    for LXC. Runs while the clone is still stopped, so it boots disconnected.

    MK Sep 2026 - used to return a bare count, and the caller threw it away and started the
    clone regardless. A count cannot tell "this guest has no NICs" from "we could not read
    its config", and both came back as 0 - so the one failure mode that matters, a test
    clone coming up with live NICs as a twin of a running production VM, looked exactly
    like success. Returns {'ok', 'disconnected', 'total', 'unsupported', 'error'} now and
    the caller treats not-ok as a reason not to start.
    """
    if vm_type != 'qemu':
        # link_down is a KVM NIC property; there is no equivalent for a container here.
        return {'ok': True, 'disconnected': 0, 'total': 0, 'unsupported': True, 'error': ''}
    try:
        res = tgt_mgr.get_vm_config(node, int(vmid), vm_type)
    except Exception as e:
        logger.warning(f"[SR] link-down: cannot read config for test VM {vmid}: {e}")
        return {'ok': False, 'disconnected': 0, 'total': 0, 'unsupported': False,
                'error': f'config unreadable: {e}'}
    # get_vm_config returns {'success': True, 'config': parsed}; the flat netN
    # keys live in config['raw'] (parsed itself only has grouped sections).
    if not isinstance(res, dict) or not res.get('success'):
        _why = res.get('error') if isinstance(res, dict) else res
        logger.warning(f"[SR] link-down: get_vm_config failed for test VM {vmid}: {_why}")
        return {'ok': False, 'disconnected': 0, 'total': 0, 'unsupported': False,
                'error': f'config unavailable: {_why}'}
    cfg = res.get('config') or {}
    raw = cfg.get('raw', cfg)
    nics = [k for k in raw.keys() if k.startswith('net') and k[3:].isdigit()]
    n, failed = 0, []
    for key in nics:
        try:
            r = tgt_mgr.toggle_network_link(node, int(vmid), key, True)
            if not isinstance(r, dict) or r.get('success', True) is not False:
                n += 1
            else:
                failed.append(f"{key}: {r.get('error')}")
                logger.warning(f"[SR] link-down: {key} on test VM {vmid} failed: {r.get('error')}")
        except Exception as e:
            failed.append(f"{key}: {e}")
            logger.warning(f"[SR] link-down: {key} on test VM {vmid} raised: {e}")
    if n:
        logger.info(f"[SR] Test VM {vmid}: {n} of {len(nics)} NIC(s) disconnected (link_down)")
    return {'ok': not failed, 'disconnected': n, 'total': len(nics),
            'unsupported': False, 'error': '; '.join(failed)}


class _MarkNotOnDisk(Exception):
    """_mark_guest wrote the mark, and the sync of it to disk failed."""


def _mark_guest(vm, kind, send=False, dr_vmid=None, **cols):
    """Record where a plan guest is now: kind is the failover that moved it, '' home again,
    dr_vmid its VMID on the DR site, which the failback brings it home from. cols are fence
    columns written in the same statement (#806: the duty to the source copy and the step
    under way go in with the mark).
    With send the members of an automatic group get it at once (ha.send_on).
    _MarkNotOnDisk when the mark is written but not synced: a caller about to act on it
    takes it back."""
    db = get_db()
    bad = set(cols) - sr_fence._COLS
    if bad:
        raise ValueError(f'not a column of the mark: {sorted(bad)}')
    if not kind:
        # home again: whether the copy on the target was started belongs to the mark
        cols.setdefault('target_started', 0)
    extra = ''.join(f', {k} = ?' for k in cols)
    vals = [json.dumps(v) if isinstance(v, dict) else v for v in cols.values()]
    db.execute('UPDATE site_recovery_vms SET failed_over = ?, failed_over_at = ?, failed_over_vmid = ?'
               + extra + ' WHERE id = ?',
               (kind, datetime.utcnow().isoformat() if kind else '', (dr_vmid or vm['vmid']) if kind else None,
                *vals, vm['id']))
    if not kind:
        # MK Jan 2027 - home again: the guest on its VMID at the source is the plan's guest, and
        # its replication jobs take it as theirs from now (api/vms.py xcrepl_source_refusal). The
        # failover may have left the number free there for a while
        try:
            db.execute('UPDATE cross_cluster_replications SET source_since = ? WHERE id = ? OR (vmid = ? AND '
                       'source_cluster = (SELECT source_cluster FROM site_recovery_plans WHERE id = ?))',
                       (time.time(), vm.get('replication_job_id') or '', int(vm['vmid']), vm.get('plan_id') or ''))
        except Exception as e:
            logger.warning(f"[SR] replication jobs of guest {vm.get('vmid')} not taken back to it: {e}")
    # MK Nov 2026 - on disk before anything goes on: the guest's replication job holds off by
    # it (HELD_JOB_SQL) and the failback goes by it, and under synchronous=NORMAL a power cut
    # takes the last commits
    try:
        dbcrypto.sync_wal(db.db_path)
    except OSError as e:
        raise _MarkNotOnDisk(f'written, but not synced to disk: {e}') from e
    if send:
        ha.send_on(f"where guest {vm.get('vmid')} of a recovery plan is")


def _home_vmid_in_use(vm, dr_mgr, dr_id, home_id):
    """Why a failback cannot bring the guest home under its VMID, which is in use there.

    An emergency failover leaves the source copy where it was, and that copy is the older
    one only while the guest runs on the DR site. The mark goes in before the start (#625),
    so it can outlive a start that never happened: a guest that does not run there may be
    the one at home, and its copy there is nothing to remove."""
    vmid = vm['vmid']
    if vm.get('failed_over') != 'emergency':
        return f"VMID {vmid} is in use on '{home_id}', the guest cannot come back under its id"
    # on the DR site it is the replica it started, under that one's VMID
    dr_vmid = _dr_vmid_of(vm)
    there = f"'{dr_id}'" + (f" as {dr_vmid}" if dr_vmid != int(vmid) else '')
    running, checked = _source_vm_is_running(dr_mgr, dr_vmid)
    if running:
        return (f"VMID {vmid} still exists on '{home_id}': the copy the emergency "
                f"failover left there is older than the guest running on "
                f"{there}. Remove it on '{home_id}', then fail this guest back.")
    seen = 'does not run' if checked else 'cannot be seen running'
    return (f"VMID {vmid} exists on '{home_id}' and the guest {seen} on {there}: its emergency "
            f"failover may not have started it there. Check which copy is current before you "
            f"remove either.")


def _effective_fence(vm):
    """The duty to the source copy of a failed-over guest; a mark that names none is read
    from its kind (a planned failover took the copy along)."""
    if not vm.get('failed_over'):
        return vm.get('fence_state') or ''
    return vm.get('fence_state') or ('gone' if vm.get('failed_over') == 'planned' else 'owed')


def taken_by_another_plan(plan, vm):
    """MK Dec 2026 (#806) - why the guest cannot fail over in this plan: another plan has
    it failed over already (two copies on the DR side, or one fenced twice). None else."""
    row = get_db().query_one(
        "SELECT p.name FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
        "WHERE v.vmid = ? AND p.source_cluster = ? AND v.failed_over > '' AND v.plan_id != ? LIMIT 1",
        (vm['vmid'], plan['source_cluster'], plan['id']))
    if row:
        return f"recovery plan '{row['name']}' has this guest failed over already"
    # the guest of this plan is the copy another plan failed over to this plan's source: it
    # leaves that cluster only by that plan's failback, or that plan still has it there
    row = get_db().query_one(
        "SELECT p.name, v.vmid FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
        "WHERE p.target_cluster = ? AND v.failed_over > '' AND v.plan_id != ? AND (v.failed_over_vmid = ? "
        "OR (v.failed_over_vmid IS NULL AND v.vmid = ?)) LIMIT 1",
        (plan['source_cluster'], plan['id'], vm['vmid'], vm['vmid']))
    if row:
        return (f"it is the copy recovery plan '{row['name']}' failed guest {row['vmid']} over to: it moves "
                f"only by that plan's failback")
    return None


def _still_releasing(vm):
    if vm.get('fence_state') == 'release':
        return ("its source copy still carries the fence of an earlier failover, which is being "
                "undone; try again in a minute")
    return None


def failback_refusal(vm):
    """Why the guest cannot go home yet, None when it can (#806): PegaProx has to have seen
    the copy at home fenced, or know there is none, before it deletes or replaces it."""
    if vm.get('sr_phase'):
        return 'a step of an earlier run is still open on this guest; it is finished first'
    state = _effective_fence(vm)
    if state in ('fenced', 'gone'):
        return None
    if state == 'review':
        return ("an earlier version failed this guest over: say in Site Recovery which copy counts "
                "before it goes home")
    return ("PegaProx has to see the copy at the source stopped and fenced first"
            + (f" ({vm.get('fence_note')})" if vm.get('fence_note') else ''))


def _lease_held(cluster_id):
    try:
        from pegaprox.core import federation as _fed
        if not _fed.enabled():
            return True
        return _fed.worker_takes_writes_for(cluster_id)
    except Exception:
        return False


def _full_row(vm):
    r = sr_fence.row(vm['id'])
    return r if r is not None else sr_fence.parse(vm)


# a replication transfer cut off at a failover: the node's importer gets this long to give
# up on the broken stream before the replica starts
ABORT_SETTLE = 5


def _repl_inflight(job_id):
    from pegaprox.background import cross_cluster_replication as xcr
    return xcr.is_job_inflight(job_id)


def _abort_repl_run(job_id):
    from pegaprox.background import cross_cluster_replication as xcr
    return xcr.abort_run(job_id)


def _emergency_one(plan, vm, src_mgr, tgt_mgr, seen, dr_vmid, vm_type):
    """One guest of an emergency failover: the source copy fenced first where its cluster
    answers, the mark, the target copy made authoritative, the start. (ok, err)."""
    vmid = vm['vmid']
    since = datetime.utcnow().isoformat()
    pre, refusal = _prefence(plan, vm, src_mgr, seen, since, dr_vmid)
    if refusal:
        return False, refusal
    try:
        _mark_guest(vm, 'emergency', send=True, dr_vmid=dr_vmid, target_started=0,
                    sr_phase_task={'step': 'start', 'since': since, 'cluster': plan['target_cluster']})
    except Exception as e:
        try:
            left = sr_fence.row(vm['id']) or {}
            _mark_guest(vm, '', sr_phase='', sr_phase_task='',
                        fence_state='release' if pre and left.get('source_restore') else '')
        except Exception as e2:
            logger.error(f"[SR] could not take back the failover mark of {vmid}: {e2}")
        return False, f"not started: could not record that the guest moves: {e}"
    r = _full_row(vm)
    tsite = sr_fence.Site(plan['target_cluster'], tgt_mgr)
    job = sr_fence.job_of(r)
    # a replication run of the guest's job still under way writes to the replica that is
    # about to start (an incremental delta stalled by the partition, the old replica's
    # purge): the mark above holds its next step, and a delta under way is cut off here
    cut = None
    if job and _repl_inflight(job['id']):
        cut = _abort_repl_run(job['id'])
        if cut == 'failed':
            logger.error(f"[SR] {vmid}: replication job {job['id']} was under way at the failover and its "
                         f"transfer into the replica could not be cut off")
        else:
            logger.warning(f"[SR] {vmid}: replication job {job['id']} was under way at the failover; "
                           + ('its transfer into the replica was cut off' if cut else 'its next step stops'))
            if cut:
                sr_fence._pause(ABORT_SETTLE)
    prep = ''
    if cut == 'failed':
        # MK Dec 2026 - a writer may still be at work on the replica's disks: no start on them
        ok, err = False, (f"not started: the transfer of replication job {job['id']} into the replica could "
                          f"not be cut off, a writer may still be at work on its disks. Start it once that "
                          f"run has ended")
    else:
        prep = sr_fence.prepare_target(tsite, r, job, vm_type)
        if not ha.confirm_step(f'site recovery of {vmid}'):
            ok, err = False, 'not started: this instance does not hold the lease of its group'
        else:
            logger.info(f"[SR] Emergency: starting {vmid} on target" + (f" as {dr_vmid}" if dr_vmid != vmid else ''))
            ok, err = _start_replicated_vm(tgt_mgr, dr_vmid, vm_type)
    now = datetime.utcnow().isoformat()
    state, note = _owed_after(pre, 'waiting for the source cluster to take a write')
    if prep:
        note = f'{note}; {prep}'
    seen = 'running' if ok else None
    if not ok:
        # an error is no proof that nothing started: a read timeout or a dropped connection
        # after PVE forked the start answers the same. What PVE says decides; taken back is
        # only a copy it says never started
        kind = 'lxc' if vm_type == 'lxc' else 'qemu'
        seen = sr_fence.start_outcome(tsite, kind, dr_vmid, sr_fence._epoch(since) or time.time(),
                                      wait=sr_fence.START_SETTLE, fresh=True)
        logger.warning(f"[SR] the start of {dr_vmid} on '{tsite.name}' answered: {err}; PVE says: {seen or 'unreadable'}")
    if seen != 'none':
        try:
            sr_fence.set_phase(vm['id'], '', fence_state=state, fence_note=note[:500], fence_at=now,
                               target_started=1 if seen in ('running', 'ran') else 0)
        except Exception as e:
            logger.error(f"[SR] the fence duty of {vmid} was not synced: {e}")
        sr_fence.kick()
        if seen == 'running':
            if not ok:
                log_audit('system', 'site_recovery.start_answered_error',
                          f"Plan '{_sl(plan['name'])}': the start of {dr_vmid} on '{tsite.name}' answered "
                          f"'{_sl(str(err))[:200]}', yet the copy runs; it counts")
            return True, ''
        if seen == 'ran':
            return False, (f"the start answered: {err}; PVE started the copy on '{tsite.name}' all the same, "
                           f"and it does not run now. It counts, the copy at the source stays held: start it "
                           f"there, or fail the guest back")
        return False, (f"the start answered: {err}; whether PVE started the copy on '{tsite.name}' could not "
                       f"be read. It is kept as the copy that counts and the one at the source stays held; "
                       f"if it never started, undo the failover in Site Recovery")
    # not started: the source copy counts again, the target copy is the replica it was
    undone, note = sr_fence.retag_as_replica(tsite, _full_row(vm), job, ran=False)
    if note:
        logger.warning(f"[SR] {note}")
    if not undone:
        # MK Dec 2026 - the copy on the target may still have onboot 1 and the active tag:
        # the mark and its open step stay, the source copy stays held, and the fence pass
        # makes the copy a replica again (sr_fence.reconcile) before the source counts
        return False, (f"{err}; the copy on '{tsite.name}' could not be made a replica again ({note}): "
                       f"the guest stays failed over until that went")
    left = sr_fence.row(vm['id']) or {}
    try:
        _mark_guest(vm, '', sr_phase='', sr_phase_task='',
                    fence_state='release' if pre and left.get('source_restore') else '')
    except Exception as e:
        logger.error(f"[SR] could not take back the failover mark of {vmid}: {e}")
    return False, err


def _planned_one(plan, vm, src_mgr, tgt_mgr, stor_map, net_map, vm_type):
    """One guest of a planned failover: its PVE HA resource recorded and taken off at the
    source first (no dangling vm:<id> there), the mark, the move with its task noted."""
    vmid = vm['vmid']
    since = datetime.utcnow().isoformat()
    kind = 'lxc' if vm_type == 'lxc' else 'qemu'
    sid = f"{'ct' if kind == 'lxc' else 'vm'}:{int(vmid)}"
    ssite = sr_fence.Site(plan['source_cluster'], src_mgr)
    ha_rec, prior = None, None
    try:
        ssite.read(guests=False)
        h = (ssite.ha or {}).get(sid)
        if h:
            ha_rec = {k: h.get(k) for k in ('sid', 'state', 'group', 'max_restart', 'max_relocate', 'comment')
                      if h.get(k) not in (None, '')}
        prior = {'ha': ha_rec, 'recorded_at': since}
    except Exception as e:
        logger.warning(f"[SR] HA resources of the source not read before the move of {vmid}: {e}")
    try:
        cols = {'sr_phase': 'failing_over', 'fence_state': '',
                'sr_phase_task': {'step': 'migrate', 'since': since, 'cluster': plan['source_cluster']}}
        if prior is not None:
            cols['source_restore'] = prior
        _mark_guest(vm, 'planned', send=True, **cols)
    except Exception as e:
        try:
            _mark_guest(vm, '', sr_phase='', sr_phase_task='')
        except Exception as e2:
            logger.error(f"[SR] could not take back the failover mark of {vmid}: {e2}")
        return False, f"not started: could not record that the guest moves: {e}"
    if ha_rec:
        try:
            ssite.write('DELETE', f'/cluster/ha/resources/{sid}', what=f'HA off {vmid} before its move')
        except Exception as e:
            # MK Dec 2026 - a delete whose answer was lost may have gone through all the same:
            # the record and the step stay unless the resource is seen still there, and the
            # fence loop puts it back before it takes the mark back (sr_fence.reconcile)
            if _ha_resource_there(ssite, sid):
                _mark_guest(vm, '', sr_phase='', sr_phase_task='', source_restore='')
                return False, f"not started: its PVE HA resource could not be taken off at the source: {e}"
            return False, (f"not started: taking its PVE HA resource off at the source answered '{e}'; "
                           f"PegaProx puts it back as recorded")
    if not ha.confirm_step(f'site recovery of {vmid}'):
        ok, err = False, 'not started: this instance does not hold the lease of its group'
    else:
        ok, err = _migrate_vm_cross_cluster(
            src_mgr, tgt_mgr, vmid, vm_type, stor_map, net_map, vmid,
            on_task=lambda upid, node: sr_fence.note_task(vm['id'], upid, node, plan['source_cluster']))
    if ok:
        sr_fence.set_phase(vm['id'], '', fence_state='gone', fence_note='moved by the planned failover',
                           fence_at=datetime.utcnow().isoformat())
        sr_fence.tag_active(sr_fence.Site(plan['target_cluster'], tgt_mgr), kind, vmid)
        return True, ''
    # MK Dec 2026 (#806) - a move whose end PegaProx could not read (the source lost while it
    # ran, which is when one evacuates) is no failed move: PVE may have finished it, the guest
    # runs on the target then. What PVE says of the noted task decides, as after a restart;
    # unread, the mark and the step stay for the loop to settle once the source answers
    row = _full_row(vm)
    if (row.get('sr_phase_task') or {}).get('upid'):
        try:
            sr_fence.reconcile(row, sr_fence._Sites())
        except Exception as e:
            logger.error(f"[SR] the end of the move of {vmid} not settled: {e}")
        row = _full_row(vm)
        if row.get('failed_over') == 'planned' and not row.get('sr_phase'):
            logger.warning(f"[SR] the move of {vmid} answered '{err}', yet PVE moved it")
            return True, ''
        if row.get('failed_over') == 'planned':
            return False, (f"{err}; whether PVE finished the move is read again once the source answers - "
                           f"until then the guest counts as moved and its replication stays held")
        return False, err
    if ha_rec:
        try:
            sr_fence.add_ha(ssite, kind, vmid, ha_rec)
        except Exception as e:
            # MK Dec 2026 - the record and the step stay: the fence loop puts the resource
            # back once the source takes it, then takes the mark back (sr_fence.reconcile)
            logger.error(f"[SR] HA resource of {vmid} not put back at the source: {e}")
            return False, f"{err}; its PVE HA resource could not be put back yet, PegaProx tries again"
    try:
        _mark_guest(vm, '', sr_phase='', sr_phase_task='', source_restore='')
    except Exception as e:
        logger.error(f"[SR] could not take back the failover mark of {vmid}: {e}")
    return False, err


def _ha_resource_there(site, sid):
    """True when a fresh read of the site's HA resources lists `sid`; False when it does
    not or the read failed (then whether it is there is not known)."""
    try:
        site.read(guests=False)
    except Exception as e:
        logger.warning(f"[SR] HA resources of '{site.name}' not read again: {e}")
        return False
    return sid in (site.ha or {})


def finish_failback(r, home, start=False, user='system'):
    """The guest runs at home: authority back to the source in one write, then its PVE HA
    resource back as recorded and the active tag off. A restart that finds the migration
    of a failback ended OK comes here too."""
    vmid = int(r['vmid'])
    kind = 'lxc' if (r.get('vm_type') or 'qemu') == 'lxc' else 'qemu'
    prior = r.get('source_restore') if isinstance(r.get('source_restore'), dict) else {}
    rec = (prior or {}).get('ha')
    if rec is None and not (prior or {}).get('recorded_at'):
        rec = sr_fence._job_record(r).get('ha')
    _mark_guest(r, '', send=True, fence_state='', fence_note='', source_diverged=0, sr_phase='',
                sr_phase_task='', failback_base='')
    note = ''
    try:
        # read again: the HA resource of the stale copy was taken off since the last read
        home.read()
        if rec and f"{'ct' if kind == 'lxc' else 'vm'}:{vmid}" not in (home.ha or {}):
            note = sr_fence.add_ha(home, kind, vmid, rec)
        sr_fence.save(r['id'], source_restore='')
    except Exception as e:
        note = f'its PVE HA resource was not put back: {e}'
        logger.error(f"[SR] {vmid}: {note}")
    sr_fence.untag_active(home, kind, vmid)
    if start:
        entry = (home.guests or {}).get(vmid) or {}
        try:
            home.write('POST', f"/nodes/{entry.get('node')}/{kind}/{vmid}/status/start", data={},
                       what=f'starting {vmid} at home after its failback')
        except Exception as e:
            note = f"{note}; not started at home: {e}".strip('; ')
    log_audit(user or 'system', 'site_recovery.failback_guest',
              f"Plan '{_sl(r.get('plan_name') or '')}': {vmid} is home on '{home.name}' and counts there again"
              + (f" ({note})" if note else ''), cluster=home.name, cluster_id=home.cid)
    return note


def _look_at_dr_copy(plan, dr_mgr, dr_vmid):
    """(site, entry, why): the DR site read once, the copy a failback brings home as it lists
    it, and why it cannot go now (None when it can)."""
    dr = sr_fence.Site(plan['target_cluster'], dr_mgr)
    try:
        dr.read(ha_res=False)
    except Exception as e:
        return dr, None, f"'{dr.name}' could not be read: {e}"
    return dr, (dr.guests or {}).get(int(dr_vmid)), _dr_copy_refusal(dr, dr_vmid)


def _dr_copy_refusal(dr, dr_vmid):
    """Why the copy on the DR site cannot be moved home now, None when it can: it is listed,
    its node is up and nothing holds a lock on it."""
    g = (dr.guests or {}).get(int(dr_vmid))
    if g is None:
        return (f"its copy {dr_vmid} is not on '{dr.name}': there is nothing to bring home, and the copy at "
                f"home is left as it is")
    node = g.get('node')
    if dr.nodes.get(node) is False or g.get('status') == 'unknown':
        return f"node {node} of its copy {dr_vmid} on '{dr.name}' is offline: nothing was changed"
    if g.get('lock'):
        return f"its copy {dr_vmid} on '{dr.name}' is locked ({g.get('lock')}): nothing was changed"
    return None


def _failback_one(plan, vm, dr_mgr, home_mgr, stor_map, net_map, vm_type, offline=False, user='system'):
    """One guest home after a failover. In this order (#806):
    1. the copy on the DR site is read: there, its node up, no lock. Nothing is changed
       before: a failback whose copy there was gone deleted the stale copy at home, the only
       one left, and found nothing to move;
    2. offline: the copy on the DR site shut down;
    3. the stale copy at home deleted by PegaProx (it was seen fenced), which frees its VMID;
    4. at once the move, after one more look that the VMID is still free: a clone or a
       create at home gets the lowest free VMID from PVE, exactly this one;
    5. authority back only after the move ended OK.
    A step that does not go undoes the shutdown of 2 (the guest runs where it counts). A
    move whose end cannot be read keeps its step, the loop settles it from PVE. (ok, err)."""
    vmid = int(vm['vmid'])
    dr_vmid = _dr_vmid_of(vm)
    kind = 'lxc' if vm_type == 'lxc' else 'qemu'
    since = datetime.utcnow().isoformat()
    home = sr_fence.Site(plan['source_cluster'], home_mgr)
    dr, g, why = _look_at_dr_copy(plan, dr_mgr, dr_vmid)
    if why:
        return False, why
    task = {'step': 'delete', 'since': since, 'cluster': plan['source_cluster']}
    sr_fence.set_phase(vm['id'], 'failing_back', task)
    r = _full_row(vm)

    def undo(err):
        # the guest runs where it counts again; the step is over
        left = _full_row(vm)
        if not sr_fence.restart_dr(left, dr, left.get('sr_phase_task') or task):
            # MK Dec 2026 - the step stays open with its restart: the fence loop starts the
            # copy (sr_fence.reconcile), the guest is down until then and the run says so
            return False, (f"{err}; its copy {dr_vmid} on '{dr.name}' was shut down for the move and could not "
                           f"be started again: PegaProx tries again, or start it there")
        sr_fence.set_phase(vm['id'], '')
        return False, err

    entry = None
    if _effective_fence(r) == 'fenced':
        # a copy at home seen fenced: deleted here before the move. Without one (a planned
        # failover took it along) the move goes as it always went
        try:
            home.read()
        except Exception as e:
            sr_fence.set_phase(vm['id'], '')
            return False, f"'{home.name}' could not be read: {e}"
        entry = home.guests.get(vmid)
    node = None
    if entry is not None:
        node = entry.get('node')
        try:
            cfg = home.config(node, kind, vmid)
        except Exception as e:
            sr_fence.set_phase(vm['id'], '')
            return False, f"the copy at home could not be read: {e}"
        fp = sr_fence.fingerprint(kind, cfg)
        was = (r.get('source_restore') or {}).get('fingerprint')
        if was and fp and fp != was:
            sr_fence.set_phase(vm['id'], '', fence_state='gone',
                               fence_note=f"VMID {vmid} on '{home.name}' holds another guest now")
            return False, (f"VMID {vmid} on '{home.name}' holds another guest now: the guest cannot come "
                           f"back under its id")
        if entry.get('status') == 'running':
            sr_fence.set_phase(vm['id'], '', fence_state='owed', fence_note='the copy at home runs again')
            sr_fence.kick()
            return False, f"the stale copy at home runs again; PegaProx fences it first, then try again"

    restart = False
    if offline and g.get('status') == 'running':
        # down before anything at home goes: the stale copy's VMID is free for as short a
        # time as the move needs to take it
        restart = True
        task = dict(task, step='shutdown', cluster=plan['target_cluster'], restart=True)
        sr_fence.set_phase(vm['id'], 'failing_back', task)
        try:
            upid = dr.write('POST', f"/nodes/{g.get('node')}/{kind}/{dr_vmid}/status/shutdown",
                            data={'timeout': 120, 'forceStop': 1}, what=f'shutting {dr_vmid} down for its failback')
            if upid:
                dr.wait_task(g.get('node'), upid, timeout=240)
            dr.refresh_guests()
            if (dr.guests.get(int(dr_vmid)) or {}).get('status') == 'running':
                raise sr_fence.PveError('it still runs')
        except Exception as e:
            return undo(f"the copy on the DR site was not shut down: {e}")

    if entry is not None:
        task = dict(task, step='delete', cluster=plan['source_cluster'])
        sr_fence.set_phase(vm['id'], 'failing_back', task)
        sid = f"{'ct' if kind == 'lxc' else 'vm'}:{vmid}"
        try:
            if sid in (home.ha or {}):
                home.write('DELETE', f'/cluster/ha/resources/{sid}', what=f'HA off the stale copy of {vmid}')
            upid = home.write('DELETE', f'/nodes/{node}/{kind}/{vmid}',
                              params={'purge': 1, 'destroy-unreferenced-disks': 1},
                              what=f'deleting the stale copy of {vmid} for its failback')
        except Exception as e:
            return undo(f"the stale copy at home was not deleted: {e}")
        if upid:
            sr_fence.note_task(vm['id'], upid, node, plan['source_cluster'], 'delete')
            end, detail = home.wait_task(node, upid, timeout=900)
            if end == 'running':
                # MK Dec 2026 - still running is no failure: the step and its task stay, and
                # the fence loop settles it from PVE (the delete gone through or not)
                return False, (f"the delete of the stale copy at home has not ended yet: the step stays open "
                               f"until PVE says how it ended, and the guest counts on '{dr.name}' until then")
            if end != 'ok':
                return undo(f"the stale copy at home was not deleted: {detail or end}")
        sr_fence.save(vm['id'], fence_state='gone', fence_note='the stale copy at home was deleted for the failback')
        log_audit(user or 'system', 'site_recovery.stale_copy_deleted',
                  f"Plan '{_sl(plan['name'])}': the stale copy of {vmid} on '{home.name}' was deleted for its failback",
                  cluster=home.name, cluster_id=home.cid)
    # sent on before the move: a new active that finds the guest at home must take it for the
    # guest come home, not for the stale copy started again
    task = {k: v for k, v in dict(task, step='migrate', cluster=plan['target_cluster']).items() if k != 'upid'}
    sr_fence.set_phase(vm['id'], 'failing_back', task, send=True)
    try:
        home.refresh_guests()
        taken = home.guests.get(vmid)
    except Exception as e:
        logger.warning(f"[SR] {vmid}: whether its VMID is free at home was not read again ({e}); the move asks PVE")
        taken = None
    if taken is not None:
        return undo(f"VMID {vmid} on '{home.name}' was taken by another guest ('{taken.get('name') or '?'}') "
                    f"as soon as the stale copy freed it; the guest stays on '{dr.name}' and counts there. "
                    f"Fail it back again once that VMID is free")
    if not ha.confirm_step(f'failback of {vmid}'):
        return undo('not started: this instance does not hold the lease of its group')
    ok, err = _migrate_vm_cross_cluster(
        dr_mgr, home_mgr, dr_vmid, vm_type, stor_map, net_map, vmid,
        on_task=lambda upid, node_: sr_fence.note_task(vm['id'], upid, node_, plan['target_cluster'], 'migrate'),
        online=not offline)
    if not ok:
        noted = (_full_row(vm).get('sr_phase_task') or {})
        end = sr_fence.task_end(dr, noted) if noted.get('upid') else 'failed'
        if end == 'ok':
            logger.warning(f"[SR] the move of {vmid} home answered '{err}', yet PVE moved it")
        elif end in (None, 'running'):
            return False, (f"{err}; whether PVE finished the move is read again from its task, the step "
                           f"stays open until then and the guest counts on '{dr.name}'")
        else:
            return undo(err)
    finish_failback(_full_row(vm), home, start=restart, user=user)
    return True, ''


@_on_the_plan()
def execute_failover(plan_id, failover_type='planned', authorized_vmids=None, only_vmids=None, offline=False,
                     user='system'):
    """Main failover orchestrator. Runs in greenlet.

    failover_type: 'planned', 'emergency', 'failback'
    only_vmids: the guests an operator picked for this run; None is the whole plan.
    """
    plan = _get_plan(plan_id)
    if not plan:
        logger.error(f"[SR] Plan {plan_id} not found")
        return

    event_id = _create_event(plan_id, failover_type)
    vms = _get_plan_vms(plan_id)
    # MK Sep 2026 - the route authorized a VM list and then spawned us, and we read the
    # list again from the database. Anything added in between - by a second request, or by
    # the same caller racing their own approval - was acted on without ever being
    # authorized. Work on the intersection with what was actually approved. None means an
    # internal caller (the scheduler) that has no per-request authorization to carry.
    if authorized_vmids is not None:
        _approved = {str(v) for v in authorized_vmids}
        _before = len(vms)
        vms = [v for v in vms if str(v.get('vmid')) in _approved]
        if len(vms) != _before:
            logger.warning(f"[SR] plan {plan_id}: {_before - len(vms)} VM(s) were added "
                           f"after authorization and are excluded from this failover")
    if only_vmids is not None:
        _picked = {str(v) for v in only_vmids}
        vms = [v for v in vms if str(v.get('vmid')) in _picked]
    results = {}
    # MK Oct 2026 - a plan can be failed over guest by guest. A failover moves the guests
    # still at the source and a failback the ones failed over; a guest already where this
    # run would put it is listed as skipped, not started or migrated a second time
    going_home = failover_type == 'failback'
    for vm in [v for v in vms if bool(v.get('failed_over')) != going_home]:
        results[str(vm['vmid'])] = {'success': True, 'skipped': True, 'error': '', 'vm_name': vm.get('vm_name', ''),
                                    'reason': 'not failed over' if going_home else 'failed over already'}
    vms = [v for v in vms if bool(v.get('failed_over')) == going_home]
    boot_groups = _group_vms_by_boot(vms)
    failed = cancelled = False

    logger.info(f"[SR] Starting {failover_type} failover for plan '{_sl(plan['name'])}' ({len(vms)} VMs, {len(boot_groups)} boot groups)")
    _broadcast_progress(plan_id, f"Starting {failover_type} failover...", 0)

    # pre-webhook
    _fire_webhook(plan.get('pre_failover_webhook'))

    # determine source/target based on type
    if failover_type == 'failback':
        # reverse: target becomes source, source becomes target
        src_id = plan['target_cluster']
        tgt_id = plan['source_cluster']
    else:
        src_id = plan['source_cluster']
        tgt_id = plan['target_cluster']

    src_mgr = cluster_managers.get(src_id)
    tgt_mgr = cluster_managers.get(tgt_id)
    # MK Dec 2026 - the heartbeat's own run (it alone hands over no approved list): a source an
    # admin put behind a reverse proxy since the heartbeat claimed the plan is held as the
    # heartbeat holds one (_held_by_the_proxy), before it is asked or a guest started.
    # An emergency failover by hand goes on
    if failover_type == 'emergency' and authorized_vmids is None and _behind_a_proxy(src_mgr):
        log_audit('system', 'site_recovery.auto_failover_blocked',
                  f"Auto-failover for '{_sl(plan['name'])}' held: its source cluster was put behind a "
                  f"reverse proxy before the run began")
        _abort_before_move(plan_id, event_id, plan, 'Auto-failover held: the source cluster is reached '
                                                    'through a reverse proxy, whose outage is no sign that '
                                                    'the site is down')
        return
    if failover_type == 'emergency' and src_mgr is not None and not getattr(src_mgr, 'is_connected', False):
        # MK Dec 2026 (#806) - not connected is what PegaProx last saw, not what is: three
        # failed calls set it and only a login clears it. A source that answers is logged in
        # to once for this run, so a guest still running there is seen and refused
        _look_again(src_mgr)

    net_map = plan.get('network_mappings', {})
    stor_map = plan.get('storage_mappings', {})

    reverse_issues = []
    if failover_type == 'failback':
        # the direction swap above is only half of it — the mappings are stored
        # source→target and have to be read the other way round on the way home,
        # or the VMs come back onto the DR site's storage and bridge names
        stor_map, _si = _reverse_mapping(stor_map, 'Storage')
        net_map, _ni = _reverse_mapping(net_map, 'Network')
        reverse_issues = _si + _ni

    # NS 2026-04-24 — pre-flight: catch bad mappings BEFORE we start moving VMs.
    # A typo like `local-lvm` → `local-lvmm` used to fail silently mid-migration
    # with a Proxmox 500; now we fail fast with a clear message.
    preflight_issues = validate_mappings(tgt_mgr, stor_map, net_map) if failover_type != 'emergency' else []
    preflight_issues = reverse_issues + preflight_issues
    preflight_errors = [i for i in preflight_issues if i.get('severity') == 'error']
    if preflight_errors:
        msg = '; '.join(i['msg'] for i in preflight_errors[:3])
        logger.error(f"[SR] Pre-flight failed for plan '{_sl(plan['name'])}': {msg}")
        _broadcast_progress(plan_id, f"Pre-flight failed: {msg}", 100)
        _complete_event(event_id, 'failed', {'preflight_issues': preflight_issues, 'aborted': 'before any VM moved'})
        db = get_db()
        db.execute("UPDATE site_recovery_plans SET status = 'failed', updated_at = ? WHERE id = ?",
                   (datetime.utcnow().isoformat(), plan_id))
        return

    from pegaprox.core.replication_providers import plan_is_external
    external = plan_is_external(plan)
    provider = _provider_for(plan)
    if external and provider is None:
        _abort_before_move(
            plan_id, event_id, plan,
            f"Replication provider '{plan.get('provider_id') or ''}' is not loaded")
        return

    # MK Oct 2026 - a target with a transfer network the migrations cannot use: said up
    # front here, each guest's log line and the audit say it again
    if failover_type != 'emergency' and tgt_mgr is not None and vms:
        try:
            _xfer = transfer_net.migration_route(tgt_mgr)
            if _xfer and not _xfer['host']:
                _broadcast_progress(plan_id, _xfer['note'], 0, names_nodes=True)
        except Exception as e:
            logger.debug(f"[SR] transfer network of {tgt_id} not read: {e}")

    total_vms = len(vms)
    completed = 0
    # MK Nov 2026 - an emergency failover starts each guest's replica, under the VMID the
    # replica has on the target. A failback asks the same for a mark from before that VMID
    # was kept (_old_mark_refusal)
    if external:
        replicas = {}
    elif failover_type == 'emergency':
        replicas = replica_vmids(plan, vms)
    elif going_home:
        replicas = replica_vmids(plan, [v for v in vms if _mark_before_the_vmid(v)])
    else:
        replicas = {}

    for group_idx, (group_num, group_vms) in enumerate(boot_groups):
        logger.info(f"[SR] Boot group {group_num} ({len(group_vms)} VMs)")
        _broadcast_progress(plan_id, f"Boot group {group_num}...", int(completed / total_vms * 100))

        for vm in group_vms:
            vmid = vm['vmid']
            vm_type = vm.get('vm_type', 'qemu')
            vm_name = vm.get('vm_name', f'VM {vmid}')
            if cancelled or _stopping(plan_id):
                # the guest before this one finished its step; this one is not begun
                cancelled = True
                results[str(vmid)] = {'success': False, 'cancelled': True, 'vm_name': vm_name,
                                      'error': 'not started: the run was cancelled'}
                continue

            # what refuses the guest before anything is written or asked; reads only
            err = None
            seen = None
            guest_key = None if going_home else _take_guest(plan['source_cluster'], vmid)
            # its VMID on the DR site: the replica's for an emergency failover, where its
            # failover put it for a failback, its own for a planned migration
            dr_vmid = _dr_vmid_of(vm) if going_home else vmid
            if failover_type == 'emergency':
                # an external plan has no pre-seeded replica: the provider creates its
                # guest during this run
                why = None
                if not external:
                    dr_vmid, why = replicas[int(vmid)]
                if why:
                    err = f"not started: {why}"
                    logger.error(f"[SR] refusing emergency start of {_sl(vm_name)} ({vmid}): {why}")
                elif taken_by_another_plan(plan, vm):
                    err = f"not started: {taken_by_another_plan(plan, vm)}"
                    logger.error(f"[SR] refusing emergency start of {_sl(vm_name)} ({vmid}): {err}")
                else:
                    _running, _checked = _source_vm_is_running(src_mgr, vmid)
                    seen = (_running, _checked)
                    if _running:
                        err = ("source guest is still running - this is not an "
                               "emergency; stop it or use planned failover")
                        logger.error(f"[SR] refusing emergency start of {_sl(vm_name)} ({vmid}): "
                                     f"the source is reachable and the guest is running")
                    elif _checked and _still_releasing(vm):
                        # the source answers, so the release of its earlier fence finishes first
                        err = f"not started: {_still_releasing(vm)}"
                        logger.error(f"[SR] refusing emergency start of {_sl(vm_name)} ({vmid}): {err}")
                    elif not _checked:
                        # MK Dec 2026 (#806) - a release still pending is taken over: the copy at
                        # the source still carries the fence it was to lose (its config, its HA
                        # state), and the loop owes it the fence again from the same record
                        logger.warning(f"[SR] source state for {vmid} could not be verified "
                                       f"(cluster unreachable) - starting the replica anyway, "
                                       f"which is what emergency failover is for")
            elif not src_mgr or not src_mgr.is_connected:
                err = "Source cluster not connected"
            elif external:
                # the DR guest is created during this run, not pre-seeded, and on failback the
                # copy at home is the one the provider brings back. What still applies is the
                # mark of the guest itself: another plan's, and a fence that is not seen yet
                err = failback_refusal(vm) if going_home else (taken_by_another_plan(plan, vm)
                                                               or _still_releasing(vm))
                if err:
                    logger.warning(f"[SR] {_sl(vm_name)} ({vmid}): {err}")
            else:
                # MK Jul 2026 (#413) - fast pre-flight: a target VMID already
                # present (pre-seeded by replication) can't be reconciled by
                # qmigrate, which would only abort after a long transfer. Detect
                # it up front and point the operator at Emergency Failover, which
                # starts the already-replicated target, instead of churning.
                _tgt_vmid = vm.get('target_vmid') or vmid
                if going_home:
                    # home it takes its own VMID again; _tgt_vmid names one on the DR site
                    err = _old_mark_refusal(vm, replicas.get(int(vmid)), src_id)
                    if err is None:
                        err = failback_refusal(vm)
                    # a copy at home seen fenced is deleted by the step itself (#806)
                    if err is None and tgt_mgr and _effective_fence(vm) != 'fenced' \
                            and _target_vmid_exists(tgt_mgr, vmid):
                        err = _home_vmid_in_use(vm, src_mgr, src_id, tgt_id)
                    if err:
                        logger.warning(f"[SR] {_sl(vm_name)} ({vmid}): {err}")
                elif taken_by_another_plan(plan, vm) or _still_releasing(vm):
                    err = taken_by_another_plan(plan, vm) or _still_releasing(vm)
                    logger.warning(f"[SR] {_sl(vm_name)} ({vmid}): {err}")
                elif tgt_mgr and _target_vmid_exists(tgt_mgr, _tgt_vmid):
                    err = (f"Target VMID {_tgt_vmid} already exists on '{tgt_id}' "
                           f"(likely pre-seeded by replication). Live/planned migration "
                           f"cannot reconcile an existing VMID - use Emergency Failover "
                           f"to start the replicated target instead.")
                    logger.warning(f"[SR] {_sl(vm_name)} ({vmid}): {err}")
                if err is None and tgt_mgr:
                    err = _tunnel_refusal(src_mgr, tgt_mgr, dr_vmid if going_home else vmid, vm_type)
                    if err:
                        logger.warning(f"[SR] {_sl(vm_name)} ({vmid}): {err}")

            # MK Oct 2026 (#625) - the mark goes in before the step and to the members at
            # once, so the confirm round carries it: a leader gone right after the start
            # leaves the next one a mark that holds the guest's replication (HELD_JOB_SQL),
            # not a replica its next run stops and purges. A failback clears it after its
            # step for the same reason.
            # MK Dec 2026 (#806) - each step also writes what it is doing (sr_phase) and the
            # PVE task it waits on, and what is owed to the copy left at the source: a
            # restart or a new active finishes or undoes it from there (sr_fence.reconcile)
            if err is not None:
                ok = False
            elif external:
                with sr_fence.holding(vm['id']):
                    logger.info(f"[SR] External {failover_type} {_sl(vm_name)} ({vmid}): {src_id} → {tgt_id}")
                    _broadcast_progress(plan_id, f"Recovering {_sl(vm_name)}...", int(completed / total_vms * 100))
                    ok, err, started_vmid = _external_failover_guest(
                        plan, failover_type, src_mgr, tgt_mgr, src_id, tgt_id, vm, stor_map, net_map,
                        seen=seen, user=user)
                    if started_vmid and not going_home:
                        dr_vmid = started_vmid
            else:
                with sr_fence.holding(vm['id']):
                    if failover_type == 'emergency':
                        _broadcast_progress(plan_id, f"Starting {_sl(vm_name)} on target...",
                                            int(completed / total_vms * 100))
                        ok, err = _emergency_one(plan, vm, src_mgr, tgt_mgr, seen, dr_vmid, vm_type)
                    elif going_home:
                        logger.info(f"[SR] Failback of {_sl(vm_name)} ({dr_vmid}"
                                    + (f" as {vmid}" if dr_vmid != vmid else '') + f"): {src_id} → {tgt_id}")
                        _broadcast_progress(plan_id, f"Migrating {_sl(vm_name)}...", int(completed / total_vms * 100))
                        ok, err = _failback_one(plan, vm, src_mgr, tgt_mgr, stor_map, net_map, vm_type, offline,
                                                user=user)
                    else:
                        logger.info(f"[SR] Migrating {_sl(vm_name)} ({vmid}): {src_id} → {tgt_id}")
                        _broadcast_progress(plan_id, f"Migrating {_sl(vm_name)}...", int(completed / total_vms * 100))
                        ok, err = _planned_one(plan, vm, src_mgr, tgt_mgr, stor_map, net_map, vm_type)

            _let_guest_go(guest_key)
            results[str(vmid)] = {'success': ok, 'error': err, 'vm_name': vm_name, 'dr_vmid': dr_vmid}
            if not ok:
                logger.error(f"[SR] Failed for {_sl(vm_name)}: {err}")
                failed = True
            else:
                logger.info(f"[SR] {_sl(vm_name)} OK")

            completed += 1

        # wait boot_delay before next group (use first VM's delay in group)
        if group_idx < len(boot_groups) - 1 and not cancelled:
            delay = group_vms[0].get('boot_delay', 30)
            if delay > 0:
                logger.info(f"[SR] waiting {delay}s before next boot group")
                _broadcast_progress(plan_id, f"Waiting {delay}s before next group...", int(completed / total_vms * 100))
                # a second at a time, so a cancel does not wait out the delay
                until = time.monotonic() + delay
                while time.monotonic() < until and not _stopping(plan_id):
                    time.sleep(min(1.0, until - time.monotonic()))

    # done; a cancelled run leaves the plan ready, as the cancel did before, with what it
    # moved marked per guest
    final_status = 'failed' if failed else 'completed'
    _complete_event(event_id, 'cancelled' if cancelled else final_status, results)

    db = get_db()
    now = datetime.utcnow().isoformat()
    db.execute("UPDATE site_recovery_plans SET status = ?, last_failover = ?, updated_at = ? WHERE id = ?",
               ('ready' if cancelled else final_status, now, now, plan_id))
    if cancelled:
        final_status = 'cancelled'

    _fire_webhook(plan.get('post_failover_webhook'))
    _broadcast_progress(plan_id, f"Failover {final_status}", 100)

    log_audit('system', f'site_recovery.{failover_type}_complete',
              f"Plan '{_sl(plan['name'])}' {failover_type} {final_status}: {completed}/{total_vms} VMs"
              + (f", {len(results) - completed} skipped" if len(results) > completed else ''))

    logger.info(f"[SR] Failover {final_status} for '{_sl(plan['name'])}': {sum(1 for r in results.values() if r['success'])}/{total_vms} succeeded")


def finish_discard(r, user, mode, tgt_mgr=None):
    """MK Dec 2026 (#806) - the guest stays where its failover put it: the copy there is a
    plain guest again, the row leaves the plan and its replication job is switched off (the
    plan no longer holds it, and its next run would replace the guest with the old source)."""
    from pegaprox.api.site_recovery import _release_held_replication
    plan = _get_plan(r['plan_id']) or {'name': r.get('plan_name') or '', 'source_cluster': r.get('source_cluster'),
                                       'target_cluster': r.get('target_cluster')}
    kind = 'lxc' if (r.get('vm_type') or 'qemu') == 'lxc' else 'qemu'
    dr = int(r.get('failed_over_vmid') or 0) or int(r['vmid'])
    if tgt_mgr is None:
        tgt_mgr = cluster_managers.get(plan['target_cluster'])
    if tgt_mgr is not None:
        sr_fence.untag_active(sr_fence.Site(plan['target_cluster'], tgt_mgr), kind, dr)
    held = _release_held_replication(plan, r)
    get_db().execute('DELETE FROM site_recovery_vms WHERE id = ?', (r['id'],))
    try:
        sr_fence.synced(f"guest {r['vmid']} left its recovery plan")
    except OSError as e:
        logger.error(f"[SR] the discard of {r['vmid']} is not synced to disk: {e}")
    log_audit(user or 'system', 'site_recovery.discard',
              f"Plan '{_sl(plan.get('name') or '')}': {r['vmid']} stays on '{plan.get('target_cluster')}' as {dr}; "
              f"its copy at the source was {'deleted' if mode == 'delete' else 'kept stopped and detached'}"
              + (f", {held} replication job(s) switched off" if held else ''))
    return held


def _dr_copy_missing(plan, r, tgt_mgr):
    """Why the copy a failover put on the DR site cannot be seen there now, None when it is
    listed. A target that cannot be read is no proof either way."""
    dr = int(r.get('failed_over_vmid') or 0) or int(r['vmid'])
    from pegaprox.core.replication_providers import plan_is_external
    if plan_is_external(plan) and not r.get('target_started'):
        # MK Dec 2026 - an external failover marks the guest before its provider names the copy
        # it brings up: until that copy started, the VMID on the mark is the guest's own, and a
        # guest listed under it on the DR site may be anybody's
        return f"its provider never started a copy of it on the DR site, {dr} there is no proof of one"
    site = sr_fence.Site(plan['target_cluster'], tgt_mgr)
    why = site.why_not()
    if why is None:
        try:
            site.refresh_guests()
        except Exception as e:
            logger.warning(f"[SR] the guests of '{site.name}' not read before a discard: {e}")
            why = f"'{site.name}' could not be read"
    if why:
        return f"whether its copy {dr} on the DR site is there could not be told ({why})"
    if site.guests.get(dr) is None:
        return f"its copy {dr} is not on '{site.name}' any more, the copy at the source is the only one left"
    return None


def _discard_one(plan, vm, mode, src_mgr, tgt_mgr, user):
    """One guest discarded: (ok, err, note). The copy at the source is deleted or kept
    stopped and detached; either way it leaves its PVE HA resource behind."""
    vmid = int(vm['vmid'])
    kind = 'lxc' if (vm.get('vm_type') or 'qemu') == 'lxc' else 'qemu'
    sid = f"{'ct' if kind == 'lxc' else 'vm'}:{vmid}"
    since = datetime.utcnow().isoformat()
    sr_fence.set_phase(vm['id'], 'discarding', {'step': mode, 'since': since, 'cluster': plan['source_cluster']})
    r = _full_row(vm)
    note = ''
    if _effective_fence(r) != 'gone':
        src = sr_fence.Site(plan['source_cluster'], src_mgr)
        why = src.why_not()
        try:
            if why is None:
                src.read()
        except Exception as e:
            why = f"'{src.name}' could not be read: {e}"
        if why:
            sr_fence.set_phase(vm['id'], '')
            return False, why, ''
        entry = src.guests.get(vmid)
        if entry is None:
            note = 'there was no copy at the source any more'
        else:
            node = entry.get('node')
            try:
                cfg = src.config(node, kind, vmid)
            except Exception as e:
                sr_fence.set_phase(vm['id'], '')
                return False, f'the copy at the source could not be read: {e}', ''
            fp = sr_fence.fingerprint(kind, cfg)
            was = (r.get('source_restore') or {}).get('fingerprint')
            if was and fp and fp != was:
                note = f"VMID {vmid} at the source holds another guest now, left alone"
            elif entry.get('status') == 'running':
                sr_fence.set_phase(vm['id'], '', fence_state='owed', fence_note='the copy at the source runs again')
                sr_fence.kick()
                return False, 'the copy at the source runs again; PegaProx fences it first, then try again', ''
            else:
                # MK Dec 2026 - a delete only beside a copy on the DR site that is there: a
                # plan that still says failed over while that copy was removed there had its
                # purge take the only copy of the guest left
                missing = _dr_copy_missing(plan, r, tgt_mgr) if mode == 'delete' else None
                if missing:
                    sr_fence.set_phase(vm['id'], '')
                    return False, f"{missing}: the copy at the source is not deleted", ''
                try:
                    if sid in (src.ha or {}):
                        src.write('DELETE', f'/cluster/ha/resources/{sid}', what=f'HA off the discarded copy of {vmid}')
                    if mode == 'delete':
                        upid = src.write('DELETE', f'/nodes/{node}/{kind}/{vmid}',
                                         params={'purge': 1, 'destroy-unreferenced-disks': 1},
                                         what=f'deleting the discarded copy of {vmid}')
                        if upid:
                            sr_fence.note_task(vm['id'], upid, node, plan['source_cluster'], 'delete')
                            end, detail = src.wait_task(node, upid, timeout=900)
                            if end == 'running':
                                # still running is no failure: the loop settles it from its task
                                return False, ('the delete of the copy at the source has not ended yet: the step '
                                               'stays open until PVE says how it ended'), ''
                            if end != 'ok':
                                sr_fence.set_phase(vm['id'], '')
                                return False, f'the copy at the source was not deleted: {detail or end}', ''
                        note = 'the copy at the source was deleted'
                    else:
                        tags = [t for t in sr_fence._tags(cfg.get('tags')) if t != sr_fence.TAG_FENCED]
                        if sr_fence.TAG_DETACHED not in tags:
                            tags.append(sr_fence.TAG_DETACHED)
                        target_name = sr_fence._cluster_name(plan['target_cluster'])
                        text = (f"**PegaProx Site Recovery:** detached from plan '{plan['name']}' on "
                                f"{since[:19].replace('T', ' ')} UTC by {user}. The guest lives on "
                                f"'{target_name}' as {int(r.get('failed_over_vmid') or vmid)}; this copy is "
                                f"kept stopped.")
                        data = {'tags': ';'.join(tags), 'onboot': 0,
                                'description': sr_fence.note_block(r, text) + sr_fence.strip_note(cfg.get('description'))}
                        src.put_config(node, kind, vmid, data, what=f'detaching the copy of {vmid}')
                        # the start gate reads the detached tag from the cached guest list, and
                        # the row that held the copy goes in a moment
                        sr_fence.forget_guest_list(plan['source_cluster'])
                        note = 'the copy at the source is kept stopped and detached'
                except Exception as e:
                    sr_fence.set_phase(vm['id'], '')
                    return False, str(e), ''
    if ((r.get('source_restore') or {}).get('ha')):
        note += (f"; it was in PVE HA at the source: add it to HA on "
                 f"'{sr_fence._cluster_name(plan['target_cluster'])}' if it should be")
    finish_discard(r, user, mode, tgt_mgr)
    return True, '', note


@_on_the_plan('discard')
def execute_discard(plan_id, vmids, mode='keep', user='system', back_to='ready'):
    """MK Dec 2026 (#806) - the guests stay on the target for good (POST .../discard)."""
    plan = _get_plan(plan_id)
    if not plan:
        return
    event_id = _create_event(plan_id, 'discard', user)
    picks = {int(v) for v in vmids}
    src_mgr = cluster_managers.get(plan['source_cluster'])
    tgt_mgr = cluster_managers.get(plan['target_cluster'])
    results, failed = {}, False
    for vm in [v for v in _get_plan_vms(plan_id) if int(v['vmid']) in picks]:
        if _stopping(plan_id):
            results[str(vm['vmid'])] = {'success': False, 'cancelled': True, 'error': 'not started: cancelled'}
            continue
        if not vm.get('failed_over'):
            results[str(vm['vmid'])] = {'success': False, 'error': 'not failed over'}
            failed = True
            continue
        with sr_fence.holding(vm['id']):
            try:
                ok, err, note = _discard_one(plan, vm, mode, src_mgr, tgt_mgr, user)
            except Exception as e:
                ok, err, note = False, str(e), ''
                try:
                    sr_fence.set_phase(vm['id'], '')
                except Exception:
                    pass
        results[str(vm['vmid'])] = {'success': ok, 'error': err, 'note': note, 'vm_name': vm.get('vm_name', '')}
        failed = failed or not ok
    # MK Dec 2026 - a cancel is said as such, as a failover run says it, and the plan comes
    # back from 'cancelling' (what the cancel route set) as well as from 'running'
    cancelled = any(v.get('cancelled') for v in results.values())
    status = 'cancelled' if cancelled else ('failed' if failed else 'completed')
    _complete_event(event_id, status, dict(results, mode=mode))
    get_db().execute("UPDATE site_recovery_plans SET status = ?, updated_at = ? WHERE id = ? "
                     "AND status IN ('running', 'cancelling')", (back_to, datetime.utcnow().isoformat(), plan_id))
    _broadcast_progress(plan_id, f'Discard {status}', 100)


def _keep_off_vmids(plan, replicas):
    """MK Jan 2027 - the VMIDs a test clone in a tenant's range must not take: every guest of
    the plan and its replica, and what the source lists. The lowest free one in the range is
    often the VMID of a plan guest not replicated yet, and its replica would come to sit on
    the clone (or a later run take the clone for it)."""
    off = set()
    for vm in _get_plan_vms(plan['id']):
        for key in ('vmid', 'target_vmid'):
            try:
                off.add(int(vm.get(key)))
            except (TypeError, ValueError):
                pass
    for there, _why in (replicas or {}).values():
        if there:
            off.add(int(there))
    src = cluster_managers.get(plan['source_cluster'])
    try:
        for g in (src.get_vm_resources() if src is not None else None) or []:
            try:
                off.add(int(g.get('vmid')))
            except (TypeError, ValueError, AttributeError):
                continue
    except Exception as e:
        logger.debug(f"[SR] test failover: guests of the source unread for the clone VMIDs: {e}")
    return off


def _test_clone_vmid(tgt_mgr, cluster_id, target_vmid, node_vmids, vmid_range, made, keep_off):
    """(VMID of the test clone of replica target_vmid, None) or (None, why). Without a
    vmid_range the replica's VMID + 90000, the next free one up. With one, the tenant's
    (start, end), the lowest VMID of it that no guest of the target has, no other job here
    holds, this run did not clone to already (made) and keep_off does not name, once
    Proxmox VE takes it, as the clone route picks one. MK Jan 2027"""
    if not vmid_range:
        test_vmid = target_vmid + 90000
        while test_vmid in node_vmids:
            test_vmid += 1
        return test_vmid, None
    from pegaprox.core import target_vmid as tv
    start, end = vmid_range
    lo, hi = start, end
    bounds = tv.next_id_bounds(tgt_mgr)
    if bounds:
        lo, hi = max(start, bounds[0]), min(end, bounds[1] - 1)
    try:
        rows = tgt_mgr.get_vm_resources(max_age=tv.RESOURCES_MAX_AGE)
    except Exception:
        rows = None
    if not isinstance(rows, list) or getattr(rows, 'unavailable', False) is True:
        return None, (f"not cloned: the guests of the target could not be read for a VMID in the "
                      f"tenant's range ({start}-{end})")
    skip = set(tv.claimed(cluster_id)) | {c['vmid'] for c in made} | set(node_vmids) | set(keep_off)
    tries = 0
    for v in tv.free_ids(rows, lo, hi, skip=skip):
        state, _why = tv.ask(tgt_mgr, v)
        if state in ('free', 'unknown'):
            return v, None
        tries += 1
        if tries >= tv.PICK_TRIES:
            break
    return None, f"not cloned: no free VMID left in the tenant's range ({start}-{end})"


@_on_the_plan('test')
def execute_test_failover(plan_id, console_vmids=None, authorized_vmids=None, back_to='ready', vmid_range=None):
    """Clone replicated VMs on target, start in test mode.
    VMs stay running until user triggers cleanup.

    console_vmids: the plan's guests the caller may see the console of. Each clone that
    started gets a boot screenshot for the evidence if its guest is among them
    (sr_boot_shots.py); None takes none.
    authorized_vmids: the guests the route authorized, as for execute_failover.
    back_to: the status the plan had before the test, for a test with nothing to clone.
    vmid_range: (start, end) of the caller's tenant, the clones get VMIDs in it (the route
    reads it, the worker has no caller); None keeps the replica's VMID + 90000."""
    plan = _get_plan(plan_id)
    if not plan:
        return

    event_id = _create_event(plan_id, 'test')
    vms = _get_plan_vms(plan_id)
    # NS Oct 2026 - a guest added to the plan after the route checked it is not cloned and
    # started here, the same hold execute_failover keeps
    if authorized_vmids is not None:
        _approved = {str(v) for v in authorized_vmids}
        _before = len(vms)
        vms = [v for v in vms if str(v.get('vmid')) in _approved]
        if len(vms) != _before:
            logger.warning(f"[SR] plan {plan_id}: {_before - len(vms)} VM(s) were added "
                           f"after authorization and are excluded from this test")
    tgt_mgr = cluster_managers.get(plan['target_cluster'])
    results = {}
    test_vmids = []
    provider_handles = []
    booted = []
    from pegaprox.core.replication_providers import plan_is_external

    logger.info(f"[SR] Test failover for '{_sl(plan['name'])}' ({len(vms)} VMs)")
    _broadcast_progress(plan_id, "Starting test failover...", 0)

    # MK May 2026 (#413) — guard against tgt_mgr=None so the loop body
    # surfaces a useful error instead of an AttributeError under `except Exception`.
    if tgt_mgr is None:
        for vm in vms:
            results[str(vm['vmid'])] = {'success': False,
                                        'error': f"Target cluster '{plan['target_cluster']}' not connected / not configured in PegaProx"}
        logger.error(f"[SR] Test failover: target cluster '{plan['target_cluster']}' unreachable; aborting plan '{_sl(plan['name'])}'")
    replicas = replica_vmids(plan, vms) if tgt_mgr is not None and not plan_is_external(plan) else {}
    keep_off = _keep_off_vmids(plan, replicas) if vmid_range and replicas else set()

    for i, vm in enumerate(vms):
        if tgt_mgr is None:
            break
        vmid = vm['vmid']
        vm_name = vm.get('vm_name', f'VM {vmid}')
        if _stopping(plan_id):
            # what is cloned stays for the cleanup, nothing more is cloned
            results[str(vmid)] = {'success': False, 'cancelled': True, 'vm_name': vm_name,
                                  'error': 'not cloned: the test was cancelled'}
            continue
        # MK May 2026 (#413) - site_recovery_vms has a `target_vmid` column for
        # asymmetric VMID mappings (xcrepl that renumbers, manual restore to a
        # new ID, etc). Prefer it when the operator filled it in; fall back to
        # the source vmid which is the common case (PVE qmigrate preserves the
        # ID). Either way, log which one we're looking for so the next debug
        # bundle tells us exactly why a detection failed.
        # MK Nov 2026 - nothing writes that column; the VMID a replication job keeps the
        # replica under counts as well (replica_vmids)
        other = None if vm.get('failed_over') else taken_by_another_plan(plan, vm)
        if vm.get('failed_over') or other:
            # MK Dec 2026 (#806) - its copy on the target is the running guest: a clone of
            # it would be its twin. Passed over, not counted as a failure, and before its
            # replica is looked for (what a replica that is the guest now says is no failure)
            results[str(vmid)] = {'success': True, 'skipped': True, 'vm_name': vm_name,
                                  'reason': other or ('failed over: its copy on the target is the running guest, '
                                                      'a test clone would be its twin')}
            continue
        if plan_is_external(plan):
            _broadcast_progress(plan_id, f"Preparing test copy of {_sl(vm_name)}...", int(i / len(vms) * 100))
            provider = _provider_for(plan)
            if provider is None:
                results[str(vmid)] = {
                    'success': False, 'vm_name': vm_name,
                    'error': f"Replication provider '{plan.get('provider_id') or ''}' is not loaded"}
                continue
            outcome, handle = _external_test_guest(provider, plan, tgt_mgr, vm, vmid_range)
            outcome['vm_name'] = vm_name
            results[str(vmid)] = outcome
            if handle:
                stored = _json_handle(handle)
                if stored:
                    provider_handles.append(stored)
                hv = _test_vmid_of(handle.get('test_vmid'))
                if hv and hv > 0:
                    test_vmids.append({'vmid': hv, 'vm_type': outcome.get('vm_type') or handle.get('vm_type')
                                       or vm.get('vm_type') or 'qemu'})
                # MK Dec 2026 - on the event before the next guest: a restart in between would
                # take the only record of this copy, which no guest list can be read back from
                _journal_test(event_id, plan, test_vmids, provider_handles)
            if outcome.get('success'):
                booted.append(sr_boot_shots.booted(
                    vm, outcome['test_vmid'], outcome.get('vm_type') or 'qemu', outcome.get('node')))
            continue
        target_vmid, why = replicas[int(vmid)]
        if why:
            results[str(vmid)] = {'success': False, 'error': f"not cloned: {why}"}
            logger.warning(f"[SR] Test failover: {_sl(vm_name)} ({vmid}) not cloned: {why}")
            continue
        _broadcast_progress(plan_id, f"Cloning {_sl(vm_name)}...", int(i / len(vms) * 100))

        try:
            # find the replicated VM on target and clone it
            node_status = tgt_mgr.get_node_status() or {}
            logger.info(f"[SR] Test failover: searching for VM {target_vmid} (source vmid={vmid}) on "
                        f"target cluster {plan['target_cluster']} across nodes {list(node_status.keys())}")
            found = False
            for node_name in node_status:
                try:
                    tgt_vms = tgt_mgr.get_vms(node_name) if hasattr(tgt_mgr, 'get_vms') else []
                    all_vmids = [v.get('vmid') for v in tgt_vms]
                    logger.info(f"[SR] Test failover: node {node_name} has {len(tgt_vms)} VMs: {all_vmids}")
                    for v in tgt_vms:
                        if v.get('vmid') == target_vmid:
                            # find free VMID for test clone — base off the target vmid we found
                            # MK Jan 2027 - in the tenant's range where the caller has one
                            test_vmid, no_id = _test_clone_vmid(tgt_mgr, plan['target_cluster'], target_vmid,
                                                                all_vmids, vmid_range, test_vmids, keep_off)
                            if no_id:
                                results[str(vmid)] = {'success': False, 'error': no_id}
                                found = True
                                break
                            vtype = vm.get('vm_type', 'qemu')
                            # #709 — a full clone of a (possibly running) LXC is only allowed FROM a
                            # snapshot. Take a throwaway snapshot on the replica, clone from it, wait
                            # for the clone task to finish reading it, then drop the snapshot. (Also
                            # closes the pre-existing start-before-clone-done race on the LXC path.)
                            _temp_snap = None
                            if vtype == 'lxc':
                                _snapn = f"srtest{test_vmid}"
                                _snr = tgt_mgr.create_snapshot(node_name, target_vmid, vtype, _snapn,
                                                               description='PegaProx SR test-failover (temporary)')
                                if isinstance(_snr, dict) and _snr.get('success'):
                                    _temp_snap = _snapn
                                    try:
                                        if _snr.get('task'):
                                            tgt_mgr._wait_for_task(node_name, _snr['task'], timeout=300)
                                    except Exception:
                                        pass
                                else:
                                    logger.warning(f"[SR] Test failover: temp snapshot on CT {target_vmid} failed "
                                                   f"({_snr.get('error') if isinstance(_snr, dict) else _snr}); trying a direct clone")
                            clone_result = tgt_mgr.clone_vm(node_name, target_vmid, vtype,
                                                            newid=test_vmid, name=f"SR-TEST-{vm_name}",
                                                            snapname=_temp_snap)
                            # clone_vm returns dict {success, error, data(task)?} OR truthy legacy value
                            clone_ok = clone_result.get('success') if isinstance(clone_result, dict) else bool(clone_result)
                            if _temp_snap:
                                try:
                                    _cupid = clone_result.get('data') if isinstance(clone_result, dict) else None
                                    if clone_ok and _cupid:
                                        tgt_mgr._wait_for_task(node_name, _cupid, timeout=600)
                                except Exception:
                                    pass
                                try:
                                    tgt_mgr.delete_snapshot(node_name, target_vmid, vtype, _temp_snap)
                                except Exception as _de:
                                    logger.warning(f"[SR] Test failover: couldn't delete temp snapshot "
                                                   f"{_temp_snap} on CT {target_vmid}: {_de}")
                            if clone_ok:
                                test_vmids.append({'vmid': test_vmid, 'vm_type': vtype})
                                # MK Jul 2026 (#413) — optionally disconnect every NIC
                                # BEFORE start so the test clone can't grab a live IP.
                                _iso = None
                                if plan.get('test_disconnect_nics'):
                                    _iso = _disconnect_test_nics(tgt_mgr, node_name, test_vmid, vtype)
                                    if not _iso.get('ok'):
                                        # The operator asked for isolation. Starting anyway is
                                        # the one outcome a TEST failover must never produce:
                                        # a clone of a running production guest, on its network,
                                        # with its addresses. Leave it stopped and say why.
                                        logger.error(
                                            f"[SR] Test failover: NIC isolation failed for test VM "
                                            f"{test_vmid} ({_iso.get('error')}) - leaving it stopped")
                                        results[str(vmid)] = {
                                            'success': False, 'test_vmid': test_vmid,
                                            'error': f"cloned OK but NIC isolation failed, not started: "
                                                     f"{_iso.get('error')}"}
                                        found = True
                                        break
                                    if _iso.get('unsupported'):
                                        logger.warning(
                                            f"[SR] Test failover: NIC isolation was requested but "
                                            f"link_down does not exist for {vtype} - test CT "
                                            f"{test_vmid} starts on the live network")
                                # NS Apr 2026: was start_vm() which doesn't exist — use vm_action
                                start_res = tgt_mgr.vm_action(node_name, test_vmid, vtype, 'start')
                                if start_res.get('success'):
                                    results[str(vmid)] = {'success': True, 'test_vmid': test_vmid}
                                    booted.append(sr_boot_shots.booted(vm, test_vmid, vtype, node_name))
                                else:
                                    results[str(vmid)] = {'success': False, 'test_vmid': test_vmid,
                                                          'error': f"cloned OK but start failed: {start_res.get('error', 'unknown')}"}
                            else:
                                err = clone_result.get('error', 'Clone failed') if isinstance(clone_result, dict) else 'Clone failed'
                                results[str(vmid)] = {'success': False, 'error': err}
                            found = True
                            break
                except Exception as e:
                    logger.warning(f"[SR] Test failover: exception probing node {node_name} for VM {target_vmid}: {e}")
                    continue
                if found:
                    break
            if not found:
                # NS Jan 2027 - the nodes it looked through are in the log line above, not in
                # the event: that is read by accounts shown only the nodes of their own guests
                results[str(vmid)] = {'success': False,
                                      'error': f"VM not found on target (looked for vmid {target_vmid})"}
                logger.warning(f"[SR] Test failover: VM {target_vmid} not found on target {plan['target_cluster']}")
        except Exception as e:
            results[str(vmid)] = {'success': False, 'error': str(e)}

    # NS 2026-04-24 — track ok/failed/total so "6 out of 10 VMs cloned" is visible
    # to admins. Old code marked the whole test as "completed" if even one VM worked.
    ok_count = sum(1 for r in results.values() if r.get('success') and not r.get('skipped'))
    failed_count = sum(1 for r in results.values() if not r.get('success'))
    total = sum(1 for r in results.values() if not r.get('skipped'))
    passed_over_only = total == 0 and any(r.get('skipped') for r in results.values())
    if passed_over_only:
        # MK Dec 2026 - every guest failed over (or another plan's): nothing to clone and
        # nothing failed. Not a failed test, and the plan keeps the status it had
        event_status = 'completed'
    elif total == 0:
        event_status = 'failed'
    elif failed_count == 0:
        event_status = 'completed'
    elif ok_count == 0:
        event_status = 'failed'
    else:
        event_status = 'partial'

    summary = {
        'results': results,
        'test_vmids': test_vmids,
        'counts': {'ok': ok_count, 'failed': failed_count, 'total': total},
    }
    if provider_handles:
        summary['provider_handles'] = provider_handles
        summary['provider_id'] = plan.get('provider_id') or ''
    # MK Oct 2026 - the event is complete before the boot screenshots: the outcome is
    # decided without them, and a cleanup started while they are taken finds the clones
    shots = sr_boot_shots.pending(booted)
    if shots:
        summary['screenshots'] = shots
    _complete_event(event_id, event_status, summary)
    if shots:
        _broadcast_progress(plan_id, f"Taking boot screenshots of {len(booted)} test VM(s)...", 95)
        shots = sr_boot_shots.run(tgt_mgr, plan_id, event_id, booted, console_vmids)

    db = get_db()
    now = datetime.utcnow().isoformat()
    if passed_over_only:
        db.execute("UPDATE site_recovery_plans SET status = ?, last_test = ?, updated_at = ? WHERE id = ? "
                   "AND status = 'testing'", (back_to, now, now, plan_id))
        _broadcast_progress(plan_id, 'Test failover: nothing to clone, every guest is failed over', 100)
    elif event_status == 'failed':
        db.execute("UPDATE site_recovery_plans SET status = 'failed', last_test = ?, updated_at = ? WHERE id = ?", (now, now, plan_id))
        _broadcast_progress(plan_id, f"Test failover failed — 0/{total} VMs cloned.", 100)
    else:
        db.execute("UPDATE site_recovery_plans SET last_test = ?, updated_at = ? WHERE id = ?", (now, now, plan_id))
        # keep status as 'testing' until cleanup
        if event_status == 'partial':
            _broadcast_progress(plan_id, f"Test partial: {ok_count}/{total} cloned, {failed_count} failed. Review events + cleanup.", 100)
        else:
            _broadcast_progress(plan_id, f"Test failover complete: {ok_count}/{total} cloned. Cleanup when ready.", 100)

    # out of the guests a clone was tried for, as the progress line says; the ones passed over
    # (failed over, another plan's) are said apart
    passed_over = sum(1 for r in results.values() if r.get('skipped'))
    log_audit('system', 'site_recovery.test_complete',
              f"Test failover for '{_sl(plan['name'])}': {ok_count}/{total} VMs cloned"
              + (f", {passed_over} passed over" if passed_over else '')
              + (f", boot screenshots: {shots['taken']} taken, {shots['failed']} failed, "
                 f"{shots['skipped']} skipped" if shots else ''))
    logger.info(f"[SR] Test failover complete for '{_sl(plan['name'])}': {len(test_vmids)} clones created")


def _release_test_guests(tgt_mgr, test_vmids, foreign=None):
    """Stop and delete the test guests this cleanup still owns. The rest stay listed. An
    entry whose VMID holds a guest under another name now goes to foreign (a list) instead."""
    left = []
    for entry in test_vmids:
        # LW: entry can be dict {vmid, vm_type} or int (legacy)
        if isinstance(entry, dict):
            test_vmid = entry.get('vmid', 0)
            vtype = entry.get('vm_type', 'qemu')
        else:
            test_vmid = entry
            vtype = 'qemu'
        try:
            # NS Apr 2026: locate test VM via cluster resources (was iterating all nodes)
            looked = False
            try:
                res = tgt_mgr._api_get(
                    f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/cluster/resources",
                    params={'type': 'vm'}
                )
                target_node = None
                current_status = None
                current_name = ''
                if res.status_code == 200:
                    looked = True
                    for r in res.json().get('data', []):
                        if int(r.get('vmid', 0)) == int(test_vmid):
                            target_node = r.get('node')
                            current_status = r.get('status')
                            current_name = str(r.get('name') or '')
                            break
            except Exception:
                target_node = None
                current_status = None
            if not looked:
                left.append(entry)
                continue

            # the clone is named SR-TEST-<guest>; under any other name the VMID was taken
            # by another guest since and is not ours to remove
            if target_node and not current_name.startswith('SR-TEST-'):
                logger.warning(f"[SR] VMID {test_vmid} now belongs to '{_sl(current_name)}', "
                               f"not a test clone - left alone")
                if foreign is not None:
                    foreign.append(entry)
                continue

            if target_node:
                try:
                    # NS: was stop_vm/delete_vm — use vm_action; ignore "already stopped" errors
                    if current_status == 'running':
                        tgt_mgr.vm_action(target_node, test_vmid, vtype, 'stop', force=True)
                        time.sleep(3)
                    gone = tgt_mgr.delete_vm(target_node, test_vmid, vtype, purge=True)
                    if isinstance(gone, dict) and not gone.get('success'):
                        left.append(entry)
                        continue
                    logger.info(f"[SR] Cleaned up test VM {test_vmid}")
                    continue  # go to next test_vmid entry
                except Exception:
                    left.append(entry)
                    continue
        except Exception as e:
            left.append(entry)
            logger.warning(f"[SR] Cleanup failed for test VM {test_vmid}: {e}")
    return left


def _test_vmid_of(entry):
    try:
        return int(entry.get('vmid') if isinstance(entry, dict) else entry)
    except (TypeError, ValueError):
        return None


def _clean_test_event(plan, tgt_mgr, details):
    """What one test event still lists, removed: its test guests first, then the provider's
    copies, each one only once its guest is gone (a volume under a guest that still runs is
    not the provider's to take). details is updated in place. Returns (guests left, provider
    handles left)."""
    test_vmids = details.get('test_vmids', [])
    handles = details.get('provider_handles') or []
    foreign = []
    if not tgt_mgr:
        left = list(test_vmids)
        if test_vmids:
            logger.error(f"[SR] test cleanup for '{_sl(plan['name'])}': target cluster is not configured")
    else:
        left = _release_test_guests(tgt_mgr, test_vmids, foreign)
    # MK Dec 2026 - a test guest renamed since is not removed, and may still sit on its
    # provider copy: whether it is ours cannot be told, so both stay for a later cleanup
    named = {_test_vmid_of(h.get('test_vmid')) for h in handles if isinstance(h, dict)}
    left = left + [e for e in foreign if _test_vmid_of(e) in named]
    if left != test_vmids:
        details['test_vmids'] = left
    if not handles:
        details.pop('provider_handles', None)
        return left, []
    from pegaprox.core import replication_providers as rp
    pending = {_test_vmid_of(e) for e in left}
    # the provider that made the copies, not whichever the plan names now
    provider_id = details.get('provider_id') or ''
    provider = rp.get_replication_provider(provider_id)
    if provider is None:
        logger.error(f"[SR] provider '{_sl(provider_id)}' is not loaded; its test copies are left for a later cleanup")
    provider_left = []
    for handle in handles:
        hv = _test_vmid_of(handle.get('test_vmid')) if isinstance(handle, dict) else None
        if provider is None or (hv is not None and hv in pending) or (hv is None and pending):
            provider_left.append(handle)
            continue
        try:
            outcome = rp.call(provider, 'test_cleanup', handle)
        except Exception as exc:
            provider_left.append(handle)
            logger.error(f"[SR] provider test cleanup failed: {exc}")
            continue
        err = _provider_error(outcome)
        if err:
            provider_left.append(handle)
            logger.error(f"[SR] provider test cleanup failed: {err}")
    if not provider_left:
        # an event with nothing left drops out of the search for pending copies
        details.pop('provider_handles', None)
    elif provider_left != handles:
        details['provider_handles'] = provider_left
    return left, provider_left


@_on_the_plan('cleanup')
def cleanup_test(plan_id):
    """Stop and delete test clone VMs"""
    plan = _get_plan(plan_id)
    if not plan:
        return

    tgt_mgr = cluster_managers.get(plan['target_cluster'])

    # find last test event with test_vmids. Provider cleanup does not need the
    # cluster: a removed cluster must not leave the provider's copies behind.
    db = get_db()
    event = db.query_one(
        "SELECT id, details FROM site_recovery_events WHERE plan_id = ? AND event_type = 'test' ORDER BY started_at DESC LIMIT 1",
        (plan_id,))
    if not event:
        return

    try:
        details = json.loads(event['details'] or '{}')
    except Exception:
        details = {}

    test_vmids = details.get('test_vmids', [])
    # NS Oct 2026 - the clones this cleanup could not remove; whatever else was listed is
    # gone now and taken off the event, so a later cleanup cannot purge a guest that
    # reused one of those VMIDs (#1055)
    before = json.dumps(details, sort_keys=True)
    left, provider_left = _clean_test_event(plan, tgt_mgr, details)
    if json.dumps(details, sort_keys=True) != before:
        db.execute('UPDATE site_recovery_events SET details = ? WHERE id = ?',
                   (json.dumps(details), event['id']))
    # MK Dec 2026 - a test that failed for every guest leaves the plan failed, and the next
    # test hid the provider copies of the one before from this cleanup, which reads the
    # newest event: every earlier external test that still lists some is cleaned up here too.
    # An event keeps provider_handles only while one is left, so done ones are not read again
    for older in db.query("SELECT id, details FROM site_recovery_events WHERE plan_id = ? AND event_type = 'test' "
                          "AND id != ? AND details LIKE '%provider_handles%' ORDER BY started_at DESC",
                          (plan_id, event['id'])) or []:
        try:
            old = json.loads(older['details'] or '{}')
        except Exception:
            continue
        if not isinstance(old, dict) or not old.get('provider_handles'):
            continue
        before = json.dumps(old, sort_keys=True)
        o_left, o_provider_left = _clean_test_event(plan, tgt_mgr, old)
        left = left + o_left
        provider_left = provider_left + o_provider_left
        if json.dumps(old, sort_keys=True) != before:
            db.execute('UPDATE site_recovery_events SET details = ? WHERE id = ?', (json.dumps(old), older['id']))

    # only a plan in test: one a failover took over meanwhile keeps its state
    db.execute("UPDATE site_recovery_plans SET status = 'ready', updated_at = ? WHERE id = ? "
               "AND status NOT IN ('running', 'cancelling')",
               (datetime.utcnow().isoformat(), plan_id))

    pending = len(left) + len(provider_left)
    if pending:
        log_audit('system', 'site_recovery.test_cleanup_incomplete',
                  f"Cleanup for plan '{_sl(plan['name'])}' left {pending} item(s) to retry")
        _broadcast_progress(plan_id, f"Test cleanup incomplete: {pending} item(s) still to remove", 100)
    else:
        log_audit('system', 'site_recovery.test_cleanup_complete',
                  f"Cleaned up {len(test_vmids)} test VMs for plan '{_sl(plan['name'])}'")
        _broadcast_progress(plan_id, "Test cleanup complete", 100)


# ---- Replication of a failed-over guest ----

# MK Oct 2026 - once a failover started or migrated a guest onto the target, the replica
# IS the guest. The next run of its replication job would stop it and replace it with a
# copy of the old source, or write deltas into its disks. So a job waits while a plan has
# its guest failed over - linked by replication_job_id, or the same guest between the same
# two clusters - and runs again after the failback; the plan's other guests replicate as
# before. A condition on the job row `r`, both halves on an index, so the scheduler's one
# query per tick stays one query at 10k jobs.
# MK Dec 2026 (#806) - and the other way round: a job from the plan's target to its source
# that copies the guest's copy on the DR site (or the guest's VMID, for a mark from before
# failed_over_vmid) would replace or write into the stale copy at the source behind the
# fence's back. Held as well until the failback; idx_sr_vms_fovmid and idx_sr_vms_vmid.
HELD_JOB_SQL = (
    "(EXISTS (SELECT 1 FROM site_recovery_vms v WHERE v.replication_job_id = r.id "
    "AND v.failed_over > '') "
    "OR EXISTS (SELECT 1 FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
    "WHERE v.vmid = r.vmid AND v.failed_over > '' AND p.source_cluster = r.source_cluster "
    "AND p.target_cluster = r.target_cluster) "
    "OR EXISTS (SELECT 1 FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
    "WHERE v.failed_over_vmid = r.vmid AND v.failed_over > '' AND p.source_cluster = r.target_cluster "
    "AND p.target_cluster = r.source_cluster) "
    "OR EXISTS (SELECT 1 FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
    "WHERE v.failed_over_vmid IS NULL AND v.vmid = r.vmid AND v.failed_over > '' "
    "AND p.source_cluster = r.target_cluster AND p.target_cluster = r.source_cluster))")


def replication_held_by(job, db=None):
    """The name of the plan that has this replication job's guest failed over, else None.
    A job in the plan's direction or against it (#806) counts."""
    try:
        vmid = int(job.get('vmid'))
    except (TypeError, ValueError):
        vmid = -1
    src, tgt = job.get('source_cluster') or '', job.get('target_cluster') or ''
    row = (db or get_db()).query_one(
        "SELECT p.name FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
        "WHERE v.failed_over > '' AND (v.replication_job_id = ? OR (v.vmid = ? "
        "AND p.source_cluster = ? AND p.target_cluster = ?) OR (p.source_cluster = ? AND p.target_cluster = ? "
        "AND (v.failed_over_vmid = ? OR (v.failed_over_vmid IS NULL AND v.vmid = ?)))) LIMIT 1",
        (job.get('id') or None, vmid, src, tgt, tgt, src, vmid, vmid))
    return row['name'] if row else None


def replay_failover_state():
    """The guests' marks a database from before owes (db.replay_sr_failover_state), worked
    out where this instance acts and sent on: from recover_orphan_runs at the start, and
    by the replication scheduler before it picks its first jobs. A no-op once done, and
    on a member. Returns how many guests it marked, None for no replay."""
    if not ha.is_active():
        return None
    marked = get_db().replay_sr_failover_state()
    if marked:
        ha.send_on('the failover marks of the recovery plans')
    return marked


# ---- Auto-Failover Heartbeat ----

_last_fail_times = {}  # plan_id -> first_fail_timestamp
_cooldowns = {}  # plan_id -> cooldown_until_timestamp
_missing_source_logged = set()  # plan_ids we've already warned about, so the loop doesn't spam
_held_logged = set()  # plan_ids held for a federation lease, said once as well
_paused_logged = set()  # plan_ids held while their source cluster is paused, said once
_proxy_logged = set()  # plan_ids held while their source is behind a reverse proxy, said once


# a replication run that ended this long before the heartbeat saw the source away can have
# failed by the same outage: the heartbeat looks every 30 s, a run's calls time out after 10
OUTAGE_GRACE = 120


def _local_epoch(stamp):
    """Seconds of a time the replication rows keep (local time, ISO), None when unreadable."""
    try:
        return datetime.fromisoformat(str(stamp)).timestamp() if stamp else None
    except (TypeError, ValueError):
        return None


def _replica_not_usable(plan, vm, repl, seen):
    """Why the replica a failed replication run left cannot be started, None when it is on
    the target unlocked. seen: the target's guest list, read once per plan and pass."""
    if 'rows' not in seen:
        mgr = cluster_managers.get(plan['target_cluster'])
        rows = None
        try:
            got = mgr.get_vm_resources() if mgr is not None else None
            if isinstance(got, list) and getattr(got, 'unavailable', False) is not True:
                rows = {}
                for g in got:
                    try:
                        rows[int(g.get('vmid'))] = g
                    except (TypeError, ValueError, AttributeError):
                        continue
        except Exception as e:
            logger.warning(f"[SR] the guests of '{plan['target_cluster']}' not read for the auto-failover: {e}")
        seen['rows'] = rows
    rows = seen['rows']
    if rows is None:
        return 'whether its replica is on the target could not be read after a failed replication run'
    dr = int(repl['target_vmid'] or 0) or int(vm['vmid'])
    g = rows.get(dr)
    if g is None:
        return f"its replica {dr} is not on the target after a failed replication run"
    if g.get('lock'):
        return f"its replica {dr} is locked ({g.get('lock')}) after a failed replication run"
    return None


def _failed_by_the_outage(repl, down_since):
    """MK Dec 2026 - a replication run that ended in an error once the outage the heartbeat
    waits on had begun ('Cluster not connected', a refused clone) says nothing about the
    replica: the outage failed it, and every run during the outage writes the error again.
    Weighed by what the replica is worth then: its last good run no older than its schedule
    promised when the source went away. NS Apr 2026 asked for a healthy, recent replication
    before an automatic start; a run the outage failed held it for as long as the outage
    lasted, the one time it was needed."""
    from pegaprox.background.cross_cluster_replication import _parse_interval_seconds
    last_run, last_ok = _local_epoch(repl['last_run']), _local_epoch(repl['last_ok_at'])
    if last_run is None or last_ok is None or last_run < down_since - OUTAGE_GRACE:
        return False
    try:
        interval = _parse_interval_seconds(str(repl['schedule'] or '0 */6 * * *'))
    except Exception:
        interval = 6 * 3600
    return last_ok >= down_since - interval - OUTAGE_GRACE


def _behind_a_proxy(mgr):
    return getattr(getattr(mgr, 'config', None), 'via_proxy', False) is True


def _held_by_the_proxy(plan, src_mgr):
    """MK Dec 2026 - True when the plan's source is reached through a reverse proxy
    (via_proxy): the proxy is its only door, a proxy that is away looks like a site that is
    down while its guests run on, and no node is asked past it to tell the two apart.
    Nothing is started on that, the outage clock goes; an emergency failover by hand stays."""
    plan_id = plan['id']
    if not _behind_a_proxy(src_mgr):
        _proxy_logged.discard(plan_id)
        return False
    _last_fail_times.pop(plan_id, None)
    if plan_id not in _proxy_logged:
        _proxy_logged.add(plan_id)
        logger.warning(f"[SR] Auto-failover for '{_sl(plan['name'])}' held: its source "
                       f"cluster is reached through a reverse proxy, whose outage is no "
                       f"sign that the site is down")
    return True


def _heartbeat_check():
    """Check all plans with auto_failover enabled.
    If source cluster unreachable for failover_timeout seconds, trigger emergency failover."""
    db = get_db()
    # MK Dec 2026 (#806) - a run that went through leaves the plan 'completed', and the guests
    # still at the source (a partial failover, all of them after a failback) stayed without
    # auto-failover from then on. A failed run keeps it off until an admin re-arms the plan
    plans = db.query("SELECT * FROM site_recovery_plans WHERE auto_failover = 1 "
                     "AND status IN ('ready', 'completed')")
    if not plans:
        return

    now = time.time()
    # MK Dec 2026 (#806) - asked once per pass, and not by the connected flag alone: three
    # failed calls of anybody set it, and without a browser open nothing logs in again for
    # up to five minutes. A short blip in a headless install started every replica while
    # the source copies ran on. Only a cluster that does not answer at all counts as away;
    # one that answers is logged in to again in the background
    probed = {}

    def answers(cid):
        if cid not in probed:
            mgr = cluster_managers.get(cid)
            if mgr is None:
                probed[cid] = False
            elif getattr(mgr, 'is_connected', False):
                probed[cid] = True
            else:
                probed[cid] = bool(sr_fence.answers(mgr))
                if probed[cid]:
                    sr_fence.reconnect(cid)
        return probed[cid]

    def any_answers(cids):
        # every other cluster asked, flag or not: an instance cut off from all of them still
        # has them as connected until somebody's calls fail there
        import gevent
        jobs = [gevent.spawn(sr_fence.answers, cluster_managers.get(c)) for c in cids
                if cluster_managers.get(c) is not None]
        gevent.joinall(jobs)
        return any(j.value is True for j in jobs)

    for row in plans:
        plan = dict(row)
        plan_id = plan['id']

        # respect cooldown
        if plan_id in _cooldowns and now < _cooldowns[plan_id]:
            continue

        # the worker lease check: a cluster enrolled in the federation fails over only
        # while this instance holds a live lease on it - the replicas an emergency
        # failover starts write on the target site. Held, without an outage clock:
        # the clock starts fresh where this instance may act again. Not asked while
        # the federation is off
        from pegaprox.core import federation as _fed
        if _fed.enabled() and not _fed.worker_takes_writes_for(plan.get('target_cluster') or ''):
            _last_fail_times.pop(plan_id, None)
            if plan_id not in _held_logged:
                _held_logged.add(plan_id)
                logger.info(f"[SR] Auto-failover for '{_sl(plan['name'])}' held: this instance "
                            f"holds no live lease on its target cluster")
            continue
        _held_logged.discard(plan_id)
        # MK Dec 2026 - a plan with an Incus side (stored before the create refused one) never
        # fails over: its replicas and moves are Proxmox VE's (#542)
        if any(getattr(cluster_managers.get(plan.get(k) or ''), 'cluster_type', None) == 'incus'
               for k in ('source_cluster', 'target_cluster')):
            _last_fail_times.pop(plan_id, None)
            logger.debug(f"[SR] Auto-failover for '{_sl(plan['name'])}' skipped: an Incus cluster is in the plan")
            continue

        src_mgr = cluster_managers.get(plan['source_cluster'])
        if src_mgr is None:
            # "not configured in PegaProx" is not "the site is down", and folding the two
            # together is dangerous in one direction only: deleting the source cluster (or
            # leaving a plan pointing at an id that no longer exists) looked exactly like an
            # outage, and failover_timeout seconds later this started every replica at the DR
            # site while production was still serving. Hold until a manager exists to ask.
            _last_fail_times.pop(plan_id, None)
            if plan_id not in _missing_source_logged:
                _missing_source_logged.add(plan_id)
                logger.warning(f"[SR] Heartbeat: plan '{_sl(plan['name'])}' names source cluster "
                               f"'{_sl(plan['source_cluster'])}', which is not configured here — "
                               f"auto-failover held")
            continue
        _missing_source_logged.discard(plan_id)
        if getattr(getattr(src_mgr, 'config', None), 'paused', False) is True:
            # MK Dec 2026 - paused by an admin: not connected on purpose, which is no outage.
            # Held, and the outage clock starts afresh once it is resumed
            _last_fail_times.pop(plan_id, None)
            if plan_id not in _paused_logged:
                _paused_logged.add(plan_id)
                logger.info(f"[SR] Auto-failover for '{_sl(plan['name'])}' held: its source "
                            f"cluster is paused")
            continue
        _paused_logged.discard(plan_id)
        if _held_by_the_proxy(plan, src_mgr):
            continue
        src_reachable = answers(plan['source_cluster'])

        if src_reachable:
            # clear failure tracking
            _last_fail_times.pop(plan_id, None)
            continue

        # source unreachable
        if plan_id not in _last_fail_times:
            _last_fail_times[plan_id] = now
            logger.warning(f"[SR] Heartbeat: source '{plan['source_cluster']}' unreachable for plan '{_sl(plan['name'])}'")
            continue

        elapsed = now - _last_fail_times[plan_id]
        timeout = plan.get('failover_timeout', 120)

        if elapsed >= timeout:
            # MK Sep 2026 - "I cannot reach the source" and "the source is down" are not the
            # same statement, and starting the replicas on the strength of the first one is
            # how you get two copies of a guest writing to their own disks. We cannot fence
            # the source: it is unreachable, that is the whole premise. What we CAN do is
            # notice when the problem is at our end - if this management plane cannot reach
            # ANY cluster right now, the far more likely explanation is our own network, and
            # the source is sitting there running happily.
            # a paused cluster is not reached on purpose and says nothing about our network
            _others = [cid for cid in cluster_managers
                       if cid not in (plan['source_cluster'], plan.get('target_cluster'))
                       and getattr(getattr(cluster_managers.get(cid), 'config', None),
                                   'paused', False) is not True]
            if _others:
                # asked as the source is: a stale flag of the others is no isolation either
                _any_other_up = any_answers(_others)
                if not _any_other_up:
                    logger.error(
                        f"[SR] BLOCKING auto-failover for '{_sl(plan['name'])}': this server "
                        f"cannot reach any of its {len(_others)} other cluster(s) either, so the "
                        f"source is probably up and we are the ones isolated. Starting the "
                        f"replicas now would run the same guests twice.")
                    log_audit('system', 'site_recovery.auto_failover_blocked',
                              f"Auto-failover for '{_sl(plan['name'])}' blocked: management "
                              f"plane is isolated from every cluster")
                    _cooldowns[plan_id] = now + 300
                    continue
            # the target has to be reachable too - failing over into a cluster we cannot talk
            # to accomplishes nothing and leaves the plan in 'running'
            _tgt_mgr = cluster_managers.get(plan.get('target_cluster'))
            if _tgt_mgr is not None and not getattr(_tgt_mgr, 'is_connected', False):
                if answers(plan.get('target_cluster')):
                    # it answers and is logged in to again: the next pass decides
                    logger.warning(f"[SR] Auto-failover for '{_sl(plan['name'])}' waits: the target "
                                   f"cluster answers, PegaProx logs in to it again")
                    continue
                logger.error(f"[SR] BLOCKING auto-failover for '{_sl(plan['name'])}': the "
                             f"target cluster is not reachable either")
                _cooldowns[plan_id] = now + 300
                continue

            # NS Apr 2026: before auto-failover, verify every VM in plan has a healthy recent
            # replication. Otherwise we'd start VMs that were never copied, or worse, stale copies.
            vms = [dict(r) for r in (db.query("SELECT * FROM site_recovery_vms WHERE plan_id = ?",
                                               (plan_id,)) or [])]
            # a guest failed over already is not started again (execute_failover passes it
            # over) and its replication is held, so only the others are weighed; nor one
            # another plan failed over (#806)
            waiting = [vm for vm in vms if not vm.get('failed_over') and not taken_by_another_plan(plan, vm)]
            if vms and not waiting:
                _last_fail_times.pop(plan_id, None)
                continue
            blockers = []
            on_target = {}
            from pegaprox.core.replication_providers import plan_is_external
            if plan_is_external(plan):
                for issue in _external_issues(plan, waiting):
                    if issue.get('severity') == 'error':
                        blockers.append(issue.get('msg') or 'replication provider is not ready')
            for vm in waiting:
                if plan_is_external(plan):
                    continue
                repl_id = (vm.get('replication_job_id') or '').strip()
                if not repl_id:
                    blockers.append(f"VM {vm['vmid']} has no replication job linked")
                    continue
                repl = db.query_one(
                    "SELECT enabled, last_status, last_run, last_ok_at, schedule, target_vmid "
                    "FROM cross_cluster_replications WHERE id = ?", (repl_id,)
                )
                if not repl:
                    blockers.append(f"VM {vm['vmid']}: replication job {repl_id} not found")
                elif not repl['enabled']:
                    blockers.append(f"VM {vm['vmid']}: replication disabled")
                elif repl['last_status'] != 'ok' and not _failed_by_the_outage(repl, _last_fail_times.get(plan_id, now)):
                    blockers.append(f"VM {vm['vmid']}: last replication status={repl['last_status'] or 'never ran'}")
                elif repl['last_status'] != 'ok':
                    # MK Dec 2026 - a run the outage failed may have taken the replica away
                    # first (a replacement deletes the old one): its last good run is no proof
                    # the replica is still there. Asked of the target, as the start will
                    why = _replica_not_usable(plan, vm, repl, on_target)
                    if why:
                        blockers.append(f"VM {vm['vmid']}: {why}")

            if blockers:
                logger.error(f"[SR] BLOCKING auto-failover for '{_sl(plan['name'])}' — replication unhealthy: {'; '.join(blockers[:5])}")
                log_audit('system', 'site_recovery.auto_failover_blocked',
                          f"Auto-failover BLOCKED for '{_sl(plan['name'])}': {'; '.join(blockers[:5])}")
                _last_fail_times.pop(plan_id, None)
                _cooldowns[plan_id] = now + 600  # shorter cooldown — admin may fix replication
                continue

            # MK Oct 2026 - not while a worker of this process is still on the plan: a
            # cancelled run reads ready again before its post webhook is through. Before the
            # cooldown and the outage clock are touched, so the next pass after it takes over
            if run_alive(plan_id):
                logger.info(f"[SR] Auto-failover for '{_sl(plan['name'])}' waits: a run of it is still under way")
                continue
            # MK Dec 2026 - the provider's readiness is its answer for the plan and guests read
            # at the top of this pass, and it may take READ_TIMEOUT: an edit meanwhile (another
            # provider, a guest or its provider_ref) is weighed by the next pass, not failed
            # over on this one's say. Nothing yields from here to the claim below
            if plan_is_external(plan) and _binding_moved(db, plan, vms):
                logger.warning(f"[SR] Auto-failover for '{_sl(plan['name'])}' waits: the plan was edited "
                               f"while its provider was asked")
                continue
            # MK Dec 2026 - and the source's switch as it is now: put behind a reverse proxy while
            # this pass asked the clusters, the replicas and the provider, it holds the plan as
            # the check at the top does
            if _held_by_the_proxy(plan, cluster_managers.get(plan['source_cluster'])):
                continue

            logger.error(f"[SR] AUTO-FAILOVER triggered for '{_sl(plan['name'])}' after {int(elapsed)}s")
            down_since = _last_fail_times.pop(plan_id, None)
            _cooldowns[plan_id] = now + 3600  # 1h cooldown

            # trigger emergency failover — atomic status transition via WHERE status='ready'
            try:
                import gevent
                now_iso = datetime.utcnow().isoformat()
                # UPDATE .. WHERE status='ready' means we only proceed if noone else flipped it first
                cur = db.conn.cursor()
                cur.execute(
                    "UPDATE site_recovery_plans SET status = 'running', updated_at = ? WHERE id = ? "
                    "AND status IN ('ready', 'completed')",
                    (now_iso, plan_id)
                )
                db.conn.commit()
                if cur.rowcount != 1:
                    logger.info(f"[SR] Auto-failover for '{_sl(plan['name'])}' skipped — status changed concurrently")
                    continue
                # NS: use crash-safe wrapper so a greenlet crash sets status to 'failed'
                from pegaprox.api.site_recovery import _safe_spawn_failover
                if _safe_spawn_failover(execute_failover, plan_id, 'emergency') is False:
                    # taken between the check above and here: as if the check had seen it
                    db.execute("UPDATE site_recovery_plans SET status = ? WHERE id = ? AND status = 'running'",
                               (plan['status'], plan_id))
                    _cooldowns.pop(plan_id, None)
                    if down_since is not None:
                        _last_fail_times[plan_id] = down_since
                    logger.info(f"[SR] Auto-failover for '{_sl(plan['name'])}' waits: a run of it is still under way")
                    continue
                log_audit('system', 'site_recovery.auto_failover',
                          f"Auto-failover triggered for '{_sl(plan['name'])}' - source unreachable for {int(elapsed)}s")
            except Exception as e:
                logger.error(f"[SR] Auto-failover spawn failed: {e}")


def _binding_moved(db, plan, vms):
    """Whether the plan's provider, its guests or their provider_ref are no longer what
    plan and vms were read as."""
    now = db.query_one('SELECT replication_provider, provider_id FROM site_recovery_plans WHERE id = ?',
                       (plan['id'],))
    if not now or ((now['replication_provider'] or 'native'), (now['provider_id'] or '')) != \
            ((plan.get('replication_provider') or 'native'), (plan.get('provider_id') or '')):
        return True
    refs = {r['id']: r['provider_ref'] or '' for r in
            db.query('SELECT id, provider_ref FROM site_recovery_vms WHERE plan_id = ?', (plan['id'],)) or []}
    return refs != {v['id']: v.get('provider_ref') or '' for v in vms}


def heartbeat_loop():
    """Background loop for auto-failover heartbeat monitoring"""
    global _heartbeat_running
    _heartbeat_running = True
    logger.info("[SR] Heartbeat monitor started")

    while _heartbeat_running:
        try:
            # no auto-failover from a standby: it has no managers to fail over with, and
            # two instances deciding the same failover is the worst case there is
            if ha.is_active():
                _heartbeat_check()
        except Exception as e:
            logger.error(f"[SR] Heartbeat error: {e}")
        time.sleep(30)


def recover_orphan_runs():
    """One-shot cleanup of in-flight rows left over from a previous PegaProx
    process. Without this, `site_recovery_events` rows that were `status=running`
    when the service crashed/restarted stay that way forever — and the matching
    `site_recovery_plans.status` keeps showing 'running' / 'testing' in the UI,
    which is what @blackshocks hit on #413 ("tasks still visible after reboot").

    Run once at app startup, just before the heartbeat loop spawns. Best-effort
    — if the DB isn't ready yet we log and move on; the heartbeat will reconcile
    on its next pass.

    MK May 2026 (#413).
    """
    # MK Sep 2026 (#625) - a standby resets nothing. The plan rows are the active's
    # and come back with the next sync; events left from a time as active are
    # cleaned up at the restart that promotes this instance again.
    if not ha.is_active():
        return
    try:
        db = get_db()
    except Exception as e:
        logger.warning(f"[SR] orphan-cleanup: DB not ready ({e}); skipping")
        return
    try:
        replay_failover_state()
    except Exception as e:
        # the replication scheduler tries again before it picks a job
        logger.error(f"[SR] could not replay the failover marks of the recovery plans: {e}")

    now = datetime.utcnow().isoformat()
    aborted_events = 0
    reset_plans = 0
    try:
        # Events that were mid-run when the previous process died. completed_at
        # is the actual "did this finish?" signal — status alone is insufficient
        # because completed rows can be 'failed' too.
        ev_rows = db.query(
            "SELECT id, plan_id, event_type, details FROM site_recovery_events "
            "WHERE status = 'running' AND (completed_at IS NULL OR completed_at = '')"
        ) or []
        for row in ev_rows:
            # what a test journaled it made stays for the cleanup
            try:
                was = json.loads(row['details'] or '{}')
            except (ValueError, TypeError):
                was = {}
            kept = {k: was[k] for k in _TEST_LEFTOVERS if isinstance(was, dict) and k in was}
            details = json.dumps(dict(kept, **{
                'reason': 'pegaprox_restart',
                'note': 'event was in flight when the service restarted; auto-aborted at boot',
            }))
            db.execute(
                "UPDATE site_recovery_events SET status = 'aborted', "
                "completed_at = ?, details = ? WHERE id = ?",
                (now, details, row['id']),
            )
            aborted_events += 1

        # Plans whose status is mid-state. If the heartbeat or operator wants
        # to run it again, the state machine needs them back in 'failed' (which
        # then transitions to 'ready' on a manual reset).
        plan_rows = db.query(
            "SELECT id, name, status FROM site_recovery_plans "
            "WHERE status IN ('running', 'testing', 'cancelling')"
        ) or []
        for row in plan_rows:
            db.execute(
                "UPDATE site_recovery_plans SET status = 'failed', updated_at = ? WHERE id = ?",
                (now, row['id']),
            )
            reset_plans += 1
        # a test whose boot screenshots the restart cut short: the test had finished
        cut_short = sr_boot_shots.mark_interrupted()
        if cut_short:
            logger.warning(f"[SR] orphan-cleanup at boot: the boot screenshots of {cut_short} "
                           f"test failover(s) were cut short by the restart")
    except Exception as e:
        logger.error(f"[SR] orphan-cleanup query failed: {e}")
        return

    if aborted_events or reset_plans:
        logger.warning(
            f"[SR] orphan-cleanup at boot: aborted {aborted_events} stuck event(s), "
            f"reset {reset_plans} plan(s) from running/testing → failed"
        )
        # Audit-log so an admin reading the audit feed sees what got rolled back.
        try:
            log_audit(
                user='system',
                action='site_recovery.boot_cleanup',
                details=f"aborted={aborted_events} events, reset={reset_plans} plans",
                ip_address='127.0.0.1',
            )
        except Exception as e:
            logger.debug(f"[SR] orphan-cleanup audit-log failed (non-fatal): {e}")
    else:
        logger.info("[SR] orphan-cleanup at boot: nothing to do")


def start_heartbeat():
    import gevent
    # MK May 2026 (#413): clean up any in-flight rows from the previous process
    # before the heartbeat starts so the UI doesn't keep showing aborted runs
    # as active.
    try:
        if ha.acting_process() and not ha.is_active():
            # MK Oct 2026 (#625) - automatic failover: this process leads and may not
            # act yet (the takeover wait). The reset writes plan rows, so it waits
            ha.when_active(recover_orphan_runs, 'sr-orphan-cleanup')
        else:
            recover_orphan_runs()
    except Exception as e:
        logger.error(f"[SR] orphan-cleanup wrapper crashed: {e}")
    gevent.spawn(heartbeat_loop)
    # MK Dec 2026 (#806) - beside it the loop that keeps the copies left at the source from
    # running, and finishes or undoes the steps a restart cut short (the rows carry them;
    # recover_orphan_runs above only resets plans and events)
    sr_fence.start()


def stop_heartbeat():
    global _heartbeat_running
    _heartbeat_running = False
    sr_fence.stop()
