# -*- coding: utf-8 -*-
"""
PegaProx Broadcast Thread - Layer 7
SSE/WebSocket resource broadcast loop.
"""

import time
import json
import logging
import threading
from datetime import datetime

from pegaprox.globals import (
    cluster_managers, _broadcast_thread,
    sse_clients, sse_clients_lock, sse_tokens, sse_tokens_lock,
    ws_clients, ws_clients_lock,
    vmware_managers,
)
from pegaprox.utils.realtime import broadcast_sse


def _watched_clusters():
    """Cluster IDs at least one live SSE/WS client is subscribed to (None = an
    all-access client → poll everything). Single source of truth now lives in
    utils.realtime so the per-cluster background refreshers share it. #528 / H4."""
    from pegaprox.utils.realtime import watched_clusters
    return watched_clusters()

# NS 2026-06-05 (#528 scaling): per-cluster "broadcast greenlet in flight" flags.
# The loop spawns one greenlet per cluster every ~1s; a slow-but-not-erroring
# cluster (the cooldown only catches erroring ones) would otherwise stack a fresh
# greenlet every second behind the stuck one. We skip re-spawning a cluster whose
# previous greenlet hasn't finished yet.
_broadcast_inflight = {}

# MK Dec 2026 - the ESXi pushes (host list and guests every 10th tick, the watched guest's
# details every 5th, the keepalive every 240th) started a fresh thread each time with no
# look at the one before, and one thread walked every ESXi host. A host that keeps TCP up but
# lets its API hang held every push behind it, so the healthy hosts went stale, and a new
# thread joined the wait every 10 s: three at a time on REST (its 30 s timeout), one more
# for good every 10 s on SOAP. Each host's push now runs in a thread of its own, and a push
# whose last one for that host is still out is skipped.
_vmw_inflight = set()
_vmw_inflight_lock = threading.Lock()


def _vmw_once(key, work):
    """Run work() in a thread of its own unless the one started for key is still running.
    True when it was started."""
    with _vmw_inflight_lock:
        if key in _vmw_inflight:
            return False
        _vmw_inflight.add(key)

    def run():
        try:
            work()
        except Exception as e:
            logging.debug(f"[SSE] ESXi push {key} failed: {e}")
        finally:
            with _vmw_inflight_lock:
                _vmw_inflight.discard(key)
    try:
        threading.Thread(target=run, daemon=True).start()
    except Exception:
        with _vmw_inflight_lock:
            _vmw_inflight.discard(key)
        raise
    return True


def _vmware_tick():
    """The ESXi part of a broadcast tick: the host list and each host's guests every 10th
    tick, the guests a page watches every 5th, each host in a thread of its own."""
    vmware_sse_counter = getattr(broadcast_resources_loop, '_vmw_counter', 0) + 1
    broadcast_resources_loop._vmw_counter = vmware_sse_counter

    if vmware_sse_counter % 10 == 0 and vmware_managers:
        try:
            vmw_list = []
            for vmw_id, vmw_mgr in list(vmware_managers.items()):
                try:
                    vmw_list.append({
                        'id': vmw_id,
                        'name': getattr(vmw_mgr, 'name', vmw_id),
                        'host': getattr(vmw_mgr, 'host', ''),
                        'connected': getattr(vmw_mgr, 'connected', False),
                        'type': getattr(vmw_mgr, 'server_type', 'vcenter'),
                    })
                except:
                    pass
            if vmw_list:
                broadcast_sse('vmware_servers', vmw_list)
            for vmw_id, vmw_mgr in list(vmware_managers.items()):
                _vmw_once(('vms', vmw_id), lambda i=vmw_id, m=vmw_mgr: _vmw_push_vms(i, m))
        except Exception as e:
            logging.debug(f"[SSE] ESXi broadcast error: {e}")

    if vmware_sse_counter % 5 == 0:
        try:
            watched = getattr(broadcast_resources_loop, '_vmw_watched', {})
            per_host = {}
            for (vmw_id, vm_id), last_time in list(watched.items()):
                if time.time() - last_time > 120:
                    del watched[vmw_id, vm_id]
                    continue
                vmw_mgr = vmware_managers.get(vmw_id)
                if vmw_mgr is None or not getattr(vmw_mgr, 'connected', False):
                    continue
                per_host.setdefault(vmw_id, (vmw_mgr, []))[1].append(vm_id)
            broadcast_resources_loop._vmw_watched = watched
            for vmw_id, (vmw_mgr, vm_ids) in per_host.items():
                _vmw_once(('detail', vmw_id),
                          lambda i=vmw_id, m=vmw_mgr, v=vm_ids: _vmw_push_details(i, m, v))
        except Exception as e:
            logging.debug(f"[SSE] ESXi detail broadcast error: {e}")


def _vmw_keepalive(vmw_id, vmw_mgr):
    try:
        if not vmw_mgr.ensure_connected():
            logging.debug(f"[ESXi:{vmw_id}] keepalive: not connected")
    except Exception as e:
        logging.debug(f"[ESXi:{vmw_id}] keepalive error: {e}")


def _vmw_push_vms(vmw_id, vmw_mgr):
    if not getattr(vmw_mgr, 'connected', False):
        # NS Apr 2026 - auto-reconnect mirrors Proxmox path.
        # Otherwise a transient ESXi blip leaves us "disconnected"
        # forever until the user restarts PegaProx.
        try:
            if not vmw_mgr.ensure_connected():
                return
        except Exception:
            return
    result = vmw_mgr.get_vms()
    if 'error' not in result:
        broadcast_sse('vmware_vms', {
            'vmware_id': vmw_id,
            'vms': result.get('data', [])
        }, target_clusters=(getattr(vmw_mgr, 'linked_clusters', None) or []))


def _vmw_push_details(vmw_id, vmw_mgr, vm_ids):
    for vm_id in vm_ids:
        if not getattr(vmw_mgr, 'connected', False):
            return
        try:
            result = vmw_mgr.get_vm(vm_id)
            if 'error' not in result:
                data = result.get('data', {})
                guest = vmw_mgr.get_vm_guest_info(vm_id)
                if 'error' not in guest:
                    data['guest_info'] = guest.get('data', {})
                perf = vmw_mgr.get_vm_performance(vm_id)
                if 'error' not in perf:
                    data['performance'] = perf.get('data', {})
                broadcast_sse('vmware_vm_detail', {
                    'vmware_id': vmw_id,
                    'vm_id': vm_id,
                    'data': data
                }, target_clusters=(getattr(vmw_mgr, 'linked_clusters', None) or []))
        except Exception:
            pass

# NS: map portal audit actions to task-like type strings
_AUDIT_ACTION_MAP = {
    'portal.vm.start': 'portalstart',
    'portal.vm.stop': 'portalstop',
    'portal.vm.shutdown': 'portalshutdown',
    'portal.vm.reboot': 'portalreboot',
    'portal.snapshot_created': 'portalsnapshot',
    'portal.snapshot_rollback': 'portalrollback',
    'portal.snapshot_deleted': 'portalsnapshotdel',
    'portal.password_changed': 'portalpassword',
    'portal.vm_created': 'portalvmcreate',
    'portal.vm_create_failed': 'portalvmcreate',
}

def _get_recent_audit_tasks(cluster_id, cluster_name):
    """Convert recent audit log entries into task-like objects for the task bar"""
    try:
        from pegaprox.core.db import get_db
        db = get_db()
        cursor = db.conn.cursor()
        # only last 2 minutes of portal + console events
        cutoff = (datetime.now() - __import__('datetime').timedelta(minutes=2)).isoformat()
        # NS Aug 2026 (Aikido pentest) — scope portal events to the cluster they happened on.
        # Without this, EVERY cluster's task feed showed EVERY tenant's portal actions (the row
        # got tagged with whichever cluster was broadcasting). The portal writers now populate
        # `cluster` (= cluster name) so this filter attributes each event correctly; non-cluster
        # portal actions (e.g. password change) carry no cluster and simply don't surface here.
        #
        # sec (audit) - but the name is all the row stored and nothing makes it unique: two
        # clusters both called "Production" would each publish the other tenant's portal
        # activity (username + VMID) into their live task feed, which is the same leak again
        # one level down. NS Oct 2026 - the rows carry the cluster id now (#1121).
        cursor.execute('''
            SELECT id, timestamp, user, action, details FROM audit_log
            WHERE action LIKE 'portal.%'
            AND cluster_id = ?
            AND timestamp > ?
            ORDER BY timestamp DESC LIMIT 10
        ''', (cluster_id, cutoff,))
        rows = cursor.fetchall()
        if not rows:
            return []
        results = []
        for row in rows:
            aid, ts, user, action, details = row
            task_type = _AUDIT_ACTION_MAP.get(action, action)
            # extract vmid from details if present
            vmid = ''
            import re
            m = re.search(r'VM (\d+)', details or '')
            if m:
                vmid = m.group(1)
            results.append({
                'upid': f'audit-{aid}',
                'node': '',
                'type': task_type,
                'status': 'stopped',  # completed
                'starttime': int(datetime.fromisoformat(ts).timestamp()) if ts else 0,
                'endtime': int(datetime.fromisoformat(ts).timestamp()) if ts else 0,
                'user': '',
                'pegaprox_user': user,
                'id': vmid,
                'vmid': int(vmid) if vmid else 0,
                # MK Dec 2026 - a portal VM create that failed showed as a green task
                'exitstatus': 'failed, see the audit log' if action.endswith('_failed') else 'OK',
                'cluster_id': cluster_id,
                '_portal': True,  # marker so frontend can style differently
            })
        return results
    except Exception:
        return []

def broadcast_resources_loop():
    """Periodically broadcast resource updates to all connected SSE clients
    
    MK: Increased frequency for more responsive UI, was 5s initially (v0.3.x)
    NS: Further optimized Jan 2026 - resources now every 2s instead of 4s
    NS: Feb 2026 - Fixed: process clusters in parallel to prevent one slow
        cluster from blocking updates to all others (Oulu-Kunde hat sich beschwert)
    """
    print("=" * 50)
    print("SSE BROADCAST LOOP STARTED")
    print("=" * 50)
    logging.info("SSE broadcast loop started")
    
    loop_count = 0
    while True:
        try:
            client_count = len(sse_clients)
            if not sse_clients:
                time.sleep(2)
                continue
            
            loop_count += 1
            
            if loop_count % 10 == 1:  # Log every 10th loop
                logging.debug(f"[SSE] Broadcasting to {client_count} clients (loop {loop_count})")
            
            # NS: Feb 2026 - Periodic ticket refresh (Proxmox tickets expire after 2h)
            # Re-authenticate every 90 minutes to prevent stale tickets
            if loop_count % 5400 == 0:  # 5400 loops × 1s = 90 minutes
                for cid, mgr in list(cluster_managers.items()):
                    # MK Dec 2026 - an Incus cluster's login is its client certificate, no ticket
                    if getattr(mgr, 'cluster_type', None) == 'incus':
                        continue
                    if mgr.is_connected and not getattr(mgr, '_using_api_token', False):
                        try:
                            logging.info(f"[SSE] Refreshing Proxmox ticket for cluster '{cid}'")
                            mgr.connect_to_proxmox()
                        except Exception as e:
                            logging.warning(f"[SSE] Ticket refresh failed for '{cid}': {e}")

            # NS Apr 2026 — VMware keepalive. Customers reported PegaProx losing
            # the ESXi connection over time; ESXi defaults to a 30-min idle session
            # timeout. Run ensure_connected() (which now includes a cheap session
            # ping) every ~4 min on a worker thread so a slow vCenter can't stall
            # the broadcast loop.
            if vmware_managers and loop_count % 240 == 0:
                for vmw_id, vmw_mgr in list(vmware_managers.items()):
                    _vmw_once(('keepalive', vmw_id),
                              lambda i=vmw_id, m=vmw_mgr: _vmw_keepalive(i, m))
            
            def broadcast_for_cluster(cid, mgr):
                """Broadcast updates for a single cluster - runs in own thread"""
                try:
                    # NS May 2026 — when a cluster's API calls have been timing out,
                    # back off so we don't spawn 1 thread per second waiting on the
                    # same dead TCP connection. Cooldown is per-mgr.
                    now = time.time()
                    cooldown_until = getattr(mgr, '_sse_cooldown_until', 0)
                    if now < cooldown_until:
                        # still in cooldown — don't poke, but tell client we're alive
                        broadcast_sse('tasks', [], cid)
                        return
                    # MK Dec 2026 - paused by an admin: no reconnect to try and none to log
                    if getattr(getattr(mgr, 'config', None), 'paused', False) is True:
                        broadcast_sse('tasks', [], cid)
                        return
                    # NS: Feb 2026 - AUTO-RECONNECT disconnected clusters
                    # Without this, a network reload (ifreload) permanently kills the connection
                    # until PegaProx is restarted. Now we retry every 10 seconds.
                    # MK 2026-05-31 — log backoff. Previously the "is disconnected,
                    # attempting reconnect..." INFO line fired every 10s while a
                    # cluster stayed down → ~360 INFO entries per hour per dead
                    # cluster filling up the log file. Now: INFO on the first
                    # attempt + once every 50 attempts (~8min) for ongoing
                    # visibility, DEBUG in between. Reconnect cadence itself is
                    # unchanged.
                    if not mgr.is_connected:
                        if now - mgr._last_reconnect_attempt >= 10:
                            mgr._last_reconnect_attempt = now
                            attempt_count = getattr(mgr, '_reconnect_attempt_count', 0) + 1
                            mgr._reconnect_attempt_count = attempt_count
                            _attempt_log = (logging.info if attempt_count == 1 or attempt_count % 50 == 0
                                            else logging.debug)
                            _attempt_log(f"[SSE] Cluster '{cid}' is disconnected, "
                                         f"attempting reconnect (try #{attempt_count})...")
                            try:
                                if mgr.connect_to_proxmox():
                                    logging.info(f"[SSE] Cluster '{cid}' reconnected successfully "
                                                 f"after {attempt_count} attempt(s)!")
                                    mgr._reconnect_attempt_count = 0
                                    mgr._sse_cooldown_until = 0  # clear any pending cooldown
                                    # only notify if last broadcast was >60s ago (avoid toast spam on WAN)
                                    last_notified = getattr(mgr, '_last_reconnect_broadcast', 0)
                                    if now - last_notified >= 60:
                                        mgr._last_reconnect_broadcast = now
                                        broadcast_sse('node_status', {
                                            'event': 'cluster_reconnected',
                                            'cluster_id': cid,
                                            'message': f'Connection to cluster restored'
                                        }, cid)
                                    # MK 2026-05-31 — push a fresh metrics
                                    # snapshot immediately so the UI flips
                                    # to "online" without waiting one full
                                    # loop tick. Worst case the next-loop
                                    # broadcast just re-confirms.
                                    try:
                                        _fresh = mgr.get_node_status()
                                        if _fresh:
                                            broadcast_sse('metrics', _fresh, cid)
                                    except Exception:
                                        pass
                                else:
                                    logging.debug(f"[SSE] Cluster '{cid}' reconnect failed, will retry in 10s")
                            except Exception as e:
                                logging.debug(f"[SSE] Cluster '{cid}' reconnect error: {e}")
                        
                        if not mgr.is_connected:
                            # Still disconnected - send empty data so UI knows
                            broadcast_sse('tasks', [], cid)
                            return
                    
                    # Get tasks every loop - but only broadcast if changed
                    # NS May 2026 — wrap in try/except so a single hung call
                    # doesn't kill the whole broadcast for this cluster.
                    try:
                        tasks = mgr.get_tasks(limit=50)
                    except Exception as e:
                        logging.debug(f"[SSE] {cid} get_tasks failed: {e}")
                        # cooldown so we don't hammer a hung host
                        mgr._sse_cooldown_until = time.time() + 10
                        broadcast_sse('tasks', [], cid)
                        return
                    task_list = tasks or []

                    # NS: Apr 2026 - Inject recent portal/audit actions as virtual tasks
                    # so admins can see what customers are doing in their task bar
                    try:
                        audit_tasks = _get_recent_audit_tasks(cid, mgr.config.name)
                        if audit_tasks:
                            task_list = task_list + audit_tasks
                    except Exception:
                        pass

                    # Deduplicate: only broadcast if tasks actually changed
                    task_hash = hash(tuple((t.get('upid',''), t.get('status','')) for t in task_list[:20]))
                    prev_hash = getattr(mgr, '_last_task_hash', None)
                    if task_hash != prev_hash or loop_count % 10 == 0:
                        mgr._last_task_hash = task_hash
                        broadcast_sse('tasks', task_list, cid)
                    
                    # Get metrics every loop
                    metrics_ok = False
                    try:
                        metrics = mgr.get_node_status()
                        if metrics:
                            metrics_ok = True
                            # NS Jul 2026 — dedup like tasks (SSE-perf): node cpu/mem
                            # jitter every fetch, so bucket coarsely (status / 5% cpu /
                            # 2% mem) and only push when a node's bucketed state moved,
                            # or every 10th loop as a keepalive (slow fields + new clients).
                            try:
                                m_hash = hash(tuple(
                                    (name, (d or {}).get('status', ''),
                                     int((d or {}).get('cpu_percent') or 0) // 5,
                                     int((d or {}).get('mem_percent') or 0) // 2)
                                    for name, d in sorted(metrics.items())))
                            except Exception:
                                m_hash = None
                            if m_hash is None or m_hash != getattr(mgr, '_last_metrics_hash', None) or loop_count % 10 == 0:
                                mgr._last_metrics_hash = m_hash
                                broadcast_sse('metrics', metrics, cid)
                    except Exception as e:
                        # NS May 2026 — surface this in debug; cooldown if frequent
                        logging.debug(f"[SSE] {cid} get_node_status failed: {e}")
                        mgr._sse_cooldown_until = time.time() + 10
                    
                    # NS: Resources every loop now (was every 2nd loop)
                    # This makes VM status update much faster in the UI
                    # NS: Fixed - was calling get_all_resources() which doesn't exist!
                    try:
                        resources = mgr.get_vm_resources()
                        if resources:
                            # NS Jul 2026 — dedup like tasks (SSE-perf). At 10k VMs the
                            # full list is a ~3MB json.dumps every second; bucket the noisy
                            # cpu/mem and only broadcast when a guest's status/node/name or
                            # bucketed load changed, or every 10th loop (keepalive for
                            # ip/tags + newly-connected clients). Cuts steady-state hub
                            # serialize + SSE bandwidth ~90% on a quiet estate. The
                            # after-action push_immediate_update() bypasses this gate
                            # (calls broadcast_sse directly) so action feedback stays instant.
                            try:
                                r_hash = hash(tuple(
                                    (r.get('vmid'), r.get('status', ''), r.get('node', ''),
                                     r.get('name', ''),
                                     int(r.get('cpu_percent') or 0) // 5,
                                     int(r.get('mem_percent') or 0) // 2)
                                    for r in resources))
                            except Exception:
                                r_hash = None
                            if r_hash is None or r_hash != getattr(mgr, '_last_resource_hash', None) or loop_count % 10 == 0:
                                mgr._last_resource_hash = r_hash
                                broadcast_sse('resources', resources, cid)
                            # NS: Feb 2026 - Reset stale counter on success
                            mgr._consecutive_empty_responses = 0
                        elif metrics_ok:
                            # MK Jun 2026 (#554 Thermal-spearhead): get_vm_resources()
                            # also returns [] for a node that simply has no VMs/CTs — not
                            # only for a stale ticket. If node-status came back this same
                            # loop the ticket is clearly valid, so an empty guest list is
                            # legitimate. Don't churn an endless ~33s re-auth loop on an
                            # idle/empty node; only treat empty as stale when metrics are
                            # ALSO empty (the real 401-without-exception case).
                            mgr._consecutive_empty_responses = 0
                        else:
                            # NS: Feb 2026 - Track empty responses while "connected"
                            # This catches stale tickets (Proxmox returns 401 but no exception)
                            mgr._consecutive_empty_responses = getattr(mgr, '_consecutive_empty_responses', 0) + 1
                            if mgr._consecutive_empty_responses >= 30:  # ~30s of empty data, WAN needs more tolerance
                                logging.warning(f"[SSE] Cluster '{cid}' returning empty data despite being 'connected' - forcing re-auth")
                                mgr._consecutive_empty_responses = 0
                                mgr.is_connected = False  # Force reconnect on next loop
                    except:
                        pass
                        
                except Exception as e:
                    logging.debug(f"Error broadcasting updates for {cid}: {e}")
                finally:
                    _broadcast_inflight[cid] = False

            # NS: Run each cluster broadcast in its own thread with 8s max
            # Prevents one slow/timing-out cluster from blocking all SSE updates
            # NS 2026-06-05 (#528 scaling): only poll clusters someone is actually
            # viewing. None = a client has all-access subscription → poll all.
            watched = _watched_clusters()
            threads = []
            for cluster_id, manager in list(cluster_managers.items()):
                # nobody is subscribed to this cluster — its events would reach
                # no client, so skip the per-node fan-out + serialize entirely
                if watched is not None and cluster_id not in watched:
                    continue
                # skip if this cluster's previous broadcast greenlet is still
                # running (slow cluster) — avoids piling up one per second (#528)
                if _broadcast_inflight.get(cluster_id):
                    continue
                _broadcast_inflight[cluster_id] = True
                t = threading.Thread(target=broadcast_for_cluster, args=(cluster_id, manager), daemon=True)
                t.start()
                threads.append(t)
            
            # Wait for all threads, but max 8 seconds
            for t in threads:
                t.join(timeout=8)
            
            # ============================================================
            # VMware SSE: Push VMware data in background threads
            # to avoid blocking Proxmox metrics broadcasts
            # ============================================================
            _vmware_tick()
            
            # NS May 2026 — periodic heartbeat. Lets the frontend distinguish
            # "server still ticking, just no data" from "server dead". Frontend
            # watchdog force-reconnects if no message for >30s.
            # MK May 2026 (#484) — was `loop_count % 5 == 0`. With a dead node
            # in the cluster the per-cluster fan-out can wall on the join(8s)
            # timeout for every cycle, so heartbeat-every-5-loops drifts out
            # to ~40s between beats and the frontend's 30s wedge fires. Cost
            # of one tiny SSE message per second is negligible, just send it.
            try:
                broadcast_sse('heartbeat', {'ts': time.time(), 'loop': loop_count})
            except Exception:
                pass

            # NS: Reduced to 1 second for faster task updates
            # Proxmox API can handle this - it's just GET requests
            time.sleep(1)

        except Exception as e:
            logging.error(f"Broadcast loop error: {e}")
            time.sleep(5)

# Start broadcast thread when module loads
_broadcast_thread = None

def start_broadcast_thread():
    global _broadcast_thread
    if _broadcast_thread is None or not _broadcast_thread.is_alive():
        _broadcast_thread = threading.Thread(target=broadcast_resources_loop, daemon=True)
        _broadcast_thread.start()



