# -*- coding: utf-8 -*-
"""
PegaProx Cross-Cluster Load Balancer - Layer 7
Background thread that balances VM load across clusters within a group.

NS: Feb 2026 - extends the per-cluster LB to work across cluster boundaries.
Uses the same scoring approach (CPU + RAM weighted) but at cluster level instead
of node level. When enabled on a cluster group, it periodically checks if any
cluster in the group is significantly more loaded than others, and migrates
VMs using the existing cross-cluster migration infrastructure.
"""

import time
import uuid
import logging
import threading
from datetime import datetime

from pegaprox.globals import cluster_managers
from pegaprox.core.db import get_db
from pegaprox.core import ha, migration_tunnel, transfer_net
from pegaprox.utils.audit import log_audit

logger = logging.getLogger('pegaprox.xclb')

_xclb_thread = None
_xclb_running = False


# guests site recovery holds where they are that one pass passes over before it gives up
HELD_CAP = 50


def _audit_both(action, details, *clusters):
    """MK Jan 2027 - the row once for each cluster it is about, under its id: written from
    the balancer's thread, the name was all that told the audit whose row it was."""
    for cid, mgr in clusters:
        log_audit('system', action, details,
                  cluster=getattr(getattr(mgr, 'config', None), 'name', None) or cid, cluster_id=cid)


def compute_cluster_score(manager):
    """Average node score across active nodes. Same formula as per-node, just averaged."""
    try:
        node_status = manager.get_node_status()
        if not node_status:
            return None
        config_excluded = getattr(manager.config, 'excluded_nodes', []) or []
        scores = [
            data['score'] for node, data in node_status.items()
            if data.get('status') == 'online'
            and not data.get('maintenance_mode', False)
            and node not in config_excluded
        ]
        return sum(scores) / len(scores) if scores else None
    except Exception as e:
        logger.warning(f"Could not compute score for {manager.id}: {e}")
        return None


def _pick_node(manager, highest=True):
    """Find most or least loaded node on a cluster. NS: DRY helper."""
    try:
        node_status = manager.get_node_status()
        if not node_status:
            return None
        config_excluded = getattr(manager.config, 'excluded_nodes', []) or []
        best, best_score = None, (-1 if highest else float('inf'))
        for node, data in node_status.items():
            if (data.get('status') != 'online'
                    or data.get('maintenance_mode', False)
                    or node in config_excluded):
                continue
            s = data.get('score', 0)
            if (highest and s > best_score) or (not highest and s < best_score):
                best, best_score = node, s
        return best
    except Exception:
        return None


# MK Jan 2027 - the columns of its group a check decides with, the member list aside
_GROUP_SETTINGS = ('cross_cluster_threshold', 'cross_cluster_dry_run', 'cross_cluster_target_storage',
                   'cross_cluster_target_bridge', 'cross_cluster_include_containers')


def _withdrawn(group, members):
    """Why a move a check settled on is no longer its group's, None while it is.

    MK Jan 2027 - the group and its members are read once when a check starts, and the
    members take as long over their answers as they like: balancing switched off meanwhile,
    a setting changed, a cluster of the move taken out of the group, deleted, paused or
    connected anew calls the move off. The next interval decides again.
    members: cluster id -> the manager the check holds, for the two clusters of the move."""
    db = get_db()
    row = db.query_one('SELECT * FROM cluster_groups WHERE id = ?', (group['id'],))
    now = dict(row) if row else {}
    if not now.get('cross_cluster_lb_enabled'):
        return 'balancing is off for the group'
    changed = [k for k in _GROUP_SETTINGS if now.get(k) != group.get(k)]
    if changed:
        return f"the group's {', '.join(changed)} changed"
    in_group = {r['id'] for r in db.query('SELECT id FROM clusters WHERE group_id = ?', (group['id'],)) or []}
    for cid, mgr in members.items():
        if cid not in in_group:
            return f'{cid} is no member of the group any more'
        if cluster_managers.get(cid) is not mgr or getattr(mgr, 'running', True) is False:
            return f'{cid} was removed, paused or connected anew'
    return None


def _bounded(value, default, low, high):
    """A number of a group row as the balancer uses it: stored from before the route checked
    it, a negative threshold moved a guest on every pass."""
    try:
        return min(max(int(value), low), high)
    except (TypeError, ValueError, OverflowError):
        return default


def run_cross_cluster_balance_check(group):
    """Core logic: compare cluster scores within a group, migrate if needed.
    NS: Intentionally conservative - one VM per cycle, dry_run default on.
    A cluster enrolled in the federation migrates only while this instance
    holds a live lease on it (the worker lease check)."""
    # a standby migrates nothing, from the loop or from the manual trigger
    if not ha.is_active():
        return
    # the worker lease check: the federation lease - a balance move is a write on the
    # source. Nothing is asked while the federation is off
    from pegaprox.core import federation as _fed
    _fed_on = _fed.enabled()
    group_id = group['id']
    group_name = group.get('name', group_id)
    threshold = _bounded(group.get('cross_cluster_threshold', 30), 30, 1, 100)
    dry_run = bool(group.get('cross_cluster_dry_run', 1))
    target_storage = group.get('cross_cluster_target_storage', '') or 'local-lvm'
    target_bridge = group.get('cross_cluster_target_bridge', 'vmbr0') or 'vmbr0'
    include_containers = bool(group.get('cross_cluster_include_containers', 0))
    db = get_db()

    # 1. get clusters belonging to this group
    rows = db.query('SELECT id FROM clusters WHERE group_id = ?', (group_id,))
    if not rows or len(rows) < 2:
        return  # need at least 2 clusters

    # 2. compute scores for each cluster
    scored = []
    for r in rows:
        mgr = cluster_managers.get(r['id'])
        if _fed_on and not _fed.worker_takes_writes_for(r['id']):
            logging.info(f"[LB] cluster {r['id']} is enrolled without a live lease here - skipped")
            continue
        if not mgr:
            continue
        kind = getattr(mgr, 'cluster_type', None)
        if kind in ('incus', 'xcpng', 'esxi'):
            # MK Dec 2026 - a move between clusters here is a Proxmox VE remote migration (an API
            # token of the target, its remote-migrate endpoint). Incus has none, and an XCP-ng pool
            # took neither the candidate lookup nor the move this way: as the busiest it raised a
            # TypeError on every pass. Only Proxmox VE clusters are balanced against each other
            logger.debug(f"[XCLB] cluster {r['id']} is a {kind} cluster - skipped")
            continue
        score = compute_cluster_score(mgr)
        if score is not None:
            scored.append((r['id'], mgr, score))
    if len(scored) < 2:
        return

    # 3. sort and compare
    scored.sort(key=lambda x: x[2])
    lo_cid, lo_mgr, lo_score = scored[0]
    hi_cid, hi_mgr, hi_score = scored[-1]
    diff = hi_score - lo_score

    logger.info(
        f"[XCLB] Group '{group_name}': hi={hi_cid} ({hi_score:.1f}), "
        f"lo={lo_cid} ({lo_score:.1f}), diff={diff:.1f}, thr={threshold}"
    )
    if diff <= threshold:
        return

    # 4. dry run check
    if dry_run:
        logger.info(f"[XCLB] Dry run - would migrate VM from {hi_cid} to {lo_cid}")
        # MK Jan 2027 - the id opens the row, ahead of the name a tenant picks: lb-history
        # tells a group's rows by that and nothing else
        _audit_both('xclb.dry_run',
                    f"[group:{group_id}] Cross-cluster LB dry run: group '{group_name}' imbalance "
                    f"{diff:.1f} > {threshold} ({hi_cid} -> {lo_cid})", (hi_cid, hi_mgr), (lo_cid, lo_mgr))
        return

    # 5. find source/target nodes
    source_node = _pick_node(hi_mgr, highest=True)
    if not source_node:
        logger.warning("[XCLB] Could not determine source/target nodes")
        return
    # MK Nov 2026 - the least loaded cluster, or the next one up when Proxmox VE would refuse
    # the move into it: a PVE 9.3 source and an older target cluster (core/migration_tunnel.py).
    # It refuses in the task only, so every interval made a token and a failed task there
    # MK Dec 2026 - not the copy of a failed-over guest, nor the one left at its source: such a
    # guest stays and the next candidate is asked for. It ended the pass, and every pass after
    # it stopped on the same guest while the others ranked behind it
    from pegaprox.background.sr_fence import move_refusal
    from pegaprox.core import ocfs2_fill
    held = []
    vm = None
    for lo_cid, lo_mgr, lo_score in scored[:-1]:
        if hi_score - lo_score <= threshold:
            break
        target_node = _pick_node(lo_mgr, highest=False)
        if not target_node:
            logger.warning("[XCLB] Could not determine source/target nodes")
            return

        # 6. find migration candidate on source
        # sec/correctness (audit): this passed source_node as its OWN target. Two gates inside
        # find_migration_candidate then evaluated against the node the guest is already on, so
        # neither could ever refuse: a guest with a plb_pin tag matched its own node and got picked
        # to be moved off the pin, and the "does the target have this storage" check asked our own
        # cluster about our own node and always said yes. target_mgr sends the storage lookup to
        # the cluster that will actually receive the guest.
        while True:
            vm = hi_mgr.find_migration_candidate(source_node, target_node, exclude_vmids=list(held),
                                                 include_containers=include_containers,
                                                 target_mgr=lo_mgr)
            if not vm:
                break
            _sr = move_refusal(hi_cid, vm.get('vmid'))
            if not _sr:
                break
            logger.info(f"[XCLB] Group '{group_name}': {vm.get('type', 'qemu')}/{vm.get('vmid')} stays - {_sr}")
            held.append(vm.get('vmid'))
            if len(held) >= HELD_CAP:
                vm = None
                break
        if not vm:
            logger.info(f"[XCLB] No migration candidate on {hi_cid}/{source_node}")
            return
        why = migration_tunnel.refusal(hi_mgr, source_node, vm.get('type', 'qemu'), lo_mgr, target_node)
        if not why:
            # MK Dec 2026 - not onto an OCFS2 datastore of the target at its fill limit: the
            # next cluster of the group is asked, as for a migration tunnel it would refuse
            why = ocfs2_fill.remote_refusal(hi_mgr, source_node, vm.get('vmid'), vm.get('type', 'qemu'),
                                            lo_cid, target_storage)
        if not why:
            break
        logger.warning(f"[XCLB] Group '{group_name}': not to {lo_cid} - {why}")
        vm = None
    if not vm:
        return

    vmid = vm.get('vmid')
    vm_name = vm.get('name', 'unnamed')
    vm_type = vm.get('type', 'qemu')

    # an automatic leader that lost its lease starts no migration (#625); the token,
    # the fingerprint and the migration follow within the lease this confirms
    if not ha.confirm_step(f'cross-cluster balancing of {vmid}'):
        return
    # and the group has its say again: what it wants was read before the members were
    # asked. A cluster it let go of meanwhile gets no token
    members = {hi_cid: hi_mgr, lo_cid: lo_mgr}
    why = _withdrawn(group, members)
    if why:
        logger.warning(f"[XCLB] Group '{group_name}': {vm_type}/{vmid} stays on {hi_cid} - {why}")
        return

    # 7. create temp API token on target cluster, one per migration: VMIDs repeat across
    # clusters and a guest still moving can be picked again, and a token of the same name
    # is replaced, which revoked the one a running migration authenticates with
    token_name = f"xclb-{group_id[:8]}-{vmid}-{uuid.uuid4().hex[:6]}"
    # MK Nov 2026 - paced: a target that makes it over a password login of its account sent
    # one at every interval while its directory was down, each a failed login on PVE's side
    token = lo_mgr.create_api_token(token_name, expire=transfer_net.token_expiry(), paced=True)
    if not token.get('success'):
        logger.error(f"[XCLB] Token creation failed on {lo_cid}: {token.get('error')}")
        return

    started = False
    try:
        # 8. get fingerprint + build endpoint
        # MK Oct 2026 - at the target node's transfer address when lo has a transfer network
        xfer = transfer_net.migration_route(lo_mgr, target_node)
        if xfer and xfer['host']:
            fp = {'success': True, 'host': xfer['host'], 'fingerprint': xfer['fingerprint']}
        else:
            fp = lo_mgr.get_cluster_fingerprint()
        if not fp.get('success'):
            logger.error(f"[XCLB] Fingerprint failed for {lo_cid}: {fp.get('error')}")
            lo_mgr.delete_api_token(token_name)
            return
        transfer_net.report_fallback(xfer, getattr(hi_mgr, 'logger', None))

        # LW: same endpoint format as manual cross-cluster migration
        endpoint = transfer_net.endpoint(token, fp['host'], fp['fingerprint'], fp.get('port'))

        # once more right before the order: the token, the route and the fingerprint were the
        # target's to answer, and one that trickles them out holds the check as long as it likes
        why = _withdrawn(group, members)
        if why:
            logger.warning(f"[XCLB] Group '{group_name}': {vm_type}/{vmid} stays on {hi_cid} - {why}")
            lo_mgr.delete_api_token(token_name)
            return

        logger.info(f"[XCLB] Migrating {vm_type}/{vmid} ({vm_name}): "
                     f"{hi_cid}/{source_node} -> {lo_cid}/{target_node}")

        # 9. kick off the migration
        result = hi_mgr.remote_migrate_vm(
            node=source_node, vmid=vmid, vm_type=vm_type,
            target_endpoint=endpoint, target_storage=target_storage,
            target_bridge=target_bridge, online=True, delete_source=True,
        )

        if result.get('success'):
            task_upid = result.get('task')
            # spawn token cleanup thread (its delete comes later and asks at its exit); the
            # token is its own from here, the except below leaves it to the running task
            started = True
            threading.Thread(
                target=ha.as_job(transfer_net.drop_token_when_done, f'token cleanup for {vmid}'),
                args=(lo_mgr, hi_mgr, token_name, task_upid, f'{vm_type}/{vmid}'),
                daemon=True
            ).start()
            _audit_both('xclb.migrate',
                        f"[group:{group_id}] Cross-cluster LB: Migrated {vm_type}/{vmid} ({vm_name}) "
                        f"from {hi_cid} to {lo_cid}", (hi_cid, hi_mgr), (lo_cid, lo_mgr))
        else:
            logger.error(f"[XCLB] Migration failed: {result.get('error')}")
            lo_mgr.delete_api_token(token_name)

    except Exception as e:
        logger.error(f"[XCLB] Error during migration: {e}")
        if not started:
            try:
                lo_mgr.delete_api_token(token_name)
            except Exception:
                pass

    # 10. update last run timestamp
    try:
        db.execute('UPDATE cluster_groups SET cross_cluster_last_run = ? WHERE id = ?',
                   (datetime.now().isoformat(), group_id))
    except Exception as e:
        logger.warning(f"[XCLB] Could not update last_run for {group_id}: {e}")


def cross_cluster_lb_loop():
    """Background loop - checks all enabled groups on a 30s tick."""
    global _xclb_running
    _xclb_running = True
    last_run_times = {}  # per-group tracking, survives across ticks

    while _xclb_running:
        try:
            db = get_db()
            groups = db.query(
                'SELECT * FROM cluster_groups WHERE cross_cluster_lb_enabled = 1'
            )
            if groups:
                now = time.time()
                for row in groups:
                    group = dict(row)
                    gid = group['id']
                    interval = _bounded(group.get('cross_cluster_interval', 600), 600, 60, 86400)
                    if now - last_run_times.get(gid, 0) >= interval:
                        last_run_times[gid] = now
                        try:
                            run_cross_cluster_balance_check(group)
                        except Exception as e:
                            logger.error(f"[XCLB] Error checking group {gid}: {e}")
        except Exception as e:
            logger.error(f"[XCLB] Loop error: {e}")
        time.sleep(30)


def start_cross_cluster_lb_thread():
    global _xclb_thread
    if _xclb_thread is None or not _xclb_thread.is_alive():
        _xclb_thread = threading.Thread(target=cross_cluster_lb_loop, daemon=True)
        _xclb_thread.start()
        logging.info("Cross-cluster load balancer thread started")


def stop_cross_cluster_lb_thread():
    global _xclb_running
    _xclb_running = False
