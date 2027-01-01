# -*- coding: utf-8 -*-
"""
DR Drill — NS May 2026.

Structured dry-run of a Site Recovery plan. Unlike the existing
`/readiness` endpoint (one-shot list of issues) and `/test` (creates a
clone for real-failover smoke-testing), a Drill is a CATEGORIZED set of
~10 checks, each with status (pass/warn/fail), message, duration, and
persisted evidence — designed to be exported as a compliance artifact
(SOC 2, ISO 22301, NIS2 BCM/DR requirements).

Each check belongs to a category:
  plan         — plan integrity (VMs present, valid groups, mapping configs)
  source       — source cluster reachability (warn if down — DR is exactly
                 the case where source is down, but we want to flag it)
  target       — target cluster connected, has nodes, sane state
  capacity     — target has enough RAM + storage for all VMs
  network      — every source bridge/VNet maps to a real target bridge/VNet
  storage      — every source storage maps to a real target storage with
                 'images' content
  replication  — per-VM: replication job exists, enabled, last run < RPO,
                 last status != error
  authority    - per failed-over VM: the copy left at the source is fenced or gone
  boot         — boot groups numbered ≥ 0, no gaps that suggest typos
  ha           — HA-managed source VMs will be HA-managed on target
  compliance   — drill metadata (executor, timestamp, plan checksum)

After all checks complete, drill is marked completed/failed/partial and
summary stats are written. Frontend polls `/api/dr-drills/<id>` until
finished and renders pass/warn/fail counts + per-check detail; PDF export
uses generatePegaProxPDF for the evidence document.
"""
import json
import time
import uuid
import hashlib
import logging
import threading
from datetime import datetime, timedelta
from flask import Blueprint, jsonify, request

from pegaprox.globals import cluster_managers
from pegaprox.utils.auth import require_auth
from pegaprox.core.db import get_db
from pegaprox.utils.audit import log_audit

bp = Blueprint('dr_drill', __name__)


def _current_user():
    try:
        u = request.session.get('user') if hasattr(request, 'session') else ''
        if isinstance(u, dict): return u.get('username', '') or ''
        return u or ''
    except Exception:
        return ''


def _record_check(drill_id, category, name, status, message, detail='', duration_ms=0, seq=0):
    try:
        c = get_db().conn.cursor()
        c.execute('''INSERT INTO dr_drill_checks
            (drill_id, category, name, status, message, detail, duration_ms, sequence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)''',
            (drill_id, category, name, status, message[:500], detail[:2000], int(duration_ms), seq))
        get_db().conn.commit()
    except Exception as e:
        logging.warning(f"[dr-drill] _record_check failed: {e}")


class _Runner:
    """Helper to time + persist each check inline so the runner reads top-down."""
    def __init__(self, drill_id):
        self.drill_id = drill_id
        self.seq = 0
        self.passes = 0
        self.warns = 0
        self.fails = 0

    def check(self, category, name, fn):
        """Run fn() → (status, message, detail). status in {pass, warn, fail}."""
        self.seq += 1
        start = time.time()
        try:
            status, message, detail = fn()
        except Exception as e:
            status = 'fail'
            message = f'check raised: {e}'
            detail = ''
            logging.exception(f'[dr-drill] check {category}/{name} raised')
        ms = int((time.time() - start) * 1000)
        _record_check(self.drill_id, category, name, status, message, detail, ms, self.seq)
        if status == 'pass': self.passes += 1
        elif status == 'warn': self.warns += 1
        else: self.fails += 1


def _execute_drill(drill_id):
    """Background worker — runs a complete drill. Idempotent; marks status
    on dr_drills row so polling endpoint can return progress."""
    db = get_db()
    c = db.conn.cursor()
    c.execute('SELECT * FROM dr_drills WHERE id = ?', (drill_id,))
    drow = c.fetchone()
    if not drow:
        return
    drill = dict(drow)
    plan_id = drill['plan_id']

    # load plan + vms
    c.execute('SELECT * FROM site_recovery_plans WHERE id = ?', (plan_id,))
    prow = c.fetchone()
    if not prow:
        _record_check(drill_id, 'plan', 'load_plan', 'fail', 'plan no longer exists', '', 0, 1)
        c.execute("UPDATE dr_drills SET status='failed', finished_at=?, summary=? WHERE id=?",
                  (datetime.now().isoformat(), 'plan missing', drill_id))
        db.conn.commit()
        return
    plan = dict(prow)
    try:
        plan['network_mappings'] = json.loads(plan.get('network_mappings') or '{}')
    except Exception: plan['network_mappings'] = {}
    try:
        plan['storage_mappings'] = json.loads(plan.get('storage_mappings') or '{}')
    except Exception: plan['storage_mappings'] = {}

    c.execute('SELECT * FROM site_recovery_vms WHERE plan_id = ? ORDER BY boot_group, vmid', (plan_id,))
    vms = [dict(r) for r in c.fetchall()]
    # MK Jan 2027 - the guests the checks below are about, kept with the drill before the first
    # one: a reader is asked about these (_may_read_drill), whatever the plan holds later
    c.execute('UPDATE dr_drills SET vms = ? WHERE id = ?',
              (json.dumps([[v['vmid'], v.get('vm_type') or 'qemu'] for v in vms]), drill_id))
    db.conn.commit()

    runner = _Runner(drill_id)
    src_mgr = cluster_managers.get(plan['source_cluster'])
    tgt_mgr = cluster_managers.get(plan['target_cluster'])

    # ── plan integrity ──
    runner.check('plan', 'has_vms',
                 lambda: ('pass' if vms else 'fail',
                          f'{len(vms)} VM(s) in plan' if vms else 'plan has no VMs',
                          ''))
    runner.check('plan', 'has_target_cluster',
                 lambda: ('pass' if plan.get('target_cluster') else 'fail',
                          plan.get('target_cluster') or 'missing target_cluster', ''))

    # ── source cluster ──
    def _src():
        if not src_mgr:
            return ('warn', f"source cluster '{plan['source_cluster']}' not registered (emergency-failover only)", '')
        if not getattr(src_mgr, 'is_connected', False):
            return ('warn', 'source cluster not connected — DR scenario is plausible, but we cannot verify plan against live source',
                    f"host={getattr(src_mgr, 'host', '')}")
        return ('pass', f"source cluster '{plan['source_cluster']}' connected", '')
    runner.check('source', 'cluster_reachable', _src)

    # ── target cluster ──
    def _tgt():
        if not tgt_mgr:
            return ('fail', f"target cluster '{plan['target_cluster']}' not registered", '')
        if not getattr(tgt_mgr, 'is_connected', False):
            return ('fail', 'target cluster not connected', f"host={getattr(tgt_mgr, 'host', '')}")
        nodes = list((tgt_mgr.nodes or {}).keys())
        online = [n for n, d in (tgt_mgr.nodes or {}).items() if d.get('status') == 'online']
        if not online:
            return ('fail', 'target cluster has no online nodes', f"nodes={nodes}")
        return ('pass', f"{len(online)}/{len(nodes)} target nodes online", f"online={online}")
    runner.check('target', 'cluster_reachable', _tgt)

    # ── capacity: RAM ──
    def _ram():
        if not (tgt_mgr and getattr(tgt_mgr, 'is_connected', False)):
            return ('warn', 'target offline — cannot verify capacity', '')
        try:
            ns = tgt_mgr.get_node_status() or {}
            free = sum(d.get('mem_total', 0) - d.get('mem_used', 0)
                       for d in ns.values() if d.get('status') == 'online')
        except Exception as e:
            return ('warn', f'capacity probe failed: {e}', '')
        # estimate plan footprint: try to read each VM's memory from source mgr
        need = 0
        if src_mgr and getattr(src_mgr, 'is_connected', False):
            try:
                for r in (src_mgr.get_vm_resources() or []):
                    if r.get('type') in ('qemu', 'lxc') and any(int(v.get('vmid', -1)) == int(r.get('vmid', -1)) for v in vms):
                        need += int(r.get('maxmem', 0) or 0)
            except Exception: pass
        if need == 0:
            return ('warn', 'could not determine plan RAM footprint',
                    f"target_free_gb={free/(1024**3):.1f}")
        margin_gb = (free - need) / (1024 ** 3)
        if margin_gb < 0:
            return ('fail', f'target short by {-margin_gb:.1f} GB RAM',
                    f"need_gb={need/(1024**3):.1f}, free_gb={free/(1024**3):.1f}")
        if margin_gb < 4:
            return ('warn', f'tight: only {margin_gb:.1f} GB headroom after failover',
                    f"need_gb={need/(1024**3):.1f}, free_gb={free/(1024**3):.1f}")
        return ('pass', f'{margin_gb:.1f} GB RAM headroom on target',
                f"need_gb={need/(1024**3):.1f}, free_gb={free/(1024**3):.1f}")
    runner.check('capacity', 'ram_headroom', _ram)

    # ── network mappings ──
    def _net():
        net_maps = plan.get('network_mappings') or {}
        if not net_maps:
            return ('warn', 'no network mappings configured (VMs keep original bridge names — risky if names differ)', '')
        if not (tgt_mgr and getattr(tgt_mgr, 'is_connected', False)):
            return ('warn', 'target offline — cannot verify mappings', f"mappings={list(net_maps.keys())}")
        # the bridges of every target node and the SDN VNets, as the migration preflight reads them
        from pegaprox.core.preflight import cluster_bridges
        try:
            tgt_bridges = cluster_bridges(tgt_mgr, plan['target_cluster'])
        except Exception:
            tgt_bridges = set()
        missing = [v for v in net_maps.values() if v not in tgt_bridges]
        if missing:
            return ('fail', f'{len(missing)} network mapping(s) point at non-existent target bridge: {", ".join(missing[:5])}',
                    f'all_targets={sorted(tgt_bridges)}')
        return ('pass', f'all {len(net_maps)} network mapping(s) resolve on target',
                f'mappings={net_maps}')
    runner.check('network', 'mappings_resolve', _net)

    # ── storage mappings ──
    def _stor():
        stor_maps = plan.get('storage_mappings') or {}
        if not stor_maps:
            return ('warn', 'no storage mappings configured', '')
        if not (tgt_mgr and getattr(tgt_mgr, 'is_connected', False)):
            return ('warn', 'target offline — cannot verify', f"mappings={list(stor_maps.keys())}")
        try:
            r = tgt_mgr._api_get(f"https://{tgt_mgr.host}:{tgt_mgr.api_port}/api2/json/storage")
            data = r.json().get('data') if (r and r.status_code == 200) else []
        except Exception:
            data = []
        by_id = {s.get('storage'): s for s in data if s.get('storage')}
        from pegaprox.core.preflight import storage_mapping_problems
        problems = [f"{src}→{dst}: target storage missing" if why == 'missing'
                    else f"{src}→{dst}: target lacks 'images' content"
                    for src, dst, why in storage_mapping_problems(stor_maps, by_id)]
        if problems:
            return ('fail', f'{len(problems)} storage mapping issue(s)',
                    '\n'.join(problems[:5]))
        return ('pass', f'all {len(stor_maps)} storage mapping(s) valid',
                f'mappings={stor_maps}')
    runner.check('storage', 'mappings_valid', _stor)

    # ── replication freshness ──
    rpo_breach_seconds = 0
    def _repl():
        nonlocal rpo_breach_seconds
        if not vms:
            return ('warn', 'no VMs in plan to verify', '')
        details = []
        worst_status = 'pass'
        c2 = get_db().conn.cursor()
        from pegaprox.core.replication_providers import plan_is_external
        external = plan_is_external(plan)
        statuses = {}
        if external:
            # MK Dec 2026 - the provider says how fresh its copy is; a job link the plan kept
            # from when it was native says nothing about it
            from pegaprox.background.site_recovery import provider_statuses
            statuses = provider_statuses(plan, [v for v in vms if not v.get('failed_over')])
        for vm in vms:
            if vm.get('failed_over'):
                # running on the target already; its replication waits for the failback, so
                # its age is no RPO breach, and nothing protects the guest meanwhile
                details.append(f"vmid {vm['vmid']}: failed over, replication waits for its failback")
                if worst_status != 'fail': worst_status = 'warn'
                continue
            if external:
                from pegaprox.background.site_recovery import status_age
                st = statuses.get(vm['id']) or {}
                by = plan.get('provider_id') or 'its provider'
                age = None if st.get('error') else status_age(st)
                if st.get('error'):
                    details.append(f"vmid {vm['vmid']}: {by} gave no status ({str(st['error'])[:120]})")
                    if worst_status != 'fail': worst_status = 'warn'
                elif age is None:
                    details.append(f"vmid {vm['vmid']}: {by} reports no sync age (state {st.get('state') or '?'})")
                    if worst_status != 'fail': worst_status = 'warn'
                elif age > 7200:
                    details.append(f"vmid {vm['vmid']}: {by} last synced {int(age/60)} min ago (>2× RPO)")
                    worst_status = 'fail'
                    rpo_breach_seconds = max(rpo_breach_seconds, int(age - 3600))
                elif age > 3600:
                    details.append(f"vmid {vm['vmid']}: {by} last synced {int(age/60)} min ago (>RPO)")
                    if worst_status != 'fail': worst_status = 'warn'
                    rpo_breach_seconds = max(rpo_breach_seconds, int(age - 3600))
                else:
                    details.append(f"vmid {vm['vmid']}: {by} last synced {int(age/60)} min ago, fresh")
                continue
            jid = vm.get('replication_job_id') or ''
            if not jid:
                details.append(f"vmid {vm['vmid']}: NO replication job linked")
                if worst_status != 'fail': worst_status = 'warn'
                continue
            c2.execute('SELECT last_run, last_status, enabled FROM cross_cluster_replications WHERE id = ?', (jid,))
            r = c2.fetchone()
            if not r:
                details.append(f"vmid {vm['vmid']}: replication {jid[:8]}… not found")
                worst_status = 'fail'; continue
            if not r['enabled']:
                details.append(f"vmid {vm['vmid']}: replication disabled")
                if worst_status != 'fail': worst_status = 'warn'
                continue
            if (r['last_status'] or '') == 'error':
                details.append(f"vmid {vm['vmid']}: last replication = error")
                worst_status = 'fail'; continue
            # freshness
            try:
                last = datetime.fromisoformat(r['last_run']) if r['last_run'] else None
            except Exception: last = None
            if not last:
                details.append(f"vmid {vm['vmid']}: never replicated")
                worst_status = 'fail'; continue
            age = (datetime.now() - last).total_seconds()
            rpo = 3600  # MK: default 1h RPO; could become per-VM in the schema later
            if age > rpo * 2:
                details.append(f"vmid {vm['vmid']}: last sync {int(age/60)} min ago (>2× RPO)")
                worst_status = 'fail'
                rpo_breach_seconds = max(rpo_breach_seconds, int(age - rpo))
            elif age > rpo:
                details.append(f"vmid {vm['vmid']}: last sync {int(age/60)} min ago (>RPO)")
                if worst_status != 'fail': worst_status = 'warn'
                rpo_breach_seconds = max(rpo_breach_seconds, int(age - rpo))
            else:
                details.append(f"vmid {vm['vmid']}: last sync {int(age/60)} min ago — fresh")
        msg = 'all replication jobs fresh' if worst_status == 'pass' else \
              ('replication has warnings' if worst_status == 'warn' else 'replication has errors')
        return (worst_status, msg, '\n'.join(details[:30]))
    runner.check('replication', 'freshness_per_vm', _repl)

    # ── which copy counts (#806) ──
    # MK Dec 2026 - per failed-over guest, the copy left at the source: fenced or gone is fine,
    # owed while the source answers or failed is a fail, a mark of an earlier version (review)
    # and owed while the source is away are warnings
    def _authority():
        moved = [v for v in vms if v.get('failed_over')]
        if not moved:
            return ('pass', 'no guest failed over', '')
        src_up = bool(src_mgr and getattr(src_mgr, 'is_connected', False))
        status, details = 'pass', []
        # a fail for two reasons, said apart: copies at the source not fenced, and guests whose
        # two copies both took writes (fenced by now, the data of one is lost by the way back)
        unfenced = diverged = 0
        for v in moved:
            fs = v.get('fence_state') or ('gone' if v.get('failed_over') == 'planned' else 'owed')
            if fs == 'failed' or (fs == 'owed' and src_up):
                details.append(f"vmid {v['vmid']}: the copy at the source is not fenced"
                               + (f" ({v.get('fence_note')})" if v.get('fence_note') else ''))
                status = 'fail'
                unfenced += 1
                if v.get('source_diverged'):
                    details.append(f"vmid {v['vmid']}: both copies took writes after the failover")
                    diverged += 1
            elif v.get('source_diverged'):
                details.append(f"vmid {v['vmid']}: both copies took writes after the failover "
                               f"(the copy at the source is {fs})")
                status = 'fail'
                diverged += 1
            elif fs in ('review', 'owed'):
                details.append(f"vmid {v['vmid']}: " + ('an earlier version failed it over, review which copy counts'
                                                        if fs == 'review' else 'fenced once the source is back'))
                if status != 'fail':
                    status = 'warn'
            else:
                details.append(f"vmid {v['vmid']}: copy at the source {fs}")
        if status == 'fail':
            said = []
            if unfenced:
                said.append(f'{unfenced} cop{"y" if unfenced == 1 else "ies"} left at the source not fenced')
            if diverged:
                said.append(f'both copies of {diverged} guest(s) took writes after the failover')
            msg = '; '.join(said)
        else:
            msg = {'pass': 'every copy left at the source is fenced or gone',
                   'warn': 'copies at the source wait for the site or for a review'}[status]
        return (status, msg, '\n'.join(details[:30]))
    runner.check('authority', 'source_copies', _authority)

    # ── boot order sanity ──
    def _boot():
        if not vms:
            return ('warn', 'no VMs to check', '')
        groups = sorted({(v.get('boot_group') or 0) for v in vms})
        if not groups:
            return ('warn', 'no boot groups assigned', '')
        # warn on gaps between sequential groups (e.g. 0,1,5 → suspicious)
        gaps = [groups[i+1] - groups[i] for i in range(len(groups)-1) if groups[i+1] - groups[i] > 1]
        if gaps:
            return ('warn', f'boot groups have gaps: {groups}',
                    'might be intentional, but commonly a typo when groups are 0,1,2,...,N')
        return ('pass', f'boot groups contiguous: {groups}', '')
    runner.check('boot', 'group_ordering', _boot)

    # ── HA policy parity (best-effort) ──
    def _ha():
        if not (src_mgr and getattr(src_mgr, 'is_connected', False)):
            return ('warn', 'source offline — cannot read source HA state', '')
        if not (tgt_mgr and getattr(tgt_mgr, 'is_connected', False)):
            return ('warn', 'target offline — cannot verify target HA capability', '')
        try:
            r = src_mgr._api_get(f"https://{src_mgr.host}:{src_mgr.api_port}/api2/json/cluster/ha/resources")
            data = r.json().get('data') if (r and r.status_code == 200) else []
            ha_vmids = {str(item.get('sid', '')).split(':')[-1] for item in data if item.get('type') == 'vm'}
        except Exception as e:
            return ('warn', f'source HA query failed: {e}', '')
        ha_in_plan = [str(v['vmid']) for v in vms if str(v['vmid']) in ha_vmids]
        if not ha_in_plan:
            return ('pass', 'no HA-managed VMs in plan — nothing to mirror', '')
        # we don't enforce auto-add to target HA; warn so admin notices manually
        return ('warn',
                f'{len(ha_in_plan)} HA-managed VM(s) need manual HA-add on target after failover',
                f'vmids={ha_in_plan[:10]}')
    runner.check('ha', 'parity', _ha)

    # ── compliance metadata ──
    def _meta():
        plan_blob = json.dumps({
            'id': plan['id'], 'name': plan.get('name'),
            'src': plan['source_cluster'], 'tgt': plan['target_cluster'],
            'net': plan.get('network_mappings'), 'stor': plan.get('storage_mappings'),
            'vms': [(v['vmid'], v.get('boot_group')) for v in vms],
        }, sort_keys=True)
        sha = hashlib.sha256(plan_blob.encode('utf-8')).hexdigest()[:16]
        executor = drill.get('started_by') or 'unknown'
        run_at = drill.get('started_at')
        return ('pass',
                f'plan checksum recorded · executor: {executor}',
                f'sha256_prefix={sha}\nrun_at={run_at}')
    runner.check('compliance', 'evidence_hash', _meta)

    # ── finalize drill ──
    finished_at = datetime.now().isoformat()
    if runner.fails:
        status = 'failed'
    elif runner.warns:
        status = 'warned'
    else:
        status = 'passed'
    summary = f"{runner.passes} pass · {runner.warns} warn · {runner.fails} fail"

    # rough RTO estimate: 30s per VM + replication delta — back-of-the-envelope
    estimated_rto = max(30 * len(vms), 120)

    try:
        c.execute('''UPDATE dr_drills SET finished_at=?, status=?, summary=?,
                     pass_count=?, warn_count=?, fail_count=?,
                     rpo_breach_seconds=?, estimated_rto_seconds=?
                     WHERE id=?''',
                  (finished_at, status, summary, runner.passes, runner.warns, runner.fails,
                   rpo_breach_seconds, estimated_rto, drill_id))
        # also bump plan.last_test
        c.execute("UPDATE site_recovery_plans SET last_test = ? WHERE id = ?",
                  (finished_at, plan_id))
        db.conn.commit()
    except Exception:
        logging.exception('[dr-drill] finalize failed')

    # MK Jan 2027 - written with no cluster, as dr.drill_started and the site_recovery.* rows
    # are: the plan's name and how its drill ended are for a caller who reaches both clusters
    # (_require_plan_access). Filed under the target, the row was in that cluster's audit trail
    # for another tenant that shares the target alone.
    try:
        log_audit(drill.get('started_by') or 'system', 'dr.drill_completed',
                  f"plan='{plan.get('name')}' result={status}: {summary}")
    except Exception:
        pass


# ── Endpoints ────────────────────────────────────────────────────────────

def _require_plan_access(plan_row):
    """NS Jul 2026 (CodeAnt IDOR) — DR-drill endpoints only had a role perm and never checked
    that the caller can reach the plan's clusters, so any site_recovery.* holder could drill /
    read another tenant's plan. Deny unless the caller reaches BOTH the source and target
    cluster (mirrors site_recovery.py). Returns an error response tuple, or None if allowed."""
    from pegaprox.api.helpers import check_cluster_access
    # NS Aug 2026 (AI-pentest) — fail closed. A deleted plan leaves orphaned drill history; if
    # plan_row is None (or carries no clusters) the old code built pd={}, skipped the loop, and
    # returned None=allowed, so anyone could read another tenant's orphaned drill detail by id.
    if plan_row is None:
        from flask import jsonify
        return (jsonify({'error': 'not found'}), 404)
    pd = dict(plan_row)
    if not (pd.get('source_cluster') or pd.get('target_cluster')):
        from flask import jsonify
        return (jsonify({'error': 'not found'}), 404)
    for cid in (pd.get('source_cluster'), pd.get('target_cluster')):
        if not cid:
            continue
        ok, err = check_cluster_access(cid)
        if not ok:
            return err
    # sec (audit): cluster reach was the whole gate, but a drill's check rows carry the plan's VM
    # list, replication freshness and the target's network/storage inventory — the very data the
    # site_recovery.py siblings withhold via _authz_plan_vms. A pool-/ACL-scoped caller who could
    # not open the plan could read it here instead. Same per-VM layer, same helper.
    if pd.get('id'):
        from pegaprox.api.site_recovery import _authz_plan_vms
        ok, err = _authz_plan_vms(pd)
        if not ok:
            return err
    return None


@bp.route('/api/site-recovery/plans/<plan_id>/drill', methods=['POST'])
@require_auth(perms=['site_recovery.failover'])
def start_drill(plan_id):
    db = get_db()
    c = db.conn.cursor()
    c.execute('SELECT * FROM site_recovery_plans WHERE id = ?', (plan_id,))
    plan = c.fetchone()
    if not plan:
        return jsonify({'error': 'plan not found'}), 404
    denied = _require_plan_access(plan)
    if denied:
        return denied
    drill_id = uuid.uuid4().hex[:12]
    user = _current_user()
    try:
        c.execute('''INSERT INTO dr_drills (id, plan_id, plan_name, started_at, status, started_by)
                     VALUES (?, ?, ?, ?, 'running', ?)''',
                  (drill_id, plan_id, plan['name'] or '', datetime.now().isoformat(), user))
        db.conn.commit()
    except Exception:
        logging.exception('drill start failed')
        return jsonify({'error': 'internal error'}), 500

    log_audit(user, 'dr.drill_started', f"plan_id={plan_id} drill_id={drill_id}")

    # a user job: in an automatic group each call it sends asks for the lease (#625)
    from pegaprox.core import ha
    t = threading.Thread(target=ha.as_job(_execute_drill, f'DR drill {drill_id}'), args=(drill_id,),
                         daemon=True, name=f'dr-drill-{drill_id}')
    t.start()
    return jsonify({'drill_id': drill_id, 'status': 'running'})


def _may_read_drill(plan, noted):
    """True when the caller may view each guest the drill checked. _require_plan_access asks
    about the plan's guests of today, the check rows of a drill are about the guests of the
    day it ran, one taken out of the plan since among them. noted is the vms column of the
    drill; a drill without a list there (older than the column, or one whose job has not
    written it yet) is for a caller not confined on the plan's clusters only. MK Jan 2027"""
    from pegaprox.api.site_recovery import _may_view_guests
    try:
        guests = [(vmid, vm_type) for vmid, vm_type in json.loads(noted)] if noted else None
    except (TypeError, ValueError):
        guests = None
    return _may_view_guests(plan, guests)


@bp.route('/api/dr-drills/<drill_id>', methods=['GET'])
@require_auth(perms=['site_recovery.view'])
def get_drill(drill_id):
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT * FROM dr_drills WHERE id = ?', (drill_id,))
        drow = c.fetchone()
        if not drow:
            return jsonify({'error': 'not found'}), 404
        c.execute('SELECT id, source_cluster, target_cluster FROM site_recovery_plans WHERE id = ?', (drow['plan_id'],))
        plan = c.fetchone()
        if _require_plan_access(plan) or not _may_read_drill(plan, drow['vms']):
            return jsonify({'error': 'not found'}), 404   # 404, not 403 — don't confirm existence
        c.execute('SELECT * FROM dr_drill_checks WHERE drill_id = ? ORDER BY sequence ASC', (drill_id,))
        checks = [dict(r) for r in c.fetchall()]
        d = dict(drow)
        d.pop('vms', None)
        d['checks'] = checks
        return jsonify(d)
    except Exception:
        logging.exception('drill fetch failed')
        return jsonify({'error': 'internal error'}), 500


@bp.route('/api/site-recovery/plans/<plan_id>/drills', methods=['GET'])
@require_auth(perms=['site_recovery.view'])
def list_drills(plan_id):
    try:
        c = get_db().conn.cursor()
        c.execute('SELECT id, source_cluster, target_cluster FROM site_recovery_plans WHERE id = ?', (plan_id,))
        plan = c.fetchone()
        if _require_plan_access(plan):
            return jsonify({'error': 'not found'}), 404   # 404, not 403 — don't confirm existence
        c.execute('''SELECT id, started_at, finished_at, status, summary,
                     pass_count, warn_count, fail_count, started_by,
                     rpo_breach_seconds, estimated_rto_seconds, vms
                     FROM dr_drills WHERE plan_id = ? ORDER BY started_at DESC LIMIT 50''',
                  (plan_id,))
        rows = [dict(r) for r in c.fetchall()]
        # the drills get_drill opens, without the guest list itself
        rows = [r for r in rows if _may_read_drill(plan, r.pop('vms'))]
        return jsonify({'drills': rows})
    except Exception:
        logging.exception('list drills failed')
        return jsonify({'error': 'internal error'}), 500
