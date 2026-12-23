# -*- coding: utf-8 -*-
"""A domain node going into maintenance, being rebooted, and coming back - MK Dec 2026

Maintenance of a node of an OCFS2 domain, the way PegaProx runs it:

  enter     the gate (maintenance_refusal) first: no second node of the same domain out at
            the same time, two other members healthy (a domain below three nodes only when
            the admin types the node's name), every other member readable, no OCFS2 job on
            the domain, no fsck on this node. Then the evacuation as always. From the gate
            until the manager has the node registered the domain is held for it (entering):
            a request for another node of the domain meanwhile finds it out already.
  leave     once the guests are gone and before the task says completed (op maint-leave,
            run on the evacuation's thread): the marker /run/pegaprox/ocfs2-maint, then each
            datastore unmounted through its unit; o2cb keeps running, so the heartbeat does
            not change. A busy mount is found now, with the node still up, and the leave
            puts back what it unmounted. The node scripts (bundle 2) hold back while the
            marker is there: retry starts nothing, the gate leaves HA alone, a mount unit
            refuses. /run is a tmpfs, so a reboot drops the marker.
  reboot    the gate again, then what the node boots next (core/ocfs2_kernels.py), its
            region LUNs, a change of the domain left half way, and its mounts: a mount still
            there is left now, a busy one holds unless the admin accepted it.
  rejoin    before Proxmox VE HA maintenance is lifted: marker off, the SAN unit and o2cb
            started, cluster.conf and configfs held against the domain, every datastore
            mounted and probed (op maint-rejoin). Then the exit.

exit_gate() is what exit_maintenance_mode() asks, in one of three ways: 'sync' waits for the
rejoin (the finish of a rolling update, the end of an update task), 'async' starts it with the
exit to follow and returns at once (the routes, a failed rolling node, the rolling cleanup),
'checked' is the rejoin job itself coming back to exit. Starting it takes the claim and
nothing more: the job makes its plan under the claim, so the exit answers before any node is
read, and a plan that refuses ends the job with its reasons.

With ocfs2_enabled off nothing is written: the leave is skipped (the units unmount at
shutdown), and the rejoin is a look that every datastore is mounted.

Op maint-packages (opt-in, a rolling update's choice) updates the held OCFS2 packages while
the node is out of its domain: unhold, install the newer version, hold again, then the o2cb
defaults, the drop-in and the mask checked.
"""

import contextlib
import logging
import re
import threading
import time

from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_files, ocfs2_jobs, ocfs2_probe, ocfs2_state, ocfs2_steps
from pegaprox.core import ocfs2_flows as FL

log = logging.getLogger(__name__)

OPS = ('maint-leave', 'maint-rejoin', 'maint-packages')
NO_PASSWORD = ('maint-leave', 'maint-rejoin', 'maint-packages')
BLOCKERS = frozenset()

PAUSE_REASON = 'ocfs2'
# what a rolling update may go past on the admin's word; a small domain only with the node typed
ACCEPTABLE = ('ocfs2_busy', 'ocfs2_domain_small')
TYPED = ('ocfs2_domain_small',)
MODES = ('async', 'sync', 'checked')
SETTLE = 120                   # a node that just rebooted mounts about 72 s after its boot
LOOK_EVERY = 15
REJOIN_DEADLINE = 600
REJOIN_POLL = 2
# Proxmox VE HA shows a node in maintenance a manager round or more after the request (31 s in
# the lab): the leave of a node without guests to move waits for it, the plan asks for it
HA_CONFIRM_WAIT = 120
HA_CONFIRM_POLL = 5
MIN_OTHERS = 2
_JOB_RX = re.compile(r'^rejoin job ([0-9a-f]{16})$')
# a gate that finds a probe of its domain running waits for that one: parallel maintenance
# or reboot requests cost one root login per member, not one each
_flights = {}
_flights_lock = threading.Lock()
FLIGHT_WAIT = ocfs2_probe.HEALTH_TIMEOUT + 30
# the node of a domain on its way into maintenance, from its gate until the manager has it
# registered: {(cluster_id, domain): (node, requests for it on the way)}. The gate of any
# other node of that domain counts it as out already (entering)
_entering = {}
_entering_lock = threading.Lock()


# looked up at each call: this module is first imported deep inside a maintenance exit, and a
# clock bound at that moment would be whatever stood in for time.* just then
def _mono():
    return time.monotonic()


def _sleep(s):
    time.sleep(s)


def _item(code, severity, message, node=None):
    return FL._item(code, severity, message, node)


def _cid(mgr):
    for k in ('id', 'cluster_id'):
        v = getattr(mgr, k, None)
        if isinstance(v, str) and v:
            return v
    return None


def _params(args):
    node = args.get('node')
    if not isinstance(node, str) or not ocfs2_state.NODE_RE.fullmatch(node):
        raise FL.ParamError('node: a node name')
    return {'node': node}


def domain_of(cluster_id, node):
    """The managed domain of the cluster that has `node` as a member, None for none. Raises
    when the database cannot be read."""
    for d in ocfs2_state.list_domains(cluster_id):
        if any(n['node'] == node for n in d['nodes']):
            return d
    return None


def needs_rejoin(cluster_id, node):
    """Whether leaving maintenance on `node` goes through a rejoin: it is a member of a managed
    domain. A database that cannot be read says yes; the rejoin then tells why it cannot."""
    try:
        return domain_of(cluster_id, node) is not None
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cluster_id} unreadable: {e}")
        return True


# ---------------------------------------------------------------------------
# what each member is
# ---------------------------------------------------------------------------

def _mounted_here(ds, probe):
    m = next((x for x in (probe.get('mounts') or {}).get('mounts') or ()
              if x['target'] == ocfs2_files.mountpoint(ds['storeid'])), None)
    return m


def member_state(d, probe):
    """unknown (not read), down (o2cb off or the cluster not in configfs), left (the marker
    and none of the domain's datastores mounted), degraded (a datastore not mounted, read-only,
    hanging or recovering, a failed region, quorum regions at half or less) or healthy. A
    datastore held offline on purpose is no fault of the node."""
    if not probe or not probe.get('readable'):
        return 'unknown'
    units, cf, hb, mt = (probe.get(k) or {} for k in ('units', 'configfs', 'o2hb', 'mounts'))
    if any(x.get('state') != 'ok' for x in (units, cf, hb, mt)):
        return 'unknown'
    o2cb = ((units.get('units') or {}).get('o2cb.service') or {}).get('active')
    if o2cb != 'active' or d['name'] not in (cf.get('clusters') or {}):
        return 'down'
    readable = {probe.get('node') or '_': probe}
    mounted, missing = [], []
    for ds in d['datastores']:
        off = ocfs2_eval.offline_of(ds, readable)
        m = _mounted_here(ds, probe)
        if m is not None:
            mounted.append((ds, m))
        elif not (off and off['held']):
            missing.append(ds['storeid'])
    if units.get('hold_marker') and not mounted:
        return 'left'
    if missing:
        return 'degraded'
    fs = probe.get('fs_state') or {}
    vols = fs.get('volumes') or {} if fs.get('state') == 'ok' else {}
    for ds, m in mounted:
        if m['options']['read_only'] or m['check'] != 'ok':
            return 'degraded'
        vol = next((v for v in vols.values() if v.get('device') == m['maj_min']), None)
        if vol is None or vol.get('recovery_nodes') is None or vol['recovery_nodes']:
            return 'degraded'
    regions = len(d.get('regions') or [])
    if hb.get('failed_regions') is None or hb.get('quorum_regions') is None:
        return 'unknown'
    if hb['failed_regions'] or (regions and len(hb['quorum_regions']) * 2 <= regions):
        return 'degraded'
    return 'healthy'


def _online(mgr):
    from pegaprox.background import ocfs2_health
    listed = ocfs2_health.pve_list(mgr, '/nodes')
    return {} if listed is None else ocfs2_health.online_nodes(listed)


def _members(mgr, d):
    nodes = sorted(n['node'] for n in d['nodes'])
    probes = FL._probe(mgr, nodes, _online(mgr), full=False)
    return {n: member_state(d, probes.get(n)) for n in nodes}, probes


def members(mgr, d):
    """({node: member_state}, probes) of every member of the domain, one health probe each.
    A call for a domain whose probe runs already takes that probe's answer when it comes
    (it began at most one probe earlier than this call); one whose wait ends without an
    answer probes on its own."""
    key = (d.get('cluster_id'), d['name'])
    with _flights_lock:
        flight = _flights.get(key)
        lead = flight is None
        if lead:
            flight = _flights[key] = {'done': threading.Event(), 'got': None}
    if not lead:
        flight['done'].wait(FLIGHT_WAIT)
        got = flight['got']
        if got is not None:
            return dict(got[0]), dict(got[1])
        return _members(mgr, d)
    try:
        got = _members(mgr, d)
        flight['got'] = got
        return dict(got[0]), dict(got[1])
    finally:
        with _flights_lock:
            _flights.pop(key, None)
        flight['done'].set()


def _in_maintenance(mgr):
    held = getattr(mgr, 'nodes_in_maintenance', None)
    return set(held) if isinstance(held, dict) else set()


def _verdict(code, node, message, **more):
    return dict({'ok': False, 'code': code, 'node': node, 'message': message,
                 'acceptable': code in ACCEPTABLE, 'typed': node if code in TYPED else None}, **more)


def _coming(d):
    """The node of the domain `d` on its way into maintenance, None for none."""
    with _entering_lock:
        return _entering.get((d.get('cluster_id'), d['name']), (None, 0))[0]


def _domain_verdict(mgr, d, node, states, probes, accepted=(), jobs=True):
    """The first reason the domain cannot spare `node` now, None when it can."""
    cid = d['cluster_id']
    others = sorted(n for n in states if n != node)
    coming = _coming(d)
    away = sorted(n for n in others if n in _in_maintenance(mgr) or states[n] == 'left' or n == coming)
    if away:
        return _verdict('ocfs2_second_node', node,
                        f"{', '.join(away)} of the OCFS2 domain {d['name']} {'is' if len(away) == 1 else 'are'} out "
                        f"already: one node of a domain at a time.", states=states)
    readable = {n: p for n, p in probes.items() if p.get('readable')}
    busy = ocfs2_eval.node_busy(d, readable, node)
    if busy:
        return _verdict(busy[0]['code'] if busy[0]['code'] == 'ocfs2_fsck_running' else 'ocfs2_unreadable', node,
                        busy[0]['message'], states=states)
    blind = sorted(n for n in others if states[n] == 'unknown')
    if blind:
        return _verdict('ocfs2_unreadable', node,
                        f"{', '.join(blind)} of the OCFS2 domain could not be read: whether the domain holds without "
                        f"{node} cannot be told.", states=states)
    if len(d['nodes']) < 3:
        if 'ocfs2_domain_small' not in accepted:
            return _verdict('ocfs2_domain_small', node,
                            f"The OCFS2 domain {d['name']} has {len(d['nodes'])} node(s): with {node} out, "
                            f"{'one is' if len(d['nodes']) == 2 else 'none is'} left to carry its datastores. Type the "
                            f"node name to take {node} out all the same.", states=states)
    else:
        healthy = [n for n in others if states[n] == 'healthy']
        if len(healthy) < MIN_OTHERS:
            return _verdict('ocfs2_domain_degraded', node,
                            f"With {node} out the OCFS2 domain needs {MIN_OTHERS} other healthy members, it has "
                            f"{len(healthy)}: " + ', '.join(f'{n} {states[n]}' for n in others) + '.', states=states)
    if jobs:
        try:
            running = ocfs2_jobs.running(cid, d['name'])
        except Exception as e:
            log.warning(f"[OCFS2] running jobs of {cid} unreadable: {e}")
            running = 'unknown'
        if running:
            return _verdict('ocfs2_job_running', node,
                            f"An OCFS2 job runs on the domain {d['name']} ({running}); wait until it is done.",
                            states=states)
    return None


def _parity(d, node):
    left = len(d['nodes']) - 1
    if left and left % 2 == 0:
        return (f'{left} o2cb nodes stay with {node} out: an even number, where a network split leaves the half with '
                f'the lowest o2cb number running.')
    return None


def maintenance_refusal(mgr, node, accepted=()):
    """Why `node` may not go into maintenance now, as {'code', 'message', 'node', 'states',
    'acceptable', 'typed', 'warnings'}; None when it may, or when it is in no managed OCFS2
    domain of this cluster. A database that cannot be read refuses."""
    cid = _cid(mgr)
    try:
        d = domain_of(cid, node)
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cid} unreadable for the maintenance of {node}: {e}")
        return _verdict('ocfs2_unreadable', node, 'The OCFS2 domains of this cluster could not be read.')
    if d is None:
        return None
    states, probes = members(mgr, d)
    v = _domain_verdict(mgr, d, node, states, probes, accepted)
    if v:
        warn = _parity(d, node)
        v['warnings'] = [warn] if warn else []
    return v


@contextlib.contextmanager
def entering(mgr, node):
    """Holds the OCFS2 domain of `node` while the caller takes it into maintenance: the gate
    and enter_maintenance_mode() go inside the block, and until it ends the gate of any other
    node of the domain counts this one as out. Yields None, or the ocfs2_second_node verdict
    (and holds nothing) while another node of the domain is in maintenance or on its way in.
    A node in no managed domain holds nothing; a database that cannot be read is the gate's
    to refuse."""
    try:
        d = domain_of(_cid(mgr), node)
    except Exception as e:
        log.warning(f"[OCFS2] domains unreadable for the maintenance of {node}: {e}")
        d = None
    if d is None:
        yield None
        return
    key = (d.get('cluster_id'), d['name'])
    with _entering_lock:
        who, count = _entering.get(key, (node, 0))
        out = sorted(n['node'] for n in d['nodes'] if n['node'] != node and n['node'] in _in_maintenance(mgr))
        if who == node and not out:
            _entering[key] = (node, count + 1)
    if who != node or out:
        said = (f"{', '.join(out)} of the OCFS2 domain {d['name']} {'is' if len(out) == 1 else 'are'} out" if out else
                f"{who} of the OCFS2 domain {d['name']} is on its way into maintenance")
        yield _verdict('ocfs2_second_node', node, f'{said} already: one node of a domain at a time.')
        return
    try:
        yield None
    finally:
        with _entering_lock:
            who, count = _entering.pop(key, (node, 1))
            if count > 1:
                _entering[key] = (who, count - 1)


def maintenance_warnings(mgr, node):
    """What the admin should know of a maintenance the gate let through: the parity."""
    try:
        d = domain_of(_cid(mgr), node)
    except Exception:
        return []
    warn = _parity(d, node) if d else None
    return [warn] if warn else []


# ---------------------------------------------------------------------------
# inline jobs: the leave, the packages, and the rejoin a sync exit waits for
# ---------------------------------------------------------------------------

def _inline(op, mgr, params, who):
    """{'state', 'message', 'users', 'job_id'} of `op` planned and run on this thread under
    the domain's claim. state: what the runner put on run.outcome, 'refused' for a plan with
    refusals or a claim another job holds, 'failed' otherwise."""
    cid = _cid(mgr)
    out = {'state': 'failed', 'message': '', 'users': [], 'job_id': None}
    refused = ocfs2_jobs.write_refusal()
    if refused:
        return dict(out, state='refused', message=refused.message)
    try:
        d = domain_of(cid, params['node'])
    except Exception as e:
        return dict(out, message=f'The OCFS2 domains could not be read ({type(e).__name__})')
    run = ocfs2_jobs.Run(cid, op, domain=d['name'] if d else '', user=who)
    try:
        run.start()
    except ocfs2_jobs.Refused as e:
        return dict(out, state='refused', message=e.message)
    out['job_id'] = run.id
    try:
        plan = FL.make_plan(op, cid, mgr, params)
    except Exception as e:
        why = getattr(e, 'message', None) or f'The plan could not be made ({type(e).__name__})'
        run.log('plan', 'failed', why)
        run.finish('failed', why)
        return dict(out, message=why)
    if not plan.ok:
        why = '; '.join(i['message'] for i in plan.refusals[:3])
        run.log('plan', 'failed', why)
        run.finish('failed', nodejobs.short(why, ocfs2_state.MESSAGE_MAX))
        return dict(out, state='refused', message=why, codes=[i['code'] for i in plan.refusals])
    run.digest = plan.digest()
    ocfs2_jobs.run_inline(run, FL.runners()[op], plan)
    got = getattr(run, 'outcome', None) or {}
    return dict(out, **{k: v for k, v in got.items() if k in ('state', 'message', 'users')},
                **({} if got else {'message': (run.row() or {}).get('error') or 'the job ended without a result'}))


def _ha_holds(mgr, node, wanted=None):
    """Up to HA_CONFIRM_WAIT seconds until Proxmox VE HA shows `node` in maintenance:
    'held' then, or when HA manages nothing; 'called_off' once wanted() says no more,
    'not_yet' at the end of the wait (the plan of the leave then says what HA reads)."""
    from pegaprox.background import ocfs2_health
    end = _mono() + HA_CONFIRM_WAIT
    while True:
        res = ocfs2_health.pve_list(mgr, '/cluster/ha/resources')
        if res is not None and not res:
            return 'held'
        st, ms = ocfs2_health.pve_read(mgr, '/cluster/ha/status/manager_status')
        ms = (ms.get('manager_status') if st == 200 and isinstance(ms, dict) else None) or {}
        ns = ms.get('node_status') if isinstance(ms, dict) else None
        if isinstance(ns, dict) and ns.get(node) == 'maintenance':
            return 'held'
        if wanted is not None and not wanted():
            return 'called_off'
        if _mono() >= end:
            return 'not_yet'
        _sleep(HA_CONFIRM_POLL)


def leave(mgr, node, who='system', ha_asked=False, wanted=None):
    """The node leaves its domain for maintenance: {'state': 'left' | 'busy' | 'skipped' |
    'refused' | 'failed', 'message', 'users', 'job_id'}; None for a node in no managed domain.
    ha_asked: Proxmox VE HA was asked to hold the node, and the leave waits until it shows it
    (wanted() False stops the wait: the maintenance was called off). Never raises."""
    try:
        cid = _cid(mgr)
        d = domain_of(cid, node)
        if d is None:
            return None
        if not ocfs2_state.datastores_enabled():
            return {'state': 'skipped', 'users': [], 'job_id': None,
                    'message': 'OCFS2 changes are switched off: the datastores stay mounted, and the units unmount '
                               'them when the node shuts down'}
        job = checked_by(cid, node)
        if job:
            # the check holds the claim of the domain and takes the node out itself
            return {'state': 'skipped', 'users': [], 'job_id': job,
                    'message': f'the kernel check (job {job}) takes {node} out of its domain itself'}
        if ha_asked:
            ha_state = _ha_holds(mgr, node, wanted)
            if ha_state == 'called_off':
                return {'state': 'skipped', 'users': [], 'job_id': None,
                        'message': 'the maintenance was called off before Proxmox VE HA held the node'}
            if ha_state == 'not_yet':
                log.warning(f"[OCFS2] Proxmox VE HA does not show {node} in maintenance after "
                            f"{HA_CONFIRM_WAIT}s; the plan of its leave decides")
        return _inline('maint-leave', mgr, {'node': node}, who)
    except Exception as e:
        log.error(f"[OCFS2] leave of {node} broke off: {type(e).__name__}: {e}", exc_info=True)
        return {'state': 'failed', 'message': f'The leave broke off ({type(e).__name__})', 'users': [],
                'job_id': None}


def checked_by(cluster_id, node):
    """The id of the kernel check that runs on `node`, None for none."""
    row = ocfs2_state.kernel_runs(cluster_id).get(node)
    if not row:
        return None
    job = ocfs2_state.get_job(row['job_id'], cluster_id)
    return row['job_id'] if job is not None and job.get('state') == 'running' else None


def update_packages(mgr, node, who='system'):
    """The held OCFS2 packages of a node that left its domain, updated (op maint-packages).
    Same result shape as leave(); None for a node in no managed domain."""
    try:
        if domain_of(_cid(mgr), node) is None:
            return None
        return _inline('maint-packages', mgr, {'node': node}, who)
    except Exception as e:
        log.error(f"[OCFS2] package update of {node} broke off: {type(e).__name__}: {e}", exc_info=True)
        return {'state': 'failed', 'message': f'The package update broke off ({type(e).__name__})', 'users': [],
                'job_id': None}


def start_rejoin(mgr, node, who='system', ip=None, then_exit=False):
    """The rejoin job of `node`, started; with then_exit it takes the node out of maintenance
    once it is through. Only the claim is taken here: the plan, which reads the node, is made
    in the job under it, so the caller (an exit that answers 202) waits for no node. A plan
    that refuses ends the job failed with its reasons. Returns the job view; raises
    ocfs2_jobs.Refused (writes off, the claim held)."""
    cid = _cid(mgr)
    params = {'node': node, 'then_exit': True} if then_exit else {'node': node}
    refused = ocfs2_jobs.write_refusal()
    if refused:
        raise refused
    d = domain_of(cid, node)
    run = ocfs2_jobs.Run(cid, 'maint-rejoin', domain=d['name'] if d else '', user=who, ip=ip)
    run.start()
    ocfs2_jobs.launch(run, _planned_rejoin, mgr, params)
    return ocfs2_jobs.view(run.row())


def _planned_rejoin(run, mgr, params):
    """The rejoin on the job's thread: its plan under the claim, then run_rejoin."""
    run.log('plan', 'running', 'Reading the node under the claim')
    try:
        plan = FL.make_plan('maint-rejoin', run.cluster_id, mgr, params, job_id=run.id)
    except Exception as e:
        why = getattr(e, 'message', None) or f'The plan could not be made ({type(e).__name__})'
        run.log('plan', 'failed', why)
        run.finish('failed', why)
        return
    if not plan.ok:
        why = '; '.join(i['message'] for i in plan.refusals[:3])
        run.log('plan', 'failed', why)
        run.finish('failed', nodejobs.short(why, ocfs2_state.MESSAGE_MAX))
        return
    run.digest = plan.digest()
    run.log('plan', 'ok', f'The plan holds ({len(plan.steps)} steps)')
    run_rejoin(run, plan)


def _wait_job(cluster_id, job_id, deadline):
    end = _mono() + deadline
    while True:
        row = ocfs2_state.get_job(job_id, cluster_id)
        if row is not None and row.get('state') != 'running':
            return row
        if _mono() >= end:
            return row
        _sleep(REJOIN_POLL)


def _mounted_check(mgr, d, node):
    """(ok, why) of the look that replaces the rejoin while OCFS2 changes are off."""
    probe = FL._probe(mgr, [node], _online(mgr), full=False).get(node) or {}
    if not probe.get('readable') or (probe.get('mounts') or {}).get('state') != 'ok':
        return False, f"{node} could not be read: {probe.get('error') or 'its mounts are not known'}"
    bad = []
    for ds in d['datastores']:
        off = ocfs2_eval.offline_of(ds, {node: probe})
        m = _mounted_here(ds, probe)
        if off and off['held']:
            continue
        if m is None or m['options']['read_only'] or m['check'] != 'ok':
            bad.append(ds['storeid'])
    if bad:
        return False, (f"{', '.join(bad)} {'is' if len(bad) == 1 else 'are'} not mounted read-write on {node}, and OCFS2 "
                       f"changes are switched off: start pegaprox-ocfs2-retry.service on the node or switch OCFS2 on")
    return True, ''


def exit_gate(mgr, node, who='system', mode='async', ip=None):
    """What has to happen on the OCFS2 side before `node` leaves maintenance: None when the
    exit may go on now, else the text that holds it (an async exit: 'rejoin job <id>', the job
    exits on its own once it is through)."""
    if mode == 'checked':
        return None
    cid = _cid(mgr)
    try:
        d = domain_of(cid, node)
    except Exception as e:
        return f'The OCFS2 domains could not be read ({type(e).__name__}); {node} stays in maintenance'
    if d is None:
        return None
    if not ocfs2_state.datastores_enabled():
        ok, why = _mounted_check(mgr, d, node)
        return None if ok else why
    # a second exit while the rejoin of the first still runs goes with that one, it does not
    # bounce off the claim and lose track of it
    job = _rejoin_running(mgr, cid, node)
    if job is None:
        try:
            job = start_rejoin(mgr, node, who, ip, then_exit=mode == 'async')['id']
        except ocfs2_jobs.Refused as e:
            return f'The OCFS2 rejoin of {node} did not start: {e.message}'
        except Exception as e:
            log.error(f"[OCFS2] rejoin of {node} did not start: {type(e).__name__}: {e}", exc_info=True)
            return f'The OCFS2 rejoin of {node} did not start ({type(e).__name__})'
    # an async exit leaves the exit to the job, the one it started or the one a sync exit did,
    # for the maintenance in place now (MK Dec 2026): one that began meanwhile is not its to end
    _note_rejoin(cid, node, job, then_exit=mode == 'async', task=_maintenance_of(mgr, node))
    if mode == 'async':
        return f"rejoin job {job}"
    row = _wait_job(cid, job, REJOIN_DEADLINE) or {}
    if row.get('state') == 'done':
        return None
    if row.get('state') == 'running':
        return f"The OCFS2 rejoin of {node} (job {job}) still runs after {REJOIN_DEADLINE} s"
    return f"The OCFS2 rejoin of {node} ended {row.get('state') or 'unknown'}: {row.get('error') or 'see job ' + job}"


def _rejoin_running(mgr, cid, node):
    """The id of the rejoin job an earlier exit of `node` started, while it still runs."""
    job = rejoin_job_of(mgr, node)
    if job is None:
        return None
    try:
        row = ocfs2_state.get_job(job, cid)
    except Exception as e:
        log.warning(f"[OCFS2] job {job} of {cid} unreadable: {e}")
        return None
    return job if row is not None and row.get('state') == 'running' else None


def exit_kwargs(mgr, mode):
    """{'ocfs2': mode} for a manager whose exit_maintenance_mode names the OCFS2 mode (the
    Proxmox VE one), {} for any other (XCP-ng has no domain to rejoin). A bare **kwargs does
    not count: such a stand-in would get a keyword it never heard of."""
    import inspect
    try:
        params = inspect.signature(mgr.exit_maintenance_mode).parameters
    except (AttributeError, TypeError, ValueError):
        return {}
    p = params.get('ocfs2')
    takes = p is not None and p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)
    return {'ocfs2': mode} if takes else {}


# MK Dec 2026 - {(cluster, node): job id} of the rejoin an exit started, kept apart from the text
# the manager shows for the exit (a sync exit that timed out names the job only in words), and
# {job id: the MaintenanceTask} of the jobs an async exit asked to take the node out of
# maintenance once they are through: that maintenance, not one that began while the job ran
_rejoins = {}
_exit_after = {}
_rejoins_lock = threading.Lock()


def _maintenance_of(mgr, node):
    """The MaintenanceTask of `node` in place on `mgr` now, None for none."""
    held = getattr(mgr, 'nodes_in_maintenance', None)
    return held.get(node) if isinstance(held, dict) else None


def _note_rejoin(cid, node, job, then_exit=False, task=None):
    with _rejoins_lock:
        _rejoins[(cid, node)] = job
        if then_exit:
            # a second exit of the same maintenance keeps the task the first one named
            _exit_after[job] = _exit_after.get(job) or task


def _exits_after(job):
    """Whether an async exit asked the rejoin `job` to take its node out of maintenance."""
    with _rejoins_lock:
        return job in _exit_after


def _exit_task(job):
    """The MaintenanceTask the async exit that asked `job` to take its node out was for."""
    with _rejoins_lock:
        return _exit_after.get(job)


def rejoin_job_of(mgr, node):
    """The id of the rejoin job an exit of `node` started, None for none: the one its held exit
    names, else one an exit started that still runs."""
    held = (getattr(mgr, '_maint_exit_held', None) or {}).get(node)
    m = _JOB_RX.match(held) if isinstance(held, str) else None
    if m:
        return m.group(1)
    cid = _cid(mgr)
    with _rejoins_lock:
        job = _rejoins.get((cid, node))
    if job is None:
        return None
    try:
        row = ocfs2_state.get_job(job, cid)
    except Exception as e:
        log.warning(f"[OCFS2] job {job} of {cid} unreadable: {e}")
        return None
    if row is not None and row.get('state') == 'running':
        return job
    # over: the exit that comes next starts a rejoin of its own
    with _rejoins_lock:
        if _rejoins.get((cid, node)) == job:
            _rejoins.pop((cid, node), None)
            _exit_after.pop(job, None)
    return None


# ---------------------------------------------------------------------------
# the reboot gate and the rolling update
# ---------------------------------------------------------------------------

def _running_kernel(probe):
    boot = (probe or {}).get('boot') or {}
    if boot.get('state') == 'ok' and boot.get('running'):
        return boot['running']
    host = (probe or {}).get('host') or {}
    return host.get('kernel') if host.get('state') == 'ok' else None


def _odirect(mgr, d, probes, nodes):
    """{node: whether a live O_DIRECT probe passes on the first datastore mounted there}, the
    nodes logged in to and probed side by side. No mount, no login or no answer is False."""
    first = {n: next((ds['storeid'] for ds in sorted(d['datastores'], key=lambda s: s['storeid'])
                      if _mounted_here(ds, probes.get(n) or {})), None) for n in nodes}
    out = {n: False for n in nodes}
    todo = sorted(n for n, sid in first.items() if sid)
    if not todo:
        return out
    shells, _errors = nodejobs.open_shells(mgr, todo, opener=FL._opener)
    try:
        for sid in sorted({first[n] for n in todo}):
            got = FL._on(shells, [n for n in todo if first[n] == sid], ocfs2_steps.probe(sid, io_uring=False))
            for n, r in got.items():
                out[n] = bool(r.get('ok')) and r.get('odirect') == 'ok'
    finally:
        nodejobs.close_all(shells)
    return out


def _region_luns(d, node, probe):
    """Why a region LUN keeps `node` from coming back after a reboot, None when every one has
    a map with two active paths. During a region change only the regions its cluster.conf
    names count: a dropped dead one would hold reboots for nothing."""
    mp = (probe or {}).get('multipath') or {}
    if mp.get('state') != 'ok':
        return f'The multipath maps of {node} could not be read.'
    cc = (probe or {}).get('cluster_conf') or {}
    named = None
    if cc.get('state') == 'ok' and cc.get('parsed'):
        named = {r for c in cc['parsed'].get('clusters', []) if c.get('name') == d['name']
                 for r in c.get('regions') or ()} or None
    devs = {x['wwid']: x for x in mp.get('devices') or ()}
    bad = []
    for r in d.get('regions') or []:
        if named is not None and r['uuid'] not in named:
            continue
        x = devs.get(r['wwid'])
        if x is None or (x.get('active_paths') or 0) < 2:
            bad.append(f"{r['wwid']} ({'no map' if x is None else str(x.get('active_paths') or 0) + ' active path(s)'})")
    if bad:
        return (f"{node} would boot without a heartbeat region LUN it needs, {', '.join(bad)}: o2cb would not come up "
                f"and the node would stay out. Bring the paths back first.")
    return None


def _unsound(d, probes):
    """The first item of domain_blockers() the domain shows, as (code, message), or None."""
    res = ocfs2_eval.health(FL._domain_target(d), probes)
    block = FL.domain_blockers()
    for it in res['items']:
        if it['code'] in block and it['severity'] in ('critical', 'warning'):
            return it['code'], it['message']
    return None


def _users_of(mgr, node, sids):
    """{storeid: [user]} of the mounts on `node` that processes hold, None when that could
    not be read."""
    shells, _errors = nodejobs.open_shells(mgr, [node], opener=FL._opener)
    out = {}
    try:
        if node not in shells:
            return None
        for sid in sids:
            r = FL._on(shells, [node], ocfs2_steps.users(sid))[node]
            if not r.get('ok'):
                return None
            if r.get('in_use'):
                out[sid] = r.get('users') or []
    finally:
        nodejobs.close_all(shells)
    return out


def _busy(node, users):
    names = ', '.join(f"{u.get('command')} ({u.get('pid')})" for us in users.values() for u in us[:5])
    return _verdict('ocfs2_busy', node,
                    f"Processes on {node} hold {', '.join(sorted(users))}" + (f': {names}' if names else '')
                    + '. A reboot now makes the other nodes wait for its eviction; stop them, or accept that.',
                    users=sorted(users))


def reboot_refusal(mgr, node, accepted=()):
    """Why `node` may not reboot or shut down now, as a verdict dict (see maintenance_refusal,
    plus 'kernel'); None when it may or is in no managed domain. A mount still there is left
    on the way (with OCFS2 changes on); a busy one holds as ocfs2_busy unless accepted."""
    from pegaprox.core import ocfs2_kernels
    cid = _cid(mgr)
    try:
        d = domain_of(cid, node)
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cid} unreadable for the reboot of {node}: {e}")
        return _verdict('ocfs2_unreadable', node, 'The OCFS2 domains of this cluster could not be read.')
    if d is None:
        return None
    states, probes = members(mgr, d)
    v = _domain_verdict(mgr, d, node, states, probes, accepted)
    if v:
        return v
    if d.get('pending'):
        pend = d['pending']
        return _verdict('ocfs2_domain_unsound', node,
                        f"{ocfs2_eval.PENDING_WHAT.get(pend.get('kind'), 'A change of the domain').format(node=pend.get('node'))}"
                        f" (job {pend.get('job_id')}) is not finished: no node of the domain reboots before it is.")
    bad = _unsound(d, probes)
    if bad:
        return _verdict('ocfs2_domain_unsound', node, f'{bad[1]} No node of the domain reboots while it shows this.',
                        item=bad[0])
    me = probes.get(node) or {}
    why = _region_luns(d, node, me)
    if why:
        return _verdict('ocfs2_region_lun_missing', node, why)
    boot = me.get('boot') or {}
    nb = ocfs2_kernels.next_boot(boot)
    want = {nb['kernel']} if nb['kernel'] else set(nb['candidates'])
    running = {n: _running_kernel(probes.get(n)) for n in states if n != node}
    # the nodes that already run what this one boots next are its canaries
    canaries = _odirect(mgr, d, probes, sorted(n for n, k in running.items() if k in want and states[n] == 'healthy'))
    others = {n: (states[n], k, canaries.get(n)) for n, k in running.items()}
    try:
        # the admin's list and what the kernel checks rated on this cluster
        admin = ocfs2_state.kernel_entries(cid)
    except Exception as e:
        log.warning(f"[OCFS2] the tested kernels could not be read: {e}")
        admin = ()
    kv = ocfs2_kernels.kernel_verdict(boot, node, others, admin, cid)
    if not kv['ok']:
        return _verdict(kv['code'], node, kv['message'], kernel=kv['kernel'])
    if kv.get('series_change'):
        log.info(f"[OCFS2] {node} boots {kv['kernel']}, a series no other node of {d['name']} runs")
    mounted = [ds['storeid'] for ds in d['datastores'] if _mounted_here(ds, me)]
    if not mounted:
        return None
    if ocfs2_state.datastores_enabled():
        got = leave(mgr, node)
        task = (getattr(mgr, 'nodes_in_maintenance', None) or {}).get(node)
        if task is not None and got is not None:
            task.ocfs2 = got
        if got and got['state'] == 'left':
            return None
        if got and got['state'] == 'busy' and 'ocfs2_busy' not in accepted:
            return _busy(node, {s: got.get('users') or [] for s in mounted})
    if 'ocfs2_busy' in accepted:
        return None
    users = _users_of(mgr, node, mounted)
    if users is None:
        return _verdict('ocfs2_unreadable', node, f'Whether processes on {node} hold its OCFS2 mounts cannot be told.')
    return _busy(node, users) if users else None


def _held_exits(mgr, d, node):
    held = getattr(mgr, '_maint_exit_held', None) or {}
    members_ = {n['node'] for n in d['nodes']}
    # only a node still in maintenance: one that left it some other way holds nothing, and the
    # member look below still refuses a member that is really out of the domain
    inm = _in_maintenance(mgr)
    return sorted((n, why) for n, why in held.items() if n != node and n in members_ and n in inm)


def _rolling_look(mgr, node, phase, accepted, include_reboot, try_leave=True):
    cid = _cid(mgr)
    try:
        d = domain_of(cid, node)
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cid} unreadable for the rolling update: {type(e).__name__}: {e}")
        return _verdict('ocfs2_unreadable', node, f'The OCFS2 domains of this cluster could not be read '
                                                  f'({type(e).__name__}).')
    if d is None:
        return {'ok': True, 'skipped': True}
    stuck = _held_exits(mgr, d, node)
    if stuck:
        n, why = stuck[0]
        return _verdict('ocfs2_rejoin_failed', node, f'{n} has not come back into the OCFS2 domain yet: {why}.')
    states, probes = members(mgr, d)
    v = _domain_verdict(mgr, d, node, states, probes, accepted)
    if v:
        return v
    if phase == 'updating' and include_reboot and ocfs2_state.datastores_enabled():
        task = (getattr(mgr, 'nodes_in_maintenance', None) or {}).get(node)
        state = ((getattr(task, 'ocfs2', None) or {}).get('state')) if task is not None else None
        if state != 'left' and states.get(node) != 'left':
            if try_leave:
                got = leave(mgr, node)
                if task is not None and got is not None:
                    task.ocfs2 = got
                if got and got['state'] == 'busy' and 'ocfs2_busy' not in accepted:
                    return _busy(node, {'its datastores': got.get('users') or []})
            elif state == 'busy' and 'ocfs2_busy' not in accepted:
                # MK Dec 2026 - a look after a busy leave tries no second leave, but the pause
                # stays until the mounts are no longer held or the admin accepts it
                mounted = [ds['storeid'] for ds in d['datastores'] if _mounted_here(ds, probes.get(node) or {})]
                users = _users_of(mgr, node, mounted) if mounted else {}
                if users is None:
                    return _verdict('ocfs2_unreadable', node,
                                    f'Whether processes on {node} still hold its OCFS2 mounts cannot be told.')
                if users:
                    return _busy(node, users)
    return {'ok': True}


def rolling_gate(mgr, node, phase, *, sleep, stop, accepted=(), include_reboot=False):
    """The OCFS2 verdict a rolling update waits on before `node` goes into maintenance
    (phase 'maintenance') or gets its update ('updating'): looked at again every LOOK_EVERY
    seconds for SETTLE seconds while it says no, a node that just rebooted mounts late.
    {'ok': True[, 'skipped': True]} or a verdict dict with ok False."""
    waited = 0
    while True:
        # a busy leave is tried once per gate: each try unmounts and mounts back
        v = _rolling_look(mgr, node, phase, accepted, include_reboot, try_leave=waited == 0)
        if v.get('ok') or waited >= SETTLE or stop():
            return v
        sleep(LOOK_EVERY)
        waited += LOOK_EVERY


def typed_text(value):
    """The node name an admin typed: text, or a list of one text as the other OCFS2
    confirmations send it. None when nothing was sent, False for anything else."""
    if value is None:
        return None
    if isinstance(value, list) and len(value) == 1:
        value = value[0]
    return value if isinstance(value, str) else False


def rolling_hold(verdict, phase):
    """(details, log line) of a rolling pause for the OCFS2 domain."""
    node, code = verdict.get('node') or '', verdict.get('code') or 'ocfs2'
    details = {'node': node, 'code': code, 'phase': phase, 'message': verdict.get('message') or '',
               'acceptable': code in ACCEPTABLE, 'typed': node if code in TYPED else None}
    line = f"⏸ PAUSED - the OCFS2 domain holds {node} ({code}): {verdict.get('message') or ''}"
    if code in ACCEPTABLE:
        line += ' Continue looks again; accepting the risk takes the node down all the same.'
    else:
        line += ' Continue looks again once it is solved.'
    return details, line


# ---------------------------------------------------------------------------
# plans and jobs
# ---------------------------------------------------------------------------

def _plan_node(p, alone=False):
    """(domain, online, storages, nodes, node, probes) of a plan on one member, or None.
    alone: the plan reads only that node (the rejoin needs nothing of the others)."""
    got = FL._plan_on_domain(p, False)
    if got is None:
        return None
    d, online, storages, _cnodes, nodes = got
    node = p.params['node']
    if node not in nodes:
        p.add(_item('not_a_member', 'refusal', f"{node} is no node of the OCFS2 domain {d['name']}.", node))
        return None
    if not online.get(node):
        p.add(_item('node_unreadable', 'refusal', f'{node} is not online in Proxmox VE.', node))
        return None
    probes = FL._probe(p.ctx['mgr'], [node] if alone else nodes, online, full=False)
    if not probes[node].get('readable'):
        p.add(_item('node_unreadable', 'refusal', f"{node} could not be read: {probes[node].get('error')}.", node))
        return None
    p.ctx.update(domain=d, node=node, nodes=[node])
    return d, online, storages, nodes, node, probes


def plan_leave(p, reaches):
    got = _plan_node(p)
    if got is None:
        return
    d, _online_, storages, nodes, node, probes = got
    mgr, reads = p.ctx['mgr'], p.ctx['reads']
    FL.scripts_refusals(p, probes, [node], 'leaving the domain for maintenance')
    readable = {n: pr for n, pr in probes.items() if pr.get('readable')}
    p.add([dict(i, severity='refusal') for i in ocfs2_eval.node_busy(d, readable, node)])
    states = {n: member_state(d, probes.get(n)) for n in nodes}
    away = sorted(n for n in nodes if n != node and (states[n] == 'left' or n in _in_maintenance(mgr) - {node}))
    if away:
        p.add(_item('ocfs2_second_node', 'refusal', f"{', '.join(away)} of the domain is out already.", node))
    ha_res = reads.list('/cluster/ha/resources')
    if ha_res is None:
        p.add(_item('refs_unreadable', 'refusal', 'The HA resources could not be read.'))
    elif ha_res:
        from pegaprox.background import ocfs2_health
        st, ms = ocfs2_health.pve_read(mgr, '/cluster/ha/status/manager_status')
        ns = (((ms or {}).get('manager_status') or {}).get('node_status') or {}) if st == 200 else None
        if ns is None:
            p.add(_item('refs_unreadable', 'refusal', 'The HA manager status could not be read.'))
        elif ns.get(node) != 'maintenance':
            p.add(_item('ha_not_in_maintenance', 'refusal',
                        f'Proxmox VE HA does not hold {node} in maintenance ({ns.get(node) or "not listed"}): it could '
                        f'start HA guests on it while its datastores are gone.', node))
    mps = [ocfs2_files.mountpoint(ds['storeid']) for ds in d['datastores']]
    sids = set(ocfs2_eval.storages_on_mounts(storages, mps)) | {ds['storeid'] for ds in d['datastores']}
    guests = reads.list('/cluster/resources?type=vm')
    if guests is None:
        p.add(_item('refs_unreadable', 'refusal', 'The guests of the cluster could not be listed.'))
    else:
        here = [g for g in guests if g.get('node') == node and g.get('status') == 'running']
        hits, unread = FL._guest_refs(mgr, here, sids) if here else ({}, [])
        if hits:
            p.add(_item('guests_still_here', 'refusal',
                        f"Guests with a disk on the domain's datastores still run on {node}: "
                        f"{', '.join(map(str, sorted(hits)))}.", node))
        if unread:
            p.add(_item('refs_unreadable', 'refusal',
                        f"The configs of guests on {node} could not be read: {', '.join(map(str, unread[:5]))}."))
    me = probes[node]
    mounted = [ds['storeid'] for ds in sorted(d['datastores'], key=lambda s: s['storeid']) if _mounted_here(ds, me)]
    p.ctx.update(mounted=mounted)
    p.facts.update(node=node, mounted=mounted)
    p.basis.update(mounted=mounted, states=states)
    p.step('hold', f'Write the maintenance marker on {node}: its node scripts mount and start nothing while it is there')
    for sid in mounted:
        p.step('unmount', f'Unmount {sid} on {node} through its unit; it stays enabled for the next boot')
    p.step('verify', f'Nothing of the domain is mounted on {node} any more; o2cb keeps running')


def run_leave(run, plan):
    mgr = plan.ctx['mgr']
    d, node, mounted = plan.ctx['domain'], plan.ctx['node'], plan.ctx['mounted']
    what = f"{node} of OCFS2 domain {d['name']}"
    trail = FL._Trail(run)
    shells, step = {}, 'login'
    done = []
    run.outcome = {'state': 'failed', 'message': '', 'users': []}

    def remount():
        # MK Dec 2026 - each one is tried, whatever the one before did; the failures together
        bad = []
        for sid in done:
            try:
                FL._undo_mount(shells, [node], sid)()
            except nodejobs.StepFailed as e:
                bad.append(e.message)
        if bad:
            raise nodejobs.StepFailed('rollback', '; '.join(bad))

    try:
        shells = FL._open(run, mgr, [node])
        # the remount has to come after the marker is gone again: the mount unit refuses while it is there
        trail.add('datastores mounted again', remount)
        step = 'hold'
        run.check(step)
        # MK Dec 2026 - before the command: the node writes the marker before it answers, and an
        # answer that got lost would leave it there with nothing to take it away
        trail.add('maintenance marker removed', FL._undo_units(shells, [node], ['leave-release'], 'marker'))
        res = FL._on(shells, [node], ocfs2_steps.units(['leave-hold']))
        FL._require(run, step, res, 'Maintenance marker written')
        step = 'unmount'
        for sid in mounted:
            run.check(step)
            r = FL._on(shells, [node], ocfs2_steps.unmount(sid))[node]
            if not r.get('ok'):
                if r.get('busy'):
                    run.outcome = {'state': 'busy', 'users': r.get('users') or [],
                                   'message': f"{sid} is busy on {node}: {r.get('error')}"}
                raise nodejobs.StepFailed(step, r.get('error') or f'{sid} did not unmount')
            if not r.get('already'):
                done.append(sid)
            run.log(step, 'ok', f'{sid} unmounted on {node}')
        step = 'verify'
        r = FL._on(shells, [node], ocfs2_steps.verify(d['name']))[node]
        if not r.get('ok') or r.get('mounts') != 0:
            raise nodejobs.StepFailed(step, f"{node} still has {r.get('mounts')} OCFS2 mount(s)" if r.get('ok')
                                      else f"{node} could not be read: {r.get('error')}")
        run.log(step, 'ok', f'Nothing of the domain is mounted on {node}; o2cb runs on')
        run.outcome = {'state': 'left', 'users': [], 'message': f"{node} left the domain: {', '.join(mounted) or 'nothing'} "
                                                                 f"unmounted"}
        FL._audit(run, 'ocfs2.node.leave', f"{what}: left for maintenance, unmounted {', '.join(mounted) or 'nothing'}")
        run.finish('done')
    except nodejobs.StepFailed as e:
        if run.outcome['state'] != 'busy':
            run.outcome = {'state': 'failed', 'users': [], 'message': e.message}
        FL._end(run, trail, e.step, e.message, 'ocfs2.node.leave', what)
    except Exception as e:
        log.error(f"[OCFS2] leave {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        run.outcome = {'state': 'failed', 'users': [], 'message': f'{type(e).__name__} - see the PegaProx log'}
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.node.leave', what)
    finally:
        nodejobs.close_all(shells)


def plan_rejoin(p, reaches):
    got = _plan_node(p, alone=True)
    if got is None:
        return
    d, _online_, _storages, _nodes, node, probes = got
    me = probes[node]
    todo, held = [], []
    for ds in sorted(d['datastores'], key=lambda s: s['storeid']):
        off = ocfs2_eval.offline_of(ds, {node: me})
        if off and (off['held'] or off['running']):
            held.append(ds['storeid'])
            continue
        todo.append(ds['storeid'])
    if held:
        p.add(_item('datastore_offline', 'info', f"{', '.join(held)} {'is' if len(held) == 1 else 'are'} held offline "
                                                 f"on purpose and stay unmounted.", node))
    kernel = _running_kernel(me)
    # o2cb taken offline by hand (o2cb.init offline, as the runbook of a node back inside the
    # dead time does) leaves its unit active: a start does nothing, so it is stopped first
    offline = _o2cb_offline_by_hand(d, me)
    p.ctx.update(datastores=todo, kernel=kernel, then_exit=bool(p.params.get('then_exit')), o2cb_offline=offline)
    p.facts.update(node=node, datastores=todo, then_exit=bool(p.params.get('then_exit')),
                   marker=bool((me.get('units') or {}).get('hold_marker')), o2cb_offline=offline)
    p.basis.update(datastores=todo, o2cb_offline=offline)
    p.step('release', f'Remove the maintenance marker on {node}')
    if offline:
        p.step('start', f"o2cb.service is active on {node} but not online in {d['name']}: stop the unit, then run "
                        f"the SAN unit and start o2cb")
    else:
        p.step('start', 'Run the SAN unit where o2cb is stopped, then start o2cb where it does not run')
    p.step('verify', "Check cluster.conf and configfs against the domain's")
    if todo:
        p.step('mount', f"Mount {', '.join(todo)} on {node}")
        p.step('probe', 'O_DIRECT probe on each of them')
    if p.params.get('then_exit'):
        p.step('exit', f'Take {node} out of maintenance, Proxmox VE HA maintenance last')


def _o2cb_offline_by_hand(d, probe):
    """Whether o2cb.service is active on the node of `probe` while the domain is not online in
    its configfs."""
    cf, units = probe.get('configfs') or {}, probe.get('units') or {}
    if cf.get('state') != 'ok' or units.get('state') != 'ok':
        return False
    active = ((units.get('units') or {}).get('o2cb.service') or {}).get('active') == 'active'
    return active and d['name'] not in (cf.get('clusters') or {})


def rejoin_steps(run, shells, d, node, datastores, stopped=False, trail=None, offline=False):
    """`node` back into its domain on a login of the job: the marker off, the SAN unit and o2cb
    started, held against the domain's files, each of `datastores` mounted and probed. stopped:
    o2cb was stopped, so its drop-in is made sure of first. offline: o2cb.service is active but
    the domain is not online (o2cb.init offline by hand), so the unit is stopped first. trail:
    puts the marker back when the node does not run the domain before its first mount. Raises
    StepFailed."""
    step = 'release'
    run.check(step)
    if trail is not None:
        # before the command, for the same reason as the leave's hold: the marker may be gone
        # with the answer lost
        trail.add('maintenance marker back', lambda: FL._require(run, 'rollback', FL._on(
            shells, [node], ocfs2_steps.units(['leave-hold'])), 'Maintenance marker back'))
    FL._require(run, step, FL._on(shells, [node], ocfs2_steps.units(['leave-release'])), 'Maintenance marker removed')
    step = 'start'
    run.check(step)
    # san-start stops an o2cb taken offline by hand first (offline: the plan saw one), and runs
    # the SAN unit again where an earlier run left it active: domain.conf may be newer
    FL._require_san(run, step, FL._on(shells, [node], ocfs2_steps.units(
        (['o2cb-dropin-restore'] if stopped else []) + ['san-start', 'o2cb-start'])),
        'SAN unit and o2cb running' + (' (o2cb stopped first: it was active with the domain not online)'
                                       if offline else ''))
    step = 'verify'
    gen, _o2, cfs = FL._expected(d)
    r = FL._on(shells, [node], ocfs2_steps.verify(d['name']))[node]
    if not r.get('ok') or r['cluster_conf'] != gen or r['configfs'] != cfs:
        raise nodejobs.StepFailed(step, f"{node} does not run the domain as PegaProx has it"
                                  + ('' if r.get('ok') else f": {r.get('error')}"))
    run.log(step, 'ok', f'{node} runs cluster.conf and configfs of the domain')
    if trail is not None:
        # from the first mount on the node is back in: the marker stays off
        trail.undo.clear()
        trail.settled = f'{node} runs the domain without its maintenance marker'
    for sid in datastores:
        step = 'mount'
        run.check(step)
        FL._require(run, step, FL._on(shells, [node], ocfs2_steps.mount(sid)), f'{sid} mounted')
        step = 'probe'
        FL._probe_step(run, shells, [node], sid, False)


def run_rejoin(run, plan):
    mgr = plan.ctx['mgr']
    d, node = plan.ctx['domain'], plan.ctx['node']
    what = f"{node} of OCFS2 domain {d['name']}"
    shells, step = {}, 'login'
    trail = FL._Trail(run)
    # MK Dec 2026 - the maintenance this rejoin ends with then_exit: the one an async exit named,
    # else the one in place as the job starts. Another that began while it ran stays
    begun_in = _maintenance_of(mgr, node)
    try:
        shells = FL._open(run, mgr, [node])
        step = 'release'
        rejoin_steps(run, shells, d, node, plan.ctx['datastores'], trail=trail,
                     offline=bool(plan.ctx.get('o2cb_offline')))
        run.log('kernel', 'ok', f"{node} runs {plan.ctx.get('kernel') or 'a kernel the probe did not name'}")
        FL._audit(run, 'ocfs2.node.rejoin', f"{what}: back in the domain, {', '.join(plan.ctx['datastores']) or 'nothing'} "
                                            f"mounted")
        if plan.ctx.get('then_exit') or _exits_after(run.id):
            step = 'exit'
            ok = False
            try:
                task = _exit_task(run.id) or begun_in
                ok = mgr.exit_maintenance_mode(node, who=run.user or 'system', ocfs2='checked',
                                               **({'task': task} if task is not None else {}))
            except Exception as e:
                log.error(f"[OCFS2] exit of {node} after its rejoin: {type(e).__name__}: {e}", exc_info=True)
            if not ok:
                run.log(step, 'failed', f'{node} is back in the domain, but it did not leave maintenance; leave it '
                                        f'by hand')
                run.finish('partial', f'{node} rejoined the domain but is still in maintenance')
                return
            try:
                from pegaprox.utils.audit import log_audit
                log_audit(run.user or 'system', 'node.maintenance_exited',
                          f'Node {node} exited maintenance mode after its OCFS2 rejoin', ip_address=run.ip,
                          cluster=FL._label(mgr, run.cluster_id), cluster_id=run.cluster_id)
            except Exception as e:
                log.warning(f"[OCFS2] audit of the exit of {node} not written: {e}")
            run.log(step, 'ok', f'{node} left maintenance')
        run.finish('done')
    except nodejobs.StepFailed as e:
        FL._end(run, trail, e.step, e.message, 'ocfs2.node.rejoin', what)
    except Exception as e:
        log.error(f"[OCFS2] rejoin {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.node.rejoin', what)
    finally:
        nodejobs.close_all(shells)


def plan_packages(p, reaches):
    got = _plan_node(p)
    if got is None:
        return
    d, _online_, _storages, _nodes, node, probes = got
    me = probes[node]
    if member_state(d, me) != 'left':
        p.add(_item('node_not_left', 'refusal', f'{node} has not left its domain: the held OCFS2 packages are updated '
                                                f'only while nothing of the domain is mounted there.', node))
        return
    held = sorted(d.get('held') or [])
    if not held:
        p.add(_item('packages_none_held', 'info', 'The domain holds no packages.'))
        return
    shells, errors = nodejobs.open_shells(p.ctx['mgr'], [node], opener=FL._opener)
    try:
        if node not in shells:
            p.add(_item('node_unreadable', 'refusal', errors.get(node) or f'{node} gave no login.', node))
            return
        sim = FL._on(shells, [node], ocfs2_steps.apt('simulate', held))[node]
    finally:
        nodejobs.close_all(shells)
    if not sim.get('ok'):
        p.add(_item('node_unreadable', 'refusal', f"apt on {node} did not tell: {sim.get('error')}.", node))
        return
    ups = [u for u in sim['upgrade'] if u['package'] in held]
    other = [u['package'] for u in sim['upgrade'] if u['package'] not in held] + [r['package'] for r in sim['remove']]
    if other:
        p.add(_item('packages_pull_others', 'refusal', f"Updating them would change other packages too: "
                                                       f"{', '.join(other[:8])}.", node))
    p.ctx.update(held=held, upgrades=ups)
    p.facts.update(node=node, upgrades=ups)
    p.basis.update(upgrades=[[u['package'], u['from'], u['to']] for u in ups])
    if not ups:
        p.add(_item('packages_current', 'info', f'{node} runs the newest held OCFS2 packages apt knows of.', node))
        return
    p.step('unhold', f"Release the hold on {', '.join(held)} on {node}")
    p.step('install', ', '.join(f"{u['package']} {u['from']} -> {u['to']}" for u in ups))
    p.step('hold', 'Hold them again')
    p.step('verify', '/etc/default/o2cb, the o2cb drop-in and the mask of ocfs2.service as PegaProx wrote them')


def run_packages(run, plan):
    mgr = plan.ctx['mgr']
    d, node, held = plan.ctx['domain'], plan.ctx['node'], plan.ctx.get('held') or []
    what = f"Held OCFS2 packages on {node} of domain {d['name']}"
    run.outcome = {'state': 'failed', 'message': '', 'users': []}
    if not plan.ctx.get('upgrades'):
        run.outcome = {'state': 'current', 'message': 'nothing newer to install', 'users': []}
        run.finish('done')
        return
    trail = FL._Trail(run)
    shells, step = {}, 'login'
    try:
        shells = FL._open(run, mgr, [node])
        step = 'unhold'
        run.check(step)
        FL._require(run, step, FL._on(shells, [node], ocfs2_steps.apt('unhold', held)), 'Hold released')
        trail.add('packages held again', lambda: FL._require(run, 'rollback', FL._on(
            shells, [node], ocfs2_steps.apt('hold', held)), 'held again'))
        step = 'install'
        run.check(step)
        FL._require(run, step, FL._on(shells, [node], ocfs2_steps.apt('install', held)), 'Installed')
        step = 'hold'
        FL._require(run, step, FL._on(shells, [node], ocfs2_steps.apt('hold', held)), 'Held again')
        trail.undo.clear()
        step = 'verify'
        _gen, o2sha, _cfs = FL._expected(d)
        r = FL._on(shells, [node], ocfs2_steps.verify(d['name']))[node]
        pr = ocfs2_probe.probe_nodes(mgr, [node], full=False, opener=FL._opener).get(node) or {}
        units = pr.get('units') or {}
        drift = []
        if not r.get('ok') or r.get('o2cb_defaults') != o2sha:
            drift.append('/etc/default/o2cb')
        if units.get('state') != 'ok' or not (units.get('dropins') or {}).get('o2cb'):
            drift.append('the o2cb drop-in')
        if units.get('state') != 'ok' or ((units.get('units') or {}).get('ocfs2.service') or {}).get('enabled') != 'masked':
            drift.append('the mask of ocfs2.service')
        if drift:
            raise nodejobs.StepFailed(step, f"After the update {', '.join(drift)} on {node} is not as PegaProx wrote it: "
                                            f"run Update node scripts before {node} rejoins")
        ups = ', '.join(f"{u['package']} {u['to']}" for u in plan.ctx['upgrades'])
        run.outcome = {'state': 'updated', 'message': ups, 'users': []}
        FL._audit(run, 'ocfs2.node.packages', f'{what}: {ups}')
        run.finish('done')
    except nodejobs.StepFailed as e:
        run.outcome = {'state': 'failed', 'users': [], 'message': e.message}
        FL._end(run, trail, e.step, e.message, 'ocfs2.node.packages', what)
    except Exception as e:
        log.error(f"[OCFS2] package update {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        run.outcome = {'state': 'failed', 'users': [], 'message': f'{type(e).__name__} - see the PegaProx log'}
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.node.packages', what)
    finally:
        nodejobs.close_all(shells)


PLANS = {'maint-leave': plan_leave, 'maint-rejoin': plan_rejoin, 'maint-packages': plan_packages}
RUNNERS = {'maint-leave': run_leave, 'maint-rejoin': run_rejoin, 'maint-packages': run_packages}
PARAMS = {op: _params for op in OPS}


# ---------------------------------------------------------------------------
# the status: nodes held out of their domain
# ---------------------------------------------------------------------------

TITLES = {'maint_marker_stale': 'Node held out of its OCFS2 domain outside maintenance'}
INFO_TITLES = {'maint_node_out': 'Node out of its OCFS2 domain for maintenance'}


def items(look):
    """maint_node_out for a node with the marker that PegaProx has in maintenance,
    maint_marker_stale for one it has not: its datastores stay down until a rejoin or a
    reboot."""
    out = []
    for n, p in sorted(look.readable.items()):
        units = p.get('units') or {}
        if units.get('state') != 'ok' or not units.get('hold_marker'):
            continue
        if n in look.maintenance_nodes:
            out.append(ocfs2_eval.item('maint_node_out', 'info', f'{n} is out of the domain for maintenance; its '
                                                                 f'datastores are unmounted.', node=n))
        else:
            out.append(ocfs2_eval.item('maint_marker_stale', 'warning',
                                       f'{n} holds the maintenance marker but is not in maintenance in PegaProx: its '
                                       f'node scripts mount nothing. Rejoin it, or reboot it.', node=n))
    return out, [], {}, {}


def public(view):
    return {}
