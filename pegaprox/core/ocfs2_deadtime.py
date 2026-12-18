# -*- coding: utf-8 -*-
"""The dead time of an OCFS2 domain: how long the other nodes wait for a silent one before
they evict it - MK Dec 2026

o2cb takes a node for dead after (threshold - 1) x 2 s without its heartbeat. Writes on the
other nodes that need something of the dead node wait that long, so a shorter dead time is a
shorter stall after a crash. Two modes (ocfs2_eval):

  standard  the path budget, never below o2cb's own 31 (60 s): an array that fails over its
            controllers can stall I/O longer than any timeout on the node says
  fast      the path budget, never below 11 (20 s). Allowed where the heartbeat regions sit
            so that losing any one array leaves more than half of them (that array can stall
            as long as it likes without fencing a node), or else where every node told the
            timeout of every path, and then only with the admin's typed acknowledgement

o2net puts the heartbeat timeout into its handshake and drops a peer whose timeout differs
(fs/ocfs2/cluster/tcp.c, o2net_check_handshake), and the kernel takes a new threshold only
while no region heartbeats (heartbeat.c, o2hb_dead_threshold_set). So the dead time is
chosen when the domain is created (ocfs2_flows), and the op here changes it later with the
domain down on every node: the job takes it down itself (ocfs2_window: every guest on its
datastores stopped first), rewrites /etc/default/o2cb and domain.conf on every node, reads
back what each node runs, keeps the row and brings the domain up with the new threshold
where it ran before. A node that came up meanwhile with the old files puts the old files
back everywhere; one that came up with the new ones is fine, and goes down again and comes
back with the old ones when the job fails after all.

  op        dead-time (Admin role, password, the typed acknowledgement where fast asks it)
  status    the domain's dead time against what its regions and paths allow now; an info
            when fast is possible and not used, a warning when fast runs without what
            allowed it: regions no longer spread on a domain whose fast dead time rested on
            them, or no measured paths either (ocfs2_eval._ITEM_MODULES)
"""

import logging

from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_files, ocfs2_flows as FL, ocfs2_state, ocfs2_steps
from pegaprox.core import ocfs2_window as W

log = logging.getLogger(__name__)

OPS = ('dead-time',)
NO_PASSWORD = ()
BLOCKERS = frozenset()

KERNEL_TEXT = ('o2net compares the heartbeat timeout in its handshake and drops a node whose timeout differs, and '
               'the kernel takes a new threshold only while no region heartbeats')


def placement(d, readable):
    """({array: regions}, region count) of a domain row or target: the regions in o2cb's
    order, each on the array the probes and the admin's names tell ('?' where neither does)."""
    from pegaprox.core import ocfs2_regions
    regions = sorted(d.get('regions') or (), key=lambda r: r.get('position') or 0)
    luns = {x['wwid']: x for x in d.get('luns') or ()}
    labels = {w: x['array_key'] for w, x in luns.items() if x.get('array_source') == 'admin' and x.get('array_key')}
    wwids = list(dict.fromkeys(list(luns) + [r['wwid'] for r in regions]))
    arrays = ocfs2_regions.lun_arrays(readable, wwids, labels)
    current = [r['wwid'] for r in regions]
    by = {w: {'array': (arrays.get(w) or {}).get('key', '')} for w in current}
    return ocfs2_regions.per_array(current, by), len(current)


def _wwids(d):
    return {r['wwid'] for r in d.get('regions') or ()} | {s['wwid'] for s in d.get('datastores') or () if s.get('wwid')}


# ---------------------------------------------------------------------------
# the op
# ---------------------------------------------------------------------------

def params_dead_time(args):
    mode = args.get('dead_time')
    if mode not in ocfs2_eval.DEAD_TIME_MODES:
        raise FL.ParamError(f"dead_time: {' or '.join(ocfs2_eval.DEAD_TIME_MODES)}")
    return {'dead_time': mode}


def _plan_dead_time(p, reaches):
    got = FL._plan_on_domain(p, True)
    if got is None:
        return
    d, online, storages, _cnodes, nodes = got
    mode = p.params['dead_time']
    probes = FL._probe(p.ctx['mgr'], nodes, online, full=False)
    readable = {n: pr for n, pr in probes.items() if (pr or {}).get('readable')}
    for n in nodes:
        pr = probes.get(n) or {}
        if n not in readable:
            # the window refuses it: every node gets the new threshold or none does
            continue
        cf, cc = pr.get('configfs') or {}, pr.get('cluster_conf') or {}
        if cf.get('state') != 'ok':
            p.add(FL._item('node_unreadable', 'refusal', f'Whether {n} runs the domain cannot be told.', n))
        if cc.get('state') != 'ok' or not cc.get('present') or cc.get('sha256') != d.get('generation'):
            p.add(FL._item('cluster_conf_differs', 'refusal',
                           f'cluster.conf on {n} is not the one of the domain: repair it before the dead time changes.',
                           n))
    p.add(FL._item('dead_time_domain_down', 'info',
                   f"The nodes compare their heartbeat timeout whenever they connect ({KERNEL_TEXT}): the dead time "
                   f"changes only with the domain down on every node, so this job takes it down and brings it back."))
    budget = ocfs2_eval.effective_budget(readable, _wwids(d)) if readable else \
        {'known': False, 'problems': ['no node could be read'], 'parts': [], 'worst': None}
    said = ocfs2_eval.budget_items(budget, preflight=True, chosen=True)
    counts, total = placement(d, readable)
    fast = ocfs2_eval.fast_dead_time(budget, counts=counts, total=total, nodes=nodes, probes=readable)
    threshold = budget.get('threshold') if budget.get('known') else None
    if mode == 'fast' and threshold is not None:
        if fast['allowed']:
            threshold = fast['threshold']
            said = [i for i in said if i['code'] != 'threshold_planned'] + [ocfs2_eval.fast_planned(budget, fast)]
        else:
            p.add(ocfs2_eval.fast_refusal(fast))
    p.add(said)
    if threshold is not None and threshold > ocfs2_state.THRESHOLD_MAX:
        threshold = None
    view = ocfs2_eval.dead_time_view(mode, threshold, budget, fast)
    # the same numbers on another footing (the measured paths the admin now vouches for) are a change too
    if threshold is not None and threshold == d['threshold'] and mode == (d.get('dead_time') or 'standard') \
            and ocfs2_eval.dead_time_basis(view) == (d.get('dead_time_basis') or ''):
        p.add(FL._item('dead_time_unchanged', 'refusal',
                       f"The domain has the {mode} dead time with threshold {threshold} already."))
    p.add(ocfs2_eval.ha_timing_items(threshold))
    p.ctx.update(probes=probes, nodes=nodes)
    p.facts.update(nodes=nodes, threshold_before=d['threshold'],
                   dead_time_s_before=ocfs2_eval.dead_time(d['threshold']),
                   mode_before=d.get('dead_time') or 'standard', threshold=threshold, dead_time=view)
    if mode == 'fast' and fast['allowed'] and fast['ack']:
        p.type_text = [ocfs2_eval.FAST_ACK.format(seconds=fast['seconds'])]
    after = f'threshold {threshold}' if threshold is not None else 'a threshold that cannot be worked out'
    w = W.plan(p, d, nodes, probes, storages, 'the change of the dead time')
    p.step('verify', 'Check on every node that o2cb runs the domain nowhere and nothing of it is mounted')
    p.step('files', f'Write /etc/default/o2cb and domain.conf with {after} on every node')
    p.step('check', 'Read every node back: the new files there, and a node that came up meanwhile running the new '
                    'threshold')
    p.step('database', f'Keep the {mode} dead time and {after} for the domain')
    if w is not None:
        W.steps_up(p, w)


def _files(d, fmt):
    return {ocfs2_files.O2CB_DEFAULTS: ocfs2_files.o2cb_defaults(d['name'], d['threshold']),
            **FL._domain_conf_files(d, d.get('targets') or [], fmt)}


def _runs_new(r, gen, cfs_new):
    return bool(r.get('ok') and r.get('online') and r.get('configfs') == cfs_new and r.get('cluster_conf') == gen)


def _undo_came(run, shells, d, came, fmt):
    """A node that came up meanwhile with the new threshold, taken back for a rollback: down
    again, the old files, up again. Left running, it would keep the new threshold while the
    others start with the old one, and o2net drops a node whose timeout differs."""
    def fn():
        bad = W.take_down(shells, d, came)
        res = FL._install(run, 'rollback', shells, [n for n in came if n not in bad], files=_files(d, fmt))
        bad.update({n: r.get('error') for n, r in res.items() if not r.get('ok')})
        res = W._start(shells, [n for n in came if n not in bad], d['name'])
        bad.update({n: r.get('error') for n, r in res.items() if not r.get('ok')})
        if bad:
            raise nodejobs.StepFailed('rollback', 'still on the new threshold: '
                                      + '; '.join(f'{n}: {w}' for n, w in sorted(bad.items())))
    return fn


def _check(res, gen, want, cfs_old, cfs_new):
    """{node: why} of the nodes that do not hold the new files, or that run the domain with
    anything but the new threshold. A node that came up meanwhile (a reboot drops the marker)
    and runs the new one is fine; one that runs the old one took it before the files changed."""
    bad = {}
    for n, r in res.items():
        if r.get('ok') and r.get('online'):
            if _runs_new(r, gen, cfs_new):
                # MK Dec 2026 - it runs the new one, but its next boot reads /etc/default/o2cb
                if r.get('o2cb_defaults') != want:
                    bad[n] = 'runs the new threshold, but /etc/default/o2cb is not the new one'
                continue
            bad[n] = ('came up meanwhile with the old threshold' if r.get('configfs') == cfs_old else
                      'runs the domain otherwise than PegaProx has it')
            continue
        why = W.down_why(r, gen) or (None if r['o2cb_defaults'] == want else '/etc/default/o2cb is not the new one')
        if why:
            bad[n] = why
    return bad


def run_dead_time(run, plan):
    mgr, d = plan.ctx['mgr'], plan.ctx['domain']
    nodes = [n['node'] for n in d['nodes']]
    mode, threshold = plan.params['dead_time'], plan.facts['threshold']
    new = dict(d, threshold=threshold)
    gen, _o2, cfs_old = FL._expected(d)
    cfs_new = FL._expected(new)[2]
    want = ocfs2_files.sha256(ocfs2_files.o2cb_defaults(d['name'], threshold))
    what = f"OCFS2 domain {d['name']}: {mode} dead time, threshold {d['threshold']} -> {threshold}"
    w = plan.ctx['window']
    trail = FL._Trail(run)
    shells, step = {}, 'login'
    try:
        shells = FL._open(run, mgr, nodes)
        step = 'down'
        stopped = W.down(run, trail, shells, d, w)
        step = 'verify'
        run.check(step)
        res = FL._on(shells, nodes, ocfs2_steps.verify(d['name']))
        bad = {n: why for n, why in ((n, W.down_why(r, gen)) for n, r in res.items()) if why}
        if bad:
            raise nodejobs.StepFailed(step, 'The dead time changes only while the domain runs on no node: '
                                      + '; '.join(f'{n}: {w}' for n, w in sorted(bad.items())))
        from pegaprox.background import ocfs2_health
        fmt = FL.conf_format([r.get('bundle') for r in res.values()], ocfs2_health.shipped())
        run.log(step, 'ok', f"The domain runs on none of {', '.join(sorted(res))}")

        step = 'files'
        run.check(step)
        # every node: one whose answer got lost may hold the new files, and o2net drops a node
        # whose threshold differs
        trail.add('/etc/default/o2cb and domain.conf back as they were',
                  FL._undo_install(run, shells, nodes, 'o2cb defaults', files=_files(d, fmt)))
        res = FL._install(run, step, shells, nodes, files=_files(new, fmt))
        FL._require(run, step, res, f'/etc/default/o2cb and domain.conf with threshold {threshold} written')

        step = 'check'
        run.check(step)
        res = FL._on(shells, nodes, ocfs2_steps.verify(d['name']))
        came = sorted(n for n, r in res.items() if _runs_new(r, gen, cfs_new))
        if came:
            # taken back first: down again before the old files go back
            trail.add(f"{', '.join(came)} down again and up with the old threshold",
                      _undo_came(run, shells, d, came, fmt))
        bad = _check(res, gen, want, cfs_old, cfs_new)
        if bad:
            raise nodejobs.StepFailed(step, '; '.join(f'{n}: {w}' for n, w in sorted(bad.items())))
        run.log(step, 'ok', 'Every node holds the new files' + (f"; {', '.join(came)} came up meanwhile with the "
                                                               f"new threshold" if came else ''))

        step = 'database'
        run.check(step)
        if not ocfs2_state.set_dead_time(d['name'], run.cluster_id, threshold=threshold, mode=mode,
                                         expect_threshold=d['threshold'],
                                         basis=ocfs2_eval.dead_time_basis(plan.facts['dead_time'])):
            # MK Dec 2026 - the row is gone (a teardown): nothing was kept, the trail decides
            # what is still safe to take back
            raise nodejobs.StepFailed(step, 'The domain is gone from the database; the dead time was not kept')
        run.log(step, 'ok', f'The domain keeps the {mode} dead time, {ocfs2_eval.dead_time(threshold)} s')
        # kept: from here the domain comes up with the new threshold, nothing is taken back
        trail.undo = []
        trail.settled = 'the dead time is changed; the domain may not be back on every node'
        step = 'up'
        left = W.up(run, shells, new, w, stopped)
        if left:
            FL._audit(run, 'ocfs2.domain.dead_time', f"{what}; not back yet: {nodejobs.short('; '.join(left), 300)}")
            run.finish('partial', nodejobs.short(f"The dead time is changed; not back yet: {'; '.join(left)}",
                                                 ocfs2_state.MESSAGE_MAX))
            return
        FL._audit(run, 'ocfs2.domain.dead_time', what)
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        FL._end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.domain.dead_time', what)
    except Exception as e:
        log.error(f"[OCFS2] dead time {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.domain.dead_time', what)
    finally:
        nodejobs.close_all(shells)


PLANS = {'dead-time': _plan_dead_time}
RUNNERS = {'dead-time': run_dead_time}
PARAMS = {'dead-time': params_dead_time}


# ---------------------------------------------------------------------------
# the status
# ---------------------------------------------------------------------------

TITLES = {
    'dead_time_fast_unbacked': 'the fast dead time runs without what allowed it',
}
INFO_TITLES = {
    'dead_time_fast_possible': 'a shorter dead time is possible',
}


def items(look):
    """(items, unknown, view, carry): the dead time of a managed domain against what its
    regions and paths allow now. The view is the status field dead_time."""
    dom = look.domain
    if not dom.get('managed'):
        return [], [], None, None
    mode = dom.get('dead_time') or ocfs2_eval.DEAD_TIME_DEFAULT
    threshold = dom.get('threshold')
    wwids = set(dom.get('hb_wwids') or ()) | {s['wwid'] for s in dom.get('datastores') or () if s.get('wwid')}
    budget = ocfs2_eval.effective_budget(look.readable, wwids or None) if look.readable else {'known': False}
    counts, total = placement(dom, look.readable)
    fast = ocfs2_eval.fast_dead_time(budget, counts=counts, total=total, nodes=sorted(dom.get('nodes') or {}),
                                     probes=look.readable)
    out = []
    if mode != 'fast' and fast['allowed']:
        out.append(ocfs2_eval.item(
            'dead_time_fast_possible', 'info',
            f"A dead time of {fast['seconds']} s instead of {ocfs2_eval.dead_time(threshold)} s is possible "
            f"({ocfs2_eval.budget_said(budget)}): {ocfs2_eval.FAST_WHY[fast['why']]}. It shortens the stall after a node crash; the change takes the "
            f"domain down on every node, with every guest on it stopped first.", seconds=fast['seconds'],
            why=fast['why']))
    elif mode == 'fast' and fast['why'] == 'not_spread':
        out.append(ocfs2_eval.item(
            'dead_time_fast_unbacked', 'warning',
            f"The domain runs the fast dead time ({ocfs2_eval.dead_time(threshold)} s), but "
            f"{ocfs2_eval.FAST_WHY['not_spread']}: an array that stalls longer than that fences every node. "
            f"Spread the heartbeat regions again, or go back to the standard dead time.", why=fast['why']))
    elif mode == 'fast' and fast['why'] == 'budget_assumed' and budget.get('loose'):
        # a node that tells less of its paths than when the fast one was set; one that could not
        # be read is said by the status on its own
        out.append(ocfs2_eval.item(
            'dead_time_fast_unbacked', 'warning',
            f"The domain runs the fast dead time ({ocfs2_eval.dead_time(threshold)} s), but "
            f"{ocfs2_eval.FAST_WHY['budget_assumed']} ({'; '.join(budget['loose'][:3])}): a failover that "
            f"takes longer than that fences the node. Set those values so every node tells them, or go back to "
            f"the standard dead time.", why=fast['why']))
    elif mode == 'fast' and fast['why'] == 'measured' and dom.get('dead_time_basis') != 'measured':
        # the spread allowed it without a word of the admin; the measured paths alone want that word
        out.append(ocfs2_eval.item(
            'dead_time_fast_unbacked', 'warning',
            f"The domain runs the fast dead time ({ocfs2_eval.dead_time(threshold)} s) because no array carried "
            f"half of its heartbeat regions; now one does, or the array of one cannot be told. The path timeouts "
            f"every node told allow it only with the typed acknowledgement, which this domain never got: an array "
            f"that holds I/O longer than they say fences every node. Spread the heartbeat regions again, or set "
            f"the dead time again (fast with the acknowledgement, or standard).", why=fast['why']))
    return out, [], ocfs2_eval.dead_time_view(mode, threshold, budget, fast), None


def public(view):
    """The dead time names no LUN or path: everyone who sees the status sees all of it."""
    return dict(view) if view else None
