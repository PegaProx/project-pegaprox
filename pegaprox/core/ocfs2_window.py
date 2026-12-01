# -*- coding: utf-8 -*-
"""The domain down on every node for a job, and up again after it - MK Dec 2026

Two changes take a domain that runs on no node: the dead time, which o2net compares in its
handshake and the kernel takes only while no region heartbeats, and a region whose LUN died
for good at three regions, which o2cb lets go only while nothing is mounted. A job that needs
that takes the domain down itself and brings it back at its end:

  plan()   every node readable and none out for maintenance, no filesystem check running,
           every guest with a volume on the domain's datastores stopped and none whose HA
           resource wants it started, no PVE storage there without is_mountpoint (with the
           datastore unmounted Proxmox VE would write into the empty directory). A backup
           job that would take such a guest meanwhile is a warning
  down()   the maintenance marker on every node (the retry timer starts nothing, the mount
           units refuse, the gate leaves HA alone), every datastore unmounted through its unit
           where it is mounted, then o2cb stopped where it runs
  up()     o2cb started again where down() stopped it and each node held against the
           domain's files, the marker lifted on every node, the datastores mounted where they
           were and probed

down() leaves what takes it back on the job's trail: o2cb started again, the marker lifted,
the datastores mounted. Once the job kept its change it empties the trail and up() goes
forward: it says what did not come back and lifts the marker wherever it can, so the retry
timer finishes the rest. A node whose marker stays shows as maint_marker_stale; a rejoin
brings it back.

A node that reboots meanwhile drops the marker (it lives in /run) and starts o2cb with the
files it has: the jobs read what each node runs before they keep anything.
"""

import logging

from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_files, ocfs2_steps
from pegaprox.core import ocfs2_flows as FL

log = logging.getLogger(__name__)

NAMED = 20
_STOPPED = ('inactive', 'failed')
_HA_STOPPED = ('stopped', 'disabled', 'ignored')

_item = FL._item


def _named(vmids):
    vmids = sorted(vmids)
    more = len(vmids) - NAMED
    return ', '.join(str(v) for v in vmids[:NAMED]) + (f' and {more} more' if more > 0 else '')


def _mounted(d, probe):
    mps = {m.get('target') for m in probe['mounts'].get('mounts') or ()}
    return sorted(s['storeid'] for s in d['datastores'] if ocfs2_files.mountpoint(s['storeid']) in mps)


def _nodes(p, d, nodes, probes, what):
    """({node: [storeid mounted]}, [nodes o2cb runs on]), refusals for a node that does not tell."""
    mounted, running = {}, []
    for n in nodes:
        pr = probes.get(n) or {}
        mounts, units = pr.get('mounts') or {}, pr.get('units') or {}
        if not pr.get('readable') or mounts.get('state') != 'ok' or units.get('state') != 'ok':
            p.add(_item('node_unreadable', 'refusal',
                        f"What {n} mounts and runs could not be read ({pr.get('error') or 'no whole answer'}): "
                        f"{what} takes the domain down on every node or on none.", n))
            continue
        if units.get('hold_marker') is None:
            p.add(_item('node_unreadable', 'refusal', f'Whether {n} is out for maintenance cannot be told.', n))
            continue
        if units['hold_marker']:
            p.add(_item('window_node_in_maintenance', 'refusal',
                        f'{n} is out of the domain for maintenance: bring it back first. The job holds every node '
                        f'and lets go of every node at its end.', n))
        state = ((units.get('units') or {}).get('o2cb.service') or {}).get('active')
        if state == 'active':
            running.append(n)
        elif state not in _STOPPED:
            p.add(_item('window_o2cb_unsettled', 'refusal',
                        f"o2cb.service on {n} is {state or 'not known'}: wait until it has settled.", n))
        mounted[n] = _mounted(d, pr)
    return mounted, running


def _guests(p, d, storages, what):
    """Refusals for the guests with a volume on the domain's datastores that run or that HA
    would start; a warning for the backup jobs that would take one meanwhile."""
    from pegaprox.background import ocfs2_health
    from pegaprox.core import ocfs2_offline
    mgr, reads = p.ctx['mgr'], p.ctx['reads']
    on = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s['storeid']) for s in d['datastores']])
    for it in ocfs2_eval.storage_items(on, {}):
        if it['code'] == 'storage_not_mountpoint':
            p.add(_item('window_storage_not_mountpoint', 'refusal',
                        f"{it['message']} Set is_mountpoint first: {what} unmounts every datastore."))
    if not on:
        return
    listed = reads.list('/cluster/resources?type=vm')
    if listed is None:
        p.add(_item('refs_unreadable', 'refusal', 'The guests of the cluster could not be listed.'))
        return
    if len(listed) > FL.GUESTS_MAX:
        p.add(_item('refs_unreadable', 'refusal', f'The cluster has more than {FL.GUESTS_MAX} guests to check.'))
        return
    hits, unread = FL._guest_refs(mgr, listed, set(on))
    if unread:
        p.add(_item('refs_unreadable', 'refusal', f"The configs of {len(unread)} guest(s) could not be read, the "
                                                  f"first: {unread[0]}."))
        return
    status = {ocfs2_health._vmid(g.get('vmid')): str(g.get('status') or 'unknown') for g in listed}
    runs = [v for v in hits if status.get(v) != 'stopped']
    if runs:
        p.add(_item('window_guests_running', 'refusal',
                    f"Guest(s) {_named(runs)} with a disk on the domain's datastores do not stand stopped: shut them "
                    f"down first, {what} unmounts every datastore on every node."))
    res = reads.list('/cluster/ha/resources')
    if res is None:
        p.add(_item('refs_unreadable', 'refusal', 'The HA resources could not be read.'))
    else:
        want = []
        for r in res:
            m = ocfs2_offline._HA_SID.match(str(r.get('sid') or ''))
            # an HA resource without a state is a started one
            if m and int(m.group(1)) in hits and str(r.get('state') or 'started') not in _HA_STOPPED:
                want.append(int(m.group(1)))
        if want:
            p.add(_item('window_ha_started', 'refusal',
                        f"HA wants guest(s) {_named(want)} started and would start them while the datastores are "
                        f"unmounted: set their HA state to stopped first."))
    if hits:
        ocfs2_offline._backups_affected(p, set(hits))


def plan(p, d, nodes, probes, storages, what):
    """The refusals of a job that takes the domain down on every node (`what` names it), its
    steps down, and the window in ctx and basis: {'mounted': {node: [storeid]}, 'running':
    [nodes whose o2cb runs]}. None when a node could not be told; the plan refuses then."""
    readable = {n: pr for n, pr in probes.items() if (pr or {}).get('readable')}
    before = len(p.refusals)
    mounted, running = _nodes(p, d, nodes, probes, what)
    for ds in d['datastores']:
        off = ocfs2_eval.offline_of(ds, readable)
        if off and off['running']:
            p.add(_item('fsck_running', 'refusal', f"A filesystem check of {ds['storeid']} runs on "
                                                   f"{', '.join(off['running'])}: wait until it has ended."))
    _guests(p, d, storages, what)
    if len(mounted) != len(nodes):
        return None
    w = {'mounted': mounted, 'running': sorted(running)}
    p.ctx['window'] = w
    p.basis['window'] = w
    sids = sorted({s for v in mounted.values() for s in v})
    if len(p.refusals) == before and (sids or running):
        p.add(_item('window_planned', 'info',
                    f"The domain goes down on every node for this job and comes back at its end"
                    + (f": {', '.join(sids)} unmounted meanwhile" if sids else '') + '. Its guests stay stopped '
                    f'until then; Proxmox VE shows the storages on it as unavailable.'))
    elif len(p.refusals) == before:
        p.add(_item('window_planned', 'info', 'No node runs the domain: the job holds every node while it works and '
                                              'leaves the domain down as it found it.'))
    p.step('hold', 'Write the maintenance marker on every node: the retry timer starts nothing, the mount units '
                   'refuse, the gate leaves HA alone')
    if sids:
        p.step('unmount', f"Unmount {', '.join(sids)} on every node that has it mounted (a busy mount stops the "
                          f"job, nothing is killed)")
    if running:
        p.step('o2cb-stop', f"Stop o2cb on {', '.join(sorted(running))}")
    return w


def steps_up(p, w):
    sids = sorted({s for v in w['mounted'].values() for s in v})
    if w['running']:
        p.step('o2cb-start', f"Start the SAN unit and o2cb on {', '.join(w['running'])} and hold each node against "
                             f"the domain's files")
    p.step('release', 'Remove the maintenance marker on every node')
    if sids:
        p.step('mount', f"Mount {', '.join(sids)} where it was mounted, each with an O_DIRECT probe")


# ---------------------------------------------------------------------------
# on the nodes
# ---------------------------------------------------------------------------

def _remount(shells, done):
    def fn():
        bad = []
        for sid in sorted({s for v in done.values() for s in v}):
            res = FL._on(shells, sorted(n for n, v in done.items() if sid in v), ocfs2_steps.mount(sid))
            bad += [f"{sid} on {n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', 'mount: ' + '; '.join(bad))
    return fn


# o2cb-stop took the drop-in aside, and o2cb starts only with it, after the SAN unit. The SAN
# unit runs again, as the retry timer runs it: only a new run checks the LUNs against a
# domain.conf the job rewrote. A node script refuses that while o2cb runs
_START = ('o2cb-dropin-restore', 'restart:pegaprox-ocfs2-san.service', 'start:o2cb.service')


def _start(shells, nodes, name):
    """o2cb started on those of `nodes` that do not run it: {node: result}. A node that came
    up by itself meanwhile (a reboot drops the marker) is left as it is."""
    seen = FL._on(shells, nodes, ocfs2_steps.verify(name))
    out = {n: r for n, r in seen.items() if r.get('ok') and r.get('online')}
    todo = [n for n in nodes if n not in out]
    out.update(FL._on(shells, todo, ocfs2_steps.units(_START)))
    return out


def _undo_start(shells, stopped, name):
    def fn():
        if not stopped:
            return
        res = _start(shells, list(stopped), name)
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', 'o2cb start: ' + '; '.join(bad))
    return fn


def down(run, trail, shells, d, w):
    """The domain down on every node of `shells`; the nodes down() stopped o2cb on ([node]).
    Raises StepFailed; the trail takes back what it did."""
    nodes = sorted(shells)
    done, stopped = {}, []
    # taken back last to first: o2cb up, then the marker gone, then the mounts (a mount unit
    # refuses while the marker is there)
    trail.add('datastores mounted again where the job unmounted them', _remount(shells, done))
    step = 'hold'
    run.check(step)
    res = FL._on(shells, nodes, ocfs2_steps.units(['leave-hold']))
    held = FL._good(res)
    trail.add('maintenance marker removed', FL._undo_units(shells, held, ['leave-release'], 'marker'))
    FL._require(run, step, res, 'Maintenance marker written')
    step = 'unmount'
    for sid in sorted({s for v in w['mounted'].values() for s in v}):
        on = [n for n in nodes if sid in w['mounted'].get(n, ())]
        run.check(step)
        res = FL._on(shells, on, ocfs2_steps.unmount(sid))
        for n, r in res.items():
            if r.get('ok') and not r.get('already'):
                done.setdefault(n, []).append(sid)
        bad = [f"{n}: {r.get('error') or 'did not unmount'}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed(step, f'{sid} did not unmount on ' + '; '.join(bad))
        run.log(step, 'ok', f"{sid} unmounted on {', '.join(on)}")
    if w['running']:
        step = 'o2cb-stop'
        run.check(step)
        res = FL._on(shells, w['running'], ocfs2_steps.units(['o2cb-stop']))
        # a node whose o2cb did not stop has its drop-in back already; it needs no start
        stopped += FL._good(res)
        trail.add('o2cb started again where the job stopped it', _undo_start(shells, stopped, d['name']))
        FL._require(run, step, res, 'o2cb stopped')
    return stopped


def up(run, shells, d, w, stopped):
    """The domain up again with the files of row `d` where down() took it down. Goes past a
    node that fails; [what did not come back]."""
    nodes = sorted(shells)
    left = []
    gen, _o2, cfs = FL._expected(d)
    bad_nodes = set()
    if stopped:
        step = 'o2cb-start'
        run.check(step)
        res = _start(shells, stopped, d['name'])
        for n, r in sorted(res.items()):
            if not r.get('ok'):
                bad_nodes.add(n)
                left.append(f"o2cb did not start on {n}: {r.get('error')}")
        up_now = [n for n in stopped if n not in bad_nodes]
        got = FL._on(shells, up_now, ocfs2_steps.verify(d['name']))
        for n, r in sorted(got.items()):
            if not r.get('ok') or r.get('cluster_conf') != gen or r.get('configfs') != cfs:
                bad_nodes.add(n)
                left.append(f"{n} does not run the domain as PegaProx has it"
                            + ('' if r.get('ok') else f": {r.get('error')}"))
        fine = [n for n in up_now if n not in bad_nodes]
        if fine:
            run.log(step, 'ok', f"o2cb runs the domain on {', '.join(fine)}")
    step = 'release'
    run.check(step)
    res = FL._on(shells, nodes, ocfs2_steps.units(['leave-release']))
    for n, r in sorted(res.items()):
        if not r.get('ok'):
            bad_nodes.add(n)
            left.append(f"the maintenance marker stays on {n}: {r.get('error')}; rejoin it")
    released = [n for n in nodes if n not in bad_nodes]
    if released:
        run.log(step, 'ok', f"Maintenance marker removed on {', '.join(released)}")
    for sid in sorted({s for v in w['mounted'].values() for s in v}):
        on = [n for n in nodes if sid in w['mounted'].get(n, ()) and n not in bad_nodes]
        if not on:
            continue
        step = 'mount'
        run.check(step)
        res = FL._on(shells, on, ocfs2_steps.mount(sid))
        ok = FL._good(res)
        left += [f"{sid} did not mount on {n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if ok:
            run.log(step, 'ok', f"{sid} mounted on {', '.join(ok)}")
            probed = FL._on(shells, ok, ocfs2_steps.probe(sid, io_uring=False))
            left += [f"the O_DIRECT probe of {sid} failed on {n}: {r.get('error')}"
                     for n, r in sorted(probed.items()) if not r.get('ok')]
    if left:
        run.log('up', 'failed', '; '.join(left) + '. The retry timer mounts what is left once o2cb runs')
    return left


def down_why(r, gen):
    """Why a verify result does not show a node that runs the domain nowhere, or None."""
    if not r.get('ok'):
        return r.get('error') or 'no answer'
    if r['cluster_conf'] != gen:
        return 'cluster.conf is not the one of the domain'
    if r['online'] is not False:
        return 'o2cb runs the domain'
    if r['o2cb'] == 'active':
        return 'o2cb.service is active'
    if r['mounts'] != 0:
        return 'an OCFS2 is mounted' if r['mounts'] else 'whether an OCFS2 is mounted cannot be told'
    return None
