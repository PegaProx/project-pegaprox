# -*- coding: utf-8 -*-
"""The domain down on every node for a job, and up again after it - MK Dec 2026

Two changes take a domain that runs on no node: the dead time, which o2net compares in its
handshake and the kernel takes only while no region heartbeats, and a region whose LUN died
for good at three regions, which o2cb lets go only while nothing is mounted. A job that needs
that takes the domain down itself and brings it back at its end:

  plan()   every node readable and none out for maintenance, no OCFS2 mounted on a node
           that is none of the domain's datastores (o2cb would not stop), no filesystem
           check running, every guest with a volume on the domain's datastores stopped and
           none whose HA resource wants it started, no PVE storage there without
           is_mountpoint (with the datastore unmounted Proxmox VE would write into the empty
           directory). A backup job that would take such a guest meanwhile is a warning
  down()   the maintenance marker on every node (the retry timer starts nothing, the mount
           units refuse, the gate leaves HA alone), every datastore unmounted through its unit
           where it is mounted, then o2cb stopped where it runs
  up()     o2cb started again where down() stopped it and each node held against the
           domain's files, the marker lifted on every node, the datastores mounted where they
           were and probed

down() leaves what takes it back on the job's trail: o2cb started again, the marker lifted,
the datastores mounted, each on every node the step went to (one whose answer got lost may
have done it). Once the job kept its change it empties the trail and up() goes forward, also
when the job may not write any more: it says what did not come back and lifts the marker
wherever it can, so the retry timer finishes the rest. A node whose marker stays shows as
maint_marker_stale; a rejoin brings it back.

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


def _foreign(d, probe):
    """The OCFS2 mounts of a node that are none of the domain's datastores at their mount
    point; None when the probe cut its list short."""
    mounts = probe['mounts']
    if mounts.get('more'):
        return None
    ours = {ocfs2_files.mountpoint(s['storeid']) for s in d['datastores']}
    return sorted(m['target'] for m in mounts.get('mounts') or () if m.get('target') not in ours)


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
        # o2cb-stop refuses while any OCFS2 is mounted: found after the unmounts it would end
        # the job with every guest stopped for nothing
        other = _foreign(d, pr)
        if other is None:
            p.add(_item('node_unreadable', 'refusal', f'{n} mounts more OCFS2 filesystems than the probe lists.', n))
        elif other:
            p.add(_item('window_foreign_mount', 'refusal',
                        f"{n} has an OCFS2 mounted that is no datastore of this domain ({', '.join(other[:4])}): "
                        f"o2cb stops only with nothing mounted, unmount it first.", n))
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
        p.step('mount', f"Mount {', '.join(sids)} where {'it was' if len(sids) == 1 else 'they were'} mounted, each "
                        f"with an O_DIRECT probe")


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


# o2cb starts only with its drop-in, after the SAN unit: the restore makes sure it is in place
# (a node an older PegaProx stopped has it in /run still). The SAN unit runs again, as the
# retry timer runs it: only a new run checks the LUNs against a domain.conf the job rewrote. A
# node script refuses that while o2cb runs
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
    Raises StepFailed; the trail takes back what it did. A step whose answer got lost may
    have acted: each undo covers every node the step went to, and leaves a node as it is
    that needs nothing."""
    nodes = sorted(shells)
    done, stopped = {}, []
    # taken back last to first: o2cb up, then the marker gone, then the mounts (a mount unit
    # refuses while the marker is there)
    trail.add('datastores mounted again where the job unmounted them', _remount(shells, done))
    step = 'hold'
    run.check(step)
    trail.add('maintenance marker removed', FL._undo_units(shells, nodes, ['leave-release'], 'marker'))
    res = FL._on(shells, nodes, ocfs2_steps.units(['leave-hold']))
    FL._require(run, step, res, 'Maintenance marker written')
    step = 'unmount'
    for sid in sorted({s for v in w['mounted'].values() for s in v}):
        on = [n for n in nodes if sid in w['mounted'].get(n, ())]
        run.check(step)
        res = FL._on(shells, on, ocfs2_steps.unmount(sid))
        for n, r in res.items():
            # only a node that said it had nothing mounted is left as it is
            if not (r.get('ok') and r.get('already')):
                done.setdefault(n, []).append(sid)
        bad = [f"{n}: {r.get('error') or 'did not unmount'}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed(step, f'{sid} did not unmount on ' + '; '.join(bad))
        run.log(step, 'ok', f"{sid} unmounted on {', '.join(on)}")
    if w['running']:
        step = 'o2cb-stop'
        run.check(step)
        # _start leaves a node alone that still runs o2cb (its drop-in is back already)
        trail.add('o2cb started again where the job stopped it', _undo_start(shells, list(w['running']), d['name']))
        res = FL._on(shells, w['running'], ocfs2_steps.units(['o2cb-stop']))
        FL._require(run, step, res, 'o2cb stopped')
        stopped = FL._good(res)
    return stopped


def take_down(shells, d, nodes):
    """The domain down again on `nodes` that came up meanwhile, for a rollback: the marker,
    the domain's datastores unmounted, o2cb stopped. {node: why} where it did not get that
    far."""
    bad = {}
    res = FL._on(shells, nodes, ocfs2_steps.units(['leave-hold']))
    bad.update({n: f"marker: {r.get('error')}" for n, r in res.items() if not r.get('ok')})
    for sid in sorted(s['storeid'] for s in d['datastores']):
        res = FL._on(shells, [n for n in nodes if n not in bad], ocfs2_steps.unmount(sid))
        bad.update({n: f"{sid}: {r.get('error') or 'did not unmount'}" for n, r in res.items() if not r.get('ok')})
    res = FL._on(shells, [n for n in nodes if n not in bad], ocfs2_steps.units(['o2cb-stop']))
    bad.update({n: f"o2cb-stop: {r.get('error')}" for n, r in res.items() if not r.get('ok')})
    return bad


def _failed(res, what, after=''):
    """One line per answer the nodes of `res` failed with, '<what> on a, b: why': a reason
    every node gives (a lost lease) is said once."""
    by = {}
    for n, r in sorted(res.items()):
        if not r.get('ok'):
            by.setdefault(r.get('error') or 'no answer', []).append(n)
    return [f"{what} on {', '.join(ns)}: {why}{after}" for why, ns in by.items()]


def _go_on(run, step, said):
    """run.check for a step of up(), which never stops at it: the change is kept, so it goes
    on and only says why once. A command still goes out only under the job's lease."""
    try:
        run.check(step)
    except nodejobs.StepFailed as e:
        if not said:
            said.append(e.message)
            run.log(step, 'failed', f'{e.message}; the job goes on bringing the domain back')


def up(run, shells, d, w, stopped):
    """The domain up again with the files of row `d` where down() took it down. The change
    is kept by then: up() goes past a node that fails and past a job that may not write any
    more, and lifts the marker wherever it can; [what did not come back]."""
    nodes = sorted(shells)
    left, said = [], []
    gen, _o2, cfs = FL._expected(d)
    bad_nodes = set()
    if stopped:
        step = 'o2cb-start'
        _go_on(run, step, said)
        res = _start(shells, stopped, d['name'])
        bad_nodes.update(n for n, r in res.items() if not r.get('ok'))
        left += _failed(res, 'o2cb did not start')
        up_now = [n for n in stopped if n not in bad_nodes]
        got = FL._on(shells, up_now, ocfs2_steps.verify(d['name']))
        for n, r in sorted(got.items()):
            why = runs_why(r, gen, cfs)
            if why:
                bad_nodes.add(n)
                left.append(f"{n} does not run the domain as PegaProx has it: {why}")
        fine = [n for n in up_now if n not in bad_nodes]
        if fine:
            run.log(step, 'ok', f"o2cb runs the domain on {', '.join(fine)}")
    step = 'release'
    _go_on(run, step, said)
    res = FL._on(shells, nodes, ocfs2_steps.units(['leave-release']))
    marked = sorted(n for n, r in res.items() if not r.get('ok'))
    bad_nodes.update(marked)
    left += _failed(res, 'the maintenance marker stays', '; rejoin it')
    released = [n for n in nodes if n not in bad_nodes]
    if released:
        run.log(step, 'ok', f"Maintenance marker removed on {', '.join(released)}")
    for sid in sorted({s for v in w['mounted'].values() for s in v}):
        on = [n for n in nodes if sid in w['mounted'].get(n, ()) and n not in bad_nodes]
        if not on:
            continue
        step = 'mount'
        _go_on(run, step, said)
        res = FL._on(shells, on, ocfs2_steps.mount(sid))
        ok = FL._good(res)
        left += _failed(res, f'{sid} did not mount')
        if ok:
            run.log(step, 'ok', f"{sid} mounted on {', '.join(ok)}")
            probed = FL._on(shells, ok, ocfs2_steps.probe(sid, io_uring=False))
            left += _failed(probed, f'the O_DIRECT probe of {sid} failed')
    if left:
        # MK Dec 2026 - the retry timer mounts nothing on a node that keeps the marker: that one
        # needs its rejoin (or a reboot), the others get what is left from the timer
        after = []
        timer = [n for n in nodes if n not in marked]
        if timer:
            after.append(f"the retry timer mounts what is left on {', '.join(timer)} once o2cb runs there")
        if marked:
            after.append(f"{', '.join(marked)} keep{'s' if len(marked) == 1 else ''} the maintenance marker and "
                         f"mount{'s' if len(marked) == 1 else ''} nothing until rejoined or rebooted")
        text = '; '.join(after)
        run.log('up', 'failed', '; '.join(left) + '. ' + text[:1].upper() + text[1:])
    return left


def runs_why(r, gen, cfs):
    """Why a verify answer does not show a node that runs the domain as PegaProx has it, None
    when it does. MK Dec 2026 - the files and configfs alone passed a node whose o2cb.service
    was not active or whose heartbeat could not be told, and no alert followed."""
    if not r.get('ok'):
        return r.get('error') or 'no answer'
    if r.get('cluster_conf') != gen or r.get('configfs') != cfs:
        return 'cluster.conf or configfs is not the one of the domain'
    if r.get('o2cb') != 'active':
        return f"o2cb.service is {r.get('o2cb') or 'not known to systemd'}"
    hb = r.get('heartbeat') or {}
    if not hb.get('live_regions'):
        return 'its heartbeat runs on no region' if hb else 'its heartbeat could not be read'
    return None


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
