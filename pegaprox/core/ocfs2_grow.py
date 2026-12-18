# -*- coding: utf-8 -*-
"""A larger LUN under a datastore, and a datastore emptied of its disks - MK Dec 2026

Three ops of the OCFS2 jobs (core/ocfs2_flows.py):

  datastore-rescan    every path of the datastore's map reads its size again (the sysfs
                      rescan of each SCSI path, never a session rescan), then the map is
                      resized with multipathd one node after the other, in o2cb number order:
                      a reload that hangs keeps one node, not the domain. Nothing is written
                      to the database; a map larger than its filesystem harms nothing.
  datastore-grow      the filesystem grows online to the size every node agrees on, floored
                      to whole clusters, with an explicit block count: tunefs.ocfs2 -S on the
                      mounted node with the lowest o2cb number. Every node, path, mount and the
                      heartbeat are measured again under the claim right before, and the step
                      itself checks them once more on that node. Afterwards df and the
                      superblock on every node, and no kernel line about the device since
                      the measure. Then the row and <storeid>.conf with the new MIN_SIZE.
                      There is no way back: a filesystem never shrinks.
  datastore-evacuate  every disk of the datastore moves to another datastore of the domain,
                      one after the other, each held to the fill level its target would reach
                      (core/ocfs2_fill.py) and to the aio rule of a running copy. fsck, slots
                      or a removal can then go without downtime.

Rescan and grow sit behind ocfs2_online_grow on top of the main switch, on until an admin
saves it (ocfs2_state.SWITCH_DEFAULTS): the lab ran them under load on three nodes, the map
reload under load on many nodes is not measured yet. A region LUN at a tolerance of 0 grows
not at all until that is measured.

The status gets the size items of each datastore from here as well (items(look)): a LUN
smaller than its filesystem, LUN sizes that differ, a grown LUN, a MIN_SIZE on a node that
is not the row's, and too few node slots.
"""

import logging
import math
import re
from urllib.parse import quote

from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_files, ocfs2_state, ocfs2_steps
from pegaprox.core import ocfs2_flows as FL

log = logging.getLogger(__name__)

OPS = ('datastore-rescan', 'datastore-grow', 'datastore-evacuate')
NO_PASSWORD = ('datastore-rescan', 'datastore-evacuate')
BLOCKERS = frozenset()

GROW_MIN_BYTES = 1 << 30
CLUSTERS_MAX = 2 ** 32 - 1
TIB = 1024 ** 4
TUNEFS_BASE = 300
TUNEFS_PER_TIB = 60
DF_WAIT = 60
DF_EVERY = 5
MOVE_WAIT = 6 * 3600           # one disk move; the claim's lease is kept the whole time
MOVE_POLL = 10
MOVES_MAX = 500
_SCSI = re.compile(r'sd[a-z]{1,4}')
GROW_SWITCHED_OFF = ('Online grow of OCFS2 datastores is switched off on this server (setting '
                     'ocfs2_online_grow); the main switch alone does not allow it')

def _item(code, severity, message, node=None):
    return FL._item(code, severity, message, node)


def _params(args):
    sid = args.get('storeid')
    if not isinstance(sid, str) or not ocfs2_state.STOREID_RE.fullmatch(sid):
        raise FL.ParamError('storeid: a storage id')
    return {'storeid': sid}


def _shells(mgr, nodes):
    """Plain node logins of a plan, which only reads; the job's are leased."""
    shells, errors = nodejobs.open_shells(mgr, nodes, opener=FL._opener)
    return shells, errors


def _measure(shells, nodes, ds, since=None):
    """{node: grow_measure result} of every one of `nodes`; a node without a login fails."""
    call = ocfs2_steps.grow_measure(ds['wwid'], ds['storeid'], _uuid(ds), since)
    got = FL._on(shells, nodes, call)
    for n in nodes:
        got.setdefault(n, {'step': 'grow', 'ok': False, 'error': 'no login', 'log': []})
    return got


def _uuid(ds):
    return str(ds.get('fs_uuid') or '').replace('-', '').upper()


def _numbers(d):
    return {n['node']: n['number'] for n in d['nodes']}


def _sound_paths(r):
    ps = r.get('paths') or []
    return len(ps) >= 2 and all(p['dm_state'] == 'active' and p['checker'] == 'ready' for p in ps)


def _node_basis(r):
    """What a plan rests on of one node's measure, compared whole under the claim."""
    ps = r.get('paths') or []
    return [(r.get('map') or {}).get('bytes'), sum(1 for p in ps if p['dm_state'] == 'active' and
                                                   p['checker'] == 'ready'), len(ps),
            sorted((p['dev'], p['bytes']) for p in ps), r.get('mount'), r.get('maj_min'), r.get('fs'),
            r.get('recovery'), r.get('tunefs_running')]


def _measured_items(p, d, ds, measured, probes):
    """The refusals of rescan and grow from one measure per node."""
    sid, uuid = ds['storeid'], _uuid(ds)
    for n, r in sorted(measured.items()):
        if not r.get('ok'):
            p.add(_item('node_unreadable', 'refusal', f"What {n} sees of the LUN of {sid} could not be read: "
                                                      f"{r.get('error') or 'no answer'}.", n))
            continue
        hold = ((probes.get(n) or {}).get('units') or {}).get('hold_marker')
        if r['mount'] != 'rw' or r['fs'] != uuid:
            why = (f'{n} left the domain for maintenance: finish the maintenance of {n} first' if hold else
                   f"{sid} is {'mounted read-only' if r['mount'] == 'ro' else 'not mounted from its LUN'} on {n}")
            p.add(_item('grow_not_mounted', 'refusal', f'{why}; every node has to have it mounted read-write.', n))
        if r['recovery'] is None:
            p.add(_item('grow_recovery_running', 'refusal', f'Whether {n} recovers a node on {sid} cannot be told.', n))
        elif r['recovery']:
            p.add(_item('grow_recovery_running', 'refusal',
                        f"{n} recovers node(s) {', '.join(map(str, r['recovery']))} on {sid}.", n))
        if not _sound_paths(r):
            act = sum(1 for x in r['paths'] if x['dm_state'] == 'active' and x['checker'] == 'ready')
            p.add(_item('grow_paths', 'refusal', f"{n} runs the LUN of {sid} on {act} of {len(r['paths'])} path(s); "
                                                 f"every path has to be active and ready, two at least.", n))
        odd = [x['dev'] for x in r['paths'] if not _SCSI.fullmatch(x['dev'])]
        if odd:
            p.add(_item('grow_path_kind', 'refusal', f"{n} reaches {sid} through {', '.join(odd)}, which is no SCSI "
                                                     f"path; PegaProx rescans SCSI paths only.", n))
        if r['tunefs_running'] is not False:
            p.add(_item('grow_tunefs_running', 'refusal',
                        f"tunefs.ocfs2 runs on {n}" if r['tunefs_running'] else
                        f"Whether tunefs.ocfs2 runs on {n} cannot be told.", n))


def _plan_common(p):
    """(domain, datastore, nodes, probes, storages) after the refusals both rescan and grow
    share, or None."""
    if not ocfs2_state.online_grow_enabled():
        p.add(_item('grow_switched_off', 'refusal', GROW_SWITCHED_OFF))
    got = FL._plan_on_domain(p, False)
    if got is None:
        return None
    d, online, storages, cnodes, nodes = got
    sid = p.params['storeid']
    ds = next((s for s in d['datastores'] if s['storeid'] == sid), None)
    if ds is None:
        p.add(_item('no_datastore', 'refusal', f'{sid} is no datastore of the domain.'))
        return None
    probes = FL._probe(p.ctx['mgr'], nodes, online, full=False)
    for n in nodes:
        if not probes[n].get('readable'):
            p.add(_item('node_unreadable', 'refusal', f"{n} could not be read: {probes[n].get('error')}.", n))
    FL._domain_sound(p, d, probes, storages, cnodes)
    readable = {n: pr for n, pr in probes.items() if pr.get('readable')}
    p.add([dict(i, severity='refusal') for i in ocfs2_eval.datastore_held(d, readable, sid)])
    regions = [r['wwid'] for r in d.get('regions') or []]
    # a reload of the map pauses its heartbeat; with no region to spare, a long one fences
    if ds['wwid'] in regions and ocfs2_eval.tolerance(len(regions)) <= 0:
        p.add(_item('grow_region_no_margin', 'refusal',
                    f'{sid} carries a heartbeat region and the domain has {len(regions)} region(s), so it tolerates '
                    f'the loss of none: a hanging map reload would fence every node. Add heartbeat regions first.'))
    p.ctx.update(domain=d, datastore=ds, nodes=nodes)
    return d, ds, nodes, probes, storages


def _measure_plan(p, d, ds, nodes, probes):
    if not p.ok:
        return None
    mgr = p.ctx['mgr']
    shells, errors = _shells(mgr, nodes)
    try:
        for n, why in sorted(errors.items()):
            p.add(_item('node_unreadable', 'refusal', why, n))
        measured = _measure(shells, sorted(shells), ds)
    finally:
        nodejobs.close_all(shells)
    _measured_items(p, d, ds, measured, probes)
    p.basis['measured'] = {n: _node_basis(r) for n, r in sorted(measured.items()) if r.get('ok')}
    return measured


def _node_facts(measured):
    return {n: {'size_bytes': (r.get('map') or {}).get('bytes'),
                'paths_active': sum(1 for x in r.get('paths') or () if x['dm_state'] == 'active' and
                                    x['checker'] == 'ready'),
                'paths_total': len(r.get('paths') or ()), 'mounted': r.get('mount')}
            for n, r in sorted(measured.items()) if r.get('ok')}


def plan_rescan(p, reaches):
    got = _plan_common(p)
    if got is None:
        return
    d, ds, nodes, probes, _storages = got
    measured = _measure_plan(p, d, ds, nodes, probes)
    if measured is None:
        return
    p.facts.update(storeid=ds['storeid'], wwid=ds['wwid'], nodes=_node_facts(measured),
                   order=sorted(nodes, key=lambda n: _numbers(d)[n]))
    p.step('rescan', f"Every path of the LUN of {ds['storeid']} reads its size again, on every node at once")
    p.step('resize', 'multipathd resizes the map, one node after the other, where every path is larger and ready')


def _tunefs_timeout(growth):
    return TUNEFS_BASE + TUNEFS_PER_TIB * math.ceil(max(growth, 0) / TIB)


def plan_grow(p, reaches):
    got = _plan_common(p)
    if got is None:
        return
    d, ds, nodes, probes, _storages = got
    measured = _measure_plan(p, d, ds, nodes, probes)
    if measured is None or not p.ok:
        return
    sid = ds['storeid']
    sizes = {n: r['map']['bytes'] for n, r in measured.items()}
    if len(set(sizes.values())) != 1:
        p.add(_item('grow_sizes_differ', 'refusal',
                    'The nodes see the LUN in different sizes (' + ', '.join(f'{n} {FL._gib(b)}'
                                                                            for n, b in sorted(sizes.items()))
                    + '): rescan it first.'))
        return
    lun = next(iter(sizes.values()))
    num = _numbers(d)
    tnode = min(nodes, key=lambda n: num[n])
    shells, errors = _shells(p.ctx['mgr'], [tnode])
    try:
        sb = FL._on(shells, [tnode], ocfs2_steps.superblock(ds['wwid'])).get(tnode) or {}
    finally:
        nodejobs.close_all(shells)
    if errors or not sb.get('ok') or not sb.get('fs_size_bytes') or not sb.get('cluster_size'):
        p.add(_item('node_unreadable', 'refusal', f"The superblock of {sid} could not be read on {tnode}: "
                                                  f"{sb.get('error') or errors.get(tnode) or 'no size in it'}.", tnode))
        return
    fs, csize = sb['fs_size_bytes'], sb['cluster_size']
    bsize = sb['block_size'] or FL.DATA_BLOCK
    stale = sorted(n for n in nodes if _min_size(probes.get(n), sid) not in (None, ds['size_bytes']))
    if lun < fs:
        p.add(_item('lun_smaller_than_filesystem', 'refusal',
                    f'The LUN of {sid} reads {FL._gib(lun)}, less than its filesystem of {FL._gib(fs)}: a filesystem '
                    f'never shrinks; give the LUN its size back on the array.'))
        return
    target = (lun // csize) * csize
    blocks = target // bsize
    if target // csize > CLUSTERS_MAX:
        p.add(_item('grow_too_large', 'refusal', f'{FL._gib(target)} would be more than {CLUSTERS_MAX} clusters of '
                                                 f'{csize} bytes, which OCFS2 does not address.'))
        return
    files_only = target - fs < GROW_MIN_BYTES and bool(stale or fs != ds['size_bytes'])
    if target - fs < GROW_MIN_BYTES and not files_only:
        p.add(_item('grow_nothing', 'refusal', f'The LUN of {sid} is {FL._gib(lun)}, the filesystem {FL._gib(fs)}: '
                                               f'less than {FL._gib(GROW_MIN_BYTES)} to grow. Grow the LUN on the '
                                               f'array, then rescan.'))
        return
    la_now = ds['localalloc_mb']
    final = fs if files_only else target
    la_new = max(la_now, ocfs2_eval.recommended_localalloc_mb(final, len(nodes), ds['slots']))
    p.ctx.update(tunefs_node=tnode, target=final, blocks=final // bsize, files_only=files_only, fs_before=fs,
                 localalloc_new=la_new, cluster_size=csize, clusters_before=sb.get('clusters'),
                 measured=measured)
    p.facts.update(storeid=sid, wwid=ds['wwid'], fs_size_bytes=fs, lun_size_bytes=lun, target_bytes=final,
                   target_blocks=final // bsize, growth_bytes=final - fs, tunefs_node=tnode,
                   nodes=_node_facts(measured), localalloc_mb_now=la_now, localalloc_mb_new=la_new,
                   files_only=files_only)
    p.basis.update(fs=fs, target=final, tunefs_node=tnode, files_only=files_only, stale=stale)
    if files_only:
        p.add(_item('grow_files_only', 'info', f"The filesystem of {sid} has its size already; the row and "
                                               f"{ocfs2_files.datastore_conf_path(sid)} on every node are put in line "
                                               f"with it."))
        p.step('database', f'Keep {FL._gib(final)} as the size of {sid}')
        p.step('files', f'Write {ocfs2_files.datastore_conf_path(sid)} with MIN_SIZE {final} on every node')
        return
    p.add(_item('grow_irreversible', 'warning', f'{sid} grows from {FL._gib(fs)} to {FL._gib(target)}; a filesystem '
                                                f'never shrinks again.'))
    p.step('recheck', 'Measure every node, path, mount and the heartbeat again under the claim')
    p.step('tunefs', f'tunefs.ocfs2 -S to {blocks} blocks on {tnode}')
    p.step('verify', 'df, the superblock and the kernel log of every node agree on the new size')
    p.step('database', f'Keep {FL._gib(target)} as the size of {sid}'
           + (f', local alloc window {la_new} MB' if la_new != la_now else ''))
    p.step('files', f'Write {ocfs2_files.datastore_conf_path(sid)} with MIN_SIZE {target} on every node'
           + (' and the new fstab line' if la_new != la_now else ''))


def _min_size(probe, sid):
    pp = (probe or {}).get('pp_conf') or {}
    if not (probe or {}).get('readable') or pp.get('state') != 'ok':
        return None
    v = ((pp.get('files') or {}).get(f'{sid}.conf') or {}).get('MIN_SIZE')
    return int(v) if isinstance(v, str) and v.isdigit() and len(v) <= 19 else None


# ---------------------------------------------------------------------------
# the jobs
# ---------------------------------------------------------------------------

def _switch(step):
    if not ocfs2_state.online_grow_enabled():
        raise nodejobs.StepFailed(step, GROW_SWITCHED_OFF)


def run_rescan(run, plan):
    mgr = plan.ctx['mgr']
    d, ds = plan.ctx['domain'], plan.ctx['datastore']
    sid = ds['storeid']
    what = f"OCFS2 datastore {sid} of domain {d['name']}"
    shells, step = {}, 'login'
    try:
        shells = FL._open(run, mgr, plan.ctx['nodes'])
        nodes = sorted(shells, key=lambda n: _numbers(d)[n])
        step = 'measure'
        before = _measure(shells, nodes, ds)
        bad = [f"{n}: {r.get('error')}" for n, r in sorted(before.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed(step, 'The LUN could not be measured on ' + '; '.join(bad))
        run.log(step, 'ok', ', '.join(f"{n} {FL._gib(r['map']['bytes'])}" for n, r in sorted(before.items())))
        step = 'rescan'
        run.check(step)
        _switch(step)
        res = FL._on(shells, nodes, ocfs2_steps.grow_rescan(ds['wwid'], sid, _uuid(ds),
                                                            max(len(r['paths']) for r in before.values())))
        FL._require(run, step, res, 'Every path read its size again')
        step = 'resize'
        skipped, sizes = [], {}
        for n in nodes:
            r = res[n]
            ps = r['paths']
            want = {x['bytes'] for x in ps}
            if len(want) != 1 or not _sound_paths(r):
                skipped.append(f"{n} (its paths are not all ready or do not agree)")
                sizes[n] = r['map']['bytes']
                continue
            if next(iter(want)) <= r['map']['bytes']:
                sizes[n] = r['map']['bytes']
                run.log(step, 'ok', f"{n}: the map has the size of its paths already ({FL._gib(sizes[n])})")
                continue
            run.check(step)
            _switch(step)
            one = FL._on(shells, [n], ocfs2_steps.grow_resize(ds['wwid'], sid, _uuid(ds)))[n]
            if not one.get('ok'):
                skipped.append(f"{n} ({one.get('error')})")
                sizes[n] = (one.get('map') or {}).get('bytes') or r['map']['bytes']
                run.log(step, 'failed', f"{n}: {one.get('error')}")
                continue
            sizes[n] = one['resized']
            run.log(step, 'ok', f"{n}: the map is {FL._gib(one['resized'])} now")
        same = len(set(sizes.values())) == 1 and not skipped
        said = ', '.join(f'{n} {FL._gib(b)}' for n, b in sorted(sizes.items()))
        FL._audit(run, 'ocfs2.datastore.rescan', f'{what}: maps now {said}'
                  + (f"; left as they were: {', '.join(skipped)}" if skipped else ''))
        if same:
            run.finish('done')
        else:
            run.finish('partial', nodejobs.short(f'The maps do not agree: {said}'
                                                 + (f"; skipped {', '.join(skipped)}" if skipped else ''),
                                                 ocfs2_state.MESSAGE_MAX))
    except nodejobs.StepFailed as e:
        FL._end(run, None, e.step, e.message, 'ocfs2.datastore.rescan', what)
    except Exception as e:
        log.error(f"[OCFS2] rescan {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, None, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.rescan', what)
    finally:
        nodejobs.close_all(shells)


def _heartbeat_sound(res, regions):
    hb = res.get('heartbeat') or {}
    if not hb:
        return False
    # the failed bit a removed region left fails no region of this node
    info = res.get('hbinfo') or {}
    nums = [(info.get(u) or {}).get('num') for u in set(res.get('hbregions') or {}) | set(info)]
    failed, _stale = ocfs2_eval.failed_bits(hb.get('failed_regions'), nums)
    return not failed and len(hb.get('quorum_regions') or ()) * 2 > regions


def _recheck_grow(run, plan, shells, d, ds):
    nodes = sorted(shells)
    got = _measure(shells, nodes, ds)
    now = {n: _node_basis(r) for n, r in sorted(got.items()) if r.get('ok')}
    if now != plan.basis.get('measured'):
        moved = sorted(n for n in set(now) | set(plan.basis.get('measured') or {})
                       if now.get(n) != (plan.basis.get('measured') or {}).get(n))
        raise nodejobs.StepFailed('recheck', f"The LUN reads otherwise than in the plan on {', '.join(moved)}: nothing "
                                             f"was changed, make a new plan")
    gen, _o2, cfs = FL._expected(d)
    regions = len(d.get('regions') or [])
    ver = FL._on(shells, nodes, ocfs2_steps.verify(d['name']))
    off = sorted(n for n, r in ver.items() if not r.get('ok') or r['cluster_conf'] != gen or r['configfs'] != cfs
                 or not _heartbeat_sound(r, regions))
    if off:
        raise nodejobs.StepFailed('recheck', f"The domain or its heartbeat is not sound on {', '.join(off)}: nothing was "
                                             f"changed, make a new plan")
    run.log('recheck', 'ok', 'Every node, path, mount and the heartbeat read as in the plan')
    return {n: r['clock'] for n, r in got.items()}


def _grow_files(run, shells, d, ds, row, la_changed):
    conf, line = ocfs2_files.datastore_files(d['name'], row)
    # MK Dec 2026 - the fstab line goes along every time, la_changed or not: a Grow again after
    # one whose files step failed on a node reads the new window from the row, and would leave
    # that node mounting with the old one
    kw = {'files': conf, 'fstab_set': {ds['storeid']: line}}
    res = FL._install(run, 'files', shells, sorted(shells), **kw)
    bad = sorted(n for n, r in res.items() if not r.get('ok'))
    if bad:
        run.log('files', 'failed', f"MIN_SIZE stays old on {', '.join(bad)}: the node still mounts; a new Grow brings "
                                   f"the file in line")
    else:
        run.log('files', 'ok', f"{ocfs2_files.datastore_conf_path(ds['storeid'])} with MIN_SIZE {row['size_bytes']} on "
                               f"every node")
    return bad


def _verify_grow(run, shells, d, ds, target, since):
    """{node: why} of the nodes that do not show the new size in df and in the superblock,
    after DF_WAIT at most.

    MK Dec 2026 - the superblock is a read of the device, where the last groups tunefs added
    can sit in the journal for a while after it ended: in the lab the read right after a grow
    that went through gave 1323 GiB of 1424. It is read again with df until DF_WAIT, never
    once only."""
    nodes = sorted(shells)
    left = {n: 'not looked at' for n in nodes}
    orphans = {}
    waited = 0
    while True:
        for n in list(left):
            r = FL._on(shells, [n], ocfs2_steps.grow_measure(ds['wwid'], ds['storeid'], _uuid(ds), since.get(n)))[n]
            if r.get('kmsg_orphans'):
                orphans[n] = r['kmsg_orphans']
            if not r.get('ok'):
                left[n] = r.get('error') or 'no answer'
            elif not r.get('df') or r['df']['size'] != target:
                left[n] = f"df shows {FL._gib((r.get('df') or {}).get('size'))}"
            elif r['kmsg'] is None:
                left[n] = 'its kernel log could not be read'
            elif r['kmsg']:
                left[n] = f"the kernel logged {r['kmsg']} line(s) about the device: {r['kmsg_lines'][0]}"
            else:
                sb = FL._on(shells, [n], ocfs2_steps.superblock(ds['wwid']))[n]
                if not sb.get('ok') or sb.get('fs_size_bytes') != target:
                    left[n] = f"its superblock reads {FL._gib(sb.get('fs_size_bytes'))}"
                else:
                    left.pop(n)
        if not left or waited >= DF_WAIT:
            break
        FL._sleep(DF_EVERY)
        waited += DF_EVERY
    if orphans:
        # the orphan scan of these kernels, not the grow: a note
        run.log('verify', 'ok', 'Refused reads of a deleted inode the orphan scan finds, no error of the device: '
                + ', '.join(f'{n} {k}' for n, k in sorted(orphans.items())))
    return left


def run_grow(run, plan):
    mgr = plan.ctx['mgr']
    d, ds = plan.ctx['domain'], plan.ctx['datastore']
    sid = ds['storeid']
    target, tnode = plan.ctx['target'], plan.ctx['tunefs_node']
    la_new = plan.ctx['localalloc_new']
    la_changed = la_new != ds['localalloc_mb']
    what = f"OCFS2 datastore {sid} of domain {d['name']}"
    shells, step = {}, 'login'
    # nothing to take back: it only says what a failure left, instead of "nothing changed"
    trail = FL._Trail(run)
    try:
        shells = FL._open(run, mgr, plan.ctx['nodes'])
        if plan.ctx['files_only']:
            step = 'database'
            run.check(step)
            ocfs2_state.update_datastore(run.cluster_id, sid, size_bytes=target, localalloc_mb=la_new)
            run.log(step, 'ok', f'{FL._gib(target)} kept as the size of {sid}')
            step = 'files'
            run.check(step)
            row = dict(ds, size_bytes=target, localalloc_mb=la_new)
            bad = _grow_files(run, shells, d, ds, row, la_changed)
            FL._audit(run, 'ocfs2.datastore.grow', f'{what}: size {target} put in line on the row and the nodes'
                      + (f"; MIN_SIZE stays old on {', '.join(bad)}" if bad else ''))
            run.finish('partial' if bad else 'done', f"MIN_SIZE stays old on {', '.join(bad)}" if bad else '')
            return
        step = 'recheck'
        run.check(step)
        _switch(step)
        since = _recheck_grow(run, plan, shells, d, ds)
        step = 'tunefs'
        run.check(step)
        _switch(step)
        FL._confirm(step, f'growing {sid}')
        timeout = min(_tunefs_timeout(target - plan.ctx['fs_before']),
                      ocfs2_steps.STEP_MAX - ocfs2_steps.GROW_FACTS - 60)
        res = FL._on(shells, [tnode], ocfs2_steps.grow_tunefs(ds['wwid'], sid, _uuid(ds), plan.ctx['blocks'],
                                                             timeout))[tnode]
        if not res.get('ok'):
            t = res.get('tunefs') or {}
            if t.get('timeout') or (t.get('started') and t.get('rc') is None):
                trail.settled = 'its size shows at the next look'
                raise nodejobs.StepFailed(step, f"tunefs did not finish within {timeout} s on {tnode}; it may still run "
                                                f"there. The filesystem grows group by group and stays consistent: read "
                                                f"the status again later and start nothing on {sid} until it is over")
            if res.get('status') is None:
                # MK Dec 2026 - no answer to read: tunefs may have started and grown the
                # filesystem before the login went
                trail.settled = 'whether it grew is not known'
                raise nodejobs.StepFailed(step, f"The answer of tunefs.ocfs2 on {tnode} did not come "
                                                f"({res.get('error')}): whether {sid} grew is not known. Check for a "
                                                f"tunefs.ocfs2 still running on {tnode} and read the status again "
                                                f"before you start anything on {sid}")
            if not t.get('started'):
                raise nodejobs.StepFailed(step, f"tunefs.ocfs2 did not start on {tnode}: {res.get('error')}; nothing grew")
            after = _measure(shells, sorted(shells), ds)
            run.log(step, 'failed', 'After it: ' + ', '.join(
                f"{n} df {FL._gib((r.get('df') or {}).get('size'))}" for n, r in sorted(after.items())))
            grew = _cut_grow(run, shells, d, ds, plan, res, after, trail)
            # MK Dec 2026 - the lock domain it left in dlmfs kept that node in the DLM domain after
            # an unmount: the next filesystem check stopped at its free check without a hint
            left = {'removed': f' The lock domain it left in dlmfs on {tnode} was taken away.',
                    'kept': f' It left its lock domain in dlmfs on {tnode}, which keeps {tnode} in the DLM domain of '
                            f'{sid} after an unmount, so a filesystem check or a slot change stops at it: the status '
                            f'names it with the way out.'}.get(res.get('dlmfs'), '')
            raise nodejobs.StepFailed(step, f"tunefs.ocfs2 ended with exit {t.get('rc')} on {tnode}: {grew}.{left} "
                                            f"{res.get('error') or ''}".strip())
        # MK Dec 2026 - no size in this line: the count the step reads of the device right after
        # tunefs can lag what every node has, and the verify step names the size it measured
        run.log(step, 'ok', f'tunefs.ocfs2 ended with exit 0 on {tnode}')
        # a step after this one that fails ends a job whose filesystem grew
        trail.settled = f'{sid} grew to {FL._gib(target)} on disk'
        step = 'verify'
        behind = _verify_grow(run, shells, d, ds, target, since)
        if behind:
            run.log(step, 'failed', '; '.join(f'{n}: {w}' for n, w in sorted(behind.items())))
        else:
            run.log(step, 'ok', f'Every node shows {FL._gib(target)}')
        step = 'database'
        # the size on disk is the truth now, whatever a node still shows
        ocfs2_state.update_datastore(run.cluster_id, sid, size_bytes=target,
                                     **({'localalloc_mb': la_new} if la_changed else {}))
        run.log(step, 'ok', f'{FL._gib(target)} kept as the size of {sid}')
        step = 'files'
        run.check(step)
        row = dict(ds, size_bytes=target, localalloc_mb=la_new)
        bad = _grow_files(run, shells, d, ds, row, la_changed)
        text = (f"{what}: grew from {plan.ctx['fs_before']} to {target} bytes on {tnode}"
                + (f", localalloc {ds['localalloc_mb']} -> {la_new} MB" if la_changed else ''))
        if behind:
            msg = (f"The filesystem grew to {FL._gib(target)}; "
                   + '; '.join(f'{n} still shows otherwise ({w})' for n, w in sorted(behind.items())))
            FL._audit(run, 'ocfs2.datastore.grow', f'{text}; {msg}')
            run.finish('failed', nodejobs.short(msg, ocfs2_state.MESSAGE_MAX))
            return
        FL._audit(run, 'ocfs2.datastore.grow', text + (f"; MIN_SIZE stays old on {', '.join(bad)}" if bad else ''))
        if bad:
            run.finish('partial', f"MIN_SIZE stays old on {', '.join(bad)}: the node still mounts; a new Grow brings the "
                                  f"file in line")
        else:
            run.finish('done')
    except nodejobs.StepFailed as e:
        FL._end(run, trail, e.step, e.message, 'ocfs2.datastore.grow', what)
    except Exception as e:
        log.error(f"[OCFS2] grow {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.grow', what)
    finally:
        nodejobs.close_all(shells)


def _df_size(after):
    """The size df gives the filesystem, when every node answered it alike; else None."""
    sizes = {((r.get('df') or {}).get('size') if r.get('ok') else None) for r in after.values()}
    size = next(iter(sizes)) if len(sizes) == 1 else None
    return size if isinstance(size, int) and size > 0 else None


def _cut_grow(run, shells, d, ds, plan, res, after, trail):
    """What a tunefs.ocfs2 that ended with an error left, in words for the job's error.

    MK Dec 2026 - the size is the one df gives on every node, which the kernel reads from the
    global bitmap under its cluster lock. debugfs.ocfs2 reads the device, where the last group
    tunefs added can still sit in the journal: in the lab, after a kill, it read 1228.5 GiB
    while every node had 1260 GiB, the job said it grew to the first and "nothing changed",
    and the row kept the old size, so the status said the LUN had 200 GiB more than the
    filesystem where 164 GiB were left. What grew is kept as the size of the datastore now,
    in the row and in MIN_SIZE, as a whole grow does; the next Grow goes on from there."""
    sid, before = ds['storeid'], plan.ctx['fs_before']
    now = _df_size(after)
    if now is not None and now <= before:
        return 'nothing grew'
    if now is None:
        trail.settled = 'its size shows at the next look'
        got = res.get('clusters')
        if got is not None and got * plan.ctx['cluster_size'] > before:
            return (f"it grew partly, to {FL._gib(got * plan.ctx['cluster_size'])} or more (the device read; df did "
                    f"not answer alike on every node)")
        return 'whether it grew is not known: df did not answer alike on every node'
    ocfs2_state.update_datastore(run.cluster_id, sid, size_bytes=now)
    run.log('database', 'ok', f'{FL._gib(now)} kept as the size of {sid}')
    trail.settled = f'{sid} is {FL._gib(now)} now, kept as its size'
    run.check('files')
    _grow_files(run, shells, d, ds, dict(ds, size_bytes=now), False)
    # cut off after its last group, it grew whole all the same
    how = 'it grew to the size asked for' if now >= plan.ctx['target'] else f'it grew partly, to {FL._gib(now)}'
    return f'{how} on every node'


# ---------------------------------------------------------------------------
# evacuate
# ---------------------------------------------------------------------------

def _disk_moves(p, d, ds, storages):
    """[move] of every disk on the datastore, each with a target among the other datastores of
    the domain that takes it below its limit, or refusals."""
    from pegaprox.core import ocfs2_fill
    from pegaprox.background import ocfs2_aio, ocfs2_health
    mgr, reads = p.ctx['mgr'], p.ctx['reads']
    mp = ocfs2_files.mountpoint(ds['storeid'])
    sources = set(ocfs2_eval.storages_on_mounts(storages, [mp])) | {ds['storeid']}
    lv = ocfs2_fill.levels(mgr, p.cid) or {}
    room = {}
    for other in d['datastores']:
        if other['storeid'] == ds['storeid']:
            continue
        view = ocfs2_fill.member_view(p.cid, {'storage': other['storeid'], 'usable': True}, lv)
        o = (view or {}).get('ocfs2')
        if not o:
            continue
        if not ocfs2_fill.target_ok(view):
            why = 'its fill level is not known' if o.get('unknown') else \
                'it is at its fill limit' if o.get('locked') else f"its status says {o.get('blocked')}"
            p.add(_item('evacuate_target_skipped', 'info', f"{other['storeid']} takes no disk: {why}."))
            continue
        room[other['storeid']] = view
    guests = reads.list('/cluster/resources?type=vm')
    if guests is None:
        p.add(_item('refs_unreadable', 'refusal', 'The guests of the cluster could not be listed.'))
        return []
    moves = []
    for g in sorted(guests, key=lambda x: (str(x.get('node')), ocfs2_health._vmid(x.get('vmid')) or 0)):
        vmid, node, kind = ocfs2_health._vmid(g.get('vmid')), g.get('node'), g.get('type')
        if not vmid or kind not in ('qemu', 'lxc') or not isinstance(node, str) or \
                not ocfs2_state.NODE_RE.fullmatch(node):
            continue
        st, cfg = ocfs2_health.pve_read(mgr, f"/nodes/{quote(node, safe='')}/{kind}/{vmid}/config")
        if st != 200 or not isinstance(cfg, dict):
            p.add(_item('refs_unreadable', 'refusal', f'The config of guest {vmid} could not be read.'))
            continue
        for key, _store, size in ocfs2_fill._volumes(cfg):
            vol = ocfs2_eval.drive_options(cfg[key])[0]
            if vol.split(':', 1)[0] not in sources:
                continue
            if kind == 'lxc' and g.get('status') == 'running':
                p.add(_item('evacuate_ct_running', 'refusal',
                            f'Container {vmid} runs with {key} on {ds["storeid"]}: its volumes move only while it is '
                            f'stopped.'))
                continue
            if cfg.get('lock'):
                p.add(_item('evacuate_guest_locked', 'refusal', f"Guest {vmid} is locked ({cfg.get('lock')})."))
                continue
            want = size or 0
            to = None
            for sid in sorted(room, key=lambda s: room[s]['ocfs2']['effective_pct']):
                if ocfs2_fill.balance_allows(room[sid], want):
                    to = sid
                    break
            if to is None:
                p.add(_item('evacuate_no_room', 'refusal',
                            f'No other datastore of the domain takes {key} of guest {vmid} ({FL._gib(want)}) below its '
                            f'fill limit.'))
                continue
            o = room[to]['ocfs2']
            o['used'] += want
            o['effective_pct'] = ocfs2_fill.fill_state(o['size'], o['used'] + o['reserve'], 0, (),
                                                       fill_limit=o['limit'])['effective_pct']
            if kind == 'qemu' and g.get('status') == 'running':
                why = ocfs2_aio.live_copy_refusal(mgr, p.cid, node, vmid, to, [key])
                if why:
                    p.add(_item('evacuate_aio', 'refusal', why))
                    continue
            moves.append({'vmid': vmid, 'type': kind, 'node': node, 'disk': key, 'size': want,
                          'from': vol.split(':', 1)[0], 'to': to})
            if len(moves) > MOVES_MAX:
                p.add(_item('evacuate_too_many', 'refusal', f'More than {MOVES_MAX} disks; evacuate in parts.'))
                return moves
    return moves


def plan_evacuate(p, reaches):
    got = FL._plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    sid = p.params['storeid']
    ds = next((s for s in d['datastores'] if s['storeid'] == sid), None)
    if ds is None:
        p.add(_item('no_datastore', 'refusal', f'{sid} is no datastore of the domain.'))
        return
    probes = FL._probe(p.ctx['mgr'], nodes, online, full=False)
    readable = {n: pr for n, pr in probes.items() if pr.get('readable')}
    p.add([dict(i, severity='refusal') for i in ocfs2_eval.datastore_held(d, readable, sid)])
    moves = _disk_moves(p, d, ds, storages)
    p.ctx.update(domain=d, datastore=ds, nodes=nodes, moves=moves)
    p.facts.update(storeid=sid, moves=moves)
    p.basis.update(moves=[[m['vmid'], m['disk'], m['from'], m['to'], m['size']] for m in moves])
    if not moves:
        p.add(_item('evacuate_empty', 'info', f'No disk of a guest is on {sid}.'))
        return
    p.add(_item('evacuate_moves', 'info', f'{len(moves)} disk(s) move off {sid}, one after the other; running VMs '
                                          f'keep running.'))
    p.step('moves', f'Move {len(moves)} disk(s) to the other datastores of the domain, each checked against the '
                    f'fill limit of its target right before')


def _wait_task(mgr, node, upid):
    """(ok, why) once the PVE task of a move has ended, MOVE_WAIT at most: ok None when its
    end was not seen (still running, or its status not read)."""
    from pegaprox.background import ocfs2_health
    waited = 0
    path = f"/nodes/{quote(node, safe='')}/tasks/{quote(str(upid), safe='')}/status"
    while waited <= MOVE_WAIT:
        st, data = ocfs2_health.pve_read(mgr, path)
        if st == 200 and isinstance(data, dict) and data.get('status') == 'stopped':
            ok = data.get('exitstatus') == 'OK'
            return ok, None if ok else str(data.get('exitstatus') or 'failed')[:200]
        FL._sleep(MOVE_POLL)
        waited += MOVE_POLL
    return None, f'the move was not seen to end within {MOVE_WAIT // 3600} h'


def run_evacuate(run, plan):
    from pegaprox.core import ocfs2_fill
    from pegaprox.background import ocfs2_aio
    from pegaprox.api.storage import _move_call
    mgr = plan.ctx['mgr']
    d, ds = plan.ctx['domain'], plan.ctx['datastore']
    sid = ds['storeid']
    what = f"OCFS2 datastore {sid} of domain {d['name']}"
    moved, failed = [], []
    for m in plan.ctx['moves']:
        label = f"{m['disk']} of guest {m['vmid']}"
        try:
            run.check('moves')
        except nodejobs.StepFailed as e:
            failed.append(f'{label}: {e.message}')
            break
        why = ocfs2_fill.refusal(mgr, run.cluster_id, [m['to']], 'evacuation', {m['to']: m['size']})
        if why:
            failed.append(f'{label}: {why}')
            run.log('moves', 'failed', f'{label} stays: {why}')
            continue
        path, form = _move_call(m['type'], m['node'], m['vmid'], m['disk'], m['to'])
        upid, err = _post(mgr, path, form)
        if upid is None:
            failed.append(f'{label}: {err}')
            run.log('moves', 'failed', f'{label}: Proxmox VE refused the move: {err}')
            continue
        if m['type'] == 'qemu':
            ocfs2_aio.follow(run.cluster_id, upid, m['vmid'], [m['disk']], 'disk move')
        done, why = _wait_task(mgr, m['node'], upid)
        if done is None:
            # MK Dec 2026 - one move at a time: the next one waits until this one is seen to end,
            # and the fill check of the next would miss what this one has yet to write
            failed.append(f'{label}: {why} (task {upid})')
            run.log('moves', 'failed', f'{label}: {why}; task {upid} may still run, no further move is started')
            break
        if not done:
            failed.append(f'{label}: {why}')
            run.log('moves', 'failed', f'{label}: {why}')
            continue
        moved.append(label)
        run.log('moves', 'ok', f"{label} moved to {m['to']}")
    FL._audit(run, 'ocfs2.datastore.evacuate', f"{what}: {len(moved)} disk(s) moved off"
              + (f", {len(failed)} left: {'; '.join(failed[:3])}" if failed else ''))
    if failed:
        run.finish('partial' if moved else 'failed', nodejobs.short('; '.join(failed), ocfs2_state.MESSAGE_MAX))
    else:
        run.finish('done')


def _post(mgr, path, form):
    """(UPID, None) of a move Proxmox VE took, (None, why) otherwise."""
    try:
        resp = mgr._api_post(FL._pve_url(mgr, path), data=form, timeout=FL.API_TIMEOUT)
    except Exception as e:
        return None, f'no answer ({type(e).__name__})'
    if resp.status_code != 200:
        try:
            from pegaprox.api.helpers import pve_refusal
            text, _errs = pve_refusal(resp.text, f'HTTP {resp.status_code}')
        except Exception:
            text = f'HTTP {resp.status_code}'
        return None, nodejobs.short(text, 300)
    try:
        upid = resp.json().get('data')
    except Exception:
        upid = None
    if not isinstance(upid, str) or not upid.startswith('UPID:'):
        return None, 'Proxmox VE took the move but named no task to follow'
    return upid, None


PLANS = {'datastore-rescan': plan_rescan, 'datastore-grow': plan_grow, 'datastore-evacuate': plan_evacuate}
RUNNERS = {'datastore-rescan': run_rescan, 'datastore-grow': run_grow, 'datastore-evacuate': run_evacuate}
PARAMS = {op: _params for op in OPS}


# ---------------------------------------------------------------------------
# the status: sizes and slots of the managed datastores
# ---------------------------------------------------------------------------

TITLES = {
    # emitted by ocfs2_eval._datastore_health from core/ocfs2_fill.py's figure
    'fill_locked': 'OCFS2 datastore at its fill limit',
    'lun_smaller_than_filesystem': 'LUN smaller than its OCFS2 filesystem',
    'lun_size_differs': 'Nodes see the LUN in different sizes',
    'min_size_drift': 'Datastore size on a node is out of date',
    'slots_too_few': 'Fewer node slots than domain nodes',
    'slots_no_spare': 'No spare node slot',
}
INFO_TITLES = {'lun_grown': 'LUN larger than its filesystem'}


def items(look):
    """(items, unknown, view, carry) of the sizes and slots of every datastore of a managed
    domain: the map each node sees against the row, MIN_SIZE in each node's conf, and the slots
    against the domain's nodes. view: {storeid: {lun_size_bytes, can_grow}} for the status."""
    out, unknown, view = [], [], {}
    if not look.managed:
        return out, unknown, view, {}
    count = len(look.domain.get('nodes') or {})
    for ds in look.domain.get('datastores') or []:
        sid, w, size = ds.get('storeid'), ds.get('wwid'), ds.get('size_bytes')
        if not isinstance(size, int) or not w:
            continue
        view[sid] = {'lun_size_bytes': None, 'can_grow': False}
        maps = {}
        for n, p in sorted(look.readable.items()):
            bd = p.get('blockdev') or {}
            if bd.get('state') != 'ok':
                unknown.append(ocfs2_eval._unknown(n, f'LUN size of {sid}', bd.get('error')))
                continue
            got = (bd.get('maps') or {}).get(w)
            if got and isinstance(got.get('size_bytes'), int):
                maps[n] = got['size_bytes']
            ms = _min_size(p, sid)
            if ms is not None and ms != size:
                out.append(ocfs2_eval.item('min_size_drift', 'warning',
                                           f'{n} keeps {FL._gib(ms)} as the size of {sid}, PegaProx {FL._gib(size)}: '
                                           f'"Grow" puts the node in line.', node=n, storage=sid))
        for n, b in sorted(maps.items()):
            if b < size:
                out.append(ocfs2_eval.item('lun_smaller_than_filesystem', 'critical',
                                           f'{n} sees the LUN of {sid} with {FL._gib(b)}, less than its filesystem of '
                                           f'{FL._gib(size)}: the node will not mount it again.', node=n, storage=sid))
        if len(set(maps.values())) > 1:
            out.append(ocfs2_eval.item('lun_size_differs', 'warning',
                                       f'The nodes see the LUN of {sid} in different sizes ('
                                       + ', '.join(f'{n} {FL._gib(b)}' for n, b in sorted(maps.items()))
                                       + '): rescan it.', storage=sid))
        elif maps and len(maps) == len(look.readable) and min(maps.values()) >= size + GROW_MIN_BYTES:
            out.append(ocfs2_eval.item('lun_grown', 'info',
                                       f'The LUN of {sid} has {FL._gib(min(maps.values()) - size)} more than its '
                                       f'filesystem.', storage=sid, lun_size_bytes=min(maps.values())))
            view[sid]['can_grow'] = True
        if maps:
            view[sid]['lun_size_bytes'] = max(maps.values())
        slots = ds.get('slots')
        if isinstance(slots, int) and count:
            if slots < count:
                out.append(ocfs2_eval.item('slots_too_few', 'critical',
                                           f'{sid} has {slots} node slot(s) for {count} nodes: a node past them cannot '
                                           f'mount it.', storage=sid))
            elif slots == count:
                out.append(ocfs2_eval.item('slots_no_spare', 'warning',
                                           f'{sid} has as many node slots as the domain has nodes: another node cannot '
                                           f'mount it before the slots are raised.', storage=sid))
    return out, unknown, view, {}


def public(view):
    """The sizes are numbers of storage.view; nothing names a LUN."""
    return {sid: {'lun_size_bytes': v.get('lun_size_bytes'), 'can_grow': bool(v.get('can_grow'))}
            for sid, v in (view or {}).items() if isinstance(v, dict)}


def status_fields(cluster_id, views):
    """What the status route adds to each datastore of the domain views: the fill level the
    way the lock counts it (core/ocfs2_fill.py: fill_limit, effective_pct, locked,
    reserve_bytes; None while it is not known) and the LUN under it from the last look
    (lun_size_bytes, the largest map a node sees, and can_grow). Never raises."""
    from pegaprox.core import ocfs2_fill
    try:
        lv = ocfs2_fill.levels(None, cluster_id) or {}
        for v in views:
            sizes = (v.get('views') or {}).get(__name__.rsplit('.', 1)[-1]) or {}
            for ds in v.get('datastores') or []:
                st = lv.get(ds.get('storeid')) or {}
                known = bool(st) and not st.get('unknown')
                size = sizes.get(ds.get('storeid')) or {}
                ds.update(fill_limit=st.get('limit'), effective_pct=st.get('effective_pct') if known else None,
                          locked=bool(st.get('locked')) if known else None,
                          reserve_bytes=st.get('reserve') if known else None,
                          lun_size_bytes=size.get('lun_size_bytes'), can_grow=bool(size.get('can_grow')))
    except Exception as e:
        log.warning(f"[OCFS2] fill and size of the datastores of {cluster_id}: {type(e).__name__}: {e}")
