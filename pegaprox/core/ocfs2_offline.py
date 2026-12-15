# -*- coding: utf-8 -*-
"""Offline work on an OCFS2 datastore: a filesystem check and more node slots - MK Dec 2026

Both take the datastore down on every node of the domain at once, under a hold in its
<storeid>.conf: OFFLINE=fsck or slots, an id of 16 hex digits, the time, how fsck runs and on
which node, whether PegaProx mounts it again, and the PVE storages the job switched off. Its
mount unit is disabled and the volume unmounted everywhere; the mount unit, the gate and the
retry timer leave a held datastore alone, and the status reads it as offline on purpose
instead of missing.

  datastore-fsck   fsck.ocfs2 through pegaprox-ocfs2-fsck@<storeid> on one node, check
                   (-fn, changes nothing) or repair (-fy). The job waits FSCK_JOB_WAIT_S for
                   it. A run that takes longer goes on without the job, the domain claim goes
                   free, and the status loop mounts the datastore once the node keeps a clean
                   result of this very hold (follow()). The hold and the result live on the
                   nodes, which stay the authority; nothing of it goes into the database.
  datastore-slots  tunefs.ocfs2 -N on one node, then the same unit in check mode, and the
                   datastore back. The guests on it are shut down through Proxmox VE first
                   when the admin asks for it, and started again at the end.

Neither a repair nor a slot change runs on a datastore whose LUN is a heartbeat region
(offline_needs_region_move): the region moves off it first, in a planned job of its own. A
check does (FSCK_CHECK_ON_REGION_OK): fsck.ocfs2 -n only reads. A run that stops halfway leaves the
hold in place. "Check filesystem" works on a held datastore too, and a repair that ends clean
brings it back; a mount with release takes it back without one. A slot change asked again
with the same count after one that stopped takes its hold over and skips the tunefs that
already ran (slots_resume); after a check that found errors only a repair goes on.

The status loop calls follow(); the routes are in api/ocfs2.py.
"""

import logging
import re
import secrets
import time
from urllib.parse import quote

from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_files, ocfs2_flows as FL, ocfs2_jobs, ocfs2_probe, ocfs2_state
from pegaprox.core import ocfs2_steps
from pegaprox.background import ocfs2_health

log = logging.getLogger(__name__)

OPS = ('datastore-fsck', 'datastore-slots')
BLOCKERS = frozenset()
# both take the datastore offline and change the filesystem or may: the password, always
NO_PASSWORD = ()

# fsck of a volume that heartbeats as a global region: a check reads only, and six of them on
# a live region in the lab changed nothing and left the heartbeat alone; a repair may rewrite
# system inodes while o2hb writes into the same volume, and stays refused until it is tested
FSCK_CHECK_ON_REGION_OK = True
FSCK_ON_REGION_OK = False
FSCK_POLL_S = 15
FSCK_JOB_WAIT_S = 600
# how long a started unit may show neither a run nor a result of its hold before the job
# takes it as one that never started
FSCK_START_GRACE_S = 60
# a node whose fsck status cannot be read gets a new login this often: a reboot of the fsck
# node breaks the job's login, which never comes back by itself
FSCK_RELOGIN_S = 30
SLOTS_MIN = 2
GUESTS_NAMED = 20
GUEST_SHUTDOWN_S = 300
GUEST_STOP_WAIT_S = 330
GUEST_POLL_S = 5
GUEST_BATCH = 8
_FLAG = {'0': False, '1': True}
_SLOTS_RX = re.compile(r'[0-9]{1,3}')
_HA_SID = re.compile(r'^(?:vm|ct):([0-9]{1,9})$')

# what each fsck exit means to a run of a mode: fsck.ocfs2 exits 0 for a clean volume, 1 for
# errors it corrected, 4 for errors left as they are, 8 and up when it could not finish. The
# exit is not all of it: 1.8.8 exits 0 after a check that declined fixes, too, and the
# verdict reads the problems the node script counted (ocfs2_eval.fsck_verdict)
CLEAN_RC = {'check': (0,), 'repair': (0, 1)}


# ---------------------------------------------------------------------------
# params
# ---------------------------------------------------------------------------

def fsck_params(storeid, mode='check', node=None, remount=True):
    """The params of a check, the same from the plan's query and from the POST body; raises
    FL.ParamError with the route's text."""
    if not isinstance(storeid, str) or not ocfs2_state.STOREID_RE.fullmatch(storeid):
        raise FL.ParamError('storeid: a storage id')
    if mode not in ocfs2_files.FSCK_MODES:
        raise FL.ParamError("mode: 'check' or 'repair'")
    if node == '':
        node = None
    if node is not None and (not isinstance(node, str) or not ocfs2_state.NODE_RE.fullmatch(node)):
        raise FL.ParamError('node: a node name, or none for the node PegaProx picks')
    if not isinstance(remount, bool):
        raise FL.ParamError('remount: true or false')
    return {'storeid': storeid, 'mode': mode, 'node': node, 'remount': remount}


def slots_params(storeid, slots, stop_guests=False):
    if not isinstance(storeid, str) or not ocfs2_state.STOREID_RE.fullmatch(storeid):
        raise FL.ParamError('storeid: a storage id')
    if type(slots) is not int or not SLOTS_MIN <= slots <= ocfs2_state.SLOTS_MAX:
        raise FL.ParamError(f'slots: a whole number from {SLOTS_MIN} to {ocfs2_state.SLOTS_MAX}')
    if not isinstance(stop_guests, bool):
        raise FL.ParamError('stop_guests: true or false')
    return {'storeid': storeid, 'slots': slots, 'stop_guests': stop_guests}


def _query_fsck(args):
    raw = args.get('remount')
    return fsck_params(args.get('storeid'), args.get('mode', 'check'), args.get('node'),
                       True if raw is None else _FLAG.get(raw, raw))


def _query_slots(args):
    raw, stop = args.get('slots'), args.get('stop_guests')
    slots = int(raw) if isinstance(raw, str) and _SLOTS_RX.fullmatch(raw) else raw
    return slots_params(args.get('storeid'), slots, False if stop is None else _FLAG.get(stop, stop))


# ---------------------------------------------------------------------------
# what both plans read
# ---------------------------------------------------------------------------

_item = FL._item
_PARTS = ('mounts', 'pp_conf', 'units', 'configfs', 'cluster_conf', 'fs_state', 'blockdev', 'multipath')


def _datastore(p, d, sid):
    ds = next((s for s in d['datastores'] if s['storeid'] == sid), None)
    if ds is None:
        p.add(_item('no_datastore', 'refusal', f'{sid} is no datastore of the domain.'))
    return ds


def _readable_all(p, nodes, probes, what):
    """node_unreadable for every node that does not tell what the work rests on. Work on an
    OCFS2 that is still mounted anywhere damages it, and a node that does not answer may be
    the one that has it mounted."""
    for n in nodes:
        pr = probes.get(n) or {}
        if not pr.get('readable'):
            p.add(_item('node_unreadable', 'refusal',
                        f"{n} could not be read ({pr.get('error') or 'no answer'}): {what} of an OCFS2 that is "
                        f"mounted anywhere damages it. For a node that is dead, remove it from the domain first.", n))
            continue
        bad = [s for s in _PARTS if (pr.get(s) or {}).get('state') != 'ok']
        if not bad and not (pr['units'].get('fsck_known') and pr['units'].get('instances_known')):
            bad = ['the units of the datastore']
        if bad:
            p.add(_item('node_unreadable', 'refusal', f"{n}: {', '.join(bad)} could not be read, and {what} needs "
                                                      f"every node to tell.", n))


def _uuid(ds):
    return ocfs2_state.canonical_uuid(ds.get('fs_uuid')) or ''


def _region_nodes(ds, probes, nodes):
    """The nodes whose configfs runs the datastore's volume as a heartbeat region."""
    uuid = _uuid(ds)
    return sorted(n for n in nodes if (probes.get(n) or {}).get('readable')
                  and (probes[n].get('configfs') or {}).get('state') == 'ok'
                  and any(uuid in (c.get('regions') or {}) for c in probes[n]['configfs']['clusters'].values()))


def _carries_region(d, ds, probes, nodes):
    return ds['wwid'] in {r['wwid'] for r in d.get('regions') or ()} or bool(_region_nodes(ds, probes, nodes))


def _region_refusal(p, d, ds, probes, nodes, gated=True, mode=None):
    """offline_needs_region_move when the datastore's LUN heartbeats as a region, as the
    database has it or as configfs of any node runs it. gated: FSCK_ON_REGION_OK lifts it,
    and FSCK_CHECK_ON_REGION_OK for a check (mode 'check')."""
    if gated and (FSCK_ON_REGION_OK or (mode == 'check' and FSCK_CHECK_ON_REGION_OK)):
        if not FSCK_ON_REGION_OK and _carries_region(d, ds, probes, nodes):
            p.add(_item('fsck_check_on_region', 'info',
                        f"{ds['storeid']} carries a heartbeat region: the check runs, but a repair is refused until "
                        f"the region moves, so a check that finds problems leaves it offline until it is mounted "
                        f"with release or its region moves and a repair runs."))
        return
    where = _region_nodes(ds, probes, nodes)
    if ds['wwid'] in {r['wwid'] for r in d.get('regions') or ()} or where:
        p.add(_item('offline_needs_region_move', 'refusal',
                    f"{ds['storeid']} carries a heartbeat region of the domain"
                    + (f" (running on {', '.join(where)})" if where else '')
                    + ": set its heartbeat preference to Never and run Rebalance regions first, so the region "
                      "moves off it in a job of its own."))


def _recovery(p, ds, probes, nodes):
    uuid = _uuid(ds)
    for n in nodes:
        fs = (probes.get(n) or {}).get('fs_state') or {}
        vol = (fs.get('volumes') or {}).get(uuid) if fs.get('state') == 'ok' else None
        if vol and vol.get('recovery_nodes'):
            p.add(_item('recovery_running', 'refusal',
                        f"{ds['storeid']} on {n} is recovering node(s) "
                        f"{', '.join(map(str, vol['recovery_nodes']))}; wait until that has ended.", n))


def _numbers(d):
    return {n['node']: n['number'] for n in d['nodes']}


def _pick_node(p, d, probes, nodes, asked, what):
    """The node the work runs on: the one asked for, else the one with the lowest o2cb number
    that runs the domain as the database has it and sees every LUN of the domain on two
    paths, one at worst. A node that does not fit refuses (fsck_node_unfit)."""
    gen, _o2, _cfs = FL._expected(d)
    luns = list(dict.fromkeys([r['wwid'] for r in d.get('regions') or ()] + [s['wwid'] for s in d['datastores']]))
    fit, why = {}, {}
    for n in nodes:
        pr = probes.get(n) or {}
        cfs, cc, mp = pr.get('configfs') or {}, pr.get('cluster_conf') or {}, pr.get('multipath') or {}
        if not pr.get('readable'):
            why[n] = 'it could not be read'
        elif cfs.get('state') != 'ok' or d['name'] not in (cfs.get('clusters') or {}):
            why[n] = 'o2cb does not run the domain on it'
        elif cc.get('state') != 'ok' or cc.get('sha256') != gen:
            why[n] = 'its cluster.conf is not the one of the domain'
        elif mp.get('state') != 'ok':
            why[n] = 'its multipath maps could not be read'
        else:
            devs = {x['wwid']: x for x in mp.get('devices') or ()}
            worst = min((devs[w]['active_paths'] if w in devs else 0) for w in luns) if luns else 0
            if worst < 1:
                why[n] = 'a LUN of the domain has no active path on it'
            else:
                fit[n] = worst
    if asked is not None:
        if asked not in nodes:
            p.add(_item('fsck_node_unfit', 'refusal', f'{asked} is no node of the domain.', asked))
            return None
        if asked in why:
            p.add(_item('fsck_node_unfit', 'refusal', f'{what} cannot run on {asked}: {why[asked]}.', asked))
            return None
        return asked
    num = _numbers(d)
    for floor in (2, 1):
        best = sorted((num.get(n, 999), n) for n, paths in fit.items() if paths >= floor)
        if best:
            return best[0][1]
    p.add(_item('fsck_node_unfit', 'refusal', f'No node of the domain can run {what}: '
                + '; '.join(f'{n}: {w}' for n, w in sorted(why.items())) + '.'))
    return None


def _mounted_on(nodes, probes, sid):
    mp = ocfs2_files.mountpoint(sid)
    return sorted(n for n in nodes if (probes.get(n) or {}).get('readable')
                  and (probes[n].get('mounts') or {}).get('state') == 'ok'
                  and any(m['target'] == mp for m in probes[n]['mounts']['mounts']))


def _units_enabled(nodes, probes, sid):
    """The nodes whose mount unit of `sid` is enabled; a job that disables it enables it again
    there and nowhere else."""
    out = []
    for n in nodes:
        inst = (((probes.get(n) or {}).get('units') or {}).get('instances') or {}).get(sid) or {}
        if inst.get('enabled') == 'enabled':
            out.append(n)
    return sorted(out)


def _guests(p, ds, storages):
    """{vmid: {'vmid', 'name', 'node', 'type', 'status', 'lock', 'ha'}} of the guests with a
    volume on a storage under the datastore's mount, unused disks and snapshots included, and
    the storages there. None, with refusals, when that cannot be told."""
    mgr, reads, sid = p.ctx['mgr'], p.ctx['reads'], ds['storeid']
    on = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(sid)])
    sids = sorted(on) or [sid]
    listed = reads.list('/cluster/resources?type=vm')
    if listed is None:
        p.add(_item('refs_unreadable', 'refusal', 'The guests of the cluster could not be listed.'))
        return None, sids
    if len(listed) > FL.GUESTS_MAX:
        p.add(_item('refs_unreadable', 'refusal', f'The cluster has more than {FL.GUESTS_MAX} guests to check.'))
        return None, sids
    hits, unread = FL._guest_refs(mgr, listed, set(sids))
    if unread:
        p.add(_item('refs_unreadable', 'refusal', f"The configs of {len(unread)} guest(s) could not be read, the "
                                                  f"first: {unread[0]}."))
        return None, sids
    by_id = {ocfs2_health._vmid(g.get('vmid')): g for g in listed}
    out = {}
    for vmid in sorted(hits):
        g = by_id.get(vmid) or {}
        out[vmid] = {'vmid': vmid, 'name': str(g.get('name') or '')[:64], 'node': g.get('node'),
                     'type': g.get('type'), 'status': g.get('status') or 'unknown',
                     'lock': str(g.get('lock') or '')[:32], 'ha': str(g.get('hastate') or '')[:32]}
    return out, sids


def _named(vmids):
    vmids = sorted(vmids)
    more = len(vmids) - GUESTS_NAMED
    return ', '.join(str(v) for v in vmids[:GUESTS_NAMED]) + (f' and {more} more' if more > 0 else '')


def _ha_started(p, guests):
    """The guests with disks there whose HA resource wants them started: HA would start one
    on the datastore while it is offline. None when the HA resources could not be read."""
    res = p.ctx['reads'].list('/cluster/ha/resources')
    if res is None:
        p.add(_item('refs_unreadable', 'refusal', 'The HA resources could not be read.'))
        return None
    out = []
    for r in res:
        m = _HA_SID.match(str(r.get('sid') or ''))
        # an HA resource without a state is a started one
        if m and int(m.group(1)) in guests and str(r.get('state') or 'started') == 'started':
            out.append(int(m.group(1)))
    return sorted(out)


def _backups_affected(p, guests):
    jobs = p.ctx['reads'].list('/cluster/backup')
    if jobs is None:
        p.add(_item('backup_jobs_affected', 'warning', 'The backup jobs could not be read: a job that backs up a '
                                                       'guest with a disk there fails while the datastore is offline.'))
        return
    hit = []
    for b in jobs:
        if str(b.get('enabled', 1)) in ('0', 'False', 'false'):
            continue
        ids = {int(x) for x in re.findall(r'[0-9]{1,9}', str(b.get('vmid') or ''))}
        skip = {int(x) for x in re.findall(r'[0-9]{1,9}', str(b.get('exclude') or ''))}
        if (str(b.get('all', 0)) in ocfs2_eval.TRUE and set(guests) - skip) or ids & set(guests) or b.get('pool'):
            hit.append(str(b.get('id') or '?')[:64])
    if hit:
        p.add(_item('backup_jobs_affected', 'warning',
                    f"The backup job(s) {', '.join(sorted(hit))} may back up a guest with a disk on the datastore; "
                    f"such a backup fails while it is offline."))


def _storages_now(storages, sids, before):
    """(reenable, disable): the storages the hold switches on again at the end - those an
    earlier hold switched off and those enabled now - and the ones this job switches off."""
    by_id = {e.get('storage'): e for e in storages or ()}
    disable = sorted(s for s in sids if s in by_id and not ocfs2_eval.storage_disabled(by_id[s]))
    kept = [s for s in before if s in by_id]
    return sorted(set(kept) | set(disable)), disable


def _hold_of(d, ds, off):
    """The hold of offline_of() as datastore_conf takes it, to write it back on a rollback; None
    when the nodes hold one that cannot be written back as it is."""
    if not off or not off['held']:
        return None
    hold = {'reason': off['reason'], 'id': off['id'], 'since': off['since'], 'mode': off['mode'],
            'node': off['node'], 'remount': off['remount'], 'reenable': list(off['reenable'])}
    try:
        ocfs2_files.datastore_files(d['name'], ds, offline=hold)
    except ocfs2_files.Ocfs2FilesError:
        return None
    return hold


def _unit_states(nodes, probes, sid):
    return {n: (((probes.get(n) or {}).get('units') or {}).get('fsck_units') or {}).get(sid, {}).get('active')
            for n in nodes}


def _common(p, d, ds, nodes, online, storages, cnodes, what):
    """The probe and the refusals the check and the slot change share; (probes, readable)."""
    probes = FL._probe(p.ctx['mgr'], nodes, online, full=False)
    _readable_all(p, nodes, probes, what)
    FL._domain_sound(p, d, probes, storages, cnodes)
    FL.scripts_refusals(p, probes, nodes, what)
    _recovery(p, ds, probes, nodes)
    FL._mountpoint_free(p, nodes, probes, ds['storeid'], ds['wwid'])
    return probes, {n: pr for n, pr in probes.items() if pr.get('readable')}


def _offline_steps(p, sid, disable, node, reenable):
    if len(reenable) > ocfs2_files.REENABLE_MAX:
        # the hold keeps what to enable again, and the nodes take at most so many
        p.add(_item('storages_too_many', 'refusal',
                    f"{len(reenable)} PVE storages sit on the mount of {sid}; the offline hold keeps at most "
                    f"{ocfs2_files.REENABLE_MAX} to enable again."))
    if disable:
        p.step('storage-off', f"Disable the storages on the mount in Proxmox VE: {', '.join(disable)}")
    p.step('offline', f'Write the offline hold into {ocfs2_files.datastore_conf_path(sid)} on every node')
    p.step('unit-off', f'Disable pegaprox-ocfs2@{sid} on every node, so neither the gate nor the retry timer '
                       f'mounts it')
    p.step('unmount', f'Unmount {sid} on every node (a busy mount stops the job, nothing is killed)')
    p.step('free', f'Check that no node uses the volume any more; on {node} also the slot map on the LUN')


# ---------------------------------------------------------------------------
# datastore-fsck
# ---------------------------------------------------------------------------

def _plan_fsck(p, reaches):
    got = FL._plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    sid, mode, remount = p.params['storeid'], p.params['mode'], p.params['remount']
    ds = _datastore(p, d, sid)
    if ds is None:
        return
    probes, readable = _common(p, d, ds, nodes, online, storages, cnodes, 'a filesystem check')
    off = ocfs2_eval.offline_of(ds, readable)
    held = bool(off and off['held'])
    if off and off['running']:
        p.add(_item('fsck_running', 'refusal', f"fsck runs on {', '.join(off['running'])} for {sid} already."))
    elif off and off['differs']:
        p.add(_item('offline_state_differs', 'refusal',
                    f"The nodes hold {sid} offline differently ({', '.join(off['on'])} with a hold"
                    + (f", {', '.join(off['without'])} without" if off['without'] else '') + '): bring it back on '
                    'every node first with Mount (with release where fsck did not end clean for that hold).'))
    elif held and _hold_of(d, ds, off) is None:
        p.add(_item('offline_state_unknown', 'refusal',
                    f"The hold the nodes keep for {sid} cannot be read whole, so a check could not put it back if it "
                    f"stopped early: look at {ocfs2_files.datastore_conf_path(sid)} on {', '.join(off['on'])}."))
    elif held:
        res = off['result'] or {}
        last = (f"the last run {ocfs2_eval.fsck_said(off['rc'], off['problems'], off['fixed'], off['mode'])}"
                if off['rc'] is not None and off.get('problems') else
                f"the last run ended with exit {off['rc']}" if off['rc'] is not None else
                f"the last run was {str(res.get('STATE')).lower()}" if res.get('STATE') else 'no run of it ended')
        if off.get('own_errors'):
            last += f", and {ocfs2_eval.own_said(off['own_errors'])}"
        p.add(_item('datastore_offline', 'info', f"{sid} is held offline for {off['reason']} already; {last}. The "
                                                 f"check takes it over with a hold of its own."))
    _region_refusal(p, d, ds, probes, nodes, mode=mode)
    node = _pick_node(p, d, probes, nodes, p.params['node'], 'fsck')
    guests, sids = _guests(p, ds, storages)
    if guests is not None:
        running = [v for v, g in guests.items() if g['status'] != 'stopped']
        if running:
            p.add(_item('guests_running', 'refusal',
                        f"Guests with a disk on {sid} still run: {_named(running)}. Shut them down, or move their "
                        f"disks, first."))
        want = _ha_started(p, guests)
        if want:
            p.add(_item('ha_wants_started', 'refusal',
                        f"HA wants guest(s) {_named(want)} started, and would start them on the offline datastore: "
                        f"set their HA state to stopped first."))
        _backups_affected(p, guests)
    p.add(_item('fsck_duration_unknown', 'info',
                'How long fsck.ocfs2 takes depends on the size and the files of the volume; a run that takes longer '
                f'than {FSCK_JOB_WAIT_S // 60} minutes goes on after the job, and PegaProx mounts the datastore once '
                f'it ends clean.'))
    before = off['reenable'] if held else []
    reenable, disable = _storages_now(storages, sids, before)
    mounted = _mounted_on(nodes, probes, sid)
    p.ctx.update(datastore=ds, nodes=nodes, node=node, mounted=mounted, reenable=reenable, disable=disable,
                 hold_before=_hold_of(d, ds, off), enabled=[] if held else _units_enabled(nodes, probes, sid))
    p.facts.update(storeid=sid, mode=mode, node=node, remount=remount, storages=sids, size_bytes=ds['size_bytes'],
                   mounted_on=mounted, guests_stopped=sorted(guests or ()),
                   offline=ocfs2_eval.offline_view(off) if held else None)
    p.basis.update(mounted=mounted, node=node, reenable=reenable, disable=disable,
                   offline=[off['on'], off['id'], off['clean'], off['rc'], off['running'], off['reenable']] if off
                   else None, fsck_units=_unit_states(nodes, probes, sid),
                   guests=[[v, g['status'], g['node']] for v, g in sorted((guests or {}).items())],
                   enabled=p.ctx['enabled'])
    if mode == 'repair':
        # a repair writes the filesystem: the whole storeid, typed (as for a slot change)
        p.type_text = [sid]
    _offline_steps(p, sid, disable, node or '?', reenable)
    p.step('fsck', f"Start fsck.ocfs2 -f {'-y' if mode == 'repair' else '-n'} on {node or '?'} through "
                   f"pegaprox-ocfs2-fsck@{sid} and wait up to {FSCK_JOB_WAIT_S // 60} minutes for it")
    if remount:
        p.step('mount', f'Once fsck ends clean: lift the hold, enable the unit, mount {sid} on every node, probe it')
        if reenable:
            p.step('storage-on', f"Enable the storages again: {', '.join(reenable)}")


def run_fsck(run, plan):
    mgr, d, ds = plan.ctx['mgr'], plan.ctx['domain'], plan.ctx['datastore']
    sid, mode, node, remount = ds['storeid'], plan.params['mode'], plan.ctx['node'], plan.params['remount']
    hold = {'reason': 'fsck', 'id': secrets.token_hex(8), 'since': int(time.time()), 'mode': mode, 'node': node,
            'remount': remount, 'reenable': list(plan.ctx['reenable'])}
    trail = FL._Trail(run)
    step, shells = 'login', {}
    what = f"OCFS2 datastore {sid} of domain {d['name']}"
    began = FL._mono()
    try:
        shells = FL._open(run, mgr, plan.ctx['nodes'])
        step = 'offline'
        _take_offline(run, trail, shells, plan, hold)
        step = 'fsck'
        out = _check(run, trail, shells, ds, hold, rollback=True, mgr=mgr)
        rc = out['rc']
        took = f'{int(FL._mono() - began)} s'
        how = f'{mode} on {node}, hold {hold["id"]}'
        if out['kind'] == 'running':
            text = (f"fsck runs on {node} since {_when(hold['since'])}; PegaProx mounts {sid} again when it ends "
                    f"cleanly" if remount else f"fsck runs on {node} since {_when(hold['since'])}; {sid} stays "
                                               f"offline after it")
            run.log('result', 'ok', text)
            _audit(run, f'{what}: fsck ({how}) runs on past the job; {text}')
            run.finish('done')
            return
        if out['clean']:
            said = ocfs2_eval.fsck_said(rc, out.get('problems'), out.get('fixed'), mode)
            if remount:
                step = 'mount'
                why = _not_back_yet(run, mgr, sid)
                if why:
                    text = (f'fsck {said}; {sid} stays offline under its hold, as the mount after it waits: {why} '
                            f'PegaProx mounts it once that is put right')
                    run.log('result', 'warning', text)
                    _audit(run, f'{what}: fsck ({how}) {said} after {took}; {text}')
                    run.finish('partial', nodejobs.short(text, ocfs2_state.MESSAGE_MAX))
                    return
                step = 'login'
                shells = _fresh_logins(run, trail, mgr, plan.ctx['nodes'], shells, sid, said)
                step = 'mount'
                FL._bring_back(run, trail, shells, d, ds, hold['reenable'])
                run.log('result', 'ok', f'fsck {said}; {sid} is back on every node')
                _audit(run, f'{what}: fsck ({how}) {said} after {took}; mounted again')
            else:
                run.log('result', 'ok', f'fsck {said}; {sid} stays offline as asked: mount it when you are done')
                _audit(run, f'{what}: fsck ({how}) {said} after {took}; stays offline')
            run.finish('done')
            return
        text = _unclean_text(out, mode, sid, node)
        run.log('result', 'failed', text)
        _audit(run, f'{what}: fsck ({how}) after {took}: {text}')
        run.finish('partial', nodejobs.short(text, ocfs2_state.MESSAGE_MAX))
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        FL._end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.datastore.fsck', what)
    except Exception as e:
        log.error(f"[OCFS2] fsck {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.fsck', what)
    finally:
        nodejobs.close_all(shells)


def _not_back_yet(run, mgr, sid):
    """Why the datastore may not come back right now, '' when it may: the refusals of the plan
    of the mount after a hold, made now. The domain was sound when the job started, but a node
    may have crashed and come back meanwhile, and the mount would hang on every node with it;
    the status loop mounts it once the plan goes through (follow())."""
    try:
        p = FL.make_plan('datastore-mount', run.cluster_id, mgr, {'storeid': sid})
    except FL.PlanError as e:
        return f'{e.message}.'
    return ' '.join(i['message'] for i in p.refusals[:3])


def _fresh_logins(run, trail, mgr, nodes, shells, sid, said):
    """New logins to every node right before the datastore comes back. A node that rebooted
    while the job waited for fsck broke its login, which never comes back by itself: the
    bring-back would lift the hold where the old logins still answer and fail on that node,
    and the nodes would disagree. Without a login to every node nothing is written: the hold
    stays on all of them next to the result of this run, and the status loop mounts it once
    every node answers (follow()), or Mount does."""
    trail.settled = (f'fsck {said}; {sid} stays offline under its hold until every node answers again, then '
                     f'PegaProx mounts it, or Mount does')
    nodejobs.close_all(shells)
    return FL._open(run, mgr, nodes)


def _when(epoch):
    return time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(epoch))


def _audit(run, text):
    FL._audit(run, 'ocfs2.datastore.slots' if run.kind == 'datastore-slots' else 'ocfs2.datastore.fsck', text)


def _unclean_text(out, mode, sid, node):
    rc, kind = out['rc'], out['kind']
    log_path = f'/var/log/pegaprox/ocfs2-fsck-{sid}.log'
    if kind == 'done' and mode == 'check' and out.get('problems') and rc in (0, 1):
        return (f"fsck {ocfs2_eval.fsck_said(rc, out['problems'], out.get('fixed'), 'check')}: {sid} stays offline; "
                f"run a repair, or mount it with release. The log is {log_path} on {node}.")
    if kind == 'done' and out.get('own_unread') and rc in (0, 1):
        # MK Dec 2026 - the log could not be read for the errors fsck.ocfs2 prints of its own:
        # whether that check found none is not known, so nothing is mounted on its word
        return (f"fsck {ocfs2_eval.fsck_said(rc, out.get('problems'), out.get('fixed'), mode)}, but its log could "
                f"not be read for errors fsck.ocfs2 printed of its own, so whether {sid} is sound is not told: it "
                f"stays offline; run Check filesystem on it again, or mount it with release. The log is {log_path} "
                f"on {node}.")
    if kind == 'done' and out.get('own_errors') and rc in (0, 1):
        # a repair that ends as if all went well, but with an error of fsck.ocfs2 itself: the
        # check that follows tells, and brings it back when it finds nothing
        way = ('run a repair, or mount it with release' if mode == 'check' else
               'run Check filesystem on it (a check, which changes nothing), and PegaProx mounts it again once the '
               'check finds nothing and logs no such error')
        return (f"fsck {ocfs2_eval.fsck_said(rc, out.get('problems'), out.get('fixed'), mode)}, but "
                f"{ocfs2_eval.own_said(out['own_errors'])} besides the problems it asked about, so whether {sid} is "
                f"sound is not told: it stays offline; {way}. The log is {log_path} on {node}.")
    if kind == 'stopped':
        return (f'The unit was stopped before fsck ended (exit {rc}): {sid} stays offline; run the '
                + ('check' if mode == 'check' else 'repair') + ' again.')
    if kind == 'lost':
        return (f'fsck on {node} ended without writing its result (killed, or the node went down): {sid} stays '
                f'offline; run it again.')
    if rc is not None and rc >= 8:
        return (f'fsck could not finish (exit {rc}): {sid} stays offline. The log is {log_path} on {node}; open a '
                f'support bundle.')
    if mode == 'check':
        return f'fsck found errors (exit {rc}): {sid} stays offline; run a repair.'
    return (f'fsck could not fix every error (exit {rc}): {sid} stays offline. The log is {log_path} on {node}; '
            f'open a support bundle.')


# ---------------------------------------------------------------------------
# taking the datastore down and running the unit
# ---------------------------------------------------------------------------

def _storages_back(mgr, sids):
    def fn():
        bad = []
        for s in list(sids):
            ok, why = FL._pve_write(mgr, 'PUT', f"/storage/{quote(s, safe='')}", {'delete': 'disable'})
            if not ok:
                bad.append(f'{s}: {why}')
        if bad:
            raise nodejobs.StepFailed('rollback', 'storages: ' + '; '.join(bad))
    return fn


def _undo_offline(run, shells, nodes, sid, back, done):
    """The datastore as it was before the job took it down, in the order that works: the conf
    first (a mount under a hold is refused), then the unit and the mount, each only where the
    job took it away."""
    unit = ocfs2_files.mount_unit(sid)

    def fn():
        bad = []
        res = FL._install(run, 'rollback', shells, nodes, files=back)
        bad += [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if done['units']:
            res = FL._on(shells, done['units'], ocfs2_steps.units(['daemon-reload', f'enable:{unit}']))
            bad += [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if done['unmounted']:
            res = FL._on(shells, done['unmounted'], ocfs2_steps.mount(sid))
            bad += [f"{n}: {r.get('error')}" for n, r in sorted(res.items()) if not r.get('ok')]
        if bad:
            raise nodejobs.StepFailed('rollback', f'{sid} back as it was: ' + '; '.join(bad))
    return fn


def _on_each(shells, calls):
    """{node: result} of a call of its own on each node of `calls`."""
    nodes = [n for n in calls if n in shells]
    if not nodes:
        return {}
    each = max(c.timeout for c in calls.values())
    got = nodejobs.per_node({n: shells[n] for n in nodes}, lambda s: ocfs2_steps.run(s, calls[s.node]), each + 30)
    return {n: got.get(n) if isinstance(got.get(n), dict) else
            {'step': calls[n].step, 'ok': False, 'status': None, 'error': 'no answer in time', 'log': []} for n in nodes}


def _take_offline(run, trail, shells, plan, hold):
    """storage-off, offline, unit-off, unmount and free on every node of the domain. One undo
    takes it all back, in the order that works, after the storages' own."""
    mgr, d, ds = plan.ctx['mgr'], plan.ctx['domain'], plan.ctx['datastore']
    nodes, sid = plan.ctx['nodes'], ds['storeid']
    unit = ocfs2_files.mount_unit(sid)
    done = {'storages': [], 'units': [], 'unmounted': []}
    if plan.ctx['disable']:
        run.check('storage-off')
        trail.add('storages enabled again', _storages_back(mgr, done['storages']))
        for s in plan.ctx['disable']:
            ok, why = FL._pve_write(mgr, 'PUT', f"/storage/{quote(s, safe='')}", {'disable': 1})
            if not ok:
                raise nodejobs.StepFailed('storage-off', f'The storage {s} could not be disabled: {why}')
            done['storages'].append(s)
        run.log('storage-off', 'ok', f"Storages disabled: {', '.join(done['storages'])}")

    run.check('offline')
    conf, _line = ocfs2_files.datastore_files(d['name'], ds, offline=hold)
    back, _line = ocfs2_files.datastore_files(d['name'], ds, offline=plan.ctx['hold_before'])
    trail.add(f'{sid} back as it was', _undo_offline(run, shells, nodes, sid, back, done))
    res = FL._install(run, 'offline', shells, nodes, files=conf)
    FL._require(run, 'offline', res, f"{ocfs2_files.datastore_conf_path(sid)} holds {sid} offline for "
                                     f"{hold['reason']} ({hold['id']})")

    run.check('unit-off')
    res = FL._on(shells, nodes, ocfs2_steps.units([f'disable:{unit}']))
    done['units'] = [n for n in FL._good(res) if n in plan.ctx['enabled']]
    FL._require(run, 'unit-off', res, f'{unit} disabled')

    run.check('unmount')
    res = FL._on(shells, nodes, ocfs2_steps.unmount(sid))
    done['unmounted'] = sorted(n for n, r in res.items() if r.get('ok') and not r.get('already'))
    busy = {n: r for n, r in res.items() if r.get('busy')}
    if busy:
        raise nodejobs.StepFailed('unmount', '; '.join(f"{n}: {r.get('error')}" for n, r in sorted(busy.items()))
                                  + '. Nothing was killed: stop what uses it, then try again')
    FL._require(run, 'unmount', res, f'{sid} unmounted')

    run.check('free')
    calls = {n: ocfs2_steps.fsck('free', sid, wwid=ds['wwid'], uuid=_uuid(ds), slotmap=n == hold['node'])
             for n in nodes}
    FL._require(run, 'free', _on_each(shells, calls), f'nothing uses {sid}, and the slot map on {hold["node"]} '
                                                      f'names no node')
    return done


def _result_rc(res):
    v = (res or {}).get('RC')
    return int(v) if isinstance(v, str) and v.isdigit() and len(v) <= 3 else None


def _relogin(run, mgr, shells, node):
    """A new login to `node` in place of the one in `shells`; False when it gives none."""
    try:
        fresh = FL._open(run, mgr, [node])
    except nodejobs.StepFailed:
        return False
    old = shells.get(node)
    shells[node] = fresh[node]
    if old is not None:
        try:
            old.close()
        except Exception:
            pass
    return True


def _check(run, trail, shells, ds, hold, rollback, mgr=None):
    """The fsck unit of `hold` started on its node and followed for up to FSCK_JOB_WAIT_S.
    Returns {'kind': 'done' | 'stopped' | 'lost' | 'running', 'rc', 'clean', 'result'}. A unit
    the node refused to start, or one that never ran (no run and no result of this hold after
    FSCK_START_GRACE_S), changed nothing: with rollback the trail comes back and StepFailed
    takes the datastore back up; without it (a slot change already ran tunefs) that is
    {'kind': 'never'}."""
    sid, node, oid = ds['storeid'], hold['node'], hold['id']
    run.check('fsck')
    FL._confirm('fsck', f'OCFS2 fsck of {sid}')
    saved = list(trail.undo)
    began = FL._mono()
    r = FL._on(shells, [node], ocfs2_steps.fsck('start', sid, offline_id=oid))[node]
    if r.get('status') == 'refused':
        if rollback:
            raise nodejobs.StepFailed('fsck', f"{node} did not start fsck: {r.get('error')}")
        return {'kind': 'never', 'rc': None, 'clean': False, 'result': None, 'why': r.get('error')}
    # from here fsck may run: nothing goes back up behind its back
    trail.undo = []
    trail.settled = f'fsck may run on {node}: {sid} stays offline until it has ended'
    if r.get('ok'):
        run.log('fsck', 'running', f"fsck.ocfs2 ({hold['mode']}) started on {node} for hold {oid}")
    else:
        run.log('fsck', 'warning', f"Whether fsck started on {node} is not told ({r.get('error')}); its status will")
    last, res, tried, unread = None, None, FL._mono(), 0
    while True:
        st = FL._on(shells, [node], ocfs2_steps.fsck('status', sid, offline_id=oid))[node]
        now = FL._mono()
        if not st.get('ok') and mgr is not None and now - tried >= FSCK_RELOGIN_S:
            tried = now
            if _relogin(run, mgr, shells, node):
                run.log('fsck', 'running', f'New login to {node}: its status could not be read on the old one')
                st = FL._on(shells, [node], ocfs2_steps.fsck('status', sid, offline_id=oid))[node]
                now = FL._mono()
        if st.get('ok'):
            unread = 0
            unit = st['unit']
            res = st['result'] if st.get('ours') else None
            state = (res or {}).get('STATE')
            said = (unit, state)
            if said != last:
                run.log('fsck', 'running', f'{node}: unit {unit}' + (f', result {state}' if state else ''))
                last = said
            if unit not in ocfs2_steps.FSCK_RUNNING:
                if state in ('done', 'refused', 'stopped'):
                    break
                if state == 'running':
                    # the unit ended and the wrapper never got to write the end: killed
                    return {'kind': 'lost', 'rc': None, 'clean': False, 'result': res}
                if res is None and now - began >= FSCK_START_GRACE_S:
                    why = f'{node} shows no run of fsck and no result of hold {oid}'
                    if rollback:
                        trail.undo, trail.settled = saved, None
                        raise nodejobs.StepFailed('fsck', f'fsck never started: {why}')
                    return {'kind': 'never', 'rc': None, 'clean': False, 'result': None, 'why': why}
        else:
            # MK Dec 2026 - one read that does not come through is no news: in the lab the first
            # read, in the second the unit started, came back cut once in a clean run and the next
            # one was whole. Two in a row are worth a warning, once per reason
            unread += 1
            if unread >= 2 and last != ('unread', st.get('error')):
                last = ('unread', st.get('error'))
                run.log('fsck', 'warning', f"The status of fsck on {node} could not be read: {st.get('error')}")
        if now - began >= FSCK_JOB_WAIT_S:
            return {'kind': 'running', 'rc': None, 'clean': None, 'result': res}
        FL._sleep(FSCK_POLL_S)
    state, rc = res.get('STATE'), _result_rc(res)
    if state == 'refused':
        why = f"fsck refused on {node}: {str(res.get('REASON') or 'see its log')[:ocfs2_probe.FSCK_REASON_MAX]}"
        if rollback:
            # the node script refuses before fsck.ocfs2 runs: nothing was changed
            trail.undo, trail.settled = saved, None
            raise nodejobs.StepFailed('fsck', why)
        return {'kind': 'never', 'rc': None, 'clean': False, 'result': res, 'why': why}
    # MK Dec 2026 - the unit counts only the problems fsck asked about; an error fsck.ocfs2
    # printed of its own (an internal logic failure) the status read from the whole log
    own = st.get('own_errors') if state == 'done' else None
    own_unread = bool(st.get('own_unread')) and state == 'done'
    clean, problems, fixed = ocfs2_eval.fsck_verdict(res, hold['mode'], own, own_unread)
    clean = bool(clean) and rc in CLEAN_RC.get(res.get('MODE') or hold['mode'], ())
    cosmetic = res.get('COSMETIC')
    if isinstance(cosmetic, str) and cosmetic.isdigit() and int(cosmetic):
        run.log('fsck', 'ok', f'fsck also listed {int(cosmetic)} item(s) of the kinds a datastore in use always '
                              f'shows (empty allocator chains, a directory without its index): no data at risk, '
                              f'they do not count')
    if own:
        named = list(st.get('own_lines') or ())
        more = f' (and {own - len(named)} more)' if own > len(named) else ''
        run.log('fsck', 'warning', f"{ocfs2_eval.own_said(own)} besides the problems it asked about: "
                                   f"{'; '.join(named) or 'see its log'}{more}")
    return {'kind': state, 'rc': rc, 'clean': clean, 'result': res, 'problems': problems, 'fixed': fixed,
            'own_errors': own, 'own_unread': own_unread}


# ---------------------------------------------------------------------------
# datastore-slots
# ---------------------------------------------------------------------------

def _fill(p, nodes, probes, sid):
    """(used, size) from the first df of the datastore that answered, None when none did."""
    mp = ocfs2_files.mountpoint(sid)
    for n in nodes:
        mt = (probes.get(n) or {}).get('mounts') or {}
        if mt.get('state') != 'ok':
            continue
        m = next((x for x in mt['mounts'] if x['target'] == mp), None)
        if m and m.get('check') == 'ok' and m.get('size_bytes'):
            return m['used_bytes'], m['size_bytes']
    return None


def _slots_hold(d, ds, off):
    """The hold an earlier slot change left behind when it stopped before its check ended, as
    a new one with the same count takes it over; None when there is none. A check of that
    hold that found errors leaves it to a repair."""
    if not off or not off['held'] or off['reason'] != 'slots' or off['running'] or off['differs'] \
            or off['unread'] or off['clean'] is False:
        return None
    return _hold_of(d, ds, off)


def _plan_slots(p, reaches):
    got = FL._plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    sid, want, stop = p.params['storeid'], p.params['slots'], p.params['stop_guests']
    ds = _datastore(p, d, sid)
    if ds is None:
        return
    probes, readable = _common(p, d, ds, nodes, online, storages, cnodes, 'a slot change')
    off = ocfs2_eval.offline_of(ds, readable)
    # tunefs on a volume that heartbeats is a second unknown on top of fsck: never
    _region_refusal(p, d, ds, probes, nodes, gated=False)
    node = _pick_node(p, d, probes, nodes, None, 'the slot change')
    sb = None
    if node:
        sb = FL._superblocks(p.ctx['mgr'], [node], ds['wwid']).get(node) or {}
        fs = sb.get('fs') or {}
        if not sb.get('ok') or not isinstance(sb.get('slots'), int) or fs.get('uuid') != _uuid(ds):
            p.add(_item('superblock_unreadable', 'refusal',
                        f"The superblock of {ds['wwid']} on {node} could not be read as {sid}"
                        f"{': ' + str(sb.get('error')) if sb.get('error') else ''}.", node))
            sb = None
    now_slots = sb['slots'] if sb else ds['slots']
    size = (sb or {}).get('fs_size_bytes') or ds['size_bytes']
    added = max(0, want - now_slots) * FL.JOURNAL_BYTES
    # tunefs ran already, and the run stopped before the database or the check had it: the
    # hold it left is taken over; any other hold has to go first
    taken = _slots_hold(d, ds, off) if sb and want == now_slots else None
    resume = bool(sb) and want == now_slots and (taken is not None or ds['slots'] < want)
    held = [] if taken is not None else ocfs2_eval.datastore_held(d, readable, sid)
    p.add(held)
    if resume and not held:
        p.add(_item('slots_resume', 'info',
                    f"{ds['wwid']} has {want} node slots already"
                    + (f" (the database keeps {ds['slots']})" if ds['slots'] != want else '')
                    + (f", and {sid} is held offline by the slot change that did it" if taken else '')
                    + ': this one checks the volume, keeps the count and brings it back.'))
    if sb and want <= now_slots and not resume:
        p.add(_item('slots_not_higher', 'refusal', f'{sid} has {now_slots} node slots already; a slot change only '
                                                   f'raises them.'))
    if FL.min_size(want) > size:
        p.add(_item('slots_need_room', 'refusal', f'{want} node slots need a volume of at least '
                                                  f'{FL._gib(FL.min_size(want))}; {sid} has {FL._gib(size)}.'))
    # only new journals take space; a count the volume has already needs none
    filled = _fill(p, nodes, probes, sid) if added else None
    limit = ds.get('fill_limit') or ocfs2_state.FILL_LIMIT_DEFAULT
    if added and filled is None:
        p.add(_item('fill_unknown', 'refusal', f'How full {sid} is cannot be told: it is not mounted on a node '
                                               f'that answered df.'))
    elif added and 100.0 * (filled[0] + added) / filled[1] >= limit:
        p.add(_item('slots_fill', 'refusal',
                    f'The new journals take {FL._gib(added)}: {sid} would be '
                    f'{100.0 * (filled[0] + added) / filled[1]:.0f} % full, past its limit of {limit} %.'))
    guests, sids = _guests(p, ds, storages)
    stopping = []
    if guests is not None:
        locked = sorted(v for v, g in guests.items() if g['lock'])
        if locked:
            p.add(_item('slots_guest_locked', 'refusal', f'Guest(s) {_named(locked)} are locked (a backup, a '
                                                         f'migration or a snapshot runs); wait until that has ended.'))
        running = sorted(v for v, g in guests.items() if g['status'] != 'stopped')
        if running and not stop:
            p.add(_item('slots_guests_running', 'refusal',
                        'Guests with a disk on the datastore run: ' + ', '.join(
                            f"{v} ({guests[v]['name'] or '-'} on {guests[v]['node']})" for v in running[:GUESTS_NAMED])
                        + (f' and {len(running) - GUESTS_NAMED} more' if len(running) > GUESTS_NAMED else '')
                        + '. Shut them down, or let PegaProx do it (stop_guests).'))
        elif running:
            stopping = running
            p.add(_item('slots_guests_stop', 'warning',
                        f"PegaProx shuts down guest(s) {_named(running)} through Proxmox VE (up to "
                        f"{GUEST_SHUTDOWN_S} s each, never a hard stop) and starts them again at the end."))
        want_ha = _ha_started(p, {v: g for v, g in guests.items() if v not in stopping})
        if want_ha:
            p.add(_item('ha_wants_started', 'refusal',
                        f"HA wants guest(s) {_named(want_ha)} started, and would start them on the offline datastore: "
                        f"set their HA state to stopped first."))
    if added:
        p.add(_item('slots_journals_fragment', 'info', 'The new journals are made in the free space as it is, so on '
                                                       'a well used volume they may come out fragmented.'))
    reenable, disable = _storages_now(storages, sids, taken['reenable'] if taken else [])
    mounted = _mounted_on(nodes, probes, sid)
    tib = (size or 0) / 1024 ** 4
    estimate = (GUEST_SHUTDOWN_S if stopping else 0) + 150 + 120 + int(60 + 60 * tib) + 380 + 30 * len(stopping)
    shown = [{'vmid': v, 'name': guests[v]['name'], 'node': guests[v]['node'], 'ha': guests[v]['ha'] or None}
             for v in stopping]
    p.ctx.update(datastore=ds, nodes=nodes, node=node, mounted=mounted, reenable=reenable, disable=disable,
                 hold_before=taken, enabled=[] if taken else _units_enabled(nodes, probes, sid),
                 stop=[dict(guests[v]) for v in stopping], tune=not resume)
    p.facts.update(storeid=sid, node=node, slots_now=now_slots, slots_new=want, journal_bytes_added=added,
                   min_size_bytes=FL.min_size(want), size_bytes=size, guests=shown, storages=sids,
                   estimate_s=estimate, mounted_on=mounted, resume=resume,
                   offline=ocfs2_eval.offline_view(off) if taken else None)
    p.basis.update(mounted=mounted, node=node, sb=FL._sb_print(sb) if sb else None, reenable=reenable,
                   disable=disable, enabled=p.ctx['enabled'], fill=list(filled) if filled else None,
                   guests=[[v, g['status'], g['node'], g['lock']] for v, g in sorted((guests or {}).items())],
                   db_slots=ds['slots'], offline=[off['on'], off['id'], off['clean'], off['rc'], off['running'],
                                                  off['reenable']] if off else None)
    p.type_text = [sid]
    if stopping:
        p.step('stop', f"Shut down guest(s) {_named(stopping)} through Proxmox VE and wait until they are stopped")
    _offline_steps(p, sid, disable, node or '?', reenable)
    if resume:
        p.step('tunefs', f"Read the node slots back on {node or '?'}: tunefs.ocfs2 does not run again")
    else:
        p.step('tunefs', f"tunefs.ocfs2 -N {want} on {node or '?'}")
    # the superblock has the new count once tunefs ran, whatever the check finds after it
    p.step('database', f'Keep {want} node slots for {sid} in the database, as the superblock has them from tunefs on')
    p.step('fsck', f'Check the volume with fsck.ocfs2 -fn through pegaprox-ocfs2-fsck@{sid} on {node or "?"}')
    p.step('mount', f'Once the check ends clean: lift the hold, enable the unit, mount {sid} on every node, probe it')
    if reenable:
        p.step('storage-on', f"Enable the storages again: {', '.join(reenable)}")
    if stopping:
        p.step('start', 'Start the guests again, in the order of their ids')


def _guest_path(g, what):
    return f"/nodes/{quote(str(g['node']), safe='')}/{g['type']}/{g['vmid']}/status/{what}"


def _status_of(mgr, g):
    st, data = ocfs2_health.pve_read(mgr, _guest_path(g, 'current'))
    return (data or {}).get('status') if st == 200 and isinstance(data, dict) else None


def _start_guests(mgr, guests):
    """[(vmid, why)] of the guests that did not start, in the order of their ids. One that runs
    already counts as started."""
    bad = []
    for g in sorted(guests, key=lambda x: x['vmid']):
        if _status_of(mgr, g) == 'running':
            continue
        ok, why = FL._pve_write(mgr, 'POST', _guest_path(g, 'start'), {})
        if not ok:
            bad.append((g['vmid'], why))
    return bad


def _shutdown(mgr, g):
    """(ok, UPID or None, why) of the shutdown POST of a guest."""
    try:
        resp = mgr._api_post(FL._pve_url(mgr, _guest_path(g, 'shutdown')), data={'timeout': GUEST_SHUTDOWN_S},
                             timeout=FL.API_TIMEOUT)
    except Exception as e:
        return False, None, f'no answer ({type(e).__name__})'
    if resp.status_code != 200:
        try:
            from pegaprox.api.helpers import pve_refusal
            text, _errs = pve_refusal(resp.text, f'HTTP {resp.status_code}')
        except Exception:
            text = f'HTTP {resp.status_code}'
        return False, None, nodejobs.short(text, 300)
    try:
        upid = (resp.json() or {}).get('data')
    except Exception:
        upid = None
    return True, upid if isinstance(upid, str) and upid.startswith('UPID:') else None, None


def _shutdown_over(mgr, g, upid, until):
    """Whether the shutdown of a guest can no longer stop it: its task ended, or without a task
    id it reads anything but running, or `until` (FL._mono: past its own timeout) came. False
    only for a task still not ended then."""
    while True:
        if upid:
            st, data = ocfs2_health.pve_read(mgr, f"/nodes/{quote(str(g['node']), safe='')}/tasks/"
                                                  f"{quote(upid, safe='')}/status")
            if st == 200 and isinstance(data, dict) and data.get('status') == 'stopped':
                return True
        elif _status_of(mgr, g) not in ('running', None):
            return True
        if FL._mono() >= until:
            return not upid
        FL._sleep(GUEST_POLL_S)


def _stop_guests(run, trail, mgr, guests):
    """Shut down `guests` through Proxmox VE, GUEST_BATCH at a time, each with GUEST_SHUTDOWN_S
    for its own shutdown, and wait until each reads stopped. HA guests go the same way: the
    API hands their shutdown to HA. Never status/stop. A guest still running at the end of its
    wait fails the step, and the rollback starts every guest this job asked to shut down."""
    run.check('stop')
    asked, tasks = [], {}

    def back():
        # MK Dec 2026 - a shutdown Proxmox VE took runs on as a task of its own: a guest that
        # still reads running here may go down a moment after the rollback, and nothing would
        # start it again. Each one is waited for first, then started where it does not run
        unsure = [g['vmid'] for g in asked
                  if not _shutdown_over(mgr, g, *tasks.get(g['vmid'], (None, FL._mono())))]
        bad = _start_guests(mgr, asked)
        said = [f'{v}: {w}' for v, w in bad]
        said += [f'{v}: its shutdown was not seen to end; check it is running' for v in unsure
                 if v not in {b[0] for b in bad}]
        if said:
            raise nodejobs.StepFailed('rollback', 'guests not started again: ' + '; '.join(said))
    trail.add('guests started again', back)
    todo = sorted(guests, key=lambda x: x['vmid'])
    for k in range(0, len(todo), GUEST_BATCH):
        batch = todo[k:k + GUEST_BATCH]
        for g in batch:
            ok, upid, why = _shutdown(mgr, g)
            if not ok:
                raise nodejobs.StepFailed('stop', f"Guest {g['vmid']} could not be shut down: {why}")
            asked.append(g)
            # the shutdown's own timeout counts from here
            tasks[g['vmid']] = (upid, FL._mono() + GUEST_STOP_WAIT_S)
        began, left = FL._mono(), list(batch)
        while left:
            left = [g for g in left if _status_of(mgr, g) != 'stopped']
            if not left:
                break
            if FL._mono() - began >= GUEST_STOP_WAIT_S:
                raise nodejobs.StepFailed('stop', f"Guest(s) {_named(g['vmid'] for g in left)} still run "
                                                  f"{GUEST_STOP_WAIT_S} s after their shutdown; nothing was taken "
                                                  f"offline")
            FL._sleep(GUEST_POLL_S)
    run.log('stop', 'ok', f"Guests shut down: {_named(g['vmid'] for g in todo)}")
    return asked


def run_slots(run, plan):
    mgr, d, ds = plan.ctx['mgr'], plan.ctx['domain'], plan.ctx['datastore']
    sid, want, node = ds['storeid'], plan.params['slots'], plan.ctx['node']
    hold = {'reason': 'slots', 'id': secrets.token_hex(8), 'since': int(time.time()), 'mode': 'check',
            'node': node, 'remount': True, 'reenable': list(plan.ctx['reenable'])}
    trail = FL._Trail(run)
    step, shells, stopped = 'login', {}, []
    what = f"OCFS2 datastore {sid} of domain {d['name']}"
    try:
        shells = FL._open(run, mgr, plan.ctx['nodes'])
        if plan.ctx['stop']:
            step = 'stop'
            stopped = _stop_guests(run, trail, mgr, plan.ctx['stop'])
        step = 'offline'
        _take_offline(run, trail, shells, plan, hold)

        step = 'tunefs'
        run.check(step)
        # a run that goes on after an earlier tunefs only reads the count back; the step
        # script tunes nothing while the volume has it
        if plan.ctx['tune']:
            FL._confirm(step, f"tunefs.ocfs2 -N {want} on {ds['wwid']}")
        r = FL._on(shells, [node], ocfs2_steps.slots_set(sid, ds['wwid'], _uuid(ds), d['name'], want))[node]
        if r.get('status') == 'refused' and r.get('started') is False:
            raise nodejobs.StepFailed(step, f"{node} did not change the slots: {r.get('error')}")
        # tunefs may have written the volume: from here only a clean check brings it back
        trail.undo = []
        trail.settled = (f'{sid} stays offline under its hold; the guests PegaProx shut down stay stopped'
                         if stopped else f'{sid} stays offline under its hold')
        if r.get('ok') and not r.get('started'):
            run.log(step, 'ok', f"{sid} has {want} node slots, from a tunefs.ocfs2 that ran before")
        elif r.get('ok'):
            run.log(step, 'ok', f"{sid} has {want} node slots now (it had {r.get('before')})")
        else:
            run.log(step, 'failed', f"tunefs.ocfs2 on {node}: {r.get('error')}; the check decides whether {sid} "
                                    f"comes back")
        if r.get('slots') == want:
            step = 'database'
            ocfs2_state.update_datastore(run.cluster_id, sid, slots=want)
            ds = dict(ds, slots=want)
            run.log(step, 'ok', f'{want} node slots kept for {sid}, as its superblock has them now; the check comes '
                                f'next')

        step = 'fsck'
        out = _check(run, trail, shells, ds, hold, rollback=False, mgr=mgr)
        named = _named(g['vmid'] for g in stopped)
        if out['kind'] == 'running':
            text = (f"The check after the slot change runs on {node} since {_when(hold['since'])}; PegaProx mounts "
                    f"{sid} again when it ends cleanly." + (f' The guests it shut down stay stopped: {named}.'
                                                            if stopped else ''))
            run.log('result', 'ok', text)
            _audit(run, f'{what}: {want} node slots; {text}')
            run.finish('partial' if stopped else 'done', text if stopped else '')
            return
        if not out['clean']:
            rc = f" (exit {out['rc']})" if out['rc'] is not None else ''
            why = out.get('why') or _unclean_text(out, 'check', sid, node)
            text = (f"The check after the slot change of {ds['wwid']} did not end clean{rc}: {why} {sid} stays "
                    f"offline, parked: run Check filesystem with Repair on it, and PegaProx mounts it again once "
                    f"the repair ends clean." + (f' The guests it shut down stay stopped: {named}.' if stopped else ''))
            run.log('result', 'failed', text)
            _audit(run, f'{what}: slot change to {want} parked; {text}')
            run.finish('failed', nodejobs.short(text, ocfs2_state.MESSAGE_MAX))
            return
        step = 'mount'
        said = ocfs2_eval.fsck_said(out['rc'], out.get('problems'), out.get('fixed'), 'check')
        why = _not_back_yet(run, mgr, sid)
        if why:
            text = (f"{sid} has {want} node slots and its check {said}; it stays offline under its hold, as the "
                    f"mount after it waits: {why} PegaProx mounts it once that is put right."
                    + (f' The guests it shut down stay stopped: {_named(g["vmid"] for g in stopped)}.' if stopped
                       else ''))
            run.log('result', 'warning', text)
            _audit(run, f'{what}: {text}')
            run.finish('partial', nodejobs.short(text, ocfs2_state.MESSAGE_MAX))
            return
        step = 'login'
        shells = _fresh_logins(run, trail, mgr, plan.ctx['nodes'], shells, sid, said)
        if stopped:
            trail.settled += '; the guests PegaProx shut down stay stopped'
        step = 'mount'
        FL._bring_back(run, trail, shells, d, ds, hold['reenable'])
        bad = []
        if stopped:
            step = 'start'
            run.check(step)
            bad = _start_guests(mgr, stopped)
            if bad:
                run.log(step, 'failed', 'Not started: ' + '; '.join(f'{v}: {w}' for v, w in bad))
            else:
                run.log(step, 'ok', f'Guests started again: {named}')
        if not r.get('ok'):
            text = (f"tunefs.ocfs2 failed ({r.get('error')}); the check found {sid} clean and it is back with "
                    f"{r.get('slots') if r.get('slots') is not None else 'its old'} node slots")
            _audit(run, f'{what}: {text}')
            run.finish('failed', nodejobs.short(text, ocfs2_state.MESSAGE_MAX))
            return
        if bad:
            text = f"{sid} is back with {want} node slots; guest(s) {_named(v for v, _w in bad)} did not start again"
            _audit(run, f'{what}: {text}')
            run.finish('partial', nodejobs.short(text, ocfs2_state.MESSAGE_MAX))
            return
        _audit(run, f'{what}: {want} node slots, checked clean and back on every node')
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
            ocfs2_steps.StepError) as e:
        FL._end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.datastore.slots', what)
    except Exception as e:
        log.error(f"[OCFS2] slot change {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.datastore.slots', what)
    finally:
        nodejobs.close_all(shells)


PLANS = {'datastore-fsck': _plan_fsck, 'datastore-slots': _plan_slots}
RUNNERS = {'datastore-fsck': run_fsck, 'datastore-slots': run_slots}
PARAMS = {'datastore-fsck': _query_fsck, 'datastore-slots': _query_slots}


# ---------------------------------------------------------------------------
# after a run that went on past its job
# ---------------------------------------------------------------------------

def follow(cid, entry, now=None):
    """The mount of a datastore whose check went on past its job, once the last look shows a
    clean result of this very hold and the hold asks PegaProx to mount it again. At most one
    start per call; the plan is made now and refused or held claims start nothing. Returns
    (asked, job view or None): asked is True when a datastore was due."""
    if not entry or not entry.get('managed'):
        return False, None
    now = time.time() if now is None else now
    if not entry.get('checked_at') or now - entry['checked_at'] > ocfs2_health.STALE_AFTER:
        return False, None
    for ds in entry.get('datastores') or ():
        off = ds.get('offline') or {}
        # nodes that disagree with one hold left, clean: a bring-back that stopped half way,
        # which the mount finishes; different holds wait for an admin
        if off.get('reason') not in ocfs2_files.OFFLINE_REASONS or off.get('running') or off.get('mixed') \
                or off.get('clean') is not True or off.get('remount') is not True:
            continue
        try:
            if ocfs2_jobs.running(cid, entry['domain']):
                return False, None
        except Exception as e:
            log.warning(f"[OCFS2] running jobs of {cid} unreadable: {e}")
            return False, None
        log.info(f"[OCFS2] fsck of {ds['storeid']} ended clean (hold {off.get('id')}): mounting it again")
        # MK Dec 2026 - bound to this hold: the plan under the claim mounts only while the nodes
        # still hold it with remount, never another hold that ended clean meanwhile
        return True, FL.start_unattended('datastore-mount', cid, {'storeid': ds['storeid'], 'expect_hold': off.get('id')},
                                         user='system')
    return False, None
