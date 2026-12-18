# -*- coding: utf-8 -*-
"""The VM start guard of the OCFS2 datastores: a VM runs on one node at a time - MK Dec 2026

VMFS keeps a VM on one host with its locks on the disk. Proxmox VE keeps it on one node above
the disk (the config belongs to one node in pmxcfs, HA recovers only after a fence); below
that, on OCFS2, QEMU's own image locks do not get that far: they are fcntl locks, and o2cb
keeps those on the node that takes them (it has no plock op), so a start that goes around
Proxmox VE (a config moved by hand off a node that still runs the guest) writes the same
images and sees nothing.
flock(2) goes through the DLM on o2cb and every node sees it. The guard of node bundle 15
(packaging/ocfs2/ocfs2-vmlock) holds flock -x on each image of a VM on the node that runs it,
from the hookscript of the VM; a start on another node waits 10 s per image there and is
refused (HA tries again). The reconcile of each node, every minute, adopts a VM that runs
without its holder. Containers are not guarded.

  hookscript   pegaprox-snippets:snippets/pegaprox-ocfs2-vmlock.sh (ocfs2_files.HOOKSCRIPT):
               the storage pegaprox-snippets is a directory storage PegaProx makes for the
               domain nodes, not shared, on /var/lib/pegaprox-ocfs2/hookscripts, and the guard
               of each node (node bundle 16) keeps the snippet there, the same as the one of
               its node scripts. Root runs it at every start of the VM, so it is never on a
               datastore: a host with the LUN mapped outside the cluster could change it there.
               Node bundle 15 kept it in <datastore>/snippets; a VM that still names such a
               copy is the guard's too, and gets the new one. Only root may set a hookscript,
               so PegaProx sets it over the node login (step vmguard, qm set with the digest of
               the config it read), never through the API token. A VM with a hookscript of its
               own keeps it and is not guarded.
  vm-guard     the op of "Guard VM starts": the storage pegaprox-snippets (made, or given the
               domain nodes it lacks), then every VM of the domain with disks on the datastores
               gets the hookscript where it has none or the copy of node bundle 15, then the
               storages of the datastores no longer take snippets where they took them for that
               copy. Every domain node runs node bundle 16 first: a node without the snippet
               could not start a guarded VM. cluster.admin, vm.config on each VM, the password;
               every VM audited
  guard_after  the same for one VM PegaProx made, cloned, imported or moved onto a datastore,
               once its task ended well, in a thread of its own; never in the way of what made
               it. Under ocfs2_enabled and ocfs2_vm_start_guard. guard_soon() for an import
               that ended already, guard_vm() where a job of PegaProx waits for it (fast clone)
  status       (ocfs2_eval._ITEM_MODULES) vm_runs_twice, a VM that runs on two nodes or whose
               image another node holds, critical; vm_start_unguarded, VMs that run without
               the hookscript, said as their node has them (a holder holds their disks, or
               its node scripts are too old to guard them); vm_start_hookscript_on_datastore,
               VMs that still name the copy on a datastore; vm_start_guard_storage, VMs that
               name pegaprox-snippets while it is missing or not PegaProx's;
               vm_start_snippet_missing, a node of bundle 16 without the snippet in place;
               vm_start_guard_not_running, a node whose reconcile does not run or that runs
               a VM without its holder; vm_start_guard_waiting, the target of a migration
               still waiting for the source; vm_start_guard_differs, a node switched
               otherwise; vm_start_own_hookscript, the VMs with their own (a note)

The switch (ocfs2_state.SWITCH_VM_START_GUARD) is the nodes' own, on until saved, and goes to
them with their node scripts (/etc/pegaprox/ocfs2/vmlock).
"""

import logging
import re
import threading
import time
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, nodejobs, ocfs2_eval, ocfs2_files, ocfs2_flows as FL, ocfs2_state, ocfs2_steps
from pegaprox.background import ocfs2_health

log = logging.getLogger(__name__)

KEY = 'ocfs2_vmguard'
# the node bundle of the guard, and the one that keeps its snippet on the node
BUNDLE = 15
LOCAL_BUNDLE = 16
TIMER = 'pegaprox-ocfs2-vmlock.timer'
SNIPPET = ocfs2_files.SNIPPET
STORAGE = ocfs2_files.SNIPPET_STORAGE
HOOKSCRIPT = ocfs2_files.HOOKSCRIPT
# what node bundle 15 set: its copy on a datastore
ON_DATASTORE = re.compile(r'([A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]):snippets/' + re.escape(SNIPPET))
# the reconcile adopts a VM a minute after its start at the latest; the timer has 10 s of slack
ADOPT_GRACE_S = 180
# a target that still waits this long after the config came over: the source did not let go
FOLLOW_WAIT_S = 120
# VMs one step sets, each qm set given VMGUARD_WAIT
PER_CALL = 16
API_TIMEOUT = 15
GUESTS_BUDGET = 120
# guard_after: how long it follows a task, how often it asks, how many it follows at once
TASK_WAIT = 6 * 3600
TASK_EVERY = (2, 5, 10, 30)
AFTER_MAX = 64

OPS = ('vm-guard',)
NO_PASSWORD = ()
BLOCKERS = frozenset()

TITLES = {
    'vm_runs_twice': 'a VM runs on two nodes, or another node holds its disk',
    'vm_start_unguarded': 'VMs on the datastores run without the VM start guard',
    'vm_start_hookscript_on_datastore': 'VMs run the hookscript of the VM start guard from a datastore',
    'vm_start_guard_storage': 'the storage of the VM start guard hookscript is missing or not the one PegaProx makes',
    'vm_start_snippet_missing': 'the hookscript of the VM start guard is not in place on a node',
    'vm_start_guard_not_running': 'the VM start guard of a node does not hold what runs there',
    'vm_start_guard_waiting': 'a migrated VM waits for its source node to let go of its disks',
    'vm_start_guard_differs': 'the VM start guard of a node is not switched as in PegaProx',
}
INFO_TITLES = {
    'vm_start_own_hookscript': 'VMs with a hookscript of their own are not guarded',
    'vm_start_guard_off': 'the VM start guard is switched off',
}

_mono = time.monotonic
_sleep = time.sleep
# the node logins; the tests set it
_opener = None


def on_datastore(value):
    """The datastore whose copy of node bundle 15 a hookscript names, None for any other."""
    m = ON_DATASTORE.fullmatch(value) if isinstance(value, str) else None
    return m.group(1) if m and m.group(1) != STORAGE else None


# ---------------------------------------------------------------------------
# the storage of the snippet
# ---------------------------------------------------------------------------

def _content(e):
    return [c.strip() for c in str((e or {}).get('content') or '').split(',') if c.strip()]


def storage_entry(storages):
    return next((e for e in storages or () if isinstance(e, dict) and e.get('storage') == STORAGE), None)


def storage_differs(e):
    """Why the storage pegaprox-snippets `e` is not the one PegaProx makes, None where it is."""
    if e.get('type') != 'dir' or ocfs2_eval._norm(e.get('path')) != ocfs2_files.SNIPPET_DIR:
        return f"it is a {str(e.get('type'))[:16]} storage on {str(e.get('path'))[:200]}, not a directory storage " \
               f"on {ocfs2_files.SNIPPET_DIR}"
    if str(e.get('shared') or '0').strip() in ocfs2_eval.TRUE:
        return 'it is marked shared, but each node has a copy of its own'
    if 'snippets' not in _content(e):
        return 'it takes no snippets'
    if ocfs2_eval.storage_disabled(e):
        return 'it is disabled'
    return None


def storage_change(storages, nodes):
    """('create', nodes), ('nodes', nodes) or None: what the storage pegaprox-snippets needs so that
    the domain nodes `nodes` have it. Nodes of another domain it lists stay."""
    e = storage_entry(storages)
    if e is None:
        return 'create', sorted(nodes)
    listed = ocfs2_eval.storage_nodes(e)
    if listed and not set(nodes) <= listed:
        return 'nodes', sorted(listed | set(nodes))
    return None


def put_storage(mgr, change, digest=None):
    """(ok, why) of storage_change() written to Proxmox VE; digest: the one of the storage
    configuration the change was worked out from, so that Proxmox VE refuses it once another
    write came in between."""
    what, nodes = change
    if what == 'create':
        return FL._pve_write(mgr, 'POST', '/storage', {
            'storage': STORAGE, 'type': 'dir', 'path': ocfs2_files.SNIPPET_DIR, 'content': 'snippets', 'shared': 0,
            'nodes': ','.join(nodes)})
    body = {'nodes': ','.join(nodes)}
    if isinstance(digest, str) and digest:
        body['digest'] = digest
    return FL._pve_write(mgr, 'PUT', f"/storage/{quote(STORAGE, safe='')}", body)


# the read of the node list of pegaprox-snippets and its write, one at a time in this process
_storage_lock = threading.Lock()


def offer_storage(mgr, nodes, tries=3):
    """(change or None, ok, why): pegaprox-snippets made for, or offered on, the domain nodes
    `nodes`, read and written under one lock and with the digest of the read. MK Dec 2026 - two
    runs for two domains read the same node list and the second PUT dropped the nodes the first
    had added: Proxmox VE takes the list it gets whole. A write refused because the list
    changed meanwhile is worked out again from a new read."""
    with _storage_lock:
        why = 'the storages could not be read'
        for _k in range(tries):
            storages = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT)
            if storages is None:
                return None, False, 'the storages of the cluster could not be read'
            e = storage_entry(storages)
            bad = storage_differs(e) if e is not None else None
            if bad:
                return None, False, f'it is there already, but {bad}'
            change = storage_change(storages, nodes)
            if change is None:
                return None, True, None
            ok, why = put_storage(mgr, change, (e or {}).get('digest'))
            if ok:
                return change, True, None
        return change, False, why


def _old_nodes(cid, d, nodes):
    """The domain nodes whose node scripts the last look found older than LOCAL_BUNDLE, or could
    not read: a node the look could not read is not taken for one with the snippet on it, where a
    guarded VM that moves there would not start. Without a look at all nothing is known of any
    node, and each one counts."""
    scripts = (ocfs2_health.cached(cid, d['name']) or {}).get('scripts')
    if not isinstance(scripts, dict):
        # MK Dec 2026 - no look yet tells nothing of any node: a guarded VM that moves to one
        # without the snippet would not start, so every node counts as unread until a look
        return sorted(nodes)
    return sorted(n for n in nodes if not isinstance(scripts.get(n), int) or scripts[n] < LOCAL_BUNDLE)


# ---------------------------------------------------------------------------
# the VMs of a domain
# ---------------------------------------------------------------------------

def _datastore_of(on_mounts, sids):
    """{storage: datastore} of the PVE storages on the mounts of the datastores `sids`."""
    out = {}
    for st, o in (on_mounts or {}).items():
        mp = str((o or {}).get('mountpoint') or '')
        sid = mp[len(ocfs2_files.MOUNT_BASE) + 1:] if mp.startswith(ocfs2_files.MOUNT_BASE + '/') else None
        if sid in sids:
            out[st] = sid
    return out


def vms_of(guests, on_mounts, sids):
    """{vmid: {'vmid', 'node', 'running', 'template', 'hookscript', 'sids', 'lock'}} of the VMs
    in `guests` (as the status look and the plan read them) with a disk on the datastores
    `sids`; sids the datastores the VM has disks on. Containers are left out."""
    by = _datastore_of(on_mounts, set(sids))
    out = {}
    for g, _key, _vol, _opts, st in ocfs2_eval.qemu_drives(guests, set(by)):
        vmid = g.get('vmid')
        if type(vmid) is not int:
            continue
        cfg = g.get('config') or {}
        v = out.setdefault(vmid, {'vmid': vmid, 'node': g.get('node'), 'running': g.get('status') == 'running',
                                  'template': bool(g.get('template')),
                                  'hookscript': str(cfg.get('hookscript') or '').strip()[:300] or None,
                                  'lock': str(cfg.get('lock') or '')[:32] or None, 'sids': set()})
        v['sids'].add(by[st])
    for v in out.values():
        v['sids'] = sorted(v['sids'])
    return out


def wanted(vm):
    """None for a VM that is fine or not PegaProx's to change: a template, one with the guard's
    hookscript, one with a hookscript of its own. Else (was,): what it has now, None for no
    hookscript or the datastore whose copy of node bundle 15 it names."""
    if vm['template'] or vm['hookscript'] == HOOKSCRIPT:
        return None
    if vm['hookscript'] is None:
        return (None,)
    was = on_datastore(vm['hookscript'])
    return (was,) if was else None


# ---------------------------------------------------------------------------
# the op: Guard VM starts
# ---------------------------------------------------------------------------

def params(args):
    return {}


def _vm_list(vmids, most=12):
    ids = sorted(vmids)
    return ', '.join(str(v) for v in ids[:most]) + (f' and {len(ids) - most} more' if len(ids) > most else '')


def _snippets_elsewhere(guests, sid):
    """Whether a VM config other than the copy of node bundle 15 names a snippet of `sid`."""
    mark = f'{sid}:snippets/'
    for g in guests or ():
        for v in (g.get('config') or {}).values():
            if isinstance(v, str) and mark in v and v.strip() != f'{sid}:snippets/{SNIPPET}':
                return True
    return False


def _plan(p, reaches):
    got = FL._plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, _cnodes, nodes = got
    try:
        on = ocfs2_state.vm_start_guard_on()
    except ocfs2_state.Ocfs2StateError as e:
        p.add(FL._item('switch_unreadable', 'refusal', f'The VM start guard switch could not be read ({e}).'))
        return
    p.basis['guard'] = on
    if not on:
        p.add(FL._item('vm_guard_off', 'refusal',
                       'The VM start guard is switched off (Settings, ocfs2_vm_start_guard): the nodes would leave '
                       'the hookscript alone.'))
    sids = [s['storeid'] for s in d['datastores']]
    if not sids:
        p.add(FL._item('no_datastore', 'refusal', 'The domain has no datastore yet.'))
        return
    e = storage_entry(storages)
    why = storage_differs(e) if e is not None else None
    if why:
        p.add(FL._item('vm_start_guard_storage', 'refusal',
                       f'A storage {STORAGE} is there already, but not the one PegaProx makes for the hookscript '
                       f'({why}). Rename it, or remove it so that PegaProx makes its own.'))
    change = storage_change(storages, nodes)
    on_mounts = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s) for s in sids])
    guests, unknown, _notes, _held = ocfs2_health.guests_on(p.ctx['reads'], nodes, on_mounts,
                                                            _mono() + GUESTS_BUDGET)
    if guests is None or unknown:
        why = '; '.join(str(u.get('why')) for u in unknown or ()) or 'the guest list could not be read'
        p.add(FL._item('guests_unreadable', 'refusal', f'The VMs on the datastores could not all be read: {why}.'))
        return
    vms = vms_of(guests, on_mounts, sids)
    old = _old_nodes(p.cid, d, nodes)
    todo, own, left, guarded = [], [], [], 0
    for vmid, vm in sorted(vms.items()):
        if vm['template']:
            continue
        w = wanted(vm)
        if vm['hookscript'] == HOOKSCRIPT:
            guarded += 1
        elif w is None:
            own.append(vmid)
        elif old or vm['node'] not in nodes:
            left.append(vmid)
        else:
            todo.append({'vmid': vmid, 'node': vm['node'], 'was': w[0]})
    # the storages of the datastores took snippets for the copy of node bundle 15 alone; they go
    # back once every VM that names a copy there gets the new hookscript in this job
    moving = {t['vmid'] for t in todo}
    back = {}
    for x in storages or ():
        sid = x.get('storage')
        if sid not in sids or 'snippets' not in _content(x):
            continue
        named = [v for v, vm in vms.items() if on_datastore(vm['hookscript']) == sid]
        if all(v in moving for v in named) and not _snippets_elsewhere(guests, sid):
            back[sid] = ','.join(c for c in _content(x) if c != 'snippets')
    if old:
        p.add(FL._item('scripts_outdated', 'warning',
                       f"{', '.join(old)} run{'s' if len(old) == 1 else ''} node scripts older than node bundle "
                       f"{LOCAL_BUNDLE}, or the last look could not read them, so the hookscript may not be on "
                       f"the node: a guarded VM would not start there. Run \"Update node scripts\" first, or wait "
                       f"for a look that reads every node; until then the VMs stay as they are.", None))
    if left:
        p.add(FL._item('vm_guard_left', 'warning',
                       f'VM {_vm_list(left)} stay as they are: a node of the domain runs older node scripts, or they '
                       f'are outside the domain.'))
    if own:
        p.add(FL._item('vm_start_own_hookscript', 'info',
                       f'VM {_vm_list(own)} have a hookscript of their own, which stays: they are not guarded. Only '
                       f'one hookscript runs per VM; call the guard from yours to guard them (Runbooks: A VM runs on '
                       f'two nodes).'))
    if not todo and not change and not back:
        p.add(FL._item('vm_guard_nothing', 'refusal',
                       f'Every VM on the datastores that can get the hookscript has it ({guarded}).'))
    p.ctx.update(todo=todo, change=change, back=back, guests=[{'vmid': t['vmid'], 'type': 'qemu'} for t in todo])
    p.basis.update(todo=[[t['vmid'], t['node'], t['was']] for t in todo], change=change, back=sorted(back.items()),
                   own=own)
    p.facts.update(guard=[dict(t) for t in todo], own=own, left=left, guarded=guarded, storage=change,
                   storages=sorted(back))
    if change:
        p.step('storage', (f'Make the storage {STORAGE}, a directory storage for snippets on '
                           f'{ocfs2_files.SNIPPET_DIR} of each node, not shared, for {", ".join(change[1])}'
                           if change[0] == 'create' else f'Offer the storage {STORAGE} on {", ".join(change[1])}'))
    by = {}
    for t in todo:
        by.setdefault(t['node'], []).append(t['vmid'])
    for n in sorted(by):
        p.step(f'guard-{n}', f"On {n}: the hookscript snippet in place in {STORAGE}, then the hookscript of VM "
                             f"{_vm_list(by[n])} (qm set as root, only where it is still what was read)")
    if back:
        p.step('datastores', f"The storage{'s' if len(back) > 1 else ''} {', '.join(sorted(back))} no longer take "
                             f"snippets, which they took for the hookscript of node bundle 15")


_SAID = {'set': 'the hookscript of the VM start guard is set', 'already': 'it has the hookscript already',
         'gone': 'it is no longer on this node', 'other': 'its hookscript changed meanwhile and stays: {text}',
         'failed': '{text}'}


def guard_on_node(shell, vms):
    """{vmid: (state, text)} of the step vmguard for the VMs of one node {vmid: what it had},
    PER_CALL at a time; a call that did not come back whole answers 'failed' for each of its VMs."""
    out = {}
    ids = sorted(vms)
    for k in range(0, len(ids), PER_CALL):
        part = {v: vms[v] for v in ids[k:k + PER_CALL]}
        res = ocfs2_steps.run(shell, ocfs2_steps.vmguard(part))
        if not res.get('ok'):
            for v in part:
                out[v] = ('failed', res.get('error') or 'the step failed')
            continue
        out.update(res['vms'])
    return out


def run_guard(run, plan):
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    todo, change, back = plan.ctx['todo'], plan.ctx['change'], plan.ctx['back']
    what = f"VM start guard on the VMs of OCFS2 domain {d['name']}"
    shells = {}
    try:
        if change:
            run.check('storage')
            # read again under the lock: what the plan saw may have changed since
            change, ok, why = offer_storage(mgr, sorted(n['node'] for n in d['nodes']))
            if not ok:
                raise nodejobs.StepFailed('storage', f'Proxmox VE did not take the storage {STORAGE}: {why}')
        if change:
            run.log('storage', 'ok', f"{STORAGE} on {ocfs2_files.SNIPPET_DIR}, for {', '.join(change[1])}")
            FL._audit(run, 'ocfs2.vm.guard', f"Storage {STORAGE} {'made' if change[0] == 'create' else 'offered'} "
                                             f"for {', '.join(change[1])}, for the hookscript of the VM start guard "
                                             f"of OCFS2 domain {d['name']}")
        by = {}
        for t in todo:
            by.setdefault(t['node'], {})[t['vmid']] = t['was']
        shells, errors = nodejobs.open_shells(mgr, sorted(by), opener=_opener or FL._opener)
        shells = FL._leased(run, shells)
        done, bad = [], []
        for n in sorted(by):
            step = f'guard-{n}'
            if n not in shells:
                why = errors.get(n) or 'no SSH login'
                run.log(step, 'failed', why)
                bad.extend(by[n])
                continue
            run.check(step)
            got = guard_on_node(shells[n], by[n])
            for vmid in sorted(by[n]):
                state, text = got.get(vmid, ('failed', 'no answer'))
                said = _SAID[state].format(text=text)
                if state == 'set':
                    done.append(vmid)
                    FL._audit(run, 'ocfs2.vm.guard', f'VM {vmid} on {n}: hookscript {HOOKSCRIPT} set (VM start guard '
                                                     f'of OCFS2 domain {d["name"]})')
                elif state != 'already':
                    bad.append(vmid)
                run.log(f'VM {vmid}', 'ok' if state in ('set', 'already') else 'failed', said)
        # a datastore keeps snippets while a VM that names its copy is not moved
        stay = {t['was'] for t in todo if t['vmid'] in bad and t['was']}
        for sid, content in sorted(back.items()):
            run.check('datastores')
            if sid in stay:
                run.log('datastores', 'failed', f'{sid} keeps snippets: a VM that names the hookscript there was not '
                                                f'moved')
                continue
            ok, why = FL._pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}", {'content': content})
            if not ok:
                run.log('datastores', 'failed', f'{sid} keeps snippets: {why}')
                stay.add(sid)
                continue
            run.log('datastores', 'ok', f'{sid} takes {content}')
            FL._audit(run, 'ocfs2.vm.guard', f'Storage {sid} of OCFS2 domain {d["name"]} takes {content} again, no '
                                             f'longer the hookscript of the VM start guard')
        left, kept = sorted(bad), sorted(stay & set(back))
        if left:
            run.log('result', 'failed', f'VM {_vm_list(left)} not guarded, see their steps')
        _audit_end(run, what, done, left)
        if left or kept:
            run.finish('partial' if done or change or len(kept) < len(back) else 'failed',
                       f'{len(left)} VM(s) not guarded, see the steps' if left else
                       f"{', '.join(kept)} still take snippets, see the steps")
        else:
            run.finish('done', '')
    except nodejobs.StepFailed as e:
        FL._end(run, None, e.step, e.message, 'ocfs2.vm.guard', what)
    except Exception as e:
        log.error(f"[OCFS2] VM start guard {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, None, 'guard', f'{type(e).__name__} - see the PegaProx log', 'ocfs2.vm.guard', what)
    finally:
        nodejobs.close_all(shells)


def _audit_end(run, what, done, left):
    FL._audit(run, 'ocfs2.vm.guard', f"{what}: {len(done)} VM(s) guarded"
                                     + (f"; not guarded: VM {_vm_list(left)}" if left else ''))


PLANS = {'vm-guard': _plan}
RUNNERS = {'vm-guard': run_guard}
PARAMS = {'vm-guard': params}


# ---------------------------------------------------------------------------
# the VMs PegaProx makes or moves there
# ---------------------------------------------------------------------------

_UPID_NODE = re.compile(r'UPID:([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?):')
_after = set()
_after_lock = threading.Lock()


def _managed(cid):
    try:
        return [d for d in ocfs2_state.list_domains(cid) if d['datastores']]
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cid} unreadable, no VM start guard: {e}")
        return []


def _switched_on():
    if not ocfs2_state.datastores_enabled():
        return False
    try:
        return ocfs2_state.vm_start_guard_on()
    except ocfs2_state.Ocfs2StateError as e:
        log.warning(f"[OCFS2] {e}")
        return False


def guard_after(cluster_id, upid, vmid, why, mgr=None):
    """Once the task `upid` of PegaProx that made or moved the disks of VM `vmid` ended well,
    the guard's hookscript for the VM where its disks are on a datastore, in a thread of its
    own. False when nothing is followed: the switches off, no datastore in the cluster, too
    many at once (the status lists the VM and "Guard VM starts" takes it), or no task. Each
    task is followed on its own: the disks of a VM moved one by one leave their old datastore
    only with the last of them."""
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return False
    m = _UPID_NODE.match(upid) if isinstance(upid, str) and len(upid) <= 400 else None
    if m is None or not 1 <= vmid <= 999999999 or not _switched_on() or not _managed(cluster_id):
        return False
    return _launch((cluster_id, upid), _after_task, cluster_id, m.group(1), upid, vmid, why, mgr)


def guard_soon(cluster_id, vmid, why, mgr=None):
    """guard_vm() for a VM whose disks are in place already (an import that ended), in a
    thread of its own; False where nothing is started, as guard_after()."""
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return False
    if not 1 <= vmid <= 999999999 or not _switched_on() or not _managed(cluster_id):
        return False
    return _launch((cluster_id, f'vm:{vmid}'), _soon, cluster_id, vmid, why, mgr)


def _launch(key, target, *args):
    with _after_lock:
        if key in _after or len(_after) >= AFTER_MAX:
            return False
        _after.add(key)

    def run():
        try:
            target(*args)
        finally:
            with _after_lock:
                _after.discard(key)
    fn = ha.as_job(run, 'the VM start guard of a new VM')
    try:
        threading.Thread(target=fn, daemon=True, name=f'ocfs2-vmguard-{key[1][-24:]}').start()
    except Exception:
        with _after_lock:
            _after.discard(key)
        return False
    return True


def _soon(cid, vmid, why, mgr):
    try:
        guard_vm(mgr or cluster_managers.get(cid), cid, vmid, why)
    except Exception as e:
        log.warning(f"[OCFS2] VM start guard of VM {vmid} on {cid} after the {why}: {type(e).__name__}: {e}")


def _after_task(cid, node, upid, vmid, why, mgr):
    try:
        mgr = mgr or cluster_managers.get(cid)
        end, k = _mono() + TASK_WAIT, 0
        while True:
            st = mgr.get_task_status(node, upid) if mgr is not None else None
            if isinstance(st, dict) and st.get('status') == 'stopped':
                status = str(st.get('exitstatus') or '')
                if status == 'OK' or status.upper().startswith('WARNINGS'):
                    break
                return
            if _mono() > end:
                log.warning(f"[OCFS2] VM {vmid} on {cid}: the {why} did not end within {TASK_WAIT // 3600} h, no "
                            f"VM start guard set; the status lists it")
                return
            _sleep(TASK_EVERY[min(k, len(TASK_EVERY) - 1)])
            k += 1
        guard_vm(mgr, cid, vmid, why)
    except Exception as e:
        log.warning(f"[OCFS2] VM start guard of VM {vmid} on {cid} after the {why}: {type(e).__name__}: {e}")


def guard_vm(mgr, cid, vmid, why=''):
    """The guard's hookscript on one VM now, where it has disks on a datastore of the cluster and
    no hookscript (or the copy of node bundle 15). 'set', 'already', 'skipped' or 'failed'; never
    raises for the VM's sake."""
    if not ha.is_active() or not _switched_on() or mgr is None:
        return 'skipped'
    domains = _managed(cid)
    resources = ocfs2_health.pve_list(mgr, '/cluster/resources?type=vm', timeout=API_TIMEOUT)
    storages = ocfs2_health.pve_list(mgr, '/storage', timeout=API_TIMEOUT)
    if not domains or resources is None or storages is None:
        return 'skipped' if not domains else 'failed'
    row = next((r for r in resources if str(r.get('vmid')) == str(vmid)), None)
    if row is None or row.get('type') != 'qemu' or not isinstance(row.get('node'), str) \
            or not ocfs2_state.NODE_RE.fullmatch(row['node']):
        return 'skipped'
    node = row['node']
    st, cfg = ocfs2_health.pve_read(mgr, f"/nodes/{quote(node, safe='')}/qemu/{vmid}/config", timeout=API_TIMEOUT)
    if st != 200 or not isinstance(cfg, dict):
        log.warning(f"[OCFS2] VM start guard of VM {vmid} on {cid}: its config could not be read")
        return 'failed'
    guest = {'node': node, 'vmid': vmid, 'type': 'qemu', 'config': cfg, 'status': row.get('status'),
             'template': str(row.get('template') or '0') in ('1', 'True', 'true')}
    for d in domains:
        sids = [s['storeid'] for s in d['datastores']]
        on_mounts = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s) for s in sids])
        vm = vms_of([guest], on_mounts, sids).get(vmid)
        if vm is None:
            continue
        nodes = sorted(n['node'] for n in d['nodes'])
        if node not in nodes:
            return 'skipped'
        w = wanted(vm)
        if w is None:
            return 'already' if vm['hookscript'] == HOOKSCRIPT else 'skipped'
        # a node without the snippet on it could not start the VM any more
        old = _old_nodes(cid, d, nodes)
        if old:
            log.warning(f"[OCFS2] VM {vmid} on {cid} gets no VM start guard after the {why}: {', '.join(old)} run node "
                        f"scripts older than node bundle {LOCAL_BUNDLE}, or the last look could not read them")
            return 'skipped'
        e = storage_entry(storages)
        bad = storage_differs(e) if e is not None else None
        change = None if bad else storage_change(storages, nodes)
        if change:
            change, ok, bad = offer_storage(mgr, nodes)
            bad = None if ok else f'Proxmox VE did not take it: {bad}'
            if ok and change:
                # a change of the cluster's storages, audited as "Guard VM starts" audits it
                _audit(mgr, cid, f"Storage {STORAGE} {'made' if change[0] == 'create' else 'offered'} for "
                                 f"{', '.join(change[1])}, for the hookscript of the VM start guard of OCFS2 domain "
                                 f"{d['name']} (after the {why} of VM {vmid} by PegaProx)")
        if bad:
            log.warning(f"[OCFS2] VM {vmid} on {cid} gets no VM start guard after the {why}: the storage {STORAGE} "
                        f"{bad}")
            return 'failed'
        shells, errors = nodejobs.open_shells(mgr, [node], opener=_opener or FL._opener)
        try:
            if node not in shells:
                log.warning(f"[OCFS2] VM start guard of VM {vmid} on {cid}: {errors.get(node) or 'no SSH login'}")
                return 'failed'
            state, text = guard_on_node(shells[node], {vmid: w[0]}).get(vmid, ('failed', 'no answer'))
        finally:
            nodejobs.close_all(shells)
        if state == 'set':
            _audit(mgr, cid, f'VM {vmid} on {node}: hookscript {HOOKSCRIPT} set after the {why} by PegaProx '
                             f'(VM start guard of OCFS2 domain {d["name"]})')
            log.info(f"[OCFS2] VM {vmid} on {cid}: the hookscript of the VM start guard is set after the {why}")
            return 'set'
        if state != 'already':
            log.warning(f"[OCFS2] VM start guard of VM {vmid} on {cid} after the {why}: {state} {text}")
        return 'already' if state == 'already' else 'failed'
    return 'skipped'


def _audit(mgr, cid, text):
    try:
        from pegaprox.utils.audit import log_audit
        log_audit('system', 'ocfs2.vm.guard', text, cluster=FL._label(mgr, cid), cluster_id=cid)
    except Exception as e:
        log.warning(f"[OCFS2] audit of the VM start guard not written: {e}")


# ---------------------------------------------------------------------------
# the status
# ---------------------------------------------------------------------------

def _guard_nodes(look):
    """{node: its vmlock section} of the nodes whose node scripts bring the guard; a section that
    could not be read is unknown."""
    out, unknown = {}, []
    for n, p in sorted(look.readable.items()):
        v = ocfs2_eval._bundle_of(p)
        if v is None or v < BUNDLE:
            continue
        sec = p.get('vmlock') or {}
        if sec.get('state') != 'ok':
            unknown.append(ocfs2_eval._unknown(n, 'VM start guard', sec.get('error')))
            continue
        out[n] = sec
    return out, unknown


def _running(look):
    """{vmid: {node}} of the QEMUs the nodes run: the guard's list, the qemu section elsewhere."""
    out = {}
    for n, p in look.readable.items():
        sec = p.get('vmlock') or {}
        if sec.get('state') == 'ok':
            vmids = sec['running']
        elif (p.get('qemu') or {}).get('state') == 'ok':
            vmids = p['qemu']['vms']
        else:
            continue
        for v in vmids:
            out.setdefault(v, set()).add(n)
    return out


def _age(sec, at):
    return sec['now'] - at if isinstance(at, int) and isinstance(sec.get('now'), int) else None


def items(look):
    """(items, unknown, view, carry) of one look; see the module text. view: the switch, the VMs
    on the datastores without the hookscript ('unguarded', running ones first), those with
    their own ('own'), how many have it ('guarded'), those that still name the copy on a
    datastore ('on_datastore') and the VMs that run twice ('twice')."""
    d = look.domain
    if not look.managed:
        return [], [], None, {}
    want = d.get('vm_start_guard')
    sids = [ds.get('storeid') for ds in d.get('datastores') or () if ds.get('storeid')]
    nodes, unknown = _guard_nodes(look)
    out = []
    vms = vms_of(look.guests, look.on_mounts, sids) if look.guests is not None else None
    view = {'switch': want, 'unguarded': [], 'running_unguarded': 0, 'own': [], 'guarded': 0, 'on_datastore': [],
            'twice': []}
    if want is False:
        out.append(ocfs2_eval.item('vm_start_guard_off', 'info',
                                   'The VM start guard is switched off (ocfs2_vm_start_guard): nothing keeps a VM on '
                                   'these datastores from being started on a second node while it runs, as QEMU\'s '
                                   'own image locks stay on their node with o2cb.'))
    for n, sec in sorted(nodes.items()):
        if isinstance(want, bool) and sec['switch'] != want:
            out.append(ocfs2_eval.item(
                'vm_start_guard_differs', 'warning',
                f"The VM start guard is {'on' if want else 'off'} on this PegaProx (ocfs2_vm_start_guard), but "
                f"{'off' if want else 'on'} on {n}: \"Update node scripts\" writes it to the nodes.", node=n))
    if vms is not None:
        for vmid, vm in sorted(vms.items()):
            if vm['template']:
                continue
            if vm['hookscript'] == HOOKSCRIPT:
                view['guarded'] += 1
            elif on_datastore(vm['hookscript']):
                view['on_datastore'].append(vmid)
            elif vm['hookscript']:
                view['own'].append(vmid)
            else:
                view['unguarded'].append(vmid)
        running = [v for v in view['unguarded'] if vms[v]['running']]
        view['running_unguarded'] = len(running)
        view['unguarded'] = running + [v for v in view['unguarded'] if not vms[v]['running']]
        if want is True and running:
            out.append(_unguarded(look, nodes, vms, running))
        if view['on_datastore']:
            on = view['on_datastore']
            out.append(ocfs2_eval.item(
                'vm_start_hookscript_on_datastore', 'warning',
                f"{len(on)} VM(s) run the hookscript of the VM start guard from a datastore, where node bundle 15 put "
                f"it: VM {_vm_list(on)}. Root runs it at every start on every node, and a host that has the LUN "
                f"outside the cluster can change it there. \"Guard VM starts\" moves them to the copy each node keeps "
                f"in {STORAGE}.", vmids=on[:ocfs2_eval.HINT_VMIDS_MAX], count=len(on)))
        out.extend(_storage_items(look, vms))
        if view['own']:
            out.append(ocfs2_eval.item(
                'vm_start_own_hookscript', 'info',
                f"{len(view['own'])} VM(s) with disks on these datastores have a hookscript of their own and are not "
                f"guarded: VM {_vm_list(view['own'])}. Call the guard from it (Runbooks: A VM runs on two nodes).",
                vmids=view['own'][:ocfs2_eval.HINT_VMIDS_MAX], count=len(view['own'])))
    out.extend(_twice(look, nodes, vms, view))
    if want is True:
        out.extend(_snippet_missing(look, nodes))
        out.extend(_not_running(look, nodes, vms))
        out.extend(_waiting(nodes))
    return out, unknown, view, {}


_UNGUARDED = {
    'held': 'their node holds their disks, but a start on another node is not refused and would run them twice '
            'on the same disks.',
    'old': f'their node runs node scripts older than node bundle {LOCAL_BUNDLE}, or ones the last look could not '
           f'read, too old to guard them: nothing holds their disks there, and a start on another node is not '
           f'refused and would run them twice on the same disks. "Update node scripts" first.',
    'bare': 'no holder of the VM start guard holds their disks on their node yet: its reconcile adopts a running VM '
            'within a minute, and until then a start on another node is not refused.',
}


def _unguarded(look, nodes, vms, running):
    """vm_start_unguarded for the running VMs without the hookscript, said as their nodes have it:
    a holder that holds the disks (the guard of the node adopted the VM), node scripts older than
    LOCAL_BUNDLE or not read, where nothing holds them, or a node of the guard without a holder
    of the VM yet. The disks are said to be held only where a holder was seen holding them."""
    by = {'held': [], 'old': [], 'bare': []}
    for v in running:
        n = vms[v]['node']
        h = ((nodes.get(n) or {}).get('holders') or {}).get(v) or {}
        if h.get('alive') and h.get('state') == 'holding':
            by['held'].append(v)
        else:
            b = ocfs2_eval._bundle_of(look.readable.get(n) or {})
            by['old' if b is None or b < LOCAL_BUNDLE else 'bare'].append(v)
    groups = [(k, by[k]) for k in ('held', 'old', 'bare') if by[k]]
    text = (f"{len(running)} VM(s) with disks on these datastores run without the hookscript of the VM start guard: "
            f"VM {_vm_list(running)}.")
    for k, vmids in groups:
        said = _UNGUARDED[k]
        text += f" {said[0].upper()}{said[1:]}" if len(groups) == 1 else f" VM {_vm_list(vmids)}: {said}"
    return ocfs2_eval.item('vm_start_unguarded', 'warning', text + ' "Guard VM starts" gives them the hookscript.',
                           vmids=running[:ocfs2_eval.HINT_VMIDS_MAX], count=len(running),
                           held=len(by['held']), old_scripts=len(by['old']))


def _storage_items(look, vms):
    """vm_start_guard_storage: VMs that name the hookscript while its storage is not there or is
    not the one PegaProx makes; Proxmox VE refuses to start them, or runs what that storage holds."""
    named = sorted(v for v, vm in (vms or {}).items() if vm['hookscript'] == HOOKSCRIPT)
    if not named or look.storages is None:
        return []
    e = storage_entry(look.storages)
    why = 'it is not there' if e is None else storage_differs(e)
    if why is None:
        return []
    return [ocfs2_eval.item(
        'vm_start_guard_storage', 'warning',
        f"{len(named)} VM(s) name the hookscript {HOOKSCRIPT}, but the storage {STORAGE} is not the one PegaProx "
        f"makes ({why}): VM {_vm_list(named)}. Proxmox VE does not start them, or runs what that storage holds. "
        f"\"Guard VM starts\" makes the storage where it is missing.", vmids=named[:ocfs2_eval.HINT_VMIDS_MAX],
        count=len(named), storage=STORAGE)]


def _snippet_missing(look, nodes):
    """vm_start_snippet_missing: a node of node bundle 16 on which the snippet is missing or not
    the one its node scripts ship; a guarded VM does not start there."""
    out = []
    for n, sec in sorted(nodes.items()):
        v = ocfs2_eval._bundle_of(look.readable.get(n) or {})
        if v is None or v < LOCAL_BUNDLE or sec.get('snippet') in (None, 'ok'):
            continue
        how = 'not there' if sec['snippet'] == 'missing' else 'not the one of its node scripts'
        out.append(ocfs2_eval.item(
            'vm_start_snippet_missing', 'warning',
            f"The hookscript snippet of the VM start guard is {how} on {n} ({ocfs2_files.SNIPPET_PATH}): a guarded "
            f"VM does not start there. Its reconcile writes it every minute; where it does not, look at the journal "
            f"of pegaprox-ocfs2-vmlock.service on {n}.", node=n))
    return out


def _twice(look, nodes, vms, view):
    """vm_runs_twice: a VM whose QEMU runs on two nodes and is not being migrated, or one whose
    holder finds an image of it held by another node."""
    out = []
    runs = _running(look)
    busy = {}
    for n, sec in nodes.items():
        for vmid, h in sec['holders'].items():
            if h['alive'] and h['state'] == 'holding' and (h['busy_count'] or 0) > 0:
                busy.setdefault(vmid, {})[n] = h
    ours_too = set(vms or ()) | {v for sec in nodes.values() for v in sec['holders']}
    for vmid in sorted(set(busy) | {v for v, where in runs.items() if len(where) > 1}):
        if vmid not in ours_too:
            continue
        where = sorted(runs.get(vmid) or ())
        if vmid not in busy:
            vm = (vms or {}).get(vmid) or {}
            follow = any((sec['holders'].get(vmid) or {}).get('mode') == 'follow' for sec in nodes.values())
            if vm.get('lock') == 'migrate' or follow:
                continue
        held = sorted({img for h in (busy.get(vmid) or {}).values() for img in h['busy']})
        text = f"VM {vmid} runs on {' and '.join(where) if where else 'a node'}"
        if vmid in busy:
            text += (f"; on {', '.join(sorted(busy[vmid]))} the VM start guard finds its image(s) "
                     f"{', '.join(held) or '?'} held by another node")
        out.append(ocfs2_eval.item(
            'vm_runs_twice', 'critical',
            f"{text}. Two QEMUs writing the same disks destroy them: stop the VM on the node that should not run "
            f"it (qm stop there, not a shutdown that waits), then look at its disks (Runbooks: A VM runs on two "
            f"nodes).", vmid=vmid, nodes=where, images=held[:8]))
        view['twice'].append(vmid)
    return out


def _not_running(look, nodes, vms):
    """vm_start_guard_not_running: the reconcile timer of a guard node that is not active, and
    VMs with disks on the datastores that run there without a holder a while after their start."""
    out = []
    for n, sec in sorted(nodes.items()):
        units = (look.readable.get(n) or {}).get('units') or {}
        u = ((units.get('units') or {}).get(TIMER) or {}) if units.get('state') == 'ok' else None
        if u is not None and u.get('active') != 'active':
            out.append(ocfs2_eval.item(
                'vm_start_guard_not_running', 'warning',
                f"The reconcile of the VM start guard on {n} does not run ({TIMER} is "
                f"{u.get('active') or 'not known to systemd'}): a VM started there without its hookscript keeps no "
                f"holder, and the snippet does not reach a new datastore. Start {TIMER} on {n}, or update the node "
                f"scripts.", node=n))
        if vms is None:
            continue
        bare = []
        for vmid, started in sorted(sec['running'].items()):
            if vmid not in vms or vms[vmid]['template']:
                continue
            h = sec['holders'].get(vmid)
            if h and h['alive']:
                continue
            # one that just started is the reconcile's for another minute; one whose start
            # cannot be told is left to the next look
            age = _age(sec, started)
            if age is None or age < ADOPT_GRACE_S:
                continue
            bare.append(vmid)
        if bare:
            out.append(ocfs2_eval.item(
                'vm_start_guard_not_running', 'warning',
                f"{n} runs VM {_vm_list(bare)} without a holder of the VM start guard: nothing holds their disks there, "
                f"and a start on another node is not refused. Its reconcile adopts them within a minute; where it "
                f"does not, look at the journal of pegaprox-ocfs2-vmlock.service on {n}.", node=n,
                vmids=bare[:ocfs2_eval.HINT_VMIDS_MAX]))
    return out


def _waiting(nodes):
    out = []
    for n, sec in sorted(nodes.items()):
        for vmid, h in sorted(sec['holders'].items()):
            if not h['alive'] or h['mode'] != 'follow' or h['state'] != 'waiting':
                continue
            age = _age(sec, h['here'])
            if age is None or age < FOLLOW_WAIT_S:
                continue
            out.append(ocfs2_eval.item(
                'vm_start_guard_waiting', 'warning',
                f"VM {vmid} was migrated to {n} {age // 60} min ago, and the holder there still waits for "
                f"{', '.join(h['busy']) or 'its images'}: the source node holds them, so the VM may still run there "
                f"too, or its holder did not let go. Look on the source node (qm list, systemctl status "
                f"pegaprox-ocfs2-vmlock-{vmid}) (Runbooks: A VM runs on two nodes).", node=n, vmid=vmid,
                images=list(h['busy'])))
    return out


def public(view):
    """Counts only: which VMs is for a caller who sees them, through the items."""
    view = view or {}
    return {'switch': view.get('switch'), 'unguarded': len(view.get('unguarded') or ()),
            'running_unguarded': view.get('running_unguarded') or 0, 'own': len(view.get('own') or ()),
            'guarded': view.get('guarded') or 0, 'on_datastore': len(view.get('on_datastore') or ()),
            'twice': len(view.get('twice') or ())}
