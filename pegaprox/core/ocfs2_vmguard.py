# -*- coding: utf-8 -*-
"""The VM start guard of the OCFS2 datastores: a VM runs on one node at a time - MK Dec 2026

VMFS keeps a VM on one host with its locks on the disk. On OCFS2, QEMU's own image locks do
not get that far: they are fcntl locks, and o2cb keeps those on the node that takes them (it
has no plock op), so a second node starts the same VM on the same images and sees nothing.
flock(2) goes through the DLM on o2cb and every node sees it. The guard of node bundle 15
(packaging/ocfs2/ocfs2-vmlock) holds flock -x on each image of a VM on the node that runs it,
from the hookscript of the VM; a start on another node waits 10 s per image there and is
refused (HA tries again). The reconcile of each node, every minute, adopts a VM that runs
without its holder. Containers are not guarded.

  hookscript   <storeid>:snippets/pegaprox-ocfs2-vmlock.sh: the snippet on a datastore the
               VM has disks on, which the guard of each node keeps there. Only root may set a
               hookscript, so PegaProx sets it over the node login (step vmguard, qm set with
               the digest of the config it read), never through the API token. A VM with a
               hookscript of its own keeps it and is not guarded.
  vm-guard     the op of "Guard VM starts": the storages of the datastores take snippets,
               then every VM of the domain with disks there gets the hookscript, where it has
               none or has the guard's on a datastore it has no disk on any more. cluster.admin,
               vm.config on each VM, the password; every VM audited
  guard_after  the same for one VM PegaProx made, cloned, imported or moved onto a datastore,
               once its task ended well, in a thread of its own; never in the way of what made
               it. Under ocfs2_enabled and ocfs2_vm_start_guard. guard_soon() for an import
               that ended already, guard_vm() where a job of PegaProx waits for it (fast clone)
  status       (ocfs2_eval._ITEM_MODULES) vm_runs_twice, a VM that runs on two nodes or whose
               image another node holds, critical; vm_start_unguarded, VMs that run without
               the hookscript; vm_start_guard_not_running, a node whose reconcile does not run
               or that runs a VM without its holder; vm_start_guard_waiting, the target of a
               migration still waiting for the source; vm_start_guard_differs, a node switched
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
BUNDLE = 15
TIMER = 'pegaprox-ocfs2-vmlock.timer'
SNIPPET = ocfs2_files.SNIPPET
OURS = re.compile(r'([A-Za-z][A-Za-z0-9_.-]{0,62}[A-Za-z0-9]):snippets/' + re.escape(SNIPPET))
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


def hookscript(sid):
    return f'{sid}:snippets/{SNIPPET}'


def ours(value):
    """The datastore of a hookscript that is the guard's, None for any other."""
    m = OURS.fullmatch(value) if isinstance(value, str) else None
    return m.group(1) if m else None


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


def snippet_storages(storages, sids):
    """The datastores of `sids` whose PVE storage of the same name is a directory storage on
    its mount: the hookscript names that storage, and the guard of each node keeps the
    snippet in the mount's snippets."""
    out = set()
    for e in storages or ():
        sid = e.get('storage') if isinstance(e, dict) else None
        if sid in sids and e.get('type') == 'dir' and ocfs2_eval._norm(e.get('path')) == ocfs2_files.mountpoint(sid):
            out.add(sid)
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


def wanted(vm, usable):
    """(storeid, what it has now: None or the datastore of the guard's hookscript) for a VM
    that should get the guard's hookscript, None for one that is fine or not PegaProx's to
    change. usable: the datastores whose snippet a hookscript can name."""
    if vm['template']:
        return None
    have = ours(vm['hookscript'])
    if vm['hookscript'] and have is None:
        return None
    if have in vm['sids']:
        return None
    to = next((s for s in vm['sids'] if s in usable), None)
    if to is None:
        return None
    return to, have


# ---------------------------------------------------------------------------
# the op: Guard VM starts
# ---------------------------------------------------------------------------

def params(args):
    return {}


def _vm_list(vmids, most=12):
    ids = sorted(vmids)
    return ', '.join(str(v) for v in ids[:most]) + (f' and {len(ids) - most} more' if len(ids) > most else '')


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
    on_mounts = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s) for s in sids])
    guests, unknown, _notes, _held = ocfs2_health.guests_on(p.ctx['reads'], nodes, on_mounts,
                                                            _mono() + GUESTS_BUDGET)
    if guests is None or unknown:
        why = '; '.join(str(u.get('why')) for u in unknown or ()) or 'the guest list could not be read'
        p.add(FL._item('guests_unreadable', 'refusal', f'The VMs on the datastores could not all be read: {why}.'))
        return
    usable = snippet_storages(storages, sids)
    for sid in sorted(set(sids) - usable):
        p.add(FL._item('no_snippet_storage', 'warning',
                       f'{sid} has no directory storage of that name on {ocfs2_files.mountpoint(sid)}: a VM with '
                       f'disks only there gets no hookscript.'))
    fix = {}
    for e in storages or ():
        sid = e.get('storage')
        if sid in usable:
            content = [c.strip() for c in str(e.get('content') or '').split(',') if c.strip()]
            if 'snippets' not in content:
                fix[sid] = ','.join(content + ['snippets'])
    vms = vms_of(guests, on_mounts, sids)
    scripts = (ocfs2_health.cached(p.cid, d['name']) or {}).get('scripts') or {}
    old = sorted(n for n, v in scripts.items() if isinstance(v, int) and v < BUNDLE)
    todo, own, left, guarded = [], [], [], 0
    for vmid, vm in sorted(vms.items()):
        if vm['template']:
            continue
        w = wanted(vm, usable)
        if vm['hookscript'] and ours(vm['hookscript']) is None:
            own.append(vmid)
        elif w is None:
            guarded += ours(vm['hookscript']) is not None
        elif vm['node'] not in nodes or vm['node'] in old:
            left.append(vmid)
        else:
            todo.append({'vmid': vmid, 'node': vm['node'], 'storeid': w[0], 'was': w[1]})
    if old:
        p.add(FL._item('scripts_outdated', 'warning',
                       f"{', '.join(old)} run{'s' if len(old) == 1 else ''} node scripts without the VM start guard: "
                       f"run \"Update node scripts\" first, their VMs stay as they are.", None))
    if left:
        p.add(FL._item('vm_guard_left', 'warning',
                       f'VM {_vm_list(left)} stay as they are: they are on a node without the guard or outside the '
                       f'domain.'))
    if own:
        p.add(FL._item('vm_start_own_hookscript', 'info',
                       f'VM {_vm_list(own)} have a hookscript of their own, which stays: they are not guarded. Only '
                       f'one hookscript runs per VM; call the guard from yours to guard them (Runbooks: A VM runs on '
                       f'two nodes).'))
    if not todo and not fix:
        p.add(FL._item('vm_guard_nothing', 'refusal',
                       f'Every VM on the datastores that can get the hookscript has it ({guarded}).'))
    p.ctx.update(todo=todo, fix=fix, guests=[{'vmid': t['vmid'], 'type': 'qemu'} for t in todo])
    p.basis.update(todo=[[t['vmid'], t['node'], t['storeid'], t['was']] for t in todo], fix=sorted(fix.items()),
                   own=own)
    p.facts.update(guard=[dict(t) for t in todo], own=own, left=left, guarded=guarded,
                   storages=sorted(fix))
    if fix:
        p.step('storage', f"Let the storage{'s' if len(fix) > 1 else ''} {', '.join(sorted(fix))} take snippets as "
                          f"well, for the hookscript")
    by = {}
    for t in todo:
        by.setdefault(t['node'], []).append(t['vmid'])
    for n in sorted(by):
        p.step(f'guard-{n}', f"On {n}: the hookscript snippet onto the datastores, then the hookscript of VM "
                             f"{_vm_list(by[n])} (qm set as root, only where it is still what was read)")


def _fix_storages(run, mgr, fix):
    for sid, content in sorted(fix.items()):
        run.check('storage')
        ok, why = FL._pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}", {'content': content})
        if not ok:
            raise nodejobs.StepFailed('storage', f'The storage {sid} does not take snippets: {why}')
        run.log('storage', 'ok', f'{sid} takes {content}')
        FL._audit(run, 'ocfs2.vm.guard', f'Storage {sid} of OCFS2 domain {run.domain} takes {content}, for the '
                                         f'hookscript of the VM start guard')


_SAID = {'set': 'the hookscript of the VM start guard is set', 'already': 'it has the hookscript already',
         'gone': 'it is no longer on this node', 'other': 'its hookscript changed meanwhile and stays: {text}',
         'failed': '{text}'}


def guard_on_node(shell, sid, vms):
    """{vmid: (state, text)} of the step vmguard for the VMs of one node, PER_CALL at a time;
    a call that did not come back whole answers 'failed' for each of its VMs."""
    out = {}
    ids = sorted(vms)
    for k in range(0, len(ids), PER_CALL):
        part = {v: vms[v] for v in ids[k:k + PER_CALL]}
        res = ocfs2_steps.run(shell, ocfs2_steps.vmguard(sid, part))
        if not res.get('ok'):
            for v in part:
                out[v] = ('failed', res.get('error') or 'the step failed')
            continue
        out.update(res['vms'])
    return out


def run_guard(run, plan):
    mgr = plan.ctx['mgr']
    d = plan.ctx['domain']
    todo, fix = plan.ctx['todo'], plan.ctx['fix']
    what = f"VM start guard on the VMs of OCFS2 domain {d['name']}"
    shells = {}
    try:
        if fix:
            _fix_storages(run, mgr, fix)
        by = {}
        for t in todo:
            by.setdefault(t['node'], {}).setdefault(t['storeid'], {})[t['vmid']] = t['was']
        shells, errors = nodejobs.open_shells(mgr, sorted(by), opener=_opener or FL._opener)
        shells = FL._leased(run, shells)
        done, bad = [], []
        for n in sorted(by):
            step = f'guard-{n}'
            if n not in shells:
                why = errors.get(n) or 'no SSH login'
                run.log(step, 'failed', why)
                bad.extend(v for per in by[n].values() for v in per)
                continue
            run.check(step)
            for sid, vms in sorted(by[n].items()):
                got = guard_on_node(shells[n], sid, vms)
                for vmid in sorted(vms):
                    state, text = got.get(vmid, ('failed', 'no answer'))
                    said = _SAID[state].format(text=text)
                    if state == 'set':
                        done.append(vmid)
                        FL._audit(run, 'ocfs2.vm.guard', f'VM {vmid} on {n}: hookscript {hookscript(sid)} set (VM '
                                                         f'start guard of OCFS2 domain {d["name"]})')
                    elif state != 'already':
                        bad.append(vmid)
                    run.log(f'VM {vmid}', 'ok' if state in ('set', 'already') else 'failed', said)
        left = sorted(bad)
        if left:
            run.log('result', 'failed', f'VM {_vm_list(left)} not guarded, see their steps')
        _audit_end(run, what, done, left)
        run.finish('done' if not left else ('partial' if done or fix else 'failed'),
                   f'{len(left)} VM(s) not guarded, see the steps' if left else '')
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
    no hookscript (or the guard's on a datastore it left). 'set', 'already', 'skipped' or
    'failed'; never raises for the VM's sake."""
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
        if node not in {n['node'] for n in d['nodes']}:
            return 'skipped'
        w = wanted(vm, snippet_storages(storages, sids))
        if w is None:
            return 'already' if ours(vm['hookscript']) else 'skipped'
        sid, was = w
        _storage_takes_snippets(mgr, storages, sid)
        shells, errors = nodejobs.open_shells(mgr, [node], opener=_opener or FL._opener)
        try:
            if node not in shells:
                log.warning(f"[OCFS2] VM start guard of VM {vmid} on {cid}: {errors.get(node) or 'no SSH login'}")
                return 'failed'
            state, text = guard_on_node(shells[node], sid, {vmid: was}).get(vmid, ('failed', 'no answer'))
        finally:
            nodejobs.close_all(shells)
        if state == 'set':
            _audit(mgr, cid, f'VM {vmid} on {node}: hookscript {hookscript(sid)} set after the {why} by PegaProx '
                             f'(VM start guard of OCFS2 domain {d["name"]})')
            log.info(f"[OCFS2] VM {vmid} on {cid}: the hookscript of the VM start guard is set after the {why}")
            return 'set'
        if state != 'already':
            log.warning(f"[OCFS2] VM start guard of VM {vmid} on {cid} after the {why}: {state} {text}")
        return 'already' if state == 'already' else 'failed'
    return 'skipped'


def _storage_takes_snippets(mgr, storages, sid):
    e = next((x for x in storages if x.get('storage') == sid), None) or {}
    content = [c.strip() for c in str(e.get('content') or '').split(',') if c.strip()]
    if 'snippets' in content:
        return
    ok, why = FL._pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}", {'content': ','.join(content + ['snippets'])})
    if not ok:
        log.warning(f"[OCFS2] the storage {sid} does not take snippets: {why}")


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
    their own ('own'), how many have it ('guarded') and the VMs that run twice ('twice')."""
    d = look.domain
    if not look.managed:
        return [], [], None, {}
    want = d.get('vm_start_guard')
    sids = [ds.get('storeid') for ds in d.get('datastores') or () if ds.get('storeid')]
    nodes, unknown = _guard_nodes(look)
    out = []
    vms = vms_of(look.guests, look.on_mounts, sids) if look.guests is not None else None
    view = {'switch': want, 'unguarded': [], 'running_unguarded': 0, 'own': [], 'guarded': 0, 'twice': []}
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
            if vm['hookscript'] and ours(vm['hookscript']) is None:
                view['own'].append(vmid)
            elif ours(vm['hookscript']) is not None:
                view['guarded'] += 1
            else:
                view['unguarded'].append(vmid)
        running = [v for v in view['unguarded'] if vms[v]['running']]
        view['running_unguarded'] = len(running)
        view['unguarded'] = running + [v for v in view['unguarded'] if not vms[v]['running']]
        if want is True and running:
            out.append(ocfs2_eval.item(
                'vm_start_unguarded', 'warning',
                f"{len(running)} VM(s) with disks on these datastores run without the hookscript of the VM start guard: "
                f"VM {_vm_list(running)}. Their node holds their disks, but a start on another node is not refused "
                f"and would run them twice on the same disks. \"Guard VM starts\" gives them the hookscript.",
                vmids=running[:ocfs2_eval.HINT_VMIDS_MAX], count=len(running)))
        if view['own']:
            out.append(ocfs2_eval.item(
                'vm_start_own_hookscript', 'info',
                f"{len(view['own'])} VM(s) with disks on these datastores have a hookscript of their own and are not "
                f"guarded: VM {_vm_list(view['own'])}. Call the guard from it (Runbooks: A VM runs on two nodes).",
                vmids=view['own'][:ocfs2_eval.HINT_VMIDS_MAX], count=len(view['own'])))
    out.extend(_twice(look, nodes, vms, view))
    if want is True:
        out.extend(_not_running(look, nodes, vms))
        out.extend(_waiting(nodes))
    return out, unknown, view, {}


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
            'guarded': view.get('guarded') or 0, 'twice': len(view.get('twice') or ())}
