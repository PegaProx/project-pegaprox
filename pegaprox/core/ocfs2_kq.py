# -*- coding: utf-8 -*-
"""A kernel checked on the cluster that runs it, and the pin that keeps a node on one that
was - MK Dec 2026

PegaProx ships no kernel list of its own runs yet, and the reboot gate holds a node whose next
kernel nobody rated (core/ocfs2_kernels.py). The check rates a kernel on the customer's own
cluster, one node at a time:

  maintenance  the node goes into maintenance the usual way (manager.enter_maintenance_mode)
               and the job waits until no guest runs there any more
  leave        its datastores unmounted, o2cb stopped: the others need not wait out the dead
               time for it
  pin          the pins read and the new one noted as PegaProx's first, then the running
               kernel pinned for good and the candidate for the next boot only, read back
               before anything reboots. A candidate that reaches userspace drops its one-time
               pin itself (proxmox-boot-cleanup.service), so a plain reboot afterwards boots
               the pinned kernel again
  reboot       the reboot a node update sends (manager.reboot_node_now), and its wait; once it
               went out nothing is taken back
  checks       modules, o2cb, regions, mount, the DLM join next to the other kernels, O_DIRECT,
               cross-node I/O, lock ping-pong in one directory, reflink, punch hole, the
               kernel log, unmount and mount again. Never a crash, a path loss or a fence
  soak         the node stays a member, without guests, while the watch looks at it; another
               kernel or another boot than the checks ran in fails it
  end          passed: the entry, the pins back as they were, out of maintenance, the guests
               back where asked. Failed after userspace: a bad entry, the node out again (or
               not, when the failed kernel holds on to the domain) and rebooted into the
               pinned kernel, back into the domain, the pin kept

A node that does not come back is left alone: a kernel that never reaches userspace stays
GRUB's default, and only the boot menu on its console gets it out (Advanced options). One
that answers from the boot it had never rebooted: it goes back as it was, or, after a failed
check, stays out of the domain with its pin.

The running kernel is checked the same way, with a plain reboot into it.

The guard (op kernel-guard, started by the status loop with OCFS2 changes on) pins the running
kernel of a member whose next boot is not rated tested, and lifts that pin once it is; it never
touches a pin it did not set. Every pin PegaProx sets is noted before it is written
(ocfs2_kernel_pins), and a note whose pin is gone is dropped.
"""

import logging
import time
from datetime import datetime

from pegaprox.core import ha, nodejobs, ocfs2_eval, ocfs2_jobs, ocfs2_kernels, ocfs2_state, ocfs2_steps
from pegaprox.core import ocfs2_flows as FL
from pegaprox.core import ocfs2_maint as M

log = logging.getLogger(__name__)

OPS = ('kernel-qualify', 'kernel-guard')
NO_PASSWORD = ('kernel-guard',)
BLOCKERS = frozenset()

KEY = 'ocfs2_kq'
CHECKS = ocfs2_state.KQ_CHECKS
SOAK_DEFAULT, SOAK_MIN, SOAK_MAX = 60, 15, ocfs2_state.KQ_SOAK_MAX
REBOOT_WAIT = 1200
EVACUATION_WAIT = 4 * 3600
# a node mounts its datastores about 72 s after its boot; a slow one gets more
SETTLE_WAIT = 600
LOOK_EVERY = 10
SOAK_EVERY = 120
# how long the soak keeps looking at a node it cannot read; still blind after that, the job
# stops without rating the kernel
SOAK_BLIND_FOR = 600
PINGPONG_TURNS, PINGPONG_COUNT = 8, 32
LOGIN_TRIES = 6
WAY_OUT = ('pick the previous kernel under "Advanced options" in its boot menu, on the console of the node')
SUPPORT_NOTE = ('OCFS2 is part of the mainline Linux kernel and gets fixes, but no new features. Proxmox does not '
                'support it. PegaProx lets a node boot a new kernel only after checking OCFS2 on it.')
# what the watch reports that ends a soak: a heartbeat stall, a region down, new kernel lines
SOAK_CODES = frozenset(('heartbeat_write_hung', 'heartbeat_fence_risk', 'heartbeat_region_failed',
                        'o2cb_not_running', 'kmsg_hb_write_hung', 'kmsg_hb_all_hung', 'kmsg_hb_write_timeout',
                        'kmsg_hb_io_error', 'kmsg_o2net_idle', 'kmsg_o2net_no_conn'))
# a next boot the guard does not leave to chance
GUARDED = ('untested', 'unknown', 'bad', 'not_ready')
# the check chosen at setup starts on its own only this long after the creation
AFTER_WINDOW = 2 * 3600
# refusals of that check that pass on their own: nothing is kept on the domain, and the next
# look tries again while the window is open
PASSING = frozenset(('kq_job_running', 'jobs_unreadable', 'node_unreadable', 'kernels_unreadable', 'refs_unreadable',
                     'pve_unreadable', 'ocfs2_unreadable', 'ocfs2_fsck_running'))
SCRATCH = 'the scratch files removed'


def _mono():
    return time.monotonic()


def _sleep(s):
    time.sleep(s)


def _now():
    return time.time()


_item = FL._item


# ---------------------------------------------------------------------------
# what each node runs and boots, as the status and the wizard show it
# ---------------------------------------------------------------------------

def _rate(release, entries, cid, boot=None):
    """(state, source) of a release; not_ready where the probe says OCFS2 would not come up."""
    if boot is not None and release and not ocfs2_kernels.readiness(boot, release)['ready']:
        return 'not_ready', None
    st = ocfs2_kernels.status(release, entries, cid)
    return st['state'], st['source']


def node_kernels(probe, entries, cid, pin_row=None):
    """{'running', 'running_state', 'running_source', 'next_boot', 'next_state', 'next_source',
    'pin'} of one node from its probe; the states those of ocfs2_kernels.STATES or not_ready.
    pin: {'kernel', 'next_boot_kernel', 'by' ('pegaprox' | 'admin' | None), 'reason'} or None
    without either pin."""
    boot = (probe or {}).get('boot') or {}
    running = M._running_kernel(probe)
    out = {'running': running, 'running_state': None, 'running_source': None, 'next_boot': None,
           'next_state': None, 'next_source': None, 'pin': None}
    if running:
        out['running_state'], out['running_source'] = _rate(running, entries, cid)
    if boot.get('state') != 'ok':
        return out
    nb = ocfs2_kernels.next_boot(boot)
    out['next_boot'], out['next_source'] = nb['kernel'], nb['source']
    if nb['kernel']:
        out['next_state'] = _rate(nb['kernel'], entries, cid, boot)[0]
    else:
        out['next_state'] = 'unknown'
    if boot.get('pin') or boot.get('nextpin'):
        ours = pin_row is not None and boot.get('pin') == pin_row.get('kernel')
        reason = None
        if ours and pin_row.get('reason') == 'failed':
            reason = pin_row.get('why') or f"pinned to {pin_row['kernel']} because {pin_row.get('held')} failed"
        elif ours and pin_row.get('reason') == 'check':
            reason = f"pinned by the kernel check of {pin_row.get('held') or '?'}"
        elif ours:
            reason = f"next boot {pin_row.get('held') or '?'} not tested on this cluster"
        out['pin'] = {'kernel': boot.get('pin'), 'next_boot_kernel': boot.get('nextpin'),
                      'by': 'pegaprox' if ours else ('admin' if boot.get('pin') else None), 'reason': reason}
    return out


def kernels_view(probes, nodes, entries, cid, pins=None):
    """{node: node_kernels()} of the readable nodes; None for one that could not be read."""
    return {n: (node_kernels(probes[n], entries, cid, (pins or {}).get(n))
                if (probes.get(n) or {}).get('readable') else None) for n in sorted(nodes)}


def check_node(d_nodes, probes, states, guests_on, entries, cid):
    """(node, why) of the node a check after setup would take: three members at least, its
    running kernel not tested on this cluster, the one with the fewest guests. why is a code
    when there is none: kernel_tested, domain_small, no_node."""
    if len(d_nodes) < 3:
        return None, 'domain_small'
    todo = []
    for n in sorted(d_nodes):
        k = M._running_kernel(probes.get(n))
        if k and ocfs2_kernels.status(k, entries, cid)['state'] == 'tested':
            continue
        if states.get(n, 'healthy') == 'healthy' and k:
            todo.append((guests_on.get(n, 0), n))
    if not todo:
        tested = all(ocfs2_kernels.status(M._running_kernel(probes.get(n)), entries, cid)['state'] == 'tested'
                     for n in d_nodes)
        return None, 'kernel_tested' if tested else 'no_node'
    return min(todo)[1], None


# ---------------------------------------------------------------------------
# the op kernel-qualify: params and plan
# ---------------------------------------------------------------------------

def _flag(raw, default, name):
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    if raw in ('0', '1'):
        return raw == '1'
    raise FL.ParamError(f'{name}: 0 or 1')


def params_qualify(args):
    """{node, kernel (None: what the node boots next), soak_minutes, return_guests} of the query
    string or of a body; both say it alike."""
    node = args.get('node')
    if not isinstance(node, str) or not ocfs2_state.NODE_RE.fullmatch(node):
        raise FL.ParamError('node: a node name')
    kernel = args.get('kernel')
    if kernel in (None, ''):
        kernel = None
    elif not isinstance(kernel, str) or not ocfs2_steps.KVER_RE.fullmatch(kernel):
        raise FL.ParamError('kernel: a kernel release as uname -r prints it')
    soak = args.get('soak_minutes')
    if soak is None:
        soak = SOAK_DEFAULT
    elif isinstance(soak, str) and soak.isascii() and soak.isdigit() and len(soak) <= 4:
        soak = int(soak)
    if type(soak) is not int or not SOAK_MIN <= soak <= SOAK_MAX:
        raise FL.ParamError(f'soak_minutes: {SOAK_MIN} to {SOAK_MAX}')
    return {'node': node, 'kernel': kernel, 'soak_minutes': soak,
            'return_guests': _flag(args.get('return_guests'), True, 'return_guests')}


def params_guard(args):
    node = args.get('node')
    if not isinstance(node, str) or not ocfs2_state.NODE_RE.fullmatch(node):
        raise FL.ParamError('node: a node name')
    action = args.get('action')
    if action not in ('pin', 'lift'):
        raise FL.ParamError('action: pin or lift')
    kernel = args.get('kernel')
    if not isinstance(kernel, str) or not ocfs2_steps.KVER_RE.fullmatch(kernel):
        raise FL.ParamError('kernel: a kernel release as uname -r prints it')
    return {'node': node, 'action': action, 'kernel': kernel}


def _other_jobs(p, cid, name):
    """The running jobs on the domain but the one this plan is read for (under its claim)."""
    try:
        rows = ocfs2_state.running_jobs(cid)
    except Exception as e:
        log.warning(f"[OCFS2] running jobs of {cid} unreadable: {e}")
        return None
    mine = p.ctx.get('job_id')
    return [r for r in rows if r.get('domain') == name and r.get('id') != mine]


def _guests_of(p, node):
    """[{'vmid', 'type', 'name'}] of the guests running on `node`, None when not listed."""
    listed = p.ctx['reads'].list('/cluster/resources?type=vm')
    if listed is None:
        return None
    return [{'vmid': g.get('vmid'), 'type': g.get('type'), 'name': g.get('name') or ''}
            for g in sorted(listed, key=lambda g: str(g.get('vmid')))
            if g.get('node') == node and g.get('status') == 'running' and g.get('type') in ('qemu', 'lxc')]


def _plan_qualify(p, reaches):
    got = FL._plan_on_domain(p, False)
    if got is None:
        return
    d, online, storages, cnodes, nodes = got
    mgr, cid, node = p.ctx['mgr'], p.cid, p.params['node']
    if node not in nodes:
        p.add(_item('not_a_member', 'refusal', f"{node} is no node of the OCFS2 domain {d['name']}.", node))
        return
    if not online.get(node):
        p.add(_item('node_unreadable', 'refusal', f'{node} is not online in Proxmox VE.', node))
        return
    probes = FL._probe(mgr, nodes, online, full=False)
    me = probes.get(node) or {}
    if not me.get('readable'):
        p.add(_item('node_unreadable', 'refusal', f"{node} could not be read: {me.get('error')}.", node))
        return
    FL.scripts_refusals(p, probes, nodes, 'a kernel check')
    FL._domain_sound(p, d, probes, storages, cnodes)
    states = {n: M.member_state(d, probes.get(n)) for n in nodes}
    if states[node] != 'healthy':
        p.add(_item('kq_node_not_healthy', 'refusal',
                    f'{node} is {states[node]} in the domain: a check starts from a healthy member.', node))
    others = sorted(n for n in nodes if n != node and states[n] == 'healthy')
    if len(nodes) < 1 + M.MIN_OTHERS or len(others) < M.MIN_OTHERS:
        p.add(_item('kq_too_few_members', 'refusal',
                    f"A check needs {M.MIN_OTHERS} other healthy members that carry the domain while {node} is away "
                    f"and that run the other kernel next to it; the domain has {len(others)}.", node))
    if node in M._in_maintenance(mgr):
        p.add(_item('kq_node_in_maintenance', 'refusal',
                    f'{node} is in maintenance already: take it out first, the check goes in and out itself.', node))
    v = M._domain_verdict(mgr, d, node, states, probes, jobs=False)
    if v and v['code'] not in ('ocfs2_domain_degraded', 'ocfs2_domain_small'):
        p.add(_item(v['code'], 'refusal', v['message'], node))
    jobs = _other_jobs(p, cid, d['name'])
    if jobs is None:
        p.add(_item('jobs_unreadable', 'refusal', 'The running OCFS2 jobs could not be read.'))
    elif jobs:
        p.add(_item('kq_job_running', 'refusal', f"The job {jobs[0].get('kind')} ({jobs[0].get('id')}) works on the "
                                                 f"domain; a check waits until it is done."))
    why = M._region_luns(d, node, me)
    if why:
        p.add(_item('ocfs2_region_lun_missing', 'refusal', why, node))
    try:
        entries, ours = ocfs2_state.kernel_entries(cid), ocfs2_state.list_kernel_pins(cid).get(node)
    except Exception as e:
        log.warning(f"[OCFS2] the tested kernels could not be read: {e}")
        p.add(_item('kernels_unreadable', 'refusal', 'The list of tested kernels could not be read.'))
        return
    listed = _kernel_list(p, mgr, node)
    if listed is None:
        return
    boot = me.get('boot') or {}
    running = listed['running']
    kernel = p.params['kernel'] or ocfs2_kernels.next_boot(boot)['kernel']
    if not kernel:
        p.add(_item('kq_kernel_unknown', 'refusal', f'What {node} boots next cannot be told: name the kernel to check.',
                    node))
        return
    if running in (None, '?'):
        p.add(_item('node_unreadable', 'refusal', f'Which kernel {node} runs could not be read.', node))
        return
    if kernel not in listed['kernels']:
        p.add(_item('kq_kernel_not_installed', 'refusal',
                    f'proxmox-boot-tool on {node} does not list {kernel}: install it first.', node))
    elif not ocfs2_kernels.readiness(boot, kernel)['ready']:
        p.add(_item('kq_kernel_not_ready', 'refusal',
                    f'{kernel} on {node} lacks its initrd or an OCFS2 module: OCFS2 would not come up with it.', node))
    st = ocfs2_kernels.status(kernel, entries, cid)
    if st['state'] == 'bad':
        p.add(_item('kq_kernel_bad', 'refusal', f"{kernel} has a known OCFS2 problem ({st['note']}); clear the entry "
                                                f"first if it should be checked again.", node))
    elif st['state'] == 'tested':
        p.add(_item('kq_kernel_tested', 'refusal', f"{kernel} is rated tested already ({st['source']}): nothing to "
                                                   f"check.", node))
    if listed['nextpin'] != '-':
        p.add(_item('kq_next_boot_pinned', 'refusal',
                    f"{node} has a one-time pin for its next boot ({listed['nextpin']}): remove it with "
                    f"proxmox-boot-tool kernel unpin --next-boot first.", node))
    if listed['pin'] == '?':
        p.add(_item('kq_pin_unreadable', 'refusal', f'The kernel pin of {node} names no kernel release.', node))
    elif listed['pin'] != '-' and listed['pin'] != (ours or {}).get('kernel'):
        # the check pins on its own and may keep a pin when the kernel fails: one of the
        # admin's would end up looking like PegaProx's
        p.add(_item('kernel_pin_admin', 'refusal',
                    f"{node} is pinned to {listed['pin']}, a pin PegaProx did not set: remove it with "
                    f"proxmox-boot-tool kernel unpin first, or check the kernel on another node.", node))
    guests = _guests_of(p, node)
    if guests is None:
        p.add(_item('refs_unreadable', 'refusal', 'The guests of the cluster could not be listed.'))
        guests = []
    try:
        pre = mgr.maintenance_capacity_preview(node)
    except Exception:
        pre = None
    if pre and pre.get('reason') == 'no_target_nodes' and (guests or pre.get('guest_count')):
        p.add(_item('kq_no_target', 'refusal', f'No other node can take the guests of {node}: the others are offline, '
                                               f'in maintenance or kept out of balancing.', node))
    elif pre and pre.get('headroom_sufficient') is False:
        p.add(_item('kq_capacity', 'warning', f"Moving the guests of {node} takes "
                                              f"{', '.join(pre.get('over_threshold') or [])} past "
                                              f"{pre.get('threshold')} % memory.", node))
    variant = 'running' if kernel == running else 'candidate'
    sids = sorted(s['storeid'] for s in d['datastores'])
    if not sids:
        # MK Dec 2026 - the checks write and read on a datastore: without one the job would
        # reboot the node and stop at the first check, the node left in maintenance
        p.add(_item('kq_no_datastore', 'refusal', 'The domain has no datastore: the kernel check writes and reads '
                                                  'on one. Add a datastore first.'))
    p.add(_item('kq_support_note', 'info', SUPPORT_NOTE))
    for issue in ocfs2_kernels.issues(kernel):
        p.add(_item('kq_known_issue', 'info', f"{kernel} has a known OCFS2 issue that this check does not test for: "
                                              f"{issue['title']}. A pass rates the kernel, not the issue."))
    p.add(_item('kq_way_out', 'info', f'Should {node} not come back because {kernel} does not start at all, '
                                      f'{WAY_OUT}. The rest of the domain stays as it is.', node))
    p.ctx.update(domain=d, node=node, nodes=nodes, kernel=kernel, running=running, variant=variant, peer=others[0]
                 if others else None, datastores=sids, guests=guests, entries=entries)
    p.facts.update(node=node, kernel=kernel, running=running, variant=variant, soak_minutes=p.params['soak_minutes'],
                   return_guests=p.params['return_guests'], guests=len(guests), others=others, checks=list(CHECKS))
    p.basis.update(states=states, running=running, pin=listed['pin'], kernels=sorted(listed['kernels']),
                   guests=[g['vmid'] for g in guests])
    p.step('maintenance', f"Put {node} into maintenance and wait until its {len(guests)} guest(s) moved")
    p.step('leave', f"Unmount {', '.join(sids) or 'nothing'} on {node} and stop o2cb there")
    if variant == 'candidate':
        p.step('pin', f'Pin {running} on {node} for good, then {kernel} for the next boot only; read both back')
    else:
        p.step('pin', f'Pin {running} on {node} for good, so the reboot comes back on it')
    p.step('reboot', f"Reboot {node} and wait up to {REBOOT_WAIT // 60} minutes for it, then read the kernel it runs")
    p.step('checks', 'Check OCFS2 on it: ' + ', '.join(CHECKS[:-1]))
    p.step('soak', f"Watch it as a member without guests for {p.params['soak_minutes']} minutes")
    p.step('finish', 'Passed: keep the entry, put the pins back as they were, leave maintenance'
           + (', move the guests back' if p.params['return_guests'] else '')
           + '. Failed: a bad entry, back on the pinned kernel, the pin kept')


def _kernel_list(p, mgr, node):
    """The kernel step's list of `node`, or None with a refusal."""
    shells, errors = nodejobs.open_shells(mgr, [node], opener=FL._opener)
    try:
        if node not in shells:
            p.add(_item('node_unreadable', 'refusal', errors.get(node) or f'{node} gave no login.', node))
            return None
        r = FL._on(shells, [node], ocfs2_steps.kernel_list())[node]
    finally:
        nodejobs.close_all(shells)
    if not r.get('ok'):
        p.add(_item('node_unreadable', 'refusal', f"The kernels of {node} could not be read: {r.get('error')}.", node))
        return None
    return r


# ---------------------------------------------------------------------------
# the op kernel-qualify: the job
# ---------------------------------------------------------------------------

class _Failed(Exception):
    """A check that failed on the candidate: the failure path after userspace."""

    def __init__(self, check, detail):
        super().__init__(detail)
        self.check, self.detail = check, detail


class _NotBack(Exception):
    """The node did not come back after a reboot: nothing more is touched."""


def _boot_id(probe):
    """The boot id a probe read (a reboot changes it), None when it read none."""
    dm = (probe or {}).get('dmstat') or {}
    return dm.get('boot_id') if dm.get('state') == 'ok' else None


class _Qualify:
    def __init__(self, run, plan):
        self.run, self.plan = run, plan
        c = plan.ctx
        self.mgr, self.d, self.node, self.kernel = c['mgr'], c['domain'], c['node'], c['kernel']
        self.running, self.variant, self.peer = c['running'], c['variant'], c['peer']
        self.sids, self.guests = c['datastores'], c['guests']
        self.soak = plan.params['soak_minutes']
        self.checks = [{'name': n, 'ok': None, 'detail': ''} for n in CHECKS]
        self.shells = {}
        self.before = None
        # the note PegaProx had of a pin on the node before the check made its own, and
        # whether the node may carry the check's pins
        self.prev_pin = None
        self.pinned = False
        # the boot the checks ran in, and the one the node had when a reboot was sent
        self.boot_id = None
        self.booted_from = None
        self.rejoined = False
        self.trail = FL._Trail(run)
        self.what = f"kernel check of {self.kernel} on {self.node} of OCFS2 domain {self.d['name']}"

    # -- the row the job view and the status read -----------------------------------------

    def note(self, **fields):
        try:
            ocfs2_state.put_kernel_run(self.run.id, **fields)
        except Exception as e:
            log.warning(f"[OCFS2] kernel check {self.run.id}: its state was not written: {e}")

    def mark(self, name, ok, detail=''):
        for c in self.checks:
            if c['name'] == name:
                c.update(ok=ok, detail=nodejobs.short(detail, 200))
        self.note(checks=self.checks)
        self.run.log(name, 'ok' if ok else 'failed', detail or name)

    def passed(self):
        return [c['name'] for c in self.checks if c['ok'] is True]

    # -- node logins --------------------------------------------------------------------------

    def login(self, nodes):
        """Logins to `nodes`, tried a few times: sshd comes up after Proxmox VE says online."""
        for attempt in range(LOGIN_TRIES):
            try:
                got = FL._open(self.run, self.mgr, nodes)
                # a login from before the reboot is closed, not just forgotten
                for n in got:
                    self.drop(n)
                self.shells.update(got)
                return
            except nodejobs.StepFailed:
                if attempt == LOGIN_TRIES - 1:
                    raise
                _sleep(LOOK_EVERY)

    def on(self, node, call):
        if node not in self.shells:
            self.login([node])
        return FL._on(self.shells, [node], call)[node]

    def drop(self, node):
        sh = self.shells.pop(node, None)
        if sh is not None:
            try:
                sh.close()
            except Exception:
                pass

    # -- the steps ------------------------------------------------------------------------------

    def maintenance(self):
        step = 'maintenance'
        self.run.check(step)
        # the domain held from here until the node is registered, as by the maintenance route
        with M.entering(self.mgr, self.node) as second:
            if second:
                raise nodejobs.StepFailed(step, second['message'])
            # noted first: the manager registers the node before anything in it can raise, and
            # the way back takes out only a node noted as in
            self.note(step=step, out='yes')
            # as the maintenance route asks for it: local disks move where the cluster says they may
            task = self.mgr.enter_maintenance_mode(self.node, who=self.run.user or 'system',
                                                   allow_local_disks=getattr(self.mgr.config, 'balance_local_disks',
                                                                             False) is True)
        end = _mono() + EVACUATION_WAIT
        while getattr(task, 'status', None) not in ('completed', 'completed_with_errors', 'failed', 'cancelled'):
            if _mono() >= end:
                raise nodejobs.StepFailed(step, f'The guests of {self.node} did not move within '
                                                f'{EVACUATION_WAIT // 60} minutes')
            if self.run.lost:
                raise nodejobs.StepFailed(step, ocfs2_jobs.LEASE_LOST)
            _sleep(LOOK_EVERY)
        left = self.mgr._count_vms_on_node(self.node)
        if task.status not in ('completed', 'completed_with_errors') or task.failed_vms or left != 0:
            raise nodejobs.StepFailed(step, f"{self.node} is not empty: {getattr(task, 'error', None) or ''} "
                                            f"{len(task.failed_vms or ())} guest(s) did not move, "
                                            f"{'unknown' if left < 0 else left} still run there".strip())
        self.run.log(step, 'ok', f'{self.node} is in maintenance and runs no guest')

    def leave(self):
        step = 'leave'
        self.run.check(step)
        self.note(step=step)
        node = self.node
        # taken back while the node runs the kernel it had: into the domain again
        self.trail.add(f'{node} back in the domain', lambda: self.rejoin('rollback'))
        FL._require(self.run, step, FL._on(self.shells, [node], ocfs2_steps.units(['leave-hold'])),
                    'Maintenance marker written')
        for sid in self.sids:
            r = self.on(node, ocfs2_steps.unmount(sid))
            if not r.get('ok'):
                raise nodejobs.StepFailed(step, r.get('error') or f'{sid} did not unmount on {node}')
        FL._require(self.run, step, FL._on(self.shells, [node], ocfs2_steps.units(['o2cb-stop'])), 'o2cb stopped')
        r = self.on(node, ocfs2_steps.verify(self.d['name']))
        if not r.get('ok') or r.get('online') is not False or r.get('mounts') != 0:
            raise nodejobs.StepFailed(step, f"{node} still runs the domain" + ('' if r.get('ok') else
                                                                                f": {r.get('error')}"))
        self.run.log(step, 'ok', f'{node} left the domain: nothing mounted, o2cb stopped')

    def pin(self):
        step = 'pin'
        self.run.check(step)
        self.note(step=step)
        node, cid = self.node, self.run.cluster_id
        # the pins as they are, read before anything is written: the way back is known even
        # when the answer of the pin itself goes missing
        r = self.on(node, ocfs2_steps.kernel_read())
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"The pins of {node} could not be read: {r.get('error')}")
        if r['running'] != self.running or r['nextpin'] != '-' or r['pin'] == '?':
            raise nodejobs.StepFailed(step, f"{node} runs {r['running']}, pinned {r['pin']}, one-time pin "
                                            f"{r['nextpin']}: not what the plan read")
        try:
            self.prev_pin = ocfs2_state.list_kernel_pins(cid).get(node)
        except Exception as e:
            raise nodejobs.StepFailed(step, f'The kernel pins PegaProx noted could not be read: {e}')
        if r['pin'] not in ('-', (self.prev_pin or {}).get('kernel')):
            raise nodejobs.StepFailed(step, f"{node} is pinned to {r['pin']} now, a pin PegaProx did not set")
        self.before = r['pin']
        self.note(before_pin='' if self.before == '-' else self.before)
        # noted as PegaProx's and taken back from here on, whatever the pin call answers
        ocfs2_state.put_kernel_pin(cid, node, kernel=self.running, reason='check', held=self.kernel,
                                   job_id=self.run.id)
        self.pinned = True
        self.trail.add('the kernel pins back as they were', lambda: self.unpin('rollback'))
        nxt = self.kernel if self.variant == 'candidate' else None
        # against the pin as read: one an admin set since is theirs, and the node refuses
        r = self.on(node, ocfs2_steps.kernel_pin(self.running, nxt, before=self.before))
        if r.get('status') == 'refused':
            # refused before anything was written: nothing to take back on the node, and the
            # note goes back as it was
            self.trail.undo.pop()
            self.pinned = False
            self.note_back()
            raise nodejobs.StepFailed(step, f"{node} refused the pin, its pins stay as they are: {r.get('error')}")
        if not r.get('ok'):
            back = r.get('undone')
            raise nodejobs.StepFailed(step, f"{r.get('error')}; " + (
                'the pins are back as they were' if back not in (None, 'failed') else
                'the node did not put its pins back itself'))
        self.run.log(step, 'ok', f"{self.running} pinned for good; the next boot is {r['boots']}")

    def unpin(self, step):
        # the one-time pin of the candidate is the check's own: it goes too
        r = self.on(self.node, ocfs2_steps.kernel_unpin(self.before or '-', expect=self.running, once=True))
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"the pins did not go back: {r.get('error')}")
        self.pinned = False
        # the note goes back as it was too
        self.note_back()

    def note_back(self):
        """PegaProx's note of the node's pin as it was before the check made its own."""
        cid, node = self.run.cluster_id, self.node
        try:
            prev = self.prev_pin
            if prev and prev.get('kernel') == self.before:
                ocfs2_state.put_kernel_pin(cid, node, kernel=prev['kernel'], reason=prev['reason'],
                                           held=prev.get('held') or '', why=prev.get('why') or '',
                                           hold=bool(prev.get('hold')), job_id=prev.get('job_id') or '')
            else:
                ocfs2_state.delete_kernel_pin(cid, node, self.running)
        except Exception as e:
            log.warning(f"[OCFS2] kernel check {self.run.id}: the pin note of {node} was not put back: {e}")

    def boot_of(self):
        """(running kernel, boot id) of the node as a probe of its own reads them; None for what
        it could not read."""
        pr = FL._probe(self.mgr, [self.node], {self.node: True}, full=False).get(self.node) or {}
        if not pr.get('readable'):
            return None, None
        return M._running_kernel(pr), _boot_id(pr)

    def reboot(self, step, want):
        """The node rebooted and back up on `want`; raises _NotBack when it is not back in time."""
        self.run.check(step)
        # a guest moved onto the node since the maintenance step would go down with it
        left = self.mgr._count_vms_on_node(self.node)
        if left != 0:
            said = f'{left} guest(s) run on {self.node} again' if left > 0 else \
                f'The guests on {self.node} could not be counted'
            raise nodejobs.StepFailed(step, f'{said}: it is not rebooted')
        FL._confirm(step, f'reboot of {self.node}')
        # a node that answers from this boot later never rebooted
        self.booted_from = self.boot_of()[1]
        self.drop(self.node)
        asked = _mono()
        sent, why = self.mgr.reboot_node_now(self.node)
        if not sent:
            raise nodejobs.StepFailed(step, f'The reboot of {self.node} was not sent: {why}')
        # from here on the node boots whatever it boots, so nothing of the trail fits it any
        # more: a failure leaves it in maintenance, for the status to say where it stands
        self.trail.undo = []
        self.trail.settled = f'{self.node} was rebooted and stays in maintenance'
        self.run.log(step, 'ok', f'Reboot of {self.node} sent; waiting up to {REBOOT_WAIT // 60} minutes')
        if not self.mgr._wait_for_node_online(self.node, timeout=REBOOT_WAIT, since=asked):
            raise _NotBack()
        self.login([self.node])
        r = self.on(self.node, ocfs2_steps.kernel_read())
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"What {self.node} runs could not be read: {r.get('error')}")
        # the boot it came up in: the checks and the soak fail on any other
        self.boot_id = self.boot_of()[1]
        self.run.log(step, 'ok', f"{self.node} is back on {r['running']}")
        return r['running'] == want, r['running']

    def settle(self):
        """verify of the node once o2cb runs the domain there and every datastore is mounted,
        or the last one read when that does not happen in SETTLE_WAIT."""
        end = _mono() + SETTLE_WAIT
        while True:
            r = self.on(self.node, ocfs2_steps.verify(self.d['name']))
            if r.get('ok') and r.get('online') and r.get('mounts') == len(self.sids):
                return r
            if _mono() >= end:
                return r
            _sleep(LOOK_EVERY)

    def heard(self, r, node, check):
        """r when the node's script answered it. Without an answer (none came, or the lease
        held the command back) the node may have gone down with the kernel: once it reads
        again in another boot the check failed, in the same boot the answer was lost and the
        job stops without a rating, as it does when the node does not read again in time."""
        if r.get('status') is not None:
            return r
        self.unrated(node, check, f"gave no answer in the {check} check ({r.get('error')})")

    def unrated(self, node, check, what):
        """The end of a check that has nothing to rate the kernel by: read in another boot, the
        node went down with the kernel and `check` failed; in the same boot the job stops
        without a rating."""
        self.run.log('checks', 'running', f"{node} {what}; waiting up to {SOAK_BLIND_FOR // 60} minutes for "
                                          f"{self.node} to read again")
        self.look('checks', check, [self.node], _now(), lambda: LOOK_EVERY)
        raise nodejobs.StepFailed('checks', f"{node} {what}, and {self.node} still runs the boot it came up in: "
                                            f"{self.kernel} is not rated")

    def look(self, step, check, nodes, seen, pause):
        """The probes of `nodes` once one reads the node, a look every pause() seconds. A node
        on another kernel or in another boot than the candidate came up in fails `check`: one
        that crashed and came back runs the pinned kernel, or its boot id changed. One that
        cannot be read for SOAK_BLIND_FOR since `seen` stops the job without a rating."""
        while True:
            _sleep(pause())
            if self.run.lost:
                raise nodejobs.StepFailed(step, ocfs2_jobs.LEASE_LOST)
            probes = FL._probe(self.mgr, nodes, {n: True for n in nodes}, full=False)
            me = probes.get(self.node) or {}
            if me.get('readable'):
                break
            # a look that cannot read the node says nothing about the kernel: the boot it
            # answers from once it reads again does
            if _now() - seen >= SOAK_BLIND_FOR:
                raise nodejobs.StepFailed(step, f'{self.node} could not be read for {SOAK_BLIND_FOR // 60} minutes; '
                                                f'{self.kernel} is not rated')
        k, boot = M._running_kernel(me), _boot_id(me)
        if (k and k != self.kernel) or (self.boot_id and boot and boot != self.boot_id):
            during = 'the soak' if check == 'soak' else f'the {check} check'
            raise _Failed(check, f'{self.node} rebooted during {during}: it runs {k or "?"} now')
        return probes

    def ask(self, node, call, check):
        return self.heard(self.on(node, call), node, check)

    def checks_run(self):
        node, peer, name = self.node, self.peer, self.d['name']
        gen, _o2, cfs = FL._expected(self.d)
        self.note(step='checks')
        r = self.heard(self.settle(), node, 'o2cb')
        got = self.ask(node, ocfs2_steps.kq('modules'), 'modules')
        missing = sorted(m for m, ok in (got.get('modules') or {}).items() if not ok)
        if not got.get('ok') or missing:
            raise _Failed('modules', f"not loaded: {', '.join(missing)}" if got.get('ok') else got.get('error'))
        self.mark('modules', True, 'every OCFS2 module loaded')
        if not r.get('ok') or not r.get('online') or r.get('o2cb') != 'active' or r.get('cluster_conf') != gen \
                or r.get('configfs') != cfs:
            raise _Failed('o2cb', r.get('error') if not r.get('ok') else
                          f"o2cb is {r.get('o2cb')} and {'runs' if r.get('online') else 'does not run'} the domain "
                          f"as PegaProx has it")
        self.mark('o2cb', True, 'o2cb runs the domain as PegaProx has it')
        hb = r.get('heartbeat') or {}
        conf = list(r.get('confregions') or [])
        if not hb or hb.get('failed_regions') or set(r.get('cfg') or {}) != set(conf) \
                or len(hb.get('live_regions') or ()) != len(conf):
            raise _Failed('regions', f"live regions {len(hb.get('live_regions') or ())} of {len(conf)}, failed "
                                     f"{hb.get('failed_regions') or 'none'}")
        self.mark('regions', True, f'{len(conf)} live regions, as cluster.conf names them')
        for sid in self.sids:
            m = self.ask(node, ocfs2_steps.mount(sid), 'mount')
            if not m.get('ok'):
                raise _Failed('mount', f"{sid}: {m.get('error')}")
        self.mark('mount', True, f"{', '.join(self.sids)} mounted")
        members = self.plan.ctx['nodes']
        probes = FL._probe(self.mgr, members, {n: True for n in members}, full=False)
        # read after the reboot already; this one where that read told none
        if self.boot_id is None:
            self.boot_id = _boot_id(probes.get(node))
        others = {n: M._running_kernel(pr) for n, pr in probes.items() if n != node}
        mixed = sorted(n for n, k in others.items() if k and k != self.kernel)
        self.mark('mixed_kernels', True, f"joined next to {', '.join(f'{n} {others[n]}' for n in mixed)}" if mixed
                  else f'every member runs {self.kernel}')
        for sid in self.sids:
            p = self.ask(node, ocfs2_steps.probe(sid, io_uring=False), 'odirect')
            if not p.get('ok') or p.get('odirect') != 'ok':
                raise _Failed('odirect', f"{sid}: {p.get('error') or p.get('odirect')}")
        self.mark('odirect', True, 'O_DIRECT write and read on every datastore')
        sid, job = self.sids[0], self.run.id
        self.trail.add(SCRATCH, lambda: self.clean('rollback'))
        sums = {}
        for writer, reader in ((node, peer), (peer, node)):
            name = 'node-file' if writer == node else 'peer-file'
            w = self.ask(writer, ocfs2_steps.kq('write', sid, job, name=name), 'cross_io')
            if not w.get('ok'):
                raise _Failed('cross_io', f"the write on {writer}: {w.get('error')}")
            r = self.ask(reader, ocfs2_steps.kq('verify', sid, job, name=name, sha=w['sha']), 'cross_io')
            if not r.get('ok') or not r.get('match'):
                raise _Failed('cross_io', r.get('error') or f'what {writer} wrote reads otherwise on {reader}')
            sums[name] = w['sha']
        self.mark('cross_io', True, f'written on {node} and {peer}, read back on the other one')
        seen = 0
        for turn in range(1, PINGPONG_TURNS + 1):
            for who, side in ((node, 'a'), (peer, 'b')):
                pp = self.ask(who, ocfs2_steps.kq('pingpong', sid, job, side=side, turn=turn, count=PINGPONG_COUNT),
                              'lock_pingpong')
                seen += PINGPONG_COUNT
                if not pp.get('ok') or pp.get('seen') != seen:
                    raise _Failed('lock_pingpong', pp.get('error') or f"{who} saw {pp.get('seen')} of {seen} entries")
        self.mark('lock_pingpong', True, f'{seen} creates and renames from both sides in one directory')
        rl = self.ask(node, ocfs2_steps.kq('reflink', sid, job, name='node-file'), 'reflink')
        rv = self.ask(peer, ocfs2_steps.kq('verify', sid, job, name='node-file.clone', sha=sums['node-file']),
                      'reflink') if rl.get('ok') else rl
        if not rv.get('match'):
            raise _Failed('reflink', rv.get('error') or f'the clone reads otherwise on {peer}')
        self.mark('reflink', True, f'cp --reflink=always on {node}, the clone read back on {peer}')
        ph = self.ask(node, ocfs2_steps.kq('punch', sid, job, name='punch-file'), 'punch_hole')
        pd = ph.get('punched') or {}
        if not ph.get('ok') or pd.get('blocks_after', 0) >= pd.get('blocks_before', 0) \
                or pd.get('size_after') != pd.get('size_before'):
            raise _Failed('punch_hole', ph.get('error') or 'the hole freed no blocks')
        self.mark('punch_hole', True, f"{pd['blocks_before'] - pd['blocks_after']} blocks freed by the hole")
        self.clean('checks')
        km = self.ask(node, ocfs2_steps.kq('kmsg'), 'kmsg')
        if km.get('ok') and km.get('errors') is None:
            # a log too long to read whole, or a dmesg that did not answer: no answer either
            self.unrated(node, 'kmsg', f"could not read its kernel log whole ({km.get('unread')})")
        if not km.get('ok') or km.get('errors'):
            raise _Failed('kmsg', km.get('error') or f"{km['errors']} ERROR line(s): " + '; '.join(km['lines'][:2]))
        self.mark('kmsg', True, 'no ERROR of o2hb, o2net, the DLM or OCFS2 since boot'
                  + (f"; {km['orphans']} refused read(s) of a deleted inode by the orphan scan, a known kernel "
                     f"issue and no filesystem error, not counted" if km.get('orphans') else ''))
        for s in self.sids:
            u = self.ask(node, ocfs2_steps.unmount(s), 'remount')
            m = self.ask(node, ocfs2_steps.mount(s), 'remount') if u.get('ok') else u
            pr = self.ask(node, ocfs2_steps.probe(s, io_uring=False), 'remount') if m.get('ok') else m
            if not pr.get('ok') or pr.get('odirect') != 'ok':
                raise _Failed('remount', f"{s}: {pr.get('error') or pr.get('odirect')}")
        self.mark('remount', True, f"{', '.join(self.sids)} unmounted and mounted again")

    def clean(self, step):
        bad = []
        for n in (self.node, self.peer):
            if n not in self.shells:
                continue
            r = self.on(n, ocfs2_steps.kq('clean', self.sids[0], self.run.id))
            if r.get('ok'):
                # the directory is shared: one clean takes it from every node
                self.trail.undo = [u for u in self.trail.undo if u[0] != SCRATCH]
                return
            bad.append(f"{n}: {r.get('error')}")
        raise nodejobs.StepFailed(step, 'the scratch files stay: ' + '; '.join(bad))

    def scratch_back(self):
        """Once the reboot went out a failure takes back nothing but the scratch files: the
        node stays as it is, and the job says that, not "rolled back"."""
        if not self.trail.settled or not any(u[0] == SCRATCH for u in self.trail.undo):
            return
        gone = False
        try:
            gone = not self.run.lost and ha.is_active() and self.cleaned('rollback')
        except Exception as e:
            log.warning(f"[OCFS2] kernel check {self.run.id}: the scratch files were not removed: {e}")
        self.trail.undo = []
        if not gone:
            self.trail.settled += f'; the scratch files stay in .pegaprox/kq-{self.run.id}/ on {self.sids[0]}'

    def cleaned(self, step):
        """clean(), with a failure logged instead of raised: whether the files are gone."""
        try:
            self.clean(step)
            return True
        except nodejobs.StepFailed as e:
            self.run.log(step, 'failed', e.message)
            return False

    def soak_run(self):
        until = int(_now()) + self.soak * 60
        self.note(step='soak', soak_until=until)
        self.run.log('soak', 'running', f'{self.node} stays a member without guests for {self.soak} minutes')
        nodes = self.plan.ctx['nodes']
        target = FL._domain_target(self.d)
        carry, since = None, _now()
        # the last look that read the node
        seen = _now()
        # it ends with a look that read the node, past the end: blind looks never pass it
        while True:
            probes = self.look('soak', 'soak', nodes, seen, lambda: min(SOAK_EVERY, max(LOOK_EVERY, until - _now())))
            seen = _now()
            res = ocfs2_eval.health(target, probes, carry=carry, since=since, now=_now(),
                                    kernels=self.plan.ctx['entries'])
            carry, since = res['carry'], _now()
            hit = [i for i in res['items'] if i['code'] in SOAK_CODES and i['severity'] == 'critical'
                   and (i.get('node') == self.node or self.node in (i.get('nodes') or ()))]
            if hit:
                raise _Failed('soak', hit[0]['message'])
            if _now() >= until:
                break
        self.mark('soak', True, f'{self.soak} minutes without a heartbeat stall, a failed region or a kernel error')

    def still_on(self):
        """The kernel the node runs and the boot it is in, read right before the entry is
        written; another kernel or another boot fails the soak. MK Dec 2026 - a reboot into the
        same kernel after the last soak sample passed on the release alone: the boot that ran the
        checks did not last the check, and that is no pass. A boot id that cannot be read rates
        nothing."""
        self.drop(self.node)
        r = self.on(self.node, ocfs2_steps.kernel_read())
        if not r.get('ok'):
            raise nodejobs.StepFailed('finish', f"What {self.node} runs could not be read: {r.get('error')}")
        if r['running'] != self.kernel:
            raise _Failed('soak', f"{self.node} rebooted during the soak: it runs {r['running']} now")
        _k, boot = self.boot_of()
        if not self.boot_id or not boot:
            raise nodejobs.StepFailed('finish', f'Which boot {self.node} is in could not be read: {self.kernel} is '
                                                f'not rated')
        if boot != self.boot_id:
            raise _Failed('soak', f'{self.node} rebooted during the soak: it is in another boot of {self.kernel} now')

    def rejoin(self, step):
        """The node back into the domain as the rejoin job brings it: marker off, SAN unit and
        o2cb up, held against the domain's files, every datastore mounted and probed."""
        node = self.node
        if node not in self.shells:
            self.login([node])
        M.rejoin_steps(self.run, self.shells, self.d, node, self.sids, stopped=True)
        self.rejoined = True

    def leave_maintenance(self, step):
        ok = False
        try:
            # the job has brought the node back into the domain itself
            ok = self.mgr.exit_maintenance_mode(self.node, who=self.run.user or 'system', ocfs2='checked')
        except Exception as e:
            log.error(f"[OCFS2] exit of {self.node} after its kernel check: {type(e).__name__}: {e}", exc_info=True)
        if ok:
            self.note(out='no')
            self.run.log(step, 'ok', f'{self.node} left maintenance')
        else:
            self.run.log(step, 'failed', f'{self.node} is back in the domain but still in maintenance; leave it '
                                         f'by hand')
        return ok

    def guests_back(self):
        """The guests that ran on the node before, moved back where they run elsewhere now."""
        if not self.plan.params['return_guests'] or not self.guests:
            return []
        bad = []
        try:
            vms = {str(v.get('vmid')): v for v in self.mgr.get_vm_resources() or ()}
        except Exception:
            return ['the guest list could not be read']
        for g in self.guests:
            vm = vms.get(str(g['vmid']))
            if vm is None or vm.get('node') == self.node or vm.get('status') != 'running':
                continue
            try:
                ok = self.mgr.migrate_vm(dict(vm), self.node, dry_run=False)
            except Exception as e:
                ok = False
                log.warning(f"[OCFS2] guest {g['vmid']} not moved back to {self.node}: {e}")
            if not ok:
                bad.append(str(g['vmid']))
        if bad:
            self.run.log('guests', 'failed', f"Not moved back to {self.node}: {', '.join(bad)}")
        else:
            self.run.log('guests', 'ok', f'The guests are back on {self.node}')
        return bad

    # -- the endings ----------------------------------------------------------------------------

    def passed_end(self):
        step = 'finish'
        self.run.check(step)
        ocfs2_state.put_kernel_check(self.run.cluster_id, self.kernel, node=self.node, result='ok',
                                     checks=self.passed(), soak_minutes=self.soak, job_id=self.run.id,
                                     checked_by=self.run.user or 'system')
        self.note(result='tested', step='finish')
        self.run.log(step, 'ok', f'{self.kernel} is rated tested on this cluster')
        left = []
        try:
            self.unpin(step)
            self.run.log(step, 'ok', 'The kernel pins are back as they were')
        except nodejobs.StepFailed as e:
            left.append(e.message)
        out = self.leave_maintenance(step)
        if not out:
            left.append(f'{self.node} is still in maintenance')
        else:
            bad = self.guests_back()
            if bad:
                left.append(f"guests {', '.join(bad)} were not moved back")
        # a pin or a maintenance left behind keeps the run in the status until it is gone
        self.note(step='done' if out and not self.pinned else 'finish')
        FL._audit(self.run, 'ocfs2.kernel.check', f"{self.what}: passed {', '.join(self.passed())}"
                  + (f"; {'; '.join(left)}" if left else ''))
        self.run.finish('partial' if left else 'done', nodejobs.short('; '.join(left), ocfs2_state.MESSAGE_MAX))

    def leave_again(self, step):
        """The node out of the domain once more, as the leave step took it."""
        node = self.node
        FL._require(self.run, step, FL._on(self.shells, [node], ocfs2_steps.units(['leave-hold'])),
                    'Maintenance marker written')
        for sid in self.sids:
            r = self.on(node, ocfs2_steps.unmount(sid))
            if not r.get('ok'):
                raise nodejobs.StepFailed(step, r.get('error') or f'{sid} did not unmount on {node}')
        FL._require(self.run, step, FL._on(self.shells, [node], ocfs2_steps.units(['o2cb-stop'])), 'o2cb stopped')

    def on_pinned(self, step):
        """Whether the node runs the pinned kernel, read on a login of its own: one taken
        before a reset of the node answers no more. A one-time pin still there goes first and
        the pin stays; one that does not go stops the way back, so that no reboot starts the
        kernel that failed."""
        self.drop(self.node)
        r = self.on(self.node, ocfs2_steps.kernel_read())
        if not r.get('ok'):
            return False
        if r.get('nextpin') != '-':
            u = self.on(self.node, ocfs2_steps.kernel_unpin(self.running, expect=self.running, once=True))
            if not u.get('ok'):
                raise nodejobs.StepFailed(step, f"the one-time pin of {r.get('nextpin')} on {self.node} did not go "
                                                f"({u.get('error')}): {self.node} is not rebooted into it")
            self.run.log(step, 'ok', f"the one-time pin of {r.get('nextpin')} removed, the pin to {self.running} kept")
        return r.get('running') == self.running

    def failed_end(self, f):
        """A check failed on the candidate: the node out, back on the pinned kernel, the pin kept."""
        # a job that lost its lease rates nothing and writes nothing more
        self.run.check('back')
        why = f'{f.check} failed: {f.detail}'
        self.mark(f.check, False, f.detail)
        ocfs2_state.put_kernel_check(self.run.cluster_id, self.kernel, node=self.node, result='bad',
                                     checks=self.passed(), soak_minutes=0,
                                     why=nodejobs.short(f'{self.kernel} {why}', ocfs2_state.KQ_WHY_MAX),
                                     job_id=self.run.id, checked_by=self.run.user or 'system')
        self.note(result='bad', step='failed')
        node, step = self.node, 'back'
        if self.variant == 'candidate':
            # the pin stays from here on, so it is noted as kept before anything below can stop
            reason = f'pinned to {self.running} because {self.kernel} failed {f.check}'
            try:
                ocfs2_state.put_kernel_pin(self.run.cluster_id, node, kernel=self.running, reason='failed',
                                           held=self.kernel, why=reason, job_id=self.run.id)
            except Exception as e:
                log.warning(f"[OCFS2] kernel check {self.run.id}: the kept pin of {node} was not noted: {e}")
            self.note(pinned={'kernel': self.running, 'reason': reason})
        scratch = any(u[0] == SCRATCH for u in self.trail.undo)
        self.trail.undo = []
        # a filesystem the kernel broke may keep the files: tried again once the node is back
        if scratch:
            scratch = not self.cleaned(step)
        stays = ''
        try:
            if self.variant == 'candidate' and self.on_pinned(step):
                # the kernel reset the node, and it came back on the pinned one: no reboot
                self.run.log(step, 'ok', f'{node} runs the pinned {self.running} again already')
            elif self.variant == 'candidate':
                try:
                    self.leave_again(step)
                except nodejobs.StepFailed as e:
                    # the kernel that failed may not let go of the domain; the pinned one is the
                    # safe place all the same
                    self.run.log(step, 'failed', f'{e.message}: {node} leaves the domain with the reboot, and the '
                                                 f'other members may wait out the dead time for it')
                same, now = self.reboot(step, self.running)
                if not same:
                    raise nodejobs.StepFailed(step, f'{node} came back on {now}, not on the pinned {self.running}')
            self.rejoin(step)
            if scratch and not self.cleaned(step):
                stays = f'; the scratch files stay in .pegaprox/kq-{self.run.id}/ on {self.sids[0]}'
            if self.variant != 'candidate':
                self.unpin(step)
        except _NotBack:
            return self.not_back(step, failed=True)
        except nodejobs.StepFailed as e:
            FL._audit(self.run, 'ocfs2.kernel.check', f'{self.what}: {why}; then {e.message}')
            self.run.log(e.step, 'failed', e.message)
            self.run.finish('failed', nodejobs.short(f'{self.kernel} {why}. {e.message}; {node} stays as it is',
                                                     ocfs2_state.MESSAGE_MAX))
            return
        out = self.leave_maintenance(step)
        self.note(step='done' if out and not stays else 'failed')
        said = (f'{self.kernel} {why}. {node} is back on {self.running} and pinned to it' if
                self.variant == 'candidate' else f'{self.kernel} {why}. {node} is back in the domain')
        FL._audit(self.run, 'ocfs2.kernel.check', f'{self.what}: {why}{stays}')
        self.run.finish('failed', nodejobs.short(said + stays, ocfs2_state.MESSAGE_MAX))

    def back_out(self, step, why):
        """The node does not run the kernel to check after all: no entry, the pins as they
        were, back into the domain and out of maintenance."""
        self.run.log(step, 'failed', why)
        left = ''
        try:
            self.unpin(step)
            self.rejoin(step)
            self.leave_maintenance(step)
        except nodejobs.StepFailed as e:
            left = f'; then {e.message}, {self.node} stays as it is'
        self.note(step='stopped')
        FL._audit(self.run, 'ocfs2.kernel.check', f'{self.what}: {why}{left}')
        self.run.finish('failed', nodejobs.short(why + left, ocfs2_state.MESSAGE_MAX))

    def did_not_boot(self, now):
        """Back on another kernel than the candidate: no entry, the pins as they were, back in."""
        self.note(step='did_not_boot')
        self.back_out('reboot', f'did_not_boot: {self.node} came back on {now}, not on {self.kernel}')

    def not_back(self, step, failed=False):
        self.note(step='not_back')
        # one more look: a node that answers from the boot it had when the reboot was sent never
        # rebooted, whatever the cluster said meanwhile
        _k, boot = self.boot_of()
        if boot and boot == self.booted_from:
            said = f'{self.node} did not reboot within {REBOOT_WAIT // 60} minutes: it still runs the boot it had'
            if not failed:
                return self.back_out(step, said)
            # it still runs the kernel that failed, out of the domain: only a reboot helps
            why = (f'{self.kernel} failed its check, and {said}. It stays out of the domain and in maintenance, '
                   f'pinned to {self.running}: reboot it, and rejoin it from the OCFS2 panel')
        else:
            why = (f'{self.node} did not come back within {REBOOT_WAIT // 60} minutes. If '
                   f'{self.running if failed else self.kernel} does not start at all, {WAY_OUT}. PegaProx touched '
                   f'nothing else')
        self.run.log(step, 'failed', why)
        FL._audit(self.run, 'ocfs2.kernel.check', f'{self.what}: {why}')
        self.run.finish('failed', nodejobs.short(why, ocfs2_state.MESSAGE_MAX))


def run_qualify(run, plan):
    q = _Qualify(run, plan)
    q.note(cluster_id=run.cluster_id, domain=q.d['name'], node=q.node, kernel=q.kernel, variant=q.variant,
           step='plan', checks=q.checks)
    step = 'login'
    try:
        q.maintenance()
        step = 'leave'
        # the node and the member the cross-node checks take
        q.login([q.node, q.peer])
        q.leave()
        step = 'pin'
        q.pin()
        step = 'reboot'
        q.note(step='reboot')
        try:
            same, now = q.reboot(step, q.kernel)
        except _NotBack:
            return q.not_back(step)
        if not same:
            return q.did_not_boot(now)
        step = 'checks'
        q.login([q.peer])
        try:
            q.checks_run()
            q.soak_run()
            q.still_on()
        except _Failed as f:
            return q.failed_end(f)
        q.passed_end()
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_steps.StepError) as e:
        msg = getattr(e, 'message', str(e))
        q.scratch_back()
        # MK Dec 2026 - the way out of maintenance under the job's claim, before its row ends: a
        # job that started once the row had ended met a node this one still changed
        FL._end(run, q.trail, getattr(e, 'step', step), msg, 'ocfs2.kernel.check', q.what,
                before_finish=lambda: _after_rollback(q))
    except Exception as e:
        log.error(f"[OCFS2] kernel check {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
        q.scratch_back()
        FL._end(run, q.trail, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.kernel.check', q.what,
                before_finish=lambda: _after_rollback(q))
    finally:
        nodejobs.close_all(q.shells)


def _after_rollback(q):
    """A check that failed before the node rebooted is back in the domain, its pins as they
    were: out of maintenance too, with the guests that moved for it. One that rebooted already,
    or whose pins did not go back, stays where it is, and the status says what to do."""
    row = ocfs2_state.get_kernel_run(q.run.id) or {}
    step = row.get('step')
    # out of maintenance only where the node never left the domain, or is back in it; and only
    # by a job that still holds its lease, on the active instance, as a rollback goes
    if row.get('out') == 'yes' and not q.pinned and (step == 'maintenance' or
                                                     (q.rejoined and step in ('leave', 'pin', 'reboot'))) \
            and not q.run.lost and ha.is_active():
        try:
            if q.mgr.exit_maintenance_mode(q.node, who=q.run.user or 'system', ocfs2='checked'):
                q.note(out='no')
                # the guests come back whenever the node is out of maintenance again and the
                # admin asked for it, after a failed leave, pin or reboot as well
                q.guests_back()
        except Exception as e:
            log.warning(f"[OCFS2] {q.node} stays in maintenance after its kernel check: {e}")
    q.note(step='stopped')


# ---------------------------------------------------------------------------
# the guard: a tested kernel pinned while the next boot is not
# ---------------------------------------------------------------------------

def guard_plan(probe, node, entries, cid, pin_row, guard_on):
    """What the guard does about one readable member: {'action' ('pin' | 'lift' | None),
    'kernel', 'held', 'hold', 'item' (code, severity, text) or None}. A pin PegaProx did not set
    is never touched; a one-time pin means a check runs, or the admin set it, and is left too."""
    out = {'action': None, 'kernel': None, 'held': '', 'hold': False, 'item': None}
    boot = (probe or {}).get('boot') or {}
    if boot.get('state') != 'ok' or boot.get('nextpin'):
        return out
    running = M._running_kernel(probe)
    pin = boot.get('pin')
    ours = pin_row is not None and pin and pin == pin_row.get('kernel')
    if pin and not ours:
        out['item'] = ('kernel_pin_admin', 'info', f'{node} is pinned to {pin}, a pin PegaProx did not set: it leaves '
                                                   f'that pin as it is.')
        return out
    if ours:
        held = pin_row.get('held') or '?'
        if pin_row.get('reason') == 'failed':
            out['item'] = ('kernel_pin_failed', 'warning',
                           f"{node} is {pin_row.get('why') or f'pinned to {pin} because {held} failed its check'}. "
                           f"The pin goes once the kernel it would boot without it is tested on this cluster.")
        elif pin_row.get('reason') == 'check':
            # a check that did not take its pin away: its run says so (kq_interrupted)
            pass
        else:
            out['item'] = ('kernel_pin_guard_pinned', 'info',
                           f'PegaProx pinned {node} to {pin}: {held} is not tested on this cluster. The pin goes once '
                           f'the kernel it would boot without it is.'
                           + (" The node's own boot default does not start the newest kernel, so PegaProx keeps the "
                              "pin until it is lifted by hand." if pin_row.get('hold') else ''))
        un = ocfs2_kernels.unpinned(boot)['kernel']
        if guard_on and not pin_row.get('hold') and un and \
                ocfs2_kernels.readiness(boot, un)['ready'] and _rate(un, entries, cid)[0] == 'tested':
            out.update(action='lift', kernel=pin)
        return out
    nb = ocfs2_kernels.next_boot(boot)
    k = nb['kernel']
    state = _rate(k, entries, cid, boot)[0] if k else 'unknown'
    if state not in GUARDED:
        return out
    what = f"{k or 'a kernel that cannot be told'} ({state.replace('_', ' ')})"
    if not guard_on:
        out['item'] = ('kernel_pin_guard_off', 'info', f'An unplanned reboot of {node} boots {what}; the kernel pin '
                                                       f'guard of the domain is off.')
        return out
    if not running or not ocfs2_kernels.readiness(boot, running)['ready'] or \
            _rate(running, entries, cid)[0] != 'tested':
        # the same note as kernel_untested while nothing is tested: no alarm of its own
        out['item'] = ('kernel_pin_guard_nothing', 'info',
                       f'An unplanned reboot of {node} boots {what}, and the kernel it runs ({running or "?"}) is not '
                       f'tested on this cluster either: there is nothing to pin. Check a kernel on it (OCFS2 panel, '
                       f'Kernels).')
        return out
    un = ocfs2_kernels.unpinned(boot)['kernel']
    # the newest kernel is tested, yet the node boots another: its own default, which the
    # probe cannot see apart from a pin; lifted, the pin would come back at the next look
    hold = bool(un and un != k and _rate(un, entries, cid, boot)[0] == 'tested')
    out.update(action='pin', kernel=running, held=k or '', hold=hold,
               item=('kernel_pin_guard_due', 'warning',
                     f'An unplanned reboot of {node} boots {what}: the kernel pin guard pins it to {running}, which is '
                     f'tested on this cluster.' + ('' if ocfs2_state.datastores_enabled() else
                                                   ' It pins nothing while OCFS2 changes are switched off.')))
    return out


def _plan_guard(p, reaches):
    got = FL._plan_on_domain(p, False)
    if got is None:
        return
    d, online, _storages, _cnodes, nodes = got
    node, cid = p.params['node'], p.cid
    if node not in nodes or not online.get(node):
        p.add(_item('node_unreadable', 'refusal', f'{node} is no online node of the domain.', node))
        return
    if not d.get('kernel_pin_guard', False):
        p.add(_item('kernel_pin_guard_off', 'refusal', 'The kernel pin guard of the domain is off.'))
        return
    if node in M._in_maintenance(p.ctx['mgr']):
        p.add(_item('kq_node_in_maintenance', 'refusal', f'{node} is in maintenance: the guard leaves it be.', node))
        return
    probe = FL._probe(p.ctx['mgr'], [node], online, full=False).get(node) or {}
    if not probe.get('readable'):
        p.add(_item('node_unreadable', 'refusal', f"{node} could not be read: {probe.get('error')}.", node))
        return
    try:
        entries, pins = ocfs2_state.kernel_entries(cid), ocfs2_state.list_kernel_pins(cid)
    except Exception as e:
        log.warning(f"[OCFS2] kernels or pins of {cid} unreadable: {e}")
        p.add(_item('kernels_unreadable', 'refusal', 'The list of tested kernels could not be read.'))
        return
    g = guard_plan(probe, node, entries, cid, pins.get(node), True)
    if (g['action'], g['kernel']) != (p.params['action'], p.params['kernel']):
        p.add(_item('guard_changed', 'refusal', f'{node} needs no {p.params["action"]} of {p.params["kernel"]} '
                                                f'any more.', node))
        return
    p.ctx.update(domain=d, node=node, held=g['held'], hold=g['hold'])
    p.facts.update(node=node, action=g['action'], kernel=g['kernel'], held=g['held'])
    p.step(g['action'], f"Pin {node} to {g['kernel']} for good" if g['action'] == 'pin' else
           f"Lift the pin of {node} to {g['kernel']}")


def run_guard(run, plan):
    mgr, node, kernel, action = plan.ctx['mgr'], plan.ctx['node'], plan.params['kernel'], plan.params['action']
    what = f"kernel pin of {node} ({kernel})"
    shells, step = {}, action
    try:
        shells = FL._open(run, mgr, [node])
        run.check(step)
        if action == 'pin':
            # noted first: a pin whose answer goes missing is still known as PegaProx's, and a
            # note without a pin is dropped by the next look
            ocfs2_state.put_kernel_pin(run.cluster_id, node, kernel=kernel, reason='guard', held=plan.ctx['held'],
                                       hold=plan.ctx['hold'], job_id=run.id)
            # the plan found no pin there: one set since is the admin's, and the node refuses
            r = FL._on(shells, [node], ocfs2_steps.kernel_pin(kernel, before='-'))[node]
            if not r.get('ok'):
                # the node said nothing stayed pinned: nothing to note either
                if r.get('status') == 'refused' or r.get('undone') not in (None, 'failed'):
                    ocfs2_state.delete_kernel_pin(run.cluster_id, node, kernel)
                raise nodejobs.StepFailed(step, r.get('error') or 'the pin did not take')
            text = f"{node} pinned to {kernel}: {plan.ctx['held'] or 'its next boot'} is not tested on this cluster"
        else:
            # a one-time pin set since is the admin's too: it stays
            r = FL._on(shells, [node], ocfs2_steps.kernel_unpin('-', expect=kernel))[node]
            if not r.get('ok'):
                raise nodejobs.StepFailed(step, r.get('error') or 'the pin did not go')
            ocfs2_state.delete_kernel_pin(run.cluster_id, node, kernel)
            text = f'the pin of {node} to {kernel} lifted: the kernel it boots now is tested on this cluster'
        run.log(step, 'ok', text)
        FL._audit(run, 'ocfs2.kernel.pin' if action == 'pin' else 'ocfs2.kernel.unpin', text)
        run.finish('done')
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_steps.StepError) as e:
        FL._end(run, None, getattr(e, 'step', step), getattr(e, 'message', str(e)), 'ocfs2.kernel.pin', what)
    except Exception as e:
        log.error(f"[OCFS2] kernel guard {run.id} broke off: {type(e).__name__}: {e}", exc_info=True)
        FL._end(run, None, step, f'{type(e).__name__} - see the PegaProx log', 'ocfs2.kernel.pin', what)
    finally:
        nodejobs.close_all(shells)


PLANS = {'kernel-qualify': _plan_qualify, 'kernel-guard': _plan_guard}
RUNNERS = {'kernel-qualify': run_qualify, 'kernel-guard': run_guard}
PARAMS = {'kernel-qualify': params_qualify, 'kernel-guard': params_guard}


# ---------------------------------------------------------------------------
# the domain create: what the wizard shows, and the check after it
# ---------------------------------------------------------------------------

CHECK_REASONS = {
    'kernel_tested': 'every node runs a kernel tested on this cluster',
    'domain_small': 'a check needs three nodes at least: two carry the domain while the third is away',
    'no_node': 'no node runs an untested kernel it could check',
}


def create_facts(p, nodes, probes):
    """The kernel part of a domain plan: what each node runs and boots next, and which node and
    kernel a check after setup takes (None with the code of why not). The check is there only
    when asked for (kernel_check after)."""
    choice = p.params.get('kernel_check', 'later')
    guard = p.params.get('kernel_pin_guard', True)
    try:
        entries = ocfs2_state.kernel_entries(p.cid)
    except Exception as e:
        log.warning(f"[OCFS2] the tested kernels could not be read: {e}")
        entries = None
    view = kernels_view(probes, nodes, entries or (), p.cid)
    listed = p.ctx['reads'].list('/cluster/resources?type=vm') or []
    guests = {}
    for g in listed:
        if g.get('status') == 'running' and g.get('type') in ('qemu', 'lxc'):
            guests[g.get('node')] = guests.get(g.get('node'), 0) + 1
    node, why = check_node(nodes, probes, {}, guests, entries or (), p.cid) if entries is not None else (None, 'no_node')
    k = (view.get(node) or {}).get('running') if node else None
    p.facts.update(kernel_check=choice, kernel_pin_guard=guard, kernels=view, kernel_check_node=node,
                   kernel_check_kernel=k, kernel_check_reason=why)
    p.add(_item('kq_support_note', 'info', SUPPORT_NOTE))
    if node and choice == 'after':
        p.add(_item('kq_after_setup', 'info',
                    f'After the setup PegaProx checks {k} on {node}: it goes into maintenance and its guests move, '
                    f'it reboots once and runs the checks, then stays under watch for {SOAK_DEFAULT} minutes. '
                    f'Should it not come back because the kernel does not start at all, {WAY_OUT}. It starts on its '
                    f'own within {AFTER_WINDOW // 3600} hours of the setup or not at all.', node))
    elif node:
        p.add(_item('kq_later', 'warning',
                    f'{k} has not been checked with OCFS2 on this cluster, and the check is left for later: the '
                    f'status keeps saying so until it ran.', node))
    elif choice == 'after' and why != 'kernel_tested':
        p.add(_item('kq_later', 'warning',
                    f'No node can take a check after setup ({CHECK_REASONS.get(why, why)}): the domain is set up '
                    f'without one, and the status keeps calling its kernels untested until a check ran.'))
    if guard:
        p.add(_item('kernel_pin_guard_on', 'info',
                    'The kernel pin guard changes the boot configuration of every member: while a node would boot an '
                    'untested kernel next, PegaProx pins the tested one it runs, and lifts that pin once the new one '
                    'is tested.'))


def create_choice(facts):
    """What a new domain row keeps of the kernel choice of its plan: a check after setup only
    where one was asked for and the plan named the node and the kernel, those two with it."""
    node, k = facts.get('kernel_check_node'), facts.get('kernel_check_kernel')
    if facts.get('kernel_check') != 'after' or not node or not k:
        return {'kernel_check': 'later'}
    return {'kernel_check': 'after', 'kernel_check_node': node, 'kernel_check_kernel': k}


# ---------------------------------------------------------------------------
# the status
# ---------------------------------------------------------------------------

TITLES = {
    'kq_not_back': 'a node did not come back from its kernel check',
    'kq_interrupted': 'a kernel check stopped half way',
    'kernel_pin_guard_due': 'a node would boot an untested kernel',
    'kernel_pin_failed': 'a node is pinned because a kernel failed its check',
    'kernel_check_pending': 'the kernel check chosen at setup has not run',
}
INFO_TITLES = {
    'kq_running': 'a kernel check runs',
    'kernel_pin_guard_pinned': 'PegaProx pinned a tested kernel',
    'kernel_pin_admin': 'a node carries a kernel pin of its own',
    'kernel_pin_guard_off': 'the kernel pin guard is off',
    'kernel_pin_guard_nothing': 'a node has no tested kernel to pin',
}


def _in_domain(look, n):
    """Whether node `n` runs the domain with every datastore mounted, as its probe says."""
    p = look.readable.get(n)
    if not p:
        return False
    cf, mt = p.get('configfs') or {}, p.get('mounts') or {}
    if cf.get('state') != 'ok' or mt.get('state') != 'ok' or look.domain['cluster_name'] not in (cf.get('clusters')
                                                                                                  or {}):
        return False
    have = {m['target'] for m in mt.get('mounts') or ()}
    return all(ocfs2_eval._mountpoint(ds) in have for ds in look.domain.get('datastores') or ())


def _run_items(look, runs, running, pins):
    out = []
    for n, row in sorted(runs.items()):
        k, job = row['kernel'], row['job_id']
        if job in running:
            when = f", watched until {ocfs2_eval._when(row['soak_until'])}" if row.get('soak_until') and \
                row['step'] == 'soak' else ''
            out.append(ocfs2_eval.item('kq_running', 'info', f'The check of {k} runs on {n} (job {job}): {row["step"]}'
                                                            f'{when}.', node=n, job_id=job))
            continue
        if row['step'] == 'not_back' and n not in look.readable:
            # after a failed check the reboot went back to the kernel it was pinned to
            into = (row.get('pinned') or {}).get('kernel') if row['result'] == 'bad' else k
            out.append(ocfs2_eval.item(
                'kq_not_back', 'critical',
                f'{n} did not come back after the reboot into {into or "its pinned kernel"} (job {job}). If it does '
                f'not start at all, {WAY_OUT}; PegaProx touched nothing else. Once it is up, rejoin it from the OCFS2 '
                f'panel and take it out of maintenance.', node=n, job_id=job))
            continue
        # a run with a result is looked at too: its way back can stop half way like any step
        if row['step'] in ('done', 'did_not_boot') or n not in look.readable:
            continue
        boot = look.readable[n].get('boot') or {}
        pin, nextpin = boot.get('pin'), boot.get('nextpin')
        maint, inside = n in look.maintenance_nodes, _in_domain(look, n)
        # a pin the check left: neither the one before it nor one PegaProx keeps on purpose
        noted = pins.get(n) or {}
        kept = noted.get('kernel') == pin and noted.get('reason') in ('guard', 'failed')
        left = bool(pin) and pin != (row.get('before_pin') or None) and not kept
        if not maint and inside and not nextpin and not left:
            continue
        pins_said = (f'pinned to {pin}' if pin else 'without a pin') + (f', one-time pin {nextpin}' if nextpin else '')
        if row['step'] == 'not_back':
            # it came back on another kernel than the one it rebooted into: lifting the pin would
            # make that kernel the default again
            into = (row.get('pinned') or {}).get('kernel') if row['result'] == 'bad' else k
            out.append(ocfs2_eval.item(
                'kq_interrupted', 'warning',
                f"{n} is up again after the reboot into {into or 'its pinned kernel'} did not come back (job {job}): "
                f"{n} is {'in' if maint else 'not in'} maintenance and {'in' if inside else 'out of'} the domain, "
                f"{pins_said}. "
                + (f"Keep the pin: {k} failed its check here. " if row['result'] == 'bad' else
                   f"Keep the pin until {k} is removed from {n} or a newer kernel is installed, since a node without "
                   f"a pin boots its newest kernel. ")
                + "Rejoin it from the OCFS2 panel if it is out of the domain and take it out of maintenance.",
                node=n, job_id=job))
            continue
        kept_pin = (row.get('pinned') or {}).get('kernel') if row['result'] == 'bad' else None
        if kept_pin:
            # the kernel failed and the way back stopped: the kept pin is what keeps the node off
            # it at its next boot, and it may still run it
            now = M._running_kernel(look.readable[n])
            out.append(ocfs2_eval.item(
                'kq_interrupted', 'warning',
                f"{k} failed its check on {n} (job {job}) and the way back did not finish: {n} runs "
                f"{now or 'a kernel that cannot be told'}, is {'in' if maint else 'not in'} maintenance and "
                f"{'in' if inside else 'out of'} the domain, {pins_said}. Keep the pin: it keeps {n} off {k}. "
                + (f"Remove the one-time pin first with proxmox-boot-tool kernel unpin --next-boot, or a reboot "
                   f"starts {nextpin}. " if nextpin else '')
                + (f"Reboot it into {kept_pin}, then rejoin it" if now != kept_pin else "Rejoin it")
                + " from the OCFS2 panel if it is out of the domain, and take it out of maintenance.",
                node=n, job_id=job))
            continue
        # a run that ended on a failure is noted as stopped: no step to name then
        at = '' if row['step'] == 'stopped' else f" at {row['step'] or 'its start'}"
        out.append(ocfs2_eval.item(
            'kq_interrupted', 'warning',
            f"The check of {k} on {n} (job {job}) stopped{at} and did not finish: {n} is "
            f"{'in' if maint else 'not in'} maintenance and {'in' if inside else 'out of'} the domain, {pins_said}. "
            f"Rejoin it from the OCFS2 panel if it is out of the domain, take it out of maintenance, and lift a pin "
            f"the check set with proxmox-boot-tool kernel unpin (kernel unpin --next-boot for a one-time pin), or run "
            f"the check again.", node=n, job_id=job))
    return out


def items(look):
    """(items, unknown, view, carry): the kernels of every member against what this cluster
    rated, the pins and what the guard does about them, and the kernel checks."""
    dom = look.domain
    if not dom.get('managed'):
        return [], [], None, None
    cid, name = dom.get('cluster_id'), dom['cluster_name']
    entries = ocfs2_state.kernel_entries(cid)
    pins = ocfs2_state.list_kernel_pins(cid)
    runs = ocfs2_state.kernel_runs(cid, name)
    jobs = ocfs2_state.running_jobs(cid)
    running = {r['id'] for r in jobs}
    # a guard job notes its pin a moment before it writes it
    guarding = any(r.get('kind') == 'kernel-guard' for r in jobs)
    guard_on = dom.get('kernel_pin_guard', False)
    nodes = sorted(dom.get('nodes') or {})
    out = _run_items(look, runs, running, pins)
    guard, stale = {}, {}
    for n in nodes:
        p = look.readable.get(n)
        if not p or n in look.maintenance_nodes or (runs.get(n) or {}).get('job_id') in running:
            continue
        boot = p.get('boot') or {}
        if n in pins and not guarding and boot.get('state') == 'ok' and not boot.get('pin') and \
                not boot.get('nextpin'):
            # a note of a pin that someone lifted: kept, it would make a later pin of the same
            # kernel look like PegaProx's
            stale[n] = {'kernel': pins[n]['kernel'], 'pinned_at': pins[n]['pinned_at']}
        g = guard_plan(p, n, entries, cid, pins.get(n), guard_on)
        if g['item']:
            code, sev, text = g['item']
            out.append(ocfs2_eval.item(code, sev, text, node=n))
        if g['action']:
            guard[n] = {k: g[k] for k in ('action', 'kernel', 'held', 'hold')}
    view = {'kernel_pin_guard': guard_on, 'kernels': kernels_view(look.probes, nodes, entries, cid, pins),
            'guard': guard, 'check_after': None, 'stale': stale}
    node, k = dom.get('kernel_check_node'), dom.get('kernel_check_kernel')
    if dom.get('kernel_check') == 'after' and node and k and not any(r for r in runs.values()) and \
            ocfs2_kernels.status(k, entries, cid)['state'] != 'tested':
        # only what the plan of the creation named, and only shortly after it
        said = dom.get('kernel_check_why') or ''
        now = M._running_kernel(look.readable.get(node))
        if not said and not after_open(dom, _now()):
            said = f'it did not start within {AFTER_WINDOW // 3600} hours of the setup'
        elif not said and node not in nodes:
            said = f'{node} is no member of the domain any more'
        elif not said and now and now != k:
            said = f'{node} runs {now} now, not {k}'
        if not said and now:
            view['check_after'] = {'node': node, 'kernel': k}
        out.append(ocfs2_eval.item(
            'kernel_check_pending', 'warning',
            (f'The kernel check of {k} on {node} chosen at setup did not start: {said}. PegaProx does not start it on '
             f'its own. ' if said else
             f'The kernel check of {k} on {node} chosen at setup has not run yet; PegaProx starts it at its next '
             f'look. ') + 'Start it from the OCFS2 panel (Kernel, Check this kernel).', node=node))
    return out, [], view, None


def after_open(dom, now):
    """Whether the check chosen at the creation of `dom` may still start on its own."""
    try:
        at = datetime.fromisoformat(dom.get('created_at') or '')
    except (TypeError, ValueError):
        return False
    return at.tzinfo is not None and now - at.timestamp() <= AFTER_WINDOW


def public(view):
    """The kernels and pins name no LUN or path: the whole of it but the guard's next move."""
    if not view:
        return None
    return {'kernel_pin_guard': view.get('kernel_pin_guard'), 'kernels': view.get('kernels')}


# ---------------------------------------------------------------------------
# what the status loop starts
# ---------------------------------------------------------------------------

def due(entry):
    """(op, params) the status loop starts for one cached look, or None: the guard's first
    move, else the check chosen at setup."""
    view = (entry.get('views') or {}).get(KEY) or {}
    for n, g in sorted((view.get('guard') or {}).items()):
        return 'kernel-guard', {'node': n, 'action': g['action'], 'kernel': g['kernel']}
    ca = view.get('check_after')
    if ca and ca.get('node') and ca.get('kernel'):
        return 'kernel-qualify', {'node': ca['node'], 'kernel': ca['kernel'], 'soak_minutes': SOAK_DEFAULT,
                                  'return_guests': True}
    return None


def start_due(cid, mgr, entry):
    """Start what due() names; the check after setup carries the consent of the create, and a
    refusal of it is kept on the domain for the status to say, unless it passes on its own
    (PASSING). Never raises."""
    got = due(entry)
    if got is None:
        return None
    op, params = got
    if op == 'kernel-guard':
        return FL.start_unattended(op, cid, params)
    why = None
    try:
        d = ocfs2_state.get_domain(entry['domain'], cid)
        if d is None or d.get('kernel_check') != 'after' or d.get('kernel_check_why') or not after_open(d, _now()) \
                or (params['node'], params['kernel']) != (d.get('kernel_check_node'), d.get('kernel_check_kernel')):
            return None
        who = d.get('created_by') or ''
        plan = None
        if not still_admin(who, cid):
            why = f"{who or 'nobody'}, who chose it at setup, is no administrator of this cluster any more"
        else:
            plan = FL.make_plan(op, cid, mgr, params)
        if plan is not None and plan.ok and plan.facts.get('variant') != 'running':
            why = f"{params['node']} does not run {params['kernel']} any more"
        elif plan is not None and plan.ok:
            return FL.start(op, cid, mgr, params, plan.digest(), user=who)
        elif plan is not None and all(i['code'] in PASSING for i in plan.refusals):
            # another job, or a read that failed: the next look tries again
            log.info(f"[OCFS2] the kernel check after setup on {cid} waits: {plan.refusals[0]['message']}")
            return None
        elif plan is not None:
            why = '; '.join(i['message'] for i in plan.refusals[:2])
    except ocfs2_jobs.Refused as e:
        if e.code == 'claim_held':
            return None
        why = e.message
    except FL.PlanError as e:
        why = e.message
    except Exception as e:
        log.error(f"[OCFS2] the kernel check after setup on {cid} did not start: {type(e).__name__}: {e}")
        why = f'it broke off ({type(e).__name__})'
    try:
        ocfs2_state.update_domain(entry['domain'], cid, kernel_check_why=nodejobs.short(why, ocfs2_state.KQ_WHY_MAX))
    except Exception as e:
        log.warning(f"[OCFS2] why the kernel check did not start was not kept: {e}")
    return None


def still_admin(user, cid):
    """Whether `user` is an enabled account that still acts as an administrator and reaches
    the cluster: the check after setup starts in the name of whoever created the domain."""
    if not user:
        return False
    try:
        from pegaprox.core.db import get_db
        from pegaprox.utils import rbac
        u = get_db().get_user(user)
        if not u or not u.get('enabled', True):
            return False
        u = dict(u, username=user)
        if not rbac.acts_as_admin(u):
            return False
        reach = rbac.get_user_clusters(u)
        return reach is None or cid in reach
    except Exception as e:
        log.warning(f"[OCFS2] the account {user} could not be read: {e}")
        return False


def forget_stale(cid, entry):
    """Drop the notes of pins the last look found gone (someone lifted them by hand); only a
    note that was not written again since goes. Never raises."""
    view = (entry.get('views') or {}).get(KEY) or {}
    for n, row in sorted((view.get('stale') or {}).items()):
        try:
            if ocfs2_state.delete_kernel_pin(cid, n, row['kernel'], row['pinned_at']):
                log.info(f"[OCFS2] {n} of {cid} carries no kernel pin any more: its note of {row['kernel']} went")
        except Exception as e:
            log.warning(f"[OCFS2] the pin note of {n} on {cid} stays: {e}")
