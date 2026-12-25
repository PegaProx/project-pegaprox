# -*- coding: utf-8 -*-
"""
Incus balancer - Layer 5
The load balancing of PegaProx on an Incus cluster: a running VM moved live from a loaded
member to a lighter one.

MK Dec 2026 - Incus support, phase 3b (#542). Mixed into IncusManager:

  _balance_tick                    called by IncusCore._run_loop once a round (every
                                   LOOP_TICK seconds at most) after the refresh, while the
                                   manager is connected and not stopping, on the active
                                   instance only. It settles the last move of the balancer
                                   (its history row once the task ended) and runs a check
                                   every check_interval seconds while balancing is enabled
                                   and auto_migrate is on, the first one an interval after
                                   it was switched on or the manager started (the loads
                                   need a few passes). The check runs in a greenlet of its
                                   own (_bal_round), one at a time: it reads guests of the
                                   busiest member, and the refresh of the loop does not
                                   wait on them. A move is a task, never waited for either;
                                   no check runs while a move of the balancer still runs
                                   (MOVE_WAIT_MAX at most; one that runs longer gets its
                                   history row once it ended all the same)
  run_balance_check(force=False)   one check; force is Balance Now (auto_migrate and
                                   enabled are not asked, dry_run is). A summary {checked,
                                   reason, text, proposal, moved, skipped}
  balance_refusal                  why this cluster is not balanced at all, None when it is
  check_balance_needed             the tuple of PegaProxManager.check_balance_needed:
                                   (needed, busiest member, lightest member)
  get_balancing_excluded_vms, set_vm_balancing_excluded, is_vm_balancing_excluded
                                   the rows of balancing_excluded_vms (an UnreadList when
                                   the table could not be read: no list is no "none")

What moves (D12): one running VM per check, live, through migrate_vm_manual (incus_migrate)
as Caller(ADMIN, 'balancer'), with no restart. Never a container, never one that is not
stateful, has a backup, sits in a project that was not read for a while or is excluded;
never to or from a member in maintenance, being updated or excluded (asked once more right
before the move goes out); only when the move brings the two members' scores closer and
leaves the target no more than the threshold above the source (the loads of the cache,
worked out ahead). A disk on a local pool moves with the VM: Incus copies it while the VM
runs, the proposal and the log name it (copies).
migration_check says no before any write goes out. dry_run (on for every Incus cluster
until an admin turns it off, the _incus_config setdefault) puts the proposal into the
history and the log and sends nothing. Nothing moves while Incus balances itself (cluster.rebalance.interval above 0, or
a cluster.rebalance.threshold set up for it), with a certificate restricted to projects
(Incus lets it pick no member, restricted.cluster.target) or on a standalone server.

Never on a standby (ha.is_active()), nor without the federation lease on an enrolled
cluster; ha.confirm_step right before every move.
"""

import threading
import time

from pegaprox.core import ha
from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import IncusError, scrub
from pegaprox.core.incus_guests import _failure
from pegaprox.core.incus_ha import config_int
from pegaprox.core.incus_migrate import is_on, named

BALANCER_USER = 'balancer'
CANDIDATES_MAX = 6              # guests read per check before it gives up (a few GETs each)
CHECK_DEADLINE = 30.0           # seconds a check reads candidates
MOVE_WAIT_MAX = 2 * 3600.0      # a move of the balancer holds the next check this long at most
LATE_MAX = 8                    # moves past that limit whose end is still waited for (their rows)
SKIPPED_MAX = 20
_UP = ('Running', 'Ready')


def _dry(cfg):
    """Anything but an explicit off is a dry run (D12)."""
    return getattr(cfg, 'dry_run', True) not in (False, 0)


def _summary(reason, text='', **more):
    out = {'checked': False, 'reason': reason, 'text': text, 'proposal': None, 'moved': None, 'skipped': []}
    out.update(more)
    return out


def _num(value, default):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else default


def _projected(node_status, source, target, row):
    """(source score, target score) once the guest of `row` ran on target, from the loads
    of the cache; None when target has no room for its memory or a total is not known."""
    s, t = node_status.get(source) or {}, node_status.get(target) or {}
    s_total, t_total = _num(s.get('mem_total'), 0), _num(t.get('mem_total'), 0)
    if not s_total or not t_total:
        return None
    mem, maxmem = _num(row.get('mem'), 0), _num(row.get('maxmem'), 0)
    if t_total - _num(t.get('mem_used'), 0) < max(mem, maxmem):
        return None
    cores = _num(row.get('cpu'), 0) * _num(row.get('maxcpu'), 0)
    s_cpus = _num((s.get('cpuinfo') or {}).get('cpus'), 0)
    t_cpus = _num((t.get('cpuinfo') or {}).get('cpus'), 0)
    new_s = _num(s.get('score'), 0) - (cores / s_cpus * 100 if s_cpus else 0) - mem / s_total * 100
    new_t = _num(t.get('score'), 0) + (cores / t_cpus * 100 if t_cpus else 0) + mem / t_total * 100
    return new_s, new_t


class IncusBalancerMixin:
    """The balancer of an Incus cluster (see the module docstring)."""

    # -- the round of the loop ------------------------------------------------------------

    def _balance_tick(self):
        if not ha.is_active():
            return
        running = self._bal_settle()
        cfg = self.config
        if not getattr(cfg, 'enabled', True) or not getattr(cfg, 'auto_migrate', False):
            self.__dict__.pop('_bal_due', None)
            return
        from pegaprox.core.incus import _check_interval
        now, every = self._mono(), _check_interval(cfg)
        due = self.__dict__.get('_bal_due')
        if due is None or due - now > every:
            # the first check an interval from now; a shorter interval set meanwhile at once
            self.__dict__['_bal_due'] = now + every
            return
        if now < due or running or self._bal_checking():
            return
        self.__dict__['_bal_due'] = now + every
        # MK Dec 2026 - not in the loop: a check reads up to CANDIDATES_MAX guests of the busiest
        # member, each a GET and a migration_check, and the refresh would wait on all of them
        import gevent
        self.__dict__['_bal_run'] = gevent.spawn(self._bal_round)

    def _bal_checking(self):
        """True while the check a round started still runs."""
        run = self.__dict__.get('_bal_run')
        return run is not None and not run.dead

    def _bal_round(self):
        """The check of a round, in the greenlet _balance_tick started; what it raises is
        logged and goes no further."""
        if not ha.is_active():
            return
        try:
            self.run_balance_check()
        except Exception as e:
            self.logger.error(f'[BALANCE] the check failed: {scrub(f"{type(e).__name__}: {e}")[:300]}')

    # -- whether it balances at all --------------------------------------------------------

    def balance_refusal(self):
        """None when the balancer may move guests of this cluster, else why not as a failure
        dict {success: False, error, code, http_status}. Reads GET /1.0 (SERVER_TTL)."""
        if not self.is_connected or self._client is None:
            return dict(_failure('The Incus cluster is not connected', 503), code='INCUS_UNREACHABLE')
        if not self._clustered():
            return dict(_failure('A standalone Incus server has no other member to balance to', 400),
                        code='INCUS_NOT_CLUSTERED')
        try:
            cfg, _etag = self._ha_server()
        except IncusError as e:
            if e.code == 'INCUS_RESTRICTED':
                # nor would Incus let it pick a member (restricted.cluster.target)
                return dict(_failure('The certificate of PegaProx is restricted to projects: Incus lets it pick no '
                                     'member, so nothing is balanced', 403), code=e.code)
            return dict(_failure(f'Whether Incus balances this cluster itself could not be read: {e.message}', 502),
                        code='INCUS_UNREAD')
        interval = config_int(cfg, 'cluster.rebalance.interval', 0)
        if interval > 0:
            return dict(_failure(f'Incus balances this cluster itself (cluster.rebalance.interval is {interval} '
                                 f'min): PegaProx moves nothing while it does. Set it to 0 to leave the balancing '
                                 f'to PegaProx', 409), code='INCUS_SELF_BALANCING')
        if 'cluster.rebalance.threshold' in cfg:
            return dict(_failure('Incus has a balancer of its own set up (cluster.rebalance.threshold is set; it '
                                 'runs once cluster.rebalance.interval is above 0): PegaProx moves nothing while '
                                 'it is. Unset it to leave the balancing to PegaProx', 409),
                        code='INCUS_SELF_BALANCING')
        return None

    # -- the members -----------------------------------------------------------------------

    def _bal_members(self, node_status):
        """({member: status} of those that take part, [members among them whose load was
        not read]). A member takes part when it is online in PegaProx and in Incus, in no
        maintenance, not being updated and not excluded."""
        excluded = set(getattr(self.config, 'excluded_nodes', None) or ())
        active = {n: d for n, d in sorted(node_status.items())
                  if isinstance(d, dict) and d.get('status') == 'online' and not d.get('offline')
                  and not d.get('maintenance_mode') and d.get('incus_status') == 'Online'
                  and not d.get('is_updating') and n not in excluded and n not in self.nodes_in_maintenance
                  and n not in self.nodes_updating}
        return active, sorted(n for n, d in active.items() if d.get('load_unread'))

    def check_balance_needed(self, node_status):
        """(True, busiest member, lightest member) when their scores (CPU % + RAM %) are
        more than migration_threshold + migration_tolerance apart, else (False, None,
        None). Not while the load of a member that takes part was not read."""
        if not node_status or getattr(node_status, 'unavailable', False):
            return False, None, None
        active, unread = self._bal_members(node_status)
        if unread or len(active) < 2:
            return False, None, None
        scores = sorted((_num(d.get('score'), 0), n) for n, d in active.items())
        (low, light), (high, busy) = scores[0], scores[-1]
        if high - low > self._bal_limit():
            return True, busy, light
        return False, None, None

    def _bal_limit(self):
        cfg = self.config
        return _num(getattr(cfg, 'migration_threshold', 20), 20) + _num(getattr(cfg, 'migration_tolerance', 10), 0)

    # -- one check -------------------------------------------------------------------------

    def run_balance_check(self, force=False):
        """One check of the balancer (see the module docstring)."""
        if not ha.is_active():
            return _summary('standby', 'A standby instance balances nothing')
        # the worker lease check of PegaProxManager.run_balance_check: every move is a write
        from pegaprox.core import federation as _fed
        if _fed.enabled() and not _fed.worker_takes_writes_for(self.id):
            return _summary('federation', 'This instance holds no federation lease on the cluster')
        lock = self.__dict__.setdefault('_bal_lock', threading.Lock())
        if not lock.acquire(blocking=False):
            return _summary('running', 'A check of the balancer runs already')
        try:
            return self._bal_check(bool(force))
        except (ha.NoLease, _fed.LeaseRefused) as e:
            self.logger.warning(f'[BALANCE] the lease went, nothing moved: {e}')
            return _summary('lease', 'The lease of this instance went: nothing moved')
        finally:
            lock.release()

    def _bal_check(self, force):
        cfg = self.config
        dry = _dry(cfg)
        if self._bal_settle():
            return _summary('moving', 'A move of the balancer still runs')
        why = self.balance_refusal()
        if why:
            self.logger.info(f"[BALANCE] not balanced: {why['error']}")
            return _summary(why['code'], why['error'])
        node_status = self.get_node_status()
        if not node_status or getattr(node_status, 'unavailable', False):
            return _summary('INCUS_UNREAD', 'The members were not read')
        active, unread = self._bal_members(node_status)
        if unread:
            return _summary('INCUS_LOAD_UNREAD', f'The load of {named(unread)} was not read: nothing moves on a guess')
        needed, source, target = self.check_balance_needed(node_status)
        if not needed:
            return _summary('balanced', 'The cluster is balanced', checked=True)
        if not force and not getattr(cfg, 'auto_migrate', False):
            return _summary('auto_migrate', 'auto_migrate is off', checked=True)
        rows = self.get_vm_resources(max_age=1)
        if getattr(rows, 'unavailable', False):
            return _summary('INCUS_UNREAD', 'The guests were not read', checked=True)
        excluded = self.get_balancing_excluded_vms()
        if getattr(excluded, 'unavailable', False):
            return _summary('INCUS_UNREAD', 'The guests excluded from balancing could not be read', checked=True)
        from pegaprox.core.manager import balancer_cooldown_secs, recent_balancer_moves
        if not isinstance(self.__dict__.get('_vm_migration_cooldown'), dict):
            self._vm_migration_cooldown = {}
        now, hold = time.time(), balancer_cooldown_secs(self)
        cooling = {v for v, ts in recent_balancer_moves(self).items() if now - ts < hold}
        stale = set(self.stale_projects())
        excluded = set(excluded)
        spread = _num(active[source].get('score'), 0) - _num(active[target].get('score'), 0)
        candidates = sorted((r for r in rows if r.get('type') == 'qemu' and r.get('status') == 'running'
                             and r.get('node') == source and r.get('vmid') not in excluded
                             and r.get('vmid') not in cooling and r.get('project') not in stale
                             and not r.get('template')),
                            key=lambda r: (_num(r.get('mem'), 0), r['vmid']))
        skipped, looked, limit = [], 0, self._bal_limit()
        deadline = time.monotonic() + CHECK_DEADLINE
        for row in candidates:
            after = _projected(active, source, target, row)
            # closer, and the target no more than the limit above the source afterwards: a VM that
            # is the whole load would only turn the imbalance round (and back at the next check)
            if after is None or abs(after[0] - after[1]) >= spread or after[1] - after[0] > limit:
                continue
            if looked >= CANDIDATES_MAX or time.monotonic() > deadline:
                break
            looked += 1
            why, copies = self._bal_eligible(row, source, target)
            if why:
                if len(skipped) < SKIPPED_MAX:
                    skipped.append({'vmid': row['vmid'], 'why': why})
                continue
            return self._bal_go(row, source, target, node_status, force, dry, skipped, copies)
        said = f": {', '.join(str(s['why']) for s in skipped[:3])}" if skipped else ''
        self.logger.info(f'[BALANCE] {source} and {target} are {round(spread, 1)} apart, and no VM of {source} '
                         f'moves live to {target}{said}')
        return _summary('no_candidate', f'No VM of {source} moves live to {target}', checked=True, skipped=skipped)

    def _bal_eligible(self, row, source, target):
        """(None, the disks it has on a local pool) when the VM of `row` moves live from
        source to target now, else (why not, None). Read now: the guest, then
        migration_check (its backups, the target, its devices)."""
        vmid = row['vmid']
        inst, _etag, _ref, err = self._fetch_guest(vmid, 'qemu')
        if err:
            return f"not read: {err.get('error')}", None
        cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
        if inst.get('status') not in _UP:
            return 'not running', None
        # MK Dec 2026 - moved off the member the loads were worked out for: no longer this move
        if self.node_of(inst.get('location')) != source:
            return f'not on {source} now', None
        if not is_on(cfg.get('migration.stateful')):
            return 'INCUS_NOT_STATEFUL', None
        look = self.migration_check(vmid, 'qemu', target)
        if getattr(look, 'unavailable', False):
            return f'INCUS_UNREAD: {look.text}', None
        if look.get('success') is False:
            return look.get('code') or look.get('error') or 'refused', None
        if look.get('blocks'):
            return look['blocks'][0]['code'], None
        if not look.get('live_ok'):
            return 'not live', None
        return None, self._bal_local_disks(inst)

    def _bal_local_disks(self, inst):
        """The disks of a guest on a pool that is not remote (a pool not known counts as local)."""
        drivers = {p['name']: p.get('driver') for p in self._cache.get('pools') or () if p.get('name')}
        remote = self._remote_drivers()
        devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
        return sorted(name for name, d in devs.items()
                      if isinstance(d, dict) and d.get('type') == 'disk' and d.get('pool')
                      and drivers.get(d['pool']) not in remote)

    def _bal_go(self, row, source, target, node_status, force, dry, skipped, copies):
        from pegaprox.core.manager import BALANCE_WHY, balance_reason
        cfg = self.config
        why = balance_reason('balance', source, target, node_status,
                             threshold=_num(getattr(cfg, 'migration_threshold', 20), 20),
                             tolerance=_num(getattr(cfg, 'migration_tolerance', 10), 0), manual=force)
        vm = {'vmid': row['vmid'], 'name': row.get('name') or '', 'node': source, 'project': row.get('project')}
        # a disk on a local pool goes along: Incus copies it to the target while the VM runs
        proposal = dict(vm, target=target, reason=why['reason'], copies=list(copies or ()))
        if dry:
            return self._bal_propose(vm, target, why, proposal, skipped)
        vm[BALANCE_WHY] = why
        return self._bal_move(vm, target, proposal, skipped)

    def _bal_propose(self, vm, target, why, proposal, skipped):
        """The dry run of a move: its proposal in the history and the log, nothing sent."""
        from pegaprox.core.manager import record_balance_move
        source, copies = vm['node'], proposal.get('copies')
        self.logger.info(f"[BALANCE] [DRY RUN] would move VM {vm['vmid']} ({vm['name']}) live {source} -> "
                         f"{target}" + (f" (copying {named(copies)})" if copies else '') + f": {why['reason']}")
        record_balance_move(self.id, vm, target, why, 'dry_run')
        self._bal_note(vm, target, why, dry_run=True)
        # proposed once per cooldown, as a dry run of PegaProxManager does
        self._vm_migration_cooldown[vm['vmid']] = time.time()
        return _summary('dry_run', f"Dry run: VM {vm['vmid']} would move live from {source} to {target}",
                        checked=True, proposal=proposal, skipped=skipped)

    def _bal_move(self, vm, target, proposal, skipped):
        """Send the move of one VM, right after the lease was confirmed for it."""
        from pegaprox.core.manager import BALANCE_WHY, record_balance_move
        why = vm.pop(BALANCE_WHY, None) or {}
        vmid, source = vm['vmid'], vm['node']
        # an automatic leader that lost its lease starts no move (#625)
        if self.stop_event.is_set() or not ha.confirm_step(f"balancing VM {vmid} ({vm['name']})"):
            return _summary('lease', 'The lease of this instance was not confirmed: nothing moved', checked=True,
                            proposal=proposal, skipped=skipped)
        # MK Dec 2026 - dry run switched on while the check read its candidates: the setting of
        # now decides, not the one the check began with
        if _dry(self.config):
            return self._bal_propose(vm, target, why, proposal, skipped)
        # MK Dec 2026 - and a maintenance (one without evacuation too), an update or an exclusion
        # that came meanwhile: the two members as they are now decide (a manual move has no such check)
        active, _unread = self._bal_members(self.get_node_status())
        with self.maintenance_lock:
            entering = set(self.__dict__.get('_mnt_entering', ()))
        held = [n for n in (source, target) if n not in active or n in entering]
        if held:
            self.logger.info(f'[BALANCE] VM {vmid} stays on {source}: {named(held)} went into maintenance, is '
                             f'being updated or was excluded while the check read its candidates')
            return _summary('member_held', f'{named(held)} no longer takes part in balancing: nothing moved',
                            checked=True, proposal=proposal, skipped=skipped)
        started = time.time()
        # live_from: the executor reads the VM once more and sends a live move from source or nothing
        got = self.migrate_vm_manual(source, vmid, 'qemu', target, online=True, options={'restart': False},
                                     caller=pol.Caller(pol.ADMIN, BALANCER_USER, self.id), live_from=source)
        if not isinstance(got, dict) or not got.get('success'):
            error = str(got.get('error') or 'refused')[:300] if isinstance(got, dict) else 'refused'
            self.logger.warning(f'[BALANCE] the move of VM {vmid} {source} -> {target} did not start: {error}')
            record_balance_move(self.id, vm, target, dict(why, details=dict(why.get('details') or {}, error=error)),
                                'failed', duration=time.time() - started, note=f'failed: {error}')
            self._bal_note(vm, target, why, success=False, error=error)
            return _summary('failed', error, checked=True, proposal=proposal, skipped=skipped)
        self._vm_migration_cooldown[vmid] = time.time()
        upid = got.get('task')
        if upid:
            self.__dict__['_bal_moving'] = {'upid': upid, 'vm': vm, 'target': target, 'why': why,
                                            'started': started, 'at': self._mono()}
        else:
            record_balance_move(self.id, vm, target, why, 'success', duration=time.time() - started)
            self._bal_note(vm, target, why)
        copies = proposal.get('copies')
        self.logger.info(f"[BALANCE] VM {vmid} ({vm['name']}) moves live {source} -> {target} "
                         f"(task {upid or 'done'}" + (f", copying {named(copies)}" if copies else '')
                         + f"): {why.get('reason', '')}")
        return _summary('moved', got.get('message') or f'VM {vmid} moves to {target}', checked=True,
                        proposal=proposal, moved=dict(proposal, task=upid), skipped=skipped)

    def _bal_settle(self):
        """True while the last move of the balancer runs. Once its task ended its history
        row is written (success or failed, as the task says); a task that is not known any
        more is read back from where the guest is now. Memory only, no call to Incus.
        MK Dec 2026 - a move still running after MOVE_WAIT_MAX holds the next check no
        longer, and its row is still written once it ended (_bal_late)."""
        late = self.__dict__.get('_bal_late') or {}
        for upid in list(late):
            state = self._bal_state(upid)
            if state is None or state[0] != 'running':
                self._bal_record(late.pop(upid), state)
        moving = self.__dict__.get('_bal_moving')
        if not moving:
            return False
        state = self._bal_state(moving['upid'])
        if state is not None and state[0] == 'running':
            if self._mono() - moving['at'] < MOVE_WAIT_MAX:
                return True
            self.logger.warning(f"[BALANCE] the move of VM {moving['vm']['vmid']} still runs after "
                                f"{int(MOVE_WAIT_MAX)} s, the balancer goes on (its row comes once it ended)")
            late = self.__dict__.setdefault('_bal_late', {})
            late[moving['upid']] = moving
            while len(late) > LATE_MAX:
                gone = late.pop(next(iter(late)))
                self.logger.warning(f"[BALANCE] the end of the move of VM {gone['vm']['vmid']} is not waited for "
                                    f"any more: {LATE_MAX} later ones run past the limit too")
            self.__dict__.pop('_bal_moving', None)
            return False
        self.__dict__.pop('_bal_moving', None)
        self._bal_record(moving, state)
        return False

    def _bal_state(self, upid):
        """(status, error) of the task of a move, None when it is not kept any more."""
        with self._task_lock:
            ent = self._ops.get(upid)
            return (ent['status'], ent.get('error')) if ent is not None else None

    def _bal_record(self, moving, state):
        """The history row and the log line of a move whose task ended (state None: no longer kept)."""
        vm, target, why = moving['vm'], moving['target'], moving['why'] or {}
        note = ''
        if state is None:
            # the task went from the list: where the guest is says it
            rows = self.get_vm_resources(max_age=1)
            where = None if getattr(rows, 'unavailable', False) else \
                next((r.get('node') for r in rows if r.get('vmid') == vm['vmid']), None)
            ok = where == target
            error = '' if ok else 'its task is no longer listed and the VM is not on the target'
            note = 'its task is no longer listed' if ok else ''
        else:
            ok = state[0] == 'OK'
            error = '' if ok else str(state[1] or 'failed')[:300]
        from pegaprox.core.manager import record_balance_move
        if not ok:
            why = dict(why, details=dict(why.get('details') or {}, error=error))
            note = f'failed: {error}'
        record_balance_move(self.id, vm, target, why, 'success' if ok else 'failed',
                            duration=time.time() - moving['started'], note=note)
        self._bal_note(vm, target, why, success=ok, error=error)

    def _bal_note(self, vm, target, why, dry_run=False, success=True, error=''):
        """A line of the in-memory "last migrations" list (the migrations route)."""
        from datetime import datetime
        from pegaprox.core.manager import MIGRATION_LOG_MAX
        entry = {'timestamp': datetime.now().isoformat(), 'vm': vm.get('name') or '', 'vmid': vm['vmid'],
                 'from_node': vm.get('node'), 'to_node': target, 'dry_run': dry_run, 'success': success,
                 'trigger': (why or {}).get('trigger') or 'balance'}
        if error:
            entry['error'] = error
        log = self.last_migration_log
        log.append(entry)
        if len(log) > MIGRATION_LOG_MAX:
            del log[:-MIGRATION_LOG_MAX]

    # -- the guests excluded from balancing --------------------------------------------------

    def get_balancing_excluded_vms(self):
        """The vmids excluded from balancing on this cluster; an UnreadList when the table
        could not be read."""
        from pegaprox.core.db import get_db
        from pegaprox.core.manager import UnreadList
        try:
            rows = get_db().query('SELECT vmid FROM balancing_excluded_vms WHERE cluster_id = ?', (self.id,))
        except Exception as e:
            self.logger.error(f'[BALANCE] the excluded guests could not be read: {e}')
            return UnreadList(f'the excluded guests could not be read ({type(e).__name__})')
        return [int(r['vmid']) for r in rows]

    def is_vm_balancing_excluded(self, vmid):
        """{'excluded': bool, 'reason', 'created_by', 'created_at'}; excluded None when the
        row could not be read."""
        from pegaprox.core.db import get_db
        try:
            row = get_db().query_one('SELECT reason, created_by, created_at FROM balancing_excluded_vms '
                                     'WHERE cluster_id = ? AND vmid = ?', (self.id, int(vmid)))
        except Exception as e:
            self.logger.error(f'[BALANCE] the exclusion of {vmid} could not be read: {e}')
            return {'excluded': None, 'error': 'not read'}
        if row is None:
            return {'excluded': False}
        return {'excluded': True, 'reason': row['reason'], 'created_by': row['created_by'],
                'created_at': row['created_at']}

    def set_vm_balancing_excluded(self, vmid, excluded, reason=None, user='system'):
        """Exclude a guest from balancing or include it again, as PegaProxManager does.
        True when the row is written."""
        from datetime import datetime
        from pegaprox.core.db import get_db
        try:
            db = get_db()
            cur = db.conn.cursor()
            if excluded:
                cur.execute('INSERT OR REPLACE INTO balancing_excluded_vms (cluster_id, vmid, reason, created_by, '
                            'created_at) VALUES (?, ?, ?, ?, ?)',
                            (self.id, int(vmid), str(reason or '')[:500], str(user or 'system')[:200],
                             datetime.now().isoformat()))
            else:
                cur.execute('DELETE FROM balancing_excluded_vms WHERE cluster_id = ? AND vmid = ?',
                            (self.id, int(vmid)))
            db.conn.commit()
        except Exception as e:
            self.logger.error(f'[BALANCE] the exclusion of {vmid} could not be written: {e}')
            return False
        self.logger.info(f"VM {vmid} {'excluded from' if excluded else 'included in'} balancing")
        return True
