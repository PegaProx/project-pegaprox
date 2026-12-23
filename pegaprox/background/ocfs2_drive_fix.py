# -*- coding: utf-8 -*-
"""discard and the error policy of guest disks on OCFS2 datastores, as a one-click job - MK Dec 2026

Kept apart from background/ocfs2_aio.py on purpose: that fix carries the io_uring repair,
and nothing here should be able to get in its way. Two changes, each only on a drive the
status lists (ocfs2_datapath: the view 'fixable' of the last look) and only for a key the
drive does not name yet:

  discard       discard=on on the disks of a datastore that takes guest TRIM. An explicit
                discard=ignore is the admin's and stays
  error_policy  werror=stop and rerror=stop where the domain pauses guests on an I/O error
                instead of handing it to them. A werror or rerror the admin set stays

Every other part of a drive keeps its place and its bytes. A stopped VM gets the change at
once; a running one gets it as pending, applied at its next stop and start, exactly as the
aio fix writes it. A VM with other changes pending, a locked one, a drive with a change of
its own pending: left alone, and the step says why. One audit entry per drive. The aio
auto-fix never sets either key.
"""

import logging
import os
import re
import socket
import threading
from urllib.parse import quote

from pegaprox.globals import cluster_managers
from pegaprox.core import ha, nodejobs, ocfs2_files, ocfs2_jobs, ocfs2_state
from pegaprox.background import ocfs2_aio, ocfs2_health

log = logging.getLogger(__name__)

WHAT = ('discard', 'error_policy')
FIX_MAX = 100
FIX_DEADLINE = 900
FIX_LEASE = 300
API_TIMEOUT = 15
SWITCHED_OFF = ocfs2_aio.SWITCHED_OFF

_board = nodejobs.Board('ocfs2-drive-fix')
_lock = threading.Lock()


class FixRefused(ocfs2_aio.FixRefused):
    pass


def with_discard(value):
    """The drive with discard=on, or None when it names a discard already. Raises
    ocfs2_aio.DriveUnreadable."""
    keys = {k for k, _p in ocfs2_aio.drive_parts(value)}
    return None if 'discard' in keys else f'{value},discard=on'


def with_error_policy(value):
    """The drive with werror=stop and rerror=stop where it names neither, or None when it
    names both. Raises ocfs2_aio.DriveUnreadable."""
    keys = {k for k, _p in ocfs2_aio.drive_parts(value)}
    add = [f'{k}=stop' for k in ('werror', 'rerror') if k not in keys]
    return ','.join([value] + add) if add else None


_CHANGE = {'discard': with_discard, 'error_policy': with_error_policy}


def changed(value, whats):
    """(new value or None, [what changed]) of a drive for the changes `whats`."""
    new, did = value, []
    for w in WHAT:
        if w in whats:
            got = _CHANGE[w](new)
            if got is not None:
                new, did = got, did + [w]
    return (new if did else None), did


def fixable(cluster_id):
    """{what: {vmid: set of drives}} the last looks list for the domains PegaProx manages."""
    out = {w: {} for w in WHAT}
    for d in ocfs2_state.list_domains(cluster_id):
        e = ocfs2_health.cached(cluster_id, d['name']) or {}
        fix = ((e.get('views') or {}).get('ocfs2_datapath') or {}).get('fixable') or {}
        for w in WHAT:
            for vmid, drives in (fix.get(w) or {}).items():
                try:
                    out[w].setdefault(int(vmid), set()).update(drives)
                except (TypeError, ValueError):
                    continue
    return out


def _whats(raw):
    if raw is None:
        return list(WHAT)
    if not isinstance(raw, list) or not raw or not all(isinstance(w, str) and w in WHAT for w in raw) \
            or len(set(raw)) != len(raw):
        raise FixRefused(f"what: a list of {', '.join(WHAT)}")
    return list(raw)


def _holder():
    return f"{(socket.gethostname() or 'pegaprox')[:40]}:{os.getpid()}"


def start_fix(cluster_id, guests=None, what=None, user='', ip=None, vet=None):
    """Start the drive fix on the guests and drives `guests` names ([{'vmid', 'drives'}],
    no drives for every listed one of that VM), or on what the status lists when it is empty
    or None (FIX_MAX VMs at a time). what: the changes to make, both by default. Returns the
    job row. Raises FixRefused: 400 bad input, 403 code 'switched_off', 404 nothing managed,
    409 nothing listed or a fix already running, 503 a standby or a cluster not connected.
    vet(vmids): the caller's check of the VMs the fix would change; its text refuses with 403."""
    want = ocfs2_aio._parse_guests(guests)
    whats = _whats(what)
    if not ocfs2_state.datastores_enabled():
        raise FixRefused(SWITCHED_OFF, 403, 'switched_off')
    if not ha.is_active():
        raise FixRefused(ocfs2_aio.STANDBY, 503)
    if not ocfs2_aio._usable(cluster_managers.get(cluster_id)):
        raise FixRefused('The cluster is not connected', 503)
    if not any(d['datastores'] for d in ocfs2_state.list_domains(cluster_id)):
        raise FixRefused('PegaProx manages no OCFS2 datastore in this cluster', 404)
    listed = fixable(cluster_id)
    every = {}
    for w in whats:
        for vmid, drives in listed[w].items():
            for dr in drives:
                every.setdefault(vmid, {}).setdefault(dr, set()).add(w)
    left = 0
    if want:
        targets = {}
        for vmid, drives in sorted(want.items()):
            have = every.get(vmid)
            if not have:
                raise FixRefused(f'VM {vmid} is not listed with a drive this fix changes')
            odd = sorted(set(drives) - set(have))
            if odd:
                raise FixRefused(f"VM {vmid}: {', '.join(odd)} is not listed for this fix")
            targets[vmid] = {dr: have[dr] for dr in (drives or have)}
    else:
        keep = sorted(every)[:FIX_MAX]
        targets, left = {v: every[v] for v in keep}, max(0, len(every) - FIX_MAX)
    if not targets:
        raise FixRefused('No VM is listed with a drive this fix changes', 409)
    why = vet(sorted(targets)) if vet is not None else None
    if why:
        raise FixRefused(why, 403)
    job = nodejobs.Job(_board, 'drive-fix', user, ip)
    try:
        _board.register(job, [('drive-fix', cluster_id)], lambda *_c: 'A drive fix runs in this cluster already')
    except nodejobs.Busy as e:
        raise FixRefused(str(e), 409)
    holder = _holder()
    try:
        ocfs2_jobs.sweep()
        job_id = ocfs2_state.start_job(cluster_id, 'drive-fix', f'drivefix:{cluster_id}', holder, FIX_LEASE,
                                       started_by=user or '')
    except ocfs2_state.ClaimHeld as e:
        _board.release(job)
        raise FixRefused(f'A drive fix runs in this cluster already (job {e.job_id})', 409)
    except Exception:
        _board.release(job)
        raise
    try:
        _board.launch(job, _run_fix, cluster_id, job_id, targets, user or 'system', ip, left, holder)
    except Exception:
        ocfs2_state.finish_job(job_id, 'failed', 'The job could not be started')
        raise FixRefused('The job could not be started', 503)
    return ocfs2_state.get_job(job_id)


def policies(cluster_id):
    """{PVE storage: {'guest_trim', 'pause_on_error'}} of the storages on the managed datastores
    as the database has them now: each datastore's own storage and the dir storages the last
    looks found on its mount. Raises when the tables cannot be read."""
    rows = ocfs2_aio._managed_rows(cluster_id)
    out = dict(rows)
    base = ocfs2_files.MOUNT_BASE + '/'
    for d in ocfs2_state.list_domains(cluster_id):
        for st, mp in ((ocfs2_health.cached(cluster_id, d['name']) or {}).get('storages_on') or {}).items():
            sid = mp[len(base):] if isinstance(mp, str) and mp.startswith(base) else None
            if sid in rows:
                out.setdefault(st, rows[sid])
    return out


def _wanted(value, whats, policy):
    """(the changes of `whats` the drive's datastore still asks for, why none) by the policy
    {storage: row} read now: the look that listed the drive may be older than a move of the
    disk or a change of the datastore's options."""
    row = (policy or {}).get(ocfs2_aio.drive_storage(value))
    if row is None:
        return set(), 'it is on no OCFS2 datastore PegaProx manages any more'
    keep = {w for w in whats if (w == 'discard' and row['guest_trim']) or
            (w == 'error_policy' and row['pause_on_error'])}
    if not keep:
        return set(), 'its datastore no longer asks for ' + ' or '.join(sorted(whats))
    return keep, None


def _others(rows, mine):
    """The keys of /pending rows with a change pending, other than the drives of `mine`."""
    return sorted(r['key'] for r in rows or () if isinstance(r, dict) and isinstance(r.get('key'), str)
                  and (r.get('delete') or r.get('pending') is not None) and r['key'] not in mine)


def fix_guest(mgr, vmid, node, drives, gate=None, policy=None):
    """Read one VM and write the changes {drive: {what}} into it, each only where the drive's
    datastore asks for it by `policy` ({storage: {'guest_trim', 'pause_on_error'}}, read right
    before). Returns {'vmid', 'running', 'changed': [{'drive', 'what', 'old', 'new', 'state'}],
    'refused': [(drive, why)], 'error'}."""
    out = {'vmid': vmid, 'running': None, 'changed': [], 'refused': [], 'error': None}
    base = f"/nodes/{quote(node, safe='')}/qemu/{vmid}"
    st = ocfs2_aio._get(mgr, f'{base}/status/current')
    if not isinstance(st, dict) or st.get('status') not in ('running', 'stopped'):
        out['error'] = 'its state could not be read'
        return out
    out['running'] = st.get('status') == 'running'
    if st.get('lock'):
        out['error'] = f"it is locked ({nodejobs.short(st.get('lock'), 20)})"
        return out
    cfg = ocfs2_aio._get(mgr, f'{base}/config')
    rows = ocfs2_health.pve_list(mgr, f'{base}/pending', timeout=API_TIMEOUT)
    if not isinstance(cfg, dict) or rows is None:
        out['error'] = 'its config could not be read'
        return out
    digest = cfg.get('digest')
    if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{40,64}', digest):
        out['error'] = 'its config came without a digest'
        return out
    by = {r['key']: r for r in rows if isinstance(r, dict) and isinstance(r.get('key'), str)}
    plan = []
    for dr, whats in sorted(drives.items()):
        r = by.get(dr) or {}
        cur = r.get('value')
        if r.get('pending') is not None or r.get('delete'):
            out['refused'].append((dr, 'another change of this drive is pending; stop and start the VM first'))
            continue
        if not ocfs2_aio._is_disk(dr, cur):
            out['refused'].append((dr, 'it is no disk of the VM any more'))
            continue
        whats, why = _wanted(cur, whats, policy)
        if why:
            out['refused'].append((dr, why))
            continue
        try:
            new, did = changed(cur, whats)
        except ocfs2_aio.DriveUnreadable as e:
            out['refused'].append((dr, str(e)))
            continue
        if new is not None:
            plan.append((dr, cur, new, did))
    if not plan:
        return out
    others = _others(rows, {p[0] for p in plan})
    if others and not out['running']:
        # a write to a stopped VM applies every pending change, deletions included
        why = f"other changes of this VM are pending ({', '.join(others[:6])}); apply or revert them first"
        out['refused'].extend((p[0], why) for p in plan)
        return out
    if gate is not None and not gate():
        out['error'] = f"not written: {getattr(gate, 'why', '') or 'refused'}"
        return out
    body = {dr: new for dr, _c, new, _d in plan}
    body['digest'] = digest
    seen = {}

    def still_running():
        # MK Dec 2026 - as the aio fix does: a VM that stopped since it was read would get its
        # other pending changes applied with this write, and the digest does not change with the
        # state
        now = ocfs2_aio._get(mgr, f'{base}/status/current')
        seen['status'] = now.get('status') if isinstance(now, dict) else None
        return seen['status'] == 'running'

    code, said = ocfs2_aio._write(mgr, node, vmid, body, still_running if others else None)
    if code is None:
        if seen.get('status') != 'stopped':
            out['error'] = 'its state could not be read again right before the write; nothing written'
            return out
        why = (f"other changes of this VM are pending ({', '.join(others[:6])}); apply or revert them first "
               f"(it no longer reads as running)")
        out['refused'].extend((p[0], why) for p in plan)
        return out
    if code != 200:
        out['error'] = f'Proxmox VE did not take the change ({code or "no answer"}{": " + said if said else ""})'
        return out
    after = ocfs2_health.pve_list(mgr, f'{base}/pending', timeout=API_TIMEOUT)
    states = ocfs2_aio.verify(after, [(dr, cur, new, None, None) for dr, cur, new, _d in plan], out['running'])
    for dr, cur, new, did in plan:
        out['changed'].append({'drive': dr, 'what': did, 'old': cur, 'new': new, 'state': states[dr]})
    return out


def _audit(cid, res, user, ip):
    from pegaprox.utils.audit import log_audit
    mgr = cluster_managers.get(cid)
    label = getattr(getattr(mgr, 'config', None), 'name', None) or cid
    for c in res['changed']:
        try:
            log_audit(user, 'ocfs2.drive.fix', f"VM {res['vmid']} {c['drive']}: {' and '.join(c['what'])} set "
                                               f"({c['state']})", ip_address=ip, cluster=label, cluster_id=cid)
        except Exception as e:
            log.warning(f"[OCFS2] audit of a drive fix not written: {e}")


def _line(res):
    parts = [f"{c['drive']}: {', '.join(c['what'])} "
             f"({'at the next stop and start' if c['state'] == 'pending' else c['state']})" for c in res['changed']]
    parts += [f'{d}: {why}' for d, why in res['refused']]
    if res['error']:
        parts.append(res['error'])
    return '; '.join(parts) or 'nothing to change'


def _run_fix(job, cid, job_id, targets, user, ip, left=0, holder=None):
    ended = ('failed', 'The job was cut off')

    def step(name, state, message=''):
        ocfs2_state.log_job_step(job_id, name, state, message)
        job.log(cid, name, state, message)

    try:
        end = ocfs2_aio._mono() + FIX_DEADLINE
        step('plan', 'ok', f'{len(targets)} VM(s)' + (f'; {left} more stay listed, run the fix again for them'
                                                    if left else ''))
        mgr = cluster_managers.get(cid)
        resources = ocfs2_health.pve_list(mgr, '/cluster/resources?type=vm', timeout=API_TIMEOUT) \
            if ocfs2_aio._usable(mgr) else None
        if resources is None:
            ended = ('failed', 'The guest list of the cluster could not be read')
            return
        places = ocfs2_aio._places(resources)
        gate, good = ocfs2_aio._Gate(job=(job_id, holder)), 0
        for vmid, drives in sorted(targets.items()):
            if ocfs2_aio._mono() > end:
                step('deadline', 'failed', f'{len(targets) - good} VM(s) left for another run')
                break
            if not ocfs2_aio._hold(job_id, holder):
                step('stop', 'failed', ocfs2_aio.LEASE_LOST)
                break
            where = places.get(vmid)
            if where is None or where[1] != 'qemu':
                step(f'VM {vmid}', 'failed', 'not in the guest list of the cluster as a VM')
                continue
            try:
                policy = policies(cid)
            except Exception as e:
                log.warning(f"[OCFS2] datastore options of {cid} unreadable: {e}")
                step(f'VM {vmid}', 'failed', 'the options of the datastores could not be read; nothing written')
                continue
            with ocfs2_aio._guest_lock(cid):
                res = fix_guest(mgr, vmid, where[0], drives, gate=gate, policy=policy)
            _audit(cid, res, user, ip)
            failed = bool(res['error'] or res['refused'] or any(c['state'] == 'unverified' for c in res['changed']))
            step(f'VM {vmid}', 'failed' if failed else 'ok', _line(res))
            good += not failed
            if gate.why:
                step('stop', 'failed', gate.why)
                break
        bad = len(targets) - good
        ended = ('partial' if good else 'failed', f'{bad} VM(s) not fixed, see the steps') if bad else ('done', '')
    except Exception as e:
        log.error(f"[OCFS2] drive fix {job_id} broke off: {type(e).__name__}: {e}", exc_info=True)
        ended = ('failed', 'The job broke off - see the PegaProx log')
    finally:
        ocfs2_state.finish_job(job_id, ended[0], ended[1])
        with _board.lock:
            job.state, job.error = ended[0], ended[1]
