# -*- coding: utf-8 -*-
"""
PegaProx Cross-Cluster Replication Scheduler - Layer 7
Background thread that runs snapshot-based replication jobs on schedule.

MK: Feb 2026 - cron-like scheduler for cross-cluster replication.
The actual replication logic lives in api/vms.py (_execute_replication),
this just decides *when* to call it based on the schedule field.
"""

import time
import logging
import functools
import threading
from datetime import datetime

from pegaprox.core.db import get_db
from pegaprox.core import ha

logger = logging.getLogger('pegaprox.xcrepl')

_xcrepl_thread = None
_xcrepl_running = False

# MK May 2026 (#455 @DarmokNoob) — track jobs that are mid-flight so the
# scheduler doesn't fire a duplicate while the previous run is still going.
# Manual-trigger endpoint consults the same set to return 409 on collision.
# (Set + lock live here because both the loop and the API blueprint need them.)
_xcrepl_inflight = set()
_xcrepl_inflight_lock = threading.Lock()

# jobs held for a federation lease, so the loop says so once and not every tick
_held_logged = set()
# jobs left out while a cluster of theirs is paused, said once as well
_paused_logged = set()
# jobs with an Incus side, left out and said once (MK Dec 2026, #542)
_incus_logged = set()


def _paused_cluster_of(job):
    """The source or target of `job` an admin paused, None when neither is."""
    from pegaprox.globals import cluster_managers
    for cid in (job.get('source_cluster'), job.get('target_cluster')):
        mgr = cluster_managers.get(cid or '')
        if getattr(getattr(mgr, 'config', None), 'paused', False) is True:
            return cid
    return None


def _incus_cluster_of(job):
    """The source or target of `job` that is an Incus cluster, None when neither is. A job
    stored before the create route refused one: a run snapshots and migrates over the
    Proxmox VE API."""
    from pegaprox.globals import cluster_managers
    for cid in (job.get('source_cluster'), job.get('target_cluster')):
        if getattr(cluster_managers.get(cid or ''), 'cluster_type', None) == 'incus':
            return cid
    return None


def is_job_inflight(job_id):
    """True if the given replication job is currently executing."""
    with _xcrepl_inflight_lock:
        return job_id in _xcrepl_inflight


def _claim_job(job_id):
    """Atomically claim a job for execution. Returns False if already running."""
    with _xcrepl_inflight_lock:
        if job_id in _xcrepl_inflight:
            return False
        _xcrepl_inflight.add(job_id)
        return True


def _release_job(job_id):
    with _xcrepl_inflight_lock:
        _xcrepl_inflight.discard(job_id)
        _abort_asked.discard(job_id)
        _aborters.pop(job_id, None)


# MK Dec 2026 (#806) - a Site Recovery failover that starts the replica of a job whose run is
# under way asks the run to stop: its next step that writes to the replica refuses
# (abort_asked), and a transfer it streams into the replica's disks is cut off by the
# callable the run registered for it (the SSH sessions of an incremental relay)
_abort_asked = set()
_aborters = {}


def on_abort(job_id, fn):
    """fn cuts off what the run of job_id streams into its replica now."""
    with _xcrepl_inflight_lock:
        _aborters[job_id] = fn


def drop_on_abort(job_id):
    with _xcrepl_inflight_lock:
        _aborters.pop(job_id, None)


def abort_asked(job_id):
    with _xcrepl_inflight_lock:
        return job_id in _abort_asked


def abort_run(job_id):
    """Ask the run of job_id under way to stop. True when a transfer into its replica was
    cut off, False when there was none (its next step stops by itself), 'failed' when the
    cut-off raised: the transfer may still write into the replica.

    MK Dec 2026 - a cut-off that raised answered True, and the failover started the replica
    after its short wait as though the writer were gone."""
    with _xcrepl_inflight_lock:
        if job_id not in _xcrepl_inflight:
            return False
        _abort_asked.add(job_id)
        fn = _aborters.pop(job_id, None)
    if fn is None:
        return False
    try:
        fn()
    except Exception as e:
        logger.error(f"[XCREPL] Job {job_id}: the transfer under way was not cut off: {e}")
        return 'failed'
    logger.warning(f"[XCREPL] Job {job_id}: run stopped, its guest was failed over")
    return True


def _tracked_run(handler, job):
    """Wrapper that releases the in-flight slot when the handler returns or raises."""
    try:
        handler(job)
    finally:
        _release_job(job['id'])


def _parse_interval_seconds(schedule):
    """
    Parse a cron-like schedule into an interval in seconds.

    LW: We only need the common patterns here since the UI only offers
    a handful of presets. Full cron parsing would be overkill.

    Supported:
      '0 */N * * *'  -> every N hours
      '*/N * * * *'  -> every N minutes, also as plain '*/N'
      '0 H * * *'    -> daily at hour H (treated as 24h interval)
    """
    parts = schedule.strip().split()
    # JB Nov 2026 - the form sends '*/15' and '*/30' as they are, for snapshot replication too
    if len(parts) == 1 and parts[0].startswith('*/'):
        parts = [parts[0], '*', '*', '*', '*']
    if len(parts) != 5:
        return 6 * 3600  # fallback: 6h

    minute, hour = parts[0], parts[1]

    # every N hours: '0 */6 * * *'
    if hour.startswith('*/'):
        try:
            n = int(hour[2:])
            return max(n, 1) * 3600
        except ValueError:
            return 6 * 3600

    # every N minutes: '*/30 * * * *'
    if minute.startswith('*/'):
        try:
            n = int(minute[2:])
            return max(n, 5) * 60  # minimum 5 min to be safe
        except ValueError:
            return 6 * 3600

    # fixed daily: '0 2 * * *' -> 24h
    if hour.isdigit() and minute.isdigit():
        return 24 * 3600

    # anything else -> 6h default
    return 6 * 3600


def _xcrepl_loop():
    """Main loop - checks enabled jobs every 60s."""
    global _xcrepl_running
    _xcrepl_running = True

    # NS: lazy import to avoid circular dependency at module load time
    from pegaprox.api.vms import (_execute_replication, _execute_local_replication, _update_repl_status,
                                  xcrepl_creator_refusal, xcrepl_source_refusal)
    from pegaprox.background.site_recovery import HELD_JOB_SQL, replay_failover_state

    while _xcrepl_running:
        try:
            db = get_db()
            # a standby starts no job; they are the active instance's to run. Nor does the job
            # of a guest a recovery plan failed over: it waits for the failback (MK Oct 2026).
            # The marks of a database from before are replayed first (#625)
            replay_failover_state()
            jobs = db.query('SELECT * FROM cross_cluster_replications r WHERE enabled = 1 '
                            f'AND NOT {HELD_JOB_SQL}') if ha.is_active() else []
            # a job deleted or switched off while it was held or paused leaves no mark behind
            live = {j['id'] for j in jobs}
            _held_logged.intersection_update(live)
            _paused_logged.intersection_update(live)
            _incus_logged.intersection_update(live)

            if jobs:
                now = time.time()
                for job in jobs:
                    job = dict(job)
                    incus = _incus_cluster_of(job)
                    if incus:
                        if job['id'] not in _incus_logged:
                            _incus_logged.add(job['id'])
                            why = f"cluster {incus} is an Incus cluster: replication is not available there"
                            logger.warning(f"[XCREPL] Job {job['id']} (VM {job['vmid']}) skipped: {why}")
                            try:
                                # the job list says it too
                                db.execute('UPDATE cross_cluster_replications SET last_status = ?, last_error = ? '
                                           'WHERE id = ?', ('error', why, job['id']))
                            except Exception as e:
                                logger.debug(f"[XCREPL] Job {job['id']}: status not stored: {e}")
                        continue
                    # the worker lease check: a job of a cluster enrolled in the federation
                    # runs only while this instance holds a live lease on it - source and
                    # target both, the copy writes on either. Not asked while it is off
                    from pegaprox.core import federation as _fed
                    if _fed.enabled() and not (
                            _fed.worker_takes_writes_for(job.get('source_cluster') or '')
                            and _fed.worker_takes_writes_for(job.get('target_cluster') or '')):
                        if job['id'] not in _held_logged:
                            _held_logged.add(job['id'])
                            logger.info(f"[XCREPL] Job {job['id']} (VM {job['vmid']}) held: its "
                                        "cluster(s) are enrolled without a live lease here")
                        continue
                    _held_logged.discard(job['id'])
                    # a NULL in the column raised here and ended the tick for every job after it
                    interval = _parse_interval_seconds(str(job.get('schedule') or '0 */6 * * *'))
                    last_run = job.get('last_run', '')

                    # figure out seconds since last run
                    if last_run:
                        try:
                            last_dt = datetime.fromisoformat(last_run)
                            elapsed = now - last_dt.timestamp()
                        except (ValueError, TypeError):
                            elapsed = interval + 1  # force run if parse fails
                    else:
                        elapsed = interval + 1  # never ran before -> run now

                    paused = _paused_cluster_of(job)
                    if not paused:
                        _paused_logged.discard(job['id'])
                    if elapsed >= interval and paused:
                        # MK Dec 2026 - due while its source or target is paused: no run, said
                        # once. It runs once at the first tick after the resume, none piles up
                        if job['id'] not in _paused_logged:
                            _paused_logged.add(job['id'])
                            logger.info(f"[XCREPL] Job {job['id']} (VM {job['vmid']}) skipped: "
                                        f"cluster {paused} is paused")
                    elif elapsed >= interval:
                        # MK May 2026 (#455) — skip the tick if this job is still
                        # running from a previous fire. Real-world LXC migrations
                        # take 2-5 min, our tick is 60s, without this guard the
                        # second run kills the first via cleanup of the "stale"
                        # target replica.
                        if not _claim_job(job['id']):
                            logger.debug(f"[XCREPL] Job {job['id']} (VM {job['vmid']}) still in-flight, skipping this tick")
                            continue

                        # NS: same-cluster uses local replication (no remote-migrate)
                        is_local = job.get('source_cluster') == job.get('target_cluster')
                        # MK Nov 2026 - a scheduled run makes its token paced, its password
                        # login waits after failed ones; a run started by hand does not
                        handler = (_execute_local_replication if is_local
                                   else functools.partial(_execute_replication, paced=True))
                        logger.info(f"[XCREPL] Scheduling {'local' if is_local else 'cross-cluster'} job {job['id']} (VM {job['vmid']})")
                        # an automatic leader that lost its lease starts no job (#625)
                        if not ha.confirm_step(f"replication job {job['id']}"):
                            _release_job(job['id'])
                            break
                        # MK Jan 2027 - the guest on the VMID is another one than the job was
                        # made for: switched off, whoever made it. And a run goes in the name
                        # of the job's creator, an account or an API token, asked before each
                        # one: a refusal is the job's turn, the next turn asks anew
                        gone, for_good = xcrepl_source_refusal(job)
                        if gone:
                            _release_job(job['id'])
                            logger.warning(f"[XCREPL] Job {job['id']} (VM {job['vmid']}): {gone}")
                            if for_good:
                                try:
                                    db.execute("UPDATE cross_cluster_replications SET enabled = 0 WHERE id = ?",
                                               (job['id'],))
                                except Exception as e:
                                    logger.error(f"[XCREPL] Job {job['id']} not switched off: {e}")
                            _update_repl_status(db, job['id'], 'error', gone)
                            continue
                        why = xcrepl_creator_refusal(job)
                        if why:
                            _release_job(job['id'])
                            logger.warning(f"[XCREPL] Job {job['id']} (VM {job['vmid']}): {why}")
                            _update_repl_status(db, job['id'], 'error', why)
                            continue
                        try:
                            # run in own thread so one slow job doesn't block others; its
                            # many SSH and API steps ask for the lease at their exit
                            threading.Thread(
                                target=ha.as_job(_tracked_run, f"replication job {job['id']}"),
                                args=(handler, job),
                                daemon=True
                            ).start()
                        except Exception as e:
                            logger.error(f"[XCREPL] Failed to start job {job['id']}: {e}")
                            _release_job(job['id'])  # didn't actually start, free the slot

        except Exception as e:
            logger.error(f"[XCREPL] Scheduler loop error: {e}")

        time.sleep(60)


def start_cross_cluster_replication_thread():
    global _xcrepl_thread
    if _xcrepl_thread is None or not _xcrepl_thread.is_alive():
        _xcrepl_thread = threading.Thread(target=_xcrepl_loop, daemon=True)
        _xcrepl_thread.start()
        logging.info("Cross-cluster replication scheduler started")


def stop_cross_cluster_replication_thread():
    global _xcrepl_running
    _xcrepl_running = False
