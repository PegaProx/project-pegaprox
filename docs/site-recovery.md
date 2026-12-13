# Site Recovery: which copy counts after a failover

A recovery plan protects guests of a source cluster with replicas on a target cluster
(cross-cluster replication) and moves them there in four ways:

| Run | What happens to the guest | What is left at the source |
| --- | --- | --- |
| Planned failover | live migration to the target | nothing, Proxmox VE removes it with the migration |
| Emergency failover | the replica on the target is started | the old copy, stopped by the outage or still running behind a partition |
| Test failover | a clone of the replica starts, the guest itself stays | nothing changes |
| Failback | live migration from the target back home | nothing on the target |

A plan can be failed over guest by guest. Each guest of a plan records where it is: at the
source, or failed over (planned or emergency) with the VMID it has on the target.

## Which copy counts

While a guest is failed over, the copy on the target is the one that counts (the
authoritative copy). It stays that way until an admin fails the guest back or discards the
copy at the source. Nothing PegaProx does by itself hands authority back: not the source
cluster coming back, not the auto-failover, not a restart of PegaProx.

The plan shows this above its tabs: which cluster counts since when, how many copies at the
source are fenced, waiting for their site, or could not be fenced, and the ways back.

## The copy left at the source

After an emergency failover the old copy at the source still has its "start at boot", its
PVE HA resource and its network. When the site comes back Proxmox VE would start it again:
the same guest twice, with the same addresses and two diverging data sets.

PegaProx keeps that copy from running (the fence). As soon as the source cluster takes a
write, it does, per copy and in this order:

1. one config write: every network card `link_down=1` and `onboot=0`. On a running QEMU
   guest this cuts its network at once. A container has no `link_down`; it gets `onboot=0`;
2. its PVE HA resource set to `disabled`, so HA neither starts it nor recovers it onto
   another node;
3. the stop: HA stops a guest it manages, a QEMU guest whose network is down gets a shutdown
   that turns into a stop after 30 seconds, anything else a stop. A guest HA did not stop
   after 90 seconds is set `ignored` in HA and stopped directly;
4. the tag `pegaprox-sr-fenced` and a note at the top of its description that says which plan
   failed it over to where. A cluster that refuses tags or a description leaves the copy
   fenced all the same.

Copies that run are handled first: their network goes down before anything is spent on the
stopped ones. What the fence changes is recorded (onboot, the HA resource, every network card
line, the tags) and synced before the first write to Proxmox VE, so a failback or an undo puts
back exactly what was there.

Where the source answers and the guest is stopped when the emergency failover runs (a node
died, the cluster is fine), the copy is fenced before the target starts, which keeps PVE HA
from recovering it minutes later. A guest on a node that is down gets its HA resource
disabled at once (that is the cluster's); the rest follows when the node is back.

The fence runs on the active PegaProx instance, every 10 seconds, every 2 seconds while a
source cluster answers without quorum. It reads each cluster's guest list, HA resources and
quorum once per pass, not once per guest, and keeps at most 32 writes in flight per cluster
and 4 per node. Every minute it looks at the fenced copies again and fences anew whatever
undid it (a start in the PVE UI, HA switched back on, the tag taken off); onboot and the
network cards are not in the guest list, their configs are read in a rotation that comes round
every ten minutes. The way out is a failback or a discard in PegaProx, not the PVE UI.

### The seconds at quorum

Before the source cluster has quorum nothing can be written there, and Proxmox VE starts
nothing either. At quorum it starts its onboot and HA guests at once, at the same moment
PegaProx's next pass comes. A stale copy can therefore run for a few seconds; the first
write PegaProx sends cuts its network, then it is stopped. It cannot stay in service.

### Both copies took writes

A copy found running with an uptime that reaches back before the failover never went down:
the site was cut off, not gone, and both copies took writes. PegaProx keeps the target
authoritative, stops the copy at the source like any other, marks the guest as diverged and
raises it in the log, the audit and the `site_recovery` alert rule. A failback or a discard
of such a guest asks for a separate yes: the writes of the copy that is not kept are lost.
They can be salvaged by hand from the stopped copy before that.

## What PegaProx refuses meanwhile

- **Starts** of a held copy, from every path of PegaProx: the start and resume buttons and
  route (409 `SR_NOT_AUTHORITATIVE`), a node's start all (the copy is left out and listed),
  a scheduled start, PegaProx's own VM HA, a restore over its VMID. A copy that was detached
  by a discard (`SR_DETACHED_CONFIRM`) and a replica (`SR_REPLICA_CONFIRM`) start only when
  the caller confirms.
- **Moves** of the authoritative copy and of the held copy to another cluster
  (cross-cluster migration, the cross-cluster balancer).
- **Replication** of a failed-over guest in either direction, a manual run of its job, and
  the delete of its job together with its replica (`SR_FAILED_OVER`): that replica is the
  guest. A replica that runs is never stopped, removed or written by a replication run.
  Replicas are made with `onboot=0`; the source's onboot is kept on the job and given to
  the copy a failover makes authoritative. That copy loses its replica tags
  (`pegaprox-replica`, `xcrepl-job-<id>`) and gets `pegaprox-sr-active`.
- **A test failover** of a failed-over guest: its copy on the target is the running guest,
  a test clone would be its twin.
- **Deleting the plan** or taking a failed-over guest out of it: fail back or discard first.
  Forced (`force=1` with the plan's name as `confirm`), the fenced copies are detached and a
  copy still waiting for its fence is said in the audit: nothing protects it any more.

## The ways back

**Failback.** The guest moves home by live migration (or offline: shut down, moved, started
at home after the switch). PegaProx deletes the stale copy at home itself, so it has to have
seen that copy fenced (409 `SR_SOURCE_NOT_FENCED` otherwise) and the plan's name has to be
typed. Authority goes back only after the migration ended OK; then the guest's PVE HA
resource is added at home as it was. A failed migration leaves the guest on the target, where
it still counts.

**Discard.** The guests stay on the target for good. The copy at the source is deleted, or
kept stopped and detached (tag `pegaprox-sr-detached`, out of PVE HA, `onboot=0` and its
network cards down). The guest leaves the plan and its replication job is switched off. A
guest that was in PVE HA at the source is not put into HA on the target by itself: group
and rule names differ between clusters, the result says so.

**Undo.** A failover whose copy on the target never ran (a run interrupted before the
start, a click by mistake) can be undone: the copy at the source counts again and its fence
is taken back. A copy that ran is refused: that is a failback or a discard.

## Restarts and a new active instance

Every step of a failover, a failback and a discard writes what it is doing and the PVE task
it waits on before it waits. After a restart, or on a standby that takes over, the fence
pass reads the end of those tasks from Proxmox VE and finishes the step or undoes it: a start
that never happened takes the mark back, a failback migration that ended while PegaProx was
down hands authority back. A guest that came home that way is never taken for the stale copy.
A standby fences nothing.

## The update to this version

- Guests failed over in an emergency by an earlier version wait for a review: nothing is
  fenced until an admin says which copy counts (the plan shows a block for it). Planned marks
  need no review, their copy left with the migration.
- A plan whose last run completed now stays armed for auto-failover (before, the first run
  left it off without a word); one whose last run failed waits until an admin re-arms it.
  Plans that had auto-failover on and whose last run had completed get the switch turned off
  with the update, so nothing automatic changes by it: switch it on again in the plan's
  settings.

## Permissions

The fence writes on the source cluster: network cards and options (`VM.Config.Network`,
`VM.Config.Options`), the stop (`VM.PowerMgmt`), the HA resource (`Sys.Console`, the
`haConfig` feature of the role recipe in `proxmox-permissions.md`). A failback and a discard
with delete also need `VM.Allocate`. In PegaProx the actions need `site_recovery.failover`
(re-arm: `site_recovery.manage`); a caller confined to some guests also needs `vm.delete` on
each copy a failback or a discard deletes, and `vm.config` on each it detaches.

## Alerts

The alert rule `Site Recovery: source copies` (metric `site_recovery`, on a cluster) fires for
a copy a failover left on that cluster that is not fenced: the fence failed, it waits longer
than the threshold (minutes) while the cluster answers, both copies took writes, or a mark of
an earlier version waits for its review.

## API

| Route | Permission | Body |
| --- | --- | --- |
| `POST /api/site-recovery/plans/<id>/failback` | `site_recovery.failover` | `vmids?`, `confirm` (the plan's name, when a stale copy is deleted), `accept_diverged?`, `offline?` |
| `POST /api/site-recovery/plans/<id>/discard` | `site_recovery.failover` | `vmids`, `mode` (`delete` or `keep`), `confirm`, `accept_diverged?` |
| `POST /api/site-recovery/plans/<id>/authority` | `site_recovery.failover` | `vmids`, `side` (`target` or `source`), `confirm` |
| `POST /api/site-recovery/plans/<id>/fence` | `site_recovery.failover` | `vmids?` |
| `POST /api/site-recovery/plans/<id>/rearm` | `site_recovery.manage` | none |
| `GET /api/site-recovery/roles/<cluster>` | a guest the caller may view | none |

The plan routes answer each guest with `fence_state` (`owed`, `fenced`, `failed`, `gone`,
`review`, `release`), `fence_note`, `source_diverged` and `sr_phase`, and each plan with
`authority` (`since`, `fence_counts`, `source_reachable`).
