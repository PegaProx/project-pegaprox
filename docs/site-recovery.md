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

A source cluster PegaProx has as not connected is logged in to by the fence itself: every 10
seconds while copies are owed there, once a minute while its copies are only looked at. It
does not wait for anything else to do it: the manager's own reconnect comes once per check
interval (5 minutes by default), the one of the UI only while a browser has it open.

### The seconds at quorum

Before the source cluster has quorum nothing can be written there, and Proxmox VE starts
nothing either. At quorum it starts its onboot and HA guests at once, at the same moment
PegaProx's next pass comes. A stale copy can therefore run for a few seconds; the first
write PegaProx sends cuts its network, then it is stopped. That holds while Proxmox VE takes
the writes: one it refuses (a lock on the guest, a permission the cluster account lacks)
leaves the copy running with its network up, and it is not stopped either. The guest's
fence then shows as failed with the answer of Proxmox VE, the `site_recovery` alert rule
fires for it, and every pass tries again. Until its fence reads fenced, take the copy for
one that can still serve clients: fix what Proxmox VE refused, or stop it there by hand.

### Both copies took writes

A copy found running with its network up served clients beside the copy on the target, and
both took writes: one whose uptime reaches back before the failover (the site was cut off, not
gone), and one started after it (its site back at quorum, a rollback, a start in the PVE UI).
How long its clients wrote to it PegaProx cannot tell from outside, so a few seconds count as
much as an hour. A copy started again with the fence's `link_down` still on its network cards
ran without network and does not count. PegaProx keeps the target authoritative, stops the copy
at the source like any other, marks the guest as diverged and raises it in the log, the audit
(one line per plan, naming the guests) and the `site_recovery` alert rule. A failback or a
discard of such a guest asks for a separate yes, given for each such guest: the writes of the
copy that is not kept are lost. A guest that diverges after the yes was given is refused until
it gets one of its own. They can be salvaged by hand from the stopped copy before that, for example from a clone
of it.

## What PegaProx refuses meanwhile

- **Starts** of a held copy, from every path of PegaProx: the start and resume buttons and
  route (409 `SR_NOT_AUTHORITATIVE`), a node's start all (the copy is left out and listed),
  a scheduled start, PegaProx's own VM HA, a restore over its VMID. A copy that was detached
  by a discard (`SR_DETACHED_CONFIRM`, asked from the moment the discard is through) and a
  replica (`SR_REPLICA_CONFIRM`) start only when the caller confirms. When the plans cannot
  be read (a database busy under load), whether a guest is held cannot be told: nothing is
  started then (`SR_UNREADABLE`), the caller tries again.
- **What takes the fence off a held copy**: a snapshot rollback (it brings back the
  snapshot's onboot and network cards, and a snapshot with RAM resumes the guest), a config
  change that sets onboot, a network card without `link_down=1` or reverts either, a network
  card added or changed without `link_down`, and connecting a card with the link toggle.
  Anything else about the copy may be edited, and it may be cloned: a clone gets its own MAC
  addresses and is the way to salvage the data of the stopped copy.
- **Moves** of the authoritative copy and of the held copy to another cluster
  (cross-cluster migration, the per-node remote migration, which is also where a migration
  from another site lands, and the cross-cluster balancer), also as a copy that keeps the
  original.
- **Replication** of a failed-over guest in either direction, a manual run of its job, and
  the delete of its job together with its replica (`SR_FAILED_OVER`): that replica is the
  guest. A replica that runs is never stopped, removed or written by a replication run.
  A run under way when its guest fails over is stopped: an incremental transfer into the
  replica is cut off before the replica starts, and every later step of the run that writes
  to the replica (the removal of the old one, the delta, the new one's identity and tags)
  asks again whether the guest was failed over meanwhile. Replicas are made with `onboot=0`;
  the source's onboot is kept on the job and given to the copy a failover makes
  authoritative. That copy loses its replica tags (`pegaprox-replica`, `xcrepl-job-<id>`) and
  gets `pegaprox-sr-active`.
- **A test failover** of a failed-over guest: its copy on the target is the running guest,
  a test clone would be its twin.
- **A plan of the target cluster** whose guest is the copy another plan failed over there:
  it is not failed over, moved or cloned for a test by that plan. It leaves the cluster only by
  the failback of the plan that put it there.
- **Deleting the plan** or taking a failed-over guest out of it: fail back or discard first.
  Forced (`force=1` with the plan's name as `confirm`), the fenced copies are detached and a
  copy still waiting for its fence is said in the audit: nothing protects it any more.

## The ways back

**Failback.** The guest moves home by live migration (or offline: shut down, moved, started
at home after the switch). PegaProx deletes the stale copy at home itself, so it has to have
seen that copy fenced (409 `SR_SOURCE_NOT_FENCED` otherwise) and the plan's name has to be
typed. Per guest, in this order:

1. the copy on the target is read: it has to be there, on a node that is up, without a lock.
   Otherwise nothing is changed, the copy at home included;
2. offline: the copy on the target is shut down;
3. the stale copy at home is deleted, which frees the guest's VMID there;
4. right away the migration, after one more look that the VMID is still free at home (PVE
   hands the lowest free VMID to the next clone or create; a replication run of PegaProx never
   takes one a failback frees);
5. authority goes back only after the migration ended OK; then the guest's PVE HA resource is
   added at home as it was.

Whatever stops the way back after step 2 starts the copy on the target again: the guest runs
where it counts. Should Proxmox VE refuse that start, the copy on the target still counts but
stays shut down, and the guest's result says so: start it on the target by hand. A failed
migration leaves the guest on the target, where it still counts. A
migration whose end PegaProx could not read keeps its step open, and the fence pass settles it
from the task as Proxmox VE has it, after a restart too.

**Discard.** The guests stay on the target for good. The copy at the source is deleted, or
kept stopped and detached (tag `pegaprox-sr-detached`, out of PVE HA, `onboot=0` and its
network cards down). The guest leaves the plan and its replication job is switched off. A
guest that was in PVE HA at the source is not put into HA on the target by itself: group
and rule names differ between clusters, the result says so.

**Undo.** A failover whose copy on the target never ran (a run interrupted before the
start, a click by mistake) can be undone: the copy at the source counts again and its fence
is taken back. A copy that ran is refused: that is a failback or a discard. A copy PegaProx
saw start is never undone, whatever its node's task list says later. For the others the task
list is read from ten minutes before the failover: the node's clock is not PegaProx's, and one
a few seconds behind filed a start after the failover as one from before it.

A guest that still waits for its review (a mark of an earlier version, see
[The update to this version](#the-update-to-this-version)) is the exception: saying that its
source copy counts needs only the copy on the target stopped, and its task list is not read.
That copy may have run and taken writes after the failover all the same, and a stopped copy is
no proof that it did not. Check it for newer data before the source counts again: the next
replication copies the source over it, and what only the copy on the target held is gone.

## When a step answers an error

- **The start of an emergency failover.** An error is no proof that nothing started: a
  timeout or a lost connection after Proxmox VE forked the start answers the same. PegaProx
  asks Proxmox VE: a copy that runs counts and the run goes on; one that ran and stopped, or
  whose start cannot be read, keeps the mark (the copy at the source stays held, its
  replication too), and the guest's result says so; only a copy Proxmox VE says never started
  is taken back. Once it is clear that it never started, undo the failover.
- **A planned failover's migration.** A migration whose end PegaProx could not read (the
  source lost while it ran, the reason one evacuates) keeps its mark until Proxmox VE says how
  the task ended. Until then the guest counts as moved: its replication stays held, and an
  emergency failover passes it over instead of starting its replica beside it.

## Auto-failover

The heartbeat counts a source cluster as away only when none of its hosts answers on the API
port. PegaProx's connected flag alone does not count: three failed calls of anybody set it,
and a short blip with no browser open used to read as an outage. A source that answers is
logged in to again. The check that this instance is not the one cut off asks the other
clusters the same way, whatever their flags say. A replication run the outage itself failed
(it ended after the source went away, and the run before it was as recent as its schedule
promises) does not hold the failover; one that failed before, or a replica older than its
schedule allows, does. A source cluster reached through a reverse proxy
([clusters.md](clusters.md#a-cluster-behind-a-reverse-proxy)) holds the auto-failover: the
proxy is its only door, and a proxy that is away is no sign that the site is down. That is
looked at again right before the plan is claimed, and when the run begins: a source switched
behind the proxy after the claim ends the automatic run before it asks the source or starts
a guest (the plan is then failed, re-arm it). An emergency failover by hand stays.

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

## External replication

A plan can leave the copying to a replication provider a plugin registers, a storage array's
own replication for instance. Such a plan has `replication_provider` `external` and names the
provider in `provider_id`; a plan without them stays `native` and never asks a provider. The
provider prepares and promotes the storage, names the guest it brings up on the target, and
reverses the storage on failback. There is no replica on the target before the failover.

| Run | What happens to the guest | What is left at the source |
| --- | --- | --- |
| Planned failover | stopped at the source, the provider prepares, promotes and brings it up on the target | the stopped copy, fenced like after an emergency failover |
| Emergency failover | the provider promotes without prepare and brings it up on the target | the old copy, fenced as soon as its cluster takes a write |
| Failback | the copy on the target is stopped, the provider reverses the storage, the copy at home gets its fence undone and starts | the provider's copy, stopped, `onboot` off, tagged `pegaprox-sr-detached` |

A failback waits until the copy at home was seen fenced, as on a native plan. An answer of the
provider that refuses a step before the storage moved takes the guest back, and the source
copy runs again if the run stopped it. Once promote was asked the guest stays failed over
whatever follows, and the failback is the way back; an undo of the failover is refused for
such a guest. Every call to the provider is cut off (20 s for its status and readiness, 15
minutes for a step), and a provider unloaded during a run is not asked for the next step.

A provider that refuses promote or reprotect with an answer says it changed nothing: the guest
goes back as it was. One that may have moved storage before it gave up raises, and the guest
stays failed over. A readiness answer that is neither a list of issues nor one issue (none at
all too) counts as not ready.

The failback brings the guest home under its own VMID; a provider that names another leaves
it failed over. The copy on the DR site is stopped, `onboot` off and tagged before the fence
at home is undone; when that cannot be written the guest stays failed over and the failback
can be run again. A restart of PegaProx right after it shut a guest down for a planned
failover or a failback, before the step went on, starts that guest again. A discard that
deletes the copy at the source waits until the provider's copy on the DR site has started.

`provider_ref` of a plan guest is the provider's own reference (its volume, its cached
config). Only an admin sets it, and readers of the plan see it: a key named like a credential
(in any spelling, `api-key` or `privateKey`) or a value that carries one (a url with
`user:pw@`, `Password=` of a connection string, a bearer header) is refused. It is not changed
while its guest is failed over or a run of the plan is on, and the replication of a plan is
not switched while one of its guests is failed over; the auto-failover does not start on a
readiness answer the plan was edited during.

A test failover keeps each handle the provider returns on its event at once, so a restart
does not lose it, and a copy is handed back only once its test guest is gone. A test guest
the provider does not name `SR-TEST-<guest>` is not started, and one renamed since is left
with its copy. A plan whose test copies are not cleaned up is deleted only with `force=1`.

## Permissions

The fence writes on the source cluster: network cards and options (`VM.Config.Network`,
`VM.Config.Options`), the stop (`VM.PowerMgmt`), the HA resource (`Sys.Console`, the
`haConfig` feature of the role recipe in `proxmox-permissions.md`). A failback and a discard
with delete also need `VM.Allocate`. In PegaProx the actions need `site_recovery.failover`
(re-arm: `site_recovery.manage`); every caller also needs `vm.delete` on each copy a failback
or a discard deletes, and `vm.config` on each it detaches, confined to some guests or not. On
the guests themselves, also for every caller:

- **Fence now**, and confirming the copy on the target of a guest that waits for review, need
  `vm.stop` and `vm.config` on each copy at the source: the fence stops it and changes its
  config.
- **Undoing a failover** (the source copy counts again) needs `vm.config` on the copy at the
  source and on the copy on the target, which becomes a replica again.
- **A forced removal** of a plan or of a guest from it needs `vm.config` on each fenced copy at
  the source it detaches.
- **The failback of an external plan** deletes nothing: it needs `vm.config` on each copy at
  the source whose fence it undoes, and `vm.stop` and `vm.config` on each copy on the DR site it
  stops and detaches.

The deletes and the end of a failback are audited under the user who started it.

## Alerts

The alert rule `Site Recovery: source copies` (metric `site_recovery`, on a cluster) fires for
a copy a failover left on that cluster that is not fenced: the fence failed, it waits longer
than the threshold (minutes) while the cluster answers, both copies took writes, or a mark of
an earlier version waits for its review.

## API

| Route | Permission | Body |
| --- | --- | --- |
| `POST /api/site-recovery/plans/<id>/failback` | `site_recovery.failover` | `vmids?`, `confirm` (the plan's name, when a stale copy is deleted), `accept_diverged_vmids?` (each guest whose copies both took writes), `offline?` |
| `POST /api/site-recovery/plans/<id>/discard` | `site_recovery.failover` | `vmids`, `mode` (`delete` or `keep`), `confirm`, `accept_diverged_vmids?` (each guest whose copies both took writes) |
| `POST /api/site-recovery/plans/<id>/authority` | `site_recovery.failover` | `vmids`, `side` (`target` or `source`), `confirm` |
| `POST /api/site-recovery/plans/<id>/fence` | `site_recovery.failover` | `vmids?` |
| `POST /api/site-recovery/plans/<id>/rearm` | `site_recovery.manage` | none |
| `GET /api/site-recovery/roles/<cluster>` | a guest the caller may view | none |

The plan routes answer each guest with `fence_state` (`owed`, `fenced`, `failed`, `gone`,
`review`, `release`), `fence_note`, `source_diverged` and `sr_phase`, and each plan with
`authority` (`since`, `fence_counts`, `source_reachable`).
