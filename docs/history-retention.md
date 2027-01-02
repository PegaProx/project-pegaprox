# History and how long it is kept

PegaProx keeps four kinds of history in its database: the metrics snapshots behind Reports,
Insights, Costs, Power and the node and guest charts, the drift events of Config Drift
Detection, the ESXi migrations with their logs, and the SMART values of the disks. All are
kept per instance (a PegaProx HA standby keeps its own and never syncs them). The settings
below are environment variables of the PegaProx service: in the systemd unit
(`Environment=` lines, then `systemctl daemon-reload` and a restart) or in the
`environment:` section of the Docker container.

## Metrics history

Every five minutes PegaProx stores a snapshot of each connected cluster: the nodes, the
guests, the storage and the totals.

| Variable | Default | Meaning |
|---|---|---|
| `PEGAPROX_METRICS_RETENTION_DAYS` | `30` | Days of snapshots kept, 7 to 365. Older ones are deleted with every new snapshot. |
| `PEGAPROX_HEAVY_READ_TTL` | `60` | Seconds a large history read (the report windows) is kept in memory for the next request (a value that is no number, such as `60s`, means 60). |
| `PEGAPROX_HEAVY_READ_MAX_KEYS` | `64` | How many of those reads are kept at most, at least 1 (a value that is no whole number means 64). Past it, the ones that expire first make room; expired ones are dropped on every read and after every snapshot. |
| `PEGAPROX_METRICS_GAP_FILL` | `1` | `0` (or `off`, `false`, `no`) turns off filling missed snapshots from the RRD of Proxmox VE (below). |

### Missed snapshots, filled from Proxmox VE

When PegaProx could not poll for a while (it was stopped or restarting, a cluster was not
reachable, a node was offline), the history has no snapshot of it there. Proxmox VE keeps
its own RRD of every node and guest, one point a minute for the last hour. So when a cluster
is in a snapshot again, or a node of it, PegaProx fills what is missing of the last 35
minutes from that RRD, once, in the background. Anything older stays a gap.

- A stretch without any snapshot gets one every 5 minutes. A snapshot the cluster is missing
  from gets the cluster; a snapshot of the cluster without a node gets the node.
- Each value is the average of the RRD points within 2.5 minutes of the snapshot's time.
  Where the RRD has no point there (the node was really down), nothing is filled.
- A snapshot PegaProx took is never changed, only completed. A cluster or node that was in
  no snapshot of the day before is new to PegaProx and gets nothing filled.
- Proxmox VE clusters only; an XCP-ng pool keeps its gaps.

What a filled snapshot carries:

| Part | Filled from the RRD | Left out |
|---|---|---|
| Node | CPU and memory in percent, cores, memory size | temperature, hardware health |
| Cluster totals | CPU and memory, over the filled nodes | the guest counts where the guests are not filled, or only some of them have a point at that time |
| Guests | type, running, CPU and memory in percent, cores, memory size | the node it ran on (the RRD of a guest does not say) |
| Storage | | all of it |

The guests are filled only for a cluster of at most 2,000 guests, and only where the RRD of
every one of them answered. Otherwise the filled snapshots of that cluster have no guests,
like a snapshot whose guest list could not be read: no guest counts, and in Power the energy
of the nodes is not split among guests for that time. Since a filled guest has no node,
Power places it where it runs today, as for snapshots stored before PegaProx recorded the
node of a guest.

The reads stay bounded: one RRD read per node (8 at a time), and for the guests one per
guest (4 at a time, at most once every 30 minutes per cluster), one cluster after the other.

Filled snapshots are marked. In Corporate Redesigned the node and guest charts say how many
points of a zoomed range were filled, and so does the summary in Reports. In the API,
`metrics-history` of a node or guest lists their times in `filled`, the cluster's
`reports/summary` counts them in `filled` (both only where there are any), and
`insights/history` marks them with `filled: true`.

### Stored per cluster, in parts

A snapshot used to be one JSON document of the whole fleet, about 0.3 MB at 3,000 guests and
1.1 MB at 10,000, and every page that read the history read all of it. It is now stored per
cluster and in parts (nodes, guests, storage, totals), the guests in a compact column format
that repeats what does not change between snapshots only once. At 3,000 guests the history
takes about a tenth of the space it took, and Reports, Costs, Power, right-sizing and the
charts read only the part they show.

What a snapshot holds is what the cluster answered, and that is limited. A node name, a
guest id, the node a guest runs on or a storage name of more than 255 characters is not
recorded, nor more than 1,024 storages of one cluster. A node figure (CPU, cores, memory)
that is no plain number is counted as 0. A cluster whose share of one snapshot would be
over 2 MB is left out of that snapshot, as if it had not been connected, and the log says
so (`[metrics] <cluster>: its snapshot is not kept ...`); one whose figures cannot be
written at all is left out the same way (`... left out of the snapshot, it does not
encode`). For comparison, 10,000 guests take about 0.25 MB.

Snapshots written by an older version are converted in the background, starting a minute
after PegaProx starts, newest first, one snapshot at a time and at most about a third of one
CPU core. Until a snapshot is converted it is read as before, so every page shows the full
history from the first start. When the conversion has finished, the log says so in one line
(`[metrics] stored snapshots converted to parts: ...`).

**Going back to an older version.** An older version cannot read the converted snapshots and
shows only the history it writes itself from then on. Nothing is lost: after the next update
the converted history is there again, and the snapshots the older version wrote meanwhile are
converted as well.

### The database file keeps its size

The conversion frees the space the old JSON documents took inside the database, and new
snapshots reuse it, so the file stops growing. It does not shrink, though: PegaProx never
compacts the database on its own, because that rewrites the whole file and needs as much free
disk again while it runs.

To give the space back to the file system, compact it by hand once the conversion has
finished, with PegaProx stopped and a copy of the `config` directory taken. Run this as the
user the service runs as, in the directory it runs in (`WorkingDirectory=` of the unit, for
an installation by `deploy.sh` `/opt/PegaProx`), with the Python PegaProx runs on:

```bash
sudo systemctl stop pegaprox
cd /opt/PegaProx
sudo -u pegaprox venv/bin/python -c "from pegaprox import constants; from pegaprox.core import dbcrypto; c = dbcrypto.connect(constants.DATABASE_FILE); c.execute('VACUUM'); c.close()"
sudo systemctl start pegaprox
```

This opens the database the way PegaProx does (encrypted or not, with its key); where the
service sets `PEGAPROX_CONFIG_DIR`, set it for the command as well.

## Drift events

Every drift scan records what deviates from the baseline. The events nobody acts on any more
are pruned once a day: only `resolved` and `superseded` ones. An open or acknowledged event,
an incident an admin confirmed, and a deviation planned under an approved change are kept
whatever their age.

| Variable | Default | Meaning |
|---|---|---|
| `PEGAPROX_DRIFT_EVENT_RETENTION_DAYS` | `365` | Days a resolved or superseded event is kept, 90 to 3650. `0` keeps them all and turns the pruning off, the cap below included. |
| `PEGAPROX_DRIFT_EVENT_CAP` | `200000` | Resolved and superseded events kept per cluster, whatever their age. Past it the oldest go first, superseded ones before resolved ones. `0` means no cap. |

The pruning runs when PegaProx starts and then once a day, in small chunks, and writes one line
to the log when it removed something. As with the metrics, the freed space is reused and the
file does not shrink on its own. The first start after the update adds an index for it to the
drift events before PegaProx serves: about a second for a few hundred thousand events, once.

## ESXi migrations

Every ESXi migration keeps its whole log. A click on the migration in the Migrations tab of the
ESXi host (or in All migrations) opens it on the right with its log, while the migration runs
and after it ended (in the Modern layout: the Tasks & Events tab of the ESXi host), and
**Download log** saves it as a text file. A
migration and its log are written to the database when it starts, every few seconds while it
runs and when it ends, so ended migrations and their logs are still there after a restart of
PegaProx. A migration that was running when PegaProx stopped shows as `interrupted`, with a
last line in its log that says so: check the source guest on ESXi and what was created on
Proxmox before you start it again.

| What | Kept |
|---|---|
| Lines per migration | 20,000. A longer log keeps its first 2,000 and its newest lines, with one line in between that says how many were left out. A single line is cut after 2,000 characters. |
| Migrations | The newest 500 of the last 90 days. Older ones are removed whenever a migration ends. |

These limits are fixed. A configuration backup does not include the migrations, and a standby
of an HA group reads them from the active. The log never holds the ESXi password: PegaProx
masks it, URL-encoded and in a Basic authorization header as well, before a line is stored or
shown.

Each line also goes to the PegaProx log at level INFO, marked `[V2P:<id>]`. At the default
level (WARNING) these lines do not reach the journal; with `PEGAPROX_LOG_LEVEL=INFO` in the
environment of the service they do, and `journalctl -u pegaprox | grep 'V2P:<id>'` finds them.

## SMART history

While an administrator has switched the collector on, the active instance stores the SMART
values of every disk of the Proxmox VE clusters, one sample per disk every 15 minutes by
default ([SMART history of the disks](smart-history.md)). A disk keeps every sample of its
last 24 hours and after that the first of every hour, for 30 days by default.

| Variable | Default | Meaning |
|---|---|---|
| `PEGAPROX_SMART_HISTORY_RETENTION_DAYS` | `30` | Days a sample is kept, 7 to 365. A value that is no whole number means 30. |

The old samples are pruned before every pass, and once an hour while the collector is
switched off or the instance stands by, so they go after the retention also when nothing is
collected. At 200 nodes with 8 disks each the default 30 days are about 1.3 million rows,
some 375 MB. A standby collects nothing and reads the history from the active.

## The database and a power cut

The database runs in WAL mode with `synchronous=NORMAL`: a commit is written to the
write-ahead log without waiting for the disk, and the log is synced at each checkpoint. That
saves an fsync on every commit, several milliseconds each that held up the rest of PegaProx.
A crashed or killed PegaProx loses no commit, and a power cut leaves the database consistent,
but it can take the commits made since the log was last synced: metrics, alert and task
state, a sign-out made just before. What something else relies on is synced right away,
together with everything committed before it: every audit log entry and checkpoint, a key
rotation, the failover marks of a recovery plan, and in an HA group the configuration version
an instance records, the steps of a node recovery and the last-run stamps a change of the
group's time zone moves.
