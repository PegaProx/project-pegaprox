# SMART history of the disks

Stage 1 of #1132. PegaProx stores the SMART values of every physical disk of every Proxmox VE
cluster as a history, and a read API hands the samples out. The alerts on the values and the
chart in the node page follow in the later stages of the ticket.

## What is collected

Every pass reads, on the active instance, each connected Proxmox VE cluster that is not
paused: the disk list of every online node (`GET /nodes/<node>/disks/list`), then the SMART
values of every whole disk on it (`GET /nodes/<node>/disks/smart`), one disk after the other.
Partitions and optical drives are left out, and so are ESXi hosts and XCP-ng pools.

One read gives one sample of the disk:

| Field | What it is |
|---|---|
| `health` | The text Proxmox VE takes from smartctl: `PASSED`, `FAILED`, `OK`, `SMART Disabled` |
| `wearout` | The percent of life left, 0 to 100; a number outside that is `null` |
| `reallocated` | The reallocated sectors (ATA attribute 5) |
| `pending` | The current pending sectors (ATA attribute 197) |
| `media_errors` | The media and data integrity errors (NVMe) |
| `temperature` | The temperature in degrees Celsius |
| `hours` | The power-on hours |

A value a disk does not report is `null`, never `0`. Of an ATA disk the hours and the
temperature are read only where the disk calls the attributes `Power_On_Hours` and
`Temperature_Celsius`: under another name the raw value counts something else. Of an NVMe or
a SAS disk Proxmox VE hands out the text of smartctl, and the values are read from its lines.
The percent of life left of an NVMe disk is 100 minus the percentage used.

A disk whose SMART read fails, or whose answer says nothing, gets no sample in that pass.
Two disks of a node that would go by one name (one serial, or a device path that now names
another disk) are both left out: one history must not hold two disks.

A disk goes by a name that survives a restart: its by-id link, else `serial:` and its serial,
else its device path. The name is at most 255 characters.

## The cost

- One request per disk per pass, and one per node for the list: 200 nodes with 8 disks each
  are 1,600 SMART requests in every pass.
- 8 nodes are read at once, one disk at a time on each. A node is read for at most 45
  seconds or 48 disks per pass. What is left of its disks is read by the next passes: each
  one goes on where the last one stopped, so every disk gets its turn.
- A node whose list or answers are slow delays no other node: its read ends 75 seconds after
  it began at the latest, also while an answer is still coming in. What it read until then
  is kept.
- A cluster lends at most 64 online nodes and 512 disks to a pass: a node of a cluster of
  many nodes reads its share of the disks and the rest next pass. A list is read up to 1 MiB,
  a SMART answer up to 256 KiB; past that the answer counts as none.
- Before every disk the pass looks that it may read on: the instance is still the active
  one, the switch is still on and the cluster is the one the pass began with. Switched off
  while a pass is under way, it reads no disk more. The pass waits for every node read; one
  still under way when the time of the pass is over is given up and reads no disk more. What
  the nodes read is stored once they all answered; what was read while the instance stood by,
  or for a cluster that was removed on the way, is not stored and is said so in the log.
- The two reads of the collector change nothing of what PegaProx knows of a cluster: they are
  no samples of the API latency of the cluster, and they do not mark it connected or
  disconnected. The node list a pass starts from is the one the manager cached, which it asks
  the cluster for again when that is older than 30 seconds, as for any other view. A cluster
  that loses its session is not logged in again by the collector.
- Every pass writes one line to the log: the clusters, nodes and disks read, the samples
  stored, how long it took, and what was left out (nodes beyond the limit, nodes whose list
  was not read, nodes with disks left for the next pass, nodes given up before their read
  ended, disks that go by one name).
- A SMART read can wake a disk from standby. That is why the collector is off until an
  admin switches it on.

## The switch and the interval

Two server settings (`GET` and `POST /api/settings/server`), shared with a standby like the
other deployment settings:

| Setting | Default | Meaning |
|---|---|---|
| `smart_history_enabled` | `false` | The collector is off until an admin switches it on |
| `smart_history_interval` | `15` | Minutes between the end of one pass and the start of the next, 5 to 120; a value outside is taken as the limit |

Switching the collector on starts reads on every cluster of the installation, and a shorter
interval multiplies them, so both are for administrators whom no tenant or cluster list
limits, as the OCFS2 switches are. A save that only switches it off, that carries the
switch as it stands, or that leaves the interval as it is or makes it longer, goes through
for anyone who may save the server settings. Every turn of the switch is written to the
audit log (`settings.smart_history`) once the save has landed, also the one by a config
restore. A restore switches the collector on or shortens the interval only for an
administrator whom nothing limits, and its dry run says whether it would turn the switch
(`smart_history`: `on` or `off`). An interval that is no number is refused with `400` in a
save and becomes the default in a restore: stored as `15` it would have read a stored `60`
as four times the SMART reads.

A change applies without a restart. The settings page of the web interface does not have
the two until the user interface of a later stage of #1132 is there.

## Resolution and retention

A disk keeps every sample of its last 24 hours (one every 15 minutes at the default), after
that its first sample of every hour, for 30 days. At 200 nodes with 8 disks each the table
holds about 1.3 million rows.

Before every pass the old samples are thinned and deleted, one slice of rows per statement
(15 minutes for the thinning, an hour for the retention), and between two statements the
other requests run: also after a pause, when days of samples wait, nobody stands still for
a second of SQLite.

The history is kept per instance, like the metrics history: a PegaProx standby collects
nothing and does not get the table, so an instance that takes over starts a history of its
own.

## The API

`GET /api/clusters/<cluster_id>/nodes/<node>/disks/smart-history` answers the samples of one
disk, oldest first. It needs `node.view` and is refused to a caller confined to pools or to
single guests, like the disk reads. Either `key` (the name of the disk in the history) or
`disk` (a device path such as `sda`) is required. `hours` (default 24, 1 to 720) and `limit`
(default 2000, at most 5000) are optional, and a value out of range is clamped. `limit`
keeps the newest samples: asked for a month with a small limit, the answer is the latest
days and not the first ones. An unknown disk is an empty list.

```
{
  "cluster_id": "c1", "node": "pve1", "disk": "serial:wd-wcc4e1234567",
  "devpath": "/dev/sda", "hours": 24, "count": 96,
  "samples": [
    {"ts": 1800000000, "health": "PASSED", "wearout": 97, "reallocated": 0,
     "pending": 0, "media_errors": null, "temperature": 31, "hours": 4380}
  ]
}
```

There is no history until the switch is on. The answer says nothing about the switch and
the interval: whether the collector is on (`smart_history_enabled`) and how often it passes
is in `GET /api/settings/server`, for an administrator.
