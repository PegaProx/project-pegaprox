# SMART history of the disks

Stage 1 of #1132. PegaProx stores the SMART values of every physical disk of every Proxmox VE
cluster as a history, and a read API hands the samples out. The alerts on the values and the
chart in the node page follow in the later stages of the ticket.

## What is collected

Every pass reads, on the active instance, each connected Proxmox VE cluster that is not
paused: the list of its nodes (`GET /nodes`), the disk list of every online node
(`GET /nodes/<node>/disks/list?skipsmart=1`), then the SMART values of every whole disk on
it (`GET /nodes/<node>/disks/smart`), one disk after the other. The list is read without
SMART: otherwise Proxmox VE runs smartctl on every
disk of the node before it answers, and one disk whose smartctl hangs would hold the list
past the timeout and cost the whole node its samples. Partitions, optical drives and NVMe
namespaces over a fabric (`nvme-fc`, `nvme-tcp`, `nvme-rdma`, which Proxmox VE asks no SMART
of either) are left out, and so are ESXi hosts and XCP-ng pools.

One read gives one sample of the disk:

| Field | What it is |
|---|---|
| `health` | The text Proxmox VE takes from smartctl: `PASSED`, `FAILED`, `OK`, `SMART Disabled`, or `UNKNOWN` where smartctl gave none |
| `wearout` | The percent of life left, 0 to 100, of an SSD or NVMe disk; a number above 100 is `null`, a worn disk past its rating `0` |
| `reallocated` | The reallocated sectors (ATA attribute 5) |
| `pending` | The current pending sectors (ATA attribute 197) |
| `media_errors` | The media and data integrity errors (NVMe) |
| `temperature` | The temperature in degrees Celsius |
| `hours` | The power-on hours |

A value a disk does not report is `null`, never `0`. Of an ATA disk the hours and the
temperature are read only where the disk calls the attributes `Power_On_Hours` and
`Temperature_Celsius`: under another name the raw value counts something else. Of an NVMe or
a SAS disk Proxmox VE hands out the text of smartctl, and the values are read from its lines
(`Power On Hours` of an NVMe disk, `Accumulated power on time, hours:minutes` of a SAS one).

The wear is worked out the way the disk list of Proxmox VE does it, from the same SMART
answer, and only for disks of type `ssd` or `nvme`: of an NVMe or SAS SSD 100 minus the
percent used (`Percentage Used`, `Percentage used endurance indicator`), of an ATA SSD the
normalized value of the first wear attribute Proxmox VE knows (`Media_Wearout_Indicator`,
`SSD_Life_Left`, `Wear_Leveling_Count` and the others of its list).

A disk whose SMART read fails, or whose answer says nothing, gets no sample in that pass.
That includes a disk that answers only `UNKNOWN`: Proxmox VE says that of a disk without
SMART (a hardware RAID volume, a USB bridge, a virtual disk) and, since pve-storage 0d2df304,
of a read that failed. The same goes for a disk that answers only `SMART Disabled`: its
SMART is switched off, and every pass would store a row with nothing in it until someone
switches it on. Two disks of one list that would go by one name (one serial) are both left
out: one history must not hold two disks. A disk swapped for another between two passes is
told apart by its by-id link or its serial; a disk that has neither goes by its device
path, and a new disk under the same path continues its history.

A disk goes by a name that survives a restart: its by-id link, else `serial:` and its serial,
else its device path. The name is at most 255 characters.

## The cost

- One SMART request per disk per pass, one list per node that runs no smartctl, and one
  request per cluster for its nodes. A cluster lends at most 64 online nodes to a pass, so
  200 nodes with 8 disks each are 1,600 SMART requests in a pass only where no cluster has
  more than 64 of them; one cluster of 200 nodes reads 64 of them, 512 disks, in a pass, and
  the passes after it go on with the rest: four passes until each of its 200 nodes was read
  once. Each request is one smartctl run on the node.
- The ask for the node list of a cluster ends after 15 seconds at the latest, also while an
  answer is still coming in, and costs nothing but its own request. That is the timer of the
  gevent hub; where the sockets do not yield (PEGAPROX_NO_GEVENT), the ask ends after the
  piece of the answer that comes past its time, and while the connection is made and the
  head of the answer comes, the timeouts of the socket alone hold. A cluster whose list
  could not be read is not a cluster without online nodes: the log of the pass says so with
  the reason, one line and cut after 120 signs, without a sign a terminal takes for a
  command, and its nodes keep their place for the next pass.
- 8 nodes are read at once, one disk at a time on each. A node is read for at most 45
  seconds or 48 disks per pass. What is left of its disks is read by the next passes: each
  one goes on where the last one stopped, so every disk gets its turn.
- One SMART read has 15 seconds, also while its answer is still coming in. A disk that takes
  longer gives no sample in that pass and is passed over, so it does not keep the disks
  behind it from their turn; it is asked again when the order comes round to it.
- A node read ends 75 seconds after it began at the latest, also while an answer is still
  coming in; what it read until then is kept, and the disk under way then is the first of
  the next pass, where it has its own 15 seconds again. Until then it holds one of the 8
  places, so slow nodes delay the nodes waiting behind them, not the ones read beside them.
  These bounds are timers of the gevent hub; where the sockets do not yield
  (PEGAPROX_NO_GEVENT), a read ends after the piece of an answer that comes past its time,
  for the manager looks at the clock between two pieces; while the connection is made and
  the head of the answer comes, the timeouts of the socket alone hold.
- A cluster lends at most 64 online nodes and 512 disks to a pass: a node of a cluster of
  many nodes reads its share of the disks and the rest next pass. The nodes beyond the 64
  are the first of the next pass, which starts after the node the last one read, by name,
  so a cluster of many nodes gets each of them in turn and a node that comes or goes moves
  no other one out of its turn; the log line of the pass counts the ones that wait. A
  cluster that is disconnected or paused for a pass keeps its turn and goes on where it
  stopped when it is back, and so does one whose list names no online node for a pass. The
  turn goes by the names of the nodes: a list that brought new names under the turn faster
  than it goes round could keep a node waiting, which no Proxmox VE cluster does.
  A node that is offline keeps its place and goes on where it stopped when it is back.
  A pass that could not read the list of a node leaves its place as it was, so a list that
  fails now and then costs no disk its turn. The node list of a cluster and the disk list
  of a node are read up to 1 MiB each, a SMART answer up to 256 KiB; past that the answer
  counts as none.
- Before a cluster is asked for its nodes, before a node for its list, and before every
  disk, the pass looks that it may read on: the instance is still the active one, the switch
  is still on and the cluster is the one the pass began with. Switched off while a pass is
  under way, it reads no disk more, and a node still waiting for its place asks for no list
  either. The pass waits for every node read; one still under way when the time of the pass
  is over is given up and reads no disk more. What the nodes read is stored once they all
  answered; what was read while the instance stood by, or for a cluster that was removed on
  the way, is not stored and is said so in the log.
- The three reads of the collector change nothing of what PegaProx knows of a cluster: they
  are no samples of the API latency of the cluster, and they do not mark it connected or
  disconnected. The node list a pass starts from is asked for by the collector itself, not
  taken from the copy the manager caches, whose refresh runs through that bookkeeping. None
  of the three answers a 401 with a new login, and a cluster that is not connected is not
  asked; the two reads of a node keep the login every read of the manager makes where it
  finds the cluster marked disconnected, which can happen between the look of the pass and
  theirs.
- Every pass writes one line to the log: the clusters, nodes and disks read, the samples
  stored, how long it took, and what was left out (nodes that wait for the next pass, nodes
  whose list was not read, clusters whose node list was not read, nodes with disks left for
  the next pass, nodes given up before their read ended, disks that go by one name).
- A SMART read can wake a disk from standby. That is why the collector is off until an
  admin switches it on.

## The switch and the interval

Two server settings (`GET` and `POST /api/settings/server`), shared with a standby like the
other deployment settings:

| Setting | Default | Meaning |
|---|---|---|
| `smart_history_enabled` | `false` | The collector is off until an admin switches it on |
| `smart_history_interval` | `15` | Minutes between the end of one pass and the start of the next, 5 to 120; a value outside is taken as the limit |

The switch and the interval hold for every cluster of the installation, so every change of
them, on or off, shorter or longer, is for administrators whom no tenant or cluster list
limits, as the OCFS2 switches are; anyone else gets `403` with the code
`SMART_HISTORY_ADMIN_ONLY` before anything of the save lands. A save that carries them as
they stand goes through for anyone who may save the server settings.

Like the OCFS2 and the federation switches, the two are left out of the save of all server
settings, so a form or a route that saves back what it read a while ago cannot turn them
over again. They are written on their own once a save passed all its checks, and every
change is written to the audit log (`settings.smart_history`): the turn of the switch and a
new interval, also those by a config restore. Switched off, a pass under way reads no disk
more. A restore changes them only for an administrator whom nothing limits and only once its
server settings were saved; its dry run says whether the switch would be on (`smart_history`:
`on` or `off`). An interval that is no number is refused with `400` in a save and becomes the
default in a restore: stored as `15` it would have read a stored `60` as four times the
SMART reads.

A change applies without a restart. The settings page of the web interface does not have
the two until the user interface of a later stage of #1132 is there.

## Resolution and retention

A disk keeps every sample of its last 24 hours (one every 15 minutes at the default), after
that its first sample of every hour, for 30 days by default. At 200 nodes with 8 disks each
the 30 days are about 1.3 million rows, about 375 MB in the configuration database.

| Variable | Default | Meaning |
|---|---|---|
| `PEGAPROX_SMART_HISTORY_RETENTION_DAYS` | `30` | Days a sample is kept, 7 to 365. A value that is no whole number means 30. |

Before every pass the old samples are thinned and deleted, one slice of rows per statement
(15 minutes for the thinning, an hour for the retention), and between two statements the
other requests run: also after a pause, when days of samples wait, nobody stands still for
a second of SQLite. While the collector is switched off, and on a standby, the same pruning
runs once an hour, so the samples go after the retention also when no pass runs.

The history is kept per instance and is not replicated, like the metrics history: a
PegaProx standby collects nothing and does not get the table. A standby that serves hands
the read to the active, whose table it is. An instance that takes over goes on with the
table it has itself: one that was never the active starts an empty history, one that was
the active before answers the samples it kept from then (pruned by the retention as
always) and has a gap for the time it stood by.

## The API

`GET /api/clusters/<cluster_id>/nodes/<node>/disks/smart-history` answers the samples of one
disk, oldest first. It needs `node.view` and is refused to a caller confined to pools or to
single guests, like the disk reads. Either `key` (the name of the disk in the history) or
`disk` (a device path such as `sda`) is required. `hours` (default 24, 1 up to the
retention, 720 at the default 30 days) and `limit` (default 2000, at most 5000) are
optional, and a value out of range is clamped. `limit` keeps the newest samples: asked for
a month with a small limit, the answer is the latest days and not the first ones. The
window ends now, so samples dated ahead by a clock that went back are not answered. An
unknown disk is an empty list, an unknown cluster `404`. A sample without a health text has
`health` `null`.

```
{
  "cluster_id": "c1", "node": "pve1", "disk": "serial:wd-wcc4e1234567",
  "devpath": "/dev/sda", "hours": 24, "count": 1,
  "samples": [
    {"ts": 1800000000, "health": "PASSED", "wearout": 97, "reallocated": 0,
     "pending": 0, "media_errors": null, "temperature": 31, "hours": 4380}
  ]
}
```

There is no history until the switch is on. The answer says nothing about the switch and
the interval: whether the collector is on (`smart_history_enabled`) and how often it passes
is in `GET /api/settings/server`, for an administrator.
