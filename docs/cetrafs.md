# cetrafs datastores (highly experimental)

> **Highly experimental.** cetrafs support in PegaProx is highly experimental and **not
> recommended for production use**. cetrafs itself is young, has one author, and its kernel
> module is built out of tree. The install, the CAW check, the LUN list, the format of a LUN,
> the datastore add and remove and the dialog ran on lab nodes; Fibre Channel and some kernel
> updates have not ([Tested in the lab](#tested-in-the-lab)). Keep backups of everything on a
> cetrafs datastore on other storage.

## Contents

- [What cetrafs is](#what-cetrafs-is)
- [Requirements](#requirements)
- [How PegaProx mounts it](#how-pegaprox-mounts-it)
- [What PegaProx does](#what-pegaprox-does)
- [Snapshots](#snapshots)
- [Backups](#backups)
- [Storages of the upstream plugin](#storages-of-the-upstream-plugin)
- [What PegaProx does not do in this version](#what-pegaprox-does-not-do-in-this-version)
- [Guest disks and aio](#guest-disks-and-aio)
- [Live migration and a guest started twice](#live-migration-and-a-guest-started-twice)
- [Tested in the lab](#tested-in-the-lab)
- [Next to OCFS2](#next-to-ocfs2)

## What cetrafs is

cetrafs is a clustered shared-disk filesystem for Linux, built for VM disk images on one
shared LUN, in the way VMFS serves ESXi. Every node of a Proxmox VE cluster mounts the same
iSCSI or Fibre Channel LUN at the same time. The nodes agree on who owns what through atomic
SCSI COMPARE AND WRITE (CAW) on the LUN itself: there is no lock manager and no network
between the nodes for the filesystem.

PegaProx installs two packages from its own signed apt repository:

| Package | What it holds |
|---|---|
| `cetrafs-dkms` | the kernel module as source, built by DKMS for each kernel |
| `cetrafs-tools` | `mkfs.cetra`, `fsck.cetra`, `growfs.cetra`, `caw-probe.cetra`, the other tools and a udev rule that names cetrafs volumes in `/dev/disk/by-uuid` |

The repository also has a Proxmox VE storage plugin, `pve-storage-cetrafs` (the storage type
`cetrafs`), and `pve-storage-cetrafs-ui`, which patches the Proxmox VE web interface for it.
PegaProx installs neither: it mounts the volume itself and Proxmox VE sees a directory
storage ([How PegaProx mounts it](#how-pegaprox-mounts-it)). The status shows whether a node
has them.

## Requirements

**Proxmox VE 9.** The suite of the repository is trixie, the Debian 13 that Proxmox VE 9
is built on.

**A kernel of 7.0 to 7.3 on every node of the datastore.** DKMS builds the module only for
these kernels and skips every other one. A node that boots another kernel has no cetrafs
and cannot mount the datastore. Keep the running kernel pinned until DKMS has built cetrafs
for the next one:

```
proxmox-boot-tool kernel pin <the running kernel>
dkms status -m cetrafs        # installed for the new kernel? then move the pin
```

DKMS can only build for a kernel whose headers are installed. PegaProx installs the
headers of the running kernel and `proxmox-default-headers`, which follow the default
kernel: an update brings the headers of a new kernel in the same apt run, and DKMS builds
cetrafs while the kernel is set up, before the reboot. A node that has cetrafs already gets
them when you install again with `force` ([Install](#install)). On a node whose kernel is
behind the repository apt would bring the newer kernel along with them, and the install
never picks the kernel a node boots next: it leaves them out then (`held`), and you install
them with your next kernel update (`apt install proxmox-default-headers`). Headers installed after
their kernel build nothing: the headers package of Proxmox VE runs no DKMS hook. The install
builds the newest kernel of the node then, when it is newer than the running one. Any other
kernel you build by hand:

```
apt install proxmox-headers-<kernel>
dkms autoinstall -k <kernel>
```

**Multipath.** A datastore on a dm-multipath map takes its
`/dev/disk/by-id/dm-uuid-mpath-<wwid>` path. How a dead SAN looks to the guests depends on how
long the map queues once no path is left (`no_path_retry` times `polling_interval`):

- an outage shorter than the queue: the I/O only waits and goes on without an error;
- an outage longer than the queue: the I/O fails from the end of the queue on. cetrafs keeps
  the mount below the lease and goes on once a path is back, but the guests saw the errors;
- an outage past the lease (105 s with the defaults) stops the mount whatever the map does.

So let the map of the LUN queue just below the lease, for example 90 s with a `multipaths`
entry for its WWID:

```
multipaths {
    multipath {
        wwid "<the wwid of the LUN>"
        no_path_retry 18        # 18 x polling_interval 5 s = 90 s
    }
}
```

The status shows a map with paths down (`cetrafs_paths_degraded`) and one with none left
(`cetrafs_paths_down`); during the queue the mount also reads as `cetrafs_mount_hung`.

**A LUN every node of the datastore sees, empty or with a cetrafs volume on it.** You type no
device path and run no command on a node: PegaProx lists the LUNs the nodes see, with the
reason a LUN cannot be taken ([The LUNs of the add](#the-luns-of-the-add)), picks the stable
path itself and formats an empty LUN with the same guards as its OCFS2 format
([Format a LUN](#format-a-lun)). The add goes in this order:

1. install cetrafs on the nodes ([Install](#install));
2. pick a LUN from the list: `cetrafs` (a volume no datastore uses yet) or `empty`;
3. the CAW check on the path of that LUN ([CAW check](#caw-check));
4. for an empty LUN, the format;
5. the datastore add with that path ([Add a datastore](#add-a-datastore)).

**Atomic COMPARE AND WRITE on the LUN** for more than one node. A device without it can
only be mounted by one node at a time, and the mount itself enforces that. Check a LUN
before you put anything on it ([CAW check](#caw-check)).

**Fencing outside cetrafs.** cetrafs stops the mount of a node whose lease ran out or
whose share another node took over: every I/O on that mount fails from then on. It does
not power off a host that lost the LUN but keeps running. Plan for host fencing in a
cluster with several nodes, for example Proxmox VE HA, which fences a node that loses
quorum through its watchdog.

**Path failure timers below the stale window.** A node renews its heartbeat on the LUN.
When it does not renew for `stale_secs` (120 s by default), the other nodes take its share
over; the node stops its own mount once its last renewal is `stale_secs` less
`hb_interval_secs` old (105 s with the defaults). So everything that can hold a write on a
path that died has to add up to less than that: the SCSI command timeout, the wait of the
transport (for iSCSI the noop timers and `replacement_timeout`, for Fibre Channel
`fast_io_fail_tmo` or `dev_loss_tmo`) and, with dm-multipath, `no_path_retry` times
`polling_interval`. A path that queues longer can let writes of a node land after the other
nodes took its share. `no_path_retry fail` is no way out either: a moment without a path
then stops the mount. The status shows `stale_secs` and `hb_interval_secs` of every node
that has the module loaded; nothing checks the timers for you.

A mount that stopped stays stopped when the path comes back: every I/O on it fails, and the
guests of that node lose what they had not flushed, as in a crash. Stop those guests, then
restart the unit of the datastore (`systemctl restart pegaprox-cetrafs@<storage>`): it
mounts again after the 120 s the module watches the row of the node.

**Stable device paths.** Every node has to see the LUN under the same path:
`/dev/disk/by-id/wwn-...`, `scsi-...`, `dm-uuid-mpath-...`, `dm-name-...` or
`/dev/mapper/<name>`. Kernel names such as `/dev/sdX` or `/dev/dm-N` differ between nodes
and boots; PegaProx refuses them. With dm-multipath, give the path of the multipath map:
the udev rule names a cetrafs volume on the map, never on one of its paths.

## How PegaProx mounts it

PegaProx mounts a cetrafs volume the way it mounts its OCFS2 datastores. On each node of a
datastore:

- `/etc/pegaprox/cetrafs/<storage>.conf` names the datastore: `FORMAT`, `STORAGE` (its id),
  `DEVICE` (the stable path), `UUID` (the cetrafs volume) and `MOUNTPOINT`
  (`/mnt/pve/<storage>`). PegaProx writes it; nothing else does.
- The unit `pegaprox-cetrafs@<storage>.service` runs `/usr/lib/pegaprox/cetrafs-mount start
  <storage>` at boot, after iSCSI, multipath and pmxcfs and before the guests and HA start.
  It checks the conf strictly, waits up to 120 s for the device, mounts only when the
  volume's link in `/dev/disk/by-uuid` points at the same block device as `DEVICE` (a copy of
  the LUN, or a path outside multipath, carries the same UUID), loads the module and mounts
  with `-o nofilelock`, always: the module refuses a cluster whose nodes mount with
  different lock modes. A mount that is there already counts as done.
- After an unclean departure (a crash, a power loss) the module watches the row of the
  volume this node held for 120 s before it mounts, to be sure no other machine uses it. The
  unit waits for that (its start allows 300 s); `pvestatd` does not, so the status of the
  node and of its guests goes on meanwhile. Guests on the datastore start after it.
- The stop unmounts without `-l` or `-f` and never kills a process: a mount that stays busy
  is left mounted, and the processes that hold it go to the journal of the unit.

Proxmox VE sees a directory storage on `/mnt/pve/<storage>`: content images, format qcow2,
`is_mountpoint yes` (Proxmox VE writes nothing there while it is not mounted), shared, and
the nodes of the datastore. Nodes without a cetrafs storage plugin have nothing to skip in
`storage.cfg`.

The script and the unit template are the **node scripts** of PegaProx, one version for both
(`# PegaProx cetrafs node bundle <n>`). The install sends them, and so does **Update node
scripts** (`POST .../storage/cetrafs/scripts`) after an update of PegaProx; each node keeps
the version and checksum it got in `/etc/pegaprox/cetrafs/bundle.conf`, which the status
compares with what this PegaProx ships (`cetrafs_scripts_outdated`). A mount that runs keeps
running on an update; the next start of its unit uses the new script.

## What PegaProx does

Everything below is in the API; the routes are Proxmox VE only and never open to an account
confined to pools or single guests.

| Route | Permission |
|---|---|
| `GET /api/clusters/{cluster_id}/storage/cetrafs/status` | `storage.view`; kernels, versions, devices and errors only with `cluster.admin` |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/install` | `admin.settings`; another repository or key only for a global admin |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/scripts` | `admin.settings` |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/caw-probe` | `admin.settings` |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/datastores` | `admin.settings` and `storage.create` |
| `DELETE /api/clusters/{cluster_id}/storage/cetrafs/datastores/{storage_id}` | `admin.settings` and `storage.delete` |
| `GET /api/clusters/{cluster_id}/storage/cetrafs/datastores` | `storage.view` |
| `GET /api/clusters/{cluster_id}/storage/cetrafs/guests` | `storage.view`; only the guests the caller may see |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/datastores/{storage_id}/restart` | `admin.settings` |
| `GET /api/clusters/{cluster_id}/storage/cetrafs/luns` | `cluster.admin` |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/luns/{wwid}/format` | `admin.settings` and `cluster.admin` |

The install, the node scripts, the CAW check, the format, the datastore add and the restart
all want `experimental_ack: true` in their body. Without it they answer 409 with `error_code`
`cetrafs_experimental_needs_ack` and do nothing. The storage create of the datacenter
refuses the type `cetrafs` with 400 `cetrafs_use_datastores`.

### In which layout

**Corporate Redesigned** has everything:
- in Datacenter > Storage: the install, the CAW check, the add, the status and the remove;
- its own Datacenter entry **CetraFS**, shown while the cluster has a datastore of PegaProx or
  a storage of the plugin type, with the Experimental badge. It has four tabs:
  - **Datastores:** each datastore with its mount on every node and the node lines of its
    cluster file. A mount cetrafs stopped (or whose unit failed) offers **Mount again**, for a
    caller with `admin.settings`;
  - **Nodes:** what the status block shows per node;
  - **Kernels:** the running and the next kernel, the DKMS builds of both, the default headers
    and pin advice (the advice to install again for the headers only on a node that has
    cetrafs);
  - **Guests:** the guests on each datastore, with a warning for disks with `aio=threads`.

**Modern** has the dialog (install, CAW check, add), the status and the remove, with the same
permissions; the edit of a datastore is off there, as in Corporate Redesigned.

In both, the storage list knows a datastore of PegaProx by its row (`GET
.../storage/cetrafs/datastores`, no node login) before anyone reads the status: its row offers
the remove of cetrafs and never the generic edit and delete.

**Cloud** (a preview) has no Add Storage for any type. Its Storage page shows a read-only
cetrafs status panel while the cluster has a datastore or a storage of the plugin type; it
installs, adds and removes nothing.

### Install

PegaProx installs on every online node of the cluster, or on the nodes you list, at most 8
at a time. On each node it:

1. refuses a node that is not Proxmox VE 9 or later, or whose running kernel is not 7.0 to
   7.3: nothing is installed there (`kernel-unsupported`);
2. answers `already_installed` when both packages are there and DKMS built cetrafs for the
   running kernel (unless `force` is set); it fetches and installs nothing then, says
   whether `proxmox-default-headers` are there and builds the newest kernel (step 9);
3. refuses when another apt source names cetrafs already (two sources of one repository
   with different keys stop every `apt-get update` of the node): remove it first;
4. fetches the signing key over HTTPS (a redirect only to HTTPS, at most 3) and checks that
   it is exactly one key with the pinned fingerprint `55B3 4570 3869 995C B9BE 8FD7 3891 1A78 339C 4A37`,
   **before** any keyring or apt source is written. A caller who is no global admin leaves a repository or key a global admin
   chose for the node as it is (`managed-source-other`), with `force` too;
5. writes the key into its own keyring and a signed deb822 source (`trixie main` of
   `https://cetrafs.com/apt-registry`); never an unsigned one. The version apt would install
   of each package has to come from that source (`other-origin` when another source, a mirror
   or a proxy, would give it, or is the first apt lists for that very version): Signed-By
   binds the key to the source, not apt's choice between sources. A keyring or source of an
   earlier install that cannot be saved first stops the install before anything is written
   (`keyring-write-failed`, `source-write-failed`);
6. installs the headers of the running kernel when they are missing (`headers-missing`
   when apt has none) and gcc when the node has no compiler (dkms only recommends one), then
   `cetrafs-dkms` and `cetrafs-tools`, without recommends;
7. checks that DKMS built cetrafs for the running kernel (`dkms-build-failed` otherwise);
8. installs `proxmox-default-headers`, without recommends, when apt offers them, a
   simulation shows that nothing but headers comes with them and five minutes of the
   install's time are left;
9. builds cetrafs, and only cetrafs, for the newest kernel of the node when it is newer than
   the running one, has its headers and no build yet (at most 300 s, and only in what is left
   of the 900 s of the install);
10. sends the node scripts ([How PegaProx mounts it](#how-pegaprox-mounts-it)); a node whose
    packages went in but whose scripts did not answers `bundle-failed`.

Steps 8 and 9 come after the build for the running kernel and never fail the install. The
result of each node says what came of them, and the dialog shows it under the node:

| Field | Values |
|---|---|
| `default_headers` | `present`, `installed`, `unavailable` (apt has none), `failed`; `held` when apt would bring more than headers with them, a newer kernel: install them with the next kernel update; `late` when less than five minutes of the install's time were left for them (their apt run is never cut short): install again with `force`; `missing` on a node that answered `already_installed`: install again with `force` |
| `built_also` | the newest kernel, built in step 9 |
| `not_built` | the newest kernel a build was due for and DKMS did not build, or that no build was tried for because too little of the install's time was left: it boots without the datastore until it is built. It names no kernel without its headers (step 9 skips those): check the next kernel in the status, or `dkms status -m cetrafs`, before a reboot |

No Proxmox VE daemon is reloaded or restarted: without a storage plugin there is nothing for
them to load. When the DKMS build fails, the package is left half-configured, and every
later apt run of the node would stop on it. A node that had a working build before (an
upgrade with `force`) is set back to the version it had: when that worked, `restored` in its
result names it, and its next mount or boot finds a module. Without `restored` the earlier
version could not be put back, and `cetrafs-dkms` is removed as on a first install (the tools
stay): that node has no module until it is installed again, so do not reboot it or start its
datastores before. Either way the first error lines of the build's `make.log` come with
`dkms-build-failed`, or the end of apt's log when no build ran. If the removal fails too,
the result says so: run `dpkg --remove cetrafs-dkms` on the node before its next apt run.
Fix the cause and install again.

It does not load the module. The mount of a datastore loads it. Every install is in the
audit log with the repository and the key fingerprint. A global admin can install from
another repository (a mirror) or with another key; a key of its own needs its fingerprint
(`key_fingerprint`, 40 hex digits). A node without internet answers `key-fetch-failed`: such
a node needs a mirror it reaches.

### Node scripts

`POST .../storage/cetrafs/scripts` sends the node scripts of this PegaProx to every online
node, or to the nodes you list. It writes only `/usr/lib/pegaprox/cetrafs-mount`,
`/etc/systemd/system/pegaprox-cetrafs@.service` and the stamp, each where it differs, never
through a symbolic link, reloads systemd when the unit changed and starts or stops nothing.

### CAW check

`caw-probe.cetra` asks the module whether a device offers atomic COMPARE AND WRITE, the
same way a mount finds out. PegaProx runs it on one node for one device: it loads the
module first when it is not loaded (`module-missing` when that fails), then runs the
probe. The answer is `caw` `yes` (several nodes may mount it), `no` (one node only) or
`unknown` (the probe could not tell: no answer from a path, no device, no module), with
the probe's own lines. Nothing is written to the device. Because this loads an out-of-tree
module into the kernel of the node, it wants `admin.settings`.

### The LUNs of the add

`GET .../storage/cetrafs/luns?nodes=a,b` reads the nodes named, or every online node: one
read-only login per node, at most 8 at a time, one such read per cluster at a time (409
`cetrafs_read_busy`). It reads what the OCFS2 LUN list reads, and the SCSI disks outside
multipath as well (a LUN seen over two iSCSI sessions without multipath is two disks with one
WWID):

- the multipath maps and their paths, every SCSI disk, and the by-id links of each, from sysfs
  and the database of udev; nothing of this opens a device;
- holders, partitions, mounts and swap of the device and of each path of it, the LVM physical
  volumes (`pvs --readonly`), the OCFS2 heartbeat regions in configfs and the datastore confs
  of PegaProx;
- the signatures of every map and every disk outside a map: `wipefs -n`, `blkid -p` and
  `cetrafs_id` (the helper of the udev rule of `cetrafs-tools`), each read given up after 6 s,
  and all of a node in 50 s (a read past it is named as not read in time);
- the storages of the cluster, the datastores PegaProx keeps in every cluster, the LUNs of the
  OCFS2 domains of PegaProx and the storages of its other clusters.

A node Proxmox VE lists as offline is named as not read, without a login. Per LUN the answer
holds `wwid`, `size` (bytes), `vendor`, `model`, `path`, `multipath`, `seen_on`, `state`,
`uuid` and `label` (of the cetrafs volume), `max_writers`, `reasons` and `warnings` (each a
`code`, the `node` or null, and a `text`):

- `path` is the path PegaProx picks: `/dev/disk/by-id/dm-uuid-mpath-<wwid>` for a multipath map,
  else the `wwn-` link of the disk (or its `scsi-` link). It has to be the same on every node: a
  LUN one node sees through multipath and another without is blocked (`path_differs`);
- `state` `cetrafs`: a cetrafs volume no datastore of PegaProx uses, the same on every node,
  ready to add; `empty`: no signature on any node, it can be formatted; `blocked`: any reason;
- `max_writers`: about how many nodes can ever write to a volume of that size, one 1 GiB block
  group per node and 64 at most. It is an estimate from the size: mkfs.cetra keeps some room for
  itself (a LUN of 40 GiB holds 39 block groups) and makes block groups of 512 MiB on a small
  LUN; the format answers the real count. For a volume that is there it is what its size allows;
  the number of nodes it was made for is not read.

The cetrafs volumes come first, then the empty LUNs, then the blocked ones, the largest first
in each. `truncated` is true when the list of a node was cut (more than 2048 devices or 16384
by-id links, or signatures not read in time) or the answer holds more than 1024 LUNs. A node
without `cetrafs-tools` cannot tell an empty LUN from a cetrafs volume: install first.

### Format a LUN

`POST .../storage/cetrafs/luns/{wwid}/format` with `{"nodes": [...], "label": "...",
"experimental_ack": true, "confirm": "<wwid>"}` formats an empty LUN. `nodes` are the nodes
the LUN was picked for, `label` is optional (1 to 32 of letters, digits, `_`, `.` and `-`) and
`confirm` is the WWID, typed exactly. It runs under the same mark as the datastore add and
remove (409 `cetrafs_datastore_busy`, also while a node step of an earlier change is not back).

1. Every node named must be online (`cetrafs_node_offline`). Each is read again as the list
   reads it, and the LUN must read `empty` on every one of them now; otherwise 409 with
   `reasons` and one of `cetrafs_lun_unseen` (a node does not see it or could not be read),
   `cetrafs_lun_in_use` (mounted or swap, held, a storage or datastore uses it),
   `cetrafs_lun_not_empty` (a signature, partitions, a cetrafs volume), `cetrafs_lun_unread` (a
   node could not read its signatures, its LVM or has no cetrafs tools: it is not known to be
   empty), `cetrafs_lun_unfit` (too small, its size unknown or different between nodes, or no
   stable path the same on every node) or `cetrafs_lun_changed` (any other reason). Nothing is
   formatted.
2. On the first of the nodes, sorted, one script checks once more: the WWID of the device behind
   the path, the size the read saw, the first and the last 16 MiB all zero, and right before
   `mkfs.cetra` no holder, partition, mount, swap, LVM physical volume, signature (`wipefs`,
   `blkid`, `cetrafs_id`) or OCFS2 heartbeat region on the device or on any path of it; then the
   same device behind the path. A LUN that held data has to be zeroed first, even after a wipe
   of its signatures.
3. A dry run, `mkfs.cetra <path> -M 64 -n`, which counts the block groups of the LUN, then with
   `m` that count a second dry run, `mkfs.cetra <path> -M <m> -n`, and `mkfs.cetra <path> -M <m>`
   (with `-L <label>` when one was given). Never `-f`, and stdin is `/dev/null`. `-M` is the
   most nodes that can ever mount the volume, and nothing changes it later (`growfs.cetra`
   keeps it): with one block group per writing node, `m` is as many nodes as the volume can
   take writes from, 64 at most, so a node the cluster gets later mounts it too. When the dry
   run names no count or a count below 2, `m` is the number of nodes of the cluster, 2 at least.
   A count of 64 or more needs no second dry run.
4. udev settles, and every node named reads the new volume: a change event for the device, then
   its UUID from `cetrafs_id` (or the database of udev).

The answer: `success`, `wwid`, `path`, `uuid`, `node` (where mkfs.cetra ran), `max_writers`
(how many nodes can write to the volume: the `m` it was made with, or fewer when the dry run
counts fewer block groups or, without a count, the size of the LUN holds fewer, at one block
group of 1 GiB per writing node),
`zone_groups` and `block_groups` (as the last dry run counts them, null when it did not say)
and `log`. A LUN refused for data in its first or last 16 MiB says so and how to clear it: on
the storage system, or delete the LUN there and create it new. A failure answers 502
`cetrafs_format_failed` with the `step` (`check`, `dry`, `mkfs` or `read`), `formatted` (true
once mkfs.cetra said 0, false where it never wrote, null where it may have: check the LUN
before you use it), the `error` and up to 30 lines in `log`. Every format is in the audit log
(`storage.cetrafs_format`) with the WWID and what came of it.

### Add a datastore

The body: `storage` (the new id), `device` (a stable path of the LUN), `nodes` (left out:
every online node that has the module for its running kernel; the others are named in
`skipped`), `snapshot_mode` (`qcow2` or `volume-chain`, see [Snapshots](#snapshots)),
`preallocation` (`metadata` by default, or `off`, `falloc`, `full`; the last two not with
`volume-chain`), `uuid` (optional: the volume meant, as the LUN list or the format named it;
the guided add sends it) and `experimental_ack: true`.

1. Proxmox VE must not have a storage of that id (`cetrafs_storage_exists`), and every node
   named must be online (`cetrafs_node_offline`).
2. Every node is checked: a kernel of 7.0 to 7.3, the module for it, the node scripts of this
   PegaProx, the device, a cetrafs volume on it whose `/dev/disk/by-uuid` link points at that
   very device, the same volume UUID on every node (and the `uuid` of the request when it
   names one), the device mounted nowhere, the mountpoint free and no conf of that id left.
   Anything short of that answers 409 `cetrafs_precheck_failed` with `refusals` (a code and a
   text per node) and nothing is done.
3. The conf and the unit on the first node, enabled and started; once it mounted, on the
   others. Each mount is checked.
4. The directory storage in Proxmox VE (as in [How PegaProx mounts it](#how-pegaprox-mounts-it),
   `snapshot-as-volume-chain 1` only for `volume-chain`), read back.

A step that fails tries to take back what was done before it (the units, the confs, and the
storage when this add created it) and answers 502 `cetrafs_add_failed` with the `step`
(`mount`, `storage` or `verify`), the answer of each node and, in `rollback`, every part it
could not take back: check that list before you add the id again. A storage entry of that id
that Proxmox VE refused to create (another one came first), or that the add cannot tell for
its own (its answer was lost and the entry reads back otherwise), is never deleted. The node list of a datastore
does not change afterwards: to give it another node, remove the datastore and add it again.

### Remove a datastore

The remove is refused while anything uses the storage (409 `cetrafs_in_use`): a volume on
it, a guest config or snapshot that names it, a backup job that writes to it, an HA
resource with a disk on it, or any of these that could not be read. Proxmox VE lists no
content of a datastore that is mounted on no node; for such a one only the guests, backup jobs
and HA resources count (`content_checked` false), and its images stay on the LUN. It is also
refused while a node of the datastore cannot be read (409 `cetrafs_node_unreachable`). Then:

1. the storage is disabled in Proxmox VE;
2. the unit is stopped on every node with a conf of it; a mount that stays busy answers 409
   `cetrafs_busy` with the processes that hold it after about 90 s, and every unit is
   started and the storage enabled again; a node that does not answer the stop in time
   answers 502 `cetrafs_remove_failed` with the step `stop`, and the same is taken back;
3. the storage is deleted;
4. the units are disabled and the confs removed.

Taking back means trying to: a unit that did not run before the remove is not started, a
storage that was disabled before stays disabled, and a start or an enable that fails is named
in `rollback`. Check that list after a failed remove. A disable whose answer got lost is read
back, and a storage it did disable after all is enabled again (or named in `rollback`).

A conf left on nodes without its storage (a remove that broke off at its last step) shows
under `orphans` in the status, and a remove of the same id cleans it. The LUN and the volume
on it stay as they are. A directory storage that no conf of PegaProx names is never touched
(404 `cetrafs_not_a_datastore`), nor is a storage of the plugin type (409
`cetrafs_plugin_storage`).

PegaProx keeps its datastores in its database: the add writes a row (also when a failed add
could not take everything back), the remove takes it away (also when it finds the datastore
gone), and a status read fills in one the nodes name that is older than the row, unless an add
or remove ran while it read; a standby gets the rows as well. Deleting the storage entry of
one in Datacenter > Storage, or with `DELETE .../datacenter/storage/<id>`, is refused (409
`CETRAFS_DATASTORE`): its units would stay mounted and mount it again at every boot. Once
Proxmox VE lists no storage of that id, or one that is no directory storage on
`/mnt/pve/<id>`, the row goes and the delete goes through. While an add or remove runs in the
cluster, or a node step of an earlier one is not back yet, a generic delete waits (409
`cetrafs_datastore_busy`), and an add or remove waits for a generic delete the same way.
Changing a datastore with `PUT .../datacenter/storage/<id>` keeps what its mounts depend on:
`nodes`, `path`, `is_mountpoint`, `shared` and the directory options stay as the add set them
(409 `CETRAFS_DATASTORE`); disabling it, its content types and the other options can change.
That change is checked and sent under the same mark as the delete, so it waits for an add or
remove of the cluster as well, and they wait for it. A generic create of an id an add works on
waits (409 `cetrafs_datastore_busy`). The status fills rows in only for a caller with
`cluster.admin`, and a remove that finds no conf of a listed directory storage keeps its row
while a node of the cluster could not be read (`unread` in its answer): that node may hold it.

### The datastores and their guests

`GET .../storage/cetrafs/datastores` logs in to no node: it reads the rows PegaProx keeps
and one storage list of Proxmox VE. Each datastore says whether Proxmox VE lists it
(`listed`: a directory storage of that id on `/mnt/pve/<id>`) and whether it is `disabled`;
`plugin_storages` names the storages of the upstream plugin type. It answers 503
`cetrafs_rows_unreadable` when the rows could not be read and 502 `cetrafs_pve_unreadable`
when Proxmox VE did not list the storages.

`GET .../storage/cetrafs/guests` names the guests with a disk on a datastore that Proxmox VE
lists, without reading every guest config of the cluster: per datastore one content list on
an online node of it (the next one, up to three, when that fails), then the configs of those
guests only, 8 at a time and 400 in all (`truncated` past that). Only the guests the caller
may see are read and named. Each disk of a VM on the datastore comes with its `aio`
(`io_uring`, `native`, `threads`, or null when the config does not set it, which is
`io_uring`); `threads` marks a guest with a disk on `aio=threads`
([Guest disks and aio](#guest-disks-and-aio)). A container has no aio. A datastore whose
content or a config of whose guests could not be read says `read` false: its list is not
complete then. One read per cluster at a time (409 `cetrafs_read_busy`).

### Mount a datastore again

A mount cetrafs stopped stays stopped ([Requirements](#requirements)), and so does a mount
whose unit failed. `POST .../storage/cetrafs/datastores/{storage_id}/restart` with
`{"node": "<node>", "experimental_ack": true}` mounts it again on that node, under the same
mark as the add and the remove (409 `cetrafs_datastore_busy`). It is refused:

- for an id PegaProx keeps no datastore of, or one the node has no conf of (404
  `cetrafs_not_a_datastore`), a node that is offline (409 `cetrafs_node_offline`) or that
  could not be read (409 `cetrafs_node_unreachable`);
- while the mount runs (409 `cetrafs_not_stopped`: not fenced and its unit active), while its
  unit is still starting, or while its info does not answer (its device hangs, and the
  unmount would wait with it);
- while a guest that has a disk on the datastore, its EFI or TPM state, or a container's root
  or mount point there runs on that node (409 `cetrafs_in_use_on_node`, with `guests`): stop
  those guests first. Every guest of that node that is not stopped is read for it, 1000 at
  most; when one cannot be read the answer is 409 `cetrafs_guests_unread`, never a guess.

Then the unit is stopped, without `-l` or `-f` (a mount that stays busy answers with its
`holders`), and started; the start waits for the 120 s the module watches the row of the
node. A step that fails answers 502 `cetrafs_restart_failed` with the `step` (`stop` or
`start`). Every restart is in the audit log.

### Status

One read-only login per online node, at most 8 at a time and one read per cluster at a
time. It reads the packages, the apt source and keyring, `dkms status -m cetrafs`, whether
the module is loaded with its version and `stale_secs` and `hb_interval_secs`, the module a
`modprobe` would load, the stamp of the node scripts, the datastore confs and the state of
their units, whether the kernel log says the module watches a row of this node, what the
node boots next (the same reader as the OCFS2 kernel checks), whether
`proxmox-default-headers` is installed (`default_headers`: `present` or `missing`), and per
cetrafs mount the `fenced`, `stopped` and `corruptions` lines of `/proc/fs/cetrafs/<dev>/info`
and the node lines of `/proc/fs/cetrafs/<dev>/cluster`: the nodes the module sees on the
volume (`cluster`: id, label, state, whether it is stale, how it departed, when it was last
seen, and which one is this node; a line of another shape is left out, and the list is null
when it was not read or names more than 64 nodes or one node twice; without `cluster.admin`
it comes per node and storage instead of per mount, and only lines under the name of a node of
that storage: a volume another cluster mounts too names that cluster's nodes as well. Where a
node read its own line only that slot counts for its name, and a name said twice that no node
read as its own is left out. A node of another cluster under the name of one of the storage's
nodes that is not in the file at all still passes; the full answer has every line). Each node also says its own clock
(`read_at`, seconds since the epoch): the age of a `last_seen` is that node's view of it, not
the browser's. It never reads the device itself. The module reads a
block of the device for these files, though, so while the I/O of the device hangs (a path
that is down and queues) the read hangs with it: the status gives each read 5 s, then reports
`cetrafs_mount_hung` for that mount (and reads no cluster file of it) and reads the rest of
the node as usual. For a mount on a dm-multipath map it reads how many of the map's paths
work from the map's status in the kernel (`dmsetup status`, no I/O on the device): with no
path left the I/O of the mount waits while the map queues and then fails, and cetrafs itself
still says `fenced: no` and `stopped: none` (lab). The datastores are the
directory storages whose id and path a conf names; storages of the plugin type come from the
cluster API and from `storage.cfg` on the nodes.

What could not be read is listed under `unknown` and never counts as fine; a node that could
not be read says nothing worse than that. The items:

| Code | Severity | When |
|---|---|---|
| `cetrafs_experimental` | info | cetrafs is there at all: a datastore, a package, a conf or the module on a node |
| `cetrafs_kernel_unsupported` | critical | a node of a datastore runs a kernel outside 7.0 to 7.3 |
| `cetrafs_next_kernel_unsupported` | warning | a node of a datastore boots a kernel next that is outside 7.0 to 7.3 (`reason` `outside_range`) or that DKMS has not built cetrafs for (`not_built`) |
| `cetrafs_module_missing` | critical | a node of a datastore has no module for its running kernel: none loaded, none built by DKMS, none `modinfo` finds |
| `cetrafs_version_mixed` | warning | the nodes of one datastore run different module versions; a node installed by hand without the apt source gets no updates |
| `cetrafs_mount_missing` | critical | a node of an enabled datastore has not mounted it and is not waiting: its unit failed (`reason` `unit_failed`), is not running (`not_mounted`), or the node has no conf of it (`no_conf`) |
| `cetrafs_mount_waiting` | warning | the unit is still starting: the module watches the row of this node after an unclean departure (`reason` `registration`), or the unit waits for the device (`starting`); it mounts within about 2 minutes |
| `cetrafs_scripts_outdated` | warning | the node scripts of a node of a datastore are missing (`reason` `missing`), of another version (`version`) or changed (`changed`): update the node scripts |
| `cetrafs_mount_stopped` | critical | a mount says `fenced: yes`; `reason` is what its `stopped:` line names (lease, fenced, error, device_gone, corruption, manual); it stays stopped until its unit is restarted, with the guests of that node stopped first |
| `cetrafs_paths_down` | critical | no path of the multipath map under a mount works: its I/O waits while the map queues (`no_path_retry`) and then fails, although cetrafs still calls the mount fine; past the lease of the node the mount stops itself |
| `cetrafs_paths_degraded` | warning | some, not all, paths of the multipath map under a mount are down: one failure more and its I/O waits or fails |
| `cetrafs_mount_hung` | critical | the info of a mount did not answer within 5 s, or its read was ended by the timeout there: the module waits for I/O on its device, a path to the LUN is down and queues; its guests stand still, and past the lease of the node (`stale_secs` less `hb_interval_secs`, 105 s with the defaults) the mount stops itself |
| `cetrafs_corruptions` | critical | a mount counts corruptions above 0 |
| `cetrafs_plugin_storage` | info | a storage of the upstream plugin type `cetrafs`: PegaProx does not manage it, see [Storages of the upstream plugin](#storages-of-the-upstream-plugin) |

The nodes of a datastore are the ones its `nodes` option names, or all of them. A disabled
datastore counts for no node.

### Error codes

Each node of an install answers with `success` or one `error_code`, the same text in
`error`, and with an apt failure the end of apt's log in `log`. The codes of the node
script:

| `error_code` | Meaning |
|---|---|
| `not-a-proxmox-node` | Not a Proxmox VE node. |
| `pve-too-old` | Cetrafs needs Proxmox VE 9. |
| `kernel-unsupported` | The running kernel is not 7.0 to 7.3: nothing was installed. |
| `other-source` | Another apt source names cetrafs already; remove it first, two sources of one repository with different keys stop apt-get update. |
| `curl-missing` | Curl is not installed. |
| `gpg-missing` | Gpg is not installed. |
| `key-fetch-failed` | The signing key could not be fetched over https. |
| `key-unreadable` | The signing key could not be read. |
| `key-not-single` | The key file holds more or less than one key. |
| `key-fingerprint-mismatch` | The signing key has another fingerprint than the pinned one: nothing was written. |
| `key-dearmor-failed` | The signing key could not be converted. |
| `keyring-write-failed` | The keyring could not be written. |
| `source-write-failed` | The apt source could not be written. |
| `repo-unreadable` | Apt does not offer cetrafs-dkms from the repository. |
| `other-origin` | Apt would take a cetrafs package from another source than the one with the pinned key: remove that source or lower its priority. |
| `managed-source-other` | A global admin set another cetrafs repository or key on this node: only a global admin replaces it. |
| `headers-missing` | Apt has no kernel headers for the running kernel, which the DKMS build needs. |
| `headers-install-failed` | The kernel headers could not be installed. |
| `apt-install-failed` | Apt-get install failed. |
| `dkms-build-failed` | DKMS did not build cetrafs for the running kernel. |
| `no-temp-dir` | No temporary directory on the node. |
| `bundle-failed` | The packages went in, the node scripts did not; `bundle` says why. |

And from PegaProx itself, for a node it got no script answer from:

| `error_code` | Meaning |
|---|---|
| `offline` | Proxmox VE lists the node as offline; nothing was tried. |
| `no_login` | No SSH login to the node; `error` says why. |
| `timeout` | No answer within the time budget; the install may still be running there. |
| `not_started` | The time budget ran out before the node had its turn; nothing ran there. |
| `unexpected` | The script ended without a result line; `error` gives its exit code. |

The node scripts answer per node with `ok`, `changed` (files written) or one of these:

| `error_code` | Meaning |
|---|---|
| `no-manifest` | No manifest reached the node. |
| `manifest-format` | The manifest is not one the writer reads. |
| `manifest-cut` | The manifest did not come to its end. |
| `path-refused` | The manifest names a path the writer does not write. |
| `checksum` | A file did not arrive as it was sent. |
| `link-refused` | A file or its directory is a symbolic link on the node. |
| `write-failed` | A file could not be written. |
| `daemon-reload-failed` | Systemd did not reload its units. |

The CAW check answers one of these when it could not run the probe:

| `error_code` | Meaning |
|---|---|
| `no-device` | No device reached the node. |
| `device-path` | The device path was refused on the node. |
| `device-missing` | The node has no block device at that path. |
| `tools-missing` | Caw-probe.cetra is not installed on the node (cetrafs-tools). |
| `module-missing` | The cetrafs module could not be loaded on the node. |

A datastore add that refuses names per node one of these `refusals` codes:

| Code | Meaning |
|---|---|
| `node_unreadable` | The node could not be read. |
| `kernel_unsupported` | The node runs a kernel outside 7.0 to 7.3. |
| `module_missing` | The node has no module for its running kernel: install cetrafs there first. |
| `scripts_outdated` | The node does not have the node scripts of this PegaProx: update them first. |
| `check_failed` | The device check did not run on the node. |
| `device_missing` | The node has no block device at that path. |
| `not_cetrafs` | The device holds no cetrafs volume: format it first ([Format a LUN](#format-a-lun)). |
| `uuid_elsewhere` | The volume's UUID link points at another device, or there is none. |
| `uuid_differs` | The nodes see different volumes at that path. |
| `uuid_changed` | The nodes see another volume at that path than the `uuid` of the request (the one the LUN list showed or the format made). |
| `device_in_use` | The device is mounted on the node already. |
| `mountpoint_busy` | Something is mounted on the mountpoint already. |
| `conf_exists` | A conf of that id is left on the node: remove the datastore of that id first. |

The node steps of an add or a remove answer, in `results` and `rollback`, one of these when
they fail:

| `error_code` | Meaning |
|---|---|
| `bad-id` | The node refused the datastore id. |
| `conf-invalid` | The node refused the datastore conf. |
| `bundle-missing` | The node has no node scripts of PegaProx. |
| `conf-dir` | The directory `/etc/pegaprox/cetrafs` is a symbolic link or cannot be made. |
| `enable-failed` | The unit could not be enabled. |
| `conf-missing` | The node has no conf of the datastore. |
| `start-failed` | The unit did not mount the datastore; `log` has the last lines of its journal. |
| `still-mounted` | The datastore stays mounted: something on the node uses it; `holders` names it. |
| `mounted` | The datastore is still mounted on the node. |
| `disable-failed` | The unit could not be disabled. |
| `no-request` | The node got no request it knows. |

The LUN list names per LUN these `reasons`, each of which keeps it from being picked:

| Code | Meaning |
|---|---|
| `node_unreadable` | The node could not be read. |
| `list_cut` | The list of the node was cut: whether it sees the LUN was not read. |
| `not_seen` | The node does not see the LUN. |
| `local_disk` | Only one node sees it: a local disk, or a LUN the other nodes do not see. |
| `no_stable_path` | The node has no stable by-id link for the LUN. |
| `path_differs` | The nodes name the LUN under different stable paths: multipath on some of them only. |
| `size_unknown` | The size of the LUN could not be read. |
| `size_differs` | The nodes see different sizes: a node has not rescanned the LUN. |
| `too_small` | The LUN is smaller than 2 GiB. |
| `mounted` | The LUN is mounted, or swap, on the node. |
| `holders` | Something on the node holds the LUN (LVM, device-mapper, a multipath map of a path). |
| `partitions` | The LUN has partitions or a partition table. |
| `signature` | The LUN carries a filesystem or another signature. |
| `lvm_pv` | The LUN is an LVM physical volume. |
| `ocfs2` | The LUN holds OCFS2 or carries an OCFS2 heartbeat region. |
| `ocfs2_domain` | The LUN belongs to an OCFS2 domain of PegaProx. |
| `used_elsewhere` | Another cluster of PegaProx uses the LUN. |
| `others_unread` | The storages of another cluster of PegaProx could not be read. |
| `in_storage_cfg` | A storage of this cluster names the LUN. |
| `pve_iscsi` | The LUN sits on the target of an iSCSI storage that hands its LUNs to guests. |
| `datastore` | The LUN is a cetrafs datastore of PegaProx already. |
| `state_differs` | Some nodes read a cetrafs volume on the LUN, others do not. |
| `uuid_differs` | The nodes read different cetrafs volumes on the LUN. |
| `tools_missing` | The node has no cetrafs-tools: whether the LUN holds a cetrafs volume cannot be read there. |
| `signature_unread` | The signatures of the LUN could not be read on the node. |
| `pvs_unread` | The LVM physical volumes of the node could not be read. |

and these `warnings`, which do not:

| Code | Meaning |
|---|---|
| `no_multipath` | The node sees the LUN over two or more paths without multipath: no failover. |
| `single_path` | The multipath map of the LUN has one path on the node: no failover. |
| `path_down` | A path of the LUN is down on the node. |
| `path_outside_map` | A path of the LUN is outside its multipath map on the node. |
| `few_writers` | The LUN is too small for a volume every node of the cluster can write to. |
| `pve_iscsi` | The LUN sits on the target of an iSCSI storage of this cluster. |

The format script on the node answers, in `error` and `log`, one of these when it formats
nothing or fails:

| `error_code` | Meaning |
|---|---|
| `bad-request` | The node refused the format request. |
| `device-path` | The node refused the device path. |
| `device-missing` | The node has no block device behind that path. |
| `wwid-differs` | The device behind the path has another WWID on the node. |
| `size-differs` | The LUN has another size on the node than the read saw. |
| `tools-missing` | Mkfs.cetra is not installed on the node (cetrafs-tools). |
| `unreadable` | Pvs, wipefs, blkid or cetrafs_id did not answer on the node. |
| `refused` | The LUN is in use or not empty on the node. |
| `changed` | The device behind the path changed while it was checked. |
| `too-slow` | The checks took too long to format inside the wait of PegaProx. |
| `dry-failed` | The dry run of mkfs.cetra failed. |
| `mkfs-failed` | Mkfs.cetra failed. |

Every route answers 409 with `cetrafs_experimental_needs_ack` where it needs the
acknowledgement and did not get it, and 409 with `cetrafs_read_busy`,
`cetrafs_install_busy`, `cetrafs_scripts_busy`, `cetrafs_caw_busy` or
`cetrafs_datastore_busy` while the same kind of run is going on for the cluster. An install
also waits for the nodes an earlier one still runs on, and names them in `nodes`; so does an
add or remove for those, and for the node steps of an earlier datastore change that are not
back yet (a step the change gave up on at its time limit still runs on its node). The add
answers `cetrafs_bad_request`, `cetrafs_storage_exists`, `cetrafs_node_offline`,
`cetrafs_no_node`, `cetrafs_precheck_failed`, `cetrafs_bundle_unreadable`,
`cetrafs_pve_unreadable` or `cetrafs_add_failed`; the remove `cetrafs_not_a_datastore`,
`cetrafs_plugin_storage`, `cetrafs_node_unreachable`, `cetrafs_in_use`, `cetrafs_busy` or
`cetrafs_remove_failed`; the restart `cetrafs_bad_request`, `cetrafs_node_offline`,
`cetrafs_not_a_datastore`, `cetrafs_node_unreachable`, `cetrafs_not_stopped`,
`cetrafs_in_use_on_node`, `cetrafs_guests_unread`, `cetrafs_rows_unreadable` or
`cetrafs_restart_failed`; the LUN list `cetrafs_bad_request`, `cetrafs_no_node`, `cetrafs_read_busy`,
`cetrafs_pve_unreadable` or `cetrafs_rows_unreadable`; the format `cetrafs_bad_request`,
`cetrafs_node_offline`, `cetrafs_lun_unseen`, `cetrafs_lun_in_use`, `cetrafs_lun_not_empty`,
`cetrafs_lun_unread`, `cetrafs_lun_unfit`, `cetrafs_lun_changed`, `cetrafs_pve_unreadable`,
`cetrafs_rows_unreadable` or
`cetrafs_format_failed`. The list of the datastores and the guests answer
`cetrafs_rows_unreadable` when the rows PegaProx keeps could not be read and
`cetrafs_pve_unreadable` when Proxmox VE did not list what they need.

## Snapshots

A datastore holds qcow2 images, in one of two snapshot modes:

- `qcow2` (the default): Proxmox VE keeps a snapshot inside the qcow2 file of the disk.
- `volume-chain` (opt-in): `snapshot-as-volume-chain 1`, a snapshot renames the image and
  puts a new overlay on top of it. Proxmox VE makes each overlay with the preallocation of the
  storage, so `falloc` and `full` are refused with it: each snapshot would reserve the whole
  disk again.

Both worked in the lab on a running VM: taking a snapshot, deleting it while the VM runs,
rolling back, and a live migration with a snapshot.

## Backups

Backups of the guests on a cetrafs datastore through Proxmox VE, `vzdump` in snapshot mode,
ran in the lab; a backup to Proxmox Backup Server goes through the same `vzdump` run.

Veeam and Commvault see a directory storage. That type is on both vendors' lists of supported
storage types. Veeam Backup & Replication 13.2 ran in the lab against a cetrafs volume
mounted with `nofilelock` and given to Proxmox VE as a directory storage: it backed up a
running VM in HotAdd mode and restored it as a new VM onto the same storage. The restored
image read back the same from another node, and the thin image stayed thin (129 MiB of
4 GiB, before and after). A snapshot-based backup the way Commvault's agent takes it was
simulated on the same storage, with snapshots inside the qcow2 and as a volume chain: a
Proxmox VE snapshot of the running VM while its guest wrote on, the disk as of the snapshot
read on the VM's node and on another node, the snapshot deleted with the VM running. The
read held the old data, the VM kept its new data, and `qemu-img check` found nothing.
Commvault itself was not run, and neither vendor confirms cetrafs.
A storage of the upstream plugin's type `cetrafs` would be refused by both
as a custom storage type.

## Storages of the upstream plugin

A storage of the type `cetrafs`, made with `pve-storage-cetrafs` outside PegaProx, is
reported (`cetrafs_plugin_storage`) and never changed: PegaProx does not add one, does not
remove one and writes no conf for one. Nodes without the plugin skip its section of
`storage.cfg` (`unsupported type 'cetrafs'`), and its node waits for an unclean registration
in `pvestatd`. The storage heartbeat of PegaProx HA never takes one. To move to a datastore of
PegaProx: stop the guests on it, disable that storage, unmount it on every node (removing its
configuration does not unmount it, and a LUN still mounted refuses the add), remove it in
Proxmox VE, and add the same LUN as a datastore; the volume and its images stay as they are.

## What PegaProx does not do in this version

- **Format a LUN the list cannot show** (one the nodes name under other links, an NVMe
  namespace): run `mkfs.cetra <device> -M <nodes>` by hand on one node, with the LUN mounted
  nowhere. It destroys what is on the device. Before you run it, check on every node that the
  path names the same LUN: the WWID in `/dev/disk/by-id` or in `multipath -ll` must be the one
  of the LUN you mean. `-M` sets how many nodes can ever write to the volume, and a volume
  needs at least one block group (1 GiB) per writing node.
- **Grow** a volume (`growfs.cetra`), **check or repair** one (`fsck.cetra`), defragment
  or relabel it.
- **Change the nodes** of a datastore: remove it and add it again.
- **Install from a peer node** for nodes without internet.
- **Move** datastores or guests from OCFS2 to cetrafs. The two have nothing in common on
  the disk.
- Check the path failure timers, set `stale_secs`, or change the aio of guest disks.
- Guard a VM start the way the OCFS2 VM start guard does
  ([Live migration](#live-migration-and-a-guest-started-twice)).

## Guest disks and aio

Give disks on a cetrafs datastore `aio=io_uring` (the Proxmox VE default) or `aio=native`,
never `aio=threads`. With threads QEMU writes a disk out of order, and its image ends up
with about one extent per MiB written. Reads are no slower for it, but such an image
reaches the extent limit of a file at roughly 170 to 240 GiB, and writes that allocate
fail from then on.

## Live migration and a guest started twice

Every node mounts with `nofilelock`. Without it cetrafs lets only one node at a time open an
image for writing, and a live migration fails: the target opens the image while the source
still has it open. With `nofilelock`, cetrafs no longer keeps a second node off an image:
byte-range locks (fcntl) stay on their own node, and QEMU on Proxmox VE takes no image lock
of its own on any storage.

So what keeps two nodes from running the same guest is Proxmox VE: a guest's config
belongs to one node, and only that node starts it; HA moves the config only after the node
is fenced. cetrafs does not.

**HA for guests on cetrafs: use the HA of Proxmox VE.** Its watchdog fences a node that
lost the cluster before its guests start elsewhere; in the lab the guest started on the other
node 135 s after the crash, after cetrafs had fenced the crashed node's share, and none of
its writes was lost. The HA of PegaProx goes on with a recovery when a hardware fence did not
answer, and on cetrafs nothing else would keep the lost node off the images. A cetrafs
datastore is never the storage heartbeat of PegaProx HA either: an experimental filesystem is
no evidence that a node is gone.

There is no VM start guard for cetrafs as there is for OCFS2. `flock` is the one lock that
does reach every node under `nofilelock`, and it is mandatory there: while one node holds
it, every other node fails to open the file at all. A guard on the running node would also
keep the target of every live migration from opening the image.

## Tested in the lab

On Proxmox VE 9.2 and 9.3 nodes with the 7.0 kernels, cetrafs 0.11.1, an iSCSI LUN:

- the install with its gcc and half-configured cases, the key check, a node without
  internet (`key-fetch-failed`), the CAW check and the status script against real nodes;
- two nodes on one volume: coherent data and metadata across nodes at each open for what
  the writing node flushed or closed (what a running writer keeps open without a flush
  showed on the other node after 23 to 37 s), live migration, the crash of a node (the
  survivor takes its share over; the crashed node waits 120 s for its own row before it
  mounts again); a buffered reader that keeps a file open gets one stale read after the
  other node wrote, the next read is current;
- the datastore routes of this version against two nodes: the status, the node scripts,
  the add and its refusals (node scripts missing, no device, the id taken, the LUN mounted
  already), the remove refused while a guest, its volume and its HA resource use the
  datastore, refused while a mount stays busy (units and storage back up), and the remove;
- three crashes of a node with a guest running on the datastore: the unit mounted after
  its 120 s watch while `pvestatd` went on, guests and HA started after it, the status
  showed `cetrafs_mount_waiting`; with HA the guest came back on the crashed node when it
  returned before the fence, and on the other node (135 s after the crash, after the
  cetrafs fence) when it stayed out; none of the guest's writes was lost, flushed or not,
  and `fsck.cetra` found the volume clean afterwards, with leaked blocks;
- the path of one node cut (one iSCSI path, no multipath) with a guest writing: with
  `replacement_timeout` 5 s the first I/O error, 6 s after the cut, stopped the mount
  (`stopped: error`) and it stayed stopped when the path came back after 25 s; with the I/O
  queued, a stall of 30 s was ridden out (the guest's write waited, nothing was lost, no
  other node acted); a stall past the lease stopped the mount 106 s after the last renewal
  (`stopped: lease`), a write after that failed at once, and the last I/O of the node
  reached the LUN 23 s before the other node took its share over; what the guest had
  flushed was all there, what it wrote after its last flush read as zeros once the node had
  mounted again; the other node wrote on without an error; the status said
  `cetrafs_mount_stopped` with the reason, and during the stall `cetrafs_mount_hung`;
- a reboot into a new kernel (7.0.2 to 7.0.14): installed without its headers, the status
  said `cetrafs_next_kernel_unsupported` (`not_built`) before the reboot; booted anyway, the
  unit failed with "the cetrafs module could not be loaded", the node and its guests came up
  without the datastore, and the status said `cetrafs_module_missing` and
  `cetrafs_mount_missing`; the headers installed afterwards built nothing until `dkms
  autoinstall -k`, then the unit mounted at once; with the module built, the unit mounted
  9.4 s after the next boot;
- dm-multipath over the LUN's two iSCSI sessions on two nodes, a path taken away by the SCSI
  state of its device (OCFS2 on the same sessions untouched):
  - one of two paths down for 60 s: the map went on the other path within a second; 195
    writes, none failed, the longest took 0.03 s;
  - both down for 75 s with the default 30 s of queueing: the first write failed after 30 s,
    and 98 writes failed in all. The mount stayed (`fenced: no`, `stopped: none`), and writes
    went on 5 s after the paths came back;
  - the same with 90 s of queueing: no write failed, the longest waited 81 s;
  - the status said `cetrafs_mount_hung` while the I/O queued, and the paths are read from the
    map since. `fsck.cetra` found the volume clean afterwards;
  - the dialog in the Modern layout on the map: the install with `force` held the default
    headers of a node behind the repository, and the CAW check and the add ran;
- a kernel and its headers in one apt run (an older kernel than the running one, so the
  boot default stayed): apt set up the headers first, and the kernel's own setup built and
  installed cetrafs for it, before any reboot;
- the Add Storage dialog in a browser against two nodes: the install without `force`
  (`already_installed`, the node scripts sent, the note on the missing default headers under
  each node) and with it (a node without internet said `key-fetch-failed` in words), the
  CAW check, the add (6 s, mounted on both nodes, the status read it back) and the remove
  (4 s, unmounted on both nodes, storage, units and confs gone); `fsck.cetra` found the
  volume clean afterwards. On a node whose kernel was behind the repository the default
  headers brought the newer kernel along (the kernel meta package upgraded, the kernel
  installed); since then the install simulates first and holds them;
- cetrafs mounted by hand with `nofilelock` and given to Proxmox VE as a directory storage,
  in both snapshot modes: snapshots of a running VM, delete while running, rollback,
  `vzdump` in snapshot mode, live migration with a snapshot;
- Veeam Backup & Replication 13.2 on that directory storage: a backup of a running VM and a
  full restore to a new VM; a snapshot-based backup as Commvault's agent takes it,
  simulated in both snapshot modes;
- the guided add in a browser against two nodes, on a LUN of 40 GiB seen over two iSCSI paths
  without multipath:
  - the LUN list (in about 1 s): `blocked` (`mounted` on each node) while a volume was mounted
    by hand, `cetrafs` with its UUID and label once it was not, `empty` once its first 16 MiB
    were zeroed; the warning that two paths without multipath have no failover on each node;
  - the format refused over the volume (`cetrafs_lun_not_empty`, nothing written), and refused
    by the check on the node for 4 KiB of data in the last 16 MiB that no tool calls a
    signature (`tail: not zero`, nothing written);
  - the CAW check, then the format: 3.2 s, the new volume read back on both nodes with the
    same device behind its UUID; the add (5.6 s, mounted on both, both nodes in the cluster
    file); the four tabs of the view (a disk with `aio=threads` named in Guests); the remove
    (4.1 s, unmounted on both, units and confs gone, the volume kept on the LUN);
  - what this run found and what changed since: the dry run says its counts as `ZGs: 16,
    BGs: 39`, which PegaProx did not read, and the format took `-M` from the nodes the cluster
    had, so no node added to the cluster later could have mounted the volume; the storage list
    knew the datastore only after a status read; the advice for the default headers named a
    node without cetrafs;
  - a second run with those changes: the format took `-M 39` from the 39 block groups the dry
    run counted (the node table of the volume holds 39 nodes) and answered `max_writers` 39;
    the wizard added that volume without a format; the storage list marked the datastore
    before a status read, and the Kernels tab gave no headers advice for the node without
    cetrafs.

Not run in the lab yet: Fibre Channel (the lab has no FC), and a kernel update through the
meta packages (the lab run named the kernel and its headers).

## Next to OCFS2

What PegaProx does with each, in this version:

| | cetrafs | OCFS2 |
|---|---|---|
| State in PegaProx | highly experimental, not for production | off by default, see [the OCFS2 guide](ocfs2.md) |
| How the nodes coordinate | atomic COMPARE AND WRITE on the LUN | o2cb: a lock manager over the network and a disk heartbeat |
| Kernel module | out of tree, built by DKMS for 7.0 to 7.3 | in the Proxmox VE kernel |
| Storage in Proxmox VE | a directory storage on a mount the node units of PegaProx keep | the same |
| Nodes | as many as the volume was made for | 3 to 8 nodes per domain |
| Format | from the LUN list, with the guards of the OCFS2 format | a planned job in PegaProx |
| Grow, check | by hand | planned jobs in PegaProx |
| Status | read on demand | a background look every 5 minutes |
| VM start guard | none (flock would stop live migrations) | on by default |
| aio of guest disks | io_uring or native, never threads | native (threads where the cache mode is not a direct one): io_uring fails there over multipath |
