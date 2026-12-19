# cetrafs storages (highly experimental)

> **Highly experimental.** cetrafs support in PegaProx is highly experimental and **not
> recommended for production use**. cetrafs itself is young, has one author, and its kernel
> module is built out of tree. PegaProx has not run any of what this page describes on real
> nodes yet ([Not run in the lab yet](#not-run-in-the-lab-yet)). Keep backups of everything
> on a cetrafs storage on other storage.

## Contents

- [What cetrafs is](#what-cetrafs-is)
- [Requirements](#requirements)
- [What PegaProx does](#what-pegaprox-does)
- [What PegaProx does not do in this version](#what-pegaprox-does-not-do-in-this-version)
- [Guest disks and aio](#guest-disks-and-aio)
- [Live migration and a guest started twice](#live-migration-and-a-guest-started-twice)
- [Not run in the lab yet](#not-run-in-the-lab-yet)
- [Next to OCFS2](#next-to-ocfs2)

## What cetrafs is

cetrafs is a clustered shared-disk filesystem for Linux, built for VM disk images on one
shared LUN, in the way VMFS serves ESXi. Every node of a Proxmox VE cluster mounts the same
iSCSI or Fibre Channel LUN at the same time. The nodes agree on who owns what through atomic
SCSI COMPARE AND WRITE (CAW) on the LUN itself: there is no lock manager and no network
between the nodes for the filesystem.

It comes in three packages from its own signed apt repository:

| Package | What it holds |
|---|---|
| `cetrafs-dkms` | the kernel module as source, built by DKMS for each kernel |
| `cetrafs-tools` | `mkfs.cetra`, `fsck.cetra`, `growfs.cetra`, `caw-probe.cetra` and the other tools |
| `pve-storage-cetrafs` | the Proxmox VE storage plugin: the storage type `cetrafs` |

The plugin marks every cetrafs storage as shared and always mounts it with the option
`nofilelock` (see [Live migration](#live-migration-and-a-guest-started-twice)). Each
storage is one LUN, given either as a device path (`cetrafs-device`) or as a LUN of a
Proxmox VE iSCSI storage (`base`). It holds qcow2 and raw images, so snapshots of qcow2
disks work as on a directory storage.

A fourth package, `pve-storage-cetrafs-ui`, adds the type to the Proxmox VE web interface
by patching `index.html.tpl` of pve-manager. PegaProx never installs it; the status shows
whether a node has it.

## Requirements

**Proxmox VE 9.** The suite of the repository is trixie, the Debian 13 that Proxmox VE 9
is built on.

**A kernel of 7.0 to 7.3 on every node of the storage.** DKMS builds the module only for
these kernels and skips every other one. A node that boots another kernel has no cetrafs
and cannot mount the storage. Keep the running kernel pinned until DKMS has built cetrafs
for the next one:

```
proxmox-boot-tool kernel pin <the running kernel>
dkms status -m cetrafs        # installed for the new kernel? then move the pin
```

DKMS can only build for a kernel whose headers are installed. PegaProx installs the
headers of the running kernel; for the kernels that come with updates, the package
`proxmox-default-headers` follows the default kernel.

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

**Stable device paths.** Every node has to see the LUN under the same path:
`/dev/disk/by-id/wwn-...`, `scsi-...`, `dm-uuid-mpath-...`, `dm-name-...` or
`/dev/mapper/<name>`. Kernel names such as `/dev/sdX` or `/dev/dm-N` differ between nodes
and boots; PegaProx refuses them, and so does the plugin.

**The plugin on every node.** A node without `pve-storage-cetrafs` skips the cetrafs
sections of `storage.cfg` (`unsupported type 'cetrafs'`) and cannot use the storage.
Install it on all nodes before you add a storage.

## What PegaProx does

Everything below is in the API; the routes are Proxmox VE only and never open to an account
confined to pools or single guests.

| Route | Permission |
|---|---|
| `GET /api/clusters/{cluster_id}/storage/cetrafs/status` | `storage.view`; kernels, versions, devices and errors only with `cluster.admin` |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/install` | `admin.settings`; another repository or key only for a global admin |
| `POST /api/clusters/{cluster_id}/storage/cetrafs/caw-probe` | `admin.settings` |
| `POST /api/clusters/{cluster_id}/datacenter/storage` with type `cetrafs` | `storage.create` |

The install, the CAW check and the storage create all want `experimental_ack: true` in
their body. Without it they answer 409 with `error_code` `cetrafs_experimental_needs_ack`
and do nothing.

### Install

PegaProx installs on every online node of the cluster, or on the nodes you list, at most 8
at a time. On each node it:

1. refuses a node that is not Proxmox VE 9 or later, or whose running kernel is not 7.0 to
   7.3: nothing is installed there (`kernel-unsupported`);
2. answers `already_installed` when the three packages are there, the plugin file is in
   place and DKMS built cetrafs for the running kernel (unless `force` is set);
3. refuses when another apt source names cetrafs already (two sources of one repository
   with different keys stop every `apt-get update` of the node): remove it first;
4. fetches the signing key over HTTPS and checks that it is exactly one key with the pinned
   fingerprint `55B3 4570 3869 995C B9BE 8FD7 3891 1A78 339C 4A37`, **before** any keyring
   or apt source is written;
5. writes the key into its own keyring and a signed deb822 source (`trixie main` of
   `https://cetrafs.com/apt-registry`); never an unsigned one;
6. installs the headers of the running kernel when they are missing (`headers-missing`
   when apt has none) and gcc when the node has no compiler (dkms only recommends one), then
   `cetrafs-dkms`, `cetrafs-tools` and `pve-storage-cetrafs`, without recommends;
7. checks that DKMS built cetrafs for the running kernel (`dkms-build-failed` otherwise)
   and that the plugin file is there, and restarts pvedaemon and pveproxy in place (a
   reload, as Proxmox VE's own updates do, so running tasks of the node go on).

When the DKMS build fails, the package is left half-configured, and every later apt run of
the node would stop on it. So the install removes `cetrafs-dkms` again (the tools and the
plugin stay) and sends the first error lines of the build's `make.log` with
`dkms-build-failed`. Fix the cause and install again.

It does not load the module. The mount of a storage loads it. Every install is in the
audit log with the repository and the key fingerprint. A global admin can install from
another repository (a mirror) or with another key; a key of its own needs its fingerprint
(`key_fingerprint`, 40 hex digits).

### Status

One read-only login per online node, at most 8 at a time and one read per cluster at a
time. It reads the packages, the apt source and keyring, `dkms status -m cetrafs`, whether
the module is loaded with its version and `stale_secs` and `hb_interval_secs`, the plugin
file, what the node boots next (the same reader as the OCFS2 kernel checks), and per
cetrafs mount the `fenced`, `stopped` and `corruptions` lines of
`/proc/fs/cetrafs/<dev>/info`. It never reads the device itself: with `queue_if_no_path`
such a read can hang. The cetrafs storages come from the cluster API and from
`storage.cfg` on the nodes, which still names a storage the API leaves out when its node
has no plugin.

What could not be read is listed under `unknown` and never counts as fine. The items:

| Code | Severity | When |
|---|---|---|
| `cetrafs_experimental` | info | cetrafs is there at all: a storage, a package or the plugin on a node |
| `cetrafs_kernel_unsupported` | critical | a node of a storage runs a kernel outside 7.0 to 7.3 |
| `cetrafs_next_kernel_unsupported` | warning | a node of a storage boots a kernel next that is outside 7.0 to 7.3 (`reason` `outside_range`) or that DKMS has not built cetrafs for (`not_built`) |
| `cetrafs_module_missing` | critical | a node of a storage has the module neither loaded nor built for its running kernel |
| `cetrafs_plugin_missing` | warning | a node of a storage has no plugin (a node outside every storage's node list needs none) |
| `cetrafs_mount_stopped` | critical | a mount says `fenced: yes`; `reason` is what its `stopped:` line names (lease, fenced, error, device_gone, corruption, manual) |
| `cetrafs_corruptions` | critical | a mount counts corruptions above 0 |

The nodes of a storage are the ones its `nodes` option names, or all of them. A disabled
storage counts for no node.

### CAW check

`caw-probe.cetra` asks the module whether a device offers atomic COMPARE AND WRITE, the
same way a mount finds out. PegaProx runs it on one node for one device: it loads the
module first when it is not loaded (`module-missing` when that fails), then runs the
probe. The answer is `caw` `yes` (several nodes may mount it), `no` (one node only) or
`unknown` (the probe could not tell: no answer from a path, no device, no module), with
the probe's own lines. Nothing is written to the device. Because this loads an out-of-tree
module into the kernel of the node, it wants `admin.settings`.

### Add the storage

The storage create of the datacenter takes type `cetrafs` with exactly one of
`cetrafs-device` (a stable path as above) and `base` (a LUN of an iSCSI storage,
`<storage>:<volume>`), plus `experimental_ack: true`. `path` is optional
(`/mnt/pve/<storage>` by default), as are `options`, `nodes` and `content`. The
acknowledgement stays with PegaProx and never reaches Proxmox VE; `shared` is left out,
since the plugin marks the storage shared itself.

PegaProx treats a cetrafs storage as shared file storage, like NFS or CephFS: for HA, for
migrations and their checks (qcow2 snapshots go along), for the backup listings and for
the ESXi migration. For the heartbeat files of PegaProx HA it takes a cetrafs storage
only when there is no other shared filesystem.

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
| `headers-missing` | Apt has no kernel headers for the running kernel, which the DKMS build needs. |
| `headers-install-failed` | The kernel headers could not be installed. |
| `apt-install-failed` | Apt-get install failed. |
| `dkms-build-failed` | DKMS did not build cetrafs for the running kernel. |
| `plugin-missing` | The storage plugin file is missing after the install. |
| `no-temp-dir` | No temporary directory on the node. |

And from PegaProx itself, for a node it got no script answer from:

| `error_code` | Meaning |
|---|---|
| `offline` | Proxmox VE lists the node as offline; nothing was tried. |
| `no_login` | No SSH login to the node; `error` says why. |
| `timeout` | No answer within the time budget; the install may still be running there. |
| `not_started` | The time budget ran out before the node had its turn; nothing ran there. |
| `unexpected` | The script ended without a result line; `error` gives its exit code. |

The CAW check answers one of these when it could not run the probe:

| `error_code` | Meaning |
|---|---|
| `no-device` | No device reached the node. |
| `device-path` | The device path was refused on the node. |
| `device-missing` | The node has no block device at that path. |
| `tools-missing` | Caw-probe.cetra is not installed on the node (cetrafs-tools). |
| `module-missing` | The cetrafs module could not be loaded on the node. |

Every route answers 409 with `cetrafs_experimental_needs_ack` where it needs the
acknowledgement and did not get it, and 409 with `cetrafs_read_busy`,
`cetrafs_install_busy` or `cetrafs_caw_busy` while the same kind of run is going on for the
cluster. An install also waits for the nodes an earlier one still runs on, and names them
in `nodes`.

## What PegaProx does not do in this version

- **Format a LUN.** Run `mkfs.cetra <device>` by hand, on one node, with the LUN mounted
  nowhere. It destroys what is on the device. Before you run it, check on every node that
  the path names the same LUN: the WWID in `/dev/disk/by-id` or in `multipath -ll` must be
  the one of the LUN you mean.
- **Grow** a volume (`growfs.cetra`), **check or repair** one (`fsck.cetra`), defragment
  or relabel it.
- **Move** datastores or guests from OCFS2 to cetrafs. The two have nothing in common on
  the disk.
- Check the path failure timers, set `stale_secs`, or change the aio of guest disks.
- List guest disks with `aio=threads` on a cetrafs storage.
- Guard a VM start the way the OCFS2 VM start guard does.

## Guest disks and aio

Give disks on a cetrafs storage `aio=io_uring` (the Proxmox VE default) or `aio=native`,
never `aio=threads`. With threads QEMU writes a disk out of order, and its image ends up
with about one extent per MiB written. Reads are no slower for it, but such an image
reaches the extent limit of a file at roughly 170 to 240 GiB, and writes that allocate
fail from then on.

## Live migration and a guest started twice

The plugin mounts every cetrafs storage with `nofilelock`. Without it cetrafs lets only one
node at a time open an image for writing, and a live migration fails: the target opens the
image while the source still has it open. With `nofilelock` cetrafs no longer keeps a
second node off an image, and the byte-range locks QEMU takes on its images stay on their
own node.

So what keeps two nodes from running the same guest is Proxmox VE: a guest's config
belongs to one node, and only that node starts it; HA moves the config only after the node
is fenced. cetrafs does not. This is how it should work; it has not been confirmed in the
lab yet.

## Not run in the lab yet

None of this has run on real nodes with PegaProx so far:

- the install on Proxmox VE 9 nodes, the DKMS build and every refusal of the install
  script (a wrong fingerprint, missing headers, another source)
- the status against real `dkms status` lines, a real `/proc/fs/cetrafs/<dev>/info` and a
  stopped or fenced mount
- the CAW check on an array with and without COMPARE AND WRITE
- a storage added through PegaProx, with `cetrafs-device` and with `base`
- live migration, HA recovery and a guest that must not start twice
- PegaProx HA heartbeat files on a cetrafs storage
- path loss and the timers above
- a reboot into a new kernel, with and without a DKMS build for it

## Next to OCFS2

What PegaProx does with each, in this version:

| | cetrafs | OCFS2 |
|---|---|---|
| State in PegaProx | highly experimental, not for production | off by default, see [the OCFS2 guide](ocfs2.md) |
| How the nodes coordinate | atomic COMPARE AND WRITE on the LUN | o2cb: a lock manager over the network and a disk heartbeat |
| Kernel module | out of tree, built by DKMS for 7.0 to 7.3 | in the Proxmox VE kernel |
| Storage in Proxmox VE | type `cetrafs` from its own plugin | a directory storage on a mount the node units of PegaProx keep |
| Nodes | as many as the volume was made for | 3 to 8 nodes per domain |
| Format, grow, check | by hand | planned jobs in PegaProx |
| Status | read on demand | a background look every 5 minutes |
| aio of guest disks | io_uring or native, never threads | native (threads where the cache mode is not a direct one): io_uring fails there over multipath |
