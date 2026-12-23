# OCFS2 shared datastores for Proxmox VE

An OCFS2 datastore is a cluster filesystem on a whole shared LUN that every node of a
domain mounts at the same time. Proxmox VE uses it as a shared directory storage: qcow2
disks that stay thin on the array, snapshots, live migration and HA between the nodes of
the domain. A **domain** is one o2cb cluster: 3 to 8 nodes of one Proxmox VE cluster that
see the same LUNs over iSCSI or Fibre Channel through dm-multipath.

PegaProx sets a domain up, adds and removes its datastores, nodes and heartbeat regions,
grows and checks its filesystems, takes nodes through maintenance and watches all of it.
Every change is planned first: PegaProx reads the nodes, shows what it would do and where,
and runs the change as a job only after you agreed to exactly that plan. What a node needs
at boot lives on the node itself: units that log in to the SAN, start o2cb, mount the
datastores before HA and the guests start, and keep HA away from a node whose datastores
are missing. A node boots and runs its datastores without PegaProx.

It is **off by default**. Nothing is written to a node and no LUN is formatted until an
administrator turns the switch on ([Switch it on](#switch-it-on)). Reading and watching
work with the switch off.

**Support.** Proxmox VE neither ships nor documents OCFS2. The Proxmox VE repositories
carry no OCFS2 packages; ocfs2-tools comes from Debian. Ask your Proxmox support whether it
covers nodes that run OCFS2.

**Where.** The panel is in the Corporate Redesigned layout under **Datacenter > OCFS2**, a
section of its own after Storage. The other layouts show a line that says where it is. The
switches are in **Settings > Server**, in the OCFS2 block.

**Never do these by hand** on a domain node. Each one is a way to lose data or fence nodes,
and PegaProx has a planned way for all of them:

- no `mount` of a datastore before its fstab line and units exist (the shutdown order is
  then wrong), no `umount -l` or `-f`, no `fuser -k`, no `systemctl stop o2cb`;
- no edits of `/etc/ocfs2/cluster.conf`, `/etc/default/o2cb`, the files in
  `/etc/pegaprox/ocfs2/` or the fstab line of a datastore (putting back an identical copy
  of cluster.conf from a healthy node is the one exception,
  [A node does not mount](#a-node-does-not-mount));
- no `o2cb add-heartbeat`, `o2cb remove-heartbeat` or `o2cb.init`: they exit 0 even when
  nothing happened (`o2cb.init offline` on a node that came back inside the dead time is the
  one exception, [A node came back inside the dead time](#a-node-came-back-inside-the-dead-time));
- no `fsck.ocfs2 -F`, no `mkfs.ocfs2 --force`, no `tunefs.ocfs2`;
- no extra iSCSI interfaces;
- no start of a guest on another node without a confirmed stop or fence of the node it ran
  on.

## Contents

- [Before you start](#before-you-start)
- [Tested versions](#tested-versions)
- [What the lab covered](#what-the-lab-covered)
- [How it works](#how-it-works)
- [Heartbeat regions](#heartbeat-regions)
- [The dead time](#the-dead-time)
- [Kernel checks](#kernel-checks)
- [Switch it on](#switch-it-on)
- [Install and update](#install-and-update)
- [Set up a domain](#set-up-a-domain)
- [Datastores](#datastores)
- [Day-to-day operation](#day-to-day-operation)
- [Permissions](#permissions)
- [Status codes](#status-codes)
- [Why a LUN is refused](#why-a-lun-is-refused)
- [Messages of the node units](#messages-of-the-node-units)
- [Runbooks](#runbooks)
- [Limits](#limits)
- [Compared with VMFS](#compared-with-vmfs)
- [Known Proxmox VE issues](#known-proxmox-ve-issues)
- [Downgrading or removing PegaProx](#downgrading-or-removing-pegaprox)
- [API](#api)

## Before you start

### Proxmox VE and the nodes

- **Proxmox VE 9.0 or later** on every domain node. An older or unknown version is refused
  (`pve_version_too_old`, `pve_version_unknown`).
- **A kernel with the OCFS2 modules** (ocfs2, ocfs2_stack_o2cb and the modules they load).
  A node without them is refused (`kernel_module_missing`); a newest installed kernel
  without them is a warning (`newest_kernel_module_missing`), because the node could not
  mount after a reboot into it.
- **`hostname -s` is the node name** Proxmox VE uses (`hostname_mismatch`).
- **No other o2cb cluster** on the node: no `/etc/sysconfig/o2cb`
  (`sysconfig_o2cb_present`), no running o2cb cluster (`o2cb_cluster_active`), no
  cluster.conf of another cluster (`cluster_conf_other_cluster`), and TCP port 7777 free
  (`port_7777_in_use`).
- **3 to 8 nodes per domain**, and in this version one domain per Proxmox VE cluster. Two
  nodes are refused: a split fences both sides. o2cb decides its own quorum in the kernel
  (o2quo), apart from Corosync, and at an even split the half with the lowest o2cb number
  stays. A QDevice only adds a vote to Corosync, and in a 1:1 split QNetd gives it to the
  node that reaches it, which can be the other one: then the node that keeps OCFS2 has no
  Proxmox VE quorum and the HA watchdog fences it where HA guests run, while o2quo fences
  the other. A third node with access to the LUNs, even one without guests, gives both
  stacks the same majority. Four are the better start, because with three the maintenance
  of one node leaves no room for a failure (`domain_three_nodes`). An even count is a
  warning (`domain_even_size`): when half of the nodes lose the other half, the half with
  the lowest o2cb number keeps running.

### SAN, LUNs and multipath

- **Whole LUNs only.** No partition table, no LVM, no filesystem. PegaProx formats only an
  empty LUN and has no override: a LUN that held something is cleared on the array first.
  Before it formats, PegaProx reads the first and last 16 MiB and 256 samples of 1 MiB,
  the signatures, the holders and the SCSI-3 registrations, on every node and again in the
  same node step right before `mkfs`. `mkfs.ocfs2` overwrites an LVM physical volume
  without asking, so these checks are the guard, not its prompt.
- **Every LUN is a dm-multipath map** on every domain node, with at least 2 active paths
  when a datastore is created (`lun_single_path`), the same size and the same vendor,
  model and serial everywhere (`lun_size_differs`, `lun_identity_differs`).
- **Map names do not matter.** PegaProx finds every LUN by its WWID
  (`/dev/disk/by-id/dm-uuid-mpath-<wwid>`), so `user_friendly_names yes` works as well as
  `no`.
- **LUN masking** on the array to exactly the domain nodes is the only sure protection
  against another host writing to a LUN. The checks catch most foreign use, not all of it
  (`deep_masking` says so in every deep check).
- **multipath.conf**: blacklist everything and list the WWIDs of the domain as
  exceptions. Write it before installing multipath-tools: its first start then never
  touches other LUNs. When Proxmox VE manages multipath.conf itself, PegaProx warns
  (`multipath_managed_by_pve`) and names the LUNs missing from its list
  (`wwid_not_in_pve_allowlist`, `heartbeat_lun_not_in_pve_allowlist`).
- **iSCSI**: never create extra iSCSI interfaces on a node (`iscsi_extra_iface` refuses).
  Proxmox VE's own iSCSI storage logs in over every interface record after a reboot, so
  LUNs it uses without multipath suddenly have two paths; in the lab a shared volume group
  vanished from a node that way. Create node records with the portal group
  (`iscsiadm -m node -p <ip>:<port>,1 ...`): a record without it is one file, and the
  record for a second path silently replaces the first. Several sessions to one target
  whose LUNs are no multipath maps are refused (`iscsi_multi_session_without_multipath`).
- **Fibre Channel and NVMe over Fabrics** through dm-multipath are allowed and not tested
  in the lab.
- **Path timeouts** decide the dead time ([The dead time](#the-dead-time)). The plan shows
  the path budget it worked out.

### Network

- o2net, the cluster network of OCFS2, runs on **Corosync link 0**, IPv4, and listens on
  **TCP port 7777** between the domain nodes. A missing, non-IPv4 or foreign link 0
  address is refused (`link0_missing`, `link0_not_ipv4`, `link0_not_on_node`). A link 0
  on a single NIC is a warning (`link0_single_nic`): one NIC failure fences that node. A
  second Corosync link is a warning too (`corosync_second_link`): o2net does not use it,
  so a failure of link 0 fences the node while Corosync stays up.
- PegaProx keeps an IPSet `pegaprox-ocfs2-<cluster>` with the o2net address of every
  domain node and a cluster firewall rule that lets TCP 7777 in from it, also while the
  firewall is off. Switching the firewall on without that rule would cut o2net and fence
  every node. PegaProx refuses to switch the cluster firewall on while the rule is
  missing (`OCFS2_FIREWALL_RULE_MISSING`); the Proxmox VE GUI does not stop you.
- Never change the link 0 address or the name of a domain node.

### PegaProx

- The switch `ocfs2_enabled` is set by an administrator whom no tenant and no cluster list
  limit ([Switch it on](#switch-it-on)).
- Every OCFS2 route needs the whole cluster: a grant on a pool or a guest is not enough,
  and portal-only users are refused ([Permissions](#permissions)).
- In a PegaProx HA group, writes run on the active instance only. A standby forwards the
  reads and refuses every write.

## Tested versions

Measured on three nested Proxmox VE nodes with a virtualized iSCSI array that compresses
zeros. Real hardware differs. Times of behaviour (pauses, fences, evictions) are given as
measured; speed figures only as ratios between two setups on the same lab.

<!-- tested-matrix -->
| Part | Needed | Ran in the lab |
|---|---|---|
| Proxmox VE | 9.0 or later | 9.2.2, 9.2.25 and 9.3.1, mixed in one domain |
| Kernel | a Proxmox VE kernel with the OCFS2 modules | 7.0.2-6, 7.0.6-2, 7.0.14-26 and 7.0.14-30, mixed in one domain, crash and journal replay included; PegaProx ships no tested kernel in this version |
| ocfs2-tools | from Debian | 1.8.8-3 |
| multipath-tools | | 0.11.1-2 |
| sg3-utils | | 1.48-3+pmx3 |
| open-iscsi | | the version of the Proxmox VE nodes above |
| QEMU | | pve-qemu-kvm 11.0 and 11.1.3-4 |
| Array | whole LUNs, a stable WWID, 2 or more paths; an array that does not answer SCSI-3 registration queries is taken with a warning (`deep_pr_unsupported`) | a virtualized iSCSI target, two portals |
| Fibre Channel, NVMe over Fabrics | through dm-multipath | not tested |
<!-- /tested-matrix -->

PegaProx keeps a list of kernels OCFS2 ran on, which an administrator extends
([Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates)),
and a kernel check rates a kernel for your own cluster ([Kernel checks](#kernel-checks)).
The kernels above ran in the lab, but none went through a kernel check, so none is on the list PegaProx ships.

## What the lab covered

Two kinds of lab runs stand behind this guide: runs with the units PegaProx ships, and runs
by hand on the same nodes that measured how OCFS2 itself behaves. Everything else is
covered by tests with simulated nodes only.

| Covered | How |
|---|---|
| Discovery, LUN list, deep check, preflight and the status loop | against the lab nodes |
| Losing one path of two, a planned reboot, a node crash with an HA guest | with the shipped units |
| Heartbeat on the data LUNs, adding and removing regions while o2cb runs | by hand |
| One region LUN of four gone, and coming back | by hand |
| A node crash: which writers on the other nodes wait, and how long | by hand |
| All paths of one node down | by hand |
| Space allocation modes, the cost of writing new space, reflink, discard and fstrim | by hand |
| Snapshot pauses inside the qcow2 and as volume chains | with Proxmox VE |
| Direct writes that grow a file: the lost write and the old data, and which disk layouts avoid it, also on disks Proxmox VE made with `off` (one write lost) and with `metadata` (none) | by hand, with QEMU |
| io_uring failing on OCFS2 over multipath | with QEMU |
| Backups: Veeam Backup & Replication 13.2 backing up a running VM and restoring it as a new VM; a snapshot-based backup the way Commvault's agent takes it, simulated (Commvault itself not run), with `aio=native` and, failing, on io_uring | with Veeam; the simulation with Proxmox VE and QEMU |
| Booting another kernel once with a one-time pin, and back to the pinned one | by hand, on one node |
| A crashed node removed as dead, that node back with its old files and cleaned up, a node added (once with TCP 7777 blocked, once with PegaProx killed half way and the add finished after the restart) | with the node jobs |
| A LUN grown on the array, rescanned with the maps resized node by node, and the datastore grown online under writers and under fio on every node; a `tunefs.ocfs2` killed half way, finished by the next Grow, and the filesystem check after a grow; the grow refused with one path down | with the rescan and grow jobs |
| A change of the dead time to fast (50 s) and back, every datastore away 36 to 47 s per node; with the datastores busy the job stopped at the unmount and rolled back | with the node jobs |
| The drive fix setting `werror=stop,rerror=stop` on the disks of a running VM, which QEMU took at its stop and start | with PegaProx |
| The local alloc window of each node in df, and the fill level below the limit | by hand and with PegaProx |
| A datastore filled to its fill limit and to 100 %: the lock, the 409 of every guest route, a guest paused at ENOSPC with pause on error and resumed, and an evacuation of a running VM | with PegaProx |
| The image lengths the status reads: a thin disk named as growing (`images_growing`, a warning, critical with its guest running), its storage set to `metadata` through the datastore options, and the disk extended in place with its guest stopped, after which the item cleared | with PegaProx, the extension by hand |
| Subcluster disks made by PegaProx: made on the node, read back with 128 KiB clusters and subclusters at their full length, and attached; the cost of their first writes against disks Proxmox VE made | with PegaProx |
| An internal snapshot of a `metadata` disk: the image grew past its preallocated length | with Proxmox VE and QEMU |
| Node scripts 3 to 9, 11 and 12, each through the update job in 11 to 15 s with nothing remounted, and a node with one of its two portals gone logging in again by itself (`pegaprox-ocfs2-retry`) | with the shipped units |
| A domain made on one data LUN and three heartbeat LUNs, the data LUN carrying a region from the start | with the node jobs |
| The region jobs while o2cb runs, with writers on every node: Rebalance to 3, 5 and 4 regions, Release heartbeat LUN, Add heartbeat LUN (a former LUN taken back without mkfs, an empty one formatted) and Repair regions, also with a node down; no write error, the slowest write 81 ms | with the node jobs |
| Region numbers that differ between the nodes: named in the status, brought in line with one reboot per node | with the node jobs and PegaProx maintenance |
| Repair regions with the domain down: every datastore unmounted, o2cb started again with the new regions, the datastores away 42 to 46 s | with the node jobs |
| Check filesystem and repair, offline on every node and back, held through a reboot of the checking node and a restart of PegaProx; a check of a datastore that carries a region; the slots of a datastore raised; a repair that freed six orphan inodes the kernel had refused to delete, the datastore away 23 s per node, and the note on them gone after it, also over a later check and a restart of PegaProx | with the node jobs |
| PegaProx restarted while a job ran: the job ended as interrupted and the datastore came back at the next look | with the node jobs |
| Maintenance of a node: leave and rejoin with an HA guest idle and writing, with a mount held busy and with HA unable to move the guest; a second node refused; the reboot held for an untested kernel | with PegaProx and the shipped units |
| Node crashes with writers on every node: the node evicted 62 to 66 s after, its heartbeat held back after its boot, allocating writes on the others waiting until the journal replay (up to 76 s), overwrites 5 to 13 s at the eviction | with the shipped units |
| A node back inside the dead time: never evicted, the others stood still, the status named it, and a clean stop of its heartbeat ended it within 3 s | with the shipped units, the way out by hand |
| All paths of one node down: it fenced itself and its HA guest ran again with every acknowledged write | with the shipped units, the path loss by hand |
| The paths of one datastore gone on one node: a guest with pause on error paused, was named in the status and went on after Resume; without it the guest got I/O errors and kept every acknowledged write | with PegaProx, the path loss by hand |
| The path budget the status works out (50 s), against a path failover of 15.6 s and I/O held 45.7 s with every path gone | with PegaProx |
| Guest disk timeouts: the check of Linux guests and the set on a guest with a SATA disk, 180 s read back; a Linux guest on VirtIO SCSI through a 68.5 s disk stall without an error | with PegaProx |
| Fast clone: a VM with 8 GiB of data cloned in under 3 s with every extent shared, copy-on-write keeping source and clone apart, six clones writing at once, nodes running clones crashed with no acknowledged write lost, 66 clones of one template started at once with no lock wait over 1 s | with PegaProx |
| Guest TRIM: a qcow2 shrank by the space the guest freed, the data that stayed intact | with PegaProx, the trim in the guest |
| The daily trim: one node trims and the others find it done, a crash during a trim, parts of 8 GiB, a slow part ending the night's run and the next night going on after it | with the shipped units, the slow array by hand |
| Heartbeat writes held at 0.35 and 0.6 of the dead time, on one region and on two at once: the status named a slow write, a hung one and then the fence risk | with the shipped units, the stalls by hand |
| Explain during the dead time after a crash, and a support bundle of three nodes (47 s, no password, key or token in it); a bundle 3 minutes after a node came back from a crash read its journal whole (10.8 s) | with PegaProx |
| A lowered MTU towards the iSCSI portal on one node (`mtu_differs`) | with PegaProx, the route by hand |
| Guest recovery through an API token: a guest paused on error with the paths of its datastore gone on its node, stopped there and running on another node 12 s after the job started, 92 s before the paths came back, with every acknowledged write | with PegaProx, the path loss by hand |
| Write barriers: the write cache every map and path reports, one cache flush per `fdatasync` with `barrier=1` and none with `barrier=0`, what that costs, and a live remount switching them on and off on one node | by hand |
| A config backup restored after the OCFS2 rows of the domain were lost, and the domain taken back from its nodes (Take the nodes' state) with the status as before | with PegaProx |
| Remove everything: both datastores and the domain removed, every node back to the files, units and packages it had before the domain; the LUNs cleared with `blkdiscard` and a new domain made on them, its fourth region added online on a data LUN | with the node jobs |

**Not run in the lab yet** with this version of PegaProx: removing a node that is up (at
three nodes only its refusal ran), rolling updates with the package step and the canary,
the kernel check and the kernel pin guard, and a write barrier remount while guests write.
The sections on them say so again. Covered by
tests only since their last change: the warning while the other nodes wait to evict a
crashed node (the crash in the lab brought no `datastore_hanging`), the size a grow names
from what every node measured, the stop of the SAN unit and the gate at a removal (a create
on nodes a removal had left them active on ran), and a repair that fsck.ocfs2 says failed
inside although it exits 0.

## How it works

### The domain

A domain is one o2cb cluster. Its name is `pp` and 10 random lowercase letters or digits;
you can give it a display name. Each node gets an o2cb number: its Corosync node id when
that is free, at most 254 and never held by a node that left the domain, else the smallest
number that is free and never left. A removed node's number is not handed out again, so a
new host never takes over an old node's heartbeat slot; when only such numbers are left, an
add is refused (`o2cb_numbers_retired`). Every node holds the same
`/etc/ocfs2/cluster.conf`, byte for byte, and `/etc/pegaprox/ocfs2/domain.conf`, which
names the region LUNs, the iSCSI targets to log in and the sha256 of cluster.conf and of
the o2cb configuration the node has to run before it may mount.

### Heartbeat, dead time and fencing

Every node writes a heartbeat to each **heartbeat region** every 2 s. The regions are
global: one set for the whole domain, on LUNs PegaProx chooses
([Heartbeat regions](#heartbeat-regions)). A node that stops writing counts as dead after
the **dead time**, (threshold - 1) x 2 s, and the other nodes evict it: they recover its
locks and replay its journal. The threshold is worked out from the path timeouts
([The dead time](#the-dead-time)).

A node that crashed and heartbeats again inside the dead time is never evicted: with global
heartbeat the others drop it from one region at a time, for about 2 s each while it starts
that region anew, never from all regions at once, so they see no node go down. The lock
manager keeps it as a member with the locks it held, and every datastore stands still on
the others until its heartbeat stops (three times in the lab, once on purpose: 18 min, 3 min and 7 min until it was
stopped by hand; with the same region numbers on every node as well). A clean stop of its
heartbeat evicts it within about a second. So the node bundle holds the heartbeat back
after a boot until the node is up for longer than the dead time and 15 s
([Boot and shutdown](#boot-and-shutdown)); the status names a node the lock manager keeps
that way (`dlm_node_not_evicted`, [A node came back inside the dead
time](#a-node-came-back-inside-the-dead-time)). The kernel behaviour is being reported
upstream.

A node fences itself, that is it reboots at once, when half or more of its quorum
regions stop taking its heartbeat for longer than the dead time, or when the cluster
network leaves it on the smaller side. The kernel decides the second case in
`fs/ocfs2/cluster/quorum.c`, after the o2net idle timeout of 60 s. A fence has to end
in a reboot: PegaProx ships `/etc/sysctl.d/90-pegaprox-ocfs2.conf` with
`kernel.panic_on_oops = 1` and `kernel.panic = 30`. A lab node without them fenced
itself and stayed halted until it was reset by hand, so the status calls a node that
lacks them critical (`panic_sysctl`).

A node also fences itself when JBD2 aborts its journal of a datastore (node bundle 14, switch
`ocfs2_journal_fence`, on by default). The kernel panics an OCFS2 cluster mount when a new
transaction meets an aborted journal, but not when the commit thread is the one that aborts
it: then the mount stays read-write, the node keeps every cluster lock it holds on that
datastore and does not fence while its heartbeat runs on other LUNs, and the other nodes wait
on those locks without limit ([A node aborted its journal](#a-node-aborted-its-journal)).
`pegaprox-ocfs2-jfence.service` follows the kernel log for "Aborting journal on device", and
where the device is an OCFS2 mount with `heartbeat=global` or `heartbeat=local` it fences the
node the way o2cb would: SysRq `b` (a reset), or SysRq `c` (a crash, which ends in a reboot
through the panic settings above) where `fence_method` in configfs says `panic`. Before that it
writes a line to the journal and to the kernel log and leaves
`/var/lib/pegaprox-ocfs2/ocfs2-jfence.marker` (when, the device, the datastore, reset or
panic), flushed to disk, so the status can name the fence after the reboot
(`journal_fence_fenced`). It does nothing else first: no sync, no unmount, no wait, as
whatever touches the dead device hangs. ext4 and the other filesystems print the same JBD2
line, and a local OCFS2 mount (`heartbeat=none`) holds no cluster lock: neither is fenced for.

### The VM start guard

VMFS keeps a VM on one host with its locks on the disk. Proxmox VE keeps a VM on one node
above the disk: the config of a guest belongs to one node in pmxcfs, a node without quorum
starts nothing, and HA recovers a guest only after its node fenced itself, so Proxmox VE
itself never starts a VM on two nodes. On OCFS2 nothing below that did: QEMU locks its images
with `fcntl`, and with the o2cb stack those locks stay on the node that takes them (o2cb has
no cluster lock for them), so a start that goes around Proxmox VE (a guest config moved by
hand off a node that looks dead but still runs the guest) sees no lock and writes the same
images. `flock` is different: on o2cb it goes through the lock manager and every node of the
domain sees it. Node bundle 15 uses that as the second line (switch `ocfs2_vm_start_guard`,
on by default).

Each VM with disks on a datastore gets a hookscript, the snippet
`pegaprox-snippets:snippets/pegaprox-ocfs2-vmlock.sh`. `pegaprox-snippets` is a directory
storage PegaProx makes for the domain nodes (content `snippets`, not shared, on
`/var/lib/pegaprox-ocfs2/hookscripts`), and every node keeps its own copy of the snippet there
from its node scripts (node bundle 16). Root runs the hookscript at every start of the VM, so it
never lies on a datastore: a host that has the LUN mapped outside the cluster, or an array admin,
could change it there and have every node run it. At the start of the VM the snippet runs
`/usr/lib/pegaprox/ocfs2-vmlock` on that node, which starts a holder for the VM
(`pegaprox-ocfs2-vmlock-<vmid>.service`, a unit of its own). The holder opens each image of the
VM read-only and takes `flock` on it, waiting at most 10 s per image, and only then lets the
start go on. Where another node holds an image, the start is refused and the task log names
the images; HA tries again (the status wants a `max_restart` of 2 or more on the datastores
already). Proxmox VE answers the start before that, with its task: PegaProx audits a start it
sends as `vm.start_requested`, follows the task, and audits a refused one as
`vm.start_refused` (a warning) with the guard's line, for whoever asked for it (a user, a
schedule, the start of every guest of a node, its own HA recovery, a failover of a site, the
guest recovery of the datastores); another failed start as `vm.start_failed` with the end of
the task. The task list shows the failed task, and the live view gets the guest's state again. The holder keeps the images while the VM runs here and lets go once its QEMU is gone,
or did not come up within 60 s of the holder letting the start go on; it reads the disks of the VM every 30 s and takes one plugged in
later. Its `flock` does not get in the way of QEMU's own locks.

A live migration does not wait for it: on the target the holder follows. It takes the images
once the config of the VM is on the target and the source let go of them, which it does a
second or two after its QEMU quit. A node that crashed holding an image keeps it until the
others evicted it (the dead time): on two test nodes with a dead time of 60 s the other node
got the lock 63 s after the crash, right after the eviction. A start on another node inside
that time does not get the image: its request for the lock waits for the recovery of the dead
node (in the lab a request that should not wait at all came back only with the eviction, 71 s
after the crash, with "send CREATE LOCK" errors in the kernel log meanwhile). The guard's holder
gives up when its start timeout (10 s per image plus 30 s) runs out first; the hook then looks
at the images itself for 10 s at the most, and refuses the start when they do not answer
(`its images did not answer within 10 s`) or another node holds one. HA's next try after the
eviction goes through. A refusal of the holder stays a refusal even when the other node lets
go right after it, and an image that is there but does not open on the node refuses the start
as well (`cannot be opened on this node`): the holder never lets a start go on without every
image it found. One that is not there yet (Proxmox VE makes a cloud-init drive at the start)
is taken at the holder's next look.

`pegaprox-ocfs2-vmlock.timer` runs a reconcile a minute after the boot and every minute: a
VM that runs on the node without a holder (started before the guard, or without its
hookscript) gets one that adopts it. That holder never refuses or stops anything: an image
another node holds is a VM that runs twice, which it writes down and logs as critical, and the
status names it (`vm_runs_twice`). The reconcile also puts the snippet in place in
`/var/lib/pegaprox-ocfs2/hookscripts/snippets/`, only where root alone can change that directory
and every one above it, and writes it again wherever it is not the same as the one of the node
scripts (`cmp`); the status names a node where it is not in place (`vm_start_snippet_missing`).

Only the VM's own images count (`images/<vmid>/` on a datastore): the base image of a linked
clone and a disk of another VM are shared by design. Containers are not guarded. A VM with a
hookscript of its own keeps it and is not guarded, as Proxmox VE runs one hookscript per VM
(`vm_start_own_hookscript`); call `/usr/lib/pegaprox/ocfs2-vmlock hook <vmid> <phase>` from
yours to guard it, and stop its start where that exits with 3. A node with an older node
bundle, or whose guard fails, starts the VM all the same.

**Guard VM starts** (`POST .../vm-guard`, a plan with the password, cluster.admin and
`vm.config` on each VM) makes the storage `pegaprox-snippets` for the domain nodes (or offers it
on the domain nodes it is not offered on yet), then gives every VM with disks on the datastores
the hookscript where it has none. It needs node bundle 16 on every domain node, as a node
without the snippet could not start a guarded VM; until then the plan leaves the VMs as they are
(`scripts_outdated`). A storage `pegaprox-snippets` that is there already but is not that
directory storage on `/var/lib/pegaprox-ocfs2/hookscripts` for snippets, unshared and enabled,
is refused (`vm_start_guard_storage`): it is not PegaProx's. Only root may set a hookscript, so
PegaProx sets it over its node login (`qm set --hookscript` with the digest of the config it
read), and the node first checks that `pvesm path` leads the volume to its own copy; never with
the API token. A VM PegaProx creates, clones (also by Fast clone), imports or moves onto a
datastore gets it by itself once the task ended, while both switches are on; the storage
`pegaprox-snippets` comes with it where it is missing, audited as **Guard VM starts** audits it
(`ocfs2.vm.guard`).

Node bundle 15 kept the snippet on the datastores, `<storeid>:snippets/pegaprox-ocfs2-vmlock.sh`,
and let their storages take `snippets` for it. A VM that still names such a copy is listed
(`vm_start_hookscript_on_datastore`), and **Guard VM starts** gives it the hookscript on
`pegaprox-snippets` like a VM without one. After that the storage of the datastore takes images
alone again, unless a VM the plan reads names another snippet on it. The reconcile of each node
removes the copy on a datastore once no VM config of the cluster names it any more, and only one
that carries the line `PegaProx OCFS2 node bundle`; a file of that name without it is not
PegaProx's and stays. Until every node runs node bundle 16, a node of bundle 15 writes the copy
again. A domain removal leaves `pegaprox-snippets` and the copy of each node, so a VM that still
names the hookscript starts: without the guard the snippet does nothing. Take the hookscript off
those VMs (`qm set <vmid> --delete hookscript`), then remove the storage.

### Locks, journals and the local alloc window

Locks are held by the o2dlm lock manager over o2net. Each node that mounts a datastore
uses one **slot**, with a journal of its own. The number of slots is fixed when the
datastore is formatted ([Growth and node slots](#growth-and-node-slots)).

Each mounted node keeps a **local alloc window**: space it allocates from without asking
the others. It is set on the fstab line (`localalloc=<mb>`): min(4096 MB, volume size / (4
x nodes)), rounded down to a power of two, never below the kernel's own 256 MB unless the
volume is too small for that. df counts the part of a window a node has not used yet as
used space, and the fill level adds the whole window of a node that holds none yet
([Fill level](#fill-level)). In the lab a writer that allocates new space stalled for the
whole dead time after a node crash when it had to refill a small window; with a 4096 MB
window the same writers saw one pause of 10.8 to 12.1 s. A window moves once for each
window of new space a node takes. `localalloc_window_moves` is a warning while the window the
mount set is below the recommendation; a window at its full size that moves is bulk
allocation (a disk move, a restore, a clone, a guest filling new space) and only a note, since
a larger window would not change it.

Near full the kernel shrinks the windows by itself (`fs/ocfs2/localalloc.c`): each new
window that finds too little free space, or no free run of its size, gets half the size
before, and where half would be 1 MB or less the window is switched off and every
allocation takes the cluster lock of the global bitmap. 30 s later, or once a free run of
the whole window is given back, the next window move takes the size of the mount again.
In the lab with 4096 MB windows on 100 GiB: 512 and then 256 MB on one node at 84 %, 16 to
32 MB on every node at 88 %, off at 99 %; a window shrunk at 87 % stayed small after the
datastore was emptied until its next move. The current size is what `/proc/mounts` shows
as `localalloc=`; the status reads both from the kernel (debugfs `fs_state`: `Size` now,
`Default` from the mount). `localalloc_throttled` names a shrunk window and the fill level
behind it: free space brings it back, a larger `localalloc` does not.
`localalloc_below_recommendation` looks only at the size the mount set.

That does not remove every stall. Once one metadata change on a node waits for a lock the
dead node held, the journal of that node waits too, and every other metadata change on
that volume waits with it: appends, writes into thin or reserved space, new files. In
the lab these waited 64 to 76 s with a dead time of 60 s, until the journal replay. Writes into
blocks that are already written (overwrites) do not wait; they see one pause at the
eviction, 5 to 13 s in the lab. That is why the space allocation mode matters
([Space allocation](#space-allocation)).

Each datastore mounts with `errors=remount-ro`: an OCFS2 error turns that mount read-only
on that node ([Read-only after an error](#read-only-after-an-error)).

### Boot and shutdown

At boot, in this order:

1. `pegaprox-ocfs2-san.service` logs in to the iSCSI targets of domain.conf and waits up
   to 120 s for every region LUN that cluster.conf names. While one is missing it rescans
   the sessions to the domain's targets (`iscsiadm -m session -r <sid> --rescan`), 10 s
   into the wait and then every 30 s while 30 s are left: a LUN the array maps after the
   node logged in shows up only after a rescan. Each round of the wait reads domain.conf
   and cluster.conf again: where Repair regions rewrote them meanwhile (a node that is down
   during the change gets the new files while o2cb is stopped), it waits for the LUNs they
   name now, once both read whole and cluster.conf is the one domain.conf names by its hash.
   The pair is hashed before the unit first reads it, so a rewrite that lands while it
   reads them counts as a change in the first round. A pair that changed and does not
   agree keeps the list it had, and the unit does not end on it. Where that wait had
   already failed, the region job starts the node's retry run
   (`pegaprox-ocfs2-retry.service`) once the database keeps the change, if its timer runs
   and the node did not leave its domain for maintenance: the node joins then, not at the
   next run of the timer (2:06 after the job in the lab before). The job does not wait for
   that run; a node up for more than 30 minutes whose last retry ran less than 10 minutes
   before skips it, as its timer would. It refuses a region LUN of
   another cluster, a region on a device that is no path of its LUN (a copy of the LUN),
   and a second host heartbeating with this node's number. A failure stops the node from
   joining instead of letting it join short of a region. Last, it looks for portals of
   the domain's targets without a session: iscsid gives a login up after its own retries,
   so a node that boots before its array keeps no session to a portal that answered only
   after that. In the lab one node came up on one path of two that way and stayed there.
   Each such portal gets its login again, up to three times within what the region wait
   left over, and the unit waits up to 15 s until multipathd holds the paths it brings, so
   o2cb does not find a region on a path outside its map. A portal that still has no
   session is logged (`<target> at <portal> has no session: ...`) and fails nothing: the
   LUNs are there.
2. `o2cb.service` starts the cluster and the heartbeat. A PegaProx drop-in makes it
   require the SAN unit and checks afterwards that every region of cluster.conf really
   runs: `o2cb.init` exits 0 even when a region did not start. Before the start it waits
   until the node is up for longer than the dead time and 15 s (`ocfs2-san deadtime`, the
   threshold from `/etc/default/o2cb`): 75 s at the standard dead time of 60 s, at most
   135 s. The eviction of a crashed node came 64.5 to 64.8 s after the crash in the lab; a
   node whose heartbeat started earlier was never evicted
   ([Heartbeat, dead time and fencing](#heartbeat-dead-time-and-fencing)). The wait logs
   one line, `up <n>s, the dead time is <n>s: the heartbeat starts in <n>s ...`; a clean
   reboot waits the same. After the wait o2cb starts only on the domain.conf and
   cluster.conf the SAN unit checked last, whose hashes its run notes in
   `/run/pegaprox/ocfs2-san.pair` (node bundle 13). A node without a running o2cb counts as
   stopped for a region change, so PegaProx may write both files during that wait; o2cb
   then fails instead of starting on regions the SAN unit never looked at, and the retry
   timer runs the SAN unit on the new files before it starts o2cb. The jobs that start o2cb
   run the SAN unit right before it.
3. `pegaprox-ocfs2@<storeid>.service` mounts each datastore after checking the map, the
   superblock, cluster.conf and the running o2cb configuration against domain.conf.
4. `pegaprox-ocfs2-gate.service` runs before `pve-ha-lrm` and `pve-guests`, whatever
   became of the units before it. When a datastore is not mounted, it puts the node into
   HA maintenance with a marker, so HA does not start a guest there that cannot run (a
   domain option, on by default). When everything is mounted and passes an O_DIRECT
   probe, it lifts only the maintenance it set. The probes of all datastores run side by
   side, 20 s at most together. A maintenance request that gets no answer within 30 s is
   ended and keeps its marker, since it may still reach the manager; the marker of a lifted
   maintenance goes once a run of the gate finds the node out of maintenance, and each run
   asks again until then.
5. `pegaprox-ocfs2-retry.timer` fires 3 minutes after boot and then 2 minutes after the
   end of each run, every 10 minutes once the node is up for half an hour. A run that
   waits for a missing region LUN takes the SAN unit's 120 s itself, so the runs start
   about every 4 minutes then (measured 4:04). It starts what did not come up (a SAN that
   came later than the node, a region LUN that was away), rescans the sessions first for
   a datastore whose LUN has no map, logs in once to each portal of the domain's targets
   that has no session while o2cb runs (so a path that never came at boot comes within 10
   minutes of its portal answering), and runs the gate again, which then lifts its HA
   maintenance. A portal you log out by hand is logged in again by it; while the node is
   in maintenance in PegaProx it logs in nothing. Fibre Channel is not rescanned: after
   mapping a LUN back to an FC node that booted without it, run
   `echo '- - -' > /sys/class/scsi_host/hostN/scan` for its HBAs (not `issue_lip`, which
   resets the link under the other LUNs).

`o2cb.service` refuses a manual stop, and `ocfs2.service` is masked, because its stop runs
`umount -a` and `fuser -km`. Where a job has to stop o2cb itself (a kernel check, taking the
domain down, removing a node or the domain, taking back a node add or a domain create), it
does so only with nothing OCFS2 mounted, through a second drop-in in `/run` that lifts the
refusal for that one stop and goes again right after it. The drop-in in `/etc` stays where
it is, so a node that reboots before o2cb starts again still has the SAN order and the
region check. At shutdown systemd stops the guests first, then the mounts, then o2cb, then
the SAN. All of them are ordered after lvm2's `blk-availability.service`, so they stop
before it: its stop runs `blkdeactivate -u`, which unmounts every mount it finds on a
device-mapper map (only `/`, `/usr`, `/var` and the like are spared, no option skips
OCFS2) without waiting for the guests, and then takes the maps down. In the lab, before
that ordering, it unmounted a datastore while its guests still ran and raced o2cb's stop,
which then failed ("Heartbeat region in use") and left the heartbeat running until the
reset. A datastore that stays busy at its stop is still mounted when `blkdeactivate` comes.

Measured on a lab node with the shipped units of bundle 5, in seconds after boot:
multipathd 32, open-iscsi 44, the SAN unit 44 to 49, o2cb 49 to 71, the mount 72, the gate
72.6, the HA LRM 94, and an HA guest started at 101. With bundle 6 the heartbeat starts at
75 s at the earliest at the standard dead time, and everything after it moves with it.
Measured over four crashes with bundle 6: the wait ended 75.8 to 75.9 s after boot, the
first region ran at 88.3 s and all four at 100.5 to 100.6 s, the datastores were mounted
at 100.7 to 100.8 s, the gate ran at 100.8 to 100.9 s and the HA LRM started at 101.8 to
102.0 s. The other nodes had evicted the crashed one 63.1 to 65.5 s after the crash.

### What PegaProx writes on a node

The files PegaProx renders carry a header that says so, and the shipped scripts and
units carry the line `PegaProx OCFS2 node bundle 19`. A file that existed before is kept as
`<file>.pegaprox-orig` and comes back when the domain is removed.

| Path | What it is |
|---|---|
| `/etc/ocfs2/cluster.conf` | the o2cb cluster: nodes and heartbeat regions |
| `/etc/default/o2cb` | o2cb settings: the threshold, idle 60000 ms, keepalive and reconnect 2000 ms |
| `/etc/pegaprox/ocfs2/domain.conf` | region LUNs, iSCSI targets, the expected hashes |
| `/etc/pegaprox/ocfs2/bundle.conf` | the version of the node scripts |
| `/etc/pegaprox/ocfs2/reclaim` | the datastores whose daily trim is off |
| `/etc/pegaprox/ocfs2/jfence` | whether a node whose journal of a datastore aborted fences itself (`ocfs2_journal_fence`) |
| `/etc/pegaprox/ocfs2/vmlock` | whether the VM start guard holds the images of the VMs that run on the node (`ocfs2_vm_start_guard`) |
| `/etc/pegaprox/ocfs2/<storeid>.conf` | one per datastore: WWID, UUID, mountpoint, size, an offline hold |
| `/usr/lib/pegaprox/ocfs2-san`, `/usr/lib/pegaprox/ocfs2-mount`, `/usr/lib/pegaprox/ocfs2-gate`, `/usr/lib/pegaprox/ocfs2-retry` | the boot scripts |
| `/usr/lib/pegaprox/ocfs2-hbwatch`, `/usr/lib/pegaprox/ocfs2-jfence`, `/usr/lib/pegaprox/ocfs2-fsck`, `/usr/lib/pegaprox/ocfs2-trim`, `/usr/lib/pegaprox/ocfs2-apt-hook` | heartbeat watch, journal fence, filesystem check, daily trim, apt guard |
| `/usr/lib/pegaprox/ocfs2-vmlock`, `/usr/lib/pegaprox/pegaprox-ocfs2-vmlock.sh` | the VM start guard and the hookscript snippet it copies into the storage `pegaprox-snippets` of the node (`/var/lib/pegaprox-ocfs2/hookscripts/snippets/pegaprox-ocfs2-vmlock.sh`) |
| `/etc/systemd/system/pegaprox-ocfs2-san.service`, `/etc/systemd/system/pegaprox-ocfs2@.service`, `/etc/systemd/system/pegaprox-ocfs2-gate.service` | the boot units |
| `/etc/systemd/system/pegaprox-ocfs2-retry.service`, `/etc/systemd/system/pegaprox-ocfs2-retry.timer` | the retry |
| `/etc/systemd/system/pegaprox-ocfs2-hbwatch.service`, `/etc/systemd/system/pegaprox-ocfs2-jfence.service`, `/etc/systemd/system/pegaprox-ocfs2-fsck@.service`, `/etc/systemd/system/pegaprox-ocfs2-trim.service`, `/etc/systemd/system/pegaprox-ocfs2-trim.timer` | watch, fence, check and trim units |
| `/etc/systemd/system/pegaprox-ocfs2-vmlock.service`, `/etc/systemd/system/pegaprox-ocfs2-vmlock.timer` | the reconcile of the VM start guard, every minute |
| `/etc/systemd/system/o2cb.service.d/50-pegaprox.conf` | o2cb requires the SAN unit, refuses a manual stop, starts its heartbeat only once the node is up for longer than the dead time, checks its regions |
| `/run/systemd/system/o2cb.service.d/90-pegaprox-stop.conf` | only while a job stops o2cb: lifts the refusal, removed right after the stop |
| `/etc/systemd/system/ocfs2.service.d/50-pegaprox.conf` | an empty stop, in case ocfs2.service is unmasked |
| `/etc/sysctl.d/90-pegaprox-ocfs2.conf` | `kernel.panic_on_oops = 1`, `kernel.panic = 30` |
| `/etc/apt/apt.conf.d/90-pegaprox-ocfs2` | the apt hook: no dpkg on the OCFS2 packages while anything is mounted |
| `/etc/fstab` | one line per datastore; the first one keeps the original as `/etc/fstab.pegaprox-orig` |

The fstab line of a datastore, as PegaProx writes it:

```
/dev/disk/by-id/dm-uuid-mpath-<wwid> /mnt/pve/<storeid> ocfs2 _netdev,noauto,noatime,nointr,errors=remount-ro,localalloc=<mb>,barrier=1,x-systemd.requires=o2cb.service,x-systemd.after=o2cb.service,x-systemd.before=pve-guests.service,x-systemd.before=pve-ha-lrm.service,X-fstrim.notrim 0 0
```

`noauto` leaves the mount to its unit, the `before=` options order it ahead of the guests
at boot and behind them at shutdown, and `X-fstrim.notrim` keeps the node's own fstrim
timer off the volume ([Discard and the daily trim](#discard-and-the-daily-trim)).
`barrier=1` sends a cache flush to the LUN with each journal commit and each flush of a
guest ([Write barriers](#write-barriers)). A datastore without write barriers, such as one
an earlier version made, has the line without it:

```
/dev/disk/by-id/dm-uuid-mpath-<wwid> /mnt/pve/<storeid> ocfs2 _netdev,noauto,noatime,nointr,errors=remount-ro,localalloc=<mb>,x-systemd.requires=o2cb.service,x-systemd.after=o2cb.service,x-systemd.before=pve-guests.service,x-systemd.before=pve-ha-lrm.service,X-fstrim.notrim 0 0
```

On top of the files: `ocfs2.service` masked, `o2cb.service` enabled, ocfs2-tools held with
apt, and the units enabled. PegaProx notes what was enabled and masked before the first
domain, so a teardown sets it back. The SAN unit and the gate run once and stay active
afterwards, so a teardown stops them once o2cb is down. An older PegaProx only disabled
them, and systemd kept them loaded as `not-found active (exited)` until the node rebooted.
A start runs nothing for a unit systemd holds active: the jobs that bring a domain up on
a node (a create, a node add, Mount missing, leaving maintenance, and the bring back of a
datastore held offline, which Check filesystem, a slot change and Mount share) run the SAN
unit again where o2cb is stopped, so it reads the domain.conf there now. Each of them names
in its job log each node where it ran the unit again, left it as it was because o2cb runs
on that run, or stopped an o2cb with no cluster online first, and so does the undo of a
teardown or a node removal; a plain start shows as the step's line alone. The gate holds nothing; the retry timer runs it
again at each of its runs.

The node scripts and the jobs keep state and notes of their own next to the files. A
teardown (Remove node, the cleanup of a node removed as dead, Remove domain) takes them
along, except for the records of what stays on the node:

| Path | What it is | After a teardown |
|---|---|---|
| `/var/lib/pegaprox-ocfs2/ocfs2-trim/<storeid>.state` | what the last daily trim of a datastore did there | removed |
| `/var/lib/pegaprox-ocfs2/ocfs2-fsck-<storeid>.result` | the result of the last filesystem check that ran there | removed |
| `/run/pegaprox-ocfs2/hbwatch` | the figures of the heartbeat watch | removed |
| `/run/pegaprox-ocfs2/vmlock/<vmid>.state` | what the holder of a VM holds, waits for or finds held elsewhere | removed by its holder when it lets go, by the reconcile when a holder left it, at the latest by the next boot |
| `/var/lib/pegaprox-ocfs2/ocfs2-jfence.marker` | the last time the journal fence fenced the node: when, in which boot, the device, the datastore, reset or panic | removed |
| `/run/pegaprox-ocfs2-retry.stamp` | when the retry last ran | removed |
| `/run/pegaprox/ocfs2-maint` | the node left its domain for maintenance | removed |
| `/run/pegaprox/ocfs2-san.pair` | the hashes of domain.conf and cluster.conf the SAN unit checked last, which o2cb starts on | stays until the next boot |
| `/run/pegaprox-ocfs2-apt.rc`, `/run/pegaprox-ocfs2-apt.pid` | a package install a job started | removed once that install ended |
| `/run/pegaprox-ocfs2/o2cb-50-pegaprox.conf` | the drop-in of o2cb as an older PegaProx set it aside for a stop | removed |
| `/var/lib/pegaprox-ocfs2/ocfs2-units-before`, `/var/lib/pegaprox-ocfs2/ocfs2-sysctl-before` | o2cb.service, ocfs2.service, `kernel.panic_on_oops` and `kernel.panic` as they were before the first domain | removed once set back |
| `/var/lib/pegaprox-ocfs2/ocfs2-ha-maint` | the gate asked HA for maintenance of the node | removed once that maintenance is lifted |
| `/var/lib/pegaprox-ocfs2/ocfs2-installed` | the files the installer wrote | removed with the last of them |
| `/var/lib/pegaprox-ocfs2/ocfs2-san-added` | the iSCSI records and multipath WWIDs a node add made | stays, as the sessions do |
| `/var/log/pegaprox/ocfs2-fsck-<storeid>.log`, `/var/log/pegaprox-ocfs2-apt.log` | the output of a filesystem check and of a package install | stays, a log |

`/var/lib/pegaprox-ocfs2` is a directory of PegaProx's node state alone, root:root 0755
(node bundle 13); the installer makes it at its first run that applies a manifest. The node
scripts and the jobs write the files of the table above that lie in it, the heartbeat watch
figures and the SAN unit's note, and the installer its list, its files and `/etc/fstab`, only
where root alone can change the directory and every directory above it: owned by root, not
writable by group or others, no symbolic link. Each file is written whole and gets its mode through the
descriptor of the temporary file mktemp made, then it is renamed into place. Another user
who could change such a directory could put a link where the temporary file is and have root
write through it. Node state is read only from such a directory as well: a fsck result, a
trim state, a note of the units or the HA marker in a directory another user can change
counts as none (the fsck status reads `noresult`, a job step that would act on a note stops
with `<path> is in a directory another user than root can change; it is not read`).

An install that applies a manifest checks every directory it would write in, and the state
directory, once before it changes anything, and refuses the whole manifest where one fails
(`<directory> or a directory above it can be changed by another user than root`). It sets
the state directory to root:root 0755 where only its group or a mode that keeps everyone
else out is off; one that another user owns or can write to is refused, as nobody can tell
what that user put there (`/var/lib/pegaprox-ocfs2 belongs to user <uid> with mode <mode>:
...`). Look at what it holds, then remove it or make it root:root 0755, and run the job
again.

Up to node bundle 12 this state lay in `/var/lib/pegaprox`. The PegaProx package gives that
directory to its service user (pegaprox:pegaprox 0750), so on a node that also runs the
package that user could have had root write through a link or read a file of its own. The
first install of node bundle 13 on a node (**Update node scripts**, or any job that writes
node files, a teardown included) moves these files to the same name in
`/var/lib/pegaprox-ocfs2`, once: `/var/lib/pegaprox/ocfs2-installed`,
`/var/lib/pegaprox/ocfs2-units-before`, `/var/lib/pegaprox/ocfs2-sysctl-before`,
`/var/lib/pegaprox/ocfs2-ha-maint`, `/var/lib/pegaprox/ocfs2-san-added`,
`/var/lib/pegaprox/ocfs2-fsck-<storeid>.result` and
`/var/lib/pegaprox/ocfs2-trim/<storeid>.state`. It moves a file only when it is a regular
file of root's that nobody else can write and that has no other name, and looks at it again
once it is in the new place, where nobody else can swap it any more; anything else stays
where it is, and so does a file whose name is taken in the new place already.

All of this only while root alone can change `/var/lib/pegaprox`. Where another user can,
as on a node that also runs the package, that user can rename any file of root's there to
the name of another, and a name proves nothing: only `ocfs2-installed` moves over then, and
only when each of its lines is a path the installer writes. The HA marker, the notes of the
units and the panic settings, `ocfs2-san-added`, the fsck results and the trim states stay
where they are and are not read, on the first install and on every later one. The install
says so on stderr and in the job log (`/var/lib/pegaprox can be changed by another user than
root, who can rename the files in it: ...`, with the names). An HA maintenance, unit states or
panic settings noted there are not set back by PegaProx: look at the files, set back by hand
what still applies, then remove them. The next nightly trim and the next filesystem check
write new state in `/var/lib/pegaprox-ocfs2`.

Until that first install, the jobs and the status read a file of the old place only while
root alone can change `/var/lib/pegaprox`. A teardown removes the fsck results and trim
states of both places, except trim states below a `/var/lib/pegaprox` another user can
change, which it leaves and counts in its line. `/var/lib/pegaprox-ocfs2` itself stays,
empty.

A kernel check and the kernel pin guard change the boot configuration through
`proxmox-boot-tool kernel pin` and `unpin`, which write `/etc/kernel/proxmox-boot-pin`,
`/etc/kernel/next-boot-pin` and, on plain GRUB,
`/etc/default/grub.d/proxmox-kernel-pin.cfg` ([Kernel checks](#kernel-checks)). A check
writes its scratch files under `/mnt/pve/<storeid>/.pegaprox/` and removes them again.

## Heartbeat regions

### Which LUNs carry a region

A region is a LUN in the heartbeat list of cluster.conf. Both kinds of LUN of a domain can
carry one: a **datastore LUN** heartbeats and holds guest disks at the same time, and a
**heartbeat LUN** is a small LUN that only heartbeats (32 MiB at least; the wizard ticks
free LUNs of up to 16 GiB). In the lab a data volume heartbeated and mounted normally, and
writers on every node saw no error while regions were added and removed.

The regions use the same paths, HBAs and portals as the data. A node that loses its data
paths therefore loses its regions too and fences itself, instead of hanging with its
guests frozen ([All paths of one node lost](#all-paths-of-one-node-lost)).

Each region is a boot dependency of every node: o2cb comes up only with all of them
there. A datastore LUN that should not carry a region gets the heartbeat preference
**Never** (`region_pref exclude`); **Prefer** puts it first in line.

### How many regions

A node fences itself once half or more of its regions have failed for longer than the
dead time, so a domain of R regions tolerates ceil(R / 2) - 1 lost regions:

<!-- region-tolerance -->
| Regions | A node may lose |
|---|---|
| 1 | 0 |
| 2 | 0 |
| 3 | 1 |
| 4 | 1 |
| 5 | 2 |
| 6 | 2 |
| 7 | 3 |
<!-- /region-tolerance -->

Each domain has a region target of 3, 4 or 5, default 4. PegaProx gives the domain
the target once that many LUNs can carry a region, else 4 or 3 when there are that many,
else 1. Never 2: two regions fence on one failure like one, with twice the boot
dependencies. That rule is for picking: a change that removes a region (a release, Repair
regions with the domain down) keeps the regions that are there and adds what it can, and
where that leaves two it keeps two and says so (`regions_two`), rather than dropping a
sound region for one that tolerates nothing either. A third region is one heartbeat LUN
away. Heartbeat LUNs always carry a region. A domain has 1 to 32 regions. The
arrays the LUNs sit on can move the count by one ([Placement over arrays](#placement-over-arrays)).

Why 4 rather than 3: with mounts on a node, o2cb keeps every region while there are 3 or
fewer (the kernel pins them). At exactly 3 a region whose LUN died for good cannot leave
while anything is mounted, and a node that reboots meanwhile cannot come back: o2cb trips
on the missing device, and a node that skipped the region on its own failed its mount in
the lab ("Internal logic failure ... error 22"). With 4, the dead region is removed online
and the nodes come back. The status says so at 3 when 4 LUNs could carry one
(`heartbeat_regions_few`).

### Placement over arrays

PegaProx tells which LUNs share an array from the iSCSI target and portal, the Fibre
Channel node and port names and the vendor part of the WWID; you can name the array of a
LUN yourself, which wins. A LUN whose array cannot be told carries no region.

- **One array:** every array outage fences every node at once, and the guests on other
  storages of those nodes restart too. At least 3 regions keep a single stalled LUN or
  path from fencing anything (`placement_one_array`).
- **Two arrays:** one of them always carries half or more of the regions, and its outage
  fences every node. With an even count both carry exactly half, and the outage of
  either one fences every node. So with two arrays PegaProx picks an odd count: one region
  more than the rule gives where the LUNs allow it and that stays at most one past the
  target, else one fewer. Target 4 then gives 5 regions (3 and 2), or 3 (2 and 1) with
  only four LUNs. Only the array with the larger share fences every node, the outage of
  the other one does not. PegaProx asks you to acknowledge that array as the **primary
  array** (`placement_ack`), and warns until you do (`placement_half_on_one_array`).
  Where an even split stays (heartbeat LUNs always carry a region, and a release or a
  datastore change keeps every other region and may find no LUN to add), the plan, the
  acknowledgement and the warning name both arrays. A small heartbeat LUN on a third
  failure domain (a third array, a separate controller pair) makes a spread placement
  possible.
- **Three or more arrays:** the regions are spread so that no array carries half of them.
  Losing any one array fences nobody; its datastores hang or turn read-only on the nodes,
  and the status says what to move.

The acknowledgement is kept with the domain by the change you gave it to: the domain
create, Rebalance, a heartbeat LUN added or released, a datastore created, imported or
removed. It holds for the arrays it names, one array or both of an even split, and the
status then lists `placement_half_on_one_array` as info. Naming one of two arrays at half
each as the primary array does not acknowledge the outage of the other one.

In the lab one region LUN of four vanished: the region was marked failed, no node fenced,
and writers on the other datastores saw no error (at most 8 ms). When the LUN came back,
the region recovered by itself within 3 to 40 s. A region that every node loses at once is
usually marked failed after about one and a half dead times, not after one, as long as every
node runs it under the same o2hb number ([Region numbers](#region-numbers)): at half the
dead time the nodes find that all of them hang on it and the kernel starts the timeout once
more, and only the I/O errors that follow stop that. Sometimes it fails after one dead time,
when the negotiation comes too late: the lowest live node, which decides, ran its check 1.5
to 1.9 s before the other nodes' messages reached it. With a dead time of 60 s, 26 of 27
such failures in the lab came 91.0 to 96.4 s after the LUN went, one at 61.6 to 64.0 s. Count
on one dead time where a budget depends on it.
Where the numbers differ the nodes cannot agree on that, and the region fails after the dead
time (measured 60.8 to 64.4 s). A region that only some nodes lose fails on them after the
dead time.

### One or two LUNs

A new domain wants 3 LUNs that can carry a region. With only one or two data LUNs, add
small heartbeat LUNs: the wizard ticks the two smallest free ones of up to 16 GiB. If you
cannot, tick **Set the domain up with one heartbeat region anyway**
(`single_region_ack`): the domain then runs on one region, and a stall of that LUN longer
than the dead time fences every node.

### Changing the regions

The regions move with the datastores: creating a datastore can add its LUN as a region,
removing one moves its region elsewhere first, and the plan shows the regions before and
after with what each array carries. On their own:

- **Add a heartbeat LUN** (`POST .../heartbeat-luns`, the Admin role, the last 8
  characters of its WWID typed): an empty LUN is formatted; a heartbeat LUN this domain
  had before, which Repair regions dropped or Release heartbeat LUNs gave back, carries its
  region still and becomes one again without mkfs, once no node runs it or names it in
  cluster.conf (the LUN list shows it with `former_region`),
- **Release heartbeat LUNs** (`POST .../heartbeat-luns/release`); both go ahead while a
  node's o2cb is plainly stopped (nothing mounted there, no other node sees its heartbeat):
  they write that node's cluster.conf and domain.conf while it stays stopped
  (`region_node_stopped`, step `regions-offline`) and format a new heartbeat LUN on a node
  that runs o2cb. A node that runs o2cb and is not seen, or a stopped one with a mount, is
  still refused,
- **Rebalance or Repair regions** (`POST .../regions`): picks the regions again, removes
  a dead one, takes the regions the nodes run into the database (`adopt`), and rewrites
  cluster.conf of a node that was down during a change. Where a dead or failed region
  leaves and the regions fall short of the target, it takes a free heartbeat LUN this
  domain had before back in the same job, as it is (`facts.regions.take_back`, the checks
  of Add heartbeat LUN, no mkfs), after the failed region left: the new region takes its
  number and clears its mark. Only where the failed regions can leave first, 3 or more
  staying with anything mounted (4 or more before): no heartbeat LUN is added while o2cb
  keeps a failed region. With **Take the domain down for
  it** (`offline`) the job takes the domain down on every node first and brings it back
  at its end ([The domain down for a job](#the-domain-down-for-a-job)): the way out when a
  region LUN is gone for good at 3 regions. It removes a region whose LUN has no map or no
  active path on a node, keeps every other region, and fills up to the region target from
  LUNs nothing uses: a heartbeat LUN this domain had before is taken back as it is
  (`facts.regions.take_back`, the checks of Add heartbeat LUN, no mkfs), else an empty LUN
  of 32 MiB to 16 GiB, the smallest first, is formatted as a heartbeat LUN with its WWID
  typed (`facts.regions.formats`); the arrays are picked first, as for any region. Both are
  read again and the formatting runs before the domain goes down. With nothing to take, two
  regions stay two (`regions_two`, with what to map), one stays one (`regions_single`).
  `facts.regions.remove` names every region it removes.

A heartbeat LUN PegaProx formats is labelled `<cluster>-hbN`, with the lowest N that no
OCFS2 the nodes see carries and that no heartbeat region the domain has or had took: the
database keeps each one with its LUN and label (`known_regions`), so a LUN that is gone,
or one a repair removed or a release gave back, may come back mapped without two LUNs
sharing a label. N is free again only once every node that has that LUN reads it through an
active path and finds something else or nothing on it. A map without a path (an array that
unmapped the LUN leaves it on the nodes), a device the nodes could not read and a node that
does not answer keep N taken. The status look reads the label of every region the nodes
run from its device (where its heartbeat writes do not lag) and keeps the number of a
region that has none yet, so a domain made before PegaProx kept them has them before its
first region job, and a region removed while its LUN is gone keeps its number. A number
once known stays with its region; one region never takes the number of another. The status
of a cluster.admin lists them per domain (`known_regions`, read only).

A LUN taken back (Add heartbeat LUN, Repair regions) keeps its label as it is. Where a
region the domain runs carries the same label, which older versions could leave behind,
the plan says so (`heartbeat_lun_label_shared`, a warning) and takes it back all the same:
o2cb tells regions apart by their UUID, so nothing breaks. The label stays doubled until
one of these LUNs is released, wiped and added again.

A change that leaves fewer regions than the target and fewer than before, a LUN set to
**Never** and nothing to take its place, says so in its plan (`regions_below_target`, a
warning): the count, the LUN set to Never, that at 3 regions with a mount o2cb lets none of
them go until one is added, a heartbeat LUN this domain had before that Add heartbeat LUN
takes back by its WWID and label, and the way back (`facts.regions.below_target`,
`facts.regions.pinned_after`). A change after which the running nodes number the regions
with a gap says what the next reboot does (`region_numbers_gap`, a warning,
[Region numbers](#region-numbers)).

A change runs in this order: regions whose LUN is gone on a running node leave first, one
node at a time, then failed regions while o2cb lets them go; then the additions on every
node; then the other removals, one region and one node at a time. Neither
`o2cb remove-heartbeat` nor `o2cb.init online` tells by its exit code what happened, so
PegaProx compares what runs before and after on every node. The database holds the change
as pending until it ended
([A change of the domain did not finish](#a-change-of-the-domain-did-not-finish)).

**A removed failed region still counts.** The kernel numbers the regions of a node and
fences once twice its failed region numbers reach its quorum regions. It clears the failed
mark of a number when a region under that number writes again, but not when the region is
removed (`fs/ocfs2/cluster/heartbeat.c`, in every kernel up to at least 7.0).
So a node that removed a failed region counts one failed region more than it runs: with 3
regions left it fences on the next region failure, not the second. The status calls that
`heartbeat_failed_bit_stale` and takes it off every tolerance it shows; the plans do the
same before and after the change. A new region gets the lowest number no region of that
node runs under and clears its mark once it writes. That is why failed regions leave
before the additions: the replacement takes their number, and the plan says so
(`failed_bit_cleared`). Where nothing is added, the plan warns (`failed_bit_stays`) and
names the ways out: **Add heartbeat LUN** with a free LUN, or with the LUN that was removed
once it is back (it carries its old region, which comes back without mkfs), or
**Rebalance regions** with a region target one higher where a datastore LUN is free. A
restart of o2cb keeps the marks, as the module stays loaded; it numbers the regions from 0
again, which clears only a mark below the region count. A reboot of the node clears them
all.

While o2cb runs, region changes need the switch `ocfs2_online_regions` on top of
`ocfs2_enabled` (on unless an admin switched it off); without it the regions stay as they
are until o2cb is stopped on every node. Measured by hand in the lab: adding a region while o2cb ran took 5 to 7 s per node,
removing one 0.6 to 1.1 s, and writers on every node saw no error (at most 28 ms). The
region jobs of PegaProx in the lab, three nodes with writers on two datastores: a heartbeat
LUN taken back in 35 to 37 s, a release in 11 s, the removal of a failed region in 3 s, no
write error, the slowest write 81 ms.

### Region numbers

Each node numbers its regions itself, and the kernel keys the messages of its timeout
negotiation by that number (`crc32_le(number + 32, region name)` in
`fs/ocfs2/cluster/heartbeat.c`). When the writes of a region hang on every node at once and no I/O error comes, the nodes negotiate and wait for
the array instead of failing the region; a node that runs the region under another number
never reaches the others, so nobody gets that extension and the region fails after the dead
time on every node. The status names such regions (`heartbeat_region_numbers_differ`): a
warning, critical where they are half or more of the regions, since a stall of all of them
together then fences every node. The numbers part where nodes have a different history: a
node that starts o2cb starts the regions in the order of the heartbeat entries of its
cluster.conf (`o2cb start-heartbeat` in ocfs2-tools) and runs them as 0 to n-1, while a
running node keeps the numbers each region got when it was added, the lowest free one. So
PegaProx writes cluster.conf in the order of the numbers the running nodes give the regions,
where they run them as 0 to n-1: Repair regions does it while nothing else changes
(`region_order_numbers`), every region change at its end. Where every node has gaps in its
numbers (a region was removed and nothing took its number), no order gives those numbers,
and the regions line up only once every node restarted o2cb, one at a time, or once a region
added meanwhile took the free number; the plan of a change that leaves such a gap says so
(`region_numbers_gap`). A running region
keeps its number: no region change renumbers a node, and the plans say which regions run
under different numbers afterwards (`region_numbers_differ`). The way out is a reboot of
each node that differs, one at a time, once cluster.conf has the order: it comes back with
the numbers of the others.

## The dead time

### Standard and fast

The dead time is how long the other nodes wait for a silent node before they evict it:
(threshold - 1) x 2 s. It has to cover how long the paths of a LUN may hold I/O, or a path
failover fences a node. PegaProx works out that **path budget** from what each node runs
now: per map the longest transport timeout of its paths, plus one multipathd
`polling_interval` to notice it, plus `no_path_retry` x `polling_interval` of queueing.
For iSCSI the transport timeout is what the session takes to notice a path that went
silent, a NOP-out after `noop_out_interval` seconds without data given up after
`noop_out_timeout` (the connection's `recv_tmo` and `ping_tmo`), plus `replacement_timeout`;
for Fibre Channel it is `fast_io_fail_tmo`, or `dev_loss_tmo` where that is off. In the lab
(NOP-out 5 + 5 s, `replacement_timeout` 5 s) a dropped path failed after 15.6 s, and with
every path gone I/O was held 45.7 s. A session with NOP-out off notices a silent path only
when a SCSI command times out; its budget counts as assumed.
The threshold is then budget / 2 + 1, rounded up. That makes the dead time the budget
rounded up to an even number of seconds: as long as the budget, with no margin past it.

- **Standard** (the default): never below threshold 31 (60 s), o2cb's own default, which
  leaves room for an array that fails over its controllers more slowly than any timeout on
  the node says.
- **Fast**: down to what the paths need, never below threshold 11 (20 s). It is offered
  only where it gives a shorter time than standard, and it always needs every node to have
  told the timeout of every path and its polling interval: a path failover on one node
  stalls every region on that node and has to end within the dead time, whatever the
  arrays do. On top of that it is allowed where the regions sit so that losing any one
  array leaves more than half of them (that array may then stall as long as it likes
  without fencing anyone), or else with the acknowledgement you type, `dead time <seconds> s`.
  A budget with an assumed value in it refuses fast (`budget_assumed`). Without the spread,
  fast leaves no margin: an array that holds I/O even a heartbeat longer than its paths say
  fences every node.
- No domain goes above threshold 61 (120 s): a budget that needs more is refused
  (`threshold_budget_exceeded`). A budget that cannot be worked out refuses as well.

An example: NOP-out 5 + 5 s, `replacement_timeout` 5 s, `polling_interval` 5 s and
`no_path_retry` 6 give 15 + 5 + 30 = 50 s. Standard is threshold 31 (60 s); fast is
threshold 26 (50 s).

A shorter dead time shortens the stall on the other nodes after a crash
([A node crashed](#a-node-crashed)). It does not change what overwrites see. The change to
the fast dead time ran in the lab (54 s for the job, 60 s back to standard, every datastore
away 36 to 47 s per node); the crashes were measured with the standard one.

### Why it is chosen at creation

o2net puts the heartbeat timeout into its handshake and drops a peer whose timeout differs
(`fs/ocfs2/cluster/tcp.c`), and the kernel takes a new threshold only while no region
heartbeats (`fs/ocfs2/cluster/heartbeat.c`). Nodes with different dead times therefore
cannot run one domain together. The dead time is chosen in the wizard, and changes later
only with the domain down on every node (`POST .../domain/dead-time`, the Admin role and
the password). The job takes the domain down itself
([The domain down for a job](#the-domain-down-for-a-job)), writes `/etc/default/o2cb` and
domain.conf on every node, reads back what each node runs, keeps the new dead time and
brings the domain back. A node that came up meanwhile with the old threshold, after a
reboot for example, makes the job put the old files back everywhere; one that came up with
the new one is part of the change. When the job fails after that, such a node goes down
again and comes back with the old files, so every node ends on one threshold.

The status says when a shorter one is possible (`dead_time_fast_possible`). It warns when
a domain runs the fast one while neither its regions nor its paths allow it any more, and
when the spread of the regions allowed it and is gone, even where the paths are measured:
the measured paths alone allow it only with the typed acknowledgement
(`dead_time_fast_unbacked`). The domain keeps what allowed its fast dead time (the status
field `dead_time.basis`: `spread` or `measured`), and a plan that would end the spread it
rests on is refused (`dead_time_fast_spread_lost`; a warning for Repair regions, which
cannot wait). Changing the dead time to fast again asks for the acknowledgement.

### The domain down for a job

Two changes need the domain down on every node: the dead time, and removing a region whose
LUN is gone for good at 3 regions (o2cb lets none go while anything is mounted). The job
does it itself, and its plan refuses while:

- a guest with a disk on the domain's datastores is not stopped (`window_guests_running`),
  or its HA resource wants it started (`window_ha_started`): shut them down first;
- a node is out for maintenance (`window_node_in_maintenance`), cannot be read, or its
  o2cb.service is starting or stopping;
- a node has an OCFS2 mounted that is none of the domain's datastores
  (`window_foreign_mount`): o2cb stops only with nothing mounted;
- a filesystem check runs (`fsck_running`);
- a Proxmox VE storage on a datastore has no `is_mountpoint`
  (`window_storage_not_mountpoint`): with the datastore unmounted Proxmox VE would write
  into the empty directory.

A backup job that would back up such a guest meanwhile is a warning. A repair that takes
LUNs checks them again, formats an empty one and reads the region on each on every node
first, while the domain still runs: a LUN that reads otherwise than in the plan stops the
job before anything goes down. Then it writes the
maintenance marker on every node, so the retry timer starts nothing, the mount units
refuse and the gate leaves HA alone; then it unmounts every datastore through its unit and
stops o2cb. At its end it starts o2cb where it stopped it, checks each node against the
domain, removes the marker and mounts the datastores where they were. A failure before the
change is kept takes all of it back, on every node a step went to (one whose answer got lost
may have done it); Repair regions puts the old region files back on every node before o2cb
starts again, and its database step is kept whole or not at all. After that the job goes
forward, also when it may no longer write (its lease, the switch, the HA role), ends as
partial and names what did not come back; the retry timer mounts the rest once o2cb runs. A
node that still holds the marker shows as `maint_marker_stale`: rejoin it. Proxmox VE shows
the storages on the datastores as unavailable meanwhile. Measured in the lab (three nodes,
two datastores, four and three regions): two jobs of Repair regions with the domain down
took 97 s and 71 s; the datastores were away 45.7 s and 41.6 s across the domain and 33 to
45 s on each node, and the o2cb start took about 4 s per region (heartbeat started region by
region); every node came back with the same region numbers and the files of the database.

PegaProx also checks it against HA: Proxmox VE HA restarts the guests of a dead node about
120 s after it went, and the other nodes need about 30 s past the dead time to recover its
locks. A dead time where both reach 120 s is a warning (`ha_timing_invariant`).

### Guest disk timeouts

When a node of the domain crashes, guests on the other nodes may wait for their disks
until that node is evicted: the dead time plus what the paths take. By default a Linux
guest on a SATA, IDE or LSI controller gives a SCSI command up after 30 s and Windows after 60 s.
A guest whose timeout runs out first may see I/O errors, and a Linux filesystem that gets
one turns read-only. A Linux guest on VirtIO SCSI, the controller Proxmox VE and
PegaProx give new VMs, does not: its driver starts the timeout again instead of giving the
command up, and virtio-blk has no command timeout at all. In the lab a Linux guest on VirtIO
SCSI with the 30 s default waited 68.5 s for its disk, counted 35 timeouts and went on
without an error; without an iothread the whole VM stood still for 73.7 s instead, also
without an error ([A node crashed](#a-node-crashed)). Such a long stall came only when the
crashed node had read the guest's image just before (a backup, `qemu-img info`); otherwise
the guest waited 5.6 to 8.7 s. The raised timeout is a margin for the controllers that do
give up and for Windows, which the lab did not measure, the same one the guest tools of
ESXi set inside the guest.

PegaProx recommends max(180 s, dead time + path budget + 60 s margin), capped at one
hour; with the path budget unknown, the dead time stands in for it. It reads and sets the
timeouts through the QEMU guest agent, on demand:

- **Check** (`GET .../guest-timeouts?domain=<name>`, `cluster.admin` and `vm.config`):
  reads the running guests on the domain's datastores, at most 50 guests per call. Linux:
  the timeout and the controller driver of each virtual SCSI and SATA disk; disks on
  VirtIO SCSI and virtio-blk are listed but not judged, since they wait. Windows:
  `TimeOutValue` of the Disk service. A guest without an agent that answers is listed as
  unchecked with the reason.
- **Set** (`POST .../guest-timeouts`, also `vm.console` on each guest, since it writes in
  the guest as root, and the password): on Linux a udev rule
  `/etc/udev/rules.d/60-pegaprox-disk-timeout.rules` that raises the timeout of a virtual
  disk only while it is below the recommendation, plus the disks there now that are below
  it; on Windows `TimeOutValue`, which the disk driver reads at its next start. A longer
  timeout, set by hand or by another rule, is never lowered, and a guest that already
  waits long enough is left alone. Only what reads back counts as done. No new command
  goes into a guest after the call has answered, but one the guest agent took already can
  still finish there after the answer; a change that was sent and did not report back as
  set (no answer in time, or an agent error or an answer PegaProx cannot read once
  Proxmox VE took it) is listed as `unconfirmed`, so check that guest again. Every guest
  is audited.

The status shows `guest_timeouts_unchecked` until this PegaProx checked the domain (the
result lives in memory and is gone after a restart), then `guest_timeouts_short` for the
guests below the recommendation. The check ran in the lab and recommended 180 s; the set ran on a
guest with a SATA disk and read back 180 s on all of its disks.

## Kernel checks

OCFS2 is part of the mainline Linux kernel and gets fixes, but no new features. Proxmox does
not support it. PegaProx lets a node boot a new kernel only after checking OCFS2 on it.

That holds for the reboots PegaProx makes: the reboot gate holds a domain node whose next
kernel is neither rated tested nor a release of a listed series, which passes as a canary
([Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates)).
PegaProx ships no tested kernel in this version, so a kernel is checked on your own
cluster. One node goes through maintenance, boots the kernel once, runs the checks below
and stays under watch. A kernel that passes is rated tested for this cluster, one that
fails is rated bad for it.

**Not run in the lab yet:** the kernel check, the check after setup and the kernel pin
guard. The pin sequence they rest on ran by hand on one node with plain GRUB: the running
kernel pinned, an older one pinned for the next boot, a reboot into that one (up after
about 2 minutes), `proxmox-boot-cleanup.service` dropping the one-time pin about 20 s after
boot, a second reboot back into the pinned kernel without anything done, and
`proxmox-boot-tool kernel unpin` leaving the newest kernel as the default. A node that
boots through `/etc/kernel/proxmox-boot-uuids` and a kernel that never reaches userspace
were not tried.

Start a check with **Check this kernel** in the **Kernel** section of the OCFS2 panel. It is
offered for the kernel a node runs and the one it boots next, while that kernel is
untested or a release of a listed series. Through the API, plan it with
`GET .../ocfs2/plan?op=kernel-qualify&node=<node>` and start it with
`POST .../ocfs2/kernel-qualify` (the Admin role, the switch, the digest and your password).
`kernel=` names the kernel to check, by default the one the node boots next;
`soak_minutes=` sets the soak, 60 minutes by default, 15 to 1440; `return_guests=0` leaves
the guests where the maintenance moved them. The job view (`GET .../ocfs2/jobs/<id>`)
carries `kq`: the node, the kernel, the step it is at, when the soak ends, each check with
its result, and the pin a failed check kept.

### What a check does

1. **Maintenance.** The node goes into maintenance the usual way and its guests move to the
   other nodes; the job waits up to 4 hours until none runs there. The other members carry
   the domain meanwhile, so the check needs 2 other healthy members.
2. **Leave.** The maintenance marker goes on, every datastore is unmounted on the node and
   o2cb stops there, so the others do not wait out the dead time for it.
3. **Pin.** The pins of the node are read first, and the pin about to be set is noted as
   PegaProx's before it is written, so the way back is known even when the answer of the
   pin goes missing. The kernel the node runs is pinned for good
   (`proxmox-boot-tool kernel pin`), then the kernel to check for the next boot only
   (`--next-boot`), with `proxmox-boot-tool refresh` where
   `/etc/kernel/proxmox-boot-uuids` exists. Before anything reboots, the pin files are read
   back, and on plain GRUB the default entry the pin sets. When they do not read as asked,
   or the answer never came, the pins go back as they were, and the node rejoins and leaves
   maintenance. Where the pins do not go back, it stays in maintenance. A pin someone set
   on the node after PegaProx read them stops the check before anything is written: the
   step pins only while the pin it read is still the node's, so that pin stays, and the
   node rejoins and leaves maintenance.
4. **Reboot.** PegaProx counts the guests on the node once more: one that moved there since
   the maintenance step stops the check before the reboot, and it is taken back like a pin
   that did not read back. Then PegaProx reboots the node the way a node update does, waits
   up to 20 minutes for it and reads the kernel it runs and the boot it came up in. A reboot
   that did not go out is taken back the same way. Once it went out, nothing is taken back
   any more: a node that cannot be logged in to afterwards stays in maintenance with the
   pins the check set, and the status says so (`kq_interrupted`). Back on another kernel
   than the one to check, the check ends without an entry (`did_not_boot`): the pins go back
   as they were, the node rejoins and leaves maintenance. Not back in time:
   [A node that does not come back](#a-node-that-does-not-come-back).
5. **Checks.** The marker lives in `/run` and went with the reboot, so the node's own units
   bring it back into the domain; the job waits up to 10 minutes for o2cb and every
   datastore. Then, in this order:
   - `modules`: the OCFS2 modules are loaded;
   - `o2cb`: o2cb runs the domain with the cluster.conf and configfs PegaProx has;
   - `regions`: every region of cluster.conf is live and none failed;
   - `mount`: every datastore mounts;
   - `mixed_kernels`: those mounts joined the DLM next to the kernels the other members
     run, which the check names;
   - `odirect`: the O_DIRECT probe on every datastore;
   - `cross_io`: 8 MiB written on the node and read back by checksum on another member, and
     the same from that member to the node;
   - `lock_pingpong`: 8 turns of 32 creates and renames from each side in one directory;
   - `reflink`: `cp --reflink=always` of the node's file, the clone read back on the other
     member;
   - `punch_hole`: a hole of 16 MiB punched into a file of 64 MiB has to free blocks (the
     discard path);
   - `kmsg`: no ERROR line of o2hb, o2net, o2cb, the DLM or OCFS2 in the kernel log since
     boot, the boot into the kernel to check, its join of the domain included; a refused
     read of a deleted inode, by the orphan scan or a delete, and the status lines of its
     task count apart, as a note ([Check the filesystem](#check-the-filesystem)). The node
     picks these lines out of the whole log before it caps its answer at 64 KiB; when they
     alone pass that, or `dmesg` does not answer, the check has no answer (below);
   - `remount`: every datastore unmounted, mounted again and probed.

   The I/O checks run on the datastore whose id sorts first, with the first other healthy
   member by name. Their files live in `/mnt/pve/<storeid>/.pegaprox/kq-<job>/` and are
   removed once these checks are through, also when one fails.

   Only an answer of the node's script rates the kernel. When a check gets no answer, the
   kernel log cannot be read whole, or the job's lease held its command back, PegaProx
   waits up to 10 minutes for the node to be read again. Read in another boot than it came
   up in, or on another kernel, the node went down with the kernel: that check failed. Read
   in the same boot, the answer was lost, not the kernel: the job stops without an entry,
   and so it does when the node cannot be read for those 10 minutes. The node then stays in
   maintenance, pinned for good to the kernel it ran before, and the status says so
   (`kq_interrupted`).
6. **Soak.** The node stays a member without guests for the soak time. Every 2 minutes
   PegaProx reads the domain, and the soak fails on a critical `heartbeat_write_hung`,
   `heartbeat_fence_risk`, `heartbeat_region_failed`, `o2cb_not_running`,
   `kmsg_hb_write_hung`, `kmsg_hb_all_hung`, `kmsg_hb_write_timeout`, `kmsg_hb_io_error`,
   `kmsg_o2net_idle` or `kmsg_o2net_no_conn` of that node. It fails as well when a look
   finds the node on another kernel or in another boot than it came up in: a node that
   crashed and came back runs the pinned kernel, or its boot id changed. A look that cannot
   read the node rates nothing: PegaProx keeps looking, and the soak goes on once the node
   reads again in the same boot. A node that cannot be read for 10 minutes stops the job
   without an entry, in maintenance and pinned as after a missing answer. The soak ends only
   with a look that read the node, and right before the entry is written PegaProx reads the
   kernel the node runs once more.
7. **Passed.** The kernel is rated tested for this cluster, with the checks it passed, the
   node, the soak and who started it. The pins go back as they were (none at all on a node
   that had none, so it boots the newest kernel again), the node leaves maintenance, and
   its guests move back where asked. A pin that does not go back keeps the check in the
   status (`kq_interrupted`) until it is gone; with the kernel pin guard on, the guard lifts
   it, since the kernel the node would boot without it is tested now.
8. **Failed after it booted.** The kernel is rated bad for this cluster, with the check that
   failed, by a job that still holds its lease; one that lost it rates nothing. The node
   leaves the domain again and reboots: the one-time pin went with the boot, so it starts
   the pinned kernel. The reboot goes ahead when the kernel that failed does not let go of
   the domain (a datastore that does not unmount, an o2cb that does not stop): the node then
   leaves the domain with the reboot, and the other members may wait out the dead time for
   it. Back on the pinned kernel, it rejoins, leaves maintenance and keeps the pin, or an
   unplanned reboot would start the kernel that failed. A one-time pin still on the node
   goes first, and the pin stays; where it does not go, the node is not rebooted, stays in
   maintenance, and the status names the one-time pin (`kq_interrupted`). A node the kernel
   reset, and that runs the pinned kernel again already, is not rebooted a second time: it
   rejoins as it is.
   The panel says "Pinned to X because Y failed", the status `kernel_pin_failed`. Scratch
   files the kernel that failed did not let go are removed once the node is back; files that
   stay even then are named in the job's message. The guests stay where the maintenance
   moved them.

Checking the kernel a node runs is the same, with a plain reboot into it: only that kernel
is pinned. When it fails, there is no kernel to go back to. The node rejoins on it, its pins
go back as they were, it leaves maintenance, and the status calls it critical
(`kernel_known_bad`) until it runs another kernel or the entry is cleared.

**How long it takes.** The evacuation, one reboot, the wait for the domain, the checks and
the soak: with the default soak, more than an hour per node. A failed check adds a second
reboot. The check holds the domain the whole time: no other OCFS2 job starts, and the
maintenance and reboot gates hold every other node of the domain while this one is out.

### What a check does not cover

A check never crashes a node, takes its paths away or fences it: on a cluster that carries
guests those stay with lab runs, and an entry of a check on your cluster never claims them.
The panel says so wherever a check on this cluster rates a kernel. A check rates its exact
release for this cluster only; another release of the same series is not rated by it, and
neither is the same release on another cluster.

### Known issues of a kernel

PegaProx keeps a list of OCFS2 issues it works around rather than refuses, with the kernels
each was seen on (`issues` in `GET /api/ocfs2/kernels`). An issue counts for every kernel
until a kernel that carries its fix is marked for its series, and only a kernel that ran in
PegaProx's own tests can be marked. The status names each issue once, with the nodes that
run an affected kernel (`kernel_known_issue`), and the plan of a kernel check says
that the check does not test for it (`kq_known_issue`): a pass rates the kernel, not the
issue. They are notes, never alerts. For most of them the image layout keeps the guests
clear. `dio_fill_crash_loss` is the exception, since only `full` keeps a write the guest
flushed: while a datastore of the domain makes disks with new space in them (any
preallocation but `full`), its note names those datastores and says to put the guests that
must not lose a write on `full`. The plans of `metadata` and `falloc` say the same.

Five issues are listed. The first four are being reported upstream with a fix, the fifth is
fixed upstream, and no kernel is known to carry one of the fixes yet:

- `dio_growth_stale`: a direct write that grows a file can be lost, and the cluster it
  allocates can show old data of a deleted file. Seen on 7.0.2-6, 7.0.14-26 and 7.0.14-30.
  What keeps the guests clear of it is in [Space allocation](#space-allocation).
- `dio_fill_crash_loss`: a direct write into space a disk had not written before can be
  lost when its node crashes, although the flush after it was answered. Seen on 7.0.14-26.
  Disks with preallocation `full` keep it ([Space allocation](#space-allocation)).
- `dead_time_rejoin`: with global heartbeat a node that crashed and starts its heartbeat
  again inside the dead time is never evicted, and every datastore of the domain stands
  still on the other nodes. Seen on 7.0.14-26 and 7.0.14-30. Node bundle 6 holds the
  heartbeat back after a boot ([A node came back inside the dead
  time](#a-node-came-back-inside-the-dead-time)).
- `region_drop_failed_mark`: a heartbeat region removed after it failed keeps counting as
  failed, so one more failed region can fence a node while most of its regions run. Seen
  on 7.0.6-2 and 7.0.14-26. The region a repair takes back in the same job clears the
  mark, and so does a reboot of the node.
- `suballoc_reclaim_deadlock`: a delete that empties a group of an inode or extent allocator
  hands it back to the global bitmap inside its transaction and waits there for the bitmap
  lock, while the journal commit and the writers wait for it. The other nodes then wait for
  the bitmap too, and the datastore hangs on every node (`datastore_hanging`,
  `lock_wait_long`) until the hung nodes are rebooted. Seen on 7.0.2-6 and 7.0.14-30, within
  seconds of two nodes deleting at once; `localalloc` does not keep clear of it. Fixed
  upstream by 107451a4d732, which is in none of these kernels.

### The plan refuses

<!-- kq-refusals -->
| Code | Why | What to do |
|---|---|---|
| `not_a_member` | The node is no member of the domain. | Pick a node of the domain. |
| `node_unreadable` | The node is not online, cannot be logged in to or read, or its kernels cannot be listed. | Bring it up, then plan again. |
| `kq_node_not_healthy` | The node is not a healthy member: a check starts from one. | [A node does not mount](#a-node-does-not-mount) |
| `kq_too_few_members` | The domain has fewer than 2 other healthy members to carry it while the node is away. | Bring the others back first. A domain of 3 nodes needs all three. |
| `kq_node_in_maintenance` | The node is in maintenance already. | Take it out; the check goes in and out itself. |
| `kq_job_running` | Another job works on the domain. | Wait until it is done. |
| `jobs_unreadable` | The running OCFS2 jobs could not be read. | Plan again. |
| `ocfs2_region_lun_missing` | A region LUN of the node has no map or fewer than 2 active paths: o2cb would not come up after the reboot. | [One path lost](#one-path-lost) |
| `kernels_unreadable` | The list of tested kernels could not be read. | Plan again. |
| `kq_kernel_unknown` | What the node boots next cannot be told. | Name the kernel with `kernel=`. |
| `kq_kernel_not_installed` | `proxmox-boot-tool kernel list` on the node does not list the kernel. | Install it first. |
| `kq_kernel_not_ready` | The kernel lacks its initrd or an OCFS2 module. | Install what is missing. |
| `kq_kernel_bad` | The kernel is rated bad. | Clear its entry first if it should be checked again. |
| `kq_kernel_tested` | The kernel is rated tested already: nothing to check. | Nothing. |
| `kq_next_boot_pinned` | The node has a one-time pin for its next boot. | `proxmox-boot-tool kernel unpin --next-boot` |
| `kq_pin_unreadable` | `/etc/kernel/proxmox-boot-pin` names no kernel release. | Pin a release with `proxmox-boot-tool kernel pin`, or unpin. |
| `kernel_pin_admin` | The node carries a permanent pin PegaProx did not set. A check pins on its own and keeps a pin when the kernel fails; yours would then look like PegaProx's. | Remove it with `proxmox-boot-tool kernel unpin`, or check the kernel on another node. |
| `refs_unreadable` | The guests of the cluster could not be listed. | Plan again. |
| `kq_no_target` | No other node can take the guests of the node: the others are offline, in maintenance or kept out of balancing. | Bring a node back or take it into balancing again. |
| `kq_no_datastore` | The domain has no datastore: the check writes and reads on one. | Add a datastore first. |
| `kq_capacity` | A warning only: moving the guests takes other nodes past the memory threshold of maintenance. | Make room first, or go on. |
<!-- /kq-refusals -->

The plan also refuses what every change of the domain refuses: node scripts other than
this PegaProx ships (`scripts_outdated`), a domain blocker in the status, an unfinished
change (`domain_change_pending`), and what the maintenance gate refuses: another node of the
domain out (`ocfs2_second_node`), a filesystem check (`ocfs2_fsck_running`), a member that
cannot be read (`ocfs2_unreadable`).

### Entries, pins and clearing

The entries are in **Tested kernels** in the panel and in `GET /api/ocfs2/kernels`: source
`cluster`, with `cluster_id`, `node`, `soak_minutes`, the checks it passed and, for a bad
one, why. A later check of the same release on the same cluster replaces its entry. A bad
entry stays until an administrator clears it: **Clear** in the list, or
`DELETE /api/ocfs2/kernels/<kernel>?cluster=<cluster id>` with the password.

Clearing does not lift the pin a failed check kept. That pin goes once the kernel the node
would boot without it is tested on this cluster, and only with the kernel pin guard on: check
that kernel again (name it with `kernel=`, since with the pin the node's next boot is the
kernel it runs), or install a newer one and check that. With the guard off, lift the pin by
hand with `proxmox-boot-tool kernel unpin`.

### A node that does not come back

A kernel that never reaches userspace (an early panic, a hang) stays the boot default:
only `proxmox-boot-cleanup.service` drops the one-time pin, and it runs once a kernel
reached userspace. So the node stays down or loops. After 20 minutes the job ends failed,
and the status raises `kq_not_back` (critical) while the node cannot be read. PegaProx
touches nothing else, and the rest of the domain runs on, since the node left it cleanly.

Before it gives up, PegaProx reads the node once more. One that answers from the boot it
had when the reboot was sent never rebooted (a `sudo` that asked for a password, say): its
pins go back as they were, it rejoins and leaves maintenance, and no entry is written. After
a failed check it stays out of the domain and in maintenance, pinned to the kernel it ran
before: reboot it, then rejoin it from the OCFS2 panel.
The way out is on the console of the node: pick the previous kernel in its boot menu, under
"Advanced options" with GRUB
([A node does not come back from its kernel check](#a-node-does-not-come-back-from-its-kernel-check)).
No entry is written: the kernel stays untested, and the reboot gate keeps holding reboots
into it.

**PegaProx restarts during a check**, or another instance takes over. The job is marked
interrupted once its lease runs out, and nothing picks it up again. `kq_interrupted` names the step it stopped at, whether
the node is in maintenance and in the domain, and the pins it carries. Rejoin the node from
the OCFS2 panel if it is out of the domain, take it out of maintenance, and lift a pin the
check set with `proxmox-boot-tool kernel unpin` (`kernel unpin --next-boot` for a one-time
pin); then the check can run again.

### Setup and the kernel pin guard

The wizard's **Kernel** step shows each node's running kernel and the one it boots next,
each rated for OCFS2 with where the rating comes from, under the notice at the top of this
section. Where a node runs a kernel that is not tested on this cluster it asks:

- **Check after setup** (the default in the wizard): once the domain is set up, the status
  loop starts a check of the running kernel on the node the plan named, one whose kernel is
  not tested here, at its next look, in the name of whoever created the domain. It needs
  three nodes. It starts on its own only within 2 hours of the setup, only on that node
  with that kernel, and only while whoever created the domain is still an enabled
  administrator who reaches the cluster. A check held back by another OCFS2 job on the
  domain, or by a node or a list that could not be read, is tried again at the next look
  within those 2 hours. One refused for anything else says why (`kernel_check_pending`,
  with the refusal) and is not tried again on its own: start it from the panel. Where no
  node can take it, the domain is set up without one, and going on needs the
  acknowledgement box as for later.
- **Later**: the status keeps calling the kernel untested until a check ran. Going on needs
  the acknowledgement box.

Through the API this is `kernel_check` (`after` or `later`) on the domain create, and
`kernel_pin_guard` for the guard. A create that does not say `kernel_check=after` sets up
no check: a node reboots only where it was asked for.

The gate covers the reboots PegaProx makes; a crash or a power cut boots the newest kernel
anyway. The **kernel pin guard** covers those. It is on by default for a new domain, chosen
in the wizard and switched in the panel or with `POST .../ocfs2/domain/kernel-pin-guard`
(`enabled`, the Admin role and your password, audited). A domain set up before this
version, or restored from a backup that does not know the guard, has it off until an
administrator switches it on. While a member would boot an untested, unknown, bad
or not ready kernel next, the guard pins the tested kernel the member runs
(`proxmox-boot-tool kernel pin`), and lifts that pin once the kernel the member would boot
without it is tested on this cluster. So **it changes the boot configuration of every
member**: one member per status look, only while OCFS2 changes are switched on, never a
member in maintenance or under a check. It never touches a pin it did not set: an
administrator's pin is reported (`kernel_pin_admin`) and left as it is, and so is a one-time
pin. That holds for one set between the guard's look and its job too: the node refuses the
pin, and lifting the guard's own pin leaves a one-time pin where it is. It notes its pin as
its own before it writes it; a note whose pin someone lifted by hand goes at the next look,
so a later pin of the same kernel stays the administrator's. Where a node's own boot default
does not start the newest kernel, PegaProx keeps its pin until you lift it by hand
(`kernel_pin_guard_pinned` says so). Switching the guard off leaves the pins it set.

A member whose running kernel is not tested either has nothing to pin
(`kernel_pin_guard_nothing`). Right after setup, before any check ran and with no kernel
marked as tested, that is every member: the guard starts to work once a check rated the
kernel the members run.

## Switch it on

An administrator whom no tenant and no cluster list limit turns it on in **Settings >
Server**, OCFS2 block, or through the API:

```sh
curl -X POST https://<pegaprox>/api/settings/server \
     -H 'Content-Type: application/json' -H 'Authorization: Bearer <api token>' \
     -d '{"ocfs2_enabled": true}'
```

Anyone else gets 403 `OCFS2_ADMIN_ONLY`. A save that does not name a switch leaves it as
it is. The switches hold for every cluster of the installation. All are off on a new
installation but `ocfs2_online_regions` and `ocfs2_online_grow`, which the lab ran: region
changes in every region stage, and grows under load and one cut off half way, which the next
Grow finished ([Grow a datastore](#grow-a-datastore)). They act only once `ocfs2_enabled` is
on, and an admin can switch them off like the others. `ocfs2_journal_fence` is on until
someone saves it as well, and it is the nodes' own: PegaProx writes it to
`/etc/pegaprox/ocfs2/jfence` with the node scripts (a domain or a node set up, **Update node
scripts**), and the nodes act on it by themselves. A change reaches a domain with its next
**Update node scripts**, which needs `ocfs2_enabled`; until then the status names each node
that runs otherwise (`journal_fence_differs`). A node without the file, or with one it cannot
read, fences. `ocfs2_vm_start_guard` is the nodes' own in the same way, on until someone saves
it, in `/etc/pegaprox/ocfs2/vmlock`: switched off there, the hookscripts do nothing, no holder
starts and the ones that run let go within 30 s (`vm_start_guard_differs` names a node that
runs otherwise). PegaProx sets the hookscript on new VMs only while it and `ocfs2_enabled` are
on.

| Switch | What it allows |
|---|---|
| `ocfs2_enabled` | every write: domains, datastores, nodes, regions, jobs, fixes |
| `ocfs2_online_grow` | rescan and grow of a mounted datastore, on top of `ocfs2_enabled`; on until someone saves it |
| `ocfs2_online_regions` | region changes while o2cb runs, on top of `ocfs2_enabled`; on until someone saves it |
| `ocfs2_fast_clone` | clones by reflink, on top of `ocfs2_enabled` |
| `ocfs2_journal_fence` | a node whose journal of a datastore aborted fences itself ([A node aborted its journal](#a-node-aborted-its-journal)); on until someone saves it, it reaches the nodes with their node scripts |
| `ocfs2_vm_start_guard` | a VM with disks on a datastore runs on one node at a time ([The VM start guard](#the-vm-start-guard)); on until someone saves it, it reaches the nodes with their node scripts |

With `ocfs2_enabled` off, PegaProx writes nothing to the nodes for OCFS2 and formats
nothing. Mounted datastores stay mounted, the nodes keep booting with them, and the status,
discovery, LUN list, plans, lock explanations and support bundles still work. The fill
limit of a datastore can be set with the switch off, since it only stops PegaProx's own
disk operations.

## Install and update

### The node packages

PegaProx needs ocfs2-tools, multipath-tools, sg3-utils and open-iscsi on every domain
node. They come from Debian. The domain job installs missing ones only when you agree to
it in the first step of the wizard, after a dry run with `apt-get -s` that must remove and
upgrade nothing else; adding a node asks the same. Afterwards ocfs2-tools is held with apt,
and the apt hook stops dpkg from touching the held packages while anything OCFS2 is
mounted: their maintainer scripts stop o2cb, rewrite its configuration or unmask
`ocfs2.service`.

To install them yourself, write multipath.conf first
([SAN, LUNs and multipath](#san-luns-and-multipath)), then
`apt install ocfs2-tools multipath-tools sg3-utils open-iscsi`. The package installs
multipath-tools into the initramfs as well.

A rolling update can update the held packages too (**Also update the held OCFS2
packages**, off by default): only on a node that has left its domain, unhold, install,
hold again, then the o2cb defaults, the drop-ins and the mask are checked.

### The node scripts

The node scripts and units ship with PegaProx, in `packaging/ocfs2/`:

| Install | Where the scripts are | How they are updated |
|---|---|---|
| git | `packaging/ocfs2/`, copied by deploy.sh | the in-app update (version.json lists every file) |
| apt (deb, appliance) | `/usr/lib/pegaprox/packaging/ocfs2` | the package update |
| rpm | next to the code | the package update |
| Docker | in the image | pull the image and recreate the container |

Each file carries the line `PegaProx OCFS2 node bundle 19`, and every change to one of them
comes with a new number. The node keeps the number and a sha256 over all the files; when a
node runs other scripts than this PegaProx ships, the status says `scripts_outdated`, and
names a node with the same number but other files another build of it. **Update node scripts**
(`POST .../scripts`, the Admin role) writes them to every domain node that answers,
without unmounting anything; nodes that are off stay listed. A node whose scripts are
newer than the ones of this PegaProx is refused (`scripts_newer_on_node`): update PegaProx
first. Region, node, fsck and slot changes and leaving a domain for maintenance refuse
while a node runs other scripts.

## Set up a domain

### The wizard

**Set up an OCFS2 domain** has seven steps:

1. **Prerequisites**: the nodes, read live (`/preflight`): versions, modules, packages
   (with your consent to install missing ones), multipath, iSCSI, network, firewall, and
   the support note.
2. **Datastore LUN**: the LUN of the first datastore, from the LUNs every chosen node sees
   (`/luns`, with a deep check per LUN). Its array name is asked for.
3. **Options**: storage id, the nodes the domain will grow to, snapshot mode, space
   allocation, guest TRIM, the daily trim, the aio auto-fix and HA maintenance on a
   missing mount.
4. **Domain**: the display name, up to 5 heartbeat LUNs (the two smallest free ones of up
   to 16 GiB ticked), the region target, the primary array where one carries half, the
   single region acknowledgement where it applies, and the dead time.
5. **Kernel**: the kernel each node runs and boots next with its rating, the note that
   Proxmox does not support OCFS2, the kernel check after setup or later, and the kernel
   pin guard ([Setup and the kernel pin guard](#setup-and-the-kernel-pin-guard)).
6. **Plan**: every refusal, warning and step, the regions before and after, the threshold
   and dead time, the slots and sizes.
7. **Job**: its steps as they run.

To start it you type the last 8 characters of each LUN it formats, in the order of the
plan, plus the dead time acknowledgement when a fast one asks for it, and your password.
The job then writes the firewall IPSet and rule, installs packages where you agreed, holds
ocfs2-tools, writes the node files and units, formats the LUNs, adds the regions, starts
the SAN unit and o2cb, checks that every node heartbeats on every region, mounts the
datastore on every node with an O_DIRECT and an io_uring probe, creates the Proxmox VE
storage and keeps the domain in the database.

Jobs are `running`, `done`, `failed`, `partial` or `interrupted`, and kept 90 days. A job
holds a lease; when PegaProx restarts or another instance takes over, the job is marked
`interrupted` and nothing resumes it: make a new plan. `partial` means the job could
neither finish nor take everything back, and its log names what is left. A failed job
takes back what it did where it can: packages stay installed, and a LUN it formatted is
named, never wiped.

### Growth and node slots

Every node that mounts a datastore needs a slot, and the slots are fixed when it is
formatted: raising them later takes the datastore offline on every node
([Check the filesystem](#check-the-filesystem) uses the same offline hold). So the wizard
asks how many nodes the domain will grow to, up to 32, and every datastore it formats gets
a slot for each of them plus 8 spare, at least twice the nodes it has now, at most 255
slots. The setting only sizes the slots: a domain takes 3 to 8 nodes in this version.

Each slot keeps a journal of up to 128 MiB; the journals may take 5 % of the LUN, and the
allocator wants 1 GiB on top. That gives the smallest LUN:

<!-- slot-sizes -->
| Nodes now | Planned for | Slots | Journals | Smallest LUN |
|---|---|---|---|---|
| 3 | 3 | 11 | 1.4 GiB | 28.5 GiB |
| 4 | 4 | 12 | 1.5 GiB | 31 GiB |
| 8 | 8 | 16 | 2 GiB | 41 GiB |
| 4 | 16 | 24 | 3 GiB | 61 GiB |
| 4 | 24 | 32 | 4 GiB | 81 GiB |
| 4 | 32 | 40 | 5 GiB | 101 GiB |
<!-- /slot-sizes -->

A smaller LUN is refused (`lun_too_small`). The status warns when a datastore has no spare
slot (`slots_no_spare`) and raises a critical when it has fewer slots than the domain has
nodes (`slots_too_few`). **Raise slots** (`POST .../datastores/<storeid>/slots`) takes the
datastore offline on every node, runs `tunefs.ocfs2 -N`, checks the filesystem and mounts
it again; guests with disks there must be stopped first, or stopped by the job on request.

### What a job leaves behind

Every node step is a fixed script that reads its values from a checked document, never
from the command line. A step that gives no whole answer counts as failed, never as
"nothing found". The job log names every node and step. When a job ends `failed` or
`partial`, read its log before you plan again: the next plan reads the nodes afresh and
says what it found.

## Datastores

### Add

**Add datastore** (`POST .../datastores`, `cluster.admin` and `storage.create`) formats an
empty LUN of every domain node:

```
mkfs.ocfs2 -b 4K -C 1M -T vmstore -J block64 -N <slots> -L <storeid> --cluster-stack=o2cb --cluster-name=<cluster> --global-heartbeat <device>
```

`-T vmstore` turns on refcount (for reflink) and unwritten extents (for falloc), among
others. The datastore is mounted at `/mnt/pve/<storeid>` on every node, probed with
O_DIRECT and io_uring, and becomes a Proxmox VE directory storage with `content images`,
`is_mountpoint yes`, `shared 1`, its preallocation and its nodes limited to the domain.
Content is images only: containers on OCFS2 are not supported (`container_on_ocfs2`). The
plan says whether the LUN becomes a region as well.

### Snapshots inside the qcow2 or as a volume chain

Chosen per datastore when it is created, and fixed once the Proxmox VE storage exists:

- **Inside the qcow2** (the default, what Proxmox VE does): taking a snapshot of a running
  VM stops it for a moment, measured 2.0 s with 200 GiB allocated; deleting one stops the
  I/O of all its disks, 1.75 s there. Both grow with the allocated size.
- **As a volume chain** (opt-in): taking a snapshot stops the VM for about 0.3 s whatever
  its size, and deleting one does not stop it. A technology preview on Directory storages
  in Proxmox VE 9.3, and it needs Proxmox VE 9 on every node
  (`volume_chain_needs_pve9`).

Both stay thin on the array. The pauses were measured from outside the guest, by ping,
because a guest cannot see its own stop.

The two differ with the kernel issue of growing images ([Space allocation](#space-allocation)):

- **Inside the qcow2**, a snapshot shares every cluster of the disk with the image, so each
  later write that changes one takes a new cluster at the end of the file, with `metadata`
  too. While a snapshot exists the image grows again and its writes are exposed. Measured on
  the lab on 06.12.2026: taking the snapshot put 64 KiB at the end of a 4 GiB `metadata`
  image, a 256 MiB direct write after it grew the image 256 MiB past its preallocated length,
  and deleting the snapshot left that length (the freed clusters lie inside the file). The
  same holds for a backup tool that takes a snapshot of the VM first, for as long as the
  snapshot is there. The status names the VMs with such a snapshot
  (`snapshots_expose_writes`, a warning, critical while one runs with cache none or
  directsync), and a snapshot taken through PegaProx answers with a `warning` saying so.
  Delete a snapshot you do not need.
- **As a volume chain**, the guest writes into a new overlay file. Proxmox VE creates it with
  the preallocation of the storage (and with 128 KiB clusters and subclusters), so with
  `metadata` the overlay has its full length from the start and stays clear of the issue.
  This was read in the Proxmox VE source (libpve-storage-perl 9.1.13, the version the lab
  runs, and 9.1.26), not run in the lab; neither was how long a snapshot of a large disk takes
  then, nor what deleting a snapshot of a chain writes.

### Space allocation

How a new disk takes its space, per datastore (`preallocation`). The choice reaches new
disks only. Measured in the lab, 4 KiB writes each into new space, relative to thin:

| Mode | What it does | Small first writes | After a node crash |
|---|---|---|---|
| `metadata` (default) | the qcow2 tables are written at creation, so the image has its full length; the data stays thin | 1.2 to 1.4 times slower (06.12.2026); subclusters do not make it faster | as thin; the last writes into new space can be lost on the crashed node (below) |
| `falloc`, reserved (lazy zeroed) | the whole size is reserved on the datastore at once; the array stays thin | 1.3 times slower (06.12.2026), about as `metadata` | as thin in one run (writes into reserved space waited 64.6 s with a dead time of 60 s), only the pause at the eviction in another (9.6 s); the last writes into reserved space can be lost on the crashed node (below) |
| `full`, written (eager zeroed) | zeros are written at creation, so the guest only overwrites | about 20 times faster than thin | only the short pause at the eviction, 5 to 13 s in the lab |
| `off`, thin | the disk grows at the end of the image as the guest writes; only with your acknowledgement, see below | 1 | writes into new space wait the whole dead time |

- Overwrites of written blocks cost the same in every mode, and the same as on ext4 on
  the same array. Sequential first writes of thin reached 93 % of ext4.
- Measured on the lab on 06.12.2026, 16384 small writes each into a new MiB
  (`qemu-img bench`, cache none, aio native, the guest stopped) on two nodes with two
  kernels: `metadata` took 17.8 to 19.0 s, thin 13.6 to 14.8 s. With 128 KiB clusters and
  subclusters `metadata` took 20.3 to 20.9 s, so subclusters do not make a `metadata` disk
  faster; thin with them took 8.4 s, the fastest layout. That is the layout the datastore
  option **Subclusters** gives the disks PegaProx makes ([Subcluster disks](#subcluster-disks)),
  and the one Proxmox VE gives every overlay of a volume chain. `falloc`, measured the same
  way on one node: 18.3 s against 19.2 s for `metadata` and 14.1 s thin. The figures
  measured on 01.12.2026 (6 to 8 times thin) did not hold when measured again. `metadata` is what Proxmox VE uses for Directory
  storages by default. The status names the mode of each storage
  (`storage_preallocation_mode`).
- `falloc` keeps the datastore from running full under a guest. It needs unwritten extents
  in the filesystem (`falloc_needs_unwritten`).
- `full` is the choice for latency-critical guests. It costs time at creation, since the
  whole size is written once at the write speed of the array (the lab array compresses
  zeros, so its time says nothing about other arrays), and the whole size on arrays that do
  not detect zeros. Guest TRIM would make such a disk thin again, so the plan warns about the
  two together (`guest_trim_full`).
- `falloc` and `full` are refused with volume chains: every snapshot would reserve the
  whole size again (`falloc_with_chain`). The fill level counts their virtual size.

Every guest on a datastore shares its stall after a node crash. Several smaller datastores
keep that stall to fewer guests; put the guests that cannot wait on `full`.

**Growing images and the current kernels.** On the kernels the lab ran (7.0.2-6, 7.0.14-26
and 7.0.14-30) OCFS2 can lose a direct write that grows a file: the guest is told the write
is done, and the space the write allocated can show its old contents instead, which can be a
deleted file of another guest. Nothing is logged, and the fill level plays no part: the lab
reproduced it at 5 %, 20 to 30 % and 89 to 99 % full, in local and in cluster mode. It hits
images that grow while the guest writes with cache=none or directsync, cache=none being the
Proxmox VE default: a thin qcow2, and a raw file that grows. A fix is being reported
upstream; until a kernel is known to carry it, every kernel counts as affected
([Known issues of a kernel](#known-issues-of-a-kernel)).

**Writes into new space and a node crash.** On the same kernels a direct write into space a
disk has not written before, a hole of a `metadata` or thin image or reserved space of a
`falloc` one, is on the array when the guest's flush is answered, but the change that maps
that space to the file is committed only with the node's next journal commit. When the node
crashes before it, the write is lost although the guest was told it is stable: the space
reads as zeros again. In the lab the last write before a crash was lost on a `metadata` and
on a `falloc` disk, and nothing on a `full` one, which overwrites in place
(`dio_fill_crash_loss`, [Known issues of a kernel](#known-issues-of-a-kernel)). Other
writers on the same node commit the journal often and keep the window short; without them
it is up to the journal's commit interval. Put guests that must not lose a write they
flushed, databases above all, on `full`; Guest TRIM makes space new again and brings them
back into the window. The status note of the issue names the datastores that make such
disks (`kernel_known_issue`). The fix is on ocfs2-devel since 18.12.2026 ("ocfs2: synced
O_DIRECT writes lost on a node crash").

What avoids the lost growing write, as measured in the lab: an image that has its full length before the guest
writes. That is qcow2 with `metadata` (it stays thin), `falloc` or `full`, and raw disks,
which Proxmox VE creates at their full length. So `metadata` is the default. cache=writeback
avoids it too, since it writes without O_DIRECT, but it changes how every guest caches, and
PegaProx does not set it.

`off` stays selectable. A plan that sets it is refused (`preallocation_off_needs_ack`) unless
you acknowledge the risk (`thin_ack`, the box under the choice), and then carries the
warning `preallocation_exposes_writes`; the datastore options route asks the same. An import
that keeps a storage with `off` says so in its plan. A storage that makes thin disks is
critical in the status (`preallocation_exposes_writes`), and its datastore row offers
**Set to qcow2 metadata** (`PUT .../datastores/<storeid>/options` with
`{"preallocation": "metadata"}`). A change of the preallocation is synchronous and runs no
job: the route sets the storage in Proxmox VE first and the database second, and answers
200 (`affects: new disks only`) once both are written; the audit log has it as
`ocfs2.datastore.options`. Only a change of the daily trim or of the write barriers
([Write barriers](#write-barriers)) runs a job.

**Images that still grow.** A new preallocation reaches new disks only. The status compares
the length of every qcow2 and raw file on a datastore with the virtual size Proxmox VE gives
for it: one whose file is shorter still grows at its end (`images_growing`, a warning,
critical while a running guest writes to one with cache none or directsync), listed with its
guests. The ways out, as measured in the lab:

- while the guest runs: **Move disk** to a datastore with `metadata`. Proxmox VE creates the
  target with the preallocation of the target storage and mirrors into it. A move within the
  same storage needs a format change, so in practice this is another datastore or a
  temporary one;
- with the guest stopped: `qemu-img convert -p -f qcow2 -O qcow2 -o preallocation=metadata
  old.qcow2 new.qcow2`, then the new file in place of the old one;
- with the guest stopped, in place: read the size the image can grow to with
  `qemu-img measure -O qcow2 old.qcow2` (its fully allocated size) and extend the file to it
  with `truncate -s '>'<size> old.qcow2`. The `>` makes truncate extend only: measure leaves
  out what internal snapshots take, so the file of an image that has them (`qemu-img snapshot
  -l old.qcow2` lists them) can be longer than that size already, and a plain `-s <size>` would
  cut off clusters still in use; truncate leaves such a file as it is. No data is written;
  qcow2 takes its next clusters from inside the file. This was tested with the image closed
  only. It repairs nothing that was lost before, and growth past that size, such as internal
  snapshots, is exposed again (`snapshots_expose_writes`, see
  [Snapshots inside the qcow2 or as a volume chain](#snapshots-inside-the-qcow2-or-as-a-volume-chain)).

`qemu-img resize --preallocation=metadata` does not help: it preallocates only the new range.
PegaProx does not extend images itself in this version.

### Subcluster disks

Proxmox VE makes a new qcow2 disk with 64 KiB clusters, and its API takes no qcow2 option.
With the datastore option **Subclusters** (`subclusters`, off by default) PegaProx makes
the new qcow2 disks of its own calls (create VM, add disk, a config change that adds one)
on the node itself, with 128 KiB clusters split into subclusters (`extended_l2`), and
then attaches them. That avoids the zero fill around a first write, which helps thin disks:
in the lab small first writes on thin got 1.8 times faster, level with thin on ext4, and
on 06.12.2026 thin took 8.4 s with subclusters against 13.6 to 14.8 s without. Disks with
`metadata`, the default, gain nothing from it: they took 20.3 to 20.9 s with subclusters
against 17.8 to 19.0 s with 64 KiB clusters ([Space allocation](#space-allocation)), so the
option stays off by default. Whatever refuses or fails on
the way falls back to Proxmox VE's own allocation of the same drive, and the answer says
so. A call that gets no answer, or an answer that does not say how it ended (a proxy that
lost the node behind it, such as 596 from pveproxy), may still be carried out: PegaProx
deletes no disk it made then and names each one in the answer. Disks made in the Proxmox
VE GUI keep 64 KiB; on a volume-chain storage Proxmox VE 9.3 gives every snapshot overlay
this layout by itself. A disk PegaProx makes gets the modes Proxmox VE gives its own: 0640
for the image, and 0740 for a VM folder it has to make (`images/<vmid>`). Subcluster disks
made by PegaProx ran in the lab on 06.12.2026: made on the node, read back with 128 KiB
clusters and subclusters at their full length, attached, and named in the answer
(`ocfs2_subclusters`).

### Discard and the daily trim

Space freed inside a guest goes back to the array in two steps:

1. **Guest TRIM** (`guest_trim`, per datastore, off by default): new disks PegaProx makes
   there get `discard=on`, and the drive fix (`POST .../drive-fix`) sets it on existing
   ones (`datastore_disks_without_discard` lists them). QEMU then punches holes into the
   qcow2. In the lab a qcow2 with 2.1 GiB of data shrank to 5 MiB that way. Recommended
   for thin and reserved datastores, not for `full`.
2. **The daily trim**: OCFS2 does not discard online, so `pegaprox-ocfs2-trim.timer` runs
   on every node once a night at a random time from 02:00 to 06:00. The first node that
   takes the cluster-wide lock of a datastore runs `fstrim` on it, and the others skip it
   when it was trimmed within 20 hours: one `fstrim` trims the whole shared volume. A
   trim at any time of the day counts the same way, so after a trim by hand (or by the
   unit started by hand) every node skips the next night. It runs at idle I/O priority. In the lab `fstrim` returned 85.4 GiB in 0.6 s, and an
   appending writer on another node saw at most 3 ms meanwhile. Per datastore it can be
   off (`space_reclaim`). A datastore PegaProx holds offline (a filesystem check, a slot
   change) is left alone (`offline`), and a hold that comes during a pass ends it before
   its next part. The datastores take turns at going first, one further each UTC day, and a
   run begins a datastore only while its whole 2 hours still fit into the 6 hours the unit
   gives the run; one left out goes first on a later night.

   While `fstrim` runs, every write that allocates space waits on every node of the
   volume, overwrites do not. On an array that takes discards slowly that is minutes: in
   the lab, with discards held to 10 a second, a whole-volume trim took 101 s and
   allocating writes waited 25 to 36 s on all three nodes. So the trim (node bundle 7)
   goes in parts of 8 GiB, at most 1024 of them, and waits as long as a part took before
   the next. A part that takes longer than 10 s ends the night's run (`trim_slow`; 30 s
   before node bundle 9). Since node bundle 8 the next night begins right after the last
   part trimmed (the volume keeps that in `.pegaprox-trim.next`, counted from 0), so a slow
   array is trimmed over several nights without the same parts again; the journal line
   names the parts (`data1: trimmed, 19 of 19 part(s) of 8 GiB from part 8`) and the state
   file keeps them. That note holds only for the number of parts it was written with. A
   grow adds parts of 8 GiB, so after most grows the note no longer fits: the next run
   starts at the part the UTC day picks (the days since 1970 modulo the number of parts)
   and goes over every part from there to the last and on from the first to the one
   before it, as a run without a note does, instead of going on where the stopped pass
   ended. Above 8 TiB the volume is
   cut into 1024 parts whatever its size, so their number stays, and the run goes on at
   the noted part, now of the new part size. In the lab a pass that a slow part had
   stopped after 1 of 13 parts was followed, after a grow to 178 parts, by a run that
   started at part 148 and trimmed all 178 in 4 s. A healthy array trims a part in well
   under a second (20 to 120 ms in the lab). A slow part holds the allocating writes of every node for up to its whole length:
   in the lab, with discards held back on one node, once 2.5 to 3.0 s of a 50 s part and
   another time 19.5 to 21.4 s of a 33 s part.

   A pass a slow part ended counts as done for 6 hours only, the rest of that night, not
   20 (node bundle 11): the volume names it in `.pegaprox-trim.open`, the nodes after it
   note how far it got, and the status keeps `trim_slow` and the parts in `trim_last` until
   a pass ends whole. Before, a pass stopped during the day kept every node from trimming
   the next night, and the node that ran it forgot it was unfinished (in the lab a slow pass
   at 18:33 left 12 of 13 parts untrimmed that night).

The status shows the last trim (`trim_last`), a failed one (`trim_failed`), one a slow
part stopped (`trim_slow`), and warns when a datastore was not trimmed for more than three
days (`trim_overdue`) or no node runs the timer (`trim_timer_missing`). In the lab the trim
unit trimmed on one node, a second node found `done-elsewhere`, and a crash of the
trimming node left no stamp and a free lock, so the next run trimmed cleanly. Guest TRIM
shrank a guest's qcow2 from 2.03 to 1.03 GiB with its files intact. Space trimmed is new
space again: a write there waits the dead time on the other nodes after a crash and falls
under `dio_fill_crash_loss` ([Space allocation](#space-allocation)), which is why guest
TRIM stays off by default.

### Write barriers

OCFS2 mounts with `barrier=0` unless it is told otherwise. Without barriers neither a journal
commit nor an `fsync()` or `fdatasync()` sends a cache flush to the LUN, and neither does the
flush of a guest with `cache=none`. On an array whose LUN reports a volatile write cache, a
write the guest was told is stable, and the order of the journal, are then not safe from a
power loss of the array: in the lab a write that `fdatasync` had returned for sat only in
the RAM of the array for up to about 5 s. A guest disk with `cache=unsafe` ignores the
flushes of its guest: barriers keep nothing of what such a guest writes. Each node tells
what the block layer makes of the cache of a LUN in `/sys/block/<dev>/queue/write_cache`:
`write back` passes the flushes on to the array, `write through` drops them, and then
barriers cost nothing.

A new datastore gets `barrier=1` on its fstab line: one PegaProx creates, the first one of a
domain, and one it imports while no node has it mounted. Its plan says what that keeps and
costs (`write_barrier_planned`). An import of a datastore in use changes no mount and takes
the barriers over as its mounts run them: off where none of them has `barrier=1`
(`write_barrier_kept_off`), else on, and a mount without them keeps running that way until
a remount (`write_barrier_after_import`). A node that has it mounted gets the new fstab line
only once the datastore is kept, so an import that fails leaves the line of a datastore in
use as it was; one that node does not take then ends the import `partial`, and **Update node
scripts** writes it. A mount that runs with barriers when the job comes, where the plan found
none, makes the job ask for a new plan. A datastore made by an earlier version of PegaProx
has none until you turn them on.

**What they cost**, measured on the lab SAN on 18.12.2026 (ZFS volumes with `sync=standard`
and no separate log device, every map and path reporting `write back`, one node writing, 60 s
per run, twice each):

| Workload | `barrier=0` | `barrier=1` |
|---|---|---|
| 4 KiB overwrite, `fdatasync` after each | about 3460 writes/s, p50 0.26 ms | about 1180 writes/s, p50 0.79 ms |
| 4 KiB into new space, `fdatasync` after each | about 356 writes/s | about 107 writes/s (-70 %) |
| 1 MiB sequential, `fdatasync` every 64 MiB | about 148 MB/s | about 48 MB/s |

With `barrier=0` `fdatasync` returned after 0.0 ms and sent no flush; with `barrier=1` each
one sent exactly one flush to the LUN, about 0.5 ms on that array. A writer that never
flushes pays nothing. ext4 on the same LUN flushes the same by default: the cost is that of
flushes the array honours, not one of OCFS2. The lab is nested, so take the ratios, not the
figures; other arrays give other ones.

**The status** names, per datastore, the nodes that have it mounted without `barrier=1`
while their map of its LUN reports `write back` (`write_barrier_off`, a warning). That
includes a node whose mount is older than a line with `barrier=1`. A map that reports
`write through` is no risk and nothing is said; a node whose write cache cannot be read is
unknown for it. A datastore you keep without barriers gets a note instead
(`write_barrier_off_acknowledged`). The panel shows the state in the datastore's options
(**Write barriers**: yes, no, or off and acknowledged).

**Turn them on** with **Write barriers on** in the row's menu or in the datastore options
(`PUT .../datastores/<storeid>/options` with `{"write_barrier": true}`, `cluster.admin` and
`storage.config`, with the switch on). It is a job under the claim of the domain (202):

1. the fstab line with `barrier=1` on every node of the domain, on all of them or on none: a
   node that does not take it fails the job, and the line goes back on the others;
2. the database row;
3. a remount of each node that has the datastore mounted, one after the other:
   `mount -o remount,barrier=1 /mnt/pve/<storeid>`, then the options the kernel runs are read
   back. Nothing is unmounted and the guests keep running. A node where it is not mounted
   takes the line at its next mount; one whose mountpoint holds another filesystem fails.

A node whose remount fails is named in the job, which ends `partial`; the fstab line and the
database keep the new value, that node runs as it was, and the status names it until
**Write barriers on** once more remounts it (the action is offered while the last look saw a
node without them). A remount writes out what the node holds first: one that takes longer
than 60 s is waited for 30 s more and never killed. One that still runs then, or whose node
gave no answer, holds the nodes after it back, as no two remounts run at once; the job names
them, and a later remount on that node starts only once it has ended (a lock in
`/run/pegaprox-ocfs2`). The remount is refused while the last look shows the datastore hanging
or read-only on a node (`datastore_hanging`, `datastore_read_only`), while it is held
offline or under fsck, and while another job works on the domain. With nothing to do the
route answers 200 without a job, but not while a job works on the domain
(`domain_job_running`): that one may be about to change them. In the lab a remount
switched a live mount on and off (exit 0, the same mount, no kernel line); the first one on
a node took 4 s while it wrote out what the node held, later ones 0.2 to 0.5 s. The job ran
in the lab through this route on 18.12.2026: on took 2.1 s for three nodes, off 1.6 s, the
fstab lines and mounts were byte for byte as before after the way back, no kernel line, and a
guest on the datastore kept running; it did not write while the job ran, so a remount while
guests write on that node is still untested.

The 202 answer carries the datastore as read right after the job started, which may or may
not hold what the job sets yet, and, apart, `pending`: what the job sets (`write_barrier`,
`barrier_ack`, `space_reclaim`) once it gets that far. A job refuses a datastore that was
removed and made again under the same id since the request was read (`datastore_changed`).

**Keep them off** only with your word: `{"write_barrier": false, "barrier_ack": true}` (the
box under the choice in the panel). Without `barrier_ack` the route refuses
(`write_barrier_off_needs_ack`). On a datastore that has barriers that is the same job the
other way, with `barrier=0`; on one without them it keeps your acknowledgement in the
database, changes nothing on the nodes, and turns the warning into the note. Where the last
look saw a node that still runs with them (one an earlier job did not remount), the same
request with `barrier_ack` remounts it without them; the panel offers that with the word once
more. The audit log has both as `ocfs2.datastore.options`.

Off writes the row before the fstab lines, on after them: should PegaProx stop between the
two, the side that still has `barrier=1` is the fstab line, so the next mount has them, and
either change sent once more finds the node to put right.

### Fast clone

With `ocfs2_fast_clone` on, a stopped VM whose disks all sit on one datastore is cloned by
reflink: the clone shares the blocks of its source until either writes them. In the lab a
reflink took 5 to 35 ms for 1 to 20 GiB, the source stayed unchanged when the clone was
written, and the other node read the clone byte for byte. The first write to a shared
block copies one cluster (1 MiB), so a clone that rewrites much of its disk is slower at
first. Those first writes of all clones of one source, and of the source itself, take
turns across the whole cluster, as they change the source's shared refcount tree: in the
lab, while four clones on two nodes wrote, the first write of a clone on the third node
waited 117 to 121 s and its guest agent stopped answering; six clones writing together saw
a median of 400 ms and up to 3.4 s per write. Fast clones suit templates whose clones
write little at first; give clones that rewrite much a full copy. The new VM gets a VM
generation id of its own from Proxmox VE, not the source's.

Choose **Fast clone** in the clone dialog (`method reflink`; `GET .../fast-clone` says
whether a VM qualifies and why not). The job creates the empty VM first, so the new id
belongs to it before a byte is written, then reflinks the images under the source's config
lock, then attaches them. A failure removes only what the job made. Refused, among others:
a running or locked VM, a VM with snapshots, a linked clone source, disks on two
datastores, a target storage outside the datastore, a datastore without refcount
(`datastore_no_refcount`), a datastore that is unhealthy, full or busy. There is no fall
back to a full copy: clone normally instead. In the lab a fast clone of 8 GiB of random
data took 2.8 s against 167 s for a full copy, used no space on the array, shared every
extent and read back byte for byte; copy-on-write kept source and clone apart; crashes of
the nodes running clones under load lost no acknowledged write and left the images
clean; a start of the source during a fast clone made the job roll back and leave
nothing.

### Import

**Import datastore** (`POST .../datastores/import`) takes over an OCFS2 of this domain on
a LUN as a datastore without formatting: after a datastore was removed, or when the
database lost its row. It refuses a filesystem of another cluster, one with local
heartbeat, one whose UUID belongs to a domain already, one mounted outside the domain,
one with fewer slots than nodes, and one without unwritten extents, which the direct I/O of
the guests needs (`import_needs_unwritten`; add them with `tunefs.ocfs2
--fs-features=unwritten` while it is unmounted on every node). An existing Proxmox VE directory storage on its
mountpoint is taken over, with its snapshot mode, which cannot change.

### Mount missing

**Mount missing** (`POST .../datastores/<storeid>/mount`) runs the SAN unit (again where
o2cb is stopped and the unit is still active from its last run), then starts o2cb and the
datastore unit where the datastore is not mounted; an o2cb taken offline by hand
(`o2cb.init offline`, which leaves `o2cb.service` active) is stopped first, as a start alone
does nothing for it. It waits while the last look of the status shows a node the lock
manager still counts, a hanging datastore or a lock that waits past 30 s. It never formats
and never writes the filesystem. It also brings a datastore back from an offline hold (**Mount again**); one
whose check was not clean comes back only as a **release**, with `storage.config` and
your password.

### Remove

**Remove** (`DELETE .../datastores/<storeid>`) disables the storage, unmounts the datastore
on every node (a busy mount stops the job, nothing is killed), removes its files and the
fstab line, deletes the storage and forgets the datastore. It refuses while a guest disk, a
backup job, an HA resource or another storage inside the mountpoint uses it, and while it
is held offline. Its region is removed or moved first, unless you keep the LUN as a
heartbeat LUN (`keep_as_heartbeat`). The LUN keeps its filesystem; wiping it is up to the
array. To use it again, clear it on the array or with `blkdiscard`; `wipefs -a` is not
enough ([Remove everything](#remove-everything)).

### The aio mode of guest disks

io_uring on OCFS2 over dm-multipath fails the writes that grow a qcow2
([Known Proxmox VE issues](#known-proxmox-ve-issues)), and Proxmox VE gives a disk on a
directory storage io_uring whenever the drive names no aio of its own. PegaProx gives
every disk it creates, imports, clones or moves onto a datastore `aio=native` (`threads`
where the cache mode is not direct). A new VM whose SCSI disks land on a datastore gets the
VirtIO SCSI single controller and `iothread=1` on those disks, where the create names no
controller of its own: without an iothread a guest stood still as a whole for 73.7 s after a
node crash in the lab, with one only its disk waited. A SCSI disk added to a datastore
(Add disk) on a VM with VirtIO SCSI single, or created on one whose create names that
controller, gets `iothread=1` as well; an iothread the dialog names stays. For disks made
elsewhere:

- the **aio auto-fix** (domain option, on by default) switches a stopped guest's disk
  before its next start and keeps every other drive option byte for byte; a running guest
  gets the change as pending and stays listed;
- the **one-click fix** (`POST .../aio-fix`) does the same for the guests you pick.

A pending aio change needs a stop and start of the guest. A reboot inside the guest
applies nothing, and neither does a live migration. Every change is audited per drive.

### Backups

To Proxmox VE a datastore is a directory storage, a type Veeam and Commvault both list as
supported. In the lab:

- **Veeam Backup & Replication 13.2** (the appliance with its Proxmox VE plugin) backed up a
  running VM in HotAdd mode and restored it as a new VM onto the datastore. The restored
  image read back the same from another node and was as thin as the original (137 MiB of
  4 GiB). Veeam took no Proxmox VE snapshot of the VM.
- **A snapshot-based backup the way Commvault's agent takes it** was simulated; Commvault
  itself was not run. A Proxmox VE snapshot of the running VM while its guest wrote on, the
  disk as of the snapshot read on the VM's node and on another node, the snapshot deleted
  with the VM running: the read held the old data, the VM kept its new data, and
  `qemu-img check` found nothing. While such a snapshot exists the image grows past its
  preallocated length and the status names the VM
  ([Snapshots inside the qcow2 or as a volume chain](#snapshots-inside-the-qcow2-or-as-a-volume-chain)).

A disk still on io_uring fails a backup snapshot: in the lab the snapshot ended with an I/O
error (`Direct IO failed, bytes = -5`), and the writes after it did not reach the disk. A
disk the aio auto-fix changed while its guest ran gets `aio=native` only at the guest's next
stop and start; do that before its first backup.

## Day-to-day operation

### The status and its alarms

PegaProx looks at every managed domain every 5 minutes, one login per node that only
reads, and keeps the result; the panel and `GET .../status` read that cache and log in
nowhere. A part that could not be read is **unknown**, never ok. A node Proxmox VE has
offline is not logged in to; one it lists as unknown (in the cluster, but its stats stopped
coming, as when its pvestatd hangs on a datastore) is read all the same: in the lab two
nodes looked like that while a datastore hung on them. An alert rule on the
metric `ocfs2_health` raises an alarm for the critical codes, or for the warnings as well
([Status codes](#status-codes)). Callers without `cluster.admin` see the codes, nodes and
storages, not the WWIDs, paths or kernel lines.

### Fill level

The fill level is df's used space plus the whole local alloc window of each node that
holds none yet. From 80 % a datastore is a warning; at its fill limit (80 to 95, default
90 %) PegaProx refuses its own operations that put a disk there: create, add, clone,
migrate, move, restore, snapshot and the balancer, each with the code `OCFS2_FILL_LOCKED`.
At 95 % it is critical. A domain PegaProx only discovered is locked at 95 %. The Proxmox
VE GUI and CLI do not know the lock ([A datastore runs full](#a-datastore-runs-full)).

df holds only the part of a window a node has not used yet. A node that used its window up
takes a new one, and df jumps by a whole window at once; under creates and deletes it goes
back and forth by up to one window per node. On 100 GiB with three nodes and 4 GiB windows
that is up to 12 points; the lab saw more than 7 points within ten minutes. So a datastore
PegaProx manages that reached its limit stays locked until df plus the whole window of
every node is below the limit, 12 points below it on that datastore; `fill_locked` names
the level it opens again at from the moment it locks. On 1 TiB with three nodes the gap is
about 1 point. PegaProx keeps this in memory: after a restart the lock comes at the limit
again. A domain it only discovered is not held this way.

In the lab (100 GiB, three nodes, 4 GiB windows, limit 90 %) the lock came at the first
figure over the limit, 91.0 %, after a disk was still taken at 89.8 %, and named 78.0 % as
its way out. It held through every window move and through levels of 84.8 to 87.4 %, took
no disk at 78.0 to 78.8 % and opened at 77.1 %. While it held, adding a disk, a config
update that adds one, a snapshot, a full clone and a disk move onto the datastore answered
409 with `OCFS2_FILL_LOCKED`, creating a VM or a container there 400 with the same code,
and nothing was written. That 400 is from the build the lab ran: creates answer 409 with
`OCFS2_FILL_LOCKED` now as well, their previews included.

**A lost write at 98 % full.** In the same lab a guest once lost a write it had been told
was done, at 98 % full, and read old data of a deleted file in its place. The fill level had
nothing to do with it: it was the kernel issue of growing images
([Space allocation](#space-allocation)), reproduced at 5 % full as well. What keeps the
guests clear of it is an image with its full length (`metadata`), not free space.

### Provisioned space

Thin disks take space as their guests write, so the disks on a datastore can be promised
more space than it has. The datastore row shows how much: **provisioned** is the sum of the
virtual sizes of every volume on it (disks attached or not, templates, container volumes,
saved VM states), **allocated** what those volumes take, with the number of disks and the
provisioned space as a share of the datastore size. Above 100 % the datastore is
overcommitted, and the row marks it so. **Disks** lists the volumes that take the most
space, 500 at most, with their VM, format, size and allocated space
(`GET .../datastores/<storeid>/volumes`, `storage.view`; without `cluster.admin` only the
volumes of the guests you may see).

The figures come from the content list Proxmox VE gives of each storage on the datastore,
read on one node of the domain in the status look, at most every 15 minutes: for that list
Proxmox VE runs `qemu-img info` on every file. The look reads the same list for its disk
checks, and the figures are added up from that read, so they cost no request of their own.
When a read fails the row keeps the last figures and says when they were read; after
45 minutes without a good read they are not known, shown empty and never as 0. They are not
known either while a storage on the datastore is disabled (Proxmox VE lists no volume of a
disabled storage), and the provisioned or allocated sum is not known where Proxmox VE lists
a volume without its size or its used space.

The datastore option **Warn when provisioned above** (`overcommit_warn`, 100 to 1000 %, off
by default) turns a provisioned share above it into the warning `overcommit_high`. While it
is set, figures that are not known make the domain unknown, except while PegaProx holds the
datastore offline for a check or a slot change. Like the fill limit it is a value of
PegaProx alone, taken with the switch off. Without it nothing warns: running past 100 % is
what thin disks are for, and the fill level is what keeps PegaProx from filling a datastore
([Fill level](#fill-level)).

### All paths down and guest recovery

A node that loses every path to the SAN loses its regions too and fences itself
([All paths of one node lost](#all-paths-of-one-node-lost)); HA restarts its guests
elsewhere. A node that loses only some LUNs, fewer than half of the regions, does not
fence: its guests on those datastores hang or get I/O errors. Two things help there:

- the domain option **Pause a guest on a disk error instead of passing the error on**
  (off by default) gives new disks `werror=stop,rerror=stop`, so a guest pauses instead of
  seeing the error; the drive fix sets it on existing disks (`disk_error_policy`). A running
  VM takes it only at its next stop and start: Proxmox VE writes it into the config at once,
  with no pending change, while QEMU keeps what it was started with. Until then the status
  lists those disks as `disk_error_policy_restart`, read from the QEMU command line on the
  node (in the lab the running VM had neither until its stop and start);
- **Recover guests** (`POST .../guests-recover`, `cluster.admin` and `vm.migrate`, on every
  guest `vm.migrate`, `vm.stop` and `vm.start`, the password, at most 20 VMs) stops each listed guest through Proxmox VE, moves it offline
  to a healthy node of the domain and starts it there. A guest that is
  not confirmed stopped stays where it is and is never started elsewhere. HA-managed
  guests are refused: HA moves them. Where the answer to the stop gives no task to follow,
  the guest's own state decides, read until it reads stopped or the 150 s of the stop are
  up; the job says how a guest it leaves reads.

Pause on error ran in the lab: new disks got `werror=stop,rerror=stop` in their config and
on the QEMU command line, a guest that filled its datastore to 100 % paused (`io-error`),
stayed paused while space was freed and went on with `qm resume`. QEMU pauses on a full
filesystem by its own default as well; the case of the option is an I/O error, which ran
too: with both paths of one datastore offline on one node, its guest paused after 31 s
instead of seeing the error, the datastore stayed read-write, and 5 minutes later, with the
paths back, Resume went on with every acknowledged write intact. A paused guest never goes
on by itself, not even once the paths are back. The status names it:
`guests_paused_on_error` while its node cannot use the datastore, then
`guests_paused_on_error_back` (critical) until it is resumed. The option suits datastores
whose LUN can fail on its own without the node fencing: a LUN without a heartbeat region,
or one on another array than the regions. In the lab guest recovery stopped the paused
guest, but on a cluster PegaProx reached through an API token it did not take the task id of
that stop (the token user's `!`), and said the guest was not stopped while it was. With that
fixed, a guest paused on error was stopped through a token connection and ran on another
node 12 s after the job started, with every acknowledged write.

A node that loses the paths of a datastore can also hold up the other nodes on it: a lock
it holds stays with it while its I/O is queued, so their allocating writes there (appends,
new files) wait until its queueing gives up, `no_path_retry` x `polling_interval`. In the
lab (6 x 5 s) the other nodes waited 12.6 and 24.1 s, released at 30 s when the cut node's
I/O failed; another time 0.06 s, depending on what that node held then. With
`no_path_retry queue` they would wait as long as its paths stay away, one more reason
against it and for a short `no_path_retry` x `polling_interval` on data LUNs. When that node
had a metadata change of its own in flight on the datastore, its journal there aborts as the
queueing gives up, and then the others wait until it is rebooted
([A node aborted its journal](#a-node-aborted-its-journal)): 1001 s in the lab.

### HA and the guests on a domain

The status lists running guests on the datastores that are no HA resources
(`guests_without_ha`; info when the domain option **Expect HA for guests on these
datastores** is off), HA rules that let a guest start on a node outside the domain
(`ha_rule_outside_domain`), and HA guests with `max_restart` below 2.

### Lock waits

The status shows the oldest lock waiter of each datastore on each node: 10 s warns, 30 s
is critical, and while a dead node is recovered it is a warning at most, since every lock
may wait for the dead time then. **Explain** (`GET .../datastores/<storeid>/locks?node=`)
reads live which file and VM wait, who holds the lock and who else waits on it. The kernel
keeps lock wait times only with `CONFIG_OCFS2_FS_STATS` (`lock_stats_unavailable`
otherwise). In the lab, during the dead time after a crash, Explain named the lock the
writers waited for, its file, the dead node as its holder and the nodes waiting, each call
in under 2 s.

## Permissions

Every route needs the whole cluster: a grant on a pool or a guest is not enough. Writes
need `ocfs2_enabled` and the active instance; portal-only users are refused. Writes that
format, remove, take over or change the o2cb cluster want your password, with 5 tries per
5 minutes. A write answers 202 as soon as its job holds the claim of the domain; the job
reads the plan again under that claim before its first step and goes on only when its
digest is the one you agreed to, the typed text is what it asks and you have the
permissions it needs on every guest it reaches. Otherwise the job ends failed with the
reason (its `plan` step) and nothing of it runs.

<!-- permissions -->
| Operation | Needs | Password | Notes |
|---|---|---|---|
| `GET /api/clusters/{cluster_id}/ocfs2/status` | storage.view | no | From the cache only; WWIDs, paths and kernel lines for `cluster.admin` only |
| `GET /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/volumes` | storage.view | no | From the cache only; without `cluster.admin` only the volumes of the guests you may see |
| `GET /api/clusters/{cluster_id}/ocfs2/discover` | cluster.admin | no | Logs in to every node |
| `GET /api/clusters/{cluster_id}/ocfs2/luns` | cluster.admin | no | Logs in to the nodes named |
| `GET /api/clusters/{cluster_id}/ocfs2/luns/{wwid}/check` | cluster.admin | no | Reads 288 MiB of the LUN on each node |
| `GET /api/clusters/{cluster_id}/ocfs2/preflight` | cluster.admin | no | Logs in to the nodes named |
| `GET /api/clusters/{cluster_id}/ocfs2/plan` | cluster.admin | no | `?op=` one of the ops in [API](#api) |
| `POST /api/clusters/{cluster_id}/ocfs2/domain` | Admin role | yes | Switch; typed: last 8 characters of each LUN, and the dead time for a fast one where asked |
| `DELETE /api/clusters/{cluster_id}/ocfs2/domain` | Admin role | yes | Switch |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores` | cluster.admin, storage.create | yes | Switch; typed: last 8 characters of the WWID |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores/import` | cluster.admin, storage.create | yes | Switch |
| `DELETE /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}` | cluster.admin, storage.delete | yes | Switch |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/mount` | cluster.admin | only with `release` | Switch; `release` needs `storage.config` as well |
| `POST /api/clusters/{cluster_id}/ocfs2/scripts` | Admin role | no | Switch |
| `PUT /api/clusters/{cluster_id}/ocfs2/domain/options` | cluster.admin | no | Switch |
| `POST /api/clusters/{cluster_id}/ocfs2/aio-fix` | cluster.admin | no | Switch |
| `GET /api/clusters/{cluster_id}/ocfs2/jobs` | cluster.admin | no |  |
| `GET /api/clusters/{cluster_id}/ocfs2/jobs/{job_id}` | cluster.admin | no |  |
| `POST /api/clusters/{cluster_id}/ocfs2/heartbeat-luns` | Admin role | yes | Switch; typed: last 8 characters of the WWID |
| `POST /api/clusters/{cluster_id}/ocfs2/heartbeat-luns/release` | Admin role | yes | Switch |
| `POST /api/clusters/{cluster_id}/ocfs2/regions` | Admin role | yes | Switch; moves need `ocfs2_online_regions` while o2cb runs |
| `PUT /api/clusters/{cluster_id}/ocfs2/luns/{wwid}` | cluster.admin, storage.config | no | Database only |
| `POST /api/clusters/{cluster_id}/ocfs2/domain/nodes` | Admin role | yes | Switch |
| `DELETE /api/clusters/{cluster_id}/ocfs2/domain/nodes/{node}` | Admin role | yes | Switch |
| `POST /api/clusters/{cluster_id}/ocfs2/domain/nodes/{node}/dead` | Admin role | yes | Switch; typed: the node name |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/rescan` | cluster.admin, storage.config | no | Switch and `ocfs2_online_grow` |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/grow` | cluster.admin, storage.config | yes | Switch and `ocfs2_online_grow` |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/evacuate` | cluster.admin, storage.config | no | Switch; the job checks `vm.config` on every guest it moves |
| `POST /api/clusters/{cluster_id}/ocfs2/domain/nodes/{node}/rejoin` | cluster.admin | no | Switch |
| `GET /api/ocfs2/kernels` | Admin role | no | No tenant and no cluster limit |
| `POST /api/ocfs2/kernels` | Admin role | yes | No tenant and no cluster limit |
| `DELETE /api/ocfs2/kernels/{kernel}` | Admin role | yes | No tenant and no cluster limit; `?cluster=` removes the check entry of that cluster |
| `PUT /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/options` | cluster.admin, storage.config | no | Switch, except for `fill_limit` and `overcommit_warn` alone; `write_barrier` false needs `barrier_ack` |
| `POST /api/clusters/{cluster_id}/ocfs2/drive-fix` | cluster.admin | no | Switch |
| `POST /api/clusters/{cluster_id}/ocfs2/guests-recover` | cluster.admin, vm.migrate | yes | Switch; `vm.migrate`, `vm.stop` and `vm.start` on every guest |
| `POST /api/clusters/{cluster_id}/ocfs2/vm-guard` | cluster.admin | yes | Switch; `vm.config` on every VM it gives the hookscript |
| `GET /api/clusters/{cluster_id}/ocfs2/fast-clone` | vm.clone | no | `vm.clone` on the VM; answers `fast_clone_off` while that switch is off |
| `GET /api/clusters/{cluster_id}/ocfs2/fast-clone/{job_id}` | vm.clone | no | Whoever started the job, or `cluster.admin` |
| `GET /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/locks` | cluster.admin | no | `?node=`; logs in to that node and the lock masters |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/fsck` | cluster.admin, storage.config | yes | Switch; typed: the storeid for a repair |
| `POST /api/clusters/{cluster_id}/ocfs2/datastores/{storeid}/slots` | cluster.admin, storage.config | yes | Switch; typed: the storeid; `vm.stop` and `vm.start` on every guest it stops |
| `POST /api/clusters/{cluster_id}/ocfs2/support-bundles` | cluster.admin | no | Works with the switch off and for discovered domains |
| `GET /api/clusters/{cluster_id}/ocfs2/support-bundles/{bundle_id}` | cluster.admin | no |  |
| `GET /api/clusters/{cluster_id}/ocfs2/support-bundles/{bundle_id}/download` | cluster.admin | no |  |
| `POST /api/clusters/{cluster_id}/ocfs2/domain/dead-time` | Admin role | yes | Switch; typed: the dead time for a fast one where asked |
| `POST /api/clusters/{cluster_id}/ocfs2/kernel-qualify` | Admin role | yes | Switch; the plan of `op=kernel-qualify` |
| `POST /api/clusters/{cluster_id}/ocfs2/domain/kernel-pin-guard` | Admin role | yes | Database only; the guard pins only with the switch on; audited |
| `GET /api/clusters/{cluster_id}/ocfs2/guest-timeouts` | cluster.admin, vm.config | no | `vm.config` on every guest it reads |
| `POST /api/clusters/{cluster_id}/ocfs2/guest-timeouts` | cluster.admin, vm.config, vm.console | yes | Switch; `vm.config` and `vm.console` on every guest |
| `POST /api/settings/server` with an `ocfs2_*` key | Admin role, no tenant and no cluster limit | no | The OCFS2 switches; refused with 403 `OCFS2_ADMIN_ONLY` otherwise |
<!-- /permissions -->

## Status codes

The severity is what the status gives the code; where it varies, the meaning says when.
The kernel line codes (`kmsg_hb_*`, `kmsg_o2net_*`, `kmsg_thin_*`,
`kmsg_lun_lost_permanently`) are at their own weight while their last line is new since
the look before, a warning for a day, then info until the node reboots;
`heartbeat_slot_collision` stays critical for that whole day. A `kmsg_*` item counts
within the newest 300 lines of the cluster stack and the SAN that PegaProx reads of a
node's kernel log. When those do not reach back to its boot or to the creation of the
domain, the item says since when it counted: a burst of one kind, such as heartbeat I/O
errors, pushes older lines out. Lines a node logged before the domain was created count
for no `kmsg_*` item: they are about another domain or a test. Every code that can be
critical links to its runbook.

<!-- status-codes -->
| Code | Severity | Meaning | What to do |
|---|---|---|---|
| `apd_partial_array` | info | Losing that array alone fences no node: it carries fewer than half of the regions. | Nothing. Its datastores hang or turn read-only on a node that loses it: [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone). |
| `apd_queue_forever` | critical | A LUN of the domain queues I/O forever (`no_path_retry queue`): a node that loses it never fences. | Set `no_path_retry` to a number in the `overrides` section of multipath.conf. [All paths of one node lost](#all-paths-of-one-node-lost) |
| `apd_queue_short` | warning | A path loss turns into I/O errors in less than 20 s: OCFS2 goes read-only during an ordinary controller failover. | Raise `no_path_retry` so that checks x `polling_interval` give 20 s or more. |
| `apd_reaction` | info | What a node does when it loses every SAN path: it fences itself after about the dead time, and HA restarts its guests about 120 s later. | Nothing. [All paths of one node lost](#all-paths-of-one-node-lost) |
| `arrays_label_conflict` | info | A plan found two array names for LUNs the probes see as one array. | Give the LUNs of that array one name (`PUT .../luns/<wwid>`), or clear the names. |
| `boot_kernel_not_ready` | warning | The kernel a node boots next lacks its initrd or the OCFS2 modules. | Install what is missing, or pin a ready kernel with `proxmox-boot-tool kernel pin` before the next reboot. |
| `boot_kernel_unknown` | warning | Which kernel a node boots next cannot be told. | Look at `/boot` and the boot loader; the reboot gate holds the node until it can be told. |
| `cluster_conf_differs` | critical | cluster.conf differs between the nodes. | [A node does not mount](#a-node-does-not-mount) |
| `cluster_conf_drift` | warning | cluster.conf on the nodes is the same everywhere, but not the one PegaProx wrote. | PegaProx changes nothing until you decide: find out who changed it, and open a support bundle before you touch it. |
| `cluster_conf_missing` | critical | A node has no /etc/ocfs2/cluster.conf. | [A node does not mount](#a-node-does-not-mount) |
| `cluster_conf_order` | warning | cluster.conf of a node lists the regions in another order than the database. | Repair regions writes it in the order PegaProx keeps. |
| `configfs_nodes_differ` | critical | The nodes run o2cb with different node lists: a node whose list differs cannot mount. | [A node does not mount](#a-node-does-not-mount) |
| `container_on_ocfs2` | warning | A container has a volume on an OCFS2 datastore. | Move it to another storage: containers on OCFS2 are not supported. |
| `datastore_disks_without_discard` | info | Guest disks on a datastore with guest TRIM pass no discards. | The drive fix sets `discard=on` ([Discard and the daily trim](#discard-and-the-daily-trim)). |
| `datastore_hanging` | critical or warning | A datastore does not answer on a node: `stat` and `df` hang. Where a node aborted its journal there, it names that node and its reboot. A warning while the others wait to evict a node that crashed and is up again without its heartbeat: it says so, as `lock_wait_long` does, and ends at the dead time. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone), [A node aborted its journal](#a-node-aborted-its-journal), [A node crashed](#a-node-crashed) |
| `datastore_latency_high` | info | The I/O of a datastore took long on average since the last look. | Look at the paths and the array; a note only. |
| `datastore_no_refcount` | info | A datastore was formatted without the refcount feature: no fast clone there. | Nothing; clone normally. |
| `datastore_no_unwritten` | warning | A datastore was formatted without unwritten extents, which the direct I/O of the guests needs; PegaProx formats every datastore with them, so only an older volume has none. | Stop its guests, run **Check filesystem** with the mount afterwards switched off, so it stays offline on every node; then add them on one node with `tunefs.ocfs2 --fs-features=unwritten` and **Mount** it again. |
| `datastore_not_mounted` | critical | A datastore is not mounted on a node. | [A node does not mount](#a-node-does-not-mount) |
| `datastore_offline` | warning or info | PegaProx holds a datastore offline for a filesystem check or a slot change; info while a clean result waits for the automatic mount. | Let the job end, or follow its log. [Check the filesystem](#check-the-filesystem) |
| `datastore_read_only` | critical | OCFS2 hit an error and remounted a datastore read-only on a node. | [Read-only after an error](#read-only-after-an-error) |
| `datastore_wrong_device` | critical | The mountpoint of a datastore holds another OCFS2 than the datastore. | [A node does not mount](#a-node-does-not-mount) |
| `dead_node_back` | critical | A node removed as dead runs the domain again. | [Add or remove a node](#add-or-remove-a-node) |
| `dead_time_fast_possible` | info | A shorter dead time is possible for the domain. | [The dead time](#the-dead-time). |
| `dead_time_fast_unbacked` | warning | The domain runs the fast dead time, but its regions are no longer spread so that an array stall cannot fence, and its paths are not measured in full or nobody typed the acknowledgement for them; or its regions are spread, but the nodes no longer report the timeout of every path and their polling interval (the item lists what is missing). | Spread the regions again, set the fast dead time again with the acknowledgement, or go back to the standard dead time ([The dead time](#the-dead-time)). |
| `disk_cache_buffered` | info | Guest disks use the host page cache (`cache=writeback` or `writethrough`). | Prefer `cache=none` on OCFS2. |
| `disk_cache_unsafe` | warning | A guest disk uses `cache=unsafe`: a host crash loses writes the guest saw as done. | Set another cache mode. |
| `disk_controller_shared` | info | SCSI disks sit on a controller other than VirtIO SCSI single: one lock wait reaches all of them. | Use VirtIO SCSI single. |
| `disk_emulated_bus` | info | Guest disks use an emulated SATA or IDE bus. | Use VirtIO SCSI. |
| `disk_error_policy` | info | Guest disks have no `werror`/`rerror` while the domain pauses guests on an I/O error. | The drive fix sets `werror=stop,rerror=stop`. |
| `disk_error_policy_restart` | info | Guest disks have `werror` and `rerror` in their config, but their QEMU was started without them: Proxmox VE writes them into the config of a running VM at once, and the device keeps what it was started with. Read from the QEMU command line on the node. | Stop and start the VM (a reboot inside the guest applies nothing). |
| `disk_io_uring` | critical | A guest disk runs with `aio=io_uring`, or with no aio key (which means io_uring on a directory storage). | [Guest disks with the wrong aio](#guest-disks-with-the-wrong-aio) |
| `disk_no_aio_option` | info | A drive that takes no aio option (EFI disk, TPM state) sits on a datastore. | Nothing. |
| `disk_no_iothread` | info | Guest disks run without `iothread=1`. | Turn the iothread on. |
| `dlm_node_not_evicted` | critical | The lock manager of a datastore on the other nodes still counts a node as a member, while that node answers, has the datastore not mounted, has not joined its lock domain, and either runs its heartbeat again or has been up longer than the dead time and 30 s: it came back inside the dead time and was never evicted, and the locks it held keep the datastore standing still. A node back without its heartbeat is the ordinary wait for its eviction at the dead time and is not named. | [A node came back inside the dead time](#a-node-came-back-inside-the-dead-time) |
| `dlm_recovery_running` | warning | The lock manager of a datastore recovers a node. | Wait; lock waits are expected meanwhile. [A node crashed](#a-node-crashed) |
| `dlmfs_domain_left` | warning | A node keeps the lock domain of a datastore in dlmfs (`/dlm/<UUID>`) while no OCFS2 tool runs there: one that did not end left it, such as a `tunefs.ocfs2` cut off during a grow. The node stays in the DLM domain of the datastore after an unmount, so a filesystem check or a slot change stops at it. | [A lock domain left in dlmfs](#a-lock-domain-left-in-dlmfs) |
| `domain_below_three` | critical | The domain runs with fewer than 3 nodes. | [Add or remove a node](#add-or-remove-a-node) |
| `domain_change_pending` | critical or info | A node or region change of the domain did not finish; info while its job still holds the claim of the domain, after a restart of PegaProx until its lease runs out (the item says until when). | [A change of the domain did not finish](#a-change-of-the-domain-did-not-finish) |
| `domain_unmanaged` | info | An OCFS2 domain runs on the nodes that PegaProx does not manage. | Nothing; it is watched read-only. [PegaProx lost its database](#pegaprox-lost-its-database) |
| `dropin_missing` | warning | A PegaProx drop-in (o2cb or ocfs2.service) is missing on a node. | Update node scripts. |
| `fence_method_not_reset` | warning | o2cb fences by panic instead of reset: the restart waits for `kernel.panic`. | o2cb's default is reset: find what changed it on that node. |
| `fill_level` | critical or warning | A datastore is filling up: a warning from 80 % or 5 points below its limit, critical at 95 %. | [A datastore runs full](#a-datastore-runs-full) |
| `fill_locked` | critical | A datastore reached its fill limit: PegaProx refuses its own disk operations there until it is below the level the item names from the moment it locks. | [A datastore runs full](#a-datastore-runs-full) |
| `firewall_ipset_incomplete` | warning | The o2net IPSet lacks the address of a node. | Add the address to the IPSet in the cluster firewall. |
| `firewall_rule_missing` | warning | No enabled cluster rule lets TCP 7777 in from the IPSet; with the firewall on that fences every node. | [Network](#network). |
| `firewall_unknown` | warning | The cluster firewall configuration could not be read. | Check `/etc/pve/firewall/cluster.fw`. |
| `fsck_errors_left` | critical | A filesystem check ended with errors left, a check listed problems and changed nothing (fsck.ocfs2 1.8.8 exits 0 for that too), fsck.ocfs2 printed an error of its own such as an internal logic failure (whatever it exited with: after a repair run a check, after a check a repair), or a repair was stopped half way. | [Check the filesystem](#check-the-filesystem) |
| `fsck_running` | info | fsck runs on a datastore. | Wait for it. [Check the filesystem](#check-the-filesystem) |
| `guest_timeouts_short` | warning | Guests give up on a disk sooner than a node failure can hold it. | [Guest disk timeouts](#guest-disk-timeouts). |
| `guest_timeouts_unchecked` | info | The disk timeouts in the guests have not been read by this PegaProx yet. | [Guest disk timeouts](#guest-disk-timeouts). |
| `guests_paused_on_error` | warning | QEMU stopped guests after an I/O error on a disk on the datastores (`werror` or `rerror` stop), and their node cannot use the datastore now. | Fix the paths; then resume them ([All paths down and guest recovery](#all-paths-down-and-guest-recovery)). |
| `guests_paused_on_error_back` | critical | Guests QEMU stopped after an I/O error wait for a resume: their node can use the datastore again, and they do not go on by themselves. | Resume each one (Resume in its menu, or `qm resume <vmid>`); [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone). |
| `guests_stopped_without_ha` | info | Stopped guests on the datastores are no HA resources. | Add them to HA if they should come back after a fence. |
| `guests_without_ha` | warning or info | Running guests on the datastores are no HA resources: after a fence they stay down. Info when the domain says it expects no HA. | Add them to HA, or turn the domain option "Expect HA for guests on these datastores" off. |
| `ha_max_restart_low` | info | HA guests with `max_restart` below 2: a start that fails once during a recovery is not tried again. | Raise `max_restart`. |
| `ha_rule_outside_domain` | warning | An HA rule lets a guest of the datastores start on a node outside the domain. | Limit the rule to domain nodes. |
| `ha_timing_invariant` | warning | HA may restart a guest before the other nodes recovered the locks of its dead node (dead time plus 30 s reach 120 s). | Keep the dead time below that ([The dead time](#the-dead-time)). |
| `hbwatch_not_running` | warning | The heartbeat watch of a node does not run: a stall between two looks goes unseen. | Restart `pegaprox-ocfs2-hbwatch.service`, or update node scripts. |
| `heartbeat_conf_stale` | critical or info | cluster.conf of a node names other regions than the database; info while a region change runs. | [A node does not mount](#a-node-does-not-mount) |
| `heartbeat_conf_wide` | warning | domain.conf of a node still takes the region sets of a change that did not finish there. | Repair regions. |
| `heartbeat_failed_bit_stale` | critical or info | A node still counts a removed region as failed: o2hb keeps the failed bit of a region that is removed after it failed, so the node fences one region failure earlier than its regions allow. Info while a region change runs. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `heartbeat_fence_risk` | critical | Slow regions alone could make a node fence itself. | [All paths of one node lost](#all-paths-of-one-node-lost) |
| `heartbeat_lun_degraded` | critical or warning | A region LUN runs on one path, or on fewer paths than its target has portals (it names a portal without an iSCSI session); critical on one path when the node may not lose a region. | [One path lost](#one-path-lost) |
| `heartbeat_lun_kept` | info | A former datastore LUN stays a heartbeat LUN; its files are still on it. | Release it when it is no longer needed. |
| `heartbeat_lun_missing` | critical | A region LUN is no multipath map on a node: that node cannot rejoin. | [All paths of one node lost](#all-paths-of-one-node-lost) |
| `heartbeat_lun_not_in_pve_allowlist` | warning | A region LUN is not on Proxmox VE's multipath list while Proxmox VE manages multipath.conf. | Add its WWID to Proxmox VE's list. |
| `heartbeat_lun_paths_failed` | critical | A region LUN has no active path on a node. | [All paths of one node lost](#all-paths-of-one-node-lost) |
| `heartbeat_mode` | critical | A node heartbeats in another mode than global. | [A node does not mount](#a-node-does-not-mount) |
| `heartbeat_node_held` | critical | A failed region keeps a node that is gone counted as live: o2net has no connection to it and the regions that write saw it stop, but a failed region reads no heartbeat, so the kernel never reports the node down and the DLM does not evict it. Not a network split. | Repair regions removes the failed region, and the node is reported down. At 3 regions with a mount o2cb lets no region go: bring the LUN back, or run Repair regions with Take the domain down for it: [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `heartbeat_node_missing` | warning | A node does not see another node heartbeat. | [A node crashed](#a-node-crashed), [Network split](#network-split) |
| `heartbeat_peak_24h` | info | Heartbeat writes were slow within the last day. | Look at that LUN and its array. |
| `heartbeat_quorum_lost` | critical or info | A node has lost regions and may fence soon; info while a region change runs. | [All paths of one node lost](#all-paths-of-one-node-lost) |
| `heartbeat_region_failed` | critical | A node reports a region it runs as failed, named by the start of its UUID and its LUN. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `heartbeat_region_missing` | warning or info | A node heartbeats on fewer regions than configured; info while a region change runs. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `heartbeat_region_numbers_differ` | warning or critical or info | A region runs under different o2hb numbers on the nodes: it gets no timeout extension when its writes hang on every node, and fails after one dead time. Critical when such regions are half or more of all; info while a region change runs. | [Region numbers differ between the nodes](#region-numbers-differ-between-the-nodes) |
| `heartbeat_region_on_path` | critical | A region runs on a single path instead of its multipath map. | [A node does not mount](#a-node-does-not-mount) |
| `heartbeat_region_set_differs` | critical or info | A node runs other regions than the database; info while a region change runs. | [A node does not mount](#a-node-does-not-mount) |
| `heartbeat_region_wrong_lun` | critical | A region runs on another device than its LUN: a copy of the LUN, or a single path. | [A node does not mount](#a-node-does-not-mount) |
| `heartbeat_regions_few` | warning or info | The domain has few regions for the LUNs it could use. | [How many regions](#how-many-regions). |
| `heartbeat_regions_not_as_planned` | info | Rebalance regions would pick other LUNs. | Run Rebalance regions when convenient. |
| `heartbeat_slot_collision` | critical or info | Another host writes the heartbeat slot of a node: two hosts with one o2cb number, or another cluster on the LUN. Critical for a day, then a note. | [A node does not mount](#a-node-does-not-mount) |
| `heartbeat_write_hung` | critical or warning | Heartbeat writes of a region stay pending for half the dead time or more; a warning when the region writes in time again by the look. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `heartbeat_write_lag` | info | Heartbeat writes lag. | Watch it. |
| `heartbeat_write_slow` | warning | Heartbeat writes of a region stay pending for a quarter of the dead time or more. | Look at that LUN, its paths and its array. |
| `images_growing` | critical or warning | Disk images on a datastore are shorter than their virtual size and still grow at their end, which the current kernels can lose writes of; critical while a running guest writes to one with cache none or directsync. | [Disk images that still grow](#disk-images-that-still-grow) |
| `journal_fence_differs` | warning | The journal fence is switched otherwise on a node than in this PegaProx (`ocfs2_journal_fence` against `/etc/pegaprox/ocfs2/jfence`): the switch reaches the nodes with their node scripts. | Update node scripts ([Switch it on](#switch-it-on)). |
| `journal_fence_fenced` | critical or warning or info | A node fenced itself because its journal of a datastore aborted (`/var/lib/pegaprox-ocfs2/ocfs2-jfence.marker`): a warning for a day, then info for a week. Critical while the marker is of the boot the node still runs: the fence did not take, and the node keeps its locks there. | [A node aborted its journal](#a-node-aborted-its-journal) |
| `journal_fence_not_running` | warning | The journal fence of a node does not run while the switch is on: a node that aborts its journal of a datastore would keep its locks there until someone reboots it. | Restart `pegaprox-ocfs2-jfence.service`, or update node scripts. |
| `kernel_check_pending` | warning | The kernel check chosen at setup has not run yet, or could not start: refused, more than 2 hours after the setup, or the node it named runs another kernel now. One refused for more than another job or a read that failed is not tried again on its own. | Read why, then start it from the panel. [Kernel checks](#kernel-checks) |
| `kernel_known_bad` | critical | A node runs a kernel with a known OCFS2 problem, or one that failed its check on this cluster. | [Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates), [Kernel checks](#kernel-checks) |
| `kernel_known_issue` | info | The nodes run a kernel with a known OCFS2 issue that PegaProx works around; the message names the nodes and whether any kernel carries a fix. For `dio_fill_crash_loss` it also names the datastores that make disks with new space in them (any preallocation but `full`). | Put guests that must not lose a write they flushed on `full`; [Known issues of a kernel](#known-issues-of-a-kernel) |
| `kernel_next_known_bad` | warning | The next boot of a node starts a kernel with a known OCFS2 problem, or one that failed its check on this cluster. | Pin another kernel. [Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates) |
| `kernel_next_untested` | info | The next boot of a node starts a kernel that is neither on the tested list nor checked on this cluster. | Check it before the node reboots: [Kernel checks](#kernel-checks) |
| `kernel_patch_untested` | info | A node runs a release of a listed series that is not listed itself. | Check that release on this cluster: [Kernel checks](#kernel-checks) |
| `kernel_pin_admin` | info | A node carries a kernel pin PegaProx did not note as its own; the guard leaves it as it is. | Nothing, or remove it with `proxmox-boot-tool kernel unpin` when it is not wanted. |
| `kernel_pin_failed` | warning | A node is pinned to its old kernel because the kernel it would boot failed its check. | Leave the pin. It goes once the kernel the node would boot without it is tested on this cluster, with the kernel pin guard on. [Entries, pins and clearing](#entries-pins-and-clearing) |
| `kernel_pin_guard_due` | warning | A node would boot an untested, unknown, bad or not ready kernel after an unplanned reboot; the guard pins its tested kernel at its next turn. | Nothing while OCFS2 changes are on; check the new kernel. [Kernel checks](#kernel-checks) |
| `kernel_pin_guard_nothing` | info | A node would boot an untested, unknown, bad or not ready kernel, and the kernel it runs is not tested either: there is nothing to pin. | Check a kernel on it. [Kernel checks](#kernel-checks) |
| `kernel_pin_guard_off` | info | A node would boot an untested, unknown, bad or not ready kernel after an unplanned reboot, and the kernel pin guard is off. | Check the kernel, pin one by hand, or switch the guard on. |
| `kernel_pin_guard_pinned` | info | PegaProx pinned the tested kernel of a node while the one it would boot is not tested. | Nothing; the pin goes once that kernel is tested on this cluster. Where the node's own boot default holds it, the message says so: lift it by hand. |
| `kernel_untested` | warning or info | A node runs a kernel series that is not on the tested list, in a release no check on this cluster rated. Info while PegaProx ships no tested kernel. | Check it on this cluster: [Kernel checks](#kernel-checks) |
| `kmsg_beyond_end` | warning | The kernel logged accesses beyond the end of a device. | Look at the LUN sizes on every node. |
| `kmsg_direct_io_failed` | critical or warning | The kernel logged 'Direct IO failed', told by the error it names. EIO (`bytes = -5`) is io_uring on OCFS2 over multipath while a disk on the datastores runs io_uring, or the status could not tell: critical. With no io_uring disk it is a write the node could not get to the LUN, as its path or LUN loss gives: a warning that names the multipath I/O errors of that node. ENOSPC (`bytes = -28`) is a datastore that ran out of space during a direct write: a warning. Any other error is a warning that names it. | EIO: [Guest disks with the wrong aio](#guest-disks-with-the-wrong-aio); ENOSPC: [A datastore runs full](#a-datastore-runs-full) |
| `kmsg_dm_io_error` | warning | The kernel logged I/O errors on multipath maps. | [One path lost](#one-path-lost) |
| `kmsg_dlm_slab_leak` | warning | The kernel's `ocfs2_dlm` leaked lock resources when o2cb stopped: "BUG o2dlm_lockname" or "o2dlm_lockres ... Objects remaining on __kmem_cache_shutdown()". The kernel is tainted (B) until the node reboots, and the item stays as long: the status reads the taint flags and the boot id of every node, counts the leak lines over the whole kernel ring buffer of a kernel tainted B, and keeps what it saw for that boot while PegaProx runs, after newer lines pushed them out of the 300 it reads. Only lines from the domain's creation on count, as for every `kmsg_*` item: a node still tainted B by the leak of an earlier domain shows none for a new one, unless it leaks again. The taint alone never shows it (B has other causes); a reboot ends it. In the lab at the o2cb stop of a dead time change, on 7.0.14-26 and 7.0.14-30, not on 7.0.2-6. | Nothing to do for the data; the taint goes with the next reboot of the node. [The dead time](#the-dead-time) |
| `kmsg_hb_all_hung` | critical or warning or info | The kernel logged a region down for every node. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `kmsg_hb_io_error` | critical or warning or info | The kernel logged heartbeat I/O errors: a region LUN fails its writes. The item names a region only by the lines its own heartbeat thread logs: the I/O error line carries whichever task completed the I/O. It names it as the other items do, by the start of its UUID and its LUN; a region the domain no longer runs (a repair removed it) the same way where the database still knows its LUN, else as "a region the domain no longer runs". | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `kmsg_hb_write_hung` | critical or warning or info | The kernel logged a heartbeat write hung for half the dead time. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `kmsg_hb_write_timeout` | critical or warning or info | The kernel gave up on a region: after the dead time, or usually after about one and a half dead times when every node lost it at once and runs it under the same o2hb number (sometimes after one, when the timeout negotiation comes too late). | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `kmsg_journal_aborted` | critical | A node aborted its journal of a datastore: a metadata write of it (a new file, a delete, a size change) could not reach the LUN. It keeps its cluster locks there, and the other nodes wait on what it touched until it is rebooted; with its heartbeat on other LUNs o2cb does not fence it. With the journal fence on, the node fences itself within seconds, so this stays only where the fence is off, does not run or did not take, and the item says which. The commit errors that follow, every few seconds, keep it in sight. `datastore_hanging` and `lock_wait_long` on the others name that node. | [A node aborted its journal](#a-node-aborted-its-journal) |
| `kmsg_lun_lost_permanently` | critical or warning or info | The array answers that a LUN is gone for good. | [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone) |
| `kmsg_no_free_slots` | warning | The kernel logged 'no free slots': more nodes mounted than the datastore has slots. | [Add or remove a node](#add-or-remove-a-node) |
| `kmsg_o2net_idle` | critical or warning or info | An o2net connection timed out. | [Network split](#network-split) |
| `kmsg_o2net_no_conn` | critical or warning or info | o2net could not connect to a node. | [Network split](#network-split) |
| `kmsg_ocfs2_error` | warning | The kernel logged OCFS2 errors. | [Read-only after an error](#read-only-after-an-error) |
| `kmsg_orphan_inode` | info | The orphan scan reads an inode that was deleted while still open, and the kernel refuses its link count of 0 (kernels from 6.19 on, until a kernel fix for orphaned inodes, pending upstream, is in). Every node logs it about every 15 to 20 minutes, and a delete that meets such an inode logs it once with three status lines of its task, which count with it; it stays a note. Nothing is damaged and the datastore stays writable; the inode and its space stay until a repair. A repair ends the count: refusals logged before the end of the newest repair of any datastore of the domain that ran to its end (exit 0 or 1) count no more, as a refusal line names no datastore, although the kernel keeps the lines until the node reboots. An inode still left, there or on another datastore, is logged again at the next orphan scan and shows again, counted since that repair. A check frees nothing and ends no count. | [Check the filesystem](#check-the-filesystem) with repair, when the space matters |
| `kmsg_thin_soft_threshold` | warning or info | The array reports a thin provisioning threshold. | Free space on the array; with regions on data LUNs a full pool can fence the domain. |
| `kmsg_thin_space_exhausted` | critical or warning or info | The array ran out of thin space and writes fail. | [A datastore runs full](#a-datastore-runs-full) |
| `kq_interrupted` | warning | A kernel check stopped half way, or the node of a check that did not come back in time answers again: the node may be in maintenance, out of the domain or pinned. | Rejoin it, take it out of maintenance, lift a pin the check set, or run the check again. After a node that did not come back, keep the pin until the kernel that did not start is gone. After a kernel that failed its check, keep the pin, remove a one-time pin with `proxmox-boot-tool kernel unpin --next-boot`, and reboot the node into the pinned kernel first if it still runs the one that failed. [Kernel checks](#kernel-checks), [A node does not come back from its kernel check](#a-node-does-not-come-back-from-its-kernel-check) |
| `kq_not_back` | critical | A node did not come back after the reboot of its kernel check. | [A node does not come back from its kernel check](#a-node-does-not-come-back-from-its-kernel-check) |
| `kq_running` | info | A kernel check runs on a node. | Nothing. |
| `localalloc_below_recommendation` | warning | A datastore mounts with a smaller local alloc window than recommended (the size the mount set, not one the kernel shrank). | The window is set at mount time from the fstab line; after a grow or a node change it can lag. It only costs stall time after a crash ([Locks, journals and the local alloc window](#locks-journals-and-the-local-alloc-window)). |
| `localalloc_throttled` | warning or info | The kernel shrank the local alloc window of a datastore or switched it off: too little free space for a whole window, or no free run of its size. It names the fill level where the datastore is filling up; info once the kernel lifted the throttle and the size only waits for the next window move. A datastore mounted without a window is a warning too. | Free space on the datastore; a larger `localalloc` does not help ([Locks, journals and the local alloc window](#locks-journals-and-the-local-alloc-window)). |
| `localalloc_window_moves` | warning or info | The local alloc window moved since the last look. A warning where the mount set it below the recommendation: it is too small for this load. Info where it runs at its full size (bulk allocation such as a disk move, a restore or a clone, which a larger window would not change) or where the kernel keeps it small while free space is low. | [Locks, journals and the local alloc window](#locks-journals-and-the-local-alloc-window). |
| `lock_mean_slow` | info | Cluster locks of a datastore took long on average. | A note only. |
| `lock_stats_unavailable` | info | The kernel keeps no OCFS2 lock statistics (`CONFIG_OCFS2_FS_STATS`). | Nothing; only busy locks are counted. |
| `lock_wait_long` | critical or warning | A cluster lock wait is long: 10 s warns, 30 s is critical, a warning at most while a dead node is recovered or while the others wait to evict a node that crashed and is back up without its heartbeat. Where a node aborted its journal of that datastore, it names that node and its reboot instead of the dead time. | [Lock waits](#lock-waits), [A node crashed](#a-node-crashed) |
| `lun_grown` | info | The LUN of a datastore is larger than its filesystem. | [Grow a datastore](#grow-a-datastore) |
| `lun_missing` | critical | A datastore LUN is no multipath map on a node. | [All paths of one node lost](#all-paths-of-one-node-lost) |
| `lun_size_differs` | warning | The nodes see the LUN of a datastore in different sizes. | Rescan it. [Grow a datastore](#grow-a-datastore) |
| `lun_smaller_than_filesystem` | critical | A node sees a LUN smaller than its filesystem: it will not mount it again. | [Grow a datastore](#grow-a-datastore) |
| `maint_marker_stale` | warning | A node holds the maintenance marker but is not in maintenance in PegaProx. | Rejoin it, or reboot it (the marker lives in /run). [Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates) |
| `maint_node_out` | info | A node is out of its domain for maintenance. | [Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates) |
| `min_size_drift` | warning | A node keeps another size of a datastore than PegaProx. | Grow puts it in line. [Grow a datastore](#grow-a-datastore) |
| `mixed_kernel_series` | warning | The nodes run different kernel series. | Finish the update. [Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates) |
| `mixed_pve_versions` | warning | The nodes run different Proxmox VE versions: live migration to the older ones is refused, and a guest that ran on 9.2.33 or newer moves to a node below that not even offline. | [Mixed Proxmox VE versions and HA](#mixed-proxmox-ve-versions-and-ha). |
| `mp_alua_mixed_group` | warning | A path group mixes optimized and non-optimized paths. | Use the device entry of the array (`path_grouping_policy group_by_prio`). |
| `mp_differs_from_array` | info | multipath runs otherwise than the array's device entry asks. | Compare multipath.conf with the device entry. |
| `mp_failback_manual` | info | Path groups fail back by hand only. | Set `failback immediate` if the array allows it. |
| `mp_group_switching` | warning | Path groups keep switching. | Look at the paths and the array controllers. |
| `mp_no_device_entry` | info | No multipath device entry matches the array. | Add one, as the array vendor documents it. |
| `mp_one_path_per_group` | warning | One path carries all I/O of a LUN. | Group the paths by priority. |
| `mp_prio_flat` | warning | Path priorities do not follow the ALUA states. | Use `prio alua` for the array. |
| `mp_queue_without_daemon` | warning | `queue_without_daemon yes`: while multipathd is stopped a lost path queues forever. | Set it to no. |
| `mtu_differs` | warning | The MTU differs between the nodes (o2net or an iSCSI portal). | Set one MTU. |
| `mtu_not_testable` | info | The path MTU could not be tested (no ping, or ICMP filtered). | Nothing. |
| `mtu_path_blocked` | critical or warning | Full-size frames are dropped on a path between nodes or towards a portal. | [Network split](#network-split) |
| `newest_kernel_module_missing` | warning | The newest installed kernel of a node has no OCFS2 modules. | [Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates) |
| `node_identity_changed` | warning | A node runs under another o2cb number or address than PegaProx has. | The correction needs the domain stopped on every node; open a support bundle first. |
| `node_left_cluster` | critical | A domain node is no node of the Proxmox VE cluster any more. | [Add or remove a node](#add-or-remove-a-node) |
| `o2cb_not_running` | critical | o2cb does not run the domain on a node. | [A node does not mount](#a-node-does-not-mount) |
| `o2cb_other_cluster` | critical | A node runs another o2cb cluster. | [A node does not mount](#a-node-does-not-mount) |
| `o2net_not_connected` | critical | A heartbeating node has no o2net connection to another one, and a region that writes still sees it (a node only failed regions keep live is `heartbeat_node_held`). A node that crashed shows it too until the others evict it. | [Network split](#network-split) |
| `ocfs2_service_not_masked` | warning | ocfs2.service is not masked: its stop runs `umount -a` and kills what holds the mounts. | `systemctl mask ocfs2.service` on that node. |
| `overcommit_high` | warning | The virtual sizes of the volumes on a datastore add up to a larger share of its size than its overcommit warning allows. | Grow the LUN, move disks to another datastore or raise the warning ([Provisioned space](#provisioned-space)). |
| `panic_sysctl` | critical | `kernel.panic_on_oops` or `kernel.panic` do not let a fence end in a reboot: the node halts and stays down. | Update node scripts, remove what overrides `/etc/sysctl.d/90-pegaprox-ocfs2.conf`, then `sysctl --system`; [All paths of one node lost](#all-paths-of-one-node-lost) |
| `paths_degraded` | warning | A datastore LUN runs on fewer than two paths, or on fewer than its target has portals (it names a portal without an iSCSI session). | [One path lost](#one-path-lost) |
| `paths_differ_between_nodes` | warning | The nodes see a LUN on different numbers of paths. | Fix the paths of the node with fewer. |
| `paths_failed` | critical | A datastore LUN has no active path on a node. | [All paths of one node lost](#all-paths-of-one-node-lost) |
| `placement_half_on_one_array` | warning or info | One array carries half or more of the regions: its outage fences every node. Two arrays at half each are both named: the outage of either one fences every node. Info once acknowledged, an even split only as such. | [Placement over arrays](#placement-over-arrays). Rebalance regions gives two arrays an odd count where the LUNs allow it. |
| `placement_one_array` | info | Every region sits on one array. | [Placement over arrays](#placement-over-arrays). |
| `preallocation_exposes_writes` | critical | A storage on a datastore makes thin disks (preallocation off): they grow at their end, and on the current kernels a growing image can lose writes and show old data of deleted files. | [Disk images that still grow](#disk-images-that-still-grow) |
| `recovery_running` | warning | A datastore recovers a dead node (journal replay). | [A node crashed](#a-node-crashed) |
| `region_conf_stale` | critical | domain.conf of a node names other region LUNs: at its next boot the SAN unit waits for the wrong ones. | [A node does not mount](#a-node-does-not-mount) |
| `scripts_outdated` | warning | A node runs other node scripts than this PegaProx ships: another version, none, or another build of the same version. | Update node scripts ([The node scripts](#the-node-scripts)). |
| `slots_no_spare` | warning | A datastore has as many slots as the domain has nodes. | Raise its slots before adding a node ([Growth and node slots](#growth-and-node-slots)). |
| `slots_too_few` | critical | A datastore has fewer slots than the domain has nodes. | [Add or remove a node](#add-or-remove-a-node) |
| `snapshots_expose_writes` | critical or warning | VMs with internal snapshots have qcow2 disks on a datastore: while a snapshot exists their images grow at their end again, also with `metadata`, which the current kernels can lose writes of; critical while such a guest runs with cache none or directsync. Storages with volume chains are not counted. | Delete the snapshots you do not need ([Disk images that still grow](#disk-images-that-still-grow)). |
| `snapshots_internal` | info | A storage keeps snapshots inside the qcow2. | [Snapshots inside the qcow2 or as a volume chain](#snapshots-inside-the-qcow2-or-as-a-volume-chain). |
| `snapshots_volume_chain` | info | A storage keeps snapshots as volume chains. | [Snapshots inside the qcow2 or as a volume chain](#snapshots-inside-the-qcow2-or-as-a-volume-chain). |
| `storage_content_unsupported` | warning | A storage on a datastore takes more than images. | Set its content to images. |
| `storage_disabled` | info | A storage on a datastore is disabled; its disks are checked once it is enabled. | Nothing. |
| `storage_falloc_chain` | warning | A storage preallocates and keeps snapshots as volume chains: each snapshot can reserve the whole size again. | Set preallocation metadata on it. |
| `storage_mountpoint_wrong_path` | warning | A storage below a mount waits for the wrong mountpoint and never becomes active. | Set `is_mountpoint` to the datastore mount. |
| `storage_nodes_outside_domain` | warning | A storage is offered on nodes outside the domain. | Limit its nodes to the domain. |
| `storage_not_mountpoint` | critical | A storage has no `is_mountpoint`: with the datastore unmounted Proxmox VE writes into the empty directory. | [A storage setting was changed in Proxmox VE](#a-storage-setting-was-changed-in-proxmox-ve) |
| `storage_not_shared` | warning | A storage is not marked shared. | [A storage setting was changed in Proxmox VE](#a-storage-setting-was-changed-in-proxmox-ve) |
| `storage_path_unclear` | warning | A storage path walks up with '..'. | Write the path without it. |
| `storage_preallocation_changed` | warning | A storage preallocates otherwise than its datastore was set to. | Set it again in the datastore options. |
| `storage_preallocation_mode` | info | How a storage allocates new disks: metadata, falloc or full, each giving its images their full length; thin is `preallocation_exposes_writes`. | [Space allocation](#space-allocation). |
| `storages_share_mount` | info | Several storages live on one datastore mount. | Nothing. |
| `threshold_budget_exceeded` | warning | The path timeouts need more than threshold 61. | Lower `replacement_timeout` or `no_path_retry` ([The dead time](#the-dead-time)). |
| `threshold_budget_unknown` | warning or info | The path budget cannot be worked out (a node unread, a map queueing forever); info in a plan before the LUNs are chosen. | [The dead time](#the-dead-time). |
| `threshold_drift` | warning | The paths now need more than the threshold the domain runs, or the nodes run different thresholds. | [The dead time](#the-dead-time). |
| `threshold_planned` | info | The planned heartbeat threshold. | Nothing. |
| `trim_failed` | warning | The daily trim of a datastore failed on a node. | Read the reason in the item; [Discard and the daily trim](#discard-and-the-daily-trim). |
| `trim_slow` | warning | A part of the daily trim took longer than 10 s and ended the run: the array takes discards slowly, and allocating writes on every node waited for each part. | Nothing at once: each night goes on where the last one stopped. If every night stops early, switch the daily trim of the datastore off and trim it at a quiet time ([Discard and the daily trim](#discard-and-the-daily-trim)). |
| `trim_last` | info | When freed space of a datastore last went back to the array. | Nothing. |
| `trim_not_scheduled` | warning | A domain PegaProx only discovered has LUNs that take UNMAP, but no node runs fstrim. | Enable `fstrim.timer`, or manage the domain. |
| `trim_off` | info | The daily trim of a datastore is off. | Nothing. |
| `trim_overdue` | warning | Freed space of a datastore was not returned to the array for more than three days. | [Discard and the daily trim](#discard-and-the-daily-trim). |
| `trim_timer_missing` | warning | No domain node has `pegaprox-ocfs2-trim.timer` enabled. | Update node scripts. |
| `trim_unsupported` | info | The LUN takes no UNMAP: the array keeps what is freed. | Nothing. |
| `vm_runs_twice` | critical | A VM runs on two nodes and is not being migrated, or the VM start guard of the node that runs it finds an image of it held by another node. Two QEMUs on the same images destroy them. | [A VM runs on two nodes](#a-vm-runs-on-two-nodes) |
| `vm_start_guard_differs` | warning | The VM start guard is switched otherwise on a node than in this PegaProx (`ocfs2_vm_start_guard` against `/etc/pegaprox/ocfs2/vmlock`). | Update node scripts ([Switch it on](#switch-it-on)). |
| `vm_start_guard_not_running` | warning | The reconcile of the VM start guard does not run on a node (`pegaprox-ocfs2-vmlock.timer`), or a node runs VMs with disks on the datastores without a holder for more than 3 minutes. | Start the timer, or update node scripts; look at the journal of `pegaprox-ocfs2-vmlock.service` on that node. |
| `vm_start_guard_off` | info | The VM start guard is switched off: nothing keeps a VM on the datastores from a start on a second node while it runs. | Switch it on ([Switch it on](#switch-it-on)). |
| `vm_start_guard_storage` | warning | VMs name the hookscript `pegaprox-snippets:snippets/pegaprox-ocfs2-vmlock.sh`, but the storage `pegaprox-snippets` is not there, or is not the directory storage PegaProx makes. Proxmox VE does not start them, or runs what that storage holds. | **Guard VM starts** makes it where it is missing; rename or remove one that is not PegaProx's ([The VM start guard](#the-vm-start-guard)). |
| `vm_start_guard_waiting` | warning | The holder on the target of a migration still waits 2 minutes after the config came over: the source node holds the images, so the VM may still run there too. | [A VM runs on two nodes](#a-vm-runs-on-two-nodes) |
| `vm_start_hookscript_on_datastore` | warning | VMs run the hookscript of the VM start guard from a datastore, where node bundle 15 put it. Root runs it at every start on every node, and a host that has the LUN outside the cluster can change it there. | **Guard VM starts** ([The VM start guard](#the-vm-start-guard)). |
| `vm_start_own_hookscript` | info | VMs with disks on the datastores have a hookscript of their own and are not guarded. | Call the guard from that hookscript ([The VM start guard](#the-vm-start-guard)). |
| `vm_start_snippet_missing` | warning | On a node of node bundle 16 the hookscript snippet is not in `/var/lib/pegaprox-ocfs2/hookscripts/snippets/`, or is not the one of its node scripts: a guarded VM does not start there. | The reconcile writes it every minute; look at the journal of `pegaprox-ocfs2-vmlock.service` on that node. |
| `vm_start_unguarded` | warning | VMs with disks on the datastores run without the hookscript of the VM start guard, so a start on another node is not refused. The text says for each whether the holder of its node holds its disks, or its node runs node scripts older than node bundle 16 (or ones the last look could not read), where nothing holds them. | **Update node scripts** where they are older, then **Guard VM starts** ([The VM start guard](#the-vm-start-guard)). |
| `volume_chain_needs_pve9` | warning | A storage with volume chains is offered on a node below Proxmox VE 9. | Update that node, or limit the storage. |
| `volumes_without_guest` | info | Volumes on the datastores belong to no guest. | Delete them if nobody needs them. |
| `write_barrier_off` | warning | A datastore is mounted without write barriers on the nodes named, and their map of its LUN reports a volatile write cache (`write back`): a write the guests flushed, and the order of the journal, can be lost with a power loss of the array. Also a node whose mount is older than a line with `barrier=1`. | **Write barriers on** in the datastore options remounts it with `barrier=1`, live; to keep it as it is, acknowledge it there ([Write barriers](#write-barriers)). |
| `write_barrier_off_acknowledged` | info | The same, for a datastore an admin chose to keep without write barriers. | Nothing, or **Write barriers on** ([Write barriers](#write-barriers)). |
<!-- /status-codes -->

## Why a LUN is refused

The LUN list (`/luns`) and the deep check (`/luns/<wwid>/check`) give these reasons. Every
one is a refusal unless the meaning says otherwise.

<!-- lun-refusals -->
| Code | Meaning | What to do |
|---|---|---|
| `deep_edges_unread` | The first or last 16 MiB could not be read on a node. | Look at the paths of that node and check again. |
| `deep_head_not_zero` | The first 16 MiB of the LUN hold data. | Clear the LUN on the array or with `blkdiscard` if it is really free; `wipefs` alone leaves the old structures ([Remove everything](#remove-everything)). |
| `deep_holders` | Something on a node holds the map (LVM, another map). | Find the holder under `/sys/block/dm-N/holders`. |
| `deep_masking` | Info only: the checks find data where they read; only LUN masking on the array rules out use by another host. | Mask the LUN to exactly the domain nodes. |
| `deep_no_map` | The LUN is no multipath map on a node. | [SAN, LUNs and multipath](#san-luns-and-multipath). |
| `deep_pr_registrations` | The LUN has SCSI-3 registrations: another host uses it. | Find that host; never take the LUN. |
| `deep_pr_reservation` | The LUN has a SCSI-3 reservation: another host holds it. | Find that host; never take the LUN. |
| `deep_pr_unknown` | The SCSI-3 registrations could not be read (sg3-utils missing, or no answer). | Install sg3-utils, check again. |
| `deep_pr_unsupported` | Warning only: the LUN does not answer SCSI-3 queries, so registrations cannot be checked. | Make sure by masking that no other host sees it. |
| `deep_samples_not_zero` | Some of the 256 samples of 1 MiB hold data. | Clear the LUN on the array or with `blkdiscard` if it is really free; `wipefs` alone leaves the old structures. |
| `deep_samples_unread` | Not every sample could be read on a node. | Look at the paths and check again. |
| `deep_signature` | `wipefs` or `blkid` find a signature (filesystem, LVM, RAID, partition table). | Clear the LUN on the array if it is really free. |
| `deep_signature_unread` | The signatures could not be read on a node. | Check again. |
| `deep_size_differs` | The LUN has another size than the LUN list showed. | Rescan the LUN on every node. |
| `deep_size_unknown` | The size could not be read on a node. | Check again. |
| `deep_tail_not_zero` | The last 16 MiB of the LUN hold data. | Clear the LUN on the array or with `blkdiscard` if it is really free; `wipefs` alone leaves the old structures. |
| `deep_unreadable` | The deep check got no answer from a node. | Check the node, then again. |
| `lun_has_holders` | Something on a node holds the map. | Find the holder. |
| `lun_has_ocfs2` | The LUN holds an OCFS2 already. | Import it if it belongs to this domain; otherwise clear it on the array or with `blkdiscard`. A heartbeat LUN this domain had before (its cluster name, labelled `<cluster>-hbN`, run by no node) is no refusal for Add heartbeat LUN: it becomes a region again as it is. |
| `lun_has_partition_table` | The LUN has a partition table. | Whole LUNs only: clear it on the array. |
| `lun_has_signature` | The LUN carries a signature (filesystem, RAID). | Clear it on the array if it is really free. |
| `lun_identity_differs` | The paths or the nodes report different vendors, models or serials. | A copy or a wrong mapping: fix it on the array. |
| `lun_in_domain` | The LUN is a LUN of this domain already. | Nothing. |
| `lun_in_storage_cfg` | A Proxmox VE storage uses the LUN. | Never take it. |
| `lun_is_lvm_pv` | The LUN is an LVM physical volume. | Never take it: mkfs.ocfs2 would overwrite it without asking. |
| `lun_is_region` | The LUN carries a heartbeat region of a cluster. | Never take it. |
| `lun_keeps_filesystem` | Info of a datastore removal: the LUN keeps its filesystem. | Clear it on the array or with `blkdiscard` when it is free. |
| `lun_missing` | The LUN is no multipath map on any node. | [SAN, LUNs and multipath](#san-luns-and-multipath). |
| `lun_missing_on_node` | The LUN is no multipath map on a node, or multipathd does not list it. | Map it to that node and add its WWID to multipath. |
| `lun_mounted` | The LUN is mounted, or swap, on a node. | Never take it. |
| `lun_no_active_path` | The LUN has no active path on a node. | Fix the paths. |
| `lun_ocfs2_clone` | Two LUNs carry the same OCFS2: a copy of a LUN. Mounting both corrupts them. | Remove the copy from the nodes. |
| `lun_other_cluster_unreadable` | The storages of another PegaProx cluster could not be read, so whether it uses the LUN is unknown. | Make that cluster readable, then plan again. |
| `lun_single_path` | The LUN has fewer than 2 active paths on a node. | A datastore needs 2: fix the second path. |
| `lun_size_differs` | The nodes see the LUN in different sizes. | Rescan it on every node. |
| `lun_size_unknown` | The size could not be read on every node. | Check again. |
| `lun_target_in_pve_iscsi` | The LUN sits on the target of a Proxmox VE iSCSI storage: a refusal when that storage hands its LUNs to guests, else a warning. | [Extra iSCSI interfaces break Proxmox VE iSCSI storages](#extra-iscsi-interfaces-break-proxmox-ve-iscsi-storages). |
| `lun_too_small` | The LUN is smaller than the slots need. | [Growth and node slots](#growth-and-node-slots). |
| `lun_twice` | The same LUN was chosen as datastore and heartbeat LUN. | Pick another. |
| `lun_unreadable` | A node or its multipath state could not be read. | Check the node, then plan again. |
| `lun_used_elsewhere` | Another PegaProx cluster, or another domain, uses the LUN. | Never take it. |
<!-- /lun-refusals -->

## Messages of the node units

What the SAN unit and the datastore units write to the journal when they stop. Read them
with:

```sh
journalctl -b -u pegaprox-ocfs2-san -u o2cb -u 'pegaprox-ocfs2@*' -u pegaprox-ocfs2-gate
```

<!-- unit-messages -->
| Message | Logged by | Meaning and what to do |
|---|---|---|
| `<file> names no cluster or no region LUN` | SAN unit | domain.conf is incomplete. Repair regions writes it again where cluster.conf is the domain's; otherwise open a support bundle. |
| `cluster.conf names no region of <cluster>, o2cb has no heartbeat to run` | SAN unit | cluster.conf lacks the heartbeat stanzas. Restore it from a healthy domain node (the files are byte for byte the same on every node; compare the sha256 first). |
| `o2cb came up, but after <seconds>s the heartbeat of <cluster> does not run on <regions>; the node stays out of the domain` | SAN unit (`live`, after o2cb) | o2cb.init said it started, but these regions have no heartbeat thread. Look at the region LUNs of that node; the retry timer tries again. |
| `the short host name of this node is not one Proxmox VE takes` | SAN unit | `hostname -s` is no valid node name. Fix the host name. |
| `cluster.conf names no region of <cluster> that a LUN of domain.conf carries` | SAN unit | During a region change the node holds the old cluster.conf and the new domain.conf. Run Repair regions; it rewrites a node that was down. |
| `this node is not in cluster.conf of <cluster>` | SAN unit | The node is no member. Add it through the panel ([Add or remove a node](#add-or-remove-a-node)). |
| `region LUNs still missing after <seconds>s: <wwids>` | SAN unit | A region LUN did not show up within 120 s, a rescan of the sessions to the domain's targets included (`rescanned <n> iSCSI session(s) ...` before it). The gate sets HA maintenance; the retry timer mounts once the LUN is back. [A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone). |
| `the OCFS2 superblocks of this node could not be read (exit <rc>)` | SAN unit | `mounted.ocfs2` failed. Check ocfs2-tools and the paths. |
| `the OCFS2 superblocks of this node fill more than 1 MiB of lines; a copy of a region LUN could hide past them` | SAN unit | The node sees more OCFS2 devices than the unit reads, so it cannot tell whether a copy of a region LUN is among them. Remove the devices (LUNs, snapshots) this node does not need. |
| `region LUN <wwid> went away` | SAN unit | The map vanished while the unit read it. Look at the paths. |
| `region LUN <wwid> is no global heartbeat region of <cluster>` | SAN unit | Another filesystem sits on a region LUN. Never format it by hand; open a support bundle. |
| `region LUN <wwid> carries <uuid>, expected <uuid>` | SAN unit | The LUN carries another region than PegaProx formatted: a LUN swap on the array. Fix the mapping. |
| `region LUNs <wwid> and <wwid> carry the same region <uuid>` | SAN unit | A copy of a LUN is presented to the node. Remove the copy. |
| `region <uuid> also sits on <device>, which is no path of <wwid>: a copy of the LUN is presented to this node` | SAN unit | As above: o2cb finds regions by UUID and could pick the copy. Remove it. |
| `cluster.conf names region <uuid>, which no LUN of domain.conf carries` | SAN unit | cluster.conf and domain.conf do not agree. Run Repair regions. |
| `domain.conf or cluster.conf changed, not taken yet: <why>` | SAN unit | PegaProx rewrote the files while the unit waited, and the pair does not read whole yet or cluster.conf is not the one domain.conf names by its hash. The unit waits on with the list it had and looks again every round. |
| `domain.conf changed: waiting for the <n> region LUN(s) it names now` | SAN unit | Repair regions rewrote the region list while the unit waited (a node that was down during the change): it waits for the new list. Nothing to do. |
| `domain.conf and cluster.conf changed and did not agree within <seconds>s; the node stays out of the domain` | SAN unit | The files changed during the wait and never became a pair PegaProx wrote. Run Repair regions; the retry timer starts the node once they agree. |
| `o2cb node number <number> is heartbeating on <wwid> already: another host runs with this node's number` | SAN unit | Two hosts with one o2cb number. Stop the other host before anything else. |
| `this node left its OCFS2 domain for maintenance in PegaProx; leaving maintenance in PegaProx mounts it again` | datastore unit | Expected during maintenance ([Maintenance, reboots and rolling updates](#maintenance-reboots-and-rolling-updates)). |
| `<file> is the description of another datastore` | datastore unit | The `<storeid>.conf` belongs to another datastore. Open a support bundle: PegaProx writes this file only in its datastore jobs. |
| `<file> names a mountpoint other than <mountpoint>` | datastore unit | As above. |
| `<file> is incomplete` | datastore unit | As above. |
| `the datastore belongs to cluster <cluster>, the domain of this node is <domain>` | datastore unit | The node runs another domain. Open a support bundle. |
| `<file> holds no configuration hashes to check against` | datastore unit | domain.conf is incomplete. Repair regions writes it again where cluster.conf is the domain's. |
| `/etc/fstab mounts something else at <mountpoint>` | datastore unit | Someone edited the fstab line. Remove the foreign line; the datastore line is written by PegaProx. |
| `/etc/fstab has no single entry for <mountpoint>` | datastore unit | The fstab line is missing or doubled. Update node scripts writes it again. |
| `<mountpoint> is mounted, but the multipath map of <wwid> is not there; it stays mounted` | datastore unit | The map vanished under a mount. [All paths of one node lost](#all-paths-of-one-node-lost). |
| `<mountpoint> holds an OCFS2 filesystem that is not on <wwid>; it stays mounted` | datastore unit | Someone mounted another OCFS2 there by hand. Unmount it once nothing uses it. |
| `the multipath map of <wwid> did not show up within <seconds>s` | datastore unit | The LUN did not come within 120 s. The retry timer tries again. |
| `the size of <device> cannot be read` | datastore unit | Look at the map. |
| `<wwid> has <bytes> bytes on this node, the filesystem needs <bytes>` | datastore unit | The node sees the LUN smaller than the filesystem. Rescan ([Grow a datastore](#grow-a-datastore)). |
| `the superblock of <wwid> could not be read (exit <rc>)` | datastore unit | Look at the paths and ocfs2-tools. |
| `<wwid> holds no OCFS2 with global heartbeat` | datastore unit | Another filesystem on the LUN. Never format it by hand; open a support bundle. |
| `<wwid> is formatted for the <stack> stack` | datastore unit | As above. |
| `<wwid> carries the filesystem <uuid>, expected <uuid>` | datastore unit | A LUN swap on the array. Fix the mapping. |
| `<wwid> belongs to cluster <cluster>, expected <cluster>` | datastore unit | As above. |
| `o2cb cluster <cluster> is not online` | datastore unit | o2cb did not start. Read the SAN unit and o2cb in the journal ([A node does not mount](#a-node-does-not-mount)). |
| `/etc/ocfs2/cluster.conf cannot be read` | datastore unit | The file is missing. Restore it from a healthy domain node. |
| `/etc/ocfs2/cluster.conf is not the one PegaProx wrote for <cluster>` | datastore unit | Someone edited it. Restore it from a healthy domain node; the node mounts with nothing else. |
| `the configuration of <cluster> in configfs cannot be read` | datastore unit | Look at o2cb. |
| `o2cb runs <cluster> with another configuration than PegaProx set up` | datastore unit | o2cb started with another file. Reboot the node once nothing of the domain is mounted there. |
| `region <uuid> runs on <device> here, another device than <device>, the map of <wwid>` | datastore unit | The region runs on a path or a copy. Reboot the node once its maps are right. |
| `mount <mountpoint> failed (exit <rc>): <output>` | datastore unit | Read the output and the kernel log. "Internal logic failure ... error 22" means the node runs another region set than the others ([A node does not mount](#a-node-does-not-mount)). |
| `<mountpoint> could not be unmounted again (exit <rc>); it stays mounted until PegaProx takes it down` | datastore unit | PegaProx took the datastore offline (a filesystem check, a slot change) while this start mounted it, and the one umount after it failed. The offline job finds the node in the slot map and stops; once nothing uses the mount, run the job again. |
| `<mountpoint> is no OCFS2 mount after mounting` | datastore unit | Read the kernel log. |
| `<mountpoint> is mounted, but not from <wwid>` | datastore unit | As above. |
| `<file> is missing` | either unit | A file PegaProx renders is not there. Repair regions writes domain.conf again; for a datastore's `.conf` open a support bundle. |
| `<file> has the key <key>, which this version does not know` | either unit | Node scripts and PegaProx differ. Update node scripts. |
| `<file> is not in a format this version reads` | either unit | As above. |
| `<target> at <portal> has no session: the LUNs run on fewer paths here until pegaprox-ocfs2-retry logs it in` | SAN unit (not a stop) | A portal of the domain's targets did not take a login at boot, three times after the region LUNs were there either. The node runs on the other paths; the retry timer logs in to it while o2cb runs. Check the portal and the network to it. |
| `up <seconds>s, the dead time is <seconds>s: the heartbeat starts in <seconds>s, so that the other nodes evict this node first if it went down without stopping it` | SAN unit (`deadtime`, before o2cb; not a stop) | The node booted less than the dead time and 15 s ago: o2cb waits the rest before its heartbeat starts ([Boot and shutdown](#boot-and-shutdown)). Nothing to do. With `(/etc/default/o2cb gives no threshold PegaProx sets, 61 counts)` the file lacks the threshold PegaProx writes; Update node scripts or Repair regions writes it again. |
| `domain.conf or cluster.conf changed since the SAN unit checked them; o2cb does not start on files it did not check, pegaprox-ocfs2-retry runs the SAN unit again` | SAN unit (`deadtime`, before o2cb) | PegaProx wrote the files again (a region change on a node it found without a running o2cb) after the SAN unit checked them, for instance while o2cb waited out the dead time. o2cb fails rather than start on regions nobody looked at. Nothing to do: the retry timer runs the SAN unit on the new files and then o2cb. |
| `the SAN unit noted no domain.conf and cluster.conf it checked; o2cb does not start on files it did not check, pegaprox-ocfs2-retry runs the SAN unit again` | SAN unit (`deadtime`, before o2cb) | o2cb was started while no run of the SAN unit since the boot left its note in `/run/pegaprox/ocfs2-san.pair`, such as a start by hand right after Update node scripts brought node bundle 13. Nothing to do: the retry timer runs the SAN unit and then o2cb. |
| `the domain.conf and cluster.conf this run checked cannot be noted in /run/pegaprox/ocfs2-san.pair (a directory there or above it that another user than root can change, or no room); o2cb does not start on files it did not check` | SAN unit | The note goes only into a directory that root alone can change. Give `/run/pegaprox` back to root (`chown root:root /run/pegaprox; chmod 0755 /run/pegaprox`) or free `/run`; the retry timer starts the node then. |
| `multipathd holds no map over <devices> yet` | SAN unit (not a stop) | A late login brought paths that multipathd had not added to their maps when the wait ended. Check `multipath -ll`. |
<!-- /unit-messages -->

## Runbooks

Each runbook says what you see, what happens by itself, what to do, what not to do and
how to check. Numbers come from the lab ([Tested versions](#tested-versions)).

### One path lost

**Shows as:** `paths_degraded` (warning), or `heartbeat_lun_degraded` for a region LUN
(critical when that node may not lose a region); `kmsg_dm_io_error`.

**Happens by itself:** I/O waits until iSCSI notices the path is gone (a NOP-out after
`noop_out_interval` seconds without data, given up after `noop_out_timeout`), then for
`replacement_timeout`; then multipath fails the path and goes on over the other one. In
the lab (5 + 5 + 5 s) the ping timeout came after 10.5 s, the path failed at 15.6 s and
writes on the node waited 15.3 s, then I/O went on with no error and no heartbeat or o2net
line; the guest kept running. The path came back by itself 5 to about 17 s after it was reachable again. A clean
logout of one path caused no pause at all.

A node that booted before its array can come up on fewer paths without any path failing:
iscsid gave up the login to a portal that answered later, and multipath never saw that
path. The item then names the portal without a session; the SAN unit and the retry timer
log in to it again (in the lab, before they did, one node stayed on one path of two for
hours that way).

**Do:** fix the path; for a portal without a session, `iscsiadm -m node -T <target> -p
<portal> --login` or wait for the retry timer. **Do not:** restart multipathd or log out
the other path. **Check:** the warning clears in the next look; `multipath -ll` shows both
paths active.

### All paths of one node lost

**Shows as:** `paths_failed`, `lun_missing`, `heartbeat_lun_paths_failed`,
`heartbeat_lun_missing`, `heartbeat_quorum_lost`, `heartbeat_fence_risk` (critical), then
the node unreadable.

**Happens by itself:** iSCSI notices the dead paths (13 to 16 s in the lab, see
[One path lost](#one-path-lost)), I/O queues for `no_path_retry` x `polling_interval`, then
fails: in the lab at 45.7 s, when the node's journals on both datastores aborted and a
guest without pause on error got an I/O error. The heartbeat writes hang as well, and the
node fences itself once they have hung for about the dead time: in the lab after about 62
to 66 s with a dead time of 60 s. The other nodes evicted it at 64.4 s and had recovered by
66 to 74 s; on them, new files in a directory the lost node had used waited 45 to 72 s,
overwrites up to 10 s, appends not at all. The node reboots, which needs the panic sysctl
PegaProx ships (a node with `panic_sysctl` halts instead and stays down until it is reset
by hand). HA restarts the HA guests of the fenced node elsewhere only when it stays out of
the Proxmox VE cluster longer than HA waits; in the lab it was back after 18 s and HA
started the guest on the same node, 3:36 after the loss. When the paths stay away, the SAN
unit waits 120 s for its LUNs at boot and fails, the gate puts the node into HA
maintenance, and the retry timer mounts once the paths are back and lifts that
maintenance.

**Do:** fix the SAN side of that node. **Do not:** start its guests elsewhere by hand while
it is not confirmed down, or set `no_path_retry queue`: a node that queues forever on a LUN
without a heartbeat region never fences, and its guests freeze (`apd_queue_forever`); one
that loses its region LUNs too still fences once the heartbeat writes have hung for the
dead time, so queueing gains nothing there (from the kernel code, not measured). **Check:** the node rejoins, every
datastore mounted, HA maintenance lifted.

### A node aborted its journal

**Shows as:** with the journal fence on (`ocfs2_journal_fence`, node bundle 14), the node
reboots within seconds of the abort, and once it is back `journal_fence_fenced` (a warning for
a day, then info for a week) names it, the datastore and the time. With the fence off, or on a
node whose fence does not run: `kmsg_journal_aborted` (critical) on that node, often with
`paths_failed` and `kmsg_dm_io_error` there; on the other nodes `datastore_hanging` and
`lock_wait_long` (critical), which name it.

**Happens:** a node lost the paths of a datastore whose LUN carries no heartbeat region (or
the LUN failed) while a metadata change of its own was in flight there: a new file, a
delete, a size change. When multipath gave up (`no_path_retry` x `polling_interval`), the
journal write failed and JBD2 aborted the node's journal of that volume ("Aborting journal
on device dm-N-..."). The node can no longer write metadata there, and the commit thread
fails every few seconds from then on. It keeps every cluster lock it held on that
datastore, since it cannot write back what they cover, and o2cb does not fence it, because
its heartbeat runs on other LUNs. The kernel would panic the mount at the node's next
transaction there, but not when the commit thread aborts the journal. The other nodes wait on
every file and directory it held, without limit; a lock on the root directory stops every
path lookup there, and their pvestatd with it (in the lab Proxmox VE then no longer listed
them as online, and the status reads such a node all the same). Nothing clears by itself, not
even the paths coming back. Guest writes into space already allocated go on through it. In
the lab the other nodes stood still on the datastore for 1001 s, until that node was
rebooted; the others replayed its journal, and every acknowledged guest write was there. Up
to node bundle 9 the gate made such a change on every datastore at each of its runs (a probe
file created and removed every 2 to 10 minutes); from node bundle 10 on it writes over one
file per node in place.

Root writes these files into the root directory of a datastore, which a host that has the
LUN outside the cluster can write as well. From node bundle 16 on nothing goes through a
link someone put there: the gate opens its probe file with `O_NOFOLLOW` and writes only a
regular file (`<mountpoint>/.pegaprox-probe-<node> is no regular file; the probe does not
write through it`, and the probe counts as failed); the trim makes its lock file with
`O_EXCL`, opens it read-only as a regular file (else `the lock file on <mountpoint> is no
regular file`), and writes `.pegaprox-trim.next`, `.pegaprox-trim.open` and
`.pegaprox-trim.last` into a file mktemp made next to them, opened `O_NOFOLLOW`, then renamed
over them: a link in their place is replaced, not written through.

From node bundle 14 on the node takes itself out: `pegaprox-ocfs2-jfence.service` reads the
abort in the kernel log and fences the node as o2cb would, a reset (SysRq `b`) or, where
`fence_method` is `panic`, a crash (SysRq `c`) that the panic settings turn into a reboot.
The others evict it once its heartbeat stops and replay its journal, as after any fence
([A node crashed](#a-node-crashed)). Its guests go down with it, also those on its other
datastores; HA restarts the ones it manages. An abort from before the unit started (an
update of the node scripts, a restart of the unit) counts as long as its device is still
mounted so and no mount or unmount of that device came after it in the kernel log of this
boot. `ocfs2-jfence check` on the node says what the fence would do with the kernel log as it
is, and does nothing.

**Do:** with the fence on, there is no hang left to end: the node rebooted and mounts again
once its paths are back. Look at what took its paths (`journal_fence_fenced` names
the datastore and the time; the journal of the boot before has the multipath and iSCSI lines)
before it takes load again. With the fence off, or where `kmsg_journal_aborted` stays because
the fence did not take: migrate what can still move off that node (guests whose disks are on
other datastores), then reboot it. The others evict it and replay its journal; the node mounts
again once its paths are back. **Do not:** unmount by hand on that node or wait for it to
recover: it cannot write back what its locks cover, so nothing but the reboot lets them go.
**Check:** `kmsg_journal_aborted` is gone after the reboot, the datastore answers on every
node, no `lock_wait_long` left.

### A VM runs on two nodes

**Shows as:** `vm_runs_twice` (critical): the VM, the nodes that run it and the images another
node holds. On the node whose holder found an image held elsewhere, the journal of
`pegaprox-ocfs2-vmlock-<vmid>.service` says "it runs twice" once per image. A
`vm_start_guard_waiting` names a migration whose target still waits for its source.

**Happens:** a VM was started on a second node while it ran on the first: by hand
(`qm start` after its config was moved), by HA after a fence that did not take, or on a VM
without the hookscript of the VM start guard, which nothing refuses. QEMU's own image locks do
not reach the other nodes on o2cb. With the guard on and the hookscript in place, a second start
is refused instead ([The VM start guard](#the-vm-start-guard)); what remains are VMs without it
and the reconcile's adopt, which writes the conflict down and never stops a VM by itself.

**Do:** right away, stop the VM on the node that should not run it, with `qm stop <vmid>` there
(a hard stop: a shutdown waits on the guest while both write). Which node should run it is
the one its config is on (`/etc/pve/nodes/<node>/qemu-server/<vmid>.conf`). Then check the
disks: `qemu-img check` on each qcow2 while the VM is off, and a filesystem check in the guest.
Restore from a backup where they are damaged. Give the VM the hookscript (**Guard VM starts**).
For a waiting migration: on the source node `qm list` shows whether the VM still runs there;
stop it there if it does, otherwise stop its holder there
(`systemctl stop pegaprox-ocfs2-vmlock-<vmid>`). **Do not:** start the VM again on either node
before the other copy is gone. **Check:** `vm_runs_twice` is gone, and on the node that runs it
`/run/pegaprox-ocfs2/vmlock/<vmid>.state` says `STATE=holding` and `BUSY_COUNT=0`.

### A region LUN or an array is gone

**Shows as:** `heartbeat_region_failed` (it names the region by the start of its UUID and
its LUN), `kmsg_hb_io_error`, `kmsg_hb_write_hung`, `kmsg_hb_write_timeout`,
`kmsg_hb_all_hung`, `heartbeat_write_hung`, `kmsg_lun_lost_permanently`,
`heartbeat_lun_paths_failed` while the map is still there, `heartbeat_lun_missing` on a node
that booted without it (critical); `datastore_hanging` or `datastore_read_only` for
datastores on it; `heartbeat_node_held` when a node went down meanwhile. After the region
was removed: `heartbeat_failed_bit_stale` (critical).

**Happens by itself:** while the lost LUNs carry fewer than half of the regions, no node
fences. The kernel logs heartbeat I/O errors every 2 s and marks the region failed after
the dead time, usually after about one and a half dead times when every node lost it and
runs it under the same o2hb number, sometimes after one dead time when the timeout
negotiation comes too late (with a dead time of 60 s in the lab 26 of 27 failures came after
91.0 to 96.4 s, one after 61.6 to 64.0 s; 60.8 to 64.4 s where the numbers differed, see
[Region numbers](#region-numbers)). In the lab, with one region LUN of four gone, writers
on the other datastores saw no error (at most 8 ms), and the region recovered by itself 3 to
40 s after the LUN came back, on the nodes that had kept its devices. A node that booted
while the LUN was away sees it only after a rescan of its sessions; the SAN unit and the
retry timer rescan while a LUN of the domain is missing. Datastores on a lost LUN hang, then
turn read-only; their guests get I/O errors, or pause with pause on error. A paused guest
stays paused after the LUN is back until it is resumed (`guests_paused_on_error_back`).

While a region is failed, the kernel cannot read the heartbeat of the other nodes on it, so
it keeps every node that was alive there as alive, and a node counts as alive while any
region has it. In the lab a node that shut down cleanly still counted as heartbeating for
5.5 minutes, until the region was back and its slot ran out; o2net had no connection to it
and the kernel logged "not fencing this node, heartbeating: 3, connected: 2". The status
calls that `heartbeat_node_held`, not a network split. From the kernel code, not measured:
a node that crashes in that time is not evicted, and its locks and its journal are not
recovered, until the region is back or removed; the survivors' I/O that needs one of its
locks waits that long, and a datastore that is not mounted on a survivor does not mount
there (the mount waits for an o2net connection to every node the heartbeat counts). Removing
the region stops its heartbeat thread, which takes the node out of that region; with no
region left that has it, the kernel reports it down: o2quo stops counting it, the DLM
evicts it from the datastores it still had mounted and OCFS2 replays its journal (nothing
to do after a clean unmount). So remove a region whose LUN does not come back soon with
Repair regions: a node held that way does not stop it as long as the change removes the
region that holds it, while a real split still does. Add heartbeat LUN stays refused while a node is held: a new region becomes a
quorum region only once it sees every node the kernel counts as alive, and the held node
never writes to it.

**Do:** bring the LUN or the array back. Move the guests of the affected datastores with
**Recover guests** if a node is cut off from some LUNs only. A LUN that is gone for good
leaves as a region with Repair regions while at least 3 regions remain without it (4 or
more before); at 3 with anything mounted it cannot (`region_dead_pinned`): the LUN must come
back, or Repair regions runs with **Take the domain down for it**, after every guest on
the domain's datastores is shut down
([The domain down for a job](#the-domain-down-for-a-job)). Repair regions takes a free LUN
in the same job where one can carry a region: a datastore LUN, or a heartbeat LUN this
domain had before that is free (taken back as it is, after the checks of Add heartbeat LUN,
no mkfs; `facts.regions.take_back`). It adds it after the failed region left, so the new
region takes the number of the failed one and clears its mark
([Changing the regions](#changing-the-regions)); a former heartbeat LUN only where the failed
regions can leave first (3 or more regions stay with anything mounted). At 3 regions with a mount o2cb lets the
failed one go only after the addition, and its mark stays. An array that unmaps the LUN
leaves the map on the nodes that ran the region: it counts as failed, not gone, and at 3
regions with a mount Repair regions refuses with `region_pinned`. No heartbeat LUN is added
while a region is failed either, so the ways out are the same as for a gone LUN: bring the
LUN back (the region writes again and clears its mark by itself, in the lab 2 s after its
paths came back), or Repair regions with **Take the domain down for it**, which leaves out a
region LUN without an active path.

What the repair with the domain down leaves, `region_pinned` and `region_dead_pinned` say
at their end ("With the domain down, Repair regions keeps ..."): it keeps every region whose
LUN is there, takes back the heartbeat LUNs this domain had before that are free (it names
them; a LUN Repair regions dropped or Release heartbeat LUNs gave back carries its region
still), formats a small empty LUN where those fall short (its WWID typed), and ends with the
count it names. **Two regions** tolerate no failure, as one does: add a heartbeat LUN once
the domain is back. **A single region** (said as such) means a stall of that LUN past the
dead time fences every node: map a LUN of 32 MiB or more to every node first and plan
again, and the repair formats it in the same job. For the lab's state of 3 regions with hb2
gone and hb1 and hb3 free, the plan keeps data1 and data2 and takes back hb1 and hb3: 4
regions; in the lab that job took 97 s, the datastores were away 45.7 s, and o2cb started
the four regions about 4 s apart. Every node
counts the removed region's mark until o2cb numbers the regions anew: the job's o2cb start
clears it where the new count reaches its number (`failed_bit_cleared`), else the plan warns
(`failed_bit_stays`). A node that was down meanwhile gets the new files while its SAN unit
waits, and comes in within that wait.

Without a free LUN the nodes that removed the failed region still count it
(`heartbeat_failed_bit_stale`, and the plan's `failed_bit_stays`): one more region failure
fences them. Clear it as soon as you can: **Add heartbeat LUN** with a new small LUN, or with
the removed LUN once it is mapped again. Repair regions forgets that LUN, but it still
carries its region, and the heartbeat LUN add takes it back as it is, without mkfs and
without a wipe; an OCFS2 of another cluster, or a datastore, is still refused
(`lun_has_ocfs2`). A node that booted while the LUN was unmapped needs a rescan first
(`iscsiadm -m session --rescan`), or the add refuses with `lun_missing_on_node`. Where a
datastore LUN carries no region, **Rebalance regions** with a region target one higher
adds it. The plan says which node's mark the new region clears (`failed_bit_cleared`); a
node that keeps one, because a lower number was free, needs one more. A reboot of the node
clears it as well; node maintenance counts a node with that mark as degraded.

**Do not:** reboot a node while a region LUN is missing: it cannot rejoin until the LUN is
back or the region is removed. **Check:** `failed_regions` empty on every node (`cat
/sys/kernel/debug/o2hb/failed_regions`), then
[Read-only after an error](#read-only-after-an-error) for datastores that went read-only.

### Region numbers differ between the nodes

**Shows as:** `heartbeat_region_numbers_differ`, with the numbers each node gives each region;
in a region plan `region_numbers_differ`.

**Happens by itself:** nothing changes the number of a region while it runs. Such a region
gets no timeout extension when its writes hang on every node at once: it fails after the
dead time on every node instead of waiting for the array, and after one dead time instead of
about one and a half when its LUN is gone. Each node whose number differs from the one of
the lowest live node, which decides, logs `send NEGO_TIMEOUT msg to node <n> fail -92`. Where
those regions are half or more of all, a
stall of all of them together without an I/O error fences every node
([Region numbers](#region-numbers)).

**Do:** where the item says that cluster.conf lists the regions in another order than the
nodes number them, run **Repair regions** first: it writes cluster.conf in their order and
changes nothing else. Then reboot the nodes the item names, one at a time, through
maintenance: each starts o2cb with the numbers of the others. Where no node runs the regions
as 0 to n-1, every node needs that reboot. **Check:** the item is gone.

### The whole SAN is gone

**Shows as:** everything critical, then the nodes unreadable.

**Happens by itself:** when every region is gone, every node fences and reboots. Guests on
other storages start again with the nodes; the gate keeps HA in maintenance on each node
whose datastores are missing. When the SAN is back, the retry timer (about every 4 minutes
while the SAN unit waits for its LUNs, every 10 minutes once a node is up for half an hour)
rescans the sessions, mounts and lifts the maintenance. The fence of every node has not run
in the lab. The way back has: after the whole lab restarted, the nodes came up before the
array, and the retry timer mounted every datastore on each of them 6 to 7 minutes after boot.

**Do:** bring the SAN back, then watch the nodes mount. **Do not:** start OCFS2 guests by
hand, or mount by hand. **Check:** every datastore mounted on every node, no HA maintenance
left that the gate set.

### A node crashed

**Shows as:** `heartbeat_node_missing`, `recovery_running`, `dlm_recovery_running`,
`lock_wait_long`, and `datastore_hanging` on the others where `stat` and `df` wait for what
the dead node held. While the crashed node is up again with its heartbeat held back, both
are warnings that say they wait for the others to evict it (lab: 46 s after the crash, the
node up again for 35 s).

**Happens by itself:** the other nodes evict the dead node after the dead time; in the lab
at 63 to 66 s with a dead time of 60 s, then lock recovery and journal replay within 1 to
7 s. Only while its heartbeat does not run again before that: a node that is back inside
the dead time is never evicted ([A node came back inside the dead
time](#a-node-came-back-inside-the-dead-time)); the node bundle holds the heartbeat back
after a boot for that reason. Until then writers on the other nodes that need something of the dead node wait: in
the lab 64 to 76 s for appends, new files and writes into thin or reserved space, while
overwrites of written blocks saw one pause of 5 to 13 s at the eviction. In an earlier run
with a dead time of 120 s, a database guest stood still for about 70 s until the eviction
and then went on with no failed transaction. HA restarts the HA guests of the dead node;
in the lab the guest was back after 3:28, on the same node, because the node rebooted
itself before HA had to fence it. While a heartbeat region is failed, the dead node is not
evicted until that region is back or removed
([A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone)). o2net may drop the
dead node before the eviction, when it boots again and resets its connections (in the lab
27 to 28 s after the crash); until the eviction the status can show `o2net_not_connected`
for it as well.

**Do:** nothing while it recovers. If the node stays dead, remove it as dead once it is
evicted ([Add or remove a node](#add-or-remove-a-node)); its plan says when it is too early.
**Do not:** start its guests elsewhere
by hand. **Check:** recovery items gone, lock waits gone. To keep the stall short: the
dead time ([The dead time](#the-dead-time)) and `full` for latency-critical guests
([Space allocation](#space-allocation)). Guest disk timeouts do not shorten it; they are a
margin for guests that wait through it ([Guest disk timeouts](#guest-disk-timeouts)).

### A node came back inside the dead time

**Shows as:** `dlm_node_not_evicted` (critical) on the node that came back, with
`datastore_hanging`, `lock_wait_long` and `o2net_not_connected` on the others, and
`datastore_not_mounted` on it. In its journal its mount ends with `Timed out joining dlm
domain`. The item needs the node to heartbeat again, or to be up longer than the dead time
and 30 s: a node that crashed and is back up with its heartbeat held back, as the node
bundle does it, is evicted at the dead time as usual (lab: back after 10 s, evicted at 64
s), and the lock waits on the others meanwhile say that they wait for that eviction.

**Happens by itself:** nothing. With global heartbeat a node that crashed and starts its
heartbeat again inside the dead time leaves the live list of one region at a time, never of
all of them at once: the others see no node go down, never evict it, and the locks it held
keep every datastore of the domain standing still on them. Every reboot of that node inside
the dead time starts it over. PegaProx keeps the domain from it for the nodes it manages:
their heartbeat waits after a boot until the node is up for longer than the dead time and
15 s (node bundle 6, [Boot and shutdown](#boot-and-shutdown)). A node on older node scripts,
or one whose heartbeat someone started by hand, can still get there. The kernel behaviour
is being reported upstream.

**Do:** keep the heartbeat of that node off for longer than the dead time; a clean stop of
its heartbeat lets the others evict it within about a second. On that node, in this order
(it worked three times in the lab):

1. A safety unmask first, so a node that hangs does not stay out for good:
   `systemd-run --on-active=45min systemctl unmask o2cb.service`. It does not outlive a
   reboot: a node reset before step 6 keeps the mask, unmask it by hand then.
2. `systemctl mask o2cb.service`. Its unit file is in `/lib`, so the mask holds; the retry
   run leaves a masked o2cb alone, and the SAN unit starts nothing by itself.
3. `systemctl stop pegaprox-ocfs2-retry.timer`.
4. Wait until its hanging mount gives up (`Timed out joining dlm domain` in the journal,
   90 s at most per try).
5. `o2cb.init offline <cluster>` (`o2cb.service` refuses a manual stop). The others log
   `o2dlm has evicted node <n>` within seconds, recover its locks and replay its journal;
   their datastores go on by themselves.
6. `systemctl unmask o2cb.service`, then reboot the node cleanly. With node bundle 6 its
   heartbeat starts only after the dead time, and it mounts again.

The plans of domain changes, the mount after a check included, refuse while the item
shows. A reset of that node is no way out with node scripts before bundle 6: it comes back
inside the dead time again.

**Do not:** reboot the node over and over, or remove it as dead while the others still
count it. **Check:** the item gone, `o2dlm has evicted node <n>` in the kernel log of the
others, every datastore answering on them, the node mounted again after its reboot.

### Network split

**Shows as:** `o2net_not_connected`, `kmsg_o2net_idle`, `kmsg_o2net_no_conn`,
`heartbeat_node_missing`, `mtu_path_blocked`, `firewall_rule_missing`.

**Happens by itself:** the kernel decides (`fs/ocfs2/cluster/quorum.c`): after the o2net
idle timeout of 60 s the side with fewer nodes fences; at an even split the half with the
lowest o2cb number stays. With the firewall switched on without the o2net rule every node
fences. This has not run in the lab. A node that is down and that only a failed region keeps
counted as heartbeating is no split: that is `heartbeat_node_held`
([A region LUN or an array is gone](#a-region-lun-or-an-array-is-gone)). Neither is a node
that crashed and is not evicted yet: its heartbeat slot holds still, and the plan of
Remove as dead names it `node_not_evicted` ([A node crashed](#a-node-crashed)).

**Do:** fix the link 0 network. **Do not:** switch the firewall on while
`firewall_rule_missing` shows. **Check:** `o2net_not_connected` gone, every node
heartbeating.

### A node does not mount

**Shows as:** `datastore_not_mounted`, `o2cb_not_running`, `cluster_conf_missing`,
`cluster_conf_differs`, `configfs_nodes_differ`, `heartbeat_mode`, `o2cb_other_cluster`,
`datastore_wrong_device`, `heartbeat_region_set_differs`, `heartbeat_conf_stale`,
`region_conf_stale`, `heartbeat_region_wrong_lun`, `heartbeat_region_on_path`,
`heartbeat_slot_collision` (critical).

**Happens by itself:** the gate keeps HA away from the node, and the retry timer tries
again every few minutes.

**Do:**

1. Read the units: `systemctl status pegaprox-ocfs2-san o2cb 'pegaprox-ocfs2@*'` and the
   journal command in [Messages of the node units](#messages-of-the-node-units), which
   explains each message.
2. **Mount missing** in the panel once the cause is gone.
3. A cluster.conf edited by hand is restored from a healthy domain node: it is the same
   byte for byte on every node, so compare `sha256sum /etc/ocfs2/cluster.conf` first.
   A node that runs other regions than the database, or holds an old cluster.conf after a
   change it missed, is put right by Repair regions.
4. A node whose running o2cb configuration differs (`configfs_nodes_differ`) is put right
   by a reboot once nothing of the domain is mounted there.
5. `heartbeat_slot_collision`: another host writes with this node's o2cb number. Find and
   stop it before anything else.

**Do not:** mount by hand, or edit cluster.conf. **Check:** the datastore mounted, the gate
lifted its HA maintenance.

### A datastore runs full

**Shows as:** `fill_level` (warning from 80 %, critical at 95 %), `fill_locked` (critical,
at the fill limit), `kmsg_thin_space_exhausted` when the array runs out, and
`kmsg_direct_io_failed` with ENOSPC (`bytes = -28`) once a direct write found the
datastore full.

**Happens by itself:** at the fill limit PegaProx refuses its own operations that add a
disk there. When the filesystem is really full, QEMU pauses the guests that write, on every
node at once (their default for an out-of-space error is to stop). The Proxmox VE GUI and
CLI do not know the fill lock. In the lab at 100 % only the writers that needed new space
failed: the guest paused, one file create per node got ENOSPC, overwrites went on, nothing
turned read-only and the kernel logged nothing. Near full the kernel shrinks the local
alloc windows (`localalloc_throttled`), which free space undoes. The write a guest lost at
98 % there came from the kernel issue of growing images, not from the fill level
([Space allocation](#space-allocation)).

**Do:** free space: delete snapshots, move disks to another datastore (**Move all disks
off**, `POST .../datastores/<storeid>/evacuate`, moves every disk of a datastore to the
others of the domain, each held to the fill level of its target), or grow the LUN
([Grow a datastore](#grow-a-datastore)). Then `qm resume <vmid>` for the paused guests.
In the lab the evacuation moved a running VM with 16 GiB of data in 377 s (about 45 MB/s
on that array) without pausing it, and the moved image matched what the guest saw. A bulk
copy at the speed of the array stalls the small synchronous writes of the whole domain:
during the evacuation writers on every node waited up to 12.5 s, and while 93 MB/s were
written heartbeat writes lagged up to 10.6 s. Proxmox VE limits the speed of disk moves
per storage: `pvesm set <storage> --bwlimit move=<KiB/s>` on the storage of the datastore
(also `clone=`, `restore=`, `migration=`, or `default=`; Datacenter, Options, Bandwidth
Limits for all storages). PegaProx passes no limit of its own with its moves (the
evacuation, the balancer, Move disk), so that limit holds for them too.
**Do not:** delete images under `/mnt/pve/<storeid>` before you know whose they are
(`volumes_without_guest` lists those no guest names). **Check:** `fill_locked` gone (a
datastore that reached its limit opens again only below the level it names, see
[Fill level](#fill-level)), guests running.

### Read-only after an error

**Shows as:** `datastore_read_only`, `kmsg_ocfs2_error`.

**Happens by itself:** nothing more: the mount stays read-only on that node, the other nodes
go on.

**Do:** move the guests with disks there off that node (offline if live migration fails),
fix the cause (paths, array), then restart the datastore unit on that node:

```sh
systemctl restart 'pegaprox-ocfs2@<storeid>.service'
```

Read the kernel log. If it names a filesystem error, run a check
([Check the filesystem](#check-the-filesystem)). **Do not:** remount by hand.
**Check:** the datastore mounted read-write, no new kernel lines.

### Check the filesystem

**Shows as:** `fsck_errors_left` (critical), `datastore_offline`, `fsck_running`;
`kmsg_orphan_inode` (info) for space a repair frees.

**Check filesystem** (`POST .../datastores/<storeid>/fsck`, `cluster.admin` and
`storage.config`, the password; for a repair the storeid typed) takes the datastore
offline on every node with a hold in its `.conf`, so no unit mounts it meanwhile, runs
`fsck.ocfs2 -f -n` (check) or `fsck.ocfs2 -f -y` (repair) once, on one node, through
`pegaprox-ocfs2-fsck@<storeid>.service`, and mounts it again when the result is clean.
Clean is not the exit code alone: fsck.ocfs2 1.8.8 exits 0 after a check that declined
fixes and after a repair that made them. The fsck unit counts each problem fsck.ocfs2 asked
about (a line `[CODE] ... ? n`, or `y` for a repair) into its result (`PROBLEMS`, `FIXED`).
Two kinds a datastore in use always shows on the current kernels are counted apart and do
not count (`COSMETIC`, node bundle 7): `CHAIN_EMPTY`, allocator chains the kernel emptied in
place, and `DX_TREE_MISSING`, a directory without its index, such as the system directory
mkfs makes; no data is at risk with either, and the job log names how many there were.
A check that lists anything else is not clean: the datastore stays offline, the job and the
status say how many it found (`fsck_errors_left`), and a repair, or Mount with release,
brings it back. A repair is clean with exit 0 or 1 and says how many problems it repaired,
without those two kinds: it answers yes to them as well, and the unit counts every yes as
fixed (`FIXED`), so PegaProx takes them off, also for results of node bundle 12.
Node scripts before bundle 6 do not count; their results go by the exit code as before.
fsck.ocfs2 also prints errors of its own that are no problem it asks about, and goes on
after them: com_err's `<who>: <error> <what>` (a pass, a source file, a function such as
`o2fsck_icount_delta`, or `fsck.ocfs2` itself), `Didn't find a '..' entry to fix.` and
`*** There were problems replaying journals`. In the lab a repair logged
`o2fsck_icount_delta: Internal logic failure ...` for the `..` of an orphaned directory
whose parent a delete had freed, set a link count to 65535, said "All passes succeeded"
and exited 0. The fsck status reads the whole log for such lines, and the status loop
counts them next to the result: a run with any is not clean, whatever it exited with. The
job log names the first five; the datastore stays offline under its hold, and the job and
the status (`fsck_errors_left`) say to run a check (Check filesystem without repair), which
changes nothing and brings it back once it finds nothing and logs no such error. A check
that logs one wants a repair, or Mount with release. The job does not run that check
itself: a repair that outlasts the job ends the same way, as the status loop mounts no such
run, and a second run in one job would take a hold of its own and another wait. In the
lab the check right after that repair found nothing in under a second.
Every guest with disks there must be stopped first; its storage is disabled meanwhile. The
job waits up to 10 minutes; a longer check goes on after it, and the status loop mounts
the datastore when it ends clean. The log is `/var/log/pegaprox/ocfs2-fsck-<storeid>.log`
on that node. A run cut short by a shutdown never counts as clean. A check runs on a
datastore whose LUN carries a heartbeat region as well: fsck.ocfs2 `-n` only reads, and six
checks on a live region in the lab changed nothing, logged nothing in the kernel and left
the heartbeat alone. A repair, and a slot change, of such a datastore is refused until its
region moves (`offline_needs_region_move`): set its heartbeat preference to **Never** and
run Rebalance regions first. The plan of a check there says so (`fsck_check_on_region`): a
check that finds problems leaves the datastore offline until Mount with release, or until
its region moves and a repair runs. Where nothing takes its
place the domain goes below its region target, at 3 regions with a mount o2cb pins all of
them, and the numbers of the regions keep a gap that the next reboot of a node turns into
`heartbeat_region_numbers_differ`: the plan says so (`regions_below_target`,
`region_numbers_gap`). Afterwards set the preference back to Auto and run Rebalance
regions, or add a heartbeat LUN (a former one of the domain comes back without mkfs), then
reboot the nodes that differ one at a time ([Region numbers differ between the
nodes](#region-numbers-differ-between-the-nodes)).

The mount after the check, the one the status loop starts and Mount alike, goes only into
a sound domain, as every other change does: while a node does not run o2cb, a datastore of
the domain hangs, a lock waits past 30 s or the lock manager keeps a node that is not there
(`dlm_node_not_evicted`), it waits and says why. It goes by the last look of the status
loop as well, which reads every node, also the ones Proxmox VE shows unknown while their
datastores hang: a plan leaves those out and cannot judge them itself. When the fsck node
does not answer while the job waits, the job logs in to it again every 30 s; a node that
rebooted shows the run cut short ("ended without writing its result"), the job ends at once
and the status and Mount say to run the same check or repair again. A node that reboots
while the job waits for fsck gets a new login before the hold is lifted; where a node gives
none yet, the hold stays on every node and the status loop mounts the datastore once every
node answers. Nodes left
holding it differently (a bring-back that stopped half way) show `datastore_offline` with
the way out: Mount lifts what is left where fsck ended clean for that hold, Mount with
release where the holds differ (`offline_state_differs`).

**Do not:** run `fsck.ocfs2 -F`, or stop the fsck unit (it refuses a manual stop).
**Check:** `datastore_offline` gone, the datastore mounted everywhere. In the lab a check
found no problems and the datastore was back after 24 s offline; a reboot of the fsck node
and a restart of PegaProx during a check both left the datastore held and brought it back
after a clean run.

Kernels from 6.19 on refuse the link count of 0 of a file that was deleted while still
open: the orphan scan logs `Invalid dinode #N: Corrupt state (nlink = 0 ...)` and
`status = -117` for it on every node, in the lab on 7.0 kernels about every 20 minutes.
Nothing is damaged and the datastore stays writable; the file keeps its space until a
repair frees it. A kernel fix for orphaned inodes is pending upstream. A delete that
meets such an inode logs the same line, then `status = -117` of `ocfs2_assign_bh`,
`ocfs2_inode_lock_full_nested` and `ocfs2_delete_inode`, all of its task. The status shows
these lines as `kmsg_orphan_inode`, a note that names the inode, not as `kmsg_ocfs2_error`;
the kernel check and a grow count them apart as well, and hold for neither. A
`status = -117` of another task, or one that follows no such line, is an OCFS2 error.
A repair frees every such inode of its datastore (Pass 4a), but the kernel keeps the lines
until the node reboots, and they name no datastore. So the note counts only the refusals
logged after the end of the newest repair of any datastore of the domain that ran to its end
(exit 0 or 1, also one that printed an error of its own), and says since when it counts. An
inode still left, on that datastore or on another one, is logged again at the next orphan
scan and shows again. A check frees nothing (with `-n` fsck.ocfs2 skips the orphan
directories and asks nothing about them) and ends no count. The end of the repair comes
from what the fsck node keeps: the result of its last run and the logs of its last two runs
(`ocfs2-fsck-<storeid>.log` and `.log.1`, the end being when a log was written last). So it
holds over a check afterwards and a restart of PegaProx. After two more runs of the same
datastore on that node, the status keeps it only until PegaProx restarts; then the older
refusals count again until the next repair or a reboot of the nodes. In the lab a repair
freed six orphans of 1257 MiB in 5 s, and no node logged a refusal after it.

### Grow a datastore

**Shows as:** `lun_grown` (info), `lun_size_differs`, `min_size_drift`,
`lun_smaller_than_filesystem` (critical: a node sees the LUN smaller than its filesystem
and will not mount it again).

1. Grow the LUN on the array.
2. **Rescan LUN** (`POST .../datastores/<storeid>/rescan`): every path reads its size
   again, then each map is resized, one node after the other.
3. **Grow** (`POST .../datastores/<storeid>/grow`, the password): every node, path, mount
   and the heartbeat are measured again right before; then `tunefs.ocfs2 -S` on one node,
   online, and df and the superblock checked on every node, again until both show the new
   size or a minute is over; the job names the size they show. A filesystem never shrinks:
   this is the point of no return.

Both need `ocfs2_online_grow` on top of `ocfs2_enabled`. A region LUN on a node that may
not lose a region is not grown. **Do not:** run `tunefs.ocfs2` by hand.

In the lab (three nodes, writers on every datastore) the LUN went from 100 to 150 GiB on
the array, and the nodes saw it only after the rescan. The rescan job resized the map node
by node, each under a second after the one before; the heartbeat on that LUN, a region,
paused less than 50 ms. The grow job took 11 s, `tunefs.ocfs2` about 1 s of it; the worst
write waited 60 ms, and every node showed 150 GiB at the end. With one path of one node
dropped, the plan refused (`grow_paths`), and a grow sent with the digest of a plan from
before the drop failed at its plan step, with nothing changed.

Under fio on every node, which saturated the lab array, the rescan resized the maps of a LUN
grown from 150 to 200 GiB one node after the other within 3 s, `tunefs.ocfs2` took 9 s, and
every node showed 200 GiB within the job; no write in either window waited longer than under
the load alone, and the filesystem check after it found no problems. Unloaded, a grow by
1 TiB took under a second. A `tunefs.ocfs2` killed 2 s into a grow from 1224 to 1424 GiB left
1260 GiB, consistent and the same on every node; the next Grow finished it, and the check
after it found no problems. A grow cut off like that is reported with the size df gives on
every node, which is kept as the size of the datastore in PegaProx and in `MIN_SIZE`, so the
next Grow goes on from there (the device read right after the kill can still lag the kernel
by a group). So can the read right after a grow that went through: in the lab it gave 1323 GiB
where every node had 1424 GiB, so the job names no size of its own for `tunefs.ocfs2` and
says what df and the superblock showed on every node. The lock domain the killed
`tunefs.ocfs2` left in dlmfs is taken away ([A lock domain left in
dlmfs](#a-lock-domain-left-in-dlmfs)).

### A lock domain left in dlmfs

**Shows as:** `dlmfs_domain_left` (warning) on that node; a filesystem check or a slot change
stops at its free check with "this node is still in the DLM domain of <storeid>: dlmfs still
holds its lock domain /dlm/<UUID> ...", and the fsck unit itself (node bundle 12) refuses
with the same words and the way out.

An OCFS2 tool that takes cluster locks (`tunefs.ocfs2`, `fsck.ocfs2`, `mkfs.ocfs2`) keeps a
lock domain in dlmfs while it runs: `/dlm/<UUID>` of the volume, one file per lock. It takes
it away at its end. One that did not end leaves it, and the node stays in the DLM domain of
that volume after its unmount. In the lab a `tunefs.ocfs2` killed during a grow left the
online resize lock, the superblock lock and the lock of its own context there; the next
filesystem check failed at its free check, and the next grow that ran to its end took it
away. The Grow job now takes it away itself after a `tunefs.ocfs2` that ended with an error
and says so; while another OCFS2 tool runs on the node it leaves it and says that too.

**Do:** on that node, with no OCFS2 tool running there (`pgrep -a 'tunefs.ocfs2|fsck.ocfs2|mkfs.ocfs2'`
shows nothing), `rm -r /dlm/<UUID>`: what ocfs2-tools do at their end and o2cb does when it
goes offline. The kernel refuses to take away a lock a process still holds. Or reboot the
node. **Check:** `dlmfs_domain_left` is gone, and `/sys/kernel/debug/o2dlm/<UUID>` is gone
on that node while the datastore is unmounted there.

### Add or remove a node

**Shows as:** `node_left_cluster`, `domain_below_three`, `dead_node_back`,
`slots_too_few`, `kmsg_no_free_slots`.

- **Add** (`POST .../domain/nodes`, the Admin role, the password): a node of the cluster
  outside the domain. Its iSCSI and multipath for the domain's LUNs, its node files, then
  every member learns the new node set, one at a time, then o2cb starts on the new node
  and every datastore mounts there; its storages come last. Refused beyond 8 nodes, when
  a datastore has no free slot, and when every o2cb number still free once belonged to a
  removed node (`o2cb_numbers_retired`): those are not handed out again
  ([The domain](#the-domain)). A member takes the new node set with
  `o2cb register-cluster`, which starts and stops no region. Before the first member
  changes, the new node has to reach TCP 7777 of every member; when it cannot, the add
  stops there and takes back what it did on the new node.
- **Remove** (`DELETE .../domain/nodes/<node>`, the Admin role, the password): a node that
  is up. Its storages leave it, its datastores are unmounted (a busy one stops the job),
  o2cb stops there, and only then the members drop it; last its SAN and gate units stop
  and its files go. A domain keeps at least 3 nodes this way. Remove a node from the
  domain before it leaves the Proxmox VE cluster: PegaProx refuses to remove a domain
  member from the cluster (`OCFS2_DOMAIN_MEMBER`); `pvecm delnode` on a node does not know
  that.
- **Remove as dead** (`POST .../domain/nodes/<node>/dead`, the node name typed): a node
  that is gone for good, out of the Corosync membership, silent on every region and with
  its journals recovered. Only the members change. This can leave fewer than 3 nodes
  (`domain_below_three`): add one. Right after a crash its plan refuses:
  `node_online_in_pve` while Proxmox VE still lists the node online,
  `node_still_heartbeating` or `node_not_evicted` while a member still counts its
  heartbeat (the members evict it after the dead time), `slot_not_recovered` until its
  journals are replayed. Plan again once the dead time has passed.
- **A node removed as dead that comes back** with its old files starts o2cb with them.
  The members do not let it in: its o2cb number is retired, so they refuse its o2net
  connections as an unknown node, and its mounts fail after 60 s ("Cluster check failed").
  It does not fence itself and goes on heartbeating in its old slot. The status calls it
  `dead_node_back`. **Remove** on that node takes away only what PegaProx left there
  (`cleanup_only`): it stops o2cb where it still runs the domain, then the SAN and gate
  units (where o2cb runs without the domain, that stop is left to you), removes the files
  and the state of the node scripts (originals back), unmasks `ocfs2.service`, and sets the
  panic settings, the apt hold and the unit states back. The members do not change. It is
  refused while an OCFS2 is mounted there (`ocfs2_mounted`). To have the node in the
  domain again, **Add** it afterwards: it gets a new o2cb number, never its old one (its
  Corosync node id is the retired number, so the smallest free number that never left).

A cut-off job leaves the change pending; the same change run again finishes it, skipping
the members that switched already, and Remove takes an unfinished add back. After a
restart of PegaProx the plans refuse until the claim of the cut-off job ran out
([A change of the domain did not finish](#a-change-of-the-domain-did-not-finish)).

**What the lab measured** on a domain of three nodes with a dead time of 60 s and writers on
every node:

- Remove as dead: the members evicted the crashed node 64.5 to 64.8 s after the crash and
  recovered it in 5 s (the journal replay took 6 to 7 ms per datastore). The plans refused
  until then; the first one that went through answered 2:01 after the crash, and the job
  was done 2:35 after it (34 s).
- During the dead time the writers on the other nodes that needed a lock of the dead node
  waited for the eviction: creates in a shared directory up to 71 s, appending writes up
  to 43 s, overwrites of written blocks one pause of 6 to 7 s at the eviction. None
  failed. That is the kernel, the same as by hand ([A node crashed](#a-node-crashed)).
- The dead node back with its old files behaved as described above; its cleanup took 42 s.
- An add with TCP 7777 of the members dropped on the new node: the reach failed after
  46 s, the job took its changes on the new node back and no member changed.
- An add: no writer on a member paused while the member took the new node set (worst
  write 28 ms, every region kept running), and when the new node mounted, its DLM join
  took 12 to 13 ms with no pause on the others (worst write 16 ms).
- PegaProx killed right after the first member had switched: after the restart the same
  add finished the change in 76 s and skipped the member that had switched already.

Not run in the lab: Remove of a node that is up (at three nodes only its refusal,
`domain_would_shrink_below_three`). **Check:** the node list of the domain, no
`domain_change_pending` or `dead_node_back`, every datastore mounted on every node.

### Maintenance, reboots and rolling updates

**Shows as:** `maint_node_out` (info), `maint_marker_stale`, `kernel_known_bad`,
`kernel_untested`, `boot_kernel_not_ready`, `mixed_kernel_series`,
`newest_kernel_module_missing`.

**Maintenance.** Entering maintenance on a domain node goes through a gate first: no
second node of the same domain out or on its way in at the same time, 2 other members
healthy (a domain below three nodes only with the node name typed), every other member
readable, no OCFS2 job on the domain, no fsck on this node. From the gate until the node
is in maintenance the domain is held for it, for a maintenance started by hand, by a
rolling update or by a kernel check alike, so two requests for two nodes of one domain
cannot both pass (`ocfs2_second_node`). After the evacuation the node **leaves** its
domain: a marker in `/run/pegaprox/ocfs2-maint`, then every datastore unmounted through
its unit. o2cb keeps running, so the heartbeat does not change. The leave needs Proxmox VE
HA to hold the node in maintenance where HA manages anything; its manager shows that a
round or more after the request (18 to 31 s in the lab), so a node with no guest to move waits
for it, up to 2 minutes, before its leave is planned (`ha_not_in_maintenance` after that).
While the node is out, the status shows `maint_node_out` and not its unmounted datastores
as missing, and guest recovery does not take it as target. A leave that was refused,
failed or found a mount still busy leaves the node in maintenance with its datastores
mounted and puts an error on the maintenance task; the node row of the Datacenter view
shows its maintenance chip as a warning with that error. While the marker is there
the node scripts mount nothing. Leaving maintenance **rejoins** first (`DELETE` of the
maintenance answers 202 while the rejoin job runs): marker off, SAN unit run (again where
o2cb is stopped) and o2cb started,
cluster.conf and o2cb held against the domain, every datastore mounted and probed, then
HA maintenance lifted. A node whose o2cb was taken offline by hand (`o2cb.init offline`, as
the runbook of a node back inside the dead time does) keeps `o2cb.service` active, so the
rejoin stops the unit first and starts it again. A rejoin that fails before the first mount
puts the marker back, and the node stays out of the domain. The exit only takes the claim of the domain and answers; the job
reads the node for its plan (about 5 s in the lab, the whole rejoin 11 to 13 s, and HA
maintenance lifted 12 to 17 s after the mounts), and a plan that refuses ends the job
failed with the reason while the node stays in maintenance. Only a claim another job holds still answers 409 `OCFS2_REJOIN_FAILED`.

**Reboots** through PegaProx pass the same gate plus a look at what the node boots next,
its region LUNs (each with 2 active paths) and any unfinished change; a held reboot
answers 409 `OCFS2_REBOOT_HELD` with the reason. **The kernel list:** the next kernel must
be one OCFS2 ran on. PegaProx ships no tested kernel in this version, so a kernel is
checked on the cluster ([Kernel checks](#kernel-checks)), or an administrator marks it as
tested (**Tested kernels** in the panel, `POST /api/ocfs2/kernels`: an exact release such
as `7.0.14-26-pve`, or a series such as `7.0`). An exact release lets in that release
only; a series lets in each of its releases. A kernel checked on this cluster counts as
tested here, and one that failed its check as bad; a check rates its exact release only.
A release of a series on the list, as a series or through a release PegaProx ships, that is
not listed itself passes as a canary: the first domain node on a new
kernel goes, every further node waits until each node already running it is healthy and
passes an O_DIRECT probe. A kernel without its OCFS2 modules or its initrd is held
(`ocfs2_kernel_not_ready`). Pin another kernel with `proxmox-boot-tool kernel pin` when
the next one is not wanted. The kernel check's own reboot does not go through this gate:
its plan checks the node instead.

**Rolling updates** take the domain nodes one at a time through the same gates and pause
with reason `ocfs2` when a gate holds. `ocfs2_busy` (a busy mount) and
`ocfs2_domain_small` (with the node name typed) can be accepted on resume; the others
have to be solved. **Also update the held OCFS2 packages** is off by default; the run
refreshes the node's package lists right before that step.

**Do not:** reboot a domain node outside PegaProx while another one is out. **Check:**
every node back in, `mixed_kernel_series` gone. In the lab: maintenance of a node with an
HA guest, with the guest idle and writing (live moves of 41 to 68 ms downtime) and with a
mount held busy (the leave named the process and mounted again within 4 s); a second node
refused; the node out for 12 minutes with the retry starting nothing; the reboot through
PegaProx held for an untested kernel (`OCFS2_REBOOT_HELD`). No writer on the other nodes
paused (worst write 313 ms, a create in the shared directory). A planned reboot with the
shipped units: the HA guest was stopped and frozen, the node left the domain cleanly with
no recovery on the others, and the guest was back after 2:23. Rolling updates with a
domain, the package step and the canary have not run in the lab yet.

### A node does not come back from its kernel check

**Shows as:** `kq_not_back` (critical) while the node cannot be read, the job failed with
"did not come back within 20 minutes". Once the node answers again, `kq_interrupted` takes
over.

**Happens by itself:** nothing. The node left the domain cleanly before the reboot, so the
other nodes run on without waiting for it. PegaProx touches nothing else and writes no
entry: the kernel stays untested.

**Do:** on the console of the node (the remote console of its BMC, or a screen and
keyboard), pick the previous kernel in the boot menu, under "Advanced options" with GRUB.
Once that kernel reached userspace, `proxmox-boot-cleanup.service` drops the one-time pin;
if `/etc/kernel/next-boot-pin` is still there, remove it with
`proxmox-boot-tool kernel unpin --next-boot`. Leave the permanent pin the check set on the
old kernel (`/etc/kernel/proxmox-boot-pin`): without it the node boots the kernel that did
not start. Rejoin the node from the OCFS2 panel if it is out of the domain, and take it out
of maintenance. Remove the kernel that did not start with apt, or wait for a newer one, and
only then lift the pin with `proxmox-boot-tool kernel unpin`.

**This has not run in the lab:** it needs a kernel that never reaches userspace.

**Check:** the node back in the domain and out of maintenance, every datastore mounted,
`kq_not_back` gone. `kq_interrupted` stays as long as the pin the check set is there.

### Guest disks with the wrong aio

**Shows as:** `disk_io_uring`, `kmsg_direct_io_failed` with EIO (`bytes = -5`; critical
while a disk on the datastores still runs io_uring; once none does, a warning until the node
reboots, and an EIO line younger than 24 hours is then named as a path or LUN loss of that
node). The same item with ENOSPC (`bytes = -28`) is a full
datastore, not io_uring ([A datastore runs full](#a-datastore-runs-full)).

**Do:** let the aio auto-fix switch the stopped guests, or use the one-click fix; then
stop and start each running guest that is listed (a reboot inside it applies nothing,
neither does a live migration). **Check:** `disk_io_uring` gone; `kmsg_direct_io_failed`
turns into a warning.

### Disk images that still grow

**Shows as:** `preallocation_exposes_writes` (critical, the storage makes thin disks),
`images_growing` (critical while a running guest writes to one with cache none or
directsync, else a warning), `snapshots_expose_writes` (VMs with internal snapshots, the
same severities).

**Happens by itself:** nothing. On the current kernels a write that grows such an image can
be lost without any error, and the image can show old data of deleted files
([Space allocation](#space-allocation)).

**Do:** first the storage: **Set to qcow2 metadata** in the datastore row, or
`preallocation metadata` in the datastore options; new disks then have their full length.
Then the images the status lists: move them to a datastore with `metadata` while their guests
run (**Move disk**), or stop the guest and convert or extend the image as
[Space allocation](#space-allocation) says. Start with the disks of running guests. For
`snapshots_expose_writes`: delete the snapshots that are not needed (a backup tool that
leaves its snapshot behind counts too). On a datastore with volume chains each snapshot gets
an overlay of its own with the preallocation of the storage instead; that was read in the
Proxmox VE source, not run in the lab yet.
**Do not:** extend the file of an image whose guest runs, or set cache=unsafe to get away
from O_DIRECT. **Check:** the items gone in the next look; an image with internal snapshots
grows again until they are deleted.

### A storage setting was changed in Proxmox VE

**Shows as:** `storage_not_mountpoint` (critical), `storage_not_shared`,
`storage_mountpoint_wrong_path`, `storage_content_unsupported`,
`storage_nodes_outside_domain`, `storage_preallocation_changed`.

Without `is_mountpoint` Proxmox VE writes into the empty directory under an unmounted
datastore. **Do:** set back in Proxmox VE: `is_mountpoint yes`, `shared 1`,
`content images`, the nodes of the domain, and the preallocation the datastore options
say. **Check:** the items clear in the next look.

### A change of the domain did not finish

**Shows as:** `domain_change_pending`: info while the job named in it still holds the claim
of the domain, critical once that job ended without finishing.

A node or region change notes itself in the database before it touches the first node and
clears the note at its end. While the note is there, every other change of the domain is
refused, because the nodes may stand between two states. **Do:** run the same change again
(the panel offers **Finish**); for an add, **Take back** removes the node again. Repair
regions takes over a region change whose job ended. **Check:** the item is gone.

**After a restart of PegaProx** the job that made the change does not run any more. Its row
names the host and the process that ran it, and each command it sent to a node keeps its
deadline in the row. The first sweep after the start, right when the status loop starts,
ends the job `interrupted` at once where that process is gone and its last command is past
its deadline; where a command may still run on a node (a command runs on there without
PegaProx), the job keeps the claim until that deadline and the status loop sweeps again
right after it. The look the sweep asks for comes within seconds, and the mount after a
clean check follows that look at once.

**After a failover** the job of the other instance keeps the claim of the domain until its
lease runs out: up to 5 minutes after its last renewal, and longer while a command it sent
to a node may still run there (the lease is pushed past each command's deadline). A standby
that took over cannot tell whether the process of the job is gone. Until then the item stays info and says when the claim runs out, the
panel offers no **Finish**, and the plan of a node change refuses with
`domain_job_running`, naming the job and the same time. After that the next sweep ends the
job `interrupted`: the status loop every 5 minutes, the start of another job or a read of
the job list. A sweep has the domain looked at within seconds, the item turns critical and
the change can be finished. In the lab, before a restart ended the jobs of the process that
was gone, the claim ran out 8:29 after PegaProx was killed (4:47 after a restart in a later
run); the next look came 1:45 later, and the finished add took 76 s.

### PegaProx lost its database

**Shows as:** the domain as discovered (`domain_unmanaged`).

The nodes keep running and booting without PegaProx. **Do:** restore the config backup:
the OCFS2 tables travel with it. Rows can be older than the nodes; the restore says so,
and **Take the regions the nodes run into the database** (Repair regions, `adopt`) takes
the node set, the numbers and the regions every reachable member agrees on; nothing
changes on the nodes. A datastore without a row can be imported ([Import](#import)).
Without a backup, the domain stays watched as discovered: this
version does not take over a whole domain it did not create.

### Remove everything

1. Move every disk off the datastores.
2. Remove each datastore ([Remove](#remove)).
3. **Remove domain** (`DELETE .../domain`, the Admin role, the password): refused while it
   has a datastore or anything OCFS2 is mounted. It stops the timers and the watch, stops
   o2cb and then the SAN and gate units, removes what PegaProx wrote (originals come back)
   and what its node scripts kept, lifts the HA maintenance their gate set, releases the
   apt hold, deletes the firewall rule and the IPSet, and sets o2cb and `ocfs2.service`
   back to what they were. Packages stay installed. The LUNs keep their filesystems and
   are named.
4. Clear the LUNs before a new domain uses them: on the array (a new volume, or its own
   way to zero or unmap one), or on one node with `blkdiscard -f /dev/mapper/<wwid>` once
   no node uses it. Where the array does not read discarded blocks back as zeros, the
   deep check still finds data afterwards; `blkdiscard -z` writes zeros instead, which
   takes as long as writing the whole LUN. `wipefs -a` is not enough: it erases only the
   6-byte OCFS2 magic, the superblock area, the system files and the heartbeat blocks stay,
   and the deep check refuses the LUN (`deep_head_not_zero`, `deep_samples_not_zero`,
   `deep_tail_not_zero`).
5. Turn `ocfs2_enabled` off.

### Collect data for support

**Support bundle** (`POST .../support-bundles` with `{"domain": "<name>"}`,
`cluster.admin`) collects from every domain node that Proxmox VE has online or lists as
unknown (its stats stopped coming, as when its pvestatd hangs on a datastore): the o2cb,
heartbeat, lock, multipath, iSCSI and unit state, the configuration files, the kernel and
unit logs of this boot and the kernel log of the boot before (a fence shows there), next to
what PegaProx keeps of the domain, its last status look, its jobs and the OCFS2 lines of
the PegaProx log that name this cluster. A node that does not answer is listed and the
bundle is made all the same. It works with the switch off and for a discovered domain.

Secrets are taken out twice, on the node and again in PegaProx; the bundle never reads the
Proxmox VE private keys, the Corosync key, SSH keys or the iSCSI node records with their
CHAP secrets. What follows a key goes when the key, the run of letters, digits, `_`, `.`
and `-` right before its `=` or `:`, holds a keyword anywhere (pass, secret, chap, token,
auth.username): `password_in`, `PVEAPIToken`, `sharedsecret` and `secretKey` alike, and a
key such as `bypass` as well, on the safe side. A keyword in a word that is no key stays,
such as the `(passive)` of Corosync's link lines, which once took the link number with it.
Look through it before you send it anyway. A bundle is kept one hour on the instance that made
it, 3 per cluster, at most 6 per hour per cluster, and up to 40 MiB.
Fetch it with `GET .../support-bundles/<id>/download`. In the lab a bundle of three nodes
took 47 s, and a search through it found no password, key or token. The unit logs come from
two reads of the journal of this boot, each within its own time and both within the 40 s of
the section: the newest 3000 lines the units log themselves, with the failure records
systemd keeps of them (20 s), then the first 600 lines of the boot, with the start and stop
lines systemd logs of each unit (10 s). On a node up for a day those start and stop lines of
the retry timer and the gate took 3552 of 3900 lines when they were read with the rest, and
no HA, Corosync, multipath, iSCSI or o2cb line was left. The datastore and check units are
named from the datastores the node keeps a `.conf` of and the units systemd has loaded
(4 s): listing the unit names the journal holds went through every boot of it and took more
than 60 s on a node back from a crash, which left the section empty. MANIFEST.txt calls a
section partial, and names the read, where a read inside it hung, ran out of its time or was
cut off; what it read until then is in the section.

## Limits

- 3 to 8 nodes per domain and one domain per Proxmox VE cluster in this version; a domain
  may be planned for up to 32 nodes, which only sizes the slots.
- 1 to 32 regions per domain; a region target of 3, 4 or 5; up to 5 heartbeat LUNs besides
  the first datastore when the domain is created.
- 255 slots per datastore at most, fixed at format time and raised offline.
- A datastore is one whole LUN, up to 4 PiB (2^32 clusters of 1 MiB). It grows, it never
  shrinks.
- Images only: no containers, no ISO images, no backups on a datastore.
- The VM start guard covers VMs, not containers, and not a VM with a hookscript of its own.
  A start waits up to 10 s per image another node holds and is then refused; after a node
  crash that lasts until the others evicted it.
- No LVM or partition below; NVMe namespaces only through dm-multipath; o2net on IPv4.
- The dead time is 20 s to 120 s; the standard one is 60 s at least.
- A fill limit of 80 to 95 %, default 90. The Proxmox VE GUI and CLI pass by the fill lock,
  the aio rules and the discard setting.
- An overcommit warning of 100 to 1000 %, off by default; the provisioned space is read at
  most every 15 minutes.
- Live migration and HA within a domain only.
- With 3 regions or fewer and anything mounted, o2cb keeps every region (the kernel pins
  them).
- A node keeps counting a failed region after it was removed, until a new region takes its
  number or the node reboots ([Changing the regions](#changing-the-regions)).
- The node units rescan iSCSI sessions for a LUN that is missing, not Fibre Channel hosts.
- A kernel check needs a domain of 3 nodes or more, takes one node at a time and rates one
  exact kernel release for one cluster. It never tests a crash, the loss of every path or
  a fence.

## Compared with VMFS

VMFS is the cluster filesystem of ESXi. The VMFS column holds established behaviour of
ESXi; the OCFS2 column is what this version does. No benchmark against VMFS has been run:
the speed figures in this guide come from a nested lab and are ratios only.

| Topic | VMFS on ESXi | OCFS2 datastore with PegaProx |
|---|---|---|
| What it is | the cluster filesystem of ESXi on shared LUNs | the Linux kernel's cluster filesystem on whole shared LUNs, a Proxmox VE directory storage on top |
| One volume | can span several LUNs (extents) | one whole LUN, no extents |
| Locks | on disk, with SCSI COMPARE AND WRITE (ATS) where the array has it | the o2dlm lock manager over TCP 7777 on Corosync link 0; the disks carry the heartbeat |
| Heartbeat | on each volume | global regions on 1 to 32 LUNs of the domain, datastore LUNs among them |
| A host loses every path | the host stays up; All Paths Down and Permanent Device Loss handling, HA can restart its VMs elsewhere | the node fences itself (62 to 66 s in the lab with a dead time of 60 s) and HA restarts its guests, elsewhere or on the node once it is back |
| A host loses some LUNs | as above, per volume | no fence while the lost LUNs carry fewer than half of the regions; guests there hang or pause, and can be recovered on a healthy node |
| A host loses only the network | storage locks unaffected | the smaller side fences after the o2net idle timeout |
| A host crashes | its locks free once its heartbeat expires | writes that need a lock of the dead node wait until it is evicted (the dead time); overwrites see one short pause |
| Disk files | the disk files of ESXi | qcow2 |
| Thin, lazy zeroed, eager zeroed | thin, thick lazy zeroed, thick eager zeroed | `metadata` (the default, thin on the array), `falloc`, `full` (and `off`, with your acknowledgement) |
| Provisioned space | shown per datastore next to its capacity | shown per datastore next to its size, read at most every 15 minutes, with a warning from a chosen share |
| Space back to the array | automatic space reclamation | guest TRIM per datastore and a daily `fstrim` from one node |
| Fast full copy | copy offload to the array where it has it | reflink inside the datastore |
| Snapshots | delta disks | inside the qcow2 or as a volume chain, pauses measured |
| Grow, shrink | grow online, no shrink | grow online behind `ocfs2_online_grow`, no shrink |
| Hosts | as the ESXi limits say | 3 to 8 per domain, one domain per cluster |
| Guests per volume | no fixed number of its own | no fixed number; all of them share the stall after a node crash, so several smaller datastores keep it smaller |
| Out of space | a VM on a thin disk is paused with a question | PegaProx locks its own disk operations at the fill limit; at 100 % QEMU pauses the writing guests (in the lab with pause on error on: it went on after a resume once space was freed) |
| Starting a VM twice | prevented by file locks | refused by the VM start guard: a `flock` on each image of a running VM, which every node sees, taken before the start; after a host crash the start waits until the others evicted it (HA tries again). Containers and VMs with a hookscript of their own are not covered |
| Disk timeout in the guest | raised by the guest tools | read and set through the QEMU guest agent |
| Filesystem check | an offline check of the metadata | Check filesystem: offline on every node, `fsck.ocfs2` on one |
| Boot without the manager | yes | yes, units on the nodes |
| Supplier | the ESXi vendor | Debian packages; Proxmox VE does not ship it; PegaProx sets it up and watches it |

## Known Proxmox VE issues

### io-uring on OCFS2 over multipath

Proxmox bug [5430](https://bugzilla.proxmox.com/show_bug.cgi?id=5430): io_uring on OCFS2.
The read half was fixed in the kernel; the write half is open. In the lab, writes that grow
a qcow2 with `aio=io_uring` failed with EIO on OCFS2 in cluster mode over dm-multipath, on
all three kernels and both QEMU builds above. The kernel logs
`ocfs2_dio_end_io ... Direct IO failed, bytes = -5`, and the guest sees write errors.
`aio=native` and `aio=threads` work. ext4 and xfs on the same multipath device work with
io_uring, and so does OCFS2 without multipath. Proxmox VE picks io_uring for directory
storages unless a drive names its aio, so disks made in the Proxmox VE GUI get it
([The aio mode of guest disks](#the-aio-mode-of-guest-disks)).

### Snapshot pauses

Proxmox VE stops a running VM for the whole snapshot create, whatever the mode, and a
probe inside the guest cannot see that stop. Measured by ping from outside: inside the
qcow2 the create stopped the VM 2.0 s with 200 GiB allocated, and the delete stopped the
I/O of every disk 1.75 s; as a volume chain the create stopped it about 0.3 s and the
delete not at all. Proxmox VE's own documentation warns that internal snapshots of large
disks can take minutes.

### No image locking

QEMU on Proxmox VE does not lock a running VM's disk image across nodes: in the lab a second
writer opened the qcow2 of a running VM from the same node and from another node. Its own
locks are `fcntl` locks, which o2cb keeps on the node. Proxmox VE itself prevents double
starts only by its config ownership and HA fencing. On the datastores the VM start guard of
PegaProx adds a lock every node sees ([The VM start guard](#the-vm-start-guard)). `shared 1`
is no lock.

### Mixed Proxmox VE versions and HA

With one node on an older Proxmox VE, HA moved a guest with a node preference back to that
node in a loop: the migration was refused, the guest started where it was, and HA tried
again. The status warns about mixed versions (`mixed_pve_versions`). Finish an update on
every node.

From pve-manager 9.2.33 on a guest that ran on such a node keeps a guest identity, and
Proxmox VE moves it to a node below 9.2.33 neither live nor offline: in the lab a stopped VM
that had run on a 9.3.1 node was refused on its way back to a 9.2.25 node with "keeping the
guest identity requires 9.2.33 or newer - upgrade the node first", and HA cannot place it on
such a node either. The status names those nodes (`mixed_pve_versions`), the migrate dialog
names each node a guest cannot move to and keeps the move from being sent there
(`refused_targets` of `GET .../vms/<node>/<type>/<vmid>/migrate-check`), and the migration
preflight blocks it (`guest_identity`). Update the older nodes first.

### Extra iSCSI interfaces break Proxmox VE iSCSI storages

With iSCSI interface records on a node, Proxmox VE's iSCSI storage logged in over each of
them after a reboot. A LUN used by LVM without multipath then had two paths, LVM ignored
one as a duplicate, and the shared volume group vanished on that node. PegaProx never
creates interface records and refuses nodes that have them.

### What bypasses PegaProx

The Proxmox VE GUI and CLI create disks with io_uring, ignore the fill lock, the discard
setting and the error policy, and can create containers on a datastore. A datastore mounted
by hand before its fstab line and units exist is unmounted at the very start of a
shutdown, before the guests stop.

## Downgrading or removing PegaProx

The nodes keep mounting their datastores at boot without PegaProx. This version refuses
a plain storage delete of a managed datastore (`OCFS2_DATASTORE`), because removing the
storage entry alone leaves it mounted. An older PegaProx without OCFS2 neither watches the
domain nor refuses that delete: do not delete the storage there. One without write barriers
writes the fstab line of a datastore without `barrier=1` whenever it writes it (a Grow,
**Update node scripts**), and the next mount runs without them; back on this version, the
status names such a mount where the array caches writes, and **Write barriers on** puts it
right. The OCFS2 tables travel in the config backup.

## API

Every change is a plan first: `GET /api/clusters/{cluster_id}/ocfs2/plan?op=<op>&...`
answers what it would do and a digest. The write route takes that digest, the password
where it asks, and what the plan wants typed, and answers 202 with the job once it holds
the claim, before any node is read; only a claim another job holds is 409. The job reads
the plan again first: a plan that changed, has refusals or asks another typed text ends it
failed, and its `plan` step says why. The jobs are under `GET .../ocfs2/jobs` and
`GET .../ocfs2/jobs/<id>`. The ops:

<!-- ops -->
`domain-create`, `domain-delete`, `datastore-create`, `datastore-import`,
`datastore-delete`, `datastore-mount`, `scripts-update`, `heartbeat-add`,
`heartbeat-release`, `regions-apply`, `node-add`, `node-remove`, `node-dead`,
`datastore-rescan`, `datastore-grow`, `datastore-evacuate`, `maint-leave`, `maint-rejoin`,
`maint-packages`, `guests-recover`, `datastore-fsck`, `datastore-slots`, `dead-time`,
`kernel-qualify`, `kernel-guard` (started by PegaProx itself), `vm-guard`
<!-- /ops -->

The query and body of each route, and every answer it gives, are in the API reference
([openapi.md](openapi.md)).
