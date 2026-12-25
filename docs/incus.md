# Incus clusters (Tech Preview)

PegaProx manages an [Incus](https://linuxcontainers.org/incus/) cluster, or a standalone
Incus server, next to Proxmox VE clusters and XCP-ng pools. Support is a **Tech Preview**:
it comes in phases, and this page says what the current one covers. Everything else an
Incus cluster is asked for answers `400` with the code `NOT_ON_INCUS` instead of running a
route written for Proxmox VE.

## What you need

- Incus **6.0 LTS or newer**, 7.0 LTS being the main target. An older server is refused
  with `INCUS_VERSION_TOO_OLD`.
- From PegaProx to the Incus host you add, TCP **8443** (the Incus API, `core.https_address`;
  another port can be given). Any member of a cluster will do: Incus forwards what concerns
  another member itself. The other members' addresses become fallback hosts (below), so
  PegaProx should reach them too.
- Nothing from the browser to Incus: every call goes through PegaProx.
- For the image catalogue, the PegaProx host reaches the image remote over https itself
  (no proxy of the environment). The pull of an image is made by an Incus member, which has
  to reach the remote (or its `core.proxy_https`).

## Adding a cluster with a trust token

1. On any member, create a token for PegaProx:

   ```
   incus config trust add pegaprox
   ```

   For a certificate limited to some projects:

   ```
   incus config trust add pegaprox --restricted --projects tenant-a,tenant-b
   ```

2. In PegaProx, *Add Cluster*, the **Incus (Tech Preview)** tab: a name, the host (any
   member), the port (8443) and the token.

What PegaProx then does:

- It dials only the host you typed. Other addresses the token lists that answer with the
  same certificate become the cluster's fallback hosts, and the answer of the add says which
  did and why the others did not. Incus 7.0 names only the member the token was made on;
  the addresses of the other members are learnt once PegaProx is connected.
- It compares the server certificate with the fingerprint in the token. Another one is
  refused (`INCUS_FINGERPRINT_MISMATCH`) before the token is sent, so a token never goes to
  a server it was not made for.
- It makes its own key (EC P-384) and a self-signed client certificate, and sends the token
  with it (`POST /1.0/certificates`). Name, restriction and projects come from the token.
- It checks that Incus now trusts it (`auth: trusted`), reads the version and whether the
  server is clustered, and checks the cluster is not configured already (below).

A token that expired or was used already is refused with `INCUS_TOKEN_REFUSED`; a
certificate Incus did not take with `INCUS_UNTRUSTED`. The token itself is never stored,
logged or sent back.

### The manual way

Under *Advanced: show PegaProx certificate* the dialog shows the certificate PegaProx would
use. PegaProx probes the
host (`POST /api/clusters/incus/probe`, needs `cluster.add`) and shows the fingerprint of
the server certificate. Add PegaProx's certificate on a member:

```
incus config trust add-certificate pegaprox.crt
```

then confirm the fingerprint in the dialog (compare it with `incus info` on a member) and
add. The certificate of a probe is kept for 30 minutes.

## Restricted certificates and projects

PegaProx does its own access control (roles, guest ACLs, tenants), so an unrestricted
certificate is the usual choice. With a restricted one:

- PegaProx sees the projects of that certificate only and lists them one by one. A
  project that answers `403` is left out; one that fails otherwise keeps what was known of
  it.
- Networks are read in the first project of the certificate; the operations and the
  metrics of each project as with the instances.
- It creates no storage pool and no network (Incus refuses that, and PegaProx says so
  before it asks), and it pulls images into its own project. A guest is created only in
  one of its projects: a create in another one is refused before anything is asked
  (`403 INCUS_RESTRICTED`). Someone who is no admin creates in the project `default`, so
  through a certificate without `default` only an admin creates a guest.

Projects are a column of the guest list. A name that is used in two projects is shown as
two guests, each with its own ID.

## Guest IDs

Incus names its instances; PegaProx's routes, ACLs, schedules and history go by a numeric
ID. Each instance gets one, kept in PegaProx's database and tied to the instance's
`volatile.uuid`:

- a rename or a move to another project keeps the ID;
- a copy is another instance and gets a new ID;
- an instance deleted and made again under the same name is another instance too: it gets
  a new ID, and the ACLs and grants of the old ID do not apply to it. PegaProx checks the
  uuid again before every action on a guest;
- an ID is never handed out twice.

A new guest gets its ID once Incus made it, by its uuid. A create or clone that names a
`vmid` or `newid` is refused (`400 INCUS_NO_VMID`), and a tenant with a VM ID range creates
no Incus guest (`403 TENANT_VMID_RANGE`): the IDs of the map cannot keep to a range. The ID
of a deleted guest is retired, so no ACL, grant, scheduled action or favorite of it reaches
another guest.

## What this phase covers

- Add, re-configure, pause, resume and delete the cluster. A re-configure with a new token
  enrols PegaProx anew (a new key and certificate, the old one removed from the trust
  store once the new one is stored). Delete removes PegaProx's certificate from the trust
  store where Incus still answers; otherwise the log says so, and `incus config trust list`
  shows the one to remove. Incus 7.0 does not let a restricted certificate remove itself:
  the delete then names the certificate left and the `incus config trust remove` to run on a
  member.
- Members as nodes: online or offline, memory, swap, load, uptime, the storage pools of
  each member. Their addresses become fallback hosts of the cluster: a trust token names
  only the member it was made on, and with that member down PegaProx connects through
  another, which presents the same certificate. Incus reports no CPU figure of a host: a
  member's CPU is the share of its cores its guests use, and so is its network traffic. A
  standalone server is one node named after its host.
- VMs and containers of every project in one list, with CPU, memory, disk and network
  from Incus' metrics, sampled every 15 seconds. Charts of the last hour and day come from
  that sampling, longer ones from PegaProx's 5-minute history.
- A guest's configuration (what holds code or a secret, like cloud-init, `environment.*`
  and every `user.*` value, is masked when it is read, the key names stay) and what the
  guest reports: host name, OS and addresses. A VM reports them only while the
  `incus-agent` runs in it. The configuration, the disks, the CD-ROM and the NICs are
  changed through the guest's dialogs ([Changing a guest](#changing-a-guest)).
- Power actions: **start**, **stop** (a hard stop, as in Proxmox VE), **shutdown** (a
  clean stop; Incus waits up to 10 minutes for the guest), **reboot**, **reset** (a forced
  restart), **suspend** and **resume** (a paused VM, a frozen container). A guest that is
  not in a state for the action is refused at once (`409`).
- Creating guests from a local image or, for a VM, from an ISO; cloning, renaming and
  deleting them; snapshots; the images of the cluster and the catalogue of the image
  remotes; storage pools, volumes and ISO uploads; networks; the text console and a root
  shell; the connection check. Each has a section below.
- Tasks: each action is an Incus operation, shown in the task list and followed to its
  end; operations started with the Incus CLI show up as well, for as long as Incus lists
  them. Incus keeps no task log, so the log of a task says what Incus says of it: the
  action, the member, the guest, its progress and how it ended. A task can be cancelled
  where Incus allows it. A start that fails is in the audit log as `vm.start_failed`,
  another action that fails as `vm.<action>_failed`.
- The live view, alerts on CPU and memory of the cluster, its members and guests, the
  reports, the search, the Prometheus exporter and the 5-minute history take the cluster
  like any other. A load Incus' metrics did not give (a guest that just started, a member
  whose guests' metrics fail or whose guests sit in a project that went unread) is no value
  for an alert rule of the guest, the member or the cluster, not a 0, and a gap in the
  charts. The memory of a member comes from its own state and is read on.
- What could not be read is said, not shown as empty: a cluster whose instance list or
  members were not read yet, or a project of a restricted certificate whose list keeps
  failing (its guests stay listed, with status unknown). The same holds for every list
  below: one that PegaProx could not read shows `-` and the reason, never "none".

Not in this release: migration, maintenance mode, backups (scheduled ones included), the
balancer and HA of guests, SPICE, moving a disk to another pool, profile management, a
project or profile choice for anyone but an admin, snapshots and backups of custom
volumes, and publishing, deleting or aliasing images. Where one of them has a route, it
answers `NOT_ON_INCUS`.

### Who a write is made for

Every route that changes an Incus guest, a pool or a network first runs its usual checks:
signed in (`401`), access to the cluster, and the permission on the guest (`403`). Only then
does it hand the write to the Incus manager, together with the caller: the identity the
route checked, an API token at its own role. The manager refuses a write without a caller
with `403 INCUS_NO_CALLER` before it reads or sends anything. A write the manager refuses
keeps its status and code in the answer: `403` for a key or device the caller may not set,
`404` for a guest that is gone, `409` when the guest changed meanwhile. A route of the
Proxmox VE dialogs that the Incus manager does not offer answers `400 NOT_ON_INCUS`, like a
route that is not listed at all.

Three kinds of caller are told apart: an **admin**, a **user** (holds the permission on the
guest and is not confined in the cluster) and a **confined** user (limited to some of the
guests of the cluster). Portal accounts never reach these routes.

## Creating a guest

*Create new VM* and *Create new Container* (the Resources tab, the menus of the cluster and
of a member, and *New VM* / *New Container* in Cloud) open the wizard of an Incus cluster in
Modern, Corporate Redesigned and Cloud. It has four steps:

1. **Image.** Container or VM, then where the image comes from:
   - *On the cluster*: the local images of that type. An image that only offline members
     hold is shown greyed, with the reason: no member could copy it to the new guest now.
   - *Catalogue*: the images of a configured image remote ([Images](#images)), with a
     search (`debian 13`, `alpine`). A list kept from an earlier read says how old it is and
     why the last refresh failed. The Incus server pulls the image before the guest is made.
   - *ISO* (a VM): an ISO volume of a pool ([ISO upload](#iso-upload)). The VM starts empty
     and boots it.
2. **Resources.** The name (letters, digits and dashes, not only digits; the alias is
   offered), the member (*Where Incus places it*, or one that is online), cores, memory in
   MiB, the size of the root disk in GiB, the pool and the network. A pool or network left at
   *As the default profile has it* is the one of the profile `default`. Someone who is not
   an admin sees only the managed networks they may join.
3. **Cloud-init.** User data and network configuration, both optional, and *Start after it
   is created* (with `vm.start`). Cloud-init runs them only on an image that has it (the
   `/cloud` variants); PegaProx warns when the image is no cloud image.
4. **Confirm**, then **Create**.

The run shows its tasks with the progress Incus reports: the pull of a catalogue image (or
the pull of the same image that already runs), then the create. The guest is made from the
image the pull left, by its fingerprint. Closing the wizard leaves the tasks running; they
stay in Tasks. A create the server refuses leads back to the step of the field it names, and
a pull that was refused or failed is not followed by a create. The guest list is read again
once the wizard made its guest.

A create always names its guest: Incus would pick a name of its own otherwise, and a retry
would then make a second guest. The task carries the new VM ID once the guest exists. While it runs, a second create of the same name is refused
(`409 INCUS_CREATE_RUNNING`, with the task). If Incus took the create but its answer got
lost, PegaProx does not send it again: it finds the guest by its name and follows its task.

PegaProx refuses before anything is sent:
- a member that is offline or evacuated, naming it;
- an image that only offline members hold, naming them (Incus copies an image from a
  member that holds it);
- a name the project has already (`409 INCUS_NAME_TAKEN`);
- two NICs of the guest on one managed network, profiles included.

The tenant quota counts the cores, the memory and the root disk of the create and holds
them until the task ends. An Incus create needs no root password: the image brings its own
login, and cloud-init can set one. A confined user creates no guest (`403`).

### The create body

For API clients, `POST /api/clusters/<id>/nodes/<node>/qemu` (a VM) and `.../lxc` (a
container) take:

- `name`: required.
- `image`: the alias (`debian/13`) or the fingerprint of a local image. A VM needs a VM
  image and a container a container image.
- `install: "iso"` and `iso: "pool/volume"`: an empty VM that boots the ISO first. On a
  pool each member has on its own, the VM goes to the member that holds the ISO.
- `cores`, `memory` (MiB), `disk_size` (GiB of the root disk), `storage` (the pool of the
  root disk), `network` (a managed network, or `none` for no NIC, which only an admin may
  ask for).
- `placement`: `auto` lets Incus pick the member. Without it the guest goes to the node of
  the request.
- `cloudinit_user_data`, `cloudinit_network_config`: cloud-init for the new guest.
- `start`, `secureboot` (a VM), `description`.
- `project` and `profiles`: an admin's. Everyone else creates in the project `default` with
  the profile `default`.

A field of the Proxmox VE create is taken only when it is empty; any other value is a `400`
that names the field. A `vmid` is refused (`400 INCUS_NO_VMID`, see [Guest IDs](#guest-ids)).

## Images

The template list of a member shows the images of the cluster: type, alias, OS, size, and
which members hold each image. An image that only offline members hold is marked and named
so.

### The image remotes

PegaProx shows what the image remotes offer, and an image of them is pulled into a cluster
from the create wizard. The pull itself is done by the Incus server; a guest is then created
from the local image.

The remotes are one list for the installation, in *Settings > Server > Incus image
remotes*: a name and an https URL of a simplestreams server each. Until an admin saves one,
the list holds `images` at `https://images.linuxcontainers.org`. Only an admin whom no
tenant or cluster list limits changes it (a custom role with `admin.settings` reads it but
gets `INCUS_REMOTES_ADMIN_ONLY`). A remote on a private or loopback address, a mirror on the
LAN, needs *On a private address* (`allow_private`); link-local and cloud metadata addresses
are refused even then. An empty list leaves the clusters their local images.

The list is written on its own, by `PUT /api/incus/image-remotes` only: a save of the other
server settings never writes it, and a config restore leaves it as it is.

### The catalogue

PegaProx reads the catalogue of a remote itself, the way the Incus client reads it
(`streams/v1/index.json`, then the products file it names), and keeps it for 6 hours:

- What is kept of an image: its aliases, OS, release, variant, architecture, the newest
  version and, per type (container or VM), its size. The list is filtered to the
  architectures the members run (an x86_64 member runs i686 containers too); `arch` asks
  for another one.
- When a refresh fails, the last list read stays and is shown as old, with its age and why.
  A remote that was never read answers `503` with the reason, never an empty list.
- In air-gap mode no remote on the internet is read; one marked `allow_private` still is.
- While one request reads a catalogue anew, every other request gets the rows kept at once,
  marked as old. Only a remote that was never read makes them wait for its first read.
- No proxy of the environment is used: the PegaProx host has to reach the remote itself.
  The pull does not need that, the Incus server pulls through its own `core.proxy_https`.

### The pull

- The Incus server gets `POST /1.0/images` with a source of type `image`, mode `pull`,
  protocol `simplestreams`, the URL of the configured remote and the alias, `auto_update`
  off. No caller names a server, a certificate or a secret.
- It runs as a task (type `download`) on the member that pulls it. Without a target that is
  the member PegaProx talks to; name a member that reaches the internet as `target` when
  that one does not (Incus does not forward this request, so PegaProx sends it to the
  member's own address). Incus then hands the image to the other members from its image
  store.
- In air-gap mode PegaProx pulls no image from a remote on the internet either:
  `409 INCUS_AIR_GAP`. A remote marked as a mirror on the LAN (`allow_private`) still pulls.
- One pull per alias and type at a time: another one answers `409 INCUS_PULL_RUNNING` with
  the task in flight. A pull whose request got no answer keeps its alias for 5 minutes,
  since Incus may have taken it.
- No local alias is made. The fingerprint of the local image is in
  `GET .../incus/catalog/pulls` once the pull succeeded, and the local images list it.
- The template download of the Proxmox VE dialogs (`POST .../templates/download`) pulls
  the same way: it takes an alias only, the storage of the dialog is not used, and a body
  that names `server`, `protocol`, `secret`, `certificate` or `source` is refused. Its list
  (`GET .../templates/available?type=lxc|qemu|all`) is the catalogue of the first remote;
  there are no ISOs in it.

| Route | Permission | What |
|---|---|---|
| `GET /api/clusters/<id>/incus/catalog?remote=&q=&type=&arch=` | `vm.create` | the catalogue of one remote |
| `GET /api/clusters/<id>/incus/catalog/remotes` | `vm.create` | the remotes and what is kept of each |
| `POST /api/clusters/<id>/incus/catalog/pull` | `vm.create`, unconfined | `{remote, alias, type, target?}` |
| `GET /api/clusters/<id>/incus/catalog/pulls` | `vm.create`, unconfined | the pulls of the last hour |
| `GET`/`PUT /api/incus/image-remotes` | `admin.settings` (`PUT`: an unconfined admin) | the list of remotes |

A cluster that is no Incus cluster gets `400 ONLY_ON_INCUS` from the cluster routes here.

## Changing a guest

An Incus guest has its own configuration dialog in Modern, Corporate Redesigned and Cloud
(Settings or Configure on the guest), with five tabs:

- *General*: the description, start on boot and its order and delay, the shutdown timeout,
  delete protection; for a VM Secure Boot; stateful stop and snapshots
  (`migration.stateful`). The name changes only while the guest is stopped, and a rename
  goes on its own.
- *Resources*: `limits.cpu` (a count, or CPUs to pin such as `0-3,6`), `limits.memory`
  (`2GiB`, `512MiB` or a share like `50%`); for a container also the CPU allowance, swap
  and the process limit.
- *Devices*: the root disk, the custom volumes, the CD-ROM of a VM and the NICs, each
  marked as the guest's own or a profile's.
- *Snapshots*: the snapshot list ([Snapshots](#snapshots)) and the automatic snapshot keys
  (`snapshots.schedule`, `snapshots.schedule.stopped`, `snapshots.expiry`,
  `snapshots.pattern`).
- *Config keys*: the guest's own keys and those its profiles give it, by their Incus names.
  A key is set or removed here; `volatile.*` keys are not shown and are set by nobody. A
  value keeps what is typed (a snapshot schedule such as `0 2 * * *`) and is trimmed when it
  is saved.

A field shows the value the guest has, its own or its profile's. Saving sends only what
changed; an emptied field removes the guest's own value, and the profile's applies again (a
value that only a profile gives is not removed by emptying the field). A refusal is shown
with its reason. For a running VM the dialog says what Incus takes live: CPUs and memory are
plugged in where Incus can (a CPU pinning needs the VM stopped), Secure Boot applies at the
next start, `migration.stateful` changes only while the VM is stopped.

PegaProx reads the guest, makes the change, checks it, and writes the whole guest back in one
step. If someone else changed the guest in the meantime, PegaProx reads it again and tries
once more; if it changed a second time, the answer is `409 INCUS_CHANGED` and the dialog
reads the guest again. A change that Incus is still applying after 30 seconds shows up as a
task.

**Config keys.** The config route takes Incus keys as they are (`limits.cpu`,
`boot.autostart`, `snapshots.schedule`, `user.*`) and the description. It also takes these
Proxmox VE keys: `cores` becomes `limits.cpu`, `memory` (MiB) `limits.memory`, `onboot`
`boot.autostart` and `protection` `security.protection.delete`. To remove a key, list it in
`delete` (`delete: "cores,user.note"`) or give it an empty value. A new name on its own
renames the guest. Only an admin changes the profile list.

**Profiles.** A device that comes from a profile is changed by a device of the same name on
the guest, as `incus config device override` does. Removing the guest's own device brings
the profile's back. Only an admin hides a profile's device (a device of type `none`).

**Disks.**
- Root disk: it grows (`+10G` by that much, or the new size such as `50G`) and never
  shrinks. Sizes are read as Proxmox VE reads them, so `G` means GiB. Incus does not grow
  the root disk of a running VM: it keeps the new size and applies it when the VM starts
  next, and the answer says so. A container grows at once.
- Custom volume: attach one by pool and volume name. Without a volume name, PegaProx makes a
  new volume of the given size (32 GiB by default) for the guest. A container mounts it at
  the path given, `/mnt/<device>` by default; a VM gets a block volume. If the attach fails,
  PegaProx deletes the new volume again.
- Resize and remove: a custom volume grows in its pool. A block volume (the disk of a VM)
  grows only while no running VM uses it; otherwise the answer is `409 INCUS_RUNNING`: stop
  the VM first. When a disk is removed with "delete
  data", its volume is deleted after the disk is detached. If Incus is still applying the
  detach (the answer carries a task), the volume stays, because it is in use until the
  detach is done: the answer says `volume_deleted: false` and the audit line "(data kept)".
  Delete the volume from the pool once the task has ended.

**CD-ROM.** An ISO volume (`pool/volume`) goes into the device `cdrom` of a VM. Ejecting it
removes the device.

**NICs.** A NIC joins a managed network. The fields are network (or bridge), name, MAC
address, MTU, IPv4/IPv6 address and the `limits.*` fields; the rate of Proxmox VE (MB/s)
becomes `limits.max`. An update changes only the fields it is given, and an empty value
removes a field. Incus does not start a guest with two NICs on the same managed network, so
PegaProx refuses the second one for everyone (`400 INCUS_NIC_SAME_NETWORK`).

**Tenant quota.** The quota counts the limits as Incus applies them:
- A VM without a limit gets 1 CPU and 1 GiB.
- A container without a limit runs on all of its member. If the member was not read, that
  counts as more than any quota.
- A removed limit falls back to the guest's profiles.
- A disk grows by what lies above its current size.
- An attached volume adds its size. A volume without a size counts as more than any quota,
  and an ISO counts nothing.

### What needs an admin

Removing a key or a device needs the same right as setting it. What a change leaves as it
was is not checked.

| Config key | admin | user | confined |
|---|---|---|---|
| `volatile.*`, `raw.*` | no | no | no |
| `boot.autostart*`, `boot.autorestart`, `boot.stop.priority`, `boot.host_shutdown_*`, `snapshots.*`, `migration.stateful`, `user.*`, `security.secureboot`, `security.csm`, `security.protection.delete` | yes | yes | yes |
| `limits.cpu*`, `limits.memory`, `limits.memory.swap`, `limits.processes` | yes | yes, within the quota | yes, within the quota |
| `cloud-init.user-data`, `cloud-init.network-config` | yes | when the guest is created | no |
| other `cloud-init.*` keys, any later cloud-init change, and `user.user-data`, `user.vendor-data`, `user.network-config`, `user.meta-data` | yes | no | no |
| everything else (`security.*`, `linux.*`, `limits.kernel.*`, `environment.*`, `cluster.evacuate`, `nvidia.*`, unknown keys) | yes | no | no |

| Device | user | confined |
|---|---|---|
| root disk: a bigger `size`, `limits.*`, `io.bus`, `boot.priority` | yes | yes |
| custom volume of the guest's project that no other instance uses | yes | only one made for this guest |
| ISO volume (read-only, may be shared) | yes | yes |
| NIC on a managed bridge | yes | yes |
| NIC on a managed OVN, macvlan or SR-IOV network | yes | no |
| TPM of a VM | yes | yes |
| host paths, ceph sources, `shift`, `raw.mount.options`, `propagation`, NICs with `nictype`, `parent`, `security.*` or `vlan`, physical networks, `proxy`, `unix-*`, `gpu`, `usb`, `pci`, `infiniband`, `none` | no | no |

An admin may add any device. A user or confined caller who names a volume that is missing
gets the same answer as for a volume that is not theirs (`403 INCUS_FOREIGN_VOLUME`). The
other refusals are `403 INCUS_KEY_REFUSED`, `INCUS_DEVICE_REFUSED` or `INCUS_ADMIN_ONLY`.

## Clone, rename, delete

- **Clone** copies a guest in its own project, without its snapshots, as a clone of
  Proxmox VE has none. The copy stays on the member of its source unless `target_node` names
  another one; `target_storage` is the pool of its root disk. Incus always makes a full
  copy; a btrfs or zfs pool shares the blocks itself. PegaProx gives the copy its own VM ID
  once it exists, no VM ID is asked (a `newid` is a `400`). Someone who is not an admin
  clones only a guest in the project `default` with the profile `default`, and a confined
  user clones none.
- **Rename** works while the guest is stopped. Its VM ID stays. A name may start with a
  digit, in the clone and the rename as in the wizard; a name of digits alone is refused, as
  Incus does.
- **Delete** works on a stopped guest that is not protected (`security.protection.delete`);
  a running one is a `409`. Its snapshots go with it, the custom volumes it had attached
  stay. Once Incus has deleted it, PegaProx retires its VM ID (never handed out again) and
  drops its VM ACL row, scheduled actions, favorites, balancing exclusion and search entry.

## Snapshots

The snapshot tab lists the snapshots of an Incus guest, newest first, with the time they
were taken, when they expire and whether they hold the memory. A new one gets the name
given, or one from the time. `POST .../snapshots` also takes `expires_at`, as Unix seconds or
RFC 3339 text: a time ahead, ten years at most, else `400 INCUS_BAD_REQUEST`.

- A snapshot with RAM (stateful) needs `migration.stateful=true` on the guest and the guest
  running; PegaProx says so before it asks Incus (`400 INCUS_STATEFUL_REFUSED`). Incus
  writes the RAM of a VM to its root disk, so `size.state` of the root disk has to be at
  least the memory of the VM (`limits.memory`, 1 GiB without it). Without `size.state` there
  is room for 500 MiB; an admin sets it on the root disk (`size.state=1GiB`).
- Without an expiry of its own, a snapshot expires as `snapshots.expiry.manual` (else
  `snapshots.expiry`) of the guest says. Incus keeps no description of a snapshot.
- A rollback puts the guest back to the snapshot, the RAM of a stateful one included; what
  changed since is lost. A rollback of a guest that changed meanwhile is a
  `409 INCUS_CHANGED`.
- A rollback puts the config, the devices and the profiles of the snapshot back. For an
  account that is no admin, each change that makes to the guest as it is now is checked as a
  write of it would be: a snapshot that still holds a volume another guest uses now, a key
  only an admin sets, or another profile list is refused with the code of that check
  (`INCUS_FOREIGN_VOLUME`, `INCUS_KEY_REFUSED`, `INCUS_ADMIN_ONLY`, `INCUS_DEVICE_REFUSED`).
  An admin rolls back to any snapshot.
- A project with `restricted.snapshots=block` refuses snapshots
  (`403 INCUS_SNAPSHOTS_BLOCKED`), and the snapshot check says so.

Scheduled snapshot tasks (Settings, scheduled tasks) run on Incus guests too.

## Console and shell

The console window of an Incus guest opens without a Proxmox VE ticket: PegaProx opens it on
the cluster with its own certificate and passes it through to the page. It has two modes:

- **Console**: the console of a container, or the serial console of a VM, so a VM shows
  what it writes to its serial port. A VM needs no agent for it. It needs `vm.console` on
  the guest, as on Proxmox VE.
- **Shell**: a root login shell inside the guest (`su -l`, `TERM=xterm-256color`), which
  Incus starts without asking for a password. It needs `vm.exec` on the guest on top of `vm.console`, and the
  window offers it only to whoever holds it. A VM runs the shell through its `incus-agent`;
  without the agent the page says "VM agent isn't currently running".

- **One console at a time.** Incus gives the console of a guest to one client only. If
  another client holds it (another browser, or `incus console`), the page says so with the
  code `INCUS_CONSOLE_BUSY`. An admin can take the console over, which ends the other
  client's console; the audit shows it as "(taken over)".
- **Closing.** When the page goes away, Incus kills the shell inside the guest. Programs the
  shell started in the background keep running.
- **Window size.** The terminal follows the page's window.
- **Guest state.** A stopped or paused guest has no console, and neither has a guest whose
  member does not answer.

There is no SPICE console for Incus in this release.

The terminal socket (`.../vms/<node>/<type>/<vmid>/termwebsocket`) takes a short-lived ws
token and these query parameters: `mode=console` (the default) or `mode=shell` (`exec` is
taken as well), `cols` and `rows` for the first window (2 to 1000), and `force=1` to take a
console over (admins only). In linked mode the console and the shell of an Incus guest of
another site do not open from this site in this release.

## Storage

The storage views list the storage pools of an Incus cluster. A pool that each member has on
its own disk (dir, btrfs, zfs, lvm) shows once per member, a pool all members share (ceph
and the like) once. A usage that no member reported shows as `-`, not as an empty pool, and
no create dialog offers such a pool.

| Layout | Pools | What is in a pool, ISO upload | Networks |
|---|---|---|---|
| Modern | Datacenter > Storage | Datastore tab | Datacenter > Networks |
| Corporate Redesigned | Datacenter > Storage | Datastore tab | Datacenter > Networks |
| Cloud | Storage Config | Datastores | Networks |

A member also has *Storage* and *Network* tabs: its storage pools (driver, state, usage) and
block devices (size, model, in use or free), and its networks (managed by Incus or not,
address).

**Volumes.** The content of a pool lists its volumes from all projects: the disks of the
guests, custom volumes, ISO volumes and the cached images. A volume is named `<pool>/<name>`
(with `@<project>` outside the project `default`), the volume of a guest or an image
`<pool>/<type>/<name>`. A guest's volumes are listed under its VM ID: its own disk, a custom
volume made for it, and a custom volume attached to it. A confined user sees the volumes of
their guests, and the ISOs and images every guest may use; a custom volume of nobody (no
owner tag, or a guest of another tenant) is not listed for them.

A pool with more volumes than one answer lists (20000) answers the first of them, sorted, with
the header `X-PegaProx-Cut: 20000`. The ISO list is not cut by that number.

Only custom volumes are deleted here. A guest's own disk goes with the guest, an image's
volume with the image. A volume that a guest or a profile still uses is not deleted (`409`).
Only an admin deletes an ISO volume, because several guests may use one. A confined user
deletes a volume by removing the disk with its data from the guest.

### ISO upload

An ISO goes into a pool as a custom volume of type `iso`, named as the file. Upload it to the
member whose guests use it: on a pool each member has on its own, the volume is on that
member. *Upload ISO* in the Datastore view shows the progress, and a refusal as the server
says it.

- PegaProx streams the file to Incus with its length, in pieces of 1 MiB, and keeps none of
  it in memory. It may take as long as its size needs at 2 MiB/s, at least 5 minutes and at
  most 6 hours, and every piece has 60 seconds to go out.
- The largest ISO is 8 GiB; `PEGAPROX_INCUS_ISO_MAX_GB` sets another size, up to 100. A
  larger file is refused before it is read (`413 INCUS_ISO_TOO_LARGE`), and so is an upload
  without a `Content-Length` (`411`). Only `.iso` files go into an Incus pool.
- The pool needs twice the size of the ISO free (`507 INCUS_NO_SPACE`): Incus first keeps the
  whole file on the member, then writes the volume.
- One upload per cluster runs at a time; a second one gets `409 INCUS_UPLOAD_RUNNING`. The
  slot is claimed before the body is read.
- The body is held in the temp dir of the PegaProx host while it goes to Incus, so that dir
  needs its size plus 256 MiB free, else `507 INCUS_NO_TEMP_SPACE` (`503` when its free space
  cannot be read).
- The datastores answer carries `iso_max_bytes`, the cap above, and the page refuses a larger
  file before it sends it.
- An upload is sent once. One that breaks off leaves no volume. If Incus took the whole file
  and only its answer was lost, the upload counts as done.
- If Incus is still writing the volume after two minutes, the upload shows up as a task.

### A new storage pool

*Create pool* (Datacenter > Storage, or the Storage tab of a member) on an Incus cluster:

1. Pick a driver. PegaProx offers dir, btrfs, zfs and lvm when every member has the
   driver's tools; one that a member lacks is shown greyed and names that member. Pools that
   need servers of their own (ceph, linstor, truenas) are not offered.
2. For each member, pick one of its free disks or a loop file (with an optional size). A
   disk is free when it has no partitions, is not read-only or removable, is at least 1 GiB
   and holds no other pool. That is all Incus tells of a disk: one that an LVM PV, a ZFS or
   RAID member or a file system uses whole is listed as free as well. A dir pool takes no
   disk: it goes where Incus puts it. No path is asked for.
   Incus formats the disks picked (`mkfs.btrfs -f`, `zpool create -f`, `pvcreate`), so a
   create with a disk needs `"wipe": true` in its body (`400 INCUS_POOL_WIPE_UNCONFIRMED`
   without it). The dialog sends it from its checkbox and says what free means; another disk
   or another driver clears the checkbox, so it is ticked for the disks that go out. A disk
   goes out by its `/dev/disk/by-id` name where Incus has one: a kernel name such as `sdb`
   can be another disk after a reboot, and a by-id name that is gone matches no disk
   (`400`, nothing formatted).
3. PegaProx defines the pool on every member, then creates it; Incus formats the disks at
   that step. If a member fails, PegaProx deletes the pool again on all members and shows
   what Incus said.

The create is refused before anything is sent while a member is offline, because Incus then
can neither create the pool nor take it back. If a member goes down during the create, the
pool stays as Errored and the answer says so; delete it once the member is back. A pool
that a guest, a profile or a volume uses is not deleted (`409 INCUS_POOL_IN_USE`).

When the call that makes a pool or a network on the members gets no answer (a timeout, a
dropped connection), nothing is taken back: Incus goes on without the client and ends it
Created or Errored. The answer is `504 INCUS_POOL_UNKNOWN` or `504 INCUS_NETWORK_UNKNOWN`.
Look at the list before you retry, and delete the pool or network there if it stays Errored
or Pending. A finalize that Incus refused is still taken back.

## Networks

The NIC dialog of an Incus guest lists the managed networks of its member, the networks view
the managed networks and the host bridges Incus shows, with their IPv4 address, NAT and the
guests and pools on each. The Network tab of a member lists what Incus has on that member,
the host interfaces it does not manage too (`GET .../nodes/<member>/network`, read only).

*Create network* (Datacenter > Networks, or the Network tab of a member) makes a bridge on
every member, the same way as a pool: defined on each member, then created, and deleted
again if a member fails. The fields:

- `ipv4.address` and `ipv6.address`: `auto` (Incus picks a free subnet), `none`, or the
  bridge's own address with its prefix, as `10.70.0.1/24`.
- `ipv4.nat`, `ipv4.dhcp`, `ipv6.nat`, `ipv6.dhcp`: true or false.
- `dns.domain` and `bridge.mtu` (1280 to 9000), and a description.

What is left out Incus decides. A subnet that another managed network has is refused
(`409 INCUS_SUBNET_IN_USE`), and so is a name that a network or a host interface has
(`409 INCUS_NETWORK_EXISTS`). A bridge takes no host interface in this release: attaching
one can cut a member off its network. Networks other than a bridge (OVN and the like) are not
created here. A network that a guest or a profile uses, and a host bridge, are not deleted.

## Tasks and events

A running Incus operation (a create, an image pull) shows the progress Incus reports for it
in the task bar.

A create, a clone, an image pull or an ISO import that PegaProx started has no VM ID while it
runs. The account that started it, or an admin, may cancel it, where Incus lets the operation
be cancelled (an image download while it reads). An operation of no guest that PegaProx did
not start stays `409 INCUS_TASK_NO_GUEST`.

A write of an Incus route on an HA standby, or without a federation lease, is answered as
every write refused there: `503 HA_NO_LEASE` or `409 FED_NO_LEASE`, and a quota hold it took
goes with that answer.

PegaProx listens to the event stream of each Incus cluster (`GET /1.0/events`, lifecycle and
operation events of every project). When a guest, an image, a pool, a volume, a network, a
project or a member changes, the parts of the cache it concerns are read again within about a
second instead of at the next poll; the same goes for an operation someone started with the
CLI. Polling still decides what PegaProx shows, events only make it come sooner:

- If the stream breaks, PegaProx opens it again, at first after about 1 s, then after up to
  60 s. When it comes back, the guests and tasks are read again.
- A stream that sends nothing for 30 s (Incus pings every 10 s) is opened again.
- If the host does not answer, the stream goes to the next of the cluster's other hosts.
- On a large cluster the guest list is read no more often for events than the poll reads it.

`PEGAPROX_INCUS_EVENTS=0` turns the listener off.

## Scheduled actions

Scheduled start, stop, shutdown and reboot run on Incus clusters, and so do the scheduled
tasks start, stop, shutdown, restart and snapshot. Each goes through the same checks as the
buttons, and Incus shows the result as a task. A stop is a hard stop and a shutdown waits for
the guest. A scheduled snapshot of `/api/schedules` is made for the schedule's creator,
checked again at run time; a snapshot task of Settings (made by an admin only) runs as an
admin. Scheduled backups are refused on Incus.

## Connection check

*Check connection* on an Incus cluster reads, and changes nothing:

- the certificate PegaProx signs in with and the cluster certificate it pins, each with its
  expiry (a warning 30 days before);
- every address PegaProx dials (the host and the fallback hosts), with the time each took to
  answer and the member that answered;
- every member, asked through the cluster: its Incus version, kernel, OS and storage
  drivers;
- whether all members run the same version, and whether Incus has the API extensions this
  release uses (and what does not work without each).

One check per cluster runs at a time (`409 INCUS_CHECK_RUNNING`). A paused cluster is not
checked.

## Permissions

| Action | Permission |
|---|---|
| Create a guest | `vm.create`, not for a confined user |
| Browse the catalogue | `vm.create` |
| Pull an image from the catalogue | `vm.create`, not for a confined user |
| Change a guest's configuration and devices | `vm.config` on the guest |
| Clone, delete, snapshots | `vm.clone`, `vm.delete`, `vm.snapshot` on the guest |
| Console | `vm.console` on the guest |
| Shell | `vm.exec` and `vm.console` on the guest |
| List pools, volumes, ISOs | `storage.view` |
| Upload an ISO | `storage.upload`, not for a confined user |
| Delete a volume | `storage.delete` |
| Create a pool | `storage.create`, not for a confined user |
| Delete a pool | `storage.delete`, not for a confined user |
| Create or delete a network | `node.network`, not for a confined user |
| Disks of a member | `node.view`, not for a confined user |
| Pull an image by the template download | `storage.download`, not for a confined user |
| Connection check | `cluster.config`, not for a confined user |

`vm.exec` opens a root shell inside the guest without its password. Admins have it; it is in
no other built-in role and no role template, a VM permission row that inherits the role never
carries it, and a pool grant cannot carry it. Anyone else gets it only through the VM
permission row of the guest that lists it explicitly. A custom role that carries it opens no
shell. See
[SECURITY.md](SECURITY.md#9-incus-clusters-the-client-key-and-the-pin).

A certificate restricted to some projects creates no pool and no network: Incus refuses
that, and PegaProx says so before it asks (`403 INCUS_RESTRICTED`).

## When the certificate of the cluster changes

PegaProx pins the certificate it enrolled against; the members of a cluster share it. A
cluster whose certificate changed (ACME, `incus cluster update-certificate`) goes offline
with `INCUS_CERT_CHANGED`, and PegaProx never takes the new certificate on its own:
re-configure the cluster with a new trust token, which pins the certificate the token
names. See [SECURITY.md](SECURITY.md#9-incus-clusters-the-client-key-and-the-pin).

## With PegaProx HA

The identity and the guest IDs are synced to a standby, which builds its own manager of
the cluster and reads from it; actions go through the active instance. A standby hands out
no new guest IDs, and it refuses the console and the shell before it calls Incus.

After *Force leader*, the new active switches autostart (`boot.autostart`) off on the VMs
an admin named for the members it cut out, on an Incus cluster as on Proxmox VE. It writes
that one key as an admin.
