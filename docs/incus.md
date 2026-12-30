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
- For Hypervisor Migration to or from Proxmox VE, Incus **7.0 or newer** (`409
  XHM_INCUS_TOO_OLD` below), and from PegaProx SSH to the Proxmox VE nodes. Between two Incus
  clusters, the members of the target reach the source on its API port.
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
  (`403 INCUS_RESTRICTED`). A create and a pull without a project go to the first project
  of a certificate without `default` ([Where a guest is made](#where-a-guest-is-made)).
- It sees no settings of the cluster: the healing status answers `409 INCUS_RESTRICTED`,
  and the balancer moves nothing ([Healing](#healing), [The balancer](#the-balancer)).

Projects are a column of the guest list. A name that is used in two projects is shown as
two guests, each with its own ID ([Projects and tenants](#projects-and-tenants)).

## Projects and tenants

The projects of an Incus cluster are its pools in PegaProx: *Settings > Permissions > Pool
Permissions* lists them as projects, with their guests, and a grant on a project goes to a
user or a directory group as a grant on a Proxmox VE pool does. There is no tenant subject of
its own; a tenant's users get the grant.

- **A grant confines.** A grant on a project confines the user to the cluster's projects
  they hold one on, as a pool grant does on Proxmox VE: the guest list, every guest route
  (power, console, config, snapshots, moves) and the storage lists show the guests of those
  projects and nothing of another project. Two projects may each have a `web1`; each is its
  own guest with its own ID, and a grant on one of the projects reaches that one only.
- **What a grant carries.** The permissions of a pool, and on an Incus cluster `vm.create`
  besides: the making of guests in that project. `pool.admin` carries it too.
- **A guest that changes project** (`incus move --target-project`) takes the grants of its
  new project with the next read of the guest list (8 s). Until the guest rows are made of
  that read, a route on that guest answers `409`: a grant on its old project acts on nothing
  in the new one.
- **Not read is not empty.** A project whose guests cannot be told (the guest list was not
  read, or the list of that project keeps failing) is no empty project: the routes of that
  one pool answer `503`, and the grants on it reach nothing until it answers again. The
  list of the pools (`GET /api/clusters/<id>/pools`) still answers `200` and marks that
  project `members_unread: true`, its counts `0` as placeholders: check `members_unread`
  before reading them. When the list of the projects itself was not read, that route is a
  `503`. A project whose list Incus refuses the certificate is listed with no guests and
  `refused: true`.
- **In the page.** The guest lists of an Incus cluster have a **Project** column (the
  Resources list in Modern and Corporate Redesigned, the VM and container lists in Cloud),
  with a filter for one project where the list holds guests of more than one. The grant tab
  names the projects, and shows a project whose guests could not be read as not read.
- **Projects are made by an admin.** An admin makes, renames and removes a project in PegaProx
  ([Managing projects](#managing-projects)); one made on the cluster (`incus project create`)
  shows up within a minute. The pool manager of Proxmox VE (create, edit, delete, add guests) is
  not offered on an Incus cluster (`400 NOT_ON_INCUS`).

### Where a guest is made

A create and the pull of a catalogue image go to a project PegaProx checks before it asks
Incus anything; a project in the request is never taken as it came:

| Caller | Project |
|---|---|
| Admin, or a user not confined on the cluster | any project the certificate of the cluster may use; without one, `default`, or the first project of a restricted certificate without `default` |
| Confined, with a grant that carries `vm.create` or `pool.admin` | one of those projects; without one named, the only such project (else `400 INCUS_PROJECT_REQUIRED`) |
| Confined without such a grant | none (`403 INCUS_CONFINED`) |

A project outside these is refused: `403 INCUS_PROJECT_NOT_GRANTED` (not one of the
caller's), `403 INCUS_RESTRICTED` (not one of the certificate's), `404 INCUS_NO_PROJECT`.
Someone who is no admin creates with the profile `default` only. A tenant with a VM ID range
creates no Incus guest (`403 TENANT_VMID_RANGE`), as before.

The pull goes into the project the create takes, and only into one the create could use: a
pull into another one is refused before the download starts. Through a certificate
restricted to `tenant-a`, both the pull and the create go to `tenant-a`. A confined user
pulls only into a project with images of its own (`features.images=true`): a project without
them takes the images of `default`, which the whole cluster shares, and such a pull is
refused (`403 INCUS_PROJECT_SHARED_IMAGES`); an admin pulls there.

The create wizard reads `GET /api/clusters/<id>/incus/projects`: the projects the caller may
create in, whose images each of them takes, and where the caller may pull.

- With one project the wizard names it and offers no picker. With more than one it offers a
  picker at the top of the Image step, set to the project the server names; an account
  confined to several projects picks one.
- It lists the local images of the picked project (those of `default` for a project without
  images of its own), pulls a catalogue image into that project and makes the guest there.
  Where the account may not pull, it says so and offers the local images only. A confined
  account is listed the local images of `default`, of the projects it may make guests in (a
  grant there carrying `vm.create` or `pool.admin`, and `vm.create` on the account) and of its
  guests, as its ISOs; not those of another tenant's project, nor of a project whose grant
  lets it make no guest.
- Projects that could not be read are said, and the wizard sends no project: the server then
  takes the one of the table above.
- A confined account that may create guests (`vm.create`, and a grant on a project that carries
  `vm.create` or `pool.admin`) sees every member in the wizard, with the pools, networks and ISOs
  of each, also before its project holds a guest: a create may go to any member. Of a member
  none of its guests runs on, `nodes-status` gives the name and whether it is online, no load
  or hardware figures. Otherwise a confined account sees the members its guests run on.

### Limits of a project

Incus keeps limits per project (`limits.instances`, `limits.memory`, `limits.disk`, ...).
PegaProx reads them and what the project uses of them,
`GET /api/clusters/<id>/incus/projects/<project>/limits` (a confined user for the projects
they hold a grant on), and the grant tab shows them for the selected project, for example
instances 1 of 2 or memory 512 MiB of 4 GiB. Limits that could not be read are shown as not
read, never as "no limits".

A write that goes past a limit (a create, a clone, a change of the config, a new volume) is
refused by Incus, and PegaProx answers it with `403 INCUS_PROJECT_LIMIT` and what Incus said,
for example `Reached maximum number of instances in project "tenant-a"`. An admin sets and
changes the limits ([Changing the limits](#changing-the-limits)).

### Managing projects

An admin manages the projects of an Incus cluster: an account with the admin role that is not
limited to a tenant or to clusters. A tenant admin, or a custom role with the same rights inside
one tenant, gets `403`: a project and its limits change what every tenant on the cluster sees. A
certificate restricted to projects cannot manage projects at all (`403 INCUS_RESTRICTED`, as
Incus refuses it).

- **Create** (`POST /api/clusters/<id>/incus/projects`, body `name`, `description`). A new
  project takes the images, profiles and networks of the default project and has storage volumes
  and buckets of its own: `features.images=false`, `features.profiles=false`,
  `features.networks=false`, `features.storage.volumes=true`, `features.storage.buckets=true`,
  and no other key. A tenant with a grant on it (`vm.create` or `pool.admin`) creates guests there
  with the images and the `default` profile of the default project. The create is refused with
  `409 INCUS_PROJECT_GRANTED` while a grant already names a project of that name, for example one
  left after a project was removed with the Incus CLI: the new project would take that grant.
  Remove it under Pool Permissions first.
- **Read** (`GET .../incus/projects/<project>`). The answer has the features, the limits, the
  restrictions, how many things use the project (`used_by`), whether it is empty, how many grants
  name it (`grants`, `null` when they could not be read) and its `etag`, also sent as the `ETag`
  header. `user.*` values are masked as in a guest config.
- **Description and features** (`PUT .../incus/projects/<project>`, body `etag`, `description`,
  `features` `{features.<k>: true|false}`). The features of `default` cannot be changed
  (`403 INCUS_PROJECT_DEFAULT`). Incus refuses to switch a feature on a project that holds
  anything: `400 INCUS_FEATURE_REFUSED` with what Incus said, for example
  `Project feature "features.images" cannot be enabled on non-empty projects`.
- **Rename** (`POST .../incus/projects/<project>/rename`, body `new_name`) and **delete**
  (`DELETE .../incus/projects/<project>`) work only on an empty project, one that holds nothing
  but its own default profile (`409 INCUS_PROJECT_NOT_EMPTY`). Both are refused while a grant
  names the project, or for a rename the new name: `409 INCUS_PROJECT_GRANTED` with `grants`.
  Remove the grants first. `default` is never renamed or deleted (`403 INCUS_PROJECT_DEFAULT`).
  PegaProx never deletes a project with `?force`, which would stop and delete every guest,
  image, volume and profile in it. Empty a project before you delete it.
- While one of these writes runs on a project, or its outcome is not known yet, Pool Permissions
  gives no grant on that project and another write of it waits: `409 INCUS_PROJECT_BUSY`. A grant
  goes only on a project Incus has at that moment; if that cannot be read, the grant route
  answers `503`. A rename PegaProx sent before it stopped holds no claim after a start, and Incus
  names no project on a rename operation: while Incus runs a rename of any project of the cluster,
  no grant goes on (`409 INCUS_PROJECT_BUSY`; a certificate restricted to projects renames none and
  is not asked). That is asked before whether the project is there, so a rename that ends between
  the two reads leaves no grant on the old name, and a read that fails lets go of the project.

### Changing the limits

`PUT /api/clusters/<id>/incus/projects/<project>/limits`, an admin's as above. Body: `etag` from
the project read, `limits` `{key: value, or null to take it away}` and `confirm_restricted`. The
keys are `limits.instances`, `limits.containers`, `limits.virtual-machines`, `limits.memory`,
`limits.processes`, `limits.cpu`, `limits.disk`, `limits.disk.pool.<pool>`, `limits.networks`,
`restricted` and `restricted.*`.

- Incus checks a new limit against what the guests of the project are configured with. It
  changes no guest: a running guest keeps running. A limit under what the project holds is
  refused with `409 INCUS_PROJECT_LIMIT` and the text of Incus, for example
  `"limits.memory" is too low: current total is "2.5GiB"`. Incus does not check
  `limits.disk.pool.<pool>` against what the pool holds.
- Incus sums `limits.cpu`, `limits.memory`, `limits.processes` (containers only) and
  `limits.disk` over the guests: every guest of the project has to carry the key, directly or by
  a profile (for `limits.disk`, a size on the root disk). This also applies when such a limit is
  taken away. Before anything is sent, PegaProx lists the guests that lack the key:
  `409 INCUS_PROJECT_LIMIT` with `missing` `[{name, key}]` (at most 200, `missing_cut` says how
  many more). If the guest list cannot be read, the answer is an error, never "none lacks it".
- Any `restricted*` key needs `confirm_restricted: true` (`409 INCUS_LIMIT_CONFIRM` names the
  keys). `restricted=true` needs a project with profiles of its own (`features.profiles=true`),
  else PegaProx refuses it (`409 INCUS_PROJECT_LIMIT`): a restriction there would bind the
  profiles of the default project. A guest or profile that breaks a restriction is refused by
  Incus: `Conflict detected when changing "restricted..." ...`.
- The tenant of a project reads its limits as before and changes none (`403`).

**How a change is sent.** A change of a project or its limits is a `PUT` of the whole project as
PegaProx read it, with the keys changed and `If-Match` of the ETag the editor showed. A project
that changed since it was shown answers `409 INCUS_CHANGED` and nothing is sent; without `etag`
the answer is `428 INCUS_ETAG_REQUIRED`, and a read of Incus that came without an ETag sends no
change (`502 INCUS_BAD_RESPONSE`), since Incus checks no write without `If-Match`. PegaProx does
not use `PATCH`: in Incus 7.0.2 a `PATCH` with a config keeps only the keys of its body, so every
feature it leaves out would flip. An answer of Incus that did not arrive is read back, never sent
again. If the project reads as asked, the answer says so (`read_back: true`); if it reads as
before, nothing was changed. If it cannot be read either, the answer is
`504 INCUS_PROJECT_UNKNOWN`, and the project stays held (`409 INCUS_PROJECT_BUSY`, no grant on
it) for up to five minutes, or until a read shows what became of it. A rename is an operation of
Incus: PegaProx waits up to a minute, and if the wait gets no answer it reads both names back.

**Audit.** `incus.project.created`, `incus.project.updated`, `incus.project.renamed`,
`incus.project.deleted` and `incus.project.limits_changed` (each key as `old -> new`) name the
request user. A write whose outcome Incus left unknown writes `incus.project.create_unknown`,
`update_unknown`, `rename_unknown`, `delete_unknown` or `limits_change_unknown`: what was sent,
never that it happened. A refusal writes no row. No description or `user.*` value goes into a
row.

### The tenant quota

The disk of an Incus guest in the tenant quota is its root volume and every custom volume it
uses or owns (`user.pegaprox.owner`), ISOs left out, read from one volume list per pool every
five minutes. A pool whose list did not answer leaves the lower bound of the others.

## Profiles

A profile holds config keys and devices that every guest using it takes.
`GET /api/clusters/<id>/incus/profiles?project=<p>` lists the profiles a project uses, with their
keys, their devices and the guests that use them; `GET .../incus/profiles/<name>?project=<p>` reads
one with its `etag` (also the `ETag` header).

- **Which profiles a project uses.** A project without profiles of its own (`features.profiles`
  false, as a project made in PegaProx) uses the profiles of the `default` project: Incus reads and
  writes those there, whatever project the request names. The answer says so (`shared: true`,
  `profiles_project: default`).
- **What is shown.** Profiles are masked as the config of a guest is: the values of `cloud-init.*`,
  `user.*` and `environment.*` keys, of `systemd.credential.*`, `systemd.credential-binary.*` and
  `smbios11.*` (Incus hands them to the guest as systemd credentials), and of any key named like a
  password, secret, token, credential, passphrase, key or private key, show as `***`, and so does the host side of a device (the source path
  of a host disk or a `unix-*` device, the addresses of a proxy). A field of a device is masked by
  the same rule as a config key: a device's `user.*` metadata shows as `***` too, in a profile and
  in the config of a guest. A profile says how many guests use it and names up to 200 of them.
- **Who reads them.** Everyone who can read the cluster (`cluster.view`). A user limited to some
  projects reads only the projects they hold a grant on, and counts and sees named only their own
  guests: the profiles of `default` their project uses are shared with other tenants, whose guests
  are not shown.
- **Who changes them.** Only an admin makes, changes, renames or deletes a profile, and only an admin
  who is limited to no tenant and to no clusters. A tenant admin, or a custom role with the same
  rights, does not: a profile of `default` is what every project without profiles of its own uses.
  A certificate restricted to some projects makes and changes no profile of another project
  (`403 INCUS_RESTRICTED`, before anything is sent), also not one of `default` that a create through
  its own project would land in.

**Changing a profile** (`PUT .../incus/profiles/<name>`, body `project`, `etag`, `description`,
`config`, `delete`, `devices`, `delete_devices`, `confirm_used`):
- The change is a diff against the profile as Incus holds it now, sent as one `PUT`. A key or a
  device it does not name stays as it is. A masked value (`***`) is never written back: send a new
  value, or leave the key out to keep it (sending `***` is a `400`).
- Each change goes with the ETag of the profile as the editor loaded it (`If-Match`). If someone
  changed the profile since, the answer is `409 INCUS_CHANGED` ("changed since it was loaded") and
  nothing is sent: load it again. A change without an ETag is `428 INCUS_ETAG_REQUIRED`.
- `raw.*` and `volatile.*` keys are not written through PegaProx, not even by an admin. A profile
  made with the CLI may hold a `raw.*` key; changing its other keys leaves that key as it is.
- A profile guests use asks first, because Incus applies a change to the running guests at once.
  Without `confirm_used: true` the answer is `409 INCUS_PROFILE_CONFIRM` with the number of guests,
  and nothing is sent.
- A change through a project without profiles of its own changes the profile of `default`. It asks
  the same way and names `default` (`lands_in`); the write then names `default` itself.
- If Incus saves the change but cannot apply it to every guest, the answer says the change is saved,
  that not every guest took it (`applied_to_all: false`), and what Incus said. A change whose answer
  was lost and that reads back as saved, while guests use the profile, answers `applied_to_all: null`:
  whether every guest took it is not known, and the message and the audit row say so.
- A change that changes nothing sends nothing (`changed: false`). While guests use the profile its
  `applied_to_all` is `null`: the saved profile does not say whether a guest that did not take an
  earlier change has it now, and PegaProx does not read each guest to find out.

**Making, renaming and deleting** (`POST .../incus/profiles`, `POST .../incus/profiles/<name>/rename`,
`DELETE .../incus/profiles/<name>?project=<p>`):
- A new profile in a project without profiles of its own is made among the profiles of `default`,
  after the same confirm.
- The profile `default` is never renamed or deleted (`403 INCUS_PROFILE_DEFAULT`).
- A profile guests use is never deleted (`409 INCUS_PROFILE_IN_USE`).
- Renaming a used profile asks first: the guests' profile lists follow the new name.

**When Incus does not answer.** PegaProx does not send the write again. It reads the profile back:
one that reads as the write made it is the write done; one that reads as before is a write that did
not happen (`504 INCUS_PROFILE_LOST`, try once more). If the read fails too, the answer is
`504 INCUS_PROFILE_UNKNOWN`: the outcome is not known. A second write of that profile then waits
(`409 INCUS_PROFILE_BUSY`) until a read of it answers again, at most 5 minutes. A create whose
profile reads back as not what it asked for answers `409 INCUS_PROFILE_EXISTS`: someone else made
that profile, or changed the one this create made before the read; look at it before it is used.

**Audit.** `incus.profile.created`, `incus.profile.updated`, `incus.profile.renamed` and
`incus.profile.deleted` name the account that asked, the profile, its project, the names of the
keys and devices that changed and "description changed" when the description did (the answer says
`description_changed`). A write whose outcome is not known is logged as
`incus.profile.<verb>_unknown`. No value of a key is logged, and a refusal writes no row.

### Profiles and projects in the web UI

An Incus cluster has a tab **Profiles & projects** in Modern and Corporate Redesigned, next to
Datastore; in Cloud the pages **Profiles** and **Projects** under Infrastructure. Profiles are listed
for the picked project as the server shows them (a user limited to some projects picks only those);
the Projects page and the buttons that change a profile show only for an admin limited to no tenant
and to no clusters. The editors follow the rules above: a profile change sends only what you changed
(an emptied key is taken away, a masked value stays unless you type a new one, a device holding a
masked value can only be removed), a used profile and a write landing in `default` ask first, a
rename or delete of a project is offered only for an empty project no grant names (delete asks for
its name), and the limits editor lists `limits.cpu`, `limits.memory`, `limits.processes` and
`limits.disk` first, with what the guests use now beside each limit and the guests that lack a key
when the server names them. A change of something that changed since it was loaded saves nothing
and says so. When an answer does not come, the page says the outcome is not known, reads the list
again and does not offer the same change a second time.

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
  member. The old certificates of rotations still on the list go first, where PegaProx's own
  certificate may remove them, and so does the pending certificate of a rotation that did not
  finish (after a restricted swap it may be the one Incus trusts); the ones that may stay
  trusted are named in the answer (`incus_old_certificates_left`, the first 12 characters of
  each) and in the audit row `cluster.deleted`, as their record goes with the cluster. One listed
  under the server pinned before a re-configure with a trust token is in that server's trust store:
  the answer names that server for it (`incus_old_certificates_elsewhere`, both cut to 12
  characters), and so does the audit row. A list
  that could not be read is named neither: the answer says so (`incus_old_certificates_unread`)
  and `incus config trust list` on a member shows what is left. While a rotation runs, or its
  outcome is not known yet, a delete waits for it (`409 INCUS_ROTATE_BUSY`, nothing removed); it
  cleans up the manager in use once it holds the claim, and names a pending certificate whose key
  does not open as well.
- Members as nodes: online or offline, memory, swap, load, uptime, the storage pools of
  each member. Their addresses become fallback hosts of the cluster: a trust token names
  only the member it was made on, and with that member down PegaProx connects through
  another, which presents the same certificate. Incus reports no CPU figure of a host: a
  member's CPU is the share of its cores its guests use, and so is its network traffic. A
  standalone server is one node named after its host.
- VMs and containers of every project in one list, with CPU, memory, disk and network
  from Incus' metrics, sampled every 15 seconds. Charts of the last hour and day come from
  that sampling, longer ones from PegaProx's 5-minute history.
- A guest's configuration (what holds code or a secret, like cloud-init, `environment.*`,
  the systemd credentials, every `user.*` value and a key named like a password, secret,
  token or key, is masked when it is read, the key names stay; a field of a device by the
  same rule) and what the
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
- Moving a guest to another member (cold, live, or stopped, moved and started again), also
  several at once; maintenance of a member as an Incus evacuation and restore; package
  updates of a member and the rolling update over SSH, with their schedule; the system log
  and the shell of a member; backups of a guest, their download and their import as a new
  guest. Each has a section below.
- Projects as the pools of grants, a create in a granted project, the limits of a project
  read and custom volumes in the tenant quota; the healing status of Incus and its
  threshold; the balancer of PegaProx for VMs that move live; the graphical (SPICE) console
  of a VM. Each has a section below.
- Moving a guest to another cluster with Hypervisor Migration, cold and an admin's: VMs and
  containers from Proxmox VE to Incus and back, and between two Incus clusters; the root disk of
  a guest and a custom volume to another pool. Each has a section below.
- Profiles, projects and their limits made and changed by an admin; event alerts and the
  warnings of Incus; costs, the migration history of a guest, the topology and the timeline's
  tasks; the storage pools in the storage overview and the Prometheus exporter; drift detection,
  the read-only hardening check and the CVE scan of the members; the rotation of PegaProx's
  client certificate, the re-pin of the members' SSH host keys and the hardware of a member.
  Each has a section below.
- The DNS servers, the hosts file and the timezone of a member, read and changed over SSH. It
  has a section below.

Not in this release:
- a restore of a backup over its guest, a file restore from a backup, backups to another
  target, and an export or import for anyone but an admin;
- a move between XCP-ng and Incus and from ESXi to Incus; a move to or from another cluster by
  anyone but an admin, of a running guest (but between two Incus clusters with restart), and of
  more than the root disk (a guest with more disks is refused); its snapshots, EFI variables and
  TPM state to or from Proxmox VE; an Incus to Incus move relayed through PegaProx; the migration
  between clusters (`/api/cross-cluster-migrate`) and between sites of the federation for an
  Incus guest;
- `targetstorage` (a guest always moves with its storage), a live move of a container, the
  migration preflight of Proxmox VE, the evacuation mode `refresh-migrate` and cancelling an
  evacuation under way;
- members without apt (dnf, zypper and others: they keep `409 INCUS_NOT_APT`); the DNS servers of a
  member whose `/etc/resolv.conf` a manager owns, any network configuration of a member (netplan,
  systemd-networkd, ifupdown, NetworkManager), and setting the clock of a member;
- changing a project's `backups.*` and `images.*` keys; an import or export of profiles, and
  profiles compared across clusters;
- the HA of Proxmox VE (fencing, HA groups, the recovery worker), `cluster.offline_threshold`
  and `cluster.evacuate` of a guest; balancing containers, the predictive balancer, affinity
  rules and the cross-cluster balancer; cross-cluster replication and site recovery plans;
- drift policy checks on the Incus kinds; applying or rolling back hardening controls on a member,
  custom hardening profiles for Incus, compensating controls, and installing `debsecan` from
  PegaProx;
- acknowledging, resetting or deleting an Incus warning from PegaProx; the clock drift rule for an
  Incus member and the event rules of Ceph, replication, ZFS, QDevice, QNetd, OCFS2, restore tests
  and site recovery;
- replacing the server certificate of the cluster; BMC data, sensors and the temperature history of
  a member; network ACLs and the files of a guest; a view of a guest's migration history (the route
  answers);
- a graphical console of a container, and clipboard, file transfer, USB redirection, shared
  folders and audio input in the graphical console;
- a button in the storage views for the move of a custom volume (the route is there), a profile
  choice for anyone but an admin, snapshots and backups of custom volumes, and publishing,
  deleting or aliasing images.

Where one of them has a route, it answers `NOT_ON_INCUS`, also where the cluster is named in the
body or query (`/api/xhm/*` with XCP-ng or ESXi on the other side, `/api/cross-cluster-migrate*`,
`/api/cross-cluster-replications*`, `/api/site-recovery/plans*`,
`/api/affinity-rules`): an Incus cluster on either side is refused after the access checks. A
replication job or a recovery plan stored with an Incus cluster before is not run: the
replication scheduler skips the job and says why in its status, the auto-failover leaves the plan
alone. The cross-cluster balancer leaves an Incus cluster out, the drift scanner an XCP-ng pool and
an ESXi host. The updates overview of all
clusters does not list Incus clusters in this release; each Incus cluster has its own
update manager (below).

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

1. **Image.** The project, where the caller may create in more than one
   ([Where a guest is made](#where-a-guest-is-made)), container or VM, then where the image
   comes from:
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
stay in Tasks. The account that started a create, a clone or a pull reads its task while it has
no VM ID yet, a confined account too. A create the server refuses leads back to the step of the
field it names, and a pull that was refused or failed is not followed by a create. The guest
list is read again once the wizard made its guest.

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
login, and cloud-init can set one. A confined user creates guests only in a project of their
grants with `vm.create` or `pool.admin` ([Where a guest is made](#where-a-guest-is-made)).
A create past a limit of the project is refused with `403 INCUS_PROJECT_LIMIT`
([Limits of a project](#limits-of-a-project)).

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
- `project`: checked against the caller's grants and the certificate
  ([Where a guest is made](#where-a-guest-is-made)); without it, the default project of
  that table.
- `profiles`: an admin's. Everyone else creates with the profile `default`.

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
- The image goes into the project the create of the guest takes (`project` in the body, else
  that create's default), checked as the create is
  ([Where a guest is made](#where-a-guest-is-made)); a project without images of its own
  (`features.images=false`) holds its images in `default`.
- One pull per alias, type and project at a time: another one answers
  `409 INCUS_PULL_RUNNING` with the task in flight. A pull whose request got no answer keeps
  its alias for 5 minutes, since Incus may have taken it.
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
| `POST /api/clusters/<id>/incus/catalog/pull` | `vm.create`; a confined user into a project of a create grant with images of its own | `{remote, alias, type, target?, project?}` |
| `GET /api/clusters/<id>/incus/catalog/pulls` | `vm.create`; a confined user sees the pulls into the projects of their create grants | the pulls of the last hour |
| `GET /api/clusters/<id>/incus/projects` | `vm.create` | the projects the caller may create and pull in |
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
  clones only a guest with the profile `default`, and a confined user clones none. A clone
  past a limit of the project is a `403 INCUS_PROJECT_LIMIT`.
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
the cluster with its own certificate and passes it through to the page. It has these modes:

- **Console**: the console of a container, or the serial console of a VM, so a VM shows
  what it writes to its serial port. A VM needs no agent for it. It needs `vm.console` on
  the guest, as on Proxmox VE.
- **Shell**: a root login shell inside the guest (`su -l`, `TERM=xterm-256color`), which
  Incus starts without asking for a password. It needs `vm.exec` on the guest on top of `vm.console`, and the
  window offers it only to whoever holds it. A VM runs the shell through its `incus-agent`;
  without the agent the page says "VM agent isn't currently running".
- **Graphical**: the SPICE console of a running VM ([below](#graphical-console-spice)).

- **One console at a time.** Incus gives the console of a guest to one client only. If
  another client holds it (another browser, or `incus console`), the page says so with the
  code `INCUS_CONSOLE_BUSY`. An admin can take the console over, which ends the other
  client's console; the audit shows it as "(taken over)". The text console and the
  graphical console of a guest share that one console of Incus.
- **Closing.** When the page goes away, Incus kills the shell inside the guest. Programs the
  shell started in the background keep running.
- **Window size.** The terminal follows the page's window.
- **Guest state.** A stopped or paused guest has no console, and neither has a guest whose
  member does not answer.

The terminal socket (`.../vms/<node>/<type>/<vmid>/termwebsocket`) takes a short-lived ws
token and these query parameters: `mode=console` (the default) or `mode=shell` (`exec` is
taken as well), `cols` and `rows` for the first window (2 to 1000), and `force=1` to take a
console over (admins only). In linked mode the console, the shell and the graphical console of
an Incus guest of another site do not open from this site in this release.

### Graphical console (SPICE)

A running Incus VM has a graphical console besides its text (serial) console: the vga
console of Incus, shown in the page by spice-html5 (vendored in `static/js/spice/`,
unchanged from upstream commit `85262d0`, see NOTICE). It is the **Graphical** mode of the
console window; the SPICE button of a VM opens the window in it (the guest list of Modern and
Corporate Redesigned, the Actions menu in Cloud). Containers have no graphical console.

How it opens:

1. The page asks `POST /api/clusters/<id>/incus/vms/<vmid>/spice-session` (body
   `{"force": true}` optional). PegaProx checks the account (`vm.console` on the VM), that
   the guest is a VM and runs, and that this instance has room for one more SPICE console.
   Nothing is opened on Incus yet. The answer holds a session id and the path of the socket
   its channels use; the page has 60 seconds to connect its first channel.
2. spice-html5 connects its main channel to that path (subprotocol `binary`). Only then does
   PegaProx open the vga console on Incus (`POST /1.0/instances/<name>/console
   {"type": "vga"}`) and its control socket.
3. The main channel lists the other channels of the VM (display, cursor, record, playback,
   three usbredir, webdav, inputs: 10 with main on the lab's VM). spice-html5 opens a socket
   for each, and PegaProx gives each its own socket to the same Incus operation.

The page loads spice-html5 only when a graphical console opens, and **Ctrl+Alt+Del** goes to
the VM. Opening the graphical console of another VM in the same page ends the first one.

When it ends: when the page closes its main channel (closing the window), when Incus ends
it, after 30 minutes without a byte on any channel (`PEGAPROX_INCUS_SPICE_IDLE`, seconds),
when the account loses `vm.console` on the VM (checked every 30 seconds), when the session
or API token it was opened under ends, and when PegaProx stops. PegaProx closes the control
socket first (Incus ends every channel with it), then the page's sockets, and the page says
why.

A console another client holds (another browser, the text console of the same VM,
`incus console` on a member) is refused with close code 4409, and the page says so. Only an
administrator is offered to take it over (`force`), which ends the other client's console.

Close codes of the channel sockets: 1000 the console ended, 1003 not a SPICE channel, 1008
refused (unknown or expired session, no right, a channel out of order), 1009 a message over
1 MiB, 1011 Incus failed (also when the host offers no SPICE for the VM), 1013 no room on
this instance, 4408 idle, 4409 another client holds the console, 4429 the account has too
many consoles open.

| Setting | Default | What |
|---|---|---|
| `PEGAPROX_INCUS_SPICE_CHANNELS` | 12 | channels per console, and how many of `PEGAPROX_INCUS_RELAYS_MAX` one console takes |
| `PEGAPROX_INCUS_RELAYS_MAX` | 64 | relays of Incus consoles on this instance, text terminals and SPICE channels together: 64 leave room for five SPICE consoles |
| `PEGAPROX_INCUS_SPICE_IDLE` | 1800 | seconds without traffic before a console ends |
| sessions per account | 8 | open or waiting to connect |

A SPICE console counts as one console against `PEGAPROX_MAX_CONSOLES_PER_SESSION`,
`PEGAPROX_MAX_CONSOLES_PER_USER` and `PEGAPROX_MAX_CONSOLES`, however many channels it
links.

What it needs, and what it does not do:

- The VM needs a display Incus gives it a SPICE socket for (the default of an Incus VM). A
  host that has none closes the console at once (close code 1011, "SPICE may not be
  available on the host").
- There is no SPICE password (QEMU runs `disable-ticketing=on` under Incus); access is
  PegaProx's.
- No clipboard, audio input, USB redirection, shared folders or file transfer: spice-html5
  links those channels but does not implement them. One display only.
- An HA standby that does not serve users opens no console; the page uses the active
  instance.

If it does not work:

- "Another client holds the console": close the other console (the text console of the
  same VM counts), or let an administrator take it over.
- "No room for a SPICE console": the Incus relays of this instance are in use; close a
  console or raise `PEGAPROX_INCUS_RELAYS_MAX`.
- The keyboard does nothing: the inputs channel links last; with
  `PEGAPROX_INCUS_SPICE_CHANNELS` below the number of channels the VM lists it gets no
  socket. Keep it at 12 or more.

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
deletes a volume by removing the disk with its data from the guest. A custom volume moves to
another pool with the [volume move](#moving-a-custom-volume-to-another-pool).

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

## Moving a guest

A guest moves to another member of its cluster with the Migrate button (guest list, guest
view), the tree menu (Corporate Redesigned) or the Actions menu of a row (Cloud); the bulk bar
moves several guests as one run. The dialog asks Incus first what it would refuse
(`migrate-check`), for the guest and then for the member you pick, and reads no Proxmox VE
configuration.

How a guest moves:

- **Stopped:** cold, and it stays stopped on the new member.
- **A running VM with `migration.stateful=true`:** live, when `online` is asked (the dialog
  ticks it; you can untick it).
- **Any other running guest:** only with `restart` ("Stop it, move it and start it again" in
  the dialog). PegaProx shuts it down cleanly and waits up to 120 seconds; if it does not stop
  in that time, nothing moves and it runs on. It then moves cold and starts again on the new
  member, or where it was when the move fails; the answer comes once the guest stopped, so
  it can take up to about two minutes. Without `restart` the move is refused (`409
  INCUS_RUNNING`, or `INCUS_NOT_STATEFUL` for a VM without `migration.stateful`).
- **A container** never moves live. **A paused guest** does not move: resume or stop it first.

The answer carries the Incus operation as the task. When it ends, PegaProx reads the guest
back: the member it is on shows in the guest list, and it keeps its VM ID.

What PegaProx refuses before anything is sent, each with a code (`migrate-check` lists the
same as `blocks`, next to `live_ok` and `warnings`):

| Code | Why |
|---|---|
| `INCUS_HAS_BACKUPS` | The guest has backups: Incus moves no guest that has one. Delete them, or let them expire. |
| `INCUS_DEVICE_PINNED` | A disk is on a local custom volume that does not move with the guest (not `dependent`, no `migration.follow_instance`). Incus itself would move the guest and leave the volume behind, and the guest would not start on the new member. |
| `INCUS_NETWORK_CONFLICT` | The guest runs, and a running guest of another project with the same name is on the target member on the same network: Incus does not start a second one there ("Instance DNS name already used on network"). A stopped guest moves, with this as a warning. The text names no other guest and no project, the PegaProx log does. |
| `INCUS_TARGET_MAINTENANCE` | The target member is Evacuated, Evacuating or Restoring, or in maintenance in PegaProx. Incus itself would take this move. |
| `INCUS_TARGET_OFFLINE` | The target member is not online, as read at the moment of the move. |
| `INCUS_SAME_MEMBER` | The guest is on that member already. |
| `INCUS_NOT_A_MEMBER` | The target is no member of the cluster (`400`). |
| `INCUS_SOURCE_OFFLINE` | The guest's member is offline and its disk is on local storage. |
| `INCUS_RUNNING`, `INCUS_NOT_STATEFUL` | The guest is running; a move with restart lifts these two. |

`targetstorage` is refused (`400 INCUS_NO_TARGETSTORAGE`): an Incus guest takes its storage
along. Backups or a volume that could not be read are an error, not "none". The affinity rules
of PegaProx are not asked here.

The bulk move (`POST .../vms/bulk-migrate`) runs as a bulk run (sequential, parallel or all),
each row following its Incus operation; `with_local_disks` is refused and `restart` is taken.
Its dialog has no local-disk option and no Check step.

A move whose answer was lost is never sent again. PegaProx reads where the guest is and what
the operation list says: a move under way becomes the task, a guest on the target already is
done, and otherwise the answer is `504 INCUS_MOVE_LOST`; look before you try again. A lost
answer is matched only to an operation Incus made after the move was sent: the ended operation
of the move before (Incus lists an ended operation 5 s longer) is not taken for it, and the same
holds for a lost evacuation and a lost restore. A row of a bulk run whose move answered without
a task is read back from the guest list: done when the guest is on the target, failed with where
it is otherwise, `unknown` only while the list cannot be read.

A move with restart (a running guest that does not move live) shuts the guest down, so it needs
`vm.stop` on the guest as well as `vm.migrate`: the move route answers 403 without it, a bulk run
skips the guest ("Permission denied: vm.stop"). From the page the request waits 20 seconds at
most for that shutdown; a guest that takes longer is still moved, the answer is the task of the
shutdown and the move (then the start where it ended) follows once the guest is down. Nothing
moves when it does not stop within 120 seconds, or when the target went into maintenance or
offline meanwhile (it is asked again after the shutdown); the guest then starts again where it
was. It is started only while its name still holds it (its uuid). A bulk run waits for each
shutdown itself.

A guest moves to another cluster with [Hypervisor
Migration](#moving-a-guest-to-another-cluster-hypervisor-migration), its root disk to another
pool with [Move Disk](#move-disk-of-an-incus-guest).

## Moving a root disk or a volume to another pool

### Move Disk of an Incus guest

The root disk of an Incus guest has Move Disk in the Devices tab of its configuration (Modern,
Corporate Redesigned and Cloud): `POST /api/clusters/<id>/vms/<member>/<type>/<vmid>/disks/<disk>/move`
with `storage` (the pool), `restart` (`true` or `false`) and `drop_backups` (the names of the
backups that may go, see below). The disk moves to
another pool of the member the guest is on, with its snapshots; the guest keeps its uuid and its
VM ID. Incus keeps no copy on the old pool, so `delete: false` is refused (`400
INCUS_MOVE_KEEPS_NO_COPY`).

- **Cold.** A running guest moves only with `restart: true` ("Stop it, move it and start it
  again" in the dialog): PegaProx shuts it down cleanly (at most 120 seconds; nothing moves when it
  does not stop), moves the disk and starts it again where it is, also when the move failed.
  Without `restart` the move is refused (`409 INCUS_RUNNING`). A request waits 20 seconds for the
  shutdown; then the move goes on as a job of its own, and the answer carries the task of the
  shutdown (`stop_task`).
- **Backups.** Incus deletes the backups of a guest when its disk moves to another pool (seen on
  Incus 7.0.2; a rename keeps them). A guest with backups is refused with their names (`409
  INCUS_HAS_BACKUPS`, `backups`) unless `drop_backups` lists each of them by name; the dialog reads
  them first, names them, asks for the tick that drops them and sends those names. A backup made
  between that read and the request is not among them: it refuses the move with every name, and the
  dialog asks again with the list the refusal names (in place of the first one). The names are those
  of the backup records, compared whole (Incus takes any name without a `/`, kept as a file of that
  name: up to 255 bytes, which is what `drop_backups` takes). `drop_backups: true` names none and is
  refused (`400`). Names in `drop_backups`
  delete backups, so they need what a backup delete needs: `backup.delete` of the role (or a grant
  carrying `vm.backup` on the guest) and `vm.backup` on it (`403` before anything is read). They are
  read again right before the move goes out, with and without restart, and so is the operation list:
  only the backups the first read found and the request named may be there; a backup made meanwhile (a
  schedule while the guest shut down) or one still being made (`409 INCUS_BACKUP_RUNNING`) stops the
  move, and a guest shut down for it starts again. Backups or an operation list that cannot be read
  refuse the move (`502 INCUS_UNREAD`). While the disk moves PegaProx makes no backup of the guest
  (the backup route and the schedules answer `409 INCUS_DISK_MOVING`), and a backup it started just
  before is sent before that last read, which sees it. A backup made directly against Incus after
  that last read still goes with the move. The temporary backup of a move
  to another cluster refuses it even with `drop_backups` (`409 INCUS_XHM_BACKUP`), and so does a
  running move of the guest to another cluster (`409 XHM_SOURCE_BUSY`). The other way round, a move
  of the guest to another cluster is refused while its disk moves (`409 INCUS_DISK_MOVING`), from
  the check of the Move Disk request on, through the shutdown and the move, until a guest shut down
  for it was started again.
- **Refused as well:** a disk that is no root disk (`400 INCUS_NOT_ROOT_DISK`; a data volume and
  the CD-ROM have no Move Disk), the pool the disk is on already (`400 INCUS_SAME_POOL`), a pool the
  member does not have (`409 INCUS_POOL_NOT_ON_MEMBER`) or the cluster does not have (`404
  INCUS_NO_POOL`), a paused guest (the dialog says to resume or stop it first and offers no move),
  and a guest whose disk moves already (`409 INCUS_DISK_MOVING`:
  one Move Disk of a guest at a time, also while the outcome of one is not known).
- A lost answer is read back (where the disk is, the operation list), never sent again. A disk read
  on the target pool has moved, also when the operation list cannot be read (with restart the guest
  starts where it is), and a move of the guest the list names is followed as the task. Otherwise,
  when the guest or the operation list cannot be read, the outcome is not known (`504
  INCUS_MOVE_UNKNOWN`, which says what to look at): PegaProx sends no start, holds the guest against
  a migration, and reads both again, for two minutes and then every minute, until they tell. Then it
  follows the move, or starts a guest shut down for it where it is. Incus 7.0.2 moves the disk as a
  copy (`move-of-<n>`), deletes the guest and renames the copy back: a name that answers 404 counts
  as a guest that is gone only once the operation list was read and names no move of it that runs,
  and no such copy has its uuid. A guest shut down for the move is then audited as not started.
- A guest shut down for its move that cannot be read when the move ends is held and read again the
  same way, and started once it reads stopped under its uuid.
- Right after the move PegaProx reads the guest list again before the task says OK (the copy holds
  the VM ID until then). When that read fails it is read again after 1, 2 and 4 seconds, and a guest
  action that meets the copy's name meanwhile answers `409 INCUS_DISK_MOVING` ("the disk move is
  ending"), not 404.
- PegaProx holds a Move Disk in memory: when PegaProx restarts while a guest is shut down for its
  move, the move Incus took still ends, but nobody starts the guest again. Look at where its disk
  is and start it.

Rights: `vm.config` on the guest, `vm.stop` as well with `restart`, and not for a confined caller
(the move stops and starts the guest and rewrites where its disk lives). The audit log has
`vm.disk_moved` with the request user.

### Moving a custom volume to another pool

`POST /api/clusters/<id>/incus/storage-pools/<pool>/volumes/<volume>/move` with `target_pool`,
`project` (`default` when left out) and `node` (the member, for a pool each member has on its own;
left out: the only member with a volume of that name). The operation is the task (`202`). The
storage views have no button for it in this release; it is a call of the API.

- A volume a running guest uses is refused (`409 INCUS_VOLUME_IN_USE`, `in_use` names the guests).
  Incus answers such a move with HTTP 500 "Volume is still in use by running instances", which
  PegaProx answers as the same `409`.
- A stopped guest that has the volume keeps it: Incus points its disk device at the new pool.
  While the move runs, PegaProx attaches the volume to no guest, from its old or its new pool (a
  disk or a CD-ROM: `409 INCUS_VOLUME_MOVING`); Incus would leave that device pointing at the pool
  the move empties. A move of a volume being attached right then is refused (`409
  INCUS_VOLUME_BUSY`). After a lost answer the hold ends with the request.
- A volume of that name on the target pool is refused before anything is sent (`409
  INCUS_VOLUME_EXISTS`).
- A volume with more than 1000 users (guests and profiles) is refused (`409
  INCUS_TOO_MANY_USERS`): PegaProx checks each of them, so it moves no volume past that.
- A lost answer is read back, and nothing is sent again: the volume on the target pool and gone
  from the source pool is moved. Anything else is `504 INCUS_MOVE_UNKNOWN`. When Incus lists a
  volume move that started since, its id is in `operation`: Incus names no volume in it, so it
  may be the move of another volume, and PegaProx does not follow it as the task.

Rights: `storage.config`, not for a confined caller. A caller who is no admin needs `vm.config` on
every guest that uses the volume (`403 INCUS_VOLUME_FOREIGN`, which names none of them; only then
does a running one refuse with its name) and moves no volume a profile uses (that changes the
profile for each of its guests). The audit log has `incus.volume_moved` with the
request user, the volume, the pools and the guests that use it. Another site of the federation
does not relay this route: the move is started at the site that holds the cluster.

## Moving a guest to another cluster (Hypervisor Migration)

Hypervisor Migration (`GET /api/xhm/plan`, `POST /api/xhm/migrate`, the sidebar entry of the same
name) moves a guest to a cluster of another kind, and between two Incus clusters:

| From | To | `vm_type` |
|---|---|---|
| Proxmox VE | Incus | `qemu` (a VM) or `lxc` (a container) |
| Incus | Proxmox VE | `qemu` or `lxc` |
| Incus | another Incus cluster of this PegaProx | `qemu` or `lxc` |

`vm_type` is `qemu` when left out. Both clusters are clusters of this PegaProx; the same Incus
cluster on both sides is refused (`400 XHM_SAME_CLUSTER`: between its members a guest moves with
Migrate). A move between XCP-ng and Incus, and from ESXi to Incus, is not in this release (`400
NOT_ON_INCUS`), and the dialog offers no such pair.

**Only an admin** moves a guest to or from an Incus cluster (`403 INCUS_ADMIN_ONLY`, the rule of the
backup export and import): the copy holds the whole guest. The plan and the start ask this before
they read anything of either cluster. Every other check of Hypervisor Migration holds as well
(`vm.migrate` on the source, `vm.delete` with `remove_source`, access to both clusters, the tenant
quota, which counts a container as a container). A tenant, a confined user and an operator without
the admin role get nothing new here, and for them an Incus cluster is on neither side of the
dialog.

### The dialog

- **The guest.** On a move with an Incus side the list has the stopped VMs and containers of the
  source, each marked as one or the other; the other directions list VMs as before. Between two
  Incus clusters a running guest is listed too: it moves with restart, which the dialog then asks
  for.
- **The plan** (Analyze) gives the guest's CPUs, memory and root disk, what the plan warns of, the
  firmware a VM gets on the target, and what refuses the move whatever is picked (a second disk, a
  device bound to its member): in red, and the move does not start. A plan the server refused is
  said in the dialog, with the disks it names.
- **An Incus target:** the project (`default` unless another is picked), the member, the pool and
  the guest's name there (a host name). Its members, projects, pools and networks are read from
  that cluster as the create wizard reads them; a list that could not be read takes a typed name
  (one the server takes), and the dialog says so. While a list is read, and after, the move starts
  only with what a list that was read holds; a project or pool list read empty takes nothing and
  says so (the server refuses a project or pool the target does not hold).
- **The network of each NIC.** Every NIC gets a network: an Incus network, or a bridge of the target
  node toward Proxmox VE. Two NICs on one bridge of the source are two entries. The move does not
  start before every NIC has one; another member or target node picked maps them again. Between two
  Incus clusters a network of the same name on the target is picked already.
- **A container toward Proxmox VE** goes there as a template first, on the first template storage
  of the node unless another one is picked.
- **What the start must say:** between two Incus clusters, a running guest moves with "Stop it, move
  it and start it again", and a guest whose source is removed takes its backups along with the
  source: the dialog names them, asks for the tick that drops them and sends those names. Toward
  Proxmox VE there is no such tick: a guest with backups moves with its source kept, or once they
  are deleted (the plan warns of them, and a move that removes the source fails before anything is
  made).
- **The list of moves** names each direction, marks a container, and shows the project, member and
  pool of an Incus target. A running move with an Incus side has **Cancel**, which asks it to stop:
  a cancel can come too late (once the source is being removed), so the dialog promises no rollback
  and the result of the move says what happened.

### The start

The fields every direction takes (`source_cluster`, `source_vmid`, `target_cluster`,
`target_storage`, `network_map`, `remove_source`, `start_after`, `vm_name`), and:

- `vm_type`;
- toward Incus: `target_storage` is the pool, `target_project` the project (`default` when left
  out), `target_member` the member, `vm_name` a host name, the values of `network_map` Incus
  networks. Without `target_member`, a move from Proxmox VE goes to the online member with the
  most room on the pool, a move from another Incus cluster to the member Incus picks;
- from Proxmox VE: `source_node`, the node the guest is on;
- toward Proxmox VE: `target_node`, as for every move to Proxmox VE (the OCFS2 fill limit holds as
  well), and for a container `template_storage` (a storage of that node with content `vztmpl`;
  without it the node's first one);
- between two Incus clusters: `restart` (`true` or `false`) and `drop_backups` (the names of the
  backups the plan listed, `true` is refused), where the plan asks for them (`needs`);
- `remove_source` and `start_after` are `true` or `false` (a text is refused: `remove_source`
  destroys the source once the copy stands).

`network_map` has an entry for every NIC, else the move is refused before anything is read or
written. A NIC is named by the bridge or network it is on, or by its place among the NICs (`0`, `1`;
for a Proxmox VE source the number of `netN`); from an Incus source by its device name (`eth0`),
which is what the dialog sends. A map that names one NIC of an Incus source by its device name must
name each one so: a NIC it does not name (one added to the source after the plan) is unmapped and
refused, and gets no other NIC's network, whatever its network is called. Only a map that names no
device goes by the network, then the place. A network the target does not have, a bridge the target
node does not have, and two NICs on one bridge network of Incus (Incus starts no such guest) are
refused the same way.

**One move of a guest at a time.** While a move with an Incus side of a guest runs, a second move
of that guest (any direction) is refused with `409 XHM_SOURCE_BUSY` and the id of the running one,
and while any move of a guest runs, a move of it with an Incus side is refused the same way. Moves
between Proxmox VE, XCP-ng and ESXi run side by side as before.

The record of such a move (`GET /api/xhm/migrations`, `.../<id>` and its live updates) is shown to
admins only. It carries `vm_type`, `target_project` and `target_member` on top of the usual fields.
`POST /api/xhm/migrations/<id>/cancel` (admin) asks a running move with an Incus side to stop: it
takes away what it made so far and ends failed, and the source stays. The other directions have no
cancel (`400 XHM_NO_CANCEL`); a move that has ended answers `409 XHM_ENDED`. Incus cannot stop a
backup or an import it is making: a cancel asked meanwhile takes effect once that operation ended
(the backup is then deleted unread, the imported guest deleted again).

### What moves

- **The root disk only.** A guest with another disk is refused in the plan with the list
  (`XHM_DISKS_REFUSED`, the keys in `disks`): on Proxmox VE a second disk of a VM (`scsi1`,
  `virtio2`, ...), a mount point (`mp0`, ...) or a device passthrough (`dev0`, ...) of a
  container; on Incus an attached custom volume or a host path disk. CD drives (a cloud-init drive
  is one) and ISO disks stay behind, the plan names them.
- **Snapshots** stay behind on a move to or from Proxmox VE (on the source, they go when the
  source is removed). Between two Incus clusters they go along.
- **A running source** is refused (`409 XHM_SOURCE_RUNNING`): stop it first. Between two Incus
  clusters `restart` shuts it down for the move instead.
- **MAC addresses** go along only with `remove_source`; otherwise the new guest gets new ones, as
  two live copies on one network must not share one. Between two Incus clusters the same holds for
  the cloud-init instance id.
- **The name** is the source's (in the characters the target takes), or what `vm_name` says.
- **Carried:** cores (cores times sockets of Proxmox VE), memory, the description, the
  architecture, and the NICs on their mapped networks. A VLAN tag of Proxmox VE is not carried (the
  plan says so). **Not carried** to or from Proxmox VE: unused volumes and passthrough devices (the
  plan lists them; with `remove_source` they go with the source), the agent settings.

### VMs between Proxmox VE and Incus

- **Raw disks only** from Proxmox VE: LVM, LVM-thin, ZFS and raw files. A qcow2 or vmdk image and a
  Ceph RBD image are refused (`XHM_DISK_FORMAT`) with the advice of the move to XCP-ng: Move Disk
  onto an LVM or ZFS storage first, or `qm disk move ... --format raw`. The run asks again on what
  `pvesm path` names then. A VM of an architecture the other side does not run is refused
  (`XHM_ARCH_REFUSED`; Proxmox VE as a target takes x86_64).
- **Firmware.** Incus boots a BIOS guest only with `security.csm=true` and
  `security.secureboot=false` together, and turns secure boot on unless told otherwise. So a
  seabios guest of Proxmox VE gets both keys, an OVMF guest UEFI, with secure boot only where its
  EFI disk has the keys pre-enrolled (`pre-enrolled-keys=1`); a BIOS guest with secure boot on is
  refused (`XHM_FIRMWARE_REFUSED`). The other way, `security.csm` becomes seabios, anything else
  OVMF with an EFI disk (`efitype=4m`) whose keys are pre-enrolled where secure boot was on. The EFI
  variables (the boot entries) and the TPM state stay behind: a UEFI guest boots from the fallback
  path `/EFI/BOOT/BOOTX64.EFI`, or is given its boot entry again.
- **Bus.** Incus has no IDE or SATA bus: the disk is on virtio-scsi there, on Proxmox VE it is
  `scsi0` on `virtio-scsi-single`, and every NIC is virtio. A Windows guest gets a warning (it boots
  only with the virtio drivers installed), and so does a disk that was not on SCSI before (a boot
  loader or `fstab` that names it by device may not find it; a UUID or a label does).
- **From Proxmox VE:** PegaProx reads the size of the disk on the node (`blockdev --getsize64`,
  `stat` for a file) and the disk with `dd` over SSH (the cluster's SSH key or password; SSH
  switched off for the cluster refuses the move). The read starts only once Incus took the import:
  nothing runs on the node while the target still refuses (a name in use, no room where the import
  spools).
- **To Proxmox VE:** PegaProx reads the disk out of the temporary backup as it comes and writes it
  with `dd` onto a raw volume it allocates on the target node (`pvesm alloc --format raw`; an RBD
  image is mapped for the write and unmapped after it). Then it makes the VM with the next free VM
  ID: the copied volume as `scsi0`, the firmware above, the mapped bridges. The OCFS2 fill limit and
  the VM start guard of an OCFS2 datastore hold as for every move to Proxmox VE (a VM whose guard
  could not be set stays, not started).

### Containers between Proxmox VE and Incus

- **Unprivileged containers only**, both ways: a privileged Proxmox VE container (no
  `unprivileged: 1`) or an Incus container with `security.privileged` is refused
  (`XHM_PRIVILEGED_REFUSED`). A Proxmox VE container with an id map of its own (`lxc.idmap`,
  `XHM_IDMAP_REFUSED`), a template (`XHM_TEMPLATE_REFUSED`), a locked one (`XHM_SOURCE_LOCKED`) or
  one of an architecture the other side does not run is refused too.
- **Carried as well:** nesting (`features: nesting=1` on Proxmox VE is `security.nesting=true` on
  Incus, and back). The OS type of Proxmox VE comes from the Incus image's `image.os` (`unmanaged`
  for one Proxmox VE does not know); toward Incus the `ostype` becomes `image.os`. **Not carried:**
  other features (`keyctl`, `fuse`, `mount`, ...), raw LXC keys, the hookscript and the protection
  of a Proxmox VE container. The network inside the guest stays as its root file system has it, and
  so does its host name: neither side writes into the guest on the way. Toward Proxmox VE the
  container is made `unmanaged` and gets its OS type right after: the setup Proxmox VE runs inside
  a container it creates with a known OS type would set the password of root to `*` (none was
  given) and write the host name and the DNS servers. From its first start Proxmox VE does for it
  what it does at each start of a container of that type.
- **From Proxmox VE:** PegaProx runs `vzdump <vmid> --mode stop --compress 0 --stdout` on the node
  over SSH, reads the dump as it comes, checks every entry and compresses the root file system into
  the move's scratch directory on the PegaProx host (below). A dump that stops early (vzdump's exit
  code is not 0) is no root file system: nothing is imported.
- **Owners.** vzdump runs tar inside the container's user namespace, so its dump holds the ids the
  guest sees (0 for its root), and an Incus backup holds those as well: they go as they are. A dump
  that holds the host's ids instead (100000 up) has them taken back to the guest's; an id outside
  the container's map becomes 65534, the nobody the guest sees for it. No owner past 65535 reaches
  either side: toward Proxmox VE, which maps the ids from 100000 up, a file owned past 65535 refuses
  the move before the container is made.
- **To Proxmox VE:** PegaProx writes the root file system as a gzip template
  (`xhm-<id>-<random>.tar.gz`) into the template storage of the target node and creates the
  container from it with `unprivileged=1` on the storage the move names (content `rootdir`). The
  root volume gets what the files take and a quarter more, at the least the size of the root disk
  on Incus. The template storage needs 1 GiB free at the least. The template is deleted once the
  create ended, also when it failed or the move was cancelled; a template name that is taken on the
  node already is never overwritten.

### Between two Incus clusters

The move uses the migration of Incus itself, in pull mode: PegaProx asks the source for a migration
and at once asks the target to create the guest from it. A member of the target dials the source
and copies the guest; no byte of it passes PegaProx. There is no relay through PegaProx in this
release.

- **Reachability.** The target members must reach the source at the address PegaProx uses for the
  source cluster (its host, or the fallback host it is connected to), on the API port (8443). When
  they cannot, the move fails with the error Incus gives (for example `dial tcp
  203.0.113.10:8443: connect: connection refused`), and the source stays as it was.
- **30 seconds.** The source waits 30 seconds for the target to dial in. PegaProx sends the second
  request right after the first and reads nothing in between.
- **What the copy gets:** the profile `default` of the target, the config of the guest as it runs
  (the keys of its profiles included, no `volatile.*` key), its root disk on the pool of the move,
  each NIC on the network the map gives it. Special disks (cloud-init, agent), `tpm`, `proxy` and
  `none` devices go as they are. The copy gets a uuid PegaProx makes for the move and a new VM ID.
- **The member.** `target_member` names the member (sent as `?target=`). A member that is evacuated,
  evacuating, restoring or in maintenance in PegaProx is refused (Incus itself would take it), as
  are an offline one and one of another architecture.
- **Running guests** move with `restart`: shut down cleanly for the move, started again once the copy
  stands when the source stays, and started again when the move fails.
- **Backups.** Incus does not ask about backups here. They stay with a source that stays. A move with
  `remove_source` of a guest with backups is refused with their names (`409 INCUS_HAS_BACKUPS`,
  `backups`) unless `drop_backups` names each of them (the names the plan showed): they go with the
  source. The start reads them before it answers: one made after the plan was read is not among them
  and the start is refused with `409 INCUS_HAS_BACKUPS` and every name, no move is made, and the dialog
  shows that list and asks for the tick again. The move reads them once more before anything is sent.
  A temporary backup
  of a move to another hypervisor (`xhm-...`) refuses the move always.
- **Refused before anything is sent:** a paused guest; a disk besides the root disk (`400
  XHM_DISKS_REFUSED`); a device bound to the hardware of its member (gpu, usb, pci, unix devices:
  `400 XHM_DEVICES_REFUSED`); a config key PegaProx does not write (`raw.*`); a NIC without a network
  or with one the target lacks; a project or pool the target lacks; a name taken in that project; a
  guest protected from deletion when the source is to be removed (`INCUS_PROTECTED`); a source
  member that is not online.
- The plan also lists what the target offers (its projects, pools, members, each with whether it
  takes the guest and why not, and its managed networks) and warns of a proxy device and of what the
  default profile of the target adds.

### The source goes last

With `remove_source`, the source is deleted only once the new guest was read back (running, when the
move started it) and is the one the move made: on Incus by the uuid the import answered or the move
gave it, on Proxmox VE by its name, the mark of the move in its description and the copied volume.
The source must still be the guest that was copied, and stopped: on Proxmox VE its `smbios1`,
`vmgenid`, meta and disks (a disk attached during the copy keeps it; a container: its config), on
Incus its uuid, and an Incus VM or container toward Proxmox VE must have no backups besides the
move's own (a move with `remove_source` of one that has backups fails before anything is made,
whatever `drop_backups` names, and names them: delete them first, or keep the source; the plan warns
of them, and they are read again before the delete). Between two Incus
clusters the backups are read again before the delete as well: one that `drop_backups` did not let
go (a schedule made it during the pull) keeps the source, and the move's warnings name it. A target that does not run, or a source that changed, stays where it is, and the move's log
says why; when the copy cannot be read back between two Incus clusters, nothing is deleted (`504
XHM_MOVE_UNKNOWN`). A Proxmox VE source is destroyed over the API with its unreferenced disks. A
delete whose answer was lost is read back, never sent again.

**What a failed or cancelled move leaves:** nothing it made, while PegaProx runs. A cancel (or a
failure) during the copy frees the partial volume, ends the upload or the Incus migration, deletes
the temporary backup, the template and the scratch directory; once the new guest exists, a cancel
before the source goes deletes it again (stopped first). Once the source is being removed, a cancel
is too late for that move. Where something could not be taken back, the error names it. A lost
answer of Incus is never sent again: on the source of a move between two Incus clusters the
operation it may have made is cancelled (`504 XHM_MOVE_LOST`); on a target the operation or the
guest tells what happened, and when nothing tells, nothing is deleted on either side.

### Through the PegaProx host

A move to or from Proxmox VE goes through the PegaProx host: every byte of the disk or the root file
system passes it, read from one side and sent to the other. Its disk room, its CPU (gzip) and the
bandwidth to both clusters set the pace, and a move of a large guest is a long task.

- **Out of Incus**, PegaProx makes a temporary backup of the stopped guest, `xhm-<id of the move>`:
  the instance only (no snapshots), not optimized, gzip, expiring after 6 hours as a safety net. It
  reads the disk of a VM or the root file system of a container from it as it comes, and deletes it
  once that is read and on every other exit. When the delete does not go through, the task says so
  and the backup expires on its own. When Incus did not answer its create and nothing tells whether
  it was made (`504 INCUS_BACKUP_UNKNOWN`), the move ends, and PegaProx looks for that backup until
  it would expire (6 hours) and deletes it once Incus made it (never while its create runs, nor
  while the list of operations cannot be read). The member needs room for
  that tarball. A move out of Incus
  takes the one export of its admin at a time (`409 INCUS_EXPORT_RUNNING` for a second one), and
  `PEGAPROX_INCUS_EXPORTS_MAX` counts it.
- **Into Incus**, PegaProx writes an instance backup tarball of its own and imports it as a restore
  is imported ([the import](#restore-a-backup-as-a-new-guest-import)): one import per cluster at a
  time, the name held until the guest was checked, the room where Incus spools it, the same checks
  of the new guest (a config PegaProx does not write or a uuid another guest has: it is deleted
  again and the move fails). The new guest gets a uuid of its own (PegaProx sends none), no
  profiles, and the root disk and NICs of the move. It is sent to the chosen member's own address,
  since Incus makes an imported guest on the member that receives the upload. The tarball is
  written in the layout of Incus 7.0: a cluster below 7.0 is refused (`409 XHM_INCUS_TOO_OLD`).
- **The scratch directory** of a move is `/tmp/xhm-<id>-<random>`, made `0700` for the move and
  removed at its end, whatever the end. A container's root file system is always compressed into it
  first, since its length is not known before (it needs 1 GiB and 64 MiB free at the least and is
  read again as it fills; 1 GiB always stays free). A VM disk is compressed into it when that file
  system has room for the whole disk and 1 GiB more; Incus then spools what the disk holds. Without
  that room the disk goes raw, at its whole size, and Incus writes all of it to the member's
  `/var/lib/incus/backups` before it reads a byte of it. On a slow member disk such a write can cost
  the member its cluster heartbeat for minutes (a raw 10 GiB import did in testing), so give the
  PegaProx host the room, or set `storage.backups_volume` on the members. `/tmp` may be a tmpfs:
  then the compressed disk or file system is held in memory, as far as the tmpfs takes it. The
  writes, reads and the sync of that file run beside the requests of PegaProx, not in their way.
- **What a root file system may hold**, both ways: files, directories, links, fifos and of the
  character devices only those a container is given anyway (`null`, `zero`, `full`, `random`,
  `urandom`, `tty`, `console`, `ptmx`, `tun`, `fuse`, and the whiteout `0:0` of an overlay); a block
  device or another device node refuses the move, as do more than 4,194,304 files and links by name
  (`INCUS_TARBALL_REFUSED`). Directories count toward the size cap below, as every byte of the tar
  does.
- `PEGAPROX_INCUS_XHM_MAX_GB` (100 by default, at most 2048) caps the disk of a VM and the tar of a
  container's root file system (`413 INCUS_IMPORT_TOO_LARGE`). A move sends no request body, so
  `PEGAPROX_INCUS_BACKUP_MAX_GB` and the body cap of the app do not apply to it.
- **When PegaProx stops in the middle of a move.** The record of a move is held in memory. A
  restart of PegaProx ends a move where it was, and nothing that ran it takes away what it made:
  the temporary backup on Incus expires after 6 hours, an import Incus is still unpacking keeps its
  stored hold and its guest is checked as a restore's is (one that is refused stays without a VM ID,
  and the audit log says to delete it). A partial volume on the Proxmox VE node, a guest made but
  not started and the template on the node's template storage stay, and are removed by hand. The
  scratch directory on the PegaProx host goes with the restart where PegaProx runs as the shipped
  service (its `/tmp` is private, `PrivateTmp=true`); elsewhere (a container, a start by hand) the
  next move with an Incus side removes it, as it removes every scratch directory whose PegaProx is
  gone (a lock file in it says which are still in use). The template and the scratch directory carry the id of the
  move (`xhm-<id>`), a container or a VM made on Proxmox VE has `(migration <id>)` in its
  description. A move takes back only a guest with that mark: the VM ID was free when the move
  began, nothing holds it during the copy, and a guest someone made under it meanwhile is left
  alone. The source is not removed by a move that did not reach its last step.

The audit log has `xhm.migration.started`, `.completed` and `.failed` with the user who started the
move and the address the request came from (for every direction), and
`xhm.migration.cancel_requested` with who asked.

The migration between clusters (`/api/cross-cluster-migrate`, its preflight) and the one between
sites (`/api/federation/migrate`) refuse an Incus guest with `400 NOT_ON_INCUS`, and the answer
names Hypervisor Migration.

## Maintenance of a member

Maintenance of an Incus member is an evacuation by Incus (`POST
/1.0/cluster/members/<member>/state`), from the wrench of a node card (Modern), the Actions
menu of the member page and the tree menu (Corporate Redesigned) or the host menu (Cloud).
PegaProx runs no what-if for it; the dialog shows the capacity preview of the other members
(`.../maintenance-preview`, a hint: Incus picks the targets itself) and offers the evacuation
mode:

- without a mode, each guest follows its own `cluster.evacuate` (auto unless set);
- `auto`, `live-migrate`, `migrate`, `stop`, `stateful-stop` or `force-stop` for all of them
  (`refresh-migrate` is not offered; another value is a `400 INCUS_BAD_MODE`);
- "Do not evacuate" (`skip_evacuation`): the member is in maintenance in PegaProx only. Incus is
  not asked, the member stays online there and may get new guests. This mark lives in memory
  and does not survive a restart of PegaProx.

PegaProx refuses before anything is sent, and the member does not show as in maintenance
(`409` with the code), when it is the last online member (a member PegaProx is evacuating at
the same moment does not count as online), when Incus is evacuating or restoring it already,
when it is offline, or when a guest Incus would move has backups: Incus moves that guest off, but
its restore would not bring it back. Delete the backups first, or evacuate with mode `stop`. The
guests of the member are read for this at that moment, not from the last refresh. A member Incus
shows as evacuated already is registered as it is, nothing is sent again.

The counters come from the guests once the evacuation has ended:

- **Moved:** the guests no longer on the member that run again where Incus put them.
- **Failed:** each running guest still there. Incus stops a guest in place when it cannot move
  it (a device bound to the member, no member to go to) and still reports the evacuation as a
  success; PegaProx shows it as `completed_with_errors`. A guest Incus moved and could not start
  on its new member is failed too, with Incus' reason: a running guest of another project with
  the same name on that member and network keeps it from starting ("Instance DNS name already
  used on network"), and Incus does not look at that when it picks the member. The evacuation
  then fails, and that guest stays stopped where it is, also after the exit.
- **Not counted:** the guests that stop by the mode or their `cluster.evacuate`; the task notes
  how many.

A failed evacuation puts the member back online in Incus; the guests that moved stay moved, and
leaving maintenance brings them back. There is no cancel of an evacuation under way: Incus
offers none.

Leaving maintenance (`DELETE .../maintenance`, or `PUT` with `enable: false`) restores the
member in full: the guests that left come back and the ones the evacuation stopped start again.
With `restore_mode=skip` ("Leave the guests where they are", in the body or the query string)
the member takes guests again and nothing moves or starts. This differs from Proxmox VE, whose
exit moves nothing back. An exit while the evacuation still runs, or one Incus refuses, is a
`409 INCUS_NOT_RESTORED` with the reason. A restore that fails (a guest got a backup in the
meantime, say) leaves the member evacuated, and the task names the guests that did not come
back.

A member evacuated with `incus cluster evacuate` shows as in maintenance, also after a restart of
PegaProx, and one restored with `incus cluster restore` leaves it. `.../maintenance-plan`
answers `supported: false` (no templates, no HA rules).

`enable` of `PUT .../maintenance` is true or false: anything else (the string "false", 0) is a
400 and evacuates nothing. On the node card, guests Incus could not move are said as stopped by
Incus on the member, not as guests a reboot will stop.

## Healing

Incus heals a cluster itself, not PegaProx: once a member has been down for
`cluster.healing_threshold` seconds, Incus evacuates it. Only a guest whose root disk is on a
**remote** pool (a driver Incus reports as remote, Ceph or LVM cluster for example) comes
back on another member, cold, and is started there if it ran. A guest on a local pool stays
where it is: its disk is on the member that is down. Incus decides per guest when it heals:
a guest with `cluster.evacuate=stop`, or one with a device bound to its member, is not moved
either.

PegaProx shows what Incus does and sets the threshold. The HA of PegaProx for Proxmox VE
(fencing, quorum, self-fence, the recovery worker, the HA groups) does not run on an Incus
cluster, and its routes (enable, disable, the HA config) answer `NOT_ON_INCUS`.

The **Healing** card is in the Settings tab of an Incus cluster (Modern, Corporate
Redesigned); Cloud shows it as its High Availability page, and the Datacenter summary of
Corporate Redesigned has one line of it next to the quorum (an Incus cluster has none). It
reads the healing status, `GET /api/clusters/<id>/ha/status` (also `.../ha`):

| Field | What it is |
|---|---|
| `enabled` | Healing is on: the threshold is above 0 on a cluster (a standalone server never heals). The card and the Datacenter line say on or off by it; by the threshold only for a status without it. |
| `healing_threshold` | `cluster.healing_threshold` as set, in seconds. 0 is off. |
| `effective_threshold` | What Incus waits: a threshold below `cluster.offline_threshold` is raised to it. |
| `offline_threshold` | `cluster.offline_threshold` (20 s unless set): when Incus takes a member for down. |
| `remote_pools` | The pools a healing can bring guests back from. |
| `protected_vms` | The guests whose root disk is on a remote pool. `null` with `protected_error` when a volume list failed. |
| `nodes` | Each member: online or offline, its Incus status, its guests and how many of them are on a remote pool. A confined user gets the members their guests run on, with their own guests counted. |
| `recovery_in_progress` | The members Incus heals right now (down and Evacuating). |
| `healed` | The members Incus healed that wait for a restore: Evacuated, and named by the `cluster-member-healed` event, or down while a heal operation was in the operation list in the last 15 minutes (without the event stream). Each has `healed: true` in `nodes`. A confined user gets the members their guests run on. |
| `rebalance` | Incus' own balancer (`cluster.rebalance.*`, see [The balancer](#the-balancer)). |
| `warnings` | No remote pool while healing is on; a threshold below the offline threshold. |

A member Incus healed while it is still down is listed as Evacuated by Incus, and PegaProx shows
it offline until it answers again; it stays Evacuated until it is restored
(`incus cluster restore <member>`). On local pools a heal moves no guest and goes from Evacuating
to Evacuated at once, so `recovery_in_progress` is mostly empty: the card and the Datacenter line
say "Healed by Incus, restore it once it is back" with the members of `healed` instead, until the
restore. A member an admin evacuated is not listed there.

`protected_vms` counts every guest on a remote pool: PegaProx cannot tell `cluster.evacuate`
without reading each guest, so a guest that has it set to `stop` is counted too. A status
PegaProx could not read is an error (`502` or `503`), and the card shows it as not read,
never as "healing off". A certificate restricted to projects sees no cluster settings: the
status answers `409 INCUS_RESTRICTED`.

**Setting the threshold** (`PUT /api/clusters/<id>/incus/healing`, body
`{"healing_threshold": <seconds>, "accept_local": false}`) is an admin's, with `ha.config`.
0 switches healing off; at most 604800 (a week).

- Without a remote pool PegaProx refuses a threshold above 0 (`409 INCUS_NO_REMOTE_POOL`):
  Incus would evacuate a member that stays down and bring none of its guests back.
  `accept_local: true` sets it anyway, and the answer says so; the card saves it only once
  "Turn it on without a remote pool" is ticked.
- PegaProx reads the cluster settings and sends only this key, with the ETag of that read
  (`If-Match`). If someone changed the settings in between, PegaProx reads them again and
  sends once more; a second change in between is a `409 INCUS_CHANGED`. Other keys are
  never written back.
- If Incus does not answer, PegaProx reads the setting back and never sends it twice: set
  (`200`) or not set (`502 INCUS_LOST`), or `504` when it cannot be read either.

Not in this release: setting `cluster.offline_threshold` and `cluster.evacuate` of a guest.
The healing itself needs shared storage, which the test lab of this release does not have: it
is untested there.

## The balancer

PegaProx balances an Incus cluster as it balances a Proxmox VE cluster: when the scores (CPU %
plus RAM %) of the busiest and the lightest member are more than the migration threshold
plus the tolerance apart, it moves one guest from the busiest to the lightest. Its card is in
the Settings tab of the cluster, with *Balance now* and the members and VMs excluded from
balancing; its moves and dry-run proposals are in the balancer history
(`GET /api/clusters/<id>/balance-history`). On Incus:

- **Only running VMs with `migration.stateful=true` move, and only live.** A container is
  never balanced, nor a VM that would have to stop. A disk on a local pool goes along: Incus
  copies it to the new member while the VM runs, which takes as long as the disk is big. The
  proposal and the log name the disks that are copied. The move reads the VM once more as it
  is sent: one that stopped or left its member since the check is not moved (`INCUS_NOT_LIVE`,
  a failed row), and a dry run switched on while a check reads its candidates holds for that
  check as well.
- **Dry run is on** for every Incus cluster until an admin turns it off. A dry run writes its
  proposal into the balancer history (status `dry_run`) and the log, and moves nothing.
  `auto_migrate` has to be on as well for the checks of the loop; *Balance now* runs one
  check whatever `auto_migrate` says, still honours the dry run, and shows the answer of the
  server.
- **One move at a time.** A check waits until the last move of the balancer has ended, two
  hours at most: a move that runs longer no longer holds the next check. Its history row
  (success or failed) is written once Incus says how it ended, also after those two hours.
  That wait is held by the instance that sent the move: after a restart or a change of leader
  the move of before has no row, and the next check does not wait for it. A check of the
  loop runs beside the refresh of the cluster, one at a time, so a member slow to answer it
  does not hold the guest list.
- A move is made only when it brings the two members closer and does not make the target
  the busier one by more than the threshold.

A guest is never moved when:

- it has a backup (Incus moves no guest that has one), or a device that does not move along;
- it is excluded from balancing, or was moved by the balancer within the cooldown;
- its project was not read for a while (its state is not known);

and no guest is moved:

- to or from a member in maintenance (in Incus or in PegaProx), being updated, or excluded
  from balancing, asked again right before the move is sent: a maintenance (also one without
  evacuation), an update or an exclusion that came while a check read its candidates holds as
  well. A move an admin starts by hand is not held by this;
- while the load of a member was not read (PegaProx does not move on a guess);
- while Incus balances the cluster itself: `cluster.rebalance.interval` above 0, or
  `cluster.rebalance.threshold` set (Incus' balancer runs once the interval is above 0).
  *Balance now* answers `409 INCUS_SELF_BALANCING` then. Unset them to leave the balancing to
  PegaProx;
- with a certificate restricted to projects (Incus lets it pick no member), or on a
  standalone server;
- on a standby instance of PegaProx, or without the federation lease on an enrolled cluster.

The settings an Incus cluster takes (the cluster settings, `PATCH /api/clusters/<id>/config`):
`enabled`, `auto_migrate`, `dry_run`, `migration_threshold` (1 to 100), `migration_tolerance`
(0 to 100), `migration_cooldown`, `check_interval` and `excluded_nodes`. The switches take
`true` or `false` only. The card offers the switches, the threshold and the check interval,
and counts a setting as saved only where the server's answer names it; otherwise the switch
goes back and the page says so. Container balancing, local-disk balancing, the predictive
balancer, the score weights and the excluded pools are not offered on Incus.

Not in this release: balancing containers, the predictive balancer, affinity rules and `plb_`
tags, and the cross-cluster balancer.

## SSH to the members

The API of Incus has no packages, no reboot and no log of a member. For these PegaProx logs in
to the member over SSH with the key stored for the cluster, as its SSH user (`ssh_user`, root
when none is set):

- The key is set in Re-configure or the settings of the cluster (`ssh_key`: a private key in
  PEM or OpenSSH form, Ed25519, ECDSA or RSA, without a passphrase, at most 16 KiB). An empty
  field keeps the stored key, `ssh_key_remove: true` takes it away (both at once is a `400`).
  It is never read back: the settings, the export and the audit log say whether one is stored,
  not what it is. Without a key the routes below answer `409 INCUS_NO_SSH_KEY` and dial nothing.
- There is no password login. A user other than root runs what needs root with `sudo -n`, so
  it needs sudo without a password (the Debian cloud images give their default user that).
  `apt-get` runs under `env` and `timeout` (for its environment and its time limit), so a sudo
  rule for single commands has to allow `/usr/bin/env` next to `journalctl` and `systemctl`,
  which is as much as root. A sudo that asks for a password is refused at once
  (`409 INCUS_SSH_SUDO`).
- The address is the one Incus names for the member, the port the cluster's SSH port or the
  member's own in the node endpoints. A member Incus reports at a link-local or metadata
  address is not dialled, nor at a loopback address unless the cluster was added at one.
- The host key is pinned on the first login (`config/.ssh_known_hosts`, as for Proxmox VE
  nodes); a changed key is refused before any credential goes out (`502 INCUS_SSH_HOST_KEY`).
  With `PEGAPROX_SSH_STRICT_HOST_KEYS=1`, and on a standby, an unknown key is refused too. SSH
  switched off for the cluster, or a paused cluster, dials nothing.

**Re-pin SSH host keys** (the cluster menu; `POST /api/clusters/<id>/ssh/repin-host-keys`,
`cluster.config`, not for a confined user) is for a member whose host key changed (a reinstall, CIS
hardening). It drops the pins of the addresses PegaProx dials the members at, each on its SSH port,
and of the cluster's host; the next connection pins the new keys.
- Only the pin of each address on the port a member is dialled at goes: a pin of the same host on
  another port, plain or hashed, stays. A line of the pin file that names other hosts beside it
  (`198.51.100.9,[198.51.100.9]:2222 ...`) keeps them with its key; only that name leaves it.
- The addresses come from Incus' member list, never from the request. While the members are not
  read, nothing is dropped. A pin file that could not be read or rewritten (a `config/` directory
  PegaProx may not enter included) is a `500`, and no pin counts as dropped.
- A member PegaProx does not dial (a link-local or metadata address) is listed as `skipped`.
- A host another cluster dials too keeps its pin unless the caller could re-pin that cluster as
  well (it reaches it, and no pool or VM grant confines it there), as on Proxmox VE, an IPv6 host the
  same with or without its brackets. Another Incus cluster whose members are not read, or that is
  not connected, counts as one that may dial every host of this cluster: its pins stay unless the
  caller could re-pin that cluster too.
- A re-pin of a Proxmox VE cluster and the delete of a cluster keep, by the same rule, the pins of
  the hosts an Incus cluster dials its members at. Of a Proxmox VE cluster PegaProx counts its host,
  its node endpoints and the node addresses it resolved since its start.
- Where a member is comes from Incus: a host it names that PegaProx dials over SSH as a backup
  server, an ESXi server or a QNetd host keeps that server's pin, for every caller. While the QNetd
  hosts cannot be read, nothing is dropped (`500`). A delete of the cluster keeps those pins as well.
  `kept` counts every host that keeps its pin; the audit row is `cluster.ssh_host_keys_repinned`.
- In the default mode the next connection learns the new key. With `PEGAPROX_SSH_STRICT_HOST_KEYS=1`
  (and on a standby) an unknown key is refused, so after the re-pin the member is not reached until
  its key is known: check the new key on the member (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`)
  and add its line to `config/.ssh_known_hosts` (`ssh-keyscan -p <port> <address>`, compared with that
  fingerprint before it goes in).

## Updates of members

The update manager of an Incus cluster is in its Settings (Modern), its Updates tab
(Corporate Redesigned) and the Update Manager page (Cloud).

- **The package list** of a member is what `apt-get -s dist-upgrade` would install (Package,
  OldVersion, Version, Origin, Section as the suite, Arch). The refresh (`POST
  .../nodes/<member>/apt/refresh`) is `apt-get update` and is over when it answers. A mirror
  that does not answer is an error (`502 INCUS_APT_FAILED`); an `apt-get update` that has not
  ended after 135 seconds (a member without internet waits minutes on DNS) is ended on the
  member as well, so it holds no lock for the next one. Until a refresh goes through
  the list of that member reads as not read, never as up to date. A member without apt-get is
  refused (`409 INCUS_NOT_APT`).
- **The update check** (`POST .../updates/check`) runs on every member; one whose list could
  not be read counts as a failed check (`count: -1`), never as up to date.
- **One member** in maintenance (or with `force`) is updated from its node card or Actions menu
  (`POST .../nodes/<member>/update`): `apt-get update`, then `apt-get -y dist-upgrade`, keeping
  changed config files. With `reboot` it is rebooted when it asks for one
  (`/run/reboot-required` or needrestart) or cannot tell (no needrestart), as on Proxmox VE. The
  reboot counts as done only once the member answers with a new boot id and Incus serves it
  again; an uptime alone proves nothing. The update waits 10 minutes for that, or the reboot
  timeout of the rolling update it is part of. The node watcher is told when the reboot command
  went out, so the member is reported as rebooting for an update, not as down.
- Unlike on Proxmox VE, the update does not take the member out of maintenance: the exit is a
  restore, made by the admin or by the rolling update. PegaProx never stops incus on a member.
  While an update of the member runs, its exit is refused: its last commands and its reboot
  would come after the guests are back. A rolling update that gives up on an update (its
  timeout, a cancel) has it send nothing after the command that runs, and restores the member
  once the update ended; the cancel of a run that no worker follows (after a restart) does not
  wait for it, the member stays in maintenance until then.
- **The rolling update** evacuates each member, updates it, reboots it when asked, restores it
  and waits for the restore before it goes to the next member. A member whose list could not be
  read is not skipped as up to date. It has no local-disk option, no Ceph gate, no OCFS2 step
  and no Proxmox VE HA step. A member left in maintenance at its end is named with `incus
  cluster restore <member>`. Update schedules work as on Proxmox VE.
- The node status of a member carries its update task as on Proxmox VE: the node card shows the
  phase of the update, its last lines and why it failed. The update question of a member
  (Corporate Redesigned) reads the member's own update list (`GET .../nodes/<member>/apt/updates`):
  the count, and a kernel among them ticks the reboot.

## System log and shell of a member

- **Syslog** (`GET .../nodes/<member>/syslog?limit=&start=`, a Syslog tab in the member views)
  is the journal of the member (`journalctl -o short-iso`), newest line first, at most 5000
  lines. A journal that could not be read (no SSH, a changed host key, sudo refused) is an error
  with its reason and a retry, not an empty log.
- **Shell** (a Shell tab of the member dialog and the member page) is the node shell of Proxmox
  VE: it logs in over SSH at the member's address with the login you type.
- Both take a member only: a name that is no member is a `404` and dials nothing.

## DNS, hosts and time of a member

The **System** tab of a member reads and changes its DNS servers, its hosts file and its timezone
over SSH, with the stored key and the rules of "SSH to the members". The routes are those of a
Proxmox VE node: `GET` and `PUT .../nodes/<member>/dns`, `GET` and `POST .../hosts`, `GET` and
`PUT .../time`, with `node.view` to read and `node.network` to change. A user confined to some
guests or a project gets none of them (`403`), the time read included (on Proxmox VE that one is
open on the nodes their guests run on). A name that is no member is a `404` and dials nothing.

**In the web UI.** The tab is in Modern (and in Cloud, under Hosts > Manage host) and in Corporate
Redesigned, next to Network. A Proxmox VE or XCP-ng node keeps its own System tab (or Configure in
Corporate Redesigned) as it was. The tab reads the three parts when it opens and on Refresh, each
on its own card, never on a timer. A read that failed shows its reason and code with Retry and no
value: no empty list of servers, no empty file, no UTC.

**What is read.**

- **DNS:** the first three `nameserver` lines and the search domains of `/etc/resolv.conf` (as
  `dns1`-`dns3` and `search`), and who owns the file (`manager`, in words `manager_text`).
- **Hosts:** the whole `/etc/hosts`, with its size and whether cloud-init writes it at boot.
- **Time:** the timezone, the member's local time and UTC time, and whether NTP is on and the clock
  synchronized, from `timedatectl show`. A value the member did not report says so (`null`), a
  member without a timezone says that (an empty `timezone`), never UTC.
- A file over 64 KiB is not shown (`409 INCUS_FILE_TOO_LARGE`). A read that failed is an error with
  its reason and code (`409`, `502`, `503`).

**Who owns resolv.conf.** PegaProx writes `/etc/resolv.conf` only where it is a plain file no manager
owns. It does not write it, and the card has no Edit, where:

- the file is a link, as the stub of systemd-resolved on many cloud images (the card then shows
  `127.0.0.53`, and says that this is the local stub of systemd-resolved);
- the file was generated by NetworkManager, systemd-resolved, resolvconf, openresolv or dhcpcd (its
  header says so), or cloud-init manages it (`manage_resolv_conf`, also as a quoted key, true, yes,
  on or 1);
- NetworkManager runs on the member, netplan has a configuration in `/etc/netplan`, a `resolvconf`
  program is installed, or a DHCP client of the member runs (`dhclient` or `dhcpcd`: they write the
  servers of each lease into the file; one in a container of the member does not count);
- one of these could not be read (`unknown`): what PegaProx cannot rule out counts as a manager. That
  is also a `manage_resolv_conf` line in a form PegaProx does not read or with a value that is neither
  true nor false, a config with more lines of these keys than PegaProx reads, and processes of root the
  login may not see (`/proc` mounted with `hidepid`). A config of cloud-init, or `cloud.cfg.d`, the SSH
  login may not read (an installer leaves some `0600`) is read once more as root with `sudo -n`, the
  lines of `manage_resolv_conf` and `manage_etc_hosts` only.

A change there is refused with `409 INCUS_DNS_MANAGED`, which names the manager (`manager` is its kind,
as the read has it). The command that writes checks the managers once more, right before it compares
the file and renames over it. Change the DNS servers
where the manager keeps them, in the member's network configuration. PegaProx never edits a network
configuration (netplan, systemd-networkd, ifupdown, NetworkManager): the bridges and NICs of a member
carry the traffic of the cluster.

**What a change does.**

- **DNS** replaces the `nameserver`, `search` and `domain` lines and keeps the rest of the file
  (comments, `options`). At least one and at most three servers, IPv4 or IPv6 addresses without a
  zone; up to six search domains, at most 256 characters.
- **Hosts** replaces the whole file (UTF-8, at most 64 KiB, no control character but tab and newline,
  lines of at most 4096 characters). A link or a file that is not a regular one is not written (`409
  INCUS_FILE_LINK`), and the card says why. A file that is no UTF-8 is shown, with a placeholder for
  each byte that cannot be shown, and not written (`409 INCUS_FILE_NOT_UTF8`): saving that text would
  replace those bytes. Where cloud-init manages the file (`manage_etc_hosts`, or
  its header in the file), the card warns that a change may be put back at the next boot and names
  the file that says so: cloud-init writes it from its template (`/etc/cloud/templates/hosts.*.tmpl`),
  so a lasting change belongs there. Where that could not be read, the card says so.
- **Time** sets the timezone only: `UTC` or `Area/City`, as `Europe/Vienna`, a zone the member has
  under `/usr/share/zoneinfo` (else `409 INCUS_NO_ZONE`), set with `timedatectl set-timezone`. The
  clock itself is never set; NTP keeps it.
- The page refuses what the server would refuse before anything is sent, and only one change at a time
  goes out from a card.

**Bound to what was shown.** Every read gives a digest of what it read, and a change goes with the
digest of the read the editor was opened on. One without is refused (`400 INCUS_DIGEST_REQUIRED`).
One made after the member changed the file (or the zone) is refused (`409 INCUS_CHANGED`): by the read
PegaProx makes before it sends the change, and once more on the member, in the command that writes.
Nothing is saved, the card keeps what you typed so you can copy it, and **Read again** shows the file
as it is now. In Modern, a Refresh while the editor is open that finds another digest says the same at
once. Two changes of one file of one member do not run at once (`409 INCUS_SYSTEM_BUSY`).

On the member, the compare and the rename are milliseconds apart in one command. A change another
program makes to the file inside that window (an editor, a DHCP client that was not running when
PegaProx checked) is replaced by PegaProx's: no lock of PegaProx binds another program. The rename is
onto the path itself, so a directory that took the place of the file makes the change fail with
nothing replaced (`502 INCUS_WRITE_FAILED`).

**A lost answer.** When the member's answer to a change is lost, PegaProx reads the file (or the zone)
back once the member's own time limit of the change has passed (about 20 seconds after the change was
handed to the member) and never sends it
again: as changed, it is done (`read_back: true`, and the card says the change was confirmed by the
read back); as before, it is `502 INCUS_WRITE_LOST`; anything else, or a read that fails too, is `504
INCUS_WRITE_UNKNOWN`. The card then says the outcome is not known, closes the editor and reads the
member again; load it before another change. After a lost answer that did not read back as done,
another change of that file waits a minute (`409 INCUS_SYSTEM_BUSY`). A change that never reached the
member (no SSH connection, or its session on the connection did not open) is said as such and nothing
is read back. A change that was not needed sends nothing and says so (`changed: false`).

**Who may change it.** The Edit buttons are there for whoever holds `node.network`, on a PegaProx that
is not a read-only standby. Everyone else who sees the member reads the cards. The changes run as
root: a login other than root needs `sudo -n` for `/usr/bin/timeout` (it runs `sh` under a time limit
of the member's own), which is as much as root. A sudo that asks for a password is refused (`409
INCUS_SSH_SUDO`).

**Audit.** `incus.node.dns_changed` (old and new servers and search domains),
`incus.node.hosts_changed` (sizes and digests, never the text) and `incus.node.timezone_changed` (old
and new zone), each with the request user; `incus.node.dns_change_unknown`,
`incus.node.hosts_change_unknown` and `incus.node.timezone_change_unknown` for an outcome that is not
known. A refusal and a change that was not needed write no row.

| Code | Why |
|---|---|
| `INCUS_DNS_MANAGED` (409) | A manager owns `/etc/resolv.conf`; the text names it. |
| `INCUS_CHANGED` (409) | The file or the zone changed since it was loaded: load it again. |
| `INCUS_FILE_LINK` (409) | The file is a link or no regular file. |
| `INCUS_FILE_NOT_UTF8` (409) | `/etc/hosts` is no UTF-8: it is shown, not written. |
| `INCUS_FILE_TOO_LARGE` (409) | The file is over 64 KiB. |
| `INCUS_NO_ZONE` (409) | The member has no such zone under `/usr/share/zoneinfo`. |
| `INCUS_SYSTEM_BUSY` (409) | Another change of that file runs, or a lost one is not settled yet. |
| `INCUS_DIGEST_REQUIRED` (400) | A change without the digest of a read. |
| `INCUS_BAD_REQUEST` (400) | A field is not valid (`field` names it). |
| `INCUS_SYSTEM_UNREAD` (502) | The member answered, but the file or `timedatectl` could not be read. |
| `INCUS_WRITE_FAILED` (502) | Nothing was replaced. |
| `INCUS_WRITE_LOST` (502) | The answer was lost, and the read back shows the file as before. |
| `INCUS_WRITE_UNKNOWN` (504) | The answer was lost, and the outcome is not known. |

The SSH codes are those of "SSH to the members" (`INCUS_NO_SSH_KEY`, `INCUS_SSH_HOST_KEY`,
`INCUS_SSH_SUDO` and the others); their texts name neither the SSH login nor an address of the member.

## Backups

Incus keeps the backups of a guest with the guest itself, on its member. There is no storage
to pick and no backup job: the Backups tab of a guest (the guest view in Corporate Redesigned,
the configuration dialog in Modern and Cloud) lists, makes and deletes the backups Incus has of
it.

- `GET .../vms/<node>/<type>/<vmid>/backups` lists them newest first, in the rows of the Proxmox
  VE list: `volid` is the name, `ctime` when it was made, `expires_at` when Incus deletes it
  (Unix seconds, `null` for never), `instance_only` and `optimized_storage`. Incus says no size,
  so `size` is `null`. A list Incus did not answer is an error, never an empty list.
- `POST .../backups/create` takes `name` (letters, digits, `.`, `-` and `_`; without one PegaProx
  names it `backup<n>` after the highest one), `expires_in` (seconds, 3600 to 366 days, 7 days by
  default; the dialog offers 1 to 90 days), `instance_only` (no snapshots) and `optimized` (only
  on a btrfs or zfs pool; elsewhere Incus makes a plain one and the answer says so). A `storage`
  is taken and ignored, and the answer says that too. A project with `restricted.backups=block`
  is a `403 INCUS_BACKUPS_BLOCKED`, a name in use a `409 INCUS_BACKUP_EXISTS`.
- `DELETE .../backups/<name>` deletes one.
- A lost answer is read back by the name of the backup and its operation; nothing is sent
  twice. When nothing tells whether it was made, the answer is `504 INCUS_BACKUP_UNKNOWN`: look
  at the list before you try again.
- A backup task of Settings (scheduled tasks, made by an admin) runs as the scheduler; its
  backup expires after 3 days.

A backup name follows the rule of Incus: 1 to 64 characters with a letter or digit at both
ends, no blanks and none of `` $ ? & + " ' ` * / ``; PegaProx also leaves out `%`, `#` and `\`,
which it puts into no path. The list, the create, the delete and the export use this one rule,
so a backup made with the CLI (`nightly:1`, `pre@upgrade`) is listed and can be deleted and
exported.

**Incus moves no guest that has a backup**: a migration of it is refused, and the restore after
an evacuation leaves it where the evacuation moved it. Delete the backups (or let them expire)
before a guest has to move. A move of its root disk to another pool **deletes** its backups:
[Move Disk](#move-disk-of-an-incus-guest) names them and moves only once you said they may go,
and so does a move to another Incus cluster that removes the source.

### Download a backup (export)

`GET /api/clusters/<id>/incus/vms/<vmid>/backups/<name>/export`, admins only. The tarball goes
to the browser as Incus sends it, never held in PegaProx's memory, as
`incus-<vmid>-<guest>-<backup>.tar.gz` (the ending follows the compression Incus used). It is
the file `incus export` writes and `incus import` takes.

- One download per user at a time (`409 INCUS_EXPORT_RUNNING`), `PEGAPROX_INCUS_EXPORTS_MAX` at
  once (4 by default, `429 INCUS_EXPORTS_BUSY`).
- A download that gets nothing from Incus for 60 seconds, or takes longer than its size allows
  (2 MiB/s, at least 5 minutes, at most 6 hours), ends short: the browser reports it as failed,
  it is never a whole file.
- The download is never longer than the length Incus says for the tarball. A tarball Incus sends
  without a length stops at what an import takes (`PEGAPROX_INCUS_BACKUP_MAX_GB`, 32 GiB by
  default): the download then ends short of a whole tarball.
- On an HA standby that serves no users it is refused (`409 HA_STANDBY`).
- The file name has plain characters only. A refusal (one export per user, four at once, a
  standby) is said in the page with its reason.

### Restore a backup as a new guest (import)

`POST /api/clusters/<id>/incus/backups/upload?name=<guest>&node=<member>[&project=<p>][&storage=<pool>]`,
admins only. The body is the tarball as it is (`Content-Type: application/octet-stream`, which
this route alone takes) with its `Content-Length`. The guest is made on the member named by
`node`: Incus puts an import on the member that receives it, so PegaProx sends it to that
member's own address. Without `storage` it goes to the pool of the root disk of the project's
default profile. The dialog takes the name from the file name until you type one.

Refused before a byte of the body is read: no length (`411`), more than
`PEGAPROX_INCUS_BACKUP_MAX_GB` (32 GiB by default, at most 100; `413 INCUS_IMPORT_TOO_LARGE`),
another import on the cluster (`409 INCUS_IMPORT_RUNNING`, one at a time), a name in use (`409
INCUS_NAME_TAKEN`), a member in maintenance (`409 INCUS_MEMBER_EVACUATED`), too little room where
Incus puts the import (`507 INCUS_NO_SPACE`, the text names the place). An upload that breaks off,
or sends nothing for 60 seconds, makes no guest.

Incus writes the whole tarball to `/var/lib/incus/backups` on the member first and reads it only
then, so that place needs the size of the file, and the pool needs the size of the guest. That
place is the volume of `storage.backups_volume` when the member has one, else the member's own
root file system, which PegaProx reads with `df` over SSH. A `dir` pool on that same file system
needs both. When PegaProx cannot read that place (no SSH key stored for the cluster, SSH switched
off, the member does not answer), the import is refused (`409 INCUS_SPOOL_UNCHECKED`): store the
SSH key (Re-configure > SSH) or set `storage.backups_volume` of the member. Earlier releases asked
for twice the size on the pool, which let an import through to a member whose root file system was
full.

The guest keeps what the backup holds: its uuid, its MAC addresses and its config. Once Incus
made it, PegaProx checks it as a create of yours: a config PegaProx does not write (`raw.*`) or
a uuid another guest of the cluster has makes PegaProx delete it again before anyone starts it
(the task says why). Until that check said the guest stays, its task shows as running and the
guest gets no VM ID, so it cannot be started from PegaProx; one PegaProx refused and could not
delete keeps no VM ID either, and the task says to delete it by hand. The uuid is checked against
the guests as Incus lists them at that moment, also one renamed outside PegaProx. On Incus 7.0.2
a backup imported next to the guest it was made of keeps
that guest's uuid and is deleted for it: import it under the name of a guest that is gone, or
delete the original first. A guest restored this way after its original was deleted outside
PegaProx gets the VM ID the original had. The check runs when the import operation ends. The
hold on such a guest is stored (with its name and who imported it, nothing secret) and goes to a
standby with the configuration: when PegaProx restarts, or the cluster is re-configured or paused,
before the check ran, the guest still gets no VM ID, and PegaProx checks it once Incus has
unpacked it. Then it is not deleted: one that is refused stays without a VM ID, and the audit log
(`backup.import_refused`) says to delete it by hand. A hold goes when a guest list no longer has
that guest.

One import per cluster lasts until Incus unpacked the tarball and its guest was checked (Incus' own operations are
asked as well, so a re-configure or a restart of PegaProx in between takes no second one), not only
while the file is uploaded: a second import meanwhile is a `409 INCUS_IMPORT_RUNNING` with the
task of the first. An answer Incus gives before it read the whole body (a member evacuated since
the list was read, a name it refuses) is said with Incus' reason, not as a cut upload. The import
dialog offers every online member of the cluster, and the Storage pools page of an Incus cluster
has "Import backup" for an admin, for a cluster with no guest yet. The dialog says what an import
takes (32 GB by default; `PEGAPROX_INCUS_BACKUP_MAX_GB` lowers or raises that, never above 100
GB): a file over 100 GB is not sent, one over 32 GB is warned of.

## Scheduled actions

Scheduled start, stop, shutdown and reboot run on Incus clusters, and so do the scheduled
tasks start, stop, shutdown, restart and snapshot. Each goes through the same checks as the
buttons, and Incus shows the result as a task. A stop is a hard stop and a shutdown waits for
the guest. A scheduled snapshot of `/api/schedules` is made for the schedule's creator,
checked again at run time; a snapshot task of Settings (made by an admin only) runs as an
admin. A backup task of Settings runs as the scheduler too, and its backup expires after 3
days ([Backups](#backups)).

## Alerts and the warnings of Incus

Threshold alerts and node down work as described above. Of the event rules (one alert when a
condition starts, one all-clear when it ends) these work on an Incus cluster:

- **Failed tasks** (`task_failed`) and **restart loops** (`restart_loop`) read the operations of
  Incus as PegaProx holds them: the ones PegaProx started (kept 30 minutes after they ended) and the
  cluster's others as PegaProx last listed them (every 8 seconds). A backup is `vzdump`, a start
  `qmstart` or `vzstart`, a restart `qmreboot` or `vzreboot`, as on Proxmox VE, and the alert shows
  the error Incus gave.
  - Incus keeps no task log: an operation started elsewhere (the CLI, a script) that ended between
    two listings is not seen, nor a restart Incus makes itself (`boot.autorestart`), which is no
    operation.
  - While PegaProx could not list the operations, or the last listing is old, these rules change
    nothing: no alert, and no all-clear for a guest that only looks quiet.
- **Old snapshots** (`snapshot_age`) read the snapshot list of each guest once, at most 300 guests
  per minute. After that a guest is read again when a snapshot task of it shows up, and every 6
  hours, because a snapshot Incus deletes itself (`snapshots.expiry`) or one deleted with the CLI
  may leave no task to see.
- **Guests without a backup job** (`backup_coverage`): Incus has no backup schedule of its own, so a
  backup job is a scheduled backup task of PegaProx. A disabled task covers no guest, nor does a task
  of another kind, nor one that names the guest with the other type (a container as a VM): the
  scheduler reads a task the same way and Incus would refuse that backup. The tasks are read from the
  database every 5 minutes; if they cannot be read, the rule changes nothing.
- The guests of a project Incus refuses a restricted certificate (`403`, a grant taken away) are not
  read, never gone: their open incidents of every rule stay as they are until the project is read
  again.
- **Incus warnings** (`incus_warning`, a rule for Incus clusters only): what Incus warns about itself
  (`GET /1.0/warnings`), one list for the whole cluster, read together with the members. One alert
  per warning Incus lists as new or acknowledged, an all-clear once it does not. The threshold is the
  lowest severity to alert on (0 low and up, the default; 1 moderate and up; 2 high only); Incus'
  high (a network or a storage pool unavailable) is critical, the rest a warning. A warning about a
  guest is about that guest, any other about the member that reported it.
  - A failed heartbeat (Incus' "Offline cluster member", severity low) is one alert about the member
    that does not answer, before Incus marks it offline. Incus names that member by its address only;
    an address no member or two members have gives an alert about the reporter. Only the reporter
    resolves such a warning, so PegaProx counts it only while its count still goes up (within 90 s)
    or the member list says the member is offline.
  - PegaProx only reads the warnings: it acknowledges, resets and deletes nothing in Incus, and the
    alert strip says so. A certificate restricted to projects gets `403`: the list counts as not read,
    never as empty (no alert opens or clears); it is asked again every 10 minutes, and at once after
    the certificate changed.
  - PegaProx keeps at most 2000 warnings, the high ones first. While more are open, a rule whose
    threshold reaches down to the ones cut off resolves nothing: a warning cut off is not a warning
    gone. The status of the rule says how many were not kept.
- **Every other event rule** (Ceph, replication, ZFS, clock drift, QDevice, OSD latency, the RPO of
  PegaProx's own replication jobs, restore tests, QNetd, OCFS2, site recovery) records "not available
  on an Incus cluster" in the alert diagnostics. While the cluster is not connected, the rules it
  serves record "not connected".

The node-down alert follows the member list of Incus as before; the heartbeat warning is the earlier
sign, as an alert of its own.

## Reports, costs and topology

These views are on an Incus cluster: Reports > Summary, CVE Scanner, Costs and Topology (Modern and
Corporate Redesigned), and in Cloud the pages Topology, Costs and CVE Scanner. Each shows only while
the server lists its routes for Incus.

- **Summary.** An Incus member reports no root file system, so the summary says that instead of a
  table of dashes.
- **Costs** (the cost tiles and the per-guest table) work as on Proxmox VE. Guests are named, placed
  and sized from the guest list PegaProx holds; if that list could not be read, the page shows an
  error instead of rows with no disk. A user limited to some projects sees the costs of their own
  guests only. In the chargeback of a tenant (`GET /api/tenants/<id>/chargeback`) an Incus cluster
  whose guest list did not answer is one `by_cluster` line with `unread: true` and `error`, none of
  its guests are rows, and the statement says `complete: false`; a statement without such a line has
  no `complete` key, as before. The CSV download of such a statement (`?format=csv`) is marked too: a
  last line names each cluster that was not read ("incomplete: the guests of ... could not be read"),
  and the `X-Unread-Clusters` header lists their ids, so a file passed on says what it leaves out.
- **Migration history of a guest** (`GET .../vms/<vmid>/migration-history`) lists the moves the
  balancer recorded for it. A user limited to some projects sees the history of their own guests
  only, without the balancer's reason. If the history cannot be read, the answer is
  `503 HISTORY_UNREAD`, never "never moved". No view shows it yet.
- **Topology** shows the members, each network on each member it is on, and the guests linked to the
  networks Incus lists them on, a NIC a guest gets from a profile included. An OVN network is drawn as
  one network of the whole cluster. PegaProx reads the members, the networks (cached 30 s) and the
  guests: no call per guest or per member. A user limited to some projects sees the members their
  guests run on (taken from the same read of the guests as the graph: a guest that moved shows on its
  new member), their own guests, and a network, of a member or an OVN one, only once one of their
  guests is on it: another network on the same member is not theirs to see (on Proxmox VE the graph
  shows such a user every bridge of their nodes, as before). The topology offers no affinity rules on Incus (they belong to the
  balancer of Proxmox VE) and says so.
- **Network map** (Corporate Redesigned) shows per member the networks Incus has there (bridge,
  macvlan, sriov, physical) and the cluster's OVN networks, whether Incus manages and NATs each, and
  the guests on each. There are no bonds, ports or VLAN columns: Incus does not report them.
- **Timeline.** The operations of Incus are its tasks, and a backup counts as a backup. While PegaProx
  has not read the operation list of the cluster, or the last read is old, the tasks source says "not
  read": an empty list then does not mean nothing ran.

## Storage overview and the Prometheus exporter

- The storage overview (`/api/storage-overview`) lists the storage pools of an Incus cluster: one row
  per member for a local pool, one row for a pool all members share. A pool on an offline member is
  inactive. When the last state read of a member failed, or is older than two minutes, its row has no
  figures and its state is unknown, not inactive.
- `/api/metrics` exports the same storage rows (`pegaprox_storage_*`). A row whose figures were not
  read has no sample. Pools that were not read set `pegaprox_cluster_source_up{source="storage"}` to
  0, and so does a read in which the figures of one member were not read (the known pools still have
  their samples). Members that were not read give no node series for that scrape, never "0 online".
- `pegaprox_node_apt_updates_available` of an Incus member comes from `apt-get -s dist-upgrade` over
  SSH. These reads run beside the scrape, never in it: each scrape starts at most 8 new reads per
  cluster (members never read first, then those read longest ago); a result is kept 15 minutes and
  shown up to 30 minutes; a read that failed is retried after 5 minutes; a standby starts no read.
  The members of one scrape are read side by side; a read still running when the reads of a scrape
  end (after 150 s) is cut and that member is unknown from then on, not its value of before. A member
  that could not be read, is offline, or
  has no package lists (no `*_Packages` file under `/var/lib/apt/lists`: `apt-get update` never went
  through there, and its plan says "0 upgraded" without knowing) has no sample: unknown is not "no
  updates".

## Drift detection

Drift detection works on an Incus cluster (Compliance > drift, and Config Drift in Cloud). It tracks
five kinds of objects:

- instances (`incus_instance`, scope `<project>/<name>`): type, architecture, profiles, description,
  ephemeral, the instance's own config and devices;
- profiles (`incus_profile`, `<project>/<name>`): description, config, devices;
- projects (`incus_project`, `<name>`): description and config, features, limits and `restricted*`
  included;
- managed networks (`incus_network`, `<project>/<name>`): type, description, config;
- storage pools (`incus_storage_pool`, `<name>`): driver, description, config.

- A scan reads one list per kind, with all projects at once: five calls, however many guests there
  are. The scheduled scan runs every six hours as on Proxmox VE; "Scan now", the baseline and
  promoting an event work the same way. A diff names the config key or the device (`device:<name>`)
  that changed. A finding about an instance leads to the guest of its own project (two projects can
  each have a `web1`); profiles, projects, networks and pools are named.
- Not tracked: `volatile.*` and `image.*` keys (Incus keeps its own state there), `used_by`, status
  and locations.
- Never stored in clear: what a guest read masks, by the same rule (the values of `cloud-init.*`,
  `user.*`, `environment.*`, `systemd.credential.*`, `systemd.credential-binary.*` and `smbios11.*`,
  of any key whose name contains password, secret, token, key, credential, passphrase or private, a
  device's own `user.*` fields among them), the host path of a disk and the addresses of a proxy device. They go into the baseline and the events as a digest
  (`<redacted:...>`), so a change is still reported but the value is not, and the page shows them as
  hidden. A value over 4096 characters goes in as its length and digest.
- What a scan could not read is never reported as removed: a list that failed (the whole kind shows as
  not checked), and an instance on an offline member, which Incus lists without its config (it shows
  as partial and keeps its baseline). An object with more than 2000 config keys or 500 devices, or a
  kind past its bound (50000 instances, 2000 profiles, 1000 projects, 2000 networks, 500 pools), is not
  read either. The scan result names each kind it could not read in `unread`, also on a first scan
  that has no baseline of it yet, with the reason (`unread_why`).
- With a restricted certificate PegaProx reads the instances and profiles of the certificate's
  projects one by one, and no networks and storage pools: Incus does not show their config to such a
  certificate. An object in a project the certificate does not have is never reported as removed, and
  a kind with a baseline in such a project shows as partial, not checked.
- Each drift action writes an audit row with the account that asked and its address: "Scan now"
  `drift.scanned`, a baseline reset `drift.baseline_reset`, an acknowledgement `drift.acknowledged`
  and a Promote that changed the baseline `drift.baseline_promoted`; the baselines a seeded scan
  makes name that account too. A seeding writes only where a scope has no baseline yet, so a reset or
  a Promote that wrote one meanwhile stays and is not counted as seeded, and one whose write fails is
  rolled back whole, counts no baseline (`seeded_baselines` 0) and says so (`seeding_failed: true`,
  and in the audit row). A Promote of an object that was read and is gone drops its baseline, so the
  removal is not reported again. An event promoted to the baseline (Promote) whose write fails is not
  acknowledged either (`500`), nor one whose object this read could not see, a profile list that did
  not answer or a node that is offline now for example, or whose cluster is not loaded (`502`): its
  baseline stays as it was. A presence-unknown event is acknowledged without a read and keeps its
  baseline. A baseline reset keeps the baseline and the open events of what it
  could not read, also an open event whose baseline a Promote of a later removal dropped; it leaves
  one baseline per scope it read, also where a scan or a Promote wrote one while it ran, reads the
  baselines under the write lock of the database, so a scan seeds none between that read and its
  writes, and one that fails half way, its read of the baselines too, leaves the baselines and the
  events as they were. Only an open deviation is promoted: one a reset or a Promote of another
  event of its scope superseded, or that was acknowledged, answers `409 DRIFT_EVENT_NOT_OPEN` and
  leaves the baseline as it is, also when that happened while the Promote read the cluster; a
  Promote of a policy violation answers `400`. A Promote supersedes the other open deviations of
  its scope, which were raised against the baseline it replaces; one a scan found while the
  Promote read stays open. All of that holds on Proxmox VE too.
- There are no policy checks on the Incus kinds yet: the policy panel says so, and setting a policy
  answers `400 INCUS_NO_POLICY`.

## Compliance: the hardening check and the CVE scan

**The hardening check** of an Incus member (Compliance > the check, Automation > hardening in
Corporate Redesigned, Compliance in Cloud) runs the control set `incus-debian-cis`, read only, 13
checks of a Debian member: `ssh_root_login`, `ssh_password_auth`, `core_dumps`, `fs_modules`,
`sysctl_hardening`, `apparmor`, `auditd_service`, `unattended_upgrades`, `time_sync`,
`incus_dir_perms`, `incus_admin_group`, `incus_api_listen`, `firewall_active`. It is PegaProx's own
set, not a published benchmark. The sysctl check leaves out `send_redirects` and `ip_forward`, because
a member routes for its bridges.

- `ssh_root_login` and `ssh_password_auth` read `sshd -T`, which shows no `Match` block. With a
  `Match` block in `sshd_config` or `sshd_config.d/*.conf` a connection may get other settings than
  the global ones, so a control the global settings would pass is "not checked" with that reason (the
  evidence lists the `Match` lines); a global setting that fails is failed. Only those files are
  searched: an `Include` of anything other than `sshd_config.d/*.conf` may hold a `Match` block too,
  so with one the two controls are "not checked" as well (the evidence lists the `Include` lines).
  `incus_admin_group`
  counts an account whose primary group is `incus-admin` as well as the members the group names.
- It runs as one SSH command per member, as root. A login other than root uses `sudo -n`, and that
  sudo must not ask for a password, else the check answers `409 INCUS_SSH_SUDO`. Every check only
  reads.
- A control passes or fails only from what the member printed. A control that could not read what it
  checks (no permission, a missing tool, the check cut off by its 50 s limit) is "not checked" with the
  reason, never failed. A member PegaProx cannot reach over SSH answers with the code of that attempt,
  not with failed controls.
- The page has no profile picker for an Incus member (a profile picked for a Proxmox VE node is not
  sent), and no Apply, Rollback or profile buttons. A custom hardening profile picks Proxmox VE
  controls and is refused on Incus (`400`). Compliance counts the members' controls by the same set,
  and a framework card counts the controls of that set it names. Compensating controls are not
  available on an Incus cluster, and the page says so.

**The CVE scan** of an Incus member returns its pending updates (`apt-get -s dist-upgrade`) and,
where `debsecan` is installed, its CVEs in the shape of the Proxmox VE scan, plus the Incus version.

- PegaProx installs nothing on an Incus member, so there is no Install button: install `debsecan`
  yourself (`apt install debsecan`). A member without debsecan shows its CVEs as not checked, and so
  does a member whose debsecan could not reach the Debian security tracker, for example one without
  internet (that row has `cve_error`). Neither counts as "no CVEs".
- A plan of apt-get that failed is an error (`INCUS_APT_FAILED`), not a member without updates, and
  so is a member without package lists (`409 INCUS_APT_NO_LISTS`: `apt-get update` never went through
  there, so its plan knows nothing; Refresh on its updates page, or `apt-get update`, fixes it). A
  member whose last refresh failed while its old lists are still there is not scanned until a
  refresh goes through (`502 INCUS_APT_FAILED`, as its package list says). PegaProx keeps that mark
  in memory: after a restart, a re-configure or a hand-over to another instance a scan reads the
  lists as they are until the next refresh. A
  scan that did not finish within 120 s, or answered more than 2 MiB, shows nothing of itself
  (`INCUS_SCAN_INCOMPLETE`). It runs as the login, without sudo.
- Bounds: 4000 CVEs with a fix, or 500 of the full list when none has a fix (the caps of the Proxmox
  VE scan), and 2000 pending updates. A list past its bound is marked as truncated, and PegaProx then
  marks no CVE as resolved.
- The CVE history keeps when each CVE was first and last seen. A CVE is marked resolved only after a
  read of every finding (debsecan's full list, which it gives when none has a fix): the list of the
  fixed ones leaves out what has no fix yet. A CVE seen again is not resolved any more.
- The cluster scan reads at most eight members at a time and starts none after 15 minutes; one scan
  of a cluster runs at a time, of the whole cluster or of one member (`409 INCUS_SCAN_RUNNING` for a
  second one): an older scan cannot mark resolved what a newer one found. Each scan that ran writes
  an audit row with the user and the address (`node.cve_scanned`, `cluster.cve_scanned`) with what
  it found. An offline member, or one
  that did not answer, is a row with an error, never one with 0 CVEs. The summary counts the members
  whose CVEs were read and found nothing, with no security update due (`nodes_ok`, as on Proxmox VE),
  those whose CVEs were read with findings (`nodes_with_findings`), those that failed and those not
  checked: the four add up to `nodes_scanned`.

## Hardware of a member

The **Hardware** tab of an Incus member (Modern and Corporate Redesigned) shows what `/1.0/resources`
of Incus says of the member: CPU sockets, memory, hugepages and NUMA nodes, GPUs, network cards with
their ports and link, disks, USB and PCI devices, and system, firmware, board and chassis
(`GET /api/clusters/<id>/incus/members/<member>/hardware`).

- It is read when the tab opens and on Refresh, never on a timer. Each read asks the member once; the
  result is kept 30 s, and a second request in that time reads nothing.
- Lists are cut at 32 GPUs, 64 cards with 16 ports each, 256 disks, 128 USB and 256 PCI devices, and
  texts at 128 characters; the answer and the tab say how many rows were left out. A list Incus
  reports empty says none. An offline member says so (`503 INCUS_MEMBER_OFFLINE`).
- The UUID, SKU and serial numbers of the system, chassis and board are left out; disk serials are
  shown.
- There are no sensors and no BMC readings: Incus has neither, and PegaProx reads neither on an Incus
  member. The 5-minute collector does not probe an Incus member for temperatures.
- Reading needs `node.view`, and a user limited to some projects cannot read it.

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

### Rotating PegaProx's client certificate

The Connection check of an Incus cluster has **Rotate the certificate**, for an admin on the active
instance who is limited to no tenant and to no clusters
(`POST /api/clusters/<id>/incus/identity/rotate`, body `confirm`). You type the cluster's name as it
was added, which can differ from the name shown after a rename. PegaProx then:

1. reads its own entry in the trust store, makes a new key and certificate, and stores them as
   pending (the key sealed like the current one), synced to disk, before anything is written to
   Incus; a sync that fails ends the rotation there (`500 INCUS_ROTATE_FAILED`, the old certificate
   in use);
2. adds the certificate to the trust store of Incus under the name of the old one;
3. checks that it signs in with it, and stores it as the certificate it signs in with;
4. only then removes the old one.

A certificate restricted to projects replaces itself instead. Should PegaProx stop between the swap
in Incus and step 3, the next connect finds the stored certificate refused, signs in with the pending
one and stores it (audit row `incus.identity.rotation_completed`); that is so when the host does not
answer and a fallback host refuses the stored certificate, too; an Incus that is too old or no Incus
at all does not make it try the pending one. A pending one that never reached
Incus is dropped then, and an unrestricted one that may have reached it is removed again. While the
pending certificate signs in but could not be stored yet, a rotation stores it first and is refused
while that fails (`409 INCUS_ROTATION_NOT_STORED`), so no new pending one takes its place. A pending
one left beside the stored certificate that signs in (its drop could not be stored) is settled first
as well: unrestricted, it goes on the list of old certificates below unless Incus shows it gone
(`incus.identity.new_listed`); restricted, it is dropped once the stored one is seen to sign in. While
that cannot be done, the rotation is refused the same way. Finish or settle a rotation that stopped
half way on this version before a downgrade or a hand-over to an older standby: an older PegaProx
does not read the pending certificate, which after a restricted swap is the only one Incus takes.
Otherwise re-configure the cluster there with a new trust token. The answer and the page give the new
fingerprint and whether Incus confirmed that the old certificate left its trust store. If Incus did
not confirm it, PegaProx reads it back; if the read does not tell either, the page says the old
certificate may still be trusted and names its fingerprint for `incus config trust remove`, and a
second rotation waits up to 5 minutes, until a read shows what became of it. If the rotation fails,
PegaProx keeps the old certificate and says whether it still signs in with it. If no answer came, the
outcome is unknown: the button stays off until you run the check again, which shows the certificate
Incus trusts. One rotation per cluster runs at a time (`409 INCUS_ROTATE_BUSY`). A certificate Incus shows
restricted while PegaProx stored it unrestricted, or the other way round, is not rotated
(`409 INCUS_RESTRICTION_CHANGED`, nothing written to Incus or to PegaProx's database, also where
a pending certificate waits to be settled): Incus would swap where PegaProx tracks a second
certificate, or add a second one where it tracks a swap. Re-configure the cluster with a new trust
token. The audit log has
`incus.identity.rotated` with the first 12 characters of both fingerprints.

An old certificate PegaProx did not see leave the trust store (the removal was refused or not
confirmed, or PegaProx stopped before it) stays on a list: the cluster list shows it under
`incus_old_certificates`, and so does the export of the cluster's settings. After a start PegaProx
reads each one: one Incus shows gone leaves the list (`incus.identity.old_gone`), one an
unrestricted certificate can remove is removed (`incus.identity.old_removed`), and one whose removal
Incus refused is tried again at the next connect and every 5 minutes while PegaProx runs, without
waiting for a reconnect; so is one a later rotation or a re-configure with a trust token lists. A try
that read the list before such a listing keeps no result. An admin takes one off
the list with `DELETE /api/clusters/<id>/incus/identity/old-certificates/<fingerprint>`, which removes
it from Incus first where it can (`incus.identity.old_cleared` when Incus may still trust it). A
re-configure with a trust token that pins another server certificate (another Incus, or this one
after its certificate changed) leaves the certificates listed until then to the server they were
listed under: the new server cannot say they are gone from the other trust store, so none is read or
removed there and each stays until an admin clears it (`state: cleared`). The cluster list names
that server for each under `incus_old_certificates_elsewhere`. So does a certificate a rotation of
the manager before lists after that re-configure (its store was fenced, or it failed): it is listed
under the server that rotation spoke to, and a pending certificate the new manager staged meanwhile
is not touched by it. The re-configure lists such a pending certificate itself when it stores its
own, under the server pinned before, so a stop of PegaProx before the rotation gets to it leaves
no certificate Incus may hold without a record; and a rotation stages nothing once its cluster was
re-configured (`409 CLUSTER_CHANGED`, nothing written to Incus). A
re-configure without a trust token waits for a rotation and a rotation for it
(`409 INCUS_ROTATE_BUSY`): it takes the certificate in use into the new manager. A rotation that failed
while PegaProx could not tell whether the old certificate still signs in writes
`incus.identity.rotate_unknown` (the first 12 characters of the old fingerprint) and keeps the claim.
A failure of PegaProx itself (the new identity could not be stored) answers `500 INCUS_ROTATE_FAILED`:
the new certificate is taken out of Incus again and the old one stays in use. Where Incus is not
seen to drop the new one, it goes on the same list (`incus.identity.new_listed`). Nothing leaves the
list unseen: with 16 certificates on it a rotation is refused before anything is written to Incus
(`409 INCUS_OLD_CERTIFICATES_FULL`) until you remove some in Incus and take them off the list.

A re-configure with a trust token does not wait for a rotation, it is the way back when one went
wrong; it installs nothing while the cluster is being deleted (`409 CLUSTER_CHANGED`). Its new
certificate is taken out again where Incus lets it: a restricted one cannot remove itself, so the
refusal names it (`incus_certificate_left`, the whole fingerprint) for `incus config trust remove`
on a member. A refused add or a re-configure with a token that could not connect names one the same
way. A rotation stores its new certificate only while its manager is still the one in use, under
the lock the re-configure swaps the manager under: after a re-configure with a token meanwhile it
answers `409 CLUSTER_CHANGED`, nothing of it is stored and its new certificate is taken back or
listed. The re-configure removes the certificate the old manager signed in with last, a rotation's
new one included. A re-configure with a token whose settings cannot be stored rolls back and leaves
the stored certificate as it was, one a rotation stored meanwhile and a pending one included; it
writes the old one back only where the rollback did not take its own.

Replacing the cluster's own server certificate is not in this release
([When the certificate of the cluster changes](#when-the-certificate-of-the-cluster-changes)).

## Permissions

| Action | Permission |
|---|---|
| Create a guest | `vm.create`; a confined user in a project of a grant with `vm.create` or `pool.admin` |
| Browse the catalogue | `vm.create` |
| Pull an image from the catalogue | `vm.create`; a confined user into such a project with images of its own |
| Change a guest's configuration and devices | `vm.config` on the guest |
| Clone, delete, snapshots | `vm.clone`, `vm.delete`, `vm.snapshot` on the guest |
| Console, graphical console | `vm.console` on the guest; taking one over is an admin's |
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
| Move a guest, check a move | `vm.migrate` on the guest; a confined user only to a member one of their guests runs on |
| Maintenance of a member | `node.maintenance`, not for a confined user |
| Update a member | `node.update` (`node.reboot` with a reboot), not for a confined user |
| Rolling update (start, continue, cancel), update schedule | `node.update` and `node.maintenance` (it evacuates and restores each member), `node.reboot` with a reboot, not for a confined user; a schedule asks its creator again at run time |
| Package list, system log of a member | `node.view`, not for a confined user |
| Refresh the package list | `node.update`, not for a confined user |
| Shell of a member | `node.shell`, not for a confined user |
| List backups | `backup.view`, and `vm.view` on the guest |
| Create, delete a backup | `vm.backup` on the guest, and `backup.create` or `backup.delete` of the role unless a grant carries `vm.backup` on the guest |
| Download or import a backup | admin |
| List the projects as pools, a project's guests | `cluster.view` |
| Grant a project | `admin.users` (Settings > Pool Permissions) |
| Limits of a project | `cluster.view`; a confined user for the projects of their grants |
| Healing status | `ha.view` |
| Healing threshold | admin with `ha.config`, not confined |
| Excluded members (read) | `cluster.view`, not for a confined user |
| Balance now, the balancer settings, excluded members (set) | `cluster.config`, not for a confined user |
| Exclude a VM from balancing | `cluster.config`, and `vm.config` on the guest |
| Hypervisor Migration with an Incus side (plan, start, record, cancel) | admin, with `vm.migrate` on the source (`vm.delete` with `remove_source`) |
| Move Disk of an Incus guest | `vm.config` on the guest (`vm.stop` with restart; with `drop_backups` also `vm.backup` and `backup.delete` of the role unless a grant carries `vm.backup`), not for a confined user |
| Move a custom volume to another pool | `storage.config`, not for a confined user; `vm.config` on every guest that uses it; one a profile uses is an admin's |
| List the profiles of a project, read one | `cluster.view`; a confined user for the projects of their grants |
| Make, change, rename or delete a profile | admin, not limited to a tenant or to clusters |
| Read a project for editing, make, change, rename or delete it, set its limits | admin, not limited to a tenant or to clusters |
| Rotate PegaProx's client certificate, take an old one off its list | admin, not limited to a tenant or to clusters |
| Re-pin SSH host keys | `cluster.config`, not for a confined user |
| Hardware of a member | `node.view`, not for a confined user |
| DNS, hosts file and timezone of a member (read) | `node.view`, not for a confined user (the time read too) |
| Change the DNS, the hosts file or the timezone of a member | `node.network`, not for a confined user |
| Costs | `cluster.view`; a confined user sees their own guests |
| Migration history of a guest | `vm.view` on the guest |
| Topology | `cluster.view`; a confined user sees the members and networks of their guests |
| Drift status | `cluster.view`, not for a confined user |
| Drift events, scan, policy (read) | `admin.audit`, not for a confined user |
| Drift baseline, policy (set) | `admin.audit` and `cluster.config`, not for a confined user |
| Hardening check of a member | `node.maintenance`, not for a confined user |
| CVE scan | `node.view`, not for a confined user |
| An alert rule with `incus_warning` | `cluster.config` (or `alert.manage` on `/api/alerts`), not for a caller limited to some guests |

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
the cluster and reads from it; actions go through the active instance. A rotation does not wait
for the standby: one that takes over right after a restricted certificate swapped itself in Incus,
before it received the new pair, has only the old certificate, which Incus refuses. Re-configure
the cluster on the new active instance with a new trust token: the old active one, started again as
a standby, signs in with the pending pair but neither stores it nor hands it on. The new active
instance never had that pair, so its re-configure neither removes it nor lists it, and Incus trusts it
for the projects of the old certificate until an Incus admin removes it. Do that before you add the
token: `incus config trust list` on a member shows PegaProx's entry, `incus config trust remove
<fingerprint>` takes it out (a restricted certificate cannot remove itself). A standby hands out
no new guest IDs. A standby that serves no users refuses the console, the shell, the
graphical console, the member shell and the download of a backup before it calls Incus. One
that serves users opens them itself: the session of a graphical console is made there and its
channels come back to that instance, but a request with an API token gets the standby answer
for that session as for any change. The balancer runs on the active instance only; a standby
moves nothing.

A linked site of the federation lists an Incus cluster of another site with its type Incus. Another
site relays the reads of the profiles and of a member's hardware like any other cluster read; the
profile, project and limit writes and the certificate rotation are an admin's and are not relayed,
nor is the re-pin (the record of the cluster stays at the site that leads it). The DNS, hosts and
time routes of a member are relayed as for a Proxmox VE node: the site that leads the cluster reads
and changes the member, with its own checks of the caller, and a lost answer is read back there.

After *Force leader*, the new active switches autostart (`boot.autostart`) off on the VMs
an admin named for the members it cut out, on an Incus cluster as on Proxmox VE. It writes
that one key as an admin.
