# Client Portal

The Client Portal plugin gives the customers of a hoster a page of their own at `/portal`.
A customer signs in there and sees only the guests granted to them, by a VM ACL row or a
resource pool, to their account or to a directory group they are in. Admins who open it are
sent to the dashboard.

What customers may do is set in the plugin's `config.json`: in PegaProx under
**Settings > Plugins** with the *Edit config.json* button of Client Portal, or as the file
`client_portal/config.json` in the plugins folder of the install. The plugin reads the file on every request: a
change counts at once, no restart needed.

## The settings

| Key | Default | What it does |
|---|---|---|
| `portal_title` | `Client Portal` | The title of the page |
| `allowed_actions` | `vm.view`, `vm.start`, `vm.stop`, `vm.restart`, `vm.console` | Which power actions and the console the portal offers: `vm.start`, `vm.stop` (stop and shutdown), `vm.restart` (reboot), `vm.console`. The customer needs the right on the guest as well. An install from before 1.6 keeps its own list: add `vm.restart` there to offer reboot |
| `show_resource_usage`, `show_ip_addresses` | on | What the guest list shows |
| `allow_password_change` | on | A local account may change its password in the portal |
| `allow_snapshots`, `max_snapshots_per_vm` | on in the shipped file, `5` | Snapshots of the customer's guests, at most this many per guest |
| `custom_logo_url`, `theme_color` | none, `#e57000` | The look of the page |
| `support_url`, `terms_url` | none | Links the page shows to your support and to your terms. Only an `https://` or `http://` link with a host is passed on; anything else (a `javascript:` link, a bare host, a user name or password in the link, a port that is no number) is left out |
| `allow_iso_mount`, `iso_storage`, `allowed_isos` | off | Mounting an ISO: every ISO on the storage `iso_storage`, or the volumes listed |
| `allow_destroy` | off | A customer may delete a guest of their own, after typing its name |
| `allow_ct_create`, `ct_create` | off | Containers from the templates listed, on the cluster, node, storage and bridge given, see below. The customer needs `vm.clone` |
| `allow_vm_create`, `vm_create` | off | VMs cloned from the templates listed, see below. The customer needs `vm.clone` |

## What a customer account needs

A customer signs in with a PegaProx account of their own. Tick **Portal Only** for it, so the
account reaches `/portal` and nothing else. The account needs:

- `plugins.view`, because every call of the portal goes through the plugin API. The built-in
  Viewer and User roles have it.
- Its guests: a VM ACL row or a resource pool grant that names them, or a directory group
  they are in (see [Grant a guest to a directory group](#grant-a-guest-to-a-directory-group)),
  carrying `vm.view` and the rights for what the portal offers there. A row with **Full VM
  access** (`inherit_role`) hands out a fixed set whatever the account's role: view, start,
  stop, restart, console, snapshots, migrate, clone, config and backup. For less, untick it
  and pick the row's own permissions:

| In the portal | Offered by | Right on the guest |
|---|---|---|
| Details of a guest | always | `vm.view` |
| Its graphs | `show_resource_usage` | `vm.view` |
| Start | `vm.start` in `allowed_actions` | `vm.start` |
| Stop, Shutdown | `vm.stop` in `allowed_actions` | `vm.stop` |
| Reboot | `vm.restart` in `allowed_actions` | `vm.restart` |
| Console | `vm.console` in `allowed_actions` | `vm.console` |
| Snapshots | `allow_snapshots` | `vm.snapshot` |
| Mount an ISO | `allow_iso_mount` | `vm.config` (QEMU guests) |
| Delete | `allow_destroy` | `vm.stop`, on a guest of their own, its name typed |

- To create containers or VMs: `vm.clone` in the account's role. The built-in User role has
  it, Viewer does not: a customer with the Viewer role uses the guests they are given and
  creates none. The cluster and quota rules of the two sections below apply as well.

## Grant a guest to a directory group

Where many people share guests, grant them to a group of your directory (LDAP or OIDC)
instead of account by account. In **Settings > Permissions > VM Permissions**, the row of
a VM names accounts and, under *Groups with access*, groups: type the name, press Enter or
**Add group**, and save. **Pool Permissions** does the same for every guest of a resource
pool, with a group as the subject.

- **Every member gets the guest** with what the row grants: the fixed set of a row that
  inherits (start, stop, reboot, console, snapshots, config, backup and more), or the row's
  own permissions. In the portal and in the main interface alike, as an account named on
  the row does.
- **Who is a member** is what the account's last sign-in brought from the directory, stored
  with the account. Someone taken out of the group loses the guest at their next sign-in
  that brings the directory's whole group list, and every session and console they have open
  from then on (an open console asks again within 30 seconds). An OIDC sign-in whose group
  list could not be fetched, or whose provider sends no groups claim, takes nothing away:
  the account keeps its stored groups until a sign-in that brings the list. A local account
  is in no group, and PegaProx keeps no groups of its own: the groups are the directory's.
- **How a name matches**: case does not count. A bare name (`Team-Web`) matches a group DN
  whose first part is that name (`CN=Team-Web,OU=Groups,DC=corp,DC=local`) and a group path
  that ends in it (`/Org/Team-Web`, as Keycloak sends it), so two groups of that name in
  different OUs both match. A full DN matches only that DN. Where one directory holds
  groups of the same name in different OUs, or serves more than one tenant, name the group
  by its full DN or path. Each name goes in once, at most 50 per VM.
- **A group's row confines its members** as a row naming the account does: on that cluster
  they reach the guests their rows and pool grants name, and not the others their role
  would show them.
- **What the account carries still holds**: a permission denied to the account is denied on
  the guest too, an API token stays inside its own role, and a Portal Only account gets the
  guest and nothing beyond its grants.
- **Only an administrator who is not limited to a tenant** grants a VM to a group, and only
  they change or delete a row that names one: a group carries no tenant, and its members
  may sit in several. A member from another tenant reaches the granted guest on that
  cluster and nothing else there.
- With `allow_destroy` on, every member with `vm.stop` on the guest may delete it, as with
  a pool grant. Give the row its own permissions without `vm.stop` where the guest is shared.

Through the API, the row's `groups` go with `PUT /api/clusters/<cluster>/vm-acls/<vmid>`
next to `users`; a write without `groups` keeps the ones the row has, an empty list removes
them. A save or a delete goes through only while the row is the one it was checked against:
when another admin changed it in the meantime the answer is `409` with `code: ACL_CHANGED`,
and nothing was written. A save with `expected`, the row as it was read (`null` for a VM
without one), goes through only while the row is still that one; the dialog sends the row it
opened with, so a group another admin took off meanwhile does not come back. `GET /api/users/<name>/vm-access` says for each guest whether it
came by the account (`via: user`), by a group (`via: group`, with the row's groups that
matched in `groups`) or by a `*` row (`via: wildcard`); a row that names one of the groups and
`*` reads `via: group`. An administrator limited to a tenant gets the rows of the guests they
may look up themselves. The audit log names the groups of a row that is saved, and the
accounts and groups of a row that is removed. The audit log of a cluster shows a member the
entries of the guests they may view.

A config backup made before groups existed has rows without `groups`. Restored in merge
mode, such a row keeps the groups the VM has here; in overwrite mode the table is emptied
first, so the rows come back without groups.

When the groups of an account cannot be read (its row in the PegaProx database did not
read), the rows that name a group grant it nothing and confine it on their cluster, as an
answer the server does not have is no. A row that names the account itself, or `*`, still
grants. The portal then still lists the guests granted to the account by name on a VM row,
and its list answer carries `"partial": true` with `"partial_code": "GROUPS_UNREAD"`, so the
list is not taken for all the customer has. The pool grants of a cluster where a pool is
granted to a group need the same read: there the pool guests are left out as well, the ones
granted to the account by name included.

A standby of a PegaProx high availability group refuses the sign-in of a directory user
whose directory dropped a group that its copy of the account still holds and that a VM row
or a pool grant names: that copy would keep granting what the group no longer gives.

## What the customer sees

- **The list** of their guests, each with its state and its OS. The OS comes from the OS
  type the guest has in Proxmox VE (*Options > OS Type* of a VM, the distribution of a
  container): Windows (with the version for Windows 10 and 11), Linux, the container's
  distribution. Set it right on your templates, as the customer sees what it says. A change
  shows within five minutes.
- Only guests the customer may **view**: `vm.view` on the guest, through the role of its VM
  ACL row or among the row's own permissions. A guest named for an action alone (a row with
  only `vm.start`) is not listed, as it is not in the inventory either. A resource pool grant
  shows the pool's members, whatever action it names. With `show_resource_usage` and `show_ip_addresses` on, the list
  shows the usage and the addresses as well.
- **The quota** of their tenant next to what the tenant uses, counted as the create forms
  count it, when the tenant has one. Without a quota the list shows none, and neither while
  a cluster the quota counts does not answer, so it never shows less than the tenant uses.
  It is read at most once a minute per tenant, and only looked at: the reservations the
  creates hold stay as they are.
- **The detail panel and the server page** of a guest: the OS, its cores, sockets and
  memory, its disks with size and storage (not the CD-ROM and not the Cloud-Init drive), the
  ISO in its CD-ROM drive, the Cloud-Init user, and its IPv4 and IPv6 addresses (from the
  guest agent of a VM, the container's own; no loopback and no link-local ones). From those
  the page offers a line to connect: Remote Desktop for a Windows guest, SSH for the others.
  While the guest agent runs, the OS name the guest reports is shown too, as plain text of
  at most 80 characters. A VM whose agent is switched on but does not answer (not installed
  in the guest, or not running) is not asked again for a minute, so its page does not wait
  on Proxmox VE each time.
- **Only the buttons the customer may use**: an action shows where the hoster offers it
  (`allowed_actions`, `allow_snapshots`, `allow_iso_mount`, `allow_destroy`) and the
  customer holds its right on that guest (the table above). A customer with the Viewer role
  sees no power buttons, for example; the console only with `vm.console`.
- **Graphs** of the guest's CPU, memory, disk and network over the last hour, day, week or
  month, as Proxmox VE averages them.
- **Eject** for the ISO in an IDE or SATA CD-ROM drive (`allow_iso_mount`), and for a disc
  that is no ISO of a storage (the node's own drive, a path of the node): the page says that
  a disc is in the drive, without its name. Mounting and ejecting write only a slot that is a
  CD-ROM drive (or, to mount, a free one); a slot that holds a disk is refused. The
  Cloud-Init drive is never offered.
- **Delete** (`allow_destroy`) removes the guest with its disks and snapshots. Backups made
  of it stay where they are.

Details and graphs need `vm.view` on the guest, through its VM ACL row or a pool grant
(to the account or to one of its groups).
Everything that changes a guest or the account (a create, a power action, a snapshot
rollback or delete, a delete, an ISO mount or eject, a password change) answers `POST` only,
any other method gets `405`.
They show nothing beyond the fields above: the guest's config also holds the
Cloud-Init password, SSH keys, hook scripts, extra arguments, the description and the
network lines, and none of that leaves PegaProx. Device passthrough and bind mounts of a
container are not listed as disks, as they would show paths of the node. With
`show_ip_addresses` off the details show no addresses, with `show_resource_usage` off there
are no graphs.

### Existing installs: add the links yourself

An update never touches a plugin's `config.json` once it is there, so an install from
before the links has no `support_url` and `terms_url`, and the page shows no such links.
To show them, add the two keys to the file at the top level, next to `theme_color`, with
your links:

```json
"support_url": "https://support.example.com",
"terms_url": "https://example.com/terms"
```

## Customers create VMs from your templates

With `allow_vm_create` on, the portal shows a **+ VM** button. The customer picks one of
your templates and sets the hostname, cores, memory, disk size and the login of the new VM
(a user name, a password and, if they want, an SSH key). PegaProx clones the template and
hands the VM to the customer.

```json
"allow_vm_create": true,
"vm_create": {
    "cluster_id": "my-cluster",
    "node": "pve1",
    "storage": "local-lvm",
    "templates": [9000, 9001],
    "full_clone": true,
    "max_cores": 2,
    "max_memory_mb": 2048,
    "max_disk_gb": 32
}
```

| Key | Default | What it does |
|---|---|---|
| `cluster_id` | none | The PegaProx ID of the cluster the VMs go to |
| `node` | none | The node the templates are on and the clones are made on |
| `storage` | `local-lvm` in the shipped file | Where a full clone puts the disks |
| `templates` | none | The VMIDs of the templates customers may clone |
| `full_clone` | `true` | `false` makes linked clones, which stay on the template's storage |
| `max_cores` | `2` | The most vCPUs of a VM: the cores the customer asks for times the template's sockets |
| `max_memory_mb` | `2048` | The most memory, from 512 MB up |
| `max_disk_gb` | `32` | The most disk space of a VM, **all of its disks together** |

Without `cluster_id` or `node` the feature stays off.

### Existing installs: add the keys yourself

An update never touches a plugin's `config.json` once it is there, so it keeps your
settings, and it does not get keys that came after it either. On an install from before
this feature the two keys are missing and VM creation is off. To turn it on, add
`allow_vm_create` and the `vm_create` block above to the file at the top level, next to
`allow_ct_create`, with your values. Only a new install gets them from the release, set
to off.

### Who may create

The customer needs `vm.clone`, which a viewer does not have, and the cluster has to be
one their tenant's quota counts: one of the tenant's clusters, or any cluster for the
default tenant, and one the customer can reach. Without that the button is not shown and
the create is refused.

### What a template needs

The form offers a template when all of this holds, and the create checks it again on a
fresh read of the cluster when it starts. (A template whose config cannot be read when
the form loads is listed anyway; the create refuses it until it can be read.)

- It is a QEMU template on the configured node, and its VMID is in `templates`.
- It has a Cloud-Init drive, and a boot disk with a `size=` in its config.
- It brings no Cloud-Init user data of its own (`cicustom` with `user=`): PVE would use it
  in place of the login the customer asked for. Vendor, network and meta snippets are fine.
  These two are asked of the clone's own config again after the clone: a clone without a
  Cloud-Init drive, or with such user data, is deleted again.
- Its sockets alone fit `max_cores`, and its boot disk plus its other disks fit
  `max_disk_gb`. A template with data disks gets the boot disk only up to what they leave.
- **It is yours.** No VM ACL row names it, it lies in no tenant's VMID range
  (`vmid_range_start` to `vmid_range_end` of any tenant), and it is in no pool. A template
  that is someone else's is left out, and the PegaProx log says why
  (`vm_create template 9000 is left out: ...`). Whose template it is is asked once more
  right before the clone, with the ACL table, the tenant table and the template's row read
  again, so an ACL row, a range or a pool that came in while the create checked the quota
  and picked the VMID still stops it.

The list holds bare VMIDs. **Take a template out of `vm_create.templates` before you
delete it or give its VMID to something else.** Until then a tenant that may create guests
on that cluster could place a template of its own under that ID. The ownership check
catches that when the tenant has a VMID range, or when the template has an ACL row or a
pool, but not a template placed by a tenant without a range. Giving every tenant a VMID
range, outside the IDs of your templates, closes that too.

### What the VM gets

- A full clone of the template (or a linked one), named after the hostname, with the
  description *Created via Client Portal by* and the customer's user name.
- Its VMID from the tenant's VMID range, or the cluster's next free one when the tenant has
  none. Proxmox VE confirms each ID before it is taken, and an ID another portal create (of
  a VM or a container) or an ESXi migration of this PegaProx is about to use is skipped. An
  ESXi migration that asks for an ID a portal create holds is told that a client portal
  create has it.
- The cores and memory asked for, the template's sockets, the boot disk grown to the size
  asked for. The template's `vcpus` and its SSH keys are removed; the customer's key, if
  given, takes the place of the keys.
- The Cloud-Init user and password asked for, and `ipconfig0` set to DHCP.
- **The template's network cards as they are.** Every VM cloned from a template is on the
  bridge and VLAN of that template, so all customers' portal VMs of one template share
  that network. Further `ipconfig` entries and the template's vendor and network snippets
  stay as well. Build the templates for that, or give different customers different
  templates.
- A VM ACL row for the customer, so the VM shows in their portal.

### Quota and limits

The create counts against the tenant quota as a full clone of the template: one VM, cores
times sockets, the memory, the boot disk at the size asked for plus the template's other
disks. A
blocking quota refuses what does not fit; a warning quota lets it through and writes a
`tenant.quota_warning` line to the audit log. A quota that cannot be checked right now
refuses the create with 503, in either mode.

At most **two portal VM creates of one tenant run at the same time**, with a quota or
without. A third gets 429 and the portal says that two are being created. For the default
tenant that is two for all of its accounts together. Any other 429, such as the API rate
limit's, is shown with its own reason.

### The create takes as long as the clone

The portal's request ends only when the VM is ready: the clone (PegaProx waits for it up to
30 minutes) and the resize of the disk (up to 10 minutes) included. A reverse proxy in
front of PegaProx usually gives up much sooner (nginx after 60 seconds). The customer then
gets no answer, **while the VM is still being made, and is granted to them when it is
done.** The portal says exactly that when it gets no answer: the VM may still be created
and appear in the list, wait a few minutes and look there before trying again. Trying again
at once would start a second clone.

To avoid it, let the proxy wait longer for `/api/plugins/client_portal/api/vm/create`,
for example `proxy_read_timeout 2400s;` in an nginx location for that path.

### When something fails

Every portal VM create leaves an audit line: `portal.vm_created` when it worked,
`portal.vm_create_failed` with the reason when not. Both also show in the task bar of the
cluster, a failed one as failed.

- A VM whose configuration, resize or ACL grant fails is deleted again. If that delete fails
  too, the VM stays on the node without an owner: the customer is told to contact you, and
  the `portal.vm_create_failed` line names its VMID and says that removing it failed. Look
  at the VM there and remove it yourself.
- A clone that fails is left to Proxmox VE, which removes a failed clone itself. If
  PegaProx stopped waiting for it (after 30 minutes) it may still finish; the audit line
  names the VMID to look at. Until that is settled the tenant quota counts the size asked
  for on that VMID: while Proxmox VE lists the VMID below that size, what is missing counts,
  and the count ends once the VM shows at its size, once no guest has that VMID any more,
  or after 6 hours.

### What the form refuses

- A hostname that is no single DNS label: letters, digits and hyphens, at most 63, not
  starting or ending with a hyphen.
- A user name that is not lowercase letters, digits, `-` and `_` (at most 32, starting with
  a letter or `_`), and `root`.
- A password shorter than 8 characters, with a NUL or a line break, or one that looks like a
  password hash (one that starts with `$6$`, `$5$`, `$1$` or `$2y$`, for example): Proxmox
  VE would store such a password as the hash, and the customer could not log in with it.
- An SSH key that is not one OpenSSH public key on one line, and one with a control
  character or a Unicode line or paragraph separator in it. Proxmox VE writes the key into
  the Cloud-Init user data as a YAML line, and YAML ends a line at those too.
- Cores, memory or disk outside the limits above, or a disk smaller than the template's
  boot disk.

## Customers create containers

With `allow_ct_create` on and `cluster_id` and `node` set in `ct_create`, the portal shows a
**+ Container** button. The customer picks one of the container templates listed in
`templates` (their volume IDs, `storage:vztmpl/file.tar.zst`) and sets the hostname, cores,
memory, disk size and the root password, within `max_cores`, `max_memory_mb` and
`max_disk_gb`. The container goes to `storage` with one network card on `bridge`, set to
DHCP. The form has no SSH key field.

- The customer needs `vm.clone`, as for a VM, which a viewer does not have. Without it the
  button is not shown and the create is refused with 403.
- The cluster has to be one their tenant's quota counts, as for a VM: one of the tenant's
  clusters, or any cluster for the default tenant, and one the customer can reach. A
  cluster they reach only through a pool does not count. Without that the button is not
  shown and the create is refused with 403. While the tenant table cannot be read the
  button is not shown either, and the create answers 503.
- **Its ID comes from the tenant's VMID range**, or the cluster's next free one when the
  tenant has none, picked the way a portal VM's is: Proxmox VE confirms it, and an ID a
  portal VM create or an ESXi migration of this PegaProx is about to use is skipped. A
  range with no free ID left refuses the create with 403.
- It counts against the tenant quota from the check on, as a VM does. A blocking quota
  refuses what does not fit, and a quota that cannot be checked refuses the create with 503,
  in either mode: the check failed, or, with a blocking quota, a cluster the quota counts
  did not answer.
- It gets a VM ACL row of its own for the customer, so it shows in their portal. If writing
  that row fails, the container stays without an owner: Proxmox VE is still creating it,
  so PegaProx does not remove it as it removes a VM. The customer is told to contact you,
  and the audit log has a `portal.ct_create_failed` line with its ID. Every container that
  worked leaves a `portal.ct_created` line.
- The portal's request ends once Proxmox VE has taken the create, not when the container
  is ready, so no proxy timeout gets in the way.
