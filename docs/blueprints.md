# Blueprints

A blueprint is the hardware and Cloud-Init settings of a VM, saved once and deployed to any managed
Proxmox VE cluster in one step. Its source is an image of the Cloud-Init template library (PegaProx
clones the template it built from that image on the target cluster, or builds one there first) or an
existing PVE template that is picked per cluster at the first deploy there (Windows goes this way).

Blueprints are on **Automation > Blueprints & Images** in Corporate Redesigned and on **Automation >
Blueprints & Templates** in Modern and Cloud. They need the `vm.create` permission. A blueprint is
seen in the tenant of the account that saved it; an admin's is seen by everyone. Only the one who
saved it, or an admin, changes or deletes it.

## What a blueprint holds

- the source: a library image, or Linux or Windows template;
- cores, memory, CPU type and the size of the boot disk (empty keeps the size of the image or
  template; a larger value grows the disk after the clone);
- up to four NICs with bridge, VLAN, model and firewall (a template source may keep the template's
  own);
- the Cloud-Init user, SSH public keys, IP configuration (DHCP, static or none), DNS servers, search
  domains and whether packages are upgraded at the first boot (Windows keeps no user, keys or search
  domains: cloudbase-init sets the password on its own administrator account);
- tags, and whether the VM starts after a deploy;
- **High availability**: whether the VM goes into HA, its max restart and max relocate (0 to 10, 1 by
  default) and an optional HA group. The group is a name of the cluster deployed to; a cluster that
  keeps HA placement in rules (Proxmox VE 9) takes none, add the VM to a node affinity rule there (a
  deploy with a group fails there before it clones anything);
- **Locked at deploy**: which of these settings a deploy may not change. Anything not locked can be
  changed for each VM.

A blueprint keeps no password. The deploy dialog asks for one where a VM needs it (Windows always).

## Deploying one

**Deploy** on a blueprint asks for the cluster, node, storage, the VM name and VM ID (empty takes
the next free one of your tenant's range), the address of a static IP configuration and the
password. Three folded groups follow:

- **Settings for this VM**: the blueprint's hardware, NICs, Cloud-Init and tags, filled in. A change
  goes into this one VM; the blueprint stays as it is. What the blueprint locks is shown and cannot
  be changed. A setting emptied here (keys, tags, DNS, the CPU type, the Cloud-Init user, the IP
  mode set to none) is removed from the VM, so it does not keep what the template has there; a
  setting the blueprint itself leaves empty keeps the template's, as before.
- **High availability**: HA on or off with its limits and group. The HA groups of the cluster are
  read when the group is opened. An account without `ha.config` cannot switch HA on here; where the
  blueprint has it on, switching it off is the way to deploy.
- **Access**: a resource pool the VM goes into (what the pool grants, LDAP and OIDC groups included,
  reaches the VM), and accounts that get a permission rule on the new VM: full control (the default
  of a VM rule), operate (view, console, start, stop, restart) or view (view and console). The level
  starts at the first one the account may hand out itself. The pools and accounts are read when the
  group is opened. The pool and the rule are written once the VM is configured, so nobody gets a VM
  the template's settings are still on; a deploy that fails before writes neither.

The deploy runs on the server: the template (built first where needed), the full clone, the
settings, the disk size, the pool and the accounts, HA, the start. With HA and a start, the HA stack
starts the VM. Its progress shows in the dialog and under **Recent deploys**.

### What a deploy asks of the account

A deploy asks what the routes that do each part on their own ask:

| For | Permission |
|---|---|
| any deploy | `vm.create`, on a cluster the account is not confined on |
| starting the VM afterwards | `vm.start` |
| putting it into HA | `ha.config` |
| putting it into a pool | `pool.assign` |
| handing it to accounts | `admin.users`; never more than the account holds itself, and only to accounts of its own tenant unless it is a global admin |

A name that is no account, and one of another tenant for an account below a global admin, get the
same answer (400, `field: access`), and only an account that may hand out VMs at all is told: a
deploy is no way to find out which names exist. A template build and the clone can take a while, so
the job weighs the rule again right before it writes it: when the deploying account was disabled,
held to the Client Portal, deleted or made again under its name, lost `admin.users` or a permission
of the rule in the meantime, or an account it names was deleted, made again under the same name or
moved to another tenant, the deploy fails at Access and writes no rule. The pool is weighed the same
way: an account that was disabled, held to the Client Portal, is gone or made again, lost
`pool.assign`, or is now confined on the cluster puts the VM into no pool, and the deploy fails at
Access. A deploy asked for with an API token writes neither once that token is revoked or expired.

The tenant quota counts a VM cloned from a library template that is already on the cluster with the
disk that template has, which an edit of the image does not change.

Without `vm.start` the dialog leaves the VM stopped. Over the API, a deploy that leaves `start` out
takes the blueprint's choice; for an account without `vm.start` the VM then stays stopped, and the
answer says so (`start: false` and a warning, also in the deploy log). A deploy that sends
`start: true` without `vm.start` is refused (403, `required: vm.start`). Earlier versions did not
ask for `vm.start` at a deploy: a script that sends `start: true` on every deploy needs the right
for its account now, or `start: false`.

An account without `ha.config` deploys a blueprint with HA on by switching HA off for that VM
(`ha_enabled: false`). A blueprint that locks HA on cannot be deployed by such an account at all:
the server answers 403 naming `ha.config` (it never drops HA on its own). Give the account
`ha.config`, or unlock HA in the blueprint.

A setting a blueprint locks is refused by the server when a deploy sends it changed (400 with the
field).

### From Create new VM

In Corporate Redesigned, **Create new VM > General > From a blueprint** lists the blueprints you see
(read when the list opens). Picking one turns the wizard into a blueprint deploy onto this cluster:
General (node, template where the blueprint has a template source, storage, name, VM ID and tags,
taken from what the wizard had), Hardware, Network, Cloud-Init, HA and access, and Confirm with what
was changed from the blueprint. **Empty VM instead** goes back to the wizard as it was.

## Over the API

- `GET /api/blueprints`, `POST /api/blueprints`, `PUT /api/blueprints/<id>` (the whole object),
  `DELETE /api/blueprints/<id>`. The fields `ha_enabled`, `ha_max_restart`, `ha_max_relocate`,
  `ha_group` and `locked` (any of `cores`, `memory`, `cpu`, `disk_gb`, `nics`, `ciuser`, `sshkeys`,
  `ip_mode`, `nameserver`, `searchdomain`, `ciupgrade`, `tags`, `ha`) are part of the object.
- `POST /api/blueprints/<id>/deploy` takes, next to where to, any of those setting keys for this VM
  (a key left out keeps the blueprint's value), `pool` and `access: {users, permissions,
  inherit_role}` as the VM ACL route takes it. A key sent empty removes that setting from the VM. It
  answers 202 with `changed`, `start` (whether the job starts the VM), `ha`, `access`, `pool` and
  `warnings`.

## Custom images of the library

A custom image of the template library is edited in place (the pencil on its row or card): name,
image URL, SHA-256 checksum, default user, cores, memory, disk size, tags. Its id stays, so the
blueprints that name it keep working. Templates a cluster already built from the image stay what
they are, and blueprint deploys there go on cloning them until they are deleted; the next build takes
the new URL. With a checksum, a download that has another one is not imported. A login in the image
URL is shown as `****`; sent back exactly as the catalog shows it now, the stored one stays. A changed
URL that still has `****` for its login is refused (400, `code: IMAGE_URL_MASKED`): type the whole URL
with its login. An image URL or checksum someone else saved after you opened the image is not written
over (409, `code: IMAGE_CHANGED`): open the image again. Over the API that takes `was: {image_url,
sha256}`, the two as the catalog showed them when you read the image; without it, only a change made
while the request runs is caught. Only the one who added an image, or an admin,
changes it (`PUT /api/templates/custom/<id>`). Adding, changing and deleting a custom image is in the
audit log. A build that has started takes the image as it was when the deploy was asked for.

The node downloads the image, but PegaProx checks where from: each hop of a redirect and the
download itself are looked up and checked by PegaProx (the LAN yes, the node's own loopback and
metadata addresses no). A plain `http` image goes to the address PegaProx checked, with the name in
the `Host` header, so the node does not look the name up again. An `https` image keeps its name and
wget checks the certificate against it. So the name of a plain `http` mirror has to resolve on
PegaProx to an address the node reaches.

The library is one catalog for every tenant, and a blueprint names its image by id: whatever the
image URL serves is what the next template build on a cluster imports for every blueprint on it.
So a new image URL or checksum of an image that blueprints of other accounts use is an admin's
change, also when such a blueprint is saved while the change is on its way. The one who added the
image gets a 403 (`code: IMAGE_IN_USE`) that says how many of those blueprints they can see; one of
another tenant is not counted for them. The audit entry of the change lists the blueprints on the
image by name. Name, description, sizes
and tags stay theirs to change. A checksum pins the content: without one, the server at the URL
decides what a build gets, so set one for an image others build on.

The answer of a change counts what uses the image: `in_use.blueprints` (the blueprints you see),
`in_use.templates` (templates built from it that you may see and that the last guest list of the
cluster still has, each once however often it was rebuilt; a VMID a later build of another image
took counts for that image) and `in_use.templates_unread` (built ones on clusters whose guest list
PegaProx has not read since it started, so it cannot tell whether they are still there).
