# Client Portal

The Client Portal plugin gives the customers of a hoster a page of their own at `/portal`.
A customer signs in there and sees only the guests granted to them, by a VM ACL row or a
resource pool. Admins who open it are sent to the dashboard.

What customers may do is set in the plugin's `config.json`: in PegaProx under
**Settings > Plugins** with the *Edit config.json* button of Client Portal, or as the file
`client_portal/config.json` in the plugins folder of the install. The plugin reads the file on every request: a
change counts at once, no restart needed.

## The settings

| Key | Default | What it does |
|---|---|---|
| `portal_title` | `Client Portal` | The title of the page |
| `allowed_actions` | `vm.view`, `vm.start`, `vm.stop`, `vm.console` | Which power actions and the console the portal offers: `vm.start`, `vm.stop` (stop and shutdown), `vm.restart` (reboot), `vm.console`. The customer needs the right on the guest as well |
| `show_resource_usage`, `show_ip_addresses` | on | What the guest list shows |
| `allow_password_change` | on | A local account may change its password in the portal |
| `allow_snapshots`, `max_snapshots_per_vm` | on in the shipped file, `5` | Snapshots of the customer's guests, at most this many per guest |
| `custom_logo_url`, `theme_color` | none, `#e57000` | The look of the page |
| `allow_iso_mount`, `iso_storage`, `allowed_isos` | off | Mounting an ISO: every ISO on the storage `iso_storage`, or the volumes listed |
| `allow_destroy` | off | A customer may delete a guest of their own, after typing its name |
| `allow_ct_create`, `ct_create` | off | Containers from the templates listed, on the cluster, node, storage and bridge given |
| `allow_vm_create`, `vm_create` | off | VMs cloned from the templates listed, see below |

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
fresh read of the cluster before it clones. (A template whose config cannot be read when
the form loads is listed anyway; the create refuses it until it can be read.)

- It is a QEMU template on the configured node, and its VMID is in `templates`.
- It has a Cloud-Init drive, and a boot disk with a `size=` in its config.
- It brings no Cloud-Init user data of its own (`cicustom` with `user=`): PVE would use it
  in place of the login the customer asked for. Vendor, network and meta snippets are fine.
- Its sockets alone fit `max_cores`, and its boot disk plus its other disks fit
  `max_disk_gb`. A template with data disks gets the boot disk only up to what they leave.
- **It is yours.** No VM ACL row names it, it lies in no tenant's VMID range
  (`vmid_range_start` to `vmid_range_end` of any tenant), and it is in no pool. A template
  that is someone else's is left out, and the PegaProx log says why
  (`vm_create template 9000 is left out: ...`).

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
  none. Proxmox VE confirms each ID before it is taken, and an ID another portal create or
  an ESXi migration of this PegaProx is about to use is skipped.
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
tenant that is two for all of its accounts together.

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

- A VM whose configuration, resize or ACL grant fails is deleted again.
- A clone that fails is left to Proxmox VE, which removes a failed clone itself. If
  PegaProx stopped waiting for it (after 30 minutes) it may still finish; the audit line
  names the VMID to look at.

### What the form refuses

- A hostname that is no single DNS label: letters, digits and hyphens, at most 63, not
  starting or ending with a hyphen.
- A user name that is not lowercase letters, digits, `-` and `_` (at most 32, starting with
  a letter or `_`), and `root`.
- A password shorter than 8 characters, with a NUL or a line break, or one that looks like a
  password hash (one that starts with `$6$`, `$5$`, `$1$` or `$2y$`, for example): Proxmox
  VE would store such a password as the hash, and the customer could not log in with it.
- An SSH key that is not one OpenSSH public key on one line.
- Cores, memory or disk outside the limits above, or a disk smaller than the template's
  boot disk.
