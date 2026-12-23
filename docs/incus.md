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
- A guest's configuration (read only; what holds code or a secret, like cloud-init,
  `environment.*` and every `user.*` value, is masked, the key names stay) and what the
  guest reports: host name, OS and addresses. A VM
  reports them only while the `incus-agent` runs in it.
- Power actions: **start**, **stop** (a hard stop, as in Proxmox VE), **shutdown** (a
  clean stop; Incus waits up to 10 minutes for the guest), **reboot**, **reset** (a forced
  restart), **suspend** and **resume** (a paused VM, a frozen container). A guest that is
  not in a state for the action is refused at once (`409`).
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
  failing (its guests stay listed, with status unknown).

Not yet: creating, cloning or deleting guests, changing their configuration, snapshots,
consoles, migration, maintenance, backups, the balancer and HA. Scheduled tasks
(start, stop, snapshot, backup) are refused for an Incus cluster with a message saying so.

## When the certificate of the cluster changes

PegaProx pins the certificate it enrolled against; the members of a cluster share it. A
cluster whose certificate changed (ACME, `incus cluster update-certificate`) goes offline
with `INCUS_CERT_CHANGED`, and PegaProx never takes the new certificate on its own:
re-configure the cluster with a new trust token, which pins the certificate the token
names. See [SECURITY.md](SECURITY.md#9-incus-clusters-the-client-key-and-the-pin).

## With PegaProx HA

The identity and the guest IDs are synced to a standby, which builds its own manager of
the cluster and reads from it; actions go through the active instance. A standby hands out
no new guest IDs.
