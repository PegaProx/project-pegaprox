# Clusters: pausing one, and one added twice

## Pausing a cluster

A cluster that is in maintenance (a network move, a rack swap, a long upgrade window) can
be **paused**. PegaProx keeps everything it knows about the cluster, its connection
settings, its balancing and HA settings, its schedules, rules and permissions, but makes
no calls to it at all until it is resumed:

- no polling and no live view, no metrics, no guest search index and no drift scans;
- no balancing, no cross-cluster balancing and no PegaProx HA monitoring of its nodes;
- no scheduled jobs: scheduled tasks and actions, snapshot policies, scheduled rolling
  updates, replication jobs from or to it, the weekly restore tests;
- no OCFS2 status loop and no SSH to its nodes;
- no alerts. The cluster is shown as **Paused**, not as offline, and nothing about it is
  raised as an alert while it is paused. An auto-failover of a Site Recovery plan whose
  source is the paused cluster is held: a pause is no outage.

A scheduled job that comes due while its cluster is paused is skipped, with a line in the
log. It is not kept for later: a job with a fixed time (a scheduled task or action, a
snapshot policy, a rolling update) runs at its next time after the resume. A replication
job runs once at its first check after the resume, as it would after any pause in its
schedule; the runs it missed do not pile up.

Nothing is switched off on the cluster itself. Self-fence agents and the HA settings stay
as they are, as when PegaProx itself is stopped.

**Resume** brings the cluster back as a start of PegaProx would: PegaProx logs in again,
and polling, balancing, the HA monitor, the schedules and the alerts come back.

### Where

In Corporate Redesigned, the cluster's **Settings** tab has a *Pause cluster* section with
**Pause** (with an optional note, for example the maintenance window or a ticket number)
and **Resume**. While a cluster is paused, the tree, the head of the cluster and the
dashboard say *Paused*, and the head shows who paused it, when, and the note.

Over the API:

```
POST /api/clusters/<id>/pause     {"note": "switch swap in rack 4"}   # note optional, 500 characters at most
POST /api/clusters/<id>/resume
```

Both need `cluster.config` on the whole cluster (as the connection settings do), a caller
that is not confined to a part of the cluster, and, like every write, the header
`X-Requested-With: XMLHttpRequest` (or a matching `Origin`). Each one writes an audit
entry (`cluster.paused`, `cluster.resumed`). A second pause answers 409 `CLUSTER_PAUSED`,
a resume of a cluster that is not paused 409 `CLUSTER_NOT_PAUSED`. Proxmox VE clusters,
XCP-ng pools and Incus clusters can be paused; an ESXi host is not. A paused Incus cluster
is not dialled at all, its certificate stays in its trust store and the guest IDs stay as
they are.

`GET /api/clusters` carries `paused`, `paused_by`, `paused_at` (UTC, ISO 8601) and
`paused_note` for each cluster. A paused cluster also has `connected: false`; read `paused`
first. Routes that ask for a connected cluster answer 503 with `paused: true` and the code
`CLUSTER_PAUSED`; re-configure and the connection check answer 409 `CLUSTER_PAUSED`, since
both would log in to it. Its settings can still be edited while it is paused, for example
a new address before it comes back.

### With HA and the federation

On a PegaProx HA group, pause and resume run on the active instance, as every write does
(a standby forwards them). The pause is stored with the cluster, so a standby holds its own
manager of the cluster with the next sync, and a promoted standby starts with the cluster
paused.

In a federation (linked mode), another site shows the cluster as paused, not as offline.
Pause and resume are done at the site that leads the cluster, like its other settings, and
a mirror of an enrolled cluster carries the pause, so a site that adopts it keeps it
paused.

## A cluster added twice

Proxmox VE 9.3 gives every cluster a random identifier (`/etc/pve/cluster-id`), reported
by `GET /cluster/status` on the entry of the cluster; a node on its own reports its id on
its node entry. PegaProx reads it on every connect and keeps the last one it saw with the
cluster (`pve_cluster_id` in `GET /api/clusters`).

- **Adding** a Proxmox VE cluster that is configured already, through any of its nodes, is
  refused with 409 and the code `cluster_already_added`. The answer names the entry it is
  configured as (`existing_cluster`: `{id, name}`). An API token PegaProx created during
  the refused login is removed again.
- **Re-configuring** an entry so that it points at a cluster that is configured under
  another entry is refused the same way. Re-configuring an entry onto its own cluster is
  fine.
- Two entries that are configured already with the same id (added before this check, or
  through a node that did not report the id) are left as they are. Both are marked in the
  cluster list with the other entry's name (`also_added_as`; *Added twice* in Corporate
  Redesigned); nothing is removed or blocked. Remove the one you do not want.

The id is only there where the node PegaProx talks to runs Proxmox VE 9.3 or newer: a node
of 9.2 answers without it, even in a cluster whose other nodes run 9.3. Without an id
nothing is refused and nothing is guessed. XCP-ng pools and ESXi hosts have no such id and
are not compared.

### Incus

An Incus cluster is told by its server certificate: every member presents the same one,
so the SHA-256 fingerprint PegaProx pins is the cluster's identity ([incus.md](incus.md)).

- **Adding** an Incus cluster whose certificate an entry is pinned to already, through any
  member, is refused with 409 `cluster_already_added`, with `existing_cluster` as above. With
  a trust token this is checked against the fingerprint the token names before the token
  is used, so a refused add does not spend it; it is checked again once PegaProx connected.
  The manual way checks the fingerprint the admin confirmed.
- **Re-configuring** with a new token onto a cluster another entry is pinned to is refused
  the same way.
- A standalone server has a certificate of its own; two standalone servers are two
  clusters.

Changing a cluster's address with `PUT /api/clusters/<id>` or `PATCH /api/clusters/<id>/config`
does not log in to the new address before it is saved, so these two are not refused. A new
host drops the id read at the old one; if the new address turns out to be a cluster
configured under another entry, both entries are marked after the next connect.
