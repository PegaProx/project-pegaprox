# Clusters: pausing one, one added twice, and one behind a reverse proxy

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

## A cluster behind a reverse proxy

**Not recommended.** A reverse proxy in front of Proxmox VE counts as insecure: TLS ends
at the proxy, and PegaProx cannot vouch for what sits between the proxy and the nodes, or
for the proxy itself. Use it only when the cluster cannot be reached directly. The add
dialog says so whenever the switch is on.

Some sites put a reverse proxy (nginx, HAProxy, Traefik, Caddy, ...) in front of
pveproxy and reach the Proxmox VE API only through it. PegaProx can be told so per cluster
with the switch **Reached through a reverse proxy** in the add dialog (`via_proxy` over
the API). It is for Proxmox VE clusters only, and only an administrator can turn it on or
off.

This is not PegaProx's own reverse proxy mode (*Settings*, `PEGAPROX_BEHIND_PROXY`), which
is about PegaProx itself being served behind a proxy. This switch is about PegaProx
reaching a cluster through one.

### What changes with the switch on

- **The name stays.** PegaProx sends every request to the host name you entered, with
  that name in SNI and in the `Host` header: API calls, logins and ticket mints, the VNC
  console, the VM terminal. Without the switch and with certificate checking off,
  PegaProx swaps the name for its IP address after the login; a proxy that picks its site
  by name then answers with another site (often `421 Misdirected Request`).
- **One door.** Every call goes to the configured host and API port (`api_port`, the
  proxy's port). PegaProx does not look up fallback hosts among the node addresses the
  cluster reports, and it does not use fallback hosts stored before the switch. The
  connection check, the QDevice view, PegaProx HA (also when it looks for the quorate
  side of a split) and the fence check of Site Recovery ask the proxy alone as well. An
  address entered for a node under *node endpoints* ([node-endpoints.md](node-endpoints.md))
  is that node's address for SSH as before, but the API connection does not fail over
  onto it: on the proxy's port it would be a way past the proxy.
- **The QDevice view** shows whether the cluster has a QDevice and how it is set up, but
  not what each node's daemon says of itself: the proxy may hand each request to another
  node, so no answer through it is tied to a node. No node counts as connected to the
  QNetd host there, for the alert rule, the Prometheus export and the quorum check of a
  rolling update alike (which therefore waits on a two-node cluster with a QDevice).
- **No automatic failover from it.** Site Recovery does not fail over on its own from a
  source cluster behind the proxy: a proxy that is away looks like a site that is down
  while its guests run on, and with one door nothing tells the two apart. The plan's
  auto-failover is held (the log says so once); an emergency failover by hand works as
  before.
- **The proxy is no node.** PegaProx does not take the proxy's address for the address
  of a node: no SSH login (with the cluster's credential or the one an operator types for
  the node shell) goes to the proxy host, and the VNC SSH tunnel (`vnc_tunnel`) is not
  used for such a cluster.
- **Remote migrations into it.** A cross-cluster migration, a replication job, Site
  Recovery or the cross-cluster balancer that moves a guest into the cluster names the
  proxy and its port as the target endpoint and pins the proxy's certificate. The source
  node has to reach the proxy for that. With a transfer network
  ([transfer-network.md](transfer-network.md)) the target node is dialled at its transfer
  address as before.

### What the proxy has to pass

- PVE's API at the root of the name (`/api2/json/...`), not under a sub-path, and no
  redirect: PegaProx follows none.
- The `Host` header as PegaProx sends it.
- Websocket upgrades: the consoles and the VM terminal use them
  (`/api2/json/nodes/<node>/<type>/<vmid>/vncwebsocket`), and so does a remote migration
  into the cluster.
- Long timeouts. A console can stay open for hours, and a remote migration keeps its
  connection for as long as the copy takes. Short proxy timeouts end those in the middle.
- Large request bodies, if you upload ISO images or templates through PegaProx.

An nginx example to start from (adapt names, certificates and the address of pveproxy):

```nginx
server {
    listen 443 ssl;
    server_name pve.example.com;
    ssl_certificate     /etc/nginx/ssl/pve.example.com.crt;
    ssl_certificate_key /etc/nginx/ssl/pve.example.com.key;

    location / {
        proxy_pass https://192.0.2.11:8006;
        # the leg to pveproxy, verified: the CA of the nodes' certificates (the cluster's
        # /etc/pve/pve-root-ca.pem, copied here) and a name in the node's certificate
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /etc/nginx/ssl/pve-root-ca.pem;
        proxy_ssl_name pve1;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_redirect off;
        proxy_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
        # the largest ISO or template you upload through PegaProx (it takes 100 GB at most
        # unless PEGAPROX_MAX_UPLOAD_SIZE says otherwise)
        client_max_body_size 100g;
    }
}
```

The cluster is then added with host `pve.example.com` and API port `443`. `pve1` stands
for the host name of the node behind `192.0.2.11`: the certificate Proxmox VE makes for a
node carries its host name and its address. A node with a certificate of your own (ACME
for one) is verified against that certificate's CA instead.

### What still needs the nodes directly

The proxy carries the Proxmox VE API, nothing else. Everything PegaProx does over SSH goes
to the nodes themselves, at the addresses the cluster reports for them (or the ones under
*node endpoints*), on the cluster's SSH port: the node shell, updates and rolling updates,
the hardening checks, Ceph and OCFS2 work, PegaProx HA's node checks and actions, and the
other node commands. For those the nodes have to be reachable from PegaProx by SSH. Where
they are not, switch SSH off for the cluster in its settings; the features that need it
then say so. Behind the proxy PegaProx does not look a node's name up in DNS when its
reported address does not answer: this box's resolver may know another host of that name,
and the SSH login would go there. Name the address under *node endpoints* instead.

Joining a node to the cluster, the check of a transfer network and the *Open in Proxmox*
links of a node work with node addresses as well. Joining a node runs `pvecm add` on the
new node (over SSH) with the corosync address of a member from the cluster's join
information; only where that names none does PegaProx take the configured host, which
here is the proxy and no node to join.

### TLS ends at the proxy

With the switch on, the certificate PegaProx sees is the proxy's, not the nodes'.

- **Certificate checking on:** give the proxy a certificate this PegaProx trusts (from a
  CA in the system's CA store). A certificate PegaProx does not trust refuses the add
  with *its certificate is not trusted by this PegaProx*.
- **Certificate checking off** is allowed, but then the leg from PegaProx to the proxy is
  not verified: whoever sits on that path can read the cluster's login and every API call.
  The add dialog says so, the answer of the add carries the warning
  `PROXY_TLS_UNVERIFIED`, and the audit entry names it.

The leg from the proxy to pveproxy is the proxy's to secure; the nginx example above
verifies it (`proxy_ssl_verify` with the cluster's CA).

### Who may switch it, and the audit log

- Only an administrator turns the switch on or off, when adding, editing or
  re-configuring a cluster. Anyone else gets 403 with the code `PROXY_NEEDS_ADMIN`; sending
  the value the cluster has already is fine. A cluster type other than Proxmox VE gets 400
  `PROXY_PVE_ONLY` for `via_proxy: true`, and a value that is not a boolean is refused
  with 400. Left out or `null`, it stays what it is.
- Each of these writes an audit entry with who did it, the cluster, the host and port,
  and whether certificate checking is on or off:
  - `cluster.proxy_on`: a cluster added with the switch on, or switched on;
  - `cluster.proxy_off`: switched off;
  - `cluster.proxy_address`: a new host or API port while the switch is on.
  With certificate checking off, `cluster.proxy_on` and `cluster.proxy_address` are
  written as warnings.

### Over the API

```
POST  /api/clusters                {"name": "lab", "host": "pve.example.com", "api_port": 443,
                                    "user": "root@pam", "pass": "...", "ssl_verification": true,
                                    "via_proxy": true}
PATCH /api/clusters/<id>/config    {"via_proxy": false}
```

`via_proxy` (boolean, default `false`) is taken by `POST /api/clusters`,
`PUT /api/clusters/<id>`, `PATCH /api/clusters/<id>/config` and
`POST /api/clusters/<id>/reconfigure`; a re-configure that leaves it out keeps it. It is
read back in `GET /api/clusters`, in `GET /api/clusters/<id>/config/export` and in the
report of the connection check. When it is switched, or the host changes while it is on,
PegaProx logs in to the cluster afresh; a login that was on its way then is dropped. Such
an edit, an add with the switch on and a re-configure that switches it or moves the proxy
are stored before they are answered or audited: one that cannot be stored answers 500 and
changes nothing. The own root passwords of nodes it clears are put back then (an answer
names any it could not put back, under `node_passwords_cleared`), and the login stays. Such
an edit and a re-configure of the same cluster do not undo each other: a
re-configure during which such an edit landed answers 409 `CLUSTER_CHANGED`, and so does
such an edit that lands while a re-configure puts its new connection in place; neither
changes anything then. An edit that sends `via_proxy` is checked again as the cluster is
when it is made, so a value that was the old one is a switch, an administrator's, once an
administrator switched the cluster meanwhile.
With certificate checking off the answers of the add, the re-configure and an
edit that touches `via_proxy`, `host` or `ssl_verification` carry

```
"warnings": [{"code": "PROXY_TLS_UNVERIFIED", "message": "..."}]
```

When the proxy answers the login with something other than Proxmox VE (a `421` for a name
it has no site for, a `502` while pveproxy is down), the add says which status came back.

The connection check of such a cluster probes the proxy alone, and does not warn that the
cluster has no fallback host.
