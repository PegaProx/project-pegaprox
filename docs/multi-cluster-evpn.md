# Multi-Cluster EVPN: the checks

A cross-cluster EVPN vNet is the same EVPN controller, zone and vNet on every member cluster,
built through the Proxmox VE API of each one. PegaProx does not build the underlay: the
nodes have to reach each other, BGP has to get through on TCP 179 and VXLAN on UDP 4789, and
the links have to carry a full vNet frame with the VXLAN header around it. The checks below
tell whether that is so, before the vNet is created and after it is applied. They are in the
Multi-Cluster EVPN page (Corporate Redesigned and Modern; Cloud has no such page) and need
the permissions `sdn.manage` and `admin.settings`, and every cluster involved without being
confined to some guests (a tenant that owns the cluster is fine).

None of the checks changes a cluster. They read over SSH with the node credentials PegaProx
already uses, and over the Proxmox VE API.

## Before the create: Run checks

**Run checks** in the create form runs two lists at once and shows them in one row per node.

### Each node on its own

PVE version (8 or later), FRR, frr-pythontools, the FRR service, ifupdown2, the
`source /etc/network/interfaces.d/*` line, IP forwarding and NTP, as since 1.5.0.

### Between the nodes

Every online node of every picked cluster probes every peer. The peers are the addresses in
the **peers** field; with that field empty they are the addresses PegaProx reaches the nodes
on, and the page says which of the two it used. A node leaves out its own addresses. A
loopback, multicast or link-local address (169.254.0.0/16, fe80::/10) is refused as a peer.
Per peer the node runs:

- one ping;
- a TCP connect to port 179, closed at once. *Open* means a BGP daemon answers, *refused*
  means the way is open and nothing listens yet (what you expect before the apply), *no
  answer* means something drops it on the way;
- one UDP datagram of one byte to port 4789. A *port unreachable* coming back means the way
  is open. Silence is a warning, not a pass: after the apply VXLAN listens there and answers
  nothing, before it silence means something drops UDP 4789;
- one more ping with the don't-fragment bit set, at the size a full vNet frame has once VXLAN
  wraps it, and the MTU of the interface the node routes to the peer over.

The **vNet MTU** next to Run checks is what the guests send on the vNet: 1500 unless their NIC
is set lower. VXLAN adds 50 bytes over IPv4 and 70 over IPv6, so a 1500 vNet needs an underlay
of 1550 (or 1570). A 1500 underlay fails this, and the hint offers both ways out: raise the
underlay MTU (9000 is common) on every node and every link between the sites, or keep the
vNet at 1450 (the zone MTU, and `mtu=1` on the guest NICs so they take the bridge's).

The host firewall of every node is read over the API: the datacenter options and rules, the
security groups they use, and the node's own options and rules, in the order the host chain
has them (host rules first). The item says which rule accepts or drops TCP 179 and UDP 4789,
or that nothing accepts them and the input policy is DROP. A rule that depends on what
PegaProx cannot match (an interface, a destination, an IP set, a group it could not read)
makes the item a warning. A `source` of plain addresses and networks is matched against the
peers. The firewall item is read even when SSH to the node fails.

Each item is *ok*, *warning*, *failed* or *not known*, with a hint how to fix it. A node or
a peer that could not be probed is never passed: a node that ran out of time says how many
peers it did not reach, an unreachable or offline node has every item unknown. With the
peers field empty, an online node PegaProx found no address for is no target: its row gets
the warning *Probed by the other nodes: not probed*, and every other node says how many
nodes it could not probe for that reason. When the peers change after a check, the page
says the check probed other ones.

Scale: one SSH command per node, 8 clusters at a time and 8 nodes per cluster, more for a
big cluster so it goes through in about five rounds (40 at the most: 200 nodes in five
rounds). Up to 64 targets every node probes every one of them, so each pair of nodes is
probed both ways. Above that the pairs are shared: of two nodes whose addresses are
targets one probes the other, so each pair is probed once and a node of 200 probes about
100; a peer that is no node's address is still probed by every node. A node probes 32 peers
side by side, up to 64 for a long list, at most 256 peers. The whole check has 90 seconds and
the script on one node 55; a node late in the queue gets the time that is left, and one with
too little left is not started and says so. The node's firewall is read beside its SSH
command. The answer's `coverage` says how many probes from a node to a peer were planned,
how many came back and which nodes had no address.

## After the apply: Verify

The row of a span has **Verify**. It reads on every online node of every member, read-only
(`vtysh`):

- `show bgp l2vpn evpn summary`: every peer of the span has an established session (and how
  many EVPN routes came in); a peer the node has no session to fails;
- `show evpn vni <vni>`: the span's VNI is on the node, with the remote VTEPs it learned. A
  member cluster none of whose peers the node learned fails by name; a single peer missing
  is a warning.

A node that could not be read, or without FRR, is unknown. The row keeps the last check and
shows it the next time it opens.

### Peer alerts

The first Verify switches on the peer alerts of the span (the row says since when and by
whom, and **Stop** switches them off; both are in the audit log as
`multi_sdn.vnet_watch_on` and `multi_sdn.vnet_watch_off`). Every 15 minutes the active
instance reads the span again and raises the alert *Cross-cluster EVPN peer down*
(metric `multi_sdn_bgp_peer`, severity warning) once for every member cluster on which a
session that was established is not any more. It goes out like every other alert: push,
plugins and the configured webhook channels. A node that cannot be read raises nothing and
keeps what it had up for the next read. A Verify of a span whose peer alerts are on compares
the same way and raises the same alert for a session that went down since the last read, so
a click between two watch passes does not hide the drop from the alert. A standby watches
nothing; the spans watched go over with the sync, so a promoted standby goes on.

## The runbook

**Download runbook** in the row of a span writes it down in Markdown, for change records and
for reading it again later:

- the values chosen (vNet, alias, zone, controller, VNI, VRF-VXLAN, ASN, peers, subnets,
  members, who created it and when);
- per member cluster the objects and what this span made there, with the `pvesh` lines that
  make the same by hand (the alias shell-quoted; an alias with a code fence or a line break
  is left out of the line, and the runbook says so);
- the last checks of each member this instance stored (Run checks, each node and between the
  nodes), with when and by whom, and what was not probed;
- the last Verify and whether the peer alerts are on;
- the `vtysh` commands that read it on a node.

The checks are kept on the instance that ran them (not synced to a standby), the latest per
cluster and per span.

## API

| Route | What it does |
|---|---|
| `POST /api/multi-sdn/prerequisites` | Each node on its own (since 1.5.0); now also kept for the runbook |
| `POST /api/multi-sdn/underlay-checks` | Between the nodes. Body: `cluster_ids`, `peers` (list or comma-separated), `vnet_mtu` (1280 to 9216, default 1500). Answer per node with `planned` and `probed`, and `coverage` for the whole check |
| `POST /api/multi-sdn/vnets/<id>/verify` | Verify after the apply; switches the peer alerts on unless the body says `{"watch": false}`, and raises the peer alert itself when the span was watched and a session went down |
| `GET /api/multi-sdn/vnets/<id>/verify` | The last Verify kept, with `checked_at`, `checked_by` and `watch` |
| `DELETE /api/multi-sdn/vnets/<id>/verify` | Switches the peer alerts off; the last check stays |
| `GET /api/multi-sdn/vnets/<id>/runbook` | The runbook as `text/markdown` |

All of them need `sdn.manage` and `admin.settings`, as an API token does too. A caller confined
to some guests of a member gets 403 on the checks and 404 on the reads of a span.
