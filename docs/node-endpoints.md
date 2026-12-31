# Node addresses and ports

PegaProx reaches a cluster at one host and talks to Proxmox VE there. For anything that
has to go to a particular node (SSH, the node shell, a failover onto it) it resolves
that node's own management address out of the API and dials it on the cluster's SSH port
(`ssh_port`, default 22) or API port (`api_port`, default 8006).

That holds for a cluster whose nodes PegaProx can route to. It does not hold when the
nodes sit behind a forward: one public address with a port per node, a jump host, a node
moved behind its own firewall. There the addresses the nodes report for themselves are
exactly the ones PegaProx cannot reach, and one port per cluster cannot name five
listeners on one address.

If none of the addresses the cluster reports for a node answers, PegaProx looks the node's
name up with the resolver of its own host and uses an answer only when it answers the
probe and a host key for that address and the node's SSH port is already pinned in
`config/.ssh_known_hosts` from an earlier connection. Otherwise the name gives no address,
and a node endpoint with a `host` (below) is the way to name one.

The `ssh` and `scp` commands PegaProx starts on its own host (the HA checks and the SSH
fence, the node reads, the fallback of node commands, the ESXi commands and copies of a
migration that run here) read that file too. Where it pins a key for the host and port a
command dials, the command runs with `StrictHostKeyChecking=yes` and takes no new key there;
an unknown host is still trusted on first use (`accept-new`), except in strict mode
(`PEGAPROX_SSH_STRICT_HOST_KEYS=1`) and on a standby.

**Node endpoints** name what deviates, per node.

## Setting them

In the cluster's **Settings** tab, section *Node addresses and ports*: one row per node,
with an address, an SSH port and a GUI port. Every field is optional: an empty address
is found as before (the one the node reports, probed), an empty port is the cluster's.
That is every field of every node until an operator fills one in, and a cluster with no
entries behaves exactly as before. A node that is offline has a row as well.

Over the API it is the field `node_endpoints` of `PUT /api/clusters/<id>`,
`PATCH /api/clusters/<id>/config` and `POST /api/clusters`:

```json
{
  "node_endpoints": {
    "node01": {"host": "203.0.113.9", "ssh_port": 2201, "api_port": 8006},
    "node02": {"host": "203.0.113.9", "ssh_port": 2202, "api_port": 8007},
    "node03": {"ssh_port": 2203}
  }
}
```

`host` is a bare host name or address: no scheme, no path, and no port glued to it
(the port has its own field). The ports are 1..65535, the keys node names, and the map
takes at most 512 nodes. Anything else is a 400, naming the node and the field, rather
than a save that silently drops what was typed; adding a cluster, a re-configure and an
edit check it alike, and a backup restore drops a map that does not pass. A node whose
entry ends up empty is not stored.

Changing it needs `cluster.config` on the whole cluster.

### It needs the credential again

A new address or a changed port moves where the cluster's password or API token secret
is offered, so the same rule applies as to `host`, `fallback_hosts` and `ssh_port`: the
request has to carry the credential again, else it is refused with `CREDENTIAL_REQUIRED`.
The answer names the field: `api_token_secret` for a token somebody entered, `pass`
otherwise, also where PegaProx made the token itself. The UI asks for it and sends it
with the save.

Proxmox VE is asked first, at the address the cluster is on now. When it refuses the
credential, or the password belongs to an account with two-factor authentication, the
answer is `CREDENTIAL_REFUSED` and nothing changes. The edit goes through unchecked when
there is no answer, when the cluster is paused, with another cluster host (a fallback as
well) in the same edit, and for a password while PegaProx is connected to a node that has
its own root password.
After five of these checks in five minutes the same user gets a 429 for that cluster.

An entry whose address and ports are a listener the cluster already uses (its host or a
fallback host on its SSH and API port, or another node's entry) is not a move and needs
nothing. The same address on another port is a move.

Like the other endpoint edits, a node's own stored root password is dropped by the move
rather than carried to the new address. An edit that points a node at another address or
port drops that node's own password even where the cluster's credential needs no
re-entry, a swap of two ports between two nodes included: behind a shared forward the
port is all that tells the nodes apart, and the password was typed for the old one. The
answer of the save names the nodes (`node_passwords_cleared`), and the UI says so.

## What uses them

An entry with a `host` replaces address discovery for that node, before the probing and
before the per-node circuit breaker: there is nothing to probe and nothing that can fail,
so the address is simply the answer. It is used by

- every SSH connection to the node (node shell, updates, maintenance mode, the HA checks
  and the SSH fence, Ceph/`rbd`, storage, the LVM snapshot probe, the connection check,
  removing a node, the relayed cross-cluster replication);
- the reachability probe that decides whether a node answers at all;
- a failover of the API connection onto that node, only where both of its ports are
  the cluster's: after a failover the API, the console tunnel and the SSH fallbacks
  (Ceph, HA, the storage rescan) all dial the connected host on the cluster's ports, and
  an entry with a port of its own has another listener there (the forward's own sshd).
  The automatic discovery of fallback hosts follows the same rule. A cluster reached
  through a reverse proxy ([clusters.md](clusters.md)) never fails over onto an entry;
- the *Open in Proxmox* links, at its address and its GUI port.

The SSH port is picked by node name, not by address: several nodes behind one address on
different ports are told apart only by the name, which is why the node travels with the
address into the connection. A node's own port goes only with its own address: where
PegaProx dials another address of that node (one it reports for itself, a transfer
address, the cluster host as a last resort) it uses the cluster's port. The copy of an
ISO or template from node to node runs on the source node and dials the target on that
same port.

A node's own root password (see the node credentials) follows the same pairing. At an
address an entry names, the address says nothing on its own: the password goes to the
node whose entry names that address and the port the login dials, and to no other
listener there. A login at that address on the cluster's port, where no entry has that
port, gets the cluster's credential, never a node's own. The API login after a failover
picks the node by the cluster's API port in the same way.

Migrations **between** the nodes of one cluster are not affected: those are Proxmox VE's
own traffic on its own network, and PegaProx only asks for them. A **transfer network**
address is not affected either: that is the node's own address on a directly reachable
network, so it answers on the cluster's SSH port, not on whatever forwards the node's
management address. Neither is the opt-in VNC SSH tunnel, which goes to the cluster's
connected host on the cluster's SSH port.

## What they do not do

They do not make PegaProx a reverse proxy, and they are not a way to put one in front of
Proxmox VE. The connection is still direct TLS to the node: a forward may move the port,
but nothing may terminate the TLS on the way. An intermediate hop that re-encrypts is
a hop that can read and change everything on it. A cluster whose API is only reachable
through a reverse proxy has a switch of its own for that, which an administrator turns
on and the audit log records ([clusters.md](clusters.md)).

They also do not change the cluster's own connection. `host`, `ssh_port` and `api_port`
on the cluster stay what PegaProx connects to and what every node without an entry uses.
