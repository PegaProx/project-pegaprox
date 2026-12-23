# A virtual IP for a PegaProx HA group

Users and API clients reach the instance that leads a PegaProx HA group on one address
that moves with the lead, so nobody has to know which instance is active. Off until you
set it, on the leader's HA page.

- One IPv4 address, one IPv6 address, or both, in the same network (L2 segment) as the
  members that may lead.
- It follows PegaProx's own leadership: the active instance in manual mode, the lease
  holder in automatic mode. It never takes part in deciding who leads.
- It is not VRRP or keepalived (there is no second election that could disagree with
  the group's), and it is no floating IP of a cloud provider (those ignore gratuitous
  ARP; not supported).

[How it works](#how-it-works) - [Requirements](#requirements) - [Set it up](#set-it-up) -
[A failover, for users](#a-failover-for-users) - [Firewalls](#firewalls) -
[Check it](#check-it) - [Troubleshooting](#troubleshooting) - [Paused VMs and suspend](#paused-vms-and-suspend) -
[Switch it off](#switch-it-off) - [Upgrades and mixed releases](#upgrades-and-mixed-releases)

## How it works

The holder puts the address on its interface as a host address (`/32`, `/128`) with
`noprefixroute`, IPv6 with `nodad`, deprecated (`preferred_lft 0`: never the source of a
connection the host opens, still accepted as a destination) and with a finite lifetime it
renews while it holds the address. A process that dies, hangs or is stopped loses the
address to the kernel when that lifetime runs out, whatever else happens. Before every
claim it asks the link whether anyone answers for the address (an ARP probe from
`0.0.0.0`, or a duplicate address detection solicitation). Another host that probes for
the same address at the same moment is heard too: of the two, the one with the lower MAC
goes on, the other asks again a few seconds later and finds it taken. After the claim it
announces the move (gratuitous ARP, unsolicited neighbour advertisements) at once, after
1 s and after 3 s. It announces again every 60 s (10 to 600, set on the leader), each time
after a probe of its own address that finds nobody else. Apart from that it asks for its
own address every 10 s, the first time 4 s after the claim: a second holder shows within
seconds, whatever the announcement interval is. Its other interfaces on the same link,
which answer for every address of the host, are never taken for another holder.

PegaProx does all of this itself, in Python: no `ip` binary, no keepalived, no new
package.

### Automatic mode

The address is held only by the instance that acts by the lease, and only until the
lease less a margin (one renewal round and its timeout, at least 3 s: 6 s at the default
lease of 20 s). A claim waits for a renewal round that a majority confirms after the
claim was decided, and for a clean probe. The kernel lifetime is renewed with every round
and ends by the same time. One lost round costs nothing; two in a row drop the address
while the lease still runs for a few seconds.

A new leader acts more than 35 s after the old lease ended (the takeover wait), so the
old leader's address is gone long before: **two instances never answer for it**. The one
exception is a VM that is paused and resumed later, see
[Paused VMs and suspend](#paused-vms-and-suspend).

Timings at the default lease of 20 s: an automatic failover is the takeover (about
53 to 57 s measured) and about 2.5 s for the probe, which runs during the takeover wait.
**Make leader** moves the address with the lead, after the takeover wait (about 32 s).

Switching a manual group to automatic moves the address once, also when the active goes
on leading: when automatic mode comes into force no renewal round has confirmed its lease
yet, so it gives the address up (`ha.vip_released`, "the lease is ending"), and it claims
it again once a round is confirmed and a probe is clean. About 3 s without the address at
the default lease, measured.

### Manual mode

In manual mode the active instance holds the virtual IP. It takes the address only when
no other host answers for it, and gives it up as soon as it learns it is no longer the
active (within the sync interval) or stops. It cannot stop two instances you made active
at the same time: promote a standby while the old active still runs, cut off from the
group, and both answer for the address once they meet again, until the old one hears of
the promotion. Shut the old active down first, or use automatic failover, where only the
lease holder ever holds the address.

What it does guarantee:

- Only the active instance of a group ever adds the address; every other member removes
  it.
- A promotion never pushes the address away from an instance that still answers for it:
  the new active waits until nobody does, and its HA page names who still answers.
- An active gives the address up the moment it learns it is no longer the active (at its
  next look at the group, within the sync interval, 30 s by default, or at its boot
  check), before its restart; on shutdown; and the kernel drops it within 20 s when the
  process dies.
- Two answers for the address lead to a look at the group and an alert, never to an ARP
  fight: neither side announces while the other answers.

Timings: a promotion is the promotion and its restart, a probe, and up to 20 s more while
the old active's kernel still holds the address when that one died.

## Requirements

- Linux on every member that may lead (the address is added through rtnetlink).
- Every member that may lead in the same L2 network as the address: an interface with an
  address in a subnet that holds the virtual IP. A member at another site can still lead;
  it holds no virtual IP then (the HA page says so, and suggests taking its **may lead**
  where the virtual IP matters more than the site).
- Two capabilities for the PegaProx process: `CAP_NET_ADMIN` (to change an address of
  its host) and `CAP_NET_RAW` (the probes and announcements). Not given by default, see
  below.
- Switches and routers that accept gratuitous ARP and unsolicited neighbour
  advertisements. A router that ignores them keeps sending to the old MAC until its ARP
  entry expires.
- No cloud provider network (AWS, Azure, GCP, Hetzner Cloud and the like route by their
  own tables and ignore gratuitous ARP).

## Set it up

### 1. The capabilities, on every member that may lead

The HA page shows the line for each member's install path (in the Virtual IP card, next
to each member that lacks them); `GET /api/ha/status` names the path as `install`: `apt`,
`source` (git, deploy.sh), `rpm` or `docker`. The same lines:

**apt (.deb) and git (deploy.sh), and an LXC container with either** - a systemd drop-in:

```sh
sudo mkdir -p /etc/systemd/system/pegaprox.service.d && printf '[Service]\nAmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n' | sudo tee /etc/systemd/system/pegaprox.service.d/60-virtual-ip.conf >/dev/null && sudo systemctl daemon-reload
```

The unit keeps `CAP_NET_BIND_SERVICE`; the drop-in adds the two. Updates keep it: dpkg
never touches `/etc/systemd/system/*.d`, deploy.sh rewrites only `pegaprox.service`, and
update.sh touches no unit. In an unprivileged LXC container the capabilities are those of
the container's own network namespace and act on its interface (the veth on the
bridge), which is what the address needs.

**RPM** - nothing to do: the package runs PegaProx as root.

**Docker** - the override `docker-compose.vip.yml` next to `docker-compose.yml`:

```sh
docker compose -f docker-compose.yml -f docker-compose.vip.yml up -d
```

It runs the container in the host's network (a bridged container's interface is not on
the LAN), starts it as root with the two capabilities added, and `setpriv` hands the
process to the `pegaprox` user keeping exactly `NET_ADMIN`, `NET_RAW` and
`NET_BIND_SERVICE`. The volumes keep their owner. `docker compose pull` and `up -d` with
the same two files keep it. In host networking the container listens on the host's port
5000 directly (the `ports:` lines do not apply). It needs Docker Compose 2.18 or newer:
the override drops the ports of `docker-compose.yml` with `!reset`, which an older one
refuses with a YAML tag error (`docker compose version` says which one you have). `up -d`
recreates the container, which is its restart (step 2).

The container's user is root under the override, so Docker runs its health check and
every `docker exec` as root with the two capabilities. The override's health check drops
to `pegaprox` with no capability and no new privileges before it asks `/api/health`;
for a shell in the container, use `docker exec -u pegaprox`.

### 2. Restart, members first

`sudo systemctl restart pegaprox` on every member, the leader last: in automatic mode
with **Make leader** to a member that is ready, in manual mode at a quiet moment (the
restart button in the settings, which is a planned restart in automatic mode). Docker:
the `up -d` of step 1 recreates the container, which is the restart there, so run it on
the leader last in the same way. RPM: nothing to restart. The HA page shows each member
as ready for a virtual IP once it runs with the capabilities.

### 3. The address, on the leader

The Virtual IP card on the leader's HA page: the IPv4 and/or IPv6 address, the DNS name
that points at it (optional, for the certificate check), how often the holder announces
it again, and per member the interface (automatic picks the one interface in a subnet
with the address; with several, the main routing table decides and the address stays on
the one it went on while that one is still in the subnet, or name one). **Check** runs every
check and saves nothing; **Save** wants your password. What blocks:

| code | what |
|---|---|
| `VIP_IS_MEMBER` | the address is a member's own (in its URL, on one of its interfaces, or answered by its host without being a virtual IP it holds), the witness's, or configured on the leader already; or the DNS name is the one a member or the witness is reached at |
| `VIP_IN_USE` | another host answers for it (the leader probed it just now), or it is the default gateway of a member |
| `VIP_NOWHERE` | no instance that may lead could hold it |

What you confirm: `VIP_NOT_HERE` (the leader itself cannot hold it now),
`VIP_NOT_EVERYWHERE` (a member that may lead cannot, with the reason, or has several
interfaces in the subnet and none named, where its routing table chooses at runtime),
`VIP_NOT_PROBED` (the leader's probe of the address failed, so whether another host
answers for it is not known), `VIP_GATEWAYS_UNKNOWN` (the default gateways of a member
could not be read, so whether the address is one of them is not known; gateways read
earlier still block),
`VIP_OLD_RELEASE` (a member on a release without the virtual IP), `VIP_STALE_HOLDER`
(a member still holds it as its virtual IP, an old active in manual mode), `VIP_ARP_FLUX`
(a member with other interfaces that are up and answer ARP for the address with their own
MAC: a client on their network may send its traffic there; set
`net.ipv4.conf.all.arp_ignore=1` and `net.ipv4.conf.all.arp_announce=2` on that host).
What is only said: `VIP_PORTS_DIFFER`, `VIP_NOT_LISTENING`, `VIP_CERT`, `VIP_DNS`.

The same over the API (an admin's browser session and the password; an API token cannot
set it): `PUT /api/ha/vip` with `{"enabled": true, "v4": "192.0.2.100", "v6": "",
"hostname": "pegaprox.example.com", "announce_s": 60, "interfaces": {"<instance id>":
"ens18"}, "accept_warnings": [], "dry_run": false, "user_password": "..."}`; every key but
`user_password` is optional, and one left out keeps what the group holds (a dry run needs
no password, and a sign-in through OIDC within the last 10 minutes stands in for it).
`accept_warnings` names each warning you confirm with the member it is about, as the check
answered it: `[{"code": "VIP_NOT_EVERYWHERE", "member": "<instance id>"}]` (`""` for a
warning about no member). The same code about another member is a warning you have not
read, and the save is refused with 409 `HA_VIP_CONFIRM` and the findings of now. A
save that another admin's save overtook while it was checked is refused with 409
`HA_VIP_CHANGED`: check again.

### 4. Name, certificate, port

- **DNS**: point a name at the virtual IP and set it as the hostname above.
- **Certificate**: each instance serves its own. For the name to work without a browser
  warning, every member's certificate has to name it: upload the same certificate on
  every member, or use ACME with DNS-01 (HTTP-01 only ever reaches the current leader).
- **Domain**: the `domain` setting of each member (its redirect target) should be the
  name too.
- **Port**: the virtual IP answers on the port of whichever instance leads; keep it the
  same everywhere.
- **Listen on all addresses**: a member bound to one address (`PEGAPROX_HOST`, the
  reverse proxy bind address) does not answer on the virtual IP. Behind a reverse proxy,
  that proxy has to listen on all addresses of its host.

## A failover, for users

- Browser users sign in again: sessions belong to the instance that issued them.
- API tokens keep working: they are synced to every member.
- Consoles reconnect.

## Firewalls

- **Proxmox VE firewall, IP filter**: a member that runs as a VM or container on Proxmox
  VE with the NIC firewall's IP filter (`ipfilter-net<N>`) drops what it sends for an
  address that is not in the filter. Add the virtual IP to the IP set of every member's
  VM or container.
- **Switch port security, dynamic ARP inspection**: allow the address on every member's
  port.
- The standbys on the address's network ask for it every 30 s (a plain ARP request or
  neighbour solicitation from their own address, no probe a claim would take for a rival)
  and report who answered. When they hear nothing for 2 minutes while the leader holds
  it, the leader raises `ha_vip_unreachable`: that is what such a filter looks like. When
  one of them hears another host next to the leader, the leader asks for the address
  itself at once: a conflict if the other still answers, else it announces it again, so
  the caches the other moved come back.

## Check it

- The Virtual IP card: who holds it, on which interface and MAC, the kernel lifetime
  left, the last announcement, every member's readiness and what each one heard.
- On the holder: `ip addr show dev ens18` lists `inet 192.0.2.100/32` with
  `deprecated dynamic noprefixroute`, a short `valid_lft` that the holder keeps renewing
  and `preferred_lft 0sec` (`ip -br` leaves the flags and lifetimes out).
- The audit log: `ha.vip_changed`, `ha.vip_claimed`, `ha.vip_released`, `ha.vip_in_use`,
  `ha.vip_conflict`, `ha.vip_lost`.
- Alerts (both paths every alert of the group takes): `ha_vip_conflict` (critical),
  `ha_vip_lost` and `ha_vip_unreachable` (warning), at most one of a kind per instance in
  10 minutes.
- Prometheus: `pegaprox_ha_vip_held{family}` and `pegaprox_ha_vip_conflict{family}` per
  instance. Scraping the virtual IP gives the leader's; scraping each member shows who
  holds it.

## Troubleshooting

| state | meaning | what to do |
|---|---|---|
| `off` | not set, or switched off | set it on the leader |
| `unsupported` | not Linux | - |
| `not_in_group` | this instance is in no group | - |
| `standby` | not the instance that leads | nothing |
| `waiting` | automatic mode, the takeover wait, or the lease could not be confirmed | it takes the address once it acts |
| `probing` | asking the link who answers | a few seconds |
| `in_use` | another host answers (named by its MAC and the member it belongs to, also an old active that is cut off from the group; "not reported by any member" for a host outside it) | find that host; in manual mode, the old active gives it up once it hears of the promotion |
| `held` | holds it | - |
| `conflict` | holds it and another host answers too | see the alert; manual mode looks at the group, the older active steps down |
| `no_privileges` | the process lacks a capability | the line of its install path above, then a restart |
| `no_interface` | no interface (or several) in a subnet with the address | name the interface on the leader, or put the member in that network |
| `static` | the address is configured on this host | remove it from the host's network configuration, PegaProx manages it |
| `foreign` | something else on this host added it | remove it there |
| `link_down` | the holder's interface has no carrier for more than 10 s | check the link |
| `error` | the last netlink call failed | the text says why |

A network manager that reconfigures the interface (`ifreload -a`, NetworkManager,
systemd-networkd, an IPv6 flush on link down) may remove the address: the holder sees it
within seconds, says so (`ha.vip_lost`) and takes it again through the probe.

## Paused VMs and suspend

A VM paused by its hypervisor (`qm suspend`) freezes every clock inside it, and nothing
inside can see the pause. While paused it answers nothing, so the next leader's probe
hears nobody and it takes the address. When the paused VM is resumed later (`qm resume`),
PegaProx there still believes its lease and its address. It never announces the address
again (an announcement wants a renewal round that started after it fell due, and none
comes back), it steps down as soon as a renewal round brings it word of the newer leader
(its own round or the leader's), and a probe of either side sees the other (the lease
holder confirms its lease and takes the caches back, the other lets go at once). It
answers for at most a renewal round and its timeout after the resume (about 6 s at a
lease of 20 s), never more than the lifetime left at the pause plus the kernel's
lateness (about 11 s). Every write it would make meanwhile is refused: it holds no lease
a majority confirms.

Its kernel does not wait for PegaProx, though. The moment the VM runs again it answers
the ARP and neighbour requests that queued up during the pause (the router's, and those
of every host that tried the address meanwhile), from its MAC, before PegaProx there
lets go (that took about a second when measured): a plain pause and resume moves those
caches to it. After a resume from a saved state or a live migration (and when a bond
fails over) it even announces its addresses on its own. The leader learns that the
former leader is back, by its renewal of the old term or by its first answer to the
leader's own renewals after the pause, and asks the link for the address at once. When
nobody else answers by then, it announces the address once a renewal round that started
since comes back, and twice more with the rounds after. A probe that still catches the
other one is a conflict: the `ha_vip_conflict` alert fires, the leader confirms its lease
and announces, asks again until the other has let go and then announces once more.
Besides, the leader asks for its own address every 10 s, and the standbys that look at
it report two answers. Caches that still point at the other MAC after all that come back
with the leader's next announcement: keep the announcement interval short where VMs are
paused, hibernated or migrated with long pauses.

Its wall clock stood still as well: after the resume it is behind by the length of the
pause until NTP steps it, and the HA page shows `CLOCK_SKEW` for it. Until then the
members refuse the calls it signs before their own start (the new leader restarted on
its election), and all of its calls once the clock is more than 120 s behind; that is
why the leader may hear of it only by its answers. An NTP client that steps a large
offset at once shortens this: chrony with `makestep 1 -1` at its next poll, or a restart
of systemd-timesyncd right after the resume.

A host that suspends (bare metal) has the same story with one difference: the lease
clock runs through the suspend and the kernel lifetime does not. On resume the lease is
over and PegaProx drops the address at once; if PegaProx is not running either, the
kernel keeps it for the rest of its lifetime (at most 10 s at a lease of 20 s).

## Switch it off

- On the leader: switch the card off (the addresses stay set for later) or clear both
  addresses. The leader gives it up at once. An old active cut off from the group in
  manual mode may still hold it and lets go only once it hears of the change: stop it
  first if the address is to be used elsewhere.
- Take the capabilities away, if you like: `sudo rm /etc/systemd/system/pegaprox.service.d/60-virtual-ip.conf && sudo systemctl daemon-reload && sudo systemctl restart pegaprox`,
  or start the container without `docker-compose.vip.yml` again.

## Upgrades and mixed releases

- Updating to this release changes nothing on the network: the virtual IP is off, and no
  capability is added.
- A member on an older release ignores the setting, holds no address and shows as
  `VIP_OLD_RELEASE`. If it is elected leader, the address stays unheld until a member
  with the virtual IP leads; nothing unsafe happens.
- A downgrade of the holder: the newer release gives the address up on its way out; a
  hard kill leaves the kernel lifetime (10 s in automatic mode, 20 s in manual mode).
- A group formed anew starts without a virtual IP, and an instance that leaves its group
  gives it up and forgets it.
- After a crash, the next start of PegaProx removes the address it added before (only
  that one: it keeps a note in `config/ha_vip.json`).

## Security

`CAP_NET_RAW` lets a process send any frame on the host's links, `CAP_NET_ADMIN` lets it
change the host's addresses. Both are opt-in for that reason. Under the drop-in and the
compose override PegaProx keeps them to itself: the programs it starts (ssh, scp,
qemu-img, pip during an update) do not get them, see
[SECURITY.md](SECURITY.md#8-the-capabilities-of-the-virtual-ip). An RPM install runs
PegaProx as root, where it and the programs it starts hold every capability, as before
the virtual IP. Under the compose override `docker exec` is root with the two
capabilities (the container's user is); the health check of the override is not.
