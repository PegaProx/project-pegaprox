"""The network half of the virtual IP of an HA group (#625): the address on an interface
of this host, and the frames that ask for it and announce it. No decision is made here;
pegaprox/core/ha_vip.py decides when, by the lease of the group.

The address goes on as a host address (/32, /128) with noprefixroute, IPv6 with nodad,
preferred lifetime 0 (deprecated: never the source of a connection this host opens,
still accepted as a destination) and a finite valid lifetime the holder renews. A
process that dies, hangs or is paused loses the address to the kernel once that runs
out, whatever else happens.

rtnetlink and AF_PACKET in plain Python, no `ip` binary. Netlink goes through the socket
module as it was before gevent patched it: a request and its ack take microseconds and
never yield, so the same call works on the hub, in a native thread (the lease watchdog)
and in the signal handler. The probes run on the socket of the current module (gevent
under the app) with a timeout, never select().

Needs CAP_NET_ADMIN (address changes) and CAP_NET_RAW (AF_PACKET); privileges() tells
both by trying, which also holds inside a user namespace (an LXC container), where the
capability bits of /proc/self/status say little. They arrive as ambient capabilities,
and hold_back_from_children keeps them from the programs this process starts.

MK Dec 2026 (#625)
"""
import ctypes
import errno
import ipaddress
import itertools
import os
import socket
import struct
import sys
import time

NETLINK_ROUTE = 0

RTM_NEWLINK, RTM_GETLINK = 16, 18
RTM_NEWADDR, RTM_DELADDR, RTM_GETADDR = 20, 21, 22
RTM_NEWROUTE, RTM_GETROUTE = 24, 26

NLM_F_REQUEST, NLM_F_MULTI, NLM_F_ACK = 0x1, 0x2, 0x4
NLM_F_DUMP_INTR = 0x10
NLM_F_REPLACE, NLM_F_EXCL, NLM_F_CREATE = 0x100, 0x200, 0x400
NLM_F_DUMP = 0x300
NLMSG_NOOP, NLMSG_ERROR, NLMSG_DONE = 1, 2, 3

IFLA_ADDRESS, IFLA_IFNAME, IFLA_MASTER, IFLA_OPERSTATE = 1, 3, 10, 16
IFA_ADDRESS, IFA_LOCAL, IFA_LABEL, IFA_CACHEINFO, IFA_FLAGS = 1, 2, 3, 6, 8
RTA_DST, RTA_OIF, RTA_GATEWAY, RTA_PRIORITY, RTA_MULTIPATH, RTA_TABLE = 1, 4, 5, 6, 9, 15
RT_TABLE_MAIN, RT_TABLE_LOCAL = 254, 255
RTN_UNICAST = 1

IFA_F_SECONDARY = 0x01
IFA_F_NODAD = 0x02
IFA_F_DADFAILED = 0x08
IFA_F_DEPRECATED = 0x20
IFA_F_TENTATIVE = 0x40
IFA_F_PERMANENT = 0x80
IFA_F_NOPREFIXROUTE = 0x200

IFF_UP, IFF_LOOPBACK, IFF_LOWER_UP = 0x1, 0x8, 0x10000
IF_OPER_DOWN, IF_OPER_UP = 2, 6
ARPHRD_ETHER = 1
INFINITY_LIFE_TIME = 0xFFFFFFFF
RT_SCOPE_UNIVERSE = 0

ETH_P_ARP, ETH_P_IPV6 = 0x0806, 0x86DD
PACKET_OUTGOING = 4
SO_ATTACH_FILTER = 26
SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_MULTICAST = 263, 1, 0
ARP_REQUEST, ARP_REPLY = 1, 2
ICMP6_NS, ICMP6_NA = 135, 136
NA_OVERRIDE = 0x20000000

FAMILIES = {'v4': socket.AF_INET, 'v6': socket.AF_INET6}
BROADCAST = b'\xff' * 6
ZERO_MAC = b'\x00' * 6
ALL_NODES = ipaddress.ip_address('ff02::1').packed
ALL_NODES_MAC = b'\x33\x33\x00\x00\x00\x01'

# RFC 5227 asks for 3 probes 1 to 2 s apart and 2 s of listening; on a LAN where every
# holder is a Linux host that answers at once this is plenty and keeps a claim short
PROBE_COUNT = 3
PROBE_SPACING = 0.7
PROBE_LISTEN = 1.0
NETLINK_TIMEOUT = 2.0
DUMP_TRIES = 3              # a dump the kernel marks interrupted is read again this often

_seq = itertools.count(int(time.time()) & 0xFFFF)


class NetError(OSError):
    """A netlink request the kernel refused; errno says why."""


def _raw_socket():
    """socket.socket as it was before gevent patched it: netlink never waits on the hub."""
    try:
        from gevent import monkey
        return monkey.get_original('socket', 'socket')
    except Exception:
        return socket.socket


# --- netlink messages ---------------------------------------------------------------

def _attr(kind, payload):
    size = 4 + len(payload)
    return struct.pack('=HH', size, kind) + payload + b'\0' * ((4 - size % 4) % 4)


def nlmsg(msg_type, flags, body, seq=0):
    return struct.pack('=IHHII', 16 + len(body), msg_type, flags, seq, 0) + body


def _family_of(addr):
    a = ipaddress.ip_address(addr)
    return (socket.AF_INET, 32) if a.version == 4 else (socket.AF_INET6, 128)


def addr_flags(addr):
    """What the address carries: no prefix route, and for IPv6 no kernel DAD (our own
    probe runs before every claim, one rule for both families)."""
    family, _plen = _family_of(addr)
    return IFA_F_NOPREFIXROUTE | (IFA_F_NODAD if family == socket.AF_INET6 else 0)


def addr_msg(kind, ifindex, addr, valid=0, replace=False, seq=0):
    """RTM_NEWADDR (add, or replace with replace=True) or RTM_DELADDR of `addr` as a host
    address on `ifindex`. A new or replaced one is deprecated from the start (preferred
    0) and lives `valid` seconds."""
    family, plen = _family_of(addr)
    packed = ipaddress.ip_address(addr).packed
    flags = addr_flags(addr)
    body = struct.pack('=BBBBI', family, plen, flags & 0xFF, RT_SCOPE_UNIVERSE, ifindex)
    body += _attr(IFA_LOCAL, packed) + _attr(IFA_ADDRESS, packed)
    body += _attr(IFA_FLAGS, struct.pack('=I', flags))
    if kind == RTM_NEWADDR:
        # struct ifa_cacheinfo: preferred, valid, cstamp, tstamp
        body += _attr(IFA_CACHEINFO, struct.pack('=IIII', 0, int(valid), 0, 0))
        nl_flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | (NLM_F_REPLACE if replace else NLM_F_EXCL)
    else:
        nl_flags = NLM_F_REQUEST | NLM_F_ACK
    return nlmsg(kind, nl_flags, body, seq)


def dump_msg(kind, family=socket.AF_UNSPEC, seq=0):
    if kind == RTM_GETLINK:
        body = struct.pack('=BxHiII', family, 0, 0, 0, 0)
    else:
        body = struct.pack('=BBBBI', family, 0, 0, 0, 0)
    return nlmsg(kind, NLM_F_REQUEST | NLM_F_DUMP, body, seq)


def route_dump_msg(family, seq=0):
    """RTM_GETROUTE of every route of `family`, a full struct rtmsg."""
    body = struct.pack('=BBBBBBBBI', family, 0, 0, 0, 0, 0, 0, 0, 0)
    return nlmsg(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, body, seq)


def _attrs(data, off):
    out = {}
    while off + 4 <= len(data):
        size, kind = struct.unpack_from('=HH', data, off)
        if size < 4:
            break
        out.setdefault(kind & 0x3FFF, data[off + 4:off + size])
        off += (size + 3) & ~3
    return out


def _parse(data):
    """(messages, done, interrupted) of one netlink read: interrupted when the kernel
    marked a part of a dump NLM_F_DUMP_INTR (the table changed while it was read, so the
    dump may lack an entry)."""
    out, off, done, intr = [], 0, False, False
    while off + 16 <= len(data):
        size, kind, flags, _seq, _pid = struct.unpack_from('=IHHII', data, off)
        if size < 16:
            break
        if flags & NLM_F_DUMP_INTR:
            intr = True
        if kind == NLMSG_ERROR:
            err = struct.unpack_from('=i', data, off + 16)[0]
            if err:
                raise NetError(-err, os.strerror(-err))
            done = True
        elif kind == NLMSG_DONE:
            # a dump that failed half way ends with its error in here
            err = struct.unpack_from('=i', data, off + 16)[0] if size >= 20 else 0
            if err < 0:
                raise NetError(-err, os.strerror(-err))
            done = True
        elif kind != NLMSG_NOOP:
            out.append((kind, data[off + 16:off + size]))
        off += (size + 3) & ~3
    return out, done, intr


def parse(data):
    """[(type, payload)] of the messages in one netlink read. NetError for an error
    message, and for a dump that ends with an error; an ack (error 0) ends the list like
    NLMSG_DONE."""
    out, done, _intr = _parse(data)
    return out, done


def parse_link(payload):
    _family, ltype, index, flags, _change = struct.unpack_from('=BxHiII', payload, 0)
    at = _attrs(payload, 16)
    name = at.get(IFLA_IFNAME, b'').split(b'\0', 1)[0].decode('utf-8', 'replace')
    mac = at.get(IFLA_ADDRESS, b'')
    oper = at.get(IFLA_OPERSTATE)
    master = at.get(IFLA_MASTER, b'')
    return {'index': index, 'name': name, 'type': ltype, 'flags': flags,
            'up': bool(flags & IFF_UP), 'carrier': bool(flags & IFF_LOWER_UP),
            'operstate': oper[0] if oper else 0,
            'mac': mac.hex(':') if len(mac) == 6 else '',
            # the bridge or bond it is a port of: its frames are that one's
            'master': struct.unpack('=I', master)[0] if len(master) == 4 else 0}


def parse_addr(payload):
    family, plen, flags8, scope, index = struct.unpack_from('=BBBBI', payload, 0)
    at = _attrs(payload, 8)
    raw = at.get(IFA_LOCAL) or at.get(IFA_ADDRESS) or b''
    try:
        addr = str(ipaddress.ip_address(raw))
    except ValueError:
        addr = ''
    flags = struct.unpack('=I', at[IFA_FLAGS])[0] if len(at.get(IFA_FLAGS, b'')) == 4 else flags8
    preferred = valid = INFINITY_LIFE_TIME
    cstamp = None
    if len(at.get(IFA_CACHEINFO, b'')) == 16:
        preferred, valid, cstamp, _tstamp = struct.unpack('=IIII', at[IFA_CACHEINFO])
    return {'family': 'v4' if family == socket.AF_INET else 'v6', 'addr': addr, 'prefixlen': plen,
            'flags': flags, 'scope': scope, 'index': index, 'preferred': preferred, 'valid': valid,
            'cstamp': cstamp}


def _u32(raw):
    return struct.unpack('=I', raw)[0] if raw is not None and len(raw) == 4 else None


def parse_route(payload):
    """{family, dst (a network), table, type, oif, priority, gateways} of one route of a
    dump. A multipath route has no oif of its own; its gateways are those of its hops."""
    family, dst_len, _src_len, _tos, table, _proto, _scope, rtype, _flags = struct.unpack_from(
        '=BBBBBBBBI', payload, 0)
    at = _attrs(payload, 12)
    table = _u32(at.get(RTA_TABLE)) or table
    zero = '0.0.0.0' if family == socket.AF_INET else '::'
    try:
        dst = ipaddress.ip_network(f"{ipaddress.ip_address(at[RTA_DST]) if RTA_DST in at else zero}/{dst_len}",
                                   strict=False)
    except (ValueError, TypeError):
        dst = None
    gws = []
    if RTA_GATEWAY in at:
        gws.append(at[RTA_GATEWAY])
    hops = at.get(RTA_MULTIPATH, b'')
    off = 0
    # struct rtnexthop: length, flags, hops, ifindex, then the attributes of the hop
    while off + 8 <= len(hops):
        size = struct.unpack_from('=H', hops, off)[0]
        if size < 8:
            break
        gw = _attrs(hops[off:off + size], 8).get(RTA_GATEWAY)
        if gw:
            gws.append(gw)
        off += (size + 3) & ~3
    out_gws = []
    for raw in gws:
        try:
            out_gws.append(str(ipaddress.ip_address(raw)))
        except ValueError:
            pass
    oif = at.get(RTA_OIF)
    return {'family': 'v4' if family == socket.AF_INET else 'v6', 'dst': dst, 'table': table, 'type': rtype,
            'oif': struct.unpack('=i', oif)[0] if oif and len(oif) == 4 else None,
            'priority': _u32(at.get(RTA_PRIORITY)) or 0, 'gateways': out_gws}


def _ends_with(msg):
    """How the answer to `msg` ends: 'done' for a dump (NLMSG_DONE), 'ack' for a change
    (an error message, 0 for success), 'one' for a single answer. The flag bits of a dump
    and of a replace are the same bits, so the type decides."""
    kind, flags = struct.unpack_from('=HH', msg, 4)
    if kind in (RTM_GETLINK, RTM_GETADDR, RTM_GETROUTE) and flags & NLM_F_DUMP:
        return 'done'
    if flags & NLM_F_ACK:
        return 'ack'
    return 'one'


def talk(msg, sock=None):
    """Send one netlink request and read until its end: [(type, payload)]. NetError
    with the kernel's errno when it refuses. A fresh socket per request, bound to no
    group: nothing arrives on it but the answers. A dump the kernel says was interrupted
    is asked for again, DUMP_TRIES times, then NetError EINTR: a table read half is never
    handed out as the whole."""
    own = sock is None
    if own:
        sock = _raw_socket()(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
    try:
        sock.settimeout(NETLINK_TIMEOUT)
        if own:
            sock.bind((0, 0))
        ends = _ends_with(msg)
        for attempt in range(DUMP_TRIES):
            if attempt:
                msg = msg[:8] + struct.pack('=I', next(_seq)) + msg[12:]
            sock.send(msg)
            out, intr = [], False
            while True:
                got, done, cut = _parse(sock.recv(65536))
                out.extend(got)
                intr = intr or cut
                if done or (ends == 'one' and got):
                    break
            if not (intr and ends == 'done'):
                return out
        raise NetError(errno.EINTR, 'the dump was interrupted by changes on every try')
    finally:
        if own:
            sock.close()


# --- what is on this host -------------------------------------------------------------

def links():
    return [parse_link(p) for kind, p in talk(dump_msg(RTM_GETLINK, seq=next(_seq))) if kind == RTM_NEWLINK]


def addresses():
    return [parse_addr(p) for kind, p in talk(dump_msg(RTM_GETADDR, seq=next(_seq))) if kind == RTM_NEWADDR]


def routes(family):
    """[route] of this host for 'v4' or 'v6', every table (parse_route)."""
    msg = route_dump_msg(FAMILIES[family], seq=next(_seq))
    return [parse_route(p) for kind, p in talk(msg) if kind == RTM_NEWROUTE]


def main_route_oif(addr, routes_):
    """The interface index the main table sends `addr` out of: its longest prefix that
    holds the address, the lowest metric of those, the first of those as the kernel keeps
    them. None without one, or for a multipath route."""
    a = ipaddress.ip_address(addr)
    best = None
    for r in routes_:
        if (r['table'] != RT_TABLE_MAIN or r['type'] != RTN_UNICAST or r['dst'] is None
                or r['dst'].version != a.version or a not in r['dst']):
            continue
        key = (-r['dst'].prefixlen, r['priority'])
        if best is None or key < best[0]:
            best = (key, r['oif'])
    return best[1] if best else None


def route_oif(addr):
    """The interface index this host sends `addr` out of, by its main table; None when it
    has no route there. The table and not a lookup: once `addr` is an address of this host
    a lookup answers with the route of the local table (lo), and the interface the address
    went on would no longer be the one chosen."""
    try:
        return main_route_oif(addr, routes('v4' if ipaddress.ip_address(addr).version == 4 else 'v6'))
    except (NetError, ValueError):
        return None


def gateways(routes_):
    """The gateways of the default routes in `routes_` (any table but the local one)."""
    out = set()
    for r in routes_:
        if (r['dst'] is not None and r['dst'].prefixlen == 0 and r['type'] == RTN_UNICAST
                and r['table'] != RT_TABLE_LOCAL):
            out.update(r['gateways'])
    return sorted(out)


def default_gateways():
    """The default gateways of this host, IPv4 and IPv6: an address no virtual IP may be.
    Only the default routes are parsed (dst_len 0, the second byte of struct rtmsg): a
    host with a large table does not build a network for every route of it. A dump that
    fails raises: gateways that could not be read are no host without one. A family the
    kernel does not have has none."""
    out = []
    for fam in FAMILIES:
        msg = route_dump_msg(FAMILIES[fam], seq=next(_seq))
        try:
            got = talk(msg)
        except NetError as e:
            if e.errno == errno.EAFNOSUPPORT:
                continue
            raise
        out += gateways([parse_route(p) for kind, p in got if kind == RTM_NEWROUTE and len(p) > 1 and p[1] == 0])
    return out


def add(ifindex, addr, valid):
    """Add `addr` with a valid lifetime of `valid` seconds. NetError EEXIST when it is on
    the interface already, whoever put it there."""
    talk(addr_msg(RTM_NEWADDR, ifindex, addr, valid, seq=next(_seq)))


def renew(ifindex, addr, valid):
    """Give `addr` `valid` more seconds from now. The kernel creates the address when it
    is missing, whatever the flags say: only the holder renews."""
    talk(addr_msg(RTM_NEWADDR, ifindex, addr, valid, replace=True, seq=next(_seq)))


def delete(ifindex, addr):
    """Remove `addr`; True when it was there. Never waits on the hub."""
    try:
        talk(addr_msg(RTM_DELADDR, ifindex, addr, seq=next(_seq)))
        return True
    except NetError as e:
        if e.errno in (errno.EADDRNOTAVAIL, errno.ENOENT, errno.ENODEV):
            return False
        raise


def privilege_errno():
    """(errno of an address change on interface 0, errno of an AF_PACKET socket). The
    first is EPERM without CAP_NET_ADMIN and ENODEV with it; nothing is changed either
    way. The second is 0 when the socket opened."""
    try:
        talk(addr_msg(RTM_NEWADDR, 0, '192.0.2.255', 1, seq=next(_seq)))
        admin = 0
    except OSError as e:
        admin = e.errno or -1
    try:
        s = _raw_socket()(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ARP))
        s.close()
        raw = 0
    except (OSError, AttributeError) as e:
        raw = getattr(e, 'errno', None) or -1
    return admin, raw


def privileges():
    """{net_admin, net_raw, cap_eff, cap_amb}: whether this process may change addresses
    and open AF_PACKET sockets, found by trying; the capability masks are for display."""
    admin, raw = privilege_errno()
    out = {'net_admin': admin == errno.ENODEV, 'net_raw': raw == 0, 'cap_eff': '', 'cap_amb': ''}
    try:
        with open('/proc/self/status') as fh:
            for line in fh:
                if line.startswith('CapEff:'):
                    out['cap_eff'] = line.split()[1]
                elif line.startswith('CapAmb:'):
                    out['cap_amb'] = line.split()[1]
    except OSError:
        pass
    return out


def arp_ignore(ifname):
    """What net.ipv4.conf decides for ARP requests that arrive on `ifname`: the higher of
    `all` and the interface's own arp_ignore (0 answers for every address of the host, on
    every interface). None where it cannot be read."""
    vals = []
    for name in ('all', ifname):
        if not name or '/' in name or name in ('.', '..'):
            return None
        try:
            with open(f'/proc/sys/net/ipv4/conf/{name}/arp_ignore') as fh:
                vals.append(int(fh.read().strip()))
        except (OSError, ValueError):
            return None
    return max(vals)


# --- the capabilities the programs this process starts get -------------------------------

# prctl(2) and capability.h
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_IS_SET, PR_CAP_AMBIENT_RAISE, PR_CAP_AMBIENT_LOWER = 1, 2, 3
CAP_NET_ADMIN, CAP_NET_RAW = 12, 13
VIP_CAPS = (CAP_NET_ADMIN, CAP_NET_RAW)
_held_back = set()


def _prctl():
    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.prctl
    fn.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
    fn.restype = ctypes.c_int
    return fn


def hold_back_from_children():
    """Take CAP_NET_ADMIN and CAP_NET_RAW out of the ambient set of the calling thread. The
    drop-in and the compose override hand them over as ambient capabilities, which every
    program started from here would inherit (ssh, scp, qemu-img, pip): this process keeps
    them (permitted and effective), those programs no longer get them. Call it before the
    first thread starts, a thread has its own set. Returns the capabilities it took out;
    never raises."""
    out = []
    if not sys.platform.startswith('linux'):
        return out
    try:
        prctl = _prctl()
        for cap in VIP_CAPS:
            if prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, cap, 0, 0) == 1 \
                    and prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_LOWER, cap, 0, 0) == 0:
                out.append(cap)
    except (OSError, AttributeError, ValueError):
        return out
    _held_back.update(out)
    return out


def hand_on_to_exec():
    """Right before this process execs itself (its restart in place): what
    hold_back_from_children took out goes back into the ambient set of the calling thread,
    or the new image would start without it. Never raises; returns what it put back."""
    out = []
    if not _held_back:
        return out
    try:
        prctl = _prctl()
        for cap in sorted(_held_back):
            if prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, cap, 0, 0) == 0:
                out.append(cap)
    except (OSError, AttributeError, ValueError):
        pass
    return out


# --- frames -----------------------------------------------------------------------------

def _mac_bytes(mac):
    raw = bytes.fromhex(str(mac).replace(':', '').replace('-', ''))
    if len(raw) != 6:
        raise ValueError(f'not a MAC address: {mac!r}')
    return raw


def arp_frame(mac, op, sender_ip, target_ip, target_mac=ZERO_MAC, dst=BROADCAST):
    mac = _mac_bytes(mac) if isinstance(mac, str) else mac
    return (dst + mac + struct.pack('!H', ETH_P_ARP) + struct.pack('!HHBBH', 1, 0x0800, 6, 4, op)
            + mac + sender_ip + target_mac + target_ip)


def arp_probe_frame(mac, addr):
    """RFC 5227 probe: who has `addr`, from 0.0.0.0, so no cache takes anything from it."""
    return arp_frame(mac, ARP_REQUEST, b'\0' * 4, ipaddress.ip_address(addr).packed)


def arp_announce_frames(mac, addr):
    """An RFC 5227 announcement (a request, sender and target the address) and a
    gratuitous reply, both broadcast: hosts move their entry, switches learn the port."""
    a = ipaddress.ip_address(addr).packed
    return [arp_frame(mac, ARP_REQUEST, a, a),
            arp_frame(mac, ARP_REPLY, a, a, target_mac=BROADCAST)]


def checksum(data):
    if len(data) % 2:
        data += b'\0'
    total = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _icmp6_frame(mac, src, dst, dst_mac, icmp):
    pseudo = src + dst + struct.pack('!I3xB', len(icmp), 58)
    icmp = icmp[:2] + struct.pack('!H', checksum(pseudo + icmp)) + icmp[4:]
    ip6 = struct.pack('!IHBB', 6 << 28, len(icmp), 58, 255) + src + dst
    return dst_mac + mac + struct.pack('!H', ETH_P_IPV6) + ip6 + icmp


def solicited_node(addr):
    t = ipaddress.ip_address(addr).packed
    group = ipaddress.ip_address('ff02::1:ff00:0').packed[:13] + t[13:]
    return group, b'\x33\x33' + group[12:]


def ns_probe_frame(mac, addr):
    """RFC 4862 duplicate address detection: a neighbour solicitation from :: to the
    solicited-node group of `addr`, without a source link-layer option."""
    mac = _mac_bytes(mac) if isinstance(mac, str) else mac
    target = ipaddress.ip_address(addr).packed
    group, group_mac = solicited_node(addr)
    icmp = struct.pack('!BBHI', ICMP6_NS, 0, 0, 0) + target
    return _icmp6_frame(mac, b'\0' * 16, group, group_mac, icmp)


def arp_request_frame(mac, src, addr):
    """A plain ARP request, who has `addr`, tell `src` (an address of this host): what a
    standby on the link asks to see who holds the address. No probe, so a member that
    claims the address never takes it for another claim."""
    return arp_frame(mac, ARP_REQUEST, ipaddress.ip_address(src).packed, ipaddress.ip_address(addr).packed)


def ns_frame(mac, src, addr):
    """A plain neighbour solicitation for `addr` from `src` (an address of this host), to
    the solicited-node group, with our MAC as the source link-layer option: the holder
    answers it straight to us. No duplicate address detection either."""
    mac = _mac_bytes(mac) if isinstance(mac, str) else mac
    target = ipaddress.ip_address(addr).packed
    group, group_mac = solicited_node(addr)
    icmp = struct.pack('!BBHI', ICMP6_NS, 0, 0, 0) + target + struct.pack('!BB', 1, 1) + mac
    return _icmp6_frame(mac, ipaddress.ip_address(src).packed, group, group_mac, icmp)


def na_frame(mac, addr):
    """An unsolicited neighbour advertisement to all nodes: Override set, Solicited and
    Router clear, the target link-layer option with our MAC."""
    mac = _mac_bytes(mac) if isinstance(mac, str) else mac
    target = ipaddress.ip_address(addr).packed
    icmp = struct.pack('!BBHI', ICMP6_NA, 0, 0, NA_OVERRIDE) + target + struct.pack('!BB', 2, 1) + mac
    return _icmp6_frame(mac, target, ALL_NODES, ALL_NODES_MAC, icmp)


# classic BPF on the IPv6 probe socket: ICMPv6 (next header 58 at byte 20 of the frame)
# of type 136 or 135 (byte 54), nothing else. A busy host would hand Python every IPv6
# frame. The solicitations are another host's duplicate address detection for the address
_BPF_LDB_ABS, _BPF_JEQ_K, _BPF_RET_K = 0x30, 0x15, 0x06
ND_FILTER = (
    (_BPF_LDB_ABS, 0, 0, 20),
    (_BPF_JEQ_K, 0, 4, 58),
    (_BPF_LDB_ABS, 0, 0, 54),
    (_BPF_JEQ_K, 1, 0, ICMP6_NA),
    (_BPF_JEQ_K, 0, 1, ICMP6_NS),
    (_BPF_RET_K, 0, 0, 0xFFFF),
    (_BPF_RET_K, 0, 0, 0),
)


def bpf_program(insns=ND_FILTER):
    return b''.join(struct.pack('=HBBI', *i) for i in insns)


def _attach_filter(sock, insns=ND_FILTER):
    prog = bpf_program(insns)
    buf = ctypes.create_string_buffer(prog, len(prog))
    fprog = struct.pack('HP', len(insns), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)


def _mine(own):
    """The MACs of this host as a set of 6 bytes, from one (bytes or text) or several. A
    host with a second interface on the same link hears that one answer for an address it
    holds (Linux answers ARP for every address of the host on every interface): never
    another holder."""
    if isinstance(own, (bytes, bytearray, str)):
        own = [own]
    out = {ZERO_MAC, BROADCAST}
    for m in own or ():
        try:
            out.add(bytes(m) if isinstance(m, (bytes, bytearray)) else _mac_bytes(m))
        except ValueError:
            pass
    return out


def arp_answer(frame, addr, own):
    """The MAC that `frame` (a received ARP frame) says holds `addr`, None when it says
    nothing about it: sender IP the address, sender MAC none of `own` (the MACs of this
    host). A probe of another host (sender 0.0.0.0) is no holder."""
    if len(frame) < 42 or frame[12:14] != b'\x08\x06':
        return None
    sha, spa = frame[22:28], frame[28:32]
    if spa != ipaddress.ip_address(addr).packed or sha in _mine(own):
        return None
    return sha.hex(':')


def arp_probe_of(frame, addr, own):
    """The MAC of another host whose RFC 5227 probe for `addr` `frame` is (a request from
    0.0.0.0 with `addr` as the target), None for anything else or one of `own`."""
    if len(frame) < 42 or frame[12:14] != b'\x08\x06' or frame[20:22] != b'\x00\x01':
        return None
    sha, spa, tpa = frame[22:28], frame[28:32], frame[38:42]
    if spa != b'\0' * 4 or tpa != ipaddress.ip_address(addr).packed or sha in _mine(own):
        return None
    return sha.hex(':')


def _on_link(frame):
    """Whether an ICMPv6 neighbour discovery frame was sent on this link (RFC 4861 7.1:
    hop limit 255, code 0). A router forwards one from elsewhere with a lower hop limit,
    and that one says nothing about who holds an address here."""
    return frame[21] == 255 and frame[55] == 0


def na_answer(frame, addr, own):
    """The MAC a received neighbour advertisement for `addr` comes from (its target
    link-layer option, or the Ethernet source), None when it is not one, was not sent on
    this link, or is one of `own`."""
    if len(frame) < 78 or frame[12:14] != b'\x86\xdd' or frame[20] != 58 or frame[54] != ICMP6_NA:
        return None
    if not _on_link(frame):
        return None
    if frame[62:78] != ipaddress.ip_address(addr).packed:
        return None
    mac, off = frame[6:12], 78
    while off + 8 <= len(frame):
        kind, size = frame[off], frame[off + 1] * 8
        if size == 0:
            break
        if kind == 2 and size >= 8:
            mac = frame[off + 2:off + 8]
            break
        off += size
    if mac in _mine(own):
        return None
    return mac.hex(':')


def dad_probe_of(frame, addr, own):
    """The MAC of another host whose duplicate address detection for `addr` `frame` is (a
    neighbour solicitation from ::), None for anything else or one of `own`."""
    if len(frame) < 78 or frame[12:14] != b'\x86\xdd' or frame[20] != 58 or frame[54] != ICMP6_NS:
        return None
    if not _on_link(frame):
        return None
    if frame[22:38] != b'\0' * 16 or frame[62:78] != ipaddress.ip_address(addr).packed:
        return None
    mac = frame[6:12]
    if mac in _mine(own):
        return None
    return mac.hex(':')


def _frame_socket(ifname, proto, group_mac=None):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
    try:
        s.bind((ifname, proto))
        if proto == ETH_P_IPV6:
            _attach_filter(s)
        if group_mac is not None:
            # the solicited-node group of the address: a NIC filters multicast it was not
            # asked for, and another host's duplicate address detection goes there. Left
            # again when the socket closes; without it the probe still hears every answer
            try:
                mreq = struct.pack('iHH8s', socket.if_nametoindex(ifname), PACKET_MR_MULTICAST, 6, group_mac)
                s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)
            except OSError:
                pass
    except Exception:
        s.close()
        raise
    return s


def probe(ifname, mac, addr, count=PROBE_COUNT, spacing=PROBE_SPACING, listen=PROBE_LISTEN,
          clock=time.monotonic, ignore=(), src=None, contend=None):
    """Ask the link who answers for `addr` (ARP probe or DAD NS, `count` times `spacing`
    apart, then `listen` seconds): the sorted MACs that did, other than `mac` and the
    MACs in `ignore` (the other interfaces of this host). The holder asking for its own
    address hears only another holder: its own kernel does not answer its own frame.

    `src`, an address of this host in the subnet: a plain request from it instead of a
    probe (a standby that looks). `contend`, a list: the MACs of other hosts that probe
    for the address at the same time go in it (RFC 5227 2.1.1), the claim of one of them
    may race this one."""
    six = ipaddress.ip_address(addr).version == 6
    own = _mine([mac] + list(ignore or ()))
    raw_mac = _mac_bytes(mac)
    if src:
        frame = ns_frame(raw_mac, src, addr) if six else arp_request_frame(raw_mac, src, addr)
    else:
        frame = ns_probe_frame(raw_mac, addr) if six else arp_probe_frame(raw_mac, addr)
    read = na_answer if six else arp_answer
    rival = dad_probe_of if six else arp_probe_of
    seen, rivals = set(), set()
    s = _frame_socket(ifname, ETH_P_IPV6 if six else ETH_P_ARP,
                      group_mac=solicited_node(addr)[1] if six and contend is not None else None)
    try:
        for i in range(count):
            s.send(frame)
            end = clock() + (spacing if i < count - 1 else listen)
            while True:
                left = end - clock()
                if left <= 0:
                    break
                s.settimeout(left)
                try:
                    data, where = s.recvfrom(2048)
                except socket.timeout:
                    break
                if len(where) > 2 and where[2] == PACKET_OUTGOING:
                    continue
                said = read(data, addr, own)
                if said:
                    seen.add(said)
                elif contend is not None:
                    other = rival(data, addr, own)
                    if other:
                        rivals.add(other)
    finally:
        s.close()
    if contend is not None:
        contend.extend(sorted(rivals))
    return sorted(seen)


def announce(ifname, mac, addr):
    """Tell the link that `addr` is at `mac` now: gratuitous ARP or an unsolicited NA."""
    six = ipaddress.ip_address(addr).version == 6
    frames = [na_frame(mac, addr)] if six else arp_announce_frames(mac, addr)
    s = _frame_socket(ifname, ETH_P_IPV6 if six else ETH_P_ARP)
    try:
        for frame in frames:
            s.send(frame)
    finally:
        s.close()


# --- the interface for an address ------------------------------------------------------

def _usable(link):
    return link['type'] == ARPHRD_ETHER and link['up'] and not link['flags'] & IFF_LOOPBACK and link['mac']


def _holds_subnet(rec, vip):
    """Whether the address record `rec` of this host puts `vip` on its link: a real
    address (not the VIP, not deprecated, tentative or failed, v6 not link-local) whose
    prefix holds it."""
    if rec['addr'] in ('', str(vip)) or rec['flags'] & (IFA_F_DEPRECATED | IFA_F_TENTATIVE | IFA_F_DADFAILED):
        return False
    try:
        mine = ipaddress.ip_address(rec['addr'])
    except ValueError:
        return False
    if mine.version != vip.version or rec['prefixlen'] >= vip.max_prefixlen or mine.is_link_local:
        return False
    net = ipaddress.ip_network(f"{rec['addr']}/{rec['prefixlen']}", strict=False)
    if vip not in net:
        return False
    if vip.version == 4 and net.prefixlen < 31 and vip in (net.network_address, net.broadcast_address):
        return False
    return True


def candidates(vip, links_, addrs):
    """[link] of the up, Ethernet-like interfaces with an address in a subnet that holds
    `vip`, by name."""
    vip = ipaddress.ip_address(vip)
    usable = {l['index']: l for l in links_ if _usable(l)}
    out = {}
    for rec in addrs:
        if rec['index'] in usable and _holds_subnet(rec, vip):
            out[rec['index']] = usable[rec['index']]
    return sorted(out.values(), key=lambda l: l['name'])


def subnet_problem(vip, link, addrs):
    """For a named interface: '' when it is in a subnet with `vip`, else why not."""
    vip = ipaddress.ip_address(vip)
    if any(rec['index'] == link['index'] and _holds_subnet(rec, vip) for rec in addrs):
        return ''
    return f"{link['name']} has no address in a subnet with {vip}"


def subnet_address(vip, link, addrs):
    """An address of `link` in a subnet with `vip` ('' without one): where a standby
    that looks at the address asks from."""
    vip = ipaddress.ip_address(vip)
    return next((rec['addr'] for rec in addrs if rec['index'] == link['index'] and _holds_subnet(rec, vip)), '')


def resolve(vip, wanted, links_, addrs, route=route_oif, keep=None):
    """(link, '') of the interface `vip` goes on, or (None, why). `wanted` is a name, or
    '' to take the one interface in a subnet with it: between several the one it is on
    already (`keep`, an interface index) while it still is one of them, else the main
    routing table."""
    by_name = {l['name']: l for l in links_}
    if wanted:
        link = by_name.get(wanted)
        if link is None:
            return None, f'there is no interface {wanted} on this host'
        if not _usable(link):
            return None, f'{wanted} is not an Ethernet interface that is up'
        why = subnet_problem(vip, link, addrs)
        return (None, why) if why else (link, '')
    found = candidates(vip, links_, addrs)
    if len(found) == 1:
        return found[0], ''
    if not found:
        return None, f'no interface of this host is in a subnet with {vip}'
    if keep is not None:
        for link in found:
            if link['index'] == keep:
                return link, ''
    oif = route(str(vip)) if route else None
    for link in found:
        if link['index'] == oif:
            return link, ''
    return None, (f"several interfaces are in a subnet with {vip}: "
                  f"{', '.join(l['name'] for l in found)} - name one on the leader")
