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
capability bits of /proc/self/status say little.

MK Dec 2026 (#625)
"""
import ctypes
import errno
import ipaddress
import itertools
import os
import socket
import struct
import time

NETLINK_ROUTE = 0

RTM_NEWLINK, RTM_GETLINK = 16, 18
RTM_NEWADDR, RTM_DELADDR, RTM_GETADDR = 20, 21, 22
RTM_NEWROUTE, RTM_GETROUTE = 24, 26

NLM_F_REQUEST, NLM_F_MULTI, NLM_F_ACK = 0x1, 0x2, 0x4
NLM_F_REPLACE, NLM_F_EXCL, NLM_F_CREATE = 0x100, 0x200, 0x400
NLM_F_DUMP = 0x300
NLMSG_NOOP, NLMSG_ERROR, NLMSG_DONE = 1, 2, 3

IFLA_ADDRESS, IFLA_IFNAME, IFLA_OPERSTATE = 1, 3, 16
IFA_ADDRESS, IFA_LOCAL, IFA_LABEL, IFA_CACHEINFO, IFA_FLAGS = 1, 2, 3, 6, 8
RTA_DST, RTA_OIF = 1, 4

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


def route_msg(addr, seq=0):
    family, plen = _family_of(addr)
    body = struct.pack('=BBBBBBBBI', family, plen, 0, 0, 0, 0, 0, 0, 0)
    body += _attr(RTA_DST, ipaddress.ip_address(addr).packed)
    return nlmsg(RTM_GETROUTE, NLM_F_REQUEST, body, seq)


def _attrs(data, off):
    out = {}
    while off + 4 <= len(data):
        size, kind = struct.unpack_from('=HH', data, off)
        if size < 4:
            break
        out.setdefault(kind & 0x3FFF, data[off + 4:off + size])
        off += (size + 3) & ~3
    return out


def parse(data):
    """[(type, payload)] of the messages in one netlink read. NetError for an error
    message; an ack (error 0) ends the list like NLMSG_DONE."""
    out, off, done = [], 0, False
    while off + 16 <= len(data):
        size, kind, _flags, _seq, _pid = struct.unpack_from('=IHHII', data, off)
        if size < 16:
            break
        if kind == NLMSG_ERROR:
            err = struct.unpack_from('=i', data, off + 16)[0]
            if err:
                raise NetError(-err, os.strerror(-err))
            done = True
        elif kind == NLMSG_DONE:
            done = True
        elif kind != NLMSG_NOOP:
            out.append((kind, data[off + 16:off + size]))
        off += (size + 3) & ~3
    return out, done


def parse_link(payload):
    _family, ltype, index, flags, _change = struct.unpack_from('=BxHiII', payload, 0)
    at = _attrs(payload, 16)
    name = at.get(IFLA_IFNAME, b'').split(b'\0', 1)[0].decode('utf-8', 'replace')
    mac = at.get(IFLA_ADDRESS, b'')
    oper = at.get(IFLA_OPERSTATE)
    return {'index': index, 'name': name, 'type': ltype, 'flags': flags,
            'up': bool(flags & IFF_UP), 'carrier': bool(flags & IFF_LOWER_UP),
            'operstate': oper[0] if oper else 0,
            'mac': mac.hex(':') if len(mac) == 6 else ''}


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


def parse_route_oif(payload):
    at = _attrs(payload, 12)
    oif = at.get(RTA_OIF)
    return struct.unpack('=i', oif)[0] if oif and len(oif) == 4 else None


def _ends_with(msg):
    """How the answer to `msg` ends: 'done' for a dump (NLMSG_DONE), 'ack' for a change
    (an error message, 0 for success), 'one' for a single answer (a route lookup). The
    flag bits of a dump and of a replace are the same bits, so the type decides."""
    kind, flags = struct.unpack_from('=HH', msg, 4)
    if kind in (RTM_GETLINK, RTM_GETADDR) and flags & NLM_F_DUMP:
        return 'done'
    if flags & NLM_F_ACK:
        return 'ack'
    return 'one'


def talk(msg, sock=None):
    """Send one netlink request and read until its end: [(type, payload)]. NetError
    with the kernel's errno when it refuses. A fresh socket per request, bound to no
    group: nothing arrives on it but the answers."""
    own = sock is None
    if own:
        sock = _raw_socket()(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_ROUTE)
    try:
        sock.settimeout(NETLINK_TIMEOUT)
        if own:
            sock.bind((0, 0))
        sock.send(msg)
        ends, out = _ends_with(msg), []
        while True:
            got, done = parse(sock.recv(65536))
            out.extend(got)
            if done or (ends == 'one' and got):
                return out
    finally:
        if own:
            sock.close()


# --- what is on this host -------------------------------------------------------------

def links():
    return [parse_link(p) for kind, p in talk(dump_msg(RTM_GETLINK, seq=next(_seq))) if kind == RTM_NEWLINK]


def addresses():
    return [parse_addr(p) for kind, p in talk(dump_msg(RTM_GETADDR, seq=next(_seq))) if kind == RTM_NEWADDR]


def route_oif(addr):
    """The interface index the kernel routes `addr` out of, None when it has no route."""
    try:
        got = talk(route_msg(addr, seq=next(_seq)))
    except NetError:
        return None
    for kind, payload in got:
        if kind == RTM_NEWROUTE:
            return parse_route_oif(payload)
    return None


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


def na_frame(mac, addr):
    """An unsolicited neighbour advertisement to all nodes: Override set, Solicited and
    Router clear, the target link-layer option with our MAC."""
    mac = _mac_bytes(mac) if isinstance(mac, str) else mac
    target = ipaddress.ip_address(addr).packed
    icmp = struct.pack('!BBHI', ICMP6_NA, 0, 0, NA_OVERRIDE) + target + struct.pack('!BB', 2, 1) + mac
    return _icmp6_frame(mac, target, ALL_NODES, ALL_NODES_MAC, icmp)


# classic BPF on the IPv6 probe socket: ICMPv6 (next header 58 at byte 20 of the frame)
# of type 136 (byte 54), nothing else. A busy host would hand Python every IPv6 frame
_BPF_LDB_ABS, _BPF_JEQ_K, _BPF_RET_K = 0x30, 0x15, 0x06
NA_FILTER = (
    (_BPF_LDB_ABS, 0, 0, 20),
    (_BPF_JEQ_K, 0, 3, 58),
    (_BPF_LDB_ABS, 0, 0, 54),
    (_BPF_JEQ_K, 0, 1, ICMP6_NA),
    (_BPF_RET_K, 0, 0, 0xFFFF),
    (_BPF_RET_K, 0, 0, 0),
)


def bpf_program(insns=NA_FILTER):
    return b''.join(struct.pack('=HBBI', *i) for i in insns)


def _attach_filter(sock, insns=NA_FILTER):
    prog = bpf_program(insns)
    buf = ctypes.create_string_buffer(prog, len(prog))
    fprog = struct.pack('HP', len(insns), ctypes.addressof(buf))
    sock.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)


def arp_answer(frame, addr, own_mac):
    """The MAC that `frame` (a received ARP frame) says holds `addr`, None when it says
    nothing about it: sender IP the address, sender MAC not ours. A probe of another host
    (sender 0.0.0.0) is no holder."""
    if len(frame) < 42 or frame[12:14] != b'\x08\x06':
        return None
    sha, spa = frame[22:28], frame[28:32]
    if spa != ipaddress.ip_address(addr).packed or sha in (own_mac, ZERO_MAC, BROADCAST):
        return None
    return sha.hex(':')


def na_answer(frame, addr, own_mac):
    """The MAC a received neighbour advertisement for `addr` comes from (its target
    link-layer option, or the Ethernet source), None when it is not one or ours."""
    if len(frame) < 78 or frame[12:14] != b'\x86\xdd' or frame[20] != 58 or frame[54] != ICMP6_NA:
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
    if mac in (own_mac, ZERO_MAC, BROADCAST):
        return None
    return mac.hex(':')


def _frame_socket(ifname, proto):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(proto))
    try:
        s.bind((ifname, proto))
        if proto == ETH_P_IPV6:
            _attach_filter(s)
    except Exception:
        s.close()
        raise
    return s


def probe(ifname, mac, addr, count=PROBE_COUNT, spacing=PROBE_SPACING, listen=PROBE_LISTEN,
          clock=time.monotonic):
    """Ask the link who answers for `addr` (ARP probe or DAD NS, `count` times `spacing`
    apart, then `listen` seconds): the sorted MACs that did, other than `mac`. The holder
    asking for its own address hears only another holder: its own kernel does not answer
    its own frame."""
    six = ipaddress.ip_address(addr).version == 6
    own = _mac_bytes(mac)
    frame = ns_probe_frame(own, addr) if six else arp_probe_frame(own, addr)
    read = na_answer if six else arp_answer
    seen = set()
    s = _frame_socket(ifname, ETH_P_IPV6 if six else ETH_P_ARP)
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
    finally:
        s.close()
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


def resolve(vip, wanted, links_, addrs, route=route_oif):
    """(link, '') of the interface `vip` goes on, or (None, why). `wanted` is a name, or
    '' to take the one interface in a subnet with it (the route decides between several)."""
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
    oif = route(str(vip)) if route else None
    for link in found:
        if link['index'] == oif:
            return link, ''
    return None, (f"several interfaces are in a subnet with {vip}: "
                  f"{', '.join(l['name'] for l in found)} - name one on the leader")
