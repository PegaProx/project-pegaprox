"""The bytes of the virtual IP (#625): the frames it sends, the netlink messages it writes,
and how it reads what comes back. Golden values, written down once from the RFCs and
checked against a checksum worked out here independently; pegaprox/core/ha_vip_net.py
must keep producing them. tests/test_ha_vip_netns.py sends them on a real link.

MK Dec 2026 (#625)
"""
import errno
import itertools
import socket
import struct

import pytest

from pegaprox.core import ha_vip_net as net

MAC = '52:54:00:aa:00:10'
VIP4, VIP6 = '192.0.2.100', '2001:db8::100'

ARP_PROBE = ('ffffffffffff' '525400aa0010' '0806' '0001' '0800' '06' '04' '0001'
             '525400aa0010' '00000000' '000000000000' 'c0000264')
ARP_ANNOUNCE = ('ffffffffffff' '525400aa0010' '0806' '0001' '0800' '06' '04' '0001'
                '525400aa0010' 'c0000264' '000000000000' 'c0000264')
ARP_GRATUITOUS = ('ffffffffffff' '525400aa0010' '0806' '0001' '0800' '06' '04' '0002'
                  '525400aa0010' 'c0000264' 'ffffffffffff' 'c0000264')
NS_PROBE = ('3333ff000100' '525400aa0010' '86dd'
            '60000000' '0018' '3a' 'ff' + '00' * 16 + 'ff0200000000000000000001ff000100'
            + '87' '00' '4aef' '00000000' '20010db8000000000000000000000100')
NA_UNSOLICITED = ('333300000001' '525400aa0010' '86dd'
                  '60000000' '0020' '3a' 'ff' '20010db8000000000000000000000100'
                  'ff020000000000000000000000000001'
                  '88' '00' 'a61f' '20000000' '20010db8000000000000000000000100' '02' '01' '525400aa0010')
BPF = ('3000000014000000' '150000043a000000' '3000000036000000' '1500010088000000'
       '1500000187000000' '06000000ffff0000' '0600000000000000')
NEWADDR = ('44000000' '1400' '0506' '07000000' '00000000'
           '02' '20' '00' '00' '02000000'
           '08000200' 'c0000264' '08000100' 'c0000264' '08000800' '00020000'
           '14000600' '00000000' '0a000000' '00000000' '00000000')


def _sum(data):
    """The internet checksum, worked out here word by word (RFC 1071)."""
    if len(data) % 2:
        data += b'\0'
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _icmp6_ok(frame):
    src, dst, icmp = frame[22:38], frame[38:54], bytearray(frame[54:])
    said = struct.unpack('!H', icmp[2:4])[0]
    icmp[2:4] = b'\0\0'
    return said == _sum(src + dst + struct.pack('!I3xB', len(icmp), 58) + bytes(icmp))


def test_the_arp_probe_comes_from_nowhere():
    assert net.arp_probe_frame(MAC, VIP4).hex() == ARP_PROBE


def test_the_arp_announcement_and_the_gratuitous_reply():
    assert [f.hex() for f in net.arp_announce_frames(MAC, VIP4)] == [ARP_ANNOUNCE, ARP_GRATUITOUS]


def test_the_ns_probe_goes_to_the_solicited_node_group_from_the_unspecified_address():
    frame = net.ns_probe_frame(MAC, VIP6)
    assert frame.hex() == NS_PROBE
    assert frame[:6] == bytes.fromhex('3333ff000100')
    assert _icmp6_ok(frame)
    # no source link-layer option: the probe's source is ::
    assert len(frame) == 14 + 40 + 24


def test_the_unsolicited_na_overrides_and_carries_our_mac():
    frame = net.na_frame(MAC, VIP6)
    assert frame.hex() == NA_UNSOLICITED
    assert _icmp6_ok(frame)
    flags = struct.unpack('!I', frame[58:62])[0]
    assert flags & 0x20000000 and not flags & 0xC0000000


def test_the_checksum_of_the_module_is_the_one_of_rfc_1071():
    for data in (b'', b'\x01', b'\xff\xff\x00\x01', bytes(range(255))):
        assert net.checksum(data) == _sum(data)


def _bpf(frame):
    """The classic BPF of ND_FILTER, interpreted here."""
    pc, acc = 0, 0
    prog = net.ND_FILTER
    while True:
        code, jt, jf, k = prog[pc]
        if code == 0x30:
            acc = frame[k] if k < len(frame) else 0
            pc += 1
        elif code == 0x15:
            pc += 1 + (jt if acc == k else jf)
        else:
            return k


def test_the_filter_keeps_neighbour_advertisements_and_solicitations_only():
    assert net.bpf_program().hex() == BPF
    na, ns = net.na_frame(MAC, VIP6), net.ns_probe_frame(MAC, VIP6)
    # the answers, and another host's duplicate address detection for the address
    assert _bpf(na) == 0xFFFF and _bpf(ns) == 0xFFFF
    assert _bpf(net.ns_frame(MAC, '2001:db8::5', VIP6)) == 0xFFFF
    # nothing else: ARP, an echo request
    assert _bpf(net.arp_probe_frame(MAC, VIP4)) == 0
    echo = bytearray(ns)
    echo[54] = 128
    assert _bpf(bytes(echo)) == 0


def test_the_address_messages():
    assert net.addr_msg(net.RTM_NEWADDR, 2, VIP4, 10, seq=7).hex() == NEWADDR
    replace = net.addr_msg(net.RTM_NEWADDR, 2, VIP4, 10, replace=True, seq=7)
    flags = struct.unpack_from('=H', replace, 6)[0]
    assert flags == net.NLM_F_REQUEST | net.NLM_F_ACK | net.NLM_F_CREATE | net.NLM_F_REPLACE
    six = net.addr_msg(net.RTM_DELADDR, 3, VIP6, seq=9)
    fam, plen, flags8, _scope, index = struct.unpack_from('=BBBBI', six, 16)
    assert (fam, plen, index) == (socket.AF_INET6, 128, 3)
    # noprefixroute and nodad, and a delete carries no lifetimes
    assert flags8 == net.IFA_F_NODAD and net.addr_flags(VIP6) == net.IFA_F_NODAD | net.IFA_F_NOPREFIXROUTE
    assert net.IFA_CACHEINFO not in net._attrs(six[16:], 8)
    assert net.addr_flags(VIP4) == net.IFA_F_NOPREFIXROUTE


def test_the_new_address_is_deprecated_with_its_lifetime():
    msg = net.addr_msg(net.RTM_NEWADDR, 2, VIP4, 13)
    preferred, valid, _c, _t = struct.unpack('=IIII', net._attrs(msg[16:], 8)[net.IFA_CACHEINFO])
    assert (preferred, valid) == (0, 13)


def test_how_an_answer_ends():
    assert net._ends_with(net.dump_msg(net.RTM_GETADDR)) == 'done'
    assert net._ends_with(net.dump_msg(net.RTM_GETLINK)) == 'done'
    # a replace has the bits of a dump: the type decides
    assert net._ends_with(net.addr_msg(net.RTM_NEWADDR, 2, VIP4, 5, replace=True)) == 'ack'
    assert net._ends_with(net.route_dump_msg(socket.AF_INET)) == 'done'


def _kernel_addr(index, addr, plen, flags, preferred, valid, cstamp):
    a = socket.inet_pton(socket.AF_INET6 if ':' in addr else socket.AF_INET, addr)
    body = struct.pack('=BBBBI', socket.AF_INET6 if ':' in addr else socket.AF_INET, plen, flags & 0xFF, 0, index)
    body += net._attr(net.IFA_ADDRESS, a) + net._attr(net.IFA_LOCAL, a)
    body += net._attr(net.IFA_LABEL, b'ens18\0')
    body += net._attr(net.IFA_CACHEINFO, struct.pack('=IIII', preferred, valid, cstamp, cstamp + 5))
    body += net._attr(net.IFA_FLAGS, struct.pack('=I', flags))
    return body


def test_reading_an_address_dump():
    one = net.nlmsg(net.RTM_NEWADDR, net.NLM_F_MULTI, _kernel_addr(2, VIP4, 32, 0x220, 0, 9, 4711))
    two = net.nlmsg(net.RTM_NEWADDR, net.NLM_F_MULTI, _kernel_addr(2, '192.0.2.1', 24, 0x80, 0xFFFFFFFF,
                                                                    0xFFFFFFFF, 3))
    done = net.nlmsg(net.NLMSG_DONE, net.NLM_F_MULTI, struct.pack('=i', 0))
    got, ended = net.parse(one + two + done)
    assert ended and len(got) == 2
    rec = net.parse_addr(got[0][1])
    assert rec == {'family': 'v4', 'addr': VIP4, 'prefixlen': 32, 'flags': 0x220, 'scope': 0, 'index': 2,
                   'preferred': 0, 'valid': 9, 'cstamp': 4711}
    assert net.parse_addr(got[1][1])['valid'] == net.INFINITY_LIFE_TIME


def test_reading_a_link_dump():
    body = struct.pack('=BxHiII', 0, net.ARPHRD_ETHER, 4, net.IFF_UP | net.IFF_LOWER_UP, 0)
    body += net._attr(net.IFLA_IFNAME, b'vmbr0\0') + net._attr(net.IFLA_ADDRESS, bytes.fromhex('525400aa0010'))
    body += net._attr(net.IFLA_OPERSTATE, bytes([net.IF_OPER_UP]))
    link = net.parse_link(body)
    assert link == {'index': 4, 'name': 'vmbr0', 'type': net.ARPHRD_ETHER, 'flags': net.IFF_UP | net.IFF_LOWER_UP,
                    'up': True, 'carrier': True, 'operstate': net.IF_OPER_UP, 'mac': MAC, 'master': 0}
    # a port of a bridge or bond says which
    port = net.parse_link(body + net._attr(net.IFLA_MASTER, struct.pack('=I', 7)))
    assert port['master'] == 7


def test_an_error_answer_is_raised_with_its_errno_and_an_ack_ends():
    err = net.nlmsg(net.NLMSG_ERROR, 0, struct.pack('=i', -errno.EEXIST) + b'\0' * 16)
    with pytest.raises(net.NetError) as e:
        net.parse(err)
    assert e.value.errno == errno.EEXIST
    ack = net.nlmsg(net.NLMSG_ERROR, 0, struct.pack('=i', 0) + b'\0' * 16)
    assert net.parse(ack) == ([], True)


def test_the_privilege_probe(monkeypatch):
    monkeypatch.setattr(net, 'privilege_errno', lambda: (errno.ENODEV, 0))
    p = net.privileges()
    assert p['net_admin'] and p['net_raw']
    monkeypatch.setattr(net, 'privilege_errno', lambda: (errno.EPERM, errno.EPERM))
    p = net.privileges()
    assert not p['net_admin'] and not p['net_raw']
    # anything but ENODEV is no proof: an address that would have been added says nothing
    monkeypatch.setattr(net, 'privilege_errno', lambda: (0, 0))
    assert not net.privileges()['net_admin']


def test_the_privilege_probe_changes_nothing(monkeypatch):
    """What privilege_errno sends: an exclusive add on interface 0, which does not exist,
    never a replace. With the capability the kernel answers ENODEV and changes nothing."""
    sent = []

    def talk(msg, sock=None):
        sent.append(msg)
        raise net.NetError(errno.ENODEV, 'No such device')

    class _Packet:
        def __init__(self, *a):
            pass

        def close(self):
            pass
    monkeypatch.setattr(net, 'talk', talk)
    monkeypatch.setattr(net, '_raw_socket', lambda: _Packet)
    assert net.privilege_errno() == (errno.ENODEV, 0)
    assert len(sent) == 1
    kind, flags = struct.unpack_from('=HH', sent[0], 4)
    assert kind == net.RTM_NEWADDR and flags & net.NLM_F_EXCL and not flags & net.NLM_F_REPLACE
    assert struct.unpack_from('=I', sent[0], 16 + 4)[0] == 0


# --- a dump that failed or was interrupted --------------------------------------------------------

class _Netlink:
    """A netlink socket that answers each request with the next of `answers`."""

    def __init__(self, answers):
        self.answers, self.sent = list(answers), []

    def settimeout(self, t):
        pass

    def send(self, msg):
        self.sent.append(msg)

    def recv(self, n):
        return self.answers.pop(0)


def _dump_answer(intr):
    flags = net.NLM_F_MULTI | (net.NLM_F_DUMP_INTR if intr else 0)
    one = net.nlmsg(net.RTM_NEWADDR, flags, _kernel_addr(2, VIP4, 32, 0x220, 0, 9, 4711))
    return one + net.nlmsg(net.NLMSG_DONE, flags, struct.pack('=i', 0))


def test_a_dump_that_ends_with_an_error_is_one():
    bad = net.nlmsg(net.NLMSG_DONE, net.NLM_F_MULTI, struct.pack('=i', -errno.EMSGSIZE))
    with pytest.raises(net.NetError) as e:
        net.parse(_dump_answer(False)[:-20] + bad)
    assert e.value.errno == errno.EMSGSIZE
    # a DONE without its error field ends the dump all the same
    assert net.parse(net.nlmsg(net.NLMSG_DONE, net.NLM_F_MULTI, b'')) == ([], True)


def test_an_interrupted_dump_is_read_again_with_a_new_sequence(monkeypatch):
    # the retry takes the next number of the module's counter, which starts wherever the
    # clock stood at the import: pinned here, so it can never be the 7 of the request
    monkeypatch.setattr(net, '_seq', itertools.count(8))
    sock = _Netlink([_dump_answer(True), _dump_answer(False)])
    got = net.talk(net.dump_msg(net.RTM_GETADDR, seq=7), sock=sock)
    assert len(got) == 1 and len(sock.sent) == 2
    seqs = [struct.unpack_from('=I', m, 8)[0] for m in sock.sent]
    assert seqs == [7, 8]
    assert sock.sent[0][12:] == sock.sent[1][12:] and sock.sent[0][:8] == sock.sent[1][:8]


def test_a_dump_interrupted_on_every_try_is_no_answer():
    sock = _Netlink([_dump_answer(True)] * net.DUMP_TRIES)
    with pytest.raises(net.NetError) as e:
        net.talk(net.dump_msg(net.RTM_GETADDR, seq=7), sock=sock)
    assert e.value.errno == errno.EINTR and len(sock.sent) == net.DUMP_TRIES


def test_counterproof_without_the_flag_the_interrupted_half_is_handed_out(monkeypatch):
    answers = [_dump_answer(True), _dump_answer(False)]
    monkeypatch.setattr(net, 'NLM_F_DUMP_INTR', 0)
    sock = _Netlink(answers)
    assert len(net.talk(net.dump_msg(net.RTM_GETADDR, seq=7), sock=sock)) == 1 and len(sock.sent) == 1


def test_reading_who_answers_an_arp_probe():
    other = bytes.fromhex('525400bb0001')
    reply = net.arp_frame(other, net.ARP_REPLY, bytes.fromhex('c0000264'), bytes.fromhex('00000000'),
                          target_mac=bytes.fromhex('525400aa0010'), dst=bytes.fromhex('525400aa0010'))
    assert net.arp_answer(reply, VIP4, bytes.fromhex('525400aa0010')) == '52:54:00:bb:00:01'
    # our own, another host's probe (sender 0.0.0.0), another address
    assert net.arp_answer(net.arp_announce_frames(MAC, VIP4)[0], VIP4, bytes.fromhex('525400aa0010')) is None
    assert net.arp_answer(net.arp_probe_frame('52:54:00:bb:00:01', VIP4), VIP4, bytes.fromhex('525400aa0010')) is None
    assert net.arp_answer(reply, '192.0.2.101', bytes.fromhex('525400aa0010')) is None
    assert net.arp_answer(reply[:30], VIP4, b'') is None


def test_reading_who_answers_an_ns_probe():
    mine = bytes.fromhex('525400aa0010')
    theirs = net.na_frame('52:54:00:bb:00:01', VIP6)
    assert net.na_answer(theirs, VIP6, mine) == '52:54:00:bb:00:01'
    assert net.na_answer(net.na_frame(MAC, VIP6), VIP6, mine) is None
    assert net.na_answer(theirs, '2001:db8::101', mine) is None
    assert net.na_answer(net.ns_probe_frame('52:54:00:bb:00:01', VIP6), VIP6, mine) is None
    # no target link-layer option: the Ethernet source says who
    bare = theirs[:78]
    assert net.na_answer(bare, VIP6, mine) == '52:54:00:bb:00:01'


def test_every_mac_of_this_host_is_its_own():
    """A second interface of the host on the same link answers for an address the host
    holds (Linux answers ARP for every address on every interface): no other holder."""
    eth1 = bytes.fromhex('525400bb0002')
    reply = net.arp_frame(eth1, net.ARP_REPLY, bytes.fromhex('c0000264'), bytes.fromhex('00000000'),
                          target_mac=bytes.fromhex('525400aa0010'), dst=bytes.fromhex('525400aa0010'))
    assert net.arp_answer(reply, VIP4, bytes.fromhex('525400aa0010')) == '52:54:00:bb:00:02'
    assert net.arp_answer(reply, VIP4, [MAC, '52:54:00:bb:00:02']) is None
    na = net.na_frame('52:54:00:bb:00:02', VIP6)
    assert net.na_answer(na, VIP6, [MAC]) == '52:54:00:bb:00:02'
    assert net.na_answer(na, VIP6, [MAC, eth1]) is None


def test_another_hosts_probe_for_the_address_is_told_apart_from_an_answer():
    other = '52:54:00:bb:00:01'
    probe4, probe6 = net.arp_probe_frame(other, VIP4), net.ns_probe_frame(other, VIP6)
    assert net.arp_probe_of(probe4, VIP4, [MAC]) == other
    assert net.dad_probe_of(probe6, VIP6, [MAC]) == other
    # ours, another address, an answer, a plain request from an address: no rival
    assert net.arp_probe_of(net.arp_probe_frame(MAC, VIP4), VIP4, [MAC]) is None
    assert net.arp_probe_of(probe4, '192.0.2.101', [MAC]) is None
    assert net.arp_probe_of(net.arp_announce_frames(other, VIP4)[0], VIP4, [MAC]) is None
    assert net.arp_probe_of(net.arp_request_frame(other, '192.0.2.5', VIP4), VIP4, [MAC]) is None
    assert net.dad_probe_of(net.ns_frame(other, '2001:db8::5', VIP6), VIP6, [MAC]) is None
    assert net.dad_probe_of(net.na_frame(other, VIP6), VIP6, [MAC]) is None
    assert net.dad_probe_of(probe6, '2001:db8::101', [MAC]) is None


def _changed(frame, at, value):
    out = bytearray(frame)
    out[at] = value
    return bytes(out)


def test_a_neighbour_message_from_off_the_link_names_no_holder_and_no_rival():
    """RFC 4861 7.1: an advertisement or solicitation counts only when it was sent on this
    link (hop limit 255, code 0). A router forwards one from elsewhere with a lower hop
    limit: taken as an answer, a host anywhere could keep the address from being claimed."""
    mine = bytes.fromhex('525400aa0010')
    other = '52:54:00:bb:00:01'
    na, probe6 = net.na_frame(other, VIP6), net.ns_probe_frame(other, VIP6)
    assert net.na_answer(na, VIP6, mine) == other
    assert net.dad_probe_of(probe6, VIP6, [MAC]) == other
    for hops in (254, 64, 1):
        assert net.na_answer(_changed(na, 21, hops), VIP6, mine) is None
        assert net.dad_probe_of(_changed(probe6, 21, hops), VIP6, [MAC]) is None
    assert net.na_answer(_changed(na, 55, 1), VIP6, mine) is None
    assert net.dad_probe_of(_changed(probe6, 55, 1), VIP6, [MAC]) is None


class _Link:
    """The frame socket of a probe: hands back the frames it was given, then times out."""

    def __init__(self, frames):
        self.frames, self.sent = list(frames), []

    def send(self, frame):
        self.sent.append(frame)

    def settimeout(self, left):
        pass

    def recvfrom(self, size):
        if not self.frames:
            raise socket.timeout()
        return self.frames.pop(0), ('eth0', net.ETH_P_IPV6, 0, 1, b'')

    def close(self):
        pass


def test_a_probe_hears_no_holder_in_an_advertisement_a_router_forwarded(monkeypatch):
    other = '52:54:00:bb:00:01'
    on_link = net.na_frame(other, VIP6)
    for frames, said in (([on_link], [other]), ([_changed(on_link, 21, 63)], [])):
        link = _Link(frames)
        monkeypatch.setattr(net, '_frame_socket', lambda *a, **k: link)
        assert net.probe('eth0', MAC, VIP6, count=1, listen=1,
                         clock=itertools.count(0, 0.25).__next__) == said
        assert len(link.sent) == 1


def test_a_look_is_a_plain_request_from_an_address_of_this_host():
    four = net.arp_request_frame(MAC, '192.0.2.5', VIP4)
    assert four.hex() == ('ffffffffffff' '525400aa0010' '0806' '0001' '0800' '06' '04' '0001'
                          '525400aa0010' 'c0000205' '000000000000' 'c0000264')
    six = net.ns_frame(MAC, '2001:db8::5', VIP6)
    assert six[:6] == bytes.fromhex('3333ff000100') and _icmp6_ok(six)
    # from the address, with our MAC as its source link-layer option
    assert six[22:38] == bytes.fromhex('20010db8000000000000000000000005')
    assert six[54] == net.ICMP6_NS and six[62:78] == bytes.fromhex('20010db8000000000000000000000100')
    assert six[78:80] == b'\x01\x01' and six[80:86] == bytes.fromhex('525400aa0010')


def _route_msg(table, dst, plen, oif=None, prio=None, gw=None, hops=(), rtype=net.RTN_UNICAST):
    body = struct.pack('=BBBBBBBBI', socket.AF_INET, plen, 0, 0, min(table, 255), 3, 0, rtype, 0)
    body += net._attr(net.RTA_TABLE, struct.pack('=I', table))
    if dst:
        body += net._attr(net.RTA_DST, socket.inet_aton(dst))
    if oif is not None:
        body += net._attr(net.RTA_OIF, struct.pack('=i', oif))
    if prio is not None:
        body += net._attr(net.RTA_PRIORITY, struct.pack('=I', prio))
    if gw:
        body += net._attr(net.RTA_GATEWAY, socket.inet_aton(gw))
    if hops:
        mp = b''
        for ifindex, hop_gw in hops:
            attrs = net._attr(net.RTA_GATEWAY, socket.inet_aton(hop_gw))
            mp += struct.pack('=HBBi', 8 + len(attrs), 0, 0, ifindex) + attrs
        body += net._attr(net.RTA_MULTIPATH, mp)
    return body


def test_reading_a_route_dump():
    assert net._ends_with(net.route_dump_msg(socket.AF_INET6)) == 'done'
    r = net.parse_route(_route_msg(254, '192.0.2.0', 24, oif=3, prio=100))
    assert (str(r['dst']), r['table'], r['oif'], r['priority'], r['gateways']) == ('192.0.2.0/24', 254, 3, 100, [])
    d = net.parse_route(_route_msg(254, '', 0, oif=2, gw='192.0.2.254'))
    assert str(d['dst']) == '0.0.0.0/0' and d['gateways'] == ['192.0.2.254']
    m = net.parse_route(_route_msg(1000, '', 0, hops=[(2, '192.0.2.253'), (3, '198.51.100.1')]))
    assert m['table'] == 1000 and m['oif'] is None and m['gateways'] == ['192.0.2.253', '198.51.100.1']
    # the default routes of every table but the local one
    assert net.gateways([d, m, r]) == ['192.0.2.253', '192.0.2.254', '198.51.100.1']


def test_the_default_gateways_parse_the_default_routes_only(monkeypatch):
    """A host with a large table: only the routes with dst_len 0 are parsed."""
    table = [_route_msg(254, '192.0.2.0', 24, oif=3)] * 50 + [_route_msg(254, '', 0, oif=2, gw='192.0.2.254')]
    monkeypatch.setattr(net, 'talk', lambda msg, sock=None: [(net.RTM_NEWROUTE, p) for p in table]
                        if struct.unpack_from('=B', msg, 16)[0] == socket.AF_INET else [])
    parsed = []
    real = net.parse_route
    monkeypatch.setattr(net, 'parse_route', lambda p: parsed.append(p) or real(p))
    assert net.default_gateways() == ['192.0.2.254']
    assert len(parsed) == 1


def test_default_gateways_that_cannot_be_read_are_no_host_without_one(monkeypatch):
    """A route dump that fails (interrupted on every try, an error at its end) raises: an
    empty list would read as a host that routes by no gateway. A family the kernel does
    not have has none."""
    gw = [(net.RTM_NEWROUTE, _route_msg(254, '', 0, oif=2, gw='192.0.2.254'))]

    def failing(family, errno_):
        def talk(msg, sock=None):
            if struct.unpack_from('=B', msg, 16)[0] == family:
                raise net.NetError(errno_, 'refused')
            return gw if family != socket.AF_INET else []
        return talk
    monkeypatch.setattr(net, 'talk', failing(socket.AF_INET, errno.EINTR))
    with pytest.raises(net.NetError):
        net.default_gateways()
    monkeypatch.setattr(net, 'talk', failing(socket.AF_INET6, errno.EBUSY))
    with pytest.raises(net.NetError):
        net.default_gateways()
    monkeypatch.setattr(net, 'talk', failing(socket.AF_INET6, errno.EAFNOSUPPORT))
    assert net.default_gateways() == ['192.0.2.254']


class _Prctl:
    """prctl(PR_CAP_AMBIENT, ...) on a set of ambient capabilities kept here."""

    def __init__(self, ambient):
        self.ambient = set(ambient)
        self.calls = []

    def __call__(self, option, op, cap, _a, _b):
        assert option == net.PR_CAP_AMBIENT
        self.calls.append((op, cap))
        if op == net.PR_CAP_AMBIENT_IS_SET:
            return 1 if cap in self.ambient else 0
        if op == net.PR_CAP_AMBIENT_LOWER:
            self.ambient.discard(cap)
        elif op == net.PR_CAP_AMBIENT_RAISE:
            self.ambient.add(cap)
        return 0


def test_the_programs_this_process_starts_get_neither_capability(monkeypatch):
    bind = 10
    fake = _Prctl({bind, net.CAP_NET_ADMIN, net.CAP_NET_RAW})
    # what a Linux host does, wherever the suite runs
    monkeypatch.setattr(net.sys, 'platform', 'linux')
    monkeypatch.setattr(net, '_prctl', lambda: fake)
    monkeypatch.setattr(net, '_held_back', set())
    assert net.hold_back_from_children() == [net.CAP_NET_ADMIN, net.CAP_NET_RAW]
    # what the units gave before the virtual IP stays as it was
    assert fake.ambient == {bind}
    # its own restart in place gets them back, right before the exec
    assert net.hand_on_to_exec() == [net.CAP_NET_ADMIN, net.CAP_NET_RAW]
    assert fake.ambient == {bind, net.CAP_NET_ADMIN, net.CAP_NET_RAW}


def test_without_the_capabilities_nothing_is_held_back_or_handed_on(monkeypatch):
    fake = _Prctl({10})
    monkeypatch.setattr(net.sys, 'platform', 'linux')
    monkeypatch.setattr(net, '_prctl', lambda: fake)
    monkeypatch.setattr(net, '_held_back', set())
    assert net.hold_back_from_children() == [] and net.hand_on_to_exec() == []
    assert fake.ambient == {10} and not [c for c in fake.calls if c[0] == net.PR_CAP_AMBIENT_RAISE]
