"""The bytes of the virtual IP (#625): the frames it sends, the netlink messages it writes,
and how it reads what comes back. Golden values, written down once from the RFCs and
checked against a checksum worked out here independently; pegaprox/core/ha_vip_net.py
must keep producing them. tests/test_ha_vip_netns.py sends them on a real link.

MK Dec 2026 (#625)
"""
import errno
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
BPF = ('3000000014000000' '150000033a000000' '3000000036000000' '1500000188000000'
       '06000000ffff0000' '0600000000000000')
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


def test_the_filter_keeps_neighbour_advertisements_only():
    assert net.bpf_program().hex() == BPF
    na, ns = net.na_frame(MAC, VIP6), net.ns_probe_frame(MAC, VIP6)

    def run(frame):
        # the classic BPF of NA_FILTER, interpreted here
        pc, acc = 0, 0
        prog = net.NA_FILTER
        while True:
            code, jt, jf, k = prog[pc]
            if code == 0x30:
                acc = frame[k] if k < len(frame) else 0
                pc += 1
            elif code == 0x15:
                pc += 1 + (jt if acc == k else jf)
            else:
                return k
    assert run(na) == 0xFFFF and run(ns) == 0
    assert run(net.arp_probe_frame(MAC, VIP4)) == 0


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
    assert net._ends_with(net.route_msg(VIP4)) == 'one'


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
                    'up': True, 'carrier': True, 'operstate': net.IF_OPER_UP, 'mac': MAC}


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


def test_the_privilege_probe_changes_nothing():
    """Interface 0 does not exist: with the capability the kernel answers ENODEV."""
    msg = net.addr_msg(net.RTM_NEWADDR, 0, '192.0.2.255', 1)
    assert struct.unpack_from('=I', msg, 16 + 4)[0] == 0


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
