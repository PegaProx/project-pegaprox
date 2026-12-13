"""One fake L2 segment for the virtual IP tests of the HA group (#625).

Each member is a host on the segment with one interface (ens18, 192.0.2.N/24 and
2001:db8::N/64, MAC 52:54:00:aa:00:0N) and a kernel address table. An address the
runtime adds lives `valid` seconds on that host's clock (the member's lease clock in the
harness): it freezes with a paused VM and keeps running through a crash or a stopped
process, as the kernel does. It goes KERNEL_LATE after its lifetime, the kernel's
measured overshoot plus its rounding, so the invariants below are checked against the
worst case.

A probe hears every other host that holds the address and is not frozen (a paused VM
answers nothing; a crashed or stopped process still has a kernel that does), and every
foreign host on the segment. An announcement moves the client's neighbour entry.

MK Dec 2026 (#625)
"""
import errno

from pegaprox.core import ha_vip_net as net

KERNEL_LATE = 1.3
IFINDEX = 2
INF = net.INFINITY_LIFE_TIME


def mac_of(n):
    return f'52:54:00:aa:00:{0x10 + "abcde".index(n):02x}'


def ip_of(n, fam='v4'):
    i = 'abcde'.index(n) + 1
    return f'192.0.2.{i}' if fam == 'v4' else f'2001:db8::{i}'


class Segment:
    def __init__(self, clock_of, frozen=lambda n: False, late=KERNEL_LATE):
        self.clock_of = clock_of
        self.frozen = frozen
        self.late = late
        self.hosts = {}
        self.foreign = {}          # addr -> MAC of a host that is no member
        self.client = {}           # addr -> MAC the client's neighbour cache holds
        self.announced = []        # (host, addr, at, how many answer for addr where host is heard)
        self.probes = []           # (host, addr, heard)
        self.cut = set()           # frozenset((a, b)) of hosts whose frames do not reach each other
        self.rivals = {}           # addr -> [MAC] of hosts that probe for it during every claim probe
        self.probe_opts = []       # (host, addr, {ignore, src, contend}) of every probe

    def host(self, n):
        h = self.hosts.get(n)
        if h is None:
            h = self.hosts[n] = Host(self, n)
        return h

    def backend(self, n):
        return self.host(n)

    def holders(self, addr, by=None):
        """The hosts that answer for `addr` now: a kernel that holds it on a host that is
        not frozen; with `by`, only those whose frames reach that host."""
        return sorted(n for n, h in self.hosts.items() if h.has(addr) and not self.frozen(n)
                      and (by is None or by == n or frozenset((by, n)) not in self.cut))

    def held_by(self, addr):
        """The hosts whose kernel holds `addr` now, frozen or not."""
        return sorted(n for n, h in self.hosts.items() if h.has(addr))


class Host:
    """The backend of ha_vip for one member: ha_vip_net's functions on a fake kernel."""

    def __init__(self, seg, n):
        self.seg, self.n = seg, n
        self.mac = mac_of(n)
        self.carrier = True
        self.up = True
        self.priv = {'net_admin': True, 'net_raw': True, 'cap_eff': '0000000000003000', 'cap_amb': '0000000000003000'}
        self.static = []           # (addr, prefixlen) put there by the host's configuration
        self.gateways = []         # its default gateways
        self.extra = []            # {name, mac, addr ('' or cidr)} of more interfaces on the same link
        self.arp = {}              # interface name -> its arp_ignore (0 where not named)
        self.vips = {}             # addr -> {'ifindex', 'expires', 'cstamp'}
        self.calls = []
        self._cstamp = 1000
        self.fail_add = None

    def now(self):
        return self.seg.clock_of(self.n)

    def has(self, addr):
        rec = self.vips.get(addr)
        if rec is None:
            return False
        if self.now() >= rec['expires'] + self.seg.late:
            del self.vips[addr]
            return False
        return True

    # ha_vip_net's functions

    def links(self):
        flags = (net.IFF_UP if self.up else 0) | (net.IFF_LOWER_UP if self.carrier else 0)
        return [{'index': 1, 'name': 'lo', 'type': 772, 'flags': net.IFF_UP | net.IFF_LOOPBACK, 'up': True,
                 'carrier': True, 'operstate': 0, 'mac': '00:00:00:00:00:00'},
                {'index': IFINDEX, 'name': 'ens18', 'type': net.ARPHRD_ETHER, 'flags': flags, 'up': self.up,
                 'carrier': self.carrier, 'operstate': net.IF_OPER_UP if self.carrier else net.IF_OPER_DOWN,
                 'mac': self.mac}] + [
                {'index': IFINDEX + 1 + i, 'name': e['name'], 'type': net.ARPHRD_ETHER, 'flags': flags, 'up': self.up,
                 'carrier': self.carrier, 'operstate': net.IF_OPER_UP, 'mac': e['mac']}
                for i, e in enumerate(self.extra)]

    def addresses(self):
        out = [{'family': 'v4', 'addr': ip_of(self.n), 'prefixlen': 24, 'flags': net.IFA_F_PERMANENT, 'scope': 0,
                'index': IFINDEX, 'preferred': INF, 'valid': INF, 'cstamp': 1},
               {'family': 'v6', 'addr': ip_of(self.n, 'v6'), 'prefixlen': 64, 'flags': net.IFA_F_PERMANENT,
                'scope': 0, 'index': IFINDEX, 'preferred': INF, 'valid': INF, 'cstamp': 1}]
        for i, e in enumerate(self.extra):
            if e.get('addr'):
                addr, plen = e['addr'].split('/')
                out.append({'family': 'v6' if ':' in addr else 'v4', 'addr': addr, 'prefixlen': int(plen),
                            'flags': net.IFA_F_PERMANENT, 'scope': 0, 'index': IFINDEX + 1 + i, 'preferred': INF,
                            'valid': INF, 'cstamp': 3})
        for addr, plen in self.static:
            out.append({'family': 'v6' if ':' in addr else 'v4', 'addr': addr, 'prefixlen': plen,
                        'flags': net.IFA_F_PERMANENT, 'scope': 0, 'index': IFINDEX, 'preferred': INF,
                        'valid': INF, 'cstamp': 2})
        for addr in list(self.vips):
            if self.has(addr):
                rec = self.vips[addr]
                left = max(0, int(rec['expires'] - self.now()))
                out.append({'family': 'v6' if ':' in addr else 'v4', 'addr': addr,
                            'prefixlen': 128 if ':' in addr else 32,
                            'flags': net.IFA_F_NOPREFIXROUTE | net.IFA_F_DEPRECATED, 'scope': 0,
                            'index': rec['ifindex'], 'preferred': 0, 'valid': left, 'cstamp': rec['cstamp']})
        return out

    def route_oif(self, addr):
        return IFINDEX

    def default_gateways(self):
        return list(self.gateways)

    def arp_ignore(self, ifname):
        return self.arp.get(ifname, 0)

    def privileges(self):
        return dict(self.priv)

    def _allowed(self):
        if not self.priv['net_admin']:
            raise net.NetError(errno.EPERM, 'Operation not permitted')

    def add(self, ifindex, addr, valid):
        self._allowed()
        self.calls.append(('add', addr, valid, self.now()))
        if self.fail_add:
            raise net.NetError(self.fail_add, 'refused')
        if self.has(addr) or any(a == addr for a, _p in self.static):
            raise net.NetError(errno.EEXIST, 'File exists')
        self._cstamp += 1
        self.vips[addr] = {'ifindex': ifindex, 'expires': self.now() + valid, 'cstamp': self._cstamp}

    def renew(self, ifindex, addr, valid):
        self._allowed()
        self.calls.append(('renew', addr, valid, self.now()))
        rec = self.vips.get(addr) if self.has(addr) else None
        if rec is None:
            # the kernel creates on a replace
            self._cstamp += 1
            rec = self.vips[addr] = {'ifindex': ifindex, 'cstamp': self._cstamp}
        rec['expires'] = self.now() + valid

    def delete(self, ifindex, addr):
        self.calls.append(('delete', addr, self.now()))
        if not self.priv['net_admin']:
            raise net.NetError(errno.EPERM, 'Operation not permitted')
        if self.has(addr):
            del self.vips[addr]
            return True
        return False

    def probe(self, ifname, mac, addr, ignore=(), src=None, contend=None):
        if not self.priv['net_raw']:
            raise PermissionError(errno.EPERM, 'Operation not permitted')
        heard = sorted({mac_of(n) for n in self.seg.holders(addr, by=self.n) if n != self.n}
                       | ({self.seg.foreign[addr]} if addr in self.seg.foreign else set()))
        heard = [m for m in heard if m not in ignore]
        self.seg.probes.append((self.n, addr, heard))
        self.seg.probe_opts.append((self.n, addr, {'ignore': list(ignore), 'src': src, 'contend': contend is not None}))
        if contend is not None:
            contend.extend(sorted(self.seg.rivals.get(addr, ())))
        return heard

    def announce(self, ifname, mac, addr):
        if not self.priv['net_raw']:
            raise PermissionError(errno.EPERM, 'Operation not permitted')
        # with the hosts that answer for it where this one is heard, this one included
        self.seg.announced.append((self.n, addr, self.now(), len(self.seg.holders(addr, by=self.n))))
        self.seg.client[addr] = mac
