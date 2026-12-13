"""The real network under tests/test_ha_vip_netns.py (#625, virtual IP).

Run as `unshare -rn python3 _ha_vip_netns_helper.py driver`: root of a user namespace of
its own, no privilege outside it. The driver makes a bridge (br0, the observer's port,
192.0.2.250/24) and per scenario two or three member namespaces (`unshare -n sleep`, a
veth into the bridge, 192.0.2.N/24 and 2001:db8::N/64). It runs

  checks   ha_vip_net against a real kernel in a namespace of its own: add, renew and
           delete with lifetimes, EEXIST, the privilege probe, static and foreign
           addresses, the interface choice with two NICs, a VLAN and a bridge, the IPv6
           flush on link down, the source address with the VIPs on, TCP to them; and in
           one more with two interfaces on the bridge, the choice once the address is on
           and what its self-probe hears of its own other interface
  scenarios  the runtime of ha_vip per member as a process in its namespace, its lease
           view scripted (a small timeline: when it leads, in which mode), while the
           observer on br0 probes the address every 100 ms and writes down who answers

and prints one JSON document. The timings of the scripted lease are short (a round every
second, 7 s of lease per round, a margin of 3 s) so a scenario takes seconds.

`member <dir> <spec>` is one member, started by the driver through nsenter.

MK Dec 2026 (#625)
"""
import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROUND = 1.0          # the scripted lease: a majority round every second
PER_ROUND = 7.0      # each one grants this much lease
MARGIN = 3.0         # the margin ha_vip keeps (its minimum)
EARLY = 4.0          # rounds of the takeover wait before the winner acts
BOOT = getattr(time, 'CLOCK_BOOTTIME', time.CLOCK_MONOTONIC)


def clock():
    return time.clock_gettime(BOOT)


def sh(*argv, check=True, ns=None):
    if ns is not None:
        argv = ('nsenter', '-t', str(ns), '-n') + argv
    out = subprocess.run(list(argv), capture_output=True, text=True, timeout=30)
    if check and out.returncode != 0:
        raise RuntimeError(f'{argv}: {out.stderr.strip()}')
    return out


# --- one member -----------------------------------------------------------------------------

class _Counting:
    """ha_vip_net with the announcements counted, so a member can say what it sent."""

    def __init__(self, net, said):
        self.net, self.said = net, said

    def __getattr__(self, name):
        return getattr(self.net, name)

    def announce(self, ifname, mac, addr):
        self.said['announced'].append(round(clock() - self.said['t0'], 2))
        return self.net.announce(ifname, mac, addr)


def member(home, spec_json):
    spec = json.loads(spec_json)
    os.environ['PEGAPROX_CONFIG_DIR'] = home
    sys.path.insert(0, ROOT)
    from pegaprox.core import ha, ha_vip, ha_vip_net
    t0 = spec['t0']
    me, other = spec['me'] * 32, spec['other'] * 32
    ha.STATE_FILE = os.path.join(home, 'ha_state.json')
    with open(ha.STATE_FILE, 'w') as fh:
        json.dump({'role': 'active', 'epoch': 2, 'instance_id': me, 'interval': 30, 'pairing': None,
                   'sync': {}, 'members': {other: {'url': 'https://other.example:5000', 'fingerprint': '',
                                                   'public_key': '', 'secret_hash': ''}},
                   'vip': {'enabled': True, 'v4': spec.get('v4', ''), 'v6': spec.get('v6', ''),
                           'hostname': '', 'announce_s': spec.get('announce_s', 10)}}, fh)
    ha.reset_for_tests()
    said = {'t0': t0, 'announced': [], 'states': [], 'audit': [], 'looks': 0}
    ha_vip.NOTE_FILE = os.path.join(home, 'ha_vip.json')
    ha_vip.NET_FACTORY = lambda instance: _Counting(ha_vip_net, said)
    ha_vip._install_kind = lambda: ('source', False)
    ha_vip._audit = lambda action, text: said['audit'].append([round(clock() - t0, 2), action, text])

    def looked(timeout=10):
        said['looks'] += 1
        return 'ok'
    ha.watch_once = looked
    ha._later = lambda delay, fn, name: None
    phases = spec['phases']

    def view(st=None):
        rel = clock() - t0
        out = {'role': 'standby', 'in_group': True, 'mode': spec['mode'], 'active': False, 'holds': False,
               'lease_until': 0.0, 'acting_from': float('inf'), 'renewed_at': None, 'margin': MARGIN, 'epoch': 2}
        for ph in phases:
            if spec['mode'] == 'manual':
                if ph[0] <= rel < ph[1]:
                    out.update(role='active', active=True)
                continue
            first = ph[0] - EARLY
            if rel < first:
                continue
            last = first + int((min(rel, ph[1] - 1e-9) - first) / ROUND) * ROUND
            until = t0 + last + PER_ROUND
            now = clock()
            out.update(role='active', lease_until=until, renewed_at=t0 + last, acting_from=t0 + ph[0],
                       holds=now < until, active=t0 + ph[0] <= now < until)
        return out
    ha_vip.lease_view = view
    # as ha.confirm_lease answers: a majority round in automatic mode, the role in manual mode
    ha.confirm_lease = lambda need=5.0: (bool(view()['holds'] if spec['mode'] == 'auto' else view()['active'])
                                         and spec.get('confirm', True))
    ha.ha_clock = clock
    rt = ha_vip.runtime(me)
    done = threading.Event()

    def stop(signum, frame):
        done.set()
    signal.signal(signal.SIGTERM, stop)
    last = None
    while not done.is_set() and clock() - t0 < spec['end']:
        ha_vip.tick(rt)
        state = rt.cores['v4' if spec.get('v4') else 'v6'].state
        if state != last:
            said['states'].append([round(clock() - t0, 2), state])
            last = state
        done.wait(0.25)
    ha_vip.release_now('shutting down')
    core = rt.cores['v4' if spec.get('v4') else 'v6']
    print(json.dumps({'states': said['states'], 'announced': said['announced'], 'looks': said['looks'],
                      'sent': [a['metric'] for a in rt.sent], 'audit': said['audit'],
                      'in_use': (core.in_use or {}).get('macs'), 'conflict': (core.conflict or {}).get('macs')}))
    sys.stdout.flush()


# --- the real kernel, checked in a namespace of its own ----------------------------------------

def checks(results):
    sys.path.insert(0, ROOT)
    from pegaprox.core import ha_vip_net as net
    import errno as _errno

    def idx(name):
        return next(l['index'] for l in net.links() if l['name'] == name)
    eth0 = idx('eth0')
    vip4, vip6 = '192.0.2.200', '2001:db8::200'
    # lifetimes, renewal, EEXIST, delete
    t = clock()
    net.add(eth0, vip4, 2)
    try:
        net.add(eth0, vip4, 2)
        results['eexist'] = False
    except net.NetError as e:
        results['eexist'] = e.errno == _errno.EEXIST
    rec = next(r for r in net.addresses() if r['addr'] == vip4)
    results['added'] = {'prefixlen': rec['prefixlen'], 'deprecated': bool(rec['flags'] & net.IFA_F_DEPRECATED),
                        'noprefixroute': bool(rec['flags'] & net.IFA_F_NOPREFIXROUTE), 'valid': rec['valid'],
                        'preferred': rec['preferred']}

    def gone_after(t, limit=10.0):
        # None when the kernel never ended it: the test says so instead of waiting for good
        while any(r['addr'] == vip4 for r in net.addresses()):
            if clock() - t > limit:
                return None
            time.sleep(0.02)
        return round(clock() - t, 3)
    results['expired_after'] = gone_after(t)
    net.delete(eth0, vip4)
    net.add(eth0, vip4, 2)
    time.sleep(1.5)
    t = clock()
    net.renew(eth0, vip4, 2)
    results['renewed_expired_after'] = gone_after(t)
    net.delete(eth0, vip4)
    net.add(eth0, vip6, 2)
    rec = next(r for r in net.addresses() if r['addr'] == vip6)
    results['v6_flags'] = {'nodad': bool(rec['flags'] & net.IFA_F_NODAD), 'tentative': bool(rec['flags'] & net.IFA_F_TENTATIVE),
                           'prefixlen': rec['prefixlen']}
    results['deleted'] = [net.delete(eth0, vip6), net.delete(eth0, vip6)]
    results['privileges'] = {k: v for k, v in net.privileges().items() if k in ('net_admin', 'net_raw')}
    # the source of what this host sends stays its real address with the VIPs on
    net.add(eth0, vip4, 30)
    net.add(eth0, vip6, 30)
    srcs = {}
    for fam, dst in ((socket.AF_INET, '192.0.2.250'), (socket.AF_INET6, '2001:db8::250')):
        s = socket.socket(fam, socket.SOCK_DGRAM)
        s.connect((dst, 9))
        srcs[dst] = s.getsockname()[0]
        s.close()
    results['sources'] = srcs
    # TCP to the deprecated addresses, on a dual-stack listener
    lst = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    lst.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    lst.bind(('::', 5099))
    lst.listen(4)
    lst.settimeout(5)
    took = {}

    def accept():
        for _ in range(2):
            try:
                conn, addr = lst.accept()
                took[addr[0]] = True
                conn.close()
            except OSError:
                return
    th = threading.Thread(target=accept)
    th.start()
    # the driver connects from the bridge's namespace now, over the link
    print('READY', flush=True)
    th.join(8)
    lst.close()
    results['tcp_accepted_from'] = sorted(took)
    return results


def checks_two(results):
    """Static, foreign, the interface choice and the IPv6 flush, after the TCP part."""
    sys.path.insert(0, ROOT)
    from pegaprox.core import ha_vip_net as net
    eth0 = next(l['index'] for l in net.links() if l['name'] == 'eth0')
    for addr in ('192.0.2.200', '2001:db8::200'):
        net.delete(eth0, addr)
    # the kernel's IPv6 flush on link down takes a dynamic address
    net.add(eth0, '2001:db8::201', 60)
    sh('ip', 'link', 'set', 'eth0', 'down')
    results['v6_after_link_down'] = any(r['addr'] == '2001:db8::201' for r in net.addresses())
    sh('ip', 'link', 'set', 'eth0', 'up')
    # interfaces: two NICs, a VLAN and a bridge, each in a subnet of its own; and two in one
    sh('ip', 'link', 'add', 'nic1', 'type', 'veth', 'peer', 'name', 'nic1p')
    sh('ip', 'link', 'add', 'link', 'eth0', 'name', 'eth0.20', 'type', 'vlan', 'id', '20')
    sh('ip', 'link', 'add', 'brm', 'type', 'bridge')
    sh('ip', 'link', 'add', 'nic2', 'type', 'veth', 'peer', 'name', 'nic2p')
    for dev in ('nic1', 'nic1p', 'eth0.20', 'brm', 'nic2', 'nic2p'):
        sh('ip', 'link', 'set', dev, 'up')
    sh('ip', 'addr', 'add', '198.51.100.1/24', 'dev', 'nic1')
    sh('ip', 'addr', 'add', '203.0.113.1/24', 'dev', 'eth0.20')
    sh('ip', 'addr', 'add', '100.64.0.1/24', 'dev', 'brm')
    sh('ip', 'addr', 'add', '198.51.100.2/24', 'dev', 'nic2')
    links, addrs = net.links(), net.addresses()
    pick = {}
    for vip in ('192.0.2.77', '203.0.113.77', '100.64.0.77', '198.51.100.77'):
        link, why = net.resolve(vip, '', links, addrs)
        pick[vip] = link['name'] if link else why
    pick['named'] = (net.resolve('198.51.100.77', 'nic2', links, addrs)[0] or {}).get('name')
    results['interfaces'] = pick
    # an address of the host's configuration and one something else put there
    sh('ip', 'addr', 'add', '192.0.2.210/24', 'dev', 'eth0')
    sh('ip', 'addr', 'add', '192.0.2.211/32', 'dev', 'eth0', 'valid_lft', '60', 'preferred_lft', '0')
    from pegaprox.core import ha, ha_vip
    home = os.environ['PEGAPROX_CONFIG_DIR']
    ha.STATE_FILE = os.path.join(home, 'ha_state.json')
    with open(ha.STATE_FILE, 'w') as fh:
        json.dump({'role': 'active', 'epoch': 2, 'instance_id': 'f' * 32, 'members': {}}, fh)
    ha.reset_for_tests()
    ha_vip.NOTE_FILE = os.path.join(home, 'ha_vip.json')
    rt = ha_vip.runtime('f' * 32)
    results['present'] = {a: ha_vip.facts_for(rt, 'v4', a, '', ha.ha_clock(), force=True)['state']
                          for a in ('192.0.2.210', '192.0.2.211')}


def checks_dual(results):
    """A host with two interfaces on the bridge, both in 192.0.2.0/24 (eth0, eth1): the
    interface choice before and after the address is on, and what its self-probe hears
    with and without its own other MAC."""
    sys.path.insert(0, ROOT)
    from pegaprox.core import ha_vip_net as net
    vip = '192.0.2.230'
    links, addrs = net.links(), net.addresses()
    before, why = net.resolve(vip, '', links, addrs)
    results['dual_before'] = before['name'] if before else why
    other = next(l for l in links if l['name'] in ('eth0', 'eth1') and l['name'] != (before or {}).get('name'))
    net.add(before['index'], vip, 60)
    links, addrs = net.links(), net.addresses()
    after, why = net.resolve(vip, '', links, addrs)
    results['dual_after'] = after['name'] if after else why
    results['dual_kept'] = (net.resolve(vip, '', links, addrs, keep=other['index'])[0] or {}).get('name')
    results['dual_self_probe'] = net.probe(before['name'], before['mac'], vip)
    results['dual_self_probe_ignoring_its_own'] = net.probe(before['name'], before['mac'], vip,
                                                            ignore=[l['mac'] for l in links if l['mac']])
    results['dual_other_mac'] = other['mac']
    net.delete(before['index'], vip)


# --- the driver ---------------------------------------------------------------------------------

class Lab:
    def __init__(self):
        self.ns = {}
        self.sleepers = []
        self.n = 0
        self.lock = threading.Lock()

    def up(self):
        sh('ip', 'link', 'set', 'lo', 'up')
        sh('ip', 'link', 'add', 'br0', 'type', 'bridge')
        sh('ip', 'link', 'set', 'br0', 'address', '52:54:00:ee:00:01')
        sh('ip', 'link', 'set', 'br0', 'up')
        sh('ip', 'addr', 'add', '192.0.2.250/24', 'dev', 'br0')
        sh('ip', '-6', 'addr', 'add', '2001:db8::250/64', 'dev', 'br0', 'nodad')

    def host(self, name):
        """A namespace on the bridge: eth0 with 192.0.2.N/24, 2001:db8::N/64. The scenarios
        run side by side, so one is made at a time."""
        with self.lock:
            return self._host(name)

    def _host(self, name):
        self.n += 1
        p = subprocess.Popen(['unshare', '-n', 'sleep', '100000'])
        self.sleepers.append(p)
        time.sleep(0.2)
        mac = f'52:54:00:aa:{self.n:02x}:01'
        sh('ip', 'link', 'add', f'v{self.n}', 'type', 'veth', 'peer', 'name', 'eth0', 'netns', str(p.pid))
        sh('ip', 'link', 'set', f'v{self.n}', 'master', 'br0')
        sh('ip', 'link', 'set', f'v{self.n}', 'up')
        sh('sh', '-c', f'ip link set lo up && ip link set eth0 address {mac} && ip link set eth0 up && '
                       f'ip addr add 192.0.2.{self.n}/24 dev eth0 && '
                       f'ip -6 addr add 2001:db8::{self.n}/64 dev eth0 nodad', ns=p.pid)
        self.ns[name] = {'pid': p.pid, 'mac': mac, 'port': f'v{self.n}', 'ip': f'192.0.2.{self.n}'}
        return self.ns[name]

    def second_nic(self, name):
        """eth1 for the namespace `name`, on the same bridge, in the same subnet."""
        with self.lock:
            self.n += 1
            ns = self.ns[name]
            sh('ip', 'link', 'add', f'v{self.n}', 'type', 'veth', 'peer', 'name', 'eth1', 'netns', str(ns['pid']))
            sh('ip', 'link', 'set', f'v{self.n}', 'master', 'br0')
            sh('ip', 'link', 'set', f'v{self.n}', 'up')
            sh('sh', '-c', f'ip link set eth1 address 52:54:00:aa:{self.n:02x}:02 && ip link set eth1 up && '
                           f'ip addr add 192.0.2.{self.n}/24 dev eth1', ns=ns['pid'])

    def down(self):
        for p in self.sleepers:
            p.kill()


def _observe(vip, t0, until, out, stop):
    sys.path.insert(0, ROOT)
    from pegaprox.core import ha_vip_net as net
    while clock() - t0 < until and not stop.is_set():
        at = clock()
        try:
            macs = net.probe('br0', '52:54:00:ee:00:01', vip, count=1, spacing=0.0, listen=0.08)
        except OSError as e:
            macs = [f'error {e}']
        out.append([round(at - t0, 2), macs])
        time.sleep(max(0.0, 0.1 - (clock() - at)))


def _start_member(lab, home, name, other, spec):
    os.makedirs(home, exist_ok=True)
    # the member's own name, not the scenario's: 'takeover-a' and 'takeover-b' are a and b
    spec = dict(spec, me=name.rsplit('-', 1)[1], other=other.rsplit('-', 1)[1])
    env = dict(os.environ, PYTHONPATH=ROOT, PEGAPROX_CONFIG_DIR=home)
    return subprocess.Popen(['nsenter', '-t', str(lab.ns[name]['pid']), '-n', sys.executable, os.path.abspath(__file__),
                             'member', home, json.dumps(spec)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env)


def scenario(lab, base, name, vip, hosts, members, events, length):
    """hosts: names of namespaces to make; members: {name: (other, spec)}; events: [(at,
    callable)]. Returns {observed, members: {name: summary}}."""
    for h in hosts:
        lab.host(f'{name}-{h}')
    t0 = clock() + 1.5
    procs = {}
    for h, (other, spec) in members.items():
        procs[h] = _start_member(lab, os.path.join(base, name, h), f'{name}-{h}', f'{name}-{other}',
                                 dict(spec, t0=t0, end=length, v4=vip))
    seen, stop = [], threading.Event()
    obs = threading.Thread(target=_observe, args=(vip, t0, length, seen, stop))
    while clock() < t0:
        time.sleep(0.01)
    obs.start()
    ctx = {'lab': lab, 'procs': procs, 'name': name}
    for at, fn in sorted(events, key=lambda e: e[0]):
        while clock() - t0 < at:
            time.sleep(0.01)
        fn(ctx)
    obs.join(length + 10)
    out = {'observed': seen, 'members': {}, 'macs': {h: lab.ns[f'{name}-{h}']['mac'] for h in hosts}}
    for h, p in procs.items():
        try:
            os.kill(p.pid, signal.SIGCONT)
        except OSError:
            pass
        try:
            so, se = p.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            p.kill()
            so, se = p.communicate()
        try:
            out['members'][h] = json.loads(so.strip().splitlines()[-1]) if so.strip() else {'rc': p.returncode,
                                                                                           'stderr': se[-2000:]}
        except ValueError:
            out['members'][h] = {'rc': p.returncode, 'stdout': so[-2000:], 'stderr': se[-2000:]}
    return out


def _sig(host, sig):
    def go(ctx):
        os.kill(ctx['procs'][host].pid, sig)
    return go


def _link(host, state, port=False):
    def go(ctx):
        ns = ctx['lab'].ns[f"{ctx['name']}-{host}"]
        if port:
            sh('ip', 'link', 'set', ns['port'], state)
        else:
            sh('ip', 'link', 'set', 'eth0', state, ns=ns['pid'])
    return go


def _foreign(host, vip):
    """Another host on the link takes the address the way an admin would, and says so."""
    def go(ctx):
        ns = ctx['lab'].ns[f"{ctx['name']}-{host}"]
        sh('ip', 'addr', 'add', f'{vip}/32', 'dev', 'eth0', ns=ns['pid'])
        sh(sys.executable, '-c', f"import sys; sys.path.insert(0, {ROOT!r}); from pegaprox.core import ha_vip_net as n; "
                                 f"n.announce('eth0', {ns['mac']!r}, {vip!r})", ns=ns['pid'])
    return go


SCENARIOS = {
    # automatic mode: a leads until 8, its rounds stop; b acts from 16 (the takeover wait)
    'takeover': (['a', 'b'], {'a': ('b', {'mode': 'auto', 'phases': [[0, 8]]}),
                              'b': ('a', {'mode': 'auto', 'phases': [[16, 40]]})}, [], 26),
    # a stopped at 5 (SIGSTOP): its kernel drops the address, b claims at 16; a goes on at 18,
    # while it is still watched, and ticks with its lease long over
    'stopped': (['a', 'b'], {'a': ('b', {'mode': 'auto', 'phases': [[0, 6]]}),
                             'b': ('a', {'mode': 'auto', 'phases': [[16, 40]]})},
                [(5, _sig('a', signal.SIGSTOP)), (18, _sig('a', signal.SIGCONT))], 24),
    # a killed at 5
    'killed': (['a', 'b'], {'a': ('b', {'mode': 'auto', 'phases': [[0, 6]]}),
                            'b': ('a', {'mode': 'auto', 'phases': [[16, 40]]})}, [(5, _sig('a', signal.SIGKILL))], 24),
    # manual mode: b is promoted at 4 while a holds; a hears of it at 12 and steps down
    'promote': (['a', 'b'], {'a': ('b', {'mode': 'manual', 'phases': [[0, 12]]}),
                             'b': ('a', {'mode': 'manual', 'phases': [[4, 40]]})}, [], 24),
    # manual mode: two actives, b cut off until 6, then the parts meet again
    'split': (['a', 'b'], {'a': ('b', {'mode': 'manual', 'phases': [[0, 60]], 'announce_s': 10}),
                           'b': ('a', {'mode': 'manual', 'phases': [[2, 60]], 'announce_s': 10})},
              [(0, _link('b', 'down', port=True)), (6, _link('b', 'up', port=True))], 30),
    # the holder's link goes down at 6 and comes back at 11
    'link': (['a', 'b'], {'a': ('b', {'mode': 'manual', 'phases': [[0, 60]]})},
             [(6, _link('a', 'down')), (11, _link('a', 'up'))], 20),
    # another host on the link has the address: the active waits, never fights
    'foreign': (['a', 'b', 'c'], {'a': ('b', {'mode': 'manual', 'phases': [[2, 60]]})},
                [(0, _foreign('c', None))], 14),
    # manual mode: two actives that start at the same moment (an admin promoted b while a
    # restarted): their probes hear each other, the lower MAC (a) takes it, b waits
    'race': (['a', 'b'], {'a': ('b', {'mode': 'manual', 'phases': [[0, 60]]}),
                          'b': ('a', {'mode': 'manual', 'phases': [[0, 60]]})}, [], 14),
}


def driver(base):
    lab = Lab()
    out = {'checks': {}, 'scenarios': {}}
    try:
        lab.up()
        x = lab.host('x')
        home = os.path.join(base, 'checks')
        os.makedirs(home, exist_ok=True)
        env = dict(os.environ, PYTHONPATH=ROOT, PEGAPROX_CONFIG_DIR=home)
        proc = subprocess.Popen(['nsenter', '-t', str(x['pid']), '-n', sys.executable, os.path.abspath(__file__),
                                 'checks'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        tcp_errors = None
        lines, ready = [], threading.Event()

        def read():
            for line in proc.stdout:
                lines.append(line)
                if line.strip() == 'READY':
                    ready.set()
        # one deadline for all of it: checks that hang are killed, not waited for
        reader = threading.Thread(target=read, daemon=True)
        reader.start()
        if ready.wait(90):
            tcp_errors = _connect_to(('192.0.2.200', '2001:db8::200'), 5099)
        reader.join(60)
        try:
            proc.wait(10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
        try:
            out['checks'] = json.loads(lines[-1])
            out['checks']['tcp_errors'] = tcp_errors
        except (ValueError, IndexError):
            out['checks'] = {'rc': proc.returncode, 'stdout': ''.join(lines)[-3000:],
                             'stderr': proc.stderr.read()[-3000:]}
        y = lab.host('y')
        lab.second_nic('y')
        dual = subprocess.run(['nsenter', '-t', str(y['pid']), '-n', sys.executable, os.path.abspath(__file__), 'dual'],
                              capture_output=True, text=True, env=env, timeout=60)
        try:
            out['checks'].update(json.loads(dual.stdout.strip().splitlines()[-1]))
        except (ValueError, IndexError):
            out['checks']['dual_error'] = dual.stderr[-3000:]
        out['checks']['rivals'] = _rivals(x, y, env)
        threads, results = [], {}
        for i, (name, (hosts, members, events, length)) in enumerate(sorted(SCENARIOS.items())):
            vip = f'192.0.2.{101 + i}'
            if name == 'foreign':
                events = [(at, _foreign('c', vip)) for at, _fn in events]

            def run(name=name, vip=vip, hosts=hosts, members=members, events=events, length=length):
                try:
                    results[name] = dict(scenario(lab, base, name, vip, hosts, members, events, length), vip=vip)
                except Exception as e:
                    results[name] = {'error': f'{type(e).__name__}: {e}'}
            th = threading.Thread(target=run)
            th.start()
            threads.append(th)
            time.sleep(0.5)
        for th in threads:
            th.join(120)
        out['scenarios'] = results
    finally:
        lab.down()
    print(json.dumps(out))


def _one_probe(ns, env, *args):
    return subprocess.Popen(['nsenter', '-t', str(ns['pid']), '-n', sys.executable, os.path.abspath(__file__),
                             'probe'] + [str(a) for a in args], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, env=env)


def _rivals(x, y, env):
    """Two claim probes for one address at the same moment, from x and from y: each hears
    the other's probe (ARP from 0.0.0.0, IPv6 duplicate address detection). And a look
    from x (a plain request from its own address) at an address y holds."""
    out = {}
    for addr in ('192.0.2.231', '2001:db8::231'):
        start = time.time() + 1.0
        procs = [_one_probe(h, env, addr, h['mac'], start, '') for h in (x, y)]
        out[addr] = [json.loads(p.communicate(timeout=30)[0].strip().splitlines()[-1]) for p in procs]
    sh('ip', '-6', 'addr', 'add', '2001:db8::232/128', 'dev', 'eth0', 'nodad', ns=y['pid'])
    look = _one_probe(x, env, '2001:db8::232', x['mac'], time.time(), f"2001:db8::{x['ip'].rsplit('.', 1)[1]}")
    out['look6'] = json.loads(look.communicate(timeout=30)[0].strip().splitlines()[-1])
    out['macs'] = [x['mac'], y['mac']]
    return out


def one_probe(addr, mac, start, src):
    sys.path.insert(0, ROOT)
    from pegaprox.core import ha_vip_net as net
    while time.time() < float(start):
        time.sleep(0.005)
    rivals = []
    heard = net.probe('eth0', mac, addr, src=src or None, contend=None if src else rivals)
    print(json.dumps({'heard': heard, 'rivals': rivals}))


def checks_main():
    results = {}
    checks(results)
    checks_two(results)
    print(json.dumps(results))


def _connect_to(addrs, port):
    """From the driver's namespace (the bridge): TCP to each address; [error text]."""
    errors = []
    for addr in addrs:
        fam = socket.AF_INET6 if ':' in addr else socket.AF_INET
        c = socket.socket(fam, socket.SOCK_STREAM)
        c.settimeout(3)
        try:
            c.connect((addr, port))
        except OSError as e:
            errors.append(f'{addr}: {e}')
        finally:
            c.close()
    return errors


if __name__ == '__main__':
    cmd = sys.argv[1]
    if cmd == 'member':
        member(sys.argv[2], sys.argv[3])
    elif cmd == 'checks':
        checks_main()
    elif cmd == 'probe':
        one_probe(*sys.argv[2:6])
    elif cmd == 'dual':
        res = {}
        checks_dual(res)
        print(json.dumps(res))
    elif cmd == 'driver':
        driver(sys.argv[2])
    else:
        raise SystemExit(f'unknown command {cmd}')
