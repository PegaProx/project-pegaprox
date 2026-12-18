"""The virtual IP of an HA group (#625): one address for users and API clients that
moves with the leadership, so nobody has to know which instance leads.

It follows the group's own leadership and never takes part in it: no VRRP, no second
election that could disagree with the lease. Off until an admin sets an address on the
leader's HA page (one IPv4 and/or one IPv6); the address is a fact of the group, kept in
the HA state ('vip') and handed to the members with the snapshot like the time zone, and
the interface it goes on is a mark per member ('vip_iface', '' for automatic).

Who may hold it, and when (design sections 5 and 6):

  automatic mode  only the instance that acts by its lease, and only until
                  lease_until - margin (margin = max(R + renew_timeout, 3 s), 6 s at the
                  default 20 s lease). A claim waits for ha.confirm_lease() and a clean
                  probe; the kernel lifetime of the address is renewed with each majority
                  round and ends by then too, so a process that dies, hangs or is stopped
                  loses the address before its lease does. A new leader acts more than
                  35 s after the old lease ends: the two never overlap. A VM that is
                  paused and resumed later is the one exception, bounded by R plus the
                  margin, and the transport guard refuses every write it would make. Its
                  kernel answers the requests that queued up during the pause the moment
                  it runs again: the holder asks for its own address every
                  SELF_PROBE_EVERY seconds, at once when that member is heard again
                  (member_back), goes by what the members that look report, and takes
                  the caches back.
  manual mode     the active instance, once a probe finds nobody else answering for the
                  address (and of two that probe at the same moment, the lower MAC goes
                  on). It gives the address up as soon as it learns it is no longer
                  the active one (the watch, its boot check), on every way out of the
                  process, and the kernel drops it within MANUAL_LIFETIME when the process
                  dies. Two answers for the address lead to a look at the group and an
                  alert, never to an ARP fight. Two actives an admin made that cannot see
                  each other both hold it, each in its part of the network: automatic
                  mode rules that out (said in the UI and in docs/ha-virtual-ip.md).

Core is the decision for one address family and nothing else: it reads a view of the
lease, what is on the interface and the probes, and says what to do. The runtime
(one greenlet per process, a tick every TICK seconds and a wake on every lease event)
does it through ha_vip_net. Every way out of the process deletes the address first
(release_now, synchronous, never waiting on the hub); a small note in the config
directory lets the next start remove only what this instance added (boot_cleanup).

MK Dec 2026 (#625)
"""
import errno
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import sys
import threading
import time

from pegaprox.constants import CONFIG_DIR, SSL_CERT_FILE
from pegaprox.core import ha, ha_vote, ha_vip_net

V = 1
FAMILIES = ('v4', 'v6')
TICK = 0.5
MANUAL_LIFETIME = 20
MANUAL_RENEW = 5
PROBE_FRESH = 5.0          # a claim goes by a clean probe younger than this
PROBE_EARLY = 4.0          # the probe of a claim may start this long before acting_from
RETRY = 5.0                # probe again this often while another host answers
SELF_PROBE_EVERY = 10.0    # the holder asks for its own address this often, whatever announce_s is
POST_CLAIM_PROBE = 4.0     # and first this long after its claim, once the claim's announcements went
IN_USE_ALERT = 60          # an address another host answers for this long is an alert
VERIFY_EVERY = 10          # a held address is looked for on its interface this often
LINK_DOWN_ALERT = 10
ALERT_GAP = 600            # one alert of a kind per instance in this many seconds
LOOK_GAP = 10              # a manual conflict asks the group at most this often
OBSERVE_EVERY = 30         # a standby on the VIP's link probes it this often
OBSERVED_FRESH = 90
UNREACHABLE_AFTER = 120
FACTS_FRESH = 5.0
PRIVILEGES_FRESH = 30.0
BURST = (1.0, 3.0)         # announcements after the claim's own one
BACK_GAP = 30.0            # a member heard back (member_back) makes the holder ask once in this long
ANNOUNCE_DEFAULT, ANNOUNCE_MIN, ANNOUNCE_MAX = 60, 10, 600
HOSTNAME_MAX = 253

NOTE_FILE = os.path.join(CONFIG_DIR, 'ha_vip.json')
DROP_IN_PATH = '/etc/systemd/system/pegaprox.service.d/60-virtual-ip.conf'
# where the status looks whether the drop-in is there (the tests point it elsewhere)
DROP_IN = DROP_IN_PATH
DROP_IN_TEXT = '[Service]\nAmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\n'
COMPOSE_OVERRIDE = 'docker-compose.vip.yml'

_IFACE_RE = re.compile(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}')
_HOST_LABEL_RE = re.compile(r'(?!-)[A-Za-z0-9-]{1,63}(?<!-)')

STATES = ('off', 'unsupported', 'not_in_group', 'standby', 'waiting', 'probing', 'in_use', 'held',
          'conflict', 'no_privileges', 'no_interface', 'static', 'foreign', 'link_down', 'error')

MANUAL_NOTE = (
    'In manual mode the active instance holds the virtual IP. It takes the address only when no '
    'other host answers for it, and gives it up as soon as it learns it is no longer the active '
    '(within the sync interval) or stops. It cannot stop two instances you made active at the '
    'same time: promote a standby while the old active still runs, cut off from the group, and '
    'both answer for the address once they meet again, until the old one hears of the promotion. '
    'Shut the old active down first, or use automatic failover, where only the lease holder ever '
    'holds the address.')
LEASE_NOTE = ('Held only while the leader holds its lease, and given up before the lease can run '
              'out: two instances never answer for it, except for a few seconds when a paused VM '
              'that led is resumed after a takeover (it can write nothing then).')


def _linux():
    return sys.platform.startswith('linux')


# --- configuration --------------------------------------------------------------------

def address_problem(value, family):
    """'' when `value` is an address of `family` ('v4', 'v6') a LAN can use for the group,
    else why not. Documentation ranges pass: the probe decides on a real network."""
    try:
        a = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return f'{value!r} is not an IP address'
    if (a.version == 4) != (family == 'v4'):
        return f'{a} is not an {"IPv4" if family == "v4" else "IPv6"} address'
    if '%' in str(value) or getattr(a, 'scope_id', None):
        # the kernel holds and reports the bare address: one with a zone would never be
        # found again on its interface
        return f'{value!r} carries a zone (%...) - give the address alone, the interface is set per member'
    if a.is_loopback or a.is_link_local or a.is_multicast or a.is_unspecified:
        return f'{a} is a loopback, link-local, multicast or unspecified address'
    if a.version == 4 and (a in ipaddress.ip_network('0.0.0.0/8') or a == ipaddress.ip_address('255.255.255.255')
                           or a in ipaddress.ip_network('240.0.0.0/4')):
        return f'{a} is not a host address'
    if a.version == 6 and a.ipv4_mapped is not None:
        return f'{a} is an IPv4-mapped address - give the IPv4 address as such'
    return ''


def clean_hostname(value):
    """A DNS name as an admin sets it, lower case, '' for none; None when it is none."""
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip('.').lower()
    if not value:
        return ''
    if len(value) > HOSTNAME_MAX or not all(_HOST_LABEL_RE.fullmatch(p) for p in value.split('.')):
        return None
    return value


def clean_iface(value):
    """An interface name as a member mark carries it: '' for automatic, None for anything
    that cannot name an interface (IFNAMSIZ, no slash, no blank)."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if not value:
        return ''
    return value if _IFACE_RE.fullmatch(value) else None


def clean_config(value):
    """The group's config as the state or a snapshot carries it, or None when there is
    none or it is not well formed. Malformed is never applied in part."""
    if not isinstance(value, dict):
        return None
    out = {'enabled': value.get('enabled') is True, 'v4': '', 'v6': '', 'hostname': '',
           'announce_s': ANNOUNCE_DEFAULT, 'changed_at': ''}
    for fam in FAMILIES:
        addr = value.get(fam) or ''
        if not isinstance(addr, str):
            return None
        if addr:
            if address_problem(addr, fam):
                return None
            addr = str(ipaddress.ip_address(addr))
        out[fam] = addr
    if not out['v4'] and not out['v6']:
        return None
    host = clean_hostname(value.get('hostname', ''))
    if host is None:
        return None
    out['hostname'] = host
    every = value.get('announce_s', ANNOUNCE_DEFAULT)
    if isinstance(every, bool) or not isinstance(every, int) or not ANNOUNCE_MIN <= every <= ANNOUNCE_MAX:
        return None
    out['announce_s'] = every
    at = value.get('changed_at')
    out['changed_at'] = at if isinstance(at, str) and len(at) <= 40 else ''
    return out


def config(st=None):
    """The virtual IP of the group this instance is in, None without one."""
    st = st if st is not None else ha._load()
    return clean_config(st.get('vip'))


def config_digest(cfg):
    return hashlib.sha256(json.dumps(cfg, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


# --- the lease, as the virtual IP reads it ----------------------------------------------

def margin(t):
    """How long before the end of the lease the address goes: a renewal round and its
    timeout, at least 3 s (6 s at L = 20, 4.5 at 15, 26 at 120)."""
    return max(t.R + t.renew_timeout, 3.0)


def lease_view(st=None):
    """What the rule reads of this instance's role and lease, from ha (impure)."""
    st = st if st is not None else ha._load()
    out = {'role': st.get('role'), 'in_group': False, 'mode': None, 'active': False, 'holds': False,
           'lease_until': 0.0, 'acting_from': float('inf'), 'renewed_at': None, 'margin': 3.0,
           'epoch': int(st.get('epoch') or 0)}
    # an active forced to lead that cut out every other member has none left, and is still
    # the group the address was set for: the force dialog says the address follows it
    forced = st.get('forced') if isinstance(st.get('forced'), dict) else {}
    forced_alone = (st.get('role') == ha.ROLE_ACTIVE and not st.get('members')
                    and forced.get('epoch') == int(st.get('epoch') or 0))
    if (st.get('role') == ha.ROLE_STANDALONE or not (st.get('members') or forced_alone)
            or st.get('removed') or st.get('broken')):
        return out
    out['in_group'] = True
    if ha._lease_mode(st):
        node = ha._lease_live(st)
        lrt = ha._rts.get(st['instance_id'])
        t = node.t if node is not None else ha_vote.Timings()
        out.update(mode='auto', margin=margin(t), renewed_at=lrt.renewed_at if lrt is not None else None)
        if node is not None:
            out.update(active=node.is_active(), holds=node.lease_mode() and node.holds_lease(),
                       lease_until=node.lease_until, acting_from=node.acting_from, epoch=node.epoch)
        return out
    out['mode'] = 'manual'
    # an active in a manual group, a pending switch included (no lease in force yet). An
    # active whose state says leader runs a lease and is handled above
    out['active'] = st.get('role') == ha.ROLE_ACTIVE and not st.get('leader')
    return out


def rule(now, v):
    """{hold, claim, early, until, life, why}: whether this instance may keep the address
    now, take it now, start the probe for a claim now (the takeover wait of automatic
    mode), until when in lease time (automatic mode), the kernel lifetime a claim or a
    renewal gives it now, and the state when it may not. Pure."""
    no = {'hold': False, 'claim': False, 'early': False, 'until': None, 'life': 0}
    if not v['in_group']:
        return dict(no, why='not_in_group')
    if v['mode'] == 'auto':
        until = v['lease_until'] - v['margin']
        hold = bool(v['active']) and now < until
        claim = bool(v['active']) and now < until - 1
        early = (bool(v['holds']) and not v['active']
                 and 0 <= v['acting_from'] - now <= PROBE_EARLY)
        why = '' if hold else ('waiting' if v['holds'] else 'standby')
        return {'hold': hold, 'claim': claim, 'early': early, 'until': until,
                'life': max(0, int(math.floor(until - now))), 'why': why}
    if v['mode'] == 'manual' and v['active']:
        return {'hold': True, 'claim': True, 'early': False, 'until': None, 'life': MANUAL_LIFETIME, 'why': ''}
    return dict(no, why='standby')


def life_now(until, now):
    """The kernel lifetime that ends by `until` (lease time) from `now`, 0 when less than
    a second is left: a renewal never gives the address time the lease did not grant."""
    if until is None:
        return MANUAL_LIFETIME
    return max(0, int(math.floor(until - now)))


# --- the decision for one family --------------------------------------------------------

class Core:
    """The virtual IP of one family on one instance: what to do next, from the lease
    view, the facts of the interface and the probes. No I/O; the runtime does what it
    says and reports back (claimed, renewed, released, lost, probed, announced)."""

    def __init__(self, fam):
        self.fam = fam
        self.held = None            # {addr, ifindex, ifname, mac, since, until, renewed_for, last_renew, cstamp}
        self.probe = None           # the last probe that came back: {kind, at, started, macs, addr, ifindex}
        self.probing = None         # kind of the probe under way
        self.burst = []
        self.last_announce = None
        self.announce_mark = None   # renewed_at of the lease at the last announcement
        self.verified = None
        self.in_use = None          # {since, macs, alerted}
        self.conflict = None        # {since, macs, alerted, confirmed}
        self.looked = None
        self.carrier_lost = None
        self.observed = None        # {at, macs, when, addr}: a standby's look at the address
        self.suspect = None         # {at, macs}: a member that looks heard another host next to us
        self.again = 0              # announcements still owed after another host answered (BURST)
        self.state, self.why = 'off', ''
        self.error = ''
        self.released = None        # (why, at)

    # what the runtime reports

    def claimed(self, now, addr, link, until, life, cstamp=None):
        self.held = {'addr': addr, 'ifindex': link['index'], 'ifname': link['name'], 'mac': link['mac'],
                     'since': now, 'until': until, 'renewed_for': None, 'last_renew': now,
                     'expires': now + life, 'cstamp': cstamp, 'since_wall': time.time()}
        self.burst = [now + d for d in BURST]
        self.last_announce = now
        self.in_use = None
        self.conflict = None
        self.suspect = None
        self.again = 0
        self.verified = now
        self.error = ''
        self._say('held', link['name'])

    def renewed(self, now, lease_until, life):
        if self.held:
            self.held.update(renewed_for=lease_until, last_renew=now, expires=now + life)

    def released_now(self, now, why):
        self.held = None
        self.burst = []
        self.conflict = None
        self.suspect = None
        self.again = 0
        self.released = (why, now)

    def probed(self, now, kind, started, macs, addr, ifindex, contenders=None):
        self.probing = None
        self.probe = {'kind': kind, 'at': now, 'started': started, 'macs': sorted(macs or ()),
                      'addr': addr, 'ifindex': ifindex, 'contenders': sorted(contenders or ())}
        if kind == 'observe':
            self.observed = {'at': now, 'macs': sorted(macs or ()), 'when': ha._now(), 'addr': addr}

    def announced(self, now, mark):
        self.last_announce = now
        self.announce_mark = mark

    # the decision

    @staticmethod
    def _rivals(p, fact):
        """The hosts that probed for the address during the claim probe `p` and come first:
        a lower MAC than the one of this interface."""
        if p is None:
            return []
        mine = (fact.get('mac') or '').lower()
        return [m for m in p.get('contenders') or () if m.lower() < mine]

    def _last_self(self, addr, h):
        """The newest self-probe of the held address since the claim, of any age."""
        p = self.probe
        if (p is None or p['kind'] != 'self' or p['addr'] != addr or p['ifindex'] != h['ifindex']
                or p['started'] < h['since']):
            return None
        return p

    def _fresh_probe(self, now, kinds, addr, ifindex, after=None):
        p = self.probe
        if p is None or p['kind'] not in kinds or p['addr'] != addr or p['ifindex'] != ifindex:
            return None
        if now - p['at'] >= PROBE_FRESH or now < p['at']:
            return None
        if after is not None and p['started'] < after:
            return None
        return p

    def decide(self, now, v, r, fact, addr, announce_s):
        """[action] for now: ('release', why), ('lost',), ('drop_stale',), ('probe', kind),
        ('claim',), ('renew', life, lease_until), ('announce', why), ('confirm_conflict',),
        ('look',), ('alert', kind, text). `v` is lease_view(), `r` rule(now, v), `fact` what
        the runtime found for this family (facts_for)."""
        acts = []
        if self.held:
            return self._holding(now, v, r, fact, addr, announce_s)
        self.carrier_lost = None
        if fact.get('present') == 'stale':
            # ours from before (the note says so), and nobody holds it now: away with it
            return [('drop_stale',)]
        if not (r['claim'] or r['early']):
            self.in_use = None
            self.conflict = None
            self._say(r['why'] or 'standby')
            if r['why'] == 'standby' and v['in_group'] and fact.get('ready') and self.probing is None:
                last = self.observed['at'] if self.observed else None
                if last is None or now - last >= OBSERVE_EVERY or now < last:
                    acts.append(('probe', 'observe'))
            return acts
        if not fact.get('ready'):
            self._say(fact.get('state') or 'no_interface', fact.get('why') or '')
            return acts
        p = self._fresh_probe(now, ('claim',), addr, fact['ifindex'])
        rivals = self._rivals(p, fact)
        if p is None or ((p['macs'] or rivals) and now - p['at'] >= RETRY):
            if self.probing is None:
                acts.append(('probe', 'claim'))
            if self.in_use is None:
                self._say('probing')
            return acts
        if not p['macs'] and rivals:
            # another host probed for the address while this one did (RFC 5227 2.1.1): two
            # actives made by hand that start at once, say. Each heard the other, so both
            # decide alike: the lower MAC goes on, this one asks again once that one had
            # the time to take it, and then hears it answer
            self._say('probing', f"{', '.join(rivals)} asks for it at the same time")
            return acts
        if p['macs']:
            if self.in_use is None or self.in_use['macs'] != p['macs']:
                self.in_use = {'since': self.in_use['since'] if self.in_use else now, 'macs': p['macs'],
                               'alerted': self.in_use['alerted'] if self.in_use else False}
            self._say('in_use', ', '.join(p['macs']))
            if not self.in_use['alerted'] and now - self.in_use['since'] >= IN_USE_ALERT:
                self.in_use['alerted'] = True
                acts.append(('alert', 'in_use', ', '.join(p['macs'])))
            return acts
        if r['claim']:
            acts.append(('claim',))
        else:
            self._say('waiting')
        return acts

    def _holding(self, now, v, r, fact, addr, announce_s):
        h = self.held
        why = ''
        if not r['hold']:
            why = ('left the group' if not v['in_group'] else
                   'the lease is ending' if v['mode'] == 'auto' else 'no longer the active instance')
        elif addr != h['addr']:
            why = 'the address changed'
        elif not fact.get('privileged', True):
            why = 'the capabilities are gone'
        elif fact.get('unknown'):
            # the host could not be read just now: no verdict on its interface or the
            # address from that, the renewal looks for itself and the lifetime is the bound
            pass
        elif fact.get('ifindex') != h['ifindex']:
            why = fact.get('why') or 'the interface changed'
        if why:
            return [('release', why)]
        if not fact.get('unknown') and fact.get('present') not in (None, 'held'):
            # gone from its interface (a network manager, an admin), or replaced
            return [('lost',)]
        acts = []
        if not fact.get('carrier', True):
            if self.carrier_lost is None:
                self.carrier_lost = now
            if now - self.carrier_lost >= LINK_DOWN_ALERT:
                self._say('link_down', h['ifname'])
                acts.append(('alert', 'link_down', h['ifname']))
        else:
            self.carrier_lost = None
        if v['mode'] == 'auto':
            # either way: a shorter lease (the admin cut its length) moves lease_until back
            # at once, and the lifetime in the kernel follows it down, not only up
            if h['renewed_for'] is None or v['lease_until'] != h['renewed_for']:
                if r['life'] >= 1:
                    acts.append(('renew', r['life'], v['lease_until']))
        elif now - h['last_renew'] >= MANUAL_RENEW or now < h['last_renew']:
            acts.append(('renew', MANUAL_LIFETIME, None))
        if self.conflict is not None:
            acts.extend(self._in_conflict(now, v, r, fact, addr))
            return acts
        last = self._last_self(addr, h)
        if last is not None and last['macs']:
            # another host answers for it as well: a claim that raced this one, a VM paused
            # and resumed (its kernel announces every address of it by itself), a host that
            # took it by hand
            self.conflict = {'since': now, 'macs': last['macs'], 'alerted': False, 'confirmed': None}
            self.suspect = None
            self.again = 0
            acts.extend(self._in_conflict(now, v, r, fact, addr))
            return acts
        if self.carrier_lost is None:
            self._say('held', h['ifname'])
        due = [t for t in self.burst if t <= now]
        if due:
            self.burst = [t for t in self.burst if t > now]
            acts.append(('announce', 'claim'))
            return acts
        ask = False
        if self.suspect is not None:
            # a member that looks at the address heard another host next to this one, or a
            # member that may have held it before is back (member_back)
            if last is None or last['started'] < self.suspect['at']:
                ask = True
            elif v['mode'] != 'auto' or (v['renewed_at'] is not None and v['renewed_at'] > self.suspect['at']):
                # gone again by our own probe, but the caches it moved may still point
                # there: they come back here (automatic mode once a round started since)
                self.suspect = None
                self.again = len(BURST)
                acts.append(('announce', 'another host answered'))
                return acts
        # the self-probe on its own period, short whatever announce_s is: another holder
        # shows within it, and first right after the claim's announcements
        next_self = h['since'] + POST_CLAIM_PROBE if last is None else last['at'] + SELF_PROBE_EVERY
        if now >= next_self or (last is not None and now < last['at']):
            ask = True
        # MK Dec 2026 - the announcement after another host answered goes twice more, as the
        # claim's does (one gratuitous ARP can be lost), each by the rule of the periodic one
        every = BURST[0] if self.again else announce_s
        due = now if self.last_announce is None or now < self.last_announce else self.last_announce + every
        if now >= due:
            p = self._fresh_probe(now, ('self',), addr, h['ifindex'], after=self.last_announce)
            if p is None:
                ask = True
            # automatic mode: only after a majority round that started once the announcement
            # was due came back. A leader whose renewals stopped (cut off, or a VM paused and
            # resumed) never announces again
            elif v['mode'] != 'auto' or (v['renewed_at'] is not None and v['renewed_at'] > due):
                self.again = max(0, self.again - 1)
                acts.append(('announce', 'periodic'))
        if ask and self.probing is None:
            acts.append(('probe', 'self'))
        return acts

    def _in_conflict(self, now, v, r, fact, addr):
        """Another host answers for the address this instance holds. Automatic mode: the
        lease holder confirms its lease and wins the caches back, a leader that cannot
        confirm lets go at once. Manual mode: never an announcement while another one
        answers; the group is asked, and whoever is no longer the active steps down."""
        c, h = self.conflict, self.held
        acts = []
        self._say('conflict', ', '.join(c['macs']))
        if not c['alerted']:
            c['alerted'] = True
            acts.append(('alert', 'conflict', ', '.join(c['macs'])))
        if v['mode'] == 'auto' and c['confirmed'] is None:
            acts.append(('confirm_conflict',))
            return acts
        if v['mode'] != 'auto' and (self.looked is None or now - self.looked >= LOOK_GAP or now < self.looked):
            self.looked = now
            acts.append(('look',))
        p = self._fresh_probe(now, ('self',), addr, h['ifindex'])
        if p is None or now - p['at'] >= RETRY or p['started'] < c['since']:
            if self.probing is None and (p is None or now - p['at'] >= RETRY or p['started'] < c['since']):
                acts.append(('probe', 'self'))
            return acts
        if p['macs']:
            c['macs'] = p['macs']
            return acts
        # nobody else answers any more: tell the link again where the address is
        self.conflict = None
        acts.append(('announce', 'conflict over'))
        return acts

    def conflict_confirmed(self, now, ok):
        if self.conflict is not None:
            self.conflict['confirmed'] = now if ok else False

    def _say(self, state, why=''):
        self.state, self.why = state, why


# --- what is on this host ---------------------------------------------------------------

class _NoNet:
    """The backend before one is set and wherever no network may be touched (the test
    suite): nothing to see, nothing allowed."""

    def links(self):
        return []

    def addresses(self):
        return []

    def route_oif(self, addr):
        return None

    def default_gateways(self):
        return []

    def arp_ignore(self, ifname):
        return None

    def privileges(self):
        return {'net_admin': False, 'net_raw': False, 'cap_eff': '', 'cap_amb': ''}

    def add(self, ifindex, addr, valid):
        raise ha_vip_net.NetError(errno.EPERM, 'no network here')

    renew = add

    def delete(self, ifindex, addr):
        return False

    def probe(self, ifname, mac, addr, ignore=(), src=None, contend=None):
        return []

    def announce(self, ifname, mac, addr):
        return None


def _real_net(instance):
    return ha_vip_net


# the backend of each runtime; tests hand out fakes (tests/conftest.py)
NET_FACTORY = _real_net


def _native_lock():
    try:
        from gevent import monkey
        return monkey.get_original('_thread', 'allocate_lock')()
    except Exception:
        import _thread
        return _thread.allocate_lock()


_get_ident = None


def _ident():
    """The native thread this runs on (gevent's get_ident names the greenlet)."""
    global _get_ident
    if _get_ident is None:
        try:
            from gevent import monkey
            _get_ident = monkey.get_original('_thread', 'get_ident')
        except Exception:
            import _thread
            _get_ident = _thread.get_ident
    return _get_ident()


class _locked:
    """`with _locked(rt):` takes rt.lock and notes the native thread that holds it. A
    release from a signal handler runs on the thread whose greenlet it interrupted, maybe
    in here: it must not wait for the lock then (release_now), and what was sent in here
    meanwhile is taken back before the section ends."""
    __slots__ = ('rt',)

    def __init__(self, rt):
        self.rt = rt

    def __enter__(self):
        me = _ident()
        # noted before the wait too: a handler that runs right after the lock was taken,
        # before the second note, finds this thread named all the same
        self.rt.owner = me
        self.rt.lock.acquire()
        self.rt.owner = me
        return self

    def __exit__(self, *exc):
        self.rt.lock.release()
        if self.rt.owner == _ident():
            self.rt.owner = None
        return False


class _Runtime:
    """The virtual IP of one instance in this process. Memory only; the note file is
    what outlives it."""

    def __init__(self, instance):
        self.instance = instance
        self.net = NET_FACTORY(instance)
        self.cores = {fam: Core(fam) for fam in FAMILIES}
        # every netlink write for a held address and every release take it (_locked), and
        # nothing that could yield runs while it is held: the watchdog thread waits for
        # microseconds at most, the signal handler not at all
        self.lock = _native_lock()
        self.owner = None
        self.gen = 0
        self.closed = False
        self.started = False
        self.wake = threading.Event()
        self.seen = {}             # member id -> {at, block} from its last status answer
        self.facts = None
        self.facts_at = None
        self.facts_ok = True       # False while the last read of the host failed (facts are older)
        self.stale_failed_at = None  # when a left-over address last could not be removed
        # the note may list an address no family wants any more, whose delete failed (the
        # start's cleanup, a release): _drop_left_over looks until none is left
        self.left_over = True
        self.gws = None            # (at, [default gateways of this host])
        self.gws_ok = True         # False while the last read of the gateways failed
        self.routes = (None, None)  # ((addr, facts_at), interface index the main table says)
        self.arp = (None, {})      # (facts_at, {iface: arp_ignore}) for the report of this member
        self.known_macs = None     # member id -> [MAC], as members last reported them (the note)
        self.observer_marks = {}   # (member id, family) -> the observation acted on last
        self.back = {}             # member id -> why, heard back since the last tick (member_back)
        self.back_at = {}          # member id -> lease time it was last taken (BACK_GAP)
        self.priv = None
        self.priv_at = None
        self.alerts = {}           # kind -> monotonic time of the last one
        self.sent = []             # the alerts that went out, newest last (status, tests)
        self.unreached = {}        # family -> lease time since when no observer saw us
        self.last_error = ''
        self.cfg_digest = None


_runtimes = {}
_runtimes_lock = threading.Lock()


def runtime(instance=None):
    instance = instance or ha.instance_id()
    rt = _runtimes.get(instance)
    if rt is None:
        with _runtimes_lock:
            rt = _runtimes.get(instance)
            if rt is None:
                rt = _runtimes[instance] = _Runtime(instance)
    return rt


def reset_for_tests():
    _runtimes.clear()


def _privileges(rt, now):
    if rt.priv is None or rt.priv_at is None or now - rt.priv_at >= PRIVILEGES_FRESH or now < rt.priv_at:
        try:
            rt.priv = rt.net.privileges()
        except Exception as e:
            rt.priv = {'net_admin': False, 'net_raw': False, 'cap_eff': '', 'cap_amb': '', 'error': str(e)}
        rt.priv_at = now
    return rt.priv


def _host(rt, now, force=False):
    """(links, addresses) of this host, read at most every FACTS_FRESH seconds unless
    `force`. When they cannot be read: the last ones that could ([], [] before any), and
    rt.facts_ok False. A read that failed is never taken for a host without the address."""
    if force or rt.facts is None or rt.facts_at is None or now - rt.facts_at >= FACTS_FRESH or now < rt.facts_at:
        try:
            rt.facts = (rt.net.links(), rt.net.addresses())
            rt.facts_ok = True
        except Exception as e:
            rt.last_error = f'the interfaces of this host could not be read: {e}'[:300]
            rt.facts_ok = False
            if rt.facts is None:
                rt.facts = ([], [])
        rt.facts_at = now
    return rt.facts


def _gateways(rt, now):
    """The default gateways of this host, read at most every FACTS_FRESH seconds. When
    they cannot be read: the last ones that could, and rt.gws_ok False (the check warns,
    a failed read is never a host without a gateway)."""
    if rt.gws is None or not 0 <= now - rt.gws[0] < FACTS_FRESH:
        try:
            got = [str(ipaddress.ip_address(g)) for g in rt.net.default_gateways()]
            rt.gws_ok = True
        except Exception:
            got = rt.gws[1] if rt.gws is not None else []
            rt.gws_ok = False
        rt.gws = (now, got)
    return rt.gws[1]


def _route_oif(rt, addr):
    """What the main table says about `addr`, read again with the facts of this host (a
    dump of the routes, not every tick)."""
    key = (addr, rt.facts_at)
    if rt.routes[0] != key:
        try:
            oif = rt.net.route_oif(addr)
        except Exception:
            oif = None
        rt.routes = (key, oif)
    return rt.routes[1]


def own_macs(links):
    """The MACs of every interface of this host: a second one on the same link answers
    for an address the host holds as well, and is never another holder."""
    return sorted({l['mac'].lower() for l in links if l.get('mac') and l['mac'] != '00:00:00:00:00:00'})


def _note_entries():
    return [e for e in (_read_note().get('addresses') or []) if isinstance(e, dict)]


def _owned(rec, h):
    """Whether the kernel's record `rec` is the address this instance holds (`h`): on its
    interface, a host address with a finite lifetime, and the creation stamp the kernel
    gave it at the claim (a renewal keeps it). What something on this host put in its
    place, the host's own configuration or another lifetime or prefix, is not ours: it is
    neither renewed nor deleted."""
    return (rec.get('addr') == h['addr'] and rec.get('index') == h['ifindex']
            and rec.get('prefixlen') == (128 if ':' in h['addr'] else 32)
            and rec.get('valid') != ha_vip_net.INFINITY_LIFE_TIME
            and (h.get('cstamp') is None or rec.get('cstamp') == h['cstamp']))


def facts_for(rt, fam, addr, wanted, now, force=False):
    """What decides whether this instance can hold `addr` here: {ready, state, why,
    privileged, ifindex, ifname, mac, src, own_macs, carrier, present, valid, candidates,
    unknown}. present is None (nowhere on this host), 'held' (ours, on its interface),
    'static' (put there by the host's network configuration), 'stale' (ours from before
    this process, the note says), 'foreign' (somebody else on this host). src is this
    host's address in the subnet (a standby looks from it), own_macs the MACs of all its
    interfaces. unknown: the host could not be read just now, these are older facts."""
    links, addrs = _host(rt, now, force)
    priv = _privileges(rt, now)
    out = {'ready': False, 'state': '', 'why': '', 'privileged': bool(priv.get('net_admin') and priv.get('net_raw')),
           'ifindex': None, 'ifname': '', 'mac': '', 'src': '', 'own_macs': own_macs(links), 'carrier': True,
           'present': None, 'valid': None, 'candidates': [], 'unknown': not rt.facts_ok}
    try:
        out['candidates'] = [l['name'] for l in ha_vip_net.candidates(addr, links, addrs)]
    except ValueError:
        pass
    held = rt.cores[fam].held
    # the interface it is on stays the one while it is still in the subnet: once the
    # address is on the host, the route to it is the local one
    link, why = ha_vip_net.resolve(addr, wanted, links, addrs, route=lambda a: _route_oif(rt, a),
                                   keep=held['ifindex'] if held else None)
    if link is not None:
        out.update(ifindex=link['index'], ifname=link['name'], mac=link['mac'],
                   src=ha_vip_net.subnet_address(addr, link, addrs),
                   carrier=bool(link['carrier']) or link['operstate'] == ha_vip_net.IF_OPER_UP)
    found = [rec for rec in addrs if rec['addr'] == addr]
    if found:
        mine = [r for r in found if held and _owned(r, held)]
        rec = mine[0] if mine else found[0]
        out['valid'] = rec['valid']
        if mine:
            out['present'] = 'held'
        elif rec['valid'] == ha_vip_net.INFINITY_LIFE_TIME:
            out['present'] = 'static'
        elif any(e.get('addr') == addr and e.get('ifindex') == rec['index']
                 and e.get('cstamp') in (None, rec.get('cstamp')) for e in _note_entries()):
            out['present'] = 'stale'
        else:
            out['present'] = 'foreign'
    elif held:
        out['present'] = 'missing'
    if not out['privileged']:
        missing = [c for c, k in (('CAP_NET_ADMIN', 'net_admin'), ('CAP_NET_RAW', 'net_raw')) if not priv.get(k)]
        out.update(state='no_privileges', why=f"this process lacks {' and '.join(missing)}")
    elif out['unknown']:
        out.update(state='error', why='the interfaces of this host could not be read')
    elif link is None:
        out.update(state='no_interface', why=why)
    elif out['present'] == 'static':
        out.update(state='static', why=(f'{addr} is configured on this host - remove it from the '
                                        "host's network configuration, PegaProx manages it"))
    elif out['present'] == 'foreign':
        out.update(state='foreign', why=f'{addr} was put on this host by something else, PegaProx leaves it alone')
    else:
        out['ready'] = True
    return out


# --- the note of what this instance added ----------------------------------------------

def _note_path():
    return NOTE_FILE


def _read_note():
    try:
        with open(_note_path(), encoding='utf-8') as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


# the note is read, changed and written by the runtime and by the status answers of
# the members (note_seen); never on a way out of the process
_note_lock = threading.Lock()


def _note_macs(note=None):
    """{member id: [MAC]} as the note keeps them: what each member last said about its
    interfaces. A restart (every promotion) forgets what the status answers said, and a
    cut-off old active never says it again; this is how it is still named."""
    raw = (note if note is not None else _read_note()).get('macs')
    if not isinstance(raw, dict):
        return {}
    return {str(mid)[:64]: [m for m in ms if isinstance(m, str)][:32]
            for mid, ms in list(raw.items())[:ha.MAX_MEMBERS + 1] if isinstance(ms, list)}


def _write_note(entries, macs=None, strict=False):
    path = _note_path()
    body = {'instance_id': ha.instance_id(), 'addresses': entries}
    macs = _note_macs() if macs is None else macs
    if macs:
        body['macs'] = macs
    data = json.dumps(body, sort_keys=True).encode()
    ha._write_private(path, data)
    ha._fsync_dir(path, strict=strict)


def _note_set(fam, entry, addr=None, strict=False):
    """The note's entry of `fam` for its address: `entry`, or none with None and `addr`
    (every entry of the family without). An entry of the family for another address
    stays: one whose delete failed before the address changed is still to go. strict:
    a directory that could not be synced raises (ha._fsync_dir)."""
    addr = entry['addr'] if entry is not None else addr
    with _note_lock:
        entries = [e for e in _note_entries()
                   if e.get('family') != fam or (addr is not None and e.get('addr') != addr)]
        if entry is not None:
            entries.append(dict(entry, family=fam))
        _write_note(entries, strict=strict)


def _known_macs(rt):
    if rt.known_macs is None:
        rt.known_macs = _note_macs()
    return rt.known_macs


def _note_member_macs(rt, member_id, macs):
    """What a member said its MACs are, into the note when it changed."""
    known = _known_macs(rt)
    if not macs or known.get(member_id) == macs:
        return
    with _note_lock:
        note = _read_note()
        stored = _note_macs(note)
        stored[member_id] = macs
        _write_note([e for e in (note.get('addresses') or []) if isinstance(e, dict)], macs=stored)
    rt.known_macs = stored


def boot_cleanup():
    """At the start of the process, before anything here can act: every address the note
    lists that is still on its interface with a finite lifetime is removed, then the note
    keeps only the MACs the members last reported. What another instance on this host
    added is never in it. One that could not be removed stays in the note, and the runtime
    tries again (drop_stale) until its lifetime ends it. Returns what it removed; never
    raises."""
    removed = []
    try:
        entries = _note_entries()
        if not entries:
            return removed
        net = NET_FACTORY(ha.instance_id())
        present = net.addresses()
        kept = []
        for e in entries:
            for rec in present:
                # MK Dec 2026 - the runtime's question (_left_by_us), the prefix included: the
                # same address set up as a /24 with a finite lifetime is not ours
                if _left_by_us(rec, e):
                    try:
                        if net.delete(rec['index'], rec['addr']):
                            removed.append(rec['addr'])
                    except Exception as err:
                        kept.append(e)
                        logging.warning(f"[HA] the virtual IP {rec['addr']} this instance added before its "
                                        f"restart could not be removed ({err}); its lifetime ends it")
        macs = _note_macs()
        if macs or kept:
            _write_note(kept, macs=macs)
        else:
            try:
                os.unlink(_note_path())
            except FileNotFoundError:
                pass
        if removed:
            logging.warning(f"[HA] removed the virtual IP {', '.join(removed)} this instance held before its "
                            "restart")
    except Exception as e:
        logging.warning(f"[HA] the virtual IP check at start failed: {e}")
    return removed


# --- the runtime -------------------------------------------------------------------------

def _spawn(fn, name):
    """fn in a greenlet of its own (a thread without gevent). Tests run it inline."""
    t = threading.Thread(target=fn, daemon=True, name=name)
    t.start()


def _audit(action, text):
    ha._audit(action, text)


def _label(member_id):
    rec = ha.member(member_id) or {}
    return rec.get('url') or str(member_id)[:8]


def _block_macs(block):
    """The MACs a member's vip block says its interfaces have."""
    return sorted({n['mac'].lower() for n in (block or {}).get('nets') or []
                   if isinstance(n, dict) and isinstance(n.get('mac'), str) and n['mac']})[:32]


def _who_has(rt, macs):
    """'52:54:..:01 (member https://b...)' for each MAC, naming the member that reported
    it: in its last status answer, or before this process started (the note), which is
    how an old active that is cut off is still named after the promotion's restart."""
    owners = {}
    for mid, known in _known_macs(rt).items():
        for m in known:
            owners[m.lower()] = mid
    for mid, seen in rt.seen.items():
        for m in _block_macs(seen.get('block')):
            owners[m] = mid
    return ', '.join(f"{m} ({'member ' + _label(owners[m.lower()]) if m.lower() in owners else 'not reported by any member'})"
                     for m in macs)


def _alert(rt, kind, fam, addr, text):
    """One alert of a kind per ALERT_GAP on this instance, on the paths every alert of
    the group takes (ha._alert_out). The audit line goes with it."""
    names = {'conflict': ('HA group: virtual IP conflict', 'ha_vip_conflict', 'critical'),
             'in_use': ('HA group: virtual IP conflict', 'ha_vip_conflict', 'critical'),
             'lost': ('HA group: virtual IP lost', 'ha_vip_lost', 'warning'),
             'link_down': ('HA group: virtual IP lost', 'ha_vip_lost', 'warning'),
             'unreachable': ('HA group: virtual IP unreachable', 'ha_vip_unreachable', 'warning')}
    name, metric, severity = names[kind]
    now = time.monotonic()
    last = rt.alerts.get(metric)
    if last is not None and 0 <= now - last < ALERT_GAP:
        return False
    rt.alerts[metric] = now
    st = ha._load()
    me = st.get('own_url') or st['instance_id'][:8]
    alert = {'alert_name': name, 'metric': metric, 'severity': severity, 'target_type': 'instance',
             'target_name': me, 'cluster_id': '', 'current_value': addr, 'timestamp': ha._now(),
             'message': f'PegaProx instance {me}: {text}'}
    rt.sent.append(alert)
    del rt.sent[:-20]
    ha._later(0, lambda: ha._alert_out(alert, metric), 'ha-vip-alert')
    return True


def _act(rt, fam, core, act, ctx):
    """Do one action of the core. ctx: now, view, rule, fact, addr, cfg, gen."""
    kind = act[0]
    now, addr, fact = ctx['now'], ctx['addr'], ctx['fact']
    if kind == 'release':
        _release_family(rt, fam, act[1])
    elif kind == 'lost':
        _lost(rt, fam, core, now)
    elif kind == 'drop_stale':
        _drop_stale(rt, fam, addr)
    elif kind == 'probe':
        _probe(rt, fam, core, act[1], addr, fact, ctx)
    elif kind == 'claim':
        _claim(rt, fam, core, addr, fact, ctx['gen'], wanted=ctx.get('wanted'))
    elif kind == 'renew':
        lease_until = act[2]
        until = None if lease_until is None else lease_until - ctx['view']['margin']
        if _renew(rt, fam, core, until, lease_until, ctx['gen']) == 'missing':
            _lost(rt, fam, core, now)
    elif kind == 'announce':
        _announce(rt, fam, core, act[1], ctx['view'])
    elif kind == 'confirm_conflict':
        _confirm_conflict(rt, fam, core, addr, ctx)
    elif kind == 'look':
        _look()
    elif kind == 'alert':
        what, said = act[1], act[2]
        if what == 'in_use':
            text = f'{addr} is answered by {_who_has(rt, said.split(", "))} - waiting'
            _audit('ha.vip_in_use', text)
            _alert(rt, 'conflict', fam, addr, f'{text}; this instance should hold it')
        elif what == 'conflict':
            text = (f"another host ({_who_has(rt, said.split(', '))}) answers for {addr} while this "
                    'instance holds it')
            logging.error(f"[HA] {text}")
            _audit('ha.vip_conflict', text)
            _alert(rt, 'conflict', fam, addr, text)
        elif what == 'link_down':
            text = f'the interface {said} of the virtual IP {addr} has no carrier'
            _alert(rt, 'link_down', fam, addr, text)


def _lost(rt, fam, core, now):
    """The held address is gone from its interface (a network manager, an admin): said,
    and it goes back through the claim path (probe, claim, announce)."""
    h = core.held
    if h is None:
        return
    core.released_now(now, 'removed by something else on this host')
    rt.facts_at = None
    text = (f"the virtual IP {h['addr']} was removed from {h['ifname']} by something else on this "
            'host - taking it again')
    logging.warning(f"[HA] {text}")
    _audit('ha.vip_lost', text)
    _alert(rt, 'lost', fam, h['addr'], text)
    try:
        _note_set(fam, None, h['addr'])
    except Exception as e:
        logging.debug(f"[HA] virtual IP note: {e}")


def _probe(rt, fam, core, kind, addr, fact, ctx):
    ifname, mac, ifindex = fact['ifname'], fact['mac'], fact['ifindex']
    if not ifname or not mac:
        return
    core.probing = kind
    started = ha.ha_clock()
    mine = set(fact.get('own_macs') or ()) | {mac.lower()}
    opts = {'ignore': sorted(mine)}
    if kind == 'observe' and fact.get('src'):
        # a plain request from this host's address: no probe a claim would take for a rival
        opts['src'] = fact['src']
    contend = [] if kind == 'claim' else None
    if contend is not None:
        opts['contend'] = contend

    def run():
        macs = []
        try:
            macs = rt.net.probe(ifname, mac, addr, **opts)
        except Exception as e:
            rt.last_error = f'the probe of {addr} on {ifname} failed: {e}'[:300]
            logging.warning(f"[HA] {rt.last_error}")
            core.probing = None
            core.error = rt.last_error
            return
        # this host's other interfaces answer for what it holds: never another holder
        macs = [m for m in macs if m.lower() not in mine]
        core.probed(ha.ha_clock(), kind, started, macs, addr, ifindex,
                    contenders=[m for m in contend or () if m.lower() not in mine])
        rt.wake.set()
    _spawn(run, f'ha-vip-probe-{fam}')


def _claim(rt, fam, core, addr, fact, gen, wanted=None):
    """Take the address. In automatic mode only right after a renewal round that started
    after this call came back from a majority (ha.confirm_lease), with the lease read
    again after it; in manual mode confirm_lease is the role. The config is read again
    after the confirm too: a save meanwhile that switched it off, moved it or named
    another interface (`wanted`, as the tick resolved the fact for) is not undone by
    the claim of the old one. The note goes to disk before the address goes on, so the
    next start of this process can take it away again; a claim that adds nothing takes
    its note back."""
    t = ha_vote.Timings()
    node = ha._lease_live(ha._load())
    if node is not None:
        t = node.t
    if not ha.confirm_lease(margin(t) + 2):
        core.error = 'the lease could not be confirmed for the claim'
        core._say('waiting', core.error)
        return False
    now = ha.ha_clock()
    v = lease_view()
    r = rule(now, v)
    link = {'index': fact['ifindex'], 'name': fact['ifname'], 'mac': fact['mac']}
    if not r['claim'] or rt.closed or rt.gen != gen:
        return False
    st = ha._load()
    cfg = clean_config(st.get('vip'))
    if (cfg is None or not cfg['enabled'] or cfg[fam] != addr
            or (wanted is not None and (clean_iface(st.get('vip_iface')) or '') != wanted)):
        rt.facts_at = None
        return False
    try:
        # MK Dec 2026 - synced to disk, directory included, before the address goes on: a
        # rename that a crash takes back leaves the next start no note to take it away by
        _note_set(fam, {'addr': addr, 'ifindex': link['index'], 'ifname': link['name'],
                        'added_at': ha._now(), 'cstamp': None}, strict=True)
    except Exception as e:
        # without the note a restart could not tell this address from another's
        core.error = f'the note of the virtual IP could not be written: {e}'[:300]
        logging.error(f"[HA] {core.error}")
        return False
    added, failed, unknown = False, False, False
    with _locked(rt):
        now = ha.ha_clock()
        life = life_now(r['until'], now)
        # the probe is read again by the clock as it is after the confirm, which can take
        # seconds: one that went stale meanwhile is asked again at the next tick
        p = core._fresh_probe(now, ('claim',), addr, link['index'])
        if rt.closed or rt.gen != gen or life < 1:
            pass
        elif p is None or p['macs'] or core._rivals(p, fact):
            pass
        else:
            try:
                rt.net.add(link['index'], addr, life)
            except Exception as e:
                core.error = f'{addr} could not be added to {link["name"]}: {e}'[:300]
                failed = True
                # a refusal the kernel answered added nothing; a request whose answer was lost
                # (no acknowledgement for want of memory, a timeout) may have: the note keeps
                # it, so it reads as ours left over and goes before the next claim
                unknown = not isinstance(e, ha_vip_net.NetError)
                if unknown and (rt.closed or rt.gen != gen):
                    # MK Dec 2026 - a release ran meanwhile and has said nothing is held: no
                    # next claim comes to take it away, so it goes now, as after an add
                    # that answered
                    unknown = not _undo(rt, core, link['index'], addr)
            else:
                added = True
                core.claimed(now, addr, link, r['until'], life)
                if r['until'] is not None:
                    core.held['renewed_for'] = v['lease_until']
                if rt.closed or rt.gen != gen:
                    # a release ran meanwhile, from a signal handler on this thread that did
                    # not wait for the lock: the address goes again before anything else.
                    # One that would not go keeps its note, as a lost answer to the add does
                    unknown = not _undo(rt, core, link['index'], addr)
                    added = False
    if not added:
        if failed:
            logging.warning(f"[HA] {core.error}")
        if not unknown:
            try:
                _note_set(fam, None, addr)
            except Exception:
                pass
        rt.facts_at = None
        return False
    cstamp = None
    try:
        # cstamp None in held: any record of ours at the place counts, its stamp is read
        cstamp = next((rec.get('cstamp') for rec in rt.net.addresses() if _owned(rec, core.held)), None)
        core.held['cstamp'] = cstamp
        _note_set(fam, {'addr': addr, 'ifindex': link['index'], 'ifname': link['name'],
                        'added_at': ha._now(), 'cstamp': cstamp})
    except Exception as e:
        logging.debug(f"[HA] virtual IP note: {e}")
    _announce(rt, fam, core, 'claim', v)
    rt.facts_at = None
    proof = (f"lease epoch {v['epoch']} confirmed" if v['mode'] == 'auto' else 'manual mode')
    text = f"took the virtual IP {addr} on {link['name']} (probe clean, {proof})"
    logging.warning(f"[HA] {text}")
    _audit('ha.vip_claimed', text)
    return True


def _undo(rt, core, ifindex, addr):
    """Inside a section: what it just added or renewed goes again, and the core holds
    nothing. Never raises; False when the delete failed (the address may still be there,
    the caller keeps its note)."""
    gone = True
    try:
        rt.net.delete(ifindex, addr)
    except Exception:
        gone = False
        rt.left_over = True
    core.held = None
    core.burst = []
    core.conflict = None
    return gone


def _renew(rt, fam, core, until, lease_until, gen):
    """Give the held address the lifetime the lease grants now: up to `until` (lease time,
    lease_until less the margin) in automatic mode, MANUAL_LIFETIME in manual mode.
    'renewed', 'missing' when the address is no longer on its interface (nothing sent: a
    renewal would put it back without a probe, and what one put back goes again), or ''
    for nothing done."""
    h = core.held
    if h is None:
        return ''
    if until is not None:
        # MK Dec 2026 - the lease as it is now, read before the lock (which takes no file
        # read): `until` was read before the pass waited (a claim of the other family
        # confirms its lease first), and a lease shortened since was overshot by the
        # kernel lifetime
        fresh = rule(ha.ha_clock(), lease_view())
        if fresh['until'] is not None:
            until = min(until, fresh['until'])
    with _locked(rt):
        now = ha.ha_clock()
        if rt.closed or rt.gen != gen or core.held is not h or life_now(until, now) < 1:
            return ''
        # the kernel creates the address on a replace when it is gone, and an IPv6 replace
        # takes over whatever has the address: one look right before, so one that something
        # on this host removed, or put its own in place of, goes the way of a lost one
        # (and one look right after, for a removal in between)
        try:
            there = any(_owned(rec, h) for rec in rt.net.addresses())
        except Exception as e:
            core.error = f"the addresses of this host could not be read before the renewal: {e}"[:300]
            return ''
        if not there:
            return 'missing'
        # the lifetime from the clock as it is now, after the look and right before the
        # send: a process stopped in between gives nothing past the lease
        now = ha.ha_clock()
        life = life_now(until, now)
        if life < 1:
            return ''
        try:
            rt.net.renew(h['ifindex'], h['addr'], life)
        except Exception as e:
            core.error = f"{h['addr']} could not be renewed: {e}"[:300]
            return ''
        if rt.closed or rt.gen != gen or core.held is not h:
            # a release ran meanwhile, from a signal handler on this thread that did not
            # wait for the lock: the renewal may have put the address back
            _undo(rt, core, h['ifindex'], h['addr'])
            return ''
        if h.get('cstamp') is not None:
            # removed between the look and the send: the replace made it anew, with a
            # creation stamp of its own. That one goes again at once (left, it would read
            # as another's) and the address takes the claim path. Not known: as renewed
            try:
                back = any(_owned(rec, h) for rec in rt.net.addresses())
            except Exception:
                back = True
            if not back:
                try:
                    rt.net.delete(h['ifindex'], h['addr'])
                except Exception:
                    pass
                return 'missing'
        core.renewed(now, lease_until, life)
        if until is not None:
            h['until'] = until
    return 'renewed'


def _announce(rt, fam, core, why, v):
    h = core.held
    if h is None:
        return
    try:
        rt.net.announce(h['ifname'], h['mac'], h['addr'])
    except Exception as e:
        core.error = f"{h['addr']} could not be announced: {e}"[:300]
        logging.warning(f"[HA] {core.error}")
        return
    core.announced(ha.ha_clock(), v.get('renewed_at') if v else None)


def _confirm_conflict(rt, fam, core, addr, ctx):
    """Automatic mode, another host answers for the address held here: the lease holder
    confirms and takes the caches back; one that cannot confirm lets go at once."""
    t = ha_vote.Timings()
    node = ha._lease_live(ha._load())
    if node is not None:
        t = node.t
    ok = ha.confirm_lease(margin(t) + 2)
    if not ok:
        _release_family(rt, fam, 'lost the confirm during a conflict')
        return
    core.conflict_confirmed(ha.ha_clock(), True)
    _announce(rt, fam, core, 'conflict', lease_view())


def _look():
    rt = runtime()

    def look():
        try:
            ha.watch_once()
        except Exception as e:
            logging.warning(f"[HA] could not look at the group after a virtual IP conflict: {e}")
        rt.wake.set()
    _spawn(look, 'ha-vip-look')


def _left_by_us(rec, e):
    """Whether the kernel's record `rec` is still the address the note entry `e` says this
    instance added: a host address on its interface, a finite lifetime, its creation stamp."""
    addr = e.get('addr')
    return (isinstance(addr, str) and rec.get('addr') == addr and rec.get('index') == e.get('ifindex')
            and rec.get('prefixlen') == (128 if ':' in addr else 32)
            and rec.get('valid') != ha_vip_net.INFINITY_LIFE_TIME
            and e.get('cstamp') in (None, rec.get('cstamp')))


def _drop_stale(rt, fam, addr):
    """What the note says this instance left behind of `addr` goes, by a look at the host
    right before the delete (the facts may be older): never what took its place. One that
    is gone already leaves the note. One that cannot be removed now, or a host that cannot
    be read, stays in the note and is tried again FACTS_FRESH later, until its lifetime
    ends it. Whether none is left."""
    now = ha.ha_clock()
    if rt.stale_failed_at is not None and 0 <= now - rt.stale_failed_at < FACTS_FRESH:
        return False
    entries = [e for e in _note_entries() if e.get('addr') == addr]
    failed = None
    with _locked(rt):
        try:
            present = rt.net.addresses()
        except Exception as err:
            present, failed = [], err
        for e in entries:
            if failed is None and any(_left_by_us(rec, e) for rec in present):
                try:
                    rt.net.delete(e.get('ifindex'), addr)
                except Exception as err:
                    failed = err
    if failed is not None:
        rt.stale_failed_at = now
        rt.left_over = True
        logging.warning(f"[HA] the virtual IP {addr} left over from before could not be removed: {failed}")
        return False
    rt.stale_failed_at = None
    try:
        _note_set(fam, None, addr)
    except Exception:
        pass
    rt.facts_at = None
    return True


def _drop_left_over(rt, cfg):
    """What the note lists of an address no family wants any more (switched off, removed,
    another address since) after its delete failed: tried again (_drop_stale) until none
    is left. The address a family is set to goes by its facts (drop_stale), and one a
    family holds is not touched here."""
    if not rt.left_over:
        return
    on = cfg is not None and cfg['enabled']
    held = {(fam, core.held['addr']) for fam, core in rt.cores.items() if core.held}
    left = set()
    for e in _note_entries():
        fam, addr = e.get('family'), e.get('addr')
        if fam in FAMILIES and isinstance(addr, str) and (fam, addr) not in held and not (on and cfg[fam] == addr):
            left.add((fam, addr))
    rt.left_over = not all([_drop_stale(rt, fam, addr) for fam, addr in sorted(left)])


def _release_family(rt, fam, why):
    """Delete the address of one family from the runtime (the tick), then say so. Only
    ours is deleted: one that something on this host put in its place stays. One whose
    delete failed stays in the note, so it reads as left over (drop_stale, _drop_left_over)
    and not as another's; its lifetime ends it anyway, nothing renews it. A host that cannot
    be read gets no delete on a guess (what is there may be its own address, put in place of
    ours, which no lifetime would bring back): the note keeps it for the next ticks, which
    delete it only while it reads as ours."""
    core = rt.cores[fam]
    h = core.held
    if h is None:
        return
    failed, unread, ours, replaced = None, None, True, False
    with _locked(rt):
        try:
            there = [rec for rec in rt.net.addresses() if rec.get('addr') == h['addr']]
            ours = any(_owned(rec, h) for rec in there)
            replaced = not ours and any(rec.get('index') == h['ifindex'] for rec in there)
        except Exception as e:
            ours, unread = False, e
        if ours:
            try:
                rt.net.delete(h['ifindex'], h['addr'])
            except Exception as e:
                failed = e
                core.error = f"{h['addr']} could not be removed: {e}"[:300]
        core.released_now(ha.ha_clock(), why)
    if failed is None and unread is None:
        try:
            _note_set(fam, None, h['addr'])
        except Exception as e:
            logging.debug(f"[HA] virtual IP note: {e}")
    else:
        # tried again with the next ticks, switched off or moved as it may be by then
        rt.left_over = True
    rt.facts_at = None
    text = f"gave up the virtual IP {h['addr']} on {h['ifname']}: {why}"
    if failed is not None:
        text += f" - it could not be removed ({failed}), its kernel lifetime ends it"
    elif unread is not None:
        text += (f" - the host could not be read ({unread}), it is removed once it reads as ours, "
                 f"its kernel lifetime ends it otherwise")
    elif replaced:
        text += ' - something else on this host had put its own in its place, left alone'
    logging.warning(f"[HA] {text}")
    _audit('ha.vip_released', text)


def _releasing(native):
    """The runtimes a release is for: the one of this process (one instance per process
    outside the tests). The state is read without its lock, which the signal handler on
    the hub could not wait for."""
    if native or len(_runtimes) <= 1:
        return list(_runtimes.values())
    st = ha._state
    iid = st.get('instance_id') if isinstance(st, dict) else None
    if iid is None:
        iid = ha.instance_id()
    rt = _runtimes.get(iid)
    return [rt] if rt is not None else []


def release_now(why, final=True, native=False, audit=True):
    """Delete every address this instance holds, now: on every way out of the process
    (final: nothing is claimed or renewed in it any more) and when the instance leaves
    its group. Synchronous, never yields while it deletes, takes no gevent lock: it runs
    on the hub, in a greenlet, in the signal handler and, with `native`, in the lease
    watchdog's thread, which logs nothing. Only ours is deleted, as _release_family does
    it (one look at the host for all; no delete at all when it cannot be read). Never
    raises; returns what it gave up, (addr, ifname), and (addr, ifname, error) for one
    whose delete failed or was not sent: the note keeps that one, and its kernel lifetime
    ends it.

    The signal handler runs on the thread of the greenlet it interrupts, maybe one in the
    middle of a section that holds rt.lock (a renewal's netlink call): that lock is never
    waited for from the thread that holds it. The release goes on without it, and the
    section, which sees the generation moved, takes back what it sent before it ends."""
    gone = []
    try:
        for rt in _releasing(native):
            if native:
                got = rt.lock.acquire(True, 1.0)
            else:
                got = rt.lock.acquire(False)
                if not got and rt.owner != _ident():
                    # another native thread inside a section (no gevent): microseconds
                    got = rt.lock.acquire(True, 1.0)
            try:
                rt.gen += 1
                if final:
                    rt.closed = True
                present, unread = None, ''
                if any(core.held for core in rt.cores.values()):
                    try:
                        present = rt.net.addresses()
                    except Exception as e:
                        unread = f'the host could not be read ({str(e)[:160] or type(e).__name__})'
                for fam, core in rt.cores.items():
                    h = core.held
                    if h is None:
                        continue
                    err = ''
                    if unread:
                        # no delete on a guess: by address and interface alone it would also
                        # take one this host put in place of ours, which no lifetime ends
                        err = unread
                        rt.left_over = True
                    elif any(_owned(rec, h) for rec in present):
                        try:
                            rt.net.delete(h['ifindex'], h['addr'])
                        except Exception as e:
                            err = str(e)[:200] or type(e).__name__
                            rt.left_over = True
                    core.held = None
                    core.burst = []
                    core.conflict = None
                    core.released = (why, None)
                    gone.append((h['addr'], h['ifname'], err) if err else (h['addr'], h['ifname']))
                rt.facts_at = None
            finally:
                if got:
                    rt.lock.release()
    except Exception:
        if not native and audit:
            logging.debug('[HA] virtual IP release failed', exc_info=True)
    if gone and not native and audit:
        say_released(gone, why)
    return gone


def say_released(gone, why):
    """The log and audit lines of a release, after the delete: never between the decision
    to drop the address and the delete itself."""
    for addr, ifname, *err in gone:
        text = f'gave up the virtual IP {addr} on {ifname}: {why}'
        if err and err[0]:
            text += f' - it could not be removed ({err[0]}), its kernel lifetime ends it'
        try:
            logging.warning(f"[HA] {text}")
            _audit('ha.vip_released', text)
        except Exception:
            pass


def left_group(why):
    """The instance is out of its group (unpaired, the last member removed, removed): the
    address goes now, and with it the note. One whose delete failed stays in the note
    (alone, the MACs of the members go), and the runtime, which goes on and finds no
    group, tries again."""
    gone = release_now(why, final=False)
    # what went now leaves the note; what stays in it is ours that is still on the host:
    # a delete that failed now, and one that failed before (an address change) and is
    # tried again by _drop_left_over, here and at the next start
    done = {g[0] for g in gone if not (len(g) > 2 and g[2])}
    try:
        with _note_lock:
            keep = [e for e in _note_entries() if e.get('addr') not in done]
            if keep:
                _write_note(keep, macs={})
            elif os.path.exists(_note_path()):
                os.unlink(_note_path())
    except OSError:
        pass
    poke()
    return gone


def poke():
    """Wake the runtime: a role or lease event, a new config."""
    rt = _runtimes.get(ha.instance_id())
    if rt is not None:
        rt.wake.set()


def member_back(member_id, why):
    """MK Dec 2026 - a member is back that may have led before this instance (ha.py: its
    renewal of an older term, or its first answer to our renewals after it left several
    unanswered). A VM paused and resumed answers the ARP and neighbour requests that queued
    up during the pause, from its MAC, the moment it runs again and before PegaProx there
    lets go, and the caches of the link follow it. The holder asks the link at its next
    tick: a conflict if that one still answers, else it announces again (Core.suspect).

    From the request and lease greenlets: it notes the member and wakes the tick, nothing
    more, and only on an instance that holds an address. A member counts once in
    BACK_GAP (a leader that is behind renews several times before it steps down). Whether
    it was noted."""
    rt = _runtimes.get(ha.instance_id())
    if rt is None or rt.closed or not any(c.held for c in rt.cores.values()):
        return False
    now = ha.ha_clock()
    last = rt.back_at.get(member_id)
    if last is not None and 0 <= now - last < BACK_GAP:
        return False
    rt.back_at[member_id] = now
    rt.back[member_id] = why
    rt.wake.set()
    return True


def _members_back(rt, back, now):
    """The members member_back noted since the last pass: every family held here asks
    the link for its address now, unless a conflict or a suspect is under way, which asks
    anyway. One line per member."""
    addrs = []
    for core in rt.cores.values():
        if core.held is None or core.conflict is not None or core.suspect is not None:
            continue
        core.suspect = {'at': now, 'macs': []}
        addrs.append(core.held['addr'])
    if not addrs:
        return
    # info: a standby or the witness back after a restart says this too; what the link
    # answers is the news (ha.vip_conflict and its alert)
    for mid, why in sorted(back.items()):
        logging.info(f"[HA] member {_label(mid)} {why} - asking the link for {' and '.join(addrs)}")


def tick(rt=None):
    """One pass: decide for each family and do it. Never raises."""
    rt = rt or runtime()
    if rt.closed:
        return
    try:
        _tick(rt)
    except Exception as e:
        rt.last_error = f'{type(e).__name__}: {e}'[:300]
        logging.warning(f"[HA] virtual IP: {rt.last_error}")


def _forget(core):
    """A family that is off: nothing it heard while it was on is still in force (the
    status and the metrics would say a conflict for good)."""
    core.in_use = None
    core.conflict = None
    core.suspect = None


def _tick(rt):
    # what member_back noted until now is this pass's to act on, or to drop with nothing held
    back, rt.back = rt.back, {}
    st = ha._load()
    cfg = clean_config(st.get('vip'))
    now = ha.ha_clock()
    if cfg is None or not cfg['enabled'] or not _linux():
        for fam, core in rt.cores.items():
            if core.held:
                _release_family(rt, fam, 'the virtual IP was switched off' if cfg is not None
                                else 'the virtual IP was removed')
            core.probing = None
            _forget(core)
            core._say('unsupported' if cfg is not None and not _linux() else 'off')
        if _linux():
            _drop_left_over(rt, cfg)
        return
    digest = config_digest(cfg)
    if digest != rt.cfg_digest:
        rt.cfg_digest = digest
        for core in rt.cores.values():
            core.probe = None
            core.observed = None
    v = lease_view(st)
    r = rule(now, v)
    wanted = clean_iface(st.get('vip_iface')) or ''
    if back:
        _members_back(rt, back, now)
    for fam in FAMILIES:
        core = rt.cores[fam]
        addr = cfg[fam]
        # a release on a way out of the process (release_now) moves it: whatever this pass
        # decided before is not sent
        gen = rt.gen
        if not addr:
            if core.held:
                _release_family(rt, fam, 'the address was removed')
            _forget(core)
            core._say('off')
            continue
        fact = facts_for(rt, fam, addr, wanted, now)
        acts = core.decide(now, v, r, fact, addr, cfg['announce_s'])
        ctx = {'now': now, 'view': v, 'rule': r, 'fact': fact, 'addr': addr, 'cfg': cfg, 'gen': gen,
               'wanted': wanted}
        for act in acts:
            if rt.closed:
                return
            _act(rt, fam, core, act, ctx)
    _drop_left_over(rt, cfg)
    if v['mode'] is not None:
        _check_observers(rt, cfg, now)


def _check_observers(rt, cfg, now):
    """On the holder: members on the address's link that probe it and hear nobody (a
    firewall drops our answers) for UNREACHABLE_AFTER seconds raise ha_vip_unreachable.
    One that heard another host next to this one (design 9.4: two MACs) makes the holder
    ask for its own address now: that is a conflict if the other still answers, and an
    announcement that takes the caches back if it is gone again (a VM resumed after its
    lease, whose kernel announced the address by itself before it let go)."""
    mine_all = set(own_macs((rt.facts or ([], []))[0]))
    for fam in FAMILIES:
        core = rt.cores[fam]
        if core.held is None:
            rt.unreached.pop(fam, None)
            continue
        mine = mine_all | {core.held['mac'].lower()}
        heard, unheard = False, False
        for mid, seen in rt.seen.items():
            block = seen.get('block') or {}
            macs = (block.get('observed') or {}).get(fam)
            if not isinstance(macs, list) or time.monotonic() - seen.get('at', -1e9) > OBSERVED_FRESH:
                continue
            if (block.get('observed_addr') or {}).get(fam) != core.held['addr']:
                # a look at the address of before (the member has not taken the new config
                # yet): it says nothing about the one held now
                continue
            macs = [str(m).lower() for m in macs]
            if mine & set(macs):
                heard = True
            else:
                unheard = True
            others = [m for m in macs if m not in mine]
            at = (block.get('observed_at') or {}).get(fam)
            if others and at and rt.observer_marks.get((mid, fam)) != at:
                # each look of a member once
                rt.observer_marks[(mid, fam)] = at
                if core.conflict is None and core.suspect is None:
                    core.suspect = {'at': now, 'macs': others}
                    logging.warning(f"[HA] {_label(mid)} heard {_who_has(rt, others)} answer for "
                                    f"{core.held['addr']} next to this instance - asking the link")
        if heard or not unheard:
            rt.unreached.pop(fam, None)
            continue
        since = rt.unreached.setdefault(fam, now)
        if now - since >= UNREACHABLE_AFTER:
            _alert(rt, 'unreachable', fam, cfg[fam],
                   f"the members that probe the virtual IP {cfg[fam]} hear no answer from this instance, "
                   'which holds it - a firewall IP filter, switch port security or the wrong interface')


def _loop(rt):
    while not rt.closed:
        tick(rt)
        rt.wake.wait(TICK)
        rt.wake.clear()


def start():
    """The runtime of this process, once the listeners are bound. Idempotent; nothing
    off Linux."""
    if not _linux():
        return False
    rt = runtime()
    if rt.started:
        return False
    rt.started = True
    _spawn(lambda: _loop(rt), 'ha-vip')
    return True


# --- what each member says about itself -------------------------------------------------

def _install_kind():
    try:
        from pegaprox.utils import install_kind
        return install_kind.kind(), install_kind.in_lxc()
    except Exception:
        return 'source', False


def privilege_fix(install):
    """The one line that gives this install path the two capabilities, '' where it needs
    none (RPM runs as root). The UI and docs/ha-virtual-ip.md show the same."""
    if install == 'docker':
        return f'docker compose -f docker-compose.yml -f {COMPOSE_OVERRIDE} up -d'
    if install == 'rpm':
        return ''
    return ("sudo mkdir -p /etc/systemd/system/pegaprox.service.d && printf '[Service]\\n"
            "AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW\\n' | sudo tee " + DROP_IN_PATH
            + ' >/dev/null && sudo systemctl daemon-reload')


def _listens():
    try:
        from pegaprox import globals as g
        host = getattr(g, 'SERVER_BIND_HOST', None)
    except Exception:
        host = None
    try:
        from pegaprox.api.helpers import effective_reverse_proxy
        if effective_reverse_proxy():
            return 'proxy'
    except Exception:
        pass
    if host in ('::', '', None):
        return 'all'
    if host == '0.0.0.0':
        return 'v4'
    return 'specific'


def _port():
    try:
        from pegaprox import globals as g
        port = getattr(g, 'SERVER_BIND_PORT', None)
        return port if isinstance(port, int) else None
    except Exception:
        return None


_cert_cache = {'key': None, 'names': None}


def cert_names():
    """[name or address] the certificate this instance serves is for, None when it
    cannot be read."""
    try:
        stamp = os.stat(SSL_CERT_FILE).st_mtime_ns
    except OSError:
        return None
    if _cert_cache['key'] == stamp:
        return _cert_cache['names']
    names = None
    try:
        from cryptography import x509
        with open(SSL_CERT_FILE, 'rb') as fh:
            cert = x509.load_pem_x509_certificate(fh.read())
        names = []
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names += [n.lower() for n in san.get_values_for_type(x509.DNSName)]
            names += [str(a) for a in san.get_values_for_type(x509.IPAddress)]
        except x509.ExtensionNotFound:
            pass
        for attr in cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME):
            names.append(str(attr.value).lower())
    except Exception:
        names = None
    _cert_cache.update(key=stamp, names=names)
    return names


def name_covered(names, wanted):
    """Whether a certificate for `names` is valid for `wanted` (a host name or an
    address), wildcards one label deep."""
    if names is None or not wanted:
        return None
    wanted = wanted.lower()
    for n in names:
        if n == wanted:
            return True
        if n.startswith('*.') and '.' in wanted and wanted.split('.', 1)[1] == n[2:]:
            return True
    return False


def _nets(links, addrs, arp=None):
    """[{iface, mac, up, carrier, arp_ignore, v4: [cidr], v6: [cidr]}] of the Ethernet-like
    interfaces of this host that are no port of a bridge or bond: what a leader needs to
    tell whether this member could hold an address it is about to set, and which of its
    interfaces answer ARP for it (arp_ignore 0, `arp` reads it per name)."""
    out = {}
    for l in links:
        if (l['type'] != ha_vip_net.ARPHRD_ETHER or l['flags'] & ha_vip_net.IFF_LOOPBACK or not l['mac']
                or l.get('master')):
            continue
        out[l['index']] = {'iface': l['name'], 'mac': l['mac'], 'up': bool(l['up']),
                           'carrier': bool(l['carrier']), 'arp_ignore': arp(l['name']) if arp else None,
                           'v4': [], 'v6': []}
    for rec in addrs:
        e = out.get(rec['index'])
        if e is None or rec['flags'] & (ha_vip_net.IFA_F_DEPRECATED | ha_vip_net.IFA_F_TENTATIVE
                                        | ha_vip_net.IFA_F_DADFAILED):
            continue
        try:
            a = ipaddress.ip_address(rec['addr'])
        except ValueError:
            continue
        if a.is_link_local or rec['prefixlen'] >= a.max_prefixlen:
            continue
        e[rec['family']].append(f"{rec['addr']}/{rec['prefixlen']}")
    return sorted(out.values(), key=lambda e: e['iface'])[:32]


def _arp_reader(rt):
    """arp_ignore per interface name, read again with the facts of this host."""
    at, cache = rt.arp
    if at != rt.facts_at:
        cache = {}
        rt.arp = (rt.facts_at, cache)

    def read(name):
        if name not in cache:
            try:
                cache[name] = rt.net.arp_ignore(name)
            except Exception:
                cache[name] = None
        return cache[name]
    return read


def _host_vips(addrs):
    """The addresses on this host that look like a virtual IP somebody holds: host
    addresses, deprecated, with a finite lifetime. A leader tells a member that still
    holds the address (a stale holder) from one whose own address it is."""
    out = set()
    for rec in addrs:
        if (rec['valid'] != ha_vip_net.INFINITY_LIFE_TIME and rec['flags'] & ha_vip_net.IFA_F_DEPRECATED
                and rec['prefixlen'] == (32 if rec['family'] == 'v4' else 128) and rec['addr']):
            out.add(rec['addr'])
    return sorted(out)[:8]


def peer_block():
    """What /api/ha/peer/status says about the virtual IP: this member's state, whether it
    could hold the address and why not, its privileges and install path, the interfaces
    and subnets it has (and its default gateways, gateways_ok False when they could not be
    read, and what it holds that looks like a virtual IP), where it listens and what its
    certificate names, and what its last look at the address heard (observed, when:
    observed_at, which address: observed_addr)."""
    rt = runtime()
    now = ha.ha_clock()
    st = ha._load()
    cfg = clean_config(st.get('vip'))
    links, addrs = _host(rt, now)
    priv = _privileges(rt, now)
    install, lxc = _install_kind()
    names = cert_names()
    out = {'v': V, 'supported': _linux(), 'state': 'off', 'families': {},
           'privileges': {'net_admin': bool(priv.get('net_admin')), 'net_raw': bool(priv.get('net_raw'))},
           'install': install, 'lxc': lxc, 'drop_in': os.path.exists(DROP_IN), 'port': _port(),
           # None where the certificate cannot be read (behind a proxy): nothing to say then
           'listens': _listens(), 'cert_names': names[:32] if isinstance(names, list) else None,
           'nets': _nets(links, addrs, arp=_arp_reader(rt)), 'vips': _host_vips(addrs),
           'gateways': _gateways(rt, now)[:8], 'gateways_ok': rt.gws_ok,
           'observed': {}, 'observed_at': {}, 'observed_addr': {}}
    if cfg is not None and cfg['enabled']:
        wanted = clean_iface(st.get('vip_iface')) or ''
        states = []
        for fam in FAMILIES:
            if not cfg[fam]:
                continue
            core = rt.cores[fam]
            fact = facts_for(rt, fam, cfg[fam], wanted, now)
            out['families'][fam] = {'iface': fact['ifname'], 'mac': fact['mac'], 'ready': fact['ready'],
                                    'why': fact['why'], 'state': core.state, 'candidates': fact['candidates'],
                                    'held': core.held is not None, 'addr': cfg[fam]}
            states.append(core.state)
            seen = core.observed
            # only a look at this very address, and a recent one: a member that stopped
            # looking (its capabilities went, say) says nothing rather than an old nothing
            if seen is not None and seen.get('addr') == cfg[fam] and 0 <= now - seen['at'] < OBSERVED_FRESH:
                out['observed'][fam] = list(seen['macs'])
                out['observed_at'][fam] = seen.get('when') or ''
                # the address it looked at: the leader may hold another one by now
                out['observed_addr'][fam] = seen['addr']
        out['state'] = _worst(states)
    return out


_STATE_ORDER = ('conflict', 'in_use', 'link_down', 'error', 'no_privileges', 'no_interface', 'static', 'foreign',
                'held', 'probing', 'waiting', 'standby', 'not_in_group', 'unsupported', 'off')


def _worst(states):
    for s in _STATE_ORDER:
        if s in states:
            return s
    return 'off'


def _shaped(block):
    """Whether the fields of a member's block that the leader reads have the types
    peer_block sends: lists of text, a dict per family, interfaces with a name and lists of
    subnets. A field left out is fine, the readers take it as not said."""
    def texts(v):
        return v is None or (isinstance(v, list) and all(isinstance(x, str) for x in v))

    def table(v, ok=lambda x: True):
        return v is None or (isinstance(v, dict) and all(ok(x) for x in v.values()))
    nets = block.get('nets')
    return (all(texts(block.get(k)) for k in ('vips', 'gateways', 'cert_names'))
            and all(table(block.get(k)) for k in ('privileges', 'observed', 'observed_at', 'observed_addr'))
            and table(block.get('families'), lambda f: isinstance(f, dict) and isinstance(f.get('iface') or '', str))
            and (nets is None or (isinstance(nets, list) and all(
                isinstance(n, dict) and isinstance(n.get('iface'), str) and texts(n.get('v4')) and texts(n.get('v6'))
                for n in nets))))


def note_seen(member_id, block):
    """The vip block of a member's status answer, kept in memory (never in the state);
    the MACs of its interfaces also in the note, when they changed (_who_has)."""
    rt = runtime()
    # MK Dec 2026 - check() and the HA page read every member's block, and the holder's
    # tick reads what each one observed: one field of another type made them fail for the
    # whole group. Such a block reads as not said, as one of another version does
    if not isinstance(block, dict) or block.get('v') != V or not _shaped(block):
        rt.seen.pop(member_id, None)
        return
    rt.seen[member_id] = {'at': time.monotonic(), 'block': block, 'when': ha._now()}
    try:
        _note_member_macs(rt, member_id, _block_macs(block))
    except Exception as e:
        logging.debug(f"[HA] virtual IP note: {e}")


def note_unheard(member_id):
    runtime().seen.pop(member_id, None)


def note_refused(member_id):
    """The member refused our status call for our clock: it is there, and what it said
    stands for the HA page (who holds the address), but the leader's check of a new
    address reads it as not said. Its next answer (note_seen) counts again."""
    seen = runtime().seen.get(member_id)
    if seen is not None:
        seen['refused'] = True


# --- what the leader checks before it sets the address ----------------------------------

def _finding(code, level, text, member=None):
    return {'code': code, 'level': level, 'text': text, 'member': member}


def _readiness(block, fam, addr, wanted):
    """(ready, why, iface) of a member, as its status answer `block` reads for `addr` on
    the interface `wanted` ('' for automatic). ready is None where it cannot be told from
    the answer: several interfaces in the subnet and none named, where the member's main
    routing table chooses at runtime."""
    if not isinstance(block, dict):
        return False, 'it runs a release without a virtual IP', ''
    if not block.get('supported', True):
        return False, 'it does not run on Linux', ''
    held = (block.get('families') or {}).get(fam)
    priv = block.get('privileges') or {}
    if not (priv.get('net_admin') and priv.get('net_raw')):
        missing = [c for c, k in (('CAP_NET_ADMIN', 'net_admin'), ('CAP_NET_RAW', 'net_raw')) if not priv.get(k)]
        return False, f"it lacks {' and '.join(missing)}", ''
    vip = ipaddress.ip_address(addr)
    found = []
    for net in block.get('nets') or []:
        if not isinstance(net, dict) or not net.get('up'):
            continue
        for cidr in net.get(fam) or []:
            try:
                n = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if vip in n and not (vip.version == 4 and n.prefixlen < 31
                                 and vip in (n.network_address, n.broadcast_address)):
                found.append(net.get('iface'))
                break
    if wanted:
        return (True, '', wanted) if wanted in found else (False, f'{wanted} is not in a subnet with {addr}', '')
    if len(found) == 1:
        return True, '', found[0]
    if not found:
        return False, f'no interface is in a subnet with {addr}', ''
    # what the member said it would use, for this very address: for another one (the
    # config before) its routing table may choose another interface. A member of an older
    # release says no address and gets the warning
    if (isinstance(held, dict) and held.get('ready') and held.get('addr') == addr
            and held.get('iface') in found):
        return True, '', held['iface']
    return None, (f"several interfaces are in a subnet with {addr}: {', '.join(found)} - its routing table "
                  'chooses one at runtime, name one to be sure'), ''


def _member_reports(st):
    """{member id: block or None} for every data member; None where it answered without
    a vip block (an older release), has not answered yet, or refuses us for the clock."""
    rt = runtime()
    out = {}
    for mid in (st.get('members') or {}):
        seen = rt.seen.get(mid)
        out[mid] = seen['block'] if seen and not seen.get('refused') else None
    return out


def _resolve_host(name):
    import socket as _socket
    try:
        from gevent import Timeout
        with Timeout(2, False):
            return {i[4][0] for i in _socket.getaddrinfo(name, None)}
        return None
    except ImportError:
        try:
            return {i[4][0] for i in _socket.getaddrinfo(name, None)}
        except OSError:
            return set()
    except OSError:
        return set()


def _url_host(url):
    """The host of `url` as an address compares (2001:0db8::2 is 2001:db8::2), or the name
    in lower case and without the root's trailing dot, as clean_hostname keeps a name; None
    without one."""
    from urllib.parse import urlsplit
    try:
        host = urlsplit(url or '').hostname
    except (ValueError, TypeError):
        return None
    host = (host or '').rstrip('.')
    if not host:
        return None
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        return host.lower()


def _own_addresses(block):
    """{address: interface} of the addresses a member reports as its own (its nets)."""
    out = {}
    for n in (block or {}).get('nets') or []:
        if not isinstance(n, dict):
            continue
        for fam in FAMILIES:
            for cidr in n.get(fam) or []:
                try:
                    out.setdefault(str(ipaddress.ip_interface(cidr).ip), n.get('iface') or '')
                except (ValueError, TypeError):
                    continue
    return out


def _flux(block, iface):
    """The other interfaces of a host that answer ARP for an address on `iface` with a
    MAC of their own: up, with carrier, arp_ignore 0 (or unknown)."""
    nets = [n for n in (block or {}).get('nets') or [] if isinstance(n, dict)]
    mac = next((str(n.get('mac') or '').lower() for n in nets if n.get('iface') == iface), '')
    return sorted(str(n.get('iface')) for n in nets
                  if n.get('iface') != iface and n.get('up') and n.get('carrier') and n.get('mac')
                  and str(n['mac']).lower() != mac and n.get('arp_ignore') in (0, None))


def check(st, cfg, interfaces, live_probe=True):
    """[finding] for setting `cfg` with the per-member `interfaces` ({instance id: name or
    ''}), as this leader sees it now: block, warn (to accept), info (shown). Reads the
    members' last status answers and this host; with `live_probe`, the leader on the
    address's link asks who answers for it now."""
    out = []
    if cfg is None or not cfg['enabled']:
        return out
    me = st['instance_id']
    rt = runtime()
    now = ha.ha_clock()
    reports = _member_reports(st)
    own = peer_block()
    names = {me: 'this instance'}
    for mid, rec in (st.get('members') or {}).items():
        names[mid] = rec.get('url') or mid[:8]
    hosts = {}
    for mid, rec in list((st.get('members') or {}).items()) + [(me, {'url': st.get('own_url')})]:
        host = _url_host(rec.get('url'))
        if host:
            hosts[host] = mid
    witness = st.get('witness') if isinstance(st.get('witness'), dict) else None
    if witness and witness.get('url'):
        wh = _url_host(witness['url'])
        if wh:
            hosts[wh] = 'witness'
    # what each member says is its own: an address on one of its interfaces, a default
    # gateway it routes by, and an address that looks like a virtual IP it holds
    owned = {}
    for mid, block in sorted(reports.items()):
        for a, iface in _own_addresses(block).items():
            owned.setdefault(a, (mid, iface))
    gateways = {}
    for mid, block in sorted(reports.items()) + [(me, own)]:
        for gw in (block or {}).get('gateways') or []:
            try:
                gateways.setdefault(str(ipaddress.ip_address(gw)), mid)
            except (ValueError, TypeError):
                continue
    holds = {mid: set((block or {}).get('vips') or []) for mid, block in reports.items()}
    links, addrs = _host(rt, now, force=True)
    mine = set(own_macs(links)) | {str(n.get('mac') or '').lower() for n in own.get('nets') or []}
    member_macs = {}
    for mid, block in reports.items():
        for m in _block_macs(block):
            member_macs[m] = mid
    may_lead = {mid for mid, rec in (st.get('members') or {}).items() if rec.get('may_lead') is not False}
    # once per member, whatever the families
    for mid in sorted(reports):
        if reports[mid] is None:
            out.append(_finding('VIP_OLD_RELEASE', 'warn',
                                f'{names[mid]} has not said whether it can hold a virtual IP (an older release, '
                                'or it has not answered yet): it leads without one', mid))
    for mid, block in sorted(reports.items()) + [(me, own)]:
        if block and block.get('gateways_ok') is False:
            out.append(_finding('VIP_GATEWAYS_UNKNOWN', 'warn',
                                f'the default gateways of {names[mid]} could not be read - whether the virtual IP '
                                'is one of them is not known', mid))
    # the name, as ha.set_vip refuses it on the save (names_vip)
    if cfg['hostname'] and cfg['hostname'] in hosts:
        who = hosts[cfg['hostname']]
        out.append(_finding('VIP_IS_MEMBER', 'block',
                            f"{cfg['hostname']} is the name {'the witness' if who == 'witness' else names.get(who, who)} "
                            'is reached at - the virtual IP needs a name of its own', None if who == 'witness' else who))
    for fam in FAMILIES:
        addr = cfg[fam]
        if not addr:
            continue
        if addr in hosts:
            who = hosts[addr]
            out.append(_finding('VIP_IS_MEMBER', 'block',
                                f"{addr} is the address of {'the witness' if who == 'witness' else names.get(who, who)} - "
                                'the virtual IP needs an address of its own', None if who == 'witness' else who))
        elif addr in owned:
            who, iface = owned[addr]
            out.append(_finding('VIP_IS_MEMBER', 'block',
                                f"{addr} is an address of {names.get(who, who)}{f' on {iface}' if iface else ''} - "
                                'the virtual IP needs an address of its own', who))
        if addr in gateways:
            who = gateways[addr]
            out.append(_finding('VIP_IN_USE', 'block',
                                f'{addr} is the default gateway of {names.get(who, who)} - pick a free address', who))
        here = [rec for rec in addrs if rec['addr'] == addr]
        held_here = rt.cores[fam].held is not None and rt.cores[fam].held['addr'] == addr
        if here and not held_here:
            static = any(rec['valid'] == ha_vip_net.INFINITY_LIFE_TIME for rec in here)
            out.append(_finding('VIP_IS_MEMBER', 'block',
                                f"{addr} is configured on this host already ({'by its network configuration' if static else 'by something else'})"
                                ' - remove it there first', me))
        ready_any = False
        # this instance as its runtime would go about it: with the main routing table to
        # choose between interfaces in the subnet, and what is on the host already
        if _linux():
            fact = facts_for(rt, fam, addr, clean_iface(interfaces.get(me, '')) or '', now)
            own_ready, own_why = fact['ready'], fact['why']
        else:
            fact, own_ready, own_why = None, False, 'it does not run on Linux'
        if own_ready:
            ready_any = True
        else:
            out.append(_finding('VIP_NOT_HERE', 'warn',
                                f'this instance cannot hold {addr} now: {own_why}', me))
        for mid in sorted(reports):
            block = reports[mid]
            if block is None:
                continue
            ok, why, _iface = _readiness(block, fam, addr, clean_iface(interfaces.get(mid, '')) or '')
            if ok is None and mid in may_lead:
                # its routing table picks one at runtime: no reason to refuse, a reason to name it
                ready_any = True
                out.append(_finding('VIP_NOT_EVERYWHERE', 'warn',
                                    f'{names[mid]} may lead, and which interface it would put {addr} on is not '
                                    f'known: {why}', mid))
            elif ok and mid in may_lead:
                ready_any = True
            elif mid in may_lead:
                out.append(_finding('VIP_NOT_EVERYWHERE', 'warn',
                                    f'{names[mid]} may lead but cannot hold {addr}: {why}', mid))
        if not ready_any:
            out.append(_finding('VIP_NOWHERE', 'block',
                                f'no instance that may lead can hold {addr}', None))
        if live_probe and own_ready and not held_here:
            macs = []
            try:
                macs = [m.lower() for m in rt.net.probe(fact['ifname'], fact['mac'], addr, ignore=sorted(mine))]
            except Exception as e:
                logging.warning(f"[HA] the probe of {addr} failed: {e}")
                # never a clean result: whether another host answers is not known
                out.append(_finding('VIP_NOT_PROBED', 'warn',
                                    f"the probe of {addr} on {fact['ifname']} failed ({e}) - whether another "
                                    'host answers for it is not known', me))
            macs = [m for m in macs if m not in mine]
            other = [m for m in macs if m not in member_macs]
            if other:
                out.append(_finding('VIP_IN_USE', 'block',
                                    f"another host ({', '.join(other)}) answers for {addr} - pick a free address", None))
            for m in macs:
                mid = member_macs.get(m)
                if mid is None:
                    continue
                if addr in holds.get(mid, ()):
                    # it holds it as a virtual IP (an old active in manual mode, say): it
                    # gives it up once it hears it is no longer the active
                    out.append(_finding('VIP_STALE_HOLDER', 'warn',
                                        f'{names[mid]} still answers for {addr} ({m})', mid))
                elif addr not in owned:
                    # an address of its host it does not report among its interfaces (on
                    # a dummy or lo): its kernel answers for it with this MAC all the same
                    out.append(_finding('VIP_IS_MEMBER', 'block',
                                        f'{names[mid]} answers for {addr} ({m}) as an address of its own host - the '
                                        'virtual IP needs an address of its own', mid))
        if fam == 'v4':
            for mid, block in sorted(reports.items()) + [(me, own)]:
                if not block:
                    continue
                ok, _why, iface = _readiness(block, fam, addr, clean_iface(interfaces.get(mid, '')) or '')
                others = _flux(block, iface) if ok else []
                if others:
                    out.append(_finding('VIP_ARP_FLUX', 'warn',
                                        f"{names[mid]} has other interfaces ({', '.join(others)}) that answer ARP for "
                                        f'{addr} with a MAC of their own: a client on their network may send the '
                                        "virtual IP's traffic there, and the members that look at the address hear "
                                        'them as well - set net.ipv4.conf.all.arp_ignore=1 and '
                                        'net.ipv4.conf.all.arp_announce=2 there', mid))
    ports = {mid: (block or {}).get('port') for mid, block in list(reports.items()) + [(me, own)]}
    known = {p for p in ports.values() if isinstance(p, int)}
    if len(known) > 1:
        out.append(_finding('VIP_PORTS_DIFFER', 'info',
                            'the members listen on different ports (' + ', '.join(
                                f'{names[m]}: {p}' for m, p in sorted(ports.items()) if isinstance(p, int))
                            + f') - the virtual IP answers on the port of whichever instance leads', None))
    for mid, block in list(reports.items()) + [(me, own)]:
        if not block:
            continue
        listens = block.get('listens')
        if listens == 'specific' or (listens == 'v4' and cfg['v6']):
            out.append(_finding('VIP_NOT_LISTENING', 'info',
                                f'{names[mid]} listens on a specific address and does not answer on the virtual IP '
                                'once it holds it - let it listen on all addresses', mid))
        elif listens == 'proxy':
            out.append(_finding('VIP_NOT_LISTENING', 'info',
                                f'{names[mid]} runs behind a reverse proxy: that proxy has to listen on all '
                                'addresses of the host for the virtual IP', mid))
        wanted = cfg['hostname'] or cfg['v4'] or cfg['v6']
        covered = name_covered(block.get('cert_names') if isinstance(block.get('cert_names'), list) else None, wanted)
        if covered is False:
            out.append(_finding('VIP_CERT', 'info',
                                f'the certificate of {names[mid]} does not name {wanted}: browsers warn on the '
                                'virtual IP while it leads', mid))
    if cfg['hostname']:
        got = _resolve_host(cfg['hostname'])
        if got is not None and not ({cfg['v4'], cfg['v6']} - {''}) & got:
            out.append(_finding('VIP_DNS', 'info',
                                f"{cfg['hostname']} does not resolve to the virtual IP here", None))
    return out


def group_findings(st):
    """What the checklist of automatic failover adds while the virtual IP is on: members
    that may lead and cannot hold it, members on a release without it, ports that
    differ. Never blocks the switch."""
    cfg = clean_config(st.get('vip'))
    if cfg is None or not cfg['enabled']:
        return []
    keep = ('VIP_NOT_EVERYWHERE', 'VIP_OLD_RELEASE', 'VIP_PORTS_DIFFER')
    ifaces = {mid: rec.get('vip_iface') or '' for mid, rec in (st.get('members') or {}).items()}
    ifaces[st['instance_id']] = st.get('vip_iface') or ''
    return [f for f in check(st, cfg, ifaces, live_probe=False) if f['code'] in keep]


# --- the status the HA page shows ------------------------------------------------------

def _since(core):
    h = core.held
    if h is None:
        return None
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(h['since_wall']))


def status_block(st=None):
    """GET /api/ha/status -> vip: the config, the guarantee of the mode, this instance's
    state per family and what each member reported, the fix of each install path."""
    st = st if st is not None else ha._load()
    rt = runtime()
    now = ha.ha_clock()
    cfg = clean_config(st.get('vip'))
    v = lease_view(st)
    install, lxc = _install_kind()
    priv = _privileges(rt, now)
    out = {'supported': _linux(), 'config': cfg, 'guarantee': None, 'state': 'off', 'text': '',
           'families': {}, 'holder': None, 'members': [], 'findings': [], 'manual_note': None,
           'interfaces': {}, 'alerts': list(rt.sent[-5:]),
           'privileges': {'net_admin': bool(priv.get('net_admin')), 'net_raw': bool(priv.get('net_raw')),
                          'install': install, 'lxc': lxc, 'drop_in_present': os.path.exists(DROP_IN),
                          'fix': privilege_fix(install)}}
    out['interfaces'][st['instance_id']] = clean_iface(st.get('vip_iface')) or ''
    for mid, rec in (st.get('members') or {}).items():
        out['interfaces'][mid] = clean_iface(rec.get('vip_iface')) or ''
    if v['mode'] == 'auto':
        out['guarantee'] = 'lease'
    elif v['mode'] == 'manual':
        out['guarantee'] = 'probe'
        out['manual_note'] = MANUAL_NOTE
    states = []
    if cfg is not None:
        for fam in FAMILIES:
            if not cfg[fam]:
                continue
            core = rt.cores[fam]
            h = core.held
            fam_out = {'addr': cfg[fam], 'state': core.state if cfg['enabled'] else 'off', 'why': core.why,
                       'iface': h['ifname'] if h else '', 'mac': h['mac'] if h else '', 'since': _since(core),
                       'lifetime_s': max(0, int(h['expires'] - now)) if h else None,
                       'last_announce_ago': (max(0, round(now - core.last_announce))
                                             if h and core.last_announce is not None else None),
                       'conflict': (core.conflict or {}).get('macs'),
                       'in_use': (core.in_use or {}).get('macs'), 'error': core.error,
                       'observed': core.observed['macs'] if core.observed else None}
            out['families'][fam] = fam_out
            states.append(fam_out['state'])
            if h:
                out['holder'] = {'instance_id': st['instance_id'], 'url': st.get('own_url') or '', 'self': True}
        out['state'] = _worst(states) if cfg['enabled'] else 'off'
        out['text'] = _text(out, v, cfg, rt)
    if not _linux():
        out['state'] = 'unsupported'
    for mid, rec in sorted((st.get('members') or {}).items()):
        seen = rt.seen.get(mid)
        block = seen['block'] if seen else None
        row = {'instance_id': mid, 'url': rec.get('url') or '', 'iface': out['interfaces'].get(mid, ''),
               'reported': block is not None, 'seen_at': seen['when'] if seen else None,
               'may_lead': rec.get('may_lead') is not False}
        if block is not None:
            row.update(state=block.get('state'), install=block.get('install'), lxc=block.get('lxc'),
                       privileges=block.get('privileges'), port=block.get('port'), listens=block.get('listens'),
                       observed=block.get('observed') or {}, fix=privilege_fix(block.get('install')),
                       drop_in=block.get('drop_in') is True)
            fams = {}
            for fam in FAMILIES:
                if cfg is None or not cfg[fam]:
                    continue
                ok, why, iface = _readiness(block, fam, cfg[fam], out['interfaces'].get(mid, ''))
                said = (block.get('families') or {}).get(fam) or {}
                fams[fam] = {'ready': ok, 'why': why, 'iface': iface or said.get('iface') or '',
                             'mac': said.get('mac') or '', 'held': said.get('held') is True,
                             'candidates': said.get('candidates') or []}
                if said.get('held') is True and out['holder'] is None:
                    out['holder'] = {'instance_id': mid, 'url': rec.get('url') or '', 'self': False}
            row['families'] = fams
            row['cert_covers'] = name_covered(block.get('cert_names') if isinstance(block.get('cert_names'), list)
                                              else None, (cfg or {}).get('hostname') or (cfg or {}).get('v4')
                                              or (cfg or {}).get('v6'))
        out['members'].append(row)
    own = peer_block()
    out['candidates'] = {fam: own['families'].get(fam, {}).get('candidates', []) for fam in FAMILIES}
    out['nets'] = own['nets']
    if cfg is not None and cfg['enabled'] and st['role'] == ha.ROLE_ACTIVE:
        out['findings'] = [f for f in check(st, cfg, out['interfaces'], live_probe=False)
                           if f['level'] in ('warn', 'info')]
    return out


def _text(out, v, cfg, rt):
    if not cfg['enabled']:
        return 'Set, switched off'
    for fam in FAMILIES:
        f = out['families'].get(fam)
        if not f:
            continue
        if f['state'] == 'held':
            how = 'renewed with the lease' if v['mode'] == 'auto' else 'renewed every 5 s'
            return f"Held on {f['iface']} since {f['since']}; kernel lifetime {f['lifetime_s']} s, {how}"
        if f['state'] == 'waiting' and v['mode'] == 'auto' and v['acting_from'] != float('inf'):
            return f"Taken once this instance acts, in {max(0, int(v['acting_from'] - ha.ha_clock()))} s"
        if f['state'] in ('in_use', 'conflict'):
            return f"{f['addr']} is answered by {_who_has(rt, f.get('in_use') or f.get('conflict') or [])}"
        if f['why']:
            return f['why']
    return ''


def metrics():
    """{family: (held 0/1, conflict 0/1)} of this instance, for /api/metrics."""
    rt = _runtimes.get(ha.instance_id())
    out = {}
    cfg = config()
    for fam in FAMILIES:
        if cfg is None or not cfg[fam]:
            continue
        core = rt.cores[fam] if rt is not None else None
        # held is the address set now: right after a change the runtime may still hold the
        # one before, until its next tick gives that up
        out[fam] = (1 if core is not None and core.held and core.held.get('addr') == cfg[fam] else 0,
                    1 if cfg['enabled'] and core is not None and (core.conflict or core.in_use) else 0)
    return out


# --- setting it, on the leader ------------------------------------------------------------

class Refused(ha.HaError):
    def __init__(self, message, findings, confirm=False):
        super().__init__(message)
        self.findings, self.confirm = findings, confirm


def proposed(body, st):
    """(config or None, interfaces, error code, error text) from a PUT body on top of what
    the group holds now. Every key is optional; v4/v6 '' clears that family."""
    now_cfg = clean_config(st.get('vip')) or {'enabled': False, 'v4': '', 'v6': '', 'hostname': '',
                                              'announce_s': ANNOUNCE_DEFAULT, 'changed_at': ''}
    cfg = dict(now_cfg)
    if 'enabled' in body:
        if not isinstance(body['enabled'], bool):
            return None, {}, 'VIP_BAD_REQUEST', 'enabled is true or false'
        cfg['enabled'] = body['enabled']
    for fam in FAMILIES:
        if fam in body:
            value = body[fam]
            if value is None:
                value = ''
            if not isinstance(value, str):
                return None, {}, 'VIP_BAD_ADDRESS', f'{fam} is an address or empty'
            value = value.strip()
            if value:
                why = address_problem(value, fam)
                if why:
                    return None, {}, 'VIP_BAD_ADDRESS', why
                value = str(ipaddress.ip_address(value))
            cfg[fam] = value
    if 'hostname' in body:
        host = clean_hostname(body['hostname'] if body['hostname'] is not None else '')
        if host is None:
            return None, {}, 'VIP_BAD_HOSTNAME', 'hostname is a DNS name like pegaprox.example.com, or empty'
        cfg['hostname'] = host
    if 'announce_s' in body:
        every = body['announce_s']
        if isinstance(every, bool) or not isinstance(every, int) or not ANNOUNCE_MIN <= every <= ANNOUNCE_MAX:
            return None, {}, 'VIP_BAD_INTERVAL', (f'announce_s is a whole number of seconds, {ANNOUNCE_MIN} to '
                                                  f'{ANNOUNCE_MAX}')
        cfg['announce_s'] = every
    ifaces = {mid: clean_iface(rec.get('vip_iface')) or '' for mid, rec in (st.get('members') or {}).items()}
    ifaces[st['instance_id']] = clean_iface(st.get('vip_iface')) or ''
    asked = body.get('interfaces')
    if asked is not None:
        if not isinstance(asked, dict) or len(asked) > ha.MAX_MEMBERS:
            return None, {}, 'VIP_BAD_IFACE', 'interfaces maps instance ids to interface names'
        for mid, name in asked.items():
            if mid not in ifaces:
                return None, {}, 'VIP_UNKNOWN_MEMBER', f'{str(mid)[:40]} is not a member of this group'
            clean = clean_iface(name if name is not None else '')
            if clean is None:
                return None, {}, 'VIP_BAD_IFACE', f'{str(name)[:40]!r} is not an interface name'
            ifaces[mid] = clean
    if not cfg['v4'] and not cfg['v6']:
        return {}, ifaces, '', ''
    return clean_config(cfg), ifaces, '', ''


def names_vip(url, st=None):
    """Whether the host of `url` is the group's virtual IP or its name: an instance that
    pairs is reached at its own address, never at the one that moves with the lead."""
    cfg = config(st)
    if cfg is None or not isinstance(url, str):
        return False
    host = _url_host(url)
    return bool(host) and host in {cfg['v4'], cfg['v6'], cfg['hostname']} - {''}


def seen_is_current(seen, st):
    """Whether `seen` ({config, interfaces} as the status block showed them when a form was
    opened) is still what the group holds: the same config, its time stamp aside (it has
    whole seconds), and the same interface for every member. A member paired since has its
    automatic ''."""
    def bare(cfg):
        return {k: v for k, v in cfg.items() if k != 'changed_at'} if isinstance(cfg, dict) else None
    if bare(seen.get('config')) != bare(config(st)):
        return False
    shown = seen.get('interfaces') if isinstance(seen.get('interfaces'), dict) else {}
    now = {st['instance_id']: clean_iface(st.get('vip_iface')) or ''}
    for mid, rec in (st.get('members') or {}).items():
        now[mid] = clean_iface(rec.get('vip_iface')) or ''
    return all((shown.get(mid) or '') == iface for mid, iface in now.items())


def drop_unwanted():
    """Right after the leader saved a new config: what this instance holds and no longer
    should (switched off, removed, another address) goes now; a new address comes through
    the claim path at the next tick. Returns the families released."""
    rt = _runtimes.get(ha.instance_id())
    if rt is None:
        return []
    # a claim waiting for its confirm right now is of the old config: it sees the
    # generation moved and adds nothing (the renewals in force never yield, a bump
    # cannot land in the middle of one)
    with _locked(rt):
        rt.gen += 1
    cfg = config()
    out = []
    for fam, core in rt.cores.items():
        h = core.held
        if h is None:
            continue
        if cfg is None:
            why = 'the virtual IP was removed'
        elif not cfg['enabled']:
            why = 'the virtual IP was switched off'
        elif cfg[fam] != h['addr']:
            why = 'the address changed'
        else:
            continue
        _release_family(rt, fam, why)
        out.append(fam)
    poke()
    return out
