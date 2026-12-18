# -*- coding: utf-8 -*-
"""Discover a cross-cluster EVPN fabric and adopt it, stage 1 of #1194: the half without a pixel.

MK Dec 2026 (#1194) - a fabric built in the interface of Proxmox VE, in PDM or by hand
is known to none of the records of this module's neighbour (api/multi_sdn.py): it can be
neither watched for drift nor shown beside the spans that were built through PegaProx.
GET /api/multi-sdn/discover reads the EVPN controllers, zones, vnets and subnets of every
Proxmox VE cluster the caller may read whole and groups what is on two clusters or more,
side by side, with what differs between them. POST /api/multi-sdn/adopt writes the record
of such a span and nothing on a cluster: the fabric stays as it is.

What is the same on every member is the span (zone, tag, controller, ASN, VRF-VXLAN, the
gateway MAC and the MTU of the zone, alias, subnets); what is each member's own (its exit
nodes, its peers) is kept as a snapshot with the record. The apply of the neighbour builds
a missing controller or zone from that snapshot, so a reconcile puts back what was there
and strips nothing. A vnet, a zone or a controller with options the snapshot does not keep
is not adopted: built again from the snapshot, they would be another one.
"""
import ipaddress
import json
import logging
import re
import time
import uuid
from datetime import datetime

from flask import Blueprint, jsonify, request

from pegaprox.globals import cluster_managers
from pegaprox.core.db import get_db
from pegaprox.utils.auth import require_auth, build_authz_user
from pegaprox.utils.audit import log_audit, get_client_ip
from pegaprox.utils.concurrent import HubTurns, run_per_node
from pegaprox.api.helpers import check_cluster_access, caller_is_scoped
from pegaprox.utils.sanitization import validate_sdn_id

bp = Blueprint('multi_sdn_adopt', __name__)

MAX_CLUSTERS = 50          # clusters one discovery reads; the rest are said, not read
READ_DEADLINE = 60         # seconds one cluster may take to be read
SURVEY_DEADLINE = 90       # seconds the whole read may take
MAX_OBJECTS = 1000         # controllers, zones or vnets of one cluster that are looked at
MAX_SUBNETS = 200          # subnets of one vnet that are looked at
MAX_SUBNET_READS = 200     # vnets of a cluster whose subnets a discovery reads; the rest are said
MAX_CLUSTER_SUBNETS = 4000 # subnets of a cluster a discovery parses, all the vnets it reads together
MAX_WORDS = 64             # words of a peers option and node names of an exit nodes option
MAX_RAW = 65536            # items of a list, or signs of a text, that are looked at whole: more is junk
SHOWN_TEXT = 512           # signs of a text of a cluster that go into an answer
VNI_MAX = 16777215         # 24-bit VXLAN VNI
ASN_MAX = 4294967295       # 32-bit BGP ASN
MTU_MAX = 65516            # the largest MTU an interface takes

ID8_RE = re.compile(r'^[A-Za-z][A-Za-z0-9]{0,7}$')          # vnet
NODE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,62}$')    # a node of Proxmox VE
MAC_RE = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
ZONE_FIELDS = ('mac', 'mtu')       # the options of a zone that must be the same everywhere
# the options of a vnet, of an EVPN zone, of an EVPN controller and of a subnet, as
# pve-network names them, that no record keeps. A vnet, a zone, a controller or a subnet
# with one of them set is not adopted
ZONE_UNKEPT = ('advertise-subnets', 'bridge-disable-mac-learning', 'disable-arp-nd-suppression', 'dns',
               'dnszone', 'exitnodes-local-routing', 'exitnodes-primary', 'ipam', 'nodes', 'reversedns',
               'rt-import', 'secondary-controllers', 'vxlan-port')
CONTROLLER_UNKEPT = ('bgp-mode', 'ebgp-multihop', 'fabric', 'nodes', 'peer-group-name', 'route-map-in',
                     'route-map-out')
SUBNET_UNKEPT = ('dhcp-dns-server', 'dhcp-range', 'dnszoneprefix')
VNET_UNKEPT = ('isolate-ports', 'vlanaware')   # of a vnet the record keeps its tag and its alias

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# what one cluster says, read and put in order
# ---------------------------------------------------------------------------
def _text(value):
    """A value of the API of a cluster as text without spaces round it; junk is ''."""
    if value is None:
        return ''
    return value.strip() if isinstance(value, str) else str(value)


def _shown(value):
    """A text of a cluster as an answer shows it, cut after SHOWN_TEXT signs. What a record can
    keep is shorter than that, so nothing that could be adopted is cut."""
    return _text(value)[:SHOWN_TEXT]


def _words(value):
    """The words of an option that is a list (exit nodes, peers), junk left out; None where
    there are more than MAX_WORDS, for no record keeps such a list, and where there is more
    to look at than MAX_RAW items or signs. Looked at whole: a list cut before its blanks
    were left out kept 64 words of 65, and a text cut at a fixed sign cut a word in two."""
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_RAW:
            return None
        items = value
    else:
        # MK Dec 2026 (#1194) - the signs are counted before the blanks round the text go:
        # more to look at than MAX_RAW signs is junk, blanks or not
        text = value if isinstance(value, str) else _text(value)
        if len(text) > MAX_RAW:
            return None
        items = re.split(r'[\s,]+', text.strip())
    words = [word for word in (_text(item) for item in items) if word]
    return None if len(words) > MAX_WORDS else words


def _unkept(entry, names):
    """The options of a zone, of a controller or of a subnet, among `names`, that are set to
    something: not there, empty, 0 or false is not set."""
    return sorted(name for name in names if entry.get(name) not in (None, '', 0, False, [], {}))


def _number(value, low, high):
    """value as a whole number from low to high, else None."""
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if low <= number <= high else None


def _nodes(value):
    """The node names of an exit nodes option, sorted; a word that is no node name, or a list
    too long for a record, makes the whole None."""
    words = _words(value)
    if words is None:
        return None
    return sorted(words) if all(NODE_RE.match(word) for word in words) else None


def _ips(value):
    """The addresses of a peers option, sorted; a word that is no address, or a list too long
    for a record, makes the whole None."""
    words = _words(value)
    if words is None:
        return None
    try:
        return sorted(str(ipaddress.ip_address(word)) for word in words)
    except ValueError:
        return None


def _flag(value):
    """A boolean option of a cluster, the source NAT of a subnet: on for 1 and true, as a text
    or not; off for everything else. What Proxmox VE answers for off is not there or is 0,
    and "0" as a text is off too."""
    return _text(value).lower() in ('1', 'true')


def _subnets(entries):
    """The subnets of a vnet as (cidr, gateway, snat), sorted; None where the list is no list."""
    out = set()
    for entry in entries or []:
        if not isinstance(entry, dict):
            return None
        try:
            cidr = str(ipaddress.ip_network(_text(entry.get('cidr') or entry.get('subnet')), strict=False))
        except ValueError:
            return None
        gateway = _text(entry.get('gateway'))
        if gateway:
            try:
                gateway = str(ipaddress.ip_address(gateway))
            except ValueError:
                return None
        out.add((cidr, gateway, _flag(entry.get('snat'))))
    return sorted(out)


def _unkept_subnets(entries):
    """[{cidr, options}] of the subnets among `entries` that have an option no record keeps."""
    out = []
    for entry in entries or []:
        if isinstance(entry, dict):
            options = _unkept(entry, SUBNET_UNKEPT)
            if options:
                out.append({'cidr': _shown(entry.get('cidr') or entry.get('subnet')), 'options': options})
    return out


def _subnet_line(subnet):
    """A subnet as a line of drift names it: its network, its gateway, and whether it does
    source NAT."""
    cidr, gateway, snat = subnet
    return cidr + (f" gw {gateway}" if gateway else '') + (' snat' if snat else '')


def _view(lists):
    """What one cluster has of a fabric, by id: its controllers, its EVPN zones and its
    vnets, each with its subnets as (cidr, gateway, snat). An entry without a usable id is
    left out, and so is everything past MAX_OBJECTS."""
    def by_id(name, key):
        # MK Dec 2026 (#1194) - keyed by the id as text: a cluster may answer a number or a
        # boolean for an id, and the sorts and the look-ups of the grouping want one type
        return {_shown(entry.get(key)): entry for entry in (lists.get(name) or [])[:MAX_OBJECTS]
                if isinstance(entry, dict) and validate_sdn_id(_shown(entry.get(key)))}
    controllers = by_id('controllers', 'controller')
    zones = {zid: zone for zid, zone in by_id('zones', 'zone').items()
             if _text(zone.get('type')) == 'evpn'}
    unkept = {vnet_id: _unkept_subnets(entries) for vnet_id, entries in (lists.get('subnets') or {}).items()}
    return {'controllers': controllers, 'zones': zones, 'vnets': by_id('vnets', 'vnet'),
            'subnets': {vnet_id: (None if entries is None else _subnets(entries))
                        for vnet_id, entries in (lists.get('subnets') or {}).items()},
            'subnets_unkept': {vnet_id: kept for vnet_id, kept in unkept.items() if kept}}


def _fabric_key(view, zone):
    """What a zone and its controller say about the fabric they belong to: the id of the
    controller, its ASN and that it is an EVPN controller, and the VRF-VXLAN of the zone."""
    controller = view['controllers'].get(_text(zone.get('controller')))
    return (_text(zone.get('controller')),
            _text(controller.get('asn')) if controller else '',
            _text(controller.get('type')) if controller else '',
            _text(zone.get('vrf-vxlan') or zone.get('vrfvxlan')))


def _member(view, zone_id, vnet):
    """What one cluster holds of one span, as the preview shows it and the snapshot keeps it.
    A text is cut where it is longer than anything a record can keep: it is said as what
    cannot be adopted, and it does not make the answer big."""
    zone = view['zones'][zone_id]
    controller = view['controllers'].get(_text(zone.get('controller'))) or {}
    subnets = view['subnets'].get(_shown(vnet.get('vnet')))
    return {
        'zone': zone_id, 'controller': _shown(zone.get('controller')), 'vnet': _shown(vnet.get('vnet')),
        'asn': _shown(controller.get('asn')), 'vrf_vxlan': _shown(zone.get('vrf-vxlan') or zone.get('vrfvxlan')),
        'tag': _shown(vnet.get('tag')), 'alias': _shown(vnet.get('alias')),
        'mac': _shown(zone.get('mac')), 'mtu': _shown(zone.get('mtu')),
        'exitnodes': _nodes(zone.get('exitnodes')),
        # MK Dec 2026 (#1194) - a controller without peers is built again with the peers of
        # the other members, for the record keeps their union: that is not what the member held
        'peers': _ips(controller.get('peers')) or None,
        'controller_type': _shown(controller.get('type')),
        'vnet_unkept': _unkept(vnet, VNET_UNKEPT),
        'zone_unkept': _unkept(zone, ZONE_UNKEPT), 'controller_unkept': _unkept(controller, CONTROLLER_UNKEPT),
        'subnets': None if subnets is None else [{'cidr': cidr, 'gateway': gateway, 'snat': snat}
                                                 for cidr, gateway, snat in subnets],
        'subnets_unkept': view['subnets_unkept'].get(_shown(vnet.get('vnet'))) or [],
    }


# ---------------------------------------------------------------------------
# the spans of the fabrics, side by side
# ---------------------------------------------------------------------------
def _valid(field, value):
    """Whether a value of a span can go into a record: the ids as the create route of the
    neighbour takes them, the numbers in their range, the MAC as a MAC. An empty gateway MAC
    or MTU is what Proxmox VE is asked to choose."""
    if field in ('vnet', 'zone'):
        return bool(ID8_RE.match(value))
    if field == 'controller':
        return 1 <= len(value) <= 63 and bool(re.match(r'^[A-Za-z][A-Za-z0-9_-]*$', value))
    if field in ('tag', 'vrf_vxlan'):
        return _number(value, 1, VNI_MAX) is not None
    if field == 'asn':
        return _number(value, 1, ASN_MAX) is not None
    if field == 'mac':
        return value == '' or bool(MAC_RE.match(value))
    if field == 'mtu':
        return value == '' or _number(value, 1280, MTU_MAX) is not None
    if field == 'alias':
        return len(value) <= 256 and all(ch.isprintable() for ch in value)
    return True


def _span(vnet_id, on, zone_id, managed_names):
    """One vnet of one fabric as the preview shows it: what every member holds, side by side.
    `on` is [(cluster id, view, vnet)]. What must be the same everywhere and is not, is a
    mismatch, the gateway MAC and the MTU of the zone included: they warn and refuse alike.
    The exit nodes and the peers are each member's own and are kept as they are. What could
    not be read on a member is a mismatch too, the exit nodes included, for the record would
    keep a guess: a zone rebuilt without its exit nodes is not the zone that was adopted. So
    is an option of the vnet, of the zone or of the controller that no record keeps."""
    members = {cid: _member(view, zone_id, vnet) for cid, view, vnet in on}
    clusters = sorted(members, key=str)
    one = members[clusters[0]]
    values = {field: {cid: members[cid][field] for cid in clusters}
              for field in ('tag', 'alias') + ZONE_FIELDS + ('peers', 'exitnodes', 'subnets')}
    mismatches = []
    for field, by_cluster in values.items():
        if any(by_cluster[cid] is None for cid in clusters):
            mismatches.append({'field': field, 'values': by_cluster,
                               'unreadable': sorted((cid for cid in clusters if by_cluster[cid] is None), key=str)})
        elif field not in ('peers', 'exitnodes') and any(by_cluster[cid] != by_cluster[clusters[0]]
                                                       for cid in clusters):
            mismatches.append({'field': field, 'values': by_cluster})
    for field in ('vnet', 'zone', 'controller', 'tag', 'asn', 'vrf_vxlan', 'mac', 'mtu', 'alias'):
        if not _valid(field, one[field]):
            mismatches.append({'field': field, 'values': {clusters[0]: one[field]},
                               'invalid': f"not a {field} a record can keep"})
    if not all(members[cid]['controller_type'] == 'evpn' for cid in clusters):
        # MK Dec 2026 (#1194) - built again, the controller of a record is an EVPN controller:
        # one of another type is not what a record keeps
        mismatches.append({'field': 'controller', 'values': {cid: members[cid]['controller_type'] for cid in clusters},
                           'invalid': 'the controller of the zone is no EVPN controller'})
    for cid in clusters:
        # MK Dec 2026 (#1194) - options no record keeps: a vnet, a zone, a controller or a
        # subnet built again from the snapshot would not have them, and so would be another one
        not_kept = {what: members[cid][f'{what}_unkept'] for what in ('vnet', 'zone', 'controller', 'subnets')
                    if members[cid][f'{what}_unkept']}
        if not_kept:
            mismatches.append({'field': 'unkept_options', 'values': {cid: not_kept},
                               'unkept': 'options of the vnet, of the zone, of the controller or of a subnet '
                                         'that no record keeps: built again from the snapshot they would be '
                                         'left out'})
    return {
        'vnet': vnet_id, 'zone': zone_id, 'controller': one['controller'],
        'asn': _number(one['asn'], 1, ASN_MAX), 'vrf_vxlan': _number(one['vrf_vxlan'], 1, VNI_MAX),
        'tag': _number(one['tag'], 1, VNI_MAX), 'alias': one['alias'],
        'clusters': clusters, 'subnets': one['subnets'] or [], 'per_cluster': members,
        'mismatches': mismatches, 'adoptable': not mismatches, 'elsewhere': {},
        'managed': vnet_id in managed_names, 'managed_id': managed_names.get(vnet_id),
    }


def _group(live, managed_names):
    """The spans of the fabrics the clusters hold, from what they said and nothing else:
    {spans, conflicts, local_only, zones_without_vnet}. A fabric is a zone id on two clusters
    or more whose controller, ASN, controller type and VRF-VXLAN agree; a span is a vnet id
    in it on two of them or more. A vnet on one cluster alone is local. A conflict is a
    vnet id under two tags in one fabric or in two fabrics, or a zone id in two fabrics:
    not one span, however it looks."""
    # MK Dec 2026 (#1194) - the grouping is plain Python on the hub, and fifty clusters with a
    # thousand zones and vnets each take a while: it lets the hub in between its steps, or
    # every other request of the process waits for it
    turns = HubTurns()
    fabrics, by_zone, in_evpn, vnets_of_zone = {}, {}, {}, {}
    for cid, view in live.items():
        turns.take()
        for zone_id, zone in view['zones'].items():
            key = (zone_id, _fabric_key(view, zone))
            fabrics.setdefault(key, []).append(cid)
            by_zone.setdefault(zone_id, {}).setdefault(key[1], []).append(cid)
        for vnet_id, vnet in view['vnets'].items():
            where = _text(vnet.get('zone'))
            # MK Dec 2026 (#1194) - put in order by its zone once: a fabric then looks at its own
            # vnets alone, and not at all the vnets of each of its clusters again. Fifty clusters
            # with a thousand zones and a thousand vnets took three seconds on the hub that way
            vnets_of_zone.setdefault((cid, where), []).append((vnet_id, vnet))
            if where in view['zones']:
                in_evpn.setdefault((where, vnet_id), []).append(cid)
    out = {'spans': [], 'conflicts': [], 'local_only': [], 'zones_without_vnet': []}
    for zone_id, keys in sorted(by_zone.items()):
        if len(keys) > 1:
            # one zone id in two fabrics: the same name for what is not one
            out['conflicts'].append({
                'zone': zone_id,
                'fabrics': [{'controller': _shown(key[0]), 'asn': _shown(key[1]), 'vrf_vxlan': _shown(key[3]),
                             'clusters': sorted(c, key=str)}
                            for key, c in sorted(keys.items(), key=lambda item: str(item[0]))]})
    for (zone_id, key), clusters in sorted(fabrics.items(), key=lambda item: str(item[0])):
        turns.take()
        if len(clusters) < 2:
            continue                 # a zone of one cluster is no fabric
        # the vnets of this fabric alone: those of its zone on the clusters that share it as it is
        in_zone = {}
        for cid in clusters:
            for vnet_id, vnet in vnets_of_zone.get((cid, zone_id), ()):
                in_zone.setdefault(vnet_id, []).append(cid)
        for vnet_id, on in sorted(in_zone.items()):
            turns.take()
            if len(on) < 2:
                continue             # said with the local ones below
            span = _span(vnet_id, [(cid, live[cid], live[cid]['vnets'][vnet_id]) for cid in on],
                         zone_id, managed_names)
            tags = [m for m in span['mismatches'] if m['field'] == 'tag']
            if tags:
                # the same id under two tags: not one span
                span['adoptable'] = False
                out['conflicts'].append({'vnet': vnet_id, 'zone': zone_id, 'clusters': span['clusters'],
                                         'tags': tags[0]['values']})
            out['spans'].append(span)
        if not any(len(on) >= 2 for on in in_zone.values()):
            out['zones_without_vnet'].append({'zone': zone_id, 'controller': _shown(key[0]), 'asn': _shown(key[1]),
                                              'vrf_vxlan': _shown(key[3]),
                                              'clusters': sorted(clusters, key=str)})
    spanning = {(cid, span['vnet']) for span in out['spans'] for cid in span['clusters']}
    for (zone_id, vnet_id), on in sorted(in_evpn.items(), key=lambda item: str(item[0])):
        for cid in on:
            if (cid, vnet_id) not in spanning:
                vnet = live[cid]['vnets'][vnet_id]
                out['local_only'].append({'vnet': vnet_id, 'zone': zone_id, 'cluster': cid,
                                          'tag': _shown(vnet.get('tag')), 'alias': _shown(vnet.get('alias'))})
    by_vnet = {}
    for span in out['spans']:
        by_vnet.setdefault(span['vnet'], []).append(span)
    for vnet_id, spans in sorted(by_vnet.items()):
        if len(spans) < 2:
            continue
        # one vnet id in two fabrics: where each span is, the other is not
        for span in spans:
            span['adoptable'] = False
            for other in spans:
                if other is not span:
                    span['elsewhere'].update({cid: other['zone'] for cid in other['clusters']})
        out['conflicts'].append({'vnet': vnet_id, 'zones': [s['zone'] for s in spans],
                                 'clusters': sorted((c for s in spans for c in s['clusters']), key=str),
                                 'elsewhere': {s['zone']: s['clusters'] for s in spans}})
    return out


# ---------------------------------------------------------------------------
# the clusters, read
# ---------------------------------------------------------------------------
def _readable(first=()):
    """([cluster ids], [cluster ids left out]): the Proxmox VE clusters the caller may read
    whole, at most MAX_CLUSTERS of them, those named in `first` before the others; one that
    is not connected is among them and is said as offline. A cluster the caller is confined
    to is not named at all, here nor in the answer."""
    session = getattr(request, 'session', None) or {}
    user = build_authz_user(session.get('user', ''), session)
    clusters, left_out = [], []
    # MK Dec 2026 (#1194) - the members an adoption names are read before the cap is reached:
    # past it, a member was no member and the span was NO_SPAN
    named = set(first or ())
    for cid, mgr in sorted(cluster_managers.items(), key=lambda item: (item[0] not in named, str(item[0]))):
        if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
            continue
        ok, _err = check_cluster_access(cid)
        if not ok or caller_is_scoped(user, cid):
            continue
        (clusters if len(clusters) < MAX_CLUSTERS else left_out).append(cid)
    return clusters, left_out


def _first(entries, key, wanted):
    """(the entries of a list with those whose key is `wanted` first, [those]): a look at the
    first MAX_OBJECTS entries sees them wherever they are."""
    first, rest = [], []
    if not wanted or not isinstance(entries, list):
        return entries, first
    for entry in entries:
        (first if isinstance(entry, dict) and _shown(entry.get(key)) == wanted else rest).append(entry)
    return first + rest, first


LATE = {'status': 'error', 'error': 'not read in time'}


def _kind(value):
    """What a cluster answered where a list belongs, as a text says it."""
    return {dict: 'a dictionary', str: 'a text', bool: 'a boolean', int: 'a number',
            float: 'a number', type(None): 'nothing'}.get(type(value)) or type(value).__name__


def _read_cluster(cid, only=None, stop_at=None):
    """What one cluster holds: {'controllers', 'zones', 'vnets', 'subnets': {vnet id: [...]},
    'subnets_not_read', 'objects_not_looked_at'} with the subnets of a vnet read as None
    where they could not be, and the count of the entries past MAX_OBJECTS; or {'status',
    'error'} where the cluster itself could not be read, among them where the clock says
    `stop_at` has passed: without a timer, the read looks at the clock between its reads.
    `only` reads the subnets of that vnet alone, and looks the vnet, its zone and the
    controller of the zone up wherever they are in their lists, past MAX_OBJECTS too; a look
    at everything reads the subnets of so many vnets as the caps allow and counts the rest
    in subnets_not_read."""
    from pegaprox.api.multi_sdn import _sdn_list, _resolve_member

    def late():
        return stop_at is not None and time.monotonic() >= stop_at

    mgr, reason = _resolve_member(cid)
    if reason:
        return {'status': 'offline' if reason == 'offline' else 'not_found', 'error': reason}
    lists = {}
    for name in ('controllers', 'zones', 'vnets'):
        if late():
            return dict(LATE)
        found, err = _sdn_list(mgr, name, strict=True)
        if err:
            return {'status': 'sdn_not_installed' if err == 'sdn_not_installed' else 'error', 'error': err}
        if not isinstance(found, list):
            # MK Dec 2026 (#1194) - a reply that is no list is no cluster without objects: said
            # as what it is, and not as a timeout when the reading of it fails
            return {'status': 'error', 'error': f"the {name} of the cluster are no list but {_kind(found)}"}
        lists[name] = found
    cut = sum(max(len(lists[name]) - MAX_OBJECTS, 0) for name in lists)
    if only is not None:
        # MK Dec 2026 (#1194) - asked for by name: found wherever it is, and so are its zone
        # and the controller of the zone
        lists['vnets'], held = _first(lists['vnets'], 'vnet', only)
        lists['zones'], zone = _first(lists['zones'], 'zone', _text(held[0].get('zone')) if held else '')
        lists['controllers'], _ = _first(lists['controllers'], 'controller',
                                         _text(zone[0].get('controller')) if zone else '')
    view = _view(lists)
    subnets, parsed, not_read = {}, 0, 0
    for vnet_id, vnet in view['vnets'].items():
        if _text(vnet.get('zone')) not in view['zones'] or (only is not None and vnet_id != only):
            continue
        # MK Dec 2026 (#1194) - a look at everything read the subnets of every vnet of every
        # cluster, and parsing them alone held the hub for a minute: no more than
        # MAX_SUBNET_READS vnets of a cluster, and only while there is room for a whole
        # vnet's worth of subnets. The rest is said as not read; one vnet asked for by
        # name is read on every cluster
        if only is None and (len(subnets) >= MAX_SUBNET_READS or parsed + MAX_SUBNETS > MAX_CLUSTER_SUBNETS):
            not_read += 1
            continue
        if late():
            return dict(LATE)
        found, err = _sdn_list(mgr, f"vnets/{vnet_id}/subnets", strict=True)
        # MK Dec 2026 (#1194) - a reply that is no list is subnets not read: a {} was taken for
        # none, and a true went on to the parsing and took the route down
        listed = isinstance(found, list) and not err
        subnets[vnet_id] = found if listed and len(found) <= MAX_SUBNETS else None
        parsed += len(found) if listed else 0
    return dict(lists, subnets=subnets, subnets_not_read=not_read, objects_not_looked_at=cut)


def _within(seconds, read, *args):
    """read() cut off after `seconds`: a cluster that answers slowly costs its own slot and
    no other, and is said as not read. read() gets the moment in stop_at and looks at the
    clock between its reads, which is the only cut there is without gevent."""
    stop_at = time.monotonic() + seconds
    try:
        from gevent.timeout import Timeout
        timer = Timeout(seconds)
    except ImportError:          # without gevent the timeout of every request holds alone
        return read(*args, stop_at=stop_at)
    timer.start()
    try:
        return read(*args, stop_at=stop_at)
    except Timeout:
        log.debug(f"[sdn-adopt] the cluster was not read within {seconds} s")
        return {'status': 'error', 'error': f'not read within {seconds} s'}
    finally:
        timer.close()


def _survey(clusters, only=None):
    """({cluster id: view}, {cluster id: {status, error}}) of the clusters, read side by
    side, eight at a time, each cut off after READ_DEADLINE seconds and all of them together
    after SURVEY_DEADLINE."""
    if not clusters:
        return {}, {}
    results = run_per_node({cid: (lambda c=cid: _within(READ_DEADLINE, _read_cluster, c, only)) for cid in clusters},
                           max_concurrent=8, timeout=SURVEY_DEADLINE, whole=True) or {}
    live, states = {}, {}
    turns = HubTurns()
    for cid in clusters:
        turns.take()              # parsing what a cluster answered is work on the hub
        got = results.get(cid)
        if isinstance(got, dict) and 'status' not in got:
            live[cid], states[cid] = _view(got), {'status': 'ok', 'error': None,
                                                  'subnets_not_read': got.get('subnets_not_read', 0),
                                                  'objects_not_looked_at': got.get('objects_not_looked_at', 0)}
        else:
            states[cid] = ({'status': got['status'], 'error': got.get('error')} if isinstance(got, dict)
                           else {'status': 'error', 'error': 'not read in time'})
    return live, states


def _record_id(row):
    """The id of a record for this caller, or None where the caller may not read it: the list
    of the neighbour does not show it to them either."""
    row = dict(row)                  # a row of the database or a dict
    try:
        members = json.loads(row.get('member_clusters') or '[]')
    except (TypeError, ValueError):
        members = None
    from pegaprox.api.multi_sdn import _caller_can_access_all
    if not isinstance(members, list) or not _caller_can_access_all(members):
        return None
    return row.get('id')


def _managed(db):
    """{vnet name: record id or None} of the cross-cluster records there are. The name of a
    record is there for every caller, for it is taken for every caller; its id is not, where
    the caller may not read the record."""
    return {row['name']: _record_id(row)
            for row in (db.query('SELECT id, name, member_clusters FROM multi_cluster_vnets') or [])}


def _definition(span, user):
    """What the record keeps: the definition as the create route of the neighbour writes it,
    and beside it what is the zone's own (gateway MAC, MTU) and each member's own (exit
    nodes, peers)."""
    one = span['per_cluster'][span['clusters'][0]]
    return {
        'name': span['vnet'], 'zone': span['zone'], 'controller': span['controller'], 'alias': span['alias'],
        'vni': span['tag'], 'asn': span['asn'], 'vrf_vxlan': span['vrf_vxlan'],
        'peers': sorted({peer for member in span['per_cluster'].values() for peer in member['peers'] or []}),
        'subnets': span['subnets'], 'member_clusters': list(span['clusters']),
        'zone_options': {field: one[field] for field in ZONE_FIELDS},
        'members': {cid: {'exitnodes': member['exitnodes'], 'peers': member['peers']}
                    for cid, member in span['per_cluster'].items()},
        'adopted': {'at': datetime.now().isoformat(), 'by': user},
    }


def differences(mgr, defn, cid, vnet=None):
    """What lives on cluster cid differs from the snapshot of an adopted span, as lines for
    the detail of the drift scanner: the zone (its options, the controller it names, its
    VRF-VXLAN, the exit nodes), the controller (its ASN, its peers) and the subnets; the type of the zone
    and of the controller, EVPN when it was adopted. ([lines], None) where
    all is as adopted, and where nothing was adopted (a span built here). A zone or a
    controller that is gone is a line of its own, and so is an option that no record keeps,
    which the adoption refuses: it was not there when the span was adopted. A member added
    after the adoption has no snapshot of its own: what is the span's is compared for it,
    and its exit nodes and its peers are not. Where the zones, the controllers or the
    subnets could not be read, the second is why: not compared is not alike, and the caller
    says it as an error. The vnet itself is looked at for an option no record keeps, where
    `vnet` is its entry as the cluster holds it."""
    members = defn.get('members') if defn.get('adopted') else None
    snapshot = members.get(cid) if isinstance(members, dict) else None
    own = isinstance(snapshot, dict)      # a member that was adopted: its exit nodes and peers are its own
    from pegaprox.api.multi_sdn import _sdn_list
    diffs, unreadable = [], []

    def not_kept(what, options):
        diffs.append(f"{what}: options no record keeps ({', '.join(options)})")

    # MK Dec 2026 (#1194) - an option of the vnet that no record keeps, come onto the member
    # after the adoption: built again from the record, the vnet would be another one
    if vnet is not None and _unkept(vnet, VNET_UNKEPT):
        not_kept('vnet', _unkept(vnet, VNET_UNKEPT))
    zones, err = _sdn_list(mgr, 'zones', strict=True)
    zone = None
    # MK Dec 2026 (#1194) - a reply that is no list could not be read: taken for a zone that is
    # gone, it said the wrong thing
    if err or not isinstance(zones, list):
        unreadable.append(f"the zones could not be read ({err or 'the cluster answered no list'})")
    else:
        zone = next((z for z in zones if isinstance(z, dict) and _text(z.get('zone')) == defn.get('zone')), None)
        if zone is None:
            diffs.append(f"zone {defn.get('zone')}: not on the cluster any more")
    if zone is not None:
        for field in ZONE_FIELDS:
            want = _text((defn.get('zone_options') or {}).get(field))
            have = _text(zone.get(field))
            if have != want:
                diffs.append(f"{field}={have or '-'} (adopted: {want or '-'})")
        # MK Dec 2026 (#1194) - the controller of the zone and the ASN of the controller are
        # what makes the fabric the one that was adopted: changed, it is drift
        if _text(zone.get('controller')) != _text(defn.get('controller')):
            diffs.append(f"controller of the zone={_shown(zone.get('controller')) or '-'} "
                         f"(adopted: {defn.get('controller')})")
        # MK Dec 2026 (#1194) - and so is the VRF-VXLAN, which the discovery groups a fabric by
        vrf = zone.get('vrf-vxlan') or zone.get('vrfvxlan')
        if _number(vrf, 1, VNI_MAX) != _number(defn.get('vrf_vxlan'), 1, VNI_MAX):
            diffs.append(f"vrf-vxlan={_shown(vrf) or '-'} (adopted: {defn.get('vrf_vxlan')})")
        # MK Dec 2026 (#1194) - an EVPN zone under an EVPN controller was adopted: another type is
        # another zone, another controller
        if _text(zone.get('type')) != 'evpn':
            diffs.append(f"zone {defn.get('zone')}: type={_shown(zone.get('type')) or '-'} (adopted: evpn)")
        if _unkept(zone, ZONE_UNKEPT):
            not_kept('zone', _unkept(zone, ZONE_UNKEPT))
        if own:
            nodes = _nodes(zone.get('exitnodes'))
            adopted = sorted(snapshot.get('exitnodes') or [])
            if nodes is None:
                # MK Dec 2026 (#1194) - said, and not passed over: a zone whose exit nodes cannot be
                # read must not look as it was adopted
                diffs.append(f"exit nodes={_shown(zone.get('exitnodes')) or '-'} (no list of node names; "
                             f"adopted: {','.join(adopted) or '-'})")
            elif nodes != adopted:
                diffs.append(f"exit nodes={','.join(nodes) or '-'} (adopted: {','.join(adopted) or '-'})")
    controllers, err = _sdn_list(mgr, 'controllers', strict=True)
    controller = None
    if err or not isinstance(controllers, list):
        unreadable.append(f"the controllers could not be read ({err or 'the cluster answered no list'})")
    else:
        controller = next((c for c in controllers
                           if isinstance(c, dict) and _text(c.get('controller')) == defn.get('controller')), None)
        if controller is None:
            diffs.append(f"controller {defn.get('controller')}: not on the cluster any more")
    if controller is not None:
        if _number(controller.get('asn'), 1, ASN_MAX) != _number(defn.get('asn'), 1, ASN_MAX):
            diffs.append(f"asn={_shown(controller.get('asn')) or '-'} (adopted: {defn.get('asn')})")
        if _text(controller.get('type')) != 'evpn':
            diffs.append(f"controller {defn.get('controller')}: type={_shown(controller.get('type')) or '-'} "
                         f"(adopted: evpn)")
        if _unkept(controller, CONTROLLER_UNKEPT):
            not_kept('controller', _unkept(controller, CONTROLLER_UNKEPT))
        if own:
            peers = _ips(controller.get('peers'))
            adopted = sorted(snapshot.get('peers') or [])
            if peers is None:
                diffs.append(f"peers={_shown(controller.get('peers')) or '-'} (no list of addresses; "
                             f"adopted: {','.join(adopted) or '-'})")
            elif peers != adopted:
                diffs.append(f"peers={','.join(peers) or '-'} (adopted: {','.join(adopted) or '-'})")
    found, err = _sdn_list(mgr, f"vnets/{defn.get('name')}/subnets", strict=True)
    if err or not isinstance(found, list):
        # MK Dec 2026 (#1194) - a {} said every adopted subnet was gone: no list is not read
        unreadable.append(f"the subnets could not be read ({err or 'the cluster answered no list'})")
    else:
        # MK Dec 2026 (#1194) - no more subnets are looked at than an adoption looks at: a
        # cluster that answers with a million of them cost five seconds on the hub, here
        if len(found) > MAX_SUBNETS:
            diffs.append(f"subnets: more than {MAX_SUBNETS} on the cluster, not compared")
        else:
            have = _subnets(found)
            have = set(have) if have is not None else None
            want = set()
            for sub in defn.get('subnets') or []:
                try:
                    want.add((str(ipaddress.ip_network(_text(sub.get('cidr')), strict=False)),
                              _text(sub.get('gateway')), _flag(sub.get('snat'))))
                except (ValueError, AttributeError, TypeError):
                    pass
            if have is None:
                # MK Dec 2026 (#1194) - said as what it is: a list with a row that is no subnet
                diffs.append(f"subnets: a subnet that is no subnet (adopted: {len(want)})")
            elif have != want:
                # MK Dec 2026 (#1194) - said is what is there and was not adopted, and what was
                # adopted and is not there: counts alone said nothing of a gateway or a source
                # NAT that changed, and no more than five subnets are named
                extra = sorted('+' + _subnet_line(subnet) for subnet in have - want)
                gone = sorted('-' + _subnet_line(subnet) for subnet in want - have)
                rest = len(extra) + len(gone) - 5
                diffs.append('subnets: ' + ', '.join((extra + gone)[:5]) + (f' and {rest} more' if rest > 0 else ''))
            left_out = _unkept_subnets(found)
            if left_out:
                # MK Dec 2026 (#1194) - the subnet is named with its options, as the adoption names it
                diffs.append('subnets: options no record keeps on '
                             + ', '.join(f"{entry['cidr']} ({', '.join(entry['options'])})" for entry in left_out))
    return diffs, '; '.join(unreadable) or None


# ---------------------------------------------------------------------------
# the routes
# ---------------------------------------------------------------------------
@bp.route('/api/multi-sdn/discover', methods=['GET'])
@require_auth(perms=['sdn.manage'])
def discover():
    """The EVPN fabrics of the clusters the caller may read whole, side by side.

    Answers spans (a vnet on two clusters or more, with what each member holds and what
    differs between the members), conflicts (a zone id in two fabrics, a vnet id in two
    fabrics, a vnet under two tags), local_only (a vnet in an EVPN zone on one cluster that
    spans nowhere), zones_without_vnet, clusters (per cluster whether it could be read, and
    how many of its vnets had their subnets left out, and how many of its controllers,
    zones and vnets were past the cap of what is looked at) and left_out (the ids of the
    clusters that were not read, past the cap). The subnets of at most 200 vnets of a cluster are
    read in one look, in order; the other vnets are in the answer with their subnets said as
    not read, which makes them not adoptable in this look (the adoption reads the subnets of
    its vnet itself). With vnet=<id> the answer is about that vnet alone, its subnets read on
    every cluster that holds it, found wherever it is among more than 1000 vnets. Asks
    nothing of a cluster but reads: a cluster that is not connected is offline, one that
    does not answer within 60 seconds is an error, and the whole read ends after 90 seconds.
    A cluster the caller is confined to is named nowhere."""
    only = str(request.args.get('vnet') or '').strip()
    if only and not (validate_sdn_id(only) and ID8_RE.match(only)):
        return jsonify({'error': 'vnet must start with a letter and be 1 to 8 letters and digits',
                        'code': 'INVALID_FIELD', 'field': 'vnet'}), 400
    clusters, left_out = _readable()
    live, states = _survey(clusters, only=only or None)
    found = _group(live, _managed(get_db()))
    if only:
        # MK Dec 2026 (#1194) - asked for one vnet: said is that one alone, with its subnets read
        # on every cluster that holds it, where a look at everything leaves some out
        found = dict(found, spans=[s for s in found['spans'] if s['vnet'] == only],
                     conflicts=[c for c in found['conflicts'] if c.get('vnet') == only],
                     local_only=[v for v in found['local_only'] if v['vnet'] == only], zones_without_vnet=[])
    return jsonify(dict(found, clusters=states, left_out=left_out))


@bp.route('/api/multi-sdn/adopt', methods=['POST'])
@require_auth(perms=['sdn.manage', 'admin.settings'])
def adopt():
    """Write the record of a span that is on two clusters or more, as the clusters hold it.

    Body: vnet (the vnet id), cluster_ids (optional: the members to adopt, two at least, a
    part of the span) and dry_run (optional, true or false: what would be written, and
    nothing is). Reads the clusters again and writes nothing to a cluster: the record comes
    in as applied and in sync on every member, with the definition taken from what the
    members hold, and the adoption is audited. A cluster that could not be read may hold
    the vnet and is no member: the answer says which ones in not_read, that nobody takes
    the span for whole, and names in left_out the clusters past the cap, which were not read
    at all. Answers 400 INVALID_FIELD (vnet, cluster_ids, dry_run); 409 NO_SPAN (the vnet is on no two clusters the caller may read whole),
    NOT_MEMBERS, SPAN_MISMATCH (with the mismatches), SPAN_CONFLICT (the vnet id is in two
    fabrics; the members of one may be named with cluster_ids) and DUPLICATE (a
    cross-cluster vnet of that name exists; in a dry run too); 403 where the caller may not
    change a member."""
    from pegaprox.api.multi_sdn import _get_vnet_lock, _require_members_access, _row_to_dict
    body = request.get_json(force=True, silent=True)
    if not isinstance(body, dict):
        # MK Dec 2026 (#1194) - a list, a string or a number is no body of this route: answered
        # as a vnet that is missing, and not as the 500 of a body that has no get
        body = {}
    # MK Dec 2026 (#1194) - a true became "True" and a null for cluster_ids all of the span:
    # the fields are what the route takes, or the request is refused
    vnet = body.get('vnet').strip() if isinstance(body.get('vnet'), str) else ''
    if not validate_sdn_id(vnet) or not ID8_RE.match(vnet):
        return jsonify({'error': 'vnet must start with a letter and be 1 to 8 letters and digits',
                        'code': 'INVALID_FIELD', 'field': 'vnet'}), 400
    wanted = body.get('cluster_ids')
    if 'cluster_ids' in body and (not isinstance(wanted, list) or not all(isinstance(c, str) for c in wanted)):
        return jsonify({'error': 'cluster_ids must be a list of cluster ids',
                        'code': 'INVALID_FIELD', 'field': 'cluster_ids'}), 400
    if 'dry_run' in body and not isinstance(body['dry_run'], bool):
        # MK Dec 2026 (#1194) - "true" as a text was taken for no preview, and the vnet was adopted
        return jsonify({'error': 'dry_run must be true or false', 'code': 'INVALID_FIELD',
                        'field': 'dry_run'}), 400
    dry_run = body.get('dry_run') is True
    db = get_db()
    managed = _managed(db)
    clusters, left_out = _readable(first=wanted or ())
    live, states = _survey(clusters, only=vnet)
    found = _group(live, managed)
    # MK Dec 2026 (#1194) - a cluster that could not be read may hold the vnet: it is no
    # member of the record, and it is said, that nobody takes the span for whole
    not_read = {cid: states[cid] for cid in states if states[cid]['status'] != 'ok'}
    spans = [s for s in found['spans'] if s['vnet'] == vnet]
    if not spans:
        return jsonify({'error': f"vnet '{vnet}' is on no two clusters the caller may read whole",
                        'code': 'NO_SPAN', 'clusters': states, 'not_read': not_read, 'left_out': left_out}), 409
    # of two fabrics with one vnet id, the span the named members are of; else the first
    span = next((s for s in spans if wanted and all(c in s['clusters'] for c in wanted)), spans[0])
    if wanted is not None:
        # a part of the span: looked at on its own, for two of it may agree where all do not
        missing = sorted((c for c in wanted if c not in span['clusters']), key=str)
        if missing or len(set(wanted)) < 2:
            return jsonify({'error': 'cluster_ids must name two members of the span or more',
                            'code': 'NOT_MEMBERS', 'missing': missing,
                            'not_read': not_read, 'left_out': left_out}), 409
        zone_id = span['zone']
        span = _span(vnet, [(cid, live[cid], live[cid]['vnets'][vnet]) for cid in wanted], zone_id, managed)
    denied = _require_members_access(span['clusters'], mutating=True)
    if denied:
        return denied
    user = (getattr(request, 'session', None) or {}).get('user', 'system')
    answer = {'vnet': vnet, 'clusters': span['clusters'], 'mismatches': span['mismatches'],
              'dry_run': dry_run, 'not_read': not_read, 'left_out': left_out}
    if span['elsewhere']:
        # the same vnet id in two fabrics: which of the two is meant, the members of one say.
        # MK Dec 2026 (#1194) - asked before the mismatches: a first span that differs hid the other
        return jsonify(dict(answer, elsewhere=span['elsewhere'],
                            error='the vnet id is in two fabrics; name the members of one with cluster_ids',
                            code='SPAN_CONFLICT')), 409
    if span['mismatches']:
        return jsonify(dict(answer, error='the members differ; adopt what is the same on every member',
                            code='SPAN_MISMATCH')), 409
    definition = _definition(span, user)
    taken = db.query_one('SELECT id, member_clusters FROM multi_cluster_vnets WHERE name = ?', (vnet,))
    if taken:
        # MK Dec 2026 (#1194) - a preview says of a name that is taken what an adoption answers
        return jsonify(dict(answer, error=f"a cross-cluster vnet named '{vnet}' already exists",
                            existing_id=_record_id(dict(taken)), code='DUPLICATE')), 409
    if dry_run:
        return jsonify(dict(answer, would_write=definition))
    with _get_vnet_lock('name:' + vnet):
        dup = db.query_one('SELECT id, member_clusters FROM multi_cluster_vnets WHERE name = ?', (vnet,))
        if dup:
            return jsonify(dict(answer, error=f"a cross-cluster vnet named '{vnet}' already exists",
                                existing_id=_record_id(dict(dup)), code='DUPLICATE')), 409
        vid, now = str(uuid.uuid4())[:8], datetime.now().isoformat()
        per_cluster = {cid: {'cluster_id': cid, 'status': 'in_sync', 'detail': '', 'error': None}
                       for cid in span['clusters']}
        db.execute('''
            INSERT INTO multi_cluster_vnets
            (id, name, alias, zone, vni, asn, vrf_vxlan, controller, peers,
             member_clusters, subnets, desired_state, per_cluster_status, status,
             enabled, created_by, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
        ''', (
            vid, definition['name'], definition['alias'], definition['zone'], definition['vni'],
            definition['asn'], definition['vrf_vxlan'], definition['controller'], ','.join(definition['peers']),
            json.dumps(definition['member_clusters']), json.dumps(definition['subnets']),
            json.dumps(definition), json.dumps(per_cluster), 'applied', user, now, now,
        ))
    log_audit(user, 'multi_sdn.vnet_adopted',
              f"Adopted cross-cluster EVPN vnet '{vnet}' (VNI {definition['vni']}, ASN {definition['asn']}) "
              f"across {len(span['clusters'])} clusters; nothing was written to a cluster"
              + (f"; {len(not_read)} cluster" + ('' if len(not_read) == 1 else 's') + " could not be read"
                 if not_read else '')
              + (f"; {len(left_out)} cluster" + (' was' if len(left_out) == 1 else 's were')
                 + f" not read, past the cap of {MAX_CLUSTERS}" if left_out else ''),
              ip_address=get_client_ip())
    row = db.query_one('SELECT * FROM multi_cluster_vnets WHERE id = ?', (vid,))
    return jsonify(dict(_row_to_dict(row), not_read=not_read, left_out=left_out)), 201
