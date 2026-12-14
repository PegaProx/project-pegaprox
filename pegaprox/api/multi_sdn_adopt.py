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
and strips nothing.
"""
import ipaddress
import json
import logging
import re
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
SHOWN_TEXT = 512           # signs of a text of a cluster that go into an answer
VNI_MAX = 16777215         # 24-bit VXLAN VNI
ASN_MAX = 4294967295       # 32-bit BGP ASN
MTU_MAX = 65516            # the largest MTU an interface takes

ID8_RE = re.compile(r'^[A-Za-z][A-Za-z0-9]{0,7}$')          # vnet
NODE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9-]{0,62}$')    # a node of Proxmox VE
MAC_RE = re.compile(r'^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$')
ZONE_FIELDS = ('mac', 'mtu')       # the options of a zone that must be the same everywhere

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
    there are more than MAX_WORDS, for no record keeps such a list. A text is looked at no
    further than that many words can be long."""
    if isinstance(value, (list, tuple)):
        items = value[:MAX_WORDS + 1]
    else:
        items = re.split(r'[\s,]+', _text(value)[:MAX_WORDS * 64])
    words = [_text(item) for item in items if _text(item)]
    return None if len(words) > MAX_WORDS else words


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
        out.add((cidr, gateway, bool(entry.get('snat'))))
    return sorted(out)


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
    return {'controllers': controllers, 'zones': zones, 'vnets': by_id('vnets', 'vnet'),
            'subnets': {vnet_id: (None if entries is None else _subnets(entries))
                        for vnet_id, entries in (lists.get('subnets') or {}).items()}}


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
        'peers': _ips(controller.get('peers')),
        'subnets': None if subnets is None else [{'cidr': cidr, 'gateway': gateway, 'snat': snat}
                                                 for cidr, gateway, snat in subnets],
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
    keep a guess: a zone rebuilt without its exit nodes is not the zone that was adopted."""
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
def _readable():
    """([cluster ids], [cluster ids left out]): the Proxmox VE clusters the caller may read
    whole, at most MAX_CLUSTERS of them; one that is not connected is among them and is said
    as offline. A cluster the caller is confined to is not named at all, here nor in the
    answer."""
    session = getattr(request, 'session', None) or {}
    user = build_authz_user(session.get('user', ''), session)
    clusters, left_out = [], []
    for cid, mgr in sorted(cluster_managers.items(), key=lambda item: str(item[0])):
        if getattr(mgr, 'cluster_type', 'proxmox') != 'proxmox':
            continue
        ok, _err = check_cluster_access(cid)
        if not ok or caller_is_scoped(user, cid):
            continue
        (clusters if len(clusters) < MAX_CLUSTERS else left_out).append(cid)
    return clusters, left_out


def _read_cluster(cid, only=None):
    """What one cluster holds: {'controllers', 'zones', 'vnets', 'subnets': {vnet id: [...]},
    'subnets_not_read'} with the subnets of a vnet read as None where they could not be; or
    {'status', 'error'} where the cluster itself could not be read. `only` reads the subnets
    of that vnet alone; a look at everything reads those of so many vnets as the caps allow
    and counts the rest in subnets_not_read."""
    from pegaprox.api.multi_sdn import _sdn_list, _resolve_member
    mgr, reason = _resolve_member(cid)
    if reason:
        return {'status': 'offline' if reason == 'offline' else 'not_found', 'error': reason}
    lists = {}
    for name in ('controllers', 'zones', 'vnets'):
        found, err = _sdn_list(mgr, name)
        if err:
            return {'status': 'sdn_not_installed' if err == 'sdn_not_installed' else 'error', 'error': err}
        lists[name] = found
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
        found, err = _sdn_list(mgr, f"vnets/{vnet_id}/subnets")
        too_many = isinstance(found, list) and len(found) > MAX_SUBNETS
        subnets[vnet_id] = None if err or too_many else found
        parsed += len(found) if isinstance(found, list) else 0
    return dict(lists, subnets=subnets, subnets_not_read=not_read)


def _within(seconds, read, *args):
    """read() cut off after `seconds`: a cluster that answers slowly costs its own slot and
    no other, and is said as not read."""
    try:
        from gevent.timeout import Timeout
        timer = Timeout(seconds)
    except ImportError:          # without gevent the timeout of every request holds alone
        return read(*args)
    timer.start()
    try:
        return read(*args)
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
                                                  'subnets_not_read': got.get('subnets_not_read', 0)}
        else:
            states[cid] = ({'status': got['status'], 'error': got.get('error')} if isinstance(got, dict)
                           else {'status': 'error', 'error': 'not read in time'})
    return live, states


def _managed(db):
    """{vnet name: record id} of the cross-cluster records there are."""
    return {row['name']: row['id'] for row in (db.query('SELECT id, name FROM multi_cluster_vnets') or [])}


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


def differences(mgr, defn, cid):
    """What lives on cluster cid differs from the snapshot of an adopted span, as lines for
    the detail of the drift scanner: the options of the zone (gateway MAC, MTU, exit nodes),
    the peers of the controller and the subnets. [] where all is as adopted, and where
    nothing was adopted (a span built here) or nothing could be read."""
    members = defn.get('members') if defn.get('adopted') else None
    snapshot = members.get(cid) if isinstance(members, dict) else None
    if not isinstance(snapshot, dict):
        return []
    from pegaprox.api.multi_sdn import _sdn_list
    diffs = []
    zones, err = _sdn_list(mgr, 'zones')
    zone = None if err else next((z for z in zones or [] if isinstance(z, dict) and z.get('zone') == defn.get('zone')), None)
    if zone is not None:
        for field in ZONE_FIELDS:
            want = _text((defn.get('zone_options') or {}).get(field))
            have = _text(zone.get(field))
            if have != want:
                diffs.append(f"{field}={have or '-'} (adopted: {want or '-'})")
        nodes = _nodes(zone.get('exitnodes'))
        adopted = sorted(snapshot.get('exitnodes') or [])
        if nodes is None:
            # MK Dec 2026 (#1194) - said, and not passed over: a zone whose exit nodes cannot be
            # read must not look as it was adopted
            diffs.append(f"exit nodes={_shown(zone.get('exitnodes')) or '-'} (no list of node names; "
                         f"adopted: {','.join(adopted) or '-'})")
        elif nodes != adopted:
            diffs.append(f"exit nodes={','.join(nodes) or '-'} (adopted: {','.join(adopted) or '-'})")
    controllers, err = _sdn_list(mgr, 'controllers')
    controller = None if err else next((c for c in controllers or []
                                        if isinstance(c, dict) and c.get('controller') == defn.get('controller')), None)
    if controller is not None:
        peers = _ips(controller.get('peers'))
        adopted = sorted(snapshot.get('peers') or [])
        if peers is not None and peers != adopted:
            diffs.append(f"peers={','.join(peers) or '-'} (adopted: {','.join(adopted) or '-'})")
    found, err = _sdn_list(mgr, f"vnets/{defn.get('name')}/subnets")
    if not err:
        # MK Dec 2026 (#1194) - no more subnets are looked at than an adoption looks at: a
        # cluster that answers with a million of them cost five seconds on the hub, here
        if isinstance(found, list) and len(found) > MAX_SUBNETS:
            diffs.append(f"subnets: more than {MAX_SUBNETS} on the cluster, not compared")
            return diffs
        have = set(_subnets(found or []) or [])
        want = set()
        for sub in defn.get('subnets') or []:
            try:
                want.add((str(ipaddress.ip_network(_text(sub.get('cidr')), strict=False)),
                          _text(sub.get('gateway')), bool(sub.get('snat'))))
            except (ValueError, AttributeError, TypeError):
                pass
        if have != want:
            diffs.append(f"subnets={len(have)} (adopted: {len(want)})")
    return diffs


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
    how many of its vnets had their subnets left out) and left_out (the ids of the clusters
    that were not read, past the cap). The subnets of at most 200 vnets of a cluster are
    read in one look, in order; the other vnets are in the answer with their subnets said as
    not read, which makes them not adoptable in this look (the adoption reads the subnets of
    its vnet itself). With vnet=<id> the answer is about that vnet alone, its subnets read on
    every cluster that holds it. Asks nothing of a cluster but reads: a cluster that is not
    connected is offline, one that does not answer within 60 seconds is an error, and the
    whole read ends after 90 seconds. A cluster the caller is confined to is named nowhere."""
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
    part of the span) and dry_run (optional: what would be written, and nothing is). Reads
    the clusters again and writes nothing to a cluster: the record comes in as applied and
    in sync on every member, with the definition taken from what the members hold, and the
    adoption is audited. Answers 400 INVALID_FIELD (vnet, cluster_ids); 409 NO_SPAN (the
    vnet is on no two clusters the caller may read whole), NOT_MEMBERS, SPAN_MISMATCH (with
    the mismatches), SPAN_CONFLICT (the vnet id is in two fabrics; the members of one may
    be named with cluster_ids) and DUPLICATE (a cross-cluster vnet of that name exists); 403
    where the caller may not change a member."""
    from pegaprox.api.multi_sdn import _get_vnet_lock, _require_members_access, _row_to_dict
    body = request.get_json(force=True, silent=True)
    if not isinstance(body, dict):
        # MK Dec 2026 (#1194) - a list, a string or a number is no body of this route: answered
        # as a vnet that is missing, and not as the 500 of a body that has no get
        body = {}
    vnet = str(body.get('vnet', '') or '').strip()
    if not validate_sdn_id(vnet) or not ID8_RE.match(vnet):
        return jsonify({'error': 'vnet must start with a letter and be 1 to 8 letters and digits',
                        'code': 'INVALID_FIELD', 'field': 'vnet'}), 400
    wanted = body.get('cluster_ids')
    if wanted is not None and (not isinstance(wanted, list) or not all(isinstance(c, str) for c in wanted)):
        return jsonify({'error': 'cluster_ids must be a list of cluster ids',
                        'code': 'INVALID_FIELD', 'field': 'cluster_ids'}), 400
    dry_run = body.get('dry_run') is True
    db = get_db()
    managed = _managed(db)
    clusters, _left_out = _readable()
    live, states = _survey(clusters, only=vnet)
    found = _group(live, managed)
    spans = [s for s in found['spans'] if s['vnet'] == vnet]
    if not spans:
        return jsonify({'error': f"vnet '{vnet}' is on no two clusters the caller may read whole",
                        'code': 'NO_SPAN', 'clusters': states}), 409
    # of two fabrics with one vnet id, the span the named members are of; else the first
    span = next((s for s in spans if wanted and all(c in s['clusters'] for c in wanted)), spans[0])
    if wanted is not None:
        # a part of the span: looked at on its own, for two of it may agree where all do not
        missing = sorted((c for c in wanted if c not in span['clusters']), key=str)
        if missing or len(set(wanted)) < 2:
            return jsonify({'error': 'cluster_ids must name two members of the span or more',
                            'code': 'NOT_MEMBERS', 'missing': missing}), 409
        zone_id = span['zone']
        span = _span(vnet, [(cid, live[cid], live[cid]['vnets'][vnet]) for cid in wanted], zone_id, managed)
    denied = _require_members_access(span['clusters'], mutating=True)
    if denied:
        return denied
    user = (getattr(request, 'session', None) or {}).get('user', 'system')
    answer = {'vnet': vnet, 'clusters': span['clusters'], 'mismatches': span['mismatches'],
              'dry_run': dry_run}
    if span['mismatches']:
        return jsonify(dict(answer, error='the members differ; adopt what is the same on every member',
                            code='SPAN_MISMATCH')), 409
    if span['elsewhere']:
        # the same vnet id in two fabrics: which of the two is meant, the members of one say
        return jsonify(dict(answer, elsewhere=span['elsewhere'],
                            error='the vnet id is in two fabrics; name the members of one with cluster_ids',
                            code='SPAN_CONFLICT')), 409
    definition = _definition(span, user)
    if dry_run:
        return jsonify(dict(answer, would_write=definition))
    with _get_vnet_lock('name:' + vnet):
        dup = db.query_one('SELECT id FROM multi_cluster_vnets WHERE name = ?', (vnet,))
        if dup:
            return jsonify({'error': f"a cross-cluster vnet named '{vnet}' already exists",
                            'existing_id': dict(dup).get('id'), 'code': 'DUPLICATE'}), 409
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
              f"across {len(span['clusters'])} clusters; nothing was written to a cluster",
              ip_address=get_client_ip())
    return jsonify(_row_to_dict(db.query_one('SELECT * FROM multi_cluster_vnets WHERE id = ?', (vid,)))), 201
