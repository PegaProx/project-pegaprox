# -*- coding: utf-8 -*-
"""
Cross-cluster EVPN: the checks between the nodes and after the apply - MK Dec 2026 (#1154).

The prerequisite check of api/multi_sdn.py looks at every node on its own: the packages,
the FRR service, the interfaces.d line, forwarding and NTP. Whether a span carries traffic
is decided between the nodes, and it only shows after the apply. This module adds:

  underlay  every node of the picked clusters pings each peer (without peers: the other
            nodes), opens TCP 179 to it, sends it one UDP datagram on 4789 and pings it
            once more with the don't-fragment bit at the size a full vNet frame has once
            VXLAN wraps it. One SSH command per node. Above 64 targets two nodes share
            their pair: one probes the other, so a node of 200 probes about 100. The host
            firewall of each node is read over the API beside it, for whether it would drop
            BGP or VXLAN coming in.
  verify    after the apply: the BGP sessions of the l2vpn evpn family and the remote
            VTEPs of the span's VNI, per node from vtysh. A span verified once is watched:
            a session that was established and is not any more raises an alert.
  runbook   the span in Markdown: the values, the objects on each member and the last
            checks this instance stored.

Nothing here changes a cluster. The probes are pings, a TCP connect that is closed at
once and a datagram of one byte. Results are kept per host (multi_sdn_check_results); which
spans are watched, and the sessions each node had up when it was last read, are shared
with the standbys (pegaprox_kv), so a promoted one goes on comparing.
"""
import ipaddress
import itertools
import json
import logging
import re
import shlex
import threading
import time
import uuid
from datetime import datetime
from urllib.parse import quote

from flask import Blueprint, Response, jsonify, request

from pegaprox.core import ha
from pegaprox.core.db import get_db
from pegaprox.utils.auth import require_auth
from pegaprox.utils.audit import log_audit
from pegaprox.utils.concurrent import run_per_node
from pegaprox.api.helpers import parse_pve_error
from pegaprox.api.multi_sdn import (_resolve_member, _require_members_access, _row_to_dict,
                                    _caller_can_access_all, _node_address,
                                    _controller_body, _zone_body, _vnet_body)

bp = Blueprint('multi_sdn_checks', __name__)

_PARALLEL = 8           # SSH reads per cluster at once, at the least (as the prerequisite check)
_PARALLEL_MAX = 40      # and at the most: a cluster of 200 nodes goes through in five rounds
_ROUNDS = 5
_CLUSTERS = 8           # clusters side by side
_DEADLINE = 90          # one request, every cluster
_ADDRESS_SHARE = 25     # of that, at most for looking up the node addresses
_SCRIPT_LIMIT = 55      # what the script on a node may run before `timeout` ends it
_SCRIPT_MIN = 5         # less time left than this for a node: it is not started at all
_SSH_SLACK = 12         # _node_read waits 10 s past the script limit, and the answer comes back
# one node: its SSH command (the script limit and those 10 s) with the firewall reads beside
# it (two of 10 s at the most)
_NODE_BUDGET = _SCRIPT_LIMIT + 15
_TARGETS_MAX = 256      # peers one node probes
_FULL_MESH = 64         # up to this many targets every node probes all of them, both ways
_ON_NODE = 32           # peers a node probes side by side, at the least
_ON_NODE_MAX = 64       # and at the most, so a long list takes about three rounds of probes
_GROUPS_MAX = 32        # security groups read per cluster
_GROUP_SHARE = 20       # what the security group reads of one cluster may take together
_MAX_CLUSTERS = 50
_WATCH_SPANS = 3        # watched spans read side by side in one pass
_MTU_MIN, _MTU_MAX = 1280, 9216
# what VXLAN adds to a frame (outer IP, UDP, VXLAN and the inner Ethernet header), and the
# IP + ICMP headers a ping adds to its payload
_VXLAN_OVERHEAD = {4: 50, 6: 70}
_PING_HEADERS = {4: 28, 6: 48}

RESULTS_TABLE = 'multi_sdn_check_results'
WATCH_KV = 'multi_sdn_watch:'
WATCH_INTERVAL = 15 * 60


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------
def _caller():
    return getattr(request, 'session', {}).get('user', '') or 'system'


def _api_json(mgr, path):
    """(data, err) of one GET below /api2/json of `mgr`'s cluster."""
    try:
        resp = mgr._api_get(f"https://{mgr.host}:{mgr.api_port}/api2/json/{path}", timeout=10)
    except Exception as e:
        return None, f'request failed: {str(e)[:120] or type(e).__name__}'
    if resp.status_code != 200:
        # a message for the item, never the status of an answer of ours
        err = parse_pve_error(resp.text) or f'HTTP {resp.status_code}'
        return None, err
    try:
        return resp.json().get('data'), None
    except Exception:
        return None, 'no JSON in the answer'


def _node_read(mgr, node, script, limit):
    """(code, stdout, stderr) of a read-only bash script on `node`, ended by `timeout` after
    `limit` seconds with what it printed so far. The scripts here change nothing on the
    node, so an automatic leader lets them out unasked (ha.reading)."""
    from pegaprox.utils.ssh import _pve_node_exec
    with ha.reading():
        return _pve_node_exec(mgr, node, f'timeout {int(limit)} bash -s', timeout=int(limit) + 10,
                              stdin_data=script)


def _blocked(mgr, node):
    try:
        blocked, remaining = mgr._is_node_blocked(node)
    except Exception:
        return None
    return f"node '{node}' in circuit-breaker backoff ({remaining}s remaining)" if blocked else None


def _cluster_name(mgr, cid):
    return getattr(getattr(mgr, 'config', None), 'name', None) or str(cid)


def _online_nodes(mgr):
    node_map = getattr(mgr, 'nodes', None) or {}
    online = [n for n, d in node_map.items() if isinstance(d, dict) and d.get('status') == 'online']
    return node_map, online


def _parallel(count):
    """Nodes of one cluster read side by side: 8 as the prerequisite check, more for a big
    cluster so it goes through in about five rounds, 40 at the most. Each is another host,
    and the scale (200 nodes in all) keeps the sum of every cluster near 50."""
    return max(_PARALLEL, min(_PARALLEL_MAX, -(-int(count) // _ROUNDS)))


def _ip_version(ip):
    try:
        return ipaddress.ip_address(ip).version
    except ValueError:
        return 4


def _canon_ip(raw):
    """The address in its one spelling, or None. A scoped IPv6 address (fe80::1%eth0) is
    none: ipaddress keeps whatever follows the %, line breaks included, and these
    addresses go into the script a node runs."""
    text = str(raw).strip()
    if '%' in text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def _names(ips, labels, most=4):
    shown = [f"{labels[ip]} ({ip})" if labels.get(ip) else ip for ip in ips[:most]]
    more = len(ips) - most
    return ', '.join(shown) + (f' and {more} more' if more > 0 else '')


def _item(iid, label, status, detail, fix=''):
    return {'id': iid, 'label': label, 'status': status, 'detail': detail, 'fix_hint': fix}


def _partial(done, missing):
    """ok when every peer was looked at, warn when only some were, unknown when none was:
    what was not read is never passed."""
    if not missing:
        return 'ok' if done else 'unknown'
    return 'warn' if done else 'unknown'


def _cluster_ids(raw):
    """(ids, err) of a body's cluster_ids, the same rules as the prerequisite check."""
    if not isinstance(raw, list) or not raw:
        return None, 'cluster_ids must be a non-empty list'
    if not all(isinstance(c, str) and c.strip() for c in raw):
        return None, 'cluster_ids must be a list of cluster ids'
    ids = list(dict.fromkeys(raw))
    if len(ids) > _MAX_CLUSTERS:
        return None, f'cluster_ids is limited to {_MAX_CLUSTERS} clusters'
    return ids, None


def _peer_list(raw):
    """(peers, err): the peer addresses of a body, a string as the form has it or a list."""
    if raw in (None, ''):
        return [], None
    if isinstance(raw, str):
        tokens = re.split(r'[\s,]+', raw.strip())
    elif isinstance(raw, list) and all(isinstance(x, str) for x in raw):
        tokens = raw
    else:
        return None, 'peers must be a list of IP addresses or a comma-separated string'
    out = []
    for tok in tokens:
        if not tok:
            continue
        ip = _canon_ip(tok)
        if ip is None:
            return None, f'invalid peer IP: {tok[:64]}'
        addr = ipaddress.ip_address(ip)
        # link-local (169.254.0.0/16 with the metadata address of the clouds, fe80::/10) is
        # never the underlay between sites, and every node would send to it
        if addr.is_unspecified or addr.is_multicast or addr.is_loopback or addr.is_link_local:
            return None, f'not a peer address: {ip}'
        out.append(ip)
    out = list(dict.fromkeys(out))
    if len(out) > _TARGETS_MAX:
        return None, f'at most {_TARGETS_MAX} peers can be probed'
    return out, None


def _vnet_mtu(raw):
    if raw in (None, ''):
        return 1500, None
    # true is no MTU, and 1500.5 or Infinity (which JSON lets through) none either
    if isinstance(raw, bool) or (isinstance(raw, float) and not raw.is_integer()):
        return None, 'vnet_mtu must be a whole number'
    try:
        v = int(raw)
    except (TypeError, ValueError, OverflowError):
        return None, 'vnet_mtu must be a number'
    if not (_MTU_MIN <= v <= _MTU_MAX):
        return None, f'vnet_mtu must be between {_MTU_MIN} and {_MTU_MAX}'
    return v, None


def _body():
    """(dict, err) of the request body: a JSON object, or {} where there is no body."""
    if not (request.get_data(cache=True) or b'').strip():
        return {}, None
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, 'the body must be a JSON object'
    return data, None


# ---------------------------------------------------------------------------
# stored results (per host) and the watch (shared with the standbys)
# ---------------------------------------------------------------------------
def _store(scope, kind, result, by, watch=None):
    """Keeps a result. `watch`: the watch of span `scope` with the baseline this result moved
    on, written in the same transaction, so a Verify keeps both or neither (#1154)."""
    conn = None
    try:
        conn = _kv_conn() if watch is not None else get_db().conn
        conn.execute(f'INSERT OR REPLACE INTO {RESULTS_TABLE} (scope, kind, result, checked_by, checked_at) '
                     'VALUES (?, ?, ?, ?, ?)',
                     (str(scope), kind, json.dumps(result), by or '', datetime.now().isoformat()))
        if watch is not None:
            conn.execute('INSERT OR REPLACE INTO pegaprox_kv (k, v) VALUES (?, ?)',
                         (WATCH_KV + str(scope), json.dumps(watch)))
        conn.commit()
        return True
    except Exception as e:
        if conn is not None:
            try:
                conn.rollback()
            except Exception:
                pass
        logging.warning(f"[MultiSDN] the {kind} result of {scope} was not stored: {type(e).__name__}: {e}")
        return False


def _stored(scope, kind):
    """{'result', 'checked_by', 'checked_at'} or None where nothing is stored."""
    try:
        row = get_db().query_one(f'SELECT result, checked_by, checked_at FROM {RESULTS_TABLE} '
                                 'WHERE scope = ? AND kind = ?', (str(scope), kind))
    except Exception:
        return None
    if not row:
        return None
    try:
        result = json.loads(row['result'] or '{}')
    except (TypeError, ValueError):
        return None
    return {'result': result, 'checked_by': row['checked_by'], 'checked_at': row['checked_at']}


def _forget(scope, kind):
    try:
        get_db().execute(f'DELETE FROM {RESULTS_TABLE} WHERE scope = ? AND kind = ?', (str(scope), kind))
    except Exception:
        pass


def _readable(result, members=None):
    """Whether the caller may read a kept result: it names every cluster it was read from
    ('clusters'), and the caller reaches each of them unconfined. A check of A and B kept
    under A names nodes of B; a verify from before B left the span names them too.
    `members`: the span's members now; a result read with a cluster that is no member any
    more is not the span's, nor one read before a member came, which it never read and
    would pass (MK Dec 2026, #1154)."""
    scope = (result or {}).get('scope')
    if not isinstance(scope, list) or not scope:
        return False
    if members is not None and set(scope) != set(members):
        return False
    return _caller_can_access_all(scope)


def _kv_conn():
    conn = get_db().conn
    conn.execute('CREATE TABLE IF NOT EXISTS pegaprox_kv (k TEXT PRIMARY KEY, v TEXT)')
    return conn


def _watch_read(vid):
    """(the watch of `vid` or None, whether its row could be read at all). A row that is no
    JSON object is no watch; a read the database refused says nothing either way."""
    try:
        row = _kv_conn().execute('SELECT v FROM pegaprox_kv WHERE k = ?', (WATCH_KV + str(vid),)).fetchone()
    except Exception as e:
        logging.warning(f"[MultiSDN] the watch of vnet {vid} could not be read: {type(e).__name__}: {e}")
        return None, False
    try:
        rec = json.loads(row[0]) if row and row[0] else None
    except (TypeError, ValueError):
        rec = None
    if not isinstance(rec, dict):
        return None, True
    # a record from before gen and baseline were kept: a watch all the same
    rec.setdefault('gen', '')
    rec.setdefault('baseline', {})
    return rec, True


def watch_of(vid):
    """The watch of span `vid` while it is watched, else None: {'by', 'at', 'gen', and
    'baseline' {cluster id: {node: [the peers it had established when last read]}}}.
    gen is new each time the watch is switched on, so a read from before a Stop is not
    taken for one of the watch that came after it."""
    return _watch_read(vid)[0]


def _set_watch(vid, rec):
    """Writes (None: ends) the watch of `vid`. False where it could not be written."""
    try:
        conn = _kv_conn()
        if rec is None:
            conn.execute('DELETE FROM pegaprox_kv WHERE k = ?', (WATCH_KV + str(vid),))
        else:
            conn.execute('INSERT OR REPLACE INTO pegaprox_kv (k, v) VALUES (?, ?)',
                         (WATCH_KV + str(vid), json.dumps(rec)))
        conn.commit()
        return True
    except Exception as e:
        logging.warning(f"[MultiSDN] the watch of vnet {vid} was not written: {type(e).__name__}: {e}")
        return False


def _watch_shown(w):
    """What the answers say of a watch: who switched it on and when, not its baseline."""
    return {'by': w.get('by'), 'at': w.get('at')} if w else None


def _watched():
    try:
        rows = _kv_conn().execute('SELECT k FROM pegaprox_kv WHERE k LIKE ?', (WATCH_KV + '%',)).fetchall()
    except Exception:
        return []
    return sorted(r[0][len(WATCH_KV):] for r in rows if r and r[0])


def keep_prereqs(results, errors, by):
    """Keeps the answer of POST /api/multi-sdn/prerequisites per cluster, for the runbook of
    a span built on them, and audits the check (an SSH read of every node). Never raises:
    the check answers whatever happens here."""
    try:
        per = {}
        for check in results or []:
            per.setdefault(check.get('cluster_id'), []).append(check)
        kept = []
        for cid, checks in per.items():
            if cid and _store(cid, 'prereq', {'nodes': checks, 'scope': [cid]}, by):
                kept.append(str(cid))
        for err in errors or []:
            if err.get('cluster_id'):
                _store(err['cluster_id'], 'prereq', {'nodes': [], 'error': err.get('reason'),
                                                     'scope': [err['cluster_id']]}, by)
        nodes = sum(len(v) for v in per.values())
        log_audit(by or 'system', 'multi_sdn.prereq_checks',
                  f"Cross-cluster EVPN prerequisite checks: {nodes} node(s) read on {', '.join(kept) or 'no cluster'}"
                  + (f", {len(errors)} cluster(s) not read" if errors else ''))
    except Exception as e:
        logging.debug(f"[MultiSDN] prerequisite results not kept: {e}")


# ---------------------------------------------------------------------------
# the PVE host firewall: would it drop BGP or VXLAN coming in?
# ---------------------------------------------------------------------------
def _on(value, default):
    if value in (None, ''):
        return default
    return str(value).strip().lower() in ('1', 'true', 'yes', 'on')


def _group_names(rules):
    return {str(r.get('action')) for r in rules if str(r.get('type', '')).lower() == 'group'}


def _read_groups(mgr, cfw, names, end=None):
    """Reads the security groups `names` not read yet into cfw['groups'], one cluster's
    _GROUPS_MAX in all, side by side within _GROUP_SHARE (and what is left before `end`).
    One that did not come back is None, which the verdict takes as a rule that may do
    either; one over the cap is not there, which it takes the same way."""
    groups = cfw['groups']
    todo = sorted(n for n in names if n not in groups)[:max(_GROUPS_MAX - len(groups), 0)]
    if not todo:
        return
    left = _GROUP_SHARE if end is None else min(_GROUP_SHARE, end - time.monotonic())
    got = run_per_node({n: (lambda nn: _api_json(mgr, f'cluster/firewall/groups/{quote(nn, safe="")}'))
                        for n in todo}, max_concurrent=_PARALLEL, timeout=max(left, 1), whole=True)
    for name in todo:
        data, gerr = got.get(name) or (None, 'timeout')
        groups[name] = [r for r in (data or []) if isinstance(r, dict)] if not gerr else None


def _cluster_firewall(mgr, end=None):
    """The datacenter part of the host firewall, read once per cluster: its options, its
    rules and the security groups those use. {'error': ...} where a read failed. The groups
    a node's own rules use are read with that node (_firewall_item) into the same map, once
    for the cluster."""
    opts, err = _api_json(mgr, 'cluster/firewall/options')
    if err:
        return {'error': f'datacenter firewall options: {err}'}
    opts = opts if isinstance(opts, dict) else {}
    if not _on(opts.get('enable'), False):
        return {'options': opts, 'rules': [], 'groups': {}}
    rules, err = _api_json(mgr, 'cluster/firewall/rules')
    if err:
        return {'error': f'datacenter firewall rules: {err}'}
    rules = [r for r in (rules or []) if isinstance(r, dict)]
    cfw = {'options': opts, 'rules': rules, 'groups': {}, 'lock': threading.Lock()}
    _read_groups(mgr, cfw, _group_names(rules), end)
    return cfw


def _ports(spec):
    """The ports of a dport field as (low, high) ranges, or None where a part is not a
    number or range (a service name other than bgp)."""
    out = []
    for part in str(spec).replace(' ', '').split(','):
        if not part:
            continue
        if part.lower() == 'bgp':
            out.append((179, 179))
            continue
        lo, _, hi = part.partition(':')
        if not lo.isdigit() or (hi and not hi.isdigit()):
            return None
        out.append((int(lo), int(hi or lo)))
    return out


def _in_source(spec, peers):
    """'yes' when every peer is inside the plain addresses and networks of a source field,
    'no' when none is, 'maybe' otherwise (an IP set, an alias, a negation, some peers)."""
    if not peers:
        return 'maybe'
    nets = []
    for part in str(spec).replace(' ', '').split(','):
        try:
            nets.append(ipaddress.ip_network(part, strict=False))
        except ValueError:
            return 'maybe'
    inside = [p for p in peers if any(ipaddress.ip_address(p) in n for n in nets
                                      if n.version == ipaddress.ip_address(p).version)]
    if len(inside) == len(peers):
        return 'yes'
    return 'no' if not inside else 'maybe'


def _rule_hit(rule, proto, port, peers):
    """Whether an IN rule takes this traffic: 'yes', 'no' or 'maybe' where it depends on
    what we cannot match here (an interface, a destination, an IP set)."""
    if str(rule.get('type', '')).lower() != 'in' or not _on(rule.get('enable'), True):
        return 'no'
    macro = str(rule.get('macro') or '')
    if macro:
        if not (macro.upper() == 'BGP' and (proto, port) == ('tcp', 179)):
            return 'no'
    else:
        rp = str(rule.get('proto') or '').lower()
        if rp and rp not in (proto, {'tcp': '6', 'udp': '17'}[proto]):
            return 'no'
        if rule.get('dport') not in (None, ''):
            ranges = _ports(rule['dport'])
            if ranges is None:
                return 'maybe'
            if not any(lo <= port <= hi for lo, hi in ranges):
                return 'no'
    hit = 'yes'
    if rule.get('source') not in (None, ''):
        hit = _in_source(rule['source'], peers)
        if hit == 'no':
            return 'no'
    # a source port: BGP and VXLAN pick theirs, so whether it matches is not known here
    if any(rule.get(k) not in (None, '') for k in ('iface', 'dest', 'sport')):
        hit = 'maybe'
    return hit


def _expanded(rules, groups, where):
    """(rule, where) in the order the host chain has them, security groups in place."""
    for r in rules:
        if str(r.get('type', '')).lower() == 'group':
            if not _on(r.get('enable'), True):
                continue
            name = str(r.get('action'))
            got = groups.get(name)
            if got is None:
                # a group we could not read: it may take the traffic either way
                yield {'type': 'in', 'action': '?', 'enable': 1, 'iface': 'x'}, f'group {name}'
                continue
            for g in got:
                g = dict(g)
                if r.get('iface'):
                    g['iface'] = r['iface']
                yield g, f'group {name}'
        else:
            yield r, where


def _verdict(chain, policy, proto, port, peers):
    """(status, detail) of the host firewall for `proto`/`port` coming in from `peers`."""
    what = f'{proto.upper()} {port}'
    maybe_accept, maybe_drop = [], []
    for rule, where in chain:
        hit = _rule_hit(rule, proto, port, peers)
        if hit == 'no':
            continue
        action = str(rule.get('action') or '').upper()
        pos = rule.get('pos')
        label = f'{where} rule {pos}' if pos not in (None, '') else f'{where} rule'
        if hit == 'yes' and action == 'ACCEPT':
            if maybe_drop:
                return 'warn', (f'{label} accepts {what}, but {", ".join(maybe_drop)} before it may '
                                'drop it (an interface, a destination, a source port or an IP set)')
            return 'ok', f'{label} accepts {what}'
        if hit == 'yes' and action in ('DROP', 'REJECT'):
            if maybe_accept:
                return 'warn', (f'{label} {action.lower()}s {what}; only {", ".join(maybe_accept)} '
                                'before it may accept it')
            return 'fail', f'{label} {action.lower()}s {what}'
        if action == '?':
            # a security group that could not be read may do either
            maybe_accept.append(label)
            maybe_drop.append(label)
        else:
            (maybe_accept if action == 'ACCEPT' else maybe_drop).append(label)
    if policy == 'ACCEPT':
        if maybe_drop:
            return 'warn', f'the input policy accepts {what}, {", ".join(maybe_drop)} may drop it'
        return 'ok', f'the input policy accepts {what}'
    if maybe_accept:
        return 'warn', (f'only {", ".join(maybe_accept)} may accept {what} (it depends on an interface, '
                        f'a destination, a source port or an IP set); everything else meets the input policy {policy}')
    return 'fail', f'no rule accepts {what} and the input policy is {policy}'


_FW_LABEL = 'PVE firewall lets BGP and VXLAN in'
_FW_FIX = ('Add IN ACCEPT rules for TCP 179 (or the BGP macro) and UDP 4789 from the peers, '
           'in Datacenter > Firewall or in a security group used there')


def _firewall_item(mgr, node, cfw, peers, end=None):
    if cfw.get('error'):
        return _item('firewall', _FW_LABEL, 'unknown', cfw['error'], _FW_FIX)
    if not _on(cfw['options'].get('enable'), False):
        return _item('firewall', _FW_LABEL, 'ok', 'the datacenter firewall is off')
    nopts, err = _api_json(mgr, f'nodes/{quote(node, safe="")}/firewall/options')
    if err:
        return _item('firewall', _FW_LABEL, 'unknown', f'host firewall options: {err}', _FW_FIX)
    if not _on((nopts or {}).get('enable'), True):
        return _item('firewall', _FW_LABEL, 'ok', 'the host firewall of this node is off')
    nrules, err = _api_json(mgr, f'nodes/{quote(node, safe="")}/firewall/rules')
    if err:
        return _item('firewall', _FW_LABEL, 'unknown', f'host firewall rules: {err}', _FW_FIX)
    policy = str(cfw['options'].get('policy_in') or 'DROP').upper()
    host = [r for r in (nrules or []) if isinstance(r, dict)]
    # a group only this node's rules use is read here, into the cluster's map: the other
    # nodes wait for it under the lock and find it there, so it is read once (#1154)
    if _group_names(host) - set(cfw['groups']):
        with cfw['lock']:
            _read_groups(mgr, cfw, _group_names(host), end)
    found = []
    for proto, port in (('tcp', 179), ('udp', 4789)):
        # the host rules come first in the host chain, the datacenter rules after them
        chain = list(_expanded(host, cfw['groups'], 'host')) + list(_expanded(cfw['rules'], cfw['groups'], 'datacenter'))
        found.append(_verdict(chain, policy, proto, port, peers))
    order = {'fail': 0, 'warn': 1, 'unknown': 2, 'ok': 3}
    status = min((s for s, _ in found), key=order.get)
    return _item('firewall', _FW_LABEL, status, '; '.join(d for _, d in found),
                 '' if status == 'ok' else _FW_FIX)


# ---------------------------------------------------------------------------
# the underlay: ping, TCP 179, UDP 4789 and the MTU from every node to every peer
# ---------------------------------------------------------------------------
# Targets arrive as "<ip> <ping payload>" lines, the addresses checked by ipaddress, so
# nothing of the caller's reaches the shell as text. The node's own addresses are left out
# (the skip lines go round the pipe on fd 3). xargs runs the probes with stdin on /dev/null:
# none of them can read the rest of this script off bash -s. LC_ALL=C: the probe reads the
# "refused" of bash's error text, which a German node would say in German.
_UNDERLAY_SCRIPT = r'''
export LC_ALL=C
exec 3>&1
me=" $(ip -o addr show 2>/dev/null | awk '{split($4, a, "/"); printf "%s ", a[1]}')"
for a in $me; do echo "self $a"; done
probe() {
  ip=$1; size=$2
  p=0; ping -n -c 1 -W 1 -q "$ip" >/dev/null 2>&1 && p=1
  d=-
  if [ "$p" = 1 ]; then d=0; ping -n -c 1 -W 1 -q -M do -s "$size" "$ip" >/dev/null 2>&1 && d=1; fi
  r=$(timeout 2 bash -c 'exec 3<>"/dev/tcp/$0/179"' "$ip" 2>&1); c=$?
  case "$c" in
    0) tc=open ;;
    124) tc=timeout ;;
    *) case "$r" in *refused*) tc=refused ;; *nreachable*|*"No route"*) tc=noroute ;; *) tc=error ;; esac ;;
  esac
  u=$(perl -MIO::Socket::IP -e '
    my $s = IO::Socket::IP->new(PeerHost => $ARGV[0], PeerPort => 4789, Proto => "udp") or do { print "error"; exit };
    $s->send("x") or do { print "error"; exit };
    my $r = ""; vec($r, fileno($s), 1) = 1;
    if (select($r, undef, undef, 1.5) > 0) {
      my $b; if (defined $s->recv($b, 64)) { print "answer" } elsif ($!{ECONNREFUSED}) { print "refused" } else { print "error" }
    } else { print "silent" }' "$ip" 2>/dev/null)
  rt=$(ip -o route get "$ip" 2>/dev/null)
  dev=$(printf '%s\n' "$rt" | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -n 1)
  src=$(printf '%s\n' "$rt" | sed -n 's/.* src \([^ ]*\).*/\1/p' | head -n 1)
  m=-; [ -n "$dev" ] && m=$(cat "/sys/class/net/$dev/mtu" 2>/dev/null || echo -)
  echo "t $ip ping=$p df=$d tcp=$tc udp=${u:-error} dev=${dev:--} src=${src:--} mtu=$m"
}
export -f probe
while read -r ip size; do
  case "$me" in *" $ip "*) echo "skip $ip" >&3 ;; *) echo "$ip $size" ;; esac
done <<'PEERS' | xargs -r -n 2 -P __PARALLEL__ bash -c 'probe "$0" "$1"'
__TARGETS__
PEERS
exit 0
'''


def _needed_mtu(ip, vnet_mtu):
    return vnet_mtu + _VXLAN_OVERHEAD[_ip_version(ip)]


def underlay_script(targets, vnet_mtu):
    """The node script for these peers: each with the ping payload that makes a packet of
    the underlay MTU a vNet MTU of `vnet_mtu` needs. 32 probes side by side, more for a long
    list (64 at the most) so a node is through in about three rounds: a peer that answers
    nothing holds its slot about 4.5 s."""
    lines = []
    for ip in targets:
        canon = _canon_ip(ip)
        if canon is None:
            continue
        lines.append(f'{canon} {_needed_mtu(canon, vnet_mtu) - _PING_HEADERS[_ip_version(canon)]}')
    side = max(_ON_NODE, min(_ON_NODE_MAX, -(-len(lines) // 3)))
    return (_UNDERLAY_SCRIPT.replace('__PARALLEL__', str(side))
            .replace('__TARGETS__', '\n'.join(lines)).strip() + '\n')


def _parse_underlay(raw, targets):
    """(own addresses, skipped, {target: row}) of the script's output. Only rows of the
    targets asked for count."""
    wanted = set(targets)
    me, skipped, rows = set(), set(), {}
    for line in (raw or '').splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        ip = _canon_ip(parts[1])
        if ip is None:
            continue
        if parts[0] == 'self':
            me.add(ip)
        elif parts[0] == 'skip' and ip in wanted:
            skipped.add(ip)
        elif parts[0] == 't' and ip in wanted:
            row = {'ip': ip}
            for kv in parts[2:]:
                k, _, v = kv.partition('=')
                if k in ('ping', 'df', 'tcp', 'udp', 'dev', 'src', 'mtu'):
                    row[k] = v[:64]
            rows[ip] = row
    return me, skipped, rows


_REACH = 'Underlay reachability (ping to every peer)'
_BGP = 'TCP 179 (BGP) to every peer'
_VXLAN = 'UDP 4789 (VXLAN) to every peer'


def _mtu_label(vnet_mtu):
    return f'Underlay MTU for a vNet MTU of {vnet_mtu}'


def _probe_unknown(why, vnet_mtu):
    return [_item('reach', _REACH, 'unknown', why), _item('bgp_port', _BGP, 'unknown', why),
            _item('vxlan_port', _VXLAN, 'unknown', why), _item('mtu', _mtu_label(vnet_mtu), 'unknown', why)]


def _unknown_underlay(node, why, vnet_mtu, fw=None, planned=0):
    items = _probe_unknown(why, vnet_mtu) + [fw or _item('firewall', _FW_LABEL, 'unknown', why)]
    return {'node': node, 'items': items, 'problems': [], 'self': [], 'error': why,
            'planned': planned, 'probed': 0}


_ADDR_LABEL = 'Probed by the other nodes'
_NO_ADDRESS = 'no address'
_OVER_LIMIT = f'over the limit of {_TARGETS_MAX} targets'


def _unprobed_item(why=_NO_ADDRESS):
    """For an online node nobody probed: with the peers left empty its address is the
    target, and PegaProx found none, or it came after the first _TARGETS_MAX. Said, never
    passed over (#1154)."""
    if why == _NO_ADDRESS:
        return _item('address', _ADDR_LABEL, 'warn',
                     'not probed: PegaProx found no address for this node, so no other node probed it',
                     'Enter the peers (the underlay address of every node), or run the checks again once '
                     'PegaProx can read the address of this node')
    return _item('address', _ADDR_LABEL, 'warn',
                 f'not probed: the address of this node is {why}, so no other node probed it',
                 f'Check fewer clusters at once, or enter the peers (at most {_TARGETS_MAX})')


def _missing_note(missing):
    """'; 2 nodes not probed: no address (A/pve7, B/pve9)' of `missing` [(label, why)], one
    part for each reason."""
    out = ''
    for why in dict.fromkeys(w for _label, w in missing or ()):
        labels = [label for label, w in missing if w == why]
        shown = ', '.join(labels[:4]) + (f' and {len(labels) - 4} more' if len(labels) > 4 else '')
        out += f"; {len(labels)} node{'s' if len(labels) != 1 else ''} not probed: {why} ({shown})"
    return out


def underlay_items(raw, targets, vnet_mtu, labels, cut_off=False, missing=(), note=''):
    """The four probe items of one node from its script output, the rows per peer, its own
    addresses among the targets and (planned, probed) counts. `missing`: (label, why) of
    the online nodes no target stands for (no address found, or one past the limit of
    targets), which keep every item from a pass; `note`: said after the reachability count
    (the share of a node when the pairs are shared)."""
    me, skipped, rows = _parse_underlay(raw, targets)
    own = [t for t in targets if t in me or t in skipped]
    todo = [t for t in targets if t not in own]
    probed = [t for t in todo if t in rows]
    lost = [t for t in todo if t not in rows]
    lost_note = (f'; {len(lost)} not probed before the time limit of the node' if cut_off
                 else f'; {len(lost)} not probed') if lost else ''
    missing = list(missing or [])
    lost_note += _missing_note(missing)
    # what was not probed for want of an address keeps an item from a pass as a lost peer does
    lost = lost + missing
    counts = (len(todo), len(probed))
    if not todo:
        why = 'no peer to probe besides this node itself' + _missing_note(missing)
        return _probe_unknown(why, vnet_mtu), [], own, counts

    # reachability
    silent = [t for t in probed if rows[t].get('ping') != '1']
    if silent:
        reach = _item('reach', _REACH, 'fail', f'no answer to a ping from {_names(silent, labels)}{lost_note}',
                      'Check the route to these peers (ip route get <peer> on this node): the peers must be '
                      'the addresses of the underlay network, and every node must reach every peer')
    else:
        reach = _item('reach', _REACH, _partial(probed, lost),
                      f'{len(probed)} of {len(todo)} peers answer{note}{lost_note}')

    # TCP 179: refused means the path is open and nothing listens yet
    dropped = [t for t in probed if rows[t].get('tcp') == 'timeout']
    noroute = [t for t in probed if rows[t].get('tcp') == 'noroute']
    opened = [t for t in probed if rows[t].get('tcp') == 'open']
    refused = [t for t in probed if rows[t].get('tcp') == 'refused']
    odd = [t for t in probed if t not in dropped + noroute + opened + refused]
    bgp_fix = ('Let TCP 179 through between the nodes: in the PVE firewall (see its item) and in every '
               'firewall between the sites')
    if dropped or noroute:
        parts = []
        if dropped:
            parts.append(f'no answer on TCP 179 from {_names(dropped, labels)} (dropped on the way)')
        if noroute:
            parts.append(f'no route to {_names(noroute, labels)}')
        bgp = _item('bgp_port', _BGP, 'fail', '; '.join(parts) + lost_note, bgp_fix)
    else:
        detail = f'{len(opened)} answer as BGP speakers, {len(refused)} refuse (nothing listens yet, as before the apply)'
        if odd:
            detail += f'; {_names(odd, labels)} could not be probed'
        bgp = _item('bgp_port', _BGP, _partial(opened + refused, lost + odd), detail + lost_note)

    # UDP 4789: a port unreachable back means the path is open; silence can be either
    answered = [t for t in probed if rows[t].get('udp') in ('refused', 'answer')]
    quiet = [t for t in probed if rows[t].get('udp') == 'silent']
    failed = [t for t in probed if t not in answered + quiet]
    if quiet:
        vx = _item('vxlan_port', _VXLAN, 'warn',
                   f'no answer from {_names(quiet, labels)}: VXLAN may listen there already, something may '
                   f'drop UDP 4789 on the way, or the ICMP answer may not come back{lost_note}',
                   'Silence does not tell which way it is: before the apply nothing listens on UDP 4789, so the '
                   'peer should answer with an ICMP port unreachable. Let UDP 4789 through toward the peers and '
                   'ICMP back from them, in the PVE firewall (see its item) and in every firewall between the sites')
    else:
        detail = f'{len(answered)} of {len(todo)} peers let UDP 4789 through'
        if failed:
            detail += f'; {_names(failed, labels)} could not be probed'
        vx = _item('vxlan_port', _VXLAN, _partial(answered, lost + failed), detail + lost_note)

    # MTU: the interface toward each peer and a don't-fragment ping of the full size
    def _mtu(t):
        try:
            return int(rows[t].get('mtu'))
        except (TypeError, ValueError):
            return None
    small = [t for t in probed if _mtu(t) and _mtu(t) < _needed_mtu(t, vnet_mtu)]
    df_lost = [t for t in probed if rows[t].get('df') == '0' and t not in small]
    carried = [t for t in probed if rows[t].get('df') == '1' and t not in small]
    untested = [t for t in probed if t not in small + df_lost + carried]
    need = max(_needed_mtu(t, vnet_mtu) for t in todo)
    # the largest vNet MTU every interface seen here would carry
    seen = [_mtu(t) - _VXLAN_OVERHEAD[_ip_version(t)] for t in probed if _mtu(t)]
    fits = min(seen) if seen else None
    if small or df_lost:
        parts = []
        if small:
            devs = sorted({f"{rows[t].get('dev')} ({_mtu(t)})" for t in small})
            parts.append(f'the interface toward {_names(small, labels)} has a smaller MTU: {", ".join(devs)}')
        if df_lost:
            parts.append(f'the path to {_names(df_lost, labels)} does not carry {need} bytes unfragmented')
        fix = (f'Raise the MTU of the underlay to {need} or more on every node and on every link between the '
               f'sites (9000 is common)')
        if fits and fits >= _MTU_MIN:
            fix += f', or keep the vNet at {fits}: the zone MTU, and the guest NICs with mtu=1 (the bridge MTU)'
        mtu = _item('mtu', _mtu_label(vnet_mtu), 'fail', '; '.join(parts) + lost_note, fix)
    else:
        detail = f'the path to {len(carried)} of {len(todo)} peers carries {need} bytes (VXLAN adds 50 bytes over IPv4, 70 over IPv6)'
        if untested:
            detail += f'; not tested toward {_names(untested, labels)} (no ping answer)'
        mtu = _item('mtu', _mtu_label(vnet_mtu), _partial(carried, lost + untested), detail + lost_note)
    # MK Dec 2026 - a peer whose TCP or UDP probe could not run came back, but was not
    # probed: the ready count goes by these numbers, as the items say "could not be probed"
    counts = (len(todo), len([t for t in probed if t not in odd and t not in failed]))

    # the peers with something to say, not all of them: 200 nodes times 200 peers is too
    # much to hand out and keep for every check
    view = []
    for t in todo:
        r = rows.get(t)
        clean = r and r.get('ping') == '1' and r.get('df') == '1' and r.get('tcp') in ('open', 'refused') \
            and r.get('udp') in ('refused', 'answer') and t not in small
        if clean:
            continue
        r = dict(r or {'ip': t, 'missing': True})
        r['label'] = labels.get(t, '')
        view.append(r)
    return [reach, bgp, vx, mtu], view, own, counts


def plan_targets(probers, targets):
    """({prober: [the targets it probes]}, {prober: (ring targets it probes, other ring
    nodes)}) of the probing nodes [(key, its own address or None)], in a stable order.

    Up to _FULL_MESH targets every node probes all of them, so each pair of nodes is
    probed both ways. Above that, the targets that are the address of a probing node form
    a ring and share the pairs round robin: of two such nodes one probes the other, so each
    pair is probed once and a node of 200 probes about 100. A target that is no probing
    node's address is probed by every node, and a node whose address is no target probes
    every target: nobody probes those pairs from the other end. The second map is empty
    where nothing is shared."""
    targets = list(targets)
    if len(targets) <= _FULL_MESH:
        return {key: targets for key, _own in probers}, {}
    owner = {}
    for key, own in probers:
        if own and own not in owner:
            owner[own] = key
    ring = [t for t in targets if t in owner]
    if len(ring) < 2:
        return {key: targets for key, _own in probers}, {}
    at = {t: i for i, t in enumerate(ring)}
    size, half = len(ring), (len(ring) - 1) // 2
    plan, shared = {}, {}
    for key, own in probers:
        i = at.get(own) if own and owner.get(own) == key else None
        if i is None:
            plan[key] = targets
            continue
        mine = {ring[(i + d) % size] for d in range(1, half + 1)}
        if size % 2 == 0 and i < size // 2:
            # with an even ring the node straight across is the lower one's
            mine.add(ring[i + size // 2])
        plan[key] = [t for t in targets if t in mine or t not in at]
        shared[key] = (len(mine), size - 1)
    return plan, shared


def _firewall_safe(mgr, node, cfw, peers, end=None):
    try:
        return _firewall_item(mgr, node, cfw, peers, end)
    except Exception as e:
        return _item('firewall', _FW_LABEL, 'unknown', f'error: {str(e)[:120] or type(e).__name__}', _FW_FIX)


def _underlay_node(mgr, node, share, vnet_mtu, labels, end, planned, missing=(), note=''):
    """The four probe items of one node from one SSH command. Its script is ended in time
    for the answer to come back before `end`; with too little time left it does not start."""
    try:
        why = _blocked(mgr, node)
        limit = min(_SCRIPT_LIMIT, int(end - time.monotonic()) - _SSH_SLACK)
        if not why and limit < _SCRIPT_MIN:
            why = 'not probed: the time of the check ran out before this node had its turn'
        if why:
            return _unknown_underlay(node, why, vnet_mtu, planned=planned)
        code, out, err = _node_read(mgr, node, underlay_script(share, vnet_mtu), limit)
        if code not in (0, 124) and not (out or '').strip():
            return _unknown_underlay(node, (err or f'exit {code}')[:200], vnet_mtu, planned=planned)
        items, view, own, (todo, probed) = underlay_items(out, share, vnet_mtu, labels, cut_off=(code == 124),
                                                          missing=missing, note=note)
        # MK Dec 2026 - left_out: the online nodes no target stood for, which this node never
        # probed. Its warnings say so in words; the ready count goes by the number (#1154)
        return {'node': node, 'items': items, 'problems': view, 'self': own, 'error': None,
                'planned': todo, 'probed': probed, 'left_out': len(missing or ())}
    except Exception as e:
        logging.warning(f"[MultiSDN] underlay check of {node} failed: {e}")
        return _unknown_underlay(node, f'error: {str(e)[:160] or type(e).__name__}', vnet_mtu, planned=planned)


def _probe_underlay_node(mgr, node, share, vnet_mtu, labels, cfw, fw_peers, end, planned, missing=(), note=''):
    """One node's underlay checks: its host firewall over the API beside its SSH command,
    so the node takes the longer of the two and not both (_NODE_BUDGET), and never past
    `end`. What came back in time is kept, the rest is unknown."""
    left = min(_NODE_BUDGET, end - time.monotonic())
    got = run_per_node({
        'firewall': lambda _k: _firewall_safe(mgr, node, cfw, fw_peers, end),
        'probe': lambda _k: _underlay_node(mgr, node, share, vnet_mtu, labels, end, planned, missing, note),
    }, max_concurrent=2, timeout=max(left, 1), whole=True)
    fw = got.get('firewall') or _item('firewall', _FW_LABEL, 'unknown', 'timeout', _FW_FIX)
    check = got.get('probe')
    if check is None:
        return _unknown_underlay(node, 'timeout', vnet_mtu, fw, planned=planned)
    check['items'] = check['items'][:4] + [fw]
    return check


def _underlay_cluster(mgr, cid, plan, targets, vnet_mtu, labels, end, own_of, unprobed, shared):
    """(node map, {node: check}) of one member, or why there is none."""
    try:
        node_map, online = _online_nodes(mgr)
        if not online or end - time.monotonic() <= 0:
            return node_map, {}
        cfw = _cluster_firewall(mgr, end)
        left = end - time.monotonic()
        if left <= 0:
            return node_map, {}

        def _one(n):
            key = (cid, n)
            share = plan.get(key, targets)
            missing = [v for k, v in unprobed.items() if k != key]
            note = ''
            if key in shared:
                k, others = shared[key]
                note = f' (the pairs are shared: this node probes {k} of the {others} other nodes, the others probe it)'
            return _probe_underlay_node(mgr, n, share, vnet_mtu, labels, cfw, targets, end,
                                        _planned(share, own_of.get(key)), missing, note)
        return node_map, run_per_node({n: _one for n in online}, max_concurrent=_parallel(len(online)),
                                      timeout=left, whole=True)
    except Exception as e:
        logging.warning(f"[MultiSDN] underlay check of a cluster failed: {e}")
        return f'error: {str(e)[:160] or type(e).__name__}'


def _planned(share, own):
    """The probes a node is to make: its share without the address PegaProx reaches it on."""
    return len([t for t in share if t != own])


def _addresses(members, end):
    """{cluster id: {node: address}} of the online nodes: what PegaProx reaches them on."""
    def _one(cid):
        mgr = members[cid]
        _map, online = _online_nodes(mgr)
        left = end - time.monotonic()
        if not online or left <= 0:
            return {}
        got = run_per_node({n: (lambda nn: _node_address(mgr, nn)) for n in online},
                           max_concurrent=_parallel(len(online)), timeout=left, whole=True)
        return {n: ip for n, ip in (got or {}).items() if ip and _canon_ip(ip)}
    if not members:
        return {}
    out = run_per_node({cid: _one for cid in members}, max_concurrent=_CLUSTERS,
                       timeout=max(end - time.monotonic(), 1) + 2, whole=True)
    return {cid: v for cid, v in (out or {}).items() if isinstance(v, dict)}


@bp.route('/api/multi-sdn/underlay-checks', methods=['POST'])
@require_auth(perms=['sdn.manage', 'admin.settings'])
def check_underlay():
    """Underlay checks of a planned cross-cluster EVPN span, node to node (#1154).

    Body, a JSON object: cluster_ids (1 to 50), peers (the EVPN peer addresses, a list or
    the form's comma-separated string, no loopback, multicast, link-local or scoped address;
    empty: the addresses PegaProx reaches the online nodes on, the first 256), vnet_mtu (a
    whole number from 1280 to 9216, default 1500).

    Every online node of every cluster probes every peer except its own addresses, over one
    read-only SSH command: a ping, TCP 179 (open, refused or no answer), one UDP datagram to
    4789 (a port unreachable back, or silence) and a don't-fragment ping at the size a vNet
    frame of vnet_mtu has with VXLAN around it (50 bytes more over IPv4, 70 over IPv6). The
    host firewall of each node is read over the API beside it: whether its rules and input
    policy let TCP 179 and UDP 4789 in. Above 64 targets the pairs of nodes are shared: of
    two nodes whose addresses are targets one probes the other, each pair once.

    Nodes of a cluster go side by side, 8 and up to 40 for a big cluster (about five rounds),
    8 clusters at once, 90 s for all; a node late in the queue gets a shorter script limit,
    and one with too little time left is not started. A node or peer that could not be
    probed is unknown or a warning, never passed. With the peers empty, an online node
    without an address, or with one past the first 256, gets the warning item `address` and
    every other node a warning that it was not probed (and, where it ran its probes, the
    count `left_out`). The answer per node has the items reach, bgp_port, vxlan_port, mtu
    and firewall, each with a fix hint, `planned` and `probed` counts, and in `problems`
    the rows of the peers something was wrong with;
    `coverage` sums up {shared, planned, probed, not_probed, no_address, over_limit}. The
    result is kept per cluster for the runbook, readable by who reaches every cluster of
    the check. Audited. Needs sdn.manage and admin.settings, and every cluster unconfined,
    as the prerequisite check.
    """
    data, err = _body()
    if err:
        return jsonify({'error': err}), 400
    cluster_ids, err = _cluster_ids(data.get('cluster_ids'))
    if err:
        return jsonify({'error': err}), 400
    peers, err = _peer_list(data.get('peers'))
    if err:
        return jsonify({'error': err}), 400
    vnet_mtu, err = _vnet_mtu(data.get('vnet_mtu'))
    if err:
        return jsonify({'error': err}), 400
    # host-level probes and node addresses, not for a caller confined to some guests
    deny = _require_members_access(cluster_ids, mutating=True)
    if deny:
        return deny

    errors, members = [], {}
    for cid in cluster_ids:
        mgr, reason = _resolve_member(cid)
        if reason:
            errors.append({'cluster_id': cid, 'reason': reason})
        else:
            members[cid] = mgr
    end = time.monotonic() + _DEADLINE
    addresses = _addresses(members, time.monotonic() + _ADDRESS_SHARE)
    labels = {}
    for cid, nodes in addresses.items():
        for node, ip in nodes.items():
            labels.setdefault(_canon_ip(ip), f'{_cluster_name(members[cid], cid)}/{node}')
    source = 'peers' if peers else 'node_addresses'
    targets = peers or list(dict.fromkeys(_canon_ip(ip) for c in cluster_ids
                                          for ip in (addresses.get(c) or {}).values()))
    # MK Dec 2026 - the node addresses past the limit are no target: their nodes are told
    # apart below like those without an address, never left out unsaid (#1154)
    capped = len(targets) > _TARGETS_MAX
    over = set(targets[_TARGETS_MAX:])
    targets = targets[:_TARGETS_MAX]

    # who probes what. An online node no target stands for (no address, or one past the
    # limit) when the peers come from the node addresses: every other node says so, and so
    # does its own row
    probers, own_of, unprobed = [], {}, {}
    for cid, mgr in members.items():
        for n in _online_nodes(mgr)[1]:
            own = _canon_ip((addresses.get(cid) or {}).get(n) or '')
            probers.append(((cid, n), own))
            own_of[(cid, n)] = own
            if source == 'node_addresses' and (not own or own in over):
                unprobed[(cid, n)] = (f'{_cluster_name(mgr, cid)}/{n}', _OVER_LIMIT if own else _NO_ADDRESS)
    plan, shared = plan_targets(probers, targets)

    probes = run_per_node({cid: (lambda c: _underlay_cluster(members[c], c, plan, targets, vnet_mtu, labels, end,
                                                             own_of, unprobed, shared))
                           for cid in members},
                          max_concurrent=_CLUSTERS, timeout=max(end - time.monotonic(), 1) + 5,
                          whole=True) if members and targets else {}

    def _left_out(why, cid=None):
        return sorted(label for k, (label, w) in unprobed.items() if w == why and (cid is None or k[0] == cid))

    def _coverage(rows, lost=0, cid=None):
        planned = sum(int(c.get('planned') or 0) for c in rows) + lost
        done = sum(int(c.get('probed') or 0) for c in rows)
        return {'shared': bool(shared), 'planned': planned, 'probed': done, 'not_probed': planned - done,
                'no_address': _left_out(_NO_ADDRESS, cid), 'over_limit': _left_out(_OVER_LIMIT, cid)}

    # a result kept under one cluster names the nodes and addresses of every cluster of the
    # check (the labels of the peers): it is read back only by who reaches them all (_readable)
    scope = list(members) or list(cluster_ids)
    user = _caller()
    checks, lost_all = [], 0
    for cid, mgr in members.items():
        got = probes.get(cid)
        if targets and not isinstance(got, tuple):
            errors.append({'cluster_id': cid, 'reason': got or 'timeout'})
            lost = sum(_planned(plan.get((cid, n), targets), own_of.get((cid, n))) for n in _online_nodes(mgr)[1])
            lost_all += lost
            _store(cid, 'underlay', {'nodes': [], 'error': got or 'timeout', 'targets': targets,
                                     'source': source, 'vnet_mtu': vnet_mtu, 'scope': scope,
                                     'coverage': _coverage([], lost, cid)}, user)
            continue
        node_map, probed = got if isinstance(got, tuple) else (_online_nodes(mgr)[0], {})
        name = _cluster_name(mgr, cid)
        mine = []
        for node in node_map:
            info = node_map.get(node) or {}
            check = probed.get(node)
            if check is None:
                online = info.get('status') == 'online'
                if not targets:
                    why = 'no peer to probe: enter the peers, or no node address could be found'
                else:
                    why = 'timeout' if online else 'node offline'
                planned = _planned(plan.get((cid, node), targets), own_of.get((cid, node))) if online else 0
                check = _unknown_underlay(node, why, vnet_mtu, planned=planned)
            if (cid, node) in unprobed:
                check['items'].append(_unprobed_item(unprobed[(cid, node)][1]))
            check['cluster_id'] = cid
            check['cluster_name'] = name
            checks.append(check)
            mine.append(check)
        _store(cid, 'underlay', {'nodes': mine, 'targets': targets, 'source': source, 'vnet_mtu': vnet_mtu,
                                 'scope': scope, 'coverage': _coverage(mine, cid=cid)}, user)
    for e in errors:
        if e.get('cluster_id') and e['cluster_id'] not in members:
            _store(e['cluster_id'], 'underlay', {'nodes': [], 'error': e['reason'], 'targets': targets,
                                                 'source': source, 'vnet_mtu': vnet_mtu,
                                                 'scope': [e['cluster_id']]}, user)

    ok = sum(1 for c in checks if all(i['status'] in ('ok', 'warn') for i in c['items']))
    coverage = _coverage(checks, lost_all)
    # every node sent pings, TCP connects and a datagram to the targets: who had them sent
    log_audit(user, 'multi_sdn.underlay_checks',
              f"Cross-cluster EVPN underlay checks from {len(checks)} node(s) of {', '.join(members) or 'no cluster'} "
              f"toward {len(targets)} address(es) from {source.replace('_', ' ')}, vNet MTU {vnet_mtu}: "
              f"{coverage['probed']} of {coverage['planned']} probes made")
    return jsonify({
        'checks': checks,
        'errors': errors,
        'targets': [{'ip': t, 'label': labels.get(t, '')} for t in targets],
        'targets_capped': capped,
        'source': source,
        'vnet_mtu': vnet_mtu,
        'summary': {'nodes_checked': len(checks), 'nodes_ok': ok, 'nodes_with_issues': len(checks) - ok},
        # what was planned and what came back, so a check cut short or a node left out reads
        # as such and never as a pass
        'coverage': coverage,
    })


# ---------------------------------------------------------------------------
# after the apply: BGP sessions and remote VTEPs per node, from vtysh
# ---------------------------------------------------------------------------
_VTYSH_CAP = 262144


def verify_script(vni):
    vni = int(vni)
    # LC_ALL=C: the errors of a node with another locale read as they do everywhere
    return ("export LC_ALL=C\n"
            "echo '@@ addr'; ip -o addr show 2>/dev/null | awk '{split($4, a, \"/\"); print a[1]}'\n"
            f"echo '@@ bgp'; vtysh -c 'show bgp l2vpn evpn summary json' 2>&1 | head -c {_VTYSH_CAP}; echo\n"
            f"echo '@@ vni'; vtysh -c 'show evpn vni {vni} json' 2>&1 | head -c {_VTYSH_CAP}; echo\n"
            "echo '@@ end'\nexit 0\n")


def _sections(raw):
    out, cur = {}, None
    for line in (raw or '').splitlines():
        if line.startswith('@@'):
            cur = line[2:].strip()
            out[cur] = []
        elif cur:
            out[cur].append(line)
    return {k: '\n'.join(v).strip() for k, v in out.items()}


def _vtysh_error(text):
    first = (text or '').strip().splitlines()[0] if (text or '').strip() else 'no output'
    if 'failed to connect' in first or 'Exiting' in first:
        return 'FRR does not run on this node (vtysh found no daemon)'
    if 'not found' in first:
        return 'vtysh is not installed (FRR is missing)'
    return first[:160]


def _peers_of(obj, depth=0):
    if not isinstance(obj, dict) or depth > 2:
        return None
    if isinstance(obj.get('peers'), dict):
        return obj['peers']
    for v in obj.values():
        got = _peers_of(v, depth + 1)
        if got is not None:
            return got
    return None


def parse_bgp_summary(text):
    """({peer: {'state', 'pfx'}}, err) of `show bgp l2vpn evpn summary json`."""
    text = (text or '').strip()
    if not text:
        return None, 'no output from vtysh'
    if not text.startswith('{'):
        if 'No BGP' in text:
            # "% No BGP neighbors found": FRR runs, no session at all
            return {}, None
        return None, _vtysh_error(text)
    try:
        obj = json.loads(text)
    except ValueError:
        return None, 'the BGP summary was cut off or is no JSON'
    peers = _peers_of(obj)
    if peers is None:
        return {}, None
    out = {}
    for key, p in peers.items():
        if not isinstance(p, dict):
            continue
        state = str(p.get('state') or p.get('peerState') or 'unknown')
        try:
            pfx = int(p.get('pfxRcd', p.get('prefixReceivedCount', 0)) or 0)
        except (TypeError, ValueError):
            pfx = 0
        out[_canon_ip(key) or str(key)] = {'state': state[:40], 'pfx': pfx}
    return out, None


def parse_vni(text):
    """({'present', 'vtep', 'remote'}, err) of `show evpn vni <vni> json`."""
    text = (text or '').strip()
    if not text:
        return None, 'no output from vtysh'
    if not text.startswith('{'):
        if 'does not exist' in text:
            return {'present': False, 'vtep': None, 'remote': []}, None
        return None, _vtysh_error(text)
    try:
        obj = json.loads(text)
    except ValueError:
        return None, 'the VNI read was cut off or is no JSON'
    if not obj or 'vni' not in obj:
        return {'present': False, 'vtep': None, 'remote': []}, None
    remote = []
    for v in obj.get('remoteVteps') or []:
        ip = _canon_ip(v.get('ip') if isinstance(v, dict) else v)
        if ip:
            remote.append(ip)
    return {'present': True, 'vtep': _canon_ip(obj.get('vtepIp')) or obj.get('vtepIp'),
            'remote': sorted(set(remote))}, None


def _verify_read(mgr, node, vni):
    """The raw read of one node: its addresses, sessions and VNI, or why there is none."""
    why = _blocked(mgr, node)
    if why:
        return {'node': node, 'read': False, 'error': why}
    code, out, err = _node_read(mgr, node, verify_script(vni), 30)
    if code != 0 and not (out or '').strip():
        return {'node': node, 'read': False, 'error': (err or f'exit {code}')[:200]}
    sec = _sections(out)
    own = sorted({ip for ip in (_canon_ip(x) for x in sec.get('addr', '').split()) if ip})
    sessions, berr = parse_bgp_summary(sec.get('bgp'))
    vinfo, verr = parse_vni(sec.get('vni'))
    return {'node': node, 'read': True, 'own': own, 'sessions': sessions, 'bgp_error': berr,
            'vni': vinfo, 'vni_error': verr}


def _verify_cluster(mgr, vni, end):
    try:
        node_map, online = _online_nodes(mgr)
        left = end - time.monotonic()
        if not online or left <= 0:
            return node_map, {}

        def _one(n):
            from gevent import Timeout
            try:
                with Timeout(45, False):
                    return _verify_read(mgr, n, vni)
                return {'node': n, 'read': False, 'error': 'timeout'}
            except Exception as e:
                return {'node': n, 'read': False, 'error': f'error: {str(e)[:160] or type(e).__name__}'}
        return node_map, run_per_node({n: _one for n in online}, max_concurrent=_parallel(len(online)),
                                      timeout=left, whole=True)
    except Exception as e:
        logging.warning(f"[MultiSDN] verify of a cluster failed: {e}")
        return f'error: {str(e)[:160] or type(e).__name__}'


_BGP_LABEL = 'BGP sessions (l2vpn evpn) established'
_BGP_FIX = ("On the node: vtysh -c 'show bgp l2vpn evpn summary'. A session that stays Active or Connect "
            'does not get TCP 179 through or is not configured on the other side (the underlay checks test both)')
_VNI_LABEL = 'VNI and the VTEPs learned from the other nodes'
_VNI_FIX = ("On the node: vtysh -c 'show evpn vni <vni>'. A missing VNI means the SDN apply has not reached "
            'the node; missing remote VTEPs mean no EVPN routes come in from there')


def _classify(raw, cid, peers, vni, owner, member_names, vteps=None, members=()):
    """The items of one node of member `cid` read. The sessions go by the span's peers (the
    BGP neighbours: every node, or the route reflectors). The remote VTEPs go by what the
    other nodes of the span said their own VTEP of the VNI is (`vteps` {(cluster id, node):
    address}): a route reflector is no VTEP a node misses, and a node that learned only the
    VTEPs of its own cluster is not passed for want of peers to compare with (#1154)."""
    node = raw['node']
    if not raw.get('read'):
        why = raw.get('error') or 'not read'
        return {'node': node, 'status': 'unknown', 'read': False, 'error': why,
                'items': [_item('bgp', _BGP_LABEL, 'unknown', why), _item('vni', _VNI_LABEL, 'unknown', why)],
                'sessions': [], 'established': [], 'vtep': None, 'remote_vteps': []}
    own = set(raw.get('own') or [])
    expected = [p for p in peers if p not in own]
    sessions = raw.get('sessions')

    def _label(ip):
        o = owner.get(ip)
        return f'{member_names.get(o[0], o[0])}/{o[1]}' if o else ''

    if raw.get('bgp_error'):
        bgp = _item('bgp', _BGP_LABEL, 'unknown', raw['bgp_error'], _BGP_FIX)
        rows, established = [], []
    else:
        judged = {p: sessions.get(p) for p in expected} if expected else dict(sessions)
        rows = [{'peer': p, 'label': _label(p), 'state': (s or {}).get('state', 'not configured'),
                 'pfx': (s or {}).get('pfx', 0)} for p, s in sorted(judged.items())]
        established = [r['peer'] for r in rows if r['state'] == 'Established']
        down = [r for r in rows if r['state'] != 'Established']
        routes = sum(r['pfx'] for r in rows if r['state'] == 'Established')
        if not rows:
            bgp = _item('bgp', _BGP_LABEL, 'fail', 'no BGP session of the l2vpn evpn family on this node', _BGP_FIX)
        elif down:
            text = ', '.join(f"{(r['label'] + ' ') if r['label'] else ''}{r['peer']} is {r['state']}" for r in down[:4])
            more = f' and {len(down) - 4} more' if len(down) > 4 else ''
            bgp = _item('bgp', _BGP_LABEL, 'fail',
                        f'{len(established)} of {len(rows)} established; {text}{more}', _BGP_FIX)
        else:
            bgp = _item('bgp', _BGP_LABEL, 'ok', f'{len(rows)} of {len(rows)} established, {routes} EVPN routes received')

    vinfo = raw.get('vni')
    remote = []
    if raw.get('vni_error'):
        vitem = _item('vni', _VNI_LABEL, 'unknown', raw['vni_error'], _VNI_FIX)
    elif not vinfo or not vinfo.get('present'):
        vitem = _item('vni', _VNI_LABEL, 'fail', f'VNI {vni} is not on this node', _VNI_FIX)
    else:
        remote = vinfo.get('remote') or []
        mine = vinfo.get('vtep')
        learned = set(remote)
        others = {k: ip for k, ip in (vteps or {}).items() if k != (cid, node) and ip and ip != mine}
        told = {}
        for (c, _n), ip in others.items():
            told.setdefault(c, set()).add(ip)
        missing = sorted({ip for ip in others.values() if ip not in learned})
        # another member whose VTEPs this node learned none of
        dark = sorted(c for c, ips in told.items() if c != cid and not ips & learned)
        # another member none of whose nodes said its VTEP: not read, or no VNI there
        silent = [c for c in members if c != cid and c not in told]
        base = f"local VTEP {mine or '?'}, {len(remote)} remote VTEPs learned"
        if not others:
            vitem = _item('vni', _VNI_LABEL, 'unknown',
                          base + '; no other node of the span said its VTEP, so there is nothing to compare with',
                          _VNI_FIX)
        elif not remote:
            vitem = _item('vni', _VNI_LABEL, 'fail', base + ', none from the other nodes', _VNI_FIX)
        elif dark:
            vitem = _item('vni', _VNI_LABEL, 'fail',
                          base + '; none from ' + ', '.join(member_names.get(c, c) for c in dark), _VNI_FIX)
        elif missing:
            vitem = _item('vni', _VNI_LABEL, 'warn',
                          base + f'; not from {_names(missing, {ip: _label(ip) for ip in missing})}', _VNI_FIX)
        else:
            vitem = _item('vni', _VNI_LABEL, 'ok', base)
        if silent and others:
            vitem['detail'] += '; nothing known of ' + ', '.join(member_names.get(c, c) for c in silent) + \
                ' to compare with'
            if vitem['status'] == 'ok':
                # not seen is not passed
                vitem['status'], vitem['fix_hint'] = 'unknown', _VNI_FIX
    items = [bgp, vitem]
    status = 'ok' if all(i['status'] == 'ok' for i in items) else (
        'unknown' if all(i['status'] in ('ok', 'unknown') for i in items) else 'issues')
    return {'node': node, 'status': status, 'read': True, 'error': None, 'items': items,
            'sessions': rows, 'established': established, 'vtep': (vinfo or {}).get('vtep'),
            'remote_vteps': [{'ip': ip, 'label': _label(ip)} for ip in remote]}


# Each read of a span is numbered when it starts, in this process: of two reads that settle
# out of order the later one stands (_settle). Another process (a restart, a promoted
# standby) numbers its own, and its first read stands over what it finds.
_BOOT = uuid.uuid4().hex[:12]
_READS = itertools.count(1)


def _started_after(a, b):
    """Whether the read of result `a` began after that of result `b`, both in this process."""
    ra, rb = (a or {}).get('read') or {}, (b or {}).get('read') or {}
    if ra.get('boot') != _BOOT or rb.get('boot') != _BOOT:
        return False
    try:
        return int(ra.get('seq')) > int(rb.get('seq'))
    except (TypeError, ValueError):
        return False


def verify_span(rec):
    """The check after the apply of one span record: every online node of every member,
    read over SSH (vtysh, read-only), 8 per cluster and more for a big one (_parallel), 90 s
    for all. The result names the members it was read from (scope) and when the read
    began (read)."""
    defn = rec.get('desired_state') or {}
    members = list(rec.get('member_clusters') or [])
    mark = {'boot': _BOOT, 'seq': next(_READS)}
    vni = int(defn.get('vni') or rec.get('vni'))
    peers = [p for p in (_canon_ip(x) for x in (defn.get('peers') or [])) if p]
    names, mgrs, out_clusters = {}, {}, []
    for cid in members:
        mgr, reason = _resolve_member(cid)
        if reason:
            out_clusters.append({'cluster_id': cid, 'cluster_name': cid, 'status': 'unknown',
                                 'error': reason, 'nodes': []})
        else:
            mgrs[cid] = mgr
            names[cid] = _cluster_name(mgr, cid)
    end = time.monotonic() + _DEADLINE
    reads = run_per_node({cid: (lambda c: _verify_cluster(mgrs[c], vni, end)) for cid in mgrs},
                         max_concurrent=_CLUSTERS, timeout=_DEADLINE + 5, whole=True) if mgrs else {}
    # which member and node an address belongs to, from what every node said of itself. An
    # address more than one node has (the anycast gateway of a vNet is on all of them) is
    # nobody's. And the VTEP each node has for the VNI, which the others should have learned
    claims, vteps = {}, {}
    for cid in mgrs:
        got = reads.get(cid)
        if isinstance(got, tuple):
            for n, raw in (got[1] or {}).items():
                raw = raw or {}
                for ip in raw.get('own') or []:
                    claims.setdefault(ip, set()).add((cid, n))
                v = raw.get('vni') or {}
                if raw.get('read') and v.get('present') and v.get('vtep'):
                    vteps[(cid, n)] = v['vtep']
    owner = {ip: next(iter(who)) for ip, who in claims.items() if len(who) == 1}
    for cid, mgr in mgrs.items():
        got = reads.get(cid)
        if not isinstance(got, tuple):
            out_clusters.append({'cluster_id': cid, 'cluster_name': names[cid], 'status': 'unknown',
                                 'error': got or 'timeout', 'nodes': []})
            continue
        node_map, raws = got
        nodes = []
        for n in node_map:
            raw = (raws or {}).get(n)
            if raw is None:
                info = node_map.get(n) or {}
                raw = {'node': n, 'read': False,
                       'error': 'node offline' if info.get('status') != 'online' else 'timeout'}
            nodes.append(_classify(raw, cid, peers, vni, owner, names, vteps, members))
        states = {x['status'] for x in nodes}
        status = 'issues' if 'issues' in states else ('unknown' if 'unknown' in states or not nodes else 'ok')
        out_clusters.append({'cluster_id': cid, 'cluster_name': names[cid], 'status': status,
                             'error': None, 'nodes': nodes})
    order = {cid: i for i, cid in enumerate(members)}
    out_clusters.sort(key=lambda c: order.get(c['cluster_id'], 0))
    states = {c['status'] for c in out_clusters}
    every = [n for c in out_clusters for n in c['nodes']]
    return {
        'vnet_id': rec.get('id'), 'name': rec.get('name'), 'vni': vni, 'peers': peers,
        'status': 'issues' if 'issues' in states else ('unknown' if 'unknown' in states or not every else 'ok'),
        'clusters': out_clusters,
        'summary': {'nodes': len(every), 'nodes_ok': sum(1 for n in every if n['status'] == 'ok'),
                    'sessions': sum(len(n['sessions']) for n in every),
                    'established': sum(len(n['established']) for n in every)},
        'scope': members,
        'read': mark,
    }


def _sessions_read(node):
    return bool(node.get('read')) and node['items'][0]['status'] != 'unknown'


def baseline_after(result, prior, members):
    """The watch's baseline after a read, {cluster id: {node: [the peers it had
    established]}}. A node that was read takes what it has up now. A node or a whole member
    that was not read keeps what it had: unknown is not down, and a member out of reach
    for a while still compares once it is back. A member no longer in the span goes, and
    so does a node its cluster, read, no longer lists."""
    members = set(members or [])
    out = {cid: dict(nodes) for cid, nodes in (prior or {}).items()
           if cid in members and isinstance(nodes, dict)}
    for c in result.get('clusters') or []:
        cid = c.get('cluster_id')
        if cid not in members:
            continue
        mine = out.setdefault(cid, {})
        # MK Dec 2026 - a cluster lists one node at the least: none listed is a node list
        # PegaProx could not read, not every node gone (#1154)
        if not c.get('error') and c.get('nodes'):
            listed = {n.get('node') for n in c.get('nodes') or []}
            for n in [n for n in mine if n not in listed]:
                del mine[n]
        for n in c.get('nodes') or []:
            if _sessions_read(n):
                mine[n['node']] = sorted(n.get('established') or [])
    return {cid: nodes for cid, nodes in out.items() if nodes}


def dropped_sessions(baseline, fresh):
    """{cluster id: [(node, peer, state)]} of the sessions that were up when the node was
    last read (`baseline`) and are not now. A node not read now drops nothing: unknown is
    not down."""
    out = {}
    for c in fresh.get('clusters') or []:
        cid = c.get('cluster_id')
        for n in c.get('nodes') or []:
            if not _sessions_read(n):
                continue
            was = set(((baseline or {}).get(cid) or {}).get(n.get('node')) or [])
            now = {s['peer']: s for s in n.get('sessions') or []}
            for peer in sorted(was):
                s = now.get(peer)
                if s is None or s.get('state') != 'Established':
                    out.setdefault(cid, []).append((n['node'], peer, (s or {}).get('state', 'gone')))
    return out


def _alert_out(alert):
    """The plugin hook (push and what registered there) and the webhook channels, as every
    other alert. Never raises."""
    try:
        from pegaprox.globals import _notification_handlers
        for handler in list(_notification_handlers):
            try:
                handler(alert)
            except Exception as e:
                logging.debug(f"[MultiSDN] notification handler failed: {e}")
    except Exception as e:
        logging.warning(f"[MultiSDN] could not hand the EVPN peer alert on: {type(e).__name__}")
    try:
        from pegaprox.utils.webhooks import send_to_channels
        send_to_channels(alert)
    except Exception as e:
        logging.warning(f"[MultiSDN] webhook dispatch of the EVPN peer alert failed: {type(e).__name__}")


def alert_drops(rec, drops, names):
    """One alert per member cluster with sessions down, anchored to that cluster so the push
    fan-out reaches its tenant (as the drift alert of multi_sdn). It names that cluster's
    nodes and counts their sessions, and nothing of another member: the peers are mostly
    the nodes of the other clusters, which a subscriber of this one may not see. Each node
    is a target too, so the push reaches only who may see this cluster's nodes
    (helpers.alert_scope). Which peers went down is in the span's check after the apply,
    behind its rights (#1154)."""
    for cid, lost in drops.items():
        per = {}
        for node, _peer, _state in lost:
            per[node] = per.get(node, 0) + 1
        nodes = sorted(per)
        shown = ', '.join(f'{n} ({per[n]})' for n in nodes[:6]) + \
            (f' and {len(nodes) - 6} more nodes' if len(nodes) > 6 else '')
        _alert_out({
            'alert_name': 'Cross-cluster EVPN peer down',
            'severity': 'warning',
            'cluster_id': cid,
            'message': (f"EVPN vNet '{rec.get('name')}' on cluster '{names.get(cid, cid)}': {len(lost)} BGP "
                        f"session(s) that were established are not any more, on {shown}. The check after the "
                        f"apply of the vNet names the peers"),
            'metric': 'multi_sdn_bgp_peer',
            'target_type': 'cluster',
            'target_name': rec.get('name'),
            'targets': [['node', n] for n in nodes],
            'timestamp': datetime.now().isoformat(),
        })


def _load_span(vid):
    row = get_db().query_one('SELECT * FROM multi_cluster_vnets WHERE id = ?', (vid,))
    return _row_to_dict(row) if row else None


_settle_lock = threading.Lock()


def _settle(vid, fresh, by, gen, watched_only=False):
    """Keeps a new read of span `vid` and gives back (drops, outcome). `gen`: the watch the
    read began under (None: the span was not watched then). Under one lock, so a watch pass
    and a Verify click never compare with the same baseline and one drop raises one alert:

    - a read of other members than the span has now (one came or left while it read, or
      the span is gone) is dropped ('changed'): kept, it would pass a member it never
      read, and its drops would name one that left. Asked first, so a Verify overtaken by
      a later one of the new members says so instead of handing out nothing;
    - a read that began before the one kept is dropped too ('older'): the later read
      stands, as the result and as the baseline;
    - drops count only for the watch the read began under: one stopped meanwhile (or
      stopped and switched on again) raises nothing, and with `watched_only` the read is
      not even kept ('stopped');
    - the baseline (pegaprox_kv, so a promoted standby has it) moves on for each node that
      was read, the rest keep theirs (baseline_after);
    - nothing is settled before it is written: where the result or the baseline could not
      be saved, or the watch the read began under could not be read, nothing is kept or
      alerted ('unsaved'), and the next read compares with the same baseline again."""
    with _settle_lock:
        span = _load_span(vid)
        members = (span or {}).get('member_clusters') or []
        if not span or set(members) != set(fresh.get('scope') or []):
            if not span:
                _intent.pop(str(vid), None)
            return {}, 'changed'
        prior = _stored(vid, 'verify')
        if prior and _started_after(prior['result'], fresh):
            return {}, 'older'
        w, read = _watch_read(vid)
        if not read and gen is not None:
            return {}, 'unsaved'
        live = w if (w and gen is not None and w.get('gen') == gen) else None
        if watched_only and not live:
            return {}, 'stopped'
        drops, moved = {}, None
        if live:
            drops = dropped_sessions(live.get('baseline'), fresh)
            base = baseline_after(fresh, live.get('baseline'), members)
            if base != (live.get('baseline') or {}):
                moved = dict(live, baseline=base)
        if not _store(vid, 'verify', fresh, by, moved):
            return {}, 'unsaved'
    return drops, 'kept'


# MK Dec 2026 - per span, the number of the last watch change asked for: a Stop takes a new
# one, a Verify one before it reads (_ask_watch). A Verify that ends after a later Stop, or
# after a later Verify began, switches nothing, whichever way it would have, and one that
# began after a Stop still switches the alerts on. A span that is gone takes its entry
# along (#1154)
_intent = {}


def _ask_watch(vid):
    """The number of the watch change a Verify of `vid` asks for, taken before it reads: an
    earlier Verify that ends while this one reads leaves the alerts to this one."""
    with _settle_lock:
        seq = next(_READS)
        _intent[str(vid)] = seq
        return seq


def _switch_watch(vid, user, want, members, seq=None):
    """Switches the watch of `vid` on (with the baseline of the kept result) or off: 'on',
    'off', '' where it already was or a change asked for later stands, 'changed' where the
    span has other members than `members` (the ones the caller was let in for) or is gone,
    None where it could not be read or written. `seq`: the number a Verify took with
    _ask_watch; None for a Stop, which is asked now. Under the settle lock: a watch pass
    settles before or after it, never across it."""
    with _settle_lock:
        key = str(vid)
        if seq is None:
            seq = next(_READS)
        elif seq < _intent.get(key, 0):
            return ''
        span = _load_span(vid)
        if not span or set(span.get('member_clusters') or []) != set(members or []):
            return 'changed'
        w, read = _watch_read(vid)
        if not read:
            # not known whether it is on: a start would replace a watch and its baseline,
            # and a Stop answered as done would leave one alerting
            return None
        _intent[key] = seq
        if want and not w:
            kept = _stored(vid, 'verify')
            base = baseline_after(kept['result'], None, members) if kept else {}
            rec = {'by': user, 'at': datetime.now().isoformat(), 'gen': uuid.uuid4().hex[:12], 'baseline': base}
            return 'on' if _set_watch(vid, rec) else None
        if not want and w:
            return 'off' if _set_watch(vid, None) else None
        return ''


def _member_names(result):
    return {c['cluster_id']: c.get('cluster_name') or c['cluster_id'] for c in result.get('clusters') or []}


def _verify_answer(vid, rec):
    """The kept check after the apply with checked_at, checked_by and the watch, or status
    'not_checked'. A kept result read with other members than the span has now, or with
    one the caller does not reach unconfined, is not handed out (_readable)."""
    kept = _stored(vid, 'verify')
    if kept and not _readable(kept['result'], rec.get('member_clusters') or []):
        kept = None
    out = {k: v for k, v in kept['result'].items() if k != 'read'} if kept else {'status': 'not_checked', 'clusters': []}
    out['checked_at'] = kept['checked_at'] if kept else None
    out['checked_by'] = kept['checked_by'] if kept else None
    out['watch'] = _watch_shown(watch_of(vid))
    return out


_UNSAVED = 'The check ran, but this instance could not save its result; the peer alerts were not switched'
_CHANGED = ('The member clusters of the span changed while it was read, so this check was not kept and the '
            'peer alerts were not switched. Verify again')
_CHANGED_SWITCH = ('The member clusters of the span changed meanwhile, so the peer alerts were not switched. '
                   'Try again with the members the span has now')
_WATCH_UNREAD = 'This instance could not read the peer alerts of the span; nothing was read on the nodes'


@bp.route('/api/multi-sdn/vnets/<vid>/verify', methods=['POST'])
@require_auth(perms=['sdn.manage', 'admin.settings'])
def verify_multi_vnet(vid):
    """Check after the apply of a cross-cluster EVPN vNet (#1154).

    Reads on every online node of every member, over one read-only SSH command (vtysh):
    the sessions of `show bgp l2vpn evpn summary` and the VNI of the span from
    `show evpn vni <vni>` with its remote VTEPs. Per node the item bgp (every peer of the span
    established, the EVPN routes received) and the item vni (the VNI present, and the VTEP
    every other node of the span has for it learned, at least one from each other member).
    A node that could not be read is unknown. The result is kept and the span is watched
    from then on: every 15 minutes the active instance reads it again and raises the alert
    'Cross-cluster EVPN peer down' for a session that was established and is not any more.
    A Verify of a span that is watched compares the same way and raises that alert itself,
    so a session that dropped since the last read is never passed over by moving the
    baseline on. Of two reads that end out of order the later one stands, and so does a
    Stop or a later Verify that came while this one read: it switches nothing then.

    Body, a JSON object or none: {"watch": false} checks without watching (and ends a
    watch). 503 where the watch could not be read (before any node is), the result could
    not be saved, or this instance lost the active role while it read (HA_NO_LEASE); 409
    where the members of the span changed while it read. Nothing is kept, switched or
    alerted then. 409 as well where they changed after the result was kept: the alerts
    are not switched then. Needs sdn.manage and admin.settings and every member
    unconfined; the check and switching the watch are audited.
    """
    rec = _load_span(vid)
    if not rec:
        return jsonify({'error': 'not found'}), 404
    deny = _require_members_access(rec.get('member_clusters', []), mutating=True)
    if deny:
        return deny
    defn = rec.get('desired_state') or {}
    try:
        int(defn.get('vni') or rec.get('vni'))
    except (TypeError, ValueError):
        return jsonify({'error': 'the record has no VNI to verify'}), 500
    body, err = _body()
    if err:
        return jsonify({'error': err}), 400
    want_watch = body.get('watch', True) is not False
    user = _caller()
    # MK Dec 2026 - a watch that could not be read is not taken for none: the drops of this
    # read would go uncompared while the alerts stay on (#1154)
    was, read = _watch_read(vid)
    if not read:
        return jsonify({'error': _WATCH_UNREAD}), 503
    seq = _ask_watch(vid)
    result = verify_span(rec)
    # MK Dec 2026 - the role can go while the nodes are read, as in the watch: a former
    # active keeps, alerts and switches nothing, the one after it compares as before (#1154)
    if not ha.is_active():
        from pegaprox.api.ha import guard_refusal
        return guard_refusal()
    # a watched span compares as the watch does: a drop found here is alerted here, or the
    # next pass would see the new baseline and nothing to alert
    drops, outcome = _settle(vid, result, user, was.get('gen') if was else None)
    if outcome == 'unsaved':
        return jsonify({'error': _UNSAVED}), 503
    if outcome == 'changed':
        return jsonify({'error': _CHANGED}), 409
    if drops:
        alert_drops(rec, drops, _member_names(result))
    sm = result.get('summary') or {}
    log_audit(user, 'multi_sdn.vnet_verified',
              f"Checked cross-cluster vnet '{rec.get('name')}' after the apply: {result.get('status')}, "
              f"{sm.get('established', 0)} of {sm.get('sessions', 0)} BGP sessions established"
              + (', a later check stands' if outcome == 'older' else ''))
    # as asked, unless a Stop or a later Verify came while this one read: that one stands
    switched = _switch_watch(vid, user, want_watch, rec.get('member_clusters') or [], seq)
    if switched == 'changed':
        return jsonify({'error': _CHANGED_SWITCH}), 409
    if switched is None:
        return jsonify({'error': 'The check is saved, but the peer alerts could not be switched '
                                 + ('on' if want_watch else 'off')}), 503
    if switched == 'on':
        log_audit(user, 'multi_sdn.vnet_watch_on',
                  f"Watching the BGP sessions of cross-cluster vnet '{rec.get('name')}' for peers that go down")
    elif switched == 'off':
        log_audit(user, 'multi_sdn.vnet_watch_off',
                  f"Stopped watching the BGP sessions of cross-cluster vnet '{rec.get('name')}'")
    return jsonify(_verify_answer(vid, rec))


@bp.route('/api/multi-sdn/vnets/<vid>/verify', methods=['GET'])
@require_auth(perms=['sdn.manage', 'admin.settings'])
def get_multi_vnet_verify(vid):
    """The last check after the apply kept for a cross-cluster EVPN vNet, with checked_at,
    checked_by and the watch ({by, at} or null). status 'not_checked' where none is kept,
    or where the one kept was read with other members than the span has now or with one
    the caller does not reach unconfined. A forwarding standby reads it on the active,
    where the checks and the watch run, and answers 503 HA_ACTIVE_UNREACHABLE when that
    does not answer. 404 for a span the caller cannot see on every member unconfined."""
    rec = _load_span(vid)
    if not rec or not _caller_can_access_all(rec.get('member_clusters', [])):
        return jsonify({'error': 'not found'}), 404
    return jsonify(_verify_answer(vid, rec))


@bp.route('/api/multi-sdn/vnets/<vid>/verify', methods=['DELETE'])
@require_auth(perms=['sdn.manage', 'admin.settings'])
def stop_multi_vnet_watch(vid):
    """Stops watching a cross-cluster EVPN vNet for BGP peers that go down; a read of the
    watch still under way raises nothing after it, and neither does a Verify that began
    before it. The last check stays. Audited. 503 where the watch could not be read or
    written, 409 where the members of the span changed meanwhile. Same rights as the
    check."""
    rec = _load_span(vid)
    if not rec:
        return jsonify({'error': 'not found'}), 404
    deny = _require_members_access(rec.get('member_clusters', []), mutating=True)
    if deny:
        return deny
    switched = _switch_watch(vid, _caller(), False, rec.get('member_clusters') or [])
    if switched == 'changed':
        return jsonify({'error': _CHANGED_SWITCH}), 409
    if switched is None:
        return jsonify({'error': 'The peer alerts could not be switched off'}), 503
    if switched == 'off':
        log_audit(_caller(), 'multi_sdn.vnet_watch_off',
                  f"Stopped watching the BGP sessions of cross-cluster vnet '{rec.get('name')}'")
    return jsonify(_verify_answer(vid, rec))


# ---------------------------------------------------------------------------
# the watch: spans verified once, read again on the active every 15 minutes
# ---------------------------------------------------------------------------
_watch_running = False
_watch_lock = threading.Lock()


def _watch_span(vid):
    """One watched span: read it, then settle and alert while this instance is still the
    active one and the watch is still the one the read began under."""
    try:
        rec = _load_span(vid)
        if not rec:
            _set_watch(vid, None)
            _forget(vid, 'verify')
            _intent.pop(str(vid), None)
            return
        if not rec.get('enabled', True) or not rec.get('member_clusters'):
            return
        w = watch_of(vid)
        if not w:
            return
        fresh = verify_span(rec)
        # the role can go while the nodes are read: a former active alerts nothing, and
        # the one after it compares with the baseline as it was
        if not ha.is_active():
            return
        drops, _outcome = _settle(vid, fresh, 'system', w.get('gen'), watched_only=True)
        # MK Dec 2026 - settled is alerted: the baseline went on past these drops, for the
        # instance that acts next as well, so a role lost just now must not swallow them (#1154)
        if drops:
            alert_drops(rec, drops, _member_names(fresh))
    except Exception as e:
        logging.warning(f"[MultiSDN] watch of vnet {vid} failed: {e}")


def _watch_once():
    """One pass over the watched spans, _WATCH_SPANS side by side. Each read ends by its own
    deadline (verify_span), so a long list takes rounds of that, not one span after the
    other. A span whose record is gone is no longer watched."""
    vids = _watched()
    if not vids:
        return
    rounds = -(-len(vids) // _WATCH_SPANS)
    run_per_node({vid: _watch_span for vid in vids}, max_concurrent=_WATCH_SPANS,
                 timeout=rounds * (_DEADLINE + 15) + 15, whole=True)


def _watch_loop():
    # MK Dec 2026 - a pass every WATCH_INTERVAL from the start of the one before, not that
    # long after it ended; and the role is asked every second, so a promoted standby reads
    # at once instead of sleeping out an interval first (#1154)
    due = 0.0
    while _watch_running:
        # a standby reads nothing and alerts nothing; the spans it would watch come over
        # with the sync
        if ha.is_active() and time.monotonic() >= due:
            due = time.monotonic() + WATCH_INTERVAL
            try:
                _watch_once()
            except Exception as e:
                logging.warning(f"[MultiSDN] EVPN watch pass failed: {e}")
        time.sleep(1)


def start_watch():
    global _watch_running
    with _watch_lock:
        if _watch_running:
            return
        _watch_running = True
        try:
            threading.Thread(target=_watch_loop, daemon=True, name='multi-sdn-evpn-watch').start()
        except Exception:
            # no worker: the next start_watch() tries again
            _watch_running = False
            raise
    logging.info("[MultiSDN] EVPN peer watch started (15 min, the spans verified once)")


# ---------------------------------------------------------------------------
# the runbook
# ---------------------------------------------------------------------------
_MD_SPECIAL = re.compile(r'([\\`*_\[\]<>|#])')


def _md(text):
    """Text of the record or a node for Markdown: one line, its markup characters escaped."""
    return _MD_SPECIAL.sub(r'\\\1', ' '.join(str(text if text is not None else '').split()))


_MARK = {'ok': 'ok', 'warn': 'warning', 'fail': 'FAILED', 'unknown': 'not known'}


def _check_lines(kept, title):
    lines = [f'#### {title}', '']
    if not kept:
        return lines + ['No check stored on this instance.', '']
    res = kept['result'] or {}
    if not _readable(res):
        # it names nodes of a cluster the reader does not reach (#1154)
        return lines + ['The last check here also covered a cluster outside your reach, so it is not shown.', '']
    lines.append(f"Checked {_md(kept['checked_at'])} by {_md(kept['checked_by'])}.")
    if res.get('vnet_mtu'):
        src = 'the peer list' if res.get('source') == 'peers' else 'the node addresses'
        lines.append(f"Probed toward {_md(src)}, vNet MTU {int(res['vnet_mtu'])}.")
    if res.get('error'):
        lines.append(f"The cluster could not be checked: {_md(res['error'])}.")
    cov = res.get('coverage') or {}
    if cov.get('shared'):
        lines.append('The pairs of nodes were shared: each pair was probed from one end.')
    if cov.get('not_probed') or cov.get('no_address') or cov.get('over_limit'):
        lines.append(f"Not probed: {int(cov.get('not_probed') or 0)} of {int(cov.get('planned') or 0)} "
                     'probes from a node to a peer'
                     + (f"; no address for {_md(', '.join(str(x) for x in cov['no_address']))}, so nobody "
                        'probed it' if cov.get('no_address') else '')
                     + (f"; the address of {_md(', '.join(str(x) for x in cov['over_limit']))} came past the "
                        f'first {_TARGETS_MAX} targets, so nobody probed it' if cov.get('over_limit') else '')
                     + '.')
    lines.append('')
    for n in res.get('nodes') or []:
        items = n.get('items') or []
        bad = [i for i in items if i.get('status') != 'ok']
        if not bad:
            lines.append(f"- {_md(n.get('node'))}: all {len(items)} checks passed")
            continue
        lines.append(f"- {_md(n.get('node'))}: {len(items) - len(bad)} of {len(items)} passed")
        for i in bad:
            fix = f" Fix: `{str(i.get('fix_hint')).replace('`', '')}`" if i.get('fix_hint') else ''
            lines.append(f"  - {_md(i.get('label'))}: {_MARK.get(i.get('status'), _md(i.get('status')))}, "
                         f"{_md(i.get('detail'))}.{fix}")
    return lines + ['']


def runbook(rec, user):
    """The runbook of one span in Markdown."""
    defn = rec.get('desired_state') or {}
    members = list(rec.get('member_clusters') or [])
    names = {}
    for cid in members:
        mgr, reason = _resolve_member(cid)
        names[cid] = _cluster_name(mgr, cid) if mgr else cid
    status = rec.get('per_cluster_status') or {}
    peers = defn.get('peers') or []
    subnets = defn.get('subnets') or []
    out = [
        f"# Cross-cluster EVPN runbook: {_md(rec.get('name'))}",
        '',
        f"Written by PegaProx on {datetime.now().strftime('%Y-%m-%d %H:%M')} for {_md(user)}. "
        'It records what this span is made of, what the checks found and how to read it again.',
        '',
        '## Values chosen',
        '',
        '| Field | Value |',
        '|---|---|',
        f"| vNet | {_md(defn.get('name') or rec.get('name'))} |",
        f"| Alias | {_md(defn.get('alias') or rec.get('alias') or '-')} |",
        f"| EVPN zone | {_md(defn.get('zone') or rec.get('zone'))} |",
        f"| EVPN controller | {_md(defn.get('controller') or rec.get('controller'))} |",
        f"| VNI (vNet tag) | {_md(defn.get('vni') or rec.get('vni'))} |",
        f"| VRF-VXLAN (L3 VNI of the zone) | {_md(defn.get('vrf_vxlan') or rec.get('vrf_vxlan') or '-')} |",
        f"| BGP ASN (shared) | {_md(defn.get('asn') or rec.get('asn'))} |",
        f"| Peers | {_md(', '.join(peers) or '-')} |",
        f"| Subnets | {_md('; '.join(s.get('cidr', '') + (' gateway ' + s['gateway'] if s.get('gateway') else '') + (' SNAT' if s.get('snat') else '') for s in subnets) or '-')} |",
        f"| Member clusters | {_md(', '.join(names[c] for c in members))} |",
        f"| Created | {_md(rec.get('created_at') or '-')} by {_md(rec.get('created_by') or '-')} |",
        f"| State | {_md(rec.get('status'))} |",
        '',
        '## Objects per cluster',
        '',
        'Each member carries the same three objects and the subnets, made through the Proxmox VE API. '
        'The pvesh lines make them by hand on one node of the cluster, one line at a time: where one '
        'fails (the object is there already, or the cluster refuses it), look at that before the next. '
        'The apply comes after them, on its own, and only where a line made something: it reloads the '
        'SDN configuration on every node of that cluster, with every other SDN change pending there.',
        '',
    ]
    ctl, zone, vnet = _controller_body(defn), _zone_body(defn), _vnet_body(defn)

    def _line(*words):
        """One pvesh line, each value of the span one shell-quoted word (a peer list or a
        gateway of an older record can hold anything), or None where one holds a line
        break or a code fence, which the block around the lines cannot carry (#1154)."""
        quoted = []
        for w in words:
            text = str(w)
            if '\n' in text or '\r' in text or '```' in text:
                return None
            quoted.append(shlex.quote(text))
        return ' '.join(quoted)

    def _args(body, skip):
        words = []
        for k, v in body.items():
            if k != skip and v not in (None, ''):
                words += [f'--{k}', v]
        return words

    # the alias goes into the vnets line as the span sets it (_vnet_body); one the block
    # cannot carry leaves the line without it
    alias = str(vnet.get('alias') or '')
    vnet_words = ['pvesh', 'create', '/cluster/sdn/vnets', '--vnet', vnet['vnet'], '--zone', vnet['zone'],
                  '--tag', vnet['tag']]
    vnet_line = _line(*vnet_words, *(['--alias', alias] if alias else []))
    alias_out = bool(alias) and vnet_line is None and _line(*vnet_words) is not None
    if alias_out:
        vnet_line = _line(*vnet_words)
    lines = [_line('pvesh', 'create', '/cluster/sdn/controllers', '--controller', ctl['controller'],
                   *_args(ctl, 'controller')),
             _line('pvesh', 'create', '/cluster/sdn/zones', '--zone', zone['zone'], *_args(zone, 'zone')),
             vnet_line]
    for s in subnets:
        lines.append(_line('pvesh', 'create', f"/cluster/sdn/vnets/{vnet['vnet']}/subnets", '--subnet', s.get('cidr'),
                           '--type', 'subnet', *(['--gateway', s['gateway']] if s.get('gateway') else []),
                           *(['--snat', '1'] if s.get('snat') else [])))
    left_out = sum(1 for x in lines if x is None)
    # MK Dec 2026 - the apply is no line of the block: pasted as a whole, it ran after a
    # create that failed or before an object made by hand (#1154)
    block = [x for x in lines if x is not None]

    for cid in members:
        st = status.get(cid) or {}
        out += [f"### {_md(names[cid])} ({_md(cid)})", '',
                f"Last result: {_md(st.get('status') or 'unknown')}"
                + (f", {_md(st.get('error'))}" if st.get('error') else '')
                + (f". Made by this span: {_md(', '.join(st.get('created') or []))}" if st.get('created') else '')
                + '.', '',
                f"- EVPN controller `{ctl['controller']}`: ASN {ctl['asn']}"
                + (f", peers {_md(ctl['peers'])}" if ctl.get('peers') else ', no peers'),
                f"- EVPN zone `{zone['zone']}`: controller {zone['controller']}, VRF-VXLAN {zone['vrf-vxlan']}",
                f"- vNet `{vnet['vnet']}`: zone {vnet['zone']}, tag {vnet['tag']}"
                + (f", alias {_md(vnet['alias'])}" if vnet.get('alias') else '')]
        for s in subnets:
            out.append(f"- Subnet {_md(s.get('cidr'))}" + (f", gateway {_md(s['gateway'])}" if s.get('gateway') else '')
                       + (', SNAT' if s.get('snat') else ''))
        out += ['', '```'] + block + ['```', '']
        if alias_out:
            out += ['The vnets line leaves the alias out: it holds a code fence or a line break, which this '
                    'block cannot carry. Set it by hand with --alias.', '']
        if left_out:
            out += [f'{left_out} line(s) left out of the block: a value of the span holds a line break or a code '
                    'fence, which it cannot carry. Make that object by hand.', '']
        out += ['Once every object is there, and no other SDN change is pending on this cluster that should '
                'not go live with it, apply:', '', '```', 'pvesh set /cluster/sdn', '```', '']

    out += ['## Prerequisites found', '',
            'The last checks this instance ran on the member clusters, from the create form (Run checks). '
            'They may be older than the span.', '']
    for cid in members:
        out.append(f"### {_md(names[cid])}")
        out.append('')
        out += _check_lines(_stored(cid, 'prereq'), 'Each node on its own')
        out += _check_lines(_stored(cid, 'underlay'), 'Between the nodes (underlay)')

    out += ['## Check after the apply', '']
    kept = _stored(rec.get('id'), 'verify')
    if kept and not _readable(kept['result'], members):
        out += ['The last check was read with a cluster that is no member any more or without one that is a '
                'member now, or with one outside your reach, so it is not shown. Verify in the span\'s row '
                'reads the span again.', '']
    elif not kept:
        out += ['Not checked yet. Verify in the span\'s row reads the BGP sessions and the VTEPs of every node.', '']
    else:
        res = kept['result'] or {}
        sm = res.get('summary') or {}
        out += [f"Checked {_md(kept['checked_at'])} by {_md(kept['checked_by'])}: "
                f"{sm.get('established', 0)} of {sm.get('sessions', 0)} BGP sessions established, "
                f"{sm.get('nodes_ok', 0)} of {sm.get('nodes', 0)} nodes without findings.", '']
        for c in res.get('clusters') or []:
            out.append(f"- {_md(c.get('cluster_name'))}: {_md(c.get('status'))}"
                       + (f", {_md(c.get('error'))}" if c.get('error') else ''))
            for n in c.get('nodes') or []:
                bad = [i for i in n.get('items') or [] if i.get('status') != 'ok']
                tail = '; '.join(f"{_md(i.get('label'))}: {_md(i.get('detail'))}" for i in bad) or 'ok'
                out.append(f"  - {_md(n.get('node'))}: {tail}")
        out.append('')
    w = watch_of(rec.get('id'))
    out += ['Peer alerts: ' + (f"on since {_md(w.get('at'))}, switched on by {_md(w.get('by'))}. Every 15 minutes the "
                               'active instance reads the sessions again and alerts when one that was established '
                               'is not any more.' if w else 'off.'),
            '', '## Reading it again', '',
            'On any node of a member cluster:', '', '```',
            'vtysh -c "show bgp l2vpn evpn summary"',
            f"vtysh -c \"show evpn vni {int(defn.get('vni') or rec.get('vni') or 0)}\"",
            'vtysh -c "show bgp l2vpn evpn route type multicast"', '```', '']
    return '\n'.join(out)


@bp.route('/api/multi-sdn/vnets/<vid>/runbook', methods=['GET'])
@require_auth(perms=['sdn.manage', 'admin.settings'])
def runbook_multi_vnet(vid):
    """The runbook of a cross-cluster EVPN vNet as a Markdown download (#1154): the values
    chosen, the objects on each member with the pvesh lines that make them (every value a
    shell-quoted word), the last prerequisite and underlay checks this instance stored for
    each member, the check after the apply and whether the span is watched. A kept check is
    in it only where the caller reaches every cluster it was read from, unconfined. A
    forwarding standby reads it on the active, which keeps the checks, and answers 503
    HA_ACTIVE_UNREACHABLE when that does not answer. 404 for a span the caller cannot see
    on every member unconfined. Needs sdn.manage and admin.settings."""
    rec = _load_span(vid)
    if not rec or not _caller_can_access_all(rec.get('member_clusters', [])):
        return jsonify({'error': 'not found'}), 404
    text = runbook(rec, _caller())
    name = re.sub(r'[^A-Za-z0-9_-]', '', str(rec.get('name') or 'span'))[:32] or 'span'
    return Response(text, mimetype='text/markdown',
                    headers={'Content-Disposition': f'attachment; filename="evpn-{name}-runbook.md"',
                             'Cache-Control': 'no-store'})
