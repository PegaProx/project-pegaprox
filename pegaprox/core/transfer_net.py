# -*- coding: utf-8 -*-
"""Transfer network of a cluster - MK Oct 2026

A cluster can name a network (transfer_network, a CIDR) for the traffic that comes in
from other clusters. The remote migrations PegaProx starts towards it (by hand, in bulk,
for a cross-cluster replication, a Site Recovery run or the cross-cluster balancer) then
dial the target node at its address in that network instead of the management host, so
the disks stop crossing the management network. Migrations inside a cluster are PVE's
own: the datacenter option 'migration' already picks their network, nothing here
touches it.

A node's address comes from its own network config (/nodes/<n>/network), read at most
every ten minutes per node and never fanned out by a request: the settings view reads
the cache and lets one background read per cluster fill the gaps. The certificate an
endpoint pins is the one the node reports for itself through the API we are signed in
to, not whatever answers on the transfer address. A node without an address in the
network keeps the management host, and the caller says so.

Where PegaProx relays replication data over SSH itself, a node's transfer address is
used only when PegaProx reaches it and the host key there is the one pinned for the
node's management address (the caller connects with pinned_as, ssh_security.pin_as).

The temporary token such a migration authenticates with at the target goes when its task
has ended, not before (drop_token_when_done).
"""

import ipaddress
import json
import logging
import shlex
import threading
import time
from urllib.parse import quote

from pegaprox.core import bulk_migrate
from pegaprox.models.tasks import endpoint_port

log = logging.getLogger(__name__)

TTL = 600              # a node's network config and certificate, per node
ERROR_TTL = 60         # a node whose config could not be read is asked again after this
SSH_AWAY_TTL = 600     # a transfer address PegaProx could not use over SSH
OPTIONS_TTL = 60       # the datacenter migration network shown next to the setting
REPORT_EVERY = 3600    # one audit entry per node and reason in this time, the log gets each
FANOUT = 8
MAX_LEN = 64
MAX_PROBES = 256
PVE_PORT = 8006
PROBE_TIMEOUT = 4

INVALID = ('transfer_network must be a network in CIDR notation, IPv4 or IPv6 '
           '(e.g. 10.20.0.0/24), or empty to switch it off')

_lock = threading.Lock()
_nets = {}         # (cluster_id, node) -> {'at', 'ifaces': [(iface, ip, active)], 'error'}
_certs = {}        # (cluster_id, node) -> (at, fingerprint or None)
_options = {}      # cluster_id -> (at, migration network or None)
_ssh_away = {}     # (cluster_id, node, address) -> until
_reported = {}     # (cluster_id, node, reason) -> at
_refreshing = set()


def _spawn(fn):
    threading.Thread(target=fn, daemon=True, name='transfer-net-read').start()


def normalize(value):
    """(cidr, None) for a usable network, ('', None) for off, (None, error) otherwise."""
    if value is None:
        return '', None
    if not isinstance(value, str):
        return None, INVALID
    v = value.strip()
    if not v:
        return '', None
    if len(v) > MAX_LEN or '/' not in v:
        return None, INVALID
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError:
        return None, INVALID
    if (net.prefixlen == 0 or net.is_loopback or net.is_multicast or net.is_link_local
            or net.is_unspecified):
        return None, ('transfer_network must be a network the nodes can route, not a '
                      'loopback, link-local, multicast or catch-all one')
    return str(net), None


def network_of(mgr, override=None):
    """The ip_network of the cluster's transfer network, or None when it is off."""
    raw = override if override is not None else getattr(getattr(mgr, 'config', None), 'transfer_network', '')
    cidr, _err = normalize(raw or '')
    return ipaddress.ip_network(cidr) if cidr else None


def _cid(mgr):
    return getattr(mgr, 'id', None) or getattr(mgr, 'cluster_id', '') or ''


def _members(mgr):
    try:
        return mgr.nodes or {}
    except Exception:
        return {}


def _is_member(mgr, node):
    return isinstance(node, str) and bool(node) and node in _members(mgr)


def _base(mgr):
    return f"https://{mgr.host}:{mgr.api_port}/api2/json"


def addresses_of(entries):
    """[(iface, ip, active)] from a /nodes/<n>/network answer, each address once."""
    out, seen = [], set()
    for e in entries or []:
        if not isinstance(e, dict):
            continue
        iface = str(e.get('iface') or '')
        active = e.get('active') in (1, '1', True)
        for key in ('cidr', 'address', 'cidr6', 'address6'):
            val = e.get(key)
            if not isinstance(val, str) or not val:
                continue
            try:
                ip = ipaddress.ip_address(val.split('/')[0].strip())
            except ValueError:
                continue
            # MK Jan 2027 - ipaddress keeps any text after a '%' as the IPv6 zone. A transfer
            # network is never link-local (normalize), so no address in it needs one, and a
            # zoned one is left out here, before the check, the endpoint string or the relay.
            if getattr(ip, 'scope_id', None):
                continue
            if (iface, str(ip)) in seen:
                continue
            seen.add((iface, str(ip)))
            out.append((iface, str(ip), active))
    return out


def bridges_of(entries):
    """The bridges a guest NIC can name, from the same answer: Linux and OVS bridges, as the
    network list of a node offers them (core/manager.py get_network_list)."""
    return sorted({str(e.get('iface')) for e in entries or [] if isinstance(e, dict)
                   and e.get('type') in ('bridge', 'OVSBridge') and e.get('iface')})


def pick(ifaces, net):
    """(iface, address) of the address inside net, an interface that is up first, or None."""
    hits = []
    for iface, ip, active in ifaces or []:
        try:
            if ipaddress.ip_address(ip) in net:
                hits.append((0 if active else 1, iface, ip))
        except ValueError:
            continue
    if not hits:
        return None
    hits.sort()
    return hits[0][1], hits[0][2]


def _fresh(entry, now):
    if not entry:
        return False
    return now - entry['at'] < (ERROR_TTL if entry.get('error') else TTL)


def node_addresses(mgr, node, refresh=False, max_age=None):
    """The addresses in one member node's network config: {'at', 'ifaces', 'bridges', 'error'}.
    From the cache while it is fresh (and younger than max_age when given), else one API
    read. The migration preflight takes the bridges from here (core/preflight.py)."""
    key, now = (_cid(mgr), node), time.time()
    with _lock:
        entry = _nets.get(key)
    if not refresh and _fresh(entry, now) and (max_age is None or now - entry['at'] < max_age):
        return entry
    try:
        r = mgr._api_get(f"{_base(mgr)}/nodes/{quote(node, safe='')}/network")
        if r.status_code != 200:
            raise RuntimeError(f"HTTP {r.status_code}")
        data = r.json().get('data') or []
        entry = {'at': now, 'ifaces': addresses_of(data), 'bridges': bridges_of(data), 'error': None}
    except Exception as e:
        entry = {'at': now, 'ifaces': [], 'bridges': [], 'error': (str(e) or type(e).__name__)[:200]}
    with _lock:
        _nets[key] = entry
    return entry


def node_fingerprint(mgr, node):
    """SHA-256 of the certificate the node's pveproxy presents, as the node reports it
    through the API we are signed in to: pveproxy-ssl.pem when there is one, else
    pve-ssl.pem, the order pveproxy itself uses. Colon-separated uppercase as PVE compares
    it, or None."""
    key, now = (_cid(mgr), node), time.time()
    with _lock:
        cached = _certs.get(key)
    if cached and now - cached[0] < (TTL if cached[1] else ERROR_TTL):
        return cached[1]
    fp = None
    try:
        r = mgr._api_get(f"{_base(mgr)}/nodes/{quote(node, safe='')}/certificates/info")
        if r.status_code == 200:
            certs = {c.get('filename'): c.get('fingerprint') for c in (r.json().get('data') or [])
                     if isinstance(c, dict)}
            raw = certs.get('pveproxy-ssl.pem') or certs.get('pve-ssl.pem') or ''
            parts = str(raw).replace('-', ':').split(':')
            if len(parts) == 32 and all(len(p) == 2 for p in parts):
                fp = ':'.join(p.upper() for p in parts)
    except Exception as e:
        log.debug(f"[XFER] certificate of {node} unreadable: {e}")
    with _lock:
        _certs[key] = (now, fp)
    return fp


def _node_at(mgr, host):
    """The member node whose name or cluster address is host, or None (one API read)."""
    if host in _members(mgr):
        return host
    try:
        r = mgr._api_get(f"{_base(mgr)}/cluster/status")
        if r.status_code == 200:
            for it in r.json().get('data') or []:
                if isinstance(it, dict) and it.get('type') == 'node' and it.get('ip') == host:
                    return it.get('name')
    except Exception:
        pass
    return None


def _node_for(mgr, net):
    """The node a remote migrate that names none goes to: the one behind the management
    host when it has an address in net, else the first online node that has one."""
    host = str(getattr(mgr, 'raw_host', '') or getattr(getattr(mgr, 'config', None), 'host', '') or '')
    online = sorted(n for n, d in _members(mgr).items()
                    if not isinstance(d, dict) or d.get('status', 'online') == 'online')
    first = _node_at(mgr, host)
    order = ([first] if first in online else []) + [n for n in online if n != first]
    for n in order:
        if pick(node_addresses(mgr, n)['ifaces'], net):
            return n
    return order[0] if order else None


def migration_route(mgr, node=None):
    """Where a remote migrate into mgr's cluster dials, for a cluster with a transfer network.

    None when the cluster has none: the caller keeps the management host as before. Else
    a dict: network, node, and host + fingerprint when that node (or the one picked for a
    run that names none) has an address there whose certificate the API reports. Without
    them reason (no_node, not_member, unreadable, no_address, no_certificate) and note say
    why the management host is used; report_fallback() tells the log and the audit."""
    net = network_of(mgr)
    if net is None:
        return None
    out = {'network': str(net), 'node': node, 'host': None, 'iface': None, 'fingerprint': None,
           'reason': None, 'note': '', 'cluster': getattr(getattr(mgr, 'config', None), 'name', '') or _cid(mgr),
           'cluster_id': _cid(mgr)}

    def fallback(reason, why):
        out.update(reason=reason, note=f"transfer network {net} of {out['cluster']} not used: {why} - "
                                       f"the migration goes to the management host")
        return out

    if node is None:
        node = _node_for(mgr, net)
        out['node'] = node
        if not node:
            return fallback('no_node', 'no online node')
    elif not _is_member(mgr, node):
        return fallback('not_member', f"{node} is not a node of the cluster")
    entry = node_addresses(mgr, node)
    if entry.get('error'):
        return fallback('unreadable', f"the network config of {node} could not be read ({entry['error']})")
    hit = pick(entry['ifaces'], net)
    if not hit:
        return fallback('no_address', f"{node} has no address in it")
    fp = node_fingerprint(mgr, node)
    if not fp:
        return fallback('no_certificate', f"the certificate of {node} could not be read")
    out.update(iface=hit[0], host=hit[1], fingerprint=fp)
    return out


def report_fallback(route, logger=None, user='system'):
    """Say that a migration into a cluster with a transfer network went to the management
    host, never silently: the cluster log each time, the audit log once an hour per node
    and reason. Nothing for a route that has an address or a cluster without the setting."""
    if not route or route.get('host'):
        return
    (logger or log).warning(f"[XFER] {route['note']}")
    key, now = (route.get('cluster'), route.get('node'), route.get('reason')), time.time()
    with _lock:
        if now - _reported.get(key, 0) < REPORT_EVERY:
            return
        _reported[key] = now
    try:
        from pegaprox.utils.audit import log_audit
        log_audit(user, 'migration.transfer_network_fallback', route['note'], cluster=route.get('cluster'),
                  cluster_id=route.get('cluster_id') or None)
    except Exception:
        pass


def describe(route):
    """What a response carries about the transfer network of a migration, or None."""
    if not route:
        return None
    return {'network': route['network'], 'node': route.get('node'),
            'via': 'transfer' if route.get('host') else 'management',
            'host': route.get('host'), 'reason': route.get('reason')}


def endpoint(token, host, fingerprint, port=None):
    """PVE's target-endpoint property string. An IPv6 host goes in bare, the way PVE's
    address format takes it. `port` where it is not PVE's 8006 (a target behind a reverse
    proxy, get_cluster_fingerprint names it), else none, as before. MK Dec 2026"""
    out = (f"apitoken=PVEAPIToken={token['token_id']}={token['token_value']},"
           f"host={host},fingerprint={fingerprint}")
    # a port as node_endpoints takes one: True is no port 1, nor 443.9 a 443
    port = endpoint_port(port)
    if port and port != PVE_PORT:
        out += f",port={port}"
    return out


# --- the token of a remote migration ---------------------------------------------------

TOKEN_POLL_SECONDS = 15
# the source node may still be closing its tunnels when the task reports its end
TOKEN_SETTLE_SECONDS = 30
# a task whose status cannot be read for this long in a row is given up on
TOKEN_BLIND_SECONDS = 7200
# no migration takes this long: a task that still reports running then is stuck, and the
# token (the rights of its user) is not left on the target for it
TOKEN_MAX_SECONDS = 7 * 86400
# a delete the target did not take is tried again, this far apart, before the warning
TOKEN_DELETE_TRIES = 3
TOKEN_DELETE_PAUSE = 150


def token_expiry():
    """The expire a migration token is created with: PVE refuses it a day after the
    longest drop_token_when_done waits for its task, so a token PegaProx never got to
    delete (a restart or a lost lease during the migration, a delete that failed) does
    not keep the rights of its user on the target for good."""
    return int(time.time()) + TOKEN_MAX_SECONDS + 86400


def drop_token_when_done(target_mgr, source_mgr, token_name, task_upid, what, later=False):
    """Delete the temporary token of a remote migration once its task has ended.

    The source node presents the token at the target for as long as the task runs, the
    tunnels it opens late included, so a token deleted earlier ends the migration with
    "401 Unauthorized". Only the end of the task takes it away: its status is read by
    its UPID, and neither a task missing from a task list nor a duration is an end. A
    status that cannot be read for TOKEN_BLIND_SECONDS in a row gives up on the task,
    and so does a task still running after TOKEN_MAX_SECONDS. A delete the target does
    not take (a short outage, the lease between two leaders) is tried TOKEN_DELETE_TRIES
    times before the warning.

    Returns how the task ended, ('ok' or 'failed', its exit status) as
    bulk_migrate.task_state reads it, or None when it was given up on. The migration by
    hand (api/vms.py) and the cross-cluster balancer run it in a thread of its own; a
    Site Recovery run and a cross-cluster replication run follow their migration with it
    and take their verdict from it. They pass later=True: the answer comes as soon as the
    task has ended, and the settle and the delete run on in a job of their own, so a run
    of many guests does not wait them out guest by guest.
    """
    logger = getattr(source_mgr, 'logger', None) or log
    logger.info(f"[TOKEN-CLEANUP] Following {task_upid} of {what}, token {token_name}")
    waited = blind = 0
    end = None
    while True:
        try:
            state = bulk_migrate.task_state(source_mgr, task_upid)
        except Exception as e:
            logger.warning(f"[TOKEN-CLEANUP] Status of {task_upid} of {what}: {e}")
            state = None
        if state and state[0] != 'running':
            # an end that is not a clean OK is a warning; the caller gets how it ended as well
            clean = state[0] == 'ok' and not str(state[1]).startswith('WARNINGS')
            (logger.info if clean else logger.warning)(
                f"[TOKEN-CLEANUP] Migration of {what} ended: {state[0]} {state[1]}".rstrip())
            end = state
            break
        if state:
            blind = 0
        elif blind >= TOKEN_BLIND_SECONDS:
            logger.warning(f"[TOKEN-CLEANUP] No status of {task_upid} of {what} for {blind}s, "
                           f"deleting token {token_name} without knowing how the migration ended")
            break
        if waited >= TOKEN_MAX_SECONDS:
            logger.warning(f"[TOKEN-CLEANUP] {task_upid} of {what} still reports running after {waited}s, "
                           f"deleting token {token_name}: the migration loses its access to the target")
            break
        time.sleep(TOKEN_POLL_SECONDS)
        waited += TOKEN_POLL_SECONDS
        if not state:
            blind += TOKEN_POLL_SECONDS
    if later:
        # a plain thread like the other token cleanups: a replication run is a native
        # thread itself, and a greenlet spawned from one without monkey patching never runs
        from pegaprox.core import ha
        threading.Thread(target=ha.as_job(_drop_token, f'token cleanup for {what}'),
                         args=(target_mgr, token_name, what, logger, end is not None),
                         daemon=True, name='token-cleanup').start()
    else:
        _drop_token(target_mgr, token_name, what, logger, end is not None)
    return end


def _drop_token(target_mgr, token_name, what, logger, settle):
    """The delete of drop_token_when_done: TOKEN_SETTLE_SECONDS after the end of the task
    when it has one, then up to TOKEN_DELETE_TRIES tries. True when the target took it."""
    if settle:
        time.sleep(TOKEN_SETTLE_SECONDS)
    for attempt in range(TOKEN_DELETE_TRIES):
        if attempt:
            time.sleep(TOKEN_DELETE_PAUSE)
        try:
            res = target_mgr.delete_api_token(token_name)
        except Exception as e:
            res = {'success': False, 'error': str(e)}
        if isinstance(res, dict) and res.get('success'):
            logger.info(f"[TOKEN-CLEANUP] Deleted migration token {token_name}")
            return True
    why = res.get('error') if isinstance(res, dict) else res
    logger.warning(f"[TOKEN-CLEANUP] Migration token {token_name} of {what} is still on the "
                   f"target cluster after {TOKEN_DELETE_TRIES} tries, delete it there: {why}")
    return False


# --- what a migration that takes its source away leaves on the VMID ---------------------

# MK Jan 2027 - the moves a follower is on, kept beyond its process: one row of the synced
# table pegaprox_kv per source cluster, {upid: {'type', 'vmid', 'since'}}. The thread ends
# with the process (a restart, and a new leader restarts as well), and the start of the
# cluster's manager picks the row up again (resume_moves), on a promoted standby too.
MOVES_KV = 'moved_guests:'
_moves_lock = threading.Lock()
_following = set()     # (cluster_id, upid) a thread of this process follows


def _moves_kept(cluster_id):
    """The moves kept for `cluster_id`, {} where there are none or the row cannot be read."""
    from pegaprox.core.db import get_db
    try:
        row = get_db().conn.execute('SELECT v FROM pegaprox_kv WHERE k = ?',
                                    (MOVES_KV + str(cluster_id),)).fetchone()
        rec = json.loads(row[0]) if row and row[0] else {}
    except Exception:
        # no pegaprox_kv yet, or a value that is no JSON
        return {}
    return rec if isinstance(rec, dict) else {}


def _keep_move(cluster_id, upid, entry):
    """Writes `entry` as the move `upid` of `cluster_id`, None takes the move out. False
    where the database did not take it; a row it cannot read is left as it is."""
    from pegaprox.core.db import get_db
    key = MOVES_KV + str(cluster_id)
    with _moves_lock:
        try:
            conn = get_db().conn
            conn.execute('CREATE TABLE IF NOT EXISTS pegaprox_kv (k TEXT PRIMARY KEY, v TEXT)')
            row = conn.execute('SELECT v FROM pegaprox_kv WHERE k = ?', (key,)).fetchone()
            rec = json.loads(row[0]) if row and row[0] else {}
            if not isinstance(rec, dict):
                rec = {}
            if entry is None:
                if rec.pop(upid, None) is None:
                    return True
            else:
                rec[upid] = entry
            if rec:
                conn.execute('INSERT OR REPLACE INTO pegaprox_kv (k, v) VALUES (?, ?)', (key, json.dumps(rec)))
            else:
                conn.execute('DELETE FROM pegaprox_kv WHERE k = ?', (key,))
            conn.commit()
            return True
        except Exception as e:
            log.warning(f"[MIGRATION] the moves followed on cluster {cluster_id} not written: {e}")
            return False


def follow_move(source_mgr, task_upid, vm_type, vmid, since=None):
    """Follow a remote migration that removes its source (forget_when_moved) in a thread of
    its own, with the move kept in pegaprox_kv until the thread is done with it.
    PegaProxManager._remote_migrate_started starts it for such a migration, resume_moves
    for one whose follower ended with its process; `since` is then the time of the first
    follow, so the limits count from there. False where this process follows it already."""
    logger = getattr(source_mgr, 'logger', None) or log
    cluster_id = getattr(source_mgr, 'id', None)
    with _moves_lock:
        if (cluster_id, task_upid) in _following:
            return False
        _following.add((cluster_id, task_upid))
    try:
        if since is None:
            since = int(time.time())
            if not _keep_move(cluster_id, task_upid, {'type': vm_type, 'vmid': int(vmid), 'since': since}):
                logger.warning(f"[MIGRATION] A restart before {task_upid} ends leaves the grants on VMID "
                               f"{vmid} of cluster {cluster_id}: the move is not kept")
        logger.info(f"[MIGRATION] Following {task_upid} of {vm_type}/{vmid}: once the guest has left "
                    f"cluster {cluster_id}, what is kept on VMID {vmid} goes")
        threading.Thread(target=_follow_move, args=(source_mgr, task_upid, vm_type, vmid, since),
                         daemon=True, name='moved-guest-grants').start()
    except Exception:
        with _moves_lock:
            _following.discard((cluster_id, task_upid))
        raise
    return True


def _follow_move(source_mgr, task_upid, vm_type, vmid, since):
    cluster_id = getattr(source_mgr, 'id', None)
    try:
        forget_when_moved(source_mgr, task_upid, vm_type, vmid, waited=max(0, int(time.time()) - since))
    finally:
        # an end, or one given up on with its warning: nothing for a restart to pick up
        _keep_move(cluster_id, task_upid, None)
        with _moves_lock:
            _following.discard((cluster_id, task_upid))


def resume_moves(mgr):
    """At the start of a manager: the moves away from its cluster whose follower ended with
    its process, followed again where this instance acts (ha.when_active). A standby
    leaves them to the instance that leads, which has the row as well. Never raises."""
    logger = getattr(mgr, 'logger', None) or log
    cluster_id = getattr(mgr, 'id', None)
    kept = _moves_kept(cluster_id)
    if not kept:
        return

    def again():
        for upid, rec in kept.items():
            rec = rec if isinstance(rec, dict) else {}
            vm_type, vmid, since = rec.get('type'), rec.get('vmid'), rec.get('since')
            if vm_type not in ('qemu', 'lxc') or type(vmid) is not int or type(since) is not int:
                logger.warning(f"[MIGRATION] The move {upid} kept for cluster {cluster_id} is unreadable, "
                               f"not followed: {rec}")
                _keep_move(cluster_id, upid, None)
                continue
            try:
                follow_move(mgr, upid, vm_type, vmid, since=since)
            except Exception as e:
                logger.error(f"[MIGRATION] {vm_type}/{vmid} was leaving cluster {cluster_id}, but its task "
                             f"{upid} is not followed again, so the grants on VMID {vmid} stay: {e}")
    try:
        from pegaprox.core import ha
        ha.when_active(again, 'moved-guest-grants')
    except Exception as e:
        logger.error(f"[MIGRATION] The moves kept for cluster {cluster_id} are not followed again: {e}")


def forget_when_moved(source_mgr, task_upid, vm_type, vmid, waited=0):
    """Follow a remote migration that removes its source guest (delete=1) to its end, then
    drop what PegaProx keeps on the VMID it freed in the source cluster, as a delete does
    (manager.guest_left). follow_move runs it for such a migration; `waited` is the time
    since it was first followed, for one followed again after a restart.

    MK Jan 2027 - a VM ACL, a schedule and a favourite know a guest by cluster and VMID
    only, and PVE gives the lowest free id to the next guest, which inherited them. Only an
    end the task reports as OK (warnings included) frees the number: a failed migration
    keeps the guest at home with its grants, and so does a task given up on (the limits of
    drop_token_when_done), with a warning that names the number. Returns the end as
    bulk_migrate.task_state reads it, or None."""
    logger = getattr(source_mgr, 'logger', None) or log
    cluster_id = getattr(source_mgr, 'id', None)
    what = f'{vm_type}/{vmid}'
    blind = 0
    end = None
    while waited < TOKEN_MAX_SECONDS and blind < TOKEN_BLIND_SECONDS:
        try:
            state = bulk_migrate.task_state(source_mgr, task_upid)
        except Exception as e:
            logger.warning(f"[MIGRATION] Status of {task_upid} of {what}: {e}")
            state = None
        if state and state[0] != 'running':
            end = state
            break
        time.sleep(TOKEN_POLL_SECONDS)
        waited += TOKEN_POLL_SECONDS
        # only unreadable time in a row counts
        blind = 0 if state else blind + TOKEN_POLL_SECONDS
    if end is None:
        # the guest may be gone or not: a purge on a guess could strip one that is still there
        logger.warning(f"[MIGRATION] How the migration of {what} ended is not known: if the guest has left "
                       f"cluster {cluster_id}, the grants on VMID {vmid} are still there, take them off "
                       f"before the number goes to another guest")
    elif end[0] == 'ok':
        try:
            from pegaprox.core.manager import guest_left
            guest_left(cluster_id, vm_type, int(vmid), logger)
            logger.info(f"[MIGRATION] {what} has left cluster {cluster_id}, what was kept on VMID {vmid} is gone")
        except Exception as e:
            logger.error(f"[MIGRATION] {what} has left cluster {cluster_id}, but what was kept on VMID {vmid} "
                         f"was not dropped: {e}")
    return end


# --- SSH relay -------------------------------------------------------------------------

def transfer_ssh_address(mgr, node, mgmt_ip):
    """A member node's address in its cluster's transfer network for an SSH relay PegaProx
    runs itself, or None: then the management address stays. Never mgmt_ip itself, and not
    an address PegaProx failed to use in the last ten minutes. The caller connects there
    with pinned_as=mgmt_ip, so it is used only where the host key matches that pin."""
    net = network_of(mgr)
    if net is None or not _is_member(mgr, node):
        return None
    entry = node_addresses(mgr, node)
    hit = pick(entry['ifaces'], net) if not entry.get('error') else None
    if not hit or hit[1] == mgmt_ip:
        return None
    with _lock:
        if _ssh_away.get((_cid(mgr), node, hit[1]), 0) > time.time():
            return None
    return hit[1]


def ssh_unusable(mgr, node, address):
    """The relay could not use this transfer address (unreachable, or another host key):
    the management address for the next ten minutes."""
    with _lock:
        _ssh_away[(_cid(mgr), node, address)] = time.time() + SSH_AWAY_TTL


# --- the settings view -----------------------------------------------------------------

def _dc_migration_network(mgr):
    """The datacenter migration network of the cluster (PVE's option 'migration'), '' when
    unset, None when it could not be read."""
    cid, now = _cid(mgr), time.time()
    with _lock:
        cached = _options.get(cid)
    if cached and now - cached[0] < OPTIONS_TTL:
        return cached[1]
    value = None
    try:
        r = mgr._api_get(f"{_base(mgr)}/cluster/options")
        if r.status_code == 200:
            mig = (r.json().get('data') or {}).get('migration')
            value = ''
            if isinstance(mig, dict):
                value = str(mig.get('network') or '')
            elif isinstance(mig, str):
                for part in mig.split(','):
                    k, _, v = part.partition('=')
                    if k.strip() == 'network':
                        value = v.strip()
    except Exception as e:
        log.debug(f"[XFER] datacenter options of {cid} unreadable: {e}")
    with _lock:
        _options[cid] = (now, value)
    return value


def _refresh_async(mgr, nodes):
    """One background read per cluster for the nodes whose config the cache lacks."""
    cid = _cid(mgr)
    with _lock:
        if cid in _refreshing:
            return
        _refreshing.add(cid)

    def run():
        try:
            from pegaprox.utils.concurrent import run_per_node
            run_per_node({n: (lambda nm: node_addresses(mgr, nm, refresh=True)) for n in nodes},
                         max_concurrent=FANOUT, timeout=max(30, len(nodes) // FANOUT * 15 + 30))
        except Exception as e:
            log.warning(f"[XFER] reading the node networks of {cid} failed: {e}")
        finally:
            with _lock:
                _refreshing.discard(cid)
    _spawn(run)


def cluster_view(mgr, override=None):
    """The settings view: per node the address in the network (the saved one, or override
    for a preview), from the cache only. Nodes the cache lacks are read in the background
    and reported pending meanwhile."""
    net = network_of(mgr, override)
    members = _members(mgr)
    now = time.time()
    rows, stale = [], []
    for name in sorted(members):
        d = members.get(name)
        online = not isinstance(d, dict) or d.get('status', 'online') == 'online'
        row = {'node': name, 'online': online, 'address': None, 'iface': None, 'state': 'off'}
        if net is not None:
            with _lock:
                entry = _nets.get((_cid(mgr), name))
            if not _fresh(entry, now) and online:
                stale.append(name)
            if not entry:
                row['state'] = 'pending' if online else 'offline'
            elif entry.get('error'):
                row.update(state='unreadable', error=entry['error'])
            else:
                hit = pick(entry['ifaces'], net)
                if hit:
                    row.update(state='ok', iface=hit[0], address=hit[1])
                else:
                    row['state'] = 'none'
        rows.append(row)
    if stale:
        _refresh_async(mgr, stale)
    return {'network': str(net) if net is not None else '', 'nodes': rows,
            'pending': any(r['state'] == 'pending' for r in rows),
            'missing': sum(1 for r in rows if r['state'] in ('none', 'unreadable')),
            'migration_network': _dc_migration_network(mgr)}


# --- the reachability check ------------------------------------------------------------

def probe_command(addresses, port=PVE_PORT, timeout=PROBE_TIMEOUT):
    """One shell line that opens a TCP connection to every address at once from the node it
    runs on and prints '<index> ok|fail <ms>' per address. Addresses are checked here, an
    IPv6 zone is refused, and the inner bash gets a fixed script with address and port as
    its arguments, so nothing a node reports is parsed as shell code."""
    parts = []
    for i, addr in enumerate(addresses):
        ip = ipaddress.ip_address(addr)
        if getattr(ip, 'scope_id', None):
            raise ValueError(f'{addr!r} carries an IPv6 zone')
        parts.append(f"( s=$(date +%s%N); if timeout {int(timeout)} bash -c 'exec 3<>\"/dev/tcp/$1/$2\"' "
                     f"_ {shlex.quote(str(ip))} {int(port)} 2>/dev/null; "
                     f"then r=ok; else r=fail; fi; e=$(date +%s%N); "
                     f"echo \"{i} $r $(( (e - s) / 1000000 ))\" ) &")
    return ' '.join(parts) + ' wait'


def parse_probe(output, count):
    """{index: (ok, ms)} from probe_command's output; lines it cannot read are left out."""
    out = {}
    for line in (output or '').splitlines():
        bits = line.split()
        if len(bits) < 2 or not bits[0].isdigit():
            continue
        i = int(bits[0])
        if i >= count or bits[1] not in ('ok', 'fail'):
            continue
        ms = int(bits[2]) if len(bits) > 2 and bits[2].isdigit() else None
        out[i] = (bits[1] == 'ok', ms)
    return out


def check_from(source_mgr, source_node, target_mgr):
    """Whether the transfer addresses of target_mgr's nodes answer on 8006 from one node of
    source_mgr, through the node's SSH like the other node checks (_ssh_node_output_ex).
    Returns (report, None) or (None, (code, detail))."""
    net = network_of(target_mgr)
    if net is None:
        return None, ('NO_NETWORK', 'the cluster has no transfer network set')
    if not _is_member(source_mgr, source_node):
        return None, ('NOT_MEMBER', f"{source_node} is not a node of the source cluster")
    diag = source_mgr.ssh_diagnose(source_node)
    if diag:
        return None, diag
    names = sorted(_members(target_mgr))[:MAX_PROBES]
    from pegaprox.utils.concurrent import run_per_node
    entries = run_per_node({n: (lambda nm: node_addresses(target_mgr, nm)) for n in names},
                           max_concurrent=FANOUT, timeout=max(30, len(names) // FANOUT * 15 + 30))
    rows, targets = [], []
    for name in names:
        entry = entries.get(name) or {'ifaces': [], 'error': 'timed out'}
        row = {'node': name, 'address': None, 'status': 'none'}
        if entry.get('error'):
            row['status'] = 'unreadable'
        else:
            hit = pick(entry['ifaces'], net)
            if hit:
                row.update(address=hit[1], status='unknown', index=len(targets))
                targets.append(hit[1])
        rows.append(row)
    report = {'network': str(net), 'source_node': source_node, 'port': PVE_PORT, 'nodes': rows}
    if not targets:
        return report, None
    output, reason = source_mgr._ssh_node_output_ex(source_node, probe_command(targets),
                                                    timeout=PROBE_TIMEOUT + 30)
    if output is None:
        return None, ('SSH_FAILED', reason or 'SSH connection failed')
    got = parse_probe(output, len(targets))
    for row in rows:
        i = row.pop('index', None)
        if i is None:
            continue
        if i in got:
            row['status'] = 'ok' if got[i][0] else 'fail'
            row['ms'] = got[i][1]
    return report, None
