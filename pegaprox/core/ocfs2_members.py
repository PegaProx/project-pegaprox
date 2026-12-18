# -*- coding: utf-8 -*-
"""OCFS2 domain membership: a node joins, a node leaves, a dead node is taken out - MK Dec 2026

Three ops for the plan and job machinery of core/ocfs2_flows.py (its _OP_MODULES), and one
part of the status look (ocfs2_eval._ITEM_MODULES):

  node-add     a node of the cluster outside the domain: iSCSI and multipath for the domain's
               LUNs within narrow lines, the node files, every member switched to the new node
               set one at a time, o2cb started on the node, every datastore mounted there, the
               storages offered on it last
  node-remove  a node that is up: the storages leave it first, its datastores are unmounted
               (a busy one stops the job, nothing is killed), o2cb stops there, and only once
               no member sees it any more the members drop it. Taking back an add that did not
               finish, and the teardown of a node that runs the domain but is no node of it
  node-dead    a node that is gone for good: out of the corosync membership, silent on every
               region and with its journals recovered; only the members change

How a member learns another node set: the installer writes the cluster.conf of the new set
and a domain.conf that names the hashes of both sets (FORMAT 2, ocfs2_files.member_files with
transition_to), so the node mounts with either while the change runs; then the member step
registers the cluster again. o2cb register-cluster is the node part of a re-online and starts
no region, so a missing region device cannot take running ones down (MEMBER_MODE). One member
at a time, in o2cb number order, each judged by configfs before the next one: o2cb's exit says
nothing. The new node starts o2cb only once every member knows it; a leaving node stops first.

A change is noted in the domain row before it touches the first member (compare and set), and
ends with the node row in one transaction (ocfs2_state.join_domain_node, leave_domain_node).
A job that is cut off leaves the note; the same op run again finishes the change, node-remove
takes an unfinished add back. A rollback puts each member back to the set it had before this
job and the note back to what it was.
"""

import logging
import re
import time
from datetime import datetime, timezone
from urllib.parse import quote

from pegaprox.core import nodejobs, ocfs2_eval, ocfs2_files, ocfs2_flows, ocfs2_jobs, ocfs2_state, ocfs2_steps
from pegaprox.background import ocfs2_health

log = logging.getLogger(__name__)

OPS = ('node-add', 'node-remove', 'node-dead')
# every one of them changes the o2cb cluster of running nodes: the password, always
NO_PASSWORD = ()
# a heartbeating node without o2net, a region on a single path, two hosts on one slot: no
# plan changes a domain in that state. A node only a failed region keeps live is no split;
# Repair regions, which removes that region, is the one change that lets it go
BLOCKERS = frozenset(('o2net_not_connected', 'heartbeat_region_on_path', 'heartbeat_slot_collision',
                      'heartbeat_node_held'))

# register-cluster, the node part of a re-online, until a whole o2cb.init online has been tried
# under mounts on real nodes
MEMBER_MODE = 'register'
REACH_WAIT = 45
# below o2net's idle timeout of 60 s: a node that heartbeats without its connections is
# stopped before o2quo fences one side
O2NET_WAIT = 40
O2NET_EVERY = 5
GONE_MARGIN = 30
GONE_SAMPLES, GONE_EVERY = 2, 2
DEAD_SAMPLES, DEAD_EVERY = 3, 5
SLOT_SAMPLES, SLOT_EVERY = 2, 5
SAN_PATHS_MAX = 8
_DM = re.compile(r'dm-[0-9]{1,6}')

PENDING_OF = {'node-add': 'add', 'node-remove': 'remove', 'node-dead': 'dead'}
# which unfinished change an op may take on, and as what
_TAKES = {('add', 'node-add'): 'resume', ('add', 'node-remove'): 'takeback',
          ('remove', 'node-remove'): 'resume', ('dead', 'node-dead'): 'resume',
          ('remove', 'node-dead'): 'takeover'}

TITLES = {
    'node_left_cluster': 'a domain node is no node of the cluster any more',
    'domain_below_three': 'the domain runs with fewer than 3 nodes',
    'o2net_not_connected': 'a heartbeating node has no o2net connection',
    'heartbeat_node_held': 'a failed heartbeat region keeps a node that is gone counted as live',
    'heartbeat_region_on_path': 'a heartbeat region runs on a single path',
    'dead_node_back': 'a node removed as dead runs the domain again',
}
INFO_TITLES = {}


def _item(code, severity, message, node=None):
    return ocfs2_flows._item(code, severity, message, node)


def _now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


# ---------------------------------------------------------------------------
# the query of a plan and the body of a POST
# ---------------------------------------------------------------------------

def _node_of(raw):
    if not isinstance(raw, str) or not ocfs2_state.NODE_RE.fullmatch(raw):
        raise ocfs2_flows.ParamError('node: a node name')
    return raw


def _params_add(args):
    raw = args.get('packages', '0')
    if raw not in ('0', '1'):
        raise ocfs2_flows.ParamError('packages: 0 or 1')
    return {'node': _node_of(args.get('node')), 'packages': raw == '1'}


def _params_node(args):
    return {'node': _node_of(args.get('node'))}


PARAMS = {'node-add': _params_add, 'node-remove': _params_node, 'node-dead': _params_node}


def body_params(op, node, packages=False):
    """(params, error) of a node route: the same dict the plan made from its query, or the
    POST would never meet the digest the admin agreed to."""
    try:
        node = _node_of(node)
    except ocfs2_flows.ParamError as e:
        return None, str(e)
    if op != 'node-add':
        return {'node': node}, None
    if not isinstance(packages, bool):
        return None, 'packages: true or false'
    return {'node': node, 'packages': packages}, None


# ---------------------------------------------------------------------------
# small pieces of the plans
# ---------------------------------------------------------------------------

def _rows(d):
    return [{'node': n['node'], 'number': n['number'], 'ip': n['ip']} for n in d['nodes']]


def _by_number(rows):
    return [r['node'] for r in sorted(rows, key=lambda r: r['number'])]


def _gen(d):
    return ocfs2_files.generation(d)


def _runs(probe, name):
    """The node list a node runs the o2cb cluster `name` with, None where it does not run it
    (or its configfs could not be read)."""
    cf = (probe or {}).get('configfs') or {}
    c = (cf.get('clusters') or {}).get(name) if cf.get('state') == 'ok' else None
    if c is None:
        return None
    return sorted([k, v['num'], v['ip']] for k, v in c['nodes'].items())


def _set_of(rows):
    return sorted([r['node'], r['number'], r['ip']] for r in rows)


def _member_view(probe, name):
    """What a member's probe shows of the domain, for the digest: its cluster.conf and the
    node list it runs."""
    cc = (probe or {}).get('cluster_conf') or {}
    sha = cc.get('sha256') if cc.get('state') == 'ok' and cc.get('present') else None
    return [sha, _runs(probe, name)]


def _pending_text(pend):
    what = ocfs2_eval.PENDING_WHAT.get(pend.get('kind'), 'A change of the domain').format(node=pend.get('node'))
    return f"{what} (job {pend.get('job_id')}) has not finished"


def _claimed(p, d):
    """True, with a refusal, while a job other than the one this plan is read for holds the
    claim of the domain: the start would be refused until that job ends. A job that runs
    renews its lease; one a restart or a failover cut off keeps it until it runs out, since
    the commands it sent run on on the nodes without it (core/ocfs2_jobs.py). A lease that
    ran out already is the start's to sweep away."""
    try:
        rows = ocfs2_state.running_jobs(p.cid)
    except Exception as e:
        log.warning(f"[OCFS2] running jobs of {p.cid} unreadable: {e}")
        p.add(_item('jobs_unreadable', 'refusal', 'The running OCFS2 jobs could not be read.'))
        return True
    claim, now = ocfs2_jobs.claim_of(p.cid, d['name']), int(time.time())
    pend = d.get('pending') or {}
    for r in rows:
        if r['claim'] != claim or r['id'] == p.ctx.get('job_id') or (r.get('lease_until') or 0) < now:
            continue
        until = datetime.fromtimestamp(r['lease_until'], timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
        if r['id'] == pend.get('job_id'):
            what = ocfs2_eval.PENDING_WHAT.get(pend.get('kind'), 'A change of the domain').format(node=pend.get('node'))
            what = f"{what} is still claimed by its job {r['id']}"
        else:
            what = f"The job {r['kind']} ({r['id']}) holds the claim of the domain"
        p.add(_item('domain_job_running', 'refusal',
                    f"{what}: a start is refused until that job ends. Its claim runs to {until} for now: a job that "
                    f"runs renews it, one that a restart or a failover of PegaProx cut off keeps it until then, when "
                    f"what it sent to the nodes is over. Plan again once it has run out."))
        return True
    return False


def _mode(p, d, node):
    """How this op takes the domain: 'fresh', or 'resume', 'takeback', 'takeover' of the change
    the row notes as unfinished; None with a refusal for one it may not take on, or while a job
    holds the domain."""
    if _claimed(p, d):
        return None
    pend = d.get('pending')
    if not pend:
        return 'fresh'
    mode = _TAKES.get((pend.get('kind'), p.op)) if pend.get('node') == node else None
    if mode is None:
        p.add(_item('domain_change_pending', 'refusal',
                    f"{_pending_text(pend)}: run that change again to finish it, or take an add back with Remove "
                    f"node, before anything else changes the domain."))
    return mode


def _without(d, node):
    """The status target of the domain row without `node`: the nodes still there are checked,
    and an unfinished change keeps the node sets it is between."""
    t = ocfs2_flows._domain_target(d)
    return dict(t, nodes={k: v for k, v in t['nodes'].items() if k != node})


def _sound(p, target, probes, storages, cnodes, allow=()):
    """ocfs2_flows._domain_sound for a target made here (_without)."""
    res = ocfs2_eval.health(target, probes, storages=storages, cluster_nodes=cnodes)
    blockers = ocfs2_flows.domain_blockers() - set(allow)
    for it in res['items']:
        if it['code'] in blockers and it['severity'] in ('critical', 'warning'):
            p.add(_item(it['code'], 'refusal', it['message'], it.get('node')))
    for u in res['unknown']:
        if u.get('what') == 'probe' or (u.get('node') and u.get('what') in ('configfs', 'cluster.conf', 'o2cb',
                                                                              'heartbeat')):
            p.add(_item('node_unreadable', 'refusal',
                        f"{u.get('node') or 'a node'}: {u.get('what')} could not be read ({u.get('why')}).",
                        u.get('node')))
    return res


def _o2net_items(p, probes, nodes):
    """Refusals for members whose kernel does not tell its o2net peers: neither the check after
    a node starts nor the wait for one that leaves could be judged there."""
    for n in nodes:
        pr = probes.get(n) or {}
        hb = pr.get('o2hb') or {}
        if pr.get('readable') and hb.get('state') == 'ok' and hb.get('available') and hb.get('connected') is None:
            p.add(_item('o2net_state_unreadable', 'refusal',
                        f'{n} does not tell its o2net connections (debugfs o2net/connected_nodes): whether a node '
                        f'that joins or leaves is connected cannot be told.', n))


def _shells(mgr, nodes):
    return nodejobs.open_shells(mgr, nodes, opener=ocfs2_flows._opener)


def _read_on(mgr, node, calls):
    """[result] of `calls` run one after the other over one login to `node`; reads only."""
    shells, errors = _shells(mgr, [node])
    try:
        if node not in shells:
            why = errors.get(node) or 'no login'
            return [{'step': c.step, 'ok': False, 'status': None, 'error': why, 'log': []} for c in calls]
        return [ocfs2_flows._on(shells, [node], c)[node] for c in calls]
    finally:
        nodejobs.close_all(shells)


def _on_each(shells, calls):
    """{node: result} of calls {node: call}, each node its own, FANOUT at a time."""
    from pegaprox.utils.concurrent import run_per_node
    nodes = [n for n in calls if n in shells]
    if not nodes:
        return {}
    each = max(calls[n].timeout for n in nodes) + 30
    got = run_per_node({n: (lambda nn: ocfs2_steps.run(shells[nn], calls[nn])) for n in nodes},
                       max_concurrent=nodejobs.FANOUT, timeout=nodejobs.budget(len(nodes), each))
    return {n: got.get(n) if isinstance(got.get(n), dict) else
            {'step': calls[n].step, 'ok': False, 'status': None, 'error': 'no answer in time', 'log': []}
            for n in nodes}


def _mounted_on(probe, sid, wwid):
    """Whether a probe shows the datastore's own LUN mounted at its mountpoint; None when it
    cannot be told."""
    pr = probe or {}
    mt, bd = pr.get('mounts') or {}, pr.get('blockdev') or {}
    if not pr.get('readable') or mt.get('state') != 'ok' or bd.get('state') != 'ok':
        return None
    mine = (bd['maps'].get(wwid) or {}).get('maj_min')
    mp = ocfs2_files.mountpoint(sid)
    return any(m['target'] == mp and m['maj_min'] == mine for m in mt['mounts']) if mine else False


def _guests_on(p, mgr, node, d, storages):
    """Refusals for guests on `node` whose config, snapshot or unused disk names a storage on a
    datastore of the domain; the names it found."""
    reads = p.ctx['reads']
    on = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s['storeid']) for s in d['datastores']])
    sids = set(on) | {s['storeid'] for s in d['datastores']}
    guests = reads.list('/cluster/resources?type=vm')
    if guests is None:
        p.add(_item('refs_unreadable', 'refusal', 'The guests of the cluster could not be listed.'))
        return []
    mine = [g for g in guests if isinstance(g, dict) and g.get('node') == node]
    hits, unread = ocfs2_flows._guest_refs(mgr, mine, sids)
    for vmid, (key, where) in sorted(hits.items()):
        p.add(_item('guest_on_node_uses_datastore', 'refusal',
                    f'Guest {vmid} on {node} uses a datastore of the domain ({where}, {key}): move it or its disks '
                    f'first.', node))
    if unread:
        p.add(_item('refs_unreadable', 'refusal',
                    f"The configs of {len(unread)} guest(s) on {node} could not be read, the first: {unread[0]}.", node))
    return sorted(hits)


def _ha_rule_items(p, mgr, node, d, storages):
    """A warning per HA rule that keeps guests with disks on the domain's datastores on `node`."""
    rules = p.ctx['reads'].list('/cluster/ha/rules')
    if rules is None:
        p.add(_item('ha_rules_unread', 'info', 'The HA rules of the cluster could not be read; a rule that prefers '
                                                f'{node} for a guest on these datastores is not shown.'))
        return
    on = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s['storeid']) for s in d['datastores']])
    sids = set(on) | {s['storeid'] for s in d['datastores']}
    for r in rules:
        if not isinstance(r, dict) or str(r.get('type') or '') != 'node-affinity':
            continue
        names = {x.split(':', 1)[0].strip() for x in str(r.get('nodes') or '').split(',')}
        if node not in names:
            continue
        vmids = []
        for res in str(r.get('resources') or '').split(','):
            m = re.match(r'^\s*(?:vm|ct):([0-9]{1,9})\s*$', res)
            if m:
                vmids.append(int(m.group(1)))
        guests = [g for g in p.ctx['reads'].list('/cluster/resources?type=vm') or ()
                  if isinstance(g, dict) and ocfs2_health._vmid(g.get('vmid')) in vmids]
        hits, _unread = ocfs2_flows._guest_refs(mgr, guests, sids)
        if hits:
            p.add(_item('ha_rule_prefers_node', 'warning',
                        f"The HA rule {str(r.get('rule') or '?')[:64]} keeps guest(s) "
                        f"{', '.join(map(str, sorted(hits)))} with disks on these datastores on {node}.", node))


# ---------------------------------------------------------------------------
# a node that joins: what it has to bring
# ---------------------------------------------------------------------------

def join_preflight(node, probe, cluster_nodes, domain, member_probes, *, versions=None, resume=False,
                   new_set=None):
    """Whether one node can join the domain `domain` (a row of ocfs2_state): the per-node checks
    of a domain create, its corosync link 0, its Proxmox VE version and kernel next to the
    members', multipath running, no o2cb of this domain left over from an earlier membership,
    an o2net address no member has, and its path budget against the domain's threshold where
    its maps are there already. resume: the node joins in a change that is noted already; it
    may run the domain then, with exactly new_set ([name, number, ip] sorted).

    Returns {'ok', 'items', 'ip', 'nodeid', 'budget'}."""
    E = ocfs2_eval
    items, ip, nodeid = [], None, None
    entry = E._node_entry(cluster_nodes, node)
    if entry is None:
        items.append(E.item('node_not_in_cluster', 'refusal', f'{node} is not a node of this cluster.', node=node))
    else:
        nodeid = E._nodeid(entry)
        if nodeid is None:
            items.append(E.item('nodeid_unreadable', 'refusal', f'The corosync node id of {node} cannot be read.',
                                node=node))
        raw = entry.get('ring0_addr') or entry.get('link0')
        ip = E._ipv4(raw) if raw else None
        if not raw:
            items.append(E.item('link0_missing', 'refusal', f'{node} has no corosync link 0 address.', node=node))
        elif ip is None:
            items.append(E.item('link0_not_ipv4', 'refusal', f'The corosync link 0 address of {node} '
                                                             f'({str(raw)[:64]}) is no IPv4 address; o2net needs one.',
                                node=node))
        if entry.get('ring1_addr') or entry.get('link1'):
            items.append(E.item('corosync_second_link', 'warning',
                                f'{node} has a second corosync link; o2net uses link 0 only, so a failure of link 0 '
                                f'fences the node while corosync stays up.', node=node))
    if not probe or not probe.get('readable'):
        items.append(E.item('probe_unreadable', 'refusal',
                            f"{node} could not be read: {(probe or {}).get('error') or 'no answer'}", node=node))
        return {'ok': False, 'items': items, 'ip': ip, 'nodeid': nodeid, 'budget': None}
    pre = E._node_preflight(node, probe, ip, domain['name'])
    mp = probe.get('multipath') or {}
    missing_mp = mp.get('state') != 'ok' or not mp.get('package_installed') or not mp.get('running')
    if missing_mp:
        # the refusal says it whole; the warning would only repeat half of it
        pre = [i for i in pre if i['code'] != 'multipathd_not_running']
        items.append(E.item('multipath_missing', 'refusal',
                            f'multipath-tools is not installed on {node} or multipathd does not run: set multipath up '
                            f'there the same way as on the members first.', node=node))
    items.extend(pre)
    readable = {n: pr for n, pr in (member_probes or {}).items() if pr and pr.get('readable')}
    vers = E.pve_versions(dict(readable, **{node: probe}), versions)
    v = vers.get(node)
    if v is None:
        items.append(E.item('pve_version_unknown', 'refusal', f'The Proxmox VE version of {node} cannot be read.',
                            node=node))
    elif v < (9, 0, 0):
        items.append(E.item('pve_version_too_old', 'refusal',
                            f'{node} runs Proxmox VE {E._vstr(v)}; OCFS2 datastores need 9.0 or newer.', node=node))
    known = {n: x for n, x in vers.items() if x}
    if len(set(known.values())) > 1:
        items.append(E.item('mixed_pve_versions', 'warning', E.mixed_versions_text(known)))
    series = {n: E._kernel_series(pr['host']['kernel']) for n, pr in dict(readable, **{node: probe}).items()
              if E._ok(pr, 'host')}
    if len({s for s in series.values() if s}) > 1:
        items.append(E.item('mixed_kernel_series', 'warning',
                            'The nodes run different kernel series (' + ', '.join(f'{n} {s}' for n, s in sorted(series.items()))
                            + '): mixed kernels were only tried within one series.'))
    runs = _runs(probe, domain['name'])
    if runs is not None and not (resume and new_set is not None and runs == new_set):
        items.append(E.item('stale_member_running', 'refusal',
                            f"{node} runs o2cb for {domain['name']} with a configuration of its own, left from an "
                            f"earlier membership: stop o2cb there or reboot it first.", node=node))
    if ip and ip in {r['ip'] for r in domain.get('nodes') or ()}:
        items.append(E.item('o2net_ip_taken', 'refusal', f'{ip}, the corosync link 0 address of {node}, is the o2net '
                                                         f'address of a member already.', node=node))
    wwids = {w for w, _u in ocfs2_files.regions_of(domain)} | {s['wwid'] for s in domain.get('datastores') or ()}
    have = set(((probe.get('blockdev') or {}).get('maps') or {})) if E._ok(probe, 'blockdev') else set()
    budget = None
    if wwids <= have:
        budget = E.effective_budget({node: probe}, wwids)
        needed = (budget.get('needed') or budget.get('threshold')) if budget.get('known') else None
        if budget.get('known') and (budget.get('over_cap') or needed > domain['threshold']):
            w = budget.get('worst') or {}
            items.append(E.item('threshold_budget_exceeded', 'refusal',
                                f"The paths of {node} can hold I/O for {budget['budget_s']} s ({w.get('transport')} "
                                f"{w.get('transport_s')} s, {w.get('checks')} no_path_retry checks x {w.get('polling_s')} "
                                f"s), which needs a threshold of {needed}; the domain runs with {domain['threshold']}: "
                                f"a path failover on {node} would fence it. Lower these values there first.",
                                node=node))
        elif not budget.get('known'):
            items.append(E.item('threshold_budget_unknown', 'refusal',
                                f"The path budget of {node} cannot be worked out: "
                                f"{'; '.join((budget.get('problems') or ['unknown'])[:3])}", node=node))
    return {'ok': not E.refused(items), 'items': items, 'ip': ip, 'nodeid': nodeid, 'budget': budget}


def _member_paths(probes, wwids):
    """({wwid: the most active paths any member has}, {wwid: {size: [members]}})"""
    paths, sizes = {}, {}
    for n, pr in sorted(probes.items()):
        if not (pr or {}).get('readable'):
            continue
        mp, bd = pr.get('multipath') or {}, pr.get('blockdev') or {}
        if mp.get('state') == 'ok':
            for dev in mp.get('devices') or ():
                w = dev.get('wwid')
                if w in wwids and isinstance(dev.get('active_paths'), int):
                    paths[w] = max(paths.get(w, 0), dev['active_paths'])
        if bd.get('state') == 'ok':
            for w in wwids:
                m = bd['maps'].get(w)
                if m and isinstance(m.get('size_bytes'), int):
                    sizes.setdefault(w, {}).setdefault(m['size_bytes'], []).append(n)
    return paths, sizes


def _member_rt(probes, targets):
    """{target: the longest replacement timeout of the members' sessions to it}"""
    out = {}
    for _n, pr in sorted(probes.items()):
        if not (pr or {}).get('readable'):
            continue
        sys_, sess = pr.get('iscsi_sys') or {}, pr.get('iscsi') or {}
        if sys_.get('state') != 'ok' or sess.get('state') != 'ok':
            continue
        by_sid = {s['sid']: s for s in sess['sessions']}
        for sid, s in sys_['sessions'].items():
            num = int(sid[len('session'):]) if sid[len('session'):].isdigit() else None
            row = by_sid.get(num)
            if row is None or not isinstance(s.get('recovery_tmo'), int):
                continue
            portal = row.get('portal') or ''
            portal = portal.rsplit(',', 1)[0] if ',' in portal else portal
            t = f"{row.get('target')}@{portal}"
            if t in targets:
                out[t] = max(out.get(t, 0), min(s['recovery_tmo'], 999))
    return out


# ---------------------------------------------------------------------------
# node-add: the plan
# ---------------------------------------------------------------------------

def _plan_node_add(p, reaches):
    got = ocfs2_flows._plan_on_domain(p, False, pending_ok=True)
    if got is None:
        return
    d, online, storages, cnodes, members = got
    node = p.params['node']
    mode = _mode(p, d, node)
    if mode is None:
        return
    pend = d.get('pending') if mode == 'resume' else None
    if node in members:
        p.add(_item('node_in_domain', 'refusal', f'{node} is a node of the domain already.', node))
    if ocfs2_eval._node_entry(cnodes, node) is None:
        p.add(_item('node_not_in_cluster', 'refusal', f'{node} is not a node of this Proxmox VE cluster.', node))
    elif not online.get(node):
        p.add(_item('node_offline', 'refusal', f'{node} is not online in Proxmox VE.', node))
    if len(members) + 1 > ocfs2_eval.MAX_NODES:
        p.add(_item('domain_too_large', 'refusal', f'A domain has at most {ocfs2_eval.MAX_NODES} nodes.'))
    if p.refusals:
        return
    mgr = p.ctx['mgr']
    probes = ocfs2_flows._probe(mgr, members + [node], online, full=False)
    member_probes = {n: probes[n] for n in members}
    ocfs2_flows._domain_sound(p, d, member_probes, storages, cnodes,
                              allow=('domain_change_pending',) if pend else ())
    readable = {n: pr for n, pr in member_probes.items() if pr.get('readable')}
    ocfs2_flows.scripts_refusals(p, member_probes, members, 'a node change of the domain')
    _o2net_items(p, member_probes, members)
    for s in d['datastores']:
        p.add(ocfs2_eval.datastore_held(d, readable, s['storeid']))
        off = sorted(n for n, pr in readable.items() if _mounted_on(pr, s['storeid'], s['wwid']) is False)
        if off:
            p.add(_item('datastore_unmounted_on_member', 'warning',
                        f"{s['storeid']} is not mounted on {', '.join(off)}; the new node mounts it all the same.",
                        off[0]))
    rows = _rows(d)
    pre = join_preflight(node, probes[node], cnodes, d, member_probes, resume=bool(pend),
                         new_set=_set_of(rows + [{'node': node, 'number': pend['number'], 'ip': pend['ip']}])
                         if pend else None)
    p.add(pre['items'])
    ip = pre['ip']
    number = None
    if pend:
        number = pend['number']
        if ip and ip != pend['ip']:
            p.add(_item('pending_differs', 'refusal',
                        f"The unfinished add noted {node} at {pend['ip']}, corosync has {ip} now: take the add back "
                        f"(Remove node) and add the node again.", node))
        ip = pend['ip']
    elif pre['nodeid'] is not None:
        try:
            number = ocfs2_state.o2cb_number(pre['nodeid'], [r['number'] for r in rows], d.get('retired') or ())
        except ocfs2_state.Ocfs2StateError as e:
            # the numbers that left stay retired: refused, never handed out to the new node
            p.add(_item('o2cb_numbers_retired' if e.field == 'retired' else 'o2cb_numbers', 'refusal', str(e)))
    if number is None or not ip:
        return
    hist = ocfs2_state.number_history(d, number)
    if hist:
        p.add(_item('number_used_before', 'warning',
                    f"o2cb number {number} was {hist['node']} until {hist['at'][:10]} ({hist['how']}): {hist['node']} "
                    f"must never come back with its disks as they are.", node))
    try:
        d_new = ocfs2_files.with_nodes(d, rows + [{'node': node, 'number': number, 'ip': ip}])
    except ocfs2_files.Ocfs2FilesError as e:
        # its number or address is a member's: refused above already, said here in case
        if not p.refusals:
            p.add(_item('o2net_ip_taken', 'refusal', f'{node} cannot join with number {number} at {ip}: {e}', node))
        return
    after = len(rows) + 1
    if after % 2 == 0:
        p.add(_item('domain_even_size', 'warning',
                    f'{after} nodes: when half of them lose the other half, the half with the lowest node number '
                    f'survives.'))
    need = [i for i in pre['items'] if i['code'] == 'package_install_needed']
    packages = sorted({x for i in need for x in i.get('packages') or ()})
    if packages and not p.params['packages']:
        p.add(_item('packages_consent', 'refusal', f"{node} lacks {', '.join(packages)}: agree to installing them, "
                                                   f"or install them yourself first.", node))
    first = next((n for n in _by_number(rows) if n in readable), None)
    if first is None:
        return
    runs_here = _runs(probes[node], d['name']) is not None
    san = _san_plan(p, mgr, d, node, first, member_probes, probes[node])
    slots = _slots_plan(p, mgr, d, node, readable, members)
    slot_verdict = _number_slot(p, mgr, d, first, number, skip=bool(pend) and runs_here)
    state, why = ocfs2_flows.firewall_state(mgr, d['name'], [r['ip'] for r in rows])
    if state == 'unknown':
        p.add(_item('firewall_unknown', 'refusal', f'The firewall of the cluster could not be read ({why}).'))
    if p.refusals:
        return
    fmt = 2
    p.ctx.update(domain=d, d_new=d_new, rows=rows, node=node, number=number, ip=ip, members=members, first=first,
                 packages=packages, san=san, mode=mode, previous=d.get('pending'), fmt=fmt,
                 live=[s['storeid'] for s in d['datastores'] if _mounted_on(probes[node], s['storeid'], s['wwid'])],
                 o2cb_up=runs_here)
    p.facts.update(node=node, number=number, address=ip, nodes_after=sorted(r['node'] for r in d_new['nodes']),
                   initiator=san['initiator'], fc_ports=san['fc_ports'],
                   free_slots={sid: v['free'] for sid, v in sorted(slots.items())},
                   budget_s=(pre['budget'] or {}).get('budget_s'), threshold=d['threshold'],
                   packages=packages, mode=mode)
    p.basis.update(members={n: _member_view(member_probes[n], d['name']) for n in members},
                   node=[node, number, ip, _runs(probes[node], d['name'])], lun=san['print'],
                   slots={sid: v['verdict'] for sid, v in sorted(slots.items())}, slot=slot_verdict,
                   firewall=state, mode=mode)
    _add_steps(p, d, node, members, packages, san)


def _san_plan(p, mgr, d, node, first, member_probes, probe):
    """The SAN side of an add: what the members have (size, paths, replacement timeouts, CHAP),
    what the new node has of it, and what the job sets up there. Refusals where the node does
    not meet the members, or PegaProx could not set it up."""
    wwids = sorted({w for w, _u in ocfs2_files.regions_of(d)} | {s['wwid'] for s in d['datastores']})
    targets = list(d.get('targets') or [])
    paths, sizes = _member_paths(member_probes, set(wwids))
    for w in wwids:
        if w not in paths or w not in sizes:
            p.add(_item('lun_missing', 'refusal', f'No member shows {w} as a multipath map with its paths.'))
        elif len(sizes[w]) > 1:
            p.add(_item('lun_size_differs', 'refusal', f'The members read different sizes of {w}.'))
    rt = _member_rt(member_probes, set(targets))
    for t in targets:
        if t not in rt:
            p.add(_item('san_targets_unknown', 'refusal',
                        f'The replacement timeout the members run {t} with cannot be read.'))
    want = {w: max(1, min(SAN_PATHS_MAX, paths.get(w, 1))) for w in wwids}
    calls = [ocfs2_steps.san_setup('read', targets=targets, wwids=wwids, paths=want)]
    here = _read_on(mgr, node, calls)[0]
    there = _read_on(mgr, first, calls)[0]
    out = {'wwids': wwids, 'targets': targets, 'rt': rt, 'paths': want, 'initiator': None, 'fc_ports': [],
           'sizes': {w: next(iter(sizes[w])) for w in wwids if len(sizes.get(w) or ()) == 1},
           'present': False, 'actions': [], 'print': None, 'fc': False,
           'pve_multipath': ((probe.get('multipath') or {}).get('managed_by_pve') is True)}
    for who, r in ((node, here), (first, there)):
        if not r.get('ok'):
            p.add(_item('san_unreadable', 'refusal', f"The iSCSI and multipath state of {who} could not be read: "
                                                     f"{r.get('error') or 'no answer'}.", who))
    if not (here.get('ok') and there.get('ok')):
        return out
    out['initiator'] = here['initiator']
    out['fc_ports'] = sorted(here['fcports'].values())
    out['fc'] = bool(here['fcports'])
    for t in targets:
        auth = there['records'].get(t, {}).get('auth')
        if auth == 'unknown':
            p.add(_item('san_targets_unknown', 'refusal', f'Whether {t} logs in with CHAP cannot be read on {first}.'))
        elif auth == 'chap' and not here['sessions'].get(t):
            iqn, portal = t.split('@', 1)
            p.add(_item('san_chap_by_hand', 'refusal',
                        f'{iqn} at {portal} logs in with CHAP: log {node} in to it with its CHAP user first (iSCSI '
                        f'login on the node), then plan again. PegaProx copies no CHAP secret.', node))
        if not here['records'].get(t, {}).get('present'):
            out['actions'].append(f'iSCSI record of {t} (default interface, startup manual, replacement timeout '
                                  f'{rt.get(t, "?")} s)')
    if not out['pve_multipath']:
        out['actions'] += [f'multipath -a {w}' for w in wwids if not here['listed'].get(w)]
    if out['fc']:
        out['actions'].append('FC rescan of ' + ', '.join(sorted(here['fcports'])))
    if (here['mpconf'], here['mpconfd']) != (there['mpconf'], there['mpconfd']):
        p.add(_item('san_multipath_conf_differs', 'warning',
                    f'The multipath configuration of {node} is not the one of {first} (multipath.conf or conf.d).',
                    node))
    maps = here['maps']
    out['present'] = all(maps.get(w, {}).get('dm') for w in wwids)
    fingerprint = {}
    if out['present']:
        sbs = _read_on(mgr, node, [ocfs2_steps.superblock(w) for w in wwids])
        mine = {(w, u) for w, u in ocfs2_files.regions_of(d)} | {(s['wwid'], s['fs_uuid']) for s in d['datastores']}
        uuid_of = dict(mine)
        for w, sb in zip(wwids, sbs):
            m = maps[w]
            want_size = next(iter(sizes.get(w, {None: []})))
            if want_size is not None and m['size_bytes'] != want_size:
                p.add(_item('lun_size_differs', 'refusal', f'{node} reads {w} with another size than the members.',
                            node))
            if m['active'] < want[w]:
                p.add(_item('paths_short', 'refusal', f'{w} has {m["active"]} active path(s) on {node}, the members '
                                                      f'{want[w]}.', node))
            fs = sb.get('fs') or {}
            if not sb.get('ok') or fs.get('uuid') != uuid_of.get(w) or fs.get('cluster') != d['name'] \
                    or not fs.get('global'):
                p.add(_item('lun_not_of_domain', 'refusal', f'{node} does not read {w} as the volume of the domain on '
                                                            f'it ({sb.get("error") or "another superblock"}).', node))
            fingerprint[w] = [True, m['size_bytes'], m['active'], fs.get('uuid'), fs.get('cluster'), fs.get('global')]
    else:
        fingerprint = {w: [bool(maps.get(w, {}).get('dm'))] for w in wwids}
    if out['actions']:
        p.add(_item('san_actions', 'info', f"On {node}: " + '; '.join(out['actions'])
                    + '. Records and WWIDs added stay if the job fails, and are listed in its result.', node))
    out['print'] = {'maps': fingerprint, 'records': {t: [here['records'].get(t, {}).get('present'),
                                                         there['records'].get(t, {}).get('auth')] for t in targets},
                    'listed': {w: here['listed'].get(w) for w in wwids}, 'rt': rt, 'paths': want}
    return out


def _slots_plan(p, mgr, d, node, readable, members):
    """{storeid: {'verdict', 'free', 'slots'}}: a free node slot on every datastore for the new
    node, and room for its local alloc window."""
    out = {}
    for s in sorted(d['datastores'], key=lambda x: x['storeid']):
        sid = s['storeid']
        at = next((n for n in members if n in readable and _mounted_on(readable[n], sid, s['wwid'])), None) \
            or next(iter(sorted(readable)), None)
        if at is None:
            continue
        sb = _read_on(mgr, at, [ocfs2_steps.superblock(s['wwid'])])[0]
        on = sb.get('mounted_on') if sb.get('ok') else None
        if not isinstance(on, list) or not isinstance(sb.get('slots'), int):
            p.add(_item('superblock_unreadable', 'refusal',
                        f"The slot map of {sid} could not be read on {at}: {sb.get('error') or 'no answer'}.", at))
            continue
        free = sb['slots'] - len([n for n in on if n != node])
        verdict = 'full' if free < 1 else 'last' if free == 1 else 'ok'
        out[sid] = {'verdict': verdict, 'free': free, 'slots': sb['slots']}
        if verdict == 'full':
            p.add(_item('no_free_slot', 'refusal', f'{sid} has no free node slot ({sb["slots"]} slots, all held): '
                                                   f'raise its slots first.'))
        elif verdict == 'last':
            p.add(_item('slots_last_free', 'warning', f'The new node takes the last free slot of {sid}.'))
        la = (s.get('localalloc_mb') or 0) * 1024 * 1024
        limit = s.get('fill_limit') or ocfs2_eval.FILL_LIMIT_DEFAULT
        for n in members:
            m = next((x for x in ((readable.get(n) or {}).get('mounts') or {}).get('mounts') or ()
                      if x['target'] == ocfs2_files.mountpoint(sid) and x.get('check') == 'ok'), None)
            if m and isinstance(m.get('size_bytes'), int) and isinstance(m.get('used_bytes'), int):
                if m['used_bytes'] + la > m['size_bytes'] * limit / 100:
                    p.add(_item('datastore_too_full_for_mount', 'refusal',
                                f'{sid} is too full for another node: its local alloc window of '
                                f'{s.get("localalloc_mb")} MB would take it over its fill limit of {limit} %.'))
                break
    return out


def _number_slot(p, mgr, d, first, number, skip=False):
    """Whether the heartbeat slot of `number` is being written on a region LUN, read from the
    first member; the verdict for the digest."""
    if skip:
        return 'own'
    call = ocfs2_steps.slotwatch(d['name'], number, regions=ocfs2_files.regions_of(d), samples=SLOT_SAMPLES,
                                 every=SLOT_EVERY, disk=True)
    r = _read_on(mgr, first, [call])[0]
    if not r.get('ok'):
        p.add(_item('number_slot_in_use', 'refusal', f'Whether another host writes the heartbeat slot of o2cb number '
                                                     f'{number} cannot be read on {first}: {r.get("error")}.', first))
        return 'unread'
    slots = r['slots']
    if r['verdict'] in ('live', 'slot_active'):
        p.add(_item('number_slot_in_use', 'refusal',
                    f'Another host writes the heartbeat slot of o2cb number {number}: a node that left with that '
                    f'number still runs. Stop it first.'))
    elif r['verdict'] == 'unknown':
        p.add(_item('number_slot_in_use', 'refusal', f'Whether another host writes the heartbeat slot of o2cb number '
                                                     f'{number} cannot be read on {first}.', first))
    if 'unsupported' in slots.values():
        p.add(_item('slot_check_unsupported', 'info', 'Region LUNs with 4K blocks: debugfs reads no heartbeat slots '
                                                      'there; the kernel log of the members still shows a collision.'))
    return r['verdict']


def _add_steps(p, d, node, members, packages, san):
    p.step('unit-states', f'Note on {node} whether o2cb.service is enabled and ocfs2.service masked '
                          f'({ocfs2_steps.UNITS_KEPT}), so taking the node out sets them back')
    if packages:
        p.step('packages', f"Install {', '.join(packages)} on {node} after a dry run that removes and upgrades "
                           f"nothing else")
    p.step('san', f'iSCSI records, logins and multipath for the LUNs of the domain on {node}'
                  + (f": {'; '.join(san['actions'])}" if san['actions'] else ' (all there already)'))
    p.step('san-verify', f'Read every LUN of the domain on {node}: size, paths, the volume on it')
    p.step('hold', f'Hold ocfs2-tools with apt on {node}')
    p.step('files', f'Write the node scripts, units, cluster.conf and domain.conf of the new node set on {node}')
    p.step('units', f'Mask ocfs2.service, reload systemd, enable the SAN and gate units on {node}')
    p.step('firewall', f"Add {node} to the IPSet {ocfs2_eval.ipset_name(d['name'])}")
    p.step('reach', f"Reach TCP {ocfs2_eval.O2NET_PORT} of every member from {node}")
    p.step('slots', 'Read the node slots of every datastore again')
    p.step('intent', 'Note the add in the database before any member changes')
    for n in _by_number(_rows(d)):
        p.step(f'member-{n}', f'{n}: cluster.conf and domain.conf of the new node set, o2cb {MEMBER_MODE}-cluster, '
                              f'checked in configfs; nothing is unmounted')
    p.step('start', f'Run the SAN unit (again where an earlier run left it active) and start o2cb on {node}')
    p.step('connect', f'o2net of {node} connected to every member within {O2NET_WAIT} s')
    p.step('verify', 'Both hashes and configfs on every node, every node heartbeating on every region')
    for s in sorted(d['datastores'], key=lambda x: x['storeid']):
        p.step(f"datastore-{s['storeid']}", f"Mount {s['storeid']} on {node}")
    p.step('retry', f'Enable the retry and trim timers and start the heartbeat watch on {node}')
    p.step('storage', f'Offer the storages of the datastores on {node} too')
    p.step('database', f'Keep {node} as a node of the domain')
    p.step('settle', 'domain.conf with the hash of the new node set only, on every node')


# ---------------------------------------------------------------------------
# node-remove and node-dead: the plans
# ---------------------------------------------------------------------------

def _plan_node_remove(p, reaches):
    got = ocfs2_flows._plan_on_domain(p, False, pending_ok=True)
    if got is None:
        return
    d, online, storages, cnodes, rows_nodes = got
    node = p.params['node']
    mode = _mode(p, d, node)
    if mode is None:
        return
    pend = d.get('pending')
    rows = _rows(d)
    if mode == 'fresh' and node not in rows_nodes:
        mode = 'cleanup'
    elif mode == 'resume' and node not in rows_nodes:
        # the change is noted but the row went: the database step ran, the job broke off after it
        p.add(_item('node_not_member', 'refusal', f'{node} is no node of the domain any more.', node))
        return
    if not online.get(node):
        p.add(_item('node_offline', 'refusal', f'{node} is not online: use Remove as dead for a node that is gone.',
                    node))
        return
    remaining = [n for n in rows_nodes if n != node]
    if mode in ('fresh', 'resume') and len(remaining) < ocfs2_eval.MIN_NODES:
        p.add(_item('domain_would_shrink_below_three', 'refusal',
                    f'A domain keeps at least {ocfs2_eval.MIN_NODES} nodes: add one first, or remove the datastores '
                    f'and the domain.'))
        return
    mgr = p.ctx['mgr']
    probes = ocfs2_flows._probe(mgr, sorted(set(remaining) | {node}), online, full=False)
    pr = probes[node]
    if not pr.get('readable'):
        p.add(_item('node_unreadable', 'refusal', f"{node} could not be read: {pr.get('error') or 'no answer'}.", node))
        return
    if mode == 'cleanup':
        _cleanup_plan(p, d, node, pr)
        return
    member_probes = {n: probes[n] for n in remaining}
    if mode == 'takeback':
        number, ip = pend['number'], pend['ip']
        d_old = ocfs2_files.with_nodes(d, rows + [{'node': node, 'number': number, 'ip': ip}])
        d_new = d
        # its number reached a member's o2cb, or its own: the slot was written, the number is spent
        registered = any(node in [r[0] for r in _runs(probes[n], d['name']) or ()] for n in remaining) \
            or _runs(pr, d['name']) is not None
        ocfs2_flows._domain_sound(p, d, member_probes, storages, cnodes, allow=('domain_change_pending',))
    else:
        me = next(r for r in rows if r['node'] == node)
        number, ip = me['number'], me['ip']
        d_old, d_new = d, ocfs2_files.with_nodes(d, [r for r in rows if r['node'] != node])
        registered = True
        if pend:
            # the node may have stopped o2cb already: the members are what has to be sound
            _sound(p, _without(d, node), member_probes, storages, cnodes, allow=('domain_change_pending',))
        else:
            ocfs2_flows._domain_sound(p, d, probes, storages, cnodes)
    readable = {n: x for n, x in probes.items() if x.get('readable')}
    ocfs2_flows.scripts_refusals(p, member_probes, remaining, 'a node change of the domain')
    _o2net_items(p, member_probes, remaining)
    p.add(ocfs2_eval.node_busy(d, readable, node))
    guests = _guests_on(p, mgr, node, d, storages)
    _ha_rule_items(p, mgr, node, d, storages)
    if node not in (getattr(mgr, 'nodes_in_maintenance', None) or {}):
        p.add(_item('maintenance_recommended', 'info',
                    f'{node} is not in maintenance: put it there first, so HA moves nothing onto it meanwhile.', node))
    after = len(remaining)
    if after % 2 == 0:
        p.add(_item('domain_even_size', 'warning',
                    f'{after} nodes afterwards: when half of them lose the other half, the half with the lowest node '
                    f'number survives.'))
    for s in d['datastores']:
        la = s.get('localalloc_mb')
        rec = ocfs2_eval.recommended_localalloc_mb(s.get('size_bytes') or 0, after, s.get('slots')) \
            if s.get('size_bytes') else None
        if la and rec and rec != la:
            p.add(_item('localalloc_recommendation', 'info',
                        f"The local alloc window of {s['storeid']} stays {la} MB; with {after} nodes the "
                        f"recommendation is {rec} MB, and changing it needs a remount on every node."))
    p.add(_item('iscsi_sessions_stay', 'info', f'The iSCSI sessions of {node} stay: take it out of the host group '
                                               f'on the array, which is what keeps it off the LUNs.', node))
    mounted = sorted(s['storeid'] for s in d['datastores'] if _mounted_on(pr, s['storeid'], s['wwid']))
    changes = _storage_changes(storages, d, sorted(n['node'] for n in d_old['nodes']),
                               sorted(n['node'] for n in d_new['nodes']))
    p.ctx.update(domain=d, d_old=d_old, d_new=d_new, node=node, number=number, ip=ip, members=remaining,
                 mode=mode, previous=pend, registered=registered, mounted=mounted)
    p.facts.update(node=node, number=number, address=ip, nodes_after=sorted(remaining), mounted=mounted,
                   storages=sorted(changes), mode=mode)
    p.basis.update(members={n: _member_view(member_probes[n], d['name']) for n in remaining},
                   node=[node, number, ip, _runs(pr, d['name'])], mounted=mounted, guests=guests, mode=mode,
                   registered=registered, storages=changes)
    p.step('intent', 'Note the removal in the database before anything changes')
    p.step('storage', f"Take {node} out of the storages of the datastores"
           + (f" ({', '.join(sorted(changes))})" if changes else ' (none lists it)'))
    p.step('units', f'Stop the timers and the heartbeat watch on {node}, disable its SAN, gate and datastore units')
    p.step('unmount', f"Unmount {', '.join(mounted) or 'nothing'} on {node} (a busy mount stops the job, nothing is "
                      f"killed)")
    p.step('o2cb', f'Stop o2cb on {node}')
    p.step('gone', f'Wait until no member sees o2cb node {number} heartbeat or connected')
    for n in _by_number([r for r in d_new['nodes']]):
        p.step(f'member-{n}', f'{n}: cluster.conf and domain.conf without {node}, o2cb {MEMBER_MODE}-cluster, checked '
                              f'in configfs')
    p.step('database', f'Forget {node} as a node of the domain' + ('' if registered else ' (its number was never used)'))
    p.step('settle', 'domain.conf with the hash of the new node set only, on every node')
    p.step('firewall', f"Take {node} out of the IPSet {ocfs2_eval.ipset_name(d['name'])}")
    p.step('teardown', f'Stop the gate and SAN units on {node}, remove what PegaProx wrote there (originals back), '
                       f'unmask ocfs2.service, release the apt hold, units as noted before the domain')


def _cleanup_plan(p, d, node, pr):
    """A node that is no node of the domain (taken out as dead, or a take back that went
    wrong) but still has its files and maybe runs it: only its teardown, once nothing OCFS2
    is mounted there."""
    pc, mt = pr.get('pp_conf') or {}, pr.get('mounts') or {}
    conf = ((pc.get('files') or {}).get('domain.conf') or {}) if pc.get('state') == 'ok' else {}
    if conf.get('CLUSTER') != d['name']:
        p.add(_item('node_not_member', 'refusal', f'{node} is no node of the domain and holds none of its files.',
                    node))
        return
    if mt.get('state') != 'ok':
        p.add(_item('node_unreadable', 'refusal', f'Whether anything OCFS2 is mounted on {node} cannot be told.',
                    node))
        return
    for m in mt['mounts']:
        p.add(_item('ocfs2_mounted', 'refusal', f"{m['target']} is an OCFS2 mounted on {node}: unmount it first.",
                    node))
    runs = _runs(pr, d['name']) is not None
    p.ctx.update(domain=d, node=node, mode='cleanup', o2cb_up=runs)
    p.facts.update(node=node, mode='cleanup', o2cb_running=runs)
    p.basis.update(mode='cleanup', node=[node, _runs(pr, d['name'])])
    p.add(_item('cleanup_only', 'info', f'{node} is no node of the domain: only what PegaProx left there is taken '
                                        f'away.', node))
    p.step('units', f'Stop the timers and the heartbeat watch on {node}, disable its PegaProx units')
    if runs:
        p.step('o2cb', f"Stop o2cb on {node}, which still runs {d['name']}")
    p.step('teardown', f'Stop the gate and SAN units on {node}, remove what PegaProx wrote there (originals back), '
                       f'unmask ocfs2.service, release the apt hold, units as noted before the domain')


def _cluster_status(reads):
    """(quorate True/False/None, {node: online True/False}) of /cluster/status."""
    st = reads.list('/cluster/status')
    if st is None:
        return None, {}
    quorate, online = None, {}
    for e in st:
        if not isinstance(e, dict):
            continue
        if e.get('type') == 'cluster':
            quorate = str(e.get('quorate')) in ('1', 'True', 'true')
        elif e.get('type') == 'node' and isinstance(e.get('name'), str):
            online[e['name']] = str(e.get('online')) in ('1', 'True', 'true')
    return quorate, online


def _plan_node_dead(p, reaches):
    got = ocfs2_flows._plan_on_domain(p, False, pending_ok=True)
    if got is None:
        return
    d, online, storages, cnodes, rows_nodes = got
    node = p.params['node']
    mode = _mode(p, d, node)
    if mode is None:
        return
    if node not in rows_nodes:
        p.add(_item('node_not_member', 'refusal', f'{node} is no node of the domain.', node))
        return
    pend = d.get('pending')
    reads = p.ctx['reads']
    quorate, cstate = _cluster_status(reads)
    if quorate is None:
        p.add(_item('pve_unreadable', 'refusal', 'Proxmox VE did not list the state of the cluster.'))
    elif not quorate:
        p.add(_item('cluster_not_quorate', 'refusal', 'The Proxmox VE cluster is not quorate.'))
    if cstate.get(node) or online.get(node):
        p.add(_item('node_online_in_pve', 'refusal', f'{node} is online in Proxmox VE: a node that is up leaves with '
                                                     f'Remove node.', node))
    remaining = [n for n in rows_nodes if n != node]
    if not remaining:
        p.add(_item('domain_would_be_empty', 'refusal', 'No node of the domain would be left: remove the domain.'))
    if p.refusals:
        return
    mgr = p.ctx['mgr']
    rows = _rows(d)
    me = next(r for r in rows if r['node'] == node)
    number, ip = me['number'], me['ip']
    d_new = ocfs2_files.with_nodes(d, [r for r in rows if r['node'] != node])
    probes = ocfs2_flows._probe(mgr, remaining, online, full=False)
    # judged without the dead one: its missing heartbeat is the point, not a reason to refuse.
    # A lost o2net connection is judged once the guard has read the slot (_unconnected)
    allow = ('domain_change_pending',) if pend else ()
    sound = _sound(p, _without(d, node), probes, storages, cnodes, allow=allow + ('o2net_not_connected',))
    readable = {n: x for n, x in probes.items() if x.get('readable')}
    ocfs2_flows.scripts_refusals(p, probes, remaining, 'a node change of the domain')
    _o2net_items(p, probes, remaining)
    guard = _dead_guard(mgr, remaining, number, d)
    p.add(guard['items'])
    _unconnected(p, sound, node, number, guard, d)
    recovery = _recovery_items(p, mgr, d, node, readable, remaining)
    ha = reads.list('/cluster/ha/status/current')
    if ha is None:
        p.add(_item('ha_unread', 'info', 'The HA state of the cluster could not be read.'))
    else:
        mine = sorted(str(e.get('sid')) for e in ha if isinstance(e, dict) and e.get('type') == 'service'
                      and e.get('node') == node)
        if mine:
            p.add(_item('ha_resources_on_dead_node', 'warning',
                        f"HA resources on {node}: {', '.join(mine[:10])}; Proxmox VE HA recovers them once {node} is "
                        f"fenced.", node))
    guests = reads.list('/cluster/resources?type=vm') or []
    sids = {s['storeid'] for s in d['datastores']} | set(ocfs2_eval.storages_on_mounts(
        storages, [ocfs2_files.mountpoint(s['storeid']) for s in d['datastores']]))
    hits, _unread = ocfs2_flows._guest_refs(mgr, [g for g in guests if isinstance(g, dict) and g.get('node') == node],
                                            sids)
    if hits:
        p.add(_item('guests_on_dead_node', 'info',
                    f"Guests on {node} with disks on these datastores: {', '.join(map(str, sorted(hits)))}; their configs "
                    f"stay in /etc/pve/nodes/{node} until moved, PegaProx moves nothing.", node))
    if len(remaining) == 2:
        p.add(_item('domain_two_nodes', 'warning', 'Two nodes are left: a split between them fences one side. Add a '
                                                   'node.'))
    elif len(remaining) == 1:
        p.add(_item('domain_one_node', 'warning', 'One node is left: it keeps running alone. Add nodes.'))
    p.ctx.update(domain=d, d_old=d, d_new=d_new, node=node, number=number, ip=ip, members=remaining, mode=mode,
                 previous=pend, guard=guard['verdicts'])
    p.facts.update(node=node, number=number, address=ip, nodes_after=sorted(remaining),
                   heartbeat_looks=guard['facts'], recovery=recovery, mode=mode)
    p.basis.update(members={n: _member_view(probes[n], d['name']) for n in remaining}, node=[node, number, ip],
                   guard=guard['verdicts'], recovery=recovery, mode=mode)
    p.type_text = [node]
    p.step('intent', 'Note the removal of the dead node in the database before anything changes')
    p.step('dead-check', f'Look again: o2cb node {number} silent on every member and region')
    p.step('storage', f'Take {node} out of the storages of the datastores')
    for n in _by_number(d_new['nodes']):
        p.step(f'member-{n}', f'{n}: cluster.conf and domain.conf without {node}, o2cb {MEMBER_MODE}-cluster, checked '
                              f'in configfs')
    p.step('database', f'Forget {node} as a node of the domain; its number is not handed out again')
    p.step('settle', 'domain.conf with the hash of the new node set only, on every node')
    p.step('firewall', f"Take {node} out of the IPSet {ocfs2_eval.ipset_name(d['name'])}")


def _unconnected(p, sound, node, number, guard, d):
    """The o2net_not_connected items of a node-dead plan's sound check. A member that misses
    the connection to the dead node alone, while that node's slot holds still on every region
    LUN, waits for its eviction: o2net drops a node on the idle timeout or when it boots
    again, o2hb only once its heartbeat was silent for the dead time. Another number, a slot
    that moves or one that was not read is a split, as the status says."""
    slots = {u: v for f in guard['facts'].values() for u, v in (f.get('slots') or {}).items()}
    still = bool(slots) and all(v in ('quiet', 'empty') for v in slots.values())
    for it in sound['items']:
        if it['code'] != 'o2net_not_connected' or it['severity'] not in ('critical', 'warning'):
            continue
        n = it.get('node')
        if not still or it.get('numbers') != [number]:
            p.add(_item(it['code'], 'refusal', it['message'], n))
        else:
            p.add(_item('node_not_evicted', 'refusal',
                        f"{n} still counts o2cb node {number} as heartbeating, without an o2net connection to it: "
                        f"Proxmox VE lists {node} offline and its heartbeat slot holds still, so it went away and "
                        f"is not evicted yet. The members evict it once its heartbeat has been silent for "
                        f"the dead time ({ocfs2_eval.dead_time(d['threshold'])} s); plan again after that.", n))


def _recovery_items(p, mgr, d, node, readable, members):
    """{storeid: 'done' | 'next_mount'}: refusals while a member recovers a node or the slot map
    still lists the dead one."""
    out = {}
    for s in sorted(d['datastores'], key=lambda x: x['storeid']):
        sid = s['storeid']
        on = [n for n in members if n in readable and _mounted_on(readable[n], sid, s['wwid'])]
        if not on:
            out[sid] = 'next_mount'
            p.add(_item('journal_replayed_at_next_mount', 'info', f'No node has {sid} mounted: the journal of {node} '
                                                                  f'is replayed at the next mount.'))
            continue
        busy = False
        for n in on:
            fs = readable[n].get('fs_state') or {}
            vol = (fs.get('volumes') or {}).get(str(s.get('fs_uuid') or '').upper()) if fs.get('state') == 'ok' else None
            if vol and vol.get('recovery_nodes'):
                busy = True
                p.add(_item('recovery_running', 'refusal', f'{sid} on {n} is recovering a node; wait until that has '
                                                           f'ended.', n))
        sb = _read_on(mgr, on[0], [ocfs2_steps.superblock(s['wwid'])])[0]
        listed = sb.get('mounted_on') if sb.get('ok') else None
        if not isinstance(listed, list):
            busy = True
            p.add(_item('slot_not_recovered', 'refusal', f"The slot map of {sid} could not be read on {on[0]}.", on[0]))
        elif node in listed:
            busy = True
            p.add(_item('slot_not_recovered', 'refusal', f'The journal of {node} on {sid} was not replayed yet; wait.'))
        out[sid] = 'busy' if busy else 'done'
    return out


def _dead_guard(mgr, members, number, d, shells=None):
    """{'items', 'verdicts', 'facts'} of looking for o2cb number `number` on every member: its
    heartbeat, its o2net connection, and on the first member its slot on every region LUN.
    The verdicts go into the digest, the sequence numbers do not."""
    own = shells is None
    if own:
        shells, errors = _shells(mgr, members)
    else:
        errors = {}
    try:
        first = members[0]
        calls = {n: ocfs2_steps.slotwatch(d['name'], number, samples=DEAD_SAMPLES, every=DEAD_EVERY) for n in members}
        calls[first] = ocfs2_steps.slotwatch(d['name'], number, regions=ocfs2_files.regions_of(d),
                                             samples=DEAD_SAMPLES, every=DEAD_EVERY, disk=True)
        res = _on_each(shells, calls)
    finally:
        if own:
            nodejobs.close_all(shells)
    items, verdicts, facts = [], {}, {}
    for n in members:
        r = res.get(n) or {'ok': False, 'error': errors.get(n) or 'no login'}
        if not r.get('ok'):
            verdicts[n] = 'unread'
            items.append(_item('dead_guard_unreadable', 'refusal',
                               f"Whether node {number} still heartbeats cannot be read on {n}: {r.get('error')}.", n))
            continue
        verdicts[n] = r['verdict']
        facts[n] = {'live': r['live'], 'net': r['net'], 'slots': r['slots']}
        if r['live']:
            items.append(_item('node_still_heartbeating', 'refusal',
                               f'{n} still sees o2cb node {number} heartbeat: it is not dead, or not evicted yet. Wait '
                               f'for the dead time, or take it out with Remove node if it runs.', n))
        if r['net']:
            items.append(_item('node_o2net_connected', 'refusal', f'o2net of {n} is still connected to node {number}.',
                               n))
        if 'active' in r['slots'].values():
            items.append(_item('node_slot_active', 'refusal',
                               f'The heartbeat slot of node {number} still moves on a region LUN: a host writes it.', n))
        if r['unknown'] and not (r['live'] or r['net'] or 'active' in r['slots'].values()):
            items.append(_item('dead_guard_unreadable', 'refusal',
                               f'Not every look for node {number} on {n} could be read.', n))
        if 'unsupported' in r['slots'].values():
            items.append(_item('slot_check_unsupported', 'info', 'Region LUNs with 4K blocks: their heartbeat slots '
                                                                 'cannot be read with debugfs.', n))
    return {'items': items, 'verdicts': verdicts, 'facts': facts}


# ---------------------------------------------------------------------------
# what the jobs share
# ---------------------------------------------------------------------------

def _member_call(d_from, d_to, gone=None):
    gen_to, o2sha, cfs_to = ocfs2_flows._expected(d_to)
    _g, _o, cfs_from = ocfs2_flows._expected(d_from)
    return ocfs2_steps.member(d_to['name'], mode=MEMBER_MODE, conf_sha=gen_to, o2cb_sha=o2sha, before_sha=cfs_from,
                              after_sha=cfs_to, threshold=d_to['threshold'], regions=ocfs2_files.regions_of(d_to),
                              nodes=d_to['nodes'], gone=gone)


def _member_state(res, d_old, d_new):
    """('old' | 'new' | 'other', why) of a member's verify answer, judged by configfs: the
    cluster.conf of either set goes with it, since a job cut off between the write and the
    register leaves the file one set ahead (the file is written again in any case)."""
    if not res.get('ok'):
        return 'other', res.get('error') or 'no answer'
    old, new = ocfs2_flows._expected(d_old), ocfs2_flows._expected(d_new)
    conf, cfs = res.get('cluster_conf'), res.get('configfs')
    if res.get('o2cb') != 'active' or cfs is None:
        return 'other', f"o2cb is {res.get('o2cb') or 'not running'}"
    if conf in (old[0], new[0]):
        if cfs == new[2]:
            return 'new', None
        if cfs == old[2]:
            return 'old', None
    return 'other', 'it runs neither the node set before nor the one after'


def _files_for(d_from, d_to, fmt=2):
    """cluster.conf of d_to and a domain.conf with the hashes of both, or of d_to alone when
    the two are one."""
    targets, held = d_from.get('targets') or [], d_from.get('held') or []
    ha_maint = d_from.get('ha_maintenance', True)
    if d_from is d_to:
        return ocfs2_files.member_files(d_to, targets, ha_maintenance=ha_maint, held=held, fmt=fmt)
    return ocfs2_files.member_files(d_from, targets, ha_maintenance=ha_maint, held=held, fmt=fmt, transition_to=d_to)


def _switch_member(run, trail, shells, node, d_from, d_to, gone, back_gone, broken):
    step = f'member-{node}'
    run.check(step)
    res = ocfs2_flows._on(shells, [node], ocfs2_steps.verify(d_from['name']))[node]
    state, why = _member_state(res, d_from, d_to)
    if state == 'other':
        raise nodejobs.StepFailed(step, f'{node}: {why}')
    got = ocfs2_flows._install(run, step, shells, [node], files=_files_for(d_from, d_to))[node]
    if state == 'old':
        # pushed before the register: one that fails after it still gets the old set back
        trail.add(f'{node} back on the node set before',
                  _undo_member(run, shells, node, d_from, d_to, back_gone, broken))
    if not got.get('ok'):
        raise nodejobs.StepFailed(step, f"{node}: the node files could not be written: {got.get('error')}")
    if state == 'new':
        run.log(step, 'ok', f'{node} runs the new node set already')
        return
    ocfs2_flows._confirm(step, f'o2cb {MEMBER_MODE}-cluster on {node}')
    res = ocfs2_flows._on(shells, [node], _member_call(d_from, d_to, gone))[node]
    if res.get('lost'):
        log.critical(f"[OCFS2] heartbeat region(s) {', '.join(res['lost'])} stopped on {node} during job {run.id}")
        run.log(step, 'failed', f"A heartbeat region stopped on {node}: {', '.join(res['lost'])}")
    if not res.get('ok'):
        raise nodejobs.StepFailed(step, f"{node}: {res.get('error') or 'no answer'}")
    run.log(step, 'ok', f"{node} runs the new node set ({res['post']['regions']} regions running)")


def _undo_member(run, shells, node, d_from, d_to, gone, broken):
    def fn():
        try:
            got = ocfs2_flows._install(run, 'rollback', shells, [node], files=_files_for(d_to, d_from))[node]
            if not got.get('ok'):
                raise nodejobs.StepFailed('rollback', f"{node}: node files: {got.get('error')}")
            res = ocfs2_flows._on(shells, [node], _member_call(d_to, d_from, gone))[node]
            if not res.get('ok'):
                raise nodejobs.StepFailed('rollback', f"{node}: {res.get('error') or 'no answer'}")
        except nodejobs.StepFailed:
            broken.append(node)
            raise
    return fn


def _members_switch(run, trail, shells, members, d_from, d_to, gone=None, back_gone=None, broken=None):
    """Every member of `members` from the node set of d_from to that of d_to, one at a time in
    o2cb number order; each is checked in configfs before the next is touched."""
    order = sorted(members, key=lambda n: next(r['number'] for r in d_to['nodes'] + d_from['nodes'] if r['node'] == n))
    for n in order:
        _switch_member(run, trail, shells, n, d_from, d_to, gone, back_gone, broken if broken is not None else [])


def _note(run, trail, d, pend, previous, broken):
    """The change noted in the row, compare and set against what the plan saw; its undo puts
    back what was there, unless a member could not be taken back."""
    run.check('intent')
    if not ocfs2_state.set_pending(d['name'], run.cluster_id, pend, expect=previous):
        raise nodejobs.StepFailed('intent', 'Another change of the domain was noted meanwhile; nothing changed')
    name, cid = d['name'], run.cluster_id

    def back():
        if broken:
            raise nodejobs.StepFailed('rollback', f"The change stays noted as unfinished: {', '.join(broken)} could not "
                                                  f"be put back on the node set before")
        if previous is None:
            ocfs2_state.clear_pending(name, cid, job_id=run.id)
        elif not ocfs2_state.set_pending(name, cid, previous, expect=pend):
            raise nodejobs.StepFailed('rollback', 'The note of the change could not be set back')
    trail.add('the note of the change as it was', back)
    run.log('intent', 'ok', ocfs2_eval.PENDING_WHAT.get(pend['kind'], 'The change').format(node=pend['node'])
            + ' is noted')


def _pending(kind, node, number, ip, d_old, d_new, job_id):
    return {'kind': kind, 'node': node, 'number': number, 'ip': ip, 'old_generation': _gen(d_old),
            'new_generation': _gen(d_new), 'job_id': job_id, 'at': _now()}


def _wait_gone(run, shells, members, d, number, deadline_s, step='gone'):
    """Until no member of `members` sees o2cb number `number` heartbeat (node and every region)
    or connected; StepFailed after deadline_s."""
    call = ocfs2_steps.slotwatch(d['name'], number, samples=GONE_SAMPLES, every=GONE_EVERY)
    end = ocfs2_flows._mono() + deadline_s
    while True:
        run.check(step)
        res = ocfs2_flows._on(shells, members, call)
        seen = sorted(n for n, r in res.items() if not r.get('ok') or r['verdict'] != 'quiet')
        if not seen:
            run.log(step, 'ok', f"No member sees node {number} any more ({', '.join(sorted(res))})")
            return
        if ocfs2_flows._mono() >= end:
            what = '; '.join(f"{n}: {res[n].get('error') or res[n].get('verdict')}" for n in seen)
            raise nodejobs.StepFailed(step, f'Node {number} is still seen after {deadline_s} s ({what})')
        ocfs2_flows._sleep(GONE_EVERY)


def _storage_changes(storages, d, before, after):
    """{storage: (old nodes value, new)} of the storages a node change touches: every datastore
    storage, and a storage below a datastore's mountpoint while it is offered on the domain's
    nodes exactly."""
    out = {}
    if storages is None:
        return out
    own = {s['storeid'] for s in d['datastores']}
    below = ocfs2_eval.storages_on_mounts(storages, [ocfs2_files.mountpoint(s) for s in own])
    new = ','.join(sorted(after))
    for e in storages:
        sid = e.get('storage') if isinstance(e, dict) else None
        if sid not in own and (sid not in below or ocfs2_eval.storage_nodes(e) != set(before)):
            continue
        old = e.get('nodes')
        if ocfs2_eval.storage_nodes(e) == set(after):
            continue
        out[sid] = [old if isinstance(old, str) else None, new]
    return out


def _storage_nodes(run, trail, mgr, d, before, after, step='storage'):
    storages = ocfs2_health.pve_list(mgr, '/storage')
    if storages is None:
        raise nodejobs.StepFailed(step, 'The storages of the cluster could not be read')
    changes = _storage_changes(storages, d, before, after)
    for sid, (old, new) in sorted(changes.items()):
        run.check(step)
        ok, why = ocfs2_flows._pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}", {'nodes': new})
        if not ok:
            raise nodejobs.StepFailed(step, f'The nodes of the storage {sid} could not be set: {why}')
        trail.add(f'storage {sid} offered as before', _undo_storage(mgr, sid, old))
    run.log(step, 'ok', f"Storages offered on {', '.join(sorted(after))}: {', '.join(sorted(changes)) or 'none to change'}")


def _undo_storage(mgr, sid, old):
    def fn():
        body = {'nodes': old} if old else {'delete': 'nodes'}
        ok, why = ocfs2_flows._pve_write(mgr, 'PUT', f"/storage/{quote(sid, safe='')}", body)
        if not ok:
            raise nodejobs.StepFailed('rollback', f'The nodes of the storage {sid} could not be set back: {why}')
    return fn


def _ipset_add(run, trail, mgr, cluster_name, ip, ips_after):
    """The node's o2net address in the domain's IPSet; a set or rule that went missing comes
    back with every address. Only the address this job added is taken back."""
    name = ocfs2_eval.ipset_name(cluster_name)
    sets = ocfs2_health.pve_list(mgr, '/cluster/firewall/ipset')
    rules = ocfs2_health.pve_list(mgr, '/cluster/firewall/rules')
    if sets is None or rules is None:
        raise nodejobs.StepFailed('firewall', 'The firewall configuration of the cluster could not be read')
    if not any(str(s.get('name') or '').lower() == name for s in sets):
        ok, why = ocfs2_flows._pve_write(mgr, 'POST', '/cluster/firewall/ipset',
                                         {'name': name, 'comment': ocfs2_flows.IPSET_COMMENT.format(name=cluster_name)})
        if not ok:
            raise nodejobs.StepFailed('firewall', f'The IPSet {name} could not be created: {why}')
        run.log('firewall', 'warning', f'The IPSet {name} was missing; it is there again')
    have = ocfs2_flows._ipset_entries(mgr, name)
    if have is None:
        raise nodejobs.StepFailed('firewall', f'The IPSet {name} could not be read')
    for a in sorted(ips_after):
        if a in have or f'{a}/32' in have:
            continue
        ok, why = ocfs2_flows._pve_write(mgr, 'POST', f"/cluster/firewall/ipset/{quote(name, safe='')}",
                                         {'cidr': a, 'comment': 'o2net'})
        if not ok:
            raise nodejobs.StepFailed('firewall', f'{a} could not be added to {name}: {why}')
        if a == ip:
            trail.add(f'{ip} out of {name} again', lambda: _ipset_drop(mgr, cluster_name, ip, 'rollback'))
    if not ocfs2_flows._our_rules(rules, name):
        ok, why = ocfs2_flows._pve_write(mgr, 'POST', '/cluster/firewall/rules',
                                         {'type': 'in', 'action': 'ACCEPT', 'source': f'+{name}', 'proto': 'tcp',
                                          'dport': str(ocfs2_eval.O2NET_PORT), 'enable': 1, 'pos': 0,
                                          'comment': ocfs2_flows.RULE_COMMENT.format(name=cluster_name)})
        if not ok:
            raise nodejobs.StepFailed('firewall', f'The rule for TCP {ocfs2_eval.O2NET_PORT} could not be created: {why}')
        run.log('firewall', 'warning', f'The rule for TCP {ocfs2_eval.O2NET_PORT} was missing; it is there again')
    state, why = ocfs2_flows.firewall_state(mgr, cluster_name, ips_after)
    if state != 'ok':
        raise nodejobs.StepFailed('firewall', f'The firewall reads otherwise than written: {why}')
    run.log('firewall', 'ok', f'{ip} is in {name}')


def _ipset_drop(mgr, cluster_name, ip, step):
    """The node's address out of the domain's IPSet, as ip or ip/32; nothing to do where it is
    not there."""
    name = ocfs2_eval.ipset_name(cluster_name)
    sets = ocfs2_health.pve_list(mgr, '/cluster/firewall/ipset')
    if sets is None:
        raise nodejobs.StepFailed(step, 'The IPSets of the cluster could not be read')
    if not any(str(s.get('name') or '').lower() == name for s in sets):
        return
    have = ocfs2_flows._ipset_entries(mgr, name)
    if have is None:
        raise nodejobs.StepFailed(step, f'The IPSet {name} could not be read')
    for cidr in (ip, f'{ip}/32'):
        if cidr in have:
            ok, why = ocfs2_flows._pve_write(mgr, 'DELETE',
                                             f"/cluster/firewall/ipset/{quote(name, safe='')}/{quote(cidr, safe='')}")
            if not ok:
                raise nodejobs.StepFailed(step, f'{cidr} could not be taken out of {name}: {why}')


def _settle(run, shells, nodes, d):
    """domain.conf of the domain as the row has it now, one hash each, on `nodes`. The text of
    what stays to do, '' when nothing does: a node that keeps both hashes still mounts."""
    try:
        run.check('settle')
        fresh = ocfs2_state.get_domain(d['name'], run.cluster_id)
        files = {ocfs2_files.DOMAIN_CONF: _files_for(fresh, fresh)[ocfs2_files.DOMAIN_CONF]}
    except (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError) as e:
        left = f"domain.conf keeps the hashes of both node sets on every node ({getattr(e, 'message', str(e))})"
        run.log('settle', 'failed', left)
        return left
    res = ocfs2_flows._install(run, 'settle', shells, nodes, files=files)
    bad = sorted(n for n, r in res.items() if not r.get('ok'))
    if bad:
        left = (f"domain.conf keeps the hashes of both node sets on {', '.join(bad)}: they mount with either, and the "
                f"next change of the domain writes it anew")
        run.log('settle', 'failed', left)
        return left
    run.log('settle', 'ok', f"domain.conf names the new node set only, on {', '.join(sorted(res))}")
    return ''


def _strip_node(run, shells, node, d, b):
    """What PegaProx put on a node that leaves the domain taken away: the SAN and gate units
    stopped, the apt hold, its files (originals back), the fstab lines of the datastores, the
    drop-in, what the node scripts kept for the status, the mask of ocfs2.service, the panic
    settings, HA maintenance the gate asked for, and last the unit states noted before the
    domain. Never raises: what fails is logged and said for the admin."""
    left = []
    step = 'teardown'
    try:
        run.check(step)
    except nodejobs.StepFailed as e:
        return f'Take what PegaProx wrote off {node} by hand: {e.message}'
    # with o2cb down the SAN and gate units stop too, or systemd keeps them active until the
    # node reboots; where o2cb still runs (a cleanup of a node whose o2cb was taken offline by
    # hand) the node refuses the stop of the SAN unit, and that is left to the admin
    res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(ocfs2_flows.units_after_o2cb()))[node]
    if res.get('ok'):
        run.log(step, 'ok', f'Gate and SAN units stopped on {node}')
    else:
        left.append(f"stop the gate and SAN units on {node} once o2cb is down there, or reboot it "
                    f"({res.get('error')})")
    # MK Dec 2026 - the apt hold before the files: with domain.conf gone a second Remove node
    # cannot tell the node for one of the domain any more, and a hold left there would stay
    held = sorted(set(d.get('held') or []) | {ocfs2_flows.HOLD_ALWAYS})
    res = ocfs2_flows._on(shells, [node], ocfs2_steps.apt('unhold', held))[node]
    keep = []
    if res.get('ok'):
        run.log(step, 'ok', f"apt hold of {', '.join(held)} released on {node}")
    else:
        # domain.conf stays: by it a second Remove node tells the node and finishes the teardown
        keep = [ocfs2_files.DOMAIN_CONF]
        left.append(f"release the apt hold of {', '.join(held)} on {node}: {ocfs2_files.DOMAIN_CONF} stays there "
                    f"until then, Remove node again finishes it ({res.get('error')})")
    sids = sorted(s['storeid'] for s in d['datastores'])
    paths = sorted((set(ocfs2_files.bundle_files(b)) | set(ocfs2_files.NODE_FILES)
                    | {ocfs2_files.datastore_conf_path(s) for s in sids}) - set(keep))
    res = ocfs2_flows._install(run, step, shells, [node], releases=paths, fstab_remove=sids, fstab_orig=True)[node]
    if res.get('ok'):
        run.log(step, 'ok', f'PegaProx files removed from {node}, kept originals back')
        foreign = sorted({e['key'] for e in res.get('entries') or () if e['result'] == 'foreign'})
        if foreign:
            run.log(step, 'ok', f"Not written by PegaProx, left as they are: {', '.join(foreign)}")
        ocfs2_flows._fstab_orig_left(run, step, {node: res})
    else:
        left.append(f"remove the PegaProx files and fstab lines from {node} by hand ({res.get('error')})")
    res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(['o2cb-dropin-discard', 'state-discard',
                                                             'unmask:ocfs2.service', 'daemon-reload', 'sysctl-restore',
                                                             'ha-maint-release']))[node]
    if res.get('ok'):
        run.log(step, 'ok', f'State of the node scripts removed, ocfs2.service unmasked, panic settings back and HA '
                            f'maintenance lifted on {node}')
    else:
        left.append(f"remove the state of the node scripts, unmask ocfs2.service, set the panic settings back and "
                    f"lift HA maintenance on {node} by hand ({res.get('error')})")
    if left:
        run.log(step, 'failed', '; '.join(left))
    units = ocfs2_flows._unit_states_back(run, shells, [node])
    said = '; '.join(left)
    said = f'{said[:1].upper()}{said[1:]}.' if said else ''
    return ' '.join(x for x in (said, units) if x)


def _units_off(d):
    sids = sorted(s['storeid'] for s in d['datastores'])
    return ocfs2_flows.units_down() + [f'disable:{ocfs2_files.mount_unit(s)}' for s in sids]


def _units_on(d):
    sids = sorted(s['storeid'] for s in d['datastores'])
    return [f'enable:{ocfs2_files.mount_unit(s)}' for s in sids] + ocfs2_flows.units_up()


def _end(run, trail, step, e, action, what):
    if isinstance(e, (nodejobs.StepFailed, ocfs2_state.Ocfs2StateError, ocfs2_files.Ocfs2FilesError,
                      ocfs2_steps.StepError)):
        ocfs2_flows._end(run, trail, getattr(e, 'step', step), getattr(e, 'message', str(e)), action, what)
        return
    log.error(f"[OCFS2] {run.kind} {run.id} broke off at {step}: {type(e).__name__}: {e}", exc_info=True)
    ocfs2_flows._end(run, trail, step, f'{type(e).__name__} - see the PegaProx log', action, what)


# ---------------------------------------------------------------------------
# node-add: the job
# ---------------------------------------------------------------------------

def run_node_add(run, plan):
    mgr = plan.ctx['mgr']
    d, d_new = plan.ctx['domain'], plan.ctx['d_new']
    node, number, ip = plan.ctx['node'], plan.ctx['number'], plan.ctx['ip']
    members = plan.ctx['members']
    san = plan.ctx['san']
    name = d['name']
    trail = ocfs2_flows._Trail(run)
    broken = []
    step, shells = 'login', {}
    what = f'Node {node} into the OCFS2 domain {name}'
    try:
        shells = ocfs2_flows._open(run, mgr, members + [node])
        here = {node: shells[node]}

        step = 'unit-states'
        run.check(step)
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(['units-keep']))
        if res[node].get('ok'):
            trail.add(f'o2cb.service and ocfs2.service on {node} as they were before', ocfs2_flows._undo_units(
                shells, [node], ['units-restore'], 'unit states'))
        ocfs2_flows._require(run, step, res, 'o2cb.service and ocfs2.service noted as they are')

        if plan.ctx['packages']:
            step = 'packages'
            run.check(step)
            pk = plan.ctx['packages']
            sim = ocfs2_flows._on(shells, [node], ocfs2_steps.apt('simulate', pk))[node]
            if not sim.get('ok') or sim.get('remove') or [u for u in sim.get('upgrade') or [] if u['package'] not in pk]:
                raise nodejobs.StepFailed(step, f"{node}: the dry run of apt would remove or upgrade other packages, or "
                                                f"failed: {sim.get('error') or 'see the node'}")
            ocfs2_flows._require(run, step, ocfs2_flows._on(shells, [node], ocfs2_steps.apt('install', pk)),
                                 f"Installed {', '.join(pk)}; they stay if a later step fails")

        step = 'san'
        run.check(step)
        r = ocfs2_flows._on(shells, [node], ocfs2_steps.san_setup(
            'apply', targets=san['targets'], rt=san['rt'], wwids=san['wwids'], paths=san['paths'],
            pve_multipath=san['pve_multipath'], fc_rescan=san['fc']))[node]
        added = (r.get('added') or {})
        if added.get('records') or added.get('wwids'):
            run.log(step, 'ok', f"Added on {node}, and staying there: "
                    + ', '.join([f'record {t}' for t in added.get('records') or []]
                                + [f'multipath WWID {w}' for w in added.get('wwids') or []]))
        if not r.get('ok'):
            raise nodejobs.StepFailed(step, f"{node}: {r.get('error') or 'no answer'}")
        run.log(step, 'ok', f"Every LUN of the domain has its paths on {node}")

        step = 'san-verify'
        _san_verify(run, shells, mgr, node, d, san)

        step = 'hold'
        run.check(step)
        held = sorted(set(d.get('held') or []) | {ocfs2_flows.HOLD_ALWAYS})
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.apt('hold', held))
        trail.add(f'apt hold released on {node}', ocfs2_flows._undo_apt_hold(shells, ocfs2_flows._good(res), held))
        ocfs2_flows._require(run, step, res, f"apt-mark hold {', '.join(held)}")

        step = 'files'
        run.check(step)
        files = ocfs2_files.bundle_files(plan.ctx['bundle'])
        files.update(ocfs2_files.domain_files(d_new, d.get('targets') or [], ha_maintenance=d.get('ha_maintenance', True),
                                              held=d.get('held') or [], fmt=plan.ctx['fmt']))
        files[ocfs2_files.RECLAIM_CONF] = ocfs2_files.reclaim_conf(d['datastores'])
        files.update(ocfs2_flows.jfence_file())
        files.update(ocfs2_flows.vmlock_file())
        written = sorted(files)
        res = ocfs2_flows._install(run, step, shells, [node], files=files)
        trail.add(f'node files removed from {node}, originals back', _undo_release(run, shells, node, written))
        ocfs2_flows._require(run, step, res, f'{len(files)} node files written')

        step = 'units'
        run.check(step)
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(['daemon-reload', 'mask:ocfs2.service', 'sysctl']
                                                                + ocfs2_flows.units_up(('enable',))))
        trail.add(f'panic settings back, units disabled, ocfs2.service unmasked on {node}', ocfs2_flows._undo_units(
            shells, [node], ['sysctl-restore'] + ocfs2_flows.units_down(('enable',))
            + ['unmask:ocfs2.service', 'daemon-reload'], 'units'))
        ocfs2_flows._require(run, step, res, 'ocfs2.service masked, SAN and gate units enabled')

        step = 'firewall'
        run.check(step)
        _ipset_add(run, trail, mgr, name, ip, [r['ip'] for r in d_new['nodes']])

        step = 'reach'
        run.check(step)
        r = ocfs2_flows._on(shells, [node], ocfs2_steps.reach([x['ip'] for x in d['nodes']], wait=REACH_WAIT))[node]
        if not r.get('ok'):
            # nothing on a member has changed yet
            bad = ', '.join(f'{a} {v}' for a, v in sorted((r.get('reach') or {}).items()) if v != 'ok')
            raise nodejobs.StepFailed(step, f"TCP {ocfs2_eval.O2NET_PORT} of the members cannot be reached from {node}"
                                            f" ({bad or r.get('error')}): check the firewall and the network first")
        run.log(step, 'ok', f"{node} reaches TCP {ocfs2_eval.O2NET_PORT} of every member")

        step = 'slots'
        run.check(step)
        _slots_again(run, shells, plan, d, node, members)

        step = 'intent'
        _note(run, trail, d, _pending('add', node, number, ip, d, d_new, run.id), plan.ctx['previous'], broken)

        _members_switch(run, trail, shells, members, d, d_new, gone=None, back_gone=number, broken=broken)
        # after the start's undo stopped o2cb on the node, the members drop it before they go back.
        # MK Dec 2026 - only where this attempt stops it: a resumed add that found o2cb running
        # there leaves it running, and no member drops a node that runs
        if not plan.ctx['o2cb_up']:
            trail.add(f'no member sees node {number} any more', lambda: _wait_gone(
                run, shells, members, d, number, ocfs2_eval.dead_time(d['threshold']) + GONE_MARGIN, 'rollback'))

        step = 'start'
        run.check(step)
        # a SAN unit an earlier domain left active runs again where o2cb is down; on a resumed
        # add that finds o2cb running already, the run it came up with stays
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(['san-start', 'enable-now:o2cb.service']))
        if not plan.ctx['o2cb_up']:
            trail.add(f'o2cb stopped and disabled on {node}', ocfs2_flows._undo_units(
                shells, [node], ['o2cb-stop', 'o2cb-dropin-discard', 'disable:o2cb.service'], 'o2cb'))
        ocfs2_flows._require_san(run, step, res, f'SAN unit and o2cb running on {node}')

        step = 'connect'
        _connect(run, shells, node, d_new)

        step = 'verify'
        ocfs2_flows._verify_domain(run, shells, members + [node], d_new)

        live = set(plan.ctx['live'])
        for s in sorted(d['datastores'], key=lambda x: x['storeid']):
            sid = s['storeid']
            step = f'datastore-{sid}'
            run.check(step)
            ocfs2_flows._mount_all(run, trail, here, [node], sid, s, name, live=({node} if sid in live else ()))
            ocfs2_flows._probe_step(run, here, [node], sid, True)

        step = 'retry'
        run.check(step)
        later = ('enable-now', 'restart-on-update')
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(ocfs2_flows.units_up(later)))
        trail.add(f'timers and heartbeat watch stopped on {node}', ocfs2_flows._undo_units(
            shells, [node], ocfs2_flows.units_down(later), 'retry'))
        ocfs2_flows._require(run, step, res, 'Retry and trim timers enabled, heartbeat watch started')

        step = 'storage'
        run.check(step)
        _storage_nodes(run, trail, mgr, d, [r['node'] for r in d['nodes']], [r['node'] for r in d_new['nodes']])

        step = 'database'
        run.check(step)
        ocfs2_state.join_domain_node(name, run.cluster_id, node=node, number=number, ip=ip, job_id=run.id,
                                     expect_generation=_gen(d_new))
        trail.undo = []
        trail.settled = f'{node} is a node of the domain; domain.conf may still name both node sets'
        run.log(step, 'ok', f'{node} kept as o2cb node {number}')

        step = 'settle'
        left = _settle(run, shells, members + [node], d)
        ocfs2_flows._audit(run, 'ocfs2.node.add', f"{node} joined the OCFS2 domain {name} as o2cb node {number}, "
                                                  f"{len(d['datastores'])} datastore(s) mounted" + (f'. {left}' if left else ''))
        run.finish('partial' if left else 'done', left)
    except Exception as e:
        _end(run, trail, step, e, 'ocfs2.node.add', what)
    finally:
        nodejobs.close_all(shells)


def _san_verify(run, shells, mgr, node, d, san):
    """The new node reads every LUN as the members do: size, active paths, the volume on it,
    and its paths hold I/O no longer than the domain's threshold allows. Where the plan found
    the maps there already it checked all of this; maps the san step made are checked here."""
    run.check('san-verify')
    r = ocfs2_flows._on(shells, [node], ocfs2_steps.san_setup('read', targets=san['targets'], wwids=san['wwids'],
                                                              paths=san['paths']))[node]
    if not r.get('ok'):
        raise nodejobs.StepFailed('san-verify', f"{node}: {r.get('error') or 'no answer'}")
    uuid_of = dict(ocfs2_files.regions_of(d)) | {s['wwid']: s['fs_uuid'] for s in d['datastores']}
    sizes = san['sizes']
    bad = []
    for w in san['wwids']:
        m = r['maps'].get(w) or {}
        if not m.get('dm'):
            bad.append(f'{w} has no map')
            continue
        if m['active'] < san['paths'][w]:
            bad.append(f"{w} has {m['active']} of {san['paths'][w]} paths")
        if sizes.get(w) and m['size_bytes'] != sizes[w]:
            bad.append(f'{w} has another size')
        sb = ocfs2_flows._on(shells, [node], ocfs2_steps.superblock(w))[node]
        fs = sb.get('fs') or {}
        if not sb.get('ok') or fs.get('uuid') != uuid_of.get(w) or fs.get('cluster') != d['name'] or not fs.get('global'):
            bad.append(f'{w} does not carry the volume of the domain')
    if not bad:
        probe = ocfs2_flows._probe(mgr, [node], {node: True}, full=False)[node]
        wwids = set(san['wwids'])
        budget = ocfs2_eval.effective_budget({node: probe}, wwids) if probe.get('readable') else {'known': False}
        needed = (budget.get('needed') or budget.get('threshold')) if budget.get('known') else None
        if not budget.get('known'):
            bad.append('the path budget cannot be worked out')
        elif budget.get('over_cap') or needed > d['threshold']:
            bad.append(f"its paths hold I/O for {budget['budget_s']} s and need a threshold of {needed}, the domain "
                       f"runs with {d['threshold']}")
    if bad:
        raise nodejobs.StepFailed('san-verify', f"{node}: {'; '.join(bad)}; nothing outside {node} has changed")
    run.log('san-verify', 'ok', f"{node} reads all {len(san['wwids'])} LUNs of the domain as the members do")


def _slots_again(run, shells, plan, d, node, members):
    """The slot verdicts of the plan, read again under the claim; any difference stops the job."""
    want = plan.basis.get('slots') or {}
    got = {}
    for s in sorted(d['datastores'], key=lambda x: x['storeid']):
        at = members[0]
        sb = ocfs2_flows._on(shells, [at], ocfs2_steps.superblock(s['wwid']))[at]
        on = sb.get('mounted_on') if sb.get('ok') else None
        if not isinstance(on, list) or not isinstance(sb.get('slots'), int):
            raise nodejobs.StepFailed('slots', f"The slot map of {s['storeid']} could not be read on {at}")
        free = sb['slots'] - len([n for n in on if n != node])
        got[s['storeid']] = 'full' if free < 1 else 'last' if free == 1 else 'ok'
    if got != want:
        raise nodejobs.StepFailed('slots', f'The node slots changed since the plan ({got} against {want}): make a new '
                                           f'plan')
    run.log('slots', 'ok', 'Every datastore has a slot for the new node, as in the plan')


def _connect(run, shells, node, d_new):
    """o2net of the new node connected to every member and every node heartbeating, within
    O2NET_WAIT; past it the step fails and the rollback stops o2cb there before o2quo could
    fence it."""
    numbers = {r['number'] for r in d_new['nodes']}
    own = next(r['number'] for r in d_new['nodes'] if r['node'] == node)
    end = ocfs2_flows._mono() + O2NET_WAIT
    while True:
        run.check('connect')
        r = ocfs2_flows._on(shells, [node], ocfs2_steps.verify(d_new['name']))[node]
        hb = r.get('heartbeat') or {}
        peers = set(r.get('connected') or ())
        if r.get('ok') and r.get('connected') is not None and numbers - {own} <= peers \
                and numbers <= set(hb.get('livenodes') or ()):
            run.log('connect', 'ok', f"o2net of {node} is connected to node(s) {' '.join(map(str, sorted(peers)))}")
            return
        if ocfs2_flows._mono() >= end:
            lack = sorted(numbers - {own} - peers)
            raise nodejobs.StepFailed('connect', f"o2net of {node} is not connected to node(s) "
                                                 f"{' '.join(map(str, lack)) or '?'} after {O2NET_WAIT} s"
                                      + ('' if r.get('ok') else f" ({r.get('error')})"))
        ocfs2_flows._sleep(O2NET_EVERY)


# ---------------------------------------------------------------------------
# node-remove and node-dead: the jobs
# ---------------------------------------------------------------------------

def run_node_remove(run, plan):
    if plan.ctx['mode'] == 'cleanup':
        return _run_cleanup(run, plan)
    mgr = plan.ctx['mgr']
    d, d_old, d_new = plan.ctx['domain'], plan.ctx['d_old'], plan.ctx['d_new']
    node, number, ip = plan.ctx['node'], plan.ctx['number'], plan.ctx['ip']
    members, mode = plan.ctx['members'], plan.ctx['mode']
    name = d['name']
    trail = ocfs2_flows._Trail(run)
    broken = []
    step, shells = 'login', {}
    what = f"Node {node} out of the OCFS2 domain {name}" + (' (an add taken back)' if mode == 'takeback' else '')
    try:
        shells = ocfs2_flows._open(run, mgr, members + [node])

        step = 'intent'
        if mode == 'takeback':
            # the add stays the change on record, now in this job's name: the rows still lack the node
            pend = _pending('add', node, number, ip, d_new, d_old, run.id)
        else:
            pend = _pending('remove', node, number, ip, d_old, d_new, run.id)
        _note(run, trail, d, pend, plan.ctx['previous'], broken)

        step = 'storage'
        run.check(step)
        _storage_nodes(run, trail, mgr, d, [r['node'] for r in d_old['nodes']], [r['node'] for r in d_new['nodes']])

        step = 'units'
        run.check(step)
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(_units_off(d)))
        trail.add(f'units of {node} enabled again', ocfs2_flows._undo_units(shells, [node], _units_on(d), 'units'))
        ocfs2_flows._require(run, step, res, f'Timers and heartbeat watch stopped, PegaProx units disabled on {node}')

        step = 'unmount'
        run.check(step)
        gone = []
        # MK Dec 2026 - in the trail before the first unmount: a second one that is busy raises,
        # and the first one has to come back all the same. It lists what this job unmounted
        trail.add(f'the datastores this job unmounted on {node} mounted again', _undo_mounts(shells, node, gone))
        for s in sorted(d['datastores'], key=lambda x: x['storeid']):
            sid = s['storeid']
            r = ocfs2_flows._on(shells, [node], ocfs2_steps.unmount(sid))[node]
            if r.get('ok') and not r.get('already'):
                gone.append(sid)
            if r.get('busy'):
                raise nodejobs.StepFailed(step, f"{node}: {r.get('error')}. Nothing was killed: stop what uses it, then "
                                                f"remove the node again")
            if not r.get('ok'):
                raise nodejobs.StepFailed(step, f"{node}: {sid}: {r.get('error')}")
        run.log(step, 'ok', f"Unmounted on {node}: {', '.join(gone) or 'nothing was mounted'}")

        step = 'o2cb'
        run.check(step)
        ocfs2_flows._confirm(step, f'o2cb stop on {node}, which leaves the OCFS2 domain {name}')
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(['o2cb-stop', 'disable:o2cb.service']))
        stopped = res[node].get('ok') or any(a['action'] == 'o2cb-stop' and a['result'] == 'done'
                                             for a in res[node].get('actions') or [])
        if stopped:
            trail.add(f'o2cb online again on {node}', ocfs2_flows._undo_units(
                shells, [node], ['o2cb-dropin-restore', 'san-start', 'enable-now:o2cb.service'],
                'o2cb', run=run))
        ocfs2_flows._require(run, step, res, f'o2cb stopped and disabled on {node}')

        step = 'gone'
        run.check(step)
        _wait_gone(run, shells, members, d, number, ocfs2_eval.dead_time(d['threshold']) + GONE_MARGIN)

        _members_switch(run, trail, shells, members, d_old, d_new, gone=number, back_gone=None, broken=broken)

        step = 'database'
        run.check(step)
        how = 'removed' if plan.ctx['registered'] else None
        ocfs2_state.leave_domain_node(name, run.cluster_id, node=node, how=how, job_id=run.id,
                                      expect_generation=_gen(d_new))
        trail.undo = []
        trail.settled = f'{node} is out of the domain; what PegaProx left on {node} is listed'
        run.log(step, 'ok', f"{node} forgotten" + (f'; o2cb number {number} is not handed out again' if how else ''))

        step = 'settle'
        left = [_settle(run, shells, members, d)]
        step = 'firewall'
        try:
            run.check(step)
            _ipset_drop(mgr, name, ip, step)
            run.log(step, 'ok', f'{ip} is out of {ocfs2_eval.ipset_name(name)}')
        except nodejobs.StepFailed as e:
            left.append(f'Take {ip} out of the IPSet {ocfs2_eval.ipset_name(name)} by hand: {e.message}')
            run.log(step, 'failed', left[-1])
        step = 'teardown'
        left.append(_strip_node(run, shells, node, d, plan.ctx['bundle']))
        left = ' '.join(x for x in left if x)
        ocfs2_flows._audit(run, 'ocfs2.node.remove', f'{what} done' + (f'. {left}' if left else ''))
        run.finish('partial' if left else 'done', left)
    except Exception as e:
        _end(run, trail, step, e, 'ocfs2.node.remove', what)
    finally:
        nodejobs.close_all(shells)


def _undo_release(run, shells, node, paths):
    """The files a job wrote on `node` released: the originals it kept come back, the rest
    goes, and a file it never got to write (the package's /etc/default/o2cb on a write that
    failed) stays as it is."""
    def fn():
        res = ocfs2_flows._install(run, 'rollback', shells, [node], releases=sorted(paths))[node]
        if not res.get('ok'):
            raise nodejobs.StepFailed('rollback', f"node files on {node}: {res.get('error')}")
    return fn


def _undo_mounts(shells, node, sids):
    def fn():
        bad = []
        for sid in sids:
            r = ocfs2_flows._on(shells, [node], ocfs2_steps.mount(sid))[node]
            if not r.get('ok'):
                bad.append(f"{sid}: {r.get('error')}")
        if bad:
            raise nodejobs.StepFailed('rollback', f"mount on {node}: {'; '.join(bad)}")
    return fn


def _run_cleanup(run, plan):
    """The teardown of a node that is no node of the domain any more."""
    mgr = plan.ctx['mgr']
    d, node = plan.ctx['domain'], plan.ctx['node']
    step, shells = 'login', {}
    what = f"What the OCFS2 domain {d['name']} left on {node}"
    try:
        shells = ocfs2_flows._open(run, mgr, [node])
        step = 'units'
        run.check(step)
        res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(_units_off(d)))
        ocfs2_flows._require(run, step, res, f'PegaProx units of {node} stopped and disabled')
        if plan.ctx['o2cb_up']:
            step = 'o2cb'
            run.check(step)
            ocfs2_flows._confirm(step, f'o2cb stop on {node}')
            res = ocfs2_flows._on(shells, [node], ocfs2_steps.units(['o2cb-stop', 'disable:o2cb.service']))
            ocfs2_flows._require(run, step, res, f'o2cb stopped and disabled on {node}')
        step = 'teardown'
        left = _strip_node(run, shells, node, d, plan.ctx['bundle'])
        ocfs2_flows._audit(run, 'ocfs2.node.remove', f'{what} taken away' + (f'. {left}' if left else ''))
        run.finish('partial' if left else 'done', left)
    except Exception as e:
        _end(run, None, step, e, 'ocfs2.node.remove', what)
    finally:
        nodejobs.close_all(shells)


def run_node_dead(run, plan):
    mgr = plan.ctx['mgr']
    d, d_new = plan.ctx['domain'], plan.ctx['d_new']
    node, number, ip = plan.ctx['node'], plan.ctx['number'], plan.ctx['ip']
    members = plan.ctx['members']
    name = d['name']
    trail = ocfs2_flows._Trail(run)
    broken = []
    step, shells = 'login', {}
    what = f'Dead node {node} out of the OCFS2 domain {name}'
    try:
        shells = ocfs2_flows._open(run, mgr, members)

        step = 'intent'
        _note(run, trail, d, _pending('dead', node, number, ip, d, d_new, run.id), plan.ctx['previous'], broken)

        step = 'dead-check'
        run.check(step)
        guard = _dead_guard(mgr, members, number, d, shells=shells)
        if guard['verdicts'] != plan.ctx['guard'] or any(i['severity'] == 'refusal' for i in guard['items']):
            said = '; '.join(i['message'] for i in guard['items'] if i['severity'] == 'refusal')
            raise nodejobs.StepFailed(step, f'Node {number} does not look as in the plan any more'
                                            + (f': {said}' if said else '') + '. Nothing on a member changed')
        run.log(step, 'ok', f'Node {number} is silent on every member and region, as in the plan')

        step = 'storage'
        run.check(step)
        _storage_nodes(run, trail, mgr, d, [r['node'] for r in d['nodes']], [r['node'] for r in d_new['nodes']])

        _members_switch(run, trail, shells, members, d, d_new, gone=number, back_gone=None, broken=broken)

        step = 'database'
        run.check(step)
        ocfs2_state.leave_domain_node(name, run.cluster_id, node=node, how='dead', job_id=run.id,
                                      expect_generation=_gen(d_new))
        trail.undo = []
        trail.settled = f'{node} is out of the domain'
        run.log(step, 'ok', f'{node} forgotten; o2cb number {number} is not handed out again')

        step = 'settle'
        left = [_settle(run, shells, members, d)]
        step = 'firewall'
        try:
            run.check(step)
            _ipset_drop(mgr, name, ip, step)
            run.log(step, 'ok', f'{ip} is out of {ocfs2_eval.ipset_name(name)}')
        except nodejobs.StepFailed as e:
            left.append(f'Take {ip} out of the IPSet {ocfs2_eval.ipset_name(name)} by hand: {e.message}')
            run.log(step, 'failed', left[-1])
        left = ' '.join(x for x in left if x)
        ocfs2_flows._audit(run, 'ocfs2.node.dead',
                           f'{what}: {node} must not come back with its disks as they are; reinstall it before it '
                           f'joins again, and pvecm delnode {node} if that is not done' + (f'. {left}' if left else ''))
        run.finish('partial' if left else 'done', left)
    except Exception as e:
        _end(run, trail, step, e, 'ocfs2.node.dead', what)
    finally:
        nodejobs.close_all(shells)


PLANS = {'node-add': _plan_node_add, 'node-remove': _plan_node_remove, 'node-dead': _plan_node_dead}
RUNNERS = {'node-add': run_node_add, 'node-remove': run_node_remove, 'node-dead': run_node_dead}


# ---------------------------------------------------------------------------
# outside the jobs: the delnode guard, the status look
# ---------------------------------------------------------------------------

def membership_refusal(cluster_id, node):
    """(status, why) when `pvecm delnode node` must wait, else None: 409 for a node of an
    OCFS2 domain of the cluster (a node row, or the node of an unfinished change), 503 when the
    database cannot tell. Taken out of the cluster first, the node keeps its o2cb number and
    slot in every member's o2cb."""
    try:
        domains = ocfs2_state.list_domains(cluster_id)
    except Exception as e:
        log.warning(f"[OCFS2] domains of {cluster_id} unreadable for the delnode guard: {e}")
        return 503, 'Whether the node is a node of an OCFS2 domain could not be read; nothing was changed'
    for d in domains:
        pend = d.get('pending') or {}
        if node in {n['node'] for n in d['nodes']} or pend.get('node') == node:
            label = d.get('display_name') or d['name']
            return 409, (f"{node} is a node of the OCFS2 domain {label} ({d['name']}): remove it there first (Remove "
                         f"node, or Remove as dead for a node that is gone)")
    return None


def held_by_failed(hb, lacking):
    """{node number: [region UUID]} of the nodes of `lacking` (live in o2hb, no o2net
    connection) that o2hb counts live only through failed regions of the o2hb answer `hb`.
    A failed region reads no slot any more, so every node that was live in it stays live
    there, and o2hb keeps a node live while any region has it. A node some region that
    writes still sees, or a region whose number or node list is not read, makes it a split."""
    failed = hb.get('failed_regions')
    regions = hb.get('regions') or {}
    if failed is None or not regions:
        return {}
    out = {}
    for k in lacking:
        through, alone = [], True
        for u, r in regions.items():
            num, live = r.get('num'), r.get('livenodes') or []
            # the node itself is live in every region that writes: an empty list was not read
            if num is None or (num not in failed and not live):
                alone = False
                break
            if k in live:
                if num not in failed:
                    alone = False
                    break
                through.append(u)
        if alone and through:
            out[k] = sorted(through)
    return out


def _held_text(n, who, words, pinned=False):
    # with a mount and 3 regions or fewer o2cb lets no region go, so Repair refuses there
    way = ('Bring the LUN of the failed region back, or run Repair regions with Take the domain down for it, which '
           'leaves the failed region out' if pinned else 'Repair regions removes the failed region')
    return (f"{n} counts {who} as heartbeating only through the failed {', '.join(words)}: o2net has no "
            f"connection to it and the regions that write saw its heartbeat stop, so it is down, but a failed region "
            f"reads no heartbeat any more and o2hb never reports it gone. Until then the DLM does not evict it (locks "
            f"it held stay held, its journal is not recovered), and a datastore not mounted on {n} does not mount "
            f"there. {way}: o2hb then reports it down, the DLM evicts it and OCFS2 "
            f"recovers its journal (nothing to recover after a clean unmount). Add heartbeat LUN does not help: a new "
            f"region becomes a quorum region only once it sees every node o2hb counts live, and {who} never writes "
            f"to it.")


def items(look):
    """The membership part of the status: a domain node the cluster lost, a domain below three
    nodes, a node that sees another one heartbeat without an o2net connection to it (a split,
    or a node that is gone and that only a failed region keeps live), and a heartbeat region
    on a single path device instead of its multipath map."""
    E = ocfs2_eval
    d, name = look.domain, look.domain['cluster_name']
    numbers = {n: (v or {}).get('number') for n, v in (d.get('nodes') or {}).items()}
    names_of = {v: k for k, v in numbers.items() if v is not None}
    out = []
    if look.managed:
        names = {(e.get('node') or e.get('name')) for e in look.cluster_nodes or () if isinstance(e, dict)}
        # an empty list tells nothing: Proxmox VE lists at least the node that answers
        if names:
            for n in sorted(numbers):
                if n not in names:
                    out.append(E.item('node_left_cluster', 'critical',
                                      f'{n} is a node of the domain but no node of the Proxmox VE cluster any more: '
                                      f'remove it from the domain (Remove as dead).', node=n))
        if numbers and len(numbers) < E.MIN_NODES:
            out.append(E.item('domain_below_three', 'critical',
                              f'The domain runs with {len(numbers)} node(s): a split or one more failure stops it. '
                              f'Add a node.'))
    # o2cb keeps every region while a node has a mount and the domain runs 3 or fewer
    pinned = len(d.get('regions') or ()) <= 3 and any(
        ((pr.get('mounts') or {}).get('mounts') or ()) for pr in look.readable.values() if isinstance(pr, dict))
    for n, p in sorted(look.readable.items()):
        hb = p.get('o2hb') or {}
        if hb.get('state') == 'ok' and hb.get('available') and hb.get('connected') is not None \
                and hb.get('livenodes') is not None:
            lacking = sorted(set(hb['livenodes']) - {numbers.get(n)} - set(hb['connected']))
            held = held_by_failed(hb, lacking)
            split = [k for k in lacking if k not in held]
            if split:
                out.append(E.item('o2net_not_connected', 'critical',
                                  f"{n} sees node(s) {' '.join(map(str, split))} heartbeat without an o2net connection: "
                                  f"o2quo fences one side within the idle timeout. A node that crashed shows the same "
                                  f"until the others evict it, about the dead time after the crash.", node=n,
                                  numbers=split))
            if held:
                gone = sorted(held)
                who = ', '.join(f'node {k} ({names_of[k]})' if k in names_of else f'node {k}' for k in gone)
                uuids = sorted({u for k in gone for u in held[k]})
                out.append(E.item('heartbeat_node_held', 'critical', _held_text(n, who, [E.region_words(d, u)
                                                                                          for u in uuids], pinned),
                                  node=n, numbers=gone, regions=uuids))
        c = ((p.get('configfs') or {}).get('clusters') or {}).get(name) \
            if (p.get('configfs') or {}).get('state') == 'ok' else None
        for uuid, r in sorted(((c or {}).get('regions') or {}).items()):
            dev = r.get('dev')
            if dev and not _DM.fullmatch(dev):
                out.append(E.item('heartbeat_region_on_path', 'critical',
                                  f'Heartbeat region {uuid} runs on {dev} on {n}, a single path instead of its '
                                  f'multipath map: losing that path takes the region.', node=n, region=uuid))
    members = [{'node': n, 'number': numbers[n]} for n in sorted(numbers, key=lambda x: (numbers[x] is None,
                                                                                          numbers[x] or 0, x))]
    return out, [], {'members': members}, {}


def public(view):
    """The node names only: the o2cb numbers are for a cluster administrator."""
    return {'members': [{'node': m.get('node')} for m in (view or {}).get('members') or ()]}


def watch_nodes(t):
    """The nodes taken out of a managed domain as dead and not back in it: the status looks at
    them too while Proxmox VE lists them online."""
    if not t.get('managed'):
        return []
    try:
        d = ocfs2_state.get_domain(t['name'], t['cluster_id'])
    except Exception as e:
        log.debug(f"[OCFS2] retired nodes of {t.get('name')} unreadable: {e}")
        return []
    if d is None:
        return []
    members = {n['node'] for n in d['nodes']}
    return sorted({r['node'] for r in d.get('retired') or () if r.get('how') == 'dead' and r['node'] not in members})


def back_items(name, probes):
    """A critical item for each watched node whose configfs runs the domain again."""
    out = []
    for n, p in sorted(probes.items()):
        if p and p.get('readable') and _runs(p, name) is not None:
            out.append(ocfs2_eval.item('dead_node_back', 'critical',
                                       f'{n} was removed from the domain as dead and runs it again: remove it with Remove '
                                       f'node (it takes away what PegaProx left there), or reinstall it.', node=n))
    return out
