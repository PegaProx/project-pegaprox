# -*- coding: utf-8 -*-
"""Add and remove a cetrafs datastore, with their checks and their rollback - MK Dec 2026

Highly experimental in PegaProx (docs/cetrafs.md). A datastore is one cetrafs volume that
PegaProx mounts on each of its nodes (the unit pegaprox-cetrafs@<storeid> and its conf, see
core/cetrafs.py) and that Proxmox VE sees as a shared directory storage on the mount.

  add      the id is new to Proxmox VE; every node of it has the module for its running
           kernel, the node scripts of this PegaProx and the device, which holds a cetrafs
           volume with one UUID on all of them and is used nowhere yet. Then the conf and the
           unit on the first node, the rest after it, every mount checked, and the directory
           storage created and read back. Any failure takes back what was done and says the
           step.
  remove   refused while a guest config, a volume, a backup job or an HA resource uses the
           storage; then the storage is disabled, every unit stopped (a busy mount refuses,
           and everything is started and enabled again), the storage deleted, the units
           disabled and the confs removed. A conf left on a node without its storage (after
           a remove that broke off) is cleaned by a remove of that id as well.
  guests   the guests with a volume on the datastores, read from their content lists and the
           configs of those guests only, with the aio of each disk there.
  restart  mounts a datastore again on one node after cetrafs stopped its mount there or its
           unit failed: refused while it runs or a guest with a disk on it runs on that node.
  luns     the LUNs the nodes see and what keeps each from a cetrafs volume (core/cetrafs.py,
           lun_list), for the guided add.
  format   mkfs.cetra on one empty LUN, from one node, after a fresh read of every picked node
           that finds it empty there; the new volume read back on all of them.

None touches a storage of the upstream plugin's type. The callers hand
in run(node, steps) -> ([(rc, out)], None) or (None, why), one login per call, and
fan(nodes, fn, each) -> {node: result}.
"""

import logging
import re
from urllib.parse import quote

from pegaprox.core import cetrafs, nodejobs

log = logging.getLogger(__name__)

API_TIMEOUT = 30
# MK Dec 2026 - the guests of the datastores: configs of these many guests at most, so many at a
# time, within this budget; the restart reads the guests of one node, a few more of them
GUESTS_MAX = 400
NODE_GUESTS_MAX = 1000
GUEST_FANOUT = 8
GUESTS_BUDGET = 120
# nodes a content list is asked of before a datastore counts as not read
CONTENT_TRIES = 3


# ---------------------------------------------------------------------------
# the cluster API
# ---------------------------------------------------------------------------

def _url(mgr, path):
    return f"https://{mgr.host}:{mgr.api_port}/api2/json{path}"


def _read(mgr, path):
    """(status, data) of a GET; (0, None) when nothing came back."""
    try:
        resp = mgr._api_get(_url(mgr, path), timeout=API_TIMEOUT)
    except Exception as e:
        log.debug(f"[cetrafs] GET {path} failed: {type(e).__name__}")
        return 0, None
    if getattr(resp, 'status_code', None) != 200:
        return getattr(resp, 'status_code', 0) or 0, None
    try:
        return 200, resp.json().get('data')
    except Exception:
        return 0, None


def _list(mgr, path):
    st, data = _read(mgr, path)
    if st != 200 or not isinstance(data, list):
        return None
    return [e for e in data if isinstance(e, dict)]


# what a proxy or gateway answers when the API did not: the write may have been done all the same
_NO_ANSWER = frozenset((0, 502, 503, 504, 596, 599))


def _send(mgr, method, path, data=None):
    """(ok, why, lost) of a write to the cluster API. lost: no answer of Proxmox VE itself came
    (none at all, or a gateway's), so the write may have been done; a refusal it answered is
    not lost (MK Dec 2026)."""
    fn = {'POST': mgr._api_post, 'PUT': mgr._api_put, 'DELETE': mgr._api_delete}[method]
    kw = {'timeout': API_TIMEOUT}
    if data is not None:
        kw['data'] = data
    try:
        resp = fn(_url(mgr, path), **kw)
    except Exception as e:
        return False, f'no answer ({type(e).__name__})', True
    code = getattr(resp, 'status_code', None)
    if code == 200:
        return True, None, False
    try:
        from pegaprox.api.helpers import pve_refusal
        text, _errs = pve_refusal(resp.text, f'HTTP {code}')
    except Exception:
        text = f'HTTP {code if code is not None else "?"}'
    return False, nodejobs.short(text, 300), not isinstance(code, int) or code in _NO_ANSWER


def _write(mgr, method, path, data=None):
    """(ok, why) of a write to the cluster API."""
    ok, why, _lost = _send(mgr, method, path, data)
    return ok, why


def _sp(sid):
    return f"/storage/{quote(sid, safe='')}"


def _listed(mgr, sid):
    """True when Proxmox VE lists the storage now, False when it does not, None when the list
    could not be read. A write whose answer got lost may have been done all the same: what
    follows it reads back first (MK Dec 2026)."""
    got = _list(mgr, '/storage')
    if got is None:
        return None
    return any(e.get('storage') == sid for e in got)


# ---------------------------------------------------------------------------
# on the nodes
# ---------------------------------------------------------------------------

def _answer(got, i, why):
    """(rc, out) of step i of a run, (None, None) when it did not run."""
    if why or not got or len(got) <= i:
        return None, None
    return got[i]


def _node_steps(run, node, sid, steps):
    """[node_result()] of actions of NODE_SCRIPT on one node, one login: steps [(action,
    payload, timeout)]."""
    got, why = run(node, [(cetrafs.NODE_SCRIPT, cetrafs.node_request(a, sid, p), t) for a, p, t in steps])
    out = []
    for i in range(len(steps)):
        rc, text = _answer(got, i, why)
        out.append(dict(cetrafs.node_result(255, ''), error_code='no_login', error=why or 'no answer')
                   if rc is None else cetrafs.node_result(rc, text))
    return out


def _node_step(run, node, action, sid, payload='', timeout=60):
    """node_result() of one action of NODE_SCRIPT on one node."""
    return _node_steps(run, node, sid, [(action, payload, timeout)])[0]


def _fanned(nodes, got, what):
    """{node: result} of a fan-out, a node without a result as one that gave none in time."""
    out = {}
    for n in nodes:
        r = got.get(n) if isinstance(got, dict) else None
        out[n] = r if isinstance(r, dict) else dict(cetrafs.node_result(124, ''), error_code='timeout',
                                                     error=f'no result in time; {what} may still be going on')
    return out


def _status(run, fan, nodes):
    """{node: node_facts()} of the status script on the nodes."""
    def one(n):
        got, why = run(n, [(cetrafs.STATUS_SCRIPT, None, cetrafs.STATUS_TIMEOUT)])
        rc, out = _answer(got, 0, why)
        if rc is None:
            return cetrafs.unreadable(n, why or 'no answer')
        if rc != 0:
            return cetrafs.unreadable(n, f'no answer within {cetrafs.STATUS_TIMEOUT} s' if rc == 124
                                      else f'the read failed (exit code {rc})')
        return cetrafs.node_facts(n, out)
    got = fan(nodes, one, cetrafs.STATUS_TIMEOUT)
    return {n: got.get(n) if isinstance(got.get(n), dict) and 'readable' in got[n]
            else cetrafs.unreadable(n, 'no answer in time') for n in nodes}


def _brief(res):
    return {k: res.get(k) for k in ('ok', 'result', 'error_code', 'error', 'log', 'holders')}


def _undo_nodes(run, fan, sid, nodes):
    """Stop and drop the datastore on the nodes; [{node, ok, error}] of what did not go."""
    def one(n):
        stop, drop = _node_steps(run, n, sid, [('stop', '', cetrafs.STOP_TIMEOUT), ('drop', '', cetrafs.DROP_TIMEOUT)])
        # a stop that left the mount makes the drop refuse as well: the stop says why
        bad = stop if not stop['ok'] else drop if not drop['ok'] else None
        return {'node': n, 'ok': bad is None, 'error_code': (bad or {}).get('error_code'),
                'error': (bad or {}).get('error'), 'holders': (bad or {}).get('holders') or []}
    got = fan(nodes, one, cetrafs.STOP_TIMEOUT + cetrafs.DROP_TIMEOUT)
    return [got.get(n) if isinstance(got.get(n), dict) else
            {'node': n, 'ok': False, 'error_code': 'timeout', 'error': 'no result in time', 'holders': []}
            for n in nodes]


# ---------------------------------------------------------------------------
# add
# ---------------------------------------------------------------------------

def _refusal(node, code, text):
    return {'node': node, 'code': code, 'text': text}


def precheck(node, facts, check, ship):
    """What keeps `node` from taking the datastore: [{node, code, text}], [] when nothing does.
    facts from the status script, check the node_result() of the check action."""
    if not facts or not facts.get('readable'):
        return [_refusal(node, 'node_unreadable', f"{node} could not be read: {(facts or {}).get('error')}")]
    out = []
    if facts.get('kernel_supported') is not True:
        out.append(_refusal(node, 'kernel_unsupported',
                            f"{node} runs kernel {facts.get('kernel') or '(unknown)'}: cetrafs is built for 7.0 to 7.3 "
                            f"only."))
    ready = cetrafs.module_ready(facts)
    if ready is not True:
        out.append(_refusal(node, 'module_missing',
                            f'{node} has no cetrafs module for its running kernel: install cetrafs there first.'
                            if ready is False else
                            f'whether {node} has a cetrafs module for its running kernel could not be read.'))
    cur = cetrafs.bundle_current(facts, ship)
    if cur is not True:
        out.append(_refusal(node, 'scripts_outdated',
                            f'{node} does not have the cetrafs node scripts of this PegaProx: update the node '
                            f'scripts first.' if cur is False else
                            f'whether {node} has the cetrafs node scripts of this PegaProx could not be read.'))
    if not check or not check.get('ok'):
        out.append(_refusal(node, 'check_failed', f"the device check on {node} did not run: "
                                                  f"{(check or {}).get('error') or 'no answer'}"))
        return out
    f = check.get('facts') or {}
    if f.get('device') != 'yes':
        out.append(_refusal(node, 'device_missing', f'{node} has no block device at that path.'))
        return out
    fs, uuid, link = f.get('fstype'), f.get('uuid'), f.get('link')
    if fs != 'cetrafs' or not cetrafs.UUID_RE.fullmatch(uuid or ''):
        out.append(_refusal(node, 'not_cetrafs',
                            f'the device holds no cetrafs volume on {node}' +
                            (f' but {fs}' if fs and fs != '-' and fs != 'cetrafs' else '') +
                            ': format it first, the LUN list of the add formats an empty LUN.'))
    elif link != 'same':
        out.append(_refusal(node, 'uuid_elsewhere',
                            f'on {node} the volume {uuid} is named on another device than this one (a copy of the '
                            f'LUN, or a path outside multipath).' if link == 'other' else
                            f'on {node} udev names no device with the volume {uuid}.'))
    if f.get('used_at') not in (None, '-'):
        out.append(_refusal(node, 'device_in_use', f"the device is mounted on {node} already, at {f['used_at']}."))
    if f.get('mp') not in (None, '-'):
        out.append(_refusal(node, 'mountpoint_busy', f"{node} has a {f['mp']} mount on the mountpoint already."))
    if f.get('conf') == 'yes':
        out.append(_refusal(node, 'conf_exists',
                            f'{node} still has a cetrafs conf of this id: remove the datastore of that id first, '
                            f'which cleans it.'))
    return out


def _storage_check(mgr, sid, nodes, mode, pre):
    """[] when the storage reads back as created, else what differs."""
    st, e = _read(mgr, _sp(sid))
    if st != 200 or not isinstance(e, dict):
        return ['the storage could not be read back']
    bad = []
    if e.get('type') != 'dir' or cetrafs._norm(e.get('path')) != cetrafs.mountpoint(sid):
        bad.append('type or path')
    if str(e.get('shared', 0)).strip().lower() not in cetrafs._TRUE:
        bad.append('shared')
    ism = str(e.get('is_mountpoint') or '').strip().lower()
    if ism not in cetrafs._TRUE and cetrafs._norm(e.get('is_mountpoint')) != cetrafs.mountpoint(sid):
        bad.append('is_mountpoint')
    if cetrafs.snapshot_mode_of(e) != mode:
        bad.append('snapshot mode')
    # PVE leaves the key out for its default, which is metadata for qcow2 on a directory
    if (str(e.get('preallocation') or '').strip() or cetrafs.PREALLOC_DEFAULT) != pre:
        bad.append('preallocation')
    if sorted({n.strip() for n in str(e.get('nodes') or '').split(',') if n.strip()}) != sorted(nodes):
        bad.append('nodes')
    return bad


def add_datastore(mgr, known, p, run, fan, ship):
    """(status, answer) of a datastore add. known {node: online}, p from cetrafs.add_params(),
    ship from cetrafs.shipped()."""
    sid, dev, mode, pre = p['storage'], p['device'], p['snapshot_mode'], p['preallocation']
    out = {'success': False, 'storage': sid, 'device': dev, 'snapshot_mode': mode, 'preallocation': pre,
           'experimental': True}

    def fail(status, code, error, **extra):
        return status, dict(out, error=error, error_code=code, **extra)

    storages = _list(mgr, '/storage')
    if storages is None:
        return fail(502, 'cetrafs_pve_unreadable', 'Proxmox VE did not list the storages')
    if any(e.get('storage') == sid for e in storages):
        return fail(409, 'cetrafs_storage_exists', f'Proxmox VE has a storage {sid} already')
    wanted = p['nodes']
    if wanted is not None:
        stray = [n for n in wanted if n not in known]
        if stray:
            return fail(400, 'cetrafs_bad_request', f"Not nodes of this cluster: {', '.join(stray[:10])}")
        off = [n for n in wanted if not known[n]]
        if off:
            return fail(409, 'cetrafs_node_offline', f"Not online in Proxmox VE: {', '.join(off[:10])}", nodes=off)
        todo = list(wanted)
    else:
        todo = sorted(n for n, on in known.items() if on)
    if not todo:
        return fail(409, 'cetrafs_no_node', 'No online node to add the datastore on')
    if ship is None:
        return fail(500, 'cetrafs_bundle_unreadable', 'The cetrafs node scripts of this PegaProx could not be read')

    check_req = cetrafs.node_request('check', sid, dev)

    def look(n):
        got, why = run(n, [(cetrafs.STATUS_SCRIPT, None, cetrafs.STATUS_TIMEOUT),
                           (cetrafs.NODE_SCRIPT, check_req, cetrafs.CHECK_TIMEOUT)])
        rc, text = _answer(got, 0, why)
        if rc is None:
            facts = cetrafs.unreadable(n, why or 'no answer')
        elif rc != 0:
            facts = cetrafs.unreadable(n, f'the read failed (exit code {rc})')
        else:
            facts = cetrafs.node_facts(n, text)
        rc2, text2 = _answer(got, 1, why)
        return {'facts': facts, 'check': None if rc2 is None else cetrafs.node_result(rc2, text2)}
    got = fan(todo, look, cetrafs.STATUS_TIMEOUT + cetrafs.CHECK_TIMEOUT)
    looks = {n: got.get(n) if isinstance(got.get(n), dict) else
             {'facts': cetrafs.unreadable(n, 'no answer in time'), 'check': None} for n in todo}

    skipped = []
    if wanted is None:
        nodes = []
        for n in todo:
            if cetrafs.module_ready(looks[n]['facts']) is True:
                nodes.append(n)
            else:
                f = looks[n]['facts']
                skipped.append({'node': n, 'why': f.get('error') if not f.get('readable') else
                                'no cetrafs module for its running kernel'})
        if not nodes:
            return fail(409, 'cetrafs_no_node', 'No online node has a cetrafs module for its running kernel',
                        skipped=skipped)
    else:
        nodes = todo
    refusals = []
    for n in nodes:
        refusals += precheck(n, looks[n]['facts'], looks[n]['check'], ship)
    uuids = sorted({(looks[n]['check'] or {}).get('facts', {}).get('uuid') for n in nodes} - {None, '-'})
    if not refusals and len(uuids) != 1:
        refusals.append(_refusal(None, 'uuid_differs', 'The nodes see different cetrafs volumes at that path: '
                                                       + ', '.join(uuids)))
    # MK Dec 2026 - the volume the guided add listed or formatted: another one at that path since
    # (a LUN replaced or formatted again on the storage system) is not the one the admin picked
    elif not refusals and p.get('uuid') and uuids[0].lower() != p['uuid']:
        refusals.append(_refusal(None, 'uuid_changed', f"The nodes see the cetrafs volume {uuids[0]} at that path, "
                                                       f"not {p['uuid']}: read the LUNs again"))
    if refusals:
        return fail(409, 'cetrafs_precheck_failed', 'The datastore cannot be added: ' + refusals[0]['text'],
                    refusals=refusals, skipped=skipped, nodes=nodes)
    uuid = uuids[0]
    out.update(uuid=uuid, nodes=nodes, skipped=skipped)
    conf = cetrafs.datastore_conf(sid, dev, uuid)

    # the first node alone: a volume that does not mount there is no reason to try the others
    results = {nodes[0]: _node_step(run, nodes[0], 'up', sid, conf, cetrafs.UP_TIMEOUT)}
    touched = [nodes[0]]
    if results[nodes[0]]['ok'] and nodes[1:]:
        touched = list(nodes)
        rest = fan(nodes[1:], lambda n: _node_step(run, n, 'up', sid, conf, cetrafs.UP_TIMEOUT),
                   cetrafs.UP_TIMEOUT)
        results.update(_fanned(nodes[1:], rest, 'the mount'))
    per_node = [dict(_brief(results[n]), node=n) for n in touched]
    failed = [n for n in touched if not results[n]['ok']]
    if failed:
        undo = _undo_nodes(run, fan, sid, touched)
        first = results[failed[0]]
        return fail(502, 'cetrafs_add_failed', f"{failed[0]} did not mount {sid}: {first.get('error')}",
                    step='mount', results=per_node, rollback=undo)

    body = cetrafs.storage_body(sid, nodes, mode, pre)
    ok, why, lost = _send(mgr, 'POST', '/storage', body)
    # a refusal is no entry of this add, also when an entry of that id is listed now (a generic
    # create that came first); only a lost answer is read back
    there = True if ok else (_listed(mgr, sid) if lost else False)
    if not ok and there is not True:
        undo = _undo_nodes(run, fan, sid, touched)
        if there is None:
            # neither the write nor the read-back answered: the storage may be there or not
            return fail(502, 'cetrafs_add_failed',
                        f'Proxmox VE did not confirm the storage {sid} ({why}), and its storage list could not be '
                        f'read: check whether {sid} exists before you add it again', step='storage',
                        results=per_node, rollback=undo, unconfirmed=True)
        return fail(502, 'cetrafs_add_failed', f'Proxmox VE did not create the storage {sid}: {why}',
                    step='storage', results=per_node, rollback=undo)
    # created, also when only its answer got lost: the read-back below holds it to what was asked
    bad = _storage_check(mgr, sid, nodes, mode, pre)
    if bad:
        undo = []
        if ok:
            dok, dwhy = _write(mgr, 'DELETE', _sp(sid))
            if not dok:
                undo.append({'node': None, 'ok': False, 'error_code': 'storage', 'holders': [],
                             'error': f'the storage {sid} could not be deleted again: {dwhy}'})
        else:
            # the answer got lost and the entry reads otherwise: it may be another's, it stays
            undo.append({'node': None, 'ok': False, 'error_code': 'storage', 'holders': [],
                         'error': f'a storage {sid} is there that may not be the one of this add, so it was '
                                  f'not deleted: check it'})
        undo += _undo_nodes(run, fan, sid, touched)
        return fail(502, 'cetrafs_add_failed', f"The storage {sid} reads back otherwise ({', '.join(bad)})",
                    step='verify', results=per_node, rollback=undo, **({} if ok else {'unconfirmed': True}))
    return 200, dict(out, success=True, results=per_node, path=cetrafs.mountpoint(sid))


# ---------------------------------------------------------------------------
# remove
# ---------------------------------------------------------------------------

def _references(mgr, nodes, sid, storages):
    """[{code, text}] of what still uses the storage: volumes, guest configs (snapshots and
    unused disks too), backup jobs, HA resources; what could not be read refuses as well. The
    OCFS2 datastore remove asks the same."""
    from pegaprox.core import ocfs2_flows
    got = ocfs2_flows._references(mgr, ocfs2_flows._Reads(mgr), nodes, [sid], storages)
    items = []
    for i in got.get('items') or ():
        text = i.get('message') or ''
        # the OCFS2 wording asks for a plan; here the remove is simply asked again
        if text.endswith('enable it and plan again.'):
            text = text[:-len('plan again.')] + 'remove the datastore again.'
        items.append({'code': i.get('code'), 'text': text})
    return items, got.get('found')


def remove_datastore(mgr, known, sid, run, fan):
    """(status, answer) of a datastore remove. known {node: online}."""
    out = {'success': False, 'storage': sid, 'experimental': True}

    def fail(status, code, error, **extra):
        return status, dict(out, error=error, error_code=code, **extra)

    storages = _list(mgr, '/storage')
    if storages is None:
        return fail(502, 'cetrafs_pve_unreadable', 'Proxmox VE did not list the storages')
    entry = next((e for e in storages if e.get('storage') == sid), None)
    if entry is not None and entry.get('type') == 'cetrafs':
        return fail(409, 'cetrafs_plugin_storage',
                    f'{sid} is a storage of the upstream cetrafs plugin type: PegaProx does not manage it and does '
                    f'not change it')
    if entry is not None and entry.get('type') != 'dir':
        return fail(404, 'cetrafs_not_a_datastore', f'{sid} is no cetrafs datastore of PegaProx')
    online = sorted(n for n, on in known.items() if on)
    facts = _status(run, fan, online)
    unread = sorted(n for n in known if n not in facts or not facts[n].get('readable')
                    or facts[n].get('confs') is None)
    named = {}
    for n, f in facts.items():
        c = (f.get('confs') or {}).get(sid) if f.get('readable') else None
        if c:
            named.setdefault(sid, []).append((n, c))
    with_conf = sorted(n for n, _c in named.get(sid, []))
    if entry is not None:
        d = cetrafs.datastore_entry(entry, named)
        if d is None:
            # a node that was not read (offline too) may hold the conf that makes it one: said, so
            # its row stays and keeps the generic delete off the entry
            return fail(404, 'cetrafs_not_a_datastore',
                        f'{sid} is a directory storage no cetrafs conf of PegaProx names: PegaProx leaves it alone',
                        unread=unread)
        held = [n for n in (d['nodes'] or sorted(known)) if n in known]
        missing = [n for n in held if n in unread]
        if missing:
            return fail(409, 'cetrafs_node_unreachable',
                        f"{', '.join(missing[:10])} could not be read: a node of the datastore keeps its unit, so "
                        f"nothing was removed; remove it again once every node of it answers", nodes=missing)
        # Proxmox VE lists no content of a datastore mounted nowhere (is_mountpoint): its images
        # stay on the LUN whatever happens here, so only the guests, backup jobs and HA count then
        mounted = [n for n, f in facts.items() if f.get('readable') and any(
            cetrafs._norm(m.get('target')) == d['path'] for m in (f.get('mounts') or ()))]
        blind = [n for n, f in facts.items() if f.get('readable') and f.get('mounts') is None]
        listed = storages if mounted or blind else [e for e in storages if e.get('storage') != sid]
        out['content_checked'] = listed is storages
        refs, found = _references(mgr, mounted or with_conf or held, sid, listed)
        if refs:
            return fail(409, 'cetrafs_in_use', f'{sid} is still in use: ' + refs[0]['text'], refusals=refs,
                        found=found)
    elif not with_conf:
        return fail(404, 'cetrafs_not_a_datastore', f'Neither Proxmox VE nor a node has a cetrafs datastore {sid}')
    out.update(nodes=with_conf, unchecked=[n for n in unread if n not in with_conf])

    # a failed remove brings back what was there before it: a storage the operator had disabled
    # stays disabled, and a unit that did not run before is not started (MK Dec 2026). A unit
    # whose state was not read goes up again, as every unit did before
    was_disabled = entry is not None and cetrafs._disabled(entry)

    if entry is not None:
        ok, why, lost = _send(mgr, 'PUT', _sp(sid), {'disable': 1})
        if not ok:
            undo = []
            if lost and not was_disabled:
                # the disable may have been done all the same: the storage goes on again
                ok2, why2 = _write(mgr, 'PUT', _sp(sid), {'delete': 'disable'})
                if not ok2:
                    undo.append({'node': None, 'ok': False, 'error_code': 'storage', 'holders': [],
                                 'error': f'the storage {sid} may be disabled and could not be enabled again: {why2}'})
            return fail(502, 'cetrafs_remove_failed', f'The storage {sid} could not be disabled: {why}', step='disable',
                        rollback=undo, **({'unconfirmed': True} if lost else {}))

    def ran(n):
        u = ((facts.get(n) or {}).get('units') or {}).get(sid)
        return not isinstance(u, dict) or u.get('active') not in ('inactive', 'failed')

    def back_up(stopped):
        """Start the units that ran again and enable the storage, after a stop or a delete failed."""
        undo = []
        stopped = [n for n in stopped if ran(n)]
        if stopped:
            got = fan(stopped, lambda n: _node_step(run, n, 'start', sid, timeout=cetrafs.UP_TIMEOUT),
                      cetrafs.UP_TIMEOUT)
            for n, r in _fanned(stopped, got, 'the mount').items():
                if not r['ok']:
                    undo.append({'node': n, 'ok': False, 'error_code': r.get('error_code'), 'error': r.get('error'),
                                 'holders': []})
        if entry is not None and not was_disabled:
            ok2, why2 = _write(mgr, 'PUT', _sp(sid), {'delete': 'disable'})
            if not ok2:
                undo.append({'node': None, 'ok': False, 'error_code': 'storage', 'holders': [],
                             'error': f'the storage {sid} could not be enabled again: {why2}'})
        return undo

    got = fan(with_conf, lambda n: _node_step(run, n, 'stop', sid, timeout=cetrafs.STOP_TIMEOUT), cetrafs.STOP_TIMEOUT)
    stops = _fanned(with_conf, got, 'the unmount')
    per_node = [dict(_brief(stops[n]), node=n) for n in with_conf]
    left = [n for n in with_conf if not stops[n]['ok']]
    if left:
        # every unit goes up again, also where the mount stayed: the refused stop left that unit
        # failed, and a start of a volume that is mounted already counts as done
        undo = back_up(with_conf)
        busy = [n for n in left if stops[n].get('error_code') == 'still-mounted']
        if busy:
            return fail(409, 'cetrafs_busy', f'{sid} is still in use on {", ".join(busy[:10])} and stays mounted '
                                             f'there; nothing was removed', step='stop', results=per_node,
                        rollback=undo)
        return fail(502, 'cetrafs_remove_failed', f"{left[0]} did not unmount {sid}: {stops[left[0]].get('error')}",
                    step='stop', results=per_node, rollback=undo)

    if entry is not None:
        ok, why = _write(mgr, 'DELETE', _sp(sid))
        gone = (_listed(mgr, sid) is False) if not ok else True
        if not gone:
            # still listed, or the list could not be read: the units go up again either way, and an
            # unread list is said so (enabling a storage that is gone after all fails and is named)
            undo = back_up(with_conf)
            extra = {'unconfirmed': True} if _listed(mgr, sid) is None else {}
            return fail(502, 'cetrafs_remove_failed', f'Proxmox VE did not delete the storage {sid}: {why}',
                        step='storage', results=per_node, rollback=undo, **extra)

    got = fan(with_conf, lambda n: _node_step(run, n, 'drop', sid, timeout=cetrafs.DROP_TIMEOUT), cetrafs.DROP_TIMEOUT)
    drops = _fanned(with_conf, got, 'the clean-up')
    per_node = [dict(_brief(drops[n]), node=n) for n in with_conf]
    left = [n for n in with_conf if not drops[n]['ok']]
    if left:
        # the storage is gone: what is left on those nodes is an orphan conf, which a remove of
        # the same id cleans
        return fail(502, 'cetrafs_remove_failed',
                    f"The storage {sid} is deleted, but {left[0]} kept its unit or conf: "
                    f"{drops[left[0]].get('error')}; remove it again to clean that up",
                    step='drop', results=per_node)
    return 200, dict(out, success=True, results=per_node)


# ---------------------------------------------------------------------------
# the guests on the datastores
# ---------------------------------------------------------------------------

AIO_MODES = ('io_uring', 'native', 'threads')
_DRIVE = re.compile(r'(?:ide|sata|scsi|virtio)[0-9]{1,2}')
# what a running guest keeps open on a storage: its drives, the EFI and TPM state, the root and
# mount points of a container. An unused disk or the vmstate of a snapshot is not opened
_OPEN = {'qemu': re.compile(r'(?:ide|sata|scsi|virtio)[0-9]{1,2}|efidisk0|tpmstate0'),
         'lxc': re.compile(r'rootfs|mp[0-9]{1,3}')}
_VMID = re.compile(r'[1-9][0-9]{0,8}')


def _vmid(value):
    s = str(value) if isinstance(value, (int, str)) and not isinstance(value, bool) else ''
    return int(s) if _VMID.fullmatch(s) else None


def _guest_index(resources):
    """{vmid: row} of /cluster/resources?type=vm, the rows of a known type on a node name only."""
    out = {}
    for g in resources or ():
        v, node, kind = _vmid(g.get('vmid')), g.get('node'), g.get('type')
        if v and kind in ('qemu', 'lxc') and isinstance(node, str) and cetrafs._NODE.fullmatch(node):
            out[v] = g
    return out


def _content_vmids(mgr, sid, entry, nodes):
    """{vmid} of the guest volumes on a datastore, read on the first of `nodes` that answers,
    CONTENT_TRIES at most; None when none did. Shared: every node lists the same. Images, and
    the root disks of containers where the storage takes them (the add gives it images only)."""
    kinds = ['images']
    if 'rootdir' in [c.strip() for c in str((entry or {}).get('content') or '').split(',')]:
        kinds.append('rootdir')
    for n in nodes[:CONTENT_TRIES]:
        base = f"/nodes/{quote(n, safe='')}/storage/{quote(sid, safe='')}/content"
        got = [_list(mgr, f'{base}?content={k}') for k in kinds]
        if all(g is not None for g in got):
            return {v for g in got for e in g for v in (_vmid(e.get('vmid')),) if v}
    return None


def _configs(mgr, todo):
    """{vmid: config, None where it could not be read} of todo {vmid: (node, type)},
    GUEST_FANOUT at a time and GUESTS_BUDGET for all of them."""
    from pegaprox.utils.concurrent import run_per_node
    if not todo:
        return {}

    def one(vmid):
        node, kind = todo[vmid]
        st, cfg = _read(mgr, f"/nodes/{quote(node, safe='')}/{kind}/{vmid}/config")
        return cfg if st == 200 and isinstance(cfg, dict) else None
    got = run_per_node({v: one for v in todo}, max_concurrent=GUEST_FANOUT, timeout=GUESTS_BUDGET, whole=True)
    return {v: got.get(v) if isinstance(got.get(v), dict) else None for v in todo}


def _on_storage(cfg, sid, kind):
    """([keys], [disks]) of a guest config: what of it on the storage sid is open while the guest
    runs, and for a VM its disks there with their aio (None: not set, Proxmox VE then uses
    io_uring). A container has no aio."""
    from pegaprox.core import ocfs2_eval
    keys, disks = [], []
    rx = _OPEN.get(kind)
    # scsi2 before scsi10, as Proxmox VE shows them
    held = [k for k, v in (cfg or {}).items() if rx and isinstance(k, str) and rx.fullmatch(k) and isinstance(v, str)]
    for k in sorted(held, key=lambda k: (k.rstrip('0123456789'), int(k[len(k.rstrip('0123456789')):] or 0))):
        v = cfg[k]
        vol, opts = ocfs2_eval.drive_options(v)
        if ':' not in vol or vol.split(':', 1)[0] != sid:
            continue
        keys.append(k)
        if kind == 'qemu' and _DRIVE.fullmatch(k) and opts.get('media') != 'cdrom':
            aio = opts.get('aio')
            disks.append({'key': k, 'aio': aio if aio in AIO_MODES else None})
    return keys, disks


def _online_of(entry, known):
    """The online nodes of a datastore's storage entry: those it names, or every node."""
    return [n for n in cetrafs._nodes_of(entry or {}) or sorted(known) if known.get(n)]


def guests_on(mgr, known, entries, scope=None):
    """(status, answer) of the guests with a volume on the datastores. entries: the Proxmox VE
    storage entries of the datastores, known {node: online}, scope(rows) the rows of the caller's
    guests ({vmid, type}), as the other guest lists of PegaProx filter them.

    Per datastore one content list on an online node of it, then the configs of those guests
    only, GUESTS_MAX of them in all (truncated then). read is false for a datastore whose
    content or a config of whose guests could not be read: its list is not complete then."""
    from pegaprox.utils.concurrent import run_per_node
    out = {'datastores': [], 'truncated': False, 'experimental': True}
    if not entries:
        return 200, out
    resources = _list(mgr, '/cluster/resources?type=vm')
    if resources is None:
        return 502, dict(out, error='Proxmox VE did not list the guests', error_code='cetrafs_pve_unreadable')
    index = _guest_index(resources)
    by_sid = {e['storage']: e for e in entries}

    def look(sid):
        return _content_vmids(mgr, sid, by_sid[sid], _online_of(by_sid[sid], known))
    got = run_per_node({sid: look for sid in by_sid}, max_concurrent=GUEST_FANOUT, timeout=GUESTS_BUDGET, whole=True)
    vmids = {sid: got.get(sid) if isinstance(got.get(sid), set) else None for sid in by_sid}
    # the guests that exist and that the caller may see, before a single config is read
    wanted = sorted({v for s in vmids.values() for v in s or () if v in index})
    rows = [{'vmid': v, 'type': index[v]['type']} for v in wanted]
    seen = sorted({r['vmid'] for r in (scope(rows) if scope else rows)})
    out['truncated'] = len(seen) > GUESTS_MAX
    seen = seen[:GUESTS_MAX]
    cfgs = _configs(mgr, {v: (index[v]['node'], index[v]['type']) for v in seen})
    for sid in sorted(by_sid):
        if vmids[sid] is None:
            out['datastores'].append({'storage': sid, 'read': False, 'guests': []})
            continue
        read, guests = True, []
        for v in seen:
            if v not in vmids[sid]:
                continue
            cfg, g = cfgs.get(v), index[v]
            if cfg is None:
                read = False
                continue
            keys, disks = _on_storage(cfg, sid, g['type'])
            # MK Dec 2026 - the content list names a volume only an unused entry has, or a disk of
            # another guest: such a guest is not on this datastore
            if not keys:
                continue
            guests.append({'vmid': v, 'name': str(g.get('name') or cfg.get('name') or cfg.get('hostname') or '')[:128],
                           'node': g['node'], 'type': g['type'], 'status': str(g.get('status') or 'unknown')[:32],
                           'disks': disks, 'threads': any(d['aio'] == 'threads' for d in disks)})
        out['datastores'].append({'storage': sid, 'read': read, 'guests': guests})
    return 200, out


# ---------------------------------------------------------------------------
# restart on one node
# ---------------------------------------------------------------------------

_SETTLING = ('activating', 'deactivating', 'reloading', 'refreshing')


def restartable(facts, sid, node):
    """None when the mount of sid on node is one to mount again: cetrafs stopped it (fenced),
    or it is not there and its unit is not starting, or its unit failed. Else (status, code,
    text): running, still starting, hanging or not told (never guessed)."""
    if not facts or not facts.get('readable') or facts.get('confs') is None:
        return (409, 'cetrafs_node_unreachable',
                f"{node} could not be read ({(facts or {}).get('error') or 'its datastore confs did not come'}): "
                f"nothing was done")
    mp = cetrafs.mountpoint(sid)
    c = facts['confs'].get(sid)
    if not c or c.get('storage') != sid or c.get('mountpoint') != mp:
        return 404, 'cetrafs_not_a_datastore', f'{node} has no cetrafs conf of {sid}: PegaProx did not set it up there'
    mounts, unit = facts.get('mounts'), (facts.get('units') or {}).get(sid) or {}
    act = unit.get('active')
    if mounts is None or act is None:
        return 409, 'cetrafs_node_unreachable', f'The mounts or the unit of {sid} on {node} could not be read: nothing was done'
    m = next((m for m in mounts if cetrafs._norm(m.get('target')) == mp), None)
    if m is None:
        if act in _SETTLING:
            return 409, 'cetrafs_not_stopped', f'The unit of {sid} on {node} is {act}: wait until it is done'
        return None
    if m.get('hung'):
        # its I/O waits for the device: the unmount would wait with it
        return (409, 'cetrafs_not_stopped', f'The info of the mount of {sid} on {node} does not answer: its device '
                                            f'hangs, and a restart would wait for it as well; wait for the path')
    # stopped by cetrafs (fenced, or a stop reason in its info), or mounted with its unit failed
    # or inactive (a stop the mount refused earlier): either way one to stop and start. The UI
    # offers the restart by the same rule
    if m.get('fenced') is True or m.get('stopped') not in (None, 'none') or (act != 'active' and act not in _SETTLING):
        return None
    if m.get('fenced') is None:
        return 409, 'cetrafs_not_stopped', f'Whether cetrafs stopped the mount of {sid} on {node} could not be read'
    return 409, 'cetrafs_not_stopped', f'{sid} is mounted and runs on {node}: there is nothing to restart'


def running_with(mgr, sid, node):
    """([{vmid, name, type}], None) of the guests that run on node with something on sid open,
    or (None, why) when that cannot be told. Every guest of that node that is not stopped is
    read, NODE_GUESTS_MAX at most: the content list of a datastore misses a disk one guest has
    of another's, and the node whose mount stopped lists no content at all."""
    resources = _list(mgr, '/cluster/resources?type=vm')
    if resources is None:
        return None, 'Proxmox VE did not list the guests'
    here = {v: g for v, g in _guest_index(resources).items() if g['node'] == node and g.get('status') != 'stopped'}
    if len(here) > NODE_GUESTS_MAX:
        return None, f'{len(here)} guests run on {node}, more than the {NODE_GUESTS_MAX} PegaProx reads for this'
    cfgs = _configs(mgr, {v: (g['node'], g['type']) for v, g in here.items()})
    unread = sorted(v for v in here if cfgs.get(v) is None)
    if unread:
        # no guest named: it may be one the caller does not see
        return None, f'the config of a guest on {node} could not be read' + (
            f' ({len(unread)} in all)' if len(unread) > 1 else '')
    return [{'vmid': v, 'name': str(here[v].get('name') or '')[:128], 'type': here[v]['type']}
            for v in sorted(here) if _on_storage(cfgs[v], sid, here[v]['type'])[0]], None


def restart_datastore(mgr, sid, node, run, fan, scope=None):
    """(status, answer) of a restart of the datastore sid on node, which is online. run and fan
    as for the add; scope(rows) the guests the caller may see by name."""
    out = {'success': False, 'storage': sid, 'node': node, 'experimental': True}

    def fail(status, code, error, **extra):
        return status, dict(out, error=error, error_code=code, **extra)

    facts = _status(run, fan, [node])[node]
    refused = restartable(facts, sid, node)
    if refused:
        return fail(*refused)
    running, why = running_with(mgr, sid, node)
    if why:
        return fail(409, 'cetrafs_guests_unread', f'Whether a guest on {node} uses {sid} could not be read ({why}): '
                                                  f'nothing was done')
    if running:
        shown = scope(running) if scope else running
        # the refusal counts all of them, the text and the list only the ones the caller sees
        many = f'{len(shown)} guest(s)' if len(shown) == len(running) else 'Guests'
        return fail(409, 'cetrafs_in_use_on_node',
                    f'{many} with a disk on {sid} run on {node}: stop them first, their I/O on the '
                    f'stopped mount fails', guests=[{'vmid': g['vmid'], 'name': g['name']} for g in shown])
    # two logins: a start after a stop the mount refused would only mark the unit active again
    stop = _node_step(run, node, 'stop', sid, timeout=cetrafs.STOP_TIMEOUT)
    if not stop['ok']:
        return fail(502, 'cetrafs_restart_failed', f"{node} did not unmount {sid}: {stop.get('error')}", step='stop',
                    holders=stop.get('holders') or [])
    start = _node_step(run, node, 'start', sid, timeout=cetrafs.UP_TIMEOUT)
    if not start['ok']:
        last = (start.get('log') or [''])[-1]
        return fail(502, 'cetrafs_restart_failed',
                    f"{node} did not mount {sid} again: {start.get('error')}" + (f' ({last})' if last else ''),
                    step='start', holders=start.get('holders') or [])
    return 200, dict(out, success=True, result='mounted')


# ---------------------------------------------------------------------------
# the LUNs of a guided add, and the format of one
# ---------------------------------------------------------------------------

def read_luns(run, fan, nodes, known):
    """{node: cetrafs.lun_facts()} of the LUN read of nodes, one login each; a node Proxmox VE
    has offline is not logged in to, and one without an answer in time reads as unreadable."""
    out = {n: cetrafs.lun_unreadable(n, f'{n} is not online in Proxmox VE') for n in nodes if not known.get(n)}
    todo = [n for n in nodes if known.get(n)]

    def one(n):
        got, why = run(n, [(cetrafs.LUNS_SCRIPT, None, cetrafs.LUNS_TIMEOUT, cetrafs.LUNS_OUT_MAX)])
        rc, text = _answer(got, 0, why)
        if rc is None:
            return cetrafs.lun_unreadable(n, why or 'no answer')
        if rc != 0:
            return cetrafs.lun_unreadable(n, f'no answer within {cetrafs.LUNS_TIMEOUT} s' if rc == 124
                                          else f'the read failed (exit code {rc})')
        return cetrafs.lun_facts(n, text)
    got = fan(todo, one, cetrafs.LUNS_TIMEOUT) if todo else {}
    for n in todo:
        r = got.get(n) if isinstance(got, dict) else None
        out[n] = r if isinstance(r, dict) and 'readable' in r else cetrafs.lun_unreadable(n, 'no answer in time')
    return out


def datastore_rows(cluster_id, reaches):
    """[{here, storage, device, uuid, where}] of every cetrafs datastore PegaProx keeps, in any
    of its clusters: where names another cluster only when reaches(cluster id) says so. Raises
    when the table cannot be read (core/cetrafs_state.py keeps it)."""
    from pegaprox.core.db import get_db
    from pegaprox.globals import cluster_managers
    out = []
    for cid, sid, dev, uu in get_db().conn.execute(
            'SELECT cluster_id, storeid, device, fs_uuid FROM cetrafs_datastores').fetchall():
        here = str(cid) == str(cluster_id)
        if here:
            where = sid
        elif reaches(cid):
            name = getattr(getattr(cluster_managers.get(cid), 'config', None), 'name', None)
            where = f'{sid} of the cluster {name if isinstance(name, str) and name else cid}'
        else:
            where = 'of another cluster PegaProx manages'
        out.append({'here': here, 'storage': sid, 'device': dev or '', 'uuid': uu or '', 'where': where})
    return out


def _lun_context(cluster_id, mgr, wwids, reaches):
    """(the keyword arguments of cetrafs.lun_list that are no node's, None), or (None, (status,
    code, text)): what this cluster's storages name, the datastores PegaProx keeps, the LUNs of
    the OCFS2 domains and what other clusters name."""
    storages = _list(mgr, '/storage')
    if storages is None:
        # without them a LUN a storage names would look free
        return None, (502, 'cetrafs_pve_unreadable', 'Proxmox VE did not list the storages')
    try:
        from pegaprox.core import ocfs2_flows, ocfs2_state
        rows = datastore_rows(cluster_id, reaches)
        domains = sorted(ocfs2_state.wwids_in_use())
        foreign, unread, hidden = ocfs2_flows.foreign_luns(cluster_id, wwids, reaches)
    except Exception as e:
        log.warning(f"[cetrafs] the datastores PegaProx keeps could not be read: {e}")
        return None, (503, 'cetrafs_rows_unreadable', 'The datastores PegaProx keeps could not be read')
    return {'storages': storages, 'rows': rows, 'ocfs2_luns': domains, 'foreign': foreign,
            'unread_clusters': list(unread) + ([f'{hidden} other cluster(s)'] if hidden else [])}, None


def _node_view(facts):
    return {n: {'readable': bool(f.get('readable')), 'error': f.get('error')} for n, f in sorted(facts.items())}


def list_luns(cluster_id, mgr, known, nodes, run, fan, reaches):
    """(status, answer) of the LUN list of nodes: {nodes: {node: {readable, error}}, luns,
    truncated (a node's list or the answer was cut), experimental}."""
    out = {'experimental': True}

    def fail(status, code, error, **extra):
        return status, dict(out, error=error, error_code=code, **extra)
    facts = read_luns(run, fan, nodes, known)
    ctx, refused = _lun_context(cluster_id, mgr, cetrafs.lun_wwids(facts), reaches)
    if refused:
        return fail(*refused, nodes=_node_view(facts))
    luns, truncated = cetrafs.lun_list(nodes, facts, cluster_size=len(known), **ctx)
    return 200, dict(out, nodes=_node_view(facts), luns=luns, truncated=truncated)


# the reasons of a LUN that is not empty on every picked node, as the format answers them: the
# first group a reason is in decides
_FORMAT_REFUSALS = (
    ('cetrafs_lun_unseen', ('node_unreadable', 'list_cut', 'not_seen', 'local_disk')),
    ('cetrafs_lun_in_use', ('mounted', 'holders', 'datastore', 'ocfs2_domain', 'used_elsewhere', 'in_storage_cfg',
                            'pve_iscsi')),
    ('cetrafs_lun_not_empty', ('signature', 'partitions', 'lvm_pv', 'ocfs2', 'state_differs', 'uuid_differs')),
    # what could not be read on a node: it is not known to be empty
    ('cetrafs_lun_unread', ('signature_unread', 'tools_missing', 'pvs_unread', 'others_unread')),
    # what keeps it from being a datastore at all
    ('cetrafs_lun_unfit', ('size_unknown', 'size_differs', 'too_small', 'no_stable_path', 'path_differs')),
)


def format_refusal(lun, wwid, nodes, facts):
    """None when the LUN reads empty on every picked node now, else (code, text, reasons)."""
    if lun is None:
        why = [{'code': 'not_seen', 'node': n, 'text': f'{n} does not see {wwid}.'} if (facts.get(n) or {}).get('readable')
               else {'code': 'node_unreadable', 'node': n,
                     'text': f"{n} could not be read: {(facts.get(n) or {}).get('error') or 'no answer'}."}
               for n in nodes]
        return 'cetrafs_lun_unseen', f'No picked node sees {wwid} now.', why
    reasons = lun['reasons']
    if lun['state'] == 'empty' and set(lun['seen_on']) == set(nodes):
        return None
    if lun['state'] == 'cetrafs':
        return ('cetrafs_lun_not_empty', f"{wwid} holds the cetrafs volume {lun['uuid']} already: add it as a "
                                         f"datastore, or pick another LUN.", reasons)
    codes = {r['code'] for r in reasons}
    for code, which in _FORMAT_REFUSALS:
        hit = next((r for r in reasons if r['code'] in which), None) if codes & set(which) else None
        if hit:
            return code, hit['text'], reasons
    return 'cetrafs_lun_changed', (reasons[0]['text'] if reasons else f'{wwid} is not what the list showed.'), reasons


def format_lun(cluster_id, mgr, known, p, run, fan, reaches):
    """(status, answer) of the format of one empty LUN. known {node: online}, p from
    cetrafs.format_params() with every picked node online; run and fan as for the add.

    A fresh read of every picked node first: the LUN has to read empty on each of them. Then
    on the first of them the format script (the WWID, the size, the guards, a dry run that counts
    the Block Groups, mkfs.cetra -M <that count, 64 at most, or the -M of the request when the dry
    run names fewer than 2>), then the volume read back on every one."""
    wwid, nodes = p['wwid'], p['nodes']
    out = {'success': False, 'wwid': wwid, 'experimental': True}

    def fail(status, code, error, **extra):
        return status, dict(out, error=error, error_code=code, **extra)
    if cetrafs.FORMAT_SCRIPT is None or cetrafs.UUID_SCRIPT is None:
        return fail(500, 'cetrafs_format_failed', 'The format script of this PegaProx is incomplete: nothing was done',
                    step='check', formatted=False, log=[])
    facts = read_luns(run, fan, nodes, known)
    ctx, refused = _lun_context(cluster_id, mgr, [wwid], reaches)
    if refused:
        return fail(*refused)
    luns, _cut = cetrafs.lun_list(nodes, facts, cluster_size=len(known), only=wwid, **ctx)
    lun = luns[0] if luns else None
    refused = format_refusal(lun, wwid, nodes, facts)
    if refused:
        code, text, reasons = refused
        return fail(409, code, f'{text} Nothing was formatted.', reasons=reasons, nodes=_node_view(facts))
    node, m, path = nodes[0], cetrafs.mkfs_nodes(len(known)), lun['path']
    out.update(path=path, node=node)
    got, why = run(node, [(cetrafs.FORMAT_SCRIPT, cetrafs.format_request(wwid, path, lun['size'], m, p['label']),
                           cetrafs.FORMAT_TIMEOUT)])
    rc, text = _answer(got, 0, why)
    if rc is None:
        return fail(502, 'cetrafs_format_failed', f'No login to {node} ({why}): nothing was formatted', step='check',
                    formatted=False, log=[])
    res = cetrafs.format_result(rc, text)
    if not res['ok']:
        lines = [f'hit {h}' for h in res['hits']] + res['log']
        return fail(502, 'cetrafs_format_failed', f"{node}: {res['error']}", step=res['step'],
                    formatted=res['formatted'], log=lines[-cetrafs.FORMAT_LOG_MAX:])
    # -M as the node took it: a node the cluster gets later mounts the volume up to that count
    groups = res['block_groups']
    top = groups if groups else lun['max_writers']
    slots = res['slots'] or m
    writers = min(slots, top) if top else None

    req = cetrafs.uuid_request(wwid, path)

    def one(n):
        got, why = run(n, [(cetrafs.UUID_SCRIPT, req, cetrafs.UUID_TIMEOUT)])
        rc, text = _answer(got, 0, why)
        if rc is None:
            return dict(cetrafs.uuid_result(255, ''), error_code='no_login', error=why or 'no answer')
        return cetrafs.uuid_result(rc, text)
    got = fan(nodes, one, cetrafs.UUID_TIMEOUT)
    reads = {n: got.get(n) if isinstance(got, dict) and isinstance(got.get(n), dict) else
             dict(cetrafs.uuid_result(124, ''), error='no result in time') for n in nodes}
    mine = reads[node]['uuid'] if reads[node]['ok'] and reads[node]['fstype'] == 'cetrafs' else None
    bad = [n for n in nodes if mine is None or not reads[n]['ok'] or reads[n]['fstype'] != 'cetrafs'
           or reads[n]['uuid'] != mine]
    extra = {'zone_groups': res['zone_groups'], 'block_groups': groups, 'max_writers': writers}
    if bad:
        said = [f"{n}: " + (reads[n]['error'] or f"reads {reads[n]['fstype'] or 'no volume'} "
                                                  f"{reads[n]['uuid'] or ''}".rstrip()) for n in bad]
        return fail(502, 'cetrafs_format_failed',
                    f"mkfs.cetra formatted {wwid} on {node}, but {bad[0]} does not read the new volume: check the LUN "
                    f"on {', '.join(bad[:10])} before you add it", step='read', formatted=True, uuid=mine,
                    log=(res['log'] + said)[-cetrafs.FORMAT_LOG_MAX:], **extra)
    elsewhere = sorted(n for n in nodes if reads[n]['link'] != 'same')
    answer = dict(out, success=True, uuid=mine, log=res['log'], **extra)
    if elsewhere:
        answer['warnings'] = [f"udev on {', '.join(elsewhere[:10])} names the volume {mine} on another device than "
                              f"{path} (a second path without multipath): the add refuses such a node"]
    return 200, answer
