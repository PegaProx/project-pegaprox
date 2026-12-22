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

Neither formats a LUN or touches a storage of the upstream plugin's type. The callers hand
in run(node, steps) -> ([(rc, out)], None) or (None, why), one login per call, and
fan(nodes, fn, each) -> {node: result}.
"""

import logging
from urllib.parse import quote

from pegaprox.core import cetrafs, nodejobs

log = logging.getLogger(__name__)

API_TIMEOUT = 30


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
                            ': format it with mkfs.cetra by hand first; PegaProx never formats a cetrafs LUN.'))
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
