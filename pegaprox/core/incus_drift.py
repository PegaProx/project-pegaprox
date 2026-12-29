# -*- coding: utf-8 -*-
"""
Incus drift - Layer 5
What the drift detection of api/drift.py reads of an Incus cluster.

MK Dec 2026 - Incus support, phase 4b (#542). Functions, no state of their own, no class
mixed into IncusManager:

  fetch_state(mgr)
                 the (kind, scope, snapshot) rows of the kinds incus_instance,
                 incus_profile, incus_project, incus_network and incus_storage_pool, with
                 what could not be read kept apart (a list that did not answer is no
                 object removed). One list per kind and cluster, never a call per guest.
                 volatile.* and image.* are left out, the values of cloud-init.*, user.*
                 and environment.* go in as a digest (D22)

The cache of the manager drops config and devices, so each kind is one list of its own
(recursion=1, all projects; a restricted certificate asks project by project). A snapshot
is flat as drift diffs it: the fields of the object, its config keys as Incus names them,
each device as `device:<name>`. No policy check reads these yet.

What a list does not tell is kept apart, never read as gone:
  * a list that did not answer, or answered past its bound: the whole kind (unread_kinds)
  * an instance listed without its config (its member is offline: Incus lists it as
    status Error and nothing else), a pool whose config this certificate is not shown,
    an object past the key bound: that scope (unread_scopes)
  * the instances or profiles of one project of a restricted certificate that did not
    answer: that project (unread_prefixes), and anything of a project the certificate
    does not have (not_read)
  * the networks and pools of a restricted certificate: Incus hides their config from it,
    an empty config is no config that was emptied
"""
import hashlib
import logging

from pegaprox.core.incus_client import (
    IncusError, LIST_CAP, api_path, valid_instance_name, valid_project,
)
from pegaprox.core.incus_guests import MASK, masked_devices, masked_key

INCUS_KINDS = ('incus_instance', 'incus_profile', 'incus_project', 'incus_network', 'incus_storage_pool')

# what one scan takes in, at most (incus_guests and incus_nodes keep the same)
MAX_INSTANCES = 50000
MAX_PROFILES = 2000
MAX_PROJECTS = 1000
MAX_NETWORKS = 2000
MAX_POOLS = 500
KEYS_MAX = 2000             # config keys of one object
DEVICES_MAX = 500           # devices of one object
VALUE_MAX = 4096            # a longer value goes in as its digest
NAME_MAX = 255

# values that never go into a baseline or an event (D22) are those a guest read masks
# (incus_guests.masked_key). Their digest does, so a change is still a change
_LEFT_OUT = ('volatile.', 'image.')

# the kinds whose scope starts with the project
_PER_PROJECT = ('incus_instance', 'incus_profile', 'incus_network')


class IncusDriftState(list):
    """The (kind, scope, snapshot) rows of one fetch, and what it could not read: the
    attributes api/drift._State has, read there with getattr. kinds: the kinds this
    cluster has, in place of the Proxmox VE ones."""
    kinds = INCUS_KINDS

    def __init__(self):
        super().__init__()
        self.unread_kinds = set()
        self.unread_scopes = set()
        self.unread_nodes = set()
        self.unread_prefixes = set()
        self.read_kinds = set()
        self.why = {}                # kind -> why it was not read, for the log
        self.projects_read = None    # a restricted certificate: the projects it lists

    def not_read(self, kind, scope):
        """True for a scope of a project this fetch did not list (a restricted
        certificate sees its own projects only): its absence says nothing."""
        if self.projects_read is None:
            return False
        if kind in _PER_PROJECT:
            project = str(scope).split('/', 1)[0]
        elif kind == 'incus_project':
            project = str(scope)
        else:
            return False
        return project not in self.projects_read


def _digest(value):
    """The stand-in of api/drift._redact_secret: the same value gives the same marker."""
    if value in (None, ''):
        return value
    return f"<redacted:{hashlib.sha256(str(value).encode('utf-8', 'replace')).hexdigest()[:16]}>"


def _long(value):
    return f"<{len(value)} characters, sha256 {hashlib.sha256(value.encode('utf-8', 'replace')).hexdigest()[:16]}>"


def _text(value):
    return value if isinstance(value, str) else ('' if value is None else str(value))


def _value(key, value, hidden=None):
    v = _text(value)
    if hidden if hidden is not None else masked_key(key):
        return _digest(v)
    return _long(v) if len(v) > VALUE_MAX else v


def _config(cfg, fixed):
    """{key: value} of a config as a snapshot holds it, None past KEYS_MAX. A key that is
    also a field of the snapshot goes in as config:<key>."""
    if not isinstance(cfg, dict):
        return {}
    keys = [k for k in cfg if isinstance(k, str)]
    # a key past its bound leaves the object unread like a device does: left out, a change of
    # it would never be one
    if len(keys) > KEYS_MAX or any(len(k) > NAME_MAX for k in keys):
        return None
    out = {}
    for k in sorted(keys):
        if k.startswith(_LEFT_OUT):
            continue
        out[f'config:{k}' if k in fixed else k] = _value(k, cfg[k])
    return out


def _devices(devs):
    """{'device:<name>': device} with what incus_guests.masked_devices hides from a guest
    page (a host path, a proxy address, a credential) as its digest. None past
    DEVICES_MAX or KEYS_MAX."""
    if not isinstance(devs, dict):
        return {}
    if len(devs) > DEVICES_MAX:
        return None
    shown = masked_devices(devs)
    out = {}
    for name in sorted(shown):
        raw = devs.get(name)
        if len(name) > NAME_MAX or not isinstance(raw, dict) or len(raw) > KEYS_MAX:
            return None
        d = {}
        for k, v in sorted(shown[name].items()):
            if k not in raw:
                continue                    # what masked_devices adds (source_kind)
            orig = _text(raw[k])
            d[k] = _value(k, orig, hidden=(v == MASK and orig != MASK) or masked_key(k))
        out[f'device:{name}'] = d
    return out


def _unread(out, kind, why):
    out.unread_kinds.add(kind)
    out.read_kinds.discard(kind)
    out.why[kind] = str(why)[:300]


def _rows(got, kind, cap):
    """The list Incus answered, or the reason it is none."""
    if not isinstance(got, list):
        return None, 'Incus answered the list with something else'
    if len(got) > cap:
        return None, f'Incus lists more than {cap} of them, past what one scan takes in'
    return got, None


def _list(client, out, kind, cap, **kw):
    """One list read; None after noting the whole kind unread."""
    try:
        got = client.get(kw.pop('path'), recursion=1, max_bytes=LIST_CAP, **kw)
    except IncusError as e:
        _unread(out, kind, e.message)
        return None
    rows, why = _rows(got, kind, cap)
    if rows is None:
        _unread(out, kind, why)
    return rows


def _per_project(client, out, kind, path, projects, cap):
    """The rows of `path` project by project (a restricted certificate): a project that did
    not answer is noted by its prefix, the others count. None when none answered."""
    rows, answered = [], 0
    for p in projects:
        try:
            got = client.get(path, project=p, recursion=1, max_bytes=LIST_CAP)
        except IncusError as e:
            out.unread_prefixes.add((kind, f'{p}/'))
            out.why.setdefault(kind, f'{p}: {e.message}'[:300])
            continue
        if not isinstance(got, list):
            out.unread_prefixes.add((kind, f'{p}/'))
            continue
        answered += 1
        rows.extend((p, r) for r in got)
        if len(rows) > cap:
            _unread(out, kind, f'Incus lists more than {cap} of them, past what one scan takes in')
            return None
    if not answered and projects:
        _unread(out, kind, out.why.get(kind) or 'no project answered')
        return None
    return rows


def _scope(project, name):
    return f'{project}/{name}'


def _add(out, seen, kind, scope, snap):
    if snap is None:
        out.unread_scopes.add((kind, scope))
        return
    if (kind, scope) in seen:
        return
    seen.add((kind, scope))
    out.append((kind, scope, snap))


def _snap(fields, cfg, devs=None):
    """A flat snapshot: the fields, the config keys, the devices; None when one of them was
    past its bound."""
    config = _config(cfg, fixed=set(fields))
    devices = _devices(devs) if devs is not None else {}
    if config is None or devices is None:
        return None
    snap = dict(fields)
    snap.update(config)
    snap.update(devices)
    return snap


def _instances(out, rows, turns):
    kind, seen = 'incus_instance', set()
    for i, (asked, inst) in enumerate(rows):
        if i % 500 == 0:
            turns.take()
        if not isinstance(inst, dict):
            continue
        name, project = inst.get('name'), inst.get('project') or asked or 'default'
        if not valid_instance_name(name) or not valid_project(project):
            continue
        scope = _scope(project, name)
        cfg = inst.get('config')
        if not isinstance(cfg, dict):
            # listed without its config: Incus could not ask its member (offline)
            out.unread_scopes.add((kind, scope))
            continue
        profiles = [_text(p) for p in inst.get('profiles')] if isinstance(inst.get('profiles'), list) else []
        if len(profiles) > DEVICES_MAX or any(len(p) > NAME_MAX for p in profiles):
            # cut, the list would hide a change past the cut: unread, as a config past its bound
            _add(out, seen, kind, scope, None)
            continue
        fields = {'type': _text(inst.get('type'))[:32], 'architecture': _text(inst.get('architecture'))[:32],
                  'profiles': profiles,
                  'description': _value('description', inst.get('description')),
                  'ephemeral': inst.get('ephemeral') is True}
        _add(out, seen, kind, scope, _snap(fields, cfg, inst.get('devices')))
    out.read_kinds.add(kind)


def _profiles(out, rows):
    kind, seen = 'incus_profile', set()
    for asked, prof in rows:
        if not isinstance(prof, dict):
            continue
        name = prof.get('name')
        project = prof.get('project') or asked or 'default'
        if not isinstance(name, str) or not name or len(name) > NAME_MAX or not valid_project(project):
            continue
        fields = {'description': _value('description', prof.get('description'))}
        _add(out, seen, kind, _scope(project, name), _snap(fields, prof.get('config'), prof.get('devices')))
    out.read_kinds.add(kind)


def _projects(out, rows):
    kind, seen = 'incus_project', set()
    for proj in rows:
        if not isinstance(proj, dict) or not valid_project(proj.get('name')):
            continue
        fields = {'description': _value('description', proj.get('description'))}
        _add(out, seen, kind, proj['name'], _snap(fields, proj.get('config')))
    out.read_kinds.add(kind)


def _networks(out, rows):
    kind, seen = 'incus_network', set()
    for net in rows:
        # the host's own interfaces are no object of Incus
        if not isinstance(net, dict) or net.get('managed') is not True:
            continue
        name, project = net.get('name'), net.get('project') or 'default'
        if not isinstance(name, str) or not name or len(name) > NAME_MAX or not valid_project(project):
            continue
        fields = {'type': _text(net.get('type'))[:32], 'description': _value('description', net.get('description'))}
        _add(out, seen, kind, _scope(project, name), _snap(fields, net.get('config')))
    out.read_kinds.add(kind)


def _pools(out, rows):
    kind, seen = 'incus_storage_pool', set()
    for pool in rows:
        if not isinstance(pool, dict):
            continue
        name = pool.get('name')
        if not isinstance(name, str) or not name or len(name) > NAME_MAX:
            continue
        if not isinstance(pool.get('config'), dict):
            # Incus shows the config of a pool only to who may edit it
            out.unread_scopes.add((kind, name))
            continue
        fields = {'driver': _text(pool.get('driver'))[:32], 'description': _value('description', pool.get('description'))}
        _add(out, seen, kind, name, _snap(fields, pool['config']))
    out.read_kinds.add(kind)


def fetch_state(mgr):
    """The drift rows of an Incus cluster (IncusDriftState). Never raises for a read that
    failed: that kind, project or scope is noted as unread instead."""
    from pegaprox.utils.concurrent import HubTurns
    out = IncusDriftState()
    client = getattr(mgr, '_client', None)
    if client is None or not getattr(mgr, 'is_connected', False):
        for kind in INCUS_KINDS:
            _unread(out, kind, 'the cluster is not connected')
        return out
    turns = HubTurns()
    restricted = bool(getattr(mgr, 'restricted', False))
    projects = None
    if restricted:
        projects = [p for p in (getattr(mgr, 'projects', None) or []) if valid_project(p)][:MAX_PROJECTS]
        out.projects_read = set(projects)
    steps = (('incus_project', lambda: _projects_step(out, client)),
             ('incus_instance', lambda: _instances_step(out, client, projects, turns)),
             ('incus_profile', lambda: _profiles_step(out, client, projects)),
             ('incus_network', lambda: _networks_step(out, client, restricted)),
             ('incus_storage_pool', lambda: _pools_step(out, client, restricted)))
    for kind, step in steps:
        turns.take()
        try:
            step()
        except Exception as e:
            # a row Incus sent that broke the reader: the kind, not the fetch
            _unread(out, kind, f'{type(e).__name__}: {e}')
            out[:] = [row for row in out if row[0] != kind]
            logging.debug(f"[drift] {getattr(mgr, 'id', '?')}: {kind} not read: {e}")
    return out


def _projects_step(out, client):
    rows = _list(client, out, 'incus_project', MAX_PROJECTS, path=api_path('projects'))
    if rows is not None:
        _projects(out, rows)


def _instances_step(out, client, projects, turns):
    kind = 'incus_instance'
    if projects is None:
        rows = _list(client, out, kind, MAX_INSTANCES, path=api_path('instances'), all_projects=True)
        rows = None if rows is None else [(None, r) for r in rows]
    else:
        rows = _per_project(client, out, kind, api_path('instances'), projects, MAX_INSTANCES)
    if rows is not None:
        _instances(out, rows, turns)


def _profiles_step(out, client, projects):
    kind = 'incus_profile'
    if projects is None:
        rows = _list(client, out, kind, MAX_PROFILES, path=api_path('profiles'), all_projects=True)
        rows = None if rows is None else [(None, r) for r in rows]
    else:
        rows = _per_project(client, out, kind, api_path('profiles'), projects, MAX_PROFILES)
    if rows is not None:
        _profiles(out, rows)


def _networks_step(out, client, restricted):
    if restricted:
        # Incus empties the config of a network for who may not edit it
        _unread(out, 'incus_network', 'a restricted certificate is not shown the config of the networks')
        return
    rows = _list(client, out, 'incus_network', MAX_NETWORKS, path=api_path('networks'), all_projects=True)
    if rows is not None:
        _networks(out, rows)


def _pools_step(out, client, restricted):
    if restricted:
        _unread(out, 'incus_storage_pool', 'a restricted certificate is not shown the config of the storage pools')
        return
    rows = _list(client, out, 'incus_storage_pool', MAX_POOLS, path=api_path('storage-pools'))
    if rows is not None:
        _pools(out, rows)
