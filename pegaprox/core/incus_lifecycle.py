# -*- coding: utf-8 -*-
"""
Incus guest lifecycle - Layer 5
Create, clone, rename and delete Incus guests.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager:

  create_vm, create_container
            POST /1.0/instances from a local image (image: an alias or a fingerprint), or
            a VM without one that boots an uploaded ISO (install 'iso', iso 'pool/volume',
            the device CDROM_DEVICE first in the boot order). The body (CREATE_KEYS): name,
            description, cores, memory (MB), disk_size (GB, the root disk), storage (its
            pool), network (a managed one, 'none' for none), placement ('auto' or a member,
            the node of the route without it), cloudinit_user_data and
            cloudinit_network_config, start, secureboot (a VM), project, profiles (an
            admin's, incus_policy.check_create). A key of the Proxmox VE create is taken
            only empty. MK Dec 2026 - phase 3b: the project is checked against the
            caller's grants and the certificate before anything is read
            (incus_projects.project_for: a confined caller one of its grants with vm.create
            or pool.admin); a limit of the project Incus refuses is INCUS_PROJECT_LIMIT
  clone_vm  a copy of a guest in its project (source copy, its snapshots left out) with
            the architecture of the source, on its member or target_node, target_storage
            the pool of its root disk, as on Proxmox VE
  rename_vm while it is stopped, as Incus has it
  delete_vm a stopped guest that is not protected

Each answers with the operation Incus started, followed as a task (core/incus_tasks.py).
A new guest gets its vmid once it exists (_track_new_op), a rename and a delete reach our
own rows in a done-hook that runs before the guest is read anew: the vmid map follows a
rename, a delete retires the vmid (it is never handed out again) and drops the grants,
the ACL row, the balancing exclusion and the search entry of the guest.

The name of a new guest is claimed in one locked step before the request goes out, and
held while its task runs: a second create, clone or rename to it is refused, not sent.
A create is sent once. Its answer may be lost (a reset, a timeout) after Incus took it:
then the name is read, and a guest there is the one this create made, followed with the
operation Incus lists for it. A create without a name would get a name Incus picks, and
a retry would make a second guest: a name is required.
"""

import threading
import time

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (
    LIST_CAP, IncusError, IncusResponse, api_path, instance_path, profile_path, valid_instance_name, valid_member,
    valid_name, valid_network_name, valid_operation_id, valid_project, volume_path,
)
from pegaprox.core.incus_config import CDROM_DEVICE, FOOTPRINT_CORES, FOOTPRINT_MEM, GIB, policy_lookups
from pegaprox.core.incus_guests import _failure, _requester, _text, masked_key
from pegaprox.core.incus_images import cloud_image

CREATE_ACTION, CLONE_ACTION, RENAME_ACTION, DELETE_ACTION = 'create', 'clone', 'rename', 'delete'
CLAIMS_MAX = 256                # names of new guests claimed at once
CLAIM_LOST_HOLD = 60.0          # a create whose answer was lost and whose guest cannot be read
MAX_CORES = 4096
MEMORY_MB = (16, 64 * 1024 * 1024)
DISK_GB_MAX = 1024 * 1024
DESCRIPTION_MAX = 8192
PROFILES_MAX = 32
ISO_BOOT_PRIORITY = '10'        # before the root disk (0): the installer boots first
LOST_CODES = ('INCUS_TIMEOUT', 'INCUS_UNREACHABLE')
NAME_TAKEN = 'INCUS_NAME_TAKEN'
CREATE_RUNNING = 'INCUS_CREATE_RUNNING'

CREATE_KEYS = frozenset((
    'name', 'hostname', 'description', 'image', 'install', 'iso', 'cores', 'memory', 'disk_size', 'storage',
    'network', 'placement', 'project', 'profiles', 'cloudinit_user_data', 'cloudinit_network_config', 'start',
    'secureboot'))
# what the PVE create forms send as their default, which means nothing else here
_PVE_DEFAULTS = {'sockets': (1, '1'), 'vmid': (None, ''), 'node': ()}
_EMPTY = (None, '', False, 0, '0', 'false', [], {})
_ON = (True, 1, '1', 'true', 'on', 'yes')
_OFF = (None, '', False, 0, '0', 'false', 'off', 'no')

_CLAIMS_LOCK = threading.Lock()


class _Bad(ValueError):
    def __init__(self, message, field=None):
        super().__init__(message)
        self.message, self.field = message, field

    def result(self):
        out = dict(_failure(self.message, 400), code=pol.BAD_REQUEST)
        if self.field:
            out['field'] = self.field
        return out


def _switch(cfg, key):
    value = cfg.get(key)
    if value in _ON:
        return True
    if value in _OFF:
        return False
    raise _Bad(f'{key} is true or false', key)


def _whole(cfg, key, lo, hi, what):
    value = cfg.get(key)
    if value in (None, ''):
        return None
    if isinstance(value, bool) or not (isinstance(value, int) or (isinstance(value, str) and value.strip().isdigit())):
        raise _Bad(f'{key} is {what}', key)
    n = int(value)
    if not lo <= n <= hi:
        raise _Bad(f'{key} is {what}', key)
    return n


def _gigabytes(cfg, key):
    value = cfg.get(key)
    if value in (None, ''):
        return None
    text = value.strip().rstrip('Gg') if isinstance(value, str) else value
    try:
        if isinstance(text, bool):
            raise ValueError(key)
        gb = float(text)
    except (TypeError, ValueError):
        raise _Bad(f'{key} is a number of GB', key) from None
    if not 0 < gb <= DISK_GB_MAX:
        raise _Bad(f'{key} is a number of GB', key)
    return gb


def _size(gb):
    """GB as an Incus size: whole GiB, else whole MiB rounded up."""
    if float(gb).is_integer():
        return f'{int(gb)}GiB'
    return f'{-(-int(gb * 1024 * 1024) // 1024)}MiB'


def create_spec(cfg, itype):
    """The create body `cfg` checked: a dict of what the create asks for, or _Bad."""
    if not isinstance(cfg, dict):
        raise _Bad('Expected an object')
    for key, value in cfg.items():
        if key in CREATE_KEYS:
            continue
        if key in _PVE_DEFAULTS and (key == 'node' or value in _PVE_DEFAULTS[key]):
            continue
        if value in _EMPTY:
            continue
        raise _Bad(f'An Incus guest takes no {str(key)[:40]}', str(key)[:40])
    name, host = cfg.get('name') or None, cfg.get('hostname') or None
    if name and host and name != host:
        raise _Bad('name and hostname differ', 'name')
    name = name or host
    if not name:
        raise _Bad('An Incus guest needs a name: Incus would pick one, and a retry would make a second guest', 'name')
    if not valid_instance_name(name):
        raise _Bad('The name of a guest is a host name (letters, digits and dashes, not only digits)', 'name')
    desc = cfg.get('description')
    if desc not in (None, '') and (not isinstance(desc, str) or len(desc) > DESCRIPTION_MAX):
        raise _Bad(f'description is a text of {DESCRIPTION_MAX} characters at most', 'description')
    image = cfg.get('image') or None
    if image is not None and not isinstance(image, str):
        raise _Bad('image is the alias or the fingerprint of a local image', 'image')
    iso = cfg.get('iso') or None
    install = cfg.get('install') or ('iso' if iso and not image else 'image')
    if install not in ('image', 'iso'):
        raise _Bad("install is 'image' or 'iso'", 'install')
    if install == 'image':
        if iso:
            raise _Bad('A guest is made from an image or boots an ISO, not both', 'iso')
        if not image:
            raise _Bad('image names the local image the guest is made from', 'image')
    else:
        if itype != 'virtual-machine':
            raise _Bad('Only a VM boots an ISO, a container is made from an image', 'install')
        if image:
            raise _Bad('A guest is made from an image or boots an ISO, not both', 'image')
        pool, sep, vol = iso.partition('/') if isinstance(iso, str) else ('', '', '')
        if not (sep and valid_name(pool) and valid_name(vol)):
            raise _Bad("iso is the ISO volume as 'pool/volume'", 'iso')
        iso = (pool, vol)
    storage = cfg.get('storage') or None
    if storage is not None and not valid_name(storage):
        raise _Bad('storage names a storage pool', 'storage')
    network = cfg.get('network') or None
    if network is not None and network != 'none' and not valid_network_name(network):
        raise _Bad("network names a managed network, or is 'none'", 'network')
    placement = cfg.get('placement') or None
    if placement is not None and placement != 'auto' and not valid_member(placement):
        raise _Bad("placement is 'auto' or a member of the cluster", 'placement')
    project = cfg.get('project') or None
    if project is not None and not valid_project(project):
        raise _Bad('Invalid project', 'project')
    profiles = cfg.get('profiles')
    if profiles is not None:
        # the names first: set() of a list with a {} in it raises
        if not isinstance(profiles, list) or len(profiles) > PROFILES_MAX \
                or not all(valid_name(p) for p in profiles) or len(set(profiles)) != len(profiles):
            raise _Bad('profiles is a list of profile names, each once', 'profiles')
    cloud = {}
    for key, target in (('cloudinit_user_data', 'cloud-init.user-data'),
                        ('cloudinit_network_config', 'cloud-init.network-config')):
        value = cfg.get(key)
        if value in (None, ''):
            continue
        if not isinstance(value, str):
            raise _Bad(f'{key} is a text', key)
        cloud[target] = value
    secureboot = None
    if cfg.get('secureboot') not in (None, ''):
        if itype != 'virtual-machine':
            raise _Bad('secureboot is a setting of a VM', 'secureboot')
        secureboot = _switch(cfg, 'secureboot')
    return {'name': name, 'description': desc or '', 'image': image, 'install': install, 'iso': iso,
            'cores': _whole(cfg, 'cores', 1, MAX_CORES, f'a whole number from 1 to {MAX_CORES}'),
            'memory': _whole(cfg, 'memory', MEMORY_MB[0], MEMORY_MB[1], 'a whole number of MB'),
            'disk_size': _gigabytes(cfg, 'disk_size'), 'storage': storage, 'network': network,
            'placement': placement, 'project': project, 'profiles': profiles, 'cloud': cloud,
            'start': _switch(cfg, 'start'), 'secureboot': secureboot}


def _fail(e, **more):
    """The failure dict of an IncusError of a write: its status where it is the caller's."""
    status = e.status if e.status in (400, 403, 404, 409) else 502
    return dict(_failure(e.message, status), **more)


def _masked(post):
    """A create body as a preview may show it: what holds code or a secret for the guest
    masked, as a config read masks it (MK Dec 2026: the systemd credentials as well)."""
    out = dict(post)
    out['config'] = {k: ('***' if masked_key(k) else v) for k, v in (post.get('config') or {}).items()}
    return out


class IncusLifecycleMixin:
    """Create, clone, rename and delete of Incus guests (see the module docstring)."""

    # -- the names claimed ---------------------------------------------------------------

    def _lc_claims(self):
        with _CLAIMS_LOCK:
            return self.__dict__.setdefault('_lc_claimed', {})

    def _lc_claim(self, key):
        """Claim the name `key` (project, name) for a new guest, in one locked step with the
        look-up: (claim, None), or (None, refusal) while another one holds it."""
        claims = self._lc_claims()
        now = time.monotonic()
        with _CLAIMS_LOCK:
            for k in [k for k, c in claims.items() if not self._lc_busy(c, now)]:
                del claims[k]
            held = claims.get(key)
            if held is not None:
                out = dict(_failure(f'{key[1]} is being made already in project {key[0]}', 409), code=CREATE_RUNNING)
                if held.get('upid'):
                    out['task'] = held['upid']
                return None, out
            if len(claims) >= CLAIMS_MAX:
                return None, dict(_failure(f'{CLAIMS_MAX} new guests of this cluster are being made already', 429),
                                  code='INCUS_CREATES_BUSY')
            claim = claims[key] = {'upid': None, 'until': None}
            return claim, None

    def _lc_busy(self, claim, now):
        """Under _CLAIMS_LOCK: whether a claim still holds its name. One whose task ended
        without its hook (the manager stopped following it) holds it no more."""
        if claim['until'] is not None:
            return now < claim['until']
        if claim['upid'] is None:
            return True
        return self.task_running(claim['upid'])

    def _lc_release(self, key, claim=None, upid=None):
        """Free the name `key`: of this claim, or of the one of the task upid (or of one that
        has no task yet, which is the one being sent)."""
        claims = self._lc_claims()
        with _CLAIMS_LOCK:
            held = claims.get(key)
            if held is None or (claim is not None and held is not claim):
                return
            if claim is None and held['upid'] not in (None, upid):
                return
            del claims[key]

    def _lc_hooks(self):
        self.on_op_done(CREATE_ACTION, self._lc_new_done)
        self.on_op_done(CLONE_ACTION, self._lc_new_done)
        self.on_op_done(RENAME_ACTION, self._lc_rename_done)
        self.on_op_done(DELETE_ACTION, self._lc_delete_done)

    # -- members and names -----------------------------------------------------------------

    def _lc_member(self, name, what='placement'):
        """(target for ?target=, None) of a member a new guest is to go to, or (None,
        refusal). A standalone server takes no target."""
        if not self._clustered():
            if name in (self.standalone_name(), 'none'):
                return None, None
            return None, dict(_failure(f'{name} is not this Incus server', 400), code='INCUS_BAD_MEMBER', field=what)
        if 'members' not in self._step_ok:
            # not read is no member that is not there
            return None, dict(_failure('The members of the cluster were not read yet', 503), code='INCUS_UNREAD')
        member = next((m for m in self._cache.get('members') or () if m.get('name') == name), None)
        if member is None:
            return None, dict(_failure(f'{name} is no member of this cluster', 400), code='INCUS_BAD_MEMBER',
                              field=what)
        if member.get('status') == 'Evacuated':
            return None, dict(_failure(f'Member {name} is evacuated: no new guest goes there', 409),
                              code='INCUS_MEMBER_EVACUATED', field=what)
        if member.get('status') != 'Online':
            return None, dict(_failure(f'Member {name} is offline', 409), code='INCUS_MEMBER_OFFLINE', field=what)
        return self._target(member['api']), None

    def _lc_name_free(self, client, project, name):
        """None when no instance of that name is in the project and none is being made, else
        the refusal (one being made with its task)."""
        claims = self._lc_claims()
        with _CLAIMS_LOCK:
            held = claims.get((project, name))
            if held is not None and self._lc_busy(held, time.monotonic()):
                out = dict(_failure(f'{name} is being made already in project {project}', 409), code=CREATE_RUNNING)
                if held.get('upid'):
                    out['task'] = held['upid']
                return out
        try:
            client.get(instance_path(name), project=project)
        except IncusError as e:
            if e.status == 404:
                return None
            return _fail(e)
        return dict(_failure(f'A guest named {name} is in project {project} already', 409), code=NAME_TAKEN,
                    field='name')

    def _lc_profiles(self, client, project, names):
        """(expanded config, expanded devices) of the profiles `names` in this order, or a
        failure dict. A project without profiles of its own uses those of default, as Incus
        does (internal/server/project ProfileProject)."""
        cfg, devs = {}, {}
        for name in names:
            prof = None
            for p in (project, 'default') if project != 'default' else (project,):
                try:
                    prof = client.get(profile_path(name), project=p)
                    break
                except IncusError as e:
                    if e.status != 404:
                        return _fail(e)
            if not isinstance(prof, dict):
                return dict(_failure(f'Profile {name} does not exist in project {project}', 400),
                            code='INCUS_NO_PROFILE', field='profiles')
            cfg.update(prof.get('config') if isinstance(prof.get('config'), dict) else {})
            for dname, dev in (prof.get('devices') or {}).items():
                if isinstance(dev, dict):
                    devs[dname] = dict(dev)
        return cfg, devs

    def _lc_op_member(self, resp):
        loc = resp.metadata.get('location') if isinstance(resp.metadata, dict) else None
        return self.node_of(loc) if valid_member(loc) else None

    # -- create --------------------------------------------------------------------------

    def create_vm(self, node, vm_config, session=None, dry_run=False, *, caller=None):
        """A new VM (module docstring). {'success': True, 'task', 'data' (the task), 'vmid':
        None (the task gets it once the guest exists), 'name', 'project', 'node', 'message',
        'warnings'}; with dry_run {'success': True, 'params' (cloud-init masked), 'project',
        'target', 'warnings'} and nothing is sent. Else {'success': False, 'error',
        'http_status', 'code', 'field'?}. session is the PVE one and not used."""
        return self._lc_create(node, vm_config, 'virtual-machine', dry_run, caller)

    def create_container(self, node, ct_config, session=None, dry_run=False, *, caller=None):
        """A new container, as create_vm."""
        return self._lc_create(node, ct_config, 'container', dry_run, caller)

    def create_footprint(self, node, cfg, itype, *, caller=None):
        """(cores, memory GiB, disk GiB) the tenant quota counts for a create of `cfg` on
        `node`: the body's limits and root size, else those of its profiles, else what Incus
        gives the guest, as guest_footprint counts it once it exists (a container without a
        limit has its member's, the largest member's with placement auto). None for a body
        the create refuses, or profiles that were not read. MK Dec 2026 - phase 3b: with the
        caller, the profiles of the project the create goes to (project_for), none read for
        a project it refuses; without one, those of the project of the body"""
        try:
            spec = create_spec(cfg, itype)
        except _Bad:
            return None
        client = self._client
        if client is None:
            return None
        project = spec['project'] or self.default_project()
        if caller is not None:
            project, refused = self.project_for(caller, spec['project'])
            if refused:
                return None
        got = self._lc_profiles(client, project, spec['profiles'] if spec['profiles'] is not None else ['default'])
        if isinstance(got, dict):
            return None
        eff, devs = got
        if spec['cores']:
            eff['limits.cpu'] = str(spec['cores'])
        if spec['memory']:
            eff['limits.memory'] = f"{spec['memory']}MiB"
        res = self._cache.get('resources') or {}
        place = spec['placement'] or node
        hosts = [res[place]] if place in res else list(res.values())
        host = {'cpus': max((h.get('cpus') or 0 for h in hosts), default=0),
                'mem_total': max((h.get('mem_total') or 0 for h in hosts), default=0)}
        cores, mem = self._cfg_counts(eff, itype, host, FOOTPRINT_CORES, FOOTPRINT_MEM)
        if spec['disk_size'] is not None:
            disk = spec['disk_size']
        else:
            root = next((d for _n, d in sorted(devs.items()) if pol.is_root(d)), None)
            disk = (pol.size_bytes((root or {}).get('size')) or 0) / GIB
        return int(cores), mem / GIB, disk

    def _lc_create(self, node, cfg, itype, dry_run, caller):
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        # MK Dec 2026 - phase 3b: a confined caller makes guests in a project of its grants
        # (incus_projects.project_for), one without such a grant none, as before
        if caller.confined and not caller.projects:
            return dict(_failure('A new guest is one outside of the ones you were given: not for a caller limited to '
                                 'some guests here', 403), code='INCUS_CONFINED')
        try:
            spec = create_spec(cfg, itype)
        except _Bad as e:
            return e.result()
        client = self._client
        if client is None or not self.is_connected:
            return _failure('The Incus cluster is not connected', 503)
        # the project checked against the grants and the certificate, before anything is read
        project, refused = self.project_for(caller, spec['project'])
        if refused:
            return refused
        granted = caller.projects if caller.confined else None
        profiles = spec['profiles'] if spec['profiles'] is not None else ['default']
        post = {'name': spec['name'], 'type': itype, 'source': {'type': 'none'}, 'config': {}, 'devices': {},
                'profiles': profiles, 'start': spec['start']}
        if spec['description']:
            post['description'] = spec['description']
        config = dict(spec['cloud'])
        if spec['cores']:
            config['limits.cpu'] = str(spec['cores'])
        if spec['memory']:
            config['limits.memory'] = f"{spec['memory']}MiB"
        if spec['secureboot'] is not None:
            config['security.secureboot'] = 'true' if spec['secureboot'] else 'false'
        post['config'] = config
        # who may ask for this at all (project, profiles, cloud-init), before anything is read
        refused = pol.check_create(caller, post, project=project, granted=granted)
        if refused:
            return refused.result()
        place = spec['placement'] or node
        target = None
        if place != 'auto':
            if not isinstance(place, str) or not valid_member(place):
                return dict(_failure('Invalid node name', 400), code='INCUS_BAD_MEMBER')
            target, refused = self._lc_member(place)
            if refused:
                return refused
        warnings = []
        row = None
        if spec['install'] == 'image':
            row, refused = self._img_for_create(client, project, spec['image'], itype)
            if refused:
                return refused
            online, offline = self._img_holders(row)
            if online is not None and not online:
                return dict(_failure(f"The image {spec['image']} is held only by "
                                     f"{', '.join(offline) or 'no member'}, which "
                                     f"{'is' if len(offline) == 1 else 'are'} offline: no member can copy it now",
                                     409), code='INCUS_IMAGE_OFFLINE', offline=offline)
            post['source'] = {'type': 'image', 'fingerprint': row['fingerprint']}
            if spec['cloud'] and not cloud_image(row):
                warnings.append(f"{spec['image']} is no cloud image: it may not run cloud-init, and the user data "
                                f"and network config would do nothing")
        got = self._lc_profiles(client, project, profiles)
        if isinstance(got, dict):
            return got
        _prof_cfg, prof_devs = got
        devices, refused = self._lc_devices(spec, prof_devs)
        if refused:
            return refused
        if spec['install'] == 'iso':
            target, refused = self._lc_iso(client, project, spec['iso'], target, caller)
            if refused:
                return refused
            pool, vol = spec['iso']
            devices[CDROM_DEVICE] = {'type': 'disk', 'pool': pool, 'source': vol, 'boot.priority': ISO_BOOT_PRIORITY}
        post['devices'] = devices
        try:
            volume, network = policy_lookups(client, project, target)
            refused = pol.check_create(caller, post, project=project, granted=granted, volume=volume,
                                       network=network)
        except IncusError as e:
            return _failure(f'Could not check the create: {e.message}', 403 if e.status == 403 else 502)
        if refused:
            return refused.result()
        taken = self._lc_name_free(client, project, spec['name'])
        if taken:
            return taken
        if dry_run:
            return {'success': True, 'params': _masked(post), 'project': project, 'target': target,
                    'warnings': warnings}
        return self._lc_send(client, post, project, target, itype, CREATE_ACTION, warnings)

    def _lc_devices(self, spec, prof_devs):
        """(the local devices of a create, None) or (None, refusal): the root disk of the
        profiles overridden for its size and pool, their first NIC for its network ('none'
        hides every NIC of the profiles, an admin's)."""
        devices = {}
        root_name, root = next(((n, d) for n, d in sorted(prof_devs.items()) if pol.is_root(d)), (None, None))
        if spec['disk_size'] is not None or spec['storage']:
            pool = spec['storage'] or (root or {}).get('pool')
            if not pool:
                return None, dict(_failure('storage: the profiles give the guest no root disk, name a storage pool',
                                           400), code=pol.BAD_REQUEST, field='storage')
            new = dict(root or {'type': 'disk', 'path': '/'})
            new['pool'] = pool
            if spec['disk_size'] is not None:
                new['size'] = _size(spec['disk_size'])
            devices[root_name or 'root'] = new
        elif root is None:
            return None, dict(_failure('storage: the profiles give the guest no root disk, name a storage pool', 400),
                              code=pol.BAD_REQUEST, field='storage')
        nics = sorted((n, d) for n, d in prof_devs.items() if d.get('type') == 'nic')
        if spec['network'] == 'none':
            for n, _d in nics:
                devices[n] = {'type': 'none'}
        elif spec['network']:
            n, d = nics[0] if nics else ('eth0', {})
            devices[n] = {'type': 'nic', 'network': spec['network'], 'name': d.get('name') or n}
        merged = dict(prof_devs)
        merged.update(devices)
        on = {}
        for n, d in sorted(merged.items()):
            if d.get('type') == 'nic' and d.get('network'):
                on.setdefault(d['network'], []).append(n)
        for net, names in sorted(on.items()):
            if len(names) > 1:
                return None, dict(_failure(f'{names[0]} and {names[1]} would both be on {net}: Incus starts no guest '
                                           f'with two NICs on one managed network', 400), code=pol.NIC_TWICE,
                                  field='network')
        return devices, None

    def _lc_iso(self, client, project, iso, target, caller):
        """(target, None) for the ISO volume of a VM install, or (None, refusal). On a pool
        of one member the VM goes to the member that holds the ISO."""
        pool, vol = iso
        got = None
        # without a target first: Incus answers from the member that holds it, and says which
        for where in (None, target) if target is not None else (None,):
            try:
                got = client.get(volume_path(pool, 'custom', vol), project=project, target=where)
                break
            except IncusError as e:
                if e.status == 404:
                    continue
                if where is None and target is not None:
                    continue
                return None, _fail(e)
        if not isinstance(got, dict):
            if caller.is_admin:
                return None, dict(_failure(f'No ISO volume {pool}/{vol}', 404), field='iso')
            # missing reads as not the caller's (incus_policy.volume_refusal)
            return None, dict(pol.volume_refusal(caller, pool, vol, None, None).result(), field='iso')
        if got.get('content_type') != 'iso':
            return None, dict(_failure(f'{pool}/{vol} is no ISO volume', 400), code=pol.BAD_REQUEST, field='iso')
        loc = got.get('location')
        if not self._clustered() or not valid_member(loc) or loc == 'none':
            return target, None
        if target is None:
            # the member that holds it, online
            return self._lc_member(self.node_of(loc), what='iso')
        if target != loc:
            return None, dict(_failure(f'The ISO {pool}/{vol} is on member {loc}: the VM boots it there only', 409),
                              code='INCUS_ISO_ELSEWHERE', field='placement')
        return target, None

    def _lc_send(self, client, post, project, target, itype, action, warnings, extra=None):
        """Claim the name, send the create (once), follow its operation as the task."""
        name = post['name']
        key = (project, name)
        claim, refused = self._lc_claim(key)
        if refused:
            return refused
        user, ip = _requester()
        try:
            self._lc_hooks()
            resp = client.post(api_path('instances'), post, project=project, target=target)
        except IncusError as e:
            if e.status is None and e.code in LOST_CODES:
                return self._lc_lost(client, key, claim, post, project, target, itype, action, user, ip, warnings,
                                     extra)
            self._lc_release(key, claim)
            self.logger.warning(f'{action} of {project}/{name} refused: {e.message}')
            # MK Dec 2026 - phase 3b: past a limit of the project (a 500 of Incus) is the caller's
            from pegaprox.core.incus_projects import mark_limit
            return mark_limit(_fail(e))
        except BaseException:
            # refused at the exit (no HA or federation lease) or worse: nothing to follow
            self._lc_release(key, claim)
            raise
        node = self.node_of(target) if target else self._lc_op_member(resp)
        upid = self._track_new_op(resp, action, project, name, itype, node, user, ip, extra=extra)
        with _CLAIMS_LOCK:
            claim['upid'] = upid
        if upid is None:
            self._lc_release(key, claim)
        self.logger.info(f"{action} of {itype} {project}/{name}{' on ' + node if node else ''} "
                         f"-> operation {upid or 'done'}")
        return {'success': True, 'task': upid, 'data': upid, 'vmid': None, 'name': name, 'project': project,
                'node': node, 'message': f"{'Clone' if action == CLONE_ACTION else 'Create'} of {name} started",
                'warnings': warnings}

    def _lc_lost(self, client, key, claim, post, project, target, itype, action, user, ip, warnings, extra):
        """The create got no answer: it is not sent again. The name was free a moment ago and
        is ours since: a guest of it now is the one this create made."""
        name = post['name']
        self.logger.warning(f'{action} of {project}/{name}: Incus did not answer, it is not sent again')
        try:
            inst = client.get(instance_path(name), project=project)
        except IncusError as e:
            if e.status == 404:
                self._lc_release(key, claim)
                return dict(_failure(f'Incus did not answer the {action} of {name}, and no guest of that name is '
                                     f'there: it was not sent again, try once more', 504), code='INCUS_CREATE_LOST')
            with _CLAIMS_LOCK:
                claim['until'] = time.monotonic() + CLAIM_LOST_HOLD
            return dict(_failure(f'Incus did not answer the {action} of {name}, and whether it is being made cannot '
                                 f'be told now: it was not sent again, look at the guest list before you retry', 504),
                        code='INCUS_CREATE_UNKNOWN')
        op = self._lc_create_op(client, project, name)
        node = self.node_of(target) if target else self.node_of(inst.get('location') if isinstance(inst, dict)
                                                                 else None)
        upid = None
        if op is not None and int(op.get('status_code') or 0) < 200:
            resp = IncusResponse('async', 202, 103, op, None, op['id'])
            upid = self._track_new_op(resp, action, project, name, itype, node, user, ip, extra=extra)
        elif op is not None and int(op.get('status_code') or 0) >= 400:
            self._lc_release(key, claim)
            return dict(_failure(_text(op.get('err'), 500) or 'The create failed', 400), code='INCUS_OP_FAILED')
        with _CLAIMS_LOCK:
            claim['upid'] = upid
        if upid is None:
            self._lc_release(key, claim)
            self.invalidate('instances')
        return {'success': True, 'task': upid, 'data': upid, 'vmid': None, 'name': name, 'project': project,
                'node': node, 'warnings': warnings,
                'message': f'Incus did not answer the {action} of {name}, it took it: the guest is being made '
                           f'(it was not sent again)'}

    def _lc_create_op(self, client, project, name):
        """The 'Creating instance' operation Incus lists for project/name, None for none."""
        from pegaprox.core.incus_tasks import instance_of
        try:
            groups = client.get(api_path('operations'), project=project, recursion=1)
        except IncusError:
            return None
        found = None
        for ops in (groups.values() if isinstance(groups, dict) else ()):
            for op in ops if isinstance(ops, list) else ():
                if not isinstance(op, dict) or op.get('description') != 'Creating instance' \
                        or not valid_operation_id(op.get('id')):
                    continue
                urls = (op.get('resources') or {}).get('instances') if isinstance(op.get('resources'), dict) else None
                for url in urls if isinstance(urls, list) else ():
                    hit = instance_of(url)
                    if hit and hit[0] == name and (hit[1] or project) == project:
                        # a running one before one that ended
                        if found is None or int(op.get('status_code') or 0) < 200:
                            found = op
        return found

    def _lc_new_done(self, task, op):
        """Done-hook of a create and a clone: the name is free again."""
        new = task.get('_new') or {}
        if new.get('project') and new.get('name'):
            self._lc_release((new['project'], new['name']), upid=task.get('upid'))

    # -- clone ---------------------------------------------------------------------------

    def clone_vm(self, node, vmid, vm_type, newid=None, name=None, full=True, target_node=None, target_storage=None,
                 description=None, snapname=None, *, caller=None):
        """A copy of the guest in its project (source copy, instance_only: its snapshots
        stay behind, as a clone of Proxmox VE has none), as PegaProxManager.clone_vm: name
        (default <name>-clone), target_node (a member), target_storage (the pool of its root
        disk), description. Incus copies in full whatever `full` says (a driver like btrfs
        or zfs shares the blocks itself). The vmid comes once it exists: a newid is refused,
        so is a snapshot to clone from. {'success': True, 'task', 'data', 'vmid': None,
        'name', 'project', 'node', 'message'} or {'success': False, ...}."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if caller.confined:
            return dict(_failure('A clone is a new guest outside of the ones you were given: not for a caller limited '
                                 'to some guests here', 403), code='INCUS_CONFINED')
        if newid not in (None, ''):
            return dict(_failure('newid: an Incus guest gets its VM ID from PegaProx once it exists', 400),
                        code='INCUS_NO_VMID', field='newid')
        if snapname not in (None, ''):
            return dict(_failure('A clone of an Incus guest copies its current state, not a snapshot', 400),
                        code=pol.BAD_REQUEST, field='snapname')
        if description not in (None, '') and (not isinstance(description, str) or len(description) > DESCRIPTION_MAX):
            return dict(_failure(f'description is a text of {DESCRIPTION_MAX} characters at most', 400),
                        code=pol.BAD_REQUEST, field='description')
        if target_storage not in (None, '') and not valid_name(target_storage):
            return dict(_failure('target_storage names a storage pool', 400), code=pol.BAD_REQUEST,
                        field='target_storage')
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        new = name or f"{ref['name'][:57]}-clone"
        if not valid_instance_name(new):
            return dict(_failure('The name of a guest is a host name (letters, digits and dashes, not only digits)',
                                 400), code=pol.BAD_REQUEST, field='name')
        client = self._client
        if client is None:
            return _failure('The Incus cluster is not connected', 503)
        # on the source's member, as a clone of Proxmox VE stays on its node without target_node
        loc = inst.get('location')
        target = self._target(loc) if valid_member(loc) else None
        if target_node not in (None, ''):
            target, refused = self._lc_member(target_node, what='target_node')
            if refused:
                return refused
        post = {'name': new, 'type': ref['itype'],
                'source': {'type': 'copy', 'source': ref['name'], 'instance_only': True},
                'profiles': [p for p in inst.get('profiles') or () if isinstance(p, str)]}
        if valid_name(inst.get('architecture')):
            # what the CLI sends with a copy: Incus places one on another member by it, and
            # refuses it without (400 "Architecture isn't supported: ", lab, Incus 7.0.2)
            post['architecture'] = inst['architecture']
        if description:
            post['description'] = description
        if target_storage:
            devs = inst.get('expanded_devices') if isinstance(inst.get('expanded_devices'), dict) else {}
            root_name, root = next(((n, d) for n, d in sorted(devs.items()) if pol.is_root(d)), ('root', None))
            post['devices'] = {root_name: dict(root or {'type': 'disk', 'path': '/'}, pool=target_storage)}
        try:
            volume, network = policy_lookups(client, ref['project'], target)
            refused = pol.check_create(caller, post, project=ref['project'], volume=volume, network=network)
        except IncusError as e:
            return _failure(f'Could not check the clone: {e.message}', 403 if e.status == 403 else 502)
        if refused:
            return refused.result()
        taken = self._lc_name_free(client, ref['project'], new)
        if taken:
            return taken
        got = self._lc_send(client, post, ref['project'], target, ref['itype'], CLONE_ACTION, [],
                            extra={'source_vmid': ref['vmid']})
        if got.get('success') and full is False:
            got['warnings'] = ['Incus has no linked clone: the copy is a full one']
        return got

    # -- rename --------------------------------------------------------------------------

    def rename_vm(self, node, vmid, vm_type, new_name, *, caller=None):
        """Rename a stopped guest (POST /1.0/instances/<name> {name}): its vmid stays, the
        vmid map follows once Incus did it. {'success': True, 'message', 'task'} or a
        failure (409 while it runs or when the name is taken)."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not valid_instance_name(new_name):
            return dict(_failure('The name of a guest is a host name (letters, digits and dashes, not only digits)',
                                 400), code=pol.BAD_REQUEST, field='name')
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        if new_name == ref['name']:
            return {'success': True, 'message': 'Nothing to change'}
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        if inst.get('status') != 'Stopped':
            return dict(_failure(f'{kind} {vmid} is running: Incus renames a guest only while it is stopped', 409),
                        code='INCUS_RUNNING')
        client = self._client
        if client is None:
            return _failure('The Incus cluster is not connected', 503)
        taken = self._lc_name_free(client, ref['project'], new_name)
        if taken:
            return taken
        key = (ref['project'], new_name)
        claim, refused = self._lc_claim(key)
        if refused:
            return refused
        user, ip = _requester()
        try:
            self._lc_hooks()
            resp = client.post(instance_path(ref['name']), {'name': new_name}, project=ref['project'])
        except IncusError as e:
            self._lc_release(key, claim)
            return _fail(e)
        except BaseException:
            self._lc_release(key, claim)
            raise
        upid = self._track_op(resp, RENAME_ACTION, ref, self.node_of(inst.get('location')), user=user, ip=ip,
                              extra={'new_name': new_name})
        with _CLAIMS_LOCK:
            claim['upid'] = upid
        if upid is None:
            self._lc_release(key, claim)
            self._lc_renamed(ref, new_name)
        self.logger.info(f"Rename of {vm_type}/{vmid} ({ref['project']}/{ref['name']}) to {new_name} "
                         f"-> operation {upid or 'done'}")
        return {'success': True, 'message': f'Rename of {kind} {vmid} to {new_name} started', 'task': upid}

    def _lc_rename_done(self, task, op):
        """Done-hook of a rename: the vmid map and the cache follow, and the guest is read
        anew by its new name (task['_ref'])."""
        ref, new = task.get('_ref'), (task.get('_extra') or {}).get('new_name')
        if not ref or not new:
            return
        self._lc_release((ref['project'], new), upid=task.get('upid'))
        done = task.get('status') == 'OK'
        if not done and op is None:
            # nobody saw it end: what the new name holds says
            done = self._lc_holds(ref, new) is True
        if done:
            self._lc_renamed(ref, new)
            task['_ref'] = dict(ref, name=new)

    def _lc_renamed(self, ref, new):
        from pegaprox.core.db import get_db
        try:
            get_db().incus_track_rename(self.id, ref['uuid'], ref['project'], new, ref['itype'])
        except Exception as e:
            self.logger.error(f"The rename of vmid {ref['vmid']} to {new} did not reach the vmid map: "
                              f"{type(e).__name__}, the next pass of the loop takes it")
        with self._cache_lock:
            g = (self._cache.get('guests') or {}).get(ref['vmid'])
            keys = self._cache.get('guest_keys')
            if g is not None and g.uuid == ref['uuid']:
                if isinstance(keys, dict):
                    keys.pop((g.project, g.name), None)
                    keys[(g.project, new)] = g.vmid
                g.name = new
        held = self._vm_resources_cache
        if held is not None:
            rows = [dict(r, name=new) if r.get('vmid') == ref['vmid'] else r for r in held[1]]
            if self._vm_resources_cache is held:
                self._vm_resources_cache = (held[0], rows)
        self.invalidate('instances')

    def _lc_holds(self, ref, name):
        """True when `name` holds the guest of ref (its uuid), False when it holds none or
        another one, None when it cannot be read."""
        client = self._client
        if client is None:
            return None
        try:
            inst = client.get(instance_path(name), project=ref['project'])
        except IncusError as e:
            return False if e.status == 404 else None
        cfg = inst.get('config') if isinstance(inst, dict) and isinstance(inst.get('config'), dict) else {}
        return str(cfg.get('volatile.uuid') or '').lower() == ref['uuid']

    def _lc_uuid_listed(self, ref):
        """True when an instance of the cluster carries the uuid of ref (under any name, in
        any project), False when none does, None when that cannot be told: a project that
        did not answer, or an instance listed without its config (its member is down)."""
        client = self._client
        if client is None:
            return None
        rows = []
        try:
            if self.restricted:
                for p in self._cache.get('projects') or self._list_projects(client):
                    try:
                        got = client.get(api_path('instances'), project=p, recursion=1, max_bytes=LIST_CAP)
                    except IncusError as e:
                        if e.status == 403:
                            continue
                        return None
                    if not isinstance(got, list):
                        return None
                    rows.extend(got)
            else:
                rows = client.get(api_path('instances'), all_projects=True, recursion=1, max_bytes=LIST_CAP)
        except IncusError:
            return None
        if not isinstance(rows, list):
            return None
        for inst in rows:
            cfg = inst.get('config') if isinstance(inst, dict) else None
            if not isinstance(cfg, dict):
                return None
            if str(cfg.get('volatile.uuid') or '').lower() == ref['uuid']:
                return True
        return False

    # -- delete --------------------------------------------------------------------------

    def delete_vm(self, node, vmid, vm_type, purge=False, destroy_unreferenced=False, *, caller=None):
        """Delete a stopped guest that is not protected (DELETE /1.0/instances/<name>, its
        snapshots go with it), as PegaProxManager.delete_vm. Once Incus did it, its vmid is
        retired and what pointed at it goes (the done-hook). purge and
        destroy_unreferenced change nothing: PegaProx always drops what pointed at the guest,
        and the custom volumes it had attached stay. {'success': True, 'message', 'task'}
        or a failure (409 while it runs or when it is protected)."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        inst, _etag, ref, err = self._fetch_guest(vmid, vm_type)
        if err:
            return err
        kind = 'VM' if ref['itype'] == 'virtual-machine' else 'CT'
        if inst.get('status') != 'Stopped':
            return dict(_failure(f'{kind} {vmid} is running: stop it before it is deleted', 409),
                        code='INCUS_RUNNING')
        cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
        if str(cfg.get('security.protection.delete') or '').lower() in ('true', '1', 'yes', 'on'):
            return dict(_failure(f'{kind} {vmid} is protected from deletion (security.protection.delete)', 409),
                        code='INCUS_PROTECTED')
        client = self._client
        if client is None:
            return _failure('The Incus cluster is not connected', 503)
        user, ip = _requester()
        self._lc_hooks()
        try:
            resp = client.delete(instance_path(ref['name']), project=ref['project'])
        except IncusError as e:
            if e.status == 400 and 'running' in e.message.lower():
                return dict(_failure(f'{kind} {vmid} is running: stop it before it is deleted', 409),
                            code='INCUS_RUNNING')
            return _fail(e)
        upid = self._track_op(resp, DELETE_ACTION, ref, self.node_of(inst.get('location')), user=user, ip=ip)
        if upid is None:
            self._lc_retire(ref, user)
        self.logger.info(f"Delete of {vm_type}/{vmid} ({ref['project']}/{ref['name']}) -> operation {upid or 'done'}")
        return {'success': True, 'message': f'{kind} {vmid} delete started', 'task': upid}

    def _lc_delete_done(self, task, op):
        """Done-hook of a delete: once Incus did it, the vmid is retired and its grants go;
        the guest is not read anew (task['_ref'] None)."""
        ref = task.get('_ref')
        if not ref:
            return
        gone = task.get('status') == 'OK'
        if not gone and op is None:
            # nobody saw it end: it went when its name holds it no more and no instance of the
            # cluster carries its uuid (one renamed or moved meanwhile keeps its vmid)
            gone = self._lc_holds(ref, ref['name']) is False and self._lc_uuid_listed(ref) is False
            if not gone:
                self.logger.warning(f"The delete of vmid {ref['vmid']} ({ref['project']}/{ref['name']}) was not "
                                    f"seen to end and the guest is not known gone: its vmid and grants stay")
        if gone:
            self._lc_retire(ref, task.get('pegaprox_user'))
            task['_ref'] = None

    def _lc_retire(self, ref, user=None):
        """What a deleted guest leaves: its vmid retired (never handed out again), the
        grants of it (ACL row, scheduled actions, favorites), its balancing exclusion, its
        search entry and its row in the cache. A part that fails is logged and audited, the
        others still go."""
        from pegaprox.core.db import get_db
        vmid, cid = ref['vmid'], self.id
        vm_type = 'qemu' if ref['itype'] == 'virtual-machine' else 'lxc'
        left = []
        try:
            db = get_db()
        except Exception as e:
            self.logger.error(f'vmid {vmid} deleted, nothing of it cleaned up: no database ({type(e).__name__})')
            return
        try:
            db.incus_retire_vmid(cid, vmid)
        except Exception as e:
            left.append(f'its vmid ({type(e).__name__})')
        try:
            db.purge_vm_grants(cid, vmid)
        except Exception as e:
            left.append(f'its grants ({type(e).__name__})')
        try:
            # purge_vm_grants logs a table that failed and goes on: the ACL row is the one
            # that hands the guest to someone, it is asked once more and raises
            if db.delete_vm_acl(cid, vmid):
                from pegaprox.utils.rbac import invalidate_vm_acls_cache
                invalidate_vm_acls_cache()
        except Exception as e:
            left.append(f'its VM ACL ({type(e).__name__})')
        try:
            cur = db.conn.cursor()
            cur.execute('DELETE FROM balancing_excluded_vms WHERE cluster_id = ? AND vmid = ?', (cid, vmid))
            db.conn.commit()
        except Exception as e:
            left.append(f'its balancing exclusion ({type(e).__name__})')
        try:
            from pegaprox.background import guest_index
            guest_index.drop(cid, vm_type, vmid)
        except Exception as e:
            left.append(f'its search entry ({type(e).__name__})')
        self._ips.pop(vmid, None)
        self._seen_gone.add(ref['uuid'])
        with self._cache_lock:
            guests = self._cache.get('guests') or {}
            g = guests.get(vmid)
            if g is not None and g.uuid == ref['uuid']:
                guests.pop(vmid, None)
                (self._cache.get('guest_keys') or {}).pop((g.project, g.name), None)
        held = self._vm_resources_cache
        if held is not None:
            rows = [r for r in held[1] if r.get('vmid') != vmid]
            if self._vm_resources_cache is held:
                self._vm_resources_cache = (held[0], rows)
        self.invalidate('instances')
        what = f"{vm_type.upper()} {vmid} ({ref['project']}/{ref['name']})"
        if left:
            self.logger.error(f"{what} deleted, but {', '.join(left)} did not go: remove it by hand")
            try:
                from pegaprox.utils.audit import log_audit
                log_audit(user or 'system', 'vm.acl_cleanup_failed',
                          f"{what} deleted but {', '.join(left)} is still there - remove it by hand",
                          cluster=getattr(self.config, 'name', None) or cid, cluster_id=cid, severity='warning')
            except Exception as e:
                self.logger.warning(f'The cleanup failure of {what} was not audited: {type(e).__name__}')
        else:
            self.logger.info(f'{what} deleted: vmid retired, its grants dropped')
        try:
            from pegaprox.utils.realtime import broadcast_action
            broadcast_action('delete', vm_type, str(vmid), {'node': None}, cid, user or 'system')
        except Exception:
            pass
