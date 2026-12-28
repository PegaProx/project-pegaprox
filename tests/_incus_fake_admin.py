"""Profiles, projects and warnings of phase 4b for the Incus protocol fake (tests/_incus_fake.py).
Import IncusFake from _incus_fake, not this module's mixin.

    fake.profile_etag('default', project='tenant-a')     # what GET /1.0/profiles/default sends
    fake.project_etag('tenant-a')
    fake.fail_profile_apply('web1', 'Failed to update ...')   # the next profile change fails there
    fake.add_warning('Storage pool unavailable', 'Failed mounting pool', location='incus-2')
    fake.offline_member_warning('incus-3')    # what the heartbeat writes (member_down does it too)
    fake.project_patch_merges = True          # a PATCH as a release after 7.0.2 merges it
    fake.ovn = True                           # features.networks may be switched on

Records: project_deletes (one per DELETE /1.0/projects/<p>: project, force, removed - what a
force took with it), warning_writes (every PUT, PATCH and DELETE of a warning: method, uuid,
body). PegaProx never sends force (D15) and acknowledges no warning (D19): a test reads these.

What it speaks, read in lxc/incus v7.0.2 (01f81e5, the lab's version), MK Dec 2026:
  * profiles (cmd/incusd/profiles.go, profiles_utils.go, internal/server/project/project.go
    ProfileProject): ?project=P of a project whose features.profiles is not true reads and
    writes the profiles of default, whatever P says (the lab's tenant-a and tenant-b); a
    missing project 404 'Failed loading project "x": Project not found'. GET one carries an
    ETag, the sha256 of the JSON of [config, description, devices] (util.EtagHash); PUT and
    PATCH check If-Match, 412 "ETag doesn't match: <current> vs <sent>", and do not check
    without one. used_by: the instances of every project that uses the profile project.
    Create (sync, 201 Location): 400 "No name provided", 400 "Invalid profile name: <why>",
    400 "Volatile keys can only be set on instances" / "Image keys can only be set on
    instances", 400 'Device validation failed for "d": Missing device type in config', a
    name taken 500 'Error inserting "n" into database: The profile already exists'. PUT
    replaces config, description and devices; PATCH keeps what the body leaves out (config
    and devices), a config key set to "" goes (empty values are not stored), a device does not
    go. A change of a profile with users is applied to them at once: one that fails answers 500
    "The following instances failed to update (profile change still saved):\n - Project: p,
    Instance: i: <why>\n" with the profile saved; the root pool of the profile changed while a
    guest takes its root from it 500 "At least one instance relies on this profile's root
    disk device"; the limits of the profile project are checked (500 'Failed checking if
    profile update allowed: ...'). Rename (sync, 201): 403 'The "default" profile cannot be
    renamed', 500 'Profile "n" doesn't exist', 500 'Profile "n" already exists'; the guests'
    profile lists follow. Delete: 403 'The "default" profile cannot be deleted', 404 "Profile
    not found", 500 "Profile is currently in use". A restricted certificate reads the profiles
    of default through any project it has (inherited view), creates in a project it has (the
    create lands in default for a project without features.profiles), and is refused a change
    of one of default: 403 'User does not have permission for project "default"'
  * projects (cmd/incusd/api_project.go, internal/server/project/permissions.go): GET one
    carries an ETag of [description, config]. Create (sync, 201 Location): features.images,
    profiles, storage.volumes and storage.buckets true unless the body says; features.profiles
    true makes its profile default ("Default Incus profile for project p", no devices); 400
    "Invalid project name: <why>", "Project names may not contain underscores", 400 'Invalid
    project configuration key "k"', 'Invalid project configuration key "k" value: <why>', 400
    "Projects without their own profiles cannot be restricted", 400 'OVN is required for
    projects with "features.networks" enabled', a name taken 409 'Failed creating project
    "n": Failed adding database record: This "Project" entry already exists'. PUT replaces
    the config: a key it leaves out goes. PATCH of 7.0.2 keeps the description it is not
    given, but with a config in the body the stored config is THAT config alone (projectPatch
    merges the old keys into a map it does not use, api_project.go:760; main fixed it): a
    feature left out is a feature changed. Features: 400 "You can't change the features of the
    default project", 400 'Project feature "k" cannot be disabled on non-empty projects' /
    '... cannot be enabled ...' (empty: only its default profile uses it). Limits (each 500):
    'Can't change limits.instances in project "p": "limits.instances" is too low: there
    currently are n total instances in project "p"', 'Can't change "limits.containers" in
    project "p": "limits.containers" is too low: there currently are n instances of type
    container in project "p"', '"limits.memory" is too low: current total is "1.5GiB"' (not
    wrapped), a guest without the key 'Instance "i" in project "p" has no "limits.memory"
    config, either directly or via a profile'; limits.disk.pool.<pool> is not checked; a
    restricted.* change checks what is there: 'Conflict detected when changing "k" in project
    "p": ...' (fake: nesting, privilege and the low-level keys). Rename is an operation
    "Renaming project" (project ""): 403 "The 'default' project cannot be renamed", the
    operation fails 'A project named "n" already exists' or "Only empty projects can be
    renamed". Delete (sync): 403 "The 'default' project cannot be deleted", 404 'Fetch project
    "p": Project not found', 500 "Only empty projects can be removed."; ?force=true stops and
    deletes every instance, image, volume and profile of it (recorded). A restricted
    certificate: every write 403 "Certificate is restricted"
  * warnings (cmd/incusd/warnings.go, internal/server/db/warningtype, cluster/heartbeat.go): GET
    /1.0/warnings[?project=p][&recursion=1], every method needs server can_edit, so a
    restricted certificate gets 403 "Certificate is restricted"; no project: all of them (a
    project filter is exact, the warnings of no project only come without one); recursion 0 of
    no warning is null. Fields uuid, location, project, type, count, first_seen_at,
    last_seen_at, last_message, severity, entity_url, status; status new, acknowledged,
    resolved; severity of the type (Network unavailable and Storage pool unavailable high,
    every other low; moderate exists and no type has it). "Offline cluster member" is written
    by the member that heartbeats (location: the reporter, not the member that is down),
    entity_url "" (7.0.2 renders no URL for a member), the member only in the address in
    last_message; a heartbeat that works again resolves only the reporter's own one (lab: two
    stayed new with the members back). PUT/PATCH {status}: 400 'Invalid warning type "x"', 403
    'Status may only be set to "acknowledge" or "new"', 404 "Warning not found"
Knobs: heartbeat_warnings (True: member_down writes the offline warning, member_up resolves
it), ovn, project_patch_merges, fail_profile_apply.
"""
import hashlib
import json
import re
import uuid as _uuid
from urllib.parse import quote

from _incus_fake_ops import is_true
from _incus_fake_ws import _Reply, _async, _body, _inst_url, _recursion, _rfc3339, _sync

# cluster.ProjectFeatures: (enabled on create, may be switched on in a project that is not empty)
FEATURES = {'features.images': (True, False), 'features.profiles': (True, False),
            'features.storage.volumes': (True, False), 'features.storage.buckets': (True, False),
            'features.networks': (False, False), 'features.networks.zones': (False, True)}
_UINT_KEYS = ('limits.instances', 'limits.containers', 'limits.virtual-machines', 'limits.processes',
              'limits.cpu', 'limits.networks')
_SIZE_KEYS = ('limits.memory', 'limits.disk')
_ONE_OF = {
    'restricted.backups': ('block', 'allow'), 'restricted.cluster.target': ('block', 'allow'),
    'restricted.containers.interception': ('allow', 'block', 'full'),
    'restricted.containers.nesting': ('block', 'allow'), 'restricted.containers.lowlevel': ('block', 'allow'),
    'restricted.containers.privilege': ('allow', 'unprivileged', 'isolated'),
    'restricted.virtual-machines.lowlevel': ('block', 'allow'),
    'restricted.virtual-machines.nesting': ('block', 'allow'), 'restricted.snapshots': ('block', 'allow'),
    'restricted.devices.nic': ('block', 'allow', 'managed'), 'restricted.devices.disk': ('block', 'allow', 'managed'),
}
for _d in ('unix-char', 'unix-block', 'unix-hotplug', 'infiniband', 'gpu', 'usb', 'pci', 'proxy'):
    _ONE_OF[f'restricted.devices.{_d}'] = ('block', 'allow')
_FREE_KEYS = ('restricted.cluster.groups', 'restricted.devices.disk.paths', 'restricted.idmap.uid',
              'restricted.idmap.gid', 'restricted.images.servers', 'restricted.networks.access',
              'restricted.networks.integrations', 'restricted.networks.uplinks', 'restricted.networks.subnets',
              'restricted.networks.zones', 'restricted.storage-pools.access', 'backups.compression_algorithm',
              'images.auto_update_cached', 'images.auto_update_interval', 'images.compression_algorithm',
              'images.default_architecture', 'images.remote_cache_expiry')
# isContainerLowLevelOptionForbidden and isVMLowLevelOptionForbidden (raw.idmap has a rule of its own)
CT_LOWLEVEL = ('boot.host_shutdown_action', 'boot.host_shutdown_timeout', 'linux.kernel_modules',
               'limits.memory.swap', 'limits.memory.oom_priority', 'raw.apparmor', 'raw.lxc', 'raw.seccomp',
               'security.guestapi.images', 'security.idmap.base', 'security.idmap.size', 'security.selinux.domain',
               'security.selinux.label_rootfs', 'security.selinux.level', 'security.selinux.type')
VM_LOWLEVEL = ('boot.host_shutdown_action', 'boot.host_shutdown_timeout', 'limits.memory.hugepages',
               'limits.memory.oom_priority', 'raw.apparmor', 'raw.qemu', 'raw.qemu.conf', 'raw.qemu.qmp.early',
               'raw.qemu.qmp.post-start', 'raw.qemu.qmp.pre-start', 'raw.qemu.scriptlet', 'security.selinux.domain',
               'security.selinux.label_rootfs', 'security.selinux.level', 'security.selinux.type')

# warningtype.TypeNames with their Severity() (warning_type.go)
WARNING_TYPES = {
    'Undefined warning': 'low', "Couldn't find the CGroup blkio": 'low',
    "Couldn't find the CGroup blkio.weight": 'low', "Couldn't find the CGroup CPU controller": 'low',
    "Couldn't find the CGroup CPUset controller": 'low', "Couldn't find the CGroup CPUacct controller": 'low',
    "Couldn't find the CGroup devices controller": 'low', "Couldn't find the CGroup freezer controller": 'low',
    "Couldn't find the CGroup hugetlb controller": 'low', "Couldn't find the CGroup memory controller": 'low',
    "Couldn't find the CGroup pids controller": 'low', "Couldn't find the CGroup memory swap accounting": 'low',
    'Time skew detected between leader and local': 'low', 'AppArmor support has been disabled': 'low',
    'Missing virtiofsd': 'low', 'Skipping AppArmor for dnsmasq due to raw.dnsmasq being set': 'low',
    "IPv6 networks with a prefix larger than 64 aren't properly supported by dnsmasq": 'low',
    'Proxy bridge netfilter not enabled': 'low', 'Network unavailable': 'high', 'Offline cluster member': 'low',
    'Failed to autostart instance': 'low', 'Instance type not operational': 'low',
    'Storage pool unavailable': 'high', 'Unable to update cluster certificate': 'low',
    'SELinux support has been disabled': 'low',
}
WARNING_STATUSES = ('new', 'acknowledged', 'resolved')
OFFLINE_MEMBER = 'Offline cluster member'
# what the lab's warnings said of a member that did not answer (L0, 26.12.2026)
HEARTBEAT_TIMEOUT = 'context deadline exceeded (Client.Timeout exceeded while awaiting headers)'
_RESERVED = ('$', '?', '&', '+', '"', "'", '`', '*', '/')
_SIZE_SUFFIX = {'': 1, 'B': 1, ' bytes': 1, 'kB': 10 ** 3, 'MB': 10 ** 6, 'GB': 10 ** 9, 'TB': 10 ** 12,
                'PB': 10 ** 15, 'EB': 10 ** 18, 'KiB': 1 << 10, 'MiB': 1 << 20, 'GiB': 1 << 30, 'TiB': 1 << 40,
                'PiB': 1 << 50, 'EiB': 1 << 60}


def go_json(doc):
    """encoding/json of maps and lists: sorted keys, no spaces, <>& escaped."""
    text = json.dumps(doc, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return text.replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026') \
        .replace('\u2028', '\\u2028').replace('\u2029', '\\u2029')


def go_etag(doc):
    """util.EtagHash: sha256 of what json.Encoder writes (a newline at the end)."""
    return hashlib.sha256((go_json(doc) + '\n').encode()).hexdigest()


def api_name_problem(value):
    """validate.IsAPIName(value, false): its text, None when the name passes."""
    if len(value) > 64:
        return 'Maximum name length is 64 characters'
    if any(ch.isspace() for ch in value):
        return 'Name cannot contain white space'
    for ch in _RESERVED:
        if ch in value:
            return f'Name contains invalid character {json.dumps(ch)}'
    if not re.match(r'^[a-zA-Z0-9]+(.*[a-zA-Z0-9]+)?$', value, re.S):
        return 'Names must start and end with an alphanumeric character'
    return None


def project_name_problem(name):
    """projectValidateName."""
    if '_' in name:
        return 'Project names may not contain underscores'
    if "'" in name or '"' in name:
        return 'Project names may not contain quotes'
    if name == '*':
        return 'Reserved project name'
    if name in ('.', '..'):
        return f'Invalid project name {json.dumps(name)}'
    return None


def parse_size(value):
    """units.ParseByteSizeString: the bytes, ValueError with Incus' text."""
    mt = re.match(r'^(\d*)(.*)$', value, re.S)
    if not mt.group(1) or mt.group(2) not in _SIZE_SUFFIX:
        raise ValueError(f'Invalid value: {value}')
    return int(mt.group(1)) * _SIZE_SUFFIX[mt.group(2)]


def iec(n):
    """units.GetByteSizeStringIEC(n, 1)."""
    if n < 1024:
        return f'{n}B'
    value = float(n)
    for unit in ('KiB', 'MiB', 'GiB', 'TiB', 'PiB', 'EiB'):
        value /= 1024
        if value < 1024:
            return f'{value:.1f}{unit}'
    return f'{value:.1f}EB'


def _uint32_problem(value):
    if not re.match(r'^\d+$', value):
        return f'Invalid value for uint32 {json.dumps(value)}: strconv.ParseUint: parsing {json.dumps(value)}: ' \
               f'invalid syntax'
    if int(value) > 0xFFFFFFFF:
        return f'Invalid value for uint32 {json.dumps(value)}: strconv.ParseUint: parsing {json.dumps(value)}: ' \
               f'value out of range'
    return None


def _config_map(raw):
    """api.ConfigMap.UnmarshalJSON: strings, numbers and booleans as text, null as ""."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise _Reply(400, f'json: cannot unmarshal {type(raw).__name__} into Go struct field of type api.ConfigMap')
    out = {}
    for k, v in raw.items():
        if isinstance(v, bool):
            out[str(k)] = 'true' if v else 'false'
        elif isinstance(v, (int, float, str)):
            out[str(k)] = str(int(v)) if isinstance(v, float) and v.is_integer() else str(v)
        elif v is None:
            out[str(k)] = ''
        else:
            kind = 'map[string]interface {}' if isinstance(v, dict) else '[]interface {}'
            raise _Reply(400, f'type {kind} is not supported in *api.ConfigMap')
    return out


def _devices_map(raw):
    """api.DevicesMap.UnmarshalJSON."""
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise _Reply(400, 'JSON data not valid for DevicesMap')
    out = {}
    for k, v in raw.items():
        if not isinstance(v, dict):
            raise _Reply(400, f'type {"<nil>" if v is None else type(v).__name__} is not supported in *api.DevicesMap')
        out[str(k)] = {str(a): str(b) for a, b in v.items()}
    return out


def _json_problem(call):
    if call.body and not isinstance(call.json, dict):
        raise _Reply(400, 'invalid character in the JSON body')


class AdminMixin:
    def _admin_init(self):
        self.warnings = {}              # uuid -> row (and _member: who it is about)
        self.warning_writes = []
        self.project_deletes = []
        self.project_patch_merges = False
        self.heartbeat_warnings = True
        self.ovn = False
        self._apply_failures = {}       # (project, instance) -> why the next profile change fails there

    # -- seeding -------------------------------------------------------------------------

    def profile_etag(self, name, project='default'):
        with self.lock:
            prof = self.profiles[(self._profile_project(project), name)]
            return go_etag([prof['config'], prof['description'], prof['devices']])

    def project_etag(self, name):
        with self.lock:
            p = self.projects[name]
            return go_etag([p['description'], p['config']])

    def fail_profile_apply(self, instance, err, project='default'):
        """The next profile change that reaches `instance` fails there with err (doProfileUpdate-
        Instance), the profile is saved all the same."""
        with self.lock:
            self._apply_failures[(project, instance)] = str(err)

    # -- profiles --------------------------------------------------------------------------

    def _profile_used_by(self, prof, caller=None):
        out = []
        for inst in self.instances.values():
            if prof['name'] in inst['profiles'] and self._profile_project(inst['project']) == prof['project']:
                if caller is not None and caller['restricted'] and inst['project'] not in caller['projects']:
                    continue        # FilterUsedBy
                out.append(_inst_url(inst))
        return out

    def _profile_json(self, prof, caller):
        return {'name': prof['name'], 'description': prof['description'], 'config': dict(prof['config']),
                'devices': {k: dict(v) for k, v in prof['devices'].items()}, 'project': prof['project'],
                'used_by': self._profile_used_by(prof, caller)}

    @staticmethod
    def _profile_url(name, project):
        return f'/1.0/profiles/{quote(name, safe="")}' + (f'?project={quote(project, safe="")}'
                                                         if project != 'default' else '')

    def _profile_scope(self, call, caller, object_project):
        """(asked, effective) of a call on profiles; the refusals of the access handler and of
        ProfileProject. object_project: 'asked' (a create) or 'effective' (one profile)."""
        asked = call.query.get('project') or 'default'
        denied = self.denied.get(asked, set())
        if None in denied or caller['fingerprint'] in denied:
            raise _Reply(403, f'User does not have permission for project "{asked}"')
        if asked not in self.projects:
            if caller['restricted']:
                raise _Reply(403, f'User does not have permission for project "{asked}"')
            raise _Reply(404, f'Failed loading project "{asked}": Project not found')
        eff = self._profile_project(asked)
        if caller['restricted']:
            obj = asked if object_project == 'asked' else eff
            view = call.method == 'GET'
            if obj not in caller['projects'] and not (view and obj == 'default'):
                raise _Reply(403, f'User does not have permission for project "{obj}"')
        return asked, eff

    def _profiles_api(self, call, caller, rest):
        if not rest:
            if call.method == 'GET':
                return self._profile_list(call, caller)
            if call.method == 'POST':
                asked, eff = self._profile_scope(call, caller, 'asked')
                return self._profile_create(call, eff)
            raise _Reply(405, 'method not allowed')
        if len(rest) != 1:
            raise _Reply(404, 'not found')
        name = rest[0]
        asked, eff = self._profile_scope(call, caller, 'effective')
        with self.lock:
            prof = self.profiles.get((eff, name))
        if call.method == 'GET':
            if prof is None:
                raise _Reply(404, 'Fetch profile: Profile not found')
            with self.lock:
                return _sync(self._profile_json(prof, caller), headers={'ETag': f'"{self.profile_etag(name, eff)}"'})
        if call.method in ('PUT', 'PATCH'):
            if prof is None:
                raise _Reply(404, f'Failed to retrieve profile{"=" if call.method == "PATCH" else " "}'
                                  f'{json.dumps(name)}: Profile not found')
            return self._profile_update(call, prof)
        if call.method == 'POST':
            return self._profile_rename(call, eff, name, prof)
        if call.method == 'DELETE':
            if name == 'default':
                raise _Reply(403, 'The "default" profile cannot be deleted')
            if prof is None:
                raise _Reply(404, 'Profile not found')
            with self.lock:
                if self._profile_used_by(prof):
                    raise _Reply(500, 'Profile is currently in use')
                self.profiles.pop((eff, name), None)
            self.lifecycle('profile-deleted', self._profile_url(name, eff), eff, name, caller_fp=call.fingerprint)
            return _sync({})
        raise _Reply(405, 'method not allowed')

    def _profile_list(self, call, caller):
        if call.query.get('all-projects') not in ('true', '1'):
            asked = call.query.get('project') or 'default'
            if asked not in self.projects:
                raise _Reply(404, f'Failed loading project "{asked}": Project not found')
        asked, seen = self._list_scope(call, caller, inherit=True)
        with self.lock:
            if asked is None:
                rows = [p for (pr, _), p in self.profiles.items() if pr in seen]
            elif not seen:
                rows = []
            else:
                eff = self._profile_project(asked)
                rows = [p for (pr, _), p in self.profiles.items() if pr == eff]
            if _recursion(call) == 0:
                return _sync([self._profile_url(p['name'], p['project']) for p in rows])
            return _sync([self._profile_json(p, caller) for p in rows])

    def _profile_checks(self, config, devices, status):
        """instance.ValidConfig and ValidDevices of a profile (instancetype.Any)."""
        for k in sorted(config):
            if k.startswith('volatile.'):
                raise _Reply(status, 'Volatile keys can only be set on instances')
            if k.startswith('image.'):
                raise _Reply(status, 'Image keys can only be set on instances')
        for k in sorted(devices):
            problem = api_name_problem(k)
            if problem:
                raise _Reply(status, f'Invalid device name {json.dumps(k)}: {problem}')
            if not devices[k].get('type'):
                raise _Reply(status, f'Device validation failed for {json.dumps(k)}: Missing device type in config')

    def _profile_create(self, call, eff):
        _json_problem(call)
        body = _body(call)
        name = str(body.get('name') or '')
        if not name:
            raise _Reply(400, 'No name provided')
        problem = api_name_problem(name)
        if problem:
            raise _Reply(400, f'Invalid profile name: {problem}')
        config, devices = _config_map(body.get('config')), _devices_map(body.get('devices'))
        self._profile_checks(config, devices, 400)
        with self.lock:
            if (eff, name) in self.profiles:
                raise _Reply(500, f'Error inserting {json.dumps(name)} into database: The profile already exists')
            self.profiles[(eff, name)] = {'name': name, 'project': eff,
                                          'description': str(body.get('description') or ''),
                                          'config': {k: v for k, v in config.items() if v != ''}, 'devices': devices}
        url = self._profile_url(name, eff)
        self.lifecycle('profile-created', url, eff, name, caller_fp=call.fingerprint)
        return _sync(None, status=201, headers={'Location': url})

    def _profile_update(self, call, prof):
        eff, name = prof['project'], prof['name']
        match = (call.headers.get('If-Match') or '').strip('"')
        current = self.profile_etag(name, eff)
        if match and match != current:
            raise _Reply(412, f"ETag doesn't match: {current} vs {match}")
        _json_problem(call)
        body = _body(call)
        config, devices = _config_map(body.get('config')), _devices_map(body.get('devices'))
        if call.method == 'PATCH':
            old_devices = {k: dict(v) for k, v in prof['devices'].items()}
            config = dict(prof['config'], **config) if body.get('config') is not None else dict(prof['config'])
            devices = dict(old_devices, **devices) if body.get('devices') is not None else old_devices
            description = body['description'] if isinstance(body.get('description'), str) else prof['description']
        else:
            description = str(body.get('description') or '')
        config = {k: v for k, v in config.items() if v != ''}
        with self.lock:
            limit = self._profile_limit_problem(prof, config, devices)
            if limit:
                raise _Reply(500, limit)
            self._profile_checks(config, devices, 500)
            users = [i for i in self.instances.values() if name in i['profiles']
                     and self._profile_project(i['project']) == eff]
            if self._root_pool_relied_on(prof, devices, users):
                raise _Reply(500, "At least one instance relies on this profile's root disk device")
            prof.update(config=config, devices=devices, description=description)
            failed = [(i, self._apply_failures.pop((i['project'], i['name']))) for i in users
                      if (i['project'], i['name']) in self._apply_failures]
        self.lifecycle('profile-updated', self._profile_url(name, eff), eff, name, caller_fp=call.fingerprint)
        if failed:
            text = 'The following instances failed to update (profile change still saved):\n'
            text += ''.join(f' - Project: {i["project"]}, Instance: {i["name"]}: {why}\n' for i, why in failed)
            raise _Reply(500, text)
        return _sync({})

    def _profile_limit_problem(self, prof, config, devices):
        """AllowProfileUpdate: the limits of the profile project with the profile as it would be."""
        saved = (prof['config'], prof['devices'])
        prof['config'], prof['devices'] = config, devices
        try:
            return self._limit_problem(prof['project'], 'profile update')
        finally:
            prof['config'], prof['devices'] = saved

    def _root_pool_relied_on(self, prof, devices, users):
        """doProfileUpdate: the root pool of the profile changes while a guest takes its root
        device from this profile (the last of its profiles that has that device)."""
        old_key, old_root = _root_of(prof['devices'])
        _, new_root = _root_of(devices)
        if (old_root or {}).get('pool', '') == (new_root or {}).get('pool', ''):
            return False
        for inst in users:
            k, local = _root_of(inst['devices'])
            if k and (local or {}).get('pool'):
                continue
            for pname in reversed(inst['profiles']):
                other = self.profiles.get((prof['project'], pname)) or {}
                if old_key in (other.get('devices') or {}):
                    if pname == prof['name']:
                        return True
                    break
        return False

    def _profile_rename(self, call, eff, name, prof):
        if name == 'default':
            raise _Reply(403, 'The "default" profile cannot be renamed')
        _json_problem(call)
        new = str(_body(call).get('name') or '')
        if not new:
            raise _Reply(400, 'No name provided')
        problem = api_name_problem(new)
        if problem:
            raise _Reply(400, f'Invalid profile name: {problem}')
        with self.lock:
            if prof is None:
                raise _Reply(500, f'Profile {json.dumps(name)} doesn\'t exist')
            if (eff, new) in self.profiles:
                raise _Reply(500, f'Profile {json.dumps(new)} already exists')
            self.profiles.pop((eff, name))
            prof['name'] = new
            self.profiles[(eff, new)] = prof
            for inst in self.instances.values():
                if self._profile_project(inst['project']) == eff and name in inst['profiles']:
                    inst['profiles'] = [new if p == name else p for p in inst['profiles']]
        url = self._profile_url(new, eff)
        self.lifecycle('profile-renamed', url, eff, new, context={'old_name': name}, caller_fp=call.fingerprint)
        return _sync(None, status=201, headers={'Location': url})

    # -- projects --------------------------------------------------------------------------

    def _project_json(self, name):
        p = dict(self.projects[name])
        p['config'] = dict(p['config'])
        q = '' if name == 'default' else f'?project={quote(name, safe="")}'
        # projectUsedBy: instances, images, (networks, ACLs, zones), profiles, (buckets), volumes
        used = [_inst_url(i) for i in self.instances.values() if i['project'] == name]
        used += [f'/1.0/images/{fp}{q}' for (proj, fp) in self.images if proj == name]
        used += [f'/1.0/profiles/{quote(pn, safe="")}{q}' for (proj, pn) in self.profiles if proj == name]
        used += [f'/1.0/storage-pools/{v["_pool"]}/volumes/custom/{quote(v["name"], safe="")}{q}'
                 for v in self.volumes.values() if v['project'] == name]
        p['used_by'] = used
        return p

    def _project_empty(self, name):
        """projectIsEmpty: nothing uses it but its default profile."""
        own = '/1.0/profiles/default' + ('' if name == 'default' else f'?project={quote(name, safe="")}')
        return all(u == own for u in self._project_json(name)['used_by'])

    def _projects_api(self, call, caller, rest):
        if call.method != 'GET' and caller['restricted']:
            raise _Reply(403, 'Certificate is restricted')
        if not rest:
            if call.method == 'GET':
                with self.lock:
                    names = [p for p in self.projects if not caller['restricted'] or p in caller['projects']]
                    if _recursion(call) == 0:
                        return _sync([f'/1.0/projects/{quote(p, safe="")}' for p in names])
                    return _sync([self._project_json(p) for p in names])
            if call.method == 'POST':
                return self._project_create(call)
            raise _Reply(405, 'method not allowed')
        name = rest[0]
        if call.method == 'GET':
            with self.lock:
                if name not in self.projects:
                    raise _Reply(404, 'Project not found')
                if caller['restricted'] and name not in caller['projects']:
                    raise _Reply(403, f'User does not have permission for project "{name}"')
                if rest[1:] == ['state']:
                    try:
                        state = self.project_state(name)
                    except ValueError as e:
                        raise _Reply(500, str(e))
                    if not self.project_state_tagged:
                        state = {k: {'Limit': v['limit'], 'Usage': v['usage']} for k, v in state.items()}
                    return _sync({'resources': state})
                if len(rest) > 1:
                    raise _Reply(404, 'not found')
                return _sync(self._project_json(name), headers={'ETag': f'"{self.project_etag(name)}"'})
        if len(rest) > 1:
            raise _Reply(404, 'not found')
        if call.method in ('PUT', 'PATCH'):
            return self._project_update(call, name)
        if call.method == 'POST':
            return self._project_rename(call, name)
        if call.method == 'DELETE':
            return self._project_delete(call, name)
        raise _Reply(405, 'method not allowed')

    def _project_config_problem(self, config):
        """projectValidateConfig: the text of the first key that fails (keys in order)."""
        pools = set(self.pools)
        for k in sorted(config):
            v = config[k]
            if k.startswith('user.'):
                continue
            if k in FEATURES or k == 'restricted':
                why = None if v == '' or v.lower() in ('true', 'false', 'yes', 'no', '1', '0', 'on', 'off') \
                    else f'Invalid value for a boolean {json.dumps(v)}'
            elif k in _UINT_KEYS:
                why = None if v == '' else _uint32_problem(v)
            elif k in _SIZE_KEYS or (k.startswith('limits.disk.pool.') and k[len('limits.disk.pool.'):] in pools):
                try:
                    why = None if v == '' else (parse_size(v) and None)
                except ValueError as e:
                    why = str(e)
            elif k in _ONE_OF:
                why = None if v == '' or v in _ONE_OF[k] else \
                    f'Invalid value {json.dumps(v)} (not one of [{" ".join(_ONE_OF[k])}])'
            elif k in _FREE_KEYS:
                why = None
            else:
                return f'Invalid project configuration key {json.dumps(k)}'
            if why:
                return f'Invalid project configuration key {json.dumps(k)} value: {why}'
        if is_true(config.get('restricted')) and _is_false(config.get('features.profiles')):
            return 'Projects without their own profiles cannot be restricted'
        return None

    def _project_create(self, call):
        _json_problem(call)
        body = _body(call)
        config = {k: 'true' for k, (on, _) in FEATURES.items() if on}
        if 'config' in body:
            config = {} if body['config'] is None else dict(config, **_config_map(body['config']))
        name = str(body.get('name') or '')
        problem = api_name_problem(name)
        if problem:
            raise _Reply(400, f'Invalid project name: {problem}')
        problem = project_name_problem(name) or self._project_config_problem(config)
        if problem:
            raise _Reply(400, problem)
        if is_true(config.get('features.networks')) and not self.ovn:
            raise _Reply(400, 'OVN is required for projects with "features.networks" enabled')
        with self.lock:
            if name in self.projects:
                raise _Reply(409, f'Failed creating project {json.dumps(name)}: Failed adding database record: '
                                  f'This "Project" entry already exists')
            self.projects[name] = {'name': name, 'description': str(body.get('description') or ''),
                                   'config': {k: v for k, v in config.items() if v != ''}}
            if is_true(config.get('features.profiles')):
                self.profiles[(name, 'default')] = _project_default_profile(name)
        self.lifecycle('project-created', f'/1.0/projects/{quote(name, safe="")}', name, caller_fp=call.fingerprint)
        return _sync(None, status=201, headers={'Location': f'/1.0/projects/{quote(name, safe="")}'})

    def _project_update(self, call, name):
        with self.lock:
            p = self.projects.get(name)
            if p is None:
                raise _Reply(404, 'Project not found')
            current = self.project_etag(name)
            used_by = self._project_json(name)['used_by']
        match = (call.headers.get('If-Match') or '').strip('"')
        if match and match != current:
            raise _Reply(412, f"ETag doesn't match: {current} vs {match}")
        _json_problem(call)
        body = _body(call)
        old = dict(p['config'])
        sent = _config_map(body.get('config'))
        if call.method == 'PUT':
            new, description = sent, str(body.get('description') or '')
        else:
            description = body['description'] if isinstance(body.get('description'), str) else p['description']
            if not isinstance(body.get('config'), dict):
                new = dict(old)
            elif self.project_patch_merges:
                new = dict(old, **sent)
            else:
                new = sent      # 7.0.2: the merge goes into a map nobody reads (api_project.go:760)
        with self.lock:
            problem = self._project_change_problem(name, old, new, used_by)
            if problem:
                raise _Reply(*problem)
            changed = _changed(old, new)
            if 'features.profiles' in changed:
                if is_true(new.get('features.profiles')):
                    if (name, 'default') in self.profiles:
                        raise _Reply(409, 'Add default profile to database: This "Profile" entry already exists')
                    self.profiles[(name, 'default')] = _project_default_profile(name)
                elif self.profiles.pop((name, 'default'), None) is None:
                    raise _Reply(404, 'Delete project default profile: Profile not found')
            p['description'] = description
            p['config'] = {k: v for k, v in new.items() if v != ''}
        self.lifecycle('project-updated', f'/1.0/projects/{quote(name, safe="")}', name, caller_fp=call.fingerprint)
        return _sync({})

    def _project_change_problem(self, name, old, new, used_by):
        """projectChange up to the write: (status, text) or None."""
        changed = _changed(old, new)
        features = [k for k in changed if k in FEATURES]
        if features:
            if name == 'default':
                return 400, "You can't change the features of the default project"
            # empty when only its default profile uses it (strings.Contains, as Incus tests it)
            if len(used_by) > 1 or (len(used_by) == 1 and '/profiles/default' not in used_by[0]):
                for k in features:
                    if is_true(old.get(k)):
                        return 400, f'Project feature {json.dumps(k)} cannot be disabled on non-empty projects'
                    if _is_false(old.get(k)) and not FEATURES[k][1]:
                        return 400, f'Project feature {json.dumps(k)} cannot be enabled on non-empty projects'
        problem = self._project_config_problem(new)
        if problem:
            return 400, problem
        if 'features.networks' in features and is_true(new.get('features.networks')) and not self.ovn:
            return 400, 'OVN is required for projects with "features.networks" enabled'
        problem = self._project_limits_problem(name, new, changed)
        return (500, problem) if problem else None

    def _project_limits_problem(self, name, cfg, changed):
        """AllowProjectUpdate: the new limits against what the project holds now."""
        instances = [i for i in self.instances.values() if i['project'] == name]
        aggregate = []
        conflict = None             # the same for every restricted.* key: worked out once
        for key in changed:
            if key.startswith('restricted.'):
                if conflict is None:
                    conflict = self._restriction_conflict(name, cfg, instances) or ''
                if conflict:
                    return (f'Conflict detected when changing {json.dumps(key)} in project {json.dumps(name)}: '
                            f'{conflict}')
                continue
            value = cfg.get(key, '')
            if key == 'limits.instances' and value and int(value) < len(instances):
                return (f"Can't change limits.instances in project {json.dumps(name)}: \"limits.instances\" is too "
                        f"low: there currently are {len(instances)} total instances in project {json.dumps(name)}")
            if key in ('limits.containers', 'limits.virtual-machines') and value:
                itype = 'container' if key == 'limits.containers' else 'virtual-machine'
                n = sum(1 for i in instances if i['type'] == itype)
                if int(value) < n:
                    return (f"Can't change {json.dumps(key)} in project {json.dumps(name)}: {json.dumps(key)} is too "
                            f"low: there currently are {n} instances of type {itype} in project {json.dumps(name)}")
            if key in ('limits.processes', 'limits.cpu', 'limits.memory', 'limits.disk'):
                aggregate.append(key)
        if not aggregate:
            return None
        volumes = [v for v in self.volumes.values() if v['project'] == name]
        try:
            totals = self._project_totals(name, aggregate, instances, volumes, skip_unset=False)
        except ValueError as e:
            return str(e)
        for key in aggregate:
            value = cfg.get(key, '')
            if not value:
                continue
            limit = parse_size(value) if key in _SIZE_KEYS else int(value)
            if limit < totals[key]:
                shown = iec(totals[key]) if key in _SIZE_KEYS else str(totals[key])
                return f'{json.dumps(key)} is too low: current total is {json.dumps(shown)}'
        return None

    def _restriction_conflict(self, name, cfg, instances):
        """checkRestrictions, the part the fake knows: nesting, privilege, the low-level keys."""
        nesting = cfg.get('restricted.containers.nesting', 'block')
        privilege = cfg.get('restricted.containers.privilege', 'unprivileged')
        ct_low = cfg.get('restricted.containers.lowlevel', 'block') == 'allow'
        vm_low = cfg.get('restricted.virtual-machines.lowlevel', 'block') == 'allow'
        eff = self._profile_project(name)
        entities = [(i['type'], i['name'], self._expanded(i)[0]) for i in instances]
        entities += [('', p['name'], p['config']) for (pr, _), p in self.profiles.items() if pr == eff]
        for itype, ename, conf in entities:
            label = itype or 'profile'
            ct = itype in ('container', '')
            vm = itype in ('virtual-machine', '')
            for key in sorted(conf):
                value = conf[key]
                if (ct and not ct_low and key in CT_LOWLEVEL) or (vm and not vm_low and key in VM_LOWLEVEL):
                    return (f'Use of low-level config {json.dumps(key)} on {label} {json.dumps(ename)} of project '
                            f'{json.dumps(name)} is forbidden')
                why = None
                if ct and key == 'security.nesting' and nesting == 'block' and is_true(value):
                    why = 'Container nesting is forbidden'
                if ct and key == 'security.privileged' and privilege != 'allow' and is_true(value):
                    why = 'Privileged containers are forbidden'
                if why:
                    # the checker names the instance type, which a profile has none of
                    return (f'Invalid value {json.dumps(value)} for config {json.dumps(key)} on {itype} '
                            f'{json.dumps(ename)} of project {json.dumps(name)}: {why}')
        return None

    def _project_rename(self, call, name):
        _json_problem(call)
        if name == 'default':
            raise _Reply(403, "The 'default' project cannot be renamed")
        new = str(_body(call).get('name') or '')

        def renamed():
            with self.lock:
                if new in self.projects:
                    raise ValueError(f'A project named {json.dumps(new)} already exists')
                if name not in self.projects:
                    raise ValueError(f'Failed loading project {json.dumps(name)}: Project not found')
                if not self._project_empty(name):
                    raise ValueError('Only empty projects can be renamed')
                # (fake) 7.0.2 runs IsAPIName on the old name; the fake checks the new one
                problem = api_name_problem(new) or project_name_problem(new)
                if problem:
                    raise ValueError(f'Invalid project name: {problem}')
                p = self.projects.pop(name)
                p['name'] = new
                self.projects[new] = p
                for key in [k for k in self.profiles if k[0] == name]:
                    prof = self.profiles.pop(key)
                    prof['project'] = new
                    self.profiles[(new, key[1])] = prof
            self.lifecycle('project-renamed', f'/1.0/projects/{quote(new, safe="")}', new,
                           context={'old_name': name}, caller_fp=call.fingerprint)
        return _async(self._new_op('', 'Renaming project', {}, self.self_member, renamed))

    def _project_delete(self, call, name):
        force = is_true(call.query.get('force'))
        record = {'project': name, 'force': force, 'removed': []}
        with self.lock:
            self.project_deletes.append(record)
        if name == 'default':
            raise _Reply(403, "The 'default' project cannot be deleted")
        with self.lock:
            if name not in self.projects:
                raise _Reply(404, f'Fetch project {json.dumps(name)}: Project not found')
            if not force and not self._project_empty(name):
                raise _Reply(500, 'Only empty projects can be removed.')
            if force:
                # api_project.go:1129+: every instance is stopped and deleted, then the rest
                for key in [k for k, i in self.instances.items() if i['project'] == name]:
                    self.instances.pop(key)
                    record['removed'].append(_inst_url({'name': key[1], 'project': name}))
                for key in [k for k in self.images if k[0] == name]:
                    self.images.pop(key)
                    record['removed'].append(f'/1.0/images/{key[1]}?project={quote(name, safe="")}')
                for key in [k for k, v in self.volumes.items() if v['project'] == name]:
                    vol = self.volumes.pop(key)
                    record['removed'].append(f'/1.0/storage-pools/{vol["_pool"]}/volumes/custom/{vol["name"]}')
                for key in [k for k in self.profiles if k[0] == name and k[1] != 'default']:
                    self.profiles.pop(key)
                    record['removed'].append(self._profile_url(key[1], name))
            self.projects.pop(name)
            self.profiles.pop((name, 'default'), None)
        self.lifecycle('project-deleted', f'/1.0/projects/{quote(name, safe="")}', name, caller_fp=call.fingerprint)
        return _sync({})

    # -- warnings --------------------------------------------------------------------------

    def add_warning(self, type, message='', location=None, project='', entity_url='', status='new', count=1,
                    severity=None, first_seen=None, last_seen=None, uuid=None, member=None):
        """A warning as the server keeps it (returns the live row). location: the member that
        wrote it (default the leader, 'none' on a standalone server); member: who it is about
        (member_up resolves the offline warnings of it)."""
        if status not in WARNING_STATUSES:
            raise ValueError(f'status {status!r}')
        now = _rfc3339()
        row = {'uuid': uuid or str(_uuid.uuid4()), 'location': location or self._warning_reporter(None),
               'project': project, 'type': type, 'count': int(count), 'first_seen_at': first_seen or now,
               'last_seen_at': last_seen or now, 'last_message': message,
               'severity': severity or WARNING_TYPES.get(type, 'low'), 'entity_url': entity_url, 'status': status,
               '_member': member}
        with self.lock:
            self.warnings[row['uuid']] = row
        return row

    def _warning_reporter(self, down):
        if not self.clustered:
            return 'none'
        leader = self._leader()
        if leader != down and not self._is_down(self.members.get(leader)):
            return leader
        return next((n for n, m in self.members.items() if n != down and not self._is_down(m)), leader)

    def offline_member_warning(self, name, reporter=None, why=HEARTBEAT_TIMEOUT):
        """UpsertWarning of the heartbeat for member `name`: a new one, or the reporter's row
        again (count + 1, a resolved one new again)."""
        reporter = reporter or self._warning_reporter(name)
        addr = self._node_config(name).get('cluster.https_address') or f'{self.host}:{self.port}'
        message = f'Failed to send heartbeat request: Put "https://{addr}/internal/database": {why}'
        with self.lock:
            row = next((w for w in self.warnings.values() if w['type'] == OFFLINE_MEMBER
                        and w['_member'] == name and w['location'] == reporter), None)
            if row is not None:
                row.update(count=row['count'] + 1, last_seen_at=_rfc3339(), last_message=message,
                           status='new' if row['status'] == 'resolved' else row['status'])
                return row
        return self.add_warning(OFFLINE_MEMBER, message, location=reporter, member=name)

    def resolve_member_warnings(self, name, reporter=None):
        """A heartbeat that works again: the reporter's offline warning of `name` is resolved."""
        reporter = reporter or self._warning_reporter(name)
        with self.lock:
            for w in self.warnings.values():
                if w['type'] == OFFLINE_MEMBER and w['_member'] == name and w['location'] == reporter:
                    w['status'] = 'resolved'

    def member_down(self, name, pingable=False):
        super().member_down(name, pingable=pingable)
        if self.heartbeat_warnings and self.clustered:
            self.offline_member_warning(name)

    def member_up(self, name, rebooted=True):
        super().member_up(name, rebooted=rebooted)
        if self.heartbeat_warnings and self.clustered:
            self.resolve_member_warnings(name)

    def _warnings_api(self, call, caller, rest):
        if caller['restricted']:
            raise _Reply(403, 'Certificate is restricted')
        if not rest:
            if call.method != 'GET':
                raise _Reply(405, 'method not allowed')
            project = call.query.get('project') or ''
            match = _warning_filter(call.query.get('filter') or '')
            with self.lock:
                rows = [_public_row(w) for w in self.warnings.values()
                        if (not project or w['project'] == project)]
            rows = [w for w in rows if match(w)]
            if _recursion(call) == 0:
                return _sync([f'/1.0/warnings/{w["uuid"]}' for w in rows] or None)
            return _sync(rows)
        if len(rest) != 1:
            raise _Reply(404, 'not found')
        wid = rest[0]
        with self.lock:
            row = self.warnings.get(wid)
            if call.method != 'GET':
                self.warning_writes.append({'method': call.method, 'uuid': wid, 'body': call.json})
        if call.method == 'GET':
            if row is None:
                raise _Reply(404, 'Warning not found')
            return _sync(_public_row(row))
        if call.method in ('PUT', 'PATCH'):
            _json_problem(call)
            status = str(_body(call).get('status') or '')
            if status not in WARNING_STATUSES:
                raise _Reply(400, f'Invalid warning type {json.dumps(status)}')
            if status == 'resolved':
                raise _Reply(403, 'Status may only be set to "acknowledge" or "new"')
            if row is None:
                raise _Reply(404, 'Warning not found')
            row['status'] = status
            self.lifecycle('warning-acknowledged' if status == 'acknowledged' else 'warning-reset',
                           f'/1.0/warnings/{wid}', caller_fp=call.fingerprint)
            return _sync({})
        if call.method == 'DELETE':
            with self.lock:
                if self.warnings.pop(wid, None) is None:
                    raise _Reply(404, 'Warning not found')
            self.lifecycle('warning-deleted', f'/1.0/warnings/{wid}', caller_fp=call.fingerprint)
            return _sync({})
        raise _Reply(405, 'method not allowed')


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def _is_false(v):
    return str(v or '').lower() in ('false', '0', 'no', 'off')


def _changed(old, new):
    """projectChange: the keys whose value differs, a key left out included."""
    return sorted({k for k in old if new.get(k, '') != old[k]} | {k for k in new if k not in old})


def _root_of(devices):
    for k, d in sorted((devices or {}).items()):
        if d.get('type') == 'disk' and d.get('path') == '/':
            return k, d
    return '', None


def _project_default_profile(name):
    return {'name': 'default', 'project': name, 'description': f'Default Incus profile for project {name}',
            'config': {}, 'devices': {}}


def _public_row(w):
    return {k: v for k, v in w.items() if not k.startswith('_')}


def _warning_filter(text):
    """filter.Parse and Match, the part the fake knows: `field eq|ne value` joined by and/or,
    left to right; an empty filter takes all."""
    words = re.findall(r'"[^"]*"|\S+', text)
    if not words:
        return lambda row: True
    clauses, joins = [], []
    i = 0
    while i < len(words):
        if len(words) < i + 3 or words[i + 1].lower() not in ('eq', 'ne'):
            raise _Reply(500, f'Failed to filter warnings: Invalid filter: {text}')
        clauses.append((words[i].lower(), words[i + 1].lower(), words[i + 2].strip('"')))
        i += 3
        if i < len(words):
            joins.append(words[i].lower())
            i += 1

    def match(row):
        result = None
        for n, (field, op, value) in enumerate(clauses):
            hit = (str(row.get(field, '')) == value) == (op == 'eq')
            result = hit if n == 0 else (result and hit if joins[n - 1] == 'and' else result or hit)
        return bool(result)
    return match
