# -*- coding: utf-8 -*-
"""
Incus projects - Layer 5
The projects of an Incus cluster as the pools of PegaProx: what a grant is keyed by, where
a confined caller creates, and the limits Incus keeps per project.

MK Dec 2026 - Incus support, phase 3b (#542). Mixed into IncusManager:

  get_pools          [{'poolid': project, 'comment': ''}] of the projects the certificate
                     sees, an UnreadList while they were not read
  get_pool_members   the guests of a project as PVE lists the members of a pool, by their
                     vmid (two projects may each have a web1, each has its own vmid). A
                     project whose guests are no live state (the guest list unread, the
                     project's list failing for a while) raises ProjectUnread, so the pool
                     cache of utils/rbac counts it as a failed read and keeps it briefly
                     instead of pinning an empty pool. A project whose list Incus refuses
                     the certificate (403) has no guest PegaProx can reach: a partial
                     result, said with 'refused', not an error
  project_for        the project a guest or an image of a caller goes to, checked without
                     asking Incus: for a confined caller one of its grants with pool.admin
                     or vm.create (Caller.projects), for any other what the certificate
                     allows. Never a project of a request as it came
  images_project     the project whose images a create in a project takes (default for a
                     project without features.images)
  create_projects    what the create dialog offers a caller: those projects, whose images
                     each of them takes, and where the caller may pull
  project_limits     {'limits', 'usage'} of a project (GET /1.0/projects/<p>/state), read
                     only (D11); a write Incus refuses for a limit is INCUS_PROJECT_LIMIT
                     (limit_refused, mark_limit)
  disk_allocations   {vmid: GiB} of what each guest has on the pools, its custom volumes
                     with it, for the tenant quota (utils/rbac.guest_disk_allocations)

A project is a pool key of pool_permissions, for users and groups (D10, no schema change).
The pool cache of utils/rbac is dropped once a pass of the instance list shows a guest
that came, went or changed its project (_pools_follow), so a grant reaches what Incus has:
when the guest rows it is built from are the new ones (_pools_composed, from _compose).
The routes: api/incus_projects_api.py, and the pool routes of api/users.py for the grants.

MK Dec 2026 - phase 4b, an admin's (D15, D16), each with an admin's Caller:

  get_project        one project for the editor: features, limits, restrictions, what uses
                     it, the grants naming it and the ETag of its GET
  create_project     a new project with the preset of D15 (images, profiles and networks of
                     default, volumes and buckets of its own), which the confined create takes
  update_project     its description and features
  rename_project     an empty project; an operation of Incus, waited for
  delete_project     an empty project, never with ?force (that deletes every guest in it)
  set_project_limits the limits.* and restricted* keys; restricted* only with a second
                     confirm, and the guests that lack a key a limit sums are named before
                     anything is sent

A change of a project goes as a PUT of its whole config with If-Match of the GET the editor
showed: the PATCH of Incus 7.0.2 keeps only the config of its body (api_project.go:754-763).
Creating, renaming or deleting is refused while a grant names the project, and the pool
routes of api/users.py give no grant on a project while one of these writes holds it
(PROJECT_CLAIM). An answer of Incus that was lost is read back, never sent again; one that
cannot be read back either keeps the claim LOST_HOLD seconds, or until a read shows what
became of it.
"""

import re
import time
from urllib.parse import parse_qs, urlsplit

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import (LIST_CAP, OP_SUCCESS, IncusCertChanged, IncusError, api_path,
                                        operation_path, valid_project)
from pegaprox.core.incus_guests import _failure, masked_config, parse_bytes
from pegaprox.core.incus_storage import claim, hold_while, instance_of, release

GIB = 1 << 30
LIMIT_REFUSED = 'INCUS_PROJECT_LIMIT'
PROJECT_REQUIRED = 'INCUS_PROJECT_REQUIRED'
NO_PROJECT = 'INCUS_NO_PROJECT'
RESTRICTED = 'INCUS_RESTRICTED'
CONFINED = 'INCUS_CONFINED'
SHARED_IMAGES = 'INCUS_PROJECT_SHARED_IMAGES'
# what a pool grant on an Incus project may carry besides the permissions of a PVE pool
POOL_PERMISSIONS_EXTRA = ('vm.create',)
RESOURCES_MAX = 64
VOLUMES_MAX = 200000

# what Incus refuses a write with for the limits of a project, each a 500
# (internal/server/project/permissions.go). MK Dec 2026 - phase 4b: and a write of the limits
# themselves, refused against what the project holds (AllowProjectUpdate, :1429-1502)
_LIMIT_RE = re.compile(r'Reached maximum (?:number of instances|aggregate value)'
                       r'|in project "[^"]{1,63}" has no "[a-z.]{1,64}" config'
                       r'|Can\'t change "?limits\.[a-z.-]{1,64}"? in project "[^"]{1,63}"'
                       r'|"limits\.[A-Za-z0-9_.-]{1,128}" is too low: current total is "'
                       r'|Conflict detected when changing "restricted[a-z.-]{0,64}" in project "[^"]{1,63}"'
                       r'|Failed parsing "limits\.[a-z.-]{1,64}" for instance "')
_RESOURCE_RE = re.compile(r'^[a-z][a-z0-9.-]{0,127}\Z')

# -- phase 4b: the projects themselves ----------------------------------------------------
PROJECT_CLAIM = 'project'       # incus_storage.claim(cluster, PROJECT_CLAIM, project)
# a write whose outcome is not known keeps its claim this long; what a read asked by a held
# claim may take (both for the profiles too, core/incus_profiles.py)
LOST_HOLD = 300.0
SETTLE_READ = 10.0
RENAME_WAIT = 60.0
DESCRIPTION_MAX = 1000
LIMITS_MAX = 64
LIMIT_VALUE_MAX = 1024
MISSING_MAX = 200
AUDIT_VALUE_MAX = 200
CHANGED = 'INCUS_CHANGED'
ETAG_REQUIRED = 'INCUS_ETAG_REQUIRED'
PROJECT_EXISTS = 'INCUS_PROJECT_EXISTS'
NOT_EMPTY = 'INCUS_PROJECT_NOT_EMPTY'
GRANTED = 'INCUS_PROJECT_GRANTED'
PROJECT_DEFAULT = 'INCUS_PROJECT_DEFAULT'
PROJECT_BUSY = 'INCUS_PROJECT_BUSY'
PROJECT_UNKNOWN = 'INCUS_PROJECT_UNKNOWN'
FEATURE_REFUSED = 'INCUS_FEATURE_REFUSED'
LIMIT_CONFIRM = 'INCUS_LIMIT_CONFIRM'
# D15: a project that takes the images, profiles and networks of default and has volumes and
# buckets of its own; a confined create there takes profiles ['default'] of default
CREATE_PRESET = {'features.images': 'false', 'features.profiles': 'false', 'features.storage.volumes': 'true',
                 'features.storage.buckets': 'true', 'features.networks': 'false'}
# cluster.ProjectFeatures of Incus 7.0.2 (internal/server/db/cluster/projects.go)
FEATURE_KEYS = ('features.images', 'features.profiles', 'features.storage.volumes', 'features.storage.buckets',
                'features.networks', 'features.networks.zones')
LIMIT_KEYS = ('limits.instances', 'limits.containers', 'limits.virtual-machines', 'limits.memory',
              'limits.processes', 'limits.cpu', 'limits.disk', 'limits.networks')
# the limits Incus sums over the guests of a project: every guest has to carry the key,
# directly or by a profile, also when the limit is taken away (AllowProjectUpdate and
# getInstanceLimits, permissions.go:1487-1498 and 1801-1890; limits.processes is no key of a VM)
PER_GUEST_KEYS = ('limits.cpu', 'limits.memory', 'limits.processes', 'limits.disk')
DISK_POOL = 'limits.disk.pool.'
RENAME_OP = 'Renaming project'
_ETAG_RE = re.compile(r'^[0-9a-f]{64}\Z')
_POOL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}\Z')
_RESTRICTED_RE = re.compile(r'^restricted(?:\.[a-z0-9-]{1,64}){0,4}\Z')
_TRUE = ('1', 'yes', 'true', 'on')


class ProjectUnread(Exception):
    """The guests of a project cannot be told now: no answer is no empty pool."""


def limit_refused(message):
    """True for the text Incus refuses a create, an update, an import or a volume with when
    it goes past a limit of its project."""
    return isinstance(message, str) and bool(_LIMIT_RE.search(message))


def mark_limit(result):
    """A failure dict of a write, with code INCUS_PROJECT_LIMIT and 403 where its text is a
    limit of the project and it carries no code of its own. Anything else as it is."""
    if isinstance(result, dict) and result.get('success') is False and limit_refused(result.get('error')) \
            and result.get('code') in (None, 'INCUS_API_ERROR'):
        return dict(result, code=LIMIT_REFUSED, http_status=403)
    return result


def _member_row(r):
    return {'id': r.get('id'), 'vmid': r.get('vmid'), 'type': r.get('type'), 'node': r.get('node'),
            'name': r.get('name'), 'status': r.get('status'), 'project': r.get('project') or 'default'}


# -- phase 4b helpers ------------------------------------------------------------------------

def _fail(text, status, code, **more):
    return dict(_failure(text, status), code=code, **more)


def _is_true(value):
    """util.IsTrue of Incus."""
    return isinstance(value, str) and value.lower() in _TRUE


def etag_hex(raw):
    """The sha256 hex of an ETag, quoted as Incus sends it ("<sha256>") or bare; None for
    anything else: a write without one would go unchecked (util/http.go:83-85), so none is
    sent. MK Dec 2026 - the one reading of an ETag of a project and of a profile."""
    if not isinstance(raw, str):
        return None
    t = raw.strip()
    if t.startswith('W/'):
        t = t[2:]
    t = t.strip().strip('"').strip().lower()
    return t if _ETAG_RE.match(t) else None



def _config(doc):
    """The config of a project as Incus has it; IncusError for one that is not str to str."""
    cfg = doc.get('config') if isinstance(doc, dict) else None
    if cfg is None:
        return {}
    if not isinstance(cfg, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in cfg.items()):
        raise IncusError('Incus answered the config of a project with something else', code='INCUS_BAD_RESPONSE')
    return dict(cfg)


def _used_by(doc):
    return [u for u in (doc.get('used_by') or ()) if isinstance(u, str)] if isinstance(doc, dict) else []


def _is_empty(name, used):
    """projectIsEmpty of Incus (api_project.go:1507): nothing uses it but its own default profile."""
    for url in used:
        parts = urlsplit(url)
        if parts.path == '/1.0/profiles/default' and (parse_qs(parts.query).get('project') or ['default'])[0] == name:
            continue
        return False
    return True


def name_problem(name):
    """Why Incus would not take `name` for a new project, None when it would (IsAPIName and
    projectValidateName of Incus, its texts where it has one)."""
    if not isinstance(name, str) or not valid_project(name):
        return 'A project name is 1 to 63 letters, digits, dots and dashes, starting with a letter or a digit'
    if '_' in name:
        return 'Project names may not contain underscores'
    if not name[-1].isalnum():
        return 'Names must start and end with an alphanumeric character'
    return None


def limit_key_ok(key):
    """Whether set_project_limits takes `key`: the limits of D16 and the restricted* keys."""
    if not isinstance(key, str):
        return False
    if key in LIMIT_KEYS:
        return True
    if key.startswith(DISK_POOL):
        return bool(_POOL_RE.match(key[len(DISK_POOL):]))
    return bool(_RESTRICTED_RE.match(key))


def _restricted_key(key):
    return key == 'restricted' or key.startswith('restricted.')


def _shown(value):
    return '(none)' if value in (None, '') else str(value)[:AUDIT_VALUE_MAX]


def changes_text(changed):
    """`key: old -> new` of {key: [old, new]}, for an audit row."""
    return '; '.join(f'{k}: {_shown(o)} -> {_shown(n)}' for k, (o, n) in sorted(changed.items())[:LIMITS_MAX])


def _root_size(devices):
    """The size of the root disk device of an instance's expanded devices, '' for none."""
    for _name, dev in sorted((devices or {}).items()) if isinstance(devices, dict) else ():
        if isinstance(dev, dict) and dev.get('type') == 'disk' and dev.get('path') == '/' and not dev.get('source'):
            size = dev.get('size')
            return size if isinstance(size, str) else ''
    return ''


class IncusProjectsMixin:
    """The projects of an Incus cluster as pools (see the module docstring)."""

    # -- the pools -------------------------------------------------------------------------

    def _pj_known(self):
        """The project names the certificate sees, None while they were not read."""
        if not self.is_connected or self._client is None:
            return None
        got = self._cache.get('projects')
        return list(got) if got is not None else None

    def get_pools(self) -> list:
        """The projects as pools: [{'poolid', 'comment'}], an UnreadList while they were not
        read or the cluster is not connected (no answer is no "no projects")."""
        from pegaprox.core.manager import UnreadList
        if not self.is_connected or self._client is None:
            return UnreadList('the cluster is not connected', offline=True)
        known = self._pj_known()
        if known is None:
            why = self._step_errors.get('storage')
            return UnreadList(f'the projects were not read yet: {why}' if why else 'the projects were not read yet')
        return [{'poolid': p, 'comment': ''} for p in known]

    def _pj_index(self, rows):
        """{project: [member rows]} of the composed guest rows, made once per list."""
        held = self.__dict__.get('_pj_index_held')
        if held is not None and held[0] is rows:
            return held[1]
        index = {}
        for r in rows:
            if isinstance(r, dict):
                index.setdefault(r.get('project') or 'default', []).append(_member_row(r))
        self.__dict__['_pj_index_held'] = (rows, index)
        return index

    def get_pool_members(self, pool_id, strict=False) -> dict:
        """{'poolid', 'comment', 'members': [{id, vmid, type, node, name, status, project}]} of
        the project `pool_id`, {} for one the certificate does not see; 'refused': True for a
        project whose list Incus refuses the certificate (none of its guests reaches
        PegaProx). Raises ProjectUnread while the projects or the guests were not read, and
        for a project whose list keeps failing (stale_projects): that is no empty pool.

        strict as PegaProxManager.get_pool_members takes it (None for a pool not read): a
        project not read raises here either way, so it changes nothing"""
        if not isinstance(pool_id, str) or not valid_project(pool_id):
            return {}
        known = self._pj_known()
        if known is None:
            raise ProjectUnread('the projects of this cluster were not read')
        if pool_id not in known:
            return {}
        if pool_id in self.stale_projects():
            raise ProjectUnread(f'the guests of project {pool_id} were not read for a while: '
                                f'{self._project_errors.get(pool_id) or "no answer"}')
        rows = self._guest_rows()
        if getattr(rows, 'unavailable', False):
            raise ProjectUnread(getattr(rows, 'text', '') or 'the guest list was not read')
        out = {'poolid': pool_id, 'comment': '',
               'members': [dict(m) for m in self._pj_index(rows).get(pool_id, ())]}
        if pool_id in self.__dict__.get('_projects_refused', ()):
            out['refused'] = True
        return out

    def _pools_follow(self, old, new):
        """After a pass of the instance list (incus_guests): a guest that came, went or is in
        another project now drops the pool cache of this cluster, so a project grant reaches
        the guests Incus has in it, not those it had. Not here: the cache is built from the
        guest rows, which the pass makes later (_compose), and a rebuild in between would
        keep the rows of before for POOL_CACHE_TTL. _pools_composed drops it."""
        if old.keys() == new.keys() and all(old[v].project == g.project for v, g in new.items()):
            return
        self.__dict__['_pools_moved'] = True

    def _pj_row_project(self, vmid):
        """The project of a vmid in the guest rows the pool cache is built from (the last
        composed ones), None when they hold no such guest or none were composed."""
        held = self._vm_resources_cache
        rows = held[1] if held else None
        if not isinstance(rows, list):
            return None
        index = self.__dict__.get('_pj_vmids_held')
        if index is None or index[0] is not rows:
            index = (rows, {r.get('vmid'): r.get('project') or 'default' for r in rows if isinstance(r, dict)})
            self.__dict__['_pj_vmids_held'] = index
        return index[1].get(vmid)

    def _pools_composed(self):
        """IncusCore._compose, once the guest rows are those of the last instance list: the
        pool cache goes when that list changed what a project holds. A rebuild that began
        before refuses to publish (drop_pool_cache)."""
        if self.__dict__.pop('_pools_moved', False):
            from pegaprox.utils.rbac import drop_pool_cache
            drop_pool_cache(self.id)

    # -- the project of a create or a pull -----------------------------------------------

    def default_project(self):
        """The project a create or a pull goes to when none is named: default, or the first
        project of a restricted certificate that may not use default."""
        if self.restricted and self.projects and 'default' not in self.projects:
            return self.projects[0]
        return 'default'

    def project_for(self, caller, project=None):
        """(project, None) a guest or an image of `caller` goes to, or (None, failure dict).
        Asks nothing of Incus. A confined caller: one of Caller.projects (the only one when
        it names none, else 400 INCUS_PROJECT_REQUIRED), 403 INCUS_PROJECT_NOT_GRANTED for any
        other, 403 INCUS_CONFINED without any. Any other caller: the one named, else
        default_project(). Then what the certificate allows (403 INCUS_RESTRICTED) and the
        projects it sees (404 INCUS_NO_PROJECT; 503 for another than default while they were
        not read)."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return None, why.result()
        if project in (None, ''):
            project = None
        elif not valid_project(project):
            return None, dict(_failure('Invalid project', 400), code=pol.BAD_REQUEST, field='project')
        if caller.confined:
            granted = caller.projects if isinstance(caller.projects, frozenset) else frozenset()
            if not granted:
                return None, dict(_failure('A new guest is one outside of the ones you were given: not for a caller '
                                           'limited to some guests here without a grant on a project that lets it '
                                           'make guests (vm.create or pool.admin)', 403), code=CONFINED)
            if project is None:
                if len(granted) > 1:
                    return None, dict(_failure(f"Name the project: you may make guests in "
                                               f"{', '.join(sorted(granted))}", 400), code=PROJECT_REQUIRED,
                                      field='project', projects=sorted(granted))
                project = next(iter(granted))
            elif project not in granted:
                return None, dict(_failure(f'You make guests only in a project you hold a grant on with vm.create '
                                           f'or pool.admin, not in {project}', 403), code=pol.NOT_GRANTED,
                                  field='project')
        elif project is None:
            project = self.default_project()
        if self.restricted and project not in self.projects:
            # MK Dec 2026 - lab, Incus 7.0.2: a restricted certificate lists the images of another
            # project as none (200 []), so the create would end in "no local image"; the POST is a 403
            return None, dict(_failure(f"The certificate of this cluster is restricted to the project"
                                       f"{'s' if len(self.projects) != 1 else ''} "
                                       f"{', '.join(self.projects) or '(none)'}: it creates nothing in project "
                                       f"{project}", 403), code=RESTRICTED, field='project')
        known = self._cache.get('projects')
        if known is None:
            if project != 'default' or self.restricted:
                return None, dict(_failure('The projects of this cluster were not read yet', 503),
                                  code='INCUS_UNREAD', field='project')
        elif project not in known:
            return None, dict(_failure(f'This cluster has no project {project}', 404), code=NO_PROJECT,
                              field='project')
        return project, None

    def images_project(self, client, project):
        """The project whose images a create in `project` takes and a pull into it lands
        in: the project itself with features.images, else default (doc/projects.md).
        Raises IncusError."""
        if project == 'default':
            return 'default'
        got = client.get(api_path('projects', project))
        cfg = got.get('config') if isinstance(got, dict) and isinstance(got.get('config'), dict) else {}
        return project if str(cfg.get('features.images', '')).lower() == 'true' else 'default'

    def create_projects(self, caller):
        """What the create dialog offers `caller`: {'projects': [{'name', 'images' (the
        project whose local images a create there takes), 'pull' (whether this caller may
        pull an image into it)}], 'default' (the one taken when none is named, None when the
        caller has to name one)}. An UnreadDict while the projects were not read, a failure
        dict for a caller that makes no guest here. One read of the projects, none per one."""
        from pegaprox.core.manager import UnreadDict
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        known = self._pj_known()
        if known is None:
            return UnreadDict('the projects of this cluster were not read yet', offline=not self.is_connected)
        names = [p for p in known if not self.restricted or p in self.projects]
        if caller.confined:
            granted = caller.projects if isinstance(caller.projects, frozenset) else frozenset()
            names = [p for p in names if p in granted]
            if not names:
                return dict(_failure('You hold no grant on a project of this cluster that lets you make guests '
                                     '(vm.create or pool.admin)', 403), code=CONFINED)
        try:
            rows = self._client.get(api_path('projects'), recursion=1, max_bytes=LIST_CAP)
        except IncusError as e:
            return UnreadDict(f'the projects could not be read: {e.message}', status=e.status or 0)
        own = {}
        for r in rows if isinstance(rows, list) else ():
            if isinstance(r, dict) and isinstance(r.get('name'), str):
                cfg = r.get('config') if isinstance(r.get('config'), dict) else {}
                own[r['name']] = str(cfg.get('features.images', '')).lower() == 'true'
        out = []
        for p in names:
            images = p if p == 'default' or own.get(p) else 'default'
            out.append({'name': p, 'images': images, 'pull': not caller.confined or images == p})
        if caller.confined:
            default = names[0] if len(names) == 1 else None
        else:
            default = self.default_project() if self.default_project() in names else None
        return {'projects': out, 'default': default}

    # -- the limits of a project -----------------------------------------------------------

    def project_limits(self, project):
        """{'success': True, 'project', 'limits': {resource: number, None for no limit},
        'usage': {resource: number}} of a project as Incus counts it (GET
        /1.0/projects/<p>/state: cpu, memory and disk in bytes, processes, instances,
        containers, virtual-machines, networks, disk.<pool>). Read only, editing a limit is
        phase 4. A failure dict otherwise (404 unknown, 403 refused, 503 not connected, 502
        what Incus did not answer)."""
        if not isinstance(project, str) or not valid_project(project):
            return dict(_failure('Invalid project', 400), code=pol.BAD_REQUEST)
        client = self._client
        if client is None or not self.is_connected:
            return dict(_failure('The Incus cluster is not connected', 503), code='INCUS_OFFLINE')
        if self.restricted and project not in self.projects:
            return dict(_failure(f'The certificate of this cluster may not read project {project}', 403),
                        code=RESTRICTED)
        try:
            got = client.get(api_path('projects', project, 'state'))
        except IncusError as e:
            if e.status == 404:
                return dict(_failure(f'This cluster has no project {project}', 404), code=NO_PROJECT)
            if e.status == 403:
                return dict(_failure(e.message, 403), code=RESTRICTED)
            return dict(_failure(f'The limits of project {project} could not be read: {e.message}', 502),
                        code=e.code or 'INCUS_API_ERROR')
        res = got.get('resources') if isinstance(got, dict) else None
        if not isinstance(res, dict):
            return dict(_failure(f'Incus answered the state of project {project} with something else', 502),
                        code='INCUS_BAD_RESPONSE')
        limits, usage = {}, {}
        for key, v in sorted((k, v) for k, v in res.items() if isinstance(k, str))[:RESOURCES_MAX]:
            if not _RESOURCE_RE.match(key) or not isinstance(v, dict):
                continue
            # Incus 7.0.2 and older send the fields untagged ("Limit", "Usage"), later releases
            # tag them lowercase (shared/api/project.go, ProjectStateResource)
            lim = v['limit'] if 'limit' in v else v.get('Limit')
            used = v['usage'] if 'usage' in v else v.get('Usage')
            if isinstance(lim, bool) or not isinstance(lim, int) or isinstance(used, bool) \
                    or not isinstance(used, int):
                continue
            limits[key] = lim if lim >= 0 else None
            usage[key] = max(0, used)
        return {'success': True, 'project': project, 'limits': limits, 'usage': usage}

    # -- what the guests have on the pools, for the tenant quota -----------------------------

    def _pj_volumes(self, client, pool):
        """(the volumes of one pool, whether every project the certificate sees answered).
        A project whose list is refused (403) has no guest PegaProx reaches and is left out."""
        path = api_path('storage-pools', pool, 'volumes')
        extensions = (self.server or {}).get('api_extensions') or ()
        if not self.restricted and 'storage_volumes_all_projects' in extensions:
            rows = client.get(path, all_projects=True, recursion=1, max_bytes=LIST_CAP)
            # MK Dec 2026 - an answer that is no list is no pool without volumes: not whole
            if not isinstance(rows, list):
                return [], False
            return [r for r in rows if isinstance(r, dict)], True
        out, whole = [], True
        for project in self._cache.get('projects') or ():
            try:
                rows = client.get(path, project=project, recursion=1, max_bytes=LIST_CAP)
            except IncusError as e:
                if isinstance(e, IncusCertChanged):
                    raise
                if e.status != 403:
                    whole = False
                continue
            if not isinstance(rows, list):
                whole = False
                continue
            for r in rows:
                if isinstance(r, dict):
                    out.append(dict(r, project=r.get('project') or project))
            if len(out) > VOLUMES_MAX:
                whole = False
                break
        return out, whole

    def disk_allocations(self, lower=None):
        """{vmid: GiB} of the volumes each guest has on the pools of the cluster: its root
        volume (its size, else the size of its root disk) and each custom volume it uses or
        owns (user.pegaprox.owner), ISOs left out. One list per pool (all projects at once
        where Incus has that), never one per guest. None when the guests or the pools were
        not read or not every list answered; then lower (a dict) gets the sums of the lists
        that did, a lower bound (utils/rbac.guest_disk_allocations)."""
        client = self._client
        if client is None or not self.is_connected or 'instances' not in self._step_ok:
            return None
        pools = self._cache.get('pools')
        if pools is None:
            return None
        guests = self._cache.get('guests') or {}
        by_key, by_uuid = {}, {}
        for g in guests.values():
            by_key[(g.project, g.name)] = g
            if g.uuid:
                by_uuid[g.uuid] = g
        from pegaprox.utils.concurrent import HubTurns
        turns = HubTurns()
        roots, extra, seen, whole = {}, {}, set(), True
        for pool in pools:
            try:
                vols, all_read = self._pj_volumes(client, pool['name'])
            except IncusCertChanged:
                raise
            except IncusError:
                whole = False
                continue
            whole = whole and all_read
            for i, v in enumerate(vols):
                if i % 500 == 0:
                    turns.take()
                name, vtype = v.get('name'), v.get('type')
                project = v.get('project') or 'default'
                where = (pool['name'], project, vtype, name, v.get('location') or '')
                if not isinstance(name, str) or where in seen:
                    continue
                seen.add(where)
                cfg = v.get('config') if isinstance(v.get('config'), dict) else {}
                size = parse_bytes(cfg.get('size')) if cfg.get('size') else None
                if vtype in ('container', 'virtual-machine'):
                    g = by_key.get((project, name))
                    if g is not None:
                        roots[g.vmid] = roots.get(g.vmid, 0) + (size if size is not None else (g.root or 0))
                elif vtype == 'custom' and v.get('content_type') != 'iso' and size:
                    owner = cfg.get(pol.OWNER_KEY)
                    g = by_uuid.get(owner.lower()) if isinstance(owner, str) else None
                    if g is None:
                        g = next((by_key[k] for k in map(instance_of, v.get('used_by') or ()) if k in by_key), None)
                    if g is not None:
                        extra[g.vmid] = extra.get(g.vmid, 0) + size
        out = {vmid: (roots.get(vmid, 0) + extra.get(vmid, 0)) / GIB for vmid in set(roots) | set(extra)
               if roots.get(vmid, 0) + extra.get(vmid, 0) > 0}
        if not whole:
            if lower is not None:
                lower.update(out)
            return None
        # a guest whose root volume no list shows: what its root disk says
        for vmid, g in guests.items():
            if vmid not in roots and g.root:
                out[vmid] = out.get(vmid, 0) + g.root / GIB
        return out

    # -- the projects themselves, an admin's (phase 4b, D15, D16) ---------------------------

    def _pj_refusal(self, caller, write=True):
        """The failure dict of a project write (or of the editor's read, write=False) that may
        not go on: no Caller of this cluster, one that is no admin, a cluster not connected,
        and for a write a certificate restricted to projects (Incus answers every project
        write of one 403 "Certificate is restricted"). None when it may."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not caller.is_admin:
            return pol.Refusal('Only an administrator manages the projects of an Incus cluster',
                               pol.ADMIN_ONLY).result()
        if self._client is None or not self.is_connected:
            return _fail('The Incus cluster is not connected', 503, 'INCUS_OFFLINE')
        if write and self.restricted:
            return _fail('The certificate of this cluster is restricted to projects: Incus makes, changes and '
                         'removes no project for it', 403, RESTRICTED)
        return None

    def _pj_grants(self, project):
        """How many grants (rows of pool_permissions, of users and of groups) name `project` on
        this cluster, None when they could not be read: no answer is no "none"."""
        from pegaprox.core import ha
        from pegaprox.core.db import get_db
        from pegaprox.core.federation import LeaseRefused
        try:
            rows = get_db().get_pool_permissions(self.id, project)
        except (ha.NoLease, LeaseRefused):
            raise
        except Exception as e:
            self.logger.warning(f'The grants on project {project} could not be read: {type(e).__name__}')
            return None
        return len(rows) if isinstance(rows, list) else None

    def _pj_granted(self, *names):
        """The failure of a create, rename or delete while a grant names one of `names` (a
        grant goes by the name: a project that comes to have it takes the grant), 503 while
        the grants cannot be read. None for none."""
        for name in names:
            n = self._pj_grants(name)
            if n is None:
                return _fail('The grants of this cluster could not be read: nothing was changed', 503, 'INCUS_UNREAD')
            if n:
                return _fail(f'{n} grant{"s" if n != 1 else ""} of users or groups name{"" if n != 1 else "s"} '
                             f'project {name}: remove {"them" if n != 1 else "it"} first, a project of that name '
                             f'takes what they grant', 409, GRANTED, grants=n, project=name)
        return None

    def _pj_fetch(self, client, project, quick=False):
        """(document, ETag hex or None) of one GET /1.0/projects/<p>; raises IncusError."""
        kw = {'total': SETTLE_READ, 'timeout': (5.0, SETTLE_READ)} if quick else {}
        doc, tag = client.get_etag(api_path('projects', project), max_bytes=LIST_CAP, **kw)
        if not isinstance(doc, dict):
            raise IncusError(f'Incus answered project {project} with something else', code='INCUS_BAD_RESPONSE')
        _config(doc)
        return doc, etag_hex(tag)

    def _pj_there(self, client, project, quick=False):
        """Whether Incus has the project (one GET); raises IncusError when that was not read."""
        try:
            self._pj_fetch(client, project, quick)
        except IncusError as e:
            if e.status == 404:
                return False
            raise
        return True

    def project_exists(self, project):
        """Whether Incus has project `project` now, by one GET; None when that could not be
        read. For the grant route of api/users.py, asked under the PROJECT_CLAIM of the
        project: the list of the last pass may still have one a delete took."""
        client = self._client
        if client is None or not self.is_connected:
            return None
        if not isinstance(project, str) or not valid_project(project):
            return False
        try:
            return self._pj_there(client, project)
        except IncusError:
            return None

    def project_renaming(self):
        """True while Incus runs a rename of a project, False when none runs, None when that
        was not read. For the grant route: a rename PegaProx started before a stop holds no
        claim any more, and its operation names no project, so a grant waits for any."""
        client = self._client
        if client is None or not self.is_connected:
            return None
        try:
            return self._pj_rename_runs(client, None, quick=True)
        except IncusError:
            return None

    @staticmethod
    def _pj_unread(e, project):
        if e.status == 404:
            return _fail(f'This cluster has no project {project}', 404, NO_PROJECT, project=project)
        if e.status == 403:
            return _fail(e.message, 403, RESTRICTED)
        status = 504 if e.code == 'INCUS_TIMEOUT' else 503 if e.code in ('INCUS_UNREACHABLE', 'INCUS_TLS') else 502
        return _fail(f'Project {project} could not be read: {e.message}', status, e.code or 'INCUS_API_ERROR')

    def _pj_row(self, doc, tag, name):
        """Shape 4.4 of a project document: user.* and secrets masked as in a guest config."""
        cfg = _config(doc)
        used = _used_by(doc)
        name = doc.get('name') if isinstance(doc.get('name'), str) and doc.get('name') else name
        desc = doc.get('description')
        return {'name': name, 'description': desc[:DESCRIPTION_MAX] if isinstance(desc, str) else '',
                'config': masked_config(cfg),
                'features': {k: _is_true(cfg.get(k)) for k in FEATURE_KEYS},
                'limits': {k: v for k, v in sorted(cfg.items()) if k.startswith('limits.')},
                'restricted': {k: v for k, v in sorted(cfg.items()) if _restricted_key(k)},
                'used_by': len(used), 'empty': _is_empty(name, used), 'grants': self._pj_grants(name), 'etag': tag}

    def get_project(self, project, *, caller):
        """One project for the editor of an admin: its row and 'success'. 'etag' is the hex
        of the ETag of its GET (None when Incus sent none: no change of it goes out then),
        'grants' how many grants name it (None when they could not be read). A failure dict
        otherwise: 404 NO_PROJECT, 403 RESTRICTED, 502/503/504 what Incus did not answer."""
        bad = self._pj_refusal(caller, write=False)
        if bad:
            return bad
        if not isinstance(project, str) or not valid_project(project):
            return _fail('Invalid project', 400, pol.BAD_REQUEST, field='project')
        if self.restricted and project not in self.projects:
            return _fail(f'The certificate of this cluster may not read project {project}', 403, RESTRICTED)
        try:
            doc, tag = self._pj_fetch(self._client, project)
        except IncusError as e:
            return self._pj_unread(e, project)
        return dict(self._pj_row(doc, tag, project), success=True)

    # -- claims, and what a write leaves behind ---------------------------------------------

    def _pj_claim(self, *names):
        """Claim the projects `names` for one write: None, or the failure naming the one that
        is held already (and none of them is held for this write)."""
        got = []
        for name in names:
            if not claim(self.id, PROJECT_CLAIM, name):
                for n in got:
                    release(self.id, PROJECT_CLAIM, n)
                return _busy(name)
            got.append(name)
        return None

    def _pj_let_go(self, names, settled=None):
        """Release the claims of `names`; for an outcome not known (settled given) keep them
        until settled() says a read showed it, LOST_HOLD seconds at most."""
        if settled is None:
            for n in names:
                release(self.id, PROJECT_CLAIM, n)
            return
        until = time.monotonic() + LOST_HOLD

        def alive():
            if time.monotonic() >= until:
                return False
            try:
                return not settled()
            except Exception:
                return True         # still not known
        for n in names:
            hold_while(self.id, PROJECT_CLAIM, alive, name=n)

    def _pj_follow(self):
        """After a project write Incus confirmed: the projects read again (the storage step
        lists them) and the pool cache of utils/rbac dropped, as _pools_follow has it."""
        from pegaprox.utils.rbac import drop_pool_cache
        self.refresh_now('storage')
        drop_pool_cache(self.id)

    def _pj_done(self, client, name, action, message, read_back=False, **more):
        """The answer of a confirmed write: what one read after it shows of the project."""
        self._pj_follow()
        out = {'success': True, 'project': name, 'action': action, 'etag': None, 'message': message}
        try:
            doc, tag = self._pj_fetch(client, name)
        except IncusError:
            out['message'] = f'{message}; it could not be read after that'
        else:
            out.update(self._pj_row(doc, tag, name))
        out.update(more)
        if read_back:
            out['read_back'] = True
        return out

    def _pj_unknown(self, name, verb, e, **more):
        """A write whose answer was lost and whose read-back did not tell: 504, nothing that
        depends on it runs, its claim stays."""
        self.invalidate('storage')
        self.logger.warning(f'Project {name}: Incus did not answer the {verb} ({e.message}) and it could not '
                            f'be read back')
        return _fail(f'Incus did not answer the {verb} of project {name} ({e.message}), and what became of it '
                     f'could not be read back: look at the project in Incus before you try again', 504,
                     PROJECT_UNKNOWN, project=name, unknown=verb, **more)

    @staticmethod
    def _pj_kept(name, verb, e):
        """A write whose answer was lost and whose read-back shows the project as before."""
        status = 504 if e.code == 'INCUS_TIMEOUT' else 503 if e.code in ('INCUS_UNREACHABLE', 'INCUS_TLS') else 502
        return _fail(f'Incus did not answer the {verb} of project {name} ({e.message}); read back, the project is '
                     f'as it was: nothing was changed', status, e.code or 'INCUS_API_ERROR', project=name)

    @staticmethod
    def _pj_refused(e, name, features=False):
        """The failure of a write Incus refused (made nothing of)."""
        text = e.message or ''
        if e.status == 412:
            return _fail(f'Project {name} changed since it was shown: reload it and make the change again', 409,
                         CHANGED, project=name)
        if e.status == 404:
            return _fail(f'This cluster has no project {name}', 404, NO_PROJECT, project=name)
        if e.status == 403:
            if "'default' project" in text:
                return _fail(text, 403, PROJECT_DEFAULT, project=name)
            return _fail(text, 403, RESTRICTED, project=name)
        if 'Only empty projects can be' in text:
            return _fail(text, 409, NOT_EMPTY, project=name)
        if limit_refused(text):
            return _fail(text, 409, LIMIT_REFUSED, project=name)
        if e.status == 409:
            return _fail(text, 409, PROJECT_EXISTS, project=name)
        if e.status == 400:
            return _fail(text, 400, FEATURE_REFUSED if features else pol.BAD_REQUEST, project=name)
        return _fail(text, 502, e.code or 'INCUS_API_ERROR', project=name)

    # -- create -----------------------------------------------------------------------------

    def create_project(self, name, *, description='', caller):
        """Make project `name` with the preset of D15 and nothing else: {'success', 'project',
        'action': 'created', 'etag', 'message'} with the row of get_project as read after it.
        A failure dict: 400 a name Incus would refuse, 409 PROJECT_EXISTS, PROJECT_GRANTED (a
        grant names it already, the new project would take it), PROJECT_BUSY, 403 RESTRICTED,
        504 PROJECT_UNKNOWN when Incus did not answer and it could not be read back."""
        bad = self._pj_refusal(caller)
        if bad:
            return bad
        why = name_problem(name)
        if why:
            return _fail(why, 400, pol.BAD_REQUEST, field='name')
        description = '' if description is None else description
        if not isinstance(description, str) or len(description) > DESCRIPTION_MAX:
            return _fail(f'description is text of at most {DESCRIPTION_MAX} characters', 400, pol.BAD_REQUEST,
                         field='description')
        busy = self._pj_claim(name)
        if busy:
            return busy
        settled = None
        try:
            out, settled = self._pj_create(self._client, name, description)
            return out
        finally:
            self._pj_let_go((name,), settled)

    def _pj_made(self, client, name, description, quick=False):
        """After a create whose answer was lost: True for a project of that name with the
        preset and the description it was sent with, False for none, None otherwise (not
        read, or one that is not as this create made it)."""
        if client is None:
            return None
        try:
            doc, _t = self._pj_fetch(client, name, quick)
        except IncusError as e:
            return False if e.status == 404 else None
        cfg = _config(doc)
        ours = (doc.get('description') or '') == description and all(cfg.get(k) == v for k, v in CREATE_PRESET.items())
        return True if ours else None

    def _pj_create(self, client, name, description):
        bad = self._pj_granted(name)
        if bad:
            return bad, None
        try:
            there = self._pj_there(client, name)
        except IncusError as e:
            return self._pj_unread(e, name), None
        if there:
            return _exists(name), None
        try:
            client.post(api_path('projects'), {'name': name, 'description': description,
                                               'config': dict(CREATE_PRESET)})
        except IncusError as e:
            if _refused(e):
                return self._pj_refused(e, name), None
            seen = self._pj_made(client, name, description)
            if seen is True:
                return self._pj_done(client, name, 'created', f'Project {name} created (the answer of Incus was '
                                     f'lost, it was read back)', read_back=True), None
            if seen is False:
                return self._pj_kept(name, 'create', e), None
            return self._pj_unknown(name, 'create', e), \
                (lambda: self._pj_made(self._client, name, description, quick=True) is not None)
        return self._pj_done(client, name, 'created', f'Project {name} created'), None

    # -- description and features -----------------------------------------------------------

    def update_project(self, project, *, etag, description=None, features=None, caller):
        """Change the description and the features ({features.<k>: bool}) of a project: one
        PUT of its whole config with If-Match of `etag`, the ETag of the GET the editor
        showed (428 ETAG_REQUIRED without one, 409 CHANGED when the project changed since).
        The features of default stay (403 PROJECT_DEFAULT); a feature Incus refuses to switch
        (a project that is not empty) is 400 FEATURE_REFUSED with its text. {'success',
        'project', 'action': 'updated', 'changed': {key: [old, new]}, 'etag', 'message'} and
        the row as read after it."""
        bad = self._pj_refusal(caller)
        if bad:
            return bad
        if not isinstance(project, str) or not valid_project(project):
            return _fail('Invalid project', 400, pol.BAD_REQUEST, field='project')
        tag, bad = _etag_of(etag)
        if bad:
            return bad
        if description is not None and (not isinstance(description, str) or len(description) > DESCRIPTION_MAX):
            return _fail(f'description is text of at most {DESCRIPTION_MAX} characters', 400, pol.BAD_REQUEST,
                         field='description')
        wanted = {}
        if features is not None:
            if not isinstance(features, dict) or len(features) > len(FEATURE_KEYS):
                return _fail('features is an object of features.<name>: true or false', 400, pol.BAD_REQUEST,
                             field='features')
            for key, on in features.items():
                if key not in FEATURE_KEYS or not isinstance(on, bool):
                    return _fail(f'{str(key)[:64]} is no feature of a project, or not true or false: '
                                 f'{", ".join(FEATURE_KEYS)}', 400, pol.BAD_REQUEST, field='features')
                wanted[key] = 'true' if on else 'false'
        if wanted and project == 'default':
            return _fail("You can't change the features of the default project", 403, PROJECT_DEFAULT,
                         project=project)
        if description is None and not wanted:
            return _fail('Nothing to change: give description or features', 400, pol.BAD_REQUEST)
        busy = self._pj_claim(project)
        if busy:
            return busy
        settled = None
        try:
            out, settled = self._pj_update(self._client, project, tag, description, wanted)
            return out
        finally:
            self._pj_let_go((project,), settled)

    def _pj_bound(self, client, project, tag):
        """(document, ETag hex, None) of the project when it is still the one the editor
        showed, else (None, None, failure): a change goes only with the ETag of a GET."""
        try:
            doc, cur = self._pj_fetch(client, project)
        except IncusError as e:
            return None, None, self._pj_unread(e, project)
        if cur is None:
            return None, None, _fail(f'Incus sent no ETag with project {project}: nothing is changed that cannot be '
                                     f'bound to what was shown', 502, 'INCUS_BAD_RESPONSE')
        if cur != tag:
            return None, None, _fail(f'Project {project} changed since it was shown: reload it and make the change '
                                     f'again', 409, CHANGED, project=project)
        return doc, cur, None

    def _pj_update(self, client, project, tag, description, wanted):
        doc, cur, bad = self._pj_bound(client, project, tag)
        if bad:
            return bad, None
        old = _config(doc)
        old_desc = doc.get('description') if isinstance(doc.get('description'), str) else ''
        desc = old_desc if description is None else description
        new = dict(old, **wanted)
        changed = {k: [old.get(k), v] for k, v in wanted.items() if old.get(k) != v}
        if not changed and desc == old_desc:
            return {'success': True, 'project': project, 'action': 'unchanged', 'changed': {}, 'etag': cur,
                    'message': f'Project {project} is as asked already'}, None
        more = {'changed': changed, 'description_changed': desc != old_desc}
        state, e = self._pj_put(client, project, cur, new, desc)
        if state == 'done':
            return self._pj_done(client, project, 'updated', f'Project {project} changed', **more), None
        if state == 'applied':
            return self._pj_done(client, project, 'updated', f'Project {project} changed (the answer of Incus '
                                 f'was lost, it was read back)', read_back=True, **more), None
        if state == 'refused':
            return self._pj_refused(e, project, features=bool(changed)), None
        if state == 'kept':
            return self._pj_kept(project, 'change', e), None
        return self._pj_unknown(project, 'change', e, **more), \
            (lambda: self._pj_put_state(self._client, project, cur, new, desc, quick=True) is not None)

    def _pj_put(self, client, project, tag, config, description):
        """(state, IncusError or None) of the PUT of a whole project with If-Match: 'done' (Incus
        took it), 'refused' (Incus said no and made nothing of it), and for an answer that was
        lost what one read shows (_pj_put_state). Never sent twice."""
        try:
            client.put(api_path('projects', project), {'description': description, 'config': config},
                       etag=f'"{tag}"')
        except IncusError as e:
            if _refused(e):
                return 'refused', e
            return self._pj_put_state(client, project, tag, config, description), e
        return 'done', None

    def _pj_put_state(self, client, project, tag, config, description, quick=False):
        """'applied' when the project reads as the PUT sent it, 'kept' when it reads with the
        ETag of before (a write of Incus that lost its request is not made), None otherwise."""
        if client is None:
            return None
        try:
            doc, now = self._pj_fetch(client, project, quick)
        except IncusError:
            return None
        if _config(doc) == config and (doc.get('description') or '') == description:
            return 'applied'
        return 'kept' if now == tag else None

    # -- the limits -------------------------------------------------------------------------

    def set_project_limits(self, project, limits, *, etag, confirm_restricted=False, caller):
        """Set the limits.* and restricted* keys of a project ({key: text, or None to take it
        away}): one PUT of its whole config with If-Match of `etag` (428 ETAG_REQUIRED, 409
        CHANGED). Any restricted* key needs confirm_restricted (409 LIMIT_CONFIRM), restricted
        true a project with profiles of its own (409 INCUS_PROJECT_LIMIT). Before a limit Incus
        sums over the guests (limits.cpu, limits.memory, limits.processes, limits.disk) is set,
        changed or taken away, the guests of the project that lack the key are named: 409
        INCUS_PROJECT_LIMIT with missing [{'name', 'key'}], nothing sent. A limit under what
        the project holds is Incus' refusal, 409 INCUS_PROJECT_LIMIT with its text.
        {'success', 'project', 'changed': {key: [old, new]}, 'etag', 'message'} (4.5)."""
        bad = self._pj_refusal(caller)
        if bad:
            return bad
        if not isinstance(project, str) or not valid_project(project):
            return _fail('Invalid project', 400, pol.BAD_REQUEST, field='project')
        tag, bad = _etag_of(etag)
        if bad:
            return bad
        if not isinstance(limits, dict) or not limits or len(limits) > LIMITS_MAX:
            return _fail(f'limits is an object of 1 to {LIMITS_MAX} keys', 400, pol.BAD_REQUEST, field='limits')
        wanted = {}
        for key, value in limits.items():
            if not limit_key_ok(key):
                return _fail(f'{str(key)[:128]} is no limit or restriction of a project', 400, pol.BAD_REQUEST,
                             field=str(key)[:128])
            if value is None or value == '':
                wanted[key] = None
            elif isinstance(value, str) and len(value) <= LIMIT_VALUE_MAX and value.isprintable() \
                    and value.strip() == value:
                wanted[key] = value
            else:
                return _fail(f'{key}: a limit is text of at most {LIMIT_VALUE_MAX} characters, or null to take it '
                             f'away', 400, pol.BAD_REQUEST, field=key)
        restricted = sorted(k for k in wanted if _restricted_key(k))
        if restricted and confirm_restricted is not True:
            return _fail('A restriction changes what the guests and the users of the project may do, and Incus '
                         'checks it against every guest and profile there: confirm it (confirm_restricted)', 409,
                         LIMIT_CONFIRM, keys=restricted)
        busy = self._pj_claim(project)
        if busy:
            return busy
        settled = None
        try:
            out, settled = self._pj_limits(self._client, project, tag, wanted)
            return out
        finally:
            self._pj_let_go((project,), settled)

    def _pj_missing(self, client, project, keys):
        """(([{'name', 'key'}] of the guests of `project` that lack one of `keys` in their
        expanded config (limits.disk: a size on the root disk device), at most MISSING_MAX,
        how many more), None) from one list of the project's instances, or (None, failure)
        when it was not read: no answer is no "none lacks one"."""
        try:
            rows = client.get(api_path('instances'), project=project, recursion=1, max_bytes=LIST_CAP)
        except IncusError as e:
            bad = self._pj_unread(e, project)
            if bad['code'] not in (NO_PROJECT, RESTRICTED):
                bad.update(code='INCUS_UNREAD', error=f'The guests of project {project} could not be read, so it is '
                                                      f'not known whether each carries {", ".join(keys)}: {e.message}')
            return None, bad
        if not isinstance(rows, list):
            return None, _fail(f'Incus answered the guests of project {project} with something else', 502,
                               'INCUS_BAD_RESPONSE')
        from pegaprox.utils.concurrent import HubTurns
        turns, missing, cut = HubTurns(), [], 0
        for i, inst in enumerate(rows):
            if i % 500 == 0:
                turns.take()
            if not isinstance(inst, dict):
                continue
            cfg = inst.get('expanded_config') if isinstance(inst.get('expanded_config'), dict) else {}
            vm = inst.get('type') == 'virtual-machine'
            for key in keys:
                if key == 'limits.processes' and vm:
                    continue
                have = _root_size(inst.get('expanded_devices')) if key == 'limits.disk' else cfg.get(key)
                if isinstance(have, str) and have:
                    continue
                if len(missing) < MISSING_MAX:
                    missing.append({'name': str(inst.get('name') or '')[:63], 'key': key})
                else:
                    cut += 1
        return (missing, cut), None

    def _pj_limits(self, client, project, tag, wanted):
        doc, cur, bad = self._pj_bound(client, project, tag)
        if bad:
            return bad, None
        old = _config(doc)
        desc = doc.get('description') if isinstance(doc.get('description'), str) else ''
        new = dict(old)
        for key, value in wanted.items():
            if value is None:
                new.pop(key, None)
            else:
                new[key] = value
        changed = {k: [old.get(k), new.get(k)] for k in sorted(wanted) if old.get(k) != new.get(k)}
        if not changed:
            return {'success': True, 'project': project, 'changed': {}, 'etag': cur,
                    'message': f'The limits of project {project} are as asked already'}, None
        if 'restricted' in changed and _is_true(new.get('restricted')) and not _is_true(new.get('features.profiles')):
            return _fail(f'Project {project} takes the profiles of the default project (features.profiles is not '
                         f'true): restricted would bind those as well. A restricted project needs profiles of its '
                         f'own', 409, LIMIT_REFUSED, project=project), None
        sums = [k for k in PER_GUEST_KEYS if k in changed]
        if sums:
            got, bad = self._pj_missing(client, project, sums)
            if bad:
                return bad, None
            missing, cut = got
            if missing:
                return _fail(f'Incus sums {", ".join(sums)} over the guests of project {project}, and the guests '
                             f'named in missing lack the key, directly and by a profile: set it on them first', 409,
                             LIMIT_REFUSED, project=project, missing=missing, missing_cut=cut), None
        state, e = self._pj_put(client, project, cur, new, desc)
        if state == 'done':
            return self._pj_limits_done(client, project, changed, False), None
        if state == 'applied':
            return self._pj_limits_done(client, project, changed, True), None
        if state == 'refused':
            return self._pj_refused(e, project), None
        if state == 'kept':
            return self._pj_kept(project, 'change of the limits', e), None
        return self._pj_unknown(project, 'change of the limits', e, changed=changed), \
            (lambda: self._pj_put_state(self._client, project, cur, new, desc, quick=True) is not None)

    def _pj_limits_done(self, client, project, changed, read_back):
        self._pj_follow()
        out = {'success': True, 'project': project, 'changed': changed, 'etag': None,
               'message': f'The limits of project {project} were changed'
                          + (' (the answer of Incus was lost, it was read back)' if read_back else '')}
        try:
            _doc, out['etag'] = self._pj_fetch(client, project)
        except IncusError:
            out['message'] += '; it could not be read after that'
        if read_back:
            out['read_back'] = True
        return out

    # -- rename -----------------------------------------------------------------------------

    def rename_project(self, project, new_name, *, caller):
        """Rename an empty project (Incus refuses one that is not: 409 PROJECT_NOT_EMPTY),
        refused while a grant names either name (409 PROJECT_GRANTED) and for default (403
        PROJECT_DEFAULT). The rename is an operation of Incus and is waited for; an answer or
        a wait that was lost reads both names back. {'success', 'project': new_name, 'action':
        'renamed', 'old_name', 'etag', 'message'} and the row of the project."""
        bad = self._pj_refusal(caller)
        if bad:
            return bad
        if not isinstance(project, str) or not valid_project(project):
            return _fail('Invalid project', 400, pol.BAD_REQUEST, field='project')
        if project == 'default':
            return _fail("The 'default' project cannot be renamed", 403, PROJECT_DEFAULT, project=project)
        why = name_problem(new_name)
        if why:
            return _fail(why, 400, pol.BAD_REQUEST, field='new_name')
        if new_name == project:
            return _fail(f'Project {project} has that name already', 400, pol.BAD_REQUEST, field='new_name')
        busy = self._pj_claim(project, new_name)
        if busy:
            return busy
        settled = None
        try:
            out, settled = self._pj_rename(self._client, project, new_name)
            return out
        finally:
            self._pj_let_go((project, new_name), settled)

    def _pj_rename_runs(self, client, op_id, quick=False):
        """Whether a rename of a project still runs in Incus: its operation when it is known,
        else any "Renaming project". Raises IncusError when that was not read."""
        kw = {'total': SETTLE_READ, 'timeout': (5.0, SETTLE_READ)} if quick else {}
        if op_id:
            try:
                op = client.get(operation_path(op_id), **kw)
            except IncusError as e:
                if e.status == 404:
                    return False        # it ended a while ago
                raise
            return not isinstance(op, dict) or _code(op) < OP_SUCCESS
        got = client.get(api_path('operations'), all_projects=True, recursion=1, max_bytes=LIST_CAP, **kw)
        if not isinstance(got, dict):
            raise IncusError('Incus answered the operation list with something else', code='INCUS_BAD_RESPONSE')
        return any(isinstance(op, dict) and op.get('description') == RENAME_OP and _code(op) < OP_SUCCESS
                   for ops in got.values() for op in (ops if isinstance(ops, list) else ()))

    def _pj_renamed(self, client, old, new, op_id, quick=False):
        """After a rename whose answer or wait was lost: 'renamed' (the new name is there and
        the old one not), 'kept' (the old one is there, the new one not, and no rename runs),
        None for anything else."""
        if client is None:
            return None
        try:
            old_there = self._pj_there(client, old, quick)
            new_there = self._pj_there(client, new, quick)
            if new_there and not old_there:
                return 'renamed'
            if not old_there or new_there:
                return None
            return None if self._pj_rename_runs(client, op_id, quick) else 'kept'
        except IncusError:
            return None

    @staticmethod
    def _pj_rename_failed(e, project, new_name):
        """The failure of a rename whose operation Incus ended without renaming."""
        text = e.message or ''
        if 'already exists' in text:
            return _fail(text, 409, PROJECT_EXISTS, project=new_name)
        if 'Only empty projects can be renamed' in text:
            return _fail(text, 409, NOT_EMPTY, project=project)
        if 'Invalid project name' in text:
            return _fail(text, 400, pol.BAD_REQUEST, field='new_name')
        if 'Project not found' in text:
            return _fail(f'This cluster has no project {project}', 404, NO_PROJECT, project=project)
        return _fail(f'Incus did not rename project {project}: {text}', 502, e.code or 'INCUS_OP_FAILED',
                     project=project)

    def _pj_rename(self, client, project, new_name):
        bad = self._pj_granted(project, new_name)
        if bad:
            return bad, None
        try:
            doc, _t = self._pj_fetch(client, project)
        except IncusError as e:
            return self._pj_unread(e, project), None
        used = _used_by(doc)
        if not _is_empty(project, used):
            return _not_empty(project, used, 'renamed'), None
        try:
            taken = self._pj_there(client, new_name)
        except IncusError as e:
            return self._pj_unread(e, new_name), None
        if taken:
            return _exists(new_name), None
        try:
            r = client.post(api_path('projects', project), {'name': new_name})
        except IncusError as err:
            if _refused(err):
                return self._pj_refused(err, project), None
            r, e = None, err
        else:
            e = None
        op_id = r.operation if r is not None and r.kind == 'async' else None
        if op_id:
            try:
                client.wait(r, timeout=RENAME_WAIT)
            except IncusError as err:
                if err.code in ('INCUS_OP_FAILED', 'INCUS_OP_CANCELLED'):
                    return self._pj_rename_failed(err, project, new_name), None
                e = err
            else:
                return self._pj_done(client, new_name, 'renamed', f'Project {project} renamed to {new_name}',
                                     old_name=project), None
        e = e or IncusError('Incus answered the rename without an operation', code='INCUS_BAD_RESPONSE')
        seen = self._pj_renamed(client, project, new_name, op_id)
        if seen == 'renamed':
            return self._pj_done(client, new_name, 'renamed', f'Project {project} renamed to {new_name} (the answer '
                                 f'of Incus was lost, both names were read back)', read_back=True,
                                 old_name=project), None
        if seen == 'kept':
            return self._pj_kept(project, 'rename', e), None
        return self._pj_unknown(project, 'rename', e, new_name=new_name), \
            (lambda: self._pj_renamed(self._client, project, new_name, op_id, quick=True) is not None)

    # -- delete -----------------------------------------------------------------------------

    def delete_project(self, project, *, caller):
        """Delete an empty project, never with ?force (Incus stops and deletes every guest,
        image, volume and profile of it then, api_project.go:1129+). Refused while a grant
        names it (409 PROJECT_GRANTED), when it is not empty (409 PROJECT_NOT_EMPTY) and for
        default (403 PROJECT_DEFAULT). A lost answer is read back. {'success', 'project',
        'action': 'deleted', 'deleted': True, 'message'}."""
        bad = self._pj_refusal(caller)
        if bad:
            return bad
        if not isinstance(project, str) or not valid_project(project):
            return _fail('Invalid project', 400, pol.BAD_REQUEST, field='project')
        if project == 'default':
            return _fail("The 'default' project cannot be deleted", 403, PROJECT_DEFAULT, project=project)
        busy = self._pj_claim(project)
        if busy:
            return busy
        settled = None
        try:
            out, settled = self._pj_delete(self._client, project)
            return out
        finally:
            self._pj_let_go((project,), settled)

    def _pj_gone(self, project, read_back=False):
        self._pj_follow()
        out = {'success': True, 'project': project, 'action': 'deleted', 'deleted': True, 'etag': None,
               'message': f'Project {project} deleted'
                          + (' (the answer of Incus was lost, it reads as gone)' if read_back else '')}
        if read_back:
            out['read_back'] = True
        return out

    def _pj_delete(self, client, project):
        bad = self._pj_granted(project)
        if bad:
            return bad, None
        try:
            doc, _t = self._pj_fetch(client, project)
        except IncusError as e:
            return self._pj_unread(e, project), None
        used = _used_by(doc)
        if not _is_empty(project, used):
            return _not_empty(project, used, 'deleted'), None
        try:
            # no ?force, ever: with it Incus deletes everything in the project (D15)
            client.delete(api_path('projects', project))
        except IncusError as e:
            if _refused(e):
                return self._pj_refused(e, project), None
            try:
                there = self._pj_there(client, project)
            except IncusError:
                there = None
            if there is False:
                return self._pj_gone(project, read_back=True), None
            if there is True:
                return self._pj_kept(project, 'delete', e), None

            def settled():
                return self._pj_there(self._client, project, quick=True) in (True, False)
            return self._pj_unknown(project, 'delete', e), settled
        return self._pj_gone(project), None


def _code(op):
    try:
        return int(op.get('status_code') or 0)
    except (TypeError, ValueError):
        return 0


def _refused(e):
    """A write Incus said no to and made nothing of: a 4xx, or a 500 with the text of a
    refusal that comes before anything is written (a limit, a project that is not empty).
    Anything else may have been written: read back."""
    if isinstance(e.status, int) and not isinstance(e.status, bool) and 400 <= e.status < 500:
        return True
    text = e.message or ''
    return e.status == 500 and (limit_refused(text) or 'Only empty projects can be' in text)


def _etag_of(etag):
    """(hex, None) of the etag a change came with, or (None, failure)."""
    if etag is None or etag == '':
        return None, _fail('A change of a project goes with the etag of the project as it was shown', 428,
                           ETAG_REQUIRED, field='etag')
    tag = etag_hex(etag)
    if tag is None:
        return None, _fail('etag is the ETag of the project as it was shown', 400, pol.BAD_REQUEST, field='etag')
    return tag, None


def _busy(name):
    return _fail(f'Another write of project {name} is under way, or the outcome of the last one is not known yet: '
                 f'look at the project, then try again', 409, PROJECT_BUSY, project=name)


def _exists(name):
    return _fail(f'A project named {name} exists already', 409, PROJECT_EXISTS, project=name)


def _not_empty(name, used, verb):
    n = sum(1 for u in used if not _is_empty(name, [u]))
    return _fail(f'Only empty projects can be {verb}: project {name} still holds {n} '
                 f'{"thing" if n == 1 else "things"} (guests, images, volumes or profiles)', 409, NOT_EMPTY,
                 project=name, used_by=n)
