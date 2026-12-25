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
The routes: api/incus_projects_api.py, and the pool routes of api/users.py for the grants;
creating or removing a project stays refused (phase 4).
"""

import re

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import LIST_CAP, IncusCertChanged, IncusError, api_path, valid_project
from pegaprox.core.incus_guests import _failure, parse_bytes
from pegaprox.core.incus_storage import instance_of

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
# (internal/server/project/permissions.go)
_LIMIT_RE = re.compile(r'Reached maximum (?:number of instances|aggregate value)'
                       r'|in project "[^"]{1,63}" has no "[a-z.]{1,64}" config')
_RESOURCE_RE = re.compile(r'^[a-z][a-z0-9.-]{0,127}\Z')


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

    def get_pool_members(self, pool_id) -> dict:
        """{'poolid', 'comment', 'members': [{id, vmid, type, node, name, status, project}]} of
        the project `pool_id`, {} for one the certificate does not see; 'refused': True for a
        project whose list Incus refuses the certificate (none of its guests reaches
        PegaProx). Raises ProjectUnread while the projects or the guests were not read, and
        for a project whose list keeps failing (stale_projects): that is no empty pool."""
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
