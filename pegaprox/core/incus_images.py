# -*- coding: utf-8 -*-
"""
Incus images - Layer 5
The images of an Incus cluster as the template lists of PegaProx know them.

MK Dec 2026 - Incus support, phase 2 (#542). Mixed into IncusManager:

  _refresh_images          the 'images' refresh step (every 60 s, core/incus.py REFRESH_STEPS):
                           GET /1.0/images?recursion=1, all projects at once where the
                           server has images_all_projects and the certificate is not
                           restricted, else project by project (a 403 of one leaves it out).
                           Cut down to a few facts per image right away
  get_templates            those local images as template rows: no vmid, nobody's guest. Each
                           says which members hold it and names the ones that are offline:
                           an image only offline members hold makes no guest until one of
                           them is back (Incus copies an image from a member that has it)
  get_available_templates  what the configured image remotes offer, from the catalogue
                           PegaProx reads itself (core/incus_catalog.py, catalog_images)
  download_template        the pull of one of those by its alias, through the Incus server
                           (incus_catalog.pull_image: one pull per alias at a time)

A guest is made from a local image (core/incus_lifecycle.py). An alias holds '/', so it
never goes into a path (incus_client.valid_alias): an image is looked up in the list.
"""

from pegaprox.core.incus_client import (
    IncusCertChanged, IncusError, IncusNameError, LIST_CAP, api_path, valid_alias, valid_fingerprint,
    valid_member, valid_name, valid_project,
)
from pegaprox.core.incus_guests import _epoch, _failure, _requester, _text

MAX_IMAGES = 10000
ALIASES_KEPT = 16
IMAGE_TYPES = ('container', 'virtual-machine')
# the template type of the PVE routes -> the Incus image types it lists ('iso': none, an
# image server offers no installer ISOs)
_TEMPLATE_TYPES = {'lxc': ('container',), 'qemu': ('virtual-machine',), 'vm': ('virtual-machine',),
                   'all': IMAGE_TYPES, 'iso': ()}


def image_row(img):
    """What the cache keeps of one image of GET /1.0/images?recursion=1, None for one that
    is not one. locations is None where the server does not say which members hold it."""
    if not isinstance(img, dict):
        return None
    fp, itype = img.get('fingerprint'), img.get('type')
    if not valid_fingerprint(fp) or itype not in IMAGE_TYPES:
        return None
    project = img.get('project') or 'default'
    if not valid_project(project):
        return None
    props = img.get('properties') if isinstance(img.get('properties'), dict) else {}
    aliases = []
    for a in img.get('aliases') or ():
        name = a.get('name') if isinstance(a, dict) else None
        if valid_alias(name) and name not in aliases:
            aliases.append(name)
        if len(aliases) >= ALIASES_KEPT:
            break
    held = img.get('locations')
    locations = sorted({x for x in held if valid_member(x)}) if isinstance(held, list) else None
    src = img.get('update_source') if isinstance(img.get('update_source'), dict) else {}
    size = img.get('size')
    return {
        'fingerprint': fp, 'type': itype, 'project': project, 'aliases': aliases,
        'architecture': _text(img.get('architecture'), 32),
        'size': size if isinstance(size, int) and not isinstance(size, bool) and size >= 0 else None,
        'description': _text(props.get('description'), 200), 'os': _text(props.get('os'), 64),
        'release': _text(props.get('release'), 64), 'variant': _text(props.get('variant'), 64),
        'serial': _text(props.get('serial'), 64),
        'cached': img.get('cached') is True, 'auto_update': img.get('auto_update') is True,
        'public': img.get('public') is True, 'created_at': _epoch(img.get('created_at')),
        'last_used_at': _epoch(img.get('last_used_at')), 'locations': locations,
        'profiles': [p for p in img.get('profiles') or () if valid_name(p)][:16],
        # where it came from, never a certificate or a secret of it
        'source_alias': _text(src.get('alias'), 128), 'source_server': _text(src.get('server'), 256),
    }


def cloud_image(row):
    """Whether an image says it runs cloud-init (the /cloud variant of images.linuxcontainers.org)."""
    return row.get('variant') == 'cloud' or any(a.endswith('/cloud') for a in row.get('aliases') or ()) \
        or (row.get('source_alias') or '').endswith('/cloud')


class IncusImagesMixin:
    """Local images, the aliases to pull and the pull itself (see the module docstring)."""

    # -- refresh step --------------------------------------------------------------------

    def _img_extension(self, name):
        ext = (self.server or {}).get('api_extensions')
        return isinstance(ext, list) and name in ext

    def _refresh_images(self, client):
        if not self.restricted and self._img_extension('images_all_projects'):
            raw = client.get(api_path('images'), all_projects=True, recursion=1, max_bytes=LIST_CAP)
        else:
            raw = []
            for p in self._cache.get('projects') or self._list_projects(client):
                try:
                    got = client.get(api_path('images'), project=p, recursion=1, max_bytes=LIST_CAP)
                except IncusNameError:
                    continue
                except IncusError as e:
                    # a project the certificate may not read is left out, as on the instances
                    if e.status == 403 and not isinstance(e, IncusCertChanged):
                        continue
                    raise
                if not isinstance(got, list):
                    # not an empty list: the images kept stay until a list comes
                    raise IncusError(f'Incus answered the image list of project {p} with something else',
                                     code='INCUS_BAD_RESPONSE')
                raw.extend(got)
        if not isinstance(raw, list):
            raise IncusError('Incus answered the image list with something else', code='INCUS_BAD_RESPONSE')
        rows, seen = [], set()
        for img in raw:
            row = image_row(img)
            # a project without features.images lists the images of default: once is enough
            if row is None or (row['project'], row['fingerprint']) in seen:
                continue
            seen.add((row['project'], row['fingerprint']))
            rows.append(row)
            if len(rows) >= MAX_IMAGES:
                break
        rows.sort(key=lambda r: (r['project'], r['type'], (r['aliases'] or [''])[0], r['fingerprint']))
        with self._cache_lock:
            self._cache['images'] = rows

    def _img_rows(self):
        """The image rows of the cache, or an UnreadList: not connected, never read, or not
        read for longer than a few of its intervals."""
        from pegaprox.core.manager import UnreadList
        if not self.is_connected:
            return UnreadList('the cluster is not connected', offline=True)
        if 'images' not in self._step_ok:
            why = self._step_errors.get('images')
            return UnreadList(f'the images were not read yet: {why}' if why else 'the images were not read yet')
        stale = self.step_stale('images')
        if stale is not None:
            why = self._step_errors.get('images') or 'no answer'
            return UnreadList(f'the images were not read for {int(stale)} s: {why}')
        return list(self._cache.get('images') or ())

    def _img_holders(self, row):
        """(online, not online) members that hold the image of `row`; (None, None) when the
        server does not say, or on a standalone server, which holds all of its own."""
        held = row.get('locations')
        if held is None or not self._clustered():
            return None, None
        status = {m['name']: m.get('status') for m in self._cache.get('members') or () if isinstance(m, dict)}
        names = [self.node_of(x) for x in held]
        return [n for n in names if status.get(n) == 'Online'], [n for n in names if status.get(n) != 'Online']

    # -- reads ---------------------------------------------------------------------------

    def get_templates(self, node=None):
        """The local images as template rows: type (lxc or qemu), image (what a create names
        it by: its first alias, else the fingerprint), name, fingerprint, aliases, os,
        release, variant, architecture, size, project, cached, cloud, held_by (the members,
        None where Incus does not say), offline (those of them that are not online), usable
        and, when it is not, why. An image is the whole cluster's: `node`, the node of the
        PVE route, only says whether that member holds it (on_node). An UnreadList when the
        images were not read."""
        rows = self._img_rows()
        if getattr(rows, 'unavailable', False):
            return rows
        out = []
        for r in rows:
            online, offline = self._img_holders(r)
            alias = r['aliases'][0] if r['aliases'] else None
            row = {'type': 'qemu' if r['type'] == 'virtual-machine' else 'lxc', 'image_type': r['type'],
                   'image': alias or r['fingerprint'], 'template': alias or r['fingerprint'],
                   'name': alias or r['description'] or r['fingerprint'][:12], 'fingerprint': r['fingerprint'],
                   'aliases': list(r['aliases']), 'description': r['description'], 'os': r['os'],
                   'release': r['release'], 'variant': r['variant'], 'architecture': r['architecture'],
                   'size': r['size'], 'project': r['project'], 'cached': r['cached'], 'cloud': cloud_image(r),
                   'created_at': r['created_at'], 'held_by': None if online is None else online + offline,
                   'offline': offline or [], 'usable': True, 'why': None,
                   'on_node': None if online is None or node is None else node in online + offline}
            if online is not None and not online:
                row['usable'] = False
                row['why'] = (f"held only by {', '.join(offline)}, which {'is' if len(offline) == 1 else 'are'} "
                              f"offline" if offline else 'no member holds it')
            out.append(row)
        return out

    def _img_for_create(self, client, project, image, itype):
        """(row, None) of the local image a create names (an alias or a fingerprint) in
        `project`, read anew; (None, failure dict) for one that is not there, is of the
        other type, or when the list does not answer."""
        if valid_fingerprint(image):
            def match(r):
                return r['fingerprint'] == image
        elif valid_alias(image):
            def match(r):
                return image in r['aliases']
        else:
            return None, dict(_failure('image is the alias or the fingerprint of a local image', 400),
                              code='INCUS_BAD_REQUEST')
        try:
            raw = client.get(api_path('images'), project=project, recursion=1, max_bytes=LIST_CAP)
        except IncusError as e:
            return None, _failure(f'The images of project {project} could not be read: {e.message}',
                                  403 if e.status == 403 else 502)
        rows = [r for r in map(image_row, raw if isinstance(raw, list) else ()) if r is not None and match(r)]
        if not rows:
            return None, dict(_failure(f'No local image {image} in project {project}: pull it first', 404),
                              code='INCUS_NO_IMAGE')
        want = [r for r in rows if r['type'] == itype]
        if not want:
            have = 'a container' if rows[0]['type'] == 'container' else 'a VM'
            need = 'a VM' if itype == 'virtual-machine' else 'a container'
            return None, dict(_failure(f'{image} is {have} image, {need} needs an image of its own type', 400),
                              code='INCUS_IMAGE_TYPE')
        return want[0], None

    def get_available_templates(self, template_type='lxc', remote=None):
        """What an image remote offers to pull, as the template download lists it: type (lxc
        or qemu), template (the alias download_template takes), package, headline,
        description, os, version, section, source (the remote), aliases, architecture,
        size, serial, cloud, and how old the catalogue is (catalogue_age, stale).
        template_type: lxc (the default), qemu or vm, all; iso lists nothing, an image
        server has no installer ISOs. remote: a configured remote by name, None for the
        first. Reads the remote when the catalogue kept is old (incus_catalog). An
        UnreadList when it was never read, a refusal dict for a query that is not one."""
        from pegaprox.core import incus_catalog
        from pegaprox.core.manager import UnreadList
        kinds = _TEMPLATE_TYPES.get(template_type) if isinstance(template_type, str) else None
        if kinds is None:
            return dict(_failure('type is lxc, qemu, all or iso', 400), code='INCUS_BAD_TYPE')
        if not kinds:
            return []
        try:
            got = self.catalog_images(remote, itype=kinds[0] if len(kinds) == 1 else None)
        except incus_catalog.CatalogRefused as e:
            return dict(_failure(e.message, e.http), code=e.code)
        if getattr(got, 'unavailable', False):
            return UnreadList(getattr(got, 'text', '') or 'the catalogue was not read',
                              offline=getattr(got, 'offline', False))
        out = []
        for r in got.get('images') or ():
            os_name, release, variant = r.get('os') or '', r.get('release') or '', r.get('variant') or 'default'
            out.append({'type': 'qemu' if r['type'] == 'virtual-machine' else 'lxc', 'image_type': r['type'],
                        'template': r['alias'], 'package': r['alias'],
                        'headline': ' '.join(x for x in (os_name, release) if x) + f' ({variant})',
                        'description': ' '.join(x for x in (os_name, release, variant, r.get('arch') or '') if x),
                        'os': os_name.lower(), 'version': release, 'section': os_name or 'other',
                        'source': got.get('remote'), 'aliases': list(r.get('aliases') or ()),
                        'architecture': r.get('architecture'), 'arch': r.get('arch'), 'size': r.get('size'),
                        'serial': r.get('version'), 'cloud': variant == 'cloud',
                        'catalogue_age': got.get('age'), 'stale': bool(got.get('stale'))})
        out.sort(key=lambda x: (x['section'].lower(), x['version'], x['template'], x['type']))
        return out

    # -- the pull ------------------------------------------------------------------------

    def download_template(self, node, storage, template, *, caller=None, itype=None, remote=None):
        """Pull the image `template` (an alias of the remote) into the cluster, as the
        template download of Proxmox VE: through incus_catalog.pull_image, on the member
        `node` (None: the one the cluster client talks to). storage is the PVE route's and
        not used, an image goes into the image store of the cluster. itype: container or
        virtual-machine; None takes the type the catalogue kept lists the alias as (a
        container where it lists both, or where it was not read: a template download is of
        a container). The answer is pull_image's."""
        if storage not in (None, '') and not valid_name(storage):
            return dict(_failure('Invalid storage name', 400), code='INCUS_BAD_REQUEST')
        if node in (None, ''):
            node = None
        elif not valid_member(node):
            return dict(_failure('Invalid node name', 400), code='INCUS_BAD_MEMBER')
        if itype is None:
            itype = self._img_listed_type(remote, template)
        elif itype not in IMAGE_TYPES:
            return dict(_failure('type is container or virtual-machine', 400), code='INCUS_BAD_TYPE')
        user, ip = _requester()
        return self.pull_image(remote, template, itype, target=node, caller=caller, user=user, ip=ip)

    def _img_listed_type(self, remote, alias):
        """The type the catalogue kept of `remote` lists `alias` as: virtual-machine for one
        listed as nothing else, else container. Reads nothing."""
        from pegaprox.core import incus_catalog
        rem = incus_catalog._remote_named(incus_catalog.image_remotes(), remote)
        rows = incus_catalog.peek_catalogue(rem) if rem is not None else None
        types = {r['type'] for r in rows or () if alias in (r.get('aliases') or ())
                 or any(alias == f"{a}/{r.get('arch')}" for a in r.get('aliases') or ())}
        return 'virtual-machine' if types == {'virtual-machine'} else 'container'
