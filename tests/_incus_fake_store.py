"""Images, storage pools, volumes and the ISO import, networks and the disks of /1.0/resources
for the Incus protocol fake. Import IncusFake from _incus_fake, not this module's mixin.

Seeding (each returns the live dict):
  add_image(alias, itype, project, fingerprint, size, properties, members, cached, ...)
  add_remote_image(alias, itype, server, fingerprint, size, properties)
                                     what a simplestreams server offers to a pull
  add_pool(name, driver, status, config, members)   members=None: defined on every member
  add_volume(pool, name, project, content_type, config, location)
  add_network(name, type, managed, config, status, members)
  add_disk(member, id, size, ...)    a disk of /1.0/resources?target=<member>
Knobs: iso_max (bytes an ISO import takes), cut_upload_after(n), fail_pool_on(member, err),
fail_network_on(member, err); records: uploads (one per ISO import).

Checked against lxc/incus main and probed on the lab (Incus 7.0.2, 23.12.2026), MK Dec 2026:
  * images: recursion 0/1, all-projects, a fingerprint prefix (404 'Image "x" not found',
    500 "More than one image matches"), aliases with '/' in the path, 404 "Image alias not
    found"; a project with features.images=false uses the images of default; a restricted
    certificate lists the images of another project as none (200 []), one image or alias of
    it is a 404 (lab, Incus 7.0.2)
  * POST /1.0/images {source: {type: image, mode: pull, server, protocol: simplestreams,
    alias, image_type}}: async "Downloading image", download_progress while it runs, at the
    end metadata {fingerprint, size} as strings; the member that got the request pulls (Incus
    does not forward it): one without internet fails the operation; an alias that exists
    fails it "Alias already exists: x"; no source 400 "Missing image source"
  * pools: ?target takes member keys only, 500 'Config key "x" may not be used as member-
    specific key'; a second row on a member 400 'The storage pool already defined on member
    "m"'; the pending answer is 201; finalize without a row on every member 500 "Pool not
    defined on nodes: a, b"; a member key in the finalize 500 'Config key "x" is cluster
    member specific'; an offline member 500 "peer node <address> is down" (cowsql
    NotifyAll), for the finalize and the delete alike; the finalize marks the pool Errored
    before it creates on the members; a pending pool can be deleted; in use 400 "The storage
    pool is currently in use"; GET without target hides member keys, with target shows them
  * volumes: create is sync (200), 409 "Volume by that name already exists"; GET carries an
    ETag (name, type, config), PUT/PATCH take If-Match (412); a block volume does not
    shrink, 500 "Block volumes cannot be shrunk: Cannot be shrunk", a filesystem one on dir
    does; a new size of a block volume a running VM has 500 "In use" (lab, Incus 7.0.2); in use 400
    "The storage volume is still in use"
  * ISO import: POST .../volumes/custom, Content-Type application/octet-stream, X-Incus-type
    iso, X-Incus-name; no name 400 "Missing volume name" before the body is read; the whole
    body is read, then the 202 "Creating storage volume"; the volume has content_type iso and
    config.size = the bytes. A body that breaks off leaves no volume
  * networks: ?target takes member keys only (parent, bridge.external_interfaces,
    bgp.ipv4/ipv6.nexthop, tunnel.*.interface|local), 400 'Config key "x" may not be used as
    member-specific key'; a second row 409; "none" 400 "Invalid network name: 'none' is a
    reserved name"; one that is created 500 "The network is already created"; finalize
    without every member 500 "Network not defined on nodes: x"; an unmanaged network 404
    "Failed loading network: Network not found" on every write; in use 400 "The network is
    currently in use"
  * /1.0/resources: storage.disks as Incus lists them (id, device, model, type, size,
    partitions, ...) and storage.total
"""
import hashlib
import json
import re

from _incus_fake_ws import (GIB, _Reply, _async, _body, _byte_size, _bytes, _error, _inst_url,
                            _public, _recursion, _rfc3339, _sync)

REMOTE_DEFAULT = 'https://images.linuxcontainers.org'
POOL_MEMBER_KEYS = ('source', 'source.wipe', 'volatile.initial_source', 'zfs.pool_name',
                    'lvm.thinpool_name', 'lvm.vg_name', 'lvm.vg.force_reuse', 'size')
NETWORK_MEMBER_KEYS = ('bgp.ipv4.nexthop', 'bgp.ipv6.nexthop', 'bridge.external_interfaces', 'parent')
_NETWORK_MEMBER_RE = re.compile(r'^tunnel\.[^.]+\.(interface|local)$')
_API_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]*$')
REMOTE_DRIVERS = ('ceph', 'cephfs', 'cephobject', 'lvmcluster', 'linstor', 'truenas')


def _api_name_problem(name):
    # validate.IsAPIName, the parts the fake needs
    if not name:
        return 'Name is required'
    if '/' in name or not _API_NAME_RE.match(name):
        return 'Name can only contain alphanumeric, dash, underscore and dot characters'
    return None


def _member_net_key(key):
    return key in NETWORK_MEMBER_KEYS or bool(_NETWORK_MEMBER_RE.match(key))


def _etag_of(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()


class StoreMixin:
    iso_max = 8 * GIB
    upload_keep = 8 << 20

    def _store_init(self):
        self.images = {}            # (project, fingerprint) -> image
        self.image_aliases = {}     # (project, name) -> alias
        self.remotes = {}           # server -> {(alias, type): image spec}
        self.volumes = {}           # (pool, project, name, location) -> custom volume
        self.uploads = []
        self.pool_failures = {}     # member -> err of the finalize on it
        self.network_failures = {}
        self._cut_after = None

    # -- seeding ---------------------------------------------------------------

    def _image_project(self, project):
        p = self.projects.get(project) or {}
        return project if (p.get('config') or {}).get('features.images', 'true') == 'true' else 'default'

    def _volume_project(self, project):
        p = self.projects.get(project) or {}
        return project if (p.get('config') or {}).get('features.storage.volumes', 'true') == 'true' \
            else 'default'

    def add_image(self, alias=None, itype='container', project='default', fingerprint=None, size=100 << 20,
                  properties=None, members=None, cached=False, auto_update=False, architecture='x86_64',
                  public=False, update_source=None, profiles=('default',)):
        project = self._image_project(project)
        fp = fingerprint or hashlib.sha256(f'{alias}|{itype}|{project}|{len(self.images)}'.encode()).hexdigest()
        now = _rfc3339()
        img = {'fingerprint': fp, 'type': itype, 'size': int(size), 'architecture': architecture,
               'properties': dict(properties or {'os': 'Debian', 'release': 'trixie', 'architecture': 'amd64',
                                                 'description': f'{alias or fp[:12]} ({itype})'}),
               'cached': bool(cached), 'auto_update': bool(auto_update), 'public': bool(public),
               'project': project, 'profiles': list(profiles), 'filename': '', 'expires_at': '0001-01-01T00:00:00Z',
               'created_at': now, 'uploaded_at': now, 'last_used_at': '0001-01-01T00:00:00Z',
               'update_source': update_source,
               '_members': None if members is None else list(members)}
        with self.lock:
            self.images[(project, fp)] = img
            if alias:
                self.image_aliases[(project, alias)] = {'name': alias, 'description': '', 'target': fp,
                                                        'type': itype}
        return img

    def add_remote_image(self, alias, itype='container', server=REMOTE_DEFAULT, fingerprint=None, size=100 << 20,
                         properties=None, architecture='x86_64'):
        fp = fingerprint or hashlib.sha256(f'{server}|{alias}|{itype}'.encode()).hexdigest()
        spec = {'fingerprint': fp, 'type': itype, 'size': int(size), 'architecture': architecture,
                'alias': alias,
                'properties': dict(properties or {'os': alias.split('/')[0].capitalize(),
                                                  'release': (alias.split('/') + [''])[1], 'architecture': 'amd64',
                                                  'description': f'{alias} ({itype})'})}
        with self.lock:
            self.remotes.setdefault(server, {})[(alias, itype)] = spec
        return spec

    def add_pool(self, name, driver='btrfs', status='Created', config=None, members=None, description=''):
        pool = {'name': name, 'driver': driver, 'description': description, 'status': status,
                'config': dict(config if config is not None else {'source': '/var/lib/incus/disks/' + name + '.img'}),
                '_members': None if members is None else {m: {'state': status, 'config': {}} for m in members}}
        with self.lock:
            self.pools[name] = pool
        return pool

    def add_volume(self, pool, name, project='default', content_type='filesystem', config=None, location=None,
                   description=''):
        project = self._volume_project(project)
        loc = self._volume_location(pool, location)
        vol = {'name': name, 'type': 'custom', 'content_type': content_type, 'config': dict(config or {}),
               'description': description, 'location': loc, 'project': project, 'created_at': _rfc3339(),
               '_pool': pool}
        with self.lock:
            self.volumes[(pool, project, name, loc)] = vol
        return vol

    def add_network(self, name, type='bridge', managed=True, config=None, status='Created', members=None,
                    description=''):
        net = {'name': name, 'type': type, 'managed': managed, 'description': description,
               'status': status if managed else '',
               'config': dict(config if config is not None else (
                   {'ipv4.address': '10.10.10.1/24', 'ipv4.nat': 'true'} if managed else {})),
               '_members': None if members is None else {m: {'state': status, 'config': {}} for m in members}}
        with self.lock:
            self.networks[name] = net
        return net

    def add_disk(self, member, id='sdb', size=10 * GIB, model='QEMU HARDDISK', type='scsi', partitions=(),
                 read_only=False, removable=False):
        if '_disks' not in self.members[member]:
            self.members[member]['_disks'] = self._root_disks()
        n = len(self.members[member]['_disks'])
        disk = {'id': id, 'device': f'8:{16 * n}', 'model': model, 'type': type, 'read_only': read_only,
                'size': int(size), 'removable': removable, 'numa_node': 0,
                'device_path': f'pci-0000:00:05.0-scsi-0:0:{n}:0', 'block_size': 512,
                'firmware_version': '2.5+', 'rpm': 1, 'serial': f'drive-scsi{n}',
                'device_id': f'scsi-0QEMU_QEMU_HARDDISK_drive-scsi{n}',
                'partitions': [dict(p) for p in partitions]}
        with self.lock:
            self.members[member]['_disks'].append(disk)
        return disk

    def cut_upload_after(self, n):
        """The next ISO import breaks off after n bytes of its body: the connection is reset."""
        self._cut_after = int(n)

    def fail_pool_on(self, member, err='Failed to create storage pool: the fake was told to fail'):
        self.pool_failures[member] = err

    def fail_network_on(self, member, err='Failed to create network: the fake was told to fail'):
        self.network_failures[member] = err

    # -- images ----------------------------------------------------------------

    def _image_json(self, img):
        d = _public(img)
        d['aliases'] = [{'name': a['name'], 'description': a['description']}
                        for (p, _), a in self.image_aliases.items() if p == img['project'] and a['target'] == img['fingerprint']]
        d['locations'] = list(img['_members']) if img['_members'] is not None else (
            list(self.members) if self.clustered else ['none'])
        return d

    def _images(self, call, caller, rest):
        everywhere = call.query.get('all-projects') in ('true', '1')
        asked = call.query.get('project') or 'default'
        if caller is not None and caller['restricted'] and call.method == 'GET' and not everywhere and \
                asked in self.projects and asked not in caller['projects']:
            # lab, Incus 7.0.2: a restricted certificate reads the images of another project as
            # none, no 403
            if not rest:
                return _sync([])
            raise _Reply(404, 'Image alias not found' if rest[0] == 'aliases' else f'Image "{rest[0]}" not found')
        if not rest and call.method == 'GET':
            # a list: of all projects a restricted certificate gets its own and default's (phase 3b)
            asked, seen = self._list_scope(call, caller, inherit=True)
            store = None if asked is None else self._image_project(asked)
            with self.lock:
                rows = [i for (p, _), i in self.images.items() if (p in seen if store is None else p == store and seen)]
                if _recursion(call) == 0:
                    return _sync([f'/1.0/images/{i["fingerprint"]}' + (
                        f'?project={i["project"]}' if i['project'] != 'default' else '') for i in rows])
                return _sync([self._image_json(i) for i in rows])
        project = self._project(call, caller)
        store = None if project is None else self._image_project(project)
        if rest and rest[0] == 'aliases':
            return self._image_aliases_route(call, caller, store or 'default', rest[1:])
        if not rest:
            if call.method == 'POST':
                if everywhere:
                    raise _Reply(400, 'all-projects is only for listing')
                return self._image_post(call, caller, project, store)
            raise _Reply(405, 'method not allowed')
        if store is None:
            raise _Reply(400, 'all-projects is only for listing')
        prefix = rest[0]
        with self.lock:
            hits = [i for (p, fp), i in self.images.items() if p == store and fp.startswith(prefix)]
        if not prefix:
            raise _Reply(500, 'No fingerprint prefix specified for the image')
        if not hits:
            raise _Reply(404, f'Image "{prefix}" not found')
        if len(hits) > 1:
            raise _Reply(500, 'More than one image matches')
        if call.method == 'GET' and len(rest) == 1:
            with self.lock:
                return _sync(self._image_json(hits[0]))
        raise _Reply(405, 'method not allowed')

    def _image_aliases_route(self, call, caller, store, rest):
        if call.method != 'GET':
            raise _Reply(405, 'method not allowed')
        name = '/'.join(rest)
        with self.lock:
            if not name:
                rows = [a for (p, _), a in self.image_aliases.items() if p == store]
                if _recursion(call) == 0:
                    return _sync([f'/1.0/images/aliases/{a["name"]}' for a in rows])
                return _sync([dict(a) for a in rows])
            a = self.image_aliases.get((store, name))
        if a is None:
            raise _Reply(404, 'Image alias not found')
        return _sync(dict(a))

    def _remote_lookup(self, server, alias, itype, member):
        """The spec a pull of alias gets, as daemon_images.ImageDownload finds it; ValueError
        with Incus' text otherwise (raised inside the operation)."""
        m = self.members.get(member) if self.clustered else None
        if m is not None and not m.get('_internet', True):
            host = server.split('://', 1)[-1].split('/', 1)[0]
            raise ValueError(f'Failed getting remote image info: Get "{server.rstrip("/")}/streams/v1/index.json": '
                             f'dial tcp: lookup {host}: no such host')
        offer = self.remotes.get(server) or {}
        spec = offer.get((alias, itype or 'container'))
        if spec is None and not itype:
            spec = offer.get((alias, 'virtual-machine'))
        if spec is None:
            other = 'virtual-machine' if (itype or 'container') == 'container' else 'container'
            if itype and (alias, other) in offer:
                raise ValueError(f'The requested image couldn\'t be found for instance type "{itype}", but one '
                                 f'was found for instance type "{other}"')
            raise ValueError('Failed getting remote image info: Image not found')
        return spec

    def _pulled(self, spec, store, server, protocol, member, cached, auto_update=False):
        """The local image of a pull (an existing one is reused, as Incus does)."""
        with self.lock:
            img = self.images.get((store, spec['fingerprint']))
            holders = [n for n, m in self.members.items() if m['status'] == 'Online'][:3] or [member]
            if member not in holders:
                holders = [member] + holders[:2]
            if img is None:
                img = self.add_image(None, spec['type'], project=store, fingerprint=spec['fingerprint'],
                                     size=spec['size'], properties=spec['properties'],
                                     members=holders if self.clustered else None, cached=cached,
                                     auto_update=auto_update, architecture=spec['architecture'],
                                     update_source={'alias': spec['alias'], 'certificate': '', 'protocol': protocol,
                                                    'server': server, 'image_type': ''})
            elif img['_members'] is not None and member not in img['_members']:
                img['_members'].append(member)
        return img

    def _image_post(self, call, caller, project, store):
        body = _body(call)
        src = body.get('source')
        if not isinstance(src, dict):
            raise _Reply(400, 'Missing image source')
        if src.get('mode') == 'push':
            raise _Reply(400, 'the fake does not speak image push')
        if src.get('type') not in ('container', 'instance', 'virtual-machine', 'snapshot', 'image', 'url'):
            raise _Reply(500, 'Invalid images JSON')
        if src.get('type') != 'image':
            raise _Reply(400, 'the fake only pulls images (source type image)')
        server = str(src.get('server') or '')
        protocol = str(src.get('protocol') or 'incus')
        alias = src.get('fingerprint') or src.get('alias') or ''
        itype = src.get('image_type') or ''
        member = self.self_member
        aliases = [a.get('name') if isinstance(a, dict) else str(a) for a in (body.get('aliases') or [])]
        total = max(self.op_duration, 1e-6)

        def progress(op, frac):
            speed = 10_000_000
            return {'download_progress': f'{int(frac * 100)}% ({_byte_size(speed)}/s)'}

        def pull():
            if not alias:
                raise ValueError('must specify one of alias or fingerprint for init from image')
            if server:
                spec = self._remote_lookup(server, alias, itype, member)
                img = self._pulled(spec, store, server, protocol, member, cached=False,
                                   auto_update=bool(body.get('auto_update')))
            else:
                src_store = self._image_project(src.get('project') or project)
                with self.lock:
                    a = self.image_aliases.get((src_store, alias))
                    fp = a['target'] if a else alias
                    hits = [i for (p, f), i in self.images.items() if p == src_store and f.startswith(fp)]
                if len(hits) != 1:
                    raise ValueError('Image not found')
                img = hits[0]
            op.metadata = {'fingerprint': img['fingerprint'], 'size': str(img['size'])}
            with self.lock:
                for name in aliases:
                    if (store, name) in self.image_aliases:
                        raise ValueError(f'Alias already exists: {name}')
                    self.image_aliases[(store, name)] = {'name': name, 'description': '',
                                                         'target': img['fingerprint'], 'type': img['type']}
            self.lifecycle('image-created', f'/1.0/images/{img["fingerprint"]}', project=store,
                           context={'type': img['type']}, caller_fp=call.fingerprint)

        op = self._new_op(project, 'Downloading image', {}, member, pull, progress=progress,
                          duration=total)
        return _async(op)

    # -- pools -----------------------------------------------------------------

    def _pool_members(self, pool):
        if pool['_members'] is not None:
            return pool['_members']
        names = list(self.members) if self.clustered else ['none']
        return {m: {'state': pool['status'], 'config': {}} for m in names}

    def _pool_used_by(self, name):
        out = []
        for (proj, pname), prof in self.profiles.items():
            if any(d.get('type') == 'disk' and d.get('pool') == name for d in prof['devices'].values()):
                out.append(f'/1.0/profiles/{pname}' + (f'?project={proj}' if proj != 'default' else ''))
        for inst in self.instances.values():
            _, devs = self._expanded(inst)
            if any(d.get('type') == 'disk' and d.get('pool') == name for d in devs.values()):
                out.append(_inst_url(inst))
        for (p, proj, vname, _), _v in self.volumes.items():
            if p == name:
                out.append(f'/1.0/storage-pools/{name}/volumes/custom/{vname}' +
                           (f'?project={proj}' if proj != 'default' else ''))
        return out

    def _pool_json(self, pool, target=None, restricted=False):
        d = _public(pool)
        members = self._pool_members(pool)
        cfg = dict(pool['config'])
        if self.clustered and not target:
            for k in POOL_MEMBER_KEYS:
                cfg.pop(k, None)
        elif target:
            cfg.update(members.get(target, {}).get('config') or {})
            d['status'] = (members.get(target) or {}).get('state', 'Unknown')
        d['config'] = None if restricted else cfg
        d['locations'] = list(members)
        d['used_by'] = self._pool_used_by(pool['name'])
        return d

    def _peer_down(self):
        for name, m in self.members.items():
            if self._is_down(m):
                addr = (m.get('url') or '').split('://', 1)[-1] or f'{self.host}:{self.port}'
                return f'peer node {addr} is down'
        return None

    def _no_restricted_write(self, caller):
        if caller['restricted']:
            raise _Reply(403, 'Certificate is restricted')

    def _pools(self, call, caller, rest):
        target = call.query.get('target') or None
        if rest and len(rest) >= 2 and rest[1] == 'volumes':
            return self._volumes(call, caller, rest[0], rest[2:])
        with self.lock:
            if not rest:
                if call.method == 'POST':
                    self._no_restricted_write(caller)
                    return self._pool_post(call, target)
                if call.method != 'GET':
                    raise _Reply(405, 'method not allowed')
                if _recursion(call) == 0:
                    return _sync([f'/1.0/storage-pools/{p}' for p in self.pools])
                return _sync([self._pool_json(p, target, caller['restricted']) for p in self.pools.values()])
            pool = self.pools.get(rest[0])
            if pool is None:
                raise _Reply(404, 'Storage pool not found')
            if len(rest) == 1:
                if call.method == 'GET':
                    doc = self._pool_json(pool, target, caller['restricted'])
                    return _sync(doc, headers={'ETag': '"%s"' % _etag_of(
                        [pool['name'], pool['driver'], pool['description'], doc['config']])})
                if call.method == 'DELETE':
                    self._no_restricted_write(caller)
                    return self._pool_delete(pool)
                raise _Reply(405, 'method not allowed')
            if rest[1:] == ['resources'] and call.method == 'GET':
                target = target or self.server_name
                m = self.members.get(target)
                used, total = (m['_pools'].get(rest[0], (0, 0)) if m else (20 * GIB, 100 * GIB))
                return _sync({'space': {'used': used, 'total': total}, 'inodes': {'used': 1000, 'total': 0}})
        raise _Reply(404, 'not found')

    def _pool_post(self, call, target):
        body = _body(call)
        name, driver = str(body.get('name') or ''), str(body.get('driver') or '')
        cfg = {str(k): str(v) for k, v in (body.get('config') or {}).items()}
        if not name:
            raise _Reply(400, 'No name provided')
        problem = _api_name_problem(name)
        if problem:
            raise _Reply(400, f'Invalid storage pool name: {problem}')
        if not driver:
            raise _Reply(400, 'No driver provided')
        location = {'Location': f'/1.0/storage-pools/{name}'}
        if target:
            if not self.clustered:
                raise _Reply(400, 'Target only allowed when clustered')
            for k in cfg:
                if k not in POOL_MEMBER_KEYS:
                    raise _Reply(500, f'Config key "{k}" may not be used as member-specific key')
            if body.get('description'):
                raise _Reply(400, 'The storage pool description cannot be set for a specific member')
            if target not in self.members:
                raise _Reply(404, 'Cluster member not found')
            pool = self.pools.get(name)
            if pool is not None:
                if pool['driver'] != driver:
                    raise _Reply(500, 'Storage pool already exists with a different driver')
                if pool['status'] != 'Pending':
                    raise _Reply(500, 'Storage pool is not in pending state')
            else:
                pool = self.add_pool(name, driver=driver, status='Pending', config={}, members=())
            if target in pool['_members']:
                raise _Reply(400, f'The storage pool already defined on member "{target}"')
            pool['_members'][target] = {'state': 'Pending', 'config': cfg}
            return _sync(None, status=201, headers=location)
        pool = self.pools.get(name)
        if not self.clustered or (len(self.members) <= 1 and pool is None):
            if pool is not None:
                raise _Reply(409, f'Storage pool "{name}" already exists')
            pool = self.add_pool(name, driver=driver, status='Created', config=cfg,
                                 members=None if not self.clustered else list(self.members),
                                 description=str(body.get('description') or ''))
            self.lifecycle('storage-pool-created', f'/1.0/storage-pools/{name}', caller_fp=call.fingerprint)
            return _sync(None, status=201, headers=location)
        for k in cfg:
            if k in POOL_MEMBER_KEYS:
                raise _Reply(500, f'Config key "{k}" is cluster member specific')
        if pool is not None:
            if pool['status'] == 'Created':
                raise _Reply(500, 'The storage pool is already created')
            if driver != pool['driver']:
                raise _Reply(500, f'Requested storage pool driver "{driver}" doesn\'t match driver in existing '
                                  f'database record "{pool["driver"]}"')
        if pool is None:
            raise _Reply(500, 'Pool not pending on any node (use --target <node> first)')
        if pool['status'] == 'Errored':
            if cfg:
                raise _Reply(500, 'Storage pool already partially created. Please do not specify any global '
                                  'config when re-running create')
        else:
            missing = [m for m in self.members if m not in pool['_members']]
            if missing:
                raise _Reply(500, f'Pool not defined on nodes: {", ".join(missing)}')
            pool['config'] = cfg
            pool['description'] = str(body.get('description') or '')
        pool['status'] = 'Errored'
        down = self._peer_down()
        if down:
            raise _Reply(500, down)
        for m, row in pool['_members'].items():
            if row['state'] == 'Created':
                continue
            if m in self.pool_failures:
                raise _Reply(500, self.pool_failures[m])
            row['state'] = 'Created'
        pool['status'] = 'Created'
        self.lifecycle('storage-pool-created', f'/1.0/storage-pools/{name}', caller_fp=call.fingerprint)
        return _sync(None, status=201, headers=location)

    def _pool_delete(self, pool):
        name = pool['name']
        used = [u for u in self._pool_used_by(name) if '/volumes/custom/' not in u]
        if used:
            raise _Reply(400, 'The storage pool is currently in use')
        for (p, proj, vname, _), _v in self.volumes.items():
            if p == name:
                raise _Reply(500, f'Volume "{vname}" of type "custom" in project "{proj}" still exists in '
                                  f'storage pool "{name}"')
        down = self._peer_down() if self.clustered else None
        if down:
            raise _Reply(500, down)
        self.pools.pop(name, None)
        self.lifecycle('storage-pool-deleted', f'/1.0/storage-pools/{name}')
        return _sync({})

    # -- volumes ---------------------------------------------------------------

    def _volume_location(self, pool, location=None):
        p = self.pools.get(pool) or {}
        if not self.clustered:
            return 'none'
        if p.get('driver') in REMOTE_DRIVERS:
            return ''
        return location or self.self_member

    def _volume_used_by(self, vol):
        out = []
        local = vol.get('location') not in (None, '', 'none')
        for inst in self.instances.values():
            if self._volume_project(inst['project']) != vol['project']:
                continue
            if local and inst['location'] != vol['location']:
                # a volume of a pool of its own per member is one of that member's guests
                continue
            _, devs = self._expanded(inst)
            if any(d.get('type') == 'disk' and d.get('pool') == vol['_pool'] and d.get('source') == vol['name']
                   for d in devs.values()):
                out.append(_inst_url(inst))
        return out

    def _volume_json(self, vol):
        d = _public(vol)
        d['used_by'] = self._volume_used_by(vol)
        return d

    def _instance_volumes(self, pool):
        out = []
        for inst in self.instances.values():
            _, devs = self._expanded(inst)
            root = next((d for d in devs.values() if d.get('type') == 'disk' and d.get('path') == '/'), None)
            if root is None or root.get('pool') != pool:
                continue
            out.append({'name': inst['name'], 'type': inst['type'],
                        'content_type': 'block' if inst['type'] == 'virtual-machine' else 'filesystem',
                        'config': {}, 'description': '', 'location': inst['location'],
                        'project': inst['project'], 'created_at': inst['created_at'],
                        'used_by': [_inst_url(inst)]})
        return out

    def _find_volume(self, pool, project, name, target=None):
        hits = [v for (p, proj, n, loc), v in self.volumes.items()
                if p == pool and proj == project and n == name and (not target or loc in (target, ''))]
        if not hits:
            raise _Reply(404, 'Storage volume not found')
        return hits[0]

    def _volumes(self, call, caller, pool_name, rest):
        if len(rest) <= 1 and call.method == 'GET':
            # a list: GetPermissionChecker, as the instances (phase 3b)
            asked, seen = self._list_scope(call, caller, inherit=True)
            return self._volume_list(call, pool_name, rest[0] if rest else None, asked, seen)
        project = self._project(call, caller)
        target = call.query.get('target') or None
        with self.lock:
            pool = self.pools.get(pool_name)
            if pool is None:
                raise _Reply(404, 'Storage pool not found')
        vtype = rest[0] if rest else None
        if vtype is not None and vtype not in ('custom', 'container', 'virtual-machine', 'image'):
            raise _Reply(400, f'Invalid storage volume type "{vtype}"')
        if len(rest) <= 1:
            if call.method == 'POST':
                if project is None:
                    raise _Reply(400, 'all-projects is only for listing')
                return self._volume_post(call, pool, self._volume_project(project), vtype)
            raise _Reply(405, 'method not allowed')
        if project is None:
            raise _Reply(400, 'all-projects is only for listing')
        store = self._volume_project(project)
        name = rest[1]
        if vtype != 'custom':
            with self.lock:
                hits = [v for v in self._instance_volumes(pool_name) if v['name'] == name and v['type'] == vtype
                        and v['project'] == project]
            if not hits:
                raise _Reply(404, 'Storage volume not found')
            if call.method == 'GET':
                return _sync(hits[0])
            raise _Reply(400, f'Storage volumes of type "{vtype}" cannot be deleted with the storage API')
        with self.lock:
            vol = self._find_volume(pool_name, store, name, target)
            tag = _etag_of([vol['name'], vol['type'], vol['config']])
            if call.method == 'GET' and len(rest) == 2:
                return _sync(self._volume_json(vol), headers={'ETag': f'"{tag}"'})
            if call.method in ('PUT', 'PATCH') and len(rest) == 2:
                match = (call.headers.get('If-Match') or '').strip('"')
                if match and match != tag:
                    raise _Reply(412, f'ETag doesn\'t match: {tag} vs {match}')
                body = _body(call)
                new = dict(vol['config']) if call.method == 'PATCH' else {}
                new.update({str(k): str(v) for k, v in (body.get('config') or {}).items()})
                old_size, new_size = _bytes(vol['config'].get('size')), _bytes(new.get('size'))
                if vol['content_type'] == 'block' and old_size and new_size and new_size < old_size:
                    raise _Reply(500, 'Block volumes cannot be shrunk: Cannot be shrunk')
                users = self._volume_used_by(vol)
                if vol['content_type'] == 'block' and new_size and new_size != old_size and any(
                        i['status'] in ('Running', 'Frozen') and _inst_url(i) in users for i in self.instances.values()):
                    # lab (7.0.2): no new size for a block volume a running VM has
                    raise _Reply(500, 'In use')
                vol['config'] = {k: v for k, v in new.items() if v != ''}
                if 'description' in body:
                    vol['description'] = str(body.get('description') or '')
                return _sync({})
            if call.method == 'DELETE' and len(rest) == 2:
                if self._volume_used_by(vol):
                    raise _Reply(400, 'The storage volume is still in use')
                self.volumes.pop((pool_name, vol['project'], vol['name'], vol['location']), None)
                self.lifecycle('storage-volume-deleted', f'/1.0/storage-pools/{pool_name}/volumes/custom/{name}',
                               project=vol['project'], caller_fp=call.fingerprint)
                return _sync({})
        raise _Reply(405, 'method not allowed')

    def _volume_list(self, call, pool_name, vtype, asked, seen):
        with self.lock:
            if pool_name not in self.pools:
                raise _Reply(404, 'Storage pool not found')
        if vtype is not None and vtype not in ('custom', 'container', 'virtual-machine', 'image'):
            raise _Reply(400, f'Invalid storage volume type "{vtype}"')
        if not seen:
            return _sync([])
        with self.lock:
            stores = None if asked is None else self._volume_project(asked)
            rows = [self._volume_json(v) for (p, proj, _, _), v in self.volumes.items()
                    if p == pool_name and (proj in seen if stores is None else proj == stores)]
            rows += [v for v in self._instance_volumes(pool_name)
                     if (v['project'] in seen if asked is None else v['project'] == asked)]
            if vtype:
                rows = [v for v in rows if v['type'] == vtype]
            if _recursion(call) == 0:
                return _sync([f'/1.0/storage-pools/{pool_name}/volumes/{v["type"]}/{v["name"]}' +
                              (f'?project={v["project"]}' if v['project'] != 'default' else '') for v in rows])
            return _sync(rows)

    def _volume_post(self, call, pool, store, vtype):
        body = _body(call)
        name = str(body.get('name') or '')
        problem = _api_name_problem(name)
        if problem:
            raise _Reply(400, f'Invalid storage volume name: {problem}')
        ctype = body.get('content_type') or 'filesystem'
        if ctype not in ('filesystem', 'block', 'iso'):
            raise _Reply(400, f'Invalid volume content type "{ctype}"')
        vt = vtype or body.get('type') or 'custom'
        if vt != 'custom':
            raise _Reply(400, f'Currently not allowed to create storage volumes of type "{vt}"')
        loc = self._volume_location(pool['name'], call.query.get('target'))
        with self.lock:
            if any(p == pool['name'] and proj == store and n == name and l == loc
                   for (p, proj, n, l) in self.volumes):
                raise _Reply(409, 'Volume by that name already exists')
            # AllowVolumeCreation: the limits of the project the volume lands in (phase 3b)
            limit = self._limit_problem(store, 'volume creation', volume={
                'name': name, '_pool': pool['name'], 'project': store,
                'config': {str(k): str(v) for k, v in (body.get('config') or {}).items()}})
            if limit:
                raise _Reply(500, limit)
            self.add_volume(pool['name'], name, project=store, content_type=ctype,
                            config={str(k): str(v) for k, v in (body.get('config') or {}).items()},
                            location=loc, description=str(body.get('description') or ''))
        self.lifecycle('storage-volume-created', f'/1.0/storage-pools/{pool["name"]}/volumes/custom/{name}',
                       project=store, caller_fp=call.fingerprint)
        return _sync({})

    # -- ISO import (the body streams, it is never kept) --------------------------

    _IMPORT_RE = re.compile(r'^/1\.0/storage-pools/([^/]+)/volumes(?:/custom)?$')

    def is_volume_import(self, method, path, headers):
        return (method == 'POST' and bool(self._IMPORT_RE.match(path))
                and str(headers.get('Content-Type') or '').startswith('application/octet-stream'))

    def iso_import(self, handler, call):
        """POST of an ISO: refusals before the body is read, then the whole body (hashed and
        counted; Call.body keeps its first upload_keep bytes only), then the 202. A fault
        answers once the body is in, as Incus answers once it has spooled it."""
        fault = self._fault_for(call)
        if fault is None or fault.kind == 'lost':
            try:
                caller = self._need_trust(call)
                project = self._project(call, caller)
                if project is None:
                    raise _Reply(400, 'all-projects is only for listing')
                pool_name = self._IMPORT_RE.match(call.path).group(1)
                with self.lock:
                    pool = self.pools.get(pool_name)
                if pool is None:
                    raise _Reply(404, 'Storage pool not found')
                if call.headers.get('X-Incus-type') != 'iso':
                    raise _Reply(400, 'the fake does not speak volume backup import')
                name = call.headers.get('X-Incus-name') or ''
                if not name:
                    raise _Reply(400, 'Missing volume name')
                problem = _api_name_problem(name)
                if problem:
                    raise _Reply(400, f'Invalid volume name: {problem}')
            except _Reply as r:
                handler.close_connection = True
                return handler._write(*_error(r.status, r.message))
        else:
            project = call.query.get('project') or 'default'
            pool_name = self._IMPORT_RE.match(call.path).group(1)
            name = call.headers.get('X-Incus-name') or ''
        store = self._volume_project(project)
        length = int(call.headers.get('Content-Length') or 0)
        rec = {'pool': pool_name, 'project': store, 'name': name, 'content_length': length, 'bytes': 0,
               'sha256': None, 'complete': False, 'cut': False}
        self.uploads.append(rec)
        cut, self._cut_after = self._cut_after, None
        digest, kept = hashlib.sha256(), bytearray()
        left = length
        while left > 0:
            piece = handler.rfile.read(min(65536, left))
            if not piece:
                break
            digest.update(piece)
            if len(kept) < self.upload_keep:
                kept += piece[:self.upload_keep - len(kept)]
            rec['bytes'] += len(piece)
            left -= len(piece)
            if cut is not None and rec['bytes'] >= cut:
                rec['cut'] = True
                call.body = bytes(kept)
                return handler._reset()
        call.body = bytes(kept)
        if left > 0:
            handler.close_connection = True
            return
        rec['sha256'] = digest.hexdigest()
        rec['complete'] = True
        if fault is not None and fault.kind != 'lost':
            return self._apply_fault(handler, fault)
        if rec['bytes'] > self.iso_max:
            return handler._write(*_error(500, 'Quota exceeded'))
        # the member of ?target, as _volume_post: Incus forwards the import there
        loc = self._volume_location(pool_name, call.query.get('target'))
        size = rec['bytes']

        def created():
            with self.lock:
                if any(p == pool_name and proj == store and n == name and l == loc for (p, proj, n, l) in self.volumes):
                    raise ValueError('Failed creating custom volume from ISO: Cannot create volume, already exists '
                                     'on target storage')
                self.add_volume(pool_name, name, project=store, content_type='iso', config={'size': str(size)},
                                location=loc)
            self.lifecycle('storage-volume-created', f'/1.0/storage-pools/{pool_name}/volumes/custom/{name}',
                           project=store, caller_fp=call.fingerprint)
        op = self._new_op(project, 'Creating storage volume',
                          {'storage_volumes': [f'/1.0/storage-pools/{pool_name}/volumes/custom/{name}']},
                          loc or self.self_member, created)
        if fault is not None:
            return handler._reset()
        handler._write(*_async(op))

    # -- networks --------------------------------------------------------------

    def _net_members(self, net):
        if net['_members'] is not None:
            return net['_members']
        return {m: {'state': net['status'], 'config': {}} for m in (list(self.members) if self.clustered else ['none'])}

    def _net_used_by(self, name):
        out = []
        for (proj, pname), prof in self.profiles.items():
            if any(d.get('type') == 'nic' and (d.get('network') == name or d.get('parent') == name)
                   for d in prof['devices'].values()):
                out.append(f'/1.0/profiles/{pname}' + (f'?project={proj}' if proj != 'default' else ''))
        for inst in self.instances.values():
            if any(d.get('type') == 'nic' and (d.get('network') == name or d.get('parent') == name)
                   for d in inst['devices'].values()):
                out.append(_inst_url(inst))
        return out

    def _net_json(self, net, target=None):
        d = _public(net)
        members = self._net_members(net)
        cfg = dict(net['config'])
        if target and net['managed']:
            cfg.update(members.get(target, {}).get('config') or {})
            d['status'] = (members.get(target) or {}).get('state', 'Unknown')
        elif self.clustered:
            cfg = {k: v for k, v in cfg.items() if not _member_net_key(k)}
        d['config'] = cfg
        d['locations'] = list(members) if net['managed'] else (list(self.members) or ['none'])
        d['used_by'] = self._net_used_by(net['name'])
        d['project'] = 'default'
        return d

    def _networks(self, call, caller, rest):
        target = call.query.get('target') or None
        with self.lock:
            if not rest:
                if call.method == 'POST':
                    self._no_restricted_write(caller)
                    return self._network_post(call, target)
                if call.method != 'GET':
                    raise _Reply(405, 'method not allowed')
                if _recursion(call) == 0:
                    return _sync([f'/1.0/networks/{n}' for n in self.networks])
                return _sync([self._net_json(n, target) for n in self.networks.values()])
            net = self.networks.get(rest[0])
            if call.method != 'GET' and (net is None or not net['managed']):
                raise _Reply(404, 'Failed loading network: Network not found')
            if net is None or len(rest) > 1:
                raise _Reply(404, 'Network not found')
            if call.method == 'GET':
                return _sync(self._net_json(net, target))
            if call.method == 'DELETE':
                self._no_restricted_write(caller)
                if self._net_used_by(net['name']):
                    raise _Reply(400, 'The network is currently in use')
                down = self._peer_down() if self.clustered else None
                if down:
                    raise _Reply(500, down)
                self.networks.pop(net['name'], None)
                self.lifecycle('network-deleted', f'/1.0/networks/{net["name"]}', caller_fp=call.fingerprint)
                return _sync({})
        raise _Reply(405, 'method not allowed')

    def _network_post(self, call, target):
        body = _body(call)
        name = str(body.get('name') or '')
        ntype = str(body.get('type') or 'bridge')
        cfg = {str(k): str(v) for k, v in (body.get('config') or {}).items()}
        if not name:
            raise _Reply(400, 'No name provided')
        if name == 'none':
            raise _Reply(400, "Invalid network name: 'none' is a reserved name")
        problem = _api_name_problem(name)
        if problem or len(name) > 15:
            raise _Reply(400, f'Invalid network name: {problem or "Network interface is too long"}')
        location = {'Location': f'/1.0/networks/{name}'}
        net = self.networks.get(name)
        if target:
            if not self.clustered:
                raise _Reply(400, 'Target only allowed when clustered')
            for k in cfg:
                if not _member_net_key(k):
                    raise _Reply(400, f'Config key "{k}" may not be used as member-specific key')
            if body.get('description'):
                raise _Reply(400, 'The network description cannot be set for a specific member')
            if target not in self.members:
                raise _Reply(404, 'Cluster member not found')
            if net is not None:
                if net['status'] != 'Pending':
                    raise _Reply(500, 'Network is not in pending state')
                if net['type'] != ntype:
                    raise _Reply(500, "Requested network type doesn't match type in existing database record")
            else:
                net = self.add_network(name, type=ntype, config={}, status='Pending', members=())
            if target in net['_members']:
                raise _Reply(409, f'Network "{name}" is already defined on member "{target}"')
            net['_members'][target] = {'state': 'Pending', 'config': cfg}
            return _sync(None, status=201, headers=location)
        if not self.clustered or (len(self.members) <= 1 and net is None):
            if net is not None:
                raise _Reply(409, f'Network "{name}" already exists')
            self.add_network(name, type=ntype, config=cfg, members=None if not self.clustered else list(self.members),
                             description=str(body.get('description') or ''))
            self.lifecycle('network-created', f'/1.0/networks/{name}', caller_fp=call.fingerprint)
            return _sync(None, status=201, headers=location)
        for k in cfg:
            if _member_net_key(k):
                raise _Reply(500, f'Config key "{k}" is cluster member specific')
        if net is None:
            raise _Reply(500, 'Network not pending on any node (use --target <node> first)')
        if net['status'] == 'Created':
            raise _Reply(500, 'The network is already created')
        if net['type'] != ntype:
            raise _Reply(500, f'Requested network type "{ntype}" doesn\'t match type in existing database record '
                              f'"{net["type"]}"')
        if net['status'] == 'Errored':
            if cfg:
                raise _Reply(500, 'Network already partially created. Please do not specify any global config '
                                  'when re-running create')
        else:
            missing = [m for m in self.members if m not in net['_members']]
            if missing:
                raise _Reply(500, f'Network not defined on nodes: {", ".join(missing)}')
            net['config'] = cfg
            net['description'] = str(body.get('description') or '')
        net['status'] = 'Errored'
        down = self._peer_down()
        if down:
            raise _Reply(500, down)
        for m, row in net['_members'].items():
            if row['state'] == 'Created':
                continue
            if m in self.network_failures:
                raise _Reply(500, self.network_failures[m])
            row['state'] = 'Created'
        net['status'] = 'Created'
        self.lifecycle('network-created', f'/1.0/networks/{name}', caller_fp=call.fingerprint)
        return _sync(None, status=201, headers=location)

    # -- resources ----------------------------------------------------------------

    def _resources(self, call, caller, rest):
        if rest or call.method != 'GET':
            raise _Reply(404, 'not found')
        target = call.query.get('target') or (self.server_name if self.clustered else None)
        m = self.members.get(target) if target else None
        if self.clustered and m is None:
            raise _Reply(404, 'Cluster member not found')
        if self._is_down(m):
            raise _Reply(500, f'Failed to connect to cluster member "{target}"')
        cpus = m['_cpus'] if m else 8
        mem = m['_memory'] if m else 32 * GIB
        disks = [dict(d, partitions=[dict(p) for p in d['partitions']]) for d in (m.get('_disks') if m else None)
                 or self._root_disks()]
        return _sync({'cpu': {'architecture': 'x86_64', 'total': cpus, 'sockets': [{
            'socket': 0, 'name': 'Fake CPU', 'vendor': 'GenuineIntel',
            'cores': [{'core': c, 'threads': [{'id': c, 'thread': 0, 'online': True}]} for c in range(cpus)]}]},
            'memory': {'total': mem, 'used': mem // 4, 'free': mem - mem // 4},
            'storage': {'disks': disks, 'total': len(disks)}})

    def _root_disks(self):
        return [{'id': 'sda', 'device': '8:0', 'model': 'QEMU HARDDISK', 'type': 'scsi', 'read_only': False,
                 'size': 24 * GIB, 'removable': False, 'numa_node': 0, 'device_path': 'pci-0000:00:05.0-scsi-0:0:0:0',
                 'block_size': 512, 'firmware_version': '2.5+', 'rpm': 1, 'serial': 'drive-scsi0',
                 'device_id': 'scsi-0QEMU_QEMU_HARDDISK_drive-scsi0',
                 'partitions': [{'id': 'sda1', 'device': '8:1', 'read_only': False, 'size': 24 * GIB - (128 << 20),
                                 'partition': 1}]}]
