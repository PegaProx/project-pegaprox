"""Moves, the state of a cluster member (evacuate, restore) and the backups of an instance for
the Incus protocol fake (tests/_incus_fake.py), phase 3a. Import IncusFake from _incus_fake,
not this module's mixin. The SSH side of a member is tests/_incus_ssh_fake.py.

    fake.add_backup('web1')                        # a backup made behind PegaProx's back
    fake.fail_move('vm1', err='...')               # the next move of vm1 fails with err
    fake.evacuate_member('incus-2')                # `incus cluster evacuate incus-2`, at once
    blob = backup_tarball('imp1', config={...})    # the bytes the import takes

Seeding, and what the CLI does behind PegaProx's back (each at once, no operation):
  add_backup(name, backup=None, project, expires_at, instance_only, optimized, size)
  evacuate_member(name, mode=None), restore_member(name, mode=None)
                                     return the per-guest failures ('project/name: text')
  member_down(name), member_up(name, rebooted=True)
                                     a member that stops answering and comes back (the SSH
                                     fake's reboot and `systemctl stop incus` use them)
  tick()                             the background tasks of Incus: expired backups go
Knobs: fail_move(name, project, err, times), criu (a running container moves live only
with it), backup_size, cut_next_export(after), stall_next_export(after, seconds),
import_uuid ('duplicate' default, 'refuse', 'new'), import_uuid_error, cut_upload_after(n)
(the store's knob, the import honours it), wall (the wall clock of the backup expiry).
Records: moves, exports, backup_uploads.

What it speaks, read in lxc/incus v7.0.2 (the lab's version: cmd/incusd/instance_post.go,
api_cluster.go, api_cluster_evacuation.go, instance_backup.go, backup.go, instances_post.go
createFromBackup, api_internal.go), MK Dec 2026. Where the lab has not shown it yet, L1 of
phase 3a decides; the texts marked (fake) are no Incus text:
  * move: POST /1.0/instances/<n>?target=M {migration: true, live}. 400 "Target only
    allowed when clustered"; source offline without target 400 "Can't perform action as
    server is currently offline"; refresh with live 400 "Refresh migration can't be used
    with a stateful migration"; a running instance without live 400 "Instance must be
    stopped for a stateless move to another cluster member" (live is dropped for a stopped
    one); an unknown member 404 'Cluster member "x" not found'; an offline one 400 "Target
    cluster member is offline"; the own member 400 "Requested target server is the same as
    current server"; any backup 400 "Instances with backups cannot be moved". An evacuated
    target is NOT refused: the create on the target is a cluster request
    (createFromMigration skips its evacuated check for those)
  * the move is a task "Migrating instance" on the source member, its progress in
    fs_progress (the filesystem volume) and block_progress (the disk of a VM), a live VM
    ends in live_migrate_instance_progress. A live move of a VM without migration.stateful
    fails "Instance move to destination failed on source: Failed migration on source: Live
    migration requires migration.stateful to be set to true" (seen on Incus 7.0.2), one of a running
    container without CRIU "Failed setting up instance migration on source: Unable to
    perform live container migration. CRIU isn't installed on the source server. ..." (lab).
    A disk on a local custom volume that is not `dependent` does not stop a cold move (seen on
    Incus 7.0.2, instancePost asks no CanMigrate): the instance moves, the volume stays on the old
    member, and a start on the new one fails 'Failed start validation for device "x": Failed
    loading custom volume: Storage volume not found'. A dependent one moves with the
    instance; a live move with such a disk still fails (text (fake)). Location changes,
    volatile.uuid and the power state stay (a cold move stays stopped), instance-migrated
    follows
  * member state: POST /1.0/cluster/members/<n>/state {action, mode}, an operation with
    project "" ("Evacuating cluster member", "Restoring cluster member") on that member; an
    operation without project shows in the list of every project. The status runs
    Evacuating, then Evacuated (Restoring, then Online), message "Unavailable due to
    maintenance"; a second evacuate while it runs fails "Cluster member is already in
    requested state". Modes: validate.IsOneOf of cluster.evacuate; a cluster of one member
    takes auto as stop and refuses the others; restore takes "" or skip, else 400 'Invalid
    restore mode "x"'. A restore on an Online member is not refused (v7.0.2 sets Restoring
    from Created without a check)
  * evacuation per guest (evacuateInstancesFunc): cluster.evacuate, else auto
    (canMigrate: "stop" when a device cannot move, "live-migrate" for a VM with
    migration.stateful, else "migrate"), an explicit mode wins. Not live: a running guest is
    stopped first and marked volatile.last_state.power=RUNNING, the stop modes end there.
    No candidate member (Online, same architecture): it is stopped in place and the
    operation still succeeds. A cold move starts it on the target when it ran or autostarts.
    volatile.evacuate.origin is set once. A guest that fails is collected, the operation
    fails "Failed to evacuate instances:\n - project/name: text" and the member goes back
    to Online; what moved stays moved. cluster-member-evacuated at the end
  * restore: guests on the member with last_state RUNNING start; those elsewhere with
    volatile.evacuate.origin = member move back through the move API (so a backup refuses
    them: "Migration API failure: Instances with backups cannot be moved"), stopped first
    unless live, started again when they ran, the origin key dropped. Failures as above
    ("Failed to restore instances"), the member goes back to Evacuated.
    cluster-member-restored at the end
  * backups: GET .../backups (recursion 0: /1.0/instances/<n>/backups/<b>, no project in
    them; 1: {name, created_at, expires_at, instance_only, optimized_storage}, no size).
    POST: restricted.backups=block 500 'Project "p" doesn't allow for backup creation'
    (SmartError of a plain error, as the snapshot one the lab showed); name backup%d from
    the highest index on; "/" 400 'Invalid backup name: Name contains invalid character
    "/"' (lab, the rename too); a task "Backing
    up instance", a duplicate fails it 'Backup "web1/backup0" already exists'; expires_at
    zero ("0001-01-01T00:00:00Z") when not given; optimized_storage only on btrfs or zfs.
    GET one 404 "Instance backup not found"; DELETE a task "Removing instance backup";
    POST {name} a task "Renaming instance backup". Accept: application/octet-stream on the
    POST is the direct backup: no name (400 "No backup name can be set when requesting a
    direct backup with Accept: application/octet-stream"), the tarball streams chunked,
    nothing is kept
  * export: GET .../backups/<b>/export streams the tarball, Content-Length, Content-Type
    application/octet-stream, Content-Disposition "inline;filename=" (the entry has no
    file name), instance-backup-retrieved. The fake's tarball is the magic line, one JSON
    line (name, type, config, devices, profiles, snapshots, pool, the uuid in
    config["volatile.uuid"]) and filler up to its size (backup_size)
  * import: POST /1.0/instances, Content-Type application/octet-stream. An evacuated
    member (Evacuating and Restoring too) 403 "Cluster member is evacuated" before the body;
    the whole body is read, then a body that is no archive at all 500 "Unsupported
    compression" (lab), a gzip or tar the fake does not know 400 'Backup is missing at
    "backup/index.yaml"', X-Incus-name checked as a hostname, X-Incus-config "k=v k=v" and
    X-Incus-devices "dev,k=v" parsed (400 on a bad one), X-Incus-pool or the backup's pool
    (a missing one named by the header 500 "Storage pool not found: ..."). ?target is not
    read: it lands on the member that got the request (self_member). A task "Restoring
    backup"; the instance is there once it succeeds, stopped, with the config of the backup
    (volatile keys and so the uuid included: import_uuid). A taken name fails it: on the
    same member "Create instance from backup: Cannot restore volume, already exists on
    target", on another 'Failed importing backup: Entry for instance "x" already exists in
    the database'
Not in the fake: pool and project moves, refresh migration, cluster groups, a backup
target (S3), the internal operations of a move on the target member, the networks an
evacuation takes down on its member (lab: incusbr0 is gone until the restore).
"""
import datetime
import hashlib
import json
import re
import socket
import uuid
from urllib.parse import quote, unquote

from OpenSSL import SSL

from _incus_fake_store import REMOTE_DRIVERS
from _incus_fake_ws import _Reply, _async, _body, _byte_size, _error, _inst_url, _int, _recursion, _rfc3339, _sync

EVACUATE_MODES = ('auto', 'migrate', 'live-migrate', 'refresh-migrate', 'stop', 'stateful-stop', 'force-stop')
MAINTENANCE = ('Evacuated', 'Evacuating', 'Restoring')
NO_EXPIRY = '0001-01-01T00:00:00Z'
BACKUP_MAGIC = b'INCUS-FAKE-BACKUP 1\n'
BACKUP_HEADER_MAX = 1 << 20
SPECIAL_DISKS = ('cloud-init:config', 'agent:config', 'tmpfs:', 'tmpfs-overlay:')
# gzip, bzip2, xz, zstd, squashfs: what an import reads as an archive at all
_ARCHIVE_MAGIC = (b'\x1f\x8b', b'BZh', b'\xfd7zXZ', b'\x28\xb5\x2f\xfd', b'hsqs')
OPTIMIZED_DRIVERS = ('btrfs', 'zfs')
_HOSTNAME_RE = re.compile(r'^[\-a-zA-Z0-9]+$')
_EXPORT_RE = re.compile(r'^/1\.0/instances/([^/]+)/backups/([^/]+)/export$')
_BACKUPS_RE = re.compile(r'^/1\.0/instances/([^/]+)/backups$')


def is_true(value):
    # util.IsTrue
    return str(value or '').lower() in ('true', '1', 'yes', 'on')


def hostname_problem(name):
    """validate.IsHostname, the text Incus answers, None when the name passes."""
    if len(name) < 1 or len(name) > 63:
        return 'Name must be 1-63 characters long'
    if name.startswith('-'):
        return 'Name must not start with "-" character'
    if name.endswith('-'):
        return 'Name must not end with "-" character'
    if name.isdigit():
        return 'Name cannot be a number'
    if not _HOSTNAME_RE.match(name):
        return 'Name can only contain alphanumeric and hyphen characters'
    return None


def _go_q(text):
    # Go's %q for the texts here
    return json.dumps(str(text))


# ---------------------------------------------------------------------------
# the fake's tarball
# ---------------------------------------------------------------------------

class BackupStream:
    """A backup tarball as a stream (read(n)), made as it is read: the magic line, the JSON
    header line, then filler up to `size` bytes. Nothing of it is held but one block."""

    def __init__(self, header, size=None, seed=b''):
        self.prefix = BACKUP_MAGIC + json.dumps(header, sort_keys=True).encode() + b'\n'
        self.size = max(len(self.prefix), int(size if size is not None else len(self.prefix)))
        self._block = hashlib.sha256(bytes(seed) or self.prefix).digest() * 2048
        self.pos = 0

    def __len__(self):
        return self.size

    def chunk_at(self, pos, n):
        out = b''
        if pos < len(self.prefix):
            out = self.prefix[pos:pos + n]
            pos += len(out)
            n -= len(out)
        while n > 0 and pos < self.size:
            off = (pos - len(self.prefix)) % len(self._block)
            piece = self._block[off:off + min(n, self.size - pos)]
            out += piece
            pos += len(piece)
            n -= len(piece)
        return out

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        out = self.chunk_at(self.pos, min(n, 1 << 20))
        self.pos += len(out)
        return out

    def sha256(self):
        h = hashlib.sha256()
        pos = 0
        while pos < self.size:
            piece = self.chunk_at(pos, 1 << 20)
            h.update(piece)
            pos += len(piece)
        return h.hexdigest()


def backup_header(name, itype='container', config=None, devices=None, profiles=('default',), uuid_=None,
                  pool='local', backend='dir', snapshots=(), architecture='x86_64', optimized=False,
                  project='default', description=''):
    cfg = dict(config or {})
    cfg.setdefault('volatile.uuid', uuid_ or str(uuid.uuid4()))
    cfg.setdefault('volatile.uuid.generation', cfg['volatile.uuid'])
    return {'name': name, 'project': project, 'type': itype, 'architecture': architecture,
            'config': cfg, 'devices': {k: dict(v) for k, v in (devices or {}).items()},
            'profiles': list(profiles), 'description': description, 'snapshots': list(snapshots),
            'pool': pool, 'backend': backend, 'optimized': bool(optimized)}


def backup_tarball(name, itype='container', config=None, devices=None, size=None, **kw):
    """The bytes of a tarball the fake's import takes (see backup_header for **kw)."""
    s = BackupStream(backup_header(name, itype, config, devices, **kw), size)
    return s.chunk_at(0, s.size)


def parse_backup(data):
    """The header of a tarball of the fake, None for anything else."""
    data = bytes(data or b'')
    if not data.startswith(BACKUP_MAGIC):
        return None
    end = data.find(b'\n', len(BACKUP_MAGIC), len(BACKUP_MAGIC) + BACKUP_HEADER_MAX)
    if end < 0:
        return None
    try:
        doc = json.loads(data[len(BACKUP_MAGIC):end])
    except ValueError:
        return None
    return doc if isinstance(doc, dict) and isinstance(doc.get('config'), dict) else None


# ---------------------------------------------------------------------------
# the mixin
# ---------------------------------------------------------------------------

class OpsMixin:
    criu = False
    backup_size = 1 << 20
    import_uuid = 'duplicate'
    import_uuid_error = ('Failed importing backup: Failed creating instance record: an instance with '
                         'volatile.uuid "{uuid}" exists (fake)')

    heal_every = 60.0

    def _ops_init(self):
        self.moves = []
        self.exports = []
        self.backup_uploads = []
        self.heals = []                 # one row per "Healing cluster" operation made
        self._heal_plans = []
        self._down_seen = {}            # member -> first round that saw it down without member_down
        self._tasks_start = self._tasks_last = None
        self._in_tasks = False
        self._move_failures = {}        # (project, name) -> [err, times]
        self._export_cut = None
        self._export_stall = None
        self.wall = lambda: datetime.datetime.now(datetime.timezone.utc)

    @staticmethod
    def _power(inst, status, now):
        from _incus_fake import _set_status
        _set_status(inst, status, now)

    # -- knobs -------------------------------------------------------------------

    def fail_move(self, name, project='default', err='Instance move to destination failed: the fake was told to fail',
                  times=1):
        """The next `times` moves of the instance (direct, evacuation, restore) fail with err."""
        with self.lock:
            self._move_failures[(project, name)] = [err, times]

    def cut_next_export(self, after=None):
        """The next export breaks off (a FIN) after `after` bytes, half of it by default."""
        self._export_cut = -1 if after is None else int(after)

    def stall_next_export(self, after, seconds):
        """The next export sends `after` bytes, then nothing for `seconds`, then the rest."""
        self._export_stall = (int(after), float(seconds))

    # -- seeding and the CLI ------------------------------------------------------

    def _backup_record(self, inst, name, expires_at=None, instance_only=False, optimized=False, size=None):
        pool = (self._expanded(inst)[1].get('root') or {}).get('pool', '')
        driver = (self.pools.get(pool) or {}).get('driver', '')
        optimized = bool(optimized) and driver in OPTIMIZED_DRIVERS
        snaps = [] if instance_only else sorted(inst['_snapshots'])
        header = backup_header(inst['name'], inst['type'], config=inst['config'], devices=inst['devices'],
                               profiles=inst['profiles'], pool=pool, backend=driver, snapshots=snaps,
                               architecture=inst['architecture'], optimized=optimized,
                               project=inst['project'], description=inst.get('description', ''))
        created = _rfc3339()
        return {'name': name, 'created_at': created, 'expires_at': expires_at or NO_EXPIRY,
                'instance_only': bool(instance_only), 'optimized_storage': optimized,
                '_size': int(self.backup_size if size is None else size), '_header': header,
                '_seed': f'{inst["project"]}/{inst["name"]}/{name}/{created}'.encode(),
                '_member': inst['location']}

    def add_backup(self, name, backup=None, project='default', expires_at=None, instance_only=False,
                   optimized=False, size=None):
        inst = self.instance(name, project)
        with self.lock:
            backup = backup or self._next_backup_name(inst)
            rec = self._backup_record(inst, backup, expires_at, instance_only, optimized, size)
            inst['_backups'][backup] = rec
        self.lifecycle('instance-backup-created', _inst_url(inst, 'backups', backup), project, caller_fp='cli',
                       location=inst['location'])
        return rec

    def backup_stream(self, name, backup, project='default'):
        """The tarball the export of that backup sends, as a BackupStream."""
        rec = self.instance(name, project)['_backups'][backup]
        return BackupStream(rec['_header'], rec['_size'], rec['_seed'])

    def evacuate_member(self, name, mode=None):
        with self.lock:
            m = self.members[name]
            m['status'] = 'Evacuating'
            failures = self._evacuate_guests(name, mode or '', 'cli')
            m['status'] = 'Online' if failures else 'Evacuated'
            _member_message(m)
        if not failures:
            self.lifecycle('cluster-member-evacuated', f'/1.0/cluster/members/{quote(name, safe="")}',
                           caller_fp='cli', location=name)
        return failures

    def restore_member(self, name, mode=None):
        with self.lock:
            m = self.members[name]
            m['status'] = 'Restoring'
            try:
                failures = self._restore_guests(name, mode == 'skip', 'cli')
            except ValueError as e:
                # a guest of the member that does not start ends the restore, as over the API
                failures = [str(e)]
            m['status'] = 'Evacuated' if failures else 'Online'
            _member_message(m)
        if not failures:
            self.lifecycle('cluster-member-restored', f'/1.0/cluster/members/{quote(name, safe="")}',
                           caller_fp='cli', location=name)
        return failures

    @staticmethod
    def _is_down(m):
        """A member that does not answer: Offline, or one the healing set Evacuated while it
        is still down (Incus shows the state, the heartbeat is old all the same)."""
        return bool(m) and (m.get('status') == 'Offline' or (m.get('_down_at') is not None
                                                              and m.get('status') in MAINTENANCE))

    def member_down(self, name, pingable=False):
        """The member stops answering (Offline); what ran on it stops, last_state kept.
        pingable: its address still answers a ping, so the healing leaves it alone."""
        with self.lock:
            m = self.members[name]
            if '_was' in m:
                return
            m['_was'] = m['status']
            m['status'] = 'Offline'
            m['_down_at'] = self.now()
            m['_pingable'] = bool(pingable)
            _member_message(m)
            for inst in self.instances.values():
                if inst['location'] == name and inst['status'] in ('Running', 'Frozen'):
                    last = inst['config'].get('volatile.last_state.power', 'RUNNING')
                    self._power(inst, 'Stopped', self.now())
                    inst['config']['volatile.last_state.power'] = last

    def member_up(self, name, rebooted=True):
        """The member answers again as what it was; a rebooted one has uptime 0. An Online one
        starts what autostarts (an evacuated member starts nothing)."""
        with self.lock:
            m = self.members[name]
            m['status'] = m.pop('_was', m['status'] if m['status'] != 'Offline' else 'Online')
            m.pop('_down_at', None)
            m.pop('_pingable', None)
            _member_message(m)
            if rebooted:
                m['_boot_at'] = self.now()
            started = []
            if m['status'] == 'Online':
                for inst in self.instances.values():
                    if inst['location'] == name and inst['status'] == 'Stopped' and self._autostart(inst):
                        self._power(inst, 'Running', self.now())
                        started.append(inst)
        for inst in started:
            self.lifecycle('instance-started', _inst_url(inst), inst['project'], inst['name'], caller_fp='boot',
                           location=name)

    # -- what the leader runs every minute: healing and rebalance (MK Dec 2026, phase 3b) --------

    def plan_heal(self, outcome='success', err='', duration=None, hold=False):
        """plan_operation for the next "Healing cluster" operation."""
        from _incus_fake import OpPlan
        plan = OpPlan(outcome, err, duration, False, hold, None)
        with self.lock:
            self._heal_plans.append(plan)
        return plan

    def _leader(self):
        return next((n for n, m in self.members.items() if 'database-leader' in m.get('roles', ())),
                    next(iter(self.members), 'none'))

    def heal_threshold(self):
        """ClusterHealingThreshold in seconds: 0 is off, else at least the offline threshold."""
        n = _int(self.server_value('cluster.healing_threshold'), 0)
        return 0 if n <= 0 else max(n, _int(self.server_value('cluster.offline_threshold'), 20))

    def _cluster_tasks(self):
        """autoHealClusterTask and autoRebalanceClusterTask, once per heal_every on the clock."""
        if not self.clustered or self._in_tasks:
            return
        now = self.now()
        first = False
        with self.lock:
            if self._tasks_start is None or now < self._tasks_start:
                self._tasks_start = self._tasks_last = now      # the daemon's start (a test may set its clock)
                first = True
            elif now - self._tasks_last < self.heal_every:
                return
            self._tasks_last = now
            self._in_tasks = True
        try:
            self._heal_round(now)
            if not first:
                self._rebalance_round(now)      # task.SkipFirst
        finally:
            self._in_tasks = False

    def _heal_round(self, now):
        threshold = self.heal_threshold()
        if not threshold:
            return
        with self.lock:
            if any(o.description == 'Healing cluster' and o.status_code < 200 for o in self.operations.values()):
                return
            since = {}
            for n, m in self.members.items():
                if not self._is_down(m):
                    self._down_seen.pop(n, None)
                    continue
                # member_down says since when; a member seeded Offline is down from the first look on
                since[n] = m['_down_at'] if m.get('_down_at') is not None else self._down_seen.setdefault(n, now)
            down = [n for n, m in sorted(self.members.items())
                    if n in since and m['status'] != 'Evacuated' and not m.get('_pingable')
                    and now - since[n] >= threshold]
            if not down:
                return
            for n in down:
                self.members[n].setdefault('_down_at', since[n])
                self.members[n]['status'] = 'Evacuating'
                _member_message(self.members[n])

        def healed():
            with self.lock:
                for n in down:
                    failures = self._heal_guests(n)
                    if failures:
                        raise ValueError('Failed to evacuate instances:\n - ' + '\n - '.join(failures))
                    m = self.members[n]
                    m['status'] = 'Evacuated'
                    if '_was' in m:
                        m['_was'] = 'Evacuated'
                    _member_message(m)
            for n in down:
                self.lifecycle('cluster-member-healed', f'/1.0/cluster/members/{quote(n, safe="")}',
                               caller_fp='heal', location=self._leader())

        def undo():
            with self.lock:
                for n in down:
                    m = self.members[n]
                    if m['status'] == 'Evacuating':
                        m['status'] = 'Offline' if self._is_down(m) else 'Online'
                        _member_message(m)
        self.heals.append({'members': list(down), 'at': now})
        self._new_op('', 'Healing cluster', {}, self._leader(), healed, rollback=undo, plans=self._heal_plans)

    def _heal_one(self, inst, member):
        """evacuateInstancesFunc in mode heal with the migrate of healClusterMember: True when it moved."""
        action = self._evac_action(inst)
        if action in ('live-migrate', 'refresh-migrate'):
            action = 'migrate'
        if action != 'migrate':
            return False
        target = self._candidate(inst, member)
        if target is None:
            return False
        root = self.pools.get((self._expanded(inst)[1].get('root') or {}).get('pool') or '')
        if not inst['config'].get('volatile.evacuate.origin'):
            inst['config']['volatile.evacuate.origin'] = member
        if root is None or root.get('driver') not in REMOTE_DRIVERS:
            return False        # a local pool: nothing to heal
        start = self._autostart(inst)
        self._move_now(inst, target, caller_fp='heal')
        if start:
            self._evac_start(inst, 'heal')
        return True

    def _heal_guests(self, member):
        failures = []
        for inst in sorted((i for i in self.instances.values() if i['location'] == member),
                           key=lambda i: (i['project'], i['name'])):
            try:
                self._heal_one(inst, member)
            except ValueError as e:
                failures.append(f'{inst["project"]}/{inst["name"]}: {e}')
        return sorted(failures)

    def _member_score(self, m):
        # calculateScore from the member state: memory used / total and load1 / cpus (fake)
        st = self._member_state(m)['sysinfo']
        mem = (st['total_ram'] - st['free_ram']) * 100 / max(1, st['total_ram'])
        cpu = st['load_averages'][0] * 100 / max(1, m.get('_cpus') or 1)
        return int((int(mem) + int(cpu)) / 2)

    def _rebalance_round(self, now):
        interval = _int(self.server_value('cluster.rebalance.interval'), 0)
        if interval <= 0 or int(round((now - self._tasks_start) / 60.0)) % interval:
            return
        threshold = _int(self.server_value('cluster.rebalance.threshold'), 20)
        batch = _int(self.server_value('cluster.rebalance.batch'), 1)
        cooldown = self.server_value('cluster.rebalance.cooldown') or '6H'
        wall = int(self.wall().timestamp())
        with self.lock:
            online = [(self._member_score(m), n) for n, m in self.members.items() if m['status'] == 'Online']
            if len(online) < 2:
                return
            online.sort(reverse=True)
            (top, busy), (low, idle) = online[0], online[-1]
            if top == 0 or int((top - low) / top * 100) < threshold:
                return
            moved = 0
            for inst in sorted((i for i in self.instances.values() if i['location'] == busy),
                               key=lambda i: (i['project'], i['name'])):
                if moved >= batch:
                    break
                if inst['status'] != 'Running' or self._evac_action(inst) != 'live-migrate':
                    continue
                last = _int(inst['config'].get('volatile.rebalance.last_move'), 0)
                if last and wall < last + _expiry_seconds(cooldown):
                    continue
                try:
                    self._move_now(inst, idle, live=True, caller_fp='rebalance')
                except ValueError:
                    continue
                inst['config']['volatile.rebalance.last_move'] = str(wall)
                moved += 1

    def tick(self):
        """One round of what Incus runs on its own: operations end, expired backups go."""
        self._tick()
        now = self.wall()
        gone = []
        with self.lock:
            for inst in self.instances.values():
                for b, rec in list(inst['_backups'].items()):
                    when = _parse_time(rec['expires_at'])
                    if when.year > 1 and when <= now:
                        inst['_backups'].pop(b)
                        gone.append((inst, b))
        for inst, b in gone:
            self.lifecycle('instance-backup-deleted', _inst_url(inst, 'backups', b), inst['project'],
                           caller_fp='expiry', location=inst['location'])
        return [f'{i["name"]}/{b}' for i, b in gone]

    # -- moves --------------------------------------------------------------------

    def _expanded_true(self, inst, key):
        return is_true(self._expanded(inst)[0].get(key))

    def _autostart(self, inst):
        # instanceShouldAutoStart
        cfg = self._expanded(inst)[0]
        auto = cfg.get('boot.autostart', '')
        return is_true(auto) or (auto in ('', 'last-state') and cfg.get('volatile.last_state.power') == 'RUNNING')

    def _move_refusal(self, inst, target, live, refresh=False, caller=None):
        """(status, text) instancePost answers a move of inst to target with, None when it
        takes it. live: the live flag as sent; caller: the certificate that sent it (None for
        Incus itself: an evacuation, a restore, the healing)."""
        if target and not self.clustered:
            return 400, 'Target only allowed when clustered'
        src = self.members.get(inst['location']) if self.clustered else None
        if not target and self._is_down(src):
            return 400, "Can't perform action as server is currently offline"
        if refresh and live:
            return 400, "Refresh migration can't be used with a stateful migration"
        running = inst['status'] in ('Running', 'Frozen')
        if running and target and target != inst['location'] and not live and not refresh:
            return 400, 'Instance must be stopped for a stateless move to another cluster member'
        if not target:
            return 400, 'the fake does not speak a migration without a target (fake)'
        refused = self.target_refusal(caller, inst['project'], target)
        if refused:
            return refused
        if target.startswith('@'):
            return 400, 'the fake does not speak a cluster group as target (fake)'
        m = self.members.get(target)
        if m is None:
            return 404, f'Cluster member {_go_q(target)} not found'
        if self._is_down(m):
            return 400, 'Target cluster member is offline'
        if target == inst['location']:
            return 400, 'Requested target server is the same as current server'
        if inst.get('_backups'):
            return 400, 'Instances with backups cannot be moved'
        return None

    def _local_volume(self, inst, d):
        pool = self.pools.get(d.get('pool') or '')
        if pool is None:
            return None, None
        store = self._volume_project(inst['project'])
        name = str(d.get('source') or '').split('/')[0]
        vol = next((v for (p, proj, n, loc), v in self.volumes.items()
                    if p == pool['name'] and proj == store and n == name
                    and loc in (inst['location'], '', 'none')), None)
        return pool, vol

    def _stranded_disk(self, inst):
        """The name of a disk whose custom volume is on another member than the instance (a
        cold move left it behind), None when there is none. The start fails on it (lab)."""
        store = self._volume_project(inst['project'])
        for k, d in sorted(self._expanded(inst)[1].items()):
            if d.get('type') != 'disk' or d.get('path') == '/' or d.get('source') in SPECIAL_DISKS:
                continue
            pool, vol = self._local_volume(inst, d)
            name = str(d.get('source') or '').split('/')[0]
            if pool is not None and vol is None and any(p == pool['name'] and proj == store and n == name
                                                        for (p, proj, n, loc) in self.volumes):
                return k
        return None

    def _disk_follows(self, inst, d):
        """Whether a disk that is no root disk goes along with a move (disk.CanMigrate)."""
        pool = self.pools.get(d.get('pool') or '')
        if pool is not None and pool.get('driver') in REMOTE_DRIVERS:
            return True
        if d.get('source') in SPECIAL_DISKS:
            return True
        pool, vol = self._local_volume(inst, d)
        if vol is None:
            return False
        if not is_true(d.get('dependent')) and not is_true((vol.get('config') or {}).get('migration.follow_instance')):
            return False
        stateful = inst['type'] == 'virtual-machine' and self._expanded_true(inst, 'migration.stateful')
        return not (stateful and vol.get('content_type') == 'filesystem')

    def _device_moves(self, inst, d):
        t = d.get('type')
        if t == 'disk':
            return d.get('path') == '/' or self._disk_follows(inst, d)
        if t == 'nic':
            if d.get('network'):
                net = self.networks.get(d['network'])
                return net is not None and bool(net.get('managed')) and net.get('type') in ('bridge', 'macvlan', 'ovn')
            return d.get('nictype') == 'ovn'
        return t in ('tpm', 'none')

    def _evac_action(self, inst):
        """inst.CanMigrate(): cluster.evacuate, else what auto decides."""
        cfg, devs = self._expanded(inst)
        action = cfg.get('cluster.evacuate') or 'auto'
        if action != 'auto':
            return action
        for _, d in sorted(devs.items()):
            if not self._device_moves(inst, d):
                return 'stop'
        if inst['type'] == 'virtual-machine' and is_true(cfg.get('migration.stateful')):
            return 'live-migrate'
        return 'migrate'

    def _move_now(self, inst, target, live=False, refresh=False, caller_fp=None):
        """migrateInstance at once: raises ValueError with the text the move fails with."""
        key = (inst['project'], inst['name'])
        planned = self._move_failures.get(key)
        if planned:
            planned[1] -= 1
            if planned[1] <= 0:
                self._move_failures.pop(key, None)
            raise ValueError(planned[0])
        src = inst['location']
        if live and inst['type'] == 'virtual-machine' and not self._expanded_true(inst, 'migration.stateful'):
            raise ValueError('Instance move to destination failed on source: Failed migration on source: Live '
                             'migration requires migration.stateful to be set to true')
        if live and inst['type'] == 'container' and not self.criu:
            raise ValueError('Failed setting up instance migration on source: Unable to perform live container '
                             'migration. CRIU isn\'t installed on the source server. To migrate the container, '
                             'stop the container before migration or install CRIU on the source server')
        _, devs = self._expanded(inst)
        root_pool = self.pools.get((devs.get('root') or {}).get('pool') or '') or {}
        src_m = self.members.get(src) or {}
        if self._is_down(src_m) and root_pool.get('driver') not in REMOTE_DRIVERS:
            raise ValueError(f'Failed to connect to cluster member {_go_q(src)} (fake)')
        following = []
        for k, d in sorted(devs.items()):
            if d.get('type') != 'disk' or d.get('path') == '/':
                continue
            if not self._disk_follows(inst, d):
                if not live:
                    # a cold move asks no CanMigrate: the volume stays, the start on target fails (lab)
                    continue
                raise ValueError(f'Instance move to destination failed: Invalid devices: Device validation failed '
                                 f'for {_go_q(k)}: Failed loading custom volume: Storage volume not found (fake)')
            _, vol = self._local_volume(inst, d)
            if vol is not None and vol.get('location') not in ('', 'none', None):
                following.append(vol)
        inst['location'] = target
        for vol in following:
            old = next((k for k, v in self.volumes.items() if v is vol), None)
            if old is not None:
                self.volumes.pop(old)
                vol['location'] = target
                self.volumes[(old[0], old[1], old[2], target)] = vol
        self.moves.append({'project': inst['project'], 'name': inst['name'], 'from': src, 'to': target,
                           'live': bool(live), 'uuid': inst['config'].get('volatile.uuid')})
        self.lifecycle('instance-migrated', _inst_url(inst), inst['project'], inst['name'],
                       caller_fp=caller_fp, location=src)

    def _move(self, call, inst, body):
        """POST /1.0/instances/<n> with migration: true."""
        target = str(call.query.get('target') or '')
        if body.get('pool') or body.get('project'):
            raise _Reply(400, 'the fake does not speak a pool or project move (fake)')
        if body.get('name') and body['name'] != inst['name']:
            raise _Reply(400, 'the fake does not speak a move with a new name (fake)')
        live, refresh = bool(body.get('live')), bool(body.get('refresh'))
        if refresh and not live:
            raise _Reply(400, 'the fake does not speak a refresh migration (fake)')
        with self.lock:
            problem = self._move_refusal(inst, target, live, refresh, caller=self._caller(call))
            if problem:
                raise _Reply(*problem)
            live = live and inst['status'] in ('Running', 'Frozen')
        name, size = inst['name'], int(inst['_load'].get('disk') or 0)

        def moved():
            with self.lock:
                self._move_now(inst, target, live=live, caller_fp=call.fingerprint)

        def progress(op, frac):
            speed = 50_000_000
            if inst['type'] == 'virtual-machine' and frac >= 0.1:
                if live and frac >= 0.8:
                    left = int(size * (1 - frac))
                    return {'live_migrate_instance_progress': f'Live migration: {_byte_size(left)} remaining '
                                                              f'({_byte_size(speed)}/s) (0% CPU throttle)'}
                return {'block_progress': f'{name}: {_byte_size(size * frac)} ({_byte_size(speed)}/s)'}
            return {'fs_progress': f'{name}: {_byte_size(size * frac)} ({_byte_size(speed)}/s)'}

        op = self._new_op(inst['project'], 'Migrating instance', {'instances': [_inst_url(inst)]},
                          inst['location'], moved, progress=progress)
        if not op.metadata:
            op.metadata = {'fs_progress': f'{name}: 0B (0B/s)'}
        return _async(op)

    # -- member state -------------------------------------------------------------

    def _candidate(self, inst, exclude):
        """GetCandidateMembers: Online, the architecture of inst, the fewest instances first."""
        load = {n: 0 for n, m in self.members.items()
                if m['status'] == 'Online' and n != exclude and m.get('architecture', 'x86_64') == inst['architecture']}
        for i in self.instances.values():
            if i['location'] in load:
                load[i['location']] += 1
        return min(load, key=lambda n: load[n]) if load else None

    def _evac_stop(self, inst, caller_fp):
        self._power(inst, 'Stopped', self.now())
        inst['config']['volatile.last_state.power'] = 'RUNNING'
        self.lifecycle('instance-shutdown', _inst_url(inst), inst['project'], inst['name'], caller_fp=caller_fp,
                       location=inst['location'])

    def _evac_start(self, inst, caller_fp):
        problem = self._start_problem(inst)
        if problem:
            raise ValueError(problem)
        self._power(inst, 'Running', self.now())
        self.lifecycle('instance-started', _inst_url(inst), inst['project'], inst['name'], caller_fp=caller_fp,
                       location=inst['location'])

    def _evacuate_one(self, inst, member, mode, caller_fp):
        action = self._evac_action(inst)
        if mode and mode != 'auto':
            action = mode
        running = inst['status'] in ('Running', 'Frozen')
        if action not in ('live-migrate', 'refresh-migrate'):
            if running:
                self._evac_stop(inst, caller_fp)
            if action != 'migrate':
                return
        elif not running:
            action = 'migrate'
        target = self._candidate(inst, member)
        if target is None:
            # no member to go to: stopped in place, and the evacuation goes on
            if inst['status'] != 'Stopped':
                self._evac_stop(inst, caller_fp)
            return
        if not inst['config'].get('volatile.evacuate.origin'):
            inst['config']['volatile.evacuate.origin'] = member
        start = running or self._autostart(inst)
        self._move_now(inst, target, live=action == 'live-migrate', refresh=action == 'refresh-migrate',
                       caller_fp=caller_fp)
        if action == 'migrate' and start:
            self._evac_start(inst, caller_fp)

    def _evacuate_guests(self, member, mode, caller_fp):
        failures = []
        guests = sorted((i for i in self.instances.values() if i['location'] == member),
                        key=lambda i: (i['project'], i['name']))
        for inst in guests:
            try:
                self._evacuate_one(inst, member, mode, caller_fp)
            except ValueError as e:
                failures.append(f'{inst["project"]}/{inst["name"]}: {e}')
        return sorted(failures)

    def _restore_one(self, inst, origin, caller_fp):
        action = self._evac_action(inst)
        live = action == 'live-migrate'
        near = live or action == 'refresh-migrate'
        if self._on_offline_member(inst):
            raise ValueError(f'Failed to get instance {_go_q(inst["name"])}: Failed to connect to cluster member '
                             f'{_go_q(inst["location"])} (fake)')
        if inst['status'] == 'Error':
            raise ValueError(f'Instance {_go_q(inst["name"])} in project {_go_q(inst["project"])} is in error state')
        running = inst['status'] != 'Stopped'
        if running and not near:
            self._power(inst, 'Stopped', self.now())
            self.lifecycle('instance-shutdown', _inst_url(inst), inst['project'], inst['name'],
                           caller_fp=caller_fp, location=inst['location'])
        problem = self._move_refusal(inst, origin, live, refresh=action == 'refresh-migrate')
        if problem:
            raise ValueError(f'Migration API failure: {problem[1]}')
        try:
            self._move_now(inst, origin, live=live and running, refresh=action == 'refresh-migrate',
                           caller_fp=caller_fp)
        except ValueError as e:
            raise ValueError(f'Failed to wait for migration to finish: {e}')
        inst['config'].pop('volatile.evacuate.origin', None)
        if running and not near:
            self._evac_start(inst, caller_fp)

    def _restore_guests(self, member, skip, caller_fp):
        if skip:
            return []
        local = sorted((i for i in self.instances.values() if i['location'] == member),
                       key=lambda i: (i['project'], i['name']))
        away = sorted((i for i in self.instances.values() if i['location'] != member
                       and i['config'].get('volatile.evacuate.origin') == member),
                      key=lambda i: (i['project'], i['name']))
        for inst in local:
            if inst['config'].get('volatile.last_state.power') == 'RUNNING' and inst['status'] == 'Stopped':
                try:
                    self._evac_start(inst, caller_fp)
                except ValueError as e:
                    # the restore ends at the first start on the member that fails (seen on Incus 7.0.2)
                    raise ValueError(f'Failed to start instance {_go_q(inst["name"])}: {e}')
        failures = []
        for inst in away:
            try:
                self._restore_one(inst, member, caller_fp)
            except ValueError as e:
                failures.append(f'{inst["project"]}/{inst["name"]}: {e}')
        return sorted(failures)

    def _plan_text(self, member, frac, restore):
        guests = sorted((i for i in self.instances.values()
                         if (i['config'].get('volatile.evacuate.origin') == member if restore
                             else i['location'] == member)), key=lambda i: (i['project'], i['name']))
        if not guests:
            return ''
        inst = guests[min(len(guests) - 1, int(frac * len(guests)))]
        if restore:
            return (f'Migrating {_go_q(inst["name"])} in project {_go_q(inst["project"])} from '
                    f'{_go_q(inst["location"])}')
        to = self._candidate(inst, member)
        if to is None or self._evac_action(inst) in ('stop', 'stateful-stop', 'force-stop'):
            return f'Stopping {_go_q(inst["name"])} in project {_go_q(inst["project"])}'
        return f'Migrating {_go_q(inst["name"])} in project {_go_q(inst["project"])} to {_go_q(to)}'

    def _member_state_post(self, call, caller, name):
        """POST /1.0/cluster/members/<name>/state."""
        if not self.clustered:
            raise _Reply(*self.standalone_members_error)
        if caller['restricted']:
            raise _Reply(403, 'Forbidden')
        with self.lock:
            m = self.members.get(name)
        if m is None:
            raise _Reply(404, 'Cluster member not found')
        if self._is_down(m):
            # forwarded to that member
            raise _Reply(500, f'Failed to connect to cluster member "{name}"')
        if call.body and not isinstance(call.json, dict):
            raise _Reply(400, 'invalid character in the JSON body')
        body = _body(call)
        action, mode = str(body.get('action') or ''), str(body.get('mode') or '')
        if action == 'evacuate':
            if mode and mode not in EVACUATE_MODES:
                raise _Reply(400, f'Invalid value {_go_q(mode)} (not one of [{" ".join(EVACUATE_MODES)}])')
            if len(self.members) == 1:
                if mode in ('', 'auto'):
                    mode = 'stop'
                elif mode != 'stop':
                    raise _Reply(400, f"Can't perform {_go_q(mode)} evacuation on a single node cluster")
            return self._state_op(call, name, 'Evacuating', 'Evacuated', 'Online', 'Evacuating cluster member',
                                  lambda: self._evacuate_guests(name, mode, call.fingerprint),
                                  'Failed to evacuate instances', 'cluster-member-evacuated')
        if action == 'restore':
            if mode and mode != 'skip':
                raise _Reply(400, f'Invalid restore mode {_go_q(mode)}')
            return self._state_op(call, name, 'Restoring', 'Online', 'Evacuated', 'Restoring cluster member',
                                  lambda: self._restore_guests(name, mode == 'skip', call.fingerprint),
                                  'Failed to restore instances', 'cluster-member-restored')
        raise _Reply(400, f'Unknown action {_go_q(action)}')

    def _state_op(self, call, name, during, after, back, description, run, prefix, event):
        m = self.members[name]
        restore = during == 'Restoring'
        with self.lock:
            if m['status'] == during:
                # evacuateClusterSetState: no revert for a state it did not set
                def refused():
                    raise ValueError('Cluster member is already in requested state')
                return _async(self._new_op('', description, {}, name, refused))
            m['status'] = during
            _member_message(m)

        def done():
            with self.lock:
                failures = run()
                if failures:
                    raise ValueError(f'{prefix}:\n - ' + '\n - '.join(failures))
                m['status'] = after
                _member_message(m)
            self.lifecycle(event, f'/1.0/cluster/members/{quote(name, safe="")}', caller_fp=call.fingerprint,
                           location=name)

        def undo():
            with self.lock:
                if m['status'] == during:
                    m['status'] = back
                    _member_message(m)

        def progress(op, frac):
            text = self._plan_text(name, frac, restore)
            return {'evacuation_progress': text} if text else {}

        return _async(self._new_op('', description, {}, name, done, rollback=undo, progress=progress))

    # -- backups ------------------------------------------------------------------

    def _next_backup_name(self, inst):
        nxt = 0
        for b in inst['_backups']:
            mt = re.match(r'^backup(\d+)', b)
            if mt and int(mt.group(1)) >= nxt:
                nxt = int(mt.group(1)) + 1
        return f'backup{nxt}'

    def _backup_json(self, rec):
        return {k: rec[k] for k in ('name', 'created_at', 'expires_at', 'instance_only', 'optimized_storage')}

    def _backups_blocked(self, project):
        p = self.projects[project]['config']
        if p.get('restricted') == 'true' and p.get('restricted.backups') == 'block':
            raise _Reply(500, f'Project {_go_q(project)} doesn\'t allow for backup creation')

    def _backups(self, call, caller, inst, rest):
        """/1.0/instances/<n>/backups[/<b>] (the export and the direct backup stream, see
        is_stream)."""
        project = inst['project']
        if not rest:
            if call.method == 'GET':
                with self.lock:
                    rows = list(inst['_backups'].values())
                if _recursion(call) == 0:
                    return _sync([f'/1.0/instances/{quote(inst["name"], safe="")}/backups/{quote(r["name"], safe="")}'
                                  for r in rows])
                return _sync([self._backup_json(r) for r in rows])
            if call.method != 'POST':
                raise _Reply(405, 'method not allowed')
            self._backups_blocked(project)
            if call.body and not isinstance(call.json, dict):
                raise _Reply(500, 'invalid character in the JSON body')
            body = _body(call)
            if body.get('target'):
                raise _Reply(400, 'the fake does not speak a backup target (fake)')
            with self.lock:
                name = str(body.get('name') or '') or self._next_backup_name(inst)
            if '/' in name:
                raise _Reply(400, 'Invalid backup name: Name contains invalid character "/"')
            expires = str(body.get('expires_at') or '') or NO_EXPIRY
            only, optimized = bool(body.get('instance_only')), bool(body.get('optimized_storage'))

            def made():
                with self.lock:
                    if name in inst['_backups']:
                        raise ValueError(f'Backup {_go_q(inst["name"] + "/" + name)} already exists')
                    inst['_backups'][name] = self._backup_record(inst, name, expires, only, optimized)
                self.lifecycle('instance-backup-created', _inst_url(inst, 'backups', name), project,
                               caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(project, 'Backing up instance',
                                       {'instances': [_inst_url(inst)], 'backups': [_inst_url(inst, 'backups', name)]},
                                       inst['location'], made))
        b = rest[0]
        with self.lock:
            rec = inst['_backups'].get(b)
        if rec is None or len(rest) > 1:
            raise _Reply(404, 'Instance backup not found')
        if call.method == 'GET':
            return _sync(self._backup_json(rec))
        if call.method == 'DELETE':
            def gone():
                with self.lock:
                    inst['_backups'].pop(b, None)
                self.lifecycle('instance-backup-deleted', _inst_url(inst, 'backups', b), project,
                               caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(project, 'Removing instance backup', {'instances': [_inst_url(inst)]},
                                       inst['location'], gone))
        if call.method == 'POST':
            new = str(_body(call).get('name') or '')
            if '/' in new:
                raise _Reply(400, 'Invalid backup name: Name contains invalid character "/"')

            def renamed():
                with self.lock:
                    if not new or new in inst['_backups']:
                        raise ValueError(f'Backup {_go_q(inst["name"] + "/" + new)} already exists (fake)')
                    rec['name'] = new
                    inst['_backups'] = {(new if k == b else k): v for k, v in inst['_backups'].items()}
                self.lifecycle('instance-backup-renamed', _inst_url(inst, 'backups', new), project,
                               context={'old_name': b}, caller_fp=call.fingerprint, location=inst['location'])
            return _async(self._new_op(project, 'Renaming instance backup', {'instances': [_inst_url(inst)]},
                                       inst['location'], renamed))
        raise _Reply(405, 'method not allowed')

    # -- streams: the export and the direct backup ----------------------------------

    def is_stream(self, call):
        if call.method == 'GET' and _EXPORT_RE.match(call.raw_path):
            return True
        return (call.method == 'POST' and bool(_BACKUPS_RE.match(call.raw_path))
                and call.headers.get('Accept') == 'application/octet-stream')

    def _stream_instance(self, call):
        caller = self._need_trust(call)
        project = self._project(call, caller)
        if project is None:
            raise _Reply(400, 'all-projects is only for listing')
        mt = _EXPORT_RE.match(call.raw_path) or _BACKUPS_RE.match(call.raw_path)
        with self.lock:
            inst = self.instances.get((project, unquote(mt.group(1))))
        if inst is None:
            raise _Reply(404, 'Instance not found')
        self._reachable(inst, call)
        return caller, inst, mt

    def stream(self, handler, call):
        """The answer of an export or a direct backup, written as it is made."""
        try:
            caller, inst, mt = self._stream_instance(call)
            if call.method == 'GET':
                with self.lock:
                    rec = inst['_backups'].get(unquote(mt.group(2)))
                if rec is None:
                    raise _Reply(404, 'Instance backup not found')
                if rec['_member'] != inst['location']:
                    # the tarball stayed on the member the backup was made on (fake)
                    raise _Reply(404, 'not found')
                source = BackupStream(rec['_header'], rec['_size'], rec['_seed'])
            else:
                self._backups_blocked(inst['project'])
                body = _body(call)
                if body.get('name'):
                    raise _Reply(400, 'No backup name can be set when requesting a direct backup with Accept: '
                                      'application/octet-stream')
                rec = self._backup_record(inst, 'direct', instance_only=body.get('instance_only'))
                source = BackupStream(rec['_header'], rec['_size'], rec['_seed'])
        except _Reply as r:
            return handler._write(*_error(r.status, r.message))
        except Exception as e:
            # a slip of the fake is a 500 that says so, as _answer makes it
            return handler._write(*_error(500, f'the fake failed: {e!r}'))
        if call.method == 'GET':
            return self._export(handler, call, inst, rec, source)
        return self._direct(handler, call, inst, source)

    def _send_body(self, handler, source, chunked=False):
        """(bytes sent, complete, cut) of writing source, the export knobs applied."""
        cut, self._export_cut = self._export_cut, None
        stall, self._export_stall = self._export_stall, None
        if cut == -1:
            cut = source.size // 2
        sent = 0
        try:
            while sent < source.size:
                n = 65536
                if cut is not None:
                    n = min(n, cut - sent)
                if stall is not None and sent < stall[0]:
                    n = min(n, stall[0] - sent)
                if n > 0:
                    piece = source.chunk_at(sent, n)
                    handler.wfile.write(b'%x\r\n%s\r\n' % (len(piece), piece) if chunked else piece)
                    sent += len(piece)
                if cut is not None and sent >= cut:
                    try:
                        handler.connection.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                    handler.close_connection = True
                    return sent, False, True
                if stall is not None and sent >= stall[0]:
                    if self._stop.wait(stall[1]):
                        return sent, False, False
                    stall = None
                if self._stop.is_set():
                    return sent, False, False
            if chunked:
                handler.wfile.write(b'0\r\n\r\n')
        except (OSError, SSL.Error):
            handler.close_connection = True
            return sent, False, False
        return sent, True, False

    def _export(self, handler, call, inst, rec, source):
        self.lifecycle('instance-backup-retrieved', _inst_url(inst, 'backups', rec['name']), inst['project'],
                       caller_fp=call.fingerprint, location=inst['location'])
        handler.send_response(200)
        handler.send_header('Content-Type', 'application/octet-stream')
        handler.send_header('Content-Length', str(source.size))
        handler.send_header('Content-Disposition', 'inline;filename=')
        handler.send_header('Accept-Ranges', 'bytes')
        handler.end_headers()
        row = {'project': inst['project'], 'name': inst['name'], 'backup': rec['name'], 'size': source.size,
               'bytes': 0, 'complete': False, 'cut': False}
        self.exports.append(row)
        row['bytes'], row['complete'], row['cut'] = self._send_body(handler, source)

    def _direct(self, handler, call, inst, source):
        op = self._new_op(inst['project'], 'Backing up instance', {'instances': [_inst_url(inst)]},
                          inst['location'], None, hold=True)
        handler.send_response(200)
        handler.send_header('Content-Type', 'application/octet-stream')
        handler.send_header('Transfer-Encoding', 'chunked')
        handler.end_headers()
        row = {'project': inst['project'], 'name': inst['name'], 'backup': None, 'size': source.size,
               'bytes': 0, 'complete': False, 'cut': False}
        self.exports.append(row)
        row['bytes'], row['complete'], row['cut'] = self._send_body(handler, source, chunked=True)
        handler.close_connection = True
        with self.lock:
            op.finish('success' if row['complete'] else 'failure', '' if row['complete'] else 'io: read/write on '
                      'closed pipe')

    # -- the import ---------------------------------------------------------------------

    def is_backup_import(self, method, path, headers):
        return (method == 'POST' and path == '/1.0/instances'
                and str(headers.get('Content-Type') or '').startswith('application/octet-stream'))

    def backup_import(self, handler, call):
        """POST of a backup tarball: the evacuated refusal before the body, then the whole
        body (hashed, counted; Call.body keeps its first upload_keep bytes), then the checks
        of the header and the 202. A fault answers once the body is in."""
        fault = self._fault_for(call)
        project = call.query.get('project') or 'default'
        if fault is None or fault.kind == 'lost':
            try:
                caller = self._need_trust(call)
                project = self._project(call, caller)
                if project is None:
                    raise _Reply(400, 'all-projects is only for listing')
                if self.clustered and (self.members.get(self.self_member) or {}).get('status') in MAINTENANCE:
                    raise _Reply(403, 'Cluster member is evacuated')
            except _Reply as r:
                # the answer first, then the body is read and dropped: a close with the body
                # unread would reset the connection and lose the answer on the way
                handler.close_connection = True
                handler._write(*_error(r.status, r.message))
                return _drain(handler, int(call.headers.get('Content-Length') or 0))
        member = self.self_member
        length = int(call.headers.get('Content-Length') or 0)
        rec = {'project': project, 'member': member, 'content_length': length, 'bytes': 0, 'sha256': None,
               'complete': False, 'cut': False, 'name': call.headers.get('X-Incus-name') or ''}
        self.backup_uploads.append(rec)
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
        try:
            op = self._import_op(call, project, member, bytes(kept), rec['bytes'])
        except _Reply as r:
            return handler._write(*_error(r.status, r.message))
        except Exception as e:
            return handler._write(*_error(500, f'the fake failed: {e!r}'))
        if fault is not None:
            return handler._reset()
        handler._write(*_async(op))

    def _import_op(self, call, project, member, head, size):
        info = parse_backup(head)
        if info is None and not head.startswith(_ARCHIVE_MAGIC) and head[257:262] != b'ustar':
            raise _Reply(500, 'Unsupported compression')
        if info is None:
            raise _Reply(400, 'Backup is missing at "backup/index.yaml"')
        name = call.headers.get('X-Incus-name') or str(info.get('name') or '')
        if '/' in name:
            raise _Reply(400, 'The character "/" is reserved for snapshots')
        problem = hostname_problem(name)
        if problem:
            raise _Reply(400, f'Invalid instance name: {problem}')
        overrides = {}
        for entry in (call.headers.get('X-Incus-config') or '').split(' ') if call.headers.get('X-Incus-config') else ():
            k, sep, v = entry.partition('=')
            if not sep:
                raise _Reply(400, f'Failed to parse config <key>=<value>: {_go_q(entry)}')
            overrides[k] = v
        dev_over = {}
        for entry in (call.headers.get('X-Incus-devices') or '').split(' ') if call.headers.get('X-Incus-devices') else ():
            if '=' not in entry or ',' not in entry:
                raise _Reply(400, f'Failed to parse device <device>,<key>=<value>: {_go_q(entry)}')
            dev, kv = entry.split(',', 1)
            k, v = kv.split('=', 1)
            dev_over.setdefault(dev, {})[k] = v
        pool = call.headers.get('X-Incus-pool') or str(info.get('pool') or '')
        if pool not in self.pools:
            if call.headers.get('X-Incus-pool') or info.get('optimized'):
                raise _Reply(500, 'Storage pool not found: Storage pool not found')
            prof = self.profiles.get((self._profile_project(project), 'default')) or {}
            pool = ((prof.get('devices') or {}).get('root') or {}).get('pool', '')
        itype = info.get('type') or 'container'
        url = f'/1.0/instances/{quote(name, safe="")}' + (f'?project={quote(project, safe="")}'
                                                          if project != 'default' else '')
        # createFromBackup asks AllowInstanceCreation before the operation (phase 3b)
        cfg0 = dict({str(k): str(v) for k, v in info['config'].items()}, **overrides)
        # the devices as the restore below makes them: a device only the header names comes too
        devs0 = {k: dict(v) for k, v in (info.get('devices') or {}).items()}
        for dev, kv in dev_over.items():
            devs0.setdefault(dev, {}).update(kv)
        with self.lock:
            limit = self._limit_problem(project, new={'name': name, 'project': project, 'type': itype, 'config': cfg0,
                                                      'devices': devs0,
                                                      'profiles': list(info.get('profiles') or ['default'])})
        if limit:
            raise _Reply(500, limit)

        def restored():
            with self.lock:
                taken = self.instances.get((project, name))
                if taken is not None:
                    if taken['location'] == member:
                        raise ValueError('Create instance from backup: Cannot restore volume, already exists on '
                                         'target')
                    raise ValueError(f'Failed importing backup: Entry for instance {_go_q(name)} already exists '
                                     f'in the database')
                used, total = ((self.members.get(member) or {}).get('_pools') or {}).get(pool, (0, 1 << 62))
                if size > total - used:
                    raise ValueError('Create instance from backup: no space left on device (fake)')
                profiles = list(info.get('profiles') or [])
                missing = [p for p in profiles if (self._profile_project(project), p) not in self.profiles]
                if missing:
                    raise ValueError(f'Failed importing backup: Failed loading profiles ({", ".join(profiles)}) for '
                                     f'instance: Profile not found')
                cfg = {str(k): str(v) for k, v in info['config'].items()}
                cfg.update(overrides)
                uid = cfg.get('volatile.uuid') or str(uuid.uuid4())
                if self.import_uuid == 'new':
                    uid = str(uuid.uuid4())
                    cfg['volatile.uuid.generation'] = uid
                elif self.import_uuid == 'refuse' and any(i['config'].get('volatile.uuid') == uid
                                                          for i in self.instances.values()):
                    raise ValueError(self.import_uuid_error.format(uuid=uid))
                cfg['volatile.uuid'] = uid
                devices = {k: dict(v) for k, v in (info.get('devices') or {}).items()}
                for dev, kv in dev_over.items():
                    devices.setdefault(dev, {}).update(kv)
                inst = self.add_instance(name, project=project, itype=itype, status='Stopped', location=member,
                                         config=cfg, devices=devices, profiles=profiles or ('default',),
                                         description=str(info.get('description') or ''), uuid_=uid)
                for k in [k for k in inst['config'] if (k.startswith('image.') or k == 'volatile.base_image')
                          and k not in cfg]:
                    inst['config'].pop(k)       # the defaults of add_instance, not what the backup holds
                inst['architecture'] = info.get('architecture') or 'x86_64'
                for snap in info.get('snapshots') or ():
                    inst['_snapshots'][snap] = self._snapshot_of(inst, snap)
            self.lifecycle('instance-created', _inst_url(inst), project, name, caller_fp=call.fingerprint,
                           context={'location': member, 'storage-pool': pool, 'type': itype}, location=member)
        return self._new_op(project, 'Restoring backup', {'instances': [url]}, member, restored)


def _drain(handler, left):
    try:
        while left > 0:
            piece = handler.rfile.read(min(65536, left))
            if not piece:
                return
            left -= len(piece)
    except (OSError, ValueError):
        pass


def _expiry_seconds(text):
    # GetExpiry as seconds from now (months and years as 30 and 365 days)
    units = {'S': 1, 'M': 60, 'H': 3600, 'd': 86400, 'w': 7 * 86400, 'm': 30 * 86400, 'y': 365 * 86400}
    total = 0
    for part in str(text or '').split():
        mt = re.match(r'^(\d+)([SMHdwmy])$', part)
        if mt:
            total += int(mt.group(1)) * units[mt.group(2)]
    return total


def _member_message(m):
    m['message'] = ('Unavailable due to maintenance' if m['status'] in MAINTENANCE
                    else 'Fully operational' if m['status'] == 'Online' else 'No heartbeat')


def _parse_time(text):
    text = str(text).replace('Z', '+00:00')
    if '.' in text:
        head, _, tail = text.partition('.')
        digits = re.match(r'\d*', tail).group(0)
        zone = tail[len(digits):]
        text = f'{head}.{digits[:6].ljust(6, "0")}{zone}'
    try:
        return datetime.datetime.fromisoformat(text)
    except ValueError:
        return datetime.datetime.max.replace(tzinfo=datetime.timezone.utc)
