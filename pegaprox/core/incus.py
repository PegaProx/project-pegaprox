# -*- coding: utf-8 -*-
"""
Incus cluster manager - Layer 5
One Incus server or cluster, reached over its REST API with the client certificate PegaProx
enrolled (core/incus_identity.py), pinned to the cluster certificate (core/incus_client.py).

MK Dec 2026 - Incus support, phase 1 (#542). Duck-typed like XcpngManager, but not one big
file: IncusCore holds the connection, the loop and the cache. What reads and acts on
members, instances, operations and metrics comes in as mixins (incus_nodes, incus_guests,
incus_tasks, incus_metrics) put in front of IncusCore in the bases of IncusManager; they
implement the refresh steps (_refresh_<step> for each of REFRESH_STEPS) and answer the
read methods from the cache. Until they do, those answer empty. Phase 2 adds the writes,
images, snapshots, storage, networks, the console and the events the same way, phase 3a
the moves, maintenance, the SSH side of a member and backups, phase 3b the projects, the
healing of Incus, the balancer and the SPICE console, phase 4a a guest out of and into
Incus for a move across hypervisors and the move to another Incus cluster, phase 4b the
profiles, the warnings of Incus and the hardening checks of a member.

Nothing that acts is defined here before it works. The scheduler and others ask hasattr()
whether a manager can start or back up a guest, and a stub would turn their honest refusal
into a silent failure.
"""

import logging
import os
import threading
import time
from contextlib import nullcontext
from datetime import datetime

from pegaprox.constants import LOG_DIR
from pegaprox.core import ha
from pegaprox.core import incus_identity
from pegaprox.core import incus_metrics
from pegaprox.core import incus_routes
from pegaprox.core.incus_backups import IncusBackupsMixin
from pegaprox.core.incus_balancer import IncusBalancerMixin
from pegaprox.core.incus_catalog import IncusCatalogMixin
from pegaprox.core.incus_config import IncusConfigMixin
from pegaprox.core.incus_console import IncusConsoleMixin
from pegaprox.core.incus_events import IncusEventsMixin
from pegaprox.core.incus_guests import IncusGuestsMixin
from pegaprox.core.incus_ha import IncusHaMixin
from pegaprox.core.incus_hardening import IncusHardeningMixin
from pegaprox.core.incus_images import IncusImagesMixin
from pegaprox.core.incus_lifecycle import IncusLifecycleMixin
from pegaprox.core.incus_maintenance import IncusMaintenanceMixin
from pegaprox.core.incus_member_system import IncusMemberSystemMixin
from pegaprox.core.incus_metrics import IncusMetricsMixin
from pegaprox.core.incus_migrate import IncusMigrateMixin
from pegaprox.core.incus_network import IncusNetworkMixin
from pegaprox.core.incus_nodes import IncusNodesMixin
from pegaprox.core.incus_profiles import IncusProfilesMixin
from pegaprox.core.incus_projects import IncusProjectsMixin
from pegaprox.core.incus_remote import IncusRemoteMixin
from pegaprox.core.incus_schedule import IncusScheduleMixin
from pegaprox.core.incus_snapshots import IncusSnapshotsMixin
from pegaprox.core.incus_spice import IncusSpiceMixin
from pegaprox.core.incus_ssh import IncusSshMixin
from pegaprox.core.incus_storage import IncusStorageMixin
from pegaprox.core.incus_tasks import IncusTasksMixin
from pegaprox.core.incus_transfer import IncusTransferMixin
from pegaprox.core.incus_warnings import IncusWarningsMixin
from pegaprox.core.incus_client import (
    DEFAULT_PORT, IncusCertChanged, IncusClient, IncusError, api_path, cert_fingerprint, parse_address, scrub,
    target_refusal, url_host,
)

# the Incus instance types and the guest types of the PegaProx routes
PVE_TYPE = {'virtual-machine': 'qemu', 'container': 'lxc'}
INCUS_TYPE = {v: k for k, v in PVE_TYPE.items()}

LOOP_TICK = 4.0                 # how often the loop looks for a refresh step that is due
RECONNECT_EVERY = 30.0
FAILURES_BEFORE_OFFLINE = 5
CLIENT_TIMEOUT = (5.0, 15.0)
MAX_HOSTS = 16                  # host and fallback hosts tried per connect
FAN_OUT = 16                    # calls to members at once
FAN_OUT_DEADLINE = 90.0         # a step that asks every member gives up after this
STEP_DUTY = 4                   # a paced step runs at most every STEP_DUTY times what it took last
STALE_INTERVALS = 3             # a list not read for this many of its intervals is not shown as live
STALE_MIN = 30.0
REFRESH_NOW_WAIT = 10.0         # what refresh_now waits for a pass of the loop to end
TICK_LOG_EVERY = 300.0          # a round hook that keeps failing alike is logged this often
SETTLE_EVERY = 300.0            # the old certificates of rotations left unsettled are tried again this often


def _check_interval(config):
    """Seconds of check_interval; text, None or 0 from an old row read as 300 (core/xcpng.py)."""
    value = getattr(config, 'check_interval', 300)
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0 else 300


def vmid_key(inst):
    """(uuid, project, name, type) of an instance as Incus lists it, what the vmid map is
    keyed by (db.incus_sync_vmids). None for one without a volatile.uuid."""
    if not isinstance(inst, dict):
        return None
    cfg = inst.get('config') if isinstance(inst.get('config'), dict) else {}
    uid, name, itype = cfg.get('volatile.uuid'), inst.get('name'), inst.get('type')
    if not isinstance(uid, str) or not isinstance(name, str) or itype not in PVE_TYPE:
        return None
    return uid, inst.get('project') or 'default', name, itype


def _cluster_logger(cluster_id):
    """logs/<cluster id>.log and the console, like the other managers. Named by the id, so
    two clusters of the same name keep their logs apart (#783)."""
    from pegaprox.constants import FILE_LOG_LEVEL, FILE_LOG_DISABLED, LOG_LEVEL
    logger = logging.getLogger(f'Incus_{cluster_id}')
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    for h in list(logger.handlers):
        logger.removeHandler(h)
        h.close()
    fmt = logging.Formatter('[%(asctime)s] [%(name)s] %(levelname)s: %(message)s')
    if not FILE_LOG_DISABLED:
        from pegaprox.utils.log_handler import CappedTimedFileHandler
        fh = CappedTimedFileHandler(os.path.join(LOG_DIR, f'{cluster_id}.log'), when='H', interval=3,
                                    backupCount=0)
        fh.setLevel(FILE_LOG_LEVEL)
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    ch = logging.StreamHandler()
    ch.setLevel(max(logging.INFO, LOG_LEVEL or logging.INFO))
    ch.setFormatter(fmt)
    logger.addHandler(ch)
    return logger


class IncusCore:
    """Connection, loop and cache of an Incus manager, and the attributes every manager
    has for the routes and loops that read them (the same set as XcpngManager)."""

    cluster_type = 'incus'

    # (step, seconds between two runs), in this order: _refresh_<step>(client) of a mixin,
    # members before instances, the metrics after them (plan 1.5), the operations after the
    # instances they name. MK Dec 2026 - phase 2: the local images (incus_images); phase 3a:
    # the maintenance of each member brought in line with the members read (incus_maintenance);
    # phase 4b: the warnings of Incus at the pace of the members (incus_warnings)
    REFRESH_STEPS = (('members', 8), ('instances', 8), ('metrics', 15), ('member_state', 30),
                     ('warnings', 8), ('resources', 60), ('storage', 60), ('images', 60),
                     ('maintenance', 8), ('operations', 8))
    # the steps whose answer grows with the cluster and is parsed in one piece on the hub
    PACED_STEPS = ('instances',)
    # the steps that ask Incus nothing themselves: one that ran says nothing about the
    # connection, so a pass where only these ran still counts as a failed one
    LOCAL_STEPS = ('maintenance',)

    def __init__(self, cluster_id, config, identity=None):
        self.id = cluster_id
        self.config = config
        self.cluster_type = 'incus'
        self.running = False
        self.thread = None
        self.stop_event = threading.Event()
        self.last_run = None
        self._tick_failed = {}              # round hook -> (error text, self._mono()) last logged

        # the connection; the identity holds the opened key, never logged nor handed out
        self._client = None
        self._identity = None
        self.server_fingerprint = ''
        self.client_fingerprint = ''
        self.cert_name = ''
        self.restricted = False
        self.projects = []
        self.server = {}                # GET /1.0 of the member we talk to
        self.is_connected = False
        self.current_host = None
        self.connection_error = None
        self.connection_error_code = None
        self._consecutive_failures = 0
        self._last_reconnect_attempt = 0
        self._session_lock = threading.Lock()
        self._settled = False               # the old certificates of rotations read since a start or a rotation
        self._settle_gen = 0                # counts what listed a certificate since (_unsettle)
        self._settle_lock = threading.Lock()
        self._settle_tried = None           # _mono() of the last try, for the loop

        # the cache the refresh steps fill and the read methods answer from
        self._cache_lock = threading.Lock()
        self._cache = self._empty_cache()
        self._refreshed = {}
        self._step_errors = {}
        self._step_ok = {}                  # step -> self._mono() of its last success
        self._step_cost = {}                # step -> seconds its last run took
        self._cache_ttl = 8
        self._refresh_lock = threading.Lock()
        self._mono, self._wall = time.monotonic, time.time     # the clocks of the read path
        # what the reads hand out, made of the cache after each pass (_compose)
        self._composed = {}
        self._vm_resources_cache = None     # (time.time(), guest rows), as PegaProxManager
        self._rates = incus_metrics.Rates()
        self._guest_history = incus_metrics.History(incus_metrics.GUEST_SERIES)
        self._node_history = incus_metrics.History(incus_metrics.NODE_SERIES)
        self._last_feed = 0.0
        self._ips = {}                      # vmid -> (addresses, time.monotonic()) of guest-info
        self._seen_gone = set()             # uuids of instances this process saw deleted
        # a restricted certificate lists project by project: when each one was last read,
        # and why the last read of one failed (incus_guests._instances_per_project)
        self._project_ok = {}
        self._project_errors = {}
        self._dup_said = set()              # uuids two instances share, warned about
        self._refused_hosts = set()         # (member, address) not dialled, warned about
        self._summary_env = {}              # member -> (time.monotonic(), GET /1.0 environment)

        # read by routes and loops on every manager
        self.nodes_in_maintenance = {}
        self.maintenance_lock = threading.Lock()
        self.nodes_updating = {}
        self.update_lock = threading.Lock()
        self.ha_enabled = False
        self.ha_node_status = {}
        self.ha_lock = threading.Lock()
        self.ha_recovery_in_progress = {}
        self._cached_nodes = None
        self._cached_node_dict = {}
        self.last_migration_log = []
        self._task_lock = threading.Lock()
        # the operations as tasks (incus_tasks): ours by id, the cluster's as last listed
        self._ops = {}
        self._listed_ops = {}
        # the members Incus healed, as its event named them, and when a heal operation was
        # last listed (incus_ha, under _task_lock)
        self._ha_healed = {}
        self._ha_heal_seen = 0.0
        self._followers = 0
        self._op_checks = 0                 # passes that asked about unfollowed ones (incus_tasks)

        self.logger = _cluster_logger(cluster_id)
        if identity is not None:
            self._set_identity(identity)
        else:
            self._load_identity()
        incus_routes.note_manager(self)

    def __repr__(self):
        return f'IncusManager({self.id}, {self.raw_host}, connected={self.is_connected})'

    @staticmethod
    def _empty_cache():
        return {
            'members': [],          # /1.0/cluster/members?recursion=1, see incus_nodes
            'member_state': {},     # member -> /1.0/cluster/members/<m>/state, cut down
            'member_errors': {},    # member -> why its state did not come
            'resources': {},        # member -> /1.0/resources?target=<m>, cut down
            'guests': {},           # vmid -> incus_guests.Guest
            'guest_keys': {},       # (project, name) -> vmid
            'projects': [],
            'pools': [],
            'networks': [],
            'images': [],           # the local images, see incus_images
            'warnings': [],         # GET /1.0/warnings, new and acknowledged, see incus_warnings
            'metrics': {},          # (project, name) -> incus_metrics.Sample
            'metrics_at': {},       # (project, name) -> time.monotonic() of that sample
        }

    # -- identity ----------------------------------------------------------------------

    def _set_identity(self, ident):
        self._identity = ident
        self.server_fingerprint = str(ident.get('server_fingerprint') or '')
        self.client_fingerprint = cert_fingerprint(ident['client_cert_pem']) if ident.get('client_cert_pem') else ''
        self.cert_name = str(ident.get('cert_name') or '')
        self.restricted = bool(ident.get('restricted'))
        self.projects = [p for p in ident.get('projects') or [] if isinstance(p, str)]

    def _load_identity(self):
        """The stored identity of this cluster. None, the manager offline and saying why,
        when there is none or its key does not open."""
        from pegaprox.core.db import get_db
        try:
            ident = get_db().incus_get_identity(self.id)
        except Exception as e:
            self._identity = None
            self._offline(f'The Incus certificate of this cluster cannot be read ({type(e).__name__})',
                          'INCUS_NO_IDENTITY')
            return None
        if not ident:
            self._identity = None
            self._offline('No Incus certificate is stored for this cluster, re-configure it with a '
                          'trust token', 'INCUS_NO_IDENTITY')
            return None
        self._set_identity(ident)
        return ident

    # -- connection --------------------------------------------------------------------

    def _paused(self):
        return getattr(self.config, 'paused', False) is True

    def _port(self):
        try:
            port = int(getattr(self.config, 'api_port', DEFAULT_PORT) or DEFAULT_PORT)
        except (TypeError, ValueError):
            return DEFAULT_PORT
        return port if 1 <= port <= 65535 else DEFAULT_PORT

    def _candidates(self):
        """(host, port) of the host and the fallback hosts, in that order: members share the
        cluster certificate, so one pin holds for each. No link-local or metadata address."""
        port, out = self._port(), []
        items = [getattr(self.config, 'host', '')] + list(getattr(self.config, 'fallback_hosts', None) or [])
        for item in items:
            hp = parse_address(item, default_port=port) if isinstance(item, str) else None
            if hp is None or hp in out or target_refusal(hp[0]):
                continue
            out.append(hp)
            if len(out) >= MAX_HOSTS:
                break
        return out

    def _client_for(self, ident, host, port):
        return IncusClient(host, port, ident['client_cert_pem'], ident['client_key_pem'],
                           ident['server_cert_pem'], cluster_id=self.id, timeout=CLIENT_TIMEOUT)

    def connect(self, only_if_down=False) -> bool:
        """Connect to the first of the host and the fallback hosts that presents the pinned
        certificate, trusts ours and runs an Incus PegaProx manages. Never raises; why it
        failed is in connection_error and connection_error_code. A stopped or paused
        manager connects no more (#444). only_if_down: the reconnect of a loop, which
        leaves a connection another caller made meanwhile as it is."""
        with self._session_lock:
            if self.stop_event.is_set() or self._paused():
                self.is_connected = False
                return False
            if only_if_down and self.is_connected and self._client is not None:
                # the loop and the broadcast both reconnect a cluster that was down; the
                # second one waited here and would swap the client a pass is using
                return True
            ident = self._identity or self._load_identity()
            if ident is None:
                self.is_connected = False
                return False
            candidates = self._candidates()
            if not candidates:
                self._offline('No Incus host of this cluster may be dialled', 'INCUS_BAD_HOST')
                return False
            problem, found, refused = self._dial(ident, candidates)
            if found is None and refused and ident.get('pending_cert_pem'):
                # MK Dec 2026 - a rotation that stopped after Incus took the new pair and before
                # PegaProx stored it as its own: the pair it staged signs in
                newer = {k: v for k, v in ident.items() if not k.startswith('pending_')}
                newer.update(client_cert_pem=ident['pending_cert_pem'], client_key_pem=ident['pending_key_pem'])
                _problem, found, _refused = self._dial(newer, candidates)
                if found is not None:
                    self._take_pending(newer)
            elif found is not None and ident.get('pending_cert_pem'):
                self._drop_pending(ident)
            if found is None:
                self._offline_from(problem)
                return False
            client, info, host = found
            if self.stop_event.is_set():
                # stopped while this was on its way
                client.close()
                self.is_connected = False
                return False
            old, self._client = self._client, client
            self.server = info
            self.current_host = host
            self.is_connected = True
            self.connection_error = self.connection_error_code = None
            self._consecutive_failures = 0
        if old is not None:
            old.close()
        env = info.get('environment') or {}
        self.logger.info(f"Connected to Incus {env.get('server_version', '?')} at {client.base_url} "
                         f"({'cluster' if env.get('server_clustered') else 'standalone'})")
        self._settle()
        return True

    def _unsettle(self):
        """A rotation or a re-configure listed an old certificate: it is settled at the next
        connect or round of the loop (SETTLE_EVERY), and a settlement that read the list
        before keeps no result."""
        with self._settle_lock:
            self._settle_gen += 1
            self._settled = False

    def _settle(self):
        """_settle_old_certificates once the list is not settled. Its result is kept only when
        nothing listed a certificate while it ran (_unsettle): a settlement that read the
        list before a rotation listed one leaves it unsettled."""
        with self._settle_lock:
            if self._settled:
                return True
            gen = self._settle_gen
        self._settle_tried = self._mono()
        try:
            done = self._settle_old_certificates()
        except Exception as e:
            self.logger.error(f'The old certificates of a rotation could not be read: {type(e).__name__}')
            done = False
        with self._settle_lock:
            if gen == self._settle_gen:
                self._settled = done
        return done

    def _settle_tick(self):
        """The loop's round: an unsettled list is tried again every SETTLE_EVERY seconds, so a
        refused removal does not wait for a reconnect."""
        if self._settled:
            return
        tried = self._settle_tried
        if tried is None or self._mono() - tried >= SETTLE_EVERY:
            self._settle()

    def _dial(self, ident, candidates):
        """(problem, None, refused) or (None, (client, GET /1.0, host), refused) of the first
        candidate that presents the pinned certificate, trusts `ident` and runs an Incus
        PegaProx manages. refused: a host that presented the pin said it does not trust
        `ident`, whichever error problem keeps for the message."""
        problem, refused = None, False
        for host, port in candidates:
            client = None
            try:
                client = self._client_for(ident, host, port)
                info = client.server()
                if info.get('auth') != 'trusted':
                    raise IncusError('Incus does not trust the PegaProx certificate (any more), '
                                     're-configure the cluster with a new trust token',
                                     code='INCUS_UNTRUSTED')
                too_old = incus_identity.version_refusal(info)
                if too_old:
                    raise IncusError(too_old[1], code=too_old[0])
            except Exception as e:
                if client is not None:
                    client.close()
                refused = refused or getattr(e, 'code', None) == 'INCUS_UNTRUSTED'
                problem = _worse(problem, e)
                continue
            return None, (client, info, host), refused
        return problem, None, refused

    def connect_to_proxmox(self) -> bool:
        """The reconnect name the loops call on every manager (background/broadcast.py). A
        connected Incus manager has no ticket to renew, the certificate is the login, so
        it costs nothing then; else it connects."""
        if self.is_connected and self._client is not None:
            return True
        return self.connect(only_if_down=True)

    def disconnect(self):
        client, self._client = self._client, None
        self.is_connected = False
        if client is not None:
            client.close()

    def reset_connection(self):
        """Connect again at the next turn of the loop: the host or the fallback hosts changed."""
        self.disconnect()
        self._last_reconnect_attempt = 0

    def _offline(self, message, code):
        self.is_connected = False
        self.connection_error = message
        self.connection_error_code = code

    def _offline_from(self, e):
        if isinstance(e, IncusError):
            self._offline(e.message, e.code)
        else:
            self._offline(scrub(f'Incus connection failed: {e}')[:300] if e else 'Incus connection failed',
                          'INCUS_UNREACHABLE')
        self._consecutive_failures += 1
        if self._consecutive_failures <= 3:
            self.logger.error(f'Incus connect failed: {self.connection_error}')

    def _lost(self, e):
        """The connection is gone (a changed certificate, too many failed passes): offline
        until the loop connects again. A changed certificate is never taken on its own,
        every reconnect says so until an admin re-configures the cluster."""
        self.disconnect()
        self._offline_from(e)

    # -- the loop ----------------------------------------------------------------------

    def start(self):
        if self.running or self._paused():
            return
        self.running = True
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run_loop, daemon=True, name=f'incus-{self.id}')
        self.thread.start()
        # MK Dec 2026 - phase 2: the events listener, when a mixin has one (incus_events)
        self._run_hook('_start_events')
        self.logger.info('Incus manager started')

    def stop(self):
        self.running = False
        self.stop_event.set()
        # the listener goes before the connection it was opened with
        self._run_hook('_stop_events')
        self.disconnect()
        t = self.thread
        if t is not None and t is not threading.current_thread() and t.is_alive():
            t.join(timeout=5)
        # nobody follows our open operations from here on: a paused cluster keeps this
        # manager, and its task list would show them running until it is resumed
        left = getattr(self, '_abandon_ops', None)
        if left:
            left()
        self.logger.info('Incus manager stopped')

    def _run_hook(self, name):
        """Call the hook `name` of a mixin, if one defines it. One that raises is logged and
        holds up neither the start nor the stop: polling stays the truth."""
        fn = getattr(self, name, None)
        if fn is None:
            return
        try:
            fn()
        except Exception as e:
            self.logger.error(f'{name} failed: {scrub(f"{type(e).__name__}: {e}")[:300]}')

    def _run_tick(self, name):
        """Call the round hook `name` of a mixin, if one defines it. One that raises is
        logged and the loop goes on; the same failure again is logged once in TICK_LOG_EVERY
        seconds, not every round."""
        fn = getattr(self, name, None)
        if fn is None:
            return
        try:
            fn()
        except Exception as e:
            text = scrub(f'{type(e).__name__}: {e}')[:300]
            last, now = self._tick_failed.get(name), self._mono()
            if last is None or last[0] != text or now - last[1] >= TICK_LOG_EVERY:
                self._tick_failed[name] = (text, now)
                self.logger.error(f'{name} failed: {text}')
        else:
            self._tick_failed.pop(name, None)

    def _run_loop(self):
        # the add and re-configure routes connect before they start us; that client stays
        if not (self.is_connected and self._client is not None):
            self.connect(only_if_down=True)
        while not self.stop_event.is_set():
            try:
                if self.is_connected:
                    self.refresh_cache()
                    self.last_run = datetime.now()
                elif time.time() - self._last_reconnect_attempt > RECONNECT_EVERY:
                    self._last_reconnect_attempt = time.time()
                    self.connect(only_if_down=True)
            except Exception as e:
                self.logger.error(f'Loop error: {scrub(e)}')
            # MK Dec 2026 - phase 3b: the balancer's round (incus_balancer), after the refresh,
            # while connected and on the active only (#625); it decides itself whether a
            # check is due
            if self.is_connected and not self.stop_event.is_set() and ha.is_active():
                self._run_tick('_balance_tick')
                # MK Dec 2026 - and the old certificates of rotations still on the list
                self._run_tick('_settle_tick')
            self.stop_event.wait(min(_check_interval(self.config), LOOP_TICK))

    # -- the cache ---------------------------------------------------------------------

    def refresh_cache(self, force=False):
        """One refresh pass: every step of REFRESH_STEPS that a mixin implements and that
        is due (all of them with force). A step that fails keeps what the cache had. A
        pass whose due steps all failed counts as a failure; after FAILURES_BEFORE_OFFLINE
        in a row the cluster is offline until a reconnect, after a changed server
        certificate at once. True when a step ran. One pass at a time: a second caller
        meanwhile gets False at once."""
        client = self._client
        if client is None or self.stop_event.is_set():
            return False
        if not self._refresh_lock.acquire(blocking=False):
            return False
        try:
            return self._refresh(client, force)
        finally:
            self._refresh_lock.release()

    def refresh_now(self, *steps, wait=REFRESH_NOW_WAIT):
        """Read these steps again before the answer of a write that changed them goes out.
        MK Dec 2026 - the page reads the pool list right after the 201 of a create, and the
        lab showed it the list of before (or the pool Errored, as Incus has it while it
        creates) until the next pass. Only these steps run, and a failure of theirs does
        not count against the connection. False when no pass could run within `wait`
        seconds: then the loop reads them at its next pass."""
        self.invalidate(*steps)
        client = self._client
        if client is None or self.stop_event.is_set():
            return False
        if not self._refresh_lock.acquire(timeout=wait):
            return False
        try:
            # once more under the lock: a pass that held it read these before the write and
            # marked them fresh as it ended
            self.invalidate(*steps)
            return self._refresh(client, False, only=steps)
        finally:
            self._refresh_lock.release()

    def _refresh(self, client, force, only=None):
        ran, last_error, done = 0, None, []
        for step, every in self.REFRESH_STEPS:
            fn = getattr(self, f'_refresh_{step}', None)
            if fn is None or (only is not None and step not in only):
                continue
            seen = self._refreshed.get(step)
            if not force and seen is not None and time.monotonic() - seen < self.step_interval(step, every):
                continue
            began, read_at = time.monotonic(), self._mono()
            try:
                fn(client)
            except IncusCertChanged as e:
                self._lost(e)
                return False
            except Exception as e:
                if step not in self.LOCAL_STEPS:
                    last_error = e
                self._step_failed(step, e)
                continue
            if step in self.PACED_STEPS:
                self._step_cost[step] = time.monotonic() - began
            self._refreshed[step] = time.monotonic()
            # MK Dec 2026 - as new as the read when it began: an answer sent before a change PegaProx
            # made is no news of after it (incus_maintenance._mnt_sync)
            self._step_ok[step] = read_at
            self._step_errors.pop(step, None)
            done.append(step)
            if step not in self.LOCAL_STEPS:
                ran += 1
        if ran:
            self._consecutive_failures = 0
            try:
                self._compose(done)
            except Exception as e:
                self.logger.error(f'Building the rows failed: {scrub(f"{type(e).__name__}: {e}")[:300]}')
        elif last_error is not None and only is None:
            self._consecutive_failures += 1
            if self._consecutive_failures > FAILURES_BEFORE_OFFLINE:
                self._lost(last_error)
        return bool(ran)

    def step_interval(self, step, every=None):
        """Seconds between two runs of a step: its own interval, longer for a paced one that
        took long. At 10k instances the list is some 40 MB of JSON, and parsing it holds the
        hub for that while: the list is read no more often than STEP_DUTY times that."""
        if every is None:
            every = dict(self.REFRESH_STEPS).get(step, 8)
        return max(every, STEP_DUTY * self._step_cost.get(step, 0.0))

    def stale_after(self, step):
        """Seconds a part a step reads may go unread and still be shown as live."""
        return max(STALE_MIN, STALE_INTERVALS * self.step_interval(step))

    def step_stale(self, step):
        """Seconds since a step last read its part, when that is longer than a few of its
        intervals (it keeps failing while the others work); None while it is fresh or has
        not run yet."""
        ok = self._step_ok.get(step)
        if ok is None:
            return None
        age = self._mono() - ok
        return age if age > self.stale_after(step) else None

    def refresh_errors(self):
        """{step: why its last run failed} of the steps that failed last time, and
        {'instances:<project>': why} of a project whose list failed while the others were
        read (a restricted certificate)."""
        out = dict(self._step_errors)
        if 'instances' not in out:
            out.update((f'instances:{p}', why) for p, why in sorted(self._project_errors.items()))
        return out

    def _step_failed(self, step, e):
        text = e.message if isinstance(e, IncusError) else scrub(f'{type(e).__name__}: {e}')[:300]
        first = step not in self._step_errors
        self._step_errors[step] = text
        (self.logger.warning if first else self.logger.debug)(f'Refresh of {step} failed: {text}')

    def invalidate(self, *steps):
        """Run these refresh steps (every one without a name) at the next pass, as after an
        operation PegaProx started has ended."""
        for step in steps or [s for s, _every in self.REFRESH_STEPS]:
            self._refreshed.pop(step, None)

    def _compose(self, steps):
        """The rows the reads hand out, made of the cache once per pass: guests first,
        their load per member goes into the member rows. The history gets a sample when
        the load or the member state was new."""
        guests = getattr(self, '_compose_guests', None)
        nodes = getattr(self, '_compose_nodes', None)
        rows, sums, points = guests() if guests else ([], {}, {})
        node_rows, node_status = nodes(sums) if nodes else ([], {})
        self._composed = {'node_rows': node_rows, 'node_status': node_status}
        self._cached_nodes = [dict(r) for r in node_rows]
        self._vm_resources_cache = (self._wall(), rows)
        # MK Dec 2026 - phase 3b: the pool cache of a changed guest list goes once these are
        # the rows it is built from (incus_projects._pools_composed)
        follow = getattr(self, '_pools_composed', None)
        if follow:
            follow()
        if 'instances' in steps:
            self._guest_history.keep({str(v) for v in self._cache.get('guests') or {}})
        if 'members' in steps:
            self._node_history.keep(set(node_status))
            from pegaprox.core import node_history
            node_history.observe(self.id, node_status)
        feed = getattr(self, '_feed_history', None)
        if feed and ('metrics' in steps or 'member_state' in steps):
            feed(points, node_status)

    def _each_member(self, fn, members, deadline=FAN_OUT_DEADLINE):
        """{member name: fn(member) or the exception it raised} for every member, FAN_OUT
        of them at once. One that has not answered by the deadline is left out."""
        from gevent import joinall
        from gevent.pool import Pool
        from pegaprox.utils.concurrent import clock_now

        def safe(m):
            try:
                return fn(m)
            except Exception as e:
                return e
        pool = Pool(max(1, min(FAN_OUT, len(members))))
        end = time.monotonic() + deadline
        jobs = {}
        for m in members:
            if time.monotonic() >= end or self.stop_event.is_set():
                break
            # every worker busy: a free one is waited for until the deadline, not as long as
            # the member job before it takes (spawn alone blocks until one ends)
            clock_now()
            if not pool.wait_available(timeout=max(0.0, end - time.monotonic())):
                break
            jobs[m['name']] = pool.spawn(safe, m)
        clock_now()
        joinall(list(jobs.values()), timeout=max(0.0, end - time.monotonic()))
        out = {}
        for name, job in jobs.items():
            if job.ready():
                out[name] = job.value
            else:
                job.kill(block=False)
        return out

    def map_vmids(self, instances):
        """{uuid: vmid} of instances as Incus lists them. The active hands out new ids, a
        standby only looks them up (#625)."""
        from pegaprox.core.db import get_db
        keys = [k for k in (vmid_key(i) for i in instances or ()) if k]
        return get_db().incus_sync_vmids(self.id, keys, create=ha.is_active())

    # -- what the routes and loops read of every manager --------------------------------

    def get_node_ip(self, node_name):
        return self.member_node_ip(node_name)

    @property
    def nodes(self):
        """The members by name, for the metrics collector and the search."""
        return {n['node']: n for n in self.get_nodes() or [] if isinstance(n, dict) and n.get('node')}

    @property
    def raw_host(self):
        return self.current_host or self.config.host

    @property
    def host(self):
        """The host for a URL, IPv6 in brackets."""
        return url_host(self.raw_host)

    # -- the identity in the trust store ------------------------------------------------

    def forget_identity(self):
        """Best effort, for a cluster that is deleted or re-enrolled: take PegaProx's
        certificate out of the Incus trust store, with that certificate. An unrestricted
        one may delete itself; Incus 7.0 refuses a restricted one (403 "Certificate is
        restricted"), which an admin removes on the cluster. True when Incus confirmed it."""
        ident = self._identity
        if not ident:
            return False
        client, own = self._client, False
        if client is None:
            hosts = self._candidates()
            if not hosts:
                return False
            try:
                client, own = self._client_for(ident, *hosts[0]), True
            except IncusError:
                return False
        try:
            # the certificate this manager signs in with: after a rotation stored its new one
            # that is no longer the one the client was opened with
            return incus_identity.forget(client, self.client_fingerprint or None)
        finally:
            if own:
                client.close()

    def rotate_identity(self, fence=None, user='system'):
        """A new key and certificate for this cluster (incus_identity.rotate): staged before
        Incus is asked, stored before the old one leaves the trust store, connected with from
        then on. The old fingerprint stays on the list of incus_revocations until Incus
        confirmed its removal. fence: a callable giving the context the store of the new pair
        runs in (the route's: this manager is still the installed one). Returns the
        RotationResult; raises RotationRefused before anything reached Incus, IncusError,
        and a standby's guard refuses it."""
        from pegaprox.core.db import get_db
        client, ident = self._client, self._identity
        if client is None or not ident:
            raise IncusError('The Incus cluster is not connected', code='INCUS_UNREACHABLE')
        ident = {k: v for k, v in ident.items() if not k.startswith('pending_')}
        old_fp, restricted = self.client_fingerprint, bool(ident.get('restricted'))
        # MK Dec 2026 - before a pending pair is settled: a refusal writes nothing, here or in Incus
        incus_identity.rotation_entry(client, restricted)
        self._rotation_refusal(user)
        staged = []

        def stage(new):
            # under the fence too: a re-configure that stored its own pair meanwhile would
            # get this one as its pending pair
            with fence() if fence else nullcontext():
                get_db().incus_stage_identity(self.id, new.cert_pem, new.key_pem)
            staged.append(new)

        def persist(new):
            with fence() if fence else nullcontext():
                get_db().incus_save_identity(self.id, new.cert_pem, new.key_pem, ident['server_cert_pem'],
                                             ident['server_fingerprint'], cert_name=ident.get('cert_name'),
                                             restricted=ident.get('restricted'), projects=ident.get('projects'),
                                             revoke=None if restricted else old_fp)
                self._set_identity(dict(ident, client_cert_pem=new.cert_pem, client_key_pem=new.key_pem))
        try:
            result = incus_identity.rotate(client, persist=persist, stage=stage, restricted=restricted)
        except Exception:
            if staged:
                self._after_failed_rotation(client, ident, staged[0], restricted, user)
                self._unsettle()
            raise
        if result.old_removed and not restricted:
            self.drop_old_certificate(old_fp, audit=False)
        self.connect()
        # MK Dec 2026 - what a rotation put on the list of old certificates is settled at the
        # next connect or round of the loop, also where the list was settled since the start;
        # after the connect, so the answer says what this rotation saw
        self._unsettle()
        return result

    def _rotation_refusal(self, user='system'):
        """Raise RotationRefused before a rotation stages anything: while the stored pair is
        not the one this manager signs in with (a pending one that signed in is stored first,
        a new pending one would take its place), while another pending pair could not be
        settled (_settle_pending), or while the list of old certificates is full (nothing
        leaves it unseen)."""
        from pegaprox.core.db import get_db
        db = get_db()
        row = db.incus_get_identity(self.id) or {}

        def fp(pem):
            return cert_fingerprint(pem) if pem else ''
        stored, pending = fp(row.get('client_cert_pem')), fp(row.get('pending_cert_pem'))
        if stored != self.client_fingerprint:
            if not (pending == self.client_fingerprint and ha.is_active() and self._promote_pending(stored)):
                raise incus_identity.RotationRefused(
                    'PegaProx signs in with the certificate of a rotation that did not finish and could not store '
                    'it yet, so nothing was rotated: try again once it is stored', 'INCUS_ROTATION_NOT_STORED')
        elif pending:
            self._settle_pending(pending, user)
        if len(db.incus_revocations(self.id)) >= db.INCUS_REVOKE_MAX:
            raise incus_identity.RotationRefused(
                f'{db.INCUS_REVOKE_MAX} old certificates of earlier rotations were not seen leaving the trust '
                'store of Incus, so nothing was rotated: remove them there and take them off the list first',
                'INCUS_OLD_CERTIFICATES_FULL')

    def _settle_pending(self, fp, user='system'):
        """A pending pair beside the stored one this manager signs in with: a rotation whose
        drop of it was not stored (_drop_pending, _after_failed_rotation). It goes before a
        new one takes its place, and is not lost unseen: unrestricted, Incus may hold it
        beside ours, so it is listed unless Incus shows it gone; restricted, it goes once the
        stored pair is seen to sign in (no swap happened). Raises RotationRefused when that
        could not be done."""
        client, left, done = self._client, None, False
        try:
            if self.restricted:
                done = client.server().get('auth') == 'trusted'
            else:
                left, done = _left_trusted(client, fp), True
            if done:
                self._drop_staged(fp, left, 'did not finish', user)
        except Exception as e:
            self.logger.error(f'The staged certificate of an earlier rotation could not be settled: '
                              f'{type(e).__name__}')
            done = False
        if not done:
            raise incus_identity.RotationRefused(
                'The certificate an earlier rotation staged could not be settled, so nothing was rotated: try '
                'again once Incus answers and the database can be written', 'INCUS_ROTATION_NOT_STORED')
        self._identity = {k: v for k, v in (self._identity or {}).items() if not k.startswith('pending_')}

    def _drop_staged(self, fp, left, how, user='system'):
        """Drop the staged pair fp, and only that one: a re-configure may have stored its own
        since. left: fp, when Incus may hold it; listed under the server this manager speaks
        to, which a re-configure may no longer pin, with the audit row. how: what became of
        the rotation, for that row. Raises when the database write fails."""
        from pegaprox.core.db import get_db
        get_db().incus_drop_pending(self.id, revoke=left, pending=fp, server=self.server_fingerprint or None)
        if left:
            self._audit_identity('incus.identity.new_listed',
                                 f'The new certificate {left[:12]}... of a rotation that {how} may be in the trust '
                                 f'store of {self._name()}: it is listed with the old certificates until it is seen '
                                 f'gone, removed or cleared', user=user)

    def _after_failed_rotation(self, client, ident, new, restricted, user='system'):
        """The staged pair stays only where Incus may hold it alone: a restricted swap after
        which the old certificate does not sign in. connect() tries it then. An added one
        Incus is not seen to have dropped again goes on the list of old certificates."""
        try:
            still = client.server().get('auth') == 'trusted'
        except IncusError:
            still = None
        try:
            if restricted and still is not True:
                self._identity = dict(ident, pending_cert_pem=new.cert_pem, pending_key_pem=new.key_pem)
                return
            left = None if restricted else _left_trusted(client, new.fingerprint)
            self._drop_staged(new.fingerprint, left, 'failed', user)
        except Exception as e:
            self.logger.error(f'The staged certificate of a failed rotation could not be dropped: {type(e).__name__}')

    def _take_pending(self, newer):
        """Incus refused the stored pair and took the staged one: that is the identity now."""
        was = self.client_fingerprint
        self._set_identity(newer)
        if ha.is_active():
            self._promote_pending(was)

    def _promote_pending(self, was):
        """Store the pending pair this manager signs in with as its identity, with the audit
        row. False when that did not work: a rotation waits for it (_rotation_refusal)."""
        from pegaprox.core.db import get_db
        try:
            if not get_db().incus_promote_pending(self.id, pending=self.client_fingerprint):
                return False
        except Exception as e:
            self.logger.error(f'The certificate of an unfinished rotation signs in but was not stored: '
                              f'{type(e).__name__}')
            return False
        self.logger.warning(f'Signed in with the certificate of a rotation that did not finish: '
                            f'{was[:12]}... -> {self.client_fingerprint[:12]}...')
        self._audit_identity('incus.identity.rotation_completed',
                             f'PegaProx signs in to {self._name()} with the certificate of a rotation that did not '
                             f'finish: {was[:12]}... -> {self.client_fingerprint[:12]}...')
        return True

    def _drop_pending(self, ident):
        """The stored pair signs in: a staged one is a rotation that did not get as far as a
        swap. Unrestricted, Incus may hold it beside the old one: it goes on the list."""
        self._identity = {k: v for k, v in ident.items() if not k.startswith('pending_')}
        if not ha.is_active():
            return
        try:
            fp = cert_fingerprint(ident['pending_cert_pem'])
            self._drop_staged(fp, None if self.restricted else fp, 'did not get as far as a swap')
        except Exception as e:
            self.logger.error(f'The staged certificate of a rotation could not be dropped: {type(e).__name__}')

    def _name(self):
        return getattr(self.config, 'name', None) or self.id

    def _audit_identity(self, action, text, user='system'):
        try:
            from pegaprox.utils.audit import log_audit
            log_audit(user, action, text, cluster=self._name(), cluster_id=self.id)
        except Exception as e:
            self.logger.error(f'Audit row {action} not written: {type(e).__name__}')

    def old_certificates(self):
        """The fingerprints of old certificates a rotation left in the trust store of Incus
        without seeing them removed; None when the store could not be read."""
        from pegaprox.core.db import get_db
        try:
            return get_db().incus_revocations(self.id)
        except Exception:
            return None

    def old_certificates_elsewhere(self):
        """{fingerprint: server fingerprint} of the old certificates listed under another
        server than the one this manager pins (the one before a re-configure with a token
        pinned another): what this server shows says nothing of them. None when that could
        not be read."""
        from pegaprox.core.db import get_db
        try:
            return get_db().incus_revocations_elsewhere(self.id, self.server_fingerprint or None)
        except Exception:
            return None

    def old_certificate_state(self, fp):
        """'gone' (404), 'there', or None when it could not be read (not connected, no answer)."""
        client = self._client
        if client is None or not self.is_connected:
            return None
        try:
            client.get(api_path('certificates', fp))
        except IncusError as e:
            return 'gone' if e.status == 404 else None
        return 'there'

    def drop_old_certificate(self, fp, how='gone', user='system', audit=True):
        """Take fp off the list of old certificates, with the audit row of how it went:
        'gone' (Incus shows none), 'removed' (PegaProx removed it) or 'cleared' (an admin
        took it off while Incus may still trust it). True when it was on the list."""
        from pegaprox.core.db import get_db
        if not get_db().incus_settle_revocation(self.id, fp):
            return False
        if audit:
            said = {'gone': 'is gone from', 'removed': 'was removed from',
                    'cleared': 'was taken off the list while it may still be in'}[how]
            self._audit_identity(f'incus.identity.old_{how}',
                                 f'The old certificate {fp[:12]}... of a rotation {said} the trust store of '
                                 f'{self._name()}', user=user)
        return True

    def _settle_old_certificates(self):
        """After a start: each old certificate on the list that Incus shows gone, or that an
        unrestricted certificate removes now, leaves it. True once every one was read and,
        unrestricted, none is left in the trust store. One of the server pinned before stays
        until an admin clears it."""
        if not ha.is_active():
            return True
        fps, elsewhere = self.old_certificates(), self.old_certificates_elsewhere()
        if fps is None or elsewhere is None:
            return False
        read = True
        for fp in fps:
            if fp in elsewhere:
                continue
            state = self._remove_old_certificate(fp)
            if state is None:
                read = False
            elif state != 'there':
                self.drop_old_certificate(fp, state)
            elif not self.restricted:
                # still trusted, its removal refused: the next connect tries again. A restricted
                # certificate removes none, an admin clears it
                read = False
        return read

    def _remove_old_certificate(self, fp):
        """old_certificate_state of fp, 'removed' when an unrestricted certificate took it out
        of the trust store just now."""
        state = self.old_certificate_state(fp)
        if state == 'there' and not self.restricted and incus_identity.forget(self._client, fp):
            return 'removed'
        return state

    def forget_old_certificates(self, servers=None):
        """Best effort, for a cluster that is deleted, before its own certificate goes: each
        old certificate on the list leaves the trust store of Incus where this one may remove it
        (unrestricted, the server it was listed under), and so does the pending one of a rotation
        that did not finish (unrestricted, Incus may hold it beside ours; restricted, it may be the
        one a swap left trusted). The fingerprints that may stay trusted, which no record holds
        once the cluster is gone; None when the list or the pending pair could not be read.
        servers: a dict that gets {fingerprint: server fingerprint} of the ones left that are
        listed under another server, from the read this cleanup went by."""
        from pegaprox.core.db import get_db
        fps, elsewhere = self.old_certificates(), self.old_certificates_elsewhere()
        if fps is None or elsewhere is None:
            return None
        try:
            # the certificate alone: a pending key that does not open still leaves it trusted
            pem = get_db().incus_pending_cert(self.id)
            pending = cert_fingerprint(pem) if pem else ''
        except Exception:
            return None
        if pending and pending != self.client_fingerprint and pending not in fps:
            fps = fps + [pending]
        left = []
        for fp in fps:
            state = None if fp in elsewhere else self._remove_old_certificate(fp)
            if state not in ('gone', 'removed'):
                left.append(fp)
        if servers is not None:
            servers.update({fp: elsewhere[fp] for fp in left if fp in elsewhere})
        return left


def _left_trusted(client, fp):
    """fp, unless Incus shows no certificate of that fingerprint (404)."""
    try:
        client.get(api_path('certificates', fp))
    except IncusError as e:
        if e.status == 404:
            return None
    return fp


def _worse(problem, e):
    """The error to report of two hosts that failed: the first one, unless a later one
    says the certificate changed."""
    if problem is None or (isinstance(e, IncusCertChanged) and not isinstance(problem, IncusCertChanged)):
        return e
    return problem


class IncusManager(IncusNodesMixin, IncusGuestsMixin, IncusTasksMixin, IncusMetricsMixin,
                   IncusConfigMixin, IncusLifecycleMixin, IncusImagesMixin, IncusCatalogMixin,
                   IncusSnapshotsMixin, IncusStorageMixin, IncusNetworkMixin, IncusConsoleMixin,
                   IncusEventsMixin, IncusScheduleMixin, IncusMigrateMixin, IncusMaintenanceMixin,
                   IncusSshMixin, IncusBackupsMixin, IncusProjectsMixin, IncusHaMixin,
                   IncusBalancerMixin, IncusSpiceMixin, IncusTransferMixin, IncusRemoteMixin,
                   IncusProfilesMixin, IncusWarningsMixin, IncusHardeningMixin, IncusMemberSystemMixin,
                   IncusCore):
    """The manager of an Incus cluster. The mixins of the read path and the operations go
    in front of IncusCore here, as they come. MK Dec 2026 - the ones of phase 2, 3a, 3b, 4a
    and 4b came in empty and got their methods as they worked; no two of them define the
    same name, so none hides another (tests/test_incus_phase2_skeleton.py)."""
