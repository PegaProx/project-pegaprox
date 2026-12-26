# -*- coding: utf-8 -*-
"""
Incus healing - Layer 5
What Incus does itself when a member goes offline: once cluster.healing_threshold has
passed it evacuates the member, which brings back the guests whose disks another member
reaches (a remote pool) and no other.

MK Dec 2026 - Incus support, phase 3b (#542). Mixed into IncusManager. Read in lxc/incus
v7.0.2 (cmd/incusd/api_1.0.go, api_cluster_evacuation.go autoHealClusterTask and
healClusterMember, internal/server/cluster/config):

  get_ha_status   {'enabled', 'healing_threshold', 'effective_threshold',
                  'offline_threshold', 'remote_pools', 'nodes', 'protected_vms',
                  'protected_error', 'recovery_in_progress', 'healed', 'healing_operation',
                  'clustered', 'rebalance', 'warnings'}: the cluster keys of GET /1.0 (read
                  again after SERVER_TTL seconds), the members and pools of the cache, and
                  the guests whose root disk is on a remote pool (one volume list per
                  remote pool and guest type, PROTECTED_TTL). An UnreadDict while the
                  members or pools were not read, the cluster is not connected or the
                  certificate sees no cluster settings (a restricted one)
  set_healing     cluster.healing_threshold for an admin's Caller (the route: ha.config,
                  require_unconfined): PATCH /1.0 with If-Match, the ETag of GET /1.0 read
                  right before it. Incus checks that ETag for a PATCH as for a PUT
                  (daemonConfigETag), and a PATCH leaves every other key as it is, where a
                  PUT would write back the member keys the ETag does not cover. Changed
                  meanwhile (412): read again and sent once more; a second 412 is a 409
                  INCUS_CHANGED. A lost answer is read back, never sent again. Refused
                  without a remote pool unless accept_local (D13): Incus would evacuate
                  the member and heal nothing

What the healing brings back is Incus' to decide when it runs: a guest whose root is on a
remote pool, unless its cluster.evacuate is stop or a device binds it to the member (the
CanMigrate of Incus). protected_vms is the first half of that, read without a call per
guest; the second needs the config of each one.

The HA of PegaProx for Proxmox VE (enable_ha, disable_ha, update_ha_config, set_ha_status)
stays refused on Incus. The status goes through the HA routes of api/clusters.py, the
threshold through api/incus_cluster_api.py.
"""

from pegaprox.core import incus_policy as pol
from pegaprox.core.incus_client import IncusError, api_path
from pegaprox.core.incus_guests import _failure, _text

HEALING_KEY = 'cluster.healing_threshold'
OFFLINE_KEY = 'cluster.offline_threshold'
OFFLINE_DEFAULT = 20            # seconds, what Incus takes without cluster.offline_threshold
# Incus' own balancer (autoRebalanceClusterTask); interval in minutes, 0 is off (the default)
REBALANCE_DEFAULTS = (('cluster.rebalance.interval', '0'), ('cluster.rebalance.threshold', '20'),
                      ('cluster.rebalance.batch', '1'), ('cluster.rebalance.cooldown', '6H'))
HEALING_MAX = 7 * 86400         # what the route takes, in seconds
SERVER_TTL = 30.0               # GET /1.0 is read again after this
PROTECTED_TTL = 60.0
HEAL_OP = 'Healing cluster'     # the description of operationtype.ClusterHeal
HEAL_SEEN_KEEP = 900.0          # a heal operation listed this long ago still names the members down
HEALED_MAX = 256                # members kept as healed
LOST_CODES = ('INCUS_TIMEOUT', 'INCUS_UNREACHABLE')
SETTING_KEYS = frozenset(('healing_threshold', 'accept_local'))
_GUEST_VOLUMES = ('container', 'virtual-machine')


def config_int(cfg, key, default):
    """An integer key of a GET /1.0 config, `default` when it is not set or no integer."""
    try:
        return int(str(cfg.get(key)).strip()) if cfg.get(key) not in (None, '') else default
    except (TypeError, ValueError):
        return default


def effective_threshold(healing, offline):
    """The seconds Incus waits before it heals (ClusterHealingThreshold): 0 is off, a value
    below cluster.offline_threshold is raised to it."""
    return 0 if healing <= 0 else max(healing, offline)


def _restricted_error():
    return IncusError('The certificate of PegaProx is restricted to projects: Incus shows it no cluster '
                      'settings', status=403, code='INCUS_RESTRICTED')


class IncusHaMixin:
    """The healing Incus does itself (see the module docstring)."""

    # -- GET /1.0 ------------------------------------------------------------------------

    def _ha_server(self, fresh=False):
        """(config, etag) of GET /1.0: the cluster keys that are set and the member keys of
        the member PegaProx talks to. Kept SERVER_TTL seconds, read now with fresh. Raises
        IncusError; INCUS_RESTRICTED for a certificate Incus shows no config (it sends no
        ETag then, and an empty config would read as nothing set)."""
        if self.restricted:
            raise _restricted_error()
        held = self.__dict__.get('_ha_conf')
        now = self._mono()
        if not fresh and held is not None and now - held[0] < SERVER_TTL:
            return dict(held[1]), held[2]
        client = self._client
        if client is None or not self.is_connected:
            raise IncusError('The Incus cluster is not connected', code='INCUS_UNREACHABLE')
        gen = self.__dict__.get('_ha_gen', 0)
        info, etag = client.get_etag(api_path())
        cfg = info.get('config') if isinstance(info, dict) else None
        if not isinstance(cfg, dict) or not etag:
            raise _restricted_error()
        cfg = {str(k): v for k, v in cfg.items() if isinstance(v, str)}
        # MK Dec 2026 - a read a write of ours overtook is the caller's answer, not the cache's:
        # kept, it said the threshold of before the write for SERVER_TTL
        if self.__dict__.get('_ha_gen', 0) == gen:
            self.__dict__['_ha_conf'] = (now, cfg, etag)
        return dict(cfg), etag

    def _ha_forget(self):
        self.__dict__['_ha_gen'] = self.__dict__.get('_ha_gen', 0) + 1
        self.__dict__.pop('_ha_conf', None)
        self.__dict__.pop('_ha_prot', None)

    def _ha_remote_pools(self):
        """The names of the pools whose driver is remote (one pool for all members), sorted."""
        remote = self._remote_drivers()
        return sorted(p['name'] for p in self._cache.get('pools') or () if p.get('driver') in remote)

    def _ha_rebalance(self, cfg):
        out = {k.rsplit('.', 1)[-1]: cfg.get(k, d) for k, d in REBALANCE_DEFAULTS}
        for k in ('interval', 'threshold', 'batch'):
            try:
                out[k] = int(str(out[k]).strip())
            except (TypeError, ValueError):
                out[k] = 0
        out['cooldown'] = _text(out['cooldown'], 32)
        out['active'] = out['interval'] > 0
        out['threshold_set'] = 'cluster.rebalance.threshold' in cfg
        return out

    # -- the guests a healing can bring back ----------------------------------------------

    def _ha_protected_keys(self, pools):
        """{(project, name): pool} of the instances whose root volume is on one of `pools`:
        the volume list of each, by guest type, kept PROTECTED_TTL seconds. Raises
        IncusError."""
        key = tuple(pools)
        held = self.__dict__.get('_ha_prot')
        now = self._mono()
        if held is not None and held[0] == key and now - held[1] < PROTECTED_TTL:
            return held[2]
        client = self._client
        if client is None:
            raise IncusError('The Incus cluster is not connected', code='INCUS_UNREACHABLE')
        found = {}
        for pool in pools:
            for vtype in _GUEST_VOLUMES:
                for v in self._st_volumes(client, pool, vtype):
                    name = v.get('name')
                    if isinstance(name, str) and name and '/' not in name:
                        found.setdefault((v.get('project') or 'default', name), pool)
        self.__dict__['_ha_prot'] = (key, now, found)
        return found

    def _ha_protected(self, pools, rows):
        """(the guest rows a healing can bring back, None) or (None, why they were not read)."""
        if not pools:
            return [], None
        try:
            keys = self._ha_protected_keys(pools)
        except IncusError as e:
            return None, e.message
        by_key = self._cache.get('guest_keys') or {}
        by_vmid = {r['vmid']: r for r in rows}
        out = []
        for (project, name), pool in keys.items():
            r = by_vmid.get(by_key.get((project, name)))
            if r is not None:
                out.append({'vmid': r['vmid'], 'name': r['name'], 'type': r['type'], 'node': r['node'],
                            'project': r.get('project') or project, 'status': r['status'], 'pool': pool})
        out.sort(key=lambda r: r['vmid'])
        return out, None

    # -- reads ---------------------------------------------------------------------------

    def get_ha_status(self):
        """What Incus heals on this cluster (see the module docstring). nodes: {member:
        {status (online, offline), incus_status, message, guests, protected}}; guests and
        protected are None while the guests were not read. protected_vms is None, with
        protected_error, when a volume list failed. recovery_in_progress: the members
        Incus heals right now (down and Evacuating, or down while a healing operation runs).
        healed: the members Incus healed that wait for a restore (Evacuated, and named by a
        cluster-member-healed event or down while a heal operation was listed in the last
        HEAL_SEEN_KEEP seconds); nodes[m]['healed'] is True for each."""
        from pegaprox.core.manager import UnreadDict
        if not self.is_connected or self._client is None:
            return UnreadDict('the cluster is not connected', offline=True)
        unread = self._members_unread(UnreadDict)
        if unread is not None:
            return unread
        if 'storage' not in self._step_ok:
            why = self._step_errors.get('storage')
            return UnreadDict(f'the storage pools were not read yet: {why}' if why else
                              'the storage pools were not read yet')
        try:
            cfg, _etag = self._ha_server()
        except IncusError as e:
            if e.code == 'INCUS_RESTRICTED':
                return UnreadDict(e.message, status=409, code=e.code)
            return UnreadDict(f'GET /1.0 failed: {e.message}', offline=e.code in LOST_CODES and e.status is None)
        healing = max(0, config_int(cfg, HEALING_KEY, 0))
        offline = config_int(cfg, OFFLINE_KEY, OFFLINE_DEFAULT)
        clustered = self._clustered()
        pools = self._ha_remote_pools()
        rows = self.get_vm_resources(max_age=1)
        rows_read = not getattr(rows, 'unavailable', False)
        protected, protected_error = self._ha_protected(pools, rows) if rows_read else \
            (None, getattr(rows, 'text', '') or 'the guests were not read')
        counts, held = {}, {}
        for r in rows if rows_read else ():
            counts[r['node']] = counts.get(r['node'], 0) + 1
        for r in protected or ():
            held[r['node']] = held.get(r['node'], 0) + 1
        status = self._composed.get('node_status') or {}
        members = list(self._cache.get('members') or ())
        nodes, down = {}, set()
        for m in members:
            st = status.get(m['name']) or {}
            offline_now = bool(st.get('offline')) if st else m['status'] == 'Offline'
            if offline_now:
                down.add(m['name'])
            nodes[m['name']] = {'status': 'offline' if offline_now else 'online', 'incus_status': m['status'],
                                'message': m['message'], 'guests': counts.get(m['name'], 0) if rows_read else None,
                                'protected': held.get(m['name'], 0) if protected is not None else None}
        with self._task_lock:
            listed = list(self._listed_ops.values())
            named, heal_seen = dict(self._ha_healed), self._ha_heal_seen
        healing_op = any(r.get('description') == HEAL_OP and r.get('status') == 'running' for r in listed)
        recovering = sorted(m['name'] for m in members if m['status'] == 'Evacuating' and m['name'] in down)
        if healing_op and not recovering:
            recovering = sorted(m['name'] for m in members if m['name'] in down and m['status'] != 'Evacuated')
        # MK Dec 2026 - on local pools a heal goes from Evacuating to Evacuated in one pass and
        # its operation is gone 5 s later: what Incus took out is said once it is done (#542)
        state = {m['name']: m['status'] for m in members}
        now = self._mono()
        recent = heal_seen > 0 and now - heal_seen <= HEAL_SEEN_KEEP
        healed = sorted(n for n, st in state.items() if st == 'Evacuated' and (n in named or (recent and n in down)))
        read_at = self._step_ok.get('members', 0)
        with self._task_lock:
            for n, at in list(self._ha_healed.items()):
                # restored, or gone: once the member list was read after the event
                if at < read_at and state.get(n) not in ('Evacuated', 'Evacuating'):
                    del self._ha_healed[n]
            for n in healed:
                if n in self._ha_healed or len(self._ha_healed) < HEALED_MAX:
                    self._ha_healed.setdefault(n, now)
        for n in healed:
            nodes[n]['healed'] = True
        effective = effective_threshold(healing, offline)
        warnings = []
        if not clustered:
            warnings.append('A standalone Incus server has no other member to heal its guests on')
        elif healing and not pools:
            warnings.append('No storage pool of this cluster is remote: Incus evacuates a member that stays down '
                            'and brings none of its guests back, their disks are on it')
        if healing and effective != healing:
            warnings.append(f'Incus waits cluster.offline_threshold ({offline} s) at least before it heals')
        return {'enabled': bool(healing) and clustered, 'healing_threshold': healing,
                'effective_threshold': effective, 'offline_threshold': offline, 'remote_pools': pools,
                'nodes': nodes, 'protected_vms': protected, 'protected_error': protected_error,
                'recovery_in_progress': recovering, 'healed': healed, 'healing_operation': healing_op,
                'clustered': clustered,
                'rebalance': self._ha_rebalance(cfg), 'warnings': warnings}

    def _ha_note_healed(self, member):
        """A cluster-member-healed event named this member (incus_events)."""
        with self._task_lock:
            if member in self._ha_healed or len(self._ha_healed) < HEALED_MAX:
                self._ha_healed[member] = self._mono()

    # -- the threshold -------------------------------------------------------------------

    def set_healing(self, settings, *, caller=None):
        """Set cluster.healing_threshold (seconds, 0 is off) for an admin. settings:
        {'healing_threshold': int, 'accept_local': bool (False)}. {'success': True,
        'healing_threshold', 'previous', 'effective_threshold', 'changed', 'warnings',
        'message', 'local_only' (switched on with no remote pool)} or {'success': False,
        'error', 'code', 'http_status'}."""
        why = pol.caller_refusal(caller, self.id)
        if why:
            return why.result()
        if not caller.is_admin:
            return dict(_failure('The healing of an Incus cluster is an admin setting', 403), code=pol.ADMIN_ONLY)
        bad = _settings_problem(settings)
        if bad:
            return dict(_failure(bad, 400), code=pol.BAD_REQUEST)
        wanted, accept_local = settings['healing_threshold'], settings.get('accept_local', False)
        if not self.is_connected or self._client is None:
            return dict(_failure('The Incus cluster is not connected', 503), code='INCUS_UNREACHABLE')
        if not self._clustered():
            return dict(_failure('A standalone Incus server does not heal: it has no other member', 400),
                        code='INCUS_NOT_CLUSTERED')
        if self.restricted:
            return dict(_failure(_restricted_error().message, 403), code='INCUS_RESTRICTED')
        warnings, local_only = [], False
        if wanted:
            if 'storage' not in self._step_ok:
                # not read is no "there is none"
                return dict(_failure('The storage pools of this cluster were not read yet', 503), code='INCUS_UNREAD')
            # MK Dec 2026 - the pools of now: an earlier read whose refreshes fail since still had a
            # remote pool that is gone, and healing went on without the local-only consent
            if not self.refresh_now('storage') or 'storage' in self._step_errors:
                return dict(_failure('The storage pools of this cluster could not be read now: whether one is remote '
                                     'is not known', 503), code='INCUS_UNREAD')
            if not self._ha_remote_pools():
                if not accept_local:
                    return dict(_failure('No storage pool of this cluster is remote: Incus would evacuate a member '
                                         'that stays down and bring none of its guests back. Set accept_local to '
                                         'switch it on anyway', 409), code='INCUS_NO_REMOTE_POOL')
                local_only = True
                warnings.append('No storage pool is remote: a member that stays down is evacuated and none of its '
                                'guests comes back')
        out = self._ha_write(wanted, warnings)
        if out.get('success'):
            out['local_only'] = local_only
        return out

    def _ha_write(self, wanted, warnings):
        """PATCH /1.0 with the ETag of the read right before it; a 412 once more."""
        for attempt in (1, 2):
            try:
                cfg, etag = self._ha_server(fresh=True)
            except IncusError as e:
                return _read_failure(e)
            previous = max(0, config_int(cfg, HEALING_KEY, 0))
            offline = config_int(cfg, OFFLINE_KEY, OFFLINE_DEFAULT)
            if previous == wanted:
                return self._ha_set_answer(wanted, previous, offline, False, warnings)
            try:
                self._client.patch(api_path(), {'config': {HEALING_KEY: str(wanted)}}, etag=etag)
            except IncusError as e:
                self._ha_forget()
                if e.status == 412 and attempt == 1:
                    self.logger.info('The cluster settings changed while the healing threshold was set, reading '
                                     'them again')
                    continue
                if e.status == 412:
                    return dict(_failure('The cluster settings changed twice while the healing threshold was set: '
                                         'read them again and retry', 409), code='INCUS_CHANGED')
                if e.status is None and e.code in LOST_CODES:
                    return self._ha_set_lost(wanted, previous, warnings, e)
                status = e.status if e.status in (400, 403) else 502
                return dict(_failure(f'Incus refused the healing threshold: {e.message}', status),
                            code='INCUS_REFUSED')
            self._ha_forget()
            self.logger.info(f'cluster.healing_threshold set from {previous} to {wanted} s')
            return self._ha_set_answer(wanted, previous, offline, True, warnings)
        return dict(_failure('The healing threshold was not set', 502), code='INCUS_REFUSED')

    def _ha_set_lost(self, wanted, previous, warnings, e):
        """The answer of the PATCH did not come: what Incus has now, read back. Never sent again."""
        try:
            cfg, _etag = self._ha_server(fresh=True)
        except IncusError:
            return dict(_failure(f'Incus did not answer ({e.message}) and the setting could not be read back: '
                                 'whether it was set is not known, read the healing status again', 504),
                        code='INCUS_LOST')
        now = max(0, config_int(cfg, HEALING_KEY, 0))
        if now != wanted:
            return dict(_failure(f'Incus did not answer ({e.message}) and has the healing threshold at {now} s: '
                                 'it was not set', 502), code='INCUS_LOST')
        self.logger.info(f'cluster.healing_threshold set from {previous} to {wanted} s (read back after a lost answer)')
        # the offline threshold of the read back too: another admin may have changed it meanwhile
        return self._ha_set_answer(wanted, previous, config_int(cfg, OFFLINE_KEY, OFFLINE_DEFAULT), True, warnings)

    def _ha_set_answer(self, wanted, previous, offline, changed, warnings):
        effective = effective_threshold(wanted, offline)
        warnings = list(warnings)
        if wanted and effective != wanted:
            warnings.append(f'Incus waits cluster.offline_threshold ({offline} s) at least before it heals')
        if not changed:
            message = f'The healing threshold is {wanted} s already' if wanted else 'Healing is off already'
        else:
            message = f'Incus heals a member that is down for {effective} s' if wanted else 'Healing switched off'
        return {'success': True, 'healing_threshold': wanted, 'previous': previous, 'effective_threshold': effective,
                'changed': changed, 'warnings': warnings, 'message': message}


def _settings_problem(settings):
    if not isinstance(settings, dict):
        return 'The settings are a JSON object'
    odd = sorted(str(k)[:40] for k in settings if k not in SETTING_KEYS)
    if odd:
        return f'The healing setting takes no {odd[0]}'
    value = settings.get('healing_threshold')
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= HEALING_MAX:
        return f'healing_threshold is whole seconds from 0 (off) to {HEALING_MAX}'
    if not isinstance(settings.get('accept_local', False), bool):
        return 'accept_local is true or false'
    return None


def _read_failure(e):
    if e.code == 'INCUS_RESTRICTED':
        return dict(_failure(e.message, 403), code=e.code)
    if e.status is None and e.code in LOST_CODES:
        return dict(_failure(f'The cluster settings could not be read: {e.message}', 503), code='INCUS_UNREACHABLE')
    return dict(_failure(f'The cluster settings could not be read: {e.message}', 502), code='INCUS_UNREAD')
