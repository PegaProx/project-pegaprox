# site recovery: the copy a failover leaves behind does not run again by itself (#806)
# MK Dec 2026
"""After an emergency failover the replica runs on the target cluster and the guest's old
copy is still on the source cluster: stopped by the outage, but with its onboot, its PVE HA
resource and every PegaProx path that starts guests intact. When the site came back the old
copy started again beside the one on the target, same MACs and addresses, two data sets.

Which copy counts is the guest's mark (site_recovery_vms.failed_over, set: the target's).
fence_state is the duty that follows from it for the copy at the source:

    ''       nothing owed
    owed     the copy has to be fenced as soon as its cluster takes a write
    fenced   seen fenced (network down, onboot 0, HA disabled, stopped, tagged)
    failed   the last try failed (fence_note), tried again every tick
    gone     there is no copy at the source (planned failover, deleted, VMID reused)
    review   a mark from before this release: an admin says which copy counts
    release  the source counts again, its copy still carries the fence: undone here

The loop below runs on the acting instance only. It reads each source cluster once per tick
(guests, HA resources, quorum), never per guest, and fences in this order per copy: one
config write with every NIC link_down=1 and onboot=0, the HA resource disabled, the stop, then
the tag and the note. Copies found running come first, so their network is down before
anything is spent on the rest. What the fence changes is written down (source_restore) and
synced before the first write to PVE, so a restart or a new active undoes exactly that.

PVE starts onboot and HA guests the moment its cluster has quorum, and before quorum nothing
can be written there. A stale copy can therefore run for a few seconds after its site comes
back; the loop polls such a cluster every 2 s and cuts the network with its first write.

The steps of a failover, failback or discard that are under way are in sr_phase and
sr_phase_task with the PVE task they wait on: a row with a phase and no live worker is
finished or undone from the task's end as PVE has it (reconcile)."""

import json
import logging
import threading
import time
from contextlib import contextmanager
from datetime import datetime

import gevent
from gevent.lock import BoundedSemaphore
from gevent.pool import Pool

from pegaprox.core import dbcrypto, ha
from pegaprox.core.db import get_db
from pegaprox.globals import cluster_managers
from pegaprox.utils.audit import log_audit
from pegaprox.utils.realtime import broadcast_sse
from pegaprox.utils.sanitization import sanitize_log_message as _sl

logger = logging.getLogger('pegaprox.site_recovery')

TAG_FENCED = 'pegaprox-sr-fenced'
TAG_ACTIVE = 'pegaprox-sr-active'
TAG_DETACHED = 'pegaprox-sr-detached'
REPLICA_TAG = 'pegaprox-replica'
# PVE renders the notes as markdown; HTML comments stay invisible there
NOTE_BEGIN = '<!-- pegaprox-sr:begin -->'
NOTE_END = '<!-- pegaprox-sr:end -->'

TICK = 10                # seconds between two passes
TICK_QUORUM_WAIT = 2     # while a source cluster with work answers but has no quorum
VERIFY_EVERY = 60        # fenced copies are looked at again this often
ONBOOT_BATCH = 100       # onboot is not in the guest list: that many config reads ...
ONBOOT_EVERY = 600       # ... per cluster in this time
PER_CLUSTER = 32         # writes in flight per cluster
PER_NODE = 4             # and per node
STOP_POLL = 2
HA_STOP_WAIT = 90        # an HA guest HA did not stop by then is set ignored and stopped here
STOP_WAIT = 60
BATCH = 50               # rows per prior record, sync and send_on
# a node's task list is asked from this long before PegaProx's own time: a node whose clock
# is behind files a start that came after the mark as one from before it
START_MARGIN = 600
START_SETTLE = 60        # a start task still under way is waited for this long
PROBE_TIMEOUT = 5        # a host that does not answer its API port in this time is away

OWED, FENCED, FAILED, GONE, REVIEW, RELEASE = 'owed', 'fenced', 'failed', 'gone', 'review', 'release'
HELD_STATES = (OWED, FENCED, FAILED, REVIEW)


def _pause(seconds):
    time.sleep(seconds)


def _now():
    return time.time()


def _stamp():
    return datetime.utcnow().isoformat()


def _epoch(iso):
    """Seconds of a UTC time as the rows keep it, None when it cannot be read."""
    try:
        return (datetime.fromisoformat(str(iso)) - datetime(1970, 1, 1)).total_seconds()
    except (TypeError, ValueError):
        return None


class PveError(Exception):
    pass


# --- rows in use by a worker ----------------------------------------------------------------

_busy = set()
_busy_lock = threading.Lock()


def claim(row_id):
    """The row for one actor: a worker on it or the loop. False when the other has it."""
    with _busy_lock:
        if row_id in _busy:
            return False
        _busy.add(row_id)
        return True


def let_go(row_id):
    with _busy_lock:
        _busy.discard(row_id)


@contextmanager
def holding(row_id):
    """The row for a worker until the block ends; waits for a pass of the loop on it."""
    while not claim(row_id):
        gevent.sleep(0.2)
    try:
        yield
    finally:
        let_go(row_id)


# --- the rows -------------------------------------------------------------------------------

ROW_SQL = ("SELECT v.*, p.name AS plan_name, p.source_cluster AS source_cluster, "
           "p.target_cluster AS target_cluster FROM site_recovery_vms v "
           "JOIN site_recovery_plans p ON p.id = v.plan_id")
# the loop's question each tick, on the partial index idx_sr_vms_fence
DUE_WHERE = "(v.failed_over > '' OR v.fence_state != '' OR v.sr_phase != '')"

_COLS = frozenset(('fence_state', 'fence_note', 'fence_at', 'source_diverged', 'source_restore',
                   'sr_phase', 'sr_phase_task', 'failback_base', 'failed_over', 'failed_over_at',
                   'failed_over_vmid', 'target_started'))


def parse(row):
    """A row as a dict with source_restore and sr_phase_task read."""
    r = dict(row)
    for k in ('source_restore', 'sr_phase_task'):
        try:
            v = json.loads(r.get(k) or '{}')
        except (TypeError, ValueError):
            v = {}
        r[k] = v if isinstance(v, dict) else {}
    return r


def row(row_id):
    got = get_db().query_one(ROW_SQL + ' WHERE v.id = ?', (row_id,))
    return parse(got) if got else None


def save(row_id, **cols):
    """Write fence columns of one row. Dicts go in as JSON."""
    bad = set(cols) - _COLS
    if bad:
        raise ValueError(f'not a fence column: {sorted(bad)}')
    vals = [json.dumps(v) if isinstance(v, dict) else v for v in cols.values()]
    get_db().execute(f"UPDATE site_recovery_vms SET {', '.join(f'{k} = ?' for k in cols)} WHERE id = ?",
                     (*vals, row_id))


def synced(what, send=True):
    """On disk, and to the members of an automatic group at once. Raises OSError when the
    sync fails: what was to follow must not happen."""
    dbcrypto.sync_wal(get_db().db_path)
    if send:
        ha.send_on(what)


def set_phase(row_id, phase, task=None, send=False, **cols):
    """The step under way on a row, on disk. Sent on to the members only with send: a send
    walks the shared tables (about 0.4 s at 10k guests), so a step's phase goes along with
    the next write that is sent anyway (the prior record, the mark), and only the move of a
    failback, which a new active must not mistake for a stale copy coming back, sends its own."""
    save(row_id, sr_phase=phase, sr_phase_task=dict(task or {}) if phase else '', **cols)
    synced(f'the step under way on recovery guest {row_id}', send=send)


def note_task(row_id, upid, node=None, cluster=None, step=None):
    """The PVE task a step now waits on, before the wait: a restart reads its end."""
    r = row(row_id)
    if not r or not r['sr_phase']:
        return
    task = dict(r['sr_phase_task'])
    task['upid'] = upid
    if node:
        task['node'] = node
    if cluster:
        task['cluster'] = cluster
    if step:
        task['step'] = step
    save(row_id, sr_phase_task=task)
    synced(f'the task of recovery guest {row_id}', send=False)


def _cluster_name(cid):
    mgr = cluster_managers.get(cid)
    name = getattr(getattr(mgr, 'config', None), 'name', None)
    return name if isinstance(name, str) and name else cid


def _sid(kind, vmid):
    return f"{'ct' if kind == 'lxc' else 'vm'}:{int(vmid)}"


def _kind(row_):
    return 'lxc' if (row_.get('vm_type') or 'qemu') == 'lxc' else 'qemu'


def _tags(value):
    return [t.strip() for t in str(value or '').replace(',', ';').split(';') if t.strip()]


def _onboot(cfg):
    try:
        return 1 if int(str((cfg or {}).get('onboot', 0) or 0).strip() or 0) else 0
    except (TypeError, ValueError):
        return 0


def _nets(kind, cfg):
    if kind != 'qemu':
        return {}
    return {k: v for k, v in (cfg or {}).items()
            if k.startswith('net') and k[3:].isdigit() and isinstance(v, str)}


def link_down(line, down=True):
    """A netN line with link_down set (or taken out)."""
    parts = [p for p in str(line).split(',') if p and not p.startswith('link_down=')]
    if down:
        parts.append('link_down=1')
    return ','.join(parts)


def _is_down(line):
    return any(p.strip() == 'link_down=1' for p in str(line).split(','))


def fingerprint(kind, cfg):
    """What tells this guest from another one later given its VMID: the SMBIOS uuid QEMU got
    at its creation, and the creation time PVE keeps in meta. '' for a container, whose copy
    carries the note token instead."""
    if kind != 'qemu':
        return ''
    out = []
    for part in str((cfg or {}).get('smbios1') or '').split(','):
        if part.startswith('uuid='):
            out.append(part)
    for part in str((cfg or {}).get('meta') or '').split(','):
        if part.startswith('ctime='):
            out.append(part)
    return ','.join(out)


def strip_note(text):
    text = str(text or '')
    a = text.find(NOTE_BEGIN)
    if a < 0:
        return text
    b = text.find(NOTE_END, a)
    if b < 0:
        return text[:a]
    rest = text[b + len(NOTE_END):]
    return text[:a] + rest.lstrip('\n')


def _note_token(row_):
    return f"sr:{row_['plan_id']}:{row_['id']}"


def note_block(row_, text):
    return f"{NOTE_BEGIN}\n{text} {_note_token(row_)}\n{NOTE_END}\n"


# --- one cluster as a pass sees it --------------------------------------------------------------

class Site:
    """A cluster in one pass: its guests, HA resources and quorum read once, and the calls."""

    def __init__(self, cid, mgr=None):
        self.cid = cid
        self.mgr = mgr if mgr is not None else cluster_managers.get(cid)
        self.name = _cluster_name(cid)
        self.guests = None
        self.ha = None
        self.quorate = None
        self.nodes = {}
        self.calls = 0
        self._node_locks = {}

    def why_not(self):
        """Why nothing can be written to this cluster from here now, None when it can."""
        from pegaprox.core import federation
        if self.mgr is None:
            return f"cluster '{self.cid}' is not configured in PegaProx"
        if getattr(getattr(self.mgr, 'config', None), 'paused', False) is True:
            return f"'{self.name}' is paused in PegaProx"
        if not getattr(self.mgr, 'is_connected', False):
            return f"waiting for '{self.name}' to be reachable"
        try:
            if federation.enabled() and not federation.worker_takes_writes_for(self.cid):
                return f"another PegaProx instance holds the federation lease on '{self.name}'"
        except Exception as e:
            return f"the federation lease on '{self.name}' could not be read: {e}"
        return None

    def _url(self, path):
        return f"https://{self.mgr.host}:{self.mgr.api_port}/api2/json{path}"

    def get(self, path, params=None):
        self.calls += 1
        r = self.mgr._api_get(self._url(path), params=params) if params else self.mgr._api_get(self._url(path))
        if getattr(r, 'status_code', 0) != 200:
            raise PveError(f"{path}: HTTP {getattr(r, 'status_code', '?')} {str(getattr(r, 'text', ''))[:200]}")
        try:
            return r.json().get('data')
        except Exception as e:
            raise PveError(f'{path}: unreadable answer ({e})')

    def write(self, method, path, data=None, params=None, what=None):
        """Every change the fence sends to a cluster, each one after its own confirm round:
        a leader that lost its lease writes nothing more (#625)."""
        if method not in ('PUT', 'POST', 'DELETE'):
            raise ValueError(method)
        kw = {}
        if data is not None:
            kw['data'] = data
        if params is not None:
            kw['params'] = params
        if not ha.confirm_step(what or f'site recovery: {method} {path} on {self.cid}'):
            raise PveError('this instance does not hold the lease of its group')
        self.calls += 1
        if method == 'PUT':
            r = self.mgr._api_put(self._url(path), **kw)
        elif method == 'POST':
            r = self.mgr._api_post(self._url(path), **kw)
        else:
            r = self.mgr._api_delete(self._url(path), **kw)
        if getattr(r, 'status_code', 0) != 200:
            raise PveError(f"{method} {path}: HTTP {getattr(r, 'status_code', '?')} "
                           f"{str(getattr(r, 'text', ''))[:200]}")
        try:
            return r.json().get('data')
        except Exception:
            return None

    def read(self, guests=True, ha_res=True):
        """The pass's reads. Raises PveError (or the transport's error) when one fails."""
        status = self.get('/cluster/status') or []
        quorate, nodes = None, {}
        for e in status:
            if not isinstance(e, dict):
                continue
            if e.get('type') == 'cluster':
                quorate = bool(e.get('quorate'))
            elif e.get('type') == 'node':
                nodes[e.get('name')] = bool(e.get('online'))
        # a single node without a cluster has no quorum to lose
        self.quorate = True if quorate is None else quorate
        self.nodes = nodes
        if guests:
            self.guests = {}
            for g in self.get('/cluster/resources', {'type': 'vm'}) or []:
                try:
                    self.guests[int(g.get('vmid'))] = g
                except (TypeError, ValueError):
                    continue
        if ha_res:
            self.ha = {h.get('sid'): h for h in (self.get('/cluster/ha/resources') or [])
                       if isinstance(h, dict) and h.get('sid')}
        return self

    def refresh_guests(self):
        self.guests = {}
        for g in self.get('/cluster/resources', {'type': 'vm'}) or []:
            try:
                self.guests[int(g.get('vmid'))] = g
            except (TypeError, ValueError):
                continue

    def node_lock(self, node):
        lock = self._node_locks.get(node)
        if lock is None:
            lock = self._node_locks[node] = BoundedSemaphore(PER_NODE)
        return lock

    def config(self, node, kind, vmid):
        return self.get(f'/nodes/{node}/{kind}/{int(vmid)}/config') or {}

    def put_config(self, node, kind, vmid, data, what=None):
        return self.write('PUT', f'/nodes/{node}/{kind}/{int(vmid)}/config', data=data, what=what)

    def task(self, node, upid):
        """{status: running|stopped, exitstatus} of a task, PveError when unreadable."""
        return self.get(f'/nodes/{node}/tasks/{upid}/status') or {}

    def tasks_since(self, node, vmid, since, typefilter):
        return self.get(f'/nodes/{node}/tasks', {'vmid': int(vmid), 'since': int(since),
                                                  'typefilter': typefilter, 'source': 'all',
                                                  'limit': 50}) or []

    def wait_task(self, node, upid, timeout=600):
        """('ok'|'failed', detail) once the task ended, ('running', '') after timeout."""
        until = _now() + timeout
        while True:
            st = self.task(node, upid)
            if st.get('status') == 'stopped':
                ex = str(st.get('exitstatus') or '')
                return ('ok' if ex == 'OK' or ex.startswith('WARNINGS') else 'failed'), ex
            if _now() >= until:
                return 'running', ''
            _pause(STOP_POLL)


# --- a cluster PegaProx has as away -------------------------------------------------------------

_reconnects = {}         # cluster id -> the greenlet logging in to it now
_reconnect_at = {}       # cluster id -> when that try began


def reconnect(cid, every=TICK):
    """Log in to a cluster PegaProx has as not connected, in the background and at most
    once per `every` seconds; once it works the loop's next pass comes at once. True when a
    try was started.

    Nobody else does it for sure: the broadcast loop reconnects only while a browser has the
    UI open, and the manager's own loop once per check interval (5 minutes by default, five
    times that for a cluster without balancing). A site back from its outage starts its
    onboot and HA guests at quorum, and the copies a failover left there ran in service
    until something logged in again."""
    mgr = cluster_managers.get(cid)
    if mgr is None or getattr(mgr, 'is_connected', False) \
            or getattr(getattr(mgr, 'config', None), 'paused', False) is True \
            or not callable(getattr(mgr, 'connect_to_proxmox', None)):
        return False
    busy = _reconnects.get(cid)
    if busy is not None and not busy.dead:
        return False
    now = _now()
    if cid in _reconnect_at and now - _reconnect_at[cid] < every:
        return False
    _reconnect_at[cid] = now

    def go():
        try:
            if mgr.connect_to_proxmox():
                logger.info(f"[SR] '{_cluster_name(cid)}' answers again: the copies held there are looked at now")
                kick()
        except Exception as e:
            logger.debug(f"[SR] login to {cid} failed: {e}")
    _reconnects[cid] = gevent.spawn(ha.as_job(go, f'site recovery: logging in to {cid} again'))
    return True


def answers(mgr, timeout=PROBE_TIMEOUT):
    """Whether any host of the cluster answers on its API port, without logging in: every
    host silent is an outage; a 401, a 5xx or a login PegaProx cannot make is an answer,
    a cluster that is up. The flag is_connected is no such statement: three failed calls of
    anybody set it, and only a reconnect clears it."""
    import requests
    from pegaprox.models.tasks import failover_hosts_of, via_proxy_of
    cfg = getattr(mgr, 'config', None)
    hosts = []
    # behind a reverse proxy the proxy alone: a node address past it says nothing of the door,
    # and neither does a connected host left from before the switch or the proxy's move
    first = [] if via_proxy_of(cfg) else [getattr(mgr, 'current_host', None)]
    for h in first + [getattr(cfg, 'host', None)] + failover_hosts_of(cfg):
        if isinstance(h, str) and h and h not in hosts:
            hosts.append(h)
    if not hosts:
        return False
    port = getattr(mgr, 'api_port', None) or 8006
    bracket = getattr(mgr, '_bracket_ipv6', None) or (lambda h: h)

    def unread(response, **_kwargs):
        # NS Jan 2027 - that it answered is all this asks: what it answered stays on the
        # wire. requests read it whole and unpacked, a megabyte of gzip a gigabyte here
        response._content = b''
        response.close()

    def one(h):
        # a connection made is an answer: a TLS handshake that fails or a proxy that hangs
        # after it is a host that is up; no connection at all is one that is away
        try:
            requests.get(f"https://{bracket(h)}:{port}/api2/json/version", timeout=timeout,
                         allow_redirects=False, hooks={'response': [unread]})
            return True
        except requests.exceptions.SSLError:
            return True
        except requests.exceptions.ConnectTimeout:
            return False
        except requests.exceptions.ReadTimeout:
            return True
        except Exception:
            return False
    jobs = [gevent.spawn(one, h) for h in hosts]
    gevent.joinall(jobs, timeout=timeout * 2 + 1)
    return any(j.value is True for j in jobs)


def node_of_upid(upid):
    parts = str(upid or '').split(':')
    return parts[1] if len(parts) > 2 and parts[0] == 'UPID' else None


def task_end(site, task):
    """'ok', 'failed', 'running' or None (not readable) for a step's recorded task."""
    upid = (task or {}).get('upid')
    node = (task or {}).get('node') or node_of_upid(upid)
    if not upid or not node:
        return None
    try:
        st = site.task(node, upid)
    except Exception:
        return None
    if st.get('status') == 'stopped':
        ex = str(st.get('exitstatus') or '')
        return 'ok' if ex == 'OK' or ex.startswith('WARNINGS') else 'failed'
    return 'running'


# --- the fence of one copy, in steps ------------------------------------------------------------

class Copy:
    """One source copy in a pass."""

    def __init__(self, row_, site):
        self.row = row_
        self.site = site
        self.vmid = int(row_['vmid'])
        self.kind = _kind(row_)
        self.sid = _sid(self.kind, self.vmid)
        self.entry = (site.guests or {}).get(self.vmid)
        self.node = (self.entry or {}).get('node')
        self.cfg = None
        self.prior = dict(row_.get('source_restore') or {})
        self.prior_new = False
        self.err = None
        self.gone = None
        self.was_running = self.running
        self.cut = self.ha_done = self.stopped = self.marked = False
        self.node_down = False
        self.live_net = False
        self.diverged_why = ''
        self.newly_diverged = False
        # taken over by a run of its plan between this pass's read and its first write: the
        # pass leaves the row to that run and writes nothing for it
        self.skip = False
        self.looked = False       # the row read again before the first write
        self.notes = []

    @property
    def running(self):
        return (self.entry or {}).get('status') == 'running'

    @property
    def ha_entry(self):
        return (self.site.ha or {}).get(self.sid)

    @property
    def ok(self):
        return self.err is None and self.gone is None

    def fail(self, what, e):
        if self.err is None:
            node_down = self.node and self.site.nodes.get(self.node) is False
            if node_down:
                self.err = (f"node {self.node} is offline: "
                            + ('HA disabled, ' if self.ha_done else '')
                            + f"the rest waits for the node ({what}: {e}); the copy cannot run while "
                              f"{self.node} is down")
            else:
                self.err = f'{what}: {e}'


def _ours(cfg):
    return TAG_FENCED in _tags(cfg.get('tags')) or NOTE_BEGIN in str(cfg.get('description') or '')


def _job_record(row_):
    """The source boot settings the replication job last recorded, {} when none."""
    db = get_db()
    job = None
    if row_.get('replication_job_id'):
        job = db.query_one('SELECT source_onboot, source_ha FROM cross_cluster_replications WHERE id = ?',
                           (row_['replication_job_id'],))
    if job is None:
        job = db.query_one('SELECT source_onboot, source_ha FROM cross_cluster_replications WHERE vmid = ? '
                           'AND source_cluster = ? AND target_cluster = ? LIMIT 1',
                           (row_['vmid'], row_['source_cluster'], row_['target_cluster']))
    if not job:
        return {}
    out = {}
    if job['source_onboot'] is not None:
        out['onboot'] = int(job['source_onboot'])
    try:
        out['ha'] = json.loads(job['source_ha']) if job['source_ha'] else None
    except (TypeError, ValueError):
        pass
    return out


def _locate(c):
    """Step 0: the copy found, its config read, and what the fence will change recorded.
    Sets c.gone when there is no copy of this guest under the VMID any more."""
    if c.entry is None:
        c.gone = f"no guest {c.vmid} on '{c.site.name}' any more"
        return
    try:
        c.cfg = c.site.config(c.node, c.kind, c.vmid)
    except Exception as e:
        if c.node and c.site.nodes.get(c.node) is False:
            # its node is down: nothing of the guest can be read or written there, but its
            # HA resource is the cluster's and is disabled now (PVE HA would recover the copy
            # onto another node). What the HA list and the job know is recorded for that; the
            # rest once the node is back
            c.node_down = True
            if not c.prior.get('recorded_at'):
                ha_e = c.ha_entry
                c.prior = dict(_job_record(c.row))
                c.prior.update({
                    'ha': ({k: ha_e.get(k) for k in ('sid', 'state', 'group', 'max_restart', 'max_relocate',
                                                      'comment') if ha_e.get(k) not in (None, '')}
                           if ha_e else None),
                    'nets': None, 'tags': None, 'fingerprint': '', 'recorded_at': _stamp(), 'partial': True})
                c.prior_new = True
            return
        c.fail('config not read', e)
        return
    # a copy that runs with a NIC up is in service: its clients write to it (a container's
    # network is not cut, only stopped)
    c.live_net = (any(not _is_down(v) for v in _nets(c.kind, c.cfg).values()) if c.kind == 'qemu'
                  else any(k.startswith('net') and k[3:].isdigit() for k in c.cfg))
    fp = fingerprint(c.kind, c.cfg)
    if c.prior.get('partial') and not _ours(c.cfg):
        # the node is back: the record made while it was down gets what only it could say
        c.prior.update({'onboot': _onboot(c.cfg), 'nets': _nets(c.kind, c.cfg), 'tags': c.cfg.get('tags') or '',
                        'fingerprint': fp})
        c.prior.pop('partial', None)
        c.prior_new = True
        return
    if c.prior.get('fingerprint') and fp and fp != c.prior['fingerprint']:
        c.gone = f"VMID {c.vmid} on '{c.site.name}' holds another guest now"
        return
    if c.kind == 'lxc' and NOTE_BEGIN in str(c.cfg.get('description') or '') \
            and _note_token(c.row) not in str(c.cfg.get('description') or '') and c.prior.get('recorded_at'):
        c.gone = f"CT {c.vmid} on '{c.site.name}' carries the note of another guest"
        return
    if c.prior.get('recorded_at'):
        return
    if _ours(c.cfg):
        # fenced before and the record lost on the way (a new active without the last sync):
        # what the replication job last saw of the source is the best there is
        c.prior = dict(_job_record(c.row), from_job=True)
        c.prior.update({'nets': None, 'fingerprint': fp, 'recorded_at': _stamp(),
                        'tags': ';'.join(t for t in _tags(c.cfg.get('tags')) if t not in (TAG_FENCED, TAG_DETACHED))})
    else:
        ha_e = c.ha_entry
        c.prior = {
            'onboot': _onboot(c.cfg),
            'ha': ({k: ha_e.get(k) for k in ('sid', 'state', 'group', 'max_restart', 'max_relocate', 'comment')
                    if ha_e.get(k) not in (None, '')} if ha_e else None),
            'nets': _nets(c.kind, c.cfg),
            'tags': c.cfg.get('tags') or '',
            'fingerprint': fp,
            'recorded_at': _stamp(),
        }
    c.prior_new = True


# MK Dec 2026 - rows whose record went into the database and not onto the disk: the pass that
# wrote it stopped there, and the next one finds the record and would change the copy
# without it being any safer on disk than before
_record_unsynced = set()


def _record(copies, what):
    """The priors found in step 0, written and sent on before any of them is changed. A
    record an earlier pass could not sync is synced again first."""
    fresh = [c for c in copies if c.prior_new]
    again = [c for c in copies if not c.prior_new and c.ok and c.row['id'] in _record_unsynced]
    if not fresh and not again:
        return True
    if fresh:
        db = get_db()
        cur = db.conn.cursor()
        cur.executemany('UPDATE site_recovery_vms SET source_restore = ? WHERE id = ?',
                        [(json.dumps(c.prior), c.row['id']) for c in fresh])
        db.conn.commit()
    try:
        synced(what)
    except OSError as e:
        for c in fresh + again:
            _record_unsynced.add(c.row['id'])
            c.fail('what the fence changes could not be synced to disk', e)
        return False
    for c in fresh:
        c.prior_new = False
        c.row['source_restore'] = c.prior
    for c in fresh + again:
        _record_unsynced.discard(c.row['id'])
    return True


def _taken(c):
    """True when a run of the plan took the guest since the pass read its row (a failback, an
    undo): read again right before the first write to the copy, once per copy."""
    if c.row.get('_worker') or c.looked:
        return False
    c.looked = True
    fresh = row(c.row['id'])
    if not fresh or fresh['sr_phase'] or not fresh['failed_over'] \
            or fresh['fence_state'] not in (OWED, FAILED, FENCED):
        c.err = 'a run of the plan took the guest over'
        c.skip = True
        return True
    return False


def _cut(c):
    """Step 1: every NIC link_down=1 and onboot 0, in one config write."""
    if not c.ok:
        return
    if c.node_down:
        c.fail('network and onboot not changed', 'the node does not answer')
        return
    data = {}
    if _onboot(c.cfg):
        data['onboot'] = 0
    for k, line in _nets(c.kind, c.cfg).items():
        if not _is_down(line):
            data[k] = link_down(line)
    if data:
        if _taken(c):
            return
        try:
            with c.site.node_lock(c.node):
                c.site.put_config(c.node, c.kind, c.vmid, data,
                                  what=f'fencing {c.sid} on {c.site.cid}: network down, onboot off')
        except Exception as e:
            c.fail('network and onboot not changed', e)
            return
        c.cfg.update(data)
    c.cut = True


def _ha_off(c):
    """Step 2: the HA resource disabled, so HA neither starts nor recovers the copy."""
    if not c.ok:
        return
    h = c.ha_entry
    if h and h.get('state') not in ('disabled', 'ignored'):
        # MK Dec 2026 - a stopped copy gets this write before its config write: a failback that
        # ended between the pass's read of the rows and its claim had its HA resource disabled
        # at home, only the config write looked at the row again
        if _taken(c):
            return
        try:
            c.site.write('PUT', f'/cluster/ha/resources/{c.sid}', data={'state': 'disabled'},
                         what=f'fencing {c.sid} on {c.site.cid}: HA disabled')
        except Exception as e:
            c.fail('HA resource not disabled', e)
            return
        h['state'] = 'disabled'
    c.ha_done = True


def _diverged(c):
    """Why both copies took writes since the failover, '' when they did not: the copy ran
    through it (its uptime reaches back past the mark), or it is found running with its
    network up, started after the failover (a site back from its outage, a rollback, a
    start in PVE). How long it served clients PegaProx cannot tell from outside, so any
    time with the network up counts; the failback and the discard ask for the
    acknowledgment then."""
    up = (c.entry or {}).get('uptime')
    at = _epoch(c.row.get('failed_over_at'))
    try:
        up = float(up or 0)
    except (TypeError, ValueError):
        up = 0.0
    if up and at is not None and up >= _now() - at:
        return 'it ran through the failover'
    if c.live_net:
        return (f"it was started after the failover and ran {int(up)} s with its network up"
                if up else 'it was started after the failover and ran with its network up')
    return ''


def _ask_stop(c):
    """Step 3, the request: HA stops a guest it manages once it is disabled; a QEMU guest
    whose network is down live gets a shutdown that turns into a stop after 30 s, anything
    else a stop."""
    if not c.ok or not c.running:
        c.stopped = c.ok and not c.running
        return
    why = _diverged(c)
    if why:
        c.diverged_why = why
        if not c.row.get('source_diverged'):
            # written for the sweep at once (_note_diverged), said per plan with the pass
            c.row['source_diverged'] = 1
            c.newly_diverged = True
    h = c.ha_entry
    if h and h.get('state') != 'ignored':
        return  # HA stops it
    hot = str((c.cfg or {}).get('hotplug', 'network') or '')
    live_cut = c.kind == 'qemu' and hot not in ('0', '') and ('network' in hot or hot == '1')
    base = f'/nodes/{c.node}/{c.kind}/{c.vmid}/status'
    try:
        with c.site.node_lock(c.node):
            if live_cut:
                c.site.write('POST', f'{base}/shutdown', data={'timeout': 30, 'forceStop': 1},
                             what=f'fencing {c.sid} on {c.site.cid}: shutdown')
            else:
                c.site.write('POST', f'{base}/stop', data={}, what=f'fencing {c.sid} on {c.site.cid}: stop')
    except Exception as e:
        c.fail('not stopped', e)


def _late_starts(site, watch):
    """The copies of `watch` (stopped at the pass's read) that the guest list just read shows
    running: entry taken over, the stop asked for."""
    late = []
    for c in watch:
        g = site.guests.get(c.vmid)
        if c.ok and g is not None and g.get('status') == 'running':
            c.entry = g
            late.append(c)
    if late:
        logger.warning(f"[SR] {_vmid_text(c.vmid for c in late)} on '{site.name}' started while the pass fenced "
                       f"them: stopped as well")
        _bounded(site, late, _ask_stop)
        _note_diverged([c for c in late if c.newly_diverged])
    return [c for c in late if c.ok]


def _wait_stopped(site, copies, also=()):
    """Step 3, the wait: one guest list per poll for all of them. HA guests HA did not
    stop in time are set ignored and stopped directly. also: the copies stopped at the
    pass's read; the first look of the wait (one of its own when nothing runs) asks
    about them too, and one found running is waited for as well."""
    waiting = [c for c in copies if c.ok and c.running]
    watch = [c for c in also if c.ok]
    if not waiting and watch:
        try:
            site.refresh_guests()
        except Exception as e:
            for c in watch:
                c.fail('state after the fence not read', e)
            return
        waiting, watch = _late_starts(site, watch), []
    if not waiting:
        for c in copies:
            if c.ok:
                c.stopped = True
        return
    start = _now()
    escalated = False
    while waiting:
        _pause(STOP_POLL)
        try:
            site.refresh_guests()
        except Exception as e:
            for c in waiting + watch:
                c.fail('stop not seen', e)
            return
        if watch:
            waiting += _late_starts(site, watch)
            watch = []
        left = []
        for c in waiting:
            g = site.guests.get(c.vmid)
            if g is None or g.get('status') != 'running':
                c.stopped = True
                c.entry = g
            else:
                left.append(c)
        waiting = left
        took = _now() - start
        if waiting and not escalated and took >= HA_STOP_WAIT:
            escalated = True
            for c in waiting:
                h = c.ha_entry
                try:
                    if h and h.get('state') != 'ignored':
                        site.write('PUT', f'/cluster/ha/resources/{c.sid}', data={'state': 'ignored'},
                                   what=f'fencing {c.sid}: HA ignored')
                        h['state'] = 'ignored'
                    site.write('POST', f'/nodes/{c.node}/{c.kind}/{c.vmid}/status/stop', data={},
                               what=f'fencing {c.sid}: stop')
                    c.notes.append('HA did not stop it, set ignored and stopped')
                except Exception as e:
                    c.fail('not stopped', e)
            waiting = [c for c in waiting if c.ok]
        if waiting and took >= HA_STOP_WAIT + STOP_WAIT:
            for c in waiting:
                c.fail('still running', f'not stopped after {int(took)} s')
            return
    for c in copies:
        if c.ok and not c.running:
            c.stopped = True


def _mark(c):
    """Step 4: the tag and the note. A cluster that refuses them (restricted tags, a full
    description) leaves the copy fenced all the same, with that said in fence_note."""
    if not c.ok:
        return
    tags = _tags(c.cfg.get('tags'))
    desc = str(c.cfg.get('description') or '')
    want_note = (f"**PegaProx Site Recovery:** this copy is NOT authoritative since "
                 f"{str(c.row.get('failed_over_at') or '')[:19].replace('T', ' ')} UTC. Plan "
                 f"'{c.row.get('plan_name') or ''}' failed the guest over to "
                 f"'{_cluster_name(c.row.get('target_cluster'))}' as "
                 f"{int(c.row.get('failed_over_vmid') or c.vmid)}. PegaProx keeps it stopped: fail back "
                 f"or discard in PegaProx.")
    data = {}
    if TAG_FENCED not in tags:
        data['tags'] = ';'.join(tags + [TAG_FENCED])
    if _note_token(c.row) not in desc:
        data['description'] = note_block(c.row, want_note) + strip_note(desc)
    if data:
        try:
            with c.site.node_lock(c.node):
                c.site.put_config(c.node, c.kind, c.vmid, data, what=f'fencing {c.sid}: tag and note')
            c.cfg.update(data)
        except Exception as e:
            c.notes.append(f'tag and note not written: {e}')
            return
    c.marked = True


def _bounded(site, copies, step):
    if not copies:
        return
    pool = Pool(PER_CLUSTER)
    for c in copies:
        pool.spawn(_safe, step, c)
    pool.join()


def _safe(step, c):
    try:
        step(c)
    except Exception as e:
        c.fail(step.__name__.strip('_'), e)


def _batches(items, n=BATCH):
    for i in range(0, len(items), n):
        yield items[i:i + n]


def sweep(site, rows, worker=False):
    """Fence the copies of `rows` on `site` (read this pass), running ones first.
    Returns the Copy objects with what happened to each."""
    copies = []
    for r in rows:
        if worker:
            r['_worker'] = True
        copies.append(Copy(r, site))
    running = [c for c in copies if c.running]
    stopped = [c for c in copies if not c.running]
    what = f"what the fence changes on '{site.name}'"
    # (a) the running ones: recorded, then the network down
    for part in _batches(running):
        _bounded(site, part, _locate)
        _record(part, what)
        _bounded(site, part, _cut)
    # (b) their HA resources, then (c) the stop requests
    _bounded(site, [c for c in running if c.ok], _ha_off)
    _bounded(site, [c for c in running if c.ok], _ask_stop)
    _note_diverged([c for c in running if c.newly_diverged])
    # (d) the stopped ones: recorded, HA off, network down and onboot off
    for part in _batches(stopped):
        _bounded(site, part, _locate)
        _record(part, what)
        _bounded(site, [c for c in part if c.ok], _ha_off)
        _bounded(site, [c for c in part if c.ok], _cut)
    # MK Dec 2026 - stopped as of this pass's read is not stopped now: PVE HA applies the
    # disable after the write returns, and a start the LRM had dispatched can finish after
    # the read. The wait looks at them again; one that runs takes the way of the running ones
    _wait_stopped(site, running, also=stopped)
    for c in stopped:
        if c.ok and not c.running:
            c.stopped = True
    # (e) tag and note
    _bounded(site, [c for c in copies if c.ok], _mark)
    return copies


def _vmid_text(vmids):
    return ', '.join(str(v) for v in vmids)


def _note_diverged(copies):
    """source_diverged of the copies found in service beside the failed-over one, in one
    write, before their stop is waited for: a pass cut short there keeps it."""
    if not copies:
        return
    db = get_db()
    cur = db.conn.cursor()
    cur.executemany('UPDATE site_recovery_vms SET source_diverged = 1 WHERE id = ?', [(c.row['id'],) for c in copies])
    db.conn.commit()


def _say_diverged(copies):
    """One critical line and one audit entry per plan for the copies this pass found in
    service beside the failed-over one: a site back with thousands of them is a handful of
    lines, each naming its guests."""
    by_plan = {}
    for c in copies:
        if c.newly_diverged:
            by_plan.setdefault(c.row['plan_id'], []).append(c)
    def names(vmids):
        vmids = sorted(vmids)
        return ', '.join(str(v) for v in vmids[:50]) + (f' and {len(vmids) - 50} more' if len(vmids) > 50 else '')

    for items in by_plan.values():
        c0 = items[0]
        plan = _sl(c0.row.get('plan_name') or '')
        listed = names(c.vmid for c in items)
        if len(items) == 1:
            how = c0.diverged_why
        else:
            through = [c.vmid for c in items if 'through' in c.diverged_why]
            later = [c.vmid for c in items if 'through' not in c.diverged_why]
            how = '; '.join(([f'{names(through)} ran through the failover'] if through else [])
                            + ([f'{names(later)} were started after it, their network up'] if later else []))
        logger.critical(f"[SR] plan '{plan}': the copies of {listed} on '{c0.site.name}' ran in service beside "
                        f"the failed-over ones ({how}): both copies took writes since. Stopping the ones at the source")
        log_audit('system', 'site_recovery.source_diverged',
                  f"Plan '{plan}': the copies of {listed} on '{c0.site.name}' ran in service beside the failed-over "
                  f"ones ({how}), both copies took writes; they are stopped and kept for salvage",
                  cluster=c0.site.name, cluster_id=c0.site.cid)
        for c in items:
            c.newly_diverged = False


def outcome(c):
    """(fence_state, note) a pass leaves for the copy."""
    if c.gone:
        return GONE, c.gone
    if c.err:
        return FAILED, c.err
    bits = []
    if c.was_running:
        bits.append('was running: network cut and stopped')
    else:
        bits.append('stopped, onboot off' + (', network down' if c.kind == 'qemu' else ''))
    if c.diverged_why:
        bits.append(f'{c.diverged_why} (both copies took writes)')
    elif c.row.get('source_diverged'):
        bits.append('ran beside the failed-over copy before (both copies took writes)')
    bits.extend(c.notes)
    return FENCED, '; '.join(bits)


def finish(copies, audit=True, refenced=False):
    """Write what a pass did in one transaction, and audit what changed: one line per plan
    and outcome with the guests in it (a site that comes back with thousands of copies is
    a handful of lines, not thousands); a copy fenced again is said on its own. Returns the
    plan ids touched."""
    if not copies:
        return set()
    _say_diverged([c for c in copies if not c.skip])
    plans = set()
    now = _stamp()
    out = []
    said = {}
    for c in copies:
        if c.skip:
            continue
        state, note = outcome(c)
        out.append((state, note[:500], now, c.row['id']))
        plans.add(c.row['plan_id'])
        if audit and (state != c.row.get('fence_state') or refenced):
            said.setdefault((c.row['plan_id'], state), []).append((c, note))
    db = get_db()
    cur = db.conn.cursor()
    cur.executemany('UPDATE site_recovery_vms SET fence_state = ?, fence_note = ?, fence_at = ? WHERE id = ?', out)
    db.conn.commit()
    for (_plan_id, state), items in said.items():
        c0 = items[0][0]
        where = dict(cluster=c0.site.name, cluster_id=c0.site.cid)
        plan = _sl(c0.row.get('plan_name') or '')
        if state == FENCED and refenced:
            for c, note in items:
                log_audit('system', 'site_recovery.source_refenced',
                          f"Plan '{plan}': the copy of {c.vmid} on '{c.site.name}' was started again and is "
                          f"fenced again - {note}", **where)
            continue
        vmids = sorted(c.vmid for c, _n in items)
        listed = ', '.join(str(v) for v in vmids[:50]) + (f' and {len(vmids) - 50} more' if len(vmids) > 50 else '')
        if state == FENCED:
            log_audit('system', 'site_recovery.source_fenced',
                      f"Plan '{plan}': the copies of {listed} on '{c0.site.name}' are fenced"
                      + (f" - {items[0][1]}" if len(items) == 1 else ''), **where)
        elif state == FAILED:
            log_audit('system', 'site_recovery.source_fence_failed',
                      f"Plan '{plan}': the copies of {listed} on '{c0.site.name}' could not be fenced: "
                      f"{items[0][1]}" + (' (and others, see the plan)' if len(items) > 1 else ''), **where)
        elif state == GONE:
            log_audit('system', 'site_recovery.source_gone',
                      f"Plan '{plan}': no copy of {listed} on '{c0.site.name}' to fence - {items[0][1]}", **where)
    try:
        synced('the fence of the recovery guests')
    except OSError as e:
        logger.error(f"[SR] fence state not synced to disk: {e}")
    return plans


# --- release: the source counts again ----------------------------------------------------------

def release(site, r):
    """Undo the fence on the copy of row r as source_restore recorded it. Returns
    (True, note) or (False, error)."""
    vmid, kind = int(r['vmid']), _kind(r)
    prior = r.get('source_restore') or {}
    entry = (site.guests or {}).get(vmid)
    if entry is None:
        return True, f"no guest {vmid} on '{site.name}' to release"
    node = entry.get('node')
    try:
        cfg = site.config(node, kind, vmid)
    except Exception as e:
        return False, f'config not read: {e}'
    fp = fingerprint(kind, cfg)
    if prior.get('fingerprint') and fp and fp != prior['fingerprint']:
        return True, f"VMID {vmid} on '{site.name}' holds another guest now, left alone"
    data = {}
    if prior.get('onboot') is not None and _onboot(cfg) != int(prior['onboot']):
        data['onboot'] = int(prior['onboot'])
    for k, line in (prior.get('nets') or {}).items():
        cur = cfg.get(k)
        if cur and cur != line and _is_down(cur) and not _is_down(line):
            data[k] = line
    tags = _tags(cfg.get('tags'))
    if TAG_FENCED in tags or TAG_DETACHED in tags:
        data['tags'] = ';'.join(t for t in tags if t not in (TAG_FENCED, TAG_DETACHED))
    if NOTE_BEGIN in str(cfg.get('description') or ''):
        data['description'] = strip_note(cfg.get('description'))
    try:
        if data:
            site.put_config(node, kind, vmid, data, what=f'releasing the fence of {vmid}')
        want = (prior.get('ha') or {}).get('state')
        sid = _sid(kind, vmid)
        have = (site.ha or {}).get(sid)
        if want and have and have.get('state') != want:
            site.write('PUT', f'/cluster/ha/resources/{sid}', data={'state': want},
                       what=f'releasing the fence of {vmid}: HA {want}')
        elif want and not have:
            add_ha(site, kind, vmid, prior['ha'])
    except Exception as e:
        return False, str(e)
    return True, 'released' if prior.get('recorded_at') else 'released (settings before the fence unknown)'


def add_ha(site, kind, vmid, rec):
    """The guest's HA resource back as recorded. A group that no longer exists: added
    without it, and said."""
    rec = dict(rec or {})
    data = {'sid': _sid(kind, vmid), 'state': rec.get('state') or 'started'}
    for k in ('max_restart', 'max_relocate', 'comment'):
        if rec.get(k) not in (None, ''):
            data[k] = rec[k]
    if rec.get('group'):
        try:
            site.write('POST', '/cluster/ha/resources', data=dict(data, group=rec['group']),
                       what=f'HA back for {vmid}')
            return ''
        except PveError as e:
            if 'group' not in str(e).lower():
                raise
            note = f"HA group '{rec['group']}' is gone, added without it"
    else:
        note = ''
    site.write('POST', '/cluster/ha/resources', data=data, what=f'HA back for {vmid}')
    return note


# --- the target copy --------------------------------------------------------------------------

def job_of(r):
    """The replication job of a plan guest: the linked one, else the guest's one between
    the plan's clusters that keeps the replica under the VMID it was failed over to."""
    db = get_db()
    if r.get('replication_job_id'):
        j = db.query_one('SELECT * FROM cross_cluster_replications WHERE id = ?', (r['replication_job_id'],))
        if j:
            return dict(j)
    rows = db.query('SELECT * FROM cross_cluster_replications WHERE vmid = ? AND source_cluster = ? '
                    'AND target_cluster = ?', (r['vmid'], r['source_cluster'], r['target_cluster'])) or []
    dr = int(r.get('failed_over_vmid') or 0) or int(r['vmid'])
    rows = [dict(x) for x in rows if (int(x['target_vmid'] or 0) or int(x['vmid'])) == dr]
    return rows[0] if len(rows) == 1 else None


def prepare_target(site, r, job, vm_type=None):
    """The copy a failover makes authoritative stops looking like a replica: the job tags
    off, pegaprox-sr-active on, the source's onboot. The job's incremental base goes to the
    row (failback_base): once the copy runs, a delta from it would land on changed disks.
    Returns a note, '' when all went."""
    kind = 'lxc' if (vm_type or r.get('vm_type')) == 'lxc' else 'qemu'
    dr = int(r.get('failed_over_vmid') or 0) or int(r['vmid'])
    note = ''
    if job:
        base = job.get('last_snapshot') or ''
        get_db().execute("UPDATE cross_cluster_replications SET last_snapshot = '' WHERE id = ?", (job['id'],))
        if base:
            save(r['id'], failback_base=base)
            r['failback_base'] = base
    try:
        entry = (site.guests or {}).get(dr)
        if entry is None:
            site.refresh_guests()
            entry = site.guests.get(dr)
        if entry is None:
            return f'copy {dr} not found on {site.name}'
        node = entry.get('node')
        cfg = site.config(node, kind, dr)
        drop = {REPLICA_TAG} | ({f"xcrepl-job-{job['id']}"} if job else set())
        tags = [t for t in _tags(cfg.get('tags')) if t not in drop and not t.startswith('xcrepl-job-')]
        if TAG_ACTIVE not in tags:
            tags.append(TAG_ACTIVE)
        data = {'tags': ';'.join(tags)}
        if job and job.get('source_onboot') is not None:
            data['onboot'] = int(job['source_onboot'])
        site.put_config(node, kind, dr, data, what=f'the authoritative copy {dr} on {site.cid}')
    except Exception as e:
        note = f'the copy on {site.name} keeps its replica tags for now: {e}'
        logger.warning(f"[SR] {note}")
    return note


def retag_as_replica(site, r, job, ran):
    """Undo of prepare_target: the copy is the job's replica again (tags, onboot 0), and the
    incremental base comes back only when the copy never ran. Returns (ok, note).

    MK Dec 2026 - ok is False when the copy is there and could not be read or written: it
    may still carry onboot 1 and the active tag, so the caller keeps the failover mark (it
    holds the replication job) and tries again. The base and the job are left as they were
    then; they change only once the copy is a replica again or is not there at all."""
    kind = _kind(r)
    dr = int(r.get('failed_over_vmid') or 0) or int(r['vmid'])
    note = ''
    try:
        if site.guests is None:
            site.refresh_guests()
        entry = site.guests.get(dr)
        if entry is None:
            note = f'copy {dr} not found on {site.name}'
        else:
            node = entry.get('node')
            cfg = site.config(node, kind, dr)
            tags = [t for t in _tags(cfg.get('tags')) if t != TAG_ACTIVE]
            for t in [REPLICA_TAG] + ([f"xcrepl-job-{job['id']}"] if job else []):
                if t not in tags:
                    tags.append(t)
            site.put_config(node, kind, dr, {'tags': ';'.join(tags), 'onboot': 0},
                            what=f'copy {dr} on {site.cid} back to a replica')
    except Exception as e:
        return False, f'the copy on {site.name} keeps its tags and onboot: {e}'
    if job:
        base = '' if ran else (r.get('failback_base') or '')
        get_db().execute('UPDATE cross_cluster_replications SET last_snapshot = ? WHERE id = ?', (base, job['id']))
    save(r['id'], failback_base='')
    return True, note


def untag_active(site, kind, vmid):
    """pegaprox-sr-active off a guest that is a plain guest again."""
    try:
        if site.guests is None:
            site.refresh_guests()
        entry = site.guests.get(int(vmid))
        if not entry:
            return
        cfg = site.config(entry.get('node'), kind, vmid)
        tags = _tags(cfg.get('tags'))
        if TAG_ACTIVE in tags:
            site.put_config(entry.get('node'), kind, vmid, {'tags': ';'.join(t for t in tags if t != TAG_ACTIVE)},
                            what=f'{vmid} on {site.cid} is a plain guest again')
    except Exception as e:
        logger.warning(f"[SR] tag {TAG_ACTIVE} not taken off {vmid} on {site.cid}: {e}")


def tag_active(site, kind, vmid):
    try:
        if site.guests is None:
            site.refresh_guests()
        entry = site.guests.get(int(vmid))
        if not entry:
            return
        cfg = site.config(entry.get('node'), kind, vmid)
        tags = _tags(cfg.get('tags'))
        if TAG_ACTIVE not in tags:
            site.put_config(entry.get('node'), kind, vmid, {'tags': ';'.join(tags + [TAG_ACTIVE])},
                            what=f'{vmid} on {site.cid} is the authoritative copy')
    except Exception as e:
        logger.warning(f"[SR] tag {TAG_ACTIVE} not put on {vmid} on {site.cid}: {e}")


def start_outcome(site, kind, vmid, since, wait=0, fresh=False):
    """What PVE says of a start of guest `vmid` since `since` (epoch, PegaProx's clock):
    'running' it runs, 'ran' a start went through (or is still under way after `wait`
    seconds) and it does not run now, 'none' no start went through, None PVE could not be
    asked. The task list is read from START_MARGIN before `since`: the node's clock is not
    PegaProx's, and one a few seconds behind filed the start after the mark as one from
    before it, a copy that ran an hour as one that never did. A start from before the
    failover read as one after it only keeps a mark that could have gone."""
    until = _now() + wait
    while True:
        try:
            if fresh or site.guests is None:
                site.refresh_guests()
        except Exception:
            return None
        fresh = True
        entry = (site.guests or {}).get(int(vmid))
        if entry is None:
            return 'none'
        if entry.get('status') == 'running':
            return 'running'
        try:
            tasks = site.tasks_since(entry.get('node'), vmid, since - START_MARGIN,
                                     'vzstart' if kind == 'lxc' else 'qmstart')
        except Exception:
            return None
        pending = False
        for t in tasks:
            st = str(t.get('status') or '')
            if st == 'OK' or st.startswith('WARNINGS'):
                return 'ran'
            if not st:
                pending = True
        if not pending:
            return 'none'
        if _now() >= until:
            return 'ran'
        _pause(STOP_POLL)


# --- a step a worker did not finish -----------------------------------------------------------

def _unmark(r, **cols):
    from pegaprox.background.site_recovery import _mark_guest
    cols.setdefault('sr_phase', '')
    cols.setdefault('sr_phase_task', '')
    _mark_guest(r, '', send=True, **cols)


def restart_source(r, sites, task=None):
    """The copy at the source started again when the planned failover of an external plan
    shut it down (task['restart']) and stopped before its mark went in: nothing moved, it is
    the one that counts and it ran before. True when nothing is left to do, False when the
    source could not be asked or the start was refused (the caller tries again)."""
    if not (task or {}).get('restart'):
        return True
    site = sites.get(r['source_cluster'])
    if site is None:
        return False
    vmid = int(r['vmid'])
    try:
        site.refresh_guests()
        entry = site.guests.get(vmid)
        if entry is None:
            logger.error(f"[SR] {vmid} is not on '{site.name}' to start again after its failover did not go")
            return True
        if entry.get('status') == 'running':
            return True
        kind = entry.get('type') if entry.get('type') in ('qemu', 'lxc') else _kind(r)
        site.write('POST', f"/nodes/{entry.get('node')}/{kind}/{vmid}/status/start", data={},
                   what=f'starting {vmid} on {site.cid} again: its failover did not go')
    except Exception as e:
        logger.error(f"[SR] {vmid} on '{site.name}' not started again after its failover did not go: {e}")
        return False
    log_audit('system', 'site_recovery.failover_undone',
              f"Plan '{_sl(r.get('plan_name') or '')}': the failover of {vmid} did not go; it was shut down "
              f"for it on '{site.name}' and is started again", cluster=site.name, cluster_id=site.cid)
    return True


def restart_dr(r, sites, task=None):
    """The copy on the DR site started again when an offline failback shut it down
    (task['restart']) and the guest did not go home: it is the one that counts, and it ran
    before. True when nothing is left to do, False when the DR site could not be asked or
    the start was refused (the caller tries again)."""
    if not (task or {}).get('restart'):
        return True
    site = sites.get(r['target_cluster']) if not isinstance(sites, Site) else sites
    if site is None:
        return False
    dr = int(r.get('failed_over_vmid') or 0) or int(r['vmid'])
    kind = _kind(r)
    try:
        site.refresh_guests()
        entry = site.guests.get(dr)
        if entry is None:
            logger.error(f"[SR] {dr} is not on '{site.name}' to start again after its failback did not go")
            return True
        if entry.get('status') == 'running':
            return True
        # a provider's copy may be another type than the plan guest: PVE's word for it
        kind = entry.get('type') if entry.get('type') in ('qemu', 'lxc') else kind
        site.write('POST', f"/nodes/{entry.get('node')}/{kind}/{dr}/status/start", data={},
                   what=f'starting {dr} on {site.cid} again: its failback did not go')
    except Exception as e:
        logger.error(f"[SR] {dr} on '{site.name}' not started again after its failback did not go: {e}")
        return False
    log_audit('system', 'site_recovery.failback_undone',
              f"Plan '{_sl(r.get('plan_name') or '')}': the failback of {r['vmid']} did not go; its copy {dr} "
              f"on '{site.name}' was shut down for it and is started again", cluster=site.name, cluster_id=site.cid)
    return True


def reconcile(r, sites):
    """A row with a phase and no worker of this process on its plan (the pass asks
    run_alive before it hands the row here): finish the step or undo it from what PVE says.
    Returns True when the row changed."""
    phase, task = r['sr_phase'], r.get('sr_phase_task') or {}
    src, tgt = r['source_cluster'], r['target_cluster']
    kind = _kind(r)
    vmid = int(r['vmid'])
    if phase == 'failing_over' and r['failed_over'] != 'planned':
        if not r['failed_over']:
            # the mark never went in: the target was not started. Whatever the fence before
            # the start changed at the source (a prior is recorded before the first write) is
            # undone, the copy there counts, and runs again if the run shut it down for it
            if not restart_source(r, sites, task):
                return False
            fs = RELEASE if r.get('source_restore') else ''
            save(r['id'], sr_phase='', sr_phase_task='', fence_state=fs)
            return True
        t = sites.get(tgt)
        if t is None:
            return False
        dr = int(r.get('failed_over_vmid') or 0) or vmid
        since = _epoch(task.get('since') or r.get('failed_over_at')) or 0
        seen = 'ran' if r.get('target_started') else start_outcome(t, kind, dr, since)
        if seen is None:
            return False
        ran = seen != 'none'
        if ran:
            save(r['id'], sr_phase='', sr_phase_task='', target_started=1,
                 fence_state=r['fence_state'] if r['fence_state'] in (FENCED, GONE, FAILED) else OWED)
            log_audit('system', 'site_recovery.reconciled',
                      f"Plan '{_sl(r.get('plan_name') or '')}': the failover of {vmid} that a restart cut short "
                      f"had started its copy on '{t.name}'; the target copy stays authoritative")
            return True
        ok, note = retag_as_replica(t, r, job_of(r), ran=False)
        if not ok:
            # the mark stays and holds the job; the copy at the source stays held as well
            logger.warning(f"[SR] the failover of {vmid} is not undone yet: {note}")
            if r.get('fence_note') != f'undo: {note}'[:500]:
                save(r['id'], fence_note=f'undo: {note}'[:500])
            return False
        fs = RELEASE if r.get('source_restore') and r['fence_state'] in (FENCED, FAILED) else ''
        _unmark(r, fence_state=fs)
        log_audit('system', 'site_recovery.reconciled',
                  f"Plan '{_sl(r.get('plan_name') or '')}': the failover of {vmid} that a restart cut short "
                  f"never started its copy on '{t.name}'; the source copy counts again")
        return True
    if phase == 'failing_over':
        s = sites.get(task.get('cluster') or src)
        if s is None:
            return False
        end = task_end(s, task)
        if end is None and not task.get('upid'):
            # no task noted: the migration was not sent, or the note was lost; the guest
            # tells where it went
            t = sites.get(tgt)
            if t is None:
                return False
            if (s.guests or {}).get(vmid) is None and (t.guests or {}).get(vmid) is not None:
                end = 'ok'
            elif (s.guests or {}).get(vmid) is not None:
                end = 'failed'
        if end in (None, 'running'):
            return False
        if end == 'ok':
            save(r['id'], sr_phase='', sr_phase_task='', fence_state=GONE, fence_note='moved by the planned failover')
            t = sites.get(tgt)
            if t is not None:
                tag_active(t, kind, vmid)
            return True
        ha_rec = (r.get('source_restore') or {}).get('ha')
        if ha_rec and s.ha is not None and _sid(kind, vmid) not in s.ha:
            try:
                add_ha(s, kind, vmid, ha_rec)
            except Exception as e:
                logger.warning(f"[SR] HA of {vmid} not put back on {s.cid}: {e}")
                return False
        _unmark(r, fence_state='', source_restore='')
        return True
    if phase == 'failing_back':
        step = task.get('step')
        s = sites.get(task.get('cluster') or (src if step == 'delete' else tgt))
        if s is None:
            return False
        end = task_end(s, task)
        if end == 'running':
            return False
        if step == 'delete':
            home = sites.get(src)
            if end is None and home is None:
                return False
            gone = end == 'ok' or (end is None and (home.guests or {}).get(vmid) is None)
            # an offline failback shut the copy on the DR site down first: the guest runs
            # there again, the move did not go
            if not restart_dr(r, sites, task):
                return False
            if gone:
                save(r['id'], sr_phase='', sr_phase_task='', fence_state=GONE,
                     fence_note='the stale copy at home was deleted for the failback; run the failback again')
            else:
                save(r['id'], sr_phase='', sr_phase_task='')
            return True
        if step == 'migrate':
            home = sites.get(src)
            if end is None:
                dr = sites.get(tgt)
                if home is None or dr is None:
                    return False
                there = (dr.guests or {}).get(int(r.get('failed_over_vmid') or 0) or vmid)
                end = 'ok' if (home.guests or {}).get(vmid) is not None and there is None else 'failed'
            if end == 'ok':
                if home is None:
                    return False
                from pegaprox.background.site_recovery import finish_failback
                finish_failback(r, home, start=bool(task.get('restart')))
            else:
                if not restart_dr(r, sites, task):
                    return False
                save(r['id'], sr_phase='', sr_phase_task='')
            return True
        # the shutdown of an offline failback, or a step without a name: nothing went home
        if not restart_dr(r, sites, task):
            return False
        save(r['id'], sr_phase='', sr_phase_task='')
        return True
    if phase == 'discarding':
        s = sites.get(task.get('cluster') or src)
        if s is None:
            return False
        end = task_end(s, task) if task.get('upid') else 'failed'
        if end in (None, 'running'):
            return False
        if end == 'ok':
            from pegaprox.background.site_recovery import finish_discard
            finish_discard(r, 'system', mode='delete')
        else:
            save(r['id'], sr_phase='', sr_phase_task='')
        return True
    save(r['id'], sr_phase='', sr_phase_task='')
    return True


# --- verification of fenced copies ------------------------------------------------------------

_last_verify = {}       # row id -> when its copy at the source was last looked at
_onboot_at = {}


def _needs_refence(site, r):
    """What undid the fence of a fenced copy, from the guest list and HA read alone: None
    when nothing did."""
    g = (site.guests or {}).get(int(r['vmid']))
    if g is None:
        return 'gone'
    if g.get('status') == 'running':
        return 'running'
    h = (site.ha or {}).get(_sid(_kind(r), r['vmid']))
    if h and h.get('state') not in ('disabled', 'ignored'):
        return 'ha'
    if TAG_FENCED not in _tags(g.get('tags')):
        return 'tag'
    return None


def _onboot_due(site, rows):
    """A rotating batch of config reads per cluster: onboot and NIC links are not in the
    guest list. Returns the rows whose config shows the fence undone."""
    now = _now()
    at, offset = _onboot_at.get(site.cid, (0, 0))
    if now - at < ONBOOT_EVERY / max(1, (len(rows) + ONBOOT_BATCH - 1) // ONBOOT_BATCH):
        return []
    rows = sorted(rows, key=lambda x: x['id'])
    part = rows[offset:offset + ONBOOT_BATCH]
    _onboot_at[site.cid] = (now, offset + ONBOOT_BATCH if offset + ONBOOT_BATCH < len(rows) else 0)
    undone = []
    for r in part:
        g = (site.guests or {}).get(int(r['vmid']))
        if not g:
            continue
        try:
            cfg = site.config(g.get('node'), _kind(r), r['vmid'])
        except Exception:
            continue
        if _onboot(cfg) or any(not _is_down(v) for v in _nets(_kind(r), cfg).values()):
            undone.append(r)
    return undone


# --- the loop ---------------------------------------------------------------------------------

_running = False
_wake = None


def kick():
    """The loop runs its next pass now (a fence asked for, a failover through)."""
    ev = _wake
    if ev is not None:
        ev.set()


def due_rows():
    rows = get_db().query(ROW_SQL + ' WHERE ' + DUE_WHERE) or []
    return [parse(r) for r in rows]


class _Sites:
    """The clusters of a pass, each read once and only when needed."""

    def __init__(self):
        self.seen = {}
        self.why = {}

    def get(self, cid, need_quorum=True):
        if cid not in self.seen:
            s = Site(cid)
            why = s.why_not()
            if why is None:
                try:
                    s.read()
                except Exception as e:
                    why = f"'{s.name}' could not be read: {e}"
            self.seen[cid] = None if why else s
            self.why[cid] = why
        s = self.seen[cid]
        if s is not None and need_quorum and not s.quorate:
            return None
        return s

    def away(self, cid):
        """The cluster is configured and not paused, PegaProx just has it as not connected."""
        s = Site(cid)
        return (s.mgr is not None and not getattr(s.mgr, 'is_connected', False)
                and getattr(getattr(s.mgr, 'config', None), 'paused', False) is not True)

    def reason(self, cid):
        if self.why.get(cid):
            return self.why[cid]
        s = self.seen.get(cid)
        if s is not None and not s.quorate:
            return f"'{s.name}' answers without quorum: nothing can be written there yet"
        return None


def tick():
    """One pass. Returns the seconds to the next one."""
    rows = due_rows()
    if not rows:
        return TICK
    sites = _Sites()
    touched = set()
    quorum_wait = False
    now = _now()
    from pegaprox.background.site_recovery import run_alive

    # steps a worker left: finished or undone first, from PVE's tasks
    for r in [x for x in rows if x['sr_phase']]:
        if run_alive(r['plan_id']) or not claim(r['id']):
            continue
        try:
            if reconcile(r, sites):
                touched.add(r['plan_id'])
        except Exception as e:
            logger.error(f"[SR] the step left on recovery guest {r['vmid']} was not reconciled: {e}")
        finally:
            let_go(r['id'])

    rows = [x for x in due_rows() if not x['sr_phase']] if touched else [x for x in rows if not x['sr_phase']]
    by_src = {}
    for r in rows:
        if r['fence_state'] in (OWED, FAILED, RELEASE) or (r['fence_state'] == FENCED and r['failed_over']):
            by_src.setdefault(r['source_cluster'], []).append(r)

    # MK Dec 2026 - the verify clock is kept per guest: a pass that fenced guests stamped the
    # whole cluster, and a guest that failed its fence every pass kept every other fenced copy
    # of that cluster from being looked at again
    def due(group):
        return any(now - _last_verify.get(r['id'], 0) >= VERIFY_EVERY for r in group)

    def one(cid, group):
        nonlocal quorum_wait
        work = [r for r in group if r['fence_state'] in (OWED, FAILED, RELEASE)]
        verify = [r for r in group if r['fence_state'] == FENCED]
        if verify and not due(verify) and not work:
            return
        site = sites.get(cid)
        if site is None:
            why = sites.reason(cid)
            if work and why and 'without quorum' in why:
                quorum_wait = True
            if sites.away(cid):
                # logged in to again from here: with copies owed every pass, with fenced
                # ones only to look at them once a minute
                reconnect(cid, TICK if work else VERIFY_EVERY)
            for r in work:
                if why and r['fence_note'] != why:
                    save(r['id'], fence_note=why[:500])
                    touched.add(r['plan_id'])
            return
        mine = [r for r in work if claim(r['id'])]
        try:
            # undone fences of the ones that count at the source again
            for r in [x for x in mine if x['fence_state'] == RELEASE]:
                ok, note = release(site, r)
                if ok:
                    save(r['id'], fence_state='', fence_note=note[:500], source_restore='', fence_at=_stamp())
                    log_audit('system', 'site_recovery.source_released',
                              f"Plan '{_sl(r.get('plan_name') or '')}': the fence of {r['vmid']} on "
                              f"'{site.name}' is undone ({note})", cluster=site.name, cluster_id=cid)
                elif r['fence_note'] != note:
                    save(r['id'], fence_note=f'release: {note}'[:500])
                touched.add(r['plan_id'])
            owed = [x for x in mine if x['fence_state'] in (OWED, FAILED) and x['failed_over']]
            if owed:
                touched.update(finish(sweep(site, owed)))
                # the copies this pass fenced were just looked at: the next look in a minute
                at = _now()
                for x in owed:
                    _last_verify[x['id']] = at
        finally:
            for r in mine:
                let_go(r['id'])
        if verify and due(verify):
            # all of them while the cluster is read anyway: one read a minute, not one per guest
            for r in verify:
                _last_verify[r['id']] = now
            again, partial = [], []
            for r in verify:
                what = _needs_refence(site, r)
                if what == 'gone':
                    again.append(r)
                elif what == 'running':
                    again.append(r)
                elif what in ('ha', 'tag'):
                    partial.append(r)
            again += _onboot_due(site, [r for r in verify if r not in again and r not in partial])
            mine = [r for r in again + partial if claim(r['id'])]
            try:
                if mine:
                    copies = sweep(site, mine)
                    for c in copies:
                        if c.was_running:
                            logger.warning(f"[SR] the copy of {c.vmid} on '{site.name}' was started again; "
                                           f"fenced again")
                    touched.update(finish([c for c in copies if c.was_running], refenced=True))
                    touched.update(finish([c for c in copies if not c.was_running]))
            finally:
                for r in mine:
                    let_go(r['id'])

    jobs = [gevent.spawn(ha.carry(one), cid, group) for cid, group in by_src.items()]
    gevent.joinall(jobs)
    # the stamps of guests no pass works on any more (failed back, discarded, deleted)
    live = {r['id'] for r in rows}
    for row_id in [k for k in _last_verify if k not in live]:
        _last_verify.pop(row_id, None)
    for j in jobs:
        if j.exception is not None:
            logger.error(f"[SR] fence pass failed: {j.exception}")
    for plan_id in touched:
        try:
            broadcast_sse('site_recovery', {'plan_id': plan_id, 'fence': fence_counts(plan_id)})
        except Exception:
            pass
    return TICK_QUORUM_WAIT if quorum_wait else TICK


def fence_loop():
    global _running, _wake
    from gevent.event import Event
    _running = True
    _wake = Event()
    logger.info("[SR] fence loop started")
    while _running:
        wait = TICK
        # MK Dec 2026 - cleared before the pass, not after it: a kick() while the pass runs
        # (a fence asked for after it read its rows) shortens the next wait instead of
        # being cleared with it
        _wake.clear()
        try:
            # a standby fences nothing: the rows come to it with the sync
            if ha.is_active():
                wait = tick()
        except Exception as e:
            logger.error(f"[SR] fence pass error: {e}")
        _wake.wait(wait)


def start():
    gevent.spawn(fence_loop)


def stop():
    global _running
    _running = False
    kick()


# --- a fence now, from a failover worker -----------------------------------------------------

def fence_now(r, src_mgr=None):
    """The fence of one guest's source copy, inside a failover (the source is reachable).
    Returns (state, note, quorate): state fenced|gone|failed, quorate False when the source
    answered without quorum (nothing can start there either)."""
    site = Site(r['source_cluster'], src_mgr)
    why = site.why_not()
    if why:
        return FAILED, why, None
    try:
        site.read()
    except Exception as e:
        return FAILED, f"'{site.name}' could not be read: {e}", None
    if not site.quorate:
        return FAILED, f"'{site.name}' has no quorum", False
    c = sweep(site, [r], worker=True)[0]
    _say_diverged([c])
    state, note = outcome(c)
    save(r['id'], fence_state=state, fence_note=note[:500], fence_at=_stamp())
    synced('the fence of a recovery guest')
    return state, note, True


# --- what the rest of PegaProx asks -------------------------------------------------------------

def fence_counts(plan_id):
    rows = get_db().query("SELECT fence_state, COUNT(*) AS n, SUM(source_diverged) AS d FROM site_recovery_vms "
                          "WHERE plan_id = ? AND failed_over > '' GROUP BY fence_state", (plan_id,)) or []
    out = {k: 0 for k in (OWED, FENCED, FAILED, GONE, REVIEW, 'none')}
    out['diverged'] = 0
    for x in rows:
        out[x['fence_state'] or 'none'] = out.get(x['fence_state'] or 'none', 0) + x['n']
        out['diverged'] += x['d'] or 0
    return out


def alert_view(cluster_id):
    """The copies failovers left on `cluster_id` for the site_recovery alert rule
    (background/alert_events.py), None when the plans cannot be read. Copies confirmed gone
    are in it too: they close what was open for them."""
    try:
        rows = get_db().query("SELECT v.vmid, v.vm_name, v.fence_state, v.fence_note, v.source_diverged, "
                              "v.failed_over_at, v.fence_at, p.id AS plan_id, p.name AS plan_name, "
                              "p.target_cluster FROM site_recovery_vms v JOIN site_recovery_plans p "
                              "ON p.id = v.plan_id WHERE p.source_cluster = ? AND v.failed_over > ''",
                              (cluster_id,)) or []
    except Exception as e:
        logger.error(f"[SR] recovery plans unreadable for the alerts: {e}")
        return None
    site = Site(cluster_id)
    reachable = site.why_not() is None
    out = []
    for x in rows:
        state = x['fence_state'] or ''
        # MK Dec 2026 - a copy confirmed gone stays in the view: the rule closes its incident with
        # the resolved notice, where leaving it out closed it silently as a guest nobody plans
        out.append({'vmid': int(x['vmid']), 'vm_name': x['vm_name'] or '', 'fence_state': state,
                    'fence_note': x['fence_note'] or '', 'source_diverged': bool(x['source_diverged']),
                    'plan_id': x['plan_id'], 'plan_name': x['plan_name'],
                    'target_name': _cluster_name(x['target_cluster']), 'reachable': reachable,
                    'owed_since': _epoch(x['failed_over_at'])})
    return out


def _held(cluster_id, vmids):
    if not vmids:
        return {}
    out = {}
    vmids = [int(v) for v in vmids]
    db = get_db()
    for i in range(0, len(vmids), 500):
        part = vmids[i:i + 500]
        rows = db.query("SELECT v.vmid, v.failed_over, v.failed_over_vmid, v.failed_over_at, v.fence_state, "
                        "p.id AS plan_id, p.name AS plan_name, p.target_cluster FROM site_recovery_vms v "
                        "JOIN site_recovery_plans p ON p.id = v.plan_id WHERE p.source_cluster = ? "
                        f"AND v.vmid IN ({','.join('?' * len(part))}) AND v.failed_over > '' "
                        "AND v.fence_state != 'gone'", (cluster_id, *part)) or []
        for x in rows:
            out[int(x['vmid'])] = dict(x)
    return out


def forget_guest_list(cluster_id):
    """The cached guest list of a cluster dropped after site recovery changed the tags the
    start gate reads from it (a copy detached): the next start asks with the tag there, not
    with the list of up to 30 s before."""
    mgr = cluster_managers.get(cluster_id)
    if mgr is not None and getattr(mgr, '_vm_resources_cache', None) is not None:
        try:
            mgr._vm_resources_cache = None
        except Exception:
            pass


def _tags_now(cluster_id, vmids):
    """{vmid: [tags]} from the cached guest list; {} when it cannot be read."""
    mgr = cluster_managers.get(cluster_id)
    try:
        rows = mgr.get_vm_resources(max_age=30) if mgr is not None else []
    except Exception:
        return {}
    if not isinstance(rows, list):
        return {}
    want = {int(v) for v in vmids}
    out = {}
    for g in rows:
        try:
            v = int(g.get('vmid'))
        except (TypeError, ValueError, AttributeError):
            continue
        if v in want:
            out[v] = _tags(g.get('tags'))
    return out


def start_refusals(cluster_id, vmids, confirmed=False):
    """{vmid: (code, error)} of the guests PegaProx must not start on `cluster_id`.

    SR_NOT_AUTHORITATIVE: the copy a failover left at the source while the guest runs at
    the target; no confirmation lets it start (fail back or discard). SR_DETACHED_CONFIRM
    and SR_REPLICA_CONFIRM: a discarded copy and a replica, started only when the caller
    confirms (`confirmed`). SR_UNREADABLE: the recovery plans could not be read (a busy
    database under load); whether a guest is held is unknown then, so none is started,
    confirmed or not."""
    held, err = None, None
    for attempt in range(3):
        try:
            held = _held(cluster_id, vmids)
            break
        except Exception as e:
            err = e
            gevent.sleep(0.2 * (attempt + 1))
    if held is None:
        logger.error(f"[SR] start gate could not read the recovery plans, nothing is started: {err}")
        return {int(v): ('SR_UNREADABLE',
                         f"Whether guest {int(v)} is a copy a Site Recovery failover left behind could not be "
                         f"read ({err}); it is not started. Try again in a moment.") for v in vmids}
    out = {}
    for vmid, h in held.items():
        out[vmid] = ('SR_NOT_AUTHORITATIVE',
                     f"This copy of guest {vmid} is not authoritative: recovery plan '{h['plan_name']}' failed it "
                     f"over to '{_cluster_name(h['target_cluster'])}' as "
                     f"{int(h['failed_over_vmid'] or vmid)}"
                     + (" and the copy there counts until an admin decides (review in Site Recovery)"
                        if h['fence_state'] == REVIEW else '')
                     + ". Fail it back or discard this copy in Site Recovery.")
    if confirmed:
        return out
    rest = [v for v in vmids if int(v) not in out]
    if rest:
        tagged = _tags_now(cluster_id, rest)
        planned = _in_a_plan(cluster_id, [v for v, tags in tagged.items() if TAG_FENCED in tags])
        for vmid, tags in tagged.items():
            if TAG_DETACHED in tags:
                out[vmid] = ('SR_DETACHED_CONFIRM',
                             f"Guest {vmid} is a copy Site Recovery detached after a failover; the guest runs on "
                             f"another cluster. Start it only if you mean to run both.")
            elif TAG_FENCED in tags and vmid not in planned:
                # MK Dec 2026 - fenced and no plan holds it any more: a forced removal whose
                # detach did not reach the source. The same question as a detached copy
                out[vmid] = ('SR_DETACHED_CONFIRM',
                             f"Guest {vmid} is a copy Site Recovery fenced after a failover, and no recovery plan "
                             f"holds it any more; the guest may run on another cluster. Start it only if you mean "
                             f"to run both.")
            elif REPLICA_TAG in tags and TAG_ACTIVE not in tags:
                out[vmid] = ('SR_REPLICA_CONFIRM',
                             f"Guest {vmid} is a replica kept stopped by cross-cluster replication. Started beside "
                             f"its source it runs the same guest twice; a test failover is the way to look at it.")
    return out


def _in_a_plan(cluster_id, vmids):
    """The ones of `vmids` a recovery plan from `cluster_id` names at all (a fence being
    released, say). None of them when the plans cannot be read: the start asks for each."""
    out = set()
    vmids = [int(v) for v in vmids]
    try:
        for i in range(0, len(vmids), 500):
            part = vmids[i:i + 500]
            rows = get_db().query("SELECT v.vmid FROM site_recovery_vms v JOIN site_recovery_plans p "
                                  "ON p.id = v.plan_id WHERE p.source_cluster = ? "
                                  f"AND v.vmid IN ({','.join('?' * len(part))})", (cluster_id, *part)) or []
            out |= {int(x['vmid']) for x in rows}
    except Exception as e:
        logger.warning(f"[SR] recovery plans not read for the start gate: {e}")
        return set()
    return out


def move_refusal(cluster_id, vmid):
    """Why guest `vmid` of `cluster_id` may not move to another cluster now, None when it
    may: the authoritative copy of a failed-over guest, and a held source copy."""
    try:
        vmid = int(vmid)
    except (TypeError, ValueError):
        return None
    db = get_db()
    x = db.query_one("SELECT p.name FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
                     "WHERE p.target_cluster = ? AND v.failed_over > '' AND (v.failed_over_vmid = ? "
                     "OR (v.failed_over_vmid IS NULL AND v.vmid = ?)) LIMIT 1", (cluster_id, vmid, vmid))
    if x:
        return (f"Guest {vmid} is the authoritative copy of a guest recovery plan '{x['name']}' failed over: "
                f"it moves to another cluster only by its failback")
    x = _held(cluster_id, [vmid]).get(vmid)
    if x:
        return (f"Guest {vmid} is the copy recovery plan '{x['plan_name']}' left behind: fail it back or "
                f"discard it in Site Recovery")
    return None


def job_rows(job):
    """Ids of the plan rows a replication job's guest has, in the job's direction or against
    it (the rows replication_held_by asks): the ones a step of the job that writes to its
    replica claims, so a failover of the guest and that step never overlap."""
    try:
        vmid = int(job.get('vmid'))
    except (TypeError, ValueError):
        return []
    src, tgt = job.get('source_cluster') or '', job.get('target_cluster') or ''
    rows = get_db().query(
        "SELECT v.id FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
        "WHERE v.replication_job_id = ? OR (v.vmid = ? AND p.source_cluster = ? AND p.target_cluster = ?) "
        "OR (p.source_cluster = ? AND p.target_cluster = ? AND (v.failed_over_vmid = ? OR v.vmid = ?))",
        (job.get('id') or None, vmid, src, tgt, tgt, src, vmid, vmid)) or []
    return sorted({x['id'] for x in rows})


def being_freed(cluster_id):
    """VMIDs on `cluster_id` a failback under way frees to bring a guest home under them:
    the stale copy there is deleted and the move takes the id a moment later. A clone or a
    create that asks PVE for the next free id gets exactly that one in between.

    MK Dec 2026 - raises when the failbacks under way cannot be read: an empty set said "none",
    and the caller took the id a failback was about to need. The caller defers its pick then."""
    try:
        rows = get_db().query("SELECT v.vmid FROM site_recovery_vms v JOIN site_recovery_plans p "
                              "ON p.id = v.plan_id WHERE p.source_cluster = ? AND v.sr_phase = 'failing_back'",
                              (cluster_id,)) or []
    except Exception as e:
        logger.error(f"[SR] failbacks under way not read: {e}")
        raise
    return {int(x['vmid']) for x in rows}


def roles(cluster_id):
    """{vmid: {...}} of the guests of `cluster_id` site recovery holds: the source copies
    of failed-over guests (source_held) and the copies running in their place
    (authoritative_copy). One query each; nothing in normal times."""
    db = get_db()
    out = {}
    for x in db.query("SELECT v.vmid, v.failed_over_vmid, v.failed_over, v.failed_over_at, v.fence_state, "
                      "v.fence_note, v.source_diverged, p.id AS plan_id, p.name AS plan_name, p.target_cluster "
                      "FROM site_recovery_vms v JOIN site_recovery_plans p ON p.id = v.plan_id "
                      "WHERE p.source_cluster = ? AND v.failed_over > '' AND v.fence_state != 'gone'",
                      (cluster_id,)) or []:
        out[int(x['vmid'])] = {'role': 'source_held', 'plan_id': x['plan_id'], 'plan': x['plan_name'],
                               'cluster': x['target_cluster'], 'cluster_name': _cluster_name(x['target_cluster']),
                               'vmid': int(x['failed_over_vmid'] or x['vmid']), 'since': x['failed_over_at'],
                               'fence_state': x['fence_state'], 'fence_note': x['fence_note'],
                               'diverged': bool(x['source_diverged'])}
    for x in db.query("SELECT v.vmid, v.failed_over_vmid, v.failed_over, v.failed_over_at, p.id AS plan_id, "
                      "p.name AS plan_name, p.source_cluster FROM site_recovery_vms v "
                      "JOIN site_recovery_plans p ON p.id = v.plan_id WHERE p.target_cluster = ? "
                      "AND v.failed_over > ''", (cluster_id,)) or []:
        dr = int(x['failed_over_vmid'] or x['vmid'])
        out[dr] = {'role': 'authoritative_copy', 'plan_id': x['plan_id'], 'plan': x['plan_name'],
                   'cluster': x['source_cluster'], 'cluster_name': _cluster_name(x['source_cluster']),
                   'vmid': int(x['vmid']), 'since': x['failed_over_at']}
    return out
