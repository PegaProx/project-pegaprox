# -*- coding: utf-8 -*-
"""
Incus warnings - Layer 5
What Incus warns about itself (GET /1.0/warnings): a member that went offline, a network or
a pool that is unavailable, an instance that did not start on its own.

MK Dec 2026 - Incus support, phase 4b (#542). Mixed into IncusManager. Checked against
lxc/incus v7.0.2 (cmd/incusd/warnings.go, shared/api/warning.go,
internal/server/db/warningtype, internal/server/cluster/heartbeat.go):

  * GET /1.0/warnings?recursion=1 without a project lists the warnings of every project
    and of none; each has uuid, location (the member that wrote it), project, type, count,
    first_seen_at, last_seen_at, last_message, severity (low, moderate, high), entity_url
    and status (new, acknowledged, resolved). The list needs can_edit on the server: a
    certificate restricted to projects gets 403 "Certificate is restricted"
  * "Offline cluster member" (severity low) is written by the member that sends the
    heartbeat, once per heartbeat that failed (count and last_seen_at go up), with
    location = that member and no entity_url: the member that is down is only the address
    in last_message ('Failed to send heartbeat request: Put "https://<address>/internal/
    database": ...'). Only the member that wrote it resolves it, on a heartbeat that works
    again: after the leader changed, an old one stays new while the member is back (lab)
  * an instance warning (a failed autostart) carries the instance URL, without ?project=
    in the default project

  _refresh_warnings(client)
                 the refresh step 'warnings', at the pace of the members: one list of the
                 whole cluster, the warnings that are new or acknowledged, at most
                 WARNINGS_MAX (the high ones first), every text cut. A 403 raises nothing
                 (no error in refresh_errors every pass): it is kept and asked again after
                 REFUSED_RETRY, or at once for another certificate. Any other failure raises,
                 and the core keeps the rows of the last read until they are stale
  get_warnings(projects=None)
                 those rows from the cache; an UnreadList while they were never read, are
                 stale, after a refusal (status 403, code INCUS_RESTRICTED: unread, never
                 none) or while the cluster is not connected. projects: only the warnings of
                 those projects (a caller confined to them). The rows are a WarningRows:
                 cut is how many the list held beyond WARNINGS_MAX, cut_rank the highest
                 severity rank among those (None with none cut): below it the rows are whole
  snapshot_times(vmid)
                 what the snapshot_age rule of the event alerts reads of one guest: the
                 times of its snapshots, one call by the name and project of the instance
                 list, None when it could not be read

An "Offline cluster member" warning names the member its address belongs to (offline_member,
None for an address no member or more than one has) and says whether it is live: its count
went up within OFFLINE_FRESH seconds, or the member list says that member is offline. One
that stopped counting is no sign of a member that is down now.

Read only (D19): PegaProx acknowledges nothing in Incus. The alert events read the rows
(background/alert_events.py, metric incus_warning).
"""

import re

from pegaprox.core.incus_client import (
    LIST_CAP, IncusCertChanged, IncusError, api_path, instance_path, parse_address, scrub, valid_member,
    valid_project,
)
from pegaprox.core.incus_guests import _epoch, _text
from pegaprox.core.incus_snapshots import snapshot_row
from pegaprox.core.incus_tasks import instance_of

WARNINGS_MAX = 2000
MESSAGE_MAX = 500
TYPE_MAX = 120
URL_MAX = 600
COUNT_MAX = 1 << 31
REFUSED_RETRY = 600.0           # a list Incus refused (403) is asked for again this often
OFFLINE_FRESH = 90.0            # a heartbeat warning that did not count up for this long is spent
SNAPSHOTS_BYTES = 16 << 20      # the snapshot list of one guest
KEPT = ('new', 'acknowledged')
SEVERITIES = ('low', 'moderate', 'high')
OFFLINE_MEMBER = 'Offline cluster member'
_RANK = {'low': 0, 'moderate': 1, 'high': 2}
_UUID_RE = re.compile(r'^[0-9A-Fa-f-]{1,64}\Z')
# HeartbeatNode (internal/server/cluster/heartbeat.go): the URL of the member it could not reach
_HEARTBEAT_RE = re.compile(r'"https://([^/"\s]{1,300})/internal/database"')


class WarningRows(list):
    """The rows of one read of the warnings, and what of that read was not kept: cut rows
    beyond WARNINGS_MAX, cut_rank the highest severity rank (_RANK) among them. A warning
    that is not in the rows is gone only where nothing was cut at its rank or above."""
    cut = 0
    cut_rank = None


class IncusWarningsMixin:
    """The warnings of an Incus cluster (see the module docstring)."""

    # -- the refresh step ---------------------------------------------------------------

    def _refresh_warnings(self, client):
        held = self.__dict__.get('_wrn_refused')
        if held is not None and held[2] == self.client_fingerprint and self._mono() - held[1] < REFUSED_RETRY:
            # not asked again yet. A step that asks nothing says nothing about the connection:
            # while the members do not answer either, this pass must not count as one that
            # worked (IncusCore._refresh), or a cluster out of reach never goes offline
            why = self._step_errors.get('members')
            if why:
                raise IncusError(f'The warnings were not asked for, the members did not answer either: {why}',
                                 code='INCUS_UNREAD')
            return
        try:
            got = client.get(api_path('warnings'), recursion=1, max_bytes=LIST_CAP)
        except IncusError as e:
            if isinstance(e, IncusCertChanged) or e.status != 403:
                raise
            # an answer of Incus all the same: the pass that got it worked
            self._wrn_refused = (e.message, self._mono(), self.client_fingerprint)
            with self._cache_lock:
                self._cache['warnings'] = WarningRows()
            self._wrn_seen = {}
            return
        # Go writes a list without entries as null (recursion=1 of 7.0.2 sends [])
        if got is None:
            got = []
        if not isinstance(got, list):
            raise IncusError('Incus answered the warning list with something else', code='INCUS_BAD_RESPONSE')
        rows = self._wrn_rows(got)
        with self._cache_lock:
            self._cache['warnings'] = rows
        self._wrn_refused = None

    def _wrn_rows(self, got):
        """The rows of a list as Incus sent it, the ones kept (module docstring)."""
        port = self._port()
        members = self._cache.get('members') or ()
        keys = self._cache.get('guest_keys') or {}
        at, down = {}, set()
        for m in members:
            url = m.get('url') or ''
            hp = parse_address(url[len('https://'):].split('/', 1)[0], default_port=port) \
                if url.startswith('https://') else None
            if hp is not None:
                at.setdefault((hp[0].lower(), hp[1]), []).append(m['name'])
            if m.get('status') == 'Offline':
                down.add(m['name'])
        before = self.__dict__.get('_wrn_seen') or {}
        seen, rows = {}, {}
        now_m, now_w = self._mono(), self._wall()
        for w in got:
            if not isinstance(w, dict) or w.get('status') not in KEPT:
                continue
            uid = w.get('uuid')
            if not isinstance(uid, str) or not _UUID_RE.match(uid) or uid in rows:
                continue
            wtype = _text(w.get('type'), TYPE_MAX) or 'Undefined warning'
            loc = w.get('location')
            count = w.get('count')
            count = count if isinstance(count, int) and not isinstance(count, bool) and 0 <= count < COUNT_MAX else 0
            last, first = _epoch(w.get('last_seen_at')), _epoch(w.get('first_seen_at'))
            raw = w.get('last_message') if isinstance(w.get('last_message'), str) else ''
            url = w.get('entity_url') if isinstance(w.get('entity_url'), str) and len(w['entity_url']) <= URL_MAX \
                else ''
            row = {'uuid': uid, 'type': wtype,
                   'severity': w.get('severity') if w.get('severity') in SEVERITIES else 'low',
                   'status': w['status'], 'member': self.node_of(loc) if valid_member(loc) else '',
                   'project': w.get('project') if valid_project(w.get('project')) else '',
                   'count': count, 'first_seen': int(first) if first else None,
                   'last_seen': int(last) if last else None,
                   'message': _text(scrub(raw), MESSAGE_MAX), 'entity_url': url, 'vmid': None,
                   'instance': None, 'offline_member': None, 'live': True}
            inst = instance_of(url) if url else None
            if inst is not None:
                # an instance URL names no project in the default one (api.URL.Project)
                row['instance'] = inst[0]
                row['vmid'] = keys.get((inst[1] or 'default', inst[0]))
            if wtype == OFFLINE_MEMBER:
                found = _HEARTBEAT_RE.search(raw[:4096])
                hp = parse_address(found.group(1), default_port=port) if found else None
                names = at.get((hp[0].lower(), hp[1])) if hp else None
                if names and len(names) == 1:
                    row['offline_member'] = names[0]
                # counted up since the last read: the heartbeat fails now. Seen for the first
                # time, by its own time against ours (what was before this process is not known)
                mark = (count, w.get('last_seen_at'))
                prev = before.get(uid)
                if prev is None:
                    changed = now_m if last is not None and now_w - last <= OFFLINE_FRESH else None
                elif prev[0] != mark:
                    changed = now_m
                else:
                    changed = prev[1]
                seen[uid] = (mark, changed)
                row['live'] = (changed is not None and now_m - changed <= OFFLINE_FRESH) or \
                    row['offline_member'] in down
            rows[uid] = row
        out = sorted(rows.values(), key=lambda r: (-_RANK[r['severity']], -(r['last_seen'] or 0), r['uuid']))
        kept = WarningRows(out[:WARNINGS_MAX])
        # MK Dec 2026 - what was cut goes with the rows: a warning cut off is not one gone
        kept.cut = max(0, len(out) - WARNINGS_MAX)
        kept.cut_rank = _RANK[out[WARNINGS_MAX]['severity']] if kept.cut else None
        self._wrn_cut = kept.cut
        self._wrn_seen = seen
        return kept

    # -- reads --------------------------------------------------------------------------

    def get_warnings(self, projects=None):
        """The warning rows (module docstring), or an UnreadList with why. projects: only
        the rows of these projects."""
        from pegaprox.core.manager import UnreadList
        if not self.is_connected:
            return UnreadList('the cluster is not connected', offline=True)
        held = self.__dict__.get('_wrn_refused')
        if held is not None:
            why = 'the certificate of PegaProx is restricted to projects' if self.restricted else 'Incus refused it'
            return UnreadList(f'The warnings of Incus were not read: {why} ({held[0]})', status=403,
                              code='INCUS_RESTRICTED')
        if 'warnings' not in self._step_ok:
            why = self._step_errors.get('warnings')
            return UnreadList(f'the warnings were not read yet: {why}' if why else 'the warnings were not read yet')
        stale = self.step_stale('warnings')
        if stale is not None:
            why = self._step_errors.get('warnings') or 'no answer'
            return UnreadList(f'the warnings were not read for {int(stale)} s: {why}')
        got = self._cache.get('warnings') or WarningRows()
        mine = None if projects is None else {p for p in projects if isinstance(p, str)}
        rows = WarningRows(dict(r) for r in got if mine is None or r['project'] in mine)
        rows.cut, rows.cut_rank = getattr(got, 'cut', 0), getattr(got, 'cut_rank', None)
        return rows

    def snapshot_times(self, vmid):
        """[(name, created at in Unix seconds)] of the snapshots of one guest, for the event
        alerts (module docstring); None when it could not be read."""
        g = (self._cache.get('guests') or {}).get(vmid)
        client = self._client
        if g is None or client is None or not self.is_connected:
            return None
        try:
            got = client.get(instance_path(g.name, 'snapshots'), project=g.project, recursion=1,
                              max_bytes=SNAPSHOTS_BYTES)
        except IncusError:
            return None
        if not isinstance(got, list):
            return None
        return [(r['name'], float(r['snaptime'])) for r in map(snapshot_row, got) if r is not None]
