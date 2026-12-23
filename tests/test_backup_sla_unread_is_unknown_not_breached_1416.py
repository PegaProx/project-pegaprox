"""A node or storage the Backup SLA could not read leaves its guests unknown, not breached (#1416).

A 2 node cluster with a quorum device: one node rebooted and the Backup SLA alert went off with
"compliance 0.0 %". The alert scan counted every store it could not read as a store without
backups (a node offline, a storage list that failed, a backup server that did not answer), so
every guest without a backup found was breached, and the result was kept for ten minutes as if
it were complete. The /backup-sla route said the same per guest ("no-backup").

  a) alert: a node offline during the evaluation is no breach of its guests (nor of a guest HA
     moved off it); the share is of the guests that were read, and no guest read is no value
     at all (no alert)
  b) alert: a backup storage that does not answer is no breach either
  c) alert: a real missed backup still fires once everything was read; while a node or store
     was not read a guest with an older backup is unknown (HA or an evacuation may have moved
     it off the node that reboots, its newer backups stayed there)
  d) alert: once the node is back the scan is read anew on the next tick, its guests count again;
     a scan that missed a store is read again after 90 s (or ten times what it took), a
     complete one is kept ten minutes
  e) route: the same guests are "unknown", left out of compliance_pct, the node is in unread
  f) unknown lasts at most the target: a backup server or node that has not answered for longer
     than that holds no guest back, and the alert says what has not been read for how long. The
     count starts at the first scan that found it down, never at its last read, and only scans
     that found it down with at most 30 minutes between two of them make one count: the alert
     loop scans every ten minutes, while a cluster whose SLA page is opened now and then is not
     seen in between, and a node found down on two page opens a day apart may have been up.
     The loop scans the cluster of an SLA rule also while the rule is held back by its cooldown,
     only the alert waits, so a lapsed outage fires again after each cooldown and is never
     counted anew by it, also when the cooldown is lowered meanwhile. A scan that could not
     even read the node list (or one of a paused cluster) keeps each count that runs going,
     and starts or ends none, for 2 h at most: a day without a view joins no two outages. A
     pass of the loop longer than the gap widens it to twice that pass while the loop runs.
     The strict rule, on purpose: one node or store still within the target keeps every guest
     without a recent backup unknown, also while another has lapsed (_sla_judge says why)

MK Dec 2026
"""
import time
from collections import deque
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest

import pegaprox.api.clusters as cl
import pegaprox.background.alerts as al

CID = 'c1416'
NOW = int(time.time())


@pytest.fixture(autouse=True)
def _nothing_down_before(monkeypatch):
    # since when each store and node has not answered is kept while the process runs, and so
    # are since when nothing of a cluster was read and how long the last passes of the loop took
    monkeypatch.setattr(cl, '_SLA_DOWN_SINCE', {})
    monkeypatch.setattr(cl, '_SLA_NOTHING_READ_SINCE', {})
    monkeypatch.setattr(al, '_PASSES', deque(maxlen=5))
    monkeypatch.setattr(al, '_PASSES_UNDER_WAY', [])
    # and what the last look of each rule found, which holds an open breach while nothing is read
    monkeypatch.setattr(al, '_sla_found', {})
    monkeypatch.setattr(al, '_sla_unknown', set())


@pytest.fixture
def clock(monkeypatch):
    """The wall clock, at NOW plus the hours it is set to."""
    at = [NOW]
    monkeypatch.setattr(time, 'time', lambda: at[0])

    def _set(hours=0, seconds=0):
        at[0] = NOW + int(hours * 3600) + seconds
    _set.at = at
    return _set


def _scans(start, end):
    """The seconds from `start` to before `end` hours, ten minutes apart: how often the alert
    loop scans a cluster with a Backup SLA rule while a node or store does not answer."""
    return range(round(start * 3600), round(end * 3600), 600)


class _Answer:
    def __init__(self, status, data):
        self.status_code, self._data = status, data
        self.text = '' if status == 200 else str(data)

    def json(self):
        return {'data': self._data}


def _pbs(vmid, hours, at=0):
    """A backup on pbs `hours` old at NOW plus `at` hours."""
    return {'volid': f'pbs:backup/vm/{vmid}/2026-12-01T00:00:00Z', 'vmid': vmid, 'ctime': NOW + int((at - hours) * 3600)}


def _local(vmid, hours, at=0):
    return {'volid': f'local:backup/vzdump-qemu-{vmid}-2026_12_01-00_00_00.vma.zst', 'vmid': vmid,
            'ctime': NOW + int((at - hours) * 3600)}


class _Pve:
    """pve1 and pve2, each with the shared store pbs and its own store local."""

    def __init__(self, offline=(), pbs=(), local=None, pbs_fails=False, list_fails=(), store='pbs', local_fails=()):
        self.offline, self.pbs, self.local = set(offline), list(pbs), dict(local or {})
        self.pbs_fails, self.list_fails, self.store = pbs_fails, set(list_fails), store
        self.local_fails = set(local_fails)
        self.nodes_fail = False
        self.on_store = None
        self.calls = []

    def get(self, url, params=None, timeout=None, **kw):
        path = url.split('/api2/json', 1)[1]
        self.calls.append(path)
        if path == '/nodes':
            if self.nodes_fail:
                return _Answer(500, 'cluster not ready')
            return _Answer(200, [{'node': n, 'status': 'offline' if n in self.offline else 'online'}
                                 for n in ('pve1', 'pve2')])
        node = path.split('/')[2]
        if node in self.offline:
            return _Answer(595, 'no route to host')
        if path.endswith('/storage'):
            if node in self.list_fails:
                return _Answer(500, 'pveproxy is not ready')
            return _Answer(200, [{'storage': self.store, 'type': 'pbs', 'content': 'backup', 'shared': 1, 'active': 1},
                                 {'storage': 'local', 'type': 'dir', 'content': 'backup,iso', 'shared': 0, 'active': 1}])
        if path.split('/')[4] == self.store:
            if self.on_store:
                self.on_store()
            return _Answer(500, "pbs: error fetching datastores - 500 Can't connect") if self.pbs_fails \
                else _Answer(200, self.pbs)
        if node in self.local_fails:
            return _Answer(500, 'unable to activate storage local')
        return _Answer(200, self.local.get(node, []))


def _guest(vmid, node):
    return {'type': 'qemu', 'vmid': vmid, 'node': node, 'name': f'g{vmid}', 'status': 'running'}


def _mgr(pve, guests, online=('pve1', 'pve2'), cid=CID):
    state = {'online': set(online)}
    mgr = SimpleNamespace(config=SimpleNamespace(name=cid, backup_sla_max_age_hours=24), host='pve', api_port=8006, id=cid,
                          get_vm_resources=lambda: guests,
                          get_node_status=lambda: {n: {'status': 'online' if n in state['online'] else 'offline'}
                                                   for n in ('pve1', 'pve2')},
                          _create_session=lambda: SimpleNamespace(get=pve.get))
    return mgr, state


@pytest.fixture
def tick(db, monkeypatch):
    """One alert tick of a cluster rule 'backup_sla_compliance_pct < 90': (sent alerts, last evaluation)."""
    monkeypatch.setattr(al, 'load_server_settings', lambda: {})
    monkeypatch.setattr(al, 'active_mutes', lambda: [])
    monkeypatch.setattr(al, '_upsert_active_alert', lambda *a, **k: None)

    def _tick(mgr, metric='backup_sla_compliance_pct', operator='<', threshold=90):
        monkeypatch.setattr(al, 'cluster_managers', {CID: mgr})
        monkeypatch.setattr(al, '_alert_last_sent', {})
        monkeypatch.setattr(al, 'load_alerts_config', lambda: {'enabled': True, 'alerts': [
            {'id': 'sla', 'cluster_id': CID, 'metric': metric, 'threshold': threshold, 'operator': operator,
             'target_type': 'cluster', 'channels': ['email']}]})
        sent, seen = [], {}
        monkeypatch.setattr(al, 'dispatch_alert',
                            lambda rule, data, subject, body, html, *a: sent.append(dict(data, html=html)) or (['email'], True, 'ok', ''))
        monkeypatch.setattr(al, '_record_eval', lambda alert_id, **fields: seen.update(fields))
        al.check_and_send_alerts()
        return sent, seen
    return _tick


# --- a) a node offline -------------------------------------------------------------------------------

def test_a_node_that_reboots_is_no_breach_of_its_guests(tick):
    # 100 on pve1 backed up an hour ago; 101 on pve2, which reboots, has its backups on pve2's own store
    pve = _Pve(offline=('pve2',), local={'pve1': [_local(100, 1)], 'pve2': [_local(101, 1)]})
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')], online=('pve1',))
    sent, seen = tick(mgr)
    assert sent == [], sent
    # the share is of the guest that was read, and says so
    assert seen.get('current_value') == 100.0, seen
    assert '1 guest(s) not read' in seen.get('reason', ''), seen
    # nothing was asked of the node that is down
    assert not [c for c in pve.calls if c.startswith('/nodes/pve2/')], pve.calls


def test_the_reported_case_a_backup_server_on_the_rebooting_node_is_no_value(tick):
    # every guest backs up to PBS, and PBS does not answer while the node it runs on reboots:
    # this was the "compliance 0.0 %" of the report
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2), _pbs(101, 2)], pbs_fails=True)
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')], online=('pve1',))
    sent, seen = tick(mgr)
    assert sent == [], sent
    assert 'current_value' not in seen, seen
    assert 'backup SLA unknown' in seen.get('reason', ''), seen
    # the guests are unknown because their backups may lie there, not because they do
    assert 'may lie on nodes or storages that were not read' in seen['reason'], seen


def test_a_guest_moved_off_the_rebooting_node_is_unknown_not_without_a_backup(tick):
    # HA moved 101 to pve1 for the reboot of pve2; its only backups lie on pve2's own store
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2)], local={'pve2': [_local(101, 1)]})
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve1')], online=('pve1',))
    sent, seen = tick(mgr)
    assert sent == [] and seen.get('current_value') == 100.0, (sent, seen)


def test_a_storage_list_that_failed_leaves_its_node_unknown(tick):
    # pve2 is listed online but its API does not answer yet (it is still booting)
    pve = _Pve(list_fails=('pve2',), local={'pve1': [_local(100, 1)], 'pve2': [_local(101, 1)]})
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    sent, seen = tick(mgr)
    assert sent == [] and seen.get('current_value') == 100.0, (sent, seen)


def _older_backup_read_elsewhere(how):
    """101 lives on pve2, which reboots (or whose storage list fails): its weekly backup on pbs,
    which was read, is 30 h old, its daily ones lie on pve2's own store, which was not."""
    blind = {'offline': ('pve2',)} if how == 'offline' else {'list_fails': ('pve2',)}
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 30)], local={'pve2': [_local(101, 1)]}, **blind)
    return pve, [_guest(100, 'pve1'), _guest(101, 'pve2')]


@pytest.mark.parametrize('how', ['offline', 'list failed'])
def test_a_guest_of_a_node_not_read_with_an_older_backup_read_elsewhere_is_unknown(tick, how):
    pve, guests = _older_backup_read_elsewhere(how)
    mgr, _ = _mgr(pve, guests, online=('pve1',) if how == 'offline' else ('pve1', 'pve2'))
    sent, seen = tick(mgr)
    assert sent == [], sent
    assert seen.get('current_value') == 100.0 and '1 guest(s) not read' in seen.get('reason', ''), seen


# --- b) a storage that cannot be read ---------------------------------------------------------------

@pytest.mark.parametrize('metric,operator,threshold', [('backup_sla_compliance_pct', '<', 90),
                                                       ('backup_sla_breached_pct', '>', 0)])
def test_a_backup_server_that_does_not_answer_is_no_breach(tick, metric, operator, threshold):
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 2)], pbs_fails=True)
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    sent, seen = tick(mgr, metric, operator, threshold)
    assert sent == [], sent
    assert 'current_value' not in seen and 'backup SLA unknown' in seen.get('reason', ''), seen


def test_a_guest_with_a_backup_found_elsewhere_stays_compliant_while_a_store_does_not_answer(tick):
    pve = _Pve(pbs_fails=True, local={'pve1': [_local(100, 1)]})
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    sent, seen = tick(mgr)
    assert sent == [] and seen.get('current_value') == 100.0, (sent, seen)


# --- c) a real missed backup -------------------------------------------------------------------------

def test_a_real_missed_backup_still_fires(tick):
    # everything read: 101's newest backup is 30 h old against a target of 24 h
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 30)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    sent, seen = tick(mgr)
    assert len(sent) == 1, seen
    assert sent[0]['current_value'] == 50.0
    assert 'not read' not in sent[0]['message'], sent[0]['message']


def test_a_guest_never_backed_up_fires_when_everything_was_read(tick):
    pve = _Pve(pbs=[_pbs(100, 2)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    sent, _ = tick(mgr, 'backup_sla_breached_pct', '>', 0)
    assert [a['current_value'] for a in sent] == [50.0]


def test_a_guest_moved_off_the_rebooting_node_with_an_older_backup_read_elsewhere_is_unknown(tick):
    # 101 ran on pve2 and was moved to pve1 for its reboot: its weekly backup on pbs is 100 h
    # old, its daily ones lie on pve2's own store, which was not read
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2), _pbs(101, 100)], local={'pve2': [_local(101, 1)]})
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve1')], online=('pve1',))
    sent, seen = tick(mgr)
    assert sent == [], sent
    assert seen.get('current_value') == 100.0, seen
    assert '(1 guest(s) not read, left out)' in seen.get('reason', ''), seen


# --- d) the node is back -------------------------------------------------------------------------------

def test_once_the_node_is_back_its_guests_count_again_on_the_next_tick(tick):
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2)], local={'pve2': [_local(101, 30)]})
    mgr, state = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')], online=('pve1',))
    sent, seen = tick(mgr)
    assert sent == [] and seen.get('current_value') == 100.0, (sent, seen)
    # within the ten minutes of the cached scan, nothing changed: no second scan
    scans = pve.calls.count('/nodes')
    tick(mgr)
    assert pve.calls.count('/nodes') == scans
    # pve2 is back: the scan is read anew, and 101's backup of 30 h is a breach now
    pve.offline.clear()
    state['online'].add('pve2')
    sent, seen = tick(mgr)
    assert pve.calls.count('/nodes') == scans + 1, pve.calls
    assert [a['current_value'] for a in sent] == [50.0], seen


def test_a_scan_that_missed_a_store_is_read_again_after_90_seconds(tick, clock):
    # pve2 is back, the backup server that runs on it is still starting
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 30)], pbs_fails=True)
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    sent, seen = tick(mgr)
    assert sent == [] and 'backup SLA unknown' in seen.get('reason', ''), (sent, seen)
    scans = pve.calls.count('/nodes')
    # it answers a minute later: still the scan of before
    pve.pbs_fails = False
    clock(seconds=60)
    assert tick(mgr)[0] == [] and pve.calls.count('/nodes') == scans
    # after 90 s it is read again, and 101's backup of 30 h is a breach
    clock(seconds=91)
    sent, seen = tick(mgr)
    assert pve.calls.count('/nodes') == scans + 1, pve.calls
    assert [a['current_value'] for a in sent] == [50.0], seen
    # a scan that read everything is kept for the ten minutes
    clock(seconds=91 + 500)
    tick(mgr)
    assert pve.calls.count('/nodes') == scans + 1, pve.calls


def test_a_slow_scan_that_missed_a_store_is_kept_ten_times_as_long_as_it_took(tick, clock):
    # the backup server hangs: every read of it takes 10 s, from each of the two nodes
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 30)], pbs_fails=True)
    pve.on_store = lambda: clock.at.__setitem__(0, clock.at[0] + 10)
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    tick(mgr)
    scans = pve.calls.count('/nodes')
    # the scan took 20 s: it is kept 200 s, not 90, the alert loop is not held up by it
    pve.on_store, pve.pbs_fails = None, False
    clock(seconds=20 + 150)
    assert tick(mgr)[0] == [] and pve.calls.count('/nodes') == scans
    clock(seconds=20 + 201)
    sent, seen = tick(mgr)
    assert pve.calls.count('/nodes') == scans + 1, pve.calls
    assert [a['current_value'] for a in sent] == [50.0], seen


def test_a_scan_that_could_not_read_the_node_list_is_no_value_not_the_scan_of_before(tick, monkeypatch):
    # 100's newest backup is 23.5 h old, inside the 24 h target
    pve = _Pve(pbs=[_pbs(100, 23.5)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1')])
    sent, seen = tick(mgr)
    assert sent == [] and seen.get('current_value') == 100.0, (sent, seen)
    # an hour later the scan is due again and the node list does not answer: the ages read an
    # hour ago say nothing of the backups made since
    real = time.time
    monkeypatch.setattr(time, 'time', lambda: real() + 3600)
    pve.nodes_fail = True
    sent, seen = tick(mgr)
    assert sent == [] and 'current_value' not in seen, (sent, seen)
    assert 'could not be read' in seen.get('reason', ''), seen


# --- f) for at most the target ------------------------------------------------------------------------

def test_a_backup_server_down_for_longer_than_the_target_fires_again(tick, clock):
    # every guest backs up to pbs only, and pbs answers at first
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 2)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    sent, seen = tick(mgr)
    assert sent == [] and seen.get('current_value') == 100.0, (sent, seen)
    # then it goes down, and the alert loop finds it so from 1 h on, every ten minutes: within
    # the target its guests are unknown, it may only be rebooting
    pve.pbs_fails = True
    for s in _scans(1, 25):
        clock(seconds=s)
        sent, seen = tick(mgr)
        assert sent == [] and 'backup SLA unknown' in seen.get('reason', ''), (s, sent, seen)
    # 24 h after a scan first found it down it still does not answer: no backup of any guest was
    # seen for the target, which is the outage the alert is there for
    clock(25)
    sent, seen = tick(mgr)
    assert [a['current_value'] for a in sent] == [0.0], seen
    assert '(backups on pbs not readable for 24 h, longer than the target)' in sent[0]['message'], sent[0]['message']
    for s in _scans(25 + 1 / 6, 26):
        clock(seconds=s)
        assert [a['current_value'] for a in tick(mgr)[0]] == [0.0], s
    clock(26)
    sent, seen = tick(mgr)
    assert [a['current_value'] for a in sent] == [0.0], seen
    assert '(backups on pbs not readable for 25 h, longer than the target)' in sent[0]['message'], sent[0]['message']


def test_a_backup_server_down_since_the_start_counts_from_when_it_was_first_found_down(tick, clock):
    pve = _Pve(pbs=[_pbs(100, 2)], pbs_fails=True)
    mgr, _ = _mgr(pve, [_guest(100, 'pve1')])
    for s in [*_scans(0, 24), round(23.9 * 3600)]:
        clock(seconds=s)
        sent, seen = tick(mgr)
        assert sent == [] and 'current_value' not in seen, (s, sent, seen)
    clock(24)
    sent, _ = tick(mgr, 'backup_sla_breached_pct', '>', 0)
    assert [a['current_value'] for a in sent] == [100.0]
    assert 'backups on pbs not readable for 24 h' in sent[0]['message'], sent[0]['message']


def test_a_real_missed_backup_fires_again_once_a_node_has_been_offline_for_longer_than_the_target(tick, clock):
    # 101 was moved to pve1, its newest backup on pbs is 30 h old; pve2 is down
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2), _pbs(101, 30)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve1')], online=('pve1',))
    for s in _scans(0, 25):
        clock(seconds=s)
        pve.pbs = [_pbs(100, 2, at=s / 3600), _pbs(101, 30, at=s / 3600)]
        sent, seen = tick(mgr)
        if s < 24 * 3600:
            assert sent == [] and '(1 guest(s) not read, left out)' in seen.get('reason', ''), (s, sent, seen)
        else:
            # a day later pve2 is still down: whatever lies on its own store, 101 has not been
            # backed up anywhere that was read for longer than the target
            assert [a['current_value'] for a in sent] == [50.0], (s, seen)
            assert '(node pve2 not readable for 24 h, longer than the target)' in sent[0]['message'], sent[0]['message']
    clock(25)
    pve.pbs = [_pbs(100, 2, at=25), _pbs(101, 30, at=25)]
    sent, seen = tick(mgr)
    assert [a['current_value'] for a in sent] == [50.0], seen
    assert '(node pve2 not readable for 25 h, longer than the target)' in sent[0]['message'], sent[0]['message']


def test_a_gap_of_more_than_30_minutes_between_two_scans_that_found_a_store_down_starts_a_new_count(tick, clock):
    # pbs is down from the start and the alert loop finds it so every ten minutes, until no scan
    # runs for 40 minutes (the rule was paused, or the loop held up): pbs may have been back in
    # between, so the count starts anew at the next scan
    pve = _Pve(pbs=[_pbs(100, 2)], pbs_fails=True)
    mgr, _ = _mgr(pve, [_guest(100, 'pve1')])
    for s in _scans(0, 12):
        clock(seconds=s)
        tick(mgr)
    # the last of those ran at 11:50 h, the next one runs at 12:30 h
    for s in _scans(12.5, 36.5):
        clock(seconds=s)
        sent, seen = tick(mgr)
        assert sent == [] and 'current_value' not in seen, (s, sent, seen)
    clock(36.5)
    sent, _ = tick(mgr, 'backup_sla_breached_pct', '>', 0)
    assert [a['current_value'] for a in sent] == [100.0]
    assert 'backups on pbs not readable for 24 h' in sent[0]['message'], sent[0]['message']


def test_a_scan_30_minutes_after_the_last_that_found_a_store_down_keeps_its_count(clock):
    # the alert loop keeps a scan ten minutes at most and ticks every minute, also while the
    # rule is in its cooldown: its scans of a store that stays down are never further apart
    # than the gap that starts a new count
    assert cl._SLA_DOWN_GAP == 3 * al._SLA_SCAN_TTL == 30 * 60
    mgr = SimpleNamespace(id=CID)

    def since(seconds):
        clock(seconds=seconds)
        return cl._sla_since(mgr, (), [{'storage': 'pbs', 'node': 'pve2', 'error': 'HTTP 500', 'shared': True}])[0]['since']
    assert since(0) == NOW
    assert since(30 * 60) == NOW
    assert since(60 * 60) == NOW
    # a second more is a new count, and that one goes on as well
    assert since(90 * 60 + 1) == NOW + 90 * 60 + 1
    assert since(120 * 60 + 1) == NOW + 90 * 60 + 1


def _sla_rule(rid='sla', cluster=CID, **kw):
    return dict({'id': rid, 'cluster_id': cluster, 'metric': 'backup_sla_compliance_pct', 'threshold': 90,
                 'operator': '<', 'target_type': 'cluster', 'channels': ['email']}, **kw)


def _store(cooldown, *rules):
    """The rules in the alert rule store and the alert cooldown in the settings, where the
    alert loop and the page read them."""
    from pegaprox.api.alerts import save_cluster_alerts
    from pegaprox.api.helpers import save_server_settings
    by_cluster = {}
    for r in rules:
        by_cluster.setdefault(r['cluster_id'], []).append(r)
    save_cluster_alerts(by_cluster)
    assert save_server_settings({'alert_cooldown': cooldown})


class _Loop:
    """The alert loop of the active instance under the fake clock: a pass every minute, the real
    check_and_send_alerts and then the real process_alert_lifecycle, the cooldown kept from pass
    to pass, the rules, the settings and the incidents in their real stores. It keeps the alerts
    sent and the resolved notes (seconds, message), the last evaluation of each pass and the
    passes that asked the cluster for its node list, which each scan does first."""

    def __init__(self, monkeypatch, clock, mgr, pve):
        self.clock, self.pve = clock, pve

        class _Now(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.fromtimestamp(clock.at[0], timezone.utc).replace(tzinfo=None)
        # when an incident fired last and when it is resolved go by this clock too
        monkeypatch.setattr(al, 'datetime', _Now)
        monkeypatch.setattr(al, 'cluster_managers', {CID: mgr})
        monkeypatch.setattr(al, '_alert_last_sent', {})
        self.sent, self.resolved, self.reasons, self.scans = [], [], {}, []
        monkeypatch.setattr(al, 'dispatch_alert', self._dispatch)
        monkeypatch.setattr(al, '_record_eval', lambda alert_id, **f: self.reasons.__setitem__(self._at(), f.get('reason') or ''))

    def _at(self):
        return self.clock.at[0] - NOW

    def _dispatch(self, rule, data, *a):
        (self.resolved if data.get('event') == 'resolved' else self.sent).append((self._at(), data['message']))
        return ['email'], True, 'ok', ''

    def run(self, start, end, each=None):
        """A pass a minute after the last one ended (every minute, unless the clock is moved on
        within one) from `start` to `end` hours, both in; each(seconds) before it."""
        s, end = round(start * 3600), round(end * 3600)
        while s <= end:
            self.clock(seconds=s)
            if each:
                each(s)
            before = len(self.pve.calls)
            al.check_and_send_alerts()
            al.process_alert_lifecycle()
            if '/nodes' in self.pve.calls[before:]:
                self.scans.append(s)
            s = self._at() + 60

    def fired(self):
        return [s for s, _ in self.sent]


def _incidents():
    """(triggered, resolved) of each incident in the store."""
    from pegaprox.core.db import get_db
    return [tuple(r) for r in get_db().conn.cursor().execute(
        'SELECT triggered_at, resolved_at FROM active_alerts ORDER BY triggered_at').fetchall()]


def _pbs_down_from_1_h(monkeypatch, clock, cooldown):
    """The reported setup under the loop: every guest backs up to pbs, which answers at first.
    One rule 'backup_sla_compliance_pct < 90' with a note once it is resolved, and the alert
    cooldown. The caller makes pbs fail from 1 h on."""
    _store(cooldown, _sla_rule(notify_resolved=True))
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 2)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    return _Loop(monkeypatch, clock, mgr, pve), pve


def _one_open_incident(loop):
    return loop.resolved == [] and len(_incidents()) == 1 and _incidents()[0][1] is None


@pytest.mark.parametrize('cooldown', [7200, 86400])
def test_a_lapsed_outage_fires_again_after_each_cooldown_and_is_never_counted_anew(db, clock, monkeypatch, cooldown):
    # a rule that fired is held back for the alert cooldown of 2 h or a day; pbs is down from 1 h
    loop, pve = _pbs_down_from_1_h(monkeypatch, clock, cooldown)
    hours = cooldown // 3600
    end = 25 + 2 * hours
    loop.run(0, end, lambda s: setattr(pve, 'pbs_fails', s >= 3600))
    assert all('backup SLA unknown' in loop.reasons[s] for s in range(3600, 25 * 3600, 60)), loop.reasons
    # 24 h after the first scan that found pbs down, and again after each cooldown
    assert loop.fired() == [h * 3600 for h in (25, 25 + hours, end)], loop.sent
    for (_, message), down in zip(loop.sent, (24, 24 + hours, end - 1)):
        assert f'(backups on pbs not readable for {down} h, longer than the target)' in message, message
    # only the alert waits out the cooldown: the cluster is scanned on, never ten minutes without
    for fired in (25, 25 + hours):
        assert all(loop.reasons[s].startswith('cooldown') for s in range(fired * 3600 + 60, (fired + hours) * 3600, 60)), fired
    assert max(b - a for a, b in zip(loop.scans, loop.scans[1:])) <= 600, loop.scans
    # one incident, open all along: no resolved note while pbs is down
    assert _one_open_incident(loop), (loop.resolved, _incidents())
    assert cl._SLA_DOWN_SINCE[CID][('pbs', None)] == (NOW + 3600, NOW + end * 3600)


def test_an_open_breach_whose_backups_cannot_be_read_stays_open_without_a_resolved_note(db, clock, monkeypatch):
    """A guest missed its backup and the rule fired; then pbs does not answer for two hours. Nobody
    knows the SLA is met again: the incident stays open and no resolved note goes out. Once pbs
    answers with the backups in order, the first look that read them closes it with its note."""
    _store(300, _sla_rule(notify_resolved=True))
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 30)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    loop = _Loop(monkeypatch, clock, mgr, pve)

    def each(s):
        pve.pbs_fails = 3600 <= s < 3 * 3600
        if s == 3 * 3600:
            pve.pbs = [_pbs(100, 2, at=3), _pbs(101, 1, at=3)]
    loop.run(0, 4, each)
    assert loop.fired() and loop.fired()[0] == 0 and max(loop.fired()) < 3600, loop.sent
    assert any('backup SLA unknown' in loop.reasons[s] for s in range(3600, 3 * 3600, 60)), loop.reasons
    assert len(loop.resolved) == 1 and 3 * 3600 <= loop.resolved[0][0] <= 3 * 3600 + 300, loop.resolved
    assert len(_incidents()) == 1, _incidents()


def test_a_cooldown_lowered_while_a_lapsed_outage_fires_neither_resolves_it_nor_counts_it_anew(db, clock, monkeypatch):
    # the cooldown is 2 h when pbs has lapsed, an hour after that alert it is set to 5 minutes
    from pegaprox.api.helpers import save_server_settings
    loop, pve = _pbs_down_from_1_h(monkeypatch, clock, 7200)

    def each(s):
        pve.pbs_fails = s >= 3600
        if s == 26 * 3600:
            assert save_server_settings({'alert_cooldown': 300})
    loop.run(0, 27, each)
    # the scans of the hour it was held back kept the count: it fires at once, and every 5 minutes
    assert loop.fired() == [25 * 3600, *range(26 * 3600, 27 * 3600 + 1, 300)], loop.sent
    assert '(backups on pbs not readable for 25 h, longer than the target)' in loop.sent[1][1], loop.sent[1]
    assert _one_open_incident(loop), (loop.resolved, _incidents())
    assert cl._SLA_DOWN_SINCE[CID][('pbs', None)][0] == NOW + 3600


def _node_list_fails(pve, start, minutes):
    """pbs down from 1 h, and the node list of the cluster unreadable for `minutes` from `start` h."""
    def each(s):
        pve.pbs_fails = s >= 3600
        pve.nodes_fail = start * 3600 <= s < start * 3600 + minutes * 60
    return each


def test_a_node_list_not_read_for_40_minutes_keeps_the_count_of_a_lapsed_outage_and_its_incident(db, clock, monkeypatch):
    # nothing at all is read from 30:00 to 30:40 h, within the cooldown of 2 h after the alert
    # of 29 h: pbs was never seen back, so its count goes on
    loop, pve = _pbs_down_from_1_h(monkeypatch, clock, 7200)
    loop.run(0, 31, _node_list_fails(pve, 30, 40))
    # the loop asked for the node list on every pass it was not read
    assert set(range(30 * 3600, 30 * 3600 + 40 * 60, 60)) <= set(loop.scans)
    assert loop.fired() == [h * 3600 for h in (25, 27, 29, 31)], loop.sent
    assert '(backups on pbs not readable for 30 h, longer than the target)' in loop.sent[-1][1], loop.sent[-1]
    assert _one_open_incident(loop), (loop.resolved, _incidents())
    assert cl._SLA_DOWN_SINCE[CID][('pbs', None)] == (NOW + 3600, NOW + 31 * 3600)


def test_a_node_list_not_read_for_40_minutes_starts_no_new_count_with_a_short_cooldown_either(db, clock, monkeypatch):
    # the same with the cooldown of 5 minutes: the rule is evaluated on each of those passes
    loop, pve = _pbs_down_from_1_h(monkeypatch, clock, 300)
    loop.run(0, 31, _node_list_fails(pve, 30, 40))
    outage = range(30 * 3600, 30 * 3600 + 40 * 60, 60)
    # while nothing is read the rule has no value and sends nothing (its incident goes quiet
    # then, as that of any rule without a value)
    assert all('could not be read' in loop.reasons[s] for s in outage), [loop.reasons[s] for s in outage]
    assert not [s for s in loop.fired() if s in outage], loop.sent
    # then the count goes on from 1 h, not from 30:40 h: it fires at once, and every 5 minutes
    assert [s for s in loop.fired() if s >= 30 * 3600] == list(range(30 * 3600 + 40 * 60, 31 * 3600 + 1, 300)), loop.sent
    assert '(backups on pbs not readable for 29 h, longer than the target)' in loop.sent[-5][1], loop.sent[-5]
    assert cl._SLA_DOWN_SINCE[CID][('pbs', None)] == (NOW + 3600, NOW + 31 * 3600)


def test_a_store_read_back_within_the_cooldown_and_down_again_counts_anew(db, clock, monkeypatch):
    # pbs is down from 1 h, the rule fires at 25 h and waits out the cooldown of 2 h. pbs answers
    # again from 26:00 to 26:50 h, backups are written to it all along, and then it is down again
    loop, pve = _pbs_down_from_1_h(monkeypatch, clock, 7200)

    def each(s):
        pve.pbs = [_pbs(100, 2, at=s / 3600), _pbs(101, 2, at=s / 3600)]
        pve.pbs_fails = 3600 <= s < 26 * 3600 or s >= 26 * 3600 + 50 * 60
    loop.run(0, 51, each)
    # the scans within the cooldown read pbs back, so the second outage counts from 26:50 h:
    # unknown at 27 h, not 26 h down, and lapsed 24 h after it began
    assert loop.fired() == [25 * 3600, 50 * 3600 + 50 * 60], loop.sent
    assert 'backup SLA unknown' in loop.reasons[27 * 3600], loop.reasons[27 * 3600]
    assert '(backups on pbs not readable for 24 h, longer than the target)' in loop.sent[1][1], loop.sent[1]
    assert cl._SLA_DOWN_SINCE[CID][('pbs', None)] == (NOW + 26 * 3600 + 50 * 60, NOW + 51 * 3600)
    # the incident of the first outage was resolved after it ended, the second one is open
    assert len(loop.resolved) == 1 and 27 * 3600 < loop.resolved[0][0] < 30 * 3600, loop.resolved
    assert [resolved is None for _, resolved in _incidents()] == [False, True], _incidents()


def test_the_rules_of_a_cluster_in_their_cooldown_scan_it_once_a_pass(db, clock, monkeypatch):
    # two SLA rules watch the cluster, and a guest has missed its backup
    _store(7200, _sla_rule('compliance'), _sla_rule('breached', metric='backup_sla_breached_pct', operator='>', threshold=0))
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 30)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    loop = _Loop(monkeypatch, clock, mgr, pve)
    # the node list does not answer at first: both rules are evaluated, the cluster asked once
    pve.nodes_fail = True
    loop.run(0, 0)
    assert loop.sent == [] and pve.calls == ['/nodes'], pve.calls
    # a minute later both fire on one scan
    pve.nodes_fail = False
    loop.run(1 / 60, 1 / 60)
    assert len(loop.sent) == 2 and pve.calls.count('/nodes') == 2, (loop.sent, pve.calls)
    scan = len(pve.calls)
    # in their cooldown the scan is kept its ten minutes, nothing is read
    loop.run(2 / 60, 10 / 60)
    assert len(pve.calls) == scan, pve.calls
    # then it is due, and the node list does not answer again: no scan is kept, and each pass
    # asks for it once, not once per rule
    pve.nodes_fail = True
    for minute in range(11, 16):
        loop.run(minute / 60, minute / 60)
        assert pve.calls.count('/nodes') == minute - 8, (minute, pve.calls)
    assert all(loop.reasons[s].startswith('cooldown') for s in range(2 * 60, 16 * 60, 60))


@pytest.mark.parametrize('cooldown', [300, 7200, 86400])
def test_the_gap_is_30_minutes_whatever_the_cooldown_of_the_sla_rule_that_watches_the_cluster(db, clock, cooldown):
    _store(cooldown, _sla_rule())
    mgr = SimpleNamespace(id=CID)

    def since(seconds):
        clock(seconds=seconds)
        return cl._sla_since(mgr, (), [{'storage': 'pbs', 'node': 'pve2', 'error': 'HTTP 500', 'shared': True}])[0]['since']
    assert since(0) == NOW
    assert since(30 * 60) == NOW
    # a second more is a new count, and that one goes on as well
    assert since(60 * 60 + 1) == NOW + 60 * 60 + 1
    assert since(90 * 60 + 1) == NOW + 60 * 60 + 1


def test_a_scan_that_read_nothing_keeps_each_count_that_runs_going_and_starts_or_ends_none(clock):
    cl._SLA_DOWN_SINCE[CID] = {('pbs', None): (NOW - 25 * 3600, NOW - 10 * 60),
                               (None, 'pve2'): (NOW - 3 * 3600, NOW - 30 * 60),
                               ('local', 'pve1'): (NOW - 5 * 3600, NOW - 31 * 60)}
    cl._sla_nothing_read(SimpleNamespace(id=CID))
    assert cl._SLA_DOWN_SINCE[CID] == {('pbs', None): (NOW - 25 * 3600, NOW),
                                       (None, 'pve2'): (NOW - 3 * 3600, NOW),
                                       # no scan found it failing for 31 minutes: that count has
                                       # ended, the next scan that finds it so starts a new one
                                       ('local', 'pve1'): (NOW - 5 * 3600, NOW - 31 * 60)}
    cl._sla_nothing_read(SimpleNamespace(id='c-other'))
    assert 'c-other' not in cl._SLA_DOWN_SINCE


def test_a_scan_that_read_nothing_keeps_the_counts_going_for_2_hours_at_most(clock):
    mgr = SimpleNamespace(id=CID)

    def since(seconds):
        clock(seconds=seconds)
        return cl._sla_since(mgr, (), [{'storage': 'pbs', 'node': 'pve2', 'error': 'HTTP 500', 'shared': True}])[0]['since']
    assert since(0) == NOW
    # the node list is not read from the next minute on, a scan every minute up to 3 h
    for s in range(60, 3 * 3600 + 1, 60):
        clock(seconds=s)
        cl._sla_nothing_read(mgr)
    # the first of them ran at 0:01 h, the count ran on for 2 h after it and no longer
    assert cl._SLA_DOWN_SINCE[CID] == {('pbs', None): (NOW, NOW + 2 * 3600 + 60)}
    # so it ended by the gap: pbs found down at 3 h is a new count
    assert since(3 * 3600) == NOW + 3 * 3600
    # that scan read the node list, and a new stretch with nothing read keeps the counts going again
    clock(seconds=3 * 3600 + 60)
    cl._sla_nothing_read(mgr)
    assert cl._SLA_DOWN_SINCE[CID] == {('pbs', None): (NOW + 3 * 3600, NOW + 3 * 3600 + 60)}


def _blind(mgr, pve, how):
    """A switch for nothing of the cluster being read: its node list does not answer, or it is
    paused in PegaProx, which takes its manager off the cluster (no node status) and refuses
    each of its API calls. The alert loop scans a paused cluster all the same."""
    if how == 'node list not read':
        return lambda on: setattr(pve, 'nodes_fail', on)
    from pegaprox.core.manager import ClusterPaused
    status, mgr.config.paused = mgr.get_node_status, False

    def session():
        if mgr.config.paused is True:
            raise ClusterPaused(f'cluster {CID} is paused in PegaProx')
        return SimpleNamespace(get=pve.get)
    mgr._create_session = session
    mgr.get_node_status = lambda: {} if mgr.config.paused is True else status()
    return lambda on: setattr(mgr.config, 'paused', on)


@pytest.mark.parametrize('how', ['node list not read', 'cluster paused'])
def test_a_day_with_nothing_read_joins_no_two_reboots_into_one_count(db, clock, monkeypatch, how):
    # the reported setup, cooldown 5 minutes: pve2 runs pbs and reboots from 0:00 to 0:10 h and
    # again from 30:00 to 30:10 h, backups are written all along. Nothing of the cluster is read
    # from 0:05 to 30:05 h: pve2 was up in between, it was not down for 30 h
    _store(300, _sla_rule(notify_resolved=True))
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 2)])
    mgr, state = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    blind = _blind(mgr, pve, how)
    loop = _Loop(monkeypatch, clock, mgr, pve)
    kept, counted = {}, {}

    def each(s):
        pve.pbs = [_pbs(100, 2, at=s / 3600), _pbs(101, 2, at=s / 3600)]
        rebooting = s < 600 or 30 * 3600 <= s < 30 * 3600 + 600
        pve.offline = {'pve2'} if rebooting else set()
        state['online'] = {'pve1'} if rebooting else {'pve1', 'pve2'}
        pve.pbs_fails = rebooting
        blind(300 <= s < 30 * 3600 + 300)
        if s == 30 * 3600 + 300:
            kept.update(cl._SLA_DOWN_SINCE[CID])
        if s == 30 * 3600 + 360:
            counted.update(cl._SLA_DOWN_SINCE[CID])
    loop.run(0, 30.5, each)
    assert loop.sent == [] and loop.resolved == [] and _incidents() == [], (loop.sent, loop.resolved)
    assert 'backup SLA unknown' in loop.reasons[30 * 3600 + 300], loop.reasons[30 * 3600 + 300]
    # the scan of 0:04 h is kept 90 s, the first that read nothing ran at 0:06 h: both counts ran
    # on for 2 h after it, then ended by the gap
    assert kept == {(None, 'pve2'): (NOW, NOW + 2 * 3600 + 360), ('pbs', None): (NOW, NOW + 2 * 3600 + 360)}, kept
    # the first scan that read the cluster again counts from itself
    at = NOW + 30 * 3600 + 300
    assert counted == {(None, 'pve2'): (at, at), ('pbs', None): (at, at)}, counted
    assert cl._SLA_DOWN_SINCE[CID] == {}


def test_a_cluster_paused_for_40_minutes_keeps_the_count_of_a_lapsed_outage(db, clock, monkeypatch):
    # as a node list not read for 40 minutes: within the cooldown of 2 h after the alert of 29 h
    loop, pve = _pbs_down_from_1_h(monkeypatch, clock, 7200)
    blind = _blind(al.cluster_managers[CID], pve, 'cluster paused')

    def each(s):
        pve.pbs_fails = s >= 3600
        blind(30 * 3600 <= s < 30 * 3600 + 40 * 60)
    loop.run(0, 31, each)
    assert loop.fired() == [h * 3600 for h in (25, 27, 29, 31)], loop.sent
    assert '(backups on pbs not readable for 30 h, longer than the target)' in loop.sent[-1][1], loop.sent[-1]
    assert _one_open_incident(loop), (loop.resolved, _incidents())
    assert cl._SLA_DOWN_SINCE[CID][('pbs', None)] == (NOW + 3600, NOW + 31 * 3600)


def test_a_pass_of_the_loop_longer_than_the_gap_widens_it_while_the_loop_runs(clock):
    assert cl._sla_gap(NOW) == 30 * 60

    def a_pass(minutes):
        def check():
            clock(seconds=clock.at[0] - NOW + minutes * 60)
            seen.append(cl._sla_gap(clock.at[0]))
        return al._timed_pass(check)()
    seen = []
    # one of 10 minutes leaves the gap as it is, one of 45 minutes counts while it runs
    a_pass(10)
    a_pass(45)
    assert seen == [30 * 60, 90 * 60]
    ended = clock.at[0]
    # and after it has ended, for twice its length: the scans of a cluster lie that far apart
    assert cl._sla_gap(ended + 60) == cl._sla_gap(ended + 90 * 60) == 90 * 60
    # then the loop has stopped (an HA standby runs none), the page alone keeps 30 minutes
    assert cl._sla_gap(ended + 90 * 60 + 1) == 30 * 60
    # it is one of the last five passes, no more
    for _ in range(4):
        a_pass(1)
    assert cl._sla_gap(clock.at[0]) == 90 * 60
    a_pass(1)
    assert cl._sla_gap(clock.at[0]) == 30 * 60


@pytest.mark.parametrize('first', ['this cluster', 'the slow one'])
def test_a_pass_of_45_minutes_keeps_the_count_of_a_lapsed_outage(db, clock, monkeypatch, first):
    # pbs of this cluster is down from 1 h. At 10 h one pass of the loop takes 45 minutes, the
    # backup scan of another cluster runs that long (many clusters at their deadlines, in
    # little): two scans of this one lie more than 30 minutes apart, and pbs was not seen back.
    # This cluster is scanned before that one in each pass, or after it, late in the long pass
    rules = [_sla_rule(notify_resolved=True), _sla_rule('slow', cluster='c-slow')]
    _store(7200, *(rules if first == 'this cluster' else rules[::-1]))
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 2)])
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    loop = _Loop(monkeypatch, clock, mgr, pve)
    slow_pve = _Pve()
    slow, _ = _mgr(slow_pve, [_guest(200, 'pve1')], cid='c-slow')
    al.cluster_managers['c-slow'] = slow
    passes, after = [], {}

    def each(s):
        passes.append(s)
        if s == 10 * 3600 + 46 * 60:
            after.update(cl._SLA_DOWN_SINCE[CID])
        pve.pbs_fails = s >= 3600
        slow_pve.pbs = [_pbs(200, 2, at=s / 3600)]
        if s == 10 * 3600:
            slow._backup_sla_cache = None

            def hangs():
                slow_pve.on_store = None
                clock(seconds=s + 45 * 60)
            slow_pve.on_store = hangs
    loop.run(0, 25, each)
    assert 10 * 3600 + 60 not in passes and 10 * 3600 + 46 * 60 in passes
    scanned = 10 * 3600 + (45 * 60 if first == 'the slow one' else 0)
    assert after == {('pbs', None): (NOW + 3600, NOW + scanned)}, after
    # 24 h after the first scan that found pbs down, not 24 h after that pass
    assert loop.fired() == [25 * 3600], loop.sent
    assert '(backups on pbs not readable for 24 h, longer than the target)' in loop.sent[0][1], loop.sent[0]
    assert cl._SLA_DOWN_SINCE[CID][('pbs', None)][0] == NOW + 3600
    assert _one_open_incident(loop), (loop.resolved, _incidents())


def _outage(pve, state, what, down):
    """pve2 reboots, the own store of pve2 does not answer, or pbs does not (down); or it is back."""
    if what == 'node':
        (pve.offline.add if down else pve.offline.discard)('pve2')
        (state['online'].discard if down else state['online'].add)('pve2')
    elif what == 'own store':
        pve.local_fails = {'pve2'} if down else set()
    else:
        pve.pbs_fails = down


@pytest.mark.parametrize('what', ['node', 'own store', 'shared store'])
def test_a_node_or_store_read_between_two_outages_counts_the_second_from_its_start(tick, clock, what):
    # 100 on pve1 backs up to pbs, 101 on pve2 to the own store of pve2, both daily
    pve = _Pve(pbs=[_pbs(100, 1)], local={'pve2': [_local(101, 1)]})
    mgr, state = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])

    def at(seconds):
        clock(seconds=seconds)
        hours = seconds / 3600
        pve.pbs, pve.local['pve2'] = [_pbs(100, 1, at=hours)], [_local(101, 1, at=hours)]
        return tick(mgr)
    # the first outage lasts 23 h: the guest whose backups lie there is unknown all along
    _outage(pve, state, what, True)
    for s in _scans(0, 23):
        sent, seen = at(s)
        assert sent == [] and seen.get('current_value') == 100.0 and '1 guest(s) not read' in seen.get('reason', ''), (s, seen)
    # back at 23 h, and read by the scan then
    _outage(pve, state, what, False)
    sent, seen = at(23 * 3600)
    assert sent == [] and seen.get('current_value') == 100.0 and 'not read' not in seen.get('reason', ''), seen
    # the second outage starts with the next scan, ten minutes later. Only 20 minutes lie
    # between the scans that found the two outages, so only the read in between makes the
    # second count from its start, not from 23 h ago: the guest is unknown again, no 50 %
    # alert at 24 h
    _outage(pve, state, what, True)
    for s in _scans(23 + 1 / 6, 25):
        sent, seen = at(s)
        assert sent == [], (s, sent)
        assert seen.get('current_value') == 100.0 and '1 guest(s) not read' in seen.get('reason', ''), (s, seen)


def test_strict_rule_a_node_that_reboots_while_a_store_has_lapsed_keeps_every_stale_guest_unknown(tick, clock):
    # every guest backs up to pbs only; pbs stops answering, the alert loop finds it so from an
    # hour later on
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 2)])
    mgr, state = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    tick(mgr)
    pve.pbs_fails = True
    for s in _scans(1, 26):
        clock(seconds=s)
        tick(mgr)
    # 25 h on, pbs has lapsed: the alert fires for it
    clock(26)
    sent, seen = tick(mgr)
    assert [a['current_value'] for a in sent] == [0.0], seen
    # then pve2 reboots. Its own store could hold a newer backup of any guest, a scan cannot
    # tell of which, so every guest without a recent backup is unknown again, pbs or not. No
    # guest here has a recent backup on what was read, so the alert has no value until pve2
    # is read again (or has not answered for the target)
    _outage(pve, state, 'node', True)
    for s in _scans(26 + 1 / 6, 27):
        clock(seconds=s)
        sent, seen = tick(mgr)
        assert sent == [] and 'current_value' not in seen, (s, sent, seen)
        assert 'backups of all 2 guest(s) may lie on nodes or storages that were not read' in seen.get('reason', ''), seen
    # pve2 is back, pbs is still down: the alert fires again
    _outage(pve, state, 'node', False)
    clock(27)
    sent, seen = tick(mgr)
    assert [a['current_value'] for a in sent] == [0.0], seen
    assert '(backups on pbs not readable for 26 h, longer than the target)' in sent[0]['message'], sent[0]['message']


def test_strict_rule_a_guest_with_a_recent_backup_read_keeps_a_value_while_a_node_reboots_and_a_store_has_lapsed(tick, monkeypatch):
    # pbs has not answered on any scan for 25 h, and pve2 reboots; 102 has a backup of an hour
    # on the own store of pve1, which was read. The alert is paused all the same: the value is
    # that of 102 alone, which is not missed
    monkeypatch.setattr(cl, '_SLA_DOWN_SINCE', {CID: {('pbs', None): _down_for(25)}})
    pve = _Pve(offline=('pve2',), pbs_fails=True, local={'pve1': [_local(102, 1)]})
    mgr, _ = _mgr(pve, [_guest(100, 'pve1'), _guest(101, 'pve1'), _guest(102, 'pve1')], online=('pve1',))
    sent, seen = tick(mgr)
    assert sent == [] and seen.get('current_value') == 100.0, (sent, seen)
    assert '(2 guest(s) not read, left out)' in seen.get('reason', ''), seen


def test_the_alert_mail_escapes_the_store_the_note_names(tick, clock):
    pve = _Pve(pbs=[_pbs(100, 2)], pbs_fails=True, store='<pbs>')
    mgr, _ = _mgr(pve, [_guest(100, 'pve1')])
    for s in _scans(0, 25):
        clock(seconds=s)
        tick(mgr)
    clock(25)
    sent, _ = tick(mgr)
    assert len(sent) == 1
    assert 'backups on <pbs> not readable' in sent[0]['message']
    assert 'backups on &lt;pbs&gt; not readable' in sent[0]['html'] and '<pbs>' not in sent[0]['html']


# --- e) the route ------------------------------------------------------------------------------------------

@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root_admin', role='admin'))


def _route_cluster(api, pve, guests, target=24):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = 'pve.test', 8006
    m.config.backup_sla_max_age_hours = target
    m.id = CID
    m.get_vm_resources.return_value = guests
    m._create_session = lambda: SimpleNamespace(get=pve.get)
    api.set_manager(CID, m)


def _states(body):
    return {v['vmid']: v['sla_status'] for v in body['vms']}


def test_the_route_lists_the_guests_of_an_offline_node_as_unknown(api, admin):
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2), _pbs(101, 30)], local={'pve2': [_local(102, 1)]})
    _route_cluster(api, pve, [_guest(100, 'pve1'), _guest(101, 'pve1'), _guest(102, 'pve2'), _guest(103, 'pve2')])
    r = admin.get(f'/api/clusters/{CID}/backup-sla')
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    # 101 on pve1 with a backup of 30 h may have been moved off pve2, its newer ones may lie there
    assert _states(body) == {'100': 'ok', '101': 'unknown', '102': 'unknown', '103': 'unknown'}
    assert body['summary']['unknown'] == 3 and body['summary']['breached'] == 0
    # the one guest judged is compliant
    assert body['summary']['compliance_pct'] == 100.0
    assert body['unread'] == [{'storage': None, 'node': 'pve2', 'error': 'the node is offline'}]


@pytest.mark.parametrize('how', ['offline', 'list failed'])
def test_the_route_lists_a_guest_of_a_node_not_read_with_an_older_backup_read_elsewhere_as_unknown(api, admin, how):
    pve, guests = _older_backup_read_elsewhere(how)
    _route_cluster(api, pve, guests)
    body = admin.get(f'/api/clusters/{CID}/backup-sla').get_json()
    assert _states(body) == {'100': 'ok', '101': 'unknown'}
    assert body['summary']['compliance_pct'] == 100.0
    assert [u['node'] for u in body['unread']] == ['pve2'], body['unread']


def test_the_route_lists_guests_of_a_store_that_did_not_answer_as_unknown(api, admin):
    pve = _Pve(pbs_fails=True, local={'pve1': [_local(100, 1), _local(101, 30)]})
    _route_cluster(api, pve, [_guest(100, 'pve1'), _guest(101, 'pve1'), _guest(102, 'pve2')])
    body = admin.get(f'/api/clusters/{CID}/backup-sla').get_json()
    assert _states(body) == {'100': 'ok', '101': 'unknown', '102': 'unknown'}
    assert body['summary']['compliance_pct'] == 100.0
    # the answer keeps its shape: what was not read, never how the scan judged it
    assert [sorted(u) for u in body['unread']] == [['error', 'node', 'storage']]
    assert body['unread'][0]['storage'] == 'pbs'


def test_the_route_still_says_breached_and_no_backup_when_everything_was_read(api, admin):
    pve = _Pve(pbs=[_pbs(100, 2), _pbs(101, 30)])
    _route_cluster(api, pve, [_guest(100, 'pve1'), _guest(101, 'pve2'), _guest(102, 'pve2')])
    body = admin.get(f'/api/clusters/{CID}/backup-sla').get_json()
    assert _states(body) == {'100': 'ok', '101': 'breached', '102': 'no-backup'}
    assert body['summary']['unknown'] == 0 and body['unread'] == []
    assert body['summary']['compliance_pct'] == round(100 / 3, 1)


def _down_for(hours, last_minutes=10):
    """What a scan keeps of a store first found failing `hours` ago, last `last_minutes` ago."""
    now = int(time.time())
    return now - int(hours * 3600), now - last_minutes * 60


@pytest.mark.parametrize('hours,last,states', [(2, 10, {'100': 'unknown', '101': 'unknown'}),
                                               (25, 10, {'100': 'no-backup', '101': 'breached'}),
                                               # no scan saw it for 40 minutes: a new count
                                               (25, 40, {'100': 'unknown', '101': 'unknown'})])
def test_the_route_holds_guests_back_for_a_store_not_read_for_at_most_the_target(api, admin, monkeypatch, hours, last, states):
    # a scan first found pbs not answering `hours` ago, the last one `last` minutes ago, and it
    # does not answer now; 101 has an older backup on pve1
    monkeypatch.setattr(cl, '_SLA_DOWN_SINCE', {CID: {('pbs', None): _down_for(hours, last)}})
    pve = _Pve(pbs_fails=True, local={'pve1': [_local(101, 30)]})
    _route_cluster(api, pve, [_guest(100, 'pve1'), _guest(101, 'pve1')])
    body = admin.get(f'/api/clusters/{CID}/backup-sla').get_json()
    assert _states(body) == states
    # pbs is still listed as not read, in the same shape
    assert body['unread'] == [{'storage': 'pbs', 'node': 'pve2', 'error': 'HTTP 500'}], body['unread']


def test_strict_rule_the_route_keeps_every_stale_guest_unknown_while_a_node_reboots_and_a_store_has_lapsed(api, admin, monkeypatch):
    # a scan first found pbs down 25 h ago, and every scan since; now pve2 reboots as well
    monkeypatch.setattr(cl, '_SLA_DOWN_SINCE', {CID: {('pbs', None): _down_for(25)}})
    pve = _Pve(offline=('pve2',), pbs_fails=True, local={'pve1': [_local(100, 1), _local(101, 30)]})
    _route_cluster(api, pve, [_guest(100, 'pve1'), _guest(101, 'pve1'), _guest(102, 'pve1')])
    body = admin.get(f'/api/clusters/{CID}/backup-sla').get_json()
    # pbs alone would make 101 (30 h on pve1) breached and 102 without a backup, but the own
    # store of pve2 could hold a newer backup of either
    assert _states(body) == {'100': 'ok', '101': 'unknown', '102': 'unknown'}
    assert body['summary']['compliance_pct'] == 100.0


def test_the_page_counts_a_node_down_from_the_first_scan_that_found_it_down_not_from_its_last_read(api, seed, clock, tick):
    user = seed.user('root_admin', role='admin')

    def page():
        # a session of its own at the hour the clock is set to
        return api.as_user(user).get(f'/api/clusters/{CID}/backup-sla').get_json()
    pve = _Pve(pbs=[_pbs(100, 2)], local={'pve2': [_local(101, 1)]})
    guests = [_guest(100, 'pve1'), _guest(101, 'pve2')]
    _route_cluster(api, pve, guests)
    assert _states(page()) == {'100': 'ok', '101': 'ok'}
    # two days later the page is opened while pve2 reboots: the hours no scan ran are no hours
    # pve2 was down, 101 may well have a backup of an hour on it
    pve.offline.add('pve2')
    pve.pbs = [_pbs(100, 2, at=48)]
    clock(48)
    body = page()
    assert _states(body) == {'100': 'ok', '101': 'unknown'}, body
    assert body['summary']['compliance_pct'] == 100.0
    # from then on an SLA alert rule scans the cluster every ten minutes, and pve2 stays down
    mgr, _ = _mgr(pve, guests, online=('pve1',))
    for s in _scans(48 + 1 / 6, 72):
        clock(seconds=s)
        pve.pbs = [_pbs(100, 2, at=s / 3600)]
        assert tick(mgr)[0] == [], s
    # opened again 24 h after the page found pve2 down: every scan since found it so, which is
    # the target
    pve.pbs = [_pbs(100, 2, at=72)]
    clock(72)
    body = page()
    assert _states(body) == {'100': 'ok', '101': 'no-backup'}, body
    assert body['summary']['compliance_pct'] == 50.0


@pytest.mark.parametrize('cooldown', [None, 300, 7200, 86400])
def test_a_page_opened_a_day_after_the_last_scan_that_found_a_node_down_counts_it_anew(api, seed, clock, cooldown):
    # the reported setup (pbs runs on pve2) on a cluster only its SLA page scans: one without an
    # SLA alert rule, or one with a rule on an HA standby, which runs no alert loop, whatever the
    # alert cooldown is. The page is opened while pve2 reboots, pve2 comes back, and the page is
    # next opened 30 h later while pve2 reboots again. No scan saw pve2 or pbs in between, they
    # were not down for 30 h
    if cooldown:
        _store(cooldown, _sla_rule())
    user = seed.user('root_admin', role='admin')

    def page():
        return api.as_user(user).get(f'/api/clusters/{CID}/backup-sla').get_json()
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2), _pbs(101, 2)], pbs_fails=True)
    _route_cluster(api, pve, [_guest(100, 'pve1'), _guest(101, 'pve2')])
    assert _states(page()) == {'100': 'unknown', '101': 'unknown'}
    clock(30)
    body = page()
    # unknown as at the first page open, not lapsed: no guest without a backup, no 0 %
    assert _states(body) == {'100': 'unknown', '101': 'unknown'}, body
    assert body['summary']['no_backup'] == 0 and body['summary']['compliance_pct'] is None, body['summary']
    # both count from this page open
    at = NOW + 30 * 3600
    assert cl._SLA_DOWN_SINCE[CID] == {(None, 'pve2'): (at, at), ('pbs', None): (at, at)}


@pytest.mark.parametrize('rules', [
    # none of them scans this cluster: one is of another cluster, one is switched off, one is on
    # a node, one on the CPU
    (_sla_rule('other', cluster='c-other'), _sla_rule('off', enabled=False),
     _sla_rule('node', target_type='node', target_id='pve1'), _sla_rule('cpu', metric='cpu')),
    # one that does, on an HA standby, which runs no alert loop
    (_sla_rule(metric='backup_sla_breached_pct', operator='>', threshold=0),),
], ids=['no SLA rule of the cluster', 'an SLA rule of the cluster'])
def test_a_page_opened_more_than_30_minutes_after_the_last_counts_anew_whatever_rules_there_are(api, seed, clock, rules):
    # the alert cooldown is 2 h, and only the page scans this cluster
    _store(7200, *rules)
    user = seed.user('root_admin', role='admin')
    # the reported setup, pbs runs on pve2, which reboots each time the page is opened
    pve = _Pve(offline=('pve2',), pbs=[_pbs(100, 2), _pbs(101, 2)], pbs_fails=True)
    _route_cluster(api, pve, [_guest(100, 'pve1'), _guest(101, 'pve2')], target=1)

    def page(seconds):
        clock(seconds=seconds)
        body = api.as_user(user).get(f'/api/clusters/{CID}/backup-sla').get_json()
        return _states(body), cl._SLA_DOWN_SINCE[CID][(None, 'pve2')]
    unknown = {'100': 'unknown', '101': 'unknown'}
    assert page(0) == (unknown, (NOW, NOW))
    assert page(30 * 60) == (unknown, (NOW, NOW + 30 * 60))
    # 31 minutes after: pve2 may have been up in between, it is not an hour down, the target
    assert page(61 * 60) == (unknown, (NOW + 61 * 60, NOW + 61 * 60))
    # and 5 h after that a new count again, not 5 h down against the target of 1 h
    assert page(361 * 60) == (unknown, (NOW + 361 * 60, NOW + 361 * 60))
