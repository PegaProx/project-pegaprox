"""The ocfs2_health alert rule: what the status loop found, as event incidents.

One incident per domain and kind of trouble, said once on every path and closed with a
notice by a look that read everything; a look that could not read part of the domain
opens an incident of its own and closes none. The texts name nodes and storages and
never a WWID, a path or a kernel line, since everybody who sees the cluster's alerts
reads them.

The cache entries are put in place the way a look leaves them; the rules run tick by tick
against the fake cluster of test_alert_events.py.

MK Nov 2026
"""
import ast
import os
import re

import pytest

import _ocfs2_node as N
from _ocfs2_pve import seed_domain
from pegaprox.background import alert_events as E
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_state

from test_alert_events import NOW, _closed, _open, _rule, _rules, cluster, sent  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CID = 'c1'
OBJ = f'ocfs2:{N.CLUSTER}'


@pytest.fixture
def cache(monkeypatch, cluster):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_active_since', [None])
    seed_domain(cid=CID)
    return H._cache


def _it(code, severity, node=None, storage=None, message=None, **kw):
    return dict(code=code, severity=severity, node=node, storage=storage,
                message=message or f'{code} on {node} for {N.DATA} at /mnt/pve/{storage}', **kw)


def _found(items=(), unknown=(), at=NOW - 30, state=None):
    from pegaprox.core import ocfs2_eval
    items, unknown = list(items), list(unknown)
    H._cache[(CID, N.CLUSTER)] = {
        'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True, 'display_name': 'san one',
        'state': state or ocfs2_eval.summarize(items, unknown), 'items': items, 'unknown': unknown,
        'nodes': {}, 'datastores': [], 'checked_at': at, 'duration_s': 1.0, 'deadline_s': 185,
        'lawinmoves': {}}


def _texts(sent):
    out = [d['alert_name'] + ' ' + d['message'] for d in sent.push]
    out += [subject + body + html for _to, subject, body, html in sent.mail]
    return out


def test_a_datastore_not_mounted_alerts_once_on_every_path(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_not_mounted', 'critical', 'node2', 'ocfsdata')])
    E.check_event_alerts(now=NOW)
    rows = _open(db)
    assert [(r['object_key'], r['severity'], r['target_type']) for r in rows] == \
        [(f'{OBJ}:datastore_not_mounted', 'critical', 'cluster')]
    assert 'ocfsdata' in rows[0]['message'] and 'node2' in rows[0]['message']
    assert len(sent.push) == len(sent.mail) == len(sent.hooks) == 1
    assert sent.names() == ['OCFS2 san one: a datastore is not mounted']
    E.check_event_alerts(now=NOW + 60)
    assert len(sent.push) == 1 and len(_open(db)) == 1


def test_one_incident_per_kind_whatever_number_of_nodes(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('paths_degraded', 'warning', 'node1'), _it('paths_degraded', 'warning', 'node3'),
            _it('disk_io_uring', 'critical', 'node1', 'ocfsdata', vmid=101, disk='scsi0'),
            _it('disk_io_uring', 'critical', 'node2', 'ocfsdata', vmid=102, disk='scsi0')])
    E.check_event_alerts(now=NOW)
    rows = {r['object_key']: r for r in _open(db)}
    assert set(rows) == {f'{OBJ}:paths_degraded', f'{OBJ}:disk_io_uring'}
    assert 'nodes node1, node3' in rows[f'{OBJ}:paths_degraded']['message']
    assert rows[f'{OBJ}:disk_io_uring']['severity'] == 'critical'
    assert rows[f'{OBJ}:paths_degraded']['severity'] == 'warning'


def test_a_critical_only_rule_leaves_the_warnings_out(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health', threshold=1))
    _found([_it('paths_degraded', 'warning', 'node1'), _it('datastore_read_only', 'critical', 'node1', 'ocfsdata')])
    E.check_event_alerts(now=NOW)
    assert [r['object_key'] for r in _open(db)] == [f'{OBJ}:datastore_read_only']


def test_no_wwid_path_or_kernel_line_leaves_with_an_alert(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('kmsg_direct_io_failed', 'critical', 'node1', message=f'node1 logged 1. Last: {N.DIO_FAILED}'),
            _it('paths_failed', 'critical', 'node2', wwid=N.HB[0]),
            _it('datastore_wrong_device', 'critical', 'node3', 'ocfsdata')],
           unknown=[{'node': 'node2', 'what': 'mount of ocfsdata', 'why': f'stat of /mnt/pve/ocfsdata: {N.DATA}'}])
    E.check_event_alerts(now=NOW)
    texts = _texts(sent) + [r['message'] for r in _open(db)]
    assert len(texts) >= 4
    for t in texts:
        assert N.DATA not in t and N.HB[0] not in t and '/mnt/' not in t and 'dio_end_io' not in t, t


def test_part_of_the_domain_unread_opens_its_own_incident_and_closes_none(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_not_mounted', 'critical', 'node2', 'ocfsdata')])
    E.check_event_alerts(now=NOW)
    # node2 does not answer now: the datastore may still be unmounted there
    _found(unknown=[{'node': 'node2', 'what': 'probe', 'why': 'no answer'}], at=NOW + 270)
    E.check_event_alerts(now=NOW + 300)
    keys = {r['object_key'] for r in _open(db)}
    assert keys == {f'{OBJ}:datastore_not_mounted', f'{OBJ}:unknown'}
    assert _closed(db) == []
    unknown = next(r for r in _open(db) if r['object_key'] == f'{OBJ}:unknown')
    assert 'node2' in unknown['message'] and 'probe' in unknown['message']


def test_a_look_that_read_everything_closes_with_a_notice(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_not_mounted', 'critical', 'node2', 'ocfsdata')],
           unknown=[{'node': 'node3', 'what': 'probe', 'why': 'no answer'}])
    E.check_event_alerts(now=NOW)
    assert len(_open(db)) == 2
    _found(at=NOW + 270)
    E.check_event_alerts(now=NOW + 300)
    assert _open(db) == []
    assert sorted(r['object_key'] for r in _closed(db)) == [f'{OBJ}:datastore_not_mounted', f'{OBJ}:unknown']
    assert [n for n in sent.names() if n.startswith('Resolved')] == ['Resolved: OCFS2 san one'] * 2


def test_a_domain_not_looked_at_yet_changes_nothing(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_not_mounted', 'critical', 'node2', 'ocfsdata')])
    E.check_event_alerts(now=NOW)
    # a restart: the cache is empty until the first look, and this instance only just began
    H._cache.clear()
    H._active_since[0] = NOW + 50
    E.check_event_alerts(now=NOW + 60)
    assert [r['object_key'] for r in _open(db)] == [f'{OBJ}:datastore_not_mounted'] and _closed(db) == []


def test_no_look_long_after_the_start_is_unknown(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    H._active_since[0] = NOW - H.STALE_AFTER - 10
    E.check_event_alerts(now=NOW)
    assert [r['object_key'] for r in _open(db)] == [f'{OBJ}:unknown']


def test_a_look_older_than_stale_after_opens_unknown_and_closes_nothing(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_hanging', 'critical', 'node1', 'ocfsdata')])
    E.check_event_alerts(now=NOW)
    E.check_event_alerts(now=NOW + H.STALE_AFTER + 120)
    keys = {r['object_key'] for r in _open(db)}
    assert keys == {f'{OBJ}:datastore_hanging', f'{OBJ}:unknown'} and _closed(db) == []


def test_a_domain_that_is_gone_closes_quietly(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_not_mounted', 'critical', 'node2', 'ocfsdata')])
    E.check_event_alerts(now=NOW)
    db.conn.execute("DELETE FROM ocfs2_domains")
    db.conn.commit()
    E.check_event_alerts(now=NOW + 60)
    assert _open(db) == [] and [r['resolved_by'] for r in _closed(db)] == ['gone']
    assert not [n for n in sent.names() if n.startswith('Resolved')]


def test_an_unreadable_domain_table_changes_nothing(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_not_mounted', 'critical', 'node2', 'ocfsdata')])
    E.check_event_alerts(now=NOW)

    def broken(cluster_id=None):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(ocfs2_state, 'list_domains', broken)
    _found(at=NOW + 30)
    E.check_event_alerts(now=NOW + 60)
    assert len(_open(db)) == 1 and _closed(db) == []
    assert E.source_status([CID])[CID]['ocfs2']['ok'] is False


def test_the_rule_reads_the_cache_while_the_cluster_api_is_away(cache, sent, monkeypatch, db):
    _rules(monkeypatch, _rule('ocfs2_health'))
    _found([_it('datastore_read_only', 'critical', 'node1', 'ocfsdata')])
    from pegaprox.globals import cluster_managers
    cluster_managers[CID].is_connected = False
    E.check_event_alerts(now=NOW)
    assert [r['object_key'] for r in _open(db)] == [f'{OBJ}:datastore_read_only']


def test_the_rule_watches_the_cluster_whole():
    rule = {'metric': 'ocfs2_health', 'target_type': 'node', 'target_id': 'node1', 'threshold': 1}
    assert E.normalize_rule(rule, {'threshold': 1}) is None
    assert (rule['target_type'], rule['target_id'], rule['operator'], rule['threshold']) == \
        ('cluster', None, 'event', 1)
    assert 'whole number' in E.normalize_rule(dict(rule), {'threshold': 2})
    assert 'ocfs2_health' in E.EVENT_METRICS and 'ocfs2_health' in E.DB_ONLY


def test_every_critical_and_warning_code_of_the_evaluation_has_a_text():
    """An incident of a code without one would never close with a notice, and the status of
    a caller without cluster.admin would show the fallback text."""
    with open(os.path.join(ROOT, 'pegaprox', 'core', 'ocfs2_eval.py'), encoding='utf-8') as fh:
        src = fh.read()
    health = src[src.index('def health('):]
    codes, notes = set(), set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Call) and getattr(node.func, 'id', None) == 'item' and node.args \
                and isinstance(node.args[0], ast.Constant):
            sev = node.args[1]
            if not isinstance(sev, ast.Constant) or sev.value in ('critical', 'warning'):
                codes.add(node.args[0].value)
            elif sev.value == 'info':
                notes.add(node.args[0].value)
    # the kernel line codes of the tables; one emitted as a note only opens no incident
    codes |= set(re.findall(r"'(kmsg_[a-z0-9_]+)'", health)) - (notes - codes)
    deep_or_lun = {c for c in codes if c.startswith(('deep_', 'lun_')) and c != 'lun_missing'}
    preflight_only = {'domain_even_size', 'corosync_second_link', 'link0_single_nic', 'multipathd_not_running',
                      'multipath_managed_by_pve', 'multipath_owner_unknown', 'wwid_not_in_pve_allowlist'}
    # with the codes of the parts of the look in other modules (mixed_kernel_series is one now)
    missing = sorted(codes - deep_or_lun - preflight_only - set(H.titles()))
    assert missing == []
    for t in list(H.TITLES.values()) + list(H.INFO_TITLES.values()):
        assert not re.search(r'[0-9a-f]{16}|/mnt|/dev|\{', t), t
