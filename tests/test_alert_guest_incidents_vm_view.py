"""A guest's alerts, its rules and their mutes are for callers with vm.view, as the guest list is.

alert_scope let a cluster-wide caller read a node's alerts only with node.view, and a guest's
without asking anything. A cluster-wide role without vm.view (a custom role, or vm.view denied)
gets an empty guest list and 403 from every guest route, and still read the guests' names, VMIDs
and metric values in active-alerts, the rule list, the mutes, the timeline and the push inbox.
"""
import types

import pytest

import pegaprox.background.alert_events as E
from pegaprox.api.helpers import alert_scope, caller_is_scoped
from test_alert_events import _mute, _store
from test_alert_osd_rpo import _incident


@pytest.fixture
def routes(api, seed):
    guest = {'vmid': 101, 'name': 'web01', 'type': 'qemu', 'node': 'pve2', 'status': 'running'}
    api.set_manager('c1', api.make_fake_manager('c1', get_vm_resources=[guest]))
    seed.tenant('t_own', ['c1'])
    return types.SimpleNamespace(api=api, seed=seed)


NODE_OBJECTS = ('zfs:pve1:rpool', 'task:pve1:aptupdate:')
GUEST_OBJECTS = ('vm:101', 'xcrepl:101:j1', 'task:pve2:vzdump:101')
RULES = [{'id': 'r1', 'name': 'ceph', 'metric': 'ceph_health', 'target_type': 'cluster'},
         {'id': 'rvm', 'name': 'cpu of web01', 'metric': 'cpu', 'target_type': 'vm', 'target_id': '101'},
         {'id': 'rnode', 'name': 'cpu of pve1', 'metric': 'cpu', 'target_type': 'node', 'target_id': 'pve1'}]


def _fill(db):
    for obj in NODE_OBJECTS:
        _incident(db, 'zfs_health', obj, 'node', 'pve1')
    for obj in GUEST_OBJECTS:
        _incident(db, 'cpu', obj, 'vm', '101', name='web01')
    _incident(db, 'ceph_health', 'ceph', 'cluster', '')
    for obj in NODE_OBJECTS + GUEST_OBJECTS:
        _mute(db, object_key=obj)
    for rule in RULES:
        _mute(db, rule_id=rule['id'])


def _seen(c):
    incidents = sorted(i['object_key'] for i in c.get('/api/clusters/c1/active-alerts').get_json()['active_alerts'])
    mutes = sorted(m['object_key'] or f"rule:{m['rule_id']}"
                   for m in c.get('/api/clusters/c1/alert-mutes').get_json()['mutes'])
    rules = sorted(a['id'] for a in c.get('/api/clusters/c1/alerts').get_json()['alerts'])
    return incidents, mutes, rules


@pytest.mark.parametrize('denied', [(), ('vm.view',), ('node.view',), ('vm.view', 'node.view')])
def test_a_cluster_wide_caller_sees_a_guests_alerts_only_with_vm_view(routes, monkeypatch, db, denied):
    _store(monkeypatch, RULES)
    _fill(db)
    user = routes.seed.user('op', role='viewer', tenant_id='t_own', denied=list(denied))
    assert caller_is_scoped(user, 'c1') is False
    c = routes.api.as_user(user)
    incidents, mutes, rules = _seen(c)
    nodes = () if 'node.view' in denied else NODE_OBJECTS
    guests = () if 'vm.view' in denied else GUEST_OBJECTS
    # what the guest list answers this caller
    listed = c.get('/api/clusters/c1/resources').get_json()
    assert [g['vmid'] for g in listed] == ([] if 'vm.view' in denied else [101]), listed
    assert incidents == sorted(nodes + guests + ('ceph',))
    # the mute of a whole rule goes with the rule: a guest's rule is gone from the rule list
    # without vm.view and a node's without node.view, and its mute with it (its label and
    # reason are free text, which names what it is about)
    assert mutes == sorted(nodes + guests + ('rule:r1',)
                           + (() if 'node.view' in denied else ('rule:rnode',))
                           + (() if 'vm.view' in denied else ('rule:rvm',)))
    assert rules == sorted(['r1'] + ([] if 'node.view' in denied else ['rnode'])
                           + ([] if 'vm.view' in denied else ['rvm']))
    # the timeline tells of the same incidents, out of the same table
    events = c.get('/api/timeline?cluster=c1&kinds=alert&from=2026-10-08T00:00:00&to=2026-10-10T00:00:00')
    assert events.status_code == 200, events.get_data(as_text=True)
    guests_named = {e.get('guest') for e in events.get_json()['events']} - {None}
    assert guests_named == (set() if 'vm.view' in denied else {101})


def test_the_scope_the_push_inbox_asks_hides_a_guests_alert_without_vm_view(routes):
    seed = routes.seed
    scope = alert_scope(seed.user('novm', role='viewer', tenant_id='t_own', denied=['vm.view']), 'c1')
    assert scope('vm', '101') is False and scope('node', 'pve1') is True and scope('cluster', None) is True
    assert alert_scope(seed.user('wide', role='viewer', tenant_id='t_own'), 'c1') is None


def test_the_diagnostics_keep_the_node_sources_for_node_view_without_vm_view(routes, monkeypatch):
    monkeypatch.setattr(E, '_status', {})
    E._note('c1', 'zfs', True, '2 pool(s) on pve1')
    user = routes.seed.user('novm', role='viewer', tenant_id='t_own', permissions=['alert.manage'],
                            denied=['vm.view'])
    r = routes.api.as_user(user).get('/api/alerts/diagnostics')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['event_sources']['c1']['zfs']['note'] == '2 pool(s) on pve1'
