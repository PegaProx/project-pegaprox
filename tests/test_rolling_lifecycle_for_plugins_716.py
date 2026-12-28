"""#716 follow-up - the lifecycle events of a rolling update reach plugins.

An alert channel can only POST one body to one URL. Systems that need a call to mute and
another to unmute, with their own auth, are driven by a plugin instead, so a plugin can listen
to every lifecycle event of a run, with the cluster, the nodes, Ceph and the timeouts as
fields rather than prose, and to the start and end of each node.
"""
import contextlib
import types

import pytest

import pegaprox.api.plugins as plugins_api
from pegaprox import globals as g
from pegaprox.core import rolling_runs
from test_rolling_runs_survive_restart import (CID, _a_fresh_process, _Cluster, _die, _FastTime,  # noqa: F401
                                               _restart, _start, _until, _worker_gone, fast, root)
from test_rolling_scheduled_like_manual import _paused, _resume, _Scheduled, _state


# -- the fields of an event ----------------------------------------------------------------------

def test_event_data_carries_the_contract():
    mgr = types.SimpleNamespace(config=types.SimpleNamespace(name='Testi'))
    state = {'run_id': 'r1', 'cluster_id': 'cluster_1', 'nodes': ['pve1'], 'cluster_nodes': ['pve1', 'pve2'],
             'ceph': True, 'include_reboot': True, 'wait_for_reboot': False,
             'evacuation_timeout': 100, 'update_timeout': 200, 'reboot_timeout': 300}
    assert rolling_runs.event_data(mgr, state, node='pve1') == {
        'run_id': 'r1', 'cluster_id': 'cluster_1', 'cluster_name': 'Testi', 'nodes': ['pve1'],
        'cluster_nodes': ['pve1', 'pve2'], 'ceph': True, 'include_reboot': True, 'wait_for_reboot': False,
        'timeouts': {'evacuation': 100, 'update': 200, 'reboot': 300}, 'node': 'pve1'}


def test_event_data_of_a_state_from_an_older_version():
    """A run saved before these keys existed and resumed after an upgrade."""
    d = rolling_runs.event_data(None, {'cluster_id': 'cluster_1', 'nodes': ['pve1', 'pve2']})
    assert d['ceph'] is False and d['cluster_nodes'] == ['pve1', 'pve2']
    assert d['cluster_name'] == 'cluster_1'
    assert d['wait_for_reboot'] is True and d['include_reboot'] is False
    assert d['timeouts'] == {'evacuation': 1800, 'update': 900, 'reboot': 600}


@pytest.mark.parametrize('state', [
    ['not', 'a', 'dict'],
    {'cluster_id': 'cluster_1', 'nodes': ['pve1'], 'cluster_nodes': 7, 'update_timeout': 'abc'},
    {'update_timeout': float('inf')},
], ids=['not a dict', 'bad values', 'an endless timeout'])
def test_event_data_never_raises_on_a_broken_state(state):
    """The finished event of a run that crashed is built from it, and that event unmutes."""
    d = rolling_runs.event_data(None, state, node='pve1')
    assert d['node'] == 'pve1'
    assert d['timeouts']['update'] == 900
    assert d['cluster_nodes'] == d['nodes']


def test_a_fresh_run_records_ceph_and_the_cluster_nodes(api, seed, db, root, fast):
    cluster = api.set_manager(CID, _Scheduled())
    _start(api, root, skip_up_to_date=False)
    _worker_gone()
    state = _state(cluster)
    assert state['status'] == 'completed', state.get('logs')
    assert state['ceph'] is False
    assert state['cluster_nodes'] == ['pve1', 'pve2']


def test_the_cluster_nodes_are_those_of_the_start_when_the_worker_cannot_read_them(api, seed, db, root, fast):
    """A run of one node would otherwise say that the cluster has only that one."""
    cluster = api.set_manager(CID, _Scheduled())
    read, reads = cluster.get_node_status, []

    def once():
        reads.append(1)
        return read() if len(reads) == 1 else {}
    cluster.get_node_status = once
    _start(api, root, skip_up_to_date=False, node_order=['pve1'])
    assert _until(lambda: 'ceph' in _state(cluster))
    data = rolling_runs.event_data(cluster, _state(cluster))
    assert data['nodes'] == ['pve1'] and data['cluster_nodes'] == ['pve1', 'pve2']
    rolling_runs.change(cluster, status='cancelled')
    _worker_gone()


# -- the registry and its dispatch ---------------------------------------------------------------

def _recorder(module='plugins.demo'):
    got = []

    def handler(alert):
        got.append(alert)
    handler.__module__ = module
    return handler, got


@pytest.fixture
def lifecycle(monkeypatch):
    """The lifecycle handler list, emptied for the test and given back afterwards. Channels
    are recorded instead of called."""
    from pegaprox.utils import webhooks
    before = list(g._lifecycle_handlers)
    g._lifecycle_handlers[:] = []
    sent = []
    monkeypatch.setattr(webhooks, 'send_to_channels', lambda alert, ids=None: sent.append((alert, ids)))
    yield sent
    g._lifecycle_handlers[:] = before


@pytest.fixture
def demo_plugin(db, monkeypatch):
    """A plugin 'demo' that is loaded here. Its plugin_state row is the test's to write."""
    monkeypatch.setitem(plugins_api._loaded_plugins, 'demo', object())

    def state(enabled=True, clusters=''):
        db.execute('DELETE FROM plugin_state WHERE plugin_id = ?', ('demo',))
        db.execute('INSERT INTO plugin_state (plugin_id, enabled, clusters) VALUES (?, ?, ?)',
                   ('demo', int(enabled), clusters))
    state()
    return state


def test_a_lifecycle_handler_gets_the_event_without_any_channel(lifecycle, demo_plugin):
    from pegaprox.utils import webhooks
    handler, got = _recorder()
    g._lifecycle_handlers.append(handler)
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1', data={'k': 1})
    assert len(got) == 1
    assert got[0]['event'] == 'rolling_update.started' and got[0]['data'] == {'k': 1}
    assert lifecycle == [], 'no channel was asked for'


def test_only_events_of_a_rolling_update_reach_the_handlers(lifecycle, demo_plugin):
    """The ocfs2 job reports through notify_lifecycle too, with no run and no data behind it."""
    from pegaprox.utils import webhooks
    handler, got = _recorder()
    g._lifecycle_handlers.append(handler)
    webhooks.notify_lifecycle('ocfs2.aio.fix', 't', 'm', cluster_id='cluster_1', channel_ids=['c1'])
    assert got == []
    assert [alert['event'] for alert, _ in lifecycle] == ['ocfs2.aio.fix'], 'its channels still get it'


def test_a_handler_that_raises_stops_neither_the_caller_nor_the_next_handler(lifecycle, demo_plugin, caplog):
    from pegaprox.utils import webhooks

    def boom(alert):
        raise RuntimeError('401 for Authorization: Bearer abc123')
    boom.__module__ = 'plugins.demo'
    handler, got = _recorder()
    g._lifecycle_handlers[:] = [boom, handler]
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1', channel_ids=['ch1'])
    assert len(got) == 1
    assert len(lifecycle) == 1, 'the channel still got its event'
    assert 'plugins.demo failed on rolling_update.started: RuntimeError' in caplog.text
    assert 'abc123' not in caplog.text


def test_a_handler_that_changes_its_event_changes_no_other(lifecycle, demo_plugin):
    from pegaprox.utils import webhooks

    def greedy(alert):
        alert['data']['nodes'].clear()
    greedy.__module__ = 'plugins.demo'
    handler, got = _recorder()
    g._lifecycle_handlers[:] = [greedy, handler]
    nodes = ['pve1']
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1', channel_ids=['c'],
                              data={'nodes': nodes})
    assert got[0]['data'] == {'nodes': ['pve1']} and nodes == ['pve1']
    assert lifecycle[0][0]['data'] == {'nodes': ['pve1']}


def test_notification_handlers_hear_nothing_of_lifecycle_events(lifecycle, demo_plugin):
    from pegaprox.utils import webhooks
    handler, got = _recorder()
    g._notification_handlers.append(handler)
    try:
        webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1', channel_ids=['ch1'])
    finally:
        g._notification_handlers.remove(handler)
    assert got == []


def test_a_plugin_scoped_to_another_cluster_is_not_called(lifecycle, demo_plugin):
    from pegaprox.utils import webhooks
    demo_plugin(clusters='cluster_2')
    handler, got = _recorder()
    g._lifecycle_handlers.append(handler)
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1')
    assert got == []
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_2')
    assert [a['cluster_id'] for a in got] == ['cluster_2']


def test_a_switched_off_plugin_is_not_called(lifecycle, demo_plugin):
    from pegaprox.utils import webhooks
    demo_plugin(enabled=False)
    handler, got = _recorder()
    g._lifecycle_handlers.append(handler)
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1')
    assert got == []


def test_a_handler_of_pegaprox_itself_is_always_called(lifecycle, db):
    from pegaprox.utils import webhooks
    handler, got = _recorder(module='pegaprox.api.push')
    g._lifecycle_handlers.append(handler)
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1')
    assert len(got) == 1


def test_unloading_a_plugin_takes_its_lifecycle_handler_with_it(lifecycle):
    handler, _ = _recorder()
    core, _ = _recorder(module='pegaprox.api.push')
    g._lifecycle_handlers[:] = [handler, core]
    plugins_api._drop_plugin_handlers('demo')
    assert g._lifecycle_handlers == [core]


def test_a_partial_of_a_plugin_handler_is_the_plugins(lifecycle, demo_plugin):
    """A partial reports the module functools, so it has to be unwrapped to be scoped and
    dropped like the function it wraps."""
    import functools
    from pegaprox.utils import webhooks
    demo_plugin(clusters='cluster_2')
    handler, got = _recorder()
    wrapped = functools.partial(functools.partial(handler))
    g._lifecycle_handlers.append(wrapped)
    webhooks.notify_lifecycle('rolling_update.started', 't', 'm', cluster_id='cluster_1')
    assert got == []
    plugins_api._drop_plugin_handlers('demo')
    assert g._lifecycle_handlers == []


# -- every event of a run carries its fields -----------------------------------------------------

@pytest.fixture
def heard(lifecycle):
    """Every lifecycle alert a handler of PegaProx's own (so no plugin state needed) receives."""
    handler, got = _recorder(module='pegaprox.tests.listener')
    g._lifecycle_handlers.append(handler)
    return got


def _events(heard):
    return [a['event'] for a in heard]


def test_a_run_without_channels_still_tells_the_plugins(api, seed, db, root, fast, heard, lifecycle):
    api.set_manager(CID, _Scheduled())
    _start(api, root, skip_up_to_date=False)
    _worker_gone()
    events = _events(heard)
    assert events[0] == 'rolling_update.started' and events[-1] == 'rolling_update.finished', events
    assert lifecycle == [], 'no channel was picked, none may hear anything'
    for alert in (heard[0], heard[-1]):
        data = alert['data']
        assert data['run_id'] and data['cluster_id'] == CID and data['cluster_name'] == 'Testi'
        assert data['nodes'] == ['pve1', 'pve2'] and data['cluster_nodes'] == ['pve1', 'pve2']
        assert data['ceph'] is False and data['include_reboot'] is False and data['wait_for_reboot'] is True
        assert data['timeouts'] == {'evacuation': 1800, 'update': 900, 'reboot': 600}


def test_the_pause_names_its_node_and_reason(api, seed, db, root, fast, heard):
    cluster = api.set_manager(CID, _Scheduled(evac_errors={'pve1'}))
    _start(api, root, skip_up_to_date=False)
    assert _paused(cluster)
    # the status is set before the event goes out
    assert _until(lambda: 'rolling_update.paused' in _events(heard))
    paused = [a for a in heard if a['event'] == 'rolling_update.paused']
    assert len(paused) == 1, _events(heard)
    assert paused[0]['data']['node'] == 'pve1'
    assert paused[0]['data']['reason'] == 'evacuation_failures'
    assert paused[0]['data']['run_id'] == _state(cluster)['run_id']
    rolling_runs.change(cluster, status='cancelled')
    _worker_gone()


def test_an_interrupted_run_says_where_it_stopped(api, seed, db, root, fast, monkeypatch, heard):
    _die(api, root, db, ('updating', 'pve1'))
    del heard[:]
    _restart(api.set_manager(CID, _Cluster(include_maintenance=('pve1',))), monkeypatch=monkeypatch)
    assert _events(heard) == ['rolling_update.interrupted']
    data = heard[0]['data']
    assert data['node'] == 'pve1' and data['phase'] == 'updating'
    assert data['nodes'] == ['pve1', 'pve2'] and data['run_id']


def test_cancelling_a_paused_run_without_its_worker_carries_data(api, seed, db, root, fast, monkeypatch, heard):
    _die(api, root, db, ('updating', 'pve1'))
    _restart(api.set_manager(CID, _Cluster(include_maintenance=('pve1',))), monkeypatch=monkeypatch)
    del heard[:]
    r = api.as_user(root).delete(f'/api/clusters/{CID}/updates/rolling')
    assert r.status_code == 200, r.data
    assert _events(heard) == ['rolling_update.finished']
    assert heard[0]['data']['run_id'] and heard[0]['data']['cluster_nodes'] == ['pve1', 'pve2']


def test_the_cancel_speaks_of_its_own_run_when_the_next_one_has_begun(api, seed, db, root, fast, monkeypatch, heard):
    from pegaprox.api import settings
    _die(api, root, db, ('updating', 'pve1'))
    cluster = api.set_manager(CID, _Cluster(include_maintenance=('pve1',)))
    _restart(cluster, monkeypatch=monkeypatch)
    del heard[:]
    cancelled = _state(cluster)['run_id']
    real = rolling_runs.claim

    @contextlib.contextmanager
    def claim(cluster_id):
        with real(cluster_id) as got:
            yield got
        cluster._rolling_update = {'run_id': 'the-next', 'cluster_id': CID, 'status': 'running', 'nodes': ['pve2']}
    monkeypatch.setattr(settings.rolling_runs, 'claim', claim)
    assert api.as_user(root).delete(f'/api/clusters/{CID}/updates/rolling').status_code == 200
    assert heard[-1]['event'] == 'rolling_update.finished' and heard[-1]['data']['run_id'] == cancelled


# -- the start and end of each node, and where a run goes on -------------------------------------

def _seq(heard):
    return [(a['event'].replace('rolling_update.', ''), a['data'].get('node'), a['data'].get('result'),
             a['data'].get('phase')) for a in heard]


def test_a_skipped_node_sends_no_node_event(api, seed, db, root, fast, heard):
    api.set_manager(CID, _Scheduled(pending={'pve1': 0}))
    _start(api, root)
    _worker_gone()
    assert _seq(heard) == [('started', None, None, None),
                           ('node.started', 'pve2', None, None),
                           ('node.finished', 'pve2', 'done', None),
                           ('finished', None, None, None)]


def test_a_failed_node_ends_before_the_pause_and_the_run_says_where_it_goes_on(api, seed, db, root, fast, heard):
    cluster = api.set_manager(CID, _Scheduled(update_fails={'pve1'}))
    _start(api, root, skip_up_to_date=False)
    assert _paused(cluster)
    _resume(api, root)
    _worker_gone()
    assert _seq(heard) == [('started', None, None, None),
                           ('node.started', 'pve1', None, None),
                           ('node.finished', 'pve1', 'failed', None),
                           ('paused', 'pve1', None, None),
                           ('resumed', 'pve2', None, 'checking'),
                           ('node.started', 'pve2', None, None),
                           ('node.finished', 'pve2', 'done', None),
                           ('finished', None, None, None)]


def test_a_failed_node_is_finished_once_its_maintenance_was_ended(api, seed, db, root, fast, lifecycle):
    cluster = api.set_manager(CID, _Scheduled(update_fails={'pve1'}))
    left = []
    g._lifecycle_handlers.append(lambda alert: left.append(('exit', 'pve1') in cluster.calls)
                                 if alert['data'].get('result') == 'failed' else None)
    _start(api, root, skip_up_to_date=False)
    assert _paused(cluster)
    _resume(api, root)
    _worker_gone()
    assert left == [True]


def test_a_pause_inside_a_node_resumes_on_that_node(api, seed, db, root, fast, heard):
    cluster = api.set_manager(CID, _Scheduled(evac_errors={'pve1'}))
    _start(api, root, skip_up_to_date=False)
    assert _paused(cluster)
    _resume(api, root)
    _worker_gone()
    seq = _seq(heard)
    after = seq[seq.index(('paused', 'pve1', None, None)) + 1:]
    assert after[0] == ('resumed', 'pve1', None, 'updating'), seq
    assert ('node.started', 'pve1', None, None) not in after, seq
    assert ('node.finished', 'pve1', 'done', None) in after, seq


def test_a_worker_resumed_after_a_restart_says_so(api, seed, db, root, fast, monkeypatch, heard):
    _die(api, root, db, ('updating', 'pve1'))
    cluster = _restart(api.set_manager(CID, _Cluster(include_maintenance=('pve1',))), monkeypatch=monkeypatch)
    del heard[:]
    _resume(api, root)
    _worker_gone()
    seq = _seq(heard)
    assert seq[0] == ('resumed', 'pve1', None, 'updating'), seq
    assert ('node.finished', 'pve1', 'done', None) in seq, seq
    assert _state(cluster)['status'] == 'completed', _state(cluster).get('logs')


def test_a_raising_plugin_handler_does_not_stop_the_run(api, seed, db, root, fast, heard):
    def boom(alert):
        raise RuntimeError('plugin exploded')
    boom.__module__ = 'pegaprox.tests.boom'
    g._lifecycle_handlers.insert(0, boom)
    cluster = api.set_manager(CID, _Scheduled())
    _start(api, root, skip_up_to_date=False)
    _worker_gone()
    assert _state(cluster)['status'] == 'completed', _state(cluster).get('logs')
    assert _seq(heard)[-1] == ('finished', None, None, None)


def test_a_picked_channel_hears_no_node_event(api, seed, db, root, fast, heard, lifecycle):
    """A channel keeps the run-level events of #716, per node it would flood a chat."""
    api.set_manager(CID, _Scheduled())
    _start(api, root, skip_up_to_date=False, notify_channels=['ops'])
    _worker_gone()
    assert [a['event'] for a, _ in lifecycle] == ['rolling_update.started', 'rolling_update.finished']
    assert 'rolling_update.node.started' in _events(heard)
