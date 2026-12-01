"""The guests a slot change shuts down (core/ocfs2_offline.py, stop_guests):

  * through status/shutdown with a timeout, never status/stop; HA guests the same way, the API
    hands their shutdown to HA
  * started again at the end, in the order of their ids
  * one that does not stop within its wait aborts the job before anything goes offline, and
    every guest it asked to shut down is started again
  * a check that runs past the job, or one that parks the datastore, leaves them stopped and
    names them

MK Dec 2026
"""
import pytest

import _ocfs2_fake_offline as O
from _ocfs2_flows import WITH_DATASTORE, Cluster, db_domain, make_env, run_job
from pegaprox.core import ocfs2_offline

SID = 'ocfsdata'
P = {'storeid': SID, 'slots': 12, 'stop_guests': True}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    O.honour_holds(monkeypatch)
    return e


def _posts(env):
    return [(w, d) for m, w, d in env.pve.writes if m == 'POST']


def test_guests_go_down_through_shutdown_and_come_back_in_the_order_of_their_ids(env):
    O.guests(env, {103: {'status': 'running', 'node': 'node3'}, 101: {'status': 'running', 'hastate': 'started'},
                   102: {}})
    row = run_job(env, 'datastore-slots', P)
    assert row['state'] == 'done', row
    posts = _posts(env)
    assert [w for w, _d in posts] == ['/nodes/node2/qemu/101/status/shutdown', '/nodes/node3/qemu/103/status/shutdown',
                                      '/nodes/node2/qemu/101/status/start', '/nodes/node3/qemu/103/status/start']
    assert all(d == {'timeout': ocfs2_offline.GUEST_SHUTDOWN_S} for w, d in posts if w.endswith('shutdown'))
    assert not any(w.endswith('/status/stop') for w, _d in posts)
    # the stopped guest 102 was never touched
    assert env.pve.data['/nodes/node2/qemu/102/status/current'] == {'status': 'stopped'}
    calls = [c[1] for c in env.c.calls]
    assert calls.index('POST /nodes/node3/qemu/103/status/shutdown') < calls.index(f'unmount:{SID}')
    assert max(i for i, c in enumerate(calls) if c == f'mount:{SID}') < calls.index('POST /nodes/node2/qemu/101/status/start')


def test_a_guest_that_does_not_stop_aborts_before_anything_goes_offline(env):
    O.guests(env, {101: {'status': 'running'}, 102: {'status': 'running'}}, stubborn={102})
    row = run_job(env, 'datastore-slots', P)
    assert row['state'] == 'failed' and '102 still run' in row['error'] and 'rolled back' in row['error'], row
    assert not env.c.called(f'unmount:{SID}') and not env.c.called('slots')
    assert all(SID in node.mounts for node in env.c.nodes.values())
    assert env.pve.data['/nodes/node2/qemu/101/status/current'] == {'status': 'running'}
    assert ('/nodes/node2/qemu/101/status/start', {}) in _posts(env)
    # the stubborn one runs: a start of it was not needed
    assert ('/nodes/node2/qemu/102/status/start', {}) not in _posts(env)


def test_a_check_past_the_job_leaves_the_guests_stopped_and_names_them(env):
    O.guests(env, {101: {'status': 'running'}})
    env.c.fsck_run = {'polls': 1000}
    row = run_job(env, 'datastore-slots', P)
    assert row['state'] == 'partial' and 'stay stopped: 101' in row['error'], row
    assert env.pve.data['/nodes/node2/qemu/101/status/current'] == {'status': 'stopped'}


def test_a_parked_datastore_leaves_the_guests_stopped_and_names_them(env):
    O.guests(env, {101: {'status': 'running'}})
    env.c.fsck_run = {'rc': 4}
    row = run_job(env, 'datastore-slots', P)
    assert row['state'] == 'failed' and 'stay stopped: 101' in row['error'], row
    assert not any(w.endswith('/status/start') for w, _d in _posts(env))


def test_a_guest_that_does_not_start_again_makes_the_job_partial(env):
    O.guests(env, {101: {'status': 'running'}})
    plain = env.mgr._api_post.side_effect

    def refuse_start(url, **kw):
        if url.endswith('/status/start'):
            import types
            return types.SimpleNamespace(status_code=500, text='{"message": "no free memory"}')
        return plain(url, **kw)
    env.mgr._api_post.side_effect = refuse_start
    row = run_job(env, 'datastore-slots', P)
    assert row['state'] == 'partial' and '101' in row['error'] and 'did not start' in row['error'], row
