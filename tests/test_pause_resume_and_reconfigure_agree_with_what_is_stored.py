"""A pause, a resume and a re-configure of a cluster agree with each other and with the row.

  * a pause or a resume whose own row could not be stored said success all the same: the
    next start held a cluster said resumed, or started one said paused. Each writes its row
    checked now, and one that cannot be stored changes nothing live
  * a note with a lone surrogate (JSON lets \\ud800 through) is no text the row stores:
    refused before the cluster is held
  * a re-configure checked the pause before its connection test and swapped the manager
    after it: a pause landing in between was undone by a new manager that was not paused.
    The check, the duplicate check and the swap go together, under the lock an add and a
    pause take as well, against the manager as it is then
  * a manager whose start failed after its daemon ran kept running beside the one in place

MK Dec 2026
"""
import threading
import types

import pytest

import pegaprox.api.clusters as clusters_api
import pegaprox.globals as ppglobals
from pegaprox.core.manager import PegaProxManager
from pegaprox.models.tasks import PegaProxConfig

from test_a_paused_cluster_is_left_alone import ROW, _mgr, managers  # noqa: F401
from test_ha_api import _admin, ADMIN_PW


@pytest.fixture
def lab(api, seed, db, managers):  # noqa: F811
    admin = seed.user('root', role='admin', tenant_id='default')
    db.save_cluster('c1', dict(ROW))
    m = _mgr()
    managers['c1'] = m
    return types.SimpleNamespace(api=api, seed=seed, db=db, mgr=m, admin=api.as_user(admin))


def _row_refused(monkeypatch, db):
    def refused(cluster_id, data):
        raise OSError('disk I/O error')
    monkeypatch.setattr(db, 'save_cluster', refused)


# --- pause and resume ----------------------------------------------------------------------------

def test_a_pause_whose_row_cannot_be_stored_pauses_nothing(lab, monkeypatch):
    _row_refused(monkeypatch, lab.db)
    r = lab.admin.post('/api/clusters/c1/pause', json={'note': 'rack 4'})
    assert r.status_code == 500, r.get_data(as_text=True)
    assert 'not paused' in r.get_json()['error']
    cfg = lab.mgr.config
    assert cfg.paused is False and cfg.paused_by == '' and cfg.paused_note == ''
    assert not lab.mgr.stop_event.is_set()
    monkeypatch.undo()
    assert lab.db.get_cluster('c1')['paused'] is False


def test_a_resume_whose_row_cannot_be_stored_leaves_the_cluster_paused(lab, monkeypatch):
    started, stopped = [], []
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: started.append(self))
    monkeypatch.setattr(PegaProxManager, 'stop', lambda self: stopped.append(self))
    assert lab.admin.post('/api/clusters/c1/pause', json={'note': 'n'}).status_code == 200
    real = lab.db.save_cluster
    _row_refused(monkeypatch, lab.db)
    # the row is read as it is, only its write fails
    r = lab.admin.post('/api/clusters/c1/resume')
    assert r.status_code == 500, r.get_data(as_text=True)
    assert 'stays paused' in r.get_json()['error']
    assert ppglobals.cluster_managers['c1'] is lab.mgr and lab.mgr.config.paused
    # the manager it built is stopped again, not left polling beside the held one
    assert len(started) == 1 and stopped == started
    monkeypatch.setattr(lab.db, 'save_cluster', real)
    assert lab.db.get_cluster('c1')['paused'] is True


@pytest.mark.parametrize('body', ['{"note": "a\\ud800b"}', '{"note": "\\udfff"}'])
def test_a_note_that_is_no_text_is_refused_before_anything_is_held(lab, body):
    r = lab.admin.post('/api/clusters/c1/pause', data=body, headers={'Content-Type': 'application/json'})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert lab.mgr.config.paused is False and not lab.mgr.stop_event.is_set()


def test_a_pause_takes_the_lock_of_the_swap(lab, monkeypatch):
    seen = []
    real = clusters_api.save_cluster_row

    def row(cid):
        seen.append(clusters_api._adding.locked())
        return real(cid)
    monkeypatch.setattr(clusters_api, 'save_cluster_row', row)
    assert lab.admin.post('/api/clusters/c1/pause').status_code == 200
    assert seen == [True]


# --- re-configure --------------------------------------------------------------------------------

DIALOG = {'current_password': ADMIN_PW, 'name': 'lab', 'host': '10.9.0.1', 'user': 'root@pam',
          'pass': 'new-pw', 'ssl_verification': False}


@pytest.fixture
def reconfiguring(api, seed, db, monkeypatch, managers):  # noqa: F811
    monkeypatch.setattr(PegaProxManager, 'start', lambda self: None)
    db.save_cluster('c1', dict(ROW))
    old = _mgr()
    managers['c1'] = old
    client = _admin(api, seed, name='ops', role='admin')
    return types.SimpleNamespace(old=old, client=client, db=db)


def test_a_pause_during_the_connection_test_is_not_undone(reconfiguring, monkeypatch):
    def connect(self):
        # the admin pauses the cluster while this one waits for its login
        reconfiguring.old.config.paused = True
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)

    r = reconfiguring.client.post('/api/clusters/c1/reconfigure', json=DIALOG)

    assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_PAUSED', r.get_data(as_text=True)
    assert ppglobals.cluster_managers['c1'] is reconfiguring.old


def test_a_manager_swapped_during_the_connection_test_is_not_swapped_again(reconfiguring, monkeypatch):
    other = _mgr()

    def connect(self):
        ppglobals.cluster_managers['c1'] = other
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)
    r = reconfiguring.client.post('/api/clusters/c1/reconfigure', json=DIALOG)
    assert r.status_code == 409 and r.get_json()['code'] == 'CLUSTER_CHANGED', r.get_data(as_text=True)
    assert ppglobals.cluster_managers['c1'] is other


def test_the_duplicate_check_and_the_swap_go_under_the_lock_of_an_add(reconfiguring, monkeypatch):
    def connect(self):
        self.is_connected = True
        return True
    monkeypatch.setattr(PegaProxManager, 'connect_to_proxmox', connect)
    held = []
    reconfiguring.old.stop = lambda: held.append(clusters_api._adding.locked())
    monkeypatch.setattr(clusters_api, '_already_added_refusal',
                        lambda mgr, exclude=None: held.append(('checked', clusters_api._adding.locked())))
    r = reconfiguring.client.post('/api/clusters/c1/reconfigure', json=DIALOG)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert held == [('checked', True), True]
    assert ppglobals.cluster_managers['c1'] is not reconfiguring.old


# --- a start that fails half way -----------------------------------------------------------------

def test_a_start_that_fails_after_the_daemon_ran_stops_it_again(monkeypatch):
    m = PegaProxManager('c7', PegaProxConfig(dict(ROW, ha_enabled=False)))
    monkeypatch.setattr(PegaProxManager, 'daemon_loop', lambda self: self.stop_event.wait(5))
    monkeypatch.setattr(PegaProxManager, '_restore_persisted_maintenance', lambda self: None)
    import pegaprox.core.manager as mgrmod
    monkeypatch.setattr(mgrmod.rolling_runs, 'restore', lambda mgr: None)
    real_thread = threading.Thread

    def thread(*args, **kw):
        if kw.get('target') == m._ip_refresh_loop:
            raise RuntimeError("can't start new thread")
        return real_thread(*args, **kw)
    monkeypatch.setattr(mgrmod.threading, 'Thread', thread)
    with pytest.raises(RuntimeError):
        m.start()
    assert m.running is False and m.stop_event.is_set()
    m.thread.join(2)
    assert not m.thread.is_alive()
