"""Refreshing the package lists of a backup server is a write, and the view does not cover it.

POST /api/pbs/<id>/apt/refresh has the PBS run an apt task under the login PegaProx keeps
for it. The route asked only pbs.view, the permission of GET apt/updates above it, which
the built-in viewer and user hold: a read-only account could start the task at will, and
nothing in the audit log said who had. require_pbs_wide only asks whether the caller holds
the whole server, not whether it may write there. The route asks admin.settings now, like
the upgrade the refresh prepares, and a refresh the PBS took is audited.

MK Jan 2027
"""
from unittest.mock import MagicMock

import pytest

import pegaprox.globals as ppglobals

PBS_ID = 'pbs_one'
REFRESH = f'/api/pbs/{PBS_ID}/apt/refresh'
UPID = 'UPID:pbs:0000A1B2:00003C4D:00005E6F:68AB1F00:aptupdate::root@pam:'


@pytest.fixture
def pbs(api, seed):
    m = MagicMock()
    m.name = 'backup1'
    m.linked_clusters = []
    m.connected = True
    m.refresh_apt.return_value = {'data': UPID}
    m.get_apt_updates.return_value = {'data': [{'Package': 'proxmox-backup-server'}]}
    before = dict(ppglobals.pbs_managers)
    ppglobals.pbs_managers.clear()
    ppglobals.pbs_managers[PBS_ID] = m
    yield m
    ppglobals.pbs_managers.clear()
    ppglobals.pbs_managers.update(before)


def _audit(db):
    return [dict(r) for r in db.conn.execute(
        "SELECT user, details FROM audit_log WHERE action = 'pbs.apt_refresh'")]


@pytest.mark.parametrize('role', ['viewer', 'user'])
def test_the_view_starts_no_apt_task(api, seed, db, pbs, role):
    r = api.as_user(seed.user('vic', role=role)).post(REFRESH, json={})
    assert r.status_code == 403, r.get_data(as_text=True)
    assert r.get_json().get('required') == 'admin.settings'
    assert not pbs.refresh_apt.called, 'the refresh reached the PBS'
    assert _audit(db) == []


def test_every_pbs_permission_together_starts_none_either(api, seed, pbs):
    from pegaprox.models.permissions import PERMISSIONS
    perms = [p for p in PERMISSIONS if p.startswith('pbs.')]
    r = api.as_user(seed.user('op', role='user', permissions=perms)).post(REFRESH, json={})
    assert r.status_code == 403, r.get_data(as_text=True)
    assert not pbs.refresh_apt.called


def test_the_viewer_still_reads_the_pending_updates(api, seed, pbs):
    r = api.as_user(seed.user('vic', role='viewer')).get(f'/api/pbs/{PBS_ID}/apt/updates')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['count'] == 1


def test_who_may_upgrade_the_host_refreshes_it_and_it_is_audited(api, seed, db, pbs):
    r = api.as_user(seed.user('boss', role='admin')).post(REFRESH, json={})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json() == {'success': True, 'data': UPID}
    assert pbs.refresh_apt.call_count == 1
    assert _audit(db) == [{'user': 'boss', 'details': 'Started apt refresh on PBS backup1'}]


def test_a_refresh_the_pbs_refused_is_not_audited(api, seed, db, pbs):
    pbs.refresh_apt.return_value = {'error': 'HTTP 500'}
    r = api.as_user(seed.user('boss', role='admin')).post(REFRESH, json={})
    assert r.status_code == 500
    assert pbs.refresh_apt.call_count == 1
    assert _audit(db) == []
