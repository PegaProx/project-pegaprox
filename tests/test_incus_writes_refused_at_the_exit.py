"""A write of an Incus route that the exit refuses (no HA lease, no federation lease) is
answered as every write refused there: 503 HA_NO_LEASE or 409 FED_NO_LEASE from the app's
handlers, not a 500 of the route. The manager lets those two go up (incus_lifecycle,
incus_catalog), so the arms of the routes do too: _incus_write in api/vms.py (config, disks,
snapshots, clone, delete, upload) and the template download in api/storage.py. And a pull
Incus answered at once has no operation: the download answers no task then, not the record
of the pull.

On the lab fake through the real app. MK Dec 2026 (#542, phase 2)
"""
import logging

import pytest

from pegaprox.core.incus_client import IncusResponse
from test_incus_images import CID, _nothing_kept, _pulls, _seed_catalogue, env, fake  # noqa: F401


def _refusal(kind):
    from pegaprox.core.federation import LeaseRefused
    from pegaprox.core.ha import GuardRefused
    if kind == 'ha':
        return GuardRefused('DELETE /1.0/instances/web1/snapshots/s1', 'no lease'), 503, 'HA_NO_LEASE'
    return LeaseRefused(CID, 'DELETE /1.0/instances/web1/snapshots/s1'), 409, 'FED_NO_LEASE'


def _vmid(m, name, project='default'):
    return next(r['vmid'] for r in m.get_vm_resources() if r['name'] == name and r.get('project', project) == project)


@pytest.mark.parametrize('kind', ['ha', 'federation'])
def test_a_snapshot_delete_refused_at_the_exit_is_the_apps_answer(env, seed, fake, monkeypatch, caplog, kind):
    from test_ha_api import _admin
    api, m = env
    fake.add_snapshot('web1', 's1')
    vmid = _vmid(m, 'web1')
    err, status, code = _refusal(kind)

    def refused(*a, **kw):
        raise err
    monkeypatch.setattr(m._client, 'delete', refused)
    caplog.set_level(logging.ERROR)
    r = _admin(api, seed).delete(f'/api/clusters/{CID}/vms/incus-1/lxc/{vmid}/snapshots/s1')
    assert (r.status_code, (r.get_json() or {}).get('code')) == (status, code), r.data
    assert 's1' in fake.instance('web1')['_snapshots']
    # no "failed, see the server log" for a write that never went out
    assert not [x for x in caplog.records if '[INCUS]' in x.getMessage() and 'failed' in x.getMessage()]


@pytest.mark.parametrize('kind', ['ha', 'federation'])
def test_a_template_download_refused_at_the_exit_is_the_apps_answer(env, seed, fake, monkeypatch, kind):
    from test_ha_api import _admin
    api, m = env
    _seed_catalogue()
    err, status, code = _refusal(kind)

    def refused(*a, **kw):
        raise err
    monkeypatch.setattr(m._client, 'post', refused)
    fake.clear_calls()
    r = _admin(api, seed).post(f'/api/clusters/{CID}/templates/download', json={'template': 'debian/13'})
    assert (r.status_code, (r.get_json() or {}).get('code')) == (status, code), r.data
    assert _pulls(fake) == []


def test_a_pull_incus_answered_at_once_answers_no_task(env, seed, fake, monkeypatch):
    """pull_image answers task None and the record of the pull as data then: the route
    hands out the operation id or nothing, never the record (nor files it as a task)."""
    from test_ha_api import _admin
    api, m = env
    _seed_catalogue()

    def at_once(path, body=None, **kw):
        return IncusResponse('sync', 200, 200, {})
    monkeypatch.setattr(m._client, 'post', at_once)
    r = _admin(api, seed).post(f'/api/clusters/{CID}/templates/download', json={'template': 'debian/13'})
    assert r.status_code == 200, r.data
    body = r.get_json()
    assert body['task'] is None and body['upid'] is None and body['data'] is None, body
