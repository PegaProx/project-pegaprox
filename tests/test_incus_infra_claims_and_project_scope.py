"""The review of the Incus phase 2 server side (#542): a confined caller is shown the ISOs and
images of the projects its guests are in (and of default, where a project without volumes of
its own takes them from) and none of another tenant's; the one ISO upload per cluster lasts
while Incus still writes the volume of one answered as a task; a pool or a network is not
deleted while its create runs, nor created while it is deleted.

MK Dec 2026
"""
import io

import pytest

from _incus_env import wait_for
from _incus_infra_env import (ADMIN, CID, _no_claims_left, app_lab, lab, listed, manager, mgr,  # noqa: F401
                              writes)
from pegaprox.core import incus_storage


def _vmid(mgr, name, project='default'):
    return mgr._cache['guest_keys'][(project, name)]


# -- what a confined caller is shown of nobody's volumes ------------------------------------

@pytest.fixture
def carol(app_lab, seed):
    """carol, granted web1 of tenant-a (on incus-2), and ISOs on incus-2 in default, in
    tenant-a and in tenant-b."""
    api, m, lab = app_lab
    # tenants with volumes of their own (the lab's keep theirs in default)
    for p in ('tenant-a', 'tenant-b'):
        lab.projects[p]['config']['features.storage.volumes'] = 'true'
    for name, project in (('shared.iso', 'default'), ('mine.iso', 'tenant-a'), ('theirs.iso', 'tenant-b')):
        lab.add_volume('local', name, project=project, location='incus-2', content_type='iso',
                       config={'size': '1000'})
    assert m.refresh_cache(force=True)
    seed.user('carol', role='user')
    seed.vm_acl(CID, _vmid(m, 'web1', 'tenant-a'), ['carol'])
    return api.as_user(seed.db.get_user('carol') | {'username': 'carol'}), api, m, lab


def _names(rows):
    return {r['volid'].split('/')[-1].split('@')[0] for r in rows if r.get('content') == 'iso' or 'iso' in r}


def test_a_confined_caller_sees_no_iso_of_another_tenant_in_the_storage(carol, seed):
    from test_ha_api import _admin
    user, api, _m, _lab = carol
    r = user.get(f'/api/clusters/{CID}/datastores/local/content')
    assert r.status_code == 200, r.get_json()
    assert _names(r.get_json()) == {'shared.iso', 'mine.iso'}, r.get_json()
    # the admin sees every project's
    r = _admin(api, seed).get(f'/api/clusters/{CID}/datastores/local/content?node=incus-2')
    assert r.status_code == 200 and _names(r.get_json()) >= {'shared.iso', 'mine.iso', 'theirs.iso'}


def test_a_confined_caller_sees_no_iso_of_another_tenant_in_the_iso_list(carol, seed):
    from test_ha_api import _admin
    user, api, _m, _lab = carol
    r = user.get(f'/api/clusters/{CID}/nodes/incus-2/isos')
    assert r.status_code == 200, r.get_json()
    assert {x['name'] for x in r.get_json()} == {'shared.iso', 'mine.iso'}, r.get_json()
    r = _admin(api, seed).get(f'/api/clusters/{CID}/nodes/incus-2/isos')
    assert r.status_code == 200 and {x['name'] for x in r.get_json()} == {'shared.iso', 'mine.iso', 'theirs.iso'}


def test_a_guest_list_that_was_not_read_shows_a_confined_caller_no_iso(carol, monkeypatch):
    from pegaprox.api import vms
    from pegaprox.core.manager import UnreadList
    user, _api, m, _lab = carol
    # past the node check (asked before, with the guests read), the guest list is gone: an
    # error, not the ISOs of default alone and not every ISO
    monkeypatch.setattr(vms, 'require_guest_node', lambda *a, **kw: None)
    monkeypatch.setattr(m, 'get_vm_resources', lambda *a, **kw: UnreadList())
    for path in ('nodes/incus-2/isos', 'datastores/local/content?node=incus-2'):
        r = user.get(f'/api/clusters/{CID}/{path}')
        assert r.status_code == 503, (path, r.get_json())
        assert 'iso' not in str(r.get_json()), (path, r.get_json())


# -- the one ISO upload per cluster -------------------------------------------------------

def test_an_iso_written_on_as_a_task_holds_the_upload_of_the_cluster(mgr, lab, monkeypatch):
    monkeypatch.setattr(incus_storage, 'ISO_WAIT', 0.3)
    lab.plan_operation(hold=True)
    r = mgr.upload_to_storage('incus-1', 'local', 'slow.iso', io.BytesIO(b'v' * 4096), 'iso', length=4096,
                              caller=ADMIN)
    assert r['success'] and r['task'] and 'being written' in r['message'], r
    assert mgr.task_running(r['task'])
    # Incus still writes it: no second upload, neither through the route's claim nor the manager's
    assert incus_storage.iso_upload_busy(CID)
    assert not incus_storage.claim(CID, 'iso')
    again = mgr.upload_to_storage('incus-1', 'local', 'next.iso', io.BytesIO(b'n' * 4096), 'iso', length=4096,
                                  caller=ADMIN)
    assert not again['success'] and again.get('code') == 'INCUS_UPLOAD_RUNNING', again
    lab.finish_operation(r['task'])
    assert wait_for(lambda: not mgr.task_running(r['task']))
    assert not incus_storage.iso_upload_busy(CID)
    assert incus_storage.claim(CID, 'iso')


def test_the_route_s_release_keeps_the_hold_of_an_import_still_written(mgr, lab, monkeypatch):
    """The upload route claims before it reads the body and releases when it answers: the
    hold of an import Incus still writes outlives that release."""
    monkeypatch.setattr(incus_storage, 'ISO_WAIT', 0.3)
    lab.plan_operation(hold=True)
    assert incus_storage.claim(CID, 'iso')
    try:
        r = mgr.upload_to_storage('incus-1', 'local', 'slow.iso', io.BytesIO(b'v' * 4096), 'iso', length=4096,
                                  caller=ADMIN, claimed=True)
    finally:
        incus_storage.release(CID, 'iso')
    assert r['success'] and r['task'], r
    assert incus_storage.iso_upload_busy(CID)
    lab.finish_operation(r['task'])
    assert wait_for(lambda: not mgr.task_running(r['task']))
    assert not incus_storage.iso_upload_busy(CID)


def test_an_upload_done_at_once_lets_go_of_the_claim(mgr, lab):
    data = b'q' * 4096
    r = mgr.upload_to_storage('incus-1', 'local', 'quick.iso', io.BytesIO(data), 'iso', length=len(data),
                              caller=ADMIN)
    assert r['success'] and not r.get('task'), r
    assert not incus_storage.iso_upload_busy(CID)


def test_a_hold_lasts_hold_max_at_most(mgr, lab, monkeypatch):
    monkeypatch.setattr(incus_storage, 'ISO_WAIT', 0.3)
    lab.plan_operation(hold=True)
    r = mgr.upload_to_storage('incus-1', 'local', 'slow.iso', io.BytesIO(b'v' * 4096), 'iso', length=4096,
                              caller=ADMIN)
    assert r['task'] and incus_storage.iso_upload_busy(CID)
    # a task this manager never sees end (it was replaced) holds the cluster no longer than this
    monkeypatch.setattr(incus_storage, 'HOLD_MAX', 0.0)
    assert not incus_storage.iso_upload_busy(CID)
    assert incus_storage.claim(CID, 'iso')
    lab.finish_operation(r['task'])


# -- create and delete of one pool or network ---------------------------------------------

def test_a_pool_is_not_deleted_while_its_create_runs(mgr, lab):
    lab.add_pool('half', driver='dir', status='Pending', members=('incus-1',))
    assert mgr.refresh_cache(force=True)
    # what create_storage_pool holds until every member has the pool
    assert incus_storage.claim(CID, 'pool', 'half')
    lab.clear_calls()
    r = mgr.delete_storage_pool('half', caller=ADMIN)
    assert not r['success'] and r['http_status'] == 409, r
    assert 'half' in lab.pools and writes(lab) == []
    incus_storage.release(CID, 'pool', 'half')
    assert mgr.delete_storage_pool('half', caller=ADMIN)['success']
    assert 'half' not in lab.pools
    # and the delete let go of it again
    assert incus_storage.claim(CID, 'pool', 'half')


def test_a_network_is_not_deleted_while_its_create_runs(mgr, lab):
    lab.add_network('half', status='Pending', members=('incus-1',))
    assert incus_storage.claim(CID, 'network', 'half')
    lab.clear_calls()
    r = mgr.delete_network('half', caller=ADMIN)
    assert not r['success'] and r['http_status'] == 409, r
    assert 'half' in lab.networks and writes(lab) == []
    incus_storage.release(CID, 'network', 'half')
    assert mgr.delete_network('half', caller=ADMIN)['success']
    assert 'half' not in lab.networks
    assert incus_storage.claim(CID, 'network', 'half')


def test_a_create_waits_for_a_delete_of_the_same_name(mgr, lab, monkeypatch):
    """The delete holds the name as well: a create of it meanwhile is refused."""
    lab.add_pool('spare', driver='dir')
    assert mgr.refresh_cache(force=True)
    seen = {}
    real = mgr._st_delete_pool

    def deleting(client, name):
        # what create_storage_pool asks before it sends anything
        seen['create_may'] = incus_storage.claim(CID, 'pool', name)
        return real(client, name)

    monkeypatch.setattr(mgr, '_st_delete_pool', deleting)
    assert mgr.delete_storage_pool('spare', caller=ADMIN)['success']
    assert seen == {'create_may': False}


def test_an_import_found_running_after_a_lost_answer_holds_the_upload_too(mgr, lab, monkeypatch):
    """The answer to the upload is lost once Incus had the whole body, and its import still
    runs: the task it is followed as holds the one upload of the cluster, as after a wait
    that ran out."""
    monkeypatch.setattr(incus_storage, 'ISO_WAIT', 0.3)
    lab.plan_operation(hold=True)
    lab.fail('/1.0/storage-pools/local/volumes/custom', kind='lost', method='POST', exact=True)
    r = mgr.upload_to_storage('incus-1', 'local', 'lost.iso', io.BytesIO(b'l' * 4096), 'iso', length=4096,
                              caller=ADMIN)
    assert r['success'] and r.get('task') and 'was lost' in r['message'], r
    assert incus_storage.iso_upload_busy(CID)
    assert not incus_storage.claim(CID, 'iso')
    lab.finish_operation(r['task'])
    assert wait_for(lambda: not mgr.task_running(r['task']))
    assert not incus_storage.iso_upload_busy(CID)


# -- the Incus upload asks the HA and federation guards itself ------------------------------

@pytest.mark.parametrize('refuse_at', [1, 2])
def test_the_upload_asks_the_guards_before_and_once_connected(mgr, lab, monkeypatch, refuse_at):
    """The TLS socket of an upload is in the exits inventory as a console one: what keeps it
    from going out on a standby or without the lease is the upload's own guard_request, asked
    before it connects and again once the connection is up. Each one stops it."""
    from pegaprox.core import ha_transport
    from pegaprox.core.incus_client import IncusError
    asked, opened = [], []

    def guard(method, url, cluster_id=None, again=False):
        asked.append((method, again))
        if len(asked) == refuse_at:
            raise IncusError('refused at the exit', code='TEST_REFUSED')

    sent = []

    class Recorded:
        # the TLS socket as it is, with every byte that goes out counted
        def __init__(self, sock):
            self._sock = sock

        def sendall(self, data, *a):
            sent.append(len(data))
            return self._sock.sendall(data, *a)

        def send(self, data, *a):
            sent.append(len(data))
            return self._sock.send(data, *a)

        def __getattr__(self, name):
            return getattr(self._sock, name)

    client = mgr._client
    real_open = client.open_tls_socket
    monkeypatch.setattr(ha_transport, 'guard_request', guard)
    monkeypatch.setattr(client, 'open_tls_socket', lambda *a, **kw: opened.append(1) or Recorded(real_open(*a, **kw)))
    with pytest.raises(IncusError, match='refused at the exit'):
        client.upload('/1.0/storage-pools/local/volumes/custom', io.BytesIO(b'g' * 4096), length=4096,
                      headers={'X-Incus-type': 'iso', 'X-Incus-name': 'guarded.iso'})
    assert asked == [('POST', False), ('POST', True)][:refuse_at]
    assert len(opened) == refuse_at - 1
    # not a header went out, let alone the body
    assert sent == [] and lab.uploads == []


def test_a_pull_that_failed_logs_one_line(app_lab, seed, monkeypatch, caplog):
    """The text of an exception goes into the log through the sanitiser: a line break in it
    forges no log line of its own."""
    import logging
    from test_ha_api import _admin
    from pegaprox.core import incus_routes
    api, m, _lab = app_lab
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | {'storage.download_template'})

    def broke(*_a, **_kw):
        raise RuntimeError('broke\n[INCUS] a forged line')

    monkeypatch.setattr(m, 'download_template', broke)
    with caplog.at_level(logging.ERROR):
        r = _admin(api, seed).post(f'/api/clusters/{CID}/templates/download', json={'template': 'debian/13'})
    assert r.status_code == 500, r.get_json()
    lines = [rec.getMessage() for rec in caplog.records if 'image pull' in rec.getMessage()]
    assert lines and all('\n' not in line for line in lines), lines
