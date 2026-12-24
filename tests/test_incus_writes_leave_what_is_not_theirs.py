"""What an Incus write leaves alone when its answer is not the whole story (#542, phase 2
review): an ISO import whose wait broke off goes on as a task, and a lost upload is never
taken for the import of that name on another member; a pool or network create whose first
row Incus refused takes nothing back (one of that name is someone else's); a delete nobody
saw end retires the vmid only when no instance of the cluster carries the guest's uuid; a
network just made is in the overlap check of the next create.

On the protocol fake seeded as the lab. MK Dec 2026
"""
import io

import pytest

from _incus_env import wait_for
from _incus_infra_env import ADMIN, CID, _no_claims_left, lab, manager, mgr, writes  # noqa: F401
from pegaprox.core import incus_storage
from pegaprox.core.incus_client import IncusError, instance_path, network_path, pool_path


def _iso(lab, name, member):
    return next((v for (p, _proj, n, loc), v in lab.volumes.items() if p == 'local' and n == name and loc == member),
                None)


# -- the ISO import ------------------------------------------------------------------------

def test_an_import_whose_wait_broke_off_goes_on_as_a_task(mgr, lab, monkeypatch):
    lab.plan_operation(hold=True)
    client = mgr._client
    real = client.wait

    def wait(op, timeout=60.0, check=True):
        raise IncusError('The connection to Incus broke', code='INCUS_UNREACHABLE')
    monkeypatch.setattr(client, 'wait', wait)
    r = mgr.upload_to_storage('incus-1', 'local', 'slow.iso', io.BytesIO(b'v' * 4096), 'iso', length=4096,
                              caller=ADMIN)
    monkeypatch.setattr(client, 'wait', real)
    assert r['success'] and r['task'] and 'being written' in r['message'], r
    assert mgr.task_running(r['task']) and incus_storage.iso_upload_busy(CID)
    lab.finish_operation(r['task'])
    assert wait_for(lambda: not mgr.task_running(r['task']))
    assert _iso(lab, 'slow.iso', 'incus-1') is not None


def test_an_import_that_failed_is_said(mgr, lab, monkeypatch):
    monkeypatch.setattr(incus_storage, 'ISO_WAIT', 5)
    lab.plan_operation(outcome='failure', err='Failed creating custom volume from ISO: told to fail')
    r = mgr.upload_to_storage('incus-1', 'local', 'bad.iso', io.BytesIO(b'v' * 4096), 'iso', length=4096,
                              caller=ADMIN)
    assert r['success'] is False and 'did not make the volume' in r['error'] and 'told to fail' in r['error'], r


def test_a_lost_upload_is_not_the_import_of_its_name_on_another_member(mgr, lab, monkeypatch):
    """install.iso goes on incus-1 as a task; the upload of that name to incus-2 loses its
    answer before Incus had the body. The operation of incus-1 is no proof of incus-2's."""
    monkeypatch.setattr(incus_storage, 'ISO_WAIT', 0.3)
    lab.plan_operation(hold=True)
    first = mgr.upload_to_storage('incus-1', 'local', 'install.iso', io.BytesIO(b'v' * 4096), 'iso', length=4096,
                                  caller=ADMIN)
    assert first['success'] and first['task'], first
    client = mgr._client

    def upload(*a, **kw):
        raise IncusError('The connection to Incus broke', code='INCUS_UNREACHABLE')
    monkeypatch.setattr(client, 'upload', upload)
    # the hold of the first one is the claim the route holds as well
    r = mgr.upload_to_storage('incus-2', 'local', 'install.iso', io.BytesIO(b'w' * 4096), 'iso', length=4096,
                              caller=ADMIN, claimed=True)
    assert r['success'] is False and 'no volume was made' in r['error'], r
    assert not r.get('task')
    lab.finish_operation(first['task'])
    assert wait_for(lambda: not mgr.task_running(first['task']))
    assert _iso(lab, 'install.iso', 'incus-1') is not None and _iso(lab, 'install.iso', 'incus-2') is None


# -- a create whose first row Incus refused --------------------------------------------------

def _absent_once(monkeypatch, client, path):
    """The check before the create finds nothing: the other create came in between."""
    real, seen = client.get, []

    def get(p, **kw):
        if p == path and not seen:
            seen.append(p)
            raise IncusError('not found', status=404)
        return real(p, **kw)
    monkeypatch.setattr(client, 'get', get)
    return seen


def test_a_pool_whose_first_row_is_refused_takes_nothing_back(mgr, lab, monkeypatch):
    members = ('incus-1', 'incus-2', 'incus-3')
    lab.add_pool('fresh', driver='dir', status='Pending', members=members)
    seen = _absent_once(monkeypatch, mgr._client, pool_path('fresh'))
    lab.clear_calls()
    r = mgr.create_storage_pool('fresh', 'dir', caller=ADMIN)
    assert seen and r['success'] is False and r['http_status'] == 400 and 'already defined' in r['error'], r
    assert r['taken_back'] is False and 'taken back' not in r['error']
    assert 'fresh' in lab.pools and [c for c in writes(lab) if c.method == 'DELETE'] == []


def test_a_pool_whose_later_row_fails_is_taken_back(mgr, lab, monkeypatch):
    """The first row is this create's: the pending pool goes again."""
    calls = []
    real = mgr._client.post

    def post(path, body=None, **kw):
        calls.append(kw.get('target'))
        if len(calls) == 2:
            raise IncusError('told to fail', status=500)
        return real(path, body, **kw)
    monkeypatch.setattr(mgr._client, 'post', post)
    r = mgr.create_storage_pool('fresh', 'dir', caller=ADMIN)
    assert r['success'] is False and r['taken_back'] is True, r
    assert 'fresh' not in lab.pools


def test_a_network_whose_first_row_is_refused_takes_nothing_back(mgr, lab, monkeypatch):
    lab.add_network('fresh', status='Pending', members=('incus-1', 'incus-2', 'incus-3'))
    seen = _absent_once(monkeypatch, mgr._client, network_path('fresh'))
    lab.clear_calls()
    r = mgr.create_network('fresh', {'ipv4.address': '10.77.0.1/24'}, caller=ADMIN)
    assert seen and r['success'] is False and r['http_status'] == 409 and 'already defined' in r['error'], r
    assert r['taken_back'] is False
    assert 'fresh' in lab.networks and [c for c in writes(lab) if c.method == 'DELETE'] == []


def test_a_network_just_made_is_in_the_overlap_check_of_the_next(mgr, lab):
    got = mgr.create_network('net1', {'ipv4.address': '10.77.0.1/24'}, caller=ADMIN)
    assert got['success'], got
    lab.clear_calls()
    r = mgr.create_network('net2', {'ipv4.address': '10.77.0.1/24'}, caller=ADMIN)
    assert r['success'] is False and r['code'] == 'INCUS_SUBNET_IN_USE' and 'net1' in r['error'], r
    assert writes(lab) == [] and 'net2' not in lab.networks


# -- a delete nobody saw end ---------------------------------------------------------------------

@pytest.fixture
def doomed(mgr, lab, db):
    """ct5, stopped on incus-1, mapped; (its ref, its uuid)."""
    lab.add_instance('ct5', status='Stopped', location='incus-1')
    assert mgr.refresh_cache(force=True)
    vmid = mgr._cache['guest_keys'][('default', 'ct5')]
    _inst, _etag, ref, err = mgr._fetch_guest(vmid, 'lxc')
    assert err is None
    return ref, lab.instance('ct5')['config']['volatile.uuid']


def _mapped(db, uid):
    return db.incus_get_vmid(CID, uid, 'default', 'ct5', 'container', create=False)


def test_an_unseen_delete_of_a_guest_renamed_meanwhile_keeps_its_vmid(mgr, lab, db, doomed):
    ref, uid = doomed
    resp = mgr._client.post(instance_path('ct5'), {'name': 'ct5b'})
    mgr._client.wait(resp, timeout=10)
    assert ('default', 'ct5b') in lab.instances
    task = {'status': 'failed', '_ref': dict(ref), 'pegaprox_user': 'root'}
    mgr._lc_delete_done(task, None)
    assert task['_ref'] is not None and _mapped(db, uid) == ref['vmid']


def test_an_unseen_delete_of_a_guest_not_listed_for_sure_keeps_its_vmid(mgr, lab, db, doomed):
    ref, uid = doomed
    lab.delete_instance('ct5')
    lab.fail('/1.0/instances', status=500, times=None, exact=True)
    task = {'status': 'failed', '_ref': dict(ref), 'pegaprox_user': 'root'}
    mgr._lc_delete_done(task, None)
    assert task['_ref'] is not None and _mapped(db, uid) == ref['vmid']


def test_an_unseen_delete_of_a_guest_that_is_gone_retires_it(mgr, lab, db, doomed):
    ref, uid = doomed
    lab.delete_instance('ct5')
    task = {'status': 'failed', '_ref': dict(ref), 'pegaprox_user': 'root'}
    mgr._lc_delete_done(task, None)
    assert task['_ref'] is None and _mapped(db, uid) is None
