"""PUT .../ocfs2/datastores/<storeid>/options through the real app, the nodes and the cluster
API faked by _ocfs2_flows.

Who: cluster.admin and storage.config on the whole cluster; a caller confined to a pool, one
without storage.config and a portal account are refused before anything is read, a standby
refuses. What: the fill limit (80-95) is taken while OCFS2 changes are off - it writes
nothing outside the database; the allocation of new disks, guest TRIM and the daily trim
need the switch. The allocation goes to Proxmox VE first and the database second, and goes
back when the database does not keep it; falloc and full are refused next to volume chains,
falloc on a filesystem whose unwritten feature is not known, thin without the admin's word
for it (thin_ack): on the current kernels a growing image can lose writes. Back from thin to
metadata, the fix the panel offers, needs no word. The daily trim is a job that
writes the reclaim file on every node; when its claim is held nothing else changes either.
A datastore held offline or under fsck takes no allocation and trim change.

MK Dec 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env
import pegaprox.utils.rbac as rbac
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_datapath, ocfs2_files, ocfs2_jobs, ocfs2_state
from pegaprox.core.db import get_db

URL = f'/api/clusters/{CID}/ocfs2/datastores/ocfsdata/options'


@pytest.fixture
def world(api, seed, monkeypatch):
    monkeypatch.setattr(R, '_busy', set())
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {'datastores': [{'storeid': 'ocfsdata', 'offline': None}],
                                                         'items': [], 'views': {}}})
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    seed.pool(CID, 'pool1', 'pooled', ['vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    both = ['cluster.admin', 'storage.view', 'storage.config']
    users = {'admin': seed.user('root', role='admin'),
             'confined': seed.user('pooled', role='user', tenant_id='t_pool', permissions=both),
             'cluster_admin': seed.user('clusterop', role='user', tenant_id='acme', permissions=['cluster.admin']),
             'storage_admin': seed.user('sanop', role='user', tenant_id='acme', permissions=both),
             'portal': seed.user('portaluser', role='user', tenant_id='acme', portal_only=True, permissions=both)}
    c = Cluster(domain=True)
    env = make_env(monkeypatch, c, storages=WITH_DATASTORE)
    api.set_manager(CID, env.mgr)
    db_domain()
    audit = []
    monkeypatch.setattr(R, 'log_audit', lambda user, action, text, **kw: audit.append((user, action, text)))
    w = type('W', (), {})()
    w.as_ = {k: api.as_user(u) for k, u in users.items()}
    w.env, w.c, w.audit = env, c, audit
    return w


def row():
    return next(s for s in ocfs2_state.get_domain(N.CLUSTER, CID)['datastores'] if s['storeid'] == 'ocfsdata')


def pve_entry(w):
    return next(e for e in w.env.pve.data['/storage'] if e.get('storage') == 'ocfsdata')


def _wait(job_id, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        r = ocfs2_state.get_job(job_id)
        if r and r['state'] != 'running':
            return r
        time.sleep(0.05)
    raise AssertionError(f'job {job_id} still runs')


# --- who --------------------------------------------------------------------------------------

@pytest.mark.parametrize('who', ['confined', 'cluster_admin', 'portal'])
def test_only_who_may_configure_storage_on_the_whole_cluster_changes_an_option(world, who):
    r = world.as_[who].put(URL, json={'fill_limit': 85})
    assert r.status_code == 403
    assert row()['fill_limit'] == 90 and world.env.pve.writes == []


def test_a_standby_changes_no_option(world, monkeypatch):
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    r = world.as_['storage_admin'].put(URL, json={'fill_limit': 85})
    assert r.status_code in (409, 503) and row()['fill_limit'] == 90


# --- the fill limit -----------------------------------------------------------------------------

def test_the_fill_limit_is_taken_with_the_switch_off_and_nothing_else_is(world):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = world.as_['storage_admin'].put(URL, json={'fill_limit': 85})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['datastore']['fill_limit'] == 85 and row()['fill_limit'] == 85
    assert world.env.pve.writes == [] and world.c.called('install') == []
    assert world.audit and world.audit[-1][1] == 'ocfs2.datastore.options'
    for body in ({'guest_trim': True}, {'preallocation': 'falloc'}, {'space_reclaim': 'off'},
                 {'fill_limit': 80, 'guest_trim': True}):
        r = world.as_['storage_admin'].put(URL, json=body)
        assert r.status_code == 403 and r.get_json()['code'] == 'switched_off', body
    assert row()['fill_limit'] == 85 and row()['guest_trim'] is False


@pytest.mark.parametrize('body', [{}, {'fill_limit': 79}, {'fill_limit': 96}, {'fill_limit': True},
                                  {'fill_limit': '85'}, {'preallocation': 'thick'}, {'guest_trim': 1},
                                  {'space_reclaim': 'weekly'}, {'size_bytes': 1}])
def test_a_value_the_route_does_not_take_is_400(world, body):
    assert world.as_['storage_admin'].put(URL, json=body).status_code == 400


def test_an_unknown_datastore_is_404(world):
    r = world.as_['storage_admin'].put(f'/api/clusters/{CID}/ocfs2/datastores/nothere/options',
                                       json={'fill_limit': 85})
    assert r.status_code == 404


# --- the allocation of new disks -------------------------------------------------------------

def test_the_allocation_goes_to_proxmox_first_then_into_the_database(world):
    get_db().conn.execute("UPDATE ocfs2_datastores SET fs_features = 'refcount unwritten'")
    get_db().conn.commit()
    seen = []
    world.env.pve.before_write = lambda m, p: seen.append((m, p, row()['preallocation']))
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'falloc'})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['affects'] == 'new disks only'
    # the database still said metadata while Proxmox VE was written
    assert seen == [('PUT', '/storage/ocfsdata', 'metadata')]
    assert pve_entry(world)['preallocation'] == 'falloc' and row()['preallocation'] == 'falloc'


def test_full_is_taken_and_needs_no_feature(world):
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'full'})
    assert r.status_code == 200 and row()['preallocation'] == 'full'


def test_falloc_without_known_unwritten_extents_and_next_to_a_chain_is_refused(world):
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'falloc'})
    assert r.status_code == 409 and r.get_json()['code'] == 'falloc_needs_unwritten'
    get_db().conn.execute("UPDATE ocfs2_datastores SET snapshot_mode = 'volume-chain', "
                          "fs_features = 'refcount unwritten'")
    get_db().conn.commit()
    for mode in ('falloc', 'full'):
        r = world.as_['storage_admin'].put(URL, json={'preallocation': mode})
        assert r.status_code == 409 and r.get_json()['code'] == 'falloc_with_chain', mode
    assert world.env.pve.writes == [] and row()['preallocation'] == 'metadata'


def test_thin_goes_only_with_the_admins_word(world):
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'off'})
    assert r.status_code == 409 and r.get_json()['code'] == 'preallocation_off_needs_ack'
    assert 'lose writes' in r.get_json()['error']
    assert world.env.pve.writes == [] and row()['preallocation'] == 'metadata'
    for body in ({'thin_ack': True}, {'preallocation': 'off', 'thin_ack': 'yes'}):
        assert world.as_['storage_admin'].put(URL, json=body).status_code == 400, body
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'off', 'thin_ack': True})
    assert r.status_code == 200, r.get_json()
    assert pve_entry(world)['preallocation'] == 'off' and row()['preallocation'] == 'off'
    assert 'thin_ack' not in r.get_json()['datastore']
    # and back to metadata in one click, without a word
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'metadata'})
    assert r.status_code == 200 and pve_entry(world)['preallocation'] == 'metadata'
    assert row()['preallocation'] == 'metadata'


def test_a_database_that_does_not_keep_it_puts_the_storage_back(world, monkeypatch):
    real = ocfs2_state.update_datastore

    def broken(cid, sid, **f):
        if 'preallocation' in f:
            raise ocfs2_state.Ocfs2StateError('the disk is full', 'preallocation')
        return real(cid, sid, **f)
    monkeypatch.setattr(ocfs2_state, 'update_datastore', broken)
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'full'})
    assert r.status_code == 500 and 'back to metadata' in r.get_json()['error']
    assert [(m, p, d) for m, p, d in world.env.pve.writes] == [('PUT', '/storage/ocfsdata', {'preallocation': 'full'}),
                                                               ('PUT', '/storage/ocfsdata', {'preallocation': 'metadata'})]
    assert pve_entry(world)['preallocation'] == 'metadata' and row()['preallocation'] == 'metadata'


def test_when_putting_it_back_fails_too_both_values_are_named(world, monkeypatch):
    monkeypatch.setattr(ocfs2_state, 'update_datastore',
                        lambda *a, **k: (_ for _ in ()).throw(ocfs2_state.Ocfs2StateError('gone', 'x')))
    calls = []

    def second_fails(m, p):
        calls.append(p)
        if len(calls) == 2:
            world.env.pve.fail_writes.add(('PUT', '/storage/ocfsdata'))
    world.env.pve.before_write = second_fails
    r = world.as_['storage_admin'].put(URL, json={'preallocation': 'full'})
    assert r.status_code == 500
    assert 'storage.cfg has preallocation full for ocfsdata, the database metadata' in r.get_json()['error']


def test_a_datastore_held_offline_takes_no_allocation_or_trim_change(world, monkeypatch):
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {
        'datastores': [{'storeid': 'ocfsdata', 'offline': {'reason': 'fsck', 'running': True, 'rc': None}}],
        'items': [], 'views': {}}})
    for body in ({'preallocation': 'full'}, {'space_reclaim': 'off'}):
        r = world.as_['storage_admin'].put(URL, json=body)
        assert r.status_code == 409 and r.get_json()['code'] == 'fsck_running', body
    # the database-only ones are not held up
    assert world.as_['storage_admin'].put(URL, json={'fill_limit': 80, 'guest_trim': True}).status_code == 200
    assert world.env.pve.writes == []


# --- guest TRIM and the daily trim -----------------------------------------------------------

def test_guest_trim_is_kept_in_the_database_alone(world):
    r = world.as_['storage_admin'].put(URL, json={'guest_trim': True})
    assert r.status_code == 200 and row()['guest_trim'] is True
    assert world.env.pve.writes == [] and world.c.called('install') == []


def test_the_daily_trim_goes_to_every_node_through_a_job(world):
    r = world.as_['storage_admin'].put(URL, json={'space_reclaim': 'off', 'fill_limit': 88})
    assert r.status_code == 202, r.get_json()
    job = _wait(r.get_json()['job_id'])
    assert job['state'] == 'done', job
    assert row()['space_reclaim'] == 'off' and row()['fill_limit'] == 88
    for node in world.c.nodes.values():
        assert 'OFF=ocfsdata' in node.files[ocfs2_files.RECLAIM_CONF]


def test_a_held_claim_refuses_the_trim_and_changes_nothing_else(world):
    ocfs2_state.start_job(CID, 'scripts-update', ocfs2_jobs.claim_of(CID, N.CLUSTER), 'elsewhere:1', 300,
                          domain=N.CLUSTER)
    r = world.as_['storage_admin'].put(URL, json={'space_reclaim': 'off', 'preallocation': 'full', 'fill_limit': 80})
    assert r.status_code == 409 and r.get_json()['code'] in ('claim_held', 'domain_job_running')
    assert row()['preallocation'] == 'metadata' and row()['fill_limit'] == 90 and world.env.pve.writes == []


def test_a_reclaim_job_that_fails_on_a_node_takes_the_file_back(world):
    world.c.fail[('node2', 'install')] = 'disk full'
    view = ocfs2_datapath.start_datastore_options(CID, ocfs2_state.get_domain(N.CLUSTER, CID), 'ocfsdata', 'off')
    job = _wait(view['id'])
    assert job['state'] == 'failed' and row()['space_reclaim'] == 'daily'
