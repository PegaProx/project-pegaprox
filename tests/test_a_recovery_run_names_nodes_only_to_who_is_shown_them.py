"""The texts of a recovery or replication run name nodes only to who is shown those nodes.

Since #1218 an account confined on a cluster by VM-ACL rows or a pool grant is shown only
the nodes its guests run on. A run stores texts that name others:

  * the tunnel refusal of a planned failover, a failback or a cross-cluster replication run
    names the node the move lands on and the qemu-server version installed there
  * a test failover that found no replica listed every node of the target
  * the live note that the target's transfer network is not used names its node

The events of a plan, the replication lists and the stream handed these to such accounts,
and the replication lists to the source's tenant that does not reach the target at all.
Now a reader confined on either cluster, or a replication reader without both clusters,
is told the same without a node, a cluster name or an installed version; the minimum
version to upgrade to stays. Operators who see every node of both read them as written.
"""
import json
import queue

import pegaprox.background.site_recovery as srw
import pegaprox.core.transfer_net as transfer_net
import pegaprox.globals as ppglobals
from pegaprox.core import migration_tunnel as mt

from test_a_move_into_an_older_migration_tunnel_is_refused_up_front import NEW, OLD, _Pve, _sr_versions
from test_site_recovery_test_clones_count_for_the_tenant import dr, _row  # noqa: F401 (dr is a fixture)
from test_sr_per_guest_failover import SRC, TGT, GUESTS, _admin, _done, site  # noqa: F401 (site is a fixture)

# the fixtures stub it out; the stream test needs the real one
_REAL_BROADCAST = srw._broadcast_progress

NAMED = ('d1 of dr', '9.1.19')


def _confined(site, name):
    """A viewer of the plan's tenant held to the plan's guests by VM-ACL rows."""
    user = site.user(name, role='viewer', tenant_id='tenant_a')
    for vmid, _name in GUESTS:
        site.vm_acl(SRC, vmid, [name], inherit_role=False, permissions=['vm.view'])
    return user


def _events_text(client):
    r = client.get('/api/site-recovery/plans/p1/events')
    assert r.status_code == 200, r.get_data(as_text=True)
    return json.dumps(r.get_json())


# --- the wording -----------------------------------------------------------------------------

def test_a_refusal_is_worded_without_nodes_and_installed_versions():
    src = _Pve('a', {'s1': NEW}, local='s1', name='primary')
    tgt = _Pve('b', {'t1': OLD}, local='t1', name='dr')
    why = mt.refusal(src, 's1', 'qemu', tgt)
    assert 's1 of primary' in why and 't1 of dr (qemu-server 9.1.19)' in why

    told = mt.unnamed(why)

    for gone in ('s1', 't1', 'primary', ' dr', '9.1.19'):
        assert gone not in told, told
    assert 'the source node runs migration tunnel version 3, the target cluster only 2' in told
    assert 'Upgrade the target cluster first (qemu-server 9.2.21 or newer, Proxmox VE 9.3)' in told


def test_an_unread_version_is_worded_without_nodes():
    src = _Pve('a', {'s1': NEW}, local='s1', name='primary')
    why = mt.refusal(src, 's1', 'qemu', _Pve('b', {'t1': None}, local='t1', name='dr'), strict=True)
    assert 't1 of dr' in why

    told = mt.unnamed(why)

    assert 't1' not in told and ' dr' not in told
    assert told.startswith('The qemu-server version of the source node or of the target cluster could not be read')


def test_any_other_text_stays_as_it_is():
    for text in ('Migration failed: storage full', '', None, 'VM 100 not found'):
        assert mt.unnamed(text) == text


# --- the events of a plan --------------------------------------------------------------------

def test_a_confined_reader_reads_the_refusal_of_a_failover_without_the_node(api, site):
    _sr_versions(NEW, OLD)
    assert _admin(api, site).post('/api/site-recovery/plans/p1/failover').status_code == 200
    _done(site.db, 'planned')

    told = _events_text(api.as_user(_confined(site, 'carol')))

    for gone in NAMED:
        assert gone not in told, told
    assert 'the target cluster only 2' in told and 'qemu-server 9.2.21 or newer' in told


def test_who_sees_every_node_reads_the_refusal_as_written(api, site):
    _sr_versions(NEW, OLD)
    assert _admin(api, site).post('/api/site-recovery/plans/p1/failover').status_code == 200
    _done(site.db, 'planned')

    for reader in (site.user('root', role='admin'), site.user('vera', role='viewer', tenant_id='tenant_a')):
        told = _events_text(api.as_user(reader))
        assert 'd1 of dr (qemu-server 9.1.19)' in told, reader['username']


def test_the_nodes_a_test_failover_looked_through_stay_out_of_the_event(dr):
    dr.db.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name) VALUES ('v2', 'p1', 101, 'db')")
    dr.src_rows.append(_row(101, 'p1'))
    assert dr.test().status_code == 200
    dr.run()

    details = json.loads(dr.event()['details'])

    assert details['results']['101']['error'] == 'VM not found on target (looked for vmid 101)'


def test_an_event_stored_before_is_read_without_the_nodes_too(api, site):
    site.db.execute(
        "INSERT INTO site_recovery_events (id, plan_id, event_type, status, started_at, details) "
        "VALUES ('e1', 'p1', 'test', 'failed', '2026-12-20T10:00:00', ?)",
        (json.dumps({'results': {'100': {'success': False, 'error': "VM not found on target (looked for vmid "
                                                                   "100 on nodes ['d1', 'd2-gpu', 'd3-globex'])"}}}),))

    told = _events_text(api.as_user(_confined(site, 'carol')))
    assert 'd2-gpu' not in told and 'VM not found on target (looked for vmid 100)' in told
    assert 'd2-gpu' in _events_text(_admin(api, site))


# --- the stream ------------------------------------------------------------------------------

def test_the_note_on_the_transfer_network_is_held_back_from_a_confined_subscriber(api, site, monkeypatch):
    note = 'transfer network 10.66.7.0/24 of dr not used: d1 has no address in it'
    monkeypatch.setattr(srw, '_broadcast_progress', _REAL_BROADCAST)
    monkeypatch.setattr(transfer_net, 'migration_route',
                        lambda mgr, node=None: {'host': None, 'node': 'd1', 'note': note, 'reason': 'no_address'})
    queues = {}
    for user in (_confined(site, 'carol'), site.user('vera', role='viewer', tenant_id='tenant_a')):
        queues[user['username']] = queue.Queue()
        with ppglobals.sse_clients_lock:
            ppglobals.sse_clients[f"test-sse-{user['username']}"] = {
                'queue': queues[user['username']], 'user': user['username'], 'clusters': None,
                'is_admin': False, 'connected_at': 'x', 'auth_method': 'test'}
    try:
        assert _admin(api, site).post('/api/site-recovery/plans/p1/failover').status_code == 200
        _done(site.db, 'planned')
        got = {name: [json.loads(q.get_nowait())['data']['message'] for _ in range(q.qsize())]
               for name, q in queues.items()}
    finally:
        with ppglobals.sse_clients_lock:
            for name in queues:
                ppglobals.sse_clients.pop(f'test-sse-{name}', None)

    assert note in got['vera']
    assert note not in got['carol']
    # the rest of the run still reaches her
    assert any(m.startswith('Migrating ') for m in got['carol']), got['carol']


# --- cross-cluster replication ---------------------------------------------------------------

def _job(db, error):
    db.execute("INSERT INTO cross_cluster_replications (id, source_cluster, target_cluster, vmid, last_error) "
               "VALUES ('j1', 'c_src', 'c_dr', 100, ?)", (error,))


def test_a_replication_error_names_the_node_only_to_who_reaches_both_clusters(api, seed, db):
    why = mt.refusal(_Pve('a', {'s1': NEW}, local='s1', name='primary'), 's1', 'qemu',
                     _Pve('b', {'t1': OLD}, local='t1', name='dr'))
    _job(db, why)
    seed.tenant('acme', clusters=['c_src'])
    seed.tenant('both', clusters=['c_src', 'c_dr'])
    for cid in ('c_src', 'c_dr'):
        api.set_manager(cid, api.make_fake_manager(cluster_id=cid))
    src_only = api.as_user(seed.user('sam', role='viewer', tenant_id='acme'))

    for path in ('/api/cross-cluster-replications', '/api/clusters/c_src/snapshot-replications'):
        r = src_only.get(path)
        assert r.status_code == 200, r.get_data(as_text=True)
        (row,) = r.get_json()
        assert 't1' not in row['last_error'] and '9.1.19' not in row['last_error'], path
        assert 'the target cluster only 2' in row['last_error']

    for reader in (seed.user('bea', role='viewer', tenant_id='both'), seed.user('root', role='admin')):
        (row,) = api.as_user(reader).get('/api/cross-cluster-replications').get_json()
        assert row['last_error'] == why, reader['username']
