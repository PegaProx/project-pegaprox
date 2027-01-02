"""A recovery plan is listed, and its runs are streamed, only to who reaches BOTH its clusters.

Every route of a single plan asks check_cluster_access for the source and for the target.
The list, GET /api/site-recovery/plans, was content with either. Take a provider that
replicates a customer's cluster to one of its own: the customer's viewer could open neither
the plan, nor its guests, nor its events, nor the target cluster, yet the list gave that
viewer the target's id and, in the values of the mappings, the names of storages and
bridges on it. The 'site_recovery' frames of the live stream asked about the guests at
home alone, so the messages of a run went out the same way.
"""
import json
import queue

import pegaprox.globals as ppglobals
from pegaprox.utils.realtime import broadcast_sse

SRC, DST = 'cluster_1', 'cluster_2'


def _site(api, seed, db):
    for cid in (SRC, DST):
        m = api.make_fake_manager(cluster_id=cid)
        m.is_connected = True
        api.set_manager(cid, m)
    seed.tenant('acme', clusters=[SRC])
    seed.tenant('globex', clusters=[DST])
    seed.tenant('both', clusters=[SRC, DST])
    db.conn.execute(
        "INSERT INTO site_recovery_plans (id, group_id, name, source_cluster, target_cluster, "
        "network_mappings, storage_mappings, created_at) VALUES ('p1', '', 'acme to globex', ?, ?, ?, ?, "
        "'2026-12-01')", (SRC, DST, json.dumps({'vmbr0': 'globexdmz'}), json.dumps({'local-lvm': 'globex-nvme'})))
    db.conn.execute("INSERT INTO site_recovery_vms (id, plan_id, vmid, vm_name, vm_type) "
                    "VALUES ('p1-100', 'p1', 100, 'web', 'qemu')")
    db.conn.commit()


def _viewer(seed, name, tenant):
    return seed.user(name, role='viewer', tenant_id=tenant)


def test_the_list_shows_a_plan_exactly_to_who_may_open_it(api, seed, db):
    _site(api, seed, db)
    for name, tenant, listed in (('vic', 'acme', False), ('gina', 'globex', False), ('bob', 'both', True)):
        c = api.as_user(_viewer(seed, name, tenant))
        r = c.get('/api/site-recovery/plans')
        assert r.status_code == 200, r.get_data(as_text=True)
        assert [p['id'] for p in r.get_json()] == (['p1'] if listed else []), (name, r.get_json())
        body = r.get_data(as_text=True)
        assert ('globexdmz' in body or 'globex-nvme' in body or DST in body) is listed, name
        assert (c.get('/api/site-recovery/plans/p1').status_code == 200) is listed, name

    admin = api.as_user(seed.user('root', role='admin'))
    assert [p['id'] for p in admin.get('/api/site-recovery/plans').get_json()] == ['p1']


def test_a_guest_granted_on_the_target_reaches_it_for_the_list_as_for_the_plan(api, seed, db):
    """A VM-ACL row on the target opens that cluster to check_cluster_access (#248)."""
    _site(api, seed, db)
    vic = _viewer(seed, 'vic', 'acme')
    seed.vm_acl(DST, 900, ['vic'])
    c = api.as_user(vic)

    assert c.get('/api/site-recovery/plans/p1').status_code == 200
    assert [p['id'] for p in c.get('/api/site-recovery/plans').get_json()] == ['p1']


def test_the_frames_of_a_run_go_to_who_reaches_both_clusters(api, seed, db):
    _site(api, seed, db)
    queues = {}
    for name, tenant in (('vic', 'acme'), ('gina', 'globex'), ('bob', 'both')):
        _viewer(seed, name, tenant)
        queues[name] = queue.Queue()
        with ppglobals.sse_clients_lock:
            ppglobals.sse_clients[f'test-sse-{name}'] = {
                'queue': queues[name], 'user': name, 'clusters': None, 'is_admin': False,
                'connected_at': 'x', 'auth_method': 'test'}
    try:
        broadcast_sse('site_recovery', {'plan_id': 'p1', 'message': "Pre-flight failed: target bridge 'globexdmz'"})

        assert queues['vic'].empty(), 'the source tenant cannot open the plan and got the frame of its run'
        assert queues['gina'].empty()
        assert not queues['bob'].empty()
    finally:
        with ppglobals.sse_clients_lock:
            for name in queues:
                ppglobals.sse_clients.pop(f'test-sse-{name}', None)
