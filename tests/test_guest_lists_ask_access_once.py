"""The guest lists of a cluster ask what the caller may view once per request, not per guest.

GET /api/clusters/<id>/resources (scoped callers) and GET /api/clusters/<id>/vms asked
user_can_access_vm for every guest, four or five SQL statements each and a walk over every
ACL row of the cluster. With 10k guests that held the hub 2-11 s per call, and the sidebar
polls /resources every 15 s. user_vm_access gives the same answers from one read of the
account; the statements a request runs no longer grow with the guests of the cluster.

MK Dec 2026
"""
import time

import pytest

import pegaprox.utils.rbac as rbac


def _guests(n, start=100):
    return [{'vmid': start + i, 'name': f'guest-{start + i}', 'type': 'qemu' if i % 3 else 'lxc',
             'node': f'pve{i % 4}', 'status': 'running'}
            for i in range(n)]


def _members(cluster_id, data):
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[cluster_id] = {'data': data, 'timestamp': time.time(),
                                                   'refreshing': False}


def _estate(api, seed, n):
    """c1 with n guests: carol confined by ACL rows, pam by a pool grant, ops the plain
    operator. Rows for others on the cluster as well, so the ACL walk has something to walk."""
    seed.user('carol', role='user')
    seed.user('pam', role='user')
    seed.user('ops', role='user')
    for vmid in (101, 104, 150):
        seed.vm_acl('c1', vmid, users=['carol'])
    for k in range(30):
        seed.vm_acl('c1', 1000 + k, users=[f'other{k}'])
    seed.pool('c1', 'p1', 'pam', ['vm.start'])
    rows = _guests(n)
    _members('c1', {f"{r['vmid']}:{r['type']}": 'p1' for r in rows if r['vmid'] % 7 == 0})
    rbac.invalidate_vm_acls_cache()
    mgr = api.make_fake_manager(cluster_id='c1', get_vm_resources=rows)
    mgr.is_connected = True
    mgr._vm_resources_cache = (time.time(), rows)
    api.set_manager('c1', mgr)
    return rows


def _statements(db, call):
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        resp = call()
    finally:
        db.conn.set_trace_callback(None)
    return resp, len(seen)


def _expected(user, rows):
    return [r['vmid'] for r in rows
            if rbac.user_can_access_vm(user, 'c1', r['vmid'], 'vm.view', r['type'])]


ROUTES = {
    'resources': ('/api/clusters/c1/resources', lambda body: [r['vmid'] for r in body]),
    'vms': ('/api/clusters/c1/vms', lambda body: [r['vmid'] for r in body['vms']]),
}


@pytest.mark.parametrize('route', sorted(ROUTES))
@pytest.mark.parametrize('who', ['carol', 'pam', 'ops'])
def test_a_guest_list_reads_the_account_once_not_once_per_guest(api, seed, db, route, who):
    path, vmids_of = ROUTES[route]
    counts = {}
    for n in (40, 400):
        rows = _estate(api, seed, n)
        user = db.get_user(who)
        user['username'] = who
        client = api.as_user(user)
        client.get(path)        # warm the caches a first request fills (roles, tenants, ACLs)
        resp, counts[n] = _statements(db, lambda: client.get(path))
        assert resp.status_code == 200, (route, who, resp.status_code)
        assert vmids_of(resp.get_json()) == _expected(user, rows), (route, who, n)
    # per guest this was 4-5 statements: 400 guests ran ~1800 more than 40 did
    assert counts[400] - counts[40] <= 2, (
        f'{route} for {who}: {counts[40]} statements at 40 guests, {counts[400]} at 400')
