"""scope_vm_rows, guest_nodes_of and the tag routes read the caller's grants once, not per guest.

scope_vm_rows is the per-VM filter of about sixty read routes (the global search the command
palette fires while the user types, the dashboard summary, top-vms, topology, costs ...). It
asked user_can_access_vm row by row, for a plain operator as well whose answer is yes for all
of them: four or five SQL statements per guest, 2-3 s of blocked hub per call at 10k guests.
guest_nodes_of and the cluster tag counts had the same loop. They take user_vm_access now, the
batched answer the stream uses, and a request runs as many statements at 400 guests as at 40.

MK Dec 2026
"""
import time

import pytest

import pegaprox.api.helpers as helpers
import pegaprox.utils.rbac as rbac


def _guests(n, start=100):
    return [{'vmid': start + i, 'name': f'guest-{start + i}', 'type': 'qemu' if i % 3 else 'lxc',
             'node': f'pve{i % 50}', 'status': 'running', 'tags': 'web' if i % 2 else 'db'}
            for i in range(n)]


def _members(cluster_id, data):
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[cluster_id] = {'data': data, 'timestamp': time.time(),
                                                   'refreshing': False}


def _estate(api, seed, n):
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
    helpers.forget_node_scopes()
    mgr = api.make_fake_manager(cluster_id='c1', get_vm_resources=rows)
    mgr.is_connected = True
    mgr.config.name = 'c1'
    mgr.nodes = {}
    mgr._vm_resources_cache = (time.time(), rows)
    api.set_manager('c1', mgr)
    return rows, mgr


def _statements(db, call):
    seen = []
    db.conn.set_trace_callback(seen.append)
    try:
        out = call()
    finally:
        db.conn.set_trace_callback(None)
    return out, len(seen)


def _user(db, name):
    user = db.get_user(name)
    user['username'] = name
    return user


def _expected(user, rows):
    return sorted(r['vmid'] for r in rows
                  if rbac.user_can_access_vm(user, 'c1', r['vmid'], 'vm.view', r['type']))


ROUTES = {
    'search': ('/api/global/search?q=guest&type=all',
               lambda body: sorted(int(r['vmid']) for r in body['results'])),
    'tags': ('/api/clusters/c1/tags',
             lambda body: sum(t['count'] for t in body)),
}


@pytest.mark.parametrize('route', sorted(ROUTES))
@pytest.mark.parametrize('who', ['carol', 'pam', 'ops'])
def test_a_scoped_read_asks_the_account_once_not_once_per_guest(api, seed, db, route, who):
    path, answer_of = ROUTES[route]
    counts = {}
    for n in (40, 400):
        rows, _mgr = _estate(api, seed, n)
        user = _user(db, who)
        client = api.as_user(user)
        client.get(path)        # warm the caches a first request fills
        resp, counts[n] = _statements(db, lambda: client.get(path))
        assert resp.status_code == 200, (route, who, resp.status_code, resp.get_data()[:200])
        seen = _expected(user, rows)
        if route == 'search':
            # the search hands back at most 100 hits, and counts them all
            body = resp.get_json()
            assert body['count'] == len(seen), (route, who, n, body['count'], len(seen))
            assert set(answer_of(body)) <= set(seen), (route, who, n)
        else:
            assert answer_of(resp.get_json()) == len(seen), (route, who, n)
    assert counts[400] - counts[40] <= 2, (
        f'{route} for {who}: {counts[40]} statements at 40 guests, {counts[400]} at 400')


@pytest.mark.parametrize('who', ['carol', 'pam'])
def test_the_nodes_of_a_confined_callers_guests_are_found_with_one_read(api, seed, db, who):
    counts = {}
    for n in (40, 400):
        rows, mgr = _estate(api, seed, n)
        user = _user(db, who)
        helpers.guest_nodes_of(user, 'c1', mgr)        # warm the caches
        nodes, counts[n] = _statements(db, lambda: helpers.guest_nodes_of(user, 'c1', mgr))
        assert nodes == {r['node'] for r in rows
                         if rbac.user_can_access_vm(user, 'c1', r['vmid'], 'vm.view', r['type'])}
    assert counts[400] - counts[40] <= 2, (
        f'guest_nodes_of for {who}: {counts[40]} statements at 40 guests, {counts[400]} at 400')
