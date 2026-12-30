"""The routes of the DNS, hosts and time of a node on a Proxmox VE and an XCP-ng cluster, after
the Incus arms came in (phase 4c): the manager is called with what it was called with
before (no caller, the body as it came, the timezone UTC when none is given), the answer has
the shape and the status it had, and the time read of a caller confined to some guests
still goes by the nodes its guests run on (require_guest_node), not by the bar of the whole
cluster an Incus member has.

MK Dec 2026 - Incus support, phase 4c (#542)
"""
import pytest

from test_node_and_storage_reads_confine_1218 import BASE, mgr, who  # noqa: F401  (fixtures)

TIME = {'timezone': 'Europe/Vienna', 'localtime': 1798621200, 'time': 1798617600}


@pytest.fixture(params=['proxmox', 'xcpng'])
def typed(request, mgr):
    mgr.cluster_type = request.param
    return mgr


def _calls(method):
    return [(c.args, c.kwargs) for c in method.call_args_list]


def test_the_reads_answer_as_before(typed, who):
    admin = who['admin']
    typed.get_node_dns.return_value = {'search': 'lan', 'dns1': '1.1.1.1'}
    r = admin.get(f'{BASE}/nodes/n1/dns')
    assert (r.status_code, r.get_json()) == (200, {'search': 'lan', 'dns1': '1.1.1.1'})
    typed.get_node_dns.return_value = {'error': 'Proxmox VE answered HTTP 500', 'upstream_status': 500}
    r = admin.get(f'{BASE}/nodes/n1/dns')
    assert (r.status_code, r.get_json()) == (502, {'error': 'Proxmox VE answered HTTP 500', 'upstream_status': 500})
    assert _calls(typed.get_node_dns) == [(('n1',), {}), (('n1',), {})]

    typed.get_node_hosts.return_value = '127.0.0.1 localhost\n'
    r = admin.get(f'{BASE}/nodes/n1/hosts')
    assert (r.status_code, r.get_json()) == (200, {'data': '127.0.0.1 localhost\n'})
    typed.get_node_hosts.return_value = None
    r = admin.get(f'{BASE}/nodes/n1/hosts')
    assert (r.status_code, r.get_json()) == (502, {'error': 'Could not read hosts file from node'})
    assert _calls(typed.get_node_hosts) == [(('n1',), {}), (('n1',), {})]

    typed.get_node_time.return_value = dict(TIME)
    r = admin.get(f'{BASE}/nodes/n1/time')
    assert (r.status_code, r.get_json()) == (200, TIME)
    assert _calls(typed.get_node_time) == [(('n1',), {})]


def test_the_writes_pass_what_they_passed_and_answer_as_before(typed, who):
    admin = who['admin']
    typed.update_node_dns.return_value = {'success': True, 'message': 'DNS updated'}
    body = {'search': 'lan', 'dns1': '1.1.1.1', 'digest': 'whatever-pve-ignores'}
    r = admin.put(f'{BASE}/nodes/n1/dns', json=body)
    assert (r.status_code, r.get_json()) == (200, {'message': 'DNS updated'})
    assert _calls(typed.update_node_dns) == [(('n1', body), {})]
    typed.update_node_dns.return_value = {'success': False, 'error': 'refused'}
    r = admin.put(f'{BASE}/nodes/n1/dns', json=body)
    assert (r.status_code, r.get_json()) == (500, {'error': 'refused'})

    typed.update_node_hosts.return_value = {'success': True, 'message': 'Hosts updated'}
    r = admin.post(f'{BASE}/nodes/n1/hosts', json={'data': '127.0.0.1 localhost\n'})
    assert (r.status_code, r.get_json()) == (200, {'message': 'Hosts updated'})
    r = admin.post(f'{BASE}/nodes/n1/hosts', json={})
    assert _calls(typed.update_node_hosts) == [(('n1', '127.0.0.1 localhost\n'), {}), (('n1', ''), {})]

    typed.update_node_time.return_value = {'success': True, 'message': 'Timezone updated'}
    r = admin.put(f'{BASE}/nodes/n1/time', json={'timezone': 'Europe/Vienna'})
    assert (r.status_code, r.get_json()) == (200, {'message': 'Timezone updated'})
    r = admin.put(f'{BASE}/nodes/n1/time', json={})
    assert _calls(typed.update_node_time) == [(('n1', 'Europe/Vienna'), {}), (('n1', 'UTC'), {})]
    typed.update_node_time.return_value = {'success': False, 'error': 'bad zone'}
    r = admin.put(f'{BASE}/nodes/n1/time', json={'timezone': 'Nowhere/City'})
    assert (r.status_code, r.get_json()) == (500, {'error': 'bad zone'})


def test_the_time_read_of_a_confined_caller_still_goes_by_the_nodes_of_its_guests(typed, who):
    typed.get_node_time.return_value = dict(TIME)
    # n1 runs a guest of the ACL user, n2 does not: the Proxmox VE bar, not the Incus one
    assert who['acl_user'].get(f'{BASE}/nodes/n1/time').status_code == 200
    assert who['acl_user'].get(f'{BASE}/nodes/n2/time').status_code == 403
    assert who['operator'].get(f'{BASE}/nodes/n2/time').status_code == 200
    # and the rest stays refused to it, as before
    for method, path in (('get', 'dns'), ('get', 'hosts'), ('put', 'dns'), ('post', 'hosts'), ('put', 'time')):
        r = getattr(who['acl_user'], method)(f'{BASE}/nodes/n1/{path}', **({'json': {}} if method != 'get' else {}))
        assert r.status_code == 403, (method, path, r.status_code)


@pytest.mark.parametrize('method,path,perm', [
    ('get', 'dns', 'node.view'), ('get', 'hosts', 'node.view'), ('get', 'time', 'node.view'),
    ('put', 'dns', 'node.network'), ('post', 'hosts', 'node.network'), ('put', 'time', 'node.network'),
])
def test_the_routes_ask_the_permission_they_asked(api, seed, typed, method, path, perm):
    from pegaprox.models.permissions import ROLE_PERMISSIONS
    others = [p for p in ROLE_PERMISSIONS['admin'] if p != perm]
    without = api.as_user(seed.user('without', role='user', permissions=others, denied=[perm]))
    r = getattr(without, method)(f'{BASE}/nodes/n1/{path}', **({'json': {}} if method != 'get' else {}))
    assert r.status_code == 403, (method, path, r.status_code)
    for name in ('get_node_dns', 'get_node_hosts', 'get_node_time', 'update_node_dns', 'update_node_hosts',
                 'update_node_time'):
        assert not getattr(typed, name).called, name
    # with it (and nothing of the admin's) the route goes on to the manager
    typed.get_node_dns.return_value = {'search': ''}
    typed.get_node_hosts.return_value = ''
    typed.get_node_time.return_value = dict(TIME)
    for name in ('update_node_dns', 'update_node_hosts', 'update_node_time'):
        getattr(typed, name).return_value = {'success': True, 'message': 'ok'}
    with_it = api.as_user(seed.user('with', role='user', permissions=[perm]))
    r = getattr(with_it, method)(f'{BASE}/nodes/n1/{path}', **({'json': {}} if method != 'get' else {}))
    assert r.status_code == 200, (method, path, r.status_code, r.data)
