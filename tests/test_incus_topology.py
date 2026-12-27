"""The network topology of an Incus cluster (GET /api/clusters/<id>/topology, api/topology.py
_incus_topology, phase 4b), in the graph the view draws for Proxmox VE.

  * the members, each network on every member it is on (an OVN network as a vnet), the
    guests under their member and linked to the networks Incus lists them as using, a NIC
    from a profile included; counts has networks as well
  * three reads the manager holds (members, networks with their used_by, guests): no call
    per guest or per member
  * a confined caller gets the members its guests run on, its guests only, and a network
    (a bridge of a member or a vnet) only once one of its guests is on it
  * a read that did not answer is its error, never a graph without that part
  * a Proxmox VE cluster is built as before

Against the protocol fake; used_by_with_profiles adds what Incus counts and the fake does not
yet (tests/_incus_parity_env.py). MK Dec 2026 (#542)
"""
import pytest

from _incus_parity_env import (CID, admin, app_lab, lab, listed, tenant, used_by_with_profiles,  # noqa: F401
                               vmid)

URL = f'/api/clusters/{CID}/topology'


@pytest.fixture
def graph(app_lab):
    api, mgr, fake = app_lab
    used_by_with_profiles(fake)
    return api, mgr, fake


def _ids(body, kind=None):
    return sorted(n['id'] for n in body['nodes'] if kind is None or n['kind'] == kind)


def _links(body, kind):
    return sorted((x['source'], x['target']) for x in body['links'] if x['kind'] == kind)


def test_the_members_networks_and_guests_of_the_cluster(graph, seed):
    api, mgr, fake = graph
    d_web1, a_web1 = vmid(mgr, 'web1'), vmid(mgr, 'web1', 'tenant-a')
    vm1, alp1 = vmid(mgr, 'vm1'), vmid(mgr, 'alp1')
    fake.clear_calls()
    r = admin(api, seed).get(URL)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    members = ('incus-1', 'incus-2', 'incus-3')
    assert body['cluster'] == {'id': CID, 'name': 'lab'}
    assert _ids(body, 'node') == [f'node:{m}' for m in members]
    assert _ids(body, 'bridge') == sorted(f'br:{m}:{n}' for m in members for n in ('incusbr0', 'incusbr1'))
    assert _ids(body, 'ct') == sorted(f'ct:{v}' for v in (d_web1, a_web1, alp1)) and _ids(body, 'vm') == [f'vm:{vm1}']
    parents = {n['id']: n.get('parent_id') for n in body['nodes']}
    assert parents[f'ct:{a_web1}'] == 'node:incus-2' and parents['br:incus-3:incusbr1'] == 'node:incus-3'
    assert _links(body, 'attached') == sorted([
        (f'ct:{d_web1}', 'br:incus-1:incusbr0'), (f'ct:{a_web1}', 'br:incus-2:incusbr0'),
        (f'vm:{vm1}', 'br:incus-2:incusbr0'), (f'ct:{alp1}', 'br:incus-3:incusbr0'),
        (f'ct:{alp1}', 'br:incus-3:incusbr1')])
    assert len(_links(body, 'tree')) == 3 and len(_links(body, 'has-iface')) == 6
    br = next(n for n in body['nodes'] if n['id'] == 'br:incus-1:incusbr0')
    assert br['meta'] == {'address': '10.61.0.1/24', 'type': 'bridge', 'managed': True, 'nat': True}
    assert body['counts'] == {'nodes': 3, 'bridges': 6, 'vms': 1, 'cts': 3, 'networks': 2}
    # one list of the networks and one of the pools, nothing per guest or per member
    assert sorted((c.method, c.path) for c in fake.calls) == [('GET', '/1.0/networks'),
                                                               ('GET', '/1.0/storage-pools')]
    fake.clear_calls()
    assert admin(api, seed).get(URL).status_code == 200
    assert fake.calls == []


def test_an_ovn_network_is_a_vnet(graph, seed):
    api, mgr, fake = graph
    fake.add_network('ovn1', type='ovn', config={'network': 'incusbr0', 'ipv4.address': '10.70.0.1/24'})
    fake.add_instance('db1', project='tenant-b', location='incus-1', devices={
        'eth1': {'type': 'nic', 'network': 'ovn1', 'name': 'eth1'}})
    assert mgr.refresh_now('instances', 'storage')
    db1 = vmid(mgr, 'db1', 'tenant-b')
    body = admin(api, seed).get(URL).get_json()
    assert _ids(body, 'sdn_vnet') == ['sdn:ovn1'] and ('cluster:' + CID, 'sdn:ovn1') in _links(body, 'sdn')
    assert (f'ct:{db1}', 'sdn:ovn1') in _links(body, 'attached')
    assert 'br:incus-1:ovn1' not in _ids(body) and body['counts']['networks'] == 3


def test_a_tenant_sees_its_members_its_networks_and_its_guests_only(graph, seed):
    api, mgr, fake = graph
    fake.add_network('ovn1', type='ovn', config={'network': 'incusbr0'})
    fake.add_instance('db1', project='tenant-b', location='incus-2', devices={
        'eth1': {'type': 'nic', 'network': 'ovn1', 'name': 'eth1'}})
    assert mgr.refresh_now('instances', 'storage')
    a_web1 = vmid(mgr, 'web1', 'tenant-a')
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']})
    r = tina.get(URL)
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert _ids(body, 'node') == ['node:incus-2']
    # incusbr1 is on her member too, and none of her guests is on it: not hers to see
    assert _ids(body, 'bridge') == ['br:incus-2:incusbr0']
    assert 'incusbr1' not in str(body) and '10.62.' not in str(body)
    assert _links(body, 'has-iface') == [('node:incus-2', 'br:incus-2:incusbr0')]
    assert _ids(body, 'ct') == [f'ct:{a_web1}'] and _ids(body, 'vm') == []
    # the vnet of another tenant's guest is not shown to her
    assert _ids(body, 'sdn_vnet') == []
    assert _links(body, 'attached') == [(f'ct:{a_web1}', 'br:incus-2:incusbr0')]
    assert body['counts'] == {'nodes': 1, 'bridges': 1, 'vms': 0, 'cts': 1, 'networks': 1}
    # an admin, not confined, sees the network on that member
    full = admin(api, seed).get(URL).get_json()
    assert 'br:incus-2:incusbr1' in _ids(full, 'bridge') and full['counts']['bridges'] == 6
    # once her guest is on it, it is
    (inst,) = [i for i in fake.instances.values() if i['name'] == 'web1' and i['project'] == 'tenant-a']
    inst['devices']['eth9'] = {'type': 'nic', 'network': 'ovn1', 'name': 'eth9'}
    mgr.__dict__.pop('_net_overview', None)
    body = tina.get(URL).get_json()
    assert _ids(body, 'sdn_vnet') == ['sdn:ovn1'] and (f'ct:{a_web1}', 'sdn:ovn1') in _links(body, 'attached')


def test_a_tenant_whose_guest_moved_sees_the_member_it_is_on_now(graph, seed, monkeypatch):
    """The members of a confined caller come from the guest rows of the graph itself, not
    from a set of its guests' members read up to 30 s before (caller_guest_nodes)."""
    from pegaprox.api import topology
    api, mgr, fake = graph
    a_web1 = vmid(mgr, 'web1', 'tenant-a')
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']})
    monkeypatch.setattr(topology, 'caller_guest_nodes', lambda cid: {'incus-3'})
    body = tina.get(URL).get_json()
    assert _ids(body, 'node') == ['node:incus-2'], _ids(body, 'node')
    parents = {n['id']: n.get('parent_id') for n in body['nodes']}
    assert parents[f'ct:{a_web1}'] == 'node:incus-2'
    assert _links(body, 'attached') == [(f'ct:{a_web1}', 'br:incus-2:incusbr0')]


@pytest.mark.parametrize('part', ['members', 'networks', 'guests'])
def test_a_read_that_did_not_answer_is_its_error_not_a_graph_without_it(graph, seed, part):
    api, mgr, fake = graph
    if part == 'members':
        mgr._step_ok.pop('members')
    elif part == 'networks':
        fake.fail('/1.0/networks', kind='status', status=500, message='Failed to load networks')
    else:
        mgr._step_ok.pop('instances')
    r = admin(api, seed).get(URL)
    assert r.status_code in (502, 503), (part, r.status_code, r.get_json())
    assert 'nodes' not in r.get_json()


def test_a_cluster_that_is_not_connected_is_a_503(graph, seed):
    api, mgr, fake = graph
    mgr.is_connected = False
    assert admin(api, seed).get(URL).status_code == 503


def test_the_route_is_listed_in_the_gate_and_refused_once_it_drops_it(api, seed, db, lab, monkeypatch):
    # phase 4b: the gate lists it (core/incus_routes.py); taken out, it answers NOT_ON_INCUS before it runs
    from _incus_parity_env import connect
    from pegaprox.core import incus_routes
    m = connect(db, lab)
    api.set_manager(CID, m)
    try:
        assert admin(api, seed).get(URL).status_code == 200
        monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {'topology.topology'})
        r = admin(api, seed).get(URL)
        assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
    finally:
        m.stop()


def test_a_proxmox_cluster_is_built_from_its_rest_api_as_before(api, seed):
    import types
    resp = types.SimpleNamespace(status_code=200, json=lambda: {'data': [
        {'iface': 'vmbr0', 'type': 'bridge', 'bridge_ports': 'eno1', 'cidr': '192.0.2.10/24'}]})
    pve = api.make_fake_manager(cluster_id='cluster_1')
    pve.nodes = {'pve1': {'status': 'online', 'cpu': 0.1, 'maxcpu': 4, 'mem': 1, 'maxmem': 4}}
    pve.host, pve.api_port, pve.config.name = '192.0.2.10', 8006, 'pve'
    pve.get_vm_resources.return_value = []
    pve._api_get.return_value = resp
    pve._topology_cfg_cache = None
    api.set_manager('cluster_1', pve)
    body = admin(api, seed).get('/api/clusters/cluster_1/topology').get_json()
    assert _ids(body, 'node') == ['node:pve1'] and _ids(body, 'bridge') == ['br:pve1:vmbr0']
    assert set(body['counts']) == {'nodes', 'bridges', 'vms', 'cts'}
    assert pve._api_get.called and not pve.get_cluster_networks.called
