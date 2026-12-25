"""The managed networks of an Incus cluster (core/incus_network.py get_network_list,
get_cluster_networks, create_network, delete_network) and their routes
(api/incus_infra_api.py): a bridge pending on every member, then finalized, the pending rows
taken back when one fails; guided keys only, no host interface; refused while a member is
offline, for a name in use and for a subnet another network has.

On the lab fake (incusbr0 10.61.0.1/24 NAT, incusbr1 10.62.0.1/24, eth0 and lo unmanaged).
MK Dec 2026 (#542)
"""
import pytest

from _incus_env import lab_fake, trusted_identity
from _incus_fake import IncusFake
from _incus_infra_env import (ADMIN, CID, CONFINED, ELSEWHERE, PORTAL, USER, _no_claims_left,  # noqa: F401
                              app_lab, lab, listed, manager, mgr, writes)
from pegaprox.core import incus_routes, incus_storage
from pegaprox.core.manager import UnreadDict, UnreadList

BASE = f'/api/clusters/{CID}/incus/networks'


def _net_posts(fake):
    return [(c.query.get('target'), c.json) for c in fake.calls if c.method == 'POST' and c.path == '/1.0/networks']


# -- create -------------------------------------------------------------------------------

def test_a_bridge_is_pending_on_every_member_then_finalized_with_its_config(mgr, lab):
    lab.clear_calls()
    r = mgr.create_network('br9', {'ipv4.address': '10.99.0.1/24', 'ipv4.nat': True, 'ipv6.address': 'none',
                                   'bridge.mtu': 1500, 'dns.domain': 'lab.internal'}, caller=ADMIN,
                           description='tests')
    assert r['success'], r
    cfg = {'ipv4.address': '10.99.0.1/24', 'ipv4.nat': 'true', 'ipv6.address': 'none', 'bridge.mtu': '1500',
           'dns.domain': 'lab.internal'}
    assert _net_posts(lab) == [(m, {'name': 'br9', 'type': 'bridge', 'config': {}})
                               for m in ('incus-1', 'incus-2', 'incus-3')] + \
        [(None, {'name': 'br9', 'type': 'bridge', 'config': cfg, 'description': 'tests'})]
    net = lab.networks['br9']
    assert net['status'] == 'Created' and set(net['_members']) == {'incus-1', 'incus-2', 'incus-3'}
    assert r['data'] == {'name': 'br9', 'type': 'bridge', 'config': cfg, 'members': ['incus-1', 'incus-2', 'incus-3']}
    assert incus_storage.claim(CID, 'network', 'br9')


def test_incus_picks_what_is_not_given(mgr, lab):
    assert mgr.create_network('br8', caller=USER)['success']
    assert _net_posts(lab)[-1] == (None, {'name': 'br8', 'type': 'bridge', 'config': {}, 'description': ''})


def test_a_failure_on_member_3_takes_the_pending_rows_back(mgr, lab):
    lab.fail_network_on('incus-3', 'Failed to create network: dnsmasq did not start')
    r = mgr.create_network('br9', caller=ADMIN)
    assert r['success'] is False and r['taken_back'] is True
    assert 'dnsmasq did not start' in r['error'] and 'taken back' in r['error']
    assert 'br9' not in lab.networks


def test_a_row_whose_answer_was_lost_counts_as_made(mgr, lab, monkeypatch):
    post = mgr._client.post

    def lossy(path, body=None, **kw):
        if kw.get('target') == 'incus-2':
            lab.fail('/1.0/networks', kind='lost', method='POST', exact=True)
        return post(path, body, **kw)
    monkeypatch.setattr(mgr._client, 'post', lossy)
    r = mgr.create_network('br9', caller=ADMIN)
    assert r['success'] is False and r['taken_back'] is True and 'incus-2' in r['error']
    assert 'br9' not in lab.networks
    assert [t for t, _b in _net_posts(lab)] == ['incus-1', 'incus-2']


def test_a_standalone_server_gets_the_bridge_in_one_call(db):
    with IncusFake(clustered=False) as fake:
        m = manager(fake)
        try:
            fake.clear_calls()
            assert m.create_network('br7', {'ipv4.address': 'auto'}, caller=ADMIN)['success']
            assert _net_posts(fake) == [(None, {'name': 'br7', 'type': 'bridge', 'config': {'ipv4.address': 'auto'},
                                                'description': ''})]
        finally:
            m.stop()


@pytest.mark.parametrize('name,config,status,words', [
    ('br9', {'parent': 'eth0'}, 400, 'takes no parent'),
    ('br9', {'bridge.external_interfaces': 'eth1'}, 400, 'takes no bridge.external_interfaces'),
    ('br9', {'raw.dnsmasq': 'dhcp-option=3'}, 400, 'takes no raw.dnsmasq'),
    ('br9', {'ipv4.address': '10.70.0.0/24'}, 400, 'address of the bridge in the network'),
    ('br9', {'ipv4.address': '10.70.0.255/24'}, 400, 'address of the bridge in the network'),
    ('br9', {'ipv4.address': '10.70.0.1'}, 400, 'with its prefix'),
    ('br9', {'ipv4.address': '10.70.0.1/31'}, 400, 'prefix is /8 to /30'),
    ('br9', {'ipv4.address': 'fd42::1/64'}, 400, 'is an IPv4 address'),
    ('br9', {'ipv4.address': '127.0.0.2/8'}, 400, 'no address a bridge may have'),
    ('br9', {'ipv6.address': '10.70.0.1/24'}, 400, 'is an IPv6 address'),
    ('br9', {'ipv4.nat': 'yes'}, 400, 'true or false'),
    ('br9', {'bridge.mtu': 100}, 400, '1280 to 9000'),
    ('br9', {'dns.domain': 'bad domain'}, 400, 'domain name'),
    ('br9', 'ipv4.address=auto', 400, 'config is an object'),
    ('none', None, 400, 'not none'),
    ('abcdefghijklmnop', None, 400, 'at most 15'),
    ('bad/x', None, 400, 'at most 15'),
    ('br9', {'ipv4.address': '10.61.0.5/24'}, 409, 'overlaps network incusbr0'),
    ('br9', {'ipv4.address': '10.62.0.1/16'}, 409, 'overlaps network incusbr1'),
    ('incusbr0', None, 409, 'exists already'),
    ('eth0', None, 409, 'exists already'),
])
def test_what_a_guided_bridge_does_not_take_sends_nothing(mgr, lab, name, config, status, words):
    lab.clear_calls()
    r = mgr.create_network(name, config, caller=ADMIN)
    assert r['success'] is False and r['http_status'] == status and words in r['error'], r
    assert writes(lab) == []


def test_an_offline_member_refuses_the_create_before_anything_is_sent(mgr, lab):
    lab.set_member('incus-2', status='Offline')
    assert mgr.refresh_cache(force=True)
    lab.clear_calls()
    r = mgr.create_network('br9', caller=ADMIN)
    assert (r['http_status'], 'incus-2 is offline' in r['error']) == (409, True)
    assert writes(lab) == []


@pytest.mark.parametrize('caller,code', [(None, 'INCUS_NO_CALLER'), (PORTAL, 'INCUS_NO_CALLER'),
                                         (ELSEWHERE, 'INCUS_NO_CALLER'), (CONFINED, 'INCUS_CONFINED')])
def test_no_caller_or_a_confined_one_is_refused_before_any_call(mgr, lab, caller, code):
    lab.clear_calls()
    for r in (mgr.create_network('br9', caller=caller), mgr.delete_network('incusbr1', caller=caller)):
        assert (r['success'], r['http_status'], r['code']) == (False, 403, code)
    assert lab.calls == []


def test_a_restricted_certificate_makes_no_network(db):
    with lab_fake(incus3='Online') as fake:
        m = manager(fake, ident=trusted_identity(fake, restricted=True, projects=('tenant-a',)))
        try:
            fake.clear_calls()
            assert m.create_network('br9', caller=ADMIN)['code'] == 'INCUS_RESTRICTED'
            assert fake.calls == []
        finally:
            m.stop()


def test_a_second_create_of_the_same_network_is_refused_while_one_runs(mgr, lab):
    assert incus_storage.claim(CID, 'network', 'br9')
    lab.clear_calls()
    r = mgr.create_network('br9', caller=ADMIN)
    assert r['http_status'] == 409 and 'runs already' in r['error']
    assert writes(lab) == []


# -- delete -------------------------------------------------------------------------------

def test_a_network_in_use_and_a_host_interface_are_not_deleted(mgr, lab):
    lab.clear_calls()
    r = mgr.delete_network('incusbr0', caller=ADMIN)
    assert (r['http_status'], r['code']) == (409, 'INCUS_NETWORK_IN_USE')
    r = mgr.delete_network('eth0', caller=ADMIN)
    assert r['http_status'] == 400 and 'host interface' in r['error']
    assert writes(lab) == []
    assert mgr.delete_network('nope', caller=ADMIN)['http_status'] == 404


def test_a_free_network_and_a_pending_one_are_deleted(mgr, lab):
    lab.add_network('spare', config={'ipv4.address': '10.80.0.1/24'})
    lab.add_network('half', status='Pending', members=('incus-1',))
    for name in ('spare', 'half'):
        assert mgr.delete_network(name, caller=ADMIN)['success']
        assert name not in lab.networks


# -- reads --------------------------------------------------------------------------------

def test_the_nic_dialog_lists_the_managed_networks_of_the_member(mgr, lab):
    lab.add_network('phys', type='physical', config={'parent': 'eth1'})
    lab.add_network('half', status='Pending', members=('incus-1',))
    assert mgr.refresh_cache(force=True)
    rows = {r['iface']: r for r in mgr.get_network_list('incus-1')}
    assert set(rows) == {'incusbr0', 'incusbr1', 'phys', 'half'}
    br0 = rows['incusbr0']
    assert (br0['cidr'], br0['nat'], br0['active']) == ('10.61.0.1/24', True, True)
    assert rows['incusbr0']['user_may_join'] and rows['incusbr0']['confined_may_join']
    assert not rows['phys']['user_may_join'] and not rows['phys']['confined_may_join']
    assert rows['half']['active'] is False and not rows['half']['user_may_join']
    # the pending one is defined on incus-1 only
    assert 'half' not in {r['iface'] for r in mgr.get_network_list('incus-2')}
    assert mgr.get_network_list('incus-9')['http_status'] == 404


def test_the_overview_names_the_guests_on_each_network_and_pool(mgr, lab):
    lab.instance('web1')['devices']['eth1'] = {'type': 'nic', 'network': 'incusbr1', 'name': 'eth1'}
    got = mgr.get_cluster_networks()
    nets = {n['name']: n for n in got['networks']}
    assert set(nets) == {'incusbr0', 'incusbr1'}
    web1 = mgr._cache['guest_keys'][('default', 'web1')]
    assert {(v['vmid'], v['type'], v['node']) for v in nets['incusbr1']['vms']} >= {(web1, 'lxc', 'incus-1')}
    assert nets['incusbr0']['cidr'] == '10.61.0.1/24' and nets['incusbr0']['nodes'] == ['incus-1', 'incus-2', 'incus-3']
    [local] = got['storage_assignments']
    assert local['storage'] == 'local'
    assert {v['vmid'] for v in local['vms']} == set(mgr._cache['guest_keys'].values())
    # kept for a while: a second read asks Incus nothing
    lab.clear_calls()
    assert mgr.get_cluster_networks() is got and lab.calls == []
    # a create drops what was kept
    assert mgr.create_network('br9', caller=ADMIN)['success']
    assert 'br9' in {n['name'] for n in mgr.get_cluster_networks()['networks']}



def test_a_confined_caller_gets_the_overview_cut_to_its_guests(app_lab, seed):
    """The route cuts the overview (nodes._networks_for_confined): the guests it may see, the
    members its guests run on, and the settings of a bridge only where its first member is
    one of those. No field of the overview slips past that cut."""
    api, m, lab = app_lab
    lab.add_network('br6', config={'ipv4.address': '10.66.0.1/24', 'ipv6.address': 'fd42:66::1/64'})
    lab.instance('vm1')['devices']['eth1'] = {'type': 'nic', 'network': 'br6', 'name': 'eth1'}
    lab.instance('web1')['devices']['eth1'] = {'type': 'nic', 'network': 'br6', 'name': 'eth1'}
    assert m.refresh_cache(force=True)
    vm1 = m._cache['guest_keys'][('default', 'vm1')]
    seed.user('carol', role='user')
    seed.vm_acl(CID, vm1, ['carol'])
    carol = api.as_user(seed.db.get_user('carol') | {'username': 'carol'})
    r = carol.get(f'/api/clusters/{CID}/networks')
    assert r.status_code == 200, r.get_json()
    got = r.get_json()
    br6 = next(n for n in got['networks'] if n['name'] == 'br6')
    assert [v['vmid'] for v in br6['vms']] == [vm1] and br6['nodes'] == ['incus-2']
    assert br6['cidr'] == '' and br6['address'] == ''
    assert 'fd42:66' not in r.get_data(as_text=True) and '10.66.0' not in r.get_data(as_text=True)
    assert {v['vmid'] for s in got['storage_assignments'] for v in s['vms']} == {vm1}

def test_an_overview_incus_did_not_answer_is_unread(mgr, lab):
    lab.fail('/1.0/networks', status=500, message='networks broke', exact=True)
    got = mgr.get_cluster_networks()
    assert isinstance(got, UnreadDict) and 'networks broke' in got.text


def test_reads_before_the_first_pass_are_unread(db, lab):
    m = manager(lab)
    try:
        m._step_ok.clear()
        assert isinstance(m.get_network_list('incus-1'), UnreadList)
        assert isinstance(m.get_cluster_networks(), UnreadDict)
    finally:
        m.stop()


def test_the_network_tab_of_a_member_lists_what_incus_has_there_managed_or_not(mgr, lab):
    """GET .../nodes/<member>/network of an Incus member: the networks Incus lists on that member
    (?target), the host interfaces it does not manage too; their config stays here. The NIC
    dialogs keep the managed ones (get_network_list)."""
    lab.add_network('br7', config={'ipv4.address': '10.77.0.1/24', 'bgp.peers.up.password': 'sekret'})
    lab.clear_calls()
    rows = {r['iface']: r for r in mgr.get_member_networks('incus-2')}
    assert {'incusbr0', 'incusbr1', 'br7', 'eth0'} <= set(rows), rows
    assert (rows['eth0']['managed'], rows['eth0']['active'], rows['eth0']['cidr']) == (False, True, '')
    assert (rows['incusbr0']['managed'], rows['incusbr0']['cidr'], rows['incusbr0']['nat']) == (True, '10.61.0.1/24', True)
    assert 'sekret' not in repr(rows)
    assert [c.query.get('target') for c in lab.calls if c.method == 'GET' and c.path == '/1.0/networks'] == ['incus-2']
    assert 'eth0' not in {r['iface'] for r in mgr.get_network_list('incus-2')}
    assert mgr.get_member_networks('incus-9')['http_status'] == 404
    lab.fail('/1.0/networks', status=500, message='networks broke', exact=True)
    got = mgr.get_member_networks('incus-2')
    assert isinstance(got, UnreadList) and 'networks broke' in got.text


# -- the routes ---------------------------------------------------------------------------

def test_the_routes_create_and_delete_a_bridge_and_audit_it(app_lab, seed, db):
    from test_ha_api import _admin
    api, m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.post(BASE, json={'name': 'br9', 'config': {'ipv4.address': '10.99.0.1/24'}})
    assert r.status_code == 201, r.get_json()
    assert r.get_json()['data']['members'] == ['incus-1', 'incus-2', 'incus-3']
    assert lab.networks['br9']['status'] == 'Created'
    rows = db.get_audit_log(limit=10, action='incus.network_created')
    assert rows and 'br9' in rows[0]['details'] and '10.99.0.1/24' in rows[0]['details']
    r = admin.post(BASE, json={'name': 'br9'})
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_NETWORK_EXISTS'
    r = admin.delete(f'{BASE}/br9')
    assert r.status_code == 200 and 'br9' not in lab.networks
    assert db.get_audit_log(limit=10, action='incus.network_deleted')
    r = admin.delete(f'{BASE}/incusbr0')
    assert r.status_code == 409 and r.get_json()['code'] == 'INCUS_NETWORK_IN_USE'
    assert admin.post(BASE, json=['br9']).status_code == 400
    assert admin.post(BASE, json={}).status_code == 400


def test_the_routes_refuse_before_anything_is_sent(app_lab, seed):
    api, m, lab = app_lab
    seed.user('nonet', role='viewer')
    seed.user('carol', role='user', permissions=['node.network'])
    seed.vm_acl(CID, m._cache['guest_keys'][('default', 'vm1')], ['carol'])
    lab.clear_calls()
    for name in ('nonet', 'carol'):
        client = api.as_user(seed.db.get_user(name) | {'username': name})
        assert client.post(BASE, json={'name': 'br9'}).status_code == 403, name
        assert client.delete(f'{BASE}/incusbr1').status_code == 403, name
    assert api.anon().post(BASE, json={'name': 'br9'}).status_code == 401
    assert writes(lab) == []


def test_the_routes_are_for_incus_clusters_only(api, seed, db, listed):
    from conftest import make_fake_manager
    from test_ha_api import _admin
    api.set_manager('pve1', make_fake_manager('pve1', 'proxmox'))
    admin = _admin(api, seed)
    for method, path in (('post', '/incus/networks'), ('delete', '/incus/networks/x'),
                         ('post', '/incus/storage-pools'), ('delete', '/incus/storage-pools/x'),
                         ('get', '/incus/storage-pools/options'), ('get', '/incus/check')):
        r = getattr(admin, method)(f'/api/clusters/pve1{path}', **({'json': {}} if method == 'post' else {}))
        assert (r.status_code, r.get_json()['code']) == (400, 'ONLY_ON_INCUS'), path


def test_the_gate_refuses_the_routes_until_they_are_listed(app_lab, seed, monkeypatch):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {'incus_infra.create_network'})
    r = _admin(api, seed).post(BASE, json={'name': 'br9'})
    assert (r.status_code, r.get_json()['code']) == (400, 'NOT_ON_INCUS')
    assert 'br9' not in lab.networks


def test_the_member_network_route_answers_for_an_incus_cluster(app_lab, seed):
    from test_ha_api import _admin
    api, m, lab = app_lab
    admin = _admin(api, seed)
    r = admin.get(f'/api/clusters/{CID}/nodes/incus-1/network')
    assert r.status_code == 200, r.get_json()
    assert {'eth0', 'incusbr0'} <= {n['iface'] for n in r.get_json()}
    lab.fail('/1.0/networks', status=500, message='networks broke', exact=True)
    r = admin.get(f'/api/clusters/{CID}/nodes/incus-1/network')
    assert r.status_code >= 500 and 'networks broke' in r.get_json()['error'], r.get_json()
