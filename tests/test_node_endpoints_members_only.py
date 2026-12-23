"""The address node_endpoints gives a node is that node's while it is a member.

An entry outlives the node it was written for: remove the node in Proxmox and the row
stays until an admin clears it. _get_node_ip and the resolver of the cross-hypervisor
migrations answered with the entry's address for any name the map held, member or not,
and both are reached with names a request supplied, so the cluster's login went to an
address that was no member's any more. Before the map they placed no such name at all.

The per-node SMBIOS routes took the node from the URL into _get_node_ip, whose last step
looks any name up in DNS: a node.view caller named the host the cluster's login went to.
They go through member_node_ip now, after the name check the other SSH-fronted node
routes have.
MK Dec 2026 (#1333 review)
"""
import time
import types

import pytest

import pegaprox.core.manager as mgrmod
from pegaprox.models.tasks import PegaProxConfig

CID = 'c1'
PUBLIC = '203.0.113.9'
NAT = {'node01': {'host': PUBLIC, 'ssh_port': 2201},
       'gone': {'host': PUBLIC, 'ssh_port': 2209}}
ROW = dict(name='lab', host='10.40.0.1', user='root@pam', ssl_verification=True, fallback_hosts=[],
           ssh_user='', ssh_key='', ssh_port=22, cluster_type='proxmox', api_port=8006)
ROW['pass'] = 'stored-cluster-password'


def _mgr(listed=('node01', 'node02')):
    m = mgrmod.PegaProxManager(CID, PegaProxConfig(dict(ROW, node_endpoints=NAT)))
    m._cached_node_dict = {n: {} for n in listed}
    return m


def test_a_members_entry_is_its_address():
    assert _mgr().configured_host('node01') == PUBLIC


def test_the_entry_of_a_node_that_left_is_no_address():
    assert _mgr().configured_host('gone') is None


def test_a_node_list_not_read_yet_refuses_nobody():
    """Right after a start, with the registered host down, the entry is all there is."""
    assert _mgr(listed=()).configured_host('gone') == PUBLIC


def test_a_node_list_nobody_could_read_refuses_every_name(monkeypatch):
    """member_node_ip let every name through to _get_node_ip while the list was unread, and
    that lookup ended with DNS: right after a start a node.view caller still named the host
    that got the cluster's login."""
    m = _mgr(listed=())
    tried = []
    monkeypatch.setattr(m, 'connect_to_proxmox', lambda *a, **k: tried.append(1) or False)
    monkeypatch.setattr(m, '_get_node_ip', lambda n: pytest.fail(f'{n} was looked up'))
    assert m.member_node_ip('evil.example') is None
    assert m.member_node_ip('node01') is None
    assert tried, 'it did not try to read the list first'


def test_a_manager_that_just_started_reads_the_list_before_it_answers(monkeypatch):
    m = _mgr(listed=())

    def connect(*a, **k):
        m._cached_node_dict, m._nodes_cache_time = {'node01': {}}, time.time()
        return True
    monkeypatch.setattr(m, 'connect_to_proxmox', connect)
    monkeypatch.setattr(m, '_get_node_ip', lambda n: '10.40.0.11')
    assert m.member_node_ip('node01') == '10.40.0.11'
    assert m.member_node_ip('evil.example') is None


def test_the_resolver_does_not_answer_with_the_entry_of_a_node_that_left(monkeypatch):
    m = _mgr()
    monkeypatch.setattr(m, '_is_node_blocked', lambda n: (False, 0))
    monkeypatch.setattr(m, '_get_node_ip_impl', lambda n: None)
    assert m._get_node_ip('gone') is None
    assert m._get_node_ip('node01') == PUBLIC


def test_a_migration_does_not_dial_the_entry_of_a_node_that_left(monkeypatch):
    from pegaprox.core import xhm

    def no_network(*a, **kw):
        raise ConnectionError('no network in this test')
    m = _mgr()
    monkeypatch.setattr(m, '_api_get', no_network)
    monkeypatch.setattr(m, '_get_node_ip_impl', lambda n: None)
    assert xhm._resolve_pve_node_ip(m, 'gone') is None
    assert xhm._resolve_pve_node_ip(m, 'node01') == PUBLIC


def test_ceph_takes_the_address_from_the_managers_resolver():
    """No second copy of the rule: what _get_node_ip answers, cluster/status unread."""
    from pegaprox.api import ceph

    def no_session():
        raise AssertionError('ceph read cluster/status itself')
    m = types.SimpleNamespace(_get_node_ip=lambda n: {'node01': PUBLIC}.get(n),
                              _create_session=no_session, host='10.40.0.1', api_port=8006,
                              config=PegaProxConfig(dict(ROW)))
    assert ceph._resolve_node_ip(m, 'node01') == PUBLIC
    assert ceph._resolve_node_ip(m, 'node02') is None


# --- the per-node SMBIOS routes ----------------------------------------------------------

ROUTES = [('get', 'smbios-autoconfig/status', 'viewer'),
          ('post', 'smbios-autoconfig/deploy', 'admin'),
          ('delete', 'smbios-autoconfig', 'admin'),
          ('post', 'smbios-autoconfig/control', 'admin')]


@pytest.fixture
def dialled(api, monkeypatch):
    """A manager whose _get_node_ip answers for every name, as its DNS step does."""
    m = _mgr()
    seen = []
    monkeypatch.setattr(m, '_get_node_ip', lambda n: '198.51.100.7')
    monkeypatch.setattr(m, '_ssh_connect', lambda host, **kw: seen.append((host, kw.get('node'))))
    api.set_manager(CID, m)
    return seen


def _call(api, seed, method, sub, role, node):
    client = api.as_user(seed.user(f'u_{role}', role=role))
    return getattr(client, method)(f'/api/clusters/{CID}/nodes/{node}/{sub}', json={'action': 'start'})


@pytest.mark.parametrize('method, sub, role', ROUTES)
def test_a_name_that_is_no_member_gets_no_login(api, seed, dialled, method, sub, role):
    _call(api, seed, method, sub, role, 'pve9.example.net')
    assert dialled == []


@pytest.mark.parametrize('method, sub, role', ROUTES)
def test_a_name_that_is_no_node_name_is_refused(api, seed, dialled, method, sub, role):
    r = _call(api, seed, method, sub, role, 'pve_9')
    assert r.status_code == 400 and dialled == []


@pytest.mark.parametrize('method, sub, role', ROUTES)
def test_a_member_is_still_dialled(api, seed, dialled, method, sub, role):
    _call(api, seed, method, sub, role, 'node02')
    assert dialled and dialled[0] == ('198.51.100.7', 'node02')
