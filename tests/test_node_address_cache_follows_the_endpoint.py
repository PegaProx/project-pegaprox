"""A node's remembered address does not outlive the host that named it.

_pve_node_exec kept where a node is under the cluster id and the node name, and counted
its five minutes from the last command that used the address. Pointing the cluster at
another host changes neither, so the next command still went to the address the old host
had given, with the password typed for the new one; and a node that gets commands all the
time (a console tile) kept that address for good. An address now holds only for the
endpoint it was looked up through and for five minutes from the lookup, a lookup the edit
overtook is made once more, and a move of the cluster drops what the cache held for it.

SSH is stubbed out, no connection is opened.

MK Jan 2027
"""
import time

import pytest

import pegaprox.utils.ssh as ssh_mod
from pegaprox.api import multi_sdn


class _Cfg:
    user, ssh_user, ssh_key, ssh_port = 'root@pam', '', '', 22
    api_port, ssl_verification, via_proxy = 8006, False, False
    node_endpoints = {}

    def __init__(self, host, password):
        self.host, self.pass_, self.fallback_hosts = host, password, []


class _Mgr:
    """A cluster that places its node n1 at whatever host it is configured with."""
    id = 'c1'
    api_port = 8006
    nodes = {'n1': {'node': 'n1', 'status': 'online'}}

    def __init__(self, host, password):
        self.config = _Cfg(host, password)
        self.lookups = 0

    host = property(lambda self: self.config.host)

    def _get_node_ip(self, node):
        self.lookups += 1
        return self.config.host

    def _is_node_blocked(self, node): return (False, 0)
    def _register_node_failure(self, node): pass
    def _reset_node_failures(self, node): pass
    def ssh_diagnose(self, node): return None
    def _api_post(self, *a, **k): raise RuntimeError('no API exec in a test')
    def ssh_password_to(self, host, node=None): return self.config.pass_


@pytest.fixture
def logins(monkeypatch):
    """Every password login the node commands made, as (address, password)."""
    seen = []

    def _ssh_exec(host, user, password, cmd, **kw):
        seen.append((host, password))
        return 0, 'ok', ''
    monkeypatch.setattr(ssh_mod, '_node_ip_cache', {})
    monkeypatch.setattr(ssh_mod, '_node_key_refused', {})
    monkeypatch.setattr(ssh_mod, '_ssh_exec', _ssh_exec)
    return seen


def _edit(mgr, **fields):
    """PUT /api/clusters/<id> as the manager sees it: the object and its id stay."""
    for key, value in fields.items():
        setattr(mgr.config, key, value)


def test_an_address_of_the_old_host_gets_no_login_after_the_edit(logins):
    mgr = _Mgr('203.0.113.66', 'their-own')
    assert ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')[0] == 0

    _edit(mgr, host='10.0.0.10', pass_='typed-for-10.0.0.10')
    assert ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')[0] == 0

    assert logins == [('203.0.113.66', 'their-own'), ('10.0.0.10', 'typed-for-10.0.0.10')]


@pytest.mark.parametrize('moved', [{'api_port': 8443}, {'fallback_hosts': ['203.0.113.66']},
                                   {'ssl_verification': True}, {'via_proxy': True}])
def test_whatever_else_says_where_the_nodes_are_counts_as_well(logins, moved):
    mgr = _Mgr('10.0.0.10', 'pw')
    ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    _edit(mgr, **moved)
    ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    assert mgr.lookups == 2


def test_the_same_endpoint_still_needs_one_lookup_only(logins):
    mgr = _Mgr('10.0.0.10', 'pw')
    for _ in range(3):
        ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    _edit(mgr, pass_='another', ssh_port=2222)     # no word about where the nodes are
    ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    assert mgr.lookups == 1
    assert multi_sdn._node_address(mgr, 'n1') == '10.0.0.10' and mgr.lookups == 1


def test_the_sdn_read_follows_the_endpoint_too(logins):
    mgr = _Mgr('203.0.113.66', 'their-own')
    assert multi_sdn._node_address(mgr, 'n1') == '203.0.113.66'
    _edit(mgr, host='10.0.0.10')
    assert multi_sdn._node_address(mgr, 'n1') == '10.0.0.10' and mgr.lookups == 2
    # and what it looked up is what the node command then takes
    ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    assert mgr.lookups == 2 and logins == [('10.0.0.10', 'their-own')]


def test_an_address_runs_out_5_minutes_after_its_lookup_however_often_it_was_used(logins, monkeypatch):
    mgr = _Mgr('10.0.0.10', 'pw')
    now = [1_000_000.0]
    monkeypatch.setattr(time, 'time', lambda: now[0])
    ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    for _ in range(4):                              # one console tile poll per 100 s
        now[0] += 100
        ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    assert mgr.lookups == 2


def _overtaken(mgr, moves):
    """A lookup answered by the host it was sent to, with an edit arriving before it ends."""
    def lookup(node):
        mgr.lookups += 1
        asked = mgr.config.host
        if moves:
            _edit(mgr, **moves.pop(0))              # the edit, in the middle of the lookup
        return asked
    mgr._get_node_ip = lookup


def test_a_lookup_the_edit_overtook_is_asked_again_at_the_new_host(logins):
    mgr = _Mgr('203.0.113.66', 'their-own')
    _overtaken(mgr, [{'host': '10.0.0.10', 'pass_': 'typed-for-10.0.0.10'}])

    assert ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')[0] == 0

    assert logins == [('10.0.0.10', 'typed-for-10.0.0.10')]
    assert mgr.lookups == 2
    assert ssh_mod.cached_node_ip(mgr, 'n1') == '10.0.0.10'


def test_a_lookup_overtaken_twice_gives_no_address(logins):
    mgr = _Mgr('203.0.113.66', 'their-own')
    _overtaken(mgr, [{'host': '203.0.113.67'}, {'host': '10.0.0.10', 'pass_': 'typed-for-10.0.0.10'}])

    assert multi_sdn._node_address(mgr, 'n1') is None
    assert ssh_mod._node_ip_cache == {}

    _overtaken(mgr, [{'host': '203.0.113.66'}, {'host': '10.0.0.10'}])
    rc, _out, err = ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    assert rc == 1 and 'cannot resolve' in err
    assert logins == []


def test_a_node_endpoint_is_still_dialled_as_configured_and_not_kept(logins):
    mgr = _Mgr('10.0.0.10', 'pw')
    _edit(mgr, node_endpoints={'n1': {'host': '192.0.2.7'}})
    ssh_mod._pve_node_exec(mgr, 'n1', 'uptime')
    assert logins == [('192.0.2.7', 'pw')] and mgr.lookups == 0
    assert ssh_mod._node_ip_cache == {}


def test_forget_node_ips_drops_one_cluster_only(logins):
    ssh_mod._node_ip_cache.update({('c1', 'n1'): ('a', 1, ()), ('c1', 'n2'): ('b', 1, ()),
                                   ('c2', 'n1'): ('c', 1, ())})
    ssh_mod.forget_node_ips('c1')
    assert list(ssh_mod._node_ip_cache) == [('c2', 'n1')]
