"""The cross-cluster EVPN checks beyond the per-node prerequisites (#1154).

POST /api/multi-sdn/underlay-checks probes from every node to every peer (ping, TCP 179,
UDP 4789, a don't-fragment ping at the size VXLAN needs) and reads the PVE host firewall;
/api/multi-sdn/vnets/<vid>/verify reads the BGP sessions and the VTEPs after the apply and
arms the watch that alerts on a session that goes down; .../runbook writes the span down in
Markdown. The node side is faked at _pve_node_exec and the PVE API at the manager's
_api_get, so the tests see what a route makes of what a node or the API answers.
MK Dec 2026
"""
import json
import shlex
import threading
import types
from datetime import datetime

import pytest

import pegaprox.utils.rbac as rbac
import pegaprox.utils.ssh as sshmod
from pegaprox.api import multi_sdn_checks as chk
from pegaprox.core import ha
from test_ha_core import env, _wire, A, B, C  # noqa: F401  (env is a fixture)

ROUTE = '/api/multi-sdn/underlay-checks'


# --- fakes -----------------------------------------------------------------------------

class _Resp:
    def __init__(self, data, status=200):
        self.status_code = status
        self._data = data
        self.text = json.dumps({'data': data}) if status == 200 else '{"message": "permission denied"}'

    def json(self):
        return {'data': self._data}


def _api(fw=None, fail=()):
    """A fake _api_get for the firewall reads. fw: {path suffix: data}; fail: suffixes that
    answer 403. Unknown paths answer an empty list."""
    fw = dict(fw or {})
    fw.setdefault('cluster/firewall/options', {'enable': 0})

    def _get(url, timeout=10):
        path = url.split('/api2/json/', 1)[1]
        if path in fail:
            return _Resp(None, 403)
        return _Resp(fw.get(path, []))
    return _get


def _mgr(api, cid, nodes, addresses, fw=None, fail=(), connected=True):
    """A member with online nodes `nodes` reached on `addresses` {node: ip}."""
    m = api.make_fake_manager(cid)
    m.nodes = {n: {'status': 'online'} for n in nodes}
    m.config = types.SimpleNamespace(name=cid.upper())
    m.is_connected = connected
    m._get_node_ip = lambda node: addresses.get(node)
    m._api_get = _api(fw, fail)
    m._is_node_blocked = lambda node: (False, 0)
    return api.set_manager(cid, m)


def _targets_of(script):
    lines = script.splitlines()
    start = next(i for i, line in enumerate(lines) if "<<'PEERS'" in line)
    out = []
    for line in lines[start + 1:]:
        if line == 'PEERS':
            break
        if not line.strip():
            continue
        ip, size = line.split()
        out.append((ip, int(size)))
    return out


def _node_side(own, say=None, code=0, cut=0):
    """A fake _pve_node_exec for the underlay script. own: {node: [its addresses]}.
    say(node, ip) -> dict overriding the row of a healthy peer. cut: rows left out at the end
    (with code 124, the time limit)."""
    calls = []

    def _exec(mgr, node, cmd, timeout=600, stdin_data=None, **kw):
        from pegaprox.core import ha
        calls.append({'node': node, 'cmd': cmd, 'script': stdin_data, 'reading': ha.reading_now()})
        mine = own.get(node, [])
        out = [f'self {a}' for a in mine]
        rows = []
        for ip, size in _targets_of(stdin_data):
            if ip in mine:
                out.append(f'skip {ip}')
                continue
            row = {'ping': '1', 'df': '1', 'tcp': 'refused', 'udp': 'refused', 'dev': 'vmbr0',
                   'src': mine[0] if mine else '-', 'mtu': '9000'}
            row.update((say or (lambda n, i: {}))(node, ip) or {})
            rows.append(f't {ip} ' + ' '.join(f'{k}={v}' for k, v in row.items()))
        if cut:
            rows = rows[:-cut]
        return code, '\n'.join(out + rows) + '\n', ''
    _exec.calls = calls
    return _exec


def _admin(api, seed):
    return api.as_user(seed.user('evadmin', role='admin'))


def _items(check):
    return {i['id']: i for i in check['items']}


def _two(api, fw=None):
    _mgr(api, 'ca', ['pve1', 'pve2'], {'pve1': '10.0.0.1', 'pve2': '10.0.0.2'}, fw=fw)
    _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'}, fw=fw)
    return {'pve1': ['10.0.0.1'], 'pve2': ['10.0.0.2'], 'pve3': ['10.1.0.3']}


# --- who may run them -----------------------------------------------------------------

@pytest.mark.parametrize('method,path', [
    ('post', ROUTE), ('post', '/api/multi-sdn/vnets/v1/verify'), ('get', '/api/multi-sdn/vnets/v1/verify'),
    ('delete', '/api/multi-sdn/vnets/v1/verify'), ('get', '/api/multi-sdn/vnets/v1/runbook')])
def test_signed_out_callers_get_401(api, seed, method, path):
    kw = {'json': {'cluster_ids': ['ca']}} if method == 'post' else {}
    assert getattr(api.anon(), method)(path, **kw).status_code == 401


@pytest.mark.parametrize('method,path', [
    ('post', ROUTE), ('post', '/api/multi-sdn/vnets/v1/verify'), ('get', '/api/multi-sdn/vnets/v1/verify'),
    ('delete', '/api/multi-sdn/vnets/v1/verify'), ('get', '/api/multi-sdn/vnets/v1/runbook')])
def test_a_user_without_the_sdn_rights_gets_403(api, seed, method, path):
    c = api.as_user(seed.user('plain', role='user'))
    kw = {'json': {'cluster_ids': ['ca']}} if method == 'post' else {}
    assert getattr(c, method)(path, **kw).status_code == 403


def test_a_viewer_token_of_an_admin_stays_below_the_sdn_rights(api, seed, monkeypatch):
    from pegaprox.utils.auth import create_api_token
    seed.user('tokadmin', role='admin')
    tok = create_api_token('tokadmin', 'ro', role='viewer')['token']
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    h = {'Authorization': f'Bearer {tok}'}
    assert api.anon().post(ROUTE, json={'cluster_ids': ['ca']}, headers=h).status_code == 403
    assert api.anon().get('/api/multi-sdn/vnets/v1/runbook', headers=h).status_code == 403
    assert probe.calls == []


def _confined(api, seed):
    rbac.invalidate_vm_acls_cache()
    seed.tenant('tenant_p', ['ca'])
    u = seed.user('portalops', role='user', tenant_id='tenant_p',
                  permissions=['sdn.manage', 'admin.settings', 'cluster.view'])
    seed.vm_acl('ca', 100, ['portalops'])
    rbac.invalidate_vm_acls_cache()
    return api.as_user(u)


def test_a_caller_confined_to_a_guest_probes_nothing(api, db, seed, monkeypatch):
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    r = _confined(api, seed).post(ROUTE, json={'cluster_ids': ['ca']})
    assert r.status_code == 403 and 'whole cluster' in r.get_data(as_text=True)
    assert probe.calls == []


def test_a_cluster_of_another_tenant_is_refused(api, db, seed, monkeypatch):
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    seed.tenant('tenant_x', ['cx'])
    u = seed.user('otherops', role='user', tenant_id='tenant_x',
                  permissions=['sdn.manage', 'admin.settings', 'cluster.view'])
    r = api.as_user(u).post(ROUTE, json={'cluster_ids': ['ca', 'cb']})
    assert r.status_code == 403
    assert probe.calls == []


def test_an_unconfined_operator_of_the_tenant_runs_them(api, db, seed, monkeypatch):
    seed.tenant('tenant_o', ['ca'])
    u = seed.user('ops', role='user', tenant_id='tenant_o',
                  permissions=['sdn.manage', 'admin.settings', 'cluster.view'])
    _mgr(api, 'ca', ['pve1', 'pve2'], {'pve1': '10.0.0.1', 'pve2': '10.0.0.2'})
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side({'pve1': ['10.0.0.1'], 'pve2': ['10.0.0.2']}))
    r = api.as_user(u).post(ROUTE, json={'cluster_ids': ['ca']})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['summary']['nodes_checked'] == 2


@pytest.mark.parametrize('payload,word', [
    ({}, 'cluster_ids'),
    ({'cluster_ids': ['c%d' % i for i in range(51)]}, 'cluster_ids'),
    ({'cluster_ids': ['ca'], 'peers': '10.0.0.1, not-an-ip'}, 'peer'),
    ({'cluster_ids': ['ca'], 'peers': '127.0.0.1'}, 'peer'),
    # link-local, the cloud metadata address among them, is never a peer
    ({'cluster_ids': ['ca'], 'peers': '10.0.0.1, 169.254.169.254'}, 'peer'),
    ({'cluster_ids': ['ca'], 'peers': ['fe80::1']}, 'peer'),
    ({'cluster_ids': ['ca'], 'peers': {'a': 1}}, 'peers'),
    ({'cluster_ids': ['ca'], 'peers': ['10.0.%d.%d' % (i // 250, i % 250 + 1) for i in range(257)]}, 'peers'),
    ({'cluster_ids': ['ca'], 'vnet_mtu': 9000000}, 'vnet_mtu'),
    ({'cluster_ids': ['ca'], 'vnet_mtu': 'big'}, 'vnet_mtu'),
])
def test_malformed_bodies_are_400(api, seed, payload, word):
    r = _admin(api, seed).post(ROUTE, json=payload)
    assert r.status_code == 400
    assert word in r.get_json()['error']


# --- the underlay -----------------------------------------------------------------------

def test_without_peers_every_node_probes_the_other_nodes(api, db, seed, monkeypatch):
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    r = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']})
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body['source'] == 'node_addresses'
    assert sorted(t['ip'] for t in body['targets']) == ['10.0.0.1', '10.0.0.2', '10.1.0.3']
    assert {t['ip']: t['label'] for t in body['targets']}['10.1.0.3'] == 'CB/pve3'
    assert body['summary'] == {'nodes_checked': 3, 'nodes_ok': 3, 'nodes_with_issues': 0}
    for check in body['checks']:
        items = _items(check)
        assert [i['id'] for i in check['items']] == ['reach', 'bgp_port', 'vxlan_port', 'mtu', 'firewall']
        assert all(i['status'] == 'ok' for i in check['items']), check
        assert '2 of 2 peers answer' in items['reach']['detail']
        assert check['problems'] == []
    # one SSH command per node, run with bash under a time limit, as a read
    assert sorted(c['node'] for c in probe.calls) == ['pve1', 'pve2', 'pve3']
    assert all(c['cmd'] == 'timeout 55 bash -s' and c['reading'] for c in probe.calls)
    # the node's own address goes along and is skipped there, so 3 targets reach every node
    assert all(len(_targets_of(c['script'])) == 3 for c in probe.calls)


def test_the_dont_fragment_ping_carries_a_full_vnet_frame():
    script = chk.underlay_script(['10.0.0.2', 'fd00::2'], 1500)
    # 1500 + 50 VXLAN over IPv4 makes 1550, less 28 for IP and ICMP; 1500 + 70 - 48 over IPv6
    assert _targets_of(script) == [('10.0.0.2', 1522), ('fd00::2', 1522)]
    assert 'export LC_ALL=C' in script and '-M do -s "$size"' in script
    assert '/dev/tcp/$0/179' in script and 'PeerPort => 4789' in script
    assert 'xargs -r -n 2 -P 32' in script
    # nothing of the caller reaches the script except the checked addresses
    assert _targets_of(chk.underlay_script(['10.0.0.2; rm -rf /'], 1500)) == []


def test_given_peers_are_the_targets_and_a_node_skips_its_own(api, db, seed, monkeypatch):
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    r = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb'], 'peers': '10.0.0.1,10.1.0.3'})
    body = r.get_json()
    assert body['source'] == 'peers'
    assert [t['ip'] for t in body['targets']] == ['10.0.0.1', '10.1.0.3']
    checks = {c['node']: c for c in body['checks']}
    assert checks['pve1']['self'] == ['10.0.0.1']
    assert '1 of 1 peers answer' in _items(checks['pve1'])['reach']['detail']
    assert '2 of 2 peers answer' in _items(checks['pve2'])['reach']['detail']


def test_a_peer_without_ping_answer_fails_reachability(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        own, lambda n, ip: {'ping': '0', 'df': '-'} if ip == '10.1.0.3' else {}))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    pve1 = _items(next(c for c in body['checks'] if c['node'] == 'pve1'))
    assert pve1['reach']['status'] == 'fail'
    assert 'CB/pve3 (10.1.0.3)' in pve1['reach']['detail']
    assert pve1['reach']['fix_hint']
    # not tested is not passed: the MTU toward a silent peer is unknown, the rest carried
    assert pve1['mtu']['status'] == 'warn'


def test_tcp_179_dropped_on_the_way_fails_and_refused_passes(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        own, lambda n, ip: {'tcp': 'timeout'} if (n, ip) == ('pve1', '10.1.0.3') else {}))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    checks = {c['node']: _items(c) for c in body['checks']}
    assert checks['pve1']['bgp_port']['status'] == 'fail'
    assert 'dropped on the way' in checks['pve1']['bgp_port']['detail']
    assert 'TCP 179' in checks['pve1']['bgp_port']['fix_hint']
    assert checks['pve2']['bgp_port']['status'] == 'ok'
    assert 'refuse (nothing listens yet' in checks['pve2']['bgp_port']['detail']
    # the peer row of the failure goes along, the clean ones do not
    rows = next(c for c in body['checks'] if c['node'] == 'pve1')['problems']
    assert [(r['ip'], r['tcp']) for r in rows] == [('10.1.0.3', 'timeout')]


def test_udp_4789_silence_is_a_warning_not_a_pass(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        own, lambda n, ip: {'udp': 'silent'} if ip == '10.1.0.3' else {}))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    vx = _items(next(c for c in body['checks'] if c['node'] == 'pve1'))['vxlan_port']
    assert vx['status'] == 'warn'
    assert 'UDP 4789' in vx['detail'] and vx['fix_hint']
    # silence does not tell the way out from the way back: neither is said to be the one
    assert 'ICMP answer may not come back' in vx['detail']
    assert 'ICMP back from them' in vx['fix_hint'] and 'answers nothing drops it' not in vx['fix_hint']


def test_a_1500_underlay_cannot_carry_a_1500_vnet(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        own, lambda n, ip: {'mtu': '1500', 'df': '0'}))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb'], 'vnet_mtu': 1500}).get_json()
    mtu = _items(body['checks'][0])['mtu']
    assert mtu['status'] == 'fail'
    assert mtu['detail'].startswith('the interface toward')
    assert 'vmbr0 (1500)' in mtu['detail']
    assert '1550' in mtu['fix_hint'] and 'keep the vNet at 1450' in mtu['fix_hint']
    assert body['vnet_mtu'] == 1500


def test_a_path_that_fragments_fails_even_on_a_jumbo_interface(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        own, lambda n, ip: {'df': '0'} if ip == '10.1.0.3' else {}))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    mtu = _items(next(c for c in body['checks'] if c['node'] == 'pve1'))['mtu']
    assert mtu['status'] == 'fail'
    assert 'does not carry 1550 bytes unfragmented' in mtu['detail']


def test_a_1450_vnet_fits_a_1500_underlay(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(own, lambda n, ip: {'mtu': '1500'}))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb'], 'vnet_mtu': 1450}).get_json()
    assert all(_items(c)['mtu']['status'] == 'ok' for c in body['checks'])
    assert _items(body['checks'][0])['mtu']['label'] == 'Underlay MTU for a vNet MTU of 1450'


def test_a_node_cut_off_by_its_time_limit_passes_nothing_it_did_not_probe(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(own, code=124, cut=1))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    items = _items(next(c for c in body['checks'] if c['node'] == 'pve1'))
    for key in ('reach', 'bgp_port', 'vxlan_port', 'mtu'):
        assert items[key]['status'] == 'warn', (key, items[key])
        assert 'not probed before the time limit' in items[key]['detail']
    assert body['summary']['nodes_ok'] == 3   # warnings, as the prerequisite summary counts


def test_an_unreachable_node_is_unknown_but_its_firewall_is_still_read(api, db, seed, monkeypatch):
    _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', lambda *a, **k: (1, '', 'SSH connect timeout'))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    for check in body['checks']:
        items = _items(check)
        assert all(items[k]['status'] == 'unknown' for k in ('reach', 'bgp_port', 'vxlan_port', 'mtu'))
        assert 'SSH connect timeout' in items['reach']['detail']
        assert items['firewall']['status'] == 'ok'   # the datacenter firewall is off
    assert body['summary']['nodes_ok'] == 0


def test_an_offline_node_is_listed_without_an_ssh_call(api, db, seed, monkeypatch):
    m = _mgr(api, 'ca', ['pve1'], {'pve1': '10.0.0.1'})
    m.nodes = {'pve1': {'status': 'online'}, 'pve2': {'status': 'offline'}}
    probe = _node_side({'pve1': ['10.0.0.1']})
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca'], 'peers': '10.0.0.9'}).get_json()
    assert [c['node'] for c in probe.calls] == ['pve1']
    off = next(c for c in body['checks'] if c['node'] == 'pve2')
    assert all(i['status'] == 'unknown' and i['detail'] == 'node offline' for i in off['items'])


def test_unknown_and_offline_members_land_in_errors(api, db, seed, monkeypatch):
    _mgr(api, 'coff', ['pve1'], {'pve1': '10.0.0.1'}, connected=False)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side({}))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ghost', 'coff']}).get_json()
    assert {e['cluster_id']: e['reason'] for e in body['errors']} == {'ghost': 'not_found', 'coff': 'offline'}


def test_the_nodes_fan_out_through_run_per_node_with_a_deadline(api, db, seed, monkeypatch):
    own = _two(api)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(own))
    seen = []
    real = chk.run_per_node

    def _spy(tasks, max_concurrent=8, timeout=120, whole=False):
        seen.append((sorted(tasks), max_concurrent, whole))
        return real(tasks, max_concurrent=max_concurrent, timeout=timeout, whole=whole)
    monkeypatch.setattr(chk, 'run_per_node', _spy)
    _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']})
    assert (['ca', 'cb'], 8, True) in seen
    assert (['pve1', 'pve2'], 8, True) in seen
    assert all(whole for _t, _m, whole in seen)


# --- MK Dec 2026 - 200 nodes, a node without an address, the time left -----------------

def _big(api, count, cid='cbig'):
    nodes = [f'n{i:03d}' for i in range(count)]
    addrs = {n: f'10.5.{i // 250}.{i % 250 + 1}' for i, n in enumerate(nodes)}
    _mgr(api, cid, nodes, addrs)
    return addrs


def test_a_big_cluster_reads_more_nodes_side_by_side_within_a_cap():
    assert chk._parallel(2) == 8 and chk._parallel(40) == 8
    assert chk._parallel(60) == 12 and chk._parallel(200) == 40
    assert chk._parallel(1000) == 40
    # the node budget covers its SSH command (script limit and the 10 s after it) and the
    # firewall reads beside it
    assert chk._NODE_BUDGET >= chk._SCRIPT_LIMIT + 10 and chk._NODE_BUDGET >= 2 * 10


def test_two_hundred_nodes_share_the_pairs_and_every_pair_is_probed_once(api, db, seed, monkeypatch):
    monkeypatch.setattr(sshmod, '_node_ip_cache', {})
    addrs = _big(api, 200)
    probe = _node_side({n: [a] for n, a in addrs.items()})
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    seen = []
    real = chk.run_per_node

    def _spy(tasks, max_concurrent=8, timeout=120, whole=False):
        seen.append((len(tasks), max_concurrent))
        return real(tasks, max_concurrent=max_concurrent, timeout=timeout, whole=whole)
    monkeypatch.setattr(chk, 'run_per_node', _spy)
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['cbig']}).get_json()

    assert body['summary'] == {'nodes_checked': 200, 'nodes_ok': 200, 'nodes_with_issues': 0}
    # the address lookup and the probes go 40 nodes at a time: five rounds, not 25
    assert seen.count((200, 40)) == 2
    pairs = {}
    for c in probe.calls:
        mine = addrs[c['node']]
        got = [ip for ip, _size in _targets_of(c['script'])]
        assert mine not in got and 99 <= len(got) <= 100
        # about three rounds of probes on the node: 99 or 100 peers, 33 or 34 side by side
        assert f'xargs -r -n 2 -P {-(-len(got) // 3)}' in c['script']
        for ip in got:
            key = frozenset((mine, ip))
            pairs[key] = pairs.get(key, 0) + 1
    assert len(pairs) == 200 * 199 // 2 and set(pairs.values()) == {1}
    assert body['coverage'] == {'shared': True, 'planned': 19900, 'probed': 19900, 'not_probed': 0,
                                'no_address': [], 'over_limit': []}
    reach = _items(body['checks'][0])['reach']
    assert reach['status'] == 'ok'
    assert 'the pairs are shared: this node probes 100 of the 199 other nodes' in reach['detail']


def test_up_to_64_targets_every_node_probes_every_other_both_ways():
    probers = [(('c', f'n{i}'), f'10.0.0.{i + 1}') for i in range(64)]
    plan, shared = chk.plan_targets(probers, [own for _k, own in probers])
    assert shared == {} and all(len(t) == 64 for t in plan.values())
    # a peer that is no node's address is probed by every node, a node outside the ring
    # probes every target
    probers = [(('c', f'n{i}'), f'10.0.0.{i + 1}') for i in range(70)] + [(('c', 'lone'), None)]
    targets = [own for _k, own in probers if own] + ['10.9.9.9']
    plan, shared = chk.plan_targets(probers, targets)
    assert all('10.9.9.9' in t for t in plan.values())
    assert plan[('c', 'lone')] == targets and ('c', 'lone') not in shared


def test_a_node_that_was_not_read_leaves_its_share_counted_as_not_probed(api, db, seed, monkeypatch):
    monkeypatch.setattr(sshmod, '_node_ip_cache', {})
    addrs = _big(api, 70)
    probe = _node_side({n: [a] for n, a in addrs.items()})

    def _exec(mgr, node, *a, **k):
        if node == 'n005':
            return 1, '', 'SSH connect timeout'
        return probe(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['cbig']}).get_json()
    lost = next(c for c in body['checks'] if c['node'] == 'n005')
    assert lost['planned'] == 35 and lost['probed'] == 0
    assert all(i['status'] == 'unknown' for i in lost['items'][:4])
    assert body['coverage']['planned'] == 70 * 69 // 2
    assert body['coverage']['not_probed'] == 35


def test_an_online_node_without_an_address_is_a_warning_and_nobody_passes_over_it(api, db, seed, monkeypatch):
    monkeypatch.setattr(sshmod, '_node_ip_cache', {})
    _mgr(api, 'ca', ['pve1', 'pve2'], {'pve1': '10.0.0.1'})
    _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'})
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        {'pve1': ['10.0.0.1'], 'pve2': ['10.0.0.2'], 'pve3': ['10.1.0.3']}))
    c = _admin(api, seed)
    body = c.post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    checks = {x['node']: x for x in body['checks']}
    addr = _items(checks['pve2'])['address']
    assert addr['status'] == 'warn' and addr['detail'].startswith('not probed:') and addr['fix_hint']
    for node in ('pve1', 'pve3'):
        items = _items(checks[node])
        assert 'address' not in items
        for key in ('reach', 'bgp_port', 'vxlan_port', 'mtu'):
            assert items[key]['status'] == 'warn', (node, key, items[key])
            assert '1 node not probed: no address (CA/pve2)' in items[key]['detail']
    assert body['coverage']['no_address'] == ['CA/pve2']
    # the runbook of a span on these clusters says so too
    _span(db)
    md = c.get('/api/multi-sdn/vnets/sp1/runbook').get_data(as_text=True)
    assert 'no address for CA/pve2, so nobody probed it' in md

    # with the peers entered the targets do not hang on the addresses: no such warning
    body = c.post(ROUTE, json={'cluster_ids': ['ca', 'cb'], 'peers': '10.0.0.1,10.0.0.2,10.1.0.3'}).get_json()
    assert body['coverage']['no_address'] == []
    assert all('address' not in _items(x) for x in body['checks'])


def test_a_node_late_in_the_queue_gets_the_time_that_is_left(api, db, seed, monkeypatch):
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    monkeypatch.setattr(chk, '_DEADLINE', 40)
    _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']})
    limits = [int(c['cmd'].split()[1]) for c in probe.calls]
    # 40 s less the 12 the SSH call needs around the script, less what is gone already
    assert len(limits) == 3 and all(22 <= x <= 28 for x in limits), limits


def test_a_node_with_too_little_time_left_is_not_started_and_says_so(api, db, seed, monkeypatch):
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    monkeypatch.setattr(chk, '_DEADLINE', 15)
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    assert probe.calls == []
    for check in body['checks']:
        items = _items(check)
        assert all(items[k]['status'] == 'unknown' for k in ('reach', 'bgp_port', 'vxlan_port', 'mtu'))
        assert items['reach']['detail'].startswith('not probed: the time of the check ran out')
        assert items['firewall']['status'] == 'ok'   # read beside it all the same
    assert body['coverage']['probed'] == 0 and body['coverage']['not_probed'] == 6


# --- the PVE host firewall --------------------------------------------------------------

def _fw_on(rules=(), host=(), policy='DROP', groups=None, node_enable=None):
    fw = {'cluster/firewall/options': {'enable': 1, 'policy_in': policy},
          'cluster/firewall/rules': list(rules)}
    for n in ('pve1', 'pve2', 'pve3'):
        fw[f'nodes/{n}/firewall/options'] = {} if node_enable is None else {'enable': node_enable}
        fw[f'nodes/{n}/firewall/rules'] = list(host)
    for name, g in (groups or {}).items():
        fw[f'cluster/firewall/groups/{name}'] = g
    return fw


def _firewall(api, seed, monkeypatch, fw, fail=()):
    own = {'pve1': ['10.0.0.1'], 'pve2': ['10.0.0.2']}
    _mgr(api, 'ca', ['pve1', 'pve2'], {'pve1': '10.0.0.1', 'pve2': '10.0.0.2'}, fw=fw, fail=fail)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(own))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca']}).get_json()
    return _items(body['checks'][0])['firewall']


def _rule(pos, action, proto=None, dport=None, **kw):
    r = {'pos': pos, 'type': 'in', 'action': action, 'enable': 1}
    if proto:
        r['proto'] = proto
    if dport:
        r['dport'] = dport
    r.update(kw)
    return r


def test_a_firewall_with_drop_policy_and_no_rule_drops_bgp_and_vxlan(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on())
    assert item['status'] == 'fail'
    assert 'no rule accepts TCP 179 and the input policy is DROP' in item['detail']
    assert 'no rule accepts UDP 4789' in item['detail']
    assert 'BGP macro' in item['fix_hint']


def test_accept_rules_for_both_ports_pass(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on([
        _rule(0, 'ACCEPT', macro='BGP'), _rule(1, 'ACCEPT', 'udp', '4789')]))
    assert item['status'] == 'ok', item
    assert 'datacenter rule 0 accepts TCP 179' in item['detail']


def test_a_drop_rule_before_the_accept_wins(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on([
        _rule(0, 'DROP', 'tcp', '100:200'), _rule(1, 'ACCEPT', 'tcp', '179'), _rule(2, 'ACCEPT', 'udp', '4789')]))
    assert item['status'] == 'fail'
    assert 'datacenter rule 0 drops TCP 179' in item['detail']


def test_host_rules_come_before_the_datacenter_rules(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on(
        rules=[_rule(0, 'DROP', 'tcp', '179')],
        host=[_rule(0, 'ACCEPT', 'tcp', '179'), _rule(1, 'ACCEPT', 'udp', '4789')]))
    assert item['status'] == 'ok', item
    assert 'host rule 0 accepts TCP 179' in item['detail']


def test_a_source_that_covers_every_peer_matches_and_one_that_misses_them_does_not(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on([
        _rule(0, 'ACCEPT', 'tcp', '179', source='10.0.0.0/24'),
        _rule(1, 'ACCEPT', 'udp', '4789', source='192.168.0.0/16')]))
    assert item['status'] == 'fail'
    assert 'accepts TCP 179' in item['detail'] and 'no rule accepts UDP 4789' in item['detail']


def test_a_rule_bound_to_an_interface_or_ip_set_is_a_warning(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on([
        _rule(0, 'ACCEPT', 'tcp', '179', iface='vmbr1'), _rule(1, 'ACCEPT', 'udp', '4789', source='+underlay')]))
    assert item['status'] == 'warn'
    assert 'may accept TCP 179' in item['detail']


def test_security_groups_are_read_in_place(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on(
        [{'pos': 0, 'type': 'group', 'action': 'evpn', 'enable': 1}],
        groups={'evpn': [_rule(0, 'ACCEPT', 'tcp', 'bgp'), _rule(1, 'ACCEPT', 'udp', '4789')]}))
    assert item['status'] == 'ok', item
    assert 'group evpn rule 0' in item['detail']


def test_a_group_that_cannot_be_read_is_not_a_drop(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on(
        [{'pos': 0, 'type': 'group', 'action': 'evpn', 'enable': 1}]), fail=('cluster/firewall/groups/evpn',))
    assert item['status'] == 'warn'


def test_a_disabled_rule_does_not_count(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on([
        _rule(0, 'ACCEPT', 'tcp', '179', enable=0), _rule(1, 'ACCEPT', 'udp', '4789')]))
    assert item['status'] == 'fail'


def test_the_host_firewall_of_the_node_off_passes(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on(node_enable=0))
    assert item['status'] == 'ok' and 'host firewall of this node is off' in item['detail']


def test_an_unreadable_firewall_is_unknown(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on(), fail=('cluster/firewall/rules',))
    assert item['status'] == 'unknown'
    assert 'datacenter firewall rules' in item['detail']


def test_the_firewall_is_read_beside_the_ssh_command_not_before_it(api, db, seed, monkeypatch):
    # MK Dec 2026 - one after the other, slow firewall reads and a long script took the node
    # past its budget. Each side here waits for the other to have started: in turn, the
    # first one waits in vain
    from gevent.event import Event
    fw = _fw_on([_rule(0, 'ACCEPT', macro='BGP'), _rule(1, 'ACCEPT', 'udp', '4789')])
    m = _mgr(api, 'ca', ['pve1'], {'pve1': '10.0.0.1'}, fw=fw)
    ssh_on, fw_on = Event(), Event()
    waited = {}
    plain = m._api_get

    def _get(url, timeout=10):
        if url.endswith('/nodes/pve1/firewall/options'):
            fw_on.set()
            waited['firewall'] = ssh_on.wait(2)
        return plain(url, timeout)
    m._api_get = _get
    probe = _node_side({'pve1': ['10.0.0.1']})

    def _exec(*a, **k):
        ssh_on.set()
        waited['ssh'] = fw_on.wait(2)
        return probe(*a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca'], 'peers': '10.0.0.9'}).get_json()
    assert waited == {'firewall': True, 'ssh': True}
    items = _items(body['checks'][0])
    assert items['firewall']['status'] == 'ok' and items['reach']['status'] == 'ok'


def test_security_groups_are_read_side_by_side_within_their_share(api, db, seed, monkeypatch):
    seen = []
    real = chk.run_per_node

    def _spy(tasks, max_concurrent=8, timeout=120, whole=False):
        seen.append((sorted(tasks), max_concurrent, timeout, whole))
        return real(tasks, max_concurrent=max_concurrent, timeout=timeout, whole=whole)
    monkeypatch.setattr(chk, 'run_per_node', _spy)
    rules = [{'pos': i, 'type': 'group', 'action': f'g{i:02d}', 'enable': 1} for i in range(40)]
    item = _firewall(api, seed, monkeypatch, _fw_on(rules, groups={'g00': [
        _rule(0, 'ACCEPT', 'tcp', 'bgp'), _rule(1, 'ACCEPT', 'udp', '4789')]}))
    assert item['status'] == 'ok', item
    groups = [s for s in seen if s[0] and s[0][0] == 'g00']
    assert len(groups) == 1
    names, most, timeout, whole = groups[0]
    assert len(names) == 32 and most == 8 and whole and timeout <= 20


# --- after the apply --------------------------------------------------------------------

def _summary(peers):
    return json.dumps({'routerId': '10.0.0.1', 'as': 65000, 'peers': {
        p: {'remoteAs': 65000, 'state': st, 'pfxRcd': pfx} for p, (st, pfx) in peers.items()}})


def _vni(vtep, remote, vni=10010):
    return json.dumps({'vni': vni, 'type': 'L2', 'vtepIp': vtep, 'numRemoteVteps': len(remote),
                       'remoteVteps': [{'ip': r, 'flood': 'HER'} for r in remote]})


def _verify_side(per_node):
    """per_node: {node: (own addresses, bgp text, vni text)} or {node: (code, err)}."""
    calls = []

    def _exec(mgr, node, cmd, timeout=600, stdin_data=None, **kw):
        from pegaprox.core import ha
        calls.append({'node': node, 'script': stdin_data, 'reading': ha.reading_now()})
        got = per_node.get(node)
        if got is None or len(got) == 2:
            code, err = got or (1, 'no fake')
            return code, '', err
        own, bgp, vni = got
        return 0, '\n'.join(['@@ addr'] + own + ['@@ bgp', bgp, '@@ vni', vni, '@@ end']) + '\n', ''
    _exec.calls = calls
    return _exec


PEERS = ['10.0.0.1', '10.1.0.3']


def _span(db, vid='sp1', members=('ca', 'cb'), peers=PEERS, alias='prod | west'):
    now = datetime.now().isoformat()
    defn = {'name': 'evpn1', 'zone': 'z1', 'controller': 'ctl', 'alias': alias, 'vni': 10010, 'asn': 65000,
            'vrf_vxlan': 10010, 'peers': list(peers), 'subnets': [{'cidr': '10.9.0.0/24', 'gateway': '10.9.0.1'}],
            'member_clusters': list(members)}
    pcs = {c: {'status': 'applied', 'created': ['controller', 'zone', 'vnet']} for c in members}
    db.execute(
        'INSERT INTO multi_cluster_vnets (id,name,alias,zone,vni,asn,vrf_vxlan,controller,peers,member_clusters,'
        'subnets,desired_state,per_cluster_status,status,enabled,created_by,created_at,updated_at) '
        'VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?)',
        (vid, 'evpn1', alias, 'z1', 10010, 65000, 10010, 'ctl', ','.join(peers), json.dumps(list(members)),
         json.dumps(defn['subnets']), json.dumps(defn), json.dumps(pcs), 'applied', 'evadmin', now, now))


def _members(api):
    _mgr(api, 'ca', ['pve1'], {'pve1': '10.0.0.1'})
    _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'})


def _healthy():
    return {'pve1': (['10.0.0.1', '10.9.0.1'], _summary({'10.1.0.3': ('Established', 7)}), _vni('10.0.0.1', ['10.1.0.3'])),
            'pve3': (['10.1.0.3', '10.9.0.1'], _summary({'10.0.0.1': ('Established', 5)}), _vni('10.1.0.3', ['10.0.0.1']))}


def _audits(db, action):
    return [r['details'] for r in db.query('SELECT details FROM audit_log WHERE action = ?', (action,))]


def test_verify_reads_sessions_and_vteps_and_arms_the_watch(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    side = _verify_side(_healthy())
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    r = _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify')
    assert r.status_code == 200, r.get_data(as_text=True)
    body = r.get_json()
    assert body['status'] == 'ok'
    assert body['summary'] == {'nodes': 2, 'nodes_ok': 2, 'sessions': 2, 'established': 2}
    pve1 = body['clusters'][0]['nodes'][0]
    assert _items(pve1)['bgp']['detail'] == '1 of 1 established, 7 EVPN routes received'
    assert pve1['sessions'][0]['label'] == 'CB/pve3'
    assert 'local VTEP 10.0.0.1, 1 remote VTEPs learned' in _items(pve1)['vni']['detail']
    assert body['watch']['by'] == 'evadmin' and body['checked_by'] == 'evadmin'
    assert chk.watch_of('sp1')['by'] == 'evadmin'
    assert len(_audits(db, 'multi_sdn.vnet_watch_on')) == 1
    # read-only: vtysh show commands of the span's VNI, in ha.reading()
    assert all(c['reading'] for c in side.calls)
    assert "show evpn vni 10010 json" in side.calls[0]['script']
    assert 'show bgp l2vpn evpn summary json' in side.calls[0]['script']
    # the GET hands back what was kept
    again = _admin(api, seed).get('/api/multi-sdn/vnets/sp1/verify').get_json()
    assert again['status'] == 'ok' and again['checked_at']


def test_a_session_that_is_not_established_fails(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    nodes = _healthy()
    nodes['pve1'] = (['10.0.0.1'], _summary({'10.1.0.3': ('Active', 0)}), _vni('10.0.0.1', []))
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    body = _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify').get_json()
    pve1 = _items(body['clusters'][0]['nodes'][0])
    assert body['status'] == 'issues'
    assert pve1['bgp']['status'] == 'fail'
    assert 'CB/pve3 10.1.0.3 is Active' in pve1['bgp']['detail']
    assert pve1['vni']['status'] == 'fail' and 'none from the other nodes' in pve1['vni']['detail']


def test_a_peer_not_configured_on_a_node_fails(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    nodes = _healthy()
    nodes['pve1'] = (['10.0.0.1'], _summary({}), _vni('10.0.0.1', ['10.1.0.3']))
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    body = _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify').get_json()
    bgp = _items(body['clusters'][0]['nodes'][0])['bgp']
    assert bgp['status'] == 'fail' and 'not configured' in bgp['detail']


def test_no_vtep_from_another_member_fails_by_name(api, db, seed, monkeypatch):
    _members(api)
    _mgr(api, 'cc', ['pve5'], {'pve5': '10.2.0.5'})
    _span(db, members=('ca', 'cb', 'cc'), peers=['10.0.0.1', '10.1.0.3', '10.2.0.5'])
    nodes = _healthy()
    nodes['pve1'] = (['10.0.0.1'], _summary({'10.1.0.3': ('Established', 3), '10.2.0.5': ('Established', 0)}),
                     _vni('10.0.0.1', ['10.1.0.3']))
    nodes['pve5'] = (['10.2.0.5'], _summary({'10.0.0.1': ('Established', 1), '10.1.0.3': ('Established', 1)}),
                     _vni('10.2.0.5', ['10.0.0.1', '10.1.0.3']))
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    body = _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify').get_json()
    vni = _items(body['clusters'][0]['nodes'][0])['vni']
    assert vni['status'] == 'fail' and 'none from CC' in vni['detail']


def test_a_vni_missing_on_a_node_fails(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    nodes = _healthy()
    nodes['pve3'] = (['10.1.0.3'], _summary({'10.0.0.1': ('Established', 5)}), '{}')
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    body = _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify').get_json()
    vni = _items(body['clusters'][1]['nodes'][0])['vni']
    assert vni['status'] == 'fail' and vni['detail'] == 'VNI 10010 is not on this node'


def test_a_node_without_frr_is_unknown_not_healthy(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    nodes = _healthy()
    nodes['pve3'] = (['10.1.0.3'], 'bash: line 3: vtysh: command not found',
                     'bash: line 4: vtysh: command not found')
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    body = _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify').get_json()
    pve3 = body['clusters'][1]['nodes'][0]
    assert pve3['status'] == 'unknown'
    assert _items(pve3)['bgp']['detail'] == 'vtysh is not installed (FRR is missing)'
    assert body['status'] == 'unknown'


def test_verify_without_watch_arms_nothing(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    body = _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify', json={'watch': False}).get_json()
    assert body['watch'] is None and chk.watch_of('sp1') is None
    assert _audits(db, 'multi_sdn.vnet_watch_on') == []


def test_stopping_the_watch_is_audited_and_keeps_the_result(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    c = _admin(api, seed)
    c.post('/api/multi-sdn/vnets/sp1/verify')
    r = c.delete('/api/multi-sdn/vnets/sp1/verify')
    assert r.status_code == 200
    assert r.get_json()['watch'] is None and r.get_json()['status'] == 'ok'
    assert chk.watch_of('sp1') is None
    assert len(_audits(db, 'multi_sdn.vnet_watch_off')) == 1


def test_verify_of_an_unknown_span_is_404(api, seed):
    c = _admin(api, seed)
    assert c.post('/api/multi-sdn/vnets/nope/verify').status_code == 404
    assert c.get('/api/multi-sdn/vnets/nope/verify').status_code == 404
    assert c.delete('/api/multi-sdn/vnets/nope/verify').status_code == 404
    assert c.get('/api/multi-sdn/vnets/nope/runbook').status_code == 404


def test_a_confined_caller_neither_verifies_nor_reads_the_span(api, db, seed, monkeypatch):
    _members(api)
    _span(db, members=('ca',), peers=['10.0.0.1'])
    side = _verify_side(_healthy())
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _confined(api, seed)
    assert c.post('/api/multi-sdn/vnets/sp1/verify').status_code == 403
    assert c.delete('/api/multi-sdn/vnets/sp1/verify').status_code == 403
    # a read does not tell the span exists
    assert c.get('/api/multi-sdn/vnets/sp1/verify').status_code == 404
    assert c.get('/api/multi-sdn/vnets/sp1/runbook').status_code == 404
    assert side.calls == [] and chk.watch_of('sp1') is None


def test_a_member_of_another_tenant_keeps_the_span_out_of_reach(api, db, seed, monkeypatch):
    _members(api)
    _span(db)   # members ca and cb
    seed.tenant('tenant_a', ['ca'])
    u = seed.user('halfops', role='user', tenant_id='tenant_a',
                  permissions=['sdn.manage', 'admin.settings', 'cluster.view'])
    side = _verify_side(_healthy())
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = api.as_user(u)
    assert c.post('/api/multi-sdn/vnets/sp1/verify').status_code == 403
    assert c.get('/api/multi-sdn/vnets/sp1/runbook').status_code == 404
    assert side.calls == []


# --- the watch --------------------------------------------------------------------------

@pytest.fixture
def alerts(monkeypatch):
    import pegaprox.globals as ppglobals
    import pegaprox.utils.webhooks as webhooks
    got = {'hook': [], 'channels': []}
    monkeypatch.setattr(ppglobals, '_notification_handlers', [got['hook'].append])
    monkeypatch.setattr(webhooks, 'send_to_channels', lambda alert, channel_ids=None: got['channels'].append(alert))
    return got


def test_a_session_that_goes_down_later_raises_one_alert(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify')

    nodes['pve1'] = (['10.0.0.1'], _summary({'10.1.0.3': ('Connect', 0)}), _vni('10.0.0.1', []))
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1 and alerts['channels'] == alerts['hook']
    alert = alerts['hook'][0]
    assert alert['alert_name'] == 'Cross-cluster EVPN peer down'
    assert alert['cluster_id'] == 'ca' and alert['metric'] == 'multi_sdn_bgp_peer'
    assert '1 BGP session(s) that were established are not any more, on pve1 (1)' in alert['message']

    # still down: no second alert
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1


def test_a_node_that_could_not_be_read_raises_nothing_and_keeps_its_baseline(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify')

    nodes['pve1'] = (1, 'SSH connect timeout')
    with api.app.app_context():
        chk._watch_once()
    assert alerts['hook'] == []

    # read again, the session down: what was up before the gap counts
    nodes['pve1'] = (['10.0.0.1'], _summary({'10.1.0.3': ('Idle', 0)}), _vni('10.0.0.1', []))
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1 and 'on pve1 (1)' in alerts['hook'][0]['message']


def test_a_span_that_is_gone_is_no_longer_watched(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    side = _verify_side(_healthy())
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    _admin(api, seed).post('/api/multi-sdn/vnets/sp1/verify')
    db.execute('DELETE FROM multi_cluster_vnets WHERE id = ?', ('sp1',))
    before = len(side.calls)
    with api.app.app_context():
        chk._watch_once()
    assert chk.watch_of('sp1') is None and len(side.calls) == before


def test_a_span_never_verified_is_not_watched(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    side = _verify_side(_healthy())
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    with api.app.app_context():
        chk._watch_once()
    assert side.calls == []


# MK Dec 2026 - a Verify click between two watch passes moved the baseline past a drop, and
# the next pass had nothing to alert

def test_a_verify_of_a_watched_span_raises_the_alert_for_a_drop_it_finds(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    c = _admin(api, seed)
    c.post('/api/multi-sdn/vnets/sp1/verify')
    assert alerts['hook'] == []

    nodes['pve1'] = (['10.0.0.1'], _summary({'10.1.0.3': ('Connect', 0)}), _vni('10.0.0.1', []))
    body = c.post('/api/multi-sdn/vnets/sp1/verify').get_json()
    assert body['status'] == 'issues'
    assert len(alerts['hook']) == 1 and alerts['channels'] == alerts['hook']
    assert alerts['hook'][0]['alert_name'] == 'Cross-cluster EVPN peer down'
    assert 'on pve1 (1)' in alerts['hook'][0]['message']

    # the pass after it has nothing new; up again and down again is a new edge
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1
    nodes['pve1'] = _healthy()['pve1']
    with api.app.app_context():
        chk._watch_once()
    nodes['pve1'] = (['10.0.0.1'], _summary({'10.1.0.3': ('Idle', 0)}), _vni('10.0.0.1', []))
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 2 and 'on pve1 (1)' in alerts['hook'][1]['message']


def test_a_verify_of_a_span_that_is_not_watched_raises_nothing(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    c = _admin(api, seed)
    c.post('/api/multi-sdn/vnets/sp1/verify', json={'watch': False})
    nodes['pve1'] = (['10.0.0.1'], _summary({'10.1.0.3': ('Connect', 0)}), _vni('10.0.0.1', []))
    body = c.post('/api/multi-sdn/vnets/sp1/verify', json={'watch': False}).get_json()
    assert body['status'] == 'issues' and alerts['hook'] == [] and alerts['channels'] == []


# --- the runbook ------------------------------------------------------------------------

GOOD_PREREQ = '\n'.join(['pve=pve-manager/8.4-1', 'frr_pkg=1', 'frr_py=0', 'frr_srv=active', 'ifup2=1',
                         'src_d=1', 'fwd=1', 'ntp=yes'])


def test_the_runbook_has_values_objects_checks_and_the_watch(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    c = _admin(api, seed)
    # the prerequisite check of the create form keeps its result for the runbook
    monkeypatch.setattr(sshmod, '_pve_node_exec', lambda *a, **k: (0, GOOD_PREREQ, ''))
    assert c.post('/api/multi-sdn/prerequisites', json={'cluster_ids': ['ca', 'cb']}).status_code == 200
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        {'pve1': ['10.0.0.1'], 'pve3': ['10.1.0.3']}, lambda n, ip: {'tcp': 'timeout'}))
    c.post(ROUTE, json={'cluster_ids': ['ca', 'cb'], 'peers': ','.join(PEERS)})
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    c.post('/api/multi-sdn/vnets/sp1/verify')

    r = c.get('/api/multi-sdn/vnets/sp1/runbook')
    assert r.status_code == 200
    assert r.headers['Content-Disposition'] == 'attachment; filename="evpn-evpn1-runbook.md"'
    assert r.mimetype == 'text/markdown'
    md = r.get_data(as_text=True)
    assert md.startswith('# Cross-cluster EVPN runbook: evpn1')
    assert '| VNI (vNet tag) | 10010 |' in md
    assert '| Peers | 10.0.0.1, 10.1.0.3 |' in md
    # the alias is the operator's text: it cannot break the table
    assert '| Alias | prod \\| west |' in md
    assert '| Member clusters | CA, CB |' in md
    assert 'pvesh create /cluster/sdn/controllers --controller ctl --type evpn --asn 65000 --peers 10.0.0.1,10.1.0.3' in md
    assert 'pvesh create /cluster/sdn/zones --zone z1 --type evpn --controller ctl --vrf-vxlan 10010' in md
    assert 'pvesh create /cluster/sdn/vnets/evpn1/subnets --subnet 10.9.0.0/24 --type subnet --gateway 10.9.0.1' in md
    assert 'Made by this span: controller, zone, vnet' in md
    # each node on its own (the prerequisite check) and between the nodes (the underlay)
    assert 'FRR python tools (frr-reload): FAILED' in md
    assert 'Fix: `apt install frr-pythontools`' in md
    assert 'TCP 179 \\(BGP\\) to every peer' not in md   # labels are escaped as text, not markup
    assert 'TCP 179 (BGP) to every peer: FAILED' in md
    assert '2 of 2 BGP sessions established' in md
    assert 'Peer alerts: on since' in md
    assert 'vtysh -c "show evpn vni 10010"' in md


def test_a_runbook_without_checks_says_so(api, db, seed):
    _members(api)
    _span(db, vid='sp2')
    md = _admin(api, seed).get('/api/multi-sdn/vnets/sp2/runbook').get_data(as_text=True)
    assert md.count('No check stored on this instance.') == 4
    assert 'Not checked yet.' in md
    assert 'Peer alerts: off.' in md


def test_the_runbook_vnets_line_carries_the_alias_shell_quoted(api, db, seed):
    _members(api)
    _span(db)   # alias 'prod | west', as the span sets it on every member
    md = _admin(api, seed).get('/api/multi-sdn/vnets/sp1/runbook').get_data(as_text=True)
    assert "pvesh create /cluster/sdn/vnets --vnet evpn1 --zone z1 --tag 10010 --alias 'prod | west'" in md
    assert 'leaves the alias out' not in md


def test_an_alias_that_could_end_the_code_block_stays_out_of_the_line(api, db, seed):
    _members(api)
    _span(db, vid='sp3', alias='a ```\nrm -rf / b')
    md = _admin(api, seed).get('/api/multi-sdn/vnets/sp3/runbook').get_data(as_text=True)
    lines = md.splitlines()
    vnets = [x for x in lines if x.startswith('pvesh create /cluster/sdn/vnets --vnet')]
    assert len(vnets) == 2 and all('--alias' not in x for x in vnets)
    assert 'leaves the alias out' in md
    # every code block still closes where it should
    assert sum(1 for x in lines if x == '```') % 2 == 0
    assert not any(x.startswith('rm -rf') for x in lines)


def test_markdown_escaping_keeps_text_text():
    assert chk._md('a|b *c* <x>\n_y_') == 'a\\|b \\*c\\* \\<x\\> \\_y\\_'


# --- MK Dec 2026 - what the review of the first version found (#1154) --------------------

VERIFY = '/api/multi-sdn/vnets/sp1/verify'
RUNBOOK = '/api/multi-sdn/vnets/sp1/runbook'
DOWN = (['10.0.0.1'], _summary({'10.1.0.3': ('Connect', 0)}), _vni('10.0.0.1', []))


def _tenant_ops(api, seed):
    """An operator of tenant_o, which owns cluster ca only: unconfined there."""
    seed.tenant('tenant_o', ['ca'])
    return api.as_user(seed.user('ops', role='user', tenant_id='tenant_o',
                                 permissions=['sdn.manage', 'admin.settings', 'cluster.view']))


@pytest.mark.parametrize('peers', [['2001:db8::1%a\nPEERS\nid'], '2001:db8::1%x', ['10.0.0.2', '2001:db8::9%eth0']])
def test_a_scoped_address_is_no_peer_and_nothing_of_it_reaches_a_node(api, db, seed, monkeypatch, peers):
    # ipaddress keeps whatever follows the %, a line break and a line that ends the list of
    # targets in the script included: the rest of it would run on every node
    own = _two(api)
    probe = _node_side(own)
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    r = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca'], 'peers': peers})
    assert r.status_code == 400 and 'peer' in r.get_json()['error']
    assert probe.calls == []
    script = chk.underlay_script(['2001:db8::1%a\nPEERS\nid', '10.0.0.2'], 1500)
    assert 'PEERS\nid' not in script and _targets_of(script) == [('10.0.0.2', 1522)]
    assert chk._canon_ip('2001:db8::1') == '2001:db8::1' and chk._canon_ip('2001:db8::1%x') is None


@pytest.mark.parametrize('raw', ['[1, 2]', '"cluster"', '5', '{"cluster_ids": [', 'null'])
def test_a_body_that_is_no_json_object_is_a_400_on_both_posts(api, db, seed, monkeypatch, raw):
    _members(api)
    _span(db)
    probe = _verify_side(_healthy())
    monkeypatch.setattr(sshmod, '_pve_node_exec', probe)
    c = _admin(api, seed)
    for path in (ROUTE, VERIFY):
        r = c.post(path, data=raw, content_type='application/json')
        assert r.status_code == 400, (path, r.status_code, r.get_data(as_text=True))
        assert r.get_json()['error'] == 'the body must be a JSON object'
    assert probe.calls == [] and chk.watch_of('sp1') is None
    # no body at all is still a Verify with the watch
    assert c.post(VERIFY).status_code == 200 and chk.watch_of('sp1')


@pytest.mark.parametrize('raw', ['Infinity', '-Infinity', 'NaN', '1500.5', 'true'])
def test_a_vnet_mtu_that_is_no_whole_number_is_a_400(api, seed, raw):
    r = _admin(api, seed).post(ROUTE, data='{"cluster_ids": ["ca"], "vnet_mtu": %s}' % raw,
                               content_type='application/json')
    assert r.status_code == 400 and 'vnet_mtu' in r.get_json()['error']


def test_an_accept_rule_bound_to_a_source_port_is_no_pass(api, db, seed, monkeypatch):
    item = _firewall(api, seed, monkeypatch, _fw_on([
        _rule(0, 'ACCEPT', 'tcp', '179', sport='179'), _rule(1, 'ACCEPT', 'udp', '4789', sport='4789')]))
    assert item['status'] == 'warn', item
    assert 'may accept TCP 179' in item['detail'] and 'source port' in item['detail']


def test_a_security_group_only_the_host_rules_use_is_read_once_per_cluster(api, db, seed, monkeypatch):
    fw = _fw_on(host=[{'pos': 0, 'type': 'group', 'action': 'evpnhost', 'enable': 1}],
                groups={'evpnhost': [_rule(0, 'ACCEPT', 'tcp', 'bgp'), _rule(1, 'ACCEPT', 'udp', '4789')]})
    own = {'pve1': ['10.0.0.1'], 'pve2': ['10.0.0.2']}
    m = _mgr(api, 'ca', ['pve1', 'pve2'], {'pve1': '10.0.0.1', 'pve2': '10.0.0.2'}, fw=fw)
    plain, reads = m._api_get, []

    def _get(url, timeout=10):
        reads.append(url.split('/api2/json/', 1)[1])
        return plain(url, timeout)
    m._api_get = _get
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(own))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca']}).get_json()
    for check in body['checks']:
        item = _items(check)['firewall']
        assert item['status'] == 'ok', item
        assert 'group evpnhost rule 0 accepts TCP 179' in item['detail']
    assert reads.count('cluster/firewall/groups/evpnhost') == 1


def test_node_addresses_past_the_limit_of_targets_are_said_and_never_passed(api, db, seed, monkeypatch):
    monkeypatch.setattr(sshmod, '_node_ip_cache', {})
    addrs = _big(api, 260)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side({n: [a] for n, a in addrs.items()}))
    c = _admin(api, seed)
    body = c.post(ROUTE, json={'cluster_ids': ['cbig']}).get_json()
    assert body['targets_capped'] is True and len(body['targets']) == 256
    left = ['CBIG/n256', 'CBIG/n257', 'CBIG/n258', 'CBIG/n259']
    assert body['coverage']['over_limit'] == left and body['coverage']['no_address'] == []
    checks = {x['node']: x for x in body['checks']}
    addr = _items(checks['n257'])['address']
    assert addr['status'] == 'warn' and 'over the limit of 256 targets' in addr['detail']
    reach = _items(checks['n000'])['reach']
    assert reach['status'] == 'warn', reach
    assert '4 nodes not probed: over the limit of 256 targets (CBIG/n256' in reach['detail']
    # the result kept for the runbook says so as well
    _span(db, members=('cbig',), peers=[])
    md = c.get(RUNBOOK).get_data(as_text=True)
    assert 'came past the first 256 targets, so nobody probed it' in md


def test_a_check_kept_under_one_cluster_names_no_other_to_who_cannot_reach_it(api, db, seed, monkeypatch):
    own = _two(api)
    ops = _tenant_ops(api, seed)
    # pve1 hears nothing from CB/pve3, so its item names that node and its address
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        own, lambda n, ip: {'ping': '0', 'df': '-'} if ip == '10.1.0.3' else {}))
    admin = _admin(api, seed)
    assert admin.post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).status_code == 200
    _span(db, members=('ca',), peers=['10.0.0.1'])
    r = ops.get(RUNBOOK)
    assert r.status_code == 200
    md = r.get_data(as_text=True)
    assert 'CB/pve3' not in md and '10.1.0.3' not in md
    assert 'also covered a cluster outside your reach' in md
    # counterproof: who reaches both reads it
    assert 'CB/pve3 (10.1.0.3)' in admin.get(RUNBOOK).get_data(as_text=True)
    # a check of the operator's own cluster alone is the operator's to read
    assert ops.post(ROUTE, json={'cluster_ids': ['ca']}).status_code == 200
    md = ops.get(RUNBOOK).get_data(as_text=True)
    assert 'outside your reach' not in md and 'Probed toward the node addresses' in md


def test_a_verify_from_before_a_member_left_is_not_handed_out(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    ops = _tenant_ops(api, seed)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    c = _admin(api, seed)
    c.post(VERIFY, json={'watch': False})
    assert c.get(VERIFY).get_json()['status'] == 'ok'
    assert ops.get(VERIFY).status_code == 404     # the span reaches into cb, which ops does not
    # cb leaves the span, as the member removal writes the record
    db.execute('UPDATE multi_cluster_vnets SET member_clusters = ? WHERE id = ?', (json.dumps(['ca']), 'sp1'))
    for who in (c, ops):
        body = who.get(VERIFY).get_json()
        assert body['status'] == 'not_checked' and body['clusters'] == [], body
        assert 'pve3' not in json.dumps(body)
        md = who.get(RUNBOOK).get_data(as_text=True)
        assert 'pve3' not in md and 'with a cluster that is no member any more' in md
    assert 'pve3' not in json.dumps(c.delete(VERIFY).get_json())
    # a new Verify reads the span as it is now
    body = c.post(VERIFY, json={'watch': False}).get_json()
    assert body['status'] != 'not_checked' and [x['cluster_id'] for x in body['clusters']] == ['ca']


def test_the_peer_alert_names_no_other_member_and_skips_who_may_not_see_nodes(api, db, seed, monkeypatch, alerts):
    import pegaprox.api.push as push
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    nodes['pve1'] = DOWN
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1
    alert = alerts['hook'][0]
    # the peer is a node of the other member: neither its name nor its address
    assert 'pve3' not in alert['message'] and '10.1.0.3' not in alert['message'] and 'CB' not in alert['message']
    assert alert['targets'] == [['node', 'pve1']] and alert['cluster_id'] == 'ca'

    # the push inbox: an operator confined to a guest of the cluster gets none of it
    _confined(api, seed)
    push._ensure_inbox_table()
    for name in ('evadmin', 'portalops'):
        db.execute('INSERT INTO push_subscriptions (username, endpoint, p256dh, auth, created_at) VALUES (?, ?, ?, ?, ?)',
                   (name, f'https://push.example/{name}', 'p256', 'secret', datetime.now().isoformat()))
    got = []
    monkeypatch.setattr(push, '_push_to_inbox', lambda user, *a, **k: got.append(user))
    monkeypatch.setattr(push, '_wake_user', lambda user: None)
    with api.app.app_context():
        push._alert_handler(alert)
    assert got == ['evadmin']


def test_a_promoted_standby_compares_with_the_baseline_the_sync_brought(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    # the baseline is in the synced watch record...
    assert chk.watch_of('sp1')['baseline'] == {'ca': {'pve1': ['10.1.0.3']}, 'cb': {'pve3': ['10.0.0.1']}}
    # ...and a standby has none of the results the old active kept for itself
    chk._forget('sp1', 'verify')
    nodes['pve1'] = DOWN
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1 and alerts['hook'][0]['cluster_id'] == 'ca'


def test_the_sync_brings_a_standby_the_watch_and_not_the_kept_checks(api, db, seed, env, monkeypatch, alerts):
    from test_ha_orphans import _leader, _member
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    base = {'ca': {'pve1': ['10.1.0.3']}, 'cb': {'pve3': ['10.0.0.1']}}
    _leader(env)                      # A, the active, hands out its snapshot
    snap = _wire(ha.build_snapshot())
    assert 'multi_sdn_check_results' not in snap['tables']
    kv = snap['tables']['pegaprox_kv']
    rows = {r[kv['columns'].index('k')]: r[kv['columns'].index('v')] for r in kv['rows']}
    assert json.loads(rows[chk.WATCH_KV + 'sp1'])['baseline'] == base

    # B joined just now and holds none of it; the sync brings the watch, not the check
    _member(env, B)
    chk._set_watch('sp1', None)
    chk._forget('sp1', 'verify')
    ha.apply_snapshot(snap)
    assert chk.watch_of('sp1')['baseline'] == base
    assert chk._stored('sp1', 'verify') is None

    # B takes over, and its first pass finds the session down that A saw up
    _leader(env, me=B, epoch=4, others=(A, C))
    nodes['pve1'] = DOWN
    with api.app.app_context():
        chk._watch_once()
    assert [a['cluster_id'] for a in alerts['hook']] == ['ca']


def test_a_member_out_of_reach_for_a_pass_keeps_its_baseline(api, db, seed, monkeypatch, alerts):
    _mgr(api, 'ca', ['pve1'], {'pve1': '10.0.0.1'})
    mb = _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'})
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    # the link between the sites goes: cb cannot be read, and its session is down by then
    mb.is_connected = False
    nodes['pve3'] = (['10.1.0.3'], _summary({'10.0.0.1': ('Active', 0)}), _vni('10.1.0.3', []))
    with api.app.app_context():
        chk._watch_once()
    assert alerts['hook'] == []
    assert chk.watch_of('sp1')['baseline']['cb'] == {'pve3': ['10.0.0.1']}
    # back, still down: the drop is raised then
    mb.is_connected = True
    with api.app.app_context():
        chk._watch_once()
    assert [a['cluster_id'] for a in alerts['hook']] == ['cb']


def test_stop_while_the_watch_reads_raises_nothing_after_it(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _admin(api, seed)
    c.post(VERIFY)
    nodes['pve1'] = DOWN

    def _exec(mgr, node, *a, **k):
        if node == 'pve1':
            # Stop lands while the pass still reads the nodes
            assert c.delete(VERIFY).status_code == 200
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    with api.app.app_context():
        chk._watch_once()
    assert alerts['hook'] == [] and chk.watch_of('sp1') is None


def test_stop_while_a_verify_reads_keeps_that_verify_from_alerting(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _admin(api, seed)
    c.post(VERIFY)
    nodes['pve1'] = DOWN
    once = []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1' and not once:
            once.append(1)
            assert c.delete(VERIFY).status_code == 200
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    body = c.post(VERIFY).get_json()
    assert body['status'] == 'issues'
    # the Stop stands: no alert from the read it overtook, and no watch switched on again
    assert alerts['hook'] == [] and body['watch'] is None and chk.watch_of('sp1') is None


def test_a_read_that_began_first_and_ends_last_does_not_undo_a_later_one(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _admin(api, seed)
    c.post(VERIFY)
    once = []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1' and not once:
            once.append(1)
            up = side(mgr, node, *a, **k)            # the watch pass reads pve1 up...
            nodes['pve1'] = DOWN
            later = c.post(VERIFY).get_json()        # ...a Verify that began after it reads it down
            assert later['status'] == 'issues'
            return up
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1
    # the later read stands, as the result and as the baseline
    assert c.get(VERIFY).get_json()['status'] == 'issues'
    assert chk.watch_of('sp1')['baseline']['ca'] == {'pve1': []}
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1


def test_a_verify_whose_result_cannot_be_saved_says_so_and_switches_nothing(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    real = chk._store
    monkeypatch.setattr(chk, '_store', lambda scope, kind, result, by, watch=None:
                        kind != 'verify' and real(scope, kind, result, by, watch))
    r = _admin(api, seed).post(VERIFY)
    assert r.status_code == 503 and 'could not save' in r.get_json()['error']
    assert chk.watch_of('sp1') is None


def test_a_watch_pass_that_cannot_save_alerts_with_the_next_one(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    nodes['pve1'] = DOWN
    real = chk._store
    monkeypatch.setattr(chk, '_store', lambda *a: False)
    with api.app.app_context():
        chk._watch_once()
    assert alerts['hook'] == []
    monkeypatch.setattr(chk, '_store', real)
    with api.app.app_context():
        chk._watch_once()
        chk._watch_once()
    assert len(alerts['hook']) == 1


def test_an_instance_that_loses_the_active_role_while_it_reads_alerts_nothing(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    _admin(api, seed).post(VERIFY)
    nodes['pve1'] = DOWN
    active = {'on': True}
    monkeypatch.setattr(chk.ha, 'is_active', lambda: active['on'])

    def _exec(mgr, node, *a, **k):
        active['on'] = False          # the lease runs out while the nodes are read
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    with api.app.app_context():
        chk._watch_once()
    assert alerts['hook'] == []
    # the baseline is as it was, for the instance that acts next
    assert chk.watch_of('sp1')['baseline']['ca'] == {'pve1': ['10.1.0.3']}
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    active['on'] = True
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1


def test_a_watch_thread_that_does_not_start_can_be_started_again(monkeypatch):
    monkeypatch.setattr(chk, '_watch_running', False)
    tried = []

    class _NoThread:
        def __init__(self, *a, **k):
            pass

        def start(self):
            tried.append(1)
            raise RuntimeError("can't start new thread")
    monkeypatch.setattr(chk, 'threading', types.SimpleNamespace(Thread=_NoThread, Lock=threading.Lock))
    for _ in range(2):
        with pytest.raises(RuntimeError):
            chk.start_watch()
        assert chk._watch_running is False
    assert len(tried) == 2


def test_watched_spans_are_read_side_by_side(api, db, seed, monkeypatch, alerts):
    from gevent.event import Event
    _members(api)
    _span(db, vid='sp1')
    _span(db, vid='sp2')
    side = _verify_side(_healthy())
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _admin(api, seed)
    c.post('/api/multi-sdn/vnets/sp1/verify')
    c.post('/api/multi-sdn/vnets/sp2/verify')
    both, seen, waited = Event(), [], []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1':
            # each span's read waits for the other's to have begun: one after the other, the
            # first one waits in vain
            seen.append(1)
            if len(seen) == 2:
                both.set()
            waited.append(both.wait(2))
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    with api.app.app_context():
        chk._watch_once()
    assert waited == [True, True]


def _three(api):
    _mgr(api, 'ca', ['pve1', 'pve2'], {'pve1': '10.0.0.1', 'pve2': '10.0.0.2'})
    _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'})


def test_route_reflectors_as_peers_are_no_vtep_a_node_misses(api, db, seed, monkeypatch):
    _members(api)
    _span(db, peers=['10.7.0.1'])     # the route reflector, no node of the span
    nodes = {'pve1': (['10.0.0.1'], _summary({'10.7.0.1': ('Established', 9)}), _vni('10.0.0.1', ['10.1.0.3'])),
             'pve3': (['10.1.0.3'], _summary({'10.7.0.1': ('Established', 9)}), _vni('10.1.0.3', ['10.0.0.1']))}
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    body = _admin(api, seed).post(VERIFY, json={'watch': False}).get_json()
    assert body['status'] == 'ok', body
    for c in body['clusters']:
        vni = _items(c['nodes'][0])['vni']
        assert vni['status'] == 'ok' and vni['detail'].endswith('1 remote VTEPs learned'), vni


def test_a_node_that_learned_only_its_own_clusters_vteps_is_not_passed(api, db, seed, monkeypatch):
    _three(api)
    _span(db, peers=[])
    nodes = {'pve1': (['10.0.0.1'], _summary({'10.0.0.2': ('Established', 1)}), _vni('10.0.0.1', ['10.0.0.2'])),
             'pve2': (['10.0.0.2'], _summary({'10.0.0.1': ('Established', 1)}), _vni('10.0.0.2', ['10.0.0.1'])),
             'pve3': (['10.1.0.3'], _summary({}), _vni('10.1.0.3', []))}
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    body = _admin(api, seed).post(VERIFY, json={'watch': False}).get_json()
    pve1 = _items(next(n for n in body['clusters'][0]['nodes'] if n['node'] == 'pve1'))['vni']
    assert pve1['status'] == 'fail' and 'none from CB' in pve1['detail'], pve1


def test_a_member_that_could_not_be_read_leaves_the_vtep_item_unknown(api, db, seed, monkeypatch):
    _mgr(api, 'ca', ['pve1'], {'pve1': '10.0.0.1'})
    _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'}, connected=False)
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    body = _admin(api, seed).post(VERIFY, json={'watch': False}).get_json()
    vni = _items(body['clusters'][0]['nodes'][0])['vni']
    assert vni['status'] == 'unknown', vni
    assert 'nothing to compare with' in vni['detail']


def test_the_runbook_quotes_every_value_of_the_span_in_its_pvesh_lines(api, db, seed):
    # an older record can hold a scoped peer or gateway, which ipaddress keeps as it came
    _members(api)
    _span(db, peers=['10.0.0.1', '2001:db8::5%a;id'])
    defn = {'name': 'evpn1', 'zone': 'z1', 'controller': 'ctl', 'alias': '', 'vni': 10010, 'asn': 65000,
            'vrf_vxlan': 10010, 'peers': ['10.0.0.1', '2001:db8::5%a;id'],
            'subnets': [{'cidr': '10.9.0.0/24', 'gateway': 'fe80::2%b$(id)'},
                        {'cidr': '10.8.0.0/24', 'gateway': '10.8.0.1\nrm -rf /'}],
            'member_clusters': ['ca', 'cb']}
    db.execute('UPDATE multi_cluster_vnets SET desired_state = ?, alias = ? WHERE id = ?', (json.dumps(defn), '', 'sp1'))
    md = _admin(api, seed).get(RUNBOOK).get_data(as_text=True)
    lines = md.splitlines()
    ctl = [x for x in lines if x.startswith('pvesh create /cluster/sdn/controllers')]
    assert len(ctl) == 2 and all(shlex.split(x)[-2:] == ['--peers', '10.0.0.1,2001:db8::5%a;id'] for x in ctl)
    assert all(x.endswith("--peers '10.0.0.1,2001:db8::5%a;id'") for x in ctl)
    sub = [x for x in lines if x.startswith('pvesh create /cluster/sdn/vnets/evpn1/subnets')]
    assert len(sub) == 2 and all("--gateway 'fe80::2%b$(id)'" in x for x in sub)
    # a value with a line break leaves its line out, and every block still closes
    assert not any(x.startswith('rm -rf') for x in lines) and '10.8.0.1' not in '\n'.join(sub)
    assert md.count('1 line(s) left out of the block') == 2
    assert sum(1 for x in lines if x == '```') % 2 == 0


def test_every_check_run_and_verify_is_audited(api, db, seed, monkeypatch):
    _members(api)
    _span(db)
    c = _admin(api, seed)
    monkeypatch.setattr(sshmod, '_pve_node_exec', lambda *a, **k: (0, GOOD_PREREQ, ''))
    c.post('/api/multi-sdn/prerequisites', json={'cluster_ids': ['ca', 'cb']})
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side({'pve1': ['10.0.0.1'], 'pve3': ['10.1.0.3']}))
    c.post(ROUTE, json={'cluster_ids': ['ca', 'cb'], 'vnet_mtu': 1450})
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    c.post(VERIFY, json={'watch': False})
    pre = _audits(db, 'multi_sdn.prereq_checks')
    under = _audits(db, 'multi_sdn.underlay_checks')
    ver = _audits(db, 'multi_sdn.vnet_verified')
    assert len(pre) == 1 and '2 node(s) read on ca, cb' in pre[0]
    assert len(under) == 1 and 'from 2 node(s) of ca, cb' in under[0] and 'vNet MTU 1450' in under[0]
    assert len(ver) == 1 and "'evpn1'" in ver[0] and '2 of 2 BGP sessions established' in ver[0]


def test_a_forwarding_standby_reads_verify_and_the_runbook_on_the_active(api):
    from pegaprox.core import ha
    for rule in ('/api/multi-sdn/vnets/<vid>/verify', '/api/multi-sdn/vnets/<vid>/runbook'):
        assert rule in ha.FORWARDED_READS and ha.forwards_read(rule, {'vid': 'sp1'})
        # its own copy is from when it acted, if at all: without the active it says so
        # (tests/test_ha_serving.py LEADER_VIEWS)
        assert rule in ha.LEADER_ONLY_READS
    served = {r.rule for r in api.app.url_map.iter_rules() if 'GET' in r.methods}
    assert '/api/multi-sdn/vnets/<vid>/runbook' in served


def test_a_watch_record_without_gen_or_baseline_still_watches(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    chk._set_watch('sp1', {'by': 'evadmin', 'at': '2026-12-15T10:00:00'})
    with api.app.app_context():
        chk._watch_once()     # the first pass takes the baseline
    nodes['pve1'] = DOWN
    with api.app.app_context():
        chk._watch_once()
    assert len(alerts['hook']) == 1


# --- MK Dec 2026 - the members, the role and the order of the watch changes (#1154) -------

def _members_now(db, members):
    """The span's members as the member add and removal write the record."""
    db.execute('UPDATE multi_cluster_vnets SET member_clusters = ? WHERE id = ?', (json.dumps(list(members)), 'sp1'))


def test_a_verify_from_before_a_member_came_is_not_handed_out(api, db, seed, monkeypatch):
    _members(api)
    _mgr(api, 'cc', ['pve5'], {'pve5': '10.2.0.5'})
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    c = _admin(api, seed)
    assert c.post(VERIFY, json={'watch': False}).get_json()['status'] == 'ok'
    # cc joins: none of its nodes was read, so the check would pass a member it never saw
    _members_now(db, ['ca', 'cb', 'cc'])
    body = c.get(VERIFY).get_json()
    assert body['status'] == 'not_checked' and body['clusters'] == [], body
    md = c.get(RUNBOOK).get_data(as_text=True)
    assert 'without one that is a member now' in md and 'nodes without findings' not in md


def test_a_member_whose_node_list_could_not_be_read_keeps_its_baseline(api, db, seed, monkeypatch, alerts):
    ma = _mgr(api, 'ca', ['pve1'], {'pve1': '10.0.0.1'})
    _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'})
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    # connected, but its node list did not come back: the cluster lists no node at all
    ma.nodes = {}
    nodes['pve1'] = DOWN
    with api.app.app_context():
        chk._watch_once()
    assert alerts['hook'] == []
    assert chk.watch_of('sp1')['baseline']['ca'] == {'pve1': ['10.1.0.3']}
    # listed again, the session still down: the drop is raised then
    ma.nodes = {'pve1': {'status': 'online'}}
    with api.app.app_context():
        chk._watch_once()
    assert [a['cluster_id'] for a in alerts['hook']] == ['ca']


def test_a_member_that_leaves_while_the_watch_reads_gets_no_alert_from_that_read(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    _admin(api, seed).post(VERIFY)
    # cb is taken out of the span while the pass reads it, its session already down
    nodes['pve3'] = (['10.1.0.3'], _summary({'10.0.0.1': ('Active', 0)}), _vni('10.1.0.3', []))

    def _exec(mgr, node, *a, **k):
        if node == 'pve3':
            _members_now(db, ['ca'])
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    with api.app.app_context():
        chk._watch_once()
    assert alerts['hook'] == []


def test_a_verify_while_a_member_joins_keeps_nothing_and_says_so(api, db, seed, monkeypatch, alerts):
    _members(api)
    _mgr(api, 'cc', ['pve5'], {'pve5': '10.2.0.5'})
    _span(db)
    side = _verify_side(_healthy())
    once = []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1' and not once:
            once.append(1)
            _members_now(db, ['ca', 'cb', 'cc'])
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    c = _admin(api, seed)
    r = c.post(VERIFY)
    assert r.status_code == 409 and 'changed while it was read' in r.get_json()['error']
    assert chk._stored('sp1', 'verify') is None and chk.watch_of('sp1') is None
    # read again with the member that came, it stands
    body = c.post(VERIFY).get_json()
    assert [x['cluster_id'] for x in body['clusters']] == ['ca', 'cb', 'cc'] and body['watch']


def test_a_watch_that_cannot_be_read_is_neither_stopped_in_word_nor_replaced(api, db, seed, monkeypatch, alerts):
    import sqlite3
    _members(api)
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    c = _admin(api, seed)
    c.post(VERIFY)
    gen = chk.watch_of('sp1')['gen']
    real = chk._kv_conn

    class _Locked:
        """The connection while every read of pegaprox_kv fails (the database is locked)."""
        def __init__(self, conn):
            self.conn = conn

        def execute(self, sql, *a):
            if sql.lstrip().upper().startswith('SELECT'):
                raise sqlite3.OperationalError('database is locked')
            return self.conn.execute(sql, *a)

        def commit(self):
            return self.conn.commit()
    monkeypatch.setattr(chk, '_kv_conn', lambda: _Locked(real()))
    assert c.delete(VERIFY).status_code == 503
    # a Verify does not take the watch it could not read for none and switch on another
    assert c.post(VERIFY).status_code == 503
    monkeypatch.setattr(chk, '_kv_conn', real)
    w = chk.watch_of('sp1')
    assert w is not None and w['gen'] == gen


def test_a_verify_on_an_instance_that_loses_the_active_role_while_it_reads_keeps_nothing(
        api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _admin(api, seed)
    c.post(VERIFY)
    kept, base = chk._stored('sp1', 'verify'), chk.watch_of('sp1')['baseline']
    nodes['pve1'] = DOWN
    active = {'on': True}
    monkeypatch.setattr(chk.ha, 'is_active', lambda: active['on'])

    def _exec(mgr, node, *a, **k):
        active['on'] = False          # the lease runs out while the nodes are read
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    r = c.post(VERIFY)
    assert r.status_code == 503 and r.get_json()['code'] == 'HA_NO_LEASE'
    # nothing alerted, kept or moved on: the instance that acts next compares as before
    assert alerts['hook'] == []
    assert chk._stored('sp1', 'verify')['result']['read'] == kept['result']['read']
    assert chk.watch_of('sp1')['baseline'] == base


def test_a_stop_while_a_verify_reads_stands_even_when_the_alerts_were_off(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    side = _verify_side(_healthy())
    c = _admin(api, seed)
    once = []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1' and not once:
            once.append(1)
            assert c.delete(VERIFY).status_code == 200    # nothing on yet: a Stop all the same
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    body = c.post(VERIFY).get_json()
    assert body['status'] == 'ok' and body['watch'] is None and chk.watch_of('sp1') is None
    # a Verify that begins after the Stop switches the alerts on
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    assert c.post(VERIFY).get_json()['watch']['by'] == 'evadmin'


def test_a_verify_without_watch_that_ends_after_a_later_one_leaves_the_alerts_on(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    side = _verify_side(_healthy())
    c = _admin(api, seed)
    once = []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1' and not once:
            once.append(1)
            # a Verify that began after this one switches the alerts on and ends first
            assert c.post(VERIFY).get_json()['watch']['by'] == 'evadmin'
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    first = c.post(VERIFY, json={'watch': False})
    assert first.status_code == 200
    assert first.get_json()['watch'] is not None and chk.watch_of('sp1') is not None


def test_a_drop_the_watch_settled_is_alerted_when_the_role_goes_right_after(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    _admin(api, seed).post(VERIFY)
    nodes['pve1'] = DOWN
    active = {'on': True}
    monkeypatch.setattr(chk.ha, 'is_active', lambda: active['on'])
    real = chk._settle

    def _settle(*a, **k):
        got = real(*a, **k)
        active['on'] = False          # the lease runs out once the baseline moved on
        return got
    monkeypatch.setattr(chk, '_settle', _settle)
    with api.app.app_context():
        chk._watch_once()
    # the baseline went past the drop, for whoever acts next too: the alert goes with it
    assert chk.watch_of('sp1')['baseline']['ca'] == {'pve1': []}
    assert [a['cluster_id'] for a in alerts['hook']] == ['ca']


def test_a_node_that_could_not_probe_a_node_without_an_address_counts_it_left_out(api, db, seed, monkeypatch):
    monkeypatch.setattr(sshmod, '_node_ip_cache', {})
    _mgr(api, 'ca', ['pve1', 'pve2'], {'pve1': '10.0.0.1'})
    _mgr(api, 'cb', ['pve3'], {'pve3': '10.1.0.3'})
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(
        {'pve1': ['10.0.0.1'], 'pve2': ['10.0.0.2'], 'pve3': ['10.1.0.3']}))
    c = _admin(api, seed)
    body = c.post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    # pve1 and pve3 probed every target they had, and never pve2: not ready for the count
    assert {x['node']: (x['planned'], x['probed'], x.get('left_out')) for x in body['checks']} == {
        'pve1': (1, 1, 1), 'pve2': (2, 2, 0), 'pve3': (1, 1, 1)}
    body = c.post(ROUTE, json={'cluster_ids': ['ca', 'cb'], 'peers': '10.0.0.1,10.0.0.2,10.1.0.3'}).get_json()
    assert {x['node']: x.get('left_out') for x in body['checks']} == {'pve1': 0, 'pve2': 0, 'pve3': 0}


class _Stop(Exception):
    pass


def test_the_watch_reads_every_15_minutes_from_a_pass_start_and_at_once_when_promoted(monkeypatch):
    clock = {'now': 1000.0}
    starts, active = [], {'on': False}

    def _once():
        starts.append(clock['now'])
        clock['now'] += 90            # a pass that reads for a minute and a half

    def _sleep(seconds):
        clock['now'] += seconds
        if clock['now'] >= 1300:
            active['on'] = True       # a standby for five minutes, then promoted
        if clock['now'] > 3400:
            raise _Stop()
    monkeypatch.setattr(chk, 'time', types.SimpleNamespace(sleep=_sleep, monotonic=lambda: clock['now'],
                                                           time=lambda: clock['now']))
    monkeypatch.setattr(chk, '_watch_once', _once)
    monkeypatch.setattr(chk.ha, 'is_active', lambda: active['on'])
    monkeypatch.setattr(chk, '_watch_running', True)
    with pytest.raises(_Stop):
        chk._watch_loop()
    assert starts == [1300, 1300 + chk.WATCH_INTERVAL, 1300 + 2 * chk.WATCH_INTERVAL]


# --- MK Dec 2026 - the second review: the order of the watch changes, the members at the
# switch, one write for the result and its baseline, the probes that could not run (#1154)

class _KvFails:
    """The connection while the watch row cannot be read (`select`) or written (`write`)."""
    def __init__(self, conn, select=False, write=False):
        self.conn, self.select, self.write = conn, select, write

    def execute(self, sql, *a):
        head = sql.lstrip().upper()
        if self.select and head.startswith('SELECT') and 'PEGAPROX_KV' in head:
            raise __import__('sqlite3').OperationalError('database is locked')
        if self.write and head.startswith('INSERT') and 'PEGAPROX_KV' in head:
            raise __import__('sqlite3').OperationalError('disk I/O error')
        return self.conn.execute(sql, *a)

    def commit(self):
        return self.conn.commit()

    def rollback(self):
        return self.conn.rollback()


def test_an_earlier_verify_without_watch_ending_while_a_later_one_reads_leaves_it_the_alerts(
        api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _admin(api, seed)
    c.post(VERIFY)
    gen = chk.watch_of('sp1')['gen']
    # a Verify with {"watch": false} began first; this one begins after it, the session down
    earlier = next(chk._READS)
    nodes['pve1'] = DOWN
    ended = []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1' and not ended:
            # the earlier one ends while this one reads: a later one is on its way
            ended.append(chk._switch_watch('sp1', 'other', False, ['ca', 'cb'], earlier))
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    r = c.post(VERIFY)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert ended == ['']
    # the watch it began under is still on, and the drop it read is alerted
    assert chk.watch_of('sp1')['gen'] == gen
    assert [a['cluster_id'] for a in alerts['hook']] == ['ca']


def test_a_verify_overtaken_by_one_of_the_new_members_answers_409(api, db, seed, monkeypatch, alerts):
    _members(api)
    _mgr(api, 'cc', ['pve5'], {'pve5': '10.2.0.5'})
    _span(db)
    nodes = dict(_healthy(), pve5=(['10.2.0.5'], _summary({'10.0.0.1': ('Established', 3)}), _vni('10.2.0.5', [])))
    side = _verify_side(nodes)
    c = _admin(api, seed)
    later = []

    def _exec(mgr, node, *a, **k):
        if node == 'pve1' and not later:
            later.append(None)
            # cc joins, and a Verify of the three begins after this one and ends first
            _members_now(db, ['ca', 'cb', 'cc'])
            later[0] = c.post(VERIFY)
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    r = c.post(VERIFY)
    assert later[0].status_code == 200
    # not a 200 that hands out nothing: the members changed, and it says so
    assert r.status_code == 409 and 'changed while it was read' in r.get_json()['error']
    assert chk._stored('sp1', 'verify')['result']['scope'] == ['ca', 'cb', 'cc']


def test_a_member_that_comes_before_the_alerts_are_switched_keeps_them_as_they_are(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    c = _admin(api, seed)
    c.post(VERIFY)
    gen = chk.watch_of('sp1')['gen']
    real_settle = chk._settle

    def _settle(*a, **k):
        got = real_settle(*a, **k)
        _members_now(db, ['ca', 'cb', 'cc'])   # cc joins once the check is kept
        return got
    monkeypatch.setattr(chk, '_settle', _settle)
    r = c.post(VERIFY, json={'watch': False})
    assert r.status_code == 409 and 'were not switched' in r.get_json()['error']
    assert chk.watch_of('sp1')['gen'] == gen
    # a Stop let in for the two members while cc joins switches nothing either
    _members_now(db, ['ca', 'cb'])
    monkeypatch.setattr(chk, '_settle', real_settle)
    real_access = chk._require_members_access

    def _access(*a, **k):
        got = real_access(*a, **k)
        _members_now(db, ['ca', 'cb', 'cc'])
        return got
    monkeypatch.setattr(chk, '_require_members_access', _access)
    r = c.delete(VERIFY)
    assert r.status_code == 409 and chk.watch_of('sp1')['gen'] == gen
    assert _audits(db, 'multi_sdn.vnet_watch_off') == []


def test_a_verify_whose_baseline_cannot_be_written_keeps_no_result_either(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(nodes))
    c = _admin(api, seed)
    c.post(VERIFY)
    kept, base = chk._stored('sp1', 'verify'), chk.watch_of('sp1')['baseline']
    nodes['pve1'] = DOWN
    real = chk._kv_conn
    monkeypatch.setattr(chk, '_kv_conn', lambda: _KvFails(real(), write=True))
    r = c.post(VERIFY)
    assert r.status_code == 503 and 'could not save' in r.get_json()['error']
    monkeypatch.setattr(chk, '_kv_conn', real)
    # the result and its baseline went together: neither moved, nothing was alerted
    assert chk._stored('sp1', 'verify')['result']['read'] == kept['result']['read']
    assert chk.watch_of('sp1')['baseline'] == base
    assert c.get(VERIFY).get_json()['status'] == 'ok' and alerts['hook'] == []
    # the next read compares with the same baseline, and alerts the drop
    with api.app.app_context():
        chk._watch_once()
    assert [a['cluster_id'] for a in alerts['hook']] == ['ca']


def test_a_verify_that_cannot_read_the_watch_keeps_nothing_it_did_not_compare(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    nodes = _healthy()
    side = _verify_side(nodes)
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    c = _admin(api, seed)
    c.post(VERIFY)
    kept = chk._stored('sp1', 'verify')
    real = chk._kv_conn
    # not readable when it begins: no node is read at all
    monkeypatch.setattr(chk, '_kv_conn', lambda: _KvFails(real(), select=True))
    calls = len(side.calls)
    r = c.post(VERIFY)
    assert r.status_code == 503 and len(side.calls) == calls
    monkeypatch.setattr(chk, '_kv_conn', real)
    # not readable once the nodes are read, a session down: kept, it would never be compared
    nodes['pve1'] = DOWN

    def _exec(mgr, node, *a, **k):
        monkeypatch.setattr(chk, '_kv_conn', lambda: _KvFails(real(), select=True))
        return side(mgr, node, *a, **k)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _exec)
    r = c.post(VERIFY)
    monkeypatch.setattr(chk, '_kv_conn', real)
    assert r.status_code == 503 and alerts['hook'] == []
    assert chk._stored('sp1', 'verify')['result']['read'] == kept['result']['read']
    monkeypatch.setattr(sshmod, '_pve_node_exec', side)
    with api.app.app_context():
        chk._watch_once()
    assert [a['cluster_id'] for a in alerts['hook']] == ['ca']


def test_a_span_that_is_gone_takes_its_watch_order_along(api, db, seed, monkeypatch, alerts):
    _members(api)
    _span(db)
    monkeypatch.setattr(sshmod, '_pve_node_exec', _verify_side(_healthy()))
    _admin(api, seed).post(VERIFY)
    assert 'sp1' in chk._intent
    db.execute('DELETE FROM multi_cluster_vnets WHERE id = ?', ('sp1',))
    with api.app.app_context():
        chk._watch_once()
    assert 'sp1' not in chk._intent and chk.watch_of('sp1') is None


def test_a_peer_whose_tcp_or_udp_probe_could_not_run_is_not_counted_as_probed(api, db, seed, monkeypatch):
    own = _two(api)

    def _say(node, ip):
        if (node, ip) == ('pve1', '10.1.0.3'):
            return {'tcp': 'error'}
        if (node, ip) == ('pve2', '10.0.0.1'):
            return {'udp': 'error'}
        return {}
    monkeypatch.setattr(sshmod, '_pve_node_exec', _node_side(own, _say))
    body = _admin(api, seed).post(ROUTE, json={'cluster_ids': ['ca', 'cb']}).get_json()
    checks = {x['node']: x for x in body['checks']}
    assert {n: (x['planned'], x['probed']) for n, x in checks.items()} == {
        'pve1': (2, 1), 'pve2': (2, 1), 'pve3': (2, 2)}
    assert 'could not be probed' in _items(checks['pve1'])['bgp_port']['detail']
    assert 'could not be probed' in _items(checks['pve2'])['vxlan_port']['detail']
    assert body['coverage']['not_probed'] == 2


def test_the_runbook_applies_on_its_own_after_every_create_line(api, db, seed):
    _members(api)
    _span(db)
    md = _admin(api, seed).get(RUNBOOK).get_data(as_text=True)
    blocks, block = [], None
    for line in md.splitlines():
        if line == '```':
            if block is None:
                block = []
            else:
                blocks.append(block)
                block = None
        elif block is not None:
            block.append(line)
    creates = [b for b in blocks if any(x.startswith('pvesh create') for x in b)]
    applies = [b for b in blocks if 'pvesh set /cluster/sdn' in b]
    # one of each per member: the apply is never pasted along with the lines that create
    assert len(creates) == 2 and len(applies) == 2
    assert all(b == ['pvesh set /cluster/sdn'] for b in applies)
    assert md.index('pvesh set /cluster/sdn') > md.index('pvesh create /cluster/sdn/vnets/evpn1/subnets')
