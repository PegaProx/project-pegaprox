"""The re-pin of SSH host keys on an Incus cluster (POST /api/clusters/<id>/ssh/repin-host-keys,
api/clusters.py _repin_incus, phase 4b).

PegaProx dials a member over SSH at the address Incus names for it (member_node_ip) on that
member's SSH port (node_ssh_port), never at an address of the request. The re-pin drops the
pins of exactly those addresses and ports, of every member of one read of the members and
the cluster's host, so a member whose host key changed (a reinstall, CIS hardening) is
reached again and its new key pinned. Members that were not read are a 503 and nothing is
dropped; a member PegaProx does not dial is named in `skipped`; a host another cluster
dials too keeps its pin under the rule of Proxmox VE. A Proxmox VE cluster gets the answer
it got before.

Against the protocol fake and the SSH fake (tests/_incus_ssh_fake.py), real paramiko on
both ends. MK Dec 2026 (#542)
"""
import os
import types

import pytest

import pegaprox.globals as ppglobals
from _incus_parity_env import CID, admin, audit, listed, tenant  # noqa: F401
from _incus_ssh_lab import ssh_lab

URL = f'/api/clusters/{CID}/ssh/repin-host-keys'
# a host key line of known_hosts, whose key nobody holds
_HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'


@pytest.fixture
def ssh_app(api, seed, db, tmp_path, monkeypatch, listed):
    with ssh_lab(db, tmp_path, monkeypatch, cid=CID) as (fake, ssh, mgr):
        api.set_manager(CID, mgr)
        from pegaprox.core.config import save_config
        save_config()
        yield api, fake, ssh, mgr


@pytest.fixture
def removed(monkeypatch):
    """What the route hands remove_host_key_pairs (an Incus cluster: the (host, port) pairs)
    or remove_host_keys (Proxmox VE: hosts and ports), instead of dropping it."""
    seen = []

    def remove_pairs(pairs):
        seen.append(set(pairs))
        return len(seen[-1])

    def remove(hosts, ports=(), strict=False, tokens_only=False):
        seen.append((set(hosts), sorted(ports)))
        return len(seen[-1][0])
    monkeypatch.setattr('pegaprox.utils.ssh_security.remove_host_key_pairs', remove_pairs)
    monkeypatch.setattr('pegaprox.utils.ssh_security.remove_host_keys', remove)
    return seen


def _pairs(ssh, *members):
    """The members on their SSH ports, and the cluster's host on 22 (all of the lab on 127.0.0.1)."""
    return {('127.0.0.1', 22)} | {('127.0.0.1', ssh.members[m].port) for m in members}


def test_a_member_with_a_new_host_key_is_reached_again_after_the_repin(ssh_app, seed, db, tmp_path):
    api, fake, ssh, mgr = ssh_app
    members = ('incus-1', 'incus-2', 'incus-3')
    for m in members:
        assert mgr._ssh_exec(m, 'hostname')[0] == 0
    pins = (tmp_path / 'known_hosts').read_text()
    assert all(ssh.known_hosts_line(m) in pins for m in members)
    ssh.rotate_host_key('incus-3')
    failure = {}
    assert mgr._ssh_exec('incus-3', 'hostname', failure=failure)[0] == -1 and failure['kind'] == 'host_key'
    # the request names no host: the set is the cluster's word, not the caller's
    r = admin(api, seed).post(URL, json={'hosts': ['203.0.113.7'], 'ports': [2222]})
    assert r.status_code == 200, r.get_json()
    assert r.get_json() == {'success': True, 'removed': 3, 'hosts': 1, 'kept': 0, 'skipped': []}
    assert mgr._ssh_exec('incus-3', 'hostname')[:2] == (0, 'incus-3\n')
    assert ssh.known_hosts_line('incus-3') in (tmp_path / 'known_hosts').read_text()
    rows = audit(db, 'cluster.ssh_host_keys_repinned')
    assert len(rows) == 1 and rows[0][0] == 'root' and 'Re-pinned SSH host keys of lab: 3 pin(s) dropped' in rows[0][1]


def test_the_hosts_are_where_pegaprox_dials_the_members_and_their_ports(ssh_app, seed, removed):
    api, fake, ssh, mgr = ssh_app
    # a member Incus reports at a metadata address: PegaProx never dials it, so it has no pin
    fake.set_member('incus-2', url='https://169.254.169.254:8443')
    assert mgr.refresh_now('members')
    r = admin(api, seed).post(URL, json={'hosts': ['203.0.113.7']})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['skipped'] == ['incus-2']
    assert removed == [_pairs(ssh, 'incus-1', 'incus-3')]


def test_a_pin_of_a_member_host_on_another_port_stays(ssh_app, seed, tmp_path):
    """Only the (host, port) a member is dialled at loses its pin: an entry of the same host
    on a port no member uses, plain or hashed, belongs to whoever pinned it there."""
    import base64
    import hashlib
    import hmac
    import os
    api, fake, ssh, mgr = ssh_app
    for m in ('incus-1', 'incus-2', 'incus-3'):
        assert mgr._ssh_exec(m, 'hostname')[0] == 0
    known = tmp_path / 'known_hosts'
    salt = os.urandom(20)
    hashed = hmac.new(salt, b'[127.0.0.1]:2299', hashlib.sha1).digest()
    other = (f'[127.0.0.1]:2299 {_HOST_KEY}\n'
             f'|1|{base64.b64encode(salt).decode()}|{base64.b64encode(hashed).decode()} {_HOST_KEY}\n')
    known.write_text(known.read_text() + other)
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 200 and r.get_json()['removed'] == 3, r.get_json()
    left = known.read_text()
    assert other in left
    assert not any(ssh.known_hosts_line(m) in left for m in ('incus-1', 'incus-2', 'incus-3'))


def test_a_shared_ipv6_host_is_one_host_with_or_without_brackets(ssh_app, seed, removed, monkeypatch):
    """A Proxmox VE manager names an IPv6 host in brackets, Incus names a member's address
    bare: the same host, so its pin stays while the caller does not reach that cluster."""
    api, fake, ssh, mgr = ssh_app
    real = mgr.member_node_ip
    monkeypatch.setattr(mgr, 'member_node_ip', lambda name: '2001:db8::7' if name == 'incus-2' else real(name))
    pve = types.SimpleNamespace(cluster_type='proxmox', host='[2001:db8::7]',
                                config=types.SimpleNamespace(host='2001:db8::7', node_endpoints={}))
    ppglobals.cluster_managers['pve0v6'] = pve
    try:
        monkeypatch.setattr('pegaprox.utils.rbac.get_user_clusters', lambda *a, **k: [CID])
        r = admin(api, seed).post(URL, json={})
        assert r.status_code == 200 and r.get_json()['kept'] == 1, r.get_json()
        assert removed and not any(h == '2001:db8::7' for h, _p in removed[-1]), removed
    finally:
        ppglobals.cluster_managers.pop('pve0v6', None)


def test_a_pin_file_that_cannot_be_rewritten_is_no_removal(ssh_app, seed, db, tmp_path, monkeypatch):
    from pegaprox.utils import ssh_security
    api, fake, ssh, mgr = ssh_app
    assert mgr._ssh_exec('incus-1', 'hostname')[0] == 0
    before = (tmp_path / 'known_hosts').read_text()

    def full(write):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(ssh_security, '_write_known_hosts', full)
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 500 and 'success' not in r.get_json(), r.get_json()
    assert (tmp_path / 'known_hosts').read_text() == before
    assert audit(db, 'cluster.ssh_host_keys_repinned') == []


def test_a_removal_that_could_not_be_written_counts_nothing_removed(tmp_path, monkeypatch):
    """remove_host_keys (the Proxmox VE callers) logs it and counts 0; the pairs of the Incus
    re-pin raise. With room on the disk a pair takes its own line only."""
    from pegaprox.utils import ssh_security as sec
    path = tmp_path / 'known_hosts'
    text = f'198.51.100.9 {_HOST_KEY}\n[198.51.100.9]:2222 {_HOST_KEY}\n'
    path.write_text(text)
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', str(path))
    real = sec._write_known_hosts

    def full(write):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(sec, '_write_known_hosts', full)
    assert sec.remove_host_keys(['198.51.100.9']) == 0
    with pytest.raises(OSError):
        sec.remove_host_key_pairs([('198.51.100.9', 22)])
    assert path.read_text() == text
    monkeypatch.setattr(sec, '_write_known_hosts', real)
    assert sec.remove_host_key_pairs([('198.51.100.9', 22)]) == 1
    assert path.read_text() == f'[198.51.100.9]:2222 {_HOST_KEY}\n'


def test_members_that_were_not_read_drop_no_pin(ssh_app, seed, removed):
    api, fake, ssh, mgr = ssh_app
    mgr._step_ok.pop('members')
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 502 and 'members were not read' in r.get_json()['error'], r.get_json()
    assert removed == []
    mgr._step_ok['members'] = mgr._mono()
    mgr.is_connected = False
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 503 and r.get_json()['offline'] is True
    assert removed == []


def test_a_host_another_cluster_dials_keeps_its_pin_unless_the_caller_reaches_that_one(
        ssh_app, seed, removed, monkeypatch):
    api, fake, ssh, mgr = ssh_app
    other = _other_incus(members={'x1': {}}, at='127.0.0.1')
    ppglobals.cluster_managers['inc0other'] = other
    monkeypatch.setattr('pegaprox.utils.rbac.get_user_clusters', lambda *a, **k: [CID])
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['kept'] == 1 and removed == [set()]
    monkeypatch.setattr('pegaprox.utils.rbac.get_user_clusters', lambda *a, **k: [CID, 'inc0other'])
    r = admin(api, seed).post(URL, json={})
    assert r.get_json()['kept'] == 0 and removed[-1] == _pairs(ssh, 'incus-1', 'incus-2', 'incus-3')


def test_a_host_another_cluster_dials_keeps_its_pin_where_a_pool_grant_confines_the_caller(
        ssh_app, seed, removed):
    """The caller reaches that cluster, but a pool grant confines it there: a re-pin of that one
    would be refused (require_unconfined), so the pin both dial stays."""
    from pegaprox.utils import rbac
    api, fake, ssh, mgr = ssh_app
    ppglobals.cluster_managers['inc0other'] = _other_incus(members={'x1': {}}, at='127.0.0.1')
    otto = tenant(api, seed, 'otto', {}, permissions=['cluster.config'])
    r = otto.post(URL, json={})
    assert r.status_code == 200 and r.get_json()['kept'] == 0, r.get_json()
    seed.pool('inc0other', 'default', 'otto', ['vm.view'])
    rbac.invalidate_pool_cache('inc0other')
    r = otto.post(URL, json={})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['kept'] == 1 and removed[-1] == set()


@pytest.mark.parametrize('server', ['pbs', 'esxi', 'qnetd'])
def test_a_member_incus_names_at_a_host_pegaprox_dials_as_another_server_keeps_its_pin(
        ssh_app, seed, db, removed, monkeypatch, server):
    """Where a member is comes from Incus: a host it names that PegaProx dials over SSH as a
    backup server, an ESXi server or a QNetd host keeps that server's pin, for any caller."""
    api, fake, ssh, mgr = ssh_app
    if server == 'pbs':
        monkeypatch.setitem(ppglobals.pbs_managers, 'pbs1', types.SimpleNamespace(host='127.0.0.1'))
    elif server == 'esxi':
        monkeypatch.setitem(ppglobals.vmware_managers, 'esx1', types.SimpleNamespace(host='127.0.0.1'))
    else:
        db.save_qnetd_host('q1', {'name': 'q1', 'kind': 'ssh', 'address': '127.0.0.1', 'port': 5403,
                                  'ssh_host': '127.0.0.1', 'ssh_port': 22, 'ssh_user': 'root'})
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['kept'] == 1 and removed == [set()]


def test_qnetd_hosts_that_cannot_be_read_drop_no_pin(ssh_app, seed, db, removed, monkeypatch):
    api, fake, ssh, mgr = ssh_app

    def locked():
        raise RuntimeError('database is locked')
    monkeypatch.setattr(db, 'list_qnetd_hosts', locked)
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 500 and removed == [], r.get_json()


def test_a_delete_keeps_the_pin_of_a_backup_server_on_the_host_of_the_cluster(ssh_app, seed, removed, monkeypatch):
    api, fake, ssh, mgr = ssh_app
    monkeypatch.setitem(ppglobals.pbs_managers, 'pbs1', types.SimpleNamespace(host='127.0.0.1'))
    r = admin(api, seed).delete(f'/api/clusters/{CID}')
    assert r.status_code == 200, r.get_json()
    assert all('127.0.0.1' not in hosts for hosts, _ports in removed), removed


def _other_incus(members, at, connected=True):
    """Another Incus cluster entry: get_node_status() answers members, each member at `at`."""
    return types.SimpleNamespace(cluster_type='incus', id='inc0other', is_connected=connected,
                                 get_node_status=lambda: members, member_node_ip=lambda name: at,
                                 config=types.SimpleNamespace(host='10.9.9.9', ssh_port=22, node_endpoints={}))


@pytest.mark.parametrize('why', ['unread', 'offline'])
def test_another_incus_cluster_whose_members_were_not_read_keeps_every_shared_pin(
        ssh_app, seed, removed, monkeypatch, why):
    """Its members not read (or it is not connected): any host of this cluster may be one it
    dials, so none counts as this cluster's alone, unless the caller reaches that one too."""
    from pegaprox.core.manager import UnreadDict
    api, fake, ssh, mgr = ssh_app
    other = _other_incus(members=UnreadDict('the members were not read yet') if why == 'unread' else {'x1': {}},
                         at='127.0.0.1', connected=why != 'offline')
    ppglobals.cluster_managers['inc0other'] = other
    monkeypatch.setattr('pegaprox.utils.rbac.get_user_clusters', lambda *a, **k: [CID])
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['kept'] == 1 and removed == [set()]
    # one it reads and that dials elsewhere shares nothing
    other.get_node_status, other.is_connected = (lambda: {'x1': {}}), True
    other.member_node_ip = lambda name: '192.0.2.99'
    r = admin(api, seed).post(URL, json={})
    assert r.get_json()['kept'] == 0 and removed[-1] == _pairs(ssh, 'incus-1', 'incus-2', 'incus-3')


def test_cluster_config_and_the_whole_cluster_are_asked_first(ssh_app, seed, removed):
    api, fake, ssh, mgr = ssh_app
    assert api.anon().post(URL, json={}).status_code == 401
    assert api.as_user(seed.user('ursula', role='user')).post(URL, json={}).status_code == 403
    tina = tenant(api, seed, 'tina', {'tenant-a': ['vm.view']}, permissions=['cluster.config'])
    assert tina.post(URL, json={}).status_code == 403
    assert removed == []


def test_the_route_is_listed_in_the_gate_and_refused_once_it_drops_it(api, seed, db, tmp_path, monkeypatch, removed):
    # phase 4b: the gate lists it (core/incus_routes.py); taken out, it answers NOT_ON_INCUS before it runs
    from pegaprox.core import incus_routes
    with ssh_lab(db, tmp_path, monkeypatch, cid=CID) as (fake, ssh, mgr):
        api.set_manager(CID, mgr)
        with monkeypatch.context() as mp:
            mp.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - {'clusters.repin_cluster_host_keys'})
            r = admin(api, seed).post(URL, json={})
            assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
        assert removed == []
        r = admin(api, seed).post(URL, json={})
        assert r.status_code == 200 and 'skipped' in r.get_json(), r.get_json()
    assert removed


def test_a_proxmox_cluster_keeps_its_host_set_and_its_answer(api, seed, removed):
    pve = api.make_fake_manager(cluster_id='cluster_1', get_nodes=[{'node': 'pve1', 'ip': '198.51.100.11'}])
    pve.host = '198.51.100.10'
    pve.config.ssh_port = 22
    pve.config.node_endpoints = {}
    api.set_manager('cluster_1', pve)
    r = admin(api, seed).post('/api/clusters/cluster_1/ssh/repin-host-keys', json={})
    assert r.status_code == 200, r.get_json()
    assert r.get_json() == {'success': True, 'removed': 2, 'hosts': 2, 'kept': 0}
    assert removed == [({'198.51.100.10', '198.51.100.11'}, [22])]
    assert not pve.get_node_status.called and not pve.member_node_ip.called


def _proxmox(api, host='198.51.100.10'):
    pve = api.make_fake_manager(cluster_id='cluster_1', get_nodes=[])
    pve.host = host
    pve.config.ssh_port = 22
    pve.config.node_endpoints = {}
    api.set_manager('cluster_1', pve)
    return pve


def test_a_proxmox_re_pin_keeps_a_host_an_incus_cluster_dials_a_member_at(api, seed, removed, monkeypatch):
    """The members of an Incus cluster are dialled at the addresses Incus names: one on the host
    of a Proxmox VE cluster keeps its pin unless the caller could re-pin that Incus cluster too."""
    from pegaprox.core.manager import UnreadDict
    _proxmox(api)
    other = _other_incus(members={'x1': {}}, at='198.51.100.10')
    ppglobals.cluster_managers['inc0other'] = other
    monkeypatch.setattr('pegaprox.utils.rbac.get_user_clusters', lambda *a, **k: ['cluster_1'])
    r = admin(api, seed).post('/api/clusters/cluster_1/ssh/repin-host-keys', json={})
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['kept'] == 1 and removed == [(set(), [22])]
    # members not read: it may dial any of them
    other.get_node_status = lambda: UnreadDict('the members were not read yet')
    other.member_node_ip = lambda name: '192.0.2.99'
    r = admin(api, seed).post('/api/clusters/cluster_1/ssh/repin-host-keys', json={})
    assert r.get_json()['kept'] == 1 and removed[-1] == (set(), [22])
    monkeypatch.setattr('pegaprox.utils.rbac.get_user_clusters', lambda *a, **k: ['cluster_1', 'inc0other'])
    r = admin(api, seed).post('/api/clusters/cluster_1/ssh/repin-host-keys', json={})
    assert r.get_json()['kept'] == 0 and removed[-1] == ({'198.51.100.10'}, [22])


def test_a_delete_keeps_the_pin_of_a_host_another_incus_cluster_dials_a_member_at(ssh_app, seed, removed):
    api, fake, ssh, mgr = ssh_app
    ppglobals.cluster_managers['inc0other'] = _other_incus(members={'x1': {}}, at='127.0.0.1')
    r = admin(api, seed).delete(f'/api/clusters/{CID}')
    assert r.status_code == 200, r.get_json()
    assert all('127.0.0.1' not in hosts for hosts, _ports in removed), removed


def test_a_proxmox_re_pin_whose_pin_file_cannot_be_rewritten_is_a_500(api, seed, db, tmp_path, monkeypatch):
    """Not a success with 0 dropped: the stale pin is still there and the next connection
    still meets it."""
    from pegaprox.utils import ssh_security
    _proxmox(api)
    path = tmp_path / 'known_hosts'
    path.write_text(f'198.51.100.10 {_HOST_KEY}\n')
    monkeypatch.setattr(ssh_security, '_KNOWN_HOSTS', str(path))

    def full(write):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(ssh_security, '_write_known_hosts', full)
    r = admin(api, seed).post('/api/clusters/cluster_1/ssh/repin-host-keys', json={})
    assert r.status_code == 500 and 'success' not in r.get_json(), r.get_json()
    assert path.read_text() == f'198.51.100.10 {_HOST_KEY}\n'
    assert audit(db, 'cluster.ssh_host_keys_repinned') == []


def test_a_proxmox_re_pin_keeps_another_name_on_the_line_of_its_host(api, seed, tmp_path, monkeypatch):
    """A line pinned by hand for the node and a backup server on it (ssh-keyscan names both):
    the re-pin takes the node's name off, the server keeps its pin."""
    from pegaprox.utils import ssh_security
    _proxmox(api)
    path = tmp_path / 'known_hosts'
    path.write_text(f'198.51.100.10,pbs.example {_HOST_KEY}\n')
    monkeypatch.setattr(ssh_security, '_KNOWN_HOSTS', str(path))
    r = admin(api, seed).post('/api/clusters/cluster_1/ssh/repin-host-keys', json={})
    assert r.status_code == 200 and r.get_json()['removed'] == 1, r.get_json()
    assert path.read_text() == f'pbs.example {_HOST_KEY}\n'


def test_a_line_naming_another_endpoint_beside_a_pair_keeps_that_name(tmp_path, monkeypatch):
    """known_hosts may name several hosts on one line: the pair's name goes, the others keep
    the line with its key and comment; a line left with no name goes."""
    import paramiko
    from pegaprox.utils import ssh_security as sec
    path = tmp_path / 'known_hosts'
    path.write_text(f'198.51.100.9,[198.51.100.9]:2222 {_HOST_KEY} pinned by hand\n'
                    f'node-a,198.51.100.9,node-b {_HOST_KEY}\n'
                    f'198.51.100.9 {_HOST_KEY}\n'
                    f'[198.51.100.9]:2299,node-c {_HOST_KEY}\n')
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', str(path))
    assert sec.remove_host_key_pairs([('198.51.100.9', 22), ('[198.51.100.9]', 2299)]) == 4
    assert path.read_text() == (f'[198.51.100.9]:2222 {_HOST_KEY} pinned by hand\n'
                                f'node-a,node-b {_HOST_KEY}\n'
                                f'node-c {_HOST_KEY}\n')
    keys = paramiko.hostkeys.HostKeys(str(path))
    assert keys.lookup('[198.51.100.9]:2222') and keys.lookup('node-b') and not keys.lookup('198.51.100.9')
    # without tokens_only every line that names the host goes, as before
    path.write_text(f'198.51.100.9,[198.51.100.9]:2222 {_HOST_KEY}\nnode-d {_HOST_KEY}\n')
    assert sec.remove_host_keys(['198.51.100.9']) == 1
    assert path.read_text() == f'node-d {_HOST_KEY}\n'


def test_a_repin_keeps_the_other_names_of_a_member_line(ssh_app, seed, tmp_path):
    api, fake, ssh, mgr = ssh_app
    assert mgr._ssh_exec('incus-1', 'hostname')[0] == 0
    known = tmp_path / 'known_hosts'
    line = ssh.known_hosts_line('incus-1')
    name, rest = line.split(None, 1)
    assert line in known.read_text()
    known.write_text(known.read_text().replace(line, f'{name},[127.0.0.1]:2299 {rest}'))
    r = admin(api, seed).post(URL, json={})
    assert r.status_code == 200, r.get_json()
    assert f'[127.0.0.1]:2299 {rest}' in known.read_text() and line not in known.read_text()


@pytest.mark.skipif(os.geteuid() == 0, reason='root enters a mode 000 directory')
def test_a_pin_directory_that_cannot_be_entered_is_no_missing_file(ssh_app, seed, db, tmp_path, monkeypatch):
    """Without search permission on its directory the pin file reads as not there to
    os.path.exists: the pairs of the Incus re-pin raise (a 500, no audit row), the Proxmox VE
    callers count 0 as they did, and a file that really is not there is 0 for both."""
    from pegaprox.utils import ssh_security as sec
    api, fake, ssh, mgr = ssh_app
    locked = tmp_path / 'locked'
    locked.mkdir()
    (locked / 'known_hosts').write_text(f'198.51.100.9 {_HOST_KEY}\n')
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', str(locked / 'known_hosts'))
    locked.chmod(0)
    try:
        with pytest.raises(PermissionError):
            sec.remove_host_key_pairs([('198.51.100.9', 22)])
        assert sec.remove_host_keys(['198.51.100.9']) == 0
        r = admin(api, seed).post(URL, json={})
        assert r.status_code == 500 and 'success' not in r.get_json(), r.get_json()
        assert audit(db, 'cluster.ssh_host_keys_repinned') == []
    finally:
        locked.chmod(0o700)
    assert (locked / 'known_hosts').read_text() == f'198.51.100.9 {_HOST_KEY}\n'
    monkeypatch.setattr(sec, '_KNOWN_HOSTS', str(tmp_path / 'none' / 'known_hosts'))
    assert sec.remove_host_key_pairs([('198.51.100.9', 22)]) == 0
    assert sec.remove_host_keys(['198.51.100.9']) == 0
