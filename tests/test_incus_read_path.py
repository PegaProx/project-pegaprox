"""The read path of an IncusManager on the protocol fake (core/incus_nodes.py,
core/incus_guests.py, the metrics step of core/incus_metrics.py): members as nodes, the
instances of every project as PVE guest rows with a vmid each, the load as rates from two
metrics texts, an offline member and its guests, a restricted certificate, a standalone
server, storage pools and networks, and the config and guest info of one guest with the
uuid checked. Every read answers from the cache.

MK Dec 2026 (#542)
"""
import time

import pytest

from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import GIB, IncusFake
from pegaprox.core import ha
from pegaprox.core.manager import UnreadList

CID = 'inc0read'


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def lab(clock):
    """The lab of the plan: three members, the projects default, tenant-a and tenant-b,
    web1 in default and in tenant-a, a VM, a stopped container."""
    f = IncusFake()
    f.clock = clock
    f.start()
    f.add_member('incus2', cpus=4, memory=16 * GIB)
    f.add_member('incus3', cpus=2, memory=8 * GIB)
    f.add_project('tenant-a')
    f.add_project('tenant-b')
    f.add_instance('web1', location='incus1', load={'cpu': 0.5, 'rx': 4000.0, 'tx': 1000.0})
    f.add_instance('web1', project='tenant-a', location='incus2', load={'cpu': 0.25})
    f.add_instance('vm1', project='tenant-a', itype='virtual-machine', location='incus2',
                   config={'limits.cpu': '2', 'limits.memory': '384MiB'}, load={'cpu': 1.0})
    f.add_instance('alp1', project='tenant-b', location='incus3', status='Stopped')
    yield f
    f.stop()


def _manager(db, fake, clock, **ident):
    store(db, CID, fake, trusted_identity(fake, **ident))
    mgr = manager_from_db(db, CID)
    mgr._mono = clock
    start = time.time() - clock.t
    mgr._wall = lambda: start + clock.t
    assert mgr.connect(), mgr.connection_error
    return mgr


@pytest.fixture
def mgr(db, lab, clock):
    m = _manager(db, lab, clock)
    clock.t += 30           # the guests have been running a while
    assert m.refresh_cache(force=True)
    yield m
    m.stop()


def _rows(mgr):
    return {(r['project'], r['name']): r for r in mgr.get_vm_resources()}


def _step(mgr, clock, fake, seconds=15):
    clock.t += seconds
    assert mgr.refresh_cache(force=True)
    assert mgr._step_errors == {}, mgr._step_errors


def test_the_members_are_nodes(mgr):
    nodes = {n['node']: n for n in mgr.get_nodes()}
    assert set(nodes) == {'incus1', 'incus2', 'incus3'}
    n2 = nodes['incus2']
    assert n2['status'] == 'online' and n2['type'] == 'node' and n2['id'] == 'node/incus2'
    assert n2['maxcpu'] == 4 and n2['maxmem'] == 16 * GIB and n2['uptime'] == 86400
    # memory used is the total less what is available (/1.0/resources), not less free
    assert n2['mem'] == 16 * GIB - (16 * GIB - 16 * GIB // 4)
    st = mgr.get_node_status()['incus2']
    assert st['offline'] is False and st['loadavg'] == [0.1, 0.2, 0.3]
    assert st['cpuinfo'] == {'cpus': 4, 'cores': 4, 'sockets': 1, 'model': 'Fake CPU'}
    assert st['pveversion'] == 'Incus 7.0.1' and st['arch'] == 'amd64' and st['cpu_basis'] == 'guests'
    assert st['disk_total'] is None, 'Incus reports no root filesystem of a member'
    assert mgr.nodes.keys() == nodes.keys()
    assert mgr.member_node_ip('incus2') == '127.0.0.1' and mgr.member_node_ip('nosuch') is None
    status = mgr.get_cluster_status()
    assert (status['nodes'], status['vms'], status['qemu'], status['lxc'], status['running_vms']) == (3, 4, 1, 3, 3)
    assert status['cluster_type'] == 'incus' and status['clustered'] is True


def test_every_project_is_listed_and_web1_twice_with_two_vmids(mgr, db):
    rows = _rows(mgr)
    assert set(rows) == {('default', 'web1'), ('tenant-a', 'web1'), ('tenant-a', 'vm1'), ('tenant-b', 'alp1')}
    a, b = rows[('default', 'web1')], rows[('tenant-a', 'web1')]
    assert a['vmid'] != b['vmid'] and a['uuid'] != b['uuid']
    assert (a['node'], b['node']) == ('incus1', 'incus2')
    vm = rows[('tenant-a', 'vm1')]
    assert vm['type'] == 'qemu' and vm['id'] == f"qemu/{vm['vmid']}" and a['type'] == 'lxc'
    assert vm['maxcpu'] == 2 and vm['maxmem'] == 384 << 20
    assert rows[('tenant-b', 'alp1')]['status'] == 'stopped' and a['status'] == 'running'
    for r in rows.values():
        for key in ('cpu', 'maxcpu', 'mem', 'maxmem', 'disk', 'maxdisk', 'uptime', 'netin', 'netout',
                    'template', 'tags', 'lock', 'cpu_percent', 'mem_percent'):
            assert key in r, key
    # sorted by vmid, as PVE lists them, and only guests
    vmids = [r['vmid'] for r in mgr.get_vm_resources()]
    assert vmids == sorted(vmids) and len(vmids) == 4
    assert {r['vmid'] for r in mgr.get_vms('incus2')} == {b['vmid'], vm['vmid']}
    # the ids are the map's
    assert db.incus_resolve_vmid(CID, b['vmid'])['project'] == 'tenant-a'


def test_the_load_is_a_rate_of_two_samples(mgr, lab, clock):
    first = _rows(mgr)[('default', 'web1')]
    assert first['cpu'] == 0 and first['netin'] > 0, 'one sample: counters, no rate yet'
    _step(mgr, clock, lab)
    rows = _rows(mgr)
    web = rows[('default', 'web1')]
    # 0.5 cores of the one the fake gives a container without limits.cpu
    assert web['cpu'] == pytest.approx(0.5, abs=0.01) and web['cpu_percent'] == pytest.approx(50, abs=1)
    assert web['netin'] > first['netin'], 'netin stays a counter, as in /cluster/resources'
    assert web['mem'] == 256 << 20 and web['maxmem'] == GIB
    vm = rows[('tenant-a', 'vm1')]
    assert vm['cpu'] == pytest.approx(0.5, abs=0.01), 'one core busy of two'
    assert vm['uptime'] > 0 and rows[('tenant-b', 'alp1')]['uptime'] == 0
    st = mgr.get_node_status()
    # a member's CPU is what its guests use of its cores, its network their traffic
    assert st['incus2']['cpu_percent'] == pytest.approx((0.25 + 1.0) / 4 * 100, abs=1)
    assert st['incus1']['netin'] == pytest.approx(4000, rel=0.05)
    assert st['incus3']['cpu_percent'] == 0


def test_a_load_that_was_not_measured_is_no_reading_for_the_alert_rules(api, mgr, lab, clock, monkeypatch):
    """MK Dec 2026 - with the metrics stale a running guest has CPU and memory 0 in its row,
    for whoever sums the rows; the row says they were not measured, and a VM rule skips them
    instead of evaluating the 0. A stopped guest's 0 is a reading."""
    from pegaprox.background import alerts
    api.set_manager(CID, mgr)
    _step(mgr, clock, lab)
    rows = _rows(mgr)
    web, off = rows[('default', 'web1')], rows[('tenant-b', 'alp1')]
    # the fake sends no file system metrics: the disk is not measured, CPU and memory are
    assert web['unmeasured'] == ('disk',) and 'unmeasured' not in off
    rules = [dict(id=f'inc-u{i}', cluster_id=CID, metric=m, target_type='vm', target_id=str(vmid), operator='>',
                  threshold=101, enabled=True, name=f'inc-u{i}')
             for i, (m, vmid) in enumerate((('cpu', web['vmid']), ('memory', web['vmid']), ('cpu', off['vmid'])))]
    monkeypatch.setattr(alerts, 'load_alerts_config', lambda: {'alerts': rules, 'enabled': True})
    monkeypatch.setattr(alerts, 'send_alert_email', lambda *a, **k: None, raising=False)

    def reasons():
        alerts._last_eval.clear()
        alerts.check_and_send_alerts()
        return [alerts._last_eval[r['id']].get('reason', '') for r in rules]
    # measured: the rule is evaluated
    said = reasons()
    assert all(s.startswith('below threshold') for s in said), said

    # the metrics fail for longer than a sample is shown
    lab.fail('/1.0/metrics', status=500, times=100)
    for _ in range(4):
        clock.t += 15
        assert mgr.refresh_cache(force=True)
    assert 'metrics' in mgr.refresh_errors()
    rows = _rows(mgr)
    web = rows[('default', 'web1')]
    assert web['status'] == 'running' and web['cpu'] == 0 and web['mem'] == 0
    assert web['unmeasured'] == ('cpu', 'memory', 'disk')
    said = reasons()
    assert said[0] == f"cpu of vm '{web['vmid']}' is not measured right now", said
    assert said[1] == f"memory of vm '{web['vmid']}' is not measured right now", said
    assert said[2].startswith('below threshold (cpu=0.0%'), said


def test_a_member_load_that_was_not_measured_is_no_reading_for_the_node_and_cluster_rules(api, mgr, lab, clock,
                                                                                        monkeypatch):
    """MK Dec 2026 - a member's CPU is what its guests use. With their metrics failing it is
    a 0 with load_unread: the node rule read the 0 through the summary and the cluster rule
    averaged it, so `cpu < 10` fired on what was not measured. Memory still comes."""
    from pegaprox.background import alerts
    api.set_manager(CID, mgr)
    _step(mgr, clock, lab)
    rules = [dict(id='inc-n1', cluster_id=CID, metric='cpu', target_type='node', target_id='incus1', operator='<',
                  threshold=-1, enabled=True, name='inc-n1'),
             dict(id='inc-c1', cluster_id=CID, metric='cpu', target_type='cluster', target_id=CID, operator='<',
                  threshold=-1, enabled=True, name='inc-c1'),
             dict(id='inc-n2', cluster_id=CID, metric='memory', target_type='node', target_id='incus1', operator='<',
                  threshold=-1, enabled=True, name='inc-n2')]
    monkeypatch.setattr(alerts, 'load_alerts_config', lambda: {'alerts': rules, 'enabled': True})
    monkeypatch.setattr(alerts, 'send_alert_email', lambda *a, **k: None, raising=False)

    def reasons():
        alerts._last_eval.clear()
        alerts.check_and_send_alerts()
        return [alerts._last_eval[r['id']].get('reason', '') for r in rules]
    # measured: every rule is evaluated
    said = reasons()
    assert all(said) and not any('not measured' in s for s in said), said

    lab.fail('/1.0/metrics', status=500, times=100)
    for _ in range(4):
        clock.t += 15
        assert mgr.refresh_cache(force=True)
    assert mgr.get_node_status()['incus1']['load_unread'] is True
    said = reasons()
    assert said[0] == "cpu of node 'incus1' is not measured right now", said
    assert said[1] == 'the CPU of a node of this cluster is not measured right now', said
    assert 'not measured' not in said[2], said
    # and no reading either way: an open incident of the two is not closed by the grace as
    # if it had recovered (_sla_unknown), the memory rule's is judged as before
    keys = {f'inc-n1:{CID}:node:incus1:cpu', f'inc-c1:{CID}:cluster:{CID}:cpu'}
    assert keys <= alerts._sla_unknown, alerts._sla_unknown
    assert f'inc-n2:{CID}:node:incus1:memory' not in alerts._sla_unknown
    # measured again: a reading decides once more
    lab.clear_faults()
    for _ in range(3):
        clock.t += 15
        assert mgr.refresh_cache(force=True)
    reasons()
    assert not keys & alerts._sla_unknown, alerts._sla_unknown


def test_a_member_load_that_was_not_measured_is_a_gap_in_its_chart(mgr, lab, clock):
    """MK Dec 2026 - a member's CPU and network are what its guests use. With the metrics
    failing the member state still comes, and the 0s of guests without a rate went into the
    rings as idle readings; they are gaps now, the memory of the member state stays."""
    _step(mgr, clock, lab)
    st = mgr.get_node_status()['incus2']
    assert st['load_unread'] is False and st['cpu_percent'] > 0
    lab.fail('/1.0/metrics', status=500, times=1000)
    for _ in range(10):
        clock.t += 15
        assert mgr.refresh_cache(force=True)
    st = mgr.get_node_status()['incus2']
    assert st['load_unread'] is True and st['cpu_percent'] == 0
    m = mgr.get_node_rrddata('incus2', 'hour')['metrics']
    assert m['cpu'][-1] is None and m['net_in'][-1] is None and m['net_out'][-1] is None, m
    # the slots of the 60 s ring fall where the wall clock puts them: one of the first ones holds a load
    # read while the metrics answered (the very first feed has no rate yet, which is a gap too)
    assert m['memory'][-1] is not None and any(x is not None for x in m['cpu'][:-1]), m['cpu']
    # a member without running guests uses nothing, which is a reading
    assert mgr.get_node_status()['incus3']['load_unread'] is False


def test_a_restart_gives_no_rate_and_a_stopped_guest_no_load(mgr, lab, clock):
    _step(mgr, clock, lab)
    lab.instance('web1')['_t0'] = lab.now()     # counters from 0 again
    _step(mgr, clock, lab)
    assert _rows(mgr)[('default', 'web1')]['cpu'] == 0
    _step(mgr, clock, lab)
    assert _rows(mgr)[('default', 'web1')]['cpu'] > 0.4
    lab.instance('web1', 'tenant-a')['status'] = 'Stopped'
    _step(mgr, clock, lab)
    row = _rows(mgr)[('tenant-a', 'web1')]
    assert (row['status'], row['cpu'], row['mem'], row['netin']) == ('stopped', 0, 0, 0)


def test_an_offline_member_and_its_guests(mgr, lab, clock):
    before = _rows(mgr)
    lab.set_member('incus2', status='Offline', message='No heartbeat')
    clock.t += 15
    assert mgr.refresh_cache(force=True)
    assert mgr.is_connected
    st = mgr.get_node_status()
    assert st['incus2']['offline'] is True and st['incus2']['status'] == 'offline'
    assert st['incus2']['cpu_percent'] == 0 and st['incus2']['incus_status'] == 'Offline'
    assert st['incus1']['offline'] is False
    rows = _rows(mgr)
    # listed by Incus without config: the vmid they had, status unknown
    for key in (('tenant-a', 'web1'), ('tenant-a', 'vm1')):
        assert rows[key]['vmid'] == before[key]['vmid'] and rows[key]['status'] == 'unknown', key
        assert rows[key]['node'] == 'incus2' and rows[key]['cpu'] == 0
    assert rows[('default', 'web1')]['status'] == 'running'
    # the offline member is not asked for its state or metrics
    lab.clear_calls()
    clock.t += 15
    assert mgr.refresh_cache(force=True)
    assert not [c for c in lab.calls if 'incus2' in c.path or c.query.get('target') == 'incus2']
    lab.set_member('incus2', status='Online', message='Fully operational')
    clock.t += 15
    assert mgr.refresh_cache(force=True)
    assert mgr.get_node_status()['incus2']['offline'] is False
    assert _rows(mgr)[('tenant-a', 'vm1')]['status'] == 'running'


def test_a_member_whose_state_fails_goes_offline_once_its_state_is_old(mgr, lab, clock):
    lab.fail('/1.0/cluster/members/incus3/state', status=500, times=100)
    clock.t += 15
    mgr.refresh_cache(force=True)
    assert mgr.get_node_status()['incus3']['offline'] is False, 'a fresh state still stands'
    clock.t += 200
    mgr.refresh_cache(force=True)
    assert mgr.get_node_status()['incus3']['offline'] is True
    assert mgr.is_connected and mgr._step_errors == {}


def test_reads_never_ask_incus(mgr, lab):
    lab.clear_calls()
    for _ in range(3):
        mgr.get_vm_resources()
        mgr.get_vm_resources(max_age=6)
        mgr.get_node_status()
        mgr.get_nodes()
        mgr.get_vms()
        mgr.get_storages()
        mgr.get_networks()
        mgr.get_cluster_status()
        _ = mgr.nodes
    assert lab.calls == []


def test_max_age_hands_out_the_cached_list_and_0_a_copy(mgr):
    held = mgr._vm_resources_cache
    assert mgr.get_vm_resources(max_age=6) is held[1]
    copy = mgr.get_vm_resources()
    assert copy == held[1] and copy is not held[1] and copy[0] is not held[1][0]
    copy[0]['name'] = 'changed'
    assert held[1][0]['name'] != 'changed'


def test_disconnected_reads_say_so(mgr):
    mgr.disconnect()
    rows = mgr.get_vm_resources()
    assert isinstance(rows, UnreadList) and rows.offline and rows == []
    assert mgr.get_node_status() == {} and mgr.get_nodes() == [] and mgr.get_storages() == []
    assert isinstance(mgr.get_vms(), UnreadList)


def test_before_the_first_read_the_list_is_unread(db, lab, clock):
    mgr = _manager(db, lab, clock)
    try:
        rows = mgr.get_vm_resources()
        assert isinstance(rows, UnreadList) and not rows.offline
    finally:
        mgr.stop()


def test_a_first_instance_list_that_fails_is_unread_not_empty(db, lab, clock):
    """MK Dec 2026 - the members answer, the first instance list does not: the rows were
    composed from nothing, and [] went out as live, zero guests with guests_unread False."""
    mgr = _manager(db, lab, clock)
    try:
        lab.fail('/1.0/instances', status=500, times=1)
        assert mgr.refresh_cache(force=True)
        assert mgr.get_nodes()
        rows = mgr.get_vm_resources()
        assert isinstance(rows, UnreadList) and rows == [] and 'Internal server error' in rows.text
        assert getattr(mgr.get_vms(), 'unavailable', False)
        assert mgr.get_cluster_status()['guests_unread'] is True
        # the next read clears it
        clock.t += 15
        assert mgr.refresh_cache(force=True)
        rows = mgr.get_vm_resources()
        assert not getattr(rows, 'unavailable', False) and len(rows) == 4
    finally:
        mgr.stop()


def test_an_empty_instance_list_read_once_is_live(db, clock):
    with IncusFake() as fake:
        fake.clock = clock
        mgr = _manager(db, fake, clock)
        try:
            assert mgr.refresh_cache(force=True)
            rows = mgr.get_vm_resources()
            assert rows == [] and not getattr(rows, 'unavailable', False)
            assert mgr.get_cluster_status()['guests_unread'] is False
        finally:
            mgr.stop()


def test_a_standby_hands_out_no_vmid(db, lab, clock, monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    mgr = _manager(db, lab, clock)
    try:
        assert mgr.refresh_cache(force=True)
        assert mgr.get_vm_resources() == [] and db.incus_vmid_rows(CID) == []
        # once the active has numbered them (the sync), the standby lists them
        monkeypatch.setattr(ha, 'is_active', lambda: True)
        with lab.lock:
            from pegaprox.core.incus import vmid_key
            db.incus_sync_vmids(CID, [vmid_key(i) for i in lab.instances.values()])
        monkeypatch.setattr(ha, 'is_active', lambda: False)
        assert mgr.refresh_cache(force=True)
        assert len(mgr.get_vm_resources()) == 4
    finally:
        mgr.stop()


def test_a_restricted_certificate_asks_project_by_project(db, lab, clock):
    lab.add_instance('db2', project='tenant-b', location='incus3')
    mgr = _manager(db, lab, clock, restricted=True, projects=('tenant-a', 'tenant-b'))
    try:
        lab.deny_project('tenant-b')
        lab.clear_calls()
        assert mgr.refresh_cache(force=True)
        rows = _rows(mgr)
        # tenant-b answers 403: left out, the rest is there
        assert set(rows) == {('tenant-a', 'web1'), ('tenant-a', 'vm1')}
        assert not [c for c in lab.calls if c.query.get('all-projects')], 'a restricted one may not ask for all'
        metrics = [c for c in lab.calls if c.path == '/1.0/metrics']
        assert len(metrics) == 6 and {c.query.get('project') for c in metrics} == {'tenant-a', 'tenant-b'}
        clock.t += 15
        assert mgr.refresh_cache(force=True)
        assert _rows(mgr)[('tenant-a', 'vm1')]['cpu'] > 0.4
        # a project that fails otherwise keeps what was known of it
        lab.denied.clear()
        clock.t += 15
        assert mgr.refresh_cache(force=True)
        assert ('tenant-b', 'db2') in _rows(mgr)
        lab.fail('/1.0/instances', status=500, project='tenant-b', times=5)
        clock.t += 15
        assert mgr.refresh_cache(force=True)
        assert ('tenant-b', 'db2') in _rows(mgr)
    finally:
        mgr.stop()


def test_a_standalone_server_is_one_node_named_after_its_host(db, clock):
    with IncusFake(server_name='lonely', clustered=False) as fake:
        fake.clock = clock
        fake.add_instance('web1', load={'cpu': 0.5})
        fake.add_instance('vm1', itype='virtual-machine')
        mgr = _manager(db, fake, clock)
        try:
            assert mgr.refresh_cache(force=True)
            clock.t += 15
            assert mgr.refresh_cache(force=True)
            assert mgr._step_errors == {}, mgr._step_errors
            assert [n['node'] for n in mgr.get_nodes()] == ['lonely']
            rows = {r['name']: r for r in mgr.get_vm_resources()}
            assert {r['node'] for r in rows.values()} == {'lonely'}, 'location "none" is the server'
            assert rows['web1']['cpu'] == pytest.approx(0.5, abs=0.01)
            st = mgr.get_node_status()['lonely']
            assert st['offline'] is False and st['mem_total'] == 32 * GIB and st['uptime'] == 86400
            assert mgr.member_node_ip('lonely') == fake.host
            # no member list, no ?target= on a standalone server
            assert not [c for c in fake.calls if c.path == '/1.0/cluster/members' or 'target' in c.query]
        finally:
            mgr.stop()


def test_storage_pools_and_networks(mgr, lab, clock):
    lab.add_pool('remote', driver='ceph')
    lab.set_member('incus1', _pools={'local': (20 * GIB, 100 * GIB), 'remote': (5 * GIB, 50 * GIB)})
    lab.set_member('incus2', _pools={'local': (30 * GIB, 100 * GIB), 'remote': (5 * GIB, 50 * GIB)})
    lab.add_network('incusbr1', config={'ipv4.address': '10.62.0.1/24', 'bgp.peers.a.password': 'hunter2'})
    clock.t += 60
    assert mgr.refresh_cache(force=True)
    rows = mgr.get_storages()
    local = sorted((r['node'], r['used'], r['total']) for r in rows if r['storage'] == 'local')
    assert local == [('incus1', 20 * GIB, 100 * GIB), ('incus2', 30 * GIB, 100 * GIB),
                     ('incus3', 20 * GIB, 100 * GIB)]
    remote = [r for r in rows if r['storage'] == 'remote']
    assert len(remote) == 1 and remote[0]['shared'] is True and remote[0]['node'] is None
    assert remote[0]['used'] == 5 * GIB and remote[0]['type'] == 'ceph'
    assert {r['storage'] for r in mgr.get_storages('incus2')} == {'local', 'remote'}
    assert all(r['status'] == 'available' and 'images' in r['content'] for r in rows)
    nets = {n['name']: n for n in mgr.get_networks()}
    assert nets['incusbr1']['cidr'] == '10.62.0.1/24' and nets['incusbr0']['managed'] is True
    assert 'hunter2' not in repr(nets), 'a network config holds secrets'
    assert set(mgr.get_projects()) == {'default', 'tenant-a', 'tenant-b'}


def test_the_config_of_a_guest_is_read_now_and_masked(mgr, lab):
    lab.instance('web1')['config'].update({'cloud-init.user-data': '#cloud-config\npassword: s3cret',
                                           'limits.cpu': '0-1', 'limits.memory': '2GiB',
                                           'boot.autostart': 'true'})
    lab.instance('web1')['devices']['data'] = {'type': 'disk', 'source': '/srv/secret-path', 'path': '/data'}
    vmid = _rows(mgr)[('default', 'web1')]['vmid']
    got = mgr.get_vm_config('incus1', vmid, 'lxc')
    assert got['success'], got
    cfg = got['config']
    assert (cfg['vmid'], cfg['type'], cfg['project'], cfg['node']) == (vmid, 'lxc', 'default', 'incus1')
    assert cfg['hardware']['cores'] == 2 and cfg['hardware']['memory'] == 2048
    assert cfg['options']['onboot'] == 1
    assert {d['id'] for d in cfg['disks']} == {'root', 'data'}
    assert [n['network'] for n in cfg['networks']] == ['incusbr0']
    text = repr(cfg)
    assert 's3cret' not in text and '/srv/secret-path' not in text
    assert cfg['raw']['cloud-init.user-data'] == '***'
    assert not [k for k in cfg['raw'] if k.startswith('volatile.') and k != 'volatile.uuid']

    # the type in the URL has to be the guest's
    bad = mgr.get_vm_config('incus1', vmid, 'qemu')
    assert not bad['success'] and bad['http_status'] == 400
    assert mgr.get_vm_config('incus1', 99999, 'lxc')['http_status'] == 404

    # deleted and made again under its name: another guest, the old vmid finds nothing
    lab.instance('web1')['status'] = 'Stopped'
    lab.delete_instance('web1')
    lab.add_instance('web1', location='incus1')
    gone = mgr.get_vm_config('incus1', vmid, 'lxc')
    assert not gone['success'] and gone['http_status'] == 404


def test_no_user_metadata_value_goes_out_only_its_key(mgr, lab):
    """MK Dec 2026 - user.* is free-form: a key or a credential under any name. Every value of
    it is masked in raw, config and expanded_config; the key names stay for the view."""
    lab.instance('web1')['config'].update({'user.ssh_key': 'ssh-ed25519 AAAAkey', 'user.api_credential': 'cred-42',
                                           'user.note': 'plain words', 'limits.cpu': '1'})
    vmid = _rows(mgr)[('default', 'web1')]['vmid']
    got = mgr.get_vm_config('incus1', vmid, 'lxc')
    assert got['success'], got
    cfg = got['config']
    text = repr(cfg)
    assert 'AAAAkey' not in text and 'cred-42' not in text and 'plain words' not in text
    for view in (cfg['raw'], cfg['incus']['config'], cfg['incus']['expanded_config']):
        assert {k: view[k] for k in ('user.ssh_key', 'user.api_credential', 'user.note')} == \
            {'user.ssh_key': '***', 'user.api_credential': '***', 'user.note': '***'}
    # what is no user metadata is still shown
    assert cfg['raw']['limits.cpu'] == '1' and cfg['raw']['volatile.uuid']


def test_guest_info_has_the_addresses_and_the_list_keeps_them(mgr, lab):
    vmid = _rows(mgr)[('tenant-a', 'web1')]['vmid']
    info = mgr.get_guest_info('incus2', vmid, 'lxc')
    assert info['success'] and info['is_lxc'] and info['hostname'] == 'web1'
    ip = lab.instance('web1', 'tenant-a')['_ip']
    assert info['ip_addresses'] == [ip] and info['interfaces'][0]['ips'][0]['family'] == 'ipv4'
    assert info['os_pretty_name'] == 'Debian GNU/Linux 13'
    mgr.refresh_cache(force=True)
    assert _rows(mgr)[('tenant-a', 'web1')]['ip'] == ip
    # a VM without the agent says nothing about itself
    lab.instance('vm1', 'tenant-a')['_os_info'] = False
    vm = mgr.get_guest_info('incus2', _rows(mgr)[('tenant-a', 'vm1')]['vmid'], 'qemu')
    assert vm['success'] and vm['agent_running'] is False and vm['ip_addresses'] == []


def test_the_node_summary(mgr):
    s = mgr.get_node_summary('incus2')
    assert s['node'] == 'incus2' and s['status'] == 'online' and s['uptime'] == 86400
    assert s['memory']['total'] == 16 * GIB and s['cpuinfo']['cpus'] == 4
    assert s['kversion'] == '6.12.41' and s['incus_version'] == '7.0.1'
    assert s['storage_pools'] == [{'pool': 'local', 'used': 20 * GIB, 'total': 100 * GIB}]
    assert mgr.get_node_summary('nosuch') == {}


def test_members_never_read_are_unread_not_absent(api, seed, db, lab, clock):
    """MK Dec 2026 - the first member list fails while the other steps answer: the manager is
    connected with no node rows, and the summary of a member answered {} - a 404 at the route,
    no such member. It is unread until the members were read once, then {} is no member."""
    from test_ha_api import _admin
    mgr = _manager(db, lab, clock)
    try:
        lab.fail('/1.0/cluster/members', status=500, times=1, exact=True)
        assert mgr.refresh_cache(force=True)
        assert mgr.is_connected and 'members' in mgr.refresh_errors()
        for got in (mgr.get_node_summary('incus2'), mgr.get_node_status(), mgr.get_nodes()):
            assert getattr(got, 'unavailable', False) and not got, got
        assert 'Internal server error' in mgr.get_node_summary('incus2').text
        api.set_manager(CID, mgr)
        admin = _admin(api, seed)
        r = admin.get(f'/api/clusters/{CID}/nodes/incus2/summary')
        assert r.status_code != 404 and r.status_code >= 500, (r.status_code, r.data)
        # read once: a member has its summary, a name that is none is no member
        clock.t += 15
        assert mgr.refresh_cache(force=True)
        assert mgr.get_node_summary('incus2')['node'] == 'incus2'
        assert not getattr(mgr.get_nodes(), 'unavailable', False) and len(mgr.get_nodes()) == 3
        assert mgr.get_node_summary('nosuch') == {} and not getattr(mgr.get_node_summary('nosuch'), 'unavailable', False)
        assert admin.get(f'/api/clusters/{CID}/nodes/nosuch/summary').status_code == 404
        assert admin.get(f'/api/clusters/{CID}/nodes/incus2/summary').status_code == 200
    finally:
        mgr.stop()


def test_a_failing_step_keeps_what_the_cache_had(mgr, lab, clock):
    before = _rows(mgr)
    lab.fail('/1.0/instances', status=500, times=3)
    clock.t += 15
    mgr.refresh_cache(force=True)
    assert 'instances' in mgr._step_errors and mgr.is_connected
    assert set(_rows(mgr)) == set(before)


def test_the_host_end_of_a_device_node_and_a_proxy_is_masked(mgr, lab):
    """The host path of a disk was masked, the device node of the member a unix-char device
    passes through and the address a proxy listens on were not."""
    lab.instance('web1')['devices'].update({
        'tty': {'type': 'unix-char', 'source': '/dev/ttyUSB7', 'path': '/dev/ttyS1'},
        'blk': {'type': 'unix-block', 'source': '/dev/disk/by-id/wwn-0x5000c5', 'path': '/dev/xvdz'},
        'web': {'type': 'proxy', 'listen': 'tcp:192.0.2.10:8443', 'connect': 'tcp:127.0.0.1:443'}})
    vmid = _rows(mgr)[('default', 'web1')]['vmid']
    cfg = mgr.get_vm_config('incus-1', vmid, 'lxc')['config']
    text = repr(cfg)
    for host_side in ('/dev/ttyUSB7', 'wwn-0x5000c5', '192.0.2.10:8443', '127.0.0.1:443'):
        assert host_side not in text, host_side
    devs = cfg['incus']['devices']
    # the guest's own end stays
    assert devs['tty']['path'] == '/dev/ttyS1' and devs['tty']['source_kind'] == 'host'
    assert devs['blk']['path'] == '/dev/xvdz' and devs['web']['type'] == 'proxy'
