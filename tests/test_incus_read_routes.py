"""The read routes of an Incus cluster through the real app (core/incus_routes.py lists
them): the node map, the guest list, the members, the datacenter status, a member's
summary and charts, a guest's charts, config and guest info, with a real IncusManager on
the protocol fake. And the 5-minute collector (background/metrics.py) takes the guests,
the members and the storage totals of an Incus cluster from the manager.

MK Dec 2026 (#542)
"""
import time

import pytest

import pegaprox.globals as ppglobals
from _incus_env import manager_from_db, stop_incus_managers, store, trusted_identity
from _incus_fake import GIB, IncusFake
from pegaprox.core.config import save_config
from test_ha_api import _admin

CID = 'inc0rout'


@pytest.fixture
def fake():
    f = IncusFake()
    f.start()
    f.add_member('incus2', cpus=4, memory=16 * GIB)
    f.add_project('tenant-a')
    f.add_instance('web1', location='incus1')
    f.add_instance('web1', project='tenant-a', location='incus2')
    f.add_instance('vm1', project='tenant-a', itype='virtual-machine', location='incus2',
                   config={'limits.cpu': '2'})
    f.add_instance('off1', location='incus1', status='Stopped')
    yield f
    f.stop()


@pytest.fixture
def cluster(api, seed, db, fake):
    store(db, CID, fake, trusted_identity(fake))
    mgr = manager_from_db(db, CID)
    assert mgr.connect(), mgr.connection_error
    assert mgr.refresh_cache(force=True)
    api.set_manager(CID, mgr)
    save_config()
    admin = _admin(api, seed)
    yield api, admin, mgr
    stop_incus_managers(ppglobals.cluster_managers)


def _guests(mgr):
    return {(r['project'], r['name']): r for r in mgr.get_vm_resources()}


def _ok(r):
    assert r.status_code == 200, (r.status_code, r.data[:300])
    return r.get_json()


def test_the_cluster_lists(cluster):
    api, admin, mgr = cluster
    metrics = _ok(admin.get(f'/api/clusters/{CID}/metrics'))
    assert set(metrics) == {'incus1', 'incus2'} and metrics['incus2']['mem_total'] == 16 * GIB
    rows = _ok(admin.get(f'/api/clusters/{CID}/resources'))
    assert {(r['project'], r['name'], r['type']) for r in rows} == {
        ('default', 'web1', 'lxc'), ('tenant-a', 'web1', 'lxc'), ('tenant-a', 'vm1', 'qemu'),
        ('default', 'off1', 'lxc')}
    # the whole list of an admin goes out with an ETag, a second ask is a 304
    r = admin.get(f'/api/clusters/{CID}/resources')
    again = admin.get(f'/api/clusters/{CID}/resources', headers={'If-None-Match': r.headers['ETag']})
    assert again.status_code == 304
    nodes = _ok(admin.get(f'/api/clusters/{CID}/nodes'))
    assert sorted(n['node'] for n in nodes) == ['incus1', 'incus2'] and all(n['status'] == 'online' for n in nodes)
    vms = _ok(admin.get(f'/api/clusters/{CID}/vms'))['vms']
    assert len(vms) == 4 and {v['type'] for v in vms} == {'qemu', 'lxc'}
    ns = _ok(admin.get(f'/api/clusters/{CID}/nodes-status'))
    assert {n['node']: n['cpus'] for n in ns} == {'incus1': 8, 'incus2': 4}
    assert {n['arch'] for n in ns} == {'amd64'}


def test_the_datacenter_status(cluster):
    _api, admin, mgr = cluster
    st = _ok(admin.get(f'/api/clusters/{CID}/datacenter/status'))
    assert st['cluster']['cluster_type'] == 'incus' and st['cluster']['standalone'] is False
    assert st['nodes'] == {'online': 2, 'offline': 0, 'total': 2}
    assert st['guests']['vms'] == {'running': 1, 'stopped': 0, 'total': 1}
    assert st['guests']['containers'] == {'running': 2, 'stopped': 1, 'total': 3}
    assert st['resources']['cpu']['total'] == 12 and st['resources']['memory']['total'] == 48 * GIB
    assert st['resources']['storage']['total'] == 200 * GIB, 'the local pool of each member'


def test_a_member_summary_and_charts(cluster):
    _api, admin, mgr = cluster
    s = _ok(admin.get(f'/api/clusters/{CID}/nodes/incus2/summary'))
    assert s['node'] == 'incus2' and s['cpuinfo']['cpus'] == 4 and s['pveversion'] == 'Incus 7.0.1'
    perf = _ok(admin.get(f'/api/clusters/{CID}/nodes/incus2/rrddata?timeframe=hour'))
    assert set(perf['metrics']) >= {'cpu', 'memory', 'swap', 'iowait', 'loadavg', 'net_in', 'net_out', 'rootfs'}
    assert len(perf['timestamps']) == 1 and perf['metrics']['memory'][0] is not None
    # a name that is no member, a timeframe there is none of: said with the status, not a 200
    r = admin.get(f'/api/clusters/{CID}/nodes/nosuch/rrddata')
    assert r.status_code == 404 and 'no member' in r.get_json()['error'], r.data
    assert admin.get(f'/api/clusters/{CID}/nodes/incus2/rrddata?timeframe=decade').status_code == 400
    r = admin.get(f'/api/clusters/{CID}/nodes/nosuch/summary')
    assert r.status_code == 404 and r.get_json() == {'error': 'nosuch is no member of this cluster'}, r.data
    hist = _ok(admin.get(f'/api/clusters/{CID}/nodes/incus2/metrics-history'
                         f'?from={int(time.time()) - 3600}&to={int(time.time())}'))
    assert hist['node'] == 'incus2' and hist['timestamps'] == []


def test_the_summary_of_a_cluster_that_is_not_connected_says_so(cluster):
    """Not a 200 with an empty summary, which the node view drew as a node with nothing on it."""
    _api, admin, mgr = cluster
    mgr.disconnect()
    r = admin.get(f'/api/clusters/{CID}/nodes/incus2/summary')
    assert r.status_code >= 500 and r.get_json().get('error'), (r.status_code, r.data)


def test_a_guest_its_charts_config_and_info(cluster, fake):
    _api, admin, mgr = cluster
    vm = _guests(mgr)[('tenant-a', 'vm1')]
    base = f"/api/clusters/{CID}/vms/{vm['node']}/qemu/{vm['vmid']}"
    rrd = _ok(admin.get(f'{base}/rrd/hour'))
    assert rrd['vmid'] == vm['vmid'] and rrd['type'] == 'qemu' and rrd['node'] == 'incus2'
    assert set(rrd['metrics']) == {'cpu', 'memory', 'disk_read', 'disk_write', 'net_in', 'net_out'}
    cfg = _ok(admin.get(f'{base}/config'))
    assert cfg['project'] == 'tenant-a' and cfg['hardware']['cores'] == 2 and cfg['incus']['type'] == 'virtual-machine'
    by_id = _ok(admin.get(f"/api/clusters/{CID}/vms/{vm['vmid']}/config"))
    assert by_id['uuid'] == cfg['uuid']
    info = _ok(admin.get(f'{base}/guest-info'))
    assert info['agent_running'] is True and info['ip_addresses'] == [fake.instance('vm1', 'tenant-a')['_ip']]
    assert 'success' not in info and 'http_status' not in info

    # the type in the URL is the guest's, or 400; an unknown vmid is a 404, never a 500
    lxc = f"/api/clusters/{CID}/vms/{vm['node']}/lxc/{vm['vmid']}"
    for path in ('rrd/hour', 'config', 'guest-info'):
        assert admin.get(f'{lxc}/{path}').status_code == 400, path
        assert admin.get(f"/api/clusters/{CID}/vms/incus2/qemu/99999/{path}").status_code == 404, path

    # deleted behind PegaProx and made again under the name: the old vmid is gone
    fake.instance('vm1', 'tenant-a')['status'] = 'Stopped'
    fake.delete_instance('vm1', 'tenant-a')
    fake.add_instance('vm1', project='tenant-a', itype='virtual-machine', location='incus2')
    assert admin.get(f'{base}/config').status_code == 404
    assert admin.get(f'{base}/guest-info').status_code == 404


def test_a_disconnected_cluster_answers_offline(cluster):
    _api, admin, mgr = cluster
    mgr.disconnect()
    for path in ('resources', 'nodes', 'vms', 'datacenter/status'):
        r = admin.get(f'/api/clusters/{CID}/{path}')
        assert r.status_code == 503 and r.get_json().get('offline') is True, path


def test_the_collector_takes_an_incus_cluster(cluster, fake):
    """One 5-minute snapshot: the guests by vmid, the members, the storage totals from
    get_storages() (it asked the PVE REST API before, which an Incus manager has not)."""
    from pegaprox.background.metrics import collect_metrics_snapshot
    _api, _admin_client, mgr = cluster
    fake.add_pool('remote', driver='ceph')
    for m in ('incus1', 'incus2'):
        fake.set_member(m, _pools={'local': (10 * GIB, 100 * GIB), 'remote': (7 * GIB, 70 * GIB)})
    mgr.invalidate()
    assert mgr.refresh_cache(force=True)
    fake.clear_calls()
    snap = collect_metrics_snapshot()['clusters'][CID]
    assert set(snap['nodes']) == {'incus1', 'incus2'}
    assert snap['totals']['vms_running'] == 1 and snap['totals']['cts_running'] == 2
    assert snap['totals']['cts_stopped'] == 1 and len(snap['vms']) == 4
    # a local pool summed over the members, a shared one once
    assert snap['storage']['local'] == {'used': 20 * GIB, 'total': 200 * GIB, 'pct': 10.0}
    assert snap['storage']['remote'] == {'used': 7 * GIB, 'total': 70 * GIB, 'pct': 10.0}
    assert fake.calls == [], 'the collector reads the cache'
