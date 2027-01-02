"""What a cluster adds to a metrics snapshot stays the size of a cluster.

The collector keyed a snapshot by the node, guest and storage names the cluster answered
with and stored them as they came, however long, in a new row every five minutes that is
kept for the whole retention. One storage named with 30 MB of text (29 KB of gzip on the
wire) grew pegaprox.db by 8.8 GB a day, until the volume it shares with the accounts and
the audit log was full. A name no real cluster has is left out now, and a cluster that
still comes to more than metrics_store.CLUSTER_MAX in one snapshot is left out of that
snapshot with a line in the log. A roster stored before that bound is not unpacked whole
into a chart either, and a read keeps one roster per cluster, not every one of the range.
NS Jan 2027
"""
import logging
import types
import zlib
from datetime import datetime

import pytest

import pegaprox.api.nodes as nodes_api
import pegaprox.background.metrics as metrics
from pegaprox import constants
from pegaprox.background import metrics_store as ms
from pegaprox.core import dbcrypto, ha

LONG = 'a' * 3_000_000
NODE = {'status': 'online', 'cpu': 0.25, 'maxcpu': 8, 'mem': 4, 'maxmem': 16}
GUEST = {'type': 'qemu', 'status': 'running', 'vmid': 100, 'cpu': 0.5, 'mem': 1, 'maxmem': 2, 'maxcpu': 2,
         'node': 'pve1'}
STORAGE = {'storage': 'local', 'maxdisk': 100, 'disk': 25}


def _manager(nodes=(), guests=(), storage=()):
    answer = {'data': [STORAGE, *storage]}
    session = types.SimpleNamespace(get=lambda url, timeout=None: types.SimpleNamespace(
        status_code=200, json=lambda: answer))
    return types.SimpleNamespace(
        is_connected=True, config=types.SimpleNamespace(name='Lab'), cluster_type='proxmox',
        nodes={'pve1': NODE, **dict.fromkeys(nodes, NODE)},
        get_vm_resources=lambda: [dict(GUEST), *guests], host='10.0.0.1', api_port=8006,
        _create_session=lambda: session)


@pytest.fixture
def collect(monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    monkeypatch.setattr(nodes_api, '_hw_consent_state', lambda: (False, {}))
    monkeypatch.setattr(nodes_api, '_redfish_consent_state', lambda: (False, {}))

    def _collect(**listed):
        monkeypatch.setattr(metrics, 'cluster_managers', {'acme': _manager(**listed)})
        return metrics.collect_metrics_snapshot()
    return _collect


def _size(snapshot):
    return sum(len(body) + len(raw or b'') for _cid, _ord, _part, raw, body in
               ms.plan_snapshot({'clusters': snapshot['clusters']}))


@pytest.mark.parametrize('listed', [
    {'storage': [dict(STORAGE, storage=LONG)]},
    {'storage': [{'id': LONG, 'maxdisk': 100, 'disk': 25}]},
    {'nodes': [LONG]},
    {'guests': [dict(GUEST, vmid=LONG)]},
    {'guests': [dict(GUEST, vmid=[LONG])]},
], ids=['storage', 'storage id', 'node', 'vmid', 'vmid list'])
def test_a_name_no_cluster_has_is_not_taken(collect, listed):
    plain, snap = collect(), collect(**listed)
    for key in ('nodes', 'vms', 'storage'):
        assert snap['clusters']['acme'][key] == plain['clusters']['acme'][key]
    assert _size(snap) < 1000


@pytest.mark.parametrize('host', [LONG, [LONG], {'a': LONG}], ids=['long', 'list', 'dict'])
def test_a_guest_is_kept_without_a_host_that_is_no_name(collect, host):
    snap = collect(guests=[dict(GUEST, vmid=101, node=host)])
    assert snap['clusters']['acme']['vms']['101']['n'] == ''
    assert _size(snap) < 1000


def test_the_names_a_cluster_has_are_taken(collect):
    node, storage = 'n' * 63, 's' * 255
    cd = collect(nodes=[node], guests=[dict(GUEST, vmid=999999999, node=node)],
                 storage=[dict(STORAGE, storage=storage), {'id': f'storage/{node}/{storage[:100]}',
                                                            'maxdisk': 4, 'disk': 1}])['clusters']['acme']
    assert set(cd['nodes']) == {'pve1', node}
    assert cd['vms']['999999999']['n'] == node
    assert set(cd['storage']) == {'local', storage, f'storage/{node}/{storage[:100]}'}


def test_no_more_storages_than_any_cluster_has_are_taken(collect):
    many = [dict(STORAGE, storage=f'store-{i}') for i in range(5000)]
    cd = collect(storage=many)['clusters']['acme']
    assert len(cd['storage']) == metrics._STORAGES_MAX
    assert 'local' in cd['storage']


def test_a_storage_of_another_cluster_type_needs_a_name_too():
    out = {}
    mgr = types.SimpleNamespace(cluster_type='incus', get_storages=lambda: [
        {'storage': LONG, 'total': 10, 'used': 1}, {'storage': 'pool1', 'total': 10, 'used': 5}])
    metrics._nonpve_storage_totals(mgr, out)
    assert list(out) == ['pool1']


def _rows():
    conn = dbcrypto.connect(constants.DATABASE_FILE)
    try:
        kept = conn.execute('SELECT cluster_id, SUM(LENGTH(body)) FROM metrics_part GROUP BY cluster_id').fetchall()
        rows = conn.execute('SELECT COUNT(*) FROM metrics_history').fetchone()[0]
    finally:
        conn.close()
    return rows, [tuple(r) for r in kept]


def test_a_cluster_over_the_limit_is_left_out_of_the_snapshot(db, collect, monkeypatch, caplog):
    # every name is one the collector takes; only their number and length are beyond a cluster
    monkeypatch.setattr(metrics, '_STORAGES_MAX', 100000)
    many = [dict(STORAGE, storage=f'store-{i:0240d}') for i in range(10000)]
    snap = collect(storage=many)
    assert len(snap['clusters']['acme']['storage']) == 10001
    snap['clusters']['globex'] = collect()['clusters']['acme']
    snap['timestamp'] = datetime.now().isoformat()
    with caplog.at_level(logging.WARNING):
        assert metrics.save_metrics_snapshot(snap) is True
    rows, kept = _rows()
    assert rows == 1 and [c for c, _n in kept] == ['globex'] and kept[0][1] < 1000
    assert any('acme' in r.getMessage() and 'not kept' in r.getMessage() for r in caplog.records)


def test_ten_thousand_guests_are_well_within_the_limit(collect):
    guests = [dict(GUEST, vmid=1000 + i, node=f'pve{i % 32}') for i in range(10000)]
    snap = collect(nodes=[f'pve{i}' for i in range(32)], guests=guests)
    assert len(snap['clusters']['acme']['vms']) == 10001
    plan = ms.plan_snapshot({'clusters': snap['clusters']})
    assert ms._fitting(plan) is plan
    assert _size(snap) * 4 < ms.CLUSTER_MAX


def _roster(names):
    vms = {str(100 + i): {'t': 'qemu', 'r': True, 'cpu': 1.0, 'mem': 1.0, 'maxmem': 1, 'maxcpu': 1, 'n': n}
           for i, n in enumerate(names)}
    return ms.encode_guests(vms, {})


def test_a_roster_longer_than_a_writer_keeps_is_not_unpacked():
    """A roster of a cluster that named its host with millions of characters, stored before
    the bound: 29 KB in the database, 30 MB and more once unpacked, for every row a chart read."""
    roster, _dyn = _roster(['h' * (ms.CLUSTER_MAX + 10)])
    packed = zlib.compress(roster, 6)
    assert len(packed) < 100000
    with pytest.raises(ValueError):
        ms.unpack_roster(packed)
    with pytest.raises(ValueError):
        ms.unpack_roster(zlib.compress(roster, 6)[:-8])
    fine, _dyn = _roster(['pve1', 'pve2'])
    assert ms.unpack_roster(zlib.compress(fine, 6)) == fine


def test_a_read_keeps_one_roster_of_each_cluster():
    bodies = {rid: _roster([f'pve{rid}-{j}' for j in range(3)]) for rid in (1, 2, 3)}
    parts = ms.SnapParts([], [{'id': rid, 'body': zlib.compress(raw, 6)} for rid, (raw, _d) in bodies.items()])
    for rid, (_raw, dyn) in bodies.items():
        assert list(parts.guests(rid, dyn, cid='acme')) == ['100', '101', '102']
    assert list(parts._rosters) == ['acme'] and parts._rosters['acme'][0] == 3
    parts.guests(1, bodies[1][1], cid='globex')
    assert sorted(parts._rosters) == ['acme', 'globex']
