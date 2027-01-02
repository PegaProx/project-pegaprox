"""A figure one node sends that JSON cannot write costs no other cluster its sample.

json.loads reads a maxmem of 4300 digits, and the mem_total of two such nodes has one digit
more than json.dumps writes. The five-minute snapshot of all clusters was encoded in one
loop, so the save raised and no cluster of any tenant got a sample, round after round, with
a log line that named no cluster; GET /api/global/summary was a 500 for everybody who sees
that cluster. A node figure is taken only as a finite number in range now, and a cluster
that does not encode anyway is left out of its snapshot alone (the backfill, which has to
convert a stored row whole, still raises).
NS Jan 2027
"""
import json
import logging
import types
from datetime import datetime, timedelta

import pytest

import pegaprox.api.nodes as nodes_api
from pegaprox.background import metrics, metrics_store as ms
from pegaprox.core import ha
from pegaprox.utils.sanitization import node_figure

GIB = 1024 ** 3
HUGE = int('9' * 4300)


def _cluster(name='Testi'):
    return {'name': name, 'nodes': {'pve1': {'cpu': 5.0, 'mem_percent': 40.0, 'maxcpu': 8, 'maxmem': GIB}},
            'totals': {'cpu_total': 8, 'cpu_used': 0.4, 'mem_total': GIB, 'mem_used': 1},
            'vms': {}, 'storage': {'local': {'used': 1, 'total': 2, 'pct': 50.0}}}


def test_a_cluster_that_does_not_encode_is_left_out_alone(db, caplog):
    odd = _cluster('odd')
    odd['totals']['mem_total'] = HUGE + HUGE
    ts = (datetime.now() - timedelta(minutes=1)).isoformat()
    with caplog.at_level(logging.ERROR):
        assert metrics.save_metrics_snapshot(
            {'timestamp': ts, 'clusters': {'c1': _cluster(), 'c2': odd, 'c3': _cluster('Drei')}}) is True
    assert any('c2: left out of the snapshot' in r.getMessage() for r in caplog.records)
    got = metrics.load_metrics_history(days=1)['snapshots']
    want = json.loads(json.dumps({'clusters': {'c1': _cluster(), 'c3': _cluster('Drei')}}))
    want['timestamp'] = ts
    assert len(got) == 1 and ms._same(got[0], want)


def test_the_backfill_still_takes_a_row_whole_or_not_at_all():
    odd = _cluster('odd')
    odd['totals']['mem_total'] = HUGE + HUGE
    stored = {'clusters': {'c1': _cluster(), 'c2': odd}}
    with pytest.raises(ValueError):
        ms.plan_snapshot(stored, check=True, ref=stored)


@pytest.mark.parametrize('value, top, kept', [
    (0.25, 1 << 32, 0.25), (8, 1 << 32, 8), (64 * GIB, 1 << 63, 64 * GIB), (0, 1 << 63, 0),
    (HUGE, 1 << 63, 0), (1 << 32, 1 << 32, 0), (-1, 1 << 63, 0), (float('inf'), 1 << 63, 0),
    (float('nan'), 1 << 63, 0), ('8', 1 << 32, 0), (None, 1 << 63, 0), (True, 1 << 63, 0), ([8], 1 << 63, 0),
])
def test_a_node_figure_is_a_finite_number_in_range(value, top, kept):
    got = node_figure(value, top)
    assert got == kept and type(got) is type(kept)


def _node(**figures):
    return dict({'status': 'online', 'cpu': 0.02, 'maxcpu': 16, 'mem': 4 * GIB, 'maxmem': 64 * GIB}, **figures)


@pytest.fixture
def collect(monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    monkeypatch.setattr(nodes_api, '_hw_consent_state', lambda: (False, {}))
    monkeypatch.setattr(nodes_api, '_redfish_consent_state', lambda: (False, {}))

    def _collect(nodes):
        session = types.SimpleNamespace(get=lambda url, timeout=None: types.SimpleNamespace(
            status_code=200, json=lambda: {'data': []}))
        mgr = types.SimpleNamespace(
            is_connected=True, config=types.SimpleNamespace(name='Lab'), cluster_type='proxmox', nodes=nodes,
            get_vm_resources=lambda: [], host='10.0.0.1', api_port=8006, _create_session=lambda: session)
        monkeypatch.setattr(metrics, 'cluster_managers', {'acme': mgr})
        return metrics.collect_metrics_snapshot()['clusters']['acme']
    return _collect


@pytest.mark.parametrize('figures', [{'maxmem': HUGE}, {'cpu': HUGE}, {'maxcpu': HUGE}, {'mem': HUGE},
                                     {'cpu': float('inf')}, {'maxmem': float('nan')}, {'cpu': '0.5'}],
                         ids=['maxmem', 'cpu', 'maxcpu', 'mem', 'cpu inf', 'maxmem nan', 'cpu text'])
def test_the_collector_counts_a_figure_that_is_no_number_as_0(collect, figures):
    cd = collect({'pve1': _node(**figures), 'pve2': _node(**figures), 'pve3': _node()})
    assert set(cd['nodes']) == {'pve1', 'pve2', 'pve3'}
    key = next(iter(figures))
    assert cd['nodes']['pve1'][{'cpu': 'cpu', 'mem': 'mem_percent'}.get(key, key)] == 0
    # the snapshot encodes, and the totals hold what the other figures add up to
    assert ms.plan_snapshot({'clusters': {'acme': cd}})
    assert cd['totals']['mem_total'] <= 3 * 64 * GIB and cd['totals']['cpu_total'] <= 3 * 16


def test_the_collector_keeps_the_figures_of_a_real_node(collect):
    cd = collect({'pve1': _node()})
    assert cd['nodes']['pve1'] == {'cpu': 2.0, 'mem_percent': 6.2, 'maxcpu': 16, 'maxmem': 64 * GIB}
    assert cd['totals']['cpu_total'] == 16 and cd['totals']['mem_total'] == 64 * GIB


@pytest.mark.parametrize('figures', [{'maxmem': HUGE}, {'cpu': HUGE, 'maxcpu': HUGE}])
def test_the_global_summary_answers_with_such_a_node_in_the_cluster(api, seed, figures):
    mgr = api.set_manager('cluster_1', api.make_fake_manager(cluster_id='cluster_1'))
    mgr.is_connected = True
    mgr.config.name = 'acme'
    mgr.nodes = {'pve1': _node(**figures), 'pve2': _node(**figures), 'pve3': _node()}
    mgr.get_vm_resources.return_value = []
    admin = api.as_user(seed.user('root_adm', role='admin'))
    r = admin.get('/api/global/summary')
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    s = r.get_json()
    assert s['nodes']['online'] == 3
    assert s['resources']['mem_total'] <= 3 * 64 * GIB and s['resources']['cpu_total'] <= 3 * 16
