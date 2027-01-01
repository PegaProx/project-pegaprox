"""A scrape bounds the rows and labels a cluster lists, and lets the hub in between them.

GET /api/metrics built eleven or more series per guest a node listed, and some per
storage, replication job and OSD, then joined, encoded and compressed the lot in one
stretch, with no limit on rows or on label length and no turn for the hub. A node that
listed 200,000 bare guests (0.5 MB on the wire) held every other request of the server
for ten seconds at each scrape. Now a cluster that lists more than _SERIES_ROWS_MAX rows
of one kind keeps its totals only, a label value is cut to _LABEL_MAX characters, the
loops give the hub its turns, and the answer goes out in pieces.

The same holds for the two other passes over such a list: the drift scan, which wrote
an event per row, and the per-guest filter of the ESXi frame of the live stream.
"""
import gzip
import json
import time

import pytest

import pegaprox.api.metrics_exporter as mx
from pegaprox.api import drift
from pegaprox.background import alert_events as E
from pegaprox.utils import realtime

from test_metrics_exporter_breadth import GUESTS, _Pve, _find, _fresh, _fresh_now, _one, _scrape  # noqa: F401
from test_metrics_node_health import _Scraped
from test_hub_stays_free_at_scale import _best_of_two, _held_briefly


def _estate(n):
    return [{'vmid': 1000 + i, 'type': 'qemu', 'node': f'pve{i % 4 + 1}', 'name': f'g{i}', 'status': 'running',
             'tags': 'prod', 'diskread': 1, 'diskwrite': 2, 'pressurecpusome': 1.0} for i in range(n)]


def _scrape_gzip(api):
    """A scrape as Prometheus sends it: it asks for gzip."""
    r = api.anon().get('/api/metrics', headers={'Accept-Encoding': 'gzip'})
    assert r.status_code == 200 and r.headers.get('Content-Encoding') == 'gzip'
    return gzip.decompress(r.get_data()).decode()


def test_a_scrape_lets_the_hub_in_between_its_guests(api):
    api.set_manager('big', _Scraped('Testi', _estate(10_000), nodes=('pve1', 'pve2', 'pve3', 'pve4')))
    body, gap, wall = _best_of_two(lambda: _scrape_gzip(api))
    assert len(_find(body, 'pegaprox_guest_running', cluster_id='big')) == 10_000
    assert _held_briefly(gap, wall), f'the hub was held {gap:.2f}s of {wall:.2f}s'


def test_a_scrape_lets_the_hub_in_between_the_tags_of_its_guests(api):
    # no guest gets more than ten tag series, yet every tag is read to pick them
    tags = ';'.join(f't{i:03d}' for i in range(500))
    guests = [{'vmid': 1000 + i, 'type': 'qemu', 'node': 'pve1', 'status': 'stopped', 'tags': tags}
              for i in range(2_000)]
    api.set_manager('big', _Scraped('Testi', guests))
    body, gap, wall = _best_of_two(lambda: _scrape(api))
    assert len(_find(body, 'pegaprox_guest_tag_info', cluster_id='big')) == 2_000 * mx._GUEST_TAGS_MAX
    assert _held_briefly(gap, wall), f'the hub was held {gap:.2f}s of {wall:.2f}s'


def test_the_answer_in_pieces_is_the_answer(monkeypatch):
    monkeypatch.setattr(mx, '_BODY_LINES', 3)
    for n in (1, 2, 3, 4, 6, 7):
        lines = [f'pegaprox_x{{i="{i}"}} {i}' for i in range(n)]
        pieces = list(mx._in_pieces(lines))
        assert len(pieces) == -(-n // 3)
        assert ''.join(pieces) == '\n'.join(lines) + '\n'


def test_a_label_value_is_cut_and_is_no_list(api):
    """The names of guests and nodes are the cluster's to choose, and each series of a guest
    carries them again. A list in the place of a name went into every series in full."""
    nested = [{'type': 'qemu', 'vmid': i} for i in range(1000)]
    api.set_manager('c1', _Pve('Testi', [
        dict(GUESTS[0], name='n' * 2000, tags='t' * 200),
        dict(GUESTS[1], node=nested, name='a"b\\c\nd'),
        dict(GUESTS[2], type={'a': nested}),
    ]))
    body = _scrape(api)
    for metric in ('pegaprox_guest_running', 'pegaprox_guest_uptime_seconds'):
        (long, _), = _find(body, metric, vmid=101)
        assert long['name'] == 'n' * mx._LABEL_MAX and long['node'] == 'pve1'
        (listed, _), = _find(body, metric, vmid=102)
        assert listed['node'] == '' and listed['name'] == 'a\\"b\\\\c d'
        (typed, _), = _find(body, metric, vmid=103)
        assert typed['type'] == ''
    assert [lbl['tag'] for lbl, _ in _find(body, 'pegaprox_guest_tag_info', vmid=101)] == ['t' * 64]
    assert max(len(line) for line in body.splitlines()) < 400
    # the values a label always had print as before: a number as itself, None as nothing
    assert mx._escape_label(101) == '101' and mx._escape_label(1.5) == '1.5' and mx._escape_label(None) == ''


def test_a_cluster_that_lists_too_many_rows_keeps_its_totals_only(api, monkeypatch, caplog):
    monkeypatch.setattr(mx, '_SERIES_ROWS_MAX', 4)
    monkeypatch.setattr(mx, '_series_rows_cut', set())
    stor = [{'type': 'storage', 'storage': f's{i}', 'node': 'pve1', 'status': 'available', 'maxdisk': 1}
            for i in range(5)]
    big = api.set_manager('big', _Pve('Big', _estate(5), stor))
    big.answer('/cluster/replication', [{'id': f'{1000 + i}-0', 'guest': 1000 + i, 'source': 'pve1',
                                         'target': 'pve2'} for i in range(5)])
    api.set_manager('fits', _Pve('Fits', _estate(4), stor[:4]))
    monkeypatch.setattr(E, '_osd', {'big': {'seen': True, 'last': {
        'at': time.time(), 'osds': {i: {'host': 'pve1', 'apply': 1.0, 'commit': 1.0} for i in range(5)}}}})
    with caplog.at_level('WARNING'):
        body = _scrape(api)
        _scrape(api)
    assert _one(body, 'pegaprox_cluster_vms_total', cluster_id='big') == 5
    assert _one(body, 'pegaprox_cluster_vms_running', cluster_id='big') == 5
    for name in ('pegaprox_guest_running', 'pegaprox_guest_uptime_seconds', 'pegaprox_guest_tag_info',
                 'pegaprox_guest_pressure_some_percent', 'pegaprox_storage_active',
                 'pegaprox_replication_enabled', 'pegaprox_ceph_osd_apply_latency_seconds'):
        assert _find(body, name, cluster_id='big') == [], name
    # a cluster right at the limit loses nothing
    assert len(_find(body, 'pegaprox_guest_running', cluster_id='fits')) == 4
    assert len(_find(body, 'pegaprox_guest_tag_info', cluster_id='fits')) == 4
    assert len(_find(body, 'pegaprox_storage_active', cluster_id='fits')) == 4
    # one warning per cluster and kind, however often it is scraped
    said = [r.getMessage() for r in caplog.records if 'no series per' in r.getMessage()]
    assert sorted(m.split('no series per ')[1].split(',')[0] for m in said) == \
        ['OSD', 'guest', 'replication job', 'storage']


def test_the_row_limit_comes_from_the_environment_or_is_the_default(monkeypatch):
    for value, limit in (('', 20000), ('500', 500), (' 30000 ', 30000), ('0', 1), ('-5', 1), ('many', 20000),
                         ('1e4', 20000)):
        monkeypatch.setenv('PEGAPROX_METRICS_SERIES_ROWS_MAX', value)
        assert mx._series_rows_max() == limit, value
    monkeypatch.delenv('PEGAPROX_METRICS_SERIES_ROWS_MAX')
    assert mx._series_rows_max() == 20000


# -- the drift scan and the ESXi frame -----------------------------------------------------------

CL = 'cluster_1'


def test_a_drift_scan_lets_the_hub_in_between_its_rows(api, seed, db, monkeypatch):
    """Each new event of a scan is a commit of its own, and how many objects there are is
    the cluster's answer."""
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES (?, ?, '10.0.0.1', 'root@pam', 'x')''', (CL, CL))
    m = api.make_fake_manager(CL)
    m.is_connected = True
    api.set_manager(CL, m)
    n = 3000
    db.conn.executemany("INSERT INTO drift_baselines (id, cluster_id, kind, scope, snapshot, created_at, created_by) "
                        "VALUES (?, ?, 'storage', ?, ?, '2026-10-01T00:00:00', 'root')",
                        [(f'b{i}', CL, f's{i}', json.dumps({'type': 'dir', 'content': 'iso'})) for i in range(n)])
    db.conn.commit()
    scans = []

    def state(mgr, cid):
        # another change at each scan, so each raises its events anew
        scans.append(1)
        return [('storage', f's{i}', {'type': 'dir', 'content': f'iso,backup{len(scans)}'}) for i in range(n)]
    monkeypatch.setattr(drift, '_fetch_state', state)
    monkeypatch.setattr(drift, '_evaluate_policy', lambda state, settings: [])
    from pegaprox.background import alerts
    monkeypatch.setattr('pegaprox.utils.webhooks.send_to_channels', lambda payload: None)
    monkeypatch.setattr(alerts, '_notification_handlers', [])
    result, gap, wall = _best_of_two(lambda: drift._scan_cluster_once(CL, autobaseline=False))
    assert len(result.get('events') or []) == n, {k: v for k, v in result.items() if k != 'events'}
    assert _held_briefly(gap, wall), f'the hub was held {gap:.2f}s of {wall:.2f}s'


def test_the_esxi_frame_lets_the_hub_in_between_its_guests(monkeypatch):
    seen = []
    monkeypatch.setattr(realtime, '_sse_stored_user', lambda name, role=None: {'username': name, 'role': 'viewer'})
    def may_view(vm):
        seen.append(vm)
        return sum(range(800)) > 0       # a little plain Python per guest, as the real check is
    monkeypatch.setattr('pegaprox.utils.rbac.vmware_vm_access', lambda user, vid, perm: may_view)
    monkeypatch.setattr(realtime, '_serialize_sse_message', lambda kind, data, cid, ts: len(data['vms']))
    vms = [{'vm': f'vm-{i}'} for i in range(80_000)]
    kept, gap, wall = _best_of_two(lambda: realtime._filtered_vmware_vms_frame(
        {'vmware_id': 'nowhere', 'vms': vms}, 'op', 0))
    assert kept == 80_000 and len(seen) == 160_000
    assert _held_briefly(gap, wall), f'the hub was held {gap:.2f}s of {wall:.2f}s'
