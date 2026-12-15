"""The VM alert rules of a cluster share one read of its guests per pass.

The alert pass runs every minute and asked get_vm_resources() for every enabled rule on a
guest, a fresh /cluster/resources walk each time (3.8 MB and about 0.1 s of hub CPU at 10k
guests), then searched the list for its one vmid. 100 such rules were 100 walks a minute and
about 17% of the hub. The rows are read once per cluster and pass now and found by vmid, as
the backup SLA scans already are.

MK Dec 2026
"""
import types

import pytest

import pegaprox.background.alerts as A
from pegaprox.globals import cluster_managers


class _Guests:
    is_connected, cluster_type = True, 'proxmox'

    def __init__(self, n):
        self.config = types.SimpleNamespace(name='lab')
        self.reads = 0
        self.rows = [{'vmid': 100 + i, 'name': f'vm{100 + i}', 'cpu': (i % 10) / 10.0,
                      'mem': 50, 'maxmem': 100, 'disk': 0, 'maxdisk': 0} for i in range(n)]

    def get_vm_resources(self, *a, **kw):
        self.reads += 1
        return list(self.rows)


@pytest.fixture
def pass_over(db, monkeypatch):
    mgr = _Guests(200)
    cluster_managers['c1'] = mgr
    monkeypatch.setattr(A, '_alert_last_sent', {})
    monkeypatch.setattr(A, '_last_eval', {})
    try:
        yield mgr
    finally:
        cluster_managers.pop('c1', None)


def _rules(monkeypatch, rules):
    store = {'alerts': rules, 'enabled': True}
    monkeypatch.setattr(A, 'load_alerts_config', lambda: store)


def test_fifty_vm_rules_read_the_guests_once(pass_over, monkeypatch):
    rules = [{'id': f'r{k}', 'name': f'cpu {100 + k}', 'cluster_id': 'c1', 'metric': 'cpu',
              'operator': '>', 'threshold': 1000, 'enabled': True, 'channels': [],
              'target_type': 'vm', 'target_id': str(100 + k)} for k in range(50)]
    rules.append(dict(rules[0], id='mem', metric='memory', target_id='150'))
    rules.append(dict(rules[0], id='gone', target_id='9999'))
    _rules(monkeypatch, rules)

    A.check_and_send_alerts()

    assert pass_over.reads == 1, f'{pass_over.reads} guest walks for 52 rules'
    # each rule still got its own guest's value
    for k in range(50):
        assert A._last_eval[f'r{k}']['current_value'] == pytest.approx((k % 10) * 10.0), k
    assert A._last_eval['mem']['current_value'] == pytest.approx(50.0)
    assert 'no value' in A._last_eval['gone']['reason']
    # and the next pass reads them again
    A.check_and_send_alerts()
    assert pass_over.reads == 2
