"""Two shared paths of phase 4b that no route of the gate covers:

  * the federation names an Incus cluster of a linked site 'incus' (core/federation.py
    CLUSTER_TYPES, read by the linked view and the relay's cluster list), not 'other'
  * the 5-minute collector probes no temperature on an Incus member, which has no sensor
    read: no fan-out over the members, nothing parked for an hour; a Proxmox VE node is
    probed as before

MK Dec 2026 (#542)
"""
import types

from _incus_parity_env import CID, connect, lab  # noqa: F401
from pegaprox.background import metrics
from pegaprox.core import federation, federation_relay


def test_a_linked_incus_cluster_is_typed_incus_and_the_other_types_are_as_before():
    for kind in ('incus', 'proxmox', 'xcpng', 'esxi'):
        assert federation._view_row({'name': 'lab', 'type': kind, 'enabled': True})['type'] == kind
        row = federation_relay._list_row({'id': 'inc0a1b2', 'name': 'lab', 'type': kind, 'connected': True}, 'site2')
        assert row['cluster_type'] == kind
    assert federation._view_row({'name': 'lab', 'type': 'hyperv'})['type'] == 'other'
    assert federation_relay._list_row({'id': 'inc0a1b2', 'type': 'hyperv'}, 'site2')['cluster_type'] == 'other'


def test_no_temperature_probe_on_an_incus_member(db, lab, monkeypatch):
    import pegaprox.globals as ppglobals
    m = connect(db, lab)
    fanned = []
    real = metrics.run_per_node

    def per_node(calls, **kw):
        fanned.append(sorted(calls))
        return real(calls, **kw)
    monkeypatch.setattr(metrics, 'run_per_node', per_node)
    ppglobals.cluster_managers[CID] = m
    try:
        snap = metrics.collect_metrics_snapshot()
        nodes = snap['clusters'][CID]['nodes']
        assert set(nodes) == {'incus-1', 'incus-2', 'incus-3'}
        assert all('temp' not in n for n in nodes.values())
        assert fanned == [], 'a temperature fan-out over the members'
        assert getattr(m, '_node_temp_probe_backoff', None) in (None, {})
        assert metrics._node_hottest_temp(m, 'incus-1') is None
        assert getattr(m, '_node_temp_probe_backoff', None) in (None, {})
    finally:
        ppglobals.cluster_managers.pop(CID, None)
        m.stop()


def test_a_proxmox_node_is_still_probed():
    asked = []

    class Pve:
        cluster_type = 'proxmox'

        def get_node_sensors(self, node):
            asked.append(node)
            return {'sensors': [{'kind': 'temp', 'value': 41.5}, {'kind': 'temp', 'value': 57.0}]}

    class NoSensors:
        cluster_type = 'xcpng'

    assert metrics._node_hottest_temp(Pve(), 'pve1') == 57.0 and asked == ['pve1']
    # a type without a sensor read that is no Incus cluster is parked as before
    other = NoSensors()
    assert metrics._node_hottest_temp(other, 'xcp1') is None
    assert 'xcp1' in other._node_temp_probe_backoff
    assert metrics._no_sensor_read(types.SimpleNamespace(cluster_type='incus')) is True
    assert metrics._no_sensor_read(Pve()) is False and metrics._no_sensor_read(other) is False
