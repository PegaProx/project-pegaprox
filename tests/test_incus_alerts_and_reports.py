"""The alerts and the top guests of an Incus cluster, through the routes the UI calls.

docs/incus.md says alerts on CPU and memory and the reports take an Incus cluster like
any other. The background engine did evaluate its rules, but every cluster route of the
alerts (rules, firing incidents, acknowledge, mutes, channels) and the top guests were
outside INCUS_ENDPOINTS: a rule could not be set on the cluster, and what fired could
not be seen or muted there (lab, 23.12.). They read and write rows of PegaProx's own
database, the top guests the manager's cache.
MK Dec 2026 (#542)
"""
from test_incus_route_gate import CID, fake, gate  # noqa: F401 (fixtures)


def test_a_rule_set_on_the_cluster_fires_is_seen_acknowledged_and_muted(gate):
    from pegaprox.background import alerts
    _api, admin, _mgr = gate
    r = admin.post(f'/api/clusters/{CID}/alerts', json={'name': 'memory of the cluster', 'metric': 'memory',
                                                        'target_type': 'cluster', 'operator': '>',
                                                        'threshold': 0, 'enabled': True})
    assert r.status_code == 200, r.data
    rule = r.get_json()['alert']
    assert [a['id'] for a in admin.get(f'/api/clusters/{CID}/alerts').get_json()['alerts']] == [rule['id']]

    alerts.check_and_send_alerts()

    firing = admin.get(f'/api/clusters/{CID}/active-alerts').get_json()['active_alerts']
    assert [f['alert_id'] for f in firing] == [rule['id']], firing
    r = admin.post(f"/api/clusters/{CID}/active-alerts/{firing[0]['id']}/ack", json={})
    assert r.status_code == 200, r.data
    assert admin.get(f'/api/clusters/{CID}/active-alerts').get_json()['active_alerts'][0]['acked_by']

    r = admin.post(f'/api/clusters/{CID}/alert-mutes', json={'active_alert_id': firing[0]['id'], 'minutes': 30})
    assert r.status_code in (200, 201), r.data
    mutes = admin.get(f'/api/clusters/{CID}/alert-mutes').get_json()
    mute_ids = [m['id'] for m in (mutes.get('mutes') if isinstance(mutes, dict) else mutes)]
    assert len(mute_ids) == 1, mutes
    assert admin.delete(f'/api/clusters/{CID}/alert-mutes/{mute_ids[0]}').status_code == 200
    assert admin.get(f'/api/clusters/{CID}/alert-channels').status_code == 200

    assert admin.put(f"/api/clusters/{CID}/alerts/{rule['id']}", json={'threshold': 50}).status_code == 200
    assert admin.delete(f"/api/clusters/{CID}/alerts/{rule['id']}").status_code == 200
    assert admin.get(f'/api/clusters/{CID}/alerts').get_json()['alerts'] == []


def test_the_top_guests_come_from_its_guest_list(gate):
    _api, admin, mgr = gate
    r = admin.get(f'/api/clusters/{CID}/reports/top-vms?metric=memory&limit=5')
    assert r.status_code == 200, r.data
    names = [v.get('name') for v in (r.get_json().get('vms') if isinstance(r.get_json(), dict) else r.get_json())]
    assert names == ['web1'], r.get_json()


def test_the_affinity_rules_stay_the_balancers(gate):
    _api, admin, _mgr = gate
    r = admin.get(f'/api/clusters/{CID}/affinity-rules')
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS'
