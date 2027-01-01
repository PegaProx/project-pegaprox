"""An alert rule's target is the name of a node or a VMID, and never more of an API path than that.

A metric rule names the node it watches in target_id. The request hook knows a node by the
keys `node`, `target` and their kin and does not look at target_id, while the alert loop
wrote that value into /nodes/<target_id>/status every minute and sent it with the credential
stored for the cluster. With the target
'pve1/query-url-metadata?url=http://10.0.0.7:8080/admin%3Fx%3D' an account holding no more
than cluster.config had the node fetch that URL. On a Proxmox VE cluster the routes that write
a rule answer 400 to such a target now (the host of an XCP-ng pool may still be called
anything), and for a rule stored earlier get_node_summary sends no request.
"""
import json
import types

import pytest
import requests
from requests.adapters import HTTPAdapter

import pegaprox.background.alerts as alerts
from pegaprox.api.alerts import load_cluster_alerts, save_cluster_alerts
from pegaprox.core.manager import PegaProxManager

CID = 'cluster_1'
POOL = 'pool_x'
REFUSED = {'error': "'target_id' must be a node name or a VMID"}
ELSEWHERE = ['pve1/query-url-metadata?url=http://10.0.0.7:8080/admin%3Fx%3D', 'pve1/scan/nfs', 'pve1?x=',
             'pve1#', 'pve1%2Fscan%2Fnfs', 'pve1\\scan', ['pve1/scan/nfs?server=10.0.0.7&x='], {'a': 'pve1/x'}]


class _Rec(HTTPAdapter):
    """Keeps method and path of each request and answers as a node with half its CPU in use."""
    def __init__(self):
        super().__init__()
        self.sent = []

    def send(self, request, **kw):
        self.sent.append((request.method, request.path_url))
        r = requests.Response()
        r.status_code = 200
        r._content = json.dumps({'data': {'cpu': 0.5}}).encode()
        r.request = request
        return r


@pytest.fixture
def world(api, seed, monkeypatch):
    pm = PegaProxManager.__new__(PegaProxManager)
    pm._api_token, pm._ticket, pm._csrf_token, pm._ssl_verify = None, 'TICKET', 'CSRF', False
    session = pm._create_session()
    rec = _Rec()
    session.mount('https://', rec)
    pve = api.make_fake_manager(cluster_id=CID)
    pve.is_connected, pve.host, pve.api_port = True, '10.0.0.1', 8006
    pve.nodes_in_maintenance = set()
    pve.config = types.SimpleNamespace(name=CID, check_interval=300, host='10.0.0.1', enabled=True, paused=False)
    pve._create_session.return_value = session
    pve._api_get.side_effect = lambda url, **kw: session.get(url, **kw)
    pve.get_node_summary = types.MethodType(PegaProxManager.get_node_summary, pve)
    api.set_manager(CID, pve)
    pool = api.make_fake_manager(cluster_id=POOL, cluster_type='xcpng', get_node_summary={'cpu': 0.5})
    pool.config = types.SimpleNamespace(name=POOL, check_interval=300, host='h', enabled=True, paused=False)
    api.set_manager(POOL, pool)
    monkeypatch.setattr(alerts, '_alert_last_sent', {})
    monkeypatch.setattr(alerts, '_last_eval', {})
    admin = api.as_user(seed.user('root_adm', role='admin'))
    return types.SimpleNamespace(admin=admin, rec=rec, pool=pool)


def _rule(target_id, cid=CID, **over):
    return dict({'name': 'cpu', 'metric': 'cpu', 'operator': '>', 'threshold': 99, 'cluster_id': cid,
                 'target_type': 'node', 'target_id': target_id, 'channels': []}, **over)


def _stored(cid=CID):
    return load_cluster_alerts().get(cid, [])


def _refused(r):
    assert r.status_code == 400 and r.get_json() == REFUSED, (r.status_code, r.get_data(as_text=True))


@pytest.mark.parametrize('target', ELSEWHERE)
def test_a_new_rule_on_a_target_that_is_no_name_is_refused(world, target):
    _refused(world.admin.post(f'/api/clusters/{CID}/alerts', json=_rule(target)))
    assert _stored() == []
    _refused(world.admin.post('/api/alerts', json=_rule(target)))


@pytest.mark.parametrize('target', ELSEWHERE)
def test_a_rule_is_not_moved_to_a_target_that_is_no_name(world, target):
    r = world.admin.post(f'/api/clusters/{CID}/alerts', json=_rule('pve1'))
    assert r.status_code == 200, r.get_data(as_text=True)
    rid = r.get_json()['alert']['id']
    _refused(world.admin.put(f'/api/clusters/{CID}/alerts/{rid}', json={'target_id': target}))
    assert [a['target_id'] for a in _stored()] == ['pve1']


def test_the_flat_route_does_not_move_a_rule_to_a_target_that_is_no_name(world):
    # PUT /api/alerts/<id> edits the rules of load_alerts_config, the per-cluster ones included
    r = world.admin.post(f'/api/clusters/{CID}/alerts', json=_rule('pve1'))
    assert r.status_code == 200, r.get_data(as_text=True)
    _refused(world.admin.put(f"/api/alerts/{r.get_json()['alert']['id']}", json={'target_id': ELSEWHERE[0]}))
    assert [a['target_id'] for a in _stored()] == ['pve1']


def test_a_vm_rule_with_such_a_target_does_not_become_a_node_rule(world):
    save_cluster_alerts({CID: [dict(_rule(ELSEWHERE[0], target_type='vm'), id='old1', enabled=True)]})
    _refused(world.admin.put(f'/api/clusters/{CID}/alerts/old1', json={'target_type': 'node'}))
    assert [a['target_type'] for a in _stored()] == ['vm']
    r = world.admin.put(f'/api/clusters/{CID}/alerts/old1', json={'target_type': 'node', 'target_id': 'pve1'})
    assert r.status_code == 200, r.get_data(as_text=True)


@pytest.mark.parametrize('target_type,target', [('node', 'pve1'), ('node', 'pve-01.lab'), ('vm', '100'),
                                                ('vm', 100), ('cluster', ''), ('cluster', None)])
def test_a_node_name_and_a_vmid_are_taken_as_before(world, target_type, target):
    r = world.admin.post(f'/api/clusters/{CID}/alerts', json=_rule(target, target_type=target_type))
    assert r.status_code == 200, r.get_data(as_text=True)
    rid = r.get_json()['alert']['id']
    r = world.admin.put(f'/api/clusters/{CID}/alerts/{rid}', json={'threshold': 80, 'target_id': target})
    assert r.status_code == 200, r.get_data(as_text=True)


def test_an_xcpng_host_keeps_its_free_name(world):
    r = world.admin.post(f'/api/clusters/{POOL}/alerts', json=_rule('xen host #1', cid=POOL))
    assert r.status_code == 200, r.get_data(as_text=True)
    rid = r.get_json()['alert']['id']
    r = world.admin.put(f'/api/clusters/{POOL}/alerts/{rid}', json={'target_id': 'rack 2/xen host #2'})
    assert r.status_code == 200, r.get_data(as_text=True)
    alerts.check_and_send_alerts()
    world.pool.get_node_summary.assert_called_once_with('rack 2/xen host #2')


def test_the_loop_reads_the_node_of_a_rule(world):
    r = world.admin.post(f'/api/clusters/{CID}/alerts', json=_rule('pve1'))
    assert r.status_code == 200, r.get_data(as_text=True)
    alerts.check_and_send_alerts()
    assert world.rec.sent == [('GET', '/api2/json/nodes/pve1/status'), ('GET', '/api2/json/nodes/pve1/version')]
    assert alerts._last_eval[r.get_json()['alert']['id']].get('current_value') == pytest.approx(50.0)


@pytest.mark.parametrize('target', [t for t in ELSEWHERE if isinstance(t, str)] + ['..', 'pve1 '])
def test_a_rule_stored_with_such_a_target_sends_nothing(world, target):
    save_cluster_alerts({CID: [dict(_rule(target), id='old1', enabled=True)]})
    assert [a['target_id'] for a in _stored()] == [target]
    alerts.check_and_send_alerts()
    assert world.rec.sent == []
