"""A stop of a guest whose shutdown hangs aborts that shutdown first.

A shutdown of a VM or container that still runs holds the guest's lock, and the stop
waited for it and failed with "can't lock file". Since Proxmox VE 8.2 the stop of both
(qemu-server 8.1.2 and pve-container 5.0.10, fix #4474) takes overrule-shutdown=1: it
aborts the guest's running qmshutdown/vzshutdown first and does nothing when none runs.
PegaProx sends it with every stop where PVE takes it:

- the node runs pve-manager 8.2 or newer (an older one answers 400 for the unknown
  parameter); a version that cannot be read counts as older
- the guest list shows the guest without an HA state: PVE refuses the parameter for an
  HA resource (its stop goes through ha-manager), so those stop as they did
- a 400 that names the parameter (a guest list or version read older than the guest)
  sends the stop again without it, after the skiplock retry

The real PegaProxManager methods run with the HTTP helpers faked, and the route the
single Stop and the bulk bar of the guest table call is driven through the app.
"""
import types
from unittest.mock import MagicMock

import pytest

from pegaprox.core.manager import PegaProxManager, UnreadList

QEMU_URL = 'https://pve.example:8006/api2/json/nodes/pve1/qemu/100/status/stop'
LXC_URL = 'https://pve.example:8006/api2/json/nodes/pve1/lxc/101/status/stop'

GUESTS = [
    {'vmid': 100, 'name': 'web01', 'type': 'qemu', 'node': 'pve1', 'status': 'running'},
    {'vmid': 101, 'name': 'ct01', 'type': 'lxc', 'node': 'pve1', 'status': 'running'},
    {'vmid': 102, 'name': 'db01', 'type': 'qemu', 'node': 'pve1', 'status': 'running', 'hastate': 'started'},
    {'vmid': 103, 'name': 'ct02', 'type': 'lxc', 'node': 'pve1', 'status': 'running', 'hastate': 'ignored'},
]

# PVE's answers to a refused parameter (raise_param_exc / the schema check), as pveproxy sends them
HA_REFUSED = ('{"data":null,"errors":{"overrule-shutdown":"Not applicable for HA resources."},'
              '"message":"Parameter verification failed.\\n"}')
UNKNOWN_PARAM = ('{"data":null,"errors":{"overrule-shutdown":"property is not defined in schema and the schema '
                 'does not allow additional properties"},"message":"Parameter verification failed.\\n"}')
ROOT_ONLY = '{"data":null,"errors":{"skiplock":"Only root may use this option."}}'


class _Resp:
    def __init__(self, status_code=200, data='UPID:pve1:0001:qmstop:100:root@pam:', text=''):
        self.status_code = status_code
        self._data = data
        self.text = text

    def json(self):
        return {'data': self._data}


def _mgr(version=(9, 1, 4), guests=None, user='root@pam', posts=None):
    """A MagicMock self with the real vm_action and its helper bound; every I/O helper a
    mock. posts: the answers of _api_post in order, else 200."""
    m = MagicMock()
    m.is_connected = True
    m.host = 'pve.example'
    m.api_port = 8006
    m.config.user = user
    m._no_agent_vms = set()
    m.OVERRULE_SHUTDOWN_PVE = PegaProxManager.OVERRULE_SHUTDOWN_PVE
    m._STOP_VERSION_TTL = PegaProxManager._STOP_VERSION_TTL
    m._stop_versions = {}
    rows = GUESTS if guests is None else guests
    m.get_vm_resources.return_value = rows if isinstance(rows, UnreadList) else [dict(g) for g in rows]
    m.get_node_pve_version.return_value = version
    answers = list(posts or ())
    m.sent = []

    def post(url, data=None, **kw):
        # vm_action changes its dict after a refusal: keep what each call carried
        m.sent.append((url, dict(data or {})))
        return answers.pop(0) if answers else _Resp()
    m._api_post.side_effect = post
    m.vm_action = types.MethodType(PegaProxManager.vm_action, m)
    m._stop_overrules_shutdown = types.MethodType(PegaProxManager._stop_overrules_shutdown, m)
    return m


def _sent(m):
    """[(url, data)] of every POST, data as it was at the call"""
    return list(m.sent)


# -- where it is sent ------------------------------------------------------------------------------

@pytest.mark.parametrize('vm_type,vmid,url', [('qemu', 100, QEMU_URL), ('lxc', 101, LXC_URL)])
def test_a_force_stop_on_a_new_node_aborts_a_running_shutdown(vm_type, vmid, url):
    m = _mgr()
    res = m.vm_action('pve1', vmid, vm_type, 'stop', force=True)
    assert res['success'] is True, res
    want = {'skiplock': 1, 'overrule-shutdown': 1}
    if vm_type == 'qemu':
        want['timeout'] = 0
    assert _sent(m) == [(url, want)]
    # the guest list as the live loop keeps it, not a walk of the cluster per stop
    assert m.get_vm_resources.call_args.kwargs == {'max_age': 30}
    m.get_node_pve_version.assert_called_once_with('pve1')


def test_a_plain_stop_aborts_it_too():
    m = _mgr(user='pegaprox@pve')
    assert m.vm_action('pve1', 100, 'qemu', 'stop')['success'] is True
    assert _sent(m) == [(QEMU_URL, {'overrule-shutdown': 1})]


@pytest.mark.parametrize('version', [(8, 2, 0), (8, 2, 7), (8, 4, 1), (9, 0, 3), (10, 0, 0)])
def test_every_release_from_8_2_takes_it(version):
    m = _mgr(version=version)
    m.vm_action('pve1', 101, 'lxc', 'stop')
    assert _sent(m)[0][1] == {'overrule-shutdown': 1}, version


@pytest.mark.parametrize('version', [(8, 1, 10), (8, 0, 4), (7, 4, 3), None])
def test_a_node_before_8_2_or_of_unknown_version_stops_as_before(version):
    m = _mgr(version=version)
    assert m.vm_action('pve1', 100, 'qemu', 'stop', force=True)['success'] is True
    assert _sent(m) == [(QEMU_URL, {'timeout': 0, 'skiplock': 1})]


@pytest.mark.parametrize('vmid,vm_type', [(102, 'qemu'), (103, 'lxc')])
def test_an_ha_resource_stops_as_before(vmid, vm_type):
    m = _mgr()
    url = f'https://pve.example:8006/api2/json/nodes/pve1/{vm_type}/{vmid}/status/stop'
    assert m.vm_action('pve1', vmid, vm_type, 'stop')['success'] is True
    assert _sent(m) == [(url, {})]
    # no version asked for a guest that does not get the parameter anyway
    m.get_node_pve_version.assert_not_called()


@pytest.mark.parametrize('guests', [UnreadList(), [], [{'vmid': 555, 'type': 'qemu', 'node': 'pve1'}]])
def test_a_guest_list_that_was_not_read_or_lacks_the_guest_stops_as_before(guests):
    m = _mgr(guests=guests)
    assert m.vm_action('pve1', 100, 'qemu', 'stop')['success'] is True
    assert _sent(m) == [(QEMU_URL, {})]


def test_a_guest_list_read_that_raises_stops_as_before():
    m = _mgr()
    m.get_vm_resources.side_effect = RuntimeError('cluster/resources timed out')
    assert m.vm_action('pve1', 100, 'qemu', 'stop')['success'] is True
    assert _sent(m) == [(QEMU_URL, {})]


@pytest.mark.parametrize('action', ['start', 'shutdown', 'reboot', 'reset', 'suspend', 'resume'])
def test_no_other_action_carries_it(action):
    m = _mgr()
    assert m.vm_action('pve1', 100, 'qemu', action, force=True)['success'] is True
    assert 'overrule-shutdown' not in _sent(m)[0][1]
    m.get_node_pve_version.assert_not_called()
    m.get_vm_resources.assert_not_called()


def test_the_version_of_a_node_is_read_once_for_many_stops():
    m = _mgr()
    for vmid, vm_type in ((100, 'qemu'), (101, 'lxc'), (100, 'qemu')):
        m.vm_action('pve1', vmid, vm_type, 'stop', force=True)
    m.vm_action('pve2', 100, 'qemu', 'stop', force=True)
    assert [c.args for c in m.get_node_pve_version.call_args_list] == [('pve1',), ('pve2',)]
    assert all(d.get('overrule-shutdown') == 1 for _, d in _sent(m))
    # read again once it is old; a version that could not be read is not kept
    m._stop_versions['pve1'] = (m._stop_versions['pve1'][0] - PegaProxManager._STOP_VERSION_TTL - 1, (9, 1, 4))
    m.get_node_pve_version.return_value = None
    m.vm_action('pve1', 100, 'qemu', 'stop')
    m.vm_action('pve1', 100, 'qemu', 'stop')
    assert [c.args for c in m.get_node_pve_version.call_args_list][2:] == [('pve1',), ('pve1',)]
    assert _sent(m)[-1][1] == {}


# -- when PVE refuses it ---------------------------------------------------------------------------

@pytest.mark.parametrize('text', [HA_REFUSED, UNKNOWN_PARAM])
def test_a_400_that_names_it_sends_the_stop_again_without_it(text):
    m = _mgr(posts=[_Resp(400, None, text), _Resp(200)])
    res = m.vm_action('pve1', 100, 'qemu', 'stop', force=True)
    assert res['success'] is True, res
    assert _sent(m) == [(QEMU_URL, {'timeout': 0, 'skiplock': 1, 'overrule-shutdown': 1}),
                        (QEMU_URL, {'timeout': 0, 'skiplock': 1})]


def test_skiplock_and_then_the_ha_refusal_are_both_dropped():
    # a root API token that is no root@pam, on a guest made an HA resource after the list was read
    m = _mgr(posts=[_Resp(400, None, ROOT_ONLY), _Resp(400, None, HA_REFUSED), _Resp(200)])
    res = m.vm_action('pve1', 100, 'qemu', 'stop', force=True)
    assert res['success'] is True, res
    assert [d for _, d in _sent(m)] == [{'timeout': 0, 'skiplock': 1, 'overrule-shutdown': 1},
                                        {'timeout': 0, 'overrule-shutdown': 1}, {'timeout': 0}]


def test_the_ha_refusal_and_then_skiplock_are_both_dropped():
    """MK Dec 2026 - the other order: PVE answers for the first parameter it refuses, and the
    retry without overrule-shutdown still carried skiplock, which a root API token may not send."""
    m = _mgr(posts=[_Resp(400, None, HA_REFUSED), _Resp(500, None, ROOT_ONLY), _Resp(200)])
    res = m.vm_action('pve1', 100, 'qemu', 'stop', force=True)
    assert res['success'] is True, res
    assert [d for _, d in _sent(m)] == [{'timeout': 0, 'skiplock': 1, 'overrule-shutdown': 1},
                                        {'timeout': 0, 'skiplock': 1}, {'timeout': 0}]


@pytest.mark.parametrize('status,text', [
    (500, "can't lock file '/var/lock/qemu-server/lock-100.conf' - got timeout"),
    (400, '{"errors":{"timeout":"value must have a minimum value of 0"}}'),
    (500, 'overrule-shutdown: worker failed'),
])
def test_any_other_failure_is_answered_as_it_was(status, text):
    m = _mgr(posts=[_Resp(status, None, text)])
    res = m.vm_action('pve1', 100, 'qemu', 'stop')
    assert res == {'success': False, 'error': text}
    assert len(_sent(m)) == 1


def test_a_stop_without_the_parameter_is_not_sent_twice():
    m = _mgr(version=(8, 1, 4), posts=[_Resp(400, None, UNKNOWN_PARAM)])
    assert m.vm_action('pve1', 100, 'qemu', 'stop')['success'] is False
    assert len(_sent(m)) == 1


# -- the route of the single Stop and of the bulk bar ----------------------------------------------

def test_the_route_the_bulk_bar_calls_sends_it(api, seed):
    """The bulk bar of the guest table posts {force: true} to the per-guest route for
    every guest it stops (vm_modals.js GuestBulkActionModal), as the single Force Stop does."""
    admin = seed.user('root', role='admin', tenant_id='default')
    m = _mgr()
    m.cluster_type = 'proxmox'
    m.config.name = 'Testi'
    api.set_manager('c1', m)
    client = api.as_user(admin)
    for vmid, vm_type in ((100, 'qemu'), (101, 'lxc'), (102, 'qemu')):
        r = client.post(f'/api/clusters/c1/vms/pve1/{vm_type}/{vmid}/stop', json={'force': True})
        assert r.status_code == 200, r.get_data(as_text=True)
    assert [(u.rsplit('/', 4)[-3], d.get('overrule-shutdown')) for u, d in _sent(m)] == [
        ('100', 1), ('101', 1), ('102', None)]
