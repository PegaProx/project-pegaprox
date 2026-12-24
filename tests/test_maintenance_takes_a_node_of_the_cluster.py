"""Maintenance is entered for a node of the cluster only.

PUT /api/clusters/<id>/nodes/<node>/maintenance took the name of the URL as it came. The
manager kept it in nodes_in_maintenance and saved it, and POST .../nodes/<node>/action/<action>
takes a name it finds there as a node: it looked up the address of whatever the name said
and logged in there with the cluster's SSH login. A name the node list does not hold is
refused now, and so is any name while the list cannot be read.

The ceph flags of a maintenance are set and cleared with the node name in a shell command;
the name is quoted there now. MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

CID = 'cluster_1'
BASE = f'/api/clusters/{CID}/nodes'


def _nodes_answer(status, names=()):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = {'data': [{'node': n, 'status': 'online'} for n in names]}
    return r


def _admin(api, seed, status=200, names=('pve1', 'pve2')):
    m = api.make_fake_manager(cluster_id=CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.cluster_type = 'proxmox'
    m._create_session.return_value.get.return_value = _nodes_answer(status, names)
    api.set_manager(CID, m)
    return m, api.as_user(seed.user('root', role='admin'))


@pytest.mark.parametrize('name', ['evil.example', 'pve3', 'pve1.example'])
def test_a_name_the_node_list_does_not_hold_enters_no_maintenance(api, seed, name):
    m, c = _admin(api, seed)
    r = c.put(f'{BASE}/{name}/maintenance', json={'enable': True, 'skip_evacuation': True})
    assert r.status_code == 404 and 'not a node of this cluster' in r.get_json()['error']
    assert not m.enter_maintenance_mode.called


def test_no_name_enters_maintenance_while_the_node_list_cannot_be_read(api, seed):
    m, c = _admin(api, seed, status=500)
    r = c.put(f'{BASE}/pve1/maintenance', json={'enable': True, 'skip_evacuation': True})
    assert r.status_code == 503
    assert not m.enter_maintenance_mode.called


def test_a_node_of_the_cluster_enters_maintenance(api, seed):
    m, c = _admin(api, seed)
    task = MagicMock()
    task.to_dict.return_value = {'node': 'pve1', 'status': 'completed'}
    m.enter_maintenance_mode.return_value = task
    r = c.put(f'{BASE}/pve1/maintenance', json={'enable': True, 'skip_evacuation': True})
    assert r.status_code == 200, r.data
    assert m.enter_maintenance_mode.call_args.args[0] == 'pve1'


def test_leaving_maintenance_asks_no_node_list(api, seed):
    """A node that left the cluster while in maintenance can still be taken out of it."""
    m, c = _admin(api, seed, status=500)
    c.put(f'{BASE}/gone/maintenance', json={'enable': False})
    assert not m._create_session.return_value.get.called


@pytest.mark.parametrize('flags', ['_set_ceph_maintenance_flags', '_unset_ceph_maintenance_flags'])
def test_the_ceph_flags_take_the_node_name_quoted(flags):
    from pegaprox.core.manager import PegaProxManager
    sent = []
    fake = MagicMock()
    fake._get_node_ip.return_value = '10.0.0.5'
    fake._ssh_node_output.side_effect = lambda node, cmd, **kw: sent.append(cmd) or 'CEPH_OK'
    getattr(PegaProxManager, flags)(fake, 'pve1;touch /tmp/x')
    assert sent and all("'pve1;touch /tmp/x'" in cmd for cmd in sent), sent


def _ha_fake(sent):
    fake = MagicMock()
    fake._ha_maintenance_via_api.return_value = (False, None)
    fake._get_node_ip.side_effect = lambda n: '10.0.0.5' if n == 'pve2' else None
    fake.config.ssh_key = 'KEY'
    fake.config.ssh_user = 'root'
    fake.get_node_status.return_value = {'pve2': {'status': 'online'}}
    fake.ssh_port_for.return_value = 22
    fake.ssh_password_to_offer.return_value = ''
    fake._ssh_run_command_with_key.side_effect = lambda ip, user, cmd, key, **kw: sent.append(cmd) or True
    return fake


def test_leaving_the_ha_maintenance_takes_the_node_name_quoted():
    """Leaving maintenance runs the HA command on another node when the named one cannot be
    reached: a name with a ';' in it ran the rest as root there."""
    from pegaprox.core.manager import PegaProxManager
    sent = []
    PegaProxManager._try_disable_native_ha_maintenance(_ha_fake(sent), 'x;touch /tmp/pwn')
    assert sent and all(c.endswith("node-maintenance disable 'x;touch /tmp/pwn'") for c in sent), sent


def test_entering_the_ha_maintenance_takes_the_node_name_quoted():
    from pegaprox.core.manager import PegaProxManager
    sent = []
    fake = _ha_fake(sent)
    fake._get_node_ip.side_effect = lambda n: '10.0.0.5'
    PegaProxManager._try_native_ha_maintenance(fake, 'pve2;id', MagicMock())
    assert sent and sent[0].endswith("node-maintenance enable 'pve2;id'"), sent
