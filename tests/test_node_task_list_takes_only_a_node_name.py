"""The task list of a node takes only a node name into the Proxmox VE path.

GET /api/clusters/<id>/nodes/<node>/tasks handed the node of the URL to the manager, which
puts it into the path of /nodes/<node>/tasks, and looked at nothing of it before. The rows
are scoped to the caller after the read, which cannot guard the path the read went to. The
node is checked the way the metrics history of a node checks it, and a newline at its end
is no node name either.

MK Dec 2026
"""
import pytest

CL = 'cluster_1'


@pytest.fixture
def mgr(api):
    m = api.make_fake_manager(CL)
    m.is_connected = True
    m.get_node_tasks.return_value = []
    api.set_manager(CL, m)
    return m


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root', role='admin'))


@pytest.mark.parametrize('node', ['pve1%0A', '..', 'pve1%3Fx=1', '-pve', 'pve_1', 'p' * 70])
def test_what_is_no_node_name_is_refused_before_proxmox_is_asked(admin, mgr, node):
    r = admin.get(f'/api/clusters/{CL}/nodes/{node}/tasks')
    assert r.status_code in (400, 404), r.get_data(as_text=True)[:200]
    assert not mgr.get_node_tasks.called


@pytest.mark.parametrize('node', ['pve1', 'node-2.lab'])
def test_a_node_name_is_asked_for(admin, mgr, node):
    r = admin.get(f'/api/clusters/{CL}/nodes/{node}/tasks')
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert mgr.get_node_tasks.call_args[0][0] == node


def test_the_node_check_takes_the_whole_name():
    from pegaprox.api.nodes import _reject_bad_node
    from flask import Flask
    with Flask(__name__).app_context():
        assert _reject_bad_node('pve1') == (None, None)
        assert _reject_bad_node('pve1\n')[1] == 400
