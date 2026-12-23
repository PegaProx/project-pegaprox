"""A guest create that goes through a root@pam login needs vm.config besides vm.create.

LXC feature flags other than nesting, any flag of a privileged container and the CPU affinity
of a VM are root@pam's on Proxmox VE. The create routes asked for vm.create only and, for those,
created the guest on a root@pam session of the cluster, on which PVE checks nothing more:
keyctl, fuse, mknod or mount are ways from a container to its node. Setting the same flags on a
container asks for vm.config (PUT .../lxc/<vmid>/features), and so does a create that needs
the root@pam login now; without it the create is refused before any root@pam session opens. A
create without those options stays vm.create's.
"""
from unittest.mock import MagicMock

import pytest

from test_container_create_root_only_features import ROOT_PASSWORD, ROOT_TOKEN_WITH_PASSWORD
from test_start_after_create import CID, CT, VM

ROOT_ONLY = [
    ('qemu', {'cpu_affinity': '0-3'}),
    ('lxc', {'keyctl': True}),
    ('lxc', {'fuse': True, 'nesting': True}),
    ('lxc', {'mknod': True}),
    ('lxc', {'mount': 'nfs'}),
    ('lxc', {'unprivileged': False, 'nesting': True}),
]
PLAIN = [
    ('qemu', {}),
    ('lxc', {}),
    ('lxc', {'nesting': True}),
    ('lxc', {'unprivileged': False}),
]


@pytest.fixture(params=[ROOT_TOKEN_WITH_PASSWORD, ROOT_PASSWORD], ids=['fresh-root-ticket', 'root-password-login'])
def cluster(api, request):
    m = api.make_fake_manager(CID, create_vm={'success': True, 'vmid': 100},
                              create_container={'success': True, 'vmid': 100})
    m.is_connected = True
    m.config.name = CID
    m.pve_root_access.return_value = dict(request.param)
    m.create_privileged_session.return_value = (MagicMock(name='root session'), None)
    api.set_manager(CID, m)
    return m


def _post(api, user, kind, body, preview=False):
    base = VM if kind == 'qemu' else CT
    url = f'/api/clusters/{CID}/nodes/n1/{kind}' + ('/preview' if preview else '')
    return api.as_user(user).post(url, json=dict(base, **body))


def _root_sessions(m):
    """Every root@pam session the routes took: a fresh ticket, or the cluster's own login
    handed to a create, and any create that went out on one"""
    creates = m.create_vm.call_args_list + m.create_container.call_args_list
    return (m.create_privileged_session.call_args_list + m._create_session.call_args_list
            + [c for c in creates if c.kwargs.get('session') is not None])


def _creator(seed, *extra):
    return seed.user('creator', role='viewer', permissions=['vm.create', *extra])


@pytest.mark.parametrize('kind, body', ROOT_ONLY)
@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
def test_without_vm_config_no_root_session_is_taken_for_it(api, seed, cluster, kind, body, preview):
    r = _post(api, _creator(seed), kind, body, preview)
    assert _root_sessions(cluster) == []
    assert r.status_code == 403, r.get_data(as_text=True)
    got = r.get_json()
    assert got['code'] == 'MISSING_PERMISSION' and got['required'] == 'vm.config'
    assert 'root@pam' in got['error'] and 'vm.config' in got['error']
    cluster.create_vm.assert_not_called()
    cluster.create_container.assert_not_called()


@pytest.mark.parametrize('kind, body', PLAIN)
def test_a_create_without_those_options_stays_vm_creates(api, seed, cluster, kind, body):
    r = _post(api, _creator(seed), kind, body)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _root_sessions(cluster) == []
    create = cluster.create_vm if kind == 'qemu' else cluster.create_container
    create.assert_called_once()


@pytest.mark.parametrize('kind, body', ROOT_ONLY)
def test_with_vm_config_it_goes_through_root_as_before(api, seed, cluster, kind, body):
    r = _post(api, _creator(seed, 'vm.config'), kind, body)
    assert r.status_code == 200, r.get_data(as_text=True)
    create = cluster.create_vm if kind == 'qemu' else cluster.create_container
    assert create.call_args.kwargs.get('session') is not None
