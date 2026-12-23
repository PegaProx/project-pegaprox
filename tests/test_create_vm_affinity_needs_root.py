"""The CPU affinity of a new VM goes through a root@pam login, or is refused with the reason.

qemu-server's check_vm_modify_config_perm has no privilege for 'affinity', so only root@pam
may set it, and an API token never is root@pam. A create with an affinity on a cluster
connected with a token or as another user failed at the end with PVE's raw permission
error. It goes the way the container feature flags already go: the cluster's own session
where that is root@pam's password login, a fresh root@pam ticket where the cluster stores
root's password next to its token, and a 403 PVE_ROOT_REQUIRED with the reason elsewhere.
The preview says the same before Create.
"""
from unittest.mock import MagicMock

import pytest

from test_container_create_root_only_features import (TOKEN, NOT_ROOT, NO_PASSWORD, ROOT_PASSWORD,
                                                      ROOT_TOKEN_WITH_PASSWORD)
from test_start_after_create import VM, CID

URL = f'/api/clusters/{CID}/nodes/n1/qemu'


@pytest.fixture
def cluster(api, seed):
    m = api.make_fake_manager(CID, create_vm={'success': True, 'vmid': 100})
    m.is_connected = True
    m.config.name = CID
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('root', role='admin'))

    def post(access, preview=False, **body):
        m.pve_root_access.return_value = dict(access)
        return admin.post(URL + ('/preview' if preview else ''), json=dict(VM, **body))
    return m, post


@pytest.mark.parametrize('preview', [False, True], ids=['create', 'preview'])
@pytest.mark.parametrize('access', [TOKEN, NOT_ROOT, NO_PASSWORD], ids=['token', 'not_root', 'no_password'])
def test_a_connection_that_is_not_root_says_why(cluster, access, preview):
    m, post = cluster
    r = post(access, preview, cpu_affinity='0-3')
    assert r.status_code == 403, r.get_data(as_text=True)
    body = r.get_json()
    assert body['code'] == 'PVE_ROOT_REQUIRED' and body['reason'] == access['reason']
    assert body['error'].startswith('Proxmox lets only root@pam set the CPU affinity')
    m.create_vm.assert_not_called()
    m.create_privileged_session.assert_not_called()


def test_without_an_affinity_nothing_asks_for_root(cluster):
    m, post = cluster
    r = post(TOKEN, cpu_affinity='')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.create_vm.call_args.kwargs == {}
    m.pve_root_access.assert_not_called()


def test_a_root_password_login_creates_on_its_own_session(cluster):
    m, post = cluster
    r = post(ROOT_PASSWORD, cpu_affinity='0,2')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.create_vm.call_args.kwargs['session'] is m._create_session.return_value
    assert m.create_vm.call_args.args[1]['cpu_affinity'] == '0,2'
    m.create_privileged_session.assert_not_called()


def test_a_token_with_the_root_password_stored_logs_in_as_root_for_it(cluster):
    m, post = cluster
    priv = MagicMock(name='root session')
    m.create_privileged_session.return_value = (priv, None)
    r = post(ROOT_TOKEN_WITH_PASSWORD, cpu_affinity='4-7')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.create_vm.call_args.kwargs['session'] is priv
    assert m.create_privileged_session.call_args.args == ('the CPU affinity',)
    priv.close.assert_called_once()


def test_the_root_session_is_closed_when_the_create_fails(cluster):
    m, post = cluster
    priv = MagicMock(name='root session')
    m.create_privileged_session.return_value = (priv, None)
    m.create_vm.return_value = {'success': False, 'error': 'PVE said no'}
    assert post(ROOT_TOKEN_WITH_PASSWORD, cpu_affinity='1').status_code == 400
    priv.close.assert_called_once()


def test_a_root_login_that_fails_is_said(cluster):
    m, post = cluster
    m.create_privileged_session.return_value = (None, 'root@pam has two-factor login')
    r = post(ROOT_TOKEN_WITH_PASSWORD, cpu_affinity='1')
    assert r.status_code == 502 and r.get_json()['code'] == 'PVE_ROOT_LOGIN_FAILED'
    m.create_vm.assert_not_called()


def test_the_preview_says_what_needs_root_and_opens_no_session(cluster):
    m, post = cluster
    m.create_vm.return_value = {'success': True, 'vmid': 100, 'params': {'affinity': '0-3'}, 'ha': None}
    r = post(ROOT_TOKEN_WITH_PASSWORD, preview=True, cpu_affinity='0-3')
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['root'] == {'needed': 'set the CPU affinity', 'via': 'token'}
    assert m.create_vm.call_args.kwargs == {'dry_run': True}
    m.create_privileged_session.assert_not_called()
    m._create_session.assert_not_called()


def test_the_audit_line_says_it_went_through_root(cluster, monkeypatch):
    import pegaprox.api.vms as vms
    lines = []
    monkeypatch.setattr(vms, 'log_audit', lambda user, action, text, **kw: lines.append((action, text)))
    m, post = cluster
    assert post(ROOT_PASSWORD, cpu_affinity='0').status_code == 200
    assert lines == [('vm.create', 'Created VM 100 (a) on n1 (through a root@pam login)')]


def test_a_confined_caller_gets_no_root_create(api, seed, cluster):
    import time
    import pegaprox.utils.rbac as rbac
    m, _post = cluster
    seed.tenant('tenant_x', [CID])
    pooled = seed.user('pooluser', role='viewer', tenant_id='tenant_x', permissions=['vm.create', 'vm.view'])
    seed.pool(CID, 'pool_1', 'pooluser', ['pool.view', 'vm.view'])
    with rbac._pool_cache_lock:
        rbac._pool_membership_cache[CID] = {'data': {'100:qemu': 'pool_1'}, 'timestamp': time.time(),
                                            'refreshing': False}
    m.pve_root_access.return_value = dict(ROOT_PASSWORD)
    r = api.as_user(pooled).post(URL, json=dict(VM, cpu_affinity='0'))
    assert r.status_code == 403
    m.create_vm.assert_not_called()
    m._create_session.assert_not_called()
