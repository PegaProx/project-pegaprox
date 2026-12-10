"""Feature flags only root@pam may set on PVE, asked for in the container create.

PVE's check_ct_modify_config_perm lets anyone with VM.Allocate set nesting on an unprivileged
container, and keeps every other flag (keyctl, fuse, mount) and any flag of a privileged
container for root@pam. An API token is never root@pam, not even one of root's. A create
with keyctl or FUSE on a cluster connected with a token or as another user failed at the
end with PVE's raw permission error. The features route already went through a root@pam
login where the cluster stores the password; the create now does the same, and says why
where it cannot.
"""
from unittest.mock import MagicMock

import pytest

from test_start_after_create import CT, CID, _manager

URL = f'/api/clusters/{CID}/nodes/n1/lxc'
TOKEN = {'via': 'token', 'root': False, 'fresh_ticket': False, 'reason': 'token'}
NOT_ROOT = {'via': 'password', 'root': False, 'fresh_ticket': False, 'reason': 'not_root'}
NO_PASSWORD = {'via': 'token', 'root': False, 'fresh_ticket': False, 'reason': 'no_password'}
ROOT_PASSWORD = {'via': 'password', 'root': True, 'fresh_ticket': False, 'reason': None}
ROOT_TOKEN_WITH_PASSWORD = {'via': 'token', 'root': True, 'fresh_ticket': True, 'reason': None}


@pytest.fixture
def cluster(api, seed):
    m = api.make_fake_manager(CID, create_container={'success': True, 'vmid': 100})
    m.is_connected = True
    m.config.name = CID
    api.set_manager(CID, m)
    admin = api.as_user(seed.user('root', role='admin'))

    def post(access, **body):
        m.pve_root_access.return_value = dict(access)
        return admin.post(URL, json=dict(CT, **body))
    return m, post


@pytest.mark.parametrize('flags', [{'keyctl': True}, {'fuse': True}, {'nesting': True, 'keyctl': True},
                                   {'mount': 'nfs'}])
@pytest.mark.parametrize('access', [TOKEN, NOT_ROOT, NO_PASSWORD], ids=['token', 'not_root', 'no_password'])
def test_a_connection_that_is_not_root_says_why(cluster, flags, access):
    m, post = cluster
    r = post(access, **flags)
    assert r.status_code == 403, r.get_data(as_text=True)
    body = r.get_json()
    assert body['code'] == 'PVE_ROOT_REQUIRED' and body['reason'] == access['reason']
    assert 'Proxmox lets only root@pam set the container feature flags' in body['error']
    m.create_container.assert_not_called()


def test_any_flag_of_a_privileged_container_is_root_only(cluster):
    m, post = cluster
    r = post(TOKEN, unprivileged=False, nesting=True)
    assert r.status_code == 403 and 'privileged container' in r.get_json()['error']
    m.create_container.assert_not_called()


@pytest.mark.parametrize('body', [{'nesting': True}, {'unprivileged': False}, {}], ids=['nesting', 'privileged', 'none'])
def test_what_anyone_may_set_needs_no_root(cluster, body):
    m, post = cluster
    r = post(TOKEN, **body)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.create_container.call_args.kwargs == {}
    m.pve_root_access.assert_not_called()


def test_a_root_password_login_creates_on_its_own_session(cluster):
    m, post = cluster
    r = post(ROOT_PASSWORD, keyctl=True, fuse=True)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.create_container.call_args.kwargs['session'] is m._create_session.return_value
    m.create_privileged_session.assert_not_called()


def test_a_token_with_the_root_password_stored_logs_in_as_root_for_it(cluster):
    m, post = cluster
    priv = MagicMock(name='root session')
    m.create_privileged_session.return_value = (priv, None)
    r = post(ROOT_TOKEN_WITH_PASSWORD, keyctl=True)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert m.create_container.call_args.kwargs['session'] is priv
    priv.close.assert_called_once()


def test_a_root_login_that_fails_is_said(cluster):
    m, post = cluster
    m.create_privileged_session.return_value = (None, 'root@pam has two-factor login')
    r = post(ROOT_TOKEN_WITH_PASSWORD, fuse=True)
    assert r.status_code == 502 and r.get_json()['code'] == 'PVE_ROOT_LOGIN_FAILED'
    m.create_container.assert_not_called()


def test_the_manager_posts_through_the_session_it_is_given():
    m = _manager()
    root = MagicMock(name='root session')
    root.post.return_value = MagicMock(status_code=200, json=lambda: {'data': 'UPID:n1:root'})
    res = m.create_container('n1', dict(CT, keyctl=True, fuse=True), session=root)
    assert res['success'] is True and res['task'] == 'UPID:n1:root'
    url, = root.post.call_args.args
    assert url.endswith('/nodes/n1/lxc')
    assert root.post.call_args.kwargs['data']['features'] == 'keyctl=1,fuse=1'
    assert m.posted == []
