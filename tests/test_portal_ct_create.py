"""Client Portal: the container create form.

The customer picks a whitelisted template, cores, memory, disk, a hostname and the root
password; the hoster's ct_create config fixes the rest. These tests check what the form
refuses before anything reaches PVE: a number that is not finite (JSON's Infinity) and a
password shaped like a crypt() hash, which PVE would store as that hash.
"""
import contextlib

import pytest

import plugins.client_portal as portal


CT_FORM = {'template': 'local:vztmpl/debian-13.tar.zst', 'cores': 1, 'memory': 512,
           'disk_gb': 8, 'hostname': 'web01', 'password': 'hunter2hunter2'}


def _cfg():
    return {
        'allow_ct_create': True,
        'ct_create': {
            'cluster_id': 'cluster_a', 'node': 'pve1', 'storage': 'local-lvm', 'bridge': 'vmbr0',
            'templates': ['local:vztmpl/debian-13.tar.zst'],
            'max_cores': 2, 'max_memory_mb': 2048, 'max_disk_gb': 16,
        },
    }


@contextlib.contextmanager
def _as(api, username, body):
    from flask import request as _rq
    with api.app.test_request_context('/', base_url='http://localhost', json=body):
        _rq.session = {'user': username, 'role': 'user'}
        yield


@pytest.fixture
def mgr(api, seed, monkeypatch):
    seed.db.execute('''INSERT INTO clusters (id, name, host, user, pass_encrypted)
                       VALUES ('cluster_a', 'cluster_a', '10.0.0.1', 'root@pam', 'x')''')
    seed.tenant('t_cust', ['cluster_a'])
    seed.user('cust', role='user', tenant_id='t_cust')
    m = api.make_fake_manager('cluster_a')
    m.is_connected = True
    m.get_vm_resources.return_value = []
    m.create_container.return_value = {'success': True, 'vmid': 200, 'task': 'UPID:pve1:create'}
    api.set_manager('cluster_a', m)
    import pegaprox.utils.rbac as rbac
    monkeypatch.setattr(rbac, 'tenants_db', {}, raising=False)
    monkeypatch.setattr(portal, '_load_config', _cfg)
    return m


def test_the_form_as_sent_creates_the_container(api, mgr):
    with _as(api, 'cust', CT_FORM):
        res = portal._create_ct()

    assert not isinstance(res, tuple) and res['success'] is True and res['vmid'] == 200, res
    assert mgr.create_container.call_args.args[1]['password'] == 'hunter2hunter2'


@pytest.mark.parametrize('value', [float('inf'), float('-inf'), float('nan')], ids=['inf', 'minus_inf', 'nan'])
@pytest.mark.parametrize('field', ['cores', 'memory', 'disk_gb'])
def test_a_number_that_is_not_finite_is_a_400(api, mgr, field, value):
    """JSON's Infinity reaches the form as float('inf'), which int() answers with OverflowError."""
    with _as(api, 'cust', dict(CT_FORM, **{field: value})):
        res = portal._create_ct()

    assert res == ({'error': 'Cores / memory / disk must be numbers'}, 400), res
    mgr.create_container.assert_not_called()


@pytest.mark.parametrize('password', ['$6$abcdefgh$xyz', '$1$salt$hash', '$2$10$abcdefghijklmnop',
                                      '$5$salt$hashvalue'],
                         ids=['sha512', 'md5', 'bcrypt', 'sha256'])
def test_a_password_shaped_like_a_hash_is_refused(api, mgr, password):
    """pve-container sets a root password shaped like a crypt() hash as that hash, so the
    customer could never log in with what they typed."""
    with _as(api, 'cust', dict(CT_FORM, password=password)):
        res = portal._create_ct()

    assert res == ({'error': 'Password must not look like a password hash (such as one that starts with $6$)'},
                   400), res
    mgr.create_container.assert_not_called()
