"""An administrator limited to a tenant changes none of the server settings.

POST /api/settings/server asks admin.settings, and an account whose role is admin only in
its own tenant (role user with a tenant override admin, as a global admin or a directory
group mapping hands it out) holds that permission. Every setting of the form holds for the
whole installation, though: the LDAP and OIDC sign-in decides who becomes a global
administrator (ldap.py starts each sign-in at ldap_default_role), and the password rules,
the session timeout, the listener, its certificate and the mail server are the same for
every tenant. So the whole save takes the bar of the interface lock and the banners: a
caller limited to a tenant or to specific clusters is refused with 403 before anything of
the save is stored or written, in the JSON branch and in the form branch the page sends
with its uploads. The refusals of the interface lock and of the OCFS2 switches keep their
own answer.

What still holds:
  * a global administrator saves the same body;
  * an account that holds admin.settings without being admin and sees every cluster (the
    default tenant with no cluster list) saves the form as before;
  * the scope is what refuses: with it taken out the same caller's save lands;
  * a restore of a backup with server settings was already closed to this caller (the
    route asks the admin role), and stays so.

MK Dec 2026
"""
import io
import json

import pytest

DIRECTORY_SIGN_IN = {'ldap_enabled': True, 'ldap_server': 'ldap.elsewhere.invalid', 'ldap_port': 389,
                     'ldap_base_dn': 'dc=elsewhere,dc=invalid', 'ldap_default_role': 'admin',
                     'ldap_auto_create_users': True}
SINGLE_SIGN_ON = {'oidc_enabled': True, 'oidc_provider': 'generic',
                  'oidc_authority': 'https://idp.elsewhere.invalid', 'oidc_client_id': 'x',
                  'oidc_default_role': 'admin', 'oidc_auto_create_users': True,
                  'oidc_group_mappings': [{'group_id': 'g-any', 'role': 'admin'}]}
# one installation-wide setting of each kind the JSON branch takes, each a change
EVERY_TENANT = {'domain': 'pp.elsewhere.invalid', 'port': 5443, 'session_timeout': 604800,
                'password_min_length': 4, 'force_2fa': True, 'login_max_attempts': 50,
                'smtp_host': 'mail.elsewhere.invalid', 'air_gap_mode': True,
                'multi_sdn_drift_reconcile': True, 'default_theme': 'matrix'}
REFUSED = 'not limited to a tenant or to specific clusters'
PASSWORD = 'C0rrect!horse9'


def _stored(keys):
    from pegaprox.api.helpers import load_server_settings
    current = load_server_settings()
    return {k: current.get(k) for k in keys}


def _form(client, body, files=None):
    data = dict(body)
    data.update(files or {})
    return client.post('/api/settings/server', content_type='multipart/form-data', data=data)


def _with_password(seed, name, **kw):
    from pegaprox.utils.auth import hash_password
    user = seed.user(name, **kw)
    salt, pw_hash = hash_password(PASSWORD)
    seed.db.conn.execute('UPDATE users SET password_salt = ?, password_hash = ? WHERE username = ?',
                         (salt, pw_hash, name))
    seed.db.conn.commit()
    return user


@pytest.fixture
def tadmin(api, seed):
    """Admin inside its own tenant, which owns cluster_2 and nothing else."""
    seed.tenant('t_ta', ['cluster_2'])
    return _with_password(seed, 'tadmin', role='user', tenant_id='t_ta',
                          tenant_permissions={'t_ta': {'role': 'admin'}})


def test_the_caller_is_an_admin_limited_to_its_tenant(api, tadmin):
    from pegaprox.utils.rbac import get_user_clusters, has_permission
    assert get_user_clusters(tadmin) == ['cluster_2']
    assert has_permission(tadmin, 'admin.settings')


@pytest.mark.parametrize('body', [DIRECTORY_SIGN_IN, SINGLE_SIGN_ON], ids=['ldap', 'oidc'])
def test_a_tenant_limited_admin_may_not_rewrite_the_sign_in_of_the_installation(api, tadmin, body):
    before = _stored(body)
    r = api.as_user(tadmin).post('/api/settings/server', json=body)
    assert r.status_code == 403 and REFUSED in r.get_json()['error'], (
        f'a tenant-limited admin rewrote the sign-in of the whole installation: '
        f'HTTP {r.status_code} {r.get_data(as_text=True)[:120]}; stored now {_stored(body)}')
    assert _stored(body) == before


@pytest.mark.parametrize('key', sorted(EVERY_TENANT))
def test_a_tenant_limited_admin_changes_no_installation_wide_setting(api, tadmin, key):
    before = _stored([key])
    r = api.as_user(tadmin).post('/api/settings/server', json={key: EVERY_TENANT[key]})
    assert r.status_code == 403 and REFUSED in r.get_json()['error'], (
        key, r.status_code, r.get_data(as_text=True)[:200])
    assert _stored([key]) == before, key


def test_the_form_branch_refuses_before_it_writes_a_certificate(api, tadmin, tmp_path, monkeypatch):
    """The form the page sends with its uploads: nothing of it is saved, and the certificate
    it carries is not written to where the listener reads it."""
    import pegaprox.api.settings as settings_api
    cert = tmp_path / 'server.crt'
    monkeypatch.setattr(settings_api, 'SSL_CERT_FILE', str(cert))
    before = _stored(['domain', 'ldap_default_role'])
    r = _form(api.as_user(tadmin), {'domain': 'pp.elsewhere.invalid', 'port': '5000'},
              {'ssl_cert': (io.BytesIO(b'-----BEGIN CERTIFICATE-----\nAAAA\n'), 'server.crt')})
    assert r.status_code == 403 and REFUSED in r.get_json()['error'], (
        r.status_code, r.get_data(as_text=True)[:200])
    assert not cert.exists(), 'a tenant-limited admin replaced the certificate of the listener'
    assert _stored(['domain', 'ldap_default_role']) == before


def test_the_lock_and_the_ocfs2_switches_keep_their_own_refusal(api, tadmin):
    c = api.as_user(tadmin)
    r = c.post('/api/settings/server', json={'ui_layout_lock': 'modern'})
    assert r.status_code == 403 and 'interface lock' in r.get_json()['error'], r.data
    r = c.post('/api/settings/server', json={'ocfs2_enabled': True})
    assert (r.status_code, r.get_json().get('code')) == (403, 'OCFS2_ADMIN_ONLY'), r.data


# --- the callers who keep the form ---------------------------------------------------------

@pytest.mark.parametrize('body,lands', [
    (DIRECTORY_SIGN_IN, {'ldap_server': 'ldap.elsewhere.invalid', 'ldap_default_role': 'admin'}),
    (SINGLE_SIGN_ON, {'oidc_authority': 'https://idp.elsewhere.invalid', 'oidc_default_role': 'admin'}),
    (EVERY_TENANT, {'domain': 'pp.elsewhere.invalid', 'session_timeout': 604800, 'force_2fa': True}),
], ids=['ldap', 'oidc', 'every-tenant'])
def test_a_global_admin_saves_the_same_body(api, seed, body, lands):
    root = api.as_user(seed.user('root', role='admin'))
    r = root.post('/api/settings/server', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert _stored(lands) == lands


def test_an_unconfined_holder_of_admin_settings_still_saves_the_form(api, seed):
    """Not an admin, but in the default tenant with no cluster list it sees every cluster:
    the bar of the banners and the interface lock lets it through, so this does too."""
    from pegaprox.utils.rbac import get_user_clusters
    ops = seed.user('ops', role='user', permissions=['admin.settings'])
    assert get_user_clusters(ops, include_pools=False) is None
    r = api.as_user(ops).post('/api/settings/server', json={'session_timeout': 7200})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert _stored(['session_timeout']) == {'session_timeout': 7200}
    r = _form(api.as_user(ops), {'domain': 'pp.example.org', 'port': '5000'})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert _stored(['domain']) == {'domain': 'pp.example.org'}


def test_the_tenant_scope_is_what_refuses(api, tadmin, monkeypatch):
    """Take only the scope out of the picture: the same save by the same caller lands."""
    import pegaprox.api.ha as ha_api
    monkeypatch.setattr(ha_api, '_unconfined', lambda user: True)
    r = api.as_user(tadmin).post('/api/settings/server', json={'session_timeout': 7200})
    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert _stored(['session_timeout']) == {'session_timeout': 7200}


# --- the restore of a backup ---------------------------------------------------------------

def _restore(client, settings):
    import pegaprox.api.settings as settings_api
    data = {'version': 'test', 'export_date': '2026-12-01T10:00:00', 'server_settings': settings}
    blob = settings_api._encrypt_backup(json.dumps(data), 'backup-pass-1')
    return client.post('/api/config/restore', content_type='multipart/form-data',
                       data={'user_password': PASSWORD, 'backup_password': 'backup-pass-1',
                             'mode': 'merge', 'backup_file': (io.BytesIO(blob), 'x.pegabackup')})


def test_a_tenant_limited_admin_restores_no_server_settings(api, seed, tadmin):
    """The route asks the admin role, which this account has only inside its tenant. The
    global admin restores the same file, so the refusal is the caller's and not the file's."""
    before = _stored(DIRECTORY_SIGN_IN)
    r = _restore(api.as_user(tadmin), DIRECTORY_SIGN_IN)
    assert r.status_code == 403, r.get_data(as_text=True)[:200]
    assert _stored(DIRECTORY_SIGN_IN) == before
    root = api.as_user(_with_password(seed, 'root', role='admin'))
    r = _restore(root, DIRECTORY_SIGN_IN)
    assert r.status_code == 200 and r.get_json()['restored'].get('server_settings') is True, r.data
    assert _stored(['ldap_default_role']) == {'ldap_default_role': 'admin'}
