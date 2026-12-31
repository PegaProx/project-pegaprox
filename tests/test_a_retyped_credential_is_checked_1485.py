"""A credential typed again for an edit that moves it is tried before it is stored (#1485).

"Node addresses and ports" asked for "Cluster password or token secret" and sent what was
typed as the token secret of a cluster that logs in with a token. PegaProx makes that token
itself after a password login, so nobody knows its secret. The password was stored as the
secret, the stored password was emptied, and no login was left.

The Proxmox VE here answers below requests, at the adapter: the sessions are real.
"""
import json
import types
from urllib.parse import parse_qs

import pytest
import requests

import pegaprox.api.clusters as clusters_api
import pegaprox.core.manager as mgrmod
import pegaprox.utils.ssh as sshmod
from pegaprox.models.tasks import PegaProxConfig

HOST = '10.40.0.1'
PASSWORD = 'the-password'
OWN_TOKEN = 'root@pam!pegaprox_123456'
SECRET = 'the-token-secret'
NAT = {'node01': {'host': '203.0.113.9', 'ssh_port': 2201, 'api_port': 8006}}
ROUTES = [('put', '/api/clusters/c1'), ('patch', '/api/clusters/c1/config')]


class FakePve:
    def __init__(self):
        self.tokens = {f'{OWN_TOKEN}={SECRET}'}
        self.tfa = self.down = False
        self.status = self.meanwhile = None
        self.asked = []

    def send(self, _adapter, request, **_kw):
        self.asked.append((request.method, request.url))
        if self.down:
            raise requests.exceptions.ConnectionError('nobody there')
        if self.meanwhile:
            self.meanwhile()
        api = f'https://{HOST}:8006/api2/json'
        if (request.method, request.url) == ('POST', f'{api}/access/ticket'):
            ok = parse_qs(request.body) == {'username': ['root@pam'], 'password': [PASSWORD]}
            data = {'NeedTFA': 1, 'ticket': 'partial'} if self.tfa else {
                'ticket': 'PVE:root@pam:NEW', 'CSRFPreventionToken': 'csrf'}
        else:
            assert (request.method, request.url) == ('GET', f'{api}/version')
            ok = request.headers.get('Authorization', '').replace('PVEAPIToken=', '') in self.tokens
            data = {'version': '9.1'}
        r = requests.Response()
        r.status_code = self.status or (200 if ok else 401)
        r._content = json.dumps({'data': data if ok else None}).encode()
        r.request, r.url = request, request.url
        return r


@pytest.fixture
def pve(monkeypatch):
    fake = FakePve()
    monkeypatch.setattr(requests.adapters.HTTPAdapter, 'send',
                        lambda adapter, request, **kw: fake.send(adapter, request, **kw))
    return fake


@pytest.fixture
def cluster(api, seed, monkeypatch, pve):
    monkeypatch.setattr(clusters_api, 'save_config', lambda: True)
    monkeypatch.setattr(sshmod, '_auth_action_windows', {})

    def make(**over):
        row = dict(name='lab', host=HOST, user='root@pam', ssl_verification=True, fallback_hosts=[],
                   ssh_user='', ssh_key='', ssh_port=22, cluster_type='proxmox', api_port=8006,
                   api_token_user=OWN_TOKEN, api_token_secret=SECRET)
        row['pass'] = PASSWORD
        row.update(over)
        seed.db.save_cluster('c1', row)
        m = mgrmod.PegaProxManager('c1', PegaProxConfig(seed.db.get_cluster('c1')))
        m.current_host, m.is_connected = HOST, True
        m._ssl_verify = True
        api.set_manager('c1', m)
        return types.SimpleNamespace(mgr=m, cfg=m.config, c=api.as_user(seed.user('root', role='admin')))
    return make


def _login(cfg):
    return cfg.pass_, cfg.api_token_user, cfg.api_token_secret


# --- which credential is asked for ---------------------------------------------------

@pytest.mark.parametrize('over,field,kind', [
    ({}, 'pass', 'password'),
    ({'api_token_user': '', 'api_token_secret': ''}, 'pass', 'password'),
    ({'api_token_user': 'root@pam!ci'}, 'api_token_secret', 'token_secret'),
    ({'user': 'root@pam!ci', 'api_token_user': '', 'api_token_secret': ''}, 'pass', 'token_secret'),
], ids=['a token PegaProx made', 'no token', 'a token of the admin', 'a token as the user'])
def test_the_refusal_asks_for_the_credential_the_admin_has(cluster, over, field, kind):
    env = cluster(**over)
    body = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT}).get_json()
    assert body['code'] == 'CREDENTIAL_REQUIRED'
    assert (body['credential_field'], body['credential_kind']) == (field, kind)


# --- a wrong one changes nothing -------------------------------------------------------

@pytest.mark.parametrize('method,url', ROUTES)
@pytest.mark.parametrize('typed', [{'api_token_secret': PASSWORD}, {'pass': 'a-typo'},
                                   {'api_token_secret': SECRET, 'pass': 'a-typo'}])
def test_a_credential_proxmox_refuses_is_not_stored_but_audited(cluster, monkeypatch, method, url, typed):
    env = cluster()
    audits = []
    monkeypatch.setattr(clusters_api, 'log_audit', lambda user, action, details, **kw: audits.append(
        (user, action, details)))
    before = _login(env.cfg)
    r = getattr(env.c, method)(url, json={'node_endpoints': NAT, **typed})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'CREDENTIAL_REFUSED'
    assert _login(env.cfg) == before
    assert env.cfg.node_endpoints == {} and env.mgr.is_connected
    assert [a[:2] for a in audits] == [('root', 'cluster.credential_refused')]
    assert PASSWORD not in str(audits) and 'a-typo' not in str(audits)


def test_the_fallback_hosts_route_checks_it_as_well(cluster):
    env = cluster()
    before = _login(env.cfg)
    r = env.c.put('/api/clusters/c1/fallback-hosts', json={'fallback_hosts': ['10.40.0.2'], 'pass': 'a-typo'})
    assert r.status_code == 400 and r.get_json()['code'] == 'CREDENTIAL_REFUSED'
    assert _login(env.cfg) == before and not env.cfg.fallback_hosts


def test_guessing_runs_into_a_limit(cluster, pve):
    env = cluster()
    body = {'node_endpoints': NAT, 'pass': 'a-guess'}
    tries = [env.c.patch('/api/clusters/c1/config', json=body).status_code for _ in range(6)]
    assert tries == [400] * 5 + [429]
    asked, before = len(pve.asked), _login(env.cfg)
    r = env.c.patch('/api/clusters/c1/config', json={**body, 'pass': PASSWORD})
    assert r.status_code == 429 and len(pve.asked) == asked
    assert _login(env.cfg) == before and env.cfg.node_endpoints == {}


def test_a_token_secret_as_the_login_of_the_cluster_is_tried_as_a_token(cluster, pve):
    env = cluster(user='root@pam!ci', api_token_user='', api_token_secret='')
    pve.tokens = {'root@pam!ci=fresh-secret'}
    r = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT, 'pass': 'a-typo'})
    assert r.get_json()['code'] == 'CREDENTIAL_REFUSED' and env.cfg.pass_ == PASSWORD
    r = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT, 'pass': 'fresh-secret'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert env.cfg.pass_ == 'fresh-secret'


# --- the right one goes through ----------------------------------------------------------

@pytest.mark.parametrize('method,url', ROUTES)
def test_the_password_keeps_the_token_pegaprox_made(cluster, pve, method, url):
    env = cluster()
    r = getattr(env.c, method)(url, json={'node_endpoints': NAT, 'pass': PASSWORD})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert env.cfg.node_endpoints == NAT
    assert _login(env.cfg) == (PASSWORD, OWN_TOKEN, SECRET)
    # tried where the cluster is, never at the address the edit brings
    assert pve.asked and all(f'//{HOST}:8006/' in url for _m, url in pve.asked)


def test_a_token_renewed_during_the_check_stays_a_pair(cluster, pve):
    env = cluster()

    def renewed():
        env.cfg.api_token_user, env.cfg.api_token_secret = 'root@pam!pegaprox_654321', 'its-secret'
    pve.meanwhile = renewed
    r = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT, 'pass': PASSWORD})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _login(env.cfg) == (PASSWORD, 'root@pam!pegaprox_654321', 'its-secret')


def test_a_token_of_the_admin_is_not_kept_for_a_password(cluster):
    env = cluster(api_token_user='root@pam!ci')
    r = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT, 'pass': PASSWORD})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _login(env.cfg) == (PASSWORD, '', '')


def test_the_token_secret_still_does(cluster):
    env = cluster()
    r = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT, 'api_token_secret': SECRET})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _login(env.cfg) == ('', OWN_TOKEN, SECRET)


def test_a_password_of_a_two_factor_account_does_not_move_the_token(cluster, pve):
    """The password alone opens no session there, so it may not carry the token along."""
    env = cluster()
    before = _login(env.cfg)
    pve.tfa = True
    r = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT, 'pass': PASSWORD})
    assert r.status_code == 400 and r.get_json()['code'] == 'CREDENTIAL_REFUSED'
    assert 'two-factor' in r.get_json()['error'] and '..' not in r.get_json()['error']
    assert _login(env.cfg) == before and env.cfg.node_endpoints == {}


# --- where nobody can say, the edit goes through as before ---------------------------------

@pytest.mark.parametrize('how', ['down', 'a 500', 'paused', 'a new host', 'a fallback as the host'])
def test_without_an_answer_only_what_was_typed_is_stored(cluster, pve, how):
    env = cluster(fallback_hosts=['10.40.0.2'])
    body = {'node_endpoints': NAT, 'pass': 'cannot-be-checked'}
    if how == 'down':
        pve.down = True
    elif how == 'a 500':
        pve.status = 500
    elif how == 'paused':
        env.cfg.paused = True
    else:
        body['host'] = 'pve.example.net' if how == 'a new host' else '10.40.0.2'
    r = env.c.patch('/api/clusters/c1/config', json=body)
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _login(env.cfg) == ('cannot-be-checked', '', '')
    if how in ('paused', 'a new host', 'a fallback as the host'):
        assert pve.asked == []


def test_edits_of_a_paused_cluster_do_not_count_as_checks(cluster, pve):
    env = cluster(paused=True)
    for port in range(2201, 2207):
        r = env.c.patch('/api/clusters/c1/config', json={'ssh_port': port, 'pass': PASSWORD})
        assert r.status_code == 200, r.get_data(as_text=True)
    assert pve.asked == []


@pytest.mark.parametrize('token_user', ['', 'left!over'])
def test_an_xcp_ng_pool_is_edited_as_before(api, seed, monkeypatch, pve, token_user):
    from pegaprox.core.xcpng import XcpngManager
    monkeypatch.setattr(clusters_api, 'save_config', lambda: True)
    m = XcpngManager.__new__(XcpngManager)
    m.id, m.cluster_type, m.is_connected = 'x1', 'xcpng', False
    m.config = PegaProxConfig({'name': 'xen', 'host': HOST, 'user': 'root', 'pass': PASSWORD,
                               'cluster_type': 'xcpng', 'ssl_verification': True,
                               'api_token_user': token_user})
    err, rebind = None, None
    with api.app.test_request_context():
        err, rebind = clusters_api._config_edit_checks(m, {'ssl_verification': False, 'pass': 'fresh'})
    assert err is None and rebind['creds']['pass_'] == 'fresh' and pve.asked == []


def test_a_node_with_a_root_password_of_its_own_is_not_asked(cluster, pve, monkeypatch):
    env = cluster()
    monkeypatch.setattr(env.mgr, 'api_password_for', lambda host: 'the-nodes-own')
    r = env.c.patch('/api/clusters/c1/config', json={'node_endpoints': NAT, 'pass': 'cannot-be-checked'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert pve.asked == []
