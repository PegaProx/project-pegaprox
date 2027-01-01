"""An API token that cannot be sent as a header gets a fixed last error, not its own text.

A line break in a header value stops requests before it connects, a character outside
Latin-1 stops http.client, and the error of each repeats what it stopped. PBSManager.connect()
stored that text in last_error: the complete 'PBSAPIToken=id:secret', which the test and
update routes return and GET /api/pbs lists. As the test route puts the stored secret in
place of '********' and takes the user name from the caller, the user name 'x!y\\n' was
enough for an account with pbs.config to read the stored password. connect() now turns such
a pair down by itself, before the session ever holds it, and any other error text it keeps
has the secrets taken out. The Proxmox VE login builds its 'PVEAPIToken' header the same way
and gets the same check. MK Jan 2027
"""
import pytest
import requests

import pegaprox.core.manager as mgrmod
import pegaprox.globals as ppglobals
from pegaprox.core.pbs import PBSManager
from pegaprox.models.tasks import PegaProxConfig

HOST = '10.0.0.5'
ON_FILE = 'value-on-file'
REFUSED = 'API token ID or secret holds a line break or a character outside Latin-1, enter it again'


def _mgr(**cfg):
    m = PBSManager('p1', dict({'name': 'pbs', 'host': HOST}, **cfg))
    sent = []

    def _no_request(method, url, **kw):
        sent.append((method, url))
        raise OSError('no connection in this test')
    m._session.request = _no_request
    return m, sent


# -- the PBS manager -----------------------------------------------------------------------

@pytest.mark.parametrize('cfg', [
    {'user': 'x!y\n', 'password': ON_FILE},
    {'user': 'x!y\r', 'password': ON_FILE},
    {'user': 'root@pam', 'api_token_id': 'svc@pbs!backup\r\nX: y', 'api_token_secret': ON_FILE},
    {'user': 'svc@pbs!backup', 'api_token_secret': ON_FILE + '\n'},
    {'user': 'x!\u20ac', 'password': ON_FILE},
    {'user': 'svc@pbs!backup', 'password': ON_FILE + '\u20ac'},
], ids=['lf-in-user', 'cr-in-user', 'crlf-in-token-id', 'lf-after-secret', 'euro-in-user',
        'euro-in-secret'])
def test_the_last_error_names_the_token_and_quotes_nothing(cfg):
    m, sent = _mgr(**cfg)
    assert m.connect() is False
    assert m.last_error == REFUSED
    assert ON_FILE not in m.last_error and ON_FILE not in str(m.to_dict())
    assert sent == [], 'a request went out with a header that cannot be sent'
    assert 'Authorization' not in m._session.headers, 'api_get and the others would quote it'
    assert m._auth_refused is True, 'the background retry would come back after 30 seconds'


def test_a_token_the_stack_takes_goes_on_to_the_request():
    m, sent = _mgr(user='svc@pbs!backup', password='s\u00e9cret with a blank')
    assert m.connect() is False
    assert sent == [('GET', f'https://{HOST}:8007/api2/json/version')]
    assert m._session.headers['Authorization'] == 'PBSAPIToken=svc@pbs!backup:s\u00e9cret with a blank'


def test_a_password_login_takes_any_user_name_and_password():
    """The ticket login posts them as a form, and a form encodes them."""
    m, sent = _mgr(user='root@pam\n', password=ON_FILE + '\n\u20ac')
    assert m.connect() is False
    assert sent == [('POST', f'https://{HOST}:8007/api2/json/access/ticket')]
    assert m.last_error != REFUSED and ON_FILE not in m.last_error


def test_an_error_text_that_holds_the_secret_keeps_it_out(caplog):
    """Whatever else raises inside connect() and repeats the secret: *** in its place."""
    m = PBSManager('p1', {'name': 'pbs', 'host': HOST, 'user': 'svc@pbs!backup',
                          'password': ON_FILE})

    def _raises(method, url, **kw):
        raise ValueError(f'could not send PBSAPIToken=svc@pbs!backup:{ON_FILE}')
    m._session.request = _raises
    with caplog.at_level('DEBUG'):
        assert m.connect() is False
    assert ON_FILE not in m.last_error and '***' in m.last_error
    assert ON_FILE not in caplog.text


# -- the routes ------------------------------------------------------------------------------
# Nothing is stubbed here: it is the manager and the requests session of production. The
# header is turned down before a connection would be opened, so none is needed.

@pytest.fixture
def stored(api, seed):
    ppglobals.pbs_managers.clear()
    seed.tenant('tenant_a', clusters=['cluster_1'])
    ppglobals.pbs_managers['p1'] = PBSManager('p1', {
        'name': 'pbs', 'host': HOST, 'user': 'root@pam', 'password': ON_FILE,
        'linked_clusters': ['cluster_1']})
    try:
        yield
    finally:
        ppglobals.pbs_managers.clear()


@pytest.fixture
def delegate(api, seed):
    """Not an admin: role user plus pbs.config, member of the tenant the server belongs to."""
    return api.as_user(seed.user('a_backup', role='user', tenant_id='tenant_a',
                                 permissions=['pbs.config']))


def test_the_test_route_does_not_answer_with_the_stored_password(stored, delegate):
    r = delegate.post('/api/pbs/p1/test', json={'host': HOST, 'port': 8007, 'user': 'x!y\n',
                                                'password': '********'})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json() == {'success': False, 'error': REFUSED}
    assert ON_FILE not in r.get_data(as_text=True)


def test_the_test_route_does_not_answer_with_the_stored_token_secret(api, seed, delegate):
    ppglobals.pbs_managers['p1'] = PBSManager('p1', {
        'name': 'pbs', 'host': HOST, 'user': 'root@pam', 'api_token_id': 'root@pam!pp',
        'api_token_secret': ON_FILE, 'linked_clusters': ['cluster_1']})
    seed.tenant('tenant_a', clusters=['cluster_1'])
    r = delegate.post('/api/pbs/p1/test', json={'host': HOST, 'port': 8007,
                                                'api_token_id': 'a!b\n',
                                                'api_token_secret': '********'})
    assert r.status_code == 400, r.get_data(as_text=True)
    assert ON_FILE not in r.get_data(as_text=True)


def test_the_update_route_and_the_list_do_not_show_the_stored_password(stored, delegate, api, seed):
    """The PUT connects with the password it kept, and the list shows how that ended."""
    r = delegate.put('/api/pbs/p1', json={'user': 'x!y\n'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert r.get_json()['last_error'] == REFUSED
    assert ppglobals.pbs_managers['p1'].password == ON_FILE, 'the PUT replaced what is on file'
    listed = delegate.get('/api/pbs')
    viewer = api.as_user(seed.user('a_viewer', role='viewer', tenant_id='tenant_a'))
    seen_by_viewer = viewer.get('/api/pbs')
    assert listed.status_code == 200 and seen_by_viewer.status_code == 200
    assert ON_FILE not in (r.get_data(as_text=True) + listed.get_data(as_text=True)
                           + seen_by_viewer.get_data(as_text=True))


# -- the Proxmox VE login --------------------------------------------------------------------

@pytest.fixture
def no_network(monkeypatch):
    sent = []

    def _send(self, req, **kw):
        sent.append((req.method, req.url, dict(req.headers)))
        raise requests.exceptions.ConnectionError('no connection in this test')
    monkeypatch.setattr(requests.Session, 'send', _send)
    return sent


def _pve(user, pw):
    return mgrmod.PegaProxManager('c1', PegaProxConfig({
        'name': 'lab', 'host': '127.0.0.1', 'api_port': 8006, 'user': user, 'pass': pw}))


@pytest.mark.parametrize('user,pw', [('root@pam!pp\n', ON_FILE), ('root@pam!pp', ON_FILE + '\r\n'),
                                     ('root@pam!\u20ac', ON_FILE)],
                         ids=['lf-in-user', 'crlf-after-secret', 'euro-in-user'])
def test_a_proxmox_token_that_cannot_be_sent_is_named_not_quoted(db, no_network, user, pw):
    m = _pve(user, pw)
    assert m.connect_to_proxmox() is False
    assert no_network == []
    assert m.connection_error == REFUSED
    assert ON_FILE not in str(m.connection_error)


def test_a_proxmox_token_that_can_be_sent_goes_out_as_it_is(db, no_network):
    m = _pve('root@pam!pp', ON_FILE)
    assert m.connect_to_proxmox() is False
    assert [(mt, u) for mt, u, _ in no_network] == [('GET', 'https://127.0.0.1:8006/api2/json/version')]
    assert no_network[0][2]['Authorization'] == f'PVEAPIToken=root@pam!pp={ON_FILE}'
    assert m.connection_error != REFUSED
