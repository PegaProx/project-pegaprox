"""Whether TLS is verified towards an ESXi server, a PBS server or a cluster is a flag.

ssl_verify (a cluster calls it ssl_verification) was taken from the body of a request and
handed to requests as verify= unchanged. requests reads a string there as the path of a CA
bundle: it checks that the file exists and OpenSSL then reads it. The error of a connection
test therefore told an account with the ESXi or PBS config permission or cluster.config which files
the PegaProx host has, and with /dev/ptmx as the path that read never returned and the
whole process stood still.

An ESXi or PBS route now reads the setting like a checkbox before it builds anything from
the body: true, false and the spellings a form uses for them, a 400 for everything else.
A manager holds True or False no matter what it is given, and the row of a server holds
what its manager uses. An edit of a cluster sets the value on the live config and builds
no new one, so there only a JSON boolean is taken.
NS Jan 2027
"""
import pytest
import requests

import pegaprox.globals as ppglobals
from pegaprox.core.pbs import PBSManager, save_pbs_server
from pegaprox.core.vmware import VMwareManager, save_vmware_server
from pegaprox.models.permissions import PERMISSIONS
from pegaprox.models.tasks import PegaProxConfig

# the config permission of the ESXi servers (its name is the one the table has had from the start)
ESXI_CONFIG = next(p for p in PERMISSIONS if p.startswith('vmw') and p.endswith('.config'))

PATH = '/etc/passwd'
VALUES = [(PATH, True), ('false', True), (1, True), (True, True),
          (False, False), (0, False), ('', False), (None, False)]
NO_SWITCH = [PATH, '/dev/ptmx', 2, 1.5, ['true'], {'path': PATH}]
# (sent in the body, used for the connection) - null and '' count as left out
SWITCH = [(True, True), (False, False), ('true', True), ('false', False), (1, True), (0, False),
          (None, False), ('', False)]

SID = 'srv-lab'
ESXI = {'name': 'lab', 'host': '10.0.0.5', 'username': 'root', 'password': 'pw'}
PBS = {'name': 'lab', 'host': '10.0.0.5', 'user': 'root@pam', 'password': 'pw', 'linked_clusters': []}
# (route, body without the setting)
NEW = [('/api/vmware', ESXI), ('/api/vmware/test-connection', ESXI),
       ('/api/pbs', PBS), ('/api/pbs/test-connection', PBS), (f'/api/pbs/{SID}/test', PBS)]


@pytest.fixture
def dials(monkeypatch):
    """The ssl_verify of each manager that set out to connect. No connection is made, every one fails."""
    seen = []

    def connect(self):
        seen.append(self.ssl_verify)
        self.last_error = 'stub refused'
        return False
    monkeypatch.setattr(VMwareManager, 'connect', connect)
    monkeypatch.setattr(PBSManager, 'connect', connect)
    return seen


@pytest.fixture
def admin(api, seed):
    return api.as_user(seed.user('root_adm', role='admin'))


@pytest.fixture
def stored(api, dials):
    """One ESXi and one PBS server with verification on, both in the database and in the registry."""
    esxi, pbs = dict(ESXI, ssl_verify=True, linked_clusters=[]), dict(PBS, ssl_verify=True)
    save_vmware_server(SID, dict(esxi))
    save_pbs_server(SID, dict(pbs))
    ppglobals.vmware_managers[SID] = VMwareManager(SID, esxi)
    ppglobals.pbs_managers[SID] = PBSManager(SID, pbs)
    return SID


def _stored_setting(table):
    from pegaprox.core.db import get_db
    row = get_db().conn.cursor().execute(f'SELECT ssl_verify FROM {table} WHERE id = ?', (SID,)).fetchone()
    return row['ssl_verify']


@pytest.mark.parametrize('sent, kept', VALUES)
def test_a_manager_keeps_true_or_false(sent, kept):
    assert VMwareManager('v1', {'host': '10.0.0.5', 'ssl_verify': sent}).ssl_verify is kept
    pbs = PBSManager('p1', {'host': '10.0.0.5', 'user': 'root@pam', 'ssl_verify': sent})
    assert pbs.ssl_verify is kept and pbs._session.verify is kept
    cfg = PegaProxConfig({'name': 'lab', 'host': '10.0.0.1', 'user': 'root@pam', 'ssl_verification': sent})
    assert cfg.ssl_verification is kept


def test_the_path_a_manager_is_given_is_not_opened(monkeypatch):
    seen = []

    def post(url, **kw):
        seen.append(kw.get('verify'))
        raise requests.exceptions.ConnectionError('stub refused')
    monkeypatch.setattr(requests, 'post', post)
    monkeypatch.setattr(VMwareManager, '_connect_soap', lambda self: False)    # no SOAP attempt either
    mgr = VMwareManager('v1', dict(ESXI, ssl_verify=PATH))
    assert mgr.connect() is False
    assert seen and all(v is True for v in seen), seen
    assert 'invalid path' not in mgr.last_error


@pytest.mark.parametrize('sent, kept', [(PATH, 1), ('0', 1), (1, 1), (0, 0), (None, 0)])
def test_a_row_holds_what_its_manager_uses(sent, kept, api):
    save_vmware_server(SID, dict(ESXI, ssl_verify=sent))
    save_pbs_server(SID, dict(PBS, ssl_verify=sent))
    assert (_stored_setting('vmware_servers'), _stored_setting('pbs_servers')) == (kept, kept)
    assert VMwareManager(SID, dict(ESXI, ssl_verify=sent)).ssl_verify is bool(kept)
    assert PBSManager(SID, dict(PBS, ssl_verify=sent)).ssl_verify is bool(kept)


@pytest.mark.parametrize('path, body', NEW)
@pytest.mark.parametrize('sent', NO_SWITCH, ids=repr)
def test_a_new_server_or_a_connection_test_refuses_what_is_no_switch(path, body, sent, api, seed, dials):
    holder = api.as_user(seed.user('srv_ops', role='user', permissions=[ESXI_CONFIG, 'pbs.config']))
    r = holder.post(path, json=dict(body, linked_clusters=['cluster_1'], ssl_verify=sent))
    assert r.status_code == 400 and r.get_json()['error'] == 'ssl_verify is true or false', r.get_json()
    assert dials == []
    assert not ppglobals.vmware_managers and not ppglobals.pbs_managers


@pytest.mark.parametrize('path, body', NEW)
@pytest.mark.parametrize('sent, used', SWITCH, ids=repr)
def test_a_new_server_or_a_connection_test_reads_the_switch(path, body, sent, used, admin, dials):
    r = admin.post(path, json=dict(body, ssl_verify=sent))
    assert r.status_code == 400 and 'stub refused' in r.get_json()['error'], r.get_json()
    assert dials == [used]


@pytest.mark.parametrize('prefix, table', [('/api/vmware', 'vmware_servers'), ('/api/pbs', 'pbs_servers')])
@pytest.mark.parametrize('sent', NO_SWITCH, ids=repr)
def test_an_update_refuses_what_is_no_switch(prefix, table, sent, admin, stored, dials):
    r = admin.put(f'{prefix}/{stored}', json={'notes': 'x', 'ssl_verify': sent})
    assert r.status_code == 400 and r.get_json()['error'] == 'ssl_verify is true or false', r.get_json()
    assert dials == [] and _stored_setting(table) == 1
    assert getattr(ppglobals, table.replace('_servers', '_managers'))[stored].ssl_verify is True


@pytest.mark.parametrize('prefix, table', [('/api/vmware', 'vmware_servers'), ('/api/pbs', 'pbs_servers')])
@pytest.mark.parametrize('sent, used', [(False, False), ('false', False), (0, False), (True, True),
                                        (None, True), ('', True)], ids=repr)
def test_an_update_reads_the_switch_and_keeps_the_stored_one_when_it_is_not_given(prefix, table, sent, used,
                                                                                  admin, stored, dials):
    body = {'notes': 'x', 'ssl_verify': sent}
    if prefix == '/api/pbs' and used is False:
        # a PBS secret taken off its verification is typed again
        # (test_a_stored_pbs_secret_keeps_its_certificate_check)
        body['password'] = 'pw'
    r = admin.put(f'{prefix}/{stored}', json=body)
    assert r.status_code == 200, r.get_json()
    assert r.get_json()['ssl_verify'] is used and dials == [used]
    assert _stored_setting(table) == int(used)
    assert getattr(ppglobals, table.replace('_servers', '_managers'))[stored].ssl_verify is used


@pytest.mark.parametrize('method', ['put', 'patch'])
@pytest.mark.parametrize('sent', [PATH, 'false', 1])
def test_a_cluster_edit_takes_true_or_false_only(method, sent, api, seed):
    mgr = api.set_manager('cluster_1', api.make_fake_manager(cluster_id='cluster_1'))
    before = mgr.config.ssl_verification
    admin = api.as_user(seed.user('root_adm', role='admin'))
    url = '/api/clusters/cluster_1' + ('/config' if method == 'patch' else '')
    r = getattr(admin, method)(url, json={'ssl_verification': sent})
    assert r.status_code == 400 and 'ssl_verification' in r.get_json()['error'], r.get_json()
    assert mgr.config.ssl_verification is before
