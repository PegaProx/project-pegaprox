"""Only a string counts as a re-entered ESXi or PBS secret, and only a string is a host.

The host-change guard of update_vmware_server took None, '' and '********' as "the password
was not re-entered", and the PBS twin's _fresh did the same per secret. save_vmware_server
and save_pbs_server keep the stored ciphertext for every falsy value, so false, 0, [] or {}
passed as re-entered and left the stored secret next to the new host; the next edit, a Test
Connection or a restart then logged in there with it. And a host of false or 0 read as
"unchanged" to the guard, yet was saved, past the target check.

connect() is replaced and records where it would have logged in. MK Jan 2027
"""
import pytest

import pegaprox.globals as ppglobals
from pegaprox.core import pbs as corepbs
from pegaprox.core.vmware import VMwareManager, save_vmware_server
from test_esxi_server_writes_need_the_whole_server import PERMS

SID = 'esx-typed'
OLD_HOST, NEW_HOST = '10.0.0.5', '10.0.0.66'
STORED = {'name': 'lab esxi', 'host': OLD_HOST, 'port': 443, 'username': 'root',
          'password': 'stored-pw', 'server_type': 'esxi', 'ssl_verify': False,
          'notes': '', 'linked_clusters': []}
NOT_A_SECRET = [False, 0, [], {}, None]


@pytest.fixture
def dials(monkeypatch):
    seen = []

    def connect(self):
        seen.append((self.host, self.port, self.password))
        self.connected = True
        return True
    monkeypatch.setattr(VMwareManager, 'connect', connect)
    monkeypatch.setattr(corepbs.PBSManager, 'connect',
                        lambda self: seen.append((self.host, self.password, self.api_token_secret,
                                                  self.ssh_key)) or False)
    return seen


@pytest.fixture
def esx(api, seed, dials):
    ppglobals.vmware_managers.pop(SID, None)
    save_vmware_server(SID, dict(STORED))
    ppglobals.vmware_managers[SID] = VMwareManager(SID, dict(STORED))
    user = api.as_user(seed.user('mallory', role='user', permissions=PERMS))
    try:
        yield user
    finally:
        ppglobals.vmware_managers.pop(SID, None)


def _vrow(seed):
    r = dict(seed.db.conn.execute('SELECT * FROM vmware_servers WHERE id = ?', (SID,)).fetchone())
    r['password'] = seed.db._decrypt(r['pass_encrypted']) if r['pass_encrypted'] else ''
    return {k: r[k] for k in ('host', 'port', 'password', 'notes')}


@pytest.mark.parametrize('pw', NOT_A_SECRET, ids=repr)
def test_a_host_change_needs_a_password_that_is_a_string(esx, seed, dials, pw):
    before = _vrow(seed)

    r = esx.put(f'/api/vmware/{SID}', json={'host': NEW_HOST, 'password': pw})

    assert r.status_code == 400, (pw, r.get_json())
    assert _vrow(seed) == before
    assert dials == []


def test_no_later_edit_sends_the_stored_password_to_the_new_host(esx, seed, dials):
    first = esx.put(f'/api/vmware/{SID}', json={'host': NEW_HOST, 'password': False})
    second = esx.put(f'/api/vmware/{SID}', json={'notes': 'edited'})

    assert first.status_code == 400, first.get_json()
    assert second.status_code == 200, second.get_json()
    assert _vrow(seed)['host'] == OLD_HOST
    assert all(host != NEW_HOST for host, *_ in dials), dials


@pytest.mark.parametrize('body', [
    {'host': 0}, {'host': False}, {'host': 0.0}, {'host': ['10.0.0.66']},
    {'host': 0, 'port': 5000, 'password': 'x'},
], ids=repr)
def test_a_host_that_is_no_string_is_refused(esx, seed, dials, body):
    before = _vrow(seed)

    r = esx.put(f'/api/vmware/{SID}', json=body)

    assert r.status_code == 400, (body, r.get_json())
    assert _vrow(seed) == before
    assert dials == []


@pytest.mark.parametrize('pw', [False, 0, [], {}], ids=repr)
def test_on_the_same_host_such_a_value_keeps_the_stored_password(esx, seed, dials, pw):
    r = esx.put(f'/api/vmware/{SID}', json={'notes': 'kept', 'password': pw})

    assert r.status_code == 200, r.get_json()
    assert _vrow(seed) == {'host': OLD_HOST, 'port': 443, 'password': 'stored-pw', 'notes': 'kept'}
    assert dials == [(OLD_HOST, 443, 'stored-pw')]


def test_a_new_password_as_a_string_still_moves_the_host(esx, seed, dials):
    r = esx.put(f'/api/vmware/{SID}', json={'host': NEW_HOST, 'password': 'typed-again'})

    assert r.status_code == 200, r.get_json()
    assert _vrow(seed)['host'] == NEW_HOST and _vrow(seed)['password'] == 'typed-again'
    assert dials == [(NEW_HOST, 443, 'typed-again')]


# --- the PBS twin -----------------------------------------------------------------------------

PBS_ID = 'pbs-typed'
PBS_HOST, PBS_NEW = 'pbs.example.com', 'collector.example.net'
SECRETS = {'password': 'REAL-PASSWORD', 'api_token_secret': 'REAL-TOKEN', 'ssh_key': 'REAL-KEY'}
FRESH = {'password': 'NEW-PASSWORD', 'api_token_secret': 'NEW-TOKEN', 'ssh_key': 'NEW-KEY'}


@pytest.fixture
def pbs(api, seed, dials):
    seed.tenant('tenant_ab', clusters=['cluster_1', 'cluster_2'])
    ppglobals.pbs_managers.pop(PBS_ID, None)
    config = {'name': 'Shared', 'host': PBS_HOST, 'port': 8007, 'user': 'root@pam',
              'api_token_id': 'root@pam!pegaprox', 'fingerprint': ':'.join(['AB'] * 32),
              'ssl_verify': True, 'linked_clusters': ['cluster_1', 'cluster_2'], 'notes': '',
              'ssh_user': 'root', **SECRETS}
    corepbs.save_pbs_server(PBS_ID, config)
    ppglobals.pbs_managers[PBS_ID] = corepbs.PBSManager(PBS_ID, config)
    owner = api.as_user(seed.user('ab_admin', role='user', tenant_id='tenant_ab',
                                  permissions=['pbs.config', 'pbs.view']))
    try:
        yield owner
    finally:
        ppglobals.pbs_managers.pop(PBS_ID, None)


def _prow(seed):
    r = dict(seed.db.conn.execute('SELECT * FROM pbs_servers WHERE id = ?', (PBS_ID,)).fetchone())
    out = {'host': r['host'], 'notes': r['notes']}
    for key, col in (('password', 'pass_encrypted'), ('api_token_secret', 'api_token_secret_encrypted'),
                     ('ssh_key', 'ssh_key_encrypted')):
        out[key] = seed.db._decrypt(r[col]) if r[col] else ''
    return out


@pytest.mark.parametrize('key', sorted(SECRETS))
@pytest.mark.parametrize('bad', [False, 0, [], {}], ids=repr)
def test_a_pbs_host_change_needs_every_secret_as_a_string(pbs, seed, dials, key, bad):
    before = _prow(seed)

    r = pbs.put(f'/api/pbs/{PBS_ID}', json={'host': PBS_NEW, 'fingerprint': '', **FRESH, key: bad})

    assert r.status_code == 400, (key, bad, r.get_json())
    assert _prow(seed) == before
    assert dials == []


@pytest.mark.parametrize('key', sorted(SECRETS))
@pytest.mark.parametrize('bad', [False, 0, [], {}], ids=repr)
def test_on_the_same_pbs_host_such_a_value_keeps_the_stored_secret(pbs, seed, dials, key, bad):
    r = pbs.put(f'/api/pbs/{PBS_ID}', json={'notes': 'kept', key: bad})
    assert r.status_code == 200, r.get_json()
    follow = pbs.put(f'/api/pbs/{PBS_ID}', json={'notes': 'x'})
    assert follow.status_code == 200, follow.get_json()

    assert _prow(seed) == {'host': PBS_HOST, 'notes': 'x', **SECRETS}
    live = ppglobals.pbs_managers[PBS_ID]
    assert (live.password, live.api_token_secret, live.ssh_key) == tuple(SECRETS[k] for k in
                                                                         ('password', 'api_token_secret', 'ssh_key'))
    assert dials and all(d == (PBS_HOST, *SECRETS.values()) for d in dials), dials


@pytest.mark.parametrize('host', [0, False, 0.0], ids=repr)
def test_a_pbs_host_that_is_no_string_is_refused(pbs, seed, dials, host):
    before = _prow(seed)

    r = pbs.put(f'/api/pbs/{PBS_ID}', json={'host': host, 'port': 8008, **FRESH})

    assert r.status_code == 400, (host, r.get_json())
    assert _prow(seed) == before
    assert dials == []
