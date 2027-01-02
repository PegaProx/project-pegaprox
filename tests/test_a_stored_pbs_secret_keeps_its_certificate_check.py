"""The secret of a saved PBS goes out only under the certificate check saved with it.

A PBS saved with a fingerprint, or with ssl_verify, is one whose password reaches no other
certificate. Two routes reuse the stored secret for the same endpoint, and both read that
as host and port only:

- POST /api/pbs/<id>/test with the mask '********' took fingerprint and ssl_verify from
  the body. Left out, the stored password went unchecked to whatever answered at the
  server's address.
- PUT /api/pbs/<id> with an emptied or another fingerprint kept the stored secrets and
  logged in with them right after the save.

The certificate check is part of the endpoint now: a field the body leaves out keeps its
stored value, and a body that asks for another check gets typed secrets only. Row and
manager are real; only the login is a stub that notes what it would have sent, and under
which check.

MK Jan 2027
"""
import pytest

import pegaprox.globals as ppglobals
from pegaprox.core import pbs as corepbs


PBS_ID = 'pbs_pinned'
URL = f'/api/pbs/{PBS_ID}'
HOST = 'pbs.example.com'
FP = ':'.join(['AB'] * 32)
OTHER = ':'.join(['CD'] * 32)

# the body of the edit dialog for a server that is already saved (web/src/dashboard.js)
_EDIT = {'name': 'Pinned', 'host': HOST, 'port': 8007, 'user': 'root@pam',
         'password': '********', 'api_token_id': '', 'api_token_secret': '',
         'fingerprint': FP, 'ssl_verify': False, 'notes': '',
         'ssh_user': 'root', 'ssh_port': 22, 'ssh_key': '********'}


def _without(body, *keys):
    return {k: v for k, v in body.items() if k not in keys}


@pytest.fixture
def logins(monkeypatch):
    """One (secret, fingerprint, ssl_verify) for each login a manager attempted."""
    seen = []

    def _connect(self):
        seen.append((self._token_secret or self.password, self.fingerprint, self.ssl_verify))
        self.connected = False
        self.last_error = 'stubbed'
        return False

    monkeypatch.setattr(corepbs.PBSManager, 'connect', _connect)
    return seen


@pytest.fixture
def store(api, seed, logins):
    """Saves the server, row and manager, under the certificate check it is called with."""
    before = dict(ppglobals.pbs_managers)
    ppglobals.pbs_managers.clear()

    def _store(fingerprint=FP, ssl_verify=False, **more):
        config = {'name': 'Pinned', 'host': HOST, 'port': 8007, 'user': 'root@pam',
                  'password': 'REAL-PASSWORD', 'fingerprint': fingerprint,
                  'ssl_verify': ssl_verify, 'linked_clusters': ['cluster_1'],
                  'ssh_user': 'root', 'ssh_key': 'REAL-KEY', **more}
        corepbs.save_pbs_server(PBS_ID, config)
        ppglobals.pbs_managers[PBS_ID] = corepbs.PBSManager(PBS_ID, config)

    yield _store
    ppglobals.pbs_managers.clear()
    ppglobals.pbs_managers.update(before)


@pytest.fixture
def delegate(api, seed, store):
    seed.tenant('tenant_a', clusters=['cluster_1'])
    return api.as_user(seed.user('a_backup', role='user', tenant_id='tenant_a',
                                 permissions=['pbs.config', 'pbs.view']))


def _row(seed):
    return dict(seed.db.conn.execute("SELECT * FROM pbs_servers WHERE id = ?", (PBS_ID,)).fetchone())


# -- testing a saved server --------------------------------------------------------------

def test_a_test_without_the_fingerprint_is_pinned_like_the_stored_server(store, delegate, logins):
    store()

    r = delegate.post(f'{URL}/test', json=_without(_EDIT, 'fingerprint', 'ssl_verify'))

    assert r.status_code == 400, r.get_data(as_text=True)     # the stubbed login fails
    assert logins == [('REAL-PASSWORD', FP, False)]


@pytest.mark.parametrize('fingerprint', ['', None, OTHER, OTHER.replace(':', '').lower()])
def test_a_test_under_another_fingerprint_gets_no_stored_secret(store, delegate, logins, fingerprint):
    store()

    r = delegate.post(f'{URL}/test', json={**_EDIT, 'fingerprint': fingerprint})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert 'Re-enter' in r.get_json()['error']
    assert logins == []


@pytest.mark.parametrize('body, said', [({'ssl_verify': False}, 'Re-enter'),
                                        # a CA bundle path is no setting at all (the switch is a flag)
                                        ({'ssl_verify': '/tmp/ca.pem'}, 'ssl_verify is true or false'),
                                        ({'fingerprint': OTHER}, 'Re-enter')])
def test_a_test_cannot_take_the_verification_off_a_stored_secret(store, delegate, logins, body, said):
    """That includes pinning a verified server: with a pin, urllib3 matches no host name."""
    store(fingerprint='', ssl_verify=True)

    r = delegate.post(f'{URL}/test', json={**_without(_EDIT, 'fingerprint', 'ssl_verify'), **body})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert said in r.get_json()['error']
    assert logins == []


def test_a_test_without_ssl_verify_is_verified_like_the_stored_server(store, delegate, logins):
    store(fingerprint='', ssl_verify=True)

    delegate.post(f'{URL}/test', json=_without(_EDIT, 'fingerprint', 'ssl_verify'))

    assert logins == [('REAL-PASSWORD', '', True)]


def test_a_stored_token_secret_keeps_its_check_as_well(store, delegate, logins):
    token = {'api_token_id': 'backup@pbs!pegaprox', 'api_token_secret': '********'}
    store(**{**token, 'api_token_secret': 'REAL-TOKEN'})

    unpinned = delegate.post(f'{URL}/test', json={**_EDIT, **token, 'fingerprint': ''})
    delegate.post(f'{URL}/test', json={**_without(_EDIT, 'fingerprint', 'ssl_verify'), **token})

    assert unpinned.status_code == 400 and 'Re-enter' in unpinned.get_json()['error']
    assert logins == [('REAL-TOKEN', FP, False)]


# -- what must go on working -------------------------------------------------------------

def test_the_test_button_of_the_edit_dialog_is_unchanged(store, delegate, logins):
    """The dialog hands the stored fingerprint back, and its spelling does not matter."""
    store()

    delegate.post(f'{URL}/test', json={**_EDIT, 'fingerprint': FP.replace(':', '').lower()})

    assert [password for password, *_ in logins] == ['REAL-PASSWORD']


def test_a_typed_secret_is_tested_under_the_check_of_the_body(store, delegate, logins):
    store()

    delegate.post(f'{URL}/test', json={**_EDIT, 'password': 'typed', 'fingerprint': OTHER})

    assert logins == [('typed', OTHER, False)]


def test_a_server_stored_without_a_check_can_be_tested_with_one(store, delegate, logins):
    store(fingerprint='', ssl_verify=False)

    delegate.post(f'{URL}/test', json={**_EDIT, 'fingerprint': OTHER, 'ssl_verify': True})

    assert logins == [('REAL-PASSWORD', OTHER, True)]


# -- updating a saved server -------------------------------------------------------------

@pytest.mark.parametrize('fingerprint', ['', OTHER])
def test_an_update_to_another_fingerprint_does_not_connect_with_the_stored_password(
        store, delegate, seed, logins, fingerprint):
    store()

    r = delegate.put(URL, json={**_EDIT, 'fingerprint': fingerprint})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert 're-enter' in r.get_data(as_text=True).lower()
    assert _row(seed)['fingerprint'] == FP, 'the pin was replaced under the stored password'
    assert logins == []


def test_an_update_cannot_take_the_verification_off_the_stored_password(store, delegate, seed, logins):
    store(fingerprint='', ssl_verify=True)

    r = delegate.put(URL, json={**_EDIT, 'fingerprint': '', 'ssl_verify': False})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert _row(seed)['ssl_verify'] == 1
    assert logins == []


def test_a_new_fingerprint_with_the_password_re_entered_goes_through(store, delegate, seed, logins):
    """The certificate was renewed. The SSH key is not sent under the pin, so it is kept."""
    store()

    r = delegate.put(URL, json={**_EDIT, 'fingerprint': OTHER, 'password': 'NEW-PASSWORD'})

    assert r.status_code == 200, r.get_data(as_text=True)
    assert _row(seed)['fingerprint'] == OTHER
    assert logins == [('NEW-PASSWORD', OTHER, False)]
    assert ppglobals.pbs_managers[PBS_ID].ssh_key == 'REAL-KEY'


def test_the_edit_dialog_round_trip_and_a_first_pin_are_unchanged(store, delegate, seed, logins):
    store(fingerprint='', ssl_verify=False)

    same = delegate.put(URL, json={**_EDIT, 'fingerprint': ''})
    pinned = delegate.put(URL, json=_EDIT)
    stricter = delegate.put(URL, json={**_EDIT, 'ssl_verify': True})

    assert (same.status_code, pinned.status_code, stricter.status_code) == (200, 200, 200)
    assert logins == [('REAL-PASSWORD', '', False), ('REAL-PASSWORD', FP, False),
                      ('REAL-PASSWORD', FP, True)]


def test_a_server_that_is_only_in_the_registry_keeps_its_check(store, delegate, seed, logins):
    """With the row gone, the manager holds everything there is to know, the pin too."""
    store()
    seed.db.conn.execute("DELETE FROM pbs_servers WHERE id = ?", (PBS_ID,))
    seed.db.conn.commit()

    unpinned = delegate.put(URL, json={'name': 'Pinned', 'fingerprint': ''})
    assert unpinned.status_code == 400, unpinned.get_data(as_text=True)
    assert logins == []

    r = delegate.put(URL, json={'name': 'Pinned'})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert logins == [('REAL-PASSWORD', FP, False)]
