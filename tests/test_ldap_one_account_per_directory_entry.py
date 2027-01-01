"""A person in the directory has one PegaProx account, whichever of their names they type.

The account of an LDAP sign-in was the typed name. A user filter that finds one person
under more than one value, such as

    (&(objectClass=person)(|(sAMAccountName={username})(mail={username})))

or a uid that holds two values, found the same entry for `bob` and for `bob@corp.example`.
Both bound as the same DN with the same password, yet each spelling got an account of its
own. The TOTP secret, the security keys, the enabled flag and the lockout live on the
account, so the second spelling came in on the directory password alone.

The account belongs to the entry now. It stores the directory's own id of the entry
(objectGUID, entryUUID, nsUniqueId or ipaUniqueID) in ldap_entry_id, which a move to
another OU leaves as it is, and the DN for as long as it has no id. The login asks
ldap_entry_account() which account the entry has and goes on as that account, lockout
included. Where two accounts claim one entry, none is preferred: the sign-in is refused
under every name until an admin deletes the extra one. MK Dec 2026
"""
import logging
import socket
import threading
import uuid

import pytest

from test_ha_api import ha_env  # noqa: F401  (a fixture)

BASE_DN = 'DC=corp,DC=example'
SVC_DN = 'CN=svc-pegaprox,OU=Service,DC=corp,DC=example'
ADMINS = 'CN=PegaProx Admins,OU=Groups,DC=corp,DC=example'
BOB_DN = 'CN=Bob Builder,OU=People,DC=corp,DC=example'
MOVED = 'CN=Bob Builder,OU=Left,DC=corp,DC=example'
BOB_PW = 'Bobs-directory-passw0rd'
BOB_GUID = uuid.UUID('3f2504e0-4f89-11d3-9a0c-0305e82c3301')
BOB_UUID = '6d1e1f6a-1c1e-4a3b-9f60-2b7b9c1d0e11'
SECRET = 'JBSWY3DPEHPK3PXP'

OR_MAIL = '(&(objectClass=person)(|(sAMAccountName={username})(mail={username})))'


# --- a directory on loopback ---------------------------------------------------------------------
#
# Plain LDAP, simple binds, and searches with and, or, not, equality and presence filters
# on multi-valued attributes. It answers with the attributes asked for and nothing else,
# as a directory does, and keeps every attribute list it was asked for.

def _len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def _octets(v):
    return _tlv(0x04, v if isinstance(v, bytes) else str(v).encode())


def _parts(body):
    out, i = [], 0
    while i < len(body):
        tag, first = body[i], body[i + 1]
        i += 2
        if first & 0x80:
            n = first & 0x7f
            length, i = int.from_bytes(body[i:i + n], 'big'), i + n
        else:
            length = first
        out.append((tag, body[i:i + length]))
        i += length
    return out


def _done(tag, code=0):
    return _tlv(tag, _tlv(0x0a, bytes([code])) + _octets('') + _octets(''))


class Directory:
    """entries: {dn: {attribute: [values]}}; a value is text or bytes."""

    def __init__(self):
        self.entries = {SVC_DN: {'userPassword': ['svc-pw']}}
        self.asked = []
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._accept, daemon=True).start()

    def add(self, dn, **attributes):
        self.entries[dn] = {k: v if isinstance(v, list) else [v] for k, v in attributes.items()}

    def move(self, dn, new_dn):
        self.entries[new_dn] = self.entries.pop(dn)

    def close(self):
        self.sock.close()

    def _values(self, entry, attribute):
        for k, v in entry.items():
            if k.lower() == attribute.lower():
                return v
        return []

    def _matches(self, tag, body, entry):
        if tag == 0xa0:
            return all(self._matches(t, b, entry) for t, b in _parts(body))
        if tag == 0xa1:
            return any(self._matches(t, b, entry) for t, b in _parts(body))
        if tag == 0xa2:
            (t, b), = _parts(body)
            return not self._matches(t, b, entry)
        if tag == 0xa3:
            (_, attribute), (_, value) = _parts(body)
            wanted = value.lower()
            return any((v if isinstance(v, bytes) else v.encode()).lower() == wanted
                       for v in self._values(entry, attribute.decode()))
        if tag == 0x87:
            return bool(self._values(entry, body.decode()))
        return False          # substrings, extensible match (AD's nested groups): nothing

    def _search(self, body):
        (_, base), _scope, _deref, _size, _time, _types, (ftag, fbody), (_, wanted) = _parts(body)
        names = [n.decode() for _, n in _parts(wanted)]
        self.asked.append(names)
        base = base.decode().lower()
        out = []
        for dn, entry in list(self.entries.items()):
            if not base or not dn.lower().endswith(base) or dn == SVC_DN:
                continue
            if not self._matches(ftag, fbody, entry):
                continue
            attrs = b''
            for name in names:
                values = self._values(entry, name)
                if values and name.lower() != 'userpassword':
                    attrs += _tlv(0x30, _octets(name) + _tlv(0x31, b''.join(_octets(v) for v in values)))
            out.append(_tlv(0x64, _octets(dn) + _tlv(0x30, attrs)))
        return out

    def _bind(self, body):
        _version, (_, dn), (_, password) = _parts(body)[:3]
        entry = next((e for d, e in self.entries.items() if d.lower() == dn.decode().lower()), None)
        ok = entry is not None and password.decode() in self._values(entry, 'userPassword')
        return _done(0x61, 0 if ok else 49)

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        f = conn.makefile('rb')
        try:
            while True:
                head = f.read(2)
                if len(head) < 2:
                    return
                length = head[1]
                if length & 0x80:
                    length = int.from_bytes(f.read(length & 0x7f), 'big')
                (_, msgid), (op, body), *_controls = _parts(f.read(length))
                msgid = _tlv(0x02, msgid)
                if op == 0x60:
                    conn.sendall(_tlv(0x30, msgid + self._bind(body)))
                elif op == 0x63:
                    for answer in self._search(body) + [_done(0x65)]:
                        conn.sendall(_tlv(0x30, msgid + answer))
                elif op == 0x42:
                    return
                else:
                    conn.sendall(_tlv(0x30, msgid + _done(0x65, 53)))
        except Exception:           # a request it cannot read ends the connection
            return
        finally:
            conn.close()


KINDS = {
    # Active Directory: objectGUID, 16 bytes, its schema read by ldap3
    'ad': dict(filter=OR_MAIL, name_attr='sAMAccountName', schema='OFFLINE_AD_2012_R2',
               attrs=dict(sAMAccountName='bob', objectGUID=BOB_GUID.bytes_le)),
    # OpenLDAP: entryUUID as text, and no sAMAccountName in its schema
    'openldap': dict(filter='(&(objectClass=person)(|(uid={username})(mail={username})))',
                     name_attr='uid', schema='OFFLINE_SLAPD_2_4',
                     attrs=dict(uid='bob', entryUUID=BOB_UUID)),
    # a directory without any id, no schema: the DN is all there is
    'no-id': dict(filter=OR_MAIL, name_attr='sAMAccountName', schema=None,
                  attrs=dict(sAMAccountName='bob')),
}
ENTRY_ID = {'ad': f'objectGUID:{BOB_GUID}', 'openldap': f'entryUUID:{BOB_UUID}', 'no-id': ''}


@pytest.fixture
def corp(api, seed, tmp_path, monkeypatch):
    """The login route against a directory with Bob in it. corp.use(kind) sets it up the
    way that kind of directory is set up, and corp.login(name) signs in."""
    import ldap3
    import pegaprox.api.auth as auth_api
    import pegaprox.utils.auth as authmod
    marker = tmp_path / '.admin_initialized'
    marker.write_text('x')
    monkeypatch.setattr(authmod, 'ADMIN_INITIALIZED_FILE', str(marker))
    seed.user('localadmin', role='admin')
    d = Directory()
    ns = api
    ns.dir, ns.db, ns.kind = d, seed.db, None

    def use(kind, **settings):
        k = KINDS[kind]
        ns.kind = kind
        d.add(BOB_DN, objectClass=['top', 'person'], mail='bob@corp.example',
              displayName='Bob Builder', memberOf=ADMINS, userPassword=BOB_PW, **k['attrs'])
        if k['schema']:
            offline = getattr(ldap3, k['schema'])

            class _Server(ldap3.Server):
                def __init__(self, *a, **kw):
                    kw['get_info'] = offline
                    super().__init__(*a, **kw)
            monkeypatch.setattr(ldap3, 'Server', _Server)
        values = {
            'ldap_enabled': True, 'ldap_server': '127.0.0.1', 'ldap_port': d.port,
            'ldap_use_ssl': False, 'ldap_use_starttls': False, 'ldap_verify_tls': False,
            'ldap_bind_dn': SVC_DN, 'ldap_bind_password': seed.db._encrypt('svc-pw'),
            'ldap_base_dn': BASE_DN, 'ldap_admin_group': ADMINS, 'ldap_auto_create_users': True,
            'ldap_user_filter': k['filter'], 'ldap_username_attribute': k['name_attr'],
        }
        values.update(settings)
        seed.db.save_server_settings(values)

    def login(name, password=BOB_PW, **extra):
        return api.anon().post('/api/auth/login', json=dict(username=name, password=password, **extra))

    def login_from(name, password, address):
        return api.anon().post('/api/auth/login', json=dict(username=name, password=password),
                               environ_base={'REMOTE_ADDR': address})

    def accounts():
        return sorted(u for u, row in seed.db.get_all_users().items() if row.get('auth_source') == 'ldap')

    ns.use, ns.login, ns.accounts, ns.login_from = use, login, accounts, login_from
    # one secret in every test: a code accepted in the last one would read as replayed
    stores = (auth_api.login_attempts_by_ip, auth_api.login_attempts_by_user, auth_api._totp_used)
    for store in stores:
        store.clear()
    yield ns
    for store in stores:
        store.clear()
    d.close()


def _second_factor(db, name):
    row = db.get_user(name)
    row.update(totp_enabled=True, totp_secret=SECRET)
    db.save_user(name, row)


def _disable(db, name):
    row = db.get_user(name)
    row['enabled'] = False
    db.save_user(name, row)


def _ok(r, name):
    body = r.get_json() or {}
    assert r.status_code == 200 and body.get('user', {}).get('username') == name, r.get_data(as_text=True)
    return body


def _asks_for_the_code(r):
    body = r.get_json() or {}
    assert r.status_code == 200 and body.get('requires_2fa') is True, r.get_data(as_text=True)
    assert 'session_id' not in body


# --- the sign-in -------------------------------------------------------------------------------

@pytest.mark.parametrize('kind', list(KINDS))
def test_the_other_spelling_gets_the_answers_of_the_account(corp, kind):
    """The second factor of bob is asked under bob@corp.example as well, and once bob is
    disabled neither name gets in. No second account appears."""
    corp.use(kind)
    _ok(corp.login('bob'), 'bob')
    assert corp.db.get_user('bob')['ldap_entry_id'] == ENTRY_ID[kind]
    _second_factor(corp.db, 'bob')
    for name in ('bob', 'bob@corp.example', 'BOB@corp.example'):
        _asks_for_the_code(corp.login(name))
    _disable(corp.db, 'bob')
    for name in ('bob', 'bob@corp.example'):
        assert corp.login(name).status_code == 401
    assert corp.accounts() == ['bob']


@pytest.mark.parametrize('first', ['bob', 'bob@corp.example'])
def test_whichever_name_came_first_is_the_account(corp, first):
    import pyotp
    corp.use('ad')
    _ok(corp.login(first), first)
    _second_factor(corp.db, first)
    other = 'bob' if first != 'bob' else 'bob@corp.example'
    _asks_for_the_code(corp.login(other))
    # and the code of the account signs in under the other name, as the account
    _ok(corp.login(other, totp_code=pyotp.TOTP(SECRET).now()), first)
    assert corp.accounts() == [first]


def test_a_uid_with_two_values_is_one_account(corp):
    corp.use('openldap', ldap_user_filter='(&(objectClass=person)(uid={username}))')
    corp.dir.entries[BOB_DN]['uid'] = ['bob', 'bbuilder']
    _ok(corp.login('bob'), 'bob')
    _second_factor(corp.db, 'bob')
    _asks_for_the_code(corp.login('bbuilder'))
    _disable(corp.db, 'bob')
    assert corp.login('bbuilder').status_code == 401
    assert corp.accounts() == ['bob']


@pytest.mark.parametrize('kind', ['ad', 'openldap'])
def test_a_move_to_another_ou_changes_nothing(corp, kind):
    """The id stays when the DN changes: the account is found by it under the other name,
    and bob signs in as before, the new DN stored with that sign-in."""
    corp.use(kind)
    _ok(corp.login('bob'), 'bob')
    _disable(corp.db, 'bob')
    corp.dir.move(BOB_DN, MOVED)
    assert corp.login('bob@corp.example').status_code == 401
    row = corp.db.get_user('bob')
    row['enabled'] = True
    corp.db.save_user('bob', row)
    _second_factor(corp.db, 'bob')
    _asks_for_the_code(corp.login('bob@corp.example'))
    _asks_for_the_code(corp.login('bob'))
    assert corp.db.get_user('bob')['ldap_dn'] == MOVED
    assert corp.accounts() == ['bob']


def test_without_an_id_a_moved_entry_gets_no_second_account(corp):
    """A directory that gives no id: the stored DN is out of date after the move, and
    nothing ties bob to the entry. Its own name is bob, so the other spelling does not
    get an account of its own; bob signs in and stores the new DN."""
    corp.use('no-id')
    _ok(corp.login('bob'), 'bob')
    _second_factor(corp.db, 'bob')
    corp.dir.move(BOB_DN, MOVED)
    r = corp.login('bob@corp.example')
    assert r.status_code == 403 and 'another name' in r.get_json()['error'], r.get_data(as_text=True)
    assert corp.accounts() == ['bob']
    _asks_for_the_code(corp.login('bob'))
    assert corp.db.get_user('bob')['ldap_dn'] == MOVED
    _asks_for_the_code(corp.login('bob@corp.example'))


def test_an_account_from_before_keeps_its_factor_and_flag_and_gets_the_id(corp):
    """Made under the mail address by a release that did not store the id: it is found
    by its DN, keeps its second factor and its disabled flag, and stores the id at its
    next sign-in, which then finds it after a move as well."""
    corp.use('ad')
    corp.db.save_user('bob@corp.example', {
        'password_salt': '', 'password_hash': '', 'role': 'admin', 'auth_source': 'ldap',
        'enabled': True, 'ldap_dn': BOB_DN.upper(), 'totp_enabled': True, 'totp_secret': SECRET})
    assert corp.db.get_user('bob@corp.example')['ldap_entry_id'] == ''
    _asks_for_the_code(corp.login('bob'))
    assert corp.db.get_user('bob@corp.example')['ldap_entry_id'] == ENTRY_ID['ad']
    assert corp.db.get_user('bob@corp.example')['totp_enabled'] is True
    _disable(corp.db, 'bob@corp.example')
    corp.dir.move(BOB_DN, MOVED)
    for name in ('bob', 'bob@corp.example'):
        assert corp.login(name).status_code == 401
    assert corp.accounts() == ['bob@corp.example']


@pytest.mark.parametrize('stored', ['dn', 'id'])
def test_two_accounts_of_one_entry_are_refused_under_every_name(corp, caplog, stored):
    """Made under both spellings before: the second factor on the one, nothing on the
    other. No spelling leads around it, and the log names both accounts."""
    corp.use('ad')
    for name in ('bob', 'bob@corp.example'):
        corp.db.save_user(name, {
            'password_salt': '', 'password_hash': '', 'role': 'admin', 'auth_source': 'ldap',
            'enabled': True, 'ldap_dn': BOB_DN,
            'ldap_entry_id': ENTRY_ID['ad'] if stored == 'id' else ''})
    _second_factor(corp.db, 'bob')
    with caplog.at_level(logging.WARNING):
        for name in ('bob', 'bob@corp.example', 'Bob'):
            r = corp.login(name)
            assert r.status_code == 403 and 'more than one' in r.get_json()['error'], r.get_data(as_text=True)
    assert 'bob, bob@corp.example' in caplog.text
    corp.db.delete_user('bob@corp.example')          # what the admin does about it
    for name in ('bob', 'bob@corp.example'):
        _asks_for_the_code(corp.login(name))


def test_a_wrong_password_counts_against_the_account_under_either_name(corp):
    import pegaprox.api.auth as auth_api
    corp.use('ad')
    _ok(corp.login('bob'), 'bob')
    assert corp.login('bob@corp.example', 'wrong-pw').status_code == 401
    assert len(auth_api.login_attempts_by_user['bob']['attempts']) == 1
    assert 'bob@corp.example' not in auth_api.login_attempts_by_user
    # bob locked: the mail address is locked too, the right password answered like a wrong one
    auth_api.login_attempts_by_ip.clear()
    auth_api.login_attempts_by_user['bob'] = {'attempts': [], 'locked_until': auth_api.time.time() + 300}
    answers = []
    for password in (BOB_PW, 'wrong-pw'):
        r = corp.login('bob@corp.example', password)
        assert r.status_code == 401 and r.get_json().get('locked') is True, r.get_data(as_text=True)
        answers.append({k: v for k, v in r.get_json().items() if k != 'retry_after'})
    assert answers[0] == answers[1]
    assert auth_api.login_attempts_by_user['bob']['attempts'] == []


def test_before_the_first_sign_in_a_wrong_password_counts_for_every_spelling(corp):
    """No account holds the entry yet: the failure is counted against the name as typed and
    the entry's own name, and a first sign-in under another spelling answers to that lock."""
    import pegaprox.api.auth as auth_api
    corp.use('ad')
    for n in range(10):
        r = corp.login_from('bob@corp.example', 'wrong-pw', f'198.51.100.{n + 1}')
        assert r.status_code == 401
    assert auth_api.login_attempts_by_user['bob']['locked_until'] > auth_api.time.time()
    for name in ('bob', 'bob@corp.example'):
        r = corp.login_from(name, BOB_PW, '203.0.113.9')
        assert r.status_code == 401 and r.get_json().get('locked') is True, r.get_data(as_text=True)
    assert corp.accounts() == []
    # locked under the entry's own name only, and the mail address typed with the right password
    auth_api.login_attempts_by_user.clear()
    auth_api.login_attempts_by_user['bob'] = {'attempts': [], 'locked_until': auth_api.time.time() + 300}
    r = corp.login_from('bob@corp.example', BOB_PW, '203.0.113.10')
    assert r.status_code == 401 and r.get_json().get('locked') is True, r.get_data(as_text=True)
    assert corp.accounts() == []


def test_the_password_checks_of_a_session_go_by_the_account_name(corp):
    """The account is named as typed at its first sign-in, and the checks that want the
    password again (2FA off, a backup, cluster credentials) ask the directory under that
    name. Here the account is bob@corp.example and its owner signed in as bob."""
    import pyotp
    from pegaprox.utils.auth import recheck_account_password
    corp.use('ad')
    _ok(corp.login('bob@corp.example'), 'bob@corp.example')
    _second_factor(corp.db, 'bob@corp.example')
    body = _ok(corp.login('bob', totp_code=pyotp.TOTP(SECRET).now()), 'bob@corp.example')
    row = corp.db.get_user('bob@corp.example')
    assert recheck_account_password('bob@corp.example', BOB_PW, row) == (True, 'ldap')
    assert recheck_account_password('bob@corp.example', 'wrong-pw', row) == (False, 'ldap')
    session = corp.anon()
    session.session_id = body['session_id']
    assert session.post('/api/auth/verify-password', json={'password': BOB_PW}).status_code == 200
    assert session.post('/api/auth/verify-password', json={'password': 'wrong-pw'}).status_code == 401
    r = session.post('/api/auth/2fa/disable', json={'password': BOB_PW})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert corp.db.get_user('bob@corp.example')['totp_enabled'] is False


def test_the_directory_is_asked_only_for_ids_its_schema_has(corp):
    """ldap3 raises on a requested attribute the schema it read does not know, and that
    would end every sign-in: AD has no entryUUID, OpenLDAP no objectGUID."""
    corp.use('openldap')
    _ok(corp.login('bob'), 'bob')
    user_search = [names for names in corp.dir.asked if 'uid' in names][0]
    assert 'entryUUID' in user_search and 'objectGUID' not in user_search


def test_on_a_standby_the_other_spelling_is_judged_by_the_synced_account(ha_env, db, monkeypatch):
    """A standby writes no row, and the entry's account is the synced one there too: its
    second factor is asked for, instead of a refusal for an account that does not exist."""
    import pegaprox.api.auth as auth_api
    import pegaprox.utils.auth as authmod
    from test_ha_api import _standby_of_active
    db.save_user('bob', _row(ldap_entry_id=ID, dn=MOVED, tenant_id='default', permissions=[],
                             tenant_permissions={}, totp_enabled=True, totp_secret=SECRET))
    db.save_user('localadmin', _row(source='local'))
    _standby_of_active(ha_env)
    monkeypatch.setattr(auth_api, 'get_ldap_settings', lambda: {'enabled': True, 'auto_create_users': True})
    monkeypatch.setattr(auth_api, 'ldap_authenticate', lambda u, p: dict(
        _found(u, ids=[ID]), email='bob@corp.example', display_name='Bob Builder', tenant='',
        permissions=[], tenant_permissions={}, groups=[]))
    for store in (auth_api.login_attempts_by_ip, auth_api.login_attempts_by_user):
        store.clear()
    r = ha_env.api.anon().post('/api/auth/login', json={'username': 'bob@corp.example', 'password': BOB_PW})
    _asks_for_the_code(r)
    assert db.get_user('bob@corp.example') is None
    assert not [s for s in authmod.active_sessions.values() if s.get('user') == 'bob@corp.example']


# --- accounts the directory does not own (counterproof) -----------------------------------------

def test_a_local_account_under_the_other_name_stays_local(corp):
    """A local account named like a value the filter finds Bob under. Bob's directory
    password opens neither it nor his own account through it; its own password still
    opens it, as a local sign-in."""
    from pegaprox.utils.auth import hash_password
    corp.use('ad')
    _ok(corp.login('bob'), 'bob')
    salt, hashed = hash_password('Local-pw-2026!')
    corp.db.save_user('bob@corp.example', {'password_salt': salt, 'password_hash': hashed,
                                           'role': 'viewer', 'auth_source': 'local', 'enabled': True})
    assert corp.login('bob@corp.example').status_code == 401
    _ok(corp.login('bob@corp.example', 'Local-pw-2026!'), 'bob@corp.example')
    assert corp.db.get_user('bob@corp.example')['auth_source'] == 'local'
    assert corp.db.get_user('bob@corp.example')['ldap_entry_id'] == ''


@pytest.mark.parametrize('source', ['oidc', 'entra'])
def test_an_identity_provider_account_is_never_the_entrys(corp, source):
    corp.use('ad')
    corp.db.save_user('bob@corp.example', {'password_salt': '', 'password_hash': '', 'role': 'viewer',
                                           'auth_source': source, 'enabled': True,
                                           'oidc_sub': 'sub-1', 'ldap_dn': BOB_DN})
    assert corp.login('bob@corp.example').status_code == 401
    _ok(corp.login('bob'), 'bob')       # its DN on an OIDC row ties nothing to the entry
    row = corp.db.get_user('bob@corp.example')
    assert row['auth_source'] == source and row['oidc_sub'] == 'sub-1'


def test_a_federation_mirror_is_never_the_entrys():
    """A mirror of an LDAP account at its home signs in there: here it is never a holder,
    under its own name or another, whatever it stores."""
    from pegaprox.utils.ldap import ldap_entry_account
    mirror = _row(fed_home='site-b', ldap_entry_id=ENTRY_ID['ad'])
    result = _found('bob@corp.example', ids=[ENTRY_ID['ad']])
    assert ldap_entry_account(result, {'bob': mirror}) == ('bob@corp.example', None, [])
    assert ldap_entry_account(_found('bob', ids=[ENTRY_ID['ad']]), {'bob': mirror}) == ('bob', None, [])


# --- ldap_entry_account on its own --------------------------------------------------------------

def _row(source='ldap', dn=BOB_DN, **extra):
    row = {'password_salt': '', 'password_hash': '', 'role': 'admin', 'auth_source': source,
           'enabled': True, 'ldap_dn': dn}
    row.update(extra)
    return row


def _found(typed, dn=BOB_DN, ids=(), names=('bob',)):
    """What ldap_authenticate() gives when the name `typed` led to Bob's entry."""
    return {'success': True, 'username': typed, 'user_dn': dn, 'entry_ids': list(ids),
            'entry_names': list(names), 'role': 'admin', 'auth_source': 'ldap'}


ID = ENTRY_ID['ad']


@pytest.mark.parametrize('users,typed,expected', [
    ({}, 'bob@corp.example', ('bob@corp.example', None, [])),
    ({'bob': _row(ldap_entry_id=ID, dn=MOVED)}, 'bob@corp.example', ('bob', None, ['bob'])),
    ({'bob': _row(dn=BOB_DN.lower() + ' ')}, 'bob@corp.example', ('bob', None, ['bob'])),
    # an id on the row: the DN is not looked at, the entry is another one
    ({'bob': _row(ldap_entry_id='objectGUID:other')}, 'bob@corp.example', (None, 'untied', ['bob'])),
    ({'bob': _row(dn=MOVED)}, 'bob@corp.example', (None, 'untied', ['bob'])),
    ({'bob': _row(dn=MOVED)}, 'bob', ('bob', None, ['bob'])),
    ({'alice': _row(dn='CN=Alice,DC=corp,DC=example')}, 'bob@corp.example', ('bob@corp.example', None, [])),
], ids=['first sign-in', 'by id', 'by DN', 'another id', 'stale DN', 'typed', 'somebody else'])
def test_which_account_an_entry_has(users, typed, expected):
    from pegaprox.utils.ldap import ldap_entry_account
    assert ldap_entry_account(_found(typed, ids=[ID]), users) == expected


def test_an_id_of_a_kind_the_entry_still_has_ties_it():
    """389 DS with the entryUUID plugin turned on later: the account stored nsUniqueId,
    which the entry still has next to the entryUUID it gives first now."""
    from pegaprox.utils.ldap import ldap_entry_account
    users = {'bob': _row(ldap_entry_id='nsUniqueId:66446001-1dd211b2-8000a090-b5a4d4cd', dn=MOVED)}
    found = _found('bob@corp.example', ids=['entryUUID:' + BOB_UUID,
                                            'nsUniqueId:66446001-1dd211b2-8000a090-b5a4d4cd'])
    assert ldap_entry_account(found, users) == ('bob', None, ['bob'])


def test_a_name_that_is_somebody_elses_account_is_not_a_second_one(caplog):
    from pegaprox.utils.ldap import ldap_entry_account
    users = {'bob': _row(ldap_entry_id=ID), 'alice': _row(dn='CN=Alice,DC=corp,DC=example',
                                                         ldap_entry_id='objectGUID:alice')}
    with caplog.at_level(logging.WARNING):
        assert ldap_entry_account(_found('alice', ids=[ID]), users) == (None, 'several', ['alice', 'bob'])
    assert 'alice, bob' in caplog.text


def test_a_result_without_the_entry_names_what_was_typed():
    """A stand-in in a test or an empty password: without a DN or an id nothing else is found."""
    from pegaprox.utils.ldap import ldap_entry_account
    assert ldap_entry_account({'success': True}, {'bob': _row()}, 'bob') == ('bob', None, ['bob'])
    assert ldap_entry_account({'success': True, 'username': 'Bob'}, {'bob@corp.example': _row()}) == ('bob', None, [])
    assert ldap_entry_account({'error': 'Invalid LDAP credentials'}, {}, 'nobody') == ('nobody', None, [])


def test_the_guid_reads_as_active_directory_writes_it():
    """objectGUID comes as 16 bytes with the first three fields little-endian; AD tools
    show it as {3F2504E0-4F89-11D3-9A0C-0305E82C3301}."""
    from pegaprox.utils.ldap import ldap_entry_identity

    class Entry:
        def __init__(self, **raw):
            self.raw = {k.lower(): v for k, v in raw.items()}

        def entry_raw_attribute(self, name):
            return self.raw.get(name.lower())

    raw = bytes.fromhex('e004253f894fd3119a0c0305e82c3301')
    entry = Entry(objectGUID=[raw], sAMAccountName=[b'Bob'])
    assert ldap_entry_identity(entry, 'sAMAccountName') == (
        ['objectGUID:3f2504e0-4f89-11d3-9a0c-0305e82c3301'], ['bob'])
    entry = Entry(entryUUID=[b'6D1E1F6A-1C1E-4A3B-9F60-2B7B9C1D0E11'], uid=[b'bob', b'bbuilder'])
    assert ldap_entry_identity(entry, 'uid') == ([f'entryUUID:{BOB_UUID}'], ['bob', 'bbuilder'])
    assert ldap_entry_identity(Entry(), 'uid') == ([], [])


def test_the_id_attributes_follow_the_schema():
    import ldap3
    from pegaprox.utils.ldap import ldap_entry_id_attributes, LDAP_ENTRY_ID_ATTRIBUTES

    def server(info):
        return ldap3.Server('127.0.0.1', get_info=info)
    assert ldap_entry_id_attributes(server(ldap3.OFFLINE_AD_2012_R2)) == ['objectGUID']
    assert ldap_entry_id_attributes(server(ldap3.OFFLINE_SLAPD_2_4)) == ['entryUUID']
    assert ldap_entry_id_attributes(server(ldap3.OFFLINE_DS389_1_3_3)) == ['nsUniqueId']
    assert ldap_entry_id_attributes(server(ldap3.NONE)) == list(LDAP_ENTRY_ID_ATTRIBUTES)


# --- the column --------------------------------------------------------------------------------

def _reopen():
    import pegaprox.core.db as dbmod
    dbmod._db = None
    dbmod.PegaProxDB._instance = None
    return dbmod.get_db()


def test_the_id_survives_a_reopen_and_a_save_of_the_whole_table(db):
    from pegaprox.utils.auth import load_users, save_users
    db.save_user('bob', _row(ldap_entry_id=ID))
    db.save_user('carol', _row(dn='CN=Carol,DC=corp,DC=example'))
    assert _reopen().get_user('bob')['ldap_entry_id'] == ID
    assert _reopen().get_all_users()['bob']['ldap_entry_id'] == ID
    save_users(load_users())          # what every provisioning does
    assert _reopen().get_user('bob')['ldap_entry_id'] == ID


def test_an_older_database_gets_the_column(db):
    db.conn.execute('ALTER TABLE users DROP COLUMN ldap_entry_id')
    db.conn.commit()
    cols = [r[1] for r in _reopen().conn.execute('PRAGMA table_info(users)').fetchall()]
    assert 'ldap_entry_id' in cols
