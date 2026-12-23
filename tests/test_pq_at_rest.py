"""Post-quantum grade at rest: Fernet retired, what it sealed sealed again, the gap said aloud.

AES-256 keeps about 128 bits of work against Grover's search, AES-128 (Fernet) about 64 on
paper. Nothing seals with Fernet any more: _encrypt writes AES-256-GCM or raises. Each start
seals every value still in the Fernet format again (every *_encrypted column of the live
schema, ha_settings, the sealed strings in server_settings and pegaprox_kv) and the legacy
files of the versions before the database. A value no key here opens stays as it is and is
counted. A database without SQLCipher is plain SQLite: the start says so once as a WARNING,
and the settings carry it in at_rest beside key_exchange. MK Dec 2026
"""
import ast
import json
import logging
import os
import sqlite3
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

import pegaprox.core.db as dbmod
from pegaprox.core import dbcrypto, keystore
from pegaprox.utils import pq_at_rest

ROOT = Path(__file__).resolve().parent.parent
VAPID = 'webpush_vapid_keypair'
SECRET_SETTINGS = ('smtp_password', 'ldap_bind_password', 'oidc_client_secret',
                   'acme_dns_rfc2136_secret', 'acme_dns_cloudflare_token')


# --- helpers ---------------------------------------------------------------------------------

def _fernet_of(db, plain):
    """What an earlier version stored: a Fernet token under the key file beside the database."""
    return db.fernet.encrypt(plain.encode()).decode()


def _col(db, table, col, where, value):
    return db.conn.execute(f'SELECT "{col}" FROM "{table}" WHERE {where} = ?', (value,)).fetchone()[0]


def _setting_raw(db, key):
    return db.conn.execute('SELECT value FROM server_settings WHERE key = ?', (key,)).fetchone()[0]


def _reopen():
    """A restart on the same directory: a new PegaProxDB over the same files."""
    old = dbmod.PegaProxDB._instance
    conn = getattr(getattr(old, '_local', None), 'conn', None)
    if conn is not None:
        conn.close()
    dbmod._db = None
    dbmod.PegaProxDB._instance = None
    return dbmod.get_db()


@pytest.fixture
def legacy(db):
    """One value in the Fernet format in every place a sealed value lives, committed, with
    the plaintext each should open to."""
    F = lambda p: _fernet_of(db, p)
    db.save_cluster('c1', {'name': 'c1', 'host': 'h', 'user': 'root@pam', 'pass': 'x'})
    db.save_user('alice', {'password_salt': 'argon2', 'password_hash': 'h', 'role': 'admin',
                           'enabled': True})
    c = db.conn
    c.execute("UPDATE clusters SET pass_encrypted = ?, ssh_key_encrypted = ?, "
              "api_token_secret_encrypted = ?, ha_settings = ? WHERE id = 'c1'",
              (F('cluster-pw'), F('cluster-ssh-key'), F('cluster-token'), F('{"enabled": true}')))
    c.execute("UPDATE users SET totp_secret_encrypted = ?, totp_pending_secret_encrypted = ? "
              "WHERE username = 'alice'", (F('JBSWY3DPEHPK3PXP'), F('KRSXG5CTMVRXEZLU')))
    c.execute("INSERT INTO pbs_servers (id, name, host, port, user, pass_encrypted, "
              "api_token_secret_encrypted, ssh_key_encrypted) VALUES ('p1', 'pbs', 'h', 8007, "
              "'root@pam', ?, ?, ?)", (F('pbs-pw'), F('pbs-token'), F('pbs-key')))
    c.execute("INSERT INTO vmware_servers (id, name, host, port, username, pass_encrypted) "
              "VALUES ('e1', 'esxi', 'h', 443, 'root', ?)", (F('esxi-pw'),))
    c.execute("INSERT INTO esxi_storages (name, host, username, password_encrypted) "
              "VALUES ('ds', 'h', 'root', ?)", (F('esxi-storage-pw'),))
    c.execute("INSERT INTO node_bmc_endpoints (cluster_id, node, bmc_host, bmc_user, "
              "bmc_password_encrypted) VALUES ('c1', 'pve1', 'bmc', 'admin', ?)", (F('bmc-pw'),))
    c.execute("INSERT INTO cluster_node_credentials (cluster_id, node, password_encrypted) "
              "VALUES ('c1', 'pve2', ?)", (F('node-pw'),))
    c.execute("INSERT INTO qnetd_hosts (id, name, kind, address, password_encrypted, ssh_key_encrypted) "
              "VALUES ('q1', 'witness', 'ssh', '192.0.2.50', ?, ?)", (F('qnetd-pw'), F('qnetd-key')))
    c.execute("INSERT INTO auto_install_profiles (id, name, answer_encrypted, token_hash) "
              "VALUES ('ai1', 'rack', ?, 'beef')", (F('root-password = "rack"'),))
    for k in SECRET_SETTINGS:
        c.execute('INSERT OR REPLACE INTO server_settings (key, value) VALUES (?, ?)',
                  (k, json.dumps(F(f'{k}-value'))))
    c.execute('INSERT OR REPLACE INTO server_settings (key, value) VALUES (?, ?)',
              (VAPID, json.dumps({'private_pem': F('-----BEGIN PRIVATE KEY-----'), 'public_b64': 'pub'})))
    c.execute('CREATE TABLE IF NOT EXISTS pegaprox_kv (k TEXT PRIMARY KEY, v TEXT)')
    c.execute("INSERT OR REPLACE INTO pegaprox_kv (k, v) VALUES ('federation_identity', ?)",
              (json.dumps({'instance_id': 'a' * 32, 'signing_key': F('sign-key'), 'field_key': F('fed-key'),
                           'peer_keys': {'b' * 32: {'key': F('peer-key'), 'key_id': 'k1'}}},
                          sort_keys=True, separators=(',', ':')),))
    # a table some later release adds, with nothing in this code naming it
    c.execute('CREATE TABLE later_vault (id INTEGER PRIMARY KEY, label TEXT, secret_encrypted TEXT)')
    c.execute("INSERT INTO later_vault (label, secret_encrypted) VALUES ('x', ?)", (F('later-secret'),))
    c.commit()
    return db


def _everything(db):
    """The plaintext in every place `legacy` filled, read through the normal paths."""
    out = {}
    cl = db.get_cluster('c1')
    out['cluster'] = (cl['pass'], cl['ssh_key'], cl['api_token_secret'], cl['ha_settings'])
    u = db.get_user('alice')
    out['totp'] = (u['totp_secret'], u['totp_pending_secret'])
    out['pbs'] = tuple(db._decrypt(_col(db, 'pbs_servers', c, 'id', 'p1')) for c in
                       ('pass_encrypted', 'api_token_secret_encrypted', 'ssh_key_encrypted'))
    out['esxi'] = db._decrypt(_col(db, 'vmware_servers', 'pass_encrypted', 'id', 'e1'))
    out['esxi_storage'] = db._decrypt(_col(db, 'esxi_storages', 'password_encrypted', 'name', 'ds'))
    out['bmc'] = db.get_bmc_endpoint('c1', 'pve1')['password']
    out['node'] = db.node_credential_secrets('c1')
    q = db.get_qnetd_host('q1', secrets=True)
    out['qnetd'] = (q['password'], q['ssh_key'])
    out['answer'] = db._decrypt(_col(db, 'auto_install_profiles', 'answer_encrypted', 'id', 'ai1'))
    s = db.get_server_settings()
    out['settings'] = {k: db._decrypt(s[k]) for k in SECRET_SETTINGS}
    out['vapid'] = db._decrypt(s[VAPID]['private_pem'])
    ident = json.loads(db.conn.execute("SELECT v FROM pegaprox_kv WHERE k = 'federation_identity'").fetchone()[0])
    out['federation'] = (db._decrypt(ident['signing_key']), db._decrypt(ident['field_key']),
                         db._decrypt(ident['peer_keys']['b' * 32]['key']))
    out['later'] = db._decrypt(db.conn.execute('SELECT secret_encrypted FROM later_vault').fetchone()[0])
    return out


EXPECTED = {
    'cluster': ('cluster-pw', 'cluster-ssh-key', 'cluster-token', {'enabled': True}),
    'totp': ('JBSWY3DPEHPK3PXP', 'KRSXG5CTMVRXEZLU'),
    'pbs': ('pbs-pw', 'pbs-token', 'pbs-key'),
    'esxi': 'esxi-pw',
    'esxi_storage': 'esxi-storage-pw',
    'bmc': 'bmc-pw',
    'node': {'pve2': 'node-pw'},
    'qnetd': ('qnetd-pw', 'qnetd-key'),
    'answer': 'root-password = "rack"',
    'settings': {k: f'{k}-value' for k in SECRET_SETTINGS},
    'vapid': '-----BEGIN PRIVATE KEY-----',
    'federation': ('sign-key', 'fed-key', 'peer-key'),
    'later': 'later-secret',
}


def _fernet_left(db):
    """Every stored string in the Fernet format, wherever it is."""
    hits = []
    cur = db.conn.cursor()
    for (t,) in cur.execute("SELECT name FROM sqlite_master WHERE type = 'table' "
                            "AND name NOT LIKE 'sqlite_%'").fetchall():
        cols = [r[1] for r in cur.execute(f'PRAGMA table_info("{t}")').fetchall()]
        for c in cols:
            n = cur.execute(f'SELECT COUNT(*) FROM "{t}" WHERE typeof("{c}") = \'text\' '
                            f'AND "{c}" GLOB \'*gAAAA*\'').fetchone()[0]
            if n:
                hits.append(f'{t}.{c}')
    return hits


# --- the fields of the database ------------------------------------------------------------------

def test_the_fixture_really_holds_fernet_in_every_place(legacy):
    """Counterproof for the tests below: before the reseal every place is on Fernet and reads."""
    assert len(_fernet_left(legacy)) >= 15, _fernet_left(legacy)
    assert _everything(legacy) == EXPECTED


def test_every_fernet_value_is_sealed_again_and_reads_as_before(legacy):
    got = legacy.reseal_legacy_values()

    assert got['undecryptable'] == 0 and got['legacy_left'] == 0, got
    # 4 cluster + 2 user + 3 pbs + esxi + storage + bmc + node + 2 qnetd + answer
    # + 5 settings + vapid + 3 federation + the later table
    assert got['resealed'] == 26
    assert _fernet_left(legacy) == []
    assert _everything(legacy) == EXPECTED
    for t, c, w, v in (('clusters', 'pass_encrypted', 'id', 'c1'), ('later_vault', 'secret_encrypted', 'label', 'x'),
                       ('users', 'totp_secret_encrypted', 'username', 'alice')):
        assert _col(legacy, t, c, w, v).startswith('aes256:')


def test_the_start_seals_them_again(legacy):
    """At each start, not only when somebody calls it."""
    db = _reopen()

    assert _fernet_left(db) == []
    assert _everything(db) == EXPECTED


def test_a_second_run_changes_nothing(legacy):
    legacy.reseal_legacy_values()
    before = {c: _col(legacy, 'clusters', c, 'id', 'c1') for c in ('pass_encrypted', 'ha_settings')}
    before['smtp'] = _setting_raw(legacy, 'smtp_password')

    got = legacy.reseal_legacy_values()
    db = _reopen()

    assert got['resealed'] == 0 and got['legacy_left'] == 0
    after = {c: _col(db, 'clusters', c, 'id', 'c1') for c in ('pass_encrypted', 'ha_settings')}
    after['smtp'] = _setting_raw(db, 'smtp_password')
    assert after == before


def test_a_value_no_key_here_opens_stays_as_it_is_and_is_counted(legacy):
    foreign = Fernet(Fernet.generate_key()).encrypt(b'sealed elsewhere').decode()
    lookalike = 'gAAAAAnot-a-token-at-all'
    legacy.conn.execute("UPDATE pbs_servers SET ssh_key_encrypted = ? WHERE id = 'p1'", (foreign,))
    legacy.conn.execute("UPDATE users SET totp_pending_secret_encrypted = ? WHERE username = 'alice'", (lookalike,))
    legacy.conn.execute('INSERT OR REPLACE INTO server_settings (key, value) VALUES (?, ?)',
                        ('oidc_client_secret', json.dumps(foreign)))
    legacy.conn.commit()

    got = legacy.reseal_legacy_values()

    assert got['undecryptable'] == 3, got
    assert _col(legacy, 'pbs_servers', 'ssh_key_encrypted', 'id', 'p1') == foreign
    assert _col(legacy, 'users', 'totp_pending_secret_encrypted', 'username', 'alice') == lookalike
    assert json.loads(_setting_raw(legacy, 'oidc_client_secret')) == foreign
    assert set(k for k, v in got['where'].items() if v['undecryptable']) == {
        'pbs_servers.ssh_key_encrypted', 'users.totp_pending_secret_encrypted',
        'server_settings.oidc_client_secret'}
    # the rest went through all the same
    assert legacy.get_cluster('c1')['pass'] == 'cluster-pw'
    assert sorted(_fernet_left(legacy)) == ['pbs_servers.ssh_key_encrypted', 'server_settings.value',
                                            'users.totp_pending_secret_encrypted']
    fields = pq_at_rest.at_rest_status(legacy)['fields']
    assert (fields['legacy_left'], fields['undecryptable'], fields['reason_code']) == (0, 3, 'undecryptable')
    assert fields['post_quantum'] is False


def test_a_new_value_that_does_not_read_back_leaves_the_old_one(legacy, monkeypatch):
    """Write, read back, only then replace: a seal that does not open again changes nothing."""
    token = _col(legacy, 'clusters', 'pass_encrypted', 'id', 'c1')
    real = legacy._decrypt
    with monkeypatch.context() as m:
        m.setattr(legacy, '_decrypt', lambda v: 'garbage' if str(v).startswith('aes256:') else real(v))
        got = legacy.reseal_legacy_values()

    assert got['resealed'] == 0 and got['legacy_left'] == 26
    assert _col(legacy, 'clusters', 'pass_encrypted', 'id', 'c1') == token
    assert _everything(legacy) == EXPECTED


def test_a_row_that_changed_meanwhile_is_not_written_over(legacy):
    token = _col(legacy, 'clusters', 'pass_encrypted', 'id', 'c1')
    rowid = legacy.conn.execute("SELECT rowid FROM clusters WHERE id = 'c1'").fetchone()[0]
    legacy.save_cluster('c1', {'name': 'c1', 'host': 'h', 'user': 'root@pam', 'pass': 'set meanwhile'})

    assert legacy._swap_sealed('clusters', 'pass_encrypted', rowid, token, legacy._encrypt('cluster-pw')) is False
    assert legacy.get_cluster('c1')['pass'] == 'set meanwhile'


def test_on_a_failed_write_the_row_keeps_its_fernet_value(legacy, monkeypatch):
    token = _col(legacy, 'clusters', 'pass_encrypted', 'id', 'c1')
    real = legacy.conn.commit

    class Conn:
        """the connection, with commit failing"""
        def __getattr__(self, name):
            return getattr(real.__self__, name)

        def commit(self):
            raise sqlite3.OperationalError('disk I/O error')
    with monkeypatch.context() as m:
        m.setattr(type(legacy), 'conn', property(lambda self: Conn()))
        got = legacy.reseal_legacy_values()

    assert got['resealed'] == 0
    assert _col(legacy, 'clusters', 'pass_encrypted', 'id', 'c1') == token


def test_a_token_under_the_master_key_opens_too(db):
    """The master key moved away from config/.pegaprox.key instead of copied: the start made a
    new key file, and the old values open with the master key."""
    mk = keystore.load_master_key()
    token = Fernet(mk.key_b64).encrypt(b'sealed with the moved key').decode()
    db.save_cluster('c1', {'name': 'c1', 'host': 'h', 'user': 'root@pam', 'pass': 'x'})
    db.conn.execute("UPDATE clusters SET pass_encrypted = ? WHERE id = 'c1'", (token,))
    db.conn.commit()
    # the key file beside the database is another key: only the master key opens it
    with pytest.raises(Exception):
        db.fernet.decrypt(token.encode())

    assert db.get_cluster('c1')['pass'] == 'sealed with the moved key'
    assert db.reseal_legacy_values()['resealed'] == 1
    assert _col(db, 'clusters', 'pass_encrypted', 'id', 'c1').startswith('aes256:')


def test_needs_reencrypt_is_for_a_token_that_opens_and_for_plaintext(db):
    """It was True for all that is not aes256:, and the callers sealed what _decrypt handed
    back: a fedk1: mirror credential or a token no key opens, as if it were the secret.
    Plaintext from before field encryption still needs it (security/migrate-all)."""
    assert db._needs_reencrypt(_fernet_of(db, 'x')) is True
    assert db._needs_reencrypt('plain text') is True
    for v in ('', db._encrypt('x'), 'fedk1:abc', 'gAAAAAbroken',
              Fernet(Fernet.generate_key()).encrypt(b'x').decode()):
        assert db._needs_reencrypt(v) is False, v


def test_reading_a_cluster_writes_nothing_back(db):
    """get_cluster wrote both columns back when one was not aes256:, the other as _decrypt
    handed it out. A token no key opens was then sealed as the secret."""
    db.save_cluster('c1', {'name': 'c1', 'host': 'h', 'user': 'root@pam', 'pass': 'x', 'ssh_key': 'k'})
    good, broken = _fernet_of(db, 'cluster-pw'), 'gAAAAAbroken-key'
    db.conn.execute("UPDATE clusters SET pass_encrypted = ?, ssh_key_encrypted = ? WHERE id = 'c1'",
                    (good, broken))
    db.conn.commit()

    assert db.get_cluster('c1')['pass'] == 'cluster-pw'
    assert _col(db, 'clusters', 'pass_encrypted', 'id', 'c1') == good
    assert _col(db, 'clusters', 'ssh_key_encrypted', 'id', 'c1') == broken


def test_the_column_scan_finds_what_rotation_and_ha_name(db):
    found = set(db._sealed_columns(db.conn.cursor()))
    from pegaprox.core import ha
    named = {(t, c) for t, cols in ha.ENCRYPTED_COLUMNS.items() for c in cols}
    assert named <= found, named - found


def test_a_caller_transaction_is_not_committed_by_it(legacy):
    legacy.conn.execute("UPDATE clusters SET name = 'renamed' WHERE id = 'c1'")
    assert legacy.conn.in_transaction

    got = legacy.reseal_legacy_values()

    assert got['resealed'] == 0 and got['legacy_left'] == 26
    legacy.conn.rollback()
    assert legacy.conn.execute("SELECT name FROM clusters WHERE id = 'c1'").fetchone()[0] == 'c1'


# --- nothing seals with Fernet --------------------------------------------------------------------

def _fernet_writes_in_source():
    """Calls of encrypt / encrypt_at_time on anything named like a Fernet in the shipped code."""
    hits = []
    for base in ('pegaprox', 'plugins'):
        for path in sorted((ROOT / base).rglob('*.py')):
            try:
                tree = ast.parse(path.read_text(encoding='utf-8'))
            except (SyntaxError, UnicodeDecodeError):
                continue
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in ('encrypt', 'encrypt_at_time')
                        and 'fernet' in ast.unparse(node.func.value).lower()):
                    hits.append(f'{path.relative_to(ROOT)}:{node.lineno}: {ast.unparse(node)}')
                if isinstance(node, ast.Name) and node.id == 'MultiFernet':
                    hits.append(f'{path.relative_to(ROOT)}:{node.lineno}: MultiFernet')
    return hits


def test_no_code_seals_with_fernet():
    assert _fernet_writes_in_source() == []


def test_the_scan_would_find_one(tmp_path, monkeypatch):
    """Counterproof: the scan sees the call _encrypt had as its fallback."""
    (tmp_path / 'pegaprox').mkdir()
    (tmp_path / 'plugins').mkdir()
    (tmp_path / 'pegaprox' / 'x.py').write_text(
        'def f(self, data):\n    return self.fernet.encrypt(data.encode()).decode()\n')
    monkeypatch.setattr(sys.modules[__name__], 'ROOT', tmp_path)
    assert len(_fernet_writes_in_source()) == 1


@pytest.fixture
def no_fernet_writes(monkeypatch):
    def refuse(*a, **kw):
        raise AssertionError('something sealed with Fernet')
    monkeypatch.setattr(Fernet, 'encrypt', refuse)
    monkeypatch.setattr(Fernet, 'encrypt_at_time', refuse)


def test_no_writer_reaches_fernet(legacy, no_fernet_writes, tmp_path, monkeypatch):
    db = legacy
    assert db.reseal_legacy_values()['resealed'] == 26
    db.save_cluster('c2', {'name': 'c2', 'host': 'h', 'user': 'root@pam', 'pass': 'pw', 'ssh_key': 'k',
                           'api_token_secret': 'tok', 'ha_settings': {'enabled': True}})
    db.save_user('bob', {'password_salt': 'argon2', 'password_hash': 'h', 'role': 'user', 'enabled': True,
                         'totp_secret': 'JBSWY3DPEHPK3PXP', 'totp_pending_secret': 'KRSXG5CTMVRXEZLU'})
    db.save_server_setting('acme_dns_cloudflare_token', 'cf-token')
    db.save_bmc_endpoint('c2', 'pve9', 'bmc', 'admin', 'bmcpw')
    db.save_node_credential('c2', 'pve9', 'nodepw', 'root')
    db.save_qnetd_host('q2', {'name': 'w2', 'kind': 'ssh', 'address': '192.0.2.51',
                              'ssh_host': '192.0.2.51', 'ssh_user': 'root'}, password='p', ssh_key='k')
    assert db.rotate_encryption_key().get('success') is True
    assert db.get_cluster('c2')['pass'] == 'pw'
    assert db.get_user('bob')['totp_secret'] == 'JBSWY3DPEHPK3PXP'
    assert _fernet_left(db) == []


def test_encrypt_fails_closed_without_the_aes_key(db):
    db.aesgcm = None
    with pytest.raises(RuntimeError, match='AES-256-GCM'):
        db._encrypt('secret')
    with pytest.raises(RuntimeError):
        db.save_cluster('c1', {'name': 'c1', 'host': 'h', 'user': 'root@pam', 'pass': 'pw'})
    assert db.conn.execute("SELECT COUNT(*) FROM clusters WHERE id = 'c1'").fetchone()[0] == 0


def test_encrypt_raises_when_aes_fails(db, monkeypatch):
    class Broken:
        def encrypt(self, *a):
            raise ValueError('broken')
    monkeypatch.setattr(db, 'aesgcm', Broken())
    with pytest.raises(RuntimeError, match='AES-256-GCM encryption failed'):
        db._encrypt('secret')


def test_a_fresh_value_is_aes_256_gcm(db):
    v = db._encrypt('x')
    assert v.startswith('aes256:') and db._decrypt(v) == 'x'


# --- key rotation ------------------------------------------------------------------------------------

def test_a_rotation_after_the_reseal_keeps_every_value(legacy):
    legacy.reseal_legacy_values()

    res = legacy.rotate_encryption_key()

    assert res.get('success') is True and res['errors'] == [], res
    assert res['legacy_resealed'] == 0
    assert _everything(legacy) == EXPECTED
    db = _reopen()
    assert _everything(db) == EXPECTED


def test_a_rotation_takes_what_is_still_on_fernet_along(legacy):
    """A rotation never touched a Fernet value; now it seals them first and rotates them
    with the rest, so none is left on the old cipher."""
    res = legacy.rotate_encryption_key()

    assert res.get('success') is True and res['errors'] == [], res
    assert res['legacy_resealed'] == 26
    assert _fernet_left(legacy) == []
    assert _everything(legacy) == EXPECTED
    assert _everything(_reopen()) == EXPECTED


# --- the legacy files ------------------------------------------------------------------------------

LEGACY_FILES = {
    'clusters.enc': {'old1': {'name': 'old1', 'host': '10.0.0.1', 'user': 'root@pam', 'pass': 'legacy-pw'}},
    'users.enc': {'olduser': {'password_salt': 'argon2', 'password_hash': 'h', 'role': 'admin'}},
    'users.enc.migrated': {'olderuser': {'password_salt': 'argon2', 'password_hash': 'h', 'role': 'viewer'}},
    'sessions.enc': {'tok': {'user': 'olduser', 'created': '2025-01-01', 'expires': '2025-01-02'}},
    'audit.log.enc': [{'timestamp': '2025-01-01T00:00:00', 'user': 'olduser', 'action': 'x', 'details': 'y'}],
}


@pytest.fixture
def files(db, monkeypatch):
    """The legacy files, sealed with Fernet under the master key as the old versions did, in
    the directory of the database; the readers pointed at them."""
    from pegaprox.core import config as cfgmod
    from pegaprox.utils import audit as auditmod
    d = dbmod.CONFIG_DIR
    for name in ('CONFIG_FILE_ENCRYPTED', 'USERS_FILE_ENCRYPTED', 'SESSIONS_FILE_ENCRYPTED',
                 'AUDIT_LOG_FILE_ENCRYPTED'):
        monkeypatch.setattr(dbmod, name, os.path.join(d, os.path.basename(getattr(dbmod, name))))
    monkeypatch.setattr(cfgmod, 'CONFIG_FILE_ENCRYPTED', dbmod.CONFIG_FILE_ENCRYPTED)
    monkeypatch.setattr(auditmod, 'AUDIT_LOG_FILE_ENCRYPTED', dbmod.AUDIT_LOG_FILE_ENCRYPTED)
    f = cfgmod.get_fernet()
    paths = {}
    for name, data in LEGACY_FILES.items():
        p = os.path.join(d, name)
        with open(p, 'wb') as fh:
            fh.write(f.encrypt(json.dumps(data).encode()))
        os.chmod(p, 0o600)
        paths[name] = p
    pq_at_rest._FILE_STATES.clear()
    return paths


def _read(p):
    with open(p, 'rb') as fh:
        return fh.read()


def _new_files(p):
    """The new files a reseal leaves beside `p`, whatever their name."""
    return sorted(n for n in os.listdir(os.path.dirname(p)) if n.endswith('.pq-new'))


def test_each_legacy_file_is_sealed_again_and_reads_as_before(db, files):
    assert pq_at_rest.at_rest_status(db)['files']['legacy_left'] == 5

    got = pq_at_rest.reseal_legacy_files(db._legacy_sealed_files(), (db.fernet,))

    assert sorted(os.path.basename(p) for p in got['resealed']) == sorted(LEGACY_FILES)
    assert got['undecryptable'] == [] and got['left'] == []
    for name, p in files.items():
        blob = _read(p)
        assert blob.startswith(pq_at_rest.FILE_MAGIC), name
        assert json.loads(pq_at_rest.open_legacy_file(p)) == LEGACY_FILES[name]
        assert os.stat(p).st_mode & 0o777 == 0o600
        assert _new_files(p) == []
        # nothing of the plaintext in the file
        assert b'olduser' not in blob and b'legacy-pw' not in blob
    st = pq_at_rest.at_rest_status(db)['files']
    assert (st['legacy_left'], st['undecryptable'], st['post_quantum']) == (0, 0, True)


def test_the_readers_take_the_new_seal(db, files):
    pq_at_rest.reseal_legacy_files(db._legacy_sealed_files(), (db.fernet,))
    from pegaprox.core import config as cfgmod
    from pegaprox.utils import audit as auditmod

    assert db._read_legacy_users() == LEGACY_FILES['users.enc']
    assert cfgmod._load_config_legacy() == LEGACY_FILES['clusters.enc']
    assert auditmod._load_audit_log_legacy() == 1
    assert db._migrate_clusters() is True
    assert db.get_cluster('old1')['pass'] == 'legacy-pw'
    assert db._migrate_sessions() is True
    assert db._migrate_audit_log() is True


def test_the_start_seals_the_files_again_and_imports_them(db, files):
    db2 = _reopen()

    for name, p in files.items():
        if name == 'users.enc':
            # imported into an empty users table and moved aside, sealed there
            assert not os.path.exists(p)
            continue
        assert _read(p).startswith(pq_at_rest.FILE_MAGIC), name
    assert json.loads(pq_at_rest.open_legacy_file(files['users.enc.migrated'])) == LEGACY_FILES['users.enc']
    assert db2.get_cluster('old1')['pass'] == 'legacy-pw'


def test_a_second_file_run_changes_nothing(db, files):
    pq_at_rest.reseal_legacy_files(db._legacy_sealed_files(), (db.fernet,))
    before = {n: _read(p) for n, p in files.items()}

    got = pq_at_rest.reseal_legacy_files(db._legacy_sealed_files(), (db.fernet,))

    assert got == {'resealed': [], 'undecryptable': [], 'left': []}
    assert {n: _read(p) for n, p in files.items()} == before


def test_a_file_no_key_opens_stays_as_it_is(db, files):
    foreign = Fernet(Fernet.generate_key()).encrypt(b'{"x": 1}')
    with open(files['sessions.enc'], 'wb') as fh:
        fh.write(foreign)

    got = pq_at_rest.reseal_legacy_files(db._legacy_sealed_files(), (db.fernet,))

    assert [os.path.basename(p) for p in got['undecryptable']] == ['sessions.enc']
    assert _read(files['sessions.enc']) == foreign
    st = pq_at_rest.at_rest_status(db)['files']
    assert (st['legacy_left'], st['undecryptable'], st['reason_code']) == (0, 1, 'undecryptable')


def test_a_failed_write_leaves_the_old_file(db, files, monkeypatch):
    before = _read(files['clusters.enc'])

    def no_rename(src, dst):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(pq_at_rest.os, 'replace', no_rename)
    got = pq_at_rest.reseal_legacy_files([files['clusters.enc']], (db.fernet,))

    assert got['left'] == [files['clusters.enc']]
    assert _read(files['clusters.enc']) == before
    assert _new_files(files['clusters.enc']) == []


def test_a_new_file_that_does_not_read_back_is_not_renamed(db, files, monkeypatch):
    before = _read(files['audit.log.enc'])
    real = pq_at_rest.open_file_bytes
    monkeypatch.setattr(pq_at_rest, 'open_file_bytes',
                        lambda blob, fernets=(): b'other' if blob.startswith(pq_at_rest.FILE_MAGIC) else real(blob, fernets))

    got = pq_at_rest.reseal_legacy_files([files['audit.log.enc']], (db.fernet,))

    assert got['left'] == [files['audit.log.enc']]
    assert _read(files['audit.log.enc']) == before


def test_the_file_key_is_not_the_master_key_itself(db):
    """The master key is SQLCipher's key as it is; the files get one derived from it."""
    mk = keystore.peek_master_key()
    assert pq_at_rest._file_key(mk) != mk.key_raw and len(pq_at_rest._file_key(mk)) == 32
    sealed = pq_at_rest.seal_file_bytes(b'x')
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    body = sealed[len(pq_at_rest.FILE_MAGIC):]
    with pytest.raises(Exception):
        AESGCM(mk.key_raw).decrypt(body[:12], body[12:], pq_at_rest.FILE_MAGIC)


# --- HA: a standby holds the active's rows ----------------------------------------------------

@pytest.fixture
def standby(tmp_path, monkeypatch):
    from pegaprox.core import ha
    monkeypatch.setattr(ha, 'STATE_FILE', str(tmp_path / 'ha_state.json'))
    monkeypatch.setattr(ha, 'AES_KEY_FILE', str(tmp_path / 'aes256.key'))

    def be(role):
        with open(ha.STATE_FILE, 'w', encoding='utf-8') as fh:
            json.dump({'role': role, 'instance_id': 'b' * 32, 'epoch': 3}, fh)
        ha.reset_for_tests()
        return ha.role()
    yield be
    ha.reset_for_tests()


def test_a_standby_counts_the_shared_rows_writes_none_and_still_reads_them(legacy, standby):
    assert standby('standby') == 'standby'
    token = _col(legacy, 'users', 'totp_secret_encrypted', 'username', 'alice')

    db = _reopen()

    # the shared tables are the active's: untouched, and they read as before
    assert _col(db, 'users', 'totp_secret_encrypted', 'username', 'alice') == token
    assert _everything(db) == EXPECTED
    # a table of its own is sealed again, and the settings of its own host (acme_*), which
    # the sync never replaces
    assert db.conn.execute('SELECT secret_encrypted FROM later_vault').fetchone()[0].startswith('aes256:')
    for key in ('acme_dns_rfc2136_secret', 'acme_dns_cloudflare_token'):
        assert json.loads(_setting_raw(db, key)).startswith('aes256:'), key
    fields = pq_at_rest.at_rest_status(db)['fields']
    assert fields['reason_code'] == 'legacy_left_standby'
    assert fields['legacy_left'] == 23 and fields['reason_args']['standby'] is True


def test_once_it_leads_the_next_start_seals_them(legacy, standby):
    standby('standby')
    _reopen()
    standby('standalone')

    db = _reopen()

    assert _fernet_left(db) == []
    assert _everything(db) == EXPECTED


def test_the_snapshot_reseals_a_token_under_the_master_key(db):
    """ha._reseal_legacy goes through the db's reader, which tries the master key as well."""
    from pegaprox.core import ha
    mk = keystore.load_master_key()
    token = Fernet(mk.key_b64).encrypt(b'moved-key-secret').decode()
    stuck = []

    out = ha._reseal_legacy(db, token, 'clusters.pass_encrypted', stuck)

    assert stuck == [] and out.startswith('aes256:') and db._decrypt(out) == 'moved-key-secret'
    assert ha._reseal_legacy(db, 'gAAAAAnope', 'x', stuck) == 'gAAAAAnope' and stuck == ['x']


# --- the status ------------------------------------------------------------------------------------

def test_the_status_has_its_four_parts(db):
    st = pq_at_rest.at_rest_status(db)

    assert set(st) == {'post_quantum', 'database', 'fields', 'key', 'files'}
    assert set(st['database']) >= {'engine', 'cipher', 'post_quantum', 'reason', 'reason_code', 'reason_args'}
    assert st['fields']['cipher'] == 'AES-256-GCM'
    assert (st['fields']['legacy_left'], st['fields']['undecryptable']) == (0, 0)
    assert st['key']['post_quantum'] is True and st['key']['bits'] == 256 and st['key']['field_key_bits'] == 256
    assert st['key']['reason_code'] == 'symmetric_256' and isinstance(st['key']['tier'], int)
    assert st['files'] == dict(st['files'], legacy_left=0, undecryptable=0, post_quantum=True)
    for part in ('database', 'fields', 'key', 'files'):
        assert {'post_quantum', 'reason', 'reason_code', 'reason_args'} <= set(st[part]), part
    json.dumps(st)


def test_the_count_needs_no_field_key_and_writes_nothing(legacy):
    raw = _setting_raw(legacy, VAPID)
    legacy.aesgcm = None

    st = pq_at_rest.at_rest_status(legacy)

    assert st['fields']['reason_code'] == 'no_field_key' and st['fields']['legacy_left'] == 26
    assert st['post_quantum'] is False
    assert _setting_raw(legacy, VAPID) == raw


@pytest.mark.skipif(dbcrypto.BACKEND != 'sqlcipher', reason='needs sqlcipher3')
def test_with_sqlcipher_the_database_is_post_quantum_grade(db):
    st = pq_at_rest.at_rest_status(db)

    assert st['database']['engine'] == 'sqlcipher' and st['database']['post_quantum'] is True
    assert st['database']['cipher'] == 'AES-256-CBC + HMAC-SHA512 (SQLCipher 4)'
    assert st['post_quantum'] is True


def _plain_db(path):
    c = sqlite3.connect(path)
    c.execute('CREATE TABLE t (a)')
    c.commit()
    c.close()


@pytest.mark.parametrize('backend,error,env,failed,code', [
    ('sqlite-plain', None, None, False, 'sqlcipher_missing'),
    ('sqlite-plain', 'ImportError: wrong ELF class: ELFCLASS32', None, False, 'sqlcipher_does_not_load'),
    ('sqlcipher', None, '1', False, 'opt_out'),
    ('sqlcipher', None, None, True, 'conversion_failed'),
    ('sqlcipher', None, None, False, 'not_converted'),
])
def test_a_plain_database_is_the_gap(tmp_path, monkeypatch, backend, error, env, failed, code):
    path = str(tmp_path / 'pegaprox.db')
    _plain_db(path)
    monkeypatch.setattr(dbcrypto, 'BACKEND', backend)
    monkeypatch.setattr(dbcrypto, 'SQLCIPHER_ERROR', error)
    monkeypatch.setattr(dbcrypto, '_CONVERSION_FAILED', {path} if failed else set())
    if env:
        monkeypatch.setenv('PEGAPROX_DISABLE_AUTO_ENCRYPT', env)
    else:
        monkeypatch.delenv('PEGAPROX_DISABLE_AUTO_ENCRYPT', raising=False)

    st = dbcrypto.at_rest_state(path)

    assert (st['engine'], st['cipher'], st['post_quantum'], st['reason_code']) == ('sqlite', None, False, code)
    assert st['files'] == {'pegaprox.db': 'plain', 'syslog.db': 'missing'}
    assert st['reason']


def test_a_plain_syslog_beside_an_encrypted_database_counts(tmp_path, monkeypatch):
    (tmp_path / 'pegaprox.db').write_bytes(os.urandom(4096))
    _plain_db(str(tmp_path / 'syslog.db'))
    monkeypatch.setattr(dbcrypto, 'BACKEND', 'sqlcipher')
    monkeypatch.delenv('PEGAPROX_DISABLE_AUTO_ENCRYPT', raising=False)

    st = dbcrypto.at_rest_state(str(tmp_path / 'pegaprox.db'))

    assert st['engine'] == 'sqlcipher' and st['post_quantum'] is False
    assert st['reason_code'] == 'not_converted' and st['reason_args']['files'] == ['syslog.db']


def test_the_settings_carry_it_for_an_admin(api, db, seed):
    r = api.as_user(seed.user('root', role='admin')).get('/api/settings/server')

    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    st = r.get_json()['at_rest']
    assert set(st) == {'post_quantum', 'database', 'fields', 'key', 'files'}
    assert st['fields']['cipher'] == 'AES-256-GCM'
    assert 'key_exchange' in r.get_json()


def test_the_settings_are_admin_only(api, db, seed):
    r = api.as_user(seed.user('eve', role='viewer')).get('/api/settings/server')
    assert r.status_code == 403
    assert 'at_rest' not in (r.get_json() or {})


def test_a_failing_check_says_so_and_names_no_detail(api, db, seed, monkeypatch, caplog):
    def boom(db=None):
        raise RuntimeError('/secret/path/in/the/message')
    monkeypatch.setattr(pq_at_rest, 'at_rest_status', boom)

    r = api.as_user(seed.user('root', role='admin')).get('/api/settings/server')

    assert r.status_code == 200
    assert r.get_json()['at_rest'] == {'error': 'The check failed, the PegaProx log has the reason'}
    assert '/secret/path' not in r.get_data(as_text=True)


# --- the plain-SQLite warning -------------------------------------------------------------------------

@pytest.fixture
def no_sqlcipher(monkeypatch):
    monkeypatch.setattr(dbcrypto, 'BACKEND', 'sqlite-plain')
    monkeypatch.setattr(dbcrypto, 'SQLCIPHER_ERROR', None)
    monkeypatch.setattr(dbcrypto, '_PLAIN_SAID', False)
    monkeypatch.setattr(dbcrypto, '_AUTO_MIG_DONE', set())
    monkeypatch.delenv('PEGAPROX_DISABLE_AUTO_ENCRYPT', raising=False)


def _said(caplog):
    return [r for r in caplog.records if r.name == 'pegaprox.core.dbcrypto' and '[SECURITY]' in r.getMessage()]


def test_without_sqlcipher_the_start_warns_once_and_goes_on(tmp_path, no_sqlcipher, caplog):
    main, syslog = str(tmp_path / 'pegaprox.db'), str(tmp_path / 'syslog.db')
    _plain_db(main)
    caplog.set_level(logging.INFO, logger='pegaprox.core.dbcrypto')

    assert dbcrypto.ensure_db_encrypted(main) == {'action': 'no-backend', 'reason': 'sqlcipher3 not installed'}
    assert dbcrypto.ensure_db_encrypted(syslog)['action'] == 'no-backend'

    said = _said(caplog)
    assert [r.levelname for r in said] == ['WARNING']
    text = said[0].getMessage()
    assert 'is plain SQLite, not encrypted as a whole' in text and 'sqlcipher3 is not installed' in text
    assert 'AES-256-GCM' in text and 'docs/SECURITY.md' in text


def test_a_package_that_does_not_load_is_named_in_it(tmp_path, no_sqlcipher, monkeypatch, caplog):
    monkeypatch.setattr(dbcrypto, 'SQLCIPHER_ERROR', 'ImportError: wrong ELF class: ELFCLASS32')
    main = str(tmp_path / 'pegaprox.db')
    _plain_db(main)
    caplog.set_level(logging.INFO, logger='pegaprox.core.dbcrypto')

    dbcrypto.ensure_db_encrypted(main)

    said = _said(caplog)
    assert len(said) == 1 and 'wrong ELF class' in said[0].getMessage()


def test_an_encrypted_database_never_goes_back_to_plain(tmp_path, no_sqlcipher, caplog):
    main = tmp_path / 'pegaprox.db'
    main.write_bytes(os.urandom(4096))
    caplog.set_level(logging.INFO, logger='pegaprox.core.dbcrypto')

    with pytest.raises(RuntimeError, match='Refusing to start'):
        dbcrypto.ensure_db_encrypted(str(main))
    assert main.stat().st_size == 4096


def test_with_sqlcipher_there_is_no_such_warning(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(dbcrypto, 'BACKEND', 'sqlcipher')
    monkeypatch.setattr(dbcrypto, '_PLAIN_SAID', False)
    monkeypatch.setattr(dbcrypto, '_AUTO_MIG_DONE', set())
    caplog.set_level(logging.INFO, logger='pegaprox.core.dbcrypto')

    dbcrypto.ensure_db_encrypted(str(tmp_path / 'pegaprox.db'))   # missing: a new one is keyed

    assert _said(caplog) == []


@pytest.mark.parametrize('system,machine,names_build', [
    ('Linux', 'armv7l', True), ('Linux', 'armv6l', True), ('Linux', 'riscv64', True),
    ('Linux', 'x86_64', False), ('Linux', 'aarch64', False), ('Darwin', 'arm64', False),
    ('Windows', 'AMD64', False),
])
def test_the_warning_names_the_fix_this_machine_has(tmp_path, no_sqlcipher, monkeypatch,
                                                    system, machine, names_build):
    """requirements.txt has no SQLCipher line for 32-bit ARM: the warning sent an admin there
    to look for a package that does not exist."""
    monkeypatch.setattr(dbcrypto.platform, 'system', lambda: system)
    monkeypatch.setattr(dbcrypto.platform, 'machine', lambda: machine)

    text = dbcrypto.plain_warning(str(tmp_path / 'pegaprox.db'))

    assert ('packaging/sqlcipher3/install.sh' in text) is names_build
    assert ('package of requirements.txt' in text) is not names_build
    assert machine in text and 'docs/SECURITY.md' in text and 'restart' in text


# --- fix round: plaintext from before field encryption ---------------------------------------------

@pytest.fixture
def cleartext(db):
    """What a version before field encryption left: the secret itself in the column, beside
    a federation mirror's wrapped one and a column that never held plaintext."""
    db.save_cluster('c1', {'name': 'c1', 'host': 'h', 'user': 'root@pam', 'pass': 'x', 'ssh_key': 'k'})
    db.save_cluster('m1', {'name': 'm1', 'host': 'h2', 'user': 'root@pam', 'pass': 'y'})
    db.save_user('alice', {'password_salt': 'argon2', 'password_hash': 'h', 'role': 'admin', 'enabled': True})
    c = db.conn
    c.execute("UPDATE clusters SET pass_encrypted = 'clear-cluster-pw', "
              "ssh_key_encrypted = '-----BEGIN OPENSSH PRIVATE KEY-----' WHERE id = 'c1'")
    c.execute("UPDATE clusters SET pass_encrypted = 'fedk1:wrapped-elsewhere' WHERE id = 'm1'")
    c.execute("UPDATE users SET totp_secret_encrypted = 'JBSWY3DPEHPK3PXP' WHERE username = 'alice'")
    c.execute("INSERT INTO pbs_servers (id, name, host, port, user, pass_encrypted) "
              "VALUES ('p1', 'pbs', 'h', 8007, 'root@pam', 'not-a-pre-encryption-column')")
    c.commit()
    return db


def test_plaintext_from_before_field_encryption_is_sealed_and_reads_as_before(cleartext):
    db = cleartext
    st = pq_at_rest.at_rest_status(db)['fields']
    assert (st['plaintext_left'], st['reason_code'], st['post_quantum']) == (3, 'plaintext_left', False)
    assert st['reason_args']['plaintext_in'] == ['clusters.pass_encrypted', 'clusters.ssh_key_encrypted',
                                                 'users.totp_secret_encrypted']

    got = db.reseal_legacy_values()

    assert (got['resealed'], got['sealed_plain'], got['plaintext_left']) == (3, 3, 0), got
    for col in ('pass_encrypted', 'ssh_key_encrypted'):
        assert _col(db, 'clusters', col, 'id', 'c1').startswith('aes256:'), col
    assert _col(db, 'users', 'totp_secret_encrypted', 'username', 'alice').startswith('aes256:')
    cl = db.get_cluster('c1')
    assert (cl['pass'], cl['ssh_key']) == ('clear-cluster-pw', '-----BEGIN OPENSSH PRIVATE KEY-----')
    assert db.get_user('alice')['totp_secret'] == 'JBSWY3DPEHPK3PXP'
    # the mirror's credential and a column that never held plaintext stay as they are
    assert _col(db, 'clusters', 'pass_encrypted', 'id', 'm1') == 'fedk1:wrapped-elsewhere'
    assert _col(db, 'pbs_servers', 'pass_encrypted', 'id', 'p1') == 'not-a-pre-encryption-column'
    st = pq_at_rest.at_rest_status(db)['fields']
    assert (st['plaintext_left'], st['post_quantum']) == (0, True)
    # and a second run only looks
    assert db.reseal_legacy_values()['resealed'] == 0


def test_the_start_seals_plaintext_too(cleartext):
    db = _reopen()

    assert _col(db, 'clusters', 'pass_encrypted', 'id', 'c1').startswith('aes256:')
    assert db.get_cluster('c1')['pass'] == 'clear-cluster-pw'


def test_a_plaintext_value_that_does_not_read_back_stays(cleartext, monkeypatch):
    real = cleartext._decrypt
    monkeypatch.setattr(cleartext, '_decrypt', lambda v: 'garbage' if str(v).startswith('aes256:') else real(v))

    got = cleartext.reseal_legacy_values()

    assert (got['resealed'], got['plaintext_left']) == (0, 3)
    assert _col(cleartext, 'clusters', 'pass_encrypted', 'id', 'c1') == 'clear-cluster-pw'


def test_a_standby_counts_plaintext_and_writes_none(cleartext, standby):
    standby('standby')

    db = _reopen()

    assert _col(db, 'clusters', 'pass_encrypted', 'id', 'c1') == 'clear-cluster-pw'
    st = pq_at_rest.at_rest_status(db)['fields']
    assert st['plaintext_left'] == 3 and st['reason_code'] == 'plaintext_left'
    assert 'next sync' in st['reason']


def test_migrate_all_seals_plaintext_again(api, cleartext, seed):
    """The route sealed plaintext before the branch, through _needs_reencrypt."""
    admin = api.as_user(seed.user('root', role='admin'))
    assert admin.get('/api/pegaprox/security/status').get_json()['migration']['clusters_pending'] == 1

    r = admin.post('/api/pegaprox/security/migrate-all', json={})

    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    assert r.get_json()['results']['clusters_migrated'] == 1
    assert _col(cleartext, 'clusters', 'pass_encrypted', 'id', 'c1').startswith('aes256:')
    assert _col(cleartext, 'clusters', 'pass_encrypted', 'id', 'm1') == 'fedk1:wrapped-elsewhere'
    assert cleartext.get_cluster('c1')['pass'] == 'clear-cluster-pw'


# --- fix round: the new file of a reseal has a name of its own ---------------------------------------

def test_a_new_file_of_another_process_is_left_alone(db, files):
    """The fixed name <path>.pq-new was opened with O_TRUNC: two processes cut each other's."""
    p = files['clusters.enc']
    theirs = p + '.pq-new'
    with open(theirs, 'wb') as fh:
        fh.write(b'another process, halfway')

    got = pq_at_rest.reseal_legacy_files([p], (db.fernet,))

    assert got['resealed'] == [p]
    assert _read(theirs) == b'another process, halfway'
    assert json.loads(pq_at_rest.open_legacy_file(p)) == LEGACY_FILES['clusters.enc']
    assert _new_files(p) == ['clusters.enc.pq-new']


def test_two_processes_sealing_one_file_at_once_both_get_through(db, files, monkeypatch):
    """The other process runs whole between this one's read back and its rename. With one
    shared name it truncated and renamed this one's file away, and this rename failed."""
    p = files['clusters.enc']
    real = os.replace
    other = {}

    def replace(src, dst):
        if not other:
            other['busy'] = True
            other['got'] = pq_at_rest.reseal_legacy_files([p], (db.fernet,))
        return real(src, dst)
    monkeypatch.setattr(pq_at_rest.os, 'replace', replace)

    got = pq_at_rest.reseal_legacy_files([p], (db.fernet,))

    assert got['resealed'] == [p] and other['got']['resealed'] == [p], (got, other)
    assert _read(p).startswith(pq_at_rest.FILE_MAGIC)
    assert json.loads(pq_at_rest.open_legacy_file(p)) == LEGACY_FILES['clusters.enc']
    assert _new_files(p) == []


# --- fix round: the open transaction, the lookalikes, the cached count, the key store error ---------

def test_an_open_transaction_is_said_in_the_log(legacy, caplog):
    caplog.set_level(logging.WARNING)
    legacy.reseal_legacy_values(write=False)
    assert not [r for r in caplog.records if 'transaction is open' in r.getMessage()]
    legacy.conn.execute("UPDATE clusters SET name = 'renamed' WHERE id = 'c1'")

    got = legacy.reseal_legacy_values()

    assert got['resealed'] == 0 and got['legacy_left'] == 26
    said = [r for r in caplog.records if 'transaction is open' in r.getMessage()]
    assert len(said) == 1 and said[0].levelname == 'WARNING'
    legacy.conn.rollback()


def test_a_string_that_only_starts_like_a_token_in_the_settings_is_not_counted(legacy):
    legacy.conn.execute('INSERT OR REPLACE INTO server_settings (key, value) VALUES (?, ?)',
                        ('login_banner', json.dumps('gAAAAA welcome to the lab')))
    legacy.conn.execute("INSERT OR REPLACE INTO pegaprox_kv (k, v) VALUES ('note', ?)",
                        (json.dumps({'id': 'gAAAAAAAAAAAAAAAA'}),))
    legacy.conn.commit()

    got = legacy.reseal_legacy_values()

    assert got['undecryptable'] == 0 and got['resealed'] == 26, got
    assert json.loads(_setting_raw(legacy, 'login_banner')) == 'gAAAAA welcome to the lab'


def test_the_token_shape(db):
    assert db._fernet_shaped(_fernet_of(db, 'x'))
    assert db._fernet_shaped(_fernet_of(db, 'y' * 100))
    assert db._fernet_shaped(Fernet(Fernet.generate_key()).encrypt(b'x').decode())
    token = _fernet_of(db, 'x')
    for v in ('gAAAAA', 'gAAAAAnot-a-token-at-all', 'gAAAAA welcome', token[:-4], token + 'AAAA', token + '!'):
        assert not db._fernet_shaped(v), v


def test_the_status_counts_at_most_every_30_s(legacy, monkeypatch):
    calls = []
    real = legacy.reseal_legacy_values

    def counted(write=True):
        if not write:
            calls.append(1)
        return real(write)
    monkeypatch.setattr(legacy, 'reseal_legacy_values', counted)
    now = [1000.0]

    class Clock:
        """time for core/db.py alone, its monotonic clock held"""
        def __getattr__(self, name):
            return getattr(real_time, name)

        def monotonic(self):
            return now[0]
    real_time = dbmod.time
    monkeypatch.setattr(dbmod, 'time', Clock())

    assert pq_at_rest.at_rest_status(legacy)['fields']['legacy_left'] == 26
    pq_at_rest.at_rest_status(legacy)
    assert len(calls) == 1
    now[0] += 31
    pq_at_rest.at_rest_status(legacy)
    assert len(calls) == 2
    # a reseal that writes drops it
    legacy.reseal_legacy_values()
    assert pq_at_rest.at_rest_status(legacy)['fields']['legacy_left'] == 0
    assert len(calls) == 3


def test_a_key_store_error_stays_in_the_log(monkeypatch, caplog):
    def refused(*a, **kw):
        raise RuntimeError('/etc/pegaprox/secret.key has mode 0644')
    monkeypatch.setattr(keystore, 'peek_master_key', refused)
    caplog.set_level(logging.WARNING, logger='pegaprox.core.keystore')

    st = keystore.at_rest_key_status()

    assert st['reason_code'] == 'key_error' and st['post_quantum'] is None
    assert '/etc/pegaprox' not in json.dumps(st)
    assert any('/etc/pegaprox/secret.key has mode 0644' in r.getMessage() for r in caplog.records)


# --- review round: what the status counted as sealed without having seen it ------------------

def _raw_setting(db, key, raw):
    db.conn.execute('INSERT OR REPLACE INTO server_settings (key, value) VALUES (?, ?)', (key, raw))
    db.conn.commit()


@pytest.fixture
def clear_settings(db):
    """Secrets among the settings as a version before their sealing left them: JSON-encoded,
    and a bare string as _migrate_server_settings copies one from server_settings.json."""
    _raw_setting(db, 'smtp_password', json.dumps('mail-pw'))
    _raw_setting(db, 'ldap_bind_password', 'ldap-pw')
    _raw_setting(db, 'oidc_client_secret', json.dumps('********'))
    _raw_setting(db, 'acme_dns_cloudflare_token', json.dumps(''))
    _raw_setting(db, 'smtp_host', json.dumps('mail.example.org'))
    return db


def test_a_secret_setting_left_in_the_clear_is_sealed_and_reads_as_before(clear_settings):
    db = clear_settings
    st = pq_at_rest.at_rest_status(db)['fields']
    assert (st['plaintext_left'], st['post_quantum']) == (2, False)
    assert st['reason_args']['plaintext_in'] == ['server_settings.ldap_bind_password',
                                                 'server_settings.smtp_password']

    got = db.reseal_legacy_values()

    assert (got['sealed_plain'], got['plaintext_left']) == (2, 0), got
    for key, plain in (('smtp_password', 'mail-pw'), ('ldap_bind_password', 'ldap-pw')):
        assert json.loads(_setting_raw(db, key)).startswith('aes256:'), key
        # what its readers do with it (utils/email.py, utils/ldap.py): _decrypt of the setting
        assert db._decrypt(db.get_server_setting(key)) == plain, key
    # a mask, an empty value and a setting that is no secret stay as they are
    assert json.loads(_setting_raw(db, 'oidc_client_secret')) == '********'
    assert json.loads(_setting_raw(db, 'acme_dns_cloudflare_token')) == ''
    assert json.loads(_setting_raw(db, 'smtp_host')) == 'mail.example.org'
    st = pq_at_rest.at_rest_status(db)['fields']
    assert (st['plaintext_left'], st['post_quantum']) == (0, True)
    assert db.reseal_legacy_values()['resealed'] == 0


def test_the_start_seals_a_clear_secret_setting(clear_settings):
    db = _reopen()

    assert json.loads(_setting_raw(db, 'smtp_password')).startswith('aes256:')
    assert db._decrypt(db.get_server_setting('smtp_password')) == 'mail-pw'


def test_a_standby_counts_a_clear_secret_setting_and_writes_none(clear_settings, standby):
    standby('standby')

    got = clear_settings.reseal_legacy_values()

    assert (got['sealed_plain'], got['plaintext_left'], got['standby']) == (0, 2, True)
    assert json.loads(_setting_raw(clear_settings, 'smtp_password')) == 'mail-pw'


def test_a_standby_seals_the_settings_of_its_own_host_and_leaves_the_actives(clear_settings, standby):
    """The acme_* settings describe the host (ha.LOCAL_SETTING_PREFIXES): the sync keeps a
    standby's own and never brings the active's, so a standby that left them as they are
    kept them in the clear for good. It seals those itself; the replicated ones stay the
    active's, counted."""
    db = clear_settings
    _raw_setting(db, 'acme_dns_cloudflare_token', json.dumps('cf-token'))
    _raw_setting(db, 'acme_dns_rfc2136_secret', json.dumps(db.fernet.encrypt(b'tsig-secret').decode()))
    _raw_setting(db, 'oidc_client_secret', json.dumps(db.fernet.encrypt(b'oidc-secret').decode()))
    standby('standby')

    got = db.reseal_legacy_values()

    for key, plain in (('acme_dns_cloudflare_token', 'cf-token'), ('acme_dns_rfc2136_secret', 'tsig-secret')):
        assert json.loads(_setting_raw(db, key)).startswith('aes256:'), key
        assert db._decrypt(db.get_server_setting(key)) == plain
        assert not any(got['where'].get(f'server_settings.{key}', {}).values()), got['where']
    # the active's rows: as they were, and counted
    assert json.loads(_setting_raw(db, 'smtp_password')) == 'mail-pw'
    assert json.loads(_setting_raw(db, 'oidc_client_secret')).startswith('gAAAA')
    assert got['where']['server_settings.smtp_password']['plaintext_left'] == 1
    assert got['where']['server_settings.oidc_client_secret']['legacy_left'] == 1
    assert got['standby'] is True


def test_a_place_that_cannot_be_read_is_not_counted_as_sealed(db, monkeypatch):
    real = db._sealed_columns
    monkeypatch.setattr(db, '_sealed_columns', lambda cur: list(real(cur)) + [('ghost', 'x_encrypted')])

    got = db.reseal_legacy_values(write=False)

    assert got['unread'] == 1 and got['where']['ghost.x_encrypted']['unread'] == 1
    st = pq_at_rest.fields_status(got)
    assert (st['reason_code'], st['post_quantum'], st['unread']) == ('unread', False, 1)
    assert st['reason_args']['unread_in'] == ['ghost.x_encrypted']
    assert 'ghost.x_encrypted' in st['reason']


def test_the_file_state_follows_another_master_key(db, files, monkeypatch):
    p = files['clusters.enc']
    pq_at_rest.reseal_legacy_files([p], (db.fernet,))
    assert pq_at_rest._file_state(p, (db.fernet,)) == 'sealed'
    other = keystore.MasterKey.__new__(keystore.MasterKey)
    raw = os.urandom(32)
    import base64
    object.__setattr__(other, 'key_raw', raw)
    object.__setattr__(other, 'key_b64', base64.urlsafe_b64encode(raw))
    monkeypatch.setattr(pq_at_rest, '_master', lambda: other)

    # the file did not change, the key that opens it did: read again, not taken from before
    assert pq_at_rest._file_state(p, (db.fernet,)) == 'undecryptable'


def _another_master_key():
    import base64
    raw = os.urandom(32)
    other = keystore.MasterKey.__new__(keystore.MasterKey)
    object.__setattr__(other, 'key_raw', raw)
    object.__setattr__(other, 'key_b64', base64.urlsafe_b64encode(raw))
    return other


def test_the_old_readers_take_the_key_file_beside_another_master_key(db, files, monkeypatch):
    """config.py and audit.py read the legacy files with the key file's Fernet as db.py does
    (db.fernet), so a master key that moved to another tier does not leave a file sealed with
    the key file unread. The key moves for every reader of it, the key store included:
    get_fernet() resolves through load_master_key, and with only that patched in pq_at_rest a
    reader passing get_fernet() still opened the files with the key that had moved."""
    from pegaprox.core import config as cfgmod
    from pegaprox.utils import audit as auditmod
    for name in ('clusters.enc', 'audit.log.enc'):
        with open(files[name], 'wb') as fh:
            fh.write(db.fernet.encrypt(json.dumps(LEGACY_FILES[name]).encode()))
    other = _another_master_key()
    monkeypatch.setattr(keystore, 'load_master_key', lambda *a, **kw: other)
    monkeypatch.setattr(keystore, 'peek_master_key', lambda *a, **kw: other)
    pq_at_rest._FILE_STATES.clear()
    # the master key is not the key file's any more: what it seals the key file does not open
    from cryptography.fernet import InvalidToken
    with pytest.raises(InvalidToken):
        db.fernet.decrypt(cfgmod.get_fernet().encrypt(b'x'))
    assert pq_at_rest._master() is other

    assert cfgmod._load_config_legacy() == LEGACY_FILES['clusters.enc']
    assert auditmod._load_audit_log_legacy() == len(LEGACY_FILES['audit.log.enc'])


def test_the_key_file_is_read_and_never_made(monkeypatch, tmp_path):
    # without the db fixture: it restores KEY_FILE at its teardown, and this patch, undone
    # after it, put the path of a removed directory back for every test after it
    monkeypatch.setattr(dbmod, 'KEY_FILE', str(tmp_path / 'none' / '.pegaprox.key'))
    assert pq_at_rest.key_file_fernet() is None
    assert not os.path.exists(dbmod.KEY_FILE)


class _OnlyDecrypt:
    """A key as cryptography 51 hands it out: it decrypts, its bytes are not to be read."""
    def __init__(self, f):
        self._f = f

    def decrypt(self, token):
        return self._f.decrypt(token)


def test_keys_whose_bytes_cannot_be_read_are_told_by_the_object(db, files):
    """cryptography 51 keeps a Fernet's key in Rust, and a MultiFernet has none of its own: with
    b'' for each, every such key got one mark, and the state read with the key that opens the
    file was handed out for another that does not. They are told by the object now, and the
    same object (db.fernet at each status read) still finds its entry."""
    from cryptography.fernet import Fernet, MultiFernet
    p = files['clusters.enc']
    own = Fernet(Fernet.generate_key())
    with open(p, 'wb') as fh:
        fh.write(own.encrypt(b'{}'))
    pq_at_rest._FILE_STATES.clear()
    opens, other = _OnlyDecrypt(own), MultiFernet([Fernet(Fernet.generate_key())])

    assert pq_at_rest._file_state(p, (opens,)) == 'fernet'
    assert pq_at_rest._file_state(p, (other,)) == 'undecryptable'
    assert pq_at_rest._file_state(p, (opens,)) == 'fernet'
    assert len(pq_at_rest._FILE_STATES) == 2
    # keys whose bytes it reads are digested as before
    assert pq_at_rest._file_state(p, (own,)) == 'fernet'
    assert len(pq_at_rest._FILE_STATES) == 3
