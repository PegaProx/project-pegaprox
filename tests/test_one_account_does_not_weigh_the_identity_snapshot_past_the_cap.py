"""Federation: what one account weighs in the identity snapshot of its site is bounded.

A site sends all its users, API tokens and passkeys in one answer, and the site that pulls
it refuses an answer past MAX_SNAPSHOT_ANSWER whole. Two display names of 9 MB, or a few
passkeys with megabytes of transports, were enough: from then on no disable, deletion or
token revocation of any account of that site reached the other sites, and accounts
disabled at home stayed signed in there. The rows are bounded where the snapshot reads
them, whichever route or release wrote them.

MK Jan 2027
"""
import json

from pegaprox.core import federation
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _add_passkey, _add_token, _db_of, _defaults_out_of_the_config_dir, _fresh_budgets,
    _live_sessions, _paired_and_mapped, _pull, _row, _session_of, _set, _token_hash, _token_row,
    _token_works, at, identity_sides, sessions)

SMALL = federation.MAX_SNAPSHOT_ANSWER // 100


def _snapshot_size(side):
    with at(side):
        return len(json.dumps(federation.identity_snapshot_body()))


def test_two_display_names_of_megabytes_do_not_cost_the_site_its_sync(identity_sides, sessions):
    a, b = identity_sides
    _paired_and_mapped(a, b, 'olga', 'pad1', 'pad2')
    _session_of(b, 'olga', sessions)
    for name in ('pad1', 'pad2'):
        _set(a, name, display_name='A' * 9_000_000, email='e' * 9_000_000)
    _add_token(a, 'pgx_pad_1', 'pad1', name='n' * 9_000_000)
    _add_passkey(a, 'pad1', name='k' * 9_000_000)
    _set(a, 'olga', enabled=0)
    assert _snapshot_size(a) < SMALL
    report = _pull(b, a)
    assert not report.get('failed'), report
    assert _row(b, 'olga')['enabled'] == 0 and _live_sessions(sessions, 'olga') == []
    row = _row(b, 'pad1')
    assert row['enabled'] == 1
    assert (row['display_name'], row['email']) == ('A' * 256, 'e' * 256)
    assert _token_row(b, 'pgx_pad_1')['name'] == 'n' * 256 and _token_works(b, 'pgx_pad_1')
    # cut the same way at every read: the etag holds
    assert _pull(b, a).get('unchanged') is True


def test_a_value_too_heavy_to_cut_stays_home_and_its_row_travels_switched_off(identity_sides,
                                                                             sessions, caplog):
    a, b = identity_sides
    _paired_and_mapped(a, b, 'mia', 'otto')
    _add_token(a, 'pgx_otto_1', 'otto')
    _pull(b, a)
    _session_of(b, 'mia', sessions)
    assert _token_works(b, 'pgx_otto_1')
    heavy = json.dumps(['vm.view'] * 900_000)
    _set(a, 'mia', denied_permissions=heavy)
    _db_of(a).conn.execute('UPDATE api_tokens SET permissions = ?', (heavy,))
    _db_of(a).conn.commit()
    with caplog.at_level('WARNING'):
        assert _snapshot_size(a) < SMALL
    said = [r.getMessage() for r in caplog.records if 'too heavy' in r.getMessage()]
    assert len(said) == 2 and '"mia" (denied_permissions)' in said[0], said
    assert 'vm.view' not in ' '.join(said)
    report = _pull(b, a)
    assert not report.get('failed') and report['deleted'] == 0, report
    row = _row(b, 'mia')
    assert row['enabled'] == 0 and _live_sessions(sessions, 'mia') == []
    assert not _token_works(b, 'pgx_otto_1') and _row(b, 'otto')['enabled'] == 1
    # light enough again at home, and both work again
    _set(a, 'mia', denied_permissions='["vm.view"]')
    _db_of(a).conn.execute("UPDATE api_tokens SET permissions = '[]'")
    _db_of(a).conn.commit()
    _pull(b, a)
    assert _row(b, 'mia')['enabled'] == 1 and _token_works(b, 'pgx_otto_1')


def test_passkeys_too_many_or_too_heavy_do_not_cost_the_site_its_sync(identity_sides):
    a, b = identity_sides
    _paired_and_mapped(a, b, 'mia', 'vic')
    conn = _db_of(a).conn
    for n in range(federation.MAX_PASSKEYS_SENT + 40):
        _add_passkey(a, 'mia', cred=b'cred-%03d' % n)
    conn.execute("UPDATE webauthn_credentials SET transports = ? WHERE username = 'mia'",
                 ('A' * 60_000 + ',usb,nfc',))
    conn.execute('UPDATE webauthn_credentials SET public_key = ? WHERE credential_id = ?',
                 (b'p' * 9_000_000, b'cred-001'))
    _add_passkey(a, 'vic', cred=b'c' * federation.MAX_PASSKEY_VALUE)
    _add_passkey(a, 'vic', cred=b'vic-1')
    conn.commit()
    _set(a, 'vic', enabled=0)
    assert _snapshot_size(a) < SMALL
    report = _pull(b, a)
    assert not report.get('failed'), report
    held = {bytes(r['credential_id']): (r['transports'], bytes(r['public_key']))
            for r in _db_of(b).conn.execute(
                "SELECT credential_id, transports, public_key FROM webauthn_credentials "
                "WHERE username = 'mia'").fetchall()}
    assert len(held) == federation.MAX_PASSKEYS_SENT
    assert held[b'cred-000'] == ('usb,nfc', b'public-cred-000')
    assert held[b'cred-001'] == ('usb,nfc', b'')
    # a key whose id is past the bound names nothing and stays home; the owner's disable
    # arrives with the rest
    vic = [bytes(r['credential_id']) for r in _db_of(b).conn.execute(
        "SELECT credential_id FROM webauthn_credentials WHERE username = 'vic'").fetchall()]
    assert vic == [b'vic-1'] and _row(b, 'vic')['enabled'] == 0


def test_of_the_revoked_tokens_of_an_account_the_latest_travel(identity_sides):
    a, b = identity_sides
    _paired_and_mapped(a, b, 'rita')
    conn = _db_of(a).conn
    for n in range(60):
        _add_token(a, f'pgx_old_{n:03d}', 'rita', revoked=1)
        conn.execute('UPDATE api_tokens SET created_at = ? WHERE token_hash = ?',
                     (f'2026-01-01T00:{n:02d}:00', _token_hash(f'pgx_old_{n:03d}')))
    _add_token(a, 'pgx_live_1', 'rita')
    conn.commit()
    with at(a):
        rows = federation.identity_rows('api_tokens')
    revoked = [r for r in rows if r['revoked']]
    assert len(revoked) == federation.MAX_REVOKED_SENT
    latest = {_token_hash(f'pgx_old_{n:03d}') for n in range(60 - federation.MAX_REVOKED_SENT, 60)}
    assert {r['token_hash'] for r in revoked} == latest
    assert [r for r in rows if not r['revoked']]
    _pull(b, a)
    assert _token_works(b, 'pgx_live_1')
    assert _db_of(b).conn.execute(
        "SELECT COUNT(*) FROM api_tokens WHERE username = 'rita' AND revoked = 1"
    ).fetchone()[0] == federation.MAX_REVOKED_SENT


def test_every_permission_in_the_overrides_of_a_dozen_tenants_still_travels(identity_sides):
    """The other side of MAX_IDENTITY_VALUE: such a row is sent as it is."""
    from pegaprox.models.permissions import PERMISSIONS
    a, b = identity_sides
    _paired_and_mapped(a, b, 'mia')
    overrides = {f'tenant_{n:08d}': {'role': 'user', 'extra': sorted(PERMISSIONS), 'denied': []}
                 for n in range(12)}
    _set(a, 'mia', tenant_permissions=json.dumps(overrides))
    with at(a):
        [row] = [r for r in federation.identity_rows('users') if r['username'] == 'mia']
    assert row['enabled'] == 1 and json.loads(row['tenant_permissions']) == overrides
