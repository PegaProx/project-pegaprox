"""Two settings routes that change something outside the settings form, and what the
settings form tells when the key exchange check breaks.

The SMTP test sends mail with the stored login to an address the caller picks, and the
removal of the login background deletes files: both went by without an audit row. The
key exchange panel got the exception text of the check, which can quote a line of the
OpenSSL configuration; it gets a fixed sentence now and the reason stays in the log.

MK Dec 2026
"""
import pytest


def _rows(action):
    from pegaprox.core.db import get_db
    return [dict(r) for r in get_db().conn.cursor().execute(
        'SELECT user, details, ip_address FROM audit_log WHERE action = ?', (action,)).fetchall()]


@pytest.fixture
def admin(api, seed):
    seed.db.save_server_settings({'smtp_enabled': True, 'smtp_host': 'mail.corp.example', 'smtp_port': 587,
                                  'smtp_user': 'alerts', 'smtp_from_email': 'pp@corp.example',
                                  'smtp_password': seed.db._encrypt('smtp-pw-1')})
    return api.as_user(seed.user('root', role='admin'))


@pytest.mark.parametrize('works', [True, False])
def test_a_test_mail_is_audited_with_its_outcome(admin, monkeypatch, works):
    import pegaprox.api.realtime as realtime
    monkeypatch.setattr(realtime, 'send_email',
                        lambda **kw: (True, None) if works else (False, 'relay said no'))
    r = admin.post('/api/settings/smtp/test', json={'email': 'ops@corp.example'})
    assert r.status_code == (200 if works else 400), r.get_data(as_text=True)
    rows = _rows('settings.smtp_test')
    assert len(rows) == 1, rows
    assert rows[0]['user'] == 'root' and rows[0]['ip_address']
    assert 'ops@corp.example' in rows[0]['details']
    assert rows[0]['details'].endswith('sent' if works else 'failed')
    assert 'smtp-pw-1' not in rows[0]['details']


def test_removing_the_login_background_is_audited(admin):
    r = admin.delete('/api/settings/login-background')
    assert r.status_code == 200, r.get_data(as_text=True)
    rows = _rows('settings.login_background_removed')
    assert len(rows) == 1 and rows[0]['user'] == 'root' and rows[0]['ip_address'], rows


def test_a_broken_key_exchange_check_does_not_hand_its_exception_out(admin, monkeypatch):
    from pegaprox.utils import pq_kex

    def broken(**kw):
        raise ValueError('cannot read "Groups = X25519MLKEM768:token-4711" in openssl.cnf')
    monkeypatch.setattr(pq_kex, 'key_exchange_status', broken)
    r = admin.get('/api/settings/server')
    assert r.status_code == 200
    err = r.get_json()['key_exchange']['error']
    assert err and 'token-4711' not in err and 'ValueError' not in err, err
