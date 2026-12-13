"""The login-attempt entries a request without a login adds are dropped once their window is over.

POST /api/auth/oidc/callback needs no login and counts the caller in login_attempts_by_ip
(oidc_cb_<address>) before it looks whether OIDC is on at all, so it does on every instance.
The only sweep of that dict ran inside a failed password login. On an instance where nobody
mistypes a password (SSO only, or a quiet one) a source that rotates its address, an IPv6 /64
is free, added one entry per request until a restart, about 450 B each: 2.9 GB a day at
100 requests a second. The alert loop drops the entries out of their window every minute now
(utils/auth.prune_login_attempts), each by the window its limit counts over.

MK Dec 2026
"""
import time

import pytest

import pegaprox.background.alerts as alerts
from pegaprox.globals import login_attempts_by_ip, login_attempts_by_user
from pegaprox.utils.auth import prune_login_attempts


@pytest.fixture
def attempts():
    login_attempts_by_ip.clear()
    login_attempts_by_user.clear()
    try:
        yield login_attempts_by_ip
    finally:
        login_attempts_by_ip.clear()
        login_attempts_by_user.clear()


def _age(store, seconds):
    for entry in store.values():
        entry['attempts'] = [t - seconds for t in entry['attempts']]


def test_the_callback_flood_of_rotating_addresses_is_swept_by_the_alert_loop(api, attempts):
    client = api.anon()
    for i in range(300):
        r = client.post('/api/auth/oidc/callback', json={'code': 'x', 'state': 'y'},
                        environ_base={'REMOTE_ADDR': f'2001:db8:{i:x}::1'})
        assert r.status_code == 400, r.status_code      # OIDC is off here
    assert len([k for k in attempts if k.startswith('oidc_cb_')]) == 300
    # still inside the callback's minute: each still limits its address
    alerts._periodic_login_attempts_sweep()
    assert len(attempts) == 300
    _age(attempts, 61)
    alerts._periodic_login_attempts_sweep()
    assert attempts == {}, f'{len(attempts)} entries left after their window'


def test_each_entry_keeps_the_window_its_limit_counts_over(attempts):
    now = time.time()
    attempts.update({
        'oidc_cb_10.0.0.1': {'attempts': [now - 61]},            # the callback counts a minute
        'oidc_cb_10.0.0.2': {'attempts': [now - 30]},
        'verify_pw_10.0.0.3': {'attempts': [now - 200]},         # the re-check five
        'verify_pw_10.0.0.4': {'attempts': [now - 301]},
        '10.0.0.5': {'attempts': [now - 500], 'locked_until': 0},  # the login its window
        '10.0.0.6': {'attempts': [now - 700], 'locked_until': 0},
        '10.0.0.7': {'attempts': [now - 900], 'locked_until': now + 60},   # still locked
    })
    login_attempts_by_user.update({
        'alice': {'attempts': [now - 700], 'locked_until': 0},
        'bob': {'attempts': [now - 100], 'locked_until': 0},
    })
    assert prune_login_attempts(600, now=now) == 4
    assert sorted(attempts) == ['10.0.0.5', '10.0.0.7', 'oidc_cb_10.0.0.2', 'verify_pw_10.0.0.3']
    assert sorted(login_attempts_by_user) == ['bob']
