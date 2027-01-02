"""An account kept to the Client Portal scrapes /api/metrics with no spacing of the header.

/api/metrics has no require_auth: the portal_only hook in front of it was all that held
such an account back. The hook counts a header as a token only when it reads
"Bearer pgx_", while the route took anything after "Bearer ", stripped. With two spaces,
or a space and a tab, the hook saw no token and the route scraped every tenant's guests
for the account. The route now reads the header as require_auth does and asks
portal_only itself.
"""
import json

import pytest

import pegaprox.utils.rbac as rbac
from pegaprox.utils.auth import create_api_token


@pytest.fixture
def scraper(api, seed, db):
    db.conn.execute("INSERT OR REPLACE INTO custom_roles "
                    "(name, permissions, description, tenant_id, created_at) VALUES (?,?,?,?,?)",
                    ('scraper', json.dumps(['metrics.view']), 'scraper', '', '2026-01-01'))
    db.conn.commit()
    rbac.invalidate_roles_cache()
    seed.user('prom', role='scraper')
    tok = create_api_token('prom', 'prometheus', role='scraper')
    assert tok.get('token'), tok
    return tok['token']


def _scrape(api, header):
    return api.anon().get('/api/metrics', headers={'Authorization': header})


def _portal_only(db, name):
    row = db.get_user(name)
    row['portal_only'] = True
    db.save_user(name, row)


def test_the_token_scrapes_before_the_account_is_kept_to_the_portal(api, scraper):
    assert _scrape(api, f'Bearer {scraper}').status_code == 200


@pytest.mark.parametrize('gap', ['  ', '   ', ' \t'])
def test_no_gap_after_bearer_lets_a_portal_only_account_scrape(api, db, scraper, gap):
    _portal_only(db, 'prom')
    assert _scrape(api, f'Bearer {scraper}').status_code == 403
    r = _scrape(api, f'Bearer{gap}{scraper}')
    assert r.status_code in (401, 403), r.get_data(as_text=True)[:200]
    assert 'pegaprox_info' not in r.get_data(as_text=True)


def test_the_route_asks_portal_only_itself(api, db, scraper, monkeypatch):
    """Without the hook in front of it, the route still refuses the account."""
    import pegaprox.api.metrics_exporter as mx
    _portal_only(db, 'prom')
    with api.app.test_request_context('/api/metrics', headers={'Authorization': f'Bearer {scraper}'}):
        assert mx._token_ok() is False


def test_an_admin_with_a_stray_flag_still_scrapes(api, seed, db):
    seed.user('boss', role='admin')
    _portal_only(db, 'boss')
    tok = create_api_token('boss', 'prometheus', role='admin')['token']
    assert _scrape(api, f'Bearer {tok}').status_code == 200
