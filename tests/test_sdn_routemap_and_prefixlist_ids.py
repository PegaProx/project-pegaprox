"""Route map and prefix list ids are URL path segments as well.

The blueprint guard (_reject_unusable_sdn_ids) checked the six older SDN ids, not these
two, while _sdn_crud_resource puts the id straight into f"{base_url}/{item_id}". requests
resolves the dot segment, so PUT .../sdn/routemaps/.. went out as PUT /cluster/sdn/, the
SDN apply, with the cluster's stored credential and without an audit entry.

The router really hands '..' to the view (a percent-encoded %2e%2e arrives decoded as
'..'); the first test shows it instead of assuming it. Proxmox lets these two ids start
with a digit, the mirror test keeps such an id working. MK Dec 2026
"""
from unittest.mock import MagicMock

import pytest

CID = 'c1'
BASE = f'/api/clusters/{CID}/datacenter/sdn'
FAMILIES = [('routemaps', 'route-maps', 'routemap_id'), ('prefixlists', 'prefix-lists', 'prefixlist_id')]


def _answer(status=200):
    r = MagicMock()
    r.status_code = status
    r.text = ''
    r.json.return_value = {'data': None}
    return r


@pytest.fixture
def admin(api, seed):
    m = api.make_fake_manager(CID)
    m.is_connected = True
    m.host, m.api_port = '192.0.2.10', 8006
    m.config.name = 'lab'
    m._api_put.return_value = _answer()
    m._api_delete.return_value = _answer()
    api.set_manager(CID, m)
    return m, api.as_user(seed.user('netadmin', role='admin'))


@pytest.mark.parametrize('family,pve_family,key', FAMILIES)
def test_the_router_hands_a_dot_segment_to_the_view(api, family, pve_family, key):
    """Why the guard matters: the id reaches the view as '..', and requests turns the
    PVE path it builds from it into the SDN root."""
    from requests.models import PreparedRequest

    adapter = api.app.url_map.bind('localhost')
    for method in ('PUT', 'DELETE'):
        _endpoint, args = adapter.match(f'{BASE}/{family}/..', method=method)
        assert args[key] == '..'

    r = PreparedRequest()
    r.prepare_url(f'https://192.0.2.10:8006/api2/json/cluster/sdn/{pve_family}/..', None)
    assert r.url == 'https://192.0.2.10:8006/api2/json/cluster/sdn/'


@pytest.mark.parametrize('method', ['put', 'delete'])
@pytest.mark.parametrize('family,pve_family,key', FAMILIES)
@pytest.mark.parametrize('bad', ['..', '%2e%2e', '%2E%2E', '.', 'a.b', '-lead', '_x', 'x' * 64])
def test_a_bad_id_is_refused_before_proxmox_is_asked(api, db, admin, method, family, pve_family, key, bad):
    m, c = admin
    kw = {'json': {'action': 'permit'}} if method == 'put' else {}
    # a raw path: the test client does not resolve dot segments, the router gets them as sent
    r = getattr(c, method)(f'{BASE}/{family}/{bad}', **kw)
    assert r.status_code == 400, r.get_data(as_text=True)[:300]
    assert r.get_json() == {'error': f'invalid {key}'}
    m._api_put.assert_not_called()
    m._api_delete.assert_not_called()
    assert db.conn.execute("SELECT COUNT(*) FROM audit_log WHERE action LIKE 'sdn.%'").fetchone()[0] == 0


@pytest.mark.parametrize('method', ['put', 'delete'])
@pytest.mark.parametrize('family,pve_family,key', FAMILIES)
@pytest.mark.parametrize('ok', ['rm1', 'Out-v6', 'pl_10', '10-out', '9'])
def test_a_real_id_still_reaches_proxmox(admin, method, family, pve_family, key, ok):
    """The mirror. Proxmox's own format for these two lets an id start with a digit, so
    the stricter rule of the zone and vnet ids would lock a user out of an id he made."""
    m, c = admin
    kw = {'json': {'action': 'permit'}} if method == 'put' else {}
    r = getattr(c, method)(f'{BASE}/{family}/{ok}', **kw)
    assert r.status_code == 200, r.get_data(as_text=True)[:300]
    sent = (m._api_put if method == 'put' else m._api_delete).call_args.args[0]
    assert sent == f'https://192.0.2.10:8006/api2/json/cluster/sdn/{pve_family}/{ok}'


def test_the_older_ids_keep_their_stricter_rule(admin):
    """A zone id still has to start with a letter; only the two new keys got the PVE
    grammar that allows a digit."""
    _m, c = admin
    r = c.put(f'{BASE}/zones/9zone', json={'type': 'evpn'})
    assert r.status_code == 400
    assert r.get_json() == {'error': 'invalid zone_id'}
