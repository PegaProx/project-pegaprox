"""Air-gap mode and the image remotes of Incus (#542): a remote marked as a mirror on the LAN
(allow_private) is read and pulled from only while it resolves to the LAN. The mark alone let a
public address through, and with it egress to the internet that air-gap mode rules out.

MK Dec 2026
"""
import pytest

from _incus_infra_env import ADMIN, CID, _no_claims_left, lab, manager, mgr, writes  # noqa: F401
from pegaprox.core import incus_catalog

PUBLIC, LAN = '93.184.216.34', '10.20.30.40'
MIRROR = {'name': 'mirror', 'url': 'https://mirror.example', 'allow_private': True}


@pytest.fixture(autouse=True)
def _fresh_cache():
    with incus_catalog._CACHE_LOCK:
        incus_catalog._CACHE.clear()
    yield
    with incus_catalog._CACHE_LOCK:
        incus_catalog._CACHE.clear()


def _resolves_to(monkeypatch, addr):
    monkeypatch.setattr(incus_catalog, '_resolve', lambda host, port: [addr])


def test_a_lan_mirror_is_refused_a_public_address_in_air_gap_mode_only():
    assert incus_catalog.address_refusal(PUBLIC, True, lan_only=True)
    assert incus_catalog.address_refusal(LAN, True, lan_only=True) == ''
    # outside air-gap mode the mark lets the LAN in and keeps the public internet
    assert incus_catalog.address_refusal(PUBLIC, True) == ''
    assert incus_catalog.address_refusal(LAN, True) == ''
    # link-local and metadata stay out whatever the mark
    assert incus_catalog.address_refusal('169.254.169.254', True, lan_only=True)


def test_the_catalogue_of_a_lan_mirror_that_resolves_publicly_is_not_read_in_air_gap_mode(monkeypatch):
    _resolves_to(monkeypatch, PUBLIC)
    dialled = []
    monkeypatch.setattr(incus_catalog.requests.Session, 'get',
                        lambda self, *a, **kw: dialled.append(a) or pytest.fail('dialled'))
    with pytest.raises(incus_catalog.CatalogUnread) as e:
        incus_catalog.read_catalogue(dict(MIRROR), [dict(MIRROR)], air_gap=True)
    assert 'LAN only' in str(e.value) and PUBLIC in str(e.value)
    assert dialled == []


def test_the_connection_is_judged_by_the_address_it_reached(monkeypatch):
    """A name that resolved to the LAN and then connects elsewhere (DNS rebinding) is cut at
    the socket in air-gap mode."""
    session, refused = incus_catalog._session(True, lan_only=True)
    assert session._pp_lan_only is True
    cls = type('C', (incus_catalog._CheckedConnection,),
               {'_pp_allow_private': True, '_pp_lan_only': True, '_pp_refused': refused})

    class _Sock:
        def getpeername(self):
            return (PUBLIC, 443)

        def close(self):
            pass

    monkeypatch.setattr(incus_catalog.urllib3.connection.HTTPSConnection, '_new_conn', lambda self: _Sock())
    with pytest.raises(incus_catalog.urllib3.exceptions.NewConnectionError):
        cls('mirror.example', 443)._new_conn()
    assert refused and 'LAN only' in refused[0]


@pytest.fixture
def air_gapped(monkeypatch):
    import pegaprox.api.helpers as helpers
    real = helpers.load_server_settings

    def settings():
        return dict(real() or {}, air_gap_mode=True, incus_image_remotes=[dict(MIRROR)])

    monkeypatch.setattr(helpers, 'load_server_settings', settings)


def test_no_pull_from_a_lan_mirror_that_resolves_publicly_in_air_gap_mode(mgr, lab, air_gapped, monkeypatch):
    _resolves_to(monkeypatch, PUBLIC)
    lab.clear_calls()
    r = mgr.pull_image('mirror', 'debian/13', 'container', caller=ADMIN)
    assert not r['success'] and r['code'] == 'INCUS_AIR_GAP' and r['http_status'] == 409, r
    assert 'LAN only' in r['error']
    assert writes(lab) == []


def test_a_pull_from_a_lan_mirror_on_the_lan_goes_out_in_air_gap_mode(mgr, lab, air_gapped, monkeypatch):
    _resolves_to(monkeypatch, LAN)
    lab.clear_calls()
    r = mgr.pull_image('mirror', 'debian/13', 'container', caller=ADMIN)
    # past the air-gap check: whatever Incus answers, it was asked
    assert r.get('code') != 'INCUS_AIR_GAP', r
    assert any(c.method == 'POST' and c.path.startswith('/1.0/images') for c in lab.calls), [
        (c.method, c.path) for c in lab.calls]


def test_a_mirror_name_only_the_members_resolve_is_pulled_from_in_air_gap_mode(mgr, lab, air_gapped, monkeypatch):
    """A LAN mirror known to the DNS of the members only: PegaProx cannot tell its address and
    leaves the name to them, as it holds no public address it could refuse."""
    def nowhere(host, port):
        raise OSError('Name or service not known')

    monkeypatch.setattr(incus_catalog, '_resolve', nowhere)
    lab.clear_calls()
    r = mgr.pull_image('mirror', 'debian/13', 'container', caller=ADMIN)
    assert r.get('code') != 'INCUS_AIR_GAP', r
    assert any(c.method == 'POST' and c.path.startswith('/1.0/images') for c in lab.calls)
