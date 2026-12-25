"""Air-gap mode holds for the pull too, not only for the catalogue read: with it on, no Incus
member is sent to a remote on the internet, whatever catalogue PegaProx kept from before (or
never read). A remote marked as a mirror on the LAN (allow_private) still pulls, as its
catalogue is still read.

On the lab fake. MK Dec 2026 (#542, phase 2)
"""
import pytest

import pegaprox.api.helpers as helpers
from pegaprox.core import incus_catalog as cat
from test_incus_images import ADMIN, ROWS, _nothing_kept, _pulls, _seed_catalogue, fake, mgr  # noqa: F401

MIRROR = {'name': 'mirror', 'url': 'https://images.lan.example', 'allow_private': True}


@pytest.fixture
def settings(monkeypatch):
    held = {'air_gap_mode': True, cat.REMOTES_SETTING: [dict(cat.DEFAULT_REMOTES[0]), dict(MIRROR)]}
    monkeypatch.setattr(helpers, 'load_server_settings', lambda: held)
    return held


def test_air_gap_pulls_nothing_from_the_internet(mgr, fake, settings):
    _seed_catalogue()          # kept from before air-gap mode was switched on
    fake.clear_calls()
    out = mgr.pull_image('images', 'debian/13', 'container', caller=ADMIN)
    assert (out['success'], out['http_status'], out['code']) == (False, 409, 'INCUS_AIR_GAP'), out
    assert _pulls(fake) == [] and mgr.catalog_pulls() == []
    # the template download of the PVE UI is a pull as well
    out = mgr.download_template(None, None, 'debian/13', caller=ADMIN)
    assert out['code'] == 'INCUS_AIR_GAP' and _pulls(fake) == []


def test_air_gap_pulls_from_a_mirror_on_the_lan(mgr, fake, settings):
    cat._entry(MIRROR).rows = None      # never read: the alias is not checked against it
    out = mgr.pull_image('mirror', 'debian/13', 'container', caller=ADMIN)
    assert out['success'], out
    (pull,) = _pulls(fake)
    assert pull.json['source']['server'] == MIRROR['url']
    # and with air-gap mode off the internet remote pulls again
    settings['air_gap_mode'] = False
    assert mgr.pull_image('images', 'debian/13', 'virtual-machine', caller=ADMIN)['success']
