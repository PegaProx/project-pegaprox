"""One ISO upload per Incus cluster holds before Werkzeug spools the body: the upload route
claims the cluster's upload before it touches request.form (where the whole multipart body is
written to the temp dir of this host) and releases it once it answered, whatever it answered.
N uploads at once spool one body, not N. The temp dir has to hold the body as well, which the
2x preflight on the pool never looked at. The manager takes claimed=True as the route's word
that it holds the claim, and refuses it where none is held.

On the lab fake through the real app. MK Dec 2026 (#542, phase 2)
"""
import collections
import io
import shutil

import pytest

from _incus_infra_env import (ADMIN, CID, _no_claims_left, app_lab, lab, listed, mgr, writes)  # noqa: F401
from pegaprox.core import incus_storage

MIB = 1 << 20


def _post_iso(client, data, name='alpine.iso'):
    return client.post(f'/api/clusters/{CID}/datastores/local/upload',
                       data={'file': (io.BytesIO(data), name), 'node': 'incus-1', 'content': 'iso'},
                       content_type='multipart/form-data')


@pytest.fixture
def parsed(monkeypatch):
    """Whether the cluster's upload was held each time Werkzeug parsed a multipart body."""
    from werkzeug import formparser
    seen = []
    real = formparser.MultiPartParser.parse

    def parse(self, *a, **kw):
        seen.append(incus_storage.iso_upload_busy(CID))
        return real(self, *a, **kw)
    monkeypatch.setattr(formparser.MultiPartParser, 'parse', parse)
    return seen


def test_the_claim_is_held_while_the_body_is_spooled_and_released_after(app_lab, seed, parsed):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    r = _post_iso(_admin(api, seed), b'q' * (MIB + 7))
    assert r.status_code == 200, r.get_json()
    assert parsed == [True]
    assert [u['name'] for u in lab.uploads] == ['alpine.iso']
    assert not incus_storage.iso_upload_busy(CID)


def test_a_refusal_after_the_claim_releases_it(app_lab, seed, parsed):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    admin = _admin(api, seed)
    r = _post_iso(admin, b'q' * 1000, name='notes.txt')
    assert r.status_code == 400 and parsed == [True]
    assert not incus_storage.iso_upload_busy(CID) and lab.uploads == []
    assert _post_iso(admin, b'q' * 1000).status_code == 200


def test_a_temp_dir_that_cannot_hold_the_body_takes_none(app_lab, seed, parsed, monkeypatch):
    from test_ha_api import _admin
    api, _m, lab = app_lab
    usage = collections.namedtuple('usage', 'total used free')
    real = shutil.disk_usage
    monkeypatch.setattr(shutil, 'disk_usage', lambda p: usage(1 << 40, (1 << 40) - 300 * MIB, 300 * MIB))
    r = _post_iso(_admin(api, seed), b'q' * (64 * MIB))
    assert r.status_code == 507 and r.get_json()['code'] == 'INCUS_NO_TEMP_SPACE', r.get_json()
    assert parsed == [] and lab.uploads == [] and not incus_storage.iso_upload_busy(CID)
    # one whose free space is not known takes none either
    monkeypatch.setattr(shutil, 'disk_usage', lambda p: (_ for _ in ()).throw(OSError('gone')))
    r = _post_iso(_admin(api, seed), b'q' * 1000)
    assert r.status_code == 503 and r.get_json()['code'] == 'INCUS_NO_TEMP_SPACE'
    assert parsed == [] and lab.uploads == []
    monkeypatch.setattr(shutil, 'disk_usage', real)
    assert _post_iso(_admin(api, seed), b'q' * 1000).status_code == 200


def test_claimed_without_a_claim_held_sends_nothing(mgr, lab):
    lab.clear_calls()
    r = mgr.upload_to_storage('incus-1', 'local', 'x.iso', io.BytesIO(b'a' * 10), 'iso', length=10, caller=ADMIN,
                              claimed=True)
    assert r['success'] is False and r['http_status'] == 409, r
    assert writes(lab) == [] and lab.uploads == []
    # held by the caller: the manager neither claims it again nor lets it go
    assert incus_storage.claim(CID, 'iso')
    r = mgr.upload_to_storage('incus-1', 'local', 'x.iso', io.BytesIO(b'a' * 10), 'iso', length=10, caller=ADMIN,
                              claimed=True)
    assert r['success'], r
    assert incus_storage.iso_upload_busy(CID)
    incus_storage.release(CID, 'iso')
