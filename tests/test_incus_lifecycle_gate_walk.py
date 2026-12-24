"""The routes of the Incus lifecycle, images and snapshots (core/incus_lifecycle.py,
incus_images.py, incus_snapshots.py) in the walk of the route gate: listed, each one runs on
the real manager and answers without a 500, as tests/test_incus_route_gate.py walks them once
the integrator lists them in core/incus_routes.py. The template list reads the catalogue of
the image remote: the walk has to put it in place (patch incus_catalog.fetch_catalogue), or it
reads images.linuxcontainers.org, and a remote out of reach answers 503, which the walk counts
as a failure.

MK Dec 2026 (#542)
"""
import pytest

from pegaprox.core import incus_catalog as cat
from pegaprox.core import incus_routes
from test_incus_route_gate import _routes, _walk, fake, gate  # noqa: F401 (the fixtures)

MINE = {'vms.create_vm_api', 'vms.create_container_api', 'vms.clone_vm_api', 'vms.delete_vm_api',
        'vms.get_templates_api', 'vms.check_snapshot_capability_api', 'vms.get_snapshots_api',
        'vms.create_snapshot_api', 'vms.delete_snapshot_api', 'vms.rollback_snapshot_api',
        'storage.get_available_templates', 'storage.download_template'}


@pytest.fixture(autouse=True)
def _nothing_kept():
    cat.forget_catalogues()
    yield
    cat.forget_catalogues()


def test_the_routes_run_once_listed_and_none_ends_in_a_500(gate, fake, monkeypatch):
    api, admin, mgr = gate
    routes = [r for r in _routes(api.app) if r[2] in MINE]
    assert {r[2] for r in routes} == MINE, 'every endpoint is a route of a cluster'
    # MK Dec 2026 - listed since the merge of phase 2: taken out again for the first walk
    assert MINE <= incus_routes.INCUS_ENDPOINTS
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS - MINE)
    refused, through, failures = _walk(admin, routes)
    assert not through and not failures and len(refused) == len(routes), 'not listed: refused'

    fetched = []

    def fetch(remote):
        fetched.append(remote['url'])
        return [{'alias': 'debian/13', 'aliases': ['debian/13'], 'os': 'Debian', 'release': '13',
                 'variant': 'default', 'arch': 'amd64', 'architecture': 'x86_64', 'version': '20261220_05:24',
                 'type': 'container', 'size': 1}]
    monkeypatch.setattr(cat, 'fetch_catalogue', fetch)
    monkeypatch.setattr(incus_routes, 'INCUS_ENDPOINTS', incus_routes.INCUS_ENDPOINTS | MINE)
    fake.clear_calls()
    listed = sorted(routes, key=lambda r: r[1] != 'GET')
    refused, through, failures = _walk(admin, listed)
    assert not failures and not refused, (failures, refused)
    statuses = {(m, e): s for m, _rule, e, s in through}
    assert statuses[('GET', 'storage.get_available_templates')] == 200
    assert fetched == ['https://images.linuxcontainers.org']
    # the bodies of the walk are empty: nothing was made, deleted or pulled
    assert [c for c in fake.calls if c.method != 'GET'] == []
