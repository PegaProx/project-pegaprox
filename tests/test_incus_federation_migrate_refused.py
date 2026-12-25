"""Linked mode and an Incus cluster: a guest of a local Incus cluster does not move to a
cluster of another site in this release. The move between sites is Proxmox VE's remote
migration, and the gate of core/incus_routes.py never sees /api/federation/migrate. Refused
after the checks of the source, before the target site is asked for a token.

MK Dec 2026 (#542, phase 3a)
"""
from unittest.mock import MagicMock

from tests.test_federation import (  # noqa: F401 - fixtures by name
    _add_local_user, _db_of, _defaults_out_of_the_config_dir, _fresh_budgets, at, iid)
from tests.test_federation_relay import (  # noqa: F401 - fixtures by name
    CID, MIGRATIONS, _fresh_relay, _post, _session, linked)
from tests.test_federation_migrate import SRC, _migrate, pve  # noqa: F401 - fixtures by name


def test_a_guest_of_a_local_incus_cluster_gets_no_token_at_another_site(linked, pve):
    from pegaprox import globals as g
    g.cluster_managers[SRC] = MagicMock(id=SRC, cluster_type='incus')
    a, b = linked
    r = _migrate(a, b, _session(a, 'alice'))
    assert r.status_code == 400 and r.get_json()['code'] == 'NOT_ON_INCUS', r.data
    assert pve['post'] == [] and pve['put'] == [] and MIGRATIONS == []


def test_a_proxmox_source_still_gets_its_token(linked, pve):
    """The counterpart: the same move from a Proxmox VE cluster goes on to the target site."""
    a, b = linked
    r = _migrate(a, b, _session(a, 'alice'))
    assert r.status_code == 200, r.data
    assert [c for c in pve['post'] if '/token/' in c[0]]
