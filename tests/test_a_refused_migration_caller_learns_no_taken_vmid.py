"""Linked mode: a caller the target site turns away from a migration is turned away before
that site asks its cluster whether the VMID is free.

Proxmox VE answers /cluster/nextid?vmid=N for every guest of the cluster, not only the
caller's. Asked first, its 409 for a taken VMID against the 403 for a free one told an
account that reaches the cluster through one guest or pool which VMIDs are in use there.

MK Jan 2027
"""
from tests.test_federation import (  # noqa: F401 - fixtures by name
    _defaults_out_of_the_config_dir, _fresh_budgets, at)
from tests.test_federation_migrate import _migrate, pve  # noqa: F401 - fixtures by name
from tests.test_federation_relay import (  # noqa: F401 - fixtures by name
    CID, MIGRATIONS, _fresh_relay, _session, linked)


def _nextid_calls(mgr):
    return [c for c in mgr._api_get.call_args_list if '/cluster/nextid' in c.args[0]]


def test_a_scoped_caller_gets_one_answer_for_a_taken_and_a_free_vmid(linked, pve, monkeypatch):
    a, b = linked
    from pegaprox import globals as g
    from pegaprox.api import helpers
    pve['taken'].add(205)
    monkeypatch.setattr(helpers, 'caller_is_scoped', lambda user, cid: True)
    taken, free = [_migrate(a, b, _session(a, 'alice'), target_vmid=v) for v in (205, 206)]
    assert taken.status_code == free.status_code == 403, (taken.data, free.data)
    assert taken.get_json() == free.get_json()
    assert _nextid_calls(g.cluster_managers[CID]) == []
    assert pve['post'] == [] and MIGRATIONS == []


def test_a_vmid_outside_the_tenant_range_gets_one_answer_taken_or_free(linked, pve, monkeypatch):
    a, b = linked
    from pegaprox import globals as g
    from pegaprox.utils import rbac
    pve['taken'].add(205)
    monkeypatch.setattr(rbac, 'acts_as_admin', lambda user: False)
    monkeypatch.setattr(rbac, 'check_tenant_vmid', lambda tenant, vmid: (False, 'outside'))
    taken, free = [_migrate(a, b, _session(a, 'alice'), target_vmid=v) for v in (205, 206)]
    assert taken.status_code == free.status_code == 403, (taken.data, free.data)
    assert taken.get_json() == free.get_json()
    assert _nextid_calls(g.cluster_managers[CID]) == []
    assert pve['post'] == [] and MIGRATIONS == []


def test_a_caller_past_the_gates_still_hears_of_a_taken_vmid(linked, pve):
    """Counterproof: the question is still put, for whoever may migrate."""
    a, b = linked
    from pegaprox import globals as g
    pve['taken'].add(205)
    r = _migrate(a, b, _session(a, 'alice'), target_vmid=205)
    assert r.status_code == 409 and r.get_json()['code'] == 'FED_MIGRATE_VMID'
    assert len(_nextid_calls(g.cluster_managers[CID])) == 1
    assert pve['post'] == [] and MIGRATIONS == []
