"""The migration between clusters, and the one between sites, still refuse an Incus guest
(400 NOT_ON_INCUS), and since phase 4a the answer names the way it moves now: Hypervisor
Migration, between the clusters of one PegaProx (#542).

MK Dec 2026
"""
import types
from unittest.mock import MagicMock

import pytest

from tests.test_federation import (  # noqa: F401 - fixtures by name
    _add_local_user, _db_of, _defaults_out_of_the_config_dir, _fresh_budgets, at, iid)
from tests.test_federation_relay import (  # noqa: F401 - fixtures by name
    CID, MIGRATIONS, _fresh_relay, _post, _session, linked)
from tests.test_federation_migrate import SRC, _migrate, pve  # noqa: F401 - fixtures by name


def _mgr(api, cid, kind):
    m = api.make_fake_manager(cid, cluster_type=kind)
    m.config = types.SimpleNamespace(name=cid)
    m.is_connected = True
    return api.set_manager(cid, m)


@pytest.mark.parametrize('path', ['/api/cross-cluster-migrate', '/api/cross-cluster-migrate/preflight'])
@pytest.mark.parametrize('incus_side', ['source', 'target'])
def test_a_move_between_clusters_points_an_incus_guest_to_hypervisor_migration(api, seed, path, incus_side):
    inc, pve_ = _mgr(api, 'inc4x', 'incus'), _mgr(api, 'pve4x', 'proxmox')
    src, tgt = ('inc4x', 'pve4x') if incus_side == 'source' else ('pve4x', 'inc4x')
    admin = api.as_user(seed.user('root4x', role='admin'))
    r = admin.post(path, json={'source_cluster': src, 'target_cluster': tgt, 'vmid': 105, 'vm_type': 'qemu',
                               'source_node': 'n1', 'target_node': 'pve1'})
    body = r.get_json()
    assert r.status_code == 400 and body['code'] == 'NOT_ON_INCUS', body
    assert 'with Hypervisor Migration' in body['error'] and 'in this release' not in body['error']
    assert [c for c in inc.mock_calls if not c[0].startswith('__')] == []


def test_a_move_between_sites_points_an_incus_guest_to_hypervisor_migration(linked, pve):
    from pegaprox import globals as g
    g.cluster_managers[SRC] = MagicMock(id=SRC, cluster_type='incus')
    a, b = linked
    r = _migrate(a, b, _session(a, 'alice'))
    body = r.get_json()
    assert r.status_code == 400 and body['code'] == 'NOT_ON_INCUS', r.data
    assert body['error'] == ('A guest of an Incus cluster does not move to another site: Hypervisor Migration '
                             "moves it between the clusters of one PegaProx (an admin's, cold)")
    assert pve['post'] == [] and MIGRATIONS == []
