"""Changing or removing a PBS server entry needs a caller who holds the whole server.

The entry is the server for every tenant it is linked to. Its update and its removal
asked check_pbs_access only, which a caller passes with one linked cluster: one tenant
with pbs.config could take the server out of PegaProx for every tenant, unlink the other
tenants' clusters from it, or point it at a host of its own, so the others' restores
read backups from there. The credentials stay behind on a host change (they have to be
entered again), the entry itself did not.

Both routes ask require_pbs_wide now, like garbage collection, prune and the other
server-wide settings: a global admin, or a caller who holds every linked cluster and is
confined on none. MK
"""
from unittest.mock import MagicMock

import pytest

import pegaprox.globals as ppglobals
import pegaprox.api.pbs as pbs_api


PBS_ID = 'pbs_shared'
P = f'/api/pbs/{PBS_ID}'
PERMS = ['pbs.view', 'pbs.config']


class _Built:
    """Stands in for PBSManager: what the update would put in the registry."""

    def __init__(self, pbs_id, config):
        self.id = pbs_id
        self.config = dict(config)
        self.linked_clusters = list(config.get('linked_clusters') or [])

    def connect(self):
        return True

    def to_dict(self):
        return {'id': self.id, 'name': self.config.get('name', '')}


@pytest.fixture
def shared(api, seed, monkeypatch):
    """A PBS linked to the clusters of two tenants, and a record of what gets saved."""
    seed.tenant('tenant_a', clusters=['cluster_1'])
    seed.tenant('tenant_b', clusters=['cluster_2'])
    m = MagicMock()
    m.name = 'shared'
    m.host, m.port = 'pbs.example', 8007
    m.password = m.api_token_secret = m.ssh_key = ''
    m.linked_clusters = ['cluster_1', 'cluster_2']
    m.connected = True
    saved = []
    monkeypatch.setattr(pbs_api, 'PBSManager', _Built)
    monkeypatch.setattr(pbs_api, 'save_pbs_server', lambda pid, cfg: saved.append((pid, dict(cfg))))
    ppglobals.pbs_managers.clear()
    ppglobals.pbs_managers[PBS_ID] = m
    try:
        yield m, saved
    finally:
        ppglobals.pbs_managers.clear()


BODIES = [
    {'name': 'mine now'},
    {'linked_clusters': ['cluster_1']},
    {'host': 'pbs.tenant-a.example', 'password': 'fresh-secret'},
]
_IDS = ['rename', 'unlink-the-others', 'another-host']


@pytest.mark.parametrize('body', BODIES, ids=_IDS)
def test_one_tenant_changes_no_entry_another_tenant_shares(api, seed, shared, body):
    m, saved = shared
    tenant_op = api.as_user(seed.user('a_op', role='user', tenant_id='tenant_a', permissions=PERMS))

    r = tenant_op.put(P, json=body)

    assert r.status_code == 403, f'{r.status_code}: {r.get_data(as_text=True)[:200]}'
    assert saved == []
    assert ppglobals.pbs_managers[PBS_ID] is m


def test_one_tenant_removes_no_entry_another_tenant_shares(api, seed, shared):
    m, _ = shared
    tenant_op = api.as_user(seed.user('a_op', role='user', tenant_id='tenant_a', permissions=PERMS))

    r = tenant_op.delete(P)

    assert r.status_code == 403, f'{r.status_code}: {r.get_data(as_text=True)[:200]}'
    assert ppglobals.pbs_managers.get(PBS_ID) is m


def test_an_operator_holding_every_linked_cluster_still_changes_it(api, seed, shared):
    """The single-tenant install, which is most of them."""
    _, saved = shared
    seed.tenant('tenant_ab', clusters=['cluster_1', 'cluster_2'])
    owner = api.as_user(seed.user('ab_op', role='user', tenant_id='tenant_ab', permissions=PERMS))

    r = owner.put(P, json={'name': 'renamed'})

    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert saved and saved[-1][1]['name'] == 'renamed'


def test_an_operator_holding_every_linked_cluster_still_removes_it(api, seed, shared):
    seed.tenant('tenant_ab', clusters=['cluster_1', 'cluster_2'])
    owner = api.as_user(seed.user('ab_op', role='user', tenant_id='tenant_ab', permissions=PERMS))

    r = owner.delete(P)

    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert PBS_ID not in ppglobals.pbs_managers


@pytest.mark.parametrize('body', BODIES, ids=_IDS)
def test_a_global_admin_still_changes_it(api, seed, shared, body):
    _, saved = shared
    boss = api.as_user(seed.user('boss', role='admin'))

    r = boss.put(P, json=body)

    assert r.status_code == 200, r.get_data(as_text=True)[:200]
    assert saved
