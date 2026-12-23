"""Two generic routes and the OCFS2 datastores PegaProx manages.

DELETE .../datacenter/storage/<id> refuses the storage of a managed OCFS2 datastore and points
to the OCFS2 removal, which unmounts it on every node first; deleting the entry alone would
leave it mounted. Other storages go as before, and a database that cannot say refuses.

PUT .../datacenter/firewall/options reads 'enable' as one value for its OCFS2 check. A body
that is no object, or an enable that is a list or an object, would reach Proxmox VE as form
fields the check never saw, and is refused before anything is sent.

MK Nov 2026
"""
import types

import pytest

from _ocfs2_flows import CID, Cluster, db_domain, make_env
from _ocfs2_pve import seed_domain
from pegaprox.core import ocfs2_flows as FL

STORAGE = f'/api/clusters/{CID}/datacenter/storage/'
FIREWALL = f'/api/clusters/{CID}/datacenter/firewall/options'


def _resp(status=200):
    return types.SimpleNamespace(status_code=status, text='{}', json=lambda: {'data': None})


@pytest.fixture
def admin(api, seed):
    mgr = api.make_fake_manager(cluster_id=CID)
    mgr.is_connected, mgr.host, mgr.api_port = True, '192.0.2.200', 8006
    mgr.config.name = CID
    mgr._create_session.return_value.delete.return_value = _resp()
    api.set_manager(CID, mgr)
    client = api.as_user(seed.user('root', role='admin'))
    client.mgr = mgr
    return client


def test_the_storage_of_a_managed_datastore_is_not_deleted_here(admin):
    seed_domain()
    r = admin.delete(STORAGE + 'ocfsdata')
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_DATASTORE'
    assert 'OCFS2 datastores panel' in r.get_json()['error']
    admin.mgr._create_session.return_value.delete.assert_not_called()


def test_other_storages_are_deleted_as_before(admin):
    seed_domain()
    for sid in ('ocfschain', 'local-lvm'):
        r = admin.delete(STORAGE + sid)
        assert r.status_code == 200, r.get_data(as_text=True)
    assert admin.mgr._create_session.return_value.delete.call_count == 2


def test_a_datastore_of_another_cluster_does_not_hold_up_this_one(admin):
    seed_domain(cid='cluster_other')
    assert admin.delete(STORAGE + 'ocfsdata').status_code == 200


def test_unreadable_datastores_delete_nothing(admin, monkeypatch):
    from pegaprox.core import ocfs2_state

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    monkeypatch.setattr(ocfs2_state, 'list_domains', broken)
    r = admin.delete(STORAGE + 'local-lvm')
    assert r.status_code == 503
    admin.mgr._create_session.return_value.delete.assert_not_called()


# ---------------------------------------------------------------------------
# the firewall options
# ---------------------------------------------------------------------------

@pytest.fixture
def world(api, seed, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True))
    env.mgr._create_session.return_value.put.return_value = types.SimpleNamespace(status_code=200, text='{}')
    api.set_manager(CID, env.mgr)
    env.admin = api.as_user(seed.user('root', role='admin'))
    db_domain()
    return env


def _sent(env):
    return env.mgr._create_session.return_value.put.call_count


@pytest.mark.parametrize('body', [
    {'enable': ['1']}, {'enable': ['0', '1']}, {'enable': {'1': 'x'}},
    [['enable', '1']], 'enable=1',
], ids=['list', 'two', 'object', 'pairs', 'text'])
def test_an_enable_that_is_no_single_value_is_refused_before_anything_is_sent(world, body):
    r = world.admin.put(FIREWALL, json=body)
    assert r.status_code == 400, r.get_data(as_text=True)
    assert _sent(world) == 0


def test_a_single_value_still_meets_the_ocfs2_check(world, monkeypatch):
    monkeypatch.setattr(FL, 'firewall_refusal', lambda cid: 'the domain lacks its rule')
    r = world.admin.put(FIREWALL, json={'enable': 'on'})
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_FIREWALL_RULE_MISSING'
    assert world.admin.put(FIREWALL, json={'enable': 0, 'policy_in': 'DROP'}).status_code == 200
    assert _sent(world) == 1
