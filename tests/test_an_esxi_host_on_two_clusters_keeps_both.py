"""An ESXi host registered on two clusters stays registered on both.

connect_esxi_host named the registration by the first 8 hex digits of the host's MD5 and
nothing else, and save_esxi_config upserts every cluster's entries by that name into
esxi_storages, whose name is unique across all clusters. A second cluster registering the
same address, or a name hashing alike, replaced the first cluster's row: at the next start
that cluster had lost its host, while the DELETE route would have refused the other tenant
with 403. The id starts with the cluster now; an entry a cluster holds keeps its id, an older
host-only one included. MK Jan 2027
"""
import hashlib
import types

import pytest

import pegaprox.api.storage as storagemod
from pegaprox.core.db import get_db

A, B = 'cluster_1', 'cluster_2'
HOST = 'esx1.lab.internal'


@pytest.fixture
def admin(api, seed):
    seed.tenant('acme', clusters=[A])
    seed.tenant('beta', clusters=[B])
    ok = types.SimpleNamespace(status_code=200, text='{}')
    for cid in (A, B):
        mgr = api.set_manager(cid, api.make_fake_manager(cid))
        mgr._api_post.return_value = ok
        mgr._api_delete.return_value = ok
    root = seed.user('root', role='admin')
    storagemod.esxi_storages = {}
    try:
        yield api.as_user(root)
    finally:
        storagemod.esxi_storages = {}


def _connect(client, cluster, host):
    r = client.post(f'/api/clusters/{cluster}/esxi-hosts', json={'host': host, 'username': 'svc', 'password': 'pw'})
    assert r.status_code == 200, r.data
    return r.get_json()['id']


def _restart():
    storagemod.esxi_storages = {}
    storagemod.load_esxi_config()
    return {cid: sorted(h['host'] for h in hosts.values()) for cid, hosts in storagemod.esxi_storages.items()}


def test_the_same_host_on_two_clusters_is_kept_for_both(admin):
    a, b = _connect(admin, A, HOST), _connect(admin, B, HOST)
    assert a != b and a.startswith(f'{A}-') and b.startswith(f'{B}-')
    assert _restart() == {A: [HOST], B: [HOST]}


def test_a_name_hashing_alike_on_another_cluster_replaces_nothing(admin, monkeypatch):
    real = hashlib.md5
    # every name hashes to the same 8 digits here, as a brute-forced one does
    monkeypatch.setattr(storagemod, 'hashlib', types.SimpleNamespace(
        md5=lambda data: types.SimpleNamespace(hexdigest=lambda: 'deadbeef' + real(data).hexdigest()[8:])))
    _connect(admin, A, HOST)
    _connect(admin, B, 'evil.example')
    assert _restart() == {A: [HOST], B: ['evil.example']}


def test_an_older_host_only_id_is_updated_in_place(admin):
    old = hashlib.md5(HOST.encode()).hexdigest()[:8]
    storagemod.esxi_storages = {A: {old: {'host': HOST, 'username': 'svc', 'storage_name': 'esxi-esx1-lab-internal'}}}
    storagemod.save_esxi_config()
    assert _connect(admin, A, HOST) == old
    names = [r['name'] for r in get_db().conn.execute('SELECT name FROM esxi_storages WHERE host = ?', (HOST,))]
    assert names == [old]


def test_a_removal_on_one_cluster_leaves_the_others(admin):
    a, b = _connect(admin, A, HOST), _connect(admin, B, HOST)
    assert admin.delete(f'/api/clusters/{A}/esxi-hosts/{a}').status_code == 200
    assert _restart() == {B: [HOST]}
    assert b in storagemod.esxi_storages[B]
