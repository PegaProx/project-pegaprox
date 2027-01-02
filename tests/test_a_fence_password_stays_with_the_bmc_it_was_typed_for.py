"""A fence sent without a password keeps the stored one, so the HA form (which is never
shown it) can still save a fence. That password was kept whenever the type stayed the
same, whatever host the request named: an account with ha.config on a cluster of its
tenant could point a node's IPMI fence at a BMC address of its own choosing, and the next
recovery of that node ran `ipmitool -H <that address> ... power off` with the operator's
BMC password.

The stored password now goes only with the type and the host it was stored for, the
rule of a restore (_keep_ha_secrets). A moved IPMI fence without a password of its own is
the 400 a node without any stored fence gets, and nothing of the request is applied.
"""
import pytest

from pegaprox.core.manager import PegaProxManager
from test_ha_api import ha_env, _admin  # noqa: F401
from test_ha_node_safety import cluster, URL, _stored  # noqa: F401

STORED = {'type': 'ipmi', 'host': 'bmc-pve2.lab', 'user': 'fence', 'password': 'operator-bmc-pw'}


@pytest.mark.parametrize('host', ['bmc-pve2.lab', 'BMC-pve2.LAB', ' bmc-pve2.lab'])
def test_the_same_bmc_keeps_its_password(host):
    entry = {'type': 'ipmi', 'host': host.strip(), 'user': 'fence'}

    assert PegaProxManager._fence_entry(entry, STORED)['password'] == 'operator-bmc-pw'


@pytest.mark.parametrize('host', ['10.20.0.77', 'bmc-pve3.lab', None])
def test_another_bmc_does_not_get_the_stored_password(host):
    entry = {'type': 'ipmi', 'user': 'fence'}
    if host:
        entry['host'] = host

    with pytest.raises(ValueError, match='needs the host and the password'):
        PegaProxManager._fence_entry(entry, STORED)
    # with a password of its own it is taken as it comes
    if host:
        fence = PegaProxManager._fence_entry(dict(entry, password='its-own-pw'), STORED)
        assert fence == {'type': 'ipmi', 'host': host, 'user': 'fence', 'password': 'its-own-pw'}


def test_an_ssh_fence_that_moves_leaves_the_stored_password_behind():
    stored = {'type': 'ssh', 'host': '10.8.0.2', 'user': 'root', 'password': 'node-pw'}

    assert PegaProxManager._fence_entry({'type': 'ssh', 'host': '10.8.0.2'}, stored)['password'] == 'node-pw'
    assert 'password' not in PegaProxManager._fence_entry({'type': 'ssh', 'host': '10.8.0.9'}, stored)


def _tenant_admin(cluster, monkeypatch):
    from pegaprox.utils import rbac
    cluster.seed.tenant('acme', ['c1'])
    monkeypatch.setattr(rbac, 'tenants_db', {})     # read again with acme in it
    user = cluster.seed.user('acme-admin', role='user', tenant_id='acme',
                             permissions=['cluster.view', 'ha.view', 'ha.config'])
    return cluster.api.as_user(user)


@pytest.mark.parametrize('who', ['admin', 'tenant admin'])
def test_a_fence_moved_to_another_bmc_without_its_password_is_refused(cluster, who, monkeypatch):
    assert cluster.client.put(URL, json={'fencing': {'pve2': STORED}}).status_code == 200
    client = cluster.client if who == 'admin' else _tenant_admin(cluster, monkeypatch)
    moved = {'type': 'ipmi', 'host': '10.20.0.77', 'user': 'fence'}

    r = client.put(URL, json={'fencing': {'pve2': moved}, 'recovery_delay': 77})

    assert r.status_code == 400, r.get_data(as_text=True)
    assert r.get_json()['code'] == 'HA_FENCING_INVALID'
    assert _stored(cluster)['fencing'] == {'pve2': STORED}
    assert _stored(cluster).get('recovery_delay') != 77
    assert cluster.mgr.ha_config['fencing'] == {'pve2': STORED}

    # the form of the same BMC still saves without the password
    r = client.put(URL, json={'fencing': {'pve2': dict(STORED, user='other', password='')}})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(cluster)['fencing']['pve2'] == dict(STORED, user='other')
    # and the new BMC with a password typed for it
    r = client.put(URL, json={'fencing': {'pve2': dict(moved, password='bmc77-pw')}})
    assert r.status_code == 200, r.get_data(as_text=True)
    assert _stored(cluster)['fencing']['pve2'] == dict(moved, password='bmc77-pw')
