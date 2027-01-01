"""A re-configure that moves a cluster clears its nodes' own root passwords (#1136), also
when the body names XCP-ng, and a switch of the platform counts as a move by itself.

The rows in cluster_node_credentials belong to the cluster id, which a re-configure
keeps, while cluster_type comes from the body. A move judged only for Proxmox VE let a
caller point the cluster at a host of their own as a pool, rows kept, then switch it
back at that same address - no move any more - and the stored root passwords went to
that host's sshd.
MK Jan 2027
"""
import pytest

from test_node_credentials_1136 import CID, PW_B, _audit, _fresh, reconfigure  # noqa: F401


class _Pool:
    cluster_type = 'xcpng'
    connection_error = None
    _token_auto_created = False

    def __init__(self, cid, config):
        self.id, self.config = cid, config

    def connect(self):
        return True

    def start(self):
        pass

    def stop(self):
        pass


@pytest.fixture
def pool(monkeypatch):
    import pegaprox.api.clusters as clusters_api
    monkeypatch.setattr('pegaprox.core.xcpng.XcpngManager', _Pool)
    monkeypatch.setattr(clusters_api, 'XENAPI_AVAILABLE', True)


def test_a_move_as_a_pool_clears_them_and_the_way_back_finds_none(reconfigure, pool, db):
    r = reconfigure(cluster_type='xcpng', host='192.0.2.50')
    assert r.status_code == 200, r.data
    assert r.get_json()['node_passwords_cleared'] == ['pve2']
    assert db.node_credential_secrets(CID) == {}
    assert _audit(db, 'cluster.node_credential_removed')

    r = reconfigure(cluster_type='proxmox', host='192.0.2.50')
    assert r.status_code == 200, r.data
    assert db.node_credential_secrets(CID) == {}


def test_another_platform_at_the_same_host_is_a_move(reconfigure, pool, db):
    r = reconfigure(cluster_type='xcpng')
    assert r.status_code == 200, r.data
    assert r.get_json()['node_passwords_cleared'] == ['pve2']
    assert db.node_credential_secrets(CID) == {}
    assert 'cluster_type' in _audit(db, 'cluster.node_credential_removed')[0]['details']


def test_the_same_platform_at_the_same_host_keeps_them(reconfigure, db):
    r = reconfigure(cluster_type='proxmox')
    assert r.status_code == 200, r.data
    assert 'node_passwords_cleared' not in r.get_json()
    assert db.node_credential_secrets(CID) == {'pve2': PW_B}
