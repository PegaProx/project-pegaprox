"""The members of an Incus cluster are its fallback hosts.

A trust token names the member it was made on and no other (lab, Incus 7.0.2, three
members: `addresses` held one). A cluster added with one knew a single address, and with
that member's daemon stopped it went offline after its failures while the other two
served on. Every member answers with the cluster certificate PegaProx pins, so the
members' addresses are learnt as fallback hosts the way a Proxmox VE cluster's nodes are:
added, never dropped, by the rule of what PegaProx dials, stored where it acts.
MK Dec 2026 (#542)
"""
import pytest
from _incus_env import manager_from_db, store, trusted_identity
from _incus_fake import IncusFake
from pegaprox.core.incus import IncusManager
from pegaprox.models.tasks import PegaProxConfig

CID = 'inc0fall'


@pytest.fixture
def pair():
    """Two members of one cluster: two fakes with the same certificate, each listing both."""
    a = IncusFake(server_name='incus1').start()
    b = IncusFake(server_name='incus2', cert=(a.cert_pem, a.key_pem)).start()
    for f in (a, b):
        f.members.clear()
        f.add_member('incus1', url=f'https://{a.host}:{a.port}')
        f.add_member('incus2', url=f'https://{b.host}:{b.port}')
    yield a, b
    a.stop()
    b.stop()


def _mgr(a, b, **cfg):
    ident = trusted_identity(a)
    b.trust(ident['client_cert_pem'], name='pegaprox')
    config = PegaProxConfig(dict({'name': 'lab', 'host': a.host, 'api_port': a.port,
                                  'user': 'pegaprox', 'cluster_type': 'incus'}, **cfg))
    return IncusManager(CID, config, identity=ident)


def test_the_other_member_becomes_a_fallback_host_and_takes_over(pair):
    a, b = pair
    mgr = _mgr(a, b)
    assert mgr.connect(), mgr.connection_error
    mgr._refresh_members(mgr._client)

    assert mgr.config.fallback_hosts == [f'{b.host}:{b.port}']
    # the member the cluster was added at goes away: the next connect reaches the other
    a.stop()
    assert mgr.connect(), mgr.connection_error
    assert mgr._client.port == b.port
    mgr.stop()


def test_what_the_admin_set_stays_first_and_nothing_twice(pair):
    a, b = pair
    mgr = _mgr(a, b, fallback_hosts=['10.0.0.9', f'{b.host}:{b.port}'])
    assert mgr.connect()
    mgr._refresh_members(mgr._client)
    mgr._refresh_members(mgr._client)

    assert mgr.config.fallback_hosts == ['10.0.0.9', f'{b.host}:{b.port}']
    mgr.stop()


@pytest.mark.parametrize('url', ['https://169.254.169.254:8443', 'https://169.254.10.1:8443',
                                 'https://[fe80::1]:8443', 'http://10.0.0.7:8443'])
def test_a_member_address_pegaprox_does_not_dial_is_not_taken(pair, url):
    a, b = pair
    a.members['incus2']['url'] = url
    a.members['incus2']['_url_set'] = True
    mgr = _mgr(a, b)
    assert mgr.connect()
    mgr._refresh_members(mgr._client)

    assert mgr.config.fallback_hosts in ([], None)
    mgr.stop()


def test_a_standalone_server_learns_nothing():
    f = IncusFake(server_name='solo', clustered=False).start()
    try:
        ident = trusted_identity(f)
        mgr = IncusManager(CID, PegaProxConfig({'name': 'solo', 'host': f.host, 'api_port': f.port,
                                                'user': 'pegaprox', 'cluster_type': 'incus'}), identity=ident)
        assert mgr.connect()
        mgr._refresh_members(mgr._client)
        assert not mgr.config.fallback_hosts
        mgr.stop()
    finally:
        f.stop()


def test_they_are_stored_with_the_cluster(pair, db, monkeypatch):
    """Where this instance acts, save_config writes them into the clusters row, so a start
    with the first member down knows the others already."""
    from pegaprox import globals as g
    a, b = pair
    ident = trusted_identity(a)
    b.trust(ident['client_cert_pem'], name='pegaprox')
    store(db, CID, a, ident)
    mgr = manager_from_db(db, CID)
    monkeypatch.setitem(g.cluster_managers, CID, mgr)
    try:
        assert mgr.connect(), mgr.connection_error
        mgr._refresh_members(mgr._client)
        assert db.get_cluster(CID)['fallback_hosts'] == [f'{b.host}:{b.port}']
    finally:
        mgr.stop()
