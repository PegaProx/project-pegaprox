"""The call that makes a pool or a network on the members (the finalize, or the one call of a
standalone server) and got no answer is not followed by a take-back. Incus goes on without the
client (storagePoolsPostCluster marks the pool Errored, then asks the members, none of it on
the request's context) and ends it Created or Errored: a DELETE now would come in under that
work. The answer is 504 INCUS_POOL_UNKNOWN / INCUS_NETWORK_UNKNOWN, look at the list. A
finalize Incus refused is still taken back, as before.

On the lab fake. MK Dec 2026 (#542, phase 2)
"""
from _incus_fake import IncusFake
from _incus_infra_env import ADMIN, _no_claims_left, lab, manager, mgr  # noqa: F401


def _lost_finalize(mgr, lab, monkeypatch, path):
    """The POST without ?target (the finalize) never gets its answer: the connection goes
    before Incus took it, the pending rows stay as Incus would still have them."""
    post = mgr._client.post

    def lossy(p, body=None, **kw):
        if kw.get('target') is None and p.endswith(path):
            lab.fail(path, kind='reset', method='POST', exact=True, times=1)
        return post(p, body, **kw)
    monkeypatch.setattr(mgr._client, 'post', lossy)


def _deletes(fake, path):
    return [c for c in fake.calls if c.method == 'DELETE' and c.path == path]


def test_a_pool_finalize_without_an_answer_is_not_taken_back(mgr, lab, monkeypatch):
    _lost_finalize(mgr, lab, monkeypatch, '/1.0/storage-pools')
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN)
    assert (r['success'], r['http_status'], r['code']) == (False, 504, 'INCUS_POOL_UNKNOWN'), r
    assert 'may still be formatting' in r['error'] and 'pool list' in r['error']
    assert _deletes(lab, '/1.0/storage-pools/p1') == []
    assert 'p1' in lab.pools


def test_a_pool_finalize_incus_refused_is_still_taken_back(mgr, lab):
    lab.fail_pool_on('incus-3', 'Failed to create storage pool: the fake was told to')
    lab.clear_calls()
    r = mgr.create_storage_pool('p1', 'dir', caller=ADMIN)
    assert r['success'] is False and r['taken_back'] is True, r
    assert _deletes(lab, '/1.0/storage-pools/p1') and 'p1' not in lab.pools


def test_a_standalone_pool_without_an_answer_is_not_taken_back(db, monkeypatch):
    with IncusFake(clustered=False) as fake:
        m = manager(fake)
        try:
            _lost_finalize(m, fake, monkeypatch, '/1.0/storage-pools')
            fake.clear_calls()
            r = m.create_storage_pool('p2', 'dir', caller=ADMIN)
            assert (r['http_status'], r['code']) == (504, 'INCUS_POOL_UNKNOWN'), r
            assert _deletes(fake, '/1.0/storage-pools/p2') == []
        finally:
            m.stop()


def test_a_network_finalize_without_an_answer_is_not_taken_back(mgr, lab, monkeypatch):
    _lost_finalize(mgr, lab, monkeypatch, '/1.0/networks')
    lab.clear_calls()
    r = mgr.create_network('br9', {'ipv4.address': '10.99.0.1/24'}, caller=ADMIN)
    assert (r['success'], r['http_status'], r['code']) == (False, 504, 'INCUS_NETWORK_UNKNOWN'), r
    assert 'network list' in r['error']
    assert _deletes(lab, '/1.0/networks/br9') == []
    assert 'br9' in lab.networks
