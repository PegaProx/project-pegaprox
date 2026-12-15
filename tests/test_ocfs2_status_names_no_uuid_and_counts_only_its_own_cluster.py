"""The status of one cluster carries neither a filesystem UUID as a datastore name nor the
totals of the status loop over the other clusters of the installation.

A found datastore with no label, no PVE storage and a mountpoint that is no storage id was
named after its UUID, and that name went to callers without cluster.admin and into the alert
texts. The loop's counters span every cluster, so a cluster admin learned how many domains
the clusters of others run.
"""
from pegaprox.background import ocfs2_health as H

UUID = '0123456789ABCDEF0123456789ABCDEF'


def _found(mountpoint, uuid=UUID, label=None, storages=()):
    return {'nodes': {'node1': {'local_number': 1}}, 'members': ['node1'], 'dead_threshold': 31,
            'cluster_name': 'ppabcdefghij',
            'datastores': [{'mountpoint': mountpoint, 'uuid': uuid, 'wwid': 'wwid' + uuid[:8],
                            'label': label, 'storages': list(storages)}]}


def test_a_datastore_without_any_name_is_not_named_after_its_uuid():
    rec = H._record(_found('/srv/1'), {})
    ds, = rec['datastores']
    assert ds['storeid'] == '(unnamed 1)' and ds['uuid'] == UUID
    view = H.public_view({'domain': 'ppabcdefghij', 'managed': False, 'state': 'pending',
                          'datastores': rec['datastores']})
    assert UUID not in repr(view)


def test_a_label_or_a_storage_still_names_it():
    assert H._record(_found('/srv/1', label='vmstore'), {})['datastores'][0]['storeid'] == 'vmstore'
    assert H._record(_found('/srv/1', storages=['sanstore']), {})['datastores'][0]['storeid'] == 'sanstore'
    assert H._record(_found('/mnt/pve/sanstore'), {})['datastores'][0]['storeid'] == 'sanstore'


def test_the_cycle_of_a_cluster_counts_its_own_domains_only(monkeypatch):
    monkeypatch.setattr(H.ocfs2_state, 'list_domains', lambda cid: [])
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_cycle', {'running': False, 'started': 't0', 'finished': 't1',
                                      'duration_s': 4.2, 'domains': 7, 'skipped': 3})
    rec = H._record(_found('/mnt/pve/sanstore'), {})
    monkeypatch.setattr(H, '_discovered', {
        'mine': {'at': 't0', 'domains': {'ppaaaaaaaaaa': rec, 'ppbbbbbbbbbb': rec}},
        'theirs': {'at': 't0', 'domains': {f'ppc{i:09d}': rec for i in range(5)}},
    })
    cycle = H.status('mine')['cycle']
    assert cycle == {'running': False, 'started': 't0', 'finished': 't1', 'domains': 2}
