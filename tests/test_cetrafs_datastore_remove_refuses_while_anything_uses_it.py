"""The remove of a cetrafs datastore (core/cetrafs_flows.remove_datastore): refused while a guest, a volume,
a backup job or an HA resource uses the storage, and while a node of it cannot be read; then
disabled, stopped on every node (a busy mount refuses and everything comes back up), deleted,
and the units and confs taken off the nodes. A storage of the upstream plugin type and a
directory storage no conf names are never written; a conf left without its storage is cleaned.

MK Dec 2026
"""
from pegaprox.core import cetrafs_flows
from _cetrafs_fakes import PLUGIN_STORAGE, SID, FakeCluster


class Refused:
    """A cluster API answer that is no answer."""
    status_code = 500
    text = ''

    def json(self):
        return {'data': None}


def remove(cl, sid=SID):
    return cetrafs_flows.remove_datastore(cl.mgr, cl.known, sid, cl.run, cl.fan)


def ours(**kw):
    cl = FakeCluster(**kw)
    cl.with_datastore()
    return cl


def test_a_datastore_nothing_uses_is_disabled_stopped_deleted_and_taken_off_the_nodes():
    cl = ours()
    status, ans = remove(cl)
    assert status == 200 and ans['success'], ans
    pve = [(c[1], c[2], c[3]) for c in cl.pve()]
    assert pve == [('PUT', f'/storage/{SID}', {'disable': 1}), ('DELETE', f'/storage/{SID}', None)]
    order = [(c[0], c[1] if c[0] == 'pve' else c[2]) for c in cl.calls if c[0] == 'pve' or c[2] in ('stop', 'drop')]
    assert order == [('pve', 'PUT'), ('node', 'stop'), ('node', 'stop'), ('pve', 'DELETE'), ('node', 'drop'),
                     ('node', 'drop')]
    assert all(not cl.confs[n] and not cl.mounted[n] for n in ('n1', 'n2'))
    assert [s['storage'] for s in cl.storages] == ['local']


def test_a_guest_with_a_disk_on_it_refuses_the_remove_and_nothing_is_changed():
    cl = ours()
    cl.guests = [{'vmid': 100, 'node': 'n1', 'type': 'qemu'}]
    cl.configs[100] = {'scsi0': f'{SID}:100/vm-100-disk-0.qcow2,size=32G', 'name': 'web1'}
    status, ans = remove(cl)
    assert status == 409 and ans['error_code'] == 'cetrafs_in_use', ans
    assert any(r['code'] == 'guest_uses_storage' and '100' in r['text'] for r in ans['refusals'])
    assert cl.pve() == [] and cl.steps('stop') == [] and cl.steps('drop') == []


def test_a_volume_left_on_it_refuses_the_remove_too():
    cl = ours()
    cl.content[SID] = [{'volid': f'{SID}:100/vm-100-disk-1.qcow2', 'content': 'images'}]
    status, ans = remove(cl)
    assert status == 409 and any(r['code'] == 'storage_has_volumes' for r in ans['refusals'])
    assert cl.pve() == []


def test_guests_that_could_not_be_listed_refuse_the_remove():
    cl = ours()
    real = cl._get
    cl.mgr._api_get.side_effect = lambda url, **kw: (Refused() if url.endswith('/cluster/resources?type=vm')
                                                    else real(url, **kw))
    status, ans = remove(cl)
    assert status == 409 and any(r['code'] == 'refs_unreadable' for r in ans['refusals'])
    assert cl.pve() == []


def test_a_busy_mount_refuses_and_brings_every_node_and_the_storage_back():
    cl = ours(nodes=('n1', 'n2', 'n3'))
    cl.busy.add('n2')
    status, ans = remove(cl)
    assert status == 409 and ans['error_code'] == 'cetrafs_busy' and ans['step'] == 'stop', ans
    by = {r['node']: r for r in ans['results']}
    assert by['n2']['error_code'] == 'still-mounted' and by['n2']['holders']
    # n2 too: its refused stop left the unit failed, and the start of a mounted volume puts it back
    assert sorted(n for n, _a in cl.steps('start')) == ['n1', 'n2', 'n3']
    assert ans['rollback'] == []
    assert [(c[1], c[3]) for c in cl.pve()] == [('PUT', {'disable': 1}), ('PUT', {'delete': 'disable'})]
    assert cl.steps('drop') == [] and any(s['storage'] == SID for s in cl.storages)
    assert all(SID in cl.mounted[n] for n in ('n1', 'n2', 'n3'))
    assert 'disable' not in next(s for s in cl.storages if s['storage'] == SID)


def test_a_stop_that_does_not_answer_in_time_brings_every_node_and_the_storage_back():
    cl = ours(nodes=('n1', 'n2', 'n3'))
    cl.answers[('n3', 'stop')] = (124, '')
    status, ans = remove(cl)
    assert status == 502 and ans['error_code'] == 'cetrafs_remove_failed' and ans['step'] == 'stop', ans
    assert 'n3' in ans['error'] and 'in time' in ans['error']
    assert sorted(n for n, _a in cl.steps('start')) == ['n1', 'n2', 'n3']
    assert [(c[1], c[3]) for c in cl.pve()] == [('PUT', {'disable': 1}), ('PUT', {'delete': 'disable'})]
    assert cl.steps('drop') == [] and all(SID in cl.mounted[n] for n in ('n1', 'n2', 'n3'))


def test_a_delete_proxmox_refuses_brings_the_units_back():
    cl = ours()
    cl.write_fails[('DELETE', f'/storage/{SID}')] = 'storage is locked'
    status, ans = remove(cl)
    assert status == 502 and ans['step'] == 'storage' and 'locked' in ans['error']
    assert sorted(n for n, _a in cl.steps('start')) == ['n1', 'n2'] and cl.steps('drop') == []


def test_a_node_of_the_datastore_that_cannot_be_read_refuses_the_remove():
    cl = ours(nodes=('n1', 'n2', 'n3'), offline=('n3',))
    status, ans = remove(cl)
    assert status == 409 and ans['error_code'] == 'cetrafs_node_unreachable' and ans['nodes'] == ['n3']
    # it is not removed later by itself: the operator asks again (the second bot round of PR 1451)
    assert 'nothing was removed; remove it again once every node of it answers' in ans['error'], ans['error']
    assert cl.pve() == [] and cl.steps('stop') == []


def test_a_storage_of_the_plugin_type_is_never_written():
    cl = FakeCluster(storages=[PLUGIN_STORAGE])
    status, ans = remove(cl, 'old1')
    assert status == 409 and ans['error_code'] == 'cetrafs_plugin_storage'
    assert cl.pve() == [] and cl.steps() == []


def test_a_directory_storage_no_conf_names_is_left_alone():
    cl = FakeCluster(storages=[{'storage': 'nas', 'type': 'dir', 'path': '/mnt/pve/nas', 'shared': 1}])
    status, ans = remove(cl, 'nas')
    assert status == 404 and ans['error_code'] == 'cetrafs_not_a_datastore'
    assert cl.pve() == [] and cl.steps('stop') == [] and cl.steps('drop') == []
    status, ans = remove(cl, 'nfs1')
    assert status == 404


def test_a_storage_of_another_type_is_no_datastore():
    cl = FakeCluster(storages=[{'storage': SID, 'type': 'nfs', 'server': '192.0.2.5'}])
    status, ans = remove(cl)
    assert status == 404 and cl.steps() == [] and cl.pve() == []


def test_a_conf_left_without_its_storage_is_cleaned_without_touching_proxmox():
    cl = ours()
    cl.storages = [s for s in cl.storages if s['storage'] != SID]
    cl.mounted['n1'].discard(SID)
    status, ans = remove(cl)
    assert status == 200 and ans['nodes'] == ['n1', 'n2'], ans
    assert cl.pve() == []
    assert all(not cl.confs[n] for n in ('n1', 'n2'))


def test_a_drop_that_fails_after_the_delete_says_to_remove_again():
    cl = ours()
    cl.answers[('n2', 'drop')] = (5, 'PP_ERR disable-failed\n')
    status, ans = remove(cl)
    assert status == 502 and ans['step'] == 'drop' and 'remove it again' in ans['error']
    assert not any(s['storage'] == SID for s in cl.storages)
    # what is left is an orphan, and the next remove cleans it
    del cl.answers[('n2', 'drop')]
    status, ans = remove(cl)
    assert status == 200 and ans['nodes'] == ['n2']


def test_a_datastore_mounted_on_no_node_is_removed_without_its_content_but_not_past_a_guest():
    # Proxmox VE lists no content of a directory storage that is not mounted (is_mountpoint)
    cl = ours()
    for n in ('n1', 'n2'):
        cl.mounted[n].clear()
    real = cl._get
    cl.mgr._api_get.side_effect = lambda url, **kw: Refused() if url.endswith('/content') else real(url, **kw)
    cl.guests = [{'vmid': 100, 'node': 'n1', 'type': 'qemu'}]
    cl.configs[100] = {'scsi0': f'{SID}:100/vm-100-disk-0.qcow2'}
    status, ans = remove(cl)
    assert status == 409 and [r['code'] for r in ans['refusals']] == ['guest_uses_storage']
    cl.configs[100] = {'scsi0': 'local:100/vm-100-disk-0.qcow2'}
    status, ans = remove(cl)
    assert status == 200 and ans['content_checked'] is False, ans


def test_a_mounted_datastore_whose_content_cannot_be_read_is_not_removed():
    cl = ours()
    real = cl._get
    cl.mgr._api_get.side_effect = lambda url, **kw: Refused() if url.endswith('/content') else real(url, **kw)
    status, ans = remove(cl)
    assert status == 409 and any(r['code'] == 'refs_unreadable' for r in ans['refusals'])
    assert cl.pve() == []


def test_a_disabled_datastore_whose_content_proxmox_does_not_list_is_not_removed():
    cl = ours()
    next(s for s in cl.storages if s['storage'] == SID)['disable'] = 1
    real = cl._get
    cl.mgr._api_get.side_effect = lambda url, **kw: Refused() if url.endswith('/content') else real(url, **kw)
    status, ans = remove(cl)
    texts = [r['text'] for r in ans['refusals'] if r['code'] == 'refs_unreadable']
    assert status == 409 and texts and texts[0].endswith('enable it and remove the datastore again.'), ans
    assert cl.pve() == []


def test_a_failed_remove_leaves_a_disabled_datastore_disabled_and_its_units_as_they_were():
    # the operator had disabled it and stopped it on n1: a delete Proxmox VE refuses must not
    # make it available again, nor mount it where it was not
    cl = ours()
    next(s for s in cl.storages if s['storage'] == SID)['disable'] = 1
    cl.mounted['n1'].discard(SID)
    cl.write_fails[('DELETE', f'/storage/{SID}')] = 'storage is locked'
    status, ans = remove(cl)
    assert status == 502 and ans['step'] == 'storage', ans
    assert ('PUT', f'/storage/{SID}', {'delete': 'disable'}) not in [(c[1], c[2], c[3]) for c in cl.pve()]
    assert [n for n, _a in cl.steps('start')] == ['n2']


def test_a_failed_remove_of_an_enabled_datastore_enables_it_again():
    cl = ours()
    cl.write_fails[('DELETE', f'/storage/{SID}')] = 'storage is locked'
    status, ans = remove(cl)
    assert ('PUT', f'/storage/{SID}', {'delete': 'disable'}) in [(c[1], c[2], c[3]) for c in cl.pve()]


def test_a_delete_whose_answer_got_lost_is_read_back_and_the_remove_goes_on():
    cl = ours()
    cl.lost.add(('DELETE', f'/storage/{SID}'))
    status, ans = remove(cl)
    assert status == 200 and ans['success'], ans
    assert cl.steps('start') == [] and sorted(n for n, _a in cl.steps('drop')) == ['n1', 'n2']


# --- a disable whose answer got lost (the second bot round of PR 1451) -------------------------

def test_a_disable_whose_answer_got_lost_turns_the_storage_on_again():
    # the disable may have been done: left as it is the datastore stays off for its guests, and
    # the next remove would take the off for the operator's own choice
    cl = ours()
    cl.lost.add(('PUT', f'/storage/{SID}'))
    real = cl.mgr._api_put.side_effect

    def put(url, **kw):
        if kw.get('data') == {'delete': 'disable'}:
            cl.lost.discard(('PUT', f'/storage/{SID}'))
        return real(url, **kw)
    cl.mgr._api_put.side_effect = put
    status, ans = remove(cl)
    assert status == 502 and ans['step'] == 'disable' and ans.get('unconfirmed') is True, ans
    puts = [c[3] for c in cl.pve('PUT')]
    assert puts == [{'disable': 1}, {'delete': 'disable'}], puts
    assert 'disable' not in next(s for s in cl.storages if s['storage'] == SID)
    assert cl.steps('stop') == [] and ans['rollback'] == []


def test_a_refused_disable_changes_nothing_and_an_operators_disable_stays():
    cl = ours()
    cl.write_fails[('PUT', f'/storage/{SID}')] = 'storage is locked'
    status, ans = remove(cl)
    assert status == 502 and ans['step'] == 'disable' and 'unconfirmed' not in ans
    assert [c[3] for c in cl.pve('PUT')] == [{'disable': 1}]
    # lost, but it was off before the remove: it stays off
    cl = FakeCluster()
    cl.with_datastore(disable='1')
    cl.lost.add(('PUT', f'/storage/{SID}'))
    status, ans = remove(cl)
    assert ans['step'] == 'disable' and [c[3] for c in cl.pve('PUT')] == [{'disable': 1}]

