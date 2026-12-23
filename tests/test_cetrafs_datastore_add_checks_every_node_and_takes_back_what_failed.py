"""The add of a cetrafs datastore (core/cetrafs_flows.add_datastore): what the caller sends is checked
first, every node of the datastore is checked before anything is written, the conf goes to the
first node before the others, Proxmox VE gets a shared directory storage with exactly the body
the OCFS2 datastores use (snapshot-as-volume-chain only when asked for), and a step that fails
takes back what was done before it.

The cluster is tests/_cetrafs_fakes.FakeCluster: its API through a fake manager, its nodes
answering the status script and the node script from their own state.

MK Dec 2026
"""
import pytest

from pegaprox.core import cetrafs, cetrafs_flows
from _cetrafs_fakes import DEV, SHIP, UUID, FakeCluster

SID = 'cetra1'
ACK = {'experimental_ack': True}


def params(**over):
    body = dict(ACK, storage=SID, device=DEV, **over)
    p, refused = cetrafs.add_params(body)
    assert refused is None, refused
    return p


def add(cl, ship=SHIP, **over):
    return cetrafs_flows.add_datastore(cl.mgr, cl.known, params(**over), cl.run, cl.fan, ship)


# --- what the caller sends -------------------------------------------------------------------

def test_without_the_acknowledgement_nothing_is_taken():
    for ack in (None, False, 'true', 1):
        body = {'storage': SID, 'device': DEV}
        if ack is not None:
            body['experimental_ack'] = ack
        p, refused = cetrafs.add_params(body)
        assert p is None and refused[0] == 409 and refused[2] == 'cetrafs_experimental_needs_ack'


@pytest.mark.parametrize('pre', ['falloc', 'full'])
def test_falloc_and_full_do_not_go_with_volume_chain(pre):
    p, refused = cetrafs.add_params(dict(ACK, storage=SID, device=DEV, snapshot_mode='volume-chain', preallocation=pre))
    assert p is None and refused[0] == 400 and 'volume-chain' in refused[1]
    assert cetrafs.add_params(dict(ACK, storage=SID, device=DEV, preallocation=pre))[1] is None


@pytest.mark.parametrize('body', [
    {'storage': 'bundle'}, {'storage': 'a'}, {'storage': '../x'}, {'storage': 'x;id'}, {'storage': None},
    # Proxmox VE takes lower case ids only: refused here, before any node mounts the volume
    {'storage': 'San1'}, {'storage': 'SAN1'},
    {'device': '/dev/sdb'}, {'device': '/dev/dm-3'}, {'device': None},
    {'snapshot_mode': 'internal'}, {'snapshot_mode': 'volume_chain'}, {'preallocation': 'thick'},
    {'nodes': 'n1'}, {'nodes': []}, {'nodes': ['n1', 'n1; id']},
    {'uuid': 'not-a-uuid'}, {'uuid': 7}, {'uuid': ''},
])
def test_a_value_the_add_does_not_take_is_refused_with_400(body):
    full = dict(ACK, storage=SID, device=DEV)
    full.update(body)
    p, refused = cetrafs.add_params(full)
    assert p is None and refused[0] == 400 and refused[2] == 'cetrafs_bad_request'


def test_the_defaults_are_qcow2_snapshots_and_metadata_preallocation():
    p = params()
    assert (p['snapshot_mode'], p['preallocation'], p['nodes']) == ('qcow2', 'metadata', None)


# --- the PVE storage -------------------------------------------------------------------------

def test_the_storage_is_the_directory_storage_body_the_ocfs2_datastores_use():
    cl = FakeCluster()
    status, ans = add(cl)
    assert status == 200 and ans['success'], ans
    posts = cl.pve('POST')
    assert posts == [('pve', 'POST', '/storage', {
        'storage': SID, 'type': 'dir', 'path': f'/mnt/pve/{SID}', 'content': 'images', 'is_mountpoint': 'yes',
        'shared': 1, 'preallocation': 'metadata', 'format': 'qcow2', 'nodes': 'n1,n2'})]
    assert (ans['uuid'], ans['nodes'], ans['path']) == (UUID, ['n1', 'n2'], f'/mnt/pve/{SID}')


def test_volume_chain_sets_snapshot_as_volume_chain_and_only_then():
    cl = FakeCluster()
    status, _ans = add(cl, snapshot_mode='volume-chain', preallocation='off')
    assert status == 200
    body = cl.pve('POST')[0][3]
    assert body['snapshot-as-volume-chain'] == 1 and body['preallocation'] == 'off'
    cl2 = FakeCluster()
    add(cl2)
    assert 'snapshot-as-volume-chain' not in cl2.pve('POST')[0][3]


def test_the_conf_goes_to_every_node_byte_for_byte_and_the_first_node_mounts_before_the_others():
    cl = FakeCluster(nodes=('n1', 'n2', 'n3'))
    status, _ans = add(cl)
    assert status == 200
    conf = cetrafs.datastore_conf(SID, DEV, UUID)
    assert all(cl.confs[n][SID] == conf for n in ('n1', 'n2', 'n3'))
    order = [c for c in cl.calls if c[0] == 'pve' or c[2] == 'up']
    assert [c[1] for c in order if c[0] == 'node'] == ['n1', 'n2', 'n3']
    # every node is checked before anything is written, the storage comes after the mounts
    kinds = [(c[0], c[2] if c[0] == 'node' else c[1]) for c in cl.calls]
    first_up = kinds.index(('node', 'up'))
    assert all(k == ('node', 'status') or k == ('node', 'check') for k in kinds[:first_up])
    assert kinds.index(('pve', 'POST')) > max(i for i, k in enumerate(kinds) if k == ('node', 'up'))


def test_the_storage_is_read_back_and_a_difference_takes_everything_back():
    cl = FakeCluster()
    real = cl._write

    def lossy(method, url, kw):
        r = real(method, url, kw)
        if method == 'POST':
            cl.storages[-1].pop('shared')
        return r
    cl.mgr._api_post.side_effect = lambda url, **kw: lossy('POST', url, kw)
    status, ans = add(cl)
    assert status == 502 and ans['step'] == 'verify' and 'shared' in ans['error']
    assert [c[1] for c in cl.pve()] == ['POST', 'DELETE']
    assert all(SID not in cl.confs[n] and SID not in cl.mounted[n] for n in ('n1', 'n2'))


# --- the checks before anything is written -------------------------------------------------

def test_an_id_proxmox_has_already_is_refused_before_any_login():
    cl = FakeCluster(storages=[{'storage': SID, 'type': 'nfs'}])
    status, ans = add(cl)
    assert status == 409 and ans['error_code'] == 'cetrafs_storage_exists'
    assert cl.steps() == [] and cl.pve('POST') == []


def test_a_node_that_is_offline_or_no_node_of_the_cluster_is_refused():
    cl = FakeCluster(nodes=('n1', 'n2', 'n3'), offline=('n3',))
    status, ans = add(cl, nodes=['n1', 'n3'])
    assert status == 409 and ans['error_code'] == 'cetrafs_node_offline' and ans['nodes'] == ['n3']
    status, ans = add(cl, nodes=['n1', 'n9'])
    assert status == 400 and cl.steps() == []


@pytest.mark.parametrize('where,over,code', [
    ('facts', dict(kernel='6.8.12-4-pve'), 'kernel_unsupported'),
    ('facts', dict(module='no', module_file='-', dkms=[]), 'module_missing'),
    ('facts', dict(bundle='none'), 'scripts_outdated'),
    ('facts', dict(bundle=f"{SHIP['version'] + 1} {SHIP['sha256']}"), 'scripts_outdated'),
    ('check', dict(device='no'), 'device_missing'),
    ('check', dict(fstype='-', uuid='-'), 'not_cetrafs'),
    ('check', dict(fstype='ext4', uuid='-'), 'not_cetrafs'),
    ('check', dict(link='other'), 'uuid_elsewhere'),
    ('check', dict(link='none'), 'uuid_elsewhere'),
    ('check', dict(used_at='/mnt/pve/old1'), 'device_in_use'),
    ('check', dict(mp='ext4'), 'mountpoint_busy'),
    ('check', dict(conf='yes'), 'conf_exists'),
])
def test_a_node_that_cannot_take_the_datastore_refuses_the_add_and_nothing_is_written(where, over, code):
    cl = FakeCluster()
    if where == 'facts':
        cl.over['n2'] = over
    else:
        cl.check_facts['n2'] = over
    status, ans = add(cl, nodes=['n1', 'n2'])
    assert status == 409 and ans['error_code'] == 'cetrafs_precheck_failed', ans
    assert [(r['node'], r['code']) for r in ans['refusals']] == [('n2', code)]
    assert cl.steps('up') == [] and cl.pve() == []


def test_nodes_that_see_different_volumes_at_that_path_refuse_the_add():
    cl = FakeCluster()
    cl.check_facts['n2'] = {'uuid': '0f0f0f0f-7a86-4e3f-aad4-03e8130999b7'}
    status, ans = add(cl)
    assert status == 409 and [r['code'] for r in ans['refusals']] == ['uuid_differs']
    assert cl.steps('up') == []


def test_another_volume_than_the_one_the_guided_add_named_refuses_the_add():
    # the LUN was replaced or formatted again on the storage system after the list or the format
    cl = FakeCluster()
    status, ans = add(cl, uuid='0f0f0f0f-7a86-4e3f-aad4-03e8130999b7')
    assert status == 409 and [r['code'] for r in ans['refusals']] == ['uuid_changed'], ans
    assert UUID in ans['refusals'][0]['text'] and cl.steps('up') == []
    # the volume it named, in any case, is the one added; without a uuid the add takes what it finds
    assert add(FakeCluster(), uuid=UUID.upper())[0] == 200
    assert add(FakeCluster())[0] == 200


def test_a_node_that_could_not_be_read_refuses_when_it_was_named():
    cl = FakeCluster()
    cl.over['n2'] = {'drop': ('module', 'module_file'), 'dkms_rc': '124'}
    cl.answers[('n2', 'check')] = (124, '')
    status, ans = add(cl, nodes=['n1', 'n2'])
    assert status == 409
    assert {r['code'] for r in ans['refusals'] if r['node'] == 'n2'} >= {'module_missing', 'check_failed'}


def test_without_a_node_list_the_nodes_without_the_module_are_left_out_and_named():
    cl = FakeCluster(nodes=('n1', 'n2', 'n3'))
    cl.over['n3'] = dict(module='no', module_file='-', dkms=[])
    status, ans = add(cl)
    assert status == 200, ans
    assert ans['nodes'] == ['n1', 'n2'] and [s['node'] for s in ans['skipped']] == ['n3']
    assert cl.pve('POST')[0][3]['nodes'] == 'n1,n2' and SID not in cl.confs['n3']


def test_a_bundle_this_pegaprox_cannot_read_refuses_before_any_login():
    cl = FakeCluster()
    status, ans = add(cl, ship=None)
    assert status == 500 and ans['error_code'] == 'cetrafs_bundle_unreadable' and cl.steps() == []


# --- the rollback --------------------------------------------------------------------------

def test_a_node_that_does_not_mount_takes_every_node_back_and_no_storage_is_made():
    cl = FakeCluster(nodes=('n1', 'n2', 'n3'))
    cl.answers[('n2', 'up')] = (5, 'log: pegaprox-cetrafs@cetra1: mount of the device failed (exit 32)\n'
                                   'PP_ERR start-failed 1\n')
    status, ans = add(cl)
    assert status == 502 and ans['error_code'] == 'cetrafs_add_failed' and ans['step'] == 'mount'
    assert ans['error'].startswith('n2 did not mount cetra1')
    by = {r['node']: r for r in ans['results']}
    assert by['n2']['error_code'] == 'start-failed' and by['n2']['log']
    assert sorted(n for n, _a in cl.steps('stop')) == ['n1', 'n2', 'n3']
    assert sorted(n for n, _a in cl.steps('drop')) == ['n1', 'n2', 'n3']
    assert cl.pve() == []
    assert all(SID not in cl.confs[n] for n in ('n1', 'n2', 'n3'))
    assert all(r['ok'] for r in ans['rollback'])


def test_a_first_node_that_does_not_mount_spares_the_others():
    cl = FakeCluster(nodes=('n1', 'n2'))
    cl.answers[('n1', 'up')] = (5, 'PP_ERR start-failed 1\n')
    status, ans = add(cl)
    assert status == 502 and ans['step'] == 'mount'
    assert cl.steps('up') == [('n1', 'up')]
    assert [n for n, _a in cl.steps('drop')] == ['n1']


def test_a_storage_proxmox_refuses_takes_the_units_and_confs_back():
    cl = FakeCluster()
    cl.write_fails[('POST', '/storage')] = 'storage ID already defined'
    status, ans = add(cl)
    assert status == 502 and ans['step'] == 'storage' and 'already defined' in ans['error']
    assert sorted(n for n, _a in cl.steps('drop')) == ['n1', 'n2']
    assert all(SID not in cl.confs[n] for n in ('n1', 'n2'))


def test_what_the_rollback_could_not_take_back_is_named():
    cl = FakeCluster()
    cl.answers[('n2', 'up')] = (5, 'PP_ERR start-failed 1\n')
    cl.busy.add('n1')
    status, ans = add(cl)
    assert status == 502
    left = [r for r in ans['rollback'] if not r['ok']]
    assert [r['node'] for r in left] == ['n1'] and left[0]['holders']


def test_a_storage_whose_answer_got_lost_is_read_back_and_kept_when_it_is_there():
    # Proxmox VE created it, the answer did not come: rolling the mounts back would leave the
    # entry without its mounts, and the next add refused the id (bot round of PR 1451)
    cl = FakeCluster()
    cl.lost.add(('POST', '/storage'))
    status, ans = add(cl)
    assert status == 200 and ans['success'], ans
    assert [s['storage'] for s in cl.storages].count(SID) == 1 and cl.steps('drop') == []
    assert all(SID in cl.confs[n] for n in ('n1', 'n2'))


def test_a_lost_answer_with_an_unreadable_list_says_it_is_unconfirmed():
    cl = FakeCluster()
    cl.lost.add(('POST', '/storage'))
    real = cl._get

    def get(url, **kw):
        # the list answers before the write, not after it
        if url.endswith('/storage') and cl.pve('POST'):
            raise ConnectionError('down')
        return real(url, **kw)
    cl.mgr._api_get.side_effect = get
    status, ans = add(cl)
    assert status == 502 and ans['step'] == 'storage' and ans.get('unconfirmed') is True, ans
    assert 'check whether' in ans['error']


# --- whose entry it is (the second bot round of PR 1451) ---------------------------------------

def _another_comes_first(cl, entry):
    # another writer (the generic create route) makes the id between the add's own look and its
    # POST: Proxmox VE refuses the second one
    real = cl.mgr._api_post.side_effect

    def post(url, **kw):
        if url.endswith('/storage') and not any(s['storage'] == SID for s in cl.storages):
            cl.storages.append(dict(entry, storage=SID))
            cl.write_fails[('POST', '/storage')] = f"storage ID '{SID}' already defined"
        return real(url, **kw)
    cl.mgr._api_post.side_effect = post


def test_an_entry_proxmox_refused_is_never_taken_for_this_adds_own():
    cl = FakeCluster()
    _another_comes_first(cl, {'type': 'nfs', 'path': f'/mnt/pve/{SID}', 'server': '192.0.2.7'})
    status, ans = add(cl)
    assert status == 502 and ans['step'] == 'storage' and 'already defined' in ans['error'], ans
    # the other entry stays, and the add took back only its own mounts
    assert cl.pve('DELETE') == [] and [s['type'] for s in cl.storages if s['storage'] == SID] == ['nfs']
    assert sorted(n for n, _a in cl.steps('drop')) == ['n1', 'n2']


def test_a_lost_answer_with_an_entry_that_reads_otherwise_leaves_that_entry_alone():
    # no answer came, and the entry of that id is not the one asked for: it may be another's
    cl = FakeCluster()
    cl.lost.add(('POST', '/storage'))
    real = cl.mgr._api_post.side_effect

    def post(url, **kw):
        out = None
        try:
            out = real(url, **kw)
        finally:
            # what came in is another shape (a generic create won the race)
            for s in cl.storages:
                if s['storage'] == SID:
                    s.update(type='nfs', path='/srv/other')
        return out
    cl.mgr._api_post.side_effect = post
    status, ans = add(cl)
    assert status == 502 and ans['step'] == 'verify' and ans.get('unconfirmed') is True, ans
    assert cl.pve('DELETE') == [] and any(s['storage'] == SID for s in cl.storages)
    kept = [r for r in ans['rollback'] if r['node'] is None]
    assert kept and 'was not deleted' in kept[0]['error']
    assert sorted(n for n, _a in cl.steps('drop')) == ['n1', 'n2']


def test_an_entry_this_add_created_that_reads_otherwise_is_deleted_again():
    # its POST answered 200: the entry is the add's own, whatever it reads back as
    cl = FakeCluster()
    real = cl.mgr._api_post.side_effect

    def post(url, **kw):
        out = real(url, **kw)
        for s in cl.storages:
            if s['storage'] == SID:
                s['shared'] = '0'
        return out
    cl.mgr._api_post.side_effect = post
    status, ans = add(cl)
    assert status == 502 and ans['step'] == 'verify' and 'unconfirmed' not in ans, ans
    assert [c[2] for c in cl.pve('DELETE')] == [f'/storage/{SID}'] and not any(s['storage'] == SID for s in cl.storages)


@pytest.mark.parametrize('code,lost', [(500, False), (400, False), (403, False), (502, True), (504, True),
                                       (596, True), (None, True)])
def test_only_an_answer_proxmox_did_not_give_counts_as_lost(code, lost):
    from unittest.mock import MagicMock
    m = MagicMock()
    m.host, m.api_port = '192.0.2.10', 8006
    if code is None:
        m._api_post.side_effect = ConnectionError('down')
    else:
        r = MagicMock()
        r.status_code, r.text = code, '{"data":null,"message":"no"}'
        m._api_post.return_value = r
    ok, _why, got = cetrafs_flows._send(m, 'POST', '/storage', {})
    assert ok is False and got is lost
