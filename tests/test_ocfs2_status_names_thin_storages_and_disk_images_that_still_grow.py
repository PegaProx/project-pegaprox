"""Disks that grow at their end, as the OCFS2 status names them (ocfs2_eval.storage_items,
ocfs2_datapath.growing_items, the probe section images).

On the kernels the lab ran, a direct write that allocates a new 1 MiB cluster past the end of
a file has the rest of that cluster zeroed through the page cache, and a journal commit in
that moment drops the zeros unwritten: the cluster shows its old contents, a deleted file of
another guest maybe, and a later direct write into it is lost. A growing image with cache
none or directsync meets that at every new qcow2 refcount block or L2 table. Whatever gives
an image its full length before the guest writes avoids it: qcow2 with metadata, falloc or
full, and raw, which Proxmox VE makes at its full length.

  * a storage on a datastore that makes thin disks is critical (preallocation_exposes_writes);
    metadata, falloc and full are a note of how it allocates
  * an image whose file is shorter than its virtual size still grows: images_growing per
    datastore, critical while a running guest writes to one with direct I/O, a warning
    otherwise; images at their full length and base images are not counted
  * the lengths come from the probe, the virtual sizes from the content list of the same look;
    when no node lists the lengths while there are images to judge, that part is unknown
  * the fill level has nothing to do with it

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D, ocfs2_eval as E, ocfs2_probe as P

GIB = 1024 ** 3
MP = '/mnt/pve/ocfsdata'
GOOD = {'pve': '9.3.1', 'fw': N.cluster_fw()}
# what a thin 32 GiB qcow2 with 2 GiB written is long, and one made with metadata
THIN = 2 * GIB + 196608
FULL = 32 * GIB + 5636096


def _vol(vmid, name, size=32 * GIB, fmt='qcow2', sid='ocfsdata'):
    return {'volid': f'{sid}:{vmid}/{name}', 'vmid': vmid, 'content': 'images', 'format': fmt, 'size': size,
            'used': 2 * GIB}


def _lists(rows, chain=()):
    def read(path):
        if path.endswith('/storage/ocfsdata/content'):
            return [dict(r) for r in rows]
        if path.endswith('/storage/ocfschain/content'):
            return [dict(r) for r in chain]
        return None
    return read


def _images(files, mount=MP, end='img rc 0'):
    lines = [f'mount {mount}'] + [f'img | {n} {rel}' for rel, n in files.items()] + [end]
    return lines + ['walked 1']


def _probes(files=None, per=None):
    body = _images(files or {})
    nodes = {i: {'override': {'images': list(body)}} for i in (1, 2, 3)}
    for i, b in (per or {}).items():
        nodes[i] = {'override': {'images': b}}
    return N.domain(full=False, per_node=nodes, **GOOD)


def _guest(vmid=101, status='running', drive=None, name='web1', key='scsi0'):
    drive = drive or f'ocfsdata:{vmid}/vm-{vmid}-disk-0.qcow2,aio=native,iothread=1,size=32G'
    return {'node': 'node1', 'vmid': vmid, 'type': 'qemu', 'status': status, 'template': False,
            'config': {key: drive, 'name': name, 'scsihw': 'virtio-scsi-single'}, 'pending': {}}


def _health(probes, rows=(), guests=(), chain=(), storages=None, managed=True):
    dom = dict(N.DOMAIN, managed=managed)
    return E.health(dom, probes, storages=storages or N.STORAGES, cluster_nodes=N.CLUSTER_NODES,
                    guests=list(guests), lists=_lists(rows, chain))


def _of(res, code):
    return [i for i in res['items'] if i['code'] == code]


def _storage(pre, chain=False):
    e = {'storage': 'ocfsdata', 'type': 'dir', 'path': MP, 'content': 'images', 'is_mountpoint': 'yes', 'shared': 1,
         'nodes': 'node1,node2,node3'}
    if pre is not None:
        e['preallocation'] = pre
    if chain:
        e['snapshot-as-volume-chain'] = 1
    return E.storage_items(E.storages_on_mounts([e], [MP]), {}, domain_nodes=['node1', 'node2', 'node3'])


# --- the storage ----------------------------------------------------------------------------------

def test_a_storage_that_makes_thin_disks_is_critical_and_says_how_to_set_it():
    found = _storage('off')
    (it,) = [i for i in found if i['code'] == 'preallocation_exposes_writes']
    assert it['severity'] == 'critical' and it['storage'] == 'ocfsdata' and it['mode'] == 'off'
    assert 'can lose writes' in it['message'] and 'old data of deleted files' in it['message']
    assert 'pvesm set ocfsdata --preallocation metadata' in it['message']
    assert 'disks made before' in it['message']
    # it says it once: no note of how the storage allocates beside it
    assert not [i for i in found if i['code'] == 'storage_preallocation_mode']


@pytest.mark.parametrize('pre,mode', [(None, 'metadata'), ('metadata', 'metadata'), ('falloc', 'falloc'),
                                      ('full', 'full')])
def test_a_storage_that_gives_its_images_their_length_is_a_note(pre, mode):
    found = _storage(pre)
    assert not [i for i in found if i['code'] == 'preallocation_exposes_writes']
    (it,) = [i for i in found if i['code'] == 'storage_preallocation_mode']
    assert (it['severity'], it['mode']) == ('info', mode)


def test_thin_on_a_volume_chain_is_critical_too():
    assert [i['severity'] for i in _storage('off', chain=True) if i['code'] == 'preallocation_exposes_writes'] == \
        ['critical']
    assert not [i for i in _storage('metadata', chain=True) if i['code'] == 'preallocation_exposes_writes']


def test_the_codes_count_for_the_alerts():
    assert 'preallocation_exposes_writes' in H.TITLES and 'images_growing' in D.TITLES
    assert {'preallocation_exposes_writes', 'images_growing'} <= set(H.ALERT_CODES)
    # a note only now, however the storage allocates
    assert 'storage_preallocation_mode' in H.INFO_TITLES and 'storage_preallocation_mode' not in H.TITLES
    assert 'fill_write_risk' not in H.titles() and 'fill_write_risk' not in H.info_titles()


# --- images that still grow -------------------------------------------------------------------

def test_a_thin_image_a_running_guest_writes_to_is_critical():
    rows = [_vol(101, 'vm-101-disk-0.qcow2')]
    res = _health(_probes({'images/101/vm-101-disk-0.qcow2': THIN}), rows, [_guest()])
    (it,) = _of(res, 'images_growing')
    assert it['severity'] == 'critical' and it['storage'] == 'ocfsdata' and it['count'] == 1
    assert it['vmids'] == [101] and it['running'] == 1
    assert it['guests'] == [{'vmid': 101, 'name': 'web1', 'running': True}]
    assert it['volumes'] == ['ocfsdata:101/vm-101-disk-0.qcow2']
    msg = it['message']
    assert 'VM 101 (web1, running)' in msg and 'still grow at their end' in msg
    assert 'Move disk' in msg and 'qemu-img convert' in msg and 'preallocation=metadata' in msg
    assert 'truncate -s' in msg and 'qemu-img measure' in msg


@pytest.mark.parametrize('guest', [
    _guest(status='stopped'),
    _guest(drive='ocfsdata:101/vm-101-disk-0.qcow2,aio=threads,cache=writeback,size=32G'),
    _guest(drive='ocfsdata:101/vm-101-disk-0.qcow2,size=32G', key='efidisk0'),
])
def test_no_running_direct_writer_is_a_warning(guest):
    rows = [_vol(101, 'vm-101-disk-0.qcow2')]
    (it,) = _of(_health(_probes({'images/101/vm-101-disk-0.qcow2': THIN}), rows, [guest]), 'images_growing')
    assert it['severity'] == 'warning' and it['vmids'] == [101]


@pytest.mark.parametrize('cache', ['none', 'directsync'])
def test_cache_none_and_directsync_write_directly(cache):
    rows = [_vol(101, 'vm-101-disk-0.qcow2')]
    g = _guest(drive=f'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,cache={cache},size=32G')
    (it,) = _of(_health(_probes({'images/101/vm-101-disk-0.qcow2': THIN}), rows, [g]), 'images_growing')
    assert it['severity'] == 'critical'


def test_images_at_their_full_length_raw_and_base_images_are_not_counted():
    rows = [_vol(101, 'vm-101-disk-0.qcow2'), _vol(102, 'vm-102-disk-0.raw', fmt='raw'),
            _vol(100, 'base-100-disk-0.qcow2')]
    files = {'images/101/vm-101-disk-0.qcow2': FULL, 'images/102/vm-102-disk-0.raw': 32 * GIB,
             'images/100/base-100-disk-0.qcow2': THIN}
    res = _health(_probes(files), rows, [_guest(), _guest(102, drive='ocfsdata:102/vm-102-disk-0.raw,size=32G')])
    assert not _of(res, 'images_growing')
    assert not [u for u in res['unknown'] if 'image' in u['what']]


def test_a_linked_clone_and_an_image_without_a_guest_are_named():
    rows = [_vol(105, 'base-100-disk-0.qcow2/105/vm-105-disk-0.qcow2'), _vol(107, 'vm-107-disk-1.qcow2')]
    files = {'images/105/vm-105-disk-0.qcow2': THIN, 'images/107/vm-107-disk-1.qcow2': THIN}
    clone = _guest(105, drive='ocfsdata:base-100-disk-0.qcow2/105/vm-105-disk-0.qcow2,aio=native,size=32G',
                   name='clone1')
    (it,) = _of(_health(_probes(files), rows, [clone]), 'images_growing')
    assert it['count'] == 2 and it['severity'] == 'critical'
    assert it['guests'] == [{'vmid': 105, 'name': 'clone1', 'running': True}]
    assert '1 without a guest' in it['message']


def test_a_storage_below_the_mount_is_read_under_its_path():
    files = {'chain/images/102/vm-102-disk-0.qcow2': THIN}
    res = _health(_probes(files), [], [_guest(102, drive='ocfschain:102/vm-102-disk-0.qcow2,aio=native,size=32G')],
                  chain=[_vol(102, 'vm-102-disk-0.qcow2', sid='ocfschain')])
    (it,) = _of(res, 'images_growing')
    assert it['volumes'] == ['ocfschain:102/vm-102-disk-0.qcow2'] and it['severity'] == 'critical'


def test_the_listing_of_one_node_is_enough():
    rows = [_vol(101, 'vm-101-disk-0.qcow2')]
    hung = [f'mount {MP}', 'img hanging', 'walked 1']
    probes = _probes({'images/101/vm-101-disk-0.qcow2': THIN}, per={1: hung})
    res = _health(probes, rows, [_guest()])
    assert [i['severity'] for i in _of(res, 'images_growing')] == ['critical']
    assert not [u for u in res['unknown'] if 'image' in u['what']]


def test_lengths_no_node_could_list_are_unknown_while_there_are_images_to_judge():
    rows = [_vol(101, 'vm-101-disk-0.qcow2')]
    hung = [f'mount {MP}', 'img hanging', 'walked 1']
    probes = _probes(per={1: hung, 2: hung, 3: hung})
    res = _health(probes, rows, [_guest()])
    assert not _of(res, 'images_growing')
    (u,) = [u for u in res['unknown'] if 'image' in u['what']]
    assert u['what'] == 'image lengths of ocfsdata' and 'hang' in u['why']
    # nothing to judge: no volume, or none Proxmox VE gives a size for
    for nothing in ([], [dict(rows[0], size=None)]):
        res = _health(probes, nothing, [_guest()])
        assert not [u for u in res['unknown'] if 'image' in u['what']]


def test_a_content_list_that_could_not_be_read_judges_nothing():
    res = E.health(dict(N.DOMAIN, managed=True), _probes({'images/101/vm-101-disk-0.qcow2': THIN}),
                   storages=N.STORAGES, cluster_nodes=N.CLUSTER_NODES, guests=[_guest()], lists=lambda path: None)
    assert not _of(res, 'images_growing') and not [u for u in res['unknown'] if 'image' in u['what']]


def test_a_found_domain_is_judged_the_same_way():
    rows = [_vol(101, 'vm-101-disk-0.qcow2')]
    res = _health(_probes({'images/101/vm-101-disk-0.qcow2': THIN}), rows, [_guest()], managed=False)
    assert [i['severity'] for i in _of(res, 'images_growing')] == ['critical']


def test_the_fill_level_is_no_item_of_its_own_any_more():
    probes = _probes()
    for p in probes.values():
        p['mounts']['mounts'][0].update(used_bytes=98 * GIB, size_bytes=100 * GIB, avail_bytes=2 * GIB)
    res = _health(probes, [], [_guest()])
    assert _of(res, 'fill_locked') and not _of(res, 'fill_write_risk')
    assert not hasattr(E, 'fill_risk_items') and not hasattr(E, 'FILL_RISK_PCT')


# --- the probe section ------------------------------------------------------------------------

def _parse(lines):
    return P.parse_images({'state': 'ok', 'rc': 0, 'lines': lines})


def test_the_section_gives_each_mount_its_files_and_their_length():
    got = _parse(['mount /mnt/pve/a', 'img | 2147680256 images/101/vm-101-disk-0.qcow2',
                  'img | 1048576 sub/images/102/vm-102-disk-0.raw', 'img rc 0',
                  'mount /mnt/pve/b', 'img hanging', 'mount /mnt/pve/c', 'img cut', 'walked 3'])
    assert got['state'] == 'ok' and got['more'] is False
    assert got['mounts']['/mnt/pve/a'] == {'files': {'images/101/vm-101-disk-0.qcow2': 2147680256,
                                                     'sub/images/102/vm-102-disk-0.raw': 1048576},
                                           'why': None, 'odd': 0}
    assert got['mounts']['/mnt/pve/b'] == {'files': None, 'why': 'the listing hangs', 'odd': 0}
    assert got['mounts']['/mnt/pve/c']['files'] is None


def test_a_name_that_is_no_volume_name_is_left_out_not_the_section():
    got = _parse(['mount /mnt/pve/a', 'img | 10 images/101/vm-101-disk-0.qcow2', 'img | 11 images/1 01/x y.qcow2',
                  'img | 12 a/b/c/images/101/x.qcow2', 'img | 13', 'img rc 0', 'walked 1'])
    assert got['state'] == 'ok' and got['mounts']['/mnt/pve/a']['files'] == {'images/101/vm-101-disk-0.qcow2': 10}
    assert got['mounts']['/mnt/pve/a']['odd'] == 3


def test_a_section_that_did_not_end_is_unknown():
    assert _parse(['mount /mnt/pve/a', 'img rc 0'])['state'] == 'unknown'
    assert _parse(['img rc 0', 'walked 0'])['state'] == 'unknown'
    assert _parse(['walked 0']) == {'state': 'ok', 'error': None, 'mounts': {}, 'more': False}
    assert P.parse_images(None)['state'] == 'unknown'
