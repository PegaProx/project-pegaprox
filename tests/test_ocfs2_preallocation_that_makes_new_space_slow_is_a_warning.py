"""How a storage on an OCFS2 mount allocates new disks, as the status says it
(ocfs2_eval.storage_items, code storage_preallocation_mode).

Measured on OCFS2: metadata and falloc leave holes spread over the image, and filling them
is 6 to 8 times slower than thin for small writes; thin appends at the end of the image and
is the recommended choice, written (full) has no first write at all. So metadata (also what
Proxmox VE uses when the key is left out) and falloc are a warning, off and full information.
The code stays the same; its title counts for the alerts.

MK Dec 2026
"""
import pytest

from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_datapath as D, ocfs2_eval as E, ocfs2_flows as FL

MP = '/mnt/pve/ocfsdata'


def item(pre):
    e = {'storage': 'ocfsdata', 'type': 'dir', 'path': MP, 'content': 'images', 'is_mountpoint': 'yes', 'shared': 1,
         'nodes': 'node1,node2,node3'}
    if pre is not None:
        e['preallocation'] = pre
    found = E.storage_items(E.storages_on_mounts([e], [MP]), {}, domain_nodes=['node1', 'node2', 'node3'])
    return next(i for i in found if i['code'] == 'storage_preallocation_mode')


@pytest.mark.parametrize('pre,mode', [(None, 'metadata'), ('metadata', 'metadata'), ('falloc', 'falloc')])
def test_metadata_and_falloc_are_a_warning_that_says_why(pre, mode):
    it = item(pre)
    assert (it['severity'], it['mode']) == ('warning', mode)
    assert '6 to 8 times slower than thin' in it['message'] and 'Thin (off) is the recommended choice' in it['message']
    # and besides being slower they keep less of the space thin
    assert 'less of the space stays thin' in it['message'] or 'no longer thin' in it['message']


def test_thin_is_the_recommended_choice_and_written_the_thick_one():
    off, full = item('off'), item('full')
    assert (off['severity'], full['severity']) == ('info', 'info')
    assert 'recommended choice' in off['message'] and 'slower' not in off['message']
    assert 'thick' in full['message'] and 'only overwrite' in full['message']


def test_the_code_counts_for_the_alerts_once():
    assert 'storage_preallocation_mode' in H.TITLES and 'storage_preallocation_mode' not in D.INFO_TITLES
    assert 'storage_preallocation_mode' in H.ALERT_CODES


def test_the_plan_says_the_same_of_each_mode():
    assert 'recommended' in FL.PREALLOC_TEXT['off']
    for mode in E.PREALLOC_SLOW:
        assert '6 to 8 times slower than thin' in FL.PREALLOC_TEXT[mode], mode
    assert 'slower' not in FL.PREALLOC_TEXT['full']
