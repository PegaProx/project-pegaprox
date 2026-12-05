"""How a storage on an OCFS2 mount allocates new disks, as the status and the plans say it
(ocfs2_eval.storage_items, code storage_preallocation_mode; ocfs2_flows.PREALLOC_TEXT).

Measured on OCFS2, 16384 small writes into empty space: thin 15.4 s, falloc 93.3 s, metadata
126.5 s, metadata with 128 KiB clusters and subclusters 20.0 s; written (full) has no first
write at all. Metadata, falloc and full give each image its full length from the start, which
keeps the guests clear of the kernel issue of growing images, so they are a note of what they
cost. Thin is the risk, and preallocation_exposes_writes says that. The note is no alarm.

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
    return next((i for i in found if i['code'] == 'storage_preallocation_mode'), None)


@pytest.mark.parametrize('pre,mode,slower', [(None, 'metadata', '8 times'), ('metadata', 'metadata', '8 times'),
                                             ('falloc', 'falloc', '6 times')])
def test_metadata_and_falloc_are_a_note_of_their_cost(pre, mode, slower):
    it = item(pre)
    assert (it['severity'], it['mode']) == ('info', mode)
    assert f'{slower} slower than thin' in it['message'] and 'full length from the start' in it['message']


def test_metadata_names_what_subclusters_save():
    assert '1.3 times with 128 KiB clusters and subclusters' in item('metadata')['message']


def test_written_is_the_thick_one_and_thin_no_mode_at_all():
    full = item('full')
    assert full['severity'] == 'info' and 'thick' in full['message'] and 'only overwrite' in full['message']
    assert item('off') is None


def test_the_note_is_no_alarm():
    assert 'storage_preallocation_mode' in H.INFO_TITLES and 'storage_preallocation_mode' not in H.ALERT_CODES
    assert 'storage_preallocation_mode' not in D.INFO_TITLES


def test_the_plan_says_the_same_of_each_mode():
    meta = FL.PREALLOC_TEXT['metadata']
    assert 'recommended' in meta and 'full length' in meta
    assert '126.5 s against 15.4 s thin, 20.0 s with 128 KiB clusters and subclusters' in meta
    assert 'recommended' not in FL.PREALLOC_TEXT['off']
    assert 'full length' in FL.PREALLOC_TEXT['falloc'] and '6 times slower' in FL.PREALLOC_TEXT['falloc']
    assert 'slower' not in FL.PREALLOC_TEXT['full']
    # what thin risks is said once, by the plan's own item for it
    assert 'lose writes' in FL.THIN_RISK and 'lose writes' not in FL.PREALLOC_TEXT['off']
