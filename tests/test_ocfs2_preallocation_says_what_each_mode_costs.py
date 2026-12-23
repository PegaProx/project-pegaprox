"""How a storage on an OCFS2 mount allocates new disks, as the status and the plans say it
(ocfs2_eval.storage_items, code storage_preallocation_mode; ocfs2_flows.PREALLOC_TEXT).

Measured on the lab on 06.12.2026, 16384 small writes each into a new MiB: metadata 17.8 to
19.0 s, thin 13.6 to 14.8 s; with 128 KiB clusters and subclusters metadata 20.3 to 20.9 s and
thin 8.4 s. The figures quoted before (metadata 8 times thin, 1.3 times with subclusters,
falloc 6 times) did not come back for metadata, so falloc gets no figure until it is measured
again, and subclusters are no gain for a metadata disk. Metadata, falloc and full give each
image its full length from the start, which keeps the guests clear of the kernel issue of
growing images, so they are a note of what they cost. Thin is the risk, and
preallocation_exposes_writes says that. The note is no alarm.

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


@pytest.mark.parametrize('pre', [None, 'metadata'])
def test_metadata_is_a_note_of_what_the_lab_measured(pre):
    it = item(pre)
    assert (it['severity'], it['mode']) == ('info', 'metadata')
    assert 'full length from the start' in it['message']
    assert 'measured on the lab on 06.12.2026 1.2 to 1.4 times thin' in it['message']


def test_falloc_says_what_it_costs_as_measured_again():
    it = item('falloc')
    assert (it['severity'], it['mode']) == ('info', 'falloc')
    assert '1.3 times thin' in it['message'] and '06.12.2026' in it['message']


@pytest.mark.parametrize('pre', [None, 'metadata', 'falloc', 'full'])
def test_no_figure_that_did_not_hold_is_quoted(pre):
    msg = item(pre)['message']
    for gone in ('8 times', '8.2 times', '126.5', '6 times', '93.3', 'subclusters'):
        assert gone not in msg, gone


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
    assert 'measured on the lab on 06.12.2026' in meta
    assert '17.8 to 19.0 s against 13.6 to 14.8 s thin' in meta
    # subclusters help thin disks, not metadata ones
    assert 'subclusters (the datastore option Subclusters) did not make them faster' in meta
    assert 'recommended' not in FL.PREALLOC_TEXT['off']
    falloc = FL.PREALLOC_TEXT['falloc']
    assert 'full length' in falloc and '18.3 s against 14.1 s thin' in falloc
    assert 'slower' not in FL.PREALLOC_TEXT['full']
    for text in FL.PREALLOC_TEXT.values():
        for gone in ('126.5', '93.3', '20.0 s', '6 times', '8 times'):
            assert gone not in text, gone
    # what thin risks is said once, by the plan's own item for it
    assert 'lose writes' in FL.THIN_RISK and 'lose writes' not in FL.PREALLOC_TEXT['off']


def _source(*parts):
    import os
    with open(os.path.join(os.path.dirname(__file__), '..', *parts), encoding='utf-8') as f:
        return f.read()


def test_the_guide_and_the_panel_say_what_was_measured_and_nothing_that_did_not_hold():
    guide = ' '.join(_source('docs', 'ocfs2.md').split())
    tr = _source('web', 'src', 'translations.js')
    for gone in ('126.5', '126,5', '8.2 times', '6.1 times', '93.3', '93,3'):
        assert gone not in guide and gone not in tr, gone
    assert '`metadata` took 17.8 to 19.0 s, thin 13.6 to 14.8 s' in guide
    assert 'subclusters do not make a `metadata` disk faster' in guide
    assert '18.3 s against 19.2 s for `metadata` and 14.1 s thin' in guide
    # every language says the figures of 06.12.2026, and that subclusters are for thin disks
    hints = [ln for ln in tr.splitlines() if ln.strip().startswith('ocfs2PreallocMetadataHint:')]
    subs = [ln for ln in tr.splitlines() if ln.strip().startswith('ocfs2SubclustersHint:')]
    assert len(hints) == len(subs) == 10
    assert all(('17,8' in h or '17.8' in h) and ('14,8' in h or '14.8' in h) for h in hints)
    assert all('thin' in s.lower() or '精简' in s for s in subs)
