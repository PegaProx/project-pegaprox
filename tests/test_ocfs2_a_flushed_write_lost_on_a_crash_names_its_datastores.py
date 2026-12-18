"""The kernel issue that loses a write the guest flushed names the datastores it can hit.

MK Dec 2026 - a direct write into space a disk had not written before (preallocation
metadata or falloc, a thin disk) is lost when its node crashes before the next journal
commit, although the flush after it was answered (dio_fill_crash_loss, the fix is on its way
upstream). Unlike the issue of growing images, no layout but full keeps the guests clear of
it, and metadata is the default. The status said it as one more kernel note, without naming
what it hits. Now:

  * its note names the datastores of the domain that make disks with new space in them (or
    says the storages were not read) and the way out: full for the guests that cannot lose a
    write
  * a domain whose datastores are all full gets the plain note
  * it stays a note: as a warning every domain on these kernels would stay yellow and alert
    until a fixed kernel ships, with nothing to acknowledge
  * the texts of metadata and falloc, in the status and in the plan, say it as well
"""
import copy

from _ocfs2_fake_watch import MANAGED, look, of, watch
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_kernels as K

import _ocfs2_node as N
import pytest

ID = 'dio_fill_crash_loss'


def _items(storages='as is'):
    lk = look(None, MANAGED, kernels=[])
    if storages != 'as is':
        lk.storages = storages
    its, _u, _view, _c = watch(lk)
    return its


def _crash(its):
    (it,) = [i for i in of(its, 'kernel_known_issue') if i['issue'] == ID]
    return it


# the made-up domain has two storages on its one mount: ocfsdata and ocfschain
OCFS = ('ocfschain', 'ocfsdata')


def _with(pre, only=OCFS):
    out = copy.deepcopy(N.STORAGES)
    for e in out:
        if e.get('storage') in only:
            e['preallocation'] = pre
    return out


def test_its_note_names_the_datastores_and_the_way_out():
    it = _crash(_items())
    assert it['severity'] == 'info'
    assert it['datastores'] == ['ocfschain', 'ocfsdata']
    assert 'the datastores ocfschain, ocfsdata make disks with new space' in it['message']
    assert 'databases above all, on a datastore with preallocation full' in it['message']
    assert it['nodes'] == ['node1', 'node2', 'node3']


def test_the_other_issues_keep_their_plain_note():
    its = _items()
    others = [i for i in of(its, 'kernel_known_issue') if i['issue'] != ID]
    assert others and {i['severity'] for i in others} == {'info'}
    assert all('datastores' not in i and 'Put guests' not in i['message'] for i in others)


@pytest.mark.parametrize('pre', [None, 'metadata', 'falloc', 'off'])
def test_every_layout_but_full_is_named(pre):
    it = _crash(_items(_with(pre)))
    assert it['datastores'] == list(OCFS) and 'Put guests' in it['message']


def test_a_domain_on_full_alone_gets_the_plain_note():
    it = _crash(_items(_with('full')))
    assert it['severity'] == 'info' and 'datastores' not in it
    assert 'Put guests' not in it['message']


def test_one_datastore_still_on_metadata_is_named_alone():
    it = _crash(_items(_with('full', only=('ocfschain',))))
    assert it['datastores'] == ['ocfsdata'] and 'the datastores ocfsdata make' in it['message']


def test_storages_that_were_not_read_still_get_the_advice():
    it = _crash(_items(None))
    assert it['datastores'] is None and 'Put guests' in it['message']
    assert 'could not be read' in it['message']


def test_it_stays_a_note_and_no_alert():
    for its in (_items(), _items(None)):
        assert {i['severity'] for i in of(its, 'kernel_known_issue')} == {'info'}
    assert 'kernel_known_issue' not in H.ALERT_CODES


def test_a_kernel_marked_fixed_drops_the_note(monkeypatch):
    run = {'release': '7.0.2-6-pve', 'result': 'ok', 'checked': '2026-12-01', 'checks': ('mount', 'reboot', 'crash'),
           'note': ''}
    monkeypatch.setattr(K, 'SHIPPED', (run,))
    monkeypatch.setattr(K, 'ISSUES', tuple(dict(i, fixed={'7.0': '7.0.2-6-pve'}) if i['id'] == ID else i
                                           for i in K.ISSUES))
    K._check_lists()
    # node1 runs 7.0.14-26, node2 7.0.6-2 and node3 7.0.2-6: all at or past the marked release
    assert not [i for i in of(_items(), 'kernel_known_issue') if i['issue'] == ID]


def test_an_issue_to_advise_on_has_to_be_listed(monkeypatch):
    monkeypatch.setattr(K, 'ADVICE_ISSUES', ('no_such_issue',))
    with pytest.raises(ValueError):
        K._check_lists()


def test_the_texts_of_metadata_and_falloc_say_it():
    for pre in ('metadata', 'falloc'):
        said, plan = E.PREALLOC_SAID[pre], FL.PREALLOC_TEXT[pre]
        assert 'crashes although the guest flushed it' in said and 'belong on full' in said
        assert 'that the guest flushed can be lost' in plan
    assert 'flushed' not in E.PREALLOC_SAID['full'] and 'flushed' not in FL.PREALLOC_TEXT['full']
