"""A node that aborted its journal of a datastore holds the others up there until it is
rebooted (core/ocfs2_eval.py, core/ocfs2_watch.py, core/ocfs2_probe.py).

The lab: one node lost both paths of a datastore without a heartbeat region while a metadata
change of its own was in flight. When multipath gave up, JBD2 aborted the node's journal of
that volume; the node could no longer write metadata there, kept the root directory locked and
did not fence, as its heartbeat runs on other LUNs. The other nodes stood still on the datastore
for 1001 s, until a crash of that node evicted it. The status said datastore_hanging and
lock_wait_long ("the dead time is 60 s"), nothing named the node or the way out, and the
commit errors of the aborted journal, one every few seconds, pushed every other kernel line out
of the 300 it reads.

  * kmsg_journal_aborted, critical, on the node and the datastore: JBD2 names the device (the
    multipath map of the datastore on that node, or a path of it), the commit thread of the
    volume the start of its UUID, so the flood of its own errors keeps it in sight; the item
    says only a reboot of that node releases the others
  * a journal of another device (an ext4 of the node itself) counts for nothing
  * datastore_hanging and lock_wait_long on the other nodes name that node and the reboot, and
    no dead time
  * the probe reads both JBD2 lines, which carry no OCFS2 word

MK Dec 2026
"""
import _ocfs2_node as N
from _ocfs2_fake_watch import look, of, watch
from pegaprox.core import ocfs2_eval as E, ocfs2_probe as P

T = '2026-12-06T18:08:56,000000+01:00 '
DM1 = N.dm_of(1, N.DATA)
CMT = f'(ocfs2cmt-{N.DATA_UUID[:6]},3841,2)'
# what the lab node logged when its queueing gave up, its map dm-9 there
LAB = [f'JBD2: I/O error when updating journal superblock for {DM1}-553.',
       f'Aborting journal on device {DM1}-553.',
       f'{CMT}:ocfs2_commit_cache:332 ERROR: status = -5',
       f'{CMT}:ocfs2_commit_thread:2417 ERROR: status = -5, journal is already aborted.']
INODE = N.lock_name('M', 0x201)


def _items(lines, per_node=None, **kw):
    per = {1: {'kmsg_extra': [T + ln for ln in lines]}}
    for k, v in (per_node or {}).items():
        per.setdefault(k, {}).update(v)
    res = E.health(N.DOMAIN, N.domain(per_node=per, pve='9.3.1', fw=N.cluster_fw()), **kw)
    return res['items']


def test_the_lab_lines_name_the_node_the_datastore_and_the_reboot():
    (it,) = [i for i in _items(LAB) if i['code'] == 'kmsg_journal_aborted']
    assert (it['severity'], it['node'], it['storage'], it['count']) == ('critical', 'node1', 'ocfsdata', 4)
    assert it['message'].startswith('node1 aborted its journal of ocfsdata: 4 kernel line(s) since its boot')
    for words in ('keeps every cluster lock it holds there', 'it does not fence',
                  'Only a reboot of node1 releases them', 'Runbooks: A node aborted its journal'):
        assert words in it['message'], words
    # the commit errors are this, no longer a plain OCFS2 error
    assert not [i for i in _items(LAB) if i['code'] == 'kmsg_ocfs2_error']


def test_the_commit_errors_alone_keep_it_in_sight_once_the_abort_line_is_gone():
    # the flood pushed the JBD2 lines out of the 300 lines the probe reads
    (it,) = [i for i in _items([LAB[2]] * 40) if i['code'] == 'kmsg_journal_aborted']
    assert (it['node'], it['storage'], it['count']) == ('node1', 'ocfsdata', 40)


def test_a_path_of_the_map_names_it_as_well():
    probes = N.domain()
    path = sorted(s['name'] for s in probes['node1']['blockdev']['maps'][N.DATA]['slaves'])[0]
    probes = N.domain(per_node={1: {'kmsg_extra': [T + f'Aborting journal on device {path}-553.']}})
    assert set(E.journal_aborts(E.Look(N.DOMAIN, probes))) == {'ocfsdata'}


def test_a_journal_of_another_device_or_volume_counts_for_nothing():
    other = ['Aborting journal on device dm-1-8.', 'JBD2: I/O error when updating journal superblock for dm-1-8.',
             '(ocfs2cmt-ABCDEF,77,0):ocfs2_commit_cache:332 ERROR: status = -5']
    assert not [i for i in _items(other) if i['code'] == 'kmsg_journal_aborted']


def test_the_hang_and_the_lock_waits_on_the_others_name_it_and_no_dead_time():
    items = _items(LAB, per_node={2: {'check': 'hanging'}})
    (hang,) = [i for i in items if i['code'] == 'datastore_hanging']
    assert hang['node'] == 'node2'
    assert hang['message'].endswith('node1 aborted its journal of ocfsdata (kmsg_journal_aborted) and keeps its '
                                    'locks there until it is rebooted: reboot node1.')
    probes = N.domain(full=False, per_node={1: {'kmsg_extra': [T + ln for ln in LAB]},
                                            2: {'waiters': [(INODE, 600_000_000, 1, 5)]}})
    its, _u, _v, _c = watch(look(probes))
    (wait,) = of(its, 'lock_wait_long')
    assert (wait['node'], wait['severity']) == ('node2', 'critical')
    assert 'node1 aborted its journal of ocfsdata (kmsg_journal_aborted)' in wait['message']
    assert 'dead time' not in wait['message']


def test_the_node_itself_is_told_only_its_reboot_ends_it():
    assert E.aborted_words({'ocfsdata': {'node1': {}}}, 'ocfsdata', 'node1') == \
        ' node1 aborted its journal of ocfsdata (kmsg_journal_aborted): only a reboot of node1 ends this.'
    assert E.aborted_words({}, 'ocfsdata', 'node2') == ''


def test_the_probe_keeps_both_jbd2_lines():
    for ln in LAB:
        assert P.kmsg_kind(ln) == 'journal_aborted', ln
    script = P._KMSG_SCRIPT if hasattr(P, '_KMSG_SCRIPT') else open(P.__file__).read()
    assert "-e 'Aborting journal on device|JBD2: I/O error when updating journal superblock'" in script
