"""datastore_hanging (core/ocfs2_eval.py) inside the dead time after a crash.

In the lab a node crashed, booted again and held its heartbeat back, as the node bundle
does, until the others evicted it at the dead time. The look 46 s after the crash had the
lock waits on a survivor as warnings that said they wait for that eviction, but the same
survivor's datastores as datastore_hanging, critical and with no word of why: stat and df
waited for the same locks of the crashed node.

Now a hanging datastore says it waits for the others to evict that node, with how long it
has been up and the dead time, and is a warning, as lock_wait_long is in that case. With
nobody to evict it stays critical, and so it does once the node was not evicted (back with
its heartbeat, or up longer than the dead time and the margin); a node that aborted its
journal keeps the words that name it.

MK Dec 2026
"""
import _ocfs2_node as N
from pegaprox.core import ocfs2_eval as E

T = '2026-12-06T18:08:56,000000+01:00 '
DM1 = N.dm_of(1, N.DATA)


def _crashed_and_back(up_s, hanging=1, kmsg=None):
    """node3 crashed and is up again for up_s seconds with its heartbeat held back; the DLM
    of the survivors still counts it, and the datastore hangs on node `hanging`"""
    per = {3: {'mounted': False}, hanging: {'check': 'hanging'}}
    if kmsg:
        per.setdefault(1, {})['kmsg_extra'] = [T + ln for ln in kmsg]
    probes = N.domain(per_node=per, pve='9.3.1', fw=N.cluster_fw())
    probes['node3']['o2hb'].update(live_regions=[], quorum_regions=[], livenodes=[], regions={})
    probes['node3']['dmstat']['uptime_ms'] = up_s * 1000
    return probes


def _hanging(probes):
    res = E.health(N.DOMAIN, probes)
    return [i for i in res['items'] if i['code'] == 'datastore_hanging'], res['items']


def test_a_hang_while_the_others_wait_to_evict_a_crashed_node_is_a_warning_that_says_so():
    (it,), items = _hanging(_crashed_and_back(35))
    assert (it['severity'], it['node'], it['storage']) == ('warning', 'node1', 'ocfsdata')
    assert it['message'] == ('ocfsdata does not answer on node1: stat and df hang. The dead time is 120 s. It waits '
                             'for the others to evict node3 (up again for 35 s), which crashed and runs no heartbeat '
                             'yet; that happens at the dead time.')
    # the ordinary wait, no node that was never evicted
    assert not [i for i in items if i['code'] == 'dlm_node_not_evicted']


def test_with_nobody_to_evict_it_stays_critical():
    (it,), _items = _hanging(N.domain(per_node={1: {'check': 'hanging'}}, pve='9.3.1', fw=N.cluster_fw()))
    assert it['severity'] == 'critical' and it['message'] == 'ocfsdata does not answer on node1: stat and df hang.'


def test_a_node_that_was_not_evicted_leaves_it_critical():
    # up longer than the dead time (120 s here) and the margin: never evicted, named as such
    (it,), items = _hanging(_crashed_and_back(151))
    assert it['severity'] == 'critical' and 'evict' not in it['message']
    assert [i['node'] for i in items if i['code'] == 'dlm_node_not_evicted'] == ['node3']


def test_a_node_that_aborted_its_journal_keeps_the_words_that_name_it():
    lab = [f'Aborting journal on device {DM1}-553.']
    (it,), _items = _hanging(_crashed_and_back(35, hanging=2, kmsg=lab))
    assert it['severity'] == 'critical'
    assert it['message'].endswith('node1 aborted its journal of ocfsdata (kmsg_journal_aborted) and keeps its locks '
                                  'there until it is rebooted: reboot node1.')
