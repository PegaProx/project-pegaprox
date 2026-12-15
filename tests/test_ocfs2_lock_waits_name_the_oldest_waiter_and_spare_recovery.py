"""Lock waits of the datastores (core/ocfs2_watch.py, from the probe's locks section).

  * the oldest waiter of a datastore on a node warns at 10 s and is critical at 30 s, and
    the message names the lock, the inode, what it wants and the dead time
  * while a node is recovered every lock may wait for it: a warning at most then, whether
    fs_state, the DLM or the heartbeat of the node says so
  * a DLM that recovers while the filesystem does not is a warning of its own
  * a kernel without CONFIG_OCFS2_FS_STATS reads 0 for every wait: a note, no unknown, and
    never "nobody waits"
  * the mean lock time since the last look, with a remount (counters back to 0) skipped
  * a volume the byte budget of the look did not reach is not read, which the view says
  * the public view has the counts, no lock name

MK Dec 2026
"""
import _ocfs2_node as N
from _ocfs2_fake_watch import NOW, look, of, watch
from pegaprox.core import ocfs2_watch as W

U = N.DATA_UUID
INODE = N.lock_name('M', 0x1a2b)


def _waiting(age_s, node=2, **kw):
    return look(per_node={node: dict(waiters=[(INODE, int(age_s * 1e6), 3, 5)], **kw)})


def _view(view, node='node2'):
    return view['locks']['ocfsdata'][node]


def test_the_oldest_waiter_warns_at_10_s_and_is_critical_at_30_s():
    for age, sev in ((9.9, None), (10, 'warning'), (29.9, 'warning'), (30, 'critical'), (95, 'critical')):
        its, unknown, view, _c = watch(_waiting(age))
        got = of(its, 'lock_wait_long')
        assert [i['severity'] for i in got] == ([sev] if sev else []), age
        assert unknown == [] and _view(view)['oldest_ms'] == int(age * 1000)
    it = got[0]
    assert (it['node'], it['storage'], it['lock'], it['wait_ms']) == ('node2', 'ocfsdata', INODE, 95000)
    assert 'an inode lock of inode 6699 on ocfsdata has waited 95 s (wants EX)' in it['message']
    assert 'The dead time is 120 s.' in it['message']
    top = _view(view)['top']
    assert top == [{'lock': INODE, 'type': 'inode', 'inode': 0x1a2b, 'wait_ms': 95000, 'level': 'PR',
                    'requested': 'EX'}]


def test_a_wait_under_a_second_is_counted_but_not_listed():
    _i, _u, view, _c = watch(_waiting(0.4))
    assert _view(view)['waiting'] == 1 and _view(view)['top'] == []


def test_a_recovery_caps_the_wait_at_a_warning_however_it_shows():
    probes = N.domain(full=False, per_node={2: {'waiters': [(INODE, 64_000_000, 3, 5)]}})
    probes['node2']['locks']['dlm'][U].update(reco_state='ACTIVE', dead_node=1, reco_map=[1])
    for lk, by in ((_waiting(64, recovery='1'), 'fs_state'), (_waiting(64, livenodes='2 3'), 'heartbeat'),
                   (look(probes), 'dlm')):
        its, _u, view, _c = watch(lk)
        got = of(its, 'lock_wait_long')
        assert [i['severity'] for i in got] == ['warning'], by
        assert 'while node node1 is recovered' in got[0]['message'], by
        assert _view(view)['recovering'] == ['node1']


def test_a_dlm_recovery_without_one_of_the_filesystem_is_a_warning():
    probes = N.domain(full=False)
    probes['node3']['locks']['dlm'][U].update(reco_state='ACTIVE', dead_node=2, reco_map=[2])
    its, _u, _v, _c = watch(look(probes))
    got = of(its, 'dlm_recovery_running')
    assert [(i['node'], i['severity']) for i in got] == [('node3', 'warning')]
    assert got[0]['message'] == 'The DLM of ocfsdata on node3 recovers node2.'
    # the filesystem recovering too: that is recovery_running, said elsewhere
    probes = N.domain(full=False, per_node={3: {'recovery': '2'}})
    probes['node3']['locks']['dlm'][U].update(reco_state='ACTIVE', dead_node=2, reco_map=[2])
    its, _u, _v, _c = watch(look(probes))
    assert not of(its, 'dlm_recovery_running')


def test_without_lock_statistics_nothing_claims_that_nobody_waits():
    its, unknown, view, carry = watch(_waiting(64, fs_stats='0'))
    assert [(i['node'], i['severity']) for i in of(its, 'lock_stats_unavailable')] == [('node2', 'info')]
    assert not of(its, 'lock_wait_long') and unknown == []
    v = _view(view)
    assert v['stats'] is False and v['waiting'] is None and v['oldest_ms'] is None and v['top'] == []
    assert v['busy'] == 1 and v['mean_ms'] is None and 'node2' not in carry['locks']
    # no kernel config to ask: a lock got at all says the counters run
    its, _u, view, _c = watch(_waiting(64, fs_stats='-'))
    assert _view(view)['stats'] is True and of(its, 'lock_wait_long')


def _before(gets_ex, ns_ex, gets_pr=18233, ns_pr=4558250000):
    return {W.KEY: {'locks': {'node1': {U: {'gets_pr': gets_pr, 'gets_ex': gets_ex, 'ns_pr': ns_pr,
                                            'ns_ex': ns_ex}}}}}


def test_the_mean_lock_time_counts_since_the_last_look():
    # 200 EX locks since then, 12 s of waiting between them: 60 ms each
    its, _u, view, carry = watch(look(carry=_before(40011, 30155500000 - 12_000_000_000)))
    got = of(its, 'lock_mean_slow')
    assert [(i['node'], i['severity']) for i in got] == [('node1', 'info')] and 'EX 60 ms over 200 locks' in \
        got[0]['message']
    assert _view(view, 'node1')['mean_ms'] == {'pr': None, 'ex': 60.0}
    assert carry['locks']['node1'][U] == {'gets_pr': 18233, 'gets_ex': 40211, 'ns_pr': 4558250000,
                                          'ns_ex': 30155500000}
    # too few locks to say anything, and a fast mean
    assert not of(watch(look(carry=_before(40200, 30155500000 - 660_000_000)))[0], 'lock_mean_slow')
    assert not of(watch(look(carry=_before(40011, 30155500000 - 2_000_000_000)))[0], 'lock_mean_slow')


def test_a_remount_starts_the_counters_again_and_is_skipped():
    its, _u, view, _c = watch(look(carry=_before(90000, 99_000_000_000_000)))
    assert not of(its, 'lock_mean_slow') and _view(view, 'node1')['mean_ms'] == {'pr': None, 'ex': None}


def test_a_node_not_read_keeps_its_totals_for_the_next_look():
    probes = N.domain(full=False)
    probes['node1'] = N.ocfs2_probe.unreadable('no answer', node='node1')
    _i, _u, _v, carry = watch(look(probes, carry=_before(40011, 1)))
    assert carry['locks']['node1'] == {U: {'gets_pr': 18233, 'gets_ex': 40011, 'ns_pr': 4558250000, 'ns_ex': 1}}


def test_a_volume_the_look_had_no_bytes_left_for_is_not_read():
    probes = N.domain(full=False)
    vol = probes['node2']['locks']['volumes'][U]
    vol.update(read=False, cut=True, lockres=None, waiting=None, busy=None, totals=None, waiters=[], slow=[])
    its, unknown, view, _c = watch(look(probes))
    assert unknown == [] and not of(its, 'lock_wait_long')
    assert _view(view)['read'] is False and _view(view)['waiting'] is None


def test_lock_state_a_mounted_node_cannot_give_is_unknown():
    probes = N.domain(full=False)
    probes['node2']['locks'] = dict(probes['node2']['locks'], state='unknown', error='the probe had no time left')
    _i, unknown, view, _c = watch(look(probes))
    assert {'node': 'node2', 'what': 'lock waits', 'why': 'the probe had no time left'} in unknown
    assert _view(view) is None
    # nothing mounted there: nothing to wait for
    probes = N.domain(full=False, per_node={2: {'mounted': False}})
    probes['node2']['locks'] = dict(probes['node2']['locks'], state='unknown', error='x')
    _i, unknown, _v, _c = watch(look(probes))
    assert not [u for u in unknown if u['what'].startswith('lock waits')]
    # a layout the parser does not know, line for line
    probes = N.domain(full=False)
    probes['node2']['locks']['volumes'][U].update(lockres=0, odd=1520)
    _i, unknown, _v, _c = watch(look(probes))
    assert [u['what'] for u in unknown] == ['lock waits of ocfsdata']


def test_the_public_view_has_counts_and_no_lock_name():
    _i, _u, view, _c = watch(_waiting(40))
    pub = W.public(view)['locks']
    assert pub['ocfsdata']['node2'] == {'waiting': 1, 'oldest_ms': 40000}
    assert INODE not in str(pub) and NOW
