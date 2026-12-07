"""The daily trim of managed datastores in the status (ocfs2_datapath.reclaim_items).

The newest trim any readable node knows counts (one node trims the whole shared volume, the
others note "done elsewhere"): older than 72 h, or none on a datastore made more than 72 h
ago, is trim_overdue. A node that could not be read is unknown and never makes the item go
away. A failed trim within 48 h is a warning with its reason; a domain where no node has the
trim timer enabled is one; a datastore with the daily trim off, or on a LUN that takes no
UNMAP, is information. Discovered domains keep trim_not_scheduled and get none of these.

MK Dec 2026
"""
import copy

import pytest

from pegaprox.core import ocfs2_datapath as D
from pegaprox.core import ocfs2_eval as E
from _ocfs2_node import CLOCK, DATA, DOMAIN, STORAGES, cluster_fw, domain

H = 3600
OLD = '2026-11-01T00:00:00+00:00'
FRESH = '2026-11-28T20:00:00+00:00'
GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}


def stores(**kw):
    return [dict(DOMAIN['datastores'][0], **dict({'storeid': 'ocfsdata', 'wwid': DATA, 'space_reclaim': 'daily',
                                                  'created_at': OLD}, **kw))]


@pytest.fixture
def probes():
    return domain(**GOOD)


def state(probes, node, **kv):
    probes[node]['trim_state'] = {'state': 'ok', 'error': None, 'present': True,
                                  'states': {'ocfsdata': {k: str(v) for k, v in kv.items()}} if kv else {}}


def codes(items, severity=None):
    return [i['code'] for i in items if severity is None or i['severity'] == severity]


def test_a_trim_an_hour_ago_is_told_and_nothing_else(probes):
    items, unknown, view = D.reclaim_items(stores(), probes, CLOCK)
    assert codes(items) == ['trim_last'] and unknown == []
    assert 'by node2' in items[0]['message'] and '85.4 GiB' in items[0]['message']
    assert view['ocfsdata'] == {'last_at': CLOCK - H, 'last_by': 'node2', 'last_bytes': 91697037312, 'parts': None,
                                'result': 'done'}


def test_the_parts_of_the_last_trim_come_from_the_node_that_ran_it(probes):
    for n in probes:
        state(probes, n, AT=CLOCK - H, RESULT='done-elsewhere', LAST_AT=CLOCK - 2 * H, LAST_BY='node3',
              LAST_BYTES=8488222720, PARTS='', FIRST='', DONE='')
    state(probes, 'node3', AT=CLOCK - 2 * H, RESULT='slow', LAST_AT=CLOCK - 2 * H, LAST_BY='node3',
          LAST_BYTES=8488222720, PARTS=13, FIRST=7, DONE=1, ERROR='part 7 of 13 took 50s')
    items, _unknown, view = D.reclaim_items(stores(), probes, CLOCK)
    assert view['ocfsdata']['parts'] == {'parts': 13, 'first': 7, 'done': 1}
    (last,) = [i for i in items if i['code'] == 'trim_last']
    assert '(7.9 GiB, 1 of 13 part(s) from part 7)' in last['message'], last['message']
    state(probes, 'node3', AT=CLOCK - 2 * H, RESULT='trimmed', LAST_AT=CLOCK - 2 * H, LAST_BY='node3',
          LAST_BYTES=8488222720, PARTS=13, FIRST=7, DONE=13)
    items, _unknown, view = D.reclaim_items(stores(), probes, CLOCK)
    assert '(7.9 GiB, all 13 part(s))' in [i for i in items if i['code'] == 'trim_last'][0]['message']
    # a state that does not add up, or the stamp of a trim the node with the parts did not run, names none
    state(probes, 'node3', AT=CLOCK - 2 * H, RESULT='trimmed', LAST_AT=CLOCK - 2 * H, LAST_BY='node3',
          PARTS=13, FIRST=14, DONE=13)
    assert D.reclaim_items(stores(), probes, CLOCK)[2]['ocfsdata']['parts'] is None
    state(probes, 'node3', AT=CLOCK - 3 * H, RESULT='trimmed', LAST_AT=CLOCK - 3 * H, LAST_BY='node3',
          PARTS=13, FIRST=7, DONE=13)
    for n in ('node1', 'node2'):
        state(probes, n, AT=CLOCK - H, RESULT='done-elsewhere', LAST_AT=CLOCK - 2 * H, LAST_BY='node3')
    assert D.reclaim_items(stores(), probes, CLOCK)[2]['ocfsdata']['parts'] is None


def test_the_newest_trim_of_any_node_counts(probes):
    for n in probes:
        state(probes, n, AT=CLOCK - 80 * H, RESULT='done-elsewhere', LAST_AT=CLOCK - 80 * H, LAST_BY='node1')
    assert 'trim_overdue' in codes(D.reclaim_items(stores(), probes, CLOCK)[0], 'warning')
    state(probes, 'node3', AT=CLOCK - H, RESULT='done', LAST_AT=CLOCK - H, LAST_BY='node3', LAST_BYTES=1)
    items = D.reclaim_items(stores(), probes, CLOCK)[0]
    assert 'trim_overdue' not in codes(items) and 'by node3' in items[0]['message']


def test_a_node_that_was_not_read_never_makes_overdue_go_away(probes):
    for n in ('node1', 'node3'):
        state(probes, n, AT=CLOCK - 90 * H, RESULT='done-elsewhere', LAST_AT=CLOCK - 90 * H, LAST_BY='node1')
    probes['node2']['trim_state'] = {'state': 'unknown', 'error': 'the section was cut short'}
    items, unknown, _v = D.reclaim_items(stores(), probes, CLOCK)
    assert 'trim_overdue' in codes(items, 'warning')
    assert unknown == [{'node': 'node2', 'what': 'trim state of ocfsdata', 'why': 'the section was cut short'}]


def test_no_trim_at_all_is_overdue_only_for_a_datastore_older_than_three_days(probes):
    for n in probes:
        state(probes, n)
    items = D.reclaim_items(stores(), probes, CLOCK)[0]
    assert codes(items) == ['trim_overdue'] and 'never' in items[0]['message']
    assert D.reclaim_items(stores(created_at=FRESH), probes, CLOCK)[0] == []


def test_a_recent_failure_is_a_warning_with_its_reason_and_an_old_one_is_not(probes):
    state(probes, 'node1', AT=CLOCK - 2 * H, RESULT='failed', ERROR='hanging\x07', LAST_AT=CLOCK - 3 * H, LAST_BY='node2')
    items = D.reclaim_items(stores(), probes, CLOCK)[0]
    failed = [i for i in items if i['code'] == 'trim_failed']
    assert [(i['node'], i['severity']) for i in failed] == [('node1', 'warning')] and 'hanging?' in failed[0]['message']
    state(probes, 'node1', AT=CLOCK - 49 * H, RESULT='failed', ERROR='hanging', LAST_AT=CLOCK - 3 * H)
    assert 'trim_failed' not in codes(D.reclaim_items(stores(), probes, CLOCK)[0])


def test_a_trim_a_slow_part_stopped_is_a_warning_that_says_what_follows(probes):
    # the lab: at 10 discards a second allocating writes on every node waited up to 36 s
    state(probes, 'node2', AT=CLOCK - 2 * H, RESULT='slow', LAST_AT=CLOCK - 2 * H, LAST_BY='node2',
          ERROR='part 3 of 19 took 41s, after 0 other(s) tonight; the next night goes on after it')
    items = D.reclaim_items(stores(), probes, CLOCK)[0]
    (slow,) = [i for i in items if i['code'] == 'trim_slow']
    assert (slow['node'], slow['severity']) == ('node2', 'warning')
    assert 'part 3 of 19 took 41s' in slow['message'] and 'Allocating writes on every node wait' in slow['message']
    # each night goes on where the last one stopped (bundle 8), it does not begin a part later
    assert 'Each night goes on where the last one stopped' in slow['message']
    # the part it did trim counts as the last trim, so it is not overdue
    assert 'trim_overdue' not in codes(items) and 'trim_failed' not in codes(items)
    state(probes, 'node2', AT=CLOCK - 49 * H, RESULT='slow', LAST_AT=CLOCK - 49 * H, LAST_BY='node2')
    assert 'trim_slow' not in codes(D.reclaim_items(stores(), probes, CLOCK)[0])


def test_no_trim_timer_anywhere_is_a_warning_unless_a_node_was_not_read(probes):
    for p in probes.values():
        p['units']['units']['pegaprox-ocfs2-trim.timer'] = {'enabled': 'disabled', 'active': 'inactive'}
    assert 'trim_timer_missing' in codes(D.reclaim_items(stores(), probes, CLOCK)[0], 'warning')
    probes['node2']['units'] = {'state': 'unknown', 'error': 'cut'}
    assert 'trim_timer_missing' not in codes(D.reclaim_items(stores(), probes, CLOCK)[0])
    # with every datastore's trim off, the timer has nothing to do
    probes['node2']['units'] = copy.deepcopy(probes['node1']['units'])
    assert 'trim_timer_missing' not in codes(D.reclaim_items(stores(space_reclaim='off'), probes, CLOCK)[0])


def test_trim_off_and_no_unmap_are_information(probes):
    assert codes(D.reclaim_items(stores(space_reclaim='off'), probes, CLOCK)[0]) == ['trim_off']
    for p in probes.values():
        p['blockdev']['maps'][DATA]['discard_max_bytes'] = 0
    assert codes(D.reclaim_items(stores(), probes, CLOCK)[0]) == ['trim_unsupported']


def test_only_a_managed_domain_is_judged_by_the_daily_trim(probes):
    managed = dict(DOMAIN, managed=True, datastores=stores())
    res = E.health(managed, probes, storages=STORAGES, now=CLOCK)
    assert 'trim_last' in {i['code'] for i in res['items']}
    res = E.health(DOMAIN, probes, storages=STORAGES, now=CLOCK)
    assert not {'trim_last', 'trim_overdue'} & {i['code'] for i in res['items']}


def test_a_pass_a_slow_part_ended_stays_in_sight_after_its_node_ran_again(probes):
    # the lab: node3's own next run said done-elsewhere over the stamp of its slow pass, and the
    # status forgot both the warning and how far the pass got. Bundle 11 notes the pass on the
    # volume and every node's done-elsewhere keeps its parts
    for n in probes:
        state(probes, n, AT=CLOCK - H, RESULT='done-elsewhere', LAST_AT=CLOCK - 3 * H, LAST_BY='node3',
              LAST_BYTES=8589934592, PARTS=13, FIRST=8, DONE=1)
    items, _unknown, view = D.reclaim_items(stores(), probes, CLOCK)
    assert view['ocfsdata']['parts'] == {'parts': 13, 'first': 8, 'done': 1}
    (last,) = [i for i in items if i['code'] == 'trim_last']
    assert '(8.0 GiB, 1 of 13 part(s) from part 8)' in last['message'], last['message']
    (slow,) = [i for i in items if i['code'] == 'trim_slow']
    assert (slow['node'], slow['severity']) == ('node3', 'warning')
    assert 'stopped early after 1 of 13 part(s) from part 8; the next night goes on after it' in slow['message']
    # while node3 still says slow there is one warning, its own
    state(probes, 'node3', AT=CLOCK - 3 * H, RESULT='slow', LAST_AT=CLOCK - 3 * H, LAST_BY='node3',
          LAST_BYTES=8589934592, PARTS=13, FIRST=8, DONE=1, ERROR='part 8 of 13 took 17s')
    slows = [i for i in D.reclaim_items(stores(), probes, CLOCK)[0] if i['code'] == 'trim_slow']
    assert len(slows) == 1 and 'part 8 of 13 took 17s' in slows[0]['message']
    # a whole pass after it ends the warning
    state(probes, 'node1', AT=CLOCK - 600, RESULT='trimmed', LAST_AT=CLOCK - 600, LAST_BY='node1',
          LAST_BYTES=8589934592, PARTS=13, FIRST=9, DONE=13)
    state(probes, 'node3', AT=CLOCK - 300, RESULT='done-elsewhere', LAST_AT=CLOCK - 600, LAST_BY='node1')
    items = D.reclaim_items(stores(), probes, CLOCK)[0]
    assert 'trim_slow' not in codes(items)
    # an old open pass is no warning any more, as a slow state of that age is none
    for n in probes:
        state(probes, n, AT=CLOCK - 49 * H, RESULT='done-elsewhere', LAST_AT=CLOCK - 49 * H, LAST_BY='node3',
              PARTS=13, FIRST=8, DONE=1)
    assert 'trim_slow' not in codes(D.reclaim_items(stores(), probes, CLOCK)[0])
