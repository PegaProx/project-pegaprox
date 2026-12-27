"""The warnings of an Incus cluster (core/incus_warnings.py, phase 4b): the refresh step
'warnings' and get_warnings, against the protocol fake (tests/_incus_fake_admin.py).

  * one GET /1.0/warnings?recursion=1 per pass, no project; what is new or acknowledged,
    bounded, every text cut; PegaProx acknowledges nothing
  * a warning of a guest names its vmid, in the right one of two projects with that name;
    the heartbeat warning names the member its address belongs to, and counts as live
    while its count goes up (or the member list says the member is offline): the one a
    former leader left new while the member is back is spent
  * a 403 of a certificate restricted to projects is a list that was not read, never one
    without warnings; it is asked again after REFUSED_RETRY, and while it is held a pass
    whose members failed too counts as failed
  * any other failure keeps the last rows until they are old, then they are unread
  * a confined reader gets the warnings of its projects only

MK Dec 2026 (#542)
"""
import re
import time

import pytest

from _incus_env import lab_fake, manager_from_db, store, trusted_identity
from _incus_fake_admin import HEARTBEAT_TIMEOUT
from pegaprox.core import incus_warnings as W

CID = 'inc0b4wf'
ADDRESSES = {'incus-2': '192.0.2.12:8443', 'incus-3': '192.0.2.13:8443'}


@pytest.fixture
def lab():
    """The lab fake, all members online; incus-2 and incus-3 at addresses of their own (TEST-NET,
    nothing is dialled there), so a heartbeat warning names one member."""
    with lab_fake(incus3='Online') as fake:
        for name, addr in ADDRESSES.items():
            fake.set_member(name, url=f'https://{addr}', _url_set=True)
            fake.members[name].pop('_node', None)
        yield fake


def _connect(db, fake, **ident):
    store(db, CID, fake, trusted_identity(fake, **ident))
    m = manager_from_db(db, CID)
    assert m.connect(), m.connection_error
    assert m.refresh_cache(force=True)
    return m


@pytest.fixture
def mgr(db, lab):
    m = _connect(db, lab)
    yield m
    m.stop()


@pytest.fixture
def restricted(db, lab):
    m = _connect(db, lab, restricted=True, projects=('tenant-a',))
    yield m
    m.stop()


def _clock(mgr):
    """The clocks of the manager's read path, moved by hand: off[0] seconds ahead."""
    off = [0.0]
    base_m, base_w = time.monotonic(), time.time()
    mgr._mono = lambda: base_m + off[0]
    mgr._wall = lambda: base_w + off[0]
    return off


def _reads(fake):
    return fake.calls_to('/1.0/warnings', 'GET')


def _vmid(mgr, name, project='default'):
    return mgr._cache['guest_keys'][(project, name)]


def test_the_rows_of_what_incus_warns_about(mgr, lab):
    pool = lab.add_warning('Storage pool unavailable', 'Failed mounting pool "local"', location='incus-2')
    a = lab.add_warning('Failed to autostart instance', 'Failed to start device "eth0"', location='incus-2',
                        project='tenant-a', entity_url='/1.0/instances/web1?project=tenant-a')
    d = lab.add_warning('Failed to autostart instance', 'no room ' * 120, location='incus-1', project='default',
                        entity_url='/1.0/instances/web1', status='acknowledged', count=3)
    lab.add_warning('AppArmor support has been disabled', location='incus-3', status='resolved')
    off = lab.offline_member_warning('incus-3')
    lab.clear_calls()
    assert mgr.refresh_now('warnings')

    rows = mgr.get_warnings()
    assert not getattr(rows, 'unavailable', False), rows.text
    by = {r['uuid']: r for r in rows}
    assert set(by) == {pool['uuid'], a['uuid'], d['uuid'], off['uuid']}, 'a resolved warning is no warning'
    assert rows[0]['uuid'] == pool['uuid'], 'the high ones first'
    p = by[pool['uuid']]
    assert (p['type'], p['severity'], p['status'], p['member'], p['project'], p['vmid'], p['count']) == \
        ('Storage pool unavailable', 'high', 'new', 'incus-2', '', None, 1)
    assert isinstance(p['first_seen'], int) and isinstance(p['last_seen'], int) and p['live'] is True
    # two guests named web1: each warning names its own
    assert (by[a['uuid']]['vmid'], by[a['uuid']]['instance']) == (_vmid(mgr, 'web1', 'tenant-a'), 'web1')
    assert by[d['uuid']]['vmid'] == _vmid(mgr, 'web1') != by[a['uuid']]['vmid']
    assert by[d['uuid']]['status'] == 'acknowledged' and by[d['uuid']]['count'] == 3
    assert len(by[d['uuid']]['message']) == W.MESSAGE_MAX
    o = by[off['uuid']]
    assert (o['type'], o['severity'], o['member'], o['offline_member'], o['live']) == \
        ('Offline cluster member', 'low', 'incus-2', 'incus-3', True), 'reported by the leader, about incus-3'
    assert '192.0.2.13:8443' in o['message'] and HEARTBEAT_TIMEOUT in o['message']

    (read,) = _reads(lab)
    assert read.query.get('recursion') == '1' and 'project' not in read.query and 'filter' not in read.query
    assert lab.warning_writes == [] and [c for c in lab.calls if c.method != 'GET'] == []


def test_one_list_per_pass_and_pegaprox_acknowledges_nothing(mgr, lab):
    lab.offline_member_warning('incus-3')
    lab.clear_calls()
    for _ in range(3):
        assert mgr.refresh_cache(force=True)
    assert len(_reads(lab)) == 3
    assert lab.warning_writes == []


def test_a_restricted_certificate_gets_an_unread_list_never_none(restricted, lab):
    lab.add_warning('Storage pool unavailable', 'gone', location='incus-2')
    rows = restricted.get_warnings()
    assert getattr(rows, 'unavailable', False) is True and rows == []
    assert (rows.status, rows.code) == (403, 'INCUS_RESTRICTED')
    assert 'restricted to projects' in rows.text and 'Certificate is restricted' in rows.text
    # Incus answered: no error of the step on every pass, and the pass worked
    assert 'warnings' not in restricted.refresh_errors()
    assert restricted._consecutive_failures == 0


def test_a_refusal_is_asked_again_after_its_time_and_at_once_for_another_certificate(restricted, lab):
    off = _clock(restricted)
    lab.clear_calls()
    for step in (60, 300, W.REFUSED_RETRY - 400):
        off[0] += step
        assert restricted.refresh_now('warnings')
    assert _reads(lab) == [], 'held: not asked every pass'
    off[0] += 50
    assert restricted.refresh_now('warnings')
    assert len(_reads(lab)) == 1
    assert restricted.get_warnings().status == 403
    # another certificate (a rotation) is asked at once
    restricted.client_fingerprint = 'f' * 64
    assert restricted.refresh_now('warnings')
    assert len(_reads(lab)) == 2


def test_a_held_refusal_does_not_make_a_pass_work_whose_members_failed(restricted, lab):
    """The step asks nothing while the refusal is held; a pass where every call failed is
    still a failed one, or a cluster out of reach would never go offline."""
    assert restricted.refresh_cache(force=True)
    lab.fail(re.compile(r'^/1\.0/'), kind='status', status=500, message='Internal server error', times=None)
    for _ in range(3):
        restricted.refresh_cache(force=True)
    assert restricted._consecutive_failures == 3
    assert 'members did not answer' in restricted.refresh_errors()['warnings']
    lab.clear_faults()
    assert restricted.refresh_cache(force=True)
    assert restricted._consecutive_failures == 0 and 'warnings' not in restricted.refresh_errors()
    assert restricted.get_warnings().status == 403


def test_any_other_failure_keeps_the_last_rows_until_they_are_old(mgr, lab):
    off = _clock(mgr)
    w = lab.add_warning('Network unavailable', 'incusbr1 is down', location='incus-3')
    assert mgr.refresh_now('warnings')
    lab.fail('/1.0/warnings', kind='status', status=500, message='Failed to get warnings', times=None)
    off[0] += 10
    mgr.refresh_now('warnings')
    assert 'Failed to get warnings' in mgr.refresh_errors()['warnings']
    assert [r['uuid'] for r in mgr.get_warnings()] == [w['uuid']]
    off[0] += mgr.stale_after('warnings') + 1
    rows = mgr.get_warnings()
    assert getattr(rows, 'unavailable', False), 'old rows are no live ones'
    assert rows == [] and 'were not read for' in rows.text


@pytest.mark.parametrize('answer', [b'{"type":"sync","status":"Success","status_code":200,"metadata":{}}',
                                    b'{"type":"sync","status":"Success","status_code":200,"metadata":"none"}'])
def test_an_answer_that_is_no_list_is_no_list_without_warnings(mgr, lab, answer):
    lab.fail('/1.0/warnings', kind='raw', raw=(200, {'Content-Type': 'application/json'}, answer), times=None)
    mgr._step_ok.pop('warnings', None)
    mgr.refresh_now('warnings')
    rows = mgr.get_warnings()
    assert getattr(rows, 'unavailable', False), 'an answer that is no list is no list without warnings'
    assert 'something else' in rows.text


def test_warnings_never_read_or_a_cluster_not_connected_are_unread(mgr, lab):
    mgr._step_ok.pop('warnings')
    assert getattr(mgr.get_warnings(), 'unavailable', False), 'never read is not none'
    assert mgr.refresh_now('warnings')
    assert mgr.get_warnings() == [] and not getattr(mgr.get_warnings(), 'unavailable', False)
    mgr.is_connected = False
    rows = mgr.get_warnings()
    assert getattr(rows, 'unavailable', False), 'a cluster not connected has no warnings read'
    assert rows.offline


def test_a_heartbeat_warning_counts_while_it_counts_up(mgr, lab):
    off = _clock(mgr)
    w = lab.offline_member_warning('incus-3')

    def live():
        assert mgr.refresh_now('warnings')
        (row,) = [r for r in mgr.get_warnings() if r['uuid'] == w['uuid']]
        return row['live']
    assert live() is True, 'seen at once, written just now'
    off[0] += 30
    assert live() is True
    # the heartbeat stopped failing, or the member that wrote it is no leader any more: the
    # lab saw two stay new with the members back
    off[0] += W.OFFLINE_FRESH
    assert live() is False
    lab.offline_member_warning('incus-3')
    assert live() is True, 'counted up again'
    off[0] += W.OFFLINE_FRESH + 1
    assert live() is False
    # what the member list says counts as well
    lab.set_member('incus-3', status='Offline')
    assert mgr.refresh_now('members')
    assert live() is True


def test_an_old_heartbeat_warning_first_seen_now_is_spent(mgr, lab):
    lab.offline_member_warning('incus-3')
    w = lab.offline_member_warning('incus-2', reporter='incus-1')
    w['last_seen_at'] = '2026-12-01T10:00:00.123456789Z'
    assert mgr.refresh_now('warnings')
    rows = {r['offline_member']: r['live'] for r in mgr.get_warnings()}
    assert rows == {'incus-3': True, 'incus-2': False}


def test_an_address_two_members_have_names_neither(mgr, lab):
    lab.set_member('incus-2', url='https://192.0.2.13:8443', _url_set=True)
    assert mgr.refresh_now('members')
    lab.offline_member_warning('incus-3')
    assert mgr.refresh_now('warnings')
    (row,) = mgr.get_warnings()
    assert row['offline_member'] is None and row['member'] == 'incus-2'


def test_at_most_warnings_max_rows_the_high_ones_first(mgr, lab, monkeypatch):
    monkeypatch.setattr(W, 'WARNINGS_MAX', 40)
    for i in range(50):
        lab.add_warning('Proxy bridge netfilter not enabled', f'note {i}', location='incus-1')
    high = [lab.add_warning('Network unavailable', 'down', location='incus-2')['uuid'] for _ in range(3)]
    lab.add_warning('T' * 500, 'y and z ' * 900, location='incus-1', severity='critical-ish')
    assert mgr.refresh_now('warnings')
    rows = mgr.get_warnings()
    assert len(rows) == 40 and mgr._wrn_cut == 14
    # the cut goes with the rows, filtered ones too: a warning cut off is none gone
    assert (rows.cut, rows.cut_rank) == (14, W._RANK['low'])
    assert mgr.get_warnings(projects=()).cut == 14
    assert {r['uuid'] for r in rows[:3]} == set(high)
    assert all(len(r['type']) <= W.TYPE_MAX and len(r['message']) <= W.MESSAGE_MAX for r in rows)
    assert {r['severity'] for r in rows} <= set(W.SEVERITIES)


def test_a_confined_reader_gets_the_warnings_of_its_projects_only(mgr, lab):
    lab.add_warning('Storage pool unavailable', location='incus-2')
    a = lab.add_warning('Failed to autostart instance', location='incus-2', project='tenant-a',
                        entity_url='/1.0/instances/web1?project=tenant-a')
    lab.add_warning('Failed to autostart instance', location='incus-1', project='default',
                    entity_url='/1.0/instances/web1')
    assert mgr.refresh_now('warnings')
    assert [r['uuid'] for r in mgr.get_warnings(projects={'tenant-a'})] == [a['uuid']]
    assert mgr.get_warnings(projects=()) == []
    assert len(mgr.get_warnings()) == 3


def test_the_snapshot_times_of_one_guest_by_its_name_and_project(mgr, lab):
    lab.add_snapshot('web1', 'before', project='tenant-a')
    lab.clear_calls()
    vmid = _vmid(mgr, 'web1', 'tenant-a')
    (snap,) = mgr.snapshot_times(vmid)
    assert snap[0] == 'before' and abs(snap[1] - time.time()) < 120
    (call,) = lab.calls
    assert (call.path, call.query.get('project'), call.query.get('recursion')) == \
        ('/1.0/instances/web1/snapshots', 'tenant-a', '1')
    # a vmid the list does not have asks nothing; a failed read is None, not "no snapshots"
    lab.clear_calls()
    assert mgr.snapshot_times(999999) is None and lab.calls == []
    lab.fail('/1.0/instances/web1/snapshots', kind='status', status=500)
    assert mgr.snapshot_times(vmid) is None
