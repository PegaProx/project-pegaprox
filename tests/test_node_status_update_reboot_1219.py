"""The node watcher and a node that reboots for an update (#1219).

background/alerts.py check_node_status_transitions compares the status of every node with
the round before and, after alert_node_status_flap_threshold rounds offline, sends "Node
{node} DOWN" as critical. A node that PegaProx itself reboots for an update is away for a
planned reason and was paged just like a node that failed.

The update tells the watcher when it has handed a reboot to a node and how many seconds it
waits for the node (note_update_reboot, called by the update task of Proxmox and of XCP-ng).
While that time lasts, and one round of the watcher longer, a node that goes away is said
once to be rebooting for an update, as a warning. Is it still away when the time is over,
the critical "Node {node} DOWN" comes after all and says why the node is away; is it back
in time, the recovery says that it is back from its reboot. A node without such a note, and
the other nodes of the cluster, are watched as before.

MK Dec 2026
"""
import types

import gevent
import pytest

import pegaprox.core.manager as mgrmod
from pegaprox.background import alerts
from pegaprox.core.manager import PegaProxManager, UpdateTask
from pegaprox.models.tasks import UpdateTask as ModelUpdateTask
from test_rolling_update_reboot_953 import _FastTime, _ssh, _updating_manager  # noqa: F401

ROUND = 60          # what alert_check_loop sleeps between two rounds
T0 = 1_800_000.0    # any moment of the monotonic clock
DOWN = ('offline', 'Node pve1 is offline on cluster c1', 'critical')
BACK = ('online', 'Node pve1 recovered on cluster c1', 'info')
LATE = ('offline', 'Node pve1 is offline on cluster c1: it did not come back from its reboot '
                    'for an update', 'critical')
FROM_REBOOT = ('online', 'Node pve1 recovered on cluster c1: it is back from its reboot for an update',
               'info')


def _reboot(waited):
    return ('rebooting', f'Node pve1 is rebooting for an update on cluster c1. '
                         f'Expected back within {waited} seconds', 'warning')


class Watch:
    """The watcher with its clock, its clusters and what it sends in the hand of the test:
    `sent` is what it would send, as (status, message, severity)."""

    def __init__(self, monkeypatch, nodes=('pve1',), settings=None, clusters=('c1',)):
        self.monkeypatch = monkeypatch
        self.now = T0
        self.clusters = {cid: {node: {'status': 'online'} for node in nodes} for cid in clusters}
        self.said = []
        monkeypatch.setattr(alerts, 'time', types.SimpleNamespace(monotonic=lambda: self.now))
        monkeypatch.setattr(alerts, 'load_server_settings', lambda: dict(settings or {}))
        monkeypatch.setattr(alerts, '_emit_node_status_event', lambda *args: self.said.append(args))
        for name in ('_node_last_status', '_node_offline_streak', '_node_reboot_hold', '_node_reboot_away'):
            monkeypatch.setattr(alerts, name, {}, raising=False)
        self.look()    # the first round only remembers the nodes

    def look(self):
        """One round of the watcher, at the clock of the test."""
        managers = {cid: types.SimpleNamespace(is_connected=True, get_node_status=lambda s=nodes: s)
                    for cid, nodes in self.clusters.items()}
        self.monkeypatch.setattr(alerts, 'cluster_managers', managers)
        alerts.check_node_status_transitions()

    def round(self, times=1):
        """`times` rounds, a minute each."""
        for _ in range(times):
            self.now += ROUND
            self.look()

    def away(self, node, cluster='c1'):
        self.clusters[cluster][node]['status'] = 'offline'

    def back(self, node, cluster='c1'):
        self.clusters[cluster][node]['status'] = 'online'

    def sent(self):
        return [said[2:5] for said in self.said]


@pytest.fixture
def watch(monkeypatch):
    return Watch(monkeypatch)


def _note(cluster, node, waited):
    note = getattr(alerts, 'note_update_reboot', None)
    assert note is not None, 'alerts.py has no note_update_reboot: the update cannot tell the watcher of a reboot'
    note(cluster, node, waited)


# -- the watcher ---------------------------------------------------------------------------

def test_a_node_that_goes_away_for_an_update_is_said_to_reboot_and_not_to_be_down(watch):
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(600)], 'a node that reboots for an update is not down'
    # said once, as long as the node is away
    watch.round(2)
    assert watch.sent() == [_reboot(600)]
    # and its coming back says where it was
    watch.back('pve1')
    watch.round()
    assert watch.sent() == [_reboot(600), FROM_REBOOT]


def test_the_critical_comes_when_the_node_is_still_away_after_the_time_of_the_update(watch):
    _note('c1', 'pve1', 600)
    due = watch.now + 600 + ROUND
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(600)]
    # the update gave the node up after 600 seconds; the watcher waits one round more
    watch.now, looked = due - 1, len(watch.said)
    watch.look()
    assert len(watch.said) == looked, 'called down before its time was over'
    watch.now = due
    watch.look()
    assert watch.sent() == [_reboot(600), LATE]
    assert alerts._node_reboot_hold == {}, 'the note is kept after it was told of'
    # from there it is a node that is down: said again only when it is back
    watch.round(2)
    assert watch.sent() == [_reboot(600), LATE]
    watch.back('pve1')
    watch.round()
    assert watch.sent() == [_reboot(600), LATE, BACK]


def test_the_notice_waits_like_the_down_alert_until_the_node_is_really_away(watch):
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(2)
    assert watch.sent() == [], 'two rounds are a flap'
    watch.round()
    assert watch.sent() == [_reboot(600)]


def test_the_notice_keeps_to_a_flap_threshold_of_the_settings(monkeypatch):
    watch = Watch(monkeypatch, settings={'alert_node_status_flap_threshold': 5})
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(4)
    assert watch.sent() == []
    watch.round()
    assert watch.sent() == [_reboot(600)]


def test_a_node_that_goes_away_and_is_back_before_the_threshold_is_not_spoken_of(watch):
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(2)
    watch.back('pve1')
    watch.round()
    assert watch.sent() == []
    # the time of the note went by with the node seen online: goes it away later, it is an outage
    watch.round(12)
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [DOWN]


def test_a_node_that_never_went_away_is_paged_like_any_node_when_it_goes_later(watch):
    """The reboot ended between two rounds of the watcher, or there was none to see: once the
    node is seen online after the time of the note, the note is spent."""
    _note('c1', 'pve1', 600)
    watch.round(12)
    assert alerts._node_reboot_hold == {}, 'the note of a node that is back is kept'
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [DOWN]


def test_a_node_that_goes_away_a_round_after_its_note_is_still_said_to_reboot(watch):
    """The node answers online in the first round after the reboot was sent: the shutdown
    takes a moment. The note stays what it is while its time lasts."""
    _note('c1', 'pve1', 600)
    watch.round(2)
    assert watch.sent() == []
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(600)]


def test_a_time_of_the_update_shorter_than_the_streak_sends_the_down_with_its_reason(watch):
    """reboot_timeout can be 60 seconds, less than three rounds of the watcher: there is no
    warning then, and the down alert is the first word, with the reason in it."""
    _note('c1', 'pve1', 60)
    watch.away('pve1')
    watch.round(2)
    assert watch.sent() == []
    watch.round()
    assert watch.sent() == [LATE], 'called down without a word of the update'


def test_a_flap_threshold_above_the_time_of_the_update_sends_the_down_with_its_reason(monkeypatch):
    watch = Watch(monkeypatch, settings={'alert_node_status_flap_threshold': 5})
    _note('c1', 'pve1', 180)
    watch.away('pve1')
    watch.round(4)
    assert watch.sent() == []
    watch.round()
    assert watch.sent() == [LATE]


def test_a_node_without_a_note_is_paged_as_before(watch):
    watch.away('pve1')
    watch.round(2)
    assert watch.sent() == []
    watch.round()
    assert watch.sent() == [DOWN]
    watch.back('pve1')
    watch.round()
    assert watch.sent() == [DOWN, BACK]


def test_the_other_nodes_of_the_cluster_are_paged_as_before(monkeypatch):
    watch = Watch(monkeypatch, nodes=('pve1', 'pve2'))
    _note('c1', 'pve1', 600)
    watch.away('pve2')
    watch.round(3)
    assert watch.sent() == [('offline', 'Node pve2 is offline on cluster c1', 'critical')]


def test_the_note_of_a_node_of_another_cluster_holds_no_node_of_the_same_name(monkeypatch):
    watch = Watch(monkeypatch, clusters=('c1', 'c2'))
    _note('c2', 'pve1', 600)
    watch.away('pve1', 'c1')
    watch.round(3)
    assert watch.sent() == [DOWN]


def test_a_second_reboot_of_the_node_is_said_again_with_its_own_time(watch):
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(3)
    watch.back('pve1')
    watch.round()
    assert watch.sent() == [_reboot(600), FROM_REBOOT]
    _note('c1', 'pve1', 1800)
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(600), FROM_REBOOT, _reboot(1800)]


def test_a_node_still_away_is_down_when_its_note_is_gone(watch):
    """The note lives in the process: is it lost while the watcher last saw the node
    rebooting, the node is no less away."""
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(600)]
    alerts._node_reboot_hold.clear()
    watch.round()
    assert watch.sent() == [_reboot(600), LATE]
def test_a_node_back_from_its_reboot_that_goes_away_again_is_paged_like_any_node(watch):
    """The recovery takes the note: goes the node away again while the time of the update
    would have lasted, it is a node that fails, and not one more reboot for an update."""
    _note('c1', 'pve1', 1800)
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(1800)]
    watch.back('pve1')
    watch.round()
    assert watch.sent() == [_reboot(1800), FROM_REBOOT]
    assert alerts._node_reboot_hold == {}, 'the note outlives the reboot it was given for'
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(1800), FROM_REBOOT, DOWN], \
        'a node that failed after its update was said to reboot for it again'


def test_a_node_back_before_the_threshold_that_fails_while_the_note_lasts_is_paged(watch):
    """The reboot was quick: away for fewer rounds than the streak, and back. That spends the
    note, and the node that fails after it, while the time of the update would still last,
    is a node that is down and not one more reboot."""
    _note('c1', 'pve1', 1800)
    watch.away('pve1')
    watch.round(2)
    watch.back('pve1')
    watch.round()
    assert watch.sent() == [] and alerts._node_reboot_hold == {}, 'the note outlives the quick reboot'
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [DOWN], 'a node that failed after a quick reboot was said to reboot for it'


def test_a_note_that_comes_after_the_status_was_read_outlives_the_recovery_before_it(watch, monkeypatch):
    """The round reads the status of the cluster, and before it gets to the note of the node
    the update after has noted its own reboot: the node seen online in that read is back from
    the reboot before, and the note of the next reboot stays."""
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(3)
    watch.back('pve1')
    nodes = watch.clusters['c1']

    def status_and_then_the_next_reboot():
        read = {node: dict(said) for node, said in nodes.items()}
        _note('c1', 'pve1', 1800)
        return read
    monkeypatch.setattr(alerts, 'cluster_managers', {'c1': types.SimpleNamespace(
        is_connected=True, get_node_status=status_and_then_the_next_reboot)})
    watch.now += ROUND
    alerts.check_node_status_transitions()
    assert watch.sent() == [_reboot(600), FROM_REBOOT]
    fresh = alerts._node_reboot_hold.get(('c1', 'pve1'))
    assert fresh is not None and fresh[1] == 1800, 'the recovery of the reboot before took the note of the next one'
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(600), FROM_REBOOT, _reboot(1800)], 'paged although its update was told of'


def test_a_status_that_comes_after_the_time_of_the_update_is_judged_by_the_clock_then(watch, monkeypatch):
    """A cluster that answers slowly: the round began before the time of the update was over,
    and the status of the node came after it. The node is judged by the clock of its status."""
    _note('c1', 'pve1', 600)
    due = watch.now + 600 + ROUND
    watch.away('pve1')
    watch.round(3)
    assert watch.sent() == [_reboot(600)]
    nodes = watch.clusters['c1']

    def slow_status():
        watch.now = due + 1          # the read took the round past the time of the update
        return {node: dict(said) for node, said in nodes.items()}
    monkeypatch.setattr(alerts, 'cluster_managers', {'c1': types.SimpleNamespace(
        is_connected=True, get_node_status=slow_status)})
    watch.now = due - 5
    alerts.check_node_status_transitions()
    assert watch.sent() == [_reboot(600), LATE], 'the DOWN waited for another round'


@pytest.mark.parametrize('round_takes_the_note', ['seen online after the time of the note',
                                                 'back from its reboot'])
def test_a_note_that_comes_in_while_a_round_takes_the_old_one_stays(watch, monkeypatch,
                                                                   round_takes_the_note):
    """Between its reading of a note and its taking, the update after can note the node:
    that note stays, and the node is said to reboot when it goes away for it."""
    take = getattr(alerts, '_hold_gone', None)
    assert take is not None, \
        'alerts.py has no _hold_gone: the watcher cannot take one note and leave the one after it'
    _note('c1', 'pve1', 600)
    read = alerts._node_reboot_hold[('c1', 'pve1')]
    if round_takes_the_note == 'back from its reboot':
        watch.away('pve1')
        watch.round(3)
        watch.back('pve1')
    else:
        watch.round(10)
    looked = len(watch.said)

    def take_what_it_read(key, hold):
        if hold == read:
            _note('c1', 'pve1', 1800)      # the update after, in that moment
        take(key, hold)

    monkeypatch.setattr(alerts, '_hold_gone', take_what_it_read)
    watch.round()
    # the round that takes the note says the recovery of the node, or nothing
    assert watch.sent()[looked:] == ([FROM_REBOOT] if round_takes_the_note == 'back from its reboot' else [])
    looked = len(watch.said)
    fresh = alerts._node_reboot_hold.get(('c1', 'pve1'))
    assert fresh is not None and fresh != read, \
        'the note that came in between was taken with the one the round had read'
    monkeypatch.setattr(alerts, '_hold_gone', take)
    watch.away('pve1')
    watch.round(3)
    assert watch.sent()[looked:] == [_reboot(1800)], 'paged although its update was told of'


def test_only_the_note_the_watcher_read_is_taken(monkeypatch):
    take = getattr(alerts, '_hold_gone', None)
    assert take is not None, \
        'alerts.py has no _hold_gone: the watcher cannot take one note and leave the one after it'
    holds = {}
    monkeypatch.setattr(alerts, '_node_reboot_hold', holds)
    holds[('c1', 'pve1')] = (T0, 600)
    take(('c1', 'pve1'), (T0, 600))
    assert holds == {}, 'the note the round read is kept'
    holds[('c1', 'pve1')] = (T0, 1800)
    take(('c1', 'pve1'), (T0, 600))
    assert holds == {('c1', 'pve1'): (T0, 1800)}, \
        'the note that came in between was taken with the one the round had read'
    take(('c1', 'pve2'), (T0, 600))
    assert holds == {('c1', 'pve1'): (T0, 1800)}, 'a note of another node was taken'
def test_a_node_first_seen_offline_is_not_paged(watch):
    """A node that was offline when the watcher first looked is taken as it is, as before:
    no alert for it, and the one of a recovery when it is back."""
    watch.clusters['c1']['pve9'] = {'status': 'offline'}
    watch.round(3)
    assert watch.sent() == []
    watch.back('pve9')
    watch.round()
    assert watch.sent() == [('online', 'Node pve9 recovered on cluster c1', 'info')]


def test_the_watcher_says_nothing_while_the_alert_is_switched_off(monkeypatch):
    watch = Watch(monkeypatch, settings={'alert_node_status': False})
    _note('c1', 'pve1', 600)
    watch.away('pve1')
    watch.round(8)
    assert watch.sent() == []


def test_a_status_that_is_neither_online_nor_offline_is_passed_over(watch):
    watch.away('pve1')
    watch.round(2)
    watch.clusters['c1']['pve1']['status'] = 'unknown'
    watch.round()
    assert watch.sent() == []
    watch.away('pve1')
    watch.round()
    assert watch.sent() == [DOWN], 'the round without a status does not count, and does not reset the streak'


def test_the_alert_names_its_node_and_cluster_and_goes_to_the_recipients(monkeypatch):
    watch = Watch(monkeypatch, nodes=('pve1', 'pve2'), settings={'alert_email_recipients': ['oncall@example.org']})
    _note('c1', 'pve2', 600)
    watch.away('pve2')
    watch.round(3)
    assert watch.said == [('c1', 'pve2', 'rebooting',
                           'Node pve2 is rebooting for an update on cluster c1. Expected back within 600 seconds',
                           'warning', ['oncall@example.org'])], watch.said
    watch.away('pve1')
    watch.round(3)
    assert watch.said[1] == ('c1', 'pve1', 'offline', DOWN[1], 'critical', ['oncall@example.org']), watch.said[1]


def test_the_alert_of_a_node_says_in_its_name_what_happened(monkeypatch):
    """The name is the title a channel shows and what a listener can match on: DOWN stays
    DOWN, and the notice is an alert of its own."""
    import pegaprox.utils.webhooks as webhooks
    mails, sent = [], []
    monkeypatch.setattr(alerts, 'send_email', lambda *args: mails.append(args) or (True, None))
    monkeypatch.setattr(webhooks, 'send_to_channels', lambda data, **kw: sent.append(data))
    alerts._emit_node_status_event('c1', 'pve1', 'rebooting', 'Node pve1 is rebooting', 'warning',
                                   ['oncall@example.org'])
    alerts._emit_node_status_event('c1', 'pve1', 'offline', 'Node pve1 is offline', 'critical', [])
    alerts._emit_node_status_event('c1', 'pve1', 'online', 'Node pve1 recovered', 'info', [])
    assert [(s['alert_name'], s['current_value'], s['severity']) for s in sent] == [
        ('Node pve1 rebooting for an update', 'rebooting', 'warning'),
        ('Node pve1 DOWN', 'offline', 'critical'),
        ('Node pve1 recovered', 'online', 'info')]
    # a status the watcher does not know is a recovery, as it was before this change
    alerts._emit_node_status_event('c1', 'pve1', 'maintenance', 'Node pve1 is in maintenance', 'info', [])
    assert sent[3]['alert_name'] == 'Node pve1 recovered'
    assert [mail[:2] for mail in mails] == [(['oncall@example.org'], '[PegaProx] Node pve1 rebooting for an update')]
    assert mails[0][2].startswith('Node pve1 is rebooting\n\nCluster: c1\nNode: pve1\n')


# -- the update tells the watcher ----------------------------------------------------------

def _told(monkeypatch):
    """What the update would tell the watcher, as (cluster, node, seconds)."""
    notes = []
    monkeypatch.setattr(alerts, 'note_update_reboot', lambda *args: notes.append(args), raising=False)
    monkeypatch.setattr(alerts, 'emit_rolling_update_reboot_event', lambda *args, **kw: True)
    return notes


@pytest.mark.parametrize('rolling, expected, waits', [
    ({'status': 'running', 'current_node': 'blade1', 'reboot_timeout': 1800}, 1800, [1800]),
    ({'status': 'running', 'current_node': 'blade1', 'reboot_timeout': 60}, 60, [60]),
    # the run does not wait itself: the node is away all the same, as long as the run would wait
    ({'status': 'running', 'current_node': 'blade1', 'reboot_timeout': 300, 'wait_for_reboot': False}, 300, []),
    # a run that ended long ago says nothing about a node updated by hand now
    ({'status': 'completed', 'current_node': 'blade1', 'reboot_timeout': 60}, 600, [600]), ({}, 600, [600]),
    (None, 600, [600]),
    # nor does a run that is on another node
    ({'status': 'running', 'current_node': 'blade2', 'reboot_timeout': 60}, 600, [600])])
def test_the_update_tells_the_watcher_how_long_it_waits_for_the_node(monkeypatch, rolling, expected, waits):
    monkeypatch.setattr(mgrmod, 'time', _FastTime())
    monkeypatch.setattr(mgrmod, '_read_capped', lambda s, *a, **k: '0')
    notes, order = _told(monkeypatch), []
    m = _updating_manager(True)
    m.id = 'c1'
    m._rolling_update = rolling
    told = alerts.note_update_reboot

    def note(*args):
        order.append('told')
        return told(*args)

    monkeypatch.setattr(alerts, 'note_update_reboot', note, raising=False)
    m._wait_for_node_online = lambda node, timeout=600, **kw: order.append('wait ' + str(timeout)) or True
    PegaProxManager._perform_node_update(m, 'blade1', UpdateTask('blade1', reboot=True))
    # told before the wait begins, with the seconds the wait is given
    assert order == ['told'] + ['wait ' + str(waited) for waited in waits]
    assert notes == [('c1', 'blade1', expected)]


def test_nothing_is_told_of_a_reboot_that_was_not_sent(monkeypatch):
    monkeypatch.setattr(mgrmod, 'time', _FastTime())
    monkeypatch.setattr(mgrmod, '_read_capped', lambda s, *a, **k: '0')
    notes = _told(monkeypatch)
    m = _updating_manager(True)
    m.id = 'c1'
    task = UpdateTask('blade1', reboot=False)
    PegaProxManager._perform_node_update(m, 'blade1', task)
    assert task.status == 'completed' and task.reboot_issued is False, task.error
    assert notes == []


def test_nothing_is_told_of_an_update_whose_node_needed_no_reboot(monkeypatch):
    """needrestart is installed and says the node needs no restart: the task was allowed
    to reboot and did not, so no node goes away."""
    monkeypatch.setattr(mgrmod, 'time', _FastTime())
    monkeypatch.setattr(mgrmod, '_read_capped', lambda s, *a, **k: '0')
    notes = _told(monkeypatch)
    m = _updating_manager(True)
    m.id = 'c1'
    m._ssh_execute = lambda ssh, cmd, task=None: (0, '', '')    # every command succeeds
    task = UpdateTask('blade1', reboot=True)
    PegaProxManager._perform_node_update(m, 'blade1', task)
    assert task.status == 'completed' and task.reboot_issued is False, task.error
    assert notes == []


def test_nothing_is_told_of_a_reboot_whose_command_did_not_reach_the_node(monkeypatch):
    """The connection for the reboot does not come: the node stays up, and nothing may
    hold its alert."""
    monkeypatch.setattr(mgrmod, 'time', _FastTime())
    monkeypatch.setattr(mgrmod, '_read_capped', lambda s, *a, **k: '0')
    notes = _told(monkeypatch)
    m = _updating_manager(True)
    m.id = 'c1'
    connects = []

    def connect(ip, **kw):
        connects.append(ip)
        return _ssh() if len(connects) == 1 else None
    m._ssh_connect = connect
    task = UpdateTask('blade1', reboot=True)
    PegaProxManager._perform_node_update(m, 'blade1', task)
    assert task.status == 'failed' and task.reboot_issued is False, task.error
    assert notes == []


def test_nothing_is_told_of_a_reboot_whose_check_before_it_failed(monkeypatch):
    """`id -u` on the node raises: the task takes it as a reboot under way, as it did, and
    waits for the node; but no command went out, so nothing holds the alert of the node."""
    monkeypatch.setattr(mgrmod, 'time', _FastTime())
    monkeypatch.setattr(mgrmod, '_read_capped', lambda s, *a, **k: '0')
    notes = _told(monkeypatch)
    m = _updating_manager(True)
    m.id = 'c1'
    connects = []

    def connect(ip, **kw):
        connects.append(ip)
        ssh = _ssh()
        if len(connects) > 1:
            ssh.exec_command.side_effect = OSError('Socket is closed')
        return ssh
    m._ssh_connect = connect
    task = UpdateTask('blade1', reboot=True)
    PegaProxManager._perform_node_update(m, 'blade1', task)
    assert len(connects) == 2 and task.reboot_issued is True, task.error
    assert notes == [], 'the watcher was told of a reboot that was never sent'


@pytest.mark.parametrize('drops', [False, True], ids=['the command is answered', 'the login drops with it'])
def test_the_watcher_is_told_before_the_rolling_update_says_the_node_reboots(monkeypatch, drops):
    """The rolling update says that a node reboots through its channels, which may take a
    while: the watcher holds the node from before that, also when the login drops as the
    command goes out."""
    monkeypatch.setattr(mgrmod, 'time', _FastTime())
    monkeypatch.setattr(mgrmod, '_read_capped', lambda s, *a, **k: '0')
    order = []
    monkeypatch.setattr(alerts, 'note_update_reboot', lambda *args: order.append('told'), raising=False)
    monkeypatch.setattr(alerts, 'emit_rolling_update_reboot_event', lambda *a, **kw: order.append('said'))
    m = _updating_manager(True)
    m.id = 'c1'
    m._rolling_update = {'status': 'running', 'current_node': 'blade1', 'reboot_timeout': 900}
    if drops:
        def send(ssh, ip, is_root, went=None):
            went.append('exec')
            raise EOFError('the login dropped')
        m._send_reboot = send
    PegaProxManager._perform_node_update(m, 'blade1', UpdateTask('blade1', reboot=True))
    assert order == ['told', 'said'], order


def test_an_xcpng_host_is_told_of_before_the_rolling_update_says_it_reboots(monkeypatch):
    from pegaprox.core import xcpng
    monkeypatch.setattr(xcpng.time, 'sleep', lambda s: gevent.sleep(0))    # yields to the hub
    order = []
    monkeypatch.setattr(alerts, 'note_update_reboot', lambda *args: order.append('told'), raising=False)
    monkeypatch.setattr(alerts, 'emit_rolling_update_reboot_event', lambda *a, **kw: order.append('said'))
    out = types.SimpleNamespace(read=lambda *a: b'', channel=types.SimpleNamespace(recv_exit_status=lambda: 0))
    ssh = types.SimpleNamespace(exec_command=lambda cmd, timeout=None: (None, out, out), close=lambda: None)
    mgr = types.SimpleNamespace(id='x1', _rolling_update={'status': 'running', 'current_node': 'h1',
                                                          'reboot_timeout': 900},
                                _get_host_ip=lambda n: '10.0.0.9', _ssh_connect=lambda ip: ssh,
                                _wait_for_host_online=lambda n, timeout=300: True)
    xcpng.XcpngManager._perform_node_update(mgr, 'h1', ModelUpdateTask('h1', True))
    assert order == ['told', 'said'], order

@pytest.mark.parametrize('rolling, expected, waits', [
    ({'status': 'running', 'current_node': 'h1', 'reboot_timeout': 1800}, 1800, [1800]),
    ({'status': 'running', 'current_node': 'h1', 'reboot_timeout': 60}, 60, [60]),
    ({'status': 'running', 'current_node': 'h1', 'reboot_timeout': 300, 'wait_for_reboot': False}, 300, []),
    ({'status': 'completed', 'reboot_timeout': 60}, 300, [300]), ({}, 300, [300])])
def test_an_xcpng_host_is_told_of_the_same_way(monkeypatch, rolling, expected, waits):
    from pegaprox.core import xcpng
    monkeypatch.setattr(xcpng.time, 'sleep', lambda s: gevent.sleep(0))    # yields to the hub
    notes, order = _told(monkeypatch), []
    told = alerts.note_update_reboot

    def note(*args):
        order.append('told')
        return told(*args)

    monkeypatch.setattr(alerts, 'note_update_reboot', note, raising=False)
    out = types.SimpleNamespace(read=lambda *a: b'', channel=types.SimpleNamespace(recv_exit_status=lambda: 0))
    ssh = types.SimpleNamespace(exec_command=lambda cmd, timeout=None: (None, out, out), close=lambda: None)
    mgr = types.SimpleNamespace(id='x1', _rolling_update=rolling, _get_host_ip=lambda n: '10.0.0.9',
                                _ssh_connect=lambda ip: ssh,
                                _wait_for_host_online=lambda n, timeout=300: order.append('wait ' + str(timeout))
                                or True)
    task = ModelUpdateTask('h1', True)
    xcpng.XcpngManager._perform_node_update(mgr, 'h1', task)
    assert task.reboot_issued is True
    assert order == ['told'] + ['wait ' + str(waited) for waited in waits]
    assert notes == [('x1', 'h1', expected)]
