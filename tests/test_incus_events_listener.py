"""The events listener of an Incus manager (core/incus_events.py): one stream per cluster
that makes the refresh steps an event concerns run sooner, and nothing more. Polling stays
the truth: the steps here are set to an hour, so only an event can make one run.

What it keeps of an event is its type, lifecycle action, project and the id, class and
status of an operation: no metadata, so the fds of a console operation a careless server
puts into its event never stay. No frame is logged. The stream answers Incus' pings, opens
again after a drop, an idle spell or a message over the cap with a backoff of 1 to 60 s,
goes to the next host when the first refuses, and a step the loop paces runs no more often
for events.

MK Dec 2026 (#542)
"""
import json
import logging
import socket
import struct
import threading
import time

import gevent
import pytest

from _incus_env import manager_from_db, store, trusted_identity, wait_for
from _incus_fake import IncusFake
from pegaprox.core import incus as incus_mod
from pegaprox.core import incus_events as ev
from pegaprox.core.incus import IncusManager
from pegaprox.core.incus_client import IncusClient, instance_path

CID = 'inc0evts'
HOUR = tuple((step, 3600) for step, _every in IncusManager.REFRESH_STEPS)


@pytest.fixture
def fake():
    f = IncusFake().start()
    f.add_instance('web1')
    yield f
    f.stop()


def _manager(db, fake, cid=CID, **row):
    store(db, cid, fake, trusted_identity(fake), **row)
    mgr = manager_from_db(db, cid)
    mgr.REFRESH_STEPS = HOUR
    return mgr


@pytest.fixture
def running(db, fake):
    """A started manager whose steps wait an hour, its stream open."""
    mgr = _manager(db, fake)
    try:
        assert mgr.connect(), mgr.connection_error
        assert mgr.refresh_cache(force=True)
        mgr.start()
        # a stream that does not come up fails the setup and still stops the workers start() began
        assert wait_for(lambda: mgr.events_state()['connected'], 5), mgr.events_state()
        yield mgr
    finally:
        mgr.stop()


def _cli(fake):
    ident = trusted_identity(fake, name='cli')
    return IncusClient(fake.host, fake.port, ident['client_cert_pem'], ident['client_key_pem'], fake.cert_pem)


class _Lines(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.lines = []

    def emit(self, record):
        self.lines.append(record.getMessage())


# -- the stream ------------------------------------------------------------------------------

def test_one_stream_per_cluster_for_lifecycle_and_operations_of_every_project(running, fake):
    calls = fake.calls_to('/1.0/events', 'GET')
    assert len(calls) == 1 and calls[0].query == {'type': 'lifecycle,operation', 'all-projects': 'true'}
    assert fake.event_listener_count() == 1
    # a second start of the hook opens no second stream
    running._start_events()
    gevent.sleep(0.5)
    assert fake.event_listener_count() == 1 and len(fake.calls_to('/1.0/events', 'GET')) == 1


def test_a_restricted_certificate_listens_to_all_its_projects(db, fake):
    fake.add_project('tenant-a')
    ident = trusted_identity(fake, restricted=True, projects=['tenant-a'])
    store(db, CID, fake, ident)
    mgr = manager_from_db(db, CID)
    mgr.REFRESH_STEPS = HOUR
    assert mgr.connect(), mgr.connection_error
    mgr.start()
    try:
        assert wait_for(lambda: mgr.events_state()['connected'], 5), mgr.events_state()
        assert fake.listeners[0].projects == ['tenant-a'] and fake.listeners[0].project is None
    finally:
        mgr.stop()


def test_stop_closes_the_stream(running, fake):
    running.stop()
    assert wait_for(lambda: fake.event_listener_count() == 0, 5)
    st = running._events_st
    assert wait_for(lambda: not st.alive(), 5) and not running.events_state()['running']


def test_the_stop_hook_alone_closes_the_stream(running, fake):
    running._stop_events()
    assert wait_for(lambda: fake.event_listener_count() == 0, 5)
    assert wait_for(lambda: not running.events_state()['running'], 5) and running.running


def test_the_listener_can_be_turned_off_and_polling_goes_on(db, fake, monkeypatch):
    monkeypatch.setattr(ev, 'EVENTS_ON', False)
    mgr = _manager(db, fake)
    mgr.REFRESH_STEPS = IncusManager.REFRESH_STEPS
    assert mgr.connect()
    mgr.start()
    try:
        assert wait_for(lambda: any(r['name'] == 'web1' for r in mgr.get_vm_resources()), 10)
        assert fake.calls_to('/1.0/events', 'GET') == [] and not mgr.events_state()['running']
    finally:
        mgr.stop()


# -- what an event makes run -------------------------------------------------------------------

def test_an_instance_event_runs_the_instance_step_at_once(running, fake):
    fake.add_instance('web2')
    fake.lifecycle('instance-created', '/1.0/instances/web2', name='web2')
    assert wait_for(lambda: any(r['name'] == 'web2' for r in running.get_vm_resources()), 4)


def test_an_operation_of_another_client_shows_as_a_task_at_once(running, fake):
    cli = _cli(fake)
    try:
        r = cli.put(instance_path('web1', 'state'), {'action': 'stop', 'timeout': 30, 'force': False})
        assert wait_for(lambda: any(t['upid'] == r.operation for t in running.get_tasks(limit=100)), 4)
    finally:
        cli.close()


def test_the_member_a_heal_event_names_reaches_the_healing_status(running, fake):
    """MK Dec 2026 - cluster-member-healed names the member Incus took out (incus_ha healed)."""
    fake.lifecycle('cluster-member-updated', '/1.0/cluster/members/incus2')
    fake.lifecycle('cluster-member-healed', '/1.0/cluster/members/incus3')
    assert wait_for(lambda: 'incus3' in running._ha_healed, 4), running._ha_healed
    assert list(running._ha_healed) == ['incus3']


def test_quiet_events_run_no_step(running, fake):
    before = dict(running._refreshed)
    for action in ('instance-console', 'instance-exec', 'instance-file-pushed', 'instance-log-retrieved',
                   'instance-snapshot-created', 'certificate-created', 'config-updated'):
        fake.lifecycle(action, '/1.0/instances/web1', name='web1')
    gevent.sleep(1.5)
    assert running._refreshed == before
    assert running.events_state()['events'] >= 7


@pytest.mark.parametrize('action, steps', [
    ('instance-started', ('instances',)), ('instance-deleted', ('instances',)),
    ('instance-renamed', ('instances',)), ('image-created', ('images',)),
    ('storage-pool-created', ('storage',)), ('storage-volume-deleted', ('storage',)),
    ('network-created', ('storage',)), ('project-created', ('storage',)),
    ('cluster-member-updated', ('members', 'member_state')),
    ('instance-console', ()), ('instance-exec', ()), ('instance-snapshot-created', ()), ('profile-updated', ()),
])
def test_the_steps_of_a_lifecycle_action(action, steps):
    assert ev.steps_of(ev.Event('lifecycle', action=action)) == steps


def test_a_burst_of_events_is_one_pass_not_one_per_event(running, fake, monkeypatch):
    ran = []
    real = running._refresh_instances
    monkeypatch.setattr(running, '_refresh_instances', lambda client: (ran.append(1), real(client)))
    fake.events_burst(500)
    assert wait_for(lambda: running.events_state()['events'] >= 500, 10)
    gevent.sleep(1.5)
    assert 1 <= len(ran) <= 3, len(ran)
    assert len(running._events_st.pending) <= len(IncusManager.REFRESH_STEPS)


def test_a_step_the_loop_paces_runs_no_more_often_for_events(running, fake, monkeypatch):
    """At 10k instances the list is parsed in one piece on the hub; the loop runs it at most
    every STEP_DUTY times what it took, and so do events."""
    monkeypatch.setattr(incus_mod, 'STEP_DUTY', 4)
    assert running.refresh_cache(force=True)
    running._step_cost['instances'] = 0.5            # a gap of 2 s
    last = running._refreshed['instances']
    fake.lifecycle('instance-updated', '/1.0/instances/web1', name='web1')
    # made due (popped) and run again: not before the gap
    assert wait_for(lambda: running._refreshed.get('instances') not in (None, last), 6)
    assert running._refreshed['instances'] - last >= 2.0 - 0.05


def test_an_operation_its_own_follower_waits_on_runs_no_step(running, fake):
    with running._task_lock:
        running._ops['00000000-0000-4000-8000-00000000f011'] = {'status': 'running', '_followed': True}
    assert running._event_steps(ev.Event('operation', op_id='00000000-0000-4000-8000-00000000f011',
                                         op_class='task')) == ()
    assert running._event_steps(ev.Event('operation', op_id='00000000-0000-4000-8000-00000000f012',
                                         op_class='task')) == ('operations',)
    assert running._event_steps(ev.Event('operation', op_id='00000000-0000-4000-8000-00000000f013',
                                         op_class='token')) == ()


# -- what is kept of an event --------------------------------------------------------------------

def test_an_operation_event_keeps_none_of_its_metadata():
    secret = 'c0ffee' * 10
    raw = json.dumps({'type': 'operation', 'project': 'default', 'location': 'incus1', 'timestamp': 'x',
                      'metadata': {'id': '00000000-0000-4000-8000-0000000000aa', 'class': 'websocket',
                                   'status_code': 103, 'description': 'Executing command',
                                   'metadata': {'fds': {'0': secret, 'control': secret[::-1]},
                                                'environment': {'API_KEY': secret}}}})
    got = ev.parse_event(raw)
    assert got == ev.Event('operation', project='default', op_id='00000000-0000-4000-8000-0000000000aa',
                           op_class='websocket', status_code=103)
    assert secret not in repr(got) and secret[::-1] not in repr(got)


@pytest.mark.parametrize('raw', ['', 'not json', '[1]', '{"type": "logging", "metadata": {}}',
                                 '{"type": "lifecycle", "metadata": {"action": "Bad Action!"}}',
                                 '{"type": "lifecycle", "metadata": []}'])
def test_a_message_that_is_no_event_of_ours_is_none(raw):
    assert ev.parse_event(raw) is None


def test_the_fds_a_careless_server_puts_into_events_stay_nowhere(running, fake):
    fake.leak_op_secrets = True
    lines = _Lines()
    root = logging.getLogger()
    old = root.level
    root.addHandler(lines)
    root.setLevel(logging.DEBUG)
    running.logger.addHandler(lines)
    cli = _cli(fake)
    try:
        n = running.events_state()['events']
        r = cli.post(instance_path('web1', 'console'), {'type': 'console'})
        ws = cli.open_operation_socket(r.operation, r.metadata['metadata']['fds']['0'])
        assert wait_for(lambda: running.events_state()['events'] >= n + 2, 5)
        ws.close()
        gevent.sleep(1.0)
    finally:
        cli.close()
        root.removeHandler(lines)
        root.setLevel(old)
        running.logger.removeHandler(lines)
    leaked_events = [e for e in fake.event_log if e['type'] == 'operation' and 'fds' in (e['metadata'].get('metadata')
                                                                                       or {})]
    assert leaked_events, 'the fake put the fds into its events'
    kept = repr(vars(running._events_st)) + repr(running.events_state()) + '\n'.join(lines.lines)
    kept += json.dumps(running.get_tasks(limit=500), default=str)
    assert not [s for s in fake.issued_secrets if s in kept]


def test_no_frame_is_logged(running, fake):
    lines = _Lines()
    root = logging.getLogger()
    old = root.level
    root.addHandler(lines)
    root.setLevel(logging.DEBUG)
    running.logger.addHandler(lines)
    try:
        fake.emit('lifecycle', {'action': 'instance-updated', 'source': '/1.0/instances/web1',
                                'note': 'marker-7f3a-event'})
        for li in list(fake.listeners):
            li.push('{"marker-7f3a-garbage": ')
        assert wait_for(lambda: running.events_state()['skipped'] >= 1, 5)
        gevent.sleep(0.5)
    finally:
        root.removeHandler(lines)
        root.setLevel(old)
        running.logger.removeHandler(lines)
    assert not [line for line in lines.lines if 'marker-7f3a' in line]


# -- a stream that ends ------------------------------------------------------------------------

def test_garbage_is_skipped_and_the_stream_goes_on(running, fake):
    fake.events_garbage()
    assert wait_for(lambda: running.events_state()['skipped'] == 1, 5)
    fake.add_instance('web3')
    fake.lifecycle('instance-created', '/1.0/instances/web3', name='web3')
    assert wait_for(lambda: any(r['name'] == 'web3' for r in running.get_vm_resources()), 4)
    assert running.events_state()['opens'] == 1


def test_a_dropped_stream_opens_again_soon_and_catches_up(running, fake):
    last = running._refreshed.get('instances')
    fake.events_drop()
    assert wait_for(lambda: running.events_state()['opens'] == 2 and running.events_state()['connected'], 5)
    # what happened meanwhile is read sooner than the loop would
    assert wait_for(lambda: running._refreshed.get('instances') not in (None, last), 4)
    assert fake.event_listener_count() == 1


def test_an_idle_stream_opens_again(running, fake, monkeypatch):
    monkeypatch.setattr(ev, 'IDLE_MAX', 0.8)
    fake.events_drop()
    assert wait_for(lambda: running.events_state()['opens'] == 2 and running.events_state()['connected'], 5)
    # the fake pings every 10 s: nothing comes for longer than IDLE_MAX
    assert wait_for(lambda: running.events_state()['opens'] >= 3, 6)
    assert 'no frame for' in (running.events_state()['ended'] or '')


def test_pings_are_answered(db, fake):
    fake.ws_ping_interval = 0.1
    mgr = _manager(db, fake)
    assert mgr.connect()
    mgr.start()
    try:
        assert wait_for(lambda: mgr.events_state()['connected'], 5)
        gevent.sleep(1.5)
        li = fake.listeners[0]
        assert li.conn.pings_sent >= 5 and li.conn.pings_sent - li.conn.pongs <= 2
        assert mgr.events_state()['opens'] == 1 and fake.event_listener_count() == 1
    finally:
        mgr.stop()


def test_a_message_over_the_cap_ends_the_stream_before_it_is_read(running, fake, monkeypatch):
    monkeypatch.setattr(ev, 'MESSAGE_MAX', 4096)
    n = running.events_state()['events']
    fake.emit('lifecycle', {'action': 'instance-updated', 'source': '/1.0/instances/web1', 'pad': 'x' * 20000})
    assert wait_for(lambda: running.events_state()['opens'] >= 2, 5)
    assert running.events_state()['events'] == n
    assert 'more than 4096 bytes' in (running.events_state()['ended'] or '')


class _RecordedHalt(threading.Event):
    """halt of a listener whose waits return at once and are written down; set after `n`."""

    def __init__(self, n):
        super().__init__()
        self.waits, self.n = [], n

    def wait(self, timeout=None):
        self.waits.append(timeout)
        if len(self.waits) >= self.n:
            self.set()
        return self.is_set()


def test_the_backoff_doubles_up_to_60_s(db, fake, monkeypatch):
    halt = _RecordedHalt(9)

    class Recorded(ev._Listener):
        def __init__(self):
            super().__init__()
            self.halt = halt
    monkeypatch.setattr(ev, '_Listener', Recorded)
    monkeypatch.setattr(ev, '_jitter', lambda s: s)
    fake.fail('/1.0/events', kind='status', status=500, message='events are off', times=None)
    mgr = _manager(db, fake)
    assert mgr.connect()
    mgr._start_events()
    try:
        assert wait_for(lambda: halt.is_set(), 10)
        assert halt.waits[:9] == [1.0, 2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0, 60.0], halt.waits
        assert 'events are off' in mgr.events_state()['error']
    finally:
        mgr.stop()


def test_the_jitter_stays_within_a_fifth():
    got = [ev._jitter(10.0) for _ in range(200)]
    assert min(got) >= 8.0 and max(got) <= 12.0 and len(set(got)) > 1


def test_the_backoff_starts_over_after_a_stream_that_lasted(running, fake, monkeypatch):
    monkeypatch.setattr(ev, 'STABLE_AFTER', 0.5)
    for _ in range(3):
        gevent.sleep(0.7)
        opens = running.events_state()['opens']
        fake.events_drop()
        # one second, not the 2, 4, 8 s of drops in a row
        assert wait_for(lambda: running.events_state()['opens'] == opens + 1, 2.5)


def test_the_next_host_takes_the_stream_when_the_first_refuses(db, fake):
    """The hosts share the cluster certificate (a member each in a real cluster)."""
    other = IncusFake(cert=(fake.cert_pem, fake.key_pem)).start()
    try:
        fake.fail('/1.0/events', kind='status', status=500, message='not here', times=None)
        ident = trusted_identity(fake)
        other.trust(ident['client_cert_pem'], name='pegaprox')
        store(db, CID, fake, ident, fallback_hosts=[f'{other.host}:{other.port}'])
        mgr = manager_from_db(db, CID)
        mgr.REFRESH_STEPS = HOUR
        assert mgr.connect() and mgr.current_host == fake.host and mgr._client.port == fake.port
        mgr.start()
        try:
            assert wait_for(lambda: mgr.events_state()['connected'], 6), mgr.events_state()
            assert other.event_listener_count() == 1 and fake.event_listener_count() == 0
            assert mgr.events_state()['host'] == other.host and mgr._client.port == fake.port
        finally:
            mgr.stop()
    finally:
        other.stop()


def test_the_hosts_of_a_try_rotate_after_the_managers_own(db, fake):
    mgr = _manager(db, fake, fallback_hosts=['10.0.0.2', '10.0.0.3', '10.0.0.4'])
    assert mgr.connect()
    try:
        own = (fake.host, fake.port)
        for turn, first_other in ((0, '10.0.0.2'), (1, '10.0.0.3'), (2, '10.0.0.4'), (3, '10.0.0.2')):
            hosts = mgr._events_hosts(turn)
            assert (hosts[0][1], hosts[0][2]) == own and hosts[0][0] is mgr._client
            assert hosts[1][1] == first_other and all(h[0] is None for h in hosts[1:])
    finally:
        mgr.stop()


# -- the reader of the frames ------------------------------------------------------------------

class _Ws:
    """What _Frames needs of a websocket-client WebSocket: its socket and pong()."""

    def __init__(self, sock):
        self.sock = sock
        self.pongs = []

    def pong(self, payload):
        self.pongs.append(payload)


def _frame(op, payload, fin=True, mask=False, length=None):
    n = len(payload) if length is None else length
    head = bytes([(0x80 if fin else 0) | op])
    bit = 0x80 if mask else 0
    if n < 126:
        head += bytes([bit | n])
    elif n < 65536:
        head += bytes([bit | 126]) + struct.pack('!H', n)
    else:
        head += bytes([bit | 127]) + struct.pack('!Q', n)
    return head + (b'\x00\x00\x00\x00' if mask else b'') + payload


@pytest.fixture
def pair():
    a, b = socket.socketpair()
    yield a, b
    a.close()
    b.close()


def test_the_reader_joins_fragments_and_answers_pings(pair):
    a, b = pair
    b.sendall(_frame(0x9, b'keepalive') + _frame(0x1, b'{"type": ', fin=False) + _frame(0xA, b'')
              + _frame(0x0, b'"lifecycle"}'))
    ws = _Ws(a)
    assert ev._Frames(ws, lambda: True).message() == '{"type": "lifecycle"}'
    assert ws.pongs == [b'keepalive']


@pytest.mark.parametrize('data, why', [
    (_frame(0x1, b'x', mask=True), 'a mask'),
    (_frame(0x1, b'', length=(1 << 20) + 1), 'more than'),
    (_frame(0x1, b'a' * 600, fin=False) + _frame(0x0, b'', length=(1 << 20) - 500), 'more than'),
    (_frame(0x0, b'x'), 'out of order'),
    (_frame(0x8, b'\x03\xe8'), 'closed the stream'),
    (_frame(0x9, b'', length=200), 'control frame'),
], ids=['masked', 'too-long', 'too-long-in-pieces', 'continuation-first', 'close', 'long-ping'])
def test_the_reader_ends_on_what_incus_does_not_send_before_reading_it(pair, data, why):
    a, b = pair
    b.sendall(data)
    with pytest.raises(ev._StreamEnded, match=why):
        ev._Frames(_Ws(a), lambda: True).message()


def test_a_frame_that_drips_in_slower_than_the_idle_limit_ends_the_stream(pair, monkeypatch):
    monkeypatch.setattr(ev, 'IDLE_MAX', 0.6)
    a, b = pair
    whole = _frame(0x1, b'{"type": "lifecycle", "metadata": {"action": "instance-updated"}}')

    def drip():
        for byte in whole:
            b.send(bytes([byte]))
            gevent.sleep(0.1)
    g = gevent.spawn(drip)
    began = time.monotonic()
    with pytest.raises(ev._StreamEnded, match='no frame for'):
        ev._Frames(_Ws(a), lambda: True).message()
    assert time.monotonic() - began < 1.5
    g.kill()
