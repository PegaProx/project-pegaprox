"""What one SPICE console of an Incus VM costs this instance, and that it all comes back.

One session is one console hold (utils/realtime.hold_console: the budgets of the console
sockets) however many channels it links, and PEGAPROX_INCUS_SPICE_CHANNELS (12) of the
INCUS_RELAYS_MAX relays the terminals count as well (api/incus_console_api.py), taken when
its main channel comes and before Incus is asked: a session never links half its channels
and leaves the keyboard (inputs links last) without one. A refusal says so. At most that
many channels, frames of 1 MiB either way, eight sessions open or waiting per account; a
session whose page never came is gone after 60 s; and the relay that is killed (the
shutdown of the instance) gives back what it held as one that ends.

MK Dec 2026 (#542)
"""
import gevent

import _incus_fake_ws as fws
import pegaprox.utils.realtime as rtu
from _incus_spice_env import (Spice, console_posts, env, fake, held, new_session, nothing_held,  # noqa: F401
                              session_path, spice_state, vga_session)
from pegaprox.api import incus_console_api as relay_mod
from pegaprox.api import incus_spice_api as spice_api
from pegaprox.core import incus_spice


def test_one_session_is_one_console_hold_and_its_channels_in_the_relays(env, fake):
    api, mgr, ids, client = env
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    spice.link_listed()
    assert len(vga_session(fake).linked()) == 10
    assert rtu.consoles_open() == 1
    assert relay_mod.relays_open() == spice_api.SPICE_CHANNELS == 12
    spice.leave()
    assert spice.join() and nothing_held()


def test_no_room_for_a_whole_console_among_the_relays_refuses_it_and_says_what_it_takes(env, fake, monkeypatch):
    api, mgr, ids, client = env
    monkeypatch.setattr(relay_mod, 'INCUS_RELAYS_MAX', 20)
    # 9 relays of terminals are open: 11 free, one SPICE console takes 12
    for _ in range(9):
        assert relay_mod._claim_relay()
    r = client.post(session_path(ids['vm1']), json={})
    assert r.status_code == 503 and r.get_json()['code'] == 'INCUS_RELAYS_FULL'
    want = 'No room for a SPICE console: it takes 12 of the 20 Incus relays, 11 are free (PEGAPROX_INCUS_RELAYS_MAX)'
    assert r.get_json()['error'] == want
    # the room went between the session and its main channel: refused there, before Incus
    for _ in range(9):
        relay_mod._release_relay()
    sid = new_session(client, ids['vm1'])['session']
    for _ in range(9):
        assert relay_mod._claim_relay()
    fake.clear_calls()
    spice = Spice(api, sid)
    spice.main.put(fws.spice_link(1))
    assert spice.join()
    assert spice.main.closed == (1013, want)
    assert console_posts(fake) == [] and relay_mod.relays_open() == 9 and rtu.consoles_open() == 0
    for _ in range(9):
        relay_mod._release_relay()
    assert nothing_held()


def test_at_most_the_channels_of_a_session_are_linked(env, fake, monkeypatch):
    api, mgr, ids, client = env
    monkeypatch.setattr(spice_api, 'SPICE_CHANNELS', 3)
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    _page, result = spice.channel(2)
    assert result == 0
    _page, result = spice.channel(4)
    assert result == 0
    over = spice.open(3)
    assert over.wait_closed() == (1008, 'A SPICE console takes 3 channels at most (PEGAPROX_INCUS_SPICE_CHANNELS)')
    assert len(vga_session(fake).channels) == 3 and relay_mod.relays_open() == 3
    spice.leave()
    assert spice.join() and nothing_held()


def test_an_account_with_no_room_for_a_console_is_refused_before_incus(env, fake, monkeypatch):
    api, mgr, ids, client = env
    monkeypatch.setattr(rtu, 'MAX_CONSOLES_PER_USER', 1)
    # the account holds a console in another session already
    key, room = rtu.hold_console('root', lambda: None, sid='another-session')
    assert key is not None
    sid = new_session(client, ids['vm1'])['session']
    fake.clear_calls()
    spice = Spice(api, sid)
    spice.main.put(fws.spice_link(1))
    assert spice.join()
    from pegaprox.api.vms import ACCOUNT_CONSOLES_CLOSE, ACCOUNT_CONSOLES_ERROR
    assert spice.main.closed == (ACCOUNT_CONSOLES_CLOSE, ACCOUNT_CONSOLES_ERROR)
    assert console_posts(fake) == [] and relay_mod.relays_open() == 0
    rtu.release_websocket(key)
    assert nothing_held()


def test_a_message_over_a_mib_ends_the_channel_either_way(env, fake, monkeypatch):
    api, mgr, ids, client = env
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    display, result = spice.channel(2)
    assert result == 0
    # from the page (simple-websocket caps it at 1 MiB as well, max_message_size)
    display.put(b'\0' * (spice_api.FRAME_MAX + 1))
    assert display.wait_closed() == (1009, 'A message of more than 1 MiB')
    # from Incus: a frame over the cap ends that channel
    monkeypatch.setattr(incus_spice, 'FRAME_MAX', 1000)
    fake.spice_handler = lambda ch, t, p: fws.spice_message(300, b'\xaa' * 2000) if ch.name == 'cursor' else None
    cursor, result = spice.channel(4)
    assert result == 0
    cursor.put(fws.spice_message(101, b'go'))
    assert cursor.wait_closed() == (1000, 'The channel ended')
    assert not [p for p in (display, cursor) if b'\xaa' * 2000 in bytes(p.got)]
    # the console itself goes on
    assert spice.main.closed is None
    spice.leave()
    assert spice.join() and nothing_held()


def _channel_over_a_pair():
    """A SpiceChannel on a real websocket-client socket whose other end the test writes the
    frames of Incus into, byte for byte."""
    import socket
    import websocket
    ours, theirs = socket.socketpair()
    ws = websocket.WebSocket()
    ws.sock, ws.connected = ours, True
    return incus_spice.SpiceChannel(ws), theirs


def _header(opcode, length, fin=True):
    import struct
    return bytes([(0x80 if fin else 0) | opcode, 127]) + struct.pack('!Q', length)


def test_a_frame_from_incus_over_the_cap_ends_the_channel_from_its_header(monkeypatch):
    """The header says more than FRAME_MAX: the channel ends there, before a byte of the
    payload is read (a header may say up to 2^63 bytes, which recv_data used to read whole
    before the check). A message of several frames counts them together."""
    monkeypatch.setattr(incus_spice, 'FRAME_MAX', 1000)
    chan, incus = _channel_over_a_pair()
    try:
        incus.sendall(_header(2, 1 << 40) + b'\xaa' * 16)
        try:
            chan.recv(2.0)
            raise AssertionError('the channel took the frame')
        except incus_spice.SpiceClosed as e:
            assert 'Incus sent a frame of more than' in str(e), e
    finally:
        incus.close()
    chan, incus = _channel_over_a_pair()
    try:
        # 600 bytes, not the last frame; then a continuation that would make it 1200
        incus.sendall(_header(2, 600, fin=False) + b'\xbb' * 600 + _header(0, 600) + b'\xbb' * 16)
        try:
            for _ in range(3):
                chan.recv(2.0)
            raise AssertionError('the channel took the message')
        except incus_spice.SpiceClosed as e:
            assert 'Incus sent a frame of more than' in str(e), e
        assert chan.received == 0
    finally:
        incus.close()
    # a message under the cap in two frames comes whole
    chan, incus = _channel_over_a_pair()
    try:
        incus.sendall(_header(2, 400, fin=False) + b'\x01' * 400 + _header(0, 400) + b'\x02' * 400)
        got = b''
        for _ in range(3):
            got += chan.recv(2.0)
            if got:
                break
        assert got == b'\x01' * 400 + b'\x02' * 400 and chan.ended is None
    finally:
        incus.close()


def test_an_account_opens_eight_sessions_at_most_and_a_page_that_never_came_frees_its_place(env, fake, monkeypatch):
    api, mgr, ids, client = env
    for _ in range(spice_api.SESSIONS_PER_USER):
        new_session(client, ids['vm1'])
    fake.clear_calls()
    r = client.post(session_path(ids['vm1']), json={})
    assert r.status_code == 429 and r.get_json()['code'] == 'INCUS_SPICE_SESSIONS'
    assert fake.calls == [], 'refused before the guest is read'
    monkeypatch.setattr(spice_api, 'SESSION_FIRST_CONNECT', 0.2)
    gevent.sleep(0.3)
    assert client.post(session_path(ids['vm1']), json={}).status_code == 200
    assert spice_api.sessions_open() == 1


def test_a_killed_main_channel_gives_back_what_it_held_and_closes_control(env, fake):
    """end_out_of_pool kills the consoles that left the request pool at shutdown: each
    unwinds as one that ended."""
    api, mgr, ids, client = env
    spice = Spice(api, new_session(client, ids['vm1'])['session'])
    spice.link_main()
    pages = spice.link_listed()
    vga = vga_session(fake)
    spice.jobs[0].kill(block=True, timeout=10)
    assert spice.join()
    assert vga.ended and all(c.closed_by is not None for c in vga.channels)
    assert all(p.closed is not None for p in pages)
    # the main page too: its relay was killed before it could close it
    assert spice.main.closed == (spice_api.CLOSE_ENDED, 'The console ended'), spice.main.closed
    assert nothing_held()


def test_the_defaults_of_the_budgets():
    """S0: 10 channels for the lab's VM, so 12 by default (8 left the keyboard dead); Incus
    has no idle limit, ours is 30 minutes."""
    import os
    if not os.environ.get('PEGAPROX_INCUS_SPICE_CHANNELS'):
        assert spice_api.SPICE_CHANNELS == 12
    if not os.environ.get('PEGAPROX_INCUS_SPICE_IDLE'):
        assert spice_api.SPICE_IDLE == 1800
    assert spice_api.SESSION_FIRST_CONNECT == 60 and spice_api.FRAME_MAX == incus_spice.FRAME_MAX == 1 << 20


def test_every_text_a_page_socket_is_closed_with_fits_a_close_frame():
    """A close reason holds 123 bytes; a longer one is cut off on its way to the page."""
    from pegaprox.api.vms import ACCOUNT_CONSOLES_ERROR, CONSOLES_FULL_ERROR, STANDBY_CONSOLE_ERROR
    texts = [spice_api.UNKNOWN_SESSION, spice_api.NOT_SPICE, spice_api.HUNG_UP,
             spice_api.NO_SPICE.format(vmid=999999999),
             spice_api.RELAYS_FULL_ERROR.format(need=99, max=99999, free=99999),
             f'A SPICE console takes {9999} channels at most (PEGAPROX_INCUS_SPICE_CHANNELS)',
             ACCOUNT_CONSOLES_ERROR, CONSOLES_FULL_ERROR, STANDBY_CONSOLE_ERROR]
    assert [t for t in texts if len(t.encode()) > 120] == []
