"""An answer of another instance that keeps coming holds neither the event loop nor the call.

The witness of an HA group answers the status call with a chunked body whose trailer never
ends, or a member answers a lease call in one-byte chunks. Every read finds bytes waiting and
never waits, so nothing else of the instance ran: the lease loop, the requests, the timers and
the deadline of the call among them. And urllib3's trailer loop counts neither lines nor time,
so the call had no end either.

Now each read of a peer answer gives the loop its turn once it went _HUB_HELD without one, over
requests as over the lease link. An answer read through requests ends past twice its read
timeout or past 8 MiB, as a PeerNoAnswer. The snapshot and a forwarded write are exempt.

The peer runs in a process of its own, so it keeps sending while this one reads.
MK Jan 2027
"""
import subprocess
import sys
import time

import gevent
import pytest

from pegaprox.core import ha
from test_a_client_that_keeps_data_waiting_lets_the_loop_go_round import _longest_gap_while
from test_ha_lease_link import _cert

# how long the peer keeps sending before it ends its answer properly
HOLD = 6.0

_PEER = r'''
import socket, ssl, sys, threading, time
cert, key, mode, seconds = sys.argv[1], sys.argv[2], sys.argv[3], float(sys.argv[4])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket()
srv.bind(('127.0.0.1', 0))
srv.listen(16)
print(srv.getsockname()[1], flush=True)
HEAD = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n'


def serve(raw):
    try:
        s = ctx.wrap_socket(raw, server_side=True)
        buf = b''
        while b'\r\n\r\n' not in buf:
            got = s.recv(65536)
            if not got:
                return
            buf += got
        if mode == 'plain':
            s.sendall(HEAD + b'4\r\n{"a"\r\n4\r\n: 1}\r\n0\r\nX-Sum: 1\r\n\r\n')
            time.sleep(1)
            return
        end, sent = time.monotonic() + seconds, 0
        if mode == 'trailer':
            s.sendall(HEAD + b'2\r\n{}\r\n0\r\n')
            piece = b'a: b\r\n' * 4096
        elif mode == 'chunks':
            s.sendall(HEAD)
            piece = b'1\r\n \r\n' * 4096
        else:
            # a body in large chunks, ended after 16 MiB
            s.sendall(HEAD)
            piece = b'10000\r\n' + b' ' * 0x10000 + b'\r\n'
        while time.monotonic() < end and (mode != 'body' or sent < 16 * 1024 * 1024):
            s.sendall(piece)
            sent += len(piece)
        s.sendall(b'\r\n' if mode == 'trailer' else b'2\r\n{}\r\n0\r\n\r\n')
        time.sleep(1)
    except OSError:
        pass
    finally:
        raw.close()


while True:
    raw, _ = srv.accept()
    threading.Thread(target=serve, args=(raw,), daemon=True).start()
'''


@pytest.fixture
def peer(tmp_path, monkeypatch):
    """peer(mode) -> (url, fingerprint) of a TLS server in a process of its own."""
    monkeypatch.setattr(ha, '_kept_sessions', {})
    monkeypatch.setattr(ha, '_peer_urls', {})
    for var in ('HTTPS_PROXY', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NO_PROXY', 'no_proxy',
                'REQUESTS_CA_BUNDLE', 'CURL_CA_BUNDLE'):
        monkeypatch.delenv(var, raising=False)
    cert, key, fp = _cert(tmp_path)
    procs = []

    def start(mode):
        proc = subprocess.Popen([sys.executable, '-c', _PEER, cert, key, mode, str(HOLD)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        procs.append(proc)
        port = int(proc.stdout.readline())
        return f'https://127.0.0.1:{port}', fp
    yield start
    for _fp, sess in list(ha._kept_sessions.values()):
        ha._close_kept(sess)
    for proc in procs:
        proc.kill()
        proc.wait(5)


def _timed(call):
    """(what the call gave or raised, how long it took, the longest the loop went without a
    round meanwhile)"""
    out = []

    def run():
        t0 = time.monotonic()
        try:
            out.append(call())
        except Exception as e:
            out.append(e)
        out.append(time.monotonic() - t0)
    gap, _wall = _longest_gap_while(lambda: gevent.spawn(run).join(timeout=HOLD + 20))
    assert len(out) == 2, 'the call did not end'
    return out[0], out[1], gap


def test_a_status_answer_whose_trailer_never_ends_is_cut_and_holds_no_loop(peer):
    url, fp = peer('trailer')
    got, took, gap = _timed(lambda: ha._peer_call('GET', url, fp, '/api/ha/peer/status', timeout=1))
    assert isinstance(got, ha.PeerNoAnswer), f'{got!r} after {took:.1f}s'
    assert took < 2 + 1.5, f'the answer ended after {took:.1f}s'
    assert gap < 0.3, f'the loop went {gap:.2f}s without a round'


def test_a_lease_answer_in_one_byte_chunks_lets_the_loop_go_round(peer):
    """Over the link of a kept session: it ends at the 2 s of the call as before, and the
    loop goes round meanwhile."""
    url, fp = peer('chunks')
    got, took, gap = _timed(lambda: ha._peer_call('POST', url, fp, '/api/ha/peer/renew',
                                                  json_body={'epoch': 1}, timeout=2, keep_alive=True))
    assert isinstance(got, ha.PeerNoAnswer), f'{got!r} after {took:.1f}s'
    assert took < 2 + 1.5
    assert gap < 0.3, f'the loop went {gap:.2f}s without a round'


def test_one_byte_chunks_over_requests_let_the_loop_go_round_and_end_in_time(peer):
    url, fp = peer('chunks')
    got, took, gap = _timed(lambda: ha._peer_call('POST', url, fp, '/api/ha/peer/tombstones',
                                                  json_body={'tombstones': []}, timeout=1))
    assert isinstance(got, ha.PeerNoAnswer), f'{got!r} after {took:.1f}s'
    assert took < 2 + 1.5
    assert gap < 0.3, f'the loop went {gap:.2f}s without a round'


def test_an_answer_past_its_size_ends_before_its_time(peer):
    url, fp = peer('body')
    got, took, _gap = _timed(lambda: ha._peer_call('GET', url, fp, '/api/ha/peer/status', timeout=5))
    assert isinstance(got, ha.PeerNoAnswer), f'{got!r} after {took:.1f}s'
    assert took < 5, f'16 MiB were read for {took:.1f}s'


def test_the_snapshot_is_read_whole_however_large(peer):
    url, fp = peer('body')
    got, took, gap = _timed(lambda: ha._peer_call('GET', url, fp, '/api/ha/peer/snapshot', timeout=5))
    assert not isinstance(got, Exception), repr(got)
    assert got.status_code == 200 and len(got.content) > 16 * 1024 * 1024 and got.json() == {}
    assert gap < 0.3, f'the loop went {gap:.2f}s without a round'


def test_an_ordinary_answer_comes_through_whole(peer):
    url, fp = peer('plain')
    for keep in (False, True):
        r = ha._peer_call('POST', url, fp, '/api/ha/peer/renew', json_body={'epoch': 1}, timeout=3,
                          keep_alive=keep)
        assert r.status_code == 200 and r.json() == {'a': 1}


def test_a_stand_in_session_is_left_as_it_is():
    class _Fake:
        adapters = None
    fake = _Fake()
    assert ha._answers_in_turns(fake) is fake
