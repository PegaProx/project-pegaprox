"""syslog.db keeps to its cap while it grows, and never into the last of its volume.

Only the hourly prune ever held the data against syslog_max_db_mb, while the writer stored
whatever one TCP connection without credentials sent: 60 KB lines at 30 MB a second. The
file was far over the cap and the volume of config/ full well inside the hour, the prune
sat behind the flush in one try and was not reached once the flushes failed, and then the
disabling of an account, a new password and a new account were answered as done and not
stored. A flush says when it left the data over the cap and the prune starts at once; the
file is not grown into the last _MIN_FREE_BYTES of the volume, and below _STOP_FREE_BYTES
nothing is written. A route that changes an account answers a save that failed with a 500.
NS Jan 2027
"""
import collections
import os
import shutil
import time
import types

import gevent
import pytest

import pegaprox.background.syslog_server as sl
from pegaprox.utils import auth as authmod
from test_syslog_size_cap import _CAP_MB, _count, _in_use, _lines, _settings

_MB = 1024 * 1024


def _drain(entries, until, seconds=30):
    """Queue these entries and run the receiver's own writer on them until until() holds."""
    for entry in entries:
        sl._LOG_QUEUE.put_nowait(entry)
    sl._stop_event.clear()
    writer = gevent.spawn(sl._drain_loop)
    try:
        end = time.monotonic() + seconds
        while not until() and time.monotonic() < end:
            gevent.sleep(0.01)
        return until()
    finally:
        sl._stop_event.set()
        writer.join(timeout=seconds)
        sl._stop_event.clear()
        while not sl._LOG_QUEUE.empty():
            sl._LOG_QUEUE.get_nowait()
        end = time.monotonic() + seconds
        while sl._prune_busy and time.monotonic() < end:
            gevent.sleep(0.01)


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    monkeypatch.setattr(sl, 'DB_FILE', str(tmp_path / 'syslog.db'))
    sl._init_db()
    _settings(monkeypatch, syslog_max_db_mb=_CAP_MB)


def test_a_flush_says_that_it_went_over_the_cap(fresh, monkeypatch):
    assert sl._flush_batch(_lines(100, 1)) is False
    for k in range(12):
        over = sl._flush_batch(_lines(1000, 2 + k))
    assert _in_use() > _CAP_MB * _MB
    assert over is True

    _settings(monkeypatch, syslog_max_db_mb=-1)
    assert sl._flush_batch(_lines(100, 20)) is False


def test_the_writer_prunes_as_soon_as_a_batch_is_over_the_cap(fresh):
    """Four batches of a thousand lines, each about half the cap, and the hour never comes
    round in between."""
    lines = [line[:6] + (line[6] * 10, line[7]) for line in _lines(4000, 400)]
    assert sum(len(line[6]) for line in lines) > _CAP_MB * _MB

    assert _drain(lines, lambda: sl._LOG_QUEUE.empty() and not sl._prune_busy)
    gevent.sleep(0.6)
    assert _drain([], lambda: not sl._prune_busy)

    assert _in_use() <= _CAP_MB * _MB, \
        f'{_in_use() // 1024} KB in use once the writer is through, the cap is {_CAP_MB} MB'
    assert _count() >= 1000


def test_a_write_that_fails_does_not_skip_the_prune(monkeypatch):
    """Every flush raises once the volume is full. The prune sat behind it in the same try,
    so as long as messages came it was not reached."""
    pruned = []

    def full(batch):
        raise sl.dbcrypto.OperationalError('database or disk is full')

    monkeypatch.setattr(sl, '_flush_batch', full)
    monkeypatch.setattr(sl, '_prune_old_logs', lambda: pruned.append(sl._LOG_QUEUE.qsize()))
    real = time
    monkeypatch.setattr(sl, 'time', types.SimpleNamespace(
        monotonic=lambda: real.monotonic() + 1e6, sleep=real.sleep))

    assert _drain(_lines(3000, 500), lambda: bool(pruned))
    assert pruned[0] > 0, 'the prune only ran once no message was left'


# --- the volume the file is on --------------------------------------------------
#
# Without the FTS5 index, as _init_fts leaves it on a SQLite built without: the merge that
# ends a prune writes up to 8 MB before a page comes back, nothing beside a 512 MB reserve
# and the whole of a file as small as a test can afford.

@pytest.fixture
def volume(tmp_path, monkeypatch):
    """A 16 MB volume with nothing but syslog.db on it. 8 MB of it stay free, and with less
    than 4 MB free nothing is written. ['other'] is what something else has taken of it."""
    usage = collections.namedtuple('usage', 'total used free')
    taken = {'other': 0}

    def disk_usage(path):
        used = taken['other'] + sum(os.path.getsize(os.path.join(str(tmp_path), name))
                                    for name in os.listdir(str(tmp_path)))
        return usage(16 * _MB, min(16 * _MB, used), max(0, 16 * _MB - used))

    monkeypatch.setattr(shutil, 'disk_usage', disk_usage)
    monkeypatch.setattr(sl, 'DB_FILE', str(tmp_path / 'syslog.db'))
    monkeypatch.setattr(sl, '_MIN_FREE_BYTES', 8 * _MB, raising=False)
    monkeypatch.setattr(sl, '_STOP_FREE_BYTES', 4 * _MB, raising=False)
    monkeypatch.setattr(sl, '_no_room_warned', [0.0], raising=False)
    monkeypatch.setattr(sl, '_init_fts', lambda cur: False)
    sl._init_db()
    _settings(monkeypatch, syslog_max_db_mb=2048)
    return taken


def _receive(batches, rows, seed):
    """That many batches the way _drain_loop handles them: flush, and prune when the flush
    asks for it. The lowest free space seen along the way."""
    where = os.path.dirname(sl.DB_FILE)
    least = shutil.disk_usage(where).free
    for k in range(batches):
        if sl._flush_batch(_lines(rows, seed + k)):
            sl._prune_old_logs()
        least = min(least, shutil.disk_usage(where).free)
    return least


def _newest():
    conn = sl._open_db()
    try:
        return conn.execute("SELECT MAX(id) FROM logs").fetchone()[0]
    finally:
        conn.close()


def _leave_free(volume, free):
    """Let something else use up the volume until only `free` bytes are left."""
    volume['other'] = 16 * _MB - os.path.getsize(sl.DB_FILE) - free


@pytest.mark.parametrize('max_db_mb', [2048, -1], ids=['default-cap', 'cap-off'])
def test_on_a_small_volume_the_file_stops_growing_at_the_reserve(volume, monkeypatch, max_db_mb):
    """72 batches come to about 22 MB, and the volume has 16 MB."""
    _settings(monkeypatch, syslog_max_db_mb=max_db_mb)

    least = _receive(72, 500, 600)

    # the batch that crosses the line is still written, which costs the reserve one batch
    assert least > 7 * _MB, f'{least // 1024} KB was all that was free at one point'
    assert _newest() == 36000, 'the receiver stopped taking messages'
    assert _count() >= 10000, f'{_count()} rows kept on a volume with 8 MB for them'


def test_under_the_reserve_a_batch_that_does_not_fit_into_the_file_is_dropped(volume):
    _receive(10, 1000, 800)
    size = os.path.getsize(sl.DB_FILE)
    _leave_free(volume, 6 * _MB)

    _receive(1, 1000, 820)
    assert _newest() == 10000
    _receive(4, 200, 830)

    assert _newest() == 10800
    assert os.path.getsize(sl.DB_FILE) == size


def test_nothing_is_written_into_the_last_of_the_volume(volume):
    """pegaprox.db shares the volume, and a batch passes through the WAL on its way in."""
    _receive(2, 1000, 900)
    _leave_free(volume, 3 * _MB)

    assert sl._flush_batch(_lines(100, 910)) is False
    assert _count() == 2000

    _leave_free(volume, 12 * _MB)
    sl._flush_batch(_lines(100, 910))
    assert _count() == 2100


# --- an account change that is not stored is not answered as done -------------------

@pytest.fixture
def full_disk(monkeypatch):
    from pegaprox.core.db import get_db

    def full(*a, **k):
        raise sl.dbcrypto.OperationalError('database or disk is full')
    db = get_db()
    monkeypatch.setattr(type(db), 'save_user', full)
    monkeypatch.setattr(type(db), 'save_all_users', full)


def test_the_save_helpers_say_whether_it_was_stored(db, monkeypatch, full_disk):
    assert authmod.save_single_user('someone', {'username': 'someone'}) is False
    assert authmod.save_users({'someone': {'username': 'someone'}}) is False


def test_the_save_helpers_say_so_when_it_was_stored(db):
    user = authmod.load_users().get('admin') or {}
    assert authmod.save_users(authmod.load_users()) is True
    if user:
        assert authmod.save_single_user('admin', user) is True


@pytest.mark.parametrize('method, path, body', [
    ('put', '/api/users/leaver', {'enabled': False}),
    ('put', '/api/users/leaver', {'password': 'Another-Long-Pass-42!'}),
    ('post', '/api/users', {'username': 'newbie', 'password': 'Another-Long-Pass-42!', 'role': 'viewer'}),
    ('put', '/api/users/leaver/password', {'password': 'Another-Long-Pass-42!'}),
    ('put', '/api/users/leaver/permissions', {'permissions': []}),
], ids=['disable', 'password', 'create', 'admin password', 'permissions'])
def test_an_account_change_that_was_not_stored_is_a_500(api, seed, monkeypatch, method, path, body):
    admin = api.as_user(seed.user('root_adm', role='admin'))
    seed.user('leaver', role='user')
    from pegaprox.core.db import get_db

    def full(*a, **k):
        raise sl.dbcrypto.OperationalError('database or disk is full')
    monkeypatch.setattr(type(get_db()), 'save_user', full)
    r = getattr(admin, method)(path, json=body)
    assert r.status_code == 500, (r.status_code, r.get_data(as_text=True)[:300])
    assert not (r.get_json() or {}).get('success')


def test_a_bulk_password_expiry_counts_the_accounts_it_stored(api, db, seed, monkeypatch):
    """One account of three not stored: the answer is a 500 that names it, the count and
    the audit row are of the two that were, and the one not stored keeps its date."""
    admin = api.as_user(seed.user('root_adm', role='admin'))
    for name in ('alice', 'bob', 'carol'):
        seed.user(name, role='user')
    kept = authmod.load_users()['bob'].get('password_changed_at')
    real = type(db).save_user

    def save_user(self, username, data):
        if username == 'bob':
            raise sl.dbcrypto.OperationalError('database or disk is full')
        return real(self, username, data)
    monkeypatch.setattr(type(db), 'save_user', save_user)
    r = admin.post('/api/security/password-expiry/reset-all', json={})
    body = r.get_json()
    assert r.status_code == 500 and not body.get('success'), body
    assert (body['reset_count'], body['not_stored']) == (2, ['bob'])
    rows = authmod.load_users()
    assert rows['alice']['password_changed_at'] < '2000' and rows['carol']['password_changed_at'] < '2000'
    assert rows['bob'].get('password_changed_at') == kept
    audit, = [dict(a) for a in db.query("SELECT details FROM audit_log WHERE action = 'security.password_reset_all'")]
    assert audit['details'].startswith('Reset password expiry for 2 users') and 'not stored for 1' in audit['details']
    # counterproof: with every row stored it is done, as before
    monkeypatch.setattr(type(db), 'save_user', real)
    r = admin.post('/api/security/password-expiry/reset-all', json={})
    assert r.status_code == 200 and r.get_json()['reset_count'] == 3, r.get_json()
