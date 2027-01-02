"""Only 0..191 is a syslog PRI, and one row that cannot be stored costs no other its place.

parse_syslog() took every integer it found in the angle brackets. With
`<99999999999999999999>` the facility comes out larger than 2**63 - 1, more than an SQLite
INTEGER holds, so executemany() failed on that row and everything queued in the same batch,
up to 1000 lines of whoever sent them, was rolled back with it. Nobody had to sign in to
reach the receiver: one such datagram a second kept the syslog of all nodes out of the
store. Such a PRI leaves the line unparsed now, and a batch with a row that cannot be bound
is written row by row without that one.
NS Jan 2027
"""
import logging

import pytest

import pegaprox.background.syslog_server as sl


@pytest.fixture
def syslog_db(tmp_path, monkeypatch):
    monkeypatch.setattr(sl, 'DB_FILE', str(tmp_path / 'syslog.db'))
    monkeypatch.setattr(sl, '_unstored_warned', [0.0], raising=False)
    sl._init_db()


def _entry(message, source='192.0.2.1'):
    """What a listener puts on the queue for this line."""
    hostname, facility, severity, severity_text, msg = sl.parse_syslog(message)
    return ('2026-12-10T10:00:00', source, hostname, facility, severity, severity_text, msg, 'UDP')


def _rows(sql):
    conn = sl._open_db()
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


@pytest.mark.parametrize('message', [
    '<99999999999999999999>',
    '<%d>Dec  9 10:00:00 pve1 sshd[1]: x' % (2 ** 66),
    '<192>Dec  9 10:00:00 pve1 sshd[1]: x',
    '<-1>Dec  9 10:00:00 pve1 sshd[1]: x',
    '<-99999999999999999999>',
    '<999999999999999999999',
])
def test_a_pri_out_of_range_sets_no_facility(message):
    assert sl.parse_syslog(message) == ('unknown', None, None, 'unknown', message)


@pytest.mark.parametrize('pri, facility, severity, text', [
    (0, 0, 0, 'emergency'),
    (86, 10, 6, 'info'),
    (191, 23, 7, 'debug'),
])
def test_a_pri_in_range_is_read_as_before(pri, facility, severity, text):
    line = '<%d>Dec  9 10:00:00 pve1 sshd[812]: Failed password for root' % pri
    assert sl.parse_syslog(line) == ('pve1', facility, severity, text,
                                     'sshd[812]: Failed password for root')


def test_the_lines_queued_beside_such_a_datagram_are_stored(syslog_db):
    batch = [_entry('<86>Dec  9 10:00:00 pve1 sshd[812]: Failed password %d' % n) for n in range(5)]
    batch.insert(2, _entry('<99999999999999999999>', source='203.0.113.9'))

    sl._flush_batch(batch)

    assert _rows("SELECT COUNT(*) FROM logs WHERE hostname = 'pve1'")[0][0] == 5
    assert _rows("SELECT facility, severity, message FROM logs WHERE source_ip = '203.0.113.9'") == \
        [(None, None, '<99999999999999999999>')]


@pytest.mark.parametrize('bad', [2 ** 70, '\ud800'], ids=['facility too large', 'lone surrogate'])
def test_a_row_that_cannot_be_stored_costs_the_batch_nothing_else(syslog_db, caplog, bad):
    """Whatever else puts such a row on the queue: the other rows of its batch are kept."""
    good = [_entry('<86>Dec  9 10:00:00 pve1 app: line %d' % n) for n in range(6)]
    row = list(good[0])
    if isinstance(bad, int):
        row[3] = bad
    else:
        row[6] = 'broken ' + bad
    batch = good[:3] + [tuple(row)] + good[3:]

    with caplog.at_level(logging.WARNING):
        assert sl._flush_batch(batch) is False

    assert _rows("SELECT message FROM logs ORDER BY id") == [(e[6],) for e in good]
    assert any('1 of 7 messages could not be stored' in r.getMessage() for r in caplog.records)


def test_a_full_volume_is_no_row_of_the_batch(syslog_db, monkeypatch):
    """Row by row is for a row that cannot be bound; a write the database refuses as such
    goes to the drain loop, which says so."""
    calls = []

    class Conn:
        def __init__(self, real):
            self._real = real

        def executemany(self, *a):
            calls.append('many')
            raise sl.dbcrypto.OperationalError('database or disk is full')

        def execute(self, *a):
            calls.append('one')
            return self._real.execute(*a)

        def __getattr__(self, name):
            return getattr(self._real, name)
    real_open = sl._open_db
    monkeypatch.setattr(sl, '_open_db', lambda timeout=30: Conn(real_open(timeout)))
    with pytest.raises(sl.dbcrypto.OperationalError):
        sl._flush_batch([_entry('<86>Dec  9 10:00:00 pve1 app: x')])
    assert calls == ['many']
