"""
PegaProx Syslog Server — receives syslog messages via UDP/TCP
Stores events in SQLite for the integrated log viewer.

NS: Apr 2026 — rewritten for gevent compatibility (no asyncio, no multiprocessing)
Original PR by gyptazy, adapted to fit PegaProx architecture.
"""
import os
import shutil
import sys
import time
import logging
import threading
from datetime import datetime

from pegaprox.constants import CONFIG_DIR
# MK May 2026 — syslog DB also goes through dbcrypto for SQLCipher unlock.
from pegaprox.core import dbcrypto

DB_FILE = os.path.join(CONFIG_DIR, 'syslog.db')

SEVERITY_MAP = {
    0: "emergency", 1: "alert", 2: "critical", 3: "error",
    4: "warning", 5: "notice", 6: "info", 7: "debug"
}

_syslog_thread = None

# NS 2026-06-05 (audit N1): the listener used to do a full SQLCipher open+keying
# + INSERT + commit + close PER PACKET on the gevent hub — an unauthenticated
# UDP/1514 flood = hundreds of keyings/sec = the whole web process wedges.
# Now the packet path only enqueues (no DB work) onto a BOUNDED queue (floods
# drop instead of buffering), and a single drain greenlet writes batches OFF the
# hub via the gevent threadpool (one keying per batch, ~2/sec max under load).
import queue as _queue
_LOG_QUEUE = _queue.Queue(maxsize=20000)
_DROPPED = 0

# MK Sep 2026 - a 20000-entry cap is a cap on COUNT, and the receiver is unauthenticated,
# so the sender picks the size. _MAX_LINE is 64 KB, which makes the honest worst case
# 20000 x 64 KB = about 1.2 GB of resident memory that anyone able to reach :1514 can
# demand, on a box whose job is to keep clusters running. Count the bytes as well and stop
# at whichever bound is reached first. 64 MB is roomy for the real traffic (a syslog line
# is a couple of hundred bytes, so this is ~300k of them) and survivable on a small VM.
# 0 or less turns the byte ceiling off. Read at import (reports.py imports this module), so
# a value that is no whole number means 64 rather than a server that does not start.
def _queue_max_mb():
    try:
        return int(os.environ.get('PEGAPROX_SYSLOG_QUEUE_MB', '').strip() or 64)
    except ValueError:
        return 64


_QUEUE_MAX_BYTES = _queue_max_mb() * 1024 * 1024
_QUEUE_BYTES = 0
_QUEUE_BYTES_LOCK = threading.Lock()


def _entry_bytes(entry):
    """Rough resident size of one queued entry, the row tuple the listeners build for
    _flush_batch. Its text dominates; the rest is small fixed fields, so a flat allowance
    beats sizing every one of them.

    NS Oct 2026 (#1015) - this asked the tuple for entry.get('message'), which raised, so
    every entry was charged the flat 200 bytes and the byte ceiling never came close. And
    len() counts characters: text outside ASCII is two or four bytes each in memory, so
    that is charged by its real size (sys.getsizeof, constant time like len)."""
    try:
        return sum(len(f) if f.isascii() else sys.getsizeof(f)
                   for f in entry if isinstance(f, str)) + 200
    except TypeError:
        return 200

# Runtime start/stop so the Settings → Syslog toggle can open/close the port live
# (not only on restart). The listeners track their socket here so stop can close it.
_stop_event = threading.Event()
_udp_sock = None
_tcp_sock = None


def _enqueue_log(entry):
    global _DROPPED, _QUEUE_BYTES
    _sz = _entry_bytes(entry)
    if _QUEUE_MAX_BYTES > 0:
        with _QUEUE_BYTES_LOCK:
            if _QUEUE_BYTES + _sz > _QUEUE_MAX_BYTES:
                _DROPPED += 1
                if _DROPPED % 1000 == 1:
                    logging.warning(f"[Syslog] ingest queue at its byte ceiling "
                                    f"({_QUEUE_MAX_BYTES // (1024*1024)}MB) - dropped "
                                    f"{_DROPPED} messages (flood?)")
                return
            _QUEUE_BYTES += _sz
    try:
        _LOG_QUEUE.put_nowait(entry)
    except _queue.Full:
        if _QUEUE_MAX_BYTES > 0:
            with _QUEUE_BYTES_LOCK:
                _QUEUE_BYTES -= _sz          # never queued, so give the budget back
        _DROPPED += 1
        if _DROPPED % 1000 == 1:
            logging.warning(f"[Syslog] ingest queue full — dropped {_DROPPED} messages (flood / slow disk?)")


def _release_queue_bytes(entries):
    """Hand the budget back once a batch has left the queue."""
    global _QUEUE_BYTES
    if _QUEUE_MAX_BYTES <= 0:
        return
    _freed = sum(_entry_bytes(e) for e in entries)
    with _QUEUE_BYTES_LOCK:
        _QUEUE_BYTES = max(0, _QUEUE_BYTES - _freed)


_INSERT_LOG = ("INSERT INTO logs (timestamp, source_ip, hostname, facility, severity, severity_text, message, protocol) "
               "VALUES (?, ?, ?, ?, ?, ?, ?, ?)")

# NS Jan 2027 - syslog_max_db_mb is a number (2 GB where nobody set one), and the volume of
# config/ can have less than that to give, or be taken up by something else. The main
# database and the master key are on that volume too, so syslog.db is not grown into its
# last _MIN_FREE_BYTES: down there a batch goes into pages the file has free or it is not
# stored, and the size cap is nine tenths of the file as it is (_size_cap_bytes), so new lines
# take the place of the oldest. Below _STOP_FREE_BYTES nothing is written, a batch passes
# through the WAL as well. A prune needs that room too, its deletes go through the WAL
_MIN_FREE_BYTES = 512 * 1024 * 1024
_STOP_FREE_BYTES = _MIN_FREE_BYTES // 2
_no_room_warned = [0.0]
_unstored_warned = [0.0]


def _volume_free():
    """Free bytes on the volume syslog.db is on, None where that does not read."""
    try:
        return shutil.disk_usage(os.path.dirname(DB_FILE) or '.').free
    except OSError:
        return None


def _no_room(free, batch):
    # at most once every five minutes: the sender decides how often this is reached
    now = time.monotonic()
    if not _no_room_warned[0] or now - _no_room_warned[0] > 300:
        _no_room_warned[0] = now
        logging.warning(f"[Syslog] {free // (1024*1024)}MB free on the volume of {DB_FILE}: "
                        f"syslog.db is not grown into the last {_MIN_FREE_BYTES // (1024*1024)}MB "
                        f"- dropped {len(batch)} messages, and more until there is room")


def _size_cap_bytes(cur):
    """The bytes the data may take, 0 for no limit: syslog_max_db_mb, and once the volume is
    down to _MIN_FREE_BYTES nine tenths of the file at its size now. The one reading of the
    cap for the flush and the prune."""
    try:
        from pegaprox.api.helpers import load_server_settings as _lss
        _max_mb = int(_lss().get('syslog_max_db_mb', 2048) or 2048)
    except Exception:
        _max_mb = 2048
    limit = max(0, _max_mb) * 1024 * 1024
    free = _volume_free()
    if free is not None and free < _MIN_FREE_BYTES:
        # never lower: without a VACUUM the file keeps its size, more deleted rows give
        # the volume nothing back
        held = (int(cur.execute("PRAGMA page_count").fetchone()[0])
                * int(cur.execute("PRAGMA page_size").fetchone()[0])) * 9 // 10
        limit = min(limit, held) if limit > 0 else held
    return limit


def _over_cap(cur):
    limit = _size_cap_bytes(cur)
    return limit > 0 and _bytes_in_use(cur) > limit


def _insert_rows(conn, batch):
    """The batch in one statement, and where a row of it cannot be bound (a number SQLite's
    INTEGER does not hold, a text with no UTF-8 form) row by row, without that row. MK Jan
    2027 - one such row cost every line of the batch, up to 1000 of other senders. A full
    volume or a lock is no row's fault and goes to the caller."""
    try:
        conn.executemany(_INSERT_LOG, batch)
        return
    except dbcrypto.OperationalError:
        raise
    except Exception as e:
        conn.rollback()
        first = e
    skipped = 0
    for row in batch:
        try:
            conn.execute(_INSERT_LOG, row)
        except dbcrypto.OperationalError:
            raise
        except Exception:
            skipped += 1
    now = time.monotonic()
    if not _unstored_warned[0] or now - _unstored_warned[0] > 300:
        _unstored_warned[0] = now
        logging.warning(f"[Syslog] {skipped} of {len(batch)} messages could not be stored and were "
                        f"skipped, the others are kept: {type(first).__name__}: {first}")


def _flush_batch(batch):
    """Write a batch on a fresh syslog.db connection. Runs inside the gevent
    threadpool (see _drain_loop) so the encrypt+insert stays off the hub.

    NS Jan 2027 - True where the data is over the size cap once the batch is in: this is the
    one place the file grows, and _drain_loop starts the prune then, not at the next hour.
    One TCP connection stored 30 MB a second, far past the cap within the hour, until the
    volume of config/ was full. A batch the volume has no room for is dropped
    (_MIN_FREE_BYTES)."""
    free = _volume_free()
    if free is not None and free < _STOP_FREE_BYTES:
        _no_room(free, batch)
        return False
    conn = _open_db(timeout=30)
    try:
        cur = conn.cursor()
        if free is not None and free < _MIN_FREE_BYTES:
            # the file keeps its size, so the batch has to fit into its free pages; three
            # times the text covers what the indexes and the FTS index add to it
            room = (int(cur.execute("PRAGMA freelist_count").fetchone()[0])
                    * int(cur.execute("PRAGMA page_size").fetchone()[0]))
            if 3 * sum(_entry_bytes(e) for e in batch) > room:
                _no_room(free, batch)
                return _over_cap(cur)
        _insert_rows(conn, batch)
        conn.commit()
        return _over_cap(cur)
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _bytes_in_use(cur):
    """The pages that hold data. The free ones are part of the file but get reused, so
    they do not count against the cap."""
    pages = int(cur.execute("PRAGMA page_count").fetchone()[0])
    free = int(cur.execute("PRAGMA freelist_count").fetchone()[0])
    return (pages - free) * int(cur.execute("PRAGMA page_size").fetchone()[0])


def _fold_fts_deletes(conn):
    """Merge the FTS5 index until nothing is left to merge, so the entries of deleted rows
    give their pages back. Each step is its own transaction and a waiting flush gets in
    between. False when it could not finish."""
    # a step writes about 2000 pages, so this is twice what the whole file could need
    steps = _bytes_in_use(conn.cursor()) // (4 * 1024 * 1024) + 8
    try:
        for _ in range(steps):
            before = conn.total_changes
            conn.execute("INSERT INTO logs_fts(logs_fts, rank) VALUES('merge', -2000)")
            conn.commit()
            if conn.total_changes - before < 2:     # FTS5: fewer than 2 means no work left
                return True
    except dbcrypto.OperationalError as e:
        logging.warning(f"[Syslog] FTS merge after the size cap failed: {e}")
    return False


# MK Dec 2026 - rows one prune transaction deletes at most, and the pause after it. A delete
# here fires the FTS trigger per row (about 150 us a row), and the hourly prune took an hour
# of ingest in one statement (1.08M rows at 300 msg/s, 164 s) while no batch was written:
# the ingest queue (20000) overflowed after about 67 s and every message past it was lost.
# The prune runs beside the flushes now (_drain_loop) and lets them in between its slices.
_PRUNE_SLICE = 2000
_PRUNE_PAUSE_S = 0.05


def _delete_in_slices(conn, select_ids, params=(), most=None):
    """DELETE FROM logs WHERE id IN (select_ids LIMIT n), one committed slice after another,
    until it takes nothing or `most` rows went. Returns the rows deleted."""
    cur = conn.cursor()
    gone = 0
    while True:
        n = _PRUNE_SLICE if most is None else min(_PRUNE_SLICE, most - gone)
        if n <= 0:
            break
        cur.execute(f"DELETE FROM logs WHERE id IN ({select_ids} LIMIT ?)", tuple(params) + (n,))
        took = cur.rowcount
        conn.commit()
        if took <= 0:
            break
        gone += took
        if took < n:
            break
        time.sleep(_PRUNE_PAUSE_S)
    return gone


def _prune_old_logs():
    """S1: delete syslog rows older than the retention window (off-hub). The
    receiver only ever INSERTs, so without this syslog.db grows unbounded on the
    same volume as the main encrypted DB. The fts5 logs_ad trigger keeps the FTS
    index in sync. timestamp is indexed (idx_logs_timestamp_id). NS 2026-06-05."""
    try:
        days = 30
        try:
            from pegaprox.api.helpers import load_server_settings
            days = max(1, min(3650, int(load_server_settings().get('syslog_retention_days', 30) or 30)))
        except Exception:
            pass
        from datetime import timedelta
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        conn = _open_db(timeout=30)
        try:
            cur = conn.cursor()
            n = _delete_in_slices(conn, "SELECT id FROM logs WHERE timestamp < ?", (cutoff,))
            if n and n > 0:
                logging.info(f"[Syslog] retention prune: deleted {n} rows older than {days}d")

            # MK Sep 2026 - the retention window is the ONLY bound on this file, and the
            # receiver is unauthenticated: anyone who can reach :1514 decides how much
            # arrives inside those 30 days. syslog.db sits in config/, beside the main
            # encrypted database and the master key, so filling that volume takes the
            # whole installation down, not just the log viewer. Cap the size too, and
            # drop the oldest rows until it fits.
            #
            # No VACUUM: reclaiming the pages would mean copying a multi-gigabyte file
            # on a server that is by then short of disk, which is the worst possible
            # moment. The freed pages are reused, so the file stops GROWING, which is
            # what actually matters here.
            #
            # MK Nov 2026 - which is also why the file size cannot be the measure: once
            # the file has been over the cap it stays there, and every hourly run deleted
            # another 70% of the table for nothing. Measure the pages in use instead. With
            # FTS5 those only come back after a merge (a delete is a marker in a new index
            # segment), so fold the deletes into the index before measuring again.
            # NS Jan 2027 - the cap as the flush reads it (_size_cap_bytes), below the reserve
            # of the volume nine tenths of the file
            _limit = _size_cap_bytes(cur)
            if _limit > 0:
                _fts = cur.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' "
                                   "AND name = 'logs_fts'").fetchone() is not None
                # the rows the retention delete took are still in the FTS index: fold them in
                # first, or the cap measures them as well and drops too many of the live ones
                if _fts and n and n > 0 and _bytes_in_use(cur) > _limit:
                    _fold_fts_deletes(conn)
                for _round in range(3):
                    _used = _bytes_in_use(cur)
                    if _used <= _limit:
                        break
                    cur.execute("SELECT COUNT(*) FROM logs")
                    _total = cur.fetchone()[0] or 0
                    if _total <= 1000:
                        break          # nothing left worth deleting; the file is bloat
                    # the oldest rows (by id, which is insertion order) that hold the excess
                    # at the average row size, down to 90% of the cap so the next hours fit
                    # without another round. In slices of _PRUNE_SLICE rows, each its own
                    # transaction, so the flushes get in between.
                    _drop = min(_total - 1000, int(_total * (1 - _limit * 0.9 / _used)) + 1)
                    _gone = _delete_in_slices(conn, "SELECT id FROM logs ORDER BY id", most=_drop)
                    logging.warning(
                        f"[Syslog] size cap: {_used // (1024*1024)}MB in use exceeds "
                        f"{_limit // (1024*1024)}MB, dropped the {_gone} oldest rows")
                    if not _gone:
                        break
                    if _fts and not _fold_fts_deletes(conn):
                        break          # the measure would still count the deleted rows
        finally:
            try:
                conn.close()
            except Exception:
                pass
    except Exception as e:
        logging.debug(f"[Syslog] retention prune failed: {e}")


# MK Dec 2026 - the prune under way, for the process and not per drain: turning syslog off
# and on started a new drain with a marker of its own while the old drain's prune still ran,
# and both spent the same size-cap budget. Taken before the prune thread starts and given
# back when it ends, or right away when it could not be started (then it is due again)
_prune_lock = threading.Lock()
_prune_busy = []


def _claim_prune():
    with _prune_lock:
        if _prune_busy:
            return False
        _prune_busy.append(1)
        return True


def _release_prune():
    with _prune_lock:
        _prune_busy.clear()


def _drain_loop():
    """Batch queued syslog entries + flush them off the hub. Stop-aware (S5) so it
    exits within ~1s of stop_syslog_server (no leaked greenlet per OFF→ON toggle),
    and runs a periodic retention prune (S1)."""
    try:
        from gevent import get_hub
    except Exception:
        get_hub = None

    def _offhub(fn, args=()):
        if get_hub is not None:
            return get_hub().threadpool.apply(fn, args)
        return fn(*args)

    # MK Dec 2026 - None: prune shortly after start, then hourly. It was 0.0, measured against
    # the monotonic clock, which counts from the boot: on a host up for less than an hour the
    # first prune waited for the hour to pass
    last_prune = None

    def _prune_job():
        # beside the flushes, never two at once (_claim_prune)
        try:
            _offhub(_prune_old_logs)
        except Exception as e:
            logging.debug(f"[Syslog] prune error: {e}")
        finally:
            _release_prune()

    while not _stop_event.is_set():
        batch = []
        over_cap = False
        try:
            try:
                batch = [_LOG_QUEUE.get(timeout=1.0)]   # timed so we can notice _stop_event
            except _queue.Empty:
                batch = []
            if batch:
                for _ in range(999):
                    try:
                        batch.append(_LOG_QUEUE.get_nowait())
                    except _queue.Empty:
                        break
                # give the byte budget back the moment the batch leaves the queue -
                # NOT after the write. The write runs off-hub and can be slow or fail;
                # tying the budget to it would let one stuck flush stall ingestion.
                _release_queue_bytes(batch)
                over_cap = _offhub(_flush_batch, (batch,)) is True
        except Exception as e:
            # NS Jan 2027 - a batch that is lost is worth a line at the default level
            logging.warning(f"[Syslog] drain error, the batch is lost: {e}")
            time.sleep(0.5)
        # NS Jan 2027 - hourly, and at once after a flush that left the data over the size cap.
        # In a try of its own: a flush that raises (a full volume) does not take it along
        try:
            if (over_cap or last_prune is None or time.monotonic() - last_prune > 3600) and _claim_prune():
                try:
                    threading.Thread(target=_prune_job, daemon=True, name='syslog-prune').start()
                except Exception:
                    _release_prune()
                    raise
                last_prune = time.monotonic()
        except Exception as e:
            logging.warning(f"[Syslog] the prune did not start: {e}")
            time.sleep(0.5)
        if batch:
            time.sleep(0.5)                              # coalesce under load → ~2 writes/sec


def _open_db(timeout=30):
    # MK May 2026: dbcrypto.connect() unlocks SQLCipher transparently when active.
    conn = dbcrypto.connect(DB_FILE, timeout=timeout)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    conn.execute("PRAGMA temp_store=MEMORY;")
    return conn


def _init_indexes(cur):
    cur.execute("""
        CREATE INDEX IF NOT EXISTS idx_logs_timestamp_id
        ON logs(timestamp DESC, id DESC)
    """)
    cur.execute("""
        CREATE INDEX IF NOT EXISTS idx_logs_severity_timestamp_id
        ON logs(severity, timestamp DESC, id DESC)
    """)
    cur.execute("""
        CREATE INDEX IF NOT EXISTS idx_logs_protocol_timestamp_id
        ON logs(protocol, timestamp DESC, id DESC)
    """)
    cur.execute("""
        CREATE INDEX IF NOT EXISTS idx_logs_facility_timestamp_id
        ON logs(facility, timestamp DESC, id DESC)
    """)
    cur.execute("""
        CREATE INDEX IF NOT EXISTS idx_logs_hostname_timestamp_id
        ON logs(hostname COLLATE NOCASE, timestamp DESC, id DESC)
    """)
    cur.execute("""
        CREATE INDEX IF NOT EXISTS idx_logs_source_ip_timestamp_id
        ON logs(source_ip COLLATE NOCASE, timestamp DESC, id DESC)
    """)


def _init_fts(cur):
    try:
        cur.execute("""
            CREATE VIRTUAL TABLE IF NOT EXISTS logs_fts USING fts5(
                timestamp,
                source_ip,
                hostname,
                severity_text,
                message,
                protocol,
                content='logs',
                content_rowid='id'
            )
        """)
        cur.execute("""
            CREATE TRIGGER IF NOT EXISTS logs_ai AFTER INSERT ON logs BEGIN
                INSERT INTO logs_fts(rowid, timestamp, source_ip, hostname, severity_text, message, protocol)
                VALUES (new.id, new.timestamp, new.source_ip, new.hostname, new.severity_text, new.message, new.protocol);
            END
        """)
        cur.execute("""
            CREATE TRIGGER IF NOT EXISTS logs_ad AFTER DELETE ON logs BEGIN
                INSERT INTO logs_fts(logs_fts, rowid, timestamp, source_ip, hostname, severity_text, message, protocol)
                VALUES ('delete', old.id, old.timestamp, old.source_ip, old.hostname, old.severity_text, old.message, old.protocol);
            END
        """)
        cur.execute("""
            CREATE TRIGGER IF NOT EXISTS logs_au AFTER UPDATE ON logs BEGIN
                INSERT INTO logs_fts(logs_fts, rowid, timestamp, source_ip, hostname, severity_text, message, protocol)
                VALUES ('delete', old.id, old.timestamp, old.source_ip, old.hostname, old.severity_text, old.message, old.protocol);
                INSERT INTO logs_fts(rowid, timestamp, source_ip, hostname, severity_text, message, protocol)
                VALUES (new.id, new.timestamp, new.source_ip, new.hostname, new.severity_text, new.message, new.protocol);
            END
        """)
        has_rows = cur.execute("SELECT 1 FROM logs_fts LIMIT 1").fetchone()
        if has_rows is None:
            cur.execute("""
                INSERT INTO logs_fts(rowid, timestamp, source_ip, hostname, severity_text, message, protocol)
                SELECT id, timestamp, source_ip, hostname, severity_text, message, protocol
                FROM logs
            """)
        return True
    # dbcrypto's, not sqlite3's — _open_db() goes through dbcrypto.connect() and the
    # sqlcipher3 build raises its own OperationalError, so the sqlite3 one matched
    # nothing and this fallback couldn't fall back on the installs that have SQLCipher.
    except dbcrypto.OperationalError as exc:
        logging.info(f"[Syslog] FTS disabled for syslog DB: {exc}")
        return False


def _init_db():
    conn = _open_db()
    try:
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                source_ip TEXT,
                hostname TEXT,
                facility INTEGER,
                severity INTEGER,
                severity_text TEXT,
                message TEXT,
                protocol TEXT
            )
        """)
        _init_indexes(cur)
        _init_fts(cur)
        conn.commit()
    finally:
        conn.close()
    logging.info(f"[Syslog] Database initialized: {DB_FILE}")


def _insert_log(entry):
    try:
        conn = _open_db(timeout=5)
        try:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO logs (timestamp, source_ip, hostname, facility, severity, severity_text, message, protocol)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, entry)
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        logging.debug(f"[Syslog] Insert failed: {e}")


def parse_syslog(message):
    hostname = "unknown"
    facility = None
    severity = None
    severity_text = "unknown"
    msg = message

    try:
        if message.startswith("<"):
            pri_end = message.find(">")
            pri = int(message[1:pri_end])
            # NS Jan 2027 - RFC 5424 knows a PRI of 0..191 only, and int() reads any number:
            # from 2**66 the facility is more than SQLite's INTEGER holds. The line is kept
            # as it came, without facility and severity, like one of <abc>
            if not 0 <= pri <= 191:
                raise ValueError(f"PRI out of range: {pri}")
            facility = pri // 8
            severity = pri % 8
            severity_text = SEVERITY_MAP.get(severity, "unknown")
            rest = message[pri_end + 1:].strip()
            parts = rest.split()
            if len(parts) >= 4:
                hostname = parts[3]
                msg = " ".join(parts[4:])
            else:
                msg = rest
    except Exception:
        pass

    return hostname, facility, severity, severity_text, msg


# NS Jan 2027 - a gevent socket hands the hub back in recv() / recvfrom() only when there is
# nothing to read. A peer that keeps the socket full kept its listener running for as long
# as it sent: one TCP connection of one-character lines (about 400 KB/s, no account) held
# the web server, the API and every background job, and a flood of small datagrams did the
# same over UDP. What a listener does with data it has just read is done in a _ListenerTurn
# now. All listeners together work _TURN_SLICE (plus the chunk in hand), then the receiver
# keeps off the hub for as long as that work took: at most half of it, however many peers
# send. One lock and one account for every listener, as a budget of each connection would
# let the 1024 the cap allows add up to the same stall; the lock is held through the pause,
# so no listener works while it lasts
_TURN_SLICE = 0.01
_turn_lock = threading.Lock()    # gevent's once monkey-patched: waiting on it yields the hub
_turn_worked = [0.0]             # seconds of listener work since the last pause


class _ListenerTurn:
    """`with _ListenerTurn():` around what a listener does with data it has just read."""
    __slots__ = ('started',)

    def __enter__(self):
        _turn_lock.acquire()
        self.started = time.monotonic()
        return self

    def __exit__(self, *exc):
        _turn_worked[0] += time.monotonic() - self.started
        if _turn_worked[0] < _TURN_SLICE:
            _turn_lock.release()
            return False
        pause, _turn_worked[0] = _turn_worked[0], 0.0
        try:
            # the loop's clock is as old as the work: a timer set from it ends that much early
            from pegaprox.utils.concurrent import clock_now
            clock_now()
            time.sleep(pause)
        finally:
            _turn_lock.release()
        # a released lock goes to whoever asks next, and a listener whose socket still has
        # data asks again at once: the flooding peer would be the only one read. One sleep(0)
        # lets the one that waited longest take it
        time.sleep(0)
        return False


def _udp_listener(host, port):
    """UDP syslog listener using plain sockets (gevent-compatible)"""
    import socket
    global _udp_sock
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # no SO_REUSEADDR: on UDP it lets a second process bind the same port and take the
    # datagrams, where the bind should fail (a restart needs no reuse on UDP)
    try:
        sock.bind((host, port))
        _udp_sock = sock
        logging.info(f"[Syslog] UDP listening on {host}:{port}")
    except OSError as e:
        logging.warning(f"[Syslog] UDP bind failed on {host}:{port}: {e}")
        return

    while not _stop_event.is_set():
        try:
            data, addr = sock.recvfrom(8192)
            with _ListenerTurn():
                message = data.decode(errors="ignore").strip()
                if not message:
                    continue
                hostname, facility, severity, severity_text, msg = parse_syslog(message)
                entry = (
                    datetime.now().isoformat(),
                    addr[0], hostname, facility, severity, severity_text, msg, "UDP"
                )
                _enqueue_log(entry)
        except Exception as e:
            if _stop_event.is_set():
                break  # socket closed by stop_syslog_server
            logging.debug(f"[Syslog] UDP error: {e}")
            time.sleep(0.1)


def _tcp_listener(host, port):
    """TCP syslog listener using plain sockets (gevent-compatible)"""
    import socket
    import gevent
    from gevent import socket as gsocket

    global _tcp_sock
    srv = gsocket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((host, port))
        srv.listen(256)  # NS Jul 2026: larger accept backlog for reconnect bursts at scale
        _tcp_sock = srv
        logging.info(f"[Syslog] TCP listening on {host}:{port}")
    except OSError as e:
        logging.warning(f"[Syslog] TCP bind failed on {host}:{port}: {e}")
        return

    def handle_client(client_sock, addr):
        # sec (audit): the accumulator had no bound, so a peer that sends bytes and never a
        # newline grows it forever — and this listener takes unauthenticated connections off
        # the network. RFC 5424 allows long messages but nothing near this; past the cap the
        # peer is not speaking syslog, so drop it rather than keep buying memory.
        _MAX_LINE = 64 * 1024
        try:
            buf = b""
            while True:
                data = client_sock.recv(4096)
                if not data:
                    break
                with _ListenerTurn():
                    buf += data
                    if len(buf) > _MAX_LINE and b"\n" not in buf:
                        logging.warning(f"[Syslog] {addr[0]} sent {len(buf)} bytes with no line "
                                        f"terminator - dropping the connection")
                        break
                    while b"\n" in buf:
                        line, buf = buf.split(b"\n", 1)
                        # MK Sep 2026 - the guard above only fires while no terminator has
                        # arrived, so a peer could still frame one oversized line and have it
                        # parsed and queued. The queue's byte budget bounds the damage either
                        # way, but a 64 KB "syslog line" is not syslog; drop it here too so
                        # the cap means the same thing on both paths.
                        if len(line) > _MAX_LINE:
                            logging.warning(f"[Syslog] {addr[0]} sent a {len(line)}-byte line - "
                                            f"over the {_MAX_LINE}-byte cap, dropping it")
                            continue
                        message = line.decode(errors="ignore").strip()
                        if message:
                            hostname, facility, severity, severity_text, msg = parse_syslog(message)
                            entry = (
                                datetime.now().isoformat(),
                                addr[0], hostname, facility, severity, severity_text, msg, "TCP"
                            )
                            _enqueue_log(entry)
        except Exception:
            pass
        finally:
            client_sock.close()
            _tcp_conns['n'] -= 1

    # NS Jul 2026 (scale/DoS): cap concurrent TCP handler greenlets. Without this
    # a remote peer could open unbounded connections and spawn one greenlet each,
    # exhausting the hub. Cooperative-safe counter (gevent has no preemption between
    # the check and the increment). Env-tunable; excess connections are dropped.
    _tcp_conns = {'n': 0}
    try:
        # Generous default for large estates (100+ nodes, plus per-app forwarders):
        # 1024 concurrent handlers still bounds the greenlet explosion but never
        # throttles legitimate senders. Tune up further via the env var if needed.
        _tcp_max = int(os.environ.get('PEGAPROX_SYSLOG_TCP_MAX', '1024'))
    except (TypeError, ValueError):
        _tcp_max = 1024

    while not _stop_event.is_set():
        try:
            client, addr = srv.accept()
            if _tcp_conns['n'] >= _tcp_max:
                logging.warning(f"[Syslog] TCP connection cap ({_tcp_max}) reached — dropping {addr[0]}")
                try:
                    client.close()
                except Exception:
                    pass
                continue
            _tcp_conns['n'] += 1
            gevent.spawn(handle_client, client, addr)
        except Exception as e:
            if _stop_event.is_set():
                break  # socket closed by stop_syslog_server
            logging.debug(f"[Syslog] TCP accept error: {e}")
            time.sleep(0.1)


SYSLOG_SETTINGS_ATTEMPTS = 10      # 10 x 30s = 5 min, dann bleibt der Port zu
SYSLOG_SETTINGS_RETRY_S = 30


def _settings_store_readable():
    """Can the settings table actually be read right now? Raises if it cannot.

    MK Sep 2026 - this exists because load_server_settings() answers the wrong question.
    It catches its own database errors, logs them, and returns its DEFAULTS, and the
    default for syslog_enabled is True. So the gate below could not tell "the operator
    wants the receiver" from "the store is not answering" - both arrive as True, and the
    permissive one is the guess. Wrapping the call in try/except cannot see it either,
    because nothing is ever raised.

    A cheap SELECT against the same table, with the exception left alone, is the missing
    half. It deliberately does not read or parse syslog_enabled: the value still comes
    from load_server_settings so there is one place that knows how settings decode. All
    this decides is whether that value was an answer or a shrug.
    """
    from pegaprox.core.db import get_db
    cur = get_db().conn.cursor()
    cur.execute("SELECT 1 FROM server_settings LIMIT 1")
    cur.fetchone()
    return True


def _syslog_loop():
    """Main syslog server loop — runs UDP + TCP in gevent greenlets"""
    import gevent

    # NS 2026-06-05 (audit N1): only open the network port when the feature is
    # enabled. Default True keeps existing behaviour (the receiver has always
    # been on); operators who don't ingest syslog can close the port. The
    # per-packet DoS is fixed regardless by the queue+batched-drain above.
    # MK Sep 2026 - the old version swallowed a failed settings read and fell through to
    # default-on, which binds an UNAUTHENTICATED port on a box whose operator may have
    # switched it off on purpose. An error must not overrule an explicit choice. The
    # default-on only applies when we actually managed to read and found nothing, so on a
    # read failure keep retrying rather than guessing - a transient problem at boot heals
    # itself within a few minutes, and a persistent one leaves the port closed and says so.
    # MK Sep 2026 (follow-up) - the first version of this gate wrapped
    # load_server_settings() in try/except, which looks right and is not: that helper
    # swallows its own database errors and hands back its defaults, so the except branch
    # only ever caught a failed IMPORT. A locked or missing database went straight through
    # it as syslog_enabled=True. Confirm the store answers BEFORE trusting the value.
    _settings = None
    for _attempt in range(SYSLOG_SETTINGS_ATTEMPTS):
        try:
            from pegaprox.api.helpers import load_server_settings
            _settings_store_readable()
            _settings = load_server_settings()
            break
        except Exception as _e:
            logging.warning(
                "[Syslog] cannot read server settings (attempt %d/%d): %s - not binding "
                "1514 until we know whether it is wanted",
                _attempt + 1, SYSLOG_SETTINGS_ATTEMPTS, _e)
            if _attempt + 1 < SYSLOG_SETTINGS_ATTEMPTS:
                gevent.sleep(SYSLOG_SETTINGS_RETRY_S)

    if _settings is None:
        logging.error(
            "[Syslog] server settings still unreadable after %ds - receiver stays down. "
            "It is not starting an unauthenticated listener it cannot confirm is wanted; "
            "fix the settings store and restart.",
            SYSLOG_SETTINGS_ATTEMPTS * SYSLOG_SETTINGS_RETRY_S)
        return

    if not _settings.get('syslog_enabled', True):
        logging.info("[Syslog] disabled (syslog_enabled=false) — not binding 1514")
        return

    _init_db()

    port = 1514
    host = "0.0.0.0"

    gevent.spawn(_drain_loop)                       # off-hub batched writer
    udp = gevent.spawn(_udp_listener, host, port)
    tcp = gevent.spawn(_tcp_listener, host, port)

    logging.info(f"[Syslog] Server started on port {port} (UDP+TCP)")
    gevent.joinall([udp, tcp])


def start_syslog_server():
    """Start syslog server in a background thread"""
    global _syslog_thread
    if _syslog_thread is not None:
        return
    _stop_event.clear()  # in case we were stopped earlier via the settings toggle
    _syslog_thread = threading.Thread(target=_syslog_loop, daemon=True, name='syslog-server')
    _syslog_thread.start()
    logging.info("[Syslog] Background thread started")


def stop_syslog_server():
    """Stop the syslog receiver and free port 1514 (Settings → Syslog toggle off).

    Sets the stop flag and closes the listening sockets, which unblocks the
    recvfrom()/accept() loops so they exit. Idempotent. NS 2026-06-05."""
    global _syslog_thread, _udp_sock, _tcp_sock
    if _syslog_thread is None:
        return
    _stop_event.set()
    for s in (_udp_sock, _tcp_sock):
        try:
            if s is not None:
                s.close()
        except Exception:
            pass
    _udp_sock = None
    _tcp_sock = None
    _syslog_thread = None
    logging.info("[Syslog] receiver stopped — port 1514 released (syslog_enabled=false)")


def is_syslog_running():
    return _syslog_thread is not None
