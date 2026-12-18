# -*- coding: utf-8 -*-
"""The values of the host PegaProx runs on, a sample a minute and the last day kept

MK Dec 2026 (#1133) - nothing said how the machine PegaProx itself runs on: when
the interface gets slow, the first question is whether it is this host or the clusters
behind it. This module samples the host and the process (read); api/host_status.py hands
the samples out, the Prometheus exporter writes them (api/metrics_exporter.py). The panel
with the charts of every member of an HA group and the alerts on a host that runs low on
disk or memory follow in the later stages of #1133.

Every INTERVAL seconds one sample (read) goes into a list that keeps the last KEEP of them,
a day: the history is in the memory of this process and starts anew with it. Every
instance samples its own host, a standby too, for the ticket asks for every member of a
group and not only for the active one; that is also why the samples are not written to the
database, which a standby would have to copy from the active.

A sample is FIELDS: the cpu in use between two samples, the load, the memory and the swap,
the size and the free space of the file systems the configuration, the database and the
logs are on, how long the host and this process run, the memory of the process, its open
file descriptors, its threads and its greenlets, the streams of the live feed and the size
of the database file. A value that could not be read is None, never 0: a host without swap
says 0 and a number nobody could read says None. Nothing here asks a cluster, writes a
file or changes anything: /proc, the size of three file systems, the limit of the file
descriptors and two dictionaries of this process.

Only the loop reads the host, and it runs on a thread of its own that the hub of gevent
does not schedule. The sizes of the three file systems and of the database are each taken
on a helper thread of its own that is waited for no longer than SIZES_WAIT seconds: a mount
that hangs costs the values of its place and a warning, and neither the loop nor a request
nor the hub, nor the other places. A request and a scrape hand out what the loop recorded
and read nothing themselves.

The loop and its helper touch nothing of gevent, like the watchdog of core/ha.py: they
wait on locks gevent did not patch (_Event), count the registries of the live feed without
their locks and say what they have to say on fd 2 (_say), not through logging. A lock or
an event of gevent on such a thread makes it a hub of its own that is never freed, and on
gevent before 26 its wakeup across threads is lost.

The greenlets are counted from the import of this module, which api/__init__.py does first
when the app is created: gevent says when one starts and when one ends
(Greenlet.add_spawn_callback, rawlink). Those started before are not counted; before the
app is created there are none.
"""

import collections
import logging
import os
import re
import shutil
import threading
import time
import _thread

try:
    import resource
except ImportError:    # no such module on Windows
    resource = None

try:
    from gevent import monkey as _monkey
except ImportError:    # without gevent nothing is patched and everything is the original
    _monkey = None

# imported here and not on the loop's thread, where an import could take a lock of gevent
from pegaprox import constants
from pegaprox import globals as _registries
from pegaprox.core import db as _db

INTERVAL = 60           # seconds between two samples
KEEP = 24 * 60          # samples kept: a day at INTERVAL
SIZES_WAIT = 5          # seconds the sizes of the file systems may take; a mount that hangs costs them
PROC_MAX = 1 << 18      # bytes read of one file of /proc
PROC_STAT = '/proc/stat'
PROC_MEMINFO = '/proc/meminfo'
PROC_UPTIME = '/proc/uptime'
PROC_STATUS = '/proc/self/status'
PROC_SELF_STAT = '/proc/self/stat'
PROC_FDS = '/proc/self/fd'
PLACES = ('config', 'database', 'logs')   # the three file systems asked for their space
SIZE_FIELDS = tuple(f'disk_{what}_{place}' for place in PLACES for what in ('total', 'free')) + ('db_bytes',)

FIELDS = (
    'cpu_percent', 'cpu_count', 'load1', 'load5', 'load15',
    'mem_total', 'mem_available', 'swap_total', 'swap_free',
    'disk_total_config', 'disk_free_config', 'disk_total_database', 'disk_free_database',
    'disk_total_logs', 'disk_free_logs',
    'uptime', 'process_uptime', 'rss', 'open_fds', 'max_fds', 'threads', 'greenlets',
    'sse_clients', 'ws_clients', 'db_bytes',
)

_CPU = re.compile(r'^cpu +(\d+(?: +\d+){3,9})$', re.M)
_MEMINFO = re.compile(r'^(MemTotal|MemAvailable|MemFree|Buffers|Cached|SwapTotal|SwapFree):'
                      r' +(\d+) kB$', re.M)
_STATUS = re.compile(r'^(VmRSS|Threads):[ \t]+(\d+)', re.M)   # a tab after the colon


def _original(module, name, fallback):
    """What gevent patched over, for the threads of the loop: a lock that waits in the
    kernel and never asks for a hub, and a thread start the hub does not schedule. Without
    gevent the fallback is what there is."""
    if _monkey is not None:
        try:
            return _monkey.get_original(module, name)
        except Exception:
            pass
    return fallback


_new_lock = _original('_thread', 'allocate_lock', threading.Lock)


class _Event:
    """An event on locks of the kernel only, for the loop and its helper. The original
    threading.Event is no such one: its Condition takes the patched lock, so a native
    thread that waits on it or sets it gets a hub of gevent. The gate is held while the
    event is unset; set() lets it go, and a wait() takes it and hands it back."""

    def __init__(self):
        self._flag = False
        self._guard = _new_lock()       # set() and clear() one at a time
        self._gate = _new_lock()
        self._gate.acquire()

    def is_set(self):
        return self._flag

    def set(self):
        with self._guard:
            if not self._flag:
                self._flag = True
                self._gate.release()

    def clear(self):
        with self._guard:
            if self._flag:
                self._gate.acquire()    # a waiter that holds it hands it back at once
                self._flag = False

    def wait(self, timeout=None):
        if self._flag:
            return True
        if self._gate.acquire(True, -1 if timeout is None else max(timeout, 0)):
            self._gate.release()
        return self._flag


# the clocks the tests set: the epoch second of a sample, and the schedule of the loop
_now = time.time
_clock = time.monotonic

_lock = _new_lock()
_history = collections.deque(maxlen=KEEP)
_before = None        # the cpu counters of the last sample, for the percent since then
_stop = _Event()
_running = False      # whether the loop runs, said by the one who starts it and by the loop
_sizes_out = set()    # the reads of the sizes whose helper is still out in a file system that hangs: none is started again for them
_unread = set()       # the files and the helpers that could not be read, each said once


# ---------------------------------------------------------------------------
# what the kernel says
# ---------------------------------------------------------------------------

def _text(path):
    """The text of a file of /proc, at most PROC_MAX bytes. None when it cannot be read,
    said with a warning once for each file in the life of the process: a value that is
    null because nobody may read it is not one the host does not have."""
    try:
        with open(path, encoding='utf-8', errors='replace') as fh:
            return fh.read(PROC_MAX)
    except OSError as e:
        _say_unread(path, e)
        return None


def _say(text):
    """One line on fd 2, as the watchdog of core/ha.py says its own: the handlers of logging
    take locks of gevent, and this is said on the threads of the loop. Control characters
    are left out, so a message cannot forge a line."""
    text = ''.join(c if c.isprintable() else ' ' for c in str(text))
    try:
        os.write(2, f'{time.strftime("%Y-%m-%d %H:%M:%S")} [host-status] {text}\n'.encode('utf-8', 'replace'))
    except (OSError, ValueError):
        pass


def _say_unread(what, error):
    """Say once that `what` could not be read and why; its value stays None until it can."""
    if what not in _unread:
        _unread.add(what)
        _say(f"{what} cannot be read, its value stays null: {error}")


def _count(value):
    """A whole number of the kernel, 0 or more and finite; None for anything else."""
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return number if number >= 0 else None


def _cpu_counters(text):
    """(total, idle) of the cpu line of /proc/stat: the jiffies of every cpu counted
    together, from the first eight fields, for user and nice hold the time of the guests
    already and guest and guest_nice would count it twice. idle with the time spent
    waiting for io. None without a line to read."""
    found = _CPU.search(text or '')
    if not found:
        return None
    values = [_count(part) for part in found.group(1).split()]
    if None in values:
        return None
    return sum(values[:8]), values[3] + (values[4] if len(values) > 4 else 0)


def _cpu_percent(before, now):
    """The cpu in use between two reads of /proc/stat, in percent from 0 to 100. None
    without two of them, or without a jiffy between the two."""
    if not before or not now:
        return None
    total, idle = now[0] - before[0], now[1] - before[1]
    if total <= 0 or idle < 0:
        return None
    return round(max(0.0, min(100.0, 100.0 * (1 - idle / total))), 1)


def _memory(text):
    """{name: bytes} of /proc/meminfo for the names used. MemAvailable is of Linux 3.14
    and later; where it is missing the free memory is MemFree with Buffers and Cached."""
    out = {}
    for name, kb in _MEMINFO.findall(text or ''):
        if _count(kb) is not None:
            out[name] = _count(kb) * 1024
    if 'MemAvailable' not in out and 'MemFree' in out:
        out['MemAvailable'] = out['MemFree'] + out.get('Buffers', 0) + out.get('Cached', 0)
    return out


def _uptime(text):
    """The seconds since the host booted, the first number of /proc/uptime with its fraction.
    MK Dec 2026 - the uptime of the process is worked out from it before either is cut to
    whole seconds: cut first, 100.90 less a start at 30.50 made 69 seconds out of 70."""
    try:
        up = float((text or '').split()[0])
    except (ValueError, IndexError):    # no number, nothing
        return None
    return up if up == up and up not in (float('inf'), float('-inf')) else None


def _status(text):
    """{name: number} of the lines of /proc/self/status this reads: VmRSS in kB, Threads."""
    return {name: _count(value) for name, value in _STATUS.findall(text or '')}


def _started(text):
    """When this process started, in jiffies since the host booted: field 22 of
    /proc/self/stat, behind the command in brackets, which may hold a space. None without it."""
    try:
        return _count(text[text.rindex(')') + 1:].split()[19])
    except AttributeError:      # no line to read
        return None
    except ValueError:          # no bracket in the line
        return None
    except IndexError:          # no field 22 behind the bracket
        return None


def _cpus():
    """The cpus this process may run on (a container may have a share of the host's)."""
    try:
        return len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        return os.cpu_count()


def _load():
    """The load average of the host over one, five and fifteen minutes; where the host
    has none to read (no /proc, or Windows) _safe answers for it."""
    try:
        return [round(float(value), 2) for value in os.getloadavg()]
    except OSError:
        return [None, None, None]


def _open_fds():
    """How many file descriptors this process has open. The listing of /proc/self/fd holds
    the descriptor it is read through, which is not one of them: one taken off."""
    try:
        return max(len(os.listdir(PROC_FDS)) - 1, 0)
    except OSError:
        return None


def _max_fds():
    """How many file descriptors this process may have open (the soft limit); None where
    the limit is no number, and without the module resource."""
    if resource is None:
        return None
    try:
        soft = resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except (OSError, ValueError, AttributeError):
        return None
    return soft if soft != resource.RLIM_INFINITY else None


def _ticks_per_second():
    """The jiffies of a second, for /proc/self/stat, which counts in them."""
    try:
        return os.sysconf('SC_CLK_TCK')
    except (ValueError, OSError, AttributeError):
        return None


def _usage(path):
    """(total, free) bytes of the file system a path is on, free as to a user without the
    share root keeps: the smaller number, so it warns first. None for a path nobody can
    look at."""
    try:
        used = shutil.disk_usage(path)
    except (OSError, TypeError, ValueError):
        return None
    return used.total, used.free


def paths():
    """Where the three places are (PLACES): the configuration directory and the log
    directory as pegaprox/constants.py names them, and the directory of the database file.
    For a process they do not change; they are read on every sample, so a test can move
    them. A place nobody can name is None."""
    try:
        database = os.path.dirname(_db.get_db().db_path) or os.curdir
    except Exception as e:
        _say_unread('the path of the database', e)
        database = None
    return {'config': constants.CONFIG_DIR, 'database': database, 'logs': constants.LOG_DIR}


def _database_place(place):
    """The directory SQLite writes the database to: where a link named as the database file
    leads, as _db_bytes sizes it. MK Dec 2026 - the parent of the link showed the free space
    of the volume the link is on, while the database fills another. Asked on the helper of
    the read, as the link may lead onto a mount that hangs; a place that is not the
    database's own directory is left as it is."""
    try:
        path = _db.get_db().db_path
        if (os.path.dirname(path) or os.curdir) == place:
            return os.path.dirname(os.path.realpath(path)) or os.curdir
    except Exception as e:
        _say_unread('the path of the database', e)
    return place


def _db_bytes():
    """The bytes of the database file and of its write-ahead log, where there is one. None
    where the file itself cannot be looked at, and where the log is there and nobody can
    size it: a size nobody read is no 0. Only a log that is not there adds nothing. The log
    is sought beside the file a link leads to, where SQLite puts it."""
    try:
        path = _db.get_db().db_path
    except Exception as e:
        _say_unread('the path of the database', e)
        return None
    try:
        size = os.path.getsize(path)
    except OSError as e:
        _say_unread('the database file', e)
        return None
    try:
        size += os.path.getsize(os.path.realpath(path) + '-wal')
    except FileNotFoundError:    # no write-ahead log at this moment
        pass
    except OSError as e:         # one that is there and nobody can size: the whole is unknown
        _say_unread('the write-ahead log of the database', e)
        return None
    return size


class _Greenlets:
    """The greenlets started since install() and not dead yet. gevent calls born when one
    is started and the link made there calls died when it ends, however it ends: run to
    the end, an error, or killed before it ran at all. One made and never started is not
    counted until it starts; the main greenlet and the hubs are none of gevent's Greenlet
    class and are not counted. The lock is one of the kernel: died runs in the hub, where
    a lock of gevent could switch and lose the count."""

    def __init__(self):
        self.alive = 0
        self.installed = False
        self._lock = _new_lock()

    def born(self, greenlet):
        with self._lock:
            self.alive += 1
        try:
            greenlet.rawlink(self.died)
        except Exception:    # a spawn callback must not reach the one who starts a greenlet
            with self._lock:
                self.alive -= 1

    def died(self, _greenlet):
        with self._lock:
            self.alive -= 1

    def install(self):
        try:
            from gevent import Greenlet
        except ImportError:    # without gevent there are none to count
            return False
        Greenlet.add_spawn_callback(self.born)
        self.installed = True
        return True


_GREENLETS = _Greenlets()
_GREENLETS.install()


def _streams(name):
    """How many entries a registry of the live feed holds (pegaprox/globals.py): the streams
    to the browsers, and among the SSE ones the feeds to another site of the federation.
    Without the lock of the registry, a gevent lock: len() of a dict is one step of the
    interpreter."""
    return len(getattr(_registries, name))


def _safe(read, *args):
    """What read() says, or None where it raises: a value that cannot be read costs that
    value and no other, on any host, be it a call the host does not have."""
    try:
        return read(*args)
    except Exception as e:
        _say_unread(getattr(read, '__name__', 'a value'), e)
        return None


def _safe_file(parse, path):
    """_safe over the read of `path` and what parse() makes of it, the two together: _text
    catches an OSError only, and anything else out of it must cost this value, not the
    sample. Named by the parser, as _safe names its reader."""
    def reader():
        return parse(_text(path))
    reader.__name__ = getattr(parse, '__name__', 'a value')
    return _safe(reader)


# MK Dec 2026 (#1133) - what the sizes read, each on a helper thread of its own: its name, the
# fields it fills and what it is called when it is said
_SIZE_READS = tuple((place, (f'disk_total_{place}', f'disk_free_{place}'), f'the {place} file system')
                    for place in PLACES) + (('db_bytes', ('db_bytes',), 'the database file'),)


def _sizes(where):
    """The sizes of the three file systems and of the database, {field: value}, each read on
    a helper thread of its own. The reads start together and are waited for no longer than
    SIZES_WAIT seconds, all of them: a mount that hangs costs the values of its place and
    not the loop, nor the other places, and while its helper is still out none is started
    again for it. Said when its time ran out, once for each read until it answers."""
    out, waiting = {}, []
    end = _clock() + SIZES_WAIT    # one time for all: a slow one leaves the rest what is left of it
    for name, fields, said in _SIZE_READS:
        if name in _sizes_out:
            continue                 # its helper of the sample before is still out there
        done, box = _Event(), {}

        def read_size(name=name, fields=fields, box=box, done=done):
            try:
                if name == 'db_bytes':
                    box['value'] = {fields[0]: _safe(_db_bytes)}
                else:
                    place = where.get(name)
                    if name == 'database' and place is not None:
                        place = _database_place(place)
                    box['value'] = dict(zip(fields, _safe(_usage, place) or (None, None)))
            finally:
                _sizes_out.discard(name)
                done.set()
        _sizes_out.add(name)
        try:
            start_new_thread = _original('_thread', 'start_new_thread', _thread.start_new_thread)
            start_new_thread(read_size, ())
        except Exception as e:
            _sizes_out.discard(name)
            _say_unread(f'the size of {said}', e)
            continue
        waiting.append((said, box, done))
    for said, box, done in waiting:
        # MK Dec 2026 (#1133) - the helpers started together, so what is left of the time is
        # what each of them had
        if done.wait(max(0.0, end - _clock())):
            out.update(box['value'])
        else:
            _say(f"the size of {said} took more than {SIZES_WAIT} s, a mount that hangs? "
                 "It is left out of the samples until it answers")
    return out


# ---------------------------------------------------------------------------
# one sample
# ---------------------------------------------------------------------------

def read(before=None):
    """One sample of this host now, and the cpu counters it read for the percent of the
    next one: (sample, counters). The sample is {'ts': the epoch second} and FIELDS, each
    None when it could not be read. `before` is the counters an earlier read gave: between
    the two lies the cpu_percent, None without them."""
    # _text says itself what it could not read; _safe names the reader that failed
    counters = _safe_file(_cpu_counters, PROC_STAT)
    memory = _safe_file(_memory, PROC_MEMINFO) or {}
    status = _safe_file(_status, PROC_STATUS) or {}
    uptime = _safe_file(_uptime, PROC_UPTIME)
    started = _safe_file(_started, PROC_SELF_STAT)
    sample = {'ts': int(_now())}
    sample['cpu_percent'] = _cpu_percent(before, counters)
    sample['cpu_count'] = _safe(_cpus)
    sample['load1'], sample['load5'], sample['load15'] = _safe(_load) or (None, None, None)
    sample['mem_total'] = memory.get('MemTotal')
    sample['mem_available'] = memory.get('MemAvailable')
    sample['swap_total'] = memory.get('SwapTotal')
    sample['swap_free'] = memory.get('SwapFree')
    where = _safe(paths) or {}
    sizes = _safe(_sizes, where) or {}
    for field in SIZE_FIELDS:
        sample[field] = sizes.get(field)
    sample['uptime'] = int(uptime) if uptime is not None else None
    ticks = _safe(_ticks_per_second)
    run = uptime - started / ticks if uptime is not None and started is not None and ticks else None
    sample['process_uptime'] = int(run) if run is not None and run >= 0 else None
    sample['rss'] = status['VmRSS'] * 1024 if status.get('VmRSS') is not None else None
    sample['open_fds'] = _safe(_open_fds)
    sample['max_fds'] = _safe(_max_fds)
    sample['threads'] = status.get('Threads')
    sample['greenlets'] = _GREENLETS.alive if _GREENLETS.installed else None
    sample['sse_clients'] = _safe(_streams, 'sse_clients')
    sample['ws_clients'] = _safe(_streams, 'ws_clients')
    return sample, counters


def record():
    """One sample into the history: the cpu_percent lies between this sample and the one
    before it. Returns the sample."""
    global _before
    sample, counters = read(_before)
    with _lock:
        _history.append(sample)
        _before = counters
    return sample


def take(with_history=True):
    """One look under the lock: (the newest sample or None, the samples kept as copies, the
    oldest first; an empty list without with_history). A request takes both from one look,
    so now is the last of history and not a sample newer than it."""
    with _lock:
        newest = dict(_history[-1]) if _history else None
        return newest, ([dict(sample) for sample in _history] if with_history else [])


def history():
    """The samples kept, the oldest first, as copies."""
    return take()[1]


def latest():
    """The newest sample, or None before the first one. Only the loop reads the host: a
    request that did could stand in a read of a file system that hangs."""
    return take(False)[0]


def clear():
    """Forget the samples and the counters: a start of the loop begins anew."""
    global _before
    with _lock:
        _history.clear()
        _before = None


# ---------------------------------------------------------------------------
# the loop
# ---------------------------------------------------------------------------

def _loop():
    global _running
    try:
        clear()
        while not _stop.is_set():
            began = _clock()
            try:
                record()
            except Exception as e:
                _say(f"the sample failed: {e}")
            # the next one INTERVAL after this one began, not after it ended: the samples
            # keep their minute and KEEP of them stay a day
            _stop.wait(min(INTERVAL, max(0, INTERVAL - (_clock() - began))))
    finally:
        _running = False


def start_host_status_thread():
    """The loop on a thread the hub does not schedule, once: a second start while it runs
    starts nothing. The thread is a daemon one, as the loops of the app are. A stop ends
    it, and a start after that begins a new history."""
    global _running
    if _running:
        return
    # the database is named through get_db(), which makes it where it is first asked: on
    # the thread that starts the loop, never in a helper of the sizes
    _safe(paths)
    _stop.clear()
    _running = True
    try:
        start_new_thread = _original('_thread', 'start_new_thread', _thread.start_new_thread)
        start_new_thread(_loop, ())
    except Exception:
        _running = False
        raise
    logging.info("Host status thread started")


def stop_host_status_thread():
    """End the loop at its next wake."""
    _stop.set()
