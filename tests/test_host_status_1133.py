"""The values of the host PegaProx runs on, stage 1 of #1133: the collector.

background/host_status.py samples the host and the process once a minute, in every role, on
a thread of its own: the cpu in use between two samples, the load, the memory and the swap,
the size and the free space of the three file systems (configuration, database, logs), the
uptime of the host and of the process, the memory of the process, its file descriptors, its
threads and greenlets, the streams of the live feed and the size of the database. The last
24 hours stay in the memory of the process. A value that could not be read is None, never 0.

MK Dec 2026
"""
import collections
import inspect
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
import types

import pytest

try:
    from pegaprox.background import host_status
except ImportError:
    # a tree without the collector: every test then fails at what it checks
    host_status = None

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHES = '\u2010\u2011\u2012\u2013\u2014\u2015\u2212'
T0 = 1_800_000_000
# 100 jiffies at work and 800 idle; the line of one cpu is not looked at
STAT_IDLE = 'cpu  100 0 0 800 0 0 0 0 0 0\ncpu0 50 0 0 400 0 0 0 0 0 0\n'
STAT_BUSY = 'cpu  200 0 0 800 0 0 0 0 0 0\ncpu0 100 0 0 400 0 0 0 0 0 0\n'
# the same work again, and 100 idle: from STAT_BUSY every new jiffy is idle
STAT_REST = 'cpu  200 0 0 900 0 0 0 0 0 0\ncpu0 100 0 0 500 0 0 0 0 0 0\n'
MEMINFO = ('MemTotal:       8000 kB\nMemFree:        1000 kB\nMemAvailable:   4000 kB\n'
           'Buffers:         200 kB\nCached:          300 kB\nSwapTotal:      2000 kB\n'
           'SwapFree:       1500 kB\n')
UPTIME = '50000.25 100000.00\n'
STATUS = 'Name:\tpython3\nState:\tR (running)\nVmRSS:\t   1234 kB\nThreads:\t7\n'
# field 22, when the process started, is 250 jiffies after the boot; the name holds a space
SELF_STAT = '31415 (python3 with a space) S ' + ' '.join(['0'] * 18) + ' 250 0 0\n'
FILES = {'/proc/stat': STAT_IDLE, '/proc/meminfo': MEMINFO, '/proc/uptime': UPTIME,
         '/proc/self/status': STATUS, '/proc/self/stat': SELF_STAT}
# what the sizes read, in the order of the collector: the three places, then the database
READS = ('config', 'database', 'logs', 'db_bytes')


def _mod():
    assert host_status is not None, 'pegaprox/background/host_status.py is missing'
    return host_status


def test_a_file_of_proc_is_read_up_to_a_cap(tmp_path, monkeypatch):
    """A file of /proc is small, but one that is not is cut: no read of the kernel may
    bring in a file of any size."""
    mod = _mod()
    path = tmp_path / 'stat'
    path.write_text('x' * 100)
    monkeypatch.setattr(mod, 'PROC_MAX', 10)
    assert mod._text(str(path)) == 'x' * 10
    assert mod._text(str(tmp_path / 'away')) is None


class Kernel:
    """What /proc says in a test: a file taken out is one that is not there."""

    def __init__(self):
        self.files = dict(FILES)

    def text(self, path):
        return self.files.get(path)


class Host:
    """The collector on a kernel of its own, made on first use: /proc from a dict, three
    places and a database size under the test's hand, the jiffies of a second, an empty
    history and a clock. A tree without the collector fails in the test that looks."""

    def __init__(self, monkeypatch):
        self._monkeypatch, self._mod = monkeypatch, None
        self.kernel = Kernel()
        self.places = {'config': '/t/config', 'database': '/t/db', 'logs': '/t/logs'}
        self.sizes = {'/t/config': (1000, 400), '/t/db': (2000, 500), '/t/logs': (3000, 600)}
        self.clock = [T0]

    @property
    def mod(self):
        if self._mod is None:
            mod = self._mod = _mod()
            patch = self._monkeypatch.setattr
            patch(mod, '_text', self.kernel.text)
            patch(mod, 'paths', lambda: dict(self.places))
            patch(mod, '_usage', lambda path: self.sizes.get(path))
            patch(mod, '_db_bytes', lambda: 140)
            patch(mod, '_ticks_per_second', lambda: 100)
            patch(mod, '_now', lambda: self.clock[0])
            patch(mod, '_clock', lambda: self.clock[0])
            mod.clear()
        return self._mod


@pytest.fixture
def host(monkeypatch):
    return Host(monkeypatch)


def _tick(host, **change):
    """The clock a minute on, and the kernel changed; what the next record() samples."""
    for name, value in change.items():
        host.kernel.files[getattr(host.mod, 'PROC_' + name)] = value
    host.clock[0] += 60
    return host.mod.record()


def _wait_until(what, seconds=5):
    """Let the thread of the loop get there, a little while."""
    deadline = time.time() + seconds
    while not what() and time.time() < deadline:
        time.sleep(0.01)
    assert what(), 'the loop did not get there in time'


# --- one sample --------------------------------------------------------------------------

def test_a_sample_has_every_field_and_the_time_of_its_own_clock(host):
    sample, _counters = host.mod.read()
    assert sorted(sample) == sorted(host.mod.FIELDS + ('ts',)), 'a field of the sample is new or gone'
    assert sample['ts'] == T0


def test_the_cpu_percent_lies_between_two_samples(host):
    mod, kernel = host.mod, host.kernel
    first, counters = mod.read()
    assert first['cpu_percent'] is None, 'the first sample has nothing to lie between'
    kernel.files[mod.PROC_STAT] = STAT_BUSY              # 100 jiffies more, none of them idle
    second, _ = mod.read(counters)
    assert second['cpu_percent'] == 100.0
    kernel.files[mod.PROC_STAT] = 'cpu  150 0 0 850 0 0 0 0 0 0\n'   # half of the 100 at work
    third, _ = mod.read(counters)
    assert third['cpu_percent'] == 50.0
    kernel.files[mod.PROC_STAT] = 'cpu  100 0 0 900 0 0 0 0 0 0\n'   # all of them idle
    assert mod.read(counters)[0]['cpu_percent'] == 0.0


def test_counters_that_go_their_own_way_give_no_percent_below_zero(host):
    mod = host.mod
    assert mod._cpu_percent((1000, 500), (1010, 560)) == 0.0, 'more idle than time went by'
    assert mod._cpu_percent((1000, 500), (1010, 500)) == 100.0


def test_the_time_spent_waiting_for_io_counts_as_idle(host):
    mod, kernel = host.mod, host.kernel
    _first, counters = mod.read()
    kernel.files[mod.PROC_STAT] = 'cpu  100 0 0 800 50 0 0 0 0 0\n'
    assert mod.read(counters)[0]['cpu_percent'] == 0.0


def test_the_time_of_the_guests_is_not_counted_twice(host):
    """user holds the time the guests ran already, and guest says it again: only the first
    eight fields make the total, or a host of many guests looks busier than it is."""
    mod, kernel = host.mod, host.kernel
    kernel.files[mod.PROC_STAT] = 'cpu  0 0 0 800 0 0 0 0 0 0\n'
    _first, counters = mod.read()
    kernel.files[mod.PROC_STAT] = 'cpu  100 0 0 800 0 0 0 0 50 0\n'   # 100 at work, 50 of it a guest's
    assert mod.read(counters)[0]['cpu_percent'] == 100.0, 'not two thirds'
    assert mod._cpu_counters(kernel.files[mod.PROC_STAT]) == (900, 800)


def test_without_a_jiffy_between_two_samples_there_is_no_percent(host):
    mod, kernel = host.mod, host.kernel
    _first, counters = mod.read()
    assert mod.read(counters)[0]['cpu_percent'] is None, 'the same counters a second later'
    kernel.files[mod.PROC_STAT] = 'cpu  90 0 0 700 0 0 0 0 0 0\n'   # a cpu went offline
    assert mod.read(counters)[0]['cpu_percent'] is None


def test_an_old_kernel_with_no_iowait_is_read_all_the_same(host):
    mod, kernel = host.mod, host.kernel
    kernel.files[mod.PROC_STAT] = 'cpu  100 0 0 800\n'
    _first, counters = mod.read()
    kernel.files[mod.PROC_STAT] = 'cpu  150 0 0 850\n'
    assert mod.read(counters)[0]['cpu_percent'] == 50.0


@pytest.mark.parametrize('text', ['', 'intr 5\n', 'cpu  abc\n', 'cpu  -1 0 0 800\n', 'cpu  1 2\n'])
def test_a_stat_line_that_says_nothing_is_no_percent(host, text):
    mod, kernel = host.mod, host.kernel
    kernel.files[mod.PROC_STAT] = STAT_BUSY
    _first, counters = mod.read()
    kernel.files[mod.PROC_STAT] = text
    sample, counters_after = mod.read(counters)
    assert sample['cpu_percent'] is None
    kernel.files[mod.PROC_STAT] = STAT_IDLE
    assert mod.read(counters_after)[0]['cpu_percent'] is None, 'and nothing is kept of it'


def test_memory_and_swap_are_bytes_from_meminfo(host):
    sample, _ = host.mod.read()
    assert (sample['mem_total'], sample['mem_available']) == (8000 * 1024, 4000 * 1024)
    assert (sample['swap_total'], sample['swap_free']) == (2000 * 1024, 1500 * 1024)


def test_where_memavailable_is_missing_the_free_memory_counts_the_caches(host):
    mod, kernel = host.mod, host.kernel
    kernel.files[mod.PROC_MEMINFO] = ('MemTotal: 8000 kB\nMemFree: 1000 kB\nBuffers: 200 kB\n'
                                      'Cached: 300 kB\n')
    assert mod.read()[0]['mem_available'] == 1500 * 1024


def test_a_host_without_swap_says_zero_and_one_that_says_nothing_says_none(host):
    mod, kernel = host.mod, host.kernel
    kernel.files[mod.PROC_MEMINFO] = MEMINFO.replace('SwapTotal:      2000 kB', 'SwapTotal:         0 kB') \
                                             .replace('SwapFree:       1500 kB', 'SwapFree:          0 kB')
    sample, _ = mod.read()
    assert (sample['swap_total'], sample['swap_free']) == (0, 0), 'no swap is 0 free of 0'
    kernel.files[mod.PROC_MEMINFO] = 'MemTotal: 8000 kB\n'
    sample, _ = mod.read()
    assert sample['swap_total'] is None and sample['swap_free'] is None
    assert sample['mem_available'] is None


def test_the_load_is_read_and_cut_to_two_decimals(host, monkeypatch):
    monkeypatch.setattr(os, 'getloadavg', lambda: (1.2345, 2.0, 3.0))
    sample, _ = host.mod.read()
    assert (sample['load1'], sample['load5'], sample['load15']) == (1.23, 2.0, 3.0)

    def refuse():
        raise OSError('no load here')
    monkeypatch.setattr(os, 'getloadavg', refuse)
    sample, _ = host.mod.read()
    assert (sample['load1'], sample['load5'], sample['load15']) == (None, None, None)


def test_where_no_call_gives_the_load_the_others_are_still_there(host, monkeypatch):
    """Windows has no os.getloadavg: that costs the load and not the sample."""
    monkeypatch.delattr(os, 'getloadavg', raising=False)
    sample, _ = host.mod.read()
    assert (sample['load1'], sample['load5'], sample['load15']) == (None, None, None)
    assert sample['rss'] == 1234 * 1024 and sample['uptime'] == 50000


def test_a_helper_that_raises_costs_its_value_and_no_other(host, monkeypatch):
    mod = host.mod

    def broken():
        raise RuntimeError('nobody saw this coming')
    monkeypatch.setattr(mod, '_cpus', broken)
    monkeypatch.setattr(mod, '_open_fds', broken)
    sample, _ = mod.read()
    assert sample['cpu_count'] is None and sample['open_fds'] is None
    assert sample['cpu_percent'] is None and sample['threads'] == 7 and sample['db_bytes'] == 140


def test_the_cpus_are_those_the_process_may_run_on(host, monkeypatch):
    monkeypatch.setattr(os, 'sched_getaffinity', lambda pid: {0, 1, 2}, raising=False)
    assert host.mod.read()[0]['cpu_count'] == 3
    monkeypatch.delattr(os, 'sched_getaffinity', raising=False)
    assert host.mod.read()[0]['cpu_count'] == os.cpu_count()


def test_the_three_places_say_their_size_and_their_free_space(host):
    sample, _ = host.mod.read()
    assert (sample['disk_total_config'], sample['disk_free_config']) == (1000, 400)
    assert (sample['disk_total_database'], sample['disk_free_database']) == (2000, 500)
    assert (sample['disk_total_logs'], sample['disk_free_logs']) == (3000, 600)
    host.sizes['/t/logs'] = None                       # a file system nobody can look at
    host.places['database'] = '/nowhere'               # a place that is gone
    sample, _ = host.mod.read()
    assert (sample['disk_total_logs'], sample['disk_free_logs']) == (None, None)
    assert (sample['disk_total_database'], sample['disk_free_database']) == (None, None)
    assert sample['disk_free_config'] == 400, 'the others are still there'


def test_a_file_system_that_hangs_costs_its_values_and_not_the_loop(host, monkeypatch, capfd):
    """The sizes are each taken on a helper thread of its own that is waited for no longer
    than SIZES_WAIT: a mount that hangs costs the disk values of its place and a warning,
    said once until it answers and again for a hang that comes after it, and the other
    places and the database are read all the same. While its helper is still out, none is
    started again for that place; the others are read on. Said on fd 2, for the threads of
    the loop log nothing through the handlers of logging."""
    mod = host.mod
    monkeypatch.setattr(mod, '_unread', set())
    gates, calls = [mod._Event()], []     # on locks of the kernel: the helpers are native threads

    def hung(path):
        calls.append(path)
        if path == '/t/config':
            gates[0].wait(5)            # the first file system is a mount that hangs
        return (1000, 400)
    monkeypatch.setattr(mod, '_usage', hung)
    monkeypatch.setattr(mod, 'SIZES_WAIT', 0.3)
    monkeypatch.setattr(mod, '_sizes_out', set())
    capfd.readouterr()

    def arrived(count):
        # the helpers are native threads: what they asked for is known once they ran
        _wait_until(lambda: len(calls) >= count)
    try:
        sample, _ = mod.read()
        arrived(3)
        assert sorted(calls) == ['/t/config', '/t/db', '/t/logs'], \
            'every file system was asked, each on a helper of its own'
        assert (sample['disk_total_config'], sample['disk_free_config']) == (None, None)
        assert (sample['disk_free_database'], sample['disk_free_logs'],
                sample['db_bytes']) == (400, 400, 140), \
            'the other places and the database are read all the same'
        assert sample['rss'] == 1234 * 1024 and sample['uptime'] == 50000, \
            'the rest of the sample is there'
        said = capfd.readouterr().err
        assert said.count('a mount that hangs') == 1 and 'the config file system' in said, said
        assert 'took more than 0.3 s' in said, 'the time it was given'
        sample, _ = mod.read()
        arrived(5)
        assert sorted(calls) == ['/t/config', '/t/db', '/t/db', '/t/logs', '/t/logs'], \
            'while the helper is out none is started for that place, and the others are'
        assert (sample['disk_free_config'], sample['disk_free_database'], sample['db_bytes']) == (None, 400, 140)
        assert 'a mount that hangs' not in capfd.readouterr().err, 'said once until it answers'
        gates[0].set()
        _wait_until(lambda: not mod._sizes_out)
        sample, _ = mod.read()
        arrived(8)
        assert sorted(calls[5:]) == ['/t/config', '/t/db', '/t/logs'], 'a new helper once the old one is back'
        assert (sample['disk_total_config'], sample['disk_free_logs'],
                sample['db_bytes']) == (1000, 400, 140), 'the place is read again'
        assert 'a mount that hangs' not in capfd.readouterr().err
        gates[0] = mod._Event()         # the mount answers once, and hangs again
        sample, _ = mod.read()
        arrived(11)
        assert (sample['disk_total_config'], sample['disk_free_logs']) == (None, 400)
        said = capfd.readouterr().err
        assert said.count('a mount that hangs') == 1, f'said again for the hang that came after it answered: {said}'
    finally:
        gates[0].set()
        _wait_until(lambda: not mod._sizes_out)


def test_a_helper_gives_its_name_back_before_it_wakes_the_sampler(host, monkeypatch, capfd):
    """A helper that is home takes its name out of _sizes_out first and wakes the sampler
    after: woke first, the sampler could be back in _sizes() for the next sample while the
    name is still out, and that read would be left out of a sample although nobody is out
    for it any more."""
    mod = host.mod
    assert not isinstance(mod._sizes_out, bool),         'host_status.py keeps one helper for every size and not one for each: no name is given back'
    monkeypatch.setattr(mod, '_unread', set())
    monkeypatch.setattr(mod, 'SIZES_WAIT', 0.3)
    monkeypatch.setattr(mod, '_sizes_out', set())
    gates, out_when_set = [mod._Event()], []    # what was still out each time a helper woke the sampler
    make_event = mod._Event

    def event():
        made = make_event()
        set_it = made.set

        def set_():
            out_when_set.append(sorted(mod._sizes_out))
            set_it()
        made.set = set_
        return made
    monkeypatch.setattr(mod, '_Event', event)

    def hung(path):
        if path == '/t/config':
            gates[0].wait(5)            # the first file system is a mount that hangs
        return (1000, 400)
    monkeypatch.setattr(mod, '_usage', hung)
    capfd.readouterr()
    try:
        sample, _ = mod.read()
        assert sample['disk_total_config'] is None and sample['disk_free_logs'] == 400
        # the three that answered at once woke the sampler while the first was still out
        assert len(out_when_set) == 3 and all('config' in out for out in out_when_set), out_when_set
        gates[0].set()
        # waited for is the wake-up itself, not the empty set: a helper paused between giving
        # its name back and waking the sampler would leave the fourth record out for a moment
        _wait_until(lambda: len(out_when_set) == 4)
        # the one that was out: its name went before the sampler heard of it
        assert out_when_set[3] == [], out_when_set
        assert capfd.readouterr().err.count('a mount that hangs') == 1
    finally:
        gates[0].set()
        _wait_until(lambda: len(out_when_set) >= 4 and not mod._sizes_out)


def test_the_size_reads_share_one_time_of_waiting(host, monkeypatch, capfd):
    """The helpers start together and are waited for no longer than SIZES_WAIT seconds, all
    of them: the first is given the whole time and each one behind it what is left of it, so
    a slow file system costs the loop no second time. Told on the clock of the collector,
    which the waits of the loop move: by what each was given, or to the moment its helper
    answered. The configuration file system answers after a quarter of the time, the one of
    the database never, the rest at once."""
    mod = host.mod
    monkeypatch.setattr(mod, 'SIZES_WAIT', 0.3)
    monkeypatch.setattr(mod, '_unread', set())
    monkeypatch.setattr(mod, '_sizes_out', set())
    # when a helper answers, in seconds from the sample; one that is not named never does
    answered = {'config': 0.25, 'logs': 0, 'db_bytes': 0}
    names, asked, made = iter(READS), [], []    # made: the real event of every helper
    real_event = mod._Event

    def seen():
        name, event = next(names), real_event()
        made.append(event)

        def wait(seconds, event=event, when=answered.get(name)):
            asked.append(seconds)
            if when is not None and event.wait(5) and when <= host.clock[0] - T0 + seconds:
                host.clock[0] = max(host.clock[0], T0 + when)    # it answered within the time given
                return True
            host.clock[0] += max(seconds, 0.0)
            return False
        return types.SimpleNamespace(wait=wait, set=event.set)
    monkeypatch.setattr(mod, '_Event', seen)
    capfd.readouterr()
    try:
        sample, _ = mod.read()
        assert asked == pytest.approx([0.3, 0.05, 0.0, 0.0]), \
            'the first read is given the whole time and each one behind it what is left of it'
        assert [name for name, _, _ in mod._SIZE_READS] == list(READS)
        assert host.clock[0] == pytest.approx(T0 + 0.3), 'the waits took more than one SIZES_WAIT'
        assert (sample['disk_total_config'], sample['disk_free_config']) == (1000, 400)
        assert (sample['disk_free_logs'], sample['db_bytes']) == (600, 140)
        assert (sample['disk_total_database'], sample['disk_free_database']) == (None, None)
        said = capfd.readouterr().err
        assert said.count('a mount that hangs') == 1 and 'the database file system' in said, said
    finally:
        # the database is said to run out of time, on the clock of the test; its helper is out
        # all the same, and is waited for here so that it is home before the patches go off
        for event in made:
            event.wait(5)


def test_a_size_helper_that_cannot_be_had_costs_its_values_and_no_other(host, monkeypatch, capfd):
    """A thread for one of the size reads that cannot be made: that read is None for the
    sample and is said once, every other value is taken, the reads behind it are asked all
    the same, and nothing of it stays behind for the next sample."""
    mod, real, started = host.mod, host.mod._original, []
    monkeypatch.setattr(mod, '_unread', set())

    def original(module, name, fallback):
        call = real(module, name, fallback)

        def start(function, args):
            started.append(1)
            if len(started) == 2:            # the second helper of a sample cannot be had
                raise RuntimeError("can't start new thread")
            return call(function, args)
        return start
    monkeypatch.setattr(mod, '_original', original)
    capfd.readouterr()
    sample, _ = mod.read()
    assert len(started) == 4, started
    assert (sample['disk_total_database'], sample['disk_free_database']) == (None, None)
    assert (sample['disk_free_config'], sample['disk_free_logs'],
            sample['db_bytes']) == (400, 600, 140), \
        'the other places, and the reads behind the one that could not be had'
    assert sample['rss'] == 1234 * 1024
    said = capfd.readouterr().err
    assert said.count("can't start new thread") == 1 and 'the database file system' in said, said
    assert not mod._sizes_out, 'a read whose helper could not be had kept its helpers from being started again'
    monkeypatch.setattr(mod, '_original', real)
    sample, _ = mod.read()
    assert (sample['disk_total_database'], sample['disk_free_database']) == (2000, 500), \
        'asked again on the next sample'


def test_what_cannot_be_read_is_said_once_and_its_value_stays_null(tmp_path, monkeypatch, capfd):
    """A value that is null because nobody may read it is not one the host does not have:
    each file and each helper is said once, and read again all the same. Said on fd 2, for
    the threads of the loop log nothing through the handlers of logging."""
    mod = _mod()
    monkeypatch.setattr(mod, '_unread', set())
    away = tmp_path / 'away'
    capfd.readouterr()
    assert mod._text(str(away)) is None and mod._text(str(away)) is None

    def broken():
        raise RuntimeError('the kernel said no')
    assert mod._safe(broken) is None and mod._safe(broken) is None
    said = [line for line in capfd.readouterr().err.splitlines() if '[host-status]' in line]
    assert len(said) == 2, said
    assert str(away) in said[0] and 'broken' in said[1] and 'the kernel said no' in said[1]
    away.write_text('cpu  1 0 0 1\n')
    assert mod._text(str(away)) == 'cpu  1 0 0 1\n'


def test_the_free_space_is_read_from_a_path_that_is_there(tmp_path):
    mod = _mod()
    total, free = mod._usage(str(tmp_path))
    assert total > 0 and 0 <= free <= total
    assert mod._usage(str(tmp_path / 'nowhere')) is None
    assert mod._usage(None) is None


def test_the_places_are_the_configuration_the_database_and_the_logs(api):
    from pegaprox import constants
    from pegaprox.core.db import get_db
    assert _mod().paths() == {'config': constants.CONFIG_DIR, 'logs': constants.LOG_DIR,
                              'database': os.path.dirname(get_db().db_path)}


def test_the_free_space_of_the_database_is_of_the_volume_a_link_leads_to(host, monkeypatch, tmp_path):
    """The database file is a link onto another volume: the free space of its place is the
    one of that volume, where SQLite writes, as its size and its log are taken there. The
    link is followed on the helper of the read, not on the thread of the loop."""
    mod = _mod()
    real_paths = mod.paths
    host.mod                                             # the kernel of the test is in place
    named, target = tmp_path / 'etc-pegaprox', tmp_path / 'big-volume'
    named.mkdir()
    target.mkdir()
    (target / 'pegaprox.db').write_bytes(b'x')
    (named / 'pegaprox.db').symlink_to(target / 'pegaprox.db')
    monkeypatch.setattr('pegaprox.core.db.get_db', lambda: types.SimpleNamespace(db_path=str(named / 'pegaprox.db')))
    monkeypatch.setattr(mod, 'paths', real_paths)
    asked = []
    loop = _ident()

    def usage(path):
        asked.append((path, _ident()))
        return (9000, 10) if path == str(target) else (9000, 8000)
    monkeypatch.setattr(mod, '_usage', usage)
    sample, _ = mod.read()
    assert (sample['disk_total_database'], sample['disk_free_database']) == (9000, 10), asked
    assert [ident for path, ident in asked if path == str(target)] != [loop]
    # a place that is no directory of the database is not taken for one
    assert mod._database_place('/somewhere/else') == '/somewhere/else'


def test_where_the_database_cannot_be_named_its_place_and_its_size_are_none(monkeypatch):
    def broken():
        raise RuntimeError('the database is away')
    monkeypatch.setattr('pegaprox.core.db.get_db', broken)
    mod = _mod()
    where = mod.paths()
    assert where['database'] is None and where['config'] and where['logs']
    assert mod._db_bytes() is None


def test_uptime_and_process_uptime_come_from_the_kernel(host):
    sample, _ = host.mod.read()
    assert sample['uptime'] == 50000
    assert sample['process_uptime'] == 49997, '250 jiffies of a hundred a second after the boot'
    host.kernel.files[host.mod.PROC_SELF_STAT] = SELF_STAT.replace(' 250 ', ' -250 ')
    assert host.mod.read()[0]['process_uptime'] is None, 'a start before the boot is no start'
    # an uptime of the container next to a start counted from the boot of the host: the
    # process began 250 seconds after the boot, and the host is up for 100
    host.kernel.files[host.mod.PROC_SELF_STAT] = SELF_STAT.replace(' 250 ', ' 25000 ')
    assert host.mod.read()[0]['process_uptime'] == 49750
    host.kernel.files[host.mod.PROC_UPTIME] = '100.5 0\n'
    assert host.mod.read()[0]['process_uptime'] is None, 'and neither is a process older than its host'
    del host.kernel.files[host.mod.PROC_SELF_STAT]
    sample, _ = host.mod.read()
    assert sample['process_uptime'] is None and sample['uptime'] == 100
    del host.kernel.files[host.mod.PROC_UPTIME]
    sample, _ = host.mod.read()
    assert sample['uptime'] is None


def test_the_process_uptime_is_worked_out_before_the_seconds_are_cut(host):
    """A host up for 100.90 seconds and a process started at 30.50 seconds after the boot: the
    process runs for 70 whole seconds, not 69, and the host for 100."""
    host.kernel.files[host.mod.PROC_UPTIME] = '100.90 0\n'
    host.kernel.files[host.mod.PROC_SELF_STAT] = SELF_STAT.replace(' 250 ', ' 3050 ')
    sample, _ = host.mod.read()
    assert (sample['uptime'], sample['process_uptime']) == (100, 70), sample
    for junk in ('inf 0\n', 'nan 0\n', 'x\n', ''):
        host.kernel.files[host.mod.PROC_UPTIME] = junk
        sample, _ = host.mod.read()
        assert sample['uptime'] is None and sample['process_uptime'] is None, junk


def test_the_process_says_its_memory_and_its_threads(host):
    sample, _ = host.mod.read()
    assert (sample['rss'], sample['threads']) == (1234 * 1024, 7)
    host.kernel.files[host.mod.PROC_STATUS] = 'Name:\tpython3\nThreads:\t3\n'
    sample, _ = host.mod.read()
    assert sample['rss'] is None and sample['threads'] == 3


@pytest.mark.skipif(not os.path.isdir('/proc/self/fd'), reason='no /proc on this host')
def test_open_fds_grow_with_the_descriptors_opened_and_shrink_when_they_close():
    """Counted on the real /proc. Other threads of the process hold descriptors of their
    own, so every comparison is taken from two looks a moment apart, again if a thread came
    between them."""
    mod = _mod()

    def grown():
        closed = mod._open_fds()
        handles = [open(os.devnull) for _ in range(3)]
        try:
            return mod._open_fds() - closed
        finally:
            for handle in handles:
                handle.close()
    _wait_until(lambda: grown() == 3, seconds=2)

    def by_target():
        # counted the other way round, by what each entry of the listing points at: the
        # listing itself is one of them, and that one is not a descriptor of the process
        found = 0
        for entry in os.listdir('/proc/self/fd'):
            try:
                found += os.readlink(f'/proc/self/fd/{entry}') != '/proc/self/fd'
            except OSError:    # the descriptor the listing was read through, gone again
                pass
        return found
    handles = [open(os.devnull) for _ in range(3)]
    try:
        _wait_until(lambda: mod._open_fds() == by_target(), seconds=2)
    finally:
        for handle in handles:
            handle.close()



def test_a_listing_nobody_can_read_is_none(host, monkeypatch):
    monkeypatch.setattr(host.mod, 'PROC_FDS', '/proc/self/no-such-listing')
    assert host.mod.read()[0]['open_fds'] is None


def test_the_limit_of_the_descriptors_is_the_soft_one_or_none_without_a_limit(host, monkeypatch):
    import resource
    monkeypatch.setattr(resource, 'getrlimit', lambda what: (4096, 1048576))
    assert host.mod.read()[0]['max_fds'] == 4096
    monkeypatch.setattr(resource, 'getrlimit', lambda what: (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    assert host.mod.read()[0]['max_fds'] is None


def test_the_streams_of_the_live_feed_are_counted_by_what_is_added(host):
    """The registries are the process's and other tests leave entries in them: what the
    sample sees is the difference."""
    from pegaprox import globals as g
    before = host.mod.read()[0]
    for i in range(2):
        g.sse_clients[f'host-status-test-{i}'] = {}
    for i in range(3):
        g.ws_clients[f'host-status-test-{i}'] = {}
    try:
        after = host.mod.read()[0]
    finally:
        for i in range(2):
            g.sse_clients.pop(f'host-status-test-{i}', None)
        for i in range(3):
            g.ws_clients.pop(f'host-status-test-{i}', None)
    assert after['sse_clients'] - before['sse_clients'] == 2
    assert after['ws_clients'] - before['ws_clients'] == 3


def test_the_database_is_sized_with_its_write_ahead_log(tmp_path, monkeypatch):
    mod = _mod()
    path = tmp_path / 'pegaprox.db'
    path.write_bytes(b'x' * 100)
    (tmp_path / 'pegaprox.db-wal').write_bytes(b'y' * 40)
    monkeypatch.setattr('pegaprox.core.db.get_db', lambda: types.SimpleNamespace(db_path=str(path)))
    assert mod._db_bytes() == 140
    (tmp_path / 'pegaprox.db-wal').unlink()
    assert mod._db_bytes() == 100


def test_a_log_of_the_database_nobody_can_size_makes_the_size_unknown(tmp_path, monkeypatch):
    """A write-ahead log that is not there adds nothing. One that is there and nobody can
    size makes the whole unknown, and it is said: a size nobody read is no part of one."""
    mod = _mod()
    monkeypatch.setattr(mod, '_unread', set())
    path = tmp_path / 'pegaprox.db'
    path.write_bytes(b'x' * 100)
    (tmp_path / 'pegaprox.db-wal').write_bytes(b'y' * 40)
    monkeypatch.setattr('pegaprox.core.db.get_db', lambda: types.SimpleNamespace(db_path=str(path)))
    real_getsize, locked = os.path.getsize, [False]

    def sized(name):
        if name.endswith('-wal') and locked[0]:
            raise PermissionError('nobody may look at the log')
        return real_getsize(name)
    monkeypatch.setattr(os.path, 'getsize', sized)
    assert mod._db_bytes() == 140
    locked[0] = True
    assert mod._db_bytes() is None, 'a log nobody can size gave a total that is not one'
    assert 'the write-ahead log of the database' in mod._unread, 'not said'
    locked[0] = False
    assert mod._db_bytes() == 140, 'asked again all the same'


def test_the_log_of_the_database_is_sought_where_sqlite_puts_it(tmp_path, monkeypatch):
    """SQLite makes the write-ahead log beside the file the path leads to, not beside a link
    to it: the size is sought there, or the log is missed."""
    mod = _mod()
    real = tmp_path / 'real.db'
    real.write_bytes(b'x' * 100)
    (tmp_path / 'real.db-wal').write_bytes(b'y' * 40)
    link = tmp_path / 'link.db'
    link.symlink_to(real)
    monkeypatch.setattr('pegaprox.core.db.get_db', lambda: types.SimpleNamespace(db_path=str(link)))
    assert mod._db_bytes() == 140, 'the log of a database behind a link was not found'


def test_a_database_file_nobody_can_look_at_has_no_size_and_not_zero(tmp_path, monkeypatch):
    """Only the write-ahead log there, or nothing at all: the size of the database was not
    read, and an exporter that wrote 0 would say an empty database."""
    mod = _mod()
    monkeypatch.setattr(mod, '_unread', set())
    path = tmp_path / 'pegaprox.db'
    monkeypatch.setattr('pegaprox.core.db.get_db', lambda: types.SimpleNamespace(db_path=str(path)))
    assert mod._db_bytes() is None
    (tmp_path / 'pegaprox.db-wal').write_bytes(b'y' * 40)
    assert mod._db_bytes() is None, 'a log without its database is no size of the database'


def test_greenlets_are_counted_from_their_start_to_their_end():
    from gevent import Greenlet, sleep, spawn, spawn_later
    counter = _mod()._Greenlets()
    assert counter.install() is True, 'gevent is there and counts'
    try:
        base = counter.alive
        three = [spawn(lambda: sleep(0.3)) for _ in range(3)]
        assert counter.alive == base + 3, 'counted from the start, before they ran'
        late = spawn_later(5, lambda: None)
        assert counter.alive == base + 4
        late.kill()
        sleep(0.02)
        assert counter.alive == base + 3, 'one killed before it ran is not counted any more'
        del three
        sleep(0.4)
        assert counter.alive <= base, 'the three ran to their end'
    finally:
        # the counter of this test only: every later spawn of the worker would call it
        Greenlet.remove_spawn_callback(counter.born)


def test_nothing_the_counting_of_a_greenlet_fails_reaches_who_started_it():
    """gevent runs the spawn callbacks inside Greenlet.start(): one that raised would
    make every spawn of the app fail."""
    counter = _mod()._Greenlets()
    base = counter.alive

    class Odd:
        def rawlink(self, _callback):
            raise TypeError('not a greenlet of this world')
    counter.born(Odd())
    assert counter.alive == base, 'counted up and down again'


def test_the_collector_counts_the_greenlets_of_this_process(host):
    from gevent import spawn
    from gevent.event import Event
    mod = host.mod
    assert mod._GREENLETS.installed is True
    before = mod.read()[0]['greenlets']
    gate = Event()
    one = spawn(gate.wait)
    try:
        assert mod.read()[0]['greenlets'] == before + 1
    finally:
        gate.set()
        one.join(1)
    assert mod.read()[0]['greenlets'] == before


def test_every_greenlet_since_the_app_is_created_is_in_the_count():
    """The counter is installed when the app is created, before a loop starts: in a new
    process every greenlet alive afterwards is counted, as a walk through the objects of
    the interpreter says."""
    code = (
        'import gc\n'
        'from gevent import Greenlet\n'
        'from pegaprox.app import create_app\n'
        'from pegaprox.background import host_status\n'
        'create_app()\n'
        'def alive():\n'
        '    return len([o for o in gc.get_objects() if isinstance(o, Greenlet) and not o.dead])\n'
        'for _ in range(50):        # while a thread of the app still ends one, read again\n'
        '    first = (alive(), host_status._GREENLETS.alive)\n'
        '    if first == (alive(), host_status._GREENLETS.alive):\n'
        '        break\n'
        'print("@@@", *first)\n')
    with tempfile.TemporaryDirectory(prefix='ppx-host-') as empty:
        run = subprocess.run([sys.executable, '-c', code], cwd=empty, capture_output=True, text=True,
                             timeout=180, env=dict(os.environ, PYTHONDONTWRITEBYTECODE='1',
                                                   PYTHONPATH=ROOT))
    line = [l for l in run.stdout.splitlines() if l.startswith('@@@')]
    assert line, run.stderr[-800:]
    alive, counted = (int(x) for x in line[0].split()[1:])
    assert counted == alive, (alive, counted)


# --- the history ------------------------------------------------------------------------

def test_the_history_keeps_one_day_of_samples_and_no_more(host, monkeypatch):
    mod = host.mod
    assert mod.INTERVAL == 60 and mod.KEEP == 24 * 60 and mod._history.maxlen == 24 * 60
    monkeypatch.setattr(mod, '_history', collections.deque(maxlen=3))
    for _ in range(5):
        _tick(host)
    assert [sample['ts'] for sample in mod.history()] == [T0 + 60 * i for i in (3, 4, 5)], 'the oldest went first'


def test_the_percent_of_a_sample_lies_between_it_and_the_one_before(host):
    _first = _tick(host)
    second = _tick(host, STAT=STAT_BUSY)
    third = _tick(host, STAT=STAT_REST)
    assert _first['cpu_percent'] is None
    assert second['cpu_percent'] == 100.0 and third['cpu_percent'] == 0.0


def test_latest_is_the_newest_sample_and_before_any_there_is_none(host, monkeypatch):
    mod = host.mod
    assert mod.history() == []

    def never(**_kw):
        raise AssertionError('a request read the host before the loop sampled')
    monkeypatch.setattr(mod, 'read', never)
    assert mod.latest() is None, 'nothing is read for a request; the loop records'
    assert mod.take() == (None, [])
    monkeypatch.setattr(mod, 'read', lambda before=None: ({'ts': T0, 'rss': 5}, None))
    sample = mod.record()
    assert mod.latest() == sample == mod.history()[-1]
    mod.latest()['rss'] = 1
    assert mod.latest()['rss'] == 5, 'a copy, not the sample itself'
    assert mod.take(False) == (sample, []), 'without the columns, the newest all the same'


def test_a_file_that_cannot_be_read_leaves_the_others(host):
    mod, kernel = host.mod, host.kernel
    del kernel.files[mod.PROC_MEMINFO]
    kernel.files[mod.PROC_STAT] = 'nothing of a kernel\n'
    sample, _ = mod.read()
    assert sample['mem_total'] is None and sample['swap_free'] is None
    assert sample['cpu_percent'] is None
    assert sample['rss'] == 1234 * 1024 and sample['disk_free_logs'] == 600
    assert isinstance(sample['load1'], float) and sample['db_bytes'] == 140


def test_a_standby_samples_its_host_too(host):
    """The collector asks no role: a standby samples as the active does."""
    from pegaprox.core import ha
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(ha, 'is_standby', lambda: True)
        sample = host.mod.record()
    assert sample['ts'] == T0 and len(host.mod.history()) == 1
    assert 'is_active' not in inspect.getsource(host.mod), 'the collector is for every role: it asks no role'


# --- the loop ---------------------------------------------------------------------------

class _Stop:
    """The stop event of the loop on the clock of the test: wait() moves the clock, and
    after `until` waits the loop is stopped."""

    def __init__(self, clock, until=3):
        self.clock, self.until, self.waits, self.stopped = clock, until, [], False
        self.looks = 0

    def is_set(self):
        self.looks += 1
        # a loop that never waits ends here too, instead of turning for good
        return self.stopped or self.looks > 50

    def set(self):
        self.stopped = True

    def clear(self):
        self.stopped = False

    def wait(self, seconds):
        self.waits.append(seconds)
        self.clock[0] += seconds
        if len(self.waits) >= self.until:
            self.stopped = True


def test_the_loop_samples_at_once_and_then_every_minute(host, monkeypatch):
    mod, stop = host.mod, _Stop(host.clock)
    monkeypatch.setattr(mod, '_stop', stop)
    mod._loop()
    assert stop.waits == [60, 60, 60]
    assert [sample['ts'] for sample in mod.history()] == [T0, T0 + 60, T0 + 120], \
        'one at once, one after each minute, and none after the stop'


def test_a_sample_that_fails_is_said_and_the_loop_goes_on(host, monkeypatch, capfd):
    mod, stop, real = host.mod, _Stop(host.clock, until=3), host.mod.record
    fails = ['/proc/stat is not the kernel']
    monkeypatch.setattr(mod, '_stop', stop)

    def record():
        if fails:
            raise OSError(fails.pop())
        return real()
    monkeypatch.setattr(mod, 'record', record)
    capfd.readouterr()
    mod._loop()
    assert len(mod.history()) == 2, 'two samples after one that failed'
    said = [line for line in capfd.readouterr().err.splitlines() if '[host-status]' in line]
    assert len(said) == 1 and 'the sample failed: /proc/stat is not the kernel' in said[0], said


def test_the_loop_begins_with_an_empty_history(host, monkeypatch):
    mod = host.mod
    _first, counters = mod.read()
    mod.record()
    assert len(mod.history()) == 1
    monkeypatch.setattr(mod, '_stop', _Stop(host.clock, until=0))
    host.clock[0] += 60
    host.kernel.files[mod.PROC_STAT] = STAT_BUSY
    mod._loop()
    assert [sample['ts'] for sample in mod.history()] == [T0 + 60], 'the sample of before is gone, the new one is there'
    assert mod.history()[0]['cpu_percent'] is None, 'and the counters of before with it: no percent over the pause'
    del counters


def test_the_thread_samples_at_once_starts_once_and_starts_again_after_a_stop(host, monkeypatch):
    """On the real stop event: the loop takes one sample and then waits the interval, so
    nothing but the start and the stop moves it."""
    mod = host.mod
    monkeypatch.setattr(mod, '_stop', mod._Event())
    monkeypatch.setattr(mod, 'INTERVAL', 3600)
    loops, real = [], mod._loop
    monkeypatch.setattr(mod, '_loop', lambda: loops.append(1) or real())
    mod.start_host_status_thread()
    try:
        assert mod._running is True
        mod.start_host_status_thread()
        _wait_until(lambda: len(mod.history()) == 1)
        time.sleep(0.05)
        assert len(mod.history()) == 1 and loops == [1], 'one loop, one sample at once'
    finally:
        mod.stop_host_status_thread()
    _wait_until(lambda: not mod._running)
    host.clock[0] += 60
    mod.start_host_status_thread()
    try:
        _wait_until(lambda: len(mod.history()) == 1 and mod.history()[0]['ts'] == T0 + 60)
    finally:
        mod.stop_host_status_thread()
        _wait_until(lambda: not mod._running)
    assert loops == [1, 1], 'the second start began a new loop, and a new history'


def _start_native(fn):
    """fn on a native thread, as the loop runs; its outcome lands in the dict returned."""
    from gevent import monkey
    out = {}

    def run():
        try:
            out['result'] = fn()
        except BaseException as e:     # handed to the test, which says it
            out['error'] = repr(e)
        finally:
            out['done'] = True
    monkey.get_original('_thread', 'start_new_thread')(run, ())
    return out


def _ident():
    """The thread of the kernel this runs on, not the greenlet the patched get_ident names."""
    from gevent import monkey
    return monkey.get_original('_thread', 'get_ident')()


def test_the_database_is_named_by_the_starting_thread_and_sized_by_the_helper(host, monkeypatch):
    """get_db() makes the database where it is first asked: that is the thread that starts
    the loop, so the loop never makes it in its own thread. The start only names it: its
    size is a stat of a file system, taken by the helper that is waited for no longer than
    SIZES_WAIT and never on the thread that starts the app."""
    mod = _mod()
    real_paths, real_bytes = mod.paths, mod._db_bytes   # before the fixture puts its own in
    host.mod                                             # the kernel of the test is in place
    monkeypatch.setattr(mod, 'paths', real_paths)
    asked, sized = [], []

    def get_db():
        asked.append(_ident())
        return types.SimpleNamespace(db_path=os.path.join(str(host.places['database']), 'pegaprox.db'))

    def db_bytes():
        sized.append(_ident())
        return real_bytes()
    monkeypatch.setattr('pegaprox.core.db.get_db', get_db)
    monkeypatch.setattr(mod, '_db_bytes', db_bytes)
    monkeypatch.setattr(mod, '_stop', mod._Event())
    monkeypatch.setattr(mod, 'INTERVAL', 3600)
    starter = _ident()
    mod.start_host_status_thread()
    try:
        _wait_until(lambda: len(mod.history()) == 1)
    finally:
        mod.stop_host_status_thread()
        _wait_until(lambda: not mod._running)
    assert asked and asked[0] == starter, 'the database was not named by the thread that starts the loop'
    assert [ident for ident in asked if ident != starter], 'the loop asked for the database path itself'
    assert sized and starter not in sized, 'the database was sized on the thread that starts the loop'


def test_the_loop_runs_on_a_thread_of_its_own_that_never_gets_a_hub(host, monkeypatch):
    """Under the monkey patching of gevent a thread of the threading module is a greenlet
    on the hub: a read that hangs would hold every request. The loop takes a native thread
    instead and touches nothing of gevent there: a lock or an event of gevent would make it
    a hub of its own, which is never freed."""
    from gevent._hub_local import get_hub_if_exists
    mod = host.mod
    monkeypatch.setattr(mod, '_stop', mod._Event())
    monkeypatch.setattr(mod, 'INTERVAL', 3600)
    seen, real = [], mod.record

    def record():
        sample = real()
        seen.append((_ident(), get_hub_if_exists()))
        return sample
    monkeypatch.setattr(mod, 'record', record)
    mod.start_host_status_thread()
    try:
        _wait_until(lambda: len(seen) == 1)
    finally:
        mod.stop_host_status_thread()
        _wait_until(lambda: not mod._running)
    (thread, hub), = seen
    assert thread != _ident(), 'the loop ran on the thread that started it'
    assert hub is None, 'the thread of the loop got a hub of gevent'


@pytest.mark.skipif(not os.path.isdir('/proc/self/fd'), reason='no /proc on this host')
def test_many_samples_on_a_native_thread_keep_their_sizes_and_leave_no_descriptor(host, monkeypatch, tmp_path):
    """The loop samples on a native thread, and each sample sizes the file systems on a
    helper thread of its own. That handoff must not go through gevent: with its locks every
    helper got a hub that was never freed, two descriptors a sample and a day of them after
    a day, and before gevent 26 the helper's answer never woke the loop, so every size was
    null. Real file systems here, the real helper and the real event: only the clock of
    the wait is short."""
    real_usage = _mod()._usage                          # before the fixture puts its own in
    mod = host.mod
    monkeypatch.setattr(mod, '_usage', real_usage)
    for place in host.places:
        (tmp_path / place).mkdir()
        host.places[place] = str(tmp_path / place)
    monkeypatch.setattr(mod, 'SIZES_WAIT', 1)
    monkeypatch.setattr(mod, '_sizes_out', set())
    count = 30

    def fds():
        return len(os.listdir('/proc/self/fd'))

    def sample_many():
        before = fds()
        samples = [mod.record() for _ in range(count)]
        return before, samples, fds()
    out = _start_native(sample_many)
    _wait_until(lambda: out.get('done'), seconds=count * 2 + 10)
    assert 'error' not in out, out.get('error')
    before, samples, after = out['result']
    assert all(s['disk_total_config'] and s['disk_free_logs'] is not None for s in samples), \
        [(s['disk_total_config'], s['disk_free_logs']) for s in samples]
    assert [s['db_bytes'] for s in samples] == [140] * count
    assert after - before < count // 2, f'{after - before} descriptors more after {count} samples'


def test_the_loop_takes_no_lock_of_gevent_and_says_nothing_through_logging(host, monkeypatch, capfd, caplog):
    """A greenlet that waits for a lock of gevent a native thread let go is not woken
    before gevent 26, and the handlers of logging are such locks too. So the loop counts the
    registries of the live feed without their locks and says what it has to say on fd 2.
    Here a greenlet holds both registry locks while a native thread samples: the sample
    comes all the same, and what it could not read is said on fd 2 and not to logging."""
    from pegaprox import globals as g
    mod = host.mod
    monkeypatch.setattr(mod, '_unread', set())

    def _memory(_text):
        raise ValueError('a meminfo of another world')
    monkeypatch.setattr(mod, '_memory', _memory)
    capfd.readouterr()
    with caplog.at_level(logging.DEBUG):
        with g.sse_clients_lock, g.ws_clients_lock:
            out = _start_native(lambda: mod.read()[0])
            _wait_until(lambda: out.get('done'), seconds=3)
    assert 'error' not in out, out.get('error')
    sample = out['result']
    assert (sample['sse_clients'], sample['ws_clients']) == (len(g.sse_clients), len(g.ws_clients))
    assert sample['mem_total'] is None and sample['rss'] == 1234 * 1024
    said = capfd.readouterr().err
    assert '[host-status] ' in said and 'a meminfo of another world' in said, said
    assert not [r for r in caplog.records if r.name == mod.__name__ or 'cannot be read' in r.getMessage()]


def test_what_is_said_on_fd_2_is_one_line_whatever_the_error_holds(monkeypatch, capfd):
    """fd 2 has no handler of logging in front of it that takes the line breaks out."""
    mod = _mod()
    monkeypatch.setattr(mod, '_unread', set())
    capfd.readouterr()
    mod._say_unread('a file', OSError('no\nforged line\r\x1b[2J'))
    said = capfd.readouterr().err
    assert said.count('\n') == 1 and '\r' not in said and '\x1b' not in said, repr(said)
    assert 'a file cannot be read' in said and 'forged line' in said


def test_a_reader_that_fails_is_named_in_what_is_said(host, monkeypatch, capfd):
    """Each value is said once when it cannot be read: by the name of its reader, or every
    reader that failed after the first one would be the same '<lambda>' and go unsaid."""
    mod = host.mod
    monkeypatch.setattr(mod, '_unread', set())

    def _status(_text):
        raise ValueError('a status of another world')

    def _uptime(_text):
        raise ValueError('an uptime of another world')
    monkeypatch.setattr(mod, '_status', _status)
    monkeypatch.setattr(mod, '_uptime', _uptime)
    capfd.readouterr()
    sample = mod.read()[0]
    assert sample['rss'] is None and sample['uptime'] is None
    said = capfd.readouterr().err
    assert '_status cannot be read' in said and '_uptime cannot be read' in said, said
    assert '<lambda>' not in said


@pytest.mark.parametrize('name, reader, field', [
    ('STAT', '_cpu_counters', None), ('MEMINFO', '_memory', 'mem_total'), ('STATUS', '_status', 'rss'),
    ('UPTIME', '_uptime', 'uptime'), ('SELF_STAT', '_started', 'process_uptime')])
def test_a_file_that_fails_with_more_than_an_oserror_costs_its_value_not_the_sample(
        host, monkeypatch, capfd, name, reader, field):
    """_text catches an OSError only. Whatever else comes out of the read of a file is
    inside the guard of its value too, or one file of /proc costs the whole sample."""
    mod = host.mod
    monkeypatch.setattr(mod, '_unread', set())
    path, kernel = getattr(mod, 'PROC_' + name), host.kernel.text

    def text(at):
        if at == path:
            raise ValueError(f'{at} of another world')
        return kernel(at)
    monkeypatch.setattr(mod, '_text', text)
    capfd.readouterr()
    sample, counters = mod.read()
    if field is None:
        assert counters is None
    else:
        assert sample[field] is None and counters is not None
    for other in ('mem_total', 'rss', 'uptime', 'process_uptime'):
        if other != field and not (field == 'uptime' and other == 'process_uptime'):
            assert sample[other] is not None, f'{other} went with {name}'
    said = capfd.readouterr().err
    assert f'{reader} cannot be read' in said and 'of another world' in said, said


def test_the_loop_keeps_its_minute_however_long_a_sample_takes(host, monkeypatch):
    """The next sample comes INTERVAL after the one before began: a sample that took seven
    seconds does not push every later one back by seven, and KEEP of them stay a day."""
    mod, stop = host.mod, _Stop(host.clock)
    monkeypatch.setattr(mod, '_stop', stop)
    real, takes = mod.record, [7]

    def slow():
        host.clock[0] += takes[0]
        return real()
    monkeypatch.setattr(mod, 'record', slow)
    mod._loop()
    assert stop.waits == [53, 53, 53]
    assert [sample['ts'] for sample in mod.history()] == [T0 + 7, T0 + 67, T0 + 127]
    # one that took longer than the interval: the next one at once, never a wait below 0
    takes[0], stop.waits, stop.stopped, stop.looks = 75, [], False, 0
    mod._loop()
    assert stop.waits == [0, 0, 0]


def test_main_starts_the_loop_in_every_role_and_the_inventory_knows_it():
    with open(os.path.join(ROOT, 'pegaprox', 'app.py'), encoding='utf-8') as fh:
        main = fh.read()
    # at the top of main(), and guarded: a thread that cannot be had must not keep the app from starting
    start = re.search(r'^    try:\n'
                      r'        from pegaprox\.background\.host_status import start_host_status_thread\n'
                      r'        start_host_status_thread\(\)\n'
                      r'        print\("Started host status thread"\)\n'
                      r'    except Exception as e:\n'
                      r'        logging\.warning\(f"Host status thread failed to start: \{e\}"\)$',
                      main, re.M)
    assert start, 'app.py does not start the loop at the top of main(), inside a try'
    # a standby samples too: the start is before the block only an active enters
    only_active = list(re.finditer(r'^    if not standby:$', main, re.M))
    assert only_active and all(start.start() < block.start() for block in only_active), \
        'the loop is started inside the block of the active only'
    from test_ha_exits import AUTOMATIONS
    assert AUTOMATIONS.get(('pegaprox/background/host_status.py', 'start_host_status_thread')) \
        == (1, 'local'), 'the inventory of background starts does not know the loop, or not as this host\'s own'
    assert AUTOMATIONS.get(('pegaprox/background/host_status.py', '_sizes')) == (1, 'local'), \
        'or its helper of the sizes'


def test_the_collector_is_imported_before_any_loop_of_the_app_can_start():
    with open(os.path.join(ROOT, 'pegaprox', 'api', '__init__.py'), encoding='utf-8') as fh:
        register = fh.read()
    assert 'from pegaprox.background import host_status' in register, \
        'register_blueprints does not import the collector'
    imported = register.index('from pegaprox.background import host_status')
    assert register.index('def register_blueprints(app):') < imported \
        < register.index('from pegaprox.api.auth import bp as auth_bp'), \
        'the collector is not the first import of register_blueprints'


def test_the_manifest_ships_the_collector_and_its_route():
    with open(os.path.join(ROOT, 'version.json'), encoding='utf-8') as fh:
        shipped = json.load(fh)['update_files']
    assert 'pegaprox/background/host_status.py' in shipped
    assert 'pegaprox/api/host_status.py' in shipped


def test_the_module_and_its_route_have_no_unicode_dashes():
    for rel in ('pegaprox/background/host_status.py', 'pegaprox/api/host_status.py'):
        path = os.path.join(ROOT, rel)
        assert os.path.exists(path), f'{rel} is missing'
        with open(path, encoding='utf-8') as fh:
            text = fh.read()
        assert not [c for c in text if c in DASHES], rel
