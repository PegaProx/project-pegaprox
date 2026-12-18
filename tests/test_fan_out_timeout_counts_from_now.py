"""A fan-out's timeout runs from the moment it waits, not from when the loop last read
the clock.

gevent times a timer from the loop's own clock, which it reads once per turn. A caller
that ran plain Python for a while before the fan-out (a slow fixture on a busy CI runner,
a long loop in a request) started its wait on a clock that far behind: the timeout had
already run out by that stretch, the wait came back at once and every job read as None.
That is how the EVPN prerequisite check answered no node at all on CI.
MK Dec 2026
"""
import time

import gevent
import gevent.monkey

from pegaprox.utils import concurrent as cc

_blocking_sleep = gevent.monkey.get_original('time', 'sleep')


def _job(name):
    time.sleep(0.05)
    return name


def _stale_clock(seconds=0.6):
    gevent.sleep(0.001)          # the loop reads the clock here
    _blocking_sleep(seconds)     # and not again while the caller works on its own


def test_a_fan_out_with_one_deadline_waits_out_its_timeout():
    _stale_clock()
    got = cc.run_per_node({'pve1': _job, 'pve2': _job}, max_concurrent=2, timeout=0.4, whole=True)
    assert got == {'pve1': 'pve1', 'pve2': 'pve2'}


def test_a_fan_out_per_node_waits_out_its_timeout():
    _stale_clock()
    got = cc.run_per_node({'pve1': _job, 'pve2': _job}, max_concurrent=2, timeout=0.4)
    assert got == {'pve1': 'pve1', 'pve2': 'pve2'}


def test_the_shared_pool_waits_out_its_timeout():
    _stale_clock()
    assert cc.run_concurrent([lambda: _job('a'), lambda: _job('b')], timeout=0.4) == ['a', 'b']


def test_a_deadline_still_ends_a_slow_job():
    _stale_clock()
    started = time.monotonic()
    got = cc.run_per_node({'pve1': _job, 'slow': lambda n: time.sleep(5)}, max_concurrent=2,
                          timeout=0.4, whole=True)
    assert got == {'pve1': 'pve1', 'slow': None}
    assert 0.3 < time.monotonic() - started < 2
