"""o2cb starts the heartbeat of a node only once that node is up for longer than the dead time
and a margin (packaging/ocfs2/ocfs2-san deadtime, o2cb's ExecStartPre): with global heartbeat
a node that crashed and heartbeats again inside the dead time is never evicted by the others,
and their datastores stand still until its heartbeat stops.

  * the threshold comes from /etc/default/o2cb, the dead time is (threshold - 1) x 2 s, the
    margin 15 s; a node up for that long starts at once and says nothing
  * a node up for less waits the rest, in one sleep, and logs one line with how long
  * a threshold PegaProx would not set, or none at all, counts as the longest one it sets;
    an up time that cannot be read waits the whole time
  * the wait never needs domain.conf: o2cb waits the same on a node whose files are odd
  * the drop-in runs it before every start of o2cb, and its start timeout holds the longest
    wait on top of what it had

MK Dec 2026
"""
import hashlib
import os
import re

import pytest

from _ocfs2_scripts import PKG, ScriptNode
from pegaprox.core import ocfs2_files as F, ocfs2_state

PAIR = 'run/pegaprox/ocfs2-san.pair'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.rec('sleep')
    _checked(n)
    return n


def _sums(node):
    out = []
    for rel in ('etc/pegaprox/ocfs2/domain.conf', 'etc/ocfs2/cluster.conf'):
        with open(node.path(rel), 'rb') as fh:
            out.append(hashlib.sha256(fh.read()).hexdigest())
    return ' '.join(out)


def _checked(node):
    """The note the SAN unit leaves of the pair it checked, for the files there are now"""
    node.f(PAIR, _sums(node) + '\n')


def _o2cb(node, threshold):
    node.f('etc/default/o2cb', F.o2cb_defaults('ppq7w2e9r4t1', threshold))
    _checked(node)


def _wait(node, up):
    if up is not None:
        node.f('proc/uptime', f'{up} 300.00\n')
    out = node.run_file('ocfs2-san', 'deadtime')
    assert out.returncode == 0, out.stdout + out.stderr
    return out.stdout, node.called('sleep')


@pytest.mark.parametrize('threshold,up,left', [(31, '20.42', 55), (31, '74.99', 1), (61, '44.00', 91),
                                               (3, '1.50', 18)])
def test_a_node_up_for_less_than_the_dead_time_and_the_margin_waits_the_rest(node, threshold, up, left):
    _o2cb(node, threshold)
    said, slept = _wait(node, up)
    assert slept == [str(left)]
    dead = (threshold - 1) * 2
    assert said == (f"pegaprox-ocfs2-san: up {up.split('.')[0]}s, the dead time is {dead}s: the heartbeat starts in "
                    f"{left}s, so that the other nodes evict this node first if it went down without stopping it\n")


@pytest.mark.parametrize('threshold,up', [(31, '75.00'), (31, '4711.25'), (61, '135.10'), (3, '19.00')])
def test_a_node_up_long_enough_starts_at_once_and_says_nothing(node, threshold, up):
    _o2cb(node, threshold)
    assert _wait(node, up) == ('', [])


@pytest.mark.parametrize('line', [None, 'O2CB_HEARTBEAT_THRESHOLD=', 'O2CB_HEARTBEAT_THRESHOLD=2',
                                  'O2CB_HEARTBEAT_THRESHOLD=62', 'O2CB_HEARTBEAT_THRESHOLD=31x',
                                  'O2CB_HEARTBEAT_THRESHOLD=-5'])
def test_a_threshold_pegaprox_would_not_set_counts_as_the_longest(node, line):
    if line is None:
        if os.path.exists(node.path('etc/default/o2cb')):
            os.unlink(node.path('etc/default/o2cb'))
    else:
        node.f('etc/default/o2cb', f'O2CB_ENABLED=true\nO2CB_BOOTCLUSTER=ppq7w2e9r4t1\n{line}\n')
    said, slept = _wait(node, '100.00')
    assert slept == ['35'] and 'the dead time is 120s (/etc/default/o2cb gives no threshold PegaProx sets, 61 counts)' \
        in said


def test_an_up_time_that_cannot_be_read_waits_the_whole_time(node):
    _o2cb(node, 31)
    os.unlink(node.path('proc/uptime'))
    said, slept = _wait(node, None)
    assert slept == ['75'] and 'up 0s, the dead time is 60s, the up time cannot be read: the heartbeat starts in 75s' \
        in said
    node.f('proc/uptime', 'garbage\n')
    said, slept = _wait(node, None)
    assert slept == ['75', '75']


def test_the_wait_needs_no_domain_conf(node):
    _o2cb(node, 31)
    os.unlink(node.path('etc/pegaprox/ocfs2/domain.conf'))
    said, slept = _wait(node, '10.00')
    assert slept == ['65'] and 'the heartbeat starts in 65s' in said


def test_o2cb_runs_the_wait_before_every_start_and_its_timeout_holds_it():
    with open(os.path.join(PKG, 'o2cb.service.d-50-pegaprox.conf')) as fh:
        unit = fh.read()
    assert re.search(r'^ExecStartPre=/usr/lib/pegaprox/ocfs2-san deadtime$', unit, re.M)
    timeout = int(re.search(r'^TimeoutStartSec=([0-9]+)$', unit, re.M).group(1))
    with open(os.path.join(PKG, 'ocfs2-san')) as fh:
        san = fh.read()
    margin = int(re.search(r'^DEAD_MARGIN=([0-9]+)$', san, re.M).group(1))
    assert margin == 15 and re.search(rf'^THRESHOLD_MAX={ocfs2_state.THRESHOLD_MAX}$', san, re.M)
    assert re.search(rf'^THRESHOLD_MIN={ocfs2_state.THRESHOLD_MIN}$', san, re.M)
    # what the drop-in had before the wait came, and the longest wait on top
    assert timeout >= 300 + (ocfs2_state.THRESHOLD_MAX - 1) * 2 + margin
