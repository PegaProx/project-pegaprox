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
  * after the wait o2cb starts only on the domain.conf and cluster.conf the SAN unit checked
    last (/run/pegaprox/ocfs2-san.pair): a pair PegaProx rewrote since, a pair that cannot be
    read or none noted fails o2cb, and pegaprox-ocfs2-retry runs the SAN unit again first

MK Dec 2026
"""
import hashlib
import os
import re

import pytest

from _ocfs2_node import HB, PORTALS, TARGET, dirs
from _ocfs2_racer import Racer, untouched, victim
from _ocfs2_scripts import DOMAIN_ROW, PKG, ScriptNode
from pegaprox.core import ocfs2_files as F, ocfs2_state

PAIR = 'run/pegaprox/ocfs2-san.pair'
CHANGED = 'domain.conf or cluster.conf changed since the SAN unit checked them'
NONE_NOTED = 'the SAN unit noted no domain.conf and cluster.conf it checked'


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


def _wait(node, up, rc=0):
    if up is not None:
        node.f('proc/uptime', f'{up} 300.00\n')
    out = node.run_file('ocfs2-san', 'deadtime')
    assert out.returncode == rc, out.stdout + out.stderr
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
    # the same wait; o2cb then does not start on a pair that cannot be read
    said, slept = _wait(node, '10.00', rc=1)
    assert slept == ['65'] and 'the heartbeat starts in 65s' in said and CHANGED in said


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


# --- o2cb starts on the pair the SAN unit checked --------------------------------------------
# The SAN unit ends before o2cb's ExecStartPre waits out the dead time, up to 135 s after a
# boot. A node without o2cb running counts as stopped for a region change, which may rewrite
# cluster.conf and domain.conf meanwhile: o2cb then started on regions the SAN unit never
# looked at (superblock, UUID, a copy of the LUN, the slot).

TARGETS = [(TARGET, f'{PORTALS[0]}:3260'), (TARGET, f'{PORTALS[1]}:3260')]


@pytest.fixture
def san(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    with open(os.path.join(n.state, 'sessions'), 'w') as fh:
        fh.write(f'tcp: [1] {PORTALS[0]}:3260,1 {TARGET} (non-flash)\ntcp: [2] {PORTALS[1]}:3260,1 {TARGET} (non-flash)\n')
    n.rec('sleep')
    n.f('proc/uptime', '4711.25 9100.00\n')
    return n


def _san(node):
    out = node.run_file('ocfs2-san', wait=6)
    assert out.returncode == 0, out.stdout
    return out


def test_o2cb_starts_on_the_pair_the_san_unit_checked(san):
    _san(san)
    assert san.read(PAIR) == _sums(san) + '\n'
    out = san.run_file('ocfs2-san', 'deadtime')
    assert out.returncode == 0 and out.stdout == '', out.stdout


@pytest.mark.parametrize('which', ['both', 'cluster.conf'])
def test_a_pair_rewritten_after_the_san_unit_checked_it_fails_o2cb(san, which):
    _san(san)
    row = dict(DOMAIN_ROW, regions=[r for r in DOMAIN_ROW['regions'] if r['wwid'] != HB[1]])
    files = F.domain_files(row, TARGETS, held=['libc6', 'libglib2.0-0t64'])
    san.f('etc/ocfs2/cluster.conf', files[F.CLUSTER_CONF])
    if which == 'both':
        san.f('etc/pegaprox/ocfs2/domain.conf', files[F.DOMAIN_CONF])
    out = san.run_file('ocfs2-san', 'deadtime')
    assert out.returncode == 1, out.stdout
    assert CHANGED in out.stdout and 'pegaprox-ocfs2-retry runs the SAN unit again' in out.stdout
    # the next run of the SAN unit checks the new pair, and o2cb starts on it
    _san(san)
    assert san.run_file('ocfs2-san', 'deadtime').returncode == 0


def test_without_a_pair_noted_o2cb_does_not_start(san):
    out = san.run_file('ocfs2-san', 'deadtime')
    assert out.returncode == 1 and NONE_NOTED in out.stdout, out.stdout
    # nor on a note that is a link, even to the right sums
    san.f('etc/elsewhere.pair', _sums(san) + '\n')
    dirs(os.path.dirname(san.path(PAIR)))
    os.symlink(san.path('etc/elsewhere.pair'), san.path(PAIR))
    out = san.run_file('ocfs2-san', 'deadtime')
    assert out.returncode == 1 and NONE_NOTED in out.stdout, out.stdout


def test_the_note_goes_only_where_root_alone_can_change_the_directory(san):
    dirs(san.path('run/pegaprox'))
    os.chmod(san.path('run/pegaprox'), 0o777)
    out = san.run_file('ocfs2-san', wait=6)
    assert out.returncode == 1, out.stdout
    assert 'cannot be noted in /run/pegaprox/ocfs2-san.pair' in out.stdout
    assert not os.path.exists(san.path(PAIR))


def test_a_racer_where_the_note_would_go_gets_nowhere(san, tmp_path):
    v = victim(tmp_path / 'racer-victim')
    dirs(san.path('run/pegaprox'))
    os.chmod(san.path('run/pegaprox'), 0o777)
    with Racer(san.path('run/pegaprox'), v):
        out = san.run_file('ocfs2-san', wait=6)
    assert untouched(v)
    assert out.returncode == 1 and 'cannot be noted in /run/pegaprox/ocfs2-san.pair' in out.stdout, out.stdout
    assert not os.path.lexists(san.path(PAIR))
