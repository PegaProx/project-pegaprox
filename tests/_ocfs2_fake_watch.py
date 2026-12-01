"""What the tests of core/ocfs2_watch.py share: a Look over the made-up domain of
_ocfs2_node at its clock, the o2hb section with the elapsed time and the sets each test
wants, kernel lines at a given time, and the items of the watch alone.

MK Dec 2026
"""
from datetime import datetime, timezone

import _ocfs2_node as N
from pegaprox.core import ocfs2_eval as E
from pegaprox.core import ocfs2_watch as W

NOW = N.CLOCK
SINCE = NOW - 300
# five regions where a test needs more than the three the domain has
REGIONS = list(N.REGIONS) + ['A0000000000000000000000000000004', 'A0000000000000000000000000000005']
MANAGED = dict(N.DOMAIN, managed=True,
               regions=[{'uuid': r, 'wwid': w, 'position': i, 'role': 'heartbeat'}
                        for i, (w, r) in enumerate(zip(N.HB, N.REGIONS), 1)])


def o2hb(elapsed=(1004, 1004, 1004), live=None, quorum=None, failed=(), livenodes='1 2 3'):
    """the o2hb section of a node: region k of REGIONS with elapsed[k] ms, live and quorum by
    number (every region by default) and the failed ones"""
    nums = list(range(len(elapsed)))
    live = nums if live is None else live
    quorum = nums if quorum is None else quorum
    out = ['debugfs 1', 'o2hb 1', f"live_regions = {' '.join(map(str, live))} ",
           f"quorum_regions = {' '.join(map(str, quorum))} ", f"failed_regions = {' '.join(map(str, failed))} ",
           f'livenodes = {livenodes} ', 'connected = 2 3 ']
    return out + [f'hbregion {REGIONS[k]} {k} {e} 0 = {livenodes} ' for k, e in enumerate(elapsed)]


def iso(epoch):
    """the time stamp `dmesg --time-format iso` puts in front of a line"""
    return datetime.fromtimestamp(epoch, timezone.utc).strftime('%Y-%m-%dT%H:%M:%S,000000+00:00')


def look(probes=None, domain=None, *, now=NOW, since=SINCE, carry=None, kernels=None, **kw):
    return E.Look(domain or N.DOMAIN, probes if probes is not None else N.domain(full=False, **kw), now=now,
                  since=since, carry=carry, kernels=kernels, storages=N.STORAGES, cluster_nodes=N.CLUSTER_NODES)


def watch(lk):
    """(items, unknown, view, carry) of the watch, and the look's own unknowns after it"""
    its, unknown, view, carry = W.items(lk)
    return its, unknown + lk.unknown, view, carry


def codes(its, severity=None):
    return {i['code'] for i in its if severity is None or i['severity'] == severity}


def of(its, code):
    return [i for i in its if i['code'] == code]
