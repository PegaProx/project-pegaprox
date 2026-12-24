"""The Ceph and XCP-ng name checks end with \\Z, not $.

`$` also matches before one trailing newline, so `rbd\\n` passed a pool check and went on
into a shell command as two lines. Nothing could follow the newline that ran anything (the
next line was the rest of PegaProx's own command), but a check that says "only these
characters" has to mean it. MK Dec 2026
"""
import inspect
import re

import pegaprox.api.ceph as ceph
import pegaprox.core.xcpng as xcpng


def test_the_ceph_name_patterns_refuse_a_trailing_newline():
    for rx, good in ((ceph._POOL_RE, 'rbd'), (ceph._IMAGE_RE, 'vm-100-disk-0'), (ceph._SCHED_RE, '5m')):
        assert rx.match(good) and not rx.match(good + '\n'), rx.pattern


def test_no_anchored_check_in_ceph_or_xcpng_ends_with_a_dollar():
    for mod in (ceph, xcpng):
        loose = re.findall(r"re\.(?:match|compile)\(r'\^[^']*\$'", inspect.getsource(mod))
        assert not loose, (mod.__name__, loose)
