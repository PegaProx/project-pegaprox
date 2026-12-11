"""A node in trouble is where the probe is needed most, and where its parts take longest.
The sections of one probe share one clock: none runs past BUDGET_MARGIN seconds before the
deadline of the whole call, a section starting late gets only what is left, and one with
less than SECTION_MIN left is skipped. Skipped is unknown for that part alone; the node stays
readable with everything read before - a hanging mount does not cost the paths and the
heartbeat. The newer and slower parts run last for that reason.

MK Dec 2026
"""
import os
import shlex
import time

import pytest

from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import NodeRoot, bodies, frame, stub

LATE = ('hbwatch', 'trim_state', 'dmstat', 'boot', 'mp_policy', 'mtu', 'locks', 'hb_labels', 'images', 'qemu',
        'jfence', 'vmlock')


def test_a_skipped_part_is_unknown_and_only_that_part():
    res = P.parse_probe(frame(bodies(1), full=False, rc={'locks': P.RC_SKIPPED, 'mtu': P.RC_SKIPPED}), node='node1')
    assert res['readable'] is True
    for s in ('locks', 'mtu'):
        assert res[s]['state'] == 'unknown' and 'no time left' in res[s]['error']
    assert res['locks']['volumes'] == {} and res['mtu']['dst'] == {}
    assert [s for s in P.HEALTH_SECTIONS if res[s]['state'] != 'ok'] == ['mtu', 'locks']


def test_every_script_stops_its_parts_ahead_of_its_own_deadline():
    for script, timeout in ((P.HEALTH_SCRIPT, P.HEALTH_TIMEOUT), (P.FULL_SCRIPT, P.FULL_TIMEOUT),
                            (P.DEEP_SCRIPT, P.DEEP_TIMEOUT)):
        lines = script.split('\n')
        assert f'PP_STOP={timeout - P.BUDGET_MARGIN}' in lines and f'PP_MIN={P.SECTION_MIN}' in lines
        # both are set before the first part runs
        first = next(k for k, ln in enumerate(lines) if ln.startswith('_sec '))
        assert lines.index(f'PP_STOP={timeout - P.BUDGET_MARGIN}') < first
    assert f"printf '~~e %s {P.RC_SKIPPED}\\n'" in P.HEALTH_SCRIPT


def test_the_newer_parts_run_after_the_ones_a_domain_cannot_do_without():
    names = list(P.HEALTH_SECTIONS)
    assert names[-len(LATE):] == list(LATE)
    for s in ('mounts', 'o2hb', 'configfs', 'multipath', 'blockdev', 'kmsg', 'units', 'pp_conf'):
        assert names.index(s) < names.index(LATE[0])


def test_the_scripts_stay_far_below_what_one_argument_may_hold():
    # NodeShell hands a script to `bash -c` as one argument; Linux takes 128 KiB per argument
    for script in (P.HEALTH_SCRIPT, P.FULL_SCRIPT, P.DEEP_SCRIPT):
        assert len(shlex.quote(script)) < 96 * 1024


def test_the_answer_limit_follows_the_new_parts():
    caps = {name: cap for name, _s, cap, _f in P._HEALTH_SECTIONS}
    assert set(LATE) <= set(caps)
    assert P.HEALTH_OUT_MAX == sum(caps.values()) + P._FRAME_SLACK


pytestmark_bash = pytest.mark.skipif(not os.path.exists('/bin/bash') and not os.path.exists('/usr/bin/bash'),
                                     reason='needs bash')


@pytestmark_bash
def test_a_hanging_mount_and_slow_late_parts_cost_only_the_late_parts(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    stub(node.bin, 'stat', 'exec sleep 30\n')
    stub(node.bin, 'modinfo', 'exec sleep 30\n')
    stop = 12
    script = node.rooted(P.HEALTH_SCRIPT).replace('_bnd check 8 ', '_bnd check 2 ') \
        .replace(f'PP_STOP={P.HEALTH_TIMEOUT - P.BUDGET_MARGIN}', f'PP_STOP={stop}')
    t0 = time.monotonic()
    out = node.run(script, timeout=120)
    took = time.monotonic() - t0
    res = P.parse_probe(out.stdout)
    assert out.returncode == 0 and res['readable'], res['error']
    # boot gets what was left of the budget and runs out of it; nothing after it starts
    assert took < stop + 4, took
    assert res['mounts']['state'] == 'ok' and res['mounts']['mounts'][0]['check'] == 'hanging'
    assert res['boot']['state'] == 'unknown' and 'in time' in res['boot']['error']
    for s in ('mp_policy', 'mtu', 'locks', 'hb_labels', 'images', 'qemu', 'jfence', 'vmlock'):
        assert res[s]['state'] == 'unknown' and 'no time left' in res[s]['error'], s
    early = [s for s in P.HEALTH_SECTIONS if s not in ('boot', 'mp_policy', 'mtu', 'locks', 'hb_labels', 'images',
                                                       'qemu', 'jfence', 'vmlock')]
    assert [s for s in early if res[s]['state'] != 'ok'] == []
    assert res['o2hb']['live_regions'] == [0, 1, 2] and res['hbwatch']['present'] is True


@pytestmark_bash
def test_a_part_that_hangs_from_the_start_takes_the_rest_but_not_the_answer(tmp_path):
    node = NodeRoot(tmp_path)
    node.probe_parts()
    stub(node.bin, 'iscsiadm', 'exec sleep 60\n')
    script = node.rooted(P.HEALTH_SCRIPT).replace(f'PP_STOP={P.HEALTH_TIMEOUT - P.BUDGET_MARGIN}', 'PP_STOP=6')
    t0 = time.monotonic()
    res = P.parse_probe(node.run(script, timeout=120).stdout)
    assert time.monotonic() - t0 < 6 + 4
    assert res['readable'] and res['iscsi']['state'] == 'unknown' and 'in time' in res['iscsi']['error']
    names = list(P.HEALTH_SECTIONS)
    after = names[names.index('iscsi') + 1:]
    assert all(res[s]['state'] == 'unknown' and 'no time left' in res[s]['error'] for s in after)
    assert all(res[s]['state'] == 'ok' for s in names[:names.index('iscsi')])
