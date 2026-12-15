"""The shell PegaProx sends to OCFS2 nodes, as text: every shipped script, the installer and every
step script parse with bash -n and have nothing for shellcheck to say (skipped where there
is no shellcheck; CI has one), and the units are units systemd would take.

  * each script runs with set -euo pipefail and takes its root and its commands only from
    PEGAPROX_OCFS2_ROOT and PEGAPROX_OCFS2_PATH, which no unit sets
  * nothing is sourced or eval'd
  * the units order the boot as the domain needs it: the SAN unit before o2cb, the
    datastores after o2cb and before the guests and the gate, the gate before HA and the
    guests without requiring anything; o2cb requires the SAN unit, refuses a manual stop,
    starts its heartbeat only once the node is up for longer than the dead time (the SAN
    unit's deadtime wait before the start) and is up only once its regions heartbeat (its
    live check after the start)
  * the heartbeat watch runs after o2cb without needing it and keeps its directory, the fsck
    unit needs o2cb and is never stopped by hand, the trim runs from a nightly timer
  * a unit gives its script the time the script's own waits add up to, the slot guard of the
    SAN unit stays within 30 s, and a retry run has time for every unit it waits on

MK Nov 2026
"""
import os
import re
import shutil
import subprocess

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_state
from pegaprox.core import ocfs2_steps as T
from _ocfs2_scripts import PKG

SCRIPTS = [s for s, _p, m in F.BUNDLE_FILES if m == 0o755] + [F.INSTALLER]


def _shellcheck():
    return os.environ.get('SHELLCHECK') or shutil.which('shellcheck')


def _texts(tmp_path):
    out = {}
    for name in SCRIPTS:
        out[name] = os.path.join(PKG, name)
    for step, text in T.SCRIPTS.items():
        p = tmp_path / f'step-{step}.sh'
        p.write_text('#!/bin/bash\n' + text)
        out[f'step {step}'] = str(p)
    return out


def test_every_script_parses_with_bash(tmp_path):
    for name, path in _texts(tmp_path).items():
        out = subprocess.run(['bash', '-n', path], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, (name, out.stderr)


@pytest.mark.skipif(not _shellcheck(), reason='shellcheck is not installed')
def test_shellcheck_has_nothing_to_say(tmp_path):
    for name, path in _texts(tmp_path).items():
        out = subprocess.run([_shellcheck(), '-s', 'bash', path], capture_output=True, text=True, timeout=120)
        assert out.returncode == 0, (name, out.stdout)


def test_each_script_is_strict_and_takes_its_root_only_from_the_test_variables(tmp_path):
    for name, path in _texts(tmp_path).items():
        with open(path) as fh:
            text = fh.read()
        assert 'set -euo pipefail' in text, name
        assert 'ROOT=${PEGAPROX_OCFS2_ROOT:-}' in text, name
        assert 'PATH=${PEGAPROX_OCFS2_PATH:-/usr/sbin:/usr/bin:/sbin:/bin}' in text, name
        code = '\n'.join(ln for ln in text.splitlines() if not ln.lstrip().startswith('#'))
        assert not re.search(r'(^|[;&|\s])(source|eval|\.)\s', code), name
        assert 'PEGAPROX_' not in re.sub(r'PEGAPROX_OCFS2_(ROOT|PATH|WAIT)', '', code), name
    for src, _path, _mode in F.BUNDLE_FILES:
        with open(os.path.join(PKG, src)) as fh:
            assert 'PEGAPROX_' not in fh.read() or src in SCRIPTS, src


def _unit(name):
    with open(os.path.join(PKG, name)) as fh:
        out = {}
        for ln in fh.read().splitlines():
            if '=' in ln and not ln.startswith('#'):
                k, v = ln.split('=', 1)
                out.setdefault(k, []).append(v)
        return out


def test_the_units_order_the_boot_as_the_domain_needs_it():
    san = _unit('pegaprox-ocfs2-san.service')
    assert san['Before'] == ['o2cb.service'] and 'multipathd.service' in san['After'][0]
    assert san['ExecStart'] == ['/usr/lib/pegaprox/ocfs2-san'] and san['Type'] == ['oneshot']
    o2cb = _unit('o2cb.service.d-50-pegaprox.conf')
    # the heartbeat waits for the dead time after a boot before o2cb starts it
    assert o2cb == {'Requires': ['pegaprox-ocfs2-san.service'],
                    'After': ['pegaprox-ocfs2-san.service blk-availability.service'],
                    'RefuseManualStop': ['yes'], 'ExecStartPre': ['/usr/lib/pegaprox/ocfs2-san deadtime'],
                    'ExecStartPost': ['/usr/lib/pegaprox/ocfs2-san live'], 'TimeoutStartSec': ['435']}
    ds = _unit('pegaprox-ocfs2@.service')
    assert ds['Requires'] == ['o2cb.service'] and 'o2cb.service' in ds['After'][0].split()
    assert set(ds['Before'][0].split()) == {'pve-guests.service', 'pve-ha-lrm.service', 'pegaprox-ocfs2-gate.service'}
    assert ds['ExecStart'] == ['/usr/lib/pegaprox/ocfs2-mount start %i']
    assert ds['ExecStop'] == ['/usr/lib/pegaprox/ocfs2-mount stop %i']
    gate = _unit('pegaprox-ocfs2-gate.service')
    assert 'Requires' not in gate and 'BindsTo' not in gate and 'Requisite' not in gate
    assert {'pegaprox-ocfs2-san.service', 'o2cb.service'} <= set(gate['After'][0].split())
    assert set(gate['Before'][0].split()) == {'pve-ha-lrm.service', 'pve-guests.service'}
    # at shutdown lvm2's blk-availability runs blkdeactivate -u, which unmounts whatever it
    # finds: everything of the domain stops before it, the mounts after the guests
    for u in ('pegaprox-ocfs2-san.service', 'o2cb.service.d-50-pegaprox.conf', 'pegaprox-ocfs2@.service'):
        assert 'blk-availability.service' in _unit(u)['After'][0].split(), u
        assert 'blk-availability.service' not in ' '.join(_unit(u).get('Before') or ()), u
    timer = _unit('pegaprox-ocfs2-retry.timer')
    assert timer['OnBootSec'] == ['3min'] and timer['OnUnitInactiveSec'] == ['2min']
    assert _unit('ocfs2.service.d-50-pegaprox.conf') == {'ExecStop': ['', '/bin/true']}
    assert _unit('sysctl-90-pegaprox-ocfs2.conf') == {'kernel.panic_on_oops ': [' 1'], 'kernel.panic ': [' 30']}


def test_the_watch_the_check_and_the_trim_units_sit_where_they_belong():
    hb = _unit('pegaprox-ocfs2-hbwatch.service')
    assert hb['After'] == ['o2cb.service'] and not {'Requires', 'BindsTo', 'Requisite', 'PartOf'} & set(hb)
    assert hb['ExecStart'] == ['/usr/lib/pegaprox/ocfs2-hbwatch'] and hb['Restart'] == ['always']
    # the units step keeps a held o2cb drop-in in the same directory: a stop must not take it
    assert hb['RuntimeDirectory'] == ['pegaprox-ocfs2'] and hb['RuntimeDirectoryPreserve'] == ['yes']
    for k, v in (('NoNewPrivileges', 'yes'), ('ProtectSystem', 'strict'), ('ProtectHome', 'yes'),
                 ('PrivateTmp', 'yes'), ('MemoryMax', '64M'), ('TasksMax', '16')):
        assert hb[k] == [v], k
    assert 'ProtectKernelTunables' not in hb and hb['WantedBy'] == ['multi-user.target']
    fsck = _unit('pegaprox-ocfs2-fsck@.service')
    assert fsck['Requires'] == ['o2cb.service'] and fsck['After'] == ['o2cb.service']
    assert fsck['RefuseManualStop'] == ['yes'] and fsck['Type'] == ['oneshot'] and 'Restart' not in fsck
    assert fsck['TimeoutStartSec'] == ['infinity'] and fsck['TimeoutStopSec'] == ['1800']
    # a stop TERMs the wrapper alone; fsck.ocfs2 would take it as an interrupt and exit 1
    assert fsck['KillMode'] == ['mixed']
    assert fsck['ExecStart'] == ['/usr/lib/pegaprox/ocfs2-fsck %i'] and 'WantedBy' not in fsck
    trim = _unit('pegaprox-ocfs2-trim.service')
    assert trim['ExecStart'] == ['/usr/lib/pegaprox/ocfs2-trim'] and trim['Type'] == ['oneshot']
    assert trim['After'] == ['pegaprox-ocfs2-gate.service'] and trim['IOSchedulingClass'] == ['idle']
    assert trim['ConditionPathExists'] == ['/etc/pegaprox/ocfs2/domain.conf'] and 'WantedBy' not in trim
    timer = _unit('pegaprox-ocfs2-trim.timer')
    assert timer['OnCalendar'] == ['*-*-* 02:00:00'] and timer['RandomizedDelaySec'] == ['4h']
    assert timer['Persistent'] == ['false'] and timer['WantedBy'] == ['timers.target']


def _seconds(unit, key):
    (v,) = _unit(unit)[key]
    assert re.fullmatch(r'[0-9]+', v), (unit, key, v)
    return int(v)


def test_the_datastore_unit_gives_its_script_the_time_of_every_wait():
    with open(os.path.join(PKG, 'ocfs2-mount')) as fh:
        text = fh.read()
    start = text[text.index('do_start() {'):text.index('do_stop() {')]
    wait = int(re.search(r'^WAIT=([0-9]+)$', text, re.M).group(1))
    bounded = [int(n) for n in re.findall(r'_bounded ([0-9]+) ', start)]
    assert wait == 120 and sorted(bounded) == [15, 20, 120]
    # the map, the superblock, the mount and taking it back one after the other, and a little
    # for the rest
    assert _seconds('pegaprox-ocfs2@.service', 'TimeoutStartSec') >= wait + sum(bounded) + 15


def _consts(name, *keys):
    with open(os.path.join(PKG, name)) as fh:
        text = fh.read()
    return [int(re.search(rf'^{k}=([0-9]+)$', text, re.M).group(1)) for k in keys]


def test_the_san_unit_gives_its_script_the_time_of_every_wait():
    with open(os.path.join(PKG, 'ocfs2-san')) as fh:
        text = fh.read()
    wait, live, budget, luns, read, gap = _consts('ocfs2-san', 'WAIT', 'LIVE_WAIT', 'LOGIN_BUDGET', 'SLOT_LUNS',
                                                  'SLOT_READ', 'SLOT_GAP')
    bounded = [int(n) for n in re.findall(r'_bounded ([0-9]+) ', text)]
    # the session list, the logins (the last one may start just before the budget ends), the
    # region LUNs; the superblocks, read once more after the late logins, share SB_BUDGET and
    # get 5 s at the least for the second read
    assert sorted(bounded) == [15, 30]
    (sb,) = _consts('ocfs2-san', 'SB_BUDGET')
    assert sb == 60 and '_bounded_file "$SB_LEFT" mounted.ocfs2 -d' in text
    assert '[ "$SB_LEFT" -ge 5 ] || SB_LEFT=5' in text
    # a rescan inside the region wait takes from it what it is given, half its interval at the
    # most, and starts only while a whole interval is left: it never draws the wait out
    every, budget_r = _consts('ocfs2-san', 'RESCAN_EVERY', 'RESCAN_BUDGET')
    assert 'rescan $((SECONDS + RESCAN_EVERY / 2)) "${missing[@]}"' in text
    assert '[ $((deadline - SECONDS)) -ge "$RESCAN_EVERY" ]' in text and every <= wait
    # the rescan's two and the session list and login of the portals without a session
    assert re.findall(r'_bounded "\$left" ', text) == ['_bounded "$left" '] * 4 and budget_r <= 60
    slots = luns * 2 * read + gap
    assert slots <= 30
    # those portals take what the region wait left over, 5 s at the least
    assert 'spare=$((deadline - SECONDS))' in text and '[ "$spare" -ge 5 ] || spare=5' in text
    assert 'portal_logins $((SECONDS + spare)) "$PORTAL_TRIES"' in text
    assert _seconds('pegaprox-ocfs2-san.service', 'TimeoutStartSec') >= 15 + budget + 30 + wait + sb + 5 + slots + 5
    # the wait for the longest dead time PegaProx sets and its margin, o2cb.init with its
    # regions, then the live check
    margin, high = _consts('ocfs2-san', 'DEAD_MARGIN', 'THRESHOLD_MAX')
    assert high == ocfs2_state.THRESHOLD_MAX and margin == 15
    assert _seconds('o2cb.service.d-50-pegaprox.conf', 'TimeoutStartSec') >= (high - 1) * 2 + margin + live + 120


def test_a_retry_run_has_time_for_every_unit_it_waits_on():
    # the SAN unit once, o2cb with its live check, the rescan for the datastores whose LUN is
    # missing, then the datastore units side by side, the portals without a session, then the gate
    need = (_seconds('pegaprox-ocfs2-san.service', 'TimeoutStartSec')
            + _seconds('o2cb.service.d-50-pegaprox.conf', 'TimeoutStartSec')
            + _consts('ocfs2-san', 'RESCAN_BUDGET')[0]
            + _seconds('pegaprox-ocfs2@.service', 'TimeoutStartSec')
            + _consts('ocfs2-san', 'PORTAL_BUDGET')[0]
            + _seconds('pegaprox-ocfs2-gate.service', 'TimeoutStartSec'))
    assert _seconds('pegaprox-ocfs2-retry.service', 'TimeoutStartSec') > need


def test_systemd_takes_the_units_where_it_is_there(tmp_path):
    analyze = shutil.which('systemd-analyze')
    if not analyze:
        pytest.skip('no systemd-analyze')
    names = ['pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service', 'pegaprox-ocfs2-retry.service',
             'pegaprox-ocfs2-retry.timer', 'pegaprox-ocfs2-hbwatch.service', 'pegaprox-ocfs2-trim.service',
             'pegaprox-ocfs2-trim.timer']
    for n in names:
        shutil.copy(os.path.join(PKG, n), tmp_path / n)
    for t in ('pegaprox-ocfs2@', 'pegaprox-ocfs2-fsck@'):
        shutil.copy(os.path.join(PKG, f'{t}.service'), tmp_path / f'{t}ocfsdata.service')
    out = subprocess.run([analyze, 'verify', '--man=no'] + [str(tmp_path / n) for n in names]
                         + [str(tmp_path / 'pegaprox-ocfs2@ocfsdata.service'),
                            str(tmp_path / 'pegaprox-ocfs2-fsck@ocfsdata.service')],
                         capture_output=True, text=True, timeout=60,
                         env={'PATH': os.environ.get('PATH', '/usr/bin:/bin'), 'LANG': 'C', 'LC_ALL': 'C'})
    # the scripts and o2cb are not on this machine; what is said about the files themselves is
    bad = [ln for ln in (out.stdout + out.stderr).splitlines()
           if ln.strip() and not re.search(r'Command /usr/lib/pegaprox/ocfs2-[a-z]+ is not executable'
                                           r'|Unit [a-z0-9@.-]+ not found|Failed to create \S+/start', ln)]
    assert bad == [], bad
