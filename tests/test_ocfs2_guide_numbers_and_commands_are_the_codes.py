"""Each number, path and command docs/ocfs2.md states, next to the code it comes from: a
constant that changes turns this red until the guide says the same.

MK Dec 2026
"""
import inspect
import os
import re

import pytest

from pegaprox.background import ocfs2_health
from pegaprox.core import (ocfs2_bundle, ocfs2_datapath, ocfs2_eval as E, ocfs2_files as F, ocfs2_flows as FL,
                           ocfs2_guest_timeouts as GT, ocfs2_jobs as J, ocfs2_kernels, ocfs2_kq as Q, ocfs2_maint,
                           ocfs2_offline, ocfs2_provision as P, ocfs2_regions, ocfs2_state as S, ocfs2_steps as T,
                           ocfs2_watch)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GIB = 1024 ** 3


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _guide():
    # line breaks of the prose are no part of what it says
    return ' '.join(_read('docs', 'ocfs2.md').split())


def _gib(n):
    return f'{n / GIB:.1f}'.rstrip('0').rstrip('.') + ' GiB'


def _unit_value(name, key):
    m = re.search(rf'^{key}=(.+)$', _read('packaging', 'ocfs2', name), re.M)
    assert m, (name, key)
    return m.group(1)


def _script_value(name, key):
    m = re.search(rf'^{key}=([0-9]+)$', _read('packaging', 'ocfs2', name), re.M)
    assert m, (name, key)
    return int(m.group(1))


def _minutes(n):
    return {1800: 'half an hour'}.get(n) or f'{n // 60} minutes'


def _en(key):
    src = _read('web', 'src', 'translations.js')
    en = src[src.index('\n            en: {'):]
    m = re.search(rf"\n {{16}}{key}: '((?:[^'\\]|\\.)*)'", en)
    assert m, key
    return m.group(1)


def expected():
    """(label, text the guide carries)."""
    out = [
        ('node count', f'{E.MIN_NODES} to {E.MAX_NODES} nodes'),
        ('o2net port', f'TCP port {E.O2NET_PORT}'),
        ('standard floor', f'threshold {E.THRESHOLD_FLOOR} ({E.dead_time(E.THRESHOLD_FLOOR)} s)'),
        ('fast floor', f'threshold {E.THRESHOLD_FAST_FLOOR} ({E.dead_time(E.THRESHOLD_FAST_FLOOR)} s)'),
        ('cap', f'threshold {E.THRESHOLD_CAP} ({E.dead_time(E.THRESHOLD_CAP)} s)'),
        ('dead time range', f'The dead time is {E.dead_time(E.THRESHOLD_FAST_FLOOR)} s to '
                            f'{E.dead_time(E.THRESHOLD_CAP)} s; the standard one is '
                            f'{E.dead_time(E.THRESHOLD_FLOOR)} s at least'),
        ('heartbeat interval', f'every {E.HB_INTERVAL_S} s'),
        ('dead time formula', f'(threshold - 1) x {E.HB_INTERVAL_S} s'),
        ('regions', f'1 to {S.REGIONS_MAX} regions'),
        ('node bundle', f"`PegaProx OCFS2 node bundle {F.bundle()['version']}`"),
        ('negotiation key', f'`crc32_le(number + {ocfs2_regions.O2HB_NUMBERS}, region name)`'),
        ('region targets', 'region target of ' + ', '.join(map(str, S.REGION_TARGETS[:-1]))
         + f' or {S.REGION_TARGETS[-1]}, default {S.REGION_TARGET_DEFAULT}'),
        ('pinned regions', f'while there are {ocfs2_regions.PIN_CUT} or fewer'),
        ('heartbeat luns', f'up to {FL.HB_MAX} heartbeat LUNs'),
        ('heartbeat lun size', f'{ocfs2_regions.HB_SIZE_MIN // 1024 ** 2} MiB at least'),
        ('slots', f'at most {S.SLOTS_MAX} slots'),
        ('slot spare', f'plus {FL.SLOTS_SPARE} spare'),
        ('plan nodes', f'up to {S.PLAN_NODES_MAX}'),
        ('journal', f'a journal of up to {FL.JOURNAL_BYTES // 1024 ** 2} MiB'),
        ('journal share', f'{100 // FL.JOURNAL_SHARE} % of the LUN'),
        ('allocator', f'the allocator wants {_gib(FL.ALLOC_RESERVE)} on top'),
        ('fill warn', f'From {E.FILL_WARN_PCT} %'),
        ('fill limit', f'fill limit ({S.FILL_LIMIT_MIN} to {S.FILL_LIMIT_MAX}, default {S.FILL_LIMIT_DEFAULT} %)'),
        ('fill hard', f'At {E.FILL_HARD_PCT} % it is critical'),
        ('discovered lock', f'locked at {E.FILL_HARD_PCT} %'),
        ('localalloc', f'min({E.LA_MAX_MB} MB, volume size / (4 x nodes))'),
        ('localalloc floor', f"kernel's own {E.LA_KERNEL_DEFAULT_MB} MB"),
        ('jobs kept', f'kept {S.JOB_KEEP_DAYS} days'),
        ('job lease', f'up to {J.LEASE // 60} minutes after its last renewal'),
        ('job states', ', '.join(f'`{s}`' for s in S.JOB_STATES[:-1]) + f' or `{S.JOB_STATES[-1]}`'),
        ('o2net idle', f'o2net idle timeout of {F.IDLE_TIMEOUT_MS // 1000} s'),
        ('o2cb defaults', f'idle {F.IDLE_TIMEOUT_MS} ms, keepalive and reconnect {F.KEEPALIVE_DELAY_MS} ms'),
        ('typed', f'last {FL.TYPE_LAST} characters'),
        ('pve floor', 'Proxmox VE 9.0 or later'),
        ('dio quiet', f'younger than {E.DIO_QUIET_S // 3600} hours'),
        ('ha recovery', f'about {E.HA_RECOVERY_S} s after it went'),
        ('recovery margin', f'about {E.RECOVERY_MARGIN_S} s past the dead time'),
        ('apd queue', f'in less than {ocfs2_datapath.APD_QUEUE_MIN_S} s'),
        ('trim overdue', 'more than three days'),
        ('status interval', f'every {ocfs2_health.INTERVAL // 60} minutes'),
        ('heartbeat slow', 'a quarter of the dead time'),
        ('heartbeat hung', 'half the dead time or more'),
        ('lock waits', f'{ocfs2_watch.LOCK_WAIT_WARN_MS // 1000} s warns, {ocfs2_watch.LOCK_WAIT_CRIT_MS // 1000} s'
                       f' is critical'),
        ('maintenance others', f'{ocfs2_maint.MIN_OTHERS} other members healthy'),
        ('fsck wait', f'waits up to {ocfs2_offline.FSCK_JOB_WAIT_S // 60} minutes'),
        ('recover max', f'at most {ocfs2_datapath.RECOVER_MAX} VMs'),
        ('bundle journal', f'both within the {dict((n, t) for n, t, _c, _f in ocfs2_bundle.SECTIONS)["journal"]} s of '
                           f'the section: the newest {ocfs2_bundle.JOURNAL_NEW} lines the units log themselves, with '
                           f'the failure records systemd keeps of them ({ocfs2_bundle.JOURNAL_NEW_S} s), then the first '
                           f'{ocfs2_bundle.JOURNAL_BOOT} lines of the boot, with the start and stop lines systemd logs '
                           f'of each unit ({ocfs2_bundle.JOURNAL_BOOT_S} s)'),
        ('recover stop wait', f'read until it reads stopped or the {ocfs2_datapath.STOP_WAIT} s of the stop are up'),
        ('bundle journal names', f'the units systemd has loaded ({ocfs2_bundle.JOURNAL_NAMES_S} s)'),
        ('bundle kept', f'kept one hour on the instance that made it, {ocfs2_bundle.KEEP_PER_CLUSTER} per cluster, '
                        f'at most {ocfs2_bundle.PER_HOUR} per hour per cluster, and up to '
                        f'{ocfs2_bundle.GZ_MAX // 1024 ** 2} MiB'),
        ('guest floor', f'max({GT.FLOOR_S} s, dead time + path budget + {GT.MARGIN_S} s margin)'),
        ('guest cap', 'capped at one hour'),
        ('guest defaults', f'after {GT.LINUX_DEFAULT_S} s and Windows after {GT.WINDOWS_DEFAULT_S} s'),
        ('guest call', f'at most {GT.GUESTS_MAX} guests per call'),
        ('udev rule', GT.RULE_FILE),
        ('provisioned read', f'in the status look, at most every {P.EVERY_S // 60} minutes'),
        ('provisioned kept', f'after {P.KEEP_S // 60} minutes without a good read'),
        ('provisioned rows', f'the most space, {P.ROWS_MAX} at most'),
        ('overcommit range', f'(`overcommit_warn`, {S.OVERCOMMIT_WARN_MIN} to {S.OVERCOMMIT_WARN_MAX} %, off by default)'),
        ('overcommit limits', f'An overcommit warning of {S.OVERCOMMIT_WARN_MIN} to {S.OVERCOMMIT_WARN_MAX} %, off by '
                              f'default; the provisioned space is read at most every {P.EVERY_S // 60} minutes'),
    ]
    out += [(f'switch {s}', f'`{s}`') for s in S.SWITCHES]
    out += [(f'package {p}', p) for p in E.REQUIRED_PACKAGES]
    out += [(f'node file {p}', f'`{p}`') for p in sorted(F.ALLOWED)]
    # what a teardown takes along, and what it leaves
    out += [(f'node state {p}', f'`{p}`') for p in T.STATE_FILES + T.KEPT_RECORDS]
    out.append(('fstab', ','.join(F.FSTAB_OPTIONS).replace('{la}', '<mb>')))
    steps = _read('pegaprox', 'core', 'ocfs2_steps.py')
    mkfs = re.search(r'mkfs\.ocfs2 (-b 4K -C 1M -T vmstore -J block64) -N "\$\{DOC\[SLOTS\]\}"', steps)
    assert mkfs
    out.append(('mkfs', f'mkfs.ocfs2 {mkfs.group(1)} -N <slots>'))
    for line in _read('packaging', 'ocfs2', 'sysctl-90-pegaprox-ocfs2.conf').splitlines():
        if line and not line.startswith('#'):
            out.append((f'sysctl {line}', f'`{line}`'))
    boot, every = _unit_value('pegaprox-ocfs2-retry.timer', 'OnBootSec'), \
        _unit_value('pegaprox-ocfs2-retry.timer', 'OnUnitInactiveSec')
    assert boot.endswith('min') and every.endswith('min')
    # OnUnitInactiveSec counts from the end of a run, not from its start
    out.append(('retry boot', f'fires {boot[:-3]} minutes after boot and then {every[:-3]} minutes after the end of '
                              f'each run'))
    out.append(('retry wait', f"takes the SAN unit's {_script_value('ocfs2-san', 'WAIT')} s itself, so the runs start "
                              f"about every {int(every[:-3]) + _script_value('ocfs2-san', 'WAIT') // 60} minutes"))
    out.append(('retry slow', f'every {_minutes(_script_value("ocfs2-retry", "SLOW_EVERY"))} once the node is up for '
                              f'{_minutes(_script_value("ocfs2-retry", "SLOW_AFTER"))}'))
    out.append(('san wait', f'waits up to {_script_value("ocfs2-san", "WAIT")} s for every region LUN'))
    every_scan = _script_value('ocfs2-san', 'RESCAN_EVERY')
    out.append(('san rescan', f'{_script_value("ocfs2-san", "RESCAN_AFTER")} s into the wait and then every '
                              f'{every_scan} s while {every_scan} s are left'))
    cal = _unit_value('pegaprox-ocfs2-trim.timer', 'OnCalendar')
    spread = _unit_value('pegaprox-ocfs2-trim.timer', 'RandomizedDelaySec')
    start = int(re.search(r'([0-9]{2}):00:00$', cal).group(1))
    assert spread.endswith('h')
    out.append(('trim window', f'from {start:02d}:00 to {start + int(spread[:-1]):02d}:00'))
    out.append(('trim fresh', f'within {_script_value("ocfs2-trim", "FRESH") // 3600} hours'))
    # what a domain of n nodes planned for p gets, and the LUN it needs
    for n, p in ((3, 3), (4, 4), (8, 8), (4, 16), (4, 24), (4, S.PLAN_NODES_MAX)):
        slots = FL.slots_for(n, p)
        out.append((f'slots {n}/{p}', f'| {n} | {p} | {slots} | {_gib(slots * FL.JOURNAL_BYTES)} | '
                                      f'{_gib(FL.min_size(slots))} |'))
    for r in range(1, 8):
        out.append((f'tolerance {r}', f'| {r} | {E.tolerance(r)} |'))
    # the worked example of the dead time
    budget = 15 + 5 + 6 * 5
    out.append(('example', f'give 15 + 5 + 30 = {budget} s. Standard is threshold {E.threshold_for(budget)} '
                           f'({E.dead_time(E.threshold_for(budget))} s); fast is threshold '
                           f"{E.threshold_for(budget, 'fast')} ({E.dead_time(E.threshold_for(budget, 'fast'))} s)"))
    for key in ('ocfs2SnapInternalHint', 'ocfs2SnapChainHint'):
        for num in re.findall(r'[0-9]+(?:\.[0-9]+)? (?:s|GiB)\b', _en(key)):
            out.append((f'{key} {num}', num))
    out += _kernel_check(steps)
    return [x for x in out if x[1]]


_WORDS = {5: 'five', 6: 'six', 7: 'seven', 8: 'eight', 9: 'nine'}


def _kernel_check(steps):
    """What the kernel check section says of the job, its node scripts and the panel."""
    guarded = [g.replace('_', ' ') for g in Q.GUARDED]
    out = [
        ('kq support note', Q.SUPPORT_NOTE),
        ('kq soak', f'sets the soak, {Q.SOAK_DEFAULT} minutes by default, {Q.SOAK_MIN} to {Q.SOAK_MAX}'),
        ('kq evacuation', f'the job waits up to {Q.EVACUATION_WAIT // 3600} hours until none runs there'),
        ('kq others', f'the check needs {ocfs2_maint.MIN_OTHERS} other healthy members'),
        ('kq reboot', f'waits up to {Q.REBOOT_WAIT // 60} minutes for it and reads the kernel it runs'),
        ('kq not back', f'After {Q.REBOOT_WAIT // 60} minutes the job ends failed'),
        ('kq not back job', f'did not come back within {Q.REBOOT_WAIT // 60} minutes'),
        ('kq settle', f'waits up to {Q.SETTLE_WAIT // 60} minutes for o2cb and every datastore'),
        ('kq soak look', f'Every {Q.SOAK_EVERY // 60} minutes PegaProx reads the domain'),
        ('kq soak blind', f'cannot be read for {Q.SOAK_BLIND_FOR // 60} minutes'),
        ('kq pingpong', f'{Q.PINGPONG_TURNS} turns of {Q.PINGPONG_COUNT} creates and renames from each side'),
        ('kq guarded', ', '.join(guarded[:-1]) + f' or {guarded[-1]} kernel'),
        ('kq choices', f'`kernel_check` (`{S.KQ_CHOICES[0]}` or `{S.KQ_CHOICES[1]}`)'),
        ('kq after window', f'It starts on its own only within {Q.AFTER_WINDOW // 3600} hours of the setup'),
        ('kq after window status', f'more than {Q.AFTER_WINDOW // 3600} hours after the setup'),
        ('kq way out', '"Advanced options"'),
    ]
    kq = steps[steps.index("_KQ = r'''"):]
    kq = kq[:kq.index("\n'''\n")]
    write = re.search(r'dd if=/dev/urandom of="\$F" bs=1M count=([0-9]+) ', kq)
    size = re.search(r'fallocate -l ([0-9]+)M -- "\$F"', kq)
    hole = re.search(r'--punch-hole --keep-size --offset [0-9]+ --length ([0-9]+) ', kq)
    assert write and size and hole
    out.append(('kq write', f'{write.group(1)} MiB written on the node'))
    out.append(('kq punch', f'a hole of {int(hole.group(1)) // 1024 ** 2} MiB punched into a file of '
                            f'{size.group(1)} MiB'))
    # the scratch directory: the datastore's mountpoint, .pegaprox, one directory per job
    assert 'MP=/mnt/pve/$ID' in kq and 'TOP=$ROOT$MP/.pegaprox' in kq and 'DIR=$TOP/kq-${DOC[JOB]}' in kq
    out.append(('kq scratch', '`/mnt/pve/<storeid>/.pegaprox/kq-<job>/`'))
    files = dict(re.findall(r'^(PIN|NEXTPIN|UUIDS|GRUBPIN)=\$ROOT(/\S+)$', steps, re.M))
    assert len(files) == 4
    out += [(f'kq file {k}', f'`{v}`') for k, v in sorted(files.items())]
    stop = re.search(r'^STOPPABLE=\$ROOT(/\S+)$', steps, re.M)
    assert stop
    out.append(('o2cb stop drop-in', f'`{stop.group(1)}`'))
    for key in ('ocfs2KqCheckThis', 'ocfs2KqAfter', 'ocfs2KqLater', 'ocfs2StepKernel', 'ocfs2Kernels', 'ocfs2KqClear'):
        out.append((f'label {key}', f'**{_en(key)}**'))
    out.append(('label ocfs2KqPinnedBecause',
                '"' + _en('ocfs2KqPinnedBecause').replace('{kernel}', 'X').replace('{failed}', 'Y') + '"'))
    wizard = re.search(r"const CR_OC_WIZARD = \[([^\]]*)\];", _read('web', 'src', 'cr_ocfs2.js'))
    assert wizard
    count = len(re.findall(r"'[a-z]+'", wizard.group(1)))
    out.append(('wizard steps', f'has {_WORDS[count]} steps'))
    return out


EXPECTED = expected()


@pytest.mark.parametrize('label,text', EXPECTED, ids=[x[0] for x in EXPECTED])
def test_the_guide_says_what_the_code_does(label, text):
    assert text in _guide(), (label, text)


def test_the_constants_the_guide_says_in_words():
    # these sentences carry a number in words; a change here means rewriting them
    assert ocfs2_datapath.TRIM_OVERDUE_S == 3 * 24 * 3600
    assert ocfs2_watch.HB_SLOW_PCT == 25 and ocfs2_watch.HB_HUNG_PCT == 50
    assert ocfs2_bundle.TTL == 3600 and GT.RECOMMENDED_MAX == 3600
    # Proxmox VE 9.0 is the floor the preflight compares with
    assert re.search(r'elif v < \(9, 0, 0\):', _read('pegaprox', 'core', 'ocfs2_eval.py'))


def _kq_section():
    guide = _read('docs', 'ocfs2.md')
    part = guide[guide.index('\n## Kernel checks\n'):]
    return part[:part.index('\n## ', 1)]


def test_the_checks_are_listed_in_the_order_the_job_runs_them():
    listed = re.findall(r'^   - `([a-z0-9_]+)`:', _kq_section(), re.M)
    ran = re.findall(r"self\.mark\('([a-z0-9_]+)', True", inspect.getsource(Q._Qualify.checks_run))
    # the soak is its own step after them
    assert Q.CHECKS[-1] == 'soak'
    assert ran == list(Q.CHECKS[:-1])
    assert listed == ran


def test_the_soak_names_every_code_that_ends_it():
    sec = _kq_section()
    soak = sec[sec.index('6. **Soak.**'):sec.index('7. **Passed.**')]
    assert set(re.findall(r'`([a-z0-9_]+)`', soak)) == set(Q.SOAK_CODES)


def test_every_op_is_listed_in_the_api_section():
    guide = _read('docs', 'ocfs2.md')
    m = re.search(r'<!-- ops -->\n(.*?)\n<!-- /ops -->', guide, re.S)
    assert m
    assert re.findall(r'`([a-z0-9-]+)`', m.group(1)) == list(FL.ops())


def test_the_kernel_row_is_the_list_pegaprox_ships():
    guide = _read('docs', 'ocfs2.md')
    matrix = re.search(r'<!-- tested-matrix -->\n(.*?)\n<!-- /tested-matrix -->', guide, re.S).group(1)
    row = next(ln for ln in matrix.splitlines() if ln.startswith('| Kernel |'))
    if not ocfs2_kernels.SHIPPED:
        assert 'PegaProx ships no tested kernel in this version' in row
        assert 'PegaProx ships no tested kernel in this version' in guide.replace('\n', ' ')
    for e in ocfs2_kernels.SHIPPED:
        assert e['release'] in row
        assert 'ships no tested kernel' not in row


def test_the_kernels_the_lab_ran_are_named_without_calling_any_tested():
    # the known issue of growing images was seen on these in the lab; that names them as run,
    # never as tested, and SHIPPED stays as it is
    matrix = re.search(r'<!-- tested-matrix -->\n(.*?)\n<!-- /tested-matrix -->', _read('docs', 'ocfs2.md'), re.S).group(1)
    row = next(ln for ln in matrix.splitlines() if ln.startswith('| Kernel |'))
    for issue in ocfs2_kernels.ISSUES:
        for rel in issue['seen']:
            assert rel.replace('-pve', '') in row, rel
    assert 'tested' not in row.split('|')[3].replace('ships no tested kernel', '')


def test_what_the_lab_ran_is_no_longer_listed_as_not_run():
    guide = _guide()
    not_run = guide[guide.index('**Not run in the lab yet**'):guide.index('## How it works')]
    for ran in ('subcluster disks', 'image lengths', 'region jobs', 'slot jobs', 'timeout check', 'fast clone',
                'daily trim', 'heartbeat watch', 'lock explanation'):
        assert ran not in not_run, ran
    for said in ('Subcluster disks made by PegaProx have not run in the lab yet', 'The explanation has not run in the lab',
                 'set\nhas not run there yet', '(not tested in the lab)', 'Node scripts 5 through'):
        assert said not in guide, said
    assert 'Subcluster disks made by PegaProx ran in the lab on 06.12.2026' in guide


def test_the_modes_of_a_disk_pegaprox_makes_are_the_ones_the_guide_names():
    script = T.script('subdisk')
    assert 'chmod 0640 -- "$TMP"' in script and 'mkdir -m 0740 -- "$DIR"' in script
    assert '0640 for the image, and 0740 for a VM folder it has to make' in _guide()


def test_a_number_that_moves_turns_this_red(monkeypatch):
    monkeypatch.setattr(E, 'MAX_NODES', E.MAX_NODES + 1)
    assert dict(expected())['node count'] not in _guide()
