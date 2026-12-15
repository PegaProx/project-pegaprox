"""The later probe parts run through a real bash and awk against a made-up node (NodeRoot
with probe_parts()): lock waits out of a locking_state, the MTU of every path with stub
`ip` and `ping`, the heartbeat watch file, the kernel lines of a dead region and of a thin
array, the node files of offline work.

The awk is POSIX only: a node with mawk runs it as it is. And the probe scripts stay clean
under shellcheck, the CI's version and the newer one alike.

MK Dec 2026
"""
import os
import re
import shutil
import subprocess
import time

import pytest

from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import DATA_UUID, PORTALS, NodeRoot, lock_name, lockstate_line, stub

pytestmark = pytest.mark.skipif(not os.path.exists('/bin/bash') and not os.path.exists('/usr/bin/bash'),
                                reason='needs bash')


@pytest.fixture
def node(tmp_path):
    n = NodeRoot(tmp_path)
    n.probe_parts()
    return n


def _probe(node, script=None):
    out = node.run(node.rooted(script or P.HEALTH_SCRIPT), timeout=120)
    assert out.returncode == 0, out.stderr
    res = P.parse_probe(out.stdout)
    assert res['readable'], res['error']
    return res


def _locking_state(node, uuid, lines):
    node.f(f'sys/kernel/debug/ocfs2/{uuid}/locking_state', '\n'.join(lines) + '\n')


# --- lock waits -------------------------------------------------------------------------------

def test_lock_waits_come_out_oldest_first_and_odd_lines_are_counted(node):
    now = int(time.time() * 10 ** 6)
    waits = [lockstate_line(lock_name('M', 0x100 + k), flags=0x42, level=3, requested=5,
                            wait_us=now - (k + 1) * 1_000_000) for k in range(12)]
    _locking_state(node, DATA_UUID, [
        lockstate_line(lock_name('S', 2), max_us=(10, 90000)),
        lockstate_line(lock_name('W', 0x100), version='0x3'),                     # another version
        '\t'.join(lockstate_line(lock_name('O', 0x100)).split('\t')[:60]),         # cut short
        lockstate_line(lock_name('D', 0x100), flags='zz'),                         # flags no hex
    ] + waits)
    v = _probe(node)['locks']['volumes'][DATA_UUID]
    assert v['lockres'] == 13 and v['odd'] == 3 and v['waiting'] == 12 and v['busy'] == 12 and v['cut'] is False
    assert len(v['waiters']) == P.LOCK_WAITERS_MAX
    assert [w['inode'] for w in v['waiters']] == [0x100 + k for k in range(11, 1, -1)]
    assert v['waiters'][0]['level'] == 'PR' and v['waiters'][0]['requested'] == 'EX' and v['waiters'][0]['type'] == 'inode'
    assert 12_000_000 <= v['waiters'][0]['age_us'] < 60_000_000 and v['waiters'][-1]['age_us'] >= 3_000_000
    assert v['slow'][0]['name'] == lock_name('S', 2) and v['slow'][0]['max_ex_us'] == 90000
    assert len(v['slow']) == P.LOCK_SLOW_MAX
    assert v['totals']['gets_pr'] == 13 * 12 and v['totals']['ns_ex'] == 13 * 900000
    assert v['bytes'] > 0


def test_the_byte_budget_is_shared_by_every_volume(node):
    uuids = ['E0000000000000000000000000000001', 'E0000000000000000000000000000002', 'E0000000000000000000000000000003']
    one = lockstate_line(lock_name('M', 0x200))
    for u in uuids:
        _locking_state(node, u, [one] * 4)
    os.unlink(os.path.join(node.root, f'sys/kernel/debug/ocfs2/{DATA_UUID}/locking_state'))
    # room for the four lines of the first volume and a bit of the second
    budget = 4 * (len(one) + 1) + 300
    script = node.rooted(P.HEALTH_SCRIPT).replace(f'left=$(({P.LOCKS_READ_MAX} - used))', f'left=$(({budget} - used))')
    assert script != node.rooted(P.HEALTH_SCRIPT)
    vols = _probe(node, script)['locks']['volumes']
    assert vols[uuids[0]]['cut'] is False and vols[uuids[0]]['lockres'] == 4
    assert vols[uuids[1]]['cut'] is True and vols[uuids[1]]['read'] is True and vols[uuids[1]]['lockres'] == 0
    assert vols[uuids[2]]['read'] is False and vols[uuids[2]]['lockres'] is None


def test_a_node_without_lock_statistics_or_debugfs_says_so(node):
    os.unlink(os.path.join(node.root, 'boot/config-7.0.14-26-pve'))
    assert _probe(node)['locks']['fs_stats'] is None
    node.f('boot/config-7.0.14-26-pve', '# CONFIG_OCFS2_FS_STATS is not set\n')
    assert _probe(node)['locks']['fs_stats'] is False
    shutil.rmtree(os.path.join(node.root, 'sys/kernel/debug/ocfs2'))
    lk = _probe(node)['locks']
    assert lk['state'] == 'ok' and lk['available'] is False and lk['volumes'] == {}


def test_the_dlm_of_each_volume(node):
    d = _probe(node)['locks']['dlm'][DATA_UUID]
    assert d['node'] == 1 and d['live_map'] == [1, 2, 3] and d['reco_state'] == 'INACTIVE' and d['lockres'] == 1520
    node.f('sys/kernel/debug/o2dlm/not-a-domain/dlm_state', 'Domain: x\n')
    assert list(_probe(node)['locks']['dlm']) == [DATA_UUID]


_GAWK_ONLY = re.compile(r'\b(strtonum|asorti?|gensub|systime|strftime|mktime|patsplit|and|or|xor|lshift|rshift|'
                        r'compl|isarray|typeof)\s*\(')


def _awk_programs(script):
    # MK Dec 2026 - an option's value never starts with "-", so each option is read one way only
    # and a run of them cannot send the match into backtracking
    return re.findall(r"awk(?: -[vF](?: *[^ '-][^ ']*)?)* '([^']*)'", script) + [P.LOCKSTATE_AWK]


def test_the_awk_programs_are_posix_and_take_no_interval_braces():
    programs = _awk_programs(P.FULL_SCRIPT)
    assert len(programs) >= 6 and any('hex(' in p for p in programs)
    for prog in programs:
        assert not _GAWK_ONLY.search(prog), prog[:80]
        # mawk before 20200717 reads {n,m} as the braces themselves
        assert not re.search(r'\{[0-9]+,?[0-9]*\}', prog), prog[:80]


# --- MTU --------------------------------------------------------------------------------------

def test_the_mtu_of_each_path_with_a_locked_route_and_a_smaller_port(node):
    stub(node.bin, 'ip', f"""\
        case "$*" in
          *"route get {PORTALS[1]}"*) printf '%s\\n' "{PORTALS[1]} dev vmbr0 src 192.0.2.11 uid 0 \\    cache mtu lock 1400" ;;
          *"route get 192.0.2.13"*) printf '%s\\n' "192.0.2.13 dev bad;dev src 192.0.2.11 uid 0" ;;
          *"route get"*) for last; do :; done; printf '%s\\n' "$last dev vmbr0 src 192.0.2.11 uid 0 \\    cache" ;;
          *) printf '%s\\n' '4: vmbr0    inet 192.0.2.11/24 brd 192.0.2.255 scope global vmbr0' ;;
        esac
    """)
    node.f('sys/class/net/vmbr0/mtu', '9000\n')
    node.f('sys/class/net/eno1/mtu', '9000\n')
    node.f('sys/class/net/eno1/lower_eno9/x', '')
    node.f('sys/class/net/eno9/mtu', '1500\n')
    node.f('sys/class/iscsi_connection/connection7:0/persistent_address', '192.0.2.5;reboot\n')
    m = _probe(node)['mtu']
    assert m['state'] == 'ok' and 'session7' not in m['conns']
    assert m['dst'][PORTALS[0]] == {'dev': 'vmbr0', 'mtu': 9000, 'route': None, 'lower': 1500, 'src': '192.0.2.11',
                                    'eff': 1500}
    assert m['dst'][PORTALS[1]]['route'] == 1400 and m['dst'][PORTALS[1]]['eff'] == 1400
    assert m['dst']['192.0.2.13'] is None and '192.0.2.13' not in m['ping']
    # the node's own o2net address is no destination
    assert '192.0.2.11' not in m['dst'] and m['o2net']['192.0.2.11'] is True
    assert m['ping'] == {PORTALS[0]: {'small': 0, 'large': 0}, PORTALS[1]: {'small': 0, 'large': 0},
                         '192.0.2.12': {'small': 0, 'large': 0}}


def test_a_full_size_frame_that_does_not_get_through(node):
    # the stub drops what is larger than 1500 towards node2, and refuses a large ping that may fragment
    stub(node.bin, 'ping', """\
        size=0; df=0; prev=
        for a; do
          [ "$prev" = -s ] && size=$a
          [ "$prev" = -M ] && [ "$a" = do ] && df=1
          prev=$a
        done
        last=$a
        [ "$size" -gt 56 ] && [ "$df" -eq 0 ] && exit 9
        [ "$last" = 192.0.2.12 ] && [ "$size" -gt 1472 ] && exit 1
        exit 0
    """)
    node.f('sys/class/net/vmbr0/mtu', '9000\n')
    node.f('sys/class/net/eno1/mtu', '9000\n')
    m = _probe(node)['mtu']
    assert m['dst']['192.0.2.12']['eff'] == 9000
    assert m['ping']['192.0.2.12'] == {'small': 0, 'large': 1}
    assert m['ping'][PORTALS[0]] == {'small': 0, 'large': 0}


def test_no_more_destinations_than_the_probe_tests(node):
    for k in range(P.MTU_DESTS_MAX + 6):
        node.f(f'sys/class/iscsi_connection/connection{100 + k}:0/persistent_address', f'10.0.{k // 250}.{k % 250 + 1}\n')
    m = _probe(node)['mtu']
    assert m['state'] == 'ok' and m['more'] is True and len(m['dst']) == P.MTU_DESTS_MAX
    assert len(m['conns']) == P.MTU_DESTS_MAX + 6 + 3


def test_without_ping_the_routes_are_still_read(node):
    os.unlink(os.path.join(node.bin, 'ping'))
    m = _probe(node)['mtu']
    assert m['ping_tool'] is False and m['ping'] == {} and m['dst'][PORTALS[0]]['eff'] == 1500


# --- heartbeat watch, kernel lines, node files ------------------------------------------------

def test_the_watch_file_is_read_and_one_too_large_is_unknown(node):
    w = _probe(node)['hbwatch']
    assert w['state'] == 'ok' and w['present'] is True and w['dead_ms'] == 120000 and len(w['regions']) == 3
    assert abs(w['clock'] - int(subprocess.run(['date', '+%s'], capture_output=True, text=True).stdout)) < 60
    node.f('run/pegaprox-ocfs2/hbwatch', 'hbwatch 1\n' + 'x' * 70000 + '\nend\n')
    assert _probe(node)['hbwatch']['state'] == 'unknown'
    os.unlink(os.path.join(node.root, 'run/pegaprox-ocfs2/hbwatch'))
    assert _probe(node)['hbwatch']['present'] is False


DEAD_REGION = ['2026-11-30T23:44:02,118020+01:00 (o2hb-A0000000,2213,0):o2hb_bio_end_io:276 ERROR: IO Error 10',
               '2026-11-30T23:44:02,118100+01:00 (o2hb-A0000000,2213,0):o2hb_do_disk_heartbeat:1186 ERROR: status = -5',
               '2026-11-30T23:44:04,120020+01:00 o2hb_bio_end_io: ERROR: IO Error 10']
COLLISION = ['2026-11-30T21:10:00,000000+01:00 (o2hb-A0000000,2213,1):o2hb_check_own_slot:590 ERROR: Another node is '
             'heartbeating on device (dm-7): expected(1:0x5f3a, 0x2c1b), ondisk(2:0x5f3b, 0x2c1b)',
             '2026-11-30T21:10:02,000000+01:00 (o2hb-A0000000,2213,1):o2hb_check_own_slot:590 ERROR: Heartbeat '
             'generation mismatch on device (dm-7): expected(1:0x5f3a, 0x2c1b), ondisk(1:0x5f3a, 0x2c1c)']
THIN = ['2026-11-30T21:20:00,000000+01:00 sd 7:0:0:1: Warning! Received an indication that the LUN reached a thin '
        'provisioning soft threshold.',
        '2026-11-30T21:30:00,000000+01:00 sd 7:0:0:1: [sdc] tag#12 Add. Sense: Space allocation failed write protect',
        '2026-11-30T21:30:00,000100+01:00 critical space allocation error, dev dm-7, sector 81920 op 0x1:(WRITE)',
        '2026-11-30T21:40:00,000000+01:00 sd 7:0:0:1: [sdm] tag#3 Add. Sense: Logical unit not supported',
        '2026-11-30T21:40:01,000000+01:00 sd 9:0:0:2: [sdq] tag#3 ASC=0x25 ASCQ=0x0',
        '2026-11-30T21:50:00,000000+01:00 eth0: link up']


def test_kernel_lines_of_a_dead_region_a_collision_and_a_thin_array_pass_the_filter(node):
    stub(node.bin, 'dmesg', "cat <<'EOF'\n" + '\n'.join(DEAD_REGION + COLLISION + THIN) + '\nEOF\n')
    k = _probe(node)['kmsg']
    c = k['counts']
    assert c['hb_io_error'] == 3 and c['hb_other_node'] == 2 and c['thin_soft_threshold'] == 1
    assert c['thin_space_exhausted'] == 2 and c['lun_lost_permanently'] == 2 and c['dm_io_error'] == 0
    assert c['o2hb'] == 0 and len(k['lines']) == 10
    assert P.kmsg_device(k['last']['lun_lost_permanently']) == 'sdq'
    assert P.kmsg_device(k['last']['thin_space_exhausted']) == 'dm-7'


SCHED = ('Sched Debug Version: v0.11, 7.0.6-2-pve #1\n'
         'ktime                                   : 14581123088.408520\n'
         'sched_clk                               : 14581106786.509848\n'
         'cpu_clk                                 : 14581106726.082044\n'
         'jiffies                                 : 18875784067\n')
HB_LINE = '(o2hb-1C14CAC7AC,87629,1):o2hb_do_disk_heartbeat:1172 ERROR: status = -5'
NOISE = 'seq_file: buggy .next function lockres_seq_next [ocfs2_dlm] did not update position index'


def test_kernel_line_times_are_put_right_by_the_clock_drift_and_debugfs_noise_is_dropped(node):
    # measured on a node up 168 days: dmesg dated its lines 16.36 s early
    node.f('sys/kernel/debug/sched/debug', SCHED)
    stub(node.bin, 'dmesg', "cat <<'EOF'\n" + f'2026-12-02T16:52:01,874247+01:00 {HB_LINE}\n'
                            f'2026-12-02T16:52:02,000000+01:00 {NOISE}\nEOF\n')
    k = _probe(node)['kmsg']
    assert k['clock_drift_s'] == 16.362
    assert k['lines'] == [f'2026-12-02T16:52:18,236247+01:00 {HB_LINE}']
    assert k['counts']['hb_io_error'] == 1


def test_without_the_scheduler_clocks_the_times_stay_as_dmesg_gave_them(node):
    stub(node.bin, 'dmesg', "cat <<'EOF'\n" + f'2026-12-02T16:52:01,874247+01:00 {HB_LINE}\nEOF\n')
    k = _probe(node)['kmsg']
    assert k['clock_drift_s'] is None
    assert k['lines'] == [f'2026-12-02T16:52:01,874247+01:00 {HB_LINE}']


def test_node_files_a_value_over_its_cap_is_unknown_and_a_file_too_large_spoils_the_part(node):
    node.f('etc/pegaprox/ocfs2/domain.conf', f'CLUSTER=x\nREGION_UUIDS={"A" * 32}\nHELD={"p," * 2100}\n')
    pp = _probe(node)['pp_conf']
    assert pp['files']['domain.conf']['REGION_UUIDS'] == 'A' * 32 and pp['files']['domain.conf']['HELD'] is None
    assert pp['results']['ocfsdata']['OFFLINE_ID'] == '00112233aabbccdd'
    node.f('etc/pegaprox/ocfs2/domain.conf', 'CLUSTER=x\n' + '# padding\n' * 4000)
    assert _probe(node)['pp_conf']['state'] == 'unknown'
    node.f('etc/pegaprox/ocfs2/domain.conf', ''.join(f'K{k}=v\n' for k in range(P.PP_KEYS_MAX + 1)))
    assert _probe(node)['pp_conf']['state'] == 'unknown'
    node.f('etc/pegaprox/ocfs2/domain.conf', ''.join(f'K{k}=v\n' for k in range(P.PP_KEYS_MAX)))
    assert len(_probe(node)['pp_conf']['files']['domain.conf']) == P.PP_KEYS_MAX


def test_fsck_units_and_trim_states_on_the_node(node):
    res = _probe(node)
    assert res['units']['fsck_units']['ocfsdata']['active'] == 'inactive' and res['units']['fsck_known'] is True
    assert res['trim_state']['states']['ocfsdata']['LAST_BY'] == 'node2'
    assert res['dmstat']['maps'] and res['dmstat']['boot_id']
    assert res['o2hb']['connected'] == [2, 3]
    os.unlink(os.path.join(node.root, 'sys/kernel/debug/o2net/connected_nodes'))
    assert _probe(node)['o2hb']['connected'] is None


# --- shellcheck -------------------------------------------------------------------------------

def _shellcheck():
    return os.environ.get('SHELLCHECK') or shutil.which('shellcheck')


@pytest.mark.skipif(not _shellcheck(), reason='shellcheck is not installed')
@pytest.mark.parametrize('name', ['HEALTH_SCRIPT', 'FULL_SCRIPT', 'DEEP_SCRIPT'])
def test_the_probe_scripts_pass_shellcheck(tmp_path, name):
    p = tmp_path / f'{name.lower()}.sh'
    p.write_text('#!/bin/bash\n' + getattr(P, name))
    out = subprocess.run([_shellcheck(), '-s', 'bash', str(p)], capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout
    assert subprocess.run(['bash', '-n', str(p)], capture_output=True, timeout=30).returncode == 0
