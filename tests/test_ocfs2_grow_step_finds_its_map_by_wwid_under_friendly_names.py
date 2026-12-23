"""The grow step (pegaprox/core/ocfs2_steps.py, step 'grow') through a real bash on a made-up
node, and its answer read strictly.

The step finds the map of a datastore's LUN by its WWID in multipathd's own list, whatever
name the map carries: user_friendly_names gives mpatha and the like, and code that took the
map name for the WWID would rescan or resize the wrong map. The name is held against the dm
node the by-id link leads to. A rescan touches only the sysfs of that map's paths and refuses
a path that is no SCSI disk; a resize goes to multipathd for that name only. tunefs.ocfs2 gets
exactly the block count it is sent, its stdin from /dev/null, and only after the map size, the
paths, the mount, the volume and a running tunefs were checked once more in the same script.

MK Dec 2026
"""
import calendar
import os
import time

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import DATA, DATA_UUID, PATHS, SIZES, dm_of
from _ocfs2_scripts import STOREID, ScriptNode

GIB = 1024 ** 3
MP = f'/mnt/pve/{STOREID}'


class GrowNode(ScriptNode):
    """node1 with multipathd, df, dmesg, pgrep, tunefs.ocfs2 and debugfs.ocfs2 as stubs over
    small state files: mpname-<wwid> (the map's name), path-<dev> ("<dm_state> <checker>"),
    df, dmesg, tunefs-running, tunefs-rc, clusters."""

    def __init__(self, base, friendly=None):
        super().__init__(base)
        self.dm = dm_of(self.i, DATA)
        self.f(f'sys/block/{self.dm}/dm/name', (friendly or DATA) + '\n')
        if friendly:
            with open(os.path.join(self.state, f'mpname-{DATA}'), 'w') as fh:
                fh.write(friendly + '\n')
        for p in PATHS[DATA]:
            self.f(f'sys/block/{p}/size', f'{SIZES[DATA] // 512}\n')
            self.f(f'sys/block/{p}/device/rescan', '')
        st, root = self.state, self.root
        self.rec('multipathd', f'''\
            name_of() {{ if [ -f "{st}/mpname-$1" ]; then cat "{st}/mpname-$1"; else echo "$1"; fi; }}
            case "$*" in
              "show maps raw format %n %w")
                for w in {DATA} 3600140500000000000000000000d0002; do echo "$(name_of $w) $w"; done ;;
              "show paths raw format %m %d %t %T")
                n=$(name_of {DATA})
                for p in {' '.join(PATHS[DATA])}; do
                  s="active ready"; [ ! -f "{st}/path-$p" ] || s=$(cat "{st}/path-$p")
                  echo "$n $p $s"
                done
                echo "3600140500000000000000000000d0002 sdd active ready" ;;
              "resize map "*)
                b=$(cat "{root}/sys/block/{PATHS[DATA][0]}/size")
                echo "$b" > "{root}/sys/block/{self.dm}/size"
                echo ok ;;
              *) exit 1 ;;
            esac
        ''')
        self.rec('df', f'''\
            echo "1B-blocks Used"
            if [ -f "{st}/df" ]; then cat "{st}/df"; else echo "$(( $(cat "{root}/sys/block/{self.dm}/size") * 512 )) 14600372224"; fi
        ''')
        self.rec('dmesg', f'[ ! -f "{st}/dmesg" ] || cat "{st}/dmesg"\n')
        self.rec('pgrep', f'[ -e "{st}/tunefs-running" ]\n')
        self.rec('tunefs.ocfs2', f'''\
            rc=0; [ ! -f "{st}/tunefs-rc" ] || rc=$(cat "{st}/tunefs-rc")
            echo "tunefs.ocfs2 1.8.8"
            exit "$rc"
        ''')
        self.rec('debugfs.ocfs2', f'''\
            if [ "$2" = "stat //global_bitmap" ]; then
              c=102400; [ ! -f "{st}/clusters" ] || c=$(cat "{st}/clusters")
              echo "	Bitmap Total: $c Used: 14000 Free: $((c - 14000))"
            fi
        ''')

    def set(self, name, text):
        with open(os.path.join(self.state, name), 'w') as fh:
            fh.write(text + '\n')

    def path_size(self, dev, size):
        self.f(f'sys/block/{dev}/size', f'{size // 512}\n')

    def map_size(self, size):
        self.f(f'sys/block/{self.dm}/size', f'{size // 512}\n')


@pytest.fixture
def node(tmp_path):
    return GrowNode(os.path.realpath(tmp_path))


@pytest.fixture
def friendly(tmp_path):
    return GrowNode(os.path.realpath(tmp_path), friendly='mpatha')


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_measure_tells_every_fact_once(node):
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=0))
    assert res['ok'], res
    assert res['map'] == {'name': DATA, 'dm': node.dm, 'bytes': SIZES[DATA]}
    assert [p['dev'] for p in res['paths']] == list(PATHS[DATA])
    assert all(p['dm_state'] == 'active' and p['checker'] == 'ready' for p in res['paths'])
    assert res['mount'] == 'rw' and res['fs'] == DATA_UUID and res['recovery'] == []
    assert res['df'] == {'size': SIZES[DATA], 'used': 14600372224}
    assert res['tunefs_running'] is False and res['kmsg'] == 0 and res['kernel']


FS_STATE = f'sys/kernel/debug/ocfs2/{DATA_UUID}/fs_state'
NO_RECOVERY = 'Recovery => Pid: -1  Nodes: None'


@pytest.mark.parametrize('edit', [
    lambda t: '\n'.join(ln for ln in t.split('\n') if 'Recovery =>' not in ln),
    lambda t: t.replace(NO_RECOVERY, 'Recovery => Pid: 812  Slots: 3'),
    lambda t: t.replace(NO_RECOVERY, 'Recovery => Pid: 812  Nodes:'),
], ids=['no-recovery-line', 'another-shape', 'no-nodes'])
def test_a_recovery_line_that_is_not_read_is_unknown_not_none(node, edit):
    # the grow plan refuses an unknown recovery; one read as none let tunefs.ocfs2 -S through
    node.f(FS_STATE, edit(node.read(FS_STATE)))
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=0))
    assert res['ok'] and res['fs'] == DATA_UUID, res
    assert res['recovery'] is None


def test_the_kernels_none_and_the_nodes_it_recovers_are_read(node):
    assert NO_RECOVERY in node.read(FS_STATE)
    assert _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=0))['recovery'] == []
    node.f(FS_STATE, node.read(FS_STATE).replace(NO_RECOVERY, 'Recovery => Pid: 812  Nodes: 2 3'))
    assert _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=0))['recovery'] == [2, 3]


def test_a_friendly_map_name_is_looked_up_by_the_wwid(friendly):
    res = _run(friendly, T.grow_measure(DATA, STOREID, DATA_UUID))
    assert res['ok'] and res['map']['name'] == 'mpatha', res
    for dev in PATHS[DATA]:
        friendly.path_size(dev, 150 * GIB)
    res = _run(friendly, T.grow_resize(DATA, STOREID, DATA_UUID))
    assert res['ok'] and res['resized'] == 150 * GIB, res
    # the resize named the map as multipathd knows it, never the WWID
    assert friendly.called('multipathd')[-1] != f'resize map {DATA}'
    assert 'resize map mpatha' in friendly.called('multipathd')


def test_a_map_name_that_is_another_dm_node_is_refused(friendly):
    friendly.f(f'sys/block/{friendly.dm}/dm/name', 'mpathb\n')
    res = _run(friendly, T.grow_measure(DATA, STOREID, DATA_UUID))
    assert not res['ok'] and 'is not' in res['error'], res


def test_rescan_writes_only_the_sysfs_of_its_own_paths(node):
    res = _run(node, T.grow_rescan(DATA, STOREID, DATA_UUID, 2))
    assert res['ok'] and set(res['rescanned']) == set(PATHS[DATA]), res
    for p in PATHS[DATA]:
        assert node.read(f'sys/block/{p}/device/rescan').strip() == '1'
    # the paths of other LUNs are not touched, no session is rescanned
    assert node.called('iscsiadm') == []
    assert not os.path.exists(node.path('sys/block/sdd/device/rescan')) or \
        node.read('sys/block/sdd/device/rescan').strip() == ''


def test_rescan_refuses_a_path_that_is_no_scsi_disk(node):
    # an NVMe path under the same map name
    node.rec('multipathd', f'''\
        case "$*" in
          "show maps raw format %n %w") echo "{DATA} {DATA}" ;;
          "show paths raw format %m %d %t %T") echo "{DATA} nvme0n1 active ready"; echo "{DATA} sdc active ready" ;;
        esac
    ''')
    res = _run(node, T.grow_rescan(DATA, STOREID, DATA_UUID, 2))
    assert not res['ok'] and res['status'] == 'refused' and 'SCSI' in res['error'], res


@pytest.mark.parametrize('setup,why', [
    (lambda n: n.set('path-sdm', 'failed faulty'), 'not every path'),
    (lambda n: n.path_size('sdm', 140 * GIB), 'do not agree'),
])
def test_resize_refuses_unless_every_path_is_ready_larger_and_agreed(node, setup, why):
    node.path_size('sdc', 150 * GIB)
    node.path_size('sdm', 150 * GIB)
    setup(node)
    res = _run(node, T.grow_resize(DATA, STOREID, DATA_UUID))
    assert not res['ok'] and why in res['error'], res
    assert not [c for c in node.called('multipathd') if c.startswith('resize')]


def test_resize_refuses_paths_no_larger_than_the_map(node):
    res = _run(node, T.grow_resize(DATA, STOREID, DATA_UUID))
    assert not res['ok'] and 'not larger' in res['error'], res


def _tunefs_ready(node, size=150 * GIB):
    node.map_size(size)
    for p in PATHS[DATA]:
        node.path_size(p, size)


def test_tunefs_gets_the_block_count_and_reads_no_answer(node):
    _tunefs_ready(node)
    node.set('clusters', str(150 * 1024))
    blocks = 150 * GIB // 4096
    res = _run(node, T.grow_tunefs(DATA, STOREID, DATA_UUID, blocks, 300))
    assert res['ok'] and res['clusters'] == 150 * 1024, res
    assert node.called('tunefs.ocfs2') == [f'-S /dev/disk/by-id/dm-uuid-mpath-{DATA} {blocks}']
    assert node.stdin_of('tunefs.ocfs2') == ['/dev/null']


@pytest.mark.parametrize('setup,why', [
    (lambda n: n.map_size(149 * GIB), 'smaller than the size asked for'),
    (lambda n: n.set('path-sdc', 'failed faulty'), 'not every path'),
    (lambda n: n.set_mounts([('/etc/pve', 'fuse')]), 'not mounted read-write'),
    (lambda n: n.set_mounts([(MP, 'ocfs2', n.devnum(DATA) + ' ro,noatime')]), 'not mounted read-write'),
    (lambda n: n.f(f'sys/kernel/debug/ocfs2/{DATA_UUID}/fs_state',
                   n.read(f'sys/kernel/debug/ocfs2/{DATA_UUID}/fs_state').replace(DATA_UUID, 'E' * 32)),
     'not the one of'),
    (lambda n: n.set('tunefs-running', ''), 'runs on this node already'),
], ids=['map', 'path', 'unmounted', 'read-only', 'uuid', 'running'])
def test_tunefs_checks_everything_once_more_right_before(node, setup, why):
    _tunefs_ready(node)
    setup(node)
    res = _run(node, T.grow_tunefs(DATA, STOREID, DATA_UUID, 150 * GIB // 4096, 300))
    assert not res['ok'] and res['status'] == 'refused' and why in res['error'], res
    assert node.called('tunefs.ocfs2') == []


def test_a_failing_tunefs_says_its_exit_and_what_the_bitmap_holds(node):
    _tunefs_ready(node)
    node.set('tunefs-rc', '1')
    node.set('clusters', str(120 * 1024))
    res = _run(node, T.grow_tunefs(DATA, STOREID, DATA_UUID, 150 * GIB // 4096, 300))
    assert not res['ok'] and res['tunefs'] == {'started': True, 'rc': 1, 'timeout': False}
    assert res['clusters'] == 120 * 1024 and 'exit 1' in res['error']


def test_kernel_lines_count_only_since_the_time_given(node):
    node.set('dmesg', f'2026-12-01T10:00:00,000000+00:00 sd 7:0:0:0: [sdc] Synchronizing SCSI cache\n'
                      f'2026-12-01T10:00:05,000000+00:00 {node.dm}: attempt to access beyond end of device\n'
                      f'2026-12-01T10:10:05,000000+00:00 (o2hb,123,4):ocfs2_xyz:12 ERROR: status = -5')
    at = calendar.timegm((2026, 12, 1, 10, 0, 5))
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at))
    assert res['ok'] and res['kmsg'] == 2 and len(res['kmsg_lines']) == 2, res
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at + 1))
    assert res['kmsg'] == 1


def test_a_refused_orphan_counts_apart_from_the_kernel_lines_of_the_device(node):
    node.set('dmesg', f'2026-12-01T10:00:05,000000+00:00 {node.dm}: attempt to access beyond end of device\n'
                      f'2026-12-01T10:07:33,429446+00:00 (kworker/u16:0,252354,2):ocfs2_validate_inode_block:1479 '
                      f'ERROR: Invalid dinode #8257858: Corrupt state (nlink = 0 or mode = 33188) detected!\n'
                      f'2026-12-01T10:07:33,429556+00:00 (kworker/u16:0,252354,2):ocfs2_read_locked_inode:632 '
                      f'ERROR: status = -117')
    at = calendar.timegm((2026, 12, 1, 10, 0, 5))
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at))
    assert res['ok'] and (res['kmsg'], res['kmsg_orphans']) == (1, 1), res
    assert len(res['kmsg_lines']) == 1 and 'beyond end of device' in res['kmsg_lines'][0]
    # before the time given they count for nothing either way
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at + 3600))
    assert (res['kmsg'], res['kmsg_orphans']) == (0, 0)


def test_kernel_line_times_are_put_right_by_the_clock_drift(node):
    # dmesg dates this node's lines 20 s early: cpu_clk runs behind ktime
    node.f('sys/kernel/debug/sched/debug', 'ktime                                   : 1000000.000000\n'
                                             'cpu_clk                                 : 980000.000000\n')
    node.set('dmesg', f'2026-12-01T10:00:00,000000+00:00 {node.dm}: attempt to access beyond end of device\n')
    at = calendar.timegm((2026, 12, 1, 10, 0, 10))
    # dated 10:00:00, it was logged at 10:00:20: after the time given
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at))
    assert res['ok'] and res['kmsg'] == 1, res


def _iso_log(lines, start=calendar.timegm((2026, 12, 1, 9, 0, 0))):
    """dmesg --time-format iso, one line a second from `start`."""
    return '\n'.join(time.strftime('%Y-%m-%dT%H:%M:%S,000000+00:00 ', time.gmtime(start + i)) + ln
                     for i, ln in enumerate(lines))


def test_a_long_log_is_read_up_to_its_last_line(node):
    # the SAN attach alone passes 64 KiB seconds after boot; the grow's line is the newest
    lines = [f'sd 5:0:0:{k % 16}: Attached scsi generic sg{k % 16} type 0' for k in range(3000)]
    log = _iso_log(lines + [f'{node.dm}: attempt to access beyond end of device'])
    assert len(log) > 3 * 65536
    node.set('dmesg', log)
    at = calendar.timegm((2026, 12, 1, 9, 50, 0))
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at))
    assert res['ok'] and res['kmsg'] == 1 and 'beyond end of device' in res['kmsg_lines'][0], res


def test_more_lines_since_the_time_given_than_the_step_reads_are_unknown(node):
    orphan = ('(kworker/u16:0,252354,2):ocfs2_validate_inode_block:1479 ERROR: Invalid dinode #8257858: Corrupt '
              'state (nlink = 0 or mode = 33188) detected!')
    dev = f'{node.dm}: attempt to access beyond end of device'
    node.set('dmesg', _iso_log([orphan] * 500 + [dev]))
    # the 201 newest reach back before the time given: whole
    at = calendar.timegm((2026, 12, 1, 9, 8, 0))
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at))
    assert res['ok'] and (res['kmsg'], res['kmsg_orphans']) == (1, 20), res
    # they do not: what dropped may be newer than the time, so the count is no answer
    res = _run(node, T.grow_measure(DATA, STOREID, DATA_UUID, since=at - 3600))
    assert res['ok'] and res['kmsg'] is None and res['kmsg_orphans'] == 0 and res['kmsg_lines'] == [], res


def test_kernel_lines_the_cap_cuts_are_unknown(node):
    # 201 lines of 300 bytes stay below 64 KiB; a smaller cap shows what a cut does
    node.set('dmesg', _iso_log([f'{node.dm}: attempt to access beyond end of device'] * 60))
    call = T.grow_measure(DATA, STOREID, DATA_UUID, since=0)
    script = T.script('grow').replace('-lt 65536 ]', '-lt 2000 ]')
    assert script != T.script('grow')
    out = node.run_text(script, data=call.data, timeout=120)
    res = T.parse(call, out.returncode, out.stdout, out.stderr)
    assert res['ok'] and res['kmsg'] is None, res


# --- the answer, read strictly -------------------------------------------------------------

FACTS = ['clock 1764590400', f'map mpatha dm-7 {100 * GIB}', f'path sdc active ready {100 * GIB}',
         f'path sdm active ready {100 * GIB}', 'mount rw 252:7', f'fs {DATA_UUID}', 'recovery none',
         f'df {100 * GIB} 1000', 'tunefsproc none', 'kmsg 0', 'kernel 7.0.14-26-pve']


def _answer(step_lines, status='ok'):
    rc = {'ok': 0, 'refused': 3, 'failed': 1}[status]
    return rc, '\n'.join(['~~pp-ocfs2-step grow 1'] + step_lines + [f'~~end pp-ocfs2-step grow {status}']) + '\n'


def test_a_whole_measure_is_ok():
    call = T.grow_measure(DATA, STOREID, DATA_UUID)
    assert T.parse(call, *_answer(FACTS))['ok']


@pytest.mark.parametrize('lines', [
    FACTS + ['kmsg 0'],
    FACTS + ['path sdc active ready 1'],
    FACTS[:-1],
    [ln for ln in FACTS if not ln.startswith('path')],
    FACTS + ['resized 5'],
    FACTS + ['clusters 5'],
    FACTS[:-2] + ['kmsg 0', 'kmsgline a', 'kernel 7.0.14-26-pve'],
    FACTS + ['kmsgorphan 1', 'kmsgorphan 1'],
    FACTS[:-2] + ['kmsg unknown', 'kmsgorphan 1', 'kernel 7.0.14-26-pve'],
], ids=['kmsg-twice', 'path-twice', 'no-kernel', 'no-path', 'stray-resize', 'stray-clusters', 'line-uncounted',
        'orphans-twice', 'orphans-of-an-unread-log'])
def test_a_measure_that_does_not_add_up_is_never_ok(lines):
    res = T.parse(T.grow_measure(DATA, STOREID, DATA_UUID), *_answer(lines))
    assert not res['ok']


def test_a_tunefs_answer_is_ok_only_with_rc_0_and_the_clusters():
    call = T.grow_tunefs(DATA, STOREID, DATA_UUID, 1000, 300)
    assert T.parse(call, *_answer(['tunefs start', 'tunefs rc 0', 'clusters 4'] + FACTS))['ok']
    assert not T.parse(call, *_answer(['tunefs start', 'tunefs rc 0'] + FACTS))['ok']
    assert not T.parse(call, *_answer(['tunefs rc 0', 'clusters 4'] + FACTS))['ok']
    assert not T.parse(call, *_answer(FACTS))['ok']


def test_a_step_that_ended_ok_with_a_nonzero_exit_is_not_read():
    call = T.grow_measure(DATA, STOREID, DATA_UUID)
    rc, out = _answer(FACTS)
    assert not T.parse(call, 1, out)['ok']


@pytest.mark.parametrize('kw', [{'blocks': 0}, {'blocks': 10 ** 15}, {'blocks': True}, {'timeout': 0},
                                {'timeout': 10 ** 6}])
def test_the_tunefs_call_takes_only_whole_numbers_in_range(kw):
    args = dict(blocks=1000, timeout=300)
    args.update(kw)
    with pytest.raises(T.StepError):
        T.grow_tunefs(DATA, STOREID, DATA_UUID, args['blocks'], args['timeout'])


@pytest.mark.parametrize('uuid', ['d' * 32, 'D' * 31, '../x', None])
def test_the_calls_take_only_an_upper_case_uuid(uuid):
    with pytest.raises(T.StepError):
        T.grow_measure(DATA, STOREID, uuid)


def test_the_users_action_reads_who_holds_the_mount_and_unmounts_nothing(node):
    res = _run(node, T.users(STOREID))
    assert res['ok'] and res['in_use'] is False and res['mounted'] is True, res
    node.flag('busy')
    res = _run(node, T.users(STOREID))
    assert res['ok'] and res['in_use'] is True and res['users'], res
    assert node.called('umount') == [] and not [c for c in node.called('systemctl') if c.startswith('stop')]
    node.set_mounts([('/etc/pve', 'fuse')])
    res = _run(node, T.users(STOREID))
    assert res['ok'] and res['mounted'] is False and res['already'], res
