"""The fsck and slots steps (core/ocfs2_steps.py) on a made-up node, through a real bash:

  fsck free     fails while the datastore is mounted at its mountpoint, while the map of its
                LUN is mounted anywhere, while the node is in its DLM domain or the fsck unit
                runs, and (asked on the node that runs the check) while the slot map on the
                LUN names any node
  fsck start    only the fsck unit of the very hold the conf carries, on the node it names,
                never while it runs; a reset-failed and a start --no-block, never a stop
  fsck status   the unit's state, the result file line by line, the tail of the log; a result
                line the unit never writes fails the step
  slots         tunefs.ocfs2 -N <count> with stdin from /dev/null, only with nothing mounted
                here, no DLM domain, o2cb running the cluster, the superblock of this
                datastore and a slot map that names no node; the count before and after

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, DATA, DATA_UUID, dm_of, package_layout
from _ocfs2_scripts import STOREID, ScriptNode, store_conf_v2

OID = '0123456789abcdef'
UNIT = f'pegaprox-ocfs2-fsck@{STOREID}.service'
RESULT = f'var/lib/pegaprox-ocfs2/ocfs2-fsck-{STOREID}.result'
# where node bundles before 13 left it
OLD_RESULT = f'var/lib/pegaprox/ocfs2-fsck-{STOREID}.result'
LINES = f'FORMAT=1\nSTATE=done\nOFFLINE_ID={OID}\nMODE=check\nNODE=node1\nSTART=1\nEND=2\nRC=0\nREASON=\n'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _down(node):
    """The datastore unmounted on this node and, by the slot map, everywhere."""
    node.set_mounts([('/etc/pve', 'fuse'), ('/dlm', 'ocfs2_dlmfs')])
    path = node.path('proc/self/mountinfo')
    with open(path) as fh:
        kept = [ln for ln in fh.read().splitlines(True) if '/mnt/pve/ocfsdata' not in ln]
    with open(path, 'w') as fh:
        fh.write(''.join(kept))
    node.f('../state/fnodes', 'Not mounted')


def _free(slotmap=True):
    return T.fsck('free', STOREID, wwid=DATA, uuid=DATA_UUID, slotmap=slotmap)


# --- free -----------------------------------------------------------------------------------

def test_a_datastore_down_everywhere_is_free(node):
    _down(node)
    res = _run(node, _free())
    assert res['ok'] and res['free'], res
    assert node.called('mounted.ocfs2') == [f'-f /dev/disk/by-id/dm-uuid-mpath-{DATA}']


def test_a_mount_at_the_mountpoint_or_of_the_map_is_no_free_volume(node):
    res = _run(node, _free())
    assert not res['ok'] and 'is mounted on this node' in res['error'], res
    _down(node)
    with open(node.path('proc/self/mountinfo'), 'a') as fh:
        fh.write(f"99 25 252:{dm_of(1, DATA).split('-')[1]} / /srv/elsewhere rw - ocfs2 /dev/dm-x rw\n")
    res = _run(node, _free())
    assert not res['ok'] and 'mounted on this node at /srv/elsewhere' in res['error'], res
    # anything at the mountpoint, also what is not the LUN
    _down(node)
    node.set_mounts([('/etc/pve', 'fuse'), ('/mnt/pve/ocfsdata', 'tmpfs')])
    res = _run(node, _free())
    assert not res['ok'] and '/mnt/pve/ocfsdata is mounted on this node (tmpfs)' in res['error'], res


def test_a_dlm_domain_or_a_running_unit_is_no_free_volume(node):
    _down(node)
    node.f(f'sys/kernel/debug/o2dlm/{DATA_UUID}/dlm_state', 'Domain: x\n')
    res = _run(node, _free())
    assert not res['ok'] and 'DLM domain' in res['error'], res
    os.unlink(node.path(f'sys/kernel/debug/o2dlm/{DATA_UUID}/dlm_state'))
    os.rmdir(node.path(f'sys/kernel/debug/o2dlm/{DATA_UUID}'))
    node.set_unit(UNIT, 'static', 'activating')
    res = _run(node, _free())
    assert not res['ok'] and f'{UNIT} is activating' in res['error'], res


def _slot_map_hangs(node):
    # the superblock reads, the slot map read gives up the way the bound of the step does
    node.rec('mounted.ocfs2', f'''\
        for a; do d=$a; done
        [ "$1" = -f ] && exit 124
        grep -v '^-$' "{node.state}/sb/${{d##*/dm-uuid-mpath-}}"
    ''')


def test_a_slot_map_read_that_hangs_says_it_timed_out(node):
    _down(node)
    _slot_map_hangs(node)
    res = _run(node, _free())
    assert not res['ok'] and res['error'].endswith(
        f'the slot map of {DATA} could not be read: mounted.ocfs2 -f gave no answer within 20 s'), res
    _slots(node)
    _down(node)
    _slot_map_hangs(node)
    res = _run(node, _set())
    assert res['status'] == 'refused' and not res['started'], res
    assert res['error'].endswith('mounted.ocfs2 -f gave no answer within 20 s'), res


def test_the_slot_map_counts_only_on_the_node_that_runs_the_check(node):
    _down(node)
    node.f('../state/fnodes', 'node3')
    res = _run(node, _free())
    assert not res['ok'] and f'{STOREID} is mounted on node3' in res['error'], res
    res = _run(node, _free(slotmap=False))
    assert res['ok'], res
    assert node.called('mounted.ocfs2') == [f'-f /dev/disk/by-id/dm-uuid-mpath-{DATA}']


def test_the_node_that_runs_the_check_needs_the_map(node):
    _down(node)
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))
    res = _run(node, _free())
    assert not res['ok'] and 'is not there' in res['error'], res
    assert _run(node, _free(slotmap=False))['ok']


# --- start ----------------------------------------------------------------------------------

def _start():
    return T.fsck('start', STOREID, offline_id=OID)


@pytest.mark.parametrize('conf,said', [
    (None, 'does not hold'),
    (store_conf_v2(oid='fedcba9876543210'), 'under another hold'),
    (store_conf_v2(node='node2'), 'is for node2, this is node1'),
])
def test_only_the_unit_of_this_very_hold_on_its_own_node_starts(node, conf, said):
    if conf:
        node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', conf)
    res = _run(node, _start())
    assert res['status'] == 'refused' and said in res['error'], res
    assert not res['started'] and not [c for c in node.called('systemctl') if c.startswith(('start', 'reset'))]


def test_the_unit_starts_without_waiting_and_nothing_is_ever_stopped(node):
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2())
    res = _run(node, _start())
    assert res['ok'] and res['started'] and res['unit'] == 'active', res
    calls = node.called('systemctl')
    assert f'reset-failed -- {UNIT}' in calls and f'start --no-block -- {UNIT}' in calls
    assert not any(c.startswith(('stop', 'kill', 'restart')) for c in calls)
    # once it runs a second start is refused
    res = _run(node, _start())
    assert res['status'] == 'refused' and 'already' in res['error'], res


def test_a_start_systemd_refuses_fails_the_step(node):
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2())
    node.flag(f'fail-{UNIT}')
    res = _run(node, _start())
    assert not res['ok'] and res['status'] == 'failed' and not res['started'], res


# --- status ---------------------------------------------------------------------------------

def _status():
    return T.fsck('status', STOREID, offline_id=OID)


def test_the_status_without_a_result_says_so(node):
    res = _run(node, _status())
    assert res['ok'] and res['unit'] == 'inactive' and res['result'] is None and not res['ours'], res


def test_the_status_reads_the_result_and_the_log(node):
    node.f(RESULT, f'FORMAT=1\nSTATE=done\nOFFLINE_ID={OID}\nMODE=check\nNODE=node1\nSTART=1\nEND=2\nRC=0\nREASON=\n')
    log = node.path(f'var/log/pegaprox/ocfs2-fsck-{STOREID}.log')
    os.makedirs(os.path.dirname(log), exist_ok=True)
    with open(log, 'w') as fh:
        fh.write(''.join(f'pass {k}\n' for k in range(50)))
    res = _run(node, _status())
    assert res['ok'] and res['ours'] and res['result']['RC'] == '0' and res['result']['STATE'] == 'done', res
    assert res['log'][-1] == 'pass 49' and len(res['log']) == 30
    # a result of another hold is no answer for this one
    other = T.fsck('status', STOREID, offline_id='fedcba9876543210')
    assert _run(node, other)['ours'] is False


def test_a_result_an_older_bundle_left_counts_while_root_alone_can_change_its_directory(node):
    node.f(OLD_RESULT, LINES)
    res = _run(node, _status())
    assert res['ok'] and res['ours'] and res['result']['STATE'] == 'done', res
    # the one in the state directory comes first
    node.f(RESULT, LINES.replace('RC=0', 'RC=1'))
    assert _run(node, _status())['result']['RC'] == '1'


@pytest.mark.parametrize('where,how', [('var/lib/pegaprox-ocfs2', 0o777), ('var/lib/pegaprox', 0o770),
                                       ('var/lib/pegaprox', 'package')], ids=['state-777', 'old-770', 'old-package'])
def test_a_result_in_a_directory_another_user_can_change_is_none(node, where, how):
    # what that user could put there: STATE=done with the id of the hold, which anyone reads
    node.f(f'{where}/ocfs2-fsck-{STOREID}.result', LINES)
    if how == 'package':
        package_layout(node)
    else:
        os.chmod(node.path(where), how)
    res = _run(node, _status())
    assert res['ok'] and res['result'] is None and not res['ours'], res


def test_a_result_line_the_unit_never_writes_fails_the_status(node):
    node.f(RESULT, 'FORMAT=1\nSTATE=done\nrm -rf /\n')
    res = _run(node, _status())
    assert not res['ok'] and 'none the fsck unit writes' in res['error'], res


# --- slots ----------------------------------------------------------------------------------

def _slots(node, before=8):
    """debugfs.ocfs2 -R stats with the count of state/slots, tunefs.ocfs2 -N setting it."""
    node.f('../state/slots', f'{before}\n')
    st = os.path.join(node.base, 'state')
    node.rec('debugfs.ocfs2', f'''\
        [ "$1 $2" = "-R stats" ] || exit 0
        printf '\\tMax Node Slots: %s\\n' "$(cat "{st}/slots")"
    ''')
    node.rec('tunefs.ocfs2', f'''\
        [ ! -e "{st}/tunefs-fail" ] || {{ echo "tunefs.ocfs2: Trylock failed while locking the cluster"; exit 1; }}
        echo "$2" > "{st}/slots"
    ''')


def _set(slots=12):
    return T.slots_set(STOREID, DATA, DATA_UUID, CLUSTER, slots)


def test_tunefs_raises_the_slots_with_nothing_mounted_anywhere(node):
    _down(node)
    _slots(node)
    res = _run(node, _set())
    assert res['ok'] and (res['before'], res['slots'], res['started'], res['tunefs_rc']) == (8, 12, True, 0), res
    assert node.called('tunefs.ocfs2') == [f'-N 12 /dev/disk/by-id/dm-uuid-mpath-{DATA}']
    assert node.stdin_of('tunefs.ocfs2') == ['/dev/null']


def test_a_volume_at_the_count_already_is_left_alone(node):
    _down(node)
    _slots(node, before=12)
    res = _run(node, _set())
    assert res['ok'] and not res['started'] and node.called('tunefs.ocfs2') == [], res
    res = _run(node, _set(10))
    assert res['status'] == 'refused' and 'more than 10' in res['error'], res


@pytest.mark.parametrize('how,said', [
    ('mounted here', 'is mounted on this node'),
    ('other fs there', f'/mnt/pve/{STOREID} is mounted on this node'),
    ('slot map', f'{STOREID} is mounted on node2'),
    ('dlm', 'DLM domain'),
    ('o2cb down', f'o2cb runs no cluster {CLUSTER}'),
    ('other volume', 'does not carry'),
])
def test_tunefs_never_runs_unless_the_volume_is_down_everywhere(node, how, said):
    _slots(node)
    if how != 'mounted here':
        _down(node)
    if how == 'slot map':
        node.f('../state/fnodes', 'node2, node3')
    elif how == 'dlm':
        node.f(f'sys/kernel/debug/o2dlm/{DATA_UUID}/dlm_state', 'Domain: x\n')
    elif how == 'o2cb down':
        import shutil
        shutil.rmtree(node.path(f'sys/kernel/config/cluster/{CLUSTER}'))
    elif how == 'other volume':
        node.set_sb(DATA, 'o2cb', CLUSTER, 'G', 'E0000000000000000000000000000009', STOREID)
    elif how == 'other fs there':
        node.set_mounts([('/etc/pve', 'fuse'), (f'/mnt/pve/{STOREID}', 'tmpfs')])
    res = _run(node, _set())
    assert res['status'] == 'refused' and said in res['error'] and not res['started'], res
    assert node.called('tunefs.ocfs2') == []


def test_a_tunefs_that_fails_says_it_may_have_run(node):
    _down(node)
    _slots(node)
    node.flag('tunefs-fail')
    res = _run(node, _set())
    assert not res['ok'] and res['status'] == 'failed' and res['started'] and res['tunefs_rc'] == 1, res
    assert res['slots'] == 8 and 'Trylock failed' in ' '.join(res['log'])
