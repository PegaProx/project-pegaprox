"""ocfs2-fsck (packaging/ocfs2/ocfs2-fsck, run by pegaprox-ocfs2-fsck@<storeid>) through a real
bash with stub commands:

  * it runs only on a datastore PegaProx took offline for a check (OFFLINE=fsck, or slots
    for the check after a slot change), and only on the node the hold names
  * before fsck it proves the map, the size, the superblock (UUID, cluster, global
    heartbeat), that nothing mounts it here (by mountpoint and by device), that this node
    is in no DLM domain of it, that o2cb runs the configuration PegaProx set up, and that
    the slot map of the LUN shows it mounted nowhere
  * check runs fsck.ocfs2 -f -n, repair -f -y, both with stdin from /dev/null; never -F,
    never -p
  * a stop of the unit (it reaches the wrapper only) waits for fsck; when fsck then ends
    with anything but 0 the run is stopped, never done: fsck.ocfs2 exits 1 when interrupted
  * the result is one file written whole with the hold's id: running, then done with the
    exit of fsck, stopped, or refused with the reason; the log of the run before is kept
  * a lock domain an OCFS2 tool left in dlmfs, which keeps the node in the DLM domain of the
    volume, is named with its lock files and the way out, as the free check of the job names
    it; the whole reason reaches the job and the status

MK Dec 2026
"""
import os
import re
import shutil

import pytest

from _ocfs2_node import CLUSTER, DATA, DATA_UUID, HB, NODES, REGIONS, THICK, dirs, dm_of, stub
from _ocfs2_scripts import PKG, STOREID, ScriptNode, domain_conf_v2, store_conf_v2
from pegaprox.core import ocfs2_eval as E, ocfs2_files as F, ocfs2_probe as P, ocfs2_steps as T

MP = f'/mnt/pve/{STOREID}'
DEV = f'/dev/disk/by-id/dm-uuid-mpath-{DATA}'
RESULT = f'var/lib/pegaprox-ocfs2/ocfs2-fsck-{STOREID}.result'
LOG = f'var/log/pegaprox/ocfs2-fsck-{STOREID}.log'
KEYS = ['FORMAT', 'STATE', 'OFFLINE_ID', 'MODE', 'NODE', 'START', 'END', 'RC', 'PROBLEMS', 'FIXED', 'COSMETIC',
        'REASON']
NODE_ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    # offline everywhere: unmounted here, in no DLM domain, the slot map empty
    n.set_mounts([('/etc/pve', 'fuse')])
    n.f('proc/self/mountinfo', '22 1 0:22 / /sys rw - sysfs sysfs rw\n25 1 252:2 / / rw - ext4 /dev/mapper/pve-root rw\n')
    n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2())
    _fnodes(n, 'Not mounted')
    return n


def _fsck(node, sid=STOREID):
    return node.run_file('ocfs2-fsck', sid)


def _result(node):
    with open(node.path(RESULT)) as fh:
        lines = fh.read().splitlines()
    assert [ln.split('=', 1)[0] for ln in lines] == KEYS, lines
    return dict(ln.split('=', 1) for ln in lines)


def test_a_check_runs_fsck_without_changes_and_says_how_it_ended(node):
    out = _fsck(node)
    assert out.returncode == 0, out.stdout
    assert node.called('fsck.ocfs2') == [f'-f -n {DEV}'] and node.stdin_of('fsck.ocfs2') == ['/dev/null']
    r = _result(node)
    assert r['STATE'] == 'done' and r['RC'] == '0' and r['OFFLINE_ID'] == '0123456789abcdef'
    assert r['MODE'] == 'check' and r['NODE'] == 'node1' and r['REASON'] == '' and r['FORMAT'] == '1'
    assert int(r['END']) >= int(r['START']) > 0
    with open(node.path(LOG)) as fh:
        log = fh.read()
    assert f'Checking OCFS2 filesystem in {DEV}' in log and 'fsck.ocfs2 ended with exit 0' in log
    assert oct(os.stat(node.path(LOG)).st_mode & 0o777) == oct(0o640)
    # nothing but the result is left next to it
    assert os.listdir(node.path('var/lib/pegaprox-ocfs2')) == [os.path.basename(RESULT)]
    # the run before stays as .1
    out = _fsck(node)
    assert out.returncode == 0 and os.path.exists(node.path(LOG + '.1'))


def _stopped_while_fsck_runs(node, rc):
    # what KillMode=mixed sends at a shutdown: TERM to the wrapper, the parent of fsck.ocfs2
    node.rec('fsck.ocfs2', f'''\
        kill -TERM $PPID
        echo "Pass 1: Checking inodes and blocks"
        exit {rc}
    ''')


def test_a_repair_its_unit_was_stopped_under_is_no_repair_that_worked(node):
    # fsck.ocfs2 exits 1 when it is interrupted, the code of a repair that fixed errors
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(mode='repair'))
    _stopped_while_fsck_runs(node, 1)
    out = _fsck(node)
    assert out.returncode == 1 and 'it needs another check' in out.stdout, out.stdout
    r = _result(node)
    assert r['STATE'] == 'stopped' and r['RC'] == '1' and r['MODE'] == 'repair', r
    assert 'stopped while fsck ran' in r['REASON'] and int(r['END']) >= int(r['START'])
    with open(node.path(LOG)) as fh:
        assert 'exit 1 proves no finished run' in fh.read()


def test_the_wrapper_outlives_a_stop_and_waits_for_fsck(node):
    # exit 0 is never an interrupt: fsck ran to its end, the stop only waited for it
    _stopped_while_fsck_runs(node, 0)
    out = _fsck(node)
    assert out.returncode == 0 and 'is clean' in out.stdout, out.stdout
    r = _result(node)
    assert r['STATE'] == 'done' and r['RC'] == '0' and r['REASON'] == ''


@pytest.mark.parametrize('rc, exit_, said', [(1, 0, 'fixed errors'), (4, 1, 'ended with exit 4'), (8, 1, 'exit 8')])
def test_a_repair_says_yes_and_its_exit_decides(node, rc, exit_, said):
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(mode='repair'))
    with open(os.path.join(node.state, 'fsck-rc'), 'w') as fh:
        fh.write(str(rc))
    out = _fsck(node)
    assert out.returncode == exit_ and said in out.stdout, out.stdout
    assert node.called('fsck.ocfs2') == [f'-f -y {DEV}']
    r = _result(node)
    assert r['STATE'] == 'done' and r['RC'] == str(rc) and r['MODE'] == 'repair'


def test_the_check_after_a_slot_change_runs_under_the_slots_hold(node):
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(offline='slots'))
    assert _fsck(node).returncode == 0 and node.called('fsck.ocfs2') == [f'-f -n {DEV}']


def _fnodes(node, text):
    with open(os.path.join(node.state, 'fnodes'), 'w') as fh:
        fh.write(text)


def _edit(node, rel, old, new):
    p = node.path(rel)
    with open(p) as fh:
        text = fh.read()
    assert old in text
    with open(p, 'w') as fh:
        fh.write(text.replace(old, new))


@pytest.mark.parametrize('setup, why', [
    # the hold
    (lambda n: n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', F.datastore_conf(
        STOREID, wwid=DATA, fs_uuid=DATA_UUID, cluster=CLUSTER, min_size=1024)), 'is not offline for a check'),
    (lambda n: n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(node='node2')),
     'the check of ocfsdata is for node2, this is node1'),
    (lambda n: n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(offline='slots', mode='repair')),
     'a slot change checks ocfsdata, it does not repair it'),
    (lambda n: n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(oid=None)), 'without its id'),
    (lambda n: n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2().replace('FORMAT=2', 'FORMAT=1')),
     'is in format 1 and holds the datastore offline'),
    (lambda n: n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2() + 'EVIL=1\n'), 'does not know'),
    (lambda n: n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(storeid='other')),
     'the description of another datastore'),
    # the device
    (lambda n: os.unlink(n.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}')), 'the multipath map of'),
    (lambda n: n.f(f'sys/block/{dm_of(1, DATA)}/size', '8\n'), 'the filesystem needs'),
    (lambda n: n.set_sb(DATA, 'o2cb', CLUSTER, 'G', 'E' * 32, STOREID), 'carries the filesystem EEEE'),
    (lambda n: n.set_sb(DATA, 'o2cb', 'ppzzzzzzzzzz', 'G', DATA_UUID, STOREID), 'holds no OCFS2 of'),
    (lambda n: n.set_sb(DATA, 'o2cb', CLUSTER, '', DATA_UUID, STOREID), 'with global heartbeat'),
    # nobody uses it here
    (lambda n: n.set_mounts([('/etc/pve', 'fuse'), (MP, 'ocfs2', n.devnum(DATA))]), f'{MP} is mounted on this node'),
    (lambda n: n.f('proc/self/mountinfo', f'90 25 {n.devnum(DATA)} / /mnt/elsewhere rw - ocfs2 /dev/dm-7 rw\n'),
     'is mounted on this node at /mnt/elsewhere'),
    (lambda n: n.f(f'sys/kernel/debug/o2dlm/{DATA_UUID}/dlm_state', ''), 'still in the DLM domain'),
    # o2cb as PegaProx set it up
    (lambda n: shutil.rmtree(n.path(f'sys/kernel/config/cluster/{CLUSTER}')), 'is not online'),
    (lambda n: _edit(n, 'etc/ocfs2/cluster.conf', 'number = 3', 'number = 4'), 'not the one PegaProx wrote'),
    (lambda n: n.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/dead_threshold', '31\n'),
     'another configuration than PegaProx set up'),
    # and no node anywhere
    (lambda n: _fnodes(n, 'node2'), 'ocfsdata is mounted on node2'),
    (lambda n: _fnodes(n, 'node2, node3'), 'mounted on node2, node3'),
])
def test_it_refuses_with_the_reason_and_runs_no_fsck(node, setup, why):
    setup(node)
    out = _fsck(node)
    assert out.returncode == 2 and why in out.stdout, out.stdout
    assert node.called('fsck.ocfs2') == []
    r = _result(node)
    assert r['STATE'] == 'refused' and why in r['REASON'] and r['RC'] == ''


def test_another_map_carrying_the_lun_does_not_count_as_this_one(node):
    # the by-id link of the WWID leads to the map of another LUN
    os.unlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))
    os.symlink(f'../../{dm_of(1, THICK)}', node.path(f'dev/disk/by-id/dm-uuid-mpath-{DATA}'))
    out = _fsck(node)
    assert out.returncode == 2 and 'the multipath map of' in out.stdout


@pytest.mark.parametrize('sid', ['domain', '../x', 'x;reboot', ''])
def test_an_id_that_is_no_datastores_is_refused_before_anything_is_read(node, sid):
    out = _fsck(node, sid)
    assert out.returncode == 2 and node.called('fsck.ocfs2') == [] and node.called('mounted.ocfs2') == []
    assert not os.path.exists(node.path('var/lib/pegaprox-ocfs2'))


def test_never_force_never_preen():
    with open(os.path.join(PKG, 'ocfs2-fsck')) as fh:
        code = '\n'.join(ln for ln in fh.read().splitlines() if not ln.lstrip().startswith('#'))
    calls = re.findall(r'^\s*fsck\.ocfs2 [^\n]*', code, re.M)
    assert calls and all(' -F' not in c and ' -p' not in c for c in calls), calls
    assert '< /dev/null' in calls[0]


def test_the_cluster_conf_of_a_region_change_is_taken_with_either_hash(node):
    # domain.conf in format 2 during a change: the node on the new configuration passes
    regions = REGIONS + [DATA_UUID]
    conf = F.cluster_conf(CLUSTER, NODE_ROWS, regions)
    node.f('etc/ocfs2/cluster.conf', conf)
    node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{DATA_UUID}/dev', dm_of(1, DATA) + '\n')
    old_conf = F.sha256(F.cluster_conf(CLUSTER, NODE_ROWS, REGIONS))
    old_cfs = F.sha256(F.configfs_text(CLUSTER, 61, NODE_ROWS, REGIONS))
    node.f('etc/pegaprox/ocfs2/domain.conf', domain_conf_v2(
        HB + [DATA], regions,
        [old_conf, F.sha256(conf)], [old_cfs, F.sha256(F.configfs_text(CLUSTER, 61, NODE_ROWS, regions))]))
    out = _fsck(node)
    assert out.returncode == 0, out.stdout


# --- a lock domain left in dlmfs ---------------------------------------------------------------

# what a tunefs.ocfs2 killed during an online grow left: the online resize lock, the superblock
# lock and the lock of its own context
LEFT = ('tunefs-online-resize-lock', 'S000000000000000000000200000000', '.25a50d1ba69e70e2')
WAY_OUT = (f'this node is still in the DLM domain of {STOREID}: dlmfs still holds its lock domain /dlm/{DATA_UUID} '
           f'(3 lock file(s)), which a tunefs.ocfs2 or another OCFS2 tool left that did not end. With no OCFS2 tool '
           f'running here, rm -r /dlm/{DATA_UUID} takes it away, as o2cb does when it goes offline; or reboot the node')


def _left(node):
    node.f(f'sys/kernel/debug/o2dlm/{DATA_UUID}/dlm_state', '')
    for name in LEFT:
        node.f(f'dlm/{DATA_UUID}/{name}', '')


def _step(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_a_lock_domain_left_in_dlmfs_is_named_with_the_way_out_and_left_alone(node):
    _left(node)
    out = _fsck(node)
    assert out.returncode == 2 and WAY_OUT in out.stdout and node.called('fsck.ocfs2') == [], out.stdout
    assert _result(node)['REASON'] == WAY_OUT
    # the unit only reads: the lock domain stays for whoever takes it away
    assert sorted(os.listdir(node.path(f'dlm/{DATA_UUID}'))) == sorted(LEFT)
    # the free check of the job says the same
    free = _step(node, T.fsck('free', STOREID, wwid=DATA, uuid=DATA_UUID, slotmap=True))
    assert not free['ok'] and free['error'] == WAY_OUT


def test_a_dlm_domain_without_one_in_dlmfs_is_refused_as_before(node):
    node.f(f'sys/kernel/debug/o2dlm/{DATA_UUID}/dlm_state', '')
    out = _fsck(node)
    assert out.returncode == 2 and _result(node)['REASON'] == f'this node is still in the DLM domain of {STOREID}'


def test_the_whole_reason_reaches_the_status_step_and_the_status(node):
    _left(node)
    _fsck(node)
    res = _step(node, T.fsck('status', STOREID, offline_id='0123456789abcdef'))
    assert res['ok'] and res['ours'] and res['result']['REASON'] == WAY_OUT, res
    off = {'held': True, 'running': [], 'differs': False, 'since': 1764547200, 'node': 'node1', 'reason': 'fsck',
           'mode': 'check', 'result': res['result']}
    (it,) = E._offline_items(STOREID, off)
    assert it['message'].endswith(f'fsck refused to run on node1: {WAY_OUT}'), it['message']
    # the unit cuts a reason where the status step stops reading one
    reason = 'x' * P.FSCK_REASON_MAX
    with open(node.path(RESULT)) as fh:
        text = fh.read()
    for extra, ok in (('', True), ('x', False)):
        with open(node.path(RESULT), 'w') as fh:
            fh.write(re.sub(r'(?m)^REASON=.*$', 'REASON=' + reason + extra, text))
        assert _step(node, T.fsck('status', STOREID, offline_id='0123456789abcdef'))['ok'] is ok
    with open(os.path.join(PKG, 'ocfs2-fsck')) as fh:
        assert '"${why:0:%d}"' % P.FSCK_REASON_MAX in fh.read()


# --- the result is written only where root alone can change the directory ------------------
# Another user who can change the state directory (0777, or a directory above it) could swap
# the temporary file of the result for a link: root wrote through it and set the file it led
# to 0644. The stand-in mktemp below does that swap the moment the file is made.

def _swapping_mktemp(node, victim):
    stub(node.bin, 'mktemp', f'''\
        t=$("{node.real}/mktemp" "$@") || exit 1
        rm -f -- "$t"
        ln -s "{victim}" "$t"
        echo "$t"
    ''')


@pytest.mark.parametrize('writable', ['var/lib/pegaprox-ocfs2', 'var/lib'])
def test_a_result_directory_another_user_can_change_takes_no_result_and_no_link_is_followed(node, tmp_path,
                                                                                             writable):
    victim = tmp_path / 'victim'
    victim.write_text('secret\n')
    victim.chmod(0o600)
    _swapping_mktemp(node, victim)
    dirs(node.path('var/lib/pegaprox-ocfs2'))
    os.chmod(node.path(writable), 0o777)
    out = _fsck(node)
    assert victim.read_text() == 'secret\n' and victim.stat().st_mode & 0o777 == 0o600
    assert out.returncode == 2, out.stdout
    assert not os.path.exists(node.path(RESULT))
    assert '/var/lib/pegaprox-ocfs2 or a directory above it can be changed by another user than root' in out.stdout
    assert f'the result could not be written to /{RESULT}' in out.stdout
    # and fsck did not run without a result to say how it went
    assert node.called('fsck.ocfs2') == []


def test_the_result_is_made_0644_on_its_descriptor_not_by_its_name(node):
    node.rec('chmod', f'exec "{node.real}/chmod" "$@"\n')
    out = _fsck(node)
    assert out.returncode == 0, out.stdout
    assert oct(os.stat(node.path(RESULT)).st_mode & 0o777) == oct(0o644)
    # the running and the done result, each through the descriptor its file was written on
    chmods = node.called('chmod')
    assert [c for c in chmods if '.ocfs2-fsck-' in c] == [], chmods
    assert chmods.count('0644 /proc/self/fd/3') == 2, chmods


def test_a_log_that_could_not_be_opened_again_does_not_read_as_a_repair(node):
    # MK Dec 2026 - the log is taken away right after the running result is in place, as a
    # filesystem gone read-only takes it: fsck still runs through the descriptor opened for
    # the header, and no exit 1 of a command that never ran reads as errors fixed
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(mode='repair'))
    log, result = node.path(LOG), node.path(RESULT)
    stub(node.bin, 'mv', f'''\
        "{node.real}/mv" "$@" || exit
        for a; do last=$a; done
        if [ "$last" = "{result}" ] && grep -q '^STATE=running$' "$last"; then
            rm -f "{log}" && mkdir "{log}"
        fi
    ''')
    out = _fsck(node)
    assert node.called('fsck.ocfs2') == [f'-f -y {DEV}'], out.stdout
    r = _result(node)
    assert r['STATE'] == 'done' and r['RC'] == '0' and 'fixed errors' not in out.stdout


def test_a_result_that_cannot_be_written_at_the_end_fails_the_unit(node):
    # MK Dec 2026 - PegaProx reads the result, not the unit: a clean fsck whose end it cannot
    # read must not leave the unit looking as if all went well
    node.rec('fsck.ocfs2', f'chmod 0777 "{node.path("var/lib/pegaprox-ocfs2")}"\n')
    out = _fsck(node)
    assert node.called('fsck.ocfs2') == [f'-f -n {DEV}']
    assert out.returncode == 1 and 'is clean' in out.stdout, out.stdout
    assert 'PegaProx cannot tell how fsck ended' in out.stdout
    assert _result(node)['STATE'] == 'running'
