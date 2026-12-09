"""The refused orphans the kernel logged before a repair count no more after it (ocfs2_eval
orphans_repaired, kmsg_items, _orphan_item).

In the lab a repair freed the six orphans of a datastore (Pass 4a, its orphan directories empty
afterwards, the space back on the array), but every look for the next 35 minutes still listed
kmsg_orphan_inode on each node with the same counts and the six inodes, and still said they
stay "until a repair ... frees them": the refusal lines stay among the newest kernel lines of a
quiet node until it reboots. A refusal line names no device and no volume, and an inode number
is a block of its own volume, so no line maps to its datastore. So:

  * lines from before the end of the newest repair of any datastore of the domain that ran to
    its end (exit 0 or 1) count no more, also one whose fsck.ocfs2 printed an error of its own
  * a refusal logged after it still shows, alone, and the note says since when it counts
  * a check frees nothing and skips the orphan directories: it ends no count, nor does a
    repair that was stopped or could not fix every error, nor a result of another storeid
  * a check afterwards replaces the repair's result on its node: what an earlier look saw
    of the repair stays the line, and so does the log of the repair the node keeps as .log.1,
    which the probe reads: the lab ran a repair and then a check of the same datastore on the
    same node, and after a restart of PegaProx, with nothing carried, the note named the
    freed inodes again. Two later runs there lose it, as the node keeps two logs

The kernel lines are the lab's: the last orphan scan before the repair on one node, two
lines for each of the six inodes, and the repair's result as node bundle 12 wrote it. The
node script and the probe run through a real bash for the sequence.

MK Dec 2026
"""
import copy
import os
import shutil

from pegaprox.core import ocfs2_eval as E, ocfs2_probe as P
from _ocfs2_node import CLUSTER_NODES, DOMAIN, STORAGES, NodeRoot, cluster_fw, domain
from _ocfs2_scripts import STOREID, ScriptNode, store_conf_v2

GOOD = {'pve': '9.3.1', 'fw': cluster_fw()}
SCAN = [
    '2026-12-08T11:12:12,056825+01:00 (kworker/u16:1,446655,3):ocfs2_validate_inode_block:1479 ERROR: Invalid '
    'dinode #41287952: Corrupt state (nlink = 0 or mode = 33188) detected!',
    '2026-12-08T11:12:12,056833+01:00 (kworker/u16:1,446655,3):ocfs2_read_locked_inode:632 ERROR: status = -117',
    '2026-12-08T11:12:12,058105+01:00 (kworker/u16:1,446655,3):ocfs2_validate_inode_block:1479 ERROR: Invalid '
    'dinode #41287960: Corrupt state (nlink = 0 or mode = 33188) detected!',
    '2026-12-08T11:12:12,058111+01:00 (kworker/u16:1,446655,3):ocfs2_read_locked_inode:632 ERROR: status = -117',
    '2026-12-08T11:12:12,059312+01:00 (kworker/u16:1,446655,1):ocfs2_validate_inode_block:1479 ERROR: Invalid '
    'dinode #1490189: Corrupt state (nlink = 0 or mode = 33188) detected!',
    '2026-12-08T11:12:12,059319+01:00 (kworker/u16:1,446655,1):ocfs2_read_locked_inode:632 ERROR: status = -117',
    '2026-12-08T11:12:12,060515+01:00 (kworker/u16:1,446655,0):ocfs2_validate_inode_block:1479 ERROR: Invalid '
    'dinode #24772876: Corrupt state (nlink = 0 or mode = 33188) detected!',
    '2026-12-08T11:12:12,060525+01:00 (kworker/u16:1,446655,0):ocfs2_read_locked_inode:632 ERROR: status = -117',
    '2026-12-08T11:12:12,061689+01:00 (kworker/u16:1,446655,1):ocfs2_validate_inode_block:1479 ERROR: Invalid '
    'dinode #1490197: Corrupt state (nlink = 0 or mode = 33188) detected!',
    '2026-12-08T11:12:12,061696+01:00 (kworker/u16:1,446655,1):ocfs2_read_locked_inode:632 ERROR: status = -117',
    '2026-12-08T11:12:12,063080+01:00 (kworker/u16:1,446655,1):ocfs2_validate_inode_block:1479 ERROR: Invalid '
    'dinode #41287939: Corrupt state (nlink = 0 or mode = 16877) detected!',
    '2026-12-08T11:12:12,063086+01:00 (kworker/u16:1,446655,1):ocfs2_read_locked_inode:632 ERROR: status = -117',
]
# what the repair and the check after it left in the kernel log of that node
FSCK = [
    '2026-12-08T11:21:23,181599+01:00 o2dlm: Node 3 leaves domain 7FF9F4739CFE41709B59AA5B08A99F71 ',
    '2026-12-08T11:21:23,274559+01:00 ocfs2: Unmounting device (252,10) on (node 1)',
    '2026-12-08T11:21:46,715310+01:00 ocfs2: Mounting device (252,10) on (node 1, slot 1) with ordered data mode.',
]
INODES = [1490189, 1490197, 24772876, 41287939, 41287952, 41287960]
REPAIR = {'FORMAT': '1', 'STATE': 'done', 'OFFLINE_ID': '0123456789abcdef', 'MODE': 'repair', 'NODE': 'node1',
          'START': '1796725283', 'END': '1796725288', 'RC': '0', 'PROBLEMS': '10', 'FIXED': '10', 'COSMETIC': '1',
          'REASON': ''}
CHECK = dict(REPAIR, OFFLINE_ID='fedcba9876543210', MODE='check', START='1796725545', END='1796725546',
             PROBLEMS='0', FIXED='0', COSMETIC='0')
# a scan after the repair that still finds one: another datastore's, or one the repair left
LATER = [
    '2026-12-08T11:39:31,100000+01:00 (kworker/u16:2,512345,2):ocfs2_validate_inode_block:1479 ERROR: Invalid '
    'dinode #8257858: Corrupt state (nlink = 0 or mode = 33188) detected!',
    '2026-12-08T11:39:31,100008+01:00 (kworker/u16:2,512345,2):ocfs2_read_locked_inode:632 ERROR: status = -117',
]


def _look(lines, result=None, carry=None, own=None):
    per = {2: {'kmsg_extra': lines}}
    if result is not None:
        per[1] = {'fsck_result': result}
    probes = domain(per_node=per, **GOOD)
    if own is not None:
        probes['node1']['pp_conf']['own_errors'] = {'ocfsdata': own}
    return E.health(DOMAIN, probes, storages=STORAGES, cluster_nodes=CLUSTER_NODES, carry=carry)


def _kmsg(res):
    return {i['code']: i for i in res['items'] if i['code'].startswith('kmsg_')}


def test_without_a_repair_the_refusals_are_a_note_as_before():
    got = _kmsg(_look(SCAN + FSCK))
    it = got['kmsg_orphan_inode']
    assert (it['count'], it['inodes']) == (6, INODES)
    assert 'kmsg_ocfs2_error' not in got


def test_a_repair_that_freed_them_ends_their_count():
    res = _look(SCAN + FSCK, REPAIR)
    assert _kmsg(res) == {}
    assert res['carry'][E.ORPHAN_CARRY] == {'at': 1796725288, 'storeid': 'ocfsdata'}


def test_a_repair_whose_fsck_logged_an_error_of_its_own_ends_it_too():
    # the lab's repair: Pass 4a ran and freed the six, the error was in the count of a '..'
    assert _kmsg(_look(SCAN + FSCK, REPAIR, own=1)) == {}


def test_a_refusal_after_the_repair_still_shows_alone_and_says_since_when():
    it = _kmsg(_look(SCAN + FSCK + LATER, REPAIR))['kmsg_orphan_inode']
    assert (it['count'], it['inodes'], it['severity']) == (1, [8257858], 'info')
    assert ' since the repair of ocfsdata ended at 2026-12-08 10:21 UTC:' in it['message'], it['message']
    assert 'Refusals from before that repair count no more' in it['message']
    assert 'an inode still left is logged again at the next orphan scan' in it['message']
    assert 'Check filesystem with repair' in it['message'] and 'Last: 2026-12-08T11:39:31' in it['message']


def test_a_refusal_newer_than_the_repair_alone_is_named_as_before():
    it = _kmsg(_look(LATER, REPAIR))['kmsg_orphan_inode']
    assert it['count'] == 1 and 'count no more' not in it['message']


def test_a_check_a_cut_repair_or_another_storeid_ends_nothing():
    for result in (CHECK, dict(REPAIR, RC='4'), dict(REPAIR, STATE='stopped', RC='1'),
                   dict(REPAIR, STATE='running', RC='', END='')):
        it = _kmsg(_look(SCAN + FSCK, result))['kmsg_orphan_inode']
        assert it['count'] == 6, result
    probes = domain(per_node={2: {'kmsg_extra': SCAN}}, **GOOD)
    probes['node1']['pp_conf']['results'] = {'olddata': REPAIR}
    res = E.health(DOMAIN, probes, storages=STORAGES, cluster_nodes=CLUSTER_NODES)
    assert _kmsg(res)['kmsg_orphan_inode']['count'] == 6


def test_a_check_after_the_repair_keeps_the_line_an_earlier_look_saw():
    first = _look(SCAN + FSCK, REPAIR)
    carry = copy.deepcopy(first['carry'])
    # the check replaced the repair's result on its node
    assert _kmsg(_look(SCAN + FSCK, CHECK, carry=carry)) == {}
    # a carry of another shape is no line
    assert _kmsg(_look(SCAN, CHECK, carry={E.ORPHAN_CARRY: {'at': '1796725288'}}))['kmsg_orphan_inode']['count'] == 6
    # a newer repair moves it on
    newer = dict(REPAIR, END='1796727000')
    res = _look(SCAN + LATER, newer, carry=carry)
    assert _kmsg(res) == {} and res['carry'][E.ORPHAN_CARRY]['at'] == 1796727000


# ---------------------------------------------------------------------------
# a repair, a check after it on the same node, and a restart of PegaProx
# ---------------------------------------------------------------------------

OUT = {'repair': ''.join(f'[INODE_ORPHANED] Inode {i} was found in the orphan directory. Delete its contents and '
                         f'unlink it? y\n' for i in INODES) + 'All passes succeeded.\n',
       'check': 'Pass 4a: Checking for orphaned inodes\nAll passes succeeded.\n'}
LOGS = ('var/log/pegaprox/ocfs2-fsck-ocfsdata.log', 'var/log/pegaprox/ocfs2-fsck-ocfsdata.log.1')


def _fsck_node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path / 'fsck'))
    n.set_mounts([('/etc/pve', 'fuse')])
    n.f('proc/self/mountinfo', '25 1 252:2 / / rw - ext4 /dev/mapper/pve-root rw\n')
    with open(os.path.join(n.state, 'fnodes'), 'w') as fh:
        fh.write('Not mounted')
    return n


def _run(n, mode, end):
    """One run of the node script; its log written last at `end`, as the run that ended then."""
    n.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(mode=mode))
    n.f('fsck-out', OUT[mode])
    n.rec('fsck.ocfs2', f'cat "{n.path("fsck-out")}"\nexit 0\n')
    assert n.run_file('ocfs2-fsck', STOREID).returncode == 0
    os.utime(n.path(LOGS[0]), (end, end))


def _probed(n, tmp_path):
    """pp_conf of the real probe on a node that keeps what `n` left of its runs."""
    root = NodeRoot(tmp_path / f'probe{len(os.listdir(tmp_path))}')
    root.probe_parts()
    for rel in (f'var/lib/pegaprox-ocfs2/ocfs2-fsck-{STOREID}.result',) + LOGS:
        if os.path.exists(n.path(rel)):
            os.makedirs(os.path.dirname(os.path.join(root.root, rel)), exist_ok=True)
            shutil.copy2(n.path(rel), os.path.join(root.root, rel))
    pp = P.parse_probe(root.run(root.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')['pp_conf']
    assert pp['state'] == 'ok', pp
    return pp


def _after_restart(pp, lines):
    probes = domain(per_node={2: {'kmsg_extra': lines}}, **GOOD)
    probes['node1']['pp_conf'] = pp
    return _kmsg(E.health(DOMAIN, probes, storages=STORAGES, cluster_nodes=CLUSTER_NODES))


def test_the_end_of_a_repair_holds_over_a_check_on_its_node_and_a_restart(tmp_path):
    n = _fsck_node(tmp_path)
    _run(n, 'repair', 1796725288)
    _run(n, 'check', 1796725546)
    pp = _probed(n, tmp_path)
    # the result is the check's now; the repair is the log before
    assert pp['results'][STOREID]['MODE'] == 'check'
    assert pp['fsck_logs'][STOREID] == {
        'log': {'mode': 'check', 'rc': 0, 'stopped': False, 'at': 1796725546},
        'log.1': {'mode': 'repair', 'rc': 0, 'stopped': False, 'at': 1796725288}}
    # a look with nothing carried, as after a restart
    assert _after_restart(pp, SCAN + FSCK) == {}
    it = _after_restart(pp, SCAN + FSCK + LATER)['kmsg_orphan_inode']
    assert (it['count'], it['inodes']) == (1, [8257858])
    # two later runs there, and nothing is left of the repair on the node
    _run(n, 'check', 1796727000)
    pp = _probed(n, tmp_path)
    assert {lg['mode'] for lg in pp['fsck_logs'][STOREID].values()} == {'check'}
    assert _after_restart(pp, SCAN + FSCK)['kmsg_orphan_inode']['count'] == 6


def test_a_log_of_a_repair_that_was_stopped_or_did_not_end_ends_no_count(tmp_path):
    n = _fsck_node(tmp_path)
    _run(n, 'repair', 1796725288)
    with open(n.path(LOGS[0]), 'a') as fh:
        fh.write('the unit was stopped while fsck.ocfs2 ran: exit 1 proves no finished run\n')
    os.utime(n.path(LOGS[0]), (1796725288, 1796725288))
    os.remove(n.path(f'var/lib/pegaprox-ocfs2/ocfs2-fsck-{STOREID}.result'))
    pp = _probed(n, tmp_path)
    assert pp['fsck_logs'][STOREID]['log'] == {'mode': 'repair', 'rc': None, 'stopped': True, 'at': 1796725288}
    assert _after_restart(pp, SCAN)['kmsg_orphan_inode']['count'] == 6
    # one still running has no end line yet
    with open(n.path(LOGS[0]), 'w') as fh:
        fh.write(f'fsck.ocfs2 -f -y /dev/x on node1, repair, started 2026-12-08 11:21:23\n{OUT["repair"]}')
    pp = _probed(n, tmp_path)
    assert pp['fsck_logs'][STOREID]['log']['rc'] is None
    assert _after_restart(pp, SCAN)['kmsg_orphan_inode']['count'] == 6


def test_the_probe_reads_the_log_lines_strictly():
    def sec(lines):
        return {'state': 'ok', 'rc': 0, 'lines': lines}
    got = P.parse_pp_conf(sec(['dir 0', 'fscklog ocfsdata 0 check 0 1796725546',
                               'fscklog ocfsdata 1 repair 0 1796725288', 'fscklog other 0 - - -']))
    assert got['state'] == 'ok' and got['fsck_logs']['ocfsdata']['log.1'] == \
        {'mode': 'repair', 'rc': 0, 'stopped': False, 'at': 1796725288}
    assert got['fsck_logs']['other']['log'] == {'mode': None, 'rc': None, 'stopped': False, 'at': None}
    for bad in (['fscklog ocfsdata 0 check 0 1', 'fscklog ocfsdata 0 check 0 2'], ['fscklog ../etc 0 check 0 1'],
                ['fscklog ocfsdata 2 check 0 1'], ['fscklog ocfsdata 0 scrub 0 1'], ['fscklog ocfsdata 0 check 0']):
        assert P.parse_pp_conf(sec(['dir 0'] + bad))['state'] == 'unknown', bad
