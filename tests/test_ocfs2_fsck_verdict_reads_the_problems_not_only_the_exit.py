"""fsck.ocfs2 1.8.8 exits 0 after a check that declined fixes and after a repair that made them,
so the exit code alone says nothing about either. The fsck unit counts the problems it asked
about in its output (packaging/ocfs2/ocfs2-fsck: PROBLEMS, FIXED in the result) and PegaProx
reads them (ocfs2_eval.fsck_verdict):

  * a check that lists problems is no clean check: the datastore stays offline, the job and
    the status say how many it found and that a repair fixes them, the status loop does not
    mount it
  * a repair that fixed problems is clean and says how many it repaired, without the kinds a
    datastore in use always shows: the unit counts each of its yes as fixed, those too, so
    the lab's "repaired 10 problems" came right after "1 item(s) ... they do not count"
  * a check with nothing to ask is clean, as is a result of older node scripts that did not
    count (by its exit, as before)
  * the outputs are the ones a lab node gave: four CHAIN_EMPTY and a DX_TREE_MISSING declined,
    the same and an INODE_ORPHANED fixed
  * a pre-check read that hangs says so, not only its exit code

MK Dec 2026
"""
import os

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import Cluster, WITH_DATASTORE, db_domain, make_env, plan, run_job
from _ocfs2_scripts import STOREID, ScriptNode, store_conf_v2
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_offline

DEV = f'/dev/disk/by-id/dm-uuid-mpath-{N.DATA}'
RESULT = f'var/lib/pegaprox-ocfs2/ocfs2-fsck-{STOREID}.result'

# what fsck.ocfs2 1.8.8 printed on a lab node, the device and label put in for the fake's
CHECK_OUT = f'''fsck.ocfs2 1.8.8
Checking OCFS2 filesystem in {DEV}:
  Label:              {STOREID}
  UUID:               {N.DATA_UUID}
  Number of blocks:   26214400
  Block size:         4096
  Number of clusters: 102400
  Cluster size:       1048576
  Number of slots:    11

** Skipping slot recovery because -n was given. **
{DEV} was run with -f, check forced.
Pass 0a: Checking cluster allocation chains
Pass 0b: Checking inode allocation chains
Pass 0c: Checking extent block allocation chains
[CHAIN_EMPTY] Chain 0 in allocator inode 531 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? n
[CHAIN_EMPTY] Chain 1 in allocator inode 531 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? n
[CHAIN_EMPTY] Chain 0 in allocator inode 532 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? n
[CHAIN_EMPTY] Chain 0 in allocator inode 533 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? n
Pass 1: Checking inodes and blocks
Pass 2: Checking directory entries
[DX_TREE_MISSING] Directory 514 is missing index. Rebuild? n
Pass 3: Checking directory connectivity
Pass 4a: Checking for orphaned inodes
** Skipping orphan dir replay because -n was given.
Pass 4b: Checking inodes link counts
All passes succeeded.
'''
REPAIR_OUT = f'''fsck.ocfs2 1.8.8
Checking OCFS2 filesystem in {DEV}:
  Label:              {STOREID}
  UUID:               {N.DATA_UUID}
  Number of blocks:   26214400
  Block size:         4096
  Number of clusters: 102400
  Cluster size:       1048576
  Number of slots:    11

{DEV} was run with -f, check forced.
Pass 0a: Checking cluster allocation chains
Pass 0b: Checking inode allocation chains
Pass 0c: Checking extent block allocation chains
[CHAIN_EMPTY] Chain 0 in allocator inode 531 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? y
[CHAIN_EMPTY] Chain 0 in allocator inode 531 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? y
[CHAIN_EMPTY] Chain 0 in allocator inode 532 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? y
[CHAIN_EMPTY] Chain 0 in allocator inode 533 is empty.  Remove it from the chain record array in the inode and shift further chains into its place? y
Pass 1: Checking inodes and blocks
Pass 2: Checking directory entries
[DX_TREE_MISSING] Directory 514 is missing index. Rebuild? y
Pass 3: Checking directory connectivity
Pass 4a: Checking for orphaned inodes
[INODE_ORPHANED] Inode 441653 was found in the orphan directory. Delete its contents and unlink it? y
Pass 4b: Checking inodes link counts
All passes succeeded.
'''
CLEAN_OUT = ''.join(ln + '\n' for ln in CHECK_OUT.splitlines() if not ln.startswith('['))


# ---------------------------------------------------------------------------
# the node script
# ---------------------------------------------------------------------------

@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    n.f('proc/self/mountinfo', '25 1 252:2 / / rw - ext4 /dev/mapper/pve-root rw\n')
    with open(os.path.join(n.state, 'fnodes'), 'w') as fh:
        fh.write('Not mounted')
    return n


def _run(node, mode, out, rc=0):
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(mode=mode))
    node.f('fsck-out', out)
    node.rec('fsck.ocfs2', f'cat "{node.path("fsck-out")}"\nexit {rc}\n')
    got = node.run_file('ocfs2-fsck', STOREID)
    with open(node.path(RESULT)) as fh:
        return got, dict(ln.split('=', 1) for ln in fh.read().splitlines())


def test_a_check_that_declined_fixes_counts_them_and_says_a_repair_fixes_them(node):
    got, res = _run(node, 'check', CHECK_OUT)
    assert got.returncode == 0 and res['STATE'] == 'done' and res['RC'] == '0'
    assert (res['PROBLEMS'], res['FIXED']) == ('5', '0')
    assert f'fsck reported 5 problem(s) on {STOREID} and changed nothing (check, exit 0): a repair fixes them' in got.stdout
    assert 'is clean' not in got.stdout


def test_a_repair_that_fixed_problems_counts_them(node):
    got, res = _run(node, 'repair', REPAIR_OUT)
    assert got.returncode == 0 and (res['STATE'], res['RC'], res['PROBLEMS'], res['FIXED']) == ('done', '0', '6', '6')
    assert f'fsck repaired 6 problem(s) on {STOREID} (exit 0)' in got.stdout


@pytest.mark.parametrize('mode', ['check', 'repair'])
def test_a_run_with_nothing_to_ask_is_clean(node, mode):
    got, res = _run(node, mode, CLEAN_OUT)
    assert (res['PROBLEMS'], res['FIXED'], res['RC']) == ('0', '0', '0')
    assert f'{STOREID} is clean' in got.stdout


def test_the_result_keeps_its_keys_in_order(node):
    _got, res = _run(node, 'check', CLEAN_OUT)
    assert list(res) == ['FORMAT', 'STATE', 'OFFLINE_ID', 'MODE', 'NODE', 'START', 'END', 'RC', 'PROBLEMS', 'FIXED',
                         'COSMETIC', 'REASON']


# what a check of a datastore in use found in the lab every time (stage 7 and 8): allocator
# chains the kernel emptied in place, and the system directory mkfs made without its index
BUSY_OUT = '''Checking OCFS2 filesystem in /dev/disk/by-id/dm-uuid-mpath-x:
[DX_TREE_MISSING] Directory 514 is missing index. Rebuild? n
[CHAIN_EMPTY] Chain 1 in allocator inode 531 is empty.  Remove it from the chain record array in the inode and \
shift further chains into its place? n
[CHAIN_EMPTY] Chain 0 in allocator inode 532 is empty.  Remove it from the chain record array in the inode and \
shift further chains into its place? n
'''


def test_the_kinds_a_datastore_in_use_always_shows_are_counted_apart(node):
    got, res = _run(node, 'check', BUSY_OUT.replace('\\\n', ''))
    assert (res['PROBLEMS'], res['COSMETIC'], res['FIXED']) == ('3', '3', '0'), res
    # and the verdict of PegaProx takes the check as clean
    assert E.fsck_verdict(res, 'check') == (True, 0, 0)
    got, res = _run(node, 'check', BUSY_OUT.replace('\\\n', '') + '[INODE_ORPHANED] Inode 1 was found. Delete? n\n')
    assert (res['PROBLEMS'], res['COSMETIC']) == ('4', '3')
    assert E.fsck_verdict(res, 'check') == (False, 1, 0)


def test_a_slot_map_read_that_hangs_says_it_timed_out(node):
    # the superblock reads, the slot map read gives up the way the bound of the script does
    node.rec('mounted.ocfs2', f'''\
        for a; do d=$a; done
        [ "$1" = -f ] && exit 124
        grep -v '^-$' "{node.state}/sb/${{d##*/dm-uuid-mpath-}}"
    ''')
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2())
    got = node.run_file('ocfs2-fsck', STOREID)
    assert got.returncode == 2, got.stdout
    with open(node.path(RESULT)) as fh:
        res = dict(ln.split('=', 1) for ln in fh.read().splitlines())
    assert res['STATE'] == 'refused'
    assert res['REASON'] == (f'the slot map of {N.DATA} could not be read (mounted.ocfs2 gave no answer within 20 s)')
    assert node.called('fsck.ocfs2') == []


# ---------------------------------------------------------------------------
# the verdict
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('res,mode,want', [
    (O.result(problems=5), 'check', (False, 5, 0)),
    (O.result(problems=0), 'check', (True, 0, 0)),
    (O.result(problems=None), 'check', (True, None, None)),
    (O.result(rc=4, problems=5), 'check', (False, 5, 0)),
    (O.result(mode='repair', problems=6), 'repair', (True, 6, 6)),
    (O.result(mode='repair', rc=1, problems=0), 'repair', (True, 0, 0)),
    (O.result(mode='repair', rc=4, problems=6), 'repair', (False, 6, 6)),
    (O.result(state='stopped', mode='repair', rc=1), 'repair', (False, None, None)),
    (O.result(state='running', problems=None), 'check', (None, None, None)),
    (dict(O.result(problems=10), COSMETIC='10'), 'check', (True, 0, 0)),
    (dict(O.result(problems=10), COSMETIC='9'), 'check', (False, 1, 0)),
    # a count that does not fit is no reason to call it clean
    (dict(O.result(problems=2), COSMETIC='5'), 'check', (False, 2, 0)),
    # a repair says yes to the cosmetic ones too, and FIXED counts them: what node bundle 12
    # wrote in the lab for ten lines, one of them a DX_TREE_MISSING
    (dict(O.result(mode='repair', problems=10), COSMETIC='1'), 'repair', (True, 9, 9)),
    (dict(O.result(mode='repair', problems=3), COSMETIC='3'), 'repair', (True, 0, 0)),
    (dict(O.result(mode='repair', problems=2), COSMETIC='5'), 'repair', (True, 2, 2)),
])
def test_the_verdict_reads_the_counts_next_to_the_exit(res, mode, want):
    assert E.fsck_verdict(res, mode) == want


@pytest.mark.parametrize('args,said', [
    ((0, 5, 0, 'check'), 'found 5 problems and changed nothing (exit 0)'),
    ((0, 1, 0, 'check'), 'found 1 problem and changed nothing (exit 0)'),
    ((0, 6, 6, 'repair'), 'repaired 6 problems (exit 0)'),
    ((0, 0, 0, 'check'), 'found no problems (exit 0)'),
    ((1, 0, 0, 'repair'), 'fixed errors (exit 1)'),
    ((0, None, None, 'check'), 'ended with exit 0; the node scripts did not count the problems it listed'),
])
def test_what_a_run_did_in_words(args, said):
    assert E.fsck_said(*args) == said


# ---------------------------------------------------------------------------
# the job, the status and the status loop
# ---------------------------------------------------------------------------

@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    O.honour_holds(monkeypatch)
    e.audits = []
    monkeypatch.setattr(FL, '_audit', lambda run, action, text: e.audits.append((action, text)))
    return e


def _p(**over):
    return dict({'storeid': STOREID, 'mode': 'check', 'node': None, 'remount': True}, **over)


def test_a_check_that_found_problems_keeps_the_datastore_offline_and_says_so(env):
    env.c.fsck_run = {'rc': 0, 'problems': 5}
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'partial', row
    assert 'fsck found 5 problems and changed nothing (exit 0)' in row['error'] and 'run a repair' in row['error']
    for node in env.c.nodes.values():
        assert 'OFFLINE=fsck' in node.files[f'/etc/pegaprox/ocfs2/{STOREID}.conf'] and STOREID not in node.mounts
    assert 'found 5 problems' in env.audits[-1][1]
    # the status calls it errors left, and the plain mount wants a repair or a release
    off = E.offline_of({'storeid': STOREID}, {n: _probe(env, n) for n in env.c.nodes})
    assert (off['clean'], off['problems'], off['fixed']) == (False, 5, 0)
    refused = plan(env, 'datastore-mount', {'storeid': STOREID}).public()['refusals']
    assert [r['code'] for r in refused] == ['datastore_offline']


def test_a_repair_says_what_it_repaired_without_the_kinds_that_do_not_count(env):
    env.c.fsck_run = {'rc': 0, 'problems': 10, 'cosmetic': 1}
    row = run_job(env, 'datastore-fsck', _p(mode='repair'))
    assert row['state'] == 'done', row
    said = [(s['step'], s['message']) for s in row['steps'] if s['step'] in ('fsck', 'result')]
    assert said[-2:] == [
        ('fsck', 'fsck also listed 1 item(s) of the kinds a datastore in use always shows (empty allocator chains, '
                 'a directory without its index): no data at risk, they do not count'),
        ('result', f'fsck repaired 9 problems (exit 0); {STOREID} is back on every node')], said
    assert 'repaired 9 problems (exit 0)' in env.audits[-1][1]


def test_a_repair_that_fixed_problems_brings_it_back_and_says_how_many(env):
    env.c.fsck_run = {'rc': 0, 'problems': 6}
    row = run_job(env, 'datastore-fsck', _p(mode='repair'))
    assert row['state'] == 'done', row
    assert any('repaired 6 problems (exit 0)' in (s.get('message') or '') for s in row['steps'])
    assert 'repaired 6 problems (exit 0)' in env.audits[-1][1]
    assert all(node.mounts.get(STOREID) == N.DATA for node in env.c.nodes.values())


def test_the_status_says_problems_a_check_left_and_the_loop_does_not_mount_them(env):
    hold = O.hold(env)
    env.c.nodes['node1'].results[STOREID] = O.result(oid=hold['id'], problems=5)
    probes = {n: _probe(env, n) for n in env.c.nodes}
    off = E.offline_of({'storeid': STOREID}, probes)
    (it,) = E._offline_items(STOREID, off)
    assert it['code'] == 'fsck_errors_left' and it['severity'] == 'critical' and it['problems'] == 5
    assert it['message'].startswith(f'The check of {STOREID} on node1 found 5 problems and changed nothing (exit 0): '
                                    f'the problems are still there.')
    view = E.offline_view(off)
    assert view['clean'] is False and view['problems'] == 5 and view['fixed'] == 0
    entry = {'managed': True, 'checked_at': 1000.0, 'domain': N.CLUSTER,
             'datastores': [{'storeid': STOREID, 'offline': view}]}
    assert ocfs2_offline.follow('cluster_1', entry, now=1001.0) == (False, None)
    # with nothing found it is the clean end the loop mounts
    env.c.nodes['node1'].results[STOREID] = O.result(oid=hold['id'], problems=0)
    off = E.offline_of({'storeid': STOREID}, {n: _probe(env, n) for n in env.c.nodes})
    (it,) = E._offline_items(STOREID, off)
    assert it['severity'] == 'info' and 'fsck found no problems (exit 0), and PegaProx mounts it again' in it['message']


def _probe(env, n):
    from pegaprox.core import ocfs2_probe
    return ocfs2_probe.parse_probe(env.c.nodes[n].bodies(False), False, n)
