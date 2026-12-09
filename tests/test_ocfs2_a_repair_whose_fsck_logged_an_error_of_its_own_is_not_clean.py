"""A repair whose fsck.ocfs2 printed an error of its own, and the repaired count without the
kinds a datastore in use always shows (ocfs2_probe.FSCK_OWN_ERROR, the fsck status step, the
probe's pp_conf, ocfs2_eval.fsck_verdict, core/ocfs2_offline.py).

In the lab a repair of a datastore with six orphans, one an orphaned directory whose parent a
delete had freed, cleared the '..' of that directory and then logged

    o2fsck_icount_delta: Internal logic failure while droping icount from 0 bt -1 for inode N

and later set the link count of N to 65535 (the -1 as an unsigned 16 bit count). fsck.ocfs2
1.8.8 still said "All passes succeeded" and exited 0. The fsck unit counts only the lines
"[CODE] ... ? y", so the job called it clean, said "repaired 10 problems" and mounted it; the
failure showed nowhere but in the log on the fsck node. And the 10 took in the one
DX_TREE_MISSING the line before said does not count. So:

  * the fsck status step counts those lines in the whole log, not only in its tail, and names
    the first of them; the probe counts them next to the result
  * a run with any is not clean, whatever it exited with: the job names them, keeps the
    datastore offline under its hold and says to run a check, the status says the same
    (fsck_errors_left), the status loop does not mount it and Mount wants a check or a release
  * a check that finds nothing brings it back
  * the count of the lab's run reads 9 repaired: the cosmetic one does not count
  * the pattern takes every form of com_err fsck.ocfs2 prints and none of its other lines

The lines are the ones the lab's repair and the check after it printed, the device, label and
UUID put in for the fakes'.

MK Dec 2026
"""
import os
import re
import subprocess

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from _ocfs2_node import NodeRoot
from _ocfs2_scripts import STOREID, ScriptNode, store_conf_v2
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval as E, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_offline, ocfs2_probe as P
from pegaprox.core import ocfs2_state, ocfs2_steps as T

DEV = f'/dev/disk/by-id/dm-uuid-mpath-{N.DATA}'
RESULT = f'var/lib/pegaprox-ocfs2/ocfs2-fsck-{STOREID}.result'
LOG = f'var/log/pegaprox/ocfs2-fsck-{STOREID}.log'
OID = '0123456789abcdef'
ICOUNT = 'o2fsck_icount_delta: Internal logic failure while droping icount from 0 bt -1 for inode 41287938'
ORPHANS = (41287952, 41287960, 1490189, 24772876, 1490197, 41287939)

# what fsck.ocfs2 -f -y printed in the lab's repair
REPAIR_OUT = f'''fsck.ocfs2 1.8.8
Checking OCFS2 filesystem in {DEV}:
  Label:              {STOREID}
  UUID:               {N.DATA_UUID}
  Number of blocks:   373293056
  Block size:         4096
  Number of clusters: 1458176
  Cluster size:       1048576
  Number of slots:    11

{DEV} was run with -f, check forced.
Pass 0a: Checking cluster allocation chains
Pass 0b: Checking inode allocation chains
Pass 0c: Checking extent block allocation chains
Pass 1: Checking inodes and blocks
Pass 2: Checking directory entries
[DX_TREE_MISSING] Directory 514 is missing index. Rebuild? y
[DIRENT_INODE_FREE] Directory entry '..' refers to inode number 41287938 which isn't allocated, clear the entry? y
Pass 3: Checking directory connectivity
{ICOUNT}
Pass 4a: Checking for orphaned inodes
''' + ''.join(f'[INODE_ORPHANED] Inode {i} was found in the orphan directory. Delete its contents and unlink it? y\n'
              for i in ORPHANS) + '''Pass 4b: Checking inodes link counts
[INODE_COUNT] Inode 522 has a link count of 3 on disk but directory entry references come to 2. Update the count \
on disk to match? y
[INODE_COUNT] Inode 41287938 has a link count of 0 on disk but directory entry references come to 65535. Update \
the count on disk to match? y
All passes succeeded.
'''
# and the check (-n) right after it
CHECK_OUT = f'''fsck.ocfs2 1.8.8
Checking OCFS2 filesystem in {DEV}:
  Label:              {STOREID}
  UUID:               {N.DATA_UUID}
  Number of blocks:   373293056
  Block size:         4096
  Number of clusters: 1458176
  Cluster size:       1048576
  Number of slots:    11

** Skipping slot recovery because -n was given. **
{DEV} was run with -f, check forced.
Pass 0a: Checking cluster allocation chains
Pass 0b: Checking inode allocation chains
Pass 0c: Checking extent block allocation chains
Pass 1: Checking inodes and blocks
Pass 2: Checking directory entries
Pass 3: Checking directory connectivity
Pass 4a: Checking for orphaned inodes
Pass 4b: Checking inodes link counts
All passes succeeded.
'''
# the result the node script (bundle 12) wrote for the repair
LAB_RESULT = {'FORMAT': '1', 'STATE': 'done', 'OFFLINE_ID': OID, 'MODE': 'repair', 'NODE': 'node1',
              'START': '1796725283', 'END': '1796725288', 'RC': '0', 'PROBLEMS': '10', 'FIXED': '10', 'COSMETIC': '1',
              'REASON': ''}


# ---------------------------------------------------------------------------
# the pattern
# ---------------------------------------------------------------------------

# com_err of fsck.ocfs2 1.8.8: "<who>: <error> <what>", the who as its sources name it
OWN = [ICOUNT,
       'fsck.ocfs2: Bad magic number in inode while writing back the superblock(s)',
       'pass2: Internal logic failure while reading dir block 4711',
       'pass1b: Cannot allocate memory while allocating inode buffer',
       'pass4: Corrupt extent block while truncating orphan inode 41287952',
       'journal recovery: I/O error while reading block 12 of slot 2\'s journal',
       'extent.c: Bad extent block magic reading extent block at 77 in owner 12 for verification',
       'fix_dot_dot: Inode is not a directory while iterating through dir inode 99\'s directory entries.',
       'o2fsck_write_inode: Internal logic failure when asked to write an inode with an i_blkno of 1 to block 2',
       "Didn't find a '..' entry to fix.",
       '*** There were problems replaying journals.  Be careful in telling fsck to make repairs to this filesystem.']


def _grep(text):
    out = subprocess.run(['grep', '-E', '-e', P.FSCK_OWN_ERROR], input=text, capture_output=True, text=True)
    return out.stdout.splitlines()


def test_the_pattern_takes_each_form_of_an_error_fsck_prints_of_its_own():
    rx = re.compile(P.FSCK_OWN_ERROR)
    for ln in OWN:
        assert rx.search(ln), ln
    assert _grep('\n'.join(OWN) + '\n') == OWN


def test_the_pattern_takes_none_of_the_other_lines_of_a_run():
    rx = re.compile(P.FSCK_OWN_ERROR)
    other = (REPAIR_OUT + CHECK_OUT).replace(ICOUNT + '\n', '').splitlines() + [
        f'fsck.ocfs2 -f -y {DEV} on node1, repair, started 2026-12-08 11:21:23',
        'fsck.ocfs2 ended with exit 0 at 2026-12-08 11:21:28',
        'the unit was stopped while fsck.ocfs2 ran: exit 1 proves no finished run',
        '** Skipping orphan dir replay because -n was given.',
        '  # of inodes with depth 0/1/2/3/4/5: 120/2/0/0/0/0',
        'Cluster 77 is claimed by the following inodes:', '  /images/101/vm-101-disk-0.qcow2']
    assert [ln for ln in other if rx.search(ln)] == []
    assert _grep('\n'.join(other) + '\n') == []
    # the lab's two runs: the one line in the repair, none in the check
    assert _grep(REPAIR_OUT) == [ICOUNT] and _grep(CHECK_OUT) == []


# ---------------------------------------------------------------------------
# the node script, the status step and the probe on a made-up node
# ---------------------------------------------------------------------------

@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.set_mounts([('/etc/pve', 'fuse')])
    n.f('proc/self/mountinfo', '25 1 252:2 / / rw - ext4 /dev/mapper/pve-root rw\n')
    with open(os.path.join(n.state, 'fnodes'), 'w') as fh:
        fh.write('Not mounted')
    return n


def _fsck(node, mode, out, rc=0):
    node.f(f'etc/pegaprox/ocfs2/{STOREID}.conf', store_conf_v2(mode=mode))
    node.f('fsck-out', out)
    node.rec('fsck.ocfs2', f'cat "{node.path("fsck-out")}"\nexit {rc}\n')
    got = node.run_file('ocfs2-fsck', STOREID)
    assert got.returncode == 0, got.stdout
    with open(node.path(RESULT)) as fh:
        return dict(ln.split('=', 1) for ln in fh.read().splitlines())


def _status(node):
    call = T.fsck('status', STOREID, offline_id=OID)
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_the_status_counts_the_errors_of_its_own_the_unit_left_out(node):
    res = _fsck(node, 'repair', REPAIR_OUT)
    # what node bundle 12 makes of it: ten problems, all repaired, one of them cosmetic
    assert {k: res[k] for k in ('STATE', 'MODE', 'RC', 'PROBLEMS', 'FIXED', 'COSMETIC')} == \
        {'STATE': 'done', 'MODE': 'repair', 'RC': '0', 'PROBLEMS': '10', 'FIXED': '10', 'COSMETIC': '1'}
    st = _status(node)
    assert st['ok'] and st['ours'], st
    assert (st['own_errors'], st['own_lines']) == (1, [ICOUNT])
    assert E.fsck_verdict(st['result'], 'repair', st['own_errors']) == (False, 9, 9)
    # the check after it: none
    _fsck(node, 'check', CHECK_OUT)
    st = _status(node)
    assert (st['own_errors'], st['own_lines']) == (0, [])
    assert E.fsck_verdict(st['result'], 'check', st['own_errors']) == (True, 0, 0)


def test_the_status_reads_the_whole_log_not_only_its_tail(node):
    node.f(RESULT, f'FORMAT=1\nSTATE=done\nOFFLINE_ID={OID}\nMODE=repair\nNODE=node1\nSTART=1\nEND=2\nRC=0\n'
                   f'PROBLEMS=0\nFIXED=0\nCOSMETIC=0\nREASON=\n')
    node.f(LOG, ICOUNT + '\n' + ''.join(f'[INODE_ORPHANED] Inode {k} was found in the orphan directory. Delete its '
                                        f'contents and unlink it? y\n' for k in range(200))
           + ''.join(f'pass2: Internal logic failure while reading dir block {k}\n' for k in range(8)))
    st = _status(node)
    assert st['own_errors'] == 9 and len(st['own_lines']) == P.FSCK_OWN_NAMED and st['own_lines'][0] == ICOUNT
    assert ICOUNT not in st['log']
    # without a log nothing is told
    os.remove(node.path(LOG))
    st = _status(node)
    assert st['ok'] and (st['own_errors'], st['own_lines']) == (None, [])


@pytest.mark.parametrize('lines,why', [
    (['ownerr x'], 'without their count'),
    (['ownerrs 1', 'ownerr a', 'ownerr b'], 'more errors of fsck.ocfs2 named than counted'),
    (['ownerrs 9'] + ['ownerr a'] * (P.FSCK_OWN_NAMED + 1), 'named than the status names'),
    (['ownerrs 1', 'ownerrs 1'], 'twice'),
])
def test_a_status_that_names_more_than_it_counts_is_not_read(lines, why):
    call = T.fsck('status', STOREID, offline_id=OID)
    out = '\n'.join([f'~~pp-ocfs2-step fsck {T.FORMAT}', 'unit inactive', 'noresult'] + lines
                    + ['~~end pp-ocfs2-step fsck ok']) + '\n'
    res = T.parse(call, 0, out)
    assert not res['ok'] and why in res['error'], res


def test_the_probe_counts_them_next_to_the_result(tmp_path):
    n = NodeRoot(tmp_path)
    n.probe_parts()
    out = n.run(n.rooted(P.HEALTH_SCRIPT))
    pp = P.parse_probe(out.stdout, node='node1')['pp_conf']
    assert pp['state'] == 'ok' and 'ocfsdata' in pp['results'] and pp['own_errors'] == {}
    n.f('var/log/pegaprox/ocfs2-fsck-ocfsdata.log', REPAIR_OUT)
    pp = P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')['pp_conf']
    assert pp['own_errors'] == {'ocfsdata': 1}
    n.f('var/log/pegaprox/ocfs2-fsck-ocfsdata.log', CHECK_OUT)
    pp = P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')['pp_conf']
    assert pp['own_errors'] == {'ocfsdata': 0}


def test_the_probe_reads_them_strictly():
    def sec(lines):
        return {'state': 'ok', 'rc': 0, 'lines': lines}
    got = P.parse_pp_conf(sec(['dir 0', 'result ocfsdata', 'kv STATE=done', 'ownerr ocfsdata 2', 'ownerr other -']))
    assert got['own_errors'] == {'ocfsdata': 2}
    got = P.parse_pp_conf(sec(['dir 0', 'result ocfsdata', 'kv STATE=done', 'ownerr ocfsdata -']))
    assert got['own_errors'] == {'ocfsdata': None}
    for bad in (['ownerr ocfsdata 1', 'ownerr ocfsdata 1'], ['ownerr ../etc 1'], ['ownerr ocfsdata']):
        assert P.parse_pp_conf(sec(['dir 0', 'result ocfsdata', 'kv STATE=done'] + bad))['state'] == 'unknown', bad


# ---------------------------------------------------------------------------
# the verdict and the counts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize('res,mode,own,want', [
    (LAB_RESULT, 'repair', None, (True, 9, 9)),
    (LAB_RESULT, 'repair', 0, (True, 9, 9)),
    (LAB_RESULT, 'repair', 1, (False, 9, 9)),
    (dict(LAB_RESULT, MODE='check', FIXED='0'), 'check', None, (False, 9, 0)),
    (dict(O.result(problems=0), COSMETIC='0'), 'check', 2, (False, 0, 0)),
    (dict(O.result(mode='repair', problems=3), COSMETIC='3'), 'repair', None, (True, 0, 0)),
    # a count that does not fit takes nothing off
    (dict(O.result(mode='repair', problems=2), COSMETIC='5'), 'repair', None, (True, 2, 2)),
    (dict(O.result(state='stopped', mode='repair', rc=1)), 'repair', 0, (False, None, None)),
])
def test_the_verdict_counts_without_the_cosmetic_ones_and_takes_errors_of_its_own(res, mode, own, want):
    assert E.fsck_verdict(res, mode, own) == want


def test_the_lab_repair_said_in_words():
    _clean, problems, fixed = E.fsck_verdict(LAB_RESULT, 'repair')
    assert E.fsck_said(0, problems, fixed, 'repair') == 'repaired 9 problems (exit 0)'
    assert E.own_said(1) == 'fsck.ocfs2 also logged 1 error of its own' and E.own_said(0) == ''


# ---------------------------------------------------------------------------
# the job, the status, the loop and Mount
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
    return dict({'storeid': STOREID, 'mode': 'repair', 'node': None, 'remount': True}, **over)


def _probe(env, n):
    return P.parse_probe(env.c.nodes[n].bodies(False), False, n)


def _held(env):
    return all('OFFLINE=fsck' in node.files[f'/etc/pegaprox/ocfs2/{STOREID}.conf'] and STOREID not in node.mounts
               for node in env.c.nodes.values())


def _said(row, step):
    return [s['message'] for s in row['steps'] if s['step'] == step]


def test_a_repair_that_logged_an_error_of_its_own_stays_offline_and_a_check_brings_it_back(env):
    env.c.fsck_run = {'rc': 0, 'problems': 10, 'cosmetic': 1, 'own': [ICOUNT]}
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'partial', row
    assert _held(env)
    fsck = _said(row, 'fsck')
    assert any(m.startswith('fsck also listed 1 item(s)') for m in fsck), fsck
    assert f'fsck.ocfs2 also logged 1 error of its own besides the problems it asked about: {ICOUNT}' in fsck
    assert row['error'].startswith(f'fsck repaired 9 problems (exit 0), but fsck.ocfs2 also logged 1 error of its '
                                   f'own besides the problems it asked about, so whether {STOREID} is sound is not '
                                   f'told: it stays offline; run Check filesystem on it'), row['error']
    assert 'repaired 9 problems' in env.audits[-1][1] and 'of its own' in env.audits[-1][1]
    # the status says so too, and the loop leaves it alone
    off = E.offline_of({'storeid': STOREID}, {n: _probe(env, n) for n in env.c.nodes})
    assert (off['clean'], off['problems'], off['fixed'], off['own_errors']) == (False, 9, 9, 1)
    (it,) = E._offline_items(STOREID, off)
    assert (it['code'], it['severity'], it['own_errors']) == ('fsck_errors_left', 'critical', 1)
    assert it['message'].startswith(f'The repair of {STOREID} on node1 repaired 9 problems (exit 0), but fsck.ocfs2 '
                                    f'also logged 1 error of its own'), it['message']
    assert 'run Check filesystem on it' in it['message']
    entry = {'managed': True, 'checked_at': 1000.0, 'domain': N.CLUSTER,
             'datastores': [{'storeid': STOREID, 'offline': E.offline_view(off)}]}
    assert ocfs2_offline.follow(CID, entry, now=1001.0) == (False, None)
    # Mount wants a check, or a release
    (r,) = plan(env, 'datastore-mount', {'storeid': STOREID}).public()['refusals']
    assert r['code'] == 'datastore_offline' and 'but fsck.ocfs2 also logged 1 error of its own: run a check' in \
        r['message'], r
    # the plan of a check says what the last run did
    infos = [i['message'] for i in plan(env, 'datastore-fsck', _p(mode='check')).public()['infos']
             if i['code'] == 'datastore_offline']
    assert infos and 'repaired 9 problems (exit 0), and fsck.ocfs2 also logged 1 error of its own' in infos[0]
    # a check that finds nothing brings it back
    env.c.fsck_run = {'rc': 0, 'problems': 0}
    row = run_job(env, 'datastore-fsck', _p(mode='check'))
    assert row['state'] == 'done', row
    assert all(node.mounts.get(STOREID) == N.DATA for node in env.c.nodes.values())
    assert _said(row, 'result') == [f'fsck found no problems (exit 0); {STOREID} is back on every node']
    assert not [m for m in _said(row, 'fsck') if 'of its own' in m]


def test_a_check_that_logged_one_wants_a_repair(env):
    env.c.fsck_run = {'rc': 0, 'problems': 0, 'own': ['pass2: Internal logic failure while reading dir block 7']}
    row = run_job(env, 'datastore-fsck', _p(mode='check'))
    assert row['state'] == 'partial' and _held(env), row
    assert 'run a repair, or mount it with release' in row['error'], row['error']
    off = E.offline_of({'storeid': STOREID}, {n: _probe(env, n) for n in env.c.nodes})
    (it,) = E._offline_items(STOREID, off)
    assert it['code'] == 'fsck_errors_left' and 'run a repair, or mount it with release' in it['message']


def test_a_repair_past_the_job_that_logged_one_is_not_mounted_by_the_loop(env, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_opener', env.c.opener)
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    O.hold(env, id=OID, mode='repair')
    node = env.c.nodes['node1']
    node.results[STOREID] = dict(LAB_RESULT)
    node.fsck_own[STOREID] = [ICOUNT]
    t = H._managed_target(ocfs2_state.list_domains(CID)[0])
    H._look(t, H._Seen(CID, env.mgr))
    entry = H._cache[(CID, N.CLUSTER)]
    off = entry['datastores'][0]['offline']
    assert (off['clean'], off['own_errors']) == (False, 1), off
    assert [i for i in entry['items'] if i['code'] == 'fsck_errors_left']
    H._follow()
    assert ocfs2_state.list_jobs(CID) == [] and _held(env)
    # without it, the same result is the clean end the loop mounts
    node.fsck_own[STOREID] = []
    H._look(t, H._Seen(CID, env.mgr))
    assert H._cache[(CID, N.CLUSTER)]['datastores'][0]['offline']['clean'] is True
    H._follow()
    (row,) = ocfs2_state.list_jobs(CID)
    assert row['kind'] == 'datastore-mount' and row['state'] == 'done', row
