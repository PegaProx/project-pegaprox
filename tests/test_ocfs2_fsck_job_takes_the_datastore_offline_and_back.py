"""The filesystem check as a job (core/ocfs2_offline.py run_fsck) on the made-up cluster:

  * the storages on the mount off, the hold with its id in <storeid>.conf on every node, the
    unit disabled, the volume unmounted everywhere and checked free (the slot map on the fsck
    node only), confirm_step, then fsck on the chosen node and nowhere else
  * a clean end mounts it again: the conf without the hold, the unit, o2cb, the mount, a probe,
    and only the storages the job switched off come back on
  * errors left (a check that found some, a repair that could not fix all, a run stopped by a
    shutdown, a unit killed before its end) keep it offline with its storages off: partial
  * a busy mount, a start the node refuses, a run the node script refuses and one that never
    starts take everything back, in an order that works under the hold
  * a run longer than the job's wait goes on alone: the claim goes free, and only a result of
    this very hold mounts it later
  * a check run again on a held datastore that fails puts the earlier hold back
  * never -F, never a stop or a kill of the unit

MK Dec 2026
"""
import re

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_offline, ocfs2_state, ocfs2_steps

SID = 'ocfsdata'
CONF = F.datastore_conf_path(SID)
UNIT = f'pegaprox-ocfs2@{SID}.service'


def _p(**over):
    return dict({'storeid': SID, 'mode': 'check', 'node': None, 'remount': True}, **over)


@pytest.fixture
def env(db, monkeypatch):
    storages = [dict(s) for s in WITH_DATASTORE]
    # a second storage on the mount that the admin had switched off: it stays off
    storages.append({'storage': 'ocfsold', 'type': 'dir', 'path': f'/mnt/pve/{SID}/old', 'content': 'images',
                     'is_mountpoint': f'/mnt/pve/{SID}', 'shared': 1, 'disable': 1})
    e = make_env(monkeypatch, Cluster(domain=True), storages=storages)
    db_domain()
    O.honour_holds(monkeypatch)
    e.audits = []
    monkeypatch.setattr(FL, '_audit', lambda run, action, text: e.audits.append((action, text)))
    return e


def _storage(env, sid=SID):
    return next(s for s in env.pve.data['/storage'] if s['storage'] == sid)


def _kinds(env):
    return [c[1] for c in env.c.calls if c[0] != 'pve' and c[1] not in ('probe-health', 'probe-full')]


def _held(node):
    return 'OFFLINE=' in node.files.get(CONF, '')


def _back(env):
    for n, node in env.c.nodes.items():
        assert not _held(node) and node.units[UNIT][0] == 'enabled' and node.mounts.get(SID) == N.DATA, n
    assert 'disable' not in _storage(env)


def test_a_clean_check_takes_it_down_everywhere_runs_fsck_on_one_node_and_brings_it_back(env, monkeypatch):
    confirmed = []
    monkeypatch.setattr(FL.ha, 'confirm_step', lambda what: confirmed.append(what) or True)
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'done', row
    _back(env)
    # the admin's own disabled storage was never touched
    assert _storage(env, 'ocfsold')['disable'] == 1
    assert [w for m, w, _d in env.pve.writes] == [f'/storage/{SID}', f'/storage/{SID}']
    assert env.pve.writes[0][2] == {'disable': 1} and env.pve.writes[1][2] == {'delete': 'disable'}
    # the hold every node carried when fsck started, and the node it named
    (node, conf), = env.c.fsck_confs
    assert node == 'node1' and conf['OFFLINE'] == 'fsck' and re.fullmatch(r'[0-9a-f]{16}', conf['OFFLINE_ID'])
    assert (conf['FSCK_MODE'], conf['FSCK_NODE'], conf['REMOUNT'], conf['REENABLE']) == ('check', 'node1', '1', SID)
    assert env.c.fsck_started == [('node1', SID, 'check')]
    assert {c[0] for c in env.c.calls if c[1] == 'fsck:start'} == {'node1'}
    frees = {c[0]: c[2]['SLOTMAP'] for c in env.c.calls if c[1] == 'fsck:free'}
    assert frees == {'node1': '1', 'node2': '0', 'node3': '0'}
    kinds = _kinds(env)
    first = {k: kinds.index(k) for k in ('install', f'units:disable:{UNIT}', f'unmount:{SID}', 'fsck:free',
                                         'fsck:start', 'fsck:status')}
    assert sorted(first, key=first.get) == list(first), first
    # the mount of each node comes after the conf without the hold, and the probe after it
    assert max(i for i, k in enumerate(kinds) if k == f'mount:{SID}') < kinds.index('probe')
    assert confirmed == [f'OCFS2 fsck of {SID}']
    assert [a for a, _t in env.audits] == ['ocfs2.datastore.fsck'] and 'found no problems (exit 0)' in env.audits[0][1]


def test_a_repair_that_fixed_errors_comes_back(env):
    env.c.fsck_run = {'rc': 1, 'polls': 2}
    p = plan(env, 'datastore-fsck', _p(mode='repair'))
    assert p.type_text == [SID]
    row = run_job(env, 'datastore-fsck', _p(mode='repair'))
    assert row['state'] == 'done', row
    _back(env)
    assert env.c.fsck_started == [('node1', SID, 'repair')]


@pytest.mark.parametrize('mode,rc,said', [
    ('check', 4, 'run a repair'),
    ('repair', 4, f'could not fix every error (exit 4): {SID} stays offline. The log is '
                  f'/var/log/pegaprox/ocfs2-fsck-{SID}.log on node1'),
    ('check', 8, 'could not finish (exit 8)'),
    ('check', 1, 'run a repair'),
])
def test_errors_left_keep_it_offline_with_its_storages_off(env, mode, rc, said):
    env.c.fsck_run = {'rc': rc}
    row = run_job(env, 'datastore-fsck', _p(mode=mode))
    assert row['state'] == 'partial' and said in row['error'], row
    for node in env.c.nodes.values():
        assert _held(node) and node.units[UNIT][0] == 'disabled' and SID not in node.mounts
    assert _storage(env)['disable'] == 1
    assert 'fsck' in env.audits[-1][1] and said.split(':')[0] in env.audits[-1][1]
    # and a plain mount refuses it until a repair ends clean or the admin releases it
    assert [r['code'] for r in plan(env, 'datastore-mount', {'storeid': SID}).public()['refusals']] == \
        ['datastore_offline']


@pytest.mark.parametrize('state,said', [('stopped', 'stopped before fsck ended'),
                                        ('lost', 'without writing its result')])
def test_a_run_cut_short_is_never_clean(env, state, said):
    env.c.fsck_run = {'rc': 1, 'state': state}
    row = run_job(env, 'datastore-fsck', _p(mode='repair'))
    assert row['state'] == 'partial' and said in row['error'], row
    assert all(_held(node) for node in env.c.nodes.values()) and _storage(env)['disable'] == 1


def test_a_busy_mount_takes_everything_back_in_an_order_that_works(env):
    env.c.nodes['node2'].busy.add(SID)
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'failed' and 'busy' in row['error'] and 'rolled back' in row['error'], row
    assert 'Nothing was killed' in row['error'], row
    _back(env)
    assert not env.c.called('fsck:start') and not getattr(env.c, 'fsck_started', [])
    # the unit was enabled again only where the job disabled it, and the mount followed the conf
    kinds = _kinds(env)
    last_install = max(i for i, k in enumerate(kinds) if k == 'install')
    assert all(i > last_install for i, k in enumerate(kinds) if k == f'mount:{SID}')
    assert not any(c[2] == 'held' for c in env.c.calls if c[1] == f'mount:{SID}')


def test_a_start_the_node_refuses_takes_everything_back(env):
    env.c.fsck_start_refuse = f'{CONF} holds {SID} offline under another hold'
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'failed' and 'did not start fsck' in row['error'] and 'rolled back' in row['error'], row
    _back(env)


def test_a_run_the_node_script_refuses_takes_everything_back(env):
    env.c.fsck_run = {'state': 'refused'}
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'failed' and 'fsck refused on node1' in row['error'] and 'rolled back' in row['error'], row
    _back(env)


def test_a_refusal_with_the_way_out_reaches_the_job_whole(env):
    # the unit's reason of a lock domain left in dlmfs, which ends with what to do
    way = ('this node is still in the DLM domain of ocfsdata: dlmfs still holds its lock domain /dlm/'
           + 'B' * 32 + ' (3 lock file(s)), which a tunefs.ocfs2 or another OCFS2 tool left that did not end. With '
           'no OCFS2 tool running here, rm -r /dlm/' + 'B' * 32 + ' takes it away, as o2cb does when it goes '
           'offline; or reboot the node')
    env.c.fsck_run = {'state': 'refused', 'reason': way}
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    assert any(s['step'] == 'fsck' and s['message'].endswith(way) for s in row['steps']), row['steps']
    assert 'rm -r /dlm/' + 'B' * 32 + ' takes it away' in row['error']


def test_a_unit_that_never_runs_is_taken_back_after_its_grace(env):
    env.c.fsck_run = {'state': 'never'}
    # a clean result of an earlier hold is no run of this one
    env.c.nodes['node1'].results[SID] = O.result(oid='fedcba9876543210')
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'failed' and 'never started' in row['error'], row
    _back(env)
    polls = len(env.c.called('fsck:status'))
    assert polls == ocfs2_offline.FSCK_START_GRACE_S // ocfs2_offline.FSCK_POLL_S + 1


def test_a_long_run_goes_on_alone_and_only_its_own_result_mounts_it(env):
    env.c.fsck_run = {'polls': 1000}
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'done', row
    assert 'fsck runs on node1' in [s for s in row['steps'] if s['step'] == 'result'][0]['message']
    assert ocfs2_state.running_jobs(CID) == []
    assert len(env.c.called('fsck:status')) == ocfs2_offline.FSCK_JOB_WAIT_S // ocfs2_offline.FSCK_POLL_S + 1
    node = env.c.nodes['node1']
    assert all(_held(n) for n in env.c.nodes.values()) and node.fsck_units[SID] == 'activating'
    assert [r['code'] for r in plan(env, 'datastore-mount', {'storeid': SID}).public()['refusals']] == ['fsck_running']
    oid = env.c.fsck_confs[0][1]['OFFLINE_ID']
    # it ends: a result of another hold is no clean check, this hold's is
    node.fsck_pending.clear()
    node.fsck_units[SID] = 'inactive'
    node.results[SID] = O.result(oid='fedcba9876543210')
    assert [r['code'] for r in plan(env, 'datastore-mount', {'storeid': SID}).public()['refusals']] == \
        ['datastore_offline']
    node.results[SID] = O.result(oid=oid)
    pub = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert pub['ok'] and pub['confirm']['password'] is False
    assert run_job(env, 'datastore-mount', {'storeid': SID})['state'] == 'done'
    _back(env)


def test_without_remount_a_clean_check_leaves_it_offline(env):
    row = run_job(env, 'datastore-fsck', _p(remount=False))
    assert row['state'] == 'done', row
    for node in env.c.nodes.values():
        assert 'REMOUNT=0' in node.files[CONF] and SID not in node.mounts
    assert _storage(env)['disable'] == 1


def test_a_check_again_on_a_held_datastore_that_fails_puts_the_earlier_hold_back(env):
    O.hold(env, id='0123456789abcdef', mode='check')
    env.c.nodes['node1'].results[SID] = O.result(rc=4)
    before = {n: node.files[CONF] for n, node in env.c.nodes.items()}
    env.c.fsck_run = {'state': 'refused'}
    row = run_job(env, 'datastore-fsck', _p(mode='repair'))
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    assert {n: node.files[CONF] for n, node in env.c.nodes.items()} == before
    for node in env.c.nodes.values():
        assert node.units[UNIT][0] == 'disabled' and SID not in node.mounts
    assert _storage(env)['disable'] == 1
    assert not [w for w in env.pve.writes if w[2].get('delete') == 'disable']


def test_a_check_again_on_a_held_datastore_brings_it_back_when_the_repair_ends_clean(env):
    O.hold(env)
    env.c.nodes['node1'].results[SID] = O.result(rc=4)
    env.c.fsck_run = {'rc': 1}
    row = run_job(env, 'datastore-fsck', _p(mode='repair'))
    assert row['state'] == 'done', row
    _back(env)


def test_a_status_that_cannot_be_read_is_logged_once_and_waited_out(env):
    env.c.fail[('node1', 'fsck:status')] = ['no route to host', 'no route to host']
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'done', row
    said = [s for s in row['steps'] if s['state'] == 'warning' and 'could not be read' in s['message']]
    assert len(said) == 1


def test_a_reboot_of_the_fsck_node_gets_a_new_login_and_ends_as_cut_short(env, monkeypatch):
    # the lab: the fsck node rebooted while the job waited; its login broke for good, and the
    # job waited out its 600 s and said fsck runs on, although that fsck had been killed
    from _ocfs2_flows import FakeShell
    from pegaprox.core.nodejobs import NodeError
    shells, broken = [], []
    opener, orig_run = env.c.opener, FakeShell.run

    def open_(mgr, node):
        s = opener(mgr, node)
        shells.append(s)
        return s

    def run(self, script, data=None, timeout=None, limit=None):
        if self in broken:
            raise NodeError(f'node {self.node}: the connection was reset')
        out = orig_run(self, script, data, timeout, limit)
        if self.node == 'node1' and not broken and any(c[1] == 'fsck:start' for c in env.c.calls):
            # the node goes down right after the start: fsck killed, its unit gone with it
            broken.extend(s for s in shells if s.node == 'node1')
            n = env.c.nodes['node1']
            n.fsck_pending.pop(SID, None)
            n.fsck_units[SID] = 'inactive'
        return out
    monkeypatch.setattr(FL, '_opener', open_)
    monkeypatch.setattr(FakeShell, 'run', run)
    began = env.clock[0]
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'partial' and 'without writing its result' in row['error'], row
    assert any(s['message'].startswith('New login to node1') for s in row['steps'])
    assert env.clock[0] - began < ocfs2_offline.FSCK_JOB_WAIT_S
    assert all(_held(node) for node in env.c.nodes.values())
    # the status and the mount plan say to run the check again, not a repair
    said = [r['message'] for r in plan(env, 'datastore-mount', {'storeid': SID}).public()['refusals']]
    assert said and 'run the check again' in said[0] and 'killed' in said[0]


def test_nothing_ever_forces_stops_or_kills_the_check():
    # the step's own text, past the frame every step shares
    code = '\n'.join(ln for ln in ocfs2_steps._FSCK.splitlines() if not ln.lstrip().startswith('#'))
    assert not re.search(r'\bstop\b|\bkill\b|\s-F\b', code)
    assert '_sc start --no-block -- "$UNIT"' in code
    with open(F.os.path.join(F.packaging_dir(), 'ocfs2-fsck')) as fh:
        node_script = fh.read()
    runs = [ln for ln in node_script.splitlines() if re.search(r'^\s*fsck\.ocfs2\s', ln)]
    assert runs == ['fsck.ocfs2 -f "$answer" "$DEV$WWID" < /dev/null >> "$LOG" 2>&1 || rc=$?']
    # no unit action of a job may name the fsck unit
    with pytest.raises(ocfs2_steps.StepError):
        ocfs2_steps.units([f'stop:pegaprox-ocfs2-fsck@{SID}.service'])


def test_one_status_read_that_does_not_come_through_is_no_warning(env):
    # the lab: a clean check logged "could not be read: the step did not come to its end" for
    # its first read, in the second the unit started; the next read 15 s later was whole
    env.c.fail[('node1', 'fsck:status')] = ['the step did not come to its end (exit code 0, last line: unit active)']
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'done', row
    assert not [s for s in row['steps'] if s['state'] == 'warning'], row['steps']
