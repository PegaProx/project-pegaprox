"""The way back of a datastore an fsck or slot job held offline (core/ocfs2_offline.py,
core/ocfs2_flows.py):

  * a node that reboots while the job waits for fsck breaks the job's login to it: the job
    logs in to every node anew before it lifts the hold, so the datastore comes back on all of
    them; where a node gives no login yet nothing is written, the hold stays on every node
    with the clean result of this run, and the mount once the node answers needs no password
  * nodes left holding it differently by a bring-back that stopped half way (the same hold
    where one is left, fsck clean for it) get a mount that lifts it there, without a password,
    and the status loop starts it; different holds come back only with release
  * the mount after a hold, the one the status loop starts as well, waits for a sound domain
    as every other change does, and says why: a node not running o2cb, a node the DLM keeps
    without its being there, a datastore that hangs, a lock that waits too long

MK Dec 2026
"""
import logging

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_flows as FF
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_offline, \
    ocfs2_state

SID = 'ocfsdata'
CONF = F.datastore_conf_path(SID)
OID = '0123456789abcdef'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    O.honour_holds(monkeypatch)
    monkeypatch.setattr(FL.ha, 'confirm_step', lambda what: True)
    return e


def _held(node):
    return 'OFFLINE=' in node.files.get(CONF, '')


def _reboot_during_the_wait(env, monkeypatch, who='node2'):
    """`who` reboots once fsck runs: every login opened before answers 255 from then on, as a
    NodeShell whose connection broke does; a new login works. Returns the logins opened."""
    opened = []
    plain = env.c.opener

    def opener(mgr, node):
        s = plain(mgr, node)
        opened.append(s)
        return s
    monkeypatch.setattr(FL, '_opener', opener)
    broke = set()

    def on_call(node, script):
        if node == 'node1' and env.c.called('fsck:start') and not broke:
            broke.update(id(s) for s in opened if s.node == who)
    env.c.on_call = on_call
    run = FF.FakeShell.run

    def answer(self, script, data=None, timeout=None, limit=None):
        if id(self) in broke:
            env.c.calls.append((self.node, 'broken-login', None))
            return 255, '', 'SSHException'
        return run(self, script, data, timeout, limit)
    monkeypatch.setattr(FF.FakeShell, 'run', answer)
    return opened


def _p(**over):
    return dict({'storeid': SID, 'mode': 'check', 'node': None, 'remount': True}, **over)


def test_a_node_that_reboots_during_the_wait_gets_a_new_login_and_the_datastore_comes_back(env, monkeypatch):
    env.c.fsck_run = {'rc': 0, 'polls': 2}
    opened = _reboot_during_the_wait(env, monkeypatch)
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'done', row
    for n, node in env.c.nodes.items():
        assert not _held(node) and node.mounts.get(SID) == N.DATA, n
    # the login that broke was never used again
    assert [c for c in env.c.calls if c[1] == 'broken-login'] == []
    assert sum(1 for s in opened if s.node == 'node2') >= 2
    logins = [s for s in row['steps'] if s['step'] == 'login']
    assert len(logins) == 2 and logins[-1]['state'] == 'ok'


def test_a_node_without_a_login_yet_leaves_the_hold_on_every_node_and_the_mount_follows(env, monkeypatch):
    env.c.fsck_run = {'rc': 0, 'polls': 2}
    _reboot_during_the_wait(env, monkeypatch)
    real = FL._open

    def still_booting(run, mgr, nodes):
        if any(s['step'] == 'fsck' for s in (run.row() or {}).get('steps') or ()):
            env.c.fail[('node2', 'login')] = 'no route to host'
        return real(run, mgr, nodes)
    monkeypatch.setattr(FL, '_open', still_booting)
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'failed', row
    assert 'stays offline under its hold until every node answers again' in row['error']
    assert all(_held(node) for node in env.c.nodes.values())
    # nothing differs: the same hold everywhere, next to a clean result of it
    probes = FL._probe(env.mgr, list(env.c.nodes), {n: True for n in env.c.nodes}, full=False)
    off = ocfs2_eval.offline_of({'storeid': SID}, {n: p for n, p in probes.items() if p.get('readable')})
    assert off['differs'] is False and off['clean'] is True
    refused = plan(env, 'datastore-mount', {'storeid': SID}).public()['refusals']
    assert {(r['code'], r['node']) for r in refused} == {('node_unreadable', 'node2')}
    env.c.fail.pop(('node2', 'login'))
    monkeypatch.setattr(FL, '_open', real)
    p = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert p['ok'] and p['confirm']['password'] is False, p['refusals']


def test_a_slot_change_logs_in_anew_before_its_datastore_comes_back(env, monkeypatch):
    env.c.fsck_run = {'rc': 0, 'polls': 2}
    _reboot_during_the_wait(env, monkeypatch)
    row = run_job(env, 'datastore-slots', {'storeid': SID, 'slots': 12, 'stop_guests': False})
    assert row['state'] == 'done', row
    assert all(not _held(node) and node.mounts.get(SID) == N.DATA for node in env.c.nodes.values())


# ---------------------------------------------------------------------------
# nodes that hold it differently
# ---------------------------------------------------------------------------

def _half_way(env, other=None):
    """the hold of OID left on node1 and node3, node2 without it (a bring-back stopped half way),
    fsck clean for it on node1; other: node3 holds another one"""
    h = O.hold(env, id=OID, node='node1')
    env.c.nodes['node1'].results[SID] = O.result(oid=OID, problems=0)
    ds = ocfs2_state.list_domains(CID)[0]['datastores'][0]
    conf, _line = F.datastore_files(N.CLUSTER, ds)
    env.c.nodes['node2'].install(F.manifest(conf)[0])
    if other:
        conf, _line = F.datastore_files(N.CLUSTER, ds, offline=dict(h, id=other))
        env.c.nodes['node3'].install(F.manifest(conf)[0])
    return h


def test_a_bring_back_that_stopped_half_way_is_finished_without_a_password(env):
    _half_way(env)
    p = plan(env, 'datastore-mount', {'storeid': SID})
    pub = p.public()
    assert pub['ok'] and pub['confirm']['password'] is False, pub['refusals']
    (info,) = [i for i in pub['infos'] if i['code'] == 'offline_state_differs']
    assert 'node1, node3 with a hold, node2 without' in info['message']
    assert 'this mount lifts it there and brings ocfsdata back on every node' in info['message']
    row = run_job(env, 'datastore-mount', {'storeid': SID})
    assert row['state'] == 'done', row
    assert all(not _held(node) and node.mounts.get(SID) == N.DATA for node in env.c.nodes.values())


def test_different_holds_come_back_only_as_a_release(env):
    _half_way(env, other='fedcba9876543210')
    pub = plan(env, 'datastore-mount', {'storeid': SID}).public()
    assert 'offline_state_differs' in [r['code'] for r in pub['refusals']]
    msg = next(r['message'] for r in pub['refusals'] if r['code'] == 'offline_state_differs')
    assert 'with different holds' in msg and 'Mount with release lifts what is left on every node' in msg
    pub = plan(env, 'datastore-mount', {'storeid': SID, 'release': True}).public()
    assert pub['ok'] and pub['confirm']['password'] is True, pub['refusals']
    assert 'offline_state_differs' in [w['code'] for w in pub['warnings']]
    row = run_job(env, 'datastore-mount', {'storeid': SID, 'release': True})
    assert row['state'] == 'done', row
    assert not any(_held(node) for node in env.c.nodes.values())


def test_the_status_loop_finishes_a_half_way_bring_back_but_not_different_holds(env, monkeypatch):
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    base = {'reason': 'fsck', 'running': False, 'clean': True, 'remount': True, 'differs': True, 'id': OID}
    entry = {'managed': True, 'checked_at': 1000.0, 'domain': N.CLUSTER,
             'datastores': [{'storeid': SID, 'offline': dict(base, mixed=True)}]}
    assert ocfs2_offline.follow(CID, entry, now=1001.0) == (False, None)
    _half_way(env)
    entry['datastores'][0]['offline'] = dict(base, mixed=False)
    due, view = ocfs2_offline.follow(CID, entry, now=1001.0)
    assert due is True and view and view['state'] == 'done', view


def test_the_status_names_the_way_out_of_nodes_that_disagree(env):
    _half_way(env)
    probes = FL._probe(env.mgr, list(env.c.nodes), {n: True for n in env.c.nodes}, full=False)
    off = ocfs2_eval.offline_of({'storeid': SID}, probes)
    assert off['differs'] and not off['mixed'] and ocfs2_eval.offline_view(off)['mixed'] is False
    (it,) = ocfs2_eval._offline_items(SID, off)
    assert it['message'].endswith('Mount brings it back on every node, as fsck ended clean for that hold.')


# ---------------------------------------------------------------------------
# only into a sound domain
# ---------------------------------------------------------------------------

def _with_items(monkeypatch, *extra):
    plain = ocfs2_eval.health

    def health(*a, **kw):
        res = plain(*a, **kw)
        res['items'] = list(res['items']) + [dict(i) for i in extra]
        return res
    monkeypatch.setattr(ocfs2_eval, 'health', health)
    return plain


@pytest.mark.parametrize('code,severity,refused', [
    ('dlm_node_not_evicted', 'critical', True), ('datastore_hanging', 'critical', True),
    ('lock_wait_long', 'critical', True), ('lock_wait_long', 'warning', False), ('o2cb_not_running', 'critical', True),
    ('heartbeat_node_missing', 'warning', True), ('fill_level', 'warning', False)])
def test_the_mount_after_a_hold_waits_for_a_sound_domain_and_says_why(env, monkeypatch, code, severity, refused):
    O.hold(env, id=OID, node='node1')
    env.c.nodes['node1'].results[SID] = O.result(oid=OID, problems=0)
    _with_items(monkeypatch, {'code': code, 'severity': severity, 'message': f'What {code} says.', 'node': 'node3'})
    pub = plan(env, 'datastore-mount', {'storeid': SID}).public()
    got = [r for r in pub['refusals'] if r['code'] == code]
    if not refused:
        assert pub['ok'] and not got, pub['refusals']
        return
    assert [(r['message'], r['node']) for r in got] == \
        [(f'What {code} says. {SID} is mounted again once the domain is sound.', 'node3')]


def test_the_status_loop_starts_no_mount_into_an_unsound_domain_and_logs_why(env, monkeypatch, caplog):
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    O.hold(env, id=OID, node='node1')
    env.c.nodes['node1'].results[SID] = O.result(oid=OID, problems=0)
    plain = _with_items(monkeypatch, {'code': 'dlm_node_not_evicted', 'severity': 'critical', 'node': 'node3',
                                      'message': 'The DLM of ocfsdata on node1, node2 still counts node3 as a member.'})
    with caplog.at_level(logging.INFO, logger='pegaprox.core.ocfs2_flows'):
        assert FL.start_unattended('datastore-mount', CID, {'storeid': SID}) is None
    assert ocfs2_state.list_jobs(CID) == []
    assert 'still counts node3 as a member. ocfsdata is mounted again once the domain is sound.' in caplog.text
    # once it is sound, the same call mounts it
    monkeypatch.setattr(ocfs2_eval, 'health', plain)
    view = FL.start_unattended('datastore-mount', CID, {'storeid': SID})
    assert view and view['state'] == 'done', view


def test_the_job_itself_leaves_the_hold_when_the_domain_went_unsound_during_the_check(env, monkeypatch):
    """a node came back inside the dead time while fsck ran: the job's own mount waits as well,
    the hold stays on every node, and the status loop mounts once the domain is sound"""
    env.c.fsck_run = {'rc': 0, 'polls': 2}
    plain = ocfs2_eval.health
    bad = {'code': 'dlm_node_not_evicted', 'severity': 'critical', 'node': 'node3',
           'message': 'The DLM of ocfsdata on node1, node2 still counts node3 as a member.'}

    def health(*a, **kw):
        res = plain(*a, **kw)
        if env.c.called('fsck:start'):
            res['items'] = list(res['items']) + [dict(bad)]
        return res
    monkeypatch.setattr(ocfs2_eval, 'health', health)
    row = run_job(env, 'datastore-fsck', _p())
    assert row['state'] == 'partial', row
    assert ('fsck found no problems (exit 0); ocfsdata stays offline under its hold, as the mount after it waits: The '
            'DLM of ocfsdata on node1, node2 still counts node3 as a member. ocfsdata is mounted again once the domain '
            'is sound.') in row['error']
    assert all(_held(node) and SID not in node.mounts for node in env.c.nodes.values())
    assert not env.c.called(f'mount:{SID}')
    monkeypatch.setattr(ocfs2_eval, 'health', plain)
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    view = FL.start_unattended('datastore-mount', CID, {'storeid': SID})
    assert view and view['state'] == 'done', view
