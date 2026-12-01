"""What a kernel check (core/ocfs2_kq.py) leaves on a node when something goes wrong on the
way, on the fake domain of _ocfs2_flows:

  * a node that rebooted during the soak never passes it, also when it comes back on the same
    kernel, when the last looks could not read it, or when it rebooted right after the last look
  * the pins are read before the pin step writes, noted as PegaProx's and taken back even when
    the pin's answer goes missing; a node whose pins did not go back stays in maintenance
  * a pin a check left behind is said by the status and lifted by the guard
  * after a failed check the node goes back to its pinned kernel even when the kernel that
    failed does not let go of the domain, and the scratch files go once it is back
  * a reboot that was never sent, or that the node never did, puts things back; once a reboot
    went out, nothing is taken back on a node that may run another kernel
  * the guard notes its pin before it pins, and a note whose pin someone lifted goes
  * a domain from before the guard has it off

MK Dec 2026
"""
import logging
import types

import pytest

import _ocfs2_kq as KQ
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, run_job
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_eval, ocfs2_flows as FL, ocfs2_kq as K, ocfs2_state
from test_ocfs2_kernel_pin_guard_pins_only_what_it_set import _look
from test_ocfs2_luns_table_keeps_one_ordered_region_list import _hb, _old_domain, older  # noqa: F401

CANDIDATE = '7.0.14-26-pve'      # what node2 boots next, and what node1 runs
OLD = '7.0.6-2-pve'              # what node2 runs


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return KQ.make(monkeypatch, e)


def params(**over):
    p = {'node': 'node2', 'kernel': CANDIDATE, 'soak_minutes': 15, 'return_guests': False}
    p.update(over)
    return p


def _after_reboot(env, fn, nth=1):
    """fn(node) right after the nth reboot the job sends."""
    real = env.mgr.reboot_node_now.side_effect
    seen = []

    def reboot(node):
        got = real(node)
        seen.append(node)
        if len(seen) == nth:
            fn(node)
        return got
    env.mgr.reboot_node_now.side_effect = reboot


def _crash(env, node):
    """A crash and the boot after it, as a panic of the kernel brings them."""
    env.mgr.reboot_node_now.side_effect(node)


def _soak_looks(monkeypatch, fn):
    """fn(now, until) after every look of the soak that read the node."""
    real = ocfs2_eval.health

    def health(target, probes, **kw):
        got = real(target, probes, **kw)
        run = next(iter(ocfs2_state.list_jobs(CID)), None)
        until = (ocfs2_state.get_kernel_run(run['id']) or {}).get('soak_until') if run else None
        if until:
            fn(K._now(), until)
        return got
    monkeypatch.setattr(ocfs2_eval, 'health', health)


# --- the soak ---------------------------------------------------------------------------------

def test_a_crash_in_the_soak_back_on_the_same_kernel_fails_it(env, monkeypatch):
    # the running kernel of node1 is pinned for the check: a crash brings it back on it, only
    # the boot id tells
    crashed = []
    _soak_looks(monkeypatch, lambda now, until: crashed or crashed.append(_crash(env, 'node1')))
    row = run_job(env, 'kernel-qualify', params(node='node1', kernel=None))
    assert row['state'] == 'failed' and 'soak failed: node1 rebooted during the soak' in row['error'], row
    entry = ocfs2_state.list_kernel_checks(CID)[0]
    assert (entry['kernel'], entry['result']) == (CANDIDATE, 'bad') and 'soak' not in entry['checks']


def test_a_crash_back_on_the_pinned_kernel_fails_the_soak_and_the_node_stays_pinned(env, monkeypatch):
    crashed = []
    _soak_looks(monkeypatch, lambda now, until: crashed or crashed.append(_crash(env, 'node2')))
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and f'node2 rebooted during the soak: it runs {OLD} now' in row['error'], row
    assert ocfs2_state.list_kernel_checks(CID)[0]['result'] == 'bad'
    st = env.c.kstate['node2']
    assert (st['running'], st['pin'], st['nextpin']) == (OLD, OLD, '-')
    assert ocfs2_state.list_kernel_pins(CID)['node2']['reason'] == 'failed'


def test_blind_looks_at_the_end_never_pass_a_soak(env, monkeypatch):
    # node1 crashes shortly before the end and cannot be read twice: the soak waits for a look
    # that reads it, and that one sees another boot
    blind = []
    real = FL._probe

    def probe(mgr, nodes, online, full=False):
        got = real(mgr, nodes, online, full=full)
        if blind and 'node1' in got:
            blind.pop()
            got['node1'] = {'readable': False, 'error': 'no route to host'}
        return got
    monkeypatch.setattr(FL, '_probe', probe)

    def look(now, until):
        if until - now < 2 * K.SOAK_EVERY and not blind and not env.c.called('reboot', 'node1')[1:]:
            _crash(env, 'node1')
            blind.extend([1, 1])
    _soak_looks(monkeypatch, look)
    row = run_job(env, 'kernel-qualify', params(node='node1', kernel=None))
    assert row['state'] == 'failed' and 'soak failed: node1 rebooted during the soak' in row['error'], row
    assert blind == []


def test_a_reboot_right_after_the_last_look_is_seen_before_the_entry(env, monkeypatch):
    done = []

    def look(now, until):
        if now >= until and not done:
            done.append(_crash(env, 'node2'))
    _soak_looks(monkeypatch, look)
    row = run_job(env, 'kernel-qualify', params())
    assert done and row['state'] == 'failed' and f'it runs {OLD} now' in row['error'], row
    assert ocfs2_state.list_kernel_checks(CID)[0]['result'] == 'bad'


# --- the pins and their note -------------------------------------------------------------------

def test_the_pins_are_read_and_noted_before_the_pin_step_writes(env):
    seen = []
    _after_reboot(env, lambda node: seen.append(ocfs2_state.list_kernel_pins(CID).get(node)))
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'done', row
    assert (seen[0]['kernel'], seen[0]['reason'], seen[0]['held']) == (OLD, 'check', CANDIDATE)
    seq = KQ.kinds(env, 'node2')
    assert seq.index('kernel:read') < seq.index('kernel:pin')
    # passed: the pins as they were, and no note of a pin left
    assert ocfs2_state.list_kernel_pins(CID) == {}


def test_a_pin_whose_answer_goes_missing_is_taken_back(env):
    env.c.answer_lost = {('node2', 'kernel:pin')}
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    st = env.c.kstate['node2']
    assert (st['pin'], st['nextpin']) == ('-', '-')
    unpin = [c[2] for c in env.c.calls if c[1] == 'kernel:unpin'][-1]
    assert (unpin['BEFORE'], unpin['EXPECT']) == ('-', OLD)
    assert 'reboot' not in KQ.kinds(env, 'node2') and 'node2' not in env.mgr.nodes_in_maintenance
    assert ocfs2_state.list_kernel_pins(CID) == {}


def test_a_pin_the_node_had_comes_back_when_the_pin_answer_goes_missing(env):
    # the guard's pin was there: read before the pin step wrote, so the way back knows it
    env.c.kstate['node2']['pin'] = OLD
    ocfs2_state.put_kernel_pin(CID, 'node2', kernel=OLD, reason='guard', held=CANDIDATE)
    env.c.answer_lost = {('node2', 'kernel:pin')}
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    assert (env.c.kstate['node2']['pin'], env.c.kstate['node2']['nextpin']) == (OLD, '-')
    pin = ocfs2_state.list_kernel_pins(CID)['node2']
    assert (pin['kernel'], pin['reason'], pin['held']) == (OLD, 'guard', CANDIDATE)


def test_a_node_whose_pins_did_not_go_back_stays_in_maintenance(env):
    env.c.answer_lost = {('node2', 'kernel:pin')}
    env.c.fail[('node2', 'kernel:unpin')] = 'proxmox-boot-tool: exit 2'
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'rollback incomplete' in row['error'], row
    assert 'node2' in env.mgr.nodes_in_maintenance
    assert 'maintenance:exit:checked' not in KQ.kinds(env, 'node2')
    # the status names the one-time pin left on it
    look, _d = _look(env, maintenance=('node2',))
    it = next(i for i in K.items(look)[0] if i['code'] == 'kq_interrupted')
    assert f'one-time pin {CANDIDATE}' in it['message']


def test_a_pin_a_passed_check_could_not_take_away_stays_in_the_status_and_the_guard_lifts_it(env):
    env.c.fail[('node2', 'kernel:unpin')] = 'proxmox-boot-tool: exit 2'
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'partial' and 'the pins did not go back' in row['error'], row
    assert ocfs2_state.list_kernel_checks(CID)[0]['result'] == 'ok'
    run = ocfs2_state.get_kernel_run(row['id'])
    assert run['step'] == 'finish'
    pin = ocfs2_state.list_kernel_pins(CID)['node2']
    assert (pin['kernel'], pin['reason']) == (OLD, 'check')
    look, _d = _look(env)
    items, _u, view, _c = K.items(look)
    it = next(i for i in items if i['code'] == 'kq_interrupted')
    assert f'pinned to {OLD}' in it['message'] and it['node'] == 'node2'
    # the kernel the node would boot without the pin is tested now: the guard lifts it
    assert view['guard']['node2'] == {'action': 'lift', 'kernel': OLD, 'held': '', 'hold': False}
    assert K.node_kernels(look.readable['node2'], ocfs2_state.kernel_entries(CID), CID, pin)['pin']['reason'] == \
        f'pinned by the kernel check of {CANDIDATE}'


def test_a_node_back_from_a_kernel_that_did_not_start_is_told_to_keep_its_pin(env):
    env.c.dies.add('node2')
    row = run_job(env, 'kernel-qualify', params())
    assert ocfs2_state.get_kernel_run(row['id'])['step'] == 'not_back'
    # someone picked the old kernel in the boot menu: the boot cleanup took the one-time pin away
    env.c.dies.discard('node2')
    env.c.fail.pop(('node2', 'login'), None)
    env.c.kstate['node2'].update(running=OLD, nextpin='-')
    look, _d = _look(env, maintenance=('node2',))
    it = next(i for i in K.items(look)[0] if i['code'] == 'kq_interrupted')
    assert f'pinned to {OLD}' in it['message'] and 'Keep the pin until' in it['message']
    assert 'unpin' not in it['message']


# --- the way back after a failed check -------------------------------------------------------------

def test_a_failed_kernel_that_does_not_let_go_of_the_domain_still_reboots_into_the_pinned_one(env):
    env.c.kq_stale.add('node1')
    # the unmount of the leave works, the one on the way back does not
    env.c.fail[('node2', 'unmount:ocfsdata')] = [None, 'target is busy']
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'cross_io failed' in row['error'] and 'pinned to it' in row['error'], row
    st = env.c.kstate['node2']
    assert (st['running'], st['pin']) == (OLD, OLD)
    assert KQ.kinds(env, 'node2').count('reboot') == 2
    steps = [s['message'] for s in ocfs2_state.get_job(row['id'])['steps'] if s['state'] == 'failed']
    assert any('leaves the domain with the reboot' in m for m in steps), steps
    assert 'node2' not in env.mgr.nodes_in_maintenance


def test_scratch_files_a_failed_kernel_keeps_go_once_the_node_is_back(env):
    env.c.kq_stale.add('node1')
    env.c.fail[('node2', 'kq:clean')] = ['Input/output error']
    env.c.fail[('node1', 'kq:clean')] = ['Input/output error']
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'pinned to it' in row['error'] and 'scratch' not in row['error'], row
    assert env.c.scratch == {}
    assert KQ.kinds(env, 'node2').count('reboot') == 2


def test_scratch_files_that_stay_are_named(env):
    env.c.kq_stale.add('node1')
    env.c.fail[('node2', 'kq:clean')] = ['Input/output error'] * 2
    env.c.fail[('node1', 'kq:clean')] = ['Input/output error'] * 2
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and f'the scratch files stay in .pegaprox/kq-{row["id"]}/ on ocfsdata' in \
        row['error'], row
    assert ocfs2_state.get_kernel_run(row['id'])['step'] == 'failed'


# --- reboots that do not happen, and what follows one ------------------------------------------------

def test_a_reboot_that_was_never_sent_is_taken_back(env):
    env.mgr.reboot_node_now.side_effect = lambda node: (False, 'the reboot was not sent (SSHException)')
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'was not sent' in row['error'] and 'rolled back' in row['error'], row
    assert (env.c.kstate['node2']['pin'], env.c.kstate['node2']['nextpin']) == ('-', '-')
    assert 'node2' not in env.mgr.nodes_in_maintenance


def test_a_node_that_never_rebooted_gets_its_pins_back_and_its_place(env):
    env.c.stays.add('node2')
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'node2 did not reboot within 20 minutes' in row['error'], row
    st = env.c.kstate['node2']
    assert (st['running'], st['pin'], st['nextpin']) == (OLD, '-', '-')
    seq = KQ.kinds(env, 'node2')
    assert seq[seq.index('reboot'):][-1] == 'maintenance:exit:checked' and 'units:leave-release' in seq
    assert not ocfs2_state.list_kernel_checks(CID)


def test_a_node_that_does_not_reboot_after_a_failed_check_keeps_its_pin_and_its_maintenance(env):
    env.c.kq_stale.add('node1')
    real = env.mgr.reboot_node_now.side_effect

    def reboot(node):
        # the reboot back from the failed kernel never happens
        if env.c.called('reboot', node):
            env.c.stays.add(node)
        return real(node)
    env.mgr.reboot_node_now.side_effect = reboot
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'failed its check, and node2 did not reboot' in row['error'], row
    st = env.c.kstate['node2']
    assert (st['running'], st['pin']) == (CANDIDATE, OLD)
    seq = KQ.kinds(env, 'node2')
    assert 'kernel:unpin' not in seq and 'node2' in env.mgr.nodes_in_maintenance
    # the pin it keeps was noted as kept before the way back began
    pin = ocfs2_state.list_kernel_pins(CID)['node2']
    assert (pin['kernel'], pin['reason'], pin['held']) == (OLD, 'failed', CANDIDATE)


def test_nothing_is_taken_back_once_the_reboot_went_out(env, monkeypatch):
    # sshd comes up late: the first logins after the reboot fail, the next would work
    real, refused = FL._opener, []

    def opener(mgr, node):
        if node == 'node2' and env.c.called('reboot', 'node2') and len(refused) < K.LOGIN_TRIES:
            refused.append(node)
            from pegaprox.core.nodejobs import NodeError
            raise NodeError('node2: Connection refused')
        return real(mgr, node)
    monkeypatch.setattr(FL, '_opener', opener)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'was rebooted and stays in maintenance' in row['error'], row
    seq = KQ.kinds(env, 'node2')
    after = seq[seq.index('reboot'):]
    assert 'kernel:unpin' not in after and 'units:leave-release' not in after
    assert 'node2' in env.mgr.nodes_in_maintenance
    # the pin the check set keeps the node off the candidate at its next boot
    assert env.c.kstate['node2']['pin'] == OLD and ocfs2_state.list_kernel_pins(CID)['node2']['reason'] == 'check'


def test_guests_that_moved_for_a_check_that_stopped_at_maintenance_come_back(env):
    env.stuck = [{'vmid': 102, 'name': 'db', 'error': 'no target'}]
    row = run_job(env, 'kernel-qualify', params(return_guests=True))
    assert row['state'] == 'failed' and 'did not move' in row['error']
    assert env.moved == [(101, 'node2', False)]


class _Chan:
    def __init__(self, fails):
        self.fails = fails

    def get_pty(self):
        pass

    def settimeout(self, t):
        pass

    def exec_command(self, cmd):
        if self.fails:
            raise EOFError('the connection went with the reboot')


class _Ssh:
    def __init__(self, transport):
        self.transport = transport

    def exec_command(self, cmd, timeout=None):
        return None, None, None

    def get_transport(self):
        return self.transport

    def close(self):
        pass


@pytest.mark.parametrize('transport,sent', [
    (None, False),
    (types.SimpleNamespace(open_session=lambda: (_ for _ in ()).throw(EOFError('ChannelException'))), False),
    (types.SimpleNamespace(open_session=lambda: _Chan(True)), True),
])
def test_reboot_now_says_sent_only_once_the_command_went_out(monkeypatch, transport, sent):
    from pegaprox.core import ha_transport, manager as MG
    m = object.__new__(MG.PegaProxManager)
    m.logger, m.id = logging.getLogger('test'), 'c1'
    m._get_node_ip = lambda node: '10.0.0.12'
    m._ssh_connect = lambda ip, failure=None: _Ssh(transport)
    monkeypatch.setattr(MG, '_read_capped', lambda f: '0\n')
    monkeypatch.setattr(ha_transport, 'guard_ssh', lambda *a, **kw: False)
    got, why = m.reboot_node_now('node2')
    assert got is sent and (why == '' if sent else why.startswith('the reboot was not sent')), why


# --- the guard's own notes ----------------------------------------------------------------------

def test_the_guard_notes_its_pin_before_it_pins(env):
    ocfs2_state.put_kernel_check(CID, OLD, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    env.c.answer_lost = {('node2', 'kernel:pin')}
    row = run_job(env, 'kernel-guard', {'node': 'node2', 'action': 'pin', 'kernel': OLD})
    assert row['state'] == 'failed', row
    # the pin is on the node: the note says it is PegaProx's
    assert env.c.kstate['node2']['pin'] == OLD
    assert ocfs2_state.list_kernel_pins(CID)['node2']['reason'] == 'guard'


def test_a_guard_pin_the_node_took_back_leaves_no_note(env):
    ocfs2_state.put_kernel_check(CID, OLD, node='node2', result='ok', checks=['modules'], soak_minutes=15)
    env.c.fail[('node2', 'kernel:readback')] = 'once'
    row = run_job(env, 'kernel-guard', {'node': 'node2', 'action': 'pin', 'kernel': OLD})
    assert row['state'] == 'failed' and env.c.kstate['node2']['pin'] == '-'
    assert ocfs2_state.list_kernel_pins(CID) == {}


def test_a_note_of_a_pin_someone_lifted_goes(env):
    ocfs2_state.put_kernel_pin(CID, 'node2', kernel=OLD, reason='guard', held=CANDIDATE)
    look, _d = _look(env)
    view = K.items(look)[2]
    assert set(view['stale']) == {'node2'}
    # written again since the look: that note stays
    from pegaprox.core.db import get_db
    get_db().conn.execute("UPDATE ocfs2_kernel_pins SET pinned_at = '2026-12-01T10:00:00+00:00'")
    get_db().conn.commit()
    K.forget_stale(CID, {'views': {K.KEY: view}})
    assert 'node2' in ocfs2_state.list_kernel_pins(CID)
    view = K.items(_look(env)[0])[2]
    K.forget_stale(CID, {'views': {K.KEY: view}})
    assert ocfs2_state.list_kernel_pins(CID) == {}
    # a node that carries the pin keeps its note, and so does one a guard job pins right now
    ocfs2_state.put_kernel_pin(CID, 'node2', kernel=OLD, reason='guard', held=CANDIDATE)
    job = ocfs2_state.start_job(CID, 'kernel-guard', 'domain:x', 'here:1', 300)
    assert K.items(_look(env)[0])[2]['stale'] == {}
    ocfs2_state.finish_job(job, 'done', '')
    env.c.kstate['node2']['pin'] = OLD
    assert K.items(_look(env)[0])[2]['stale'] == {}


def test_the_status_loop_drops_the_notes_the_look_found_gone(env, monkeypatch):
    calls = []
    monkeypatch.setattr(K, 'forget_stale', lambda cid, e: calls.append((cid, e['domain'])))
    monkeypatch.setattr(K, 'start_due', lambda cid, mgr, e: None)
    monkeypatch.setattr(H, '_cache', {(CID, 'ppa'): {'managed': True, 'domain': 'ppa', 'views': {K.KEY: {}}},
                                      (CID, 'ppb'): {'managed': False, 'domain': 'ppb'}})
    # with OCFS2 changes switched off as well: the notes are PegaProx's own
    ocfs2_state.save_switch('ocfs2_enabled', False)
    H._kernels()
    assert calls == [(CID, 'ppa')]


# --- the guard on a domain from before it -------------------------------------------------------

def test_a_database_from_before_the_kernel_columns_has_the_guard_off(db, older):
    name = _old_domain(older, 1, _hb(1, [0, 1, 2]))
    older.commit()
    db._init_db()
    d = ocfs2_state.get_domain(name, 'c1')
    assert (d['kernel_pin_guard'], d['kernel_check'], d['kernel_check_node'], d['kernel_check_kernel']) == (
        False, 'later', '', '')
