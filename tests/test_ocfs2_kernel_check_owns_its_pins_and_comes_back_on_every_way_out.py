"""What a kernel check (core/ocfs2_kq.py) leaves on a node when something goes wrong on the
way, on the fake domain of _ocfs2_flows:

  * a node that rebooted during the soak never passes it, also when it comes back on the same
    kernel, when the last looks could not read it, or when it rebooted right after the last look
  * only an answer of the node's script rates a kernel. A check without one waits for the
    node: read again in another boot than it came up in, at once or a few looks later, on the
    pinned kernel or on the same one, it failed that check, and a node back on the pinned
    kernel is not rebooted twice; a one-time pin left on it goes first, and one that does
    not go stops the way back before any reboot. Read in the same boot, or not read again within
    SOAK_BLIND_FOR, a command the lease held back, a node the soak cannot read for that long,
    or a failure seen by a job that lost its lease ends the job unrated, the node in
    maintenance under its pin; looks that cannot read the node for a while, in the same
    boot, do not end the soak
  * the pins are read before the pin step writes, noted as PegaProx's and taken back even when
    the pin's answer goes missing; a node whose pins did not go back stays in maintenance; a
    pin set between the read and the pin step stays, and the check stops before any reboot
  * a pin a check left behind is said by the status and lifted by the guard
  * after a failed check the node goes back to its pinned kernel even when the kernel that
    failed does not let go of the domain, and the scratch files go once it is back
  * a reboot that was never sent, or that the node never did, puts things back, and so does a
    guest that moved onto the node before the reboot; once a reboot went out, nothing is taken
    back on a node that may run another kernel, and a failed kernel whose way back stopped is
    told to keep its pin
  * a job that lost its lease or runs on a standby leaves the maintenance as it is; one whose
    maintenance entry raised takes it back; every login of a check is closed; another node of
    the domain taken into maintenance after the plan stops the check before its own entry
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
from pegaprox.core import ocfs2_eval, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_kq as K, ocfs2_state, ocfs2_steps
from _ocfs2_flows import plan
from test_ocfs2_kernel_pin_guard_pins_only_what_it_set import _look
from test_ocfs2_luns_table_keeps_one_ordered_region_list import _hb, _old_domain, older  # noqa: F401

CANDIDATE = '7.0.14-26-pve'      # what node2 boots next, and what node1 runs
OLD = '7.0.6-2-pve'              # what node2 runs
ADMIN_PIN = '6.17.13-21-pve'     # a pin an admin sets by hand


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


def _job_id():
    return next(iter(ocfs2_state.list_jobs(CID)), {}).get('id')


def _blind(monkeypatch, looks):
    """The probes of the soak in turn: True for one that cannot read node2, False for one
    that reads it; past the end of `looks` every one reads it. The list empties as it goes."""
    real, left = FL._probe, list(looks)

    def probe(mgr, nodes, online, full=False):
        got = real(mgr, nodes, online, full=full)
        if left and 'node2' in got and (ocfs2_state.get_kernel_run(_job_id()) or {}).get('step') == 'soak' and \
                left.pop(0):
            got['node2'] = {'readable': False, 'error': 'no route to host'}
        return got
    monkeypatch.setattr(FL, '_probe', probe)
    return left


def _unrated_and_pinned(env, row):
    """No entry, node2 on the candidate in maintenance under the check's pin, and the status
    saying so."""
    assert not ocfs2_state.list_kernel_checks(CID)
    st = env.c.kstate['node2']
    assert (st['running'], st['pin'], st['nextpin']) == (CANDIDATE, OLD, '-')
    assert ocfs2_state.list_kernel_pins(CID)['node2']['reason'] == 'check'
    assert 'node2' in env.mgr.nodes_in_maintenance and KQ.kinds(env, 'node2').count('reboot') == 1
    run = ocfs2_state.get_kernel_run(row['id'])
    assert run['result'] == '' and run['pinned'] is None
    look, _d = _look(env, maintenance=('node2',))
    it = next(i for i in K.items(look)[0] if i['code'] == 'kq_interrupted')
    assert 'is in maintenance' in it['message'] and f'pinned to {OLD}' in it['message'], it
    assert 'stopped at stopped' not in it['message']


def test_looks_that_cannot_read_the_node_in_the_same_boot_do_not_end_the_soak(env, monkeypatch):
    # four looks in a row, 8 minutes, less than the bound; then two that read it, and four
    # more: the bound counts from the last look that read the node
    left = _blind(monkeypatch, [True] * 4 + [False] * 2 + [True] * 4)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'done' and left == [], row
    assert ocfs2_state.list_kernel_checks(CID)[0]['result'] == 'ok'


def test_a_node_the_soak_cannot_read_for_too_long_ends_the_job_unrated(env, monkeypatch):
    _blind(monkeypatch, [True] * 10 ** 4)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and f'node2 could not be read for {K.SOAK_BLIND_FOR // 60} minutes' in \
        row['error'] and 'is not rated' in row['error'] and 'stays in maintenance' in row['error'], row
    _unrated_and_pinned(env, row)
    # the job gave up once the bound was over, not before and not much later
    blind = env.clock_kq[0] - (ocfs2_state.get_kernel_run(row['id'])['soak_until'] - 15 * 60)
    assert K.SOAK_BLIND_FOR <= blind < K.SOAK_BLIND_FOR + K.SOAK_EVERY, blind
    gone = [s for s in ocfs2_state.get_job(row['id'])['steps'] if s['state'] == 'failed']
    assert gone and 'could not be read' in gone[0]['message']


@pytest.mark.parametrize('node,key', [('node2', 'kq:modules'), ('node1', 'kq:verify'), ('node2', 'kq:kmsg')])
def test_a_check_without_an_answer_rates_nothing(env, node, key):
    # carried out on the node, the answer lost on the way back
    env.c.answer_lost = {(node, key)}
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and f'{node} gave no answer' in row['error'] and 'is not rated' in row['error'], row
    assert 'stays in maintenance' in row['error'] and 'rolled back' not in row['error']
    _unrated_and_pinned(env, row)
    # the scratch files of the cross-node checks go all the same
    assert env.c.scratch == {}


def _goes_down(env, monkeypatch, node, after, blind=0, crash=True):
    """The first kq call of `node` after its `after` call takes the node down (the test
    loses that answer with answer_lost), and with crash the node boots again as a panic
    brings it. The next `blind` probes, or all of them with blind=None, cannot read it.
    Returns ([the clock when it went down], [the blind probes left])."""
    kq, down, left = ocfs2_steps.SCRIPTS['kq'], [], []
    real = FL._probe

    def on_call(n, script):
        if n == node and script == kq and env.c.called(after, node) and not down:
            down.append(env.clock_kq[0])
            if crash:
                _crash(env, node)
            left.append(blind)
    env.c.on_call = on_call

    def probe(mgr, nodes, online, full=False):
        got = real(mgr, nodes, online, full=full)
        if left and node in got and (left[0] is None or left[0] > 0):
            if left[0] is not None:
                left[0] -= 1
            got[node] = {'readable': False, 'error': 'no route to host'}
        return got
    monkeypatch.setattr(FL, '_probe', probe)
    return down, left


@pytest.mark.parametrize('blind', [0, 3])
def test_a_check_that_takes_the_node_down_fails_the_kernel(env, monkeypatch, blind):
    # the write of the cross-node check resets node2: no answer, and it comes back on the
    # pinned kernel in a boot of its own, at once or a few looks later
    env.c.answer_lost = {('node2', 'kq:write')}
    down, left = _goes_down(env, monkeypatch, 'node2', 'kq:modules', blind=blind)
    row = run_job(env, 'kernel-qualify', params())
    assert down and left == [0], left
    assert row['state'] == 'failed' and f'cross_io failed: node2 rebooted during the cross_io check: it runs {OLD} ' \
        f'now' in row['error'] and 'pinned to it' in row['error'], row
    entry = ocfs2_state.list_kernel_checks(CID)[0]
    assert (entry['kernel'], entry['result']) == (CANDIDATE, 'bad') and 'cross_io' not in entry['checks']
    st = env.c.kstate['node2']
    assert (st['running'], st['pin'], st['nextpin']) == (OLD, OLD, '-')
    assert ocfs2_state.list_kernel_pins(CID)['node2']['reason'] == 'failed'
    # back on the pinned kernel already: the planned reboot and the reset, no third one
    assert KQ.kinds(env, 'node2').count('reboot') == 2
    assert 'node2' not in env.mgr.nodes_in_maintenance and env.c.scratch == {}


def _reset_keeping_the_one_time_pin(env, monkeypatch):
    """The write of the cross-node check resets node2, and the one-time pin of the candidate
    survives it."""
    env.c.answer_lost = {('node2', 'kq:write')}
    real = _crash

    def crash_keeping_the_pin(e, node):
        real(e, node)
        e.c.kstate[node]['nextpin'] = CANDIDATE
    monkeypatch.setitem(globals(), '_crash', crash_keeping_the_pin)
    _goes_down(env, monkeypatch, 'node2', 'kq:modules')


def test_a_one_time_pin_left_after_a_reset_goes_before_the_node_is_let_go(env, monkeypatch):
    # rejoined with it, the node would boot the kernel that failed at its next reboot
    _reset_keeping_the_one_time_pin(env, monkeypatch)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'cross_io failed' in row['error'] and 'pinned to it' in row['error'], row
    st = env.c.kstate['node2']
    assert (st['running'], st['pin'], st['nextpin']) == (OLD, OLD, '-')
    unpin = [c[2] for c in env.c.calls if c[1] == 'kernel:unpin'][-1]
    assert (unpin['BEFORE'], unpin['EXPECT'], unpin['ONCE']) == (OLD, OLD, '1')
    assert KQ.kinds(env, 'node2').count('reboot') == 2 and 'node2' not in env.mgr.nodes_in_maintenance


def test_a_one_time_pin_that_does_not_go_stops_the_way_back_before_any_reboot(env, monkeypatch):
    _reset_keeping_the_one_time_pin(env, monkeypatch)
    env.c.fail[('node2', 'kernel:unpin')] = 'proxmox-boot-tool: exit 2'
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and f'the one-time pin of {CANDIDATE} on node2 did not go' in row['error'], row
    st = env.c.kstate['node2']
    assert (st['running'], st['pin'], st['nextpin']) == (OLD, OLD, CANDIDATE)
    assert KQ.kinds(env, 'node2').count('reboot') == 2 and 'node2' in env.mgr.nodes_in_maintenance
    assert ocfs2_state.list_kernel_checks(CID)[0]['result'] == 'bad'
    look, _d = _look(env, maintenance=('node2',))
    it = next(i for i in K.items(look)[0] if i['code'] == 'kq_interrupted')
    assert f'one-time pin {CANDIDATE}' in it['message'], it
    assert 'Remove the one-time pin first with proxmox-boot-tool kernel unpin --next-boot' in it['message'], it


def test_a_check_without_an_answer_on_a_node_that_does_not_come_back_rates_nothing(env, monkeypatch):
    env.c.answer_lost = {('node2', 'kq:write')}
    down, left = _goes_down(env, monkeypatch, 'node2', 'kq:modules', blind=None, crash=False)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and f'node2 could not be read for {K.SOAK_BLIND_FOR // 60} minutes' in \
        row['error'] and 'is not rated' in row['error'], row
    # it waited the whole bound for the node, and not much more
    assert K.SOAK_BLIND_FOR <= env.clock_kq[0] - down[0] < K.SOAK_BLIND_FOR + K.LOOK_EVERY
    left.clear()
    _unrated_and_pinned(env, row)


def test_the_boot_a_kernel_came_up_in_is_read_before_the_checks(env, monkeypatch):
    # node1 checks the kernel it runs, so a reset brings it back on that very kernel: only
    # the boot id read right after the reboot tells, the first check comes before any other
    env.c.answer_lost = {('node1', 'kq:modules')}
    down, _left = _goes_down(env, monkeypatch, 'node1', 'reboot')
    row = run_job(env, 'kernel-qualify', params(node='node1', kernel=None))
    assert down and row['state'] == 'failed' and \
        'modules failed: node1 rebooted during the modules check' in row['error'], row
    assert ocfs2_state.list_kernel_checks(CID)[0]['result'] == 'bad'


def test_a_boot_the_reboot_read_could_not_tell_is_read_with_the_checks(env, monkeypatch):
    # the look right after the reboot reads no boot id; the one of the checks does, and the
    # soak goes by it
    real = FL._probe

    def probe(mgr, nodes, online, full=False):
        got = real(mgr, nodes, online, full=full)
        if list(nodes) == ['node1'] and 'node1' in got:
            got['node1'] = dict(got['node1'], dmstat={'state': 'unreadable'})
        return got
    monkeypatch.setattr(FL, '_probe', probe)
    crashed = []
    _soak_looks(monkeypatch, lambda now, until: crashed or crashed.append(_crash(env, 'node1')))
    row = run_job(env, 'kernel-qualify', params(node='node1', kernel=None))
    assert crashed and row['state'] == 'failed' and 'soak failed: node1 rebooted during the soak' in row['error'], row


@pytest.mark.parametrize('how', ['not_pushed', 'lost'])
def test_a_check_the_lease_held_back_rates_nothing(env, monkeypatch, how):
    real, held = ocfs2_state.renew_lease, []

    def renew(job_id, holder, seconds, **kw):
        if held:
            raise ocfs2_state.Ocfs2StateError('database is locked', 'lease')
        return real(job_id, holder, seconds, **kw)
    monkeypatch.setattr(ocfs2_state, 'renew_lease', renew)
    kq = ocfs2_steps.SCRIPTS['kq']

    def on_call(node, script):
        # right after the modules answer: the next command never leaves
        if node == 'node2' and script == kq and not held:
            if how == 'lost':
                ocfs2_state.finish_job(_job_id(), 'interrupted', 'taken over')
            else:
                held.append(1)
    env.c.on_call = on_call
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == ('interrupted' if how == 'lost' else 'failed'), row
    steps = [s['message'] for s in ocfs2_state.get_job(row['id'])['steps'] if s['state'] == 'failed']
    assert any(('no longer holds its lease' if how == 'lost' else 'is not rated') in m for m in steps), steps
    _unrated_and_pinned(env, row)


def test_a_failure_seen_after_the_lease_was_lost_rates_nothing(env):
    env.c.kq_unloaded.add('ocfs2_dlm')
    kq = ocfs2_steps.SCRIPTS['kq']
    env.c.on_call = lambda node, script: node == 'node2' and script == kq and \
        ocfs2_state.finish_job(_job_id(), 'interrupted', 'taken over')
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'interrupted', row
    _unrated_and_pinned(env, row)
    # not even the check is marked failed
    assert {c['name']: c['ok'] for c in ocfs2_state.get_kernel_run(row['id'])['checks']}['modules'] is None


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


def test_a_pin_set_between_the_read_and_the_pin_stays_and_nothing_reboots(env, monkeypatch):
    real = ocfs2_state.list_kernel_pins

    def pins(cid):
        # the admin pins node2 right after the pin step read its pins
        seq = KQ.kinds(env, 'node2')
        if 'kernel:read' in seq and 'kernel:pin' not in seq:
            env.c.kstate['node2']['pin'] = ADMIN_PIN
        return real(cid)
    monkeypatch.setattr(ocfs2_state, 'list_kernel_pins', pins)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'refused the pin' in row['error'], row
    assert [c[2]['BEFORE'] for c in env.c.calls if c[1] == 'kernel:pin'] == ['-']
    st = env.c.kstate['node2']
    assert (st['pin'], st['nextpin'], st['running']) == (ADMIN_PIN, '-', OLD)
    seq = KQ.kinds(env, 'node2')
    assert 'reboot' not in seq and 'kernel:unpin' not in seq
    assert 'node2' not in env.mgr.nodes_in_maintenance
    assert real(CID) == {}


def test_another_node_taken_in_after_the_plan_stops_the_check_before_its_maintenance(env):
    row = run_job(env, 'kernel-qualify', params(), before=lambda p: env.mgr.nodes_in_maintenance.update(node3=object()))
    assert row['state'] == 'failed' and 'node3 of the OCFS2 domain' in row['error'], row
    assert 'maintenance:enter' not in KQ.kinds(env, 'node2') and 'node2' not in env.mgr.nodes_in_maintenance
    assert K.M._entering == {}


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


def test_a_guest_that_moved_onto_the_node_stops_the_reboot_and_the_check_goes_back(env):
    counts = iter([0, 1])
    env.mgr._count_vms_on_node.side_effect = lambda node: next(counts, 0)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and '1 guest(s) run on node2 again' in row['error'] and \
        'rolled back' in row['error'], row
    assert 'reboot' not in KQ.kinds(env, 'node2')
    assert (env.c.kstate['node2']['pin'], env.c.kstate['node2']['nextpin']) == ('-', '-')
    assert 'node2' not in env.mgr.nodes_in_maintenance and not ocfs2_state.list_kernel_checks(CID)


def test_a_failed_kernel_whose_way_back_stopped_is_told_to_keep_its_pin(env):
    env.c.kq_unloaded.add('ocfs2_dlm')
    real = env.mgr.reboot_node_now.side_effect

    def reboot(node):
        # the reboot back to the pinned kernel does not go out
        if env.c.called('reboot', node):
            return False, 'the reboot was not sent (SSHException)'
        return real(node)
    env.mgr.reboot_node_now.side_effect = reboot
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'modules failed' in row['error'], row
    st = env.c.kstate['node2']
    assert (st['running'], st['pin']) == (CANDIDATE, OLD)
    look, _d = _look(env, maintenance=('node2',))
    it = next(i for i in K.items(look)[0] if i['code'] == 'kq_interrupted')
    assert f'Keep the pin: it keeps node2 off {CANDIDATE}' in it['message'] and f'node2 runs {CANDIDATE}' in \
        it['message'] and f'Reboot it into {OLD}, then rejoin it' in it['message'], it
    assert 'unpin' not in it['message'] and 'run the check again' not in it['message']
    # back on the pinned kernel but out of the domain: no reboot asked for any more
    st['running'] = OLD
    it = next(i for i in K.items(_look(env, maintenance=('node2',))[0])[0] if i['code'] == 'kq_interrupted')
    assert 'Reboot it' not in it['message'] and 'Rejoin it from the OCFS2 panel' in it['message']


def _run_with(env, par, hook):
    """run_job, with hook(run) inside the maintenance entry."""
    p = plan(env, 'kernel-qualify', par)
    run = J.Run(CID, 'kernel-qualify', domain=p.ctx['domain']['name'], digest=p.digest(), user='root')
    run.start()
    real = env.mgr.enter_maintenance_mode.side_effect

    def enter(node, **kw):
        task = real(node, **kw)
        hook(run)
        return task
    env.mgr.enter_maintenance_mode.side_effect = enter
    FL.runners()['kernel-qualify'](run, p)
    return run.row()


@pytest.mark.parametrize('how', ['lost', 'standby'])
def test_a_job_without_its_lease_or_on_a_standby_leaves_the_maintenance_alone(env, monkeypatch, how):
    from pegaprox.core import ha
    env.stuck = [{'vmid': 102, 'name': 'db', 'error': 'no target'}]

    def hook(run):
        if how == 'lost':
            ocfs2_state.finish_job(run.id, 'interrupted', 'taken over')
            run.lost = True
        else:
            monkeypatch.setattr(ha, 'is_active', lambda: False)
    _run_with(env, params(return_guests=True), hook)
    assert 'maintenance:exit:checked' not in KQ.kinds(env, 'node2') and env.moved == []
    assert 'node2' in env.mgr.nodes_in_maintenance


def test_a_maintenance_entry_that_raises_after_it_took_the_node_is_taken_back(env):
    real = env.mgr.enter_maintenance_mode.side_effect

    def enter(node, **kw):
        real(node, **kw)
        raise RuntimeError('the ceph flags could not be set')
    env.mgr.enter_maintenance_mode.side_effect = enter
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'failed' and 'RuntimeError' in row['error'], row
    assert 'node2' not in env.mgr.nodes_in_maintenance
    assert ocfs2_state.get_kernel_run(row['id'])['out'] == 'no'


def test_every_login_of_a_check_is_closed(env, monkeypatch):
    real, opened = FL._opener, []

    def opener(mgr, node):
        sh = real(mgr, node)
        opened.append(sh)
        return sh
    monkeypatch.setattr(FL, '_opener', opener)
    row = run_job(env, 'kernel-qualify', params())
    assert row['state'] == 'done', row
    # node1 is logged in to again after the reboot of node2: the first login goes too
    assert sum(1 for s in opened if s.node == 'node1') >= 2
    assert [s.node for s in opened if not s.closed] == []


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
    m._ssh_connect = lambda ip, failure=None, **kw: _Ssh(transport)
    monkeypatch.setattr(MG, '_read_capped', lambda f: '0\n')
    monkeypatch.setattr(ha_transport, 'guard_ssh', lambda *a, **kw: False)
    got, why = m.reboot_node_now('node2')
    assert got is sent and (why == '' if sent else why.startswith('the reboot was not sent')), why


class _Answering:
    """A channel whose exec goes through (or is refused while the login stays up) and whose
    shutdown ends with `code`, None for one still running when the login drops"""

    def __init__(self, code=None, refused=False):
        self.code, self.refused = code, refused

    def get_pty(self):
        pass

    def settimeout(self, t):
        pass

    def exec_command(self, cmd):
        if self.refused:
            import paramiko
            raise paramiko.SSHException('Channel closed.')

    def recv(self, n):
        return b'sudo: a password is required\r\n' if self.code else b''

    def exit_status_ready(self):
        return self.code is not None

    def recv_exit_status(self):
        return self.code

    def close(self):
        pass


@pytest.mark.parametrize('chan,sent', [
    (_Answering(refused=True), False),       # the server refused the exec, the login stays up
    (_Answering(code=1), False),             # sudo said no
    (_Answering(code=0), True),              # shutdown took it
    (_Answering(code=None), True),           # still running when the login went: under way
], ids=['exec-refused', 'shutdown-failed', 'shutdown-ok', 'login-went'])
def test_reboot_now_says_not_sent_when_the_node_said_no(monkeypatch, chan, sent):
    """MK Dec 2026 - a refused exec request counted as sent, and the kernel check let its undo
    trail go for a reboot that never came."""
    import gevent
    from pegaprox.core import ha_transport, manager as MG
    m = object.__new__(MG.PegaProxManager)
    m.logger, m.id = logging.getLogger('test'), 'c1'
    m._get_node_ip = lambda node: '10.0.0.12'
    transport = types.SimpleNamespace(open_session=lambda: chan, is_active=lambda: True)
    m._ssh_connect = lambda ip, failure=None, **kw: _Ssh(transport)
    monkeypatch.setattr(MG, '_read_capped', lambda f: '1000\n')
    monkeypatch.setattr(ha_transport, 'guard_ssh', lambda *a, **kw: False)
    monkeypatch.setattr(MG.time, 'sleep', lambda s: gevent.sleep(0))
    got, why = m.reboot_node_now('node2')
    assert got is sent, why
    if not sent:
        assert why.startswith('the reboot was not sent') and ('refused' in why or 'exit status 1' in why), why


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
