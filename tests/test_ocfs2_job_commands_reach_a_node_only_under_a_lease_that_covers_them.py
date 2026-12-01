"""Every command an OCFS2 job sends to a node goes out under a lease that runs past the
command's deadline, in every job: the node logins of core/ocfs2_flows.py push the lease out
before each command, whether the job opened them through _open or on its own.

  * with a lease far shorter than any command, each job still sends each command only under
    a lease that outlasts it
  * a job swept while one command runs sends no further command of that step
  * a mkfs the lease held back never reached the node: the job names nothing as perhaps
    formatted, and says that nothing was sent
  * a row that could not be written holds one command back without saying the job writes
    nothing more

MK Nov 2026
"""
import time

import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import (CID, WITH_DATASTORE, Cluster, FakeShell, db_domain, make_env, run_job)
from pegaprox.core import ha, ocfs2_eval, ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state as S
from pegaprox.core import ocfs2_steps

# the domain of three heartbeat LUNs, now with its first datastore on DATA
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])

# what a job sends through its node logins
SENT = {F.installer_script(), *ocfs2_steps.SCRIPTS.values()}
NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}
IMPORT = {'wwid': N.DATA, 'storeid': 'ocfsdata', 'snapshot_mode': 'internal'}


@pytest.fixture
def jobs(monkeypatch):
    """Every job a test starts, and a keeper lease shorter than any command's deadline."""
    started = []
    start = J.Run.start

    def tracked(self):
        job = start(self)
        started.append(self)
        return job
    monkeypatch.setattr(J.Run, 'start', tracked)
    monkeypatch.setattr(J, 'LEASE', 20)
    return started


def _watch(monkeypatch, jobs):
    """(deadline, seconds of lease left) of each command as it reaches a node."""
    seen = []
    real = FakeShell.run

    def run(self, script, data=None, timeout=None, limit=None):
        # a plan reads superblocks with a step of its own before any job exists
        if script in SENT and jobs:
            left = (S.get_job(jobs[-1].id) or {}).get('lease_until', 0) - time.time()
            seen.append((self.node, timeout, left))
        return real(self, script, data=data, timeout=timeout, limit=limit)
    monkeypatch.setattr(FakeShell, 'run', run)
    return seen


def _domain(monkeypatch):
    return make_env(monkeypatch)


def _standing(monkeypatch):
    c = Cluster()
    c.seed_domain(datastore=False)
    env = make_env(monkeypatch, c)
    db_domain(datastore=False)
    ipset = ocfs2_eval.ipset_name(N.CLUSTER)
    env.pve.ipsets[ipset] = {'comment': 'x', 'cidrs': ['192.0.2.11', '192.0.2.12', '192.0.2.13']}
    env.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{ipset}', 'proto': 'tcp', 'dport': '7777',
                          'enable': 1})
    return env


def _with_datastore(monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return env


def _lost(monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain(datastore=False)
    return env


def _one_missing(monkeypatch):
    env = _with_datastore(monkeypatch)
    n2 = env.c.nodes['node2']
    del n2.mounts['ocfsdata']
    n2.online = False
    return env


def _old_scripts(monkeypatch):
    env = _with_datastore(monkeypatch)
    for node in env.c.nodes.values():
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')
    return env


@pytest.mark.parametrize('setup, op, params', [
    (_domain, 'domain-create', DOMAIN_PARAMS),
    (_standing, 'domain-delete', {}),
    (_with_datastore, 'datastore-create', NEW),
    (_lost, 'datastore-import', IMPORT),
    (_with_datastore, 'datastore-delete', {'storeid': 'ocfsdata'}),
    (_one_missing, 'datastore-mount', {'storeid': 'ocfsdata'}),
    (_old_scripts, 'scripts-update', {}),
])
def test_each_command_of_a_job_reaches_the_node_under_a_lease_that_outlasts_it(db, monkeypatch, jobs, setup, op,
                                                                               params):
    env = setup(monkeypatch)
    seen = _watch(monkeypatch, jobs)
    row = run_job(env, op, params)
    assert row['state'] == 'done', row
    assert seen, op
    short = [(n, t, round(left)) for n, t, left in seen if left < t]
    assert short == [], (op, short)


def test_the_domain_options_job_writes_domain_conf_under_a_lease_that_outlasts_it(db, monkeypatch, jobs):
    _with_datastore(monkeypatch)
    seen = _watch(monkeypatch, jobs)
    d = S.list_domains(CID)[0]
    run = J.Run(CID, 'domain-options', domain=d['name'], user='root')
    run.start()
    FL.run_domain_options(run, d, False)
    assert run.row()['state'] == 'done'
    # the verify of every node first, then domain.conf
    assert len(seen) == 6 and all(left >= t for _n, t, left in seen), seen


# --- a sweep while a command runs ----------------------------------------------------------

def _sweep():
    S.interrupt_expired(now=time.time() + 10 ** 6)


def test_a_domain_prepare_swept_while_o2cb_files_are_written_does_not_start_o2cb(db, monkeypatch):
    env = make_env(monkeypatch)
    regions = []

    def sweep_during_the_o2cb_files(node, script):
        if script == ocfs2_steps.SCRIPTS['region']:
            regions.append(node)
        elif script == F.installer_script() and regions:
            # the second write of cluster.conf and domain.conf, after the regions
            _sweep()
    env.c.on_call = sweep_during_the_o2cb_files
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'interrupted', row
    assert env.c.called('install') and env.c.called('units:enable-now:o2cb.service') == []


def test_mount_missing_swept_while_the_units_start_checks_and_mounts_nothing_more(db, monkeypatch):
    env = _one_missing(monkeypatch)

    def sweep_during_the_start(node, script):
        if script == ocfs2_steps.SCRIPTS['units']:
            _sweep()
    env.c.on_call = sweep_during_the_start
    row = run_job(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert row['state'] == 'interrupted', row
    # the check before the start went out, the one after it did not
    assert len(env.c.called('verify')) == 1 and env.c.called('mount') == []
    assert 'ocfsdata' not in env.c.nodes['node2'].mounts


# --- a mkfs that never went out --------------------------------------------------------------

def _row_unwritable_from_the_mkfs_on(monkeypatch):
    """The lease row cannot be written from the confirmation right before mkfs on."""
    broken = []
    confirm, renew = ha.confirm_step, S.renew_lease

    def confirming(what, *a, **kw):
        if 'mkfs' in what:
            broken.append(what)
        return confirm(what, *a, **kw)

    def renewing(*a, **kw):
        if broken:
            raise RuntimeError('database is locked')
        return renew(*a, **kw)
    monkeypatch.setattr(ha, 'confirm_step', confirming)
    monkeypatch.setattr(S, 'renew_lease', renewing)
    return broken


def test_a_data_mkfs_the_lease_held_back_names_no_lun_as_perhaps_formatted(db, monkeypatch):
    env = _with_datastore(monkeypatch)
    broken = _row_unwritable_from_the_mkfs_on(monkeypatch)
    row = run_job(env, 'datastore-create', NEW)
    assert broken and row['state'] == 'failed', row
    assert env.c.called('mkfs') == [] and N.FREE not in env.c.formatted
    assert 'may carry part of an OCFS2 filesystem' not in row['error']
    assert 'not sent, nothing formatted' in row['error'] and J.LEASE_NOT_PUSHED in row['error']
    assert not [s for s in row['steps'] if s['step'] == 'result' and N.FREE in (s['message'] or '')]


def test_a_heartbeat_mkfs_the_lease_held_back_names_no_lun_as_perhaps_formatted(db, monkeypatch):
    env = make_env(monkeypatch)
    broken = _row_unwritable_from_the_mkfs_on(monkeypatch)
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert broken and row['state'] == 'failed', row
    assert env.c.called('mkfs') == [] and not set(N.HB) & set(env.c.formatted)
    assert 'may carry part of an OCFS2 filesystem' not in row['error']
    assert 'not sent, nothing formatted' in row['error']


def test_a_mkfs_that_went_out_without_an_answer_is_still_named_as_perhaps_formatted(db, monkeypatch):
    env = _with_datastore(monkeypatch)

    def no_answer(self, doc):
        self.c.calls.append((self.node, 'mkfs', dict(doc)))
        return 255, '', 'Connection reset'
    monkeypatch.setattr(FakeShell, '_mkfs', no_answer)
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'failed', row
    assert f'{N.FREE} may carry part of an OCFS2 filesystem' in row['error']


def test_one_command_held_back_does_not_say_the_job_writes_nothing_more(db, monkeypatch):
    run = J.Run(CID, 'scripts-update', domain=N.CLUSTER, user='root')
    run.start()
    real = S.renew_lease

    def broken(*a, **kw):
        raise RuntimeError('database is locked')
    try:
        S.renew_lease = broken
        why = run.cover(60)
    finally:
        S.renew_lease = real
        run.finish('failed')
        run._keeper.join(5)
    assert why == J.LEASE_NOT_PUSHED and 'nothing more' not in why and run.lost is False
