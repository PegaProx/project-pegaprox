"""The units and files of the node bundle (ocfs2_files.NODE_UNITS and NODE_FILES) through the
jobs that set a domain up, tear it down and update its node scripts (core/ocfs2_flows.py):

  * an update writes the bundle with the fstab line of every datastore as this version
    renders it (with X-fstrim.notrim), the reclaim file and the journal fence switch as it is
    now; a node that has all of it answers unchanged and counts as done
  * after systemd reloaded, every unit of NODE_UNITS comes up as its mode says, the trim
    timer started and the heartbeat watch restarted onto the new script; a node where that
    fails is named, as is one the files did not reach
  * a node that runs newer node scripts than this PegaProx ships is refused, and its status
    says so instead of asking for an update
  * a new domain enables the SAN and gate units, then once o2cb runs the retry and trim timers
    and the heartbeat watch; a teardown stops the timers first and releases every node file

MK Dec 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import CID, PLAIN, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_state

# the domain of three heartbeat LUNs, now with its first datastore on DATA
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])

OLD_LINE = F.fstab_line('ocfsdata', N.DATA, 4096).replace(',X-fstrim.notrim', '')


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    for node in e.c.nodes.values():
        node.fstab['ocfsdata'] = OLD_LINE
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')
    return e


def test_an_update_writes_the_fstab_lines_and_the_reclaim_file_with_the_scripts(env):
    p = plan(env, 'scripts-update', {})
    assert p.ok and [s['id'] for s in p.steps] == ['files', 'reload', 'units']
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'done', row
    for n, node in env.c.nodes.items():
        assert node.fstab['ocfsdata'] == F.fstab_line('ocfsdata', N.DATA, 4096), n
        assert node.fstab['ocfsdata'].endswith(',X-fstrim.notrim 0 0')
        assert node.files[F.RECLAIM_CONF] == F.reclaim_conf([{'storeid': 'ocfsdata'}])
        assert node.files[F.JFENCE_CONF] == F.jfence_conf(True)


def test_an_update_writes_the_journal_fence_as_the_switch_is_now(env):
    ocfs2_state.save_switch(ocfs2_state.SWITCH_JOURNAL_FENCE, False)
    p = plan(env, 'scripts-update', {})
    assert F.JFENCE_CONF in [s for s in p.steps if s['id'] == 'files'][0]['text']
    assert run_job(env, 'scripts-update', {})['state'] == 'done'
    for n, node in env.c.nodes.items():
        assert node.files[F.JFENCE_CONF] == F.jfence_conf(False), n


def test_the_units_come_up_after_the_reload_with_the_watch_restarted(env):
    for node in env.c.nodes.values():
        node.units.pop('pegaprox-ocfs2-trim.timer', None)
        node.units.pop('pegaprox-ocfs2-hbwatch.service', None)
        node.units.pop('pegaprox-ocfs2-jfence.service', None)
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'done', row
    for n, node in env.c.nodes.items():
        calls = [c[1] for c in env.c.called(node=n) if c[1].startswith(('units:', 'install'))]
        assert calls.index('units:daemon-reload') < calls.index('units:enable-now:pegaprox-ocfs2-trim.timer')
        assert calls.index('units:enable:pegaprox-ocfs2-hbwatch.service') < \
            calls.index('units:restart:pegaprox-ocfs2-hbwatch.service')
        assert node.units['pegaprox-ocfs2-trim.timer'] == ['enabled', 'active'], n
        assert node.units['pegaprox-ocfs2-hbwatch.service'] == ['enabled', 'active'], n
        # the journal fence runs the new script as well
        assert calls.index('units:enable:pegaprox-ocfs2-jfence.service') < \
            calls.index('units:restart:pegaprox-ocfs2-jfence.service')
        assert node.units['pegaprox-ocfs2-jfence.service'] == ['enabled', 'active'], n
    assert FL.units_refresh() == ['enable:pegaprox-ocfs2-san.service', 'enable:pegaprox-ocfs2-gate.service',
                                  'enable-now:pegaprox-ocfs2-retry.timer', 'enable:pegaprox-ocfs2-hbwatch.service',
                                  'restart:pegaprox-ocfs2-hbwatch.service', 'enable:pegaprox-ocfs2-jfence.service',
                                  'restart:pegaprox-ocfs2-jfence.service', 'enable-now:pegaprox-ocfs2-trim.timer',
                                  'enable-now:pegaprox-ocfs2-vmlock.timer']


def test_nodes_that_have_it_all_answer_unchanged_and_are_done(env):
    assert run_job(env, 'scripts-update', {})['state'] == 'done'
    env.c.calls.clear()
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'done', row
    for n, node in env.c.nodes.items():
        out = node.install(F.manifest(fstab_set={'ocfsdata': F.fstab_line('ocfsdata', N.DATA, 4096)})[0])[1]
        assert 'unchanged fstab ocfsdata' in out, n


def test_a_node_whose_units_or_files_did_not_follow_is_named(env):
    env.c.fail[('node2', 'units:enable-now:pegaprox-ocfs2-trim.timer')] = 'the timer is masked'
    env.c.fail[('node3', 'install')] = 'disk full'
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'partial', row
    assert 'Not updated: node3' in row['error'] and 'Node units not brought up on node2' in row['error']
    assert env.c.nodes['node3'].fstab['ocfsdata'] == OLD_LINE
    assert [s for s in row['steps'] if s['step'] == 'units' and s['state'] == 'failed']


def test_newer_node_scripts_on_a_node_are_not_written_over(env):
    ahead = env.c.nodes['node2']
    # the made-up node writes its version with a leading zero, which the reading takes as well
    newer = F.bundle()['version'] + 1
    text = ahead.files[F.BUNDLE_CONF]
    assert f"VERSION=0{newer - 1}\n" in text
    ahead.files[F.BUNDLE_CONF] = text.replace(f"VERSION=0{newer - 1}\n", f'VERSION={newer}\n')
    p = plan(env, 'scripts-update', {}).public()
    assert [(r['code'], r['node']) for r in p['refusals']] == [('scripts_newer_on_node', 'node2')]
    ship = H.shipped()
    items = H._script_items({'managed': True}, {'node1': ship, 'node2': (newer, ship[1]), 'node3': (1, ship[1])})
    assert [i['node'] for i in items] == ['node2', 'node3']
    assert 'newer' in items[0]['message'] and 'Update node scripts' in items[1]['message']


# --- a new domain and its teardown -------------------------------------------------------------

@pytest.fixture
def fresh(db, monkeypatch):
    return make_env(monkeypatch, Cluster(), storages=PLAIN)


def test_a_new_domain_brings_every_unit_up_and_its_timers_once_o2cb_runs(fresh):
    row = run_job(fresh, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'done', row
    for n, node in fresh.c.nodes.items():
        for unit, _mode in F.NODE_UNITS:
            assert node.units[unit][0] == 'enabled', (n, unit)
        for unit in ('pegaprox-ocfs2-retry.timer', 'pegaprox-ocfs2-trim.timer', 'pegaprox-ocfs2-hbwatch.service',
                     'pegaprox-ocfs2-jfence.service'):
            assert node.units[unit][1] == 'active', (n, unit)
        assert node.files[F.JFENCE_CONF] == F.jfence_conf(True), n
        calls = [c[1] for c in fresh.c.called(node=n)]
        assert calls.index('units:enable-now:o2cb.service') < calls.index('units:enable-now:pegaprox-ocfs2-trim.timer')


def test_a_new_domain_that_fails_at_its_timers_stops_what_it_started(fresh):
    fresh.c.fail[('node3', 'units:enable-now:pegaprox-ocfs2-trim.timer')] = 'refused'
    row = run_job(fresh, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed', row
    for n in ('node1', 'node2'):
        node = fresh.c.nodes[n]
        assert node.units['pegaprox-ocfs2-hbwatch.service'][1] == 'inactive', n
        assert node.units['pegaprox-ocfs2-trim.timer'] == ['disabled', 'inactive'], n


@pytest.fixture
def standing(db, monkeypatch):
    c = Cluster()
    c.seed_domain(datastore=False)
    for node in c.nodes.values():
        node.units.update({'pegaprox-ocfs2-hbwatch.service': ['enabled', 'active'],
                           'pegaprox-ocfs2-jfence.service': ['enabled', 'active'],
                           'pegaprox-ocfs2-trim.timer': ['enabled', 'active']})
        node.install(F.manifest({F.RECLAIM_CONF: F.reclaim_conf([]), F.JFENCE_CONF: F.jfence_conf(True),
                                 F.VMLOCK_CONF: F.vmlock_conf(True)})[0])
    e = make_env(monkeypatch, c, storages=PLAIN)
    db_domain(datastore=False)
    return e


def test_a_teardown_stops_the_timers_first_and_releases_every_node_file(standing):
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    assert FL.units_down() == ['stop:pegaprox-ocfs2-vmlock.timer', 'disable:pegaprox-ocfs2-vmlock.timer',
                               'stop:pegaprox-ocfs2-trim.timer', 'disable:pegaprox-ocfs2-trim.timer',
                               'stop:pegaprox-ocfs2-jfence.service', 'disable:pegaprox-ocfs2-jfence.service',
                               'stop:pegaprox-ocfs2-hbwatch.service', 'disable:pegaprox-ocfs2-hbwatch.service',
                               'stop:pegaprox-ocfs2-retry.timer', 'disable:pegaprox-ocfs2-retry.timer',
                               'disable:pegaprox-ocfs2-gate.service', 'disable:pegaprox-ocfs2-san.service']
    for n, node in standing.c.nodes.items():
        assert node.units['pegaprox-ocfs2-trim.timer'] == ['disabled', 'inactive'], n
        assert node.units['pegaprox-ocfs2-hbwatch.service'] == ['disabled', 'inactive'], n
        assert node.units['pegaprox-ocfs2-jfence.service'] == ['disabled', 'inactive'], n
        assert not set(F.NODE_FILES) & {p for p in node.files if p in node.ledger}, n
        assert F.RECLAIM_CONF not in node.files and F.JFENCE_CONF not in node.files
        assert F.VMLOCK_CONF not in node.files and node.units['pegaprox-ocfs2-vmlock.timer'] == ['disabled', 'inactive']
    assert ocfs2_state.list_domains(CID) == []
