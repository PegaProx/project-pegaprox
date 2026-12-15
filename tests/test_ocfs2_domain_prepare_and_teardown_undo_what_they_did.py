"""The domain jobs (core/ocfs2_flows.py) against a whole fake cluster (_ocfs2_flows).

Preparing a domain writes the firewall IPSet and rule, holds ocfs2-tools, puts the node
files in place, formats the heartbeat LUNs one by one - each checked again on every node
right before - adds the regions, starts the SAN unit (not earlier: it wants every region)
and o2cb and checks that every node agrees and heartbeats; the database learns of the
domain last. A failure in any step takes back what the job did, the panic settings of the
kernel included, and names the LUNs that carry a filesystem now. Tearing a domain down is
the reverse, refused while a datastore is there or anything is mounted, deletes the
firewall rule by position only with the digest of the list it read, and puts the domain
back when it fails half way. One that ends with the nodes clean and the row still there says
so, and a second teardown finishes it. What the node scripts kept for the status goes too, and
the HA maintenance their gate asked for is lifted; neither is worth writing the domain back
when it fails, so that is left to the admin.

MK Nov 2026
"""
import re

import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import (CID, KERNEL_OCFS2, KERNEL_OWN, O2CB_PACKAGE_DEFAULT, Cluster, db_domain,
                          make_env, pegaprox_files, plan, run_job)
from pegaprox.core import ha, ocfs2_eval, ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state, ocfs2_steps

# the domain of three heartbeat LUNs, now with its first datastore on DATA
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])
# what a domain create formats: its first datastore, then the heartbeat LUNs
MADE = (N.DATA,) + tuple(N.HB)


@pytest.fixture
def env(db, monkeypatch):
    return make_env(monkeypatch)


def _clean(env, formatted=()):
    """Nothing of PegaProx is left on the nodes, the firewall or in the database."""
    for name, node in env.c.nodes.items():
        assert pegaprox_files(node) == set(), (name, pegaprox_files(node))
        assert node.files.get(F.O2CB_DEFAULTS) == O2CB_PACKAGE_DEFAULT, name
        assert F.CLUSTER_CONF not in node.files and not node.online, name
        assert node.units.get('ocfs2.service', ['x'])[0] != 'masked', name
        for u in ('pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service', 'pegaprox-ocfs2-retry.timer'):
            assert node.units.get(u, ['disabled'])[0] != 'enabled', (name, u)
        # stopped as well: systemd holds a oneshot active after its run, also once its file is gone
        for u in ('pegaprox-ocfs2-san.service', 'pegaprox-ocfs2-gate.service'):
            assert node.units.get(u, ['disabled', 'inactive'])[1] != 'active', (name, u)
        assert not node.held, name
        # the panic settings go back now, not at the next boot
        assert node.kernel == KERNEL_OWN and node.kept is None, (name, node.kernel)
        # o2cb as the node had it before (disabled), and no note of the unit states is left
        assert node.units['o2cb.service'][0] != 'enabled' and node.units_kept is None, name
    assert env.pve.ipsets == {} and env.pve.rules == []
    assert ocfs2_state.list_domains(CID) == []
    assert set(env.c.formatted) == set(formatted)


# --- preparing ------------------------------------------------------------------------------

def test_a_prepared_domain_is_on_every_node_and_in_the_database_last(env):
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'done', row
    d = ocfs2_state.list_domains(CID)[0]
    name = d['name']
    assert re.fullmatch(r'pp[a-z0-9]{10}', name) and d['display_name'] == 'san one'
    assert d['threshold'] == 31 and [n['number'] for n in d['nodes']] == [1, 2, 3]
    assert [(r['wwid'], r['role'], r['position']) for r in d['regions']] == \
        [(w, 'heartbeat', i) for i, w in enumerate(N.HB, 1)] + [(N.DATA, 'datastore', 4)] \
        and all(r['uuid'] for r in d['regions'])
    assert [(r['array_key'], r['array_source']) for r in d['regions']] == \
        [('array-a', 'admin'), ('array-b', 'admin'), ('array-c', 'admin'),
         (f'iqn:{N.TARGET}', 'probe')]
    assert d['targets'] == [f'{N.TARGET}@{N.PORTALS[0]}:3260', f'{N.TARGET}@{N.PORTALS[1]}:3260']
    assert d['held'] == ['ocfs2-tools'] and d['ha_maintenance'] is True and d['aio_autofix'] is True
    shipped = set(F.bundle_files())
    for n, node in env.c.nodes.items():
        assert shipped | {F.CLUSTER_CONF, F.DOMAIN_CONF, F.O2CB_DEFAULTS} <= pegaprox_files(node), n
        assert F.sha256(node.files[F.CLUSTER_CONF]) == d['generation']
        assert node.online and node.units['o2cb.service'] == ['enabled', 'active']
        assert node.units['ocfs2.service'][0] == 'masked'
        assert node.units['pegaprox-ocfs2-retry.timer'] == ['enabled', 'active']
        assert node.held == {'ocfs2-tools'}
        assert 'HA_MAINTENANCE=1' in node.files[F.DOMAIN_CONF]
    ipset = ocfs2_eval.ipset_name(name)
    assert env.pve.ipsets[ipset]['cidrs'] == ['192.0.2.11', '192.0.2.12', '192.0.2.13']
    assert env.pve.rules == [{'type': 'in', 'action': 'ACCEPT', 'source': f'+{ipset}', 'proto': 'tcp', 'dport': '7777',
                              'enable': 1, 'comment': FL.RULE_COMMENT.format(name=name)}]
    # one node formats, by WWID, each heartbeat LUN once, each right after its check
    mkfs = env.c.called('mkfs')
    assert [(c[0], c[2]['KIND'], c[2]['WWID'], c[2]['LABEL']) for c in mkfs] == \
        [('node1', 'data', N.DATA, 'ocfsdata')] + [('node1', 'heartbeat', w, f'{name}-hb{k}')
                                                   for k, w in enumerate(N.HB, 1)]
    order = [c[1] for c in env.c.calls]
    for k, _w in enumerate(MADE):
        at = order.index('mkfs') if k == 0 else [i for i, x in enumerate(order) if x == 'mkfs'][k]
        assert 'probe-full' in order[at - 6:at], 'every mkfs right after the full probe of the check'
    # the firewall before anything on a node
    first_node_write = min(i for i, c in enumerate(env.c.calls) if c[1] == 'install')
    first_fw = min(i for i, c in enumerate(env.c.calls) if c[0] == 'pve')
    assert first_fw < first_node_write


def test_the_san_unit_starts_once_every_heartbeat_lun_carries_its_region(env):
    # the unit refuses a heartbeat LUN without a global heartbeat region of the cluster, and
    # a LUN before its mkfs has none
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'done', row
    order = [c[1] for c in env.c.calls]
    starts = [i for i, x in enumerate(order) if x == 'units:san-start']
    # once per node on the regions, and once more on the domain.conf the o2cb step writes right
    # before o2cb starts: o2cb starts only on the pair the unit checked last (node bundle 13)
    assert len(starts) == 6 and max(i for i, x in enumerate(order) if x == 'mkfs') < min(starts)
    for n in env.c.nodes:
        mine = [(i, c[1]) for i, c in enumerate(env.c.calls) if c[0] == n]
        o2cb = min(i for i, x in mine if x == 'units:enable-now:o2cb.service')
        written = max(i for i, x in mine if x == 'install' and i < o2cb)
        assert written < max(i for i, x in mine if x == 'units:san-start' and i < o2cb), n
    # the datastore mounts only once o2cb runs everywhere
    mounts = [i for i, x in enumerate(order) if x == 'mount:ocfsdata']
    enables = [i for i, x in enumerate(order) if x == 'units:enable-now:o2cb.service']
    assert len(mounts) == 3 and max(enables) < min(mounts)
    assert max(i for i, x in enumerate(order) if x == 'region') < min(starts)
    steps = [s['id'] for s in plan(env, 'domain-create', DOMAIN_PARAMS).steps]
    assert steps.index('regions') < steps.index('san') < steps.index('o2cb')
    for n, node in env.c.nodes.items():
        assert node.kernel == KERNEL_OCFS2 and node.kept == KERNEL_OWN, n


def test_mkfs_reads_dev_null_never_forces_and_names_the_lun_by_wwid_only(env):
    script = ocfs2_steps.script('mkfs')
    runs = [ln for ln in script.splitlines() if re.search(r'\bmkfs\.ocfs2 -', ln)]
    assert len(runs) == 2
    for ln in runs:
        assert '</dev/null' in ln and '--force' not in ln and ' -F' not in ln and '"$DEV"' in ln
    assert 'DEV=$BYID$WWID' in script and 'BYID=/dev/disk/by-id/dm-uuid-mpath-' in script
    run_job(env, 'domain-create', DOMAIN_PARAMS)
    for _node, _kind, doc in env.c.called('mkfs'):
        assert not any('/dev/' in str(v) for v in doc.values())


def test_the_plan_tells_the_threshold_numbers_placement_and_what_to_type(env):
    p = plan(env, 'domain-create', dict(DOMAIN_PARAMS, arrays=['array-a', 'array-b', 'array-c'])).public()
    assert p['ok'] and re.fullmatch(r'[0-9a-f]{64}', p['digest'])
    f = p['facts']
    assert (f['threshold'], f['dead_time_s'], f['budget_s']) == (31, 60, 50)
    assert f['numbers'] == {'node1': 1, 'node2': 2, 'node3': 3}
    assert f['placement'] == {'array-a': 1, 'array-b': 1, 'array-c': 1, f'iqn:{N.TARGET}': 1}
    assert p['confirm'] == {'password': True, 'type_text': [w[-8:] for w in MADE]}
    assert set(p) == {'op', 'ok', 'digest', 'refusals', 'warnings', 'infos', 'steps', 'facts', 'confirm'}
    for it in p['warnings'] + p['infos'] + p['refusals']:
        assert set(it) == {'code', 'severity', 'message', 'node'}
    # half of the regions on one array: the admin names it the primary array, or adds a tiebreaker
    half = plan(env, 'domain-create', dict(DOMAIN_PARAMS, arrays=['array-a', 'array-a', 'array-b'])).public()
    assert 'placement_needs_ack' in {r['code'] for r in half['refusals']}
    half = plan(env, 'domain-create', dict(DOMAIN_PARAMS, arrays=['array-a', 'array-a', 'array-b'],
                                           placement_ack=True)).public()
    assert half['ok'] and 'placement_primary_array' in {w['code'] for w in half['warnings']}
    one = plan(env, 'domain-create', dict(DOMAIN_PARAMS, arrays=['x', 'x', 'x'], array='x')).public()
    assert 'placement_one_array' in {w['code'] for w in one['warnings']} and one['ok']
    # the same request plans the same cluster name and digest; the name is held for it
    again = plan(env, 'domain-create', dict(DOMAIN_PARAMS, arrays=['array-a', 'array-b', 'array-c'])).public()
    assert again['digest'] == p['digest'] and again['facts']['cluster_name'] == f['cluster_name']


@pytest.mark.parametrize('change,code', [
    ({'hb': N.HB[:1], 'arrays': ['a']}, 'regions_too_few'),
    ({'hb': N.HB + [N.FREE, N.THICK, N.DATA], 'arrays': list('abcdef')}, 'hb_count'),
    ({'hb': [N.HB[0], N.HB[1], N.THICK]}, 'lun_is_lvm_pv'),
    ({'nodes': ['node1', 'node2']}, 'domain_too_small'),
])
def test_a_plan_refuses_what_it_must_not_do(env, change, code):
    p = plan(env, 'domain-create', dict(DOMAIN_PARAMS, **change)).public()
    assert p['ok'] is False and code in {r['code'] for r in p['refusals']}


def test_two_nodes_are_refused_with_the_reason(env):
    p = plan(env, 'domain-create', dict(DOMAIN_PARAMS, nodes=['node1', 'node2'])).public()
    said = next(r['message'] for r in p['refusals'] if r['code'] == 'domain_too_small')
    assert 'fences both sides' in said and 'QDevice' in said and 'HA watchdog' in said, said


@pytest.mark.parametrize('change,code', [
    ({'hb': N.HB + [N.FREE, N.THICK, N.DATA], 'arrays': list('abcdef')}, 'hb_count'),
    ({'nodes': [f'node{k}' for k in range(1, 10)]}, 'domain_too_large'),
    ({'nodes': ['node1', 'node2']}, 'domain_too_small'),
])
def test_a_plan_refused_for_its_size_reads_no_node_and_no_lun(env, monkeypatch, change, code):
    deep = []

    def counted(mgr, nodes, wwid, opener=None):
        deep.append(wwid)
        return {n: FL.ocfs2_probe.deep_unreadable('not read in this test', wwid) for n in nodes}
    monkeypatch.setattr(FL.ocfs2_probe, 'deep_check_nodes', counted)
    p = plan(env, 'domain-create', dict(DOMAIN_PARAMS, **change)).public()
    assert p['ok'] is False and code in {r['code'] for r in p['refusals']}
    assert env.c.calls == [] and deep == [] and env.pve.asked == []


def test_missing_packages_need_consent_and_are_installed_after_a_dry_run(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(missing={'node2': ['ocfs2-tools']}))
    p = plan(env, 'domain-create', DOMAIN_PARAMS).public()
    assert 'packages_consent' in {r['code'] for r in p['refusals']}
    row = run_job(env, 'domain-create', dict(DOMAIN_PARAMS, packages=True))
    assert row['state'] == 'done', row
    apt = [(c[0], c[1]) for c in env.c.calls if c[1].startswith('apt:') and c[1] not in ('apt:hold', 'apt:depends')]
    assert apt == [('node2', 'apt:simulate'), ('node2', 'apt:install')]


def test_a_cluster_with_a_domain_gets_no_second_one(db, monkeypatch):
    env = make_env(monkeypatch)
    db_domain()
    p = plan(env, 'domain-create', DOMAIN_PARAMS).public()
    assert 'domain_exists' in {r['code'] for r in p['refusals']}


def test_the_switch_off_refuses_the_plan(env):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    p = plan(env, 'domain-create', DOMAIN_PARAMS).public()
    assert p['ok'] is False and 'switched_off' in {r['code'] for r in p['refusals']}


# --- a failure in each step takes back what the job did --------------------------------------

def _fail_firewall(env):
    env.pve.fail_writes.add(('POST', '/cluster/firewall/rules'))


def _fail_db(env):
    def broken(*a, **kw):
        raise ocfs2_state.Ocfs2StateError('The database refused it: disk full')
    return broken


# step, what fails, the LUNs that carry a filesystem afterwards, the ones the job names (a
# mkfs that did not answer whole may have written, so it is named all the same)
FAILS = [
    ('firewall', _fail_firewall, (), ()),
    ('hold', {('node2', 'apt:hold'): 'dpkg is locked'}, (), ()),
    ('files', {('node3', 'install'): ['no space left']}, (), ()),
    ('units', {('node2', 'units:mask:ocfs2.service'): 'masking failed'}, (), ()),
    ('mkfs', {('node1', 'mkfs'): 'mkfs.ocfs2 ended with exit 1'}, (), (N.DATA,)),
    ('mkfs_hb1', {('node1', 'mkfs'): ['', 'mkfs.ocfs2 ended with exit 1']}, (N.DATA,), (N.DATA, N.HB[0])),
    ('regions', {('node2', 'region'): 'o2cb add-heartbeat ended with exit 1'}, MADE, MADE),
    ('san', {('node3', 'units:san-start'): 'a heartbeat LUN is missing'}, MADE, MADE),
    ('o2cb', {('node3', 'units:enable-now:o2cb.service'): 'o2cb did not come online'}, MADE, MADE),
    ('verify', {('node2', 'verify'): 'configfs cannot be read'}, MADE, MADE),
    ('mount', {('node3', 'mount:ocfsdata'): 'the mount failed'}, MADE, MADE),
    ('storage', lambda env: env.pve.fail_writes.add(('POST', '/storage')), MADE, MADE),
    ('retry', {('node1', 'units:enable-now:pegaprox-ocfs2-retry.timer'): 'timer refused'}, MADE, MADE),
    ('database', 'db', MADE, MADE),
]


@pytest.mark.parametrize('step,fail,formatted,named', FAILS, ids=[f[0] for f in FAILS])
def test_a_failed_step_leaves_nothing_but_the_filesystems_it_made(env, monkeypatch, step, fail, formatted, named):
    if fail == 'db':
        monkeypatch.setattr(ocfs2_state, 'insert_domain', _fail_db(env))
    elif callable(fail):
        fail(env)
    else:
        env.c.fail.update(fail)
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed', row
    failed = [s for s in row['steps'] if s['state'] == 'failed']
    assert failed[0]['step'] == step, row['steps']
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed'], row['steps']
    _clean(env, formatted)
    if named:
        assert all(w in row['error'] for w in named) and 'carr' in row['error']
    else:
        assert 'OCFS2 filesystem' not in row['error']


def test_a_lun_that_changed_since_the_plan_is_not_formatted(env):
    def change(_plan):
        env.c.deep_over[('node3', N.DATA)] = {'samples': {'count': 256, 'read': 256, 'nonzero': [7 << 20],
                                                           'failed': []}}
    row = run_job(env, 'domain-create', DOMAIN_PARAMS, before=change)
    assert row['state'] == 'failed' and env.c.called('mkfs') == []
    assert any(s['step'] == 'recheck' or s['step'] == 'mkfs' for s in row['steps'] if s['state'] == 'failed')
    _clean(env)


def test_a_path_lost_since_the_plan_stops_the_second_heartbeat_lun(env):
    real = env.c.nodes['node2'].bodies

    def one_path(full):
        text = real(full)
        if env.c.called('mkfs'):
            text = text.replace(f'{N.HB[1]} {N.HB[1]} {N.dm_of(2, N.HB[1])} 2',
                                f'{N.HB[1]} {N.HB[1]} {N.dm_of(2, N.HB[1])} 1')
            text = re.sub(rf'\|{N.HB[1]} {N.PATHS[N.HB[1]][1]} active ready[^\n]*\n', '', text)
        return text
    env.c.nodes['node2'].bodies = one_path
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed'
    assert [c[2]['WWID'] for c in env.c.called('mkfs')] == [N.DATA, N.HB[0]]
    _clean(env, (N.DATA, N.HB[0]))


def test_with_the_switch_off_since_the_plan_nothing_is_written(env):
    row = run_job(env, 'domain-create', DOMAIN_PARAMS,
                  before=lambda p: ocfs2_state.save_switch('ocfs2_enabled', False))
    assert row['state'] == 'failed' and 'switched off' in row['error']
    assert env.pve.writes == [] and env.c.called('install') == []


def test_a_standby_writes_nothing(env, monkeypatch):
    row = run_job(env, 'domain-create', DOMAIN_PARAMS, before=lambda p: monkeypatch.setattr(ha, 'is_active', lambda: False))
    assert row['state'] == 'failed' and 'standby' in row['error']
    assert env.pve.writes == [] and env.c.called('install') == []


def test_a_job_that_lost_its_lease_stops_and_takes_nothing_back(env):
    p = plan(env, 'domain-create', DOMAIN_PARAMS)
    run = J.Run(CID, 'domain-create', digest=p.digest(), user='root')
    run.start()
    run.lost = True
    FL.run_domain_create(run, p)
    row = run.row()
    assert row['state'] == 'failed' and J.LEASE_LOST in row['error']
    assert env.pve.writes == [] and env.c.called('install') == []


def test_mkfs_is_not_started_without_a_confirmed_lease(env, monkeypatch):
    monkeypatch.setattr(ha, 'confirm_step', lambda what, need=None: False)
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and env.c.called('mkfs') == []
    _clean(env)


def test_held_packages_are_ocfs2_tools_and_what_belongs_to_it_only():
    deps = [{'package': 'ocfs2-tools', 'name': n, 'state': s} for n, s in
            (('libc6', 'installed'), ('libglib2.0-0t64', 'installed'), ('libocfs2-1', 'installed'),
             ('ocfs2-tools-extra', 'absent'))]
    assert FL.held_packages(deps) == ['libocfs2-1', 'ocfs2-tools']


# --- tearing down ---------------------------------------------------------------------------

@pytest.fixture
def standing(db, monkeypatch):
    c = Cluster()
    c.seed_domain(datastore=False)
    env = make_env(monkeypatch, c)
    db_domain(datastore=False)
    ipset = ocfs2_eval.ipset_name(N.CLUSTER)
    env.pve.ipsets[ipset] = {'comment': 'x', 'cidrs': ['192.0.2.11', '192.0.2.12', '192.0.2.13']}
    env.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{ipset}', 'proto': 'tcp', 'dport': '7777',
                          'enable': 1})
    return env


def test_a_teardown_takes_everything_off_and_names_the_heartbeat_luns(standing):
    for node in standing.c.nodes.values():
        node.trim_states = {'ocfsdata': {'RESULT': 'trimmed'}}
    standing.c.nodes['node2'].ha_marker = True
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    _clean(standing, tuple(N.HB))
    # what the node scripts kept goes, and the HA maintenance their gate asked for is lifted
    for n, node in standing.c.nodes.items():
        assert node.trim_states == {} and not node.ha_marker, n
        assert (n, 'units:state-discard', None) in standing.c.calls and (n, 'units:ha-maint-release', None) in \
            standing.c.calls, n
    last = [s for s in row['steps'] if s['step'] == 'database'][0]
    assert all(w in last['message'] for w in N.HB)
    stops = [c for c in standing.c.calls if c[1] == 'units:o2cb-stop']
    timers = [c for c in standing.c.calls if c[1] == 'units:stop:pegaprox-ocfs2-retry.timer']
    assert len(stops) == 3 and len(timers) == 3
    assert max(standing.c.calls.index(t) for t in timers) < min(standing.c.calls.index(s) for s in stops)


def test_a_teardown_is_refused_while_a_datastore_or_a_mount_is_there(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True))
    db_domain(datastore=True)
    p = plan(env, 'domain-delete', {}).public()
    codes = {r['code'] for r in p['refusals']}
    assert {'domain_has_datastores', 'ocfs2_mounted'} <= codes


def test_a_mount_the_database_does_not_know_refuses_a_teardown(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True))
    db_domain(datastore=False)
    p = plan(env, 'domain-delete', {}).public()
    assert {r['code'] for r in p['refusals']} == {'ocfs2_mounted'}


@pytest.mark.parametrize('fail', [{('node2', 'units:o2cb-stop'): 'o2cb did not stop'},
                                  {('node3', 'install'): ['read-only file system']},
                                  {('node2', 'apt:unhold'): ['dpkg is locked']}],
                         ids=['o2cb', 'files', 'hold'])
def test_a_teardown_that_fails_puts_the_domain_back(standing, fail):
    standing.c.fail.update(fail)
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed', row
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed'], row['steps']
    assert ocfs2_state.list_domains(CID)
    d = ocfs2_state.list_domains(CID)[0]
    for n, node in standing.c.nodes.items():
        assert node.online, n
        assert F.sha256(node.files[F.CLUSTER_CONF]) == d['generation']
        assert '/etc/systemd/system/o2cb.service.d/50-pegaprox.conf' in node.files, n
        assert node.units['pegaprox-ocfs2-retry.timer'][0] == 'enabled'
    assert standing.pve.ipsets
    for n, node in standing.c.nodes.items():
        assert node.kernel == KERNEL_OCFS2 and node.held == {'ocfs2-tools'}, n


def test_state_the_teardown_cannot_take_is_left_to_the_admin_not_rolled_back(standing):
    standing.c.fail[('node2', 'units:state-discard')] = 'read-only file system'
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'partial', row
    assert 'node2 by hand' in row['error'] and 'read-only file system' in row['error'], row
    assert not ocfs2_state.list_domains(CID)
    assert not [s for s in row['steps'] if s['step'] == 'rollback']


def test_a_rule_another_admin_moves_meanwhile_is_not_the_one_deleted(standing):
    ipset = ocfs2_eval.ipset_name(N.CLUSTER)
    guard = {'type': 'in', 'action': 'DROP', 'source': '10.0.0.0/8', 'proto': 'tcp', 'dport': '22', 'enable': 1}
    standing.pve.rules.append(dict(guard, action='REJECT'))
    inserted = []

    def meanwhile(method, path):
        # between the job's read of the rules and its first delete, a rule lands on top
        if method == 'DELETE' and path.startswith('/cluster/firewall/rules/') and not inserted:
            standing.pve.rules.insert(0, dict(guard))
            inserted.append(path)
    standing.pve.before_write = meanwhile
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    assert standing.pve.rules == [guard, dict(guard, action='REJECT')]
    assert ipset not in standing.pve.ipsets
    deletes = [w for w in standing.pve.writes if w[0] == 'DELETE' and w[1].startswith('/cluster/firewall/rules/')]
    assert [w[1] for w in deletes] == ['/cluster/firewall/rules/0', '/cluster/firewall/rules/1']


def test_a_rule_listed_without_its_digest_is_not_deleted_blind(standing, monkeypatch):
    listed = standing.pve._dynamic

    def bare(path):
        got = listed(path)
        if path == '/cluster/firewall/rules':
            return [{k: v for k, v in r.items() if k != 'digest'} for r in got]
        return got
    monkeypatch.setattr(standing.pve, '_dynamic', bare)
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'partial' and 'not deleted blind' in row['error']
    assert len(standing.pve.rules) == 1
    assert not [w for w in standing.pve.writes if w[1].startswith('/cluster/firewall/rules/')]


def test_a_firewall_that_does_not_answer_leaves_its_rule_and_a_clean_domain_gone(standing):
    standing.pve.fail_writes.add(('DELETE', '/cluster/firewall/rules/0'))
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'partial' and 'by hand' in row['error']
    assert ocfs2_state.list_domains(CID) == []


def test_a_teardown_that_ends_before_the_row_goes_is_finished_by_a_second_one(standing, monkeypatch):
    real = ocfs2_state.delete_domain
    locked = ['database is locked']

    def delete(*a, **kw):
        if locked:
            raise ocfs2_state.Ocfs2StateError(locked.pop())
        return real(*a, **kw)
    monkeypatch.setattr(ocfs2_state, 'delete_domain', delete)
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed' and 'the nodes are clean' in row['error'], row
    assert 'nothing changed' not in row['error'] and ocfs2_state.list_domains(CID)
    # the unit files are gone and /etc/default/o2cb is the package's again: neither stops the second one
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    _clean(standing, tuple(N.HB))
    said = [s['message'] for s in row['steps'] if s['step'] == 'files']
    assert any('left as they are' in m and F.O2CB_DEFAULTS in m for m in said), said


@pytest.mark.parametrize('step', ['firewall', 'database'])
def test_a_teardown_switched_off_once_the_nodes_are_clean_writes_nothing_more(standing, step):
    def off(*_a):
        ocfs2_state.save_switch('ocfs2_enabled', False)
    if step == 'firewall':
        # off while the holds are released, the last thing done on the nodes
        standing.c.on_call = lambda node, script: off() if script == ocfs2_steps.script('apt') else None
    else:
        ipset = f'/cluster/firewall/ipset/{ocfs2_eval.ipset_name(N.CLUSTER)}'
        standing.pve.before_write = lambda method, path: off() if (method, path) == ('DELETE', ipset) else None
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed' and row['error'].startswith(J.SWITCHED_OFF), row
    assert [s['step'] for s in row['steps'] if s['state'] == 'failed'] == [step]
    assert ocfs2_state.list_domains(CID) and bool(standing.pve.rules) == (step == 'firewall')
    standing.c.on_call = standing.pve.before_write = None
    ocfs2_state.save_switch('ocfs2_enabled', True)
    assert run_job(standing, 'domain-delete', {})['state'] == 'done'
    _clean(standing, tuple(N.HB))


# --- what the verification and the region step must find --------------------------------------

def _sub(old, new):
    return lambda lines: [new if ln.startswith(old) else ln for ln in lines]


VERIFY = [
    ('configfs', _sub('configfs ', 'configfs ' + 'f' * 64)),
    ('cluster.conf', _sub('file cluster.conf ', 'file cluster.conf ' + 'e' * 64)),
    ('o2cb defaults', _sub('file o2cb ', 'file o2cb ' + 'd' * 64)),
    ('o2cb state', _sub('o2cb active', 'o2cb failed')),
    ('failed region', _sub('hb failed_regions', 'hb failed_regions 1')),
    ('short of regions', _sub('hb live_regions', 'hb live_regions 0 1')),
    ('short of quorum', _sub('hb quorum_regions', 'hb quorum_regions 0 1')),
    ('a node unseen', _sub('hb livenodes', 'hb livenodes 1 3')),
    ('a region short', lambda lines: [ln.rsplit(' ', 1)[0] if ln.startswith('hbregion ') else ln for ln in lines]),
    ('no heartbeat', lambda lines: [ln for ln in lines if not ln.startswith(('hb ', 'hbregion '))] + ['hb unknown']),
]


@pytest.mark.parametrize('what,edit', VERIFY, ids=[v[0] for v in VERIFY])
def test_a_node_that_does_not_agree_once_o2cb_runs_fails_the_verification(env, what, edit):
    env.c.verify_edit['node2'] = edit
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed', row
    assert [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == 'verify'
    assert 'node2' in row['error']
    _clean(env, MADE)


def test_a_cluster_conf_o2cb_wrote_otherwise_than_computed_stops_before_o2cb(env):
    env.c.region_edit = _sub('conf ', 'conf ' + 'c' * 64)
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == 'regions'
    assert not env.c.called('units:enable-now:o2cb.service')
    _clean(env, MADE)


def test_a_job_that_loses_its_lease_half_way_takes_nothing_back(env):
    p = plan(env, 'domain-create', DOMAIN_PARAMS)
    run = J.Run(CID, 'domain-create', digest=p.digest(), user='root')
    run.start()
    env.c.fail[('node1', 'units:enable:pegaprox-ocfs2-gate.service')] = 'refused'

    def lose(node, script):
        if env.c.called('units:sysctl'):
            run.lost = True
    env.c.on_call = lose
    FL.run_domain_create(run, p)
    row = run.row()
    assert row['state'] == 'failed'
    assert [s for s in row['steps'] if s['step'] == 'rollback'][0]['message'].endswith('nothing taken back')
    assert all(F.DOMAIN_CONF in node.files for node in env.c.nodes.values())


@pytest.mark.parametrize('said', [['remove pve-manager 9.2.25'], ['upgrade libc6 2.41-12 2.41-13']],
                         ids=['removal', 'other upgrade'])
def test_a_dry_run_that_would_remove_or_upgrade_anything_else_installs_nothing(db, monkeypatch, said):
    env = make_env(monkeypatch, Cluster(missing={'node2': ['ocfs2-tools']}))
    env.c.simulate['node2'] = said
    row = run_job(env, 'domain-create', dict(DOMAIN_PARAMS, packages=True))
    assert row['state'] == 'failed' and [s for s in row['steps'] if s['state'] == 'failed'][0]['step'] == 'packages'
    assert env.c.called('apt:install') == []
    _clean(env)
