"""What the OCFS2 jobs (core/ocfs2_flows.py) leave of o2cb.service, ocfs2.service and the
copy of /etc/fstab once a domain or a datastore is gone, against the fake cluster of
_ocfs2_flows.

Preparing a domain notes on every node whether o2cb.service is enabled and ocfs2.service
masked before anything changes a node, packages included: a node that gets ocfs2-tools from
the job notes o2cb as not installed. A failure takes that back last of all, so the units end
as noted whatever the steps before set, also where the package enabled o2cb and the job
failed before its own o2cb step, and where an earlier undo of the rollback broke off; a
node that could not note anything is left alone, and with no note anywhere nothing changed.
Tearing the domain down sets the units back as noted, after the domain is gone from the
database, so a teardown that has to run twice still finds the note; it never brings the
domain back for it, and a node it cannot set back is named with what to do by hand, which
differs for a note that cannot be read and for a node that had no note. A domain from
before the note ends as it always did: ocfs2.service unmasked, o2cb disabled. While that
teardown still runs, no new domain can be prepared on the cluster.

Removing a datastore, or taking a new one back, names the nodes where the copy of
/etc/fstab stays because other lines of the file changed since it was taken, once and
only when it is true at the end of the job; that is no failure of the job. A teardown
drops a copy an older run left where it matches the file, and names one that does not.

MK Nov 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import (CID, PLAIN, WITH_DATASTORE, Cluster, FakeShell, db_domain, make_env,
                          pegaprox_files, plan, run_job)
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state, ocfs2_steps

# the domain of three heartbeat LUNs, now with its first datastore on DATA
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])

NOTED = {'o2cb': 'enabled', 'ocfs2': 'masked'}
CHANGES = ('install', 'apt:', 'mkfs', 'region', 'units:')


def _steps(row, step):
    return [s for s in row['steps'] if s['step'] == step]


def _set(node, o2cb, ocfs2):
    node.units['o2cb.service'][0] = o2cb
    node.units['ocfs2.service'][0] = ocfs2


def _states(env):
    return {n: (node.units['o2cb.service'][0], node.units['ocfs2.service'][0] == 'masked', node.units_kept)
            for n, node in env.c.nodes.items()}


@pytest.fixture
def standing(db, monkeypatch):
    """A domain without a datastore, made by a PegaProx that noted the unit states: node1 had
    o2cb enabled and ocfs2.service masked before, node2 and node3 neither."""
    c = Cluster()
    c.seed_domain(datastore=False)
    env = make_env(monkeypatch, c)
    db_domain(datastore=False)
    ipset = ocfs2_eval.ipset_name(N.CLUSTER)
    env.pve.ipsets[ipset] = {'comment': 'x', 'cidrs': ['192.0.2.11', '192.0.2.12', '192.0.2.13']}
    env.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{ipset}', 'proto': 'tcp', 'dport': '7777',
                          'enable': 1})
    c.nodes['node1'].units_kept = dict(NOTED)
    for n in ('node2', 'node3'):
        c.nodes[n].units_kept = {'o2cb': 'disabled', 'ocfs2': 'unmasked'}
    return env


# --- preparing ------------------------------------------------------------------------------

def test_the_note_comes_before_anything_changes_a_node_packages_included(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(missing={'node2': ['ocfs2-tools']}))
    _set(env.c.nodes['node1'], 'enabled', 'masked')
    steps = [s['id'] for s in plan(env, 'domain-create', dict(DOMAIN_PARAMS, packages=True)).steps]
    assert steps[0] == 'unit-states' and steps.index('firewall') < steps.index('packages') < steps.index('hold')
    row = run_job(env, 'domain-create', dict(DOMAIN_PARAMS, packages=True))
    assert row['state'] == 'done', row
    keeps = [i for i, c in enumerate(env.c.calls) if c[1] == 'units:units-keep']
    assert sorted(env.c.calls[i][0] for i in keeps) == ['node1', 'node2', 'node3']
    changes = [i for i, c in enumerate(env.c.calls)
               if c[0] == 'pve' or (c[1].startswith(CHANGES) and c[1] != 'units:units-keep')]
    assert max(keeps) < min(changes)
    assert env.c.nodes['node1'].units_kept == NOTED
    # ocfs2-tools came with the job: there was no o2cb before it, whatever the package enabled
    assert env.c.nodes['node2'].units_kept == {'o2cb': 'not-installed', 'ocfs2': 'unmasked'}
    assert env.c.nodes['node3'].units_kept == {'o2cb': 'disabled', 'ocfs2': 'unmasked'}


def test_a_domain_made_and_torn_down_leaves_the_units_as_they_were(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(missing={'node2': ['ocfs2-tools']}))
    _set(env.c.nodes['node1'], 'enabled', 'masked')
    assert run_job(env, 'domain-create', dict(DOMAIN_PARAMS, packages=True))['state'] == 'done'
    name = ocfs2_state.list_domains(CID)[0]['name']
    # its datastore first; the LUN stays a heartbeat LUN and goes with the domain
    assert run_job(env, 'datastore-delete', {'storeid': 'ocfsdata', 'keep_as_heartbeat': True})['state'] == 'done'
    assert [s['id'] for s in plan(env, 'domain-delete', {}).steps][-2:] == ['database', 'unit-states']
    row = run_job(env, 'domain-delete', {})
    assert row['state'] == 'done', row
    assert ocfs2_state.list_domains(CID) == []
    assert _states(env) == {'node1': ('enabled', True, None), 'node2': ('disabled', False, None),
                            'node3': ('disabled', False, None)}
    # set back once the domain is gone, after the files step unmasked ocfs2.service
    order = [s['step'] for s in row['steps']]
    assert order.index('database') < order.index('unit-states')
    calls = [c[1] for c in env.c.calls]
    assert max(i for i, c in enumerate(calls) if c in ('apt:unhold', 'units:unmask:ocfs2.service')) < \
        min(i for i, c in enumerate(calls) if c == 'units:units-restore')
    said = ' '.join(s['message'] for s in _steps(row, 'unit-states'))
    assert 'node1: o2cb.service enabled, ocfs2.service masked' in said
    assert 'node2: o2cb.service not-installed, ocfs2.service unmasked' in said
    assert name not in {d['name'] for d in ocfs2_state.list_domains(CID)}


def test_a_rollback_sets_the_units_back_last_of_all(db, monkeypatch):
    env = make_env(monkeypatch)
    _set(env.c.nodes['node1'], 'enabled', 'masked')
    env.c.fail[('node3', 'units:enable-now:o2cb.service')] = 'o2cb did not come online'
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    back = _steps(row, 'rollback')
    assert back and all(s['state'] == 'ok' for s in back), back
    assert back[-1]['message'] == 'o2cb.service and ocfs2.service as they were before'
    for n in env.c.nodes:
        units = [c[1] for c in env.c.calls if c[0] == n and c[1].startswith('units:')]
        assert units[-1] == 'units:units-restore', (n, units)
    assert _states(env) == {'node1': ('enabled', True, None), 'node2': ('disabled', False, None),
                            'node3': ('disabled', False, None)}


def test_a_node_that_could_not_take_its_note_is_left_alone(db, monkeypatch):
    env = make_env(monkeypatch)
    _set(env.c.nodes['node2'], 'disabled', 'masked')
    env.c.fail[('node2', 'units:units-keep')] = 'the unit file state of o2cb.service could not be read'
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and [s['step'] for s in row['steps'] if s['state'] == 'failed'][0] == 'unit-states'
    assert 'could not be read' in row['error']
    # without its note, a restore would unmask what the admin masked
    assert not env.c.called('units:units-restore', 'node2')
    assert sorted(c[0] for c in env.c.called('units:units-restore')) == ['node1', 'node3']
    assert _states(env)['node2'] == ('disabled', True, None)
    assert all(node.units_kept is None for node in env.c.nodes.values())
    assert env.pve.writes == [] and not env.c.called('install') and not env.c.called('apt')


@pytest.mark.parametrize('fail', [
    {('node3', 'units:mask:ocfs2.service'): 'ocfs2.service is enabled after systemctl mask'},
    {('node1', 'install'): ['read-only file system']},
    {('node1', 'mkfs'): 'mkfs.ocfs2 failed'},
    {('node1', 'region'): 'o2cb add-heartbeat failed'},
    {('node2', 'units:start:pegaprox-ocfs2-san.service'): 'a heartbeat LUN is gone'},
], ids=['units', 'files', 'mkfs', 'regions', 'san'])
def test_o2cb_the_package_enabled_ends_disabled_when_the_job_fails_before_its_o2cb_step(db, monkeypatch, fail):
    env = make_env(monkeypatch, Cluster(missing={'node2': ['ocfs2-tools']}))
    env.c.fail.update(fail)
    row = run_job(env, 'domain-create', dict(DOMAIN_PARAMS, packages=True))
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    assert env.c.nodes['node2'].packages.get('ocfs2-tools')
    # no o2cb undo ran: the note alone sets it back, without a stop
    assert not env.c.called('units:o2cb-stop')
    assert _states(env) == {n: ('disabled', False, None) for n in env.c.nodes}


def test_an_o2cb_undo_that_breaks_off_still_ends_with_o2cb_disabled_as_noted(db, monkeypatch):
    env = make_env(monkeypatch)
    env.c.fail[('node3', 'units:enable-now:o2cb.service')] = 'o2cb did not come online'
    env.c.fail[('node2', 'units:o2cb-stop')] = 'o2cb did not stop'
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and 'rollback incomplete' in row['error'], row
    back = _steps(row, 'rollback')
    assert [s['state'] for s in back if s['message'].startswith('o2cb stopped')] == ['failed']
    assert back[-1] == dict(back[-1], state='ok', message='o2cb.service and ocfs2.service as they were before')
    # o2cb still runs on node2, which the rollback names; enabled it is not, the note said so
    node2 = env.c.nodes['node2']
    assert node2.online and node2.units['o2cb.service'] == ['disabled', 'active'] and node2.units_kept is None


def test_with_no_note_taken_anywhere_nothing_changed(db, monkeypatch):
    env = make_env(monkeypatch)
    for n in env.c.nodes:
        env.c.fail[(n, 'units:units-keep')] = 'the unit file state of o2cb.service could not be read'
    row = run_job(env, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and row['error'].endswith('(nothing changed).'), row
    assert not _steps(row, 'rollback') and not env.c.called('units:units-restore')


def test_no_domain_is_prepared_while_a_teardown_still_sets_the_units_back(standing):
    seen = []

    def meanwhile(node, script):
        if seen or script != ocfs2_steps.script('units') or ocfs2_state.list_domains(CID):
            return
        # the row is gone, the teardown has not ended yet
        seen.append({i['code'] for i in plan(standing, 'domain-create', DOMAIN_PARAMS).public()['refusals']})
    standing.c.on_call = meanwhile
    assert run_job(standing, 'domain-delete', {})['state'] == 'done'
    assert seen and 'job_running' in seen[0] and 'domain_exists' not in seen[0], seen
    standing.c.on_call = None
    after = plan(standing, 'domain-create', DOMAIN_PARAMS).public()['refusals']
    assert 'job_running' not in {i['code'] for i in after}, after


# --- tearing down ---------------------------------------------------------------------------

def test_a_unit_state_that_cannot_be_set_back_is_named_and_the_domain_stays_gone(standing):
    standing.c.fail[('node2', 'units:units-restore')] = 'ocfs2.service is unmasked after systemctl mask (exit 1)'
    standing.c.nodes['node2'].units_kept = dict(NOTED)
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'partial', row
    err = row['error']
    assert 'node2 (' in err and 'node1' not in err and 'node3' not in err
    assert ocfs2_steps.UNITS_KEPT in err and 'by hand' in err and 'o2cb.service=enabled' in err
    assert ocfs2_state.list_domains(CID) == [] and not _steps(row, 'rollback')
    for n, node in standing.c.nodes.items():
        assert pegaprox_files(node) == set() and not node.online and not node.held, n
    # node2 as the teardown left it, its note there for the admin
    assert _states(standing) == {'node1': ('enabled', True, None), 'node2': ('disabled', False, NOTED),
                                 'node3': ('disabled', False, None)}


def test_what_is_left_to_do_by_hand_fits_why_a_node_failed(standing):
    standing.c.nodes['node2'].units_kept = None
    standing.c.fail[('node2', 'units:units-restore')] = 'nothing kept; ocfs2.service is masked after systemctl unmask (exit 1)'
    standing.c.fail[('node3', 'units:units-restore')] = f'{ocfs2_steps.UNITS_KEPT} is not as this step writes it'
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'partial', row
    err = row['error']
    # no file to go by on node2, and one PegaProx cannot trust on node3
    assert 'notes them' not in err
    assert 'Only unmask ocfs2.service by hand (no note was taken before the domain), on node2 (' in err
    assert f'Check {ocfs2_steps.UNITS_KEPT} by hand, it is not as PegaProx writes it' in err
    assert 'then delete it, on node3 (' in err
    assert [s['message'] for s in _steps(row, 'unit-states') if s['state'] == 'failed'] == [err]


def test_a_domain_from_before_the_note_ends_as_a_teardown_always_left_it(standing):
    for node in standing.c.nodes.values():
        node.units_kept = None
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    said = [s['message'] for s in _steps(row, 'unit-states')]
    assert said == ['Nothing noted on node1, node2, node3 (a domain from an earlier PegaProx, or a node cleaned '
                    'already): ocfs2.service unmasked, o2cb.service left disabled']
    assert _states(standing) == {n: ('disabled', False, None) for n in standing.c.nodes}


def test_a_teardown_that_runs_twice_still_masks_what_was_masked(standing, monkeypatch):
    real = ocfs2_state.delete_domain
    locked = ['database is locked']

    def delete(*a, **kw):
        if locked:
            raise ocfs2_state.Ocfs2StateError(locked.pop())
        return real(*a, **kw)
    monkeypatch.setattr(ocfs2_state, 'delete_domain', delete)
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed' and 'the nodes are clean' in row['error'], row
    # the note waits for the teardown that finishes
    assert not standing.c.called('units:units-restore') and standing.c.nodes['node1'].units_kept == NOTED
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    assert _states(standing) == {'node1': ('enabled', True, None), 'node2': ('disabled', False, None),
                                 'node3': ('disabled', False, None)}


@pytest.mark.parametrize('fail', [{('node2', 'units:o2cb-stop'): 'o2cb did not stop'},
                                  {('node3', 'install'): ['read-only file system']}], ids=['o2cb', 'files'])
def test_a_domain_a_failed_teardown_puts_back_keeps_its_note(standing, fail):
    standing.c.fail.update(fail)
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed' and ocfs2_state.list_domains(CID), row
    # the domain written back masks ocfs2.service again and leaves the note as the node's own
    assert not standing.c.called('units:units-restore') and not standing.c.called('units:units-keep')
    assert standing.c.nodes['node1'].units_kept == NOTED
    for n, node in standing.c.nodes.items():
        assert node.online and node.units['ocfs2.service'][0] == 'masked', n


def test_switched_off_once_the_domain_is_gone_the_units_are_left_to_the_admin(standing, monkeypatch):
    real = ocfs2_state.delete_domain

    def delete(*a, **kw):
        out = real(*a, **kw)
        ocfs2_state.save_switch('ocfs2_enabled', False)
        return out
    monkeypatch.setattr(ocfs2_state, 'delete_domain', delete)
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'partial' and J.SWITCHED_OFF in row['error'] and 'by hand' in row['error'], row
    assert 'on node1, node2, node3 (' in row['error']
    assert not standing.c.called('units:units-restore') and ocfs2_state.list_domains(CID) == []
    assert standing.c.nodes['node1'].units_kept == NOTED


# --- the copy of /etc/fstab -----------------------------------------------------------------

def test_a_datastore_removal_names_a_copy_of_fstab_it_left_and_still_ends_done(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    # an admin's line since the datastore came
    env.c.nodes['node2'].fstab_lines.append('/dev/sdc1 /backup ext4 defaults 0 2')
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    warned = [s for s in row['steps'] if s['state'] == 'warning']
    assert len(warned) == 1 and warned[0]['step'] == 'files', row['steps']
    assert warned[0]['message'].startswith(f'{F.FSTAB_ORIG} stays on node2: ')
    assert [n for n, node in env.c.nodes.items() if node.fstab_orig is not None] == ['node2']


def test_a_datastore_taken_back_names_a_copy_of_fstab_it_left(db, monkeypatch):
    c = Cluster()
    c.seed_domain(datastore=False)
    env = make_env(monkeypatch, c, storages=PLAIN)
    db_domain(datastore=False)

    def meanwhile(node, script):
        if node == 'node3' and script == ocfs2_steps.script('probe'):
            c.nodes['node3'].fstab_lines.append('/dev/sdc1 /backup ext4 defaults 0 2')
    c.on_call = meanwhile
    c.fail[('node1', 'probe')] = 'O_DIRECT failed'
    row = run_job(env, 'datastore-create', {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0,
                                            'snapshot_mode': 'internal'})
    assert row['state'] == 'failed', row
    warned = [s for s in row['steps'] if s['state'] == 'warning' and s['step'] == 'rollback']
    assert len(warned) == 1 and warned[0]['message'].startswith(f'{F.FSTAB_ORIG} stays on node3: '), row['steps']
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed']
    assert {n: node.fstab_orig is not None for n, node in c.nodes.items()} == \
        {'node1': False, 'node2': False, 'node3': True}


def test_a_removal_that_is_rolled_back_says_nothing_of_a_copy_that_differed(db, monkeypatch):
    env = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    node2 = env.c.nodes['node2']
    node2.fstab_lines.append('/dev/sdc1 /backup ext4 defaults 0 2')
    env.c.fail[('node1', 'units:daemon-reload')] = ['systemd did not answer']
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    # the entry is back, and with it a fresh copy of the file as it is now
    assert not [s for s in row['steps'] if s['state'] == 'warning'], row['steps']
    assert node2.fstab and node2.fstab_orig == node2.fstab_lines


def test_a_rollback_on_nodes_of_both_kinds_names_the_copies_once(db):
    c = Cluster()
    path = F.datastore_conf_path('ocfsx')
    for name, node in c.nodes.items():
        node.fstab['ocfsx'] = 'line'
        node.fstab_orig = list(node.fstab_lines)
        if name != 'node2':
            node.fstab_lines.append('/dev/sdc1 /backup ext4 defaults 0 2')
    logged = []
    run = type('Run', (), {'log': lambda self, *a: logged.append(a)})()
    shells = {n: FakeShell(c, n) for n in c.nodes}
    # node3 had the conf already: its group removes only the fstab entry
    made = {'conf': ['node1', 'node2'], 'fstab': ['node1', 'node2', 'node3'], 'unit': [], 'mount': []}
    FL._undo_datastore_files(run, shells, made, 'ocfsx', path)()
    assert [(step, state) for step, state, _m in logged] == [('rollback', 'warning')], logged
    assert logged[0][2].startswith(f'{F.FSTAB_ORIG} stays on node1, node3: ')
    assert [n for n, node in c.nodes.items() if node.fstab_orig is not None] == ['node1', 'node3']


def test_a_teardown_drops_a_copy_left_behind_and_names_one_that_differs(standing):
    nodes = standing.c.nodes
    # an older PegaProx never took its copy away
    nodes['node1'].fstab_orig = list(nodes['node1'].fstab_lines)
    nodes['node2'].fstab_orig = ['# the fstab of last year']
    files = [st['text'] for st in plan(standing, 'domain-delete', {}).steps if st['id'] == 'files']
    assert F.FSTAB_ORIG in files[0]
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'done', row
    assert {n: node.fstab_orig is not None for n, node in nodes.items()} == \
        {'node1': False, 'node2': True, 'node3': False}
    warned = [s for s in row['steps'] if s['state'] == 'warning']
    assert len(warned) == 1 and warned[0]['step'] == 'files', row['steps']
    assert warned[0]['message'].startswith(f'{F.FSTAB_ORIG} stays on node2: ')
