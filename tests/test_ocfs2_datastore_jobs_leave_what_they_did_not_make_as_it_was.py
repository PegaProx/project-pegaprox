"""The OCFS2 jobs (core/ocfs2_flows.py) touch only what is theirs and say what they did, against
the fake cluster of _ocfs2_flows.

  * the plan's digest covers the iSCSI portals the job writes to domain.conf
  * a removal leaves alone a storage id that names something else by now, and a storage
    the admin had disabled stays disabled when the removal is taken back
  * mounting the missing nodes does not take another OCFS2 at the mountpoint for the
    datastore
  * a node whose systemd did not reload the new node scripts is not done, and the reload has
    its line in the job log like every other step the plan lists
  * the HA maintenance option renders domain.conf from the row as it is under the claim
  * the switch turned off while the LUN is checked before mkfs stops mkfs, for a datastore
    and for a heartbeat LUN
  * a datastore row and the targets its LUN needs are kept together or not at all
  * a teardown taken back starts the retry timer again on every node, also where only
    part of the units step went through
  * the fake cluster gives the manager registry back as it found it

MK Nov 2026
"""
import pytest

import _ocfs2_node as N
import _ocfs2_fake_regions as FR
from _ocfs2_flows import (CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan,
                          run_job)
from pegaprox.core import ocfs2_eval, ocfs2_files as F, ocfs2_flows as FL, ocfs2_jobs as J, ocfs2_state

# the domain of three heartbeat LUNs, now with its first datastore on DATA
DOMAIN_PARAMS = FR.create_params(hb=list(N.HB), arrays=['array-a', 'array-b', 'array-c'])

NEW = {'wwid': N.FREE, 'storeid': 'ocfsnew', 'slots': 0, 'snapshot_mode': 'internal'}
OTHER = 'iqn.2005-10.org.example:other@192.0.2.60:3260'


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=WITH_DATASTORE)
    db_domain()
    return e


def _storage(env, sid):
    return next((e for e in env.pve.data['/storage'] if e.get('storage') == sid), None)


def _failed_at(row):
    return [s['step'] for s in row['steps'] if s['state'] == 'failed'][0]


# --- the plan ----------------------------------------------------------------------------------

def test_a_portal_found_after_the_plan_was_read_changes_its_digest(env, monkeypatch):
    real = FL.lun_targets
    extra = [OTHER]
    monkeypatch.setattr(FL, 'lun_targets', lambda probes, wwids: (sorted(real(probes, wwids)[0] + extra), []))
    first = plan(env, 'datastore-create', NEW)
    extra[0] = OTHER.replace('192.0.2.60', '192.0.2.61')
    second = plan(env, 'datastore-create', NEW)
    assert first.ok and second.ok
    # the same steps, items and facts: only the portal the job would write differs
    assert [s['id'] for s in first.steps] == [s['id'] for s in second.steps] and 'targets' in \
        [s['id'] for s in first.steps]
    assert first.public()['facts'] == second.public()['facts']
    assert first.digest() != second.digest()


@pytest.mark.parametrize('portal', ['192.0.2.51:0,1', '192.0.2.51:65536,1', '192.0.2.251:03260,1'])
def test_a_session_whose_portal_domain_conf_cannot_carry_is_named_not_taken(portal):
    from pegaprox.core import ocfs2_probe
    probe = ocfs2_probe.parse_probe(Cluster(domain=True).nodes['node1'].bodies(False), False, 'node1')
    row = next(r for r in probe['iscsi']['sessions'] if r['sid'] == 3)
    row['portal'] = portal
    found, bad = FL.lun_targets({'node1': probe}, [N.FREE])
    assert found == [f'{N.TARGET}@{N.PORTALS[0]}:3260'] and bad == ['node1 session3']


# --- removal -------------------------------------------------------------------------------------

@pytest.mark.parametrize('entry', [{'type': 'dir', 'path': '/srv/elsewhere'}, {'type': 'lvm', 'vgname': 'vg0'}],
                         ids=['another path', 'another type'])
def test_a_storage_id_that_names_something_else_by_now_is_neither_disabled_nor_deleted(db, monkeypatch, entry):
    storages = [e for e in WITH_DATASTORE if e['storage'] != 'ocfsdata'] + \
        [dict({'storage': 'ocfsdata', 'content': 'images'}, **entry)]
    e = make_env(monkeypatch, Cluster(domain=True), storages=storages)
    db_domain()
    p = plan(e, 'datastore-delete', {'storeid': 'ocfsdata'}).public()
    assert p['ok'] is False and 'storage_not_datastore' in {r['code'] for r in p['refusals']}


def test_a_removal_without_any_storage_of_that_id_is_still_planned(db, monkeypatch):
    # a removal that ended after the storage went: the second one finishes it
    e = make_env(monkeypatch, Cluster(domain=True), storages=[x for x in WITH_DATASTORE if x['storage'] != 'ocfsdata'])
    db_domain()
    p = plan(e, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert p.ok, p.public()['refusals']
    assert p.ctx['has_storage'] is False


def test_a_storage_the_admin_had_disabled_stays_disabled_when_the_removal_is_taken_back(db, monkeypatch):
    storages = [dict(x, disable=1) if x['storage'] == 'ocfsdata' else x for x in WITH_DATASTORE]
    e = make_env(monkeypatch, Cluster(domain=True), storages=storages)
    db_domain()
    e.c.nodes['node2'].busy.add('ocfsdata')
    row = run_job(e, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed' and 'Nothing was killed' in row['error'], row
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed'], row['steps']
    assert ocfs2_eval.storage_disabled(_storage(e, 'ocfsdata'))
    assert not [w for w in e.pve.writes if w[0] == 'PUT' and w[2].get('delete') == 'disable']
    for n, node in e.c.nodes.items():
        assert node.mounts.get('ocfsdata') == N.DATA, n


def test_a_storage_the_job_disabled_is_enabled_again_when_the_removal_is_taken_back(env):
    env.c.nodes['node2'].busy.add('ocfsdata')
    row = run_job(env, 'datastore-delete', {'storeid': 'ocfsdata'})
    assert row['state'] == 'failed'
    assert not ocfs2_eval.storage_disabled(_storage(env, 'ocfsdata'))


# --- mount the missing ---------------------------------------------------------------------------

def test_another_ocfs2_at_the_mountpoint_is_not_taken_for_the_datastore_mounted(env):
    env.c.formatted[N.FREE] = {'uuid': 'E' * 32, 'label': 'other', 'cluster': N.CLUSTER, 'kind': 'data', 'slots': 4}
    env.c.nodes['node2'].mounts['ocfsdata'] = N.FREE
    p = plan(env, 'datastore-mount', {'storeid': 'ocfsdata'}).public()
    assert p['ok'] is False
    assert [(r['code'], r['node']) for r in p['refusals']] == [('mountpoint_in_use', 'node2')]
    assert 'all_mounted' not in {i['code'] for i in p['infos']}


def test_a_mount_whose_device_cannot_be_told_is_left_alone_and_not_called_mounted(env):
    env.c.nodes['node2'].section_rc['blockdev'] = 1
    p = plan(env, 'datastore-mount', {'storeid': 'ocfsdata'}).public()
    assert ('node_unreadable', 'node2') in {(w['code'], w['node']) for w in p['warnings']}
    assert p['facts']['nodes'] == [] and 'all_mounted' not in {i['code'] for i in p['infos']}


def test_a_mount_job_with_a_node_it_could_not_tell_does_not_end_done(env):
    env.c.nodes['node2'].section_rc['blockdev'] = 1
    row = run_job(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert row['state'] == 'partial', row
    assert 'node2' in row['error'] and 'cannot be told' in row['error']
    assert not [s for s in row['steps'] if 'every node that answered' in s['message']]
    # left alone: nothing went to any node
    assert not env.c.called('units') and not env.c.called('mount')


def test_a_node_it_could_not_tell_keeps_a_mount_job_partial_where_the_rest_went_through(env):
    env.c.nodes['node2'].section_rc['blockdev'] = 1
    n3 = env.c.nodes['node3']
    del n3.mounts['ocfsdata']
    n3.online = False
    row = run_job(env, 'datastore-mount', {'storeid': 'ocfsdata'})
    assert n3.mounts['ocfsdata'] == N.DATA
    assert row['state'] == 'partial', row
    assert 'node2' in row['error'] and 'node3' not in row['error']
    assert {c[0] for c in env.c.called('mount')} == {'node3'}


def test_the_datastore_mounted_everywhere_is_mounted_everywhere(env):
    p = plan(env, 'datastore-mount', {'storeid': 'ocfsdata'}).public()
    assert p['ok'] and p['facts']['nodes'] == [] and 'all_mounted' in {i['code'] for i in p['infos']}


# --- node scripts --------------------------------------------------------------------------------

def test_a_node_whose_systemd_did_not_reload_the_new_scripts_is_not_done(env):
    for node in env.c.nodes.values():
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')
    env.c.fail[('node2', 'units:daemon-reload')] = 'systemd is busy'
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'partial', row
    assert 'node2' in row['error'] and 'node1' not in row['error'] and 'node3' not in row['error']
    assert [s for s in row['steps'] if s['step'] == 'reload' and s['state'] == 'failed']
    assert [s['message'] for s in row['steps'] if s['step'] == 'reload' and s['state'] == 'ok'] == \
        ['systemd reloaded on node1, node3']


def test_each_step_the_plan_lists_has_its_line_in_the_job_log(env):
    for node in env.c.nodes.values():
        node.files[F.BUNDLE_CONF] = node.files[F.BUNDLE_CONF].replace('VERSION=', 'VERSION=0')
    steps = [s['id'] for s in plan(env, 'scripts-update', {}).public()['steps']]
    row = run_job(env, 'scripts-update', {})
    assert row['state'] == 'done', row
    ok = {s['step']: s['message'] for s in row['steps'] if s['state'] == 'ok'}
    assert set(steps) <= set(ok), (steps, row['steps'])
    assert ok['reload'] == 'systemd reloaded on node1, node2, node3'


# --- domain options ------------------------------------------------------------------------------

def test_the_ha_maintenance_job_renders_domain_conf_from_the_row_under_the_claim(env, monkeypatch):
    stale = ocfs2_state.list_domains(CID)[0]
    # a job that ended between the route's read and the claim added a portal
    ocfs2_state.update_domain(stale['name'], CID, targets=stale['targets'] + [OTHER])
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: fn(run, *args))
    view = FL.start_options(CID, stale, False, user='root')
    assert view['state'] == 'done', view
    for n, node in env.c.nodes.items():
        conf = node.files[F.DOMAIN_CONF]
        assert OTHER in conf and 'HA_MAINTENANCE=0' in conf, n
    d = ocfs2_state.list_domains(CID)[0]
    assert d['ha_maintenance'] is False and OTHER in d['targets']


def test_the_ha_maintenance_job_is_refused_for_a_domain_gone_since_the_route_read_it(env, monkeypatch):
    stale = ocfs2_state.list_domains(CID)[0]
    assert ocfs2_state.delete_datastore(CID, 'ocfsdata') and ocfs2_state.delete_domain(stale['name'], CID)
    launched = []
    monkeypatch.setattr(J, 'launch', lambda run, fn, *args: launched.append(run))
    with pytest.raises(J.Refused) as e:
        FL.start_options(CID, stale, False, user='root')
    assert e.value.status == 409 and launched == []
    assert J.jobs(CID)[0]['state'] == 'failed'
    assert all('HA_MAINTENANCE=1' in node.files[F.DOMAIN_CONF] for node in env.c.nodes.values())


# --- the switch between the LUN check and mkfs --------------------------------------------------

def _off_after_recheck(monkeypatch):
    real = FL._recheck

    def recheck(*a, **kw):
        real(*a, **kw)
        ocfs2_state.save_switch('ocfs2_enabled', False)
    monkeypatch.setattr(FL, '_recheck', recheck)


def test_the_switch_turned_off_while_the_lun_is_checked_stops_mkfs_of_a_datastore(env, monkeypatch):
    _off_after_recheck(monkeypatch)
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'failed' and row['error'].startswith(J.SWITCHED_OFF), row
    assert _failed_at(row) == 'mkfs'
    assert env.c.called('mkfs') == [] and N.FREE not in env.c.formatted
    assert 'carr' not in row['error'] and _storage(env, 'ocfsnew') is None


def test_the_switch_turned_off_while_the_lun_is_checked_stops_mkfs_of_a_heartbeat_lun(db, monkeypatch):
    e = make_env(monkeypatch)
    _off_after_recheck(monkeypatch)
    row = run_job(e, 'domain-create', DOMAIN_PARAMS)
    assert row['state'] == 'failed' and row['error'].startswith(J.SWITCHED_OFF), row
    # the datastore LUN of the domain is the first one checked and formatted
    assert _failed_at(row) == 'mkfs'
    assert e.c.called('mkfs') == [] and not e.c.formatted
    assert ocfs2_state.list_domains(CID) == []


# --- the database step -------------------------------------------------------------------------

def test_a_datastore_row_whose_targets_could_not_be_kept_is_not_kept_either(env):
    d = ocfs2_state.list_domains(CID)[0]
    one = d['targets'][:1]
    # one portal fewer in the row: the LUN's second one is added with the datastore
    ocfs2_state.update_domain(d['name'], CID, targets=one)
    conn = ocfs2_state.get_db().conn
    conn.execute("CREATE TRIGGER no_targets BEFORE UPDATE OF targets ON ocfs2_domains "
                 "BEGIN SELECT RAISE(ABORT, 'refused by the test'); END")
    conn.commit()
    try:
        row = run_job(env, 'datastore-create', NEW)
    finally:
        conn.execute('DROP TRIGGER no_targets')
        conn.commit()
    assert row['state'] == 'failed' and _failed_at(row) == 'database', row
    d = ocfs2_state.list_domains(CID)[0]
    assert [s['storeid'] for s in d['datastores']] == ['ocfsdata'] and d['targets'] == one
    assert _storage(env, 'ocfsnew') is None
    assert all('ocfsnew' not in node.mounts for node in env.c.nodes.values())


def test_a_datastore_with_a_new_portal_keeps_it_in_the_row(env):
    d = ocfs2_state.list_domains(CID)[0]
    ocfs2_state.update_domain(d['name'], CID, targets=d['targets'][:1])
    row = run_job(env, 'datastore-create', NEW)
    assert row['state'] == 'done', row
    d2 = ocfs2_state.list_domains(CID)[0]
    assert d2['targets'] == sorted(d['targets']) and 'ocfsnew' in [s['storeid'] for s in d2['datastores']]


# --- teardown ----------------------------------------------------------------------------------

@pytest.fixture
def standing(db, monkeypatch):
    c = Cluster()
    c.seed_domain(datastore=False)
    e = make_env(monkeypatch, c)
    db_domain(datastore=False)
    ipset = ocfs2_eval.ipset_name(N.CLUSTER)
    e.pve.ipsets[ipset] = {'comment': 'x', 'cidrs': ['192.0.2.11', '192.0.2.12', '192.0.2.13']}
    e.pve.rules.append({'type': 'in', 'action': 'ACCEPT', 'source': f'+{ipset}', 'proto': 'tcp', 'dport': '7777',
                        'enable': 1})
    return e


def test_a_teardown_taken_back_starts_the_retry_timer_again_where_only_part_of_the_units_step_went(standing):
    # node2 stops and disables its timer, then fails on the gate
    standing.c.fail[('node2', 'units:disable:pegaprox-ocfs2-gate.service')] = 'refused'
    row = run_job(standing, 'domain-delete', {})
    assert row['state'] == 'failed' and _failed_at(row) == 'timers', row
    assert not [s for s in row['steps'] if s['step'] == 'rollback' and s['state'] == 'failed'], row['steps']
    for n, node in standing.c.nodes.items():
        assert node.units['pegaprox-ocfs2-retry.timer'] == ['enabled', 'active'], n
        assert node.units['pegaprox-ocfs2-san.service'][0] == 'enabled', n
    assert ocfs2_state.list_domains(CID)


# --- the harness ---------------------------------------------------------------------------------

def test_the_fake_cluster_gives_the_manager_registry_back_as_it_found_it(db):
    from pegaprox.globals import cluster_managers
    marker = object()
    before = cluster_managers.get(CID, marker)
    with pytest.MonkeyPatch.context() as mp:
        e = make_env(mp)
        assert cluster_managers[CID] is e.mgr
    assert cluster_managers.get(CID, marker) is before
