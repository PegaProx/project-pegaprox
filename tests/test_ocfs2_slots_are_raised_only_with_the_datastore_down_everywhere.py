"""More node slots on a datastore (core/ocfs2_offline.py, op datastore-slots), on the offline
hold of the filesystem check:

  * the plan refuses a count that is not higher (as the superblock has it), one past 255, one
    the volume has no room for, journals that would push it past its fill limit, running
    guests without stop_guests, locked guests, a datastore held offline or checked, a
    heartbeat region on its LUN (whatever the fsck constant says), a superblock it cannot read
  * the job: storages off, the hold OFFLINE=slots, unit off, unmounted everywhere, free,
    tunefs.ocfs2 -N on the lowest node, the count in the database, then the fsck unit in check
    mode and the datastore back on every node
  * a busy mount or a tunefs the node refuses take everything back; a tunefs that fails keeps
    the old count and comes back once the check ends clean
  * a check that finds errors parks it: hold, unit and storages stay off, and the text says to
    run Check filesystem with Repair, which brings it back
  * a check that runs past the job goes on alone

MK Dec 2026
"""
import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.core import ocfs2_files as F, ocfs2_flows as FL, ocfs2_offline, ocfs2_state, ocfs2_steps

SID = 'ocfsdata'
CONF = F.datastore_conf_path(SID)
UNIT = f'pegaprox-ocfs2@{SID}.service'


def _p(slots=12, stop=False):
    return {'storeid': SID, 'slots': slots, 'stop_guests': stop}


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    O.honour_holds(monkeypatch)
    e.audits = []
    monkeypatch.setattr(FL, '_audit', lambda run, action, text: e.audits.append((action, text)))
    return e


def _codes(p, kind='refusals'):
    return [i['code'] for i in p.public()[kind]]


def _storage(env):
    return next(s for s in env.pve.data['/storage'] if s['storage'] == SID)


def _slots_db():
    return ocfs2_state.list_domains(CID)[0]['datastores'][0]['slots']


def _back(env):
    for n, node in env.c.nodes.items():
        assert 'OFFLINE=' not in node.files[CONF] and node.units[UNIT][0] == 'enabled' and SID in node.mounts, n
    assert 'disable' not in _storage(env)


def test_a_slot_change_is_planned_with_the_whole_storeid_typed(env):
    p = plan(env, 'datastore-slots', _p())
    pub = p.public()
    assert pub['ok'], pub['refusals']
    assert pub['confirm'] == {'password': True, 'type_text': [SID]}
    assert [s['id'] for s in p.steps] == ['storage-off', 'offline', 'unit-off', 'unmount', 'free', 'tunefs',
                                          'database', 'fsck', 'mount', 'storage-on']
    f = pub['facts']
    assert (f['slots_now'], f['slots_new'], f['node']) == (8, 12, 'node1')
    assert f['journal_bytes_added'] == 4 * FL.JOURNAL_BYTES and f['min_size_bytes'] == FL.min_size(12)
    assert 'slots_journals_fragment' in _codes(p, 'infos')


@pytest.mark.parametrize('slots,code', [(8, 'slots_not_higher'), (6, 'slots_not_higher'), (41, 'slots_need_room')])
def test_a_count_that_is_not_higher_or_has_no_room_is_refused(env, slots, code):
    assert code in _codes(plan(env, 'datastore-slots', _p(slots)))


def test_a_count_past_255_is_no_param():
    with pytest.raises(FL.ParamError, match='slots'):
        ocfs2_offline.PARAMS['datastore-slots']({'storeid': SID, 'slots': '256'})
    with pytest.raises(FL.ParamError, match='stop_guests'):
        ocfs2_offline.PARAMS['datastore-slots']({'storeid': SID, 'slots': '12', 'stop_guests': 'yes'})
    assert ocfs2_offline.PARAMS['datastore-slots']({'storeid': SID, 'slots': '12', 'stop_guests': '1'}) == \
        ocfs2_offline.slots_params(SID, 12, True)


def test_journals_that_push_it_past_its_fill_limit_are_refused(env):
    node = env.c.nodes['node1']
    plain = node.bodies
    # 89.7 % used: one more journal stays under the limit of 90 %, four do not
    node.bodies = lambda full: plain(full).replace('check | 107374182400 14600372224 92773810176',
                                                  'check | 107374182400 96300000000 11074182400')
    p = plan(env, 'datastore-slots', _p())
    assert 'slots_fill' in _codes(p), p.public()['refusals']
    assert plan(env, 'datastore-slots', _p(9)).ok


def test_without_a_df_the_fill_cannot_be_told_and_is_refused(env):
    for node in env.c.nodes.values():
        node.mounts.pop(SID)
    assert 'fill_unknown' in _codes(plan(env, 'datastore-slots', _p()))


def test_running_guests_refuse_unless_they_may_be_shut_down_and_locked_ones_always(env):
    O.guests(env, {101: {'status': 'running'}, 102: {}})
    assert _codes(plan(env, 'datastore-slots', _p())) == ['slots_guests_running']
    p = plan(env, 'datastore-slots', _p(stop=True))
    assert p.ok and _codes(p, 'warnings') == ['slots_guests_stop']
    assert [g['vmid'] for g in p.facts['guests']] == [101] and p.steps[0]['id'] == 'stop' and \
        p.steps[-1]['id'] == 'start'
    O.guests(env, {101: {'status': 'running', 'lock': 'backup'}})
    assert 'slots_guest_locked' in _codes(plan(env, 'datastore-slots', _p(stop=True)))


def test_a_stopped_guest_ha_would_start_refuses(env):
    O.guests(env, {101: {}})
    env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:101', 'state': 'started'}]
    assert _codes(plan(env, 'datastore-slots', _p(stop=True))) == ['ha_wants_started']


def test_a_held_or_checked_datastore_refuses(env):
    env.c.nodes['node3'].fsck_units[SID] = 'active'
    assert 'fsck_running' in _codes(plan(env, 'datastore-slots', _p()))
    env.c.nodes['node3'].fsck_units[SID] = 'inactive'
    O.hold(env)
    assert 'datastore_offline' in _codes(plan(env, 'datastore-slots', _p()))


def test_a_heartbeat_region_on_the_lun_refuses_whatever_the_fsck_constant_says(env, monkeypatch):
    ocfs2_state.add_regions(N.CLUSTER, CID, [{'wwid': N.DATA, 'uuid': N.DATA_UUID, 'role': 'datastore'}])
    monkeypatch.setattr(ocfs2_offline, 'FSCK_ON_REGION_OK', True)
    assert 'offline_needs_region_move' in _codes(plan(env, 'datastore-slots', _p()))


def test_a_superblock_that_cannot_be_read_refuses(env):
    env.c.fail[('node1', 'superblock')] = 'debugfs.ocfs2 hangs'
    assert 'superblock_unreadable' in _codes(plan(env, 'datastore-slots', _p()))


def test_the_slots_go_up_with_the_datastore_down_everywhere_and_it_comes_back(env, monkeypatch):
    confirmed = []
    monkeypatch.setattr(FL.ha, 'confirm_step', lambda what: confirmed.append(what) or True)
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'done', row
    _back(env)
    assert env.c.formatted[N.DATA]['slots'] == 12 and _slots_db() == 12
    (node, conf), = env.c.fsck_confs
    assert node == 'node1' and (conf['OFFLINE'], conf['FSCK_MODE'], conf['REMOUNT']) == ('slots', 'check', '1')
    assert env.c.fsck_started == [('node1', SID, 'check')]
    (call,), = [[c for c in env.c.calls if c[1] == 'slots']]
    assert call[0] == 'node1' and call[2]['SLOTS'] == '12' and call[2]['UUID'] == N.DATA_UUID
    kinds = [c[1] for c in env.c.calls if c[0] != 'pve' and c[1] not in ('probe-health', 'probe-full')]
    first = {k: kinds.index(k) for k in (f'units:disable:{UNIT}', f'unmount:{SID}', 'fsck:free', 'slots',
                                         'fsck:start', f'mount:{SID}', 'probe')}
    assert sorted(first, key=first.get) == list(first), first
    assert confirmed == [f'tunefs.ocfs2 -N 12 on {N.DATA}', f'OCFS2 fsck of {SID}']
    assert env.audits[-1][0] == 'ocfs2.datastore.slots' and '12 node slots' in env.audits[-1][1]


def test_a_busy_mount_takes_everything_back_and_nothing_is_tuned(env):
    env.c.nodes['node3'].busy.add(SID)
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'failed' and 'rolled back' in row['error'], row
    _back(env)
    assert not env.c.called('slots') and env.c.formatted[N.DATA]['slots'] == 8 and _slots_db() == 8


def test_a_tunefs_the_node_refuses_takes_everything_back(env):
    script = ocfs2_steps.SCRIPTS['slots']

    def mounted_meanwhile(node, text):
        if text == script:
            env.c.nodes['node3'].mounts[SID] = N.DATA
    env.c.on_call = mounted_meanwhile
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'failed' and 'did not change the slots' in row['error'] and 'rolled back' in row['error'], row
    env.c.on_call = None
    _back(env)
    assert env.c.formatted[N.DATA]['slots'] == 8 and _slots_db() == 8


def test_a_tunefs_that_fails_comes_back_with_the_old_count_once_the_check_is_clean(env):
    env.c.fail[('node1', 'slots')] = 'tunefs.ocfs2: Trylock failed while locking the cluster'
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'failed' and 'tunefs.ocfs2 failed' in row['error'] and 'back with 8' in row['error'], row
    _back(env)
    assert _slots_db() == 8 and env.c.fsck_started == [('node1', SID, 'check')]


def test_a_check_with_errors_parks_it_and_check_filesystem_brings_it_back(env):
    env.c.fsck_run = {'rc': 4}
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'failed', row
    assert 'Check filesystem with Repair' in row['error'] and 'parked' in row['error'], row
    for node in env.c.nodes.values():
        assert 'OFFLINE=slots' in node.files[CONF] and node.units[UNIT][0] == 'disabled' and SID not in node.mounts
    assert _storage(env)['disable'] == 1
    # the volume has the new slots, and the database says so
    assert env.c.formatted[N.DATA]['slots'] == 12 and _slots_db() == 12
    # the way back: a repair on the held datastore
    env.c.fsck_run = {'rc': 1}
    p = plan(env, 'datastore-fsck', {'storeid': SID, 'mode': 'repair', 'node': None, 'remount': True})
    assert p.ok and 'datastore_offline' in _codes(p, 'infos'), p.public()['refusals']
    row = run_job(env, 'datastore-fsck', {'storeid': SID, 'mode': 'repair', 'node': None, 'remount': True})
    assert row['state'] == 'done', row
    _back(env)


def test_a_check_that_runs_past_the_job_goes_on_alone(env):
    env.c.fsck_run = {'polls': 1000}
    row = run_job(env, 'datastore-slots', _p())
    assert row['state'] == 'done', row
    assert 'PegaProx mounts' in [s for s in row['steps'] if s['step'] == 'result'][0]['message']
    assert ocfs2_state.running_jobs(CID) == [] and _slots_db() == 12
    assert all('OFFLINE=slots' in node.files[CONF] for node in env.c.nodes.values())
