"""The plan of a filesystem check (core/ocfs2_offline.py, op datastore-fsck):

  * each refusal on its own: a datastore that is none, a node that does not tell, a running
    fsck, nodes that hold it differently, a hold that could not be put back, a heartbeat
    region on its LUN for a repair (from the database or as configfs runs it; a check runs
    there), a recovery, node scripts
    other than the shipped ones, a node that cannot run it, running guests, HA that wants a
    guest started, another filesystem at the mountpoint, guests that cannot be read, the
    switch, an unfinished domain change, more storages on the mount than a hold keeps (the
    slot change as well)
  * the node is the one asked for, else the fit one with the lowest o2cb number, preferring
    two paths to every LUN
  * a repair asks for the whole storeid typed, a check for nothing; both for the password
  * the digest moves with mode, node and remount
  * on a datastore held offline already it plans again with a hold of its own and keeps the
    storages the earlier hold switched off

MK Dec 2026
"""
import re

import pytest

import _ocfs2_fake_offline as O
import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan
from pegaprox.core import ocfs2_flows as FL, ocfs2_offline, ocfs2_state

SID = 'ocfsdata'


def _p(**over):
    return dict({'storeid': SID, 'mode': 'check', 'node': None, 'remount': True}, **over)


@pytest.fixture
def env(db, monkeypatch):
    e = make_env(monkeypatch, Cluster(domain=True), storages=[dict(s) for s in WITH_DATASTORE])
    db_domain()
    return e


def _codes(p, kind='refusals'):
    return [i['code'] for i in p.public()[kind]]


def _edit(env, name, fn):
    """The probe answers of a node, changed by fn(text)."""
    node = env.c.nodes[name]
    plain = node.bodies
    node.bodies = lambda full: fn(plain(full))


def _paths(text, active):
    """A node that runs HB[0] on `active` paths, as multipathd lists the map."""
    w = N.HB[0]
    return re.sub(rf'^\|{w} {w} (dm-[0-9]+) 2$', rf'|{w} {w} \g<1> {active}', text, flags=re.M)


def _one_path(text):
    return _paths(text, 1)


def _no_path(text):
    return _paths(text, 0)


def test_a_check_of_a_sound_datastore_is_planned_with_its_steps_and_the_password(env):
    p = plan(env, 'datastore-fsck', _p())
    pub = p.public()
    assert pub['ok'], pub['refusals']
    assert [s['id'] for s in p.steps] == ['storage-off', 'offline', 'unit-off', 'unmount', 'free', 'fsck', 'mount',
                                          'storage-on']
    assert pub['confirm'] == {'password': True, 'type_text': []}
    assert pub['facts']['node'] == 'node1' and pub['facts']['mounted_on'] == ['node1', 'node2', 'node3']
    assert pub['facts']['storages'] == [SID] and p.ctx['disable'] == [SID] and p.ctx['reenable'] == [SID]
    assert 'fsck_duration_unknown' in _codes(p, 'infos')
    # left offline afterwards: no mount, no storage back on
    assert [s['id'] for s in plan(env, 'datastore-fsck', _p(remount=False)).steps][-1] == 'fsck'


def test_a_repair_asks_for_the_whole_storeid(env):
    pub = plan(env, 'datastore-fsck', _p(mode='repair')).public()
    assert pub['ok'] and pub['confirm'] == {'password': True, 'type_text': [SID]}


@pytest.mark.parametrize('over', [{'mode': 'repair'}, {'node': 'node2'}, {'remount': False}])
def test_the_digest_moves_with_mode_node_and_remount(env, over):
    assert plan(env, 'datastore-fsck', _p()).digest() != plan(env, 'datastore-fsck', _p(**over)).digest()


def test_the_node_is_the_lowest_number_that_sees_every_lun_on_two_paths(env):
    assert plan(env, 'datastore-fsck', _p(node='node3')).facts['node'] == 'node3'
    # node1 sees a heartbeat LUN on one path only: node2 goes first, node1 is still fit when asked
    _edit(env, 'node1', _one_path)
    p = plan(env, 'datastore-fsck', _p())
    assert p.ok and p.facts['node'] == 'node2', p.public()['refusals']
    assert plan(env, 'datastore-fsck', _p(node='node1')).ok
    # with every node on one path, the lowest number again
    for n in ('node2', 'node3'):
        _edit(env, n, _one_path)
    assert plan(env, 'datastore-fsck', _p()).facts['node'] == 'node1'


def test_a_node_that_cannot_run_it_is_refused(env):
    assert _codes(plan(env, 'datastore-fsck', _p(node='node9'))) == ['fsck_node_unfit']
    _edit(env, 'node1', _no_path)
    p = plan(env, 'datastore-fsck', _p(node='node1'))
    assert ('fsck_node_unfit', 'node1') in [(r['code'], r['node']) for r in p.public()['refusals']]
    assert any('no active path' in r['message'] for r in p.public()['refusals'] if r['code'] == 'fsck_node_unfit')
    # with no node fit at all, the auto choice says why for each
    for n in ('node2', 'node3'):
        _edit(env, n, _no_path)
    msg = next(r['message'] for r in plan(env, 'datastore-fsck', _p()).public()['refusals']
               if r['code'] == 'fsck_node_unfit')
    assert all(n in msg for n in ('node1', 'node2', 'node3'))


def test_running_guests_and_guests_ha_wants_started_refuse(env):
    O.guests(env, {101: {'status': 'running'}, 102: {}, 103: {'node': 'node3', 'status': 'running'}})
    p = plan(env, 'datastore-fsck', _p())
    msg = next(i['message'] for i in p.public()['refusals'] if i['code'] == 'guests_running')
    assert '101' in msg and '103' in msg and '102' not in msg
    O.guests(env, {102: {}})
    env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:102'}, {'sid': 'vm:500', 'state': 'started'}]
    assert _codes(plan(env, 'datastore-fsck', _p())) == ['ha_wants_started']
    env.pve.data['/cluster/ha/resources'] = [{'sid': 'vm:102', 'state': 'stopped'}]
    assert plan(env, 'datastore-fsck', _p()).ok


def test_a_guest_whose_state_is_not_told_counts_as_running(env):
    O.guests(env, {101: {}})
    del env.pve.data['/cluster/resources?type=vm'][0]['status']
    assert _codes(plan(env, 'datastore-fsck', _p())) == ['guests_running']


def test_many_running_guests_are_named_up_to_twenty(env):
    O.guests(env, {v: {'status': 'running'} for v in range(200, 230)})
    msg = plan(env, 'datastore-fsck', _p()).public()['refusals'][0]['message']
    assert '219' in msg and '220' not in msg and 'and 10 more' in msg


def test_guests_that_cannot_be_read_refuse(env):
    env.pve.data['/cluster/resources?type=vm'] = [{'vmid': 101, 'node': 'node2', 'type': 'qemu'}]
    assert 'refs_unreadable' in _codes(plan(env, 'datastore-fsck', _p()))
    env.pve.data['/cluster/resources?type=vm'] = []
    env.pve.fail.add('/cluster/ha/resources')
    assert _codes(plan(env, 'datastore-fsck', _p())) == ['refs_unreadable']


def test_backup_jobs_that_take_such_a_guest_are_a_warning(env):
    O.guests(env, {101: {}})
    env.pve.data['/cluster/backup'] = [{'id': 'backup-a', 'vmid': '100,101'}, {'id': 'backup-b', 'vmid': '7'},
                                       {'id': 'backup-c', 'all': 1, 'exclude': '101'}]
    p = plan(env, 'datastore-fsck', _p())
    assert p.ok and _codes(p, 'warnings') == ['backup_jobs_affected']
    said = p.public()['warnings'][0]['message']
    assert 'backup-a' in said and 'backup-b' not in said and 'backup-c' not in said


def test_a_node_that_does_not_tell_refuses(env):
    env.c.fail[('node3', 'login')] = 'refused'
    p = plan(env, 'datastore-fsck', _p())
    assert ('node_unreadable', 'node3') in [(r['code'], r['node']) for r in p.public()['refusals']]
    env.c.fail.pop(('node3', 'login'))
    env.c.nodes['node2'].section_rc = {'pp_conf': 1}
    p = plan(env, 'datastore-fsck', _p())
    assert ('node_unreadable', 'node2') in [(r['code'], r['node']) for r in p.public()['refusals']]
    # a part only this plan reads, and fsck units systemd could not list
    for rc, edit, part in (({'blockdev': 1}, None, 'blockdev'),
                           ({}, lambda t: t.replace('fsckinst_rc 0', 'fsckinst_rc 1'), 'the units of the datastore')):
        env.c.nodes['node2'].section_rc = rc
        if edit:
            _edit(env, 'node2', edit)
        said = [r['message'] for r in plan(env, 'datastore-fsck', _p()).public()['refusals']
                if (r['code'], r['node']) == ('node_unreadable', 'node2')]
        assert said and part in said[0], (part, said)


def test_a_running_fsck_or_nodes_that_hold_it_differently_refuse(env):
    env.c.nodes['node2'].fsck_units[SID] = 'active'
    assert _codes(plan(env, 'datastore-fsck', _p())) == ['fsck_running']
    env.c.nodes['node2'].fsck_units[SID] = 'inactive'
    O.hold(env)
    path = f'/etc/pegaprox/ocfs2/{SID}.conf'
    files = env.c.nodes['node3'].files
    files[path] = files[path].replace('FSCK_MODE=check', 'FSCK_MODE=repair')
    assert _codes(plan(env, 'datastore-fsck', _p())) == ['offline_state_differs']


def test_a_hold_that_cannot_be_put_back_whole_refuses(env):
    O.hold(env)
    path = f'/etc/pegaprox/ocfs2/{SID}.conf'
    for node in env.c.nodes.values():
        node.files[path] = node.files[path].replace('FSCK_NODE=node1', 'FSCK_NODE=no_de')
    assert _codes(plan(env, 'datastore-fsck', _p())) == ['offline_state_unknown']


def test_a_repair_of_a_datastore_that_carries_a_heartbeat_region_needs_the_region_moved_first(env, monkeypatch):
    ocfs2_state.add_regions(N.CLUSTER, CID, [{'wwid': N.DATA, 'uuid': N.DATA_UUID, 'role': 'datastore'}])
    p = plan(env, 'datastore-fsck', _p(mode='repair'))
    said = [r['message'] for r in p.public()['refusals'] if r['code'] == 'offline_needs_region_move']
    assert said and 'Rebalance regions' in said[0]
    # lifted only by the constant the lab test sets
    monkeypatch.setattr(ocfs2_offline, 'FSCK_ON_REGION_OK', True)
    assert 'offline_needs_region_move' not in _codes(plan(env, 'datastore-fsck', _p(mode='repair')))


def test_a_check_runs_on_a_region_datastore_as_the_lab_did_it(env, monkeypatch):
    # fsck.ocfs2 -n reads only: six of them on a live region changed nothing in the lab
    ocfs2_state.add_regions(N.CLUSTER, CID, [{'wwid': N.DATA, 'uuid': N.DATA_UUID, 'role': 'datastore'}])
    p = plan(env, 'datastore-fsck', _p())
    assert 'offline_needs_region_move' not in _codes(p)
    # it says up front what a check that finds problems leaves: only a release brings it back
    (said,) = [i['message'] for i in p.public()['infos'] if i['code'] == 'fsck_check_on_region']
    assert 'a repair is refused until the region moves' in said and 'with release' in said
    monkeypatch.setattr(ocfs2_offline, 'FSCK_CHECK_ON_REGION_OK', False)
    assert 'offline_needs_region_move' in _codes(plan(env, 'datastore-fsck', _p()))


def test_a_region_configfs_runs_on_the_volume_counts_as_well(env):
    _edit(env, 'node2', lambda t: t.replace(
        f'|region {N.CLUSTER} {N.REGIONS[0]} ',
        f'|region {N.CLUSTER} {N.DATA_UUID} {N.dm_of(2, N.DATA)} 255 4300 2184 512\n'
        f'|region {N.CLUSTER} {N.REGIONS[0]} ', 1))
    p = plan(env, 'datastore-fsck', _p(mode='repair'))
    said = [r['message'] for r in p.public()['refusals'] if r['code'] == 'offline_needs_region_move']
    assert said and 'running on node2' in said[0]


def test_a_recovery_of_the_volume_refuses(env):
    _edit(env, 'node1', lambda t: t.replace('|= Recovery => Pid: -1  Nodes: None', '|= Recovery => Pid: 812  Nodes: 3'))
    p = plan(env, 'datastore-fsck', _p())
    assert ('recovery_running', 'node1') in [(r['code'], r['node']) for r in p.public()['refusals']]


def test_other_node_scripts_or_no_datastore_refuse(env):
    node = env.c.nodes['node2']
    path = '/etc/pegaprox/ocfs2/bundle.conf'
    node.files[path] = re.sub(r'SHA256=[0-9a-f]{64}', 'SHA256=' + 'f' * 64, node.files[path])
    assert 'scripts_outdated' in _codes(plan(env, 'datastore-fsck', _p()))
    assert _codes(plan(env, 'datastore-fsck', _p(storeid='ocfsnone'))) == ['no_datastore']


def test_another_filesystem_at_the_mountpoint_refuses(env):
    _edit(env, 'node3', lambda t: t.replace(f'/dev/mapper/{N.DATA} 252:{N.dm_of(3, N.DATA).split("-")[1]}',
                                            f'/dev/mapper/{N.DATA} 252:99', 1))
    assert 'mountpoint_in_use' in _codes(plan(env, 'datastore-fsck', _p()))


def test_the_switch_off_or_an_unfinished_domain_change_refuse(env):
    ocfs2_state.save_switch('ocfs2_enabled', False)
    assert 'switched_off' in _codes(plan(env, 'datastore-fsck', _p()))
    ocfs2_state.save_switch('ocfs2_enabled', True)
    d = ocfs2_state.list_domains(CID)[0]
    assert ocfs2_state.set_pending(N.CLUSTER, CID, {
        'kind': 'add', 'job_id': '0123456789abcdef', 'old_generation': d['generation'], 'new_generation': 'e' * 64,
        'at': '2026-12-01T10:00:00+00:00', 'node': 'node4', 'number': 4, 'ip': '192.0.2.14'})
    assert _codes(plan(env, 'datastore-fsck', _p())) == ['domain_change_pending']


def test_a_datastore_held_offline_already_is_checked_again_under_a_hold_of_its_own(env):
    env.pve.data['/storage'].append({'storage': 'ocfsextra', 'type': 'dir', 'path': f'/mnt/pve/{SID}/extra',
                                     'content': 'images', 'is_mountpoint': f'/mnt/pve/{SID}', 'shared': 1})
    O.hold(env, reenable=[SID, 'gone-storage'])
    env.c.nodes['node1'].results[SID] = O.result(rc=4)
    p = plan(env, 'datastore-fsck', _p(mode='repair'))
    pub = p.public()
    assert pub['ok'], pub['refusals']
    assert 'datastore_offline' in _codes(p, 'infos')
    assert 'exit 4' in next(i['message'] for i in pub['infos'] if i['code'] == 'datastore_offline')
    # what the earlier hold switched off and is still there comes back, the one enabled now goes off
    assert p.ctx['reenable'] == ['ocfsdata', 'ocfsextra'] and p.ctx['disable'] == ['ocfsextra']
    assert p.ctx['hold_before']['id'] == '0123456789abcdef' and p.ctx['enabled'] == []
    assert pub['facts']['mounted_on'] == []


@pytest.mark.parametrize('args,said', [
    ({'storeid': '../etc'}, 'storeid'), ({'storeid': SID, 'mode': 'force'}, 'mode'),
    ({'storeid': SID, 'node': 'no de'}, 'node'), ({'storeid': SID, 'remount': 'yes'}, 'remount'),
])
def test_the_query_of_a_check_is_read_strictly(args, said):
    with pytest.raises(FL.ParamError, match=said):
        ocfs2_offline.PARAMS['datastore-fsck'](args)


def test_the_query_and_the_body_give_the_same_params():
    assert ocfs2_offline.PARAMS['datastore-fsck']({'storeid': SID, 'mode': 'repair', 'node': 'node2',
                                                   'remount': '0'}) == \
        ocfs2_offline.fsck_params(SID, 'repair', 'node2', False)
    assert ocfs2_offline.PARAMS['datastore-fsck']({'storeid': SID}) == ocfs2_offline.fsck_params(SID)
    assert ocfs2_offline.fsck_params(SID, node='') == ocfs2_offline.fsck_params(SID)


@pytest.mark.parametrize('op,params', [('datastore-fsck', _p()),
                                       ('datastore-slots', {'storeid': SID, 'slots': 12, 'stop_guests': False})])
def test_more_storages_on_the_mount_than_a_hold_keeps_refuse(env, op, params):
    for i in range(16):
        env.pve.data['/storage'].append({'storage': f'ocfssub{i}', 'type': 'dir', 'path': f'/mnt/pve/{SID}/s{i}',
                                         'content': 'images', 'is_mountpoint': f'/mnt/pve/{SID}', 'shared': 1})
    assert 'storages_too_many' in _codes(plan(env, op, params))
    env.pve.data['/storage'].pop()
    assert 'storages_too_many' not in _codes(plan(env, op, params))
