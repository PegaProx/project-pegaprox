"""Emptying a datastore (core/ocfs2_grow.py, op datastore-evacuate), and what the storage
balancing does with OCFS2 members (api/storage.py, core/ocfs2_fill.py).

Every disk of the datastore moves to another datastore of the domain that takes it below its
fill limit, the emptiest first, one move after the other through the balancer's own call
(move_disk, the source deleted once copied). A target at its limit, of unknown level, or one
its domain keeps from taking disks (read-only, hanging, offline, recovering) takes none. A
running container cannot move, nor a locked guest, nor a running drive on io_uring onto
OCFS2. The fill level of each target is read once more right before its move.

The balancer never sends a disk to such a member either, and a member over its fill limit
sheds disks whatever the spread says.

MK Dec 2026
"""
import time
from urllib.parse import quote

import pytest

import _ocfs2_node as N
from _ocfs2_flows import CID, WITH_DATASTORE, Cluster, db_domain, make_env, plan, run_job
from pegaprox.api import storage as ST
from pegaprox.background import ocfs2_aio, ocfs2_health as H
from pegaprox.core import ocfs2_fill as FI, ocfs2_state

GIB = 1024 ** 3
UPID = 'UPID:node1:0000A1B2:0001C3D4:6700AB01:qmmove:101:root@pam:'


def _rows(used):
    out = []
    for n in ('node1', 'node2', 'node3'):
        for sid, u in used.items():
            out.append({'type': 'storage', 'storage': sid, 'node': n, 'status': 'available', 'shared': 1,
                        'maxdisk': 100 * GIB, 'disk': u})
    return out


@pytest.fixture
def env(db, monkeypatch):
    storages = [dict(s) for s in WITH_DATASTORE] + [{'storage': 'ocfsdata2', 'type': 'dir', 'path': '/mnt/pve/ocfsdata2',
                                                    'is_mountpoint': 'yes', 'shared': 1, 'content': 'images'}]
    e = make_env(monkeypatch, Cluster(domain=True), storages=storages)
    db_domain()
    ocfs2_state.insert_datastore(N.CLUSTER, storeid='ocfsdata2', wwid=N.FREE, fs_uuid='D' + '0' * 30 + '2', slots=8,
                                 cluster_size=1048576, size_bytes=100 * GIB, localalloc_mb=4096,
                                 snapshot_mode='internal')
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {'cluster_id': CID, 'domain': N.CLUSTER, 'managed': True,
                                                         'items': [], 'datastores': [], 'checked_at': time.time(),
                                                         'lawinmoves': {}, 'storages_on': {}}})
    monkeypatch.setattr(FI, '_rows', {})
    e.pve.data['/cluster/resources?type=storage'] = _rows({'ocfsdata': 60 * GIB, 'ocfsdata2': 20 * GIB})
    cfg = {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,size=8G', 'ide2': 'none,media=cdrom'}
    e.pve.data['/cluster/resources?type=vm'] = [{'vmid': 101, 'node': 'node1', 'type': 'qemu', 'status': 'running'}]
    e.pve.data['/nodes/node1/qemu/101/config'] = cfg
    e.pve.data['/nodes/node1/qemu/101/config?current=1'] = cfg
    e.pve.data['/nodes/node1/qemu/101/status/current'] = {'status': 'running'}
    e.pve.data[f"/nodes/node1/tasks/{quote(UPID, safe='')}/status"] = {'status': 'stopped', 'exitstatus': 'OK'}
    e.moves = []

    def post(url, data=None, **kw):
        path = url.split('/api2/json', 1)[1]
        if path.endswith(('/move_disk', '/move_volume')):
            e.moves.append((path, dict(data or {})))
            import types
            return types.SimpleNamespace(status_code=200, json=lambda: {'data': UPID}, text='')
        return e.pve._write('POST', url, data=data, **kw)
    e.mgr._api_post.side_effect = post
    e.followed = []
    monkeypatch.setattr(ocfs2_aio, 'follow', lambda *a, **kw: e.followed.append(a))
    return e


def _codes(p, sev='refusal'):
    return {i['code'] for i in p.items if i['severity'] == sev}


def test_the_plan_sends_each_disk_to_a_datastore_with_room(env):
    p = plan(env, 'datastore-evacuate', {'storeid': 'ocfsdata'})
    assert p.ok, p.public()['refusals']
    assert p.facts['moves'] == [{'vmid': 101, 'type': 'qemu', 'node': 'node1', 'disk': 'scsi0', 'size': 8 * GIB,
                                 'from': 'ocfsdata', 'to': 'ocfsdata2'}]
    assert p.public()['confirm']['password'] is False and [s['id'] for s in p.steps] == ['moves']


def test_the_job_moves_through_the_balancers_call_and_follows_the_aio(env):
    row = run_job(env, 'datastore-evacuate', {'storeid': 'ocfsdata'})
    assert row['state'] == 'done', row
    assert env.moves == [('/nodes/node1/qemu/101/move_disk', {'disk': 'scsi0', 'storage': 'ocfsdata2', 'delete': 1})]
    assert env.followed and env.followed[0][2] == 101


def test_a_target_at_its_limit_takes_nothing(env):
    env.pve.data['/cluster/resources?type=storage'] = _rows({'ocfsdata': 60 * GIB, 'ocfsdata2': 78 * GIB})
    p = plan(env, 'datastore-evacuate', {'storeid': 'ocfsdata'})
    assert 'evacuate_no_room' in _codes(p) and 'evacuate_target_skipped' in _codes(p, 'info')


def test_a_disk_that_would_take_the_target_past_its_limit_stays(env):
    env.pve.data['/cluster/resources?type=storage'] = _rows({'ocfsdata': 60 * GIB, 'ocfsdata2': 71 * GIB})
    assert 'evacuate_no_room' in _codes(plan(env, 'datastore-evacuate', {'storeid': 'ocfsdata'}))


@pytest.mark.parametrize('code', ['datastore_read_only', 'datastore_hanging', 'recovery_running'])
def test_a_target_its_domain_keeps_from_taking_disks_takes_none(env, code):
    H._cache[(CID, N.CLUSTER)]['items'] = [{'code': code, 'severity': 'critical', 'storage': 'ocfsdata2'}]
    p = plan(env, 'datastore-evacuate', {'storeid': 'ocfsdata'})
    assert 'evacuate_no_room' in _codes(p)


def test_a_running_container_and_a_locked_guest_cannot_move(env):
    env.pve.data['/cluster/resources?type=vm'] += [{'vmid': 102, 'node': 'node2', 'type': 'lxc', 'status': 'running'},
                                                   {'vmid': 103, 'node': 'node2', 'type': 'qemu', 'status': 'stopped'}]
    env.pve.data['/nodes/node2/lxc/102/config'] = {'rootfs': 'ocfsdata:102/vm-102-disk-0.raw,size=4G'}
    env.pve.data['/nodes/node2/qemu/103/config'] = {'scsi0': 'ocfsdata:103/vm-103-disk-0.qcow2,size=4G',
                                                    'lock': 'backup'}
    assert {'evacuate_ct_running', 'evacuate_guest_locked'} <= _codes(plan(env, 'datastore-evacuate',
                                                                           {'storeid': 'ocfsdata'}))


def test_a_running_drive_on_io_uring_does_not_go_onto_ocfs2(env):
    cfg = {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=8G'}
    env.pve.data['/nodes/node1/qemu/101/config'] = cfg
    env.pve.data['/nodes/node1/qemu/101/config?current=1'] = cfg
    assert 'evacuate_aio' in _codes(plan(env, 'datastore-evacuate', {'storeid': 'ocfsdata'}))


def test_the_level_of_the_target_is_read_again_right_before_its_move(env, monkeypatch):
    def full(p):
        env.pve.data['/cluster/resources?type=storage'] = _rows({'ocfsdata': 60 * GIB, 'ocfsdata2': 80 * GIB})
        monkeypatch.setattr(FI, '_rows', {})
    row = run_job(env, 'datastore-evacuate', {'storeid': 'ocfsdata'}, before=full)
    assert row['state'] == 'failed' and 'ocfsdata2' in row['error']
    assert env.moves == []


def test_an_empty_datastore_has_nothing_to_move(env):
    env.pve.data['/cluster/resources?type=vm'] = []
    p = plan(env, 'datastore-evacuate', {'storeid': 'ocfsdata'})
    assert p.ok and p.steps == [] and 'evacuate_empty' in _codes(p, 'info')


def test_a_datastore_held_offline_is_not_evacuated(env):
    from pegaprox.core import ocfs2_files as F
    hold = {'reason': 'fsck', 'id': '0123456789abcdef', 'since': 1764500000, 'mode': 'check', 'node': 'node1',
            'remount': True, 'reenable': ['ocfsdata']}
    ds = next(s for s in ocfs2_state.list_domains(CID)[0]['datastores'] if s['storeid'] == 'ocfsdata')
    conf, _l = F.datastore_files(N.CLUSTER, ds, offline=hold)
    for n in env.c.nodes.values():
        n.install(F.manifest(conf)[0])
    assert 'datastore_offline' in _codes(plan(env, 'datastore-evacuate', {'storeid': 'ocfsdata'}))


# --- the balancer ------------------------------------------------------------------------

def _member(name, pct, **ocfs2):
    m = {'storage': name, 'usable': True, 'usage_percent': pct, 'total': 100, 'used': pct, 'shared': True}
    if ocfs2:
        m['ocfs2'] = dict({'unknown': False, 'locked': False, 'blocked': None, 'limit': 90, 'reserve': 0,
                           'size': 100 * GIB, 'used': int(pct * GIB), 'effective_pct': pct}, **ocfs2)
    return m


def test_a_locked_or_unknown_member_is_never_the_target():
    stats = [_member('a', 70), _member('b', 89, locked=True), _member('c', 10, unknown=True),
             _member('d', 40, blocked='datastore_hanging'), _member('e', 50, locked=False)]
    imbalance, src, dst = ST._spread(stats)
    assert src['storage'] == 'b' and dst['storage'] == 'e' and imbalance == 39


def test_without_any_target_there_is_no_spread():
    assert ST._spread([_member('a', 70), _member('b', 10, locked=True)]) == (None, None, None)


def test_a_member_over_its_limit_sheds_disks_to_the_emptiest_one_that_takes_them():
    stats = [_member('a', 91, locked=True), _member('b', 60), _member('c', 30, unknown=True), _member('d', 50)]
    over, to = ST._over_limit(stats)
    assert over['storage'] == 'a' and to['storage'] == 'd'
    assert ST._over_limit([_member('a', 60), _member('b', 40)]) == (None, None)


def test_a_member_over_its_limit_sends_nothing_to_one_as_full_or_fuller():
    assert ST._over_limit([_member('a', 91, locked=True), _member('b', 97)]) == (None, None)
    assert ST._over_limit([_member('a', 91, locked=True), _member('b', 91)]) == (None, None)
    # the fullest locked member sheds first, to the emptiest member below it
    over, to = ST._over_limit([_member('a', 91, locked=True), _member('b', 95, locked=True), _member('c', 93),
                               _member('d', 97)])
    assert (over['storage'], to['storage']) == ('b', 'c')


@pytest.mark.parametrize('adds,ok', [(9 * GIB, True), (10 * GIB, False)])
def test_a_move_is_allowed_only_below_the_limit_of_its_target(adds, ok):
    assert FI.balance_allows(_member('x', 80.0), adds) is True     # no OCFS2: no limit here
    assert FI.balance_allows(_member('x', 80.0, used=80 * GIB), adds) is ok
