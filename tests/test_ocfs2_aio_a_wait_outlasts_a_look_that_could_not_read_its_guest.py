"""A drive waiting for its guest's stop and start leaves the list only by a look that read
that guest, or one that listed every storage on the datastores and found no volume of it (its
disk went elsewhere, or the VM is gone), also while the config of another guest there could
not be read. A look whose guest list, storage contents or config read failed for this guest,
one that ran out of time, one that left it out over the limit of configs per look, one of a
cluster that was not connected, and one where a disabled storage hid its volumes: the drive
stays waiting, and the status keeps saying the VM needs a stop and start.

The looks here are the status loop's own, against the API stand-in of _ocfs2_pve. The fields
that say which guests a look read stay out of the status view.

MK Nov 2026
"""
import threading
import time

import pytest

import _ocfs2_node as N
from _ocfs2_pve import CID, GUEST, Logins, Pve, health_answers, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.globals import cluster_managers

DISK = f'ocfsdata:{GUEST}/vm-{GUEST}-disk-0.qcow2,size=32G'
FIXED = DISK + ',aio=native'


@pytest.fixture
def loop(db, monkeypatch):
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    monkeypatch.setattr(H, '_inflight', set())
    monkeypatch.setattr(H, '_active_since', [None])
    monkeypatch.setattr(H, '_domain_clusters', [None])
    monkeypatch.setattr(H, '_last_prune', [0.0])
    monkeypatch.setattr(H, '_cycle', dict(H._cycle))
    monkeypatch.setattr(H, '_stop', threading.Event())
    monkeypatch.setattr(H, 'STEP_MAX', 0)
    monkeypatch.setattr(H, '_opener', Logins(health_answers(pve='9.2.25', fw=N.cluster_fw())))
    monkeypatch.setattr(A, '_waiting', {})
    seed_domain()
    # the change was written a minute before the look
    A._waiting[CID] = {GUEST: {'at': time.time() - 60, 'node': 'node2', 'name': f'g{GUEST}', 'running': True,
                               'drives': {'scsi0': 'native'}, 'domain': N.CLUSTER}}
    yield
    cluster_managers.pop(CID, None)


def _look(config, pending=None, connected=True, **kw):
    pve = Pve(guests={GUEST: ('node2', 'qemu', config, pending)}, **kw)
    cluster_managers[CID] = pve.manager(connected=connected)
    assert H.run_cycle() is True
    A._prune_waiting()
    return H.cached(CID, N.CLUSTER)


def _waits():
    return {v: dict(w['drives']) for v, w in (A._waiting.get(CID) or {}).items()}


@pytest.mark.parametrize('fail', [
    f'/nodes/node2/qemu/{GUEST}/pending',
    '/cluster/resources?type=vm',
    '/nodes/node1/storage/ocfsdata/content',
    '/storage',
], ids=['config', 'guest-list', 'contents', 'storages'])
def test_a_look_that_could_not_read_the_guest_leaves_its_wait(loop, fail):
    # the change applied meanwhile: had the look read the guest, the wait would end
    fails = [fail]
    if 'content' in fail:
        fails = [f'/nodes/{n}/storage/ocfsdata/content' for n in N.NODES]
    e = _look({'scsi0': FIXED}, fail=fails)
    assert GUEST not in e['guests_read'] and e['guests_whole'] is False
    assert _waits() == {GUEST: {'scsi0': 'native'}}
    g, = A.status(CID, N.CLUSTER)['pending']
    assert (g['vmid'], g['waiting'], g['needs_restart']) == (GUEST, ['scsi0'], True)


def test_a_look_at_a_cluster_that_is_not_connected_leaves_the_wait(loop):
    e = _look({'scsi0': FIXED}, connected=False)
    assert e['state'] == 'unknown' and e['guests_read'] == [] and e['guests_whole'] is False
    assert _waits() == {GUEST: {'scsi0': 'native'}}


def test_a_look_out_of_time_for_the_configs_leaves_the_wait(loop, monkeypatch):
    real = H.guests_on

    def late(seen, nodes, on, end):
        return real(seen, nodes, on, H._mono() - 1)
    monkeypatch.setattr(H, 'guests_on', late)
    e = _look({'scsi0': FIXED})
    assert e['guests_whole'] is False
    assert _waits() == {GUEST: {'scsi0': 'native'}}


def test_a_disabled_storage_hides_the_volume_and_the_wait_stays(loop):
    storages = [dict(s, disable=1) if s['storage'] == 'ocfsdata' else s for s in N.STORAGES]
    e = _look({'scsi0': FIXED}, storages=storages)
    assert e['guests_whole'] is False
    assert _waits() == {GUEST: {'scsi0': 'native'}}


def test_a_look_that_read_the_guest_settles_its_wait(loop):
    e = _look({'scsi0': DISK}, {'scsi0': FIXED})
    assert e['guests_read'] == [GUEST] and e['guests_whole'] is True
    assert _waits() == {GUEST: {'scsi0': 'native'}}
    # stopped and started: the change applied
    _look({'scsi0': FIXED})
    assert _waits() == {}


def test_a_look_that_listed_every_guest_without_it_ends_the_wait(loop):
    # the disk went elsewhere: the guest has no volume on the datastores any more
    pve = Pve(guests={})
    pve.data['/cluster/resources?type=vm'] = [{'vmid': GUEST, 'node': 'node2', 'type': 'qemu', 'name': 'g'}]
    cluster_managers[CID] = pve.manager()
    assert H.run_cycle() is True
    e = H.cached(CID, N.CLUSTER)
    assert e['guests_read'] == [] and e['guests_whole'] is True
    A._prune_waiting()
    assert _waits() == {}


OTHER = GUEST + 1
OTHER_DISK = f'ocfsdata:{OTHER}/vm-{OTHER}-disk-0.qcow2,size=32G'


@pytest.mark.parametrize('gone', ['deleted', 'moved-off'])
def test_a_wait_ends_once_its_guest_has_no_volume_there_while_another_guest_stays_unread(loop, gone):
    # the config of the other guest cannot be read (its node is down), so no look reads every guest
    pve = Pve(guests={OTHER: ('node3', 'qemu', {'scsi0': OTHER_DISK}, None)},
              fail=[f'/nodes/node3/qemu/{OTHER}/pending'])
    if gone == 'moved-off':
        pve.data['/cluster/resources?type=vm'].append({'vmid': GUEST, 'node': 'node2', 'type': 'qemu', 'name': 'g'})
    cluster_managers[CID] = pve.manager()
    assert H.run_cycle() is True
    e = H.cached(CID, N.CLUSTER)
    assert e['guests_read'] == [] and e['guests_whole'] is False and e['guests_unread'] == [OTHER]
    # the status tells it before the next prune does
    assert A.status(CID, N.CLUSTER)['pending'] == []
    A._prune_waiting()
    assert _waits() == {}


def test_a_guest_list_that_cannot_be_read_still_ends_the_wait_of_a_guest_with_no_volume_there(loop):
    pve = Pve(guests={OTHER: ('node3', 'qemu', {'scsi0': OTHER_DISK}, None)}, fail=['/cluster/resources?type=vm'])
    cluster_managers[CID] = pve.manager()
    assert H.run_cycle() is True
    assert H.cached(CID, N.CLUSTER)['guests_unread'] == [OTHER]
    A._prune_waiting()
    assert _waits() == {}


def test_a_guest_left_out_over_the_limit_of_configs_keeps_its_wait(loop, monkeypatch):
    monkeypatch.setattr(H, 'GUESTS_MAX', 1)
    first = GUEST - 1
    fine = f'ocfsdata:{first}/vm-{first}-disk-0.qcow2,aio=native'
    pve = Pve(guests={first: ('node3', 'qemu', {'scsi0': fine}, None),
                      GUEST: ('node2', 'qemu', {'scsi0': FIXED}, None)})
    cluster_managers[CID] = pve.manager()
    assert H.run_cycle() is True
    e = H.cached(CID, N.CLUSTER)
    assert e['guests_read'] == [first] and e['guests_unread'] == [GUEST]
    A._prune_waiting()
    assert _waits() == {GUEST: {'scsi0': 'native'}}
    g, = A.status(CID, N.CLUSTER)['pending']
    assert (g['vmid'], g['waiting']) == (GUEST, ['scsi0'])


def test_the_status_view_carries_no_guest_list_of_the_look(loop):
    _look({'scsi0': DISK}, {'scsi0': FIXED})
    v, = H.status(CID)['domains']
    assert 'guests_read' not in v and 'guests_whole' not in v and 'guests_unread' not in v
