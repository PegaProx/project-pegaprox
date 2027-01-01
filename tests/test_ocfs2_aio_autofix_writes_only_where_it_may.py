"""The aio auto-fix of background/ocfs2_aio.py, driven against the guest config API of
_ocfs2_guests and the status cache of ocfs2_health.

It writes only for domains of the database whose aio option is on, only while OCFS2
datastores are switched on, only on the active instance. A stopped VM gets aio=native at once
and every other drive option stays byte for byte; a running VM gets it as pending and is
listed as needing a stop and start, its running device untouched. One run handles at most
GUESTS_PER_RUN VMs, the guests a finished task touched first. Each change is audited per
drive and sent as a lifecycle notice; nothing is written twice.

MK Nov 2026
"""
import time

import pytest

import _ocfs2_node as N
from _ocfs2_guests import GuestApi, cache_domain
from _ocfs2_pve import CID, seed_domain
from pegaprox.background import ocfs2_aio as A
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, nodejobs, ocfs2_state
from pegaprox.globals import cluster_managers

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,iothread=1,discard=on,size=32G'
CHANNELS = A._channels
LOCAL = 'local-lvm:vm-{v}-disk-1,size=8G'


@pytest.fixture
def rig(db, monkeypatch):
    for name, empty in (('_dirty', {}), ('_follow', []), ('_tasks_seen', {}), ('_looked', {}), ('_fixed', {}),
                        ('_waiting', {}), ('_blocked', {}), ('_guest_locks', {})):
        monkeypatch.setattr(A, name, type(empty)())
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-test'))
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    audits, notices = [], []
    import pegaprox.utils.audit as audit
    import pegaprox.utils.webhooks as webhooks
    monkeypatch.setattr(audit, 'log_audit', lambda user, action, details=None, **kw: audits.append((user, action, details)))
    monkeypatch.setattr(webhooks, 'notify_lifecycle', lambda event, title, message, **kw: notices.append(
        (event, title, message, kw.get('severity'), kw.get('channel_ids'))))
    monkeypatch.setattr(A, '_channels', lambda cid: ['hook-1'])
    ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, True)
    seed_domain()
    api = GuestApi()

    class Rig:
        pass
    r = Rig()
    r.api, r.audits, r.notices = api, audits, notices

    def start(cache=True):
        cluster_managers[CID] = api.manager()
        if cache:
            cache_domain(api)
    r.start = start
    yield r
    cluster_managers.pop(CID, None)


def _vm(rig, vmid, status='stopped', disk=DISK, **kw):
    rig.api.add(vmid, status=status, config={'scsi0': disk.format(v=vmid), 'scsi1': LOCAL.format(v=vmid),
                                             'ide2': 'none,media=cdrom', 'boot': 'order=scsi0'}, **kw)


def _written(rig):
    return [(path, {k: v for k, v in data.items() if k != 'digest'}) for path, data in rig.api.puts]


def test_a_stopped_vm_gets_aio_native_at_once_and_nothing_else_changes(rig):
    _vm(rig, 101)
    rig.start()
    assert A.run_once() is True
    assert _written(rig) == [('/nodes/node1/qemu/101/config',
                              {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,iothread=1,discard=on,size=32G,aio=native'})]
    # with the digest of the config it read, never without
    assert rig.api.puts[0][1]['digest'] and rig.api.guests[101]['pending'] == {}
    assert rig.api.guests[101]['config']['scsi1'] == LOCAL.format(v=101)
    assert rig.audits == [('system', 'ocfs2.aio.fix', 'VM 101 scsi0: aio not set (io_uring, the Proxmox VE default) '
                                                      '-> native, applied (automatic, listed)')]
    assert [(n[0], n[3], n[4]) for n in rig.notices] == [('ocfs2.aio.fix', 'info', ['hook-1'])]
    st = A.status(CID, N.CLUSTER)
    assert st['autofix'] is True and st['pending'] == []
    assert [(f['vmid'], f['drive'], f['old'], f['new'], f['state'], f['by']) for f in st['fixed_recently']] == \
        [(101, 'scsi0', None, 'native', 'applied', 'system')]


def test_a_running_vm_gets_it_as_pending_and_its_device_is_never_touched(rig):
    _vm(rig, 102, status='running', disk='ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=io_uring,cache=writeback,size=32G')
    rig.start()
    A.run_once()
    g = rig.api.guests[102]
    # what runs stays what it was; the change waits for the next start
    assert g['config']['scsi0'] == 'ocfsdata:102/vm-102-disk-0.qcow2,aio=io_uring,cache=writeback,size=32G'
    assert g['pending'] == {'scsi0': 'ocfsdata:102/vm-102-disk-0.qcow2,aio=threads,cache=writeback,size=32G'}
    assert 'pending until the VM is stopped and started' in rig.audits[0][2]
    assert rig.notices[0][3] == 'critical' and 'stop and start' in rig.notices[0][1]
    st = A.status(CID, N.CLUSTER)
    assert [(p['vmid'], p['drives'], p['waiting'], p['needs_restart'], p['running']) for p in st['pending']] == \
        [(102, [], ['scsi0'], True, True)]
    reads = lambda: rig.api.gets.count('/nodes/node1/qemu/102/status/current')
    # the same look is not read again
    A.run_once()
    assert reads() == 1
    # once the status loop has seen the pending change, it stays listed, and nothing is read or written again
    cache_domain(rig.api, checked_at=time.time() + 1)
    A.run_once()
    A.run_once()
    assert len(rig.api.puts) == 1 and len(rig.audits) == 1 and reads() == 1
    assert A.status(CID, N.CLUSTER)['pending'][0]['waiting'] == ['scsi0']


def test_a_stopped_vm_is_not_written_twice(rig):
    _vm(rig, 103)
    rig.start()
    A.run_once()
    cache_domain(rig.api, checked_at=time.time() + 1)
    A.touch(CID, 103)
    A.run_once()
    A.run_once()
    assert len(rig.api.puts) == 1


def test_a_domain_pegaprox_does_not_manage_is_never_touched(rig):
    _vm(rig, 104)
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    rig.start(cache=False)
    cache_domain(rig.api, managed=False)
    A.touch(CID, 104)
    A.run_once()
    assert rig.api.puts == [] and rig.audits == []


@pytest.mark.parametrize('off', ['switch', 'option'])
def test_nothing_is_written_with_the_switch_or_the_domain_option_off(rig, off):
    _vm(rig, 105)
    if off == 'switch':
        ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, False)
    else:
        ocfs2_state.get_db().conn.execute('UPDATE ocfs2_domains SET aio_autofix = 0')
        ocfs2_state.get_db().conn.commit()
    rig.start()
    A.touch(CID, 105)
    A.run_once()
    assert rig.api.puts == [] and rig.api.gets == []
    # still listed, for the alarm and the one-click fix
    assert [p['vmid'] for p in A.status(CID, N.CLUSTER)['pending']] == [105]


def test_a_standby_writes_nothing(rig, monkeypatch):
    _vm(rig, 106)
    rig.start()
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    A.run_once()
    assert rig.api.puts == []


def test_the_switch_turned_off_during_a_run_stops_the_next_write(rig, monkeypatch):
    for v in (110, 111, 112):
        _vm(rig, v)
    rig.start()
    real = A.fix_guest
    seen = []

    def fix_then_switch_off(*a, **kw):
        out = real(*a, **kw)
        seen.append(a[2])
        ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, False)
        return out
    monkeypatch.setattr(A, 'fix_guest', fix_then_switch_off)
    A.run_once()
    # the first VM was written; the gate of the second one saw the switch off
    assert [p for p, _d in rig.api.puts] == ['/nodes/node1/qemu/110/config']
    assert seen == [110, 111]


def test_one_run_handles_at_most_its_bound_and_the_next_one_the_rest(rig):
    for v in range(200, 225):
        _vm(rig, v)
    rig.start()
    A.run_once()
    assert len(rig.api.puts) == A.GUESTS_PER_RUN
    A.run_once()
    assert len(rig.api.puts) == 25
    assert sorted(int(p.split('/')[4]) for p, _d in rig.api.puts) == list(range(200, 225))


def test_a_guest_a_finished_task_touched_goes_before_the_listed_ones(rig):
    for v in range(200, 225):
        _vm(rig, v)
    rig.start()
    # created after the status loop looked, so it is not listed yet
    _vm(rig, 300)
    rig.api.tasks = [{'upid': 'UPID:node1:0001:0002:00000003:qmcreate:300:root@pam:', 'type': 'qmcreate',
                      'id': '300', 'status': 'OK', 'endtime': 1},
                     {'upid': 'UPID:node1:0001:0002:00000004:qmstart:201:root@pam:', 'type': 'qmstart',
                      'id': '201', 'status': 'OK', 'endtime': 1}]
    A.run_once()
    assert rig.api.puts[0][0] == '/nodes/node1/qemu/300/config'
    assert len(rig.api.puts) == A.GUESTS_PER_RUN


def test_a_failed_task_or_one_still_running_marks_nothing(rig):
    _vm(rig, 301)
    rig.start(cache=False)
    rig.api.tasks = [{'upid': 'UPID:node1:1:2:3:qmclone:301:root@pam:', 'type': 'qmclone', 'id': '301',
                      'status': 'clone failed', 'endtime': 1},
                     {'upid': 'UPID:node1:1:2:4:qmmove:301:root@pam:', 'type': 'qmmove', 'id': '301'}]
    A.run_once()
    assert rig.api.puts == []


def test_a_locked_vm_and_a_drive_with_another_pending_change_are_left_alone_and_named(rig):
    _vm(rig, 120, lock='backup')
    _vm(rig, 121, status='running',
        pending={'scsi0': 'ocfsdata:121/vm-121-disk-0.qcow2,iothread=1,discard=on,size=32G,iops_rd=100'})
    rig.start()
    A.run_once()
    assert rig.api.puts == [] and rig.audits == []
    blocked = {p['vmid']: p['blocked'] for p in A.status(CID, N.CLUSTER)['pending']}
    assert 'locked (backup)' in blocked[120][0]['why']
    assert 'another change of this drive is pending' in blocked[121][0]['why']


def test_a_config_changed_since_it_was_read_is_not_overwritten(rig, monkeypatch):
    _vm(rig, 122)
    rig.start()
    real_get = rig.api.get

    def get_then_change(url, **kw):
        out = real_get(url, **kw)
        if url.endswith('/qemu/122/pending'):
            rig.api.guests[122]['config']['memory'] = '4096'
        return out
    monkeypatch.setattr(rig.api, 'get', get_then_change)
    cluster_managers[CID]._api_get.side_effect = get_then_change
    A.run_once()
    assert len(rig.api.puts) == 1
    assert rig.api.guests[122]['config']['scsi0'] == DISK.format(v=122)
    assert rig.audits == [] and rig.notices == []
    assert 'did not take the change' in A.status(CID, N.CLUSTER)['pending'][0]['blocked'][0]['why']


def test_a_guest_whose_state_cannot_be_read_is_written_nothing(rig):
    _vm(rig, 123)
    rig.start()
    rig.api.fail.add('/nodes/node1/qemu/123/status/current')
    A.run_once()
    assert rig.api.puts == []
    assert 'state could not be read' in A.status(CID, N.CLUSTER)['pending'][0]['blocked'][0]['why']


def test_a_config_without_a_digest_is_written_nothing(rig):
    _vm(rig, 124)
    rig.api.no_digest = True
    rig.start()
    A.run_once()
    assert rig.api.puts == []
    assert 'without a digest' in A.status(CID, N.CLUSTER)['pending'][0]['blocked'][0]['why']


def test_no_write_goes_out_without_a_confirmed_lease(rig, monkeypatch):
    _vm(rig, 125)
    rig.start()
    monkeypatch.setattr(ha, 'confirm_step', lambda *a, **kw: False)
    A.run_once()
    assert rig.api.puts == []


def test_a_task_seen_while_it_runs_counts_once_it_ended(rig):
    _vm(rig, 302)
    rig.start(cache=False)
    upid = 'UPID:node1:1:2:5:qmrestore:302:root@pam:'
    rig.api.tasks = [{'upid': upid, 'type': 'qmrestore', 'id': '302', 'status': 'running'}]
    A.run_once()
    assert rig.api.puts == []
    rig.api.tasks = [{'upid': upid, 'type': 'qmrestore', 'id': '302', 'status': 'OK', 'endtime': 9}]
    A.run_once()
    assert [p for p, _d in rig.api.puts] == ['/nodes/node1/qemu/302/config']


def test_the_auto_fix_keeps_out_of_a_cluster_a_one_click_fix_runs_in(rig):
    _vm(rig, 126)
    rig.start()
    A._board.register(nodejobs.Job(A._board, 'aio-fix', 'alice', None), [('aio', CID)], lambda *c: 'held')
    A.run_once()
    assert rig.api.puts == []


def test_the_notice_goes_to_the_channels_of_the_clusters_ocfs2_rules(rig, monkeypatch):
    from pegaprox.background import alerts
    rules = [{'metric': 'ocfs2_health', 'cluster_id': CID, 'enabled': True, 'channels': ['email', 'hook-a']},
             {'metric': 'ocfs2_health', 'cluster_id': CID, 'enabled': False, 'channels': ['hook-off']},
             {'metric': 'ocfs2_health', 'cluster_id': 'other', 'enabled': True, 'channels': ['hook-b']},
             {'metric': 'zfs_health', 'cluster_id': CID, 'enabled': True, 'channels': ['hook-c']}]
    monkeypatch.setattr(alerts, 'load_alerts_config', lambda: {'alerts': rules})
    assert CHANNELS(CID) == ['hook-a']
    import pegaprox.api.helpers as helpers
    monkeypatch.setattr(helpers, 'load_server_settings', lambda: {'alert_webhooks': [{'id': 'w1'}, {'id': 'w2'}]})
    # the alert loop's word for every channel is no channel in a stored list; a rule from
    # before `channels` whose action is 'all' still reaches every one
    rules.append({'metric': 'ocfs2_health', 'cluster_id': CID, 'channels': ['__all_webhooks__']})
    assert CHANNELS(CID) == ['hook-a']
    rules.append({'metric': 'ocfs2_health', 'cluster_id': CID, 'action': 'all'})
    assert CHANNELS(CID) == ['hook-a', 'w1', 'w2']
