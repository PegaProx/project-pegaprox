"""The one-click aio fix (ocfs2_aio.start_fix): the guests and drives the status lists, as a
job with a row in ocfs2_jobs, its claim held while it runs.

It works with the domain's aio option off and still needs OCFS2 datastores switched on, the
active instance and a connected cluster. It takes only VMs and drives the status lists for a
domain PegaProx manages; the same rules as the auto-fix apply to each drive. One audit entry
per changed drive, with the user who started it.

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

DISK = 'ocfsdata:{v}/vm-{v}-disk-0.qcow2,size=32G'


@pytest.fixture
def rig(db, monkeypatch):
    for name, empty in (('_dirty', {}), ('_follow', []), ('_tasks_seen', {}), ('_looked', {}), ('_fixed', {}),
                        ('_waiting', {}), ('_blocked', {}), ('_guest_locks', {})):
        monkeypatch.setattr(A, name, type(empty)())
    monkeypatch.setattr(A, '_board', nodejobs.Board('ocfs2-aio-test'))
    monkeypatch.setattr(H, '_cache', {})
    monkeypatch.setattr(H, '_discovered', {})
    audits = []
    import pegaprox.utils.audit as audit
    import pegaprox.utils.webhooks as webhooks
    monkeypatch.setattr(audit, 'log_audit', lambda user, action, details=None, **kw: audits.append((user, action, details)))
    monkeypatch.setattr(webhooks, 'notify_lifecycle', lambda *a, **kw: None)
    monkeypatch.setattr(A, '_channels', lambda cid: [])
    ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, True)
    seed_domain()
    # the one-click fix is what is left when the automatic one is off
    ocfs2_state.get_db().conn.execute('UPDATE ocfs2_domains SET aio_autofix = 0')
    ocfs2_state.get_db().conn.commit()
    api = GuestApi()
    api.add(101, status='stopped', config={'scsi0': DISK.format(v=101), 'scsi1': 'ocfsdata:101/vm-101-disk-1.qcow2'})
    api.add(102, status='running', config={'virtio0': DISK.format(v=102) + ',cache=writeback'})
    api.add(103, status='stopped', config={'scsi0': 'local-lvm:vm-103-disk-0,size=8G'})
    cluster_managers[CID] = api.manager()
    cache_domain(api)
    api.audits = audits
    yield api
    cluster_managers.pop(CID, None)


def _done(job):
    end = time.monotonic() + 10
    while time.monotonic() < end:
        row = ocfs2_state.get_job(job['id'])
        if row['state'] != 'running':
            return row
        time.sleep(0.02)
    raise AssertionError('the job did not end')


def test_everything_listed_is_fixed_with_the_domain_option_off(rig):
    job = A.start_fix(CID, [], user='alice', ip='192.0.2.9')
    assert job['kind'] == 'aio-fix' and job['claim'] == f'aio:{CID}' and job['started_by'] == 'alice'
    row = _done(job)
    assert row['state'] == 'done', row
    assert rig.guests[101]['config']['scsi0'] == DISK.format(v=101) + ',aio=native'
    assert rig.guests[101]['config']['scsi1'] == 'ocfsdata:101/vm-101-disk-1.qcow2,aio=native'
    # running: pending, its device untouched
    assert rig.guests[102]['config']['virtio0'] == DISK.format(v=102) + ',cache=writeback'
    assert rig.guests[102]['pending']['virtio0'] == DISK.format(v=102) + ',cache=writeback,aio=threads'
    assert rig.guests[103]['config']['scsi0'] == 'local-lvm:vm-103-disk-0,size=8G'
    assert sorted(a[2].split(':')[0] for a in rig.audits) == ['VM 101 scsi0', 'VM 101 scsi1', 'VM 102 virtio0']
    assert {a[0] for a in rig.audits} == {'alice'} and {a[1] for a in rig.audits} == {'ocfs2.aio.fix'}
    steps = {s['step']: (s['state'], s['message']) for s in row['steps']}
    assert steps['VM 102'][0] == 'ok' and 'needs a stop and start' in steps['VM 102'][1]
    # the claim went with the end of the job
    assert A._board.holder(('aio', CID)) is None
    st = A.status(CID, N.CLUSTER)
    assert [(p['vmid'], p['waiting'], p['needs_restart']) for p in st['pending']] == [(102, ['virtio0'], True)]


def test_only_what_was_asked_for_is_fixed(rig):
    row = _done(A.start_fix(CID, [{'vmid': 101, 'drives': ['scsi1']}], user='alice'))
    assert row['state'] == 'done'
    assert rig.guests[101]['config']['scsi0'] == DISK.format(v=101)
    assert rig.guests[101]['config']['scsi1'].endswith(',aio=native')
    assert rig.guests[102]['pending'] == {}


@pytest.mark.parametrize('guests,why', [
    ([{'vmid': 103}], 'not listed'),
    ([{'vmid': 101, 'drives': ['scsi7']}], 'scsi7 is not listed'),
    ([{'vmid': '101'}], 'whole number'),
    ([{'vmid': 101, 'drives': 'scsi0'}], 'list of disk keys'),
    ([{'vmid': 101, 'drives': ['net0']}], 'list of disk keys'),
    ([{'vmid': 101}, {'vmid': 101}], 'twice'),
    ([{'vmid': 101, 'node': 'node1'}], 'a guest is'),
    ({'vmid': 101}, 'a list'),
    ([{'vmid': v} for v in range(1, A.FIX_MAX + 2)], 'at most'),
])
def test_a_request_outside_the_list_is_refused(rig, guests, why):
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, guests, user='alice')
    assert e.value.status == 400 and why in e.value.message
    assert rig.puts == [] and ocfs2_state.list_jobs(CID) == []


def test_switched_off_it_does_not_start(rig):
    ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, False)
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, [], user='alice')
    assert (e.value.status, e.value.code) == (403, 'switched_off')
    assert ocfs2_state.list_jobs(CID) == []


def test_a_standby_does_not_start_it(rig, monkeypatch):
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, [], user='alice')
    assert e.value.status == 503


def test_a_cluster_that_is_not_connected_does_not_start_it(rig):
    cluster_managers[CID].is_connected = False
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, [], user='alice')
    assert e.value.status == 503 and ocfs2_state.list_jobs(CID) == []


def test_switched_off_while_it_runs_it_writes_no_further_guest(rig, monkeypatch):
    real = A.fix_guest

    def fix_then_switch_off(*a, **kw):
        out = real(*a, **kw)
        ocfs2_state.save_switch(ocfs2_state.SWITCH_ENABLED, False)
        return out
    monkeypatch.setattr(A, 'fix_guest', fix_then_switch_off)
    row = _done(A.start_fix(CID, [], user='alice'))
    assert [p for p, _d in rig.puts] == ['/nodes/node1/qemu/101/config']
    assert row['state'] == 'partial'
    assert any(s['step'] == 'stop' and 'switched off' in s['message'] for s in row['steps'])


def test_a_held_claim_is_a_409(rig):
    other = ocfs2_state.start_job(CID, 'aio-fix', f'aio:{CID}', 'another-instance:1', 600)
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, [], user='alice')
    assert e.value.status == 409 and other in e.value.message
    assert rig.puts == [] and A._board.holder(('aio', CID)) is None


def test_nothing_listed_is_a_409_and_no_managed_domain_a_404(rig):
    H._cache.clear()
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, [], user='alice')
    assert e.value.status == 409
    ocfs2_state.get_db().conn.execute('DELETE FROM ocfs2_domains')
    ocfs2_state.get_db().conn.commit()
    cache_domain(rig, managed=False)
    with pytest.raises(A.FixRefused) as e:
        A.start_fix(CID, [], user='alice')
    assert e.value.status == 404 and rig.puts == []


def test_a_vm_that_is_gone_leaves_the_job_partial(rig):
    del rig.guests[102]
    row = _done(A.start_fix(CID, [], user='alice'))
    assert row['state'] == 'partial'
    assert {s['step']: s['state'] for s in row['steps']}['VM 102'] == 'failed'
