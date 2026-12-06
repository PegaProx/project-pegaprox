"""The disk timeouts inside the guests on the OCFS2 datastores (core/ocfs2_guest_timeouts.py).

After a node crash the guests on the other nodes wait for their disks up to the dead time and
the path budget; a guest that gives a command up sooner sees I/O errors. The recommended timeout
is max(180, dead time + path budget + 60), the dead time standing in for a budget not measured.

Reading goes through the QEMU guest agent, on demand: the running VMs with a volume on the
domain's datastores, 50 per call at most, 8 at a time, each within its own deadline. A guest
the agent does not answer for is unchecked with its reason and never fails the call. Linux
counts the virtual SCSI and SATA disks (virtio-blk has no command timeout), Windows the
TimeOutValue of the Disk service. Setting writes the fixed udev rule or TimeOutValue with the
one number PegaProx works out, reads it back, and audits each guest. The status says "not
checked" until a check ran, then warns about the guests that read short.

The routes: cluster.admin and vm.config on each guest (vm.console too for a change, which
writes as root), the whole cluster, the active instance; the change wants the switch and the
caller's password.

MK Dec 2026
"""
import re

import pytest

import _ocfs2_node as N
from _ocfs2_fake_guestdisk import GuestPve, QEMU, linux, windows
from _ocfs2_pve import CID, seed_domain
from pegaprox.api import ocfs2 as R
from pegaprox.background import ocfs2_health as H
from pegaprox.core import ha, ocfs2_eval, ocfs2_state
from pegaprox.core import ocfs2_guest_timeouts as G
from pegaprox.utils import ssh as SSH
from pegaprox.utils.auth import hash_password

PASSWORD = 'C0rrect-horse-battery'
URL = f'/api/clusters/{CID}/ocfs2/guest-timeouts'


def guests():
    return {
        101: linux(101),                                                    # 30 s: short
        102: linux(102, disks=(('sda', 300, QEMU), ('vda', None, ''))),     # long enough
        103: windows(103),                                                  # not set: 60 s
        104: windows(104, reg=400),
        105: linux(105, status='stopped'),
        106: linux(106, agent='0'),
        107: dict(linux(107), agent_state='silent'),
        108: dict(linux(108), agent_state='blocked'),
        109: linux(109, disks=(('vda', None, ''), ('vdb', None, ''))),     # virtio-blk only
        110: linux(110, disks=(('sda', 300, QEMU), ('sdb', 30, 'ST4000NM0035    '))),  # a disk passed through
        111: linux(111, scsi0='local-lvm:vm-111-disk-0'),                  # not on the datastore
    }


@pytest.fixture
def world(db, monkeypatch):
    seed_domain()
    G.forget()
    monkeypatch.setattr(H, '_cache', {})
    audit = []
    monkeypatch.setattr(G, 'log_audit', lambda user, action, text, **kw: audit.append((user, action, text, kw)))
    pve = GuestPve(guests())
    # a volume of 111 is elsewhere: the datastore lists none of it
    pve.files['ocfsdata'].pop('111/vm-111-disk-0.qcow2', None)
    w = type('W', (), {})()
    w.pve, w.mgr, w.audit = pve, pve.manager(), audit
    w.d = ocfs2_state.get_domain(N.CLUSTER, CID)
    yield w
    G.forget()


def by_vmid(rows):
    return {r['vmid']: r for r in rows}


# --- the number ------------------------------------------------------------------------------

@pytest.mark.parametrize('threshold,budget,want', [
    (31, None, 180),        # dead time 60, the budget no more than that: 180
    (61, None, 300),        # 120 + 120 + 60
    (31, 20, 180),          # 60 + 20 + 60 = 140, never below what ESXi's tools set
    (46, 80, 230),          # 90 + 80 + 60
    (None, None, 180),
])
def test_the_recommended_timeout_covers_dead_time_budget_and_a_margin(threshold, budget, want):
    got = G.recommended(threshold, budget)
    assert got['recommended_s'] == want
    if threshold:
        assert got['dead_time_s'] == (threshold - 1) * 2 and got['budget_measured'] is (budget is not None)


def test_the_budget_the_last_look_measured_counts_while_the_threshold_is_the_same(world, monkeypatch):
    view = {'dead_time_s': 120, 'budget_s': 30, 'budget_measured': True}
    monkeypatch.setattr(H, '_cache', {(CID, N.CLUSTER): {'views': {G.KEY: view}, 'items': []}})
    assert G.basis_for(CID, world.d)['recommended_s'] == 210
    # the threshold changed since that look: its budget is no answer for the new one
    view['dead_time_s'] = 60
    assert G.basis_for(CID, world.d)['recommended_s'] == 300
    view.update(dead_time_s=120, budget_measured=False)
    assert G.basis_for(CID, world.d)['recommended_s'] == 300


# --- reading ---------------------------------------------------------------------------------

def test_a_check_reads_each_running_guest_and_leaves_the_others_unchecked_with_a_reason(world):
    got = G.check(world.mgr, CID, world.d)
    assert got['recommended_s'] == 300 and got['basis']['dead_time_s'] == 120
    rows = by_vmid(got['checked'])
    assert sorted(rows) == [101, 102, 103, 104, 109, 110]
    assert rows[101]['ok'] is False and \
        rows[101]['disks'] == [{'dev': 'sda', 'seconds': 30, 'kind': 'scsi', 'driver': 'sym53c8xx'}]
    assert rows[101]['os'] == 'linux' and rows[101]['node'] == 'node1' and rows[101]['name'] == 'g101'
    assert rows[102]['ok'] is True and \
        rows[102]['disks'][1] == {'dev': 'vda', 'seconds': None, 'kind': 'virtio', 'driver': 'virtio_blk'}
    assert rows[103]['ok'] is False and rows[103]['os'] == 'windows' and rows[103]['min_s'] == 60
    assert rows[104]['ok'] is True and rows[104]['min_s'] == 400
    assert rows[109]['ok'] is True and 'virtio-blk' in rows[109]['reason']
    # a disk passed through is not one of the virtual disks the rule covers
    assert rows[110]['ok'] is True and rows[110]['disks'][1]['kind'] == 'other'
    unchecked = {u['vmid']: u['code'] for u in got['unchecked']}
    assert unchecked == {105: 'not_running', 106: 'agent_off', 107: 'agent_silent', 108: 'exec_blocked'}
    assert all(u['reason'] for u in got['unchecked'])
    # VM 111 has no volume on the datastore: it is no guest of this domain
    assert 111 not in rows and 111 not in unchecked
    # a guest that does not run is not asked at all
    assert not any('/qemu/105/' in p for _m, p in world.pve.calls)
    # reading wrote nothing: the read script and the registry query only
    for _vmid, argv in world.pve.execs:
        assert argv in (['/bin/sh', '-c', G.READ_LINUX], ['reg', 'query', G.DISK_SERVICE]), argv
    assert not world.pve.rule and world.pve.guests[103]['reg'] is None


def test_named_guests_are_read_alone_and_one_not_on_the_datastores_is_said(world):
    got = G.check(world.mgr, CID, world.d, guests=[102, 111, 999])
    assert [r['vmid'] for r in got['checked']] == [102]
    assert {u['vmid']: u['code'] for u in got['unchecked']} == {111: 'not_on_datastore', 999: 'not_on_datastore'}


def test_a_guest_the_caller_may_not_configure_is_left_out(world):
    got = G.check(world.mgr, CID, world.d, may=lambda v: v != 101)
    assert 101 not in by_vmid(got['checked']) and 101 not in {u['vmid'] for u in got['unchecked']}
    assert not any(v == 101 for v, _a in world.pve.execs)


def test_one_call_reads_fifty_guests_eight_at_a_time_those_never_read_first(world, monkeypatch):
    many = {v: linux(v) for v in range(200, 260)}
    pve = GuestPve(many)
    asked = []
    from pegaprox.utils import concurrent
    real = concurrent.run_per_node

    def spy(calls, max_concurrent=8, timeout=120, whole=False):
        asked.append((len(calls), max_concurrent, timeout, whole))
        return real(calls, max_concurrent=max_concurrent, timeout=timeout, whole=whole)
    monkeypatch.setattr(concurrent, 'run_per_node', spy)
    first = G.check(pve.manager(), CID, world.d)
    assert asked == [(50, 8, G.CALL_BUDGET, True)]
    assert len(first['checked']) == 50
    over = [u for u in first['unchecked'] if u['code'] == 'over_limit']
    assert [u['vmid'] for u in over] == list(range(250, 260))
    second = G.check(pve.manager(), CID, world.d)
    # the ten left out come first the next time
    assert {r['vmid'] for r in second['checked']} >= set(range(250, 260))


def test_a_guest_whose_command_never_ends_is_unchecked_and_the_rest_are_read(world, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(G, '_mono', lambda: clock[0])
    monkeypatch.setattr(G, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    world.pve.guests[101]['hang'] = True
    got = G.check(world.mgr, CID, world.d, guests=[101, 102])
    assert {u['vmid']: u['code'] for u in got['unchecked']} == {101: 'no_time'}
    assert [r['vmid'] for r in got['checked']] == [102]
    # it was asked until its own deadline, not longer
    polls = [c for c in world.pve.calls if c[1].startswith('/nodes/node1/qemu/101/agent/exec-status')]
    assert 0 < len(polls) <= G.GUEST_DEADLINE / G.POLL_EVERY + 2


def test_an_answer_the_agent_cut_short_is_no_reading(world):
    world.pve.guests[101]['truncated'] = True
    got = G.check(world.mgr, CID, world.d, guests=[101])
    assert got['checked'] == [] and got['unchecked'][0]['code'] == 'agent_error'


def test_a_vm_whose_only_volume_there_is_no_disk_is_none_of_the_domain(world):
    # an unused volume on the datastore; the disk it runs on is elsewhere
    world.pve.guests[112] = linux(112, scsi0='local-lvm:vm-112-disk-0', unused0='ocfsdata:112/vm-112-disk-1.qcow2')
    world.pve.files['ocfsdata']['112/vm-112-disk-1.qcow2'] = {'vmid': 112, 'subclusters': False}
    got = G.check(world.mgr, CID, world.d, guests=[112])
    assert got['unchecked'] == [{'vmid': 112, 'code': 'not_on_datastore',
                                 'reason': 'no disk of it is on a datastore of this domain'}]
    got = G.apply(world.mgr, CID, world.d, [112])
    assert got['failed'][0]['code'] == 'not_on_datastore' and 112 not in world.pve.rule
    assert not any(v == 112 for v, _a in world.pve.execs)


def test_a_linux_guest_on_virtio_scsi_waits_and_is_not_short(world):
    # the virtio-scsi driver answers a command timeout by starting the timer again: the lab's guest
    # with the 30 s default waited out 68.5 s with 35 timeouts counted and no error
    world.pve.guests[101]['disks'] = [['sda', 30, QEMU, 'virtio_scsi'], ['sdb', 30, QEMU, 'virtio_scsi'], ['vda', None, '']]
    rows = by_vmid(G.check(world.mgr, CID, world.d)['checked'])
    assert rows[101]['ok'] is True and rows[101]['min_s'] is None and 'virtio-scsi' in rows[101]['reason']
    assert [d['kind'] for d in rows[101]['disks']] == ['virtio-scsi', 'virtio-scsi', 'virtio']
    # one disk on a controller that gives up (SATA here) is judged, the VirtIO ones beside it are not
    world.pve.guests[101]['disks'] = [['sda', 600, QEMU, 'virtio_scsi'], ['sdb', 30, QEMU, 'ahci']]
    rows = by_vmid(G.check(world.mgr, CID, world.d)['checked'])
    assert rows[101]['ok'] is False and rows[101]['min_s'] == 30 and rows[101]['reason'].startswith('1 of 1 disk(s)')
    # a disk whose controller the guest did not name counts as one that gives up
    world.pve.guests[101]['disks'] = [['sda', 30, QEMU, None]]
    rows = by_vmid(G.check(world.mgr, CID, world.d)['checked'])
    assert rows[101]['ok'] is False and rows[101]['disks'][0] == {'dev': 'sda', 'seconds': 30, 'kind': 'scsi',
                                                                 'driver': None}


def test_an_answer_cut_short_or_with_a_strange_line_is_no_reading():
    with pytest.raises(G._Skip):
        G.parse_linux('scsi sda 30 ahci QEMU HARDDISK\n')
    with pytest.raises(G._Skip):
        G.parse_linux('scsi sda 30 ahci QEMU HARDDISK\nrm -rf /\nend\n')
    with pytest.raises(G._Skip):
        G.parse_linux('scsi sda 30 ahci QEMU\nscsi sda 30 ahci QEMU\nend\n')
    with pytest.raises(G._Skip):
        # the answer of an older read script, without the driver
        G.parse_linux('scsi sda 30\nend\n')
    assert G.parse_linux('end\n') == []
    with pytest.raises(G._Skip):
        G.parse_windows(5, '', 'Access is denied')


KEY = 'HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Disk\r\n'


def test_the_registry_counts_only_as_a_whole_listing_of_the_key():
    assert G.parse_windows(0, f'\r\n{KEY}    TimeOutValue    REG_DWORD    0xb4\r\n', '') == (180, True)
    # the key listed without the value: Windows' own 60 s
    assert G.parse_windows(0, f'\r\n{KEY}    Type    REG_DWORD    0x1\r\n', '') == (60, False)
    # reg.exe words a missing value in the language of the guest; an error is never "not set"
    for err in ('ERROR: The system was unable to find the specified registry key or value.',
                'FEHLER: Der angegebene Registrierungsschl\u00fcssel bzw. Wert wurde nicht gefunden.'):
        with pytest.raises(G._Skip):
            G.parse_windows(1, '', err)
    for out in ('', '    TimeOutValue    REG_DWORD    0xb4\r\n',
                f'{KEY}    TimeOutValue    REG_SZ    180\r\n'):
        with pytest.raises(G._Skip):
            G.parse_windows(0, out, '')


def test_a_windows_guest_in_another_language_without_the_value_is_read_and_set(world):
    world.pve.guests[103]['lang'] = 'de'
    got = G.check(world.mgr, CID, world.d, guests=[103])
    assert got['unchecked'] == [] and by_vmid(got['checked'])[103]['min_s'] == 60
    assert G.apply(world.mgr, CID, world.d, [103])['done'] == [103]
    assert world.pve.guests[103]['reg'] == 300


# --- setting ---------------------------------------------------------------------------------

def test_setting_writes_the_fixed_rule_or_value_reads_it_back_and_audits_each_guest(world):
    got = G.apply(world.mgr, CID, world.d, [101, 103, 105, 111], user='root', ip='192.0.2.9')
    assert got['recommended_s'] == 300
    assert got['done'] == [101, 103] and got['restart_needed'] == [103]
    assert {f['vmid']: f['code'] for f in got['failed']} == {105: 'not_running', 111: 'not_on_datastore'}
    assert world.pve.rule == {101: 300} and world.pve.guests[101]['disks'][0][1] == 300
    assert world.pve.guests[103]['reg'] == 300
    writes = [argv for _v, argv in world.pve.execs if argv[:2] != ['reg', 'query'] and argv[2] != G.READ_LINUX]
    assert writes == [['/bin/sh', '-c', G.WRITE_LINUX, 'pegaprox', '300', G.udev_below(300)],
                      ['reg', 'add', G.DISK_SERVICE, '/v', 'TimeOutValue', '/t', 'REG_DWORD', '/d', '300', '/f']]
    said = {a[2].split('VM ')[1].split(' ')[0].rstrip(':'): a for a in world.audit}
    assert set(said) == {'101', '103', '105', '111'}
    assert all(a[0] == 'root' and a[1] == 'ocfs2.guest.timeout' and a[3]['cluster_id'] == CID
               for a in world.audit)
    assert 'set to 300 s' in said['101'][2] and 'not set' in said['105'][2]


def test_a_value_that_does_not_read_back_is_no_success(world):
    world.pve.guests[101]['sticky'] = True
    world.pve.guests[103]['sticky'] = True
    got = G.apply(world.mgr, CID, world.d, [101, 103])
    assert got['done'] == [] and {f['vmid']: f['code'] for f in got['failed']} == {101: 'not_taken',
                                                                                    103: 'not_taken'}


def test_a_guest_that_waits_long_enough_is_left_as_it_is(world):
    got = G.apply(world.mgr, CID, world.d, [102, 104])
    assert got['done'] == [102, 104] and got['unchanged'] == [102, 104] and got['restart_needed'] == []
    # read, never written: a longer timeout an admin chose is not shortened
    assert world.pve.guests[104]['reg'] == 400 and world.pve.guests[102]['disks'][0][1] == 300
    assert all(argv[:2] == ['reg', 'query'] or argv[2] == G.READ_LINUX for _v, argv in world.pve.execs)
    assert all('left as it is' in a[2] for a in world.audit)


def test_a_disk_that_waits_longer_than_recommended_keeps_its_own_timeout(world):
    # sdb has a long timeout of its own (a database disk); only sda is below
    world.pve.guests[101]['disks'] = [['sda', 30, QEMU], ['sdb', 600, QEMU]]
    got = G.apply(world.mgr, CID, world.d, [101])
    assert got['done'] == [101]
    assert world.pve.guests[101]['disks'] == [['sda', 300, QEMU], ['sdb', 600, QEMU]]
    # the rule raises only what is below the number
    assert world.pve.rule_match[101] == G.udev_below(300)


@pytest.mark.parametrize('n', [1, 2, 9, 10, 11, 99, 100, 101, 180, 181, 240, 300, 999, 1000, 1001, 3599, 3600])
def test_the_udev_match_takes_every_number_below_and_none_from_it_on(n):
    import fnmatch
    alts = G.udev_below(n).split('|')
    hit = [k for k in range(0, n + 1200) if any(fnmatch.fnmatchcase(str(k), a) for a in alts)]
    assert hit == list(range(n))
    # every alternative is digits and digit ranges, as the write script lets through
    assert all(re.fullmatch(r'(?:[0-9]|\[[0-9]-[0-9]\])+', a) for a in alts)


def test_the_udev_match_wants_a_whole_number():
    for bad in (0, -5, 1.5, '180', True, None):
        with pytest.raises(ValueError):
            G.udev_below(bad)


def test_no_change_is_sent_when_too_little_of_the_call_is_left(world, monkeypatch):
    from pegaprox.utils import concurrent
    clock = [1000.0]
    monkeypatch.setattr(G, '_mono', lambda: clock[0])
    monkeypatch.setattr(G, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))

    def late(calls, max_concurrent=8, timeout=120, whole=False):
        # the guest gets its slot 20 s before the call ends
        clock[0] += G.CALL_BUDGET - 20
        return {v: fn(v) for v, fn in calls.items()}
    monkeypatch.setattr(concurrent, 'run_per_node', late)

    def slow(vmid, argv):
        # and its read takes 6 of them: less than WRITE_ROOM is left
        if argv[2:3] == [G.READ_LINUX]:
            clock[0] += 6
    world.pve.hold = slow
    got = G.apply(world.mgr, CID, world.d, [101])
    assert got['done'] == [] and [(f['vmid'], f['code']) for f in got['failed']] == [(101, 'no_time')]
    assert 'nothing was sent' in got['failed'][0]['reason']
    assert 101 not in world.pve.rule and [a for _v, a in world.pve.execs if a[2:3] == [G.WRITE_LINUX]] == []
    assert 'not set to 300 s (no_time' in world.audit[0][2]


def test_a_change_sent_without_an_answer_is_unconfirmed_never_not_set(world, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(G, '_mono', lambda: clock[0])
    monkeypatch.setattr(G, '_sleep', lambda s: clock.__setitem__(0, clock[0] + s))
    world.pve.guests[101]['hang_write'] = True
    got = G.apply(world.mgr, CID, world.d, [101])
    assert [(f['vmid'], f['code']) for f in got['failed']] == [(101, 'unconfirmed')]
    # the guest did get it
    assert world.pve.rule == {101: 300}
    assert 'sent, not confirmed' in world.audit[0][2] and 'not set' not in world.audit[0][2]


def _after_write(world, what):
    """What goes wrong once Proxmox VE took the change for VM 101: the agent goes silent, the
    read back names a disk PegaProx does not read, or the agent cuts the answers short."""
    g = world.pve.guests[101]

    def hold(vmid, argv):
        if vmid != 101 or argv[2:3] != [G.WRITE_LINUX]:
            return
        if what == 'silent':
            g['agent_state'] = 'silent'
        elif what == 'odd_line':
            g['disks'].append(['sd!', 30, QEMU])
        elif what == 'cut_short':
            g['truncated'] = True
    world.pve.hold = hold


@pytest.mark.parametrize('what', ['silent', 'odd_line', 'cut_short'])
def test_whatever_fails_after_proxmox_took_the_change_is_unconfirmed(world, what):
    _after_write(world, what)
    got = G.apply(world.mgr, CID, world.d, [101])
    assert [(f['vmid'], f['code']) for f in got['failed']] == [(101, 'unconfirmed')], got
    # the guest did get it
    assert world.pve.rule == {101: 300}
    assert 'sent, not confirmed' in world.audit[0][2] and 'not set' not in world.audit[0][2]


def test_a_change_proxmox_took_without_naming_a_command_is_unconfirmed(world):
    real = world.pve.post

    def post(path, data, params):
        got = real(path, data, params)
        if list(data.get('command') or [])[2:3] == [G.WRITE_LINUX]:
            # the agent ran it, the answer named no pid
            return type(got)(status_code=200, json=lambda: {'data': None}, text='{"data": null}')
        return got
    world.pve.post = post
    got = G.apply(world.mgr, CID, world.d, [101])
    assert [(f['vmid'], f['code']) for f in got['failed']] == [(101, 'unconfirmed')], got
    assert 'started no command' in got['failed'][0]['reason']


def test_a_change_proxmox_refused_is_not_set(world):
    # refused before the guest got it: that is a plain "not set"
    g = world.pve.guests[101]

    def hold(vmid, argv):
        if argv[2:3] == [G.READ_LINUX]:
            g['agent_state'] = 'blocked'
    world.pve.hold = hold
    got = G.apply(world.mgr, CID, world.d, [101])
    assert [(f['vmid'], f['code']) for f in got['failed']] == [(101, 'exec_blocked')]
    assert 101 not in world.pve.rule and 'not set' in world.audit[0][2]


def test_a_guest_the_call_gave_up_on_gets_no_change_afterwards(world, monkeypatch):
    from pegaprox.utils import concurrent
    late = {}

    def cut(calls, max_concurrent=8, timeout=120, whole=False):
        # 101 got its slot too late: the call ends without it, its worker comes afterwards
        late.update(calls)
        return {v: fn(v) for v, fn in calls.items() if v != 101}
    monkeypatch.setattr(concurrent, 'run_per_node', cut)
    got = G.apply(world.mgr, CID, world.d, [101, 103])
    assert got['done'] == [103]
    assert [(f['vmid'], f['code']) for f in got['failed']] == [(101, 'no_time')]
    assert late[101](101) == {'skip': ('no_time', 'too little of the call was left to change it; nothing was sent')}
    assert 101 not in world.pve.rule


def test_a_guest_whose_change_is_on_its_way_when_the_call_ends_is_unconfirmed(world, monkeypatch):
    from pegaprox.utils import concurrent

    def cut(calls, max_concurrent=8, timeout=120, whole=False):
        # 101 sent its change, and the call ended before it answered
        world.pve.hold = lambda vmid, argv: None
        out = {v: fn(v) for v, fn in calls.items()}
        out[101] = None
        return out
    monkeypatch.setattr(concurrent, 'run_per_node', cut)
    got = G.apply(world.mgr, CID, world.d, [101])
    assert [(f['vmid'], f['code']) for f in got['failed']] == [(101, 'unconfirmed')]
    assert 'sent, not confirmed' in world.audit[0][2]


def test_a_guest_without_an_agent_that_answers_fails_alone(world):
    got = G.apply(world.mgr, CID, world.d, [101, 107, 108])
    assert got['done'] == [101]
    assert {f['vmid']: f['code'] for f in got['failed']} == {107: 'agent_silent', 108: 'exec_blocked'}


def test_a_list_proxmox_cannot_give_fails_the_whole_call(world):
    world.pve.fail.add(('GET', '/cluster/resources?type=vm'))
    with pytest.raises(G.CheckError):
        G.check(world.mgr, CID, world.d)
    world.pve.fail = {('GET', '/storage')}
    with pytest.raises(G.CheckError):
        G.apply(world.mgr, CID, world.d, [101])
    assert not world.pve.execs


# --- the status ------------------------------------------------------------------------------

def _look(world, guests=None):
    t = H._managed_target(ocfs2_state.get_domain(N.CLUSTER, CID))
    look = ocfs2_eval.Look(t['domain'], {}, storages=N.STORAGES, guests=guests)
    look.on_mounts = ocfs2_eval.storages_on_mounts(N.STORAGES, ['/mnt/pve/ocfsdata'])
    return look


def _pending(vmids):
    return [{'vmid': v, 'type': 'qemu', 'node': 'node1', 'template': False,
             'config': {'scsi0': f'ocfsdata:{v}/vm-{v}-disk-0.qcow2,aio=native'}} for v in vmids]


def test_until_a_check_ran_the_domain_says_not_checked(world):
    items, unknown, view, _carry = G.items(_look(world))
    assert [(i['code'], i['severity']) for i in items] == [('guest_timeouts_unchecked', 'info')]
    assert view['recommended_s'] == 300 and view['checked_at'] is None and not unknown
    assert 'guest_timeouts_unchecked' in H.info_titles() and 'guest_timeouts_short' in H.titles()


def test_after_a_check_the_guests_that_read_short_are_a_warning(world):
    G.check(world.mgr, CID, world.d)
    items, _u, view, _c = G.items(_look(world, _pending([101, 102, 103, 104, 300])))
    assert [(i['code'], i['severity']) for i in items] == [('guest_timeouts_short', 'warning')]
    assert items[0]['vmids'] == [101, 103] and items[0]['recommended_s'] == 300
    assert view['short'] == 2 and view['checked'] == 4 and view['not_checked'] == 1
    # a guest no longer on the datastores no longer counts
    items, _u, view, _c = G.items(_look(world, _pending([102, 104])))
    assert items == [] and view['short'] == 0
    # what a caller without cluster.admin gets of the view: no guest ids
    assert set(G.public(view)) == {'recommended_s', 'dead_time_s', 'budget_s', 'budget_measured', 'checked_at',
                                   'checked', 'short'}


def test_a_guest_set_since_is_no_warning_any_more(world):
    G.check(world.mgr, CID, world.d)
    G.apply(world.mgr, CID, world.d, [101, 103])
    items, _u, _v, _c = G.items(_look(world))
    assert items == []


def test_a_discovered_domain_gets_no_item(world):
    look = _look(world)
    look.managed = False
    assert G.items(look) == ([], [], None, {})


# --- the routes ------------------------------------------------------------------------------

@pytest.fixture
def routes(api, seed, world, monkeypatch):
    ocfs2_state.save_switch('ocfs2_enabled', True)
    monkeypatch.setattr(SSH, '_auth_action_windows', {})
    monkeypatch.setattr(R, '_busy', set())
    api.set_manager(CID, world.mgr)
    seed.tenant('acme', clusters=[CID])
    seed.tenant('t_pool', clusters=[])
    salt, digest = hash_password(PASSWORD)
    users = {'admin': seed.user('root', role='admin'),
             'cluster_admin': seed.user('clusterop', role='viewer', tenant_id='acme', permissions=['cluster.admin']),
             'configurer': seed.user('cfgop', role='user', tenant_id='acme', permissions=['cluster.admin'],
                                     denied=['vm.console']),
             'confined': seed.user('pooled', role='user', tenant_id='t_pool',
                                   permissions=['cluster.admin', 'vm.config', 'vm.console'])}
    seed.db.save_user('root', {**seed.db.get_user('root'), 'password_salt': salt, 'password_hash': digest})
    return {k: api.as_user(u) for k, u in users.items()}


def test_the_read_wants_cluster_admin_and_vm_config_on_the_whole_cluster(routes, world):
    for who in ('cluster_admin', 'confined'):
        assert routes[who].get(f'{URL}?domain={N.CLUSTER}').status_code == 403, who
    assert not world.pve.execs
    r = routes['configurer'].get(f'{URL}?domain={N.CLUSTER}&guests=101,102')
    assert r.status_code == 200, r.get_json()
    body = r.get_json()
    assert set(body) == {'domain', 'recommended_s', 'basis', 'checked', 'unchecked', 'unchecked_more'}
    assert [c['vmid'] for c in body['checked']] == [101, 102]
    assert set(body['checked'][0]) == {'vmid', 'node', 'name', 'os', 'disks', 'ok', 'reason', 'min_s'}


@pytest.mark.parametrize('query', ['', 'domain=', 'domain=x;y', 'domain=ppaaaaaaaaaa&guests=1,1',
                                   'domain=ppaaaaaaaaaa&guests=a', 'domain=ppaaaaaaaaaa&guests=' +
                                   ','.join(str(v) for v in range(1, 52))])
def test_a_read_with_bad_parameters_is_400_before_anything_is_asked(routes, world, query):
    assert routes['admin'].get(f'{URL}?{query}').status_code == 400
    assert not world.pve.calls


def test_an_unknown_domain_is_404_and_a_busy_cluster_409(routes, world):
    assert routes['admin'].get(f'{URL}?domain=ppzzzzzzzzzz').status_code == 404
    R._busy.add(f'{CID}/guest-timeouts')
    r = routes['admin'].get(f'{URL}?domain={N.CLUSTER}')
    assert r.status_code == 409 and r.get_json()['code'] == 'OCFS2_READ_BUSY'
    R._busy.discard(f'{CID}/guest-timeouts')
    assert routes['admin'].get(f'{URL}?domain={N.CLUSTER}').status_code == 200


def test_a_standby_reads_and_sets_nothing(routes, world, monkeypatch):
    monkeypatch.setattr(ha, 'is_standby', lambda: True)
    monkeypatch.setattr(ha, 'is_active', lambda: False)
    assert routes['admin'].get(f'{URL}?domain={N.CLUSTER}').status_code in (409, 503)
    r = routes['admin'].post(URL, json={'domain': N.CLUSTER, 'guests': [101], 'password': PASSWORD})
    assert r.status_code in (409, 503)
    assert not world.pve.execs


def test_the_change_wants_vm_console_the_switch_and_the_password(routes, world):
    body = {'domain': N.CLUSTER, 'guests': [101], 'password': PASSWORD}
    assert routes['configurer'].post(URL, json=body).status_code == 403
    assert routes['confined'].post(URL, json=body).status_code == 403
    assert routes['admin'].post(URL, json=dict(body, password='wrong')).status_code == 401
    assert routes['admin'].post(URL, json={k: v for k, v in body.items() if k != 'password'}).status_code == 401
    ocfs2_state.save_switch('ocfs2_enabled', False)
    r = routes['admin'].post(URL, json=body)
    assert r.status_code == 403 and r.get_json()['code'] == 'switched_off'
    assert not world.pve.execs
    ocfs2_state.save_switch('ocfs2_enabled', True)
    r = routes['admin'].post(URL, json=body)
    assert r.status_code == 200, r.get_json()
    assert r.get_json() == {'domain': N.CLUSTER, 'recommended_s': 300, 'done': [101], 'failed': [],
                            'restart_needed': [], 'unchanged': []}
    assert world.pve.rule == {101: 300}


@pytest.mark.parametrize('body', [
    {'domain': N.CLUSTER, 'guests': [], 'password': PASSWORD},
    {'domain': N.CLUSTER, 'guests': [101, 101], 'password': PASSWORD},
    {'domain': N.CLUSTER, 'guests': ['101'], 'password': PASSWORD},
    {'domain': N.CLUSTER, 'guests': [True], 'password': PASSWORD},
    {'domain': N.CLUSTER, 'guests': list(range(1, 52)), 'password': PASSWORD},
    {'domain': 'pp; reboot', 'guests': [101], 'password': PASSWORD},
    {'domain': N.CLUSTER, 'guests': [101], 'password': PASSWORD, 'seconds': 9999},
])
def test_a_change_takes_vm_ids_and_nothing_else(routes, world, body):
    assert routes['admin'].post(URL, json=body).status_code == 400
    assert not world.pve.execs


def test_a_guest_the_caller_may_not_reach_is_refused_or_left_out(routes, world, monkeypatch):
    real = R.user_can_access_vm

    def denied(user, cid, vmid, perm='vm.view', vm_type=None):
        if vmid == 101 and perm in ('vm.config', 'vm.console'):
            return False
        return real(user, cid, vmid, perm, vm_type)
    monkeypatch.setattr(R, 'user_can_access_vm', denied)
    r = routes['admin'].get(f'{URL}?domain={N.CLUSTER}&guests=101,102')
    assert r.status_code == 403 and 'VM 101' in r.get_json()['error']
    assert not world.pve.execs
    body = routes['admin'].get(f'{URL}?domain={N.CLUSTER}').get_json()
    assert 101 not in {c['vmid'] for c in body['checked']} | {u['vmid'] for u in body['unchecked']}
    assert 102 in {c['vmid'] for c in body['checked']}


def test_a_change_wants_the_console_of_every_guest_it_touches(routes, world, monkeypatch):
    real = R.user_can_access_vm

    def no_console(user, cid, vmid, perm='vm.view', vm_type=None):
        if vmid == 102 and perm == 'vm.console':
            return False
        return real(user, cid, vmid, perm, vm_type)
    monkeypatch.setattr(R, 'user_can_access_vm', no_console)
    r = routes['admin'].post(URL, json={'domain': N.CLUSTER, 'guests': [101, 102], 'password': PASSWORD})
    assert r.status_code == 403 and 'vm.console on VM 102' in r.get_json()['error']
    assert not world.pve.execs and not world.audit
