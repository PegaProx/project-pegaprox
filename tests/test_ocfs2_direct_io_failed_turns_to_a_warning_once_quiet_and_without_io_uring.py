"""'Direct IO failed' in the kernel log is critical while a disk still runs io_uring.

dmesg keeps the line until the node reboots, so the item stayed critical for good, long after
the disk was switched to aio=native: an alarm that never clears gets ignored. While no guest
disk on the datastores uses io_uring, an EIO is a write the node could not get to the LUN, as
its path or LUN loss gives (the lab: a guest write on a node whose paths of the datastore were
cut, every disk aio=native, read as io_uring and critical for a day): a warning that names the
multipath I/O errors of that node, and once a day old one that only says it goes with the next
reboot. Whatever is not known keeps it critical: the guests or the storages that could not be
read.

The number in the line tells what failed. ocfs2_dio_end_io prints the error of the write as
"bytes = <n>": -5 (EIO) is what io_uring on OCFS2 over multipath fails with, the case above.
The lab's first status after a datastore in local mode had run full read 32 lines of -28
(ENOSPC) as "a guest disk most likely runs with io_uring", critical for a day. -28 is a full
datastore: a warning that says so and names the fill lock; any other number is named as it is.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E, ocfs2_probe as P
from _ocfs2_node import DOMAIN, STORAGES, cluster_fw, domain

LINE = '2026-11-28T22:10:01,000000+01:00 (kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5'
AT = 1795900201.0          # 2026-11-28 21:10:01 UTC
DAY = 24 * 3600
NATIVE = {'node': 'node1', 'vmid': 100, 'type': 'qemu', 'pending': {},
          'config': {'scsi0': 'ocfsdata:100/vm-100-disk-0.qcow2,aio=native,iothread=1,size=10G'}}
URING = {'node': 'node2', 'vmid': 101, 'type': 'qemu', 'pending': {},
         'config': {'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,size=10G'}}


def _dio(line=LINE, **kw):
    probes = domain(per_node={2: {'kmsg_extra': [line]}}, pve='9.3.1', fw=cluster_fw())
    res = E.health(DOMAIN, probes, **kw)
    found = [i for i in res['items'] if i['code'] == 'kmsg_direct_io_failed']
    assert len(found) == 1 and found[0]['node'] == 'node2', found
    return found[0]


def test_the_time_of_a_kernel_line_is_read_with_its_offset():
    assert E.kmsg_time(LINE) == AT
    assert E.kmsg_time('2026-11-28T21:10:01.5+00:00 x') == AT
    for bad in ('', 'Direct IO failed', '2026-13-40T25:00:00,0+01:00 x', '٢026-11-28T22:10:01,0+01:00 x'):
        assert E.kmsg_time(bad) is None, bad


def test_a_day_without_one_and_no_io_uring_disk_is_a_warning():
    it = _dio(storages=STORAGES, guests=[NATIVE], now=AT + DAY + 60)
    assert it['severity'] == 'warning' and 'next reboot' in it['message'] and LINE[:40] in it['message']


@pytest.mark.parametrize('kw', [
    pytest.param({'storages': STORAGES, 'guests': [NATIVE, URING], 'now': AT + 30 * DAY}, id='a disk still on io_uring'),
    pytest.param({'storages': STORAGES, 'guests': [NATIVE, URING], 'now': AT + 60}, id='a recent one with io_uring'),
    pytest.param({'storages': STORAGES, 'guests': None, 'now': AT + 30 * DAY}, id='guests not read'),
    pytest.param({'storages': None, 'guests': [NATIVE], 'now': AT + 30 * DAY}, id='storages not read'),
])
def test_it_stays_critical_while_a_disk_runs_io_uring_or_that_is_not_known(kw):
    it = _dio(**kw)
    assert it['severity'] == 'critical' and 'most likely runs with io_uring' in it['message']


@pytest.mark.parametrize('now', [AT + DAY - 60, AT + 60, AT - 3600], ids=['younger than a day', 'just now',
                                                                          'node clock ahead'])
def test_a_recent_one_without_an_io_uring_disk_is_a_write_the_node_could_not_get_to_its_lun(now):
    it = _dio(storages=STORAGES, guests=[NATIVE], now=now)
    assert it['severity'] == 'warning' and 'io_uring now' in it['message']
    assert "direct writes the node could not get to the LUN, as a path or LUN loss of node2 gives" in it['message']
    assert 'most likely runs with io_uring' not in it['message']


def test_it_names_the_multipath_errors_the_node_logged_with_it():
    lines = [LINE.replace('(kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5',
                          f'I/O error, dev dm-10, sector {k} op 0x1:(WRITE) flags 0x8800 phys_seg 1 prio class 2')
             for k in (8, 16)] + [LINE]
    (it,) = _all(lines, storages=STORAGES, guests=[NATIVE], now=AT + 60)
    assert it['severity'] == 'warning' and 'with the 2 I/O error(s) on multipath maps it logged' in it['message']


def test_a_line_without_a_time_is_a_warning_without_io_uring_and_critical_with_it():
    line = '(kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5'
    assert _dio(line=line, storages=STORAGES, guests=[NATIVE], now=AT + 30 * DAY)['severity'] == 'warning'
    assert _dio(line=line, storages=STORAGES, guests=[NATIVE, URING], now=AT + 30 * DAY)['severity'] == 'critical'


def test_a_pending_aio_change_still_counts_as_io_uring():
    pending = dict(URING, pending={'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,size=10G'})
    assert _dio(storages=STORAGES, guests=[NATIVE, pending], now=AT + 30 * DAY)['severity'] == 'critical'


# --- the error the line names --------------------------------------------------------------------

FULL = LINE.replace('(kvm,4711,0)', '(python3,119170,3)').replace('bytes = -5', 'bytes = -28')


def _all(lines, **kw):
    probes = domain(per_node={2: {'kmsg_extra': list(lines)}}, pve='9.3.1', fw=cluster_fw())
    return [i for i in E.health(DOMAIN, probes, **kw)['items'] if i['code'] == 'kmsg_direct_io_failed']


def test_the_error_number_of_each_line_is_read():
    probe = LINE.replace('(kvm,4711,0)', '(qemu-io,596806,0)')
    odd = LINE.replace('bytes = -5', 'bytes = -12')
    bare = '(kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed'
    got = P.dio_errors([LINE, FULL, FULL, probe, odd, bare, 'o2hb: something else'])
    assert {k: v['count'] for k, v in got.items()} == {-5: 1, -28: 2, -12: 1, None: 1}
    assert got[-28]['last'] == FULL and got[-28]['at'] == 2
    # the io_uring probe of a job is no line of this kind
    assert P.kmsg_kind(probe) == 'probe_direct_io' and P.kmsg_kind(LINE) == 'direct_io_failed'


@pytest.mark.parametrize('kw', [
    pytest.param({'storages': STORAGES, 'guests': [NATIVE, URING], 'now': AT + 60}, id='recent, a disk on io_uring'),
    pytest.param({'storages': None, 'guests': None, 'now': AT + 30 * DAY}, id='nothing known'),
])
def test_a_full_datastore_is_a_warning_that_says_so_not_io_uring(kw):
    (it,) = _all([FULL] * 32, **kw)
    assert it['severity'] == 'warning' and it['errno'] == -28 and it['count'] == 32
    assert 'ENOSPC' in it['message'] and 'ran out of space during a direct write' in it['message']
    assert 'fill_locked' in it['message'] and 'io_uring' not in it['message']
    assert FULL[:40] in it['message']


def test_eio_and_enospc_on_one_node_are_told_apart():
    found = _all([LINE, FULL, FULL], storages=STORAGES, guests=[NATIVE, URING], now=AT + 60)
    by = {i['errno']: i for i in found}
    assert set(by) == {-5, -28}
    assert by[-5]['severity'] == 'critical' and 'io_uring' in by[-5]['message'] and by[-5]['count'] == 1
    assert by[-28]['severity'] == 'warning' and by[-28]['count'] == 2


@pytest.mark.parametrize('line,said', [
    (LINE.replace('bytes = -5', 'bytes = -12'), 'with error -12'),
    ('2026-11-28T22:10:01,000000+01:00 (kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed', 'no error number'),
])
def test_any_other_error_is_named_as_it_is(line, said):
    (it,) = _all([line], storages=STORAGES, guests=[NATIVE, URING], now=AT + 60)
    assert it['severity'] == 'warning' and said in it['message']
    assert 'io_uring' not in it['message'] and 'ENOSPC' not in it['message']
