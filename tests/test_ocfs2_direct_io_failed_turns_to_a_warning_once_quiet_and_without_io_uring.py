"""'Direct IO failed' in the kernel log is critical while it is recent or a disk still runs io_uring.

dmesg keeps the line until the node reboots, so the item stayed critical for good, long after
the disk was switched to aio=native: an alarm that never clears gets ignored. Once the last
such line is a day old and no guest disk on the datastores uses io_uring, it is a warning
that goes with the next reboot. Whatever is not known keeps it critical: the guests or the
storages that could not be read, a line without a time.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_eval as E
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
    pytest.param({'storages': STORAGES, 'guests': [NATIVE], 'now': AT + DAY - 60}, id='younger than a day'),
    pytest.param({'storages': STORAGES, 'guests': [NATIVE, URING], 'now': AT + 30 * DAY}, id='a disk still on io_uring'),
    pytest.param({'storages': STORAGES, 'guests': None, 'now': AT + 30 * DAY}, id='guests not read'),
    pytest.param({'storages': None, 'guests': [NATIVE], 'now': AT + 30 * DAY}, id='storages not read'),
    pytest.param({'storages': STORAGES, 'guests': [NATIVE], 'now': AT - 3600}, id='node clock ahead'),
])
def test_it_stays_critical_while_it_is_recent_or_anything_is_not_known(kw):
    it = _dio(**kw)
    assert it['severity'] == 'critical' and 'io_uring' in it['message']


def test_a_line_without_a_time_stays_critical():
    it = _dio(line='(kvm,4711,0):ocfs2_dio_end_io:2419 ERROR: Direct IO failed, bytes = -5',
              storages=STORAGES, guests=[NATIVE], now=AT + 30 * DAY)
    assert it['severity'] == 'critical'


def test_a_pending_aio_change_still_counts_as_io_uring():
    pending = dict(URING, pending={'scsi0': 'ocfsdata:101/vm-101-disk-0.qcow2,aio=native,size=10G'})
    assert _dio(storages=STORAGES, guests=[NATIVE, pending], now=AT + 30 * DAY)['severity'] == 'critical'
