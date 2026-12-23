"""The Prometheus text of Incus' /1.0/metrics read into one sample per instance
(core/incus_metrics.py parse_metrics): only the series PegaProx uses, summed over CPUs and
devices where they are counters of each, idle time and the loopback left out, the root
filesystem alone, the server's own series and anything odd skipped, bounded.

Metric names and labels as doc/reference/provided_metrics.md of lxc/incus lists them
(the instance series carry name, project and type besides).

MK Dec 2026 (#542)
"""
import math
import time

import pytest

from _incus_fake import IncusFake
from pegaprox.core import incus_metrics as im

TEXT = r'''# HELP incus_cpu_seconds_total The total number of CPU time used in seconds.
# TYPE incus_cpu_seconds_total counter
incus_cpu_seconds_total{cpu="0",mode="user",name="web1",project="default",type="container"} 10.5
incus_cpu_seconds_total{cpu="0",mode="system",name="web1",project="default",type="container"} 4.5
incus_cpu_seconds_total{cpu="0",mode="idle",name="vm1",project="tenant-a",type="virtual-machine"} 900
incus_cpu_seconds_total{cpu="0",mode="iowait",name="vm1",project="tenant-a",type="virtual-machine"} 50
incus_cpu_seconds_total{cpu="0",mode="user",name="vm1",project="tenant-a",type="virtual-machine"} 30
incus_cpu_seconds_total{cpu="1",mode="user",name="vm1",project="tenant-a",type="virtual-machine"} 20
incus_cpu_seconds_total{cpu="1",mode="steal",name="vm1",project="tenant-a",type="virtual-machine"} 1
# HELP incus_cpu_effective_total The total number of effective CPUs.
# TYPE incus_cpu_effective_total gauge
incus_cpu_effective_total{name="vm1",project="tenant-a",type="virtual-machine"} 2
# TYPE incus_memory_MemTotal_bytes gauge
incus_memory_MemTotal_bytes{name="web1",project="default",type="container"} 1.073741824e+09
incus_memory_MemAvailable_bytes{name="web1",project="default",type="container"} 805306368
incus_memory_MemFree_bytes{name="web1",project="default",type="container"} 7e8
incus_memory_RSS_bytes{name="web1",project="default",type="container"} 268435456
incus_memory_Cached_bytes{name="web1",project="default",type="container"} 1000
incus_disk_read_bytes_total{device="sda",name="vm1",project="tenant-a",type="virtual-machine"} 1000
incus_disk_read_bytes_total{device="sdb",name="vm1",project="tenant-a",type="virtual-machine"} 500
incus_disk_written_bytes_total{device="sda",name="vm1",project="tenant-a",type="virtual-machine"} 300 1703000000000
incus_network_receive_bytes_total{device="eth0",name="web1",project="default",type="container"} 4000
incus_network_receive_bytes_total{device="eth1",name="web1",project="default",type="container"} 1000
incus_network_receive_bytes_total{device="lo",name="web1",project="default",type="container"} 99999
incus_network_transmit_bytes_total{device="eth0",name="web1",project="default",type="container"} 2000
incus_filesystem_size_bytes{device="root",fstype="btrfs",name="web1",project="default",type="container"} 1e10
incus_filesystem_avail_bytes{device="root",fstype="btrfs",name="web1",project="default",type="container"} 4e9
incus_filesystem_size_bytes{device="/dev/sda2",fstype="ext4",mountpoint="/",name="vm1",project="tenant-a",type="virtual-machine"} 2e10
incus_filesystem_size_bytes{device="/dev/sda1",fstype="vfat",mountpoint="/boot/efi",name="vm1",project="tenant-a",type="virtual-machine"} 1e8
incus_filesystem_avail_bytes{device="/dev/sda2",fstype="ext4",mountpoint="/",name="vm1",project="tenant-a",type="virtual-machine"} 5e9
incus_boot_time_seconds{name="vm1",project="tenant-a",type="virtual-machine"} 1703000000
incus_procs_total{name="web1",project="default",type="container"} 25
# the server's own series: no instance
incus_warnings_total 0
incus_operations_total{class="task"} 3
incus_instances{project="default",type="container"} 1
incus_memory_RSS_bytes{project="default",resource="x"} 5
incus_go_goroutines 137
'''


def test_the_series_of_each_instance():
    got = im.parse_metrics(TEXT)
    assert set(got) == {('default', 'web1'), ('tenant-a', 'vm1')}
    web, vm = got[('default', 'web1')], got[('tenant-a', 'vm1')]
    assert web.itype == 'container' and vm.itype == 'virtual-machine'
    # CPU: every mode but idle and iowait, summed over the CPUs
    assert web.get(im.CPU_S) == 15.0 and vm.get(im.CPU_S) == 51.0
    assert vm.get(im.CPUS) == 2 and web.get(im.CPUS) is None
    assert web.get(im.MEM_TOTAL) == 1 << 30 and web.get(im.MEM_AVAIL) == 805306368
    assert web.get(im.MEM_FREE) == 7e8 and web.get(im.RSS) == 268435456
    # devices summed, the loopback left out, a timestamp after the value does not matter
    assert vm.get(im.RD) == 1500 and vm.get(im.WR) == 300
    assert web.get(im.RX) == 5000 and web.get(im.TX) == 2000
    # the root filesystem: by mount point where there is one, else the root device
    assert (web.get(im.FS_SIZE), web.get(im.FS_AVAIL)) == (1e10, 4e9)
    assert (vm.get(im.FS_SIZE), vm.get(im.FS_AVAIL)) == (2e10, 5e9)
    assert vm.get(im.BOOT) == 1703000000 and web.get(im.BOOT) is None


def test_escaped_labels_and_odd_lines():
    text = '\n'.join([
        'incus_memory_RSS_bytes{name="web1",project="default",type="container",note="a \\"quoted\\" }"} 7',
        'incus_memory_RSS_bytes{name="web\\n1",project="default",type="container"} 1',
        'incus_memory_RSS_bytes{name="ok1",project="bad project",type="container"} 1',
        'incus_memory_RSS_bytes{name="1234",project="default",type="container"} 1',
        'incus_memory_RSS_bytes{name="nan1",project="default",type="container"} NaN',
        'incus_memory_RSS_bytes{name="inf1",project="default",type="container"} +Inf',
        'incus_memory_RSS_bytes{name="junk1",project="default",type="container"} twelve',
        'incus_memory_RSS_bytes{name="nov1",project="default",type="container"}',
        'incus_memory_RSS_bytes{broken',
        '{name="web1"} 3',
        '',
        '   ',
    ])
    got = im.parse_metrics(text)
    assert set(got) == {('default', 'web1')}
    assert got[('default', 'web1')].get(im.RSS) == 7


def test_a_project_label_missing_is_the_default_project():
    got = im.parse_metrics('incus_memory_RSS_bytes{name="web1",type="container"} 3\n')
    assert got[('default', 'web1')].get(im.RSS) == 3


def test_a_text_with_too_many_instances_is_refused():
    text = '\n'.join(f'incus_memory_RSS_bytes{{name="ct{i}",project="default",type="container"}} 1'
                     for i in range(20))
    assert len(im.parse_metrics(text, max_series=20)) == 20
    with pytest.raises(im.MetricsTooLarge):
        im.parse_metrics(text, max_series=19)


def test_what_the_fake_says_reads_back_as_its_load():
    clock = [100.0]
    fake = IncusFake()
    fake.clock = lambda: clock[0]
    fake.add_instance('web1', load={'cpu': 0.5, 'rx': 1000.0, 'tx': 10.0, 'memory': 300 << 20})
    fake.add_instance('vm1', itype='virtual-machine', config={'limits.cpu': '4'}, load={'cpu': 2.0})
    clock[0] += 60
    got = im.parse_metrics(fake._metrics_text(list(fake.instances.values())))
    web, vm = got[('default', 'web1')], got[('default', 'vm1')]
    assert web.get(im.CPU_S) == pytest.approx(30.0) and vm.get(im.CPU_S) == pytest.approx(120.0)
    assert web.get(im.RX) == pytest.approx(60000) and web.get(im.RSS) == 300 << 20
    assert vm.get(im.CPUS) == 4


def test_a_member_text_of_10k_lines_parses_fast():
    lines = []
    for i in range(400):
        base = f'name="ct{i:04d}",project="default",type="virtual-machine"'
        for c in range(4):
            for mode in ('user', 'nice', 'system', 'idle', 'iowait', 'irq', 'softirq', 'steal'):
                lines.append(f'incus_cpu_seconds_total{{cpu="{c}",mode="{mode}",{base}}} 1234.5')
        for metric in ('MemTotal', 'MemAvailable', 'MemFree', 'RSS', 'Cached', 'Active', 'Inactive', 'Dirty'):
            lines.append(f'incus_memory_{metric}_bytes{{{base}}} 1073741824')
        lines.append(f'incus_network_receive_bytes_total{{device="eth0",{base}}} 99')
        lines.append(f'incus_network_receive_packets_total{{device="eth0",{base}}} 9')
    text = '\n'.join(lines)
    assert len(lines) > 15000
    t0 = time.perf_counter()
    got = im.parse_metrics(text)
    took = time.perf_counter() - t0
    assert len(got) == 400 and got[('default', 'ct0001')].get(im.CPU_S) == pytest.approx(4 * 6 * 1234.5)
    assert took < 0.5, took
    assert not math.isnan(got[('default', 'ct0399')].get(im.RX))
