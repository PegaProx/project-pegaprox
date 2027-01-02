"""The guest index reads a bounded part of each NIC line of a config.

The configs come from the managed cluster, and parse_config() bounded only the notes. Every
netN and ipconfigN key was read, each line whole, and every MAC and ip= on it went into the
index, which keeps it in memory per guest: a 30 MB net0 (70 kB on the wire) held the event
loop for seconds and pinned hundreds of MB, six guests of it a pass, read again each pass.

Now only net0..net99 and ipconfig0..ipconfig99 are read (Proxmox VE has 32 of each), a line
up to LINE_MAX characters, and at most LINE_ADDRESSES MACs and addresses of it are kept. The
stored name is cut at LINE_MAX, and same_guest() cuts the listed one the same way.
MK Jan 2027
"""
import pytest

from pegaprox.background import guest_index as gi

# Proxmox VE writes a MAC, an ip= and an ip6= on one line, far inside 1024 characters
KEPT, LINE = 4, 1024


@pytest.fixture
def index():
    gi.clear()
    yield gi
    gi.clear()


def test_a_line_of_megabytes_of_macs_gives_a_few():
    line = 'virtio=BC:24:11:00:00:01,bridge=vmbr0,' + 'aa:bb:cc:dd:ee:ff,' * 1_650_000
    got = gi.parse_config('qemu', {'net0': line})
    assert got['macs'][0] == ('net0', 'BC:24:11:00:00:01', 'bc2411000001')
    assert len(got['macs']) == KEPT


def test_static_addresses_are_kept_a_few_per_line():
    static = 'ip=10.0.0.1/24,gw=10.0.0.254,' + 'ip=10.9.9.9/24,' * 100_000
    got = gi.parse_config('qemu', {'net0': 'virtio=BC:24:11:00:00:01,bridge=vmbr0', 'ipconfig0': static})
    assert got['ips'][0] == ('net0', '10.0.0.1') and len(got['ips']) == KEPT
    ct = 'name=eth0,hwaddr=BC:24:11:00:00:02,' + 'ip6=fd00::1/64,' * 2_000_000
    got = gi.parse_config('lxc', {'net0': ct})
    assert got['macs'] == [('net0', 'BC:24:11:00:00:02', 'bc2411000002')]
    assert len(got['ips']) == KEPT


def test_what_stands_past_the_line_limit_is_not_read():
    late = 'virtio,bridge=vmbr0,' + 'x' * LINE + ',BC:24:11:00:00:03'
    assert gi.parse_config('qemu', {'net0': late})['macs'] == []


def test_only_the_nic_keys_of_a_guest_are_read():
    cfg = {f'net{n}': 'virtio=BC:24:11:00:%02X:%02X,bridge=vmbr0' % divmod(n, 256) for n in range(50_000)}
    cfg.update({f'ipconfig{n}': f'ip=10.0.{n // 256}.{n % 256}/24' for n in range(50_000)})
    got = gi.parse_config('qemu', cfg)
    assert [m[0] for m in got['macs']] == [f'net{n}' for n in range(100)]
    assert [i[0] for i in got['ips']] == [f'net{n}' for n in range(100)]


def test_an_ordinary_config_reads_as_before():
    cfg = {'net0': 'virtio=BC:24:11:AA:BB:02,bridge=vmbr0', 'net1': 'e1000=BC:24:11:AA:BB:12,bridge=vmbr1',
           'net31': 'virtio=BC:24:11:AA:BB:31,bridge=vmbr0',
           'ipconfig0': 'ip=10.2.0.20/24,gw=10.2.0.1', 'ipconfig1': 'ip=dhcp,ip6=fd00:2::21/64'}
    got = gi.parse_config('qemu', cfg)
    assert [m[1] for m in got['macs']] == ['BC:24:11:AA:BB:02', 'BC:24:11:AA:BB:12', 'BC:24:11:AA:BB:31']
    assert got['ips'] == [('net0', '10.2.0.20'), ('net1', 'fd00:2::21')]


def test_a_long_name_is_cut_and_still_the_same_guest(index):
    name = 'Web' + 'x' * 100_000
    index.ingest('c1', 'qemu', 100, {'name': name, 'description': 'note'})
    entry = index.snapshot('c1')[('qemu', 100)]
    assert len(entry['name']) == LINE
    assert index.same_guest(entry, name) and not index.same_guest(entry, 'db01')
    # a short name stays whole
    index.ingest('c1', 'qemu', 101, {'name': 'DB01'})
    assert index.snapshot('c1')[('qemu', 101)]['name'] == 'db01'
