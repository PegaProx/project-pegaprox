"""A cetrafs device is named by a path every node and every boot agree on, and nothing in it
can reach a shell; the CAW check gets the device on stdin and maps the exit of
caw-probe.cetra to yes, no or unknown.

MK Dec 2026
"""
import shutil
import subprocess

import pytest

from pegaprox.core import cetrafs

GOOD = [
    '/dev/disk/by-id/wwn-0x6001405abcdef0123456789abcdef012',
    '/dev/disk/by-id/scsi-36001405abcdef0123456789abcdef012',
    '/dev/disk/by-id/dm-uuid-mpath-36001405abcdef0123456789abcdef012',
    '/dev/disk/by-id/dm-name-mpatha',
    '/dev/disk/by-id/wwn-0x6001405abcdef0123456789abcdef012-part1',
    '/dev/mapper/36001405abcdef0123456789abcdef012',
    '/dev/mapper/san_lun.1',
]

HOSTILE = [
    '/dev/sdb', '/dev/sda1', '/dev/dm-3', '/dev/dm-12', '/dev/nvme0n1', '/dev/vdb', '/dev/xvda',
    '/dev/disk/by-id/../../sdb',
    '/dev/mapper/../sdb',
    '/dev/mapper/..',
    '/dev/mapper/control',
    '/dev/mapper/',
    '/dev/disk/by-id/',
    '/dev/disk/by-id/ata-Samsung_SSD_860',
    '/dev/disk/by-id/nvme-eui.0025388b9150',
    '/dev/disk/by-id/dm-uuid-LVM-abcdef',
    '/dev/disk/by-path/ip-10.0.0.1:3260-iscsi-iqn.x-lun-1',
    '/dev/disk/by-uuid/1234-5678',
    '/dev/mapper/san lun',
    '/dev/mapper/san;id',
    '/dev/mapper/$(id)',
    '/dev/mapper/`id`',
    '/dev/mapper/a|b',
    '/dev/mapper/a&b',
    "/dev/mapper/a'b",
    '/dev/mapper/a"b',
    '/dev/mapper/a\nb',
    '/dev/mapper/a\\x20b',
    '/dev/mapper/-rf',
    'dev/mapper/san',
    '/tmp/../dev/mapper/san',
    '/dev/mapper/' + 'a' * 300,
    '',
    None,
    42,
    ['/dev/mapper/san'],
]


@pytest.mark.parametrize('path', GOOD)
def test_a_by_id_link_or_a_mapper_name_is_taken(path):
    assert cetrafs.check_device(path) == path


@pytest.mark.parametrize('path', HOSTILE)
def test_kernel_names_other_links_and_shell_characters_are_refused(path):
    with pytest.raises(ValueError):
        cetrafs.check_device(path)


@pytest.mark.parametrize('base,ok', [
    ('san-iscsi:0.0.1.scsi-36001405abc', True),
    ('san:0.0.2.scsi-36001405000000000000000000000a002', True),
    ('san-iscsi', False),
    (':0.0.1.scsi-x', False),
    ('san:0.0.1;id', False),
    ('san:../x', False),
    ('1san:0.0.1.scsi-x', False),
    ('san:0.0.1 scsi', False),
    (None, False),
])
def test_a_base_is_the_volume_of_an_iscsi_storage(base, ok):
    if ok:
        assert cetrafs.check_base(base) == base
    else:
        with pytest.raises(ValueError):
            cetrafs.check_base(base)


# --- the check on the node ------------------------------------------------------------------

def test_the_device_is_no_part_of_the_script():
    s = cetrafs.CAW_SCRIPT
    assert 'IFS= read -r DEV' in s
    assert 'caw-probe.cetra "$DEV"' in s
    # loaded only when it is not, and the probe itself writes nothing
    assert s.index('[ ! -d /sys/module/cetrafs ]') < s.index('modprobe cetrafs') < s.index('caw-probe.cetra "$DEV"')


@pytest.mark.skipif(shutil.which('bash') is None, reason='no bash')
@pytest.mark.parametrize('dev', ['/dev/sdb', '/dev/mapper/a;id', '/dev/mapper/../sdb', '/dev/disk/by-id/a b', ''])
def test_the_node_refuses_such_a_device_once_more_before_anything_runs(dev):
    r = subprocess.run(['bash', '-c', cetrafs.CAW_SCRIPT], input=dev + '\n', capture_output=True, text=True,
                       timeout=30)
    assert r.stdout.strip() == 'PP_ERR device-path', r.stdout
    assert r.returncode == 3


@pytest.mark.parametrize('prc,caw', [(0, 'yes'), (1, 'no'), (2, 'unknown')])
def test_the_exit_of_the_probe_is_the_answer(prc, caw):
    out = f'PP_PROBE\n/dev/mapper/san: atomic CAW available, max_caw_blocks=1\nPP_PROBE_RC {prc}\n'
    r = cetrafs.caw_result(0, out)
    assert r['caw'] == caw and r['probe_rc'] == prc
    assert r['lines'] == ['/dev/mapper/san: atomic CAW available, max_caw_blocks=1']


def test_a_probe_that_timed_out_is_unknown():
    r = cetrafs.caw_result(0, 'PP_PROBE\nPP_PROBE_RC 124\n')
    assert r['caw'] == 'unknown' and r['error_code'] == 'probe-timeout'


@pytest.mark.parametrize('out,code', [
    ('PP_ERR module-missing\n', 'module-missing'),
    ('PP_ERR device-missing\n', 'device-missing'),
    ('PP_ERR tools-missing\n', 'tools-missing'),
    ('', 'unexpected'),
    ('PP_ERR made-up\n', 'unexpected'),
])
def test_a_check_that_did_not_reach_the_probe_says_why(out, code):
    r = cetrafs.caw_result(3, out)
    assert r['caw'] == 'unknown' and r['error_code'] == code and r['error']


def test_an_ok_exit_without_the_rc_line_is_unknown():
    assert cetrafs.caw_result(0, 'PP_PROBE\nsomething\n')['caw'] == 'unknown'
    assert cetrafs.caw_result(1, 'PP_PROBE\nPP_PROBE_RC 0\n')['caw'] == 'unknown'


def test_the_lines_of_the_probe_are_bounded_and_carry_no_control_characters():
    out = 'PP_PROBE\n' + ''.join(f'line {i} \x1b[31m' + 'x' * 400 + '\n' for i in range(100)) + 'PP_PROBE_RC 0\n'
    r = cetrafs.caw_result(0, out)
    assert len(r['lines']) == cetrafs.CAW_LINES_MAX
    assert all(len(ln) <= cetrafs.CAW_LINE_MAX and '\x1b' not in ln for ln in r['lines'])
