"""The format of one empty LUN (core/cetrafs.py FORMAT_SCRIPT) and the read of the new volume
(UUID_SCRIPT) through a real bash against a made-up node: the WWID behind the path, the size the
read saw, the first and last 16 MiB zero, no holder, partition, mount, swap, LVM PV, signature
(wipefs, blkid, cetrafs_id) or OCFS2 heartbeat region on the device or on a path of it, the same
device behind the path at the end; then a dry run, then mkfs.cetra with the device first, never
-f, stdin from /dev/null. What the answers say (format_result, uuid_result).

MK Dec 2026
"""
import os
import shutil

import pytest

from pegaprox.core import cetrafs
from test_cetrafs_lun_read_sees_maps_and_plain_disks_in_a_real_shell import GIB, LAB, LAB_WWN, MP, LunNode

pytestmark = pytest.mark.skipif(shutil.which('bash') is None, reason='needs bash')

PATH = f'/dev/disk/by-id/{LAB_WWN}'
NEW = '0f1e2d3c-4b5a-4968-8776-655443322110'


@pytest.fixture
def node(tmp_path):
    n = LunNode(tmp_path / 'n1')
    n.disk('sdo', LAB)
    n.disk('sdp', LAB)
    n.mpath('dm-3', MP, ('sdq', 'sdr'))
    n.set('new-uuid', NEW)
    return n


def _format(node, wwid=LAB, path=PATH, size=4 * GIB, m=3, label='vmstore', script=None, stdin=None):
    r = node.run(script or cetrafs.FORMAT_SCRIPT,
                 stdin if stdin is not None else cetrafs.format_request(wwid, path, size, m, label))
    return r, cetrafs.format_result(r.returncode, r.stdout)


def test_an_empty_lun_is_formatted_after_its_dry_run_with_the_device_first(node):
    r, res = _format(node)
    assert res['ok'] and res['step'] == 'mkfs' and res['formatted'] is True, r.stdout
    dev = f'{node.root}{PATH}'
    # the first dry run counts the Block Groups, the volume gets room for that many nodes
    assert node.called('mkfs.cetra') == [f'{dev} -M 64 -n', f'{dev} -M 16 -n', f'{dev} -M 16 -L vmstore']
    assert res['dry_rc'] == 0 and res['mkfs_rc'] == 0 and res['slots'] == 16
    assert res['zone_groups'] == 16 and res['block_groups'] == 16
    # both ends of the LUN read before anything is written
    skips = sorted(int(a[5:]) for ln in node.called('dd') for a in ln.split() if a.startswith('skip='))
    assert skips == [0, 4 * GIB - 16 * 1024 * 1024]
    assert node.called('udevadm') == ['settle -t 20']


def test_without_a_label_mkfs_gets_none_and_never_a_force_flag(node):
    _r, res = _format(node, label=None)
    assert res['ok']
    calls = node.called('mkfs.cetra')
    assert calls[-1] == f'{node.root}{PATH} -M 16'
    for c in calls:
        args = c.split()
        assert args[0] == f'{node.root}{PATH}' and '-f' not in args and '--force' not in args
    runs = [ln for ln in cetrafs.FORMAT_SCRIPT.splitlines() if 'mkfs.cetra "$ROOT$DEV"' in ln]
    assert len(runs) == 4
    for ln in runs:
        assert ' -f' not in ln and '--force' not in ln and '</dev/null' in ln


def test_a_multipath_lun_is_formatted_through_its_map_which_holds_its_own_paths(node):
    _r, res = _format(node, wwid=MP, path=f'/dev/disk/by-id/dm-uuid-mpath-{MP}', size=8 * GIB)
    assert res['ok'], res
    assert node.called('mkfs.cetra')[0].startswith(f'{node.root}/dev/disk/by-id/dm-uuid-mpath-{MP} ')


@pytest.mark.parametrize('make, hit', [
    (lambda n: n.hold('sdo', 'dm-9'), 'holder dm-9 of sdo'),
    # the other path of the LUN counts as well
    (lambda n: n.hold('sdp', 'dm-9'), 'holder dm-9 of sdp'),
    (lambda n: os.makedirs(n.path('sys/block/sdo/sdo1')), 'partition sdo1'),
    (lambda n: n.write('proc/self/mountinfo', '30 1 8:32 / /mnt/x rw - ext4 /dev/sdp rw\n'), 'mounted 8:32'),
    (lambda n: n.write('proc/swaps', 'Filename Type\n/dev/sdo partition 1 0 -2\n'), 'swap /dev/sdo'),
    # a swap listed by the name of a map (a /dev/mapper link) on the device
    (lambda n: (os.makedirs(n.path('dev/mapper'), exist_ok=True), os.symlink('../sdo', n.path('dev/mapper/swapmap')),
                n.write('proc/swaps', 'Filename Type\n/dev/mapper/swapmap partition 1 0 -2\n')), 'swap /dev/mapper/swapmap'),
    (lambda n: n.set('pvs', '  /dev/sdo\n'), 'lvm-pv /dev/sdo'),
    (lambda n: n.set('wipefs-sdp', 'DEVICE OFFSET TYPE\nsdp 0x438 ext4\n'), 'signature wipefs'),
    (lambda n: n.set('blkid-sdp', 'TYPE=xfs\n'), 'signature blkid xfs'),
    (lambda n: n.set('cid-sdp', 'ID_FS_TYPE=cetrafs\nID_FS_UUID=' + NEW + '\n'), 'signature cetrafs'),
    (lambda n: n.write('sys/kernel/config/cluster/pp1/heartbeat/AB/dev', 'sdo\n'), 'ocfs2 heartbeat region on sdo'),
    (lambda n: n.set('data-sdp-0'), 'head: not zero'),
    (lambda n: n.set(f'data-sdp-{4 * GIB - 16 * 1024 * 1024}'), 'tail: not zero'),
])
def test_anything_on_the_lun_refuses_before_mkfs_runs(node, make, hit):
    make(node)
    r, res = _format(node)
    assert not res['ok'] and res['error_code'] == 'refused' and res['step'] == 'check', r.stdout
    assert hit in res['hits'] and res['formatted'] is False
    assert hit in res['error']
    assert node.called('mkfs.cetra') == []


def test_pvs_that_does_not_answer_refuses_whether_the_lun_is_an_lvm_pv_cannot_be_told(node):
    node.set('pvs-fail')
    _r, res = _format(node)
    assert res['error_code'] == 'unreadable' and res['step'] == 'check' and res['formatted'] is False
    assert node.called('mkfs.cetra') == []


def test_a_head_whose_read_hangs_refuses(node):
    node.set('hang-sdp')
    script = cetrafs.FORMAT_SCRIPT.replace('_bounded 40 _zero', '_bounded 2 _zero')
    assert script != cetrafs.FORMAT_SCRIPT
    _r, res = _format(node, script=script)
    assert res['error_code'] == 'refused' and 'head: the read hangs' in res['hits']
    assert node.called('mkfs.cetra') == []


@pytest.mark.parametrize('kw, code', [
    ({'wwid': MP}, 'wwid-differs'),
    ({'size': 8 * GIB}, 'size-differs'),
    ({'path': '/dev/disk/by-id/wwn-0x1111222233334444'}, 'device-missing'),
    # the map of another LUN behind the path
    ({'path': f'/dev/disk/by-id/dm-uuid-mpath-{MP}', 'size': 8 * GIB}, 'wwid-differs'),
])
def test_another_lun_behind_the_path_or_another_size_refuses(node, kw, code):
    _r, res = _format(node, **kw)
    assert res['error_code'] == code and res['step'] == 'check' and res['formatted'] is False
    assert node.called('mkfs.cetra') == [] and node.called('dd') == []


def test_a_link_that_points_elsewhere_by_the_end_of_the_checks_refuses(node):
    # the link moves while the checks run: the last look before mkfs sees it
    node.set('pvs-hook', f'ln -sfn ../../sdo "{node.path("dev/disk/by-id/" + LAB_WWN)}"\n')
    _r, res = _format(node)
    assert res['error_code'] == 'changed' and node.called('mkfs.cetra') == []


def test_a_node_without_mkfs_cetra_refuses(node, tmp_path):
    bare = tmp_path / 'bare'
    shutil.copytree(node.bin, bare)
    os.unlink(bare / 'mkfs.cetra')
    r = node.run(cetrafs.FORMAT_SCRIPT, cetrafs.format_request(LAB, PATH, 4 * GIB, 3),
                 PEGAPROX_CETRAFS_PATH=f'{bare}:/usr/bin:/bin', PATH=f'{bare}:/usr/bin:/bin')
    res = cetrafs.format_result(r.returncode, r.stdout)
    assert res['error_code'] == 'tools-missing' and res['formatted'] is False


def test_a_failed_dry_run_formats_nothing(node):
    node.set('dry-fail')
    r, res = _format(node)
    assert res['error_code'] == 'dry-failed' and res['step'] == 'dry' and res['formatted'] is False, r.stdout
    assert node.called('mkfs.cetra') == [f'{node.root}{PATH} -M 64 -n']
    assert any('-M 3 needs 3' in ln for ln in res['log'])
    assert 'exit 1' in res['error']


@pytest.mark.parametrize('bgs, runs, slots', [
    # the lab LUN: 40 GiB hold 39 Block Groups, and mkfs.cetra warns of -M 64 on them
    ('39', ['-M 64 -n', '-M 39 -n', '-M 39 -L vmstore'], 39),
    # room for more than 64 nodes: -M stays 64, one dry run is enough
    ('80', ['-M 64 -n', '-M 64 -L vmstore'], 64),
    ('64', ['-M 64 -n', '-M 64 -L vmstore'], 64),
    # a count the volume cannot take, and none at all: the nodes of the cluster, as the request says
    ('1', ['-M 64 -n', '-M 3 -n', '-M 3 -L vmstore'], 3),
    (None, ['-M 64 -n', '-M 3 -n', '-M 3 -L vmstore'], 3),
])
def test_the_volume_gets_room_for_as_many_nodes_as_it_has_block_groups(node, bgs, runs, slots):
    # -M is fixed for the life of a cetrafs volume (growfs.cetra keeps it): the nodes of the
    # cluster today would leave out every node it gets later
    if bgs is None:
        node.set('dry-nocount')
    else:
        node.set('bgs', bgs)
    r, res = _format(node, size=4 * GIB, m=3)
    assert res['ok'], r.stdout
    assert node.called('mkfs.cetra') == [f'{node.root}{PATH} {a}' for a in runs]
    assert res['slots'] == slots
    if bgs == '39':
        assert res['block_groups'] == 39 and res['zone_groups'] == 39


def test_the_counts_of_the_last_dry_run_are_the_ones_mkfs_made():
    lab = ('step check\nstep dry\ndry rc 0\n'
           'log: note: -z 64 exceeds what this device can back (39 Block Group(s)); using -z 39 instead\n'
           'log: warning: 39 Zone Group(s) for up to 64 nodes (-M): at most 39 node(s) can ever write to this\n'
           'log:   ZGs: 39, BGs: 39, BG size: 262144 blocks (1024 MiB)\nslots 39\ndry rc 0\n'
           'log:   ZGs: 39, BGs: 39, BG size: 262144 blocks (1024 MiB)\nstep mkfs\nmkfs rc 0\nPP_OK formatted\n')
    res = cetrafs.format_result(0, lab)
    assert res['ok'] and (res['zone_groups'], res['block_groups'], res['slots']) == (39, 39, 39)
    # the summary of mkfs.cetra 0.11 alone, as the format of the lab LUN with -M 3 said it
    one = 'step check\nstep dry\ndry rc 0\nlog:   ZGs: 16, BGs: 39, BG size: 262144 blocks (1024 MiB)\nstep mkfs\n'
    res = cetrafs.format_result(0, one + 'mkfs rc 0\nPP_OK formatted\n')
    assert (res['zone_groups'], res['block_groups'], res['slots']) == (16, 39, None)
    # two dry runs that say different counts: the second one made the volume
    res = cetrafs.format_result(0, 'step dry\nlog: ZGs: 64, BGs: 70\nlog: ZGs: 20, BGs: 20\nstep mkfs\n')
    assert (res['zone_groups'], res['block_groups']) == (20, 20)
    # "BG size" is no count, and a -M the node could not have taken is no -M
    res = cetrafs.format_result(0, 'step dry\nlog: BG size: 262144 blocks\nslots 99\nslots 1\n')
    assert res['block_groups'] is None and res['slots'] is None


@pytest.mark.parametrize('end', ['head', 'tail'])
def test_a_lun_that_held_data_at_an_end_says_how_to_clear_it(node, end):
    node.set(f'data-sdp-{0 if end == "head" else 4 * GIB - 16 * 1024 * 1024}')
    _r, res = _format(node)
    assert res['error_code'] == 'refused' and f'{end}: not zero' in res['error']
    assert res['error'].endswith('. ' + cetrafs.ZERO_ADVICE[0].upper() + cetrafs.ZERO_ADVICE[1:])
    assert 'first and last 16 MiB' in res['error'] and node.called('mkfs.cetra') == []


@pytest.mark.parametrize('end', ['head', 'tail'])
def test_a_read_of_an_end_that_fails_is_no_data_and_says_nothing_of_clearing(node, end):
    # dd stops on an I/O error: the LUN is refused, but nothing says it held data
    node.set('readfail-sdp')
    _r, res = _format(node)
    assert res['error_code'] == 'refused' and f'{end}: the read failed' in res['hits'], res['hits']
    assert 'not zero' not in res['error'] and 'held data' not in res['error']
    assert node.called('mkfs.cetra') == []


@pytest.mark.parametrize('rc', ['126', '127', '137'])
def test_a_cetrafs_id_that_cannot_run_refuses_the_format_as_unreadable(node, rc):
    node.set('cid-rc', rc)
    _r, res = _format(node)
    assert res['error_code'] == 'unreadable' and res['step'] == 'check' and res['formatted'] is False
    assert node.called('mkfs.cetra') == []


def test_an_answer_without_its_result_line_may_have_formatted():
    # the login broke off or timed out once the script ran: what came says nothing of what came after
    for rc, out in ((255, ''), (124, ''), (124, 'step check\ndev sdp 4294967296\n'), (0, 'step check\n'),
                    (3, 'step dry\ndry rc 0\n')):
        res = cetrafs.format_result(rc, out)
        assert res['error_code'] == 'unexpected' and res['formatted'] is None, (rc, out)
    # a refusal of the check said so: nothing was written
    assert cetrafs.format_result(255, 'step check\nPP_ERR refused\n')['formatted'] is False
    # mkfs.cetra said its exit before the answer broke off (udev settling): that much is known
    head = 'step check\nstep dry\ndry rc 0\nstep mkfs\n'
    for mrc, done in (('0', True), ('2', False), ('3', False), ('1', None)):
        res = cetrafs.format_result(124, head + f'mkfs rc {mrc}\n')
        assert res['ok'] is False and res['error_code'] == 'unexpected' and res['formatted'] is done, mrc


def test_a_refusal_for_another_reason_says_nothing_of_clearing_the_lun():
    res = cetrafs.format_result(0, 'step check\nhit holder dm-9 of sdo\nPP_ERR refused\n')
    assert res['error'] == 'the LUN is in use or not empty on the node: holder dm-9 of sdo'


def test_a_refusal_of_mkfs_itself_says_its_exit_and_that_nothing_was_written(node):
    node.set('mkfs-fail')
    _r, res = _format(node)
    assert res['error_code'] == 'mkfs-failed' and res['step'] == 'mkfs' and res['mkfs_rc'] == 3
    assert res['formatted'] is False and 'unusable or in use' in res['error']


def test_an_answer_lost_after_mkfs_started_may_have_formatted():
    out = 'step check\ndev sdp 4294967296\nstep dry\ndry rc 0\nstep mkfs\n'
    res = cetrafs.format_result(124, out)
    assert res['ok'] is False and res['step'] == 'mkfs' and res['formatted'] is None
    assert cetrafs.format_result(0, out + 'mkfs rc 1\nPP_ERR mkfs-failed\n')['formatted'] is None


@pytest.mark.parametrize('stdin', [
    '',
    'WWID=x\n',
    f'WWID={LAB}\nDEVICE={PATH}\nSIZE=1\nNODES=3\nLABEL=\nEXTRA=1\n',
    f'WWID={LAB}\nWWID={LAB}\nDEVICE={PATH}\nSIZE=1\nNODES=3\nLABEL=\n',
    f'WWID={LAB}\nDEVICE={PATH}\nSIZE={4 * GIB}\nNODES=65\nLABEL=\n',
    f'WWID={LAB}\nDEVICE={PATH}\nSIZE={4 * GIB}\nNODES=1\nLABEL=\n',
    f'WWID={LAB}\nDEVICE={PATH}\nSIZE={4 * GIB}\nNODES=3\nLABEL=a b\n',
    f'WWID={LAB}\nDEVICE=/dev/sdo\nSIZE={4 * GIB}\nNODES=3\nLABEL=\n',
    f'WWID={LAB}\nDEVICE=/dev/disk/by-id/wwn-0x../../sdo\nSIZE={4 * GIB}\nNODES=3\nLABEL=\n',
])
def test_a_request_the_script_does_not_take_does_nothing(node, stdin):
    _r, res = _format(node, stdin=stdin)
    assert res['error_code'] in ('bad-request', 'device-path') and res['formatted'] is False
    assert node.called('mkfs.cetra') == [] and node.called('dd') == []


def test_the_request_builder_refuses_what_the_script_would():
    for args in ((LAB, '/dev/sdo', 1, 3), (LAB, PATH, 0, 3), (LAB, PATH, 1, 1), (LAB, PATH, 1, 65),
                 ('a b', PATH, 1, 3), (LAB, '/dev/mapper/x', 1, 3), (LAB, '/dev/disk/by-id/dm-name-x', 1, 3)):
        with pytest.raises(ValueError):
            cetrafs.format_request(*args)
    with pytest.raises(ValueError):
        cetrafs.format_request(LAB, PATH, 1, 3, 'a/b')


# --- the volume read back ----------------------------------------------------------------------

def test_the_new_volume_reads_back_with_its_uuid_label_and_link(node):
    _r, res = _format(node)
    assert res['ok']
    r = node.run(cetrafs.UUID_SCRIPT, cetrafs.uuid_request(LAB, PATH))
    got = cetrafs.uuid_result(r.returncode, r.stdout)
    assert got == {'ok': True, 'fstype': 'cetrafs', 'uuid': NEW, 'label': 'vmstore', 'link': 'none',
                   'error_code': None, 'error': None}, r.stdout
    # udev learns of the volume a node did not format with a change event
    assert 'trigger --action=change -- /dev/sdp' in node.called('udevadm')
    os.makedirs(node.path('dev/disk/by-uuid'), exist_ok=True)
    os.symlink('../../sdp', node.path(f'dev/disk/by-uuid/{NEW}'))
    r = node.run(cetrafs.UUID_SCRIPT, cetrafs.uuid_request(LAB, PATH))
    assert cetrafs.uuid_result(r.returncode, r.stdout)['link'] == 'same'


def test_a_node_without_cetrafs_id_reads_the_volume_from_udev(tmp_path):
    n = LunNode(tmp_path / 'n2', tools=False)
    n.disk('sdo', LAB)
    n.set('udev-props', f'DEVNAME=/dev/sdo\nID_FS_TYPE=cetrafs\nID_FS_UUID={NEW}\n')
    r = n.run(cetrafs.UUID_SCRIPT, cetrafs.uuid_request(LAB, PATH))
    got = cetrafs.uuid_result(r.returncode, r.stdout)
    assert got['ok'] and got['fstype'] == 'cetrafs' and got['uuid'] == NEW and got['label'] is None


def test_the_read_back_checks_the_wwid_behind_the_path_too(node):
    r = node.run(cetrafs.UUID_SCRIPT, cetrafs.uuid_request(MP, PATH))
    got = cetrafs.uuid_result(r.returncode, r.stdout)
    assert got['ok'] is False and got['error_code'] == 'wwid-differs'
