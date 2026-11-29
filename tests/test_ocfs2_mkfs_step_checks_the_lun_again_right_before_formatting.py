"""The mkfs step (pegaprox/core/ocfs2_steps.py) on a made-up node, through a real bash:

  * a free LUN of the size the plan saw is formatted with exactly the shipped options, by its
    by-id path, never with --force and always with /dev/null as stdin; the new superblock is
    read back
  * in the same script, right before mkfs, any of these refuses and mkfs never runs: a holder
    on the map or on a path, a partition, a mount or swap on the map or a path, an LVM PV, a
    signature wipefs or blkid finds, data in the first or the last 16 MiB, another size than
    the plan saw, a by-id link that does not lead to the map of that WWID, pvs or wipefs not
    answering
  * the document is read with a pattern per key: a document for another step, an unknown or
    doubled key, a hostile value, one cut short or with more after its end changes nothing

MK Nov 2026
"""
import os
import re

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, DATA, FREE, HB, PATHS, SIZES, THICK, dm_of
from _ocfs2_scripts import ScriptNode

LABEL = 'ocfsnew'


@pytest.fixture
def node(tmp_path):
    return ScriptNode(os.path.realpath(tmp_path))


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return out, T.parse(call, out.returncode, out.stdout, out.stderr)


def _formatted(node):
    node.rec('mkfs.ocfs2', f'''\
        cat > "{node.state}/sb/{FREE}" <<EOF
Device  Stack  Cluster       F  UUID                              Label
{F.device_path(FREE)}  o2cb   {CLUSTER}  G  F0000000000000000000000000000001  {LABEL}
EOF
    ''')


def test_a_free_lun_is_formatted_with_the_shipped_options_by_its_by_id_path(node):
    _formatted(node)
    out, res = _run(node, T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE]))
    assert res['ok'], (res, out.stdout, out.stderr)
    assert res['formatted'] is True and res['sb']['uuid'] == 'F0000000000000000000000000000001'
    assert res['device'] == dm_of(1, FREE) and res['hits'] == []
    assert node.called('mkfs.ocfs2') == [
        f'-b 4K -C 1M -T vmstore -J block64 -N 8 -L {LABEL} --cluster-stack=o2cb --cluster-name={CLUSTER} '
        f'--global-heartbeat /dev/disk/by-id/dm-uuid-mpath-{FREE}']
    assert node.stdin_of('mkfs.ocfs2') == ['/dev/null']


def test_a_heartbeat_lun_gets_the_heartbeat_options_and_its_label(node):
    node.rec('mkfs.ocfs2', f'''\
        cat > "{node.state}/sb/{FREE}" <<EOF
Device  Stack  Cluster       F  UUID                              Label
{F.device_path(FREE)}  o2cb   {CLUSTER}  G  F0000000000000000000000000000002  {CLUSTER}-hb2
EOF
    ''')
    out, res = _run(node, T.mkfs_heartbeat(FREE, CLUSTER, 2, SIZES[FREE]))
    assert res['ok'], (res, out.stdout)
    assert node.called('mkfs.ocfs2') == [
        f'--cluster-stack=o2cb --cluster-name={CLUSTER} --global-heartbeat -L {CLUSTER}-hb2 '
        f'/dev/disk/by-id/dm-uuid-mpath-{FREE}']
    assert node.stdin_of('mkfs.ocfs2') == ['/dev/null']


def test_no_mkfs_line_ever_forces_and_every_one_reads_dev_null():
    lines = [ln for ln in T.script('mkfs').splitlines()
             if re.search(r'\bmkfs\.ocfs2\s+-', ln) and not ln.lstrip().startswith('#')]
    assert len(lines) == 2
    for ln in lines:
        assert '</dev/null' in ln and '"$DEV"' in ln
        assert not re.search(r'--force|\s-F\b|\s-x\b', ln)
    for step, text in T.SCRIPTS.items():
        assert '--force' not in text or step == 'apt', step


def _hit_holder(n):
    n.f(f'sys/block/{dm_of(1, FREE)}/holders/dm-77', '')


def _hit_path_holder(n):
    n.f(f'sys/block/{PATHS[FREE][1]}/holders/dm-78', '')


def _hit_partition(n):
    n.f(f'sys/block/{PATHS[FREE][0]}/{PATHS[FREE][0]}1/dev', '8:129\n')


def _hit_mounted(n):
    with open(n.path('proc/self/mountinfo'), 'a') as fh:
        fh.write(f'99 25 252:{dm_of(1, FREE).split("-")[1]} / /mnt/elsewhere rw - xfs /dev/dm-x rw\n')


def _hit_path_mounted(n):
    with open(n.path('proc/self/mountinfo'), 'a') as fh:
        fh.write('99 25 8:128 / /mnt/elsewhere rw - xfs /dev/sdi rw\n')


def _hit_swap(n):
    with open(n.path('proc/swaps'), 'a') as fh:
        fh.write(f'/dev/{dm_of(1, FREE)}  partition\t8388604\t0\t-3\n')


def _hit_pv(n):
    n.rec('pvs', f'echo "  /dev/mapper/{FREE}"\necho "  /dev/sda3"\n')


def _hit_wipefs(n):
    n.rec('wipefs', 'echo "DEVICE OFFSET TYPE        UUID LABEL"\necho "x 0x218 LVM2_member abc"\n')


def _hit_blkid(n):
    n.rec('blkid', 'echo TYPE=xfs\nexit 0\n')


def _hit_head(n):
    with open(n.path(f'dev/{dm_of(1, FREE)}'), 'r+b') as fh:
        fh.seek(4096)
        fh.write(b'\x01')


def _hit_tail(n):
    with open(n.path(f'dev/{dm_of(1, FREE)}'), 'r+b') as fh:
        fh.seek(SIZES[FREE] - 512)
        fh.write(b'data')


@pytest.mark.parametrize('setup, hit', [
    (_hit_holder, 'holder dm-77'), (_hit_path_holder, 'holder dm-78 on'), (_hit_partition, 'partition'),
    (_hit_mounted, 'mounted 252:'), (_hit_path_mounted, 'mounted 8:128'), (_hit_swap, 'swap'),
    (_hit_pv, 'lvm-pv /dev/mapper/'), (_hit_wipefs, 'signature wipefs'), (_hit_blkid, 'signature blkid xfs'),
    (_hit_head, 'head not zero'), (_hit_tail, 'tail not zero'),
])
def test_anything_on_the_lun_refuses_before_mkfs(node, setup, hit):
    setup(node)
    out, res = _run(node, T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE]))
    assert not res['ok'] and res['status'] == 'refused' and res['formatted'] is False, out.stdout
    assert any(h.startswith(hit) for h in res['hits']), res['hits']
    assert node.called('mkfs.ocfs2') == []


@pytest.mark.parametrize('setup, why', [
    (lambda n: os.unlink(n.path(f'dev/disk/by-id/dm-uuid-mpath-{FREE}')), 'no multipath map'),
    (lambda n: n.f(f'sys/block/{dm_of(1, FREE)}/dm/uuid', f'mpath-{THICK}\n'), 'no multipath map'),
    (lambda n: n.flag(f'notblock-{dm_of(1, FREE)}'), 'no multipath map'),
    (lambda n: n.f(f'sys/block/{dm_of(1, FREE)}/size', '2097152\n'), 'the plan saw'),
    (lambda n: n.rec('pvs', 'exit 5\n'), 'pvs did not answer'),
    (lambda n: n.rec('wipefs', 'exit 1\n'), 'wipefs did not answer'),
    (lambda n: n.rec('blkid', 'exit 4\n'), 'blkid did not answer'),
    (lambda n: [os.unlink(n.path(f'sys/block/{dm_of(1, FREE)}/slaves/{p}')) for p in PATHS[FREE]], 'has no paths'),
])
def test_a_lun_that_cannot_be_told_free_refuses_before_mkfs(node, setup, why):
    setup(node)
    out, res = _run(node, T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE]))
    assert not res['ok'] and res['status'] == 'refused' and why in res['error'], out.stdout
    assert node.called('mkfs.ocfs2') == [] and res['formatted'] is False


def test_the_luns_that_carry_something_in_the_made_up_domain_are_all_refused(node):
    # the data LUN carries the datastore, the thick one an LVM PV, the heartbeat LUNs their regions
    node.rec('wipefs', f'''\
        case "$*" in *{FREE}) ;; *) echo "DEVICE OFFSET TYPE"; echo "x 0x2000 ocfs2" ;; esac
    ''')
    for w in (DATA, THICK) + tuple(HB):
        out, res = _run(node, T.mkfs_data(w, CLUSTER, LABEL, 8, SIZES[w]))
        assert not res['ok'] and res['status'] == 'refused', w
    assert node.called('mkfs.ocfs2') == []


def test_a_mkfs_that_fails_says_it_may_have_written(node):
    node.rec('mkfs.ocfs2', 'echo "Trylock failed while locking the cluster" >&2\nexit 1\n')
    out, res = _run(node, T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE]))
    assert not res['ok'] and res['status'] == 'failed' and res['started'] and res['mkfs_rc'] == 1
    assert res['formatted'] is None and 'Trylock failed' in ' '.join(res['log'])


@pytest.mark.parametrize('doc', [
    'pegaprox-ocfs2-step probe 1\nKIND=data\nend\n',
    'pegaprox-ocfs2-step superblock 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=8\nend\n',
    'pegaprox-ocfs2-step mkfs 2\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=8\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=8\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=8\nend\nKIND=heartbeat\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=8\nFORCE=1\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=8\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x --force\nSIZE={s}\nSLOTS=8\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID=../../sda\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=8\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nSLOTS=256\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=$(reboot)\nSIZE={s}\nSLOTS=8\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE={s}\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=heartbeat\nWWID={w}\nCLUSTER={c}\nLABEL={c}-hb1\nSIZE={s}\nSLOTS=8\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=heartbeat\nWWID={w}\nCLUSTER={c}\nLABEL=ppzzzzzzzzzz-hb1\nSIZE={s}\nend\n',
    'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={w}\nCLUSTER={c}\nLABEL=x\nSIZE=0{s}\nSLOTS=8\nend\n',
    '',
])
def test_a_document_off_its_patterns_changes_nothing(node, doc):
    call = T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE])
    out = node.run_text(T.script('mkfs'), data=doc.format(w=FREE, c=CLUSTER, s=SIZES[FREE]))
    res = T.parse(call, out.returncode, out.stdout, out.stderr)
    assert out.returncode == 3 and res['status'] == 'refused' and res['formatted'] is False, out.stdout
    assert node.called('mkfs.ocfs2') == [] and node.called('wipefs') == []


@pytest.mark.parametrize('fn, args', [
    (T.mkfs_data, (FREE, CLUSTER, 'x y', 8, 1)), (T.mkfs_data, (FREE, CLUSTER, 'x', 256, 1)),
    (T.mkfs_data, (FREE, CLUSTER, 'x', 8, 0)), (T.mkfs_data, ('a,b', CLUSTER, 'x', 8, 1)),
    (T.mkfs_data, (FREE, 'pp\nKIND=heartbeat', 'x', 8, 1)), (T.mkfs_data, (FREE, CLUSTER, 'x', True, 1)),
    (T.mkfs_heartbeat, (FREE, CLUSTER, 0, 1)), (T.mkfs_heartbeat, (FREE, CLUSTER, 33, 1)),
    (T.mkfs_heartbeat, (FREE + '\n', CLUSTER, 1, 1)),
])
def test_the_builder_refuses_a_value_the_step_would_refuse(fn, args):
    with pytest.raises(T.StepError):
        fn(*args)


def test_checks_that_take_too_long_never_end_in_mkfs(node):
    # past its own budget the answer could come after PegaProx stopped waiting for it
    _formatted(node)
    call = T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE])
    out = node.run_text(T.script('mkfs').replace('CHECK_BUDGET=150', 'CHECK_BUDGET=-1'), data=call.data)
    res = T.parse(call, out.returncode, out.stdout, out.stderr)
    assert res['status'] == 'refused' and 'too long' in res['error'] and res['formatted'] is False
    assert node.called('mkfs.ocfs2') == []


def test_a_map_that_changes_during_the_checks_is_not_formatted(node):
    # udev points the link at another map while the checks run
    _formatted(node)
    link = node.path(f'dev/disk/by-id/dm-uuid-mpath-{FREE}')
    node.rec('blkid', f'ln -sfn ../../{dm_of(1, THICK)} "{link}"\nexit 2\n')
    out, res = _run(node, T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE]))
    assert res['status'] == 'refused' and 'changed while it was checked' in res['error'], out.stdout
    assert node.called('mkfs.ocfs2') == [] and res['formatted'] is False
