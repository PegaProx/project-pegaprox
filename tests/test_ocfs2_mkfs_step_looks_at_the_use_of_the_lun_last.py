"""The mkfs step (pegaprox/core/ocfs2_steps.py) looks at what uses the LUN as late as it can:

  * the slow reads of the first and last 16 MiB come first; holders, mounts, swap, LVM PVs
    and signatures are looked at after them, right before mkfs, so a PV made while the
    reads ran is seen
  * the last look before mkfs checks the size again, not only the map
  * a pvs list longer than the step reads is no proof that the LUN is no PV

MK Nov 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_files as F
from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, FREE, SIZES, dm_of, stub
from _ocfs2_scripts import ScriptNode

LABEL = 'ocfsnew'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.rec('mkfs.ocfs2', f'''\
        cat > "{n.state}/sb/{FREE}" <<EOF
Device  Stack  Cluster       F  UUID                              Label
{F.device_path(FREE)}  o2cb   {CLUSTER}  G  F0000000000000000000000000000001  {LABEL}
EOF
    ''')
    return n


def _run(node):
    call = T.mkfs_data(FREE, CLUSTER, LABEL, 8, SIZES[FREE])
    out = node.run_text(T.script('mkfs'), data=call.data, timeout=180)
    return out, T.parse(call, out.returncode, out.stdout, out.stderr)


def test_a_pv_made_while_the_lun_is_read_is_seen_before_mkfs(node):
    # someone runs pvcreate on the LUN while the step reads its first and last 16 MiB
    st, real = node.state, node.real
    stub(node.bin, 'dd', f'''\
        touch "{st}/pv-made"
        set --  $(printf '%s\\n' "$@" | sed -e 's/^\\(iflag\\|oflag\\)=direct,*/\\1=/' -e 's/,direct//' -e '/^[io]flag=$/d')
        exec "{real}/dd" "$@"
    ''')
    node.rec('pvs', f'[ -e "{st}/pv-made" ] && echo "  /dev/mapper/{FREE}"\necho "  /dev/sda3"\n')
    out, res = _run(node)
    assert res['status'] == 'refused' and res['formatted'] is False, out.stdout
    assert any(h.startswith('lvm-pv /dev/mapper/') for h in res['hits']), res['hits']
    assert node.called('mkfs.ocfs2') == []


def test_a_lun_whose_size_changes_during_the_checks_is_not_formatted(node):
    # the array grows the LUN while the step looks at it; the map keeps its name
    size = node.path(f'sys/block/{dm_of(1, FREE)}/size')
    node.rec('blkid', f'echo {SIZES[FREE] // 512 * 2} > "{size}"\nexit 2\n')
    out, res = _run(node)
    assert res['status'] == 'refused' and 'size of' in res['error'] and 'changed' in res['error'], out.stdout
    assert node.called('mkfs.ocfs2') == [] and res['formatted'] is False


def test_a_pv_list_longer_than_the_step_reads_refuses(node):
    # the LUN is a PV, listed after 120 KiB of others
    node.rec('pvs', f'''\
        i=0
        while [ $i -lt 5000 ]; do echo "  /dev/mapper/vgfill-lv$i"; i=$((i + 1)); done
        echo "  /dev/mapper/{FREE}"
    ''')
    out, res = _run(node)
    assert res['status'] == 'refused' and 'pvs listed more than this step reads' in res['error'], out.stdout
    assert node.called('mkfs.ocfs2') == [] and res['formatted'] is False


def test_a_free_lun_still_gets_formatted(node):
    out, res = _run(node)
    assert res['ok'] and res['formatted'] is True and res['hits'] == [], (res, out.stdout)
    assert len(node.called('mkfs.ocfs2')) == 1
