"""The slot guard of pegaprox-ocfs2-san (packaging/ocfs2/ocfs2-san), through a real bash with a
stub debugfs.ocfs2. Proxmox VE hands out the id of a removed node again, and o2cb numbers
are the corosync ids: a node that comes back with a number another host runs with would
heartbeat into that host's slot. Before o2cb starts, while this node does not heartbeat:

  * the node finds its own number in cluster.conf; a node that is not in it stops there
  * its slot is read twice, 5 s apart, on up to three region LUNs: a sequence that moves
    is another host writing it, and o2cb does not start
  * a slot that stands still or was never written passes; another number's slot moving is
    that node's heartbeat
  * a LUN with blocks other than 512 bytes is not sampled (debugfs reads 512-byte slots),
    and a read that fails passes with a line in the journal: a tool fault never keeps a
    node from booting
  * on a node that heartbeats already nothing is sampled, its own slot moves with it

MK Dec 2026
"""
import os
import shutil

import pytest

from _ocfs2_node import CLUSTER, DATA, DATA_UUID, FREE, HB, NODES, REGIONS, dm_of
from _ocfs2_scripts import ScriptNode, domain_conf_v2
from pegaprox.core import ocfs2_files as F

NODE_ROWS = [{'node': n, 'number': num, 'ip': ip} for n, (ip, num) in NODES.items()]


def _row(slot, seq, node=None):
    return f'\t{slot:4d}: {node or slot:4d} {seq:016x} {0x5a17:016x} 1a2b3c4d\n'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    # booting: o2cb is not running yet, nothing of the cluster in configfs
    shutil.rmtree(n.path(f'sys/kernel/config/cluster/{CLUSTER}'))
    n.rec('sleep')
    os.makedirs(os.path.join(n.state, 'hb'))
    return n


def _slots(node, wwid, *samples):
    for k, rows in enumerate(samples):
        with open(os.path.join(node.state, 'hb', f'{wwid}.{k}'), 'w') as fh:
            fh.write(''.join(rows))


def _san(node):
    return node.run_file('ocfs2-san', wait=2)


def test_a_slot_of_its_own_number_that_moves_stops_o2cb(node):
    _slots(node, HB[1], [_row(1, 0x1000), _row(2, 0x2000)], [_row(1, 0x1003), _row(2, 0x2003)])
    out = _san(node)
    assert out.returncode == 1, out.stdout
    assert (f'o2cb node number 1 is heartbeating on {HB[1]} already: another host runs with this node\'s number'
            in out.stdout)
    # two reads of each LUN, the second after the gap
    assert node.called('sleep') == ['5']
    assert node.called('debugfs.ocfs2').count(f'-R hb /dev/disk/by-id/dm-uuid-mpath-{HB[1]}') == 2


def test_a_slot_that_starts_moving_between_the_reads_stops_it_as_well(node):
    _slots(node, HB[0], [_row(2, 0x20)], [_row(1, 0x1), _row(2, 0x21)])
    out = _san(node)
    assert out.returncode == 1 and f'o2cb node number 1 is heartbeating on {HB[0]}' in out.stdout


def test_a_still_slot_or_none_at_all_passes(node):
    # the node's own slot from before its last stop, and the other nodes heartbeating
    for w in HB:
        _slots(node, w, [_row(1, 0x77), _row(2, 0x500), _row(3, 0x900)],
               [_row(1, 0x77), _row(2, 0x502), _row(3, 0x902)])
    out = _san(node)
    assert out.returncode == 0 and 'all 3 region LUNs' in out.stdout, out.stdout
    assert len(node.called('debugfs.ocfs2')) == 6


def test_it_looks_at_three_region_luns_at_the_most(node):
    # five regions, the data LUN and a spare LUN among them: the budget stays the same
    wwids = HB + [DATA, FREE]
    uuids = REGIONS + [DATA_UUID, 'F' * 32]
    node.set_sb(FREE, 'o2cb', CLUSTER, 'G', 'F' * 32, f'{CLUSTER}-hb4')
    node.f('etc/pegaprox/ocfs2/domain.conf', domain_conf_v2(wwids, uuids, '0' * 64, '0' * 64))
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, NODE_ROWS, uuids))
    _slots(node, DATA, [_row(1, 0x10)], [_row(1, 0x11)])
    out = _san(node)
    assert out.returncode == 0, out.stdout
    read = sorted({c.rsplit('-', 1)[-1] for c in node.called('debugfs.ocfs2')})
    assert read == sorted(HB) and len(node.called('debugfs.ocfs2')) == 6


def test_a_lun_of_4k_blocks_is_not_sampled(node):
    for w in HB:
        node.f(f'sys/block/{dm_of(1, w)}/queue/logical_block_size', '4096\n')
    _slots(node, HB[0], [_row(1, 0x10)], [_row(1, 0x11)])
    out = _san(node)
    assert out.returncode == 0, out.stdout
    assert f'region LUN {HB[0]} has blocks of 4096 bytes, its slots are not sampled' in out.stdout
    assert node.called('debugfs.ocfs2') == [] and node.called('sleep') == []


@pytest.mark.parametrize('broken', ['fails', 'odd row'])
def test_a_read_that_fails_logs_and_passes(node, broken):
    if broken == 'fails':
        node.flag(f'hbfail-{HB[0]}')
    else:
        _slots(node, HB[0], ['\t   1:    1 not-a-sequence 0\n'], ['\t   1:    1 not-a-sequence 0\n'])
    _slots(node, HB[1], [_row(1, 0x10)], [_row(1, 0x10)])
    out = _san(node)
    assert out.returncode == 0, out.stdout
    why = 'exit 1' if broken == 'fails' else 'a row it does not know'
    assert f'debugfs.ocfs2 could not read the slots on {HB[0]} ({why}); not sampled' in out.stdout


def test_a_node_that_heartbeats_already_samples_nothing(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.rec('sleep')
    out = n.run_file('ocfs2-san', wait=2)
    assert out.returncode == 0 and f'this node heartbeats in {CLUSTER} already' in out.stdout, out.stdout
    assert n.called('debugfs.ocfs2') == [] and n.called('sleep') == []


def test_a_node_registered_without_a_heartbeat_running_is_sampled(node):
    # o2cb left the cluster registered after a failed start: no region thread runs here
    for r in REGIONS:
        for k in ('dev', 'pid'):
            node.f(f'sys/kernel/config/cluster/{CLUSTER}/heartbeat/{r}/{k}', '\n')
    _slots(node, HB[2], [_row(1, 0x10)], [_row(1, 0x12)])
    out = _san(node)
    assert out.returncode == 1 and f'heartbeating on {HB[2]}' in out.stdout


def test_a_node_that_is_not_in_cluster_conf_stops_before_any_login(node):
    rows = [r for r in NODE_ROWS if r['node'] != 'node1']
    node.f('etc/ocfs2/cluster.conf', F.cluster_conf(CLUSTER, rows, REGIONS))
    out = _san(node)
    assert out.returncode == 1 and f'this node is not in cluster.conf of {CLUSTER}' in out.stdout
    assert node.called('iscsiadm') == [] and node.called('debugfs.ocfs2') == []
