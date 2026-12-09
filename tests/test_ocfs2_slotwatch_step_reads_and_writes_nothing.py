"""The slotwatch step (core/ocfs2_steps.py) through a real bash: whether one o2cb number is alive
anywhere a member can see it, and it changes nothing on the node.

  * each look tells the number in the heartbeat of the node and of each region, and in o2net
    (unknown where the kernel has no connected_nodes)
  * with DISK=1, the slot of the number on every region LUN from debugfs.ocfs2 -R hb: its
    sequence and generation, empty for a slot never written, unread when debugfs fails,
    unsupported on a LUN with 4K blocks
  * the verdict: live (heartbeat or o2net), slot_active (a sequence that moves between
    looks), unknown (anything unread), quiet otherwise
  * debugfs.ocfs2 -R hb is the only command it runs, and the node's files stay as they were

MK Dec 2026
"""
import hashlib
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, HB, REGIONS
from _ocfs2_scripts import ScriptNode

PAIRS = list(zip(HB, REGIONS))


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    n.f('sys/kernel/debug/o2net/connected_nodes', '2 3\n')
    # the looks run at once: the pause between them is its own command
    n.rec('sleep')
    return n


def _row(number, seq, gen='0000000000000000', node=None):
    return f'\t{number:4d}: {number if node is None else node:4d} {seq} {gen} 8a2c1f3e      0\n'


def _run(node, number, disk=False, samples=2):
    call = T.slotwatch(CLUSTER, number, regions=PAIRS, samples=samples, every=2, disk=disk)
    out = node.run_text(T.script('slotwatch'), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _tree(node):
    h = hashlib.sha256()
    for base, _dirs, files in sorted(os.walk(node.root)):
        for f in sorted(files):
            p = os.path.join(base, f)
            if os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) < 4 * 1024 * 1024:
                with open(p, 'rb') as fh:
                    h.update(p.encode() + fh.read())
    return h.hexdigest()


def test_a_member_that_heartbeats_and_is_connected_is_live(node):
    res = _run(node, 3)
    assert res['ok'] and res['verdict'] == 'live' and res['live'] and res['net'], res
    assert res['samples'][0]['where'] == sorted(REGIONS) and node.called('sleep') == ['2']


def test_a_number_nobody_runs_is_quiet(node):
    res = _run(node, 4)
    assert res['ok'] and res['verdict'] == 'quiet' and not res['live'] and res['net'] is False, res


def test_a_node_in_one_region_only_is_still_live(node):
    node.f('sys/kernel/debug/o2hb/livenodes', '1 2 \n')
    for r in REGIONS[:2]:
        node.f(f'sys/kernel/debug/o2hb/{r}/livenodes', '1 2\n')
    node.f('sys/kernel/debug/o2net/connected_nodes', '2\n')
    res = _run(node, 3)
    assert res['ok'] and res['verdict'] == 'live' and res['samples'][1]['where'] == [REGIONS[2]], res


def test_without_connected_nodes_o2net_is_unknown_and_so_is_the_verdict(node):
    os.unlink(node.path('sys/kernel/debug/o2net/connected_nodes'))
    res = _run(node, 4)
    assert res['ok'] and res['verdict'] == 'unknown' and res['samples'][0]['net'] is None, res


def test_slots_that_move_stay_or_were_never_written(node):
    st = node.state
    os.makedirs(os.path.join(st, 'hb'), exist_ok=True)
    with open(os.path.join(st, 'hb', f'{HB[0]}.0'), 'w') as fh:
        fh.write(_row(1, '00000000000000a1') + _row(4, '00000000000001f0'))
    with open(os.path.join(st, 'hb', f'{HB[0]}.1'), 'w') as fh:
        fh.write(_row(1, '00000000000000a3') + _row(4, '00000000000001f2'))
    with open(os.path.join(st, 'hb', HB[1]), 'w') as fh:
        fh.write(_row(4, '00000000000000c0', '0000000000000000'))
    # the place of a row is the slot; slot 9 is no business of number 4 whatever it carries
    with open(os.path.join(st, 'hb', HB[2]), 'w') as fh:
        fh.write(_row(9, '00000000000003d0', node=4))
    res = _run(node, 4, disk=True)
    assert res['ok'] and res['slots'] == {REGIONS[0]: 'active', REGIONS[1]: 'quiet', REGIONS[2]: 'empty'}, res
    assert res['verdict'] == 'slot_active'
    calls = node.called('debugfs.ocfs2')
    assert len(calls) == 6 and all(c.startswith('-R hb /dev/disk/by-id/dm-uuid-mpath-') for c in calls)


def test_a_slot_that_cannot_be_read_or_has_4k_blocks(node):
    node.flag(f'hbfail-{HB[0]}')
    node.f(f"sys/block/{os.path.basename(os.readlink(node.path(f'dev/disk/by-id/dm-uuid-mpath-{HB[2]}')))}"
           f"/queue/logical_block_size", '4096\n')
    res = _run(node, 4, disk=True)
    assert res['ok'] and res['slots'] == {REGIONS[0]: 'unread', REGIONS[1]: 'empty', REGIONS[2]: 'unsupported'}, res
    assert res['verdict'] == 'unknown' and any('debugfs.ocfs2' in ln for ln in res['log'])


def test_it_reads_and_writes_nothing(node):
    before = _tree(node)
    _run(node, 3, disk=True, samples=3)
    _run(node, 4, disk=True)
    assert _tree(node) == before
    called = {f for f in os.listdir(node.calls)}
    assert called <= {'debugfs.ocfs2', 'sleep'}, called
    text = T.script('slotwatch')
    body = text[text.index('N=${DOC[NUMBER]}'):]
    assert ' > ' not in body and '>>' not in body and 'rm ' not in body


@pytest.mark.parametrize('lines', [
    ['live 1 0 -', 'net 1 0'],
    ['live 1 0 -', 'live 1 0 -', 'net 1 0', 'live 2 0 -', 'net 2 0'],
    ['net 1 0', 'live 1 0 -', 'live 2 0 -', 'net 2 0'],
    ['live 1 0 -', 'net 1 0', 'live 2 0 -', 'net 2 0', 'live 3 0 -', 'net 3 0'],
])
def test_an_answer_that_skips_repeats_or_reorders_a_look_is_no_answer(lines):
    call = T.slotwatch(CLUSTER, 4, samples=2, every=2)
    out = '\n'.join(['~~pp-ocfs2-step slotwatch 1'] + lines + ['~~end pp-ocfs2-step slotwatch ok']) + '\n'
    assert not T.parse(call, 0, out)['ok']


def test_the_call_keeps_to_the_step_budget():
    with pytest.raises(T.StepError):
        T.slotwatch(CLUSTER, 255)
    with pytest.raises(T.StepError):
        T.slotwatch(CLUSTER, 4, samples=6)
    with pytest.raises(T.StepError):
        T.slotwatch(CLUSTER, 4, disk=True)
    assert T.slotwatch(CLUSTER, 4, regions=PAIRS, samples=3, every=5, disk=True).timeout == 30 + 15 + 3 * 3 * 12
