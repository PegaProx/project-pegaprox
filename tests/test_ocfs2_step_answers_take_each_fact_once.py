"""The answers of the superblock and verify steps (ocfs2_steps.parse) hold each fact once:

  * superblock: one line each for where the LUN is mounted, its geometry, its features and
    its clusters,
    "unknown <fact>" standing only for its own fact; a fact told twice or not at all is no
    whole answer
  * verify: the heartbeat is "hb unknown" alone or all four of its facts; none of it, both
    at once or a fact twice is a failure and never raises; a file, configfs or o2cb line
    twice neither reads as the last one

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, DATA

U = 'F0000000000000000000000000000001'
SHA = 'a' * 64
SB = ['dev dm-7 107374182400', f'sb o2cb {CLUSTER} G {U} ocfsdata']
HB = ['hb livenodes 1 2 3', 'hb live_regions 0 1 2', 'hb quorum_regions 0 1 2', 'hb failed_regions ']
STATE = [f'file cluster.conf {SHA}', f'file o2cb {SHA}', f'configfs {SHA}', 'o2cb active', 'bundle -',
         'mounts 1', 'net 2 3']


def answer(step, lines):
    return '\n'.join([f'~~pp-ocfs2-step {step} 1'] + lines + [f'~~end pp-ocfs2-step {step} ok']) + '\n'


@pytest.mark.parametrize('facts', [
    ['mountedon -', 'geometry 4096 1048576 8', 'features refcount unwritten', 'clusters 102400'],
    ['unknown mountedon', 'unknown geometry', 'unknown features', 'unknown clusters'],
    ['mountedon node1,node2', 'unknown geometry', 'unknown features', 'clusters 102400'],
])
def test_a_superblock_answer_with_each_fact_once_is_whole(facts):
    res = T.parse(T.superblock(DATA), 0, answer('superblock', SB + facts))
    assert res['ok'], res


@pytest.mark.parametrize('facts', [
    ['unknown geometry', 'unknown geometry', 'unknown geometry'],
    ['mountedon node9', 'mountedon -', 'geometry 4096 1048576 8'],
    ['mountedon -', 'geometry 4096 1048576 8', 'clusters 1', 'clusters 2'],
    ['mountedon -', 'unknown mountedon', 'geometry 4096 1048576 8', 'clusters 102400'],
    ['geometry 4096 1048576 8', 'mountedon -', 'clusters 102400'],
    ['mountedon -', 'geometry 4096 1048576 8'],
    ['mountedon -', 'geometry 4096 1048576 8', 'clusters 102400'],
    ['mountedon -', 'geometry 4096 1048576 8', 'features unwritten', 'unknown features', 'clusters 102400'],
])
def test_a_superblock_answer_with_a_fact_twice_or_missing_is_no_answer(facts):
    res = T.parse(T.superblock(DATA), 0, answer('superblock', SB + facts))
    assert res['ok'] is False and res['error'], res


def test_verify_with_hb_unknown_alone_is_whole_and_says_nothing_of_the_heartbeat():
    res = T.parse(T.verify(CLUSTER), 0, answer('verify', STATE + ['hb unknown']))
    assert res['ok'] and res['heartbeat'] is None, res
    res = T.parse(T.verify(CLUSTER), 0, answer('verify', STATE + HB + [f'hbregion {U} 1 2 3']))
    assert res['ok'] and res['heartbeat']['livenodes'] == [1, 2, 3], res


@pytest.mark.parametrize('lines', [
    STATE,
    STATE + ['hb unknown'] + HB,
    STATE + HB + ['hb unknown'],
    STATE + ['hb unknown', f'hbregion {U} 1 2 3'],
    STATE + ['hb unknown', 'hb unknown'],
    STATE + HB + ['hb livenodes 1'],
    STATE + HB + [f'hbregion {U} 1 2 3', f'hbregion {U} 1'],
    STATE + [f'file cluster.conf {"b" * 64}'] + HB,
    STATE + ['configfs offline'] + HB,
    STATE + ['o2cb inactive'] + HB,
])
def test_verify_with_a_heartbeat_told_twice_both_ways_or_not_at_all_is_a_failure(lines):
    res = T.parse(T.verify(CLUSTER), 0, answer('verify', lines))
    assert res['ok'] is False and res['error'], res
