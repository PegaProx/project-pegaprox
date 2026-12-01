"""How PegaProx reads the answer of an OCFS2 step (ocfs2_steps.parse), for every step:

  * only a whole answer is success: the header (after any login banner), lines the step
    prints, the end line, and an exit code that agrees with it
  * cut short, no end line, a line the step does not print, an end line in the middle,
    the deadline, a broken login, an exit code that contradicts the end line: a failure
    with the reason, never "done" and never "nothing there"
  * a mkfs that may have run is never reported as not formatted
  * the documents the builders write are exactly what the scripts read

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import CLUSTER, DATA, FREE, HB, FakeShell

U = 'F0000000000000000000000000000001'
SHA = 'a' * 64

CALLS = {
    'mkfs': T.mkfs_data(FREE, CLUSTER, 'ocfsnew', 8, 107374182400),
    'superblock': T.superblock(DATA),
    'region': T.regions(CLUSTER, HB[:2]),
    'units': T.units(['daemon-reload', 'start:o2cb.service']),
    'mount': T.mount('ocfsdata'),
    'probe': T.probe('ocfsdata'),
    'verify': T.verify(CLUSTER),
    'apt': T.apt('hold', ['ocfs2-tools']),
}
GOOD = {
    'mkfs': ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 0', f'sb o2cb {CLUSTER} G {U} ocfsnew'],
    'superblock': ['dev dm-7 107374182400', f'sb o2cb {CLUSTER} G {U} ocfsdata', 'mountedon node1,node2',
                   'geometry 4096 1048576 8', 'features refcount unwritten', 'clusters 102400'],
    'region': [f'region {HB[0]} A0000000000000000000000000000001 present',
               f'region {HB[1]} A0000000000000000000000000000002 added', 'mode global', f'conf {SHA}'],
    'units': ['done daemon-reload reloaded', 'done start:o2cb.service active'],
    'mount': ['mounted ocfsdata'],
    'probe': ['odirect ok', 'uring eio'],
    'verify': [f'file cluster.conf {SHA}', f'file o2cb {SHA}', f'configfs {SHA}', 'o2cb active',
               'hb livenodes 1 2 3', 'hb live_regions 0 1 2', 'hb quorum_regions 0 1 2', 'hb failed_regions ',
               f'hbregion {U} 1 2 3', 'bundle -', 'mounts 1', 'net 2 3'],
    'apt': ['held ocfs2-tools'],
}


def answer(step, lines, end='ok', banner=''):
    return banner + '\n'.join([f'~~pp-ocfs2-step {step} 1'] + lines + [f'~~end pp-ocfs2-step {step} {end}']) + '\n'


@pytest.mark.parametrize('step', T.STEPS)
def test_a_whole_answer_is_success_also_behind_a_login_banner(step):
    res = T.parse(CALLS[step], 0, answer(step, GOOD[step], banner='Welcome!\n~~end pp-ocfs2-step x ok\n'))
    assert res['ok'] and res['error'] is None and res['step'] == step, res


@pytest.mark.parametrize('step', T.STEPS)
@pytest.mark.parametrize('how', ['no end', 'cut', 'garbage', 'end inside', 'no header', 'deadline', 'login broke',
                                 'rc says failed', 'end of another step', 'empty', 'no exit status'])
def test_anything_short_of_the_whole_answer_is_a_failure(step, how):
    lines, rc, out = list(GOOD[step]), 0, None
    if how == 'no end':
        out = answer(step, lines).rsplit('~~end', 1)[0]
    elif how == 'cut':
        out = answer(step, lines)[:-12]
    elif how == 'garbage':
        lines.insert(1, 'Segmentation fault')
    elif how == 'end inside':
        lines.insert(1, f'~~end pp-ocfs2-step {step} ok')
    elif how == 'no header':
        out = answer(step, lines).split('\n', 1)[1]
    elif how == 'deadline':
        rc = 124
    elif how == 'login broke':
        rc = 255
    elif how == 'rc says failed':
        rc = 1
    elif how == 'end of another step':
        out = answer(step, lines).replace(f'~~end pp-ocfs2-step {step} ok', '~~end pp-ocfs2-step probe ok')
        if step == 'probe':
            out = out.replace('~~end pp-ocfs2-step probe ok', '~~end pp-ocfs2-step mkfs ok')
    elif how == 'empty':
        out = ''
    elif how == 'no exit status':
        rc = None
    res = T.parse(CALLS[step], rc, answer(step, lines) if out is None else out, 'stderr text')
    assert res['ok'] is False and res['error'], (how, res)
    if step == 'mkfs':
        assert res['formatted'] is None


@pytest.mark.parametrize('step, lines', [
    ('mkfs', ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 0']),
    ('mkfs', ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 0', f'sb o2cb ppzzzzzzzzzz G {U} ocfsnew']),
    ('mkfs', ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 0', f'sb o2cb {CLUSTER} - {U} ocfsnew']),
    ('mkfs', ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 0', f'sb o2cb {CLUSTER} G {U} other']),
    ('mkfs', ['dev dm-9 1073741824', 'mkfs start', 'mkfs rc 0', f'sb o2cb {CLUSTER} G {U} ocfsnew']),
    ('superblock', ['dev dm-7 107374182400', f'sb o2cb {CLUSTER} G {U} ocfsdata']),
    ('region', [f'region {HB[0]} A0000000000000000000000000000001 present', 'mode global', f'conf {SHA}']),
    ('region', [f'region {HB[1]} A0000000000000000000000000000002 added',
                f'region {HB[0]} A0000000000000000000000000000001 present', 'mode global', f'conf {SHA}']),
    ('mount', []),
    ('mount', ['unmounted ocfsdata']),
    ('verify', [f'file cluster.conf {SHA}', 'o2cb active', f'configfs {SHA}']),
    ('apt', []),
])
def test_an_answer_that_ends_ok_but_lacks_a_part_is_a_failure(step, lines):
    res = T.parse(CALLS[step], 0, answer(step, lines))
    assert res['ok'] is False and res['error'], res


@pytest.mark.parametrize('step, lines', [
    ('mkfs', ['dev dm-9 107374182400', f'sb o2cb {CLUSTER} G {U} ocfsnew']),
    ('mkfs', ['dev dm-9 107374182400', 'hit holder dm-3', 'mkfs start', 'mkfs rc 0',
              f'sb o2cb {CLUSTER} G {U} ocfsnew']),
    ('mkfs', ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 1', f'sb o2cb {CLUSTER} G {U} ocfsnew']),
    ('units', ['done daemon-reload reloaded']),
    ('units', ['done start:o2cb.service active', 'done daemon-reload reloaded']),
    ('mount', ['mounted other']),
    ('probe', ['odirect ok']),
    ('probe', ['odirect failed', 'uring ok']),
    ('verify', [f'file cluster.conf {SHA}', f'file o2cb {SHA}', f'configfs {SHA}', 'o2cb active',
                'hb livenodes 1 2 3']),
])
def test_an_answer_that_does_not_add_up_is_a_failure(step, lines):
    res = T.parse(CALLS[step], 0, answer(step, lines))
    assert res['ok'] is False and 'does not add up' in res['error'], res


def test_a_refused_mkfs_did_not_format_and_a_failed_one_may_have():
    call = CALLS['mkfs']
    res = T.parse(call, 3, answer('mkfs', ['dev dm-9 107374182400', 'hit lvm-pv /dev/mapper/x',
                                           'refused the LUN is in use'], end='refused'))
    assert res['formatted'] is False and res['hits'] == ['lvm-pv /dev/mapper/x'] and res['error'] == 'the LUN is in use'
    res = T.parse(call, 1, answer('mkfs', ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 1',
                                           'log Trylock failed', 'failed mkfs.ocfs2 ended with exit 1'], end='failed'))
    assert res['formatted'] is None and res['started'] and res['log'] == ['Trylock failed']
    # a refusal after mkfs started is no answer anyone can trust
    res = T.parse(call, 3, answer('mkfs', ['dev dm-9 107374182400', 'mkfs start', 'refused late'], end='refused'))
    assert res['ok'] is False and res['formatted'] is None


def test_values_a_node_prints_stay_values():
    # a label that looks like the end line is a label, inside the sb line
    call = T.superblock(DATA)
    res = T.parse(call, 0, answer('superblock', ['dev dm-7 1073741824', f'sb o2cb {CLUSTER} G {U} ~~end x ok',
                                                 'mountedon -', 'unknown geometry', 'unknown features',
                                                 'unknown clusters']))
    assert res['ok'] and res['fs']['label'] == '~~end x ok' and res['mounted_on'] == [] and res['slots'] is None
    # a node name with a control character is no line the step prints
    res = T.parse(call, 0, answer('superblock', ['dev dm-7 1073741824', f'sb o2cb {CLUSTER} G {U} x',
                                                 'mountedon node1\x1b[2J', 'unknown geometry', 'unknown features',
                                                 'unknown clusters']))
    assert res['ok'] is False


def test_the_documents_are_what_the_scripts_read():
    assert CALLS['mkfs'].data == (f'pegaprox-ocfs2-step mkfs 1\nKIND=data\nWWID={FREE}\nCLUSTER={CLUSTER}\n'
                                  'LABEL=ocfsnew\nSIZE=107374182400\nSLOTS=8\nend\n')
    hb = T.mkfs_heartbeat(FREE, CLUSTER, 3, 1073741824)
    assert hb.data == (f'pegaprox-ocfs2-step mkfs 1\nKIND=heartbeat\nWWID={FREE}\nCLUSTER={CLUSTER}\n'
                       f'LABEL={CLUSTER}-hb3\nSIZE=1073741824\nend\n')
    assert hb.timeout == T.MKFS_TIMEOUT > T.MKFS_CHECK_BUDGET + T.MKFS_RUN
    assert CALLS['units'].data == 'pegaprox-ocfs2-step units 1\nACTIONS=daemon-reload,start:o2cb.service\nend\n'
    assert T.units([('enable-now', 'pegaprox-ocfs2@ocfsdata.service')]).values['actions'] == [
        'enable-now:pegaprox-ocfs2@ocfsdata.service']
    assert CALLS['region'].data == f'pegaprox-ocfs2-step region 1\nCLUSTER={CLUSTER}\nWWIDS={HB[0]},{HB[1]}\nend\n'
    assert T.unmount('ocfsdata').data == 'pegaprox-ocfs2-step mount 1\nACTION=unmount\nSTOREID=ocfsdata\nend\n'
    assert T.probe('ocfsdata', io_uring=False).data == 'pegaprox-ocfs2-step probe 1\nSTOREID=ocfsdata\nIO_URING=0\nend\n'
    assert T.apt('install', ['ocfs2-tools', 'sg3-utils']).data == (
        'pegaprox-ocfs2-step apt 1\nACTION=install\nPACKAGES=ocfs2-tools,sg3-utils\nend\n')
    for step in T.STEPS:
        assert T.script(step).count('__') == 0 and f'STEP={step}\n' in T.script(step)


@pytest.mark.parametrize('fn, args', [
    (T.superblock, ('../sda',)), (T.regions, (CLUSTER, [])), (T.regions, (CLUSTER, [HB[0], HB[0]])),
    (T.units, ([],)), (T.units, (['daemon-reload'] * 33,)), (T.mount, ('domain',)), (T.unmount, ('a b',)),
    (T.probe, ('x\ny',)), (T.verify, ('pp',)), (T.apt, ('remove', ['ocfs2-tools'])), (T.apt, ('install', [])),
    (T.apt, ('install', ['ocfs2-tools; reboot'])), (T.apt, ('hold', ['a', 'a'])),
])
def test_the_builders_refuse_what_a_step_would_refuse(fn, args):
    with pytest.raises(T.StepError):
        fn(*args)


def test_run_sends_the_fixed_script_with_the_document_and_its_deadline():
    call = CALLS['probe']
    shell = FakeShell((0, answer('probe', GOOD['probe']), ''))
    res = T.run(shell, call)
    assert res['ok'] and res['io_uring'] == 'eio'
    assert shell.calls == [{'script': T.script('probe'), 'data': call.data, 'timeout': call.timeout,
                            'limit': call.limit}]

    class Broken:
        def run(self, *a, **k):
            raise OSError('gone')
    res = T.run(Broken(), CALLS['mkfs'])
    assert res['ok'] is False and res['formatted'] is None
    with pytest.raises(T.StepError):
        T.run(shell, ('probe', 'x'))
