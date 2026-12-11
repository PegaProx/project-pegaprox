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
from _ocfs2_node import CLUSTER, DATA, FREE, HB, PORTALS, TARGET, FakeShell

U = 'F0000000000000000000000000000001'
SHA = 'a' * 64
REG = 'A0000000000000000000000000000001'
PAIR = [{'node': 'node1', 'number': 1, 'ip': '192.0.2.11'}, {'node': 'node2', 'number': 2, 'ip': '192.0.2.12'}]
TGT = f'{TARGET}@{PORTALS[0]}:3260'

CALLS = {
    'mkfs': T.mkfs_data(FREE, CLUSTER, 'ocfsnew', 8, 107374182400),
    'superblock': T.superblock(DATA),
    'region': T.region_add(CLUSTER, HB[:2], online=False, mode_global=True),
    'units': T.units(['daemon-reload', 'start:o2cb.service']),
    'mount': T.mount('ocfsdata'),
    'probe': T.probe('ocfsdata'),
    'verify': T.verify(CLUSTER),
    'apt': T.apt('hold', ['ocfs2-tools']),
    'member': T.member(CLUSTER, mode='register', conf_sha='c' * 64, o2cb_sha='d' * 64, before_sha='b' * 64,
                       after_sha=SHA, threshold=61, regions=[(HB[0], REG)], nodes=PAIR, gone=3),
    'slotwatch': T.slotwatch(CLUSTER, 3, regions=[(HB[0], REG)], samples=2, every=2, disk=True),
    'san-setup': T.san_setup('read', targets=[TGT], wwids=[DATA], paths={DATA: 2}),
    'reach': T.reach(['192.0.2.11', '192.0.2.12'], wait=10),
    'grow': T.grow_measure(DATA, 'ocfsdata', U),
    'clone': T.clone_copy(100, 101, 'ocfsdata', U, 'c' * 40, 'node1', 'd' * 40,
                          [('base-100-disk-0.qcow2', 'vm-101-disk-0.qcow2')], '0123456789abcdef'),
    'locks': T.locks('waiters', 'ocfsdata', DATA, 'D0000000000000000000000000000001'),
    'fsck': T.fsck('status', 'ocfsdata', offline_id='0123456789abcdef'),
    'slots': T.slots_set('ocfsdata', DATA, U, CLUSTER, 12),
    'subdisk': T.subdisk('ocfsdata', DATA, 101, 'vm-101-disk-1.qcow2', 34359738368, 'off', '0123456789abcdef'),
    'kernel': T.kernel_pin('7.0.14-26-pve', '7.0.6-2-pve'),
    'kq': T.kq('write', 'ocfsdata', '0123456789abcdef', name='node-file'),
    'vmguard': T.vmguard('ocfsdata', {100: None, 101: 'ocfsold'}),
}
GOOD = {
    'mkfs': ['dev dm-9 107374182400', 'mkfs start', 'mkfs rc 0', f'sb o2cb {CLUSTER} G {U} ocfsnew'],
    'superblock': ['dev dm-7 107374182400', f'sb o2cb {CLUSTER} G {U} ocfsdata', 'mountedon node1,node2',
                   'geometry 4096 1048576 8', 'features refcount unwritten', 'clusters 102400'],
    'region': [f'region {HB[0]} A0000000000000000000000000000001 present',
               f'region {HB[1]} A0000000000000000000000000000002 added', 'mode global', 'online skipped',
               'confregion A0000000000000000000000000000001', 'confregion A0000000000000000000000000000002',
               f'conf {SHA}'],
    'units': ['done daemon-reload reloaded', 'done start:o2cb.service active'],
    'mount': ['mounted ocfsdata'],
    'probe': ['odirect ok', 'uring eio'],
    'verify': [f'file cluster.conf {SHA}', f'file o2cb {SHA}', f'configfs {SHA}', 'o2cb active',
               'hb livenodes 1 2 3', 'hb live_regions 0 1 2', 'hb quorum_regions 0 1 2', 'hb failed_regions ',
               f'hbregion {U} 1 2 3', 'bundle -', 'mounts 1', 'net 2 3'],
    'apt': ['held ocfs2-tools'],
    'member': [f'region {REG} dm-9 running', 'gone 3 absent', 'pre regions 3 quorum 3', 'apply rc 0', f'configfs {SHA}',
               'post regions 3 quorum 3'],
    'slotwatch': ['live 1 0 -', 'net 1 0', f'slot 1 {REG} 00000000000000a1 2e8e4d9b0a1b2c3d', 'live 2 0 -',
                  'net 2 0', f'slot 2 {REG} 00000000000000a1 2e8e4d9b0a1b2c3d'],
    'san-setup': ['initiator iqn.2005-10.org.example:node4', f'record {TGT} present auth none startup manual rt 5',
                  f'session {TGT} 1', f'wwid {DATA} listed', f'map {DATA} dm-7 2 2 107374182400', f'mpconf {SHA}'],
    'reach': ['reach 192.0.2.11 ok', 'reach 192.0.2.12 ok'],
    'grow': ['clock 1764590000', 'map mpatha dm-7 161061273600', 'path sdb active ready 161061273600',
             'path sdc active ready 161061273600', 'mount rw 253:7', f'fs {U}', 'recovery none',
             'df 107374182400 53687091200', 'tunefsproc none', 'kmsg 0', 'kernel 7.0.14-26-pve'],
    'clone': ['cloned vm-101-disk-0.qcow2 34359738368 1310727'],
    'locks': ['stats 1', 'count 1520 1 1 0 0', 'waiter M0000000000000000001a2b00000000 12500000 3 5',
              'path M0000000000000000001a2b00000000 /images/101/vm-101-disk-0.qcow2',
              'owner M0000000000000000001a2b00000000 2', 'queue M0000000000000000001a2b00000000 Granted 3 EX'],
    'fsck': ['unit inactive', 'result FORMAT=1', 'result STATE=done', 'result OFFLINE_ID=0123456789abcdef',
             'result RC=0'],
    'slots': ['before 8', 'tunefs start', 'tunefs rc 0', 'slots 12'],
    'subdisk': ['made vm-101-disk-1.qcow2 34359738368 1310727'],
    'kernel': ['before -', 'pinned 7.0.14-26-pve', 'nextboot 7.0.6-2-pve', 'esp 0', 'boots 7.0.6-2-pve', 'done'],
    'kq': [f'sum {SHA}'],
    'vmguard': ['snippet ocfsdata', 'vm 100 set', 'vm 101 other local:snippets/mine.pl'],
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
    ('region', [f'region {HB[0]} A0000000000000000000000000000001 present', 'mode global', 'online skipped',
                f'conf {SHA}']),
    ('region', [f'region {HB[1]} A0000000000000000000000000000002 added',
                f'region {HB[0]} A0000000000000000000000000000001 present', 'mode global', 'online skipped',
                f'conf {SHA}']),
    ('region', [f'region {HB[0]} A0000000000000000000000000000001 present',
                f'region {HB[1]} A0000000000000000000000000000002 added', 'mode global', f'conf {SHA}']),
    ('mount', []),
    ('mount', ['unmounted ocfsdata']),
    ('verify', [f'file cluster.conf {SHA}', 'o2cb active', f'configfs {SHA}']),
    ('apt', []),
    ('grow', ['clock 1764590000', 'map mpatha dm-7 161061273600', 'mount rw 253:7', f'fs {U}', 'recovery none',
              'df 107374182400 53687091200', 'tunefsproc none', 'kmsg 0', 'kernel 7.0.14-26-pve']),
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
    assert CALLS['region'].data == (f'pegaprox-ocfs2-step region 1\nCLUSTER={CLUSTER}\nACTION=add\n'
                                    f'WWIDS={HB[0]},{HB[1]}\nONLINE=0\nMODE_GLOBAL=1\nend\n')
    assert T.unmount('ocfsdata').data == 'pegaprox-ocfs2-step mount 1\nACTION=unmount\nSTOREID=ocfsdata\nend\n'
    assert T.probe('ocfsdata', io_uring=False).data == 'pegaprox-ocfs2-step probe 1\nSTOREID=ocfsdata\nIO_URING=0\nend\n'
    assert T.apt('install', ['ocfs2-tools', 'sg3-utils']).data == (
        'pegaprox-ocfs2-step apt 1\nACTION=install\nPACKAGES=ocfs2-tools,sg3-utils\nend\n')
    for step in T.STEPS:
        assert T.script(step).count('__') == 0 and f'STEP={step}\n' in T.script(step)


@pytest.mark.parametrize('fn, args', [
    (T.superblock, ('../sda',)), (T.region_remove, (CLUSTER, [])), (T.region_remove, (CLUSTER, [U, U])),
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


def test_an_answer_cut_after_its_start_says_how_it_ended():
    # a cut answer is to be told from a step that stopped, so the error names its exit
    # code and its last line
    head = f'~~pp-ocfs2-step fsck {T.FORMAT}'
    assert T._frame('fsck', 0, f'{head}\nunit active\nresult STATE=runn', '')[3] == \
        'the step did not come to its end (exit code 0, last line: result STATE=runn)'
    assert T._frame('fsck', 1, f'{head}\n', '')[3] == \
        'the step did not come to its end (exit code 1, last line: nothing after its start)'
