"""An OCFS2 probe answer counts only when it is whole: the header, every section closed with
its exit code, the end line last. Anything less is unknown - never a healthy node and never
an empty "nothing found".

The frame also keeps a node from faking its shape: every line a command printed carries a
'|' in front, so a mountpoint or a label cannot start a section or end the answer, and a
banner a login prints before the script runs is skipped.

MK Nov 2026
"""
import pytest

from pegaprox.core import ocfs2_probe as P
from _ocfs2_node import FakeShell, bodies, frame, probe


def _parse(text, full=True):
    return P.parse_probe(text, full=full, node='node1')


def test_a_whole_answer_reads_every_section():
    res = probe(1)
    assert res['readable'] is True and res['error'] is None
    assert [s for s in P.FULL_SECTIONS if res[s]['state'] != 'ok'] == []


@pytest.mark.parametrize('cut', ['sentinel', 'half', 'header_only', 'empty', 'truncated'])
def test_an_answer_that_did_not_come_to_its_end_is_unreadable(cut):
    whole = frame(bodies(1))
    text = {'sentinel': whole.replace(P.SENTINEL, ''),
            'half': whole[:len(whole) // 2],
            'header_only': P.HEADER + '\n',
            'empty': '',
            # what read_capped appends when the answer ran over its limit
            'truncated': whole[:-200] + '\n[... output truncated at 8000000 of 9000000+ bytes ...]'}[cut]
    res = _parse(text)
    assert res['readable'] is False
    for name in P.FULL_SECTIONS:
        assert res[name]['state'] == 'unknown', name
    assert res['mounts']['mounts'] == [] and res['multipath']['devices'] == []


def test_anything_after_the_end_line_makes_it_unreadable():
    res = _parse(frame(bodies(1)) + 'one more line\n')
    assert res['readable'] is False


def test_a_banner_before_the_script_is_skipped_and_cannot_forge_a_section():
    forged = '\n'.join([P.HEADER, '~~s mounts', '|mounts 0', '~~e mounts 0', P.SENTINEL])
    res = _parse(frame(bodies(1), banner='Welcome to node1\n' + forged))
    assert res['readable'] is True
    assert [m['target'] for m in res['mounts']['mounts']] == ['/mnt/pve/ocfsdata']


def test_a_line_outside_the_frame_makes_the_answer_unreadable():
    text = frame(bodies(1)).replace('~~s units\n', 'stray line\n~~s units\n')
    assert _parse(text)['readable'] is False


def test_a_cut_section_is_unknown_and_the_rest_still_reads():
    b = bodies(1)
    text = frame(b).replace('|unit fstrim.timer enabled active\n', '|unit fstrim.timer enabled active\n~~cut\n')
    res = _parse(text)
    assert res['readable'] is True
    assert res['units']['state'] == 'unknown' and 'cut short' in res['units']['error']
    assert res['mounts']['state'] == 'ok'


@pytest.mark.parametrize('rc,state', [(124, 'unknown'), (137, 'unknown'), (1, 'unknown'), (69, 'absent')])
def test_the_exit_code_of_a_section_decides_what_it_is(rc, state):
    res = _parse(frame(bodies(1), rc={'iscsi': rc}))
    assert res['iscsi']['state'] == state
    assert res['iscsi']['sessions'] == []


def test_a_missing_section_is_unknown_not_empty():
    res = _parse(frame(bodies(1), drop=('mounts', 'o2hb')))
    assert res['readable'] is True
    assert res['mounts']['state'] == 'unknown' and res['mounts']['mounts'] == []
    assert res['o2hb']['state'] == 'unknown' and res['o2hb']['failed_regions'] is None


@pytest.mark.parametrize('name', P.FULL_SECTIONS)
def test_any_section_left_out_is_unknown_whatever_its_parser_takes_for_empty(name):
    res = _parse(frame(bodies(1), drop=(name,)))
    assert res['readable'] is True and res[name]['state'] == 'unknown', res[name]


def test_a_section_without_its_end_line_is_cut():
    text = frame(bodies(1)).replace('~~e configfs 0\n', '')
    res = _parse(text)
    assert res['configfs']['state'] == 'unknown'
    assert res['o2hb']['state'] == 'ok'


def test_the_same_section_twice_is_no_answer_for_it():
    b = bodies(1)
    order = list(P.FULL_SECTIONS) + ['mounts']
    res = _parse(frame(b, order=order))
    assert res['mounts']['state'] == 'unknown'


def test_an_unknown_extra_section_is_left_out():
    b = bodies(1)
    b['from_a_newer_script'] = ['anything 1']
    res = _parse(frame(b, order=list(P.FULL_SECTIONS) + ['from_a_newer_script']))
    assert res['readable'] is True and 'from_a_newer_script' not in res


def test_an_end_line_that_names_another_section_is_unreadable():
    text = frame(bodies(1)).replace('~~e host 0', '~~e packages 0')
    assert _parse(text)['readable'] is False


def test_a_section_name_that_cannot_be_one_is_unreadable():
    text = frame(bodies(1)).replace('~~s host', '~~s Host; reboot')
    assert _parse(text)['readable'] is False


def test_a_health_answer_does_not_claim_the_full_sections():
    res = probe(1, full=False)
    assert res['readable'] is True and 'signatures' not in res


# --- running it ---------------------------------------------------------------------------

def test_run_probe_sends_the_fixed_script_with_its_deadline_and_cap():
    shell = FakeShell((0, frame(bodies(1), full=False), ''))
    res = P.run_probe(shell)
    assert res['readable'] is True
    call = shell.calls[0]
    assert call['script'] == P.HEALTH_SCRIPT and call['data'] is None
    assert call['timeout'] == P.HEALTH_TIMEOUT and call['limit'] == P.HEALTH_OUT_MAX
    full = FakeShell((0, frame(bodies(1)), ''))
    P.run_probe(full, full=True)
    assert full.calls[0]['script'] == P.FULL_SCRIPT and full.calls[0]['limit'] == P.FULL_OUT_MAX


@pytest.mark.parametrize('answer,why', [
    ((124, '', 'no answer within 90 s'), 'did not finish'),
    ((255, '', 'ConnectionError'), 'exit code 255'),
    ((1, '', 'sudo: a password is required'), 'sudo'),
])
def test_a_probe_that_failed_is_unreadable_with_the_reason(answer, why):
    res = P.run_probe(FakeShell(answer))
    assert res['readable'] is False and why in res['error']
    assert res['mounts']['state'] == 'unknown'


def test_a_whole_answer_with_a_failing_exit_code_is_still_unreadable():
    res = P.run_probe(FakeShell((1, frame(bodies(1), full=False), '')))
    assert res['readable'] is False


def test_probe_node_closes_the_login_and_reports_a_failed_one():
    from pegaprox.core import nodejobs
    shells = []

    def opener(mgr, node):
        s = FakeShell((0, frame(bodies(1), full=False), ''), node=node)
        shells.append(s)
        return s
    res = P.probe_node(None, 'node1', opener=opener)
    assert res['readable'] is True and res['node'] == 'node1' and shells[0].closed

    def refuse(mgr, node):
        raise nodejobs.NodeError(f'node {node}: PegaProx cannot log in over SSH (auth)')
    res = P.probe_node(None, 'node2', opener=refuse)
    assert res['readable'] is False and 'cannot log in' in res['error'] and res['node'] == 'node2'


def test_the_caps_of_the_sections_fit_into_the_answer_limit():
    # a cut answer loses its end line: the whole answer must never be the limit that bites
    for sections, limit in ((P._HEALTH_SECTIONS, P.HEALTH_OUT_MAX),
                            (P._HEALTH_SECTIONS + P._FULL_SECTIONS, P.FULL_OUT_MAX)):
        framing = sum(len(f'~~s {n}\n~~e {n} 137\n~~cut\n') for n, *_ in sections) + 200
        assert sum(c for _n, _s, c, _f in sections) + framing < limit
    # and one probe of a domain fits the background run's five minutes in one fan-out wave
    assert P.domain_deadline(8) <= 300


def test_probe_nodes_gives_every_node_a_result_also_the_silent_one(monkeypatch):
    import gevent

    def opener(mgr, node):
        if node == 'node3':
            gevent.sleep(3)             # past the deadline below
        return FakeShell((0, frame(bodies(int(node[-1])), full=False), ''), node=node)
    monkeypatch.setattr(P, 'domain_deadline', lambda count, full=False: 1)
    got = P.probe_nodes(None, ['node3', 'node1', 'node2', 'node1'], opener=opener)
    assert sorted(got) == ['node1', 'node2', 'node3']
    assert got['node1']['readable'] and got['node2']['readable']
    assert got['node3']['readable'] is False and 'no answer within 1 s' in got['node3']['error']
    assert P.probe_nodes(None, []) == {}
