"""Before any member of a domain learns a new node, the node has to reach TCP 7777 of every
member (the reach step, core/ocfs2_steps.py, and node-add in core/ocfs2_members.py); after
it starts o2cb its o2net has to connect to every member within 40 s, well below o2net's idle
timeout, or the job stops o2cb there before o2quo fences a side.

  * the step tries every member address, tries the failing ones again for WAIT seconds (the
    firewall applies a new rule within 10 s), names what each one answered and fails unless
    all of them connect; an address goes to bash as an argument, never into the command text
  * a member that cannot be reached stops the job before the note and before any member
    file is written

MK Dec 2026
"""
import os

import pytest

import _ocfs2_fake_members as M
from pegaprox.core import ocfs2_steps as T
from _ocfs2_scripts import ScriptNode

ADDRS = ['192.0.2.11', '192.0.2.12', '192.0.2.13']


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    st = n.state
    # the connect through timeout: refused for an address in state/refuse, a hang for one
    # in state/hang; state/flaky refuses the first try only
    n.rec('timeout', f'''\
        for a; do ip=$a; done
        if [ -e "{st}/flaky-$ip" ]; then rm -f "{st}/flaky-$ip"; echo "bash: connect: Connection refused" >&2; exit 1; fi
        [ ! -e "{st}/refuse-$ip" ] || {{ echo "bash: connect: Connection refused" >&2; exit 1; }}
        [ ! -e "{st}/hang-$ip" ] || exit 124
        exit 0
    ''')
    n.rec('sleep')
    return n


def _run(node, wait=0):
    call = T.reach(ADDRS, wait=wait)
    out = node.run_text(T.script('reach'), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def test_every_member_reached_is_ok(node):
    res = _run(node)
    assert res['ok'] and res['reach'] == {a: 'ok' for a in ADDRS}, res
    calls = node.called('timeout')
    assert calls == [f'5 bash -c exec 3<>"/dev/tcp/$1/7777" _ {a}' for a in ADDRS]


def test_a_member_that_refuses_or_hangs_fails_the_step_and_is_named(node):
    node.flag('refuse-192.0.2.12')
    node.flag('hang-192.0.2.13')
    res = _run(node)
    assert not res['ok'] and res['reach'] == {ADDRS[0]: 'ok', ADDRS[1]: 'refused', ADDRS[2]: 'timeout'}, res
    assert res['status'] == 'failed' and 'cannot be reached' in res['error']
    assert any('192.0.2.12: bash: connect: Connection refused' in ln for ln in res['log'])


def test_a_member_is_tried_again_while_the_firewall_catches_up(node):
    node.flag('flaky-192.0.2.12')
    res = _run(node, wait=20)
    assert res['ok'], res
    assert [c.rsplit(' ', 1)[1] for c in node.called('timeout')] == ADDRS + ['192.0.2.12']
    assert node.called('sleep') == ['2']


def test_the_call_takes_addresses_only():
    for addrs in (['192.0.2.11;reboot'], [], ['192.0.2.11', '192.0.2.11'], ['::1']):
        with pytest.raises(T.StepError):
            T.reach(addrs)
    assert T.reach(ADDRS, wait=45).timeout == 45 + 5 * 3 + 32


@pytest.fixture
def e(db, monkeypatch):
    return M.env(monkeypatch)


def test_a_member_out_of_reach_stops_the_add_before_the_note_and_any_member(e):
    e.c.reach_fail['192.0.2.13'] = 'refused'
    row = M.run(e, 'node-add', {'node': 'node4', 'packages': False})
    assert row['state'] == 'failed' and '192.0.2.13 refused' in row['error'], row
    assert not M.calls_of(e, 'member')
    assert not [c for c in e.c.calls if c[1] == 'install' and c[0] != 'node4']
    assert 'intent' not in [s['step'] for s in row['steps']]
    assert M.domain()['pending'] is None
    doc = M.calls_of(e, 'reach')[0][1]
    assert doc['ADDRS'] == ','.join(ADDRS) and doc['WAIT'] == '45'
