"""The node state PegaProx keeps on a node lives in /var/lib/pegaprox-ocfs2, which root alone can
change (pegaprox/core/ocfs2_steps.py, ocfs2_probe.py, ocfs2_bundle.py). On a node that also runs
the PegaProx package, /var/lib/pegaprox, where node bundles before 13 kept it, belongs to the
package's service user (0750), who could put a link where root writes or a file where root reads:

  * the notes of the steps (unit states, panic settings) go into the state directory whole,
    through the descriptor of the file mktemp made: a racer that swaps each new file of
    /var/lib/pegaprox for a link to a 0600 file outside the node finds nothing to swap, and in
    a state directory others can change the step refuses and the racer gets nowhere either
  * a note an older bundle left in /var/lib/pegaprox counts while root alone can change that
    directory and is set back from there; in a directory another user can change it is none,
    and a state directory like that stops the step with the reason
  * a teardown takes the state of both places along; the trim states below a /var/lib/pegaprox
    another user can change stay, as that user could swap their directory for a link
  * the probe reads fsck results and trim states from the state directory and else from the
    old place, never from a directory another user can change; the support bundle reads no
    file of such a directory, it names what is there

MK Dec 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_bundle as B, ocfs2_probe as P, ocfs2_steps as T
from _ocfs2_node import NodeRoot, dirs, package_layout
from _ocfs2_racer import Racer, untouched, victim
from _ocfs2_scripts import ScriptNode

STATE = 'var/lib/pegaprox-ocfs2'
OLD = 'var/lib/pegaprox'
UNITS = 'o2cb.service=enabled\nocfs2.service=masked\n'
PANIC = 'panic_on_oops=0\npanic=0\n'
DONE = 'FORMAT=1\nSTATE=done\nOFFLINE_ID=00112233aabbccdd\nMODE=check\nNODE=node2\nSTART=1\nEND=2\nRC=0\nREASON=\n'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path / 'node'))
    n.set_unit('o2cb.service', 'enabled', 'inactive')
    n.set_unit('ocfs2.service', 'masked', 'inactive')
    n.f('etc/sysctl.d/90-pegaprox-ocfs2.conf', 'kernel.panic_on_oops = 1\nkernel.panic = 30\n')
    n.f('proc/sys/kernel/panic_on_oops', '0\n')
    n.f('proc/sys/kernel/panic', '0\n')
    return n


def _run(node, *actions):
    call = T.units(list(actions))
    out = node.run_text(T.script('units'), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _unsafe(node, where, how):
    if how == 'package':
        package_layout(node)
    else:
        dirs(node.path(where))
        os.chmod(node.path(where), how)


# --- the notes of the steps -------------------------------------------------------------------

NOTES = {'units-keep': ('ocfs2-units-before', UNITS), 'sysctl': ('ocfs2-sysctl-before', PANIC)}


@pytest.mark.parametrize('action', sorted(NOTES))
def test_on_a_node_with_the_package_a_racer_in_its_directory_gets_nowhere(node, tmp_path, action):
    name, text = NOTES[action]
    old = package_layout(node)
    v = victim(tmp_path / 'victim')
    runs, notes = [], []
    with Racer(old, v) as racer:
        for _ in range(5):
            runs.append(_run(node, action))
            notes.append(node.read(f'{STATE}/{name}') if os.path.exists(node.path(f'{STATE}/{name}')) else None)
            # the next round writes it again
            for d in (STATE, OLD):
                if os.path.lexists(node.path(f'{d}/{name}')):
                    os.unlink(node.path(f'{d}/{name}'))
    assert untouched(v), 'root wrote through the link the service user put in its directory'
    assert racer.swapped == [] and os.listdir(old) == []
    assert all(r['ok'] for r in runs) and notes == [text] * 5, (runs, notes)
    assert oct(os.stat(node.path(STATE)).st_mode & 0o777) == '0o755'


@pytest.mark.parametrize('action', sorted(NOTES))
def test_a_state_directory_another_user_can_change_takes_no_note(node, tmp_path, action):
    d = node.path(STATE)
    _unsafe(node, STATE, 0o777)
    v = victim(tmp_path / 'victim')
    with Racer(d, v):
        res = _run(node, action)
    assert untouched(v)
    assert not res['ok'] and res['error'].endswith(
        f'/{STATE} or a directory above it can be changed by another user than root; nothing is written there'), res
    assert os.listdir(d) == []


def test_the_notes_are_written_whole_and_0644(node):
    res = _run(node, 'units-keep', 'sysctl')
    assert res['ok'], res
    for name, text in NOTES.values():
        assert node.read(f'{STATE}/{name}') == text
        assert oct(os.stat(node.path(f'{STATE}/{name}')).st_mode & 0o777) == '0o644'
    assert [f for f in os.listdir(node.path(STATE)) if f.startswith('.')] == []


# --- what an older bundle left in /var/lib/pegaprox -------------------------------------------

def test_notes_an_older_bundle_left_count_and_are_set_back_from_there(node):
    node.f(f'{OLD}/ocfs2-units-before', 'o2cb.service=disabled\nocfs2.service=unmasked\n')
    node.f(f'{OLD}/ocfs2-sysctl-before', PANIC)
    node.f(f'{OLD}/ocfs2-ha-maint', '1764590400\n')
    node.f('proc/sys/kernel/panic_on_oops', '1\n')
    # a later keep finds the first note in its old place and writes none of its own
    res = _run(node, 'units-keep', 'sysctl')
    assert res['ok'] and res['actions'][0]['detail'] == 'kept before: o2cb.service disabled, ocfs2.service unmasked'
    assert not os.path.exists(node.path(STATE)) or os.listdir(node.path(STATE)) == []
    res = _run(node, 'units-restore', 'sysctl-restore', 'ha-maint-release')
    assert res['ok'], res
    assert [a['detail'] for a in res['actions']] == ['o2cb.service disabled, ocfs2.service unmasked',
                                                     'panic_on_oops 0, panic 0', 'lifted']
    assert node.called('ha-manager') == ['crm-command node-maintenance disable node1']
    assert os.listdir(node.path(OLD)) == []


@pytest.mark.parametrize('how', [0o770, 'package'], ids=['old-770', 'old-package'])
def test_a_note_in_an_old_place_another_user_can_change_is_none(node, how):
    # what that user could have put there: o2cb disabled and ocfs2.service masked for good,
    # and a marker that has PegaProx lift an HA maintenance someone else set
    node.f(f'{OLD}/ocfs2-units-before', 'o2cb.service=disabled\nocfs2.service=masked\n')
    node.f(f'{OLD}/ocfs2-ha-maint', '1764590400\n')
    _unsafe(node, OLD, how)
    res = _run(node, 'units-restore', 'ha-maint-release')
    assert res['ok'] and [a['detail'] for a in res['actions']] == ['nothing kept', 'no marker'], res
    assert node.called('ha-manager') == []
    assert 'disable -- o2cb.service' not in node.called('systemctl')


def test_a_note_in_a_state_directory_another_user_can_change_stops_the_step(node):
    node.f(f'{STATE}/ocfs2-units-before', UNITS)
    node.f(f'{STATE}/ocfs2-ha-maint', '1764590400\n')
    _unsafe(node, STATE, 0o777)
    for action in ('units-keep', 'units-restore', 'sysctl-restore', 'ha-maint-release'):
        res = _run(node, action)
        if action == 'sysctl-restore':
            # nothing of it there
            assert res['ok'] and res['actions'][0]['detail'] == 'nothing kept', res
            continue
        assert not res['ok'] and 'is in a directory another user than root can change; it is not read' in res['error'], \
            (action, res)
    assert node.called('ha-manager') == [] and node.called('systemctl') == []


# --- a teardown --------------------------------------------------------------------------------

@pytest.mark.parametrize('layout', ['root', 'package'])
def test_state_discard_takes_the_state_of_both_places(node, layout):
    for d in (STATE, OLD):
        node.f(f'{d}/ocfs2-trim/ocfsdata.state', 'x\n')
        node.f(f'{d}/ocfs2-fsck-ocfsdata.result', 'x\n')
    if layout == 'package':
        package_layout(node)
    res = _run(node, 'state-discard')
    assert res['ok'], res
    assert not os.path.exists(node.path(f'{STATE}/ocfs2-trim'))
    assert not os.path.exists(node.path(f'{STATE}/ocfs2-fsck-ocfsdata.result'))
    # a file right in /var/lib/pegaprox goes in any case: nobody but root can swap that directory
    assert not os.path.exists(node.path(f'{OLD}/ocfs2-fsck-ocfsdata.result'))
    if layout == 'root':
        assert res['actions'][0]['detail'] == '4 removed' and not os.path.exists(node.path(f'{OLD}/ocfs2-trim'))
    else:
        assert res['actions'][0]['detail'] == '3 removed, 1 left below a directory another user than root can change'
        assert node.read(f'{OLD}/ocfs2-trim/ocfsdata.state') == 'x\n'


# --- the probe and the support bundle ----------------------------------------------------------

def _probe(n):
    return P.parse_probe(n.run(n.rooted(P.HEALTH_SCRIPT)).stdout, node='node1')


def test_the_probe_reads_the_state_directory_and_else_the_old_place(tmp_path):
    n = NodeRoot(tmp_path)
    n.probe_parts()
    # an older bundle's, behind the newer one of the same datastore
    n.f(f'{OLD}/ocfs2-fsck-ocfsdata.result', DONE.replace('STATE=done', 'STATE=refused'))
    n.f(f'{OLD}/ocfs2-fsck-other.result', DONE)
    n.f(f'{OLD}/ocfs2-trim/other.state', 'FORMAT=1\nSTOREID=other\nRESULT=off\n')
    res = _probe(n)
    pp, trim = res['pp_conf'], res['trim_state']
    assert pp['state'] == 'ok' and pp['results']['ocfsdata']['STATE'] == 'done' and pp['results']['other']['STATE'] == 'done'
    assert trim['present'] and sorted(trim['states']) == ['ocfsdata', 'other']
    assert trim['states']['ocfsdata']['RESULT'] == 'done'


@pytest.mark.parametrize('where,how', [(STATE, 0o777), (OLD, 0o770), (OLD, 'package')],
                         ids=['state-777', 'old-770', 'old-package'])
def test_the_probe_reads_no_state_of_a_directory_another_user_can_change(tmp_path, where, how):
    n = NodeRoot(tmp_path)
    n.f(f'{where}/ocfs2-fsck-ocfsdata.result', DONE)
    n.f(f'{where}/ocfs2-trim/ocfsdata.state', 'FORMAT=1\nSTOREID=ocfsdata\nRESULT=done\n')
    if how == 'package':
        package_layout(n)
    else:
        os.chmod(os.path.join(n.root, where), how)
    res = _probe(n)
    assert res['pp_conf']['state'] == 'ok' and res['pp_conf']['results'] == {}
    assert res['trim_state']['state'] == 'ok' and res['trim_state']['states'] == {}


def test_the_support_bundle_reads_no_file_of_a_directory_another_user_can_change(tmp_path):
    n = NodeRoot(tmp_path / 'node')
    n.probe_parts()
    v = victim(tmp_path / 'victim', 'what root alone may read\n')
    old = package_layout(n)
    # the service user's link, and a file there that is no more PegaProx's to vouch for
    os.symlink(v, os.path.join(old, 'ocfs2-units-before'))
    n.f(f'{OLD}/ocfs2-sysctl-before', 'panic_on_oops=7\npanic=7\n')
    out = n.run(n.rooted(B.BUNDLE_SCRIPT), timeout=120).stdout
    assert 'what root alone may read' not in out and 'panic_on_oops=7' not in out
    assert f'== {n.root}/{OLD}, which another user than root can change' in out
    assert f'{n.root}/{OLD}/ocfs2-units-before' in out
    # the state directory is read as before
    assert f'== {n.root}/{STATE}/ocfs2-fsck-ocfsdata.result' in out and 'OFFLINE_ID=00112233aabbccdd' in out
