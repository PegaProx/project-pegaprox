"""The units-keep and units-restore actions of the OCFS2 units step (pegaprox/core/ocfs2_steps.py)
on a made-up node, through a real bash and a stand-in systemctl.

units-keep notes, the first time only, the unit file state of o2cb.service and whether
ocfs2.service is masked in /var/lib/pegaprox/ocfs2-units-before. A unit systemd has no file
of is noted as not installed, whether is-enabled says "not-found" or, as older systemd
does, nothing at all. A state that cannot be told, a note that is a link or not as the step
writes it, stops the action and writes nothing.

units-restore reads the note strictly and only then changes anything: it masks
ocfs2.service again where it was masked and unmasks it elsewhere, enables o2cb.service
again where it was enabled and disables it where it was not but is enabled now (the
package's postinst enables it on install), then deletes the note. It never starts or stops
a unit. With no note it only unmasks ocfs2.service and says that nothing was kept, which
is what a teardown did before the note existed; a failure there says so too, so PegaProx
can tell the admin there is no note to go by.

MK Nov 2026
"""
import os

import pytest

from pegaprox.core import ocfs2_steps as T
from _ocfs2_node import stub
from _ocfs2_scripts import ScriptNode

NOTE = 'var/lib/pegaprox/ocfs2-units-before'


@pytest.fixture
def node(tmp_path):
    n = ScriptNode(os.path.realpath(tmp_path))
    # a node before any domain: o2cb installed and enabled by its package, ocfs2.service not masked
    n.set_unit('o2cb.service', 'enabled', 'inactive')
    n.set_unit('ocfs2.service', 'enabled', 'inactive')
    return n


def _run(node, call):
    out = node.run_text(T.script(call.step), data=call.data, timeout=120)
    return T.parse(call, out.returncode, out.stdout, out.stderr)


def _state(node, unit):
    with open(os.path.join(node.state, 'units', unit)) as fh:
        return fh.read().split()


def _no_start_or_stop(node):
    for c in node.called('systemctl'):
        verb = c.split(' ', 1)[0]
        assert verb not in ('start', 'stop', 'restart') and '--now' not in c, c


def _old_systemd(node):
    """is-enabled of a unit without a file prints nothing on stdout, as systemd before 254 does."""
    os.rename(os.path.join(node.bin, 'systemctl'), os.path.join(node.bin, 'systemctl-new'))
    stub(node.bin, 'systemctl', f'''\
        if [ "$1" = is-enabled ]; then
          for u; do :; done
          if [ -e "{node.state}/gone-$u" ]; then
            echo "Failed to get unit file state for $u: No such file or directory" >&2
            exit 1
          fi
        fi
        exec "{node.bin}/systemctl-new" "$@"
    ''')


# --- units-keep -------------------------------------------------------------------------

def test_the_note_is_taken_once_and_a_later_keep_leaves_the_first_one(node):
    node.set_unit('ocfs2.service', 'masked', 'inactive')
    res = _run(node, T.units(['units-keep']))
    assert res['ok'] and res['actions'][0]['detail'] == 'o2cb.service enabled, ocfs2.service masked', res
    assert node.read(NOTE) == 'o2cb.service=enabled\nocfs2.service=masked\n'
    # what a domain sets up afterwards is PegaProx's own, not the node's
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    node.set_unit('ocfs2.service', 'enabled', 'inactive')
    res = _run(node, T.units(['units-keep']))
    assert res['ok'] and res['actions'][0]['detail'] == 'kept before: o2cb.service enabled, ocfs2.service masked'
    assert node.read(NOTE) == 'o2cb.service=enabled\nocfs2.service=masked\n'
    assert not [f for f in os.listdir(node.path('var/lib/pegaprox')) if f.startswith('.ocfs2-units-')]
    _no_start_or_stop(node)


@pytest.mark.parametrize('old', [False, True], ids=['not-found', 'silent'])
def test_a_node_without_ocfs2_tools_notes_o2cb_as_not_installed(node, old):
    for u in ('o2cb.service', 'ocfs2.service'):
        os.unlink(os.path.join(node.state, 'units', u))
        node.flag(f'gone-{u}')
    if old:
        _old_systemd(node)
    else:
        node.set_unit('o2cb.service', 'not-found', 'inactive')
        node.set_unit('ocfs2.service', 'not-found', 'inactive')
    res = _run(node, T.units(['units-keep']))
    assert res['ok'], res
    assert node.read(NOTE) == 'o2cb.service=not-installed\nocfs2.service=unmasked\n'


def test_a_state_systemd_does_not_tell_writes_no_note(node):
    # is-enabled answers nothing for a unit that is there: no reading, no guess
    node.rec('systemctl', '''\
        case $1 in show) echo loaded ;; esac
        exit 1
    ''')
    res = _run(node, T.units(['units-keep']))
    assert not res['ok'] and 'state of o2cb.service could not be read' in res['error'], res
    assert not os.path.exists(node.path(NOTE))


def test_a_note_that_is_a_link_or_not_as_written_stops_the_keep(node, tmp_path):
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.write_text('o2cb.service=enabled\nocfs2.service=masked\n')
    os.makedirs(node.path('var/lib/pegaprox'), exist_ok=True)
    os.symlink(str(elsewhere), node.path(NOTE))
    res = _run(node, T.units(['units-keep']))
    assert not res['ok'] and 'symbolic link' in res['error'], res
    os.unlink(node.path(NOTE))
    node.f(NOTE, 'o2cb.service=enabled\n')
    res = _run(node, T.units(['units-keep']))
    assert not res['ok'] and 'not as this step writes it' in res['error'], res
    assert node.read(NOTE) == 'o2cb.service=enabled\n'


# --- units-restore ----------------------------------------------------------------------

def test_enabled_and_masked_come_back_and_nothing_is_started_or_stopped(node):
    node.f(NOTE, 'o2cb.service=enabled\nocfs2.service=masked\n')
    # as a teardown leaves the node before this action
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    node.set_unit('ocfs2.service', 'disabled', 'inactive')
    res = _run(node, T.units(['units-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'o2cb.service enabled, ocfs2.service masked', res
    assert _state(node, 'o2cb.service') == ['enabled', 'inactive']
    assert _state(node, 'ocfs2.service') == ['masked', 'inactive']
    assert node.called('systemctl') == ['mask -- ocfs2.service', 'is-enabled -- ocfs2.service',
                                        'enable -- o2cb.service', 'is-enabled -- o2cb.service']
    assert not os.path.exists(node.path(NOTE))
    _no_start_or_stop(node)


@pytest.mark.parametrize('o2cb', ['disabled', 'not-installed', 'static'])
def test_o2cb_that_was_not_enabled_is_left_as_the_teardown_left_it(node, o2cb):
    node.f(NOTE, f'o2cb.service={o2cb}\nocfs2.service=unmasked\n')
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    node.set_unit('ocfs2.service', 'masked', 'inactive')
    res = _run(node, T.units(['units-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == f'o2cb.service {o2cb}, ocfs2.service unmasked', res
    assert _state(node, 'o2cb.service') == ['disabled', 'inactive']
    assert _state(node, 'ocfs2.service')[0] != 'masked'
    # read, never changed
    assert [c for c in node.called('systemctl') if 'o2cb.service' in c] == ['is-enabled -- o2cb.service']
    assert not os.path.exists(node.path(NOTE))


@pytest.mark.parametrize('o2cb', ['disabled', 'not-installed'])
def test_o2cb_enabled_since_the_note_is_disabled_again_and_keeps_running(node, o2cb):
    # a job that installed ocfs2-tools and failed before its own o2cb step: the package's
    # postinst enabled o2cb, and a rollback that stopped nothing finds it running
    node.f(NOTE, f'o2cb.service={o2cb}\nocfs2.service=unmasked\n')
    node.set_unit('o2cb.service', 'enabled', 'active')
    node.set_unit('ocfs2.service', 'masked', 'inactive')
    res = _run(node, T.units(['units-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == f'o2cb.service {o2cb}, ocfs2.service unmasked', res
    assert _state(node, 'o2cb.service') == ['disabled', 'active']
    assert node.called('systemctl') == ['unmask -- ocfs2.service', 'is-enabled -- ocfs2.service',
                                        'is-enabled -- o2cb.service', 'disable -- o2cb.service',
                                        'is-enabled -- o2cb.service']
    assert not os.path.exists(node.path(NOTE))
    _no_start_or_stop(node)


def test_a_disable_that_does_not_hold_keeps_the_note_for_the_next_try(node):
    node.f(NOTE, 'o2cb.service=disabled\nocfs2.service=unmasked\n')
    node.rec('systemctl', '''\
        case $1 in
          is-enabled) echo enabled ;;
        esac
        exit 0
    ''')
    res = _run(node, T.units(['units-restore']))
    assert not res['ok'] and 'o2cb.service is enabled after systemctl disable' in res['error'], res
    assert node.read(NOTE) == 'o2cb.service=disabled\nocfs2.service=unmasked\n'


def test_with_nothing_noted_ocfs2_service_is_unmasked_and_o2cb_left_alone(node):
    node.set_unit('o2cb.service', 'disabled', 'inactive')
    node.set_unit('ocfs2.service', 'masked', 'inactive')
    res = _run(node, T.units(['units-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'nothing kept', res
    assert _state(node, 'ocfs2.service')[0] != 'masked' and _state(node, 'o2cb.service')[0] == 'disabled'
    assert node.called('systemctl') == ['unmask -- ocfs2.service', 'is-enabled -- ocfs2.service']
    # a node an earlier teardown cleaned: the same again
    res = _run(node, T.units(['units-restore']))
    assert res['ok'] and res['actions'][0]['detail'] == 'nothing kept'


def test_an_unmask_that_fails_without_a_note_says_nothing_was_kept(node):
    node.rec('systemctl', '''\
        case $1 in
          is-enabled) echo masked ;;
        esac
        exit 1
    ''')
    res = _run(node, T.units(['units-restore']))
    assert not res['ok'] and res['error'] == ('units-restore: nothing kept; ocfs2.service is masked after '
                                              'systemctl unmask (exit 1)'), res
    # with a note the failure reads as before
    node.f(NOTE, 'o2cb.service=enabled\nocfs2.service=unmasked\n')
    res = _run(node, T.units(['units-restore']))
    assert not res['ok'] and res['error'] == 'units-restore: ocfs2.service is masked after systemctl unmask (exit 1)'
    assert node.read(NOTE) == 'o2cb.service=enabled\nocfs2.service=unmasked\n'


@pytest.mark.parametrize('text', [
    '',
    'o2cb.service=enabled\n',
    'o2cb.service=enabled\nocfs2.service=masked',
    'ocfs2.service=masked\no2cb.service=enabled\n',
    'o2cb.service=enabled\nocfs2.service=masked\nocfs2.service=unmasked\n',
    'o2cb.service=enabled\nocfs2.service=yes\n',
    'o2cb.service=$(reboot)\nocfs2.service=masked\n',
    'o2cb.service=Enabled\nocfs2.service=masked\n',
    'o2cb=enabled\nocfs2=masked\n',
], ids=['empty', 'one-line', 'no-last-newline', 'swapped', 'three-lines', 'odd-mask', 'command', 'capital',
        'other-keys'])
def test_a_note_not_as_written_changes_nothing(node, text):
    node.f(NOTE, text)
    node.set_unit('ocfs2.service', 'disabled', 'inactive')
    res = _run(node, T.units(['units-restore']))
    assert not res['ok'] and 'not as this step writes it' in res['error'], res
    assert node.called('systemctl') == []
    assert node.read(NOTE) == text


def test_a_note_that_is_a_link_changes_nothing(node, tmp_path):
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.write_text('o2cb.service=enabled\nocfs2.service=masked\n')
    os.makedirs(node.path('var/lib/pegaprox'), exist_ok=True)
    os.symlink(str(elsewhere), node.path(NOTE))
    res = _run(node, T.units(['units-restore']))
    assert not res['ok'] and 'not a plain file' in res['error'], res
    assert node.called('systemctl') == [] and os.path.islink(node.path(NOTE))


def test_an_enable_that_does_not_hold_keeps_the_note_for_the_next_try(node):
    node.f(NOTE, 'o2cb.service=enabled\nocfs2.service=masked\n')
    # systemctl says yes, the unit stays disabled
    node.rec('systemctl', '''\
        case $1 in
          is-enabled) for u; do :; done; [ "$u" = ocfs2.service ] && echo masked || echo disabled ;;
        esac
        exit 0
    ''')
    res = _run(node, T.units(['units-restore']))
    assert not res['ok'] and 'o2cb.service is disabled after systemctl enable' in res['error'], res
    assert node.read(NOTE) == 'o2cb.service=enabled\nocfs2.service=masked\n'


# --- what PegaProx sends ----------------------------------------------------------------

def test_both_actions_are_plain_actions_with_a_deadline_for_their_waits():
    call = T.units(['units-keep', 'units-restore'])
    assert call.values['actions'] == ['units-keep', 'units-restore']
    assert 'ACTIONS=units-keep,units-restore' in call.data
    assert T.units(['units-restore']).timeout >= 30 + 60 + 60
    for bad in ('units-keep:o2cb.service', 'units-restore:ocfs2.service', 'units-forget'):
        with pytest.raises(T.StepError):
            T.units([bad])
    # the note's place is the same on both sides
    assert f'UNITS_KEPT=$ROOT{T.UNITS_KEPT}' in T.script('units')
